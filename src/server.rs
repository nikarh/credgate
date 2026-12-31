//! The listeners and the checks every request passes first.

use std::{
    collections::BTreeMap,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
};

use axum::{
    Router,
    extract::{ConnectInfo, DefaultBodyLimit, Request, State},
    http::{StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{any, get, post},
};
use tokio::net::{TcpListener, UnixListener};

use crate::{
    audit::{Audit, Event},
    config::{self, Config},
    confirm::Confirmer,
    db::Db,
    http_proxy::{self, Upstream},
    mcp,
    network::Networks,
    peer::Peer,
    secrets::Store,
};

const MAX_BODY: usize = 16 * 1024 * 1024;

pub struct AppState {
    pub uid: u32,
    pub audit: Arc<Audit>,
    pub secrets: Arc<Store>,
    pub confirm: Confirmer,
    pub http: BTreeMap<String, Upstream>,
    pub dbs: BTreeMap<String, Arc<Db>>,
    pub networks: Arc<Networks>,
}

impl AppState {
    pub fn new(config: Config, audit: Arc<Audit>) -> Result<Self, String> {
        let secrets = Arc::new(Store::new(&config.secrets, audit.clone()));
        let networks = Arc::new(Networks::new(config.networks));
        let http = config
            .http
            .into_iter()
            .map(|(name, cfg)| {
                crate::tls::client_config(cfg.ca_file.as_deref())
                    .and_then(|tls| Upstream::new(cfg, tls))
                    .map(|u| (name.clone(), u))
                    .map_err(|e| format!("http.{name}: {e}"))
            })
            .collect::<Result<_, _>>()?;
        let dbs = config
            .db
            .into_iter()
            .map(|(name, cfg)| {
                Db::new(&name, cfg, networks.clone())
                    .map(|d| (name.clone(), Arc::new(d)))
                    .map_err(|e| format!("db.{name}: {e}"))
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            uid: nix::unistd::getuid().as_raw(),
            audit,
            secrets,
            confirm: Confirmer::new(config.server.confirm_timeout),
            http,
            dbs,
            networks,
        })
    }
}

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route(
            "/mcp",
            post(mcp::handle)
                .get(mcp::not_allowed)
                .delete(mcp::not_allowed),
        )
        .route("/http/{name}", any(http_proxy::handle))
        .route("/http/{name}/", any(http_proxy::handle))
        .route("/http/{name}/{*rest}", any(http_proxy::handle))
        .route("/admin/lock", post(lock))
        .route("/health", get(async || "ok\n"))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .layer(middleware::from_fn_with_state(state.clone(), guard))
        .with_state(state)
}

/// Only the user's own processes, and never a browser: a web page can make the browser
/// send requests to localhost, but not without `Origin` or the browser's other `Sec-Fetch-*`
/// headers (`Sec-Fetch-Mode` alone is not a browser's: some HTTP clients send it), and a
/// DNS rebinding page not without its own `Host`.
async fn guard(State(state): State<Arc<AppState>>, req: Request, next: Next) -> Response {
    let peer = req
        .extensions()
        .get::<ConnectInfo<Peer>>()
        .map(|c| c.0.clone());
    let refuse = |peer: Option<Peer>, reason: &str| {
        let mut event = Event::system("refused").detail(reason);
        event.peer = peer;
        event.path = Some(req.uri().path().to_owned());
        state.audit.log(event);
        (StatusCode::FORBIDDEN, format!("credgate: {reason}\n")).into_response()
    };
    let Some(peer) = peer else {
        return refuse(None, "unknown peer");
    };
    if peer.uid != Some(state.uid) {
        return refuse(Some(peer), "not the user running credgate");
    }
    let headers = req.headers();
    if headers.contains_key(header::ORIGIN)
        || headers.keys().any(|k| {
            let k = k.as_str();
            k.starts_with("sec-fetch-") && k != "sec-fetch-mode"
        })
    {
        return refuse(Some(peer), "browser requests are not allowed");
    }
    let host = headers
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .unwrap_or_default();
    let host = host
        .rsplit_once(':')
        .filter(|(_, port)| port.bytes().all(|b| b.is_ascii_digit()))
        .map_or(host, |(h, _)| h);
    if !config::is_loopback_host(host) {
        return refuse(Some(peer), "the Host header has to be localhost");
    }
    next.run(req).await
}

async fn lock(State(state): State<Arc<AppState>>) -> &'static str {
    state.secrets.wipe("credgate lock").await;
    "locked\n"
}

/// `/run/user/<uid>/credgate/credgate.sock`, from the uid rather than `XDG_RUNTIME_DIR`.
pub fn socket_path() -> PathBuf {
    PathBuf::from(format!(
        "/run/user/{}/credgate/credgate.sock",
        nix::unistd::getuid()
    ))
}

pub fn bind_unix(path: &Path) -> std::io::Result<UnixListener> {
    if let Some(dir) = path.parent() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

pub async fn serve(
    state: Arc<AppState>,
    unix: UnixListener,
    tcp: Option<TcpListener>,
) -> std::io::Result<()> {
    let app = router(state);
    let shutdown = async {
        let mut term =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            () = async { match &mut term { Some(t) => { t.recv().await; } None => std::future::pending().await } } => {}
        }
    };
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(());
    let wait = |mut rx: tokio::sync::watch::Receiver<()>| async move {
        let _ = rx.changed().await;
    };
    let unix_server = axum::serve(
        unix,
        app.clone().into_make_service_with_connect_info::<Peer>(),
    )
    .with_graceful_shutdown(wait(stop_rx.clone()));
    let tcp_server = async {
        match tcp {
            Some(tcp) => {
                axum::serve(tcp, app.into_make_service_with_connect_info::<Peer>())
                    .with_graceful_shutdown(wait(stop_rx.clone()))
                    .await
            }
            None => Ok(()),
        }
    };
    let stopper = async {
        shutdown.await;
        tracing::info!("shutting down");
        let _ = stop_tx.send(());
    };
    let (a, b, ()) = tokio::join!(unix_server, tcp_server, stopper);
    a.and(b)
}

#[cfg(test)]
mod tests {
    use axum::{
        body::{Body, to_bytes},
        http::{HeaderMap, Method, Request, StatusCode, Uri},
        routing::any,
    };
    use pretty_assertions::assert_eq;
    use serde_json::{Value, json};
    use tower::ServiceExt as _;
    use zeroize::Zeroizing;

    use super::*;
    use crate::secrets::Secret;

    /// Postgres for the database tests, as `host:port:user:password:dbname`; without it they
    /// are skipped.
    const PG_ENV: &str = "CREDGATE_TEST_PG";

    const CONFIG: &str = r#"
        [secrets.entries.token]
        attributes = { Title = "token" }
        [secrets.entries.pg]
        attributes = { Title = "pg" }

        [[networks]]
        name = "the test tunnel"
        cidrs = ["127.0.0.2/32"]
        hint = "ask the user to reconnect it"

        [http.down]
        base_url = "http://127.0.0.2:1"
        auth = { type = "bearer", secret = "token" }
        [[http.down.rules]]
        methods = ["GET"]
        paths = ["/**"]

        [http.api]
        base_url = "http://127.0.0.1:{port}/base"
        auth = { type = "basic", secret = "token", username = "u" }
        [[http.api.rules]]
        methods = ["DELETE"]
        paths = ["/**"]
        action = "deny"
        [[http.api.rules]]
        methods = ["GET", "POST"]
        paths = ["/x/**", "/queue"]

        [http.ro]
        base_url = "http://127.0.0.1:{port}/base"
        auth = { type = "bearer", secret = "token" }
        read_only = true
        [[http.ro.rules]]
        methods = ["*"]
        paths = ["/**"]
    "#;

    const DB_CONFIG: &str = r#"
        [db.local]
        host = "{host}"
        port = {pg_port}
        dbname = "{dbname}"
        username = "{user}"
        secret = "pg"
        tls = "disable"
        statement_timeout = "1s"
        max_rows = 3
        max_connections = 1
        queue_timeout = "{queue}"
        schema = "information_schema"
    "#;

    /// Answers with what it got, and a redirect back into itself for `/base/queue`.
    async fn upstream() -> u16 {
        let app =
            Router::new().fallback(any(async |method: Method, uri: Uri, headers: HeaderMap| {
                let header = |name: &str| {
                    headers
                        .get(name)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned)
                };
                let body = json!({
                    "method": method.as_str(),
                    "uri": uri.to_string(),
                    "authorization": header("authorization"),
                    "cookie": header("cookie"),
                })
                .to_string();
                let mut resp = Response::new(Body::from(body));
                if uri.path() == "/base/queue" {
                    *resp.status_mut() = StatusCode::CREATED;
                    let location = format!(
                        "http://{}/base/queue/7/",
                        header("host").unwrap_or_default()
                    );
                    resp.headers_mut()
                        .insert(header::LOCATION, location.parse().unwrap());
                }
                resp
            }));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        port
    }

    fn pg() -> Option<Vec<String>> {
        let v = std::env::var(PG_ENV).ok()?;
        let parts: Vec<String> = v.split(':').map(str::to_owned).collect();
        (parts.len() == 5).then_some(parts)
    }

    async fn app() -> Router {
        app_waiting("2s").await
    }

    /// With queries waiting up to `queue` for a connection.
    async fn app_waiting(queue: &str) -> Router {
        let port = upstream().await;
        let mut text = CONFIG.replace("{port}", &port.to_string());
        let mut pg_password = String::new();
        if let Some(p) = pg() {
            text.push_str(
                &DB_CONFIG
                    .replace("{host}", &p[0])
                    .replace("{pg_port}", &p[1])
                    .replace("{user}", &p[2])
                    .replace("{dbname}", &p[4])
                    .replace("{queue}", queue),
            );
            pg_password.clone_from(&p[3]);
        }
        let config = config::parse(&text).unwrap();
        let state = Arc::new(AppState::new(config, Arc::new(Audit::open(None).unwrap())).unwrap());
        let mut secrets = crate::secrets::Secrets::new();
        secrets.insert(
            "token".into(),
            Secret {
                value: Zeroizing::new("t".into()),
                username: None,
            },
        );
        secrets.insert(
            "pg".into(),
            Secret {
                value: Zeroizing::new(pg_password),
                username: None,
            },
        );
        state.secrets.preload(secrets).await;
        router(state)
    }

    fn me() -> Peer {
        Peer {
            uid: Some(nix::unistd::getuid().as_raw()),
            pid: None,
            exe: None,
        }
    }

    async fn send(
        app: &Router,
        peer: Peer,
        req: axum::http::request::Builder,
        body: &str,
    ) -> (StatusCode, HeaderMap, String) {
        let mut req = req
            .header(header::HOST, "localhost")
            .body(Body::from(body.to_owned()))
            .unwrap();
        req.extensions_mut().insert(ConnectInfo(peer));
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        (status, headers, String::from_utf8(body.to_vec()).unwrap())
    }

    async fn mcp(app: &Router, method: &str, params: Value) -> Value {
        let body =
            json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }).to_string();
        let req = Request::post("/mcp").header(header::CONTENT_TYPE, "application/json");
        let (status, _, body) = send(app, me(), req, &body).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let resp: Value = serde_json::from_str(&body).unwrap();
        resp["result"].clone()
    }

    async fn tool(app: &Router, name: &str, arguments: Value) -> (bool, String) {
        let result = mcp(
            app,
            "tools/call",
            json!({ "name": name, "arguments": arguments }),
        )
        .await;
        (
            result["isError"].as_bool().unwrap(),
            result["content"][0]["text"].as_str().unwrap().to_owned(),
        )
    }

    #[tokio::test]
    async fn proxies_with_the_upstream_credentials_only() {
        let app = app().await;
        let req = Request::get("/http/api/x/y?a=1")
            .header(header::AUTHORIZATION, "Bearer evil")
            .header(header::COOKIE, "s=1");
        let (status, _, body) = send(&app, me(), req, "").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let got: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            got,
            json!({ "method": "GET", "uri": "/base/x/y?a=1", "authorization": "Basic dTp0", "cookie": null })
        );
    }

    #[tokio::test]
    async fn connection_errors_name_the_network_and_what_to_do() {
        let app = app().await;
        let (status, _, body) = send(&app, me(), Request::get("/http/down/x"), "").await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
        assert!(
            body.contains(
                "127.0.0.2 (127.0.0.2) is reached through the test tunnel: ask the user to \
                 reconnect it"
            ),
            "{body}"
        );
    }

    #[tokio::test]
    async fn redirects_point_back_through_the_proxy() {
        let app = app().await;
        let (status, headers, _) = send(&app, me(), Request::post("/http/api/queue"), "").await;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(headers[header::LOCATION], "/http/api/queue/7/");
    }

    #[tokio::test]
    async fn rules_decide() {
        let app = app().await;
        let (status, _, body) = send(&app, me(), Request::get("/http/api/other"), "").await;
        assert_eq!(
            (status, body.as_str()),
            (
                StatusCode::FORBIDDEN,
                "credgate: no rule of upstream \"api\" allows GET /other\n"
            )
        );
        let (status, _, body) = send(&app, me(), Request::delete("/http/api/x/1"), "").await;
        assert_eq!(
            (status, body.as_str()),
            (
                StatusCode::FORBIDDEN,
                "credgate: a rule of upstream \"api\" denies DELETE /x/1\n"
            )
        );
        let (status, _, _) = send(&app, me(), Request::get("/http/api/x/../../other"), "").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _, _) = send(&app, me(), Request::get("/http/nope/x"), "").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn read_only_upstreams_refuse_writes_whatever_the_rules_say() {
        let app = app().await;
        let (status, _, body) = send(&app, me(), Request::get("/http/ro/anything"), "").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(body.contains("Bearer t"), "{body}");
        for method in [Method::POST, Method::PUT, Method::PATCH, Method::DELETE] {
            let (status, _, body) = send(
                &app,
                me(),
                Request::builder().method(method).uri("/http/ro/anything"),
                "",
            )
            .await;
            assert_eq!(
                (status, body.as_str()),
                (
                    StatusCode::FORBIDDEN,
                    "credgate: upstream \"ro\" is read-only, only GET and HEAD are allowed\n"
                )
            );
        }
    }

    #[tokio::test]
    async fn refuses_other_users_and_browsers() {
        let app = app().await;
        let other = Peer {
            uid: me().uid.map(|u| u + 1),
            pid: None,
            exe: None,
        };
        let (status, _, body) = send(&app, other, Request::get("/health"), "").await;
        assert_eq!(
            (status, body.as_str()),
            (
                StatusCode::FORBIDDEN,
                "credgate: not the user running credgate\n"
            )
        );
        let unknown = Peer {
            uid: None,
            pid: None,
            exe: None,
        };
        let (status, _, _) = send(&app, unknown, Request::get("/health"), "").await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        let (status, _, _) = send(
            &app,
            me(),
            Request::get("/health").header(header::ORIGIN, "https://evil.example.com"),
            "",
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _, _) = send(
            &app,
            me(),
            Request::get("/health").header("sec-fetch-site", "cross-site"),
            "",
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        // Sec-Fetch-Mode alone is not a browser's: some HTTP clients send it.
        let (status, _, body) = send(
            &app,
            me(),
            Request::get("/health").header("sec-fetch-mode", "cors"),
            "",
        )
        .await;
        assert_eq!((status, body.as_str()), (StatusCode::OK, "ok\n"));
        // A browser's other Sec-Fetch headers are still refused.
        let (status, _, _) = send(
            &app,
            me(),
            Request::get("/health")
                .header("sec-fetch-mode", "cors")
                .header("sec-fetch-dest", "empty"),
            "",
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        let mut req = Request::get("/health").body(Body::empty()).unwrap();
        req.headers_mut()
            .insert(header::HOST, "rebound.example.com:7341".parse().unwrap());
        req.extensions_mut().insert(ConnectInfo(me()));
        assert_eq!(
            app.clone().oneshot(req).await.unwrap().status(),
            StatusCode::FORBIDDEN
        );

        let (status, _, body) = send(&app, me(), Request::get("/health"), "").await;
        assert_eq!((status, body.as_str()), (StatusCode::OK, "ok\n"));
    }

    #[tokio::test]
    async fn mcp_lists_tools_with_read_only_hints() {
        let app = app().await;
        let init = mcp(
            &app,
            "initialize",
            json!({ "protocolVersion": "2025-06-18" }),
        )
        .await;
        assert_eq!(init["protocolVersion"], "2025-06-18");
        let tools = mcp(&app, "tools/list", json!({})).await;
        let hints: Vec<(String, bool)> = tools["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| {
                (
                    t["name"].as_str().unwrap().to_owned(),
                    t["annotations"]["readOnlyHint"].as_bool().unwrap(),
                )
            })
            .collect();
        let mut expected = vec![
            ("http_api".to_owned(), false),
            ("http_down".to_owned(), false),
            ("http_ro".to_owned(), true),
        ];
        if pg().is_some() {
            expected.extend([
                ("db_local_query".to_owned(), true),
                ("db_local_explain".to_owned(), true),
            ]);
        }
        assert_eq!(hints, expected);
    }

    #[tokio::test]
    async fn mcp_http_tool_goes_through_the_same_rules() {
        let app = app().await;
        let (is_error, text) = tool(&app, "http_api", json!({ "path": "/x/1?b=2" })).await;
        assert!(!is_error, "{text}");
        assert!(text.starts_with("HTTP 200 OK\n"), "{text}");
        assert!(text.contains(r#""uri":"/base/x/1?b=2""#), "{text}");
        let (is_error, text) = tool(
            &app,
            "http_ro",
            json!({ "method": "POST", "path": "/x", "body": "{}" }),
        )
        .await;
        assert_eq!(
            (is_error, text.as_str()),
            (
                true,
                "upstream \"ro\" is read-only, only GET and HEAD are allowed"
            )
        );
    }

    #[tokio::test]
    async fn db_queries_are_read_only_and_limited() {
        let app = app().await;
        if pg().is_none() {
            return;
        }
        let (is_error, text) = tool(
            &app,
            "db_local_query",
            json!({ "sql": "select 1 as a, 'x' as b;" }),
        )
        .await;
        assert_eq!(
            (is_error, text.as_str()),
            (false, r#"{"rows":[{"a":1,"b":"x"}]}"#)
        );

        let (is_error, text) = tool(
            &app,
            "db_local_query",
            json!({ "sql": "select g from generate_series(1, 10) g" }),
        )
        .await;
        assert_eq!(
            (is_error, text.as_str()),
            (
                false,
                r#"{"rows":[{"g":1},{"g":2},{"g":3}],"truncated":"more than 3 rows"}"#
            )
        );

        let (is_error, text) = tool(
            &app,
            "db_local_query",
            json!({ "sql": "select current_setting('transaction_read_only') ro" }),
        )
        .await;
        assert_eq!(
            (is_error, text.as_str()),
            (false, r#"{"rows":[{"ro":"on"}]}"#)
        );

        for sql in [
            "create table credgate_test (a int)",
            "select 1; create table credgate_test (a int)",
            "with d as (delete from pg_class returning 1) select * from d",
            "select pg_sleep(3)",
            "select nextval('x')",
        ] {
            let (is_error, text) = tool(&app, "db_local_query", json!({ "sql": sql })).await;
            assert!(is_error, "{sql}: {text}");
        }

        let (is_error, text) = tool(
            &app,
            "db_local_explain",
            json!({ "sql": "create table credgate_test (a int)", "analyze": true }),
        )
        .await;
        assert!(is_error, "{text}");
        let (is_error, text) = tool(&app, "db_local_explain", json!({ "sql": "select 1" })).await;
        assert!(!is_error && text.contains("\"Plan\""), "{text}");
    }

    #[tokio::test]
    async fn db_queries_run_in_the_configured_or_requested_schema() {
        let app = app().await;
        if pg().is_none() {
            return;
        }
        let sql = "select current_schemas(false)::text s";
        let (is_error, text) = tool(&app, "db_local_query", json!({ "sql": sql })).await;
        assert_eq!(
            (is_error, text.as_str()),
            (false, r#"{"rows":[{"s":"{information_schema,public}"}]}"#)
        );
        let (is_error, text) = tool(
            &app,
            "db_local_query",
            json!({ "sql": sql, "schema": "pg_catalog" }),
        )
        .await;
        assert_eq!(
            (is_error, text.as_str()),
            (false, r#"{"rows":[{"s":"{pg_catalog,public}"}]}"#)
        );
        // A name, never SQL.
        let (is_error, text) = tool(
            &app,
            "db_local_query",
            json!({ "sql": "select 1 a", "schema": "x', 'y" }),
        )
        .await;
        assert_eq!((is_error, text.as_str()), (false, r#"{"rows":[{"a":1}]}"#));
    }

    #[tokio::test]
    async fn db_queries_wait_for_a_free_connection() {
        let app = app().await;
        if pg().is_none() {
            return;
        }
        let sleep = || {
            tool(
                &app,
                "db_local_query",
                json!({ "sql": "select pg_sleep(0.4)::text s" }),
            )
        };
        let started = std::time::Instant::now();
        let (a, b) = tokio::join!(sleep(), sleep());
        assert!(!a.0 && !b.0, "{a:?} {b:?}");
        assert!(
            started.elapsed() >= std::time::Duration::from_millis(800),
            "{:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn db_connections_are_reused_without_what_queries_left() {
        let app = app().await;
        if pg().is_none() {
            return;
        }
        let (is_error, first) = tool(
            &app,
            "db_local_query",
            json!({ "sql": "select pg_backend_pid() p, pg_advisory_lock(42)::text l" }),
        )
        .await;
        assert!(!is_error, "{first}");
        let (is_error, second) = tool(
            &app,
            "db_local_query",
            json!({ "sql": "select pg_backend_pid() p, (select count(*) from pg_locks \
                     where locktype = 'advisory' and pid = pg_backend_pid()) n" }),
        )
        .await;
        assert!(!is_error, "{second}");
        let pid = |text: &str| serde_json::from_str::<Value>(text).unwrap()["rows"][0]["p"].clone();
        assert_eq!(pid(&first), pid(&second));
        assert_eq!(
            serde_json::from_str::<Value>(&second).unwrap()["rows"][0]["n"],
            json!(0)
        );
    }

    #[tokio::test]
    async fn db_says_when_it_is_busy() {
        let app = app_waiting("200ms").await;
        if pg().is_none() {
            return;
        }
        let slow = tool(
            &app,
            "db_local_query",
            json!({ "sql": "select pg_sleep(0.8)::text s" }),
        );
        let busy = async {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            tool(&app, "db_local_query", json!({ "sql": "select 1 a" })).await
        };
        let (slow, (is_error, text)) = tokio::join!(slow, busy);
        assert!(!slow.0, "{slow:?}");
        assert!(is_error, "{text}");
        assert!(
            text.starts_with("database \"local\" is busy: all 1 of its connections are taken"),
            "{text}"
        );
    }
}
