//! The HTTP proxy: `/http/<name>/<path>` goes to `<base_url>/<path>` with the upstream's
//! credentials added, if a rule allows it.

use std::time::Instant;

use axum::{
    body::{Body, Bytes},
    extract::{ConnectInfo, Path, State},
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use std::sync::Arc;

use crate::{
    audit::Event,
    config::{self, Action, HttpAuth},
    peer::Peer,
    server::AppState,
};

/// Request headers passed on to upstreams. Everything else, like `Authorization` and
/// `Cookie`, is dropped.
const FORWARDED_REQUEST_HEADERS: &[HeaderName] = &[
    header::ACCEPT,
    header::ACCEPT_ENCODING,
    header::CONTENT_TYPE,
    header::IF_MATCH,
    header::IF_MODIFIED_SINCE,
    header::IF_NONE_MATCH,
    header::IF_UNMODIFIED_SINCE,
    header::RANGE,
];

/// Response headers not passed back.
const DROPPED_RESPONSE_HEADERS: &[HeaderName] = &[
    header::CONNECTION,
    header::PROXY_AUTHENTICATE,
    header::SET_COOKIE,
    header::TE,
    header::TRAILER,
    header::TRANSFER_ENCODING,
    header::UPGRADE,
];

pub struct Upstream {
    pub cfg: config::HttpUpstream,
    client: reqwest::Client,
}

impl Upstream {
    pub fn new(cfg: config::HttpUpstream, tls: rustls::ClientConfig) -> Result<Self, String> {
        let client = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(cfg.timeout)
            .user_agent(concat!("credgate/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Self { cfg, client })
    }

    fn base(&self) -> &str {
        self.cfg.base_url.as_str().trim_end_matches('/')
    }
}

pub struct Request<'a> {
    pub method: Method,
    /// Relative to the base URL, still percent encoded, starting with `/`.
    pub path: &'a str,
    pub query: &'a str,
    pub headers: HeaderMap,
    pub body: Bytes,
}

#[derive(Debug, thiserror::Error)]
pub enum Refused {
    #[error("no HTTP upstream named \"{0}\"")]
    NotFound(String),
    #[error("path refused: {0}")]
    BadPath(&'static str),
    #[error("upstream \"{0}\" is read-only, only GET and HEAD are allowed")]
    ReadOnly(String),
    #[error("no rule of upstream \"{0}\" allows {1} {2}")]
    NoRule(String, Method, String),
    #[error("a rule of upstream \"{0}\" denies {1} {2}")]
    Denied(String, Method, String),
    #[error("not confirmed on the desktop: {0}")]
    NotConfirmed(String),
    #[error("{0}")]
    Secrets(String),
    #[error("upstream request failed: {0}")]
    Upstream(String),
}

impl Refused {
    pub fn status(&self) -> StatusCode {
        match self {
            Self::NotFound(_) => StatusCode::NOT_FOUND,
            Self::BadPath(_) => StatusCode::BAD_REQUEST,
            Self::ReadOnly(_) | Self::NoRule(..) | Self::Denied(..) | Self::NotConfirmed(_) => {
                StatusCode::FORBIDDEN
            }
            Self::Secrets(_) => StatusCode::SERVICE_UNAVAILABLE,
            Self::Upstream(_) => StatusCode::BAD_GATEWAY,
        }
    }
}

/// Checks a request against the upstream's rules, asks for confirmation if a rule says so,
/// and sends it.
pub async fn send(
    state: &AppState,
    peer: &Peer,
    via: &'static str,
    name: &str,
    req: Request<'_>,
) -> Result<reqwest::Response, Refused> {
    let started = Instant::now();
    let mut event = Event::new("http", peer, via);
    event.target = Some(name.to_owned());
    event.method = Some(req.method.to_string());
    event.path = Some(if req.query.is_empty() {
        req.path.to_owned()
    } else {
        format!("{}?{}", req.path, req.query)
    });

    let result = send_inner(state, peer, name, req, &mut event).await;
    event.duration_ms = u64::try_from(started.elapsed().as_millis()).ok();
    match &result {
        Ok(resp) => event.status = Some(resp.status().as_u16()),
        Err(e) => {
            event.status = Some(e.status().as_u16());
            event.error = Some(e.to_string());
        }
    }
    state.audit.log(event);
    result
}

async fn send_inner(
    state: &AppState,
    peer: &Peer,
    name: &str,
    req: Request<'_>,
    event: &mut Event,
) -> Result<reqwest::Response, Refused> {
    let up = state
        .http
        .get(name)
        .ok_or_else(|| Refused::NotFound(name.to_owned()))?;
    check_path(req.path).map_err(Refused::BadPath)?;
    if up.cfg.read_only && req.method != Method::GET && req.method != Method::HEAD {
        event.decision = Some("read_only".into());
        return Err(Refused::ReadOnly(name.to_owned()));
    }
    let action = up
        .cfg
        .rules
        .iter()
        .find(|r| r.matches(req.method.as_str(), req.path, req.query))
        .map(|r| r.action);
    match action {
        None => {
            event.decision = Some("no_rule".into());
            return Err(Refused::NoRule(
                name.to_owned(),
                req.method,
                req.path.to_owned(),
            ));
        }
        Some(Action::Deny) => {
            event.decision = Some("denied".into());
            return Err(Refused::Denied(
                name.to_owned(),
                req.method,
                req.path.to_owned(),
            ));
        }
        Some(Action::Confirm) => {
            let summary = format!("credgate: {} {name}", req.method);
            let body = format!(
                "{}\n\nfrom {}",
                event.path.as_deref().unwrap_or_default(),
                describe(peer)
            );
            match state.confirm.ask(&summary, &body).await {
                Ok(true) => event.decision = Some("confirmed".into()),
                Ok(false) => {
                    event.decision = Some("not_confirmed".into());
                    return Err(Refused::NotConfirmed("denied or timed out".into()));
                }
                Err(e) => {
                    event.decision = Some("not_confirmed".into());
                    return Err(Refused::NotConfirmed(e));
                }
            }
        }
        Some(Action::Allow) => event.decision = Some("allowed".into()),
    }

    let secrets = state
        .secrets
        .get()
        .await
        .map_err(|e| Refused::Secrets(e.to_string()))?;
    let secret = secrets
        .get(up.cfg.auth.secret())
        .ok_or_else(|| Refused::Secrets("secret not loaded".into()))?;

    let mut url = format!("{}{}", up.base(), req.path);
    if !req.query.is_empty() {
        url.push('?');
        url.push_str(req.query);
    }
    let url = reqwest::Url::parse(&url).map_err(|_| Refused::BadPath("not a valid URL"))?;
    if !url.as_str().starts_with(up.base()) {
        return Err(Refused::BadPath("leaves the base URL"));
    }

    let mut headers = HeaderMap::new();
    for h in FORWARDED_REQUEST_HEADERS {
        for v in req.headers.get_all(h) {
            headers.append(h.clone(), v.clone());
        }
    }
    let builder = up
        .client
        .request(req.method, url)
        .headers(headers)
        .body(req.body);
    let builder = authorize(builder, &up.cfg.auth, secret, name)?;
    match builder.send().await {
        Ok(resp) => Ok(resp),
        Err(e) => {
            let mut msg = error_chain(&e);
            let url = &up.cfg.base_url;
            if let (Some(host), Some(port)) = (url.host_str(), url.port_or_known_default())
                && let Some(hint) = state.networks.hint_for(host, port).await
            {
                msg = format!("{msg}. {hint}");
            }
            Err(Refused::Upstream(msg))
        }
    }
}

fn authorize(
    builder: reqwest::RequestBuilder,
    auth: &HttpAuth,
    secret: &crate::secrets::Secret,
    name: &str,
) -> Result<reqwest::RequestBuilder, Refused> {
    Ok(match auth {
        HttpAuth::Basic { username, .. } => {
            let user = username
                .as_deref()
                .or(secret.username.as_deref())
                .ok_or_else(|| {
                    Refused::Secrets(format!(
                        "no username for upstream \"{name}\" in the config or the entry"
                    ))
                })?;
            builder.basic_auth(user, Some(secret.value.as_str()))
        }
        HttpAuth::Bearer { .. } => builder.bearer_auth(secret.value.as_str()),
        HttpAuth::Header {
            name: header,
            prefix,
            ..
        } => {
            let mut value = HeaderValue::try_from(format!(
                "{}{}",
                prefix.as_deref().unwrap_or_default(),
                secret.value.as_str()
            ))
            .map_err(|_| Refused::Secrets("the secret is not a valid header value".into()))?;
            value.set_sensitive(true);
            builder.header(header.as_str(), value)
        }
    })
}

/// Paths go to the upstream as they are, so anything an upstream might resolve to a
/// different path than the rules saw is refused.
pub fn check_path(path: &str) -> Result<(), &'static str> {
    if !path.starts_with('/') {
        return Err("must start with /");
    }
    if path.contains('\\')
        || path.contains("//")
        || path
            .bytes()
            .any(|b| b.is_ascii_control() || b == b' ' || b == b'#' || b == b'?')
    {
        return Err("has a backslash, an empty segment or a control character");
    }
    let lower = path.to_ascii_lowercase();
    // An encoded slash is allowed inside a name (some CI servers write branch feature/x as
    // feature%2Fx), but not to make a . or .. segment for an upstream that decodes it.
    if lower
        .split('/')
        .flat_map(|segment| segment.split("%2f"))
        .any(|part| part == "." || part == "..")
    {
        return Err("has a . or .. segment");
    }
    if ["%2e", "%5c", "%00", "%25"]
        .iter()
        .any(|e| lower.contains(e))
    {
        return Err("has an encoded dot, backslash, percent or null");
    }
    Ok(())
}

pub fn describe(peer: &Peer) -> String {
    match (&peer.exe, peer.pid) {
        (Some(exe), Some(pid)) => format!("{exe} (pid {pid})"),
        (None, Some(pid)) => format!("pid {pid}"),
        _ => "unknown process".into(),
    }
}

pub fn error_chain(e: &dyn std::error::Error) -> String {
    let mut msg = e.to_string();
    let mut source = e.source();
    while let Some(s) = source {
        msg.push_str(": ");
        msg.push_str(&s.to_string());
        source = s.source();
    }
    msg
}

/// The `/http/{name}/...` handler.
pub async fn handle(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    Path(params): Path<Vec<(String, String)>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some((_, name)) = params.into_iter().find(|(k, _)| k == "name") else {
        return StatusCode::NOT_FOUND.into_response();
    };
    // The raw path, still percent encoded as the client sent it.
    let prefix = format!("/http/{name}");
    let path = match uri.path().strip_prefix(&prefix) {
        Some("" | "/") => "/",
        Some(p) => p,
        None => return StatusCode::NOT_FOUND.into_response(),
    };
    let req = Request {
        method,
        path,
        query: uri.query().unwrap_or_default(),
        headers,
        body,
    };
    match send(&state, &peer, "http", &name, req).await {
        Ok(resp) => {
            let base = state
                .http
                .get(&name)
                .map(|u| u.base().to_owned())
                .unwrap_or_default();
            to_response(resp, &base, &prefix)
        }
        Err(e) => (e.status(), format!("credgate: {e}\n")).into_response(),
    }
}

fn to_response(resp: reqwest::Response, base: &str, prefix: &str) -> Response {
    let mut builder = Response::builder().status(resp.status());
    for (k, v) in resp.headers() {
        if DROPPED_RESPONSE_HEADERS.contains(k) {
            continue;
        }
        // Redirects into the upstream point back through the proxy.
        if k == header::LOCATION
            && let Some(rest) = v.to_str().ok().and_then(|l| l.strip_prefix(base))
            && let Ok(v) = HeaderValue::try_from(format!("{prefix}{rest}"))
        {
            builder = builder.header(k, v);
            continue;
        }
        builder = builder.header(k, v);
    }
    builder
        .body(Body::from_stream(resp.bytes_stream()))
        .unwrap_or_else(|_| StatusCode::BAD_GATEWAY.into_response())
}

#[cfg(test)]
mod tests {
    use pretty_assertions::assert_eq;

    use super::*;

    #[test]
    fn accepts_plain_paths() {
        for p in [
            "/",
            "/jobs/team/jobs/x/api/json",
            "/2.0/repos/a/b/pulls/12",
            "/a%20b",
            "/jobs/x/",
            "/jobs/team/jobs/feature%2Fx/api/json",
        ] {
            assert_eq!(check_path(p), Ok(()), "{p}");
        }
    }

    #[test]
    fn refuses_paths_that_could_escape_rules() {
        for p in [
            "job/x",
            "/jobs/../manage",
            "/jobs/./x",
            "/jobs/%2e%2e/manage",
            "/jobs/%2E%2E/manage",
            "/jobs/x%2F..%2Fmanage",
            "/jobs/%2F.%2Fy",
            "/a\\b",
            "//evil.example.com/x",
            "/a/%252e%252e/b",
            "/a%00",
            "/a b",
        ] {
            assert!(check_path(p).is_err(), "{p}");
        }
    }
}
