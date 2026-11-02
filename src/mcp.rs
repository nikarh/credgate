//! MCP over streamable HTTP, stateless: every JSON-RPC request gets a plain JSON response.
//!
//! The tools are one per HTTP upstream (`http_<name>`) and two per database
//! (`db_<name>_query`, `db_<name>_explain`), so MCP client permissions can tell prod from
//! stage, and read-only tools say so (`readOnlyHint`).

use std::{fmt::Write as _, sync::Arc, time::Instant};

use axum::{
    Json,
    body::Bytes,
    extract::{ConnectInfo, State},
    http::{HeaderMap, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use futures_util::StreamExt;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{audit::Event, http_proxy, peer::Peer, server::AppState};

const PROTOCOL_VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

const INSTRUCTIONS: &str = "credgate runs requests with credentials the agent never sees. \
HTTP tools only allow what the user's rules allow, some requests wait for the user to confirm \
on the desktop. Database tools run one read-only statement with timeouts and a row limit; \
query information_schema or pg_catalog to explore the schema.";

#[derive(Deserialize)]
struct RpcRequest {
    #[serde(default)]
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

pub async fn handle(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let json_body = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(';')
                .next()
                .is_some_and(|t| t.trim().eq_ignore_ascii_case("application/json"))
        });
    if !json_body {
        return (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "expected application/json",
        )
            .into_response();
    }
    let req: RpcRequest = match serde_json::from_slice(&body) {
        Ok(req) => req,
        Err(e) => {
            return Json(error(&Value::Null, -32700, &format!("parse error: {e}"))).into_response();
        }
    };
    let Some(id) = req.id else {
        // A notification (like notifications/initialized) gets no response.
        return StatusCode::ACCEPTED.into_response();
    };
    let result = match req.method.as_str() {
        "initialize" => Ok(initialize(&req.params)),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({ "tools": tools(&state) })),
        "tools/call" => Ok(call(&state, &peer, &req.params).await),
        _ => Err((-32601, format!("method not found: {}", req.method))),
    };
    match result {
        Ok(result) => Json(json!({ "jsonrpc": "2.0", "id": id, "result": result })).into_response(),
        Err((code, msg)) => Json(error(&id, code, &msg)).into_response(),
    }
}

pub async fn not_allowed() -> StatusCode {
    StatusCode::METHOD_NOT_ALLOWED
}

fn error(id: &Value, code: i32, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

fn initialize(params: &Value) -> Value {
    let requested = params
        .get("protocolVersion")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let version = PROTOCOL_VERSIONS
        .iter()
        .find(|v| **v == requested)
        .or(PROTOCOL_VERSIONS.first())
        .copied()
        .unwrap_or_default();
    json!({
        "protocolVersion": version,
        "capabilities": { "tools": { "listChanged": false } },
        "serverInfo": { "name": "credgate", "version": env!("CARGO_PKG_VERSION") },
        "instructions": INSTRUCTIONS,
    })
}

fn tools(state: &AppState) -> Vec<Value> {
    let mut tools = http_tools(state);
    tools.extend(db_tools(state));
    tools
}

fn http_tools(state: &AppState) -> Vec<Value> {
    let mut tools = Vec::new();
    for (name, up) in &state.http {
        let cfg = &up.cfg;
        let mut description = format!(
            "HTTP request to {} ({name}) with its credentials.",
            cfg.base_url
        );
        if let Some(d) = &cfg.description {
            description = format!("{d}\n\n{description}");
        }
        description.push_str(" Paths are relative to that URL. Allowed:");
        for rule in &cfg.rules {
            let paths: Vec<&str> = rule.paths.iter().map(|p| p.pattern.as_str()).collect();
            let query = rule
                .query
                .as_ref()
                .map(|q| format!(" query {}", q.pattern))
                .unwrap_or_default();
            description.push_str(
                &format!(
                    "\n- {} {}{query}: {:?}",
                    rule.methods.join(","),
                    paths.join(" "),
                    rule.action
                )
                .to_lowercase(),
            );
        }
        if cfg.read_only {
            description.push_str("\nRead-only: only GET and HEAD.");
        }
        tools.push(json!({
            "name": format!("http_{name}"),
            "title": format!("{name} API"),
            "description": description,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "method": { "type": "string", "description": "HTTP method", "default": "GET" },
                    "path": { "type": "string", "description": "Path relative to the base URL, starting with /, with an optional ?query" },
                    "body": { "type": "string", "description": "Request body" },
                    "content_type": { "type": "string", "description": "Content-Type of the body, default application/json" },
                    "accept": { "type": "string", "description": "Accept header" },
                },
                "required": ["path"],
                "additionalProperties": false,
            },
            "annotations": {
                "readOnlyHint": cfg.read_only,
                "destructiveHint": !cfg.read_only,
                "idempotentHint": cfg.read_only,
                "openWorldHint": true,
            },
        }));
    }
    tools
}

fn db_tools(state: &AppState) -> Vec<Value> {
    let mut tools = Vec::new();
    for (name, db) in &state.dbs {
        let cfg = &db.cfg;
        let about = cfg
            .description
            .as_ref()
            .map(|d| format!("{d}\n\n"))
            .unwrap_or_default();
        let schema = match &cfg.schema {
            Some(s) => format!(
                " Tables are looked up in schema {s} (then public) unless the schema argument names another."
            ),
            None => " The schema argument sets the schema tables are looked up in (then public)."
                .to_owned(),
        };
        let limits = format!(
            "Read-only transaction, statement timeout {}s, at most {} rows.{schema}",
            cfg.statement_timeout.as_secs(),
            cfg.max_rows
        );
        let schema_arg = json!({ "type": "string", "description": "Schema to look up tables in (the search_path, then public)" });
        let read_only = json!({ "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false });
        tools.push(json!({
            "name": format!("db_{name}_query"),
            "title": format!("Query {name}"),
            "description": format!("{about}Runs one SQL query (SELECT, VALUES or WITH ... SELECT) on the {name} Postgres database and returns the rows as JSON objects. {limits}"),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sql": { "type": "string", "description": "One SQL query" },
                    "schema": schema_arg,
                    "max_rows": { "type": "integer", "minimum": 1, "maximum": cfg.max_rows, "description": "Return at most this many rows" },
                },
                "required": ["sql"],
                "additionalProperties": false,
            },
            "annotations": read_only,
        }));
        tools.push(json!({
            "name": format!("db_{name}_explain"),
            "title": format!("Explain on {name}"),
            "description": format!("{about}EXPLAIN (FORMAT JSON) of one SQL statement on the {name} Postgres database. With analyze it runs the statement too, inside a read-only transaction. {limits}"),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sql": { "type": "string" },
                    "schema": schema_arg,
                    "analyze": { "type": "boolean", "default": false },
                },
                "required": ["sql"],
                "additionalProperties": false,
            },
            "annotations": read_only,
        }));
    }
    tools
}

#[derive(Deserialize)]
struct CallParams {
    name: String,
    #[serde(default)]
    arguments: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HttpArgs {
    #[serde(default)]
    method: Option<String>,
    path: String,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    content_type: Option<String>,
    #[serde(default)]
    accept: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct QueryArgs {
    sql: String,
    #[serde(default)]
    schema: Option<String>,
    #[serde(default)]
    max_rows: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExplainArgs {
    sql: String,
    #[serde(default)]
    schema: Option<String>,
    #[serde(default)]
    analyze: bool,
}

async fn call(state: &AppState, peer: &Peer, params: &Value) -> Value {
    let result = match serde_json::from_value::<CallParams>(params.clone()) {
        Ok(p) => call_tool(state, peer, &p.name, p.arguments).await,
        Err(e) => Err(format!("bad tools/call params: {e}")),
    };
    match result {
        Ok(text) => json!({ "content": [{ "type": "text", "text": text }], "isError": false }),
        Err(text) => json!({ "content": [{ "type": "text", "text": text }], "isError": true }),
    }
}

async fn call_tool(
    state: &AppState,
    peer: &Peer,
    tool: &str,
    args: Value,
) -> Result<String, String> {
    if let Some(name) = tool.strip_prefix("http_")
        && state.http.contains_key(name)
    {
        let args: HttpArgs =
            serde_json::from_value(args).map_err(|e| format!("bad arguments: {e}"))?;
        return call_http(state, peer, name, args).await;
    }
    if let Some(rest) = tool.strip_prefix("db_") {
        if let Some(name) = rest.strip_suffix("_query")
            && state.dbs.contains_key(name)
        {
            let args: QueryArgs =
                serde_json::from_value(args).map_err(|e| format!("bad arguments: {e}"))?;
            return call_db(
                state,
                peer,
                name,
                "db_query",
                &args.sql,
                async |db, secrets, generation| {
                    let rows = db
                        .query(
                            secrets,
                            generation,
                            &args.sql,
                            args.schema.as_deref(),
                            args.max_rows,
                        )
                        .await?;
                    let n = rows.rows.len();
                    Ok((
                        serde_json::to_string(&rows).map_err(|e| e.to_string())?,
                        Some(n),
                    ))
                },
            )
            .await;
        }
        if let Some(name) = rest.strip_suffix("_explain")
            && state.dbs.contains_key(name)
        {
            let args: ExplainArgs =
                serde_json::from_value(args).map_err(|e| format!("bad arguments: {e}"))?;
            return call_db(
                state,
                peer,
                name,
                "db_explain",
                &args.sql,
                async |db, secrets, generation| {
                    let plan = db
                        .explain(
                            secrets,
                            generation,
                            &args.sql,
                            args.schema.as_deref(),
                            args.analyze,
                        )
                        .await?;
                    Ok((
                        serde_json::to_string(&plan).map_err(|e| e.to_string())?,
                        None,
                    ))
                },
            )
            .await;
        }
    }
    Err(format!("unknown tool {tool}"))
}

async fn call_db(
    state: &AppState,
    peer: &Peer,
    name: &str,
    event: &'static str,
    sql: &str,
    f: impl AsyncFnOnce(
        &Arc<crate::db::Db>,
        &crate::secrets::Secrets,
        u64,
    ) -> Result<(String, Option<usize>), String>,
) -> Result<String, String> {
    let started = Instant::now();
    let mut ev = Event::new(event, peer, "mcp");
    ev.target = Some(name.to_owned());
    ev.sql = Some(sql.to_owned());
    let result = async {
        let db = state.dbs.get(name).ok_or("no such database")?;
        let secrets = state.secrets.get().await.map_err(|e| e.to_string())?;
        f(db, &secrets, state.secrets.generation()).await
    }
    .await;
    ev.duration_ms = u64::try_from(started.elapsed().as_millis()).ok();
    match &result {
        Ok((_, rows)) => ev.rows = *rows,
        Err(e) => ev.error = Some(e.clone()),
    }
    state.audit.log(ev);
    result.map(|(text, _)| text)
}

async fn call_http(
    state: &AppState,
    peer: &Peer,
    name: &str,
    args: HttpArgs,
) -> Result<String, String> {
    let method = Method::from_bytes(
        args.method
            .as_deref()
            .unwrap_or("GET")
            .to_ascii_uppercase()
            .as_bytes(),
    )
    .map_err(|_| "bad method".to_owned())?;
    let (path, query) = args.path.split_once('?').unwrap_or((&args.path, ""));
    let mut headers = HeaderMap::new();
    if args.body.is_some() {
        let ct = args.content_type.as_deref().unwrap_or("application/json");
        headers.insert(
            header::CONTENT_TYPE,
            ct.parse().map_err(|_| "bad content_type".to_owned())?,
        );
    }
    if let Some(accept) = &args.accept {
        headers.insert(
            header::ACCEPT,
            accept.parse().map_err(|_| "bad accept".to_owned())?,
        );
    }
    let req = http_proxy::Request {
        method,
        path,
        query,
        headers,
        body: Bytes::from(args.body.unwrap_or_default()),
    };
    let resp = http_proxy::send(state, peer, "mcp", name, req)
        .await
        .map_err(|e| e.to_string())?;
    let limit = state.http.get(name).map_or(0, |u| u.cfg.max_response_bytes);

    let mut out = format!("HTTP {}\n", resp.status());
    for (k, v) in resp.headers() {
        let k = k.as_str();
        if k == "content-type" || k == "location" || k == "retry-after" || k.starts_with("x-") {
            let _ = writeln!(out, "{k}: {}", v.to_str().unwrap_or("<binary>"));
        }
    }
    out.push('\n');
    let mut body = Vec::new();
    let mut cut = false;
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| http_proxy::error_chain(&e))?;
        let room = limit.saturating_sub(body.len());
        if chunk.len() > room {
            body.extend_from_slice(chunk.get(..room).unwrap_or_default());
            cut = true;
            break;
        }
        body.extend_from_slice(&chunk);
    }
    out.push_str(&String::from_utf8_lossy(&body));
    if cut {
        let _ = write!(out, "\n\n[credgate: response cut off at {limit} bytes]");
    }
    Ok(out)
}
