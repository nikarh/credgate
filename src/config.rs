//! The configuration file, by default `/etc/credgate/config.toml`.
//!
//! The file decides where secrets are sent, so the daemon only reads it when it and every
//! directory above it are owned by root and writable by nobody else (see [`load`]).

use std::{
    collections::BTreeMap,
    fmt,
    net::SocketAddr,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::Duration,
};

use globset::{Glob, GlobBuilder, GlobMatcher};
use reqwest::Url;
use serde::{Deserialize, Deserializer, de};

pub const DEFAULT_PATH: &str = "/etc/credgate/config.toml";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub server: Server,
    #[serde(default)]
    pub secrets: Secrets,
    /// HTTP APIs, by name. The name is part of the proxy path (`/http/<name>/...`) and of the
    /// MCP tool name (`http_<name>`).
    #[serde(default)]
    pub http: BTreeMap<String, HttpUpstream>,
    /// Postgres databases, by name. The MCP tools are `db_<name>_query` and `db_<name>_explain`.
    #[serde(default)]
    pub db: BTreeMap<String, Database>,
    /// Networks that upstreams and databases may be reached through, with what the user has
    /// to do when connecting through them fails (`[[networks]]`).
    #[serde(default)]
    pub networks: Vec<crate::network::Network>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Server {
    /// A loopback address to also listen on, for MCP clients that can't use a unix socket.
    /// The unix socket is always at `/run/user/<uid>/credgate/credgate.sock`.
    pub tcp: Option<SocketAddr>,
    /// How long a confirmation notification waits for an answer before it counts as denied.
    #[serde(default = "defaults::confirm_timeout", deserialize_with = "duration")]
    pub confirm_timeout: Duration,
    /// The JSON lines audit log. Defaults to `audit.jsonl` in the systemd state directory
    /// (`~/.local/state/credgate`). Every event also goes to the journal.
    pub audit_log: Option<PathBuf>,
}

impl Default for Server {
    fn default() -> Self {
        Self {
            tcp: None,
            confirm_timeout: defaults::confirm_timeout(),
            audit_log: None,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Secrets {
    /// Secrets are read from the Secret Service on the first request that needs them, all
    /// at once, and forgotten this long after the last request that used them.
    #[serde(default = "defaults::idle_timeout", deserialize_with = "duration")]
    pub idle_timeout: Duration,
    /// Secret Service entries, by name. Upstreams and databases refer to them by that name.
    #[serde(default)]
    pub entries: BTreeMap<String, SecretEntry>,
}

impl Default for Secrets {
    fn default() -> Self {
        Self {
            idle_timeout: defaults::idle_timeout(),
            entries: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretEntry {
    /// Secret Service attributes that select exactly one item. KeePassXC exposes `Title`,
    /// `UserName`, `URL` and `Uuid`.
    pub attributes: BTreeMap<String, String>,
    /// A value used instead of the Secret Service, for local development only.
    #[cfg(feature = "insecure-dev")]
    pub dev_value: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpUpstream {
    /// Shown to agents in the MCP tool description.
    pub description: Option<String>,
    /// Requests to `/http/<name>/<path>` go to `<base_url>/<path>`. It may have a path prefix,
    /// like `https://forge.example.com/api/v1`, and rule paths are relative to it.
    #[serde(deserialize_with = "url")]
    pub base_url: Url,
    pub auth: HttpAuth,
    /// Refuse everything but GET and HEAD, whatever the rules say. For APIs whose tokens
    /// can't be limited to reading.
    #[serde(default)]
    pub read_only: bool,
    #[serde(default = "defaults::http_timeout", deserialize_with = "duration")]
    pub timeout: Duration,
    /// The most of a response body an MCP tool result shows.
    #[serde(default = "defaults::max_response_bytes")]
    pub max_response_bytes: usize,
    /// PEM CA certificates to trust besides the bundled web roots, for an internal CA. Must
    /// be root owned, like the config; the system bundle
    /// (`/etc/ca-certificates/extracted/tls-ca-bundle.pem` on Arch) is.
    pub ca_file: Option<PathBuf>,
    /// Checked in order, the first match decides. A request no rule matches is denied.
    #[serde(default)]
    pub rules: Vec<Rule>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum HttpAuth {
    /// HTTP basic auth. The username defaults to the `UserName` of the secret's entry.
    Basic {
        secret: String,
        username: Option<String>,
    },
    /// `Authorization: Bearer <secret>`.
    Bearer { secret: String },
    /// Any header, with the secret as its value, after an optional prefix.
    Header {
        name: String,
        secret: String,
        prefix: Option<String>,
    },
}

impl HttpAuth {
    pub fn secret(&self) -> &str {
        match self {
            Self::Basic { secret, .. } | Self::Bearer { secret } | Self::Header { secret, .. } => {
                secret
            }
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// HTTP methods, or `["*"]` for any.
    pub methods: Vec<String>,
    /// Path globs, relative to the base URL. `*` matches within one path segment, `**`
    /// across segments.
    #[serde(deserialize_with = "globs")]
    pub paths: Vec<PathGlob>,
    /// A glob the raw query string has to match as well, like `*ENV=main_prod*`.
    #[serde(default, deserialize_with = "optional_glob")]
    pub query: Option<PathGlob>,
    #[serde(default)]
    pub action: Action,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    #[default]
    Allow,
    /// Ask on the desktop first, with a notification.
    Confirm,
    Deny,
}

impl Rule {
    pub fn matches(&self, method: &str, path: &str, query: &str) -> bool {
        self.methods
            .iter()
            .any(|m| m == "*" || m.eq_ignore_ascii_case(method))
            && self.paths.iter().any(|g| g.matcher.is_match(path))
            && self
                .query
                .as_ref()
                .is_none_or(|g| g.matcher.is_match(query))
    }
}

pub struct PathGlob {
    pub pattern: String,
    matcher: GlobMatcher,
}

impl fmt::Debug for PathGlob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.pattern)
    }
}

impl PathGlob {
    pub fn new(pattern: &str) -> Result<Self, globset::Error> {
        let glob: Glob = GlobBuilder::new(pattern).literal_separator(true).build()?;
        Ok(Self {
            pattern: pattern.to_owned(),
            matcher: glob.compile_matcher(),
        })
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Database {
    /// Shown to agents in the MCP tool descriptions.
    pub description: Option<String>,
    pub host: String,
    #[serde(default = "defaults::pg_port")]
    pub port: u16,
    pub dbname: String,
    /// Defaults to the `UserName` of the secret's entry.
    pub username: Option<String>,
    /// The entry with the password.
    pub secret: String,
    #[serde(default)]
    pub tls: TlsMode,
    /// PEM CA certificates to trust besides the bundled web roots, like the database bundle.
    /// Must be root owned, like the config.
    pub ca_file: Option<PathBuf>,
    #[serde(default = "defaults::connect_timeout", deserialize_with = "duration")]
    pub connect_timeout: Duration,
    #[serde(default = "defaults::statement_timeout", deserialize_with = "duration")]
    pub statement_timeout: Duration,
    #[serde(default = "defaults::lock_timeout", deserialize_with = "duration")]
    pub lock_timeout: Duration,
    /// The most rows a query returns, the rest is cut off.
    #[serde(default = "defaults::max_rows")]
    pub max_rows: u32,
    /// The most bytes of JSON a query returns, the rest is cut off.
    #[serde(default = "defaults::max_result_bytes")]
    pub max_result_bytes: usize,
    /// The most connections (and so queries) open at once to this database. Further queries
    /// wait for one to finish, up to `queue_timeout`.
    #[serde(default = "defaults::max_connections")]
    pub max_connections: usize,
    /// How long a query waits for one of `max_connections` to be free. Then it fails, telling
    /// the agent that the database is busy.
    #[serde(default = "defaults::queue_timeout", deserialize_with = "duration")]
    pub queue_timeout: Duration,
    /// How long an unused connection stays open for the next query. Connecting costs several
    /// round trips (TLS, authentication), which add up on a distant database.
    #[serde(default = "defaults::keep_idle", deserialize_with = "duration")]
    pub keep_idle: Duration,
    /// The schema queries run in (their `search_path` is it, then `public`), unless a tool
    /// call names another. Without it, the role's default `search_path` applies.
    pub schema: Option<String>,
    /// More settings for every query transaction (`SET LOCAL`), on top of the defaults
    /// (`work_mem = 32MB`, `max_parallel_workers_per_gather = 0`).
    #[serde(default)]
    pub settings: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsMode {
    /// TLS with a verified certificate and host name.
    #[default]
    Require,
    /// Plain TCP, only allowed to loopback hosts (like a local SSH tunnel).
    Disable,
}

mod defaults {
    use std::time::Duration;

    pub fn confirm_timeout() -> Duration {
        Duration::from_secs(60)
    }
    pub fn idle_timeout() -> Duration {
        Duration::from_mins(30)
    }
    pub fn http_timeout() -> Duration {
        Duration::from_secs(60)
    }
    pub fn max_response_bytes() -> usize {
        256 * 1024
    }
    pub fn pg_port() -> u16 {
        5432
    }
    pub fn connect_timeout() -> Duration {
        Duration::from_secs(10)
    }
    pub fn statement_timeout() -> Duration {
        Duration::from_secs(30)
    }
    pub fn lock_timeout() -> Duration {
        Duration::from_secs(2)
    }
    pub fn max_rows() -> u32 {
        500
    }
    pub fn max_result_bytes() -> usize {
        512 * 1024
    }
    pub fn max_connections() -> usize {
        2
    }
    pub fn queue_timeout() -> Duration {
        Duration::from_secs(10)
    }
    pub fn keep_idle() -> Duration {
        Duration::from_mins(10)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("can't read {path}: {source}")]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("{path}: {source}")]
    Parse {
        path: PathBuf,
        source: Box<toml::de::Error>,
    },
    #[error("{0}")]
    Invalid(String),
    #[error("{path} must be owned by root and writable by nobody else ({reason})")]
    NotRootOwned { path: PathBuf, reason: String },
}

/// Reads and validates the config. With `require_root_owned`, refuses a file that anyone
/// but root could have written: whoever writes it decides where the secrets go.
pub fn load(path: &Path, require_root_owned: bool) -> Result<Config, Error> {
    if require_root_owned {
        check_root_owned(path)?;
    }
    let text = std::fs::read_to_string(path).map_err(|source| Error::Read {
        path: path.to_owned(),
        source,
    })?;
    let config = parse(&text).map_err(|e| match e {
        ParseError::Toml(source) => Error::Parse {
            path: path.to_owned(),
            source: Box::new(source),
        },
        ParseError::Invalid(msg) => Error::Invalid(format!("{}: {msg}", path.display())),
    })?;
    if require_root_owned {
        let ca_files = config
            .db
            .values()
            .map(|d| &d.ca_file)
            .chain(config.http.values().map(|u| &u.ca_file));
        for ca in ca_files.flatten() {
            check_root_owned(ca)?;
        }
    }
    Ok(config)
}

#[derive(Debug)]
pub enum ParseError {
    Toml(toml::de::Error),
    Invalid(String),
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Toml(e) => e.fmt(f),
            Self::Invalid(msg) => f.write_str(msg),
        }
    }
}

pub fn parse(text: &str) -> Result<Config, ParseError> {
    let config: Config = toml::from_str(text).map_err(ParseError::Toml)?;
    config.validate().map_err(ParseError::Invalid)?;
    Ok(config)
}

impl Config {
    fn validate(&self) -> Result<(), String> {
        if let Some(tcp) = self.server.tcp
            && !tcp.ip().is_loopback()
        {
            return Err(format!("server.tcp: {tcp} is not a loopback address"));
        }
        for (name, entry) in &self.secrets.entries {
            if entry.attributes.is_empty() {
                return Err(format!(
                    "secrets.entries.{name}: needs at least one attribute"
                ));
            }
        }
        let secret = |owner: &str, name: &str| {
            if self.secrets.entries.contains_key(name) {
                Ok(())
            } else {
                Err(format!(
                    "{owner}: no secret named \"{name}\" in secrets.entries"
                ))
            }
        };
        for (name, up) in &self.http {
            check_name("http", name)?;
            let owner = format!("http.{name}");
            secret(&owner, up.auth.secret())?;
            match up.base_url.scheme() {
                "https" => {}
                "http" if is_loopback_host(up.base_url.host_str().unwrap_or_default()) => {}
                _ => {
                    return Err(format!(
                        "{owner}.base_url: must be https (or http to a loopback host)"
                    ));
                }
            }
            if up.base_url.query().is_some() || up.base_url.fragment().is_some() {
                return Err(format!("{owner}.base_url: can't have a query or fragment"));
            }
            if !up.base_url.username().is_empty() || up.base_url.password().is_some() {
                return Err(format!(
                    "{owner}.base_url: credentials go in auth, not the URL"
                ));
            }
            if let HttpAuth::Header { name: header, .. } = &up.auth {
                http::HeaderName::from_bytes(header.as_bytes())
                    .map_err(|_| format!("{owner}.auth.name: \"{header}\" is not a header name"))?;
            }
            for (i, rule) in up.rules.iter().enumerate() {
                if rule.methods.is_empty() || rule.paths.is_empty() {
                    return Err(format!("{owner}.rules[{i}]: needs methods and paths"));
                }
                for m in &rule.methods {
                    if m != "*" && http::Method::from_bytes(m.as_bytes()).is_err() {
                        return Err(format!("{owner}.rules[{i}]: \"{m}\" is not an HTTP method"));
                    }
                }
                if let Some(p) = rule.paths.iter().find(|p| !p.pattern.starts_with('/')) {
                    return Err(format!(
                        "{owner}.rules[{i}]: path \"{}\" must start with /",
                        p.pattern
                    ));
                }
            }
        }
        for (name, db) in &self.db {
            check_name("db", name)?;
            let owner = format!("db.{name}");
            secret(&owner, &db.secret)?;
            if db.tls == TlsMode::Disable && !is_loopback_host(&db.host) {
                return Err(format!(
                    "{owner}: tls = \"disable\" is only allowed to loopback hosts"
                ));
            }
            if db.max_rows == 0 || db.max_connections == 0 || db.max_result_bytes == 0 {
                return Err(format!(
                    "{owner}: max_rows, max_connections and max_result_bytes must be positive"
                ));
            }
            for key in db.settings.keys() {
                if !key
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '.')
                {
                    return Err(format!("{owner}.settings: \"{key}\" is not a setting name"));
                }
            }
        }
        Ok(())
    }
}

/// Names end up in URL paths and MCP tool names (`^[a-zA-Z0-9_-]{1,64}$`).
fn check_name(section: &str, name: &str) -> Result<(), String> {
    let ok = !name.is_empty()
        && name.len() <= 48
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-');
    if ok {
        Ok(())
    } else {
        Err(format!(
            "{section}.{name}: names are lowercase letters, digits, _ and -"
        ))
    }
}

pub fn is_loopback_host(host: &str) -> bool {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

fn check_root_owned(path: &Path) -> Result<(), Error> {
    let fail = |path: &Path, reason: String| Error::NotRootOwned {
        path: path.to_owned(),
        reason,
    };
    let canonical = path.canonicalize().map_err(|e| fail(path, e.to_string()))?;
    // The path as given and where it leads: whoever can write a directory on either can
    // swap the file.
    for p in path.ancestors().chain(canonical.ancestors()) {
        if p.as_os_str().is_empty() {
            continue;
        }
        let meta = std::fs::symlink_metadata(p).map_err(|e| fail(p, e.to_string()))?;
        if meta.uid() != 0 {
            return Err(fail(p, format!("owned by uid {}", meta.uid())));
        }
        // A sticky directory (like /tmp) still lets anyone add files to it.
        if meta.mode() & 0o022 != 0 && !meta.file_type().is_symlink() {
            return Err(fail(p, format!("mode {:o}", meta.mode() & 0o7777)));
        }
    }
    Ok(())
}

/// Durations like `500ms`, `30s`, `5m`, `1h`.
fn duration<'de, D: Deserializer<'de>>(d: D) -> Result<Duration, D::Error> {
    let s = String::deserialize(d)?;
    parse_duration(&s)
        .ok_or_else(|| de::Error::custom(format!("\"{s}\" is not a duration like 30s, 5m or 1h")))
}

pub fn parse_duration(s: &str) -> Option<Duration> {
    let s = s.trim();
    let split = s.find(|c: char| !c.is_ascii_digit())?;
    let (num, unit) = s.split_at(split);
    let n: u64 = num.parse().ok()?;
    match unit.trim() {
        "ms" => Some(Duration::from_millis(n)),
        "s" => Some(Duration::from_secs(n)),
        "m" => Some(Duration::from_secs(n.checked_mul(60)?)),
        "h" => Some(Duration::from_secs(n.checked_mul(3600)?)),
        _ => None,
    }
}

fn url<'de, D: Deserializer<'de>>(d: D) -> Result<Url, D::Error> {
    let s = String::deserialize(d)?;
    Url::parse(&s).map_err(|e| de::Error::custom(format!("\"{s}\": {e}")))
}

fn globs<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<PathGlob>, D::Error> {
    Vec::<String>::deserialize(d)?
        .iter()
        .map(|p| PathGlob::new(p).map_err(de::Error::custom))
        .collect()
}

fn optional_glob<'de, D: Deserializer<'de>>(d: D) -> Result<Option<PathGlob>, D::Error> {
    Option::<String>::deserialize(d)?
        .map(|p| PathGlob::new(&p).map_err(de::Error::custom))
        .transpose()
}

#[cfg(test)]
mod tests {
    use pretty_assertions::assert_eq;

    use super::*;

    const READONLY: &str = include_str!("../dist/examples/readonly.toml");
    const DEV: &str = include_str!("../dist/examples/dev.toml");

    fn action(config: &Config, upstream: &str, method: &str, path: &str) -> Option<Action> {
        let up = &config.http[upstream];
        if up.read_only && method != "GET" && method != "HEAD" {
            return Some(Action::Deny);
        }
        up.rules
            .iter()
            .find(|r| r.matches(method, path, ""))
            .map(|r| r.action)
    }

    #[test]
    fn readonly_example_writes_nothing() {
        let config = parse(READONLY).unwrap();
        assert_eq!(
            config.http.keys().collect::<Vec<_>>(),
            ["ci", "forge"]
        );
        assert_eq!(
            config.db.keys().collect::<Vec<_>>(),
            ["dev", "prod", "stage"]
        );
        assert_eq!(config.secrets.idle_timeout, Duration::from_mins(30));
        assert!(config.http.values().all(|u| u.read_only));
        assert_eq!(
            action(&config, "ci", "GET", "/jobs/team/api/json"),
            Some(Action::Allow)
        );
    }

    #[test]
    fn dev_example_writes_to_ci_and_forge_but_not_production() {
        let config = parse(DEV).unwrap();
        assert_eq!(
            config.db.keys().collect::<Vec<_>>(),
            ["dev", "prod", "stage"]
        );
        assert!(config.http.values().all(|u| !u.read_only));
        let cases = [
            (
                "ci",
                "POST",
                "/jobs/team/jobs/app/jobs/PR-12/build-with-parameters",
                Some(Action::Allow),
            ),
            (
                "ci",
                "POST",
                "/jobs/team/jobs/release_jobs/jobs/shop/build-with-parameters",
                Some(Action::Deny),
            ),
            (
                "ci",
                "POST",
                "/jobs/team/jobs/release_jobs/jobs/shop/build",
                Some(Action::Deny),
            ),
            ("ci", "POST", "/admin/script", None),
            (
                "forge",
                "POST",
                "/repos/example_team/shop-app/pulls",
                Some(Action::Allow),
            ),
            (
                "forge",
                "PUT",
                "/repos/example_team/shop-app/pulls/115",
                Some(Action::Allow),
            ),
            (
                "forge",
                "POST",
                "/repos/example_team/shop-app/pulls/115/merge",
                Some(Action::Confirm),
            ),
            (
                "forge",
                "DELETE",
                "/repos/example_team/shop-app/pulls/115",
                None,
            ),
            (
                "forge",
                "POST",
                "/repos/example_team/shop-app/pulls/115/decline",
                None,
            ),
            (
                "forge",
                "POST",
                "/repos/other/x/pulls",
                None,
            ),
        ];
        for (upstream, method, path, expected) in cases {
            assert_eq!(
                action(&config, upstream, method, path),
                expected,
                "{method} {upstream} {path}"
            );
        }
    }

    #[test]
    fn empty_config_parses() {
        let config = parse("").unwrap();
        assert!(config.http.is_empty() && config.db.is_empty());
    }

    #[test]
    fn rules_match_methods_paths_and_queries() {
        let rule = Rule {
            methods: vec!["POST".into()],
            paths: vec![PathGlob::new("/jobs/*/build*").unwrap()],
            query: Some(PathGlob::new("*ENV=prod*").unwrap()),
            action: Action::Confirm,
        };
        assert!(rule.matches("post", "/jobs/deploy/build-with-parameters", "a=1&ENV=prod"));
        assert!(!rule.matches("GET", "/jobs/deploy/build-with-parameters", "ENV=prod"));
        assert!(!rule.matches("POST", "/jobs/a/jobs/b/build", "ENV=prod"));
        assert!(!rule.matches("POST", "/jobs/deploy/build", "ENV=stage"));

        let any = Rule {
            methods: vec!["*".into()],
            paths: vec![PathGlob::new("/**").unwrap()],
            query: None,
            action: Action::Allow,
        };
        assert!(any.matches("DELETE", "/a/b/c", ""));
    }

    #[test]
    fn rejects_unknown_secrets() {
        let err = parse(
            r#"
            [db.prod]
            host = "db.example.com"
            dbname = "app"
            secret = "missing"
            "#,
        )
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            "db.prod: no secret named \"missing\" in secrets.entries"
        );
    }

    #[test]
    fn rejects_plain_http_and_tcp_off_loopback() {
        let err = parse(
            r#"
            [secrets.entries.t]
            attributes = { Title = "t" }
            [http.api]
            base_url = "http://example.com"
            auth = { type = "bearer", secret = "t" }
            "#,
        )
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            "http.api.base_url: must be https (or http to a loopback host)"
        );

        let err = parse("[server]\ntcp = \"0.0.0.0:7341\"").unwrap_err();
        assert_eq!(
            err.to_string(),
            "server.tcp: 0.0.0.0:7341 is not a loopback address"
        );
    }

    #[test]
    fn rejects_bad_names() {
        let err = parse(
            r#"
            [secrets.entries.t]
            attributes = { Title = "t" }
            [db."Prod DB"]
            host = "localhost"
            dbname = "app"
            secret = "t"
            "#,
        )
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            "db.Prod DB: names are lowercase letters, digits, _ and -"
        );
    }

    #[test]
    fn parses_durations() {
        assert_eq!(parse_duration("500ms"), Some(Duration::from_millis(500)));
        assert_eq!(parse_duration("30s"), Some(Duration::from_secs(30)));
        assert_eq!(parse_duration("5m"), Some(Duration::from_mins(5)));
        assert_eq!(parse_duration("2h"), Some(Duration::from_hours(2)));
        assert_eq!(parse_duration("2d"), None);
        assert_eq!(parse_duration("s"), None);
    }

    #[test]
    fn loopback_hosts() {
        assert!(is_loopback_host("localhost"));
        assert!(is_loopback_host("127.0.0.1"));
        assert!(is_loopback_host("[::1]"));
        assert!(!is_loopback_host("db.example.com"));
    }

    #[test]
    fn user_owned_files_are_refused() {
        let err = check_root_owned(Path::new(env!("CARGO_MANIFEST_DIR"))).unwrap_err();
        assert!(matches!(err, Error::NotRootOwned { .. }), "{err}");
        check_root_owned(Path::new("/etc/passwd")).unwrap();
    }
}
