//! Read-only Postgres queries.
//!
//! Every query runs in its own `BEGIN READ ONLY` transaction with `SET LOCAL` limits, on a
//! connection whose session defaults to read-only transactions with timeouts, and is
//! rolled back. The query itself goes through the extended protocol, which takes exactly
//! one statement, wrapped as `SELECT row_to_json(q) FROM (<sql>) q`, where Postgres refuses
//! data modifying statements. The database role should still be read-only: all of this
//! keeps mistakes from happening, a read-only role makes them impossible.
//!
//! Connections are kept for the next query for `keep_idle`, since connecting to a distant
//! database costs seconds. After each query `DISCARD ALL` drops whatever it left in the
//! session (advisory locks, temporary tables, settings, prepared statements), and the
//! transaction, the settings and the query go out together, so a query on an open
//! connection is one round trip.

use std::{
    collections::BTreeMap,
    fmt::Write as _,
    net::IpAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use serde_json::Value;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_postgres::{Client, NoTls, Row, types::Type};

use crate::{
    config::{self, TlsMode},
    network::Networks,
    secrets::{Secrets, Store},
    tls::PgTls,
};

/// Settings of every query transaction unless the config sets them.
const DEFAULT_SETTINGS: &[(&str, &str)] = &[
    ("work_mem", "32MB"),
    ("max_parallel_workers_per_gather", "0"),
];
const REAP_EVERY: Duration = Duration::from_secs(5);

pub struct Db {
    name: String,
    networks: Arc<Networks>,
    pub cfg: config::Database,
    tls: Option<PgTls>,
    permits: Arc<Semaphore>,
    /// Open connections nothing uses, newest last.
    idle: Mutex<Vec<Idle>>,
    /// When each running query started, by id, to tell agents how busy the database is.
    running: Mutex<BTreeMap<u64, Instant>>,
    next_id: AtomicU64,
}

struct Conn {
    client: Client,
    /// The generation of the secrets it was opened with, see [`Store::generation`].
    generation: u64,
}

struct Idle {
    conn: Conn,
    since: Instant,
}

/// A query's hold on one of the connections, until it is cleaned up and put back.
struct Slot {
    db: Arc<Db>,
    id: u64,
    _permit: OwnedSemaphorePermit,
}

impl Drop for Slot {
    fn drop(&mut self) {
        if let Ok(mut running) = self.db.running.lock() {
            running.remove(&self.id);
        }
    }
}

enum Failure {
    /// From the server, the connection is still fine.
    Query(String),
    /// The connection is broken (or timed out).
    Connection(String),
}

impl From<tokio_postgres::Error> for Failure {
    fn from(e: tokio_postgres::Error) -> Self {
        match e.as_db_error() {
            Some(db) if !matches!(db.severity(), "FATAL" | "PANIC") => Self::Query(pg_error(&e)),
            _ => Self::Connection(pg_error(&e)),
        }
    }
}

impl From<Failure> for String {
    fn from(f: Failure) -> Self {
        match f {
            Failure::Query(e) | Failure::Connection(e) => e,
        }
    }
}

#[derive(Debug, serde::Serialize)]
pub struct Rows {
    pub rows: Vec<Value>,
    /// Why rows were cut off, if they were.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub truncated: Option<String>,
}

impl Db {
    pub fn new(name: &str, cfg: config::Database, networks: Arc<Networks>) -> Result<Self, String> {
        let tls = match cfg.tls {
            TlsMode::Require => Some(PgTls::new(crate::tls::client_config(
                cfg.ca_file.as_deref(),
            )?)),
            TlsMode::Disable => None,
        };
        let permits = Arc::new(Semaphore::new(cfg.max_connections));
        Ok(Self {
            name: name.to_owned(),
            networks,
            cfg,
            tls,
            permits,
            idle: Mutex::new(Vec::new()),
            running: Mutex::new(BTreeMap::new()),
            next_id: AtomicU64::new(0),
        })
    }

    pub async fn query(
        self: &Arc<Self>,
        secrets: &Secrets,
        generation: u64,
        sql: &str,
        schema: Option<&str>,
        max_rows: Option<u32>,
    ) -> Result<Rows, String> {
        let sql = statement(sql)?;
        let max_rows = max_rows.map_or(self.cfg.max_rows, |n| n.clamp(1, self.cfg.max_rows));
        let limit = u64::from(max_rows) + 1;
        let wrapped = format!("SELECT row_to_json(q)::text FROM (\n{sql}\n) AS q LIMIT {limit}");
        let raw = self.run(secrets, generation, schema, &wrapped).await?;

        let mut rows = Vec::new();
        let mut bytes = 0usize;
        let mut truncated = None;
        for (i, row) in raw.iter().enumerate() {
            if i >= max_rows as usize {
                truncated = Some(format!("more than {max_rows} rows"));
                break;
            }
            let text: Option<String> = row.try_get(0).map_err(|e| pg_error(&e))?;
            let text = text.unwrap_or_else(|| "null".into());
            bytes += text.len();
            if bytes > self.cfg.max_result_bytes {
                truncated = Some(format!("more than {} bytes", self.cfg.max_result_bytes));
                break;
            }
            rows.push(serde_json::from_str(&text).map_err(|e| e.to_string())?);
        }
        Ok(Rows { rows, truncated })
    }

    pub async fn explain(
        self: &Arc<Self>,
        secrets: &Secrets,
        generation: u64,
        sql: &str,
        schema: Option<&str>,
        analyze: bool,
    ) -> Result<Value, String> {
        let sql = statement(sql)?;
        let options = if analyze {
            "FORMAT JSON, ANALYZE, BUFFERS"
        } else {
            "FORMAT JSON"
        };
        let explain = format!("EXPLAIN ({options}) {sql}");
        let rows = self.run(secrets, generation, schema, &explain).await?;
        let row = rows.first().ok_or("EXPLAIN returned nothing")?;
        row.try_get::<_, Value>(0).map_err(|e| pg_error(&e))
    }

    /// Runs `sql` in a read-only transaction on a free connection (an open one if there
    /// is one, a new one otherwise), within the statement timeout and some.
    async fn run(
        self: &Arc<Self>,
        secrets: &Secrets,
        generation: u64,
        schema: Option<&str>,
        sql: &str,
    ) -> Result<Vec<Row>, String> {
        let slot = self.acquire().await?;
        let settings = self.settings(schema);
        let deadline =
            self.cfg.connect_timeout * 2 + self.cfg.statement_timeout + Duration::from_secs(5);
        tokio::time::timeout(deadline, async {
            if let Some(conn) = self.take_idle(generation) {
                match self
                    .in_transaction(&conn.client, &settings, true, sql)
                    .await
                {
                    // Closed meanwhile (by the server, a tunnel or a NAT): a new connection.
                    Err(Failure::Connection(e)) => {
                        tracing::debug!("db.{}: an open connection failed: {e}", self.name);
                    }
                    result => return self.finish(slot, conn, result),
                }
            }
            let client = self.connect(secrets).await?;
            let conn = Conn { client, generation };
            let result = self
                .in_transaction(&conn.client, &settings, false, sql)
                .await;
            self.finish(slot, conn, result)
        })
        .await
        .map_err(|_| format!("timed out after {}s", deadline.as_secs()))?
    }

    /// Sends `BEGIN READ ONLY`, the settings and the query at once, all answered in one
    /// round trip. If `BEGIN` failed, the query still runs read-only (the session default)
    /// with the session's timeouts, and if the settings failed, it fails.
    async fn in_transaction(
        &self,
        client: &Client,
        settings: &BTreeMap<String, String>,
        reused: bool,
        sql: &str,
    ) -> Result<Vec<Row>, Failure> {
        let keys: Vec<&str> = settings.keys().map(String::as_str).collect();
        let values: Vec<&str> = settings.values().map(String::as_str).collect();
        let begin = async {
            let begin = client.batch_execute("BEGIN READ ONLY");
            if reused {
                // An open connection that doesn't answer is a dead one.
                tokio::time::timeout(self.cfg.connect_timeout, begin)
                    .await
                    .map_err(|_| Failure::Connection("no answer".into()))?
                    .map_err(Failure::from)
            } else {
                begin.await.map_err(Failure::from)
            }
        };
        let set = async {
            client
                .query_typed(
                    "SELECT set_config(k, v, true) FROM unnest($1::text[], $2::text[]) AS s(k, v)",
                    &[(&keys, Type::TEXT_ARRAY), (&values, Type::TEXT_ARRAY)],
                )
                .await
                .map_err(Failure::from)
        };
        let query = async { client.query_typed(sql, &[]).await.map_err(Failure::from) };
        let ((), _, rows) = tokio::try_join!(begin, set, query)?;
        Ok(rows)
    }

    /// Hands the result back, and rolls back, cleans up and keeps the connection in the
    /// background, holding the slot until then.
    fn finish<T>(
        self: &Arc<Self>,
        slot: Slot,
        conn: Conn,
        result: Result<T, Failure>,
    ) -> Result<T, String> {
        if !matches!(result, Err(Failure::Connection(_))) && !conn.client.is_closed() {
            let db = self.clone();
            tokio::spawn(async move {
                let cleanup = async {
                    tokio::try_join!(
                        conn.client.batch_execute("ROLLBACK"),
                        conn.client.batch_execute("DISCARD ALL"),
                    )
                };
                match tokio::time::timeout(db.cfg.connect_timeout, cleanup).await {
                    Ok(Ok(_)) => db.keep(conn),
                    Ok(Err(e)) => tracing::debug!("db.{}: cleaning up failed: {e}", db.name),
                    Err(_) => tracing::debug!("db.{}: cleaning up timed out", db.name),
                }
                drop(slot);
            });
        }
        result.map_err(String::from)
    }

    async fn acquire(self: &Arc<Self>) -> Result<Slot, String> {
        let permit =
            tokio::time::timeout(self.cfg.queue_timeout, self.permits.clone().acquire_owned())
                .await
                .map_err(|_| self.busy())?
                .map_err(|e| e.to_string())?;
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut running) = self.running.lock() {
            running.insert(id, Instant::now());
        }
        Ok(Slot {
            db: self.clone(),
            id,
            _permit: permit,
        })
    }

    fn busy(&self) -> String {
        let mut ages: Vec<u64> = self
            .running
            .lock()
            .map(|r| r.values().map(|t| t.elapsed().as_secs()).collect())
            .unwrap_or_default();
        ages.sort_unstable();
        let ages: Vec<String> = ages.iter().map(|s| format!("{s}s")).collect();
        format!(
            "database \"{name}\" is busy: all {max} of its connections are taken by other queries \
             (running for {ages}, each can take up to {timeout}s). This query was not run. Wait \
             for the other queries to finish, then retry it, and run at most {max} queries on \
             this database at once.",
            name = self.name,
            max = self.cfg.max_connections,
            ages = ages.join(", "),
            timeout = self.cfg.statement_timeout.as_secs(),
        )
    }

    /// The newest open connection of this generation of the secrets, if any.
    fn take_idle(&self, generation: u64) -> Option<Conn> {
        let mut idle = self.idle.lock().ok()?;
        while let Some(i) = idle.pop() {
            if i.conn.generation == generation
                && i.since.elapsed() < self.cfg.keep_idle
                && !i.conn.client.is_closed()
            {
                return Some(i.conn);
            }
        }
        None
    }

    fn keep(&self, conn: Conn) {
        if let Ok(mut idle) = self.idle.lock()
            && idle.len() < self.cfg.max_connections
        {
            idle.push(Idle {
                conn,
                since: Instant::now(),
            });
        }
    }

    /// Closes connections unused for `keep_idle`, and those of secrets since forgotten.
    pub async fn reap(self: Arc<Self>, secrets: Arc<Store>) {
        loop {
            tokio::time::sleep(REAP_EVERY).await;
            let generation = secrets.generation();
            if let Ok(mut idle) = self.idle.lock() {
                idle.retain(|i| {
                    i.conn.generation == generation
                        && i.since.elapsed() < self.cfg.keep_idle
                        && !i.conn.client.is_closed()
                });
            }
        }
    }

    fn settings(&self, schema: Option<&str>) -> BTreeMap<String, String> {
        let mut settings: BTreeMap<String, String> = DEFAULT_SETTINGS
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        settings.extend(
            self.cfg
                .settings
                .iter()
                .map(|(k, v)| (k.clone(), v.clone())),
        );
        if let Some(schema) = schema.or(self.cfg.schema.as_deref()) {
            settings.insert(
                "search_path".into(),
                format!("{}, public", quote_ident(schema)),
            );
        }
        settings.insert("statement_timeout".into(), ms(self.cfg.statement_timeout));
        settings.insert("lock_timeout".into(), ms(self.cfg.lock_timeout));
        settings.insert("transaction_read_only".into(), "on".into());
        settings
    }

    async fn connect(&self, secrets: &Secrets) -> Result<Client, String> {
        let secret = secrets.get(&self.cfg.secret).ok_or("secret not loaded")?;
        let user = self
            .cfg
            .username
            .as_deref()
            .or(secret.username.as_deref())
            .ok_or("no username in the config or the secret's entry")?;
        let timeout = ms(self.cfg.statement_timeout);
        let idle = ms(self.cfg.statement_timeout + Duration::from_secs(5));
        let mut pg = tokio_postgres::Config::new();
        pg.host(&self.cfg.host)
            .port(self.cfg.port)
            .dbname(&self.cfg.dbname)
            .user(user)
            .password(secret.value.as_bytes())
            .application_name("credgate")
            .connect_timeout(self.cfg.connect_timeout)
            // Notices a connection that died while kept open.
            .keepalives_idle(Duration::from_secs(30))
            .keepalives_interval(Duration::from_secs(10))
            .keepalives_retries(3)
            .options(format!(
                "-c default_transaction_read_only=on -c statement_timeout={timeout} -c lock_timeout={} \
                 -c idle_in_transaction_session_timeout={idle}",
                ms(self.cfg.lock_timeout)
            ));
        pg.ssl_mode(if self.tls.is_some() {
            tokio_postgres::config::SslMode::Require
        } else {
            tokio_postgres::config::SslMode::Disable
        });

        // Resolved here rather than by tokio-postgres, which tries every address but only
        // reports the last error: an unroutable IPv6 address would hide why IPv4 failed.
        let mut ips: Vec<IpAddr> = tokio::net::lookup_host((self.cfg.host.as_str(), self.cfg.port))
            .await
            .map_err(|e| format!("can't resolve {}: {e}", self.cfg.host))?
            .map(|a| a.ip())
            .collect();
        ips.sort_by_key(IpAddr::is_ipv6);
        ips.dedup();
        let mut errors = Vec::new();
        let mut failed = Vec::new();
        for ip in ips.iter().copied() {
            // The host name stays for TLS verification, the address is where to connect.
            let mut attempt = pg.clone();
            attempt.hostaddr(ip);
            // The connection task ends when the client is dropped.
            let result = match &self.tls {
                Some(tls) => attempt.connect(tls.clone()).await.map(|(client, conn)| {
                    tokio::spawn(async move { drop(conn.await) });
                    client
                }),
                None => attempt.connect(NoTls).await.map(|(client, conn)| {
                    tokio::spawn(async move { drop(conn.await) });
                    client
                }),
            };
            match result {
                Ok(connected) => return Ok(connected),
                Err(e) => {
                    // Refused by the server (a wrong password) says nothing about the network.
                    if e.as_db_error().is_none() {
                        failed.push(ip);
                    }
                    errors.push(format!("{ip}: {}", pg_error(&e)));
                }
            }
        }
        if errors.is_empty() {
            return Err(format!("{} resolves to no addresses", self.cfg.host));
        }
        let mut msg = errors.join("; ");
        if let Some(hint) = self.networks.hint(&self.cfg.host, &failed) {
            msg = format!("{msg}. {hint}");
        }
        Err(msg)
    }
}

/// A quoted identifier, as Postgres' `quote_ident` makes it.
fn quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn ms(d: Duration) -> String {
    format!("{}ms", d.as_millis())
}

/// One statement without its trailing semicolons.
fn statement(sql: &str) -> Result<&str, String> {
    let mut sql = sql.trim();
    while let Some(s) = sql.strip_suffix(';') {
        sql = s.trim_end();
    }
    if sql.is_empty() {
        Err("empty query".into())
    } else {
        Ok(sql)
    }
}

fn pg_error(e: &tokio_postgres::Error) -> String {
    let Some(db) = e.as_db_error() else {
        return crate::http_proxy::error_chain(e);
    };
    let mut msg = format!("{}: {}", db.severity(), db.message());
    if let Some(detail) = db.detail() {
        let _ = write!(msg, "\nDETAIL: {detail}");
    }
    if let Some(hint) = db.hint() {
        let _ = write!(msg, "\nHINT: {hint}");
    }
    if let Some(tokio_postgres::error::ErrorPosition::Original(pos)) = db.position() {
        let _ = write!(msg, "\nPOSITION: {pos}");
    }
    msg
}

#[cfg(test)]
mod tests {
    use pretty_assertions::assert_eq;

    use super::*;

    #[test]
    fn strips_trailing_semicolons() {
        assert_eq!(statement("select 1;"), Ok("select 1"));
        assert_eq!(statement("  select 1 ; ;\n"), Ok("select 1"));
        assert!(statement(" ; ").is_err());
    }

    #[test]
    fn quotes_identifiers() {
        assert_eq!(quote_ident("shop_desk"), "\"shop_desk\"");
        assert_eq!(quote_ident("a\"b, public"), "\"a\"\"b, public\"");
    }
}
