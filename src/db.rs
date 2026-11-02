//! Read-only Postgres queries.
//!
//! Every query gets a fresh connection whose session defaults to read-only transactions
//! with timeouts, and runs inside `BEGIN READ ONLY` with `SET LOCAL` limits, then is rolled
//! back. A fresh connection means nothing a query does to its session (advisory locks,
//! settings) outlives it. The query itself goes through the extended protocol, which takes
//! exactly one statement, wrapped as `SELECT row_to_json(q) FROM (<sql>) q`, where Postgres
//! refuses data modifying statements. The database role should still be read-only: all of
//! this keeps mistakes from happening, a read-only role makes them impossible.

use std::{collections::BTreeMap, fmt::Write as _, time::Duration};

use serde_json::Value;
use tokio::sync::Semaphore;
use tokio_postgres::{Client, NoTls, types::ToSql};

use crate::{
    config::{self, TlsMode},
    secrets::Secrets,
    tls::PgTls,
};

/// Settings of every query transaction unless the config sets them.
const DEFAULT_SETTINGS: &[(&str, &str)] = &[
    ("work_mem", "32MB"),
    ("max_parallel_workers_per_gather", "0"),
];

pub struct Db {
    pub cfg: config::Database,
    tls: Option<PgTls>,
    permits: Semaphore,
}

#[derive(Debug, serde::Serialize)]
pub struct Rows {
    pub rows: Vec<Value>,
    /// Why rows were cut off, if they were.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub truncated: Option<String>,
}

impl Db {
    pub fn new(cfg: config::Database) -> Result<Self, String> {
        let tls = match cfg.tls {
            TlsMode::Require => Some(PgTls::new(crate::tls::client_config(
                cfg.ca_file.as_deref(),
            )?)),
            TlsMode::Disable => None,
        };
        let permits = Semaphore::new(cfg.max_connections);
        Ok(Self { cfg, tls, permits })
    }

    pub async fn query(
        &self,
        secrets: &Secrets,
        sql: &str,
        max_rows: Option<u32>,
    ) -> Result<Rows, String> {
        let sql = statement(sql)?;
        let max_rows = max_rows.map_or(self.cfg.max_rows, |n| n.clamp(1, self.cfg.max_rows));
        self.run(secrets, async |client: &mut Client| {
            let tx = self.begin(client).await?;
            let wrapped = format!("SELECT row_to_json(q)::text FROM (\n{sql}\n) AS q");
            let stmt = tx.prepare(&wrapped).await.map_err(|e| pg_error(&e))?;
            let params: &[&(dyn ToSql + Sync)] = &[];
            let portal = tx.bind(&stmt, params).await.map_err(|e| pg_error(&e))?;
            let limit = i32::try_from(max_rows.saturating_add(1)).unwrap_or(i32::MAX);
            let raw = tx
                .query_portal(&portal, limit)
                .await
                .map_err(|e| pg_error(&e))?;
            let _ = tx.rollback().await;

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
        })
        .await
    }

    pub async fn explain(
        &self,
        secrets: &Secrets,
        sql: &str,
        analyze: bool,
    ) -> Result<Value, String> {
        let sql = statement(sql)?;
        self.run(secrets, async |client: &mut Client| {
            let tx = self.begin(client).await?;
            let options = if analyze {
                "FORMAT JSON, ANALYZE, BUFFERS"
            } else {
                "FORMAT JSON"
            };
            let rows = tx
                .query(&format!("EXPLAIN ({options}) {sql}"), &[])
                .await
                .map_err(|e| pg_error(&e))?;
            let _ = tx.rollback().await;
            let row = rows.first().ok_or("EXPLAIN returned nothing")?;
            row.try_get::<_, Value>(0).map_err(|e| pg_error(&e))
        })
        .await
    }

    async fn begin<'c>(
        &self,
        client: &'c mut Client,
    ) -> Result<tokio_postgres::Transaction<'c>, String> {
        let tx = client
            .build_transaction()
            .read_only(true)
            .start()
            .await
            .map_err(|e| pg_error(&e))?;
        for (k, v) in self.settings() {
            tx.execute("SELECT set_config($1, $2, true)", &[&k, &v])
                .await
                .map_err(|e| pg_error(&e))?;
        }
        Ok(tx)
    }

    fn settings(&self) -> BTreeMap<String, String> {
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
        settings.insert("statement_timeout".into(), ms(self.cfg.statement_timeout));
        settings.insert("lock_timeout".into(), ms(self.cfg.lock_timeout));
        settings.insert("transaction_read_only".into(), "on".into());
        settings
    }

    /// Connects, runs `f` and disconnects, all within the statement timeout and some.
    async fn run<T>(
        &self,
        secrets: &Secrets,
        f: impl AsyncFnOnce(&mut Client) -> Result<T, String>,
    ) -> Result<T, String> {
        let deadline =
            self.cfg.connect_timeout + self.cfg.statement_timeout + Duration::from_secs(5);
        let _permit = tokio::time::timeout(deadline, self.permits.acquire())
            .await
            .map_err(|_| {
                format!(
                    "waited too long, {} queries already running on this database",
                    self.cfg.max_connections
                )
            })?
            .map_err(|e| e.to_string())?;
        tokio::time::timeout(deadline, async {
            let (mut client, driver) = self.connect(secrets).await?;
            let result = f(&mut client).await;
            drop(client);
            driver.abort();
            result
        })
        .await
        .map_err(|_| format!("timed out after {}s", deadline.as_secs()))?
    }

    async fn connect(
        &self,
        secrets: &Secrets,
    ) -> Result<(Client, tokio::task::JoinHandle<()>), String> {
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
            .options(format!(
                "-c default_transaction_read_only=on -c statement_timeout={timeout} -c lock_timeout={} \
                 -c idle_in_transaction_session_timeout={idle}",
                ms(self.cfg.lock_timeout)
            ));
        if let Some(tls) = &self.tls {
            pg.ssl_mode(tokio_postgres::config::SslMode::Require);
            let (client, conn) = pg.connect(tls.clone()).await.map_err(|e| pg_error(&e))?;
            Ok((client, tokio::spawn(async move { drop(conn.await) })))
        } else {
            pg.ssl_mode(tokio_postgres::config::SslMode::Disable);
            let (client, conn) = pg.connect(NoTls).await.map_err(|e| pg_error(&e))?;
            Ok((client, tokio::spawn(async move { drop(conn.await) })))
        }
    }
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
}
