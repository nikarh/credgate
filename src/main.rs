//! credgate: a credentials gateway for AI agents. See README.md.

mod audit;
mod config;
mod confirm;
mod db;
mod http_proxy;
mod launch;
mod mcp;
mod network;
mod peer;
mod secrets;
mod server;
mod setup;
mod tls;

use std::{
    io::{Read as _, Write as _},
    path::PathBuf,
    process::ExitCode,
    sync::Arc,
};

use tracing_subscriber::EnvFilter;

const HELP: &str = "\
credgate: proxies HTTP APIs and read-only database queries for AI agents, with
credentials from the Secret Service that the agents never see.

Usage:
  credgate [serve] [--config PATH]   run the daemon (as the credgate.service user unit)
  credgate check-config [--config PATH]
  credgate set-secrets [NAME...] [--config PATH]
                                     ask for the secrets of the config's entries (or the
                                     named ones) and save them to the Secret Service
  credgate lock                      forget the secrets in memory now
  credgate --version

The config is /etc/credgate/config.toml unless --config says otherwise.
";

fn main() -> ExitCode {
    // Before anything else, so nothing of the user's can attach to the process.
    let hardened = launch::harden();

    let filter = EnvFilter::try_from_env("CREDGATE_LOG").unwrap_or_else(|_| EnvFilter::new("info"));
    let journal = std::env::var_os("JOURNAL_STREAM").is_some();
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(!journal && std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .with_target(false)
        .without_time()
        .init();

    let mut args = pico_args::Arguments::from_env();
    if args.contains(["-h", "--help"]) {
        let _ = std::io::stdout().write_all(HELP.as_bytes());
        return ExitCode::SUCCESS;
    }
    if args.contains(["-V", "--version"]) {
        let _ = writeln!(std::io::stdout(), "credgate {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    let command = args
        .subcommand()
        .ok()
        .flatten()
        .unwrap_or_else(|| "serve".into());
    let config: PathBuf = match args.opt_value_from_str("--config") {
        Ok(path) => path.unwrap_or_else(|| config::DEFAULT_PATH.into()),
        Err(e) => return fail(&e),
    };
    let rest: Vec<String> = args
        .finish()
        .into_iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    if !rest.is_empty() && command != "set-secrets" {
        return fail(&format!("unexpected arguments: {rest:?}"));
    }

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => return fail(&e),
    };
    let result = match command.as_str() {
        "serve" => runtime.block_on(serve(config, hardened)),
        "check-config" => check_config(&config),
        "lock" => lock(),
        "set-secrets" => runtime.block_on(set_secrets(&config, &rest)),
        other => Err(format!("unknown command {other}\n\n{HELP}")),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail(&e),
    }
}

fn fail(e: &dyn std::fmt::Display) -> ExitCode {
    tracing::error!("{e}");
    ExitCode::FAILURE
}

fn insecure_dev() -> bool {
    cfg!(feature = "insecure-dev")
}

async fn serve(config_path: PathBuf, hardened: Result<(), String>) -> Result<(), String> {
    hardened?;
    if insecure_dev() {
        tracing::warn!("insecure-dev build: the launch and config ownership checks are off");
    } else {
        launch::check().await?;
    }
    let config = config::load(&config_path, !insecure_dev()).map_err(|e| e.to_string())?;
    let audit_path = config.server.audit_log.clone().or_else(|| {
        std::env::var_os("STATE_DIRECTORY")
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state/credgate"))
            })
            .map(|d| d.join("audit.jsonl"))
    });
    let audit =
        Arc::new(audit::Audit::open(audit_path.as_deref()).map_err(|e| format!("audit log: {e}"))?);
    let tcp_addr = config.server.tcp;
    let state = Arc::new(server::AppState::new(config, audit.clone())?);

    let socket = server::socket_path();
    let unix = server::bind_unix(&socket).map_err(|e| format!("{}: {e}", socket.display()))?;
    let tcp = match tcp_addr {
        Some(addr) => Some(
            tokio::net::TcpListener::bind(addr)
                .await
                .map_err(|e| format!("{addr}: {e}"))?,
        ),
        None => None,
    };
    tracing::info!(
        "listening on {}{}; {} HTTP upstreams, {} databases",
        socket.display(),
        tcp_addr
            .map(|a| format!(" and http://{a}"))
            .unwrap_or_default(),
        state.http.len(),
        state.dbs.len()
    );
    audit.log(audit::Event::system("started"));
    tokio::spawn(state.secrets.clone().watch());
    for db in state.dbs.values() {
        tokio::spawn(db.clone().reap(state.secrets.clone()));
    }
    let result = server::serve(state.clone(), unix, tcp)
        .await
        .map_err(|e| e.to_string());
    state.secrets.wipe("shutdown").await;
    let _ = std::fs::remove_file(&socket);
    result
}

fn check_config(path: &std::path::Path) -> Result<(), String> {
    let config = config::load(path, false).map_err(|e| e.to_string())?;
    let mut out = std::io::stdout();
    let _ = writeln!(
        out,
        "{}: {} secrets, {} HTTP upstreams, {} databases",
        path.display(),
        config.secrets.entries.len(),
        config.http.len(),
        config.db.len()
    );
    match config::load(path, true) {
        Ok(_) => {
            let _ = writeln!(out, "ownership: ok");
            Ok(())
        }
        Err(e) if insecure_dev() => {
            let _ = writeln!(out, "ownership: {e} (ignored by this insecure-dev build)");
            Ok(())
        }
        Err(e) => Err(e.to_string()),
    }
}

async fn set_secrets(path: &std::path::Path, names: &[String]) -> Result<(), String> {
    let config = config::load(path, false).map_err(|e| e.to_string())?;
    setup::set_secrets(&config, names).await
}

/// `POST /admin/lock` over the unix socket.
pub(crate) fn lock() -> Result<(), String> {
    let path = server::socket_path();
    let mut stream = std::os::unix::net::UnixStream::connect(&path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    stream
        .write_all(b"POST /admin/lock HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        .map_err(|e| e.to_string())?;
    let mut response = String::new();
    stream
        .read_to_string(&mut response)
        .map_err(|e| e.to_string())?;
    if response.starts_with("HTTP/1.1 200") {
        let _ = writeln!(std::io::stdout(), "secrets forgotten");
        Ok(())
    } else {
        Err(response.lines().next().unwrap_or("no response").to_owned())
    }
}
