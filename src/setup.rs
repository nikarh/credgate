//! `credgate set-secrets`: asks for the secrets of the config's entries in the terminal and
//! writes them to the Secret Service, so they never pass through a file or shell history.

use std::io::{BufRead as _, IsTerminal as _, Write as _};

use zeroize::Zeroizing;

use crate::{
    config::{Config, HttpAuth},
    secrets::service,
};

pub async fn set_secrets(config: &Config, names: &[String]) -> Result<(), String> {
    if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
        return Err("set-secrets asks in a terminal, run it in one".into());
    }
    if let Some(unknown) = names
        .iter()
        .find(|n| !config.secrets.entries.contains_key(*n))
    {
        return Err(format!("no secret named \"{unknown}\" in secrets.entries"));
    }
    let selected: Vec<(&String, _)> = config
        .secrets
        .entries
        .iter()
        .filter(|(name, _)| names.is_empty() || names.contains(name))
        .collect();
    if selected.is_empty() {
        return Err("the config has no secrets.entries".into());
    }

    let conn = service::secret_service_bus()
        .await
        .map_err(|e| e.to_string())?;
    let mut err = std::io::stderr();
    let mut changed = false;
    for (name, entry) in selected {
        let attrs: Vec<String> = entry
            .attributes
            .iter()
            .map(|(k, v)| format!("{k} = \"{v}\""))
            .collect();
        let _ = writeln!(err, "\n{name} ({})", attrs.join(", "));
        let existing = service::find(&conn, name, &entry.attributes)
            .await
            .map_err(|e| e.to_string())?;
        if existing.is_some() && !ask_yes("  exists, replace its secret? [y/N] ")? {
            continue;
        }

        let username = if needs_username(config, name) {
            let current = existing.as_ref().and_then(|e| e.username.clone());
            ask_username(current.as_deref())?
        } else {
            None
        };
        let value = ask_secret()?;
        let label = entry
            .attributes
            .get("Title")
            .cloned()
            .unwrap_or_else(|| format!("credgate {name}"));
        service::store(
            &conn,
            existing.as_ref(),
            &label,
            &entry.attributes,
            username.as_deref(),
            value.as_bytes(),
        )
        .await
        .map_err(|e| e.to_string())?;
        let _ = writeln!(err, "  saved");
        changed = true;
    }

    // A running daemon holds the old values until it reads them again.
    if changed && crate::lock().is_ok() {
        let _ = writeln!(
            err,
            "\nthe running credgate forgot its secrets and reads the new ones on the next request"
        );
    }
    Ok(())
}

/// Whether the user name comes from the entry: basic auth or a database without a
/// `username` in the config.
fn needs_username(config: &Config, secret: &str) -> bool {
    let http = config
        .http
        .values()
        .any(|u| matches!(&u.auth, HttpAuth::Basic { secret: s, username: None } if s == secret));
    let db = config
        .db
        .values()
        .any(|d| d.secret == secret && d.username.is_none());
    http || db
}

fn prompt(text: &str) -> Result<String, String> {
    let mut err = std::io::stderr();
    let _ = write!(err, "{text}");
    let _ = err.flush();
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| e.to_string())?;
    Ok(line.trim().to_owned())
}

fn ask_yes(text: &str) -> Result<bool, String> {
    Ok(matches!(
        prompt(text)?.to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

/// A new user name, or `None` to keep the current one.
fn ask_username(current: Option<&str>) -> Result<Option<String>, String> {
    loop {
        let answer = match current {
            Some(c) => prompt(&format!("  user name [{c}]: "))?,
            None => prompt("  user name: ")?,
        };
        match (answer.is_empty(), current) {
            (false, _) => return Ok(Some(answer)),
            (true, Some(_)) => return Ok(None),
            (true, None) => {
                let _ = writeln!(
                    std::io::stderr(),
                    "  the config takes the user name from this entry, it can't be empty"
                );
            }
        }
    }
}

fn ask_secret() -> Result<Zeroizing<String>, String> {
    loop {
        let first =
            Zeroizing::new(rpassword::prompt_password("  secret: ").map_err(|e| e.to_string())?);
        if first.is_empty() {
            let _ = writeln!(std::io::stderr(), "  empty, try again");
            continue;
        }
        let again =
            Zeroizing::new(rpassword::prompt_password("  again: ").map_err(|e| e.to_string())?);
        if first == again {
            return Ok(first);
        }
        let _ = writeln!(std::io::stderr(), "  they differ, try again");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEV: &str = include_str!("../dist/examples/dev.toml");

    #[test]
    fn asks_for_user_names_only_where_the_config_lacks_them() {
        let config = crate::config::parse(DEV).unwrap();
        // CI has a username in the config, forge is bearer, dev sets its own.
        assert!(!needs_username(&config, "ci"));
        assert!(!needs_username(&config, "forge"));
        assert!(!needs_username(&config, "db-dev"));
        assert!(needs_username(&config, "db-prod"));
        assert!(needs_username(&config, "db-stage"));
    }
}
