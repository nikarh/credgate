//! Checks that the daemon runs the way the package installs it, before it reads secrets.
//!
//! credgate runs as the user, so anything else running as the user could try to start it
//! in a way that lets it read the secrets credgate holds: under a debugger, with
//! `LD_PRELOAD`, from a changed unit, or with a config that sends secrets elsewhere. KeePassXC
//! names the process asking for secrets, and that has to be one that can't be tampered with:
//!
//! - It's static (musl), so the dynamic loader and `LD_PRELOAD` play no part.
//! - It isn't dumpable, so other processes of the user can't ptrace it or read its memory.
//! - It isn't traced from the start either (a debugger that started it).
//! - It's `/usr/bin/credgate`, owned by root.
//! - It runs as the packaged unit, `/usr/lib/systemd/user/credgate.service`, with no drop-ins
//!   (`systemctl --user edit` and `set-property` add them) and no override in `~/.config`.
//! - The config is owned by root (see `config::load`).

use std::os::unix::fs::MetadataExt;

use zbus::wire::{OwnedObjectPath, OwnedVariant};

pub const UNIT: &str = "credgate.service";
pub const UNIT_PATH: &str = "/usr/lib/systemd/user/credgate.service";
pub const EXE_PATH: &str = "/usr/bin/credgate";
const IFACE: &str = "org.freedesktop.systemd1.Unit";

/// Done in every build: nothing of the user's can read this process's memory.
pub fn harden() -> Result<(), String> {
    nix::sys::prctl::set_dumpable(false)
        .map_err(|e| format!("can't make the process non-dumpable: {e}"))?;
    let status = std::fs::read_to_string("/proc/self/status").map_err(|e| e.to_string())?;
    let tracer = status
        .lines()
        .find_map(|l| l.strip_prefix("TracerPid:"))
        .map(str::trim);
    if tracer != Some("0") {
        return Err(format!("traced by pid {}", tracer.unwrap_or("?")));
    }
    Ok(())
}

/// The checks of packaged builds.
pub async fn check() -> Result<(), String> {
    if !cfg!(target_env = "musl") {
        return Err(
            "not a static (musl) build; build with --features insecure-dev to run from a checkout"
                .into(),
        );
    }
    let exe = std::fs::read_link("/proc/self/exe").map_err(|e| e.to_string())?;
    if exe.as_os_str() != EXE_PATH {
        return Err(format!("runs from {}, not {EXE_PATH}", exe.display()));
    }
    let meta = std::fs::metadata(EXE_PATH).map_err(|e| e.to_string())?;
    if meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        return Err(format!(
            "{EXE_PATH} has to be owned by root and writable by nobody else"
        ));
    }

    let cgroup = std::fs::read_to_string("/proc/self/cgroup").map_err(|e| e.to_string())?;
    if !cgroup.lines().any(|l| l.rsplit('/').next() == Some(UNIT)) {
        return Err(format!(
            "not started as the {UNIT} user unit (systemctl --user start credgate)"
        ));
    }
    let conn = crate::secrets::service::session_bus()
        .await
        .map_err(|e| e.to_string())?;
    let systemd = |path: String, iface: &'static str, prop: &'static str| {
        let conn = conn.clone();
        async move {
            let reply = conn
                .call_method(
                    Some("org.freedesktop.systemd1"),
                    path.as_str(),
                    Some("org.freedesktop.DBus.Properties"),
                    "Get",
                    &(iface, prop),
                )
                .await
                .map_err(|e| format!("asking systemd about {prop}: {e}"))?;
            reply
                .body()
                .deserialize::<OwnedVariant>()
                .map_err(|e| e.to_string())
        }
    };
    let reply = conn
        .call_method(
            Some("org.freedesktop.systemd1"),
            "/org/freedesktop/systemd1",
            Some("org.freedesktop.systemd1.Manager"),
            "GetUnitByPID",
            &(std::process::id(),),
        )
        .await
        .map_err(|e| format!("asking systemd for this unit: {e}"))?;
    let unit: OwnedObjectPath = reply.body().deserialize().map_err(|e| e.to_string())?;
    let unit = unit.as_str().to_owned();

    let id: String = systemd(unit.clone(), IFACE, "Id")
        .await?
        .try_into()
        .map_err(|e: zbus::Error| e.to_string())?;
    let fragment: String = systemd(unit.clone(), IFACE, "FragmentPath")
        .await?
        .try_into()
        .map_err(|e: zbus::Error| e.to_string())?;
    let drop_ins: Vec<String> = systemd(unit.clone(), IFACE, "DropInPaths")
        .await?
        .try_into()
        .map_err(|e: zbus::Error| e.to_string())?;
    let transient: bool = systemd(unit, IFACE, "Transient")
        .await?
        .try_into()
        .map_err(|e: zbus::Error| e.to_string())?;
    if id != UNIT || transient {
        return Err(format!("runs as unit {id}, not {UNIT}"));
    }
    if fragment != UNIT_PATH {
        return Err(format!(
            "the unit comes from {fragment}, not {UNIT_PATH}; remove the override"
        ));
    }
    if !drop_ins.is_empty() {
        return Err(format!(
            "the unit has drop-ins, remove them: {}",
            drop_ins.join(", ")
        ));
    }
    Ok(())
}
