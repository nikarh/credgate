//! Desktop notifications: asking before a request goes through, with Allow and Deny
//! actions (no answer within the timeout counts as Deny), and telling the user what
//! credgate waits for.

use std::{collections::HashMap, time::Duration};

use futures_util::StreamExt;
use tokio::sync::Mutex;
use zbus::{MatchRule, MessageStream, message::Type as MessageType, wire::Variant};

use crate::secrets::service::session_bus;

const DEST: &str = "org.freedesktop.Notifications";
const PATH: &str = "/org/freedesktop/Notifications";
const IFACE: &str = "org.freedesktop.Notifications";

pub struct Confirmer {
    timeout: Duration,
    /// One question at a time.
    lock: Mutex<()>,
}

impl Confirmer {
    pub fn new(timeout: Duration) -> Self {
        Self {
            timeout,
            lock: Mutex::new(()),
        }
    }

    /// Whether the user allowed it. Errors (no notification daemon) count as Deny.
    pub async fn ask(&self, summary: &str, body: &str) -> Result<bool, String> {
        let _one = self.lock.lock().await;
        self.ask_inner(summary, body)
            .await
            .map_err(|e| e.to_string())
    }

    async fn ask_inner(&self, summary: &str, body: &str) -> zbus::Result<bool> {
        let conn = session_bus().await?;
        let signals = |member: &'static str| -> zbus::Result<MatchRule<'static>> {
            MatchRule::builder()
                .msg_type(MessageType::Signal)
                .interface(IFACE)
                .member(member)
                .path(PATH)
                .build()
        };
        let mut actions =
            MessageStream::for_match_rule(signals("ActionInvoked")?, &conn, None).await?;
        let mut closed =
            MessageStream::for_match_rule(signals("NotificationClosed")?, &conn, None).await?;

        let timeout_ms = i32::try_from(self.timeout.as_millis()).unwrap_or(i32::MAX);
        let id = show(
            &conn,
            summary,
            body,
            &["allow", "Allow", "deny", "Deny"],
            timeout_ms,
        )
        .await?;

        let answer = tokio::time::timeout(self.timeout, async {
            loop {
                tokio::select! {
                    Some(Ok(msg)) = actions.next() => {
                        let (nid, action): (u32, String) = msg.body().deserialize()?;
                        if nid == id {
                            return Ok::<bool, zbus::Error>(action == "allow");
                        }
                    }
                    Some(Ok(msg)) = closed.next() => {
                        let (nid, _reason): (u32, u32) = msg.body().deserialize()?;
                        if nid == id {
                            return Ok(false);
                        }
                    }
                    else => return Ok(false),
                }
            }
        })
        .await;
        let allowed = match answer {
            Ok(result) => result?,
            Err(_) => false,
        };
        close(&conn, id).await;
        Ok(allowed)
    }
}

/// A notification that stays until this is dropped (within a tokio runtime).
pub struct Notice {
    conn: zbus::Connection,
    id: u32,
}

impl Notice {
    pub async fn show(summary: &str, body: &str) -> zbus::Result<Self> {
        let conn = session_bus().await?;
        let id = show(&conn, summary, body, &[], 0).await?;
        Ok(Self { conn, id })
    }
}

impl Drop for Notice {
    fn drop(&mut self) {
        let conn = self.conn.clone();
        let id = self.id;
        tokio::spawn(async move { close(&conn, id).await });
    }
}

async fn show(
    conn: &zbus::Connection,
    summary: &str,
    body: &str,
    actions: &[&str],
    timeout_ms: i32,
) -> zbus::Result<u32> {
    let mut hints: HashMap<&str, Variant<'_>> = HashMap::new();
    hints.insert("urgency", Variant::from(2u8));
    let reply = conn
        .call_method(
            Some(DEST),
            PATH,
            Some(IFACE),
            "Notify",
            &(
                "credgate",
                0u32,
                "dialog-password",
                summary,
                body,
                actions,
                hints,
                timeout_ms,
            ),
        )
        .await?;
    reply.body().deserialize()
}

async fn close(conn: &zbus::Connection, id: u32) {
    let _ = conn
        .call_method(Some(DEST), PATH, Some(IFACE), "CloseNotification", &(id,))
        .await;
}
