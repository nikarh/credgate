//! Secrets in memory: read from the Secret Service when first needed, all at once, and
//! forgotten after `idle_timeout` without use, when the KeePassXC database locks, or on
//! `credgate lock`.

pub mod service;

use std::{
    collections::BTreeMap,
    sync::Arc,
    time::{Duration, Instant},
};

use tokio::sync::Mutex;
use zeroize::Zeroizing;

use crate::{
    audit::{Audit, Event},
    config,
};

/// After a failed or denied read, requests fail for this long without asking again, so a
/// looping agent can't flood the desktop with KeePassXC dialogs.
const RETRY_AFTER: Duration = Duration::from_secs(30);
const LOCK_POLL: Duration = Duration::from_secs(5);

pub struct Secret {
    pub value: Zeroizing<String>,
    pub username: Option<String>,
}

pub type Secrets = BTreeMap<String, Secret>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Service(#[from] service::Error),
    #[error("reading secrets failed {0}s ago, not asking again yet: {1}")]
    Backoff(u64, String),
}

pub struct Store {
    entries: BTreeMap<String, config::SecretEntry>,
    idle_timeout: Duration,
    state: Mutex<State>,
    audit: Arc<Audit>,
}

#[derive(Default)]
struct State {
    loaded: Option<Loaded>,
    failed: Option<(Instant, String)>,
}

struct Loaded {
    secrets: Arc<Secrets>,
    collections: Vec<String>,
    last_used: Instant,
}

impl Store {
    pub fn new(cfg: &config::Secrets, audit: Arc<Audit>) -> Self {
        let entries = cfg.entries.clone();
        Self {
            entries,
            idle_timeout: cfg.idle_timeout,
            state: Mutex::new(State::default()),
            audit,
        }
    }

    /// All secrets, read from the Secret Service first if they aren't in memory.
    pub async fn get(&self) -> Result<Arc<Secrets>, Error> {
        let mut state = self.state.lock().await;
        if let Some(loaded) = &mut state.loaded {
            loaded.last_used = Instant::now();
            return Ok(loaded.secrets.clone());
        }
        if let Some((at, reason)) = &state.failed
            && at.elapsed() < RETRY_AFTER
        {
            return Err(Error::Backoff(at.elapsed().as_secs(), reason.clone()));
        }
        // Holding the lock while KeePassXC asks makes concurrent requests wait for this one
        // dialog instead of opening their own.
        match self.load().await {
            Ok((secrets, collections)) => {
                let secrets = Arc::new(secrets);
                state.failed = None;
                state.loaded = Some(Loaded {
                    secrets: secrets.clone(),
                    collections,
                    last_used: Instant::now(),
                });
                self.audit.log(Event::system("secrets_loaded"));
                Ok(secrets)
            }
            Err(e) => {
                state.failed = Some((Instant::now(), e.to_string()));
                self.audit
                    .log(Event::system("secrets_load_failed").error(&e));
                Err(e.into())
            }
        }
    }

    async fn load(&self) -> Result<(Secrets, Vec<String>), service::Error> {
        #[cfg(feature = "insecure-dev")]
        if !self.entries.is_empty() && self.entries.values().all(|e| e.dev_value.is_some()) {
            let secrets = self
                .entries
                .iter()
                .map(|(name, e)| {
                    let value = Zeroizing::new(e.dev_value.clone().unwrap_or_default());
                    (
                        name.clone(),
                        Secret {
                            value,
                            username: e.attributes.get("UserName").cloned(),
                        },
                    )
                })
                .collect();
            return Ok((secrets, Vec::new()));
        }
        let conn = service::session_bus().await?;
        let attributes = self
            .entries
            .iter()
            .map(|(name, e)| (name.clone(), e.attributes.clone()))
            .collect();
        let fetched = service::fetch(&conn, &attributes).await?;
        let mut collections: Vec<String> = fetched.values().map(|f| f.collection.clone()).collect();
        collections.sort();
        collections.dedup();
        let secrets = fetched
            .into_iter()
            .map(|(name, f)| {
                (
                    name,
                    Secret {
                        value: f.value,
                        username: f.username,
                    },
                )
            })
            .collect();
        Ok((secrets, collections))
    }

    #[cfg(test)]
    pub async fn preload(&self, secrets: Secrets) {
        let mut state = self.state.lock().await;
        state.loaded = Some(Loaded {
            secrets: Arc::new(secrets),
            collections: Vec::new(),
            last_used: Instant::now(),
        });
    }

    /// Forgets the secrets. Requests in flight finish with the copies they hold.
    pub async fn wipe(&self, reason: &str) {
        let mut state = self.state.lock().await;
        if state.loaded.take().is_some() {
            self.audit
                .log(Event::system("secrets_wiped").detail(reason));
        }
    }

    /// Forgets the secrets when they go unused for the idle timeout, or when a collection
    /// they came from locks or disappears.
    pub async fn watch(self: Arc<Self>) {
        let mut conn = None;
        loop {
            tokio::time::sleep(LOCK_POLL).await;
            let (idle, collections) = {
                let state = self.state.lock().await;
                match &state.loaded {
                    Some(l) => (
                        l.last_used.elapsed() >= self.idle_timeout,
                        l.collections.clone(),
                    ),
                    None => continue,
                }
            };
            if idle {
                self.wipe("idle timeout").await;
                continue;
            }
            if collections.is_empty() {
                continue;
            }
            if conn.is_none() {
                conn = service::session_bus().await.ok();
            }
            let Some(c) = &conn else {
                self.wipe("session bus unavailable").await;
                continue;
            };
            for collection in &collections {
                if service::is_locked(c, collection).await {
                    self.wipe("secret service collection locked").await;
                    conn = None;
                    break;
                }
            }
        }
    }
}
