//! Secrets in memory: read from the Secret Service when first needed, all at once, and
//! forgotten after `idle_timeout` without use, when the KeePassXC database locks, or on
//! `credgate lock`.
//!
//! Reading runs in the background: KeePassXC may wait for the user to unlock the database
//! or answer its dialog, and a request waits for that only up to [`WAIT`], then fails with
//! [`Error::Waiting`], telling the agent to ask the user. Reading goes on, and a desktop
//! notification says what credgate waits for.

pub mod service;

use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use tokio::sync::{Mutex, watch};
use zeroize::Zeroizing;

use crate::{
    audit::{Audit, Event},
    config,
    confirm::Notice,
};

/// After a failed or denied read, requests fail for this long without asking again, so a
/// looping agent can't flood the desktop with KeePassXC dialogs.
const RETRY_AFTER: Duration = Duration::from_secs(30);
const LOCK_POLL: Duration = Duration::from_secs(5);
/// How long a request waits for the secrets, below the timeouts of callers (the skills'
/// scripts give up after 180s).
const WAIT: Duration = Duration::from_secs(45);
/// Reading that takes longer than this shows a notification: KeePassXC asks the user.
const NOTIFY_AFTER: Duration = Duration::from_secs(2);
/// Reading gives up after this, leaving whatever dialog KeePassXC shows.
const GIVE_UP: Duration = Duration::from_mins(5);

pub struct Secret {
    pub value: Zeroizing<String>,
    pub username: Option<String>,
}

pub type Secrets = BTreeMap<String, Secret>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("reading secrets failed: {0}")]
    Failed(String),
    #[error("reading secrets failed {0}s ago, not asking again yet: {1}")]
    Backoff(u64, String),
    #[error(
        "credgate is waiting for KeePassXC (asked {0}s ago): the user has to unlock the \
         KeePassXC database or allow access in its dialog. Nothing was sent. Ask the user to \
         do that, then retry"
    )]
    Waiting(u64),
}

pub struct Store {
    entries: BTreeMap<String, config::SecretEntry>,
    idle_timeout: Duration,
    state: Mutex<State>,
    /// Changes whenever secrets are loaded or wiped; what was opened with them (database
    /// connections) is only reused within one generation.
    generation: AtomicU64,
    audit: Arc<Audit>,
}

#[derive(Default)]
struct State {
    loaded: Option<Loaded>,
    failed: Option<(Instant, String)>,
    loading: Option<Loading>,
}

struct Loaded {
    secrets: Arc<Secrets>,
    collections: Vec<String>,
    last_used: Instant,
}

struct Loading {
    since: Instant,
    done: watch::Receiver<bool>,
    task: tokio::task::AbortHandle,
}

impl Store {
    pub fn new(cfg: &config::Secrets, audit: Arc<Audit>) -> Self {
        let entries = cfg.entries.clone();
        Self {
            entries,
            idle_timeout: cfg.idle_timeout,
            state: Mutex::new(State::default()),
            generation: AtomicU64::new(0),
            audit,
        }
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::SeqCst)
    }

    /// All secrets, read from the Secret Service first if they aren't in memory.
    pub async fn get(self: &Arc<Self>) -> Result<Arc<Secrets>, Error> {
        let (since, mut done) = {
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
            // One read at a time: concurrent requests wait for the same KeePassXC dialog
            // instead of opening their own.
            let loading = state.loading.get_or_insert_with(|| {
                let (tx, rx) = watch::channel(false);
                let task = tokio::spawn(self.clone().load_in_background(tx));
                Loading {
                    since: Instant::now(),
                    done: rx,
                    task: task.abort_handle(),
                }
            });
            (loading.since, loading.done.clone())
        };

        let finished = tokio::time::timeout(WAIT, done.wait_for(|d| *d))
            .await
            .is_ok();
        let mut state = self.state.lock().await;
        if let Some(loaded) = &mut state.loaded {
            loaded.last_used = Instant::now();
            return Ok(loaded.secrets.clone());
        }
        match (&state.failed, &state.loading) {
            (_, Some(_)) if !finished => Err(Error::Waiting(since.elapsed().as_secs())),
            (Some((_, reason)), _) => Err(Error::Failed(reason.clone())),
            _ => Err(Error::Failed("the secrets were forgotten meanwhile".into())),
        }
    }

    async fn load_in_background(self: Arc<Self>, done: watch::Sender<bool>) {
        let mut load = Box::pin(self.load());
        let result = if let Ok(result) = tokio::time::timeout(NOTIFY_AFTER, &mut load).await {
            result
        } else {
            // Dropped (closed) once reading is done.
            let _notice = Notice::show(
                "credgate is waiting for KeePassXC",
                "Unlock the database or answer the KeePassXC dialog: an agent's request \
                 needs the secrets.",
            )
            .await
            .inspect_err(|e| tracing::warn!("can't show a notification: {e}"));
            tokio::time::timeout(GIVE_UP, load)
                .await
                .unwrap_or_else(|_| {
                    Err(format!(
                        "KeePassXC was not unlocked or answered within {} minutes",
                        GIVE_UP.as_secs() / 60
                    ))
                })
        };

        let mut state = self.state.lock().await;
        state.loading = None;
        match result {
            Ok((secrets, collections)) => {
                state.failed = None;
                state.loaded = Some(Loaded {
                    secrets: Arc::new(secrets),
                    collections,
                    last_used: Instant::now(),
                });
                self.generation.fetch_add(1, Ordering::SeqCst);
                self.audit.log(Event::system("secrets_loaded"));
            }
            Err(e) => {
                self.audit
                    .log(Event::system("secrets_load_failed").error(&e));
                state.failed = Some((Instant::now(), e));
            }
        }
        drop(state);
        let _ = done.send(true);
    }

    async fn load(&self) -> Result<(Secrets, Vec<String>), String> {
        self.load_inner().await.map_err(|e| e.to_string())
    }

    async fn load_inner(&self) -> Result<(Secrets, Vec<String>), service::Error> {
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
        let conn = service::secret_service_bus().await?;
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

    /// Forgets the secrets, and stops reading them if that is going on. Requests in flight
    /// finish with the copies they hold.
    pub async fn wipe(&self, reason: &str) {
        let mut state = self.state.lock().await;
        self.generation.fetch_add(1, Ordering::SeqCst);
        if let Some(loading) = state.loading.take() {
            loading.task.abort();
            state.failed = Some((Instant::now(), format!("stopped: {reason}")));
        }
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
                conn = service::secret_service_bus().await.ok();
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
