use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rusqlite::Transaction;
use tokio::runtime::Handle;
use tokio::sync::{Semaphore, SemaphorePermit, watch};
use vault_crypto::opaque::{PendingLogin, Server as Opaque};
use vault_http::{Proxies, RateLimit, site};
use vault_protocol::{ErrorCode, RegistrationMode};
use vault_sso::Verifier;
use vault_state::{Hash, Id};

use crate::backup::Signer;
use crate::limits::{Known, Pending, Waiting};
use crate::memory::Memory;
use crate::pairings::Pairings;
use crate::{Database, Error, backup, db, organizations};

#[derive(Debug, Clone)]
pub struct Config {
    pub registration: RegistrationMode,
    pub proxies: Proxies,
    /// Bytes per account, or 0 for no limit.
    pub storage_limit: u64,
    /// Identity providers that organizations may use. The server only connects
    /// to these.
    pub sso_issuers: Vec<String>,
    /// Address of the relay for notifications.
    pub push_relay: Option<String>,
}

/// How long blobs stay that nothing refers to, in seconds.
pub(crate) const RETENTION: i64 = 30 * 24 * 60 * 60;
/// For requests and answers on their way, without and with a session.
const PUBLIC_MEMORY: usize = 512 << 20;
const MEMORY: usize = 1 << 30;
/// Answers that are created at the same time. They only count as memory once
/// their length is known.
const BUILDERS: usize = 4;

/// A login between its two steps.
pub(crate) struct LoginAttempt {
    /// `None` for accounts that do not exist.
    pub user_id: Option<Id>,
    pub state: PendingLogin,
    /// Email address, and the site it comes from.
    pub client: (String, IpAddr),
}

pub struct App {
    pub(crate) config: Config,
    pub(crate) opaque: Opaque,
    pub(crate) server_id: Id,
    pub(crate) enumeration_key: Vec<u8>,
    pub(crate) logins: Pending<Id, LoginAttempt>,
    pub(crate) challenges: Pending<Hash, Id>,
    pub(crate) pairings: Pairings,
    pub(crate) verifier: Verifier,
    /// Per address and site, so that nobody can lock someone else out alone.
    pub(crate) attempts_by_login: RateLimit<(String, IpAddr)>,
    pub(crate) attempts_by_email: RateLimit<String>,
    /// Who has logged in before. Others cannot lock them out.
    pub(crate) known_logins: Known,
    attempts_by_address: RateLimit<IpAddr>,
    attempts_by_site: RateLimit<IpAddr>,
    pub(crate) waiting: Arc<Waiting<Id>>,
    /// Unknown tokens of each site.
    pub(crate) unknown_tokens: RateLimit<IpAddr>,
    /// Sites with too many of them have to wait for each other, so that they
    /// cannot keep the database busy.
    pub(crate) token_queue: Semaphore,
    pub(crate) memory: Arc<Memory<Id>>,
    pub(crate) public_memory: Arc<Memory<IpAddr>>,
    pub(crate) builders: Semaphore,
    backup_signer: Signer,
    database: Mutex<Database>,
    /// Notified after every transaction that wrote something.
    changes: watch::Sender<()>,
}

impl App {
    pub fn new(database: Database, config: Config) -> Result<Arc<Self>, Error> {
        let minute = Duration::from_secs(60);
        Ok(Arc::new(App {
            config,
            opaque: Opaque::from_bytes(&db::meta(&database.0, "opaque")?)?,
            server_id: db::meta(&database.0, "server_id")?
                .try_into()
                .map_err(|_| Error::Internal("invalid server id".into()))?,
            enumeration_key: db::meta(&database.0, "enumeration_key")?,
            logins: Pending::new(minute, 10_000),
            challenges: Pending::new(minute, 10_000),
            pairings: Pairings::new(),
            verifier: Verifier::default(),
            attempts_by_login: RateLimit::new(10, minute),
            attempts_by_email: RateLimit::new(100, minute),
            known_logins: Known::new(Duration::from_secs(30 * 24 * 60 * 60), 100_000, 10),
            attempts_by_address: RateLimit::new(60, minute),
            attempts_by_site: RateLimit::new(600, minute),
            waiting: Arc::default(),
            unknown_tokens: RateLimit::new(300, minute),
            token_queue: Semaphore::new(1),
            memory: Memory::new(MEMORY),
            public_memory: Memory::new(PUBLIC_MEMORY),
            builders: Semaphore::new(BUILDERS),
            backup_signer: Signer::load(&database.0)?,
            database: Mutex::new(database),
            changes: watch::Sender::new(()),
        }))
    }

    /// Whether a client may send another request without a session.
    pub(crate) fn admits(&self, address: IpAddr) -> bool {
        self.attempts_by_address.allow(address) && self.attempts_by_site.allow(site(address))
    }

    /// Waits until an answer may be created. Must not be called in an
    /// asynchronous task.
    pub(crate) fn start_answer(&self) -> Option<SemaphorePermit<'_>> {
        let permit = Handle::current().block_on(self.builders.acquire());
        permit.ok()
    }

    /// Runs `f` in a transaction that is rolled back if it fails.
    pub(crate) fn transaction<T>(
        &self,
        f: impl FnOnce(&Transaction) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let mut database = self.database.lock().unwrap_or_else(PoisonError::into_inner);
        let tx = database.0.transaction()?;
        let before = tx.total_changes();
        let result = f(&tx)?;
        let changed = tx.total_changes() != before;
        tx.commit()?;
        if changed {
            self.changes.send_replace(());
        }
        Ok(result)
    }

    pub(crate) fn subscribe(&self) -> watch::Receiver<()> {
        self.changes.subscribe()
    }

    /// Removes data that is no longer needed.
    pub fn clean_up(&self) -> Result<(), Error> {
        let now = now();
        self.transaction(|tx| {
            tx.execute("DELETE FROM sessions WHERE expires_at < ?1", [now])?;
            tx.execute("DELETE FROM invites WHERE expires_at < ?1", [now])?;
            tx.execute(
                "DELETE FROM push_handles WHERE NOT EXISTS (
                    SELECT 1 FROM sessions s
                    WHERE s.user_id = push_handles.user_id AND s.device_id = push_handles.device_id
                 )",
                [],
            )?;
            tx.execute("DELETE FROM org_invites WHERE expires_at < ?1", [now])?;
            tx.execute(
                "DELETE FROM org_requests WHERE created_at < ?1",
                [now - organizations::REQUEST_LIFETIME],
            )?;
            tx.execute(
                "DELETE FROM blobs WHERE released_at < ?1",
                [now - RETENTION],
            )?;
            Ok(())
        })
    }

    /// Who signs the backups of this server.
    pub fn backup_signer(&self) -> vault_protocol::Hash {
        self.backup_signer.fingerprint()
    }

    /// Creates a tested and encrypted backup.
    pub fn back_up(&self, directory: &Path, recipient: &str) -> Result<std::path::PathBuf, Error> {
        let snapshot = || {
            let database = self.database.lock().unwrap_or_else(PoisonError::into_inner);
            backup::snapshot(&database)
        };
        backup::create(snapshot, directory, recipient, &self.backup_signer, now())
    }
}

pub(crate) fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

pub(crate) fn random<const N: usize>() -> Result<[u8; N], Error> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|e| Error::Internal(e.to_string()))?;
    Ok(bytes)
}

pub(crate) fn ensure(condition: bool, code: ErrorCode) -> Result<(), Error> {
    if condition { Ok(()) } else { Err(code.into()) }
}
