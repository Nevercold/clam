//! Keeps the passwords and Secret Keys of accounts that belong to an
//! organization, and gives them to whoever logs in at its identity provider.
//! Whoever runs this can open these accounts.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{get, post};
use axum::{Router, body::Body};
use rusqlite::{Connection, OptionalExtension, params};
use tokio::net::TcpListener;
use vault_crypto::{KeyServerAnswer, StorageKey, blob_hash, key_server_nonce, random};
use vault_http::{RateLimit, client_address, read_body};
use vault_protocol::{self as api, Call, ErrorCode};
use vault_sso::{Claims, Expected, TOLERANCE, Verifier};
use zeroize::Zeroizing;

/// Tokens are sent right after the login.
const MAX_AGE: u64 = 10 * 60;
/// Enough time to replace all keys of an account.
const TICKET_LIFETIME: Duration = Duration::from_secs(15 * 60);
const MAX_TICKETS: usize = 10_000;
/// Another device of the same person must not end the change of the first one.
const MAX_TICKETS_PER_PERSON: usize = 5;
/// How long ago the password may have been entered. The token is sent right
/// after that.
const MAX_LOGIN_AGE: u64 = 2 * 60;
/// Longer than a token is accepted.
const TOKEN_LIFETIME: u64 = 2 * MAX_AGE;
const MAX_LOGINS: usize = 2;
const MAX_EMAIL: usize = 254;
const PURPOSE: &str = "vault/v1/key-server/account";
/// Encrypted with the storage key, to notice a wrong one.
const CHECK: &str = "check";

type Hash = [u8; 32];

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("request rejected: {0:?}")]
    Rejected(ErrorCode),
    #[error("database: {0}")]
    Database(#[from] rusqlite::Error),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Internal(String),
}

impl From<ErrorCode> for Error {
    fn from(code: ErrorCode) -> Self {
        Error::Rejected(code)
    }
}

impl From<vault_crypto::Error> for Error {
    fn from(error: vault_crypto::Error) -> Self {
        Error::Internal(error.to_string())
    }
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let (status, error) = match self {
            Error::Rejected(ErrorCode::Unauthorized) => {
                (StatusCode::UNAUTHORIZED, ErrorCode::Unauthorized)
            }
            Error::Rejected(ErrorCode::TooManyRequests) => {
                (StatusCode::TOO_MANY_REQUESTS, ErrorCode::TooManyRequests)
            }
            Error::Rejected(ErrorCode::Conflict) => (StatusCode::CONFLICT, ErrorCode::Conflict),
            Error::Rejected(code) => (StatusCode::BAD_REQUEST, code),
            other => {
                tracing::error!("{other}");
                (StatusCode::INTERNAL_SERVER_ERROR, ErrorCode::Internal)
            }
        };
        (status, Json(api::Failure { error })).into_response()
    }
}

/// The identity provider, and the app as it knows it. Both have to be the same
/// as in the settings of the organization.
#[derive(Debug, Clone)]
pub struct Config {
    pub issuer: String,
    pub client_id: String,
    /// Take the client address from the last `X-Forwarded-For` entry.
    pub behind_proxy: bool,
    /// Accept logins without a new password, for identity providers that do not
    /// tell when it was entered.
    pub allow_old_logins: bool,
}

/// Who may store something.
struct Ticket {
    subject: String,
    /// From the identity provider.
    email: Option<String>,
    created: Instant,
    /// The revision that was stored with it last.
    stored: Option<Hash>,
}

/// What is there for a person.
struct Entry {
    account: Zeroizing<Vec<u8>>,
    updated_at: i64,
}

impl Entry {
    fn revision(&self) -> Hash {
        blob_hash(&self.account)
    }

    fn parse(&self) -> Result<api::ManagedAccount, Error> {
        serde_json::from_slice(&self.account).map_err(|e| Error::Internal(e.to_string()))
    }

    /// While there are two logins, some device replaces the keys on the main
    /// server. If another one changed something here meanwhile, the new keys
    /// could get lost.
    fn is_changing(&self) -> Result<bool, Error> {
        let age = (now() as i64).abs_diff(self.updated_at);
        Ok(age < TICKET_LIFETIME.as_secs() && self.parse()?.logins.len() > 1)
    }
}

/// `replaces` is what the client has seen.
fn check_replaced(
    entry: Option<&Entry>,
    replaces: Option<Hash>,
    ticket: &Ticket,
) -> Result<(), Error> {
    let revision = entry.map(Entry::revision);
    if revision != replaces {
        return Err(ErrorCode::Conflict.into());
    }
    if let Some(entry) = entry
        && ticket.stored != revision
        && entry.is_changing()?
    {
        return Err(ErrorCode::Conflict.into());
    }
    Ok(())
}

pub struct StoredAccount {
    pub subject: String,
    pub email: String,
    /// In seconds since 1970.
    pub updated_at: i64,
}

pub struct App {
    config: Config,
    key: StorageKey,
    verifier: Verifier,
    database: Mutex<Connection>,
    tickets: Mutex<HashMap<api::Hash, Ticket>>,
    by_address: RateLimit<IpAddr>,
    by_subject: RateLimit<String>,
}

fn is_valid_email(email: &str) -> bool {
    email.len() <= MAX_EMAIL && !email.contains(char::is_control)
}

fn now() -> u64 {
    let elapsed = SystemTime::now().duration_since(UNIX_EPOCH);
    elapsed.map_or(0, |d| d.as_secs())
}

/// Opens the database and checks that it belongs to the key.
pub fn open_database(path: &Path, key: &StorageKey) -> Result<Connection, Error> {
    let database = Connection::open(path)?;
    database.pragma_update(None, "journal_mode", "WAL")?;
    database.execute_batch(
        "CREATE TABLE IF NOT EXISTS accounts (
            subject TEXT PRIMARY KEY,
            email TEXT NOT NULL,
            data BLOB NOT NULL,
            updated_at INTEGER NOT NULL
        ) STRICT;
        CREATE TABLE IF NOT EXISTS meta (name TEXT PRIMARY KEY, data BLOB NOT NULL) STRICT;
        -- Each token only works once, also after a restart.
        CREATE TABLE IF NOT EXISTS used_tokens (
            hash BLOB PRIMARY KEY,
            used_at INTEGER NOT NULL
        ) STRICT;",
    )?;
    let mut query = database.prepare("SELECT data FROM meta WHERE name = ?1")?;
    let check: Option<Vec<u8>> = query.query_row([CHECK], |row| row.get(0)).optional()?;
    drop(query);
    match check {
        Some(check) => {
            let wrong = |_| Error::Internal("the database belongs to another key".into());
            key.open(CHECK, "", &check).map_err(wrong)?;
        }
        None => {
            database.execute(
                "INSERT INTO meta (name, data) VALUES (?1, ?2)",
                params![CHECK, key.seal(CHECK, "", &[])?],
            )?;
        }
    }
    Ok(database)
}

pub fn accounts(database: &Connection) -> Result<Vec<StoredAccount>, Error> {
    let mut query =
        database.prepare("SELECT subject, email, updated_at FROM accounts ORDER BY email")?;
    let accounts = query.query_map([], |row| {
        Ok(StoredAccount {
            subject: row.get(0)?,
            email: row.get(1)?,
            updated_at: row.get(2)?,
        })
    })?;
    Ok(accounts.collect::<Result<_, _>>()?)
}

/// Returns whether there was such an account.
pub fn remove(database: &Connection, subject: &str) -> Result<bool, Error> {
    Ok(database.execute("DELETE FROM accounts WHERE subject = ?1", [subject])? > 0)
}

impl App {
    pub fn new(database: Connection, key: StorageKey, config: Config) -> Arc<App> {
        Arc::new(App {
            config,
            key,
            verifier: Verifier::default(),
            database: Mutex::new(database),
            tickets: Mutex::default(),
            by_address: RateLimit::new(60, Duration::from_secs(60)),
            by_subject: RateLimit::new(20, Duration::from_secs(MAX_AGE)),
        })
    }

    /// Returns the keys of the person who has logged in.
    fn open(&self, request: api::OpenKeys) -> Result<api::SealedKeys, Error> {
        let expected = Expected {
            issuer: &self.config.issuer,
            client_id: &self.config.client_id,
            nonce: &key_server_nonce(&request.public_key.0),
            now: now(),
            max_age: MAX_AGE,
        };
        let claims = self.verifier.verify(&request.id_token, &expected);
        let claims = match claims {
            Ok(claims) => claims,
            Err(vault_sso::Error::Network(error)) => return Err(Error::Internal(error)),
            Err(error) => {
                tracing::warn!("rejected a login: {error}");
                return Err(ErrorCode::Unauthorized.into());
            }
        };
        self.check_time(&claims)?;
        self.use_token(&request.id_token)?;
        if !self.by_subject.allow(claims.subject.clone()) {
            return Err(ErrorCode::TooManyRequests.into());
        }
        let entry = {
            let database = self.database.lock().unwrap_or_else(PoisonError::into_inner);
            self.find(&database, &claims.subject)?
        };
        let ticket = api::Hash::from(random::<32>()?);
        self.add_ticket(ticket, claims)?;
        let answer = serde_json::to_vec(&api::OpenedKeys {
            ticket,
            account: entry.as_ref().map(Entry::parse).transpose()?,
            revision: entry.as_ref().map(|entry| entry.revision().into()),
        });
        let answer = Zeroizing::new(answer.map_err(|e| Error::Internal(e.to_string()))?);
        let sealed = KeyServerAnswer::seal(&request.public_key.0, &answer)
            .map_err(|_| ErrorCode::Invalid)?;
        Ok(api::SealedKeys {
            encapsulated: sealed.encapsulated.into(),
            ciphertext: sealed.ciphertext.into(),
        })
    }

    /// Another app could get a token without any question to the person if an
    /// old login was enough.
    fn check_time(&self, claims: &Claims) -> Result<(), Error> {
        let is_recent = |time: u64| {
            time.saturating_add(MAX_LOGIN_AGE + TOLERANCE) >= now() && time <= now() + TOLERANCE
        };
        if claims.expires_at.saturating_add(TOLERANCE) < now() {
            tracing::warn!("rejected a login: the token has expired");
            return Err(ErrorCode::Unauthorized.into());
        }
        if !self.config.allow_old_logins && !claims.logged_in_at.is_some_and(is_recent) {
            let time = claims.logged_in_at.map(|time| time.to_string());
            tracing::warn!(
                "rejected a login: the password was not entered just now (auth_time: {})",
                time.as_deref().unwrap_or("missing")
            );
            return Err(ErrorCode::Unauthorized.into());
        }
        Ok(())
    }

    fn use_token(&self, token: &str) -> Result<(), Error> {
        // The same token could have several valid signatures.
        let (signed, _) = token.rsplit_once('.').ok_or(ErrorCode::Unauthorized)?;
        let database = self.database.lock().unwrap_or_else(PoisonError::into_inner);
        database.execute(
            "DELETE FROM used_tokens WHERE used_at < ?1",
            [now().saturating_sub(TOKEN_LIFETIME) as i64],
        )?;
        let added = database.execute(
            "INSERT OR IGNORE INTO used_tokens (hash, used_at) VALUES (?1, ?2)",
            params![blob_hash(signed.as_bytes()), now() as i64],
        )?;
        if added == 0 {
            return Err(ErrorCode::Unauthorized.into());
        }
        Ok(())
    }

    fn find(&self, database: &Connection, subject: &str) -> Result<Option<Entry>, Error> {
        let mut query =
            database.prepare("SELECT data, updated_at FROM accounts WHERE subject = ?1")?;
        let sealed: Option<(Vec<u8>, i64)> = query
            .query_row([subject], |row| Ok((row.get(0)?, row.get(1)?)))
            .optional()?;
        let Some((sealed, updated_at)) = sealed else {
            return Ok(None);
        };
        Ok(Some(Entry {
            account: self.key.open(PURPOSE, subject, &sealed)?,
            updated_at,
        }))
    }

    fn add_ticket(&self, ticket: api::Hash, claims: Claims) -> Result<(), Error> {
        let mut tickets = self.tickets.lock().unwrap_or_else(PoisonError::into_inner);
        tickets.retain(|_, ticket| ticket.created.elapsed() < TICKET_LIFETIME);
        // Nobody can fill the table alone.
        let own = tickets.iter().filter(|(_, t)| t.subject == claims.subject);
        let mut own: Vec<_> = own.map(|(id, ticket)| (ticket.created, *id)).collect();
        own.sort_by_key(|(created, _)| std::cmp::Reverse(*created));
        for (_, oldest) in own.iter().skip(MAX_TICKETS_PER_PERSON - 1) {
            tickets.remove(oldest);
        }
        if tickets.len() >= MAX_TICKETS {
            return Err(ErrorCode::TooManyRequests.into());
        }
        let entry = Ticket {
            subject: claims.subject,
            email: claims.email.filter(|email| is_valid_email(email)),
            created: Instant::now(),
            stored: None,
        };
        tickets.insert(ticket, entry);
        Ok(())
    }

    fn delete(&self, request: api::DeleteKeys) -> Result<api::Empty, Error> {
        let tickets = self.tickets.lock().unwrap_or_else(PoisonError::into_inner);
        let ticket = tickets
            .get(&request.ticket)
            .filter(|ticket| ticket.created.elapsed() < TICKET_LIFETIME)
            .ok_or(ErrorCode::Unauthorized)?;
        let database = self.database.lock().unwrap_or_else(PoisonError::into_inner);
        // The answer to the first attempt may have got lost.
        if let Some(entry) = self.find(&database, &ticket.subject)? {
            check_replaced(Some(&entry), request.revision.map(|r| r.0), ticket)?;
            remove(&database, &ticket.subject)?;
            tracing::info!("deleted the keys of {}", ticket.subject);
        }
        Ok(api::Empty {})
    }

    fn store(&self, request: api::StoreKeys) -> Result<api::StoredKeys, Error> {
        let mut tickets = self.tickets.lock().unwrap_or_else(PoisonError::into_inner);
        let ticket = tickets
            .get_mut(&request.ticket)
            .filter(|ticket| ticket.created.elapsed() < TICKET_LIFETIME)
            .ok_or(ErrorCode::Unauthorized)?;
        let subject = &ticket.subject;
        let chosen = &request.account.email;
        if !(1..=MAX_LOGINS).contains(&request.account.logins.len()) || !is_valid_email(chosen) {
            return Err(ErrorCode::Invalid.into());
        }
        // It is only shown to the operator, who must be able to rely on the list.
        let email = match &ticket.email {
            Some(email) => email.clone(),
            None => format!("{chosen} (not verified)"),
        };
        let account = serde_json::to_vec(&request.account);
        let account = Zeroizing::new(account.map_err(|e| Error::Internal(e.to_string()))?);
        let revision = blob_hash(&account);
        let database = self.database.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = self.find(&database, subject)?;
        // Again, because the answer got lost.
        if entry.as_ref().map(Entry::revision) == Some(revision) {
            return Ok(api::StoredKeys {
                revision: revision.into(),
            });
        }
        check_replaced(entry.as_ref(), request.replaces.map(|r| r.0), ticket)?;
        let sealed = self.key.seal(PURPOSE, subject, &account)?;
        database.execute(
            "INSERT OR REPLACE INTO accounts (subject, email, data, updated_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![subject, email, sealed, now() as i64],
        )?;
        tracing::info!("stored the keys of {email}");
        ticket.stored = Some(revision);
        Ok(api::StoredKeys {
            revision: revision.into(),
        })
    }
}

async fn run<C>(
    app: Arc<App>,
    peer: SocketAddr,
    headers: HeaderMap,
    body: Body,
    f: fn(&App, C) -> Result<C::Response, Error>,
) -> Result<Json<C::Response>, Error>
where
    C: Call + Send + 'static,
    C::Response: Send + 'static,
{
    let address = client_address(peer.ip(), &headers, app.config.behind_proxy);
    if !app.by_address.allow(address) {
        return Err(ErrorCode::TooManyRequests.into());
    }
    let body = read_body(body, C::MAX_REQUEST).await;
    let request = api::parse_request(&body.ok_or(ErrorCode::Malformed)?)?;
    tokio::task::spawn_blocking(move || f(&app, request))
        .await
        .map_err(|e| Error::Internal(e.to_string()))?
        .map(Json)
}

/// Runs until the process is asked to stop.
pub async fn serve(app: Arc<App>, listener: TcpListener) -> Result<(), Error> {
    type Peer = ConnectInfo<SocketAddr>;
    let behind_proxy = app.config.behind_proxy;
    let open = |State(app), ConnectInfo(peer): Peer, headers, body| {
        run(app, peer, headers, body, App::open)
    };
    let store = |State(app), ConnectInfo(peer): Peer, headers, body| {
        run(app, peer, headers, body, App::store)
    };
    let delete = |State(app), ConnectInfo(peer): Peer, headers, body| {
        run(app, peer, headers, body, App::delete)
    };
    let router = Router::new()
        .route(api::OpenKeys::PATH, post(open))
        .route(api::StoreKeys::PATH, post(store))
        .route(api::DeleteKeys::PATH, post(delete))
        .route("/healthz", get(|| async { "ok" }))
        .with_state(app);
    Ok(vault_http::serve(listener, router, behind_proxy).await?)
}
