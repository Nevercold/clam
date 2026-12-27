use std::hash::Hash;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{HeaderMap, header};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{get, post};
use axum::{Extension, Router};
use rusqlite::Transaction;
use serde::Serialize;
use tokio::net::TcpListener;
use vault_http::{Client, Hold, discard_body, read_body_with, site};
use vault_protocol as api;
use vault_protocol::{Call, ErrorCode};
use vault_state::Id;

use crate::accounts::{self, Session};
use crate::app::ensure;
use crate::memory::{Memory, Share};
use crate::storage::Payer;
use crate::{App, Error, emergency, logins, organizations, provisioning, push, storage, vaults};

/// How long a request for changes stays open.
const POLL: Duration = Duration::from_secs(25);
/// Collects changes that follow each other, so that not every single one makes
/// all open requests look for something new.
const SETTLE: Duration = Duration::from_millis(250);
/// Requests for changes that one user can keep open, about one per device.
const MAX_WAITING: usize = 50;

/// Larger answers count as memory of the client until it has taken them.
const SMALL_ANSWER: usize = 16 << 10;

/// An answer, and what has to be kept until the client has taken it.
struct Packed {
    json: Vec<u8>,
    held: Hold,
}

impl Packed {
    fn new<K>(answer: &impl Serialize, mut share: Share<K>) -> Result<Self, Error>
    where
        K: Copy + Hash + Ord + Send + Sync + 'static,
    {
        let json = serde_json::to_vec(answer).map_err(|e| Error::Internal(e.to_string()))?;
        // Calls that change something have small ones.
        let fits = json.len() <= SMALL_ANSWER || share.grow(json.len());
        ensure(fits, ErrorCode::TooManyRequests)?;
        Ok(Packed {
            json,
            held: Hold::new(share),
        })
    }
}

impl IntoResponse for Packed {
    fn into_response(self) -> Response {
        let kind = [(header::CONTENT_TYPE, "application/json")];
        (Extension(self.held), kind, self.json).into_response()
    }
}

pub(crate) type Reply<T> = Result<Json<T>, Error>;
pub(crate) type Routes = Router<Arc<App>>;

pub async fn serve(app: Arc<App>, listener: TcpListener) -> Result<(), Error> {
    tokio::spawn(push::run(app.clone()));
    let proxies = app.config.proxies.clone();
    Ok(vault_http::serve(listener, router(app), proxies).await?)
}

fn router(app: Arc<App>) -> Router {
    let mut r = Router::new()
        .route("/api/info", get(info))
        .route("/healthz", get(health))
        .route(api::WaitForChanges::PATH, post(wait_for_changes))
        .route(api::ReceivePairing::PATH, post(receive_pairing))
        .route(api::LogInToOrganization::PATH, post(log_in));

    r = public::<api::RegisterStart>(r, |app, tx, _, c| app.register_start(tx, c).map(Ok));
    r = public::<api::RegisterFinish>(r, |app, tx, _, c| app.register_finish(tx, c).map(Ok));
    r = public::<api::LoginStart>(r, |app, tx, address, c| {
        app.login_start(tx, address, c).map(Ok)
    });
    r = public::<api::LoginFinish>(r, |app, tx, _, c| app.login_finish(tx, c).map(Ok));
    r = public::<api::ReconcileStart>(r, |app, _, _, c| app.reconcile_start(c).map(Ok));
    r = public::<api::ReconcileFinish>(r, |app, tx, _, c| app.reconcile_finish(tx, c).map(Ok));

    r = public::<api::SendPairing>(r, |app, _, _, c| {
        app.pairings.send(&c.pairing_id.0, c.step, c.message)?;
        Ok(Ok(api::Empty {}))
    });

    r = private::<api::OpenPairing>(r, |app, _, s, c| {
        app.pairings.open(s.user_id, c.pairing_id.0, c.message)?;
        Ok(api::Empty {})
    });
    r = private::<api::SetPush>(r, push::set);
    r = joining::<api::Logout>(r, |_, tx, s, _| accounts::logout(tx, s));
    r = joining::<api::GetAccount>(r, |_, tx, s, _| accounts::get(tx, s));
    r = private::<api::DeleteAccount>(r, |_, tx, s, c| accounts::delete(tx, s, c));
    r = joining::<api::AppendStates>(r, |app, tx, s, c| {
        storage::limited(
            tx,
            app.config.storage_limit,
            &Payer::User(s.user_id),
            || accounts::append(tx, s, c),
        )
    });
    r = private::<api::CredentialsStart>(r, |app, _, s, c| accounts::credentials_start(app, s, c));
    r = joining::<api::ReplaceCredentials>(r, |app, tx, s, c| {
        let limit = app.config.storage_limit;
        storage::limited_metadata(tx, limit, &Payer::User(s.user_id), || {
            accounts::replace_credentials(tx, limit, s, c)
        })
    });
    r = private::<api::ReplaceIdentity>(r, |app, tx, s, c| {
        let limit = app.config.storage_limit;
        storage::limited_metadata(tx, limit, &Payer::User(s.user_id), || {
            accounts::replace_identity(tx, limit, s, c)
        })
    });
    r = private::<api::FindUser>(r, |_, tx, _, c| accounts::find(tx, c));
    r = joining::<api::ListVaults>(r, |_, tx, s, _| vaults::list(tx, &s.user_id));
    r = private::<api::CreateVault>(r, |app, tx, s, c| {
        vaults::create(tx, app.config.storage_limit, &s.user_id, c)
    });
    r = joining::<api::Pull>(r, |_, tx, s, c| vaults::pull(tx, s, c));
    r = private::<api::PushVault>(r, |app, tx, s, c| {
        vaults::push(tx, app.config.storage_limit, &s.user_id, c)
    });
    r = private::<api::DeleteVault>(r, |_, tx, s, c| vaults::delete(tx, &s.user_id, c));
    r = private::<api::FetchBlobs>(r, |_, tx, s, c| vaults::blobs(tx, &s.user_id, c));

    r = private::<api::FindMissingBlobs>(r, |_, tx, s, c| vaults::missing(tx, &s.user_id, c));
    r = private::<api::UploadBlobs>(r, |app, tx, s, c| {
        vaults::upload(tx, app.config.storage_limit, &s.user_id, c)
    });
    r = private::<api::KeepBlobs>(r, |app, tx, s, c| {
        vaults::keep(tx, app.config.storage_limit, &s.user_id, c)
    });
    r = private::<api::ListMembers>(r, |_, tx, s, c| vaults::members(tx, &s.user_id, c));

    r = private::<api::ListEmergency>(r, |_, tx, s, _| emergency::list(tx, &s.user_id));
    r = private::<api::PutEmergency>(r, |app, tx, s, c| {
        let limit = app.config.storage_limit;
        storage::limited_metadata(tx, limit, &Payer::User(s.user_id), || {
            emergency::put(tx, s, c)
        })
    });
    r = private::<api::DeleteEmergency>(r, |_, tx, s, c| emergency::delete(tx, s, c));
    r = private::<api::RequestEmergency>(r, |_, tx, s, c| emergency::request(tx, s, c));
    r = private::<api::RefuseEmergency>(r, |_, tx, s, c| emergency::refuse(tx, s, c));

    r = private::<api::ListOrganizations>(r, |_, tx, s, _| organizations::list(tx, &s.user_id));
    r = private::<api::GetOrganization>(r, |_, tx, s, c| organizations::get(tx, &s.user_id, c));
    r = public::<api::PreviewOrganization>(r, |_, tx, _, c| Ok(Ok(organizations::preview(tx, c)?)));
    r = private::<api::CreateOrganization>(r, |app, tx, s, c| {
        let payer = Payer::Organization(c.org_id.0);
        storage::limited(tx, app.config.storage_limit, &payer, || {
            organizations::create(tx, &app.config, &s.user_id, c)
        })
    });
    r = private::<api::UpdateOrganization>(r, |app, tx, s, c| {
        let payer = Payer::Organization(c.org_id.0);
        storage::limited(tx, app.config.storage_limit, &payer, || {
            organizations::update(tx, &app.config, &s.user_id, c)
        })
    });
    r = private::<api::DeleteOrganization>(r, |_, tx, s, c| organizations::delete(tx, s, c));
    r = private::<api::ApproveRoot>(r, |_, tx, s, c| organizations::approve(tx, &s.user_id, c));
    r = private::<api::ListOrgVaults>(r, |_, tx, s, c| organizations::recovery(tx, &s.user_id, c));
    r = private::<api::CreateInvitation>(r, |_, tx, s, c| organizations::invite(tx, &s.user_id, c));
    r = private::<api::DeleteInvitation>(r, |_, tx, s, c| {
        organizations::delete_invitation(tx, &s.user_id, c)
    });
    r = private::<api::JoinOrganization>(r, |_, tx, s, c| organizations::join(tx, &s.user_id, c));

    r = private::<api::SetProvisioning>(r, |_, tx, s, c| provisioning::set(tx, s, c));

    r.merge(provisioning::routes()).with_state(app)
}

type Public<C> =
    fn(&App, &Transaction, IpAddr, C) -> Result<Result<<C as Call>::Response, ErrorCode>, Error>;
type Private<C> = fn(&App, &Transaction, &Session, C) -> Result<<C as Call>::Response, Error>;

/// Adds a call that needs no session. An inner error is returned to the
/// client, but the transaction is committed.
fn public<C>(router: Routes, f: Public<C>) -> Routes
where
    C: Call + Send + 'static,
    C::Response: Send + 'static,
{
    let handler = move |State(app): State<Arc<App>>,
                        Extension(client): Extension<Client>,
                        body: Body| async move {
        let address = client.address;
        let (body, share) = receive_public::<C>(&app, &client, body).await?;
        let Json(answer) = blocking(app, move |app| {
            let call = api::parse_request(&body)?;
            drop(body);
            let _permit = app.start_answer();
            let answer = app.transaction(|tx| f(app, tx, address, call))??;
            Packed::new(&answer, share)
        })
        .await?;
        Ok::<Packed, Error>(answer)
    };
    router.route(C::PATH, post(handler))
}

/// Reads the body of a call. The second value has to be kept as long as it.
async fn read<C: Call, K: Copy + Hash + Ord>(
    memory: &Arc<Memory<K>>,
    key: K,
    client: &Client,
    body: Body,
) -> Result<(Bytes, Share<K>), Error> {
    let (site, client) = (site(client.address), client.clone());
    let mut share = memory.enter(key, site, move || client.end());
    let mut is_full = false;
    let body = read_body_with(body, C::MAX_REQUEST, |length| {
        is_full = !share.grow(length);
        !is_full
    })
    .await;
    ensure(!is_full, ErrorCode::TooManyRequests)?;
    Ok((body.ok_or(ErrorCode::Malformed)?, share))
}

async fn receive_public<C: Call>(
    app: &App,
    client: &Client,
    body: Body,
) -> Result<(Bytes, Share<IpAddr>), Error> {
    if !app.admits(client.address) {
        discard_body(body, C::MAX_REQUEST).await;
        return Err(ErrorCode::TooManyRequests.into());
    }
    read::<C, _>(&app.public_memory, site(client.address), client, body).await
}

/// A request of someone who has a session.
struct Received {
    token: [u8; 32],
    user_id: Id,
    body: Bytes,
    share: Share<Id>,
}

async fn receive<C: Call>(
    app: &Arc<App>,
    client: &Client,
    headers: &HeaderMap,
    body: Body,
) -> Result<Received, Error> {
    let find = async {
        let token = token(headers)?;
        let user_id = check_token(app, client, move |app| {
            app.transaction(|tx| Ok(Session::find_any(tx, &token)?.user_id))
        })
        .await?;
        Ok((token, user_id))
    };
    match find.await {
        Ok((token, user_id)) => {
            let (body, share) = read::<C, _>(&app.memory, user_id, client, body).await?;
            Ok(Received {
                token,
                user_id,
                body,
                share,
            })
        }
        Err(error) => {
            discard_body(body, C::MAX_REQUEST).await;
            Err(error)
        }
    }
}

/// Looks up whom a token belongs to before anything else of the request is
/// read. A valid one always works, whatever others at the same address do.
pub(crate) async fn check_token(
    app: &Arc<App>,
    client: &Client,
    find: impl FnOnce(&App) -> Result<Id, Error> + Send + 'static,
) -> Result<Id, Error> {
    let site = site(client.address);
    let _turn = if app.unknown_tokens.is_spent(&site) {
        app.token_queue.acquire().await.ok()
    } else {
        None
    };
    match blocking(app.clone(), find).await {
        Ok(Json(account)) => {
            client.has_session(account);
            Ok(account)
        }
        Err(error) => {
            if matches!(error, Error::Rejected(ErrorCode::Unauthorized)) {
                app.unknown_tokens.allow(site);
            }
            Err(error)
        }
    }
}

type FindSession = fn(&Transaction, &[u8; 32]) -> Result<Session, Error>;

/// Adds a call that needs a session of a device in the account state.
fn private<C>(router: Routes, f: Private<C>) -> Routes
where
    C: Call + Send + 'static,
    C::Response: Send + 'static,
{
    with_session(router, Session::find, f)
}

/// Adds a call that new devices need to add themselves to the account state,
/// and restored servers to learn about devices.
fn joining<C>(router: Routes, f: Private<C>) -> Routes
where
    C: Call + Send + 'static,
    C::Response: Send + 'static,
{
    with_session(router, Session::find_any, f)
}

fn with_session<C>(router: Routes, find: FindSession, f: Private<C>) -> Routes
where
    C: Call + Send + 'static,
    C::Response: Send + 'static,
{
    let handler = move |State(app): State<Arc<App>>,
                        Extension(client): Extension<Client>,
                        headers: HeaderMap,
                        body: Body| async move {
        let received = receive::<C>(&app, &client, &headers, body).await?;
        let Received {
            token, body, share, ..
        } = received;
        let Json(answer) = blocking(app, move |app| {
            // Large bodies take a while, so nobody else waits for this one.
            let call = api::parse_request(&body)?;
            drop(body);
            let _permit = app.start_answer();
            let answer = app.transaction(|tx| f(app, tx, &find(tx, &token)?, call))?;
            Packed::new(&answer, share)
        })
        .await?;
        Ok::<Packed, Error>(answer)
    };
    router.route(C::PATH, post(handler))
}

pub(crate) async fn blocking<T: Send + 'static>(
    app: Arc<App>,
    f: impl FnOnce(&App) -> Result<T, Error> + Send + 'static,
) -> Reply<T> {
    tokio::task::spawn_blocking(move || f(&app))
        .await
        .map_err(|e| Error::Internal(e.to_string()))?
        .map(Json)
}

fn token(headers: &HeaderMap) -> Result<[u8; 32], Error> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .and_then(|token| token.parse::<api::Hash>().ok())
        .map(|token| token.0)
        .ok_or(ErrorCode::Unauthorized.into())
}

async fn info(State(app): State<Arc<App>>) -> Json<api::Info> {
    let mut capabilities = vec!["sharing", "pairing", "emergency", "organizations"];
    capabilities.push(api::ACCOUNT_DELETION);
    if !app.config.sso_issuers.is_empty() {
        capabilities.push("sso");
    }
    Json(api::Info {
        version: env!("CARGO_PKG_VERSION").into(),
        api: vec![1],
        capabilities: capabilities.into_iter().map(String::from).collect(),
        registration: app.config.registration,
        push_relay: app.config.push_relay.clone(),
    })
}

async fn health(State(app): State<Arc<App>>) -> Reply<api::Empty> {
    blocking(app, |app| {
        app.transaction(|tx| crate::db::meta(tx, "server_id"))?;
        Ok(api::Empty {})
    })
    .await
}

/// Asks the identity provider, which must not happen during a transaction.
async fn log_in(
    State(app): State<Arc<App>>,
    Extension(client): Extension<Client>,
    headers: HeaderMap,
    body: Body,
) -> Reply<api::Empty> {
    let received = receive::<api::LogInToOrganization>(&app, &client, &headers, body).await?;
    let (token, body) = (received.token, received.body);
    blocking(app, move |app| {
        let call = api::parse_request::<api::LogInToOrganization>(&body)?;
        logins::log_in(app, |tx| Ok(Session::find(tx, &token)?.user_id), call)
    })
    .await
}

/// Needs no session, because the new device has none.
async fn receive_pairing(
    State(app): State<Arc<App>>,
    Extension(client): Extension<Client>,
    body: Body,
) -> Result<Packed, Error> {
    let (body, share) = receive_public::<api::ReceivePairing>(&app, &client, body).await?;
    let call = api::parse_request::<api::ReceivePairing>(&body)?;
    drop(body);
    let mut changes = app.pairings.subscribe();
    let deadline = tokio::time::Instant::now() + POLL;
    loop {
        changes.borrow_and_update();
        {
            let _permit = app.builders.acquire().await;
            let message = app.pairings.message(&call.pairing_id.0, call.step)?;
            if message.is_some() || tokio::time::Instant::now() >= deadline {
                return Packed::new(&api::PairingMessage { message }, share);
            }
        }
        // After the time is up, there is one last look.
        let _ = tokio::time::timeout_at(deadline, changes.changed()).await;
    }
}

async fn wait_for_changes(
    State(app): State<Arc<App>>,
    Extension(client): Extension<Client>,
    headers: HeaderMap,
    body: Body,
) -> Reply<api::Changed> {
    let received = receive::<api::WaitForChanges>(&app, &client, &headers, body).await?;
    let (token, user_id, body) = (received.token, received.user_id, received.body);
    let _waiting = app
        .waiting
        .enter(user_id, MAX_WAITING)
        .ok_or(ErrorCode::TooManyRequests)?;
    let mut known = api::parse_request::<api::WaitForChanges>(&body)?;
    drop(body);
    known.vaults.sort_by_key(|head| head.vault_id);
    if let Some(organizations) = &mut known.organizations {
        organizations.sort_by_key(|head| head.org_id);
    }
    let known = Arc::new(known);
    let mut changes = app.subscribe();
    let deadline = tokio::time::Instant::now() + POLL;
    loop {
        changes.borrow_and_update();
        let known = known.clone();
        let Json(changed) = blocking(app.clone(), move |app| {
            app.transaction(|tx| {
                let session = Session::find(tx, &token)?;
                let organizations = if known.organizations.is_some() {
                    organizations::list(tx, &session.user_id)?.organizations
                } else {
                    Vec::new()
                };
                Ok(vaults::list(tx, &session.user_id)?.vaults != known.vaults
                    || accounts::latest_state_number(tx, &session.user_id)? != known.state_number
                    || known.emergency.is_some()
                        && emergency::list(tx, &session.user_id)?.version != known.emergency
                    || known
                        .organizations
                        .as_ref()
                        .is_some_and(|o| *o != organizations))
            })
        })
        .await?;
        if changed {
            return Ok(Json(api::Changed { changed }));
        }
        if tokio::time::timeout_at(deadline, changes.changed())
            .await
            .is_err()
        {
            return Ok(Json(api::Changed { changed: false }));
        }
        tokio::time::sleep(SETTLE).await;
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    use super::*;
    use crate::{Config, Database};

    #[tokio::test]
    async fn answers_without_a_session_count_as_memory() {
        let directory = tempfile::tempdir().unwrap();
        let config = Config {
            registration: api::RegistrationMode::Closed,
            proxies: vault_http::Proxies::None,
            storage_limit: 0,
            sso_issuers: Vec::new(),
            push_relay: None,
        };
        let database = Database::open(&directory.path().join("vault.db")).unwrap();
        let mut app = App::new(database, config).unwrap();
        Arc::get_mut(&mut app).unwrap().public_memory = Memory::new(400_000);
        for (id, length) in [(1, 60_000), (2, 90_000)] {
            let message = api::Bytes(vec![7; length]);
            app.pairings.open([id; 16], [id; 16], message).unwrap();
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(serve(app, listener));

        let receive = async |id: u8| {
            let call = api::ReceivePairing {
                pairing_id: [id; 16].into(),
                step: 0,
            };
            let body = serde_json::to_string(&call).unwrap();
            let request = format!(
                "POST {} HTTP/1.1\r\nHost: a\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                api::ReceivePairing::PATH,
                body.len()
            );
            let mut stream = TcpStream::connect(address).await.unwrap();
            stream.write_all(request.as_bytes()).await.unwrap();
            let mut answer = String::new();
            stream.read_to_string(&mut answer).await.unwrap();
            answer
        };
        assert!(receive(1).await.starts_with("HTTP/1.1 200"));
        // More than one address may use.
        assert!(receive(2).await.starts_with("HTTP/1.1 429"));
    }
}
