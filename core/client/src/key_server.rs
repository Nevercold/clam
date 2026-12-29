//! Accounts whose keys an organization keeps on its key server. Implements
//! section 11 of `spec/keys.md`.
//!
//! They work like accounts with a separate password on each device. The key
//! server also has the password of the account and the Secret Key, so a login
//! at the identity provider is enough for a new device. The organization can
//! open these accounts.

use std::path::Path;

use serde::{Deserialize, Serialize};
use vault_crypto::opaque::Credential;
use vault_crypto::{
    KeyServerAnswer, KeyServerRequest, PasswordInput, SecretKey, blob_hash, key_server_nonce,
};
use vault_protocol as api;
use vault_protocol::ErrorCode;
use vault_sso::{Expected, Login, Provider, Verifier};
use vault_state::cbor::{Value, record};
use vault_state::{Hash, OrgState, Organization, Signed};

use crate::client::now;
use crate::kit::{Kit, PasswordKind, Passwords};
use crate::organizations::{LOGIN_REDIRECT, Link};
use crate::transport::{Http, Transport, call, with_approvals};
use crate::vault::decode_all;
use crate::{AccessHeader, Client, Error, ServerAddress, check_password};

/// Logins are used right away.
const MAX_LOGIN_AGE: u64 = 10 * 60;
const ATTEMPTS: usize = 3;

/// Where an organization keeps the keys, from its signed state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct KeyServer {
    org_id: Hash,
    address: String,
    issuer: String,
    client_id: String,
}

impl KeyServer {
    fn of(state: &OrgState) -> Option<KeyServer> {
        let sso = state.sso.as_ref()?;
        Some(KeyServer {
            org_id: state.org_id,
            address: sso.key_server.clone()?,
            issuer: sso.issuer.clone(),
            client_id: sso.client_id.clone(),
        })
    }
}

/// Where the keys of an account are, and who its owner is at the identity
/// provider. Each device keeps this for itself. In the home vault, someone with
/// a stolen device could name another key server, which would then get the new
/// keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ManagedBy {
    server: KeyServer,
    subject: String,
}

impl ManagedBy {
    pub fn to_value(&self) -> Value {
        record([
            Value::Bytes(self.server.org_id.to_vec()),
            Value::Text(self.server.address.clone()),
            Value::Text(self.server.issuer.clone()),
            Value::Text(self.server.client_id.clone()),
            Value::Text(self.subject.clone()),
        ])
    }

    pub fn from_value(value: Value) -> Result<ManagedBy, Error> {
        let [org_id, address, issuer, client_id, subject] = value.fields()?;
        let text = |value| match value {
            Value::Text(text) => Ok(text),
            _ => Err(Error::Response),
        };
        Ok(ManagedBy {
            server: KeyServer {
                org_id: org_id.fixed()?,
                address: text(address)?,
                issuer: text(issuer)?,
                client_id: text(client_id)?,
            },
            subject: text(subject)?,
        })
    }
}

/// A login that is open in the browser.
pub struct KeyLogin {
    server: KeyServer,
    request: KeyServerRequest,
    nonce: String,
    login: Login,
}

/// The answer of the key server.
struct KeyAccess {
    ticket: KeyTicket,
    account: Option<api::ManagedAccount>,
    /// The key server may have this one or not, because its answer got lost.
    unconfirmed: Option<api::ManagedAccount>,
    /// Who has logged in at the identity provider.
    subject: String,
    email: Option<String>,
}

impl KeyAccess {
    fn store(&mut self, account: api::ManagedAccount) -> Result<(), Error> {
        self.unconfirmed = Some(account.clone());
        self.ticket.store(&account)?;
        self.unconfirmed = None;
        self.account = Some(account);
        Ok(())
    }

    /// Without a hash, nobody has seen that the account exists.
    fn is_confirmed(&self) -> bool {
        let logins = self.account.iter().flat_map(|account| &account.logins);
        logins.into_iter().any(|login| login.state.is_some())
    }
}

/// Lets a client store new keys for some minutes.
pub(crate) struct KeyTicket {
    server: KeyServer,
    ticket: api::Hash,
    /// Of what the key server has.
    revision: Option<api::Hash>,
    /// The first login that the key server has, if there is another one that it
    /// may have replaced.
    newest: Option<api::ManagedLogin>,
}

/// The new one if there are two logins.
fn newest_login(account: &api::ManagedAccount) -> Option<api::ManagedLogin> {
    let newest = account.logins.first().filter(|_| account.logins.len() > 1);
    newest.cloned()
}

fn is_same_person(a: &str, b: &str) -> bool {
    a.trim().to_lowercase() == b.trim().to_lowercase()
}

impl KeyTicket {
    /// Tries again if the connection breaks. The key server notices when it has
    /// stored the same already.
    fn call<C: api::Call + Clone>(&self, request: &C) -> Result<C::Response, Error> {
        let http = Http::new(&self.server.address)?;
        let mut result = call(&http, None, request);
        for _ in 1..ATTEMPTS {
            if !matches!(result, Err(Error::Network(_))) {
                break;
            }
            result = call(&http, None, request);
        }
        result.map_err(|error| match error {
            Error::Refused(ErrorCode::Unauthorized) => Error::KeyServerLogin,
            Error::Refused(ErrorCode::Conflict) => Error::KeysChanging,
            error => error,
        })
    }

    /// Only replaces what this client has seen.
    fn store(&mut self, account: &api::ManagedAccount) -> Result<(), Error> {
        let stored = self.call(&api::StoreKeys {
            ticket: self.ticket,
            account: account.clone(),
            replaces: self.revision,
        })?;
        self.revision = Some(stored.revision);
        self.newest = newest_login(account);
        Ok(())
    }

    fn delete(&self) -> Result<(), Error> {
        self.call(&api::DeleteKeys {
            ticket: self.ticket,
            revision: self.revision,
        })?;
        Ok(())
    }
}

impl KeyLogin {
    fn start(server: KeyServer) -> Result<KeyLogin, Error> {
        let request = KeyServerRequest::generate()?;
        let nonce = key_server_nonce(&request.public_key()?);
        let provider = Provider::discover(&server.issuer)?;
        let login = provider.log_in_again(&server.client_id, LOGIN_REDIRECT, &nonce)?;
        Ok(KeyLogin {
            server,
            request,
            nonce,
            login,
        })
    }

    /// To be opened in a browser that then opens [`LOGIN_REDIRECT`].
    pub fn url(&self) -> &str {
        self.login.url()
    }

    fn finish(&self, callback: &str) -> Result<KeyAccess, Error> {
        let id_token = self.login.finish(callback)?;
        let expected = Expected {
            issuer: &self.server.issuer,
            client_id: &self.server.client_id,
            nonce: &self.nonce,
            now: now() / 1000,
            max_age: MAX_LOGIN_AGE,
        };
        let claims = Verifier::default().verify(&id_token, &expected)?;
        let request = api::OpenKeys {
            id_token,
            public_key: self.request.public_key()?.into(),
        };
        let sealed = call(&Http::new(&self.server.address)?, None, &request)?;
        let answer = self.request.open(&KeyServerAnswer {
            encapsulated: sealed.encapsulated.0,
            ciphertext: sealed.ciphertext.0,
        })?;
        let answer: api::OpenedKeys =
            serde_json::from_slice(&answer).map_err(|_| Error::Response)?;
        Ok(KeyAccess {
            ticket: KeyTicket {
                server: self.server.clone(),
                ticket: answer.ticket,
                revision: answer.revision,
                newest: answer.account.as_ref().and_then(newest_login),
            },
            account: answer.account,
            unconfirmed: None,
            subject: claims.subject,
            email: claims.email,
        })
    }
}

/// Checks that there is a key server at an address.
pub(crate) fn check_address(address: &str) -> Result<(), Error> {
    match Http::new(address)?.send("/healthz", None, None)? {
        (200, _) => Ok(()),
        _ => Err(Error::Response),
    }
}

/// Sets up a device of a person whose organization has a key server. Works for
/// the first device and for later ones.
pub struct ManagedSetup {
    link: Link,
    header: Option<AccessHeader>,
    organization: String,
    login: KeyLogin,
    access: Option<KeyAccess>,
}

impl ManagedSetup {
    /// `link` is any invitation of the organization. It can be a used one if
    /// the account already exists.
    /// `header` is for a proxy in front of the server of the account.
    pub fn start(link: &str, header: Option<AccessHeader>) -> Result<ManagedSetup, Error> {
        let link = Link::parse(link)?;
        let server = Http::new(ServerAddress {
            url: link.server.clone(),
            header: header.clone(),
        })?;
        let fetch = |known| {
            let org_id = link.org_id.into();
            call(&server, None, &api::PreviewOrganization { org_id, known })
        };
        let remote = with_approvals(
            fetch,
            |answer| (&mut answer.states, answer.more),
            |answer| &mut answer.approvals,
        );
        let remote = match remote {
            Err(Error::Refused(ErrorCode::NotFound)) => return Err(Error::NoKeyServer),
            result => result?,
        };
        let organization = Organization::open(
            &link.org_id,
            &Signed::decode(&remote.genesis.0)?,
            &decode_all(&remote.states)?,
            &decode_all(&remote.approvals)?,
            Some(&link.state),
        )?;
        let state = organization.current();
        let server = KeyServer::of(state).ok_or(Error::NoKeyServer)?;
        Ok(ManagedSetup {
            organization: state.name.clone(),
            login: KeyLogin::start(server)?,
            link,
            header,
            access: None,
        })
    }

    pub fn organization(&self) -> &str {
        &self.organization
    }

    /// Where the account is or will be.
    pub fn server(&self) -> &str {
        &self.link.server
    }

    /// Address of the identity provider.
    pub fn issuer(&self) -> &str {
        &self.login.server.issuer
    }

    /// Address of the key server.
    pub fn key_server(&self) -> &str {
        &self.login.server.address
    }

    pub fn url(&self) -> &str {
        self.login.url()
    }

    pub fn finish(&mut self, callback: &str) -> Result<(), Error> {
        let access = self.login.finish(callback)?;
        let elsewhere = |account: &api::ManagedAccount| account.server != self.link.server;
        if access.account.as_ref().is_some_and(elsewhere) {
            return Err(Error::OtherServer);
        }
        self.access = Some(access);
        Ok(())
    }

    /// Whether the person already has an account. There is none yet if creating
    /// it was interrupted.
    pub fn has_account(&self) -> bool {
        self.access.as_ref().is_some_and(KeyAccess::is_confirmed)
    }

    /// Address of the account, or a proposal for a new one.
    pub fn email(&self) -> Option<&str> {
        let access = self.access.as_ref()?;
        let account = access.account.as_ref().map(|account| &account.email);
        account.or(access.email.as_ref()).map(String::as_str)
    }

    /// Creates the account if there is none. `password` is only for this
    /// device. `email` and `invite` are for a new account. Can be repeated.
    pub fn open(
        &mut self,
        directory: &Path,
        email: &str,
        password: &str,
        invite: Option<&str>,
    ) -> Result<Client, Error> {
        // Accounts on other servers were refused before.
        let server = ServerAddress {
            url: self.link.server.clone(),
            header: self.header.clone(),
        };
        let access = self.access.as_mut().ok_or(Error::KeyServerLogin)?;
        if let Some(account) = access.unconfirmed.take() {
            access.store(account)?;
        }
        let is_confirmed = access.is_confirmed();
        let email = match &access.account {
            Some(account) if is_confirmed || email.trim().is_empty() => account.email.clone(),
            _ => email.to_owned(),
        };
        check_password(password, &email)?;
        let mut account = match &access.account {
            Some(account) => account.clone(),
            None => {
                // First to the key server. If this gets interrupted, the next
                // attempt takes the same keys.
                let account = api::ManagedAccount {
                    server: self.link.server.clone(),
                    email: email.clone(),
                    logins: vec![new_login(&Kit::generate()?)?],
                };
                access.store(account.clone())?;
                account
            }
        };
        for (index, login) in account.logins.iter().enumerate() {
            // Before this device becomes a part of the account. There is no
            // hash if creating the account was interrupted.
            let check = |client: &Client| match &login.state {
                Some(state) => client.require_state(&state.0),
                None => {
                    let state = client.chain.current().hash();
                    access.store(with_state(&account, login, Some(state.into())))
                }
            };
            match sign_in(directory, server.clone(), &account, login, password, check) {
                Err(Error::WrongPassword) => {}
                Ok(mut client) => {
                    client.remember_key_server(&access.ticket.server, &access.subject)?;
                    // The change was completed, but the old login has stayed.
                    // Another device may still be about to remove it.
                    if index == 0 && account.logins.len() > 1 {
                        let _ = access.store(with_state(&account, login, login.state));
                    }
                    return Ok(client);
                }
                result => return result,
            }
        }
        // The account has existed, so a server that refuses these keys must
        // not get a new one.
        if is_confirmed {
            return Err(Error::KeysReplaced);
        }
        // The first address may have been wrong. The keys stay the same, so that
        // no attempt can lock out another one.
        if account.email != email {
            account.email = email;
            access.store(account.clone())?;
        }
        let login = account.logins.first().ok_or(Error::Response)?;
        // The organization can recover the account, so nobody needs the
        // recovery key.
        let kit = Kit {
            secret_key: SecretKey::from_bytes(login.secret_key.0),
            ..Kit::generate()?
        };
        let passwords = Passwords {
            kind: PasswordKind::Device,
            local: password,
            account: Some(login.password.clone().into()),
        };
        let invitation = api::OrgInvitationId {
            org_id: self.link.org_id.into(),
            invitation_id: self.link.invitation_id.into(),
        };
        let mut client = Client::create(
            directory,
            server,
            &account.email,
            &passwords,
            &kit,
            invite,
            Some(invitation),
        )?;
        client.remember_key_server(&access.ticket.server, &access.subject)?;
        // Without the hash, the server could later act as if there was no
        // account and get another one. Nothing is in this one yet, so the next
        // attempt can take it over.
        let state = client.chain.current().hash();
        if let Err(error) = access.store(with_state(&account, login, Some(state.into()))) {
            client.clear()?;
            return Err(error);
        }
        Ok(client)
    }
}

/// The account with a single login.
fn with_state(
    account: &api::ManagedAccount,
    login: &api::ManagedLogin,
    state: Option<api::Hash>,
) -> api::ManagedAccount {
    let login = api::ManagedLogin {
        state,
        ..login.clone()
    };
    api::ManagedAccount {
        logins: vec![login],
        ..account.clone()
    }
}

fn new_login(kit: &Kit) -> Result<api::ManagedLogin, Error> {
    Ok(api::ManagedLogin {
        password: crate::kit::random_password()?.to_string(),
        secret_key: (*kit.secret_key.expose()).into(),
        state: None,
    })
}

fn sign_in(
    directory: &Path,
    server: ServerAddress,
    account: &api::ManagedAccount,
    login: &api::ManagedLogin,
    password: &str,
    check: impl FnOnce(&Client) -> Result<(), Error>,
) -> Result<Client, Error> {
    let secret_key = SecretKey::from_bytes(login.secret_key.0);
    let input = PasswordInput::new(&secret_key, &login.password)?;
    let mut client = Client::add_device(
        directory,
        server,
        &account.email,
        Credential::Password(input),
        check,
    )?;
    client.sync()?;
    client.state.account_password = Some(login.password.clone());
    client.profile.password_kind = PasswordKind::Device;
    client.protect(password, &secret_key)?;
    Ok(client)
}

impl Client {
    /// Where the keys of this account are. The organization can move them.
    fn key_server(&self) -> Option<KeyServer> {
        if self.password_kind() != PasswordKind::Device {
            return None;
        }
        let stored = &self.state.managed_by.as_ref()?.server;
        let organization = self.organizations.get(&stored.org_id);
        let current = organization.and_then(|org| KeyServer::of(org.state.current()));
        Some(current.unwrap_or_else(|| stored.clone()))
    }

    /// Whether an organization has the keys of this account.
    pub fn is_managed(&self) -> bool {
        self.key_server().is_some()
    }

    /// Who this person is at the identity provider, unless the organization
    /// has changed to another one. Subjects are only unique for one provider.
    fn known_subject(&self, server: &KeyServer) -> Option<&str> {
        let known = self.state.managed_by.as_ref()?;
        (known.server.issuer == server.issuer).then_some(&known.subject)
    }

    fn remember_key_server(&mut self, server: &KeyServer, subject: &str) -> Result<(), Error> {
        self.state.managed_by = Some(ManagedBy {
            server: server.clone(),
            subject: subject.to_owned(),
        });
        self.save()
    }

    pub(crate) fn forget_key_server(&mut self) -> Result<(), Error> {
        self.state.managed_by = None;
        self.save()
    }

    /// Necessary before all changes of the keys of a managed account and before
    /// deleting it, which otherwise fail with [`Error::KeyServerLogin`].
    pub fn start_key_login(&self) -> Result<KeyLogin, Error> {
        KeyLogin::start(self.key_server().ok_or(Error::NoKeyServer)?)
    }

    pub fn finish_key_login(&mut self, login: &KeyLogin, callback: &str) -> Result<(), Error> {
        let mut access = login.finish(callback)?;
        // Someone else may have logged in. The keys can be missing, for example
        // if the organization has moved to another key server. The address at
        // the identity provider can be another one than that of the account.
        let is_own = |email: &String| is_same_person(email, self.email());
        let is_same = match (self.known_subject(&access.ticket.server), &access.account) {
            // An address can belong to someone else later.
            (Some(subject), _) => subject == access.subject,
            (None, Some(account)) => is_own(&account.email),
            (None, None) => access.email.as_ref().is_some_and(is_own),
        };
        if !is_same {
            return Err(Error::ChangedIdentity);
        }
        self.remember_key_server(&access.ticket.server, &access.subject)?;
        self.put_login_back(&mut access)?;
        self.key_ticket = Some(access.ticket);
        Ok(())
    }

    /// A key server that was restored from a backup may lack the login of this
    /// account, or have an older one. Nothing happens if another device may
    /// have replaced it.
    fn put_login_back(&self, access: &mut KeyAccess) -> Result<(), Error> {
        let Some(login) = self.current_login() else {
            return Ok(());
        };
        let own = self.managed_account(vec![login.clone()]);
        let is_older = |stored: &api::ManagedAccount| {
            stored.server == own.server
                && is_same_person(&stored.email, &own.email)
                && stored.logins.iter().all(|other| {
                    other.password != login.password
                        && other
                            .state
                            .is_some_and(|s| self.require_state(&s.0).is_ok())
                })
        };
        if access.account.as_ref().is_none_or(is_older) {
            access.ticket.store(&own)?;
        }
        Ok(())
    }

    /// Fails early if [`Self::store_new_keys`] would.
    pub(crate) fn require_key_login(&self) -> Result<(), Error> {
        if self.is_managed() && self.key_ticket.is_none() {
            return Err(Error::KeyServerLogin);
        }
        Ok(())
    }

    /// Fails if [`Self::delete_stored_keys`] would, because the login was too
    /// long ago or the key server can't be reached.
    pub(crate) fn check_key_ticket(&mut self) -> Result<(), Error> {
        match (self.key_server(), self.current_login()) {
            (Some(server), Some(login)) => self.store_logins(&server, vec![login]),
            _ => Ok(()),
        }
    }

    /// The keys are worthless when the account is gone, but the person cannot
    /// create another one while they are there. Returns whether it worked.
    pub(crate) fn delete_stored_keys(&mut self) -> bool {
        let ticket = self.key_ticket.take();
        ticket.is_none_or(|ticket| ticket.delete().is_ok())
    }

    /// The credentials of this device, unless another one has replaced them.
    fn current_login(&self) -> Option<api::ManagedLogin> {
        let record = blob_hash(&self.state.account.credentials.opaque_record.0);
        if self.chain.current().opaque_record != Some(record) {
            return None;
        }
        Some(api::ManagedLogin {
            password: self.state.account_password.clone()?,
            secret_key: self.profile.secret_key,
            state: Some(self.chain.current().hash().into()),
        })
    }

    /// Gives new credentials to the key server before they are used, together
    /// with the current ones. One of them always works. `state` is the account
    /// state that comes with them.
    pub(crate) fn store_new_keys(
        &mut self,
        passwords: &Passwords,
        kit: &Kit,
        state: Hash,
    ) -> Result<(), Error> {
        let (Some(server), Some(new)) = (self.key_server(), &passwords.account) else {
            return Ok(());
        };
        let new = api::ManagedLogin {
            password: new.to_string(),
            secret_key: (*kit.secret_key.expose()).into(),
            state: Some(state.into()),
        };
        let current = self.current_login().ok_or(Error::KeysReplaced)?;
        self.store_logins(&server, vec![new, current])
    }

    /// Removes the replaced credentials from the key server. Otherwise the
    /// main server could refuse the new ones and show a new device the account
    /// as it was before. If this fails, every sync tries it again while a
    /// ticket is valid, and later the next device that is set up.
    ///
    /// Nothing happens if this device does not use the new ones, because
    /// another one may be about to replace them.
    pub(crate) fn forget_old_keys(&mut self) {
        let newest = self.key_ticket.as_ref().and_then(|t| t.newest.as_ref());
        if let (Some(server), Some(login)) = (self.key_server(), self.current_login())
            && newest.is_some_and(|new| {
                new.password == login.password && new.secret_key == login.secret_key
            })
        {
            let _ = self.store_logins(&server, vec![login]);
        }
    }

    fn managed_account(&self, logins: Vec<api::ManagedLogin>) -> api::ManagedAccount {
        api::ManagedAccount {
            server: self.server().trim_end_matches('/').to_owned(),
            email: self.email().to_owned(),
            logins,
        }
    }

    fn store_logins(
        &mut self,
        server: &KeyServer,
        logins: Vec<api::ManagedLogin>,
    ) -> Result<(), Error> {
        let account = self.managed_account(logins);
        let ticket = self.key_ticket.as_mut().filter(|t| t.server == *server);
        let result = match ticket {
            Some(ticket) => ticket.store(&account),
            None => Err(Error::KeyServerLogin),
        };
        if matches!(result, Err(Error::KeyServerLogin)) {
            self.key_ticket = None;
        }
        result
    }
}
