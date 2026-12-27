use std::net::IpAddr;

use hmac::{Hmac, KeyInit, Mac};
use rusqlite::{OptionalExtension, Transaction, params};
use sha2::{Digest, Sha256};
use vault_crypto::opaque::{Server as Opaque, Slot, session_token};
use vault_crypto::{DeviceLogin, DeviceSession, KeyBundle, Level};
use vault_http::site;
use vault_protocol as api;
use vault_protocol::ErrorCode;
use vault_state::cbor::Value;
use vault_state::{
    AccountChain, AccountState, Hash, Id, Kind, OrgRole, Role, Signed, verify_account_deletion,
};

use crate::app::{App, LoginAttempt, ensure, now, random};
use crate::organizations;
use crate::{Error, backup, db, push, vaults};

const SESSION_LIFETIME: i64 = 30 * 24 * 60 * 60;
/// How long a login counts as fresh, in seconds. Devices that are not in the
/// account state have no more time than this to add themselves to it.
const FRESH: i64 = 10 * 60;

pub(crate) struct Session {
    pub user_id: Id,
    token_hash: Hash,
    fresh: bool,
    /// Whether this is a device from the account state.
    pub listed: bool,
}

impl Session {
    pub(crate) fn device_id(&self, tx: &Transaction) -> Result<Id, Error> {
        Ok(tx.query_row(
            "SELECT device_id FROM sessions WHERE token_hash = ?1",
            [self.token_hash],
            |row| row.get(0),
        )?)
    }

    pub fn find(tx: &Transaction, token: &[u8; 32]) -> Result<Session, Error> {
        let session = Self::find_any(tx, token)?;
        ensure(session.listed, ErrorCode::Unauthorized)?;
        Ok(session)
    }

    /// Also finds sessions of devices that are not in the account state yet.
    pub fn find_any(tx: &Transaction, token: &[u8; 32]) -> Result<Session, Error> {
        let token_hash = sha256(token);
        let session = tx
            .query_row(
                "SELECT user_id, fresh_until > ?2, listed FROM sessions JOIN users ON id = user_id
                 WHERE token_hash = ?1 AND expires_at > ?2 AND status != 'blocked'",
                params![token_hash, now()],
                |row| {
                    Ok(Session {
                        user_id: row.get(0)?,
                        token_hash,
                        fresh: row.get(1)?,
                        listed: row.get(2)?,
                    })
                },
            )
            .optional()?
            .ok_or(ErrorCode::Unauthorized)?;
        // Checked every time, so that no session can outlive its device, no
        // matter how that has disappeared from the list.
        if session.listed {
            let state = current_state(tx, &session.user_id)?;
            let is_there = session.is_in(tx, &state)?;
            ensure(is_there, ErrorCode::Unauthorized)?;
        }
        Ok(session)
    }

    /// Whether the user can see the device of this session in their list.
    fn is_in(&self, tx: &Transaction, state: &AccountState) -> Result<bool, Error> {
        let own = self.device_id(tx)?;
        Ok(state.devices.iter().any(|device| device.id == own))
    }

    fn create(
        tx: &Transaction,
        token: &[u8; 32],
        login: &DeviceLogin,
        proof: Option<api::Bytes>,
        fresh: bool,
    ) -> Result<(), Error> {
        let now = now();
        // Otherwise someone could use the account without being in the list of
        // devices.
        let state = current_state(tx, &login.user_id)?;
        let device = state.devices.iter().find(|d| d.id == login.device_id);
        let is_listed = device
            .zip(proof)
            .is_some_and(|(device, proof)| login.is_proven(&device.public_key, &proof.0));
        let lifetime = if is_listed { SESSION_LIFETIME } else { FRESH };
        tx.execute(
            "INSERT INTO sessions
                (token_hash, user_id, device_id, fresh_until, expires_at, listed)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                sha256(token),
                login.user_id,
                login.device_id,
                if fresh { now + FRESH } else { 0 },
                now + lifetime,
                is_listed
            ],
        )?;
        Ok(())
    }

    /// Lets the session go on after its device was added to the account state.
    fn extend(&self, tx: &Transaction) -> Result<(), Error> {
        tx.execute(
            "UPDATE sessions SET expires_at = ?2, listed = 1 WHERE token_hash = ?1",
            params![self.token_hash, now() + SESSION_LIFETIME],
        )?;
        Ok(())
    }

    pub(crate) fn require_fresh(&self) -> Result<(), Error> {
        ensure(self.fresh, ErrorCode::FreshLoginRequired)
    }

    /// For what no other device could undo. After a restore, a device can go on
    /// with the history of the account without the password. If it was the wrong
    /// one, the right one still has to get the chance to object.
    fn require_settled(&self, tx: &Transaction) -> Result<(), Error> {
        ensure(self.is_settled(tx)?, ErrorCode::AccountBlocked)
    }

    fn is_settled(&self, tx: &Transaction) -> Result<bool, Error> {
        let continued_at: Option<i64> = tx.query_row(
            "SELECT continued_at FROM users WHERE id = ?1",
            [self.user_id],
            |row| row.get(0),
        )?;
        Ok(continued_at.is_none_or(|time| now() >= time + db::CATCHING_UP))
    }
}

fn sha256(data: impl AsRef<[u8]>) -> Hash {
    Sha256::digest(data).into()
}

fn normalize_email(email: &str) -> Result<String, Error> {
    let email = email.trim().to_lowercase();
    let valid = email.len() <= 254
        && !email.contains(char::is_whitespace)
        && email
            .split_once('@')
            .is_some_and(|(local, domain)| !local.is_empty() && !domain.is_empty());
    ensure(valid, ErrorCode::Invalid)?;
    Ok(email)
}

fn status(tx: &Transaction, user_id: &Id) -> Result<String, Error> {
    tx.query_row("SELECT status FROM users WHERE id = ?1", [user_id], |row| {
        row.get(0)
    })
    .optional()?
    .ok_or(ErrorCode::NotFound.into())
}

/// Unknown accounts look like those that are not pending.
fn is_pending(tx: &Transaction, user_id: &Id) -> Result<bool, Error> {
    Ok(tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM users WHERE id = ?1 AND status = 'pending')",
        [user_id],
        |row| row.get(0),
    )?)
}

/// Whether other devices may still know a newer history than the server. The
/// admin can settle that.
fn may_be_outdated(tx: &Transaction, user_id: &Id) -> Result<bool, Error> {
    if !db::is_catching_up(tx)? {
        return Ok(false);
    }
    Ok(tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM users WHERE id = ?1 AND status = 'active'
                        AND COALESCE(continued_at, 1) != 0)",
        [user_id],
        |row| row.get(0),
    )?)
}

/// Ends the sessions of devices that are not in the account state.
fn end_sessions(tx: &Transaction, state: &AccountState) -> Result<(), Error> {
    let mut query = tx.prepare(
        "SELECT device_id FROM sessions WHERE user_id = ?1
         UNION SELECT device_id FROM push_handles WHERE user_id = ?1",
    )?;
    let known: Vec<Id> = query
        .query_map([state.user_id], |row| row.get(0))?
        .collect::<Result<_, _>>()?;
    for device_id in known {
        if state.devices.iter().all(|device| device.id != device_id) {
            end_session(tx, &state.user_id, &device_id)?;
        }
    }
    Ok(())
}

fn end_session(tx: &Transaction, user_id: &Id, device_id: &Id) -> Result<(), Error> {
    tx.execute(
        "DELETE FROM sessions WHERE user_id = ?1 AND device_id = ?2",
        params![user_id, device_id],
    )?;
    push::forget(tx, user_id, device_id)?;
    Ok(())
}

fn records(tx: &Transaction, user_id: &Id) -> Result<(Vec<u8>, Vec<u8>), Error> {
    Ok(tx.query_row(
        "SELECT password_record, recovery_record FROM users WHERE id = ?1",
        [user_id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?)
}

pub(crate) fn fingerprint(tx: &Transaction, user_id: &Id) -> Result<Hash, Error> {
    Ok(tx.query_row(
        "SELECT fingerprint FROM users WHERE id = ?1",
        [user_id],
        |row| row.get(0),
    )?)
}

pub(crate) fn decode_all(items: &[api::Bytes]) -> Result<Vec<Signed>, Error> {
    items.iter().map(|s| Ok(Signed::decode(&s.0)?)).collect()
}

fn stored_states(tx: &Transaction, user_id: &Id) -> Result<Vec<api::Bytes>, Error> {
    let mut query =
        tx.prepare("SELECT data FROM account_states WHERE user_id = ?1 ORDER BY number")?;
    let rows = query.query_map([user_id], |row| row.get(0).map(api::Bytes))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// The newest one that is stored.
fn current_state(tx: &Transaction, user_id: &Id) -> Result<AccountState, Error> {
    let state: Vec<u8> = tx.query_row(
        "SELECT data FROM account_states WHERE user_id = ?1 ORDER BY number DESC LIMIT 1",
        [user_id],
        |row| row.get(0),
    )?;
    let signed = Signed::decode(&state)?;
    Ok(AccountState::decode(signed.verify(Kind::AccountState)?.0)?)
}

/// Verifies a complete chain and stores it in place of the old one.
fn replace_states(
    tx: &Transaction,
    user_id: &Id,
    fingerprint: &Hash,
    states: &[api::Bytes],
) -> Result<AccountState, Error> {
    let chain = AccountChain::open(user_id, fingerprint, &decode_all(states)?)?;
    tx.execute("DELETE FROM account_states WHERE user_id = ?1", [user_id])?;
    for (number, state) in (1i64..).zip(states) {
        tx.execute(
            "INSERT INTO account_states (user_id, number, data) VALUES (?1, ?2, ?3)",
            params![user_id, number, state.0],
        )?;
    }
    Ok(chain.current().clone())
}

/// Checks that each account belongs to its fingerprint, for a backup.
pub(crate) fn verify_all(tx: &Transaction) -> Result<Vec<String>, Error> {
    let verify = |user_id: &Id, fingerprint: &Hash, bundle: &[u8]| {
        KeyBundle::verify(&Signed::decode(bundle)?, user_id, fingerprint, 1)?;
        let states = decode_all(&stored_states(tx, user_id)?)?;
        AccountChain::open(user_id, fingerprint, &states)?;
        Ok(())
    };
    let mut problems = Vec::new();
    let mut query = tx.prepare("SELECT id, fingerprint, key_bundle FROM users")?;
    let users: Vec<(Id, Hash, Vec<u8>)> = query
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
        .collect::<Result<_, _>>()?;
    for (user_id, fingerprint, bundle) in users {
        let result = verify(&user_id, &fingerprint, &bundle);
        if let Some(problem) = backup::problem(result, "account", &user_id)? {
            tx.execute(
                "UPDATE users SET status = 'blocked' WHERE id = ?1",
                [user_id],
            )?;
            problems.push(problem);
        }
    }
    Ok(problems)
}

/// Appends states and ends the sessions of removed devices.
fn append_states(
    tx: &Transaction,
    session: &Session,
    new: &[api::Bytes],
) -> Result<AccountState, Error> {
    let fingerprint = fingerprint(tx, &session.user_id)?;
    let stored = stored_states(tx, &session.user_id)?;
    let mut chain = AccountChain::open(&session.user_id, &fingerprint, &decode_all(&stored)?)?;
    let old = chain.current().clone();
    let states = decode_all(new)?;
    // A state with a known number was created without seeing the newest one.
    for signed in &states {
        let (payload, _) = signed.verify(Kind::AccountState)?;
        let number = AccountState::decode(payload)?.number;
        ensure(number > old.number, ErrorCode::Conflict)?;
    }
    chain.advance(&states)?;
    for (number, state) in (old.number as i64 + 1..).zip(new) {
        tx.execute(
            "INSERT INTO account_states (user_id, number, data) VALUES (?1, ?2, ?3)",
            params![session.user_id, number, state.0],
        )?;
    }
    let state = chain.current().clone();

    // Nobody can leave the list and go on, or change it without being in it.
    ensure(session.is_in(tx, &state)?, ErrorCode::Forbidden)?;
    if !session.listed {
        // It can only add itself, and not pretend to be one that is there.
        ensure(!session.is_in(tx, &old)?, ErrorCode::Forbidden)?;
        session.extend(tx)?;
    }
    let mut removed = old.devices;
    removed.retain(|device| state.devices.iter().all(|d| d.id != device.id));
    if !removed.is_empty() {
        session.require_fresh()?;
    }
    for device in removed {
        end_session(tx, &session.user_id, &device.id)?;
    }
    Ok(state)
}

fn records_match(state: &AccountState, opaque_record: &[u8], recovery_record: &[u8]) -> bool {
    state.opaque_record == Some(sha256(opaque_record))
        && state.recovery_record == sha256(recovery_record)
}

/// Checks the formats and returns the fingerprint of the identity key.
fn check_credentials(user_id: &Id, new: &api::Credentials) -> Result<Hash, Error> {
    Level::from_number(new.level)?;
    Opaque::check_record(&new.opaque_record.0)?;
    Opaque::check_record(&new.recovery_record.0)?;
    let bundle = Signed::decode(&new.key_bundle.0)?;
    let (_, fingerprint) = bundle.verify(Kind::KeyBundle)?;
    KeyBundle::verify(&bundle, user_id, &fingerprint, 1)?;
    Ok(fingerprint)
}

impl App {
    pub(crate) fn register_start(
        &self,
        tx: &Transaction,
        request: api::RegisterStart,
    ) -> Result<api::RegisterStarted, Error> {
        ensure(
            self.config.registration != api::RegistrationMode::Closed,
            ErrorCode::RegistrationClosed,
        )?;
        let requested = request.user_id.0;
        let exists: bool = tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM users WHERE id = ?1
                UNION ALL SELECT 1 FROM deleted_users WHERE id = ?1)",
            [requested],
            |row| row.get(0),
        )?;
        // The answer for an existing account would let anyone test passwords
        // without the limit for logins. This one is useless, but looks alike.
        let user_id = if exists {
            self.keyed_id(&[b"register\0", &requested])?
        } else {
            requested
        };
        self.registration_responses(
            &user_id,
            &request.password_request,
            &request.recovery_request,
        )
    }

    fn registration_responses(
        &self,
        user_id: &Id,
        password: &api::Bytes,
        recovery: &api::Bytes,
    ) -> Result<api::RegisterStarted, Error> {
        let password = self.opaque.register(&password.0, user_id, Slot::Password)?;
        let recovery = self.opaque.register(&recovery.0, user_id, Slot::Recovery)?;
        Ok(api::RegisterStarted {
            password_response: password.into(),
            recovery_response: recovery.into(),
        })
    }

    pub(crate) fn register_finish(
        &self,
        tx: &Transaction,
        request: api::RegisterFinish,
    ) -> Result<api::Empty, Error> {
        match self.config.registration {
            api::RegistrationMode::Open => {}
            api::RegistrationMode::Closed => return Err(ErrorCode::RegistrationClosed.into()),
            api::RegistrationMode::Organizations
                if organizations::allows_registration(tx, request.invitation.as_ref())? => {}
            api::RegistrationMode::Invite | api::RegistrationMode::Organizations => {
                let code = request.invite.unwrap_or_default();
                let used = tx.execute(
                    "DELETE FROM invites WHERE code_hash = ?1 AND expires_at > ?2",
                    params![sha256(code), now()],
                )?;
                ensure(used == 1, ErrorCode::RegistrationClosed)?;
            }
        }
        let user_id = request.user_id.0;
        let email = normalize_email(&request.email)?;
        // Others would take it for another address.
        ensure(!email.contains(api::is_hidden), ErrorCode::Invalid)?;
        let new = request.credentials;
        let fingerprint = check_credentials(&user_id, &new)?;
        let exists: bool = tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM users WHERE id = ?1 OR email = ?2
                UNION ALL SELECT 1 FROM deleted_users WHERE id = ?1)",
            params![user_id, email],
            |row| row.get(0),
        )?;
        ensure(!exists, ErrorCode::Taken)?;
        tx.execute(
            "INSERT INTO users (id, email, status, fingerprint, level, password_record,
                password_wrap, recovery_record, recovery_wrap, identity, key_bundle)
             VALUES (?1, ?2, 'active', ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                user_id,
                email,
                fingerprint,
                new.level as i64,
                new.opaque_record.0,
                new.password_wrap.0,
                new.recovery_record.0,
                new.recovery_wrap.0,
                new.identity.0,
                new.key_bundle.0,
            ],
        )?;
        let state = replace_states(tx, &user_id, &fingerprint, &request.states)?;
        ensure(
            state.opaque_level == new.level
                && records_match(&state, &new.opaque_record.0, &new.recovery_record.0),
            ErrorCode::Invalid,
        )?;
        for vault in request.vaults {
            vaults::create(tx, self.config.storage_limit, &user_id, vault)?;
        }
        Ok(api::Empty {})
    }

    pub(crate) fn login_start(
        &self,
        tx: &Transaction,
        address: IpAddr,
        request: api::LoginStart,
    ) -> Result<api::LoginStarted, Error> {
        let email = normalize_email(&request.email)?;
        let client = (email.clone(), site(address));
        // Counted here and not at the end, because the answer already shows
        // whether a password is right.
        ensure(
            self.attempts_by_login.allow(client.clone())
                && (self.known_logins.contains(&client.0, client.1)
                    || self.attempts_by_email.allow(email.clone())),
            ErrorCode::TooManyRequests,
        )?;
        let (query, slot) = match request.slot {
            api::Slot::Password => (
                "SELECT id, level, password_record FROM users WHERE email = ?1",
                Slot::Password,
            ),
            api::Slot::Recovery => (
                "SELECT id, level, recovery_record FROM users WHERE email = ?1",
                Slot::Recovery,
            ),
        };
        let user: Option<(Id, i64, Vec<u8>)> = tx
            .query_row(query, [&email], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })
            .optional()?;
        let (user_id, level, record) = match &user {
            Some((id, level, record)) => (*id, *level as u64, Some(record.as_slice())),
            None => (
                self.keyed_id(&[email.as_bytes()])?,
                Level::CURRENT as u64,
                None,
            ),
        };
        let (state, response) =
            self.opaque
                .start_login(&request.request.0, &user_id, slot, record)?;
        let login_id: Id = random()?;
        let attempt = LoginAttempt {
            user_id: user.map(|(id, ..)| id),
            state,
            client,
        };
        self.logins.insert(login_id, attempt);
        Ok(api::LoginStarted {
            login_id: login_id.into(),
            user_id: user_id.into(),
            level,
            response: response.into(),
        })
    }

    /// An id that only this server can derive. It is stable, so that repeated
    /// requests for an unknown address look like those for an account.
    fn keyed_id(&self, input: &[&[u8]]) -> Result<Id, Error> {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.enumeration_key)
            .map_err(|e| Error::Internal(e.to_string()))?;
        for part in input {
            mac.update(part);
        }
        let digest: Hash = mac.finalize().into_bytes().into();
        digest
            .first_chunk()
            .copied()
            .ok_or_else(|| Error::Internal("digest is too short".into()))
    }

    pub(crate) fn login_finish(
        &self,
        tx: &Transaction,
        request: api::LoginFinish,
    ) -> Result<api::Empty, Error> {
        let attempt = self
            .logins
            .take(&request.login_id.0)
            .ok_or(ErrorCode::Unauthorized)?;
        let session_key = attempt.state.finish(&request.finalization.0)?;
        let user_id = attempt.user_id.ok_or(ErrorCode::Unauthorized)?;
        match status(tx, &user_id)?.as_str() {
            "active" => {}
            "pending" => return Err(ErrorCode::ReconcileRequired.into()),
            _ => return Err(ErrorCode::AccountBlocked.into()),
        }
        let token = session_token(&session_key)?;
        let login = DeviceLogin {
            user_id,
            device_id: request.device_id.0,
            session: DeviceSession::Token(sha256(token)),
        };
        Session::create(tx, &token, &login, request.device_proof, true)?;
        let (email, site) = attempt.client;
        self.known_logins.insert(email, site);
        Ok(api::Empty {})
    }

    pub(crate) fn reconcile_start(
        &self,
        tx: &Transaction,
        request: api::ReconcileStart,
    ) -> Result<api::ReconcileStarted, Error> {
        let user_id = request.user_id.0;
        // After a restore, the answer does not depend on the account, because
        // active ones may have to do this as well.
        ensure(
            is_pending(tx, &user_id)? || db::is_catching_up(tx)?,
            ErrorCode::Forbidden,
        )?;
        let nonce: Hash = random()?;
        self.challenges.insert(nonce, user_id);
        Ok(api::ReconcileStarted {
            server_id: self.server_id.into(),
            nonce: nonce.into(),
        })
    }

    /// The inner error is reported to the client while the account stays
    /// blocked.
    pub(crate) fn reconcile_finish(
        &self,
        tx: &Transaction,
        request: api::ReconcileFinish,
    ) -> Result<Result<api::Reconciled, ErrorCode>, Error> {
        let user_id = request.user_id.0;
        // Another device may have been faster, but with an older state. It can
        // even have been removed since.
        let is_pending = is_pending(tx, &user_id)?;
        ensure(
            is_pending || may_be_outdated(tx, &user_id)?,
            ErrorCode::Forbidden,
        )?;

        let signed = Signed::decode(&request.challenge.0)?;
        let (payload, signer) = signed.verify(Kind::ServerChallenge)?;
        let [version, server_id, nonce, subject, device_id] = Value::decode(payload)?.fields()?;
        let nonce: Hash = nonce.fixed()?;
        let device_id: Id = device_id.fixed()?;
        ensure(
            version.uint()? == 1
                && server_id.fixed::<16>()? == self.server_id
                && subject.fixed::<16>()? == user_id
                && self.challenges.take(&nonce) == Some(user_id),
            ErrorCode::Unauthorized,
        )?;
        // A replaced identity key cannot be told apart from an attacker's.
        // Rejecting it leaves the decision to the admin.
        let fingerprint = fingerprint(tx, &user_id)?;
        ensure(signer == fingerprint, ErrorCode::Unauthorized)?;

        let stored = stored_states(tx, &user_id)?;
        if !starts_with(&request.states, &stored)? {
            // The device may simply have an older state than the server.
            if starts_with(&stored, &request.states)? {
                let code = if is_pending {
                    ErrorCode::Conflict
                } else {
                    ErrorCode::Forbidden
                };
                return Err(code.into());
            }
            // Only a valid chain of the account proves that there are two. The
            // server cannot know which one is right, also if one was faster.
            AccountChain::open(&user_id, &fingerprint, &decode_all(&request.states)?)?;
            tx.execute(
                "UPDATE users SET status = 'blocked' WHERE id = ?1",
                [user_id],
            )?;
            return Ok(Err(ErrorCode::AccountBlocked));
        }
        let has_more = request.states.len() > stored.len();
        ensure(is_pending || has_more, ErrorCode::Forbidden)?;
        let state = replace_states(tx, &user_id, &fingerprint, &request.states)?;
        let login = DeviceLogin {
            user_id,
            device_id,
            session: DeviceSession::Challenge {
                server_id: self.server_id,
                nonce,
            },
        };
        let device = state.devices.iter().find(|d| d.id == device_id);
        let proof = request.device_proof;
        let is_proven = device
            .zip(proof.as_ref())
            .is_some_and(|(device, proof)| login.is_proven(&device.public_key, &proof.0));
        ensure(is_proven, ErrorCode::Unauthorized)?;
        let (opaque_record, recovery_record) = records(tx, &user_id)?;
        let current = records_match(&state, &opaque_record, &recovery_record);
        // Nobody can log in with old credentials until the new ones are there.
        tx.execute(
            "UPDATE users SET status = ?2, continued_at = COALESCE(?3, continued_at)
             WHERE id = ?1",
            params![
                user_id,
                if current { "active" } else { "pending" },
                has_more.then(now)
            ],
        )?;
        end_sessions(tx, &state)?;
        let token: Hash = random()?;
        // With the right credentials there, the device can use the password.
        Session::create(tx, &token, &login, proof, !current)?;
        Ok(Ok(api::Reconciled {
            token: token.into(),
            credentials_outdated: !current,
        }))
    }
}

/// Compares payloads, because signatures are not part of a state's identity.
fn starts_with(states: &[api::Bytes], prefix: &[api::Bytes]) -> Result<bool, Error> {
    let payloads = |states: &[api::Bytes]| -> Result<Vec<Vec<u8>>, Error> {
        decode_all(states)?
            .iter()
            .map(|s| Ok(s.verify(Kind::AccountState)?.0.to_vec()))
            .collect()
    };
    Ok(payloads(states)?.starts_with(&payloads(prefix)?))
}

pub(crate) fn logout(tx: &Transaction, session: &Session) -> Result<api::Empty, Error> {
    // Without a proof, the id can be the one of another device.
    if session.listed {
        push::forget(tx, &session.user_id, &session.device_id(tx)?)?;
    }
    tx.execute(
        "DELETE FROM sessions WHERE token_hash = ?1",
        [session.token_hash],
    )?;
    Ok(api::Empty {})
}

pub(crate) fn get(tx: &Transaction, session: &Session) -> Result<api::Account, Error> {
    let states = stored_states(tx, &session.user_id)?;
    let unsettled = !session.is_settled(tx)?;
    Ok(tx.query_row(
        "SELECT email, level, password_record, password_wrap, recovery_record, recovery_wrap,
            identity, key_bundle
         FROM users WHERE id = ?1",
        [session.user_id],
        |row| {
            Ok(api::Account {
                user_id: session.user_id.into(),
                email: row.get(0)?,
                credentials: api::Credentials {
                    level: row.get::<_, i64>(1)? as u64,
                    opaque_record: api::Bytes(row.get(2)?),
                    password_wrap: api::Bytes(row.get(3)?),
                    recovery_record: api::Bytes(row.get(4)?),
                    recovery_wrap: api::Bytes(row.get(5)?),
                    identity: api::Bytes(row.get(6)?),
                    key_bundle: api::Bytes(row.get(7)?),
                },
                states,
                unsettled,
            })
        },
    )?)
}

/// Deletes everything about a user except for what others have signed. Vaults
/// the user owns disappear for all members.
pub(crate) fn delete(
    tx: &Transaction,
    session: &Session,
    request: api::DeleteAccount,
) -> Result<api::Empty, Error> {
    session.require_fresh()?;
    session.require_settled(tx)?;
    let user_id = session.user_id;
    let statement = verify_account_deletion(&Signed::decode(&request.statement.0)?)?;
    ensure(
        statement.user_id == user_id && statement.signer == fingerprint(tx, &user_id)?,
        ErrorCode::Invalid,
    )?;
    // The other owners have to replace the root key first. Without any, nobody
    // could manage the organization anymore.
    let is_owner: bool = tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM org_members WHERE user_id = ?1 AND role = ?2)",
        params![user_id, OrgRole::Owner as i64],
        |row| row.get(0),
    )?;
    ensure(!is_owner, ErrorCode::Forbidden)?;
    tx.execute(
        "DELETE FROM vaults WHERE org_id IS NULL
         AND id IN (SELECT vault_id FROM members WHERE user_id = ?1 AND role = ?2)",
        params![user_id, Role::Owner as i64],
    )?;
    for query in [
        "DELETE FROM members WHERE user_id = ?1",
        "DELETE FROM grants WHERE user_id = ?1",
        "DELETE FROM org_members WHERE user_id = ?1",
        "DELETE FROM org_logins WHERE user_id = ?1",
        "DELETE FROM users WHERE id = ?1",
    ] {
        tx.execute(query, [user_id])?;
    }
    tx.execute(
        "INSERT INTO deleted_users (id, statement) VALUES (?1, ?2)",
        params![user_id, request.statement.0],
    )?;
    Ok(api::Empty {})
}

/// Statements of those users who have deleted their account. They are only for
/// lists with the same identity.
pub(crate) fn deletions(
    tx: &Transaction,
    users: impl Iterator<Item = (Id, Hash)>,
) -> Result<Vec<api::Bytes>, Error> {
    let mut query =
        tx.prepare("SELECT statement FROM deleted_users WHERE id = ?1 AND statement IS NOT NULL")?;
    let mut statements = Vec::new();
    for (user, fingerprint) in users {
        let statement: Option<Vec<u8>> = query.query_row([user], |row| row.get(0)).optional()?;
        let Some(statement) = statement else {
            continue;
        };
        // One that cannot be read says nothing, but the others still count.
        let deletion = Signed::decode(&statement).and_then(|s| verify_account_deletion(&s));
        if deletion.is_ok_and(|deletion| deletion.signer == fingerprint) {
            statements.push(api::Bytes(statement));
        }
    }
    Ok(statements)
}

pub(crate) fn append(
    tx: &Transaction,
    session: &Session,
    request: api::AppendStates,
) -> Result<api::Empty, Error> {
    let (opaque_record, recovery_record) = records(tx, &session.user_id)?;
    let state = append_states(tx, session, &request.states)?;
    ensure(
        records_match(&state, &opaque_record, &recovery_record),
        ErrorCode::Invalid,
    )?;
    Ok(api::Empty {})
}

pub(crate) fn credentials_start(
    app: &App,
    session: &Session,
    request: api::CredentialsStart,
) -> Result<api::RegisterStarted, Error> {
    session.require_fresh()?;
    app.registration_responses(
        &session.user_id,
        &request.password_request,
        &request.recovery_request,
    )
}

pub(crate) fn replace_credentials(
    tx: &Transaction,
    limit: u64,
    session: &Session,
    request: api::ReplaceCredentials,
) -> Result<api::Empty, Error> {
    session.require_fresh()?;
    let new = request.credentials;
    let fingerprint = check_credentials(&session.user_id, &new)?;
    let state = append_states(tx, session, &request.states)?;
    ensure(
        state.identity == fingerprint
            && state.opaque_level == new.level
            && records_match(&state, &new.opaque_record.0, &new.recovery_record.0),
        ErrorCode::Invalid,
    )?;
    let old_wrap: Vec<u8> = tx.query_row(
        "SELECT password_wrap FROM users WHERE id = ?1",
        [session.user_id],
        |row| row.get(0),
    )?;
    store_credentials(tx, &session.user_id, &fingerprint, &new)?;
    // A device that only repairs a restored server sends the same wrap again.
    if old_wrap != new.password_wrap.0 {
        forget_old_keys(tx, session)?;
    }
    for push in request.pushes {
        vaults::push(tx, limit, &session.user_id, push)?;
    }
    Ok(api::Empty {})
}

fn store_credentials(
    tx: &Transaction,
    user_id: &Id,
    fingerprint: &Hash,
    new: &api::Credentials,
) -> Result<(), Error> {
    tx.execute(
        "UPDATE users SET
            status = CASE status WHEN 'pending' THEN 'active' ELSE status END, level = ?2, password_record = ?3,
            password_wrap = ?4, recovery_record = ?5, recovery_wrap = ?6, identity = ?7,
            key_bundle = ?8, fingerprint = ?9
         WHERE id = ?1",
        params![
            user_id,
            new.level as i64,
            new.opaque_record.0,
            new.password_wrap.0,
            new.recovery_record.0,
            new.recovery_wrap.0,
            new.identity.0,
            new.key_bundle.0,
            fingerprint,
        ],
    )?;
    Ok(())
}

/// Grants under the old account key are useless, and devices that only know
/// that key have to log in again.
fn forget_old_keys(tx: &Transaction, session: &Session) -> Result<(), Error> {
    tx.execute(
        "DELETE FROM grants WHERE user_id = ?1 AND kind = 'own'",
        [session.user_id],
    )?;
    tx.execute(
        "DELETE FROM sessions WHERE user_id = ?1 AND token_hash != ?2",
        params![session.user_id, session.token_hash],
    )?;
    tx.execute(
        "DELETE FROM push_handles WHERE user_id = ?1 AND device_id != ?2",
        params![session.user_id, session.device_id(tx)?],
    )?;
    Ok(())
}

pub(crate) fn replace_identity(
    tx: &Transaction,
    limit: u64,
    session: &Session,
    request: api::ReplaceIdentity,
) -> Result<api::Empty, Error> {
    session.require_fresh()?;
    session.require_settled(tx)?;
    let new = request.credentials;
    let user_id = session.user_id;
    let new_fingerprint = check_credentials(&user_id, &new)?;
    ensure(
        new_fingerprint != fingerprint(tx, &user_id)?,
        ErrorCode::Invalid,
    )?;
    let state = replace_states(tx, &user_id, &new_fingerprint, &request.states)?;
    ensure(
        state.opaque_level == new.level
            && records_match(&state, &new.opaque_record.0, &new.recovery_record.0),
        ErrorCode::Invalid,
    )?;
    ensure(session.is_in(tx, &state)?, ErrorCode::Forbidden)?;
    store_credentials(tx, &user_id, &new_fingerprint, &new)?;
    forget_old_keys(tx, session)?;
    vaults::replace_owned(tx, limit, &user_id, request.vaults)?;
    for push in request.pushes {
        vaults::push(tx, limit, &user_id, push)?;
    }
    Ok(api::Empty {})
}

pub(crate) fn find(tx: &Transaction, request: api::FindUser) -> Result<api::User, Error> {
    tx.query_row(
        "SELECT id, email, key_bundle FROM users WHERE email = ?1",
        [normalize_email(&request.email)?],
        read_user,
    )
    .optional()?
    .ok_or(ErrorCode::NotFound.into())
}

/// Reads the columns `id`, `email` and `key_bundle`.
pub(crate) fn read_user(row: &rusqlite::Row) -> rusqlite::Result<api::User> {
    Ok(api::User {
        user_id: row.get::<_, Id>(0)?.into(),
        email: row.get(1)?,
        key_bundle: api::Bytes(row.get(2)?),
    })
}

pub(crate) fn latest_state_number(tx: &Transaction, user_id: &Id) -> Result<u64, Error> {
    let number: i64 = tx.query_row(
        "SELECT max(number) FROM account_states WHERE user_id = ?1",
        [user_id],
        |row| row.get(0),
    )?;
    Ok(number as u64)
}
