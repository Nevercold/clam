use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::Arc;

use vault_crypto::{KeyBundle, blob_hash};
use vault_protocol as api;
use vault_protocol::{ErrorCode, MAX_BLOB, MAX_FETCH, MAX_HASHES};
use vault_state::{Genesis, Hash, Id, MemberList, OrgRole, Role, Signed};

use crate::client::ItemWriter;
use crate::client::now;
use crate::organizations::current_members;
use crate::store::Store;
use crate::transport::{Transport, all_pages, call};
use crate::vault::{ABOUT, Change, KEY_REPLACED, LocalVault, Prepared, Received, own_grant};
use crate::{Client, Error, Person};

const ATTEMPTS: usize = 5;
/// Size of a batch of blobs in one request.
const BATCH: usize = 8 << 20;
/// Hashes in one push, so that there is room for the largest list of items.
pub(crate) const PUSH_HASHES: usize = 100_000;

/// Result of a sync. Problems with one vault do not affect the others.
#[derive(Debug, Default)]
pub struct Report {
    /// Shared vaults whose owner has not been verified.
    pub invitations: Vec<Invitation>,
    /// Contacts with a new identity. The user has to compare fingerprints
    /// again and pass them to [`Client::add_contact`].
    pub changed_contacts: Vec<Person>,
    pub problems: Vec<(Hash, Error)>,
    /// Vaults with items that the server does not have. Someone who may write
    /// can cause that, so the rest of the vault stays usable.
    pub incomplete: Vec<Hash>,
    /// Those of the problems that do not concern the vault itself.
    pub(crate) unfinished: Vec<Hash>,
    /// New vaults that belong to someone else.
    pub(crate) others: BTreeSet<Hash>,
}

/// A shared vault that is not opened, because its owner is not a contact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invitation {
    pub vault_id: Hash,
    /// Fingerprint of the owner. Has to be compared with the person.
    pub owner: Hash,
}

/// Downloads blobs and stores them after checking their hashes. Fails with
/// `NotFound` if the server lacks some, after storing the others.
pub(crate) fn fetch_blobs(
    transport: &dyn Transport,
    token: Option<&api::Hash>,
    store: &Store,
    vault_id: &Hash,
    hashes: &[Hash],
) -> Result<(), Error> {
    let fetch = |hashes: &[Hash]| fetch_chunks(transport, token, store, vault_id, hashes);
    match hashes.chunks(MAX_FETCH).try_for_each(fetch) {
        Err(Error::Refused(ErrorCode::NotFound)) => {}
        other => return other,
    }
    let mut missing = HashSet::new();
    for hashes in hashes.chunks(MAX_HASHES) {
        let request = api::FindMissingBlobs {
            vault_id: (*vault_id).into(),
            hashes: hashes.iter().map(|h| (*h).into()).collect(),
        };
        let answer = call(transport, token, &request)?.hashes;
        missing.extend(answer.iter().map(|h| h.0));
    }
    let others = hashes
        .iter()
        .filter(|h| !missing.contains(*h) && !store.has_blob(h));
    let others: Vec<Hash> = others.copied().collect();
    others.chunks(MAX_FETCH).try_for_each(fetch)?;
    Err(ErrorCode::NotFound.into())
}

fn fetch_chunks(
    transport: &dyn Transport,
    token: Option<&api::Hash>,
    store: &Store,
    vault_id: &Hash,
    hashes: &[Hash],
) -> Result<(), Error> {
    for hashes in hashes.chunks(MAX_FETCH) {
        let request = api::FetchBlobs {
            vault_id: (*vault_id).into(),
            hashes: hashes.iter().map(|h| (*h).into()).collect(),
        };
        let blobs = call(transport, token, &request)?.blobs;
        let valid = blobs.len() == hashes.len()
            && blobs.iter().zip(hashes).all(|(b, h)| blob_hash(&b.0) == *h);
        if !valid {
            return Err(Error::Response);
        }
        for blob in blobs {
            store.put_blob(&blob.0)?;
        }
    }
    Ok(())
}

/// Much shorter than the time after which the server deletes blobs.
const KEEP_INTERVAL: u64 = 24 * 60 * 60 * 1000;

impl Client {
    /// Exchanges all changes with the server, including new passkeys from the
    /// AutoFill extension.
    pub fn sync(&mut self) -> Result<Report, Error> {
        if self.state.next_login.is_some() {
            // `reconnect` finds out which credentials are right.
            return Err(ErrorCode::Unauthorized.into());
        }
        match self.sync_now() {
            Err(Error::Refused(ErrorCode::Unauthorized)) => {
                self.renew_session()?;
                self.sync_now()
            }
            result => result,
        }
    }

    fn sync_now(&mut self) -> Result<Report, Error> {
        self.take_pending()?;
        self.sync_account()?;
        let mut report = self.sync_vaults()?;
        for (id, error) in self.maintain_organizations()? {
            if report.problems.iter().all(|(known, _)| *known != id) {
                report.problems.push((id, error));
                report.unfinished.push(id);
            }
        }
        if self.state.offer_files {
            self.offer_files()?;
        }
        self.keep_blobs()?;
        // The contacts may be outdated if their vault has a problem.
        let home = self.home();
        if home.is_some() && report.problems.iter().all(|(id, _)| Some(*id) != home) {
            let invitations: Vec<Hash> = report.invitations.iter().map(|i| i.vault_id).collect();
            let shared = self.shared_members(&invitations)?;
            self.remove_deleted_members(&shared)?;
            self.renew_members()?;
            self.sync_emergency()?;
            report.changed_contacts = self.changed_contacts(shared);
        }
        self.collect_garbage()?;
        self.forget_old_keys();
        Ok(report)
    }

    /// Before the keys of the account are replaced. Others can cause a problem
    /// with a vault or an organization, and nobody should have to keep a stolen
    /// device because of that, or log in somewhere first. Returns the vaults
    /// whose keys have to wait. Problems with the user's own vaults are errors.
    pub(crate) fn sync_for_new_keys(&mut self) -> Result<BTreeSet<Hash>, Error> {
        let report = self.sync()?;
        let own = self.fingerprint();
        let mut waiting = BTreeSet::new();
        for (id, error) in report.problems {
            if report.unfinished.contains(&id) || self.organizations.contains_key(&id) {
                continue;
            }
            match self.vaults.get(&id) {
                Some(vault) if vault.owner() != Some(&own) => waiting.insert(id),
                None if report.others.contains(&id) => waiting.insert(id),
                // One that this device has never opened may lose its key.
                _ => return Err(error),
            };
        }
        for (id, vault) in &self.vaults {
            if !self.has_one_history(vault) || !vault.available || self.needs_login(vault) {
                waiting.insert(*id);
            }
        }
        // The other devices may know them.
        let is_invitation = |id: &Hash| report.invitations.iter().any(|i| i.vault_id == *id);
        let others = report.others.into_iter();
        waiting.extend(others.filter(|id| !self.vaults.contains_key(id) && !is_invitation(id)));
        Ok(waiting)
    }

    /// Like [`Self::sync`], but fails if any vault has a problem. Nobody has to
    /// wait for the keys of an organization to remove a device.
    pub(crate) fn sync_all(&mut self) -> Result<(), Error> {
        let mut report = self.sync()?;
        report
            .problems
            .retain(|(id, _)| !report.unfinished.contains(id));
        match report.problems.pop() {
            Some((_, error)) => Err(error),
            None => Ok(()),
        }
    }

    pub(crate) fn sync_vaults(&mut self) -> Result<Report, Error> {
        let mut report = Report::default();
        let heads = self.call(&api::ListVaults {})?.vaults;
        let offered: Vec<Hash> = heads.iter().map(|head| head.vault_id.0).collect();
        let new: Vec<Hash> = offered
            .iter()
            .filter(|id| !self.vaults.contains_key(*id))
            .copied()
            .collect();

        // Own vaults first. One of them contains the contacts that decide
        // whether the others are trusted.
        let mut foreign = Vec::new();
        let mut in_organizations = Vec::new();
        for id in new {
            match self.pull(&id, None).and_then(|remote| {
                let genesis = Genesis::verify(&Signed::decode(&remote.genesis.0)?, &id)?;
                let owner = genesis.owner;
                if owner != self.fingerprint() || genesis.organization.is_some() {
                    report.others.insert(id);
                }
                if genesis.organization.is_some() {
                    in_organizations.push((id, genesis, remote));
                } else if owner == self.fingerprint() {
                    self.open_vault(&id, &remote)?;
                } else {
                    foreign.push((id, owner, remote));
                }
                Ok(())
            }) {
                Ok(()) => {}
                Err(Error::Network(e)) => return Err(Error::Network(e)),
                Err(error) => report.problems.push((id, error)),
            }
        }

        // Then the home vault, which has the contacts, organizations and
        // deleted vaults.
        let home = self.home();
        let mut known: Vec<Hash> = self.vaults.keys().copied().collect();
        known.sort_by_key(|id| Some(*id) != home);
        if home.is_none() {
            self.sync_organizations(&mut report)?;
        }
        for id in known {
            let result = if self.is_deleted(&id) {
                self.finish_deletion(&id, offered.contains(&id))
            } else if offered.contains(&id) {
                // Whoever has the old identity of the owner could still sign
                // changes.
                match self.vault(&id).map(|vault| vault.owner().copied()) {
                    Ok(Some(owner)) if self.is_outdated(&owner) => Err(Error::ChangedIdentity),
                    _ => self.sync_vault(&id),
                }
            } else {
                self.handle_missing(&id)
            };
            match result {
                Ok(()) => {}
                Err(Error::Network(e)) => return Err(Error::Network(e)),
                Err(error) => {
                    report.problems.push((id, error));
                }
            }
            if Some(id) == home {
                self.sync_organizations(&mut report)?;
                // The newest states are remembered there.
                let has_problem = report.problems.iter().any(|(problem, _)| *problem == id);
                if !has_problem && self.vault(&id)?.has_changes() {
                    match self.sync_vault(&id) {
                        Ok(()) => {}
                        Err(Error::Network(e)) => return Err(Error::Network(e)),
                        Err(error) => report.problems.push((id, error)),
                    }
                }
            }
        }

        for (id, genesis, remote) in in_organizations {
            if self.organization_of(&genesis).is_none() {
                // Nobody can add the user to an organization they did not join.
                let pending = self.pending_organizations();
                if pending.iter().all(|o| Some(o.id) != genesis.organization) {
                    report.others.remove(&id);
                }
                continue;
            }
            match self.open_vault(&id, &remote) {
                Ok(()) => {}
                Err(Error::Network(e)) => return Err(Error::Network(e)),
                Err(error) => report.problems.push((id, error)),
            }
        }

        for (vault_id, owner, remote) in foreign {
            if !self.is_trusted(&owner) {
                report.invitations.push(Invitation { vault_id, owner });
            } else if let Err(error) = self.open_vault(&vault_id, &remote) {
                report.problems.push((vault_id, error));
            }
        }
        report.incomplete = self.fetch_missing()?;
        self.unsynced = heads
            .into_iter()
            .map(|head| (head.vault_id.0, head.manifest.0))
            .filter(|(id, _)| {
                let has_problem = report.problems.iter().any(|(problem, _)| problem == id);
                !self.is_deleted(id) && (has_problem || !self.vaults.contains_key(id))
            })
            .collect();
        // The organization already says so.
        if self.organizations.values().any(|o| o.data.login_required) {
            let is_login = |e: &_| matches!(e, Error::Refused(api::ErrorCode::LoginRequired));
            let waiting = report.problems.iter().filter(|(_, e)| is_login(e));
            report.others.extend(waiting.map(|(id, _)| *id));
            report.problems.retain(|(_, error)| !is_login(error));
        }
        self.observe_items();
        self.save()?;
        Ok(report)
    }

    /// Tries again to load items that the server did not have. Returns the
    /// vaults that still miss some.
    fn fetch_missing(&mut self) -> Result<Vec<Hash>, Error> {
        let mut incomplete = Vec::new();
        for (id, vault) in &mut self.vaults {
            let missing = vault.missing_items(&self.store);
            if missing.is_empty() || !vault.available {
                continue;
            }
            let token = self.state.token.as_ref();
            match fetch_blobs(&*self.transport, token, &self.store, id, &missing) {
                Ok(()) => {}
                Err(Error::Network(e)) => return Err(Error::Network(e)),
                Err(_) => incomplete.push(*id),
            }
            if vault.missing_items(&self.store).len() < missing.len() {
                vault.read_items(&self.store);
            }
        }
        Ok(incomplete)
    }

    pub(crate) fn pull(
        &self,
        id: &Hash,
        vault: Option<&LocalVault>,
    ) -> Result<api::VaultState, Error> {
        let known = vault.map_or(0, |v| v.state.members().number);
        let fetch = |more: u64| {
            self.call(&api::Pull {
                vault_id: (*id).into(),
                known: vault.map(|v| (*v.state.head()).into()),
                list_number: known + more,
            })
        };
        all_pages(fetch, |answer| (&mut answer.lists, answer.more))
    }

    fn open_vault(&mut self, id: &Hash, remote: &api::VaultState) -> Result<(), Error> {
        let fetch = |hashes: &[Hash]| {
            let token = self.state.token.as_ref();
            fetch_blobs(&*self.transport, token, &self.store, id, hashes)
        };
        let genesis = Genesis::verify(&Signed::decode(&remote.genesis.0)?, id)?;
        let organization = self.organization_of(&genesis);
        let vault = LocalVault::open(&self.store, &self.keys(), id, remote, organization, fetch);
        let vault = match vault {
            Err(error) => {
                self.note_contradiction(&genesis, remote, &error);
                return Err(error);
            }
            Ok(vault) => vault,
        };
        // Replaces a share by a wrap that only depends on this account.
        if remote
            .grants
            .iter()
            .any(|g| g.kind == api::GrantKind::Share)
        {
            self.store_own_key(&vault)?;
        }
        self.vaults.insert(*id, vault);
        Ok(())
    }

    fn send_own_key(&self, vault: &LocalVault) -> Result<(), Error> {
        let (epoch, key) = vault.key()?;
        let grant = own_grant(&self.account_key, &self.user_id(), vault.id(), epoch, key)?;
        self.send(vault.id(), vault.grant_push(vec![grant]))
    }

    /// Replaces a share.
    fn store_own_key(&self, vault: &LocalVault) -> Result<(), Error> {
        match self.send_own_key(vault) {
            // Someone else was faster. The share stays usable until next time.
            Err(Error::Refused(ErrorCode::Conflict)) => Ok(()),
            other => other,
        }
    }

    pub(crate) fn sync_vault(&mut self, id: &Hash) -> Result<(), Error> {
        for _ in 0..ATTEMPTS {
            let vault = self.vault(id)?;
            let remote = self.pull(id, Some(vault))?;
            let mut vault = vault.clone();
            let fetch = |hashes: &[Hash]| {
                let token = self.state.token.as_ref();
                fetch_blobs(&*self.transport, token, &self.store, id, hashes)
            };
            let received = match vault.receive(&self.store, &self.keys(), &remote, fetch) {
                Err(error) => {
                    self.note_contradiction(vault.state.genesis(), &remote, &error);
                    return Err(error);
                }
                Ok(received) => received,
            };
            let result = match received {
                Received::Unchanged => {
                    if let Some(vault) = self.vaults.get_mut(id) {
                        vault.available = true;
                    }
                    Ok(())
                }
                Received::Updated => {
                    self.vaults.insert(*id, vault);
                    self.save()?;
                    if remote
                        .grants
                        .iter()
                        .any(|g| g.kind == api::GrantKind::Share)
                    {
                        self.store_own_key(self.vault(id)?)?;
                    }
                    Ok(())
                }
                Received::ServerBehind => {
                    let head = Signed::decode(&remote.manifest.0)?;
                    let head = vault_state::hash(
                        vault_state::Kind::Manifest,
                        head.verify(vault_state::Kind::Manifest)?.0,
                    );
                    self.catch_up(id, &head)
                }
                Received::Merged(prepared) => {
                    let mut grants = vec![vault.own_grant(&prepared, &self.keys())?];
                    if prepared.new_key {
                        let bundles = self.entitled_keys(&vault, &prepared.members)?;
                        grants.extend(vault.shares(&self.identity, &prepared, &bundles)?);
                    } else {
                        // It has changes that nobody has published yet.
                        self.require_current_members(&vault, &prepared.members)?;
                    }
                    let mut push = vault.merge_push(&prepared, grants)?;
                    self.upload_missing(id, &mut push)?;
                    self.send(id, push).and_then(|()| {
                        let new_key = prepared.new_key;
                        vault.adopt(&self.store, *prepared)?;
                        self.vaults.insert(*id, vault);
                        self.save()?;
                        if new_key {
                            self.share_again(id)
                        } else {
                            Ok(())
                        }
                    })
                }
            };
            match result.and_then(|()| self.publish(id)) {
                Err(Error::Refused(ErrorCode::Conflict)) => {}
                other => return other,
            }
        }
        Err(Error::Busy)
    }

    /// Makes up for vaults that had a problem when the keys of the account were
    /// replaced. A removed device may still know their keys.
    fn finish_keys(&mut self, id: &Hash) -> Result<(), Error> {
        self.renew_org_vault(id)?;
        let vault = self.vault(id)?;
        if self.may_rotate(vault) {
            let keys = self.entitled_keys(vault, vault.state.members())?;
            let change = Change {
                new_key: true,
                ..Change::default()
            };
            self.publish_members(id, change, &keys)?;
        } else {
            // There may be no share to fall back on.
            self.send_own_key(vault)?;
        }
        self.forget_unfinished_key(id)?;
        self.save()
    }

    /// Whether the user may give the members of a vault a new key.
    pub(crate) fn may_rotate(&self, vault: &LocalVault) -> bool {
        let own = self.fingerprint();
        let is_admin = |organization: &std::sync::Arc<vault_state::Organization>| {
            organization.current().role_of(&own) >= Some(OrgRole::Admin)
        };
        vault.role(&own) >= Some(Role::Manage) && vault.organization.as_ref().is_none_or(is_admin)
    }

    /// The keys of those members who may have the key of a vault now.
    pub(crate) fn entitled_keys(
        &self,
        vault: &LocalVault,
        list: &MemberList,
    ) -> Result<BTreeMap<Id, KeyBundle>, Error> {
        let mut members = list.members.clone();
        if let Some(organization) = &vault.organization {
            self.require_one_history(&organization.current().org_id)?;
            let current = current_members(list, organization);
            members.retain(|member| {
                let mut current = current.iter();
                current.any(|m| m.user_id == member.user_id && m.fingerprint == member.fingerprint)
            });
        }
        self.keys_for(vault.id(), &members)
    }

    /// Sends the key to all members again. A restored server may not have known
    /// all of them before it got the newest list.
    fn share_again(&self, id: &Hash) -> Result<(), Error> {
        let vault = self.vault(id)?;
        let bundles = self.entitled_keys(vault, vault.state.members())?;
        let grants = vault.current_shares(&self.identity, &bundles)?;
        if grants.is_empty() {
            return Ok(());
        }
        self.send(id, vault.grant_push(grants))
    }

    fn send(&self, id: &Hash, mut push: api::Push) -> Result<(), Error> {
        let more = push.blobs.split_off(PUSH_HASHES.min(push.blobs.len()));
        let manifest = push.manifest.clone();
        self.call(&api::PushVault {
            vault_id: (*id).into(),
            push,
        })?;
        // The server has the manifest now, and only adds the rest.
        for blobs in more.chunks(PUSH_HASHES) {
            self.call(&api::PushVault {
                vault_id: (*id).into(),
                push: api::Push {
                    manifest: manifest.clone(),
                    headers: Vec::new(),
                    lists: Vec::new(),
                    item_list: api::Bytes::default(),
                    blobs: blobs.to_vec(),
                    released: Vec::new(),
                    grants: Vec::new(),
                    recovery: None,
                },
            })?;
        }
        Ok(())
    }

    /// Uploads our last published state to a server that has the one with this
    /// hash, which can also be the same.
    fn catch_up(&self, id: &Hash, head: &Hash) -> Result<(), Error> {
        let vault = self.vault(id)?;
        let (epoch, key) = vault.key()?;
        let grant = own_grant(&self.account_key, &self.user_id(), id, epoch, key)?;
        let mut push = vault.catch_up_push(&self.identity, head, vec![grant])?;
        self.upload_missing(id, &mut push)?;
        self.send(id, push)
    }

    /// Uploads what a restored server can have lost: attachments, and the keys
    /// for members who have not fetched them yet.
    fn offer_files(&mut self) -> Result<(), Error> {
        let mut is_complete = true;
        for (id, vault) in &self.vaults {
            if !vault.available {
                continue;
            }
            let mut results = Vec::new();
            if vault.has_attachments() {
                results.push(self.catch_up(id, vault.state.head()));
            }
            if self.may_rotate(vault) && vault.state.members().members.len() > 1 {
                results.push(self.share_again(id));
            }
            for result in results {
                match result {
                    Err(Error::Network(e)) => return Err(Error::Network(e)),
                    Err(Error::Response) => is_complete = false,
                    // The vault has a problem that the report mentions, or it
                    // has just changed.
                    _ => {}
                }
            }
        }
        self.state.offer_files = !is_complete;
        self.save()
    }

    /// Tells the server once a day, and after a new key, which blobs the shared
    /// vaults need. Someone who may write can refer to any others, which would
    /// take up the storage of the owner.
    fn keep_blobs(&mut self) -> Result<(), Error> {
        let own = self.fingerprint();
        let time = now();
        let vaults = &self.vaults;
        self.state.kept.retain(|id, _| vaults.contains_key(&id.0));
        let mut done = Vec::new();
        for (id, vault) in &self.vaults {
            let Ok((epoch, _)) = vault.key() else {
                continue;
            };
            let last = self.state.kept.get(&(*id).into());
            let is_recent = last.is_some_and(|(earlier, known)| {
                *known == epoch && *earlier <= time && time - earlier < KEEP_INTERVAL
            });
            if is_recent {
                continue;
            }
            let Some(request) = vault.kept(&self.store, &own) else {
                continue;
            };
            match self.call(&request) {
                Ok(_) => done.push(((*id).into(), (time, epoch))),
                Err(Error::Network(e)) => return Err(Error::Network(e)),
                // The vault has just changed, or the server is older.
                Err(_) => {}
            }
        }
        if !done.is_empty() {
            self.state.kept.extend(done);
            self.save()?;
        }
        Ok(())
    }

    /// Publishes local changes. Fails with `Conflict` if the server has newer
    /// ones.
    fn publish(&mut self, id: &Hash) -> Result<(), Error> {
        self.replace_large_about(id)?;
        let is_unfinished = self.state.unfinished_keys.contains(&(*id).into())
            || self.unfinished_keys().contains_key(id);
        if is_unfinished && self.has_one_history(self.vault(id)?) {
            self.finish_keys(id)?;
        }
        let needs_work = |vault: &LocalVault| vault.has_changes() || self.needs_new_key(vault);
        if !needs_work(self.vault(id)?) {
            return Ok(());
        }
        // Someone who has left may have chosen the current key.
        self.renew_org_vault(id)?;
        let vault = self.vault(id)?;
        if self.needs_new_key(vault) {
            // Nothing is written with the old key anymore.
            let keys = self.member_keys(id)?;
            let change = Change {
                new_key: true,
                ..Change::default()
            };
            return self.publish_members(id, change, &keys);
        }
        if !vault.has_changes() {
            return Ok(());
        }
        if vault.role(&self.fingerprint()) < Some(Role::Write) {
            return Err(Error::NotPermitted);
        }
        self.require_current_members(vault, vault.state.members())?;
        let prepared = vault.prepare(&self.store, &self.identity, Change::default(), now())?;
        self.commit(id, prepared, Vec::new())
    }

    /// False if nobody knows who belongs to the organization of a vault.
    pub(crate) fn has_one_history(&self, vault: &LocalVault) -> bool {
        let organization = vault.state.genesis().organization;
        organization.is_none_or(|id| self.require_one_history(&id).is_ok())
    }

    /// Only the owner knows who had access in an emergency.
    fn needs_new_key(&self, vault: &LocalVault) -> bool {
        vault.owner() == Some(&self.fingerprint()) && vault.outdated_key().is_some()
    }

    /// Publishes a change of the members. `keys` are the keys of everyone who
    /// needs a new share.
    pub(crate) fn publish_members(
        &mut self,
        id: &Hash,
        mut change: Change,
        keys: &BTreeMap<Id, KeyBundle>,
    ) -> Result<(), Error> {
        let vault = self.vaults.get(id).ok_or(Error::NotFound)?;
        if change.new_key
            && let Some(replaced) = vault.outdated_key()
            && let Some(about) = vault.item(&ABOUT)
        {
            let mut about = about.clone();
            ItemWriter::new(&mut about, &mut self.clock).set(KEY_REPLACED, replaced)?;
            change.about = Some(about);
        }
        let prepared = vault.prepare(&self.store, &self.identity, change, now())?;
        let mut grants = vault.shares(&self.identity, &prepared, keys)?;
        grants.push(vault.own_grant(&prepared, &self.keys())?);
        self.commit(id, prepared, grants)
    }

    fn commit(
        &mut self,
        id: &Hash,
        prepared: Prepared,
        grants: Vec<api::Grant>,
    ) -> Result<(), Error> {
        let mut push = self.vault(id)?.push(&prepared, grants)?;
        self.upload_missing(id, &mut push)?;
        self.send(id, push)?;
        if let Some(vault) = self.vaults.get_mut(id) {
            vault.adopt(&self.store, prepared)?;
        }
        self.save()
    }

    fn upload(&self, vault_id: &Hash, hashes: &[Hash]) -> Result<(), Error> {
        let send = |blobs: Vec<api::Bytes>| {
            self.call(&api::UploadBlobs {
                vault_id: (*vault_id).into(),
                blobs,
            })
        };
        let (mut batch, mut size) = (Vec::new(), 0);
        for hash in hashes {
            let blob = self.store.blob(hash)?;
            if size + blob.len() > BATCH.max(MAX_BLOB) {
                send(std::mem::take(&mut batch))?;
                size = 0;
            }
            size += blob.len();
            batch.push(blob.into());
        }
        if !batch.is_empty() {
            send(batch)?;
        }
        Ok(())
    }

    /// Uploads the blobs of a push that the server does not have. Blocks of
    /// attachments that are not on this device either are left out, because
    /// the server would refuse the push. Another device may still have them.
    pub(crate) fn upload_missing(
        &self,
        vault_id: &Hash,
        push: &mut api::Push,
    ) -> Result<(), Error> {
        if push.blobs.is_empty() {
            return Ok(());
        }
        let (mut ours, mut lost) = (Vec::new(), HashSet::new());
        for hashes in push.blobs.chunks(MAX_HASHES) {
            let missing = self.call(&api::FindMissingBlobs {
                vault_id: (*vault_id).into(),
                hashes: hashes.to_vec(),
            })?;
            for hash in missing.hashes {
                if self.store.has_blob(&hash.0) {
                    ours.push(hash.0);
                } else {
                    lost.insert(hash.0);
                }
            }
        }
        push.blobs.retain(|h| !lost.contains(&h.0));
        self.upload(vault_id, &ours)
    }

    // Vaults that are missing on the server

    fn deletion_field(id: &Hash) -> String {
        let id: String = id.iter().map(|b| format!("{b:02x}")).collect();
        format!("deleted.{id}")
    }

    fn is_deleted(&self, id: &Hash) -> bool {
        self.home()
            .and_then(|home| self.vaults.get(&home)?.item(&ABOUT))
            .is_some_and(|about| about.get(&Self::deletion_field(id)).is_some())
    }

    /// Deletes a vault for all its members.
    pub fn delete_vault(&mut self, id: &Hash) -> Result<(), Error> {
        let vault = self.vault(id)?;
        match &vault.organization {
            None => self.require_role(id, Role::Owner)?,
            Some(o) if o.current().owners_vault == *id => return Err(Error::NotPermitted),
            Some(_) => self.require_role(id, Role::Manage)?,
        }
        let home = self.home().ok_or(Error::NotFound)?;
        if *id == home {
            return Err(Error::HomeVault);
        }
        // Recorded first, so that other devices can tell this apart from a
        // server that hides the vault.
        let field = Self::deletion_field(id);
        self.write(&home, ABOUT, |about| about.set_text(&field, ""))?;
        self.sync_all()
    }

    fn finish_deletion(&mut self, id: &Hash, offered: bool) -> Result<(), Error> {
        if offered {
            self.call(&api::DeleteVault {
                vault_id: (*id).into(),
            })?;
        }
        self.vaults.remove(id);
        Ok(())
    }

    /// Removes the local copy of a vault the server no longer offers. If it
    /// needs a new key, the other devices still know that.
    pub fn forget_vault(&mut self, id: &Hash) -> Result<(), Error> {
        if self.vault(id)?.available {
            return Err(Error::NotPermitted);
        }
        self.vaults.remove(id);
        self.state.unfinished_keys.remove(&(*id).into());
        self.save()?;
        self.collect_garbage()
    }

    /// The owner puts a vault back that a restored server does not know. For
    /// everyone else it only becomes unavailable.
    fn handle_missing(&mut self, id: &Hash) -> Result<(), Error> {
        let vault = self.vault(id)?;
        // Someone else may have deleted a vault of an organization. It is only
        // put back if the server may have lost it.
        let in_organization = vault.organization.is_some();
        let role = vault.role(&self.fingerprint());
        let (restore, is_possible) = match &vault.organization {
            None => (role == Some(Role::Owner), true),
            Some(organization) => {
                let may_be_lost =
                    self.state.offer_files || self.state.unfinished_keys.contains(&(*id).into());
                let org = self.organizations.get(&organization.current().org_id);
                let is_there = org.is_some_and(|org| org.data.available);
                (role == Some(Role::Manage) && may_be_lost, is_there)
            }
        };
        if restore && !is_possible {
            // An owner has to put the organization back first.
            self.state.unfinished_keys.insert((*id).into());
        } else if restore {
            let (epoch, key) = vault.key()?;
            let grant = own_grant(&self.account_key, &self.user_id(), id, epoch, key)?;
            let mut request = vault.create_request(&self.identity, vec![grant.clone()])?;
            // The server only takes blobs for vaults it knows.
            request.push.blobs.clear();
            match self.call(&request) {
                // Someone has deleted it.
                Err(Error::Refused(ErrorCode::Forbidden)) if in_organization => {
                    self.state.unfinished_keys.remove(&(*id).into());
                }
                result => {
                    result?;
                    self.catch_up(id, self.vault(id)?.state.head())?;
                    return self.sync_vault(id);
                }
            }
        }
        if let Some(vault) = self.vaults.get_mut(id) {
            vault.available = false;
        }
        Ok(())
    }

    pub(crate) fn collect_garbage(&self) -> Result<(), Error> {
        let used: HashSet<Hash> = self.vaults.values().flat_map(LocalVault::blobs).collect();
        self.store.retain_blobs(&used)
    }

    /// A handle that can wait for changes while the client is used elsewhere.
    pub fn watcher(&self) -> Watcher {
        Watcher {
            transport: self.transport.clone(),
            token: self.state.token,
            request: api::WaitForChanges {
                vaults: self
                    .vaults
                    .values()
                    .filter(|v| v.available && !self.unsynced.contains_key(v.id()))
                    .map(|v| (v.id(), v.state.head()))
                    // Otherwise the server would always have changes.
                    .chain(&self.unsynced)
                    .map(|(id, head)| api::Head {
                        vault_id: (*id).into(),
                        manifest: (*head).into(),
                    })
                    .collect(),
                state_number: self.chain.current().number,
                emergency: self.state.emergency.version,
                organizations: self.organization_heads(),
            },
        }
    }
}

pub struct Watcher {
    transport: Arc<dyn Transport>,
    token: Option<api::Hash>,
    request: api::WaitForChanges,
}

impl Watcher {
    /// Blocks until the server has something new, or for about 25 seconds.
    /// Returns whether a sync is needed.
    pub fn wait(&self) -> Result<bool, Error> {
        Ok(call(&*self.transport, self.token.as_ref(), &self.request)?.changed)
    }
}
