//! New states of an organization and the keys for them.

use super::*;

impl Client {
    /// The private keys that belong to the newest state.
    pub(super) fn org_keys(&self, id: &Hash) -> Result<OrgKeys, Error> {
        let state = self.organization(id)?.state.current();
        let mut keys = self.all_keys(state).into_values();
        let is_current = |keys: &OrgKeys| {
            keys.root() == state.root
                && keys.recovery_key().ok().as_ref() == Some(&state.recovery_key)
        };
        keys.find(is_current).ok_or(Error::NotPermitted)
    }

    /// All private keys in the owners vault, also those of a change that never
    /// happened, and the user's own copies.
    pub(super) fn all_keys(&self, state: &OrgState) -> BTreeMap<String, OrgKeys> {
        let vault = self.vaults.get(&state.owners_vault);
        let items = vault.into_iter().flat_map(LocalVault::items);
        let items = items.map(|(_, item, _)| item);
        let items = items.filter(|item| item.text("type") == Some(KEYS_TYPE));
        let mut found = Self::read_keys(items);
        let own = self.own_copies(&state.org_id);
        for (_, value) in own.flat_map(|(_, item)| item.fields()) {
            if let Value::Bytes(sealed) = value
                && let Ok(keys) = self.identity.open_own(KEYS_TYPE, &state.org_id, sealed)
                && let Ok(keys) = OrgKeys::from_bytes(&keys)
            {
                found.insert(field_name(&keys), keys);
            }
        }
        found
    }

    /// Items in the home vault with keys of an organization.
    pub(super) fn own_copies(&self, org_id: &Hash) -> impl Iterator<Item = (&Id, &crate::Item)> {
        let org_id = *org_id;
        self.records(KEYS_TYPE)
            .filter(move |(_, item)| bytes(item, "organization") == Some(org_id))
    }

    /// Stores keys in the home vault. Another owner could delete those in the
    /// owners vault, and then be the only one who has them. They are encrypted
    /// once more, because the user can give others the key of the home vault for
    /// an emergency.
    pub(super) fn keep_own_copy(&mut self, org_id: &Hash, keys: &OrgKeys) -> Result<(), Error> {
        let name = field_name(keys);
        let is_known = self
            .own_copies(org_id)
            .any(|(_, item)| item.get(&name).is_some());
        if is_known {
            return Ok(());
        }
        let sealed = self
            .identity
            .seal_own(KEYS_TYPE, org_id, &keys.to_bytes())?;
        let home = self.home().ok_or(Error::NotFound)?;
        self.create_item(&home, |item| {
            item.set_text("type", KEYS_TYPE)?;
            item.set("organization", Value::Bytes(org_id.to_vec()))?;
            item.set(&name, Value::Bytes(sealed))
        })?;
        Ok(())
    }

    /// Makes sure that the user has a copy of all keys that were ever in use,
    /// and puts them back if another owner has deleted them. Vaults without a
    /// manager may still need the old ones.
    pub(super) fn keep_root_keys(&mut self, id: &Hash) -> Result<(), Error> {
        self.require_one_history(id)?;
        let org = self.organization(id)?;
        let state = org.state.current();
        let vault_id = state.owners_vault;
        let vault = self.vaults.get(&vault_id).filter(|vault| vault.available);
        // Someone who has just become an owner may not have the vault yet.
        let Some(vault) = vault.filter(|_| org.data.available) else {
            return Ok(());
        };
        if self.own_role(state) != Some(OrgRole::Owner) {
            return Ok(());
        }
        self.org_keys(id)?;
        let is_safe = self.is_new_enough(&org.state);
        let items = vault.items().filter(|(_, item, deleted_at)| {
            deleted_at.is_none() && item.text("type") == Some(KEYS_TYPE)
        });
        let stored = Self::read_keys(items.map(|(_, item, _)| item));
        let mut used = self.all_keys(state);
        used.retain(|_, keys| was_used(&org.state, keys));
        for keys in used.values() {
            self.keep_own_copy(id, keys)?;
        }
        used.retain(|name, _| !stored.contains_key(name));
        if !is_safe || used.is_empty() {
            return Ok(());
        }
        for keys in used.values() {
            self.store_keys(&vault_id, vault_crypto::random()?, keys, None)?;
        }
        self.sync_vault(&vault_id)
    }

    /// The keys with the names of their fields.
    pub(super) fn read_keys<'a>(
        items: impl Iterator<Item = &'a crate::Item>,
    ) -> BTreeMap<String, OrgKeys> {
        let mut found = BTreeMap::new();
        for item in items {
            for (name, value) in item.fields() {
                let values = match value {
                    // Behind the keys, there is the approval.
                    Value::Array(values) if name == "next" => values.get(..1).unwrap_or_default(),
                    Value::Array(values) => values,
                    value => std::slice::from_ref(value),
                };
                for value in values {
                    if let Value::Bytes(bytes) = value
                        && let Ok(keys) = OrgKeys::from_bytes(bytes)
                    {
                        // An owner can have combined a known root key with
                        // another recovery key, which must not hide the right one.
                        found.insert(field_name(&keys), keys);
                    }
                }
            }
        }
        found
    }

    /// New keys that a current owner has chosen. A former owner can have left
    /// some as well, or can have approved theirs, so nobody may have lost the
    /// role since. If there are several, those with the most approvals count, so
    /// that nobody can start this again and again.
    pub(super) fn proposed_keys(&self, organization: &Organization) -> Option<OrgKeys> {
        let current = organization.current();
        let vault = self.vaults.get(&current.owners_vault)?;
        let data = &self.organizations.get(&current.org_id)?.data;
        let approvals = decode_all(&data.approvals).ok()?;
        let approvals: BTreeSet<(Hash, Hash)> = approvals
            .iter()
            .filter_map(|approval| vault_state::verify_approval(approval).ok())
            .filter(|(_, signer)| current.role_of(signer) == Some(OrgRole::Owner))
            .collect();
        let count = |keys: &OrgKeys| {
            let next = with_root(current, keys).map(|next| next.hash()).ok();
            approvals
                .iter()
                .filter(|(hash, _)| Some(*hash) == next)
                .count()
        };
        // The next change would remove deleted ones for good.
        let items = vault.items().filter(|(_, item, deleted_at)| {
            deleted_at.is_none() && item.text("type") == Some(KEYS_TYPE)
        });
        items
            .filter_map(|(_, item, _)| Self::check_proposal(organization, item.get("next")?))
            .min_by_key(|keys| (std::cmp::Reverse(count(keys)), keys.root()))
    }

    pub(super) fn check_proposal(organization: &Organization, next: &Value) -> Option<OrgKeys> {
        let current = organization.current();
        let Value::Array(values) = next else {
            return None;
        };
        let [Value::Bytes(keys), Value::Bytes(approval)] = values.as_slice() else {
            return None;
        };
        let keys = OrgKeys::from_bytes(keys).ok()?;
        if keys.root() == current.root {
            return None;
        }
        let approval = Signed::decode(approval).ok()?;
        let (approved, signer) = vault_state::verify_approval(&approval).ok()?;
        if current.role_of(&signer) != Some(OrgRole::Owner) {
            return None;
        }
        let states: Vec<&OrgState> = organization.states().collect();
        let mut states = states.into_iter().rev();
        states
            .by_ref()
            .take_while(|state| state.root == current.root && !has_former_owner(state, current))
            .any(|state| with_root(state, &keys).is_ok_and(|next| next.hash() == approved))
            .then_some(keys)
    }

    pub(super) fn store_keys(
        &mut self,
        vault_id: &Hash,
        id: Id,
        keys: &OrgKeys,
        next: Option<(&OrgKeys, Signed)>,
    ) -> Result<(), Error> {
        self.write(vault_id, id, |item| {
            item.set_text("type", KEYS_TYPE)?;
            for keys in std::iter::once(keys).chain(next.as_ref().map(|(next, _)| *next)) {
                let name = field_name(keys);
                if item.item().get(&name).is_none() {
                    item.set(&name, Value::Bytes(keys.to_bytes().to_vec()))?;
                }
            }
            item.set("keys", Value::Bytes(keys.to_bytes().to_vec()))?;
            let Some((next, approval)) = next else {
                return Ok(());
            };
            let next = [next.to_bytes().to_vec(), approval.encode()];
            item.set("next", Value::Array(next.map(Value::Bytes).to_vec()))
        })
    }

    /// The current keys, followed by all others. Vaults without a manager may
    /// still need an old recovery key.
    pub(super) fn recovery_keys(&self, id: &Hash) -> Result<Vec<OrgKeys>, Error> {
        let mut keys = vec![self.org_keys(id)?];
        let state = self.organization(id)?.state.current();
        let others = self.all_keys(state).into_values();
        keys.extend(others.filter(|keys| keys.root() != state.root));
        Ok(keys)
    }

    /// Creates an organization with the user as its only owner.
    pub fn create_organization(&mut self, name: &str) -> Result<Hash, Error> {
        let keys = OrgKeys::generate()?;
        let genesis = OrgGenesis {
            random: vault_crypto::random()?,
            root: keys.root(),
        };
        let org_id = genesis.org_id();
        let vault_genesis = LocalVault::genesis(&self.keys(), Some(org_id))?;
        let state = OrgState {
            org_id,
            number: 1,
            previous: None,
            root: keys.root(),
            name: name.trim().to_owned(),
            recovery_key: keys.recovery_key()?,
            owners_vault: vault_genesis.vault_id(),
            allow_export: true,
            members: vec![OrgMember {
                user_id: self.user_id(),
                fingerprint: self.fingerprint(),
                role: OrgRole::Owner,
            }],
            sso: None,
        };
        let genesis = keys.sign(Kind::OrgGenesis, genesis.encode());
        let signed = keys.sign(Kind::OrgState, state.encode());
        let organization =
            Organization::open(&org_id, &genesis, std::slice::from_ref(&signed), &[], None)?;
        let organization = Arc::new(organization);
        let (vault, request) =
            LocalVault::create(&self.keys(), vault_genesis, Some(organization.clone()))?;
        let vault_id = *vault.id();
        let data = OrgData {
            genesis: genesis.encode().into(),
            states: vec![signed.encode().into()],
            approvals: Vec::new(),
            users: Vec::new(),
            invitations: Vec::new(),
            proposal: None,
            version: None,
            available: true,
            diverged: false,
            contradictions: Vec::new(),
            login_required: false,
            deactivated: Vec::new(),
            deleted: Vec::new(),
            expected: Vec::new(),
            provisioning: false,
            logins: None,
            unverified_logins: BTreeSet::new(),
        };
        let request = api::CreateOrganization {
            org_id: org_id.into(),
            genesis: data.genesis.clone(),
            states: data.states.clone(),
            approvals: Vec::new(),
            vaults: vec![request],
        };

        // Stored before the server knows it, so that the keys can't get lost.
        let org = Org {
            state: organization,
            data,
        };
        self.organizations.insert(org_id, org);
        self.vaults.insert(vault_id, vault);
        self.describe_vault(&vault_id, name.trim(), false)?;
        self.store_keys(&vault_id, KEYS, &keys, None)?;
        self.remember(&org_id, &state.hash(), name.trim())?;
        if let Err(error) = self.call(&request) {
            self.forget_organization(&org_id)?;
            return Err(error);
        }
        self.sync_vault(&vault_id)?;
        Ok(org_id)
    }

    /// Signs and publishes a new state. `change` may be called several times if
    /// others make changes at the same time.
    pub(super) fn change_organization(
        &mut self,
        id: &Hash,
        with_root: bool,
        used_invitation: Option<Id>,
        change: impl Fn(&mut OrgState) -> Result<(), Error>,
    ) -> Result<(), Error> {
        for _ in 0..ATTEMPTS {
            self.refresh_organization(id)?;
            let org = self.organization(id)?;
            let current = org.state.current();
            let mut next = current.clone();
            change(&mut next)?;
            next.members.sort_by_key(|m| m.user_id);
            if next == *current {
                return Ok(());
            }
            // Otherwise an admin who invents a history could not be removed.
            if !takes_away(current, &next) {
                org.require_one_history()?;
            }
            next.number += 1;
            next.previous = Some(current.hash());
            let signed = if with_root {
                self.org_keys(id)?.sign(Kind::OrgState, next.encode())
            } else {
                self.identity.sign(Kind::OrgState, next.encode())
            };
            match self.publish_state(id, signed, Vec::new(), used_invitation) {
                Err(Error::Refused(ErrorCode::Conflict)) => {}
                other => return other,
            }
        }
        Err(Error::Busy)
    }

    /// Publishes a state, together with the owners vault if the owners change.
    pub(super) fn publish_state(
        &mut self,
        id: &Hash,
        signed: Signed,
        approvals: Vec<Signed>,
        used_invitation: Option<Id>,
    ) -> Result<(), Error> {
        let org = self.organization(id)?;
        let mut advanced = (*org.state).clone();
        advanced.advance(std::slice::from_ref(&signed), &approvals, None)?;
        let (old, new) = (owners(org.state.current()), owners(advanced.current()));
        let advanced = Arc::new(advanced);
        let vault_id = advanced.current().owners_vault;
        let is_known = !self.is_new_enough(&advanced);

        let mut pushes = Vec::new();
        let mut changed_vault = None;
        if old != new {
            self.sync_vault(&vault_id)?;
            let mut vault = self.vault(&vault_id)?.clone();
            vault.organization = Some(advanced.clone());
            let keys = self.org_bundles(id, &new)?;
            let change = Change {
                about: None,
                new_key: is_known,
                members: Some(new),
                root: None,
            };
            let prepared = vault.prepare(&self.store, &self.identity, change, now())?;
            let mut grants = vault.shares(&self.identity, &prepared, &keys)?;
            grants.push(vault.own_grant(&prepared, &self.keys())?);
            let mut push = vault.push(&prepared, grants)?;
            self.upload_missing(&vault_id, &mut push)?;
            pushes.push(api::PushVault {
                vault_id: vault_id.into(),
                push,
            });
            changed_vault = Some((vault, prepared));
        }

        let state: api::Bytes = signed.encode().into();
        let approvals: Vec<api::Bytes> = approvals.iter().map(|a| a.encode().into()).collect();
        self.call(&api::UpdateOrganization {
            org_id: (*id).into(),
            states: vec![state.clone()],
            approvals: approvals.clone(),
            pushes,
            used_invitation: used_invitation.map(Into::into),
        })?;
        if let Some(org) = self.organizations.get_mut(id) {
            org.data.contradictions = still_contradicting(&org.data.contradictions, &advanced);
            org.state = advanced;
            org.data.states.push(state);
            org.data.approvals.extend(approvals);
            org.data.version = None;
        }
        if let Some((mut vault, prepared)) = changed_vault {
            vault.adopt(&self.store, prepared)?;
            self.vaults.insert(vault_id, vault);
        }
        self.update_vaults(id);
        self.save()
    }

    /// Verified keys of members. Only admins get them from the server.
    pub(super) fn org_bundles(
        &self,
        id: &Hash,
        members: &[Member],
    ) -> Result<BTreeMap<Id, KeyBundle>, Error> {
        let users = &self.organization(id)?.data.users;
        let own = self.user_id();
        let others = members.iter().filter(|m| m.user_id != own);
        others
            .map(|member| {
                let user = users.iter().find(|u| u.user_id.0 == member.user_id);
                let bundle = verify_bundle(user.ok_or(Error::NotFound)?, &member.fingerprint)
                    .map_err(|_| Error::ChangedIdentity)?;
                Ok((member.user_id, bundle))
            })
            .collect()
    }

    pub fn rename_organization(&mut self, id: &Hash, name: &str) -> Result<(), Error> {
        self.change_organization(id, true, None, |state| {
            state.name = name.trim().to_owned();
            Ok(())
        })
    }

    pub fn set_allow_export(&mut self, id: &Hash, allow: bool) -> Result<(), Error> {
        self.change_organization(id, true, None, |state| {
            state.allow_export = allow;
            Ok(())
        })
    }

    /// Changes the role of a member. A former owner knows the root key, so it
    /// is replaced.
    /// The user has seen this fingerprint. An admin could replace the entry
    /// just before someone else makes the member an owner.
    pub fn set_organization_role(
        &mut self,
        id: &Hash,
        user_id: &Id,
        fingerprint: &Hash,
        role: OrgRole,
    ) -> Result<(), Error> {
        let was_owner = self.is_owner(id, user_id)?;
        self.change_organization(id, true, None, |state| {
            let mut members = state.members.iter_mut();
            let member = members
                .find(|m| m.user_id == *user_id)
                .ok_or(Error::NotFound)?;
            if member.fingerprint != *fingerprint {
                return Err(Error::ChangedIdentity);
            }
            member.role = role;
            Ok(())
        })?;
        self.after_removal(id, was_owner && role != OrgRole::Owner)
    }

    pub fn remove_organization_member(&mut self, id: &Hash, user_id: &Id) -> Result<(), Error> {
        if *user_id == self.user_id() {
            return Err(Error::NotPermitted);
        }
        let state = self.organization(id)?.state.current();
        let member = state.member(user_id).ok_or(Error::NotFound)?;
        let with_root = member.role != OrgRole::Member;
        let was_owner = member.role == OrgRole::Owner;
        self.change_organization(id, with_root, None, |state| {
            state.members.retain(|m| m.user_id != *user_id);
            Ok(())
        })?;
        self.after_removal(id, was_owner)
    }

    pub(super) fn is_owner(&self, id: &Hash, user_id: &Id) -> Result<bool, Error> {
        let member = self.organization(id)?.state.current().member(user_id);
        Ok(member.is_some_and(|m| m.role == OrgRole::Owner))
    }

    pub(super) fn after_removal(&mut self, id: &Hash, replace_root: bool) -> Result<(), Error> {
        if replace_root {
            self.replace_organization_keys(id)?;
        }
        self.maintain_organizations().map(drop)
    }

    pub fn leave_organization(&mut self, id: &Hash) -> Result<(), Error> {
        let own = self.user_id();
        let org = self.organization(id)?;
        if org.has_two_histories() {
            // Nobody can say which history to change.
            let membership = self.memberships().remove(id);
            let mut states = membership.map(|m| m.states).unwrap_or_default();
            let field = self.device_state();
            states.retain(|(name, _)| *name != field);
            if states.iter().all(|(name, _)| name == STATE) {
                // The copies of the keys stay. They may be the only ones.
                self.forget_membership(id)?;
                return self.forget_history(id);
            }
            // The other devices of the user go on with theirs, and this one
            // starts again with what they know.
            return self.follow_other_devices(id);
        }
        if self.is_owner(id, &own)? {
            return Err(Error::NotPermitted);
        }
        self.change_organization(id, false, None, |state| {
            state.members.retain(|m| m.user_id != own);
            Ok(())
        })?;
        self.forget_organization(id)
    }

    pub(super) fn follow_other_devices(&mut self, id: &Hash) -> Result<(), Error> {
        let home = self.home().ok_or(Error::NotFound)?;
        let field = self.device_state();
        let membership = self.memberships().remove(id).ok_or(Error::NotFound)?;
        for item in membership.items {
            self.write(&home, item, |item| item.remove(&field))?;
        }
        self.forget_history(id)
    }

    /// Deletes an organization with all its vaults, for everyone.
    pub fn delete_organization(&mut self, id: &Hash, password: &str) -> Result<(), Error> {
        self.require_org_role(id, OrgRole::Owner)?;
        self.reconnect(password, None)?;
        self.call(&api::DeleteOrganization {
            org_id: (*id).into(),
        })?;
        self.forget_copies(id)?;
        self.forget_organization(id)
    }
}
