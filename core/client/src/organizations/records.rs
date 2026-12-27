//! Records of organizations in the home vault.

use super::*;

impl Client {
    /// Organizations the user has joined. All devices share them. Two devices
    /// can have joined the same one.
    pub(super) fn memberships(&self) -> BTreeMap<Hash, Membership> {
        let mut memberships = BTreeMap::new();
        // What a device wrote before it was removed does not count anymore. It
        // may have been deceived, and could not start again. Unknown devices
        // count, because the server may hide the newest account states.
        let removed = self.chain.removed().iter().chain(&self.leaving);
        let removed: BTreeSet<String> = removed.map(|id| device_state(&(*id).into())).collect();
        for (id, item) in self.records(MEMBERSHIP_TYPE) {
            let Some(org_id) = bytes(item, "organization") else {
                continue;
            };
            let fields = item.fields().map(|(name, _)| name);
            let states = fields.filter(|name| {
                *name == STATE || name.starts_with(DEVICE_STATE) && !removed.contains(*name)
            });
            let states = states.filter_map(|name| Some((name.to_owned(), bytes(item, name)?)));
            let membership = memberships.entry(org_id).or_insert_with(|| Membership {
                items: Vec::new(),
                name: item.text("title").unwrap_or_default().to_owned(),
                states: Vec::new(),
            });
            membership.items.push(*id);
            membership.states.extend(states);
        }
        memberships.retain(|_, membership| !membership.states.is_empty());
        memberships
    }

    /// Only this device writes it, so no other one can replace what this one
    /// has verified.
    pub(super) fn device_state(&self) -> String {
        device_state(&self.profile.device_id)
    }

    pub(crate) fn records(&self, kind: &'static str) -> impl Iterator<Item = (&Id, &crate::Item)> {
        let home = self.home().and_then(|id| self.vaults.get(&id));
        home.into_iter()
            .flat_map(LocalVault::items)
            .filter(move |(_, item, deleted_at)| {
                deleted_at.is_none() && item.text("type") == Some(kind)
            })
            .map(|(id, item, _)| (id, item))
    }

    /// Vaults whose key a removed device may still know, with their notes.
    pub(crate) fn unfinished_keys(&self) -> BTreeMap<Hash, Vec<Id>> {
        let mut vaults: BTreeMap<Hash, Vec<Id>> = BTreeMap::new();
        for (id, item) in self.records(UNFINISHED_TYPE) {
            if let Some(vault) = bytes(item, "vault") {
                vaults.entry(vault).or_default().push(*id);
            }
        }
        vaults
    }

    /// Leaves a note in the home vault, so that any device can replace the keys
    /// of these vaults later, and the user knows about it until then.
    pub(crate) fn note_unfinished_keys(&mut self, vaults: &BTreeSet<Hash>) -> Result<(), Error> {
        let home = self.home().ok_or(Error::NotFound)?;
        let known = self.unfinished_keys();
        for id in vaults.iter().filter(|id| !known.contains_key(*id)) {
            // Others have to replace the keys of the rest.
            if !self.may_rotate(self.vault(id)?) {
                continue;
            }
            self.create_item(&home, |item| {
                item.set_text("type", UNFINISHED_TYPE)?;
                item.set("vault", Value::Bytes(id.to_vec()))
            })?;
        }
        Ok(())
    }

    pub(crate) fn forget_unfinished_key(&mut self, vault: &Hash) -> Result<(), Error> {
        let notes = self.unfinished_keys().remove(vault);
        for note in notes.unwrap_or_default() {
            let home = self.home().ok_or(Error::NotFound)?;
            self.delete_item(&home, &note)?;
        }
        self.state.unfinished_keys.remove(&(*vault).into());
        Ok(())
    }

    pub(super) fn remember(
        &mut self,
        org_id: &Hash,
        state: &Hash,
        name: &str,
    ) -> Result<(), Error> {
        let home = self.home().ok_or(Error::NotFound)?;
        // What the devices knew before does not count for a new invitation.
        self.forget_membership(org_id)?;
        self.create_item(&home, |item| {
            item.set_text("type", MEMBERSHIP_TYPE)?;
            item.set_text("title", name)?;
            item.set("organization", Value::Bytes(org_id.to_vec()))?;
            item.set(STATE, Value::Bytes(state.to_vec()))
        })?;
        Ok(())
    }

    pub(super) fn forget_membership(&mut self, org_id: &Hash) -> Result<(), Error> {
        let home = self.home().ok_or(Error::NotFound)?;
        if let Some(membership) = self.memberships().remove(org_id) {
            for id in membership.items {
                self.delete_item(&home, &id)?;
            }
        }
        Ok(())
    }

    /// Removes everything about an organization from this account.
    pub fn forget_organization(&mut self, org_id: &Hash) -> Result<(), Error> {
        // The server could only claim that an owner has no access anymore. Their
        // copies of the keys may be the only ones.
        let state = self.organizations.get(org_id).map(|org| &org.state);
        if state.and_then(|state| self.own_role(state.current())) != Some(OrgRole::Owner) {
            self.forget_copies(org_id)?;
        }
        self.forget_membership(org_id)?;
        self.forget_history(org_id)
    }

    pub(super) fn forget_copies(&mut self, org_id: &Hash) -> Result<(), Error> {
        let copies: Vec<Id> = self.own_copies(org_id).map(|(id, _)| *id).collect();
        for id in copies {
            let home = self.home().ok_or(Error::NotFound)?;
            self.delete_item(&home, &id)?;
        }
        Ok(())
    }

    /// Removes what this device knows about an organization.
    pub(super) fn forget_history(&mut self, org_id: &Hash) -> Result<(), Error> {
        self.organizations.remove(org_id);
        self.vaults
            .retain(|_, vault| vault.state.genesis().organization != Some(*org_id));
        self.save()?;
        self.collect_garbage()
    }

    pub(super) fn invitation(&self, invitation_id: &Id) -> Option<InvitationRecord> {
        let mut records = self.records(INVITATION_TYPE);
        let (id, item) =
            records.find(|(_, item)| bytes(item, "invitation") == Some(*invitation_id))?;
        let member = match item.get("member") {
            Some(_) => Some(bytes(item, "member")?),
            None => None,
        };
        let Some(Value::Bytes(sealed)) = item.get("secret") else {
            return None;
        };
        let secret = self
            .identity
            .open_own(INVITATION_TYPE, invitation_id, sealed)
            .ok()?;
        Some(InvitationRecord {
            item_id: *id,
            note: item.text("title").unwrap_or_default().to_owned(),
            secret: Zeroizing::new(secret.as_slice().try_into().ok()?),
            member,
        })
    }

    /// Whether the server refuses everything about a vault until the user has
    /// logged in to its organization.
    pub(crate) fn needs_login(&self, vault: &LocalVault) -> bool {
        let id = vault.state.genesis().organization;
        let organization = id.and_then(|id| self.organizations.get(&id));
        organization.is_some_and(|org| org.data.login_required)
    }

    /// Fails if nobody knows who belongs to the organization.
    pub(crate) fn require_one_history(&self, id: &Hash) -> Result<(), Error> {
        if self.replacing.as_ref() == Some(id) {
            return Ok(());
        }
        self.organization(id)?.require_one_history()
    }

    pub(super) fn organization(&self, id: &Hash) -> Result<&Org, Error> {
        self.organizations.get(id).ok_or(Error::NotFound)
    }

    /// The organization a vault belongs to, if there is one and it is known.
    pub(crate) fn organization_of(&self, genesis: &Genesis) -> Option<Arc<Organization>> {
        let id = genesis.organization?;
        Some(self.organizations.get(&id)?.state.clone())
    }

    pub(super) fn update_vaults(&mut self, id: &Hash) {
        let Some(org) = self.organizations.get(id) else {
            return;
        };
        for vault in self.vaults.values_mut() {
            if vault.state.genesis().organization == Some(*id) {
                vault.organization = Some(org.state.clone());
            }
        }
    }

    pub(super) fn own_role(&self, state: &OrgState) -> Option<OrgRole> {
        state.role_of(&self.fingerprint())
    }

    pub(super) fn require_org_role(&self, id: &Hash, minimum: OrgRole) -> Result<(), Error> {
        let org = self.organization(id)?;
        org.require_one_history()?;
        if org.data.available && self.own_role(org.state.current()) >= Some(minimum) {
            Ok(())
        } else {
            Err(Error::NotPermitted)
        }
    }
}
