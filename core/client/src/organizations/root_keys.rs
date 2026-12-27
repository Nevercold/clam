//! Replaces the root key when an owner is gone.

use super::*;

impl Client {
    /// Replaces the root and recovery keys, or approves those that another owner
    /// has created. The user has to ask for it, because this also works while a
    /// list signed with the root key contradicts the history. The current owners
    /// have to be right then, since they get the new keys.
    pub fn replace_organization_keys(&mut self, id: &Hash) -> Result<(), Error> {
        self.refresh_organization(id)?;
        let state = self.organization(id)?.state.current().clone();
        if self.own_role(&state) != Some(OrgRole::Owner) {
            return Err(Error::NotPermitted);
        }
        self.replacing = Some(*id);
        let result = self.sync_vault(&state.owners_vault).and_then(|()| {
            match self.proposed_keys(&self.organization(id)?.state) {
                Some(_) => self.approve_replacement(id),
                None => self.replace_root(id),
            }
        });
        self.replacing = None;
        result?;
        self.maintain_organizations().map(drop)
    }

    /// Whether no former owner can have the key of the owners vault. The server
    /// can hide the change that has replaced it.
    pub(super) fn is_new_enough(&self, organization: &Organization) -> bool {
        let current = organization.current();
        let Some(vault) = self.vaults.get(&current.owners_vault) else {
            return false;
        };
        let list = vault.state.members();
        let known = list.organization.map_or(0, |(number, _)| number);
        let mut states = organization.states().filter(|s| s.number >= known);
        states.all(|state| !has_former_owner(state, current))
    }

    /// Creates new root and recovery keys. They are used as soon as more than
    /// half of the owners have approved them.
    pub(super) fn replace_root(&mut self, id: &Hash) -> Result<(), Error> {
        if !self.is_new_enough(&self.organization(id)?.state) {
            return Err(vault_state::Error::Unconfirmed.into());
        }
        let keys = self.org_keys(id)?;
        let state = self.organization(id)?.state.current();
        let (vault_id, next) = (state.owners_vault, OrgKeys::generate()?);
        // Tells the other owners, and other devices, who has chosen them.
        let approval = root_approval(&with_root(state, &next)?.hash());
        let approval = self.identity.sign(Kind::OrgRootApproval, approval);
        // Another item each time. A former owner can have filled the others.
        let item = vault_crypto::random()?;
        self.store_keys(&vault_id, item, &keys, Some((&next, approval)))?;
        self.sync_vault(&vault_id)?;
        self.approve_replacement(id)
    }

    /// Approves new keys and publishes them once there are enough approvals.
    /// They have to be from a current owner, so this needs no question to the
    /// user as long as there is only one history. Creates new ones if a former
    /// owner still knows the current ones.
    pub(super) fn continue_replacement(&mut self, id: &Hash) -> Result<(), Error> {
        self.require_one_history(id)?;
        if self.needs_new_root(id)? {
            // Another device may have done it since the last sync.
            self.refresh_organization(id)?;
            let vault_id = self.organization(id)?.state.current().owners_vault;
            self.sync_vault(&vault_id)?;
            self.require_one_history(id)?;
            if self.needs_new_root(id)? {
                return self.replace_root(id);
            }
        }
        self.approve_replacement(id)
    }

    /// Whether a former owner knows the root key, and nobody has chosen others.
    pub(super) fn needs_new_root(&self, id: &Hash) -> Result<bool, Error> {
        let org = self.organization(id)?;
        let state = org.state.current();
        let is_known = org
            .state
            .states()
            .any(|earlier| earlier.root == state.root && has_former_owner(earlier, state));
        Ok(is_known
            && org.data.available
            && self.own_role(state) == Some(OrgRole::Owner)
            && self.proposed_keys(&org.state).is_none()
            && self.is_new_enough(&org.state))
    }

    pub(super) fn approve_replacement(&mut self, id: &Hash) -> Result<(), Error> {
        let org = self.organization(id)?;
        let state = org.state.current();
        if !org.data.available || self.own_role(state) != Some(OrgRole::Owner) {
            return Ok(());
        }
        // They could get lost with this device otherwise.
        if self.vault(&state.owners_vault)?.has_changes() {
            return Ok(());
        }
        let (Some(next), Some(keys)) = (self.proposed_keys(&org.state), self.org_keys(id).ok())
        else {
            return Ok(());
        };
        let new = with_root(state, &next)?;
        let hash = new.hash();
        let signed = keys.sign(Kind::OrgState, new.encode());
        self.keep_own_copy(id, &keys)?;
        self.keep_own_copy(id, &next)?;
        let home = self.home().ok_or(Error::NotFound)?;
        if self.vault(&home)?.has_changes() {
            self.sync_vault(&home)?;
        }
        // The copies could get lost with this device as well.
        if self.vault(&home)?.has_changes() {
            return Ok(());
        }
        let org = self.organization(id)?;

        let mut approvals = Vec::new();
        for approval in decode_all(&org.data.approvals)? {
            if vault_state::verify_approval(&approval)?.0 == hash {
                approvals.push(approval);
            }
        }
        let own = self.fingerprint();
        let approved = approvals
            .iter()
            .any(|a| vault_state::verify_approval(a).is_ok_and(|(_, signer)| signer == own));
        if !approved {
            let approval = self
                .identity
                .sign(Kind::OrgRootApproval, root_approval(&hash));
            self.call(&api::ApproveRoot {
                org_id: (*id).into(),
                state: signed.encode().into(),
                approval: approval.encode().into(),
            })?;
            approvals.push(approval);
        }
        match self.publish_state(id, signed, approvals, None) {
            // The other owners have to approve it as well.
            Err(Error::State(vault_state::Error::Unconfirmed)) => Ok(()),
            other => other,
        }
    }
}
