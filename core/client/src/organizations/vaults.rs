//! Vaults that belong to an organization.

use super::*;

impl Client {
    pub fn create_organization_vault(&mut self, id: &Hash, name: &str) -> Result<Hash, Error> {
        self.refresh_organization(id)?;
        self.require_org_role(id, OrgRole::Admin)?;
        let organization = self.organization(id)?.state.clone();
        let genesis = LocalVault::genesis(&self.keys(), Some(*id))?;
        let (vault, request) = LocalVault::create(&self.keys(), genesis, Some(organization))?;
        let vault_id = *vault.id();
        self.call(&request)?;
        self.vaults.insert(vault_id, vault);
        self.describe_vault(&vault_id, name, false)?;
        Ok(vault_id)
    }

    /// Gives a member of the organization access to one of its vaults, or
    /// changes their role.
    pub fn share_organization_vault(
        &mut self,
        vault_id: &Hash,
        user_id: &Id,
        role: Role,
    ) -> Result<(), Error> {
        let genesis = self.vault(vault_id)?.state.genesis();
        let id = genesis.organization.ok_or(Error::NotPermitted)?;
        self.refresh_organization(&id)?;
        let state = self.organization(&id)?.state.current();
        let person = state.member(user_id).ok_or(Error::NotFound)?;
        let allowed = match role {
            Role::Read | Role::Write => true,
            Role::Manage => person.role >= OrgRole::Admin,
            Role::Owner => false,
        };
        if !allowed || state.owners_vault == *vault_id {
            return Err(Error::NotPermitted);
        }
        let member = Member {
            user_id: *user_id,
            fingerprint: person.fingerprint,
            role,
        };
        let mut bundles = self.org_bundles(&id, std::slice::from_ref(&member))?;
        let bundle = bundles.remove(user_id).ok_or(Error::NotPermitted)?;
        self.change_members(vault_id, user_id, None, Some((member, bundle)))
    }

    /// Opens a vault with the recovery key.
    pub(super) fn open_with_recovery(
        &self,
        id: &Hash,
        keys: &[OrgKeys],
        entry: &api::OrgVault,
    ) -> Result<LocalVault, Error> {
        let vault_id = entry.vault_id.0;
        let signed = Signed::decode(&entry.recovery.0)?;
        let (recovery, signer, key) = keys
            .iter()
            .find_map(|keys| OrgRecovery::open(&signed, keys).ok())
            .ok_or(vault_crypto::Error::Decrypt)?;
        let remote = self.pull(&vault_id, None)?;
        // The lists are verified before this is called.
        let find_key = |epoch: u64, _: &MemberList| {
            // Whoever uploaded the vault last signed it, and may have left
            // since then.
            let mut was_member = false;
            for list in &remote.lists {
                let list = Signed::decode(&list.0)?;
                let list = MemberList::decode(list.verify(Kind::MemberList)?.0)?;
                was_member |= list.role_of(&signer).is_some();
            }
            if !was_member {
                return Err(vault_state::Error::NotPermitted.into());
            }
            let expected = OrgRecovery {
                org_id: *id,
                vault_id,
                key_epoch: epoch,
            };
            if recovery == expected {
                Ok(key)
            } else {
                Err(Error::Busy)
            }
        };
        let fetch = |hashes: &[Hash]| {
            let token = self.state.token.as_ref();
            fetch_blobs(&*self.transport, token, &self.store, &vault_id, hashes)
        };
        let organization = self.organization(id)?.state.clone();
        // The owner signs a new list right away if a former member was the last
        // one to change something.
        LocalVault::open_with(
            &self.store,
            &vault_id,
            &remote,
            Some(organization),
            |_| true,
            find_key,
            fetch,
        )
    }

    /// All vaults of an organization. Only owners can see them.
    pub fn organization_vaults(&mut self, id: &Hash) -> Result<Vec<OrgVaultInfo>, Error> {
        self.refresh_organization(id)?;
        self.require_org_role(id, OrgRole::Owner)?;
        let keys = self.recovery_keys(id)?;
        let entries = self
            .call(&api::ListOrgVaults {
                org_id: (*id).into(),
            })?
            .vaults;
        let state = self.organization(id)?.state.clone();
        let mut vaults = Vec::new();
        for entry in entries {
            let vault_id = entry.vault_id.0;
            if vault_id == state.current().owners_vault {
                continue;
            }
            let opened;
            let vault = match self.vaults.get(&vault_id) {
                Some(vault) if vault.available => vault,
                _ => match self.open_with_recovery(id, &keys, &entry) {
                    Ok(vault) => {
                        opened = vault;
                        &opened
                    }
                    Err(Error::Network(e)) => return Err(Error::Network(e)),
                    // Shown without a name, so that it does not go unnoticed.
                    Err(_) => {
                        vaults.push(OrgVaultInfo {
                            id: vault_id,
                            name: String::new(),
                            managed: false,
                            member: false,
                        });
                        continue;
                    }
                },
            };
            let list = vault.state.members();
            let title = vault.item(&ABOUT).and_then(|item| item.text("title"));
            vaults.push(OrgVaultInfo {
                id: vault_id,
                name: title.unwrap_or_default().to_owned(),
                managed: current_members(list, &state)
                    .iter()
                    .any(|m| m.role == Role::Manage),
                member: vault.role(&self.fingerprint()).is_some(),
            });
        }
        self.collect_garbage()?;
        Ok(vaults)
    }

    /// Makes an owner the manager of a vault, using the recovery key. All
    /// members can see that this has happened.
    pub fn take_over_vault(&mut self, id: &Hash, vault_id: &Hash) -> Result<(), Error> {
        self.refresh_organization(id)?;
        self.require_org_role(id, OrgRole::Owner)?;
        let keys = self.org_keys(id)?;
        let request = api::ListOrgVaults {
            org_id: (*id).into(),
        };
        let entries = self.call(&request)?.vaults;
        let entry = entries
            .iter()
            .find(|entry| entry.vault_id.0 == *vault_id)
            .ok_or(Error::NotFound)?;
        let vault = self.open_with_recovery(id, &self.recovery_keys(id)?, entry)?;
        let organization = &self.organization(id)?.state;
        let mut members = current_members(vault.state.members(), organization);
        members.retain(|m| m.user_id != self.user_id());
        members.push(Member {
            user_id: self.user_id(),
            fingerprint: self.fingerprint(),
            role: Role::Manage,
        });
        let bundles = self.org_bundles(id, &members)?;
        let old = self.vaults.insert(*vault_id, vault);
        let change = Change {
            about: None,
            members: Some(members),
            new_key: true,
            root: Some(keys),
        };
        let result = self.publish_members(vault_id, change, &bundles);
        match (result, old) {
            (Ok(()), Some(old)) if old.has_changes() => {
                // They could not be published before, and are merged now.
                self.vaults.insert(*vault_id, old);
                self.sync_vault(vault_id)
            }
            (Ok(()), _) => Ok(()),
            (Err(error), old) => {
                match old {
                    Some(old) => self.vaults.insert(*vault_id, old),
                    None => self.vaults.remove(vault_id),
                };
                Err(error)
            }
        }
    }
}
