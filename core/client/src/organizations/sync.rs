//! Fetches organizations and keeps their vaults in order.

use super::*;

impl Client {
    pub(crate) fn organization_heads(&self) -> Option<Vec<api::OrgHead>> {
        // Without a version, the last sync did not see the newest state.
        let known = self.organizations.iter().filter(|(_, o)| o.data.available);
        let heads = known.map(|(id, org)| api::OrgHead {
            org_id: (*id).into(),
            version: org.data.version.unwrap_or([0; 32].into()),
        });
        Some(heads.collect())
    }

    pub(crate) fn sync_organizations(&mut self, report: &mut Report) -> Result<(), Error> {
        let heads = match self.call(&api::ListOrganizations {}) {
            // Older servers do not know this.
            Err(Error::Response) => return Ok(()),
            other => other?.organizations,
        };
        let memberships = self.memberships();
        self.organizations
            .retain(|id, _| memberships.contains_key(id));
        for (id, membership) in memberships {
            let head = heads.iter().find(|head| head.org_id.0 == id);
            let result = match head {
                Some(head) => self.sync_organization(&id, &membership.hashes(), Some(head.version)),
                None => self.handle_missing_organization(&id),
            };
            match result.and_then(|()| self.remember_newest_state(&id, &membership)) {
                Ok(()) => {}
                Err(Error::Network(e)) => return Err(Error::Network(e)),
                Err(error) => report.problems.push((id, error)),
            }
        }
        self.save()
    }

    /// Lets the other devices of the user follow the same history. Fails if a
    /// vault shows that there is another one.
    pub(super) fn remember_newest_state(
        &mut self,
        id: &Hash,
        known: &Membership,
    ) -> Result<(), Error> {
        let (Some(org), Some(item)) = (self.organizations.get(id), known.items.first()) else {
            return Ok(());
        };
        org.require_one_history()?;
        let newest = org.state.current().hash();
        if !org.data.available || known.hashes().contains(&newest) {
            return Ok(());
        }
        let home = self.home().ok_or(Error::NotFound)?;
        let field = self.device_state();
        self.write(&home, *item, |item| {
            item.set(&field, Value::Bytes(newest.to_vec()))
        })
    }

    /// Stops an organization if a list of the members of a vault names a state
    /// of another history. That lasts until whoever signed the list is no admin
    /// anymore, or until the root key that signed it is replaced. One state for
    /// each signer is enough.
    pub(crate) fn note_contradiction(
        &mut self,
        vault: &Genesis,
        remote: &api::VaultState,
        error: &Error,
    ) {
        if !matches!(
            error,
            Error::State(vault_state::Error::DivergedOrganization)
        ) {
            return;
        }
        let org = vault
            .organization
            .and_then(|id| self.organizations.get_mut(&id));
        let (Some(org), Ok(lists)) = (org, decode_all(&remote.lists)) else {
            return;
        };
        for signed in lists {
            let Ok((payload, signer)) = signed.verify(Kind::MemberList) else {
                continue;
            };
            // The server could add a list from another organization.
            let list = MemberList::decode(payload).ok();
            let list = list.filter(|list| list.vault_id == vault.vault_id());
            let Some((number, hash)) = list.and_then(|list| list.organization) else {
                continue;
            };
            let known = org.state.state(number).map(OrgState::hash);
            let contradiction = (hash.into(), signer.into());
            if known.is_some_and(|known| known != hash)
                && org.state.current().may_manage(&signer)
                && org
                    .data
                    .contradictions
                    .iter()
                    .all(|c| c.1 != contradiction.1)
            {
                org.data.contradictions.push(contradiction);
            }
        }
    }

    /// Fetches new states, unless this is the version that is already known.
    pub(super) fn sync_organization(
        &mut self,
        id: &Hash,
        confirmed: &[Hash],
        version: Option<api::Hash>,
    ) -> Result<(), Error> {
        let known = self.organizations.get(id);
        if let Some(known) = known {
            if self.state.offer_files {
                let request = api::UpdateOrganization {
                    org_id: (*id).into(),
                    states: known.data.states.clone(),
                    approvals: known.data.approvals.clone(),
                    pushes: Vec::new(),
                    used_invitation: None,
                };
                match self.call(&request) {
                    // The server has newer ones.
                    Err(Error::Refused(ErrorCode::Conflict)) => {}
                    other => {
                        other?;
                    }
                }
            } else if known.data.available
                && !known.data.diverged
                && version.is_some()
                && known.data.version == version
                && has_all(&known.state, confirmed)
            {
                return Ok(());
            }
        }
        // The answer has our newest state again, if the server has the same one.
        let number = known.map_or(0, |org| org.state.current().number - 1);
        let remote = self.fetch_organization(id, number, None)?;
        let states = decode_all(&remote.states)?;
        let approvals = decode_all(&remote.approvals)?;
        // The newest one that the user has verified on any device.
        let mut covering = None;
        for state in states.iter().rev() {
            let hash = OrgState::decode(state.verify(Kind::OrgState)?.0)?.hash();
            if confirmed.contains(&hash) {
                covering = Some(hash);
                break;
            }
        }
        let mut all_approvals = remote.approvals;
        let (organization, genesis, mut all) = match known {
            Some(known) => {
                let mut organization = (*known.state).clone();
                let result = organization.advance(&states, &approvals, covering.as_ref());
                // Another device of the user may know a state that is not there.
                if matches!(result, Err(vault_state::Error::DivergedOrganization))
                    || !has_all(&organization, confirmed)
                {
                    if let Some(org) = self.organizations.get_mut(id) {
                        org.data.diverged = true;
                    }
                    self.save()?;
                    return Err(vault_state::Error::DivergedOrganization.into());
                }
                result?;
                let data = &known.data;
                // The answer only has those of its states.
                for approval in &data.approvals {
                    let (state, _) = vault_state::verify_approval(&Signed::decode(&approval.0)?)?;
                    if organization.states().any(|s| s.hash() == state)
                        && !all_approvals.contains(approval)
                    {
                        all_approvals.push(approval.clone());
                    }
                }
                (organization, data.genesis.clone(), data.states.clone())
            }
            None => {
                let genesis = Signed::decode(&remote.genesis.0)?;
                let organization =
                    Organization::open(id, &genesis, &states, &approvals, covering.as_ref())?;
                if !has_all(&organization, confirmed) {
                    return Err(vault_state::Error::DivergedOrganization.into());
                }
                (organization, remote.genesis, Vec::new())
            }
        };
        let contradictions = known.map(|org| org.data.contradictions.as_slice());
        let contradictions = still_contradicting(contradictions.unwrap_or_default(), &organization);
        // The answer may start with states that are already known.
        let first_new = states.len() + all.len() - organization.states().count();
        all.extend(remote.states.into_iter().skip(first_new));
        // The server could stop the vaults of an organization otherwise.
        let login_required = remote.login_required && organization.current().sso.is_some();
        let logins = self.verify_logins(id, organization.current(), &remote.invitations);
        let is_complete = logins.is_some();
        let (logins, unverified_logins) = logins.unzip();
        let org = Org {
            state: Arc::new(organization),
            data: OrgData {
                genesis,
                states: all,
                approvals: all_approvals,
                users: remote.users,
                invitations: remote.invitations,
                proposal: remote.proposal,
                // Tried again with the next sync.
                version: version.filter(|_| is_complete),
                available: true,
                diverged: false,
                contradictions,
                login_required,
                deactivated: remote.deactivated,
                deleted: remote.deleted,
                expected: remote.expected,
                provisioning: remote.provisioning,
                logins,
                unverified_logins: unverified_logins.unwrap_or_default(),
            },
        };
        self.organizations.insert(*id, org);
        self.update_vaults(id);
        Ok(())
    }

    /// Gets the states after `known` and everything else.
    pub(super) fn fetch_organization(
        &self,
        id: &Hash,
        known: u64,
        invitation: Option<api::Id>,
    ) -> Result<api::Organization, Error> {
        let fetch = |more| {
            self.call(&api::GetOrganization {
                org_id: (*id).into(),
                known: known + more,
                invitation,
            })
        };
        with_approvals(
            fetch,
            |answer| (&mut answer.states, answer.more),
            |answer| &mut answer.approvals,
        )
    }

    pub(super) fn refresh_organization(&mut self, id: &Hash) -> Result<(), Error> {
        let membership = self.memberships().remove(id).ok_or(Error::NotFound)?;
        self.sync_organization(id, &membership.hashes(), None)
    }

    /// Owners put an organization back that a restored server does not know.
    pub(super) fn handle_missing_organization(&mut self, id: &Hash) -> Result<(), Error> {
        let Some(org) = self.organizations.get(id) else {
            return Ok(());
        };
        org.require_one_history()?;
        if self.state.offer_files && self.own_role(org.state.current()) == Some(OrgRole::Owner) {
            let created = self.call(&api::CreateOrganization {
                org_id: (*id).into(),
                genesis: org.data.genesis.clone(),
                states: org.data.states.clone(),
                approvals: org.data.approvals.clone(),
                vaults: Vec::new(),
            });
            match created {
                // Another owner has deleted it.
                Err(Error::Refused(ErrorCode::Forbidden)) => {}
                result => return result.map(drop),
            }
        }
        if let Some(org) = self.organizations.get_mut(id) {
            org.data.available = false;
        }
        Ok(())
    }

    /// Removes people who have deleted their account, brings the vaults the user
    /// manages in line with the newest states, and finishes the replacement of
    /// root keys. Problems are tried again with the next sync. Returns those that
    /// keep root keys in use which a former owner may know, by owners vault.
    pub(crate) fn maintain_organizations(&mut self) -> Result<Vec<(Hash, Error)>, Error> {
        let ids: Vec<Hash> = self.organizations.keys().copied().collect();
        let mut problems = Vec::new();
        for id in ids {
            if let Err(Error::Network(e)) = self.remove_deleted(&id) {
                return Err(Error::Network(e));
            }
            let kept = self.keep_root_keys(&id);
            match kept.and_then(|()| self.continue_replacement(&id)) {
                Ok(()) | Err(Error::Busy) => {}
                Err(Error::Network(e)) => return Err(Error::Network(e)),
                Err(Error::Refused(ErrorCode::Conflict | ErrorCode::LoginRequired)) => {}
                // The user already knows if there are two histories.
                Err(error) if self.require_one_history(&id).is_ok() => {
                    let vault_id = self.organization(&id)?.state.current().owners_vault;
                    problems.push((vault_id, error));
                }
                Err(_) => {}
            }
        }
        if let Some(home) = self.home()
            && self.vault(&home)?.has_changes()
            && let Err(Error::Network(e)) = self.sync_vault(&home)
        {
            return Err(Error::Network(e));
        }
        let vaults: Vec<Hash> = self.vaults.keys().copied().collect();
        for id in vaults {
            if let Err(Error::Network(e)) = self.renew_org_vault(&id) {
                return Err(Error::Network(e));
            }
        }
        Ok(problems)
    }

    /// Owners cannot delete their account, so a statement by one says that the
    /// server does not work as it should. That is left to the user.
    pub(super) fn remove_deleted(&mut self, id: &Hash) -> Result<(), Error> {
        let org = self.organization(id)?;
        org.require_one_history()?;
        let deleted = self.recent_deletions(&org.data.deleted);
        if deleted.is_empty() || !org.data.available {
            return Ok(());
        }
        let state = org.state.current();
        let own = self.own_role(state);
        let mut gone = state.members.clone();
        gone.retain(|m| {
            is_deleted(&deleted, &m.user_id, &m.fingerprint)
                && match own {
                    Some(OrgRole::Owner) => m.role != OrgRole::Owner,
                    Some(OrgRole::Admin) => m.role == OrgRole::Member,
                    _ => false,
                }
        });
        if gone.is_empty() {
            return Ok(());
        }
        let with_root = gone.iter().any(|m| m.role != OrgRole::Member);
        self.change_organization(id, with_root, None, |state| {
            state.members.retain(|m| !gone.contains(m));
            Ok(())
        })
    }

    /// Replaces the key of a vault if someone has left, and after the keys of
    /// the organization were replaced.
    pub(crate) fn renew_org_vault(&mut self, id: &Hash) -> Result<(), Error> {
        let vault = self.vault(id)?;
        let Some(organization) = vault.organization.clone().filter(|_| vault.available) else {
            return Ok(());
        };
        let state = organization.current();
        self.require_one_history(&state.org_id)?;
        let list = vault.state.members();
        let Some(named) = list.organization.and_then(|(n, _)| organization.state(n)) else {
            return Ok(());
        };
        let own = self.fingerprint();
        let manages =
            vault.role(&own) == Some(Role::Manage) && self.own_role(state) >= Some(OrgRole::Admin);
        if !manages || named.number == state.number {
            return Ok(());
        }
        let members = current_members(list, &organization);
        let signer = vault.list_signer()?;
        // Nobody could replace the root key otherwise.
        let is_safe = state.owners_vault != *id || self.is_new_enough(&organization);
        let up_to_date = is_safe
            && members == list.members
            && (signer == state.root || state.role_of(&signer) >= Some(OrgRole::Admin))
            && named.root == state.root
            && named.recovery_key == state.recovery_key;
        if up_to_date {
            return Ok(());
        }
        let keys = self.keys_for(id, &members)?;
        let change = Change {
            about: None,
            members: Some(members),
            new_key: true,
            root: None,
        };
        self.publish_members(id, change, &keys)
    }

    /// Fails if someone who is in the list of a vault has left the
    /// organization. Only a manager can take the key from them.
    pub(crate) fn require_current_members(
        &self,
        vault: &LocalVault,
        list: &MemberList,
    ) -> Result<(), Error> {
        let Some(organization) = &vault.organization else {
            return match vault.state.genesis().organization {
                // Nobody knows who is still there.
                Some(_) => Err(vault_state::Error::Unconfirmed.into()),
                None => Ok(()),
            };
        };
        let current = current_members(list, organization);
        let is_current = |member: &Member| {
            let mut current = current.iter();
            current.any(|m| m.user_id == member.user_id && m.fingerprint == member.fingerprint)
        };
        if list.members.iter().all(is_current) {
            Ok(())
        } else {
            Err(Error::MembersOutdated)
        }
    }
}
