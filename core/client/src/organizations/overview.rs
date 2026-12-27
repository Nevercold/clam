//! What apps show of organizations.

use super::*;

impl Client {
    pub fn organizations(&self) -> Vec<OrganizationInfo> {
        let organizations = self.organizations.iter();
        let contacts = self.contacts();
        organizations
            .map(|(id, org)| {
                let state = org.state.current();
                let deleted = verify_deletions(&org.data.deleted);
                let members = state.members.iter().map(|m| {
                    let deletion = find_deletion(&deleted, &m.user_id, &m.fingerprint);
                    let mut users = org.data.users.iter();
                    let user = users.find(|u| u.user_id.0 == m.user_id);
                    let mut people = contacts.iter().map(|contact| &contact.person);
                    let contact = people.clone().find(|p| p.fingerprint == m.fingerprint);
                    // The server must not give the name of a contact to
                    // someone else.
                    let email = user.map(|user| user.email.trim().to_lowercase());
                    let email = email.filter(|email| {
                        !email.is_empty()
                            && !email.contains(api::is_hidden)
                            && !people
                                .any(|p| p.user_id != m.user_id && looks_like(&p.email, email))
                    });
                    OrgPerson {
                        user_id: m.user_id,
                        email: contact.map(|person| person.email.clone()).or(email),
                        is_contact: contact.is_some(),
                        fingerprint: m.fingerprint,
                        role: m.role,
                        deactivated: org.data.deactivated.contains(&m.user_id.into()),
                        deleted: deletion.is_some(),
                        deleted_at: deletion.and_then(|deletion| deletion.time),
                        has_new_identity: user
                            .is_some_and(|user| verify_bundle(user, &m.fingerprint).is_err()),
                    }
                });
                let open = org.data.invitations.iter().filter(|i| i.request.is_none());
                let invitations = open.filter_map(|invitation| {
                    let record = self.invitation(&invitation.invitation_id.0)?;
                    Some(OpenInvitation {
                        invitation_id: invitation.invitation_id.0,
                        note: record.note,
                        expires_at: invitation.expires_at,
                    })
                });
                let expected = org.data.expected.iter();
                let expected = expected.filter(|name| !name.contains(api::is_hidden));
                OrganizationInfo {
                    id: *id,
                    name: state.name.clone(),
                    role: self.own_role(state),
                    allow_export: state.allow_export,
                    available: org.data.available && !org.has_two_histories(),
                    diverged: org.has_two_histories(),
                    members: members.collect(),
                    requests: self.requests(id, org),
                    invitations: invitations.collect(),
                    sso: state.sso.clone(),
                    login_required: org.data.login_required,
                    expected: expected.cloned().collect(),
                    provisioning: org.data.provisioning,
                }
            })
            .collect()
    }

    pub fn pending_organizations(&self) -> Vec<PendingOrganization> {
        self.memberships()
            .into_iter()
            .filter(|(id, _)| !self.organizations.contains_key(id))
            .map(|(id, membership)| PendingOrganization {
                id,
                name: membership.name,
            })
            .collect()
    }

    /// Whether the organization of a vault lets the user export its items.
    pub fn may_export(&self, vault_id: &Hash) -> bool {
        let Some(vault) = self.vaults.get(vault_id) else {
            return false;
        };
        if vault.state.genesis().organization.is_none() {
            return true;
        }
        vault.organization.as_ref().is_some_and(|organization| {
            let state = organization.current();
            state.allow_export || self.own_role(state) >= Some(OrgRole::Admin)
        })
    }

    /// Items of all vaults the user may export, and the names of the other
    /// vaults.
    pub fn exportable_items(&self) -> Result<(Vec<&crate::Item>, Vec<String>), Error> {
        let (mut items, mut left_out) = (Vec::new(), Vec::new());
        for vault in self.vaults() {
            if self.may_export(&vault.id) {
                items.extend(self.items(&vault.id)?.map(|(_, item)| item));
            } else {
                left_out.push(vault.name);
            }
        }
        Ok((items, left_out))
    }
}
