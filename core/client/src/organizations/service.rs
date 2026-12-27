//! Accepts people after their login without a person.

use super::*;

impl Client {
    pub(super) fn require_service(&self, id: &Hash) -> Result<(), Error> {
        let org = self.organization(id)?;
        let state = org.state.current();
        // Without logins, there is nothing the service could check.
        if org.data.available
            && self.own_role(state) == Some(OrgRole::Confirmer)
            && state.sso.is_some()
        {
            Ok(())
        } else {
            Err(Error::NotPermitted)
        }
    }

    /// The link for everyone who can log in at the identity provider. It stays
    /// the same until the invitation is cancelled, apart from the state in it.
    pub fn open_invitation(&mut self, id: &Hash) -> Result<String, Error> {
        self.refresh_organization(id)?;
        self.require_service(id)?;
        let mut invitations = self.organization(id)?.data.invitations.iter();
        let known = invitations.find_map(|invitation| {
            let invitation_id = invitation.invitation_id.0;
            let record = self.invitation(&invitation_id)?;
            invitation.open.then_some((invitation_id, record.secret))
        });
        match known {
            Some((invitation_id, secret)) => self.invitation_link(id, &invitation_id, &secret),
            None => self.create_invitation(id, "", None, true),
        }
    }

    /// Adds everyone who has proven who they are, and declines all others.
    /// Returns the names of the new members.
    pub fn confirm_requests(&mut self, id: &Hash) -> Result<Vec<String>, Error> {
        self.refresh_organization(id)?;
        self.require_service(id)?;
        let org = self.organization(id)?;
        if org.data.logins.is_none() {
            // The identity provider can't be reached.
            return Err(Error::Busy);
        }
        let mut accepted = self.requests(id, org);
        accepted.retain(|request| request.login.is_some());
        let declined: Vec<(api::Id, api::Id)> = org
            .data
            .invitations
            .iter()
            .filter_map(|i| Some((i.invitation_id, i.request.as_ref()?.user.user_id)))
            .filter(|(_, user_id)| accepted.iter().all(|r| r.user_id != user_id.0))
            .collect();
        for (invitation_id, user_id) in declined {
            self.call(&api::DeleteInvitation {
                org_id: (*id).into(),
                invitation_id,
                user_id: Some(user_id),
            })?;
        }
        if accepted.is_empty() {
            return Ok(Vec::new());
        }
        self.change_organization(id, false, None, |state| {
            for request in &accepted {
                let is_known = state
                    .members
                    .iter()
                    .any(|m| m.user_id == request.user_id || m.fingerprint == request.fingerprint);
                if !is_known {
                    state.members.push(OrgMember {
                        user_id: request.user_id,
                        fingerprint: request.fingerprint,
                        role: OrgRole::Member,
                    });
                }
            }
            Ok(())
        })?;
        self.refresh_organization(id)?;
        self.save()?;
        Ok(accepted.into_iter().filter_map(|r| r.login).collect())
    }
}
