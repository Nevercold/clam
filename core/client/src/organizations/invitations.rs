//! Invitations and requests to join.

use super::*;

impl Client {
    /// Creates a link for one person. It has to reach them without the server,
    /// for example in a message. `note` helps to recognize it later.
    pub fn invite(&mut self, id: &Hash, note: &str) -> Result<String, Error> {
        self.refresh_organization(id)?;
        self.require_org_role(id, OrgRole::Admin)?;
        self.create_invitation(id, note, None, false)
    }

    /// Creates a link for a member who has replaced their identity. Only this
    /// person can use it, and other links can't be used for this. Owners have
    /// to be removed and invited as new members, because someone else may know
    /// the root key.
    pub fn invite_again(&mut self, id: &Hash, user_id: &Id) -> Result<String, Error> {
        self.refresh_organization(id)?;
        let org = self.organization(id)?;
        let member = org.state.current().member(user_id);
        let role = member.ok_or(Error::NotFound)?.role;
        if role == OrgRole::Owner {
            return Err(Error::NotPermitted);
        }
        let mut users = org.data.users.iter();
        let user = users.find(|u| u.user_id.0 == *user_id);
        let note = user.map(|u| u.email.clone()).unwrap_or_default();
        // Only the root key may change the entries of others than members.
        self.require_org_role(
            id,
            if role == OrgRole::Member {
                OrgRole::Admin
            } else {
                OrgRole::Owner
            },
        )?;
        self.create_invitation(id, &note, Some(user_id), false)
    }

    pub(super) fn create_invitation(
        &mut self,
        id: &Hash,
        note: &str,
        member: Option<&Id>,
        open: bool,
    ) -> Result<String, Error> {
        let home = self.home().ok_or(Error::NotFound)?;
        let invitation_id: Id = vault_crypto::random()?;
        let secret: Zeroizing<Hash> = Zeroizing::new(vault_crypto::random()?);
        // Whoever can open the home vault in an emergency must not be able to
        // join instead of the invited person.
        let sealed = self
            .identity
            .seal_own(INVITATION_TYPE, &invitation_id, secret.as_slice())?;
        self.create_item(&home, |item| {
            item.set_text("type", INVITATION_TYPE)?;
            item.set_text("title", note)?;
            item.set("invitation", Value::Bytes(invitation_id.to_vec()))?;
            if let Some(member) = member {
                item.set("member", Value::Bytes(member.to_vec()))?;
            }
            item.set("secret", Value::Bytes(sealed))
        })?;
        self.call(&api::CreateInvitation {
            org_id: (*id).into(),
            invitation_id: invitation_id.into(),
            open,
        })?;
        self.sync_vault(&home)?;
        self.refresh_organization(id)?;
        self.save()?;
        self.invitation_link(id, &invitation_id, &secret)
    }

    pub(super) fn invitation_link(
        &self,
        id: &Hash,
        invitation_id: &Id,
        secret: &Hash,
    ) -> Result<String, Error> {
        let state = self.organization(id)?.state.current().hash();
        Ok(format!(
            "{LINK}{}.{}.{}.{}@{}",
            api::Hash::from(*id),
            api::Hash::from(state),
            api::Id::from(*invitation_id),
            api::Hash::from(*secret),
            self.server().trim_end_matches('/'),
        ))
    }

    /// Ends an invitation, also one that was used but not accepted.
    pub fn cancel_invitation(&mut self, id: &Hash, invitation_id: &Id) -> Result<(), Error> {
        self.organization(id)?.require_one_history()?;
        self.call(&api::DeleteInvitation {
            org_id: (*id).into(),
            invitation_id: (*invitation_id).into(),
            user_id: None,
        })?;
        self.forget_invitation(invitation_id)?;
        self.refresh_organization(id)?;
        self.save()
    }

    pub(super) fn forget_invitation(&mut self, invitation_id: &Id) -> Result<(), Error> {
        let home = self.home().ok_or(Error::NotFound)?;
        match self.invitation(invitation_id) {
            Some(record) => self.delete_item(&home, &record.item_id),
            None => Ok(()),
        }
    }

    pub(super) fn open_link(&self, link: &str) -> Result<(Link, Organization), Error> {
        let link = Link::parse(link)?;
        if link.server != self.server().trim_end_matches('/') {
            return Err(Error::OtherServer);
        }
        let invitation = Some(link.invitation_id.into());
        let remote = self.fetch_organization(&link.org_id, 0, invitation)?;
        let organization = Organization::open(
            &link.org_id,
            &Signed::decode(&remote.genesis.0)?,
            &decode_all(&remote.states)?,
            &decode_all(&remote.approvals)?,
            Some(&link.state),
        )?;
        Ok((link, organization))
    }

    pub fn preview_invitation(&self, link: &str) -> Result<OrganizationPreview, Error> {
        let (link, organization) = self.open_link(link)?;
        let state = organization.current();
        Ok(OrganizationPreview {
            id: link.org_id,
            name: state.name.clone(),
            members: state.members.len(),
            sso: state.sso.clone(),
        })
    }

    /// Asks the admin who created the invitation to add the user. `id_token` is
    /// from [`Self::start_invitation_login`].
    pub fn join_organization(
        &mut self,
        link: &str,
        id_token: Option<String>,
    ) -> Result<Hash, Error> {
        let (link, organization) = self.open_link(link)?;
        if organization.current().sso.is_some() && id_token.is_none() {
            return Err(Error::Refused(ErrorCode::LoginRequired));
        }
        self.request_membership(link, &organization, id_token)
    }

    /// Asks an owner to make this account a confirmation service. It needs no
    /// login, because it gets no vaults.
    pub fn join_as_service(&mut self, link: &str) -> Result<Hash, Error> {
        let (link, organization) = self.open_link(link)?;
        self.request_membership(link, &organization, None)
    }

    pub(super) fn request_membership(
        &mut self,
        link: Link,
        organization: &Organization,
        id_token: Option<String>,
    ) -> Result<Hash, Error> {
        let request = JoinRequest {
            org_id: link.org_id,
            invitation_id: link.invitation_id,
            user_id: self.user_id(),
            fingerprint: self.fingerprint(),
        };
        self.call(&api::JoinOrganization {
            org_id: link.org_id.into(),
            invitation_id: link.invitation_id.into(),
            code: request.code(&link.secret)?.into(),
            id_token,
        })?;
        self.remember(&link.org_id, &link.state, &organization.current().name)?;
        if let Some(home) = self.home() {
            self.sync_vault(&home)?;
        }
        Ok(link.org_id)
    }

    /// Requests with a correct code. The server could have made up others.
    pub(super) fn requests(&self, id: &Hash, org: &Org) -> Vec<OrgRequest> {
        let invitations = org.data.invitations.iter();
        let contacts = self.contacts();
        invitations
            .filter_map(|invitation| {
                let invitation_id = invitation.invitation_id.0;
                let request = invitation.request.as_ref()?;
                let record = self.invitation(&invitation_id)?;
                let bundle = Signed::decode(&request.user.key_bundle.0).ok()?;
                let (_, fingerprint) = bundle.verify(Kind::KeyBundle).ok()?;
                verify_bundle(&request.user, &fingerprint).ok()?;
                let user_id = request.user.user_id.0;
                let expected = JoinRequest {
                    org_id: *id,
                    invitation_id,
                    user_id,
                    fingerprint,
                };
                expected.verify(&record.secret, &request.code.0).ok()?;
                // Whoever has the link chooses the id. An invitation for a new
                // person must not give them the place of a member.
                let entry = org.state.current().member(&user_id);
                let is_expected = match (record.member, entry) {
                    (None, None) => true,
                    (Some(member), Some(entry)) => {
                        member == user_id && entry.role != OrgRole::Owner
                    }
                    _ => false,
                };
                let email = request.user.email.trim().to_lowercase();
                let is_someone_else = contacts.iter().any(|contact| {
                    let person = &contact.person;
                    let has_new_identity = person.user_id == user_id && entry.is_some();
                    person.fingerprint != fingerprint
                        && !has_new_identity
                        && looks_like(&person.email, &email)
                });
                Some(OrgRequest {
                    invitation_id,
                    email: (!is_someone_else && !email.contains(api::is_hidden)).then_some(email),
                    user_id,
                    fingerprint,
                    login: org
                        .data
                        .logins
                        .as_ref()
                        .and_then(|logins| logins.get(&user_id.into()).cloned()),
                    is_login_verified: !org.data.unverified_logins.contains(&user_id.into()),
                    note: record.note,
                    replaces: entry.map(|m| m.role),
                    is_expected,
                })
            })
            .collect()
    }

    /// Adds a person who has used an invitation, or confirms the new identity
    /// of a member. The user has seen this fingerprint. Whoever has the link
    /// could work with the server and ask again with another key.
    pub fn accept_request(
        &mut self,
        id: &Hash,
        invitation_id: &Id,
        fingerprint: &Hash,
    ) -> Result<(), Error> {
        self.accept_as(id, invitation_id, fingerprint, OrgRole::Member)
    }

    /// Lets the account that has used an invitation add members on its own,
    /// after it has checked their logins. Only owners can do this.
    pub fn accept_service(
        &mut self,
        id: &Hash,
        invitation_id: &Id,
        fingerprint: &Hash,
    ) -> Result<(), Error> {
        self.accept_as(id, invitation_id, fingerprint, OrgRole::Confirmer)
    }

    pub(super) fn accept_as(
        &mut self,
        id: &Hash,
        invitation_id: &Id,
        fingerprint: &Hash,
        role: OrgRole,
    ) -> Result<(), Error> {
        self.refresh_organization(id)?;
        let requests = self.requests(id, self.organization(id)?);
        let request = requests
            .into_iter()
            .find(|r| r.invitation_id == *invitation_id)
            .ok_or(Error::NotFound)?;
        if request.fingerprint != *fingerprint {
            return Err(Error::ChangedIdentity);
        }
        if !request.is_expected {
            return Err(Error::OtherInvitation);
        }
        let state = self.organization(id)?.state.current();
        if role == OrgRole::Member && state.sso.is_some() && request.login.is_none() {
            return Err(Error::MissingLogin);
        }
        // Only the root key may change other entries than those of members.
        let with_root = request.replaces.unwrap_or(role) != OrgRole::Member;
        self.change_organization(id, with_root, Some(*invitation_id), |state| {
            let mut members = state.members.iter_mut();
            let entry = members.find(|m| m.user_id == request.user_id);
            // Someone else may have changed it in the meantime.
            if entry.as_ref().map(|m| m.role) != request.replaces {
                return Err(Error::Busy);
            }
            match entry {
                Some(member) => member.fingerprint = request.fingerprint,
                None => state.members.push(OrgMember {
                    user_id: request.user_id,
                    fingerprint: request.fingerprint,
                    role,
                }),
            }
            Ok(())
        })?;
        self.forget_invitation(invitation_id)?;
        self.refresh_organization(id)?;
        self.maintain_organizations().map(drop)
    }
}
