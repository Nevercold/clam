//! Logins at the identity provider of an organization.

use super::*;

impl Client {
    pub(super) fn start_login(&self, org_id: &Hash, state: &OrgState) -> Result<OrgLogin, Error> {
        let sso = state.sso.as_ref().ok_or(Error::NotFound)?;
        let nonce = login_nonce(org_id, &self.user_id(), &self.fingerprint());
        let provider = Provider::discover(&sso.issuer)?;
        let login = provider.log_in(&sso.client_id, LOGIN_REDIRECT, &nonce)?;
        Ok(OrgLogin(login))
    }

    pub fn start_organization_login(&self, id: &Hash) -> Result<OrgLogin, Error> {
        self.start_login(id, self.organization(id)?.state.current())
    }

    pub fn start_invitation_login(&self, link: &str) -> Result<OrgLogin, Error> {
        let (link, organization) = self.open_link(link)?;
        self.start_login(&link.org_id, organization.current())
    }

    /// Gives access to the vaults of an organization for some time.
    pub fn log_in_to_organization(&mut self, id: &Hash, id_token: String) -> Result<(), Error> {
        self.call(&api::LogInToOrganization {
            org_id: (*id).into(),
            id_token,
        })?;
        self.refresh_organization(id)?;
        self.save()
    }

    /// Checks who is behind requests. Returns `None` if the provider could not
    /// be reached. The server is not trusted with this.
    pub(super) fn verify_logins(
        &self,
        org_id: &Hash,
        state: &OrgState,
        invitations: &[api::OrgInvitation],
    ) -> Option<(BTreeMap<api::Id, String>, BTreeSet<api::Id>)> {
        let (mut names, mut unverified) = (BTreeMap::new(), BTreeSet::new());
        let Some(sso) = &state.sso else {
            return Some((names, unverified));
        };
        let max_age = if self.own_role(state) == Some(OrgRole::Confirmer) {
            MAX_SERVICE_LOGIN_AGE
        } else {
            MAX_LOGIN_AGE
        };
        let mut keys: Option<Keys> = None;
        for invitation in invitations {
            let Some(request) = &invitation.request else {
                continue;
            };
            let bundle = Signed::decode(&request.user.key_bundle.0);
            let Ok(bundle) = bundle else { continue };
            let signer = bundle.verify(Kind::KeyBundle).map(|(_, signer)| signer);
            let (Ok(fingerprint), Some(token)) = (signer, &request.id_token) else {
                continue;
            };
            if keys.is_none() {
                let provider = Provider::discover(&sso.issuer).ok()?;
                keys = Some(provider.keys().ok()?);
            }
            let expected = Expected {
                issuer: &sso.issuer,
                client_id: &sso.client_id,
                nonce: &login_nonce(org_id, &request.user.user_id.0, &fingerprint),
                now: now() / 1000,
                max_age,
            };
            if let Ok(claims) = vault_sso::verify(token, keys.as_ref()?, &expected) {
                names.insert(request.user.user_id, claims.name().to_owned());
                if claims.email.is_none() {
                    unverified.insert(request.user.user_id);
                }
            }
        }
        Some((names, unverified))
    }

    /// Makes everyone except owners log in at an identity provider, or ends
    /// that.
    pub fn set_sso(&mut self, id: &Hash, sso: Option<OrgSso>) -> Result<(), Error> {
        if let Some(sso) = &sso {
            // A mistake in the address would lock everyone out.
            Provider::discover(&sso.issuer)?.keys()?;
            sso.key_server.as_deref().map_or(Ok(()), check_address)?;
        }
        self.change_organization(id, true, None, |state| {
            state.sso.clone_from(&sso);
            Ok(())
        })
    }

    /// Lets the identity provider send a list of people. Returns the token for
    /// it. A new one replaces the previous one.
    pub fn set_provisioning(&mut self, id: &Hash, enabled: bool) -> Result<Option<String>, Error> {
        self.organization(id)?.require_one_history()?;
        let request = api::SetProvisioning {
            org_id: (*id).into(),
            enabled,
        };
        let token = self.call(&request)?.token;
        self.refresh_organization(id)?;
        self.save()?;
        Ok(token.map(|token| token.to_string()))
    }
}
