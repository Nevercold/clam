//! Organizations: members, invitations and vaults that do not belong to a
//! single person. Implements `spec/organizations.md`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use vault_crypto::{JoinRequest, KeyBundle, OrgKeys, OrgRecovery, login_nonce};
use vault_protocol as api;
use vault_protocol::ErrorCode;
use vault_sso::{Expected, Keys, Login, Provider};
use vault_state::cbor::Value;
use vault_state::{
    Genesis, Hash, Id, Kind, Member, MemberList, OrgGenesis, OrgMember, OrgRole, OrgSso, OrgState,
    Organization, Role, Signed, root_approval,
};
use zeroize::Zeroizing;

use crate::client::now;
use crate::key_server::check_address;
use crate::sharing::{find_deletion, is_deleted, looks_like, verify_bundle, verify_deletions};
use crate::store::OrgData;
use crate::sync::{Report, fetch_blobs};
use crate::transport::with_approvals;
use crate::vault::{ABOUT, Change, LocalVault, bytes, decode_all};
use crate::{Client, Error};

/// Item in the owners vault with the private keys.
const KEYS: Id = [1; 16];
const KEYS_TYPE: &str = "organization-keys";
/// Items in the home vault.
const MEMBERSHIP_TYPE: &str = "organization";
const INVITATION_TYPE: &str = "organization-invitation";
/// A vault that needs a new key.
const UNFINISHED_TYPE: &str = "unfinished-key";
/// Field of a membership with the hash of the state from the invitation.
const STATE: &str = "state";
/// Starts the names of the fields with the newest state of each device.
const DEVICE_STATE: &str = "state.";
/// Starts the names of the fields with one pair of keys each.
const ROOT: &str = "root.";

/// Start of a link. It opens the app and not a page of the server, which could
/// read the secret.
const LINK: &str = "vault-invite:";

const ATTEMPTS: usize = 3;

/// Where the browser returns to after a login. Only the app can open it.
pub const LOGIN_REDIRECT: &str = "digital.wltr.vault:/login";
/// Requests are checked while their invitation is valid.
const MAX_LOGIN_AGE: u64 = 8 * 24 * 60 * 60;
/// Confirmation services check them right away.
const MAX_SERVICE_LOGIN_AGE: u64 = 24 * 60 * 60;

/// Whether an item is a record of the client that users don't see.
pub fn is_record(item: &crate::Item) -> bool {
    matches!(
        item.text("type"),
        Some("vault" | "contact" | KEYS_TYPE | MEMBERSHIP_TYPE | INVITATION_TYPE | UNFINISHED_TYPE)
    )
}

/// An organization with the last answer from the server.
pub(crate) struct Org {
    pub state: Arc<Organization>,
    pub data: OrgData,
}

impl Org {
    fn has_two_histories(&self) -> bool {
        self.data.diverged || !self.data.contradictions.is_empty()
    }

    /// Nobody can tell which of two histories is the right one. As long as the
    /// server does not have ours, nothing is changed.
    fn require_one_history(&self) -> Result<(), Error> {
        if self.has_two_histories() {
            return Err(vault_state::Error::DivergedOrganization.into());
        }
        Ok(())
    }

    pub fn load(id: &Hash, data: &OrgData) -> Result<Org, Error> {
        let genesis = OrgGenesis::verify(&Signed::decode(&data.genesis.0)?, id)?;
        let states = decode_all(&data.states)?
            .iter()
            .map(|state| Ok(OrgState::decode(state.verify(Kind::OrgState)?.0)?))
            .collect::<Result<_, Error>>()?;
        Ok(Org {
            state: Arc::new(Organization::from_trusted(genesis, states)?),
            data: data.clone(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrganizationInfo {
    pub id: Hash,
    pub name: String,
    /// `None` if an admin has not confirmed the user's current identity.
    pub role: Option<OrgRole>,
    pub allow_export: bool,
    /// False if the server no longer offers it, for example because someone
    /// removed the user.
    pub available: bool,
    /// Whether the server has another history. If it does not come back to the
    /// one of this device, the user has to join again.
    pub diverged: bool,
    pub members: Vec<OrgPerson>,
    /// People who have used an invitation of the user.
    pub requests: Vec<OrgRequest>,
    pub invitations: Vec<OpenInvitation>,
    pub sso: Option<OrgSso>,
    /// Whether the user has to log in before their vaults can be synced.
    pub login_required: bool,
    /// People the identity provider expects to join.
    pub expected: Vec<String>,
    pub provisioning: bool,
}

/// A login at the identity provider of an organization.
pub struct OrgLogin(Login);

impl OrgLogin {
    /// To be opened in a browser that then opens [`LOGIN_REDIRECT`].
    pub fn url(&self) -> &str {
        self.0.url()
    }

    /// Returns the token for [`Client::log_in_to_organization`] or
    /// [`Client::join_organization`].
    pub fn finish(&self, callback: &str) -> Result<String, Error> {
        Ok(self.0.finish(callback)?)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgPerson {
    pub user_id: Id,
    /// Only known to admins. From the server, unless this is a contact.
    pub email: Option<String>,
    /// Whether the user has compared the fingerprint with this person.
    pub is_contact: bool,
    pub fingerprint: Hash,
    pub role: OrgRole,
    /// Whether the identity provider has ended the access of this person.
    pub deactivated: bool,
    /// Whether this person has deleted the account. Someone who may do that
    /// removes them with the next sync.
    pub deleted: bool,
    /// When they signed that, in seconds since 1970. The server can hold a
    /// statement back, so an old one may not be what they want anymore.
    pub deleted_at: Option<u64>,
    /// Whether the server has another key of this person than the
    /// organization. See [`Client::invite_again`].
    pub has_new_identity: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgRequest {
    pub invitation_id: Id,
    /// Nothing if the address looks like the one of a contact who is someone
    /// else. The server could have chosen it.
    pub email: Option<String>,
    pub user_id: Id,
    pub fingerprint: Hash,
    /// Name from the identity provider.
    pub login: Option<String>,
    /// Whether that is an address that belongs to them. In many places, people
    /// can choose their user name, also one that looks like the address of
    /// someone else.
    pub is_login_verified: bool,
    /// What the user has noted when they created the invitation.
    pub note: String,
    /// Role of the member whose identity would be replaced.
    pub replaces: Option<OrgRole>,
    /// False if the invitation was not made for this. Members can only be
    /// replaced with [`Client::invite_again`].
    pub is_expected: bool,
}

/// An organization the user has joined, as all their devices know it.
struct Membership {
    items: Vec<Id>,
    name: String,
    /// Hashes of the state from the invitation, and of the newest one that each
    /// device has verified, by the names of their fields.
    states: Vec<(String, Hash)>,
}

impl Membership {
    fn hashes(&self) -> Vec<Hash> {
        self.states.iter().map(|(_, hash)| *hash).collect()
    }
}

/// What the user has stored about an invitation.
struct InvitationRecord {
    item_id: Id,
    note: String,
    secret: Zeroizing<Hash>,
    /// The member who gets a new identity. Other invitations are only for
    /// people who are not members yet.
    member: Option<Id>,
}

/// An invitation that nobody has used yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenInvitation {
    pub invitation_id: Id,
    pub note: String,
    /// In seconds since 1970.
    pub expires_at: u64,
}

/// An organization the user has asked to join.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingOrganization {
    pub id: Hash,
    pub name: String,
}

/// What an invitation is for. Verified with the hash in the link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrganizationPreview {
    pub id: Hash,
    pub name: String,
    pub members: usize,
    /// The identity provider where the user has to log in.
    pub sso: Option<OrgSso>,
}

/// A vault of an organization, as its owners see it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgVaultInfo {
    pub id: Hash,
    pub name: String,
    /// Whether an admin still manages it.
    pub managed: bool,
    /// Whether the user has a role in it.
    pub member: bool,
}

pub(crate) struct Link {
    pub server: String,
    pub org_id: Hash,
    /// Hash of a state.
    pub state: Hash,
    pub invitation_id: Id,
    secret: Zeroizing<Hash>,
}

impl Link {
    pub fn parse(text: &str) -> Result<Link, Error> {
        let rest = text.trim().strip_prefix(LINK).ok_or(Error::InvalidLink)?;
        let (rest, server) = rest.split_once('@').ok_or(Error::InvalidLink)?;
        let mut parts = rest.split('.');
        let mut hash = || -> Result<Hash, Error> {
            let part = parts.next().ok_or(Error::InvalidLink)?;
            let hash: api::Hash = part.parse().map_err(|_| Error::InvalidLink)?;
            Ok(hash.0)
        };
        let (org_id, state) = (hash()?, hash()?);
        let id = parts.next().ok_or(Error::InvalidLink)?;
        let id: api::Id = id.parse().map_err(|_| Error::InvalidLink)?;
        let secret = parts.next().ok_or(Error::InvalidLink)?;
        let secret: api::Hash = secret.parse().map_err(|_| Error::InvalidLink)?;
        if parts.next().is_some() {
            return Err(Error::InvalidLink);
        }
        Ok(Link {
            server: server.trim_end_matches('/').to_owned(),
            org_id,
            state,
            invitation_id: id.0,
            secret: Zeroizing::new(secret.0),
        })
    }
}

/// Members of the owners vault.
fn owners(state: &OrgState) -> Vec<Member> {
    let owners = state.members.iter().filter(|m| m.role == OrgRole::Owner);
    owners
        .map(|m| Member {
            user_id: m.user_id,
            fingerprint: m.fingerprint,
            role: Role::Manage,
        })
        .collect()
}

/// Members that a vault should have, given the newest state. People who have
/// left since the list was signed are not among them, even if they are back.
pub(crate) fn current_members(list: &MemberList, organization: &Organization) -> Vec<Member> {
    let state = organization.current();
    if state.owners_vault == list.vault_id {
        return owners(state);
    }
    let since = list.organization.map_or(1, |(number, _)| number);
    let members = list.members.iter().filter_map(|member| {
        let states = organization.states().filter(|s| s.number >= since);
        let roles: Option<Vec<OrgRole>> = states
            .map(|s| s.member(&member.user_id).map(|m| m.role))
            .collect();
        let lowest = roles?.into_iter().min()?;
        if lowest < OrgRole::Member {
            return None;
        }
        let current = state.member(&member.user_id)?;
        let role = if member.role == Role::Manage && lowest < OrgRole::Admin {
            Role::Write
        } else {
            member.role
        };
        Some(Member {
            user_id: member.user_id,
            fingerprint: current.fingerprint,
            role,
        })
    });
    members.collect()
}

fn device_state(device_id: &api::Id) -> String {
    format!("{DEVICE_STATE}{device_id}")
}

/// The field for one pair of keys. Depends on both of them.
fn field_name(keys: &OrgKeys) -> String {
    let hash = vault_crypto::blob_hash(&keys.to_bytes());
    format!("{ROOT}{}", api::Hash::from(hash))
}

fn has_all(organization: &Organization, hashes: &[Hash]) -> bool {
    let known: BTreeSet<Hash> = organization.states().map(OrgState::hash).collect();
    hashes.iter().all(|hash| known.contains(hash))
}

/// Those of the states that the organization still does not have, from people
/// who still are admins.
fn still_contradicting(
    contradictions: &[(api::Hash, api::Hash)],
    organization: &Organization,
) -> Vec<(api::Hash, api::Hash)> {
    let mut contradictions = contradictions.to_vec();
    contradictions.retain(|(state, signer)| {
        organization.current().may_manage(&signer.0) && !has_all(organization, &[state.0])
    });
    contradictions
}

/// The next state if nothing but the root and recovery keys changes.
fn with_root(state: &OrgState, keys: &OrgKeys) -> Result<OrgState, Error> {
    Ok(OrgState {
        number: state.number + 1,
        previous: Some(state.hash()),
        root: keys.root(),
        recovery_key: keys.recovery_key()?,
        ..state.clone()
    })
}

/// Whether any state has had these keys.
fn was_used(organization: &Organization, keys: &OrgKeys) -> bool {
    let (root, recovery_key) = (keys.root(), keys.recovery_key().ok());
    organization
        .states()
        .any(|state| state.root == root && Some(&state.recovery_key) == recovery_key.as_ref())
}

/// Whether an earlier state has an owner who is none in the current one.
fn has_former_owner(earlier: &OrgState, current: &OrgState) -> bool {
    let mut owners = earlier.members.iter().filter(|m| m.role == OrgRole::Owner);
    owners.any(|m| current.role_of(&m.fingerprint) != Some(OrgRole::Owner))
}

/// Whether a change only removes members or gives them a lower role.
fn takes_away(current: &OrgState, next: &OrgState) -> bool {
    let is_lower = |member: &OrgMember| {
        let old = current.member(&member.user_id);
        old.is_some_and(|old| old.fingerprint == member.fingerprint && old.role >= member.role)
    };
    let unchanged = OrgState {
        members: current.members.clone(),
        ..next.clone()
    };
    unchanged == *current && next.members.iter().all(is_lower)
}

impl Client {
    // Stored records

    /// Organizations the user has joined. All devices share them. Two devices
    /// can have joined the same one.
    fn memberships(&self) -> BTreeMap<Hash, Membership> {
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
    fn device_state(&self) -> String {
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

    fn remember(&mut self, org_id: &Hash, state: &Hash, name: &str) -> Result<(), Error> {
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

    fn forget_membership(&mut self, org_id: &Hash) -> Result<(), Error> {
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

    fn forget_copies(&mut self, org_id: &Hash) -> Result<(), Error> {
        let copies: Vec<Id> = self.own_copies(org_id).map(|(id, _)| *id).collect();
        for id in copies {
            let home = self.home().ok_or(Error::NotFound)?;
            self.delete_item(&home, &id)?;
        }
        Ok(())
    }

    /// Removes what this device knows about an organization.
    fn forget_history(&mut self, org_id: &Hash) -> Result<(), Error> {
        self.organizations.remove(org_id);
        self.vaults
            .retain(|_, vault| vault.state.genesis().organization != Some(*org_id));
        self.save()?;
        self.collect_garbage()
    }

    fn invitation(&self, invitation_id: &Id) -> Option<InvitationRecord> {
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

    fn organization(&self, id: &Hash) -> Result<&Org, Error> {
        self.organizations.get(id).ok_or(Error::NotFound)
    }

    /// The organization a vault belongs to, if there is one and it is known.
    pub(crate) fn organization_of(&self, genesis: &Genesis) -> Option<Arc<Organization>> {
        let id = genesis.organization?;
        Some(self.organizations.get(&id)?.state.clone())
    }

    fn update_vaults(&mut self, id: &Hash) {
        let Some(org) = self.organizations.get(id) else {
            return;
        };
        for vault in self.vaults.values_mut() {
            if vault.state.genesis().organization == Some(*id) {
                vault.organization = Some(org.state.clone());
            }
        }
    }

    fn own_role(&self, state: &OrgState) -> Option<OrgRole> {
        state.role_of(&self.fingerprint())
    }

    fn require_org_role(&self, id: &Hash, minimum: OrgRole) -> Result<(), Error> {
        let org = self.organization(id)?;
        org.require_one_history()?;
        if org.data.available && self.own_role(org.state.current()) >= Some(minimum) {
            Ok(())
        } else {
            Err(Error::NotPermitted)
        }
    }

    // Overview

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

    // Sync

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
    fn remember_newest_state(&mut self, id: &Hash, known: &Membership) -> Result<(), Error> {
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
    fn sync_organization(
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
    fn fetch_organization(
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

    fn refresh_organization(&mut self, id: &Hash) -> Result<(), Error> {
        let membership = self.memberships().remove(id).ok_or(Error::NotFound)?;
        self.sync_organization(id, &membership.hashes(), None)
    }

    /// Owners put an organization back that a restored server does not know.
    fn handle_missing_organization(&mut self, id: &Hash) -> Result<(), Error> {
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
    fn remove_deleted(&mut self, id: &Hash) -> Result<(), Error> {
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

    // Changes

    /// The private keys that belong to the newest state.
    fn org_keys(&self, id: &Hash) -> Result<OrgKeys, Error> {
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
    fn all_keys(&self, state: &OrgState) -> BTreeMap<String, OrgKeys> {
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
    fn own_copies(&self, org_id: &Hash) -> impl Iterator<Item = (&Id, &crate::Item)> {
        let org_id = *org_id;
        self.records(KEYS_TYPE)
            .filter(move |(_, item)| bytes(item, "organization") == Some(org_id))
    }

    /// Stores keys in the home vault. Another owner could delete those in the
    /// owners vault, and then be the only one who has them. They are encrypted
    /// once more, because the user can give others the key of the home vault for
    /// an emergency.
    fn keep_own_copy(&mut self, org_id: &Hash, keys: &OrgKeys) -> Result<(), Error> {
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
    fn keep_root_keys(&mut self, id: &Hash) -> Result<(), Error> {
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
    fn read_keys<'a>(items: impl Iterator<Item = &'a crate::Item>) -> BTreeMap<String, OrgKeys> {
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
    fn proposed_keys(&self, organization: &Organization) -> Option<OrgKeys> {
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

    fn check_proposal(organization: &Organization, next: &Value) -> Option<OrgKeys> {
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

    fn store_keys(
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
    fn recovery_keys(&self, id: &Hash) -> Result<Vec<OrgKeys>, Error> {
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
    fn change_organization(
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
    fn publish_state(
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
    fn org_bundles(&self, id: &Hash, members: &[Member]) -> Result<BTreeMap<Id, KeyBundle>, Error> {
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

    fn is_owner(&self, id: &Hash, user_id: &Id) -> Result<bool, Error> {
        let member = self.organization(id)?.state.current().member(user_id);
        Ok(member.is_some_and(|m| m.role == OrgRole::Owner))
    }

    fn after_removal(&mut self, id: &Hash, replace_root: bool) -> Result<(), Error> {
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

    fn follow_other_devices(&mut self, id: &Hash) -> Result<(), Error> {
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

    // Root keys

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
    fn is_new_enough(&self, organization: &Organization) -> bool {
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
    fn replace_root(&mut self, id: &Hash) -> Result<(), Error> {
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
    fn continue_replacement(&mut self, id: &Hash) -> Result<(), Error> {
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
    fn needs_new_root(&self, id: &Hash) -> Result<bool, Error> {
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

    fn approve_replacement(&mut self, id: &Hash) -> Result<(), Error> {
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

    // Invitations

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

    fn create_invitation(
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

    fn invitation_link(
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

    fn forget_invitation(&mut self, invitation_id: &Id) -> Result<(), Error> {
        let home = self.home().ok_or(Error::NotFound)?;
        match self.invitation(invitation_id) {
            Some(record) => self.delete_item(&home, &record.item_id),
            None => Ok(()),
        }
    }

    fn open_link(&self, link: &str) -> Result<(Link, Organization), Error> {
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

    fn request_membership(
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
    fn requests(&self, id: &Hash, org: &Org) -> Vec<OrgRequest> {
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

    fn accept_as(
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

    // Confirmation service

    fn require_service(&self, id: &Hash) -> Result<(), Error> {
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

    // Logins

    fn start_login(&self, org_id: &Hash, state: &OrgState) -> Result<OrgLogin, Error> {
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
    fn verify_logins(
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

    // Vaults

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
    fn open_with_recovery(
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
