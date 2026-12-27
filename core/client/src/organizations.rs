//! Organizations: members, invitations and vaults that do not belong to a
//! single person. Implements `spec/organizations.md`.

mod changes;
mod invitations;
mod logins;
mod overview;
mod records;
mod root_keys;
mod service;
mod sync;
mod vaults;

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
