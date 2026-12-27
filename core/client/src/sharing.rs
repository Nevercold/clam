use std::collections::{BTreeMap, BTreeSet};

use unicode_normalization::UnicodeNormalization;
use unicode_normalization::char::is_combining_mark;
use vault_crypto::KeyBundle;
use vault_protocol as api;
use vault_state::cbor::Value;
use vault_state::{AccountDeletion, Hash, Id, Kind, Member, Role, Signed, verify_account_deletion};

use crate::client::now;
use crate::vault::{Change, bytes};
use crate::{Client, EmergencySettings, Error, emergency};

/// Someone the server knows. The user has to compare the fingerprint with
/// them through another channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Person {
    pub email: String,
    pub user_id: Id,
    pub fingerprint: Hash,
}

/// Someone whose identity the user has verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contact {
    pub item_id: Id,
    pub person: Person,
    pub emergency: Option<EmergencySettings>,
    pub(crate) grant: Option<Id>,
    /// Fingerprints that were replaced by the current one.
    pub(crate) previous: Vec<Hash>,
}

pub(crate) fn verify_bundle(user: &api::User, fingerprint: &Hash) -> Result<KeyBundle, Error> {
    let bundle = Signed::decode(&user.key_bundle.0)?;
    Ok(KeyBundle::verify(&bundle, &user.user_id.0, fingerprint, 1)?)
}

/// Characters that take no space, or that nobody can see.
fn is_invisible(c: char) -> bool {
    c.is_whitespace() || is_combining_mark(c) || api::is_hidden(c)
}

/// How long others remove someone without asking after they have deleted their
/// account, in seconds. If that did not work, the server could otherwise use
/// the statement whenever it likes.
const DELETION_LIFETIME: u64 = 7 * 24 * 60 * 60;
/// Clocks may differ.
const DELETION_TOLERANCE: u64 = 24 * 60 * 60;

/// Whether people could take one address for the other. The server must not be
/// able to give a slightly different name of a contact to someone else. A
/// letter of another alphabet counts as similar to every ASCII character, so
/// this needs no table of all letters that look alike.
pub(crate) fn looks_like(a: &str, b: &str) -> bool {
    let simplify = |text: &str| -> Vec<char> {
        let visible = text.nfkd().filter(|c| !is_invisible(*c));
        let text: String = visible.flat_map(char::to_lowercase).collect();
        let text = text.replace('0', "o").replace('1', "l");
        let text = text.replace("rn", "m").replace("vv", "w");
        text.replace("cl", "d").chars().collect()
    };
    let (a, b) = (simplify(a), simplify(b));
    let similar = |(a, b): (&char, &char)| a == b || a.is_ascii() != b.is_ascii();
    a.len() == b.len() && a.iter().zip(&b).all(similar)
}

/// Statements of users who have deleted their account.
pub(crate) fn verify_deletions(statements: &[api::Bytes]) -> Vec<AccountDeletion> {
    let verify = |statement: &api::Bytes| {
        let signed = Signed::decode(&statement.0).ok()?;
        verify_account_deletion(&signed).ok()
    };
    statements.iter().filter_map(verify).collect()
}

pub(crate) fn find_deletion<'a>(
    deleted: &'a [AccountDeletion],
    user_id: &Id,
    fingerprint: &Hash,
) -> Option<&'a AccountDeletion> {
    let mut deleted = deleted.iter();
    deleted.find(|d| d.user_id == *user_id && d.signer == *fingerprint)
}

pub(crate) fn is_deleted(deleted: &[AccountDeletion], user_id: &Id, fingerprint: &Hash) -> bool {
    find_deletion(deleted, user_id, fingerprint).is_some()
}

fn is_recent(deletion: &AccountDeletion, now: u64) -> bool {
    deletion.time.is_some_and(|time| {
        time <= now.saturating_add(DELETION_TOLERANCE)
            && now <= time.saturating_add(DELETION_LIFETIME)
    })
}

/// Whether someone can change the entry of a member in a private vault.
fn may_change(own: Option<Role>, member: Role) -> bool {
    match own {
        Some(Role::Owner) => member != Role::Owner,
        Some(Role::Manage) => member < Role::Manage,
        _ => false,
    }
}

impl Client {
    pub fn find_person(&self, email: &str) -> Result<Person, Error> {
        let user = self.find_user(email)?;
        let bundle = Signed::decode(&user.key_bundle.0)?;
        let (_, fingerprint) = bundle.verify(Kind::KeyBundle)?;
        verify_bundle(&user, &fingerprint)?;
        Ok(Person {
            email: email.trim().to_lowercase(),
            user_id: user.user_id.0,
            fingerprint,
        })
    }

    fn find_user(&self, email: &str) -> Result<api::User, Error> {
        self.call(&api::FindUser {
            email: email.to_owned(),
        })
    }

    /// Contacts are items in the home vault, so all devices share them.
    pub fn contacts(&self) -> Vec<Contact> {
        let Some(home) = self.home().and_then(|id| self.vaults.get(&id)) else {
            return Vec::new();
        };
        home.items()
            .filter(|(_, item, deleted_at)| {
                deleted_at.is_none() && item.text("type") == Some("contact")
            })
            .filter_map(|(id, item, _)| {
                Some(Contact {
                    item_id: *id,
                    person: Person {
                        email: item.text("email")?.to_owned(),
                        user_id: bytes(item, "user_id")?,
                        fingerprint: bytes(item, "fingerprint")?,
                    },
                    emergency: emergency::settings(item),
                    grant: emergency::grant(item),
                    previous: item
                        .history("fingerprint")
                        .filter_map(|(_, value)| value.clone().fixed().ok())
                        .collect(),
                })
            })
            .collect()
    }

    /// Trusts a person after the user has compared the fingerprint. Replaces
    /// an older identity of the same person. That ends their emergency access,
    /// because this device may not know the newest settings.
    pub fn add_contact(&mut self, person: &Person) -> Result<(), Error> {
        let home = self.home().ok_or(Error::NotFound)?;
        // Devices that did not know of each other can have added someone twice.
        let mut existing = self.contacts();
        existing.retain(|c| c.person.user_id == person.user_id || c.person.email == person.email);
        let current = existing
            .iter()
            .find(|c| c.person.fingerprint == person.fingerprint);
        let id = match current.or(existing.first()) {
            Some(contact) => contact.item_id,
            None => vault_crypto::random()?,
        };
        existing.retain(|c| c.person.fingerprint != person.fingerprint);
        let changed: BTreeSet<Id> = existing.iter().map(|c| c.person.user_id).collect();
        for user_id in changed {
            self.write_emergency_access(&home, &user_id, None)?;
        }
        for other in existing.iter().filter(|other| other.item_id != id) {
            self.delete_item(&home, &other.item_id)?;
        }
        self.write(&home, id, |item| {
            // All of them are outdated from now on.
            for old in &existing {
                for fingerprint in old.previous.iter().chain([&old.person.fingerprint]) {
                    if *fingerprint != person.fingerprint {
                        item.set("fingerprint", Value::Bytes(fingerprint.to_vec()))?;
                    }
                }
            }
            item.set_text("type", "contact")?;
            item.set_text("email", &person.email)?;
            item.set("user_id", Value::Bytes(person.user_id.to_vec()))?;
            item.set("fingerprint", Value::Bytes(person.fingerprint.to_vec()))
        })
    }

    pub fn remove_contact(&mut self, contact: &Contact) -> Result<(), Error> {
        let home = self.home().ok_or(Error::NotFound)?;
        let user_id = contact.person.user_id;
        let mut same = self.contacts();
        same.retain(|other| other.person.user_id == user_id);
        if same.iter().any(|contact| contact.emergency.is_some()) {
            self.set_emergency_access(&user_id, None)?;
        } else {
            // There may be settings that this device does not know.
            self.write_emergency_access(&home, &user_id, None)?;
        }
        for contact in same {
            self.delete_item(&home, &contact.item_id)?;
        }
        Ok(())
    }

    pub(crate) fn is_trusted(&self, fingerprint: &Hash) -> bool {
        let contacts = self.contacts();
        contacts
            .iter()
            .any(|c| c.person.fingerprint == *fingerprint)
    }

    /// Encryption keys of all members, checked against the member list.
    pub(crate) fn member_keys(&self, vault_id: &Hash) -> Result<BTreeMap<Id, KeyBundle>, Error> {
        self.keys_for(vault_id, &self.vault(vault_id)?.state.members().members)
    }

    /// Like [`Self::member_keys`], for a list that is not published yet.
    pub(crate) fn keys_for(
        &self,
        vault_id: &Hash,
        members: &[Member],
    ) -> Result<BTreeMap<Id, KeyBundle>, Error> {
        if members.len() == 1 {
            return Ok(BTreeMap::new());
        }
        let users = self
            .call(&api::ListMembers {
                vault_id: (*vault_id).into(),
            })?
            .users;
        // Accounts that no longer exist have no keys, and people with a new
        // identity get none until someone has verified it.
        Ok(members
            .iter()
            .filter_map(|m| Some((m, users.iter().find(|u| u.user_id.0 == m.user_id)?)))
            .filter_map(|(m, user)| Some((m.user_id, verify_bundle(user, &m.fingerprint).ok()?)))
            .collect())
    }

    /// Shares a vault with a contact, or changes their role.
    pub fn share_vault(&mut self, vault_id: &Hash, email: &str, role: Role) -> Result<(), Error> {
        self.share_with(vault_id, email, role, None)
    }

    /// With `replaced`, only as long as the entry is still the same.
    fn share_with(
        &mut self,
        vault_id: &Hash,
        email: &str,
        role: Role,
        replaced: Option<&Member>,
    ) -> Result<(), Error> {
        if self.vault(vault_id)?.owner().is_none() {
            return Err(Error::NotPermitted);
        }
        let email = email.trim().to_lowercase();
        let contact = self
            .contacts()
            .into_iter()
            .find(|c| c.person.email == email)
            .ok_or(Error::UnverifiedContact)?
            .person;
        let user = self.find_user(&email)?;
        if user.user_id.0 != contact.user_id {
            return Err(Error::ChangedIdentity);
        }
        let bundle =
            verify_bundle(&user, &contact.fingerprint).map_err(|_| Error::ChangedIdentity)?;

        let member = Member {
            user_id: contact.user_id,
            fingerprint: contact.fingerprint,
            role,
        };
        let user_id = contact.user_id;
        self.change_members(vault_id, &user_id, replaced, Some((member, bundle)))
    }

    /// Those who can be removed without asking the user.
    pub(crate) fn recent_deletions(&self, statements: &[api::Bytes]) -> Vec<AccountDeletion> {
        let mut deleted = verify_deletions(statements);
        // Whoever has the old identity could have signed it.
        deleted.retain(|d| is_recent(d, now() / 1000) && !self.is_outdated(&d.signer));
        deleted
    }

    /// Whether the user has verified a newer identity of this person.
    pub(crate) fn is_outdated(&self, fingerprint: &Hash) -> bool {
        self.contacts()
            .iter()
            .any(|c| c.person.fingerprint != *fingerprint && c.previous.contains(fingerprint))
    }

    /// Gives contacts access with their new identity once the user has
    /// verified it. The vaults get new keys, because someone else may have the
    /// old identity. Vaults with problems are tried again with the next sync.
    pub(crate) fn renew_members(&mut self) -> Result<(), Error> {
        let own = self.fingerprint();
        let contacts = self.contacts();
        let mut outdated = Vec::new();
        for (id, vault) in self.vaults.iter() {
            if !vault.available || vault.owner().is_none() {
                continue;
            }
            let role = vault.role(&own);
            for member in &vault.state.members().members {
                // An unknown identity may be newer than the one verified here.
                let contact = contacts.iter().find(|c| {
                    c.person.user_id == member.user_id
                        && c.person.fingerprint != member.fingerprint
                        && c.previous.contains(&member.fingerprint)
                });
                if let Some(contact) = contact
                    && may_change(role, member.role)
                {
                    outdated.push((*id, contact.person.email.clone(), member.clone()));
                }
            }
        }
        for (id, email, member) in outdated {
            let result = self.share_with(&id, &email, member.role, Some(&member));
            if let Err(Error::Network(e)) = result {
                return Err(Error::Network(e));
            }
        }
        Ok(())
    }

    /// What the server knows about the members of all shared vaults.
    pub(crate) fn shared_members(
        &self,
        invitations: &[Hash],
    ) -> Result<Vec<(Hash, api::Members)>, Error> {
        let shared = self
            .vaults
            .iter()
            .filter(|(_, vault)| vault.available && vault.state.members().members.len() > 1);
        let mut found = Vec::new();
        for id in shared.map(|(id, _)| id).chain(invitations) {
            let request = api::ListMembers {
                vault_id: (*id).into(),
            };
            match self.call(&request) {
                Ok(members) => found.push((*id, members)),
                Err(Error::Network(e)) => return Err(Error::Network(e)),
                Err(_) => {}
            }
        }
        Ok(found)
    }

    /// Removes people who have deleted their account, which also replaces the
    /// keys they had. Vaults with problems are tried again with the next sync.
    pub(crate) fn remove_deleted_members(
        &mut self,
        shared: &[(Hash, api::Members)],
    ) -> Result<(), Error> {
        let own = self.fingerprint();
        let mut gone = Vec::new();
        for (id, members) in shared {
            let deleted = self.recent_deletions(&members.deleted);
            let vault = self.vaults.get(id);
            // Admins remove them from organizations.
            let Some(vault) = vault.filter(|vault| vault.owner().is_some()) else {
                continue;
            };
            let role = vault.role(&own);
            for member in &vault.state.members().members {
                if is_deleted(&deleted, &member.user_id, &member.fingerprint)
                    && may_change(role, member.role)
                {
                    gone.push((*id, member.clone()));
                }
            }
        }
        for (id, member) in gone {
            let result = self.change_members(&id, &member.user_id, Some(&member), None);
            if let Err(Error::Network(e)) = result {
                return Err(Error::Network(e));
            }
        }
        Ok(())
    }

    /// Contacts whose identity on the server is not the verified one. The user
    /// has to compare fingerprints again.
    pub(crate) fn changed_contacts(&self, shared: Vec<(Hash, api::Members)>) -> Vec<Person> {
        let members = shared.into_iter().flat_map(|(_, members)| members.users);
        let mut users: Vec<api::User> = members.collect();
        let emergency = &self.state.emergency;
        let entries = emergency.given.iter().chain(&emergency.received);
        users.extend(entries.map(|entry| entry.user.clone()));

        let contacts = self.contacts();
        let changed: BTreeMap<Id, Person> = users
            .iter()
            .filter_map(|user| {
                let bundle = Signed::decode(&user.key_bundle.0).ok()?;
                let (_, fingerprint) = bundle.verify(Kind::KeyBundle).ok()?;
                let contact = contacts.iter().find(|c| {
                    c.person.user_id == user.user_id.0
                        && c.person.fingerprint != fingerprint
                        && !c.previous.contains(&fingerprint)
                })?;
                let person = Person {
                    fingerprint,
                    ..contact.person.clone()
                };
                Some((person.user_id, person))
            })
            .collect();
        changed.into_values().collect()
    }

    /// Removes a member and replaces the key of the vault. They may have kept
    /// a copy of everything they could read before.
    pub fn remove_member(&mut self, vault_id: &Hash, user_id: &Id) -> Result<(), Error> {
        if *user_id == self.user_id() {
            return Err(Error::NotPermitted);
        }
        self.change_members(vault_id, user_id, None, None)
    }

    /// Replaces the entry of a user in the member list, or removes it. Whoever
    /// decided that because of the entry they saw passes it as `expected`. If
    /// someone else has changed it since then, nothing happens.
    pub(crate) fn change_members(
        &mut self,
        vault_id: &Hash,
        user_id: &Id,
        expected: Option<&Member>,
        added: Option<(Member, KeyBundle)>,
    ) -> Result<(), Error> {
        self.require_role(vault_id, Role::Manage)?;
        if self.home() == Some(*vault_id) {
            return Err(Error::HomeVault);
        }
        for _ in 0..3 {
            self.sync_vault(vault_id)?;
            // The new list names the newest state of the organization. After
            // that, nobody would notice who has left before.
            match self.renew_org_vault(vault_id) {
                Err(Error::Refused(api::ErrorCode::Conflict)) => continue,
                other => other?,
            }
            let mut members = self.vault(vault_id)?.state.members().members.clone();
            let old = members.iter().position(|m| m.user_id == *user_id);
            let old = old.map(|index| members.remove(index));
            if expected.is_some() && old.as_ref() != expected {
                return Ok(());
            }
            // Someone else may have the old identity.
            let new_key = match (&old, &added) {
                (Some(old), Some((new, _))) => old.fingerprint != new.fingerprint,
                (_, added) => added.is_none(),
            };
            let mut keys = if new_key {
                let vault = self.vault(vault_id)?;
                self.entitled_keys(vault, vault.state.members())?
            } else {
                BTreeMap::new()
            };
            if let Some((member, bundle)) = &added {
                members.push(member.clone());
                keys.insert(member.user_id, bundle.clone());
            }
            let change = Change {
                about: None,
                members: Some(members),
                new_key,
                root: None,
            };
            match self.publish_members(vault_id, change, &keys) {
                Err(Error::Refused(api::ErrorCode::Conflict)) => {}
                other => return other,
            }
        }
        Err(Error::Busy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_statements_about_deleted_accounts_are_left_to_the_user() {
        let day = 24 * 60 * 60;
        let now = 100 * day;
        let is_recent = |time| {
            let deletion = AccountDeletion {
                user_id: [1; 16],
                signer: [2; 32],
                time,
            };
            is_recent(&deletion, now)
        };
        assert!(is_recent(Some(now)) && is_recent(Some(now - 7 * day)));
        assert!(is_recent(Some(now + day)));
        assert!(!is_recent(Some(now - 8 * day)) && !is_recent(Some(now + 2 * day)));
        assert!(!is_recent(Some(u64::MAX)) && !is_recent(None));
    }

    #[test]
    fn similar_addresses_are_found() {
        let contact = "marina1@example.org";
        for other in [
            "marina1@example.org",
            "MARINA1@example.org ",
            "marina1\u{200b}@example.org",
            "m\u{430}rina1@example.org",
            "\u{ff4d}arina1@example.org",
            "marin\u{e0}1@example.org",
            "marina1@ex\u{ad}ample.org",
            "marinal@example.org",
            "rnarina1@example.0rg",
        ] {
            assert!(looks_like(contact, other), "{other}");
            assert!(looks_like(other, contact), "{other}");
        }
        assert!(looks_like("david@example.org", "clavicl@example.org"));
        for other in [
            "marina2@example.org",
            "marina@example.org",
            "marina1@example.com",
            "",
        ] {
            assert!(!looks_like(contact, other), "{other}");
        }
        let name = "\u{43e}\u{43b}\u{44f}@example.org";
        assert!(looks_like(name, name));
        assert!(!looks_like(name, "\u{430}\u{43d}\u{44f}@example.org"));
    }
}
