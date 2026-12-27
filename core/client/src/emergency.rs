//! Emergency access: a contact can read some vaults after a waiting period.
//!
//! The settings are fields of the contact in the home vault. Every sync
//! compares them with what the server has, so that the contact gets new keys
//! after a rotation, and so that the server cannot add anyone.

use std::collections::{BTreeMap, BTreeSet};

use vault_crypto::EmergencyAccess;
use vault_model::{Attachment, Item};
use vault_protocol as api;
use vault_protocol::ErrorCode;
use vault_state::cbor::Value;
use vault_state::{Hash, Id, Signed};

use crate::client::ItemWriter;
use crate::organizations::is_record;
use crate::sharing::{looks_like, verify_bundle};
use crate::sync::fetch_blobs;
use crate::vault::{ABOUT, LocalVault, REVOKED, verify_new};
use crate::{Client, Contact, Error, Person};

const DAYS: &str = "emergency.days";
pub(crate) const VAULTS: &str = "emergency.vaults";
const GRANT: &str = "emergency.grant";
/// Starts the names of all marks in a vault.
const MARK: &str = "emergency.";
/// Characters of the name of a vault that are kept if it is described again.
const MAX_TITLE: usize = 200;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmergencySettings {
    /// Length of the waiting period.
    pub days: u64,
    pub vaults: Vec<Hash>,
}

/// Someone who can get access to vaults of this user.
#[derive(Debug, Clone)]
pub struct EmergencyContact {
    pub person: Person,
    pub settings: EmergencySettings,
    /// Whether the server has the current keys for this contact.
    pub active: bool,
    /// Whether the vaults know nothing of these settings. The server may hide
    /// that the access was taken back or changed on another device.
    pub needs_confirmation: bool,
    /// When the contact gets access, in seconds since 1970, if they have
    /// asked for it.
    pub available_at: Option<u64>,
}

/// Access that someone else has given to this user.
#[derive(Debug, Clone)]
pub struct EmergencyOffer {
    /// The address is empty if it could be taken for the one of a contact.
    pub owner: Person,
    /// False if the owner is not a contact with this identity.
    pub trusted: bool,
    pub days: u64,
    pub vaults: usize,
    pub available_at: Option<u64>,
}

pub(crate) fn settings(contact: &Item) -> Option<EmergencySettings> {
    let (Value::Uint(days), Value::Array(vaults)) = (contact.get(DAYS)?, contact.get(VAULTS)?)
    else {
        return None;
    };
    let vaults: Result<_, _> = vaults.iter().map(|id| id.clone().fixed()).collect();
    Some(EmergencySettings {
        days: *days,
        vaults: vaults.ok()?,
    })
}

pub(crate) fn grant(contact: &Item) -> Option<Id> {
    contact.get(GRANT)?.clone().fixed().ok()
}

/// The field that each of the vaults has as long as the settings are valid.
/// It is new with each change of them, and whenever someone loses access to the
/// vault. So a mark that did not know of that is worthless after a merge. The
/// other members of the vault do not learn from it who the contact is.
fn mark(contact: &Contact, revoked: &BTreeSet<String>) -> Option<String> {
    let person = &contact.person;
    let revoked = revoked.iter().map(|name| Value::Text(name.clone()));
    let fields = [
        Value::Bytes(contact.grant?.to_vec()),
        Value::Bytes(person.user_id.to_vec()),
        Value::Bytes(person.fingerprint.to_vec()),
        Value::Uint(contact.emergency.as_ref()?.days),
        Value::Array(revoked.collect()),
    ];
    let hash = vault_crypto::blob_hash(&Value::Array(fields.into()).encode());
    Some(format!("{MARK}{}", api::Hash::from(hash)))
}

fn read(entry: &api::EmergencyEntry) -> Result<(EmergencyAccess, Hash), Error> {
    Ok(EmergencyAccess::read(&Signed::decode(&entry.data.0)?)?)
}

impl Client {
    /// What the server should have for a contact. Vaults the user no longer
    /// owns are left out.
    fn desired_access(&self, contact: &Contact) -> Option<EmergencyAccess> {
        let settings = contact.emergency.as_ref()?;
        let own = self.fingerprint();
        let vaults = settings.vaults.iter().filter_map(|id| {
            let vault = self.vaults.get(id)?;
            let (epoch, _) = vault.key().ok()?;
            (vault.available && vault.owner() == Some(&own)).then_some((*id, epoch))
        });
        Some(EmergencyAccess {
            owner: self.user_id(),
            contact: contact.person.user_id,
            fingerprint: contact.person.fingerprint,
            days: settings.days,
            vaults: vaults.collect(),
        })
    }

    fn given_entry(&self, contact: &Id) -> Option<&api::EmergencyEntry> {
        let given = &self.state.emergency.given;
        given.iter().find(|entry| entry.user.user_id.0 == *contact)
    }

    fn is_current(&self, access: &EmergencyAccess) -> bool {
        self.given_entry(&access.contact)
            .and_then(|entry| read(entry).ok())
            .is_some_and(|(theirs, signer)| theirs == *access && signer == self.fingerprint())
    }

    /// Whether the contact may have the current keys. The settings alone could
    /// be old, because the server can hide changes of the home vault. A vault
    /// loses its mark together with its old key, so nobody can know the new key
    /// and miss that.
    fn is_confirmed(&self, contact: &Contact, access: &EmergencyAccess) -> bool {
        access.vaults.iter().all(|(id, _)| {
            self.vaults.get(id).is_some_and(|vault| {
                let mark = mark(contact, &vault.revocations());
                let has_mark = mark.is_some_and(|mark| vault.about_fields(MARK).contains(&mark));
                has_mark && (!vault.has_large_about() || self.home() == Some(*id))
            })
        })
    }

    pub fn emergency_contacts(&self) -> Vec<EmergencyContact> {
        self.contacts()
            .into_iter()
            .filter_map(|contact| {
                let access = self.desired_access(&contact)?;
                let entry = self.given_entry(&access.contact);
                let active = self.is_current(&access);
                Some(EmergencyContact {
                    active,
                    needs_confirmation: !active && !self.is_confirmed(&contact, &access),
                    available_at: entry.and_then(|entry| entry.available_at),
                    settings: contact.emergency?,
                    person: contact.person,
                })
            })
            .collect()
    }

    pub fn emergency_offers(&self) -> Vec<EmergencyOffer> {
        let contacts = self.contacts();
        let received = self.state.emergency.received.iter();
        received
            .filter_map(|entry| {
                let (access, signer) = read(entry).ok()?;
                let user_id = entry.user.user_id.0;
                if access.owner != user_id || access.fingerprint != self.fingerprint() {
                    return None;
                }
                let contact = contacts
                    .iter()
                    .find(|c| c.person.user_id == user_id && c.person.fingerprint == signer);
                // The server could give the name of a contact to someone else,
                // or one that looks like it.
                let is_misleading = contacts
                    .iter()
                    .map(|c| &c.person)
                    .any(|p| p.user_id != user_id && looks_like(&p.email, &entry.user.email));
                let email = match contact {
                    Some(contact) => contact.person.email.clone(),
                    None if is_misleading => String::new(),
                    None => entry.user.email.replace(api::is_hidden, "\u{fffd}"),
                };
                let owner = Person {
                    email,
                    user_id,
                    fingerprint: signer,
                };
                Some(EmergencyOffer {
                    trusted: contact.is_some(),
                    owner,
                    days: access.days,
                    vaults: access.vaults.len(),
                    available_at: entry.available_at,
                })
            })
            .collect()
    }

    /// Changes or ends the emergency access of a contact. Vaults they lose
    /// get a new key, because the server may already have given them access.
    pub fn set_emergency_access(
        &mut self,
        user_id: &Id,
        settings: Option<EmergencySettings>,
    ) -> Result<(), Error> {
        // Not based on old settings if possible. Access also ends offline.
        let synced = self.sync();
        let home = self.home().ok_or(Error::NotFound)?;
        if settings.is_some() {
            let mut problems = synced?.problems;
            problems.retain(|(id, _)| *id == home);
            if let Some((_, error)) = problems.pop() {
                return Err(error);
            }
        }
        let own = self.fingerprint();
        for id in settings.iter().flat_map(|s| &s.vaults) {
            if self.vault(id)?.owner() != Some(&own) {
                return Err(Error::NotPermitted);
            }
        }
        self.write_emergency_access(&home, user_id, settings.as_ref())?;
        self.sync_all()
    }

    /// Stores the settings of a contact, or ends their access. The next sync
    /// does the rest. Marks that this device cannot explain end as well,
    /// because the server may hide newer settings from it. Vaults that had one
    /// get a new key.
    pub(crate) fn write_emergency_access(
        &mut self,
        home: &Hash,
        user_id: &Id,
        settings: Option<&EmergencySettings>,
    ) -> Result<(), Error> {
        // Devices that did not know of each other can have added someone twice.
        let (same, others): (Vec<Contact>, Vec<Contact>) = self
            .contacts()
            .into_iter()
            .partition(|contact| contact.person.user_id == *user_id);
        let first = same.first().ok_or(Error::UnverifiedContact)?;
        let grant: Id = vault_crypto::random()?;
        let updated = Contact {
            emergency: settings.cloned(),
            grant: Some(grant),
            ..first.clone()
        };
        // First, so that a problem with one of the vaults does not keep it.
        for contact in &same {
            let settings = settings.filter(|_| contact.item_id == first.item_id);
            self.write(home, contact.item_id, |item| {
                if let Some(settings) = settings {
                    let vaults = settings.vaults.iter().map(|id| Value::Bytes(id.to_vec()));
                    item.set(DAYS, Value::Uint(settings.days))?;
                    item.set(VAULTS, Value::Array(vaults.collect()))?;
                    item.set(GRANT, Value::Bytes(grant.to_vec()))
                } else {
                    item.remove(DAYS)?;
                    item.remove(VAULTS)?;
                    item.remove(GRANT)
                }
            })?;
        }
        let own = self.fingerprint();
        let owned = self.vaults.iter().filter(|(_, v)| v.owner() == Some(&own));
        let owned: Vec<Hash> = owned.map(|(id, _)| *id).collect();
        // A problem with one of them does not keep the access to the others.
        let mut result = Ok(());
        for id in owned {
            let marked = self.write_marks(&id, (&same, &others), &updated);
            result = result.and(marked);
        }
        result
    }

    /// Replaces the marks of the contacts `same` in one vault by the one of
    /// `updated`.
    fn write_marks(
        &mut self,
        id: &Hash,
        (same, others): (&[Contact], &[Contact]),
        updated: &Contact,
    ) -> Result<(), Error> {
        self.replace_large_about(id)?;
        let has_vault = |contact: &Contact| {
            let settings = contact.emergency.as_ref();
            settings.is_some_and(|s| s.vaults.contains(id))
        };
        let vault = self.vault(id)?;
        let marks = vault.about_fields(MARK);
        let revoked = vault.revocations();
        let is_marked = |contact: &Contact| {
            has_vault(contact) && mark(contact, &revoked).is_some_and(|mark| marks.contains(&mark))
        };
        let mut kept: Vec<&Contact> = others.iter().filter(|c| is_marked(c)).collect();
        let explained: Vec<&Contact> = same.iter().filter(|c| is_marked(c)).collect();
        let has_unknown = marks.len() > kept.len() + explained.len();
        let is_lost = has_unknown || !has_vault(updated) && same.iter().any(has_vault);
        if has_vault(updated) {
            kept.push(updated);
        }

        let mut revoked = revoked.clone();
        let revocation = format!("{REVOKED}{}", api::Id::from(vault_crypto::random::<16>()?));
        if is_lost {
            revoked.insert(revocation.clone());
        }
        let new: BTreeSet<String> = kept.iter().filter_map(|c| mark(c, &revoked)).collect();
        self.write(id, ABOUT, |about| {
            if is_lost {
                about.set_text(&revocation, "")?;
            }
            for mark in marks.difference(&new) {
                about.remove(mark)?;
            }
            new.iter().try_for_each(|mark| about.set_text(mark, ""))
        })
    }

    /// Someone who may write to a vault can fill the item that describes it. The
    /// owner starts it again then, which also ends all emergency access to the
    /// vault and gives it a new key.
    pub(crate) fn replace_large_about(&mut self, id: &Hash) -> Result<(), Error> {
        let vault = self.vault(id)?;
        let is_owner = vault.owner() == Some(&self.fingerprint());
        if !is_owner || !vault.has_large_about() || self.home() == Some(*id) {
            return Ok(());
        }
        let title = vault.item(&ABOUT).and_then(|about| about.text("title"));
        let title: String = title.unwrap_or_default().chars().take(MAX_TITLE).collect();
        let revocation = vault.summary_of_revocations();
        let mut about = Item::new();
        let mut writer = ItemWriter::new(&mut about, &mut self.clock);
        writer.set_text("type", "vault")?;
        writer.set_text("title", &title)?;
        writer.set_text(&revocation, "")?;
        self.put(id, ABOUT, about, None)
    }

    /// Brings the server in line with the settings. Contacts it cannot be
    /// done for are not [`EmergencyContact::active`].
    pub(crate) fn sync_emergency(&mut self) -> Result<(), Error> {
        self.state.emergency = match self.call(&api::ListEmergency {}) {
            // Older servers do not know this.
            Err(Error::Response) => return Ok(()),
            other => other?,
        };
        let contacts = self.contacts();
        let access: Vec<(&Contact, EmergencyAccess)> = contacts
            .iter()
            .filter_map(|c| Some((c, self.desired_access(c)?)))
            .collect();
        // There can be two entries for one person. All devices then choose the
        // one with the longer period.
        let mut chosen: BTreeMap<Id, (&Contact, &EmergencyAccess)> = BTreeMap::new();
        for (contact, access) in &access {
            let is_better = chosen
                .get(&access.contact)
                .is_none_or(|(_, other)| access.days > other.days);
            if is_better && self.is_confirmed(contact, access) {
                chosen.insert(access.contact, (contact, access));
            }
        }
        let chosen: Vec<_> = chosen.into_values().collect();

        let mut changed = false;
        for entry in &self.state.emergency.given {
            let contact_id = entry.user.user_id;
            let mut wanted = access.iter().filter(|(_, a)| a.contact == contact_id.0);
            // If the new settings are not confirmed, the old ones must not stay
            // with a shorter period.
            let is_chosen = chosen.iter().any(|(_, a)| a.contact == contact_id.0);
            let days = read(entry).map_or(0, |(access, _)| access.days);
            if wanted.all(|(_, a)| !is_chosen && days < a.days) {
                self.call(&api::DeleteEmergency { contact_id })?;
                changed = true;
            }
        }
        for (contact, access) in chosen {
            if self.is_current(access) {
                continue;
            }
            match self.give_access(&contact.person.email, access) {
                Ok(()) => changed = true,
                Err(Error::Network(e)) => return Err(Error::Network(e)),
                Err(_) => {}
            }
        }
        if changed {
            self.state.emergency = self.call(&api::ListEmergency {})?;
        }
        self.save()
    }

    fn give_access(&self, email: &str, access: &EmergencyAccess) -> Result<(), Error> {
        let user = self.call(&api::FindUser {
            email: email.to_owned(),
        })?;
        let bundle =
            verify_bundle(&user, &access.fingerprint).map_err(|_| Error::ChangedIdentity)?;
        let keys = access
            .vaults
            .iter()
            .map(|(id, _)| Ok(self.vault(id)?.key()?.1))
            .collect::<Result<Vec<_>, Error>>()?;
        let signed = access.seal(&self.identity, &bundle, &keys)?;
        self.call(&api::PutEmergency {
            data: signed.encode().into(),
        })?;
        Ok(())
    }

    /// Denies a request. The contact can ask again.
    pub fn refuse_emergency_access(&mut self, contact: &Id) -> Result<(), Error> {
        self.call(&api::RefuseEmergency {
            contact_id: (*contact).into(),
        })?;
        self.sync_emergency()
    }

    /// Starts the waiting period.
    pub fn request_emergency_access(&mut self, owner: &Id) -> Result<(), Error> {
        let request = api::RequestEmergency {
            owner_id: (*owner).into(),
        };
        self.call(&request).map_err(|error| match error {
            Error::Refused(ErrorCode::Forbidden) => Error::OwnerNotBack,
            other => other,
        })?;
        self.sync_emergency()
    }

    /// Copies all items into new vaults after the waiting period. Returns
    /// their ids.
    pub fn use_emergency_access(&mut self, owner: &Id) -> Result<Vec<Hash>, Error> {
        self.sync_emergency()?;
        let mut contacts = self.contacts();
        contacts.retain(|c| c.person.user_id == *owner && !self.is_outdated(&c.person.fingerprint));
        let received = &self.state.emergency.received;
        let entry = received
            .iter()
            .find(|entry| entry.user.user_id.0 == *owner)
            .ok_or(Error::NotFound)?;
        let (_, signer) = read(entry)?;
        let person = contacts
            .iter()
            .find(|c| c.person.fingerprint == signer)
            .or(contacts.first())
            .map(|c| &c.person)
            .ok_or(Error::UnverifiedContact)?;
        let signed = Signed::decode(&entry.data.0)?;
        let (access, keys) = EmergencyAccess::open(
            &signed,
            (owner, &person.fingerprint),
            (&self.user_id(), &self.identity),
        )?;

        // Everything is read before anything is created.
        let mut vaults = Vec::new();
        for ((id, epoch), key) in access.vaults.iter().zip(keys) {
            let remote = self.pull(id, None)?;
            if verify_new(id, &remote, None, |_| false)?.genesis().owner != person.fingerprint {
                return Err(Error::ChangedIdentity);
            }
            let fetch = |hashes: &[Hash]| {
                let token = self.state.token.as_ref();
                fetch_blobs(&*self.transport, token, &self.store, id, hashes)
            };
            let find_key = |current: u64, _: &_| {
                if current == *epoch {
                    Ok(key)
                } else {
                    Err(Error::Busy)
                }
            };
            vaults.push(LocalVault::open_with(
                &self.store,
                id,
                &remote,
                None,
                |_| false,
                find_key,
                fetch,
            )?);
        }

        let mut created = Vec::new();
        for vault in vaults {
            let id = *vault.id();
            let title = vault.item(&ABOUT).and_then(|item| item.text("title"));
            let name = format!("{} – {}", person.email, title.unwrap_or_default());
            let new = self.create_vault(&name)?;
            for (item_id, item, deleted_at) in vault.items() {
                if deleted_at.is_some() || is_record(item) {
                    continue;
                }
                let copy_id = self.create_item(&new, |copy| {
                    item.fields()
                        .filter(|(name, _)| !Attachment::is_field(name))
                        .try_for_each(|(name, value)| copy.set(name, value.clone()))
                })?;
                let files = self.copy_attachments((&id, item_id, item), (&new, &copy_id))?;
                self.edit_item(&new, &copy_id, |copy| {
                    files.iter().try_for_each(|file| {
                        copy.set(&Attachment::field_name(&file.id), file.to_value())
                    })
                })?;
            }
            created.push(new);
        }
        self.collect_garbage()?;
        Ok(created)
    }
}
