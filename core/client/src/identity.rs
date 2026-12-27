//! Replacing the identity key, for example after a device was taken over while
//! it was unlocked.
//!
//! The first record of a vault names the identity of its owner and cannot
//! change. The user's own vaults are therefore copied into new ones.

use std::collections::BTreeMap;

use vault_crypto::{AccountKey, DeviceKey, Identity, blob_hash};
use vault_model::{Attachment, Item, ItemList};
use vault_protocol as api;
use vault_protocol::ErrorCode;
use vault_state::{AccountChain, AccountState, Device, Hash, Id, Kind};

use crate::account::NewCredentials;
use crate::client::ItemWriter;
use crate::key_server::RECORD_TYPE;
use crate::kit::Passwords;
use crate::organizations::is_record;
use crate::vault::{ABOUT, Keys, LocalVault, seal_item};
use crate::{Client, Error, Kit};

struct Copy {
    vault: LocalVault,
    request: api::ReplaceVault,
}

impl Client {
    /// Replaces the identity and all keys. `kit` needs a new Secret Key and a
    /// new recovery key, and the user must have saved it before.
    ///
    /// All other devices have to be set up again. Contacts have to compare the
    /// new fingerprint before they share anything with this account again.
    /// Contacts, members of the user's vaults, emergency access and
    /// organizations are not taken over, because someone with the old identity
    /// could have added them.
    pub fn replace_identity(
        &mut self,
        old_password: &str,
        new_password: &str,
        kit: &Kit,
    ) -> Result<(), Error> {
        let passwords = Passwords::new(self.password_kind(), new_password, &self.profile.email)?;
        self.require_new_secret_key(kit)?;
        self.require_key_login()?;
        for _ in 0..3 {
            self.reconnect(old_password, None)?;
            // Someone with the old identity may have damaged vaults on the
            // server. The verified copy on this device counts then.
            let problems: Vec<Hash> = self.sync()?.problems.iter().map(|(id, _)| *id).collect();
            match self.try_replace_identity(&passwords, kit, &problems) {
                Err(Error::Refused(ErrorCode::Conflict)) => {}
                other => return other,
            }
        }
        Err(Error::Busy)
    }

    fn try_replace_identity(
        &mut self,
        passwords: &Passwords,
        kit: &Kit,
        problems: &[Hash],
    ) -> Result<(), Error> {
        let user_id = self.user_id();
        let (account_key, identity) = (AccountKey::generate()?, Identity::generate()?);
        let keys = Keys {
            account_key: &account_key,
            identity: &identity,
            user_id: &user_id,
        };
        let (registration, password_request, recovery_request) =
            NewCredentials::start(passwords.for_login(), kit)?;
        let started = self.call(&api::CredentialsStart {
            password_request,
            recovery_request,
        })?;
        let credentials = registration.finish(&started, &keys)?;

        let device_key = DeviceKey::generate()?;
        let state = AccountState {
            user_id,
            number: 1,
            previous: None,
            identity: identity.fingerprint(),
            opaque_level: credentials.level,
            opaque_record: Some(blob_hash(&credentials.opaque_record.0)),
            recovery_record: blob_hash(&credentials.recovery_record.0),
            min_format: self.chain.current().min_format,
            devices: vec![Device {
                id: self.profile.device_id.0,
                public_key: device_key.public_key(),
            }],
        };
        let states = vec![identity.sign(Kind::AccountState, state.encode())];
        let chain = AccountChain::open(&user_id, &identity.fingerprint(), &states)?;
        let states: Vec<api::Bytes> = states.iter().map(|s| s.encode().into()).collect();

        let own = self.fingerprint();
        let owned = self.vaults.iter().filter(|(_, v)| v.owner() == Some(&own));
        let owned: Vec<Hash> = owned.map(|(id, _)| *id).collect();
        let heads = self.call(&api::ListVaults {})?.vaults;
        let mut replaced = BTreeMap::new();
        let mut copies = Vec::new();
        for id in &owned {
            let head = heads.iter().find(|head| head.vault_id.0 == *id);
            let head = head.ok_or(Error::Refused(ErrorCode::Conflict))?;
            if head.manifest.0 != *self.vault(id)?.state.head() && !problems.contains(id) {
                return Err(Error::Refused(ErrorCode::Conflict));
            }
            let copy = self.copy_vault(id, head, &keys)?;
            replaced.insert(*id, *copy.vault.id());
            copies.push(copy);
        }

        let mut pushes = self.own_grants(&account_key)?;
        pushes.retain(|push| !owned.contains(&push.vault_id.0));
        let mut profile = self.profile.clone();
        profile.protect(passwords.local, &kit.secret_key, &account_key)?;
        self.store_new_keys(passwords, kit, state.hash())?;
        self.call(&api::ReplaceIdentity {
            credentials: credentials.clone(),
            states: states.clone(),
            vaults: copies.iter().map(|copy| copy.request.clone()).collect(),
            pushes,
        })?;

        // Passkeys that were added since the sync need the old key.
        let mut pending = self.read_pending()?;
        for (_, pending) in &mut pending {
            pending.follow(&replaced);
        }
        self.profile = profile;
        self.account_key = account_key;
        self.identity = identity;
        self.chain = chain;
        self.state.account_password = passwords.account.as_ref().map(|p| p.to_string());
        self.state.device_key = device_key.to_bytes().to_vec().into();
        self.state.account.credentials = credentials;
        self.state.account.states = states;
        self.vaults.retain(|id, _| !replaced.contains_key(id));
        for copy in copies {
            self.vaults.insert(*copy.vault.id(), copy.vault);
        }
        self.save()?;
        self.forget_old_keys();
        self.take(pending)?;
        self.collect_garbage()
    }

    /// Encrypts a vault again under a new identity and uploads its contents.
    fn copy_vault(&mut self, id: &Hash, head: &api::Head, keys: &Keys) -> Result<Copy, Error> {
        let old = self.vault(id)?.clone();
        let (mut vault, grant) = LocalVault::create_with(
            keys,
            LocalVault::genesis(keys, None)?,
            None,
            &[],
            |new_id, key| {
                let mut list = ItemList::default();
                for (item_id, item, deleted_at) in old.items() {
                    let copy = if *item_id == ABOUT {
                        self.copy_about(id, item)?
                    } else if !is_record(item) || item.text("type") == Some(RECORD_TYPE) {
                        self.copy_item((id, item_id, item), new_id)?
                    } else {
                        continue;
                    };
                    let entry =
                        seal_item(&self.store, key, *new_id, *item_id, &copy, 1, deleted_at)?;
                    list.entries.insert(*item_id, entry);
                }
                Ok(list)
            },
        )?;
        vault.read_items(&self.store);

        let mut new = vault.create_request(keys.identity, vec![grant])?;
        self.upload_missing(id, &mut new.push)?;
        let request = api::ReplaceVault {
            old: head.clone(),
            new,
        };
        Ok(Copy { vault, request })
    }

    /// The name of a vault. Marks for emergency access stay behind, and only the
    /// home vault still says that it is one, because the new vaults have no
    /// earlier members that rule it out.
    fn copy_about(&mut self, id: &Hash, about: &Item) -> Result<Item, Error> {
        let is_home = self.home() == Some(*id);
        let mut copy = Item::new();
        let mut writer = ItemWriter::new(&mut copy, &mut self.clock);
        writer.set_text("type", "vault")?;
        writer.set_text("title", about.text("title").unwrap_or_default())?;
        if is_home {
            writer.set_text("home", "")?;
        }
        Ok(copy)
    }

    /// An item with its history, and with files that fit to the new vault.
    fn copy_item(
        &mut self,
        (vault, id, item): (&Hash, &Id, &Item),
        new_vault: &Hash,
    ) -> Result<Item, Error> {
        let files = self.copy_attachments((vault, id, item), (new_vault, id))?;
        let old: Vec<String> = item
            .fields()
            .map(|(name, _)| name.to_owned())
            .filter(|name| Attachment::is_field(name))
            .collect();
        let mut copy = item.clone();
        let mut writer = ItemWriter::new(&mut copy, &mut self.clock);
        for name in old {
            writer.remove(&name)?;
        }
        for file in files {
            writer.set(&Attachment::field_name(&file.id), file.to_value())?;
        }
        Ok(copy)
    }
}
