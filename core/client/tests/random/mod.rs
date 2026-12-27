//! Lets several people with several devices do things in a random order, while
//! answers get lost and the server is restored. Afterwards nothing may be
//! missing, and nobody may have seen what they should not.
//!
//! `VAULT_SEEDS=100..200 cargo test -p vault-client random` tries more orders
//! than the few that always run. A failure names its seed and the steps.

use std::collections::{BTreeMap, BTreeSet};

use super::*;

const PEOPLE: [&str; 3] = ["ada@example.org", "ben@example.org", "cleo@example.org"];
const STEPS: usize = 40;

/// SplitMix64. The order has to be the same for the same seed.
#[derive(Clone)]
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, limit: usize) -> usize {
        (self.next() % limit as u64) as usize
    }

    fn pick<T: Clone>(&mut self, all: &[T]) -> Option<T> {
        (!all.is_empty()).then(|| all[self.below(all.len())].clone())
    }
}

#[derive(Clone)]
struct Entry {
    vault: Hash,
    person: usize,
    /// Whether the device that has created it could sync since.
    published: bool,
    /// Someone has tried to delete it, so both outcomes are right.
    deleted: bool,
}

struct World {
    server: Server,
    hostile: HostileServer,
    random: Random,
    /// The first device of each person makes the changes to the account.
    devices: [Vec<Device>; 3],
    removed: Vec<(Device, usize)>,
    /// Devices that nobody else knew when the server was restored, or that the
    /// admin has released by mistake.
    unknown: Vec<Device>,
    /// The titles are numbers in the order of their creation.
    entries: BTreeMap<usize, Entry>,
    /// Since when someone has no access to a vault.
    without_access: BTreeMap<(usize, Hash), usize>,
    organization: Hash,
    faults: bool,
    restored: bool,
    /// Devices with a history that the restored server has lost, in a vault
    /// that they can only read. They wait for someone else who knows it.
    waiting: BTreeSet<(usize, usize, Hash)>,
}

/// Without the details, because errors can come from code that handles secrets.
fn name(error: &Error) -> &'static str {
    match error {
        Error::AccountFork => "AccountFork",
        Error::VaultFork(_) => "VaultFork",
        Error::State(_) => "State",
        Error::Crypto(_) => "Crypto",
        Error::IdentityReplaced => "IdentityReplaced",
        Error::NotPermitted => "NotPermitted",
        Error::NotFound => "NotFound",
        Error::MembersOutdated => "MembersOutdated",
        Error::NotReleased(_) => "NotReleased",
        Error::WrongPassword => "WrongPassword",
        Error::DeviceRemoved => "DeviceRemoved",
        Error::Refused(_) => "Refused",
        Error::Network(_) => "Network",
        Error::Response => "Response",
        Error::Busy => "Busy",
        _ => "another error",
    }
}

/// Errors that say that the server has lied, which it never does here.
fn is_accusation(error: &Error) -> bool {
    matches!(
        error,
        Error::AccountFork
            | Error::VaultFork(_)
            | Error::State(_)
            | Error::Crypto(_)
            | Error::IdentityReplaced
    )
}

fn number(title: &str) -> usize {
    title.parse().unwrap()
}

fn numbers(client: &Client, vault: &Hash) -> BTreeSet<usize> {
    if !client.vaults().iter().any(|v| v.id == *vault) {
        return BTreeSet::new();
    }
    let items = client.items(vault).unwrap();
    let titles = items.filter_map(|(_, item)| item.text("title"));
    titles.map(number).collect()
}

fn contents(client: &Client) -> BTreeMap<Hash, BTreeSet<usize>> {
    let vaults = client.vaults().into_iter();
    vaults.map(|v| (v.id, numbers(client, &v.id))).collect()
}

impl World {
    fn new(seed: u64) -> World {
        let server = Server::new(RegistrationMode::Open);
        let hostile = HostileServer::start(&server.url);
        let mut devices = PEOPLE.map(|email| {
            let directory = TempDir::new().unwrap();
            let kit = Kit::generate().unwrap();
            let client =
                Client::register(directory.path(), &hostile.url, email, PASSWORD, &kit, None);
            let client = client.unwrap();
            vec![Device { directory, client }]
        });
        let [ada, ben, cleo] = &mut devices;
        let organization = ada[0].create_organization("Example").unwrap();
        admit(&mut ada[0], &mut ben[0], OrgRole::Admin);
        admit(&mut ada[0], &mut cleo[0], OrgRole::Member);
        let servers = ada[0]
            .create_organization_vault(&organization, "Servers")
            .unwrap();
        for person in [own_id(&ben[0]), own_id(&cleo[0])] {
            ada[0]
                .share_organization_vault(&servers, &person, Role::Write)
                .unwrap();
        }
        let mut world = World {
            server,
            hostile,
            random: Random(seed),
            devices,
            removed: Vec::new(),
            unknown: Vec::new(),
            entries: BTreeMap::new(),
            without_access: BTreeMap::new(),
            organization,
            faults: false,
            restored: false,
            waiting: BTreeSet::new(),
        };
        for person in 0..PEOPLE.len() {
            world.add_device(person);
        }
        world
    }

    fn log(&self, text: impl std::fmt::Display) {
        eprintln!("  {text}");
    }

    /// Whether a step has worked. It may fail, but nobody may be accused.
    fn check<T>(&self, what: &str, result: Result<T, Error>) -> Option<T> {
        match result {
            Ok(value) => Some(value),
            Err(error) => {
                self.log(format!("  {what}: {}", name(&error)));
                assert!(!is_accusation(&error), "{what}: {}", name(&error));
                None
            }
        }
    }

    /// Loses some requests, and the answers to others.
    fn set_faults(&mut self, faults: bool) {
        self.faults = faults;
        self.log(format!("faults: {faults}"));
        if !faults {
            return self.hostile.behave();
        }
        let mut random = Random(self.random.next());
        self.hostile
            .handle(move |_, request, forward| match random.below(16) {
                0 => serde_json::Value::Null,
                1 => {
                    forward(request);
                    serde_json::Value::Null
                }
                _ => forward(request),
            });
    }

    fn add_device(&mut self, person: usize) {
        let directory = TempDir::new().unwrap();
        let key = self.devices[person][0].secret_key();
        let url = &self.hostile.url;
        let result = Client::sign_in(directory.path(), url, PEOPLE[person], PASSWORD, &key);
        if let Some(client) = self.check("sign in", result) {
            self.devices[person].push(Device { directory, client });
        }
    }

    fn sync(&mut self, person: usize, device: usize) -> bool {
        let before = contents(&self.devices[person][device]);
        let is_clean = self.sync_only(person, device);
        let after = contents(&self.devices[person][device]);
        for (vault, known) in &after {
            let earlier = before.get(vault).into_iter().flatten();
            for number in earlier.filter(|n| !self.entries[*n].deleted) {
                assert!(known.contains(number), "{person}.{device} lost {number}");
            }
            let since = self.without_access.get(&(person, *vault));
            self.verify_unknown(known, since.copied(), person);
        }
        is_clean
    }

    fn sync_only(&mut self, person: usize, device: usize) -> bool {
        let key = self.devices[person][0].secret_key();
        let client = &mut self.devices[person][device];
        let mut result = client.sync();
        if matches!(result, Err(Error::Refused(ErrorCode::Unauthorized))) {
            let reconnected = client.reconnect(PASSWORD, Some(&key));
            result = reconnected.and_then(|()| client.sync());
        }
        let Some(report) = self.check(&format!("sync {person}.{device}"), result) else {
            return false;
        };
        let vaults = self.devices[person][device].vaults();
        let is_reader = |id: &Hash| vaults.iter().any(|v| v.id == *id && v.role == Role::Read);
        self.waiting
            .retain(|(p, d, _)| (*p, *d) != (person, device));
        for (id, error) in &report.problems {
            if self.restored && is_reader(id) && matches!(error, Error::VaultFork(_)) {
                self.waiting.insert((person, device, *id));
                continue;
            }
            self.log(format!("  problem {person}.{device}: {}", name(error)));
            // Without an answer about the organization, nobody can check them.
            let is_unknown = matches!(
                error,
                Error::State(vault_state::Error::MissingOrganizationState)
            );
            let is_allowed = self.faults && is_unknown;
            assert!(is_allowed || !is_accusation(error), "{}", name(error));
        }
        let synced: Vec<Hash> = self.devices[person][device]
            .vaults()
            .iter()
            .filter(|v| v.available && !v.has_changes)
            .map(|v| v.id)
            // The server does not have what they know.
            .filter(|id| !self.waiting.contains(&(person, device, *id)))
            .collect();
        let known: BTreeMap<Hash, BTreeSet<usize>> = synced
            .iter()
            .map(|id| (*id, numbers(&self.devices[person][device], id)))
            .collect();
        for (number, entry) in &mut self.entries {
            if known.get(&entry.vault).is_some_and(|k| k.contains(number)) {
                entry.published = true;
            }
        }
        // Changes from before the person could only read stay on the device.
        let mut problems = report.problems.iter();
        problems.all(|(id, error)| {
            let is_waiting = self.waiting.contains(&(person, device, *id));
            is_waiting || matches!(error, Error::NotPermitted) && is_reader(id)
        })
    }

    fn step(&mut self) {
        let person = self.random.below(PEOPLE.len());
        let device = self.random.below(self.devices[person].len());
        let choice = self.random.below(100);
        match choice {
            0..30 => self.create(person, device),
            30..36 => self.delete(person, device),
            36..70 => {
                self.log(format!("sync {person}.{device}"));
                self.sync(person, device);
            }
            70..76 => self.remove_device(person),
            76..80 if self.devices[person].len() < 3 => {
                self.log(format!("add device of {person}"));
                self.add_device(person);
            }
            80..84 => self.create_vault(person),
            84..92 => self.change_access(),
            92..95 => self.leave_and_return(),
            95..98 => self.set_faults(!self.faults),
            _ => self.restart(person, device),
        }
    }

    fn create(&mut self, person: usize, device: usize) {
        let client = &mut self.devices[person][device];
        let vaults: Vec<Hash> = client
            .vaults()
            .iter()
            .filter(|v| v.available && v.role >= Role::Write && !v.owners_vault)
            .map(|v| v.id)
            .collect();
        let Some(vault) = self.random.pick(&vaults) else {
            return;
        };
        let number = self.entries.len();
        add_login(client, &vault, &number.to_string(), "x");
        self.log(format!(
            "create {number} by {person}.{device} in {}",
            vault[0]
        ));
        let entry = Entry {
            vault,
            person,
            published: false,
            deleted: false,
        };
        self.entries.insert(number, entry);
    }

    fn delete(&mut self, person: usize, device: usize) {
        let client = &mut self.devices[person][device];
        let mut found = Vec::new();
        for vault in client.vaults() {
            if vault.available && vault.role >= Role::Write {
                let items = client.items(&vault.id).unwrap();
                let titled = items.filter_map(|(id, i)| Some((*id, i.text("title")?.to_owned())));
                found.extend(titled.map(|(id, title)| (vault.id, id, title)));
            }
        }
        found.sort_by_key(|(_, _, title)| number(title));
        if let Some((vault, id, title)) = self.random.pick(&found) {
            self.log(format!("delete {title} by {person}.{device}"));
            self.devices[person][device]
                .delete_item(&vault, &id)
                .unwrap();
            self.entries.get_mut(&number(&title)).unwrap().deleted = true;
        }
    }

    fn remove_device(&mut self, person: usize) {
        if self.devices[person].len() < 2 {
            return;
        }
        let index = 1 + self.random.below(self.devices[person].len() - 1);
        self.log(format!("remove device {person}.{index}"));
        let own = |client: &Client| client.devices().into_iter().find(|(_, own)| *own);
        let id = own(&self.devices[person][index]).unwrap().0;
        let kit = Kit::generate().unwrap();
        let result = self.devices[person][0].remove_devices(&[id], PASSWORD, &kit);
        let worked = self.check("remove device", result).is_some();
        if !worked {
            // Only the server knows whether it has happened.
            let faults = self.faults;
            self.set_faults(false);
            self.sync(person, 0);
            self.set_faults(faults);
        }
        let is_listed = |d: &Device| d.devices().iter().any(|(other, _)| *other == id);
        if worked || !is_listed(&self.devices[person][0]) {
            let device = self.devices[person].remove(index);
            // If nobody knows when it happened, it may still see something.
            let since = if worked {
                self.entries.len()
            } else {
                usize::MAX
            };
            self.removed.push((device, since));
        }
    }

    fn create_vault(&mut self, person: usize) {
        self.log(format!("create vault by {person}"));
        let result = self.devices[person][0].create_vault("More");
        self.check("create vault", result);
    }

    /// Changes who can use a vault of the organization.
    fn change_access(&mut self) {
        let vaults: Vec<Hash> = self.devices[0][0]
            .vaults()
            .iter()
            .filter(|v| v.organization.is_some() && !v.owners_vault)
            .map(|v| v.id)
            .collect();
        let vault = vaults[0];
        let person = 1 + self.random.below(2);
        let members = organization(&self.devices[0][0]).members;
        let fingerprint = self.devices[person][0].fingerprint();
        let Some(member) = members.iter().find(|m| m.fingerprint == fingerprint) else {
            return;
        };
        let role = self
            .random
            .pick(&[None, Some(Role::Read), Some(Role::Write)]);
        let role = role.unwrap();
        self.log(format!("access of {person}: {role:?}"));
        let owner = &mut self.devices[0][0];
        let result = match role {
            Some(role) => owner.share_organization_vault(&vault, &member.user_id, role),
            None => owner.remove_member(&vault, &member.user_id),
        };
        let worked = self.check("change access", result).is_some();
        match role {
            Some(_) => {
                self.without_access.remove(&(person, vault));
            }
            None if worked => {
                let since = self.entries.len();
                self.without_access.entry((person, vault)).or_insert(since);
            }
            None => {}
        }
    }

    /// Cleo leaves the organization and joins it again.
    fn leave_and_return(&mut self) {
        if self.faults {
            return;
        }
        self.log("2 leaves and comes back");
        for device in [0, 2] {
            self.sync(device, 0);
        }
        let id = self.organization;
        let [ada, _, cleo] = &mut self.devices;
        if !cleo[0].organizations().iter().any(|o| o.available) {
            return;
        }
        cleo[0].leave_organization(&id).unwrap();
        ada[0].sync().unwrap();
        admit(&mut ada[0], &mut cleo[0], OrgRole::Member);
        let since = self.entries.len();
        for vault in self.devices[0][0].vaults() {
            if vault.organization.is_some() {
                self.without_access.entry((2, vault.id)).or_insert(since);
            }
        }
    }

    /// Closes the app and opens it again.
    fn restart(&mut self, person: usize, device: usize) {
        self.log(format!("restart {person}.{device}"));
        let Device { directory, client } = self.devices[person].remove(device);
        drop(client);
        let client = Client::unlock(directory.path(), PASSWORD).unwrap();
        self.devices[person].insert(device, Device { directory, client });
    }

    /// Everyone syncs until nothing changes anymore.
    fn settle(&mut self) {
        self.set_faults(false);
        for round in 0..5 {
            for person in 0..PEOPLE.len() {
                for device in 0..self.devices[person].len() {
                    self.log(format!("round {round}: {person}.{device}"));
                    let is_clean = self.sync(person, device);
                    assert!(is_clean || round < 4, "{person}.{device} cannot sync");
                }
            }
        }
    }

    fn verify(&mut self) {
        // The owner of the organization has brought everything back.
        assert!(self.waiting.is_empty(), "{:?}", self.waiting);
        for (person, devices) in self.devices.iter().enumerate() {
            for (index, device) in devices.iter().enumerate() {
                for vault in device.vaults() {
                    let known = numbers(device, &vault.id);
                    if vault.available {
                        let is_published = !vault.has_changes || vault.role == Role::Read;
                        assert!(is_published, "{person}.{index} has changes");
                        assert!(!vault.needs_new_key, "{person}.{index} needs a new key");
                        for (number, entry) in &self.entries {
                            let expected = entry.published && !entry.deleted;
                            if entry.vault == vault.id && expected {
                                assert!(known.contains(number), "{person}.{index} lost {number}");
                            }
                        }
                    }
                    let since = self.without_access.get(&(person, vault.id));
                    self.verify_unknown(&known, since.copied(), person);
                }
            }
        }
        // They work, or say what is wrong and keep what they have.
        for mut device in std::mem::take(&mut self.unknown) {
            let before = contents(&device);
            let result = device
                .reconnect(PASSWORD, None)
                .and_then(|()| device.sync().map(|_| ()));
            let is_expected = matches!(
                result,
                Ok(()) | Err(Error::AccountFork | Error::DeviceRemoved | Error::WrongPassword)
            );
            assert!(is_expected, "{:?}", result.as_ref().map_err(name));
            if result.is_err() {
                assert_eq!(contents(&device), before);
            }
        }
        for (mut device, since) in std::mem::take(&mut self.removed) {
            let person = PEOPLE.iter().position(|p| *p == device.email()).unwrap();
            assert!(device.sync().is_err());
            assert!(device.reconnect(PASSWORD, None).is_err());
            for vault in device.vaults() {
                self.verify_unknown(&numbers(&device, &vault.id), Some(since), person);
            }
        }
    }

    /// Nobody has seen what others have created after they lost the access.
    fn verify_unknown(&self, known: &BTreeSet<usize>, since: Option<usize>, person: usize) {
        for number in known
            .iter()
            .filter(|n| since.is_some_and(|since| **n >= since))
        {
            let is_own = self.entries[number].person == person;
            assert!(is_own, "{person} has seen {number}");
        }
    }

    /// The server loses everything since the backup. The admin releases the
    /// owner of the organization first.
    fn restore(&mut self, backup: &(PathBuf, PathBuf)) {
        self.log("restore");
        self.set_faults(false);
        self.server.restore(backup);
        self.restored = true;
        // What someone still has who manages the vault has to come back. The
        // rest only does as soon as a device has synced it.
        let mut managed = BTreeSet::new();
        for devices in &self.devices {
            let known = contents(&devices[0]);
            for vault in devices[0].vaults() {
                if vault.available && vault.role >= Role::Manage {
                    managed.extend(known[&vault.id].iter().copied());
                }
            }
        }
        for (number, entry) in &mut self.entries {
            entry.published &= managed.contains(number);
        }
        for person in 0..PEOPLE.len() {
            // Nobody knows about new devices that the first one has not heard
            // of. They may have to be set up again.
            let known = self.devices[person][0].devices();
            let devices = std::mem::take(&mut self.devices[person]);
            let (known, unknown) = devices.into_iter().partition(|device: &Device| {
                let own = device.devices().into_iter().find(|(_, own)| *own);
                let id = own.map(|(id, _)| id);
                known.iter().any(|(other, _)| Some(*other) == id)
            });
            self.devices[person] = known;
            self.unknown.extend::<Vec<Device>>(unknown);
            // The admin may choose another one first, even one that was removed.
            if self.random.below(2) == 0 {
                let removed = self.removed.iter_mut();
                let removed = removed.filter(|(device, _)| device.email() == PEOPLE[person]);
                let removed = removed.map(|(device, since)| {
                    // Whoever believes the wrong person lets that one in.
                    (device, Some(since))
                });
                let known = self.devices[person].iter_mut().skip(1);
                let mut mistaken = None;
                let mut others: Vec<_> = removed.chain(known.map(|d| (d, None))).collect();
                if !others.is_empty() {
                    eprintln!("    another device of {person} first");
                    let index = self.random.below(others.len());
                    let (other, since) = &mut others[index];
                    if let Some(since) = since {
                        **since = usize::MAX;
                    } else {
                        mistaken = Some(other.device_code().unwrap());
                    }
                    self.server.release(other);
                    let _ = other.reconnect(PASSWORD, None);
                    let _ = other.sync();
                    // It may go on with the history of the account.
                    let (directory, key) = (TempDir::new().unwrap(), other.secret_key());
                    let url = &self.hostile.url;
                    let _ = Client::sign_in(directory.path(), url, PEOPLE[person], PASSWORD, &key);
                    let _ = other.sync();
                }
                // The history of the right device replaces the one it has now.
                let is_mistaken = |d: &Device| Some(d.device_code().unwrap()) == mistaken;
                if let Some(index) = self.devices[person].iter().position(is_mistaken) {
                    self.unknown.push(self.devices[person].remove(index));
                }
            }
            self.server.release(&self.devices[person][0]);
            let sessions = format!(
                "SELECT count(*) FROM sessions JOIN users ON id = user_id WHERE email = '{}'",
                PEOPLE[person]
            );
            assert_eq!(
                self.server.count(&sessions),
                0,
                "{person} is still signed in"
            );
            self.devices[person][0].reconnect(PASSWORD, None).unwrap();
            self.sync(person, 0);
        }
    }
}

fn seeds(default: std::ops::Range<u64>) -> std::ops::Range<u64> {
    let Ok(text) = std::env::var("VAULT_SEEDS") else {
        return default;
    };
    let (start, end) = text.split_once("..").unwrap();
    start.parse().unwrap()..end.parse().unwrap()
}

#[test]
fn random_steps_lose_and_reveal_nothing() {
    for seed in seeds(0..4) {
        eprintln!("seed {seed}");
        let mut world = World::new(seed);
        for _ in 0..STEPS {
            world.step();
        }
        world.settle();
        world.verify();
    }
}

#[test]
fn random_restores_lose_and_reveal_nothing() {
    for seed in seeds(0..4) {
        eprintln!("seed {seed} with a restore");
        let mut world = World::new(seed);
        let before = world.random.below(STEPS);
        for _ in 0..before {
            world.step();
        }
        let backup = world.server.back_up();
        for _ in before..STEPS {
            world.step();
        }
        world.restore(&backup);
        for _ in 0..STEPS / 4 {
            world.step();
        }
        world.settle();
        world.verify();
    }
}
