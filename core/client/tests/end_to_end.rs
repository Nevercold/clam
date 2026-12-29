//! Runs real clients against a real server.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod hostile_server;
mod identity_provider;
mod push_service;
mod random;

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use hostile_server::HostileServer;
use identity_provider::IdentityProvider;
use push_service::PushService;
use tempfile::TempDir;
use tokio::runtime::Runtime;
use vault_client::{
    Attachment, Client, DeviceRequest, EmergencySettings, Error, ErrorCode, Hash, Http, Id,
    Invitation, Kit, ManagedSetup, NewLogin, OrgRole, OrgSso, OrganizationInfo, PasswordKind,
    RegistrationMode, Role, SecretKey, Transport,
};
use vault_crypto::opaque::{Credential, Login};
use vault_crypto::{
    AccountKey, Identity, KeyBundle, Level, OrgKeys, PasswordInput, SealedItem, Share, VaultKey,
    WrapKind,
};
use vault_model::{Item, ItemList};
use vault_protocol as api;
use vault_server::{App, Config, Database, backup};
use vault_state::cbor::{Value, record};
use vault_state::{
    AccountState, Kind, Manifest, Member, MemberList, OrgState, Signed, account_deletion,
    root_approval,
};

const PASSWORD: &str = "correct horse battery staple";
const NEW_PASSWORD: &str = "seven purple lamps in winter";
/// In bytes. Large enough for all tests that don't fill it on purpose.
const STORAGE_LIMIT: u64 = 32 << 20;

struct Server {
    directory: TempDir,
    database: PathBuf,
    runtime: Option<Runtime>,
    app: Arc<App>,
    url: String,
    issuers: Vec<String>,
}

impl Server {
    fn new(registration: RegistrationMode) -> Server {
        Self::with(registration, Vec::new(), None)
    }

    fn with_issuers(registration: RegistrationMode, issuers: Vec<String>) -> Server {
        Self::with(registration, issuers, None)
    }

    fn with(
        registration: RegistrationMode,
        issuers: Vec<String>,
        push_relay: Option<String>,
    ) -> Server {
        let directory = TempDir::new().unwrap();
        let database = directory.path().join("vault.db");
        let (runtime, app, url) =
            Self::run(&database, registration, "127.0.0.1:0", &issuers, push_relay);
        Server {
            directory,
            database,
            runtime: Some(runtime),
            app,
            url,
            issuers,
        }
    }

    fn run(
        database: &Path,
        registration: RegistrationMode,
        address: &str,
        issuers: &[String],
        push_relay: Option<String>,
    ) -> (Runtime, Arc<App>, String) {
        let config = Config {
            registration,
            proxies: Default::default(),
            storage_limit: STORAGE_LIMIT,
            sso_issuers: issuers.to_vec(),
            push_relay,
        };
        let app = App::new(Database::open(database).unwrap(), config).unwrap();
        let runtime = Runtime::new().unwrap();
        let listener = runtime
            .block_on(tokio::net::TcpListener::bind(address))
            .unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        runtime.spawn(vault_server::serve(app.clone(), listener));
        (runtime, app, url)
    }

    /// Reads a number from the database.
    fn count(&self, query: &str) -> i64 {
        let connection = rusqlite::Connection::open(&self.database).unwrap();
        connection.query_row(query, [], |row| row.get(0)).unwrap()
    }

    /// Creates a backup and returns what is needed to restore it.
    fn back_up(&self) -> (PathBuf, PathBuf) {
        let identity = age::pq::Identity::generate();
        let identity_file = self.directory.path().join("identity.txt");
        let text = age::secrecy::ExposeSecret::expose_secret(&identity.to_string()).to_owned();
        std::fs::write(&identity_file, format!("# comment\n{text}\n")).unwrap();
        let backups = self.directory.path().join("backups");
        let backup = self
            .app
            .back_up(&backups, &identity.to_public().to_string())
            .unwrap();
        backup::check_stored(&backup).unwrap();
        (backup, identity_file)
    }

    /// Copies everything that the server knows, including the sessions.
    fn remember(&self, name: &str) -> PathBuf {
        let copy = self.directory.path().join(name);
        let connection = rusqlite::Connection::open(&self.database).unwrap();
        let path = copy.to_str().unwrap();
        connection.execute("VACUUM INTO ?1", [path]).unwrap();
        copy
    }

    /// Shows a state from [`Self::remember`] to all devices from now on.
    fn show(&mut self, state: &Path) {
        self.runtime.take().unwrap().shutdown_background();
        // The old listener may need a moment to go away.
        std::thread::sleep(std::time::Duration::from_millis(200));
        self.database = state.to_owned();
        let address = self.url.strip_prefix("http://").unwrap().to_owned();
        let issuers = self.issuers.clone();
        let (runtime, app, _) = Self::run(state, RegistrationMode::Open, &address, &issuers, None);
        self.runtime = Some(runtime);
        self.app = app;
    }

    /// Replaces the server by one with the contents of a backup.
    fn restore(&mut self, (backup, identity): &(PathBuf, PathBuf)) {
        self.runtime.take().unwrap().shutdown_background();
        self.database = self.directory.path().join("restored.db");
        let trust = backup::Trust::Signer(self.app.backup_signer());
        backup::restore(backup, identity, &trust, &self.database).unwrap();
        let address = self.url.strip_prefix("http://").unwrap().to_owned();
        // The old listener may need a moment to go away.
        std::thread::sleep(std::time::Duration::from_millis(200));
        let (runtime, app, _) = Self::run(
            &self.database,
            RegistrationMode::Open,
            &address,
            &self.issuers,
            None,
        );
        self.runtime = Some(runtime);
        self.app = app;
    }
}

impl Server {
    /// What the admin does after a restore, when the person has read the code.
    fn release(&self, client: &Client) {
        let code = client.device_code().unwrap();
        let database = Database::open(&self.database).unwrap();
        assert!(database.release(client.email(), Some(&code)).unwrap());
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

struct Device {
    directory: TempDir,
    client: Client,
}

impl std::ops::Deref for Device {
    type Target = Client;

    fn deref(&self) -> &Client {
        &self.client
    }
}

impl std::ops::DerefMut for Device {
    fn deref_mut(&mut self) -> &mut Client {
        &mut self.client
    }
}

fn register(server: &Server, email: &str) -> (Device, Kit) {
    let directory = TempDir::new().unwrap();
    let kit = Kit::generate().unwrap();
    let client =
        Client::register(directory.path(), &server.url, email, PASSWORD, &kit, None).unwrap();
    (Device { directory, client }, kit)
}

fn sign_in(server: &Server, email: &str, secret_key: &SecretKey) -> Device {
    let directory = TempDir::new().unwrap();
    let client =
        Client::sign_in(directory.path(), &server.url, email, PASSWORD, secret_key).unwrap();
    Device { directory, client }
}

fn add_login(client: &mut Client, vault: &Hash, title: &str, password: &str) -> Id {
    client
        .create_item(vault, |item| {
            item.set_text("type", "login")?;
            item.set_text("title", title)?;
            item.set_text("password", password)
        })
        .unwrap()
}

fn set(client: &mut Client, vault: &Hash, id: &Id, name: &str, value: &str) {
    client
        .edit_item(vault, id, |item| item.set_text(name, value))
        .unwrap();
}

fn text(client: &Client, vault: &Hash, id: &Id, name: &str) -> String {
    let item = client.item(vault, id).unwrap();
    item.text(name).unwrap_or_default().to_owned()
}

fn titles(client: &Client, vault: &Hash) -> Vec<String> {
    let mut titles: Vec<String> = client
        .items(vault)
        .unwrap()
        .map(|(_, item)| item.text("title").unwrap().to_owned())
        .collect();
    titles.sort();
    titles
}

/// Syncs without any problem.
fn sync(client: &mut Client) {
    let report = client.sync().unwrap();
    assert!(report.problems.is_empty(), "{:?}", report.problems);
    assert!(client.vaults().iter().all(|v| !v.has_changes));
}

#[test]
fn items_reach_other_devices() {
    let server = Server::new(RegistrationMode::Open);
    let (mut a, kit) = register(&server, "ada@example.org");
    let home = a.home().unwrap();
    let id = add_login(&mut a, &home, "Mail", "first");
    sync(&mut a);

    let mut b = sign_in(&server, "Ada@example.org ", &kit.secret_key);
    assert_eq!(b.home(), Some(home));
    assert_eq!(b.vaults()[0].name, "Personal");
    assert_eq!(text(&b, &home, &id, "password"), "first");

    let watcher = a.watcher();
    let waiting = std::thread::spawn(move || watcher.wait());
    set(&mut b, &home, &id, "password", "second");
    sync(&mut b);
    assert!(waiting.join().unwrap().unwrap());
    sync(&mut a);
    assert_eq!(text(&a, &home, &id, "password"), "second");
    assert_eq!(a.devices().len(), 2);

    b.delete_item(&home, &id).unwrap();
    sync(&mut b);
    sync(&mut a);
    assert!(titles(&a, &home).is_empty());
    a.restore_item(&home, &id).unwrap();
    sync(&mut a);
    sync(&mut b);
    assert_eq!(titles(&b, &home), ["Mail"]);
}

#[test]
fn changes_after_a_panic_are_saved() {
    let server = Server::new(RegistrationMode::Open);
    let (
        Device {
            directory,
            mut client,
        },
        _,
    ) = register(&server, "ada@example.org");
    let home = client.home().unwrap();
    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        client.together(|_| -> Result<(), Error> { panic!("on purpose") })
    }));
    assert!(panic.is_err());
    add_login(&mut client, &home, "Mail", "x");
    drop(client);
    let client = Client::unlock(directory.path(), PASSWORD).unwrap();
    assert_eq!(titles(&client, &home), ["Mail"]);
}

/// Goes through the exchange until the new device can sign in.
fn pair(server: &Server, client: &mut Client) -> DeviceRequest {
    let mut offer = client.offer_device().unwrap();
    let (url, code) = (server.url.clone(), offer.code());
    let request = std::thread::spawn(move || DeviceRequest::new(&url, &code).unwrap());
    let number = offer.wait().unwrap().unwrap();
    let (mut request, same_number) = request.join().unwrap();
    assert_eq!(number, same_number);
    offer.approve().unwrap();
    assert_eq!(request.wait().unwrap().unwrap(), client.email());

    // The code works once.
    assert!(matches!(
        DeviceRequest::new(&server.url, &offer.code()),
        Err(Error::NotFound)
    ));
    request
}

#[test]
fn devices_are_set_up_by_another_one() {
    let server = Server::new(RegistrationMode::Open);
    let (mut a, _) = register(&server, "ada@example.org");
    let home = a.home().unwrap();
    for title in ["Bank", "Mail"] {
        add_login(&mut a, &home, title, "x");
        sync(&mut a);
    }
    let family = a.create_vault("Family").unwrap();

    let request = pair(&server, &mut a);
    // Changes in the meantime do not matter.
    add_login(&mut a, &family, "Router", "x");
    sync(&mut a);
    let directory = TempDir::new().unwrap();
    assert!(matches!(
        request.sign_in(directory.path(), "wrong password"),
        Err(Error::WrongPassword)
    ));
    let client = request.sign_in(directory.path(), PASSWORD).unwrap();
    assert_eq!(titles(&client, &home), ["Bank", "Mail"]);
    assert_eq!(titles(&client, &family), ["Router"]);
    assert_eq!(client.devices().len(), 2);
    drop(client);
    Client::unlock(directory.path(), PASSWORD).unwrap();

    assert!(matches!(
        DeviceRequest::new(&server.url, "0000-0000-0000-0000"),
        Err(Error::Refused(ErrorCode::NotFound))
    ));
}

#[test]
fn servers_cannot_show_old_states_to_a_new_device() {
    let mut server = Server::new(RegistrationMode::Open);
    let (mut a, _) = register(&server, "ada@example.org");
    let home = a.home().unwrap();
    let old = server.directory.path().join("old.db");
    std::fs::copy(&server.database, &old).unwrap();
    let log = |path: &Path| PathBuf::from(format!("{}-wal", path.display()));
    if log(&server.database).exists() {
        std::fs::copy(log(&server.database), log(&old)).unwrap();
    }

    add_login(&mut a, &home, "Mail", "x");
    let request = pair(&server, &mut a);
    server.runtime.take().unwrap().shutdown_background();
    std::thread::sleep(std::time::Duration::from_millis(200));
    let address = server.url.strip_prefix("http://").unwrap();
    let (runtime, app, _) = Server::run(&old, RegistrationMode::Open, address, &[], None);
    server.runtime = Some(runtime);
    server.app = app;

    let directory = TempDir::new().unwrap();
    assert!(matches!(
        request.sign_in(directory.path(), PASSWORD),
        Err(Error::VaultFork(vault)) if vault == home
    ));
    assert!(!Client::exists(directory.path()).unwrap());
    // The device has not become a part of the account.
    assert_eq!(server.count("SELECT count(*) FROM account_states"), 1);
}

#[test]
fn offline_edits_are_merged_and_survive_a_restart() {
    let server = Server::new(RegistrationMode::Open);
    let (mut a, kit) = register(&server, "ada@example.org");
    let home = a.home().unwrap();
    let id = add_login(&mut a, &home, "Mail", "old");
    sync(&mut a);
    let mut b = sign_in(&server, "ada@example.org", &kit.secret_key);

    set(&mut a, &home, &id, "username", "ada");
    set(&mut b, &home, &id, "password", "new");
    add_login(&mut b, &home, "Bank", "x");

    let Device { directory, client } = b;
    assert!(matches!(
        Client::unlock(directory.path(), PASSWORD),
        Err(Error::InUse)
    ));
    drop(client);
    assert!(matches!(
        Client::unlock(directory.path(), "wrong password"),
        Err(Error::WrongPassword)
    ));
    let client = Client::unlock(directory.path(), PASSWORD).unwrap();
    let mut b = Device { directory, client };

    sync(&mut a);
    sync(&mut b);
    sync(&mut a);
    for client in [&a, &b] {
        assert_eq!(text(client, &home, &id, "username"), "ada");
        assert_eq!(text(client, &home, &id, "password"), "new");
        assert_eq!(titles(client, &home), ["Bank", "Mail"]);
    }
}

#[test]
fn wrong_credentials_are_rejected() {
    let server = Server::new(RegistrationMode::Open);
    let (_a, kit) = register(&server, "ada@example.org");
    let try_sign_in = |email: &str, password: &str, key: &SecretKey| {
        let directory = TempDir::new().unwrap();
        Client::sign_in(directory.path(), &server.url, email, password, key).err()
    };
    let other = SecretKey::generate().unwrap();
    for result in [
        try_sign_in("ada@example.org", "wrong", &kit.secret_key),
        try_sign_in("ada@example.org", PASSWORD, &other),
        try_sign_in("nobody@example.org", PASSWORD, &kit.secret_key),
    ] {
        assert!(matches!(result, Some(Error::WrongPassword)), "{result:?}");
    }

    let directory = TempDir::new().unwrap();
    let result = Client::register(
        directory.path(),
        &server.url,
        "ada@example.org",
        PASSWORD,
        &kit,
        None,
    );
    assert!(matches!(
        result.err(),
        Some(Error::Refused(ErrorCode::Taken))
    ));
    let result = Client::register(
        directory.path(),
        &server.url,
        "bob@example.org",
        "password1234",
        &kit,
        None,
    );
    assert!(matches!(result.err(), Some(Error::WeakPassword)));
}

#[test]
fn invites_work_once() {
    let server = Server::new(RegistrationMode::Invite);
    let code = Database::open(&server.database)
        .unwrap()
        .create_invite()
        .unwrap();
    let kit = Kit::generate().unwrap();
    let register = |email: &str, invite: Option<&str>| {
        let directory = TempDir::new().unwrap();
        Client::register(directory.path(), &server.url, email, PASSWORD, &kit, invite)
            .map(drop)
            .err()
    };
    let closed = |result| matches!(result, Some(Error::Refused(ErrorCode::RegistrationClosed)));
    assert!(closed(register("ada@example.org", None)));
    assert!(register("ada@example.org", Some(&code)).is_none());
    assert!(closed(register("bob@example.org", Some(&code))));
}

#[test]
fn password_change_rotates_everything() {
    let server = Server::new(RegistrationMode::Open);
    let (mut a, kit) = register(&server, "ada@example.org");
    let home = a.home().unwrap();
    let id = add_login(&mut a, &home, "Mail", "secret");
    sync(&mut a);
    let mut b = sign_in(&server, "ada@example.org", &kit.secret_key);
    set(&mut b, &home, &id, "username", "offline edit");

    let new_kit = Kit {
        secret_key: kit.secret_key.clone(),
        recovery_key: Kit::generate().unwrap().recovery_key,
    };
    assert!(matches!(
        a.change_password("wrong", NEW_PASSWORD, &new_kit),
        Err(Error::WrongPassword)
    ));
    a.change_password(PASSWORD, NEW_PASSWORD, &new_kit).unwrap();
    set(&mut a, &home, &id, "notes", "after");
    sync(&mut a);

    // The other device lost its session and needs the new password.
    assert!(matches!(
        b.sync(),
        Err(Error::Refused(ErrorCode::Unauthorized))
    ));
    assert!(matches!(
        b.reconnect(PASSWORD, None),
        Err(Error::WrongPassword)
    ));
    b.reconnect(NEW_PASSWORD, None).unwrap();
    sync(&mut b);
    sync(&mut a);
    for client in [&a, &b] {
        assert_eq!(text(client, &home, &id, "username"), "offline edit");
        assert_eq!(text(client, &home, &id, "notes"), "after");
    }

    // Unlocking uses the new password as well.
    let Device { directory, client } = b;
    drop(client);
    assert!(Client::unlock(directory.path(), PASSWORD).is_err());
    assert!(Client::unlock(directory.path(), NEW_PASSWORD).is_ok());

    // A forgotten password must not block the device.
    Client::remove(directory.path()).unwrap();
    assert!(!Client::exists(directory.path()).unwrap());
}

#[test]
fn quick_keys_unlock_until_the_password_changes() {
    let server = Server::new(RegistrationMode::Open);
    let (mut a, kit) = register(&server, "ada@example.org");
    let home = a.home().unwrap();
    let id = add_login(&mut a, &home, "Mail", "secret");
    let replaced = a.create_quick_key().unwrap();
    let key = a.create_quick_key().unwrap();
    a.reconnect(PASSWORD, None).unwrap();

    // Works while the account is in use, but only for reading.
    let path = a.directory.path().to_owned();
    let mut reader = Client::read_quick(&path, &key).unwrap();
    assert_eq!(text(&reader, &home, &id, "password"), "secret");
    assert!(matches!(
        reader.edit_item(&home, &id, |item| item.set_text("password", "x")),
        Err(Error::InUse)
    ));
    assert!(matches!(reader.clear(), Err(Error::InUse)));
    assert!(matches!(Client::remove(&path), Err(Error::InUse)));
    assert!(Client::read(&path, PASSWORD).is_ok());
    let wrong = |result: Result<Client, Error>| matches!(result, Err(Error::WrongPassword));
    assert!(wrong(Client::read(&path, NEW_PASSWORD)));
    assert!(wrong(Client::read_quick(&path, &replaced)));

    let Device { directory, client } = a;
    drop(client);
    let client = Client::unlock_quick(&path, &key).unwrap();
    let mut a = Device { directory, client };
    a.change_password(PASSWORD, NEW_PASSWORD, &kit).unwrap();
    assert!(wrong(Client::read_quick(&path, &key)));

    let key = a.create_quick_key().unwrap();
    a.delete_quick_key().unwrap();
    assert!(wrong(Client::read_quick(&path, &key)));
}

#[test]
fn recovery_replaces_all_credentials() {
    let server = Server::new(RegistrationMode::Open);
    let (mut a, kit) = register(&server, "ada@example.org");
    let home = a.home().unwrap();
    let id = add_login(&mut a, &home, "Mail", "secret");
    sync(&mut a);

    let new_kit = Kit::generate().unwrap();
    let recover = |key| {
        let directory = TempDir::new().unwrap();
        Client::recover(
            directory.path(),
            &server.url,
            "ada@example.org",
            key,
            NEW_PASSWORD,
            &new_kit,
        )
        .map(|client| Device { directory, client })
    };
    let c = recover(&kit.recovery_key).unwrap();
    assert_eq!(text(&c, &home, &id, "password"), "secret");
    assert!(matches!(
        recover(&kit.recovery_key).err(),
        Some(Error::WrongPassword)
    ));

    // The old device needs both the new password and the new Secret Key.
    assert!(a.reconnect(NEW_PASSWORD, None).is_err());
    a.reconnect(NEW_PASSWORD, Some(&new_kit.secret_key))
        .unwrap();
    sync(&mut a);
}

#[test]
fn removed_devices_lose_access() {
    let server = Server::new(RegistrationMode::Open);
    let (mut a, kit) = register(&server, "ada@example.org");
    let mut b = sign_in(&server, "ada@example.org", &kit.secret_key);
    sync(&mut a);
    let lost = a.devices().iter().find(|(_, own)| !own).unwrap().0;
    let new_kit = Kit::generate().unwrap();
    a.remove_devices(&[lost], PASSWORD, &new_kit).unwrap();
    assert_eq!(a.devices().len(), 1);
    assert!(b.sync().is_err());
    assert!(b.reconnect(PASSWORD, None).is_err());
    assert!(matches!(
        b.reconnect(PASSWORD, Some(&new_kit.secret_key)),
        Err(Error::DeviceRemoved)
    ));
}

/// Makes two people trust each other.
fn introduce(a: &mut Client, b: &mut Client) {
    let person = a.find_person(b.email()).unwrap();
    assert_eq!(person.fingerprint, b.fingerprint());
    a.add_contact(&person).unwrap();
    let person = b.find_person(a.email()).unwrap();
    b.add_contact(&person).unwrap();
}

#[test]
fn vaults_are_shared_with_verified_contacts() {
    let server = Server::new(RegistrationMode::Open);
    let (mut a, _) = register(&server, "ada@example.org");
    let (mut b, kit) = register(&server, "bob@example.org");
    let family = a.create_vault("Family").unwrap();
    let id = add_login(&mut a, &family, "Router", "one");
    sync(&mut a);

    assert!(matches!(
        a.share_vault(&family, "bob@example.org", Role::Read),
        Err(Error::UnverifiedContact)
    ));
    let person = a.find_person("bob@example.org").unwrap();
    a.add_contact(&person).unwrap();
    let home = a.home().unwrap();
    assert!(matches!(
        a.share_vault(&home, "bob@example.org", Role::Read),
        Err(Error::HomeVault)
    ));
    a.share_vault(&family, "bob@example.org", Role::Read)
        .unwrap();

    // Bob has not verified the owner yet.
    let report = b.sync().unwrap();
    let invitation = Invitation {
        vault_id: family,
        owner: a.fingerprint(),
    };
    assert_eq!(report.invitations, [invitation]);
    assert_eq!(b.vaults().len(), 1);
    introduce(&mut a, &mut b);
    sync(&mut b);
    assert_eq!(text(&b, &family, &id, "password"), "one");
    assert!(matches!(
        b.edit_item(&family, &id, |item| item.set_text("password", "two")),
        Err(Error::NotPermitted)
    ));

    a.share_vault(&family, "bob@example.org", Role::Write)
        .unwrap();
    sync(&mut b);
    set(&mut b, &family, &id, "password", "two");
    sync(&mut b);
    sync(&mut a);
    assert_eq!(text(&a, &family, &id, "password"), "two");

    // Contacts and shares are there on a second device.
    let b2 = sign_in(&server, "bob@example.org", &kit.secret_key);
    assert_eq!(b2.contacts().len(), 1);
    assert_eq!(titles(&b2, &family), ["Router"]);

    // Bob's password change does not depend on Ada.
    let new_kit = Kit::generate().unwrap();
    b.change_password(PASSWORD, NEW_PASSWORD, &new_kit).unwrap();
    sync(&mut b);
    assert_eq!(titles(&b, &family), ["Router"]);
    // Neither does Ada's, which rotates the key of the shared vault.
    let new_kit = Kit::generate().unwrap();
    a.change_password(PASSWORD, NEW_PASSWORD, &new_kit).unwrap();
    set(&mut a, &family, &id, "password", "three");
    sync(&mut a);
    sync(&mut b);
    assert_eq!(text(&b, &family, &id, "password"), "three");

    let bob = person.user_id;
    a.remove_member(&family, &bob).unwrap();
    set(&mut a, &family, &id, "password", "four");
    sync(&mut a);
    b.sync().unwrap();
    let vaults = b.vaults();
    let vault = vaults.iter().find(|v| v.id == family).unwrap();
    assert!(!vault.available);
    assert_eq!(text(&b, &family, &id, "password"), "three");
    b.forget_vault(&family).unwrap();
    assert_eq!(b.vaults().len(), 1);
}

#[test]
fn devices_are_notified_when_a_contact_asks_for_access() {
    let runtime = Runtime::new().unwrap();
    let push_service = PushService::start(&runtime);
    let relay = push_service.start_relay(&runtime);
    let server = Server::with(RegistrationMode::Open, Vec::new(), Some(relay.clone()));
    let info = vault_client::server_info(&server.url).unwrap();
    assert_eq!(info.push_relay, Some(relay.clone()));

    let (mut a, _) = register(&server, "ada@example.org");
    let (mut b, _) = register(&server, "bob@example.org");
    let (ada, bob) = (
        b.find_person("ada@example.org").unwrap(),
        a.find_person("bob@example.org").unwrap(),
    );
    a.add_contact(&bob).unwrap();
    let settings = EmergencySettings {
        days: 7,
        vaults: vec![a.home().unwrap()],
    };
    a.set_emergency_access(&bob.user_id, Some(settings))
        .unwrap();
    sync(&mut b);
    b.add_contact(&ada).unwrap();

    assert!(vault_client::push_handle(&relay, "../other".into(), true).is_err());
    let handle = |token: &str| vault_client::push_handle(&relay, token.into(), true).unwrap();
    let first = handle("AB12");
    assert!(!first.contains("AB12") && !first.contains("ab12"));
    for handle in ["\u{1}".to_owned(), "A".repeat(600)] {
        assert!(matches!(
            a.set_push(Some(handle)),
            Err(Error::Refused(ErrorCode::Invalid))
        ));
    }
    a.set_push(Some(first)).unwrap();
    b.request_emergency_access(&ada.user_id).unwrap();
    let request = push_service.next().unwrap();
    assert_eq!(request.path, "/3/device/ab12");
    assert_eq!(request.topic, "org.example.vault");
    let secrets = ["ada", "bob", "example"];
    assert!(secrets.iter().all(|s| !request.body.contains(s)));
    // Asking again does not disturb anyone.
    b.request_emergency_access(&ada.user_id).unwrap();
    assert!(push_service.next().is_none());

    // The push service does not know this one anymore, so it is not used again.
    a.set_push(Some(handle("dead"))).unwrap();
    for expected in [true, false] {
        a.refuse_emergency_access(&bob.user_id).unwrap();
        b.request_emergency_access(&ada.user_id).unwrap();
        assert_eq!(push_service.next().is_some(), expected);
    }

    a.set_push(Some(handle("ab12"))).unwrap();
    a.set_push(None).unwrap();
    a.refuse_emergency_access(&bob.user_id).unwrap();
    b.request_emergency_access(&ada.user_id).unwrap();
    assert!(push_service.next().is_none());
}

#[test]
fn notifications_wait_for_the_relay() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let relay = format!("http://{}", listener.local_addr().unwrap());
    // Refuses the first request. The second one fails.
    std::thread::spawn(move || {
        for status in ["400 Bad Request", "500 Internal Server Error"] {
            let mut stream = listener.accept().unwrap().0;
            let mut request = BufReader::new(stream.try_clone().unwrap());
            let (mut line, mut length) = (String::new(), 0);
            while request.read_line(&mut line).unwrap() > 2 {
                let line = std::mem::take(&mut line).to_lowercase();
                if let Some(value) = line.strip_prefix("content-length:") {
                    length = value.trim().parse().unwrap();
                }
            }
            // Otherwise the connection could end before the answer arrives.
            request.read_exact(&mut vec![0; length]).unwrap();
            write!(
                stream,
                "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
            )
            .unwrap();
        }
    });
    let server = Server::with(RegistrationMode::Open, Vec::new(), Some(relay));
    let (mut a, _) = register(&server, "ada@example.org");
    let (mut b, _) = register(&server, "bob@example.org");
    introduce(&mut a, &mut b);
    let ada = b.find_person("ada@example.org").unwrap().user_id;
    let bob = a.find_person("bob@example.org").unwrap().user_id;
    let settings = EmergencySettings {
        days: 7,
        vaults: vec![a.home().unwrap()],
    };
    a.set_emergency_access(&bob, Some(settings)).unwrap();
    a.set_push(Some("handle".into())).unwrap();
    let wait_for = |waiting: i64| {
        let count = || server.count("SELECT count(*) FROM push_queue");
        for _ in 0..100 {
            if count() == waiting {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert_eq!(count(), waiting);
    };
    sync(&mut b);
    b.request_emergency_access(&ada).unwrap();
    wait_for(0);
    a.refuse_emergency_access(&bob).unwrap();
    b.request_emergency_access(&ada).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(500));
    wait_for(1);
}

#[test]
fn contacts_get_access_in_an_emergency() {
    let server = Server::new(RegistrationMode::Open);
    let (mut a, kit) = register(&server, "ada@example.org");
    let (mut b, _) = register(&server, "bob@example.org");
    let (ada, bob) = (
        b.find_person("ada@example.org").unwrap(),
        a.find_person("bob@example.org").unwrap(),
    );
    a.add_contact(&bob).unwrap();
    let home = a.home().unwrap();
    let family = a.create_vault("Family").unwrap();
    let work = a.create_vault("Work").unwrap();
    add_login(&mut a, &home, "Mail", "x");
    let router = add_login(&mut a, &family, "Router", "x");
    let contents = pattern(Attachment::BLOCK + 1);
    attach(&mut a, &family, &router, "manual.pdf", &contents);
    let settings = |days, vaults: &[Hash]| {
        Some(EmergencySettings {
            days,
            vaults: vaults.to_vec(),
        })
    };
    a.set_emergency_access(&bob.user_id, settings(7, &[home, family]))
        .unwrap();
    assert!(a.emergency_contacts()[0].active);

    sync(&mut b);
    let offer = b.emergency_offers().remove(0);
    assert_eq!((offer.days, offer.vaults, offer.trusted), (7, 2, false));
    assert!(matches!(
        b.use_emergency_access(&ada.user_id),
        Err(Error::UnverifiedContact)
    ));
    b.add_contact(&ada).unwrap();
    assert!(b.emergency_offers()[0].trusted);

    // Nothing without a request, or before the period ends.
    let refused = |result| matches!(result, Err(Error::Refused(ErrorCode::NotFound)));
    assert!(refused(b.use_emergency_access(&ada.user_id)));
    let watcher = a.watcher();
    let waiting = std::thread::spawn(move || watcher.wait());
    b.request_emergency_access(&ada.user_id).unwrap();
    assert!(waiting.join().unwrap().unwrap());
    assert!(refused(b.use_emergency_access(&ada.user_id)));
    sync(&mut a);
    assert!(a.emergency_contacts()[0].available_at.is_some());
    a.refuse_emergency_access(&bob.user_id).unwrap();
    assert!(a.emergency_contacts()[0].available_at.is_none());

    // The keys stay current when they are rotated.
    b.request_emergency_access(&ada.user_id).unwrap();
    let kit = Kit {
        recovery_key: Kit::generate().unwrap().recovery_key,
        ..kit
    };
    a.change_password(PASSWORD, NEW_PASSWORD, &kit).unwrap();
    a.set_emergency_access(&bob.user_id, settings(0, &[home, family]))
        .unwrap();
    let vaults = b.use_emergency_access(&ada.user_id).unwrap();
    assert_eq!(titles(&b, &vaults[0]), ["Mail"]);
    assert_eq!(titles(&b, &vaults[1]), ["Router"]);
    let copy = *b.items(&vaults[1]).unwrap().next().unwrap().0;
    let field = b.item(&vaults[1], &copy).unwrap().fields();
    let file = field
        .filter_map(|(name, value)| Attachment::from_field(name, value))
        .next()
        .unwrap();
    assert!(attached(&b, &vaults[1], &copy, &file.id).unwrap() == contents);
    let names: Vec<String> = b.vaults().into_iter().map(|v| v.name).collect();
    assert!(names.contains(&"ada@example.org – Family".to_owned()));
    sync(&mut b);

    // Other vaults stay out of reach, and removed ones get a new key.
    a.set_emergency_access(&bob.user_id, settings(0, &[work]))
        .unwrap();
    assert_eq!(b.use_emergency_access(&ada.user_id).unwrap().len(), 1);
    a.set_emergency_access(&bob.user_id, None).unwrap();
    assert!(a.emergency_contacts().is_empty());
    assert!(matches!(
        b.use_emergency_access(&ada.user_id),
        Err(Error::NotFound)
    ));
    sync(&mut a);
    assert_eq!(titles(&a, &home), ["Mail"]);
}

fn attach(client: &mut Client, vault: &Hash, item: &Id, name: &str, contents: &[u8]) -> Id {
    client
        .add_attachment(vault, item, name, &mut &*contents)
        .unwrap()
}

fn attached(client: &Client, vault: &Hash, item: &Id, id: &Id) -> Result<Vec<u8>, Error> {
    let attachment = client.attachment(vault, item, id)?;
    client.fetch_attachment(vault, &attachment)?;
    let mut contents = Vec::new();
    client.read_attachment(vault, item, &attachment, &mut contents)?;
    Ok(contents)
}

fn pattern(length: usize) -> Vec<u8> {
    (0..length).map(|i| (i % 251) as u8).collect()
}

#[test]
fn attachments_reach_other_devices() {
    let server = Server::new(RegistrationMode::Open);
    let (mut a, kit) = register(&server, "ada@example.org");
    let home = a.home().unwrap();
    let id = add_login(&mut a, &home, "Mail", "x");
    let files: Vec<(Id, Vec<u8>)> = [
        0,
        1,
        Attachment::BLOCK,
        Attachment::BLOCK + 1,
        5 * Attachment::BLOCK,
    ]
    .into_iter()
    .map(|length| {
        let contents = pattern(length);
        (attach(&mut a, &home, &id, "scan.pdf", &contents), contents)
    })
    .collect();
    sync(&mut a);

    let mut b = sign_in(&server, "ada@example.org", &kit.secret_key);
    for (file, contents) in &files {
        assert_eq!(b.attachment(&home, &id, file).unwrap().name, "scan.pdf");
        assert!(attached(&b, &home, &id, file).unwrap() == *contents);
    }

    // They survive edits and a rotation by a device that never opened them.
    let mut c = sign_in(&server, "ada@example.org", &kit.secret_key);
    set(&mut c, &home, &id, "username", "ada");
    let kit = Kit {
        recovery_key: Kit::generate().unwrap().recovery_key,
        ..kit
    };
    c.change_password(PASSWORD, NEW_PASSWORD, &kit).unwrap();
    let (file, contents) = &files[3];
    assert!(attached(&c, &home, &id, file).unwrap() == *contents);

    // Removing it on one device removes it for everyone.
    let field = Attachment::field_name(file);
    c.edit_item(&home, &id, |item| item.remove(&field)).unwrap();
    sync(&mut c);
    b.reconnect(NEW_PASSWORD, None).unwrap();
    sync(&mut b);
    assert!(matches!(
        attached(&b, &home, &id, file),
        Err(Error::NotFound)
    ));
    assert!(attached(&b, &home, &id, &files[4].0).unwrap() == files[4].1);
}

#[test]
fn large_attachments_are_refused() {
    let server = Server::new(RegistrationMode::Open);
    let (mut a, _) = register(&server, "ada@example.org");
    let home = a.home().unwrap();
    let id = add_login(&mut a, &home, "Mail", "x");
    let mut endless = std::io::repeat(7);
    assert!(matches!(
        a.add_attachment(&home, &id, "big", &mut endless),
        Err(Error::Model(_))
    ));
    sync(&mut a);
}

#[test]
fn restored_servers_get_attachments_back() {
    let mut server = Server::new(RegistrationMode::Open);
    let (mut a, kit) = register(&server, "ada@example.org");
    let home = a.home().unwrap();
    let id = add_login(&mut a, &home, "Mail", "x");
    sync(&mut a);
    let backup = server.back_up();
    let contents = pattern(3 * Attachment::BLOCK);
    let file = attach(&mut a, &home, &id, "scan.pdf", &contents);
    sync(&mut a);
    let mut b = sign_in(&server, "ada@example.org", &kit.secret_key);
    set(&mut b, &home, &id, "username", "ada");
    sync(&mut b);

    // B knows about the file, but does not have it.
    server.restore(&backup);
    server.release(&b);
    b.reconnect(PASSWORD, None).unwrap();
    sync(&mut b);
    assert!(matches!(
        attached(&b, &home, &id, &file),
        Err(Error::Refused(ErrorCode::NotFound))
    ));
    a.reconnect(PASSWORD, None).unwrap();
    sync(&mut a);
    assert_eq!(text(&a, &home, &id, "username"), "ada");
    assert!(attached(&b, &home, &id, &file).unwrap() == contents);
}

#[test]
fn a_new_identity_replaces_own_vaults() {
    let server = Server::new(RegistrationMode::Open);
    let (mut a, kit) = register(&server, "ada@example.org");
    let home = a.home().unwrap();
    let work = a.create_vault("Work").unwrap();
    let id = add_login(&mut a, &work, "Wiki", "old");
    set(&mut a, &work, &id, "password", "secret");
    let contents = pattern(Attachment::BLOCK + 1);
    attach(&mut a, &work, &id, "scan.pdf", &contents);
    add_login(&mut a, &home, "Mail", "x");
    sync(&mut a);
    let mut b = sign_in(&server, "ada@example.org", &kit.secret_key);
    let old = a.fingerprint();
    let passkey = Client::new_passkey("example.org", "ada", b"1").unwrap();
    Client::read(a.directory.path(), PASSWORD)
        .unwrap()
        .add_passkey(passkey.clone(), None)
        .unwrap();

    let new_kit = Kit::generate().unwrap();
    assert!(matches!(
        a.replace_identity("wrong", NEW_PASSWORD, &new_kit),
        Err(Error::WrongPassword)
    ));
    assert_eq!(a.fingerprint(), old);
    a.replace_identity(PASSWORD, NEW_PASSWORD, &new_kit)
        .unwrap();
    assert_ne!(a.fingerprint(), old);
    assert_eq!(a.devices().len(), 1);
    sync(&mut a);

    // The old vaults are gone, and the new ones have everything.
    let check = |client: &Client| {
        let vaults = client.vaults();
        assert_eq!(vaults.len(), 2);
        assert!(vaults.iter().all(|v| v.id != home && v.id != work));
        let new = vaults.iter().find(|v| v.name == "Work").unwrap().id;
        assert_eq!(titles(client, &new), ["Wiki"]);
        assert_eq!(text(client, &new, &id, "password"), "secret");
        let item = client.item(&new, &id).unwrap();
        assert!(item.history("password").next().is_some());
        let files: Vec<Attachment> = item
            .fields()
            .filter_map(|(name, value)| Attachment::from_field(name, value))
            .collect();
        assert_eq!(files.len(), 1);
        assert!(attached(client, &new, &id, &files[0].id).unwrap() == contents);
        assert!(
            client
                .passkey(&passkey.credential_id, &passkey.rp_id)
                .is_some()
        );
    };
    check(&a);

    // Other devices have to be set up again.
    assert!(matches!(
        b.sync(),
        Err(Error::Refused(ErrorCode::Unauthorized))
    ));
    assert!(b.reconnect(PASSWORD, None).is_err());
    assert!(matches!(
        b.reconnect(NEW_PASSWORD, Some(&new_kit.secret_key)),
        Err(Error::IdentityReplaced)
    ));
    let directory = TempDir::new().unwrap();
    let c = Client::sign_in(
        directory.path(),
        &server.url,
        "ada@example.org",
        NEW_PASSWORD,
        &new_kit.secret_key,
    )
    .unwrap();
    assert_eq!(c.fingerprint(), a.fingerprint());
    check(&c);

    let Device { directory, client } = a;
    drop(client);
    check(&Client::unlock(directory.path(), NEW_PASSWORD).unwrap());
}

#[test]
fn contacts_have_to_verify_a_new_identity() {
    let server = Server::new(RegistrationMode::Open);
    let (mut a, _) = register(&server, "ada@example.org");
    let (mut b, _) = register(&server, "bob@example.org");
    introduce(&mut a, &mut b);
    let bob = b.find_person("bob@example.org").unwrap().user_id;
    let family = a.create_vault("Family").unwrap();
    add_login(&mut a, &family, "Router", "x");
    a.share_vault(&family, "bob@example.org", Role::Write)
        .unwrap();
    let club = b.create_vault("Club").unwrap();
    let id = add_login(&mut b, &club, "Shop", "one");
    b.share_vault(&club, "ada@example.org", Role::Write)
        .unwrap();
    let settings = EmergencySettings {
        days: 0,
        vaults: vec![family],
    };
    a.set_emergency_access(&bob, Some(settings)).unwrap();
    sync(&mut a);
    sync(&mut b);

    let new_kit = Kit::generate().unwrap();
    a.replace_identity(PASSWORD, NEW_PASSWORD, &new_kit)
        .unwrap();
    sync(&mut a);
    sync(&mut a);
    // Someone with the old identity could have added all of this.
    assert!(a.contacts().is_empty());
    assert!(a.emergency_contacts().is_empty());
    let vaults = a.vaults();
    let own = vaults.iter().filter(|v| v.role == Role::Owner);
    assert!(own.clone().count() == 2 && own.clone().all(|v| v.members.members.len() == 1));
    let new_family = vaults.iter().find(|v| v.name == "Family").unwrap().id;
    let about = a.item(&new_family, &[0; 16]).unwrap();
    assert_eq!(about.names().count(), 2);
    assert_eq!(b.sync().unwrap().invitations.len(), 0);
    assert!(b.emergency_offers().is_empty());

    let person = a.find_person("bob@example.org").unwrap();
    a.add_contact(&person).unwrap();
    a.share_vault(&new_family, "bob@example.org", Role::Write)
        .unwrap();
    let settings = EmergencySettings {
        days: 0,
        vaults: vec![new_family],
    };
    a.set_emergency_access(&bob, Some(settings)).unwrap();

    // Bob gets nothing from the new identity until he has compared it.
    let report = b.sync().unwrap();
    assert_eq!(report.invitations.len(), 1);
    assert_eq!(report.invitations[0].owner, a.fingerprint());
    assert_eq!(report.changed_contacts.len(), 1);
    assert_eq!(report.changed_contacts[0].fingerprint, a.fingerprint());
    assert!(!b.emergency_offers()[0].trusted);
    assert!(b.items(&new_family).is_err());

    // A key rotation must not wait for him either.
    set(&mut b, &club, &id, "password", "two");
    b.sync().unwrap();
    b.add_contact(&report.changed_contacts[0]).unwrap();
    let report = b.sync().unwrap();
    assert!(report.changed_contacts.is_empty());
    assert!(report.invitations.is_empty());
    assert_eq!(titles(&b, &new_family), ["Router"]);
    assert!(b.emergency_offers()[0].trusted);

    // Ada has her access to Bob's vault back.
    sync(&mut a);
    assert_eq!(text(&a, &club, &id, "password"), "two");
    set(&mut a, &club, &id, "password", "three");
    sync(&mut a);
    b.sync().unwrap();
    assert_eq!(text(&b, &club, &id, "password"), "three");
    let router = *b.items(&new_family).unwrap().next().unwrap().0;
    set(&mut b, &new_family, &router, "password", "y");
    b.sync().unwrap();
    sync(&mut a);
    assert_eq!(text(&a, &new_family, &router, "password"), "y");
}

#[test]
fn deleted_vaults_disappear_everywhere() {
    let server = Server::new(RegistrationMode::Open);
    let (mut a, kit) = register(&server, "ada@example.org");
    let work = a.create_vault("Work").unwrap();
    sync(&mut a);
    let mut b = sign_in(&server, "ada@example.org", &kit.secret_key);
    assert_eq!(b.vaults().len(), 2);
    let home = a.home().unwrap();
    assert!(matches!(a.delete_vault(&home), Err(Error::HomeVault)));
    a.delete_vault(&work).unwrap();
    sync(&mut b);
    for client in [&a, &b] {
        assert_eq!(client.vaults().len(), 1);
    }
}

#[test]
fn restored_servers_catch_up() {
    let mut server = Server::new(RegistrationMode::Open);
    let (mut a, kit) = register(&server, "ada@example.org");
    let home = a.home().unwrap();
    let id = add_login(&mut a, &home, "Mail", "old");
    sync(&mut a);
    let backup = server.back_up();

    set(&mut a, &home, &id, "password", "new");
    sync(&mut a);
    let work = a.create_vault("Work").unwrap();
    add_login(&mut a, &work, "Wiki", "x");
    sync(&mut a);
    let mut b = sign_in(&server, "ada@example.org", &kit.secret_key);
    set(&mut b, &home, &id, "username", "ada");
    sync(&mut b);

    server.restore(&backup);
    // Nobody can log in before a device has shown the newest state.
    let directory = TempDir::new().unwrap();
    let result = Client::sign_in(
        directory.path(),
        &server.url,
        "ada@example.org",
        PASSWORD,
        &kit.secret_key,
    );
    assert!(matches!(
        result.err(),
        Some(Error::Refused(ErrorCode::ReconcileRequired))
    ));

    assert!(a.sync().is_err());
    server.release(&a);
    a.reconnect(PASSWORD, None).unwrap();
    sync(&mut a);
    // B has seen more than A.
    b.reconnect(PASSWORD, None).unwrap();
    sync(&mut b);
    sync(&mut a);
    for client in [&a, &b] {
        assert_eq!(text(client, &home, &id, "password"), "new");
        assert_eq!(text(client, &home, &id, "username"), "ada");
        assert_eq!(titles(client, &work), ["Wiki"]);
    }
    let c = sign_in(&server, "ada@example.org", &kit.secret_key);
    assert_eq!(titles(&c, &work), ["Wiki"]);
}

#[test]
fn backups_cannot_give_anyone_access() {
    let mut server = Server::new(RegistrationMode::Open);
    let (mut ada, _) = register(&server, "ada@example.org");
    register(&server, "eve@example.org");
    ada.create_organization("Example").unwrap();
    // Whoever makes a backup can write anything into it.
    let database = rusqlite::Connection::open(&server.database).unwrap();
    let find = "SELECT id FROM users WHERE email = 'eve@example.org'";
    let eve_id: Id = database.query_row(find, [], |row| row.get(0)).unwrap();
    let ada_id = own_id(&ada);
    for query in [
        "INSERT INTO members SELECT vault_id, ?2, role FROM members WHERE user_id = ?1",
        "INSERT INTO org_members SELECT org_id, ?2, role FROM org_members WHERE user_id = ?1",
    ] {
        assert!(database.execute(query, [&ada_id[..], &eve_id[..]]).unwrap() > 0);
    }
    database
        .execute_batch("UPDATE vaults SET org_id = NULL")
        .unwrap();
    drop(database);
    let backup = server.back_up();
    server.restore(&backup);
    assert_eq!(server.count("SELECT count(*) FROM org_members"), 1);
    // The home vaults of both, and the one of the owners.
    assert_eq!(server.count("SELECT count(*) FROM members"), 3);
    let with_organization = "SELECT count(*) FROM vaults WHERE org_id IS NOT NULL";
    assert_eq!(server.count(with_organization), 1);
}

#[test]
fn damaged_entries_do_not_prevent_a_restore() {
    let mut server = Server::new(RegistrationMode::Open);
    let (mut ada, _) = register(&server, "ada@example.org");
    let (mut ben, _) = register(&server, "ben@example.org");
    register(&server, "eve@example.org");
    let work = ada.create_vault("Work").unwrap();
    add_login(&mut ada, &work, "Wiki", "x");
    sync(&mut ada);
    let database = rusqlite::Connection::open(&server.database).unwrap();
    let change = "UPDATE member_lists SET data = x'00' WHERE vault_id = ?1";
    assert_eq!(database.execute(change, [&work[..]]).unwrap(), 1);
    let change = "UPDATE users SET fingerprint = x'00' WHERE email = 'eve@example.org'";
    database
        .execute_batch(&change.replace("x'00'", "zeroblob(32)"))
        .unwrap();
    drop(database);

    let backup = server.back_up();
    server.restore(&backup);
    let blocked = "SELECT count(*) FROM users WHERE status = 'blocked'";
    assert_eq!(server.count(blocked), 1);
    for client in [&mut ada, &mut ben] {
        server.release(client);
        client.reconnect(PASSWORD, None).unwrap();
        sync(client);
    }
    // The device has uploaded it again.
    let query = "SELECT count(*) FROM vaults";
    assert_eq!(server.count(query), 4);
    assert_eq!(titles(&ada, &work), ["Wiki"]);
}

#[test]
fn wrong_tokens_of_others_do_not_matter() {
    let server = Server::new(RegistrationMode::Open);
    let (mut ada, _) = register(&server, "ada@example.org");
    let http = Http::new(&server.url).unwrap();
    let wrong = api::Hash::from([1; 32]).to_string();
    for _ in 0..320 {
        let answer = http.send(
            <api::ListVaults as api::Call>::PATH,
            Some(&wrong),
            Some(b"{}"),
        );
        assert_eq!(answer.unwrap().0, 401);
    }
    sync(&mut ada);
}

#[test]
fn answers_have_a_limit() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    server.url = hostile.url.clone();
    let (mut ada, _) = register(&server, "ada@example.org");
    let home = ada.home().unwrap();
    let id = add_login(&mut ada, &home, "Mail", "x");
    attach(&mut ada, &home, &id, "a.bin", &pattern(1000));
    sync(&mut ada);
    let database = rusqlite::Connection::open(&server.database).unwrap();
    let find = "SELECT hash FROM blobs LIMIT 1";
    let hash: vault_state::Hash = database.query_row(find, [], |row| row.get(0)).unwrap();
    let fetch = |count| {
        let request = api::FetchBlobs {
            vault_id: home.into(),
            hashes: vec![hash.into(); count],
        };
        hostile.call(&request).map(|answer| answer.blobs.len())
    };
    assert_eq!(fetch(1), Ok(1));
    assert_eq!(fetch(2), Err(ErrorCode::Invalid));
}

#[test]
fn former_managers_learn_nothing_after_a_restore() {
    let mut server = Server::new(RegistrationMode::Open);
    let (mut ada, _) = register(&server, "ada@example.org");
    let (mut ben, _) = register(&server, "ben@example.org");
    introduce(&mut ada, &mut ben);
    let family = ada.create_vault("Family").unwrap();
    let id = add_login(&mut ada, &family, "Router", "old");
    ada.share_vault(&family, "ben@example.org", Role::Manage)
        .unwrap();
    sync(&mut ada);
    sync(&mut ben);
    let backup = server.back_up();
    let ben_id = ada.find_person("ben@example.org").unwrap().user_id;
    ada.remove_member(&family, &ben_id).unwrap();
    set(&mut ada, &family, &id, "password", "new");
    sync(&mut ada);

    // Ben is a manager again and comes first.
    server.restore(&backup);
    server.release(&ben);
    ben.reconnect(PASSWORD, None).unwrap();
    set(&mut ben, &family, &id, "username", "ben");
    ben.sync().unwrap();
    server.release(&ada);
    ada.reconnect(PASSWORD, None).unwrap();
    set(&mut ada, &family, &id, "password", "newer");
    sync(&mut ada);
    ben.sync().unwrap();
    assert_eq!(text(&ada, &family, &id, "password"), "newer");
    assert_eq!(text(&ben, &family, &id, "password"), "old");
    assert_eq!(text(&ada, &family, &id, "username"), "");
    let count = "SELECT count(*) FROM members JOIN vaults ON id = vault_id";
    // One vault for each of them, and the shared one of Ada alone.
    assert_eq!(server.count(count), 3);
}

#[test]
fn deleted_accounts_stay_closed_after_a_restore() {
    let mut server = Server::new(RegistrationMode::Open);
    let (mut ada, kit) = register(&server, "ada@example.org");
    sync(&mut ada);
    let backup = server.back_up();
    ada.delete_account(PASSWORD).unwrap();
    server.restore(&backup);
    let directory = TempDir::new().unwrap();
    let result = Client::sign_in(
        directory.path(),
        &server.url,
        "ada@example.org",
        PASSWORD,
        &kit.secret_key,
    );
    assert!(matches!(
        result.err(),
        Some(Error::Refused(ErrorCode::ReconcileRequired))
    ));
    assert_eq!(
        server.count("SELECT count(*) FROM users WHERE status = 'pending'"),
        1
    );
}

#[test]
fn restored_servers_accept_newer_credentials() {
    let mut server = Server::new(RegistrationMode::Open);
    let (mut a, kit) = register(&server, "ada@example.org");
    let home = a.home().unwrap();
    add_login(&mut a, &home, "Mail", "old");
    sync(&mut a);
    let backup = server.back_up();
    let new_kit = Kit::generate().unwrap();
    a.change_password(PASSWORD, NEW_PASSWORD, &new_kit).unwrap();

    server.restore(&backup);
    server.release(&a);
    a.reconnect(NEW_PASSWORD, None).unwrap();
    sync(&mut a);

    // The credentials from the backup are useless now.
    let directory = TempDir::new().unwrap();
    let old = Client::sign_in(
        directory.path(),
        &server.url,
        "ada@example.org",
        PASSWORD,
        &kit.secret_key,
    );
    assert!(matches!(old.err(), Some(Error::WrongPassword)));
    let new = Client::sign_in(
        directory.path(),
        &server.url,
        "ada@example.org",
        NEW_PASSWORD,
        &new_kit.secret_key,
    )
    .unwrap();
    assert_eq!(titles(&new, &home), ["Mail"]);
}

#[test]
fn diverged_histories_are_merged() {
    let mut server = Server::new(RegistrationMode::Open);
    let (mut a, kit) = register(&server, "ada@example.org");
    let home = a.home().unwrap();
    let id = add_login(&mut a, &home, "Mail", "old");
    sync(&mut a);
    let mut b = sign_in(&server, "ada@example.org", &kit.secret_key);
    sync(&mut a);
    let backup = server.back_up();

    // Only A sees this change before the server forgets it.
    set(&mut a, &home, &id, "username", "from a");
    sync(&mut a);
    server.restore(&backup);
    server.release(&b);
    b.reconnect(PASSWORD, None).unwrap();
    set(&mut b, &home, &id, "notes", "from b");
    sync(&mut b);

    a.reconnect(PASSWORD, None).unwrap();
    sync(&mut a);
    sync(&mut b);
    for client in [&a, &b] {
        assert_eq!(text(client, &home, &id, "username"), "from a");
        assert_eq!(text(client, &home, &id, "notes"), "from b");
    }
    // A new device can verify the merged history.
    let c = sign_in(&server, "ada@example.org", &kit.secret_key);
    assert_eq!(text(&c, &home, &id, "username"), "from a");
}

#[test]
fn servers_cannot_bring_deleted_items_back() {
    let mut server = Server::new(RegistrationMode::Open);
    let (mut a, kit) = register(&server, "ada@example.org");
    register(&server, "bob@example.org");
    let home = a.home().unwrap();
    let bob = a.find_person("bob@example.org").unwrap();
    a.add_contact(&bob).unwrap();
    let mail = add_login(&mut a, &home, "Mail", "x");
    let bank = add_login(&mut a, &home, "Bank", "x");
    sync(&mut a);
    let mut b = sign_in(&server, "ada@example.org", &kit.secret_key);
    let old = server.remember("old.db");

    let contact = a.contacts().remove(0);
    a.remove_contact(&contact).unwrap();
    a.delete_item(&home, &mail).unwrap();
    a.delete_item(&home, &bank).unwrap();
    sync(&mut a);
    let new = server.remember("new.db");

    // The other device does not get to see that, and makes changes.
    server.show(&old);
    add_login(&mut b, &home, "Shop", "x");
    set(&mut b, &home, &bank, "username", "ada");
    sync(&mut b);
    server.show(&new);
    sync(&mut b);
    sync(&mut a);
    for client in [&a, &b] {
        assert!(client.contacts().is_empty());
        assert_eq!(titles(client, &home), ["Bank", "Shop"]);
    }

    // An item that was put back does not disappear again.
    let old = server.remember("later.db");
    a.restore_item(&home, &mail).unwrap();
    sync(&mut a);
    let new = server.remember("newest.db");
    server.show(&old);
    set(&mut b, &home, &bank, "username", "bob");
    sync(&mut b);
    server.show(&new);
    sync(&mut b);
    assert_eq!(titles(&b, &home), ["Bank", "Mail", "Shop"]);
}

#[test]
fn changes_by_former_managers_do_not_survive_a_merge() {
    let mut server = Server::new(RegistrationMode::Open);
    let (mut ada, _) = register(&server, "ada@example.org");
    let (mut ben, _) = register(&server, "ben@example.org");
    let (mut eve, _) = register(&server, "eve@example.org");
    introduce(&mut ada, &mut ben);
    introduce(&mut ada, &mut eve);
    let family = ada.create_vault("Family").unwrap();
    let id = add_login(&mut ada, &family, "Router", "old");
    ada.share_vault(&family, "ben@example.org", Role::Write)
        .unwrap();
    ada.share_vault(&family, "eve@example.org", Role::Manage)
        .unwrap();
    for client in [&mut ada, &mut ben, &mut eve] {
        sync(client);
    }
    let old = server.remember("old.db");
    let eve_id = ada.find_person("eve@example.org").unwrap().user_id;
    ada.remove_member(&family, &eve_id).unwrap();
    sync(&mut ada);
    let new = server.remember("new.db");

    // Ben is shown changes that Eve makes after she was removed.
    server.show(&old);
    set(&mut eve, &family, &id, "url", "https://eve.example.org");
    sync(&mut eve);
    sync(&mut ben);
    set(&mut ben, &family, &id, "notes", "from ben");
    server.show(&new);
    sync(&mut ben);
    sync(&mut ada);
    for client in [&ada, &ben] {
        assert_eq!(text(client, &family, &id, "url"), "");
        assert_eq!(text(client, &family, &id, "notes"), "from ben");
    }
}

#[test]
fn merges_replace_the_key_of_a_shared_vault() {
    let mut server = Server::new(RegistrationMode::Open);
    let (mut ada, _) = register(&server, "ada@example.org");
    let (mut ben, _) = register(&server, "ben@example.org");
    introduce(&mut ada, &mut ben);
    let family = ada.create_vault("Family").unwrap();
    let id = add_login(&mut ada, &family, "Router", "old");
    ada.share_vault(&family, "ben@example.org", Role::Write)
        .unwrap();
    sync(&mut ada);
    sync(&mut ben);
    let old = server.remember("old.db");
    set(&mut ada, &family, &id, "notes", "from ada");
    sync(&mut ada);

    // Nobody knows who has the keys of the other history.
    let epoch = "SELECT max(key_epoch) FROM grants";
    server.show(&old);
    set(&mut ben, &family, &id, "username", "from ben");
    sync(&mut ben);
    let before = server.count(epoch);
    sync(&mut ada);
    assert_eq!(server.count(epoch), before + 1);
    sync(&mut ben);
    for client in [&ada, &ben] {
        assert_eq!(text(client, &family, &id, "notes"), "from ada");
        assert_eq!(text(client, &family, &id, "username"), "from ben");
    }
}

#[test]
fn all_devices_renew_emergency_access() {
    let server = Server::new(RegistrationMode::Open);
    let (mut a, kit) = register(&server, "ada@example.org");
    register(&server, "bob@example.org");
    let person = a.find_person("bob@example.org").unwrap();
    a.add_contact(&person).unwrap();
    let family = a.create_vault("Family").unwrap();
    let settings = EmergencySettings {
        days: 7,
        vaults: vec![family],
    };
    a.set_emergency_access(&person.user_id, Some(settings))
        .unwrap();
    let mut b = sign_in(&server, "ada@example.org", &kit.secret_key);
    let database = rusqlite::Connection::open(&server.database).unwrap();
    database.execute("DELETE FROM emergency", []).unwrap();
    sync(&mut b);
    assert_eq!(server.count("SELECT count(*) FROM emergency"), 1);
    let contact = b.emergency_contacts().remove(0);
    assert!(contact.active && !contact.needs_confirmation);
}

#[test]
fn passkeys_get_from_the_extension_into_the_account() {
    let server = Server::new(RegistrationMode::Open);
    let (mut a, mut kit) = register(&server, "ada@example.org");
    let home = a.home().unwrap();
    let mail = add_login(&mut a, &home, "Mail", "x");
    sync(&mut a);
    let directory = a.directory.path().to_owned();
    let pending = || {
        std::fs::read_dir(directory.join("pending"))
            .unwrap()
            .count()
    };
    let create = |target| {
        let passkey = Client::new_passkey("example.org", "ada", b"1").unwrap();
        let mut reader = Client::read(&directory, PASSWORD).unwrap();
        reader.add_passkey(passkey.clone(), target).unwrap();
        assert!(
            reader
                .passkey(&passkey.credential_id, "example.org")
                .is_some()
        );
        passkey
    };

    // The app is open meanwhile and holds the lock.
    let first = create(None);
    let second = create(Some((home, Some(mail))));
    assert_eq!(pending(), 2);
    assert_eq!(a.passkeys().count(), 0);
    let reader = Client::read(&directory, PASSWORD).unwrap();
    assert_eq!(reader.passkeys().count(), 2);
    assert_eq!(titles(&reader, &home), ["Mail", "example.org"]);

    // A damaged file does no harm.
    std::fs::write(directory.join("pending").join("0"), b"damaged").unwrap();
    sync(&mut a);
    assert_eq!(pending(), 1);
    let item = a.item(&home, &mail).unwrap();
    assert!(item.get(&second.field_name()).is_some());

    // Removed passkeys do not come back.
    a.edit_item(&home, &mail, |item| item.remove(&second.field_name()))
        .unwrap();
    sync(&mut a);
    let b = sign_in(&server, "ada@example.org", &kit.secret_key);
    let stored: Vec<_> = b.passkeys().collect();
    assert_eq!(stored, [first]);

    // A new account key must not make one unreadable.
    let third = create(None);
    kit.recovery_key = Kit::generate().unwrap().recovery_key;
    a.change_password(PASSWORD, NEW_PASSWORD, &kit).unwrap();
    assert!(a.passkey(&third.credential_id, "example.org").is_some());

    // Taken over when the app is unlocked.
    let Device { directory, client } = a;
    drop(client);
    let passkey = Client::new_passkey("example.com", "ada", b"1").unwrap();
    Client::read(directory.path(), NEW_PASSWORD)
        .unwrap()
        .add_passkey(passkey.clone(), None)
        .unwrap();
    drop(Client::unlock(directory.path(), NEW_PASSWORD).unwrap());
    let files = std::fs::read_dir(directory.path().join("pending")).unwrap();
    assert_eq!(files.count(), 1);
    let client = Client::unlock(directory.path(), NEW_PASSWORD).unwrap();
    assert!(
        client
            .passkey(&passkey.credential_id, "example.com")
            .is_some()
    );
}

#[test]
fn own_passkeys_come_before_those_in_shared_vaults() {
    let server = Server::new(RegistrationMode::Open);
    let (mut a, _) = register(&server, "ada@example.org");
    let (mut b, _) = register(&server, "bob@example.org");
    introduce(&mut a, &mut b);
    let id = Client::new_passkey("example.org", "ada", b"1")
        .unwrap()
        .credential_id;
    let save = |client: &mut Client, vault: &Hash, rp_id: &str| {
        let mut passkey = Client::new_passkey(rp_id, "ada", b"1").unwrap();
        passkey.credential_id = id.clone();
        client
            .create_item(vault, |item| {
                item.set_text("type", "login")?;
                item.set(&passkey.field_name(), passkey.to_value())
            })
            .unwrap();
        passkey
    };

    // The ids are random, so some of these vaults come before the others.
    for name in ["One", "Two", "Three", "Four", "Five"] {
        let shared = a.create_vault(name).unwrap();
        a.share_vault(&shared, "bob@example.org", Role::Write)
            .unwrap();
        sync(&mut b);
        save(&mut b, &shared, "example.org");
        sync(&mut b);
    }
    sync(&mut a);
    assert_eq!(a.passkeys().count(), 5);
    let home = a.home().unwrap();
    save(&mut a, &home, "example.net");
    let work = a.create_vault("Work").unwrap();
    let own = save(&mut a, &work, "example.org");
    assert_eq!(a.passkey(&id, "example.org"), Some(own));
    let own = save(&mut a, &home, "example.org");
    assert_eq!(a.passkey(&id, "example.org"), Some(own));
    assert_eq!(a.passkey(&id, "example.com"), None);
}

#[test]
fn a_full_account_can_still_save_passwords() {
    let server = Server::new(RegistrationMode::Open);
    let (mut a, kit) = register(&server, "ada@example.org");
    let home = a.home().unwrap();
    let id = add_login(&mut a, &home, "Mail", "one");
    let large = vec![7; STORAGE_LIMIT as usize - (1 << 20)];
    attach(&mut a, &home, &id, "large.bin", &large);
    sync(&mut a);
    set(&mut a, &home, &id, "password", "two");
    sync(&mut a);

    let more = attach(&mut a, &home, &id, "more.bin", &vec![8; 2 << 20]);
    let problems = a.sync().unwrap().problems;
    assert!(matches!(
        problems[..],
        [(vault, Error::Refused(ErrorCode::StorageFull))] if vault == home
    ));
    a.edit_item(&home, &id, |item| {
        item.remove(&Attachment::field_name(&more))
    })
    .unwrap();
    sync(&mut a);
    let b = sign_in(&server, "ada@example.org", &kit.secret_key);
    assert_eq!(text(&b, &home, &id, "password"), "two");
}

#[test]
fn devices_can_have_their_own_passwords() {
    let server = Server::new(RegistrationMode::Open);
    let kit = Kit::generate().unwrap();
    let directory = tempfile::tempdir().unwrap();
    let client = Client::register_with(
        directory.path(),
        &server.url,
        "ada@example.org",
        PASSWORD,
        PasswordKind::Device,
        &kit,
        None,
    );
    let mut a = Device {
        client: client.unwrap(),
        directory,
    };
    let home = a.home().unwrap();
    let mail = add_login(&mut a, &home, "Mail", "one");
    sync(&mut a);
    // The password alone does not open the account.
    let elsewhere = tempfile::tempdir().unwrap();
    let result = Client::sign_in(
        elsewhere.path(),
        &server.url,
        "ada@example.org",
        PASSWORD,
        &kit.secret_key,
    );
    assert!(matches!(result, Err(Error::WrongPassword)));

    let add_device = |from: &mut Client, password: &str| {
        let request = pair(&server, from);
        assert!(request.needs_new_password());
        let directory = tempfile::tempdir().unwrap();
        assert!(matches!(
            request.sign_in(directory.path(), "short"),
            Err(Error::WeakPassword)
        ));
        let client = request.sign_in(directory.path(), password).unwrap();
        Device { client, directory }
    };
    let mut b = add_device(&mut a, NEW_PASSWORD);
    assert_eq!(text(&b, &home, &mail, "password"), "one");
    assert_eq!(b.password_kind(), PasswordKind::Device);

    // Sessions are renewed without asking.
    b.log_out().unwrap();
    sync(&mut b);
    b.change_device_password(NEW_PASSWORD, "another password 1234 xyz")
        .unwrap();
    let Device { directory, client } = b;
    drop(client);
    let path = directory.path();
    assert!(matches!(
        Client::unlock(path, NEW_PASSWORD),
        Err(Error::WrongPassword)
    ));
    let mut b = Client::unlock(path, "another password 1234 xyz").unwrap();
    assert!(matches!(
        b.reconnect(PASSWORD, None),
        Err(Error::WrongPassword)
    ));
    b.reconnect("another password 1234 xyz", None).unwrap();

    // Removing a device replaces the password that all of them know.
    let lost = add_device(&mut a, NEW_PASSWORD);
    sync(&mut a);
    let devices = lost.devices();
    let lost = devices.iter().find(|(_, own)| *own).unwrap().0;
    let new_kit = Kit::generate().unwrap();
    a.remove_devices(&[lost], PASSWORD, &new_kit).unwrap();
    assert!(matches!(
        b.sync(),
        Err(Error::Refused(ErrorCode::Unauthorized))
    ));
    let result = b.reconnect("another password 1234 xyz", None);
    assert!(matches!(result, Err(Error::KeysReplaced)));
    let c = add_device(&mut a, NEW_PASSWORD);
    assert_eq!(text(&c, &home, &mail, "password"), "one");
}

/// Forwards requests, and drops the answer to `path` as long as `drops` is set.
fn unreliable_connection(server: &Server, path: &'static str, drops: Arc<AtomicBool>) -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let target = server.url.strip_prefix("http://").unwrap().to_owned();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let (mut client, target, drops) = (stream.unwrap(), target.clone(), drops.clone());
            std::thread::spawn(move || {
                let mut reader = BufReader::new(client.try_clone().unwrap());
                let (mut head, mut length) = (String::new(), 0);
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        return;
                    }
                    let lower = line.to_lowercase();
                    if let Some(value) = lower.strip_prefix("content-length:") {
                        length = value.trim().parse().unwrap();
                    }
                    if line == "\r\n" {
                        break;
                    }
                    if !lower.starts_with("connection:") {
                        head += &line;
                    }
                }
                let mut body = vec![0; length];
                reader.read_exact(&mut body).unwrap();
                let mut upstream = std::net::TcpStream::connect(target).unwrap();
                let request = format!("{head}connection: close\r\n\r\n");
                upstream.write_all(request.as_bytes()).unwrap();
                upstream.write_all(&body).unwrap();
                let mut answer = Vec::new();
                upstream.read_to_end(&mut answer).unwrap();
                let is_dropped = head.lines().next().unwrap().contains(path);
                if !(is_dropped && drops.load(Ordering::SeqCst)) {
                    let _ = client.write_all(&answer);
                }
            });
        }
    });
    url
}

#[test]
fn lost_answers_do_not_lock_anyone_out() {
    let server = Server::new(RegistrationMode::Open);
    let drops = Arc::new(AtomicBool::new(false));
    let url = unreliable_connection(&server, "account/credentials/finish", drops.clone());
    let directory = TempDir::new().unwrap();
    let (email, kit) = ("ada@example.org", Kit::generate().unwrap());
    let mut client = Client::register(directory.path(), &url, email, PASSWORD, &kit, None).unwrap();
    let home = client.home().unwrap();
    add_login(&mut client, &home, "Mail", "one");
    client.sync().unwrap();

    // Nobody knows the new password of the account, except for this device.
    drops.store(true, Ordering::SeqCst);
    let kit = Kit::generate().unwrap();
    let result = client.change_password_kind(PASSWORD, PASSWORD, PasswordKind::Device, &kit);
    assert!(matches!(result, Err(Error::Network(_))));
    drops.store(false, Ordering::SeqCst);
    drop(client);
    let mut client = Client::unlock(directory.path(), PASSWORD).unwrap();
    assert!(client.sync().is_err());
    client.reconnect(PASSWORD, None).unwrap();
    assert_eq!(client.password_kind(), PasswordKind::Device);
    client.log_out().unwrap();
    client.sync().unwrap();
    assert_eq!(titles(&client, &home), ["Mail"]);

    drops.store(true, Ordering::SeqCst);
    let kit = Kit::generate().unwrap();
    let result = client.change_password(PASSWORD, NEW_PASSWORD, &kit);
    assert!(matches!(result, Err(Error::Network(_))));
    drops.store(false, Ordering::SeqCst);
    client.reconnect(PASSWORD, None).unwrap();
    assert_eq!(client.password_kind(), PasswordKind::Master);
    drop(client);
    let mut client = Client::unlock(directory.path(), NEW_PASSWORD).unwrap();
    client.sync().unwrap();
    assert_eq!(titles(&client, &home), ["Mail"]);
}

#[test]
fn users_can_change_what_their_password_opens() {
    let server = Server::new(RegistrationMode::Open);
    let (mut a, _) = register(&server, "ada@example.org");
    let home = a.home().unwrap();
    let mail = add_login(&mut a, &home, "Mail", "one");
    let kit = Kit::generate().unwrap();
    a.change_password_kind(PASSWORD, PASSWORD, PasswordKind::Device, &kit)
        .unwrap();
    a.log_out().unwrap();
    sync(&mut a);

    let kit = Kit::generate().unwrap();
    a.change_password(PASSWORD, PASSWORD, &kit).unwrap();
    assert_eq!(a.password_kind(), PasswordKind::Master);
    let d = sign_in(&server, "ada@example.org", &kit.secret_key);
    assert_eq!(text(&d, &home, &mail, "password"), "one");

    // With the recovery key it works in both ways.
    let directory = tempfile::tempdir().unwrap();
    let recovered = Client::recover_with(
        directory.path(),
        &server.url,
        "ada@example.org",
        &kit.recovery_key,
        NEW_PASSWORD,
        PasswordKind::Device,
        &Kit::generate().unwrap(),
    );
    assert_eq!(text(&recovered.unwrap(), &home, &mail, "password"), "one");
}

#[test]
fn logins_from_an_extension_are_taken_over() {
    let server = Server::new(RegistrationMode::Open);
    let (mut a, _) = register(&server, "ada@example.org");
    let home = a.home().unwrap();
    let mail = add_login(&mut a, &home, "Mail", "old");
    set(&mut a, &home, &mail, "username", "ada");
    let work = a.create_vault("Work").unwrap();
    sync(&mut a);
    let directory = a.directory.path().to_owned();
    let save = |password: &str, target| {
        let login = NewLogin {
            title: "Shop".into(),
            url: "https://shop.example.org".into(),
            user_name: "someone".into(),
            password: password.to_owned().into(),
        };
        let mut reader = Client::read(&directory, PASSWORD).unwrap();
        reader.save_login(login, target).unwrap();
        reader
    };

    // The app is open meanwhile and holds the lock.
    let reader = save("new", None);
    assert_eq!(titles(&reader, &home), ["Mail", "Shop"]);
    let reader = save("new", Some((work, None)));
    assert_eq!(titles(&reader, &work), ["Shop"]);
    for password in ["one", "two", "three", "old", "last"] {
        let reader = save(password, Some((home, Some(mail))));
        assert_eq!(text(&reader, &home, &mail, "password"), password);
        // They are taken over in the order they were saved.
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    assert_eq!(text(&a, &home, &mail, "password"), "old");

    sync(&mut a);
    let files = std::fs::read_dir(directory.join("pending")).unwrap();
    assert_eq!(files.count(), 0);
    assert_eq!(titles(&a, &home), ["Mail", "Shop"]);
    assert_eq!(titles(&a, &work), ["Shop"]);
    assert_eq!(text(&a, &home, &mail, "password"), "last");
    assert_eq!(text(&a, &home, &mail, "username"), "ada");
    assert_eq!(text(&a, &home, &mail, "title"), "Mail");
    let item = a.item(&home, &mail).unwrap();
    assert!(item.history("password").next().is_some());
}

#[test]
fn local_files_contain_no_plaintext() {
    let server = Server::new(RegistrationMode::Open);
    let (mut a, _) = register(&server, "ada@example.org");
    let home = a.home().unwrap();
    add_login(&mut a, &home, "Unmistakable title", "unmistakable password");
    sync(&mut a);

    let mut files = vec![server.database.clone()];
    files.push(server.database.with_extension("db-wal"));
    files.push(a.directory.path().join("account.json"));
    let blobs = std::fs::read_dir(a.directory.path().join("blobs")).unwrap();
    files.extend(blobs.map(|entry| entry.unwrap().path()));
    assert!(files.len() > 3);
    for file in files {
        let contents = String::from_utf8_lossy(&std::fs::read(&file).unwrap()).to_lowercase();
        assert!(!contents.contains("unmistakable"), "{}", file.display());
    }
}

// Organizations

fn organization(client: &Client) -> OrganizationInfo {
    let mut organizations = client.organizations();
    assert_eq!(organizations.len(), 1);
    organizations.remove(0)
}

fn own_id(client: &Client) -> Id {
    let own = client.fingerprint();
    let members = organization(client).members;
    let member = members.iter().find(|m| m.fingerprint == own);
    member.unwrap().user_id
}

fn set_role(client: &mut Client, user_id: &Id, role: OrgRole) -> Result<(), Error> {
    let OrganizationInfo { id, members, .. } = organization(client);
    let member = members.iter().find(|m| m.user_id == *user_id).unwrap();
    client.set_organization_role(&id, user_id, &member.fingerprint, role)
}

/// Invites someone and gives them a role.
fn admit(owner: &mut Client, guest: &mut Client, role: OrgRole) {
    let id = organization(owner).id;
    let link = owner.invite(&id, "someone").unwrap();
    assert_eq!(guest.join_organization(&link, None).unwrap(), id);
    sync(owner);
    let request = organization(owner).requests.remove(0);
    assert_eq!(request.email.as_deref(), Some(guest.email()));
    owner
        .accept_request(&id, &request.invitation_id, &request.fingerprint)
        .unwrap();
    if role != OrgRole::Member {
        set_role(owner, &request.user_id, role).unwrap();
    }
    sync(guest);
    assert_eq!(organization(guest).role, Some(role));
}

/// An organization with an owner, an admin and a member.
fn team(server: &Server) -> [Device; 3] {
    let (mut owner, _) = register(server, "ada@example.org");
    let (mut admin, _) = register(server, "ben@example.org");
    let (mut member, _) = register(server, "cleo@example.org");
    owner.create_organization("Example").unwrap();
    admit(&mut owner, &mut admin, OrgRole::Admin);
    admit(&mut owner, &mut member, OrgRole::Member);
    sync(&mut admin);
    [owner, admin, member]
}

#[test]
fn members_share_vaults_of_their_organization() {
    let server = Server::new(RegistrationMode::Open);
    let [mut owner, mut admin, mut member] = team(&server);
    let id = organization(&owner).id;
    assert_eq!(organization(&member).members.len(), 3);
    assert_eq!(member.vaults().len(), 1);

    let vault = admin.create_organization_vault(&id, "Servers").unwrap();
    let login = add_login(&mut admin, &vault, "Router", "x");
    admin
        .share_organization_vault(&vault, &own_id(&member), Role::Write)
        .unwrap();
    sync(&mut member);
    assert_eq!(titles(&member, &vault), ["Router"]);
    set(&mut member, &vault, &login, "password", "y");
    sync(&mut member);
    sync(&mut admin);
    assert_eq!(text(&admin, &vault, &login, "password"), "y");

    // What a role does not allow.
    let manage = admin.share_organization_vault(&vault, &own_id(&member), Role::Manage);
    assert!(matches!(manage, Err(Error::NotPermitted)));
    assert!(member.create_organization_vault(&id, "Mine").is_err());
    assert!(member.invite(&id, "").is_err());
    assert!(admin.rename_organization(&id, "Other").is_err());
    let promoted = set_role(&mut admin, &own_id(&member), OrgRole::Admin);
    assert!(promoted.is_err());

    owner.rename_organization(&id, "Renamed").unwrap();
    owner.set_allow_export(&id, false).unwrap();
    sync(&mut member);
    sync(&mut admin);
    assert_eq!(organization(&member).name, "Renamed");
    assert!(!member.may_export(&vault));
    assert!(admin.may_export(&vault));
    assert_eq!(member.exportable_items().unwrap().1.len(), 1);
    assert!(admin.exportable_items().unwrap().1.is_empty());
    assert!(member.may_export(&member.home().unwrap()));

    // The organization is still there after a restart.
    let Device { directory, client } = member;
    drop(client);
    let mut client = Client::unlock(directory.path(), PASSWORD).unwrap();
    assert_eq!(organization(&client).name, "Renamed");
    set(&mut client, &vault, &login, "password", "z");
    sync(&mut client);

    client.leave_organization(&id).unwrap();
    assert!(client.organizations().is_empty());
    assert_eq!(client.vaults().len(), 1);
    // The admin takes over their last change and replaces the key.
    sync(&mut admin);
    assert_eq!(text(&admin, &vault, &login, "password"), "z");
    let members = |client: &Client| {
        let vaults = client.vaults();
        let vault = vaults.iter().find(|v| v.id == vault).unwrap().clone();
        vault.members.members.len()
    };
    assert_eq!(members(&admin), 1);
}

#[test]
fn invitations_work_for_one_person() {
    let server = Server::new(RegistrationMode::Open);
    let (mut owner, _) = register(&server, "ada@example.org");
    let (mut ben, kit) = register(&server, "ben@example.org");
    let (mut cleo, _) = register(&server, "cleo@example.org");
    let id = owner.create_organization("Example").unwrap();
    let link = owner.invite(&id, "Ben").unwrap();
    assert_eq!(organization(&owner).invitations[0].note, "Ben");

    let preview = ben.preview_invitation(&link).unwrap();
    assert_eq!((preview.name.as_str(), preview.members), ("Example", 1));
    // A wrong hash means that the server shows another organization.
    let mut parts: Vec<&str> = link.split('.').collect();
    parts[1] = parts[0].strip_prefix("vault-invite:").unwrap();
    assert!(ben.preview_invitation(&parts.join(".")).is_err());
    assert!(matches!(
        ben.preview_invitation("https://example.org/"),
        Err(Error::InvalidLink)
    ));
    let elsewhere = link.replace(&server.url, "https://example.org");
    assert!(matches!(
        ben.preview_invitation(&elsewhere),
        Err(Error::OtherServer)
    ));

    ben.join_organization(&link, None).unwrap();
    assert_eq!(ben.pending_organizations()[0].name, "Example");
    assert!(cleo.join_organization(&link, None).is_err());
    sync(&mut owner);
    let request = organization(&owner).requests.remove(0);
    assert_eq!(request.fingerprint, ben.fingerprint());
    owner
        .accept_request(&id, &request.invitation_id, &request.fingerprint)
        .unwrap();
    assert!(organization(&owner).requests.is_empty());
    assert!(cleo.join_organization(&link, None).is_err());

    // Other devices of the user join as well.
    sync(&mut ben);
    assert!(ben.pending_organizations().is_empty());
    let other = sign_in(&server, "ben@example.org", &kit.secret_key);
    assert_eq!(organization(&other).role, Some(OrgRole::Member));

    let link = owner.invite(&id, "Cleo").unwrap();
    let open = organization(&owner).invitations.remove(0);
    owner.cancel_invitation(&id, &open.invitation_id).unwrap();
    assert!(cleo.join_organization(&link, None).is_err());
}

#[test]
fn removed_people_lose_access() {
    let server = Server::new(RegistrationMode::Open);
    let [mut owner, mut admin, mut member] = team(&server);
    let id = organization(&owner).id;
    let vault = admin.create_organization_vault(&id, "Servers").unwrap();
    add_login(&mut admin, &vault, "Router", "x");
    for client in [&owner, &member] {
        let user = own_id(client);
        admin
            .share_organization_vault(&vault, &user, Role::Write)
            .unwrap();
    }
    sync(&mut member);
    sync(&mut owner);

    let user = own_id(&member);
    admin.remove_organization_member(&id, &user).unwrap();
    member.sync().unwrap();
    assert!(!organization(&member).available);
    let gone = member.vaults().into_iter().find(|v| v.id == vault);
    assert!(!gone.unwrap().available);
    let first = admin.vaults().into_iter().find(|v| v.id == vault).unwrap();
    assert_eq!(first.members.members.len(), 2);

    // Without the admin, nobody can confirm the vault but an owner.
    let user = own_id(&admin);
    owner.remove_organization_member(&id, &user).unwrap();
    let info = owner.organization_vaults(&id).unwrap().remove(0);
    assert_eq!((info.name.as_str(), info.managed), ("Servers", false));
    owner.take_over_vault(&id, &vault).unwrap();
    assert!(owner.organization_vaults(&id).unwrap()[0].managed);
    assert_eq!(titles(&owner, &vault), ["Router"]);
    add_login(&mut owner, &vault, "Switch", "x");
    sync(&mut owner);
    admin.sync().unwrap();
    assert!(!organization(&admin).available);
    assert_eq!(titles(&admin, &vault), ["Router"]);
}

#[test]
fn accounts_can_be_deleted() {
    let server = Server::new(RegistrationMode::Open);
    let [mut owner, mut admin, member] = team(&server);
    let id = organization(&owner).id;
    let Device { directory, client } = member;
    let mut member = client;
    introduce(&mut admin, &mut member);
    let servers = admin.create_organization_vault(&id, "Servers").unwrap();
    let work = admin.create_vault("Work").unwrap();
    let user = own_id(&member);
    admin
        .share_organization_vault(&servers, &user, Role::Write)
        .unwrap();
    admin
        .share_vault(&work, "cleo@example.org", Role::Write)
        .unwrap();
    let family = member.create_vault("Family").unwrap();
    add_login(&mut member, &family, "Router", "x");
    member
        .share_vault(&family, "ben@example.org", Role::Read)
        .unwrap();
    let settings = EmergencySettings {
        days: 7,
        vaults: vec![family],
    };
    member
        .set_emergency_access(&own_id(&admin), Some(settings))
        .unwrap();
    sync(&mut admin);
    let mut other = sign_in(&server, "cleo@example.org", &member.secret_key());

    // Nobody else could replace the keys of the organization.
    assert!(matches!(
        owner.delete_account(PASSWORD),
        Err(Error::OwnsOrganization)
    ));
    assert!(organization(&owner).available);
    assert!(matches!(
        member.delete_account("wrong password"),
        Err(Error::WrongPassword)
    ));
    assert_eq!(server.count("SELECT count(*) FROM users"), 3);

    let vaults = server.count("SELECT count(*) FROM vaults");
    member.delete_account(PASSWORD).unwrap();
    drop(member);
    assert!(!Client::exists(directory.path()).unwrap());
    assert_eq!(server.count("SELECT count(*) FROM users"), 2);
    // The home vault and the shared one.
    assert_eq!(server.count("SELECT count(*) FROM vaults"), vaults - 2);
    for table in ["emergency", "deleted_users"] {
        let left = server.count(&format!("SELECT count(*) FROM {table}"));
        assert_eq!(left, i64::from(table == "deleted_users"), "{table}");
    }
    for table in ["members", "grants", "org_members", "account_states"] {
        let query =
            format!("SELECT count(*) FROM {table} WHERE user_id IN (SELECT id FROM deleted_users)");
        assert_eq!(server.count(&query), 0, "{table}");
    }
    assert!(other.sync().is_err());
    assert!(matches!(
        other.reconnect(PASSWORD, None),
        Err(Error::WrongPassword)
    ));

    // A statement that cannot be read does not hide those of others.
    let database = rusqlite::Connection::open(&server.database).unwrap();
    let add = "INSERT INTO deleted_users (id, statement) VALUES (?1, x'010203')";
    database.execute(add, [own_id(&admin)]).unwrap();

    // The others notice, and keep what they had.
    admin.sync().unwrap();
    assert_eq!(organization(&admin).members.len(), 2);
    let find = |client: &Client, id: Hash| {
        let vaults = client.vaults();
        vaults.into_iter().find(|v| v.id == id).unwrap()
    };
    assert!(!find(&admin, family).available);
    assert_eq!(titles(&admin, &family), ["Router"]);
    assert_eq!(find(&admin, servers).members.members.len(), 1);
    assert_eq!(find(&admin, work).members.members.len(), 1);
    add_login(&mut admin, &work, "Mail", "x");
    admin.sync().unwrap();

    // Someone else may get the address, but not the trust in it.
    register(&server, "cleo@example.org");
    assert!(matches!(
        admin.share_vault(&work, "cleo@example.org", Role::Read),
        Err(Error::ChangedIdentity)
    ));
}

#[test]
fn unconfirmed_deletions_are_no_success() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    server.url = hostile.url.clone();
    let (mut ada, _) = register(&server, "ada@example.org");
    // The server keeps the statement for later.
    hostile.handle(|name, request, forward| match name {
        "account/delete" => serde_json::Value::Null,
        _ => forward(request),
    });
    assert!(matches!(
        ada.delete_account(PASSWORD),
        Err(Error::DeletionUnconfirmed)
    ));
    hostile.behave();
    // A refusal does not mean that the server has forgotten the statement.
    let (mut eve, _) = register(&server, "eve@example.org");
    let id = eve.create_organization("Example").unwrap();
    let user = ada.find_person("ada@example.org").unwrap().user_id;
    let database = rusqlite::Connection::open(&server.database).unwrap();
    let add = "INSERT INTO org_members (org_id, user_id, role) VALUES (?1, ?2, ?3)";
    let owner = (id, user, OrgRole::Owner as i64);
    database.execute(add, owner).unwrap();
    assert!(matches!(
        ada.delete_account(PASSWORD),
        Err(Error::DeletionUnconfirmed)
    ));
    let remove = "DELETE FROM org_members WHERE user_id = ?1";
    database.execute(remove, [user]).unwrap();
    // Nothing is lost here, and a new identity makes the statement worthless.
    let old = ada.fingerprint();
    ada.replace_identity(PASSWORD, NEW_PASSWORD, &Kit::generate().unwrap())
        .unwrap();
    assert_ne!(ada.fingerprint(), old);
    sync(&mut ada);
}

#[test]
fn old_statements_do_not_remove_new_identities() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    let direct = std::mem::replace(&mut server.url, hostile.url.clone());
    let (mut ada, kit) = register(&server, "ada@example.org");
    let (mut ben, _) = register(&server, "ben@example.org");
    introduce(&mut ada, &mut ben);
    let work = ada.create_vault("Work").unwrap();
    ada.share_vault(&work, "ben@example.org", Role::Write)
        .unwrap();
    sync(&mut ada);

    // The server keeps the statement, and Ben gets a new identity.
    let statement = Arc::new(std::sync::Mutex::new(serde_json::Value::Null));
    let seen = statement.clone();
    hostile.handle(move |name, request, forward| {
        if name == "account/delete" {
            *seen.lock().unwrap() = request["statement"].clone();
            return serde_json::Value::Null;
        }
        forward(request)
    });
    assert!(ben.delete_account(PASSWORD).is_err());
    hostile.behave();
    ben.replace_identity(PASSWORD, NEW_PASSWORD, &Kit::generate().unwrap())
        .unwrap();
    let new = ben.fingerprint();

    // Another device of Ada confirms it while this one is about to decide.
    server.url = direct;
    let other = sign_in(&server, "ada@example.org", &kit.secret_key);
    let other = std::sync::Mutex::new(Some(other));
    hostile.handle(move |name, request, forward| {
        if name != "vault/members" {
            return forward(request);
        }
        if let Some(mut other) = other.lock().unwrap().take() {
            let person = other.find_person("ben@example.org").unwrap();
            other.add_contact(&person).unwrap();
            other.sync().unwrap();
        }
        let mut answer = forward(request);
        answer["deleted"] = vec![statement.lock().unwrap().clone()].into();
        answer
    });
    ada.sync().unwrap();
    let vaults = ada.vaults();
    let work = vaults.iter().find(|v| v.id == work).unwrap();
    let members = &work.members.members;
    assert!(members.iter().any(|m| m.fingerprint == new));
}

#[test]
fn people_who_delete_their_account_are_removed_by_others() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    server.url = hostile.url.clone();
    let [mut owner, mut admin, mut member] = team(&server);
    introduce(&mut admin, &mut member);
    let id = organization(&owner).id;
    let user = own_id(&member);
    let work = admin.create_vault("Work").unwrap();
    admin
        .share_vault(&work, "cleo@example.org", Role::Write)
        .unwrap();
    let count = |client: &Client| {
        let vault = client.vaults().into_iter().find(|v| v.id == work);
        vault.unwrap().members.members.len()
    };

    // The server cannot say that on its own.
    let stranger = Identity::generate().unwrap();
    let forged = stranger.sign(Kind::AccountDeletion, account_deletion(&user, 1));
    let forged = serde_json::to_value(api::Bytes::from(forged.encode())).unwrap();
    hostile.change_answers(move |name, answer| {
        if name == "organization/get" || name == "vault/members" {
            let statements = [forged.clone(), "AAAA".into()];
            answer["deleted"] = statements.to_vec().into();
        }
    });
    admin.sync().unwrap();
    owner.rename_organization(&id, "Changed").unwrap();
    admin.sync().unwrap();
    let members = organization(&admin).members;
    assert_eq!(members.len(), 3);
    assert!(members.iter().all(|m| !m.deleted));
    assert_eq!(count(&admin), 2);

    // Both are gone without having left the organization.
    let refuse_changes = || {
        hostile.handle(|name, request, forward| match name {
            "organization/update" => serde_json::Value::Null,
            _ => forward(request),
        });
    };
    refuse_changes();
    member.delete_account(PASSWORD).unwrap();
    assert!(admin.sync().is_ok());
    let members = organization(&admin).members;
    assert_eq!(members.len(), 3);
    assert!(members.iter().any(|m| m.deleted && m.user_id == user));
    hostile.behave();
    sync(&mut admin);
    assert_eq!(organization(&admin).members.len(), 2);
    assert_eq!(count(&admin), 1);

    refuse_changes();
    admin.delete_account(PASSWORD).unwrap();
    hostile.behave();
    sync(&mut owner);
    assert_eq!(organization(&owner).members.len(), 1);
}

#[test]
fn the_storage_of_organizations_is_limited() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    server.url = hostile.url.clone();
    let (mut owner, _) = register(&server, "ada@example.org");
    let (mut guest, _) = register(&server, "ben@example.org");
    let id = owner.create_organization("Example").unwrap();
    let joined = || server.count("SELECT count(*) FROM org_users");
    let link = owner.invite(&id, "Ben").unwrap();
    guest.join_organization(&link, None).unwrap();
    sync(&mut owner);
    let request = organization(&owner).requests.remove(0);
    owner
        .accept_request(&id, &request.invitation_id, &request.fingerprint)
        .unwrap();
    assert_eq!(server.count("SELECT count(*) FROM org_members"), 2);
    // The guest has asked for it. The owner alone cannot say that.
    assert_eq!(joined(), 2);
    let database = rusqlite::Connection::open(&server.database).unwrap();
    let forget =
        "DELETE FROM org_users WHERE user_id <> (SELECT user_id FROM org_members WHERE role = 2)";
    assert_eq!(database.execute(forget, []), Ok(1));
    // Looking at the invitation is not enough.
    guest.find_person("ada@example.org").unwrap();
    let call = api::GetOrganization {
        org_id: id.into(),
        known: 0,
        invitation: Some(request.invitation_id.into()),
    };
    hostile.call(&call).unwrap();
    assert_eq!(joined(), 1);
    sync(&mut guest);
    assert_eq!(joined(), 2);

    // Members who only read have nothing to upload.
    let vault = owner.create_organization_vault(&id, "Servers").unwrap();
    let user = own_id(&guest);
    let mut upload = |role: Role| {
        owner.share_organization_vault(&vault, &user, role).unwrap();
        sync(&mut guest);
        let call = api::UploadBlobs {
            vault_id: vault.into(),
            blobs: vec![vec![1; 100].into()],
        };
        hostile.call(&call).err()
    };
    assert_eq!(upload(Role::Read), Some(ErrorCode::Forbidden));
    assert_eq!(upload(Role::Write), None);

    owner.remove_organization_member(&id, &user).unwrap();
    assert_eq!(joined(), 1);
    for number in 2..=10 {
        owner.create_organization(&number.to_string()).unwrap();
    }
    assert!(matches!(
        owner.create_organization("Too many"),
        Err(Error::Refused(ErrorCode::StorageFull))
    ));
    owner.delete_organization(&id, PASSWORD).unwrap();
    owner.create_organization("Another").unwrap();
}

#[test]
fn people_who_come_back_have_lost_their_vaults() {
    let server = Server::new(RegistrationMode::Open);
    let [mut owner, mut admin, mut member] = team(&server);
    let id = organization(&owner).id;
    let user = own_id(&member);
    let mut vaults = Vec::new();
    for name in ["Servers", "Offices"] {
        let vault = admin.create_organization_vault(&id, name).unwrap();
        admin
            .share_organization_vault(&vault, &user, Role::Write)
            .unwrap();
        vaults.push(vault);
    }
    sync(&mut member);

    // The admin, who manages the vaults, is away meanwhile.
    owner.remove_organization_member(&id, &user).unwrap();
    member.sync().unwrap();
    admit(&mut owner, &mut member, OrgRole::Member);
    let members = |client: &Client, vault: &Hash| {
        let vaults = client.vaults();
        let vault = vaults.iter().find(|v| v.id == *vault).unwrap();
        vault.members.members.len()
    };
    // Sharing a vault again must not hide that.
    let own = own_id(&owner);
    admin
        .share_organization_vault(&vaults[1], &own, Role::Read)
        .unwrap();
    assert_eq!(members(&admin, &vaults[1]), 2);
    sync(&mut admin);
    assert_eq!(members(&admin, &vaults[0]), 1);
    add_login(&mut admin, &vaults[0], "Router", "x");
    sync(&mut admin);
    member.sync().unwrap();
    for vault in member.vaults().iter().filter(|v| vaults.contains(&v.id)) {
        assert!(!vault.available);
        assert!(titles(&member, &vault.id).is_empty());
    }
}

#[test]
fn keys_are_replaced_when_an_owner_leaves() {
    let server = Server::new(RegistrationMode::Open);
    let [mut ada, mut ben, mut cleo] = team(&server);
    let id = organization(&ada).id;
    for client in [&mut ben, &mut cleo] {
        let user = own_id(client);
        set_role(&mut ada, &user, OrgRole::Owner).unwrap();
        sync(client);
    }
    let vault = ben.create_organization_vault(&id, "Servers").unwrap();
    add_login(&mut ben, &vault, "Router", "x");
    sync(&mut ben);
    let epoch = |client: &Client| {
        let vaults = client.vaults();
        let vault = vaults.iter().find(|v| v.id == vault).unwrap().clone();
        vault.members.number
    };
    let before = epoch(&ben);

    // One of two remaining owners is not enough.
    let user = own_id(&ben);
    sync(&mut cleo);
    cleo.remove_organization_member(&id, &own_id(&ada)).unwrap();
    assert!(ada.sync().is_ok());
    assert!(!organization(&ada).available);
    sync(&mut ben);
    assert!(epoch(&ben) > before);
    sync(&mut cleo);

    // Both have the new keys.
    ben.rename_organization(&id, "From Ben").unwrap();
    cleo.rename_organization(&id, "From Cleo").unwrap();
    assert_eq!(cleo.organization_vaults(&id).unwrap()[0].name, "Servers");
    cleo.remove_organization_member(&id, &user).unwrap();
    cleo.take_over_vault(&id, &vault).unwrap();
    assert_eq!(titles(&cleo, &vault), ["Router"]);
    cleo.rename_organization(&id, "Alone").unwrap();
    assert!(cleo.leave_organization(&id).is_err());
    assert!(cleo.delete_organization(&id, "wrong password").is_err());
    cleo.delete_organization(&id, PASSWORD).unwrap();
    assert_eq!(cleo.vaults().len(), 1);
}

#[test]
fn organizations_survive_a_restored_server() {
    let mut server = Server::new(RegistrationMode::Open);
    let (mut owner, _) = register(&server, "ada@example.org");
    let (mut member, _) = register(&server, "ben@example.org");
    let backup = server.back_up();
    owner.create_organization("Example").unwrap();
    admit(&mut owner, &mut member, OrgRole::Member);
    let id = organization(&owner).id;
    let vault = owner.create_organization_vault(&id, "Servers").unwrap();
    add_login(&mut owner, &vault, "Router", "x");
    owner
        .share_organization_vault(&vault, &own_id(&member), Role::Read)
        .unwrap();
    sync(&mut member);

    server.restore(&backup);
    for client in [&mut owner, &mut member] {
        server.release(client);
        client.reconnect(PASSWORD, None).unwrap();
        client.sync().unwrap();
    }
    sync(&mut owner);
    sync(&mut member);
    assert!(organization(&member).available);
    let known = member.vaults().into_iter().find(|v| v.id == vault);
    assert!(known.unwrap().available);
    assert_eq!(titles(&member, &vault), ["Router"]);
    owner.rename_organization(&id, "Renamed").unwrap();
    sync(&mut member);
    assert_eq!(organization(&member).name, "Renamed");
}

#[test]
fn a_new_identity_needs_a_new_invitation() {
    let server = Server::new(RegistrationMode::Open);
    let [mut owner, mut admin, mut member] = team(&server);
    let id = organization(&owner).id;
    let vault = admin.create_organization_vault(&id, "Servers").unwrap();
    add_login(&mut admin, &vault, "Router", "x");
    admin
        .share_organization_vault(&vault, &own_id(&member), Role::Write)
        .unwrap();
    sync(&mut member);

    let kit = Kit::generate().unwrap();
    member
        .replace_identity(PASSWORD, NEW_PASSWORD, &kit)
        .unwrap();
    member.sync().unwrap();
    assert!(member.organizations().is_empty());

    // Invitations for new people do not replace members.
    let link = admin.invite(&id, "someone").unwrap();
    member.join_organization(&link, None).unwrap();
    sync(&mut admin);
    let info = organization(&admin);
    let known = info.members.iter().find(|m| m.has_new_identity).unwrap();
    let request = &info.requests[0];
    assert_eq!(request.replaces, Some(OrgRole::Member));
    assert!(!request.is_expected);
    assert!(matches!(
        admin.accept_request(&id, &request.invitation_id, &request.fingerprint),
        Err(Error::OtherInvitation)
    ));
    admin
        .cancel_invitation(&id, &request.invitation_id)
        .unwrap();
    let first = info.members.iter().find(|m| m.role == OrgRole::Owner);
    assert!(admin.invite_again(&id, &first.unwrap().user_id).is_err());

    let link = admin.invite_again(&id, &known.user_id).unwrap();
    member.join_organization(&link, None).unwrap();
    sync(&mut admin);
    let request = organization(&admin).requests.remove(0);
    assert!(request.is_expected);
    admin
        .accept_request(&id, &request.invitation_id, &request.fingerprint)
        .unwrap();
    assert!(
        organization(&admin)
            .members
            .iter()
            .all(|m| !m.has_new_identity)
    );
    sync(&mut member);
    assert_eq!(organization(&member).role, Some(OrgRole::Member));
    let login = add_login(&mut member, &vault, "Switch", "x");
    sync(&mut member);
    sync(&mut admin);
    assert_eq!(text(&admin, &vault, &login, "title"), "Switch");
    sync(&mut owner);
}

// Identity providers

fn log_in(client: &mut Client, provider: &IdentityProvider, id: &Hash) -> Result<(), Error> {
    let login = client.start_organization_login(id)?;
    let token = login.finish(&provider.browse(login.url()))?;
    client.log_in_to_organization(id, token)
}

/// Whether the server keeps the client waiting for changes.
fn is_up_to_date(client: &Client) -> bool {
    let (sender, receiver) = std::sync::mpsc::channel();
    let watcher = client.watcher();
    std::thread::spawn(move || sender.send(watcher.wait()));
    let limit = std::time::Duration::from_secs(1);
    receiver.recv_timeout(limit).is_err()
}

fn sso(provider: &IdentityProvider) -> OrgSso {
    OrgSso {
        issuer: provider.issuer.clone(),
        client_id: "vault".into(),
        hours: 1,
        key_server: None,
    }
}

#[test]
fn members_log_in_at_their_identity_provider() {
    let provider = IdentityProvider::start();
    let server = Server::with_issuers(RegistrationMode::Open, vec![provider.issuer.clone()]);
    let [mut owner, mut admin, mut member] = team(&server);
    let id = organization(&owner).id;
    let vault = admin.create_organization_vault(&id, "Servers").unwrap();
    let login = add_login(&mut admin, &vault, "Router", "x");
    admin
        .share_organization_vault(&vault, &own_id(&member), Role::Write)
        .unwrap();
    sync(&mut member);

    assert!(admin.set_sso(&id, Some(sso(&provider))).is_err());
    let other = IdentityProvider::start();
    assert!(matches!(
        owner.set_sso(&id, Some(sso(&other))),
        Err(Error::Refused(ErrorCode::UnknownProvider))
    ));
    owner.set_sso(&id, Some(sso(&provider))).unwrap();
    // Owners are never locked out.
    assert!(!organization(&owner).login_required);
    owner.take_over_vault(&id, &vault).unwrap();
    set(&mut owner, &vault, &login, "password", "y");
    sync(&mut owner);

    // The others keep what they have, but get nothing new.
    sync(&mut member);
    assert!(organization(&member).login_required);
    assert!(member.vaults().iter().all(|v| v.available));
    assert_eq!(text(&member, &vault, &login, "password"), "x");
    set(&mut member, &vault, &login, "title", "New title");
    member.sync().unwrap();
    // They do not ask the server again and again.
    assert!(is_up_to_date(&member));

    provider.set_user("1", "cleo@example.org");
    log_in(&mut member, &provider, &id).unwrap();
    sync(&mut member);
    assert!(!organization(&member).login_required);
    assert_eq!(text(&member, &vault, &login, "password"), "y");
    sync(&mut owner);
    assert_eq!(text(&owner, &vault, &login, "title"), "New title");

    // One person cannot stand for two members.
    sync(&mut admin);
    assert!(admin.invite(&id, "someone").is_err());
    assert!(log_in(&mut admin, &provider, &id).is_err());
    provider.set_user("2", "ben@example.org");
    log_in(&mut admin, &provider, &id).unwrap();
    admin.invite(&id, "someone").unwrap();
    // Tokens name the account they are for.
    let started = member.start_organization_login(&id).unwrap();
    let callback = provider.browse(started.url());
    assert!(
        started
            .finish(&callback.replace("state=", "state=x"))
            .is_err()
    );
    let token = started.finish(&callback).unwrap();
    assert!(admin.log_in_to_organization(&id, token).is_err());

    // Providers that name themselves always have to do it.
    provider.announce_issuer();
    let started = member.start_organization_login(&id).unwrap();
    let callback = provider.browse(started.url());
    assert!(started.finish(&callback).is_err());
    let answer = |issuer: &str| started.finish(&format!("{callback}&iss={issuer}"));
    assert!(answer(&other.issuer).is_err());
    assert!(answer(&provider.issuer).is_ok());

    // Another duration is no reason to log in again.
    let shorter = OrgSso {
        hours: 2,
        ..sso(&provider)
    };
    owner.set_sso(&id, Some(shorter)).unwrap();
    sync(&mut admin);
    let emails = |client: &Client| {
        let members = organization(client).members.into_iter();
        members.filter(|m| m.email.is_some()).count()
    };
    assert!(!organization(&admin).login_required);
    assert_eq!(emails(&admin), 3);
    // Without a login, admins don't learn who is there.
    let database = rusqlite::Connection::open(&server.database).unwrap();
    database
        .execute("UPDATE org_logins SET valid_until = 0", [])
        .unwrap();
    sync(&mut admin);
    assert!(organization(&admin).login_required);
    assert_eq!(emails(&admin), 0);

    owner.set_sso(&id, None).unwrap();
    sync(&mut member);
    assert!(!organization(&member).login_required);
}

/// Runs the key server of an organization and returns its address.
fn key_server(provider: &IdentityProvider, runtime: &Runtime, directory: &TempDir) -> String {
    let key = vault_crypto::StorageKey::from_bytes([7; 32]);
    let path = directory.path().join("keys.db");
    let database = vault_key_server::open_database(&path, &key).unwrap();
    let config = vault_key_server::Config {
        issuer: provider.issuer.clone(),
        client_id: "vault".into(),
        proxies: Default::default(),
        allow_old_logins: false,
    };
    let app = vault_key_server::App::new(database, key, config);
    let listener = runtime.block_on(tokio::net::TcpListener::bind("127.0.0.1:0"));
    let listener = listener.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    runtime.spawn(vault_key_server::serve(app, listener));
    url
}

#[test]
fn a_login_is_enough_with_a_key_server() {
    let provider = IdentityProvider::start();
    let server = Server::with_issuers(
        RegistrationMode::Organizations,
        vec![provider.issuer.clone()],
    );
    let (runtime, keys) = (Runtime::new().unwrap(), TempDir::new().unwrap());
    let key_server = key_server(&provider, &runtime, &keys);
    let database = Database::open(&server.database).unwrap();
    let code = database.create_invite().unwrap();
    let kit = Kit::generate().unwrap();
    let register = |code: Option<&str>| {
        let directory = TempDir::new().unwrap();
        let email = "ada@example.org";
        let client = Client::register(directory.path(), &server.url, email, PASSWORD, &kit, code);
        client.map(|client| Device { directory, client })
    };
    assert!(matches!(
        register(None),
        Err(Error::Refused(ErrorCode::RegistrationClosed))
    ));
    let mut owner = register(Some(&code)).unwrap();
    let id = owner.create_organization("Example").unwrap();
    owner.set_sso(&id, Some(sso(&provider))).unwrap();
    let link = owner.invite(&id, "Bob").unwrap();
    assert!(matches!(
        ManagedSetup::start(&link, None),
        Err(Error::NoKeyServer)
    ));
    let settings = OrgSso {
        key_server: Some(key_server.clone()),
        ..sso(&provider)
    };
    owner.set_sso(&id, Some(settings)).unwrap();

    // The first device needs nothing but the link and a login.
    provider.set_user("bob", "bob@example.org");
    let set_up = || {
        let mut setup = ManagedSetup::start(&link, None).unwrap();
        assert_eq!(setup.organization(), "Example");
        let callback = provider.browse(setup.url());
        setup.finish(&callback).unwrap();
        setup
    };
    let mut setup = set_up();
    assert!(!setup.has_account());
    let email = setup.email().unwrap().to_owned();
    assert_eq!(email, "bob@example.org");
    let directory = TempDir::new().unwrap();
    let mut first = setup
        .open(directory.path(), &email, PASSWORD, None)
        .unwrap();
    assert!(first.is_managed());
    // The invitation is for one person.
    provider.set_user("eve", "eve@example.org");
    let other = TempDir::new().unwrap();
    let result = set_up().open(other.path(), "eve@example.org", PASSWORD, None);
    assert!(matches!(
        result.err(),
        Some(Error::Refused(ErrorCode::RegistrationClosed))
    ));
    provider.set_user("bob", "bob@example.org");
    let login = first.start_invitation_login(&link).unwrap();
    let token = login.finish(&provider.browse(login.url())).unwrap();
    first.join_organization(&link, Some(token.clone())).unwrap();
    sync(&mut owner);
    let request = organization(&owner).requests.remove(0);
    owner
        .accept_request(&id, &request.invitation_id, &request.fingerprint)
        .unwrap();
    first.sync().unwrap();
    let home = first.home().unwrap();
    add_login(&mut first, &home, "Mail", "one");
    first.sync().unwrap();

    // Tokens for the other server are worthless here.
    let body = serde_json::json!({"id_token": token, "public_key": ""}).to_string();
    let http = Http::new(&key_server).unwrap();
    let answer = http.send("/api/v1/keys/open", None, Some(body.as_bytes()));
    assert_eq!(answer.unwrap().0, 401);
    // Others work once.
    let nonce = vault_crypto::key_server_nonce(&[]);
    let send = |again: bool| {
        let login = vault_sso::Provider::discover(&provider.issuer).unwrap();
        let start = if again {
            vault_sso::Provider::log_in_again
        } else {
            vault_sso::Provider::log_in
        };
        let login = start(login, "vault", "digital.wltr.vault:/login", &nonce).unwrap();
        let token = login.finish(&provider.browse(login.url())).unwrap();
        let body = serde_json::json!({"id_token": token, "public_key": ""}).to_string();
        [(); 2].map(|()| {
            let answer = http.send("/api/v1/keys/open", None, Some(body.as_bytes()));
            answer.unwrap().0
        })
    };
    assert_eq!(send(true), [400, 401]);
    // An old login at the provider is not enough.
    assert_eq!(send(false), [401, 401]);
    // Nobody can read the keys in the database.
    let stored = std::fs::read(keys.path().join("keys.db")).unwrap();
    let log = std::fs::read(keys.path().join("keys.db-wal")).unwrap_or_default();
    assert!(![stored, log].concat().windows(8).any(|w| w == b"password"));

    // Later devices work in the same way, also with the used invitation.
    let mut setup = set_up();
    assert!(setup.has_account());
    let second_directory = TempDir::new().unwrap();
    let mut second = setup
        .open(second_directory.path(), "", NEW_PASSWORD, None)
        .unwrap();
    assert_eq!(titles(&second, &home), ["Mail"]);
    assert!(second.is_managed());

    // The key server has to get new keys first.
    let devices = second.devices();
    let lost = devices.iter().find(|(_, own)| !own).unwrap().0;
    let kit = Kit::generate().unwrap();
    assert!(matches!(
        second.remove_devices(&[lost], NEW_PASSWORD, &kit),
        Err(Error::KeyServerLogin)
    ));
    provider.set_user("eve", "eve@example.org");
    let login = second.start_key_login().unwrap();
    let callback = provider.browse(login.url());
    assert!(matches!(
        second.finish_key_login(&login, &callback),
        Err(Error::ChangedIdentity)
    ));
    // Someone who has got the address later is not the same person.
    provider.set_user("mallory", "bob@example.org");
    let login = second.start_key_login().unwrap();
    let callback = provider.browse(login.url());
    assert!(matches!(
        second.finish_key_login(&login, &callback),
        Err(Error::ChangedIdentity)
    ));
    provider.set_user("bob", "bob@example.org");
    let login = second.start_key_login().unwrap();
    let callback = provider.browse(login.url());
    second.finish_key_login(&login, &callback).unwrap();
    second.remove_devices(&[lost], NEW_PASSWORD, &kit).unwrap();
    assert!(first.sync().is_err());
    let third_directory = TempDir::new().unwrap();
    let mut third = set_up()
        .open(third_directory.path(), "", PASSWORD, None)
        .unwrap();
    assert_eq!(titles(&third, &home), ["Mail"]);

    // With a master password, the organization has no access anymore.
    let kit = Kit::generate().unwrap();
    third.change_password(PASSWORD, PASSWORD, &kit).unwrap();
    assert!(!third.is_managed());
    let directory = TempDir::new().unwrap();
    assert!(matches!(
        set_up().open(directory.path(), "", PASSWORD, None),
        Err(Error::KeysReplaced)
    ));
}

#[test]
fn new_devices_of_managed_accounts_notice_an_old_state() {
    let provider = IdentityProvider::start();
    let mut server = Server::with_issuers(RegistrationMode::Open, vec![provider.issuer.clone()]);
    let (runtime, keys) = (Runtime::new().unwrap(), TempDir::new().unwrap());
    let key_server = key_server(&provider, &runtime, &keys);
    let (mut owner, _) = register(&server, "ada@example.org");
    let id = owner.create_organization("Example").unwrap();
    let settings = OrgSso {
        key_server: Some(key_server),
        ..sso(&provider)
    };
    owner.set_sso(&id, Some(settings)).unwrap();
    let link = owner.invite(&id, "Bob").unwrap();
    provider.set_user("bob", "bob@example.org");
    let set_up = |directory: &TempDir| {
        let mut setup = ManagedSetup::start(&link, None).unwrap();
        setup.finish(&provider.browse(setup.url())).unwrap();
        setup.open(directory.path(), "bob@example.org", PASSWORD, None)
    };
    let directories = [(); 4].map(|()| TempDir::new().unwrap());
    set_up(&directories[0]).unwrap().sync().unwrap();
    let mut second = set_up(&directories[1]).unwrap();

    let backup = server.back_up();
    let lost = second.devices().iter().find(|(_, own)| !own).unwrap().0;
    let login = second.start_key_login().unwrap();
    let callback = provider.browse(login.url());
    second.finish_key_login(&login, &callback).unwrap();
    let kit = Kit::generate().unwrap();
    second.remove_devices(&[lost], PASSWORD, &kit).unwrap();
    set_up(&directories[2]).unwrap();

    // The server goes back to the time before the device was removed, and acts
    // as if nothing had happened.
    server.restore(&backup);
    let database = rusqlite::Connection::open(&server.database).unwrap();
    database
        .execute("UPDATE users SET status = 'active'", [])
        .unwrap();
    assert!(matches!(set_up(&directories[3]), Err(Error::KeysReplaced)));
}

#[test]
fn managed_accounts_are_not_created_twice() {
    let provider = IdentityProvider::start();
    let server = Server::with_issuers(RegistrationMode::Open, vec![provider.issuer.clone()]);
    let (runtime, keys) = (Runtime::new().unwrap(), TempDir::new().unwrap());
    let key_server = HostileServer::start(&key_server(&provider, &runtime, &keys));
    let (mut owner, _) = register(&server, "ada@example.org");
    let id = owner.create_organization("Example").unwrap();
    let settings = OrgSso {
        key_server: Some(key_server.url.clone()),
        ..sso(&provider)
    };
    owner.set_sso(&id, Some(settings)).unwrap();
    let link = owner.invite(&id, "Bob").unwrap();
    provider.set_user("bob", "bob@example.org");
    let set_up = |directory: &TempDir| {
        let mut setup = ManagedSetup::start(&link, None).unwrap();
        setup.finish(&provider.browse(setup.url())).unwrap();
        setup.open(directory.path(), "bob@example.org", PASSWORD, None)
    };

    // The key server does not learn that the account exists.
    key_server.handle(|name, request, forward| {
        if name == "keys/store" && !request["account"]["logins"][0]["state"].is_null() {
            return serde_json::Value::Null;
        }
        forward(request)
    });
    let directory = TempDir::new().unwrap();
    assert!(matches!(set_up(&directory), Err(Error::Response)));
    assert!(!Client::exists(directory.path()).unwrap());
    assert_eq!(server.count("SELECT count(*) FROM users"), 2);
    assert!(matches!(set_up(&directory), Err(Error::Response)));

    key_server.behave();
    let mut client = set_up(&directory).unwrap();
    assert!(client.is_managed());
    sync(&mut client);
    drop(client);
    assert_eq!(server.count("SELECT count(*) FROM users"), 2);

    // From now on, a server cannot act as if there was no account.
    let database = rusqlite::Connection::open(&server.database).unwrap();
    let rename = "UPDATE users SET email = 'x' WHERE email = 'bob@example.org'";
    database.execute(rename, []).unwrap();
    let other = TempDir::new().unwrap();
    assert!(matches!(set_up(&other), Err(Error::KeysReplaced)));
    assert_eq!(server.count("SELECT count(*) FROM users"), 2);
}

#[test]
fn interrupted_setups_keep_their_keys() {
    let provider = IdentityProvider::start();
    let server = Server::with_issuers(RegistrationMode::Open, vec![provider.issuer.clone()]);
    let (runtime, keys) = (Runtime::new().unwrap(), TempDir::new().unwrap());
    let key_server = HostileServer::start(&key_server(&provider, &runtime, &keys));
    let (mut owner, _) = register(&server, "ada@example.org");
    let id = owner.create_organization("Example").unwrap();
    let settings = OrgSso {
        key_server: Some(key_server.url.clone()),
        ..sso(&provider)
    };
    owner.set_sso(&id, Some(settings)).unwrap();
    let link = owner.invite(&id, "Bob").unwrap();
    provider.set_user("bob", "bob@example.org");

    let stored = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = stored.clone();
    key_server.handle(move |name, request, forward| {
        if name == "keys/store" {
            let login = request["account"]["logins"][0].clone();
            seen.lock().unwrap().push(login["secret_key"].clone());
        }
        forward(request)
    });
    let mut setup = ManagedSetup::start(&link, None).unwrap();
    setup.finish(&provider.browse(setup.url())).unwrap();
    let directory = TempDir::new().unwrap();
    // Someone else has this address, so the person corrects it.
    let mut open = |email: &str| setup.open(directory.path(), email, PASSWORD, None);
    for _ in 0..2 {
        assert!(matches!(
            open("ada@example.org"),
            Err(Error::Refused(ErrorCode::Taken))
        ));
    }
    let client = open("bob@example.org").unwrap();
    assert_eq!(client.email(), "bob@example.org");
    let stored = stored.lock().unwrap();
    assert!(stored.len() >= 3);
    assert!(stored.iter().all(|key| *key == stored[0]));

    // Another device gets in with them.
    let mut setup = ManagedSetup::start(&link, None).unwrap();
    setup.finish(&provider.browse(setup.url())).unwrap();
    assert!(setup.has_account());
    let directory = TempDir::new().unwrap();
    setup.open(directory.path(), "", PASSWORD, None).unwrap();
}

#[test]
fn lost_answers_do_not_end_a_setup() {
    let provider = IdentityProvider::start();
    let server = Server::with_issuers(RegistrationMode::Open, vec![provider.issuer.clone()]);
    let (runtime, keys) = (Runtime::new().unwrap(), TempDir::new().unwrap());
    let key_server = HostileServer::start(&key_server(&provider, &runtime, &keys));
    let (mut owner, _) = register(&server, "ada@example.org");
    let id = owner.create_organization("Example").unwrap();
    let settings = OrgSso {
        key_server: Some(key_server.url.clone()),
        ..sso(&provider)
    };
    owner.set_sso(&id, Some(settings)).unwrap();
    let link = owner.invite(&id, "Bob").unwrap();
    provider.set_user("bob", "bob@example.org");

    key_server.handle(|name, request, forward| {
        let answer = forward(request);
        if name == "keys/store" {
            return serde_json::Value::Null;
        }
        answer
    });
    let mut setup = ManagedSetup::start(&link, None).unwrap();
    setup.finish(&provider.browse(setup.url())).unwrap();
    let directory = TempDir::new().unwrap();
    let mut open = || setup.open(directory.path(), "bob@example.org", PASSWORD, None);
    assert!(matches!(open(), Err(Error::Response)));
    key_server.behave();
    let mut client = open().unwrap();
    sync(&mut client);

    // The key server does not learn that the keys were replaced.
    let log_in = |client: &mut Client| {
        let login = client.start_key_login().unwrap();
        let callback = provider.browse(login.url());
        client.finish_key_login(&login, &callback)
    };
    log_in(&mut client).unwrap();
    key_server.handle(|name, request, forward| {
        let logins = request["account"]["logins"].as_array().map(Vec::len);
        if name == "keys/store" && logins == Some(1) {
            return serde_json::Value::Null;
        }
        forward(request)
    });
    let lost = [];
    let kit = Kit::generate().unwrap();
    client.remove_devices(&lost, PASSWORD, &kit).unwrap();
    key_server.behave();
    let count = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = count.clone();
    key_server.handle(move |name, request, forward| {
        if name == "keys/store" {
            let logins = request["account"]["logins"].as_array().map(Vec::len);
            seen.lock().unwrap().push(logins);
        }
        forward(request)
    });
    // Much later, any other login makes up for it.
    let database = rusqlite::Connection::open(keys.path().join("keys.db")).unwrap();
    database
        .execute("UPDATE accounts SET updated_at = 0", [])
        .unwrap();
    log_in(&mut client).unwrap();
    client.sync().unwrap();
    client.sync().unwrap();
    assert_eq!(*count.lock().unwrap(), [Some(1)]);

    // The organization has lost the keys, and the person has a new address.
    database.execute("DELETE FROM accounts", []).unwrap();
    provider.set_user("eve", "eve@example.org");
    assert!(matches!(log_in(&mut client), Err(Error::ChangedIdentity)));
    provider.set_user("bob", "robert@example.org");
    log_in(&mut client).unwrap();
    let kit = Kit::generate().unwrap();
    client.remove_devices(&lost, PASSWORD, &kit).unwrap();
}

#[test]
fn managed_accounts_can_be_deleted_and_created_again() {
    let provider = IdentityProvider::start();
    let server = Server::with_issuers(RegistrationMode::Open, vec![provider.issuer.clone()]);
    let (runtime, keys) = (Runtime::new().unwrap(), TempDir::new().unwrap());
    let key_server = key_server(&provider, &runtime, &keys);
    let (mut owner, _) = register(&server, "ada@example.org");
    let id = owner.create_organization("Example").unwrap();
    let settings = OrgSso {
        key_server: Some(key_server),
        ..sso(&provider)
    };
    owner.set_sso(&id, Some(settings)).unwrap();
    let link = owner.invite(&id, "Bob").unwrap();
    provider.set_user("bob", "bob@example.org");
    let set_up = |directory: &TempDir| {
        let mut setup = ManagedSetup::start(&link, None).unwrap();
        setup.finish(&provider.browse(setup.url())).unwrap();
        assert!(!setup.has_account());
        setup
            .open(directory.path(), "bob@example.org", PASSWORD, None)
            .unwrap()
    };
    let directory = TempDir::new().unwrap();
    let mut client = set_up(&directory);
    let fingerprint = client.fingerprint();
    assert!(matches!(
        client.delete_account(PASSWORD),
        Err(Error::KeyServerLogin)
    ));
    let login = client.start_key_login().unwrap();
    let callback = provider.browse(login.url());
    client.finish_key_login(&login, &callback).unwrap();
    assert!(client.delete_account(PASSWORD).unwrap());
    drop(client);
    assert_ne!(set_up(&directory).fingerprint(), fingerprint);
}

#[test]
fn admins_see_who_wants_to_join() {
    let provider = IdentityProvider::start();
    let server = Server::with_issuers(RegistrationMode::Open, vec![provider.issuer.clone()]);
    let (mut owner, _) = register(&server, "ada@example.org");
    let (mut member, _) = register(&server, "private-address@example.com");
    let id = owner.create_organization("Example").unwrap();
    owner.set_sso(&id, Some(sso(&provider))).unwrap();
    let link = owner.invite(&id, "Cleo").unwrap();
    let preview = member.preview_invitation(&link).unwrap();
    assert_eq!(preview.sso, Some(sso(&provider)));
    assert!(member.join_organization(&link, None).is_err());

    // The server cannot check this. The admin does.
    member
        .join_organization(&link, Some("invalid".into()))
        .unwrap();
    sync(&mut owner);
    let request = organization(&owner).requests.remove(0);
    assert_eq!(request.login, None);
    assert!(matches!(
        owner.accept_request(&id, &request.invitation_id, &request.fingerprint),
        Err(Error::MissingLogin)
    ));

    provider.set_user("1", "cleo@example.org");
    let login = member.start_invitation_login(&link).unwrap();
    let token = login.finish(&provider.browse(login.url())).unwrap();
    member.join_organization(&link, Some(token)).unwrap();
    sync(&mut owner);
    let request = organization(&owner).requests.remove(0);
    assert_eq!(request.login.as_deref(), Some("cleo@example.org"));
    owner
        .accept_request(&id, &request.invitation_id, &request.fingerprint)
        .unwrap();
    sync(&mut member);
    assert!(organization(&member).login_required);
    log_in(&mut member, &provider, &id).unwrap();
    assert!(!organization(&member).login_required);
}

#[test]
fn a_service_adds_people_after_their_login() {
    let provider = IdentityProvider::start();
    let server = Server::with_issuers(RegistrationMode::Open, vec![provider.issuer.clone()]);
    let [mut owner, mut admin, mut member] = team(&server);
    let (mut service, _) = register(&server, "service@example.org");
    let (mut dan, _) = register(&server, "dan@example.org");
    let (mut eve, _) = register(&server, "eve@example.org");
    let id = organization(&owner).id;
    owner.set_sso(&id, Some(sso(&provider))).unwrap();

    let link = owner.invite(&id, "Service").unwrap();
    service.join_as_service(&link).unwrap();
    sync(&mut owner);
    let request = organization(&owner).requests.remove(0);
    owner
        .accept_service(&id, &request.invitation_id, &request.fingerprint)
        .unwrap();
    sync(&mut service);
    assert_eq!(organization(&service).role, Some(OrgRole::Confirmer));
    assert!(!organization(&service).login_required);
    assert!(service.invite(&id, "someone").is_err());
    assert!(owner.open_invitation(&id).is_err());
    let vault = owner.create_organization_vault(&id, "Servers").unwrap();
    let share = owner.share_organization_vault(&vault, &own_id(&service), Role::Read);
    assert!(share.is_err());

    // Many people can use the same link, but not without a login.
    let link = service.open_invitation(&id).unwrap();
    assert_eq!(service.open_invitation(&id).unwrap(), link);
    assert!(service.confirm_requests(&id).unwrap().is_empty());
    let join = |client: &mut Client, subject: &str, address: &str| {
        provider.set_user(subject, address);
        let login = client.start_invitation_login(&link).unwrap();
        let token = login.finish(&provider.browse(login.url())).unwrap();
        client.join_organization(&link, Some(token)).map(drop)
    };
    join(&mut dan, "4", "dan@example.org").unwrap();
    assert!(join(&mut member, "5", "cleo@example.org").is_err());
    assert!(eve.join_organization(&link, None).is_err());
    eve.join_organization(&link, Some("invalid".into()))
        .unwrap();
    assert_eq!(service.confirm_requests(&id).unwrap(), ["dan@example.org"]);
    sync(&mut dan);
    assert_eq!(organization(&dan).role, Some(OrgRole::Member));
    log_in(&mut dan, &provider, &id).unwrap();
    assert!(eve.sync().is_ok());
    assert!(eve.organizations().is_empty());
    assert!(organization(&service).requests.is_empty());
    join(&mut eve, "5", "eve@example.org").unwrap();
    assert_eq!(service.confirm_requests(&id).unwrap(), ["eve@example.org"]);

    // It cannot remove anyone, and only owners can end it.
    let user = own_id(&service);
    let target = own_id(&dan);
    assert!(service.remove_organization_member(&id, &target).is_err());
    provider.set_user("2", "ben@example.org");
    sync(&mut admin);
    log_in(&mut admin, &provider, &id).unwrap();
    assert!(admin.remove_organization_member(&id, &user).is_err());
    owner.remove_organization_member(&id, &user).unwrap();
    assert!(service.confirm_requests(&id).is_err());
    let (mut fay, _) = register(&server, "fay@example.org");
    assert!(fay.preview_invitation(&link).is_err());
    assert!(fay.join_organization(&link, Some("x".into())).is_err());
}

#[test]
fn identity_providers_can_end_access() {
    let provider = IdentityProvider::start();
    let server = Server::with_issuers(RegistrationMode::Open, vec![provider.issuer.clone()]);
    let [mut owner, mut admin, mut member] = team(&server);
    let id = organization(&owner).id;
    let vault = admin.create_organization_vault(&id, "Servers").unwrap();
    admin
        .share_organization_vault(&vault, &own_id(&member), Role::Write)
        .unwrap();
    owner.set_sso(&id, Some(sso(&provider))).unwrap();
    provider.set_user("1", "cleo@example.org");
    sync(&mut member);
    log_in(&mut member, &provider, &id).unwrap();
    sync(&mut member);

    assert!(admin.set_provisioning(&id, true).is_err());
    let token = owner.set_provisioning(&id, true).unwrap().unwrap();
    let scim = |method: &str, path: &str, body: &str| {
        identity_provider::send(
            &server.url,
            method,
            &format!("/scim/v2/{path}"),
            &token,
            body,
        )
    };
    let (status, created) = scim("POST", "Users", r#"{"userName": "Cleo@example.org"}"#);
    assert_eq!((status, created["active"].as_bool()), (201, Some(true)));
    assert_eq!(
        scim("POST", "Users", r#"{"userName": "cleo@example.org"}"#).0,
        409
    );
    assert_eq!(
        scim("POST", "Users", r#"{"userName": "dan@example.org"}"#).0,
        201
    );
    let found = scim(
        "GET",
        "Users?filter=userName%20eq%20%22CLEO@example.org%22",
        "",
    )
    .1;
    assert_eq!(found["totalResults"], 1);
    assert_eq!(found["Resources"][0]["id"], created["id"]);
    assert_eq!(scim("GET", "Users", "").1["totalResults"], 2);
    assert_eq!(scim("GET", "Users?filter=title%20eq%20%22x%22", "").0, 400);
    let wrong = identity_provider::send(&server.url, "GET", "/scim/v2/Users", "wrong", "");
    assert_eq!(wrong.0, 401);
    sync(&mut owner);
    assert_eq!(organization(&owner).expected, ["dan@example.org"]);

    let path = format!("Users/{}", created["id"].as_str().unwrap());
    let change = r#"{"Operations": [{"op": "Replace", "path": "active", "value": "False"}]}"#;
    let (status, changed) = scim("PATCH", &path, change);
    assert_eq!((status, changed["active"].as_bool()), (200, Some(false)));
    member.sync().unwrap();
    assert!(!organization(&member).available);
    assert!(log_in(&mut member, &provider, &id).is_err());
    sync(&mut owner);
    let members = organization(&owner).members;
    let ended = members.iter().find(|m| m.deactivated).unwrap();
    assert_eq!(ended.user_id, own_id(&member));

    // Back again, and gone for good.
    let change = r#"{"Operations": [{"op": "replace", "value": {"active": true}}]}"#;
    assert_eq!(scim("PATCH", &path, change).0, 200);
    sync(&mut member);
    assert!(organization(&member).available);
    assert_eq!(scim("DELETE", &path, "").0, 204);
    member.sync().unwrap();
    assert!(!organization(&member).available);
    let user = own_id(&member);
    owner.remove_organization_member(&id, &user).unwrap();

    assert_eq!(owner.set_provisioning(&id, false).unwrap(), None);
    assert_eq!(scim("GET", "Users", "").0, 401);
    assert!(organization(&owner).expected.is_empty());
}

#[test]
fn strangers_cannot_make_the_server_wait_for_a_body() {
    use std::io::{Read, Write};
    let server = Server::new(RegistrationMode::Open);
    let address = server.url.strip_prefix("http://").unwrap();
    let mut stream = std::net::TcpStream::connect(address).unwrap();
    let timeout = std::time::Duration::from_secs(5);
    stream.set_read_timeout(Some(timeout)).unwrap();
    let request = "POST /scim/v2/Users HTTP/1.1\r\nHost: a\r\nAuthorization: Bearer wrong\r\n\
                   Content-Length: 60000\r\n\r\n";
    stream.write_all(request.as_bytes()).unwrap();
    let mut answer = [0; 12];
    stream.read_exact(&mut answer).unwrap();
    assert_eq!(&answer, b"HTTP/1.1 401");
}

#[test]
fn providers_manage_a_list_of_people() {
    let provider = IdentityProvider::start();
    let server = Server::with_issuers(RegistrationMode::Open, vec![provider.issuer.clone()]);
    let (mut owner, _) = register(&server, "ada@example.org");
    let id = owner.create_organization("Example").unwrap();
    owner.set_sso(&id, Some(sso(&provider))).unwrap();
    let token = owner.set_provisioning(&id, true).unwrap().unwrap();
    let scim = |method: &str, path: &str, body: &str| {
        let path = format!("/scim/v2/{path}");
        identity_provider::send(&server.url, method, &path, &token, body)
    };
    let (status, config) = scim("GET", "ServiceProviderConfig", "");
    assert_eq!((status, &config["patch"]["supported"]), (200, &true.into()));

    let people = ["ben", "cleo", "dan"].map(|name| {
        let body = format!(r#"{{"userName": "{name}@example.org", "externalId": "x-{name}"}}"#);
        let (status, person) = scim("POST", "Users", &body);
        assert_eq!(status, 201);
        person["id"].as_str().unwrap().to_owned()
    });
    let page = scim("GET", "Users?startIndex=2&count=1", "").1;
    assert_eq!(
        (&page["totalResults"], &page["itemsPerPage"]),
        (&3.into(), &1.into())
    );
    assert_eq!(page["Resources"][0]["id"], people[1]);
    let found = scim("GET", "Users?filter=externalId%20eq%20%22x-dan%22", "").1;
    assert_eq!(found["Resources"][0]["id"], people[2]);
    for filter in ["userName", "userName%20ne%20%22x%22", "userName%20eq%20x"] {
        assert_eq!(scim("GET", &format!("Users?filter={filter}"), "").0, 400);
    }

    let path = format!("Users/{}", people[0]);
    assert_eq!(scim("GET", &path, "").1["externalId"], "x-ben");
    assert_eq!(scim("GET", "Users/nonsense", "").0, 404);
    assert_eq!(scim("GET", "Users/AAAAAAAAAAAAAAAAAAAAAA", "").0, 404);
    // Replacing removes what is not mentioned.
    let (status, replaced) = scim(
        "PUT",
        &path,
        r#"{"userName": "Bea@example.org", "active": "True", "title": "x"}"#,
    );
    assert_eq!(
        (status, &replaced["userName"]),
        (200, &"bea@example.org".into())
    );
    assert!(replaced.get("externalId").is_none());

    let patch = |operation: &str| {
        let body = format!(r#"{{"Operations": [{operation}]}}"#);
        scim("PATCH", &path, &body)
    };
    let changed = patch(r#"{"op": "add", "path": "externalId", "value": "y"}"#).1;
    assert_eq!(changed["externalId"], "y");
    for operation in [
        r#"{"op": "remove", "path": "externalId"}"#,
        r#"{"op": "remove", "path": "title"}"#,
        r#"{"op": "replace", "value": {"externalId": null}}"#,
    ] {
        let (status, changed) = patch(operation);
        assert_eq!(status, 200, "{operation}");
        assert!(changed.get("externalId").is_none());
    }
    let long = "x".repeat(501);
    for operation in [
        r#"{"op": "remove", "path": "active"}"#,
        r#"{"op": "move", "path": "externalId"}"#,
        r#"{"path": "externalId", "value": "x"}"#,
        r#"{"op": "add", "value": "x"}"#,
        r#"{"op": "replace", "path": "active", "value": 1}"#,
        r#"{"op": "replace", "path": "active", "value": "maybe"}"#,
        r#"{"op": "replace", "path": "userName", "value": " "}"#,
        r#"{"op": "replace", "path": "userName", "value": "b\u200ben@example.org"}"#,
        r#"{"op": "replace", "path": "externalId", "value": "x\u202e"}"#,
        &format!(r#"{{"op": "replace", "path": "userName", "value": "{long}"}}"#),
    ] {
        assert_eq!(patch(operation).0, 400, "{operation}");
    }
    let taken = r#"{"op": "replace", "path": "userName", "value": "cleo@example.org"}"#;
    assert_eq!(patch(taken).0, 409);
    for body in ["{", "[]", "{}"] {
        assert_eq!(scim("PATCH", &path, body).0, 400, "{body}");
        assert_eq!(scim("POST", "Users", body).0, 400, "{body}");
    }

    // From before such names were refused.
    let database = rusqlite::Connection::open(&server.database).unwrap();
    let rename = "UPDATE org_people SET user_name = ?1 WHERE user_name = ?2";
    let hidden = "c\u{200b}leo@example.org";
    database
        .execute(rename, [hidden, "cleo@example.org"])
        .unwrap();
    let cleo = format!("Users/{}", people[1]);
    for (active, name, status) in [
        (true, "C\u{200b}leo@example.org", 400),
        (false, "c\u{200b}\u{200b}leo@example.org", 400),
        (false, "C\u{200b}leo@example.org", 200),
    ] {
        let body = format!(r#"{{"userName": "{name}", "active": {active}}}"#);
        assert_eq!(scim("PUT", &cleo, &body).0, status, "{body}");
    }
    assert_eq!(scim("GET", &cleo, "").1["active"], false);

    let rename = "UPDATE org_people SET external_id = ?1, active = 1 WHERE user_name = ?2";
    database.execute(rename, ["x\u{200b}", hidden]).unwrap();
    for (active, id, status) in [
        (true, "x\u{200b}", 400),
        (false, "x\u{200b}\u{200b}", 400),
        (false, "x\u{200b}", 200),
    ] {
        let body = format!(r#"{{"externalId": "{id}", "active": {active}}}"#);
        assert_eq!(scim("PUT", &cleo, &body).0, status, "{body}");
    }
    assert_eq!(scim("GET", &cleo, "").1["externalId"], "x\u{200b}");

    // Someone who comes back is the same person.
    assert_eq!(scim("DELETE", &path, "").0, 204);
    let (status, back) = scim("POST", "Users", r#"{"userName": "bea@example.org"}"#);
    assert_eq!((status, &back["id"]), (201, &people[0].as_str().into()));
    assert_eq!(back["active"], true);
}

// Servers that attack their clients

/// A history of a vault that the server has made up. It names a key of the
/// server as the owner and is newer than the real one.
fn forged_vault(
    vault: &Hash,
    victim: &Member,
    bundle: &KeyBundle,
) -> (api::Bytes, api::VaultState) {
    let (server, key) = (Identity::generate().unwrap(), VaultKey::generate().unwrap());
    let mut members = vec![
        Member {
            user_id: [9; 16],
            fingerprint: server.fingerprint(),
            role: Role::Owner,
        },
        Member {
            role: Role::Write,
            ..victim.clone()
        },
    ];
    members.sort_by_key(|m| m.user_id);
    let list = MemberList {
        vault_id: *vault,
        number: 0,
        previous: None,
        members,
        organization: None,
    };
    let (item_list, items_root) = ItemList::default().seal(&key, vault, 1).unwrap();
    let manifest = Manifest {
        vault_id: *vault,
        seq: 1,
        key_epoch: 2,
        parents: Vec::new(),
        items_root,
        list_number: 0,
        list_hash: list.hash(),
    };
    let share = Share::create(&server, bundle, vault, 2, Role::Write, &key).unwrap();
    let state = api::VaultState {
        more: false,
        genesis: api::Bytes::default(),
        lists: Vec::new(),
        manifest: server
            .sign(Kind::Manifest, manifest.encode())
            .encode()
            .into(),
        headers: Vec::new(),
        item_list: item_list.into(),
        grants: vec![api::Grant {
            user_id: victim.user_id.into(),
            key_epoch: 2,
            kind: api::GrantKind::Share,
            data: share.encode().into(),
        }],
    };
    let list = server.sign(Kind::MemberList, list.encode());
    (list.encode().into(), state)
}

#[test]
fn servers_cannot_plant_a_member_list() {
    let server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    let (mut a, kit) = register(&server, "ada@example.org");
    let home = a.home().unwrap();
    add_login(&mut a, &home, "Mail", "secret");
    sync(&mut a);

    let victim = a.vaults()[0].members.members[0].clone();
    let found = Arc::new(std::sync::Mutex::new(None));
    let shared = found.clone();
    hostile.change_answers(move |name, answer| {
        if name == "account/get" {
            let account: api::Account = serde_json::from_value(answer.clone()).unwrap();
            let bundle = Signed::decode(&account.credentials.key_bundle.0).unwrap();
            let (user_id, signer) = (victim.user_id, victim.fingerprint);
            let bundle = KeyBundle::verify(&bundle, &user_id, &signer, 1).unwrap();
            *shared.lock().unwrap() = Some(forged_vault(&home, &victim, &bundle));
        }
        if name == "vault/pull" {
            let forged = shared.lock().unwrap();
            let list = serde_json::to_value(&forged.as_ref().unwrap().0).unwrap();
            answer["lists"].as_array_mut().unwrap().push(list);
        }
    });
    let directory = TempDir::new().unwrap();
    let email = "ada@example.org";
    let client = Client::sign_in(
        directory.path(),
        &hostile.url,
        email,
        PASSWORD,
        &kit.secret_key,
    );
    assert!(client.unwrap().vaults().is_empty());

    // After a restart, the server shows the history that goes with the list.
    let pushed = Arc::new(AtomicBool::new(false));
    let was_pushed = pushed.clone();
    let (_, forged) = found.lock().unwrap().take().unwrap();
    hostile.handle(move |name, request, forward| {
        if name == "vault/push" {
            was_pushed.store(true, Ordering::SeqCst);
        }
        let mut answer = forward(request);
        if name == "vault/pull" {
            let genesis = answer["genesis"].take();
            answer = serde_json::to_value(&forged).unwrap();
            answer["genesis"] = genesis;
        }
        answer
    });
    let mut client = Client::unlock(directory.path(), PASSWORD).unwrap();
    assert!(!client.sync().unwrap().problems.is_empty());
    assert!(!pushed.load(Ordering::SeqCst));

    // Nothing is left of it with an honest server.
    hostile.behave();
    sync(&mut client);
    assert_eq!(titles(&client, &home), ["Mail"]);
}

#[test]
fn servers_cannot_bring_back_old_states_of_an_organization() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    server.url = hostile.url.clone();
    let [mut owner, mut second, _member] = team(&server);
    let id = organization(&owner).id;
    let lost = own_id(&second);
    set_role(&mut owner, &lost, OrgRole::Owner).unwrap();
    sync(&mut second);
    let states = Arc::new(std::sync::Mutex::new(serde_json::Value::Null));
    let known = states.clone();
    hostile.handle(move |name, request, forward| {
        if name == "organization/get" {
            request["known"] = 0.into();
            let answer = forward(request);
            *known.lock().unwrap() = answer["states"].clone();
            return answer;
        }
        forward(request)
    });
    second.rename_organization(&id, "Known to both").unwrap();
    sync(&mut owner);
    let old = states.lock().unwrap().as_array().unwrap().last().cloned();
    hostile.behave();

    owner.remove_organization_member(&id, &lost).unwrap();
    owner.rename_organization(&id, "Newest").unwrap();
    let newest = organization(&owner);
    assert!(newest.members.iter().all(|m| m.user_id != lost));
    let old = serde_json::Value::from(vec![old.unwrap()]);
    hostile.change_answers(move |name, answer| {
        if name == "organization/get" {
            answer["states"] = old.clone();
        }
    });
    owner.sync().unwrap();
    let Device { directory, client } = owner;
    drop(client);
    let mut owner = Client::unlock(directory.path(), PASSWORD).unwrap();
    assert_eq!(organization(&owner).name, "Newest");
    assert_eq!(organization(&owner).members, newest.members);

    hostile.behave();
    sync(&mut owner);
    owner.rename_organization(&id, "Even newer").unwrap();
}

#[test]
fn two_histories_of_an_organization_stop_all_changes() {
    let mut server = Server::new(RegistrationMode::Open);
    let (mut owner, kit) = register(&server, "ada@example.org");
    let (mut admin, _) = register(&server, "ben@example.org");
    let (mut member, _) = register(&server, "cleo@example.org");
    let id = owner.create_organization("Example").unwrap();
    admit(&mut owner, &mut admin, OrgRole::Admin);
    admit(&mut owner, &mut member, OrgRole::Member);
    sync(&mut admin);
    let vault = owner.create_organization_vault(&id, "Servers").unwrap();
    let mut second = sign_in(&server, "ada@example.org", &kit.secret_key);
    let (ben, cleo) = (own_id(&admin), own_id(&member));
    let old = server.remember("old.db");
    owner.remove_organization_member(&id, &ben).unwrap();
    let new = server.remember("new.db");

    server.show(&old);
    admin.remove_organization_member(&id, &cleo).unwrap();
    let hidden = server.remember("hidden.db");
    sync(&mut second);
    assert_eq!(organization(&second).members.len(), 2);

    let diverged = |result: Result<(), Error>| {
        matches!(
            result,
            Err(Error::State(vault_state::Error::DivergedOrganization))
        )
    };
    server.show(&new);
    assert_eq!(second.sync().unwrap().problems.len(), 1);
    let Device { directory, client } = second;
    drop(client);
    let mut second = Client::unlock(directory.path(), PASSWORD).unwrap();
    assert_eq!(second.sync().unwrap().problems.len(), 1);
    assert!(diverged(second.invite(&id, "Dora").map(|_| ())));
    assert!(diverged(
        second.create_organization_vault(&id, "Other").map(|_| ())
    ));
    assert!(diverged(second.share_organization_vault(
        &vault,
        &ben,
        Role::Write
    )));
    add_login(&mut second, &vault, "Router", "x");
    assert!(second.sync().unwrap().problems.len() > 1);
    assert!(diverged(second.cancel_invitation(&id, &[1; 16])));
    assert!(diverged(second.set_provisioning(&id, true).map(|_| ())));

    let info = organization(&second);
    assert!(info.diverged && !info.available);

    // The server alone cannot make that last.
    server.show(&hidden);
    sync(&mut second);
    let info = organization(&second);
    assert!(!info.diverged && info.available);

    // Otherwise the user has to start again.
    server.show(&new);
    assert_eq!(second.sync().unwrap().problems.len(), 1);
    second.leave_organization(&id).unwrap();
    assert!(second.organizations().is_empty());
    assert!(second.sync().unwrap().problems.is_empty());
}

/// Answers for one vault as they were at some time.
fn freeze(hostile: &HostileServer, vault: &Hash, answer: serde_json::Value) {
    let id = serde_json::to_value(api::Hash::from(*vault)).unwrap();
    hostile.handle(move |name, request, forward| {
        if name == "vault/pull" && request["vault_id"] == id {
            return answer.clone();
        }
        forward(request)
    });
}

fn pull(hostile: &HostileServer, vault: &Hash) -> serde_json::Value {
    let call = api::Pull {
        vault_id: (*vault).into(),
        known: None,
        list_number: 0,
    };
    serde_json::to_value(hostile.call(&call).unwrap()).unwrap()
}

#[test]
fn devices_lead_each_other_to_the_same_history_of_an_organization() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    let (mut owner, kit) = register(&server, "ada@example.org");
    let (mut admin, _) = register(&server, "ben@example.org");
    let (mut member, _) = register(&server, "cleo@example.org");
    let id = owner.create_organization("Example").unwrap();
    admit(&mut owner, &mut admin, OrgRole::Admin);
    admit(&mut owner, &mut member, OrgRole::Member);
    sync(&mut admin);
    let vault = owner.create_organization_vault(&id, "Servers").unwrap();
    owner
        .share_organization_vault(&vault, &own_id(&admin), Role::Write)
        .unwrap();
    let direct = std::mem::replace(&mut server.url, hostile.url.clone());
    let mut second = sign_in(&server, "ada@example.org", &kit.secret_key);
    sync(&mut second);
    server.url = direct;
    let (ben, cleo) = (own_id(&admin), own_id(&member));
    let old = server.remember("old.db");
    owner.remove_organization_member(&id, &ben).unwrap();
    sync(&mut owner);
    let new_vault = pull(&hostile, &vault);
    let new = server.remember("new.db");

    // The removed admin goes on in another history.
    server.show(&old);
    admin.remove_organization_member(&id, &cleo).unwrap();
    sync(&mut second);
    assert_eq!(organization(&second).members.len(), 2);
    // The vault gives it away.
    freeze(&hostile, &vault, new_vault);
    let problems = second.sync().unwrap().problems;
    assert!(!problems.is_empty());
    assert!(organization(&second).diverged, "{problems:?}");

    // It stays that way when the server hides the vault again.
    hostile.behave();
    admin.invite(&id, "Dora").unwrap();
    assert!(!second.sync().unwrap().problems.is_empty());
    assert!(organization(&second).diverged);

    // New devices do not start with it.
    let call = api::GetOrganization {
        org_id: id.into(),
        known: 0,
        invitation: None,
    };
    let hidden = serde_json::to_value(hostile.call(&call).unwrap()).unwrap();
    server.show(&new);
    hostile.handle(move |name, request, forward| {
        if name == "organization/get" {
            return hidden.clone();
        }
        forward(request)
    });
    server.url = hostile.url.clone();
    let mut third = sign_in(&server, "ada@example.org", &kit.secret_key);
    assert!(!third.sync().unwrap().problems.is_empty());
    assert!(third.organizations().iter().all(|org| !org.available));
    assert!(third.vaults().iter().all(|v| v.id != vault));
}

/// Opens the keys of an account that has used the hostile server last.
fn own_keys(hostile: &HostileServer, email: &str, kit: &Kit) -> (Id, AccountKey, Identity) {
    let input = PasswordInput::new(&kit.secret_key, PASSWORD).unwrap();
    let (login, request) = Login::start(Credential::Password(input)).unwrap();
    let start = api::LoginStart {
        email: email.into(),
        slot: api::Slot::Password,
        request: request.into(),
    };
    let started = hostile.call(&start).unwrap();
    let kek = login
        .finish(&started.response.0, Level::CURRENT)
        .unwrap()
        .kek;
    let account = hostile.call(&api::GetAccount {}).unwrap();
    let (user_id, credentials) = (account.user_id.0, account.credentials);
    let wrap = &credentials.password_wrap.0;
    let account_key = AccountKey::unwrap(wrap, &kek, &user_id, WrapKind::Opaque).unwrap();
    let identity = Identity::open(&credentials.identity.0, &account_key, &user_id, 1).unwrap();
    (user_id, account_key, identity)
}

/// Publishes a list as someone who may write, without the checks of a client.
fn publish_list(
    hostile: &HostileServer,
    vault: &Hash,
    (user_id, account_key, identity): &(Id, AccountKey, Identity),
    raise: u64,
    change: &dyn Fn(&mut ItemList),
) -> Result<api::Empty, api::ErrorCode> {
    let vault = *vault;
    let pull = api::Pull {
        vault_id: vault.into(),
        known: None,
        list_number: 0,
    };
    let state = hostile.call(&pull).unwrap();
    let head = Signed::decode(&state.manifest.0).unwrap();
    let head = Manifest::decode(head.verify(Kind::Manifest).unwrap().0).unwrap();
    let (epoch, seq, root) = (head.key_epoch, head.seq, head.items_root);
    let grant = state.grants.iter().find(|g| g.key_epoch == epoch).unwrap();
    let key = VaultKey::unwrap(&grant.data.0, account_key, &vault, epoch).unwrap();
    let mut list = ItemList::open(&state.item_list.0, &root, &key, &vault, seq).unwrap();
    change(&mut list);
    let (item_list, items_root) = list.seal(&key, &vault, seq + 1).unwrap();
    let next = Manifest {
        seq: seq + 1,
        key_epoch: epoch + raise,
        parents: vec![head.hash()],
        items_root,
        ..head
    };
    let wrapped = key.wrap(account_key, &vault, epoch + raise).unwrap();
    let grant = api::Grant {
        user_id: (*user_id).into(),
        key_epoch: epoch + raise,
        kind: api::GrantKind::Own,
        data: wrapped.into(),
    };
    hostile.call(&api::PushVault {
        vault_id: vault.into(),
        push: api::Push {
            manifest: identity.sign(Kind::Manifest, next.encode()).encode().into(),
            headers: Vec::new(),
            lists: Vec::new(),
            item_list: item_list.into(),
            blobs: Vec::new(),
            released: Vec::new(),
            grants: vec![grant],
            recovery: None,
        },
    })
}

#[test]
fn unreadable_items_keep_their_attachments() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    let (mut ada, _) = register(&server, "ada@example.org");
    server.url = hostile.url.clone();
    let (mut ben, ben_kit) = register(&server, "ben@example.org");
    introduce(&mut ada, &mut ben);
    let family = ada.create_vault("Family").unwrap();
    ada.share_vault(&family, "ben@example.org", Role::Write)
        .unwrap();
    sync(&mut ada);
    sync(&mut ben);

    // An item with a key that Ada does not have, and a block that only the item
    // could name.
    let keys = own_keys(&hostile, "ben@example.org", &ben_kit);
    let [item, block] = [vec![1; 5000], vec![2; 5000]];
    let [item_hash, block_hash] = [&item, &block].map(|blob| vault_crypto::blob_hash(blob));
    let upload = api::UploadBlobs {
        vault_id: family.into(),
        blobs: vec![item.into(), block.into()],
    };
    hostile.call(&upload).unwrap();
    publish_list(&hostile, &family, &keys, 0, &|list| {
        let entry = vault_model::Entry {
            revision: 1,
            blob: item_hash,
            deleted_at: None,
        };
        list.entries.insert([7; 16], entry);
    })
    .unwrap();
    let current: api::VaultState = serde_json::from_value(pull(&hostile, &family)).unwrap();
    let push = api::Push {
        manifest: current.manifest,
        headers: Vec::new(),
        lists: Vec::new(),
        item_list: api::Bytes::default(),
        blobs: vec![item_hash.into(), block_hash.into()],
        released: Vec::new(),
        grants: Vec::new(),
        recovery: None,
    };
    let vault_id = family.into();
    hostile.call(&api::PushVault { vault_id, push }).unwrap();

    ada.sync().unwrap();
    ada.remove_member(&family, &keys.0).unwrap();
    ada.sync().unwrap();
    let kept = "SELECT count(*) FROM blobs WHERE released_at IS NULL AND length(data) = 5000";
    assert_eq!(server.count(kept), 2);
}

#[test]
fn merges_only_send_what_is_new() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    let (mut ada, kit) = register(&server, "ada@example.org");
    let home = ada.home().unwrap();
    let direct = std::mem::replace(&mut server.url, hostile.url.clone());
    let mut other = sign_in(&server, "ada@example.org", &kit.secret_key);
    server.url = direct;
    for number in 0..10 {
        add_login(&mut ada, &home, &format!("Item {number}"), "x");
        sync(&mut ada);
    }
    sync(&mut other);

    let copies = ["a.db", "b.db"].map(|name| server.remember(name));
    server.show(&copies[0]);
    add_login(&mut other, &home, "Router", "x");
    sync(&mut other);
    server.show(&copies[1]);
    add_login(&mut ada, &home, "Printer", "x");
    sync(&mut ada);
    let most = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = most.clone();
    hostile.handle(move |name, request, forward| {
        if name == "vault/push" {
            let headers = request["push"]["headers"].as_array().unwrap().len();
            seen.fetch_max(headers, Ordering::SeqCst);
        }
        forward(request)
    });
    sync(&mut other);
    assert_eq!(titles(&other, &home).len(), 12);
    assert_eq!(most.load(Ordering::SeqCst), 1);
    // A restored server is only a little behind.
    server.show(&copies[1]);
    sync(&mut other);
    assert!((1..5).contains(&most.load(Ordering::SeqCst)));
    hostile.behave();
    sync(&mut ada);
    assert_eq!(titles(&ada, &home).len(), 12);
}

#[test]
fn simultaneous_changes_do_not_end_emergency_access() {
    let mut server = Server::new(RegistrationMode::Open);
    let (mut ada, kit) = register(&server, "ada@example.org");
    let (mut ben, _) = register(&server, "ben@example.org");
    let (mut cleo, _) = register(&server, "cleo@example.org");
    introduce(&mut ada, &mut ben);
    introduce(&mut ada, &mut cleo);
    let family = ada.create_vault("Family").unwrap();
    for name in ["ben", "cleo"] {
        let email = format!("{name}@example.org");
        ada.share_vault(&family, &email, Role::Write).unwrap();
    }
    let mut other = sign_in(&server, "ada@example.org", &kit.secret_key);
    let copies = ["a.db", "b.db"].map(|name| server.remember(name));
    server.show(&copies[0]);
    add_login(&mut other, &family, "Router", "x");
    sync(&mut other);
    server.show(&copies[1]);
    let ben = ada.find_person("ben@example.org").unwrap().user_id;
    // This gives the vault a new key.
    ada.remove_member(&family, &ben).unwrap();
    sync(&mut other);
    let about = other.item(&family, &[0; 16]).unwrap();
    assert!(about.names().all(|name| !name.starts_with("key.revoked.")));
}

#[test]
fn owners_cannot_destroy_the_root_keys() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    let (mut ada, ada_kit) = register(&server, "ada@example.org");
    let (mut ben, ben_kit) = register(&server, "ben@example.org");
    let id = ada.create_organization("Example").unwrap();
    admit(&mut ada, &mut ben, OrgRole::Owner);
    sync(&mut ben);
    sync(&mut ada);
    server.url = hostile.url.clone();
    let _other = sign_in(&server, "ben@example.org", &ben_kit.secret_key);
    let owners = ben.vaults().into_iter().find(|v| v.name == "Example");
    let owners = owners.unwrap().id;
    let keys = own_keys(&hostile, "ben@example.org", &ben_kit);

    // A proposal that is about to disappear is not approved.
    let approvals = "SELECT count(*) FROM org_approvals";
    ada.replace_organization_keys(&id).unwrap();
    let old = newest_state(&hostile, &id).root;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    let now = now.as_millis() as u64;
    let delete = |time: u64| {
        publish_list(&hostile, &owners, &keys, 0, &|list| {
            for (id, entry) in &mut list.entries {
                if *id != [0; 16] {
                    entry.deleted_at = Some(time);
                }
            }
        })
        .unwrap();
    };
    delete(now);
    let before = server.count(approvals);
    sync(&mut ben);
    assert_eq!(server.count(approvals), before);
    assert_eq!(newest_state(&hostile, &id).root, old);

    // Nor does it help to delete everything right before a removal.
    delete(1);
    ada.remove_organization_member(&id, &keys.0).unwrap();
    sync(&mut ada);
    let mut second = sign_in(&server, "ada@example.org", &ada_kit.secret_key);
    assert_ne!(newest_state(&hostile, &id).root, old);
    second.rename_organization(&id, "New").unwrap();
}

/// The items of a vault that are not deleted, also the records of the client.
fn item_ids(hostile: &HostileServer, vault: &Hash, keys: &(Id, AccountKey, Identity)) -> Vec<Id> {
    let ids = std::cell::RefCell::new(Vec::new());
    publish_list(hostile, vault, keys, 0, &|list| {
        let entries = list.entries.iter().filter(|(_, e)| e.deleted_at.is_none());
        ids.replace(entries.map(|(id, _)| *id).collect());
    })
    .unwrap();
    ids.into_inner()
}

#[test]
fn the_home_vault_does_not_show_secrets_of_an_organization() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    let (mut ada, kit) = register(&server, "ada@example.org");
    let (mut ben, _) = register(&server, "ben@example.org");
    let id = ada.create_organization("Example").unwrap();
    let link = ada.invite(&id, "someone").unwrap();
    sync(&mut ada);
    server.url = hostile.url.clone();
    let _second = sign_in(&server, "ada@example.org", &kit.secret_key);
    let own = own_keys(&hostile, "ada@example.org", &kit);

    let owners = ada.vaults().into_iter().find(|v| v.name == "Example");
    let keys = ada.item(&owners.unwrap().id, &[1; 16]).unwrap();
    let Some(Value::Bytes(keys)) = keys.get("keys") else {
        panic!("there are no keys");
    };
    let secret = link.split('@').next().unwrap().rsplit('.').next().unwrap();
    let secret: api::Hash = secret.parse().unwrap();
    // A contact who has access in an emergency sees all of this.
    let home = ada.home().unwrap();
    let mut copies = 0;
    for item in item_ids(&hostile, &home, &own) {
        let item = ada.item(&home, &item).unwrap();
        copies += usize::from(item.text("type") == Some("organization-keys"));
        for (_, value) in item.fields() {
            let value = value.encode();
            for private in [&keys[..32], &keys[32..], &secret.0] {
                assert!(value.windows(32).all(|part| part != private));
            }
        }
    }
    assert_eq!(copies, 1);
    ben.join_organization(&link, None).unwrap();
    sync(&mut ada);
    assert_eq!(organization(&ada).requests.len(), 1);
}

#[test]
fn owners_cannot_destroy_old_recovery_keys() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    let (mut ada, _) = register(&server, "ada@example.org");
    let (mut ben, ben_kit) = register(&server, "ben@example.org");
    let id = ada.create_organization("Example").unwrap();
    admit(&mut ada, &mut ben, OrgRole::Owner);
    sync(&mut ada);
    ada.replace_organization_keys(&id).unwrap();
    sync(&mut ben);
    sync(&mut ada);
    server.url = hostile.url.clone();
    let _other = sign_in(&server, "ben@example.org", &ben_kit.secret_key);
    let own = own_keys(&hostile, "ben@example.org", &ben_kit);
    let owners = ada.vaults().into_iter().find(|v| v.name == "Example");
    let owners = owners.unwrap().id;
    let stored = |ada: &mut Client| {
        let ids = item_ids(&hostile, &owners, &own);
        ada.sync().unwrap();
        let mut names = std::collections::BTreeSet::new();
        for id in ids {
            let item = ada.item(&owners, &id).unwrap();
            names.extend(item.names().map(str::to_owned));
        }
        names.retain(|name| name.starts_with("root."));
        names
    };
    let before = stored(&mut ada);
    assert_eq!(before.len(), 2);
    publish_list(&hostile, &owners, &own, 0, &|list| {
        for (id, entry) in &mut list.entries {
            if *id != [0; 16] {
                entry.deleted_at = Some(1);
            }
        }
    })
    .unwrap();
    sync(&mut ada);
    assert_eq!(stored(&mut ada), before);
}

#[test]
fn owners_learn_that_the_root_keys_are_missing() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    let (mut ada, ada_kit) = register(&server, "ada@example.org");
    let (mut ben, _) = register(&server, "ben@example.org");
    ada.create_organization("Example").unwrap();
    admit(&mut ada, &mut ben, OrgRole::Member);
    set_role(&mut ada, &own_id(&ben), OrgRole::Owner).unwrap();
    server.url = hostile.url.clone();
    let _other = sign_in(&server, "ada@example.org", &ada_kit.secret_key);
    let own = own_keys(&hostile, "ada@example.org", &ada_kit);
    let owners = ada.vaults().into_iter().find(|v| v.name == "Example");
    let owners = owners.unwrap().id;
    publish_list(&hostile, &owners, &own, 0, &|list| {
        list.entries.retain(|id, _| *id == [0; 16]);
    })
    .unwrap();
    let problems = ben.sync().unwrap().problems;
    assert_eq!(problems.len(), 1);
    assert_eq!(problems[0].0, owners);
}

#[test]
fn root_keys_are_not_approved_without_a_stored_copy() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    let (mut ada, _) = register(&server, "ada@example.org");
    let (mut first, kit) = register(&server, "ben@example.org");
    let id = ada.create_organization("Example").unwrap();
    admit(&mut ada, &mut first, OrgRole::Owner);
    sync(&mut ada);
    server.url = hostile.url.clone();
    let mut ben = sign_in(&server, "ben@example.org", &kit.secret_key);
    let old = newest_state(&hostile, &id).root;
    ada.replace_organization_keys(&id).unwrap();
    let approvals = "SELECT count(*) FROM org_approvals";
    let before = server.count(approvals);
    let home = serde_json::to_value(api::Hash::from(ben.home().unwrap())).unwrap();
    hostile.handle(move |name, request, forward| {
        if name == "vault/push" && request["vault_id"] == home {
            return serde_json::Value::Null;
        }
        forward(request)
    });
    ben.sync().ok();
    assert_eq!(server.count(approvals), before);
    assert_eq!(newest_state(&hostile, &id).root, old);
    hostile.behave();
    sync(&mut ben);
    assert_ne!(newest_state(&hostile, &id).root, old);
}

#[test]
fn owners_cannot_push_other_root_keys_in_front() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    let (mut ada, _) = register(&server, "ada@example.org");
    let (mut ben, _) = register(&server, "ben@example.org");
    let (mut first, kit) = register(&server, "cleo@example.org");
    let id = ada.create_organization("Example").unwrap();
    admit(&mut ada, &mut ben, OrgRole::Owner);
    admit(&mut ada, &mut first, OrgRole::Owner);
    sync(&mut ada);
    server.url = hostile.url.clone();
    let mut cleo = sign_in(&server, "cleo@example.org", &kit.secret_key);
    let identity = own_keys(&hostile, "cleo@example.org", &kit).2;
    let current = newest_state(&hostile, &id);
    ada.replace_organization_keys(&id).unwrap();

    // Almost certainly smaller than the ones of Ada.
    let mut keys = OrgKeys::generate().unwrap();
    while keys.root()[0] != 0 {
        keys = OrgKeys::generate().unwrap();
    }
    let next = OrgState {
        number: current.number + 1,
        previous: Some(current.hash()),
        root: keys.root(),
        recovery_key: keys.recovery_key().unwrap(),
        ..current.clone()
    };
    let approval = identity.sign(Kind::OrgRootApproval, root_approval(&next.hash()));
    let owners = cleo.vaults().into_iter().find(|v| v.name == "Example");
    let owners = owners.unwrap().id;
    let next = [keys.to_bytes().to_vec(), approval.encode()];
    let next = Value::Array(next.map(Value::Bytes).to_vec());
    cleo.create_item(&owners, |item| {
        item.set_text("type", "organization-keys")?;
        item.set("next", next)
    })
    .unwrap();
    // Her client would also approve the ones of Ada.
    hostile.handle(|name, request, forward| {
        if name == "organization/approve" {
            return serde_json::Value::Null;
        }
        forward(request)
    });
    cleo.sync().ok();
    assert!(!cleo.vaults().iter().any(|v| v.has_changes));
    hostile.behave();
    sync(&mut ben);
    let root = newest_state(&hostile, &id).root;
    assert_ne!(root, current.root);
    assert_ne!(root, keys.root());
}

#[test]
fn people_who_have_left_get_no_keys_when_a_device_is_removed() {
    let server = Server::new(RegistrationMode::Open);
    let (mut ada, _) = register(&server, "ada@example.org");
    let (mut ben, kit) = register(&server, "ben@example.org");
    let (mut cleo, _) = register(&server, "cleo@example.org");
    let id = ada.create_organization("Example").unwrap();
    admit(&mut ada, &mut ben, OrgRole::Admin);
    admit(&mut ada, &mut cleo, OrgRole::Member);
    sync(&mut ben);
    let _lost = sign_in(&server, "ben@example.org", &kit.secret_key);
    sync(&mut ben);
    let vault = ben.create_organization_vault(&id, "Servers").unwrap();
    let cleo_id = own_id(&cleo);
    ben.share_organization_vault(&vault, &cleo_id, Role::Write)
        .unwrap();
    sync(&mut cleo);

    // Ben stays the only manager, but cannot sign a new list anymore.
    set_role(&mut ada, &own_id(&ben), OrgRole::Member).unwrap();
    cleo.leave_organization(&id).unwrap();
    let hex = |id: &[u8]| -> String { id.iter().map(|b| format!("{b:02x}")).collect() };
    let newest = format!(
        "SELECT max(key_epoch) FROM grants WHERE vault_id = x'{}'",
        hex(&vault)
    );
    let of_cleo = format!("{newest} AND user_id = x'{}'", hex(&cleo_id));
    let before = server.count(&newest);
    let device = ben.devices().into_iter().find(|(_, own)| !own).unwrap().0;
    let kit = Kit::generate().unwrap();
    ben.remove_devices(&[device], PASSWORD, &kit).unwrap();
    // Someone who is no admin anymore cannot give anyone a new key.
    assert_eq!(server.count(&newest), before);
    assert!(server.count(&format!("SELECT coalesce(({of_cleo}), 0)")) <= before);
}

#[test]
fn unfinished_root_keys_do_not_stop_the_removal_of_devices() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    let (mut ben, _) = register(&server, "ben@example.org");
    let (mut lost, kit) = register(&server, "ada@example.org");
    let id = lost.create_organization("Example").unwrap();
    admit(&mut lost, &mut ben, OrgRole::Owner);
    sync(&mut lost);
    server.url = hostile.url.clone();
    let mut ada = sign_in(&server, "ada@example.org", &kit.secret_key);
    hostile.handle(|name, request, forward| {
        if name == "organization/approve" {
            return serde_json::Value::Null;
        }
        forward(request)
    });
    assert!(ada.remove_organization_member(&id, &own_id(&ben)).is_err());
    // The user learns that a former owner still knows the keys.
    assert_eq!(ada.sync().unwrap().problems.len(), 1);
    let device = ada.devices().into_iter().find(|(_, own)| !own).unwrap().0;
    let kit = Kit::generate().unwrap();
    ada.remove_devices(&[device], PASSWORD, &kit).unwrap();
    assert_eq!(ada.devices().len(), 1);
    hostile.behave();
    sync(&mut ada);
}

#[test]
fn owners_cannot_fill_the_place_of_new_root_keys() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    let (mut ada, ada_kit) = register(&server, "ada@example.org");
    let (mut ben, _) = register(&server, "ben@example.org");
    let id = ada.create_organization("Example").unwrap();
    admit(&mut ada, &mut ben, OrgRole::Owner);
    sync(&mut ben);
    let owners = ben.vaults().into_iter().find(|v| v.name == "Example");
    let owners = owners.unwrap().id;
    let mut left = 1 << 20;
    while ben
        .edit_item(&owners, &[1; 16], |item| {
            item.set("junk", Value::Bytes(vec![0; left]))
        })
        .is_err()
    {
        left -= 100;
    }
    sync(&mut ben);
    server.url = hostile.url.clone();
    let _second = sign_in(&server, "ada@example.org", &ada_kit.secret_key);
    let old = newest_state(&hostile, &id).root;
    ada.remove_organization_member(&id, &own_id(&ben)).unwrap();
    assert_ne!(newest_state(&hostile, &id).root, old);
    ada.rename_organization(&id, "New").unwrap();
}

#[test]
fn root_keys_are_stored_before_they_are_used() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    server.url = hostile.url.clone();
    let (mut ada, _) = register(&server, "ada@example.org");
    let id = ada.create_organization("Example").unwrap();
    sync(&mut ada);
    let owners = ada.vaults().into_iter().find(|v| v.name == "Example");
    let owners = serde_json::to_value(api::Hash::from(owners.unwrap().id)).unwrap();
    let old = newest_state(&hostile, &id).root;
    hostile.handle(move |name, request, forward| {
        if name == "vault/push" && request["vault_id"] == owners {
            return serde_json::Value::Null;
        }
        forward(request)
    });
    assert!(ada.replace_organization_keys(&id).is_err());
    ada.sync().ok();
    ada.sync().ok();
    assert_eq!(newest_state(&hostile, &id).root, old);
    hostile.behave();
    sync(&mut ada);
    sync(&mut ada);
    assert_ne!(newest_state(&hostile, &id).root, old);
}

#[test]
fn writers_cannot_take_the_storage_of_the_owner() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    let (mut ada, _) = register(&server, "ada@example.org");
    server.url = hostile.url.clone();
    let (mut ben, _) = register(&server, "ben@example.org");
    introduce(&mut ada, &mut ben);
    let family = ada.create_vault("Family").unwrap();
    ada.share_vault(&family, "ben@example.org", Role::Write)
        .unwrap();
    add_login(&mut ada, &family, "Router", "x");
    sync(&mut ada);
    sync(&mut ben);

    let vault_id: api::Hash = family.into();
    let current: api::VaultState = serde_json::from_value(pull(&hostile, &family)).unwrap();
    let push = |blobs, released| {
        let push = api::Push {
            manifest: current.manifest.clone(),
            headers: Vec::new(),
            lists: Vec::new(),
            item_list: api::Bytes::default(),
            blobs,
            released,
            grants: Vec::new(),
            recovery: None,
        };
        hostile.call(&api::PushVault { vault_id, push })
    };

    // What others need cannot be released.
    let database = rusqlite::Connection::open(&server.database).unwrap();
    let used: Vec<api::Hash> = database
        .prepare("SELECT hash FROM blobs WHERE vault_id = ?1 AND released_at IS NULL")
        .unwrap()
        .query_map([family], |row| row.get::<_, Hash>(0).map(Into::into))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(!used.is_empty());
    push(Vec::new(), used.clone()).unwrap();
    let kept = "SELECT count(*) FROM blobs WHERE released_at IS NULL AND length(data) < 100000";
    let before = server.count(kept);
    assert!(before >= used.len() as i64);

    // Nothing in the vault refers to these.
    let mut number = 0_u64;
    for size in [1_000_000, 200_000, 100_000] {
        loop {
            number += 1;
            let mut blob = vec![0; size];
            blob[..8].copy_from_slice(&number.to_be_bytes());
            let hash = vault_crypto::blob_hash(&blob);
            let blobs = vec![blob.into()];
            let result = hostile.call(&api::UploadBlobs { vault_id, blobs });
            if result
                .and_then(|_| push(vec![hash.into()], Vec::new()))
                .is_err()
            {
                break;
            }
        }
    }
    let garbage = "SELECT count(*) FROM blobs WHERE released_at IS NULL AND length(data) >= 100000";
    assert!(server.count(garbage) > 20);
    let manifest = Signed::decode(&current.manifest.0).unwrap();
    let keep = api::KeepBlobs {
        vault_id,
        manifest: vault_state::hash(Kind::Manifest, manifest.verify(Kind::Manifest).unwrap().0)
            .into(),
        blobs: Vec::new(),
    };
    assert_eq!(hostile.call(&keep).err(), Some(ErrorCode::Forbidden));

    let ben = ada.find_person("ben@example.org").unwrap().user_id;
    ada.remove_member(&family, &ben).unwrap();
    sync(&mut ada);
    assert_eq!(server.count(garbage), 0);
    add_login(&mut ada, &family, "Printer", "x");
    sync(&mut ada);
    assert_eq!(titles(&ada, &family), ["Printer", "Router"]);
}

#[test]
fn new_members_do_not_send_the_history() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    let (mut ada, _) = register(&server, "ada@example.org");
    server.url = hostile.url.clone();
    let (mut ben, _) = register(&server, "ben@example.org");
    introduce(&mut ada, &mut ben);
    let family = ada.create_vault("Family").unwrap();
    for title in ["Router", "Printer"] {
        add_login(&mut ada, &family, title, "x");
        sync(&mut ada);
    }
    ada.share_vault(&family, "ben@example.org", Role::Read)
        .unwrap();
    let pushes = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = pushes.clone();
    hostile.handle(move |name, request, forward| {
        if name == "vault/push" {
            let headers = request["push"]["headers"].as_array().unwrap().len();
            seen.lock().unwrap().push(headers);
        }
        forward(request)
    });
    sync(&mut ben);
    hostile.behave();
    let pushes = pushes.lock().unwrap();
    assert!(!pushes.is_empty() && pushes.iter().all(|headers| *headers == 0));
    assert_eq!(
        server.count("SELECT count(*) FROM grants WHERE kind = 'share'"),
        0
    );
}

#[test]
fn servers_cannot_bring_emergency_access_back() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    let (mut ada, kit) = register(&server, "ada@example.org");
    let (mut bob, _) = register(&server, "bob@example.org");
    let (mut cleo, _) = register(&server, "cleo@example.org");
    introduce(&mut ada, &mut bob);
    introduce(&mut ada, &mut cleo);
    let family = ada.create_vault("Family").unwrap();
    ada.share_vault(&family, "cleo@example.org", Role::Write)
        .unwrap();
    let settings = EmergencySettings {
        days: 7,
        vaults: vec![family],
    };
    let bob = ada.find_person("bob@example.org").unwrap().user_id;
    ada.set_emergency_access(&bob, Some(settings)).unwrap();
    let direct = std::mem::replace(&mut server.url, hostile.url.clone());
    let mut other = sign_in(&server, "ada@example.org", &kit.secret_key);
    server.url = direct;
    let home = ada.home().unwrap();
    let old = pull(&hostile, &home);

    let copies = ["a.db", "b.db"].map(|name| server.remember(name));
    server.show(&copies[0]);
    add_login(&mut other, &family, "Router", "x");
    sync(&mut other);
    server.show(&copies[1]);
    ada.set_emergency_access(&bob, None).unwrap();
    let given = "SELECT count(*) FROM emergency";
    assert_eq!(server.count(given), 0);

    // The server hides the change from the other device, and from its merge.
    rusqlite::Connection::open(&server.database)
        .unwrap()
        .execute("DELETE FROM blobs WHERE vault_id = ?1", [family])
        .unwrap();
    let hidden = serde_json::to_value(api::Hash::from(home)).unwrap();
    hostile.handle(move |name, request, forward| {
        if name == "vault/pull" && request["vault_id"] == hidden {
            return old.clone();
        }
        forward(request)
    });
    for _ in 0..2 {
        assert!(other.sync().unwrap().problems.is_empty());
        assert_eq!(titles(&other, &family), ["Router"]);
        assert_eq!(server.count(given), 0);
    }
}

#[test]
fn private_root_keys_do_not_get_lost() {
    let server = Server::new(RegistrationMode::Open);
    let (mut ada, _) = register(&server, "ada@example.org");
    let id = ada.create_organization("Example").unwrap();
    ada.replace_organization_keys(&id).unwrap();
    sync(&mut ada);
    // Another device has chosen different ones at the same time.
    let owners = ada.vaults().into_iter().find(|v| v.name == "Example");
    let owners = owners.unwrap().id;
    let other = OrgKeys::generate().unwrap().to_bytes().to_vec();
    ada.edit_item(&owners, &[1; 16], |item| {
        item.set("keys", Value::Bytes(other.clone()))?;
        item.set("next", Value::Array(vec![Value::Bytes(other)]))
    })
    .unwrap();
    sync(&mut ada);
    ada.rename_organization(&id, "New").unwrap();
    ada.replace_organization_keys(&id).unwrap();
    ada.rename_organization(&id, "Newer").unwrap();
}

#[test]
fn root_keys_are_not_written_for_former_owners() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    let (mut first, kit) = register(&server, "ada@example.org");
    let (mut ben, _) = register(&server, "ben@example.org");
    let id = first.create_organization("Example").unwrap();
    admit(&mut first, &mut ben, OrgRole::Owner);
    sync(&mut first);
    server.url = hostile.url.clone();
    let mut late = sign_in(&server, "ada@example.org", &kit.secret_key);
    let owners = late.vaults().into_iter().find(|v| v.name == "Example");
    let owners = owners.unwrap().id;
    let old_vault = pull(&hostile, &owners);
    let old = newest_state(&hostile, &id).root;
    let mut ada = sign_in(&server, "ada@example.org", &kit.secret_key);
    let is_done = AtomicBool::new(false);
    hostile.handle(move |name, request, forward| {
        if is_done.load(Ordering::SeqCst) {
            return serde_json::Value::Null;
        }
        is_done.store(name == "organization/update", Ordering::SeqCst);
        forward(request)
    });
    assert!(ada.remove_organization_member(&id, &own_id(&ben)).is_err());

    // The server hides that the owners vault has a new key.
    let hidden = serde_json::to_value(api::Hash::from(owners)).unwrap();
    hostile.handle(move |name, request, forward| {
        if name == "vault/pull" && request["vault_id"] == hidden {
            return old_vault.clone();
        }
        forward(request)
    });
    late.sync().ok();
    assert_eq!(organization(&late).members.len(), 1);
    let vault = late.vaults().into_iter().find(|v| v.id == owners).unwrap();
    assert!(!vault.has_changes);

    hostile.behave();
    sync(&mut late);
    sync(&mut late);
    assert_ne!(newest_state(&hostile, &id).root, old);
    late.rename_organization(&id, "New").unwrap();
}

#[test]
fn writers_cannot_stop_a_vault() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    let (mut ada, kit) = register(&server, "ada@example.org");
    let (mut cleo, _) = register(&server, "cleo@example.org");
    let direct = std::mem::replace(&mut server.url, hostile.url.clone());
    let (mut ben, ben_kit) = register(&server, "ben@example.org");
    server.url = direct;
    introduce(&mut ada, &mut ben);
    introduce(&mut ada, &mut cleo);
    introduce(&mut cleo, &mut ben);
    let family = ada.create_vault("Family").unwrap();
    for (email, role) in [("ben", Role::Write), ("cleo", Role::Manage)] {
        let email = format!("{email}@example.org");
        ada.share_vault(&family, &email, role).unwrap();
    }
    let router = add_login(&mut ada, &family, "Router", "x");
    let printer = add_login(&mut ada, &family, "Printer", "x");
    sync(&mut ada);
    sync(&mut cleo);
    sync(&mut ben);

    let keys = own_keys(&hostile, "ben@example.org", &ben_kit);
    let user_id = keys.0;
    let publish = |raise: u64, change: &dyn Fn(&mut ItemList)| {
        publish_list(&hostile, &family, &keys, raise, change)
    };

    // A key that nobody else has, and a list that leaves no room.
    let refused = |result| matches!(result, Err(api::ErrorCode::Forbidden));
    assert!(refused(publish(1, &|_| {})));
    assert!(refused(publish(0, &|list| {
        for number in 1..150_000_u128 {
            let entry = vault_model::Entry {
                revision: 1,
                blob: [0; 32],
                deleted_at: Some(1),
            };
            list.entries.insert(number.to_be_bytes(), entry);
        }
    })));

    // Items that do not exist on the server.
    publish(0, &|list| {
        let entry = list.entries.get_mut(&router).unwrap();
        (entry.revision, entry.blob) = (entry.revision + 1, [5; 32]);
        let other = vault_model::Entry {
            revision: 1,
            blob: [6; 32],
            deleted_at: None,
        };
        list.entries.insert([7; 16], other);
    })
    .unwrap();
    for client in [&mut ada, &mut cleo] {
        let report = client.sync().unwrap();
        assert!(report.problems.is_empty(), "{:?}", report.problems);
        assert_eq!(report.incomplete, [family]);
        assert_eq!(titles(client, &family), ["Printer"]);
    }
    add_login(&mut ada, &family, "Camera", "x");
    sync(&mut ada);

    // The server has lost an item while someone else removes the writer.
    let blobs = rusqlite::Connection::open(&server.database).unwrap();
    blobs
        .execute_batch("CREATE TABLE lost AS SELECT * FROM blobs; DELETE FROM blobs")
        .unwrap();
    assert_eq!(cleo.sync().unwrap().incomplete, [family]);
    assert_eq!(titles(&cleo, &family), ["Printer"]);
    cleo.remove_member(&family, &user_id).unwrap();
    assert!(
        hostile
            .call(&api::ListMembers {
                vault_id: family.into()
            })
            .is_err()
    );
    blobs
        .execute_batch("INSERT OR IGNORE INTO blobs SELECT * FROM lost; DROP TABLE lost")
        .unwrap();
    for client in [&mut cleo, &mut ada] {
        sync(client);
        assert_eq!(titles(client, &family), ["Camera", "Printer"]);
    }
    set(&mut ada, &family, &printer, "password", "y");
    sync(&mut ada);
    let second = sign_in(&server, "ada@example.org", &kit.secret_key);
    assert!(titles(&second, &family).contains(&"Printer".to_owned()));
}

#[test]
fn servers_cannot_hide_items_of_the_home_vault() {
    let server = Server::new(RegistrationMode::Open);
    let (mut ada, kit) = register(&server, "ada@example.org");
    let mut second = sign_in(&server, "ada@example.org", &kit.secret_key);
    let home = ada.home().unwrap();
    add_login(&mut ada, &home, "Mail", "x");
    sync(&mut ada);
    let blobs = rusqlite::Connection::open(&server.database).unwrap();
    blobs.execute("DELETE FROM blobs", []).unwrap();
    assert_eq!(second.sync().unwrap().problems.len(), 1);
}

#[test]
fn new_root_keys_end_a_contradiction() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    let (mut first, kit) = register(&server, "ada@example.org");
    let (mut ben, _) = register(&server, "ben@example.org");
    let (mut cleo, _) = register(&server, "cleo@example.org");
    let id = first.create_organization("Example").unwrap();
    admit(&mut first, &mut ben, OrgRole::Owner);
    admit(&mut first, &mut cleo, OrgRole::Admin);
    sync(&mut ben);
    server.url = hostile.url.clone();
    let mut ada = sign_in(&server, "ada@example.org", &kit.secret_key);
    let vault = cleo.create_organization_vault(&id, "Servers").unwrap();
    for client in [&ada, &ben] {
        let user = own_id(client);
        cleo.share_organization_vault(&vault, &user, Role::Write)
            .unwrap();
    }
    sync(&mut ada);

    // An owner signs a list with an invented state, and the server adds it.
    let info = |client: &Client, id: &dyn Fn(&vault_client::VaultInfo) -> bool| {
        client.vaults().into_iter().find(|v| id(v)).unwrap()
    };
    let owners = info(&ben, &|v| v.name == "Example").id;
    let keys = ben.item(&owners, &[1; 16]).unwrap().get("keys").unwrap();
    let vault_state::cbor::Value::Bytes(keys) = keys else {
        panic!("no keys");
    };
    let keys = vault_crypto::OrgKeys::from_bytes(keys).unwrap();
    let known = info(&ada, &|v| v.id == vault).members;
    let invent = |known: &MemberList| {
        let mut list = known.clone();
        list.number += 1;
        list.previous = Some(known.hash());
        list.organization = Some((known.organization.unwrap().0, [9; 32]));
        let list = keys.sign(Kind::MemberList, list.encode());
        api::Bytes::from(list.encode())
    };
    let deceive = |ada: &mut Client, cleo: &mut Client, list: api::Bytes| {
        add_login(cleo, &vault, "Router", "x");
        sync(cleo);
        let vault_id = serde_json::to_value(api::Hash::from(vault)).unwrap();
        hostile.handle(move |name, request, forward| {
            let mut answer = forward(request);
            if name == "vault/pull" && request["vault_id"] == vault_id {
                answer["lists"] = serde_json::to_value([&list]).unwrap();
            }
            answer
        });
        assert!(!ada.sync().unwrap().problems.is_empty());
        hostile.behave();
        ada.sync().unwrap();
        assert!(organization(ada).diverged);
        assert!(ada.rename_organization(&id, "New").is_err());
    };
    deceive(&mut ada, &mut cleo, invent(&known));

    // Only this device starts again.
    sync(&mut first);
    ada.leave_organization(&id).unwrap();
    sync(&mut ada);
    sync(&mut first);
    assert!(organization(&first).available && organization(&ada).available);
    deceive(&mut ada, &mut cleo, invent(&known));

    // New keys need more than half of the owners.
    ada.replace_organization_keys(&id).unwrap();
    assert!(organization(&ada).diverged);
    sync(&mut ben);
    sync(&mut ada);
    assert!(!organization(&ada).diverged);
    ada.rename_organization(&id, "New").unwrap();
    assert!(cleo.replace_organization_keys(&id).is_err());

    // The old key does not count anymore.
    sync(&mut cleo);
    sync(&mut ada);
    let known = info(&ada, &|v| v.id == vault).members;
    let list = invent(&known);
    add_login(&mut cleo, &vault, "Printer", "x");
    sync(&mut cleo);
    hostile.change_answers(move |name, answer| {
        if name == "vault/pull" {
            answer["lists"] = serde_json::to_value([&list]).unwrap();
        }
    });
    ada.sync().unwrap();
    assert!(!organization(&ada).diverged);
    hostile.behave();
    sync(&mut ada);
}

/// Newest state of an organization for whoever has used the hostile server last.
fn newest_state(hostile: &HostileServer, id: &Hash) -> OrgState {
    let call = api::GetOrganization {
        org_id: (*id).into(),
        known: 0,
        invitation: None,
    };
    let states = hostile.call(&call).unwrap().states;
    let state = Signed::decode(&states.last().unwrap().0).unwrap();
    OrgState::decode(state.verify(Kind::OrgState).unwrap().0).unwrap()
}

#[test]
fn the_copies_of_the_keys_outlive_a_contradiction() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    server.url = hostile.url.clone();
    let (mut ada, kit) = register(&server, "ada@example.org");
    ada.create_organization("Example").unwrap();
    sync(&mut ada);
    let id = organization(&ada).id;
    let home = ada.home().unwrap();
    let keys = own_keys(&hostile, "ada@example.org", &kit);
    let records = |ada: &mut Client, kind: &str| {
        ada.sync().unwrap();
        let mut ids = item_ids(&hostile, &home, &keys);
        ada.sync().unwrap();
        ids.retain(|id| {
            ada.item(&home, id)
                .is_ok_and(|item| item.text("type") == Some(kind))
        });
        ids
    };
    let copies = records(&mut ada, "organization-keys");
    assert_eq!(copies.len(), 1);

    // The server only claims that there is no such organization.
    let link = ada.invite(&id, "myself").unwrap();
    hostile.change_answers(|name, answer| {
        if name == "organization/list" {
            answer["organizations"] = serde_json::Value::Array(Vec::new());
        }
    });
    ada.sync().unwrap();
    assert!(!organization(&ada).available);
    ada.forget_organization(&id).unwrap();
    hostile.behave();
    assert_eq!(records(&mut ada, "organization-keys"), copies);
    // With a link, they work again.
    ada.join_organization(&link, None).unwrap();
    ada.sync().unwrap();
    ada.rename_organization(&id, "Back").unwrap();
    let membership = records(&mut ada, "organization")[0];
    ada.edit_item(&home, &membership, |item| {
        item.set("state", Value::Bytes(vec![7; 32]))
    })
    .unwrap();
    ada.sync().unwrap();
    assert!(organization(&ada).diverged);
    ada.leave_organization(&id).unwrap();
    assert!(ada.organizations().is_empty());
    assert_eq!(records(&mut ada, "organization-keys"), copies);
}

#[test]
fn former_owners_do_not_choose_the_new_root_key() {
    for is_approved in [false, true] {
        let mut server = Server::new(RegistrationMode::Open);
        let hostile = HostileServer::start(&server.url);
        let (mut ada, ada_kit) = register(&server, "ada@example.org");
        let (mut ben, ben_kit) = register(&server, "ben@example.org");
        let id = ada.create_organization("Example").unwrap();
        admit(&mut ada, &mut ben, OrgRole::Owner);
        sync(&mut ben);
        server.url = hostile.url.clone();
        let _second = sign_in(&server, "ben@example.org", &ben_kit.secret_key);
        let (user_id, _, identity) = own_keys(&hostile, "ben@example.org", &ben_kit);

        // An owner prepares keys for the time after their removal.
        let chosen = OrgKeys::generate().unwrap();
        let state = newest_state(&hostile, &id);
        let mut without = state.clone();
        without.members.retain(|m| m.user_id != user_id);
        (without.number, without.previous) = (state.number + 1, Some(state.hash()));
        let next = OrgState {
            number: without.number + 1,
            previous: Some(without.hash()),
            root: chosen.root(),
            recovery_key: chosen.recovery_key().unwrap(),
            ..without
        };
        let approval = identity.sign(Kind::OrgRootApproval, root_approval(&next.hash()));
        let keys = Value::Bytes(chosen.to_bytes().to_vec());
        let value = if is_approved {
            Value::Array(vec![keys, Value::Bytes(approval.encode())])
        } else {
            keys
        };
        let owners = ben.vaults().into_iter().find(|v| v.name == "Example");
        let owners = owners.unwrap().id;
        ben.edit_item(&owners, &[1; 16], |item| item.set("next", value))
            .unwrap();
        sync(&mut ben);
        ada.remove_organization_member(&id, &user_id).unwrap();

        let _third = sign_in(&server, "ada@example.org", &ada_kit.secret_key);
        let newest = newest_state(&hostile, &id);
        assert!(newest.root != state.root && newest.root != chosen.root());
        ada.rename_organization(&id, "New").unwrap();
    }
}

#[test]
fn root_keys_are_replaced_after_an_interruption() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    let (mut first, kit) = register(&server, "ada@example.org");
    let (mut ben, _) = register(&server, "ben@example.org");
    let id = first.create_organization("Example").unwrap();
    admit(&mut first, &mut ben, OrgRole::Owner);
    sync(&mut first);
    server.url = hostile.url.clone();
    let mut ada = sign_in(&server, "ada@example.org", &kit.secret_key);
    let old = newest_state(&hostile, &id).root;
    let is_done = AtomicBool::new(false);
    hostile.handle(move |name, request, forward| {
        if is_done.load(Ordering::SeqCst) {
            return serde_json::Value::Null;
        }
        is_done.store(name == "organization/update", Ordering::SeqCst);
        forward(request)
    });
    assert!(ada.remove_organization_member(&id, &own_id(&ben)).is_err());
    hostile.behave();
    assert_eq!(newest_state(&hostile, &id).root, old);
    sync(&mut first);
    assert_ne!(newest_state(&hostile, &id).root, old);
    sync(&mut ada);
    ada.rename_organization(&id, "New").unwrap();
}

#[test]
fn unknown_devices_count_for_the_history_of_an_organization() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    server.url = hostile.url.clone();
    let (mut ada, kit) = register(&server, "ada@example.org");
    ada.create_organization("Example").unwrap();
    sync(&mut ada);

    // The server may hide the account state with a device that knows more.
    let (_, account_key, _) = own_keys(&hostile, "ada@example.org", &kit);
    let home = ada.home().unwrap();
    let state: api::VaultState = serde_json::from_value(pull(&hostile, &home)).unwrap();
    let head = Signed::decode(&state.manifest.0).unwrap();
    let head = Manifest::decode(head.verify(Kind::Manifest).unwrap().0).unwrap();
    let grant = &state.grants[0];
    let key = VaultKey::unwrap(&grant.data.0, &account_key, &home, head.key_epoch).unwrap();
    let list = &state.item_list.0;
    let list = ItemList::open(list, &head.items_root, &key, &home, head.seq).unwrap();
    let membership = list.entries.iter().find(|(id, entry)| {
        let call = api::FetchBlobs {
            vault_id: home.into(),
            hashes: vec![entry.blob.into()],
        };
        let blob = hostile.call(&call).unwrap().blobs.remove(0);
        let position = vault_crypto::ItemRef {
            vault_id: home,
            item_id: **id,
            revision: entry.revision,
        };
        let item = Item::open(&SealedItem::decode(&blob.0).unwrap(), &key, &position);
        item.unwrap().text("type") == Some("organization")
    });
    let membership = *membership.unwrap().0;
    let field = format!("state.{}", api::Id::from([9; 16]));
    ada.edit_item(&home, &membership, |item| {
        item.set(&field, Value::Bytes(vec![9; 32]))
    })
    .unwrap();
    ada.sync().unwrap();
    assert!(!ada.sync().unwrap().problems.is_empty());
    assert!(organization(&ada).diverged);
}

#[test]
fn servers_cannot_undo_changes_by_hiding_items() {
    let mut server = Server::new(RegistrationMode::Open);
    let (mut ada, _) = register(&server, "ada@example.org");
    let (mut ben, _) = register(&server, "ben@example.org");
    introduce(&mut ada, &mut ben);
    let family = ada.create_vault("Family").unwrap();
    ada.share_vault(&family, "ben@example.org", Role::Write)
        .unwrap();
    let mail = add_login(&mut ada, &family, "Mail", "leaked");
    sync(&mut ada);
    sync(&mut ben);

    // Ada's change only reaches a server that the others do not see.
    let copies = ["a.db", "b.db"].map(|name| server.remember(name));
    server.show(&copies[0]);
    add_login(&mut ada, &family, "Router", "x");
    sync(&mut ada);
    server.show(&copies[1]);
    set(&mut ben, &family, &mail, "password", "new");
    sync(&mut ben);
    let blobs = rusqlite::Connection::open(&server.database).unwrap();
    blobs
        .execute_batch("CREATE TABLE lost AS SELECT * FROM blobs; DELETE FROM blobs")
        .unwrap();
    assert_eq!(ada.sync().unwrap().incomplete, [family]);
    // What she had is still there, as another item.
    assert_eq!(titles(&ada, &family), ["Mail", "Router"]);
    blobs
        .execute_batch("INSERT OR IGNORE INTO blobs SELECT * FROM lost; DROP TABLE lost")
        .unwrap();
    for client in [&mut ben, &mut ada] {
        sync(client);
        let item = client.item(&family, &mail).unwrap();
        assert_eq!(item.text("password"), Some("new"));
        assert_eq!(titles(client, &family), ["Mail", "Mail", "Router"]);
    }
}

#[test]
fn attachments_cannot_name_too_many_blocks() {
    const BLOCKS: u64 = 28_000;
    let server = Server::new(RegistrationMode::Open);
    let (mut ada, _) = register(&server, "ada@example.org");
    let (mut ben, _) = register(&server, "ben@example.org");
    introduce(&mut ada, &mut ben);
    let family = ada.create_vault("Family").unwrap();
    ada.share_vault(&family, "ben@example.org", Role::Write)
        .unwrap();
    sync(&mut ben);
    let field = format!("attachment.{:032x}", 1);
    let mut items = Vec::new();
    for number in 0..8 {
        let blocks = (0..BLOCKS).map(|block| {
            let mut hash = [number; 32];
            hash[..8].copy_from_slice(&block.to_be_bytes());
            Value::Bytes(hash.to_vec())
        });
        let file = record([
            Value::Text("file".into()),
            Value::Uint(BLOCKS * Attachment::BLOCK as u64),
            Value::Bytes(vec![1; 32]),
            Value::Array(blocks.collect()),
        ]);
        let item = ben.create_item(&family, |item| item.set(&field, file));
        items.push(item.unwrap());
    }
    sync(&mut ben);
    sync(&mut ada);

    // Everything is offered again after a login.
    ada.reconnect(PASSWORD, None).unwrap();
    sync(&mut ada);
    for item in &items {
        ada.edit_item(&family, item, |item| item.remove(&field))
            .unwrap();
    }
    sync(&mut ada);
    let ben = ada.find_person("ben@example.org").unwrap().user_id;
    ada.remove_member(&family, &ben).unwrap();
}

#[test]
fn removed_devices_do_not_stop_an_organization() {
    let mut server = Server::new(RegistrationMode::Open);
    let (mut owner, kit) = register(&server, "ada@example.org");
    let (mut admin, _) = register(&server, "ben@example.org");
    let (mut member, _) = register(&server, "cleo@example.org");
    let id = owner.create_organization("Example").unwrap();
    admit(&mut owner, &mut admin, OrgRole::Admin);
    admit(&mut owner, &mut member, OrgRole::Member);
    sync(&mut admin);
    let mut lost = sign_in(&server, "ada@example.org", &kit.secret_key);
    let (ben, cleo) = (own_id(&admin), own_id(&member));
    let old = server.remember("old.db");
    owner.remove_organization_member(&id, &ben).unwrap();
    sync(&mut owner);
    let new = server.remember("new.db");
    server.show(&old);
    admin.remove_organization_member(&id, &cleo).unwrap();
    sync(&mut lost);
    server.show(&new);
    assert!(!lost.sync().unwrap().problems.is_empty());
    assert!(!owner.sync().unwrap().problems.is_empty());

    let device = owner.devices().into_iter().find(|(_, own)| !own).unwrap().0;
    let kit = Kit::generate().unwrap();
    owner.remove_devices(&[device], PASSWORD, &kit).unwrap();
    sync(&mut owner);
    assert!(organization(&owner).available);
    let third = sign_in(&server, "ada@example.org", &kit.secret_key);
    assert!(organization(&third).available);
}

#[test]
fn deceived_devices_do_not_choose_the_history_for_others() {
    let mut server = Server::new(RegistrationMode::Open);
    let (mut owner, kit) = register(&server, "ada@example.org");
    let (mut admin, _) = register(&server, "ben@example.org");
    let (mut member, _) = register(&server, "cleo@example.org");
    let id = owner.create_organization("Example").unwrap();
    admit(&mut owner, &mut admin, OrgRole::Admin);
    admit(&mut owner, &mut member, OrgRole::Member);
    sync(&mut admin);
    let mut second = sign_in(&server, "ada@example.org", &kit.secret_key);
    let (ben, cleo) = (own_id(&admin), own_id(&member));
    let old = server.remember("old.db");
    owner.remove_organization_member(&id, &ben).unwrap();
    sync(&mut owner);
    let new = server.remember("new.db");

    // The device sees the history of the removed admin, and writes last.
    server.show(&old);
    admin.remove_organization_member(&id, &cleo).unwrap();
    let hidden = server.remember("hidden.db");
    sync(&mut second);
    server.show(&new);
    assert!(!second.sync().unwrap().problems.is_empty());

    // Both devices notice, and so does a new one that sees either history.
    assert!(!owner.sync().unwrap().problems.is_empty());
    assert!(organization(&owner).diverged && organization(&second).diverged);
    let mut third = sign_in(&server, "ada@example.org", &kit.secret_key);
    assert!(!third.sync().unwrap().problems.is_empty());
    assert!(third.organizations().is_empty());
    assert!(hidden.exists());

    // The deceived one starts again, and nothing is lost.
    second.leave_organization(&id).unwrap();
    sync(&mut second);
    for client in [&mut owner, &mut third, &mut second] {
        sync(client);
        let info = organization(client);
        assert!(info.available && !info.diverged);
        assert!(info.members.iter().all(|m| m.user_id != ben));
        assert!(info.members.iter().any(|m| m.user_id == cleo));
    }
}

#[test]
fn revocations_outlast_a_removed_writer() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    let direct = std::mem::replace(&mut server.url, hostile.url.clone());
    let (mut first, kit) = register(&server, "ada@example.org");
    server.url = direct;
    let (mut ben, _) = register(&server, "ben@example.org");
    let (mut bob, _) = register(&server, "bob@example.org");
    introduce(&mut first, &mut ben);
    introduce(&mut first, &mut bob);
    let family = first.create_vault("Family").unwrap();
    first
        .share_vault(&family, "ben@example.org", Role::Write)
        .unwrap();
    let settings = EmergencySettings {
        days: 7,
        vaults: vec![family],
    };
    let bob_id = first.find_person("bob@example.org").unwrap().user_id;
    first.set_emergency_access(&bob_id, Some(settings)).unwrap();
    let mut second = sign_in(&server, "ada@example.org", &kit.secret_key);
    let ben_id = first.find_person("ben@example.org").unwrap().user_id;

    // One device ends the access, and a writer makes the last change.
    let copies = ["a.db", "b.db"].map(|name| server.remember(name));
    server.show(&copies[0]);
    first.set_emergency_access(&bob_id, None).unwrap();
    sync(&mut ben);
    add_login(&mut ben, &family, "Router", "x");
    sync(&mut ben);
    sync(&mut first);
    // The other one removes the writer.
    server.show(&copies[1]);
    second.remove_member(&family, &ben_id).unwrap();
    add_login(&mut second, &family, "Printer", "x");
    sync(&mut second);
    let old_home = pull(&hostile, &second.home().unwrap());
    let hex: String = family.iter().map(|b| format!("{b:02x}")).collect();
    let epoch = format!("SELECT max(key_epoch) FROM grants WHERE vault_id = x'{hex}'");
    let old_epoch = server.count(&epoch);

    sync(&mut first);
    assert!(server.count(&epoch) > old_epoch);
    let people = |client: &Client| {
        let mut vaults = client.vaults().into_iter();
        let family = vaults.find(|v| v.id == family).unwrap();
        family.members.members.len()
    };
    assert_eq!(people(&first), 1);
    assert_eq!(titles(&first, &family), ["Printer"]);
    let database = rusqlite::Connection::open(&server.database).unwrap();
    database.execute("DELETE FROM emergency", []).unwrap();
    // A new device that only sees the old settings gives no access.
    freeze(&hostile, &second.home().unwrap(), old_home);
    server.url = hostile.url.clone();
    let mut third = sign_in(&server, "ada@example.org", &kit.secret_key);
    third.sync().unwrap();
    assert!(third.emergency_contacts()[0].needs_confirmation);
    assert_eq!(server.count("SELECT count(*) FROM emergency"), 0);
}

#[test]
fn writers_cannot_keep_the_owner_from_ending_access() {
    let server = Server::new(RegistrationMode::Open);
    let (mut ada, _) = register(&server, "ada@example.org");
    let (mut ben, _) = register(&server, "ben@example.org");
    let (mut bob, _) = register(&server, "bob@example.org");
    introduce(&mut ada, &mut ben);
    introduce(&mut ada, &mut bob);
    let family = ada.create_vault("Family").unwrap();
    ada.share_vault(&family, "ben@example.org", Role::Write)
        .unwrap();
    let settings = EmergencySettings {
        days: 7,
        vaults: vec![family],
    };
    let bob_id = ada.find_person("bob@example.org").unwrap().user_id;
    ada.set_emergency_access(&bob_id, Some(settings.clone()))
        .unwrap();
    let router = add_login(&mut ada, &family, "Router", "x");
    sync(&mut ada);
    sync(&mut ben);

    let fill = |ben: &mut Client, id: &Id| {
        // Nothing else fits in after that.
        let mut edit = |spare: usize| {
            let text = "x".repeat((1 << 20) - spare);
            ben.edit_item(&family, id, |item| item.set_text("filling", &text))
        };
        assert!((0..200).any(|n| edit(n * 20).is_ok()));
        sync(ben);
    };
    let epoch = || server.count("SELECT max(key_epoch) FROM grants");
    let old = epoch();
    fill(&mut ben, &[0; 16]);
    ada.set_emergency_access(&bob_id, None).unwrap();
    assert_eq!(server.count("SELECT count(*) FROM emergency"), 0);
    assert!(epoch() > old);
    let name = |client: &Client| {
        let mut vaults = client.vaults().into_iter();
        vaults.find(|v| v.id == family).unwrap().name
    };
    assert_eq!(name(&ada), "Family");
    // That settles it for everyone.
    sync(&mut ben);
    let settled = epoch();
    sync(&mut ada);
    sync(&mut ben);
    assert_eq!((epoch(), name(&ben)), (settled, "Family".into()));
    ada.set_emergency_access(&bob_id, Some(settings)).unwrap();
    assert!(ada.emergency_contacts()[0].active);

    // Changes on both sides may not fit into one item.
    let text = "y".repeat(100_000);
    ada.edit_item(&family, &router, |item| item.set_text("notes", &text))
        .unwrap();
    fill(&mut ben, &router);
    ada.rename_vault(&family, "Home").unwrap();
    fill(&mut ben, &[0; 16]);
    sync(&mut ada);
    let ben_id = ada.find_person("ben@example.org").unwrap().user_id;
    ada.remove_member(&family, &ben_id).unwrap();
    assert_eq!(titles(&ada, &family), ["Router"]);
}

#[test]
fn shared_vaults_never_become_the_home_vault() {
    let server = Server::new(RegistrationMode::Open);
    let (mut ada, _) = register(&server, "ada@example.org");
    let (mut ben, _) = register(&server, "ben@example.org");
    introduce(&mut ada, &mut ben);
    let ben_id = ada.find_person("ben@example.org").unwrap().user_id;
    let home = ada.home().unwrap();
    // The one with the lowest id would be chosen.
    for _ in 0..8 {
        let vault = ada.create_vault("Family").unwrap();
        ada.share_vault(&vault, "ben@example.org", Role::Write)
            .unwrap();
        sync(&mut ben);
        ben.edit_item(&vault, &[0; 16], |about| about.set_text("home", ""))
            .unwrap();
        sync(&mut ben);
        ada.remove_member(&vault, &ben_id).unwrap();
    }
    let homes = |ada: &Client| ada.vaults().iter().filter(|v| v.home).count();
    assert_eq!((ada.home(), homes(&ada)), (Some(home), 1));
    ada.replace_identity(PASSWORD, NEW_PASSWORD, &Kit::generate().unwrap())
        .unwrap();
    assert_eq!(homes(&ada), 1);
}

#[test]
fn contacts_with_two_identities_lose_the_older_one() {
    let mut server = Server::new(RegistrationMode::Open);
    let (mut first, kit) = register(&server, "ada@example.org");
    let (mut bob, _) = register(&server, "bob@example.org");
    let old = first.find_person("bob@example.org").unwrap();
    let family = first.create_vault("Family").unwrap();
    let mut second = sign_in(&server, "ada@example.org", &kit.secret_key);
    // Each device adds the contact, in both orders of the entries.
    for round in 0..4 {
        for contact in first.contacts() {
            first.remove_contact(&contact).unwrap();
        }
        sync(&mut first);
        sync(&mut second);
        let old = first.find_person("bob@example.org").unwrap_or(old.clone());
        let copy = server.remember(&format!("{round}.db"));
        first.add_contact(&old).unwrap();
        first
            .set_emergency_access(
                &old.user_id,
                Some(EmergencySettings {
                    days: 7,
                    vaults: vec![family],
                }),
            )
            .unwrap();
        server.show(&copy);
        let new = vault_client::Person {
            fingerprint: [9; 32],
            ..old.clone()
        };
        second.add_contact(&new).unwrap();
        sync(&mut second);
        sync(&mut first);
        assert_eq!(first.contacts().len(), 2);

        // The home vault gets a new key when its histories are merged.
        let id: String = family.iter().map(|b| format!("{b:02x}")).collect();
        let sql = format!("SELECT max(key_epoch) FROM grants WHERE vault_id = x'{id}'");
        let epoch = || server.count(&sql);
        let before = epoch();
        first.add_contact(&new).unwrap();
        sync(&mut first);
        assert_eq!(epoch(), before + 1, "{round}");
        assert!(first.emergency_contacts().is_empty());
        let contacts = first.contacts();
        assert_eq!(contacts.len(), 1);
        assert_eq!(contacts[0].person.fingerprint, new.fingerprint);
        sync(&mut second);
    }
    sync(&mut bob);
}

#[test]
fn hidden_settings_give_no_emergency_access() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    let direct = std::mem::replace(&mut server.url, hostile.url.clone());
    let (mut creator, kit) = register(&server, "ada@example.org");
    let mut second = sign_in(&server, "ada@example.org", &kit.secret_key);
    register(&server, "bob@example.org");
    let person = creator.find_person("bob@example.org").unwrap();
    creator.add_contact(&person).unwrap();
    let family = creator.create_vault("Family").unwrap();
    let settings = |days| EmergencySettings {
        days,
        vaults: vec![family],
    };
    let bob_id = person.user_id;
    creator
        .set_emergency_access(&bob_id, Some(settings(7)))
        .unwrap();
    sync(&mut second);
    assert!(second.emergency_contacts()[0].active);
    let home = creator.home().unwrap();
    let first = pull(&hostile, &home);

    server.url = direct;
    let mut third = sign_in(&server, "ada@example.org", &kit.secret_key);
    let given = "SELECT count(*) FROM emergency";
    // The access was changed, and then taken back.
    for (settings, expected) in [(Some(settings(30)), 1), (None, 0)] {
        third.set_emergency_access(&bob_id, settings).unwrap();
        freeze(&hostile, &home, first.clone());
        let database = rusqlite::Connection::open(&server.database).unwrap();
        for client in [&mut creator, &mut second] {
            database.execute("DELETE FROM emergency", []).unwrap();
            sync(client);
            assert_eq!(server.count(given), 0);
            let contact = client.emergency_contacts().remove(0);
            assert!(!contact.active && contact.needs_confirmation);
        }
        hostile.behave();
        sync(&mut third);
        assert_eq!(server.count(given), expected);
    }
    for client in [&mut creator, &mut second] {
        sync(client);
        assert!(client.emergency_contacts().is_empty());
    }

    // One device takes back settings that another has replaced.
    creator
        .set_emergency_access(&bob_id, Some(settings(7)))
        .unwrap();
    let first = pull(&hostile, &home);
    third
        .set_emergency_access(&bob_id, Some(settings(30)))
        .unwrap();
    let newer = pull(&hostile, &home);
    freeze(&hostile, &home, first.clone());
    creator.set_emergency_access(&bob_id, None).unwrap_err();
    // Whoever has seen the newer ones does not go on with them.
    freeze(&hostile, &home, newer);
    server.url = hostile.url.clone();
    let database = rusqlite::Connection::open(&server.database).unwrap();
    database.execute("DELETE FROM emergency", []).unwrap();
    let mut fourth = sign_in(&server, "ada@example.org", &kit.secret_key);
    fourth.sync().unwrap();
    assert!(fourth.emergency_contacts()[0].needs_confirmation);
    assert_eq!(server.count(given), 0);
}

#[test]
fn newer_settings_end_with_an_older_revocation() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    let direct = std::mem::replace(&mut server.url, hostile.url.clone());
    let (mut first, kit) = register(&server, "ada@example.org");
    server.url = direct;
    let (_bob, _) = register(&server, "bob@example.org");
    let person = first.find_person("bob@example.org").unwrap();
    first.add_contact(&person).unwrap();
    let family = first.create_vault("Family").unwrap();
    let home = first.home().unwrap();
    let settings = |days| EmergencySettings {
        days,
        vaults: vec![family],
    };
    let bob_id = person.user_id;
    first
        .set_emergency_access(&bob_id, Some(settings(7)))
        .unwrap();
    let mut second = sign_in(&server, "ada@example.org", &kit.secret_key);
    let given = "SELECT count(*) FROM emergency";

    // Neither device knows what the other one does. The changes happen in both
    // orders.
    for is_last in [true, false] {
        let copies = ["a.db", "b.db"].map(|name| server.remember(&format!("{is_last}-{name}")));
        let mut newer = serde_json::Value::Null;
        for is_change in [is_last, !is_last] {
            server.show(&copies[usize::from(is_change)]);
            if is_change {
                first
                    .set_emergency_access(&bob_id, Some(settings(30)))
                    .unwrap();
                newer = pull(&hostile, &home);
            } else {
                second.set_emergency_access(&bob_id, None).unwrap();
            }
        }
        server.show(&copies[1]);
        sync(&mut second);

        // The server hides that from a new device, except for the new key.
        freeze(&hostile, &home, newer);
        let database = rusqlite::Connection::open(&server.database).unwrap();
        database.execute("DELETE FROM emergency", []).unwrap();
        let direct = std::mem::replace(&mut server.url, hostile.url.clone());
        let mut third = sign_in(&server, "ada@example.org", &kit.secret_key);
        third.sync().unwrap();
        let contact = third.emergency_contacts().remove(0);
        assert!(!contact.active && contact.needs_confirmation);
        assert_eq!(server.count(given), 0);
        server.url = direct;
        hostile.behave();
        sync(&mut first);
        first
            .set_emergency_access(&bob_id, Some(settings(7)))
            .unwrap();
        assert_eq!(server.count(given), 1);
        sync(&mut second);
    }
}

#[test]
fn contacts_that_were_added_twice_lose_access_together() {
    let mut server = Server::new(RegistrationMode::Open);
    let (mut first, kit) = register(&server, "ada@example.org");
    let (_bob, _) = register(&server, "bob@example.org");
    let person = first.find_person("bob@example.org").unwrap();
    let family = first.create_vault("Family").unwrap();
    let mut second = sign_in(&server, "ada@example.org", &kit.secret_key);
    let copies = ["a.db", "b.db"].map(|name| server.remember(name));
    for (client, copy) in [&mut first, &mut second].into_iter().zip(&copies) {
        server.show(copy);
        client.add_contact(&person).unwrap();
        let settings = EmergencySettings {
            days: 7,
            vaults: vec![family],
        };
        client
            .set_emergency_access(&person.user_id, Some(settings))
            .unwrap();
    }
    server.show(&copies[0]);
    sync(&mut second);
    assert_eq!(second.contacts().len(), 2);

    let epoch = || server.count("SELECT max(key_epoch) FROM grants");
    let old = epoch();
    second.set_emergency_access(&person.user_id, None).unwrap();
    assert!(second.emergency_contacts().is_empty());
    assert_eq!(server.count("SELECT count(*) FROM emergency"), 0);
    assert_eq!(epoch(), old + 1);
    let contact = second.contacts().remove(0);
    second.remove_contact(&contact).unwrap();
    assert!(second.contacts().is_empty());
}

#[test]
fn contacts_with_a_new_identity_lose_their_emergency_access() {
    let server = Server::new(RegistrationMode::Open);
    let (mut ada, _) = register(&server, "ada@example.org");
    let (mut bob, _) = register(&server, "bob@example.org");
    introduce(&mut ada, &mut bob);
    let family = ada.create_vault("Family").unwrap();
    let settings = EmergencySettings {
        days: 7,
        vaults: vec![family],
    };
    let bob_id = ada.find_person("bob@example.org").unwrap().user_id;
    ada.set_emergency_access(&bob_id, Some(settings.clone()))
        .unwrap();
    let epoch = || server.count("SELECT max(key_epoch) FROM grants");
    let old = epoch();
    bob.replace_identity(PASSWORD, NEW_PASSWORD, &Kit::generate().unwrap())
        .unwrap();
    sync(&mut ada);

    let person = ada.find_person("bob@example.org").unwrap();
    ada.add_contact(&person).unwrap();
    sync(&mut ada);
    assert!(ada.emergency_contacts().is_empty());
    assert_eq!(server.count("SELECT count(*) FROM emergency"), 0);
    // Someone else may have the old identity.
    assert_eq!(epoch(), old + 1);
    sync(&mut ada);
    assert_eq!(epoch(), old + 1);
}

#[test]
fn keys_are_replaced_after_a_lost_connection() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    server.url = hostile.url.clone();
    let (mut ada, _) = register(&server, "ada@example.org");
    register(&server, "bob@example.org");
    let person = ada.find_person("bob@example.org").unwrap();
    ada.add_contact(&person).unwrap();
    let family = ada.create_vault("Family").unwrap();
    let settings = EmergencySettings {
        days: 7,
        vaults: vec![family],
    };
    let bob_id = person.user_id;
    ada.set_emergency_access(&bob_id, Some(settings)).unwrap();
    let epoch = || server.count("SELECT max(key_epoch) FROM grants");
    let old = epoch();

    hostile.handle(|name, request, forward| match name {
        "vault/push" => serde_json::Value::Null,
        _ => forward(request),
    });
    assert!(ada.set_emergency_access(&bob_id, None).is_err());
    assert_eq!(epoch(), old);
    // The app shows it as long as the server refuses the new key.
    add_login(&mut ada, &family, "Router", "x");
    assert!(ada.sync().is_err() || ada.sync().is_ok_and(|r| !r.problems.is_empty()));
    hostile.behave();
    let Device { directory, client } = ada;
    drop(client);
    let mut ada = Client::unlock(directory.path(), PASSWORD).unwrap();
    ada.sync().unwrap();
    assert!(ada.emergency_contacts().is_empty());
    assert_eq!(server.count("SELECT count(*) FROM emergency"), 0);
    assert_eq!(epoch(), old + 1);
}

#[test]
fn nobody_continues_two_histories_of_former_managers() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    let direct = std::mem::replace(&mut server.url, hostile.url.clone());
    let (mut ada, _) = register(&server, "ada@example.org");
    let (mut dora, _) = register(&server, "dora@example.org");
    let (mut eve, kit) = register(&server, "eve@example.org");
    introduce(&mut ada, &mut dora);
    introduce(&mut ada, &mut eve);
    let family = ada.create_vault("Family").unwrap();
    let id = add_login(&mut ada, &family, "Router", "old");
    for email in ["dora@example.org", "eve@example.org"] {
        ada.share_vault(&family, email, Role::Manage).unwrap();
    }
    for client in [&mut ada, &mut dora, &mut eve] {
        sync(client);
    }
    let mut other = sign_in(&server, "eve@example.org", &kit.secret_key);
    server.url = direct;
    let copies = ["first.db", "second.db"].map(|name| server.remember(name));
    let eve_id = ada.find_person("eve@example.org").unwrap().user_id;
    ada.remove_member(&family, &eve_id).unwrap();
    // The proxy keeps the session of whoever has called it last.
    let ours = pull(&hostile, &family);
    let new = server.remember("new.db");

    server.show(&copies[0]);
    set(&mut other, &family, &id, "url", "https://other.example.org");
    sync(&mut other);
    let theirs = pull(&hostile, &family);
    server.show(&copies[1]);
    set(&mut eve, &family, &id, "url", "https://eve.example.org");
    sync(&mut eve);
    sync(&mut dora);
    assert_eq!(text(&dora, &family, &id, "url"), "https://eve.example.org");

    // Dora learns that Eve was removed, but only sees another change by her.
    server.show(&new);
    let mut mixed = theirs;
    mixed["lists"] = ours["lists"].clone();
    freeze(&hostile, &family, mixed);
    let problems = dora.sync().unwrap().problems;
    assert!(matches!(problems[..], [(_, Error::VaultFork(_))]));
    hostile.behave();
    sync(&mut dora);
    assert_eq!(text(&dora, &family, &id, "url"), "");
}

#[test]
fn keys_of_people_who_have_left_are_not_used_again() {
    let server = Server::new(RegistrationMode::Open);
    let [mut owner, mut admin, mut member] = team(&server);
    let id = organization(&owner).id;
    set_role(&mut owner, &own_id(&member), OrgRole::Admin).unwrap();
    for client in [&mut owner, &mut admin, &mut member] {
        sync(client);
    }
    let vault = admin.create_organization_vault(&id, "Servers").unwrap();
    let router = add_login(&mut admin, &vault, "Router", "x");
    sync(&mut admin);
    admin
        .share_organization_vault(&vault, &own_id(&member), Role::Manage)
        .unwrap();
    sync(&mut member);

    // The last change is by someone who has left, and there is another one that
    // nobody has seen yet.
    set(&mut member, &vault, &router, "notes", "y");
    sync(&mut member);
    owner
        .remove_organization_member(&id, &own_id(&member))
        .unwrap();
    set(&mut admin, &vault, &router, "password", "z");
    let headers = |server: &Server| -> Vec<u64> {
        let database = rusqlite::Connection::open(&server.database).unwrap();
        let mut query = database
            .prepare("SELECT payload FROM headers WHERE vault_id = ?1")
            .unwrap();
        let rows = query.query_map([vault], |row| row.get::<_, Vec<u8>>(0));
        let epoch = |payload: Vec<u8>| Manifest::decode(&payload).unwrap().key_epoch;
        rows.unwrap()
            .map(|payload| epoch(payload.unwrap()))
            .collect()
    };
    let before = headers(&server);
    sync(&mut admin);
    let after = headers(&server);
    let newest = before.iter().max();
    let with_old_key = |epochs: &[u64]| epochs.iter().filter(|e| Some(*e) <= newest).count();
    assert!(after.len() > before.len());
    assert_eq!(with_old_key(&after), before.len());
}

#[test]
fn servers_cannot_exchange_the_names_of_contacts() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    server.url = hostile.url.clone();
    let [mut owner, admin, member] = team(&server);
    let person = owner.find_person(admin.email()).unwrap();
    assert_eq!(person.fingerprint, admin.fingerprint());
    owner.add_contact(&person).unwrap();
    let email = person.email.clone();
    let other = member.email().to_owned();
    hostile.change_answers(move |name, answer| {
        if name != "organization/get" {
            return;
        }
        for user in answer["users"].as_array_mut().unwrap() {
            if user["email"] == email.as_str() {
                user["email"] = other.as_str().into();
            } else if user["email"] == other.as_str() {
                // Looks the same with an invisible character.
                user["email"] = format!("\u{200b}{email}").into();
            }
        }
    });
    let id = organization(&owner).id;
    owner.rename_organization(&id, "Changed").unwrap();
    sync(&mut owner);
    let members = organization(&owner).members;
    let find = |client: &Client| {
        let id = own_id(client);
        members.iter().find(|m| m.user_id == id).unwrap()
    };
    assert_eq!(find(&admin).email.as_ref(), Some(&person.email));
    assert!(find(&admin).is_contact);
    assert_eq!(find(&member).email, None);
    assert!(!find(&member).is_contact);
}

#[test]
fn requests_do_not_get_the_names_of_contacts() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    server.url = hostile.url.clone();
    let (mut owner, _) = register(&server, "ada@example.org");
    let (friend, _) = register(&server, "david@example.org");
    let (mut eve, _) = register(&server, "eve@example.org");
    let person = owner.find_person(friend.email()).unwrap();
    owner.add_contact(&person).unwrap();
    let id = owner.create_organization("Example").unwrap();
    let link = owner.invite(&id, "David").unwrap();
    eve.join_organization(&link, None).unwrap();
    for name in [
        "david@example.org",
        "clavid@example.org",
        "d\u{430}vid@example.org",
    ] {
        hostile.change_answers(move |call, answer| {
            if call == "organization/get" {
                for invitation in answer["invitations"].as_array_mut().unwrap() {
                    if invitation["request"].is_object() {
                        invitation["request"]["user"]["email"] = name.into();
                    }
                }
            }
        });
        owner.invite(&id, "someone").unwrap();
        owner.sync().unwrap();
        let requests = organization(&owner).requests;
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].email, None, "{name}");
    }
    hostile.behave();
    owner.invite(&id, "someone").unwrap();
    owner.sync().unwrap();
    let request = organization(&owner).requests.remove(0);
    assert_eq!(request.email.as_deref(), Some("eve@example.org"));
}

#[test]
fn recovery_needs_a_key_from_a_member() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    server.url = hostile.url.clone();
    let [mut owner, mut admin, _member] = team(&server);
    let id = organization(&owner).id;
    let vault = admin.create_organization_vault(&id, "Servers").unwrap();
    add_login(&mut admin, &vault, "Router", "x");
    sync(&mut admin);

    // The right key, but signed by someone who was never in the vault.
    let stranger = Identity::generate().unwrap();
    hostile.change_answers(move |name, answer| {
        if name != "organization/vaults" {
            return;
        }
        for vault in answer["vaults"].as_array_mut().unwrap() {
            let signed: api::Bytes = serde_json::from_value(vault["recovery"].take()).unwrap();
            let signed = Signed::decode(&signed.0).unwrap();
            let (payload, _) = signed.verify(Kind::OrgRecovery).unwrap();
            let signed = stranger.sign(Kind::OrgRecovery, payload.to_vec());
            let signed: api::Bytes = signed.encode().into();
            vault["recovery"] = serde_json::to_value(signed).unwrap();
        }
    });
    assert_eq!(owner.organization_vaults(&id).unwrap()[0].name, "");
    assert!(owner.take_over_vault(&id, &vault).is_err());

    // Members who have left since then are fine.
    hostile.behave();
    let user = own_id(&admin);
    owner.remove_organization_member(&id, &user).unwrap();
    assert_eq!(owner.organization_vaults(&id).unwrap()[0].name, "Servers");
    owner.take_over_vault(&id, &vault).unwrap();
    assert_eq!(titles(&owner, &vault), ["Router"]);
}

#[test]
fn admins_accept_the_key_they_have_seen() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    server.url = hostile.url.clone();
    let (mut ada, _) = register(&server, "ada@example.org");
    let (mut ben, _) = register(&server, "ben@example.org");
    let id = ada.create_organization("Example").unwrap();
    let link = ada.invite(&id, "Ben").unwrap();
    ben.join_organization(&link, None).unwrap();
    sync(&mut ada);
    let seen = organization(&ada).requests.remove(0);
    assert_eq!(seen.fingerprint, ben.fingerprint());

    // Someone who has read the link asks with a key of their own while the
    // admin compares the fingerprint.
    let parts: Vec<&str> = link.split(['.', '@']).collect();
    let invitation_id: api::Id = parts[2].parse().unwrap();
    let secret: api::Hash = parts[3].parse().unwrap();
    let identity = Identity::generate().unwrap();
    let request = vault_crypto::JoinRequest {
        org_id: id,
        invitation_id: invitation_id.0,
        user_id: seen.user_id,
        fingerprint: identity.fingerprint(),
    };
    let code: api::Hash = request.code(&secret.0).unwrap().into();
    let bundle = identity.key_bundle(&seen.user_id, 1).unwrap();
    let bundle: api::Bytes = bundle.encode().into();
    hostile.change_answers(move |name, answer| {
        if name == "organization/get" {
            for invitation in answer["invitations"].as_array_mut().unwrap() {
                let request = &mut invitation["request"];
                request["code"] = serde_json::to_value(code).unwrap();
                request["user"]["key_bundle"] = serde_json::to_value(&bundle).unwrap();
            }
        }
    });
    for as_service in [false, true] {
        let result = if as_service {
            ada.accept_service(&id, &seen.invitation_id, &seen.fingerprint)
        } else {
            ada.accept_request(&id, &seen.invitation_id, &seen.fingerprint)
        };
        assert!(matches!(result, Err(Error::ChangedIdentity)), "{result:?}");
        assert_eq!(organization(&ada).members.len(), 1);
    }

    hostile.behave();
    ada.accept_request(&id, &seen.invitation_id, &seen.fingerprint)
        .unwrap();
    // The same goes for changes of the role.
    let other = identity.fingerprint();
    let result = ada.set_organization_role(&id, &seen.user_id, &other, OrgRole::Owner);
    assert!(matches!(result, Err(Error::ChangedIdentity)), "{result:?}");
    set_role(&mut ada, &seen.user_id, OrgRole::Owner).unwrap();
}

#[test]
fn an_invited_person_cannot_take_the_place_of_an_owner() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    server.url = hostile.url.clone();
    let (mut ada, _) = register(&server, "ada@example.org");
    let (mut ben, _) = register(&server, "ben@example.org");
    let (mut eve, _) = register(&server, "eve@example.org");
    let id = ada.create_organization("Example").unwrap();
    admit(&mut ada, &mut ben, OrgRole::Owner);
    let target = own_id(&ben);

    // Eve gets an ordinary invitation and controls the server. She asks with
    // the id of an owner and a key of her own.
    let link = ada.invite(&id, "Eve").unwrap();
    eve.join_organization(&link, None).unwrap();
    let parts: Vec<&str> = link.split(['.', '@']).collect();
    let invitation_id: api::Id = parts[2].parse().unwrap();
    let secret: api::Hash = parts[3].parse().unwrap();
    let identity = Identity::generate().unwrap();
    let request = vault_crypto::JoinRequest {
        org_id: id,
        invitation_id: invitation_id.0,
        user_id: target,
        fingerprint: identity.fingerprint(),
    };
    let code: api::Hash = request.code(&secret.0).unwrap().into();
    let bundle: api::Bytes = identity.key_bundle(&target, 1).unwrap().encode().into();
    hostile.change_answers(move |name, answer| {
        if name != "organization/get" {
            return;
        }
        for invitation in answer["invitations"].as_array_mut().unwrap() {
            let request = &mut invitation["request"];
            if !request.is_null() {
                request["code"] = serde_json::to_value(code).unwrap();
                request["user"]["user_id"] = serde_json::to_value(api::Id::from(target)).unwrap();
                request["user"]["key_bundle"] = serde_json::to_value(&bundle).unwrap();
            }
        }
    });
    sync(&mut ada);
    let found = organization(&ada).requests.remove(0);
    assert_eq!(found.email.as_deref(), Some("eve@example.org"));
    assert_eq!(found.replaces, Some(OrgRole::Owner));
    assert!(
        ada.accept_request(&id, &found.invitation_id, &found.fingerprint)
            .is_err()
    );
    assert!(
        ada.accept_service(&id, &found.invitation_id, &found.fingerprint)
            .is_err()
    );
    let members = organization(&ada).members;
    let owner = members.iter().find(|m| m.user_id == target).unwrap();
    assert_eq!(owner.fingerprint, ben.fingerprint());
}

// Clients that do not follow the rules

#[test]
fn passwords_can_only_be_tested_by_logging_in() {
    let server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    let (_ada, _) = register(&server, "ada@example.org");
    let key = Kit::generate().unwrap().recovery_key;
    let (_, request) = Login::start(Credential::Recovery(key)).unwrap();
    // Both requests start with the same element, and so do the answers if the
    // server uses the same key for them.
    let element = |bytes: &[u8]| -> [u8; 32] { *bytes.first_chunk().unwrap() };
    let log_in = |email: &str| {
        let call = api::LoginStart {
            email: email.into(),
            slot: api::Slot::Password,
            request: request.clone().into(),
        };
        let answer = hostile.call(&call).unwrap();
        (answer.user_id, element(&answer.response.0))
    };
    let start = |user_id: api::Id| {
        let blinded: api::Bytes = element(&request).to_vec().into();
        let call = api::RegisterStart {
            user_id,
            password_request: blinded.clone(),
            recovery_request: blinded,
        };
        element(&hostile.call(&call).unwrap().password_response.0)
    };
    let (user_id, expected) = log_in("ada@example.org");
    assert_ne!(start(user_id), expected);
    assert_eq!(start(user_id), start(user_id));
    let (unknown, expected) = log_in("eve@example.org");
    assert_eq!(start(unknown), expected);

    // Neither does the call for restored servers tell them apart.
    for user_id in [user_id, unknown] {
        hostile.call(&api::ReconcileStart { user_id }).unwrap();
    }
}

#[test]
fn logins_are_limited() {
    let server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    let attempt = |email: &str| {
        let kit = Kit::generate().unwrap();
        let input = PasswordInput::new(&kit.secret_key, PASSWORD).unwrap();
        let (_, request) = Login::start(Credential::Password(input)).unwrap();
        let result = hostile.call(&api::LoginStart {
            email: email.into(),
            slot: api::Slot::Password,
            request: request.into(),
        });
        result.err()
    };
    for _ in 0..10 {
        assert_eq!(attempt("ada@example.org"), None);
    }
    let refused = attempt("Ada@example.org ");
    assert_eq!(refused, Some(ErrorCode::TooManyRequests));
    assert_eq!(attempt("ben@example.org"), None);
}

#[test]
fn devices_cannot_stay_hidden() {
    let server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    let (ada, kit) = register(&server, "ada@example.org");
    let log_in = |device_id: Id, device_proof: Option<api::Bytes>| {
        let input = PasswordInput::new(&kit.secret_key, PASSWORD).unwrap();
        let (login, request) = Login::start(Credential::Password(input)).unwrap();
        let started = hostile
            .call(&api::LoginStart {
                email: "ada@example.org".into(),
                slot: api::Slot::Password,
                request: request.into(),
            })
            .unwrap();
        let result = login.finish(&started.response.0, Level::CURRENT).unwrap();
        hostile
            .call(&api::LoginFinish {
                login_id: started.login_id,
                finalization: result.finalization.into(),
                device_id: device_id.into(),
                device_proof,
            })
            .unwrap();
        let token = vault_crypto::opaque::session_token(&result.session_key).unwrap();
        api::Hash::from(token)
    };
    let http = Http::new(&server.url).unwrap();
    let is_refused = |token: &api::Hash, path: &str, body: &[u8]| {
        let (status, _) = http
            .send(path, Some(&token.to_string()), Some(body))
            .unwrap();
        status == 401
    };
    let own = ada.devices()[0].0;
    let unproven = [
        log_in([7; 16], None),
        // It does not help to use the id of a device that is in the list.
        log_in(own, None),
        log_in(own, Some(vec![7; 64].into())),
    ];
    for token in &unproven {
        assert!(!is_refused(token, "/api/v1/account/get", b"{}"));
        let path = "/api/v1/account/delete";
        assert!(is_refused(token, path, b"{\"statement\":\"\"}"));
        assert!(is_refused(token, "/api/v1/emergency/list", b"{}"));
        assert!(is_refused(token, "/api/v1/push/set", b"{\"handle\":null}"));
        // They can compare histories, but not read anything.
        let request = api::Pull {
            vault_id: ada.home().unwrap().into(),
            known: None,
            list_number: 0,
        };
        let request = serde_json::to_vec(&request).unwrap();
        let path = "/api/v1/vault/pull";
        let answer = http.send(path, Some(&token.to_string()), Some(&request));
        let vault: api::VaultState = serde_json::from_slice(&answer.unwrap().1).unwrap();
        assert!(!vault.manifest.0.is_empty());
        assert!(vault.item_list.0.is_empty() && vault.grants.is_empty());
    }
    // Only the one that the user can see stays logged in.
    let lasting = "SELECT count(*) FROM sessions WHERE expires_at > unixepoch() + 86400";
    assert_eq!(server.count("SELECT count(*) FROM sessions"), 4);
    assert_eq!(server.count(lasting), 1);
    let _second = sign_in(&server, "ada@example.org", &kit.secret_key);
    assert_eq!(server.count(lasting), 2);

    // Ending such a session does not end the notifications of the real device.
    let database = rusqlite::Connection::open(&server.database).unwrap();
    let handle = "INSERT INTO push_handles SELECT id, ?1, 'handle' FROM users";
    database.execute(handle, [own]).unwrap();
    assert!(!is_refused(&unproven[1], "/api/v1/logout", b"{}"));
    assert_eq!(server.count("SELECT count(*) FROM push_handles"), 1);
}

/// Someone who has the credentials and the keys, but does not want to appear in
/// the list of devices.
#[test]
fn devices_cannot_hide_after_the_login() {
    let server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    let (_ada, kit) = register(&server, "ada@example.org");
    let http = Http::new(&server.url).unwrap();
    let send = |token: &api::Hash, path: &str, body: &[u8]| {
        let answer = http.send(path, Some(&token.to_string()), Some(body));
        answer.unwrap()
    };

    let input = PasswordInput::new(&kit.secret_key, PASSWORD).unwrap();
    let (login, request) = Login::start(Credential::Password(input)).unwrap();
    let started = hostile
        .call(&api::LoginStart {
            email: "ada@example.org".into(),
            slot: api::Slot::Password,
            request: request.into(),
        })
        .unwrap();
    let result = login.finish(&started.response.0, Level::CURRENT).unwrap();
    hostile
        .call(&api::LoginFinish {
            login_id: started.login_id,
            finalization: result.finalization.into(),
            device_id: [7; 16].into(),
            device_proof: None,
        })
        .unwrap();
    let token = vault_crypto::opaque::session_token(&result.session_key).unwrap();
    let token = api::Hash::from(token);

    let account: api::Account =
        serde_json::from_slice(&send(&token, "/api/v1/account/get", b"{}").1).unwrap();
    let user_id = account.user_id.0;
    let wrap = &account.credentials.password_wrap.0;
    let account_key =
        vault_crypto::AccountKey::unwrap(wrap, &result.kek, &user_id, WrapKind::Opaque).unwrap();
    let identity =
        Identity::open(&account.credentials.identity.0, &account_key, &user_id, 1).unwrap();
    let first = Signed::decode(&account.states[0].0).unwrap();
    let first = AccountState::decode(first.verify(Kind::AccountState).unwrap().0).unwrap();
    let hidden = vault_state::Device {
        id: [7; 16],
        public_key: vault_crypto::DeviceKey::generate().unwrap().public_key(),
    };
    let mut with_device = first.clone();
    with_device.number = 2;
    with_device.previous = Some(first.hash());
    with_device.devices.push(hidden);
    with_device.devices.sort_by_key(|device| device.id);
    let mut without = first.clone();
    without.number = 3;
    without.previous = Some(with_device.hash());

    let append = |states: &[&AccountState]| {
        let states = states.iter().map(|state| {
            let signed = identity.sign(Kind::AccountState, state.encode());
            signed.encode().into()
        });
        let request = api::AppendStates {
            states: states.collect(),
        };
        let body = serde_json::to_vec(&request).unwrap();
        send(&token, "/api/v1/account/states", &body).0
    };
    // Neither at once nor one after the other.
    assert_eq!(append(&[&with_device, &without]), 403);
    assert_eq!(append(&[&with_device]), 200);
    assert_eq!(send(&token, "/api/v1/emergency/list", b"{}").0, 200);
    assert_eq!(append(&[&without]), 403);
    assert_eq!(server.count("SELECT max(number) FROM account_states"), 2);

    // Whatever changes the list, a session does not outlive its device.
    let database = rusqlite::Connection::open(&server.database).unwrap();
    let remove = "DELETE FROM account_states WHERE number = 2";
    assert_eq!(database.execute(remove, []).unwrap(), 1);
    for path in ["/api/v1/emergency/list", "/api/v1/account/get"] {
        assert_eq!(send(&token, path, b"{}").0, 401, "{path}");
    }
}

#[test]
fn restored_servers_forget_requests_for_emergency_access() {
    let mut server = Server::new(RegistrationMode::Open);
    let (mut a, _) = register(&server, "ada@example.org");
    let (mut b, _) = register(&server, "bob@example.org");
    introduce(&mut a, &mut b);
    let ada = b.find_person("ada@example.org").unwrap().user_id;
    let bob = a.find_person("bob@example.org").unwrap().user_id;
    let settings = EmergencySettings {
        days: 0,
        vaults: vec![a.home().unwrap()],
    };
    a.set_emergency_access(&bob, Some(settings)).unwrap();
    sync(&mut b);
    b.request_emergency_access(&ada).unwrap();
    let backup = server.back_up();
    a.refuse_emergency_access(&bob).unwrap();

    server.restore(&backup);
    server.release(&b);
    b.reconnect(PASSWORD, None).unwrap();
    sync(&mut b);
    assert!(matches!(
        b.use_emergency_access(&ada),
        Err(Error::Refused(ErrorCode::NotFound))
    ));
    // The owner may have taken it back since, so there is time to notice.
    let accounts = Database::open(&server.database).unwrap();
    assert!(accounts.release("ada@example.org", None).unwrap());
    b.request_emergency_access(&ada).unwrap();
    assert!(matches!(
        b.use_emergency_access(&ada),
        Err(Error::Refused(ErrorCode::NotFound))
    ));
    let database = rusqlite::Connection::open(&server.database).unwrap();
    let wait = "UPDATE emergency SET requested_at = requested_at - 7 * 86400";
    database.execute(wait, []).unwrap();
    b.use_emergency_access(&ada).unwrap();
}

#[test]
fn emergency_access_that_was_taken_back_does_not_return() {
    let mut server = Server::new(RegistrationMode::Open);
    let (mut a, _) = register(&server, "ada@example.org");
    let (mut b, _) = register(&server, "bob@example.org");
    introduce(&mut a, &mut b);
    let ada = b.find_person("ada@example.org").unwrap().user_id;
    let bob = a.find_person("bob@example.org").unwrap().user_id;
    let settings = EmergencySettings {
        days: 0,
        vaults: vec![a.home().unwrap()],
    };
    a.set_emergency_access(&bob, Some(settings)).unwrap();
    let backup = server.back_up();
    a.set_emergency_access(&bob, None).unwrap();

    server.restore(&backup);
    server.release(&b);
    b.reconnect(PASSWORD, None).unwrap();
    sync(&mut b);
    // Nobody can refuse before the owner is back.
    assert!(matches!(
        b.request_emergency_access(&ada),
        Err(Error::OwnerNotBack)
    ));
    server.release(&a);
    a.reconnect(PASSWORD, None).unwrap();
    sync(&mut a);
    sync(&mut b);
    assert!(b.emergency_offers().is_empty());
    assert!(matches!(b.use_emergency_access(&ada), Err(Error::NotFound)));
}

#[test]
fn deleted_accounts_give_no_emergency_access_after_a_restore() {
    let mut server = Server::new(RegistrationMode::Open);
    let (
        Device {
            directory: _a,
            client,
        },
        _,
    ) = register(&server, "ada@example.org");
    let mut a = client;
    let (mut b, _) = register(&server, "bob@example.org");
    introduce(&mut a, &mut b);
    let ada = b.find_person("ada@example.org").unwrap().user_id;
    let bob = a.find_person("bob@example.org").unwrap().user_id;
    let settings = EmergencySettings {
        days: 0,
        vaults: vec![a.home().unwrap()],
    };
    a.set_emergency_access(&bob, Some(settings)).unwrap();
    let backup = server.back_up();
    a.delete_account(PASSWORD).unwrap();

    server.restore(&backup);
    server.release(&b);
    b.reconnect(PASSWORD, None).unwrap();
    assert!(matches!(
        b.request_emergency_access(&ada),
        Err(Error::OwnerNotBack)
    ));
    // Even if the period had already ended.
    let database = rusqlite::Connection::open(&server.database).unwrap();
    let end = "UPDATE emergency SET requested_at = 0";
    database.execute(end, []).unwrap();
    assert!(b.use_emergency_access(&ada).is_err());

    // The admin knows that the owner cannot come back.
    let database = Database::open(&server.database).unwrap();
    assert!(database.release("ada@example.org", None).unwrap());
    b.use_emergency_access(&ada).unwrap();
}

#[test]
fn restored_servers_sign_with_a_new_key() {
    let mut server = Server::new(RegistrationMode::Open);
    register(&server, "ada@example.org");
    let old = server.app.backup_signer();
    let backup = server.back_up();
    // Signed ones are not accepted without a look at the signer.
    let target = server.directory.path().join("target.db");
    let decrypt = |trust| backup::decrypt(&backup.0, &backup.1, &trust, &target);
    assert!(decrypt(backup::Trust::Anyone).is_err());
    assert!(decrypt(backup::Trust::Signer([1; 32].into())).is_err());
    assert!(!target.exists());
    decrypt(backup::Trust::Signer(old)).unwrap();

    server.restore(&backup);
    let new = server.app.backup_signer();
    assert_ne!(new, old);
    // Others may know the old key, so what it has signed neither takes the place
    // of new backups nor gets removed.
    let directory = backup.0.parent().unwrap();
    backup::prune(directory, &old).unwrap();
    assert!(backup::prune(directory, &new).is_err());
    assert!(backup.0.exists());
}

#[test]
fn chains_can_come_in_parts() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    server.url = hostile.url.clone();
    let [mut owner, mut admin, mut member] = team(&server);
    let id = organization(&owner).id;
    introduce(&mut owner, &mut member);
    let work = owner.create_vault("Work").unwrap();
    for role in [Role::Read, Role::Write, Role::Manage] {
        owner.share_vault(&work, "cleo@example.org", role).unwrap();
    }
    let parts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = parts.clone();
    hostile.change_answers(move |name, answer| {
        let list = match name {
            "organization/get" => "states",
            "vault/pull" => "lists",
            _ => return,
        };
        let Some(entries) = answer[list].as_array_mut().filter(|e| e.len() > 1) else {
            return;
        };
        entries.truncate(1);
        answer["more"] = true.into();
        count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    });
    sync(&mut member);
    let shared = member.vaults().into_iter().find(|v| v.id == work);
    assert_eq!(shared.unwrap().role, Role::Manage);
    owner.rename_organization(&id, "Other").unwrap();
    owner.rename_organization(&id, "Another").unwrap();
    sync(&mut admin);
    assert_eq!(organization(&admin).name, "Another");
    assert!(parts.load(std::sync::atomic::Ordering::Relaxed) > 2);

    // There is always more.
    owner.rename_organization(&id, "Third").unwrap();
    hostile.change_answers(|name, answer| {
        if name == "organization/get" {
            answer["more"] = true.into();
        }
    });
    let report = admin.sync().unwrap();
    assert!(!report.problems.is_empty());
}

#[test]
fn emergency_contacts_have_no_address_on_the_server() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    server.url = hostile.url.clone();
    let (mut a, _) = register(&server, "ada@example.org");
    let (mut b, _) = register(&server, "ben@example.org");
    introduce(&mut a, &mut b);
    let ben = a.find_person("ben@example.org").unwrap().user_id;
    let settings = EmergencySettings {
        days: 1,
        vaults: vec![a.home().unwrap()],
    };
    a.set_emergency_access(&ben, Some(settings)).unwrap();
    // Whoever has the id of someone could put it in there.
    a.sync().unwrap();
    let emergency = hostile.call(&api::ListEmergency {}).unwrap();
    assert_eq!(emergency.given.len(), 1);
    assert!(emergency.given[0].user.email.is_empty());
    assert_eq!(a.emergency_contacts()[0].person.email, "ben@example.org");

    hostile.change_answers(|name, answer| {
        if name == "emergency/list" {
            for entry in answer["received"].as_array_mut().unwrap() {
                entry["user"]["email"] = "a\u{200b}da@example.org".into();
            }
        }
    });
    let shown = |b: &Client| b.emergency_offers()[0].owner.email.clone();
    b.sync().unwrap();
    assert_eq!(shown(&b), "ada@example.org");
    let ada = b.contacts().remove(0);
    b.remove_contact(&ada).unwrap();
    assert_eq!(shown(&b), "a\u{fffd}da@example.org");
    // It looks like another contact, who is someone else.
    let person = vault_client::Person {
        user_id: [9; 16],
        fingerprint: [9; 32],
        ..ada.person
    };
    b.add_contact(&person).unwrap();
    assert_eq!(shown(&b), "");
}

#[test]
fn addresses_of_strangers_stay_hidden() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    server.url = hostile.url.clone();
    register(&server, "stranger@example.org");
    let [mut owner, _, mut member] = team(&server);
    let id = organization(&owner).id;
    introduce(&mut owner, &mut member);
    let work = owner.create_vault("Work").unwrap();
    owner
        .share_vault(&work, "cleo@example.org", Role::Read)
        .unwrap();

    // Someone lists the id of a person who knows nothing about it.
    let database = rusqlite::Connection::open(&server.database).unwrap();
    let stranger = owner.find_person("stranger@example.org").unwrap();
    let user = stranger.user_id;
    let add = "INSERT INTO org_members (org_id, user_id, role) VALUES (?1, ?2, 0)";
    database.execute(add, (id, user)).unwrap();
    let add = "INSERT INTO members (vault_id, user_id, role) VALUES (?1, ?2, 0)";
    database.execute(add, (work, user)).unwrap();

    sync(&mut owner);
    let request = api::ListMembers {
        vault_id: work.into(),
    };
    let users = hostile.call(&request).unwrap().users;
    assert_eq!(users.len(), 3);
    assert!(users.iter().all(|user| user.email.is_empty()));
    let request = api::GetOrganization {
        org_id: id.into(),
        known: 0,
        invitation: None,
    };
    let users = hostile.call(&request).unwrap().users;
    assert_eq!(users.len(), 4);
    for found in users {
        assert_eq!(found.email.is_empty(), found.user_id.0 == user);
    }
}

#[test]
fn addresses_have_no_hidden_characters() {
    let server = Server::new(RegistrationMode::Open);
    for email in ["a\u{200b}da@example.org", "ada@example\u{202e}.org"] {
        let directory = TempDir::new().unwrap();
        let kit = Kit::generate().unwrap();
        let result = Client::register(directory.path(), &server.url, email, PASSWORD, &kit, None);
        assert!(matches!(
            result.err(),
            Some(Error::Refused(ErrorCode::Invalid))
        ));
    }
}

#[test]
fn people_who_only_read_cannot_keep_blobs() {
    let mut server = Server::new(RegistrationMode::Open);
    let (mut a, _) = register(&server, "ada@example.org");
    let hostile = HostileServer::start(&server.url);
    server.url = hostile.url.clone();
    let (mut b, _) = register(&server, "bob@example.org");
    introduce(&mut a, &mut b);
    let family = a.create_vault("Family").unwrap();
    add_login(&mut a, &family, "Router", "x");
    a.share_vault(&family, "bob@example.org", Role::Read)
        .unwrap();
    sync(&mut a);
    sync(&mut b);

    let vault_id: api::Hash = family.into();
    let pull = api::Pull {
        vault_id,
        known: None,
        list_number: 0,
    };
    let current = hostile.call(&pull).unwrap();
    let own = current.grants[0].clone();
    let push = |blobs, grants| api::PushVault {
        vault_id,
        push: api::Push {
            manifest: current.manifest.clone(),
            headers: Vec::new(),
            lists: Vec::new(),
            item_list: current.item_list.clone(),
            blobs,
            released: Vec::new(),
            grants,
            recovery: None,
        },
    };
    let blob = vec![7; 1000];
    let hash = vault_crypto::blob_hash(&blob);
    let upload = api::UploadBlobs {
        vault_id,
        blobs: vec![blob.into()],
    };
    let refused = hostile.call(&upload);
    assert_eq!(refused.err(), Some(ErrorCode::Forbidden));
    // Except on a restored server, which may miss the blobs of others.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    rusqlite::Connection::open(&server.database)
        .unwrap()
        .execute(
            "INSERT INTO meta (key, value) VALUES ('restored_at', ?1)",
            [(now.as_secs() as i64).to_be_bytes()],
        )
        .unwrap();
    hostile.call(&upload).unwrap();
    hostile.call(&push(vec![hash.into()], Vec::new())).unwrap();
    let kept = "SELECT count(*) FROM blobs WHERE length(data) = 1000 AND released_at IS NULL";
    assert_eq!(server.count(kept), 0);
    // They are gone after a day instead of a month.
    let short = "SELECT count(*) FROM blobs WHERE length(data) = 1000
         AND released_at < unixepoch() - 28 * 24 * 60 * 60";
    assert_eq!(server.count(short), 1);

    // Grants for epochs that do not exist would never be deleted.
    let grants = server.count("SELECT count(*) FROM grants");
    let other = api::Grant {
        key_epoch: own.key_epoch + 1,
        ..own.clone()
    };
    hostile.call(&push(Vec::new(), vec![other])).unwrap();
    assert_eq!(server.count("SELECT count(*) FROM grants"), grants);
    let large = api::Grant {
        data: vec![0; 10_000].into(),
        ..own
    };
    let result = hostile.call(&push(Vec::new(), vec![large]));
    assert_eq!(result.err(), Some(ErrorCode::Invalid));
}

#[test]
fn only_owners_leave_approvals() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    server.url = hostile.url.clone();
    let [mut owner, _admin, mut member] = team(&server);
    let id = organization(&owner).id;
    sync(&mut member);
    let state = [7; 32];
    let approval = Identity::generate()
        .unwrap()
        .sign(Kind::OrgRootApproval, vault_state::root_approval(&state));
    let update = api::UpdateOrganization {
        org_id: id.into(),
        states: Vec::new(),
        approvals: vec![approval.encode().into()],
        pushes: Vec::new(),
        used_invitation: None,
    };
    hostile.call(&update).unwrap();
    assert_eq!(server.count("SELECT count(*) FROM org_approvals"), 0);
    sync(&mut owner);
}

#[test]
fn writers_do_not_choose_between_two_new_keys() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    let (mut ada, kit) = register(&server, "ada@example.org");
    let direct = std::mem::replace(&mut server.url, hostile.url.clone());
    let (mut ben, _) = register(&server, "ben@example.org");
    server.url = direct;
    let (mut bob, _) = register(&server, "bob@example.org");
    introduce(&mut ada, &mut ben);
    introduce(&mut ada, &mut bob);
    let family = ada.create_vault("Family").unwrap();
    ada.share_vault(&family, "ben@example.org", Role::Write)
        .unwrap();
    let settings = EmergencySettings {
        days: 7,
        vaults: vec![family],
    };
    let bob_id = ada.find_person("bob@example.org").unwrap().user_id;
    ada.set_emergency_access(&bob_id, Some(settings)).unwrap();
    let mut other = sign_in(&server, "ada@example.org", &kit.secret_key);
    sync(&mut ben);

    // Each device gives the vault a new key.
    let copies = ["first.db", "second.db"].map(|name| server.remember(name));
    server.show(&copies[0]);
    other.set_emergency_access(&bob_id, None).unwrap();
    server.show(&copies[1]);
    ada.set_emergency_access(&bob_id, None).unwrap();
    add_login(&mut ada, &family, "Router", "x");
    sync(&mut ada);
    sync(&mut ben);

    server.show(&copies[0]);
    let problems = ben.sync().unwrap().problems;
    assert!(matches!(problems[..], [(_, Error::VaultFork(_))]));
    // Nor if the server claims that both histories have the same new key.
    hostile.handle(move |name, request, forward| {
        let mut answer = forward(request);
        if name == "vault/pull"
            && let Ok(head) = serde_json::from_value::<api::Hash>(request["known"].clone())
        {
            let header = Manifest {
                vault_id: family,
                seq: 1000,
                key_epoch: 1,
                parents: vec![head.0],
                items_root: [0; 32],
                list_number: 1,
                list_hash: [0; 32],
            };
            let header = serde_json::to_value(api::Bytes::from(header.encode())).unwrap();
            answer["headers"].as_array_mut().unwrap().push(header);
        }
        answer
    });
    let problems = ben.sync().unwrap().problems;
    assert!(matches!(problems[..], [(_, Error::VaultFork(_))]));
    hostile.behave();
    // The owner can settle it.
    sync(&mut ada);
    sync(&mut ben);
    assert_eq!(titles(&ben, &family), ["Router"]);
}

/// An organization with a key server, and a link for a member.
fn managed(server: &Server, provider: &IdentityProvider, key_server: String) -> (Device, String) {
    let (mut owner, _) = register(server, "ada@example.org");
    let id = owner.create_organization("Example").unwrap();
    let settings = OrgSso {
        key_server: Some(key_server),
        ..sso(provider)
    };
    owner.set_sso(&id, Some(settings)).unwrap();
    let link = owner.invite(&id, "Bob").unwrap();
    provider.set_user("bob", "bob@example.org");
    (owner, link)
}

fn set_up(provider: &IdentityProvider, link: &str) -> Result<Device, Error> {
    let mut setup = ManagedSetup::start(link, None).unwrap();
    setup.finish(&provider.browse(setup.url())).unwrap();
    let directory = TempDir::new().unwrap();
    let client = setup.open(directory.path(), "bob@example.org", PASSWORD, None)?;
    Ok(Device { directory, client })
}

fn log_in_for_keys(client: &mut Client, provider: &IdentityProvider) {
    let login = client.start_key_login().unwrap();
    let callback = provider.browse(login.url());
    client.finish_key_login(&login, &callback).unwrap();
}

fn other_device(client: &Client) -> Id {
    client
        .devices()
        .into_iter()
        .find(|(_, own)| !own)
        .unwrap()
        .0
}

#[test]
fn stolen_devices_cannot_name_another_key_server() {
    let provider = IdentityProvider::start();
    let attacker = IdentityProvider::start();
    let server = Server::with_issuers(RegistrationMode::Open, vec![provider.issuer.clone()]);
    let runtime = Runtime::new().unwrap();
    let (keys, other_keys) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let real = key_server(&provider, &runtime, &keys);
    let fake = key_server(&attacker, &runtime, &other_keys);
    let (_owner, link) = managed(&server, &provider, real);
    let mut stolen = set_up(&provider, &link).unwrap();
    // One that was set up by another device knows it as well.
    let directory = TempDir::new().unwrap();
    let request = pair(&server, &mut stolen);
    let client = request.sign_in(directory.path(), NEW_PASSWORD).unwrap();
    let mut second = Device { directory, client };
    assert!(second.is_managed());

    let home = stolen.home().unwrap();
    for _ in 0..8 {
        stolen
            .create_item(&home, |item| {
                item.set_text("type", "key-server")?;
                item.set("organization", Value::Bytes(vec![1; 32]))?;
                item.set_text("address", &fake)?;
                item.set_text("issuer", &attacker.issuer)?;
                item.set_text("subject", "bob")?;
                item.set_text("client-id", "vault")
            })
            .unwrap();
    }
    sync(&mut stolen);
    sync(&mut second);
    let login = second.start_key_login().unwrap();
    assert!(login.url().starts_with(&provider.issuer), "{}", login.url());
    log_in_for_keys(&mut second, &provider);
    let kit = Kit::generate().unwrap();
    second
        .replace_identity(NEW_PASSWORD, NEW_PASSWORD, &kit)
        .unwrap();
    assert!(second.is_managed());
    // The right key server has the new keys, also without the organization.
    drop(set_up(&provider, &link).unwrap());
    log_in_for_keys(&mut second, &provider);
}

#[test]
fn the_secret_key_changes_when_the_organization_gives_up_an_account() {
    let provider = IdentityProvider::start();
    let server = Server::with_issuers(RegistrationMode::Open, vec![provider.issuer.clone()]);
    let (runtime, keys) = (Runtime::new().unwrap(), TempDir::new().unwrap());
    let (_owner, link) = managed(&server, &provider, key_server(&provider, &runtime, &keys));
    let mut client = set_up(&provider, &link).unwrap();
    let kit = Kit {
        secret_key: client.secret_key(),
        ..Kit::generate().unwrap()
    };
    let result = client.change_password(PASSWORD, NEW_PASSWORD, &kit);
    assert!(matches!(result, Err(Error::NotPermitted)));
    let kit = Kit::generate().unwrap();
    client
        .change_password(PASSWORD, NEW_PASSWORD, &kit)
        .unwrap();
    assert!(!client.is_managed());
}

#[test]
fn restored_key_servers_get_the_keys_back() {
    let provider = IdentityProvider::start();
    let server = Server::with_issuers(RegistrationMode::Open, vec![provider.issuer.clone()]);
    let (runtime, keys) = (Runtime::new().unwrap(), TempDir::new().unwrap());
    let (_owner, link) = managed(&server, &provider, key_server(&provider, &runtime, &keys));
    let mut first = set_up(&provider, &link).unwrap();
    let mut second = set_up(&provider, &link).unwrap();
    let database = rusqlite::Connection::open(keys.path().join("keys.db")).unwrap();
    let stored = || -> Vec<u8> {
        let query = "SELECT data FROM accounts";
        database.query_row(query, [], |row| row.get(0)).unwrap()
    };
    let old = stored();

    // The first device knows nothing of the change, so it does not count.
    log_in_for_keys(&mut second, &provider);
    let lost = other_device(&second);
    let kit = Kit::generate().unwrap();
    second.remove_devices(&[lost], PASSWORD, &kit).unwrap();
    let new = stored();
    log_in_for_keys(&mut first, &provider);
    assert_eq!(stored(), new);

    // A backup from before the change, and one from before the account.
    database
        .execute("UPDATE accounts SET data = ?1", [&old])
        .unwrap();
    assert!(matches!(set_up(&provider, &link), Err(Error::KeysReplaced)));
    log_in_for_keys(&mut second, &provider);
    set_up(&provider, &link).unwrap();
    database.execute("DELETE FROM accounts", []).unwrap();
    log_in_for_keys(&mut second, &provider);
    set_up(&provider, &link).unwrap();
}

#[test]
fn removed_devices_do_not_win_after_a_restore() {
    let mut server = Server::new(RegistrationMode::Open);
    let (mut ada, kit) = register(&server, "ada@example.org");
    let mut lost = sign_in(&server, "ada@example.org", &kit.secret_key);
    sync(&mut ada);
    let backup = server.back_up();
    let device = other_device(&ada);
    let kit = Kit::generate().unwrap();
    ada.remove_devices(&[device], PASSWORD, &kit).unwrap();

    // The server does not know yet that it was removed. Only the device that
    // the admin has chosen gets in.
    server.restore(&backup);
    server.release(&ada);
    let result = lost.reconnect(PASSWORD, None);
    assert!(
        matches!(&result, Err(Error::NotReleased(code)) if *code == lost.device_code().unwrap()),
        "{result:?}"
    );
    ada.reconnect(PASSWORD, None).unwrap();
    sync(&mut ada);
    assert!(lost.sync().is_err());
    assert!(matches!(
        lost.reconnect(PASSWORD, None),
        Err(Error::WrongPassword)
    ));
    assert_eq!(
        server.count("SELECT count(DISTINCT device_id) FROM sessions"),
        1
    );

    // It cannot lock the account either.
    let status = "SELECT count(*) FROM users WHERE status = 'active'";
    assert_eq!(server.count(status), 1);
    sync(&mut ada);
    assert_eq!(ada.devices().len(), 1);
    sign_in(&server, "ada@example.org", &kit.secret_key);
}

#[test]
fn members_get_keys_that_a_restored_server_has_lost() {
    let mut server = Server::new(RegistrationMode::Open);
    let [mut ada, mut ben, mut cleo] = team(&server);
    let id = organization(&ada).id;
    let vault = ada.create_organization_vault(&id, "Servers").unwrap();
    for person in [own_id(&ben), own_id(&cleo)] {
        ada.share_organization_vault(&vault, &person, Role::Write)
            .unwrap();
    }
    sync(&mut ben);
    sync(&mut cleo);
    let backup = server.back_up();
    // Ben has not fetched the new key when the server loses it.
    ada.remove_member(&vault, &own_id(&cleo)).unwrap();
    add_login(&mut ada, &vault, "Router", "x");
    sync(&mut ada);

    server.restore(&backup);
    for client in [&mut ada, &mut ben] {
        server.release(client);
        client.reconnect(PASSWORD, None).unwrap();
        client.sync().unwrap();
    }
    sync(&mut ben);
    assert_eq!(titles(&ben, &vault), ["Router"]);
}

#[test]
fn restored_servers_accept_devices_that_know_less() {
    let mut server = Server::new(RegistrationMode::Open);
    let (mut ada, kit) = register(&server, "ada@example.org");
    sync(&mut ada);
    let mut second = sign_in(&server, "ada@example.org", &kit.secret_key);
    let backup = server.back_up();
    server.restore(&backup);
    // Ada's first device has not heard of the second one.
    server.release(&ada);
    ada.reconnect(PASSWORD, None).unwrap();
    sync(&mut ada);
    assert_eq!(ada.devices().len(), 2);
    second.reconnect(PASSWORD, None).unwrap();
    sync(&mut second);
}

#[test]
fn admins_can_correct_the_choice_of_a_device() {
    let mut server = Server::new(RegistrationMode::Open);
    let (mut ada, kit) = register(&server, "ada@example.org");
    let mut stolen = sign_in(&server, "ada@example.org", &kit.secret_key);
    let home = ada.home().unwrap();
    add_login(&mut ada, &home, "Mail", "x");
    sync(&mut ada);
    let backup = server.back_up();
    let device = other_device(&ada);
    let new_kit = Kit::generate().unwrap();
    ada.remove_devices(&[device], PASSWORD, &new_kit).unwrap();

    // The admin believes the wrong person, whose device removes the right one.
    server.restore(&backup);
    server.release(&stolen);
    stolen.reconnect(PASSWORD, None).unwrap();
    let device = other_device(&stolen);
    stolen
        .remove_devices(&[device], PASSWORD, &Kit::generate().unwrap())
        .unwrap();
    assert!(ada.reconnect(PASSWORD, None).is_err());
    server.release(&ada);
    ada.reconnect(PASSWORD, None).unwrap();
    assert!(stolen.sync().is_err());
    assert!(stolen.reconnect(PASSWORD, None).is_err());
    assert_eq!(ada.devices().len(), 1);
    // The keys that the wrong device has replaced are lost, but nothing else.
    assert_eq!(ada.sync().unwrap().problems.len(), 1);
    let kit = Kit::generate().unwrap();
    ada.replace_identity(PASSWORD, NEW_PASSWORD, &kit).unwrap();
    sync(&mut ada);
    let new = Client::sign_in(
        TempDir::new().unwrap().path(),
        &server.url,
        "ada@example.org",
        NEW_PASSWORD,
        &kit.secret_key,
    );
    assert_eq!(titles(&new.unwrap(), &ada.home().unwrap()), ["Mail"]);
    // The choice is only valid once.
    let released = "SELECT count(*) FROM users WHERE released_device IS NOT NULL";
    assert_eq!(server.count(released), 0);
}

#[test]
fn a_better_device_can_be_released_later() {
    let mut server = Server::new(RegistrationMode::Open);
    let (mut ada, kit) = register(&server, "ada@example.org");
    let mut stolen = sign_in(&server, "ada@example.org", &kit.secret_key);
    sync(&mut ada);
    let device = other_device(&ada);
    let mut old = sign_in(&server, "ada@example.org", &kit.secret_key);
    sync(&mut ada);
    let backup = server.back_up();
    ada.remove_devices(&[device], PASSWORD, &Kit::generate().unwrap())
        .unwrap();

    // The first one does not know that the stolen one was removed.
    server.restore(&backup);
    server.release(&old);
    old.reconnect(PASSWORD, None).unwrap();
    sync(&mut old);
    assert!(ada.reconnect(PASSWORD, None).is_err());
    server.release(&ada);
    assert!(old.sync().is_err());
    ada.reconnect(PASSWORD, None).unwrap();
    sync(&mut ada);
    assert_eq!(ada.devices().len(), 2);
    assert!(stolen.reconnect(PASSWORD, None).is_err());
}

#[test]
fn a_wrong_device_loses_its_session() {
    let mut server = Server::new(RegistrationMode::Open);
    let (mut ada, kit) = register(&server, "ada@example.org");
    let mut stolen = sign_in(&server, "ada@example.org", &kit.secret_key);
    sync(&mut ada);
    let device = other_device(&ada);
    let backup = server.back_up();
    ada.remove_devices(&[device], PASSWORD, &Kit::generate().unwrap())
        .unwrap();

    // It goes on with the history from the backup, with the same password.
    server.restore(&backup);
    server.release(&stolen);
    stolen.reconnect(PASSWORD, None).unwrap();
    sign_in(&server, "ada@example.org", &kit.secret_key);
    sync(&mut stolen);
    server.release(&ada);
    assert!(stolen.sync().is_err());
    assert_eq!(server.count("SELECT count(*) FROM sessions"), 0);
    ada.reconnect(PASSWORD, None).unwrap();
    sync(&mut ada);
    assert_eq!(ada.devices().len(), 1);
    assert!(stolen.reconnect(PASSWORD, None).is_err());
}

#[test]
fn vaults_that_were_never_opened_get_new_keys_too() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    let [mut owner, mut ben, _cleo] = team(&server);
    let kit = Kit {
        secret_key: ben.secret_key(),
        ..Kit::generate().unwrap()
    };
    let id = organization(&owner).id;
    let vault = ben.create_organization_vault(&id, "Servers").unwrap();
    ben.share_organization_vault(&vault, &own_id(&owner), Role::Manage)
        .unwrap();
    sync(&mut ben);
    sync(&mut owner);
    server.url = hostile.url.clone();

    // The server shows a new device the vault without a usable key, or hides
    // the organization.
    let hex: String = vault.iter().map(|b| format!("{b:02x}")).collect();
    let epoch = format!("SELECT max(key_epoch) FROM grants WHERE vault_id = x'{hex}'");
    let vault_id = serde_json::to_value(api::Hash::from(vault)).unwrap();
    let mut secret_key = kit.secret_key;
    for hides_organization in [false, true] {
        let vault_id = vault_id.clone();
        hostile.handle(move |name, request, forward| {
            let is_vault = request["vault_id"] == vault_id;
            let mut answer = forward(request);
            if name == "organization/list" && hides_organization {
                answer["organizations"] = serde_json::Value::Array(Vec::new());
            }
            if name == "vault/pull" && is_vault && !hides_organization {
                for grant in answer["grants"].as_array_mut().unwrap() {
                    grant["data"] = serde_json::to_value(api::Bytes(vec![0; 9])).unwrap();
                }
            }
            answer
        });
        let mut new = sign_in(&server, "ben@example.org", &secret_key);
        new.sync().unwrap();
        assert!(new.vaults().iter().all(|v| v.id != vault));
        let before = server.count(&epoch);
        let device = other_device(&new);
        let kit = Kit::generate().unwrap();
        new.remove_devices(&[device], PASSWORD, &kit).unwrap();
        assert_eq!(server.count(&epoch), before);
        secret_key = kit.secret_key;
        hostile.behave();
        // Its own copy of the key is gone with the old keys of the account, so
        // it needs another one.
        owner.reconnect(PASSWORD, None).unwrap();
        sync(&mut owner);
        assert_eq!(server.count(&epoch), before);
        new.sync().unwrap();
        sync(&mut new);
        assert_eq!(server.count(&epoch), before + 1);
    }
}

#[test]
fn vaults_behind_a_login_get_new_keys_too() {
    let provider = IdentityProvider::start();
    let server = Server::with_issuers(RegistrationMode::Open, vec![provider.issuer.clone()]);
    let [mut owner, mut ben, _cleo] = team(&server);
    let id = organization(&owner).id;
    let vault = ben.create_organization_vault(&id, "Servers").unwrap();
    ben.share_organization_vault(&vault, &own_id(&owner), Role::Manage)
        .unwrap();
    sync(&mut owner);
    owner.set_sso(&id, Some(sso(&provider))).unwrap();

    // The new device has to log in before it can see the vault.
    let mut new = sign_in(&server, "ben@example.org", &ben.secret_key());
    new.sync().unwrap();
    assert!(organization(&new).login_required);
    assert!(new.vaults().iter().all(|v| v.id != vault));
    let device = other_device(&new);
    new.remove_devices(&[device], PASSWORD, &Kit::generate().unwrap())
        .unwrap();
    let hex: String = vault.iter().map(|b| format!("{b:02x}")).collect();
    let epoch = format!("SELECT max(key_epoch) FROM grants WHERE vault_id = x'{hex}'");
    let before = server.count(&epoch);
    owner.reconnect(PASSWORD, None).unwrap();
    sync(&mut owner);
    provider.set_user("2", "ben@example.org");
    log_in(&mut new, &provider, &id).unwrap();
    new.sync().unwrap();
    sync(&mut new);
    assert_eq!(server.count(&epoch), before + 1);
}

#[test]
fn own_copies_of_keys_survive_a_race() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    let [mut owner, ben, _cleo] = team(&server);
    let id = organization(&owner).id;
    let vault = owner.create_organization_vault(&id, "Servers").unwrap();
    owner
        .share_organization_vault(&vault, &own_id(&ben), Role::Write)
        .unwrap();
    server.url = hostile.url.clone();
    let mut second = sign_in(&server, "ben@example.org", &ben.secret_key());
    sync(&mut second);
    assert!(second.vaults().iter().any(|v| v.id == vault));

    // The server does not offer the vault while the other device is removed.
    let vault_id = serde_json::to_value(api::Hash::from(vault)).unwrap();
    let hidden = vault_id.clone();
    hostile.change_answers(move |name, answer| {
        if name == "vault/list" {
            let vaults = answer["vaults"].as_array_mut().unwrap();
            vaults.retain(|head| head["vault_id"] != hidden);
        }
    });
    let device = other_device(&second);
    second
        .remove_devices(&[device], PASSWORD, &Kit::generate().unwrap())
        .unwrap();
    let hex: String = vault.iter().map(|b| format!("{b:02x}")).collect();
    let copies = format!(
        "SELECT count(*) FROM grants JOIN users ON id = user_id
         WHERE email = 'ben@example.org' AND vault_id = x'{hex}'"
    );
    assert_eq!(server.count(&copies), 0);

    // Someone else is faster when it stores its copy again.
    let mut is_first = true;
    hostile.handle(move |name, request, forward| {
        if name == "vault/push" && request["vault_id"] == vault_id && is_first {
            is_first = false;
            add_login(&mut owner, &vault, "Router", "x");
            sync(&mut owner);
        }
        forward(request)
    });
    second.sync().unwrap();
    second.sync().unwrap();
    assert_eq!(server.count(&copies), 1);
    assert_eq!(titles(&second, &vault), ["Router"]);
}

#[test]
fn hidden_organizations_do_not_cost_the_keys() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    server.url = hostile.url.clone();
    let (mut ada, kit) = register(&server, "ada@example.org");
    let id = ada.create_organization("Example").unwrap();
    sync(&mut ada);
    let home = ada.home().unwrap();
    let keys = own_keys(&hostile, "ada@example.org", &kit);
    let copies = |client: &mut Client| {
        client.sync().unwrap();
        let ids = item_ids(&hostile, &home, &keys);
        let is_copy = |id: &Id| {
            let item = client.item(&home, id);
            item.is_ok_and(|item| item.text("type") == Some("organization-keys"))
        };
        ids.iter().filter(|id| is_copy(id)).count()
    };
    assert_eq!(copies(&mut ada), 1);

    hostile.change_answers(|name, answer| {
        if name == "organization/list" {
            answer["organizations"] = serde_json::Value::Array(Vec::new());
        }
    });
    let mut second = sign_in(&server, "ada@example.org", &kit.secret_key);
    second.sync().unwrap();
    assert_eq!(second.pending_organizations().len(), 1);
    second.forget_organization(&id).unwrap();
    second.sync().unwrap();
    hostile.behave();
    assert_eq!(copies(&mut second), 1);
}

#[test]
fn people_without_a_device_use_the_password_from_the_backup() {
    let mut server = Server::new(RegistrationMode::Open);
    let (mut ada, kit) = register(&server, "ada@example.org");
    let home = ada.home().unwrap();
    add_login(&mut ada, &home, "Mail", "x");
    sync(&mut ada);
    let backup = server.back_up();
    ada.change_password(PASSWORD, NEW_PASSWORD, &Kit::generate().unwrap())
        .unwrap();

    server.restore(&backup);
    let database = vault_server::Database::open(&server.database).unwrap();
    assert!(database.release("ada@example.org", None).unwrap());
    assert!(!database.release("ada@example.org", None).unwrap());
    let new = sign_in(&server, "ada@example.org", &kit.secret_key);
    assert_eq!(titles(&new, &home), ["Mail"]);
}

#[test]
fn any_device_can_replace_the_keys_that_are_left() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    let [mut owner, mut ben, _cleo] = team(&server);
    let kit = Kit {
        secret_key: ben.secret_key(),
        ..Kit::generate().unwrap()
    };
    let id = organization(&owner).id;
    let vault = ben.create_organization_vault(&id, "Servers").unwrap();
    add_login(&mut ben, &vault, "Router", "x");
    sync(&mut ben);
    server.url = hostile.url.clone();
    let mut second = sign_in(&server, "ben@example.org", &kit.secret_key);
    sync(&mut second);
    sync(&mut owner);

    // Without a provider in the signed state, nobody has to log in.
    hostile.change_answers(|name, answer| {
        if name == "organization/get" {
            answer["login_required"] = true.into();
        }
    });
    owner.rename_organization(&id, "Renamed").unwrap();
    second.sync().unwrap();
    assert_eq!(organization(&second).name, "Renamed");
    assert!(!organization(&second).login_required);

    // The server shows nothing of the vault while the device is removed.
    let vault_id = serde_json::to_value(api::Hash::from(vault)).unwrap();
    hostile.handle(move |name, request, forward| {
        if name == "vault/pull" && request["vault_id"] == vault_id {
            return serde_json::Value::Null;
        }
        forward(request)
    });
    let hex: String = vault.iter().map(|b| format!("{b:02x}")).collect();
    let epoch = format!("SELECT max(key_epoch) FROM grants WHERE vault_id = x'{hex}'");
    let before = server.count(&epoch);
    let device = other_device(&second);
    let kit = Kit::generate().unwrap();
    second.remove_devices(&[device], PASSWORD, &kit).unwrap();
    let needs_new_key = |client: &Client| {
        let vaults = client.vaults();
        vaults.iter().find(|v| v.id == vault).unwrap().needs_new_key
    };
    assert!(needs_new_key(&second));
    assert_eq!(server.count(&epoch), before);

    // Hiding the vault does not hide the warning, and the note stays if the
    // user removes it from this device.
    hostile.change_answers(|name, answer| {
        if name == "vault/list" {
            answer["vaults"] = serde_json::Value::Array(Vec::new());
        }
    });
    second.sync().unwrap();
    assert!(needs_new_key(&second));
    second.forget_vault(&vault).unwrap();

    // The device that has removed the other one is lost.
    hostile.behave();
    sync(&mut owner);
    let mut third = sign_in(&server, "ben@example.org", &kit.secret_key);
    sync(&mut third);
    sync(&mut third);
    assert_eq!(server.count(&epoch), before + 1);
    assert!(!needs_new_key(&third));
    // It does not do it again if it comes back.
    sync(&mut second);
    assert_eq!(server.count(&epoch), before + 1);
    assert!(!needs_new_key(&second));
    assert_eq!(titles(&second, &vault), ["Router"]);
}

#[test]
fn broken_vaults_of_others_do_not_protect_a_stolen_device() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    let (mut ben, _) = register(&server, "ben@example.org");
    let (mut stolen, kit) = register(&server, "ada@example.org");
    let person = stolen.find_person("ben@example.org").unwrap();
    stolen.add_contact(&person).unwrap();
    sync(&mut stolen);
    server.url = hostile.url.clone();
    let mut ada = sign_in(&server, "ada@example.org", &kit.secret_key);
    sync(&mut ada);
    let person = ben.find_person("ada@example.org").unwrap();
    ben.add_contact(&person).unwrap();
    let family = ben.create_vault("Family").unwrap();
    ben.share_vault(&family, "ada@example.org", Role::Write)
        .unwrap();
    hostile.change_answers(|name, answer| {
        if name == "vault/pull" {
            for grant in answer["grants"].as_array_mut().unwrap() {
                if grant["kind"] == "share" {
                    grant["data"] = serde_json::to_value(api::Bytes(vec![0; 9])).unwrap();
                }
            }
        }
    });
    assert_eq!(ada.sync().unwrap().problems.len(), 1);
    let device = other_device(&ada);
    let kit = Kit::generate().unwrap();
    ada.remove_devices(&[device], PASSWORD, &kit).unwrap();
    hostile.behave();
    sync(&mut ada);
    assert!(ada.vaults().iter().any(|v| v.id == family));
}

#[test]
fn nobody_writes_for_people_who_have_left() {
    let server = Server::new(RegistrationMode::Open);
    let [mut ada, mut ben, mut cleo] = team(&server);
    let id = organization(&ada).id;
    let vault = ada.create_organization_vault(&id, "Servers").unwrap();
    for person in [own_id(&ben), own_id(&cleo)] {
        ada.share_organization_vault(&vault, &person, Role::Write)
            .unwrap();
    }
    sync(&mut ben);
    sync(&mut cleo);

    // Only Ada could replace the key now.
    cleo.leave_organization(&id).unwrap();
    let router = add_login(&mut ben, &vault, "Router", "secret");
    let hex: String = vault.iter().map(|b| format!("{b:02x}")).collect();
    let changes = format!("SELECT count(*) FROM headers WHERE vault_id = x'{hex}'");
    let before = server.count(&changes);
    let problems = ben.sync().unwrap().problems;
    assert!(
        matches!(problems[..], [(id, Error::MembersOutdated)] if id == vault),
        "{problems:?}"
    );
    assert_eq!(server.count(&changes), before);
    assert_eq!(text(&ben, &vault, &router, "password"), "secret");

    sync(&mut ada);
    sync(&mut ben);
    sync(&mut ada);
    assert_eq!(text(&ada, &vault, &router, "password"), "secret");
}

#[test]
fn merges_do_not_reach_people_who_have_left() {
    let mut server = Server::new(RegistrationMode::Open);
    let [mut ada, mut ben, mut cleo] = team(&server);
    let id = organization(&ada).id;
    let vault = ada.create_organization_vault(&id, "Servers").unwrap();
    for person in [own_id(&ben), own_id(&cleo)] {
        ada.share_organization_vault(&vault, &person, Role::Write)
            .unwrap();
    }
    sync(&mut ada);
    sync(&mut ben);
    sync(&mut cleo);

    // The restored server gets another change than the one Ben has made.
    let backup = server.back_up();
    add_login(&mut ben, &vault, "Switch", "x");
    sync(&mut ben);
    server.restore(&backup);
    server.release(&ada);
    ada.reconnect(PASSWORD, None).unwrap();
    add_login(&mut ada, &vault, "Printer", "x");
    sync(&mut ada);
    server.release(&cleo);
    cleo.reconnect(PASSWORD, None).unwrap();
    cleo.leave_organization(&id).unwrap();

    add_login(&mut ben, &vault, "Router", "secret");
    let hex: String = vault.iter().map(|b| format!("{b:02x}")).collect();
    let changes = format!("SELECT count(*) FROM headers WHERE vault_id = x'{hex}'");
    let before = server.count(&changes);
    server.release(&ben);
    ben.reconnect(PASSWORD, None).unwrap();
    let problems = ben.sync().unwrap().problems;
    assert!(
        matches!(problems[..], [(id, Error::MembersOutdated)] if id == vault),
        "{problems:?}"
    );
    assert_eq!(server.count(&changes), before);

    sync(&mut ada);
    sync(&mut ben);
    sync(&mut ada);
    for client in [&ada, &ben] {
        let mut titles = titles(client, &vault);
        titles.sort();
        assert_eq!(titles, ["Printer", "Router", "Switch"]);
    }
}

#[test]
fn problems_with_vaults_of_others_do_not_protect_a_stolen_device() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    let (mut ben, _) = register(&server, "ben@example.org");
    let (mut stolen, kit) = register(&server, "ada@example.org");
    let family = ben.create_vault("Family").unwrap();
    add_login(&mut ben, &family, "Router", "x");
    sync(&mut ben);
    let ben_as_seen = stolen.find_person("ben@example.org").unwrap();
    stolen.add_contact(&ben_as_seen).unwrap();
    let ada_as_seen = ben.find_person("ada@example.org").unwrap();
    ben.add_contact(&ada_as_seen).unwrap();
    ben.share_vault(&family, "ada@example.org", Role::Manage)
        .unwrap();
    sync(&mut stolen);
    server.url = hostile.url.clone();
    let mut ada = sign_in(&server, "ada@example.org", &kit.secret_key);
    sync(&mut ada);

    let family_id = serde_json::to_value(api::Hash::from(family)).unwrap();
    hostile.handle(move |name, request, forward| {
        if name == "vault/pull" && request["vault_id"] == family_id {
            return serde_json::Value::Null;
        }
        forward(request)
    });
    assert_eq!(ada.sync().unwrap().problems.len(), 1);
    let hex: String = family.iter().map(|b| format!("{b:02x}")).collect();
    let epoch = format!("SELECT max(key_epoch) FROM grants WHERE vault_id = x'{hex}'");
    let before = server.count(&epoch);
    let device = other_device(&ada);
    let kit = Kit::generate().unwrap();
    ada.remove_devices(&[device], PASSWORD, &kit).unwrap();
    assert_eq!(ada.devices().len(), 1);
    assert_eq!(server.count(&epoch), before);

    // The key is replaced as soon as that is possible, also after a restart.
    hostile.behave();
    let Device { directory, client } = ada;
    drop(client);
    let mut ada = Client::unlock(directory.path(), PASSWORD).unwrap();
    sync(&mut ada);
    assert_eq!(server.count(&epoch), before + 1);
    sync(&mut ada);
    assert_eq!(server.count(&epoch), before + 1);
    sync(&mut ben);
    assert_eq!(titles(&ben, &family), ["Router"]);
    let other = sign_in(&server, "ada@example.org", &kit.secret_key);
    assert_eq!(titles(&other, &family), ["Router"]);
}

#[test]
fn two_histories_of_an_organization_do_not_protect_a_stolen_device() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    let [mut owner, _ben, _cleo] = team(&server);
    let (mut stolen, kit) = register(&server, "dora@example.org");
    admit(&mut owner, &mut stolen, OrgRole::Admin);
    let id = organization(&owner).id;
    let vault = stolen.create_organization_vault(&id, "Servers").unwrap();
    server.url = hostile.url.clone();
    let mut dora = sign_in(&server, "dora@example.org", &kit.secret_key);
    sync(&mut dora);

    // The server hides a state that the device has seen.
    let old = Arc::new(std::sync::Mutex::new(serde_json::Value::Null));
    let known = old.clone();
    hostile.handle(move |name, request, forward| {
        if name == "organization/get" {
            request["known"] = 0.into();
            let answer = forward(request);
            *known.lock().unwrap() = answer["states"].clone();
            return answer;
        }
        forward(request)
    });
    owner.rename_organization(&id, "Renamed").unwrap();
    dora.sync().unwrap();
    let mut states = old.lock().unwrap().as_array().unwrap().clone();
    states.pop();
    // Another device of Dora has seen one that nobody else has.
    let home = dora.home().unwrap();
    let keys = own_keys(&hostile, "dora@example.org", &kit);
    let mut found = false;
    for item in item_ids(&hostile, &home, &keys) {
        let is_membership = dora
            .item(&home, &item)
            .is_ok_and(|item| item.text("type") == Some("organization"));
        if is_membership {
            found = true;
            stolen.sync().unwrap();
            stolen
                .edit_item(&home, &item, |item| {
                    item.set("state.AAAAAAAAAAAAAAAAAAAAAA", Value::Bytes(vec![7; 32]))
                })
                .unwrap();
            stolen.sync().unwrap();
        }
    }
    assert!(found && !states.is_empty());
    hostile.behave();
    assert!(!dora.sync().unwrap().problems.is_empty());
    assert!(organization(&dora).diverged);

    let device = other_device(&dora);
    let kit = Kit::generate().unwrap();
    dora.remove_devices(&[device], PASSWORD, &kit).unwrap();
    assert_eq!(dora.devices().len(), 1);
    assert!(stolen.sync().is_err());
    assert!(dora.vaults().iter().any(|v| v.id == vault));
}

#[test]
fn former_admins_manage_nothing_on_the_server() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    let [mut ada, mut ben, _cleo] = team(&server);
    let id = organization(&ada).id;
    let vault = ben.create_organization_vault(&id, "Servers").unwrap();
    add_login(&mut ben, &vault, "Router", "x");
    sync(&mut ben);
    // Nobody else could replace the list of the vault.
    set_role(&mut ada, &own_id(&ben), OrgRole::Member).unwrap();
    drop(ben.log_out());
    let Device { directory, client } = ben;
    drop(client);
    let path = directory.path().join("account.json");
    let profile = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, profile.replace(&server.url, &hostile.url)).unwrap();
    server.url = hostile.url.clone();
    let mut ben = Client::unlock(directory.path(), PASSWORD).unwrap();
    ben.reconnect(PASSWORD, None).unwrap();
    let request = api::DeleteVault {
        vault_id: vault.into(),
    };
    assert_eq!(hostile.call(&request).err(), Some(ErrorCode::Forbidden));
    // Also not with a key that nobody else has.
    let kit = Kit {
        secret_key: ben.secret_key(),
        ..Kit::generate().unwrap()
    };
    let keys = own_keys(&hostile, "ben@example.org", &kit);
    let result = publish_list(&hostile, &vault, &keys, 1, &|_| {});
    assert_eq!(result.err(), Some(ErrorCode::Forbidden));
    let hex: String = vault.iter().map(|b| format!("{b:02x}")).collect();
    let query = format!("SELECT count(*) FROM vaults WHERE id = x'{hex}'");
    assert_eq!(server.count(&query), 1);
}

#[test]
fn nobody_has_to_log_in_to_an_organization_to_remove_a_device() {
    let provider = IdentityProvider::start();
    let server = Server::with_issuers(RegistrationMode::Open, vec![provider.issuer.clone()]);
    let [mut ada, _ben, _cleo] = team(&server);
    let (mut dora, kit) = register(&server, "dora@example.org");
    admit(&mut ada, &mut dora, OrgRole::Admin);
    let id = organization(&ada).id;
    let vault = dora.create_organization_vault(&id, "Servers").unwrap();
    add_login(&mut dora, &vault, "Router", "x");
    sync(&mut dora);
    let _stolen = sign_in(&server, "dora@example.org", &kit.secret_key);
    ada.set_sso(&id, Some(sso(&provider))).unwrap();
    sync(&mut dora);
    assert!(organization(&dora).login_required);

    let hex: String = vault.iter().map(|b| format!("{b:02x}")).collect();
    let epoch = format!("SELECT max(key_epoch) FROM grants WHERE vault_id = x'{hex}'");
    let before = server.count(&epoch);
    let device = other_device(&dora);
    let kit = Kit::generate().unwrap();
    dora.remove_devices(&[device], PASSWORD, &kit).unwrap();
    provider.set_user("4", "dora@example.org");
    log_in(&mut dora, &provider, &id).unwrap();
    sync(&mut dora);
    assert!(server.count(&epoch) > before);
    let second = sign_in(&server, "dora@example.org", &kit.secret_key);
    assert_eq!(titles(&second, &vault), ["Router"]);
}

#[test]
fn managers_can_be_back_before_the_owners_after_a_restore() {
    let mut server = Server::new(RegistrationMode::Open);
    let (mut ada, _) = register(&server, "ada@example.org");
    let (mut ben, _) = register(&server, "ben@example.org");
    let backup = server.back_up();
    let id = ada.create_organization("Example").unwrap();
    admit(&mut ada, &mut ben, OrgRole::Admin);
    // Nobody else has this one.
    let vault = ben.create_organization_vault(&id, "Servers").unwrap();
    add_login(&mut ben, &vault, "Router", "x");
    sync(&mut ben);

    server.restore(&backup);
    server.release(&ben);
    ben.reconnect(PASSWORD, None).unwrap();
    for _ in 0..2 {
        ben.sync().unwrap();
    }
    server.release(&ada);
    ada.reconnect(PASSWORD, None).unwrap();
    ada.sync().unwrap();
    ben.sync().unwrap();
    sync(&mut ben);
    let restored = ben.vaults().into_iter().find(|v| v.id == vault).unwrap();
    assert!(restored.available);
    sync(&mut ada);
    ada.take_over_vault(&id, &vault).unwrap();
    assert_eq!(titles(&ada, &vault), ["Router"]);
}

#[test]
fn deleted_organizations_stay_deleted() {
    let server = Server::new(RegistrationMode::Open);
    let [mut ada, mut ben, _cleo] = team(&server);
    let id = organization(&ada).id;
    set_role(&mut ada, &own_id(&ben), OrgRole::Owner).unwrap();
    sync(&mut ben);
    ada.delete_organization(&id, PASSWORD).unwrap();
    ben.reconnect(PASSWORD, None).unwrap();
    sync(&mut ben);
    assert_eq!(server.count("SELECT count(*) FROM orgs"), 0);
    assert!(!organization(&ben).available);
}

#[test]
fn deleted_vaults_of_an_organization_stay_deleted() {
    let server = Server::new(RegistrationMode::Open);
    let [mut ada, mut ben, _cleo] = team(&server);
    let id = organization(&ada).id;
    let vault = ada.create_organization_vault(&id, "Servers").unwrap();
    ada.share_organization_vault(&vault, &own_id(&ben), Role::Manage)
        .unwrap();
    sync(&mut ben);
    ada.delete_vault(&vault).unwrap();
    // This is what a device does after its session has ended.
    ben.reconnect(PASSWORD, None).unwrap();
    sync(&mut ben);
    let hex: String = vault.iter().map(|b| format!("{b:02x}")).collect();
    let query = format!("SELECT count(*) FROM vaults WHERE id = x'{hex}'");
    assert_eq!(server.count(&query), 0);
    let vaults = ben.vaults();
    assert!(!vaults.iter().find(|v| v.id == vault).unwrap().available);
}

#[test]
fn writers_cannot_replace_the_key_for_the_recovery() {
    let mut server = Server::new(RegistrationMode::Open);
    let hostile = HostileServer::start(&server.url);
    let (mut ada, _) = register(&server, "ada@example.org");
    let (mut ben, kit) = register(&server, "ben@example.org");
    let id = ada.create_organization("Example").unwrap();
    admit(&mut ada, &mut ben, OrgRole::Member);
    let vault = ada.create_organization_vault(&id, "Servers").unwrap();
    ada.share_organization_vault(&vault, &own_id(&ben), Role::Write)
        .unwrap();
    sync(&mut ben);
    server.url = hostile.url.clone();
    let mut second = sign_in(&server, "ben@example.org", &kit.secret_key);
    let (_, _, identity) = own_keys(&hostile, "ben@example.org", &kit);
    sync(&mut second);

    let hex: String = vault.iter().map(|b| format!("{b:02x}")).collect();
    let query = format!("SELECT data FROM vault_recovery WHERE vault_id = x'{hex}'");
    let stored = || -> Vec<u8> {
        let connection = rusqlite::Connection::open(&server.database).unwrap();
        connection.query_row(&query, [], |row| row.get(0)).unwrap()
    };
    let before = stored();
    // Signed like a real one, but with a key that opens nothing.
    let signed = Signed::decode(&before).unwrap();
    let (payload, _) = signed.verify(Kind::OrgRecovery).unwrap();
    let mut fields = match Value::decode(payload).unwrap() {
        Value::Map(fields) => fields,
        other => panic!("{other:?}"),
    };
    let last = fields.last_mut().unwrap();
    last.1 = Value::Bytes(vec![0; 48]);
    let useless = identity.sign(Kind::OrgRecovery, Value::Map(fields).encode());
    let useless = serde_json::to_value(api::Bytes(useless.encode())).unwrap();
    let sent = Arc::new(AtomicBool::new(false));
    let was_sent = sent.clone();
    hostile.handle(move |name, request, forward| {
        if name == "vault/push" {
            request["push"]["recovery"] = useless.clone();
            was_sent.store(true, Ordering::SeqCst);
        }
        forward(request)
    });
    add_login(&mut second, &vault, "Router", "x");
    sync(&mut second);
    assert!(sent.load(Ordering::SeqCst));
    assert_eq!(stored(), before);
}
