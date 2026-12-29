//! Several people and organizations, only with what the apps can call.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

#[allow(dead_code)]
#[path = "../../client/tests/identity_provider/mod.rs"]
mod identity_provider;
#[allow(dead_code)]
#[path = "../../client/tests/push_service/mod.rs"]
mod push_service;

use std::path::Path;
use std::sync::Arc;

use identity_provider::IdentityProvider;
use push_service::PushService;
use tempfile::TempDir;
use tokio::runtime::Runtime;
use vault_client::{Client, Kit, RegistrationMode};
use vault_ffi::{
    Account, DeviceRequest, EmergencyKit, Field, FieldValue, ManagedSetup, Organization,
    OrganizationRole, PasswordKind, Role, Session, VaultError, new_emergency_kit,
};
use vault_server::{App, Config, Database};

const PASSWORD: &str = "correct horse battery staple";
const NEW_PASSWORD: &str = "seven purple lamps in winter";

struct Server {
    directory: TempDir,
    _runtime: Runtime,
    url: String,
}

impl Server {
    fn start(sso_issuers: Vec<String>, push_relay: Option<String>) -> Server {
        let directory = TempDir::new().unwrap();
        let config = Config {
            registration: RegistrationMode::Open,
            proxies: Default::default(),
            storage_limit: 0,
            sso_issuers,
            push_relay,
        };
        let database = Database::open(&directory.path().join("server.db")).unwrap();
        let app = App::new(database, config).unwrap();
        let runtime = Runtime::new().unwrap();
        let listener = runtime
            .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
            .unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        runtime.spawn(vault_server::serve(app, listener));
        Server {
            directory,
            _runtime: runtime,
            url,
        }
    }

    fn path(&self, name: &str) -> String {
        let path = self.directory.path().join(name);
        path.to_str().unwrap().to_owned()
    }

    fn register(&self, name: &str) -> Arc<Session> {
        let account = Account {
            access_header: None,
            server: self.url.clone(),
            email: format!("{name}@example.org"),
            password: PASSWORD.into(),
        };
        let kit = new_emergency_kit().unwrap();
        Session::register(&self.path(name), account, PasswordKind::Master, kit, None).unwrap()
    }
}

fn add_item(session: &Session, vault: &str, title: &str) -> String {
    let text = |name: &str, text: &str| Field {
        name: name.into(),
        value: FieldValue::Text { text: text.into() },
    };
    let fields = vec![text("type", "login"), text("title", title)];
    session.save_item(vault, None, fields, vec![]).unwrap()
}

fn titles(session: &Session, vault: &str) -> Vec<String> {
    let items = session.snapshot().items.into_iter();
    items
        .filter(|item| item.vault_id == vault)
        .map(|item| item.title)
        .collect()
}

fn sync(session: &Session) {
    let report = session.sync().unwrap();
    assert!(report.problems.is_empty(), "{:?}", report.problems);
}

/// Makes both contacts of each other and returns their ids.
fn introduce(a: &Session, b: &Session) -> [String; 2] {
    let meet = |from: &Session, to: &Session| {
        let person = from.find_person(&to.email()).unwrap();
        assert_eq!(person.fingerprint, to.snapshot().fingerprint);
        from.add_contact(person.clone()).unwrap();
        person.user_id
    };
    let b_id = meet(a, b);
    [meet(b, a), b_id]
}

#[test]
fn vaults_are_shared_with_contacts() {
    let server = Server::start(Vec::new(), None);
    let (ada, ben) = (server.register("ada"), server.register("ben"));
    let family = ada.create_vault("Family").unwrap();
    add_item(&ada, &family, "Router");
    let share = |vault: &str, role| ada.share_vault(vault, "ben@example.org", role);
    assert!(matches!(
        share(&family, Role::Read),
        Err(VaultError::UnverifiedContact)
    ));
    let person = ada.find_person("ben@example.org").unwrap();
    ada.add_contact(person.clone()).unwrap();
    let vaults = ada.snapshot().vaults;
    let home = vaults.iter().find(|v| v.is_home).unwrap().id.clone();
    assert!(matches!(
        share(&home, Role::Read),
        Err(VaultError::NotPermitted)
    ));
    share(&family, Role::Read).unwrap();

    let invitation = ben.sync().unwrap().invitations.remove(0);
    assert_eq!(invitation.vault_id, family);
    assert_eq!(invitation.owner_fingerprint, ada.snapshot().fingerprint);
    introduce(&ben, &ada);
    sync(&ben);
    assert_eq!(titles(&ben, &family), ["Router"]);
    for role in [Role::Write, Role::Manage] {
        share(&family, role).unwrap();
        ada.rename_vault(&family, "Home").unwrap();
        sync(&ada);
        sync(&ben);
        let vaults = ben.snapshot().vaults;
        let vault = vaults.iter().find(|v| v.id == family).unwrap();
        assert_eq!((vault.name.as_str(), vault.role), ("Home", role));
        let own = vault.members.iter().find(|m| m.is_self).unwrap();
        assert_eq!((own.email.as_str(), own.role), ("ben@example.org", role));
        let owner = vault.members.iter().find(|m| m.role == Role::Owner);
        assert_eq!(owner.unwrap().email, "ada@example.org");
    }

    ada.remove_member(&family, &person.user_id).unwrap();
    sync(&ben);
    let vaults = ben.snapshot().vaults;
    assert!(vaults.iter().any(|v| v.id == family && !v.is_available));
    ben.forget_vault(&family).unwrap();
    assert_eq!(ben.snapshot().vaults.len(), 1);
    ada.delete_vault(&family).unwrap();
    assert_eq!(ada.snapshot().vaults.len(), 1);

    // Contacts have to compare the fingerprint again.
    let club = ada.create_vault("Club").unwrap();
    share(&club, Role::Write).unwrap();
    sync(&ben);
    ben.replace_identity(PASSWORD, NEW_PASSWORD, new_emergency_kit().unwrap())
        .unwrap();
    let changed = ada.sync().unwrap().changed_contacts.remove(0);
    assert_eq!(changed.fingerprint, ben.snapshot().fingerprint);
    ada.add_contact(changed).unwrap();
    assert!(ada.sync().unwrap().changed_contacts.is_empty());
}

#[test]
fn contacts_get_access_in_an_emergency() {
    let runtime = Runtime::new().unwrap();
    let push_service = PushService::start(&runtime);
    let relay = push_service.start_relay(&runtime);
    let server = Server::start(Vec::new(), Some(relay.clone()));
    let (ada, ben) = (server.register("ada"), server.register("ben"));
    let [ada_id, ben_id] = introduce(&ada, &ben);
    let home = ada.snapshot().vaults[0].id.clone();
    add_item(&ada, &home, "Mail");

    assert!(ada.offers_notifications(&format!("{relay}/")).unwrap());
    assert!(matches!(
        ada.enable_notifications("http://127.0.0.1:1", vec![1], true),
        Err(VaultError::NotFound)
    ));
    ada.enable_notifications(&relay, vec![0xab, 0x12], true)
        .unwrap();

    ada.set_emergency_access(&ben_id, 7, vec![home.clone()])
        .unwrap();
    let contact = ada.snapshot().emergency_contacts.remove(0);
    assert_eq!(
        (contact.email.as_str(), contact.days),
        ("ben@example.org", 7)
    );
    assert!(contact.is_active && contact.vault_ids == [home.clone()]);
    sync(&ben);
    let offer = ben.snapshot().emergency_offers.remove(0);
    assert_eq!((offer.user_id.as_str(), offer.days), (ada_id.as_str(), 7));
    assert!(offer.is_trusted && offer.available_at.is_none());

    ben.request_emergency_access(&ada_id).unwrap();
    assert_eq!(push_service.next().unwrap().path, "/3/device/ab12");
    ada.disable_notifications().unwrap();
    sync(&ada);
    let is_waiting = || ada.snapshot().emergency_contacts[0].available_at.is_some();
    assert!(is_waiting());
    ada.refuse_emergency_access(&ben_id).unwrap();
    assert!(!is_waiting());
    assert!(ben.use_emergency_access(&ada_id).is_err());

    ben.request_emergency_access(&ada_id).unwrap();
    ada.set_emergency_access(&ben_id, 0, vec![home]).unwrap();
    let copies = ben.use_emergency_access(&ada_id).unwrap();
    assert_eq!(titles(&ben, &copies[0]), ["Mail"]);
    ada.remove_emergency_access(&ben_id).unwrap();
    assert!(ada.snapshot().emergency_contacts.is_empty());
    assert!(matches!(
        ben.use_emergency_access(&ada_id),
        Err(VaultError::NotFound)
    ));
}

#[test]
fn devices_are_set_up_with_a_code() {
    let server = Server::start(Vec::new(), None);
    let first = server.register("ada");
    let offer = first.offer_device().unwrap();
    let (url, code) = (server.url.clone(), offer.code());
    let request = std::thread::spawn(move || DeviceRequest::new(&url, &code, None).unwrap());
    let number = offer.wait().unwrap().unwrap();
    let request = request.join().unwrap();
    assert_eq!(request.number(), number);
    offer.approve().unwrap();
    assert_eq!(request.wait().unwrap().unwrap(), "ada@example.org");
    assert!(!request.needs_new_password());
    let directory = server.path("second");
    assert!(matches!(
        request.sign_in(&directory, "wrong password"),
        Err(VaultError::WrongPassword)
    ));
    let second = request.sign_in(&directory, PASSWORD).unwrap();
    assert!(matches!(
        DeviceRequest::new(&server.url, &offer.code(), None),
        Err(VaultError::NotFound)
    ));

    let watcher = first.watcher();
    let waiting = std::thread::spawn(move || watcher.wait().unwrap());
    let home = second.snapshot().vaults[0].id.clone();
    add_item(&second, &home, "Mail");
    sync(&second);
    assert!(waiting.join().unwrap());
    sync(&first);

    let devices = first.snapshot().devices;
    assert_eq!(devices.len(), 2);
    let lost = devices.iter().find(|d| !d.is_current).unwrap();
    let kit = new_emergency_kit().unwrap();
    first.remove_device(&lost.id, PASSWORD, kit).unwrap();
    assert!(second.sync().is_err());
    assert_eq!(first.snapshot().devices.len(), 1);
}

fn organization(session: &Session) -> Organization {
    session.snapshot().organizations.remove(0)
}

fn own_id(session: &Session) -> String {
    let members = organization(session).members;
    members.into_iter().find(|m| m.is_self).unwrap().user_id
}

/// Invites someone and gives them a role.
fn admit(owner: &Session, guest: &Session, role: OrganizationRole) {
    let id = organization(owner).id;
    let link = owner.invite(&id, "someone").unwrap();
    guest.join_organization(&link, None).unwrap();
    assert_eq!(guest.snapshot().pending_organizations[0].id, id);
    sync(owner);
    let request = organization(owner).requests.remove(0);
    assert_eq!(request.email, Some(guest.email()));
    assert_eq!(request.fingerprint, guest.snapshot().fingerprint);
    owner
        .accept_request(&id, &request.invitation_id, &request.fingerprint)
        .unwrap();
    sync(guest);
    let user = own_id(guest);
    if role != OrganizationRole::Member {
        owner
            .set_organization_role(&id, &user, &guest.snapshot().fingerprint, role)
            .unwrap();
        sync(guest);
    }
    assert_eq!(organization(guest).role, Some(role));
}

#[test]
fn organizations_have_members_and_vaults() {
    let server = Server::start(Vec::new(), None);
    let [ada, ben, cleo] = ["ada", "ben", "cleo"].map(|name| server.register(name));
    let id = ada.create_organization("Example").unwrap();
    let link = ada.invite(&id, "Ben").unwrap();
    let preview = ben.preview_invitation(&link).unwrap();
    assert_eq!(
        (preview.name.as_str(), preview.member_count),
        ("Example", 1)
    );
    assert!(preview.identity_provider.is_none());
    assert!(matches!(
        ben.preview_invitation("https://example.org"),
        Err(VaultError::InvalidLink)
    ));
    let invitation = organization(&ada).invitations.remove(0);
    assert_eq!(invitation.note, "Ben");
    ada.cancel_invitation(&id, &invitation.id).unwrap();
    assert!(ben.join_organization(&link, None).is_err());

    admit(&ada, &ben, OrganizationRole::Admin);
    admit(&ada, &cleo, OrganizationRole::Member);
    sync(&ben);
    ada.rename_organization(&id, "Renamed").unwrap();
    ada.set_allow_export(&id, false).unwrap();
    let vault = ben.create_organization_vault(&id, "Servers").unwrap();
    add_item(&ben, &vault, "Router");
    ben.share_organization_vault(&vault, &own_id(&cleo), Role::Write)
        .unwrap();
    sync(&cleo);
    assert_eq!(organization(&cleo).name, "Renamed");
    let vaults = cleo.snapshot().vaults;
    let shared = vaults.iter().find(|v| v.id == vault).unwrap();
    assert_eq!(shared.organization_id.as_ref(), Some(&id));
    assert!(!shared.may_export);

    let listed = ada.organization_vaults(&id).unwrap().remove(0);
    assert_eq!(
        (listed.id.as_str(), listed.name.as_str()),
        (vault.as_str(), "Servers")
    );
    assert!(listed.is_managed && !listed.is_member);
    ada.take_over_vault(&id, &vault).unwrap();
    assert_eq!(titles(&ada, &vault), ["Router"]);

    // A new identity needs a new invitation.
    let kit = new_emergency_kit().unwrap();
    cleo.replace_identity(PASSWORD, NEW_PASSWORD, kit).unwrap();
    cleo.sync().unwrap();
    assert!(cleo.snapshot().organizations.is_empty());
    sync(&ada);
    let members = organization(&ada).members;
    let changed = members.iter().find(|m| m.has_new_keys).unwrap();
    let link = ada.invite_again(&id, &changed.user_id).unwrap();
    cleo.join_organization(&link, None).unwrap();
    sync(&ada);
    let request = organization(&ada).requests.remove(0);
    assert_eq!(request.replaces, Some(OrganizationRole::Member));
    assert!(request.is_expected);
    ada.accept_request(&id, &request.invitation_id, &request.fingerprint)
        .unwrap();
    sync(&cleo);

    // Others see who has deleted the account.
    let dan = server.register("dan");
    admit(&ada, &dan, OrganizationRole::Member);
    dan.delete_account(PASSWORD).unwrap();
    ada.sync().unwrap();
    assert_eq!(
        organization(&ada)
            .members
            .iter()
            .filter(|m| !m.is_deleted)
            .count(),
        3
    );

    cleo.leave_organization(&id).unwrap();
    assert!(cleo.snapshot().organizations.is_empty());
    sync(&ada);
    ada.remove_organization_member(&id, &own_id(&ben)).unwrap();
    ben.sync().unwrap();
    assert!(!organization(&ben).is_available);
    ben.forget_organization(&id).unwrap();
    assert!(ben.snapshot().organizations.is_empty());
    assert!(matches!(
        ada.delete_account(PASSWORD),
        Err(VaultError::OwnsOrganization)
    ));
    ada.delete_organization(&id, PASSWORD).unwrap();
    assert!(ada.snapshot().organizations.is_empty());
}

fn provider_settings(
    provider: &IdentityProvider,
    key_server: Option<String>,
) -> vault_ffi::IdentityProvider {
    vault_ffi::IdentityProvider {
        issuer: provider.issuer.clone(),
        client_id: "vault".into(),
        hours: 1,
        key_server,
    }
}

#[test]
fn members_log_in_at_an_identity_provider() {
    let provider = IdentityProvider::start();
    let server = Server::start(vec![provider.issuer.clone()], None);
    let (ada, ben) = (server.register("ada"), server.register("ben"));
    let id = ada.create_organization("Example").unwrap();
    let other = provider_settings(&IdentityProvider::start(), None);
    assert!(matches!(
        ada.set_identity_provider(&id, Some(other)),
        Err(VaultError::UnknownProvider)
    ));
    let settings = provider_settings(&provider, None);
    ada.set_identity_provider(&id, Some(settings.clone()))
        .unwrap();
    assert_eq!(organization(&ada).identity_provider, Some(settings.clone()));

    let link = ada.invite(&id, "Ben").unwrap();
    let preview = ben.preview_invitation(&link).unwrap();
    assert_eq!(preview.identity_provider, Some(settings));
    ben.join_organization(&link, Some("invalid".into()))
        .unwrap();
    sync(&ada);
    let request = organization(&ada).requests.remove(0);
    assert!(matches!(
        ada.accept_request(&id, &request.invitation_id, &request.fingerprint),
        Err(VaultError::MissingLogin)
    ));
    provider.set_user("1", "ben@example.org");
    let login = ben.start_invitation_login(&link).unwrap();
    assert!(matches!(
        login.finish("digital.wltr.vault:/login?error=access_denied"),
        Err(VaultError::LoginFailed(_))
    ));
    let token = login.finish(&provider.browse(&login.url())).unwrap();
    ben.join_organization(&link, Some(token)).unwrap();
    sync(&ada);
    let request = organization(&ada).requests.remove(0);
    assert_eq!(request.login.as_deref(), Some("ben@example.org"));
    ada.accept_request(&id, &request.invitation_id, &request.fingerprint)
        .unwrap();

    sync(&ben);
    assert!(organization(&ben).login_required);
    let login = ben.start_organization_login(&id).unwrap();
    let token = login.finish(&provider.browse(&login.url())).unwrap();
    ben.log_in_to_organization(&id, token).unwrap();
    assert!(!organization(&ben).login_required);

    let token = ada.set_provisioning(&id, true).unwrap().unwrap();
    let body = r#"{"userName": "cleo@example.org"}"#;
    let (status, _) = identity_provider::send(&server.url, "POST", "/scim/v2/Users", &token, body);
    assert_eq!(status, 201);
    sync(&ada);
    assert!(organization(&ada).has_provisioning);
    assert_eq!(organization(&ada).expected, ["cleo@example.org"]);
    assert_eq!(ada.set_provisioning(&id, false).unwrap(), None);

    let directory = server.path("service");
    let mut service = Client::register(
        Path::new(&directory),
        &server.url,
        "service@example.org",
        PASSWORD,
        &Kit::generate().unwrap(),
        None,
    )
    .unwrap();
    let link = ada.invite(&id, "Service").unwrap();
    service.join_as_service(&link).unwrap();
    sync(&ada);
    let request = organization(&ada).requests.remove(0);
    ada.accept_service(&id, &request.invitation_id, &request.fingerprint)
        .unwrap();
    let members = organization(&ada).members;
    let role = OrganizationRole::Confirmer;
    assert!(members.iter().any(|member| member.role == role));
}

fn start_key_server(provider: &IdentityProvider, runtime: &Runtime, directory: &Path) -> String {
    let key = vault_crypto::StorageKey::from_bytes([7; 32]);
    let database = vault_key_server::open_database(&directory.join("keys.db"), &key).unwrap();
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
    let server = Server::start(vec![provider.issuer.clone()], None);
    let runtime = Runtime::new().unwrap();
    let key_server = start_key_server(&provider, &runtime, server.directory.path());
    let ada = server.register("ada");
    let id = ada.create_organization("Example").unwrap();
    let link = ada.invite(&id, "Ben").unwrap();
    assert!(matches!(
        ManagedSetup::new(&link, None),
        Err(VaultError::NoKeyServer)
    ));
    let settings = provider_settings(&provider, Some(key_server.clone()));
    ada.set_identity_provider(&id, Some(settings)).unwrap();

    provider.set_user("ben", "ben@example.org");
    let set_up = || {
        let setup = ManagedSetup::new(&link, None).unwrap();
        setup.finish(&provider.browse(&setup.url())).unwrap();
        setup
    };
    let setup = set_up();
    assert_eq!(setup.organization(), "Example");
    assert_eq!(setup.server(), server.url);
    assert_eq!(setup.issuer(), provider.issuer);
    assert_eq!(setup.key_server(), key_server);
    assert!(!setup.has_account());
    let email = setup.email().unwrap();
    let first = setup
        .open(&server.path("first"), &email, PASSWORD, None)
        .unwrap();
    let snapshot = first.snapshot();
    assert!(snapshot.is_managed);
    assert_eq!(snapshot.password_kind, PasswordKind::Device);

    let setup = set_up();
    assert!(setup.has_account());
    let second = setup
        .open(&server.path("second"), "", NEW_PASSWORD, None)
        .unwrap();
    let devices = second.snapshot().devices;
    let lost = devices.iter().find(|d| !d.is_current).unwrap();
    let kit = new_emergency_kit().unwrap();
    let remove = |kit: EmergencyKit| second.remove_device(&lost.id, NEW_PASSWORD, kit);
    assert!(matches!(
        remove(kit.clone()),
        Err(VaultError::KeyServerLogin)
    ));
    let login = second.start_key_login().unwrap();
    second
        .finish_key_login(&login, &provider.browse(&login.url()))
        .unwrap();
    remove(kit).unwrap();
}
