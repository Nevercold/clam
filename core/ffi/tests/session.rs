#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use vault_client::RegistrationMode;
use vault_ffi::{
    AccessHeader, Account, Field, FieldValue, ItemChange, ItemId, PasswordKind, Reader, Session,
    UrlRule, VaultError, account_exists, generate_passphrase, generate_password,
    is_strong_password, is_valid_secret_key, new_emergency_kit, one_time_code, remove_account,
    suggest_passwords, url_matches,
};
use vault_server::{App, Config, Database};

fn text(name: &str, text: &str) -> Field {
    Field {
        name: name.into(),
        value: FieldValue::Text { text: text.into() },
    }
}

#[test]
fn items_survive_the_way_through_the_bindings() {
    let directory = tempfile::tempdir().unwrap();
    let config = Config {
        registration: RegistrationMode::Open,
        proxies: Default::default(),
        storage_limit: 0,
        sso_issuers: Vec::new(),
        push_relay: None,
    };
    let database = Database::open(&directory.path().join("server.db")).unwrap();
    let app = App::new(database, config).unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let listener = runtime
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let server = format!("http://{}", listener.local_addr().unwrap());
    runtime.spawn(vault_server::serve(app, listener));

    let path = |name: &str| directory.path().join(name).to_str().unwrap().to_owned();
    let (first, second) = (path("first"), path("second"));
    let account = Account {
        server,
        email: "ada@example.org".into(),
        password: "correct horse battery staple".into(),
        access_header: None,
    };
    assert!(!account_exists(&first).unwrap());
    let kit = new_emergency_kit().unwrap();
    let session = Session::register(
        &first,
        account.clone(),
        PasswordKind::Master,
        kit.clone(),
        None,
    )
    .unwrap();
    assert!(account_exists(&first).unwrap());

    let home = session.snapshot().vaults[0].id.clone();
    let url = Field {
        name: "url.1".into(),
        value: FieldValue::Url {
            url: "https://example.org".into(),
            rule: UrlRule::Domain,
        },
    };
    let fields = vec![
        text("type", "login"),
        text("title", "Mail"),
        text("username", "ada"),
        url.clone(),
    ];
    let id = session.save_item(&home, None, fields, vec![]).unwrap();
    let removed = vec!["username".into(), "never there".into()];
    session
        .save_item(&home, Some(id.clone()), vec![text("notes", "x")], removed)
        .unwrap();
    session.sync().unwrap();

    let other = Session::sign_in(&second, account.clone(), &kit.secret_key).unwrap();
    let item = other.snapshot().items.remove(0);
    assert_eq!((item.title.as_str(), item.kind.as_str()), ("Mail", "login"));
    assert_eq!(item.fields, [text("notes", "x"), url]);
    assert_eq!(other.snapshot().devices.len(), 2);

    let ids = || {
        vec![ItemId {
            vault_id: home.clone(),
            id: id.clone(),
        }]
    };
    other.delete_items(ids()).unwrap();
    assert!(other.snapshot().items[0].deleted_at.is_some());
    other.restore_items(ids()).unwrap();
    assert!(other.snapshot().items[0].deleted_at.is_none());

    drop(session);
    let wrong = Session::unlock(&first, "wrong");
    assert!(matches!(wrong, Err(VaultError::WrongPassword)));
    let session = Session::unlock(&first, &account.password).unwrap();
    assert_eq!(session.snapshot().items.len(), 1);
    let key = session.create_quick_key().unwrap();
    let reader = Reader::unlock_quick(&first, key).unwrap();
    assert_eq!(reader.snapshot().items.len(), 1);
    assert!(matches!(
        Reader::unlock_quick(&first, vec![0; 32]),
        Err(VaultError::WrongPassword)
    ));

    let created = reader
        .create_passkey(
            "example.org",
            "ada",
            vec![1],
            Some(home.clone()),
            Some(id.clone()),
        )
        .unwrap();
    let sign = |rp_id: &str| reader.use_passkey(created.credential_id.clone(), rp_id, vec![0; 32]);
    assert_eq!(sign("example.org").unwrap().user_handle, [1]);
    assert!(matches!(sign("example.com"), Err(VaultError::NotFound)));
    session.sync().unwrap();
    let mut fields = session.snapshot().items.remove(0).fields;
    let passkey = fields
        .iter()
        .find(|f| matches!(f.value, FieldValue::Passkey { .. }))
        .unwrap()
        .name
        .clone();
    // Apps send all fields back when they save an item.
    fields.push(text("username", "ada"));
    session
        .save_item(&home, Some(id.clone()), fields.clone(), vec![])
        .unwrap();
    assert_eq!(session.snapshot().items[0].fields.len(), fields.len());
    session
        .save_item(&home, Some(id.clone()), vec![], vec![passkey])
        .unwrap();
    assert_eq!(session.snapshot().items[0].fields.len(), fields.len() - 1);

    assert!(matches!(
        session.delete_items(vec![ItemId {
            vault_id: "zz".into(),
            id: id.clone(),
        }]),
        Err(VaultError::NotFound)
    ));
    session.remove_from_device().unwrap();
    assert!(!account_exists(&first).unwrap());
}

struct Server {
    directory: tempfile::TempDir,
    _runtime: tokio::runtime::Runtime,
    url: String,
}

impl Server {
    fn start() -> Server {
        let directory = tempfile::tempdir().unwrap();
        let config = Config {
            registration: RegistrationMode::Open,
            proxies: Default::default(),
            storage_limit: 0,
            sso_issuers: Vec::new(),
            push_relay: None,
        };
        let database = Database::open(&directory.path().join("server.db")).unwrap();
        let app = App::new(database, config).unwrap();
        let runtime = tokio::runtime::Runtime::new().unwrap();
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

    fn account(&self, password: &str) -> Account {
        Account {
            server: self.url.clone(),
            email: "ada@example.org".into(),
            password: password.into(),
            access_header: None,
        }
    }
}

const PASSWORD: &str = "correct horse battery staple";
const NEW_PASSWORD: &str = "seven purple lamps in winter";

#[test]
fn passwords_and_keys_can_be_changed() {
    let server = Server::start();
    let path = server.path("first");
    let kit = new_emergency_kit().unwrap();
    let account = server.account(PASSWORD);
    let session =
        Session::register(&path, account, PasswordKind::Master, kit.clone(), None).unwrap();
    assert_eq!(session.email(), "ada@example.org");
    assert_eq!(session.server(), server.url);
    assert_eq!(session.secret_key(), kit.secret_key);

    let quick_key = session.create_quick_key().unwrap();
    drop(session);
    let session = Session::unlock_quick(&path, quick_key.clone()).unwrap();
    session.delete_quick_key().unwrap();
    drop(session);
    for key in [quick_key, vec![1]] {
        assert!(matches!(
            Session::unlock_quick(&path, key),
            Err(VaultError::WrongPassword)
        ));
    }

    let session = Session::unlock(&path, PASSWORD).unwrap();
    session.reconnect(PASSWORD, None).unwrap();
    assert!(matches!(
        session.reconnect(PASSWORD, Some("x".into())),
        Err(VaultError::InvalidKey)
    ));
    let new_kit = new_emergency_kit().unwrap();
    let change =
        |old: &str, kind| session.change_password(old, NEW_PASSWORD, kind, new_kit.clone());
    assert!(matches!(
        change("wrong", PasswordKind::Device),
        Err(VaultError::WrongPassword)
    ));
    change(PASSWORD, PasswordKind::Device).unwrap();
    assert_eq!(session.snapshot().password_kind, PasswordKind::Device);
    session
        .change_device_password(NEW_PASSWORD, PASSWORD)
        .unwrap();
    drop(session);
    Session::unlock(&path, PASSWORD).unwrap();

    // Without any device, there is still the recovery key.
    remove_account(&path).unwrap();
    assert!(!account_exists(&path).unwrap());
    let recover = |key: &str| {
        let account = server.account(NEW_PASSWORD);
        Session::recover(&path, account, PasswordKind::Master, key, kit.clone())
    };
    assert!(matches!(
        recover("not twelve words"),
        Err(VaultError::InvalidKey)
    ));
    assert!(matches!(
        recover(&kit.recovery_key),
        Err(VaultError::WrongPassword)
    ));
    let session = recover(&new_kit.recovery_key).unwrap();
    session.delete_account(NEW_PASSWORD).unwrap();
    assert!(!account_exists(&path).unwrap());
}

/// What was changed before an error stays, also on the disk.
#[test]
fn several_items_can_be_changed_at_once() {
    let server = Server::start();
    let path = server.path("first");
    let kit = new_emergency_kit().unwrap();
    let account = server.account(PASSWORD);
    let session = Session::register(&path, account, PasswordKind::Master, kit, None).unwrap();
    let home = session.snapshot().vaults[0].id.clone();
    let add = |title: &str| {
        let fields = vec![text("title", title), text("notes", "x")];
        session.save_item(&home, None, fields, vec![]).unwrap()
    };
    let change = |id: String| ItemChange {
        vault_id: home.clone(),
        id,
        fields: vec![text("username", "ada")],
        removed: vec!["notes".into()],
    };
    let (one, two) = (add("One"), add("Two"));
    session
        .change_items(vec![change(one.clone()), change(two.clone())])
        .unwrap();
    let item = |id: &str| ItemId {
        vault_id: home.clone(),
        id: id.into(),
    };
    let missing = "11".repeat(16);
    let result = session.delete_items(vec![item(&one), item(&missing), item(&two)]);
    assert!(matches!(result, Err(VaultError::NotFound)));

    drop(session);
    let session = Session::unlock(&path, PASSWORD).unwrap();
    let mut items = session.snapshot().items;
    items.sort_by(|a, b| a.title.cmp(&b.title));
    assert_eq!(items.len(), 2);
    assert!(items[0].deleted_at.is_some() && items[1].deleted_at.is_none());
    for item in items {
        assert!(item.fields.contains(&text("username", "ada")));
        assert!(!item.fields.contains(&text("notes", "x")));
    }
}

/// A proxy that only lets requests with the right header through.
fn proxy(server: &Server) -> String {
    use axum::http::{HeaderMap, StatusCode, Uri};
    use vault_client::{Http, Transport};

    let http = std::sync::Arc::new(Http::new(&server.url).unwrap());
    let answer = move |uri: Uri, headers: HeaderMap, body: axum::body::Bytes| async move {
        if headers
            .get("x-access")
            .is_none_or(|value| value != "secret")
        {
            return (StatusCode::FORBIDDEN, b"Forbidden".to_vec());
        }
        let work = move || {
            let token = headers.get("authorization").and_then(|h| h.to_str().ok());
            let token = token.and_then(|h| h.strip_prefix("Bearer "));
            let body = (!body.is_empty()).then_some(&body[..]);
            http.send(uri.path(), token, body).unwrap()
        };
        let (status, body) = tokio::task::spawn_blocking(work).await.unwrap();
        (StatusCode::from_u16(status).unwrap(), body)
    };
    let router = axum::Router::new().fallback(answer);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0");
    let listener = server._runtime.block_on(listener).unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    server
        ._runtime
        .spawn(async move { axum::serve(listener, router).await });
    url
}

#[test]
fn servers_can_be_behind_a_proxy() {
    let server = Server::start();
    let proxy = proxy(&server);
    let header = |value: &str| {
        Some(AccessHeader {
            name: "X-Access".into(),
            value: value.into(),
        })
    };
    let account = |access_header| Account {
        server: proxy.clone(),
        access_header,
        ..server.account(PASSWORD)
    };
    let kit = new_emergency_kit().unwrap();
    let path = server.path("first");
    let register = |access_header| {
        let account = account(access_header);
        Session::register(&path, account, PasswordKind::Master, kit.clone(), None)
    };
    assert!(matches!(register(None), Err(VaultError::Blocked)));
    assert!(matches!(
        register(header("wrong")),
        Err(VaultError::Blocked)
    ));
    assert!(matches!(
        register(header("")),
        Err(VaultError::InvalidHeader)
    ));
    let session = register(header("secret")).unwrap();
    session.sync().unwrap();
    assert!(!session.server_version().unwrap().version.is_empty());

    let second = server.path("second");
    let other = Session::sign_in(&second, account(header("secret")), &kit.secret_key).unwrap();
    assert!(other.access_header() == header("secret"));
    // A header that does not work never replaces one that does.
    assert!(matches!(
        other.set_access_header(header("wrong")),
        Err(VaultError::Blocked)
    ));
    assert!(matches!(
        other.set_access_header(None),
        Err(VaultError::Blocked)
    ));
    other.set_access_header(header("secret")).unwrap();
    drop(other);

    let session = Session::unlock(&second, PASSWORD).unwrap();
    assert!(session.access_header() == header("secret"));
    session.sync().unwrap();
}

#[test]
fn all_kinds_of_fields_and_files() {
    let server = Server::start();
    let path = server.path("first");
    let kit = new_emergency_kit().unwrap();
    let account = server.account(PASSWORD);
    let session = Session::register(&path, account, PasswordKind::Master, kit, None).unwrap();
    let home = session.snapshot().vaults[0].id.clone();
    let url = |name: &str, rule| Field {
        name: name.into(),
        value: FieldValue::Url {
            url: "https://example.org".into(),
            rule,
        },
    };
    let custom = |name: &str, hidden| Field {
        name: name.into(),
        value: FieldValue::Custom {
            label: "PIN".into(),
            text: "1234".into(),
            hidden,
        },
    };
    let fields = vec![
        custom("custom.1", true),
        custom("custom.2", false),
        text("notes", "x"),
        Field {
            name: "tag.Work".into(),
            value: FieldValue::Tag {
                name: "Work".into(),
            },
        },
        url("url.1", UrlRule::ExactHost),
        url("url.2", UrlRule::Domain),
        url("url.3", UrlRule::Regex),
    ];
    let id = session
        .save_item(&home, None, fields.clone(), vec![])
        .unwrap();
    assert_eq!(session.snapshot().items[0].fields, fields);

    let file = server.path("file");
    std::fs::write(&file, "contents").unwrap();
    session
        .add_attachment(&home, &id, &file, "notes.txt")
        .unwrap();
    assert!(matches!(
        session.add_attachment(&home, &id, &server.path("missing"), "x"),
        Err(VaultError::UnreadableFile(_))
    ));
    session.sync().unwrap();
    let fields = session.snapshot().items[0].fields.clone();
    let attachment = fields
        .iter()
        .find(|f| f.name.starts_with("attachment."))
        .unwrap();
    let expected = FieldValue::Attachment {
        file_name: "notes.txt".into(),
        size: 8,
    };
    assert_eq!(attachment.value, expected);
    let copy = server.path("copy");
    session
        .save_attachment(&home, &id, &attachment.name, &copy)
        .unwrap();
    assert_eq!(std::fs::read_to_string(&copy).unwrap(), "contents");
    assert!(matches!(
        session.save_attachment(&home, &id, "notes", &copy),
        Err(VaultError::NotFound)
    ));

    let plain = session.export_items(None).unwrap();
    let encrypted = session.export_items(Some(PASSWORD.into())).unwrap();
    let import = |contents: &[u8], password: Option<&str>| {
        session.import_items(&home, contents.to_vec(), password.map(str::to_owned))
    };
    assert_eq!(import(&plain, None).unwrap(), 1);
    assert!(matches!(
        import(&encrypted, None),
        Err(VaultError::EncryptedFile)
    ));
    assert!(matches!(
        import(&encrypted, Some("wrong")),
        Err(VaultError::WrongPassword)
    ));
    assert_eq!(import(&encrypted, Some(PASSWORD)).unwrap(), 1);
    assert!(matches!(
        import(b"\0", None),
        Err(VaultError::UnreadableFile(_))
    ));
    assert_eq!(session.snapshot().items.len(), 3);
}

#[test]
fn an_extension_can_add_logins_and_passkeys() {
    let server = Server::start();
    let path = server.path("first");
    let kit = new_emergency_kit().unwrap();
    let account = server.account(PASSWORD);
    let session = Session::register(&path, account, PasswordKind::Master, kit, None).unwrap();
    assert!(matches!(
        Reader::unlock(&path, "wrong"),
        Err(VaultError::WrongPassword)
    ));
    let reader = Reader::unlock(&path, PASSWORD).unwrap();
    let save = |password: &str, vault: Option<String>, item: Option<String>| {
        reader
            .save_login(
                "Shop".into(),
                "https://shop.example".into(),
                "ada".into(),
                password.into(),
                vault,
                item,
            )
            .unwrap();
        reader.snapshot().items
    };
    let item = save("one", None, None).remove(0);
    let items = save("two", Some(item.vault_id.clone()), Some(item.id.clone()));
    assert_eq!(items.len(), 1);
    assert!(items[0].fields.contains(&text("password", "two")));
    let created = reader
        .create_passkey("example.org", "ada", vec![1], None, None)
        .unwrap();
    assert!(!created.attestation_object.is_empty());
    session.sync().unwrap();
    assert_eq!(session.snapshot().items.len(), 2);
}

#[test]
fn passwords_are_generated_and_checked() {
    let digits = generate_password(30, false, true, false).unwrap();
    assert!(digits.len() == 30 && digits.chars().all(|c| c.is_ascii_digit()));
    assert!(generate_passphrase(6).unwrap().len() > 12);
    let suggestions = suggest_passwords("").unwrap();
    let simple = suggestions.alphanumeric.unwrap();
    assert!(
        simple
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-')
    );
    assert!(suggestions.passphrase.is_some() && suggestions.strong.len() > 12);
    assert!(is_strong_password(PASSWORD, "ada@example.org"));
    assert!(!is_strong_password("password1234", "ada@example.org"));
    assert!(is_valid_secret_key(
        &new_emergency_kit().unwrap().secret_key
    ));
    assert!(!is_valid_secret_key("x"));

    let login = "https://login.example.org";
    let matches = |rule| url_matches("https://example.org", rule, login);
    assert!(matches(UrlRule::Domain));
    assert!(!matches(UrlRule::ExactHost) && !matches(UrlRule::Regex));
}

#[test]
fn one_time_codes_show_the_remaining_time() {
    let code = one_time_code("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59).unwrap();
    assert_eq!((code.code.as_str(), code.remaining_seconds), ("287082", 1));
    assert!(one_time_code("not base32!", 0).is_err());
}
