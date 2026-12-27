#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

#[allow(dead_code)]
#[path = "../../core/client/tests/identity_provider/mod.rs"]
mod identity_provider;
#[path = "../../server/tests/process/mod.rs"]
mod process;

use std::path::{Path, PathBuf};
use std::process::Command;

use identity_provider::IdentityProvider;
use process::{Process, run, send};
use serde_json::{Value, json};
use tempfile::TempDir;
use vault_crypto::{KeyServerAnswer, KeyServerRequest, key_server_nonce};
use vault_protocol::Bytes;
use vault_sso::Provider;

struct Operator {
    directory: TempDir,
}

impl Operator {
    fn new() -> Operator {
        let operator = Operator {
            directory: TempDir::new().unwrap(),
        };
        assert!(operator.run(&["new-key"]).0);
        operator
    }

    fn path(&self, name: &str) -> PathBuf {
        self.directory.path().join(name)
    }

    fn command(&self, key: &Path) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_vault-key-server"));
        command
            .env("VAULT_KEYS_DATA", self.path("data"))
            .env("VAULT_KEYS_KEY_FILE", key);
        command
    }

    fn run(&self, arguments: &[&str]) -> (bool, String) {
        run(self.command(&self.path("key")).args(arguments))
    }

    fn serve(&self, issuer: &str, arguments: &[&str]) -> Process {
        Process::start(
            self.command(&self.path("key"))
                .args(["serve", "--listen", "127.0.0.1:0", "--client-id", "vault"])
                .args(["--issuer", issuer])
                .args(arguments),
        )
    }
}

/// Logs in and asks for the keys.
fn open(address: &str, provider: &IdentityProvider, again: bool) -> (u16, Value) {
    let request = KeyServerRequest::generate().unwrap();
    let public_key = request.public_key().unwrap();
    let start = if again {
        Provider::log_in_again
    } else {
        Provider::log_in
    };
    let login = start(
        Provider::discover(&provider.issuer).unwrap(),
        "vault",
        "digital.wltr.vault:/login",
        &key_server_nonce(&public_key),
    )
    .unwrap();
    let token = login.finish(&provider.browse(login.url())).unwrap();
    let body = json!({"id_token": token, "public_key": Bytes(public_key)}).to_string();
    let (status, answer) = send(address, "POST", "/api/v1/keys/open", &body);
    let answer: Value = serde_json::from_str(&answer).unwrap();
    if status != 200 {
        return (status, answer);
    }
    let bytes = |name: &str| {
        let bytes: Bytes = serde_json::from_value(answer[name].clone()).unwrap();
        bytes.0
    };
    let answer = request
        .open(&KeyServerAnswer {
            encapsulated: bytes("encapsulated"),
            ciphertext: bytes("ciphertext"),
        })
        .unwrap();
    (status, serde_json::from_slice(&answer).unwrap())
}

fn account(email: &str, logins: usize) -> Value {
    let login = json!({"password": "x", "secret_key": "AAAAAAAAAAAAAAAAAAAAAA"});
    json!({"server": "https://example.org", "email": email, "logins": vec![login; logins]})
}

#[test]
fn keys_are_never_replaced() {
    let operator = Operator::new();
    let key = std::fs::read(operator.path("key")).unwrap();
    assert!(!operator.run(&["new-key"]).0);
    assert_eq!(std::fs::read(operator.path("key")).unwrap(), key);
    assert_eq!(operator.run(&["list"]), (true, String::new()));

    let list = |key: &str| run(operator.command(&operator.path(key)).arg("list"));
    let (success, output) = list("missing");
    assert!(!success && output.contains("missing"), "{output}");
    std::fs::write(operator.path("damaged"), "x").unwrap();
    let (success, output) = list("damaged");
    assert!(!success && output.contains("not a key"), "{output}");
    assert!(run(operator.command(&operator.path("other")).arg("new-key")).0);
    let (success, output) = list("other");
    assert!(!success && output.contains("belongs to another key"));
}

#[test]
fn the_key_is_not_kept_with_the_database() {
    let operator = Operator::new();
    let in_data = operator.path("data").join("key");
    let (success, output) = run(operator.command(&in_data).arg("new-key"));
    assert!(
        !success && output.contains("directory of the database"),
        "{output}"
    );
    assert!(!in_data.exists());
    // Also not with a detour, or if someone has moved it there.
    std::fs::copy(operator.path("key"), &in_data).unwrap();
    let detour = operator.path("data").join("../data/key");
    let link = operator.path("link");
    std::os::unix::fs::symlink(&in_data, &link).unwrap();
    for key in [&in_data, &detour, &link] {
        let (success, output) = run(operator.command(key).arg("list"));
        assert!(
            !success && output.contains("directory of the database"),
            "{output}"
        );
    }
    // There is no default for it.
    let mut command = Command::new(env!("CARGO_BIN_EXE_vault-key-server"));
    command.env_remove("VAULT_KEYS_KEY_FILE");
    let (success, output) = run(command.arg("list").current_dir(operator.directory.path()));
    assert!(!success && output.contains("--key-file"), "{output}");

    let (_, output) = run(operator.command(&operator.path("key")).arg("list"));
    assert!(!output.contains("open to other users"), "{output}");
    let open = std::os::unix::fs::PermissionsExt::from_mode(0o644);
    std::fs::set_permissions(operator.path("key"), open).unwrap();
    let (success, output) = run(operator.command(&operator.path("key")).arg("list"));
    assert!(
        success && output.contains("open to other users"),
        "{output}"
    );
}

#[test]
fn operators_see_and_remove_stored_accounts() {
    let provider = IdentityProvider::start();
    let operator = Operator::new();
    let process = operator.serve(&provider.issuer, &[]);
    let address = &process.address;
    assert_eq!(send(address, "GET", "/healthz", ""), (200, "ok".into()));
    let post = |path: &str, body: Value| {
        let path = format!("/api/v1/keys/{path}");
        send(address, "POST", &path, &body.to_string()).0
    };

    provider.set_user("1", "ada@example.org");
    // The password has to be entered again.
    assert_eq!(open(address, &provider, false).0, 401);
    let (status, answer) = open(address, &provider, true);
    assert_eq!((status, &answer["account"]), (200, &Value::Null));
    let ticket = &answer["ticket"];
    let store = |ticket: &Value, account: Value| {
        post("store", json!({"ticket": ticket, "account": account}))
    };
    let unknown = json!("A".repeat(43));
    assert_eq!(store(&unknown, account("ada@example.org", 1)), 401);
    assert_eq!(store(ticket, account("ada@example.org", 0)), 400);
    assert_eq!(store(ticket, account("ada@example.org", 3)), 400);
    assert_eq!(store(ticket, account("a\nb", 1)), 400);
    assert_eq!(store(ticket, account("someone@example.org", 1)), 200);
    assert_eq!(post("store", json!({})), 400);
    assert_eq!(post("delete", json!({"ticket": unknown})), 401);
    let token = json!({"id_token": "x", "public_key": ""});
    assert_eq!(post("open", token), 401);

    let (_, answer) = open(address, &provider, true);
    assert_eq!(answer["account"]["email"], "someone@example.org");

    // The address is from the identity provider, unless it has none.
    provider.set_user("2", "not\nvalid");
    let (_, answer) = open(address, &provider, true);
    assert_eq!(store(&answer["ticket"], account("bob@example.org", 1)), 200);
    let log = process.stop();
    assert!(log.contains("stored the keys of ada@example.org"), "{log}");
    let (_, list) = operator.run(&["list"]);
    assert_eq!(
        list,
        "1\tada@example.org\n2\tbob@example.org (not verified)\n"
    );
    assert!(operator.run(&["remove", "1"]).0);
    let (success, output) = operator.run(&["remove", "1"]);
    assert!(!success && output.contains("no such person"), "{output}");
}

#[test]
fn people_can_delete_their_keys() {
    let provider = IdentityProvider::start();
    provider.set_user("1", "ada@example.org");
    let operator = Operator::new();
    let process = operator.serve(&provider.issuer, &["--allow-old-logins"]);
    let address = &process.address;
    let (status, answer) = open(address, &provider, false);
    assert_eq!(status, 200);
    let ticket = &answer["ticket"];
    let body = json!({"ticket": ticket, "account": account("ada@example.org", 2)}).to_string();
    assert_eq!(send(address, "POST", "/api/v1/keys/store", &body).0, 200);
    let revision = open(address, &provider, false).1["revision"].clone();
    let delete = |revision: &Value| {
        let body = json!({"ticket": ticket, "revision": revision}).to_string();
        send(address, "POST", "/api/v1/keys/delete", &body).0
    };
    // Only what the client has seen. The answer can get lost.
    assert_eq!(delete(&Value::Null), 409);
    assert_eq!([delete(&revision), delete(&revision)], [200, 200]);
    assert_eq!(open(address, &provider, false).1["account"], Value::Null);
}

#[test]
fn devices_do_not_overwrite_each_other() {
    let provider = IdentityProvider::start();
    provider.set_user("1", "ada@example.org");
    let operator = Operator::new();
    let process = operator.serve(&provider.issuer, &[]);
    let address = &process.address;
    let store = |ticket: &Value, account: Value, replaces: &Value| {
        let body = json!({"ticket": ticket, "account": account, "replaces": replaces});
        let path = "/api/v1/keys/store";
        let (status, answer) = send(address, "POST", path, &body.to_string());
        let answer: Value = serde_json::from_str(&answer).unwrap();
        (status, answer["revision"].clone())
    };
    let keys = |password: &str, logins: usize| {
        let mut keys = account("ada@example.org", logins);
        keys["logins"][0]["password"] = password.into();
        keys
    };

    // Both see that there is nothing.
    let (first, second) = (
        open(address, &provider, true).1["ticket"].clone(),
        open(address, &provider, true).1["ticket"].clone(),
    );
    let (status, revision) = store(&first, keys("one", 1), &Value::Null);
    assert_eq!(status, 200);
    assert_eq!(store(&second, keys("two", 1), &Value::Null).0, 409);
    // The same again changes nothing.
    let repeated = store(&first, keys("one", 1), &Value::Null);
    assert_eq!(repeated, (200, revision.clone()));

    // The first one starts to replace the keys. Nobody gets in between, also
    // not with the newest revision.
    let (status, changing) = store(&first, keys("new", 2), &revision);
    assert_eq!(status, 200);
    let (_, seen) = open(address, &provider, true);
    assert_eq!(seen["revision"], changing);
    assert_eq!(seen["account"]["logins"][0]["password"], "new");
    let other = &seen["ticket"];
    assert_eq!(store(other, keys("other", 2), &changing).0, 409);
    let body = json!({"ticket": other, "revision": changing}).to_string();
    assert_eq!(send(address, "POST", "/api/v1/keys/delete", &body).0, 409);
    let (status, revision) = store(&first, keys("new", 1), &changing);
    assert_eq!(status, 200);
    assert_eq!(store(other, keys("other", 2), &revision).0, 200);

    // Only some logins at a time can change something.
    let tickets: Vec<Value> = (0..5)
        .map(|_| open(address, &provider, true).1["ticket"].clone())
        .collect();
    let status = |ticket: &Value| store(ticket, keys("x", 1), &Value::Null).0;
    assert_eq!(status(&first), 401);
    assert_eq!(status(&tickets[0]), 409);
}

#[test]
fn clients_have_a_limit() {
    let operator = Operator::new();
    // Nobody answers there.
    let process = operator.serve("http://127.0.0.1:1", &[]);
    let body = json!({"id_token": "x.x.x", "public_key": ""}).to_string();
    let status = || send(&process.address, "POST", "/api/v1/keys/open", &body).0;
    let first = status();
    assert!([401, 500].contains(&first), "{first}");
    assert!((0..60).any(|_| status() == 429));
}
