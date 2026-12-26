#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

#[path = "../../server/tests/process/mod.rs"]
mod process;
#[allow(dead_code)]
#[path = "../../core/client/tests/push_service/mod.rs"]
mod push_service;

use std::process::Command;

use process::{Process, run, send};
use push_service::PushService;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::runtime::Runtime;

fn post(address: &str, path: &str, body: &Value) -> (u16, Value) {
    let path = format!("/api/v1/push/{path}");
    let (status, answer) = send(address, "POST", &path, &body.to_string());
    (status, serde_json::from_str(&answer).unwrap())
}

fn register(address: &str, token: &str) -> String {
    let (status, answer) = post(
        address,
        "register",
        &json!({"token": token, "sandbox": true}),
    );
    assert_eq!(status, 200);
    answer["handle"].as_str().unwrap().to_owned()
}

#[test]
fn only_devices_that_are_gone_are_reported() {
    let runtime = Runtime::new().unwrap();
    let service = PushService::start(&runtime);
    let url = service.start_relay(&runtime);
    let address = url.strip_prefix("http://").unwrap();
    // How the service answers depends on the end of the token.
    let [good, removed, invalid, broken] =
        ["ab12", "dead", "bad0", "fa11"].map(|token| register(address, token));
    let handles = json!({"handles": [good, removed, invalid, broken, "x", "AAAA"]});
    let (status, answer) = post(address, "send", &handles);
    assert_eq!(status, 200);
    assert_eq!(answer["gone"], json!([removed, invalid, "x", "AAAA"]));

    let too_many = json!({"handles": vec!["x"; 101]});
    assert_eq!(post(address, "send", &too_many).0, 400);
    assert_eq!(post(address, "send", &json!({})).0, 400);
    for token in ["", "xyz", &"a".repeat(257)] {
        let request = json!({"token": token, "sandbox": false});
        assert_eq!(post(address, "register", &request).0, 400);
    }
}

#[test]
fn devices_and_clients_have_a_limit() {
    let runtime = Runtime::new().unwrap();
    let service = PushService::start(&runtime);
    let url = service.start_relay(&runtime);
    let address = url.strip_prefix("http://").unwrap();
    let handles = json!({"handles": vec![register(address, "ab12"); 40]});
    assert_eq!(post(address, "send", &handles).0, 200);
    // More on one day would only disturb the person.
    let sent = std::iter::from_fn(|| service.next()).count();
    assert_eq!(sent, 30);

    let invalid = json!({});
    assert!((0..120).any(|_| post(address, "send", &invalid).0 == 429));
}

#[test]
fn an_unreachable_service_is_no_error() {
    let runtime = Runtime::new().unwrap();
    let service = PushService::start(&Runtime::new().unwrap());
    let url = service.start_relay(&runtime);
    let address = url.strip_prefix("http://").unwrap();
    let handles = json!({"handles": [register(address, "ab12")]});
    assert_eq!(post(address, "send", &handles), (200, json!({"gone": []})));
}

#[test]
fn the_relay_runs_until_it_is_stopped() {
    let directory = TempDir::new().unwrap();
    let path = |name: &str| directory.path().join(name);
    let relay = |key: &str| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_vault-relay"));
        command.arg("--key-file").arg(path(key));
        command
    };
    assert!(run(relay("key").arg("new-key")).0);
    assert!(!run(relay("key").arg("new-key")).0);
    std::fs::write(path("damaged"), "x").unwrap();
    std::fs::write(path("apns"), push_service::new_key().1).unwrap();
    let serve = |key: &str, service_key: &str| {
        let mut command = relay(key);
        command
            .args(["serve", "--listen", "127.0.0.1:0", "--apns-key-id", "KEY"])
            .args(["--apns-team-id", "TEAM", "--apns-key-file"])
            .arg(path(service_key));
        command
    };
    for (key, service_key) in [
        ("missing", "apns"),
        ("damaged", "apns"),
        ("key", "missing"),
        ("key", "damaged"),
    ] {
        assert!(!run(&mut serve(key, service_key)).0);
    }

    let first = Process::start(&mut serve("key", "apns"));
    assert_eq!(send(&first.address, "GET", "/healthz", "").0, 200);
    assert!(!register(&first.address, "ab12").is_empty());
    first.stop();
}
