//! Runs everything that the tests of the apps talk to: a server for everyone, a
//! relay with a push service that accepts all notifications, an identity
//! provider and a key server. All data is gone afterwards.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

#[allow(dead_code)]
#[path = "../tests/identity_provider/mod.rs"]
mod identity_provider;
#[allow(dead_code)]
#[path = "../tests/push_service/mod.rs"]
mod push_service;

use identity_provider::IdentityProvider;
use push_service::PushService;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::runtime::Runtime;
use vault_client::RegistrationMode;

const SERVER: &str = "127.0.0.1:18081";
const RELAY: &str = "127.0.0.1:18070";
const PROVIDER: &str = "127.0.0.1:18082";
const KEY_SERVER: &str = "127.0.0.1:18083";

fn main() {
    let runtime = Runtime::new().unwrap();
    let directory = TempDir::new().unwrap();
    let push_service = PushService::start(&runtime);
    let relay = push_service.start_relay_at(&runtime, RELAY);
    let provider = IdentityProvider::start_at(PROVIDER);

    let config = vault_key_server::Config {
        issuer: provider.issuer.clone(),
        client_id: "vault".into(),
        proxies: Default::default(),
        allow_old_logins: false,
    };
    let key = vault_crypto::StorageKey::generate().unwrap();
    let database = directory.path().join("keys.db");
    let database = vault_key_server::open_database(&database, &key).unwrap();
    let key_server = vault_key_server::App::new(database, key, config);
    let listener = runtime.block_on(TcpListener::bind(KEY_SERVER)).unwrap();
    runtime.spawn(vault_key_server::serve(key_server, listener));

    let config = vault_server::Config {
        registration: RegistrationMode::Open,
        proxies: Default::default(),
        storage_limit: 1 << 30,
        sso_issuers: vec![provider.issuer.clone()],
        push_relay: Some(relay),
    };
    let database = vault_server::Database::open(&directory.path().join("vault.db")).unwrap();
    let server = vault_server::App::new(database, config).unwrap();
    println!("ready, stop with Ctrl+C");
    runtime.block_on(async {
        let listener = TcpListener::bind(SERVER).await.unwrap();
        tokio::select! {
            result = vault_server::serve(server, listener) => result.unwrap(),
            _ = tokio::signal::ctrl_c() => {}
        }
    });
}
