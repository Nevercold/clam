#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod process;

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use process::{Process, run, send};
use tempfile::TempDir;

fn server(data: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_vault-server"));
    command.arg("--data").arg(data);
    command
}

/// Creates a key for backups. Returns the public part and a file with the
/// private one.
fn backup_key(directory: &TempDir) -> (String, PathBuf) {
    let identity = age::pq::Identity::generate();
    let file = directory.path().join("identity.txt");
    let text = age::secrecy::ExposeSecret::expose_secret(&identity.to_string()).to_owned();
    std::fs::write(&file, text).unwrap();
    (identity.to_public().to_string(), file)
}

#[test]
fn backups_can_be_verified_and_restored() {
    let directory = TempDir::new().unwrap();
    let (recipient, identity) = backup_key(&directory);
    let data = directory.path().join("data");
    let backups = directory.path().join("backups");

    let (success, code) = run(server(&data).arg("invite"));
    assert!(success && code.trim().len() > 20, "{code}");

    let (success, output) = run(server(&data)
        .arg("backup")
        .env("VAULT_BACKUP_DIR", &backups));
    assert!(!success && output.contains("no backup recipient"));
    let (success, output) = run(server(&data)
        .arg("backup")
        .env("VAULT_BACKUP_DIR", &backups)
        .env("VAULT_BACKUP_RECIPIENT", recipient));
    assert!(success, "{output}");
    let backup = PathBuf::from(output.trim());

    let (success, signer) = run(server(&data).arg("signer"));
    assert!(success, "{signer}");
    let signed_by = |command: &str, data: &Path, identity: &Path, signer: &str| {
        run(server(data)
            .arg(command)
            .arg(&backup)
            .arg("--identity")
            .arg(identity)
            .args(["--signer", signer.trim()]))
    };
    let stored =
        |command: &str, data: &Path, identity: &Path| signed_by(command, data, identity, &signer);
    // Anyone could have made it for this key.
    let other_data = directory.path().join("other");
    let (_, other_signer) = run(server(&other_data).arg("signer"));
    let (success, output) = signed_by("verify", &data, &identity, &other_signer);
    assert!(!success && output.contains("another server"), "{output}");
    // Some of them look like an option.
    let dashed = format!("-1{}", "A".repeat(41));
    let (success, output) = signed_by("verify", &data, &identity, &dashed);
    assert!(!success && output.contains("another server"), "{output}");
    let mut without = server(&data);
    without.arg("verify").arg(&backup).arg("--identity");
    assert!(!run(without.arg(&identity)).0);
    let (success, output) = run(without.arg("--unsigned"));
    assert!(!success && output.contains("is signed"), "{output}");
    let signature = backup.with_extension("age.sig");
    let moved = directory.path().join("signature");
    std::fs::rename(&signature, &moved).unwrap();
    assert!(run(&mut without).0);
    std::fs::rename(&moved, &signature).unwrap();
    let (success, output) = stored("verify", &data, &identity);
    assert!(success && output.contains("can be restored"), "{output}");
    let (_, other_identity) = backup_key(&TempDir::new().unwrap());
    assert!(!stored("verify", &data, &other_identity).0);
    // Nothing decrypted is left behind.
    assert_eq!(std::fs::read_dir(&backups).unwrap().count(), 3);

    let (success, output) = stored("restore", &data, &identity);
    assert!(!success && output.contains("exists"), "{output}");
    let new = directory.path().join("new");
    let (success, output) = stored("restore", &new, &identity);
    assert!(success && output.contains("Restored"), "{output}");
    let (_, new_signer) = run(server(&new).arg("signer"));
    assert!(new_signer != signer && output.contains(new_signer.trim()));
    let (success, output) = run(server(&new).args(["release", "ada@example.org"]));
    assert!(!success && output.contains("no locked account"), "{output}");
    let (success, output) = run(server(&new).args(["release", "ada@example.org", "x"]));
    assert!(!success && output.contains("not the code"), "{output}");
    let code = "0123-4567-89ab-cdef-0123-4567-89ab-cdef";
    let release = ["release", "ada@example.org", code];
    let (success, output) = run(server(&new).args(release));
    assert!(!success && output.contains("no locked account"), "{output}");
}

#[test]
fn the_server_runs_until_it_is_stopped() {
    let directory = TempDir::new().unwrap();
    let (recipient, _) = backup_key(&directory);
    let backups = directory.path().join("backups");
    let data = directory.path().join("data");
    let process = Process::start(
        server(&data)
            .args(["serve", "--listen", "127.0.0.1:0", "--backup-recipient"])
            .arg(recipient)
            .arg("--backup-dir")
            .arg(&backups),
    );
    let address = process.address.clone();
    let health = |address: &str| run(server(&data).args(["health", "--listen", address])).0;
    assert!(health(&address));
    let (status, info) = send(&address, "GET", "/api/info", "");
    assert_eq!(status, 200);
    // New servers are not open to everyone.
    assert!(info.contains(r#""registration":"invite""#), "{info}");

    let is_there = || {
        std::fs::read_dir(&backups).is_ok_and(|files| {
            let mut names = files.map(|file| file.unwrap().file_name());
            names.any(|name| name.to_str().unwrap().ends_with(".db.age"))
        })
    };
    for _ in 0..100 {
        if is_there() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(is_there());
    let log = process.stop();
    assert!(!log.contains("ERROR"), "{log}");
    assert!(!health(&address));
}

#[test]
fn registration_can_be_limited() {
    for mode in ["open", "organizations", "closed"] {
        let data = TempDir::new().unwrap();
        let process = Process::start(
            server(data.path())
                .args(["serve", "--listen", "127.0.0.1:0"])
                .env("VAULT_REGISTRATION", mode),
        );
        let (_, info) = send(&process.address, "GET", "/api/info", "");
        assert!(info.contains(&format!(r#""registration":"{mode}""#)));
        assert!(process.stop().contains("backups are disabled"));
    }
}

#[test]
fn something_else_is_not_a_healthy_server() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let other = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream.read_exact(&mut [0; 20]).unwrap();
        stream.write_all(b"HTTP/1.0 500 Oops\r\n\r\n").unwrap();
    });
    let data = TempDir::new().unwrap();
    let (success, _) = run(server(data.path()).args(["health", "--listen", &address]));
    assert!(!success);
    other.join().unwrap();
}
