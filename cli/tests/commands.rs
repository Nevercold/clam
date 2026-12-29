#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

#[allow(dead_code)]
#[path = "../../core/client/tests/identity_provider/mod.rs"]
mod identity_provider;

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use identity_provider::IdentityProvider;
use tempfile::TempDir;
use tokio::runtime::Runtime;
use vault_client::{Client, Kit, OrgSso, RegistrationMode};
use vault_server::{App, Config, Database};

const PASSWORD: &str = "correct horse battery staple";
const NEW_PASSWORD: &str = "seven purple lamps in winter";

struct Server {
    directory: TempDir,
    runtime: Runtime,
    url: String,
}

impl Server {
    fn start(sso_issuers: Vec<String>) -> Server {
        let directory = tempfile::tempdir().unwrap();
        let config = Config {
            registration: RegistrationMode::Open,
            proxies: Default::default(),
            storage_limit: 0,
            sso_issuers,
            push_relay: None,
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
            runtime,
            url,
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.directory.path().join(name)
    }

    fn account<'a>(&'a self, command: &'a str, email: &'a str) -> [&'a str; 5] {
        [command, "--server", &self.url, "--email", email]
    }
}

struct Vault<'a> {
    directory: &'a Path,
}

impl Vault<'_> {
    fn command(&self, arguments: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_vault"));
        command
            .arg("--stdin")
            .arg("--dir")
            .arg(self.directory)
            .args(arguments);
        command
    }

    /// Returns whether the command succeeded, and its output.
    fn try_run(&self, arguments: &[&str], input: &[&str]) -> (bool, String) {
        let mut child = self
            .command(arguments)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // The program may exit before it has read everything.
        let _ = writeln!(child.stdin.take().unwrap(), "{}", input.join("\n"));
        let output = child.wait_with_output().unwrap();
        let mut text = String::from_utf8(output.stdout).unwrap();
        if !output.status.success() {
            text += &String::from_utf8(output.stderr).unwrap();
        }
        (output.status.success(), text)
    }

    #[track_caller]
    fn run(&self, arguments: &[&str], input: &[&str]) -> String {
        let input = [&[PASSWORD], input].concat();
        let (success, output) = self.try_run(arguments, &input);
        assert!(success, "{output}");
        output
    }

    /// Runs a command that has to fail, and returns the reason.
    #[track_caller]
    fn fail(&self, arguments: &[&str], input: &[&str]) -> String {
        let input = [&[PASSWORD], input].concat();
        let (success, output) = self.try_run(arguments, &input);
        assert!(!success, "{output}");
        output
    }
}

fn line<'a>(output: &'a str, start: &str) -> &'a str {
    let mut lines = output.lines();
    lines.find_map(|l| l.strip_prefix(start)).unwrap().trim()
}

#[test]
fn output_that_nobody_reads() {
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let output = Command::new(env!("CARGO_BIN_EXE_vault"))
        .arg("generate")
        .stdout(writer)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stderr.is_empty(), "{output:?}");
}

/// Without `--stdin`, passwords are read from the terminal.
#[test]
fn passwords_are_repeated_on_a_terminal() {
    let directory = tempfile::tempdir().unwrap();
    let program = env!("CARGO_BIN_EXE_vault");
    let path = directory.path().to_str().unwrap();
    let account = "register --server http://127.0.0.1:1 --email ada@example.org";
    let shell = format!("'{program}' --dir '{path}' {account}");
    // Gives the program a terminal of its own.
    let mut script = Command::new("script");
    if cfg!(target_os = "macos") {
        script.args(["-q", "/dev/null", "sh", "-c", &shell]);
    } else {
        script.args(["-qec", &shell, "/dev/null"]);
    }
    let mut child = script
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    writeln!(input, "{PASSWORD}\n{NEW_PASSWORD}").unwrap();
    let output = child.wait_with_output().unwrap();
    drop(input);
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("New master password: "), "{text}");
    assert!(text.contains("the inputs differ"), "{text}");
    assert!(!directory.path().join("account.json").exists());
}

#[test]
fn everyday_use() {
    let server = Server::start(Vec::new());
    let (directory, url) = (&server.directory, server.url.clone());
    let first = Vault {
        directory: &directory.path().join("first"),
    };
    let account = ["--server", &url, "--email", "ada@example.org"];
    let (success, output) = first.try_run(&["list"], &[]);
    assert!(!success && output.contains("no account"), "{output}");

    let kit = first.run(&[&["register"], &account[..]].concat(), &["y"]);
    let secret_key = line(&kit, "Secret Key:");
    let recovery_key = line(&kit, "Recovery key:");

    first.run(
        &[
            "add",
            "Mail",
            "--username",
            "ada",
            "--url",
            "https://mail.example.org",
        ],
        &["hunter2"],
    );
    first.run(&["set", "mail", "totp"], &["GEZDGNBVGY3TQOJQ"]);
    let code = first.run(&["code", "Mail"], &[]);
    assert_eq!(code.trim().len(), 6, "{code}");
    let shown = first.run(&["show", "Mail"], &[]);
    assert!(shown.contains("username: ada") && !shown.contains("hunter2"));

    let second = Vault {
        directory: &directory.path().join("second"),
    };
    let sign_in = [&["sign-in"], &account[..]].concat();
    let (success, output) = second.try_run(&sign_in, &[secret_key, PASSWORD]);
    assert!(success, "{output}");
    let password = second.run(&["show", "mail", "--field", "password"], &[]);
    assert_eq!(password.trim(), "hunter2");
    assert!(second.run(&["status"], &[]).contains("this one"));

    second.run(&["delete", "Mail"], &[]);
    assert!(!first.run(&["list"], &[]).contains("Mail"));
    first.run(&["restore", "Mail"], &[]);
    assert!(second.run(&["list", "EXAMPLE"], &[]).contains("Mail"));

    let (success, output) = second.try_run(&["confirm", "run"], &[PASSWORD]);
    assert!(!success && output.contains("not the confirmation service"));

    let csv = directory.path().join("import.csv");
    std::fs::write(&csv, "name,password\nBank,x\nShop,y\n").unwrap();
    let csv = csv.to_str().unwrap();
    first.run(&["vault", "create", "Work"], &[]);
    first.run(&["import", csv, "--vault", "work"], &[]);
    let list = second.run(&["list", "--vault", "Work"], &[]);
    assert_eq!(list.lines().count(), 2, "{list}");

    let title = "a\u{1b}]0;x\u{7}\u{1b}[1A\u{202e}\u{9b}b";
    first.run(&["vault", "create", title], &[]);
    first.run(&["add", title, "--username", title], &["x"]);
    first.run(&["set", title, "notes"], &["\u{1b}[2J"]);
    for command in [&["list"][..], &["status"], &["show", title]] {
        let output = first.run(command, &[]);
        assert!(output.contains("\u{fffd}b"), "{output:?}");
        let mut characters = output.chars().filter(|c| *c != '\n');
        assert!(!characters.any(|c| c.is_control() || c == '\u{202e}'));
    }
    first.run(&["delete", title], &[]);

    let export = directory.path().join("export.age");
    let export = export.to_str().unwrap();
    let (success, _) = second.try_run(&["export", export], &[PASSWORD, "short"]);
    assert!(!success && !Path::new(export).exists());
    second.run(&["export", export], &["file password"]);
    let output = second.run(&["--offline", "import", export], &["file password"]);
    assert!(output.contains("Imported 3 items"), "{output}");

    let third = Vault {
        directory: &directory.path().join("third"),
    };
    let recover = [&["recover"], &account[..]].concat();
    let (success, output) = third.try_run(&recover, &[recovery_key, PASSWORD, "y"]);
    assert!(success, "{output}");
    assert!(third.run(&["list"], &[]).contains("Bank"));

    third.run(&["forget"], &["y"]);
    assert!(!third.try_run(&["list"], &[PASSWORD]).0);

    let fourth = Vault {
        directory: &directory.path().join("fourth"),
    };
    let account = ["--server", &url, "--email", "ben@example.org"];
    let register = [&["register"], &account[..]].concat();
    fourth.run(&register, &["y"]);
    assert!(!fourth.try_run(&["delete-account"], &[PASSWORD, "n"]).0);
    fourth.run(&["delete-account"], &["y"]);
    assert!(!fourth.try_run(&["list"], &[PASSWORD]).0);
    fourth.run(&register, &["y"]);
}

#[test]
fn headers_for_a_proxy() {
    let server = Server::start(Vec::new());
    let vault = Vault {
        directory: &server.path("ada"),
    };
    let register = server.account("register", "ada@example.org");
    let with = |header| [&register[..], &["--access-header", header]].concat();
    for header in ["X-Access", "X-Access:", "Host: x"] {
        assert!(vault.fail(&with(header), &["y"]).contains("header"));
    }
    vault.run(&with("X-Access: first value"), &["y"]);
    let stored = || std::fs::read_to_string(vault.directory.join("account.json")).unwrap();
    assert!(stored().contains("first value"));
    vault.run(&["access-header"], &["X-Access: second value"]);
    assert!(stored().contains("second value") && !stored().contains("first value"));
    vault.run(&["access-header"], &[""]);
    assert!(!stored().contains("X-Access"));
}

#[test]
fn passwords_can_be_generated() {
    let generate = |arguments: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_vault"))
            .arg("generate")
            .args(arguments)
            .env_remove("VAULT_DIR")
            .env("HOME", "/nowhere")
            .output()
            .unwrap();
        let text = String::from_utf8(output.stdout).unwrap();
        output.status.success().then(|| text.trim_end().to_owned())
    };
    assert_eq!(generate(&[]).unwrap().len(), 20);
    let digits = generate(&["--length", "30", "--no-letters", "--no-symbols"]).unwrap();
    assert!(digits.len() == 30 && digits.chars().all(|c| c.is_ascii_digit()));
    assert!(
        generate(&["--words", "6"])
            .unwrap()
            .contains(char::is_alphabetic)
    );
    assert_eq!(
        generate(&["--no-letters", "--no-digits", "--no-symbols"]),
        None
    );
}

#[test]
fn items_with_all_kinds_of_fields() {
    let server = Server::start(Vec::new());
    let vault = Vault {
        directory: &server.path("ada"),
    };
    vault.run(&server.account("register", "ada@example.org"), &["y"]);
    let file = server.path("import.json");
    std::fs::write(
        &file,
        r#"{"encrypted": false, "folders": [{"id": "f1", "name": "Work"}], "items": [
            {"folderId": "f1", "type": 1, "name": "Mail", "notes": "one\nurl: two",
             "fields": [{"name": "PIN", "value": "1234", "type": 1}],
             "login": {"username": "ada", "password": "secret",
                "uris": [{"match": null, "uri": "https://mail.example.org"}]}},
            {"type": 3, "name": "Visa", "card": {"number": "4111", "expYear": "2030"}},
            {"type": 99, "name": "From the future"}
        ]}"#,
    )
    .unwrap();
    let output = vault.run(&["import", file.to_str().unwrap()], &[]);
    assert!(output.contains("Imported 2 items") && output.contains("Skipped 1"));

    let shown = vault.run(&["show", "Mail"], &[]);
    for line in [
        "url: https://mail.example.org",
        "tag: Work",
        // Nobody can fake another field with a line break.
        "notes: one",
        "  url: two",
    ] {
        assert!(shown.lines().any(|l| l == line), "{line}: {shown}");
    }
    assert!(!shown.contains("1234") && !shown.contains("secret"));
    let shown = vault.run(&["show", "mail", "--reveal"], &[]);
    assert!(shown.contains("PIN: 1234") && shown.contains("password: secret"));
    assert!(!vault.run(&["show", "Visa"], &[]).contains("4111"));
    assert!(
        vault
            .fail(&["show", "Mail", "--field", "x"], &[])
            .contains("no such field")
    );
    assert!(
        vault
            .fail(&["code", "Mail"], &[])
            .contains("no one-time codes")
    );
    assert!(
        vault
            .fail(&["show", "Bank"], &[])
            .contains("no item called Bank")
    );

    vault.run(&["set", "Mail", "username"], &[""]);
    assert!(!vault.run(&["show", "Mail"], &[]).contains("username"));
    let added = vault.run(&["add", "mail", "--generate"], &[]);
    assert!(added.is_empty());
    assert!(vault.fail(&["show", "Mail"], &[]).contains("several items"));
    let list = vault.run(&["list", "visa"], &[]);
    let id = list.split(' ').next().unwrap();
    assert!(vault.run(&["show", id], &[]).contains("title: Visa"));

    let export = server.path("export.json");
    let export = export.to_str().unwrap();
    assert!(
        vault
            .fail(&["export", "--plain", export], &["n"])
            .contains("cancelled")
    );
    vault.run(&["export", "--plain", export], &["y"]);
    assert!(std::fs::read_to_string(export).unwrap().contains("4111"));
    // Existing files are not replaced.
    vault.fail(&["export", "--plain", export], &["y"]);
    // An answer is missing.
    let (success, output) = vault.try_run(&["set", "Visa", "notes"], &[PASSWORD]);
    assert!(success || output.contains("unexpected end"), "{output}");
}

#[test]
fn sharing_with_a_contact() {
    let server = Server::start(Vec::new());
    let (ada, ben) = (server.path("ada"), server.path("ben"));
    let (ada, ben) = (Vault { directory: &ada }, Vault { directory: &ben });
    ada.run(&server.account("register", "ada@example.org"), &["y"]);
    ben.run(&server.account("register", "ben@example.org"), &["y"]);
    ada.run(&["vault", "create", "Family"], &[]);
    ada.run(&["add", "Router", "--vault", "family"], &["x"]);

    let share = |role| {
        [
            "vault",
            "share",
            "Family",
            "ben@example.org",
            "--role",
            role,
        ]
    };
    assert!(ada.fail(&share("read"), &[]).contains("not been verified"));
    ada.fail(&["contact", "add", "ben@example.org"], &["n"]);
    let output = ada.run(&["contact", "add", "ben@example.org"], &["y"]);
    let theirs = line(&output, "Their fingerprint:");
    assert_eq!(line(&ben.run(&["status"], &[]), "Fingerprint:"), theirs);
    assert!(ada.run(&["contact", "list"], &[]).contains(theirs));
    ada.run(&share("read"), &[]);

    // The invitation is a message, not a part of the output.
    let output = ben
        .command(&["list"])
        .stdin(std::fs::File::open(password_file(&server)).unwrap())
        .output()
        .unwrap();
    let messages = String::from_utf8(output.stderr).unwrap();
    assert!(messages.contains("Someone shares a vault"), "{messages}");
    ben.run(&["contact", "add", "ada@example.org"], &["y"]);
    assert!(ben.run(&["list"], &[]).contains("Router"));
    assert!(ben.run(&["status"], &[]).contains("2 members"));
    ben.fail(&["set", "Router", "notes"], &["x"]);
    for role in ["write", "manage"] {
        ada.run(&share(role), &[]);
        ben.run(&["set", "Router", "notes"], &[role]);
    }

    ada.run(&["vault", "rename", "Family", "Home"], &[]);
    ada.run(&["vault", "unshare", "Home", "Ben@example.org"], &[]);
    ada.fail(&["vault", "unshare", "Home", "eve@example.org"], &[]);
    let status = ben.run(&["status"], &[]);
    assert!(status.contains("no longer on the server"), "{status}");
    ada.fail(&["vault", "delete", "Home"], &["n"]);
    ada.run(&["vault", "delete", "Home"], &["y"]);
    let missing = ada.fail(&["list", "--vault", "Home"], &[]);
    assert!(missing.contains("no vault called Home"));
    for _ in 0..2 {
        ada.run(&["vault", "create", "Twice"], &[]);
    }
    assert!(
        ada.fail(&["list", "--vault", "twice"], &[])
            .contains("several vaults")
    );

    // Contacts learn about a new identity.
    ada.run(&["vault", "create", "Club"], &[]);
    ada.run(
        &[
            "vault",
            "share",
            "Club",
            "ben@example.org",
            "--role",
            "read",
        ],
        &[],
    );
    let output = ben.run(&["replace-identity"], &[NEW_PASSWORD, "y"]);
    assert!(output.contains("Replaced."));
    let output = ada
        .command(&["list"])
        .stdin(std::fs::File::open(password_file(&server)).unwrap())
        .output()
        .unwrap();
    let messages = String::from_utf8(output.stderr).unwrap();
    assert!(messages.contains("has a new fingerprint"), "{messages}");
}

/// Input for commands that only ask for the password.
fn password_file(server: &Server) -> PathBuf {
    let path = server.path("password");
    std::fs::write(&path, format!("{PASSWORD}\n")).unwrap();
    path
}

#[test]
fn keys_can_be_replaced() {
    let server = Server::start(Vec::new());
    let (first, second) = (server.path("first"), server.path("second"));
    let (first, second) = (Vault { directory: &first }, Vault { directory: &second });
    let kit = first.run(&server.account("register", "ada@example.org"), &["y"]);
    let sign_in = server.account("sign-in", "ada@example.org");
    let add_second = |kit: &str, password: &str| {
        let (success, output) = second.try_run(&sign_in, &[line(kit, "Secret Key:"), password]);
        assert!(success, "{output}");
    };
    add_second(&kit, PASSWORD);
    let status = first.run(&["status"], &[]);
    let devices = status.split("Devices").nth(1).unwrap();
    let id = devices
        .lines()
        .find(|l| l.len() > 9 && !l.contains("this one"));
    let id = id.unwrap().trim();

    first.fail(&["remove-device", "zz"], &[]);
    let kit = first.run(&["remove-device", &id[..8]], &["y"]);
    assert!(!second.try_run(&["sync"], &[PASSWORD]).0);
    second.run(&["--offline", "forget"], &["y"]);
    add_second(&kit, PASSWORD);

    let weak = first.fail(&["password"], &["password1234"]);
    assert!(weak.contains("too easy to guess"), "{weak}");
    let output = first.run(&["password"], &[NEW_PASSWORD, "y"]);
    // The Secret Key stays the same.
    assert!(output.contains("Recovery key:") && !output.contains("Secret Key: "));
    assert!(first.fail(&["list"], &[]).contains("wrong password"));
    let (success, output) = first.try_run(&["list"], &[NEW_PASSWORD]);
    assert!(success, "{output}");
}

#[test]
fn changes_wait_for_the_server() {
    let server = Server::start(Vec::new());
    let vault = Vault {
        directory: &server.path("ada"),
    };
    vault.run(&server.account("register", "ada@example.org"), &["y"]);
    vault.run(&["sync"], &[]);
    let Server {
        directory: _directory,
        runtime,
        ..
    } = server;
    runtime.shutdown_background();
    vault.run(&["add", "Mail"], &["x"]);
    assert!(vault.run(&["status"], &[]).contains("unsynced changes"));
    vault.fail(&["sync"], &[]);
}

#[test]
fn a_service_confirms_new_members() {
    let provider = IdentityProvider::start();
    let server = Server::start(vec![provider.issuer.clone()]);
    let register = |name: &str| {
        let email = format!("{name}@example.org");
        let kit = Kit::generate().unwrap();
        Client::register(
            &server.path(name),
            &server.url,
            &email,
            PASSWORD,
            &kit,
            None,
        )
        .unwrap()
    };
    let mut owner = register("ada");
    let id = owner.create_organization("Example").unwrap();
    let sso = OrgSso {
        issuer: provider.issuer.clone(),
        client_id: "vault".into(),
        hours: 1,
        key_server: None,
    };
    owner.set_sso(&id, Some(sso)).unwrap();

    let service = Vault {
        directory: &server.path("service"),
    };
    service.run(&server.account("register", "service@example.org"), &["y"]);
    let link = owner.invite(&id, "Service").unwrap();
    service.run(&["confirm", "join"], &[&link]);
    assert!(
        service
            .fail(&["confirm", "join", "nonsense"], &[])
            .contains("invitation link")
    );
    owner.sync().unwrap();
    let request = owner.organizations()[0].requests[0].clone();
    owner
        .accept_service(&id, &request.invitation_id, &request.fingerprint)
        .unwrap();

    let mut process = service
        .command(&["confirm", "run"])
        .stdin(std::fs::File::open(password_file(&server)).unwrap())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut output = BufReader::new(process.stdout.take().unwrap()).lines();
    let first = output.next().unwrap().unwrap();
    let link = line(&first, "Link for new members:");
    let mut guest = register("ben");
    provider.set_user("1", "ben@example.org");
    let login = guest.start_invitation_login(link).unwrap();
    let token = login.finish(&provider.browse(login.url())).unwrap();
    guest.join_organization(link, Some(token)).unwrap();
    assert_eq!(output.next().unwrap().unwrap(), "Added ben@example.org");
    guest.sync().unwrap();
    assert_eq!(guest.organizations().len(), 1);

    // It ends when nobody needs it anymore.
    owner.sync().unwrap();
    owner
        .remove_organization_member(&id, &request.user_id)
        .unwrap();
    assert!(!process.wait().unwrap().success());
    let mut errors = String::new();
    let mut stream = process.stderr.take().unwrap();
    stream.read_to_string(&mut errors).unwrap();
    assert!(errors.contains("not the confirmation service"), "{errors}");
}
