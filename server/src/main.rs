use std::fs::DirBuilder;
use std::io::{IsTerminal, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{Args, Parser, Subcommand, ValueEnum};
use vault_http::{Network, Proxies};
use vault_protocol::{Hash, RegistrationMode};
use vault_server::backup::Trust;
use vault_server::{App, Config, Database, Error, backup, serve};

const MAX_MAINTENANCE: Duration = Duration::from_secs(20 * 60 * 60);

#[derive(Parser)]
#[command(version, about = "Server for encrypted vaults")]
struct Arguments {
    /// Directory for the database.
    #[arg(long, env = "VAULT_DATA", default_value = "data")]
    data: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the server. TLS is expected to be handled by a reverse proxy.
    Serve(ServeArguments),
    /// Check whether the server on this machine is running.
    Health {
        #[arg(long, env = "VAULT_LISTEN", default_value = "127.0.0.1:8080")]
        listen: SocketAddr,
    },
    /// Create a code for one registration, valid for seven days.
    Invite,
    /// Create a backup now.
    Backup(BackupArguments),
    /// Print who signs the backups. Keep it together with the private age key.
    Signer,
    /// Decrypt a backup and check that it can be restored.
    Verify(StoredBackup),
    /// Restore a backup into an empty data directory.
    Restore(StoredBackup),
    /// Allow logins for an account again after a restore. Verify the person
    /// first.
    Release {
        email: String,
        /// The code that the app shows on the device to trust. Leave it out if
        /// the person has no device left.
        device: Option<String>,
    },
}

/// The relay of the published app.
const PUSH_RELAY: &str = "https://vault-push.wltr.digital";

#[derive(Args)]
struct ServeArguments {
    #[arg(long, env = "VAULT_LISTEN", default_value = "127.0.0.1:8080")]
    listen: SocketAddr,
    #[arg(long, env = "VAULT_REGISTRATION", default_value = "invite")]
    registration: Registration,
    /// Read client addresses from X-Forwarded-For.
    #[arg(long, env = "VAULT_BEHIND_PROXY")]
    behind_proxy: bool,
    /// Networks of the proxies, separated by commas. Without them, one proxy on
    /// this machine or in a private network is expected.
    #[arg(long, env = "VAULT_TRUSTED_PROXIES", value_delimiter = ',')]
    trusted_proxies: Vec<Network>,
    /// MiB each account can store, or 0 for no limit.
    #[arg(long, env = "VAULT_STORAGE_LIMIT", default_value_t = 2048)]
    storage_limit: u64,
    /// Addresses of the identity providers that organizations may use,
    /// separated by commas.
    #[arg(long, env = "VAULT_SSO_ISSUERS", value_delimiter = ',')]
    sso_issuers: Vec<String>,
    /// Address of the relay for notifications on phones. There are none if it
    /// is empty.
    #[arg(long, env = "VAULT_PUSH_RELAY", default_value = PUSH_RELAY)]
    push_relay: String,
    #[command(flatten)]
    backup: BackupArguments,
}

#[derive(Args)]
struct BackupArguments {
    /// Public age key for backups, from `age-keygen -pq`. Without it, there are
    /// no backups.
    #[arg(long, env = "VAULT_BACKUP_RECIPIENT")]
    backup_recipient: Option<String>,
    #[arg(long, env = "VAULT_BACKUP_DIR", default_value = "backups")]
    backup_dir: PathBuf,
}

#[derive(Args)]
struct StoredBackup {
    backup: PathBuf,
    /// File with the private age key.
    #[arg(long)]
    identity: PathBuf,
    /// Who has to have signed it, from `signer`.
    #[arg(long, required_unless_present = "unsigned", allow_hyphen_values = true)]
    signer: Option<Hash>,
    /// Accept a backup from anyone. Whoever knows the public key could have
    /// made it.
    #[arg(long, conflicts_with = "signer")]
    unsigned: bool,
}

impl StoredBackup {
    fn trust(&self) -> Trust {
        self.signer.map_or(Trust::Anyone, Trust::Signer)
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum Registration {
    Open,
    Invite,
    /// With an invitation of an organization that has an identity provider,
    /// or with a code.
    Organizations,
    Closed,
}

impl From<Registration> for RegistrationMode {
    fn from(registration: Registration) -> Self {
        match registration {
            Registration::Open => RegistrationMode::Open,
            Registration::Invite => RegistrationMode::Invite,
            Registration::Organizations => RegistrationMode::Organizations,
            Registration::Closed => RegistrationMode::Closed,
        }
    }
}

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_ansi(std::io::stderr().is_terminal())
        .with_writer(std::io::stderr)
        .init();
    match run(Arguments::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!("{error}");
            ExitCode::FAILURE
        }
    }
}

fn run(arguments: Arguments) -> Result<(), Error> {
    let data = arguments.data;
    let path = data.join("vault.db");
    let create_directory = || DirBuilder::new().recursive(true).mode(0o700).create(&data);
    let open = || {
        create_directory()?;
        Database::open(&path)
    };
    match arguments.command {
        Command::Serve(arguments) => run_server(open()?, arguments),
        Command::Health { listen } => check_health(listen),
        Command::Invite => {
            println!("{}", open()?.create_invite()?);
            Ok(())
        }
        Command::Backup(arguments) => {
            let config = Config {
                registration: RegistrationMode::Closed,
                proxies: Proxies::None,
                storage_limit: 0,
                sso_issuers: Vec::new(),
                push_relay: None,
            };
            let app = App::new(open()?, config)?;
            println!("{}", back_up(&app, &arguments)?.display());
            Ok(())
        }
        Command::Signer => {
            println!("{}", open()?.backup_signer()?);
            Ok(())
        }
        Command::Verify(stored) => {
            verify(&stored)?;
            println!("The backup can be restored.");
            Ok(())
        }
        Command::Restore(stored) => {
            create_directory()?;
            let signer = backup::restore(&stored.backup, &stored.identity, &stored.trust(), &path)?;
            println!("Restored. Accounts are locked until you release each of them.");
            println!("New backups are signed by {signer}. Note it next to the old one.");
            Ok(())
        }
        Command::Release { email, device } => {
            let is_code = |code: &str| {
                let is_group = |g: &str| g.len() == 4 && g.bytes().all(|b| b.is_ascii_hexdigit());
                code.split('-').count() == 8 && code.split('-').all(is_group)
            };
            if device.as_deref().is_some_and(|code| !is_code(code.trim())) {
                return Err(Error::Internal("this is not the code of a device".into()));
            }
            if !open()?.release(&email, device.as_deref())? {
                return Err(Error::Internal("no locked account with this email".into()));
            }
            println!("Released.");
            Ok(())
        }
    }
}

fn run_server(database: Database, arguments: ServeArguments) -> Result<(), Error> {
    let config = Config {
        registration: arguments.registration.into(),
        proxies: Proxies::new(arguments.behind_proxy, arguments.trusted_proxies),
        storage_limit: arguments.storage_limit.saturating_mul(1024 * 1024),
        sso_issuers: arguments.sso_issuers,
        push_relay: Some(arguments.push_relay).filter(|relay| !relay.is_empty()),
    };
    let app = App::new(database, config)?;
    let runtime = tokio::runtime::Runtime::new()?;
    let result = runtime.block_on(async {
        let listener = tokio::net::TcpListener::bind(arguments.listen).await?;
        tracing::info!("listening on {}", listener.local_addr()?);
        tokio::spawn(maintain(app.clone(), arguments.backup));
        serve(app, listener).await
    });
    runtime.shutdown_timeout(Duration::from_secs(5));
    result
}

fn check_health(listen: SocketAddr) -> Result<(), Error> {
    let timeout = Some(Duration::from_secs(3));
    let mut stream = TcpStream::connect(("127.0.0.1", listen.port()))?;
    stream.set_read_timeout(timeout)?;
    stream.write_all(b"GET /healthz HTTP/1.0\r\nHost: localhost\r\n\r\n")?;
    let mut response = String::new();
    stream.read_to_string(&mut response)?;
    if response.split(' ').nth(1) == Some("200") {
        Ok(())
    } else {
        Err(Error::Internal("the server is not healthy".into()))
    }
}

fn verify(stored: &StoredBackup) -> Result<(), Error> {
    // Next to the backup, because temporary directories may be too small.
    let target = stored
        .backup
        .with_extension(format!("verify-{}", std::process::id()));
    let result = backup::decrypt(&stored.backup, &stored.identity, &stored.trust(), &target);
    let _ = std::fs::remove_file(&target);
    result
}

fn back_up(app: &App, arguments: &BackupArguments) -> Result<PathBuf, Error> {
    let directory: &Path = &arguments.backup_dir;
    let recipient = arguments
        .backup_recipient
        .as_deref()
        .ok_or_else(|| Error::Internal("no backup recipient configured".into()))?;
    let created = app.back_up(directory, recipient);
    // Also if it has failed, so that the others are still checked.
    let pruned = backup::prune(directory, &app.backup_signer());
    if created.is_err()
        && let Err(error) = &pruned
    {
        tracing::error!("{error}");
    }
    let path = created?;
    pruned?;
    Ok(path)
}

/// Cleans up and creates a backup once a day. All stored backups are read
/// back each time.
async fn maintain(app: Arc<App>, arguments: BackupArguments) {
    let arguments = Arc::new(arguments);
    if arguments.backup_recipient.is_none() {
        tracing::warn!("backups are disabled, set VAULT_BACKUP_RECIPIENT to enable them");
    } else {
        tracing::info!("backups are signed by {}", app.backup_signer());
    }
    let mut interval = tokio::time::interval(Duration::from_secs(24 * 60 * 60));
    loop {
        interval.tick().await;
        let (app, arguments) = (app.clone(), arguments.clone());
        let task = tokio::task::spawn_blocking(move || {
            app.clean_up()?;
            if arguments.backup_recipient.is_some() {
                let path = back_up(&app, &arguments)?;
                tracing::info!("created backup {}", path.display());
            }
            Ok::<(), Error>(())
        });
        // Whatever happens to it, there has to be another one tomorrow.
        match tokio::time::timeout(MAX_MAINTENANCE, task).await {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(error))) => tracing::error!("maintenance failed: {error}"),
            Ok(Err(error)) => tracing::error!("maintenance failed: {error}"),
            Err(_) => tracing::error!("maintenance takes too long"),
        }
    }
}
