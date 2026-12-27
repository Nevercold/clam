use std::io::{IsTerminal, Write};
use std::net::SocketAddr;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use vault_crypto::StorageKey;
use vault_http::{Network, Proxies};
use vault_key_server::{App, Config, Error, accounts, open_database, remove, serve};
use vault_protocol::Hash;

#[derive(Parser)]
#[command(
    version,
    about = "Keeps the keys of accounts that belong to an organization"
)]
struct Arguments {
    /// Directory for the database.
    #[arg(long, env = "VAULT_KEYS_DATA", default_value = "keys")]
    data: PathBuf,
    /// File with the key for the database, from `new-key`. It cannot be in the
    /// directory of the database. Keep a copy of it in another place than the
    /// backups of the database.
    #[arg(long, env = "VAULT_KEYS_KEY_FILE")]
    key_file: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create a key for the database.
    NewKey,
    /// Run the server. TLS is expected to be handled by a reverse proxy.
    Serve {
        #[arg(long, env = "VAULT_KEYS_LISTEN", default_value = "127.0.0.1:8090")]
        listen: SocketAddr,
        /// Address of the identity provider.
        #[arg(long, env = "VAULT_KEYS_ISSUER")]
        issuer: String,
        /// The app, as the identity provider knows it.
        #[arg(long, env = "VAULT_KEYS_CLIENT_ID")]
        client_id: String,
        /// Read client addresses from X-Forwarded-For.
        #[arg(long, env = "VAULT_KEYS_BEHIND_PROXY")]
        behind_proxy: bool,
        /// Networks of the proxies, separated by commas. Without them, one
        /// proxy on this machine or in a private network is expected.
        #[arg(long, env = "VAULT_KEYS_TRUSTED_PROXIES", value_delimiter = ',')]
        trusted_proxies: Vec<Network>,
        /// Give out keys without asking for the password at the identity
        /// provider again. Only for providers that do not send `auth_time`.
        #[arg(long, env = "VAULT_KEYS_ALLOW_OLD_LOGINS")]
        allow_old_logins: bool,
    },
    /// List the people whose keys are stored.
    List,
    /// Delete the keys of a person. Takes the first column of `list`.
    Remove { subject: String },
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

/// Creates a file that only its owner can read, and never replaces one.
fn create_key(path: &Path) -> Result<(), Error> {
    use std::os::unix::fs::OpenOptionsExt;
    let key = StorageKey::generate()?;
    let mut options = std::fs::OpenOptions::new();
    let mut file = options
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    writeln!(file, "{}", Hash::from(*key.expose()))?;
    Ok(())
}

fn read_key(path: &Path) -> Result<StorageKey, Error> {
    let describe = |e: &dyn std::fmt::Display| Error::Internal(format!("{}: {e}", path.display()));
    let text = std::fs::read_to_string(path).map_err(|e| describe(&e))?;
    let key: Hash = text.trim().parse().map_err(|_| describe(&"not a key"))?;
    Ok(StorageKey::from_bytes(key.0))
}

/// Whoever gets a copy of the database would otherwise have the key as well.
fn require_other_directory(key_file: &Path, data: &Path) -> Result<(), Error> {
    let directory = match key_file.parent() {
        Some(parent) if parent != Path::new("") => parent,
        _ => Path::new("."),
    };
    let data = data.canonicalize()?;
    // The file itself can be a link.
    let file = key_file.canonicalize().ok();
    if directory.canonicalize()?.starts_with(&data) || file.is_some_and(|f| f.starts_with(&data)) {
        return Err(Error::Internal(
            "the key must not be in the directory of the database".into(),
        ));
    }
    Ok(())
}

/// Secrets that a container gets are often readable for everyone in it, so this
/// is no error.
fn warn_about_mode(path: &Path) -> Result<(), Error> {
    if path.metadata()?.permissions().mode() & 0o077 != 0 {
        tracing::warn!("{} is open to other users of this machine", path.display());
    }
    Ok(())
}

fn run(arguments: Arguments) -> Result<(), Error> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&arguments.data)?;
    require_other_directory(&arguments.key_file, &arguments.data)?;
    if let Command::NewKey = arguments.command {
        return create_key(&arguments.key_file);
    }
    let key = read_key(&arguments.key_file)?;
    warn_about_mode(&arguments.key_file)?;
    warn_about_mode(&arguments.data)?;
    let database = open_database(&arguments.data.join("keys.db"), &key)?;
    match arguments.command {
        Command::NewKey => Ok(()),
        Command::Serve {
            listen,
            issuer,
            client_id,
            behind_proxy,
            trusted_proxies,
            allow_old_logins,
        } => {
            let config = Config {
                issuer,
                client_id,
                proxies: Proxies::new(behind_proxy, trusted_proxies),
                allow_old_logins,
            };
            if config.allow_old_logins {
                tracing::warn!(
                    "keys are given out without asking for the password again, \
                     because of VAULT_KEYS_ALLOW_OLD_LOGINS"
                );
            }
            let app = App::new(database, key, config);
            tokio::runtime::Runtime::new()?.block_on(async {
                let listener = tokio::net::TcpListener::bind(listen).await?;
                tracing::info!("listening on {}", listener.local_addr()?);
                serve(app, listener).await
            })
        }
        Command::List => {
            let mut output = std::io::stdout();
            for account in accounts(&database)? {
                let (subject, email) = (account.subject, account.email);
                writeln!(
                    output,
                    "{}\t{}",
                    subject.escape_debug(),
                    email.escape_debug()
                )?;
            }
            Ok(())
        }
        Command::Remove { subject } => {
            if !remove(&database, &subject)? {
                return Err(Error::Internal("there is no such person".into()));
            }
            println!("Removed.");
            Ok(())
        }
    }
}
