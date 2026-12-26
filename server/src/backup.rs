//! Encrypted backups. The server only knows the public key. Because anyone can
//! encrypt with it, the server also signs them.

use std::cmp::Reverse;
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use ed25519_dalek::SigningKey;
use rusqlite::{Connection, Transaction};
use sha2::{Digest, Sha256};
use vault_crypto::opaque::Server as Opaque;
use vault_protocol as api;
use vault_state::cbor::{Value, record};
use vault_state::{Hash, Kind, Signed};

use crate::app::now;
use crate::{Database, Error, accounts, db, organizations, vaults};

const PREFIX: &str = "vault-";
const SUFFIX: &str = ".db.age";
const DAY: i64 = 24 * 60 * 60;

fn other(error: impl std::fmt::Display) -> Error {
    Error::Internal(error.to_string())
}

/// The key that a server signs its backups with. It is part of the database, so
/// a restored server goes on with the same one.
pub(crate) struct Signer(SigningKey);

impl Signer {
    pub fn load(connection: &Connection) -> Result<Self, Error> {
        let key = db::meta(connection, "backup_key")?;
        let key = key.try_into().map_err(|_| other("invalid backup key"))?;
        Ok(Signer(SigningKey::from_bytes(&key)))
    }

    pub fn fingerprint(&self) -> api::Hash {
        vault_state::fingerprint(&self.0.verifying_key().to_bytes()).into()
    }

    fn sign(&self, time: i64, file: Hash) -> Vec<u8> {
        let fields = [
            Value::Uint(1),
            Value::Uint(time as u64),
            Value::Bytes(file.to_vec()),
        ];
        Signed::sign(Kind::Backup, record(fields).encode(), &self.0).encode()
    }
}

/// What a backup needs before anyone believes it.
#[derive(Debug, Clone, Copy)]
pub enum Trust {
    /// The signature of this server.
    Signer(api::Hash),
    /// Nothing, for backups from before there were signatures, or if nobody has
    /// noted the signer.
    Anyone,
}

/// Checks who has made a backup, and that it has the name it got then.
/// Otherwise an old one could take the place of a newer one.
fn check_signature(backup: &Path, trust: &Trust) -> Result<(), Error> {
    let Trust::Signer(expected) = trust else {
        return Ok(());
    };
    let signature = signature_path(backup);
    let signature = fs::read(&signature)
        .map_err(|e| other(format!("{} cannot be read: {e}", signature.display())))?;
    let signed = Signed::decode(&signature)?;
    let (payload, signer) = signed.verify(Kind::Backup)?;
    if signer != expected.0 {
        return Err(other("another server has signed this backup"));
    }
    let [version, time, file] = Value::decode(payload)?.fields()?;
    if version.uint()? != 1 || file.fixed::<32>()? != file_hash(backup)? {
        return Err(other("the signature belongs to another file"));
    }
    let time = time.uint()?;
    if stored_time(backup).map(i64::cast_unsigned) != Some(time) {
        let name = format!("{PREFIX}{time}{SUFFIX}");
        return Err(other(format!("this backup was created as {name}")));
    }
    Ok(())
}

/// Writes a consistent copy of the database.
pub(crate) fn snapshot(database: &Database, path: &Path) -> Result<(), Error> {
    db::create_private(path)?;
    let path = path.to_str().ok_or_else(|| other("path is not UTF-8"))?;
    database.0.execute("VACUUM INTO ?1", [path])?;
    Ok(())
}

/// Checks that a snapshot is complete and can be used.
fn check(path: &Path) -> Result<(), Error> {
    let mut connection = db::open_untrusted(path)?;
    let integrity: String =
        connection.pragma_query_value(None, "integrity_check", |row| row.get(0))?;
    if integrity != "ok" {
        return Err(other(format!("integrity check failed: {integrity}")));
    }
    let violations: i64 =
        connection.query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |row| {
            row.get(0)
        })?;
    if violations != 0 {
        return Err(other("backup contains dangling references"));
    }
    Opaque::from_bytes(&db::meta(&connection, "opaque")?)?;
    db::check_schema(&connection)?;
    // Only a try, nothing is changed.
    let tx = connection.transaction()?;
    if db::is_current(&tx)? {
        for problem in rebuild(&tx)? {
            tracing::error!("this would not be restored: {problem}");
        }
    }
    Ok(())
}

/// Verifies everything that is signed, and derives from it who has access to
/// what. Whoever made the backup could have written anything into these tables.
///
/// Returns what cannot be verified. Accounts are blocked then, and the rest is
/// left out, so that nobody can prevent that everything else is restored.
/// Clients upload what is missing again.
fn rebuild(tx: &Transaction) -> Result<Vec<String>, Error> {
    let mut problems = accounts::verify_all(tx)?;
    problems.extend(organizations::rebuild_members(tx)?);
    problems.extend(vaults::rebuild_members(tx)?);
    Ok(problems)
}

/// Turns the error of a single entry into a problem. Errors of the database
/// concern everything.
pub(crate) fn problem(
    result: Result<(), Error>,
    kind: &str,
    id: &[u8],
) -> Result<Option<String>, Error> {
    match result {
        Ok(()) => Ok(None),
        Err(Error::Database(error)) => Err(error.into()),
        Err(error) => {
            let id: String = id.iter().map(|byte| format!("{byte:02x}")).collect();
            Ok(Some(format!("{kind} {id}: {error}")))
        }
    }
}

/// Tests a snapshot and encrypts it into `directory`.
pub(crate) fn create(
    snapshot: impl FnOnce(&Path) -> Result<(), Error>,
    directory: &Path,
    recipient: &str,
    signer: &Signer,
    now: i64,
) -> Result<PathBuf, Error> {
    let recipient = age::pq::Recipient::from_str(recipient).map_err(other)?;
    fs::create_dir_all(directory)?;
    let plain = directory.join("snapshot.tmp");
    let encrypted = directory.join("backup.tmp");
    let target = directory.join(format!("{PREFIX}{now}{SUFFIX}"));
    let _ = fs::remove_file(&plain);
    let result = (|| {
        snapshot(&plain)?;
        // Better a backup that needs a closer look than none.
        let checked = check(&plain);
        let recipients = std::iter::once(&recipient as &dyn age::Recipient);
        let mut writer = age::Encryptor::with_recipients(recipients)
            .map_err(other)?
            .wrap_output(File::create(&encrypted)?)?;
        io::copy(&mut File::open(&plain)?, &mut writer)?;
        writer.finish()?.sync_all()?;
        fs::write(checksum_path(&target), checksum(&encrypted)?)?;
        let signature = signer.sign(now, file_hash(&encrypted)?);
        fs::write(signature_path(&target), signature)?;
        fs::rename(&encrypted, &target)?;
        let describe = |e| other(format!("{} cannot be restored: {e}", target.display()));
        checked.map_err(describe)?;
        Ok(target)
    })();
    let _ = fs::remove_file(&plain);
    let _ = fs::remove_file(&encrypted);
    result
}

fn checksum_path(backup: &Path) -> PathBuf {
    backup.with_extension("age.sha256")
}

fn signature_path(backup: &Path) -> PathBuf {
    backup.with_extension("age.sig")
}

fn checksum(path: &Path) -> Result<String, Error> {
    let digest = file_hash(path)?;
    Ok(digest.iter().map(|b| format!("{b:02x}")).collect())
}

fn file_hash(path: &Path) -> Result<Hash, Error> {
    let mut hasher = Sha256::new();
    let mut file = File::open(path)?;
    let mut buffer = vec![0; 1 << 16];
    loop {
        let n = file.read(&mut buffer)?;
        match buffer.get(..n) {
            Some(chunk) if !chunk.is_empty() => hasher.update(chunk),
            _ => break,
        }
    }
    Ok(hasher.finalize().into())
}

/// Reads a backup back and compares it with the checksum from its creation.
pub fn check_stored(backup: &Path) -> Result<(), Error> {
    if fs::read_to_string(checksum_path(backup))?.trim() == checksum(backup)? {
        Ok(())
    } else {
        Err(other(format!("{} is damaged", backup.display())))
    }
}

/// When a backup was created, according to its name.
fn stored_time(backup: &Path) -> Option<i64> {
    let name = backup.file_name()?.to_str()?;
    let time = name.strip_prefix(PREFIX)?.strip_suffix(SUFFIX)?;
    time.parse().ok()
}

/// Backups with their creation time, newest first.
pub fn list(directory: &Path) -> Result<Vec<(i64, PathBuf)>, Error> {
    let mut backups = Vec::new();
    for entry in fs::read_dir(directory)? {
        let path = entry?.path();
        if let Some(time) = stored_time(&path) {
            backups.push((time, path));
        }
    }
    backups.sort_by_key(|(time, _)| Reverse(*time));
    Ok(backups)
}

/// Reads all backups back. Keeps the newest one of each of the last 7 days, 4
/// weeks and 12 months that have one, and removes the rest. A month has 30 days
/// here.
///
/// Files that are damaged, or that claim to be from the future, neither count
/// nor get removed. Otherwise they could take the place of good ones.
pub fn prune(directory: &Path) -> Result<(), Error> {
    let mut problems = Vec::new();
    let mut backups = list(directory)?;
    backups.retain(|(time, path)| {
        let checked = if *time > now() + DAY {
            Err(other(format!("{} is from the future", path.display())))
        } else {
            check_stored(path)
        };
        checked.map_err(|e| problems.push(e.to_string())).is_ok()
    });
    let mut keep = HashSet::new();
    for (period, count) in [(DAY, 7), (7 * DAY, 4), (30 * DAY, 12)] {
        let mut periods = Vec::new();
        for (time, path) in &backups {
            let index = time.div_euclid(period);
            if periods.len() < count && periods.last() != Some(&index) {
                periods.push(index);
                keep.insert(path);
            }
        }
    }
    for (_, path) in &backups {
        if !keep.contains(path) {
            fs::remove_file(path)?;
            let _ = fs::remove_file(checksum_path(path));
            let _ = fs::remove_file(signature_path(path));
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(other(problems.join(", ")))
    }
}

/// Decrypts a backup and checks its contents.
pub fn decrypt(
    backup: &Path,
    identity_file: &Path,
    trust: &Trust,
    target: &Path,
) -> Result<(), Error> {
    check_signature(backup, trust)?;
    let text = fs::read_to_string(identity_file)?;
    let identity = text
        .lines()
        .map(str::trim)
        .find(|line| line.starts_with("AGE-SECRET-KEY-PQ-"))
        .ok_or_else(|| other("no post-quantum age identity found"))?;
    let identity = age::pq::Identity::from_str(identity).map_err(other)?;
    let mut reader = age::Decryptor::new(File::open(backup)?)
        .map_err(other)?
        .decrypt(std::iter::once(&identity as &dyn age::Identity))
        .map_err(other)?;
    let mut file = File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(target)?;
    io::copy(&mut reader, &mut file)?;
    file.sync_all()?;
    // Before anything in it runs. Anyone can encrypt a file for this key.
    db::check_schema(&db::open_untrusted(target)?)?;
    check(target)
}

/// Puts a decrypted backup in place. All accounts have to be reconciled by
/// one of their devices before anyone can log in again.
pub fn restore(
    backup: &Path,
    identity_file: &Path,
    trust: &Trust,
    database: &Path,
) -> Result<(), Error> {
    // SQLite would apply what is left of an old database to the new one.
    for suffix in ["", "-wal", "-shm"] {
        let mut path = database.as_os_str().to_owned();
        path.push(suffix);
        if Path::new(&path).exists() {
            return Err(other(format!("{} exists", Path::new(&path).display())));
        }
    }
    let temporary = database.with_extension("restore");
    let result = (|| {
        decrypt(backup, identity_file, trust, &temporary)?;
        let mut restored = Database::open(&temporary)?;
        let tx = restored.0.transaction()?;
        for problem in rebuild(&tx)? {
            tracing::error!("not restored: {problem}");
        }
        tx.commit()?;
        restored.0.execute_batch(
            "UPDATE users SET status = 'pending' WHERE status = 'active';
             DELETE FROM sessions;
             -- What was refused or replaced after the backup must not be valid
             -- again. Contacts have to ask again, and people have to log in at
             -- their identity provider.
             UPDATE emergency SET requested_at = NULL;
             UPDATE orgs SET provisioning_token = NULL;
             DELETE FROM org_logins;
             DELETE FROM org_requests;
             DELETE FROM org_invites;
             DELETE FROM invites;
             DELETE FROM push_queue;",
        )?;
        db::set_restored(&restored.0)?;
        // Leaves a single file that can be moved.
        restored.0.pragma_update(None, "journal_mode", "DELETE")?;
        drop(restored);
        fs::rename(&temporary, database)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn backups_name_who_made_them() {
        let directory = tempfile::tempdir().unwrap();
        let path = |time: i64| directory.path().join(format!("{PREFIX}{time}{SUFFIX}"));
        let signer = |key: u8| Signer(SigningKey::from_bytes(&[key; 32]));
        let trust = Trust::Signer(signer(1).fingerprint());
        fs::write(path(1), "contents").unwrap();
        check_signature(&path(1), &Trust::Anyone).unwrap();
        assert!(check_signature(&path(1), &trust).is_err());

        let sign = |key: u8, time: i64, file: i64| {
            let signature = signer(key).sign(time, file_hash(&path(file)).unwrap());
            fs::write(signature_path(&path(file)), signature).unwrap();
        };
        sign(1, 1, 1);
        check_signature(&path(1), &trust).unwrap();
        // An old one with a new name.
        fs::write(path(2), "contents").unwrap();
        fs::copy(signature_path(&path(1)), signature_path(&path(2))).unwrap();
        let error = check_signature(&path(2), &trust).unwrap_err();
        assert!(error.to_string().contains("vault-1.db.age"), "{error}");
        fs::write(path(1), "changed").unwrap();
        assert!(check_signature(&path(1), &trust).is_err());
        sign(2, 1, 1);
        assert!(check_signature(&path(1), &trust).is_err());
    }

    fn store(directory: &Path, time: i64) -> PathBuf {
        let path = directory.join(format!("{PREFIX}{time}{SUFFIX}"));
        fs::write(&path, "").unwrap();
        fs::write(checksum_path(&path), checksum(&path).unwrap()).unwrap();
        path
    }

    #[test]
    fn bad_files_do_not_take_the_place_of_good_ones() {
        let directory = tempfile::tempdir().unwrap();
        let directory = directory.path();
        let start = 20_000 * DAY;
        let good: Vec<_> = (0..5)
            .map(|day| store(directory, start + day * DAY))
            .collect();
        for day in 0..100 {
            store(directory, now() + (2 + day) * DAY);
        }
        // Later on the same day.
        let damaged = store(directory, start + 4 * DAY + 60);
        fs::write(&damaged, "x").unwrap();
        let error = prune(directory).unwrap_err().to_string();
        assert!(error.contains("future") && error.contains("damaged"));
        assert!(good.iter().all(|path| path.exists()));
        assert!(damaged.exists());
    }

    #[test]
    fn pruning_keeps_daily_weekly_and_monthly_backups() {
        let directory = tempfile::tempdir().unwrap();
        let start = 20_000 * DAY;
        for day in 0..400 {
            store(directory.path(), start + day * DAY);
        }
        prune(directory.path()).unwrap();
        let days: Vec<i64> = list(directory.path())
            .unwrap()
            .iter()
            .map(|(time, _)| (time - start) / DAY)
            .collect();
        assert!(days.starts_with(&[399, 398, 397, 396, 395, 394, 393]));
        assert!((18..=23).contains(&days.len()), "{days:?}");
        assert!(days.last().is_some_and(|day| *day < 100));
    }
}
