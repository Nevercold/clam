use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use rusqlite::config::DbConfig;
use rusqlite::{Connection, OptionalExtension, Params, Statement, params};
use sha2::{Digest, Sha256};
use vault_crypto::opaque::Server as Opaque;
use vault_protocol as api;

use crate::Error;
use crate::app::{ensure, now, random};
use crate::backup::Signer;

/// Changes the version of an organization with every row that belongs to it. The
/// versions are random, so that they stay different after a restore.
macro_rules! versioned {
    ($($table:literal),*) => {
        concat!($(
            "CREATE TRIGGER ", $table, "_added AFTER INSERT ON ", $table, " BEGIN
                UPDATE orgs SET version = randomblob(16) WHERE id = NEW.org_id;
             END;
             CREATE TRIGGER ", $table, "_changed AFTER UPDATE ON ", $table, " BEGIN
                UPDATE orgs SET version = randomblob(16) WHERE id = NEW.org_id;
             END;
             CREATE TRIGGER ", $table, "_removed AFTER DELETE ON ", $table, " BEGIN
                UPDATE orgs SET version = randomblob(16) WHERE id = OLD.org_id;
             END;
            "
        ),*)
    };
}

/// The same for people, who can be in many organizations.
macro_rules! versioned_users {
    ($($name:literal, $event:literal, $row:literal;)*) => {
        concat!($(
            "CREATE TRIGGER users_", $name, " AFTER ", $event, " BEGIN
                UPDATE orgs SET version = randomblob(16) WHERE id IN (
                    SELECT org_id FROM org_members WHERE user_id = ", $row, ".id
                    UNION SELECT org_id FROM org_invites WHERE requested_by = ", $row, ".id
                    UNION SELECT org_id FROM org_requests r JOIN org_invites i
                        ON i.id = invitation_id WHERE r.user_id = ", $row, ".id
                );
             END;
            "
        ),*)
    };
}

/// How long clients have to bring a restored server up to date, in seconds.
const CATCHING_UP: i64 = 7 * 24 * 60 * 60;

/// Each entry upgrades the schema by one version.
const MIGRATIONS: &[&str] = &[
    "
    CREATE TABLE meta (key TEXT PRIMARY KEY, value BLOB NOT NULL) STRICT;
    CREATE TABLE users (
        id BLOB PRIMARY KEY,
        email TEXT NOT NULL UNIQUE,
        status TEXT NOT NULL,
        fingerprint BLOB NOT NULL,
        level INTEGER NOT NULL,
        password_record BLOB NOT NULL,
        password_wrap BLOB NOT NULL,
        recovery_record BLOB NOT NULL,
        recovery_wrap BLOB NOT NULL,
        identity BLOB NOT NULL,
        key_bundle BLOB NOT NULL
    ) STRICT;
    CREATE TABLE account_states (
        user_id BLOB NOT NULL REFERENCES users (id) ON DELETE CASCADE,
        number INTEGER NOT NULL,
        data BLOB NOT NULL,
        PRIMARY KEY (user_id, number)
    ) STRICT;
    CREATE TABLE sessions (
        token_hash BLOB PRIMARY KEY,
        user_id BLOB NOT NULL REFERENCES users (id) ON DELETE CASCADE,
        device_id BLOB NOT NULL,
        fresh_until INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
    ) STRICT;
    CREATE TABLE invites (code_hash BLOB PRIMARY KEY, expires_at INTEGER NOT NULL) STRICT;
    CREATE TABLE vaults (
        id BLOB PRIMARY KEY,
        genesis BLOB NOT NULL,
        head BLOB NOT NULL,
        manifest BLOB NOT NULL,
        item_list BLOB NOT NULL
    ) STRICT;
    CREATE TABLE headers (
        vault_id BLOB NOT NULL REFERENCES vaults (id) ON DELETE CASCADE,
        hash BLOB NOT NULL,
        payload BLOB NOT NULL,
        PRIMARY KEY (vault_id, hash)
    ) STRICT;
    CREATE TABLE member_lists (
        vault_id BLOB NOT NULL REFERENCES vaults (id) ON DELETE CASCADE,
        number INTEGER NOT NULL,
        data BLOB NOT NULL,
        PRIMARY KEY (vault_id, number)
    ) STRICT;
    CREATE TABLE members (
        vault_id BLOB NOT NULL REFERENCES vaults (id) ON DELETE CASCADE,
        user_id BLOB NOT NULL,
        role INTEGER NOT NULL,
        PRIMARY KEY (vault_id, user_id)
    ) STRICT;
    CREATE INDEX members_by_user ON members (user_id);
    CREATE TABLE grants (
        vault_id BLOB NOT NULL REFERENCES vaults (id) ON DELETE CASCADE,
        user_id BLOB NOT NULL,
        key_epoch INTEGER NOT NULL,
        kind TEXT NOT NULL,
        data BLOB NOT NULL,
        PRIMARY KEY (vault_id, user_id, key_epoch)
    ) STRICT;
    CREATE TABLE blobs (
        vault_id BLOB NOT NULL REFERENCES vaults (id) ON DELETE CASCADE,
        hash BLOB NOT NULL,
        data BLOB NOT NULL,
        released_at INTEGER,
        PRIMARY KEY (vault_id, hash)
    ) STRICT;
",
    "
    CREATE TABLE emergency (
        owner_id BLOB NOT NULL REFERENCES users (id) ON DELETE CASCADE,
        contact_id BLOB NOT NULL REFERENCES users (id) ON DELETE CASCADE,
        days INTEGER NOT NULL,
        data BLOB NOT NULL,
        requested_at INTEGER,
        PRIMARY KEY (owner_id, contact_id)
    ) STRICT;
    CREATE INDEX emergency_by_contact ON emergency (contact_id);
    CREATE TABLE emergency_vaults (
        owner_id BLOB NOT NULL,
        contact_id BLOB NOT NULL,
        vault_id BLOB NOT NULL REFERENCES vaults (id) ON DELETE CASCADE,
        PRIMARY KEY (owner_id, contact_id, vault_id),
        FOREIGN KEY (owner_id, contact_id)
            REFERENCES emergency (owner_id, contact_id) ON DELETE CASCADE
    ) STRICT;
    CREATE INDEX emergency_by_vault ON emergency_vaults (vault_id);
",
    "
    CREATE TABLE orgs (id BLOB PRIMARY KEY, genesis BLOB NOT NULL) STRICT;
    CREATE TABLE org_states (
        org_id BLOB NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
        number INTEGER NOT NULL,
        data BLOB NOT NULL,
        PRIMARY KEY (org_id, number)
    ) STRICT;
    CREATE TABLE org_members (
        org_id BLOB NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
        user_id BLOB NOT NULL,
        role INTEGER NOT NULL,
        PRIMARY KEY (org_id, user_id)
    ) STRICT;
    CREATE INDEX org_members_by_user ON org_members (user_id);
    CREATE TABLE org_approvals (
        org_id BLOB NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
        state BLOB NOT NULL,
        signer BLOB NOT NULL,
        data BLOB NOT NULL,
        PRIMARY KEY (org_id, state, signer)
    ) STRICT;
    CREATE TABLE org_proposals (
        org_id BLOB PRIMARY KEY REFERENCES orgs (id) ON DELETE CASCADE,
        data BLOB NOT NULL
    ) STRICT;
    CREATE TABLE org_invites (
        id BLOB PRIMARY KEY,
        org_id BLOB NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
        created_by BLOB NOT NULL REFERENCES users (id) ON DELETE CASCADE,
        expires_at INTEGER NOT NULL,
        requested_by BLOB REFERENCES users (id) ON DELETE CASCADE,
        code BLOB
    ) STRICT;
    CREATE INDEX org_invites_by_org ON org_invites (org_id, created_by);
    ALTER TABLE vaults ADD COLUMN org_id BLOB REFERENCES orgs (id) ON DELETE CASCADE;
    CREATE INDEX vaults_by_org ON vaults (org_id);
    CREATE TABLE vault_recovery (
        vault_id BLOB PRIMARY KEY REFERENCES vaults (id) ON DELETE CASCADE,
        key_epoch INTEGER NOT NULL,
        data BLOB NOT NULL
    ) STRICT;
",
    "
    ALTER TABLE orgs ADD COLUMN sso_issuer TEXT;
    ALTER TABLE orgs ADD COLUMN provisioning_token BLOB;
    ALTER TABLE org_invites ADD COLUMN id_token TEXT;
    CREATE UNIQUE INDEX orgs_by_token ON orgs (provisioning_token);
    CREATE TABLE org_logins (
        org_id BLOB NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
        user_id BLOB NOT NULL,
        subject TEXT NOT NULL,
        email TEXT,
        user_name TEXT,
        valid_until INTEGER NOT NULL,
        PRIMARY KEY (org_id, user_id),
        UNIQUE (org_id, subject)
    ) STRICT;
    CREATE TABLE org_people (
        id BLOB PRIMARY KEY,
        org_id BLOB NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
        user_name TEXT NOT NULL,
        external_id TEXT,
        active INTEGER NOT NULL,
        UNIQUE (org_id, user_name)
    ) STRICT;
    -- Owners always have access. Otherwise a broken identity provider could
    -- lock everyone out.
    CREATE VIEW org_access AS
        SELECT org_id, user_id, role,
            role < 2 AND EXISTS (
                SELECT 1 FROM org_logins l JOIN org_people p ON p.org_id = l.org_id
                WHERE l.org_id = m.org_id AND l.user_id = m.user_id AND NOT p.active
                    AND (p.user_name IN (l.email, l.user_name) OR p.external_id = l.subject)
            ) AS deactivated,
            role < 2 AND sso_issuer IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM org_logins l
                WHERE l.org_id = m.org_id AND l.user_id = m.user_id
                    AND l.valid_until > unixepoch()
            ) AS login_required
        FROM org_members m JOIN orgs ON orgs.id = org_id;
",
    "
    ALTER TABLE org_invites ADD COLUMN is_open INTEGER NOT NULL DEFAULT 0;
    CREATE TABLE org_requests (
        invitation_id BLOB NOT NULL REFERENCES org_invites (id) ON DELETE CASCADE,
        user_id BLOB NOT NULL REFERENCES users (id) ON DELETE CASCADE,
        code BLOB NOT NULL,
        id_token TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        PRIMARY KEY (invitation_id, user_id)
    ) STRICT;
",
    "
    CREATE TABLE push_handles (
        user_id BLOB NOT NULL REFERENCES users (id) ON DELETE CASCADE,
        device_id BLOB NOT NULL,
        handle TEXT NOT NULL,
        PRIMARY KEY (user_id, device_id)
    ) STRICT;
    CREATE TABLE push_queue (
        user_id BLOB PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
        created_at INTEGER NOT NULL
    ) STRICT;
",
    concat!(
        "
    ALTER TABLE orgs ADD COLUMN version BLOB NOT NULL DEFAULT x'';
    UPDATE orgs SET version = randomblob(16);
    CREATE TRIGGER orgs_changed AFTER UPDATE OF provisioning_token, sso_issuer ON orgs BEGIN
        UPDATE orgs SET version = randomblob(16) WHERE id = NEW.id;
    END;
    CREATE TRIGGER org_requests_added AFTER INSERT ON org_requests BEGIN
        UPDATE orgs SET version = randomblob(16)
        WHERE id = (SELECT org_id FROM org_invites WHERE id = NEW.invitation_id);
    END;
    CREATE TRIGGER org_requests_removed AFTER DELETE ON org_requests BEGIN
        UPDATE orgs SET version = randomblob(16)
        WHERE id = (SELECT org_id FROM org_invites WHERE id = OLD.invitation_id);
    END;
    ",
        versioned!(
            "org_states",
            "org_approvals",
            "org_proposals",
            "org_members",
            "org_logins",
            "org_people",
            "org_invites"
        ),
        versioned_users!(
            "added", "INSERT ON users", "NEW";
            "changed", "UPDATE OF email, key_bundle ON users", "NEW";
            "removed", "DELETE ON users", "OLD";
        ),
    ),
    // Signed lists still name these ids, so nobody may take one over.
    "
    CREATE TABLE deleted_users (id BLOB PRIMARY KEY) STRICT;
",
    // Whether the device has proven that it is the one in the account state.
    "
    ALTER TABLE sessions ADD COLUMN listed INTEGER NOT NULL DEFAULT 1;
",
    // What the user has signed about it, for others who have them in a list.
    "
    ALTER TABLE deleted_users ADD COLUMN statement BLOB;
",
    // Members who use the organization themselves. The states can name anyone.
    "
    CREATE TABLE org_users (
        org_id BLOB NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
        user_id BLOB NOT NULL REFERENCES users (id) ON DELETE CASCADE,
        PRIMARY KEY (org_id, user_id)
    ) STRICT;
    INSERT INTO org_users (org_id, user_id)
        SELECT org_id, user_id FROM org_members JOIN users ON id = user_id;
    ALTER TABLE orgs ADD COLUMN created_by BLOB REFERENCES users (id) ON DELETE SET NULL;
    CREATE INDEX orgs_by_creator ON orgs (created_by);
",
    // The ones from before devices had to prove who they are count as proven.
    "
    DELETE FROM sessions;
",
    "
    CREATE INDEX org_users_by_user ON org_users (user_id);
",
    // Whether someone has created an account with the invitation.
    "
    ALTER TABLE org_invites ADD COLUMN registered INTEGER NOT NULL DEFAULT 0;
",
    // Only those who have shown that they use the organization. The others get
    // back in as soon as their devices ask for the new version.
    "
    DELETE FROM org_users WHERE NOT EXISTS (
        SELECT 1 FROM org_logins l
        WHERE l.org_id = org_users.org_id AND l.user_id = org_users.user_id
    ) AND NOT EXISTS (
        SELECT 1 FROM grants g JOIN vaults ON vaults.id = g.vault_id
        WHERE vaults.org_id = org_users.org_id AND g.user_id = org_users.user_id
            AND g.kind = 'own'
    );
    UPDATE orgs SET version = randomblob(16);
",
    // Organizations and their vaults that someone has deleted for all members.
    "
    CREATE TABLE deleted_shares (id BLOB PRIMARY KEY) STRICT;
",
    // The code of the only device that may bring the account up to date after a
    // restore.
    "
    ALTER TABLE users ADD COLUMN released_device TEXT;
",
];

pub struct Database(pub(crate) Connection);

impl Database {
    /// Opens or creates a database and brings its schema up to date.
    pub fn open(path: &Path) -> Result<Self, Error> {
        create_private(path)?;
        let mut connection = open_untrusted(path)?;
        connection.busy_timeout(std::time::Duration::from_secs(10))?;
        connection.pragma_update(None, "journal_mode", "WAL")?;
        connection.pragma_update(None, "synchronous", "FULL")?;
        connection.pragma_update(None, "foreign_keys", true)?;
        connection.pragma_update(None, "secure_delete", true)?;
        migrate(&mut connection)?;
        Ok(Database(connection))
    }

    /// Who signs the backups of this server.
    pub fn backup_signer(&self) -> Result<vault_protocol::Hash, Error> {
        Ok(Signer::load(&self.0)?.fingerprint())
    }

    /// Creates a code for one registration.
    pub fn create_invite(&self) -> Result<String, Error> {
        let code = vault_protocol::Id::from(random()?).to_string();
        let hash: [u8; 32] = Sha256::digest(&code).into();
        self.0.execute(
            "INSERT INTO invites (code_hash, expires_at) VALUES (?1, ?2)",
            params![hash, now() + 7 * 24 * 60 * 60],
        )?;
        Ok(code)
    }

    /// Unlocks an account after a restore. With the code of a device, nobody
    /// gets in until that device has connected, also if another one was released
    /// before. Returns whether there was an account.
    pub fn release(&self, email: &str, device: Option<&str>) -> Result<bool, Error> {
        let email = email.trim().to_lowercase();
        let Some(code) = device else {
            let changed = self.0.execute(
                "UPDATE users SET status = 'active', released_device = NULL
                 WHERE email = ?1 AND status != 'active'",
                [email],
            )?;
            return Ok(changed == 1);
        };
        let tx = self.0.unchecked_transaction()?;
        let changed = tx.execute(
            "UPDATE users SET status = 'pending', released_device = ?2 WHERE email = ?1",
            [&email, &code.trim().to_lowercase()],
        )?;
        tx.execute(
            "DELETE FROM sessions WHERE user_id IN (SELECT id FROM users WHERE email = ?1)",
            [email],
        )?;
        tx.commit()?;
        Ok(changed == 1)
    }
}

/// Opens a database without letting its schema do more than ordinary queries.
pub(crate) fn open_untrusted(path: &Path) -> Result<Connection, Error> {
    let connection = Connection::open(path)?;
    connection.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
    connection.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)?;
    Ok(connection)
}

/// Answers have no more than this of a list of states. Clients ask for the rest.
const PAGE: usize = 4 << 20;

/// Reads entries until they are a page. Also returns whether there are more.
pub(crate) fn page(
    query: &mut Statement,
    values: impl Params,
) -> Result<(Vec<api::Bytes>, bool), Error> {
    let mut rows = query.query(values)?;
    let (mut entries, mut length) = (Vec::new(), 0);
    while let Some(row) = rows.next()? {
        let entry: Vec<u8> = row.get(0)?;
        length += entry.len();
        if length > PAGE && !entries.is_empty() {
            return Ok((entries, true));
        }
        entries.push(entry.into());
    }
    Ok((entries, false))
}

/// Creates an empty file that only this user can read, if there is none.
/// SQLite uses the same mode for the files next to it.
pub(crate) fn create_private(path: &Path) -> Result<(), Error> {
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)?;
    Ok(())
}

fn migrate(connection: &mut Connection) -> Result<(), Error> {
    let tx = connection.transaction()?;
    let version: i64 = tx.pragma_query_value(None, "user_version", |row| row.get(0))?;
    let applied = usize::try_from(version).unwrap_or(usize::MAX);
    let Some(pending) = MIGRATIONS.get(applied..) else {
        return Err(Error::Internal(
            "the database was created by a newer version of the server".into(),
        ));
    };
    for migration in pending {
        tx.execute_batch(migration)?;
    }
    if version == 0 {
        let entries = [
            ("opaque", Opaque::generate().to_bytes().to_vec()),
            ("enumeration_key", random::<32>()?.to_vec()),
            ("server_id", random::<16>()?.to_vec()),
        ];
        for (key, value) in entries {
            tx.execute(
                "INSERT INTO meta (key, value) VALUES (?1, ?2)",
                params![key, value],
            )?;
        }
    }
    // Older databases do not have it.
    tx.execute(
        "INSERT OR IGNORE INTO meta (key, value) VALUES ('backup_key', ?1)",
        [random::<32>()?],
    )?;
    tx.pragma_update(None, "user_version", MIGRATIONS.len() as i64)?;
    tx.commit()?;
    Ok(())
}

/// Whether all migrations were applied. An old backup only gets them when it is
/// restored.
pub(crate) fn is_current(connection: &Connection) -> Result<bool, Error> {
    let version: i64 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
    Ok(version == MIGRATIONS.len() as i64)
}

/// Checks that a database has exactly the schema that the migrations create.
/// Triggers and views run with every request, so a backup must not bring its
/// own ones.
pub(crate) fn check_schema(connection: &Connection) -> Result<(), Error> {
    let version: i64 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
    let applied = usize::try_from(version)
        .ok()
        .filter(|version| *version > 0)
        .and_then(|version| MIGRATIONS.get(..version))
        .ok_or_else(|| Error::Internal("the version of the database is unknown".into()))?;
    let expected = Connection::open_in_memory()?;
    for migration in applied {
        expected.execute_batch(migration)?;
    }
    if schema(connection)? != schema(&expected)? {
        return Err(Error::Internal(
            "the database has another schema than this server creates".into(),
        ));
    }
    Ok(())
}

/// Leaves out the statistics that `ANALYZE` creates.
fn schema(connection: &Connection) -> Result<Vec<[Option<String>; 4]>, Error> {
    let mut query = connection.prepare(
        "SELECT type, name, tbl_name, sql FROM sqlite_master
         WHERE NOT (type = 'table' AND name IN ('sqlite_stat1', 'sqlite_stat4'))
         ORDER BY type, name",
    )?;
    let rows = query.query_map([], |row| {
        Ok([row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?])
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Remembers that the database comes from a backup.
pub(crate) fn set_restored(connection: &Connection) -> Result<(), Error> {
    connection.execute(
        "INSERT OR REPLACE INTO meta (key, value) VALUES ('restored_at', ?1)",
        [now().to_be_bytes()],
    )?;
    Ok(())
}

/// Whether clients may still have newer data than the server, because it was
/// restored a short time ago.
pub(crate) fn is_catching_up(connection: &Connection) -> Result<bool, Error> {
    let restored_at: Option<[u8; 8]> = connection
        .query_row(
            "SELECT value FROM meta WHERE key = 'restored_at'",
            [],
            |row| row.get(0),
        )
        .optional()?;
    Ok(restored_at.is_some_and(|time| now() < i64::from_be_bytes(time) + CATCHING_UP))
}

/// Remembers that an organization or one of its vaults was deleted.
pub(crate) fn set_deleted(connection: &Connection, id: &api::Hash) -> Result<(), Error> {
    connection.execute(
        "INSERT OR IGNORE INTO deleted_shares (id) VALUES (?1)",
        [id.0],
    )?;
    Ok(())
}

/// A device that still has something must not bring it back for everyone.
pub(crate) fn require_not_deleted(connection: &Connection, id: &api::Hash) -> Result<(), Error> {
    let is_deleted: bool = connection.query_row(
        "SELECT EXISTS (SELECT 1 FROM deleted_shares WHERE id = ?1)",
        [id.0],
        |row| row.get(0),
    )?;
    ensure(!is_deleted, api::ErrorCode::Forbidden)
}

pub(crate) fn meta(connection: &Connection, key: &str) -> Result<Vec<u8>, Error> {
    connection
        .query_row("SELECT value FROM meta WHERE key = ?1", [key], |row| {
            row.get(0)
        })
        .optional()?
        .ok_or_else(|| Error::Internal(format!("{key} is missing from the database")))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod page_tests {
    use super::*;

    #[test]
    fn long_lists_come_in_parts() {
        let database = Connection::open_in_memory().unwrap();
        let entry = PAGE as i64 / 3;
        database
            .execute_batch("CREATE TABLE list (n INTEGER, data BLOB)")
            .unwrap();
        for (n, length) in (1..).zip([entry, entry, entry, entry, 10, 3 * PAGE as i64, 10]) {
            let insert = "INSERT INTO list VALUES (?1, zeroblob(?2))";
            database.execute(insert, [n, length]).unwrap();
        }
        let mut query = database
            .prepare("SELECT data FROM list WHERE n > ?1 ORDER BY n")
            .unwrap();
        let (mut known, mut pages) = (0, Vec::new());
        loop {
            let (entries, more) = page(&mut query, [known]).unwrap();
            known += entries.len() as i64;
            pages.push(entries.len());
            if !more {
                break;
            }
        }
        // One that is too large alone still gets through.
        assert_eq!(pages, [3, 2, 1, 1]);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn databases_with_another_schema_are_refused() {
        for change in [
            "CREATE TRIGGER t AFTER INSERT ON sessions BEGIN DELETE FROM users; END",
            "CREATE VIEW v AS SELECT * FROM users",
            "DROP TRIGGER org_logins_added",
            "ALTER TABLE users ADD COLUMN extra TEXT",
            "PRAGMA user_version = 0",
            "PRAGMA user_version = 1",
            "PRAGMA user_version = 1000",
        ] {
            let directory = tempfile::TempDir::new().unwrap();
            let database = Database::open(&directory.path().join("vault.db")).unwrap();
            check_schema(&database.0).unwrap();
            database.0.execute_batch("ANALYZE").unwrap();
            check_schema(&database.0).unwrap();
            database.0.execute_batch(change).unwrap();
            assert!(check_schema(&database.0).is_err(), "{change}");
        }
    }

    #[test]
    fn only_people_who_use_an_organization_count_for_it() {
        let connection = Connection::open_in_memory().unwrap();
        let is_other = |migration: &&&str| !migration.contains("DELETE FROM org_users");
        for migration in MIGRATIONS.iter().take_while(is_other) {
            connection.execute_batch(migration).unwrap();
        }
        let tested = MIGRATIONS.iter().find(|migration| !is_other(migration));
        connection
            .execute_batch(
                "PRAGMA foreign_keys = OFF;
                 INSERT INTO orgs (id, genesis, version) VALUES (x'01', x'', x'');
                 INSERT INTO org_users VALUES (x'01', x'02'), (x'01', x'03'), (x'01', x'04');
                 INSERT INTO org_logins VALUES (x'01', x'02', 'a', NULL, NULL, 0);
                 INSERT INTO vaults (id, genesis, head, manifest, item_list, org_id)
                     VALUES (x'05', x'', x'', x'', x'', x'01');
                 INSERT INTO grants VALUES (x'05', x'03', 1, 'own', x''),
                     (x'05', x'04', 1, 'share', x'');",
            )
            .unwrap();
        connection.execute_batch(tested.unwrap()).unwrap();
        let count = |query| connection.query_row(query, [], |row| row.get::<_, i64>(0));
        let left = "SELECT count(*) FROM org_users WHERE user_id IN (x'02', x'03')";
        assert_eq!(count(left), Ok(2));
        assert_eq!(count("SELECT count(*) FROM org_users"), Ok(2));
        assert_eq!(
            count("SELECT count(*) FROM orgs WHERE version != x''"),
            Ok(1)
        );
    }

    #[test]
    fn organizations_get_a_new_version_with_every_change() {
        let directory = tempfile::TempDir::new().unwrap();
        let connection = Database::open(&directory.path().join("vault.db"))
            .unwrap()
            .0;
        connection
            .pragma_update(None, "foreign_keys", false)
            .unwrap();
        let mut last = Vec::new();
        for change in [
            "INSERT INTO orgs (id, genesis, version) VALUES (x'01', x'', randomblob(16))",
            "INSERT INTO org_states VALUES (x'01', 1, x'')",
            "INSERT INTO org_approvals VALUES (x'01', x'', x'', x'')",
            "INSERT INTO org_proposals VALUES (x'01', x'')",
            "INSERT INTO org_members VALUES (x'01', x'02', 1)",
            "INSERT INTO org_logins VALUES (x'01', x'02', 'a', NULL, NULL, 0)",
            "UPDATE org_logins SET valid_until = 1",
            "INSERT INTO org_people VALUES (x'03', x'01', 'a', NULL, 1)",
            "UPDATE org_people SET active = 0",
            "DELETE FROM org_people",
            "INSERT INTO org_invites (id, org_id, created_by, expires_at) VALUES (x'04', x'01', x'02', 0)",
            "INSERT INTO org_requests VALUES (x'04', x'05', x'', '', 0)",
            "INSERT INTO users VALUES (x'02', 'a', '', x'', 1, x'', x'', x'', x'', x'', x'', NULL)",
            "INSERT INTO users VALUES (x'05', 'b', '', x'', 1, x'', x'', x'', x'', x'', x'', NULL)",
            "UPDATE users SET key_bundle = x'01' WHERE id = x'02'",
            "UPDATE users SET key_bundle = x'01' WHERE id = x'05'",
            "DELETE FROM users WHERE id = x'02'",
            "DELETE FROM org_requests",
            "DELETE FROM org_invites",
            "UPDATE orgs SET provisioning_token = x'01'",
        ] {
            assert_eq!(connection.execute(change, []).unwrap(), 1, "{change}");
            let version: Vec<u8> = connection
                .query_row("SELECT version FROM orgs", [], |row| row.get(0))
                .unwrap();
            assert_ne!(version, last, "{change}");
            last = version;
        }
    }
}
