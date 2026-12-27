//! Limits how much each account can store.
//!
//! A vault counts for its owner, no matter who uploads something. The members of
//! an organization who use it share the sum of their limits for its vaults.

use rusqlite::{OptionalExtension, Transaction, params};
use vault_protocol::ErrorCode;
use vault_state::{Hash, Id, Role};

use crate::Error;
use crate::app::ensure;
use crate::organizations::MAX_ORGANIZATIONS;

/// A request that adds less may exceed the limit by a tenth. Otherwise nobody
/// could save a password after filling the storage with attachments.
const SMALL: u64 = 256 * 1024;

/// Signed states, member lists, grants, headers and emergency access of one
/// account. They do not
/// count towards the limit, so that a full account can still remove a device.
/// Normal use stays far below this.
const MAX_METADATA: u64 = 128 << 20;

/// The part of a limit that people who do not manage a vault can fill. Whoever
/// does has to be able to remove them.
fn for_writers(limit: u64) -> u64 {
    limit / 4 * 3
}

#[derive(Debug, Clone, Copy, Default)]
struct Usage {
    /// What the vaults refer to.
    current: u64,
    /// Also counts what is deleted after the retention period, or was uploaded
    /// and is not referred to yet.
    total: u64,
    metadata: u64,
}

/// Who a vault counts for.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Payer {
    User(Id),
    Organization(Hash),
}

impl Payer {
    /// How many accounts share the limit. The states of an organization can
    /// name anyone, so only those who have joined it themselves count, and each
    /// only for the first organizations. Otherwise a few people could get any
    /// amount of storage with more and more of them.
    fn accounts(&self, tx: &Transaction) -> Result<u64, Error> {
        let Payer::Organization(id) = self else {
            return Ok(1);
        };
        let members: i64 = tx.query_row(
            "SELECT count(*) FROM org_members m JOIN org_users u USING (org_id, user_id)
             WHERE org_id = ?1 AND ?2 > (SELECT count(*) FROM org_users earlier
                WHERE earlier.user_id = u.user_id AND earlier.rowid < u.rowid)",
            params![id, MAX_ORGANIZATIONS],
            |row| row.get(0),
        )?;
        Ok(members as u64)
    }
}

fn usage(tx: &Transaction, payer: &Payer) -> Result<Usage, Error> {
    // Ids of users and organizations have different lengths.
    let id = match payer {
        Payer::User(id) => id.as_slice(),
        Payer::Organization(id) => id.as_slice(),
    };
    let owned = params![id, Role::Owner as i64];
    let lists: i64 = tx.query_row(
        "SELECT COALESCE(SUM(length(item_list)), 0) FROM vaults
         WHERE org_id = ?1
            OR id IN (SELECT vault_id FROM members WHERE user_id = ?1 AND role = ?2)",
        owned,
        |row| row.get(0),
    )?;
    let (current, total): (i64, i64) = tx.query_row(
        "SELECT COALESCE(SUM(length(data)) FILTER (WHERE released_at IS NULL), 0),
                COALESCE(SUM(length(data)), 0) FROM blobs
         WHERE vault_id IN (SELECT id FROM vaults WHERE org_id = ?1
            UNION SELECT vault_id FROM members WHERE user_id = ?1 AND role = ?2)",
        owned,
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let metadata: i64 = tx.query_row(
        "WITH v AS (SELECT id FROM vaults WHERE org_id = ?1
            UNION SELECT vault_id FROM members WHERE user_id = ?1 AND role = ?2)
         SELECT COALESCE(SUM(size), 0) FROM (
            SELECT length(payload) AS size FROM headers WHERE vault_id IN v
            UNION ALL SELECT length(data) FROM member_lists WHERE vault_id IN v
            UNION ALL SELECT length(data) FROM grants WHERE vault_id IN v
            UNION ALL SELECT length(data) FROM account_states WHERE user_id = ?1
            UNION ALL SELECT length(data) FROM emergency WHERE owner_id = ?1
            UNION ALL SELECT length(data) FROM org_states WHERE org_id = ?1
            UNION ALL SELECT length(data) FROM org_approvals WHERE org_id = ?1)",
        owned,
        |row| row.get(0),
    )?;
    Ok(Usage {
        current: (lists + current) as u64,
        total: (lists + total) as u64,
        metadata: metadata as u64,
    })
}

/// Fails if the vault does not exist.
pub(crate) fn payer(tx: &Transaction, vault_id: &Hash) -> Result<Payer, Error> {
    let found = tx
        .query_row(
            "SELECT org_id, user_id FROM vaults
             LEFT JOIN members ON vault_id = id AND role = ?2 WHERE id = ?1",
            params![vault_id, Role::Owner as i64],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    match found.ok_or(ErrorCode::NotFound)? {
        (Some(organization), _) => Ok(Payer::Organization(organization)),
        (None, Some(owner)) => Ok(Payer::User(owner)),
        (None, None) => Err(Error::Internal("a vault has no owner".into())),
    }
}

/// Runs `f` and fails if that brings the payer over the limit. What
/// needs no more space than before is always possible, so that people can
/// delete something. A limit of 0 turns this off.
pub(crate) fn limited<T>(
    tx: &Transaction,
    limit: u64,
    payer: &Payer,
    f: impl FnOnce() -> Result<T, Error>,
) -> Result<T, Error> {
    limited_for(tx, limit, payer, Role::Owner, f)
}

/// Like [`limited`], for someone with this role in a vault.
pub(crate) fn limited_for<T>(
    tx: &Transaction,
    limit: u64,
    payer: &Payer,
    role: Role,
    f: impl FnOnce() -> Result<T, Error>,
) -> Result<T, Error> {
    if limit == 0 {
        return f();
    }
    let before = usage(tx, payer)?;
    let result = f()?;
    let after = usage(tx, payer)?;
    let accounts = payer.accounts(tx)?;
    let is_manager = role >= Role::Manage;
    let max_metadata = if is_manager {
        MAX_METADATA
    } else {
        for_writers(MAX_METADATA)
    };
    let limit = limit.saturating_mul(accounts);
    let metadata_allowed = after.metadata <= before.metadata
        || after.metadata <= max_metadata.saturating_mul(accounts);
    ensure(
        metadata_allowed && is_allowed(limit, is_manager, before, after),
        ErrorCode::StorageFull,
    )?;
    Ok(result)
}

/// Like [`limited`] for calls that check each vault themselves. Only counts
/// what does not belong to the limit.
pub(crate) fn limited_metadata<T>(
    tx: &Transaction,
    limit: u64,
    payer: &Payer,
    f: impl FnOnce() -> Result<T, Error>,
) -> Result<T, Error> {
    if limit == 0 {
        return f();
    }
    let before = usage(tx, payer)?.metadata;
    let result = f()?;
    let after = usage(tx, payer)?.metadata;
    ensure(
        after <= before || after <= MAX_METADATA.saturating_mul(payer.accounts(tx)?),
        ErrorCode::StorageFull,
    )?;
    Ok(result)
}

fn is_allowed(limit: u64, is_manager: bool, before: Usage, after: Usage) -> bool {
    let added = after.total.saturating_sub(before.total);
    if added == 0 && after.current <= before.current {
        return true;
    }
    let whole = limit;
    let limit = match (is_manager, added <= SMALL) {
        (true, true) => limit.saturating_add(limit / 10),
        (true, false) => limit,
        (false, true) => limit / 10 * 9,
        (false, false) => for_writers(limit),
    };
    // New blobs do not belong to the current ones before the push.
    let current = after.current.max(before.current.saturating_add(added));
    // Whoever removes a writer has to encrypt everything again, which needs as
    // much space as there is in use, before the old blobs are deleted.
    let has_room = is_manager || after.total.saturating_add(current) <= whole.saturating_mul(2);
    current <= limit && after.total <= limit.saturating_mul(2) && has_room
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const MB: u64 = 1_000_000;

    fn allowed(before: (u64, u64), after: (u64, u64)) -> bool {
        let usage = |(current, total)| Usage {
            current: current * MB,
            total: total * MB,
            metadata: 0,
        };
        is_allowed(100 * MB, true, usage(before), usage(after))
    }

    #[test]
    fn writers_leave_room_for_a_new_key() {
        let usage = |current: u64, total: u64| Usage {
            current,
            total,
            metadata: 0,
        };
        let allowed = |is_manager, before: (u64, u64), after: (u64, u64)| {
            let (before, after) = (usage(before.0, before.1), usage(after.0, after.1));
            is_allowed(100 * MB, is_manager, before, after)
        };
        // In large and in small parts, and by leaving things behind.
        assert!(!allowed(false, (0, 0), (0, 76 * MB)));
        assert!(!allowed(false, (90 * MB, 90 * MB), (90 * MB, 90 * MB + 1)));
        assert!(!allowed(false, (0, 180 * MB), (0, 180 * MB + 1)));
        assert!(!allowed(false, (0, 180 * MB), (91 * MB, 180 * MB)));
        assert!(allowed(true, (90 * MB, 180 * MB), (90 * MB, 190 * MB)));
        // Large items after leaving something behind.
        assert!(allowed(false, (0, 149 * MB), (0, 150 * MB)));
        assert!(!allowed(false, (0, 150 * MB), (51 * MB, 150 * MB)));
        assert!(allowed(true, (50 * MB, 150 * MB), (50 * MB, 200 * MB)));
        // They can still save a password.
        assert!(allowed(
            false,
            (80 * MB, 80 * MB),
            (80 * MB, 80 * MB + 5000)
        ));
    }

    #[test]
    fn emergency_access_counts_for_the_owner() {
        let directory = tempfile::TempDir::new().unwrap();
        let mut connection = crate::Database::open(&directory.path().join("vault.db"))
            .unwrap()
            .0;
        connection
            .execute_batch("PRAGMA foreign_keys = OFF")
            .unwrap();
        let tx = connection.transaction().unwrap();
        let (owner, contact) = ([1; 16], [2; 16]);
        let put = |size: usize| {
            limited_metadata(&tx, 1, &Payer::User(owner), || {
                tx.execute(
                    "INSERT OR REPLACE INTO emergency VALUES (?1, ?2, 7, zeroblob(?3), NULL)",
                    params![owner, contact, size as i64],
                )?;
                Ok(())
            })
        };
        put(1000).unwrap();
        assert_eq!(usage(&tx, &Payer::User(owner)).unwrap().metadata, 1000);
        assert_eq!(usage(&tx, &Payer::User(contact)).unwrap().metadata, 0);
        let full = put(MAX_METADATA as usize + 1);
        assert!(matches!(full, Err(Error::Rejected(ErrorCode::StorageFull))));
    }

    #[test]
    fn writers_leave_room_for_their_removal() {
        let directory = tempfile::TempDir::new().unwrap();
        let mut connection = crate::Database::open(&directory.path().join("vault.db"))
            .unwrap()
            .0;
        connection
            .execute_batch("PRAGMA foreign_keys = OFF")
            .unwrap();
        let tx = connection.transaction().unwrap();
        let put = |role, contact: u8, size: u64| {
            limited_for(&tx, 1, &Payer::User([1; 16]), role, || {
                tx.execute(
                    "INSERT INTO emergency VALUES (?1, ?2, 7, zeroblob(?3), NULL)",
                    params![[1u8; 16], [contact; 16], size as i64],
                )?;
                Ok(())
            })
        };
        put(Role::Write, 1, for_writers(MAX_METADATA)).unwrap();
        assert!(put(Role::Write, 2, 1).is_err());
        put(Role::Manage, 3, 1000).unwrap();
    }

    #[test]
    fn people_count_for_some_organizations_only() {
        let directory = tempfile::TempDir::new().unwrap();
        let mut connection = crate::Database::open(&directory.path().join("vault.db"))
            .unwrap()
            .0;
        connection
            .execute_batch("PRAGMA foreign_keys = OFF")
            .unwrap();
        let tx = connection.transaction().unwrap();
        let organizations = 1..=MAX_ORGANIZATIONS as u8 + 5;
        for n in organizations.clone() {
            for table in [
                "org_members (role, org_id, user_id) VALUES (1,",
                "org_users VALUES (",
            ] {
                let insert = format!("INSERT INTO {table} ?1, ?2)");
                tx.execute(&insert, params![[n; 32], [7u8; 16]]).unwrap();
            }
        }
        let count = |tx: &Transaction| -> u64 {
            let accounts = |n| Payer::Organization([n; 32]).accounts(tx).unwrap();
            organizations.clone().map(accounts).sum()
        };
        assert_eq!(count(&tx), MAX_ORGANIZATIONS as u64);
        // Whoever leaves one counts for the next one.
        tx.execute("DELETE FROM org_users WHERE org_id = ?1", [[1u8; 32]])
            .unwrap();
        assert_eq!(count(&tx), MAX_ORGANIZATIONS as u64);
    }

    #[test]
    fn attachments_stop_at_the_limit() {
        assert!(allowed((0, 0), (0, 100)));
        assert!(!allowed((0, 0), (0, 101)));
        assert!(!allowed((60, 60), (60, 101)));
        // Deleted ones make room, but not without end.
        assert!(allowed((10, 100), (10, 190)));
        assert!(!allowed((10, 190), (10, 201)));
    }

    #[test]
    fn uploads_in_parts_do_not_get_around_it() {
        assert!(allowed((0, 90), (0, 180)));
        assert!(!allowed((0, 180), (180, 180)));
    }

    #[test]
    fn passwords_can_be_saved_when_it_is_full() {
        let full = Usage {
            current: 100 * MB,
            total: 120 * MB,
            metadata: 0,
        };
        let more = Usage {
            total: full.total + 5000,
            ..full
        };
        assert!(is_allowed(100 * MB, true, full, more));
        let end = Usage {
            current: 110 * MB,
            ..full
        };
        assert!(!is_allowed(
            100 * MB,
            true,
            end,
            Usage {
                total: end.total + 5000,
                ..end
            }
        ));
    }

    #[test]
    fn deleting_works_after_the_limit_was_lowered() {
        assert!(allowed((500, 500), (400, 500)));
        assert!(allowed((500, 500), (500, 500)));
        assert!(!allowed((500, 500), (500, 501)));
    }
}
