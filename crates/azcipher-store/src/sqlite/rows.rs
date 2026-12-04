use super::Rows;
use crate::model::{History, VersionRecord};
use crate::state::{Tombstone, VaultState, slot};
use crate::{Faults, RetentionDays, StoreError, StoreErrorKind, UnixMillis};
use azcipher_wire::{ObjectKind, ObjectName};
use azuniverse_store::rusqlite::{self, OptionalExtension, Params, Transaction, params};
use serde::{Serialize, de::DeserializeOwned};
use std::collections::BTreeMap;

pub(super) fn sql_error(_: rusqlite::Error) -> StoreError {
    StoreError::new(
        StoreErrorKind::Unavailable,
        "SQLite vault record operation failed",
    )
}

impl From<rusqlite::Error> for StoreError {
    fn from(error: rusqlite::Error) -> Self {
        sql_error(error)
    }
}

fn invalid() -> StoreError {
    StoreError::new(
        StoreErrorKind::Unavailable,
        "invalid persisted vault record",
    )
}

fn decode<T: DeserializeOwned>(data: Vec<u8>) -> Result<T, StoreError> {
    serde_json::from_slice(&data).map_err(|_| invalid())
}

fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>, StoreError> {
    serde_json::to_vec(value).map_err(|_| {
        StoreError::new(
            StoreErrorKind::InvalidCommand,
            "cannot serialize vault record",
        )
    })
}

fn kind(tag: String) -> Result<ObjectKind, StoreError> {
    match tag.as_str() {
        "secret" => Ok(ObjectKind::Secret),
        "key" => Ok(ObjectKind::Key),
        "certificate" => Ok(ObjectKind::Certificate),
        _ => Err(invalid()),
    }
}

fn name(text: String) -> Result<ObjectName, StoreError> {
    text.parse().map_err(|_| invalid())
}

pub(super) fn load(
    tx: &Transaction<'_>,
    vault: &str,
    rows: &Rows,
) -> Result<VaultState, StoreError> {
    let mut state = VaultState::default();
    match rows {
        Rows::Family(n) => {
            active(tx, "o.name=?2", params![vault, n], &mut state, false)?;
            deleted(tx, "name=?2", params![vault, n], &mut state)?;
            named(
                tx,
                "SELECT name,record FROM cert_operations WHERE vault=?1 AND name=?2",
                params![vault, n],
                &mut state.pending,
            )?;
        }
        Rows::Active(t) => active(
            tx,
            "o.object_type=?2 AND o.current=1",
            params![vault, t],
            &mut state,
            true,
        )?,
        Rows::Deleted(t, Some(n)) => deleted(
            tx,
            "object_type=?2 AND name=?3",
            params![vault, t, n],
            &mut state,
        )?,
        Rows::Deleted(t, None) => deleted(tx, "object_type=?2", params![vault, t], &mut state)?,
        Rows::Contacts => {
            state.contacts = tx
                .query_row("SELECT record FROM contacts WHERE vault=?", [vault], |r| {
                    r.get(0)
                })
                .optional()?
                .map(decode)
                .transpose()?;
        }
        Rows::Issuer(n) => named(
            tx,
            "SELECT name,record FROM issuers WHERE vault=?1 AND name=?2",
            params![vault, n],
            &mut state.issuers,
        )?,
        Rows::Issuers => named(
            tx,
            "SELECT name,record FROM issuers WHERE vault=?",
            [vault],
            &mut state.issuers,
        )?,
    }
    Ok(state)
}

fn named<T: DeserializeOwned>(
    tx: &Transaction<'_>,
    sql: &str,
    args: impl Params,
    map: &mut BTreeMap<String, (ObjectName, T)>,
) -> Result<(), StoreError> {
    let mut stmt = tx.prepare(sql)?;
    let mut rows = stmt.query(args)?;
    while let Some(row) = rows.next()? {
        let n = name(row.get(0)?)?;
        map.insert(n.as_str().to_ascii_lowercase(), (n, decode(row.get(1)?)?));
    }
    Ok(())
}

fn active(
    tx: &Transaction<'_>,
    predicate: &str,
    args: impl Params,
    state: &mut VaultState,
    current_only: bool,
) -> Result<(), StoreError> {
    let mut stmt = tx.prepare(&format!(
        "SELECT o.object_type,o.name,o.sequence,o.current,o.payload,p.policy,o.version,
                o.created_at,o.updated_at,o.attributes_json,o.tags_json,o.content_type,o.managed
        FROM vault_objects o LEFT JOIN policies p USING(vault,object_type,name)
        WHERE o.vault=?1 AND {predicate} ORDER BY o.object_type,o.name,o.sequence"
    ))?;
    let mut rows = stmt.query(args)?;
    while let Some(row) = rows.next()? {
        let k = kind(row.get(0)?)?;
        let n = name(row.get(1)?)?;
        let history = state.active.entry(slot(k, &n)).or_insert_with(|| History {
            name: n,
            versions: Vec::new(),
            current: usize::MAX,
            policy: None,
        });
        let index = history.versions.len();
        let record = VersionRecord {
            version: row.get::<_, String>(6)?.parse().map_err(|_| invalid())?,
            payload: decode(row.get(4)?)?,
            created: UnixMillis::new(row.get(7)?),
            updated: UnixMillis::new(row.get(8)?),
            attributes: serde_json::from_str(&row.get::<_, String>(9)?).map_err(|_| invalid())?,
            tags: row
                .get::<_, Option<String>>(10)?
                .map(|s| serde_json::from_str(&s))
                .transpose()
                .map_err(|_| invalid())?,
            content_type: row.get(11)?,
            managed: row.get(12)?,
        };
        if (!current_only && Some(index) != usize::try_from(row.get::<_, i64>(2)?).ok())
            || !record.payload.fits(k)
        {
            return Err(invalid());
        }
        if row.get::<_, bool>(3)? {
            history.current = index;
        }
        if index == 0 {
            history.policy = row.get::<_, Option<Vec<u8>>>(5)?.map(decode).transpose()?;
        }
        history.versions.push(record);
    }
    if state.active.values().any(|h| h.current().is_none()) {
        return Err(invalid());
    }
    Ok(())
}

fn deleted(
    tx: &Transaction<'_>,
    predicate: &str,
    args: impl Params,
    state: &mut VaultState,
) -> Result<(), StoreError> {
    let mut stmt = tx.prepare(&format!(
        "SELECT object_type,name,deleted_at,scheduled_purge_at,snapshot
        FROM deleted_objects WHERE vault=?1 AND {predicate}"
    ))?;
    let mut rows = stmt.query(args)?;
    while let Some(row) = rows.next()? {
        let kind = kind(row.get(0)?)?;
        let n = name(row.get(1)?)?;
        let (history, family, pending) = decode(row.get(4)?)?;
        state.deleted.insert(
            slot(kind, &n),
            Tombstone {
                kind,
                history,
                family,
                pending,
                deleted: UnixMillis::new(row.get(2)?),
                purge_at: UnixMillis::new(row.get(3)?),
            },
        );
    }
    Ok(())
}

fn check_fault(faults: &Faults) -> Result<(), StoreError> {
    if faults.take_commit_failure() {
        return Err(StoreError::new(
            StoreErrorKind::CommitFailed,
            "injected failure; SQLite transaction rolled back",
        ));
    }
    Ok(())
}

pub(super) fn save(
    tx: &Transaction<'_>,
    vault: &str,
    before: &VaultState,
    after: &VaultState,
    faults: &Faults,
    retention: RetentionDays,
) -> Result<(), StoreError> {
    for (t, n) in before
        .active
        .keys()
        .filter(|key| !after.active.contains_key(*key))
    {
        tx.execute(
            "DELETE FROM vault_objects WHERE vault=? AND object_type=? AND name=?",
            params![vault, t, n],
        )?;
        tx.execute(
            "DELETE FROM policies WHERE vault=? AND object_type=? AND name=?",
            params![vault, t, n],
        )?;
    }
    for (key, h) in &after.active {
        let old = before.active.get(key);
        let (t, _) = key;
        let n = h.name.as_str();
        for (i, record) in h.versions.iter().enumerate() {
            let current = i == h.current;
            if old.is_some_and(|prev| {
                prev.versions.get(i) == Some(record) && (i == prev.current) == current
            }) {
                continue;
            }
            tx.execute("INSERT OR REPLACE INTO vault_objects
                (vault,object_type,name,sequence,current,version,created_at,updated_at,attributes_json,
                 tags_json,recovery_level,managed,content_type,payload) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                params![vault,t,n,i64::try_from(i).map_err(|_| invalid())?,current,record.version.as_str(),
                    record.created.get(),record.updated.get(),serde_json::to_string(&record.attributes).map_err(|_|invalid())?,
                    record.tags.as_ref().map(serde_json::to_string).transpose().map_err(|_|invalid())?,
                    if retention == RetentionDays::DEFAULT {"Recoverable+Purgeable"} else {"CustomizedRecoverable+Purgeable"},
                    record.managed,record.content_type,encode(&record.payload)?])?;
            check_fault(faults)?;
        }
        if old.and_then(|prev| prev.policy.as_ref()) != h.policy.as_ref()
            && let Some(p) = &h.policy
        {
            tx.execute(
                "INSERT OR REPLACE INTO policies VALUES(?,?,?,?)",
                params![vault, t, n, encode(p)?],
            )?;
        }
        check_fault(faults)?;
    }
    for (t, n) in before
        .deleted
        .keys()
        .filter(|key| !after.deleted.contains_key(*key))
    {
        tx.execute(
            "DELETE FROM deleted_objects WHERE vault=? AND object_type=? AND name=?",
            params![vault, t, n],
        )?;
    }
    for ((t, n), d) in &after.deleted {
        // Tombstones are immutable: a transition either leaves one alone, removes it, or creates it.
        if !before.deleted.contains_key(&(*t, n.clone())) {
            tx.execute(
                "INSERT INTO deleted_objects VALUES(?,?,?,?,?,?)",
                params![
                    vault,
                    t,
                    n,
                    d.deleted.get(),
                    d.purge_at.get(),
                    encode(&(&d.history, &d.family, &d.pending))?
                ],
            )?;
        }
    }
    save_named(
        tx,
        "cert_operations",
        vault,
        &before.pending,
        &after.pending,
    )?;
    save_named(tx, "issuers", vault, &before.issuers, &after.issuers)?;
    if before.contacts != after.contacts {
        if let Some(c) = &after.contacts {
            tx.execute(
                "INSERT OR REPLACE INTO contacts VALUES(?,?)",
                params![vault, encode(c)?],
            )?;
        } else {
            tx.execute("DELETE FROM contacts WHERE vault=?", [vault])?;
        }
    }
    check_fault(faults)
}

fn save_named<T: PartialEq + Serialize>(
    tx: &Transaction<'_>,
    table: &str,
    vault: &str,
    before: &BTreeMap<String, (ObjectName, T)>,
    after: &BTreeMap<String, (ObjectName, T)>,
) -> Result<(), StoreError> {
    for n in before.keys().filter(|k| !after.contains_key(*k)) {
        tx.execute(
            &format!("DELETE FROM {table} WHERE vault=? AND name=?"),
            params![vault, n],
        )?;
    }
    for (k, entry) in after {
        if before.get(k) != Some(entry) {
            tx.execute(
                &format!("INSERT OR REPLACE INTO {table} VALUES(?,?,?)"),
                params![vault, entry.0.as_str(), encode(&entry.1)?],
            )?;
        }
    }
    Ok(())
}
