//! Platform SQLite transactions over the subset of a vault touched by a command.

mod rows;

use super::backend::{Backend, Selection, split};
use super::state::{Ctx, Outcome, VaultState, tag};
use crate::{
    Faults, RetentionDays, StoreError, StoreErrorKind, StoreResult, SweepReport, UnixMillis,
};
use azcipher_wire::VaultName;
use azuniverse_store::rusqlite::params;
use azuniverse_store::{Location, Migration, Schema, Store, StoreOptions, anyspawn::Spawner};
use std::sync::Arc;

const SCHEMA: Schema = Schema {
    product: "Azcipher",
    store: "Vault",
    migrations: &[Migration::sql(1, include_str!("sqlite/schema.sql"))],
};

/// Durable WAL storage, or a private shared-memory database for tests.
/// Payloads are unencrypted. Use a private, local data directory.
pub struct SqliteVaultStore {
    database: Store,
    retention: RetentionDays,
    faults: Arc<Faults>,
}

impl SqliteVaultStore {
    /// Use the host's blocking spawner, disk layout and queue/pool configuration.
    pub async fn open_with(
        location: Location,
        options: StoreOptions,
        spawner: Spawner,
        retention: RetentionDays,
    ) -> Result<Self, StoreError> {
        let database = Store::open_with(location, SCHEMA, options, spawner)
            .await
            .map_err(not_opened)?;
        Ok(Self {
            database,
            retention,
            faults: Arc::default(),
        })
    }

    pub fn faults(&self) -> &Faults {
        &self.faults
    }

    /// Drain queued work and release the platform directory lock before reopening.
    pub async fn close(self) -> Result<(), StoreError> {
        self.database.close().await.map_err(platform)
    }
}

// Platform and decoder errors may contain paths, SQL values or private payload fragments.
fn platform(_: azuniverse_store::StoreError) -> StoreError {
    StoreError::new(
        StoreErrorKind::Unavailable,
        "SQLite transaction or store lifecycle failure",
    )
}

/// Says why. SQLite's own message could hold stored values, so only its result code is used.
fn not_opened(error: azuniverse_store::StoreError) -> StoreError {
    use azuniverse_store::StoreError as Platform;
    let reason = match error {
        Platform::Locked { .. } => format!("{error}; is another azcipher using it?"),
        Platform::Corrupt { .. } => "the database is corrupt".to_owned(),
        Platform::Sqlite(source) => match source.sqlite_error() {
            Some(code) => format!("SQLite could not open the database: {code}"),
            None => "SQLite could not open the database".to_owned(),
        },
        other => other.to_string(),
    };
    StoreError::new(StoreErrorKind::Unavailable, reason)
}

enum Rows {
    Family(String),
    Active(&'static str),
    Deleted(&'static str, Option<String>),
    Contacts,
    Issuer(String),
    Issuers,
}

impl Backend for SqliteVaultStore {
    async fn transact<T: Send + 'static>(
        &self,
        vault: &VaultName,
        selection: Selection<'_>,
        write: bool,
        now: UnixMillis,
        command: impl FnOnce(&mut VaultState, &Ctx) -> Outcome<T> + Send + 'static,
    ) -> StoreResult<T> {
        let rows = match selection {
            Selection::Family(name) => Rows::Family(name.to_string()),
            Selection::Active(kind) => Rows::Active(tag(kind)),
            Selection::Deleted(kind, name) => {
                Rows::Deleted(tag(kind), name.map(ToString::to_string))
            }
            Selection::Contacts => Rows::Contacts,
            Selection::Issuer(name) => Rows::Issuer(name.to_string()),
            Selection::Issuers => Rows::Issuers,
        };
        let vault = vault.to_string();
        let faults = self.faults.clone();
        let ctx = Ctx {
            retention: self.retention,
            now,
            being_deleted: faults.being_deleted(),
        };
        // A deleted read may reclaim a due row even when the lookup then returns NotFound.
        // Only that maintenance is committed, never a partial domain mutation.
        if let Rows::Deleted(t, ref n) = rows {
            let n = n.clone();
            return self
                .database
                .write(move |tx| {
                    tx.execute(
                        "DELETE FROM deleted_objects WHERE vault=?1 AND object_type=?2
                    AND (?3 IS NULL OR name=?3) AND scheduled_purge_at <= ?4",
                        params![vault, t, n, now.get()],
                    )
                    .map_err(rows::sql_error)?;
                    split(command(&mut rows::load(tx, &vault, &rows)?, &ctx))
                })
                .await
                .map_err(platform)?;
        }
        let result = if write {
            self.database
                .write(move |tx| {
                    let before = rows::load(tx, &vault, &rows)?;
                    let mut after = before.clone();
                    let value = command(&mut after, &ctx)?;
                    rows::save(tx, &vault, &before, &after, &faults, ctx.retention)?;
                    Ok(value)
                })
                .await
        } else {
            self.database
                .read(move |tx| command(&mut rows::load(tx, &vault, &rows)?, &ctx))
                .await
        };
        split(result.map_err(platform)?)
    }

    async fn sweep(&self, now: UnixMillis, limit: usize) -> Result<SweepReport, StoreError> {
        self.database
            .write(move |tx| {
                let purged = tx.execute(
                    "DELETE FROM deleted_objects WHERE rowid IN
                (SELECT rowid FROM deleted_objects WHERE scheduled_purge_at <= ?1
                 ORDER BY scheduled_purge_at,rowid LIMIT ?2)",
                    params![now.get(), i64::try_from(limit).unwrap_or(i64::MAX)],
                )?;
                let more_due = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM deleted_objects WHERE scheduled_purge_at <= ?)",
                    [now.get()],
                    |row| row.get(0),
                )?;
                Ok::<_, azuniverse_store::rusqlite::Error>(SweepReport { purged, more_due })
            })
            .await
            .map_err(platform)?
            .map_err(rows::sql_error)
    }
}
