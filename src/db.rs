//qompassai/qompass-hold/src/db.rs
//! The dual-engine store layer.
//!
//! The service links two versions of redb: redb 5 (current
//! stores) and redb 2.6 (legacy stores, kept under the `redb2`
//! alias). A store file is opened with redb 5 first; a v2-format
//! file is refused by redb 5 with `UpgradeRequired`, which routes
//! it through the dump/load migration in migrate.rs. If the
//! migration cannot complete for infrastructure reasons, the
//! caller falls back to opening the ORIGINAL file with the legacy
//! reader (see open_db_sync) -- the store therefore has to be
//! usable on either engine, which is what the `Db` enum is for.
//!
//! Opening order is load-bearing: redb 5 is always tried FIRST.
//! The legacy reader PANICS on a redb 5-format file (redb 2.6.4
//! hits an internal unreachable), so it may only ever be pointed
//! at a file redb 5 has already classified as v2-format via
//! `UpgradeRequired`, or at a store a failed migration left in
//! place (which is therefore still v2-format).
//!
//! The table operations themselves live in secret_store.rs,
//! stamped per engine by its `backend_bodies!` macro (the store's
//! transactions interleave several tables, so whole method bodies
//! are stamped rather than individual operations). This module
//! owns the engine-agnostic parts: opening, and the dump/load/
//! validate operations the migration needs. The schema of record:
//!
//! * root store (secret-service/collections.redb): `labels`
//!   (collection id -> label), `aliases` (alias -> collection
//!   id), `aliases_reverse` (collection id -> aliases, multimap)
//! * attributes store (secret-service/<id>/attributes.redb):
//!   `labels` (secret id -> label), `attributes` ((key, value) ->
//!   secret ids, multimap), `attributes-reverse` (secret id ->
//!   attribute map)
//!
//! The byte format of every value is identical under both engines
//! (see redb_imps.rs), which is what makes dump/load migration a
//! pure copy; the migration still verifies content equality on
//! every store rather than trusting that.

use std::{fs::File, path::Path};

use crate::{
    error::{Error, Result},
    migrate::{MigrationFailure, StoreDump, migrate_store},
    pass::PasswordStore,
};

macro_rules! backend {
    ($modname:ident, $krate:ident, $($pre:item)*) => {
        pub mod $modname {
            #![allow(clippy::wildcard_imports)]
            use std::collections::HashMap;

            use $krate::{
                MultimapTableDefinition, ReadableMultimapTable, ReadableTable, TableDefinition,
            };

            use crate::{
                error::{Error, Result},
                migrate::{
                    AttributesDump, CollectionsDump, RawHashMapBytes, StoreDump,
                    validate_hashmap_payload,
                },
                redb_imps::RedbHashMap,
            };

            $($pre)*

            pub type Database = $krate::Database;

            pub const LABELS_TABLE: TableDefinition<&str, &str> =
                TableDefinition::new("labels");
            pub const ALIASES_TABLE: TableDefinition<&str, &str> =
                TableDefinition::new("aliases");
            pub const ALIASES_TABLE_REVERSE: MultimapTableDefinition<&str, &str> =
                MultimapTableDefinition::new("aliases_reverse");
            pub const ATTRIBUTES_TABLE: MultimapTableDefinition<(&str, &str), &str> =
                MultimapTableDefinition::new("attributes");
            pub const ATTRIBUTES_TABLE_REVERSE: TableDefinition<&str, RedbHashMap<&str, &str>> =
                TableDefinition::new("attributes-reverse");
            /// the same table, read as raw payloads for structural
            /// validation before typed decode (see migrate.rs)
            const ATTRIBUTES_TABLE_REVERSE_RAW: TableDefinition<&str, RawHashMapBytes> =
                TableDefinition::new("attributes-reverse");

            // Per-crate mirror of the Option-producing conversion
            // the store bodies get from error.rs's IntoResult:
            // None means the table does not exist yet.
            trait IntoOpt<T> {
                fn into_opt(self) -> Result<Option<T>>;
            }
            impl<T> IntoOpt<T> for std::result::Result<T, $krate::TableError> {
                fn into_opt(self) -> Result<Option<T>> {
                    match self {
                        Ok(v) => Ok(Some(v)),
                        Err($krate::TableError::TableDoesNotExist(_)) => Ok(None),
                        Err(e) => Err(Error::from($krate::Error::from(e))),
                    }
                }
            }

            macro_rules! open_or {
                ($txn:expr, $def:expr, table) => {
                    $txn.open_table($def).into_opt()
                };
                ($txn:expr, $def:expr, multimap) => {
                    $txn.open_multimap_table($def).into_opt()
                };
            }

            // Per-crate error conversion into the shared crate
            // Error (the engine's specific error types convert
            // into its top-level Error first).
            pub trait IntoResult<T> {
                fn into_result(self) -> Result<T>;
            }
            impl<T, E: Into<$krate::Error>> IntoResult<T> for std::result::Result<T, E> {
                fn into_result(self) -> Result<T> {
                    self.map_err(|e| Error::from(Into::<$krate::Error>::into(e)))
                }
            }

            /// Structurally validate every attributes-reverse
            /// payload WITHOUT typed decode. Returns Err(message)
            /// for the first bad payload; a store without the table
            /// validates clean.
            pub fn validate_attrs_payloads(db: &Database) -> std::result::Result<(), String> {
                let read_txn = db
                    .begin_read()
                    .map_err(|e| format!("cannot read the store: {e}"))?;
                let table = match read_txn.open_table(ATTRIBUTES_TABLE_REVERSE_RAW) {
                    Ok(t) => t,
                    Err($krate::TableError::TableDoesNotExist(_)) => return Ok(()),
                    Err(e) => return Err(format!("cannot open the attributes table: {e}")),
                };
                for entry in table.iter().map_err(|e| e.to_string())? {
                    let (id, payload) = entry.map_err(|e| e.to_string())?;
                    validate_hashmap_payload(payload.value()).map_err(|msg| {
                        format!("secret '{}': malformed attributes payload: {msg}", id.value())
                    })?;
                }
                Ok(())
            }

            /// Dump the store's full content, classified by schema.
            /// A store holding BOTH schemas' marker tables, or only
            /// unrecognized tables, is an error: the service never
            /// writes such a store, so it was damaged or planted. A
            /// labels-only store classifies as the root schema: the
            /// service writes `labels` together with the other
            /// tables in both schemas, so a labels-only file cannot
            /// be a populated attributes store, and the root
            /// reading preserves the collection labels either way.
            pub fn dump_store(db: &Database) -> Result<StoreDump> {
                use $krate::{MultimapTableHandle as _, TableHandle as _};

                let read_txn = db.begin_read().into_result()?;
                let mut names: Vec<String> = Vec::new();
                for handle in read_txn.list_tables().into_result()? {
                    names.push(handle.name().to_string());
                }
                for handle in read_txn.list_multimap_tables().into_result()? {
                    names.push(handle.name().to_string());
                }
                let has = |n: &str| names.iter().any(|x| x == n);

                let has_root = has("aliases") || has("aliases_reverse");
                let has_attributes = has("attributes") || has("attributes-reverse");

                if names.is_empty() {
                    return Ok(StoreDump::Empty);
                }
                if has_root && has_attributes {
                    return Err(Error::Migration(format!(
                        "store mixes root and attributes tables: {names:?}"
                    )));
                }
                if !has_root && !has_attributes && !has("labels") {
                    return Err(Error::Migration(format!(
                        "store has only unrecognized tables: {names:?}"
                    )));
                }

                if has_attributes {
                    let mut dump = AttributesDump::default();
                    if let Some(table) = open_or!(read_txn, LABELS_TABLE, table)? {
                        for entry in table.iter().into_result()? {
                            let (k, v) = entry.into_result()?;
                            dump.labels
                                .insert(k.value().to_string(), v.value().to_string());
                        }
                    }
                    if let Some(table) = open_or!(read_txn, ATTRIBUTES_TABLE, multimap)? {
                        for entry in table.iter().into_result()? {
                            let (key, values) = entry.into_result()?;
                            let (k, v) = key.value();
                            for id in values {
                                let id = id.into_result()?;
                                dump.attributes
                                    .entry((k.to_string(), v.to_string()))
                                    .or_default()
                                    .insert(id.value().to_string());
                            }
                        }
                    }
                    if let Some(table) = open_or!(read_txn, ATTRIBUTES_TABLE_REVERSE, table)? {
                        for entry in table.iter().into_result()? {
                            let (k, v) = entry.into_result()?;
                            dump.attributes_reverse.insert(
                                k.value().to_string(),
                                v.value()
                                    .into_iter()
                                    .map(|(a, b)| (a.to_string(), b.to_string()))
                                    .collect(),
                            );
                        }
                    }
                    return Ok(StoreDump::Attributes(dump));
                }

                let mut dump = CollectionsDump::default();
                if let Some(table) = open_or!(read_txn, LABELS_TABLE, table)? {
                    for entry in table.iter().into_result()? {
                        let (k, v) = entry.into_result()?;
                        dump.labels
                            .insert(k.value().to_string(), v.value().to_string());
                    }
                }
                if let Some(table) = open_or!(read_txn, ALIASES_TABLE, table)? {
                    for entry in table.iter().into_result()? {
                        let (k, v) = entry.into_result()?;
                        dump.aliases
                            .insert(k.value().to_string(), v.value().to_string());
                    }
                }
                if let Some(table) = open_or!(read_txn, ALIASES_TABLE_REVERSE, multimap)? {
                    for entry in table.iter().into_result()? {
                        let (id, aliases) = entry.into_result()?;
                        for alias in aliases {
                            let alias = alias.into_result()?;
                            dump.aliases_reverse
                                .entry(id.value().to_string())
                                .or_default()
                                .insert(alias.value().to_string());
                        }
                    }
                }
                Ok(StoreDump::Collections(dump))
            }

            /// Load a dump into a fresh store, writing the forward
            /// and reverse indexes from the dump (which the caller
            /// has already consistency-checked).
            pub fn load_store(db: &Database, dump: &StoreDump) -> Result<()> {
                let write_txn = db.begin_write().into_result()?;
                match dump {
                    StoreDump::Empty => {}
                    StoreDump::Collections(dump) => {
                        let mut labels = write_txn.open_table(LABELS_TABLE).into_result()?;
                        for (id, label) in &dump.labels {
                            labels.insert(id.as_str(), label.as_str()).into_result()?;
                        }
                        let mut aliases = write_txn.open_table(ALIASES_TABLE).into_result()?;
                        for (alias, target) in &dump.aliases {
                            aliases
                                .insert(alias.as_str(), target.as_str())
                                .into_result()?;
                        }
                        let mut reverse = write_txn
                            .open_multimap_table(ALIASES_TABLE_REVERSE)
                            .into_result()?;
                        for (target, alias_set) in &dump.aliases_reverse {
                            for alias in alias_set {
                                reverse
                                    .insert(target.as_str(), alias.as_str())
                                    .into_result()?;
                            }
                        }
                    }
                    StoreDump::Attributes(dump) => {
                        let mut labels = write_txn.open_table(LABELS_TABLE).into_result()?;
                        for (id, label) in &dump.labels {
                            labels.insert(id.as_str(), label.as_str()).into_result()?;
                        }
                        let mut forward = write_txn
                            .open_multimap_table(ATTRIBUTES_TABLE)
                            .into_result()?;
                        for ((key, value), ids) in &dump.attributes {
                            for id in ids {
                                forward
                                    .insert((key.as_str(), value.as_str()), id.as_str())
                                    .into_result()?;
                            }
                        }
                        let mut reverse = write_txn
                            .open_table(ATTRIBUTES_TABLE_REVERSE)
                            .into_result()?;
                        for (id, attrs) in &dump.attributes_reverse {
                            let attrs: HashMap<&str, &str> = attrs
                                .iter()
                                .map(|(k, v)| (k.as_str(), v.as_str()))
                                .collect();
                            reverse.insert(id.as_str(), &attrs).into_result()?;
                        }
                    }
                }
                write_txn.commit().into_result()?;
                Ok(())
            }

            /// Test fixture (adversarial): write a reverse-index
            /// entry directly, bypassing forward-index maintenance,
            /// to model a planted or damaged store.
            #[cfg(test)]
            pub fn plant_raw_reverse(
                db: &Database,
                secret_id: &str,
                attrs: &[(&str, &str)],
            ) -> Result<()> {
                let write_txn = db.begin_write().into_result()?;
                {
                    let mut reverse = write_txn
                        .open_table(ATTRIBUTES_TABLE_REVERSE)
                        .into_result()?;
                    let map: HashMap<&str, &str> = attrs.iter().copied().collect();
                    reverse.insert(secret_id, &map).into_result()?;
                }
                write_txn.commit().into_result()?;
                Ok(())
            }
        }
    };
}

backend! { v5, redb, use redb::ReadableDatabase as _; }
backend! { v2, redb2, }

/// A metadata store, on whichever engine its file format needs.
pub enum Db {
    V5(v5::Database),
    V2(v2::Database),
}

impl std::fmt::Debug for Db {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::V5(_) => write!(f, "Db::V5(..)"),
            Self::V2(_) => write!(f, "Db::V2(..)"),
        }
    }
}

impl Db {
    /// Create a fresh store under the current engine.
    pub fn create_v5(path: &Path) -> Result<Self> {
        Ok(Self::V5(redb::Builder::new().create(path)?))
    }

    /// Create a fresh store under the legacy engine. Used by the
    /// migration tests to build v2 fixtures.
    #[cfg(test)]
    pub fn create_v2(path: &Path) -> Result<Self> {
        Ok(Self::V2(
            redb2::Builder::new().create_file(
                File::options()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .open(path)?,
            )?,
        ))
    }

    /// Open a store known (or believed) to be current-format.
    pub fn open_v5(path: &Path) -> Result<Self> {
        Ok(Self::V5(redb::Builder::new().open(path)?))
    }

    /// Open a store known to be legacy-format. NEVER call this on
    /// an unclassified file: the legacy reader panics on a
    /// current-format file (see the module documentation). The
    /// legacy engine has no open-from-file distinct from
    /// create-from-file: create_file opens an existing database
    /// (and would create an empty one, which is why the
    /// classification rule matters).
    pub fn open_v2(path: &Path) -> Result<Self> {
        Ok(Self::V2(redb2::Builder::new().create_file(
            File::options().read(true).write(true).open(path)?,
        )?))
    }

    pub fn validate_attrs_payloads(&self) -> std::result::Result<(), String> {
        match self {
            Self::V5(db) => v5::validate_attrs_payloads(db),
            Self::V2(db) => v2::validate_attrs_payloads(db),
        }
    }

    /// Verify the store's page checksums and structural
    /// integrity with the engine's own deep check. This runs
    /// BEFORE any typed decode in the migration path: redb's
    /// typed string decoders panic on invalid UTF-8, while this
    /// check reports corruption as an error.
    pub fn check_integrity(&mut self) -> Result<bool> {
        match self {
            Self::V5(db) => Ok(db.check_integrity()?),
            Self::V2(db) => Ok(db.check_integrity()?),
        }
    }

    pub fn dump_store(&self) -> Result<StoreDump> {
        match self {
            Self::V5(db) => v5::dump_store(db),
            Self::V2(db) => v2::dump_store(db),
        }
    }

    pub fn load_store(&self, dump: &StoreDump) -> Result<()> {
        match self {
            Self::V5(db) => v5::load_store(db, dump),
            Self::V2(db) => v2::load_store(db, dump),
        }
    }

    #[cfg(test)]
    pub fn plant_raw_reverse(&self, secret_id: &str, attrs: &[(&str, &str)]) -> Result<()> {
        match self {
            Self::V5(db) => v5::plant_raw_reverse(db, secret_id, attrs),
            Self::V2(db) => v2::plant_raw_reverse(db, secret_id, attrs),
        }
    }
}

/// Open the metadata store for a pass-relative path, creating it
/// if needed and migrating it if it is in the legacy format.
///
/// `PasswordStore::open_file` runs first for its side effects (it
/// creates parent directories and an empty file, applying the
/// store's file modes); the engines then open by path (redb 5) or
/// by their own file handle (redb 2).
pub async fn open_db(pass: &PasswordStore, rel_path: &Path) -> Result<Db> {
    let file = pass.open_file(rel_path).await?;
    drop(file);
    let abs = pass.directory.join(rel_path);
    tokio::task::spawn_blocking(move || open_db_sync(&abs))
        .await
        .map_err(|e| {
            Error::Io(std::io::Error::other(format!(
                "store open task failed: {e}"
            )))
        })?
}

/// Integrity-check a store file WITHOUT mutating it:
/// check_integrity repairs in place, so it runs on a scratch
/// copy. Returns Some(true) for a clean store, Some(false) for a
/// corrupt one (repair needed or impossible), and None when the
/// check itself could not be performed (e.g. the directory is
/// read-only and the scratch copy cannot be written).
fn integrity_ok_via_scratch(abs: &Path) -> Option<bool> {
    let scratch = {
        let mut p = abs.to_path_buf();
        p.as_mut_os_string().push(".integrity-check");
        p
    };
    std::fs::copy(abs, &scratch).ok()?;
    let result = (|| {
        let mut db = Db::open_v2(&scratch).ok()?;
        db.check_integrity().ok()
    })();
    let _ = std::fs::remove_file(&scratch);
    result
}

/// The blocking open/migrate sequence; see the module docs for
/// why the order (current engine first) is load-bearing.
pub fn open_db_sync(abs: &Path) -> Result<Db> {
    let empty = std::fs::metadata(abs)
        .map(|m| m.len() == 0)
        .unwrap_or(false);
    if empty {
        return Db::create_v5(abs);
    }
    match redb::Builder::new().open(abs) {
        Ok(db) => Ok(Db::V5(db)),
        Err(redb::DatabaseError::UpgradeRequired(_)) => {
            match migrate_store(abs) {
                Ok(()) => Db::open_v5(abs),
                Err(MigrationFailure::StoreRefused(msg)) => Err(Error::Migration(msg)),
                Err(MigrationFailure::MigrationFailed(msg)) => {
                    eprintln!(
                        "qompass-hold: migration of {} did not complete ({msg}); \
                         opening the original store with the legacy reader",
                        abs.display()
                    );
                    // The fallback serves the original store, so
                    // it gets the same integrity gate as the
                    // migration itself, run on a scratch copy (the
                    // check repairs in place; the original must
                    // not be mutated). A store that cannot even
                    // be checked (read-only directory) is opened
                    // as before: the gate exists to keep KNOWN-
                    // corrupt content out, not to refuse stores
                    // whose state is merely unverified.
                    match integrity_ok_via_scratch(abs) {
                        Some(false) => Err(Error::Migration(format!(
                            "store '{}': integrity check failed",
                            abs.display()
                        ))),
                        _ => Db::open_v2(abs),
                    }
                }
            }
        }
        Err(e) => Err(Error::from(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migrate::{AttributesDump, CollectionsDump};
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::PathBuf;

    fn sample_attributes_dump() -> StoreDump {
        StoreDump::Attributes(AttributesDump {
            labels: BTreeMap::from([("s1".into(), "Secret One".into())]),
            attributes: BTreeMap::from([(
                ("user".into(), "matt".into()),
                BTreeSet::from(["s1".into()]),
            )]),
            attributes_reverse: BTreeMap::from([(
                "s1".into(),
                BTreeMap::from([("user".into(), "matt".into())]),
            )]),
        })
    }

    fn sample_collections_dump() -> StoreDump {
        StoreDump::Collections(CollectionsDump {
            labels: BTreeMap::from([("work_ab12".into(), "Work".into())]),
            aliases: BTreeMap::from([("default".into(), "work_ab12".into())]),
            aliases_reverse: BTreeMap::from([(
                "work_ab12".into(),
                BTreeSet::from(["default".into()]),
            )]),
        })
    }

    // Validation + parity: a dump written under one engine reads
    // back identically under the other -- the byte format is
    // shared, which is what the migration relies on (and verifies
    // per store anyway).
    #[test]
    fn dump_load_round_trip_across_engines() {
        let dir = tempfile::TempDir::new().unwrap();
        for (i, dump) in [sample_attributes_dump(), sample_collections_dump()]
            .into_iter()
            .enumerate()
        {
            let v2_path = dir.path().join(format!("a{i}.redb"));
            let v2 = Db::create_v2(&v2_path).unwrap();
            v2.load_store(&dump).unwrap();
            assert_eq!(v2.dump_store().unwrap(), dump);
            drop(v2);

            let v5_path = dir.path().join(format!("b{i}.redb"));
            let v5 = Db::create_v5(&v5_path).unwrap();
            v5.load_store(&dump).unwrap();
            assert_eq!(v5.dump_store().unwrap(), dump);
        }
    }

    // Validation: open_db_sync creates a fresh current-format
    // store for an empty file, and migrates a legacy store on
    // open, preserving content.
    #[test]
    fn open_db_creates_and_migrates() {
        let dir = tempfile::TempDir::new().unwrap();

        let fresh = dir.path().join("fresh.redb");
        std::fs::File::create(&fresh).unwrap();
        let db = open_db_sync(&fresh).unwrap();
        assert!(matches!(db, Db::V5(_)));

        let legacy_path = dir.path().join("legacy.redb");
        let legacy = Db::create_v2(&legacy_path).unwrap();
        legacy.load_store(&sample_attributes_dump()).unwrap();
        drop(legacy);

        let db = open_db_sync(&legacy_path).unwrap();
        assert!(matches!(db, Db::V5(_)), "legacy store must migrate on open");
        assert_eq!(db.dump_store().unwrap(), sample_attributes_dump());
    }

    // Adversarial: when the migration cannot write its temporary
    // file (a directory squats on the temp path), open_db_sync
    // falls back to the ORIGINAL store under the legacy reader --
    // the service still opens, on the un-migrated content.
    #[test]
    fn open_db_falls_back_when_migration_cannot_write() {
        let dir = tempfile::TempDir::new().unwrap();
        let legacy_path = dir.path().join("legacy.redb");
        let legacy = Db::create_v2(&legacy_path).unwrap();
        legacy.load_store(&sample_attributes_dump()).unwrap();
        drop(legacy);

        // squat on the migration temp path with a directory
        let temp_squat = {
            let mut p = legacy_path.clone().into_os_string();
            p.push(".migrating");
            PathBuf::from(p)
        };
        std::fs::create_dir(&temp_squat).unwrap();

        let db = open_db_sync(&legacy_path).unwrap();
        assert!(
            matches!(db, Db::V2(_)),
            "mid-migration failure must fall back to the original store"
        );
        assert_eq!(db.dump_store().unwrap(), sample_attributes_dump());
    }

    // Adversarial: a legacy store in a read-only directory cannot
    // be backed up or migrated; open_db_sync falls back to the
    // original store rather than failing or half-writing.
    #[test]
    fn open_db_falls_back_in_readonly_directory() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::TempDir::new().unwrap();
        let legacy_path = dir.path().join("legacy.redb");
        let legacy = Db::create_v2(&legacy_path).unwrap();
        legacy.load_store(&sample_attributes_dump()).unwrap();
        drop(legacy);

        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o555)).unwrap();
        let result = open_db_sync(&legacy_path);
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();

        let db = result.unwrap();
        assert!(matches!(db, Db::V2(_)));
        assert_eq!(db.dump_store().unwrap(), sample_attributes_dump());
    }

    // Adversarial: a tampered legacy store (one-sided planted
    // entry) is refused by open_db_sync with a Migration error --
    // the service does NOT silently fall back to serving damaged
    // content.
    #[test]
    fn open_db_refuses_tampered_store() {
        let dir = tempfile::TempDir::new().unwrap();
        let legacy_path = dir.path().join("legacy.redb");
        let legacy = Db::create_v2(&legacy_path).unwrap();
        legacy.load_store(&sample_attributes_dump()).unwrap();
        legacy
            .plant_raw_reverse("s1", &[("planted", "value")])
            .unwrap();
        drop(legacy);

        let err = open_db_sync(&legacy_path).unwrap_err();
        assert!(
            matches!(err, Error::Migration(_)),
            "tampered store must be refused, got: {err:?}"
        );
    }
}
