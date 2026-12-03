//qompassai/qompass-hold/src/migrate.rs
//! Dump/load migration of the redb metadata stores from the
//! legacy format (redb 2.x, used up to qompass-hold 0.1.x) to the
//! current format (redb 5).
//!
//! Why this exists: redb 5 refuses a v2-format database with
//! `UpgradeRequired(2)` and ships no in-place upgrade, so the
//! stores are migrated by reading every entry with the legacy
//! reader, validating the dump, writing it to a new file under
//! redb 5, verifying the new file by re-dumping and comparing
//! entry-by-entry, and only then atomically renaming it over the
//! original. A verified backup of the pre-migration store is kept
//! next to it as `<file>.v2bak`.
//!
//! Failure taxonomy (see MigrationFailure): a store whose CONTENT
//! is corrupt, tampered with, or internally inconsistent is
//! refused by name and the service will not open it -- serving a
//! known-bad store under the legacy reader would hide the damage.
//! A migration that fails for INFRASTRUCTURE reasons (the backup
//! or the temporary file cannot be written, the rename fails)
//! leaves a content-verified original in place, and the caller
//! falls back to opening that original with the legacy reader;
//! the migration is retried on the next start.
//!
//! Validation order matters: redb's typed string decoders panic
//! on invalid UTF-8, so the file's integrity is first verified
//! with the engine's own check_integrity (which reports
//! corruption as an error), and the attributes store's
//! `attributes-reverse` values -- a custom length-prefixed
//! encoding (see redb_imps.rs) whose typed decoder also panics
//! on malformed bytes -- are walked structurally
//! (validate_hashmap_payload, via the raw-bytes table definition
//! below) before anything is decoded. Cross-table consistency (forward and reverse indexes must agree exactly)
//! is checked on the dump before anything is written: an entry
//! planted or damaged in one index but not the other is caught
//! here, not silently carried into the new store.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt, fs,
    path::{Path, PathBuf},
};

use crate::db::Db;

/// The full content of a collections (root) metadata store.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CollectionsDump {
    /// collection id -> label
    pub labels: BTreeMap<String, String>,
    /// alias -> collection id
    pub aliases: BTreeMap<String, String>,
    /// collection id -> aliases
    pub aliases_reverse: BTreeMap<String, BTreeSet<String>>,
}

/// The full content of one collection's attributes store.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AttributesDump {
    /// secret id -> label
    pub labels: BTreeMap<String, String>,
    /// (attribute key, attribute value) -> secret ids
    pub attributes: BTreeMap<(String, String), BTreeSet<String>>,
    /// secret id -> its attributes
    pub attributes_reverse: BTreeMap<String, BTreeMap<String, String>>,
}

/// A store's content, classified by which schema its tables form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreDump {
    Collections(CollectionsDump),
    Attributes(AttributesDump),
    /// A store file with no tables yet (created but never written).
    Empty,
}

/// Why a migration did not complete. The distinction decides what
/// the caller may do next; see the module documentation.
#[derive(Debug)]
pub enum MigrationFailure {
    /// The store's content is corrupt, tampered with, or
    /// inconsistent. Refuse to open the store at all. The
    /// original file is untouched.
    StoreRefused(String),
    /// The migration machinery failed (I/O on the backup, temp
    /// file, or rename). The original store is intact; the caller
    /// may open it with the legacy reader.
    MigrationFailed(String),
}

impl fmt::Display for MigrationFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MigrationFailure::StoreRefused(msg) => write!(f, "store refused: {msg}"),
            MigrationFailure::MigrationFailed(msg) => write!(f, "migration failed: {msg}"),
        }
    }
}

impl std::error::Error for MigrationFailure {}

fn refused(store: &str, cause: impl fmt::Display) -> MigrationFailure {
    MigrationFailure::StoreRefused(format!("store '{store}': {cause}"))
}

fn failed(store: &str, cause: impl fmt::Display) -> MigrationFailure {
    MigrationFailure::MigrationFailed(format!("store '{store}': {cause}"))
}

fn sibling_with_suffix(abs: &Path, suffix: &str) -> PathBuf {
    let mut path = abs.to_path_buf();
    path.as_mut_os_string().push(suffix);
    path
}

fn sync_file(path: &Path) -> std::io::Result<()> {
    fs::File::open(path)?.sync_all()
}

fn sync_parent_dir(abs: &Path) {
    if let Some(parent) = abs.parent()
        && let Ok(dir) = fs::File::open(parent)
    {
        let _ = dir.sync_all();
    }
}

/// A value type that reads the raw stored bytes of a
/// `RedbHashMap<&str, &str>` value without decoding them. Its
/// type name reproduces RedbHashMap's exactly, so redb's
/// table-definition check accepts it for the same table. Used by
/// the migration to validate payloads structurally before any
/// typed decode can panic on them.
#[derive(Debug)]
pub struct RawHashMapBytes;

macro_rules! impl_raw_hash_map_bytes {
    ($krate:ident) => {
        impl $krate::Value for RawHashMapBytes {
            type SelfType<'a>
                = &'a [u8]
            where
                Self: 'a;
            type AsBytes<'a>
                = &'a [u8]
            where
                Self: 'a;

            fn fixed_width() -> Option<usize> {
                None
            }

            fn from_bytes<'a>(data: &'a [u8]) -> Self::SelfType<'a>
            where
                Self: 'a,
            {
                data
            }

            fn as_bytes<'a, 'b: 'a>(value: &'a Self::SelfType<'b>) -> Self::AsBytes<'a>
            where
                Self: 'b,
            {
                value
            }

            fn type_name() -> $krate::TypeName {
                $krate::TypeName::new(&format!(
                    "HashMap<{}, {}>",
                    std::any::type_name::<&str>(),
                    std::any::type_name::<&str>()
                ))
            }
        }
    };
}
impl_raw_hash_map_bytes!(redb);
impl_raw_hash_map_bytes!(redb2);

/// Decode one varint in the redb_imps.rs length format, with
/// bounds checks. Mirrors the decoder's semantics exactly
/// (including that a leading 253 is a literal value, which the
/// encoder never emits but the decoder accepts).
fn decode_varint(data: &[u8], pos: &mut usize) -> Result<usize, String> {
    let first = *data
        .get(*pos)
        .ok_or_else(|| "truncated length prefix".to_string())?;
    *pos += 1;
    match first {
        255 => {
            let bytes = data
                .get(*pos..*pos + 4)
                .ok_or_else(|| "truncated u32 length".to_string())?;
            *pos += 4;
            Ok(u32::from_le_bytes(bytes.try_into().unwrap()) as usize)
        }
        254 => {
            let bytes = data
                .get(*pos..*pos + 2)
                .ok_or_else(|| "truncated u16 length".to_string())?;
            *pos += 2;
            Ok(u16::from_le_bytes(bytes.try_into().unwrap()) as usize)
        }
        n => Ok(n as usize),
    }
}

/// Structurally validate one `RedbHashMap<&str, &str>` payload:
/// the entry count must fit the payload, every key and value must
/// lie inside it and be valid UTF-8, and the entries must consume
/// the payload exactly. Anything else means the payload was not
/// written by the encoder -- it is damaged or planted, and the
/// typed decoder must never be allowed near it.
pub fn validate_hashmap_payload(data: &[u8]) -> Result<(), String> {
    let mut pos = 0usize;
    let count = decode_varint(data, &mut pos)?;
    // every entry carries at least two length bytes
    if count > (data.len() - pos) / 2 {
        return Err(format!(
            "entry count {count} cannot fit in a {}-byte payload",
            data.len()
        ));
    }
    for i in 0..count {
        let key_len = decode_varint(data, &mut pos)?;
        let key = data
            .get(pos..pos + key_len)
            .ok_or_else(|| format!("entry {i}: key overruns the payload"))?;
        std::str::from_utf8(key).map_err(|_| format!("entry {i}: key is not valid UTF-8"))?;
        pos += key_len;

        let val_len = decode_varint(data, &mut pos)?;
        let val = data
            .get(pos..pos + val_len)
            .ok_or_else(|| format!("entry {i}: value overruns the payload"))?;
        std::str::from_utf8(val).map_err(|_| format!("entry {i}: value is not valid UTF-8"))?;
        pos += val_len;
    }
    if pos != data.len() {
        return Err(format!(
            "{} trailing bytes after {count} entries",
            data.len() - pos
        ));
    }
    Ok(())
}

/// Cross-table consistency of a dump: the forward and reverse
/// indexes must be exact inverses. The service maintains them in
/// single transactions, so any divergence is damage or tampering.
pub fn validate_dump(dump: &StoreDump) -> Result<(), String> {
    match dump {
        StoreDump::Empty => Ok(()),
        StoreDump::Collections(dump) => {
            for (alias, id) in &dump.aliases {
                match dump.aliases_reverse.get(id) {
                    Some(aliases) if aliases.contains(alias) => {}
                    _ => {
                        return Err(format!(
                            "alias '{alias}' points to collection '{id}' \
                             but the reverse index does not list it"
                        ));
                    }
                }
            }
            for (id, aliases) in &dump.aliases_reverse {
                for alias in aliases {
                    if dump.aliases.get(alias) != Some(id) {
                        return Err(format!(
                            "reverse index lists alias '{alias}' for collection \
                             '{id}' but the alias index does not agree"
                        ));
                    }
                }
            }
            Ok(())
        }
        StoreDump::Attributes(dump) => {
            for (secret_id, attrs) in &dump.attributes_reverse {
                for (key, value) in attrs {
                    match dump.attributes.get(&(key.clone(), value.clone())) {
                        Some(ids) if ids.contains(secret_id) => {}
                        _ => {
                            return Err(format!(
                                "secret '{secret_id}' has attribute \
                                 '{key}'='{value}' in the reverse index \
                                 but the forward index does not list it"
                            ));
                        }
                    }
                }
            }
            for ((key, value), ids) in &dump.attributes {
                for secret_id in ids {
                    match dump.attributes_reverse.get(secret_id) {
                        Some(attrs) if attrs.get(key) == Some(value) => {}
                        _ => {
                            return Err(format!(
                                "forward index lists secret '{secret_id}' \
                                 under attribute '{key}'='{value}' but the \
                                 reverse index does not agree"
                            ));
                        }
                    }
                }
            }
            Ok(())
        }
    }
}

/// Migrate the store file at `abs` from the legacy (redb 2.x)
/// format to redb 5, in place. On success `abs` holds a verified
/// redb 5 store and `<abs>.v2bak` holds the pre-migration bytes.
/// On any failure the original file is untouched.
pub fn migrate_store(abs: &Path) -> Result<(), MigrationFailure> {
    let store_name = abs
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| abs.display().to_string());
    let backup = sibling_with_suffix(abs, ".v2bak");
    let temp = sibling_with_suffix(abs, ".migrating");

    // 1. Verified backup of the pre-migration store.
    fs::copy(abs, &backup)
        .map_err(|e| failed(&store_name, format!("cannot write backup {backup:?}: {e}")))?;
    sync_file(&backup)
        .map_err(|e| failed(&store_name, format!("cannot sync backup {backup:?}: {e}")))?;

    // 2. Verify the file's integrity on the BACKUP copy, before
    //    any typed decode of the original: redb's typed string
    //    decoders panic on invalid UTF-8 (a single flipped byte
    //    in a label aborts the process), while check_integrity
    //    reports corruption as a value. The check runs on the
    //    copy because check_integrity REPAIRS in place when it
    //    can -- the original must stay untouched until the atomic
    //    swap, so the repair is never allowed to reach it. A
    //    store that needs repair is corrupt for our purposes:
    //    the repair discards data, which is a refusal, not a
    //    migration strategy. (On refusal the backup may therefore
    //    hold the repaired form; the original is byte-identical.)
    {
        let mut backup_db = Db::open_v2(&backup).map_err(|e| refused(&store_name, e))?;
        match backup_db.check_integrity() {
            Ok(true) => {}
            Ok(false) => {
                return Err(refused(
                    &store_name,
                    "integrity check failed: the store is corrupt \
                     (redb would repair it only by discarding data)",
                ));
            }
            Err(e) => {
                return Err(refused(&store_name, format!("integrity check failed: {e}")));
            }
        }
    }

    // 3. Open the original with the legacy reader and validate
    //    the raw attributes-reverse payloads BEFORE any typed
    //    decode of them.
    let source = Db::open_v2(abs).map_err(|e| refused(&store_name, e))?;
    source
        .validate_attrs_payloads()
        .map_err(|msg| refused(&store_name, msg))?;

    // 4. Dump and check cross-table consistency.
    let dump = source.dump_store().map_err(|e| refused(&store_name, e))?;
    validate_dump(&dump).map_err(|msg| refused(&store_name, msg))?;
    drop(source);

    // 5. Write the new store to a temporary file. The original is
    //    still in place; any failure here is infrastructure.
    let _ = fs::remove_file(&temp);
    let written = (|| -> Result<(), crate::error::Error> {
        let new_db = Db::create_v5(&temp)?;
        new_db.load_store(&dump)?;
        Ok(())
    })();
    if let Err(e) = written {
        let _ = fs::remove_file(&temp);
        return Err(failed(
            &store_name,
            format!("cannot write migrated store: {e}"),
        ));
    }

    // 6. Verify: re-dump the new store and compare entry-by-entry
    //    against the source dump.
    let verified = (|| -> Result<StoreDump, crate::error::Error> {
        let new_db = Db::open_v5(&temp)?;
        new_db.dump_store()
    })();
    match verified {
        Ok(redump) if redump == dump => {}
        Ok(_) => {
            let _ = fs::remove_file(&temp);
            return Err(failed(
                &store_name,
                "verification mismatch: the migrated store's contents \
                 differ from the source dump",
            ));
        }
        Err(e) => {
            let _ = fs::remove_file(&temp);
            return Err(failed(
                &store_name,
                format!("cannot verify migrated store: {e}"),
            ));
        }
    }

    // 7. Atomic swap.
    fs::rename(&temp, abs)
        .map_err(|e| failed(&store_name, format!("cannot replace the store file: {e}")))?;
    sync_parent_dir(abs);

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::redb_imps::RedbHashMap;
    use std::collections::HashMap;

    fn store_path(name: &str) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join(name);
        (dir, path)
    }

    /// Encode a map with the CURRENT engine's stamp; the byte
    /// format is shared by both stamps (see redb_imps.rs), so this
    /// is also what the legacy writer produced.
    fn encode_map(entries: &[(&str, &str)]) -> Vec<u8> {
        use redb::Value as _;
        let map: HashMap<&str, &str> = entries.iter().copied().collect();
        RedbHashMap::<&str, &str>::as_bytes(&map)
    }

    // Validation: the structural walker accepts encoder output,
    // including an empty map and a value long enough to need the
    // u16 length form (254 marker).
    #[test]
    fn hashmap_payload_accepts_encoder_output() {
        assert!(validate_hashmap_payload(&encode_map(&[])).is_ok());
        assert!(validate_hashmap_payload(&encode_map(&[("k", "v")])).is_ok());
        let long = "x".repeat(300);
        assert!(validate_hashmap_payload(&encode_map(&[("k", long.as_str())])).is_ok());
        assert!(
            validate_hashmap_payload(&encode_map(&[("user", "matt"), ("type", "password"),]))
                .is_ok()
        );
    }

    // Adversarial: malformed payloads are rejected by the walker,
    // never reaching the panicking typed decoder -- truncated
    // count, key/value overruns, trailing garbage, invalid UTF-8,
    // and an absurd entry count.
    #[test]
    fn hashmap_payload_rejects_malformed() {
        // empty: no count at all
        assert!(validate_hashmap_payload(&[]).is_err());
        // count says one entry, payload ends
        assert!(validate_hashmap_payload(&[1]).is_err());
        // key length overruns
        assert!(validate_hashmap_payload(&[1, 9, b'a']).is_err());
        // value length overruns
        assert!(validate_hashmap_payload(&[1, 1, b'k', 9, b'v']).is_err());
        // trailing garbage after a valid empty map
        assert!(validate_hashmap_payload(&[0, 0xAA]).is_err());
        // invalid UTF-8 key
        assert!(validate_hashmap_payload(&[1, 1, 0xFF, 1, b'v']).is_err());
        // absurd count (u32 form): 0xFFFFFFFF entries
        assert!(validate_hashmap_payload(&[255, 0xFF, 0xFF, 0xFF, 0xFF]).is_err());
    }

    fn collections_dump() -> CollectionsDump {
        CollectionsDump {
            labels: BTreeMap::from([
                ("work".into(), "Work".into()),
                ("personal".into(), "Personal".into()),
            ]),
            aliases: BTreeMap::from([("default".into(), "personal".into())]),
            aliases_reverse: BTreeMap::from([(
                "personal".into(),
                BTreeSet::from(["default".into()]),
            )]),
        }
    }

    fn attributes_dump() -> AttributesDump {
        AttributesDump {
            labels: BTreeMap::from([("s1".into(), "Secret One".into())]),
            attributes: BTreeMap::from([(
                ("user".into(), "matt".into()),
                BTreeSet::from(["s1".into()]),
            )]),
            attributes_reverse: BTreeMap::from([(
                "s1".into(),
                BTreeMap::from([("user".into(), "matt".into())]),
            )]),
        }
    }

    // Validation: consistent dumps of both schemas pass.
    #[test]
    fn validate_dump_accepts_consistent() {
        assert!(validate_dump(&StoreDump::Collections(collections_dump())).is_ok());
        assert!(validate_dump(&StoreDump::Attributes(attributes_dump())).is_ok());
        assert!(validate_dump(&StoreDump::Empty).is_ok());
    }

    // Adversarial: a planted one-sided entry in either index of
    // either schema is caught -- this is the control the
    // migration's verification step must trip on.
    #[test]
    fn validate_dump_catches_planted_entries() {
        // alias without reverse entry
        let mut bad = collections_dump();
        bad.aliases_reverse.clear();
        assert!(validate_dump(&StoreDump::Collections(bad)).is_err());
        // reverse alias the forward index does not know
        let mut bad = collections_dump();
        bad.aliases_reverse
            .get_mut("personal")
            .unwrap()
            .insert("planted".into());
        assert!(validate_dump(&StoreDump::Collections(bad)).is_err());
        // attribute without reverse entry
        let mut bad = attributes_dump();
        bad.attributes_reverse.clear();
        assert!(validate_dump(&StoreDump::Attributes(bad)).is_err());
        // reverse attribute the forward index does not know
        let mut bad = attributes_dump();
        bad.attributes_reverse
            .get_mut("s1")
            .unwrap()
            .insert("planted".into(), "value".into());
        assert!(validate_dump(&StoreDump::Attributes(bad)).is_err());
    }

    // Validation: an empty legacy store migrates to a redb 5
    // store that opens and dumps empty; the backup is kept.
    #[test]
    fn migrate_empty_store() {
        let (_dir, path) = store_path("empty.redb");
        let legacy = Db::create_v2(&path).unwrap();
        drop(legacy);

        migrate_store(&path).unwrap();

        let db = Db::open_v5(&path).unwrap();
        assert_eq!(db.dump_store().unwrap(), StoreDump::Empty);
        assert!(sibling_with_suffix(&path, ".v2bak").exists());
    }

    // Validation: a populated legacy store of each schema
    // migrates with exact content equality, proven by the
    // migration's own verify step and by a fresh dump here.
    #[test]
    fn migrate_populated_stores_content_equal() {
        let (_dir, path) = store_path("root.redb");
        let legacy = Db::create_v2(&path).unwrap();
        legacy
            .load_store(&StoreDump::Collections(collections_dump()))
            .unwrap();
        drop(legacy);
        migrate_store(&path).unwrap();
        let db = Db::open_v5(&path).unwrap();
        assert_eq!(
            db.dump_store().unwrap(),
            StoreDump::Collections(collections_dump())
        );

        let (_dir2, path2) = store_path("attributes.redb");
        let legacy = Db::create_v2(&path2).unwrap();
        legacy
            .load_store(&StoreDump::Attributes(attributes_dump()))
            .unwrap();
        drop(legacy);
        migrate_store(&path2).unwrap();
        let db = Db::open_v5(&path2).unwrap();
        assert_eq!(
            db.dump_store().unwrap(),
            StoreDump::Attributes(attributes_dump())
        );
    }

    // Adversarial: a store whose reverse index was tampered with
    // (an entry planted in one index only) is REFUSED by the
    // migration, and the original file is left byte-for-byte
    // untouched.
    #[test]
    fn migrate_refuses_tampered_store_and_leaves_it_untouched() {
        let (_dir, path) = store_path("attributes.redb");
        let legacy = Db::create_v2(&path).unwrap();
        legacy
            .load_store(&StoreDump::Attributes(attributes_dump()))
            .unwrap();
        legacy
            .plant_raw_reverse("s1", &[("planted", "value")])
            .unwrap();
        drop(legacy);
        let before = fs::read(&path).unwrap();

        let err = migrate_store(&path).unwrap_err();
        assert!(
            matches!(err, MigrationFailure::StoreRefused(_)),
            "tampered store must be refused, got: {err}"
        );
        assert_eq!(
            fs::read(&path).unwrap(),
            before,
            "original must be untouched"
        );
    }

    // Adversarial: a store whose attributes-reverse payload is
    // structurally garbled is refused by name, without the typed
    // decoder ever panicking on it, and left untouched.
    #[test]
    fn migrate_refuses_garbled_payload_store() {
        let (_dir, path) = store_path("attributes.redb");
        let legacy = Db::create_v2(&path).unwrap();
        legacy
            .load_store(&StoreDump::Attributes(attributes_dump()))
            .unwrap();
        legacy
            .plant_raw_reverse("s1", &[("planted", "value")])
            .unwrap();
        drop(legacy);

        // garble the planted payload: corrupt a byte inside the
        // "planted" key so the structural walk fails (0xFF is not
        // valid UTF-8)
        let mut bytes = fs::read(&path).unwrap();
        let needle = b"planted";
        let pos = bytes
            .windows(needle.len())
            .position(|w| w == needle)
            .expect("planted key bytes are stored verbatim");
        bytes[pos] = 0xFF;
        fs::write(&path, &bytes).unwrap();

        // redb's own page checksums may refuse the file even
        // earlier; either way the migration must refuse, not carry
        let err = migrate_store(&path).unwrap_err();
        assert!(
            matches!(err, MigrationFailure::StoreRefused(_)),
            "garbled store must be refused, got: {err}"
        );
    }

    // Adversarial: a corrupted store file (bytes destroyed in the
    // middle of stored data, inside a checksummed page) is
    // refused and left byte-for-byte untouched.
    #[test]
    fn migrate_refuses_corrupted_store_and_leaves_it_untouched() {
        let (_dir, path) = store_path("attributes.redb");
        let legacy = Db::create_v2(&path).unwrap();
        legacy
            .load_store(&StoreDump::Attributes(attributes_dump()))
            .unwrap();
        drop(legacy);

        // destroy bytes inside the stored "Secret One" label,
        // which lives inside a checksummed data page
        let mut bytes = fs::read(&path).unwrap();
        let needle = b"Secret One";
        let pos = bytes
            .windows(needle.len())
            .position(|w| w == needle)
            .expect("label bytes are stored verbatim");
        bytes[pos] ^= 0xFF;
        fs::write(&path, &bytes).unwrap();
        let corrupted = fs::read(&path).unwrap();

        let err = migrate_store(&path).unwrap_err();
        assert!(
            matches!(err, MigrationFailure::StoreRefused(_)),
            "corrupted store must be refused, got: {err}"
        );
        assert_eq!(
            fs::read(&path).unwrap(),
            corrupted,
            "original must be untouched"
        );
    }
}
