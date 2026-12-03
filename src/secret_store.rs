//qompassai/qompass-hold/src/secret_store.rs
use std::{
    collections::{HashMap, HashSet},
    fmt::Debug,
    fs::Metadata,
    path::Path,
    sync::Arc,
};

use nanoid::nanoid;
use tokio::{sync::RwLock, task::spawn_blocking};

use crate::{
    db::Db,
    error::{OptionNoneNotFound, Result},
    pass::PasswordStore,
};

const PASS_SUBDIR: &str = "secret-service";
const ATTRIBUTES_DB: &str = "attributes.redb";

pub const NANOID_ALPHABET: [char; 63] = [
    'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o', 'p', 'q', 'r', 's',
    't', 'u', 'v', 'w', 'x', 'y', 'z', 'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L',
    'M', 'N', 'O', 'P', 'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X', 'Y', 'Z', '0', '1', '2', '3', '4',
    '5', '6', '7', '8', '9', '_',
];

/// convert a string to a valid ASCII slug
pub fn slugify(string: &str) -> String {
    let mut slugified = Vec::<u8>::with_capacity(string.len());

    // no two underscores in row
    let mut after_underscore = true;

    for ch in string.chars() {
        if ch.is_ascii_alphanumeric() {
            after_underscore = false;
            slugified.push(ch.to_ascii_lowercase() as u8);
        } else if !after_underscore {
            // add an underscore for all other chars
            after_underscore = true;
            slugified.push(b'_')
        }
    }

    slugified.shrink_to_fit();

    // Safety: all chars pushed to the vec are ASCII
    unsafe { String::from_utf8_unchecked(slugified) }
}

/// Lock state for collections and items (Secret Service spec
/// section 8). Locks are runtime state, deliberately NOT
/// persisted: the durable protection for the secrets themselves
/// is the pass store's GPG encryption, and a service restart
/// starts unlocked, matching how gnome-keyring treats a fresh
/// login session. A collection lock covers every item in it; an
/// item lock covers just that item.
#[derive(Debug, Default)]
struct LockState {
    collections: HashSet<String>,
    items: HashSet<(String, String)>,
}

// ---------------------------------------------------------------------
// Per-engine method bodies.
//
// Every blocking body that touches a metadata store is written
// once, here, and stamped for both redb engines (see db.rs for
// why both exist). The bodies are the store's original logic; the
// only adaptation is that the `raise_nonexistent_table!` macro
// became the per-engine `table_or` helper (same semantics: a
// missing table is either a caller-chosen early return or the
// NotFound error, via OptionNoneNotFound), and each engine gets
// its own IntoResult flavor converting its errors into the shared
// crate Error.
// ---------------------------------------------------------------------
macro_rules! backend_bodies {
    ($modname:ident, $krate:ident, $($pre:item)*) => {
        pub mod $modname {
            #![allow(clippy::wildcard_imports)]
            use std::{borrow::Cow, collections::HashMap};

            use nanoid::nanoid;
            use $krate::{
                MultimapTableDefinition, ReadableMultimapTable, ReadableTable, TableDefinition,
            };

            use crate::{
                error::{Error, OptionNoneNotFound, Result},
                redb_imps::RedbHashMap,
            };

            use super::NANOID_ALPHABET;

            $($pre)*

            pub type Database = $krate::Database;

            // (key, value) --> secrets
            pub const ATTRIBUTES_TABLE: MultimapTableDefinition<(&str, &str), &str> =
                MultimapTableDefinition::new("attributes");
            pub const ATTRIBUTES_TABLE_REVERSE: TableDefinition<&str, RedbHashMap<&str, &str>> =
                TableDefinition::new("attributes-reverse");

            // collection id --> label (root store) /
            // secret id --> label (attributes store)
            pub const LABELS_TABLE: TableDefinition<&str, &str> =
                TableDefinition::new("labels");
            // collection alias -> id
            pub const ALIASES_TABLE: TableDefinition<&str, &str> =
                TableDefinition::new("aliases");
            // id -> alises
            pub const ALIASES_TABLE_REVERSE: MultimapTableDefinition<&str, &str> =
                MultimapTableDefinition::new("aliases_reverse");

            /// open_table / open_multimap_table with the
            /// table-does-not-exist case mapped to Ok(None) -- the
            /// shape raise_nonexistent_table! produced.
            pub fn table_or<T>(
                result: std::result::Result<T, $krate::TableError>,
            ) -> Result<Option<T>> {
                match result {
                    Ok(t) => Ok(Some(t)),
                    Err($krate::TableError::TableDoesNotExist(_)) => Ok(None),
                    Err(e) => Err(Error::from($krate::Error::from(e))),
                }
            }

            /// search a collection for the given attributes
            /// returns a vec of secret IDs
            pub fn search_collection(
                attrs: &HashMap<String, String>,
                db: &Database,
            ) -> Result<Vec<String>> {
                if attrs.is_empty() {
                    return Ok(vec![]);
                };

                let tx = db.begin_read().into_result()?;
                let Some(attributes) = table_or(tx.open_multimap_table(ATTRIBUTES_TABLE))?
                else {
                    return Ok(vec![]);
                };
                let Some(attributes_reverse) =
                    table_or(tx.open_table(ATTRIBUTES_TABLE_REVERSE))?
                else {
                    return Ok(vec![]);
                };

                let mut attr_iter = attrs.iter();

                // get the secrets which fit the first K/V attr pair
                let initial_matches = attributes
                    .get(
                        attr_iter
                            .next()
                            .map(|(k, v)| (k.as_str(), v.as_str()))
                            .unwrap(),
                    )
                    .into_result()?;

                // filter the items from there
                initial_matches
                    .map(|r| -> Result<_> {
                        let secret_id_guard = r.into_result()?;
                        let secret_id = secret_id_guard.value();
                        // get the attributes for this secret
                        if let Some(secret_attrs) =
                            attributes_reverse.get(secret_id).into_result()?
                        {
                            let secret_attrs = secret_attrs.value();
                            // make sure it's a subset of the remaining `attrs`
                            for (k, v) in attr_iter.clone() {
                                if secret_attrs.get(k.as_str()) != Some(&v.as_str()) {
                                    return Ok(None);
                                };
                            }
                            Ok(Some(secret_id.to_owned()))
                        } else {
                            Ok(None)
                        }
                    })
                    .filter_map(|item| item.transpose())
                    .collect::<Result<Vec<_>>>()
            }

            pub fn get_label(db: &Database, collection_id: &str) -> Result<String> {
                let tx = db.begin_read().into_result()?;
                let table = table_or(tx.open_table(LABELS_TABLE))?.into_not_found()?;
                let label = table
                    .get(collection_id)
                    .into_result()?
                    .into_not_found()?;

                Ok(label.value().to_owned())
            }

            pub fn set_label(db: &Database, collection_id: &str, label: &str) -> Result {
                let tx = db.begin_write().into_result()?;
                let mut table = tx.open_table(LABELS_TABLE).into_result()?;
                table.insert(collection_id, label).into_result()?;
                drop(table);
                tx.commit().into_result()?;
                Ok(())
            }

            /// returns a hashmap of collection id to vec of aliases
            pub fn list_all_aliases(db: &Database) -> Result<HashMap<String, Vec<String>>> {
                // open the aliases table
                let tx = db.begin_read().into_result()?;
                let Some(table) = table_or(tx.open_multimap_table(ALIASES_TABLE_REVERSE))?
                else {
                    return Ok(HashMap::new());
                };
                table
                    .iter()
                    .into_result()?
                    .map(|i| {
                        let (target, aliases) = i.into_result()?;
                        let aliases = aliases
                            .map(|a| Ok(a.into_result()?.value().to_owned()))
                            .collect::<Result<Vec<_>>>()?;
                        Ok((target.value().to_owned(), aliases))
                    })
                    .collect::<Result<_>>()
            }

            /// list the aliases that point to a collection
            pub fn list_aliases_for_collection(
                db: &Database,
                collection_id: &str,
            ) -> Result<Vec<String>> {
                let tx = db.begin_read().into_result()?;

                let aliases_reverse =
                    table_or(tx.open_multimap_table(ALIASES_TABLE_REVERSE))?
                        .into_not_found()?;

                // get the aliases for this collection and stringify each one
                aliases_reverse
                    .get(collection_id)
                    .into_result()?
                    .map(|el| Ok(el.into_result()?.value().to_owned()))
                    .collect::<Result<Vec<_>>>()
            }

            pub fn get_alias(db: &Database, alias: &str) -> Result<String> {
                // open the aliases table
                let tx = db.begin_read().into_result()?;
                let table = table_or(tx.open_table(ALIASES_TABLE))?.into_not_found()?;
                let target = table
                    .get(alias)
                    .into_result()?
                    .into_not_found()?
                    .value()
                    .to_owned();
                Ok(target)
            }

            pub fn set_alias(db: &Database, alias: &str, target: Option<String>) -> Result {
                // open the aliases table
                let tx = db.begin_write().into_result()?;
                let mut aliases = tx.open_table(ALIASES_TABLE).into_result()?;
                let mut aliases_reverse = tx
                    .open_multimap_table(ALIASES_TABLE_REVERSE)
                    .into_result()?;

                // remove this alias from its old target's alias list
                if let Some(old_target) = aliases.get(alias).into_result()? {
                    aliases_reverse
                        .remove(old_target.value(), alias)
                        .into_result()?;
                }

                if let Some(target) = target {
                    aliases.insert(alias, target.as_str()).into_result()?;
                    aliases_reverse
                        .insert(target.as_str(), alias)
                        .into_result()?;
                } else {
                    // remove it
                    aliases.remove(alias).into_result()?;
                }
                drop(aliases);
                drop(aliases_reverse);
                tx.commit().into_result()?;
                Ok(())
            }

            /// the blocking half of SecretStore::create_collection
            pub fn create_collection_record(
                db: &Database,
                label: Option<String>,
                alias: Option<String>,
            ) -> Result<String> {
                let tx = db.begin_write().into_result()?;
                let mut aliases = tx.open_table(ALIASES_TABLE).into_result()?;
                let mut aliases_reverse = tx
                    .open_multimap_table(ALIASES_TABLE_REVERSE)
                    .into_result()?;
                let mut labels = tx.open_table(LABELS_TABLE).into_result()?;

                let had_provided_label = label.is_some();
                let label = label
                    .map(Cow::Owned)
                    .unwrap_or("Untitled Collection".into());

                // an existing alias
                let existing_id = if let Some(alias) = alias.as_ref() {
                    if let Some(collection_id) = aliases.get(alias.as_str()).into_result()? {
                        let id = collection_id.value();

                        // update the label if we were given one or there isn't one already
                        // in the 2nd case, it just becomes Untitled Collection
                        if had_provided_label || labels.get(id).into_result()?.is_none() {
                            labels.insert(id, label.as_ref()).into_result()?;
                        }

                        Some(id.to_string())
                    } else {
                        None
                    }
                } else {
                    None
                };

                // if we couldn't find an existing ID, make a new collection
                let id = if let Some(id) = existing_id {
                    id
                } else {
                    let id = format!("{}_{}", super::slugify(&label), nanoid!(4, &NANOID_ALPHABET));

                    // set the label and alias
                    if let Some(alias) = alias.as_ref() {
                        // remove this alias from its old target's alias list
                        if let Some(old_target) =
                            aliases.insert(alias.as_str(), id.as_str()).into_result()?
                        {
                            aliases_reverse
                                .remove(old_target.value(), alias.as_str())
                                .into_result()?;
                        }
                        aliases_reverse
                            .insert(id.as_str(), alias.as_str())
                            .into_result()?;
                    }
                    labels.insert(id.as_str(), label.as_ref()).into_result()?;

                    id
                };

                drop(aliases);
                drop(aliases_reverse);
                drop(labels);
                tx.commit().into_result()?;

                Ok(id)
            }

            /// the blocking half of SecretStore::delete_collection
            pub fn delete_collection_record(db: &Database, collection_id: &str) -> Result {
                let tx = db.begin_write().into_result()?;

                let mut aliases = tx.open_table(ALIASES_TABLE).into_result()?;
                let mut aliases_reverse = tx
                    .open_multimap_table(ALIASES_TABLE_REVERSE)
                    .into_result()?;
                let mut labels = tx.open_table(LABELS_TABLE).into_result()?;

                // remove each alias
                for alias in aliases_reverse.remove_all(collection_id).into_result()? {
                    aliases.remove(alias.into_result()?.value()).into_result()?;
                }

                // remove the label
                labels.remove(collection_id).into_result()?;

                drop(aliases);
                drop(aliases_reverse);
                drop(labels);

                tx.commit().into_result()?;

                Ok(())
            }

            /// read the attributes for the given secret
            pub fn read_secret_attrs(
                db: &Database,
                secret_id: &str,
            ) -> Result<HashMap<String, String>> {
                let tx = db.begin_read().into_result()?;
                let attributes_table_reverse =
                    table_or(tx.open_table(ATTRIBUTES_TABLE_REVERSE))?.into_not_found()?;

                let attrs_guard = attributes_table_reverse
                    .get(secret_id)
                    .into_result()?
                    .into_not_found()?;
                let attrs = attrs_guard.value();
                Ok(attrs
                    .into_iter()
                    .map(|(k, v)| (k.to_owned(), v.to_owned()))
                    .collect())
            }

            /// remove a secret's attributes (the metadata half of
            /// SecretStore::delete_secret)
            pub fn delete_secret_attrs(db: &Database, secret_id: &str) -> Result<()> {
                let tx = db.begin_write().into_result()?;
                let mut attributes_table = tx.open_multimap_table(ATTRIBUTES_TABLE).into_result()?;
                let mut attributes_table_reverse =
                    tx.open_table(ATTRIBUTES_TABLE_REVERSE).into_result()?;

                // get the attrs for this secret
                let attrs_guard = attributes_table_reverse
                    .remove(secret_id)
                    .into_result()?
                    .into_not_found()?;
                let attrs = attrs_guard.value();
                for (k, v) in attrs {
                    attributes_table.remove((k, v), secret_id).into_result()?;
                }

                drop(attributes_table);
                drop(attrs_guard);
                drop(attributes_table_reverse);
                tx.commit().into_result()?;

                Ok(())
            }

            /// write a new secret's label + attributes (the
            /// metadata half of SecretStore::create_secret)
            pub fn create_secret_record(
                db: &Database,
                secret_id: &str,
                label: Option<String>,
                attributes: &HashMap<String, String>,
            ) -> Result<()> {
                let tx = db.begin_write().into_result()?;
                let mut attributes_table = tx.open_multimap_table(ATTRIBUTES_TABLE).into_result()?;
                let mut attributes_table_reverse =
                    tx.open_table(ATTRIBUTES_TABLE_REVERSE).into_result()?;
                let mut labels_table = tx.open_table(LABELS_TABLE).into_result()?;

                let value = secret_id;

                let label = label
                    .map(Cow::Owned)
                    .unwrap_or_else(|| "Untitled Secret".into());
                labels_table.insert(value, label.as_ref()).into_result()?;

                let attributes_ref = attributes
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_str()))
                    .collect::<HashMap<_, _>>();

                // insert the new attributes
                for (k, v) in attributes {
                    attributes_table
                        .insert((k.as_str(), v.as_str()), value)
                        .into_result()?;
                }
                attributes_table_reverse
                    .insert(value, attributes_ref)
                    .into_result()?;

                drop(attributes_table);
                drop(attributes_table_reverse);
                drop(labels_table);
                tx.commit().into_result()?;

                Ok(())
            }

            pub fn set_secret_label(db: &Database, secret_id: &str, label: &str) -> Result {
                let tx = db.begin_write().into_result()?;
                let mut labels_table = tx.open_table(LABELS_TABLE).into_result()?;

                labels_table.insert(secret_id, label).into_result()?;

                drop(labels_table);
                tx.commit().into_result()?;

                Ok(())
            }

            pub fn get_secret_label(db: &Database, secret_id: &str) -> Result<String> {
                let tx = db.begin_read().into_result()?;
                let labels_table =
                    table_or(tx.open_table(LABELS_TABLE))?.into_not_found()?;

                let label = labels_table
                    .get(secret_id)
                    .into_result()?
                    .into_not_found()?
                    .value()
                    .to_owned();

                Ok(label)
            }

            /// read the attributes for the given secret
            pub fn set_secret_attrs(
                db: &Database,
                secret_id: &str,
                attrs: HashMap<String, String>,
            ) -> Result {
                let tx = db.begin_write().into_result()?;
                let mut attributes_table = tx.open_multimap_table(ATTRIBUTES_TABLE).into_result()?;
                let mut attributes_table_reverse =
                    tx.open_table(ATTRIBUTES_TABLE_REVERSE).into_result()?;

                let attrs_ref = attrs
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_str()))
                    .collect::<HashMap<_, _>>();

                if let Some(old_attrs) = attributes_table_reverse
                    .insert(secret_id, attrs_ref)
                    .into_result()?
                {
                    // remove the old attributes
                    for (k, v) in old_attrs.value() {
                        attributes_table
                            .remove((k, v), secret_id)
                            .into_result()?;
                    }
                }

                // insert the new attributes
                for (k, v) in &attrs {
                    attributes_table
                        .insert((k.as_str(), v.as_str()), secret_id)
                        .into_result()?;
                }

                drop(attributes_table);
                drop(attributes_table_reverse);

                tx.commit().into_result()?;

                Ok(())
            }
        }
    };
}

// The current engine uses error.rs's IntoResult (its errors
// convert into redb::Error); the legacy engine gets the mirror
// trait converting into redb2::Error. Both expose the same
// `.into_result()` call shape the bodies above use. (Brace
// invocation delimiters: rustfmt does not reformat brace macro
// bodies, which the item-list preludes require.)
backend_bodies! { v5, redb, use redb::ReadableDatabase as _; use crate::error::IntoResult; }
backend_bodies! { v2, redb2,
    pub trait IntoResult<T> {
        fn into_result(self) -> Result<T>;
    }
    impl<T, E: Into<redb2::Error>> IntoResult<T> for std::result::Result<T, E> {
        fn into_result(self) -> Result<T> {
            self.map_err(|e| Error::from(Into::<redb2::Error>::into(e)))
        }
    }
}

/// search a collection for the given attributes, on whichever
/// engine the collection's store is open under
pub fn search_collection(attrs: &HashMap<String, String>, db: &Db) -> Result<Vec<String>> {
    match db {
        Db::V5(d) => v5::search_collection(attrs, d),
        Db::V2(d) => v2::search_collection(attrs, d),
    }
}

/// open a db contained within the given PasswordStore (creating
/// or migrating it as needed -- see db.rs)
async fn open_db(pass: &PasswordStore, path: impl AsRef<Path>) -> Result<Db> {
    crate::db::open_db(pass, path.as_ref()).await
}

#[derive(Debug, Clone)]
pub struct SecretStore<'a> {
    pass: &'a PasswordStore,
    collection_dbs: Arc<RwLock<HashMap<String, Db>>>,
    db: Arc<Db>,
    locks: Arc<RwLock<LockState>>,
}

impl<'a> SecretStore<'a> {
    pub async fn new(pass: &'a PasswordStore) -> Result<Self> {
        let collections = Self::get_current_collections(pass).await?;

        let db = open_db(pass, &format!("{PASS_SUBDIR}/collections.redb")).await?;

        let store = Self {
            pass,
            collection_dbs: Arc::new(RwLock::new(collections)),
            db: Arc::new(db),
            locks: Arc::new(RwLock::new(LockState::default())),
        };

        Ok(store)
    }

    async fn get_current_collections(pass: &PasswordStore) -> Result<HashMap<String, Db>> {
        let mut collections = HashMap::new();

        for (_, id) in pass
            .list_items(PASS_SUBDIR)
            .await?
            .into_iter()
            .filter(|(file_type, _)| file_type.is_dir())
        {
            // make the DB for this collection
            let db_path = Path::new(PASS_SUBDIR).join(&id).join(ATTRIBUTES_DB);
            let db = open_db(pass, db_path).await?;
            collections.insert(id, db);
        }

        Ok(collections)
    }

    pub async fn get_label(&self, collection_id: Arc<String>) -> Result<String> {
        let db = self.db.clone();
        spawn_blocking(move || match &*db {
            Db::V5(d) => v5::get_label(d, &collection_id),
            Db::V2(d) => v2::get_label(d, &collection_id),
        })
        .await
        .unwrap()
    }

    pub async fn set_label(&self, collection_id: Arc<String>, label: String) -> Result {
        let db = self.db.clone();
        spawn_blocking(move || match &*db {
            Db::V5(d) => v5::set_label(d, &collection_id, &label),
            Db::V2(d) => v2::set_label(d, &collection_id, &label),
        })
        .await
        .unwrap()
    }

    /// returns a hashmap of collection id to vec of aliases
    pub async fn list_all_aliases(&self) -> Result<HashMap<String, Vec<String>>> {
        let db = self.db.clone();
        spawn_blocking(move || match &*db {
            Db::V5(d) => v5::list_all_aliases(d),
            Db::V2(d) => v2::list_all_aliases(d),
        })
        .await
        .unwrap()
    }

    /// list the aliases that point to a collection
    pub async fn list_aliases_for_collection(
        &self,
        collection_id: Arc<String>,
    ) -> Result<Vec<String>> {
        let db = self.db.clone();
        spawn_blocking(move || match &*db {
            Db::V5(d) => v5::list_aliases_for_collection(d, &collection_id),
            Db::V2(d) => v2::list_aliases_for_collection(d, &collection_id),
        })
        .await
        .unwrap()
    }

    pub async fn get_alias(&self, alias: Arc<String>) -> Result<String> {
        let db = self.db.clone();
        spawn_blocking(move || match &*db {
            Db::V5(d) => v5::get_alias(d, &alias),
            Db::V2(d) => v2::get_alias(d, &alias),
        })
        .await
        .unwrap()
    }

    pub async fn set_alias(&self, alias: Arc<String>, target: Option<String>) -> Result {
        let db = self.db.clone();
        spawn_blocking(move || match &*db {
            Db::V5(d) => v5::set_alias(d, &alias, target.clone()),
            Db::V2(d) => v2::set_alias(d, &alias, target.clone()),
        })
        .await
        .unwrap()
    }

    pub async fn collections(&self) -> Vec<String> {
        self.collection_dbs
            .read()
            .await
            .keys()
            .map(|a| a.to_owned())
            .collect()
    }

    /// create a collection, with an optional label and alias
    /// returns the created collection name
    /// if `label` is `None`, the collection will be called "Unttiled Collection"
    pub async fn create_collection(
        &self,
        label: Option<String>,
        alias: Option<String>,
    ) -> Result<String> {
        // I assume aliases are case sensitive

        let db = self.db.clone();

        let collection_id = spawn_blocking(move || match &*db {
            Db::V5(d) => v5::create_collection_record(d, label.clone(), alias.clone()),
            Db::V2(d) => v2::create_collection_record(d, label.clone(), alias.clone()),
        })
        .await
        .unwrap()?;

        let mut collections = self.collection_dbs.write().await;

        if !collections.contains_key(&collection_id) {
            // we need to actually create this collection

            let mut collection_path = Path::new(PASS_SUBDIR).join(&collection_id);
            self.pass.make_dir(&collection_path).await?;

            collection_path.push(ATTRIBUTES_DB);
            let db = open_db(self.pass, collection_path).await?;

            collections.insert(collection_id.clone(), db);
        }

        Ok(collection_id)
    }

    /// delete a collection and all its secrets
    pub async fn delete_collection(&self, collection_id: Arc<String>) -> Result {
        // remove it from the collection db map
        self.collection_dbs.write().await.remove(&*collection_id);
        // remove the dir
        let collection_path = Path::new(PASS_SUBDIR).join(&*collection_id);
        self.pass.remove_dir(collection_path).await?;

        // a deleted collection takes its lock entries with it
        {
            let mut locks = self.locks.write().await;
            locks.collections.remove(&*collection_id);
            locks.items.retain(|(c, _)| c != &*collection_id);
        }

        let db = self.db.clone();

        // remove entries from our db
        spawn_blocking(move || match &*db {
            Db::V5(d) => v5::delete_collection_record(d, &collection_id),
            Db::V2(d) => v2::delete_collection_record(d, &collection_id),
        })
        .await
        .unwrap()?;

        Ok(())
    }

    /// search all collections for secrets matching the given attributes
    /// returns a map of collection id to items
    pub async fn search_all_collections(
        &self,
        attributes: HashMap<String, String>,
    ) -> Result<HashMap<String, Vec<String>>> {
        let collections = self.collection_dbs.clone();
        spawn_blocking(move || -> Result<_> {
            let cols = collections.blocking_read();
            cols.iter()
                .map(|(id, db)| {
                    // search each collection
                    Ok((id.to_owned(), search_collection(&attributes, db)?))
                })
                .collect()
        })
        .await
        .unwrap()
    }

    /// search the specific collection for secrets matching the given attributes
    pub async fn search_collection(
        &self,
        collection_id: Arc<String>,
        attributes: Arc<HashMap<String, String>>,
    ) -> Result<Vec<String>> {
        let collections = self.collection_dbs.clone();
        spawn_blocking(move || {
            let cols = collections.blocking_read();
            let db = cols.get(collection_id.as_ref()).into_not_found()?;
            search_collection(&attributes, db)
        })
        .await
        .unwrap()
    }

    /// get the filesystem metadata for this collection
    pub async fn stat_collection(&self, collection_id: &str) -> Result<Metadata> {
        // just use the attributes db file rather than actually calculating the last modified date
        let collection_path = Path::new(PASS_SUBDIR)
            .join(collection_id)
            .join(ATTRIBUTES_DB);
        self.pass.stat_file(collection_path).await
    }

    pub async fn list_secrets(&self, collection_id: &str) -> Result<Vec<String>> {
        let collection_path = Path::new(PASS_SUBDIR).join(collection_id);

        Ok(self
            .pass
            .list_items(collection_path)
            .await?
            .into_iter()
            .filter_map(|(file_type, mut name)| {
                if file_type.is_file() && name.ends_with(".gpg") {
                    // remove the ".gpg"
                    name.truncate(name.len() - 4);
                    Some(name)
                } else {
                    None
                }
            })
            .collect())
    }

    /// decrypt a secret stored in the given collection with the given id
    /// if can_prompt is true, a gpg prompt may show
    pub async fn read_secret(
        &self,
        collection_id: &str,
        secret_id: &str,
        can_prompt: bool,
    ) -> Result<Vec<u8>> {
        let secret_path = Path::new(PASS_SUBDIR).join(collection_id).join(secret_id);

        self.pass.read_password(secret_path, can_prompt).await
    }

    /// read the attributes for the given secret
    pub async fn read_secret_attrs(
        &self,
        collection_id: Arc<String>,
        secret_id: Arc<String>,
    ) -> Result<HashMap<String, String>> {
        // delete the attributes
        let collections = self.collection_dbs.clone();
        spawn_blocking(move || {
            let cols = collections.blocking_read();
            let db = cols.get(&*collection_id).into_not_found()?;
            match db {
                Db::V5(d) => v5::read_secret_attrs(d, &secret_id),
                Db::V2(d) => v2::read_secret_attrs(d, &secret_id),
            }
        })
        .await
        .unwrap()
    }

    /// remove a secret and its attributes
    pub async fn delete_secret(
        &self,
        collection_id: Arc<String>,
        secret_id: Arc<String>,
    ) -> Result {
        let secret_path = Path::new(PASS_SUBDIR)
            .join(&*collection_id)
            .join(&*secret_id);

        // delete the password
        self.pass.delete_password(secret_path).await?;

        // a deleted item takes its lock entry with it
        self.locks
            .write()
            .await
            .items
            .remove(&((*collection_id).clone(), (*secret_id).clone()));

        // delete the attributes
        let collections = self.collection_dbs.clone();
        spawn_blocking(move || -> Result<()> {
            let cols = collections.blocking_read();
            let db = cols.get(&*collection_id).into_not_found()?;

            match db {
                Db::V5(d) => v5::delete_secret_attrs(d, &secret_id),
                Db::V2(d) => v2::delete_secret_attrs(d, &secret_id),
            }
        })
        .await
        .unwrap()?;

        Ok(())
    }

    pub async fn stat_secret(&self, collection_id: &str, secret_id: &str) -> Result<Metadata> {
        let secret_path = Path::new(PASS_SUBDIR)
            .join(collection_id)
            .join(format!("{secret_id}.gpg"));

        self.pass.stat_file(secret_path).await
    }

    /// creates a new secret in a collection with the given label, attributes, and value
    /// returns the secret ID
    pub async fn create_secret(
        &self,
        collection_id: Arc<String>,
        label: Option<String>,
        secret: Vec<u8>,
        attributes: Arc<HashMap<String, String>>,
    ) -> Result<String> {
        let collection_dir = Path::new(PASS_SUBDIR).join(&*collection_id);

        let secret_id = nanoid!(8, &NANOID_ALPHABET);

        let secret_path = collection_dir.join(&*secret_id);

        // write the password
        self.pass.write_password(secret_path, secret).await?;

        // write the attributes
        let collections = self.collection_dbs.clone();
        spawn_blocking(move || {
            let cols = collections.blocking_read();

            // get the db or return an error
            let db = cols.get(&*collection_id).into_not_found()?;

            match db {
                Db::V5(d) => v5::create_secret_record(d, &secret_id, label.clone(), &attributes),
                Db::V2(d) => v2::create_secret_record(d, &secret_id, label.clone(), &attributes),
            }?;

            Ok(secret_id)
        })
        .await
        .unwrap()
    }

    pub async fn set_secret(&self, collection_id: &str, secret_id: &str, value: Vec<u8>) -> Result {
        let collection_dir = Path::new(PASS_SUBDIR).join(collection_id);

        let secret_path = collection_dir.join(secret_id);

        // write the password
        self.pass.write_password(secret_path, value).await?;

        Ok(())
    }

    pub async fn set_secret_label(
        &self,
        collection_id: Arc<String>,
        secret_id: Arc<String>,
        label: String,
    ) -> Result {
        // write the attributes
        let collections = self.collection_dbs.clone();
        spawn_blocking(move || {
            let cols = collections.blocking_read();

            // get the db or return an error
            let db = cols.get(&*collection_id).into_not_found()?;

            match db {
                Db::V5(d) => v5::set_secret_label(d, &secret_id, &label),
                Db::V2(d) => v2::set_secret_label(d, &secret_id, &label),
            }
        })
        .await
        .unwrap()
    }

    pub async fn get_secret_label(
        &self,
        collection_id: Arc<String>,
        secret_id: Arc<String>,
    ) -> Result<String> {
        let collections = self.collection_dbs.clone();
        spawn_blocking(move || {
            let cols = collections.blocking_read();

            // get the db or return an error
            let db = cols.get(&*collection_id).into_not_found()?;

            match db {
                Db::V5(d) => v5::get_secret_label(d, &secret_id),
                Db::V2(d) => v2::get_secret_label(d, &secret_id),
            }
        })
        .await
        .unwrap()
    }

    /// read the attributes for the given secret
    pub async fn set_secret_attrs(
        &self,
        collection_id: Arc<String>,
        secret_id: Arc<String>,
        attrs: HashMap<String, String>,
    ) -> Result {
        let collections = self.collection_dbs.clone();
        spawn_blocking(move || {
            let cols = collections.blocking_read();
            let db = cols.get(&*collection_id).into_not_found()?;
            match db {
                Db::V5(d) => v5::set_secret_attrs(d, &secret_id, attrs.clone()),
                Db::V2(d) => v2::set_secret_attrs(d, &secret_id, attrs.clone()),
            }
        })
        .await
        .unwrap()
    }

    // ---- Locks (Secret Service spec section 8) ----

    pub async fn is_collection_locked(&self, collection_id: &str) -> bool {
        self.locks.read().await.collections.contains(collection_id)
    }

    /// An item is locked when it carries an individual lock OR its
    /// collection is locked.
    pub async fn is_item_locked(&self, collection_id: &str, secret_id: &str) -> bool {
        let locks = self.locks.read().await;
        locks.collections.contains(collection_id)
            || locks
                .items
                .contains(&(collection_id.to_string(), secret_id.to_string()))
    }

    /// Lock the given collections. Locking an already-locked
    /// collection is a no-op (the spec returns it as locked).
    pub async fn lock_collections(&self, collection_ids: &[String]) {
        let mut locks = self.locks.write().await;
        for id in collection_ids {
            locks.collections.insert(id.clone());
        }
    }

    pub async fn unlock_collections(&self, collection_ids: &[String]) {
        let mut locks = self.locks.write().await;
        for id in collection_ids {
            locks.collections.remove(id);
        }
    }

    pub async fn lock_items(&self, items: &[(String, String)]) {
        let mut locks = self.locks.write().await;
        for item in items {
            locks.items.insert(item.clone());
        }
    }

    pub async fn unlock_items(&self, items: &[(String, String)]) {
        let mut locks = self.locks.write().await;
        for item in items {
            locks.items.remove(item);
        }
    }

    /// Lock every existing collection (LockService).
    pub async fn lock_all_collections(&self) {
        let ids = self.collections().await;
        self.lock_collections(&ids).await;
    }

    /// The currently locked collection ids.
    pub async fn locked_collections(&self) -> Vec<String> {
        self.locks
            .read()
            .await
            .collections
            .iter()
            .cloned()
            .collect()
    }

    /// The currently item-locked (collection, secret) pairs whose
    /// lock is individual (their collection is not itself locked).
    pub async fn individually_locked_items(&self) -> Vec<(String, String)> {
        let locks = self.locks.read().await;
        locks
            .items
            .iter()
            .filter(|(collection, _)| !locks.collections.contains(collection))
            .cloned()
            .collect()
    }

    /// Attempt to authenticate a collection unlock by decrypting
    /// one of its secrets with prompting enabled: the pass store's
    /// GPG layer is what actually prompts the user (gpg-agent
    /// pinentry). An empty collection needs no authentication. Any
    /// failure -- the user cancelling the pinentry, an
    /// undecryptable secret -- reports false; unlocking fails
    /// closed.
    pub async fn probe_unlock_collection(&self, collection_id: &str) -> bool {
        let secrets = match self.list_secrets(collection_id).await {
            Ok(secrets) => secrets,
            Err(_) => return false,
        };
        let Some(secret_id) = secrets.into_iter().next() else {
            return true;
        };
        self.read_secret(collection_id, &secret_id, true)
            .await
            .is_ok()
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    // Validation: slugify lowercases ASCII words and joins them
    // with single underscores. These outputs are collection IDs on
    // disk — changing them would orphan existing collections, so
    // the current semantics are pinned here deliberately.
    #[test]
    fn slugify_words() {
        assert_eq!(slugify("Default Collection"), "default_collection");
        assert_eq!(slugify("login"), "login");
        assert_eq!(slugify("My 2nd Vault!"), "my_2nd_vault_");
        assert_eq!(slugify("UPPER lower"), "upper_lower");
    }

    // Validation: separator runs collapse to one underscore and a
    // leading separator produces none.
    #[test]
    fn slugify_separator_runs() {
        assert_eq!(slugify("a---b___c"), "a_b_c");
        assert_eq!(slugify("  padded"), "padded");
        assert_eq!(slugify("a / b / c"), "a_b_c");
    }

    // Adversarial: empty and separator-only inputs yield an empty
    // slug (callers must reject it), and non-ASCII letters act as
    // separators rather than leaking multi-byte UTF-8 into a slug
    // the implementation builds as bytes.
    #[test]
    fn slugify_adversarial_inputs() {
        assert_eq!(slugify(""), "");
        assert_eq!(slugify("!!!"), "");
        assert_eq!(slugify("café"), "caf_");
        assert_eq!(slugify("naïve vault"), "na_ve_vault");
    }

    // ---- store-level tests: tempdir-backed PasswordStore, no gpg ----

    fn unique_temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "qompass-hold-store-test-{}-{}",
            std::process::id(),
            tag
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp store dir");
        dir
    }

    async fn test_store(tag: &str) -> (PathBuf, SecretStore<'static>) {
        let dir = unique_temp_dir(tag);
        let pass: &'static PasswordStore =
            Box::leak(Box::new(PasswordStore::for_test(dir.clone())));
        let store = SecretStore::new(pass).await.expect("open test store");
        (dir, store)
    }

    // Validation: a created collection is listed, carries its label,
    // and resolves through its alias in both directions.
    #[tokio::test]
    async fn collection_create_label_alias_roundtrip() {
        let (dir, store) = test_store("roundtrip").await;
        let id = store
            .create_collection(
                Some("Test Collection".to_owned()),
                Some("default".to_owned()),
            )
            .await
            .expect("create collection");

        assert!(store.collections().await.contains(&id));
        let arc_id = Arc::new(id.clone());
        assert_eq!(
            store.get_label(arc_id.clone()).await.unwrap(),
            "Test Collection"
        );
        assert_eq!(
            store
                .get_alias(Arc::new("default".to_owned()))
                .await
                .unwrap(),
            id
        );
        assert_eq!(
            store
                .list_aliases_for_collection(arc_id.clone())
                .await
                .unwrap(),
            vec!["default".to_owned()]
        );
        assert_eq!(
            store
                .list_all_aliases()
                .await
                .unwrap()
                .get(&id)
                .map(Vec::as_slice),
            Some(["default".to_owned()].as_slice())
        );

        store
            .set_label(arc_id.clone(), "Renamed".to_owned())
            .await
            .unwrap();
        assert_eq!(store.get_label(arc_id).await.unwrap(), "Renamed");

        let _ = std::fs::remove_dir_all(&dir);
    }

    // Lifecycle: after deletion the collection is gone from the
    // listing and its label no longer resolves.
    #[tokio::test]
    async fn collection_delete_removes_it() {
        let (dir, store) = test_store("delete").await;
        let id = store
            .create_collection(Some("Doomed".to_owned()), None)
            .await
            .unwrap();
        let arc_id = Arc::new(id.clone());
        store.delete_collection(arc_id.clone()).await.unwrap();
        assert!(!store.collections().await.contains(&id));
        assert!(store.get_label(arc_id).await.is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Adversarial: lookups for collections and aliases that were
    // never created are errors, not empty successes.
    #[tokio::test]
    async fn unknown_collection_and_alias_lookups_error() {
        let (dir, store) = test_store("unknown").await;
        assert!(store.get_label(Arc::new("nope".to_owned())).await.is_err());
        assert!(store.get_alias(Arc::new("nope".to_owned())).await.is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn populate_search_db(db: &redb::Database) {
        use super::v5::{ATTRIBUTES_TABLE, ATTRIBUTES_TABLE_REVERSE};

        let tx = db.begin_write().expect("begin write");
        {
            let mut fwd = tx.open_multimap_table(ATTRIBUTES_TABLE).expect("fwd table");
            fwd.insert(("service", "mail"), "secret-1").expect("fwd 1");
            fwd.insert(("service", "calendar"), "secret-2")
                .expect("fwd 2");
            fwd.insert(("user", "matt"), "secret-1").expect("fwd 3");
            let mut rev = tx.open_table(ATTRIBUTES_TABLE_REVERSE).expect("rev table");
            rev.insert(
                "secret-1",
                [("service", "mail"), ("user", "matt")]
                    .into_iter()
                    .collect::<HashMap<_, _>>(),
            )
            .expect("rev 1");
            rev.insert(
                "secret-2",
                [("service", "calendar")]
                    .into_iter()
                    .collect::<HashMap<_, _>>(),
            )
            .expect("rev 2");
        }
        tx.commit().expect("commit");
    }

    fn attrs(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    // Validation: attribute search matches on a subset of a secret's
    // attributes and returns exactly the matching secret IDs.
    #[tokio::test]
    async fn search_collection_matches_attribute_subsets() {
        let dir = unique_temp_dir("search");
        let pass = PasswordStore::for_test(dir.clone());
        let db = open_db(&pass, "search-fixture.redb").await.unwrap();
        let Db::V5(raw) = &db else {
            panic!("a fresh store must open under the current engine");
        };
        populate_search_db(raw);

        assert_eq!(
            search_collection(&attrs(&[("service", "mail")]), &db).unwrap(),
            vec!["secret-1".to_owned()]
        );
        assert_eq!(
            search_collection(&attrs(&[("service", "mail"), ("user", "matt")]), &db).unwrap(),
            vec!["secret-1".to_owned()]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Adversarial: a non-matching value in any attribute excludes
    // the secret; unknown keys match nothing; an empty attribute set
    // matches nothing (the free function's contract -- the store
    // level search_all_collections owns the match-all case); and a
    // database whose tables were never created searches as empty,
    // not as an error.
    #[tokio::test]
    async fn search_collection_excludes_and_empty_cases() {
        let dir = unique_temp_dir("search-adv");
        let pass = PasswordStore::for_test(dir.clone());
        let db = open_db(&pass, "search-fixture.redb").await.unwrap();
        let Db::V5(raw) = &db else {
            panic!("a fresh store must open under the current engine");
        };
        populate_search_db(raw);

        assert!(
            search_collection(&attrs(&[("service", "mail"), ("user", "eve")]), &db)
                .unwrap()
                .is_empty()
        );
        assert!(
            search_collection(&attrs(&[("unknown", "key")]), &db)
                .unwrap()
                .is_empty()
        );
        assert!(search_collection(&attrs(&[]), &db).unwrap().is_empty());

        let empty_db = open_db(&pass, "never-populated.redb").await.unwrap();
        assert!(
            search_collection(&attrs(&[("service", "mail")]), &empty_db)
                .unwrap()
                .is_empty()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- lock tests (Secret Service spec section 8) ----

    // Validation: collection lock semantics -- locking covers the
    // collection and its items, unlocking reverses it, and both
    // operations are idempotent (already-locked /
    // already-unlocked are no-ops, per the spec).
    #[tokio::test]
    async fn collection_lock_semantics() {
        let (dir, store) = test_store("lock-semantics").await;
        let id = store
            .create_collection(Some("Vault".to_owned()), None)
            .await
            .unwrap();

        assert!(!store.is_collection_locked(&id).await);
        assert!(!store.is_item_locked(&id, "s1").await);

        store.lock_collections(std::slice::from_ref(&id)).await;
        store.lock_collections(std::slice::from_ref(&id)).await; // double-lock: no-op
        assert!(store.is_collection_locked(&id).await);
        assert!(
            store.is_item_locked(&id, "s1").await,
            "collection lock covers items"
        );

        store.unlock_collections(std::slice::from_ref(&id)).await;
        store.unlock_collections(std::slice::from_ref(&id)).await; // double-unlock: no-op
        assert!(!store.is_collection_locked(&id).await);
        assert!(!store.is_item_locked(&id, "s1").await);

        let _ = std::fs::remove_dir_all(&dir);
    }

    // Validation: an item lock is independent of the collection
    // lock -- it survives the collection being locked and
    // unlocked, and does not lock sibling items.
    #[tokio::test]
    async fn item_lock_is_independent() {
        let (dir, store) = test_store("item-lock").await;
        let id = store
            .create_collection(Some("Vault".to_owned()), None)
            .await
            .unwrap();
        let item = (id.clone(), "s1".to_string());

        store.lock_items(std::slice::from_ref(&item)).await;
        assert!(store.is_item_locked(&id, "s1").await);
        assert!(!store.is_item_locked(&id, "s2").await);
        assert!(!store.is_collection_locked(&id).await);

        // collection lock + unlock must not clear the item lock
        store.lock_collections(std::slice::from_ref(&id)).await;
        store.unlock_collections(std::slice::from_ref(&id)).await;
        assert!(store.is_item_locked(&id, "s1").await);

        store.unlock_items(&[item]).await;
        assert!(!store.is_item_locked(&id, "s1").await);

        let _ = std::fs::remove_dir_all(&dir);
    }

    // Validation: lock_all_collections locks every existing
    // collection (LockService semantics) and locked_collections
    // reports them; a collection created afterwards starts
    // unlocked.
    #[tokio::test]
    async fn lock_all_and_locked_collections() {
        let (dir, store) = test_store("lock-all").await;
        let a = store
            .create_collection(Some("A".to_owned()), None)
            .await
            .unwrap();
        let b = store
            .create_collection(Some("B".to_owned()), None)
            .await
            .unwrap();

        store.lock_all_collections().await;
        let mut locked = store.locked_collections().await;
        locked.sort();
        let mut expected = vec![a, b];
        expected.sort();
        assert_eq!(locked, expected);

        let c = store
            .create_collection(Some("C".to_owned()), None)
            .await
            .unwrap();
        assert!(!store.is_collection_locked(&c).await);

        let _ = std::fs::remove_dir_all(&dir);
    }

    // Validation: deleting a collection clears its lock entries,
    // so a stale lock can never attach to a future collection.
    #[tokio::test]
    async fn delete_collection_clears_locks() {
        let (dir, store) = test_store("delete-locks").await;
        let id = store
            .create_collection(Some("Vault".to_owned()), None)
            .await
            .unwrap();
        store.lock_collections(std::slice::from_ref(&id)).await;
        store.lock_items(&[(id.clone(), "s1".to_string())]).await;
        store.delete_collection(Arc::new(id.clone())).await.unwrap();
        assert!(!store.is_collection_locked(&id).await);
        assert!(!store.is_item_locked(&id, "s1").await);
        assert!(store.locked_collections().await.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    // Validation: an empty collection probes as unlockable (no
    // secret needs decrypting, so no prompt is required).
    #[tokio::test]
    async fn probe_empty_collection_unlocks() {
        let (dir, store) = test_store("probe-empty").await;
        let id = store
            .create_collection(Some("Vault".to_owned()), None)
            .await
            .unwrap();
        assert!(store.probe_unlock_collection(&id).await);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Adversarial: a collection whose only secret file is garbage
    // (not a decryptable GPG message) probes as NOT unlockable --
    // the unlock fails closed instead of waving the lock through.
    #[tokio::test]
    async fn probe_undecryptable_collection_fails_closed() {
        let (dir, store) = test_store("probe-broken").await;
        let id = store
            .create_collection(Some("Vault".to_owned()), None)
            .await
            .unwrap();
        std::fs::write(
            dir.join(PASS_SUBDIR).join(&id).join("sX.gpg"),
            b"this is not a gpg message",
        )
        .unwrap();

        assert!(!store.probe_unlock_collection(&id).await);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
