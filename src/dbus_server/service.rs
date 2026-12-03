//qompassai/qompass-hold/src/dbus_server/service.rs
use std::{collections::HashMap, sync::Arc};

use nanoid::nanoid;
use zbus::{
    Connection, ObjectPath, ObjectServer, OwnedObjectPath, OwnedVariant as OwnedValue,
    Variant as Value, fdo, interface, message::Header, object_server::SignalEmitter,
};

use crate::{
    crypto,
    error::{Error, OptionNoneNotFound, Result},
    pass::PasswordStore,
    secret_store::{NANOID_ALPHABET, SecretStore, slugify},
};

use super::{
    collection::Collection,
    item::Item,
    prompt::{PromptTarget, UnlockPrompt},
    session::{Session, SessionAlgorithm},
    utils::{
        EMPTY_PATH, Secret, alias_path, collection_path, prompt_path, secret_alias_path,
        secret_path, session_path, try_interface,
    },
};

#[derive(Debug)]
pub struct Service<'a> {
    store: SecretStore<'a>,
}

impl Service<'static> {
    pub async fn init(connection: Connection, pass: &'static PasswordStore) -> Result<Self> {
        let store = SecretStore::new(pass).await?;

        {
            let object_server = connection.object_server();

            let mut aliases = store.list_all_aliases().await?;

            if !aliases.contains_key("default") {
                let id = store
                    .create_collection(Some("Default".into()), Some("default".into()))
                    .await?;
                aliases.insert(id, vec!["default".into()]);
            }

            for collection in store.collections().await {
                let collection_aliases = aliases.remove(&collection).into_iter().flatten();
                let path = collection_path(&collection).unwrap();

                let collection_id = Arc::new(collection);

                let secrets: Vec<_> = store
                    .list_secrets(&collection_id)
                    .await?
                    .into_iter()
                    .map(|id| Item {
                        store: store.clone(),
                        id: Arc::new(id),
                        collection_id: collection_id.clone(),
                    })
                    .collect();

                for secret in &secrets {
                    if let Some(path) = secret_path(&*collection_id, &*secret.id) {
                        object_server.at(path, secret.clone()).await?;
                    }
                }

                let c = Collection {
                    store: store.clone(),
                    id: collection_id,
                };

                for alias in collection_aliases {
                    if let Some(path) = alias_path(&alias) {
                        object_server.at(path, c.clone()).await?;
                    }
                    for secret in &secrets {
                        if let Some(path) = secret_alias_path(&alias, &*secret.id) {
                            object_server.at(path, secret.clone()).await?;
                        }
                    }
                }
                object_server.at(path, c).await?;
            }
        }

        Ok(Service { store })
    }

    fn make_collection(&self, name: String) -> Collection<'static> {
        Collection {
            id: Arc::new(name),
            store: self.store.clone(),
        }
    }

    /// Resolve a client-supplied object path (collection or item,
    /// addressed directly or through an alias) to the collection
    /// or item it names. Nonexistent objects resolve to None and
    /// are skipped by the Lock/Unlock methods, matching how other
    /// Secret Service implementations treat stale paths.
    async fn resolve_target(&self, path: &str) -> Option<ResolvedTarget> {
        let rest = path.strip_prefix("/org/freedesktop/secrets/")?;
        let mut parts = rest.split('/');
        let collection_id = match parts.next()? {
            "collection" => parts.next()?.to_owned(),
            "aliases" => {
                let alias = parts.next()?;
                self.store
                    .get_alias(Arc::new(alias.to_owned()))
                    .await
                    .ok()?
            }
            _ => return None,
        };
        if !self.store.collections().await.contains(&collection_id) {
            return None;
        }
        match parts.next() {
            None => Some(ResolvedTarget::Collection(collection_id)),
            Some(secret) => {
                if parts.next().is_some() {
                    return None;
                }
                let secrets = self.store.list_secrets(&collection_id).await.ok()?;
                if secrets.iter().any(|s| s == secret) {
                    Some(ResolvedTarget::Item(collection_id, secret.to_owned()))
                } else {
                    None
                }
            }
        }
    }

    /// Register an UnlockPrompt for the given targets and return
    /// its path, or EMPTY_PATH if registration fails.
    async fn make_prompt(
        &self,
        targets: Vec<PromptTarget>,
        header: &Header<'_>,
        object_server: &ObjectServer,
        connection: &Connection,
    ) -> ObjectPath<'_> {
        let Some(client_name) = header.sender() else {
            return EMPTY_PATH;
        };
        let prompt_id = nanoid!(8, &NANOID_ALPHABET);
        let Some(path) = prompt_path(prompt_id) else {
            return EMPTY_PATH;
        };
        let prompt = UnlockPrompt::new(
            self.store.clone(),
            targets,
            client_name.to_owned().into(),
            object_server.clone(),
            connection.clone(),
            path.clone().into(),
        );
        match object_server.at(&path, prompt).await {
            Ok(_) => path,
            Err(e) => {
                eprintln!("qompass-hold: could not register unlock prompt: {e}");
                EMPTY_PATH
            }
        }
    }
}

/// A Lock/Unlock target, resolved from a client object path.
enum ResolvedTarget {
    Collection(String),
    Item(String, String),
}

#[interface(name = "org.freedesktop.Secret.Service")]
impl Service<'static> {
    async fn open_session(
        &self,
        algorithm: String,
        input: OwnedValue,
        #[zbus(header)] header: Header<'_>,
        #[zbus(object_server)] object_server: &ObjectServer,
        #[zbus(connection)] connection: &Connection,
    ) -> fdo::Result<(Value<'_>, ObjectPath<'_>)> {
        let client_name = header.sender().unwrap().to_owned().into();
        match &*algorithm {
            "plain" => {
                let id = nanoid!(8, &NANOID_ALPHABET);
                let path = session_path(id).unwrap();
                let session = Session::new(
                    SessionAlgorithm::Plain,
                    client_name,
                    path.clone().into(),
                    connection.clone(),
                );
                object_server.at(&path, session).await?;
                Ok(("".into(), path))
            }
            // Secret Service spec section 7.3: Diffie-Hellman in
            // the 1024-bit Second Oakley Group, HKDF-SHA256 key
            // derivation, AES-128-CBC transfer (see crypto.rs).
            _ if algorithm == crypto::DH_ALGORITHM => {
                // the client's public value: an array of bytes
                let client_public: Vec<u8> = {
                    let value: &Value<'_> = &input;
                    match value {
                        Value::Array(arr) => {
                            let mut out = Vec::new();
                            for el in arr.iter() {
                                match el {
                                    Value::U8(b) => out.push(*b),
                                    _ => {
                                        return Err(fdo::Error::InvalidArgs(
                                            "DH session input must be an array of bytes".into(),
                                        ));
                                    }
                                }
                            }
                            out
                        }
                        _ => {
                            return Err(fdo::Error::InvalidArgs(
                                "DH session input must be an array of bytes".into(),
                            ));
                        }
                    }
                };
                let key_pair =
                    crypto::generate_key_pair().map_err(|e| fdo::Error::Failed(e.to_string()))?;
                // an out-of-range client value is the client's bad
                // argument (Error::Crypto maps to InvalidArgs)
                let key = crypto::derive_session_key(&key_pair.private, &client_public)
                    .map_err(fdo::Error::from)?;
                let id = nanoid!(8, &NANOID_ALPHABET);
                let path = session_path(id).unwrap();
                let session = Session::new(
                    SessionAlgorithm::Dh { key },
                    client_name,
                    path.clone().into(),
                    connection.clone(),
                );
                object_server.at(&path, session).await?;
                Ok((key_pair.public.into(), path))
            }
            _ => Err(fdo::Error::NotSupported(
                "Algorithm is not supported".into(),
            )),
        }
    }

    async fn create_collection(
        &self,
        properties: HashMap<String, OwnedValue>,
        alias: String,
        #[zbus(signal_emitter)] signal: SignalEmitter<'_>,
        #[zbus(object_server)] object_server: &ObjectServer,
    ) -> Result<(ObjectPath<'_>, ObjectPath<'_>)> {
        let label: Option<String> = properties
            .get("org.freedesktop.Secret.Collection.Label")
            .and_then(|v| v.downcast_ref().ok());

        let alias = slugify(&alias);

        let alias = if alias.is_empty() { None } else { Some(alias) };

        let id = self.store.create_collection(label, alias.clone()).await?;
        let collection_path = collection_path(&id).unwrap();

        // if the collection here doesn't exist, create it and handle alises
        // the only reason it might exist is if they supplied an existing alias
        if try_interface(
            object_server
                .interface::<_, Collection>(&collection_path)
                .await,
        )?
        .is_none()
        {
            let c = self.make_collection(id);

            object_server.at(&collection_path, c.clone()).await?;

            // if they supplied an alias, handle it
            if let Some(alias) = alias {
                let alias_path = alias_path(&alias).unwrap();
                // remove the alias at this point
                try_interface(object_server.remove::<Collection, _>(&alias_path).await)?;

                object_server.at(&alias_path, c).await?;
            }

            Self::collection_created(&signal, collection_path.clone()).await?;
        }

        Ok((collection_path, EMPTY_PATH))
    }

    async fn search_items(
        &self,
        attributes: HashMap<String, String>,
    ) -> Result<(Vec<ObjectPath<'_>>, Vec<ObjectPath<'_>>)> {
        let items = self.store.search_all_collections(attributes).await?;
        // the spec returns unlocked and locked items separately
        let mut unlocked = vec![];
        let mut locked = vec![];
        for (col, secrets) in items {
            for secret in secrets {
                if let Some(path) = secret_path(&col, &secret) {
                    if self.store.is_item_locked(&col, &secret).await {
                        locked.push(path);
                    } else {
                        unlocked.push(path);
                    }
                }
            }
        }
        Ok((unlocked, locked))
    }

    /// Lock the given collections and items (spec section 8).
    /// Objects that don't exist are skipped; the ones that were
    /// locked (or were already locked) are returned.
    async fn lock(&self, objects: Vec<OwnedObjectPath>) -> (Vec<ObjectPath<'_>>, ObjectPath<'_>) {
        let mut locked = vec![];
        let mut collection_ids = vec![];
        let mut item_keys = vec![];
        for obj in &objects {
            match self.resolve_target(obj.as_str()).await {
                Some(ResolvedTarget::Collection(id)) => {
                    if let Some(path) = collection_path(&id) {
                        locked.push(path);
                    }
                    collection_ids.push(id);
                }
                Some(ResolvedTarget::Item(collection, secret)) => {
                    if let Some(path) = secret_path(&collection, &secret) {
                        locked.push(path);
                    }
                    item_keys.push((collection, secret));
                }
                None => {}
            }
        }
        self.store.lock_collections(&collection_ids).await;
        self.store.lock_items(&item_keys).await;
        (locked, EMPTY_PATH)
    }

    /// Unlock the given collections and items (spec section 8).
    /// Objects that are not locked are returned immediately.
    /// Item-only locks also clear immediately (no authentication
    /// is needed to undo them in this service's model: the lock is
    /// advisory state, and the GPG layer remains the actual
    /// protection). Locked collections need authentication, so
    /// they are grouped into a single Prompt object; driving that
    /// prompt is what unlocks them.
    async fn unlock(
        &self,
        objects: Vec<OwnedObjectPath>,
        #[zbus(header)] header: Header<'_>,
        #[zbus(object_server)] object_server: &ObjectServer,
        #[zbus(connection)] connection: &Connection,
    ) -> (Vec<OwnedObjectPath>, ObjectPath<'_>) {
        let mut unlocked: Vec<OwnedObjectPath> = vec![];
        let mut item_only: Vec<(String, String)> = vec![];
        let mut targets: Vec<PromptTarget> = vec![];

        // group helper: find or create the prompt target for a collection
        fn target_for<'t>(
            targets: &'t mut Vec<PromptTarget>,
            collection_id: &str,
        ) -> &'t mut PromptTarget {
            let pos = targets
                .iter()
                .position(|t| t.collection_id == collection_id)
                .unwrap_or_else(|| {
                    targets.push(PromptTarget {
                        collection_id: collection_id.to_owned(),
                        requested_paths: vec![],
                        item_ids: vec![],
                    });
                    targets.len() - 1
                });
            &mut targets[pos]
        }

        for obj in &objects {
            match self.resolve_target(obj.as_str()).await {
                Some(ResolvedTarget::Collection(id)) => {
                    if self.store.is_collection_locked(&id).await {
                        if let Some(path) = collection_path(&id) {
                            target_for(&mut targets, &id)
                                .requested_paths
                                .push(path.into());
                        }
                    } else if let Some(path) = collection_path(&id) {
                        unlocked.push(path.into());
                    }
                }
                Some(ResolvedTarget::Item(collection, secret)) => {
                    if !self.store.is_item_locked(&collection, &secret).await {
                        if let Some(path) = secret_path(&collection, &secret) {
                            unlocked.push(path.into());
                        }
                    } else if self.store.is_collection_locked(&collection).await {
                        let target = target_for(&mut targets, &collection);
                        if let Some(path) = secret_path(&collection, &secret) {
                            target.requested_paths.push(path.into());
                        }
                        target.item_ids.push(secret);
                    } else {
                        item_only.push((collection.clone(), secret.clone()));
                        if let Some(path) = secret_path(&collection, &secret) {
                            unlocked.push(path.into());
                        }
                    }
                }
                None => {}
            }
        }

        self.store.unlock_items(&item_only).await;

        if targets.is_empty() {
            (unlocked, EMPTY_PATH)
        } else {
            let prompt = self
                .make_prompt(targets, &header, object_server, connection)
                .await;
            (unlocked, prompt)
        }
    }

    /// Lock every collection in the service (spec section 8).
    async fn lock_service(&self) {
        self.store.lock_all_collections().await;
    }

    /// Unlock the whole service (spec section 8): item-only locks
    /// clear immediately; every locked collection goes through a
    /// single prompt. Returns the prompt path, or "/" when
    /// nothing needed prompting.
    async fn unlock_service(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(object_server)] object_server: &ObjectServer,
        #[zbus(connection)] connection: &Connection,
    ) -> ObjectPath<'_> {
        let item_only = self.store.individually_locked_items().await;
        self.store.unlock_items(&item_only).await;

        let locked = self.store.locked_collections().await;
        if locked.is_empty() {
            return EMPTY_PATH;
        }
        let targets = locked
            .into_iter()
            .map(|id| {
                let requested_paths = collection_path(&id)
                    .map(|p| vec![p.into()])
                    .unwrap_or_default();
                PromptTarget {
                    collection_id: id,
                    requested_paths,
                    item_ids: vec![],
                }
            })
            .collect();
        self.make_prompt(targets, &header, object_server, connection)
            .await
    }

    async fn get_secrets(
        &self,
        items: Vec<ObjectPath<'_>>,
        session: ObjectPath<'_>,
        #[zbus(object_server)] object_server: &ObjectServer,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<HashMap<OwnedObjectPath, Secret>> {
        let session_ref = try_interface(object_server.interface::<_, Session>(&session).await)?
            .ok_or(Error::InvalidSession)?;
        let session = session_ref.get().await;

        let mut results = HashMap::with_capacity(items.len());

        for item_path in items {
            let item_ref = try_interface(object_server.interface::<_, Item>(&item_path).await)?
                .into_not_found()?;
            let secret = item_ref
                .get()
                .await
                .read_with_session(&header, &session)
                .await?;
            results.insert(item_path.into(), secret);
        }

        Ok(results)
    }

    async fn read_alias(&self, name: String) -> Result<ObjectPath<'_>> {
        let alias = slugify(&name);

        if let Some(target) = collection_path(self.store.get_alias(Arc::new(alias)).await?) {
            Ok(target)
        } else {
            Ok(EMPTY_PATH)
        }
    }

    async fn set_alias(
        &self,
        name: String,
        collection: OwnedObjectPath,
        #[zbus(object_server)] object_server: &ObjectServer,
    ) -> Result<()> {
        let alias = Arc::new(slugify(&name));

        let alias_path = alias_path(&alias).unwrap();

        let collection = collection.as_ref();

        // remove the alias at this point
        try_interface(object_server.remove::<Collection, _>(&alias_path).await)?;

        // remove all secrets under this alias
        if let Ok(old_target) = self.store.get_alias(alias.clone()).await {
            let secrets = self.store.list_secrets(&old_target).await?;

            for secret in secrets {
                if let Some(path) = secret_alias_path(&*alias, &secret) {
                    try_interface(object_server.remove::<Item, _>(&path).await)?;
                }
            }
        }

        let target_collection_id = if collection == EMPTY_PATH {
            None
        } else {
            let collection_interface = object_server
                .interface::<_, Collection>(&collection)
                .await?
                .get()
                .await
                .to_owned();
            object_server.at(&alias_path, collection_interface).await?;

            // get just the ID
            let collection_id = collection
                .strip_prefix("/org/freedesktop/secrets/collection/")
                .map(|s| s.to_string());

            if let Some(id) = &collection_id {
                // add secrets under this alias
                for secret in self.store.list_secrets(id).await? {
                    if let Some(path) = secret_alias_path(&*alias, &secret)
                        && let Some(item) =
                            try_interface(object_server.interface::<_, Item>(&path).await)?
                    {
                        object_server.at(&path, item.get().await.to_owned()).await?;
                    }
                }
            }

            collection_id
        };
        // save this persistently
        self.store.set_alias(alias, target_collection_id).await?;
        Ok(())
    }

    #[zbus(property)]
    async fn collections(&self) -> Vec<ObjectPath<'_>> {
        self.store
            .collections()
            .await
            .into_iter()
            .filter_map(collection_path)
            .collect()
    }

    // signals

    #[zbus(signal)]
    async fn collection_created(ctx: &SignalEmitter<'_>, path: ObjectPath<'_>) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn collection_deleted(ctx: &SignalEmitter<'_>, path: ObjectPath<'_>) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn collection_modified(ctx: &SignalEmitter<'_>, path: ObjectPath<'_>)
    -> zbus::Result<()>;
}
