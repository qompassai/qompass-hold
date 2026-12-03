//qompassai/qompass-hold/src/dbus_server/prompt.rs
//! The Secret Service Prompt object (spec section 9,
//! interface org.freedesktop.Secret.Prompt).
//!
//! A prompt is created by an Unlock call for objects that cannot
//! be unlocked immediately -- here, collections whose lock must be
//! lifted by authenticating. In this service the authentication
//! IS the pass store's own protection: "prompting" probes the
//! collection by decrypting one of its secrets, which makes
//! gpg-agent present its pinentry dialog to the user. If the
//! probe decrypts, the collection unlocks; if it fails (the user
//! cancelled the pinentry, or decryption is impossible), the
//! prompt completes as dismissed.
//!
//! Spec semantics implemented: Prompt(window-id) starts the
//! prompt, Dismiss() abandons it, the Completed signal carries
//! (dismissed, result) where result is the list of object paths
//! that were unlocked, a prompt is invalid after it completes,
//! and a prompt dies with the client connection that requested it
//! (the same lifecycle rule this service already applies to
//! sessions).

use std::sync::Mutex;

use futures_util::StreamExt;
use zbus::{
    Connection, ObjectPath, ObjectServer, OwnedObjectPath, OwnedVariant as OwnedValue,
    Variant as Value,
    fdo::{self, DBusProxy},
    interface,
    message::Header,
    names::OwnedUniqueName,
    object_server::SignalEmitter,
};

use crate::secret_store::SecretStore;

/// One collection a prompt is responsible for, with every object
/// path the client originally asked to unlock through it (the
/// collection itself and/or items inside it) and the ids of any
/// of those items that also carry an individual lock. The
/// Completed result carries the original paths.
#[derive(Debug)]
pub struct PromptTarget {
    pub collection_id: String,
    pub requested_paths: Vec<OwnedObjectPath>,
    pub item_ids: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Created; Prompt() has not been called yet.
    Pending,
    /// Prompt() is running its probes.
    Running,
    /// Completed has been emitted; the prompt is invalid.
    Done,
}

pub struct UnlockPrompt {
    store: SecretStore<'static>,
    targets: Vec<PromptTarget>,
    /// The unique bus name of the client that requested the
    /// unlock. Only that client may drive the prompt, and the
    /// prompt is removed when that client disconnects -- the same
    /// rule the Session object follows.
    client_name: OwnedUniqueName,
    phase: Mutex<Phase>,
}

impl UnlockPrompt {
    pub fn new(
        store: SecretStore<'static>,
        targets: Vec<PromptTarget>,
        client_name: OwnedUniqueName,
        object_server: ObjectServer,
        connection: Connection,
        path: OwnedObjectPath,
    ) -> Self {
        let prompt = Self {
            store,
            targets,
            client_name,
            phase: Mutex::new(Phase::Pending),
        };
        prompt.watch_client(object_server, connection, path);
        prompt
    }

    /// Remove this prompt from the object server when the
    /// requesting client disconnects (spec: prompts are tied to
    /// the client connection), mirroring Session::watch_client.
    fn watch_client(
        &self,
        object_server: ObjectServer,
        connection: Connection,
        path: OwnedObjectPath,
    ) {
        let client_name = self.client_name.clone();
        tokio::spawn(async move {
            let Ok(dbus_proxy) = DBusProxy::new(&connection).await else {
                return;
            };
            let Ok(mut name_owner_changed_stream) = dbus_proxy.receive_name_owner_changed().await
            else {
                return;
            };
            let name_str = client_name.as_str().to_owned();
            while let Some(signal) = name_owner_changed_stream.next().await {
                let Ok(args) = signal.args() else { continue };
                if args.name.as_str() == name_str && args.new_owner.is_none() {
                    // the requesting client is gone; the prompt dies with it
                    let _ = object_server.remove::<Self, _>(&path).await;
                    break;
                }
            }
        });
    }

    fn check_sender(&self, header: &Header<'_>) -> fdo::Result<()> {
        if header.sender().is_some_and(|s| self.client_name == *s) {
            Ok(())
        } else {
            Err(fdo::Error::AccessDenied(
                "Only the client that requested this prompt may use it".into(),
            ))
        }
    }

    /// Claim the single Prompt() run. A second Prompt() call --
    /// while running or after completion -- is an error, since
    /// the spec invalidates a prompt once it completes.
    fn claim_run(&self) -> fdo::Result<()> {
        let mut phase = self.phase.lock().unwrap();
        match *phase {
            Phase::Pending => {
                *phase = Phase::Running;
                Ok(())
            }
            Phase::Running => Err(fdo::Error::Failed("Prompt is already running".into())),
            Phase::Done => Err(fdo::Error::Failed("Prompt already completed".into())),
        }
    }

    fn mark_done(&self) {
        *self.phase.lock().unwrap() = Phase::Done;
    }
}

#[interface(name = "org.freedesktop.Secret.Prompt")]
impl UnlockPrompt {
    /// Begin the prompt: probe each target collection by
    /// decrypting one of its secrets (gpg-agent's pinentry is the
    /// user-visible prompt), unlock the ones that authenticate,
    /// then emit Completed with the unlocked object paths. If no
    /// collection authenticates, the prompt completes as
    /// dismissed with an empty result.
    async fn prompt(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
        _window_id: String,
    ) -> fdo::Result<()> {
        self.check_sender(&header)?;
        self.claim_run()?;

        let mut unlocked: Vec<ObjectPath<'_>> = vec![];
        for target in &self.targets {
            if self
                .store
                .probe_unlock_collection(&target.collection_id)
                .await
            {
                self.store
                    .unlock_collections(std::slice::from_ref(&target.collection_id))
                    .await;
                // Items the client asked for by name are unlocked
                // with the collection even if they also carry an
                // individual lock: the probe authenticated the
                // collection, and unlocking them is what was
                // requested. Items NOT named in this request keep
                // any individual lock they have.
                let item_keys: Vec<(String, String)> = target
                    .item_ids
                    .iter()
                    .map(|secret| (target.collection_id.clone(), secret.clone()))
                    .collect();
                self.store.unlock_items(&item_keys).await;
                unlocked.extend(target.requested_paths.iter().map(|p| p.as_ref()));
            }
        }

        self.mark_done();
        let dismissed = unlocked.is_empty();
        let result = Value::from(unlocked)
            .try_to_owned()
            .map_err(|e| fdo::Error::Failed(format!("could not build prompt result: {e}")))?;
        Self::completed(&emitter, dismissed, result).await?;
        Ok(())
    }

    /// Abandon the prompt: nothing is unlocked, and Completed is
    /// emitted with dismissed=true and an empty result. Dismissing
    /// an already-completed prompt is a no-op (the spec
    /// invalidates completed prompts; there is nothing left to
    /// dismiss).
    async fn dismiss(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> fdo::Result<()> {
        self.check_sender(&header)?;
        {
            let mut phase = self.phase.lock().unwrap();
            match *phase {
                Phase::Done => return Ok(()),
                Phase::Running => {
                    return Err(fdo::Error::Failed("Prompt is already running".into()));
                }
                Phase::Pending => *phase = Phase::Done,
            }
        }
        let empty: Vec<ObjectPath<'_>> = vec![];
        let result = Value::from(empty)
            .try_to_owned()
            .map_err(|e| fdo::Error::Failed(format!("could not build prompt result: {e}")))?;
        Self::completed(&emitter, true, result).await?;
        Ok(())
    }

    /// Emitted when the prompt finishes, whether it unlocked
    /// anything (dismissed=false, result = unlocked object paths)
    /// or not (dismissed=true, result = empty list).
    #[zbus(signal)]
    async fn completed(
        emitter: &SignalEmitter<'_>,
        dismissed: bool,
        result: OwnedValue,
    ) -> zbus::Result<()>;
}
