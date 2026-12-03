//qompassai/qompass-hold/tests/dbus_roundtrip.rs
//! End-to-end D-Bus integration test: spawns a private session
//! bus and the real service binary against a throwaway pass
//! store with a passphrase-less GPG key, then drives the Secret
//! Service surface the way a client would -- plain and DH
//! sessions, encrypted item creation and retrieval, Lock/Unlock
//! with the Prompt round trip, and LockService/UnlockService.
//!
//! The client side of the DH exchange is implemented here from
//! the dependency crates directly (the service is a binary
//! crate, so its crypto module cannot be imported), which makes
//! this test a second, independent implementation of the spec's
//! session negotiation: if the two disagree, the round trip
//! fails.

use std::{
    collections::HashMap,
    io::{BufRead, BufReader},
    process::{Command, Stdio},
    time::Duration,
};

use aes::{
    Aes128,
    cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit, block_padding::Pkcs7},
};
use futures_util::StreamExt;
use hkdf::Hkdf;
use num_bigint::BigUint;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zbus::{
    Connection, ObjectPath, OwnedObjectPath, OwnedVariant, Proxy, Variant as Value, zvariant::Type,
};

// ---------- client-side DH (spec section 7.3), independent impl ----------

const PRIME_HEX: &str = "\
FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1\
29024E088A67CC74020BBEA63B139B22514A08798E3404DD\
EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245\
E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED\
EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381\
FFFFFFFFFFFFFFFF";

// The fixed client private exponent from the service's unit-test
// known-answer vectors (an independent Python computation); the
// session only needs SOME valid key pair, and a fixed one keeps
// the test deterministic.
const CLIENT_PRIVATE_HEX: &str =
    "3b7f1c9a54e2d8076a41f3c5b98e2d704f6a1c3e5b7092d4f6a8c1e3b50792d4f6";

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn client_public() -> Vec<u8> {
    let p = BigUint::parse_bytes(PRIME_HEX.as_bytes(), 16).unwrap();
    let x = BigUint::from_bytes_be(&hex(CLIENT_PRIVATE_HEX));
    BigUint::from(2u32).modpow(&x, &p).to_bytes_be()
}

fn derive_session_key(server_public: &[u8]) -> [u8; 16] {
    let p = BigUint::parse_bytes(PRIME_HEX.as_bytes(), 16).unwrap();
    let peer = BigUint::from_bytes_be(server_public);
    let x = BigUint::from_bytes_be(&hex(CLIENT_PRIVATE_HEX));
    let shared = peer.modpow(&x, &p).to_bytes_be();
    let mut ikm = vec![0u8; 128 - shared.len()];
    ikm.extend_from_slice(&shared);
    let hk = Hkdf::<Sha256>::new(None, &ikm);
    let mut key = [0u8; 16];
    hk.expand(&[], &mut key).unwrap();
    key
}

fn aes_encrypt(key: &[u8; 16], plaintext: &[u8]) -> (Vec<u8>, Vec<u8>) {
    use std::io::Read;
    let mut iv = [0u8; 16];
    std::fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut iv)
        .unwrap();
    let ct = cbc::Encryptor::<Aes128>::new(key.into(), (&iv).into())
        .encrypt_padded_vec_mut::<Pkcs7>(plaintext);
    (iv.to_vec(), ct)
}

fn aes_decrypt(key: &[u8; 16], iv: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    cbc::Decryptor::<Aes128>::new(key.into(), iv.into())
        .decrypt_padded_vec_mut::<Pkcs7>(ciphertext)
        .unwrap()
}

// ---------- wire mirror of the Secret struct ----------

#[derive(Debug, Type, Serialize, Deserialize)]
struct SecretWire {
    session: OwnedObjectPath,
    parameters: Vec<u8>,
    value: Vec<u8>,
    content_type: String,
}

// ---------- fixture ----------

struct Fixture {
    _bus: std::process::Child,
    _service: tokio::process::Child,
    conn: Connection,
    _root: tempfile::TempDir,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self._bus.kill();
    }
}

async fn call<T, B>(
    conn: &Connection,
    path: &str,
    iface: &str,
    method: &str,
    args: &B,
) -> zbus::Result<T>
where
    B: serde::Serialize + Type,
    T: serde::de::DeserializeOwned + Type,
{
    let reply = conn
        .call_method(
            Some("org.freedesktop.secrets"),
            path,
            Some(iface),
            method,
            args,
        )
        .await?;
    reply.body().deserialize()
}

async fn locked_prop(conn: &Connection, path: &str, iface: &str) -> bool {
    let proxy = Proxy::new(conn, "org.freedesktop.secrets", path, iface)
        .await
        .unwrap();
    proxy.get_property::<bool>("Locked").await.unwrap()
}

async fn fixture() -> Fixture {
    let root = tempfile::TempDir::new().unwrap();
    let gnupg = root.path().join("gnupg");
    let store = root.path().join("store");
    std::fs::create_dir_all(&gnupg).unwrap();
    std::fs::create_dir_all(&store).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&gnupg, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    // passphrase-less key: the service's gpg calls (encrypt on
    // create, decrypt on read/probe) then never need a pinentry
    let out = Command::new("gpg")
        .env("GNUPGHOME", &gnupg)
        .args([
            "--batch",
            "--pinentry-mode",
            "loopback",
            "--passphrase",
            "",
            "--quick-generate-key",
            "QH Test <qh@test>",
            "rsa2048",
            "sign,encr",
            "never",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "gpg keygen failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = Command::new("gpg")
        .env("GNUPGHOME", &gnupg)
        .args(["--batch", "--with-colons", "--list-keys"])
        .output()
        .unwrap();
    let listing = String::from_utf8(out.stdout).unwrap();
    let fpr = listing
        .lines()
        .find(|l| l.starts_with("fpr:"))
        .and_then(|l| l.split(':').nth(9))
        .expect("fingerprint in gpg listing")
        .to_owned();
    std::fs::write(store.join(".gpg-id"), format!("{fpr}\n")).unwrap();

    // private session bus
    let mut bus = Command::new("dbus-daemon")
        .args(["--session", "--nofork", "--print-address=1", "--nopidfile"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let address = {
        let stdout = bus.stdout.take().unwrap();
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        line.trim().to_owned()
    };
    assert!(
        address.starts_with("unix:"),
        "unexpected bus address: {address}"
    );

    // the service itself
    let service = tokio::process::Command::new(env!("CARGO_BIN_EXE_qompass-hold"))
        .env("DBUS_SESSION_BUS_ADDRESS", &address)
        .env("PASSWORD_STORE_DIR", &store)
        .env("GNUPGHOME", &gnupg)
        .kill_on_drop(true)
        .spawn()
        .unwrap();

    let conn = zbus::connection::Builder::address(address.as_str())
        .build()
        .await
        .unwrap();
    // wait until the service owns its name
    let mut name_owned = false;
    for _ in 0..100 {
        let owned: bool = conn
            .call_method(
                Some("org.freedesktop.DBus"),
                "/org/freedesktop/DBus",
                Some("org.freedesktop.DBus"),
                "NameHasOwner",
                &("org.freedesktop.secrets",),
            )
            .await
            .unwrap()
            .body()
            .deserialize()
            .unwrap();
        if owned {
            name_owned = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        name_owned,
        "the service never claimed org.freedesktop.secrets"
    );

    Fixture {
        _bus: bus,
        _service: service,
        conn,
        _root: root,
    }
}

/// Subscribe to a prompt's Completed signal BEFORE driving it,
/// then return the (dismissed, unlocked-paths) it reports.
async fn drive_prompt(
    conn: &Connection,
    prompt_path: &str,
    dismiss: bool,
) -> (bool, Vec<OwnedObjectPath>) {
    let proxy = Proxy::new(
        conn,
        "org.freedesktop.secrets",
        prompt_path,
        "org.freedesktop.Secret.Prompt",
    )
    .await
    .unwrap();
    let mut stream = proxy.receive_signal("Completed").await.unwrap();
    if dismiss {
        proxy.call::<_, _, ()>("Dismiss", &()).await.unwrap();
    } else {
        proxy.call::<_, _, ()>("Prompt", &("",)).await.unwrap();
    }
    let msg = tokio::time::timeout(Duration::from_secs(30), stream.next())
        .await
        .expect("prompt did not complete in time")
        .expect("Completed stream ended without a signal");
    let (dismissed, result): (bool, OwnedVariant) = msg.body().deserialize().unwrap();
    let paths: Vec<OwnedObjectPath> = Vec::try_from(result)
        .unwrap_or_else(|_| panic!("Completed result was not an array of object paths"));
    (dismissed, paths)
}

#[tokio::test(flavor = "multi_thread")]
async fn secret_service_round_trip() {
    tokio::time::timeout(Duration::from_secs(180), round_trip())
        .await
        .expect("round trip timed out");
}

async fn round_trip() {
    let fx = fixture().await;
    let conn = &fx.conn;
    let svc = "/org/freedesktop/secrets";
    let svc_iface = "org.freedesktop.Secret.Service";

    // --- sessions -------------------------------------------------
    // plain session: empty output, as the spec prescribes
    let (out, plain_session): (OwnedVariant, OwnedObjectPath) = call(
        conn,
        svc,
        svc_iface,
        "OpenSession",
        &("plain", Value::new("")),
    )
    .await
    .unwrap();
    assert_eq!(String::try_from(out).unwrap(), "");
    assert!(
        plain_session
            .as_str()
            .starts_with("/org/freedesktop/secrets/session/")
    );

    // an unknown algorithm is refused as NotSupported
    let err = call::<(OwnedVariant, OwnedObjectPath), _>(
        conn,
        svc,
        svc_iface,
        "OpenSession",
        &("bogus-alg", Value::new("")),
    )
    .await
    .unwrap_err();
    assert!(
        format!("{err}").contains("NotSupported"),
        "bogus algorithm error: {err}"
    );

    // DH with a non-array input is the client's bad argument
    let err = call::<(OwnedVariant, OwnedObjectPath), _>(
        conn,
        svc,
        svc_iface,
        "OpenSession",
        &("dh-ietf1024-sha256-aes128-cbc-pkcs7", Value::new("hello")),
    )
    .await
    .unwrap_err();
    assert!(
        format!("{err}").contains("InvalidArgs"),
        "string DH input error: {err}"
    );

    // DH with an out-of-range public value (1) is likewise refused
    let err = call::<(OwnedVariant, OwnedObjectPath), _>(
        conn,
        svc,
        svc_iface,
        "OpenSession",
        &("dh-ietf1024-sha256-aes128-cbc-pkcs7", Value::new(vec![1u8])),
    )
    .await
    .unwrap_err();
    assert!(
        format!("{err}").contains("InvalidArgs"),
        "degenerate DH value error: {err}"
    );

    // a real DH negotiation, with this test as the second
    // implementation of the client side
    let (out, dh_session): (OwnedVariant, OwnedObjectPath) = call(
        conn,
        svc,
        svc_iface,
        "OpenSession",
        &(
            "dh-ietf1024-sha256-aes128-cbc-pkcs7",
            Value::new(client_public()),
        ),
    )
    .await
    .unwrap();
    let server_public: Vec<u8> = Vec::try_from(out).unwrap();
    assert!((2..=128).contains(&server_public.len()));
    let session_key = derive_session_key(&server_public);

    // --- collection + item over the DH session --------------------
    let collection: OwnedObjectPath = call(conn, svc, svc_iface, "ReadAlias", &("default",))
        .await
        .unwrap();
    let collection = collection.as_str().to_owned();
    assert!(collection.starts_with("/org/freedesktop/secrets/collection/"));

    let plaintext = b"correct horse battery staple";
    let (iv, ct) = aes_encrypt(&session_key, plaintext);
    let secret = SecretWire {
        session: dh_session.clone(),
        parameters: iv,
        value: ct,
        content_type: "text/plain".into(),
    };
    let mut props: HashMap<String, OwnedVariant> = HashMap::new();
    props.insert(
        "org.freedesktop.Secret.Item.Label".into(),
        Value::new("Test Secret".to_string())
            .try_to_owned()
            .unwrap(),
    );
    props.insert(
        "org.freedesktop.Secret.Item.Attributes".into(),
        Value::new(HashMap::from([("user".to_string(), "matt".to_string())]))
            .try_to_owned()
            .unwrap(),
    );
    let (item, prompt): (OwnedObjectPath, OwnedObjectPath) = call(
        conn,
        &collection,
        "org.freedesktop.Secret.Collection",
        "CreateItem",
        &(&props, &secret, false),
    )
    .await
    .unwrap();
    assert_eq!(prompt.as_str(), "/");
    let item = item.as_str().to_owned();

    // retrieval over the same DH session decrypts to the plaintext
    let secrets: HashMap<OwnedObjectPath, SecretWire> = call(
        conn,
        svc,
        svc_iface,
        "GetSecrets",
        &(
            vec![ObjectPath::try_from(item.as_str()).unwrap()],
            ObjectPath::try_from(dh_session.as_str()).unwrap(),
        ),
    )
    .await
    .unwrap();
    let got = secrets.values().next().expect("one secret returned");
    assert_eq!(got.parameters.len(), 16, "DH parameters carry the IV");
    assert_eq!(
        aes_decrypt(&session_key, &got.parameters, &got.value),
        plaintext
    );

    // --- item lock -------------------------------------------------
    let (locked, prompt): (Vec<OwnedObjectPath>, OwnedObjectPath) = call(
        conn,
        svc,
        svc_iface,
        "Lock",
        &(vec![ObjectPath::try_from(item.as_str()).unwrap()],),
    )
    .await
    .unwrap();
    assert_eq!(locked.len(), 1);
    assert_eq!(prompt.as_str(), "/");
    assert!(locked_prop(conn, &item, "org.freedesktop.Secret.Item").await);

    // a locked item refuses retrieval with the spec's error name,
    // and SearchItems reports it in the locked list
    let err = call::<HashMap<OwnedObjectPath, SecretWire>, _>(
        conn,
        svc,
        svc_iface,
        "GetSecrets",
        &(
            vec![ObjectPath::try_from(item.as_str()).unwrap()],
            ObjectPath::try_from(dh_session.as_str()).unwrap(),
        ),
    )
    .await
    .unwrap_err();
    assert!(
        format!("{err}").contains("IsLocked"),
        "locked GetSecrets error: {err}"
    );
    let (unlocked, locked_list): (Vec<OwnedObjectPath>, Vec<OwnedObjectPath>) = call(
        conn,
        svc,
        svc_iface,
        "SearchItems",
        &(HashMap::from([("user".to_string(), "matt".to_string())]),),
    )
    .await
    .unwrap();
    assert!(unlocked.is_empty());
    assert_eq!(locked_list.len(), 1);

    // unlocking an item-only lock is immediate (no prompt)
    let (unlocked, prompt): (Vec<OwnedObjectPath>, OwnedObjectPath) = call(
        conn,
        svc,
        svc_iface,
        "Unlock",
        &(vec![ObjectPath::try_from(item.as_str()).unwrap()],),
    )
    .await
    .unwrap();
    assert_eq!(unlocked.len(), 1);
    assert_eq!(prompt.as_str(), "/");
    assert!(!locked_prop(conn, &item, "org.freedesktop.Secret.Item").await);

    // --- collection lock + the prompt round trip -------------------
    let (locked, _): (Vec<OwnedObjectPath>, OwnedObjectPath) = call(
        conn,
        svc,
        svc_iface,
        "Lock",
        &(vec![ObjectPath::try_from(collection.as_str()).unwrap()],),
    )
    .await
    .unwrap();
    assert_eq!(locked.len(), 1);
    // double-lock is idempotent: the already-locked collection is
    // simply reported locked again
    let (locked, _): (Vec<OwnedObjectPath>, OwnedObjectPath) = call(
        conn,
        svc,
        svc_iface,
        "Lock",
        &(vec![ObjectPath::try_from(collection.as_str()).unwrap()],),
    )
    .await
    .unwrap();
    assert_eq!(locked.len(), 1);
    assert!(locked_prop(conn, &collection, "org.freedesktop.Secret.Collection").await);

    // unlock requires the prompt; driving it unlocks the
    // collection (the probe decrypts with the throwaway key, so
    // no pinentry interaction is needed)
    let (unlocked, prompt): (Vec<OwnedObjectPath>, OwnedObjectPath) = call(
        conn,
        svc,
        svc_iface,
        "Unlock",
        &(vec![ObjectPath::try_from(collection.as_str()).unwrap()],),
    )
    .await
    .unwrap();
    assert!(unlocked.is_empty());
    assert_ne!(prompt.as_str(), "/");
    let (dismissed, paths) = drive_prompt(conn, prompt.as_str(), false).await;
    assert!(!dismissed, "prompt must complete as an unlock");
    assert_eq!(paths.len(), 1);
    assert_eq!(paths[0].as_str(), collection);
    assert!(!locked_prop(conn, &collection, "org.freedesktop.Secret.Collection").await);

    // unlock of an already-unlocked collection returns it
    // immediately, with no prompt
    let (unlocked, prompt): (Vec<OwnedObjectPath>, OwnedObjectPath) = call(
        conn,
        svc,
        svc_iface,
        "Unlock",
        &(vec![ObjectPath::try_from(collection.as_str()).unwrap()],),
    )
    .await
    .unwrap();
    assert_eq!(unlocked.len(), 1);
    assert_eq!(prompt.as_str(), "/");

    // --- dismiss path ----------------------------------------------
    let _: (Vec<OwnedObjectPath>, OwnedObjectPath) = call(
        conn,
        svc,
        svc_iface,
        "Lock",
        &(vec![ObjectPath::try_from(collection.as_str()).unwrap()],),
    )
    .await
    .unwrap();
    let (_, prompt): (Vec<OwnedObjectPath>, OwnedObjectPath) = call(
        conn,
        svc,
        svc_iface,
        "Unlock",
        &(vec![ObjectPath::try_from(collection.as_str()).unwrap()],),
    )
    .await
    .unwrap();
    let (dismissed, paths) = drive_prompt(conn, prompt.as_str(), true).await;
    assert!(dismissed);
    assert!(paths.is_empty());
    assert!(
        locked_prop(conn, &collection, "org.freedesktop.Secret.Collection").await,
        "a dismissed prompt leaves the collection locked"
    );

    // --- LockService / UnlockService --------------------------------
    // (the collection is still locked from the dismiss step)
    call::<(), _>(conn, svc, svc_iface, "LockService", &())
        .await
        .unwrap();
    assert!(locked_prop(conn, &collection, "org.freedesktop.Secret.Collection").await);
    let prompt: OwnedObjectPath = call(conn, svc, svc_iface, "UnlockService", &())
        .await
        .unwrap();
    assert_ne!(prompt.as_str(), "/");
    let (dismissed, paths) = drive_prompt(conn, prompt.as_str(), false).await;
    assert!(!dismissed);
    assert_eq!(paths.len(), 1);
    assert!(!locked_prop(conn, &collection, "org.freedesktop.Secret.Collection").await);

    // and the secret is readable again end-to-end
    let secrets: HashMap<OwnedObjectPath, SecretWire> = call(
        conn,
        svc,
        svc_iface,
        "GetSecrets",
        &(
            vec![ObjectPath::try_from(item.as_str()).unwrap()],
            ObjectPath::try_from(plain_session.as_str()).unwrap(),
        ),
    )
    .await
    .unwrap();
    let got = secrets.values().next().expect("one secret returned");
    // the plain session returns the value unencrypted
    assert_eq!(got.value, plaintext);
}
