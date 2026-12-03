//qompassai/qompass-hold/src/crypto.rs
//! Session cryptography for the freedesktop Secret Service
//! `dh-ietf1024-sha256-aes128-cbc-pkcs7` algorithm (Secret Service
//! spec section 7.3, "Encryption of transferred secrets").
//!
//! The negotiation is Diffie-Hellman key agreement [RFC 2631] in
//! the 1024-bit Second Oakley Group [RFC 2409] (prime below,
//! generator 2). The shared secret is encoded as an unsigned
//! big-endian integer padded to the 128-byte prime length
//! (RFC 2631 FE2OSP), then digested to a 128-bit AES key with
//! HKDF [RFC 5869] using SHA-256, a NULL salt and empty info,
//! exactly as the spec prescribes. Secrets are transferred with
//! AES-128-CBC and PKCS7 padding; the 16-byte IV travels in the
//! Secret struct's `parameters` field. Public keys travel as
//! unsigned big-endian byte arrays of minimal length (leading
//! zero bytes stripped), again per the spec.

use aes::{
    Aes128,
    cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit, block_padding::Pkcs7},
};
use hkdf::Hkdf;
use num_bigint::BigUint;
use sha2::Sha256;

use crate::error::{Error, Result};

type Aes128CbcEnc = cbc::Encryptor<Aes128>;
type Aes128CbcDec = cbc::Decryptor<Aes128>;

/// The D-Bus algorithm name for this session type.
pub const DH_ALGORITHM: &str = "dh-ietf1024-sha256-aes128-cbc-pkcs7";

/// The 1024-bit MODP prime of the Second Oakley Group [RFC 2409
/// section 6.2]. It is a safe prime: (p - 1) / 2 is also prime.
const PRIME_HEX: &str = "\
FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1\
29024E088A67CC74020BBEA63B139B22514A08798E3404DD\
EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245\
E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED\
EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381\
FFFFFFFFFFFFFFFF";

/// Byte length of the prime, and therefore of the FE2OSP-encoded
/// shared secret fed to HKDF.
const PRIME_BYTES: usize = 128;

fn prime() -> BigUint {
    BigUint::parse_bytes(PRIME_HEX.as_bytes(), 16).expect("PRIME_HEX is valid hex")
}

fn generator() -> BigUint {
    BigUint::from(2u32)
}

/// Read `n` bytes of OS randomness. The service is Linux-only in
/// practice (D-Bus session bus, pass store), so /dev/urandom is
/// always available; failures surface as I/O errors.
pub fn random_bytes(n: usize) -> Result<Vec<u8>> {
    use std::io::Read;
    let mut buf = vec![0u8; n];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut buf)?;
    Ok(buf)
}

/// A Diffie-Hellman key pair. The private exponent is 32 random
/// bytes (256 bits, comfortably above the 160 bits RFC 2631
/// section 2.2 calls for at this group size); the public value is
/// `2^private mod p` in minimal big-endian encoding.
#[derive(Debug)]
pub struct KeyPair {
    pub private: Vec<u8>,
    pub public: Vec<u8>,
}

fn public_key_for(private: &[u8]) -> Vec<u8> {
    let p = prime();
    let x = BigUint::from_bytes_be(private);
    generator().modpow(&x, &p).to_bytes_be()
}

pub fn generate_key_pair() -> Result<KeyPair> {
    let private = random_bytes(32)?;
    let public = public_key_for(&private);
    Ok(KeyPair { private, public })
}

/// HKDF-SHA256 [RFC 5869] with an optional salt (None means the
/// RFC's all-zero salt of HashLen bytes) and the given info.
fn hkdf_sha256(
    ikm: &[u8],
    salt: Option<&[u8]>,
    info: &[u8],
    out: &mut [u8],
) -> std::result::Result<(), hkdf::InvalidLength> {
    let hk = Hkdf::<Sha256>::new(salt, ikm);
    hk.expand(info, out)
}

/// Derive the 128-bit session key from our private exponent and
/// the peer's public value.
///
/// The peer value is validated as RFC 2631 section 2.1.5
/// requires: it must lie in [2, p - 2]. Anything else (0, 1,
/// p - 1, values at or above the prime, empty input) is rejected
/// instead of being fed to the exponentiation, where small or
/// degenerate values would leak the shared secret.
pub fn derive_session_key(private: &[u8], peer_public: &[u8]) -> Result<[u8; 16]> {
    let p = prime();
    let peer = BigUint::from_bytes_be(peer_public);
    if peer < BigUint::from(2u32) || peer > &p - 2u32 {
        return Err(Error::Crypto("peer DH public value is out of range".into()));
    }
    let x = BigUint::from_bytes_be(private);
    let shared = peer.modpow(&x, &p);

    // FE2OSP: big-endian, left-padded with zeros to the prime length
    let shared_bytes = shared.to_bytes_be();
    if shared_bytes.len() > PRIME_BYTES {
        return Err(Error::Crypto("DH shared secret overflow".into()));
    }
    let mut ikm = vec![0u8; PRIME_BYTES - shared_bytes.len()];
    ikm.extend_from_slice(&shared_bytes);

    let mut key = [0u8; 16];
    hkdf_sha256(&ikm, None, &[], &mut key)
        .map_err(|e| Error::Crypto(format!("HKDF failed: {e}")))?;
    Ok(key)
}

/// AES-128-CBC encrypt with PKCS7 padding under an explicit IV.
fn aes128_cbc_encrypt(key: &[u8; 16], iv: &[u8], plaintext: &[u8]) -> Vec<u8> {
    Aes128CbcEnc::new(key.into(), iv.into()).encrypt_padded_vec_mut::<Pkcs7>(plaintext)
}

/// Encrypt a secret value for transfer: a fresh random IV is
/// generated per value (the spec carries it in `parameters`).
/// Returns (IV, ciphertext).
pub fn encrypt_session_value(key: &[u8; 16], plaintext: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let iv = random_bytes(16)?;
    let ciphertext = aes128_cbc_encrypt(key, &iv, plaintext);
    Ok((iv, ciphertext))
}

/// Decrypt a transferred secret value. Malformed input -- a
/// parameters field that is not a 16-byte IV, an empty or
/// non-block-multiple ciphertext, or bad PKCS7 padding -- is a
/// Crypto error, never a panic and never a partial plaintext.
pub fn decrypt_session_value(key: &[u8; 16], iv: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
    if iv.len() != 16 {
        return Err(Error::Crypto(format!(
            "DH session parameters must be a 16-byte IV, got {} bytes",
            iv.len()
        )));
    }
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
        return Err(Error::Crypto(format!(
            "DH session ciphertext must be a non-empty multiple of 16 bytes, got {}",
            ciphertext.len()
        )));
    }
    Aes128CbcDec::new(key.into(), iv.into())
        .decrypt_padded_vec_mut::<Pkcs7>(ciphertext)
        .map_err(|e| Error::Crypto(format!("DH session decryption failed: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    // Fixed DH test keys. The expected public values, shared
    // secret and session key were computed with an independent
    // implementation (Python's arbitrary-precision pow() plus a
    // hand-rolled RFC 5869 HKDF over hmac/hashlib) when these
    // tests were written, so they pin this implementation against
    // a second one rather than against itself.
    const CLIENT_PRIVATE: &str =
        "3b7f1c9a54e2d8076a41f3c5b98e2d704f6a1c3e5b7092d4f6a8c1e3b50792d4f6";
    const SERVER_PRIVATE: &str = "c41d8cd98f00b204e9800998ecf8427ec41d8cd98f00b204e9800998ecf8427e";
    const CLIENT_PUBLIC: &str = "\
66e924fad0584f2398bfa34cbc3d1d0d9f4494f0f9eb05fdc7b394851b62964e\
e10ffd8e6d7a8d7390d2b6322e80dca425828dd5bc82bc0703cca71bc953137b\
82cc90ce20d1bb212732f3e7a5ebb57c34633d4ccebca5e8628c167032328acc\
4d387101427e92790137948b11393f47206e289790a257487e2f83f9f51cc0c1";
    const SERVER_PUBLIC: &str = "\
425986033dc561b84bf84060c83384dc9a50715fdd1a56f7449f7678ff39b68d\
8ed2058362bdf0752316d6d635acffde9a74505b3811d4d37636e50fc24cf5e\
1ba3108c6a6ce6f1887e7680f9f46d3963ac8bb0a029bd27e05987ed52150af\
8885fe5e1c73d63bdb7992b819ff541135731099f317fc4ee43ef1aedfea34fb71";
    const SESSION_KEY: &str = "363b723f0fcd4a586ecdb27ce1b0cb8d";

    // Validation: HKDF-SHA256 reproduces RFC 5869 Test Case 1
    // (salt and info present).
    #[test]
    fn hkdf_rfc5869_case_1() {
        let ikm = [0x0bu8; 22];
        let salt: Vec<u8> = (0x00..=0x0c).collect();
        let info: Vec<u8> = (0xf0..=0xf9).collect();
        let mut okm = [0u8; 42];
        hkdf_sha256(&ikm, Some(&salt), &info, &mut okm).unwrap();
        assert_eq!(
            okm.to_vec(),
            hex("3cb25f25faacd57a90434f64d0362f2a\
                 2d2d0a90cf1a5a4c5db02d56ecc4c5bf\
                 34007208d5b887185865")
        );
    }

    // Validation: HKDF-SHA256 reproduces RFC 5869 Test Case 3 --
    // the exact configuration the Secret Service spec mandates
    // (no salt, no info).
    #[test]
    fn hkdf_rfc5869_case_3_spec_configuration() {
        let ikm = [0x0bu8; 22];
        let mut okm = [0u8; 42];
        hkdf_sha256(&ikm, None, &[], &mut okm).unwrap();
        assert_eq!(
            okm.to_vec(),
            hex("8da4e775a563c18f715f802a063c5a31\
                 b8a11f5c5ee1879ec3454e5f3c738d2d\
                 9d201395faa4b61a96c8")
        );
    }

    // Validation: the fixed private exponents produce the
    // independently computed public values, and both sides of the
    // exchange derive the same independently computed session key.
    #[test]
    fn dh_known_answer() {
        let client_private = hex(CLIENT_PRIVATE);
        let server_private = hex(SERVER_PRIVATE);
        assert_eq!(public_key_for(&client_private), hex(CLIENT_PUBLIC));
        assert_eq!(public_key_for(&server_private), hex(SERVER_PUBLIC));

        let client_key = derive_session_key(&client_private, &hex(SERVER_PUBLIC)).unwrap();
        let server_key = derive_session_key(&server_private, &hex(CLIENT_PUBLIC)).unwrap();
        assert_eq!(client_key.to_vec(), hex(SESSION_KEY));
        assert_eq!(server_key, client_key);
    }

    // Validation: freshly generated key pairs agree on a session
    // key from both directions, and public values are minimally
    // encoded (no leading zero byte, at most the prime length).
    #[test]
    fn dh_generated_pairs_agree() {
        let a = generate_key_pair().unwrap();
        let b = generate_key_pair().unwrap();
        assert_ne!(a.public, b.public);
        for public in [&a.public, &b.public] {
            assert!(public.len() <= PRIME_BYTES);
            assert_ne!(public[0], 0, "public value must be minimally encoded");
        }
        let key_a = derive_session_key(&a.private, &b.public).unwrap();
        let key_b = derive_session_key(&b.private, &a.public).unwrap();
        assert_eq!(key_a, key_b);
    }

    // Adversarial: degenerate peer public values are rejected per
    // RFC 2631 section 2.1.5 -- 0, 1, p - 1, p itself, an empty
    // input, and a value longer than the prime that exceeds it.
    #[test]
    fn dh_rejects_out_of_range_peer_values() {
        let private = hex(CLIENT_PRIVATE);
        let p_minus_1 = {
            let mut v = prime().to_bytes_be();
            let last = v.len() - 1;
            v[last] -= 1;
            v
        };
        let p_bytes = prime().to_bytes_be();
        let mut too_big = vec![0x01];
        too_big.extend(std::iter::repeat_n(0u8, PRIME_BYTES));
        for bad in [
            vec![],
            vec![0],
            vec![1],
            p_minus_1,
            p_bytes,
            too_big,
            vec![0xff; PRIME_BYTES + 1],
        ] {
            assert!(
                derive_session_key(&private, &bad).is_err(),
                "peer value {bad:02x?}... must be rejected"
            );
        }
    }

    // Validation: AES-128-CBC reproduces the NIST SP 800-38A
    // F.2.1 known answer for the first block; PKCS7 appends a
    // full padding block to block-aligned input, and decryption
    // round-trips.
    #[test]
    fn aes_cbc_nist_vector() {
        let key: [u8; 16] = hex("2b7e151628aed2a6abf7158809cf4f3c").try_into().unwrap();
        let iv = hex("000102030405060708090a0b0c0d0e0f");
        let pt = hex("6bc1bee22e409f96e93d7e117393172a");
        let ct = aes128_cbc_encrypt(&key, &iv, &pt);
        assert_eq!(ct.len(), 32);
        assert_eq!(ct[..16], hex("7649abac8119b246cee98e9b12e9197d")[..]);
        assert_eq!(decrypt_session_value(&key, &iv, &ct).unwrap(), pt);
    }

    // Validation: the full session pipeline -- DH-derived key,
    // fixed IV, a sample secret -- reproduces the ciphertext an
    // independent implementation (Python cryptography) computed
    // for the same inputs, and decrypts back.
    #[test]
    fn session_end_to_end_known_answer() {
        let key: [u8; 16] = hex(SESSION_KEY).try_into().unwrap();
        let iv = hex("0a141e28323c46505a64788a96a4b8c6");
        let pt = b"correct horse battery staple";
        let ct = aes128_cbc_encrypt(&key, &iv, pt);
        assert_eq!(
            ct,
            hex("b9c3061654bf602fe7e91b841bbfdfe9\
                 186f5fbad62eb69d8798ea339c41582f")
        );
        assert_eq!(decrypt_session_value(&key, &iv, &ct).unwrap(), pt);
    }

    // Validation: encrypt_session_value round-trips through
    // decrypt_session_value, carrying a fresh 16-byte IV, for
    // plaintexts of several lengths including empty and
    // block-aligned.
    #[test]
    fn session_value_round_trip() {
        let key = [7u8; 16];
        for pt in [
            &b""[..],
            b"a",
            b"sixteen bytes!!!",
            b"a longer secret value with some length to it",
        ] {
            let (iv, ct) = encrypt_session_value(&key, pt).unwrap();
            assert_eq!(iv.len(), 16);
            assert_eq!(decrypt_session_value(&key, &iv, &ct).unwrap(), pt);
        }
    }

    // Adversarial: malformed decryption inputs are errors, not
    // panics or partial plaintexts -- truncated ciphertext, a
    // ciphertext with its padding block stripped (the remaining
    // block's last byte 0x41 cannot be valid padding), an empty
    // ciphertext, a short IV, and a wrong key (fixed IV, so the
    // wrong-key decryption is a fixed computation whose padding
    // check fails deterministically).
    #[test]
    fn decrypt_rejects_malformed_input() {
        let key = [3u8; 16];
        let (iv, ct) = encrypt_session_value(&key, b"hello").unwrap();

        assert!(decrypt_session_value(&key, &iv, &ct[..ct.len() - 1]).is_err());
        assert!(decrypt_session_value(&key, &iv, &[]).is_err());
        assert!(decrypt_session_value(&key, &iv[..15], &ct).is_err());

        let fixed_iv = [9u8; 16];
        let fixed_ct = aes128_cbc_encrypt(&key, &fixed_iv, b"hello");
        assert!(decrypt_session_value(&[4u8; 16], &fixed_iv, &fixed_ct).is_err());

        // 16 'A' bytes encrypt to data block + full padding block;
        // dropping the padding block leaves 0x41 as the would-be
        // padding length, which is invalid.
        let (_, ct2) = encrypt_session_value(&key, &[b'A'; 16]).unwrap();
        assert_eq!(ct2.len(), 32);
        assert!(decrypt_session_value(&key, &iv, &ct2[..16]).is_err());
    }
}
