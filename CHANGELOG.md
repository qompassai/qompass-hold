# Changelog

All notable changes to `qompass-hold` are documented here. The
project had no changelog before 0.2.0; the 0.1.x entries are
reconstructed from the release history.

## 0.2.0

### Added

- Encrypted sessions: the `dh-ietf1024-sha256-aes128-cbc-pkcs7`
  session algorithm from the Secret Service specification is
  implemented (1024-bit MODP Diffie-Hellman per RFC 2409/2631,
  HKDF-SHA256 key derivation per RFC 5869, AES-128-CBC with
  PKCS7 padding; the IV travels in the secret's `parameters`).
  `plain` sessions are unchanged. Session negotiation rejects
  malformed client keys with `InvalidArgs`.
- Real locking: `Lock`/`Unlock` maintain lock state for
  collections and items; locked objects refuse reads and
  modifications with `org.freedesktop.Secret.Error.IsLocked`,
  and `SearchItems` reports locked matches in its locked list.
  `LockService` locks every collection; `UnlockService` returns
  a prompt for the locked collections.
- The Prompt interface (`org.freedesktop.Secret.Prompt`):
  unlocking a locked collection returns a prompt object;
  `Prompt()` attempts the unlock (a collection unlocks only
  when one of its secrets decrypts -- gpg-agent's pinentry is
  the user interaction) and reports through the `Completed`
  signal; `Dismiss()` reports dismissal and leaves the lock in
  place. Prompts are bound to the requesting client and
  complete exactly once.

### Changed

- The metadata store now runs on redb 5 (was redb 2.6).
  Existing stores are migrated automatically and safely on
  first open: dump with the legacy reader, structural and
  consistency validation, rewrite under redb 5, entry-by-entry
  verification, atomic replacement, with the pre-migration
  store kept as a `.v2bak` backup. Corrupted stores are
  refused rather than migrated; if migration cannot run, the
  service falls back to the legacy reader on the original
  store.
- `Lock`/`Unlock` return canonical object paths for their
  targets (a target addressed through an alias is reported by
  its collection/item path). Previously the lock methods were
  stubs that reported success without locking anything.

## 0.1.1

- Dependency refresh, including zbus 5 to 6.6.
- Fixed secret files being written with a doubled `.gpg.gpg`
  extension in one path.
- Test suite expanded, half of the new tests adversarial.

## 0.1.0

- Initial release: Secret Service provider backed by `pass`,
  with collection metadata in redb 2 databases; `plain`
  sessions only; lock methods stubbed.
