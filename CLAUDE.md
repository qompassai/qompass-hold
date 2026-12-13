# CLAUDE.md — Qompass/qompass-hold

`AGENTS.md` in this repo is the primary instruction file. Read it
first, together with `.ai/memory/INDEX.md` and
`.ai/memory/current.md` at session start, and follow its Project
Memory Protocol. This file only adds Claude Code notes specific to
qompass-hold.

## What this repo is

A Rust implementation of the freedesktop Secret Service API
(`org.freedesktop.secrets` on the session bus), backed by `pass`
for the secret values themselves and redb for collection/item
metadata, which lives in `secret-service/` inside the pass store.
Secret values are never written to the metadata databases — one
GPG-encrypted `pass` entry per item.

## Claude Code notes

- Sessions support both `plain` and the encrypted
  `dh-ietf1024-sha256-aes128-cbc-pkcs7` algorithm; lock state
  (`Lock`/`Unlock`, `LockService`/`UnlockService`) is in-memory
  only, and unlocking is proven by an actual decrypt through
  gpg-agent/pinentry, not by a flag.
- The metadata store is redb 5. The redb 2 reader is kept under an
  alias solely for the automatic migration in `src/migrate.rs`;
  a store that fails integrity/consistency checks is refused by
  name, and the pre-migration store is kept as a `.v2bak` backup.
  Do not weaken those checks to make a migration pass.
- Deployment surfaces live in `systemd/` and `apparmor.d/`; the
  Makefile carries `harden`, `install-apparmor`,
  `reload-apparmor`, and `reload-systemd` targets.
- This is a secrets service: never log, echo, or commit secret
  values, pass entries, or GPG material while working here.
