# T5 — CRUD and session policy (integration draft)

Dispatch: keeweb-rust-20261130/T5.

## Implemented and boundaries

Rust model edits, search, dirty-state save/discard seam, 5-minute inactivity
policy, clipboard policy with 30-second expiry and disable-copy switch,
password sampling and RFC 6238 SHA-1 counter/truncation provider seams.
No design changes. The existing status command accepts an optional activity
flag; polling never resets the timeout. The existing lock command accepts
explicit discard confirmation. No IPC v1 or appairing changes.

**Not ready to merge.** The base still fails closed at unlock (storage_unavailable);
vault-core has no writer, and vault-storage has no read lease or atomic replace
API. No production edit/save command or secret-reveal path is exposed.
Adding explicitly allowed commands requires src-tauri/build.rs and
src-tauri/capabilities/main.json, outside T5's owned files. A Rust CSPRNG,
HMAC-SHA1 provider, native clipboard adapter, and vault-security dependency
also require approved Cargo manifest/lockfile changes outside this scope.
No homemade cryptography, direct file access, generic system capability, or
plaintext persistence is substituted. Generator tests inject bytes; TOTP
tests inject the known MAC (not a test of a production HMAC provider).
Clipboard tests exercise a fake, not the operating system.

On idle with a clean model, the Rust timer drops the session; on dirty idle
the model is hidden/frozen and retained until a verified encrypted save or
explicit discard. This is not equivalent to secret eviction: the absence of a
writer blocks the full automatic-lock criterion for dirty sessions. Normal
window close is prevented while dirty. Process termination/crash protection
requires the actual encrypted save path, not a UI flag.

## Manual acceptance recipe (pending upstream integration; not executed)

1. Generate fixtures per fixtures/README.md. Use a disposable copy of a
   synthetic fixture; never a real vault. Unlock with the fixture credentials.
2. Select a group, create a titled entry with synthetic username/password/URL.
   Search case-insensitively by title/user/URL; a protected password must not
   be matched. Verify the entry is in the chosen group.
3. Edit title/password; verify unknown fields, attachments, protection and
   history survive. Cancel a pending edit; it must not change the model.
4. Save, lock and reopen. Verify persisted changes against the fixture, and
   confirm failed or externally conflicting saves retain dirty state.
5. Delete an entry after explicit confirmation; cancel a second delete.
   Save/reopen and verify the deleted ID is absent, unrelated IDs intact.
6. Generate passwords within bounds; check invalid lengths fail. Verify
   TOTP against RFC 6238 (public SHA-1 key, Unix time 59, 94287082 for 8 digits).
7. Copy a synthetic password, verify clipboard at 29s and 30s; copy unrelated
   text before expiry and verify it remains. Disable copying; verify refusal.
   Lock and verify owned clipboard data is cleared.
8. Leave a clean vault idle for 5 minutes, including when minimized. Verify
   metadata disappears, lease released and unlock required. Repeat with
   activity just before expiry; verify the timer resets.
9. With unsaved changes, attempt lock, close and timeout. Verify no silent
   loss: cancel discard, save successfully or explicitly confirm discard.
   Verify all secret owners are dropped after actual lock.

## Commands to run on authorized CI / integration host

- cargo fmt --all --check
- cargo clippy --workspace --locked -- -D warnings
- cargo test --workspace --locked
- cargo build -p keeweb-desktop --release --locked
- cd ui && tsc --strict --target ES2022 --module none --lib ES2022,DOM --outFile web/main.js main.ts

Local Rust/Cargo and direct GitHub network access are unavailable in the
dispatch environment. No claim of successful execution of those commands.
