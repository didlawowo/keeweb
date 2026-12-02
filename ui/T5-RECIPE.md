# T5 / T5b / T5c — synthetic acceptance

The desktop now exposes typed, allow-listed edit, detail, search, generate,
TOTP, copy, clipboard preference and save commands. Protected existing values
are not sent in entry details. Copy is native text only with 30-second expiry
and disable-copy preference; Native GTK (Linux) and AppKit (macOS) use the GUI thread;
other platforms fail closed with clipboard_unavailable. No new Windows clipboard
backend is introduced in T5b. Clipboard ownership
comparison is best effort; other apps and clipboard history can retain copies.
The inactivity timeout remains 5 minutes. Dirty sessions freeze and hide
metadata until explicit discard or verified save; a real encrypted writer is
required for full eviction. Drafts not applied to the vault are cleared on idle (the editor explicitly warns about this). Window close and application exit reject unsaved model changes. Clipboard setting is session-local; direct WebView copy/cut is blocked while unlocked to route copies through the expiry policy.

**Real unlock is wired (T5c).** FileLease holds an exclusive non-blocking
lock over the bounded 64 MiB snapshot until session lock/drop. Key files are
separately bounded to 1 MiB with an extra-byte probe and zeroized temporary
bytes. Authentication failures are redacted; wrong credentials and corrupted
authenticated content share a code. Save is deliberately fail-closed with
storage_unavailable until T16 (#41), preserving dirty state. No direct vault
file opening or writing in product code.

Use only a disposable synthetic fixture from fixtures/README.md. Unlock, create in a selected group, edit fields (blank
protected fields unchanged unless explicitly edited), search title/username/URL,
delete with confirmation. Save must fail with storage_unavailable; edited
values remain in memory. Confirm lock/close discard protection. Explicitly
discard, reopen and verify the original fixture is unchanged. Successful save
and round-trip acceptance await T16.
Generate a 24-character password; set TOTP to the public RFC seed
GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ and compare against an independent authenticator.
Copy synthetic password, verify expiry at 30 s, replacement clipboard content
preserved, disabled copying refused, and lock clears owned clipboard text.
Check idle timeout and activity reset. No real vault or secret.

Run cargo fmt --all --check, cargo clippy --workspace --locked -- -D warnings,
cargo test --workspace --locked; regenerate UI with
tsc --strict --target ES2022 --module none --lib ES2022,DOM --outFile web/main.js main.ts
from ui/. Native GUI recipe not executed. The integration target
`cargo test -p keeweb-desktop --test unlock --locked -- --nocapture` opens
fixture copies, checks serialization, lease contention/release, invalid
credentials, oversized vault/key files and failed-save dirty-state retention.
Missing generated fixture prints an explicit SKIP; generate it before running.
