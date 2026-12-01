# T5 / T5b — synthetic acceptance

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

**Storage remains intentionally fail-closed.** No direct file open or fake
production unlock. Save returns storage_unavailable and retains dirty data.
Real unlock/save and native GUI acceptance require the separately owned storage
read lease/replace and KDBX writer.

After those APIs are integrated, use only a disposable synthetic fixture from
fixtures/README.md. Unlock, create in a selected group, edit fields (blank
protected fields unchanged unless explicitly edited), search title/username/URL,
delete with confirmation, save and reopen. Check unknown fields/history and
attachments survive. Test save failure and lock/close discard confirmation.
Generate a 24-character password; set TOTP to the public RFC seed
GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ and compare against an independent authenticator.
Copy synthetic password, verify expiry at 30 s, replacement clipboard content
preserved, disabled copying refused, and lock clears owned clipboard text.
Check idle timeout and activity reset. No real vault or secret.

Run cargo fmt --all --check, cargo clippy --workspace --locked -- -D warnings,
cargo test --workspace --locked; regenerate UI with
tsc --strict --target ES2022 --module none --lib ES2022,DOM --outFile web/main.js main.ts
from ui/. Native GUI recipe not executed.
