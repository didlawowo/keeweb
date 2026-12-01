# T4 — desktop shell (integration draft)

Dispatch: keeweb-rust-20261130/T4. The application is read-only. No extension,
socket, editing, export, backup, or packaging is part of this task.

## Current blockers

- The integration branch lockfile does not yet contain Tauri 2, tauri-build,
  tauri-plugin-dialog or the desktop workspace member. A maintainer with Cargo
  and registry access must resolve and commit the shared lockfile. Do not remove
  --locked from CI or hand-edit the lockfile.
- vault-storage exports only write_new_with. It has no read/exclusive-lock guard
  for a vault or a bounded key-file reader. The production unlock command fails
  closed with storage_unavailable until the storage owner supplies this API.
  Session::unlock_with is the integration seam: it requires the authenticated
  vault and an owned lease that survives until lock. Do not use direct file access
  in place of vault-storage. The successful state test injects a synthetic model;
  the invalid-input test exercises vault-core with malformed synthetic bytes.
- T11 owns a concurrent change to .github/workflows/ci.yml (PR #31). Coordinate
  before adding the Linux system-dependency installation step and a macOS build.
  The shared workflow is not changed here.

## Reproduction and manual acceptance (not executed yet)

1. After lockfile and storage integration, install Rust 1.92 and system
   dependencies. Ubuntu: libwebkit2gtk-4.1-dev, librsvg2-dev, patchelf.
   macOS: Xcode command-line tools. Build on each platform.
2. From the repository root, generate only the synthetic fixtures as documented
   in fixtures/README.md. Rebuild the static UI with TypeScript 5.8.3:
   cd ui && tsc --strict --target ES2022 --module none --lib ES2022,DOM --outFile web/main.js main.ts
   The checked-in JS is generated from main.ts; no remote scripts are loaded.
3. Run cargo fmt --all --check, cargo clippy --workspace --locked -- -D warnings,
   cargo test --workspace --locked, cargo build -p keeweb-desktop --release --locked,
   then run target/release/keeweb-desktop. Confirm the window opens.
4. Select fixtures/generated/synthetic-4.1.kdbx through the native picker.
   Use the public test password documented in fixtures/README.md. Confirm the
   synthetic group/entry titles render and protected fields do not.
5. Lock: the tree and password input must be empty; repeat with an incorrect
   password, malformed input, and cancellation of the picker. No raw path or
   underlying error may appear in the WebView. A key-only and combined-key
   fixture must be supplied by the fixture owner to finish that manual coverage.
6. Confirm release devtools are unavailable and only the six named application
   commands are permitted by the main-window capability. No generic filesystem,
   HTTP, shell, or frontend dialog capability is granted.

The IPC password string is immediately wrapped in Zeroizing on the Rust side;
the WebView input is cleared at submission. The model is scrubbed on drop, but
this does not guarantee erasure of WebView, parser, swap, or dependency buffers.
T10 integration must be checked once its public secret-owner API is available.
No real vault or secret was used.
