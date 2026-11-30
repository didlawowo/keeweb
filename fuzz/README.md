# T11 — Rust supply chain and fuzz smoke tests

The product workspace remains stable Rust 1.92.0. The fuzz workspace is isolated;
CI uses nightly-2026-11-29 and versioned, SHA-256-verified upstream tool binaries.

The dependency policy is fail-closed: RustSec vulnerabilities, disallowed licenses,
duplicate versions and unknown sources fail the job. No advisory or license exception
is introduced. Dependency remediation belongs to the owning business-crate task,
not T11. Any future advisory exception must identify the advisory, exact affected
dependency, rationale, owner, review date and expiration date.

CycloneDX 1.5 JSON is generated for each product workspace member (all targets and
transitive dependencies) and attached to CI independently of policy success.

The fuzz inputs are synthetic and never access real vaults. KDBX calls the upstream
keepass parser and version parser with an empty key (no decryption coverage is
claimed). IPC currently exercises serde_json deserialization only: at this base
revision vault-protocol is a T1 stub. After T2/T7 are integrated, the harnesses must
call the product resource-limited KDBX and typed/framed IPC entry points, respectively;
a successful smoke test does not establish that these product boundaries are fuzzed.

Local commands (with Rust and the pinned tools installed):

    cargo fmt --all --check
    cargo clippy --workspace --locked -- -D warnings
    cargo test --workspace --locked
    cargo audit --file Cargo.lock
    cargo deny --locked check
    cargo cyclonedx --manifest-path Cargo.toml --format json --spec-version 1.5 --all --target all
    python3 fuzz/verify-sbom.py
    python3 fuzz/seed.py
    cp Cargo.lock fuzz/Cargo.lock
    cargo +nightly-2026-11-29 fuzz run --target x86_64-unknown-linux-gnu kdbx -- -max_total_time=10 -timeout=3 -rss_limit_mb=1024 -max_len=65536
    cargo +nightly-2026-11-29 fuzz run --target x86_64-unknown-linux-gnu ipc -- -max_total_time=10 -timeout=3 -rss_limit_mb=1024 -max_len=65536

The generated fuzz-only lockfile is seeded from the product lockfile and resolved
by Cargo; it is not a product dependency lock. Crash inputs are CI artifacts, not
committed automatically. Fuzzing uses two short, bounded runs; compilation time is
separate. No repository-authored unsafe block is used.
