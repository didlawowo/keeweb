# T11 — Rust supply chain and fuzz smoke tests

The product workspace remains stable Rust 1.92.0. The fuzz workspace is isolated;
CI uses nightly-2026-11-29 and versioned, SHA-256-verified upstream tool binaries.

The dependency policy is fail-closed: RustSec vulnerabilities, disallowed licenses,
duplicate versions and unknown sources fail the job. Baseline exceptions in `.cargo/deny.toml` are dated and limited to the observed versions;
the non-maintenance advisory has an enforced expiration. The MIT/Apache-2.0
allowlist and blocking rules for other third-party dependencies remain intact.
Remediation belongs to the owning business-crate task, not T11.

CycloneDX 1.5 JSON is generated for each product workspace member (all targets and
transitive dependencies) and attached to CI independently of policy success.

The fuzz inputs are synthetic and never access real vaults. KDBX calls the T2 product header and read boundaries with a public synthetic
password and tighter fuzz-specific resource limits. The earlier upstream-only
crash is rejected by the product header validation; no harness panic is suppressed.
IPC calls the T7 typed request/response decoders, duplicate-ID validation and frame
length checks. A short smoke run is not proof of exhaustive parser safety.

Local commands (with Rust and the pinned tools installed):

    cargo fmt --all --check
    cargo clippy --workspace --locked -- -D warnings
    cargo test --workspace --locked
    cargo audit --file Cargo.lock
    cargo deny --config .cargo/deny.toml --locked check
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
