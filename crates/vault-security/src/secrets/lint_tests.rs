//! Exercise Cargo's inherited lint in an isolated synthetic workspace.

use std::{
    fs,
    path::PathBuf,
    process::{Command, Output},
    time::{SystemTime, UNIX_EPOCH},
};

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn workspace_lint_rejects_unsafe() {
    // Reuse the actual policy, not a hard-coded deny in the probe crate.
    let workspace_manifest = include_str!("../../../../Cargo.toml");
    let (_, lint_section) = workspace_manifest
        .split_once("[workspace.lints.rust]\n")
        .expect("workspace Rust lint section");
    let lint_section = lint_section.split("\n[").next().expect("Rust lints");

    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let scratch = Scratch(
        std::env::temp_dir().join(format!("keeweb-t10-lint-{}-{stamp}", std::process::id())),
    );
    fs::create_dir(&scratch.0).expect("scratch directory");
    fs::create_dir_all(scratch.0.join("probe/src")).expect("probe directory");
    fs::write(
        scratch.0.join("Cargo.toml"),
        format!(
            "[workspace]\nmembers = [\"probe\"]\nresolver = \"2\"\n\n[workspace.lints.rust]\n{lint_section}"
        ),
    )
    .expect("workspace manifest");
    fs::write(
        scratch.0.join("probe/Cargo.toml"),
        "[package]\nname = \"lint-probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lints]\nworkspace = true\n",
    )
    .expect("probe manifest");

    let source = scratch.0.join("probe/src/lib.rs");
    let run_clippy = || -> Output {
        Command::new(env!("CARGO"))
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .arg("clippy")
            .arg("--offline")
            .arg("--manifest-path")
            .arg(scratch.0.join("Cargo.toml"))
            .arg("--target-dir")
            .arg(scratch.0.join("target"))
            .args(["--workspace", "--", "-D", "warnings"])
            .output()
            .expect("run Cargo Clippy")
    };

    // Positive control: do not mistake a missing tool or broken manifest for
    // enforcement of the lint.
    fs::write(&source, "pub fn probe() -> u8 { 0 }\n").expect("safe source");
    let safe = run_clippy();
    assert!(
        safe.status.success(),
        "safe control failed: {}",
        String::from_utf8_lossy(&safe.stderr)
    );

    // This text is only compiled in the disposable workspace, never in ours.
    fs::write(
        &source,
        "pub fn probe() -> u8 { let value = 0_u8; let pointer = &value as *const u8; unsafe { *pointer } }\n",
    )
    .expect("unsafe probe source");
    let rejected = run_clippy();
    let diagnostic = String::from_utf8_lossy(&rejected.stderr);
    assert!(
        !rejected.status.success(),
        "unsafe probe unexpectedly passed"
    );
    assert!(
        diagnostic.contains("unsafe_code") || diagnostic.contains("unsafe-code"),
        "expected the workspace unsafe lint, got: {diagnostic}"
    );
}
