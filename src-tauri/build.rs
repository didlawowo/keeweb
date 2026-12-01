fn main() {
    tauri_build::try_build(
        tauri_build::Attributes::new().app_manifest(
            tauri_build::AppManifest::new().commands(&[
                "vault_status",
                "select_vault",
                "select_key",
                "clear_key",
                "unlock_vault",
                "lock_vault",
            ]),
        ),
    )
    .expect("desktop build configuration");
}
