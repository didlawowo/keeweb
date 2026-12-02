fn main() {
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(
        tauri_build::AppManifest::new().commands(&[
            "vault_status",
            "select_vault",
            "select_key",
            "clear_key",
            "unlock_vault",
            "lock_vault",
            "edit_entry",
            "search_entries",
            "entry_detail",
            "save_vault",
            "generate_password",
            "entry_totp",
            "copy_entry",
            "set_clipboard_enabled",
        ]),
    ))
    .expect("desktop build configuration");
}
