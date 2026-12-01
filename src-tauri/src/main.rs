#![forbid(unsafe_code)]
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod session;

use std::sync::Mutex;

use session::{Session, Status};
use tauri::{AppHandle, State};
use tauri_plugin_dialog::DialogExt;

type CommandResult = Result<Status, &'static str>;

#[tauri::command]
fn vault_status(state: State<'_, Mutex<Session>>) -> CommandResult {
    Ok(state.lock().map_err(|_| "internal")?.status())
}

#[tauri::command]
async fn select_vault(app: AppHandle, state: State<'_, Mutex<Session>>) -> CommandResult {
    let picked = app
        .dialog()
        .file()
        .add_filter("KeePass database", &["kdbx"])
        .blocking_pick_file();
    let mut session = state.lock().map_err(|_| "internal")?;
    if let Some(path) = picked {
        session.select_vault(path.into_path().map_err(|_| "invalid_input")?)?;
    }
    Ok(session.status())
}

#[tauri::command]
async fn select_key(app: AppHandle, state: State<'_, Mutex<Session>>) -> CommandResult {
    let picked = app.dialog().file().blocking_pick_file();
    let mut session = state.lock().map_err(|_| "internal")?;
    if let Some(path) = picked {
        session.select_key(path.into_path().map_err(|_| "invalid_input")?)?;
    }
    Ok(session.status())
}

#[tauri::command]
fn clear_key(state: State<'_, Mutex<Session>>) -> CommandResult {
    let mut session = state.lock().map_err(|_| "internal")?;
    session.clear_key()?;
    Ok(session.status())
}

#[tauri::command]
fn unlock_vault(password: Option<String>, state: State<'_, Mutex<Session>>) -> CommandResult {
    let password = password.map(zeroize::Zeroizing::new);
    let mut session = state.lock().map_err(|_| "internal")?;
    // vault-storage currently exports only write_new_with. Do not bypass its
    // missing read/lock API by opening arbitrary files in this command.
    session.unlock_with(password, |_, _, _| Err("storage_unavailable"))?;
    Ok(session.status())
}

#[tauri::command]
fn lock_vault(state: State<'_, Mutex<Session>>) -> CommandResult {
    let mut session = state.lock().map_err(|_| "internal")?;
    session.lock();
    Ok(session.status())
}

fn main() {
    if tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(Mutex::new(Session::default()))
        .invoke_handler(tauri::generate_handler![
            vault_status,
            select_vault,
            select_key,
            clear_key,
            unlock_vault,
            lock_vault
        ])
        .run(tauri::generate_context!())
        .is_err()
    {
        std::process::exit(1);
    }
}
