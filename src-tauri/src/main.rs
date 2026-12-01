#![forbid(unsafe_code)]
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

pub mod clipboard;
pub mod edit;
pub mod password_tools;
pub mod session;

use std::sync::Mutex;
use std::time::{Duration, Instant};

use clipboard::NativePolicy;
use edit::{EntryDetail, FieldName, Request};
use session::{Session, Status};
use vault_core::EntryId;
use zeroize::Zeroizing;
use tauri::{AppHandle, Manager, State};
use tauri_plugin_dialog::DialogExt;

type CommandResult = Result<Status, &'static str>;

#[tauri::command]
fn vault_status(activity: Option<bool>, state: State<'_, Mutex<Session>>) -> CommandResult {
    let mut session = state.lock().map_err(|_| "internal")?;
    let now = Instant::now();
    if activity.unwrap_or(false) {
        session.activity(now);
    } else {
        session.expire(now);
    }
    Ok(session.status())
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
fn lock_vault(discard_confirmed: Option<bool>, state: State<'_, Mutex<Session>>, clipboard: State<'_, Mutex<NativePolicy>>) -> CommandResult {
    let mut session = state.lock().map_err(|_| "internal")?;
    let result = session.lock(discard_confirmed.unwrap_or(false));
    clipboard.lock().map_err(|_| "internal")?.tick(false)?;
    result?;
    Ok(session.status())
}

#[tauri::command]
fn edit_entry(request: Request, state: State<'_, Mutex<Session>>) -> CommandResult {
    let mut session = state.lock().map_err(|_| "internal")?;
    session.require_open()?;
    session.edit(request.into_edit()?)?;
    Ok(session.status())
}

#[tauri::command]
fn search_entries(query: String, state: State<'_, Mutex<Session>>) -> Result<Vec<EntryId>, &'static str> {
    state.lock().map_err(|_| "internal")?.search(&query)
}

#[tauri::command]
fn entry_detail(id: EntryId, state: State<'_, Mutex<Session>>) -> Result<EntryDetail, &'static str> {
    state.lock().map_err(|_| "internal")?.entry_detail(id)
}

#[tauri::command]
fn save_vault(state: State<'_, Mutex<Session>>) -> CommandResult {
    let mut session = state.lock().map_err(|_| "internal")?;
    session.save_with(|_| Err("storage_unavailable"))?;
    Ok(session.status())
}

#[tauri::command]
fn generate_password(length: usize, state: State<'_, Mutex<Session>>) -> Result<String, &'static str> {
    state.lock().map_err(|_| "internal")?.require_open()?;
    let mut generated = password_tools::os_password(length)?;
    Ok(std::mem::take(&mut *generated))
}

fn now_seconds() -> Result<u64, &'static str> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| "internal")
}

#[tauri::command]
fn entry_totp(id: EntryId, state: State<'_, Mutex<Session>>) -> Result<String, &'static str> {
    let seed = state.lock().map_err(|_| "internal")?.field(id, FieldName::Otp)?;
    let mut code = password_tools::entry_code(seed.expose_secret(), now_seconds()?)?;
    Ok(std::mem::take(&mut *code))
}

#[tauri::command]
fn copy_entry(id: EntryId, field: FieldName, state: State<'_, Mutex<Session>>, clipboard: State<'_, Mutex<NativePolicy>>) -> Result<(), &'static str> {
    let mut session = state.lock().map_err(|_| "internal")?;
    let secret = session.field(id, field)?;
    let value = if field == FieldName::Otp {
        password_tools::entry_code(secret.expose_secret(), now_seconds()?)?
    } else {
        Zeroizing::new(secret.expose_secret().clone())
    };
    clipboard.lock().map_err(|_| "internal")?.copy(value)
}

#[tauri::command]
fn set_clipboard_enabled(enabled: bool, clipboard: State<'_, Mutex<NativePolicy>>) -> Result<(), &'static str> {
    clipboard.lock().map_err(|_| "internal")?.set_enabled(enabled)
}

fn main() {
    if tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(Mutex::new(Session::default()))
        .manage(Mutex::new(NativePolicy::default()))
        .setup(|app| {
            let handle = app.handle().clone();
            let _ = std::thread::spawn(move || loop {
                std::thread::sleep(Duration::from_secs(1));
                let state = handle.state::<Mutex<Session>>();
                if let Ok(mut session) = state.lock() {
                    session.expire(Instant::now());
                    let clipboard = handle.state::<Mutex<NativePolicy>>();
                    if let Ok(mut clipboard) = clipboard.lock() {
                        let _ = clipboard.tick(session.is_active());
                    };
                };
            });
            Ok(())
        })
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                let state = window.state::<Mutex<Session>>();
                if state
                    .lock()
                    .map_or(true, |session| session.has_unsaved_changes())
                {
                    api.prevent_close();
                } else {
                    let clipboard = window.state::<Mutex<NativePolicy>>();
                    if let Ok(mut clipboard) = clipboard.lock() {
                        let _ = clipboard.tick(false);
                    };
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            vault_status,
            select_vault,
            select_key,
            clear_key,
            unlock_vault,
            lock_vault,
            edit_entry,
            search_entries,
            entry_detail,
            save_vault,
            generate_password,
            entry_totp,
            copy_entry,
            set_clipboard_enabled
        ])
        .run(tauri::generate_context!())
        .is_err()
    {
        std::process::exit(1);
    }
}
