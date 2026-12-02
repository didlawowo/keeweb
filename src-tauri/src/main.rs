#![forbid(unsafe_code)]
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

pub mod clipboard;
#[cfg(unix)]
mod ipc;
pub mod password_tools;

use std::sync::Mutex;
use std::time::{Duration, Instant};

use clipboard::NativePolicy;
use keeweb_desktop::edit::{EntryDetail, FieldName, Request};
use keeweb_desktop::session::{Session, Status};
use tauri::{AppHandle, Manager, State};
use tauri_plugin_dialog::DialogExt;
use vault_core::EntryId;
use zeroize::Zeroizing;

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
async fn unlock_vault(password: Option<String>, app: AppHandle) -> CommandResult {
    let password = password.map(Zeroizing::new);
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Mutex<Session>>();
        let mut session = state.lock().map_err(|_| "internal")?;
        session.unlock(password)?;
        Ok(session.status())
    })
    .await
    .map_err(|_| "internal")?
}

// All native clipboard operations run on the GUI thread. Never wait for
// the GUI while holding the session mutex.
async fn on_main<T: Send + 'static>(
    app: AppHandle,
    job: impl FnOnce(AppHandle) -> Result<T, &'static str> + Send + 'static,
) -> Result<T, &'static str> {
    let (sender, receiver) = std::sync::mpsc::sync_channel(1);
    let handle = app.clone();
    app.run_on_main_thread(move || {
        let _ = sender.send(job(handle));
    })
    .map_err(|_| "internal")?;
    tauri::async_runtime::spawn_blocking(move || receiver.recv().map_err(|_| "internal"))
        .await
        .map_err(|_| "internal")??
}

#[tauri::command]
async fn lock_vault(discard_confirmed: Option<bool>, app: AppHandle) -> CommandResult {
    on_main(app, move |app| {
        let result = {
            let state = app.state::<Mutex<Session>>();
            let mut session = state.lock().map_err(|_| "internal")?;
            session
                .lock(discard_confirmed.unwrap_or(false))
                .map(|_| session.status())
        };
        let clipboard = app.state::<Mutex<NativePolicy>>();
        let cleared = clipboard.try_lock().map_err(|_| "internal")?.tick(false);
        result.and_then(|status| cleared.map(|_| status))
    })
    .await
}

#[tauri::command]
fn edit_entry(request: Request, state: State<'_, Mutex<Session>>) -> CommandResult {
    let mut session = state.lock().map_err(|_| "internal")?;
    session.require_open()?;
    session.edit(request.into_edit()?)?;
    Ok(session.status())
}

#[tauri::command]
fn search_entries(
    query: String,
    state: State<'_, Mutex<Session>>,
) -> Result<Vec<EntryId>, &'static str> {
    state.lock().map_err(|_| "internal")?.search(&query)
}

#[tauri::command]
fn entry_detail(
    id: EntryId,
    state: State<'_, Mutex<Session>>,
) -> Result<EntryDetail, &'static str> {
    state.lock().map_err(|_| "internal")?.entry_detail(id)
}

#[tauri::command]
async fn save_vault(app: AppHandle) -> CommandResult {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Mutex<Session>>();
        let mut session = state.lock().map_err(|_| "internal")?;
        session.save()?;
        Ok(session.status())
    })
    .await
    .map_err(|_| "internal")?
}

#[tauri::command]
fn generate_password(
    length: usize,
    state: State<'_, Mutex<Session>>,
) -> Result<String, &'static str> {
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
    let seed = state
        .lock()
        .map_err(|_| "internal")?
        .field(id, FieldName::Otp)?;
    let mut code = password_tools::entry_code(seed.expose_secret(), now_seconds()?)?;
    Ok(std::mem::take(&mut *code))
}

#[tauri::command]
async fn copy_entry(id: EntryId, field: FieldName, app: AppHandle) -> Result<(), &'static str> {
    on_main(app, move |app| {
        let state = app.state::<Mutex<Session>>();
        let mut session = state.lock().map_err(|_| "internal")?;
        let secret = session.field(id, field)?;
        let value = if field == FieldName::Otp {
            password_tools::entry_code(secret.expose_secret(), now_seconds()?)?
        } else {
            Zeroizing::new(secret.expose_secret().clone())
        };
        let clipboard = app.state::<Mutex<NativePolicy>>();
        let result = clipboard.try_lock().map_err(|_| "internal")?.copy(value);
        result
    })
    .await
}

#[tauri::command]
async fn set_clipboard_enabled(enabled: bool, app: AppHandle) -> Result<(), &'static str> {
    on_main(app, move |app| {
        let clipboard = app.state::<Mutex<NativePolicy>>();
        let result = clipboard
            .try_lock()
            .map_err(|_| "internal")?
            .set_enabled(enabled);
        result
    })
    .await
}

fn main() {
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(Mutex::new(Session::default()))
        .manage(Mutex::new(NativePolicy::default()))
        .setup(|app| {
            #[cfg(unix)]
            match ipc::start(app.handle().clone()) {
                Ok(server) => {
                    app.manage(server);
                }
                Err(_) => eprintln!("IPC unavailable"),
            }
            let handle = app.handle().clone();
            let _ = std::thread::spawn(move || loop {
                std::thread::sleep(Duration::from_secs(1));
                // Session expiry remains independent of the GUI event loop.
                let state = handle.state::<Mutex<Session>>();
                if let Ok(mut session) = state.lock() {
                    session.expire(Instant::now());
                };
                let app = handle.clone();
                let _ = handle.run_on_main_thread(move || {
                    let active = {
                        let state = app.state::<Mutex<Session>>();
                        let Ok(session) = state.try_lock() else {
                            return;
                        };
                        session.is_active()
                    };
                    let clipboard = app.state::<Mutex<NativePolicy>>();
                    if let Ok(mut clipboard) = clipboard.try_lock() {
                        let _ = clipboard.tick(active);
                    };
                });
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
                    if let Ok(mut clipboard) = clipboard.try_lock() {
                        let _ = clipboard.tick(false);
                    } else {
                        api.prevent_close();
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
        .build(tauri::generate_context!());
    let Ok(app) = app else {
        std::process::exit(1);
    };
    app.run(|handle, event| {
        #[cfg(unix)]
        if matches!(&event, tauri::RunEvent::Exit) {
            if let Some(server) = handle.try_state::<ipc::Server>() {
                server.stop();
            }
        }
        if let tauri::RunEvent::ExitRequested { api, .. } = event {
            let state = handle.state::<Mutex<Session>>();
            if state
                .lock()
                .map_or(true, |session| session.has_unsaved_changes())
            {
                api.prevent_exit();
            } else {
                let clipboard = handle.state::<Mutex<NativePolicy>>();
                let result = clipboard
                    .try_lock()
                    .map_err(|_| "internal")
                    .and_then(|mut policy| policy.tick(false));
                if result.is_err() {
                    api.prevent_exit();
                }
            }
        }
    });
}
