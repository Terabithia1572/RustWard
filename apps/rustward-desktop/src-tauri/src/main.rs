//! RustWard desktop shell.
//!
//! The webview can call two commands. `relaunch_elevated` restarts this
//! executable through the Windows consent prompt and takes no arguments.
//! `ipc_call` forwards a typed [`Request`] to the selected backend:
//! * release builds: the RustWard Windows service over named pipes, where the
//!   service authorizes every privileged request against the caller's Windows
//!   token (elevated administrator). The UI grants nothing by itself.
//! * debug builds with `dev-backend`: an in-process backend over a temporary
//!   development database, using the same validation and authorization code.
//!
//! STATUS: compiled, clippy-checked and tested (Tauri mock runtime) on Linux
//! with webkit2gtk in the development container (`scripts/verify-all.sh`).
//! The Windows build (WebView2, MSI) is NOT VERIFIED and must be done on
//! Windows 10 Pro x64.
// Release builds, and the debug "preview" build made by
// scripts\windows\Build-RustWard.ps1 (feature `gui-subsystem`), open as a
// normal Windows GUI app without a console window.
#![cfg_attr(
    any(not(debug_assertions), feature = "gui-subsystem"),
    windows_subsystem = "windows"
)]

use std::sync::{Arc, Mutex};

use rustward_ipc::messages::{Request, ResponseBody};
use rustward_ipc::{ErrorCode, IpcError};
use rustward_ui_bridge::Bridge;
use tauri::{Emitter, Manager, WindowEvent};

struct AppState {
    bridge: Arc<Bridge>,
    session_token: Mutex<Option<String>>,
    approved_exit_nonce: Mutex<Option<String>>,
}

/// The single command exposed to the webview.
#[tauri::command]
async fn ipc_call<R: tauri::Runtime>(
    app: tauri::AppHandle<R>,
    state: tauri::State<'_, AppState>,
    request: Request,
) -> Result<ResponseBody, IpcError> {
    let bridge = Arc::clone(&state.bridge);
    let token = state.session_token.lock().ok().and_then(|g| g.clone());
    let clears_session = matches!(
        request,
        Request::Logout | Request::LockSession | Request::ResetPasswordWithRecovery { .. }
    );
    let is_verify_exit = matches!(request, Request::VerifyExitAuthorization { .. });

    // Pipe I/O and SQLite are blocking; keep them off the async runtime.
    let result =
        tauri::async_runtime::spawn_blocking(move || bridge.call_with_token(request, token))
            .await
            .map_err(|e| {
                IpcError::new(ErrorCode::Internal, format!("backend worker failed: {e}"))
            })?;

    match &result {
        Ok(ResponseBody::Login(login)) => {
            if let Ok(mut guard) = state.session_token.lock() {
                *guard = Some(login.session_token.clone());
            }
        }
        Ok(ResponseBody::ExitAuthorized(exit))
            if exit.authorized && !exit.exit_nonce.is_empty() =>
        {
            if let Ok(mut guard) = state.approved_exit_nonce.lock() {
                *guard = Some(exit.exit_nonce.clone());
            }
            if let Some(win) = app.get_webview_window("main") {
                let _ = win.close();
            }
        }
        Ok(_) if clears_session => {
            if let Ok(mut guard) = state.session_token.lock() {
                *guard = None;
            }
        }
        Err(err) if !is_verify_exit && err.code == ErrorCode::Unauthorized => {
            let lower = err.message.to_ascii_lowercase();
            if lower.contains("session") || lower.contains("authentication required") {
                if let Ok(mut guard) = state.session_token.lock() {
                    *guard = None;
                }
            }
        }
        _ => {}
    }

    result
}

/// Restart RustWard elevated through the Windows consent prompt (UAC).
///
/// Takes no arguments and can start nothing but this same executable, with
/// no command line: it is not a way to run anything else elevated. Policy
/// changes still go only through `ipc_call` to the RustWard service, which
/// checks the elevated Windows token itself. Returns `started` (the elevated
/// window opens and this one closes) or `cancelled` (the prompt was declined;
/// nothing changes).
#[tauri::command]
async fn relaunch_elevated<R: tauri::Runtime>(
    app: tauri::AppHandle<R>,
) -> Result<String, IpcError> {
    let outcome = tauri::async_runtime::spawn_blocking(elevate::relaunch)
        .await
        .map_err(|e| IpcError::new(ErrorCode::Internal, format!("elevation worker failed: {e}")))?
        .map_err(|e| IpcError::new(ErrorCode::Internal, e))?;
    match outcome {
        elevate::Outcome::Started => {
            // Give the webview a moment to show the result, then close this
            // unelevated window; the elevated one is already starting.
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(1500));
                app.exit(0);
            });
            Ok("started".into())
        }
        elevate::Outcome::Cancelled => Ok("cancelled".into()),
    }
}

/// Windows consent prompt for this executable only.
mod elevate {
    /// Result of a relaunch request.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub enum Outcome {
        /// The elevated instance was started.
        Started,
        /// The administrator declined the prompt.
        Cancelled,
    }

    #[cfg(windows)]
    pub fn relaunch() -> Result<Outcome, String> {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::{GetLastError, ERROR_CANCELLED};
        use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOASYNC, SHELLEXECUTEINFOW};
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

        let exe = std::env::current_exe().map_err(|e| format!("own executable not found: {e}"))?;
        let file: Vec<u16> = exe
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let verb: Vec<u16> = "runas".encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: SHELLEXECUTEINFOW is plain data; all-zero is a valid start.
        let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
        info.cbSize = u32::try_from(std::mem::size_of::<SHELLEXECUTEINFOW>()).unwrap_or(0);
        info.fMask = SEE_MASK_NOASYNC;
        info.lpVerb = verb.as_ptr();
        info.lpFile = file.as_ptr();
        info.nShow = SW_SHOWNORMAL;
        // SAFETY: `info` is initialised and its string pointers outlive the call.
        let ok = unsafe { ShellExecuteExW(&mut info) };
        if ok != 0 {
            return Ok(Outcome::Started);
        }
        // SAFETY: reads the calling thread's last error.
        let err = unsafe { GetLastError() };
        if err == ERROR_CANCELLED {
            Ok(Outcome::Cancelled)
        } else {
            Err(format!(
                "the elevation prompt could not be shown (Win32 error {err})"
            ))
        }
    }

    #[cfg(not(windows))]
    pub fn relaunch() -> Result<Outcome, String> {
        Err("elevation through the Windows consent prompt is only available on Windows".into())
    }
}

fn context<R: tauri::Runtime>() -> tauri::Context<R> {
    tauri::generate_context!()
}

fn with_backend<R: tauri::Runtime>(
    builder: tauri::Builder<R>,
    bridge: Bridge,
) -> tauri::Builder<R> {
    builder
        .manage(AppState {
            bridge: Arc::new(bridge),
            session_token: Mutex::new(None),
            approved_exit_nonce: Mutex::new(None),
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let state = window.state::<AppState>();
                let authorized = state
                    .approved_exit_nonce
                    .lock()
                    .ok()
                    .and_then(|mut g| g.take())
                    .is_some();
                if !authorized {
                    api.prevent_close();
                    let _ = window.emit("rustward://exit-requested", ());
                }
            }
        })
        .invoke_handler(tauri::generate_handler![ipc_call, relaunch_elevated])
}

fn main() {
    let bridge = Bridge::select();
    eprintln!("RustWard desktop: backend = {}", bridge.name());
    let result = with_backend(tauri::Builder::default(), bridge).run(context());
    if let Err(e) = result {
        eprintln!("RustWard desktop failed to start: {e}");
        std::process::exit(1);
    }
}

/// Drives `ipc_call` through Tauri's real IPC layer (mock runtime), including
/// the capability/ACL check from `capabilities/default.json`, into the
/// development backend. Runs on any host with the webview dev libraries; it is
/// NOT evidence of Windows behaviour.
#[cfg(all(test, debug_assertions, feature = "dev-backend"))]
mod tests {
    use serde_json::{json, Value};
    use tauri::ipc::{CallbackFn, InvokeBody};
    use tauri::test::{get_ipc_response, mock_builder, INVOKE_KEY};
    use tauri::webview::InvokeRequest;
    use tauri::WebviewWindowBuilder;

    use super::{context, with_backend, Bridge};

    struct Harness {
        _dir: TempDir,
        webview: tauri::WebviewWindow<tauri::test::MockRuntime>,
        _app: tauri::App<tauri::test::MockRuntime>,
    }

    struct TempDir(std::path::PathBuf);
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn harness(name: &str) -> Harness {
        let dir =
            std::env::temp_dir().join(format!("rustward-tauri-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let bridge = Bridge::dev_at(&dir).unwrap();
        let app = with_backend(mock_builder(), bridge)
            .build(context())
            .unwrap();
        let webview = WebviewWindowBuilder::new(&app, "main", Default::default())
            .build()
            .unwrap();
        Harness {
            _dir: TempDir(dir),
            webview,
            _app: app,
        }
    }

    fn invoke(h: &Harness, cmd: &str, body: Value) -> Result<Value, Value> {
        let url = if cfg!(windows) {
            "http://tauri.localhost"
        } else {
            "tauri://localhost"
        };
        get_ipc_response(
            &h.webview,
            InvokeRequest {
                cmd: cmd.into(),
                callback: CallbackFn(0),
                error: CallbackFn(1),
                url: url.parse().unwrap(),
                body: InvokeBody::Json(body),
                headers: Default::default(),
                invoke_key: INVOKE_KEY.to_string(),
            },
        )
        .map(|r| r.deserialize::<Value>().unwrap())
    }

    #[test]
    fn dashboard_round_trip_reports_unverified_protection() {
        let h = harness("dash");
        // Unauthenticated requests are blocked while mandatory setup is pending.
        let unauth = invoke(
            &h,
            "ipc_call",
            json!({ "request": { "type": "get_dashboard" } }),
        )
        .unwrap_err();
        assert_eq!(unauth["code"], "unauthorized");

        setup_admin(&h);
        let v = invoke(
            &h,
            "ipc_call",
            json!({ "request": { "type": "get_dashboard" } }),
        )
        .unwrap();
        assert_eq!(v["type"], "dashboard");
        assert_eq!(v["data"]["protection_verified"], false);
        assert_eq!(
            v["data"]["not_validated_banner"],
            "Koruma henüz gerçek Windows ortamında doğrulanmadı."
        );
        assert_eq!(v["data"]["service"]["backend"], "dev_backend");
    }

    /// The administrator approval button sends `apply_compound_policy`
    /// through the one registered command. The request must be accepted by
    /// the command layer and must end in an explicit, typed result: never a
    /// hang and never a silent success. (Development backend: it cannot
    /// change Windows, and says so.)
    #[test]
    fn apply_request_round_trips_through_ipc_call_and_ends_in_an_explicit_result() {
        let h = harness("apply");
        let request = |version: u64| {
            json!({ "request": {
                "type": "apply_compound_policy",
                "retroactive": true,
                "expected_policy_version": version
            }})
        };

        // A malformed request is rejected by validation, not ignored.
        let invalid = invoke(&h, "ipc_call", request(0)).unwrap_err();
        assert_eq!(invalid["code"], "invalid_request");

        // Not signed in: refused as unauthorized, not ignored.
        let unauth = invoke(&h, "ipc_call", request(1)).unwrap_err();
        assert_eq!(unauth["code"], "unauthorized");

        setup_admin(&h);
        let plan = invoke(
            &h,
            "ipc_call",
            json!({ "request": { "type": "get_compound_policy_plan" } }),
        )
        .unwrap();
        let version = plan["data"]["policy_version"].as_u64().unwrap();
        let e = invoke(&h, "ipc_call", request(version)).unwrap_err();
        assert!(e["code"].is_string(), "{e}");
        assert!(
            e["message"]
                .as_str()
                .is_some_and(|m| m.contains("Windows was not changed")),
            "{e}"
        );

        // A command that is not registered is rejected by the command layer.
        assert!(invoke(&h, "apply_compound_policy", json!({})).is_err());
    }

    fn setup_admin(h: &Harness) {
        let res = invoke(
            h,
            "ipc_call",
            json!({
                "request": {
                    "type": "setup_initial_admin",
                    "username": "secadmin",
                    "display_name": "Güvenlik Yöneticisi",
                    "password": "Strong!Admin#2026"
                }
            }),
        )
        .unwrap();
        assert_eq!(res["type"], "login");
    }

    #[test]
    fn policy_mutation_persists_and_checks_version() {
        let h = harness("mut");
        setup_admin(&h);
        let m = invoke(
            &h,
            "ipc_call",
            json!({ "request": { "type": "list_manufacturers" } }),
        )
        .unwrap();
        let version = m["data"]["policy_version"].as_u64().unwrap();
        let id = m["data"]["manufacturers"][0]["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let allowed = m["data"]["manufacturers"][0]["allowed"].as_bool().unwrap();
        let req = |v: u64| json!({ "request": { "type": "set_manufacturer_allowed", "id": id, "allowed": !allowed, "expected_policy_version": v } });
        let ok = invoke(&h, "ipc_call", req(version)).unwrap();
        assert_eq!(ok["type"], "mutation");
        assert_eq!(ok["data"]["policy_version"].as_u64(), Some(version + 1));
        let stale = invoke(&h, "ipc_call", req(version)).unwrap_err();
        assert_eq!(stale["code"], "conflict");
    }

    #[test]
    fn protected_close_requires_admin_exit_verification() {
        let h = harness("exit");
        let setup_missing = invoke(
            &h,
            "ipc_call",
            json!({
                "request": {
                    "type": "verify_exit_authorization",
                    "username": "secadmin",
                    "password": "Strong!Admin#2026"
                }
            }),
        )
        .unwrap_err();
        assert_eq!(setup_missing["code"], "unauthorized");

        setup_admin(&h);

        // Wrong password is rejected.
        let bad_pw = invoke(
            &h,
            "ipc_call",
            json!({
                "request": {
                    "type": "verify_exit_authorization",
                    "username": "secadmin",
                    "password": "Wrong!Password1"
                }
            }),
        )
        .unwrap_err();
        assert_eq!(bad_pw["code"], "unauthorized");

        // Correct admin password issues single-use exit authorization.
        let ok = invoke(
            &h,
            "ipc_call",
            json!({
                "request": {
                    "type": "verify_exit_authorization",
                    "username": "secadmin",
                    "password": "Strong!Admin#2026"
                }
            }),
        )
        .unwrap();
        assert_eq!(ok["type"], "exit_authorized");
        assert_eq!(ok["data"]["authorized"], true);
    }

    #[test]
    fn malformed_requests_are_rejected() {
        let h = harness("bad");
        assert!(invoke(
            &h,
            "ipc_call",
            json!({ "request": { "type": "drop_all_tables" } })
        )
        .is_err());
        assert!(invoke(
            &h,
            "ipc_call",
            json!({ "request": { "type": "list_blocked", "limit": "x" } })
        )
        .is_err());
        let invalid = invoke(
            &h,
            "ipc_call",
            json!({ "request": { "type": "explain_device", "device_key": "" } }),
        )
        .unwrap_err();
        assert!(invalid["code"].is_string(), "{invalid}");
    }

    #[test]
    fn only_ipc_call_is_exposed() {
        let h = harness("acl");
        assert!(invoke(
            &h,
            "plugin:fs|read_file",
            json!({ "path": "C:/Windows/win.ini" })
        )
        .is_err());
        assert!(invoke(&h, "not_a_command", json!({})).is_err());
    }
}
