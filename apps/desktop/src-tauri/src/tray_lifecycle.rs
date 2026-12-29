//! Cross-platform tray / menu-bar lifecycle, low-memory WebView destruction on close,
//! cold window rebuild (`ensure_main_window`), and single-instance foreground wakeup.
//!
//! Architectural goals (Plan 01 Step A4):
//! - `--minimized` startup destroys the initial `main` WebView so only Rust core + tray stay resident.
//! - Clicking the main window close button (`×`) when `allow_remote == true` lets the OS actually
//!   destroy the WebView (releasing 180–320 MB of WebView2/WebKit RAM & GPU usage within 1–2s),
//!   while `RunEvent::ExitRequested { code: None, .. }` calls `api.prevent_exit()`.
//! - Re-opening from tray, macOS Dock reopen, or a second process launch (`single-instance`)
//!   rebuilds the `main` WebView cleanly from `tauri.conf.json` off the synchronous event handler
//!   thread (avoiding WebView2 STA deadlocks on Windows) and re-applies Mica / Vibrancy.

use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use serde::Deserialize;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use tauri::Emitter;
use tauri::{App, AppHandle, Manager, WebviewWindow, WebviewWindowBuilder};

use crate::DesktopState;

pub const MAIN_WINDOW_LABEL: &str = "main";
/// Filename in `data_dir` storing desktop preferences (including `close_to_tray`).
pub const DESKTOP_PREFS_FILENAME: &str = "desktop_prefs.json";

const CLOSE_TO_TRAY_UNSET: u8 = 0;
const CLOSE_TO_TRAY_FALSE: u8 = 1;
const CLOSE_TO_TRAY_TRUE: u8 = 2;

/// Optional runtime override for `close_to_tray` updated live by settings commands (`prefs.rs`).
static CLOSE_TO_TRAY_OVERRIDE: AtomicU8 = AtomicU8::new(CLOSE_TO_TRAY_UNSET);

#[derive(Debug, Default, Deserialize)]
struct DesktopPrefsTraySlice {
    #[serde(default)]
    close_to_tray: Option<bool>,
}

/// Updates the in-memory `close_to_tray` override (pass `None` to fall back to persisted prefs).
#[allow(dead_code)]
pub fn set_close_to_tray_preference(enabled: Option<bool>) {
    let encoded = match enabled {
        None => CLOSE_TO_TRAY_UNSET,
        Some(false) => CLOSE_TO_TRAY_FALSE,
        Some(true) => CLOSE_TO_TRAY_TRUE,
    };
    CLOSE_TO_TRAY_OVERRIDE.store(encoded, Ordering::Release);
}

/// Reads the user's persisted `close_to_tray` preference from `data_dir/desktop_prefs.json`.
///
/// Returns `None` when the file does not exist yet or the field is omitted so default
/// behavior remains backward-compatible with `allow_remote`.
pub fn read_close_to_tray_preference(data_dir: &Path) -> Option<bool> {
    let path = data_dir.join(DESKTOP_PREFS_FILENAME);
    if !path.exists() {
        return None;
    }
    let raw = match std::fs::read_to_string(&path) {
        Ok(content) => content,
        Err(err) => {
            tracing::warn!(
                path = %path.display(),
                error = %err,
                "Failed to read desktop_prefs.json for close_to_tray preference"
            );
            return None;
        }
    };
    match serde_json::from_str::<DesktopPrefsTraySlice>(&raw) {
        Ok(slice) => slice.close_to_tray,
        Err(err) => {
            tracing::warn!(
                path = %path.display(),
                error = %err,
                "Failed to parse desktop_prefs.json for close_to_tray preference"
            );
            None
        }
    }
}

/// Resolves the effective `close_to_tray` preference by prioritizing any live runtime override
/// over the persisted `desktop_prefs.json` value.
pub fn effective_close_to_tray_preference(data_dir: Option<&Path>) -> Option<bool> {
    match CLOSE_TO_TRAY_OVERRIDE.load(Ordering::Acquire) {
        CLOSE_TO_TRAY_TRUE => Some(true),
        CLOSE_TO_TRAY_FALSE => Some(false),
        _ => data_dir.and_then(read_close_to_tray_preference),
    }
}

/// Pure decision function controlling whether closing the main WebView keeps the tray core alive.
///
/// Safety & UX invariants:
/// - Always returns `true` when a native GPU streaming session is active or during `--minimized` startup.
/// - Honors explicit user `close_to_tray` preference (`Some(true)` stays resident in tray after
///   safely destroying the WebView; `Some(false)` allows clean process exit).
/// - When `close_to_tray` is unset (`None`), preserves legacy behavior (`allow_remote`).
pub(crate) fn evaluate_keep_alive_in_tray(
    started_minimized_idle: bool,
    close_to_tray_pref: Option<bool>,
    allow_remote: bool,
    has_active_stream: bool,
) -> bool {
    if has_active_stream || started_minimized_idle {
        return true;
    }
    match close_to_tray_pref {
        Some(enabled) => enabled,
        None => allow_remote,
    }
}
#[cfg(not(any(target_os = "android", target_os = "ios")))]
const TRAY_ID: &str = "linkpulse-tray";
#[cfg(not(any(target_os = "android", target_os = "ios")))]
const MENU_SHOW: &str = "show";
#[cfg(not(any(target_os = "android", target_os = "ios")))]
const MENU_DISCONNECT: &str = "disconnect";
#[cfg(not(any(target_os = "android", target_os = "ios")))]
const MENU_QUIT: &str = "quit";

/// Prevents concurrent cold rebuilds when the tray icon or launcher is clicked rapidly.
static REBUILDING_MAIN_WINDOW: AtomicBool = AtomicBool::new(false);

/// Keeps the tray process alive if launched with `--minimized` even before any window is shown.
static STARTED_MINIMIZED_IDLE: AtomicBool = AtomicBool::new(false);

/// Coordinates single-execution graceful teardown with shared completion waiting and single
/// terminal-action ownership (`exit(0)` / `request_restart()`), preventing concurrent callers from
/// returning before teardown completes or triggering duplicate terminal actions.
struct GracefulShutdownGate {
    started: AtomicBool,
    done_tx: tokio::sync::watch::Sender<bool>,
    terminal_claimed: AtomicBool,
}

impl GracefulShutdownGate {
    fn new() -> Self {
        let (done_tx, _rx) = tokio::sync::watch::channel(false);
        Self {
            started: AtomicBool::new(false),
            done_tx,
            terminal_claimed: AtomicBool::new(false),
        }
    }

    fn is_done(&self) -> bool {
        *self.done_tx.borrow()
    }

    async fn run_once<F, Fut>(&self, teardown: F)
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        if self
            .started
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            let mut rx = self.done_tx.subscribe();
            while !*rx.borrow_and_update() {
                if rx.changed().await.is_err() {
                    break;
                }
            }
            return;
        }

        struct DoneGuard<'a>(&'a tokio::sync::watch::Sender<bool>);
        impl Drop for DoneGuard<'_> {
            fn drop(&mut self) {
                // Use `send_replace` rather than `send`: Tokio's `watch::Sender::send` returns
                // `Err(SendError)` WITHOUT updating the stored value when `receiver_count == 0`,
                // which would leave `is_done() == false` on normal single-caller quit/relaunch
                // and deadlock `RunEvent::Exit`.
                let _ = self.0.send_replace(true);
            }
        }
        let _guard = DoneGuard(&self.done_tx);
        teardown().await;
    }

    fn claim_terminal_action(&self) -> bool {
        self.terminal_claimed
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
}

/// Process-wide graceful shutdown & terminal-action gate shared across tray quit, relaunch, and `RunEvent::Exit`.
static SHUTDOWN_GATE: OnceLock<GracefulShutdownGate> = OnceLock::new();

fn shutdown_gate() -> &'static GracefulShutdownGate {
    SHUTDOWN_GATE.get_or_init(GracefulShutdownGate::new)
}

struct RebuildGuard;

impl Drop for RebuildGuard {
    fn drop(&mut self) {
        REBUILDING_MAIN_WINDOW.store(false, Ordering::Release);
    }
}

/// Applies native OS translucent chrome effects (macOS Vibrancy / Windows Mica) to `window`.
pub fn apply_window_effects(window: &WebviewWindow) {
    #[cfg(target_os = "macos")]
    {
        use window_vibrancy::{apply_vibrancy, NSVisualEffectMaterial};
        let _ = apply_vibrancy(window, NSVisualEffectMaterial::Sidebar, None, None);
    }

    #[cfg(target_os = "windows")]
    {
        use window_vibrancy::apply_mica;
        let _ = window.set_decorations(false);
        let _ = apply_mica(window, Some(false));
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = window;
    }
}

/// Configures the initial `main` window during Tauri `.setup()`:
/// - `tauri.conf.json` keeps the initial window `"visible": false` to eliminate `--minimized` startup flicker.
/// - With `--minimized`, immediately destroys the hidden WebView so only Rust core + tray stay resident.
/// - Otherwise applies native window vibrancy/Mica effects, then reveals and focuses the window.
pub fn configure_initial_window(app: &App, start_minimized: bool) {
    if start_minimized {
        STARTED_MINIMIZED_IDLE.store(true, Ordering::Release);
        if let Some(window) = app.get_webview_window(MAIN_WINDOW_LABEL) {
            tracing::info!("Started with --minimized; destroying hidden initial main WebView window");
            if let Err(err) = window.destroy() {
                tracing::warn!(error = %err, "Failed to destroy initial window; falling back to close");
                let _ = window.close();
            }
        }
        return;
    }

    if let Some(window) = app.get_webview_window(MAIN_WINDOW_LABEL) {
        apply_window_effects(&window);
        let _ = window.show();
        let _ = window.set_focus();
    }
}

/// Ensures the `main` WebView window exists, is visible, unminimized, and focused.
///
/// Async variant suitable for background callers (such as incoming LAN SAS pairing notifications)
/// that must ensure the main window is recreated and focused before emitting UI events.
pub async fn ensure_main_window_ready(app: &AppHandle) -> bool {
    STARTED_MINIMIZED_IDLE.store(false, Ordering::Release);

    if let Some(window) = app.get_webview_window(MAIN_WINDOW_LABEL) {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
        return true;
    }

    if REBUILDING_MAIN_WINDOW
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        for _ in 0..50 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            if let Some(window) = app.get_webview_window(MAIN_WINDOW_LABEL) {
                let _ = window.unminimize();
                let _ = window.show();
                let _ = window.set_focus();
                return true;
            }
        }
        return false;
    }

    let _guard = RebuildGuard;

    // Re-check inside worker in case the window finished opening just before we ran.
    if let Some(window) = app.get_webview_window(MAIN_WINDOW_LABEL) {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
        return true;
    }

    let Some(win_cfg) = app
        .config()
        .app
        .windows
        .iter()
        .find(|cfg| cfg.label == MAIN_WINDOW_LABEL)
        .or_else(|| app.config().app.windows.first())
        .cloned()
    else {
        tracing::error!("Cannot rebuild main window: no window entry in tauri.conf.json");
        return false;
    };

    match WebviewWindowBuilder::from_config(app, &win_cfg).and_then(|builder| builder.build()) {
        Ok(window) => {
            let window_for_effects = window.clone();
            let _ = app.run_on_main_thread(move || {
                apply_window_effects(&window_for_effects);
            });
            let _ = window.unminimize();
            let _ = window.show();
            let _ = window.set_focus();
            tracing::info!("Cold-rebuilt main WebView window on demand");
            true
        }
        Err(err) => {
            tracing::error!(error = %err, "Failed to cold-rebuild main WebView window");
            false
        }
    }
}

/// Ensures the `main` WebView window exists, is visible, unminimized, and focused.
///
/// If the WebView was previously destroyed to save memory, cold-rebuilds it from
/// `app.config().app.windows[0]` inside a background worker task (preventing WebView2
/// synchronous creation deadlocks on Windows) and re-applies platform vibrancy/Mica.
pub fn ensure_main_window(app: &AppHandle) {
    STARTED_MINIMIZED_IDLE.store(false, Ordering::Release);

    if let Some(window) = app.get_webview_window(MAIN_WINDOW_LABEL) {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
        return;
    }

    let app_handle = app.clone();
    tauri::async_runtime::spawn(async move {
        let _ = ensure_main_window_ready(&app_handle).await;
    });
}

/// Installs the unified cross-platform system tray (Windows) / menu bar icon (macOS).
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub fn setup_tray(app: &App) -> tauri::Result<()> {
    use tauri::menu::{Menu, MenuItem};
    use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};

    let show_item = MenuItem::with_id(app, MENU_SHOW, "打开瞬连 LinkPulse", true, None::<&str>)?;
    let disconnect_item =
        MenuItem::with_id(app, MENU_DISCONNECT, "断开当前远程", true, None::<&str>)?;
    let quit_item = MenuItem::with_id(app, MENU_QUIT, "退出瞬连", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&show_item, &disconnect_item, &quit_item])?;

    let show_menu_on_left = cfg!(target_os = "macos");

    let mut tray_builder = TrayIconBuilder::with_id(TRAY_ID)
        .menu(&menu)
        .tooltip("瞬连 LinkPulse — 局域网超低延迟远控")
        .show_menu_on_left_click(show_menu_on_left)
        .on_menu_event(|app, event| match event.id.as_ref() {
            MENU_SHOW => {
                ensure_main_window(app);
            }
            MENU_DISCONNECT => {
                disconnect_all_remote_sessions(app);
            }
            MENU_QUIT => {
                quit_application(app);
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                if !cfg!(target_os = "macos") {
                    ensure_main_window(tray.app_handle());
                }
            }
        });

    if let Some(icon) = app.default_window_icon().cloned() {
        tray_builder = tray_builder.icon(icon);
    }

    tray_builder.build(app)?;
    Ok(())
}

/// Updates the system tray tooltip to reflect live controlled-host session status.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub fn update_tray_controlled_status(app: &AppHandle, active_sessions: u32) {
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        let tip = if active_sessions > 0 {
            format!("瞬连 LinkPulse — 本机被控中（{active_sessions} 台设备正在控制）")
        } else {
            "瞬连 LinkPulse — 局域网超低延迟远控".to_string()
        };
        let _ = tray.set_tooltip(Some(tip));
    }
}

#[cfg(any(target_os = "android", target_os = "ios"))]
pub fn update_tray_controlled_status(_app: &AppHandle, _active_sessions: u32) {}

#[cfg(any(target_os = "android", target_os = "ios"))]
pub fn setup_tray(_app: &App) -> tauri::Result<()> {
    Ok(())
}

/// Handles `WindowEvent::CloseRequested`: intentionally lets the WebView close and destroy
/// instead of calling `hide()` when tray keep-alive is active, reclaiming 180–320 MB RAM.
pub fn handle_window_event(window: &tauri::Window, event: &tauri::WindowEvent) {
    if let tauri::WindowEvent::CloseRequested { .. } = event {
        if window.label() == MAIN_WINDOW_LABEL {
            let (allow_remote, has_active_stream, close_to_tray) = window
                .try_state::<DesktopState>()
                .map(|state| {
                    (
                        state.engine.local_host_state().allow_remote,
                        state.streaming.active_descriptor().is_some(),
                        state.effective_close_to_tray(),
                    )
                })
                .unwrap_or((false, false, None));
            let keep_alive = evaluate_keep_alive_in_tray(
                false,
                close_to_tray,
                allow_remote,
                has_active_stream,
            );
            if keep_alive {
                tracing::info!(
                    allow_remote,
                    has_active_stream,
                    ?close_to_tray,
                    "Main window close requested with tray keep-alive active; allowing WebView destruction while keeping tray core resident"
                );
            } else {
                tracing::info!(
                    allow_remote,
                    ?close_to_tray,
                    "Main window close requested with tray keep-alive disabled; allowing WebView destruction and clean process exit"
                );
            }
        }
    }
}

/// Handles Tauri `RunEvent` lifecycle callbacks so the Rust core & tray stay alive
/// after WebView destruction and respond to macOS Dock reopen clicks.
pub fn handle_run_event(app_handle: &AppHandle, event: tauri::RunEvent) {
    match event {
        tauri::RunEvent::ExitRequested { api, code, .. } => {
            if code.is_none() && should_keep_alive_in_tray(app_handle) {
                tracing::debug!(
                    "Preventing process exit after window close so LinkPulse core & tray remain active"
                );
                api.prevent_exit();
            }
        }
        #[cfg(target_os = "macos")]
        tauri::RunEvent::Reopen {
            has_visible_windows,
            ..
        } => {
            if !has_visible_windows {
                ensure_main_window(app_handle);
            }
        }
        tauri::RunEvent::Exit => {
            tracing::info!("LinkPulse desktop runtime exiting");
            if !shutdown_gate().is_done() {
                tauri::async_runtime::block_on(perform_graceful_shutdown(app_handle));
            }
        }
        _ => {}
    }
}

/// Returns `true` when closing the last UI window should keep the background tray daemon alive.
pub fn should_keep_alive_in_tray(app_handle: &AppHandle) -> bool {
    let started_minimized = STARTED_MINIMIZED_IDLE.load(Ordering::Acquire);
    let (allow_remote, has_active_stream, close_to_tray) = app_handle
        .try_state::<DesktopState>()
        .map(|state| {
            (
                state.engine.local_host_state().allow_remote,
                state.streaming.active_descriptor().is_some(),
                state.effective_close_to_tray(),
            )
        })
        .unwrap_or((false, false, effective_close_to_tray_preference(None)));

    evaluate_keep_alive_in_tray(
        started_minimized,
        close_to_tray,
        allow_remote,
        has_active_stream,
    )
}

/// Disconnects both outbound native streaming sessions and any active incoming host sessions.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn disconnect_all_remote_sessions(app: &AppHandle) {
    let app_handle = app.clone();
    tauri::async_runtime::spawn(async move {
        let handles = app_handle
            .try_state::<DesktopState>()
            .map(|s| (Arc::clone(&s.streaming), Arc::clone(&s.host_control)));

        if let Some((streaming, host_control)) = handles {
            streaming.stop_session().await;
            if let Err(err) = host_control.disconnect_session(None).await {
                tracing::debug!(
                    error = %err,
                    "host_control.disconnect_session returned non-fatal result during tray disconnect"
                );
            }
            if let Some(state) = app_handle.try_state::<DesktopState>() {
                {
                    let _emit_guard = state.host_controlled.lock_emit().await;
                    let cleared = state.host_controlled.clear();
                    crate::host_controlled::destroy_host_controlled_window(&app_handle);
                    update_tray_controlled_status(&app_handle, 0);
                    let _ = app_handle
                        .emit(crate::host_controlled::HOST_CONTROLLED_EVENT_NAME, &cleared);
                }
                let sample_gen = state.host_controlled.begin_generation();
                if let Ok(status) = state.host_control.status().await {
                    let clients = if status.allow_remote && status.engine_running {
                        state.host_control.list_clients().await.ok()
                    } else {
                        Some(Vec::new())
                    };
                    let _ = crate::reconcile_and_broadcast_host_status(
                        &app_handle,
                        &state.engine,
                        &state.trust_store,
                        &state.host_controlled,
                        status,
                        clients.as_deref(),
                        sample_gen,
                        true,
                        true,
                    )
                    .await;
                }
            } else {
                crate::host_controlled::destroy_host_controlled_window(&app_handle);
                update_tray_controlled_status(&app_handle, 0);
            }
            let _ = app_handle.emit("linkpulse://host-notice", "已断开当前远程连接");
        }
    });
}

/// Idempotently shuts down active outbound streams, desktop-owned host controllers, and
/// `LinkPulseEngine` with bounded timeouts so exit/restart paths never hang or leak child engines.
///
/// Concurrent callers await the in-flight teardown completion rather than returning early before
/// cleanup finishes.
///
/// Note: on Windows, `WindowsHostControlClient::shutdown` preserves the resident system service
/// `LinkPulseService` and only cleans up any local dev-mode fallback engine owned by this process.
/// On macOS, `MacHostController::shutdown` cleanly stops the process-owned child streaming engine.
pub(crate) async fn perform_graceful_shutdown(app: &AppHandle) {
    shutdown_gate()
        .run_once(|| async {
            STARTED_MINIMIZED_IDLE.store(false, Ordering::Release);
            crate::host_controlled::destroy_host_controlled_window(app);

            let handles = app.try_state::<DesktopState>().map(|s| {
                (
                    Arc::clone(&s.streaming),
                    Arc::clone(&s.host_control),
                    Arc::clone(&s.engine),
                )
            });

            if let Some((streaming, host_control, engine)) = handles {
                if tokio::time::timeout(Duration::from_secs(3), streaming.stop_session())
                    .await
                    .is_err()
                {
                    tracing::warn!(
                        "Timed out waiting for active remote streaming session to stop during exit"
                    );
                }

                match tokio::time::timeout(Duration::from_secs(3), host_control.shutdown()).await {
                    Ok(Ok(())) => {}
                    Ok(Err(err)) => {
                        tracing::warn!(error = %err, "host_control.shutdown failed during exit");
                    }
                    Err(_) => {
                        tracing::warn!("Timed out waiting for host_control.shutdown during exit");
                    }
                }

                if tokio::time::timeout(Duration::from_secs(2), engine.shutdown())
                    .await
                    .is_err()
                {
                    tracing::warn!("Timed out waiting for LinkPulseEngine.shutdown during exit");
                }
            }
        })
        .await;
}

/// Gracefully shuts down streaming sessions, `HostControlContract`, and `LinkPulseEngine` off the
/// main thread, then triggers Tauri v2's `AppHandle::request_restart()` exactly once so
/// `RunEvent::Exit` and `cleanup_before_exit()` (including single-instance lock release) run cleanly.
pub(crate) async fn trigger_graceful_restart(app: &AppHandle) {
    STARTED_MINIMIZED_IDLE.store(false, Ordering::Release);
    perform_graceful_shutdown(app).await;
    if shutdown_gate().claim_terminal_action() {
        app.request_restart();
    }
}

/// Gracefully shuts down streaming sessions, `HostControlContract`, and `LinkPulseEngine`,
/// then terminates the process with exit code `0`.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn quit_application(app: &AppHandle) {
    STARTED_MINIMIZED_IDLE.store(false, Ordering::Release);
    let app_handle = app.clone();
    tauri::async_runtime::spawn(async move {
        perform_graceful_shutdown(&app_handle).await;
        if shutdown_gate().claim_terminal_action() {
            app_handle.exit(0);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn evaluate_keep_alive_respects_close_to_tray_and_active_stream_invariants() {
        // Active native GPU stream ALWAYS keeps process alive regardless of close_to_tray.
        assert!(evaluate_keep_alive_in_tray(false, Some(false), false, true));
        assert!(evaluate_keep_alive_in_tray(false, Some(false), true, true));

        // --minimized startup idle keeps core resident even when close_to_tray=false.
        assert!(evaluate_keep_alive_in_tray(true, Some(false), false, false));

        // Explicit close_to_tray=true keeps tray alive even when allow_remote=false.
        assert!(evaluate_keep_alive_in_tray(false, Some(true), false, false));
        assert!(evaluate_keep_alive_in_tray(false, Some(true), true, false));

        // Explicit close_to_tray=false allows clean exit when no active stream exists.
        assert!(!evaluate_keep_alive_in_tray(false, Some(false), true, false));
        assert!(!evaluate_keep_alive_in_tray(false, Some(false), false, false));

        // Unset preference (None) preserves backward-compatible allow_remote behavior.
        assert!(evaluate_keep_alive_in_tray(false, None, true, false));
        assert!(!evaluate_keep_alive_in_tray(false, None, false, false));
    }

    #[test]
    fn read_close_to_tray_preference_parses_file_and_handles_missing_or_corrupt() {
        let dir = std::env::temp_dir().join(format!("lp-tray-prefs-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create temp dir");

        // Missing file -> None
        assert_eq!(read_close_to_tray_preference(&dir), None);

        let prefs_path = dir.join(DESKTOP_PREFS_FILENAME);
        std::fs::write(&prefs_path, r#"{"close_to_tray": false, "theme": "dark"}"#)
            .expect("write false pref");
        assert_eq!(read_close_to_tray_preference(&dir), Some(false));

        std::fs::write(&prefs_path, r#"{"close_to_tray": true}"#).expect("write true pref");
        assert_eq!(read_close_to_tray_preference(&dir), Some(true));

        // Omitted field -> None
        std::fs::write(&prefs_path, r#"{"theme": "light"}"#).expect("write omitted pref");
        assert_eq!(read_close_to_tray_preference(&dir), None);

        // Corrupt JSON -> safe None fallback
        std::fs::write(&prefs_path, "not-valid-json").expect("write corrupt pref");
        assert_eq!(read_close_to_tray_preference(&dir), None);

        // Live override takes precedence over persisted value and resets cleanly.
        std::fs::write(&prefs_path, r#"{"close_to_tray": true}"#).expect("restore true pref");
        set_close_to_tray_preference(Some(false));
        assert_eq!(effective_close_to_tray_preference(Some(&dir)), Some(false));
        set_close_to_tray_preference(None);
        assert_eq!(effective_close_to_tray_preference(Some(&dir)), Some(true));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn graceful_shutdown_gate_waits_for_completion_and_claims_terminal_action_once() {
        use std::sync::atomic::AtomicUsize;

        let gate = Arc::new(GracefulShutdownGate::new());
        let teardown_runs = Arc::new(AtomicUsize::new(0));
        let teardown_finished = Arc::new(AtomicBool::new(false));
        let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();

        let g1 = Arc::clone(&gate);
        let runs1 = Arc::clone(&teardown_runs);
        let fin1 = Arc::clone(&teardown_finished);
        let task1 = tokio::spawn(async move {
            g1.run_once(|| async move {
                runs1.fetch_add(1, Ordering::SeqCst);
                let _ = started_tx.send(());
                let _ = release_rx.await;
                fin1.store(true, Ordering::Release);
            })
            .await;
            g1.claim_terminal_action()
        });

        started_rx.await.expect("task1 entered teardown");

        // Concurrent second caller (e.g. relaunch_app racing quit_application) MUST NOT return
        // early before task1's teardown completes!
        let g2 = Arc::clone(&gate);
        let runs2 = Arc::clone(&teardown_runs);
        let fin2 = Arc::clone(&teardown_finished);
        let task2 = tokio::spawn(async move {
            g2.run_once(|| async move {
                runs2.fetch_add(1, Ordering::SeqCst);
            })
            .await;
            assert!(
                fin2.load(Ordering::Acquire),
                "concurrent caller must wait until teardown finishes"
            );
            g2.claim_terminal_action()
        });

        tokio::time::sleep(Duration::from_millis(25)).await;
        assert!(!task2.is_finished(), "task2 must still be waiting on teardown");
        assert!(!gate.is_done());

        release_tx.send(()).expect("release teardown");
        let (claimed1, claimed2) = tokio::join!(task1, task2);
        let claimed1 = claimed1.expect("task1 ok");
        let claimed2 = claimed2.expect("task2 ok");

        assert!(gate.is_done());
        assert_eq!(teardown_runs.load(Ordering::SeqCst), 1);
        assert_ne!(
            claimed1, claimed2,
            "exactly one caller may claim terminal action (exit/request_restart)"
        );
    }

    #[tokio::test]
    async fn graceful_shutdown_gate_single_caller_completes_with_zero_subscribers() {
        use std::sync::atomic::AtomicUsize;

        let gate = Arc::new(GracefulShutdownGate::new());
        assert_eq!(gate.done_tx.receiver_count(), 0);
        assert!(!gate.is_done());

        let teardown_runs = Arc::new(AtomicUsize::new(0));
        let runs1 = Arc::clone(&teardown_runs);
        gate.run_once(|| async move {
            runs1.fetch_add(1, Ordering::SeqCst);
        })
        .await;

        assert!(
            gate.is_done(),
            "single-caller completion with zero subscribers must transition watch state to done"
        );
        assert_eq!(teardown_runs.load(Ordering::SeqCst), 1);

        // A subsequent caller (e.g. RunEvent::Exit after single-caller quit or relaunch) must
        // observe completion immediately without hanging and without re-running teardown.
        let runs2 = Arc::clone(&teardown_runs);
        tokio::time::timeout(Duration::from_secs(1), async {
            gate.run_once(|| async move {
                runs2.fetch_add(1, Ordering::SeqCst);
            })
            .await;
        })
        .await
        .expect("subsequent waiter after single-caller shutdown must return immediately");

        assert_eq!(teardown_runs.load(Ordering::SeqCst), 1);
    }
}
