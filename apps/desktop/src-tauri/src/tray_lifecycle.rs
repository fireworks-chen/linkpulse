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

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

#[cfg(not(any(target_os = "android", target_os = "ios")))]
use tauri::Emitter;
use tauri::{App, AppHandle, Manager, WebviewWindow, WebviewWindowBuilder};

use crate::DesktopState;

pub const MAIN_WINDOW_LABEL: &str = "main";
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

/// Guarantees graceful shutdown runs at most once across tray quit and `RunEvent::Exit`.
static SHUTDOWN_STARTED: AtomicBool = AtomicBool::new(false);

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

#[cfg(any(target_os = "android", target_os = "ios"))]
pub fn setup_tray(_app: &App) -> tauri::Result<()> {
    Ok(())
}

/// Handles `WindowEvent::CloseRequested`: intentionally lets the WebView close and destroy
/// instead of calling `hide()` when `allow_remote == true`, reclaiming 180–320 MB RAM.
pub fn handle_window_event(window: &tauri::Window, event: &tauri::WindowEvent) {
    if let tauri::WindowEvent::CloseRequested { .. } = event {
        if window.label() == MAIN_WINDOW_LABEL {
            let allow_remote = window
                .try_state::<DesktopState>()
                .map(|state| state.engine.local_host_state().allow_remote)
                .unwrap_or(false);
            if allow_remote {
                tracing::info!(
                    "Main window close requested with allow_remote=true; allowing WebView destruction while keeping tray core resident"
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
            if !SHUTDOWN_STARTED.load(Ordering::Acquire) {
                tauri::async_runtime::block_on(perform_graceful_shutdown(app_handle));
            }
        }
        _ => {}
    }
}

/// Returns `true` when closing the last UI window should keep the background tray daemon alive.
pub fn should_keep_alive_in_tray(app_handle: &AppHandle) -> bool {
    if STARTED_MINIMIZED_IDLE.load(Ordering::Acquire) {
        return true;
    }

    if let Some(state) = app_handle.try_state::<DesktopState>() {
        if state.engine.local_host_state().allow_remote {
            return true;
        }
        if state.streaming.active_descriptor().is_some() {
            return true;
        }
    }

    false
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
            let _ = app_handle.emit("linkpulse://host-notice", "已断开当前远程连接");
        }
    });
}

/// Idempotently shuts down active outbound streams, desktop-owned host controllers, and
/// `LinkPulseEngine` with bounded timeouts so exit paths never hang or leak local child engines.
///
/// Note: on Windows, `WindowsHostControlClient::shutdown` preserves the resident system service
/// `LinkPulseService` and only cleans up any local dev-mode fallback engine owned by this process.
/// On macOS, `MacHostController::shutdown` cleanly stops the process-owned child streaming engine.
async fn perform_graceful_shutdown(app: &AppHandle) {
    if SHUTDOWN_STARTED
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }

    STARTED_MINIMIZED_IDLE.store(false, Ordering::Release);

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
            tracing::warn!("Timed out waiting for active remote streaming session to stop during exit");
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
}

/// Gracefully shuts down streaming sessions, `HostControlContract`, and `LinkPulseEngine`,
/// then terminates the process with exit code `0`.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn quit_application(app: &AppHandle) {
    STARTED_MINIMIZED_IDLE.store(false, Ordering::Release);
    let app_handle = app.clone();
    tauri::async_runtime::spawn(async move {
        perform_graceful_shutdown(&app_handle).await;
        app_handle.exit(0);
    });
}
