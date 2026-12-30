//! Host-side controlled-state tracker, lightweight always-on-top desktop status bar
//! (`"host-controlled"` window), and live event broadcasting (`linkpulse://host-controlled-state`).
//!
//! Aligns 1:1 with NetEase UU Remote's controlled-host UX:
//! - Detects incoming remote control sessions in real time from `HostRuntimeStatus` and
//!   connected engine clients (without introducing any new Tauri IPC commands).
//! - Automatically opens a compact, non-focus-stealing, always-on-top floating status bar at the
//!   top-center of the primary monitor while `active_sessions > 0`, and destroys it immediately
//!   when all remote sessions end or `allow_remote` is disabled.
//! - Updates the system tray tooltip so the user can always verify controlled status even when
//!   the main window is closed to tray.

use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Mutex,
};

use chrono::Utc;
use linkpulse_core::TrustStore;
use linkpulse_proto::{DeviceOs, HostRuntimeStatus, PairedEngineClient};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, PhysicalPosition, WebviewUrl, WebviewWindowBuilder};

pub const HOST_CONTROLLED_WINDOW_LABEL: &str = "host-controlled";
pub const HOST_CONTROLLED_EVENT_NAME: &str = "linkpulse://host-controlled-state";

const BAR_WIDTH: f64 = 432.0;
const BAR_HEIGHT: f64 = 48.0;
const BAR_TOP_MARGIN_PX: i32 = 14;

/// A single active controller currently connected to this host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct HostControlledPeer {
    pub uuid: String,
    pub name: String,
    pub view_only: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os: Option<DeviceOs>,
}

/// Real-time snapshot emitted on `linkpulse://host-controlled-state` to both the main window
/// and the standalone top-center `host-controlled` desktop floating bar.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct HostControlledSnapshot {
    pub active_sessions: u32,
    pub controllers: Vec<HostControlledPeer>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started_at_ms: Option<i64>,
}

/// Compares two [`HostRuntimeStatus`] snapshots across all meaningful runtime fields
/// (`contract_version`, `support_level`, `allow_remote`, `engine_installed`, `engine_running`,
/// `view_only_enforced`, `active_sessions`, `host_spki_sha256`, `degradation`,
/// `missing_permissions`, `capabilities` including `media_spki_sha256`, and `summary`),
/// ignoring only the volatile `updated_at` timestamp.
fn host_status_meaningfully_equal(a: &HostRuntimeStatus, b: &HostRuntimeStatus) -> bool {
    let mut normalized_a = a.clone();
    normalized_a.updated_at = b.updated_at;
    normalized_a == *b
}

/// Transition summary returned by [`HostControlledTracker::reconcile`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HostControlledDiff {
    pub status_changed: bool,
    /// `true` whenever `effective_status` differs meaningfully from the last status synced to
    /// `LinkPulseEngine::apply_host_runtime_status` (or the engine has never been synced yet).
    pub engine_sync_needed: bool,
    pub controlled_changed: bool,
    pub entered_controlled: bool,
    pub exited_controlled: bool,
    pub session_epoch: u64,
    pub effective_status: HostRuntimeStatus,
    pub snapshot: HostControlledSnapshot,
}

#[derive(Debug, Default)]
struct TrackerInner {
    /// Last `HostRuntimeStatus` actually accepted and broadcast to UI via `reconcile_with_generation`.
    last_broadcast_status: Option<HostRuntimeStatus>,
    /// Last `HostRuntimeStatus` actually synced to `LinkPulseEngine::apply_host_runtime_status`.
    /// Tracked independently from UI broadcast dedup so early pre-`DesktopState` macOS startup
    /// callbacks (where `engine` is unavailable) can never suppress subsequent engine sync.
    last_engine_synced_status: Option<HostRuntimeStatus>,
    /// Latest effective `HostRuntimeStatus` reflecting both accepted reconciliations and `clear()`.
    last_effective_status: Option<HostRuntimeStatus>,
    last_snapshot: HostControlledSnapshot,
    started_at_ms: Option<i64>,
    min_accepted_generation: u64,
    /// Monotonic epoch incremented on controlled-session enter, exit, and `clear()` so async
    /// floating-bar creation can detect disconnects or rapid reconnects mid-build.
    controlled_session_epoch: u64,
}

/// Stateful, race-free tracker reconciling live `HostRuntimeStatus` + connected clients.
#[derive(Debug)]
pub(crate) struct HostControlledTracker {
    inner: Mutex<TrackerInner>,
    emit_lock: tokio::sync::Mutex<()>,
    window_lock: tokio::sync::Mutex<()>,
    generation: AtomicU64,
}

impl Default for HostControlledTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl HostControlledTracker {
    pub(crate) fn new() -> Self {
        Self {
            inner: Mutex::new(TrackerInner::default()),
            emit_lock: tokio::sync::Mutex::new(()),
            window_lock: tokio::sync::Mutex::new(()),
            generation: AtomicU64::new(0),
        }
    }

    /// Acquires the async emit/reconciliation serialization lock so UI/engine broadcasts stay
    /// strictly ordered across concurrent probes, disconnects, and EngineEvents.
    pub(crate) async fn lock_emit(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.emit_lock.lock().await
    }

    /// Allocates a strictly increasing monotonic sample generation before probing host status.
    pub(crate) fn begin_generation(&self) -> u64 {
        self.generation.fetch_add(1, Ordering::AcqRel) + 1
    }

    pub(crate) fn current_active_sessions(&self) -> u32 {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .last_snapshot
            .active_sessions
    }

    /// Returns the authoritative current controlled-host snapshot (O(1), zero engine IPC).
    pub(crate) fn current_snapshot(&self) -> HostControlledSnapshot {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .last_snapshot
            .clone()
    }

    /// Returns the latest accepted effective `HostRuntimeStatus` (reflecting `clear()`), or if no
    /// reconciliation has succeeded yet before a stale rejection, returns `fallback` clamped to
    /// the tracker's authoritative `active_sessions`.
    pub(crate) fn latest_effective_status_or_clamped(
        &self,
        mut fallback: HostRuntimeStatus,
    ) -> HostRuntimeStatus {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref latest) = guard.last_effective_status {
            return latest.clone();
        }
        fallback.active_sessions = guard.last_snapshot.active_sessions;
        fallback
    }

    /// Atomically reads `(controlled_session_epoch, current_snapshot)`.
    pub(crate) fn current_session_snapshot(&self) -> (u64, HostControlledSnapshot) {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        (guard.controlled_session_epoch, guard.last_snapshot.clone())
    }

    /// Returns `true` iff `expected_epoch` still corresponds to an active controlled session.
    pub(crate) fn is_controlled_session_current(&self, expected_epoch: u64) -> bool {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.last_snapshot.active_sessions > 0
            && guard.controlled_session_epoch == expected_epoch
    }

    /// Records that `status` has been applied to `LinkPulseEngine::apply_host_runtime_status`
    /// under `lock_emit()`, decoupled from UI broadcast deduplication.
    pub(crate) fn mark_engine_synced(&self, status: &HostRuntimeStatus) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.last_engine_synced_status = Some(status.clone());
    }

    /// Reconciles raw `HostRuntimeStatus` and optional live engine `clients` into an authoritative
    /// controlled-state snapshot and transition diff.
    #[cfg(test)]
    pub(crate) fn reconcile(
        &self,
        status: HostRuntimeStatus,
        clients: Option<&[PairedEngineClient]>,
        trust_store: Option<&TrustStore>,
        now_ms: i64,
    ) -> HostControlledDiff {
        let gen = self.begin_generation();
        self.reconcile_with_generation(gen, status, clients, trust_store, now_ms)
            .expect("fresh generation is always accepted")
    }

    /// Generation-guarded reconciliation: rejects stale probes whose `sample_gen` precedes an
    /// already-accepted newer snapshot or explicit `clear()` (preventing pre-disconnect polls from
    /// resurrecting `active_sessions > 0`).
    pub(crate) fn reconcile_with_generation(
        &self,
        sample_gen: u64,
        mut status: HostRuntimeStatus,
        clients: Option<&[PairedEngineClient]>,
        trust_store: Option<&TrustStore>,
        now_ms: i64,
    ) -> Option<HostControlledDiff> {
        let mut controllers: Vec<HostControlledPeer> = Vec::new();
        if status.allow_remote && status.engine_running {
            if let Some(list) = clients {
                for client in list.iter().filter(|c| c.connected) {
                    let is_view_only = status.view_only_enforced
                        || (!client.permission.input_mouse
                            && !client.permission.input_keyboard
                            && !client.permission.input_touch);
                    let resolved_os = resolve_peer_os(client, trust_store);
                    let clean_name = client.name.trim();
                    controllers.push(HostControlledPeer {
                        uuid: client.uuid.clone(),
                        name: if clean_name.is_empty() {
                            "远程控制端".to_string()
                        } else {
                            clean_name.to_string()
                        },
                        view_only: is_view_only,
                        os: resolved_os,
                    });
                }
            }
        }

        controllers.sort_by(|a, b| a.uuid.cmp(&b.uuid));

        let effective_active = if !status.allow_remote || !status.engine_running {
            0
        } else {
            status.active_sessions.max(controllers.len() as u32)
        };
        status.active_sessions = effective_active;

        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if sample_gen < guard.min_accepted_generation {
            return None;
        }
        guard.min_accepted_generation = sample_gen;

        let prev_active = guard.last_snapshot.active_sessions;

        if effective_active > 0 {
            if guard.started_at_ms.is_none() {
                guard.started_at_ms = Some(now_ms);
            }
            // If we didn't poll `clients` on this tick (`clients.is_none()`), keep previously
            // known connected controllers so the UI doesn't flicker to empty names.
            if clients.is_none() && !guard.last_snapshot.controllers.is_empty() {
                controllers = guard.last_snapshot.controllers.clone();
            }
        } else {
            guard.started_at_ms = None;
            controllers.clear();
        }

        let snapshot = HostControlledSnapshot {
            active_sessions: effective_active,
            controllers,
            started_at_ms: guard.started_at_ms,
        };

        let status_changed = match guard.last_broadcast_status.as_ref() {
            None => true,
            Some(prev) => !host_status_meaningfully_equal(prev, &status),
        };
        let engine_sync_needed = match guard.last_engine_synced_status.as_ref() {
            None => true,
            Some(prev) => !host_status_meaningfully_equal(prev, &status),
        };
        let controlled_changed = guard.last_snapshot != snapshot;
        let entered_controlled = prev_active == 0 && effective_active > 0;
        let exited_controlled = prev_active > 0 && effective_active == 0;
        if entered_controlled || exited_controlled {
            guard.controlled_session_epoch = guard.controlled_session_epoch.wrapping_add(1);
        }
        let session_epoch = guard.controlled_session_epoch;

        guard.last_broadcast_status = Some(status.clone());
        guard.last_effective_status = Some(status.clone());
        guard.last_snapshot = snapshot.clone();

        Some(HostControlledDiff {
            status_changed,
            engine_sync_needed,
            controlled_changed,
            entered_controlled,
            exited_controlled,
            session_epoch,
            effective_status: status,
            snapshot,
        })
    }

    /// Immediately clears active controlled state (e.g. after explicit local disconnect) and
    /// advances both `min_accepted_generation` and `controlled_session_epoch` so older in-flight
    /// probes or floating-bar builds cannot resurrect state.
    pub(crate) fn clear(&self) -> HostControlledSnapshot {
        let clear_gen = self.begin_generation();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.min_accepted_generation = guard.min_accepted_generation.max(clear_gen);
        guard.controlled_session_epoch = guard.controlled_session_epoch.wrapping_add(1);
        guard.started_at_ms = None;
        guard.last_snapshot = HostControlledSnapshot::default();
        if let Some(ref mut eff) = guard.last_effective_status {
            eff.active_sessions = 0;
        }
        guard.last_snapshot.clone()
    }
}

fn resolve_peer_os(client: &PairedEngineClient, trust_store: Option<&TrustStore>) -> Option<DeviceOs> {
    if let Some(ts) = trust_store {
        if let Some(spki) = client.spki_sha256.as_deref() {
            if let Some(rec) = ts.get_controller_by_spki(spki) {
                return Some(rec.client_os);
            }
        }
        if let Some(rec) = ts
            .list_controllers()
            .into_iter()
            .find(|r| r.engine_client_uuid.as_deref() == Some(client.uuid.as_str()))
        {
            return Some(rec.client_os);
        }
    }
    infer_os_from_name(&client.name)
}

fn infer_os_from_name(name: &str) -> Option<DeviceOs> {
    let lower = name.to_ascii_lowercase();
    if lower.contains("mac") || lower.contains("imac") || lower.contains("darwin") {
        Some(DeviceOs::Macos)
    } else if lower.contains("iphone") || lower.contains("ipad") {
        Some(DeviceOs::Ios)
    } else if lower.contains("android")
        || lower.contains("xiaomi")
        || lower.contains("pixel")
        || lower.contains("huawei")
        || lower.contains("oppo")
        || lower.contains("vivo")
    {
        Some(DeviceOs::Android)
    } else {
        None
    }
}

fn encode_query_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            _ => {
                use std::fmt::Write;
                let _ = write!(&mut out, "%{byte:02X}");
            }
        }
    }
    out
}

/// Builds the initial WebView URL for the floating controlled bar so it renders immediately on
/// first paint with real controller info before the next event arrives.
pub(crate) fn build_host_controlled_url(snapshot: &HostControlledSnapshot) -> String {
    let primary_name = snapshot
        .controllers
        .first()
        .map(|c| c.name.as_str())
        .unwrap_or("");
    let view_only = !snapshot.controllers.is_empty()
        && snapshot.controllers.iter().all(|c| c.view_only);
    let started = snapshot
        .started_at_ms
        .unwrap_or_else(|| Utc::now().timestamp_millis());
    format!(
        "index.html?window=host-controlled&count={}&name={}&view_only={}&started_at={}",
        snapshot.active_sessions,
        encode_query_component(primary_name),
        if view_only { "1" } else { "0" },
        started
    )
}

/// Applies the controlled-state snapshot to the desktop floating bar, tray tooltip, and WebViews.
pub(crate) fn sync_host_controlled_ui(
    app: &AppHandle,
    tracker: &Arc<HostControlledTracker>,
    diff: &HostControlledDiff,
) {
    let snapshot = &diff.snapshot;
    let _ = app.emit(HOST_CONTROLLED_EVENT_NAME, snapshot);

    if snapshot.active_sessions > 0 {
        // Show the compact floating controlled bar when entering controlled state (or if still
        // active and freshly transitioning). If the user explicitly clicked close on the bar
        // during the same session we don't harass them every 2s — only reopen on `0 -> >0`.
        if diff.entered_controlled {
            let app_clone = app.clone();
            let tracker_clone = Arc::clone(tracker);
            let expected_epoch = diff.session_epoch;
            tauri::async_runtime::spawn(async move {
                ensure_host_controlled_window(&app_clone, &tracker_clone, expected_epoch).await;
            });
            let controller_label = snapshot
                .controllers
                .first()
                .map(|c| c.name.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("其他设备");
            let notice = if snapshot.active_sessions > 1 {
                format!(
                    "本机正在被 {} 等 {} 台设备远程控制",
                    controller_label, snapshot.active_sessions
                )
            } else {
                format!("本机正在被 {controller_label} 远程控制")
            };
            let _ = app.emit("linkpulse://host-notice", notice);
        }
        crate::tray_lifecycle::update_tray_controlled_status(app, snapshot.active_sessions);
    } else {
        destroy_host_controlled_window(app);
        crate::tray_lifecycle::update_tray_controlled_status(app, 0);
        if diff.exited_controlled {
            let _ = app.emit("linkpulse://host-notice", "本机远程控制已结束");
        }
    }
}

/// Creates or refreshes the compact top-center always-on-top `host-controlled` floating bar.
///
/// Serializes async window construction via `tracker.window_lock` and revalidates `expected_epoch`
/// under `tracker.lock_emit()` right before showing so an intervening disconnect or rapid session
/// churn during WebView build destroys obsolete windows instead of showing a zombie bar or
/// rebroadcasting a stale active snapshot outside the serialization lock.
pub(crate) async fn ensure_host_controlled_window(
    app: &AppHandle,
    tracker: &Arc<HostControlledTracker>,
    expected_epoch: u64,
) {
    let _window_guard = tracker.window_lock.lock().await;

    let (live_epoch, live_snap) = tracker.current_session_snapshot();
    if live_epoch != expected_epoch || live_snap.active_sessions == 0 {
        return;
    }

    if app
        .get_webview_window(HOST_CONTROLLED_WINDOW_LABEL)
        .is_some()
    {
        let _emit_guard = tracker.lock_emit().await;
        if let Some(window) = app.get_webview_window(HOST_CONTROLLED_WINDOW_LABEL) {
            if !tracker.is_controlled_session_current(expected_epoch) {
                destroy_webview_window(&window);
                return;
            }
            let _ = window.set_always_on_top(true);
            let _ = window.show();
            return;
        }
    }

    let url = build_host_controlled_url(&live_snap);
    let builder = WebviewWindowBuilder::new(
        app,
        HOST_CONTROLLED_WINDOW_LABEL,
        WebviewUrl::App(url.into()),
    )
    .title("本机被控中 - 瞬连 LinkPulse")
    .inner_size(BAR_WIDTH, BAR_HEIGHT)
    .resizable(false)
    .decorations(false)
    .transparent(true)
    .always_on_top(true)
    .skip_taskbar(true)
    .focused(false)
    .visible(false);

    match builder.build() {
        Ok(window) => {
            let _emit_guard = tracker.lock_emit().await;
            if !tracker.is_controlled_session_current(expected_epoch) {
                destroy_webview_window(&window);
                tracing::debug!(
                    expected_epoch,
                    "Destroyed obsolete host-controlled window built during disconnect"
                );
                return;
            }
            position_top_center(&window);
            let _ = window.show();
            tracing::info!(
                active_sessions = live_snap.active_sessions,
                session_epoch = expected_epoch,
                "Opened host-controlled floating status bar"
            );
        }
        Err(err) => {
            tracing::warn!(
                error = %err,
                "Failed to build host-controlled floating status bar window"
            );
        }
    }
}

fn destroy_webview_window(window: &tauri::WebviewWindow) {
    let _ = window.hide();
    if let Err(err) = window.destroy() {
        tracing::debug!(
            error = %err,
            "Failed to destroy host-controlled window; falling back to close"
        );
        let _ = window.close();
    }
}

/// Immediately hides and destroys the `host-controlled` floating bar window if open.
pub(crate) fn destroy_host_controlled_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window(HOST_CONTROLLED_WINDOW_LABEL) {
        destroy_webview_window(&window);
    }
}

fn position_top_center(window: &tauri::WebviewWindow) {
    let monitor = window
        .primary_monitor()
        .ok()
        .flatten()
        .or_else(|| window.current_monitor().ok().flatten());
    if let Some(mon) = monitor {
        let scale = mon.scale_factor();
        let bar_w_px = (BAR_WIDTH * scale).round() as i32;
        let mon_pos = mon.position();
        let mon_size = mon.size();
        let x = mon_pos.x + ((mon_size.width as i32 - bar_w_px) / 2).max(0);
        let y = mon_pos.y + (BAR_TOP_MARGIN_PX as f64 * scale).round() as i32;
        let _ = window.set_position(PhysicalPosition::new(x, y));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use linkpulse_proto::{
        HostCapabilities, HostSupportLevel, LinkPulsePermission, HOST_CONTRACT_VERSION,
    };

    fn make_status(allow_remote: bool, engine_running: bool, active_sessions: u32) -> HostRuntimeStatus {
        HostRuntimeStatus {
            contract_version: HOST_CONTRACT_VERSION,
            support_level: HostSupportLevel::FullHost,
            allow_remote,
            engine_installed: true,
            engine_running,
            view_only_enforced: false,
            low_power_mode_enabled: false,
            active_sessions,
            host_spki_sha256: None,
            degradation: None,
            missing_permissions: Vec::new(),
            capabilities: HostCapabilities::default(),
            summary: String::new(),
            updated_at: Utc::now(),
        }
    }

    fn make_client(uuid: &str, name: &str, connected: bool, view_only: bool) -> PairedEngineClient {
        PairedEngineClient {
            uuid: uuid.to_string(),
            name: name.to_string(),
            permission: if view_only {
                LinkPulsePermission::view_only()
            } else {
                LinkPulsePermission::full_control()
            },
            always_use_virtual_display: false,
            connected,
            spki_sha256: None,
            paired_at: None,
        }
    }

    #[test]
    fn tracker_detects_enter_preserve_and_exit_transitions() {
        let tracker = HostControlledTracker::new();

        // Initial idle state
        let d0 = tracker.reconcile(make_status(true, true, 0), Some(&[]), None, 1000);
        assert!(d0.status_changed);
        assert!(!d0.entered_controlled);
        assert!(!d0.exited_controlled);
        assert_eq!(d0.snapshot.active_sessions, 0);
        assert_eq!(d0.snapshot.started_at_ms, None);

        // Repeat idle -> no diff
        let d1 = tracker.reconcile(make_status(true, true, 0), Some(&[]), None, 3000);
        assert!(!d1.status_changed);
        assert!(!d1.controlled_changed);

        // Controller connects (even if status.active_sessions lagged at 0, connected client raises it to 1!)
        let clients = vec![make_client("u-mac", "fireworksdeMacBook-Air", true, false)];
        let d2 = tracker.reconcile(make_status(true, true, 0), Some(&clients), None, 5000);
        assert!(d2.entered_controlled);
        assert!(!d2.exited_controlled);
        assert_eq!(d2.effective_status.active_sessions, 1);
        assert_eq!(d2.snapshot.active_sessions, 1);
        assert_eq!(d2.snapshot.started_at_ms, Some(5000));
        assert_eq!(d2.snapshot.controllers.len(), 1);
        assert_eq!(d2.snapshot.controllers[0].name, "fireworksdeMacBook-Air");
        assert_eq!(d2.snapshot.controllers[0].os, Some(DeviceOs::Macos));
        assert!(!d2.snapshot.controllers[0].view_only);

        // Subsequent poll while still controlled preserves started_at_ms and does not re-trigger entered_controlled
        let d3 = tracker.reconcile(make_status(true, true, 1), Some(&clients), None, 9000);
        assert!(!d3.entered_controlled);
        assert!(!d3.controlled_changed);
        assert_eq!(d3.snapshot.started_at_ms, Some(5000));

        // Controller disconnects -> exited_controlled & cleared started_at_ms
        let d4 = tracker.reconcile(make_status(true, true, 0), Some(&[]), None, 15000);
        assert!(d4.exited_controlled);
        assert!(!d4.entered_controlled);
        assert_eq!(d4.snapshot.active_sessions, 0);
        assert_eq!(d4.snapshot.started_at_ms, None);
        assert!(d4.snapshot.controllers.is_empty());
    }

    #[test]
    fn build_url_encodes_controller_name_and_flags() {
        let snap = HostControlledSnapshot {
            active_sessions: 1,
            controllers: vec![HostControlledPeer {
                uuid: "u-1".to_string(),
                name: "jishu的Mac mini".to_string(),
                view_only: true,
                os: Some(DeviceOs::Macos),
            }],
            started_at_ms: Some(1_700_000_000_000),
        };
        let url = build_host_controlled_url(&snap);
        assert!(url.starts_with("index.html?window=host-controlled&count=1&name="));
        assert!(url.contains("&view_only=1&started_at=1700000000000"));
        assert!(!url.contains(' '));
    }

    #[test]
    fn stale_generation_after_clear_is_rejected_and_current_snapshot_stays_clean() {
        let tracker = HostControlledTracker::new();
        let clients = vec![make_client("u-mac", "fireworksdeMacBook-Air", true, false)];

        // Enter controlled state at gen 1
        let gen1 = tracker.begin_generation();
        let d1 = tracker
            .reconcile_with_generation(gen1, make_status(true, true, 1), Some(&clients), None, 1000)
            .expect("gen1 accepted");
        assert_eq!(d1.snapshot.active_sessions, 1);
        assert_eq!(tracker.current_snapshot().active_sessions, 1);
        assert_eq!(tracker.current_snapshot().started_at_ms, Some(1000));

        // Background probe starts BEFORE disconnect (gen2)
        let stale_gen = tracker.begin_generation();

        // Explicit disconnect calls clear() (advances min_accepted_generation past stale_gen)
        let cleared = tracker.clear();
        assert_eq!(cleared.active_sessions, 0);
        assert_eq!(tracker.current_snapshot().active_sessions, 0);
        assert_eq!(tracker.current_snapshot().started_at_ms, None);

        // Stale pre-disconnect probe finishes late -> MUST be rejected so it cannot resurrect active_sessions=1
        let dropped = tracker.reconcile_with_generation(
            stale_gen,
            make_status(true, true, 1),
            Some(&clients),
            None,
            2000,
        );
        assert!(dropped.is_none(), "stale pre-clear probe must be rejected");
        assert_eq!(tracker.current_snapshot().active_sessions, 0);

        // Fresh post-disconnect probe (gen > clear_gen) is accepted
        let fresh_gen = tracker.begin_generation();
        let d_fresh = tracker
            .reconcile_with_generation(fresh_gen, make_status(true, true, 0), Some(&[]), None, 2500)
            .expect("fresh post-clear probe accepted");
        assert_eq!(d_fresh.snapshot.active_sessions, 0);
        assert!(
            d_fresh.status_changed,
            "first post-clear status with active_sessions=0 must emit to sync engine/UI"
        );
    }

    #[test]
    fn status_dedup_detects_spki_capabilities_permissions_install_and_summary_changes() {
        use linkpulse_proto::PermissionKind;

        let tracker = HostControlledTracker::new();
        let mut base = make_status(true, true, 0);
        base.updated_at = Utc::now();

        let d0 = tracker.reconcile(base.clone(), Some(&[]), None, 1000);
        assert!(d0.status_changed);

        // Changing ONLY volatile `updated_at` must remain deduplicated.
        let mut only_ts = base.clone();
        only_ts.updated_at = base.updated_at + chrono::Duration::seconds(5);
        let d_ts = tracker.reconcile(only_ts, Some(&[]), None, 2000);
        assert!(!d_ts.status_changed);

        // Changing `host_spki_sha256` must NOT be suppressed.
        let mut with_host_spki = base.clone();
        with_host_spki.host_spki_sha256 = Some("spki-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string());
        let d_host_spki = tracker.reconcile(with_host_spki.clone(), Some(&[]), None, 3000);
        assert!(d_host_spki.status_changed);

        // Changing `capabilities.media_spki_sha256` must NOT be suppressed.
        let mut with_media_spki = with_host_spki.clone();
        with_media_spki.capabilities.media_spki_sha256 =
            Some("spki-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string());
        let d_media_spki = tracker.reconcile(with_media_spki.clone(), Some(&[]), None, 4000);
        assert!(d_media_spki.status_changed);

        // Changing `missing_permissions` must NOT be suppressed.
        let mut with_missing = with_media_spki.clone();
        with_missing.missing_permissions = vec![PermissionKind::Accessibility];
        let d_missing = tracker.reconcile(with_missing.clone(), Some(&[]), None, 5000);
        assert!(d_missing.status_changed);

        // Changing `engine_installed` must NOT be suppressed.
        let mut uninstalled = with_missing.clone();
        uninstalled.engine_installed = false;
        let d_inst = tracker.reconcile(uninstalled.clone(), Some(&[]), None, 6000);
        assert!(d_inst.status_changed);

        // Changing `support_level` must NOT be suppressed.
        let mut view_only_level = uninstalled.clone();
        view_only_level.support_level = HostSupportLevel::ViewOnlyHost;
        let d_level = tracker.reconcile(view_only_level.clone(), Some(&[]), None, 7000);
        assert!(d_level.status_changed);

        // Changing `summary` must NOT be suppressed.
        let mut new_summary = view_only_level;
        new_summary.summary = "media cert rotated".to_string();
        let d_summary = tracker.reconcile(new_summary, Some(&[]), None, 8000);
        assert!(d_summary.status_changed);
    }

    #[test]
    fn session_epoch_invalidates_obsolete_window_on_clear_and_reconnect() {
        let tracker = HostControlledTracker::new();
        let clients = vec![make_client("u-mac", "fireworksdeMacBook-Air", true, false)];

        let d1 = tracker.reconcile(make_status(true, true, 1), Some(&clients), None, 1000);
        assert!(d1.entered_controlled);
        let epoch1 = d1.session_epoch;
        assert!(tracker.is_controlled_session_current(epoch1));

        // Explicit disconnect invalidates epoch1 and clamps latest effective status to 0.
        let _ = tracker.clear();
        assert!(!tracker.is_controlled_session_current(epoch1));
        let fallback_effective =
            tracker.latest_effective_status_or_clamped(make_status(true, true, 1));
        assert_eq!(fallback_effective.active_sessions, 0);

        // Rapid reconnect starts a fresh epoch2 != epoch1 so epoch1's delayed window build stays obsolete.
        let d2 = tracker.reconcile(make_status(true, true, 1), Some(&clients), None, 2000);
        assert!(d2.entered_controlled);
        assert_ne!(d2.session_epoch, epoch1);
        assert!(!tracker.is_controlled_session_current(epoch1));
        assert!(tracker.is_controlled_session_current(d2.session_epoch));
    }

    #[test]
    fn early_startup_reconcile_without_engine_does_not_suppress_subsequent_engine_sync() {
        let tracker = HostControlledTracker::new();
        let mut status = make_status(true, true, 0);
        status.capabilities.media_spki_sha256 =
            Some("spki-cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc".to_string());

        // 1. Pre-`DesktopState` startup callback (engine = None): updates UI broadcast state,
        //    does NOT call `mark_engine_synced`.
        let d1 = tracker.reconcile(status.clone(), Some(&[]), None, 1000);
        assert!(d1.status_changed);
        assert!(d1.engine_sync_needed);

        // 2. Subsequent identical status once `DesktopState` IS managed: UI broadcast can dedup
        //    (`status_changed == false`), but `engine_sync_needed` MUST remain `true` so
        //    `LinkPulseEngine::apply_host_runtime_status` still runs inside `lock_emit()`.
        let d2 = tracker.reconcile(status.clone(), Some(&[]), None, 2000);
        assert!(!d2.status_changed);
        assert!(
            d2.engine_sync_needed,
            "pre-DesktopState reconcile without engine must not suppress later engine sync"
        );

        // 3. Once the reconciler actually syncs `engine` and marks it synced, identical ticks
        //    deduplicate both UI and engine cleanly.
        tracker.mark_engine_synced(&d2.effective_status);
        let d3 = tracker.reconcile(status.clone(), Some(&[]), None, 3000);
        assert!(!d3.status_changed);
        assert!(!d3.engine_sync_needed);

        // 4. Meaningful change (media cert rotation) flips BOTH back to true.
        let mut rotated = status;
        rotated.capabilities.media_spki_sha256 =
            Some("spki-dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd".to_string());
        let d4 = tracker.reconcile(rotated, Some(&[]), None, 4000);
        assert!(d4.status_changed);
        assert!(d4.engine_sync_needed);
    }
}
