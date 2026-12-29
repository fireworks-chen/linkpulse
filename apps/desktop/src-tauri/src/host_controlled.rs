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

use std::sync::Mutex;

use chrono::Utc;
use linkpulse_core::TrustStore;
use linkpulse_proto::{DeviceOs, HostDegradationCode, HostRuntimeStatus, PairedEngineClient};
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

#[derive(Debug, Clone, PartialEq, Eq)]
struct LastStatusSignature {
    allow_remote: bool,
    engine_running: bool,
    active_sessions: u32,
    degradation: Option<HostDegradationCode>,
    view_only_enforced: bool,
}

impl LastStatusSignature {
    fn from_status(status: &HostRuntimeStatus) -> Self {
        Self {
            allow_remote: status.allow_remote,
            engine_running: status.engine_running,
            active_sessions: status.active_sessions,
            degradation: status.degradation,
            view_only_enforced: status.view_only_enforced,
        }
    }
}

/// Transition summary returned by [`HostControlledTracker::reconcile`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HostControlledDiff {
    pub status_changed: bool,
    pub controlled_changed: bool,
    pub entered_controlled: bool,
    pub exited_controlled: bool,
    pub effective_status: HostRuntimeStatus,
    pub snapshot: HostControlledSnapshot,
}

#[derive(Debug, Default)]
struct TrackerInner {
    last_status: Option<LastStatusSignature>,
    last_snapshot: HostControlledSnapshot,
    started_at_ms: Option<i64>,
}

/// Stateful, race-free tracker reconciling live `HostRuntimeStatus` + connected clients.
#[derive(Debug, Default)]
pub(crate) struct HostControlledTracker {
    inner: Mutex<TrackerInner>,
}

impl HostControlledTracker {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn current_active_sessions(&self) -> u32 {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .last_snapshot
            .active_sessions
    }

    /// Reconciles raw `HostRuntimeStatus` and optional live engine `clients` into an authoritative
    /// controlled-state snapshot and transition diff.
    pub(crate) fn reconcile(
        &self,
        mut status: HostRuntimeStatus,
        clients: Option<&[PairedEngineClient]>,
        trust_store: Option<&TrustStore>,
        now_ms: i64,
    ) -> HostControlledDiff {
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

        let next_sig = LastStatusSignature::from_status(&status);
        let status_changed = guard.last_status.as_ref() != Some(&next_sig);
        let controlled_changed = guard.last_snapshot != snapshot;
        let entered_controlled = prev_active == 0 && effective_active > 0;
        let exited_controlled = prev_active > 0 && effective_active == 0;

        guard.last_status = Some(next_sig);
        guard.last_snapshot = snapshot.clone();

        HostControlledDiff {
            status_changed,
            controlled_changed,
            entered_controlled,
            exited_controlled,
            effective_status: status,
            snapshot,
        }
    }

    /// Immediately clears active controlled state (e.g. after explicit local disconnect).
    pub(crate) fn clear(&self) -> HostControlledSnapshot {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.started_at_ms = None;
        guard.last_snapshot = HostControlledSnapshot::default();
        if let Some(ref mut sig) = guard.last_status {
            sig.active_sessions = 0;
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
            let snap_clone = snapshot.clone();
            tauri::async_runtime::spawn(async move {
                ensure_host_controlled_window(&app_clone, &snap_clone);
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
pub(crate) fn ensure_host_controlled_window(app: &AppHandle, snapshot: &HostControlledSnapshot) {
    if let Some(window) = app.get_webview_window(HOST_CONTROLLED_WINDOW_LABEL) {
        let _ = window.set_always_on_top(true);
        let _ = window.show();
        let _ = app.emit(HOST_CONTROLLED_EVENT_NAME, snapshot);
        return;
    }

    let url = build_host_controlled_url(snapshot);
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
            position_top_center(&window);
            let _ = window.show();
            let _ = app.emit(HOST_CONTROLLED_EVENT_NAME, snapshot);
            tracing::info!(
                active_sessions = snapshot.active_sessions,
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

/// Immediately hides and destroys the `host-controlled` floating bar window if open.
pub(crate) fn destroy_host_controlled_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window(HOST_CONTROLLED_WINDOW_LABEL) {
        let _ = window.hide();
        if let Err(err) = window.destroy() {
            tracing::debug!(
                error = %err,
                "Failed to destroy host-controlled window; falling back to close"
            );
            let _ = window.close();
        }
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
}
