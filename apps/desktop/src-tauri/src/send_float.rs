//! Host-side tray send-float overlay lifecycle, safe receive directory resolution,
//! and desktop transfer event notification (`linkpulse://transfer-event`).
//!
//! Security & UX invariants:
//! - The lightweight borderless always-on-top `"send-float"` overlay window is ONLY created and
//!   shown when ALL of the following hold:
//!   1. An active incoming hosted session exists (`active_hosted_session == true`) with a REAL
//!      non-nil authenticated `session_id` AND a verified `active_peer_id`,
//!   2. Live directional `file_upload_granted == true` (and `file_permission_granted == true`)
//!      for THAT hosted session (never broad client-wide trust-cap fallbacks or preferences),
//!   3. User preference `drag_drop_float_enabled == true`,
//!   4. The session has not been revoked (`revoked == false`).
//! - Whenever the hosted session ends, directional upload permission is removed, the active
//!   peer/session changes, the preference is turned off, or the session is revoked, the overlay
//!   window is immediately hidden & destroyed.
//! - `resolve_safe_receive_dir` (and `resolve_safe_receive_path_within`) strictly validate path
//!   normalization, traversal (`..`), absolute/drive/UNC escapes, NUL bytes, and symlink escapes
//!   WITHOUT performing any `fs::create_dir_all` or filesystem side effect.

use std::ffi::OsString;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::RwLock;

use chrono::{DateTime, Utc};
use linkpulse_proto::{
    ConflictPolicy, TransferDirection, TransferItem, TransferRequest, TransferSourceKind,
};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, WebviewUrl, WebviewWindowBuilder};
use uuid::Uuid;

pub const SEND_FLOAT_WINDOW_LABEL: &str = "send-float";
pub const SEND_FLOAT_WINDOW_URL: &str = "index.html?window=send-float";
pub const SEND_FLOAT_STATE_EVENT_NAME: &str = "linkpulse://send-float-state";
pub const TRANSFER_EVENT_NAME: &str = "linkpulse://transfer-event";

/// Real-time gate state controlling whether the host-side send-float overlay may be displayed.
///
/// Tracks the live hosted session's directional `file_upload_granted`, `session_id`,
/// `active_peer_id`, preference flag, and revocation status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SendFloatGateState {
    pub(crate) active_hosted_session: bool,
    pub(crate) session_id: Option<Uuid>,
    pub(crate) active_peer_id: Option<String>,
    pub(crate) file_permission_granted: bool,
    pub(crate) file_upload_granted: bool,
    pub(crate) drag_drop_float_enabled: bool,
    pub(crate) revoked: bool,
}

impl Default for SendFloatGateState {
    fn default() -> Self {
        Self {
            active_hosted_session: false,
            session_id: None,
            active_peer_id: None,
            file_permission_granted: false,
            file_upload_granted: false,
            drag_drop_float_enabled: true,
            revoked: false,
        }
    }
}

/// Pure fail-closed gate evaluator for displaying the host send-float overlay (I18).
///
/// Requires a real non-nil authenticated `session_id`, verified non-empty `active_peer_id`,
/// live directional `file_upload_granted == true`, `drag_drop_float_enabled == true`, and
/// `revoked == false`.
pub(crate) fn evaluate_send_float_gate(state: &SendFloatGateState) -> Result<(), String> {
    if state.revoked {
        return Err("当前被控会话已被撤权，已关闭被控端发送浮窗".to_string());
    }
    if !state.drag_drop_float_enabled {
        return Err("桌面偏好已关闭「拖入文件时显示发送浮窗」".to_string());
    }
    if !state.active_hosted_session {
        return Err("当前无活跃的被控会话，无法显示被控端发送浮窗".to_string());
    }
    match state.session_id {
        Some(sid) if !sid.is_nil() => {}
        _ => {
            return Err(
                "当前被控会话缺少有效的已认证会话标识 (session_id)，已禁用被控端发送浮窗"
                    .to_string(),
            );
        }
    }
    if state
        .active_peer_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_none()
    {
        return Err("当前被控会话缺少已认证的对端设备标识，已禁用被控端发送浮窗".to_string());
    }
    if !state.file_permission_granted || !state.file_upload_granted {
        return Err("当前被控会话未开启定向文件上传权限，已禁用被控端发送浮窗".to_string());
    }
    Ok(())
}

/// Structured desktop transfer notification emitted over `linkpulse://transfer-event`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DesktopTransferEvent {
    pub(crate) kind: String,
    pub(crate) item: TransferItem,
    pub(crate) message: String,
    pub(crate) timestamp: DateTime<Utc>,
}

impl DesktopTransferEvent {
    pub(crate) fn new(
        kind: impl Into<String>,
        item: TransferItem,
        message: impl Into<String>,
    ) -> Self {
        Self {
            kind: kind.into(),
            item,
            message: message.into(),
            timestamp: Utc::now(),
        }
    }
}

/// Emits a structured transfer lifecycle notification to desktop WebViews (`linkpulse://transfer-event`).
pub(crate) fn emit_transfer_event(
    app_handle: &AppHandle,
    kind: impl Into<String>,
    item: &TransferItem,
    message: impl Into<String>,
) {
    let payload = DesktopTransferEvent::new(kind, item.clone(), message);
    let _ = app_handle.emit(TRANSFER_EVENT_NAME, &payload);
}

#[derive(Debug)]
struct SendFloatInner {
    gate: SendFloatGateState,
    visible: bool,
    session_expires_at: Option<DateTime<Utc>>,
}

fn evaluate_inner_gate(inner: &SendFloatInner, now: DateTime<Utc>) -> Result<(), String> {
    evaluate_send_float_gate(&inner.gate)?;
    if inner.session_expires_at.is_some_and(|exp| exp <= now) {
        return Err("当前被控协助会话已过期，已自动禁用被控端发送浮窗".to_string());
    }
    Ok(())
}

/// Coordinates on-demand creation, visibility, and automatic teardown of the host send-float window.
pub(crate) struct SendFloatController {
    inner: RwLock<SendFloatInner>,
}

impl SendFloatController {
    pub(crate) fn new(drag_drop_float_enabled: bool) -> Self {
        Self {
            inner: RwLock::new(SendFloatInner {
                gate: SendFloatGateState {
                    drag_drop_float_enabled,
                    ..SendFloatGateState::default()
                },
                visible: false,
                session_expires_at: None,
            }),
        }
    }

    pub(crate) fn gate_state(&self) -> SendFloatGateState {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .gate
            .clone()
    }

    pub(crate) fn is_visible(&self) -> bool {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .visible
    }

    pub(crate) fn evaluate_gate(&self) -> Result<(), String> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        evaluate_inner_gate(&guard, Utc::now())
    }

    /// Authorizes a host-side drop submission strictly against the live hosted session's
    /// active status, non-revocation, non-nil authenticated `session_id`, directional upload grant,
    /// and exact target peer ID.
    #[allow(dead_code)]
    pub(crate) fn authorize_drop_for_peer(&self, target_peer: &str) -> Result<(), String> {
        let peer = target_peer.trim();
        if peer.is_empty() {
            return Err("目标对端设备标识不能为空，已拒绝发送浮窗拖拽传输".to_string());
        }
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        evaluate_inner_gate(&guard, Utc::now())?;
        if guard.gate.active_peer_id.as_deref() != Some(peer) {
            return Err(format!(
                "当前活跃被控会话的对端与请求目标（{peer}）不匹配，已拒绝发送浮窗拖拽传输"
            ));
        }
        Ok(())
    }

    /// Authorizes a host-side drop submission against BOTH the exact non-nil `session_id`
    /// and exact verified `target_peer` of the live hosted session (I18).
    #[allow(dead_code)]
    pub(crate) fn authorize_drop_for_session_and_peer(
        &self,
        session_id: Uuid,
        target_peer: &str,
    ) -> Result<(), String> {
        if session_id.is_nil() {
            return Err("目标会话标识 (session_id) 不能为空 UUID，已拒绝发送浮窗拖拽传输".to_string());
        }
        let peer = target_peer.trim();
        if peer.is_empty() {
            return Err("目标对端设备标识不能为空，已拒绝发送浮窗拖拽传输".to_string());
        }
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        evaluate_inner_gate(&guard, Utc::now())?;
        if guard.gate.session_id != Some(session_id) {
            return Err(
                "当前活跃被控会话标识与请求目标会话不匹配，已拒绝发送浮窗拖拽传输".to_string(),
            );
        }
        if guard.gate.active_peer_id.as_deref() != Some(peer) {
            return Err(format!(
                "当前活跃被控会话的对端与请求目标（{peer}）不匹配，已拒绝发送浮窗拖拽传输"
            ));
        }
        Ok(())
    }

    /// Updates the live hosted session gate with explicit real non-nil `session_id`, verified
    /// `peer_device_id`, and live directional `file_upload_granted` authorization (I18).
    ///
    /// Fails closed whenever `session_id` is `None` or `Some(Uuid::nil())`, `peer_device_id`
    /// is empty, directional upload authorization is missing/revoked, or the session/peer changes —
    /// immediately hiding and destroying the send-float overlay window.
    pub(crate) fn sync_hosted_session(
        &self,
        active_hosted_session: bool,
        session_id: Option<Uuid>,
        peer_device_id: Option<String>,
        file_upload_granted: bool,
        revoked: bool,
        app_handle: Option<&AppHandle>,
    ) -> bool {
        let normalized_session = if active_hosted_session && !revoked {
            session_id.filter(|sid| !sid.is_nil())
        } else {
            None
        };
        let normalized_peer = if active_hosted_session && !revoked && normalized_session.is_some() {
            peer_device_id
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        } else {
            None
        };
        let effective_session = if normalized_peer.is_some() {
            normalized_session
        } else {
            None
        };
        let effective_active = active_hosted_session
            && !revoked
            && effective_session.is_some()
            && normalized_peer.is_some();
        let effective_upload = effective_active && file_upload_granted;

        let (should_destroy, snapshot) = {
            let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
            let session_or_peer_changed = guard.gate.active_peer_id != normalized_peer
                || guard.gate.session_id != effective_session;
            let direction_revoked = guard.gate.file_upload_granted && !effective_upload;

            guard.gate.active_hosted_session = effective_active;
            guard.gate.session_id = effective_session;
            guard.gate.active_peer_id = normalized_peer;
            guard.gate.file_permission_granted = effective_upload;
            guard.gate.file_upload_granted = effective_upload;
            guard.gate.revoked = revoked;
            guard.session_expires_at = None;

            let gate_ok = evaluate_inner_gate(&guard, Utc::now()).is_ok();
            let destroy = !gate_ok || session_or_peer_changed || direction_revoked;
            if destroy {
                guard.visible = false;
            }
            (destroy, guard.gate.clone())
        };

        if let Some(app) = app_handle {
            if should_destroy {
                destroy_send_float_window(app);
            }
            let _ = app.emit(SEND_FLOAT_STATE_EVENT_NAME, &snapshot);
        }
        self.is_visible()
    }

    /// Test-only helper for exercising expiry & directional upload gate invariants directly on
    /// [`SendFloatController`].
    ///
    /// Security invariant (I18): In production builds, `business_commands.rs`
    /// (`handle_engine_event_for_runtime` + `refresh_live_send_float_gate` -> [`Self::sync_hosted_session`])
    /// is the SINGLE authoritative owner of send-float activation after verifying SPKI-to-device
    /// mapping and intersecting live `:48191` bus permissions. Compiling this unvalidated shortcut
    /// strictly under `#[cfg(test)]` prevents any second unvalidated activation path from existing.
    #[cfg(test)]
    pub(crate) fn sync_activated_assist_session(
        &self,
        session_id: Uuid,
        peer_device_id: &str,
        file_upload_granted: bool,
        expires_at: DateTime<Utc>,
        app_handle: Option<&AppHandle>,
    ) -> bool {
        let now = Utc::now();
        let trimmed_peer = peer_device_id.trim();
        if session_id.is_nil() || trimmed_peer.is_empty() || expires_at <= now {
            return false;
        }

        if !file_upload_granted {
            let (should_destroy, snapshot) = {
                let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
                if guard.gate.session_id != Some(session_id) {
                    return guard.visible;
                }
                guard.gate.active_hosted_session = false;
                guard.gate.session_id = None;
                guard.gate.active_peer_id = None;
                guard.gate.file_permission_granted = false;
                guard.gate.file_upload_granted = false;
                guard.gate.revoked = false;
                guard.session_expires_at = None;
                guard.visible = false;
                (true, guard.gate.clone())
            };
            if should_destroy {
                if let Some(app) = app_handle {
                    destroy_send_float_window(app);
                    let _ = app.emit(SEND_FLOAT_STATE_EVENT_NAME, &snapshot);
                }
            }
            return false;
        }

        let peer_owned = Some(trimmed_peer.to_string());
        let (should_destroy, snapshot) = {
            let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
            let session_or_peer_changed = guard.gate.active_peer_id != peer_owned
                || guard.gate.session_id != Some(session_id);

            guard.gate.active_hosted_session = true;
            guard.gate.session_id = Some(session_id);
            guard.gate.active_peer_id = peer_owned;
            guard.gate.file_permission_granted = true;
            guard.gate.file_upload_granted = true;
            guard.gate.revoked = false;
            guard.session_expires_at = Some(expires_at);

            let gate_ok = evaluate_inner_gate(&guard, now).is_ok();
            let destroy = !gate_ok || session_or_peer_changed;
            if destroy {
                guard.visible = false;
            }
            (destroy, guard.gate.clone())
        };

        if let Some(app) = app_handle {
            if should_destroy {
                destroy_send_float_window(app);
            }
            let _ = app.emit(SEND_FLOAT_STATE_EVENT_NAME, &snapshot);
        }
        self.is_visible()
    }

    /// Clears and destroys any active send-float overlay upon logout or account identity change (N06).
    pub(crate) fn on_account_identity_changed(&self, app_handle: Option<&AppHandle>) {
        self.on_session_ended_or_revoked(false, app_handle);
    }

    /// Legacy `session_id`-less wrapper retained strictly for call-site compatibility.
    ///
    /// Security invariant (I18): NEVER enables or preserves the send-float overlay without a real
    /// non-nil authenticated `session_id` provided via [`Self::sync_hosted_session`]. Always fails
    /// closed by forwarding `session_id: None`, immediately tearing down any open overlay.
    #[allow(dead_code)]
    pub(crate) fn sync_host_session(
        &self,
        active_hosted_session: bool,
        active_peer_id: Option<String>,
        file_permission_granted: bool,
        revoked: bool,
        app_handle: Option<&AppHandle>,
    ) -> bool {
        let _ = (active_hosted_session, active_peer_id, file_permission_granted);
        self.sync_hosted_session(false, None, None, false, revoked, app_handle)
    }

    /// Targeted teardown invoked when a server-pushed `SessionGrantRevoked` arrives.
    ///
    /// Returns `true` if the send-float belonged to the revoked session (or had an untracked
    /// active hosted session matching `revoked_target_device_id`) and was torn down.
    pub(crate) fn on_session_grant_revoked(
        &self,
        revoked_session_id: Uuid,
        revoked_target_device_id: Option<&str>,
        local_device_id: Option<&str>,
        app_handle: Option<&AppHandle>,
    ) -> bool {
        if revoked_session_id.is_nil() {
            return false;
        }
        let (matched, snapshot) = {
            let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
            let matches_session = match guard.gate.session_id {
                Some(active_sid) if !active_sid.is_nil() => active_sid == revoked_session_id,
                _ => {
                    if !guard.gate.active_hosted_session {
                        false
                    } else {
                        match (
                            revoked_target_device_id.map(str::trim).filter(|s| !s.is_empty()),
                            local_device_id.map(str::trim).filter(|s| !s.is_empty()),
                        ) {
                            (Some(target), Some(local)) => {
                                target == local
                                    || guard.gate.active_peer_id.as_deref() == Some(target)
                            }
                            _ => true,
                        }
                    }
                }
            };

            if !matches_session {
                return false;
            }

            guard.gate.active_hosted_session = false;
            guard.gate.session_id = None;
            guard.gate.active_peer_id = None;
            guard.gate.file_permission_granted = false;
            guard.gate.file_upload_granted = false;
            guard.gate.revoked = true;
            guard.session_expires_at = None;
            guard.visible = false;
            (true, guard.gate.clone())
        };

        if matched {
            if let Some(app) = app_handle {
                destroy_send_float_window(app);
                let _ = app.emit(SEND_FLOAT_STATE_EVENT_NAME, &snapshot);
            }
        }
        matched
    }

    /// Updates the `drag_drop_float_enabled` preference live; disabling immediately tears down the overlay.
    pub(crate) fn sync_drag_drop_enabled(
        &self,
        enabled: bool,
        app_handle: Option<&AppHandle>,
    ) -> bool {
        let (should_destroy, snapshot) = {
            let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
            guard.gate.drag_drop_float_enabled = enabled;
            let destroy = if !enabled {
                guard.visible = false;
                true
            } else {
                false
            };
            (destroy, guard.gate.clone())
        };

        if let Some(app) = app_handle {
            if should_destroy {
                destroy_send_float_window(app);
            }
            let _ = app.emit(SEND_FLOAT_STATE_EVENT_NAME, &snapshot);
        }
        self.is_visible()
    }

    /// Immediately marks the hosted session as ended/revoked and destroys any open overlay window.
    pub(crate) fn on_session_ended_or_revoked(
        &self,
        revoked: bool,
        app_handle: Option<&AppHandle>,
    ) {
        self.sync_hosted_session(false, None, None, false, revoked, app_handle);
    }

    /// Shows or hides/destroys the lightweight borderless always-on-top send-float window.
    pub(crate) fn set_visible(
        &self,
        visible: bool,
        app_handle: Option<&AppHandle>,
    ) -> Result<bool, String> {
        if !visible {
            {
                let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
                guard.visible = false;
            }
            if let Some(app) = app_handle {
                destroy_send_float_window(app);
            }
            return Ok(false);
        }

        // Fail-closed gate check before creating or showing the window.
        {
            let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
            if let Err(reason) = evaluate_inner_gate(&guard, Utc::now()) {
                drop(guard);
                if let Some(app) = app_handle {
                    destroy_send_float_window(app);
                }
                return Err(reason);
            }
        }

        if let Some(app) = app_handle {
            ensure_send_float_window(app)?;
        }

        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        // Re-check gate in case revocation raced with window creation.
        if let Err(reason) = evaluate_inner_gate(&guard, Utc::now()) {
            guard.visible = false;
            drop(guard);
            if let Some(app) = app_handle {
                destroy_send_float_window(app);
            }
            return Err(reason);
        }
        guard.visible = true;
        let snapshot = guard.gate.clone();
        drop(guard);
        if let Some(app) = app_handle {
            let _ = app.emit(SEND_FLOAT_STATE_EVENT_NAME, &snapshot);
        }
        Ok(true)
    }
}

fn ensure_send_float_window(app: &AppHandle) -> Result<(), String> {
    if let Some(window) = app.get_webview_window(SEND_FLOAT_WINDOW_LABEL) {
        let _ = window.set_always_on_top(true);
        let _ = window.unminimize();
        let _ = window.show();
        return Ok(());
    }

    let window = WebviewWindowBuilder::new(
        app,
        SEND_FLOAT_WINDOW_LABEL,
        WebviewUrl::App(SEND_FLOAT_WINDOW_URL.into()),
    )
    .title("瞬连发送浮窗")
    .inner_size(320.0, 184.0)
    .resizable(false)
    .decorations(false)
    .transparent(true)
    .always_on_top(true)
    .skip_taskbar(true)
    .visible(true)
    .build()
    .map_err(|err| format!("创建被控端发送浮窗失败: {err}"))?;

    let _ = window.show();
    Ok(())
}

fn destroy_send_float_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window(SEND_FLOAT_WINDOW_LABEL) {
        let _ = window.hide();
        if let Err(err) = window.destroy() {
            tracing::debug!(error = %err, "Failed to destroy send-float window; falling back to close");
            let _ = window.close();
        }
    }
}

/// Validates a single filename component against path separators, traversal, and NUL bytes.
pub(crate) fn validate_safe_file_name(name: &str) -> Result<String, String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err("文件名不能为空".to_string());
    }
    if trimmed.contains('\0')
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed == "."
        || trimmed == ".."
    {
        return Err(format!("文件名包含非法路径字符或穿越片段: {trimmed}"));
    }
    if trimmed.contains(':') {
        return Err(format!("文件名包含非法盘符或流分隔符: {trimmed}"));
    }
    Ok(trimmed.to_string())
}

/// Validates a relative remote subdirectory string (empty allowed -> root).
pub(crate) fn validate_safe_relative_subpath(rel: &str) -> Result<PathBuf, String> {
    let trimmed = rel.trim();
    if trimmed.is_empty() || trimmed == "." {
        return Ok(PathBuf::new());
    }
    if trimmed.contains('\0') {
        return Err("路径包含非法空字符".to_string());
    }
    if trimmed.starts_with('/') || trimmed.starts_with('\\') {
        return Err(format!("拒绝路径穿越：禁止绝对路径逃逸（{trimmed}）"));
    }
    // Block Windows drive prefixes (`C:...`) and UNC prefixes (`\\server\share`).
    if trimmed.as_bytes().get(1) == Some(&b':') || trimmed.starts_with("\\\\") {
        return Err(format!("拒绝路径穿越：禁止盘符或 UNC 路径注入（{trimmed}）"));
    }

    let mut clean = PathBuf::new();
    for segment in trimmed.split(['/', '\\']) {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            return Err(format!("拒绝路径穿越：路径包含非法「..」组件（{trimmed}）"));
        }
        if segment.contains(':') {
            return Err(format!("拒绝路径穿越：路径片段包含非法「:」（{trimmed}）"));
        }
        clean.push(segment);
    }
    Ok(clean)
}

/// Expands a configured receive directory string (supporting safe `~/` user-home expansion)
/// while rejecting `..` traversal, NUL bytes, and `~otheruser`.
pub(crate) fn expand_receive_dir_root(raw: &str, fallback_base: &Path) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(fallback_base.join("received"));
    }
    if trimmed.contains('\0') {
        return Err("接收目录包含非法空字符".to_string());
    }
    for segment in trimmed.split(['/', '\\']) {
        if segment == ".." {
            return Err(format!("拒绝路径穿越：接收目录包含「..」（{trimmed}）"));
        }
    }

    if trimmed == "~" || trimmed.starts_with("~/") || trimmed.starts_with("~\\") {
        let home = std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(PathBuf::from)
            .unwrap_or_else(|| fallback_base.to_path_buf());
        let suffix = trimmed
            .trim_start_matches('~')
            .trim_start_matches(['/', '\\']);
        if suffix.is_empty() {
            return Ok(home);
        }
        let clean_suffix = validate_safe_relative_subpath(suffix)?;
        return Ok(home.join(clean_suffix));
    }

    if trimmed.starts_with('~') {
        return Err("接收目录不支持跨用户波浪号路径（~user）".to_string());
    }

    let candidate = PathBuf::from(trimmed);
    for comp in candidate.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(format!("拒绝路径穿越：接收目录包含「..」（{trimmed}）"));
        }
        if matches!(comp, Component::Prefix(_)) && !candidate.is_absolute() {
            return Err(format!(
                "拒绝路径穿越：接收目录禁止包含相对盘符前缀（{trimmed}）"
            ));
        }
    }
    if candidate.is_absolute() {
        Ok(candidate)
    } else {
        Ok(fallback_base.join(candidate))
    }
}

/// Validates a path lexically against NUL bytes, empty input, `..` traversal, and drive-relative
/// prefixes without performing any filesystem mutation.
fn validate_path_no_traversal(path: &Path, label: &str) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return Err(format!("{label}不能为空"));
    }
    let lossy = path.to_string_lossy();
    if lossy.contains('\0') {
        return Err(format!("{label}包含非法空字符"));
    }
    for seg in lossy.split(['/', '\\']) {
        if seg == ".." {
            return Err(format!("拒绝路径穿越：{label}包含「..」"));
        }
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(format!("拒绝路径穿越：{label}包含「..」"));
        }
        if matches!(comp, Component::Prefix(_)) && !path.is_absolute() {
            return Err(format!("拒绝路径穿越：{label}包含非法相对盘符前缀"));
        }
    }
    Ok(())
}

/// Resolves a normalized canonical path by canonicalizing the deepest existing ancestor and
/// appending non-existent normal components, WITHOUT creating any directory on disk.
///
/// Rejects broken symlinks, non-directory existing ancestors for nested tails, and inaccessible
/// roots fail-closed.
fn canonicalize_without_create(path: &Path) -> Result<PathBuf, String> {
    validate_path_no_traversal(path, "接收路径")?;

    let anchored = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|err| format!("获取当前工作目录失败: {err}"))?
            .join(path)
    };

    // Strip `.` components cleanly before probing the filesystem.
    let mut normalized = PathBuf::new();
    for comp in anchored.components() {
        match comp {
            Component::CurDir => continue,
            Component::ParentDir => {
                return Err("拒绝路径穿越：规范化路径包含「..」".to_string());
            }
            other => normalized.push(other.as_os_str()),
        }
    }

    let mut probe = normalized;
    let mut missing_tail: Vec<OsString> = Vec::new();

    let canonical_ancestor = loop {
        match fs::symlink_metadata(&probe) {
            Ok(_) => {
                // `probe` exists (or is a symlink): canonicalize it so any symlink/junction is
                // resolved and broken symlinks fail closed immediately.
                let canon = fs::canonicalize(&probe).map_err(|err| {
                    format!("规范化接收路径失败（可能为损坏的符号链接）({}): {err}", probe.display())
                })?;
                break canon;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let Some(name) = probe.file_name().map(|n| n.to_os_string()) else {
                    return Err(format!(
                        "安全接收路径根部不存在或不可访问 ({})",
                        path.display()
                    ));
                };
                let Some(parent) = probe.parent().map(Path::to_path_buf) else {
                    return Err(format!(
                        "安全接收路径根部不存在或不可访问 ({})",
                        path.display()
                    ));
                };
                if parent == probe {
                    return Err(format!(
                        "安全接收路径根部不存在或不可访问 ({})",
                        path.display()
                    ));
                }
                missing_tail.push(name);
                probe = parent;
            }
            Err(err) => {
                return Err(format!("访问接收路径失败 ({}): {err}", probe.display()));
            }
        }
    };

    if !missing_tail.is_empty() {
        let ancestor_meta = fs::metadata(&canonical_ancestor).map_err(|err| {
            format!(
                "读取接收路径父目录元数据失败 ({}): {err}",
                canonical_ancestor.display()
            )
        })?;
        if !ancestor_meta.is_dir() {
            return Err(format!(
                "接收路径的既有父级不是目录 ({})",
                canonical_ancestor.display()
            ));
        }
    }

    let mut resolved = canonical_ancestor;
    for part in missing_tail.into_iter().rev() {
        resolved.push(part);
    }
    Ok(resolved)
}

/// Resolves and strictly confines a target path inside `configured_root` to prevent
/// directory traversal (`..`), absolute/drive escape, and symlink escape.
///
/// Security invariant (I19): performs ZERO `fs::create_dir_all` or filesystem side effects;
/// lexical validation, normalization, and canonical containment checks always complete read-only.
pub(crate) fn resolve_safe_receive_dir(
    configured_root: &Path,
    sub_rel: Option<&str>,
) -> Result<PathBuf, String> {
    validate_path_no_traversal(configured_root, "接收根目录")?;

    // Validate `sub_rel` purely lexically BEFORE touching the filesystem at all.
    let rel_clean = match sub_rel {
        Some(raw) if !raw.trim().is_empty() => Some(validate_safe_relative_subpath(raw)?),
        _ => None,
    };

    let canonical_root = canonicalize_without_create(configured_root)?;
    let Some(rel_clean) = rel_clean else {
        return Ok(canonical_root);
    };

    // Walk component-by-component so existing symlinks cannot escape `canonical_root`.
    let mut current = canonical_root.clone();
    for comp in rel_clean.components() {
        match comp {
            Component::Normal(part) => {
                let next = current.join(part);
                match fs::symlink_metadata(&next) {
                    Ok(_) => {
                        let canonical_next = fs::canonicalize(&next).map_err(|err| {
                            format!("解析接收路径失败 ({}): {err}", next.display())
                        })?;
                        if !canonical_next.starts_with(&canonical_root) {
                            return Err(format!(
                                "拒绝路径穿越：目标路径或其符号链接越出安全接收目录（{}）",
                                next.display()
                            ));
                        }
                        current = canonical_next;
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        current = next;
                    }
                    Err(err) => {
                        return Err(format!("校验接收路径失败 ({}): {err}", next.display()));
                    }
                }
            }
            _ => {
                return Err("拒绝路径穿越：目标子路径包含非法组件".to_string());
            }
        }
    }

    if !current.starts_with(&canonical_root) {
        return Err("拒绝路径穿越：解析结果越出安全接收目录".to_string());
    }
    Ok(current)
}

/// Validates and confines an arbitrary destination `candidate` path (relative OR absolute)
/// strictly inside `configured_root` WITHOUT creating any directory on disk.
#[allow(dead_code)]
pub(crate) fn resolve_safe_receive_path_within(
    configured_root: &Path,
    candidate: &Path,
) -> Result<PathBuf, String> {
    validate_path_no_traversal(configured_root, "接收根目录")?;
    validate_path_no_traversal(candidate, "目标接收路径")?;

    if !candidate.is_absolute() {
        let candidate_str = candidate
            .to_str()
            .ok_or_else(|| "目标接收路径包含无效 UTF-8 字符".to_string())?;
        return resolve_safe_receive_dir(configured_root, Some(candidate_str));
    }

    let canonical_root = canonicalize_without_create(configured_root)?;
    let canonical_candidate = canonicalize_without_create(candidate)?;
    if !canonical_candidate.starts_with(&canonical_root) {
        return Err(format!(
            "拒绝路径穿越：绝对目标路径越出安全接收目录（{}）",
            candidate.display()
        ));
    }
    Ok(canonical_candidate)
}

/// Validates strict containment inside `configured_root` FIRST (with zero filesystem side effects)
/// and ONLY after containment succeeds creates the validated directory on disk.
#[allow(dead_code)]
pub(crate) fn ensure_safe_receive_dir(
    configured_root: &Path,
    sub_rel: Option<&str>,
) -> Result<PathBuf, String> {
    let resolved = resolve_safe_receive_dir(configured_root, sub_rel)?;
    fs::create_dir_all(&resolved)
        .map_err(|err| format!("创建安全接收目录失败 ({}): {err}", resolved.display()))?;
    let canonical_root = fs::canonicalize(configured_root)
        .map_err(|err| format!("规范化安全接收根目录失败 ({}): {err}", configured_root.display()))?;
    let canonical_final = fs::canonicalize(&resolved)
        .map_err(|err| format!("规范化安全接收目录失败 ({}): {err}", resolved.display()))?;
    if !canonical_final.starts_with(&canonical_root) {
        return Err("拒绝路径穿越：创建后规范化目录越出安全接收目录".to_string());
    }
    Ok(canonical_final)
}

/// Converts local file paths dropped onto the host send-float overlay into unified
/// [`TransferRequest`] items tagged with [`TransferSourceKind::HostSendFloat`].
pub(crate) fn build_send_float_transfer_requests(
    paths: Vec<String>,
    remote_dir: &str,
) -> Result<Vec<TransferRequest>, String> {
    if paths.is_empty() {
        return Err("未收到任何拖入的文件路径".to_string());
    }
    let clean_remote = validate_safe_relative_subpath(remote_dir)?;
    let remote_dir_str = if clean_remote.as_os_str().is_empty() {
        "Downloads".to_string()
    } else {
        clean_remote.to_string_lossy().replace('\\', "/")
    };

    let mut requests = Vec::with_capacity(paths.len());
    for raw in paths {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.contains('\0') {
            return Err("拖入文件路径包含非法空字符".to_string());
        }
        requests.push(TransferRequest {
            transfer_id: Uuid::new_v4(),
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::HostSendFloat,
            local_path: trimmed.to_string(),
            remote_dir: remote_dir_str.clone(),
            conflict_policy: ConflictPolicy::Rename,
        });
    }

    if requests.is_empty() {
        return Err("拖入的文件路径列表全部为空".to_string());
    }
    Ok(requests)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_root(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("lp-send-float-{tag}-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn send_float_gate_enforces_active_session_permission_pref_and_revocation() {
        let ctrl = SendFloatController::new(true);
        let sid_1 = Uuid::new_v4();
        let sid_2 = Uuid::new_v4();

        // No active hosted session -> denied.
        assert!(ctrl.set_visible(true, None).is_err());
        assert!(!ctrl.is_visible());

        // Active hosted session WITHOUT file permission -> denied.
        ctrl.sync_hosted_session(true, Some(sid_1), Some("peer-1".to_string()), false, false, None);
        assert!(ctrl.set_visible(true, None).is_err());
        assert!(!ctrl.is_visible());

        // Active hosted session + real non-nil session_id + directional upload + pref enabled -> allowed.
        ctrl.sync_hosted_session(true, Some(sid_1), Some("peer-1".to_string()), true, false, None);
        assert_eq!(ctrl.set_visible(true, None).expect("show float"), true);
        assert!(ctrl.is_visible());

        // Disabling preference immediately hides overlay and blocks re-show.
        ctrl.sync_drag_drop_enabled(false, None);
        assert!(!ctrl.is_visible());
        assert!(ctrl.set_visible(true, None).is_err());

        // Re-enable preference -> allowed again.
        ctrl.sync_drag_drop_enabled(true, None);
        assert_eq!(ctrl.set_visible(true, None).expect("re-show float"), true);
        assert!(ctrl.is_visible());

        // Revoking session immediately hides overlay and blocks showing.
        ctrl.on_session_ended_or_revoked(true, None);
        assert!(!ctrl.is_visible());
        assert!(ctrl.gate_state().revoked);
        assert!(ctrl.set_visible(true, None).is_err());

        // Ending session cleanly also hides overlay.
        ctrl.sync_hosted_session(true, Some(sid_2), Some("peer-2".to_string()), true, false, None);
        assert_eq!(ctrl.set_visible(true, None).expect("show peer-2"), true);
        ctrl.on_session_ended_or_revoked(false, None);
        assert!(!ctrl.is_visible());
        assert!(!ctrl.gate_state().active_hosted_session);
    }

    #[test]
    fn send_float_i18_rejects_missing_or_nil_session_id_empty_peer_and_missing_upload_grant() {
        let valid_sid = Uuid::new_v4();

        // 1. Direct `evaluate_send_float_gate` fail-closed matrix.
        let valid_state = SendFloatGateState {
            active_hosted_session: true,
            session_id: Some(valid_sid),
            active_peer_id: Some("peer-verified-1".to_string()),
            file_permission_granted: true,
            file_upload_granted: true,
            drag_drop_float_enabled: true,
            revoked: false,
        };
        assert!(evaluate_send_float_gate(&valid_state).is_ok());

        // Missing session_id -> fail closed.
        let mut no_sid = valid_state.clone();
        no_sid.session_id = None;
        assert!(evaluate_send_float_gate(&no_sid).is_err());

        // Nil session_id (`Uuid::nil()`) -> fail closed.
        let mut nil_sid = valid_state.clone();
        nil_sid.session_id = Some(Uuid::nil());
        assert!(evaluate_send_float_gate(&nil_sid).is_err());

        // Empty or whitespace-only peer ID -> fail closed.
        for bad_peer in [None, Some("".to_string()), Some("   ".to_string())] {
            let mut st = valid_state.clone();
            st.active_peer_id = bad_peer;
            assert!(evaluate_send_float_gate(&st).is_err());
        }

        // `file_upload_granted == false` (even if `file_permission_granted == true`) -> fail closed.
        let mut no_upload = valid_state.clone();
        no_upload.file_upload_granted = false;
        assert!(evaluate_send_float_gate(&no_upload).is_err());

        // 2. Controller-level enforcement: `session_id: None` blocks overlay AND rejects drops.
        let ctrl = SendFloatController::new(true);
        ctrl.sync_hosted_session(true, None, Some("peer-verified-1".to_string()), true, false, None);
        assert!(!ctrl.gate_state().active_hosted_session);
        assert!(ctrl.gate_state().session_id.is_none());
        assert!(ctrl.set_visible(true, None).is_err());
        assert!(!ctrl.is_visible());
        assert!(ctrl.authorize_drop_for_peer("peer-verified-1").is_err());

        // 3. `session_id: Some(Uuid::nil())` blocks overlay AND rejects drops.
        ctrl.sync_hosted_session(
            true,
            Some(Uuid::nil()),
            Some("peer-verified-1".to_string()),
            true,
            false,
            None,
        );
        assert!(!ctrl.gate_state().active_hosted_session);
        assert!(ctrl.gate_state().session_id.is_none());
        assert!(ctrl.set_visible(true, None).is_err());
        assert!(!ctrl.is_visible());
        assert!(ctrl.authorize_drop_for_peer("peer-verified-1").is_err());
        assert!(ctrl
            .authorize_drop_for_session_and_peer(Uuid::nil(), "peer-verified-1")
            .is_err());

        // 4. Empty / whitespace peer ID with real non-nil session_id blocks overlay AND rejects drops.
        for bad_peer in [None, Some("".to_string()), Some(" \t ".to_string())] {
            ctrl.sync_hosted_session(true, Some(valid_sid), bad_peer, true, false, None);
            assert!(!ctrl.gate_state().active_hosted_session);
            assert!(ctrl.set_visible(true, None).is_err());
            assert!(ctrl.authorize_drop_for_peer("peer-verified-1").is_err());
        }

        // 5. `file_upload_granted == false` with real session_id + verified peer blocks overlay & drops.
        ctrl.sync_hosted_session(
            true,
            Some(valid_sid),
            Some("peer-verified-1".to_string()),
            false,
            false,
            None,
        );
        assert!(ctrl.set_visible(true, None).is_err());
        assert!(ctrl.authorize_drop_for_peer("peer-verified-1").is_err());
        assert!(ctrl
            .authorize_drop_for_session_and_peer(valid_sid, "peer-verified-1")
            .is_err());

        // 6. Real non-nil session_id + verified peer + live directional upload -> succeeds ONLY for that session+peer.
        ctrl.sync_hosted_session(
            true,
            Some(valid_sid),
            Some("peer-verified-1".to_string()),
            true,
            false,
            None,
        );
        assert_eq!(ctrl.set_visible(true, None).expect("show authorized overlay"), true);
        assert!(ctrl.authorize_drop_for_peer("peer-verified-1").is_ok());
        assert!(ctrl
            .authorize_drop_for_session_and_peer(valid_sid, "peer-verified-1")
            .is_ok());
        assert!(ctrl
            .authorize_drop_for_session_and_peer(Uuid::new_v4(), "peer-verified-1")
            .is_err());

        // Nil revocation must not disrupt a valid live session.
        assert!(!ctrl.on_session_grant_revoked(
            Uuid::nil(),
            Some("host-local"),
            Some("host-local"),
            None
        ));
        assert!(ctrl.is_visible());

        // 7. Legacy `sync_host_session` (without live `session_id`) MUST fail closed and tear down overlay!
        ctrl.sync_host_session(true, Some("peer-verified-1".to_string()), true, false, None);
        assert!(!ctrl.is_visible());
        assert!(!ctrl.gate_state().active_hosted_session);
        assert!(ctrl.gate_state().session_id.is_none());
        assert!(ctrl.set_visible(true, None).is_err());
        assert!(ctrl.authorize_drop_for_peer("peer-verified-1").is_err());
    }

    #[test]
    fn send_float_tracks_directional_upload_session_peer_and_targeted_revocation() {
        assert_eq!(SEND_FLOAT_WINDOW_URL, "index.html?window=send-float");

        let ctrl = SendFloatController::new(true);
        let sid_a = Uuid::new_v4();
        let sid_b = Uuid::new_v4();

        // Active hosted session with missing peer ID -> denied fail-closed.
        ctrl.sync_hosted_session(true, Some(sid_a), None, true, false, None);
        assert!(ctrl.set_visible(true, None).is_err());
        assert!(ctrl.authorize_drop_for_peer("peer-a").is_err());

        // Active hosted session with directional upload = false -> denied.
        ctrl.sync_hosted_session(true, Some(sid_a), Some("peer-a".to_string()), false, false, None);
        assert!(ctrl.set_visible(true, None).is_err());
        assert!(ctrl.authorize_drop_for_peer("peer-a").is_err());

        // Active hosted session with directional upload = true -> allowed ONLY for peer-a.
        ctrl.sync_hosted_session(true, Some(sid_a), Some("peer-a".to_string()), true, false, None);
        assert_eq!(ctrl.set_visible(true, None).expect("show for peer-a"), true);
        assert!(ctrl.authorize_drop_for_peer("peer-a").is_ok());
        assert!(ctrl.authorize_drop_for_peer("peer-b").is_err());
        assert!(ctrl.authorize_drop_for_peer("   ").is_err());
        assert_eq!(ctrl.gate_state().session_id, Some(sid_a));
        assert!(ctrl.gate_state().file_upload_granted);

        // Unrelated session revocation MUST NOT tear down peer-a's live session!
        assert!(!ctrl.on_session_grant_revoked(sid_b, Some("host-local"), Some("host-local"), None));
        assert!(ctrl.is_visible());
        assert!(ctrl.authorize_drop_for_peer("peer-a").is_ok());

        // Switching to peer-b immediately tears down peer-a's visible overlay (stale peer guard).
        ctrl.sync_hosted_session(true, Some(sid_b), Some("peer-b".to_string()), true, false, None);
        assert!(!ctrl.is_visible(), "peer/session change must tear down previous overlay");
        assert!(ctrl.authorize_drop_for_peer("peer-a").is_err());
        assert!(ctrl.authorize_drop_for_peer("peer-b").is_ok());
        assert_eq!(ctrl.set_visible(true, None).expect("re-show for peer-b"), true);

        // Removing directional upload grant immediately hides overlay and rejects drops.
        ctrl.sync_hosted_session(true, Some(sid_b), Some("peer-b".to_string()), false, false, None);
        assert!(!ctrl.is_visible());
        assert!(!ctrl.gate_state().file_upload_granted);
        assert!(ctrl.authorize_drop_for_peer("peer-b").is_err());

        // Re-granting and receiving targeted SessionGrantRevoked for sid_b tears down immediately.
        ctrl.sync_hosted_session(true, Some(sid_b), Some("peer-b".to_string()), true, false, None);
        assert_eq!(ctrl.set_visible(true, None).expect("show again"), true);
        assert!(ctrl.on_session_grant_revoked(sid_b, Some("host-local"), Some("host-local"), None));
        assert!(!ctrl.is_visible());
        assert!(ctrl.gate_state().revoked);
        assert!(ctrl.authorize_drop_for_peer("peer-b").is_err());
    }

    #[test]
    fn resolve_safe_receive_dir_has_zero_filesystem_side_effects_on_rejected_paths() {
        let sandbox = temp_root("no-side-effects");
        let root = sandbox.join("receive_root_not_created_yet");
        let outside_abs = sandbox.join("outside_attacker_dir");

        assert!(!root.exists());
        assert!(!outside_abs.exists());

        // 1. Traversal sub_rel against non-existent root returns Err AND creates NOTHING on disk.
        assert!(resolve_safe_receive_dir(&root, Some("../outside_attacker_dir")).is_err());
        assert!(!root.exists(), "rejected traversal must NOT create receive_root");
        assert!(!outside_abs.exists(), "rejected traversal must NOT create outside dir");

        // 2. Out-of-root absolute sub_rel returns Err AND creates NOTHING on disk.
        let outside_str = outside_abs.to_string_lossy().to_string();
        assert!(resolve_safe_receive_dir(&root, Some(&outside_str)).is_err());
        assert!(!root.exists(), "rejected absolute escape must NOT create receive_root");
        assert!(!outside_abs.exists(), "rejected absolute escape must NOT create outside dir");

        // 3. `resolve_safe_receive_path_within` rejects out-of-root absolute path WITHOUT creating it!
        assert!(resolve_safe_receive_path_within(&root, &outside_abs).is_err());
        assert!(!root.exists());
        assert!(!outside_abs.exists());

        // 4. `resolve_safe_receive_dir` on non-existent outside path alone NEVER creates it either!
        let _ = resolve_safe_receive_dir(&outside_abs, None);
        assert!(
            !outside_abs.exists(),
            "resolve_safe_receive_dir must NEVER create directories as a side effect"
        );

        // 5. `ensure_safe_receive_dir` rejects traversal/absolute BEFORE calling create_dir_all!
        assert!(ensure_safe_receive_dir(&root, Some("../../escape")).is_err());
        assert!(!root.exists());
        assert!(ensure_safe_receive_dir(&root, Some(&outside_str)).is_err());
        assert!(!root.exists());
        assert!(!outside_abs.exists());

        // 6. Valid inside-root absolute path passes containment check without side effects,
        //    and valid `ensure_safe_receive_dir` creates ONLY inside `root`.
        let inside_abs = root.join("sub").join("nested");
        let validated_inside =
            resolve_safe_receive_path_within(&root, &inside_abs).expect("inside abs path valid");
        assert!(!root.exists(), "validation alone must remain side-effect-free");
        assert!(validated_inside.ends_with(Path::new("sub").join("nested")));

        let created = ensure_safe_receive_dir(&root, Some("sub/nested")).expect("create inside root");
        assert!(created.exists());
        assert!(created.starts_with(fs::canonicalize(&root).expect("canonical root")));
        assert!(!outside_abs.exists());

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn resolve_safe_receive_dir_blocks_traversal_absolute_and_drive_escapes() {
        let root = temp_root("safe-dir");
        let canonical_root = fs::canonicalize(&root).expect("canonical root");

        // Root & normal nested subdir succeed and remain strictly inside root.
        let base = resolve_safe_receive_dir(&root, None).expect("resolve root");
        assert_eq!(base, canonical_root);

        let nested =
            resolve_safe_receive_dir(&root, Some("2026/docs/report.pdf")).expect("resolve nested");
        assert!(nested.starts_with(&canonical_root));
        assert!(nested.ends_with(Path::new("2026").join("docs").join("report.pdf")));

        // Traversal & absolute / drive-prefix escapes must ALL be rejected.
        for bad in [
            "..",
            "../secret.txt",
            "../../etc/passwd",
            "a/../../outside.txt",
            "a\\..\\..\\outside.txt",
            "/etc/passwd",
            "\\Windows\\System32",
            "C:\\Windows\\System32",
            "C:relative.txt",
            "\\\\server\\share\\file",
            "good\0bad",
        ] {
            assert!(
                resolve_safe_receive_dir(&root, Some(bad)).is_err(),
                "expected traversal rejection for `{bad}`"
            );
        }

        // Root containing `..` itself must also be rejected.
        assert!(resolve_safe_receive_dir(&root.join(".."), None).is_err());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn build_send_float_transfer_requests_tags_host_send_float_and_rejects_bad_remote_dir() {
        let reqs = build_send_float_transfer_requests(
            vec!["C:/Users/demo/notes.txt".to_string()],
            "Incoming/Today",
        )
        .expect("build requests");
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].source_kind, TransferSourceKind::HostSendFloat);
        assert_eq!(reqs[0].direction, TransferDirection::Upload);
        assert_eq!(reqs[0].remote_dir, "Incoming/Today");

        assert!(build_send_float_transfer_requests(vec![], "Downloads").is_err());
        assert!(build_send_float_transfer_requests(
            vec!["C:/Users/demo/notes.txt".to_string()],
            "../../etc"
        )
        .is_err());
    }

    #[test]
    fn desktop_transfer_event_serializes_expected_fields() {
        let item = TransferItem {
            transfer_id: Uuid::new_v4(),
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::HostSendFloat,
            file_name: "demo.pdf".to_string(),
            local_path: "/tmp/demo.pdf".to_string(),
            remote_path: "Downloads/demo.pdf".to_string(),
            total_bytes: 512,
            transferred_bytes: 0,
            sha256: None,
            state: linkpulse_proto::TransferState::Pending,
            conflict_policy: ConflictPolicy::Rename,
            error: None,
        };
        let event = DesktopTransferEvent::new("enqueued", item.clone(), "已加入传输队列");
        let val = serde_json::to_value(&event).expect("serialize event");
        assert_eq!(val["kind"], "enqueued");
        assert_eq!(val["item"]["source_kind"], "host_send_float");
        assert_eq!(val["message"], "已加入传输队列");
        assert!(val["timestamp"].as_str().is_some());
    }

    #[test]
    fn send_float_activated_assist_session_enforces_expiry_directional_upload_and_account_change() {
        let ctrl = SendFloatController::new(true);
        let sid_upload = Uuid::new_v4();
        let sid_no_upload = Uuid::new_v4();
        let future_exp = Utc::now() + chrono::Duration::minutes(10);
        let past_exp = Utc::now() - chrono::Duration::seconds(5);

        // 1. Expired activation is rejected fail-closed.
        ctrl.sync_activated_assist_session(sid_upload, "ctrl-1", true, past_exp, None);
        assert!(!ctrl.gate_state().active_hosted_session);
        assert!(ctrl.set_visible(true, None).is_err());

        // 2. Valid activation with directional file_upload=true enables overlay for that exact session+peer.
        ctrl.sync_activated_assist_session(sid_upload, "ctrl-1", true, future_exp, None);
        assert_eq!(ctrl.set_visible(true, None).expect("show activated overlay"), true);
        assert!(ctrl.authorize_drop_for_session_and_peer(sid_upload, "ctrl-1").is_ok());

        // 3. Another unrelated session WITHOUT file_upload MUST NOT clobber sid_upload's active overlay.
        ctrl.sync_activated_assist_session(sid_no_upload, "ctrl-2", false, future_exp, None);
        assert!(ctrl.is_visible());
        assert_eq!(ctrl.gate_state().session_id, Some(sid_upload));

        // 4. Updating the SAME sid_upload to file_upload=false immediately tears down the overlay.
        ctrl.sync_activated_assist_session(sid_upload, "ctrl-1", false, future_exp, None);
        assert!(!ctrl.is_visible());
        assert!(ctrl.set_visible(true, None).is_err());

        // 5. Re-activating and then triggering account identity change immediately tears down overlay (N06).
        ctrl.sync_activated_assist_session(sid_upload, "ctrl-1", true, future_exp, None);
        assert_eq!(ctrl.set_visible(true, None).expect("re-show"), true);
        ctrl.on_account_identity_changed(None);
        assert!(!ctrl.is_visible());
        assert!(!ctrl.gate_state().active_hosted_session);
        assert!(ctrl.set_visible(true, None).is_err());

        // 6. Expiry enforced directly inside evaluate_gate / set_visible / authorize_drop.
        let near_exp = Utc::now() + chrono::Duration::milliseconds(40);
        ctrl.sync_activated_assist_session(sid_upload, "ctrl-1", true, near_exp, None);
        std::thread::sleep(std::time::Duration::from_millis(60));
        assert!(ctrl.evaluate_gate().is_err());
        assert!(ctrl.set_visible(true, None).is_err());
        assert!(ctrl.authorize_drop_for_session_and_peer(sid_upload, "ctrl-1").is_err());
    }
}
