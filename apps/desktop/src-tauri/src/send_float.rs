//! Host-side tray send-float overlay lifecycle, safe receive directory resolution,
//! and desktop transfer event notification (`linkpulse://transfer-event`).
//!
//! Security & UX invariants:
//! - The lightweight borderless always-on-top `"send-float"` overlay window is ONLY created and
//!   shown when ALL of the following hold:
//!   1. An active incoming hosted session exists (`active_hosted_session == true`),
//!   2. File transfer permission is granted for that hosted session (`file_permission_granted == true`),
//!   3. User preference `drag_drop_float_enabled == true`,
//!   4. The session has not been revoked (`revoked == false`).
//! - Whenever the hosted session ends, file permission is removed, the preference is turned off,
//!   or the session is revoked, the overlay window is immediately hidden & destroyed.
//! - `resolve_safe_receive_dir` strictly blocks `..` traversal, absolute escapes, Windows drive
//!   prefix / UNC injection, NUL bytes, and symlink escapes outside the configured ordinary-user root.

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
pub const TRANSFER_EVENT_NAME: &str = "linkpulse://transfer-event";

/// Real-time gate state controlling whether the host-side send-float overlay may be displayed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SendFloatGateState {
    pub(crate) active_hosted_session: bool,
    pub(crate) active_peer_id: Option<String>,
    pub(crate) file_permission_granted: bool,
    pub(crate) drag_drop_float_enabled: bool,
    pub(crate) revoked: bool,
}

impl Default for SendFloatGateState {
    fn default() -> Self {
        Self {
            active_hosted_session: false,
            active_peer_id: None,
            file_permission_granted: false,
            drag_drop_float_enabled: true,
            revoked: false,
        }
    }
}

/// Pure fail-closed gate evaluator for displaying the host send-float overlay.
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
    if !state.file_permission_granted {
        return Err("当前被控会话未开启文件传输权限，已禁用被控端发送浮窗".to_string());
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
        evaluate_send_float_gate(&guard.gate)
    }

    /// Updates the live hosted session gate and automatically destroys the overlay when
    /// the session ends, file permission is dropped, or the session is revoked.
    pub(crate) fn sync_host_session(
        &self,
        active_hosted_session: bool,
        active_peer_id: Option<String>,
        file_permission_granted: bool,
        revoked: bool,
        app_handle: Option<&AppHandle>,
    ) -> bool {
        let should_destroy = {
            let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
            guard.gate.active_hosted_session = active_hosted_session;
            guard.gate.active_peer_id = if active_hosted_session {
                active_peer_id
            } else {
                None
            };
            guard.gate.file_permission_granted = file_permission_granted;
            guard.gate.revoked = revoked;

            let gate_ok = evaluate_send_float_gate(&guard.gate).is_ok();
            if !gate_ok {
                guard.visible = false;
                true
            } else {
                false
            }
        };

        if should_destroy {
            if let Some(app) = app_handle {
                destroy_send_float_window(app);
            }
        }
        self.is_visible()
    }

    /// Updates the `drag_drop_float_enabled` preference live; disabling immediately tears down the overlay.
    pub(crate) fn sync_drag_drop_enabled(
        &self,
        enabled: bool,
        app_handle: Option<&AppHandle>,
    ) -> bool {
        let should_destroy = {
            let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
            guard.gate.drag_drop_float_enabled = enabled;
            if !enabled {
                guard.visible = false;
                true
            } else {
                false
            }
        };

        if should_destroy {
            if let Some(app) = app_handle {
                destroy_send_float_window(app);
            }
        }
        self.is_visible()
    }

    /// Immediately marks the hosted session as ended/revoked and destroys any open overlay window.
    pub(crate) fn on_session_ended_or_revoked(
        &self,
        revoked: bool,
        app_handle: Option<&AppHandle>,
    ) {
        self.sync_host_session(false, None, false, revoked, app_handle);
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
            if let Err(reason) = evaluate_send_float_gate(&guard.gate) {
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
        if let Err(reason) = evaluate_send_float_gate(&guard.gate) {
            guard.visible = false;
            drop(guard);
            if let Some(app) = app_handle {
                destroy_send_float_window(app);
            }
            return Err(reason);
        }
        guard.visible = true;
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
        WebviewUrl::App("index.html?window=send-float".into()),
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
    }
    if candidate.is_absolute() {
        Ok(candidate)
    } else {
        Ok(fallback_base.join(candidate))
    }
}

/// Resolves and strictly confines a target path inside `configured_root` to prevent
/// directory traversal (`..`), absolute/drive escape, and symlink escape.
///
/// Creates `configured_root` if missing so canonical prefix verification always runs against a
/// concrete ordinary-user directory.
pub(crate) fn resolve_safe_receive_dir(
    configured_root: &Path,
    sub_rel: Option<&str>,
) -> Result<PathBuf, String> {
    for comp in configured_root.components() {
        if matches!(comp, Component::ParentDir) {
            return Err("拒绝路径穿越：接收根目录包含「..」".to_string());
        }
    }
    if configured_root.to_string_lossy().contains('\0') {
        return Err("接收根目录包含非法空字符".to_string());
    }

    fs::create_dir_all(configured_root)
        .map_err(|err| format!("创建安全接收目录失败 ({}): {err}", configured_root.display()))?;
    let canonical_root = fs::canonicalize(configured_root)
        .map_err(|err| format!("规范化安全接收目录失败 ({}): {err}", configured_root.display()))?;

    let rel_clean = match sub_rel {
        Some(raw) if !raw.trim().is_empty() => validate_safe_relative_subpath(raw)?,
        _ => return Ok(canonical_root),
    };

    // Walk component-by-component so existing symlinks cannot escape `canonical_root`.
    let mut current = canonical_root.clone();
    for comp in rel_clean.components() {
        match comp {
            Component::Normal(part) => {
                let next = current.join(part);
                if next.exists() || fs::symlink_metadata(&next).is_ok() {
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
                } else {
                    current = next;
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

        // No active hosted session -> denied.
        assert!(ctrl.set_visible(true, None).is_err());
        assert!(!ctrl.is_visible());

        // Active hosted session WITHOUT file permission -> denied.
        ctrl.sync_host_session(true, Some("peer-1".to_string()), false, false, None);
        assert!(ctrl.set_visible(true, None).is_err());
        assert!(!ctrl.is_visible());

        // Active hosted session + file permission + pref enabled -> allowed.
        ctrl.sync_host_session(true, Some("peer-1".to_string()), true, false, None);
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
        ctrl.sync_host_session(true, Some("peer-2".to_string()), true, false, None);
        assert_eq!(ctrl.set_visible(true, None).expect("show peer-2"), true);
        ctrl.on_session_ended_or_revoked(false, None);
        assert!(!ctrl.is_visible());
        assert!(!ctrl.gate_state().active_hosted_session);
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
}
