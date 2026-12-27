//! Mobile ordinary-user host tools bridge (clipboard, file transfer, remote terminal).
//!
//! All tools enforce strict parameter validation, least-privilege session permissions,
//! and ordinary-user isolation:
//! - Clipboard text enforces a 1 MiB ceiling (`DEFAULT_MAX_TEXT_BYTES`) and anti-loop hashing.
//! - File transfer reuses `linkpulse_core::business::file_transfer::TransferManager` (`TransferSink`).
//! - Remote terminal tracks remote PTY sessions without ever spawning a local host shell on mobile.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use linkpulse_core::business::clipboard::{
    compute_text_sha256, AntiLoopGuard, DEFAULT_MAX_TEXT_BYTES,
};
use linkpulse_core::business::file_transfer::{TransferConfig, TransferManager};
use linkpulse_core::business::terminal::{
    DEFAULT_MAX_TERMINALS_PER_SESSION, MAX_INPUT_BYTES, MAX_TERMINAL_COLS, MAX_TERMINAL_ROWS,
    MIN_TERMINAL_COLS, MIN_TERMINAL_ROWS,
};
use linkpulse_core::foundation::{FoundationError, TransferSink};
use linkpulse_proto::{
    ConflictPolicy, SessionPermission, TransferDirection, TransferItem, TransferRequest,
    TransferSourceKind,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::abi::LpFfiStatus;

/// Active session authorization snapshot passed to tool operations (detached from state locks).
#[derive(Debug, Clone)]
pub(crate) struct ActiveSessionAuthSnapshot {
    pub target_device_id: String,
    pub view_only: bool,
    pub effective_permissions: SessionPermission,
}

/// Receipt emitted after a successful clipboard text sync push.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ClipboardSyncReceipt {
    pub seq: u64,
    pub sha256: String,
    pub byte_len: usize,
    pub deduplicated: bool,
}

/// Input JSON DTO for `lp_ffi_file_transfer_enqueue_json`.
///
/// Field-for-field compatible with `linkpulse_proto::TransferRequest`, while allowing mobile
/// callers to omit `transfer_id` (auto-generated UUID v4) or `remote_dir` (defaults to `""`).
#[derive(Debug, Clone, Deserialize)]
struct TransferRequestInput {
    #[serde(default = "Uuid::new_v4")]
    transfer_id: Uuid,
    direction: TransferDirection,
    #[serde(default)]
    source_kind: TransferSourceKind,
    local_path: String,
    #[serde(default)]
    remote_dir: String,
    #[serde(default)]
    conflict_policy: ConflictPolicy,
}

/// Input JSON DTO for `lp_ffi_terminal_open_json` (aligned with desktop `TerminalOpenRequestDto`).
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct TerminalOpenRequest {
    pub target_device_id: String,
    pub cols: u16,
    pub rows: u16,
    #[serde(default)]
    pub shell: Option<String>,
    #[serde(default)]
    pub cwd: Option<String>,
}

/// Output JSON DTO for `lp_ffi_terminal_open_json` (aligned with desktop `TerminalSessionInfoDto`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct TerminalSessionInfo {
    pub terminal_id: String,
    pub target_device_id: String,
    pub shell: String,
    pub pid: Option<u32>,
    pub cols: u16,
    pub rows: u16,
}

#[derive(Debug, Clone)]
struct ManagedTerminal {
    terminal_id: Uuid,
    target_device_id: String,
    shell: String,
    cols: u16,
    rows: u16,
    bytes_written: u64,
    write_ops: u64,
}

impl ManagedTerminal {
    fn to_info(&self) -> TerminalSessionInfo {
        TerminalSessionInfo {
            terminal_id: self.terminal_id.to_string(),
            target_device_id: self.target_device_id.clone(),
            shell: self.shell.clone(),
            pid: None,
            cols: self.cols,
            rows: self.rows,
        }
    }
}

#[derive(Debug)]
struct ClipboardBridgeState {
    outbound_seq: u64,
    guard: AntiLoopGuard,
}

/// Mobile controller tool bridge owning `TransferManager`, clipboard anti-loop state,
/// and tracked remote terminal sessions.
pub(crate) struct MobileToolsBridge {
    transfer_manager: Arc<TransferManager>,
    clipboard: Mutex<ClipboardBridgeState>,
    terminals: Mutex<HashMap<Uuid, ManagedTerminal>>,
}

impl MobileToolsBridge {
    pub(crate) fn new(transfer_root: std::path::PathBuf, local_device_id: String) -> Self {
        let transfer_manager = Arc::new(TransferManager::new(TransferConfig::with_root(
            transfer_root,
        )));
        Self {
            transfer_manager,
            clipboard: Mutex::new(ClipboardBridgeState {
                outbound_seq: 0,
                guard: AntiLoopGuard::new(local_device_id),
            }),
            terminals: Mutex::new(HashMap::new()),
        }
    }

    /// Validates and records a clipboard UTF-8 text push (1 MiB cap + active session permission).
    pub(crate) fn clipboard_sync_text(
        &self,
        target_device_id: &str,
        text: &str,
        active_session: Option<&ActiveSessionAuthSnapshot>,
    ) -> Result<ClipboardSyncReceipt, LpFfiStatus> {
        let target = target_device_id.trim();
        if target.is_empty() || has_forbidden_control_chars(target) {
            return Err(LpFfiStatus::ErrInvalidArg);
        }
        if text.len() > DEFAULT_MAX_TEXT_BYTES {
            return Err(LpFfiStatus::ErrInvalidArg);
        }

        let session = active_session.ok_or(LpFfiStatus::ErrNotConnected)?;
        if session.target_device_id != target {
            return Err(LpFfiStatus::ErrNotConnected);
        }
        if session.view_only || !session.effective_permissions.tools.clipboard_write {
            return Err(LpFfiStatus::ErrUnauthorized);
        }

        let sha256 = compute_text_sha256(text);
        let mut state = self.clipboard.lock().unwrap_or_else(|e| e.into_inner());
        let should_push = state.guard.should_push_outbound(&sha256);
        let seq = if should_push {
            state.outbound_seq = state.outbound_seq.saturating_add(1);
            state.guard.record_outbound(sha256.clone());
            state.outbound_seq
        } else {
            state.outbound_seq
        };

        Ok(ClipboardSyncReceipt {
            seq,
            sha256,
            byte_len: text.len(),
            deduplicated: !should_push,
        })
    }

    /// Parses a `TransferRequest` JSON, enforces active session tool permissions if connected,
    /// and enqueues into the shared `linkpulse_core::business::file_transfer::TransferManager`.
    pub(crate) fn enqueue_file_transfer<F>(
        &self,
        transfer_request_json: &str,
        active_session: Option<&ActiveSessionAuthSnapshot>,
        run_async: F,
    ) -> Result<TransferItem, LpFfiStatus>
    where
        F: FnOnce(
            Arc<TransferManager>,
            TransferRequest,
        ) -> Result<TransferItem, FoundationError>,
    {
        let input: TransferRequestInput =
            serde_json::from_str(transfer_request_json).map_err(|_| LpFfiStatus::ErrInvalidArg)?;

        if input.local_path.trim().is_empty()
            || input.local_path.contains('\0')
            || input.remote_dir.contains('\0')
        {
            return Err(LpFfiStatus::ErrInvalidArg);
        }

        if let Some(session) = active_session {
            let allowed = match input.direction {
                TransferDirection::Upload => {
                    !session.view_only && session.effective_permissions.tools.file_upload
                }
                TransferDirection::Download => session.effective_permissions.tools.file_download,
            };
            if !allowed {
                return Err(LpFfiStatus::ErrUnauthorized);
            }
        }

        let req = TransferRequest {
            transfer_id: input.transfer_id,
            direction: input.direction,
            source_kind: input.source_kind,
            local_path: input.local_path,
            remote_dir: input.remote_dir,
            conflict_policy: input.conflict_policy,
        };

        run_async(Arc::clone(&self.transfer_manager), req).map_err(map_foundation_error)
    }

    /// Opens a tracked remote controller terminal session after strict validation & permission checks.
    pub(crate) fn terminal_open(
        &self,
        open_request_json: &str,
        active_session: Option<&ActiveSessionAuthSnapshot>,
    ) -> Result<TerminalSessionInfo, LpFfiStatus> {
        let req: TerminalOpenRequest =
            serde_json::from_str(open_request_json).map_err(|_| LpFfiStatus::ErrInvalidArg)?;
        validate_terminal_open_request(&req)?;

        let target = req.target_device_id.trim();
        let session = active_session.ok_or(LpFfiStatus::ErrNotConnected)?;
        if session.target_device_id != target {
            return Err(LpFfiStatus::ErrNotConnected);
        }
        if session.view_only || !session.effective_permissions.tools.terminal {
            return Err(LpFfiStatus::ErrUnauthorized);
        }

        let shell_label = req
            .shell
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("remote-default")
            .to_string();

        let mut terminals = self.terminals.lock().unwrap_or_else(|e| e.into_inner());
        if terminals.len() >= DEFAULT_MAX_TERMINALS_PER_SESSION {
            return Err(LpFfiStatus::ErrInvalidArg);
        }

        let terminal_id = Uuid::new_v4();
        let managed = ManagedTerminal {
            terminal_id,
            target_device_id: target.to_string(),
            shell: shell_label,
            cols: req.cols,
            rows: req.rows,
            bytes_written: 0,
            write_ops: 0,
        };
        let info = managed.to_info();
        terminals.insert(terminal_id, managed);
        Ok(info)
    }

    /// Validates Base64 payload, checks permissions, and records outbound terminal input bytes.
    pub(crate) fn terminal_write_b64(
        &self,
        terminal_id_str: &str,
        data_b64: &str,
        active_session: Option<&ActiveSessionAuthSnapshot>,
    ) -> Result<usize, LpFfiStatus> {
        let terminal_id =
            Uuid::parse_str(terminal_id_str.trim()).map_err(|_| LpFfiStatus::ErrInvalidArg)?;
        let decoded = decode_base64_strict(data_b64).map_err(|_| LpFfiStatus::ErrInvalidArg)?;
        if decoded.len() > MAX_INPUT_BYTES {
            return Err(LpFfiStatus::ErrInvalidArg);
        }

        let mut terminals = self.terminals.lock().unwrap_or_else(|e| e.into_inner());
        let term = terminals
            .get_mut(&terminal_id)
            .ok_or(LpFfiStatus::ErrNotConnected)?;

        let session = active_session.ok_or(LpFfiStatus::ErrNotConnected)?;
        if session.target_device_id != term.target_device_id {
            return Err(LpFfiStatus::ErrNotConnected);
        }
        if session.view_only || !session.effective_permissions.tools.terminal {
            return Err(LpFfiStatus::ErrUnauthorized);
        }

        term.bytes_written = term.bytes_written.saturating_add(decoded.len() as u64);
        term.write_ops = term.write_ops.saturating_add(1);
        Ok(decoded.len())
    }

    /// Validates terminal geometry bounds, checks permissions, and updates terminal dimensions.
    pub(crate) fn terminal_resize(
        &self,
        terminal_id_str: &str,
        cols: u16,
        rows: u16,
        active_session: Option<&ActiveSessionAuthSnapshot>,
    ) -> Result<(), LpFfiStatus> {
        let terminal_id =
            Uuid::parse_str(terminal_id_str.trim()).map_err(|_| LpFfiStatus::ErrInvalidArg)?;
        if !(MIN_TERMINAL_COLS..=MAX_TERMINAL_COLS).contains(&cols)
            || !(MIN_TERMINAL_ROWS..=MAX_TERMINAL_ROWS).contains(&rows)
        {
            return Err(LpFfiStatus::ErrInvalidArg);
        }

        let mut terminals = self.terminals.lock().unwrap_or_else(|e| e.into_inner());
        let term = terminals
            .get_mut(&terminal_id)
            .ok_or(LpFfiStatus::ErrNotConnected)?;

        let session = active_session.ok_or(LpFfiStatus::ErrNotConnected)?;
        if session.target_device_id != term.target_device_id {
            return Err(LpFfiStatus::ErrNotConnected);
        }
        if session.view_only || !session.effective_permissions.tools.terminal {
            return Err(LpFfiStatus::ErrUnauthorized);
        }

        term.cols = cols;
        term.rows = rows;
        Ok(())
    }

    /// Closes a single tracked terminal session.
    pub(crate) fn terminal_close(
        &self,
        terminal_id_str: &str,
    ) -> Result<TerminalSessionInfo, LpFfiStatus> {
        let terminal_id =
            Uuid::parse_str(terminal_id_str.trim()).map_err(|_| LpFfiStatus::ErrInvalidArg)?;
        let mut terminals = self.terminals.lock().unwrap_or_else(|e| e.into_inner());
        let removed = terminals
            .remove(&terminal_id)
            .ok_or(LpFfiStatus::ErrNotConnected)?;
        Ok(removed.to_info())
    }

    /// Closes all tracked terminals targeting a revoked host device.
    pub(crate) fn close_terminals_for_device(&self, device_id: &str) -> Vec<TerminalSessionInfo> {
        let mut terminals = self.terminals.lock().unwrap_or_else(|e| e.into_inner());
        let ids: Vec<Uuid> = terminals
            .iter()
            .filter(|(_, t)| t.target_device_id == device_id)
            .map(|(id, _)| *id)
            .collect();
        let mut closed = Vec::with_capacity(ids.len());
        for id in ids {
            if let Some(removed) = terminals.remove(&id) {
                closed.push(removed.to_info());
            }
        }
        closed
    }

    /// Clears all tracked terminal sessions during client teardown.
    pub(crate) fn close_all_terminals(&self) {
        let mut terminals = self.terminals.lock().unwrap_or_else(|e| e.into_inner());
        terminals.clear();
    }
}

/// Executes `TransferSink::enqueue` on `TransferManager` inside an async context.
pub(crate) async fn enqueue_on_manager(
    manager: Arc<TransferManager>,
    req: TransferRequest,
) -> Result<TransferItem, FoundationError> {
    manager.enqueue(req).await
}

fn validate_terminal_open_request(req: &TerminalOpenRequest) -> Result<(), LpFfiStatus> {
    let target = req.target_device_id.trim();
    if target.is_empty() || has_forbidden_control_chars(target) {
        return Err(LpFfiStatus::ErrInvalidArg);
    }
    if !(MIN_TERMINAL_COLS..=MAX_TERMINAL_COLS).contains(&req.cols)
        || !(MIN_TERMINAL_ROWS..=MAX_TERMINAL_ROWS).contains(&req.rows)
    {
        return Err(LpFfiStatus::ErrInvalidArg);
    }
    if let Some(ref shell) = req.shell {
        if has_forbidden_control_chars(shell)
            || shell.split(['/', '\\']).any(|seg| seg == "..")
        {
            return Err(LpFfiStatus::ErrInvalidArg);
        }
    }
    if let Some(ref cwd) = req.cwd {
        if has_forbidden_control_chars(cwd)
            || cwd.split(['/', '\\']).any(|seg| seg == "..")
        {
            return Err(LpFfiStatus::ErrInvalidArg);
        }
    }
    Ok(())
}

fn has_forbidden_control_chars(s: &str) -> bool {
    s.chars().any(|c| c == '\0' || c.is_control())
}

fn map_foundation_error(err: FoundationError) -> LpFfiStatus {
    match err {
        FoundationError::InvalidInput(_) => LpFfiStatus::ErrInvalidArg,
        FoundationError::Unauthorized(_) | FoundationError::Revoked(_) => {
            LpFfiStatus::ErrUnauthorized
        }
        FoundationError::Unsupported(_) => LpFfiStatus::ErrUnsupported,
        FoundationError::Transport(_) => LpFfiStatus::ErrNotConnected,
        FoundationError::Protocol(_) | FoundationError::Io(_) | FoundationError::Internal(_) => {
            LpFfiStatus::ErrInternal
        }
    }
}

fn b64_decode_val(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Strict RFC 4648 Base64 decoder (rejects invalid alphabet characters, non-4-aligned lengths,
/// malformed padding, and non-zero trailing pad bits).
pub(crate) fn decode_base64_strict(input: &str) -> Result<Vec<u8>, ()> {
    let clean: Vec<u8> = input
        .bytes()
        .filter(|b| !matches!(b, b'\r' | b'\n' | b' ' | b'\t'))
        .collect();
    if clean.is_empty() {
        return Ok(Vec::new());
    }
    if clean.len() % 4 != 0 {
        return Err(());
    }

    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for (idx, chunk) in clean.chunks_exact(4).enumerate() {
        let is_last = (idx + 1) * 4 == clean.len();
        let a = b64_decode_val(chunk[0]).ok_or(())?;
        let b = b64_decode_val(chunk[1]).ok_or(())?;
        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' {
                return Err(());
            }
            if (b & 0x0F) != 0 {
                return Err(());
            }
            out.push((a << 2) | (b >> 4));
        } else {
            let c = b64_decode_val(chunk[2]).ok_or(())?;
            if chunk[3] == b'=' {
                if !is_last {
                    return Err(());
                }
                if (c & 0x03) != 0 {
                    return Err(());
                }
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
            } else {
                let d = b64_decode_val(chunk[3]).ok_or(())?;
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
                out.push((c << 6) | d);
            }
        }
    }
    Ok(out)
}
