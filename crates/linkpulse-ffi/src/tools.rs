//! Mobile ordinary-user host tools bridge (clipboard, file transfer, remote terminal).
//!
//! Security & architectural invariants (Wave 4 — C18, I20):
//! - Every tool call is bound STRICTLY to the active authenticated `:48191` TLS 1.3 + HTTP/2
//!   `BusClient` logical stream (`Clipboard`, `Terminal`, `Transfer`) and NEVER fabricates local
//!   receipts or counters when disconnected or unauthorized.
//! - Every tool resource (clipboard stream/anti-loop state, terminal streams/PTY handles, and
//!   file transfer manager state) is keyed strictly by `session_id` and immediately cancelled and
//!   destroyed when `stop_session`, session replacement, `revoke_host`, or client teardown runs.
//! - Enforces host-negotiated `effective_permissions.tools` and ordinary-user safety limits
//!   (1 MiB clipboard text cap, 64 KiB terminal write cap, strict Base64, path-traversal guards).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use linkpulse_core::business::clipboard::{
    compute_text_sha256, AntiLoopGuard, LoopDecision, DEFAULT_MAX_TEXT_BYTES,
};
use linkpulse_core::business::file_transfer::{
    normalize_relative_wire_path, TransferConfig, TransferManager,
};
use linkpulse_core::business::terminal::{
    DEFAULT_MAX_TERMINALS_PER_SESSION, MAX_INPUT_BYTES, MAX_TERMINAL_COLS, MAX_TERMINAL_ROWS,
    MIN_TERMINAL_COLS, MIN_TERMINAL_ROWS,
};
use linkpulse_core::foundation::{BusClient, BusStream, FoundationError};
use linkpulse_proto::{
    BusFrame, BusStreamKind, ClipboardMessage, ConflictPolicy, SessionPermission, TerminalMessage,
    TransferDirection, TransferItem, TransferRequest, TransferSourceKind,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::abi::LpFfiStatus;
use crate::client::{CallbackRegistry, MobileLifecycleTracker};

const CLIPBOARD_ACK_TIMEOUT: Duration = Duration::from_secs(5);
const TERMINAL_OPEN_TIMEOUT: Duration = Duration::from_secs(10);
const STREAM_SEND_TIMEOUT: Duration = Duration::from_secs(5);
const CLIPBOARD_CMD_CAPACITY: usize = 32;
const MAX_PENDING_CLIPBOARD_PUSHES: usize = 64;

/// Detached active session context passed into tool operations (never holds client state locks).
#[derive(Clone)]
pub(crate) struct ActiveSessionContext {
    pub session_id: Uuid,
    pub attempt_id: Uuid,
    pub target_device_id: String,
    pub view_only: bool,
    pub effective_permissions: SessionPermission,
    pub bus_client: Arc<BusClient>,
    pub cancel_rx: watch::Receiver<bool>,
    pub tracker: Arc<MobileLifecycleTracker>,
    pub callbacks: Arc<CallbackRegistry>,
}

impl ActiveSessionContext {
    pub(crate) fn is_cancelled(&self) -> bool {
        *self.cancel_rx.borrow()
    }
}

/// Receipt emitted ONLY after a real `:48191` `Clipboard` stream `TextUpdate` + host `Ack` roundtrip.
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
/// callers to omit `transfer_id` (auto-generated UUID v4), `remote_dir` (defaults to `""`),
/// or specify `remote_file_name` for downloads.
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct TransferRequestInput {
    #[serde(default = "Uuid::new_v4")]
    pub transfer_id: Uuid,
    pub direction: TransferDirection,
    #[serde(default)]
    pub source_kind: TransferSourceKind,
    pub local_path: String,
    #[serde(default)]
    pub remote_dir: String,
    #[serde(default)]
    pub remote_file_name: Option<String>,
    #[serde(default)]
    pub conflict_policy: ConflictPolicy,
}

/// Input JSON DTO for `lp_ffi_terminal_open_json` (compatible with both Android & iOS DTOs).
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct TerminalOpenRequest {
    #[serde(default)]
    pub target_device_id: Option<String>,
    #[serde(default)]
    pub terminal_id: Option<Uuid>,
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
    session_id: Uuid,
    terminal_id: Uuid,
    target_device_id: String,
    shell: String,
    pid: Option<u32>,
    cols: u16,
    rows: u16,
}

impl ManagedTerminal {
    fn to_info(&self) -> TerminalSessionInfo {
        TerminalSessionInfo {
            terminal_id: self.terminal_id.to_string(),
            target_device_id: self.target_device_id.clone(),
            shell: self.shell.clone(),
            pid: self.pid,
            cols: self.cols,
            rows: self.rows,
        }
    }
}

struct PendingTerminalOpen {
    cols: u16,
    rows: u16,
    reply: oneshot::Sender<Result<TerminalSessionInfo, LpFfiStatus>>,
}

struct TerminalSessionHandle {
    session_id: Uuid,
    stream_tx: mpsc::Sender<BusFrame>,
    pending_opens: Arc<Mutex<HashMap<Uuid, PendingTerminalOpen>>>,
    terminals: Arc<Mutex<HashMap<Uuid, ManagedTerminal>>>,
    closed: Arc<AtomicBool>,
    reader_task: Mutex<Option<JoinHandle<()>>>,
}

impl TerminalSessionHandle {
    fn spawn(session: &ActiveSessionContext, stream: BusStream) -> Arc<Self> {
        let (_kind, stream_tx, mut stream_rx) = stream.split();
        let pending_opens: Arc<Mutex<HashMap<Uuid, PendingTerminalOpen>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let terminals: Arc<Mutex<HashMap<Uuid, ManagedTerminal>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let closed = Arc::new(AtomicBool::new(false));

        let pending_ref = Arc::clone(&pending_opens);
        let terminals_ref = Arc::clone(&terminals);
        let closed_ref = Arc::clone(&closed);
        let callbacks = Arc::clone(&session.callbacks);
        let tracker = Arc::clone(&session.tracker);
        let session_id = session.session_id;
        let attempt_id = session.attempt_id;
        let target_device_id = session.target_device_id.clone();
        let mut cancel_rx = session.cancel_rx.clone();

        let task = tokio::spawn(async move {
            loop {
                let maybe_frame = tokio::select! {
                    biased;
                    _ = wait_watch_true(&mut cancel_rx) => None,
                    frame = stream_rx.recv() => frame,
                };

                let Some(frame) = maybe_frame else {
                    break;
                };

                let BusFrame::Terminal(msg) = frame else {
                    continue;
                };

                match msg {
                    TerminalMessage::Opened {
                        terminal_id,
                        shell,
                        pid,
                    } => {
                        let waiter = pending_ref
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&terminal_id);
                        if let Some(pending) = waiter {
                            let managed = ManagedTerminal {
                                session_id,
                                terminal_id,
                                target_device_id: target_device_id.clone(),
                                shell,
                                pid,
                                cols: pending.cols,
                                rows: pending.rows,
                            };
                            let info = managed.to_info();
                            terminals_ref
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .insert(terminal_id, managed);
                            let _ = pending.reply.send(Ok(info));
                        }
                    }
                    TerminalMessage::Output {
                        terminal_id,
                        data_b64,
                    } => {
                        let seq = tracker.next_seq();
                        let ev = json!({
                            "type": "terminal_output",
                            "attempt_id": attempt_id.to_string(),
                            "session_id": session_id.to_string(),
                            "seq": seq,
                            "terminal_id": terminal_id.to_string(),
                            "target_device_id": target_device_id,
                            "data_b64": data_b64
                        })
                        .to_string();
                        callbacks.emit_event_json(&ev);
                    }
                    TerminalMessage::Exited {
                        terminal_id,
                        exit_code,
                        reason,
                    } => {
                        let removed = terminals_ref
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&terminal_id);
                        if let Some(pending) = pending_ref
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&terminal_id)
                        {
                            let _ = pending.reply.send(Err(LpFfiStatus::ErrNotConnected));
                        }
                        if removed.is_some() {
                            let seq = tracker.next_seq();
                            let ev = json!({
                                "type": "terminal_exited",
                                "attempt_id": attempt_id.to_string(),
                                "session_id": session_id.to_string(),
                                "seq": seq,
                                "terminal_id": terminal_id.to_string(),
                                "target_device_id": target_device_id,
                                "exit_code": exit_code,
                                "reason": reason.unwrap_or_else(|| "exited".to_string())
                            })
                            .to_string();
                            callbacks.emit_event_json(&ev);
                        }
                    }
                    TerminalMessage::Error {
                        terminal_id,
                        message,
                    } => {
                        let waiter = pending_ref
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&terminal_id);
                        if let Some(pending) = waiter {
                            let _ = pending.reply.send(Err(map_terminal_error_message(&message)));
                        } else {
                            let seq = tracker.next_seq();
                            let ev = json!({
                                "type": "error",
                                "attempt_id": attempt_id.to_string(),
                                "session_id": session_id.to_string(),
                                "seq": seq,
                                "terminal_id": terminal_id.to_string(),
                                "target_device_id": target_device_id,
                                "message": message
                            })
                            .to_string();
                            callbacks.emit_event_json(&ev);
                        }
                    }
                    TerminalMessage::Open { .. }
                    | TerminalMessage::Input { .. }
                    | TerminalMessage::Resize { .. }
                    | TerminalMessage::Close { .. } => {}
                }
            }

            closed_ref.store(true, Ordering::Release);

            // Fail any remaining pending opens cleanly.
            let pending_list: Vec<PendingTerminalOpen> = {
                let mut guard = pending_ref.lock().unwrap_or_else(|e| e.into_inner());
                guard.drain().map(|(_, v)| v).collect()
            };
            for pending in pending_list {
                let _ = pending.reply.send(Err(LpFfiStatus::ErrNotConnected));
            }

            // Emit exit notifications for any terminals not already drained by teardown.
            let remaining: Vec<ManagedTerminal> = {
                let mut guard = terminals_ref.lock().unwrap_or_else(|e| e.into_inner());
                guard.drain().map(|(_, v)| v).collect()
            };
            for term in remaining {
                let seq = tracker.next_seq();
                let ev = json!({
                    "type": "terminal_exited",
                    "attempt_id": attempt_id.to_string(),
                    "session_id": session_id.to_string(),
                    "seq": seq,
                    "terminal_id": term.terminal_id.to_string(),
                    "target_device_id": term.target_device_id,
                    "reason": "stream_closed"
                })
                .to_string();
                callbacks.emit_event_json(&ev);
            }
        });

        Arc::new(Self {
            session_id: session.session_id,
            stream_tx,
            pending_opens,
            terminals,
            closed,
            reader_task: Mutex::new(Some(task)),
        })
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire) || self.stream_tx.is_closed()
    }

    fn drain_and_close(&self) -> Vec<TerminalSessionInfo> {
        self.closed.store(true, Ordering::Release);

        let pending_list: Vec<PendingTerminalOpen> = {
            let mut guard = self.pending_opens.lock().unwrap_or_else(|e| e.into_inner());
            guard.drain().map(|(_, v)| v).collect()
        };
        for pending in pending_list {
            let _ = pending.reply.send(Err(LpFfiStatus::ErrNotConnected));
        }

        let drained: Vec<ManagedTerminal> = {
            let mut guard = self.terminals.lock().unwrap_or_else(|e| e.into_inner());
            guard.drain().map(|(_, v)| v).collect()
        };

        let mut closed_infos = Vec::with_capacity(drained.len());
        for term in drained {
            debug_assert_eq!(term.session_id, self.session_id);
            let _ = self
                .stream_tx
                .try_send(BusFrame::Terminal(TerminalMessage::Close {
                    terminal_id: term.terminal_id,
                }));
            closed_infos.push(term.to_info());
        }

        if let Ok(mut task_guard) = self.reader_task.lock() {
            if let Some(handle) = task_guard.take() {
                handle.abort();
            }
        }

        closed_infos
    }
}

enum ClipboardCommand {
    PushText {
        seq: u64,
        text: String,
        reply: oneshot::Sender<Result<ClipboardSyncReceipt, LpFfiStatus>>,
    },
    CancelPending {
        seq: u64,
    },
}

struct PendingClipboardPush {
    sha256: String,
    byte_len: usize,
    sent_at: Instant,
    reply: oneshot::Sender<Result<ClipboardSyncReceipt, LpFfiStatus>>,
}

fn prune_pending_clipboard_pushes(
    pending: &mut HashMap<u64, PendingClipboardPush>,
    now: Instant,
    ack_timeout: Duration,
) {
    let stale_keys: Vec<u64> = pending
        .iter()
        .filter_map(|(&seq, push)| {
            if push.reply.is_closed() || now.saturating_duration_since(push.sent_at) >= ack_timeout {
                Some(seq)
            } else {
                None
            }
        })
        .collect();
    for seq in stale_keys {
        if let Some(push) = pending.remove(&seq) {
            if !push.reply.is_closed() {
                let _ = push.reply.send(Err(LpFfiStatus::ErrNotConnected));
            }
        }
    }
}

struct ClipboardSessionHandle {
    cmd_tx: mpsc::Sender<ClipboardCommand>,
    next_seq: AtomicU64,
    #[allow(dead_code)]
    pending_count: Arc<AtomicUsize>,
    closed: Arc<AtomicBool>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl ClipboardSessionHandle {
    fn spawn(
        local_device_id: String,
        session: &ActiveSessionContext,
        stream: BusStream,
    ) -> Arc<Self> {
        Self::spawn_with_timeout(local_device_id, session, stream, CLIPBOARD_ACK_TIMEOUT)
    }

    fn spawn_with_timeout(
        local_device_id: String,
        session: &ActiveSessionContext,
        mut stream: BusStream,
        ack_timeout: Duration,
    ) -> Arc<Self> {
        let (cmd_tx, mut cmd_rx) = mpsc::channel::<ClipboardCommand>(CLIPBOARD_CMD_CAPACITY);
        let closed = Arc::new(AtomicBool::new(false));
        let closed_ref = Arc::clone(&closed);
        let pending_count = Arc::new(AtomicUsize::new(0));
        let pending_count_ref = Arc::clone(&pending_count);
        let callbacks = Arc::clone(&session.callbacks);
        let tracker = Arc::clone(&session.tracker);
        let session_id = session.session_id;
        let attempt_id = session.attempt_id;
        let target_device_id = session.target_device_id.clone();
        let mut cancel_rx = session.cancel_rx.clone();

        let task = tokio::spawn(async move {
            let mut guard = AntiLoopGuard::new(local_device_id.clone());
            let mut pending: HashMap<u64, PendingClipboardPush> = HashMap::new();

            loop {
                tokio::select! {
                    biased;
                    _ = wait_watch_true(&mut cancel_rx) => break,
                    maybe_cmd = cmd_rx.recv() => {
                        let Some(cmd) = maybe_cmd else {
                            break;
                        };
                        match cmd {
                            ClipboardCommand::PushText { seq, text, reply } => {
                                let now = Instant::now();
                                prune_pending_clipboard_pushes(&mut pending, now, ack_timeout);
                                pending_count_ref.store(pending.len(), Ordering::Release);
                                if pending.len() >= MAX_PENDING_CLIPBOARD_PUSHES {
                                    let _ = reply.send(Err(LpFfiStatus::ErrInternal));
                                    continue;
                                }
                                let sha256 = compute_text_sha256(&text);
                                let byte_len = text.len();
                                let frame = BusFrame::Clipboard(ClipboardMessage::TextUpdate {
                                    origin_device_id: local_device_id.clone(),
                                    seq,
                                    sha256: sha256.clone(),
                                    text,
                                });
                                if stream.send(frame).await.is_err() {
                                    let _ = reply.send(Err(LpFfiStatus::ErrNotConnected));
                                    break;
                                }
                                pending.insert(
                                    seq,
                                    PendingClipboardPush {
                                        sha256,
                                        byte_len,
                                        sent_at: Instant::now(),
                                        reply,
                                    },
                                );
                                pending_count_ref.store(pending.len(), Ordering::Release);
                            }
                            ClipboardCommand::CancelPending { seq } => {
                                pending.remove(&seq);
                                prune_pending_clipboard_pushes(
                                    &mut pending,
                                    Instant::now(),
                                    ack_timeout,
                                );
                                pending_count_ref.store(pending.len(), Ordering::Release);
                            }
                        }
                    }
                    maybe_frame = stream.recv() => {
                        let Some(frame) = maybe_frame else {
                            break;
                        };
                        let BusFrame::Clipboard(msg) = frame else {
                            continue;
                        };
                        match msg {
                            ClipboardMessage::Ack { seq, accepted, reason } => {
                                if let Some(push) = pending.remove(&seq) {
                                    pending_count_ref.store(pending.len(), Ordering::Release);
                                    if accepted {
                                        guard.record_outbound(push.sha256.clone());
                                        let _ = push.reply.send(Ok(ClipboardSyncReceipt {
                                            seq,
                                            sha256: push.sha256,
                                            byte_len: push.byte_len,
                                            deduplicated: false,
                                        }));
                                    } else {
                                        let reason_text = reason.as_deref().unwrap_or("");
                                        if reason_text.contains("防回环去重") {
                                            guard.record_outbound(push.sha256.clone());
                                            let _ = push.reply.send(Ok(ClipboardSyncReceipt {
                                                seq,
                                                sha256: push.sha256,
                                                byte_len: push.byte_len,
                                                deduplicated: true,
                                            }));
                                        } else {
                                            let status = map_clipboard_ack_error(reason_text);
                                            let _ = push.reply.send(Err(status));
                                        }
                                    }
                                }
                            }
                            ClipboardMessage::TextUpdate {
                                origin_device_id,
                                seq,
                                sha256,
                                text,
                            } => {
                                let ack = if text.len() > DEFAULT_MAX_TEXT_BYTES {
                                    ClipboardMessage::Ack {
                                        seq,
                                        accepted: false,
                                        reason: Some("剪贴板文本超出 1 MiB 上限".to_string()),
                                    }
                                } else {
                                    let actual = compute_text_sha256(&text);
                                    if !actual.eq_ignore_ascii_case(&sha256) {
                                        ClipboardMessage::Ack {
                                            seq,
                                            accepted: false,
                                            reason: Some("剪贴板 SHA-256 校验失败".to_string()),
                                        }
                                    } else {
                                        match guard.check_inbound(&origin_device_id, seq, &actual) {
                                            LoopDecision::Allow => {
                                                guard.record_inbound(
                                                    origin_device_id.clone(),
                                                    seq,
                                                    actual.clone(),
                                                );
                                                let ev_seq = tracker.next_seq();
                                                let ev = json!({
                                                    "type": "clipboard_text",
                                                    "attempt_id": attempt_id.to_string(),
                                                    "session_id": session_id.to_string(),
                                                    "seq": ev_seq,
                                                    "target_device_id": target_device_id,
                                                    "origin_device_id": origin_device_id,
                                                    "sha256": actual,
                                                    "text": text
                                                })
                                                .to_string();
                                                callbacks.emit_event_json(&ev);
                                                ClipboardMessage::Ack {
                                                    seq,
                                                    accepted: true,
                                                    reason: None,
                                                }
                                            }
                                            _ => ClipboardMessage::Ack {
                                                seq,
                                                accepted: false,
                                                reason: Some("防回环去重".to_string()),
                                            },
                                        }
                                    }
                                };
                                if stream.send(BusFrame::Clipboard(ack)).await.is_err() {
                                    break;
                                }
                            }
                            ClipboardMessage::FileOffer { seq, .. } => {
                                let _ = stream
                                    .send(BusFrame::Clipboard(ClipboardMessage::Ack {
                                        seq,
                                        accepted: false,
                                        reason: Some(
                                            "移动端不支持剪贴板文件通告，请使用文件传输通道"
                                                .to_string(),
                                        ),
                                    }))
                                    .await;
                            }
                            ClipboardMessage::FileRequest { transfer_id, .. } => {
                                let _ = stream
                                    .send(BusFrame::Clipboard(ClipboardMessage::Ack {
                                        seq: ClipboardMessage::file_request_ack_seq(transfer_id),
                                        accepted: false,
                                        reason: Some("移动端仅支持主动文件传输".to_string()),
                                    }))
                                    .await;
                            }
                        }
                    }
                }
            }

            closed_ref.store(true, Ordering::Release);
            for (_, push) in pending.drain() {
                let _ = push.reply.send(Err(LpFfiStatus::ErrNotConnected));
            }
            pending_count_ref.store(0, Ordering::Release);
        });

        Arc::new(Self {
            cmd_tx,
            next_seq: AtomicU64::new(1),
            pending_count,
            closed,
            task: Mutex::new(Some(task)),
        })
    }

    fn next_outbound_seq(&self) -> u64 {
        self.next_seq.fetch_add(1, Ordering::Relaxed)
    }

    #[cfg(test)]
    fn pending_len(&self) -> usize {
        self.pending_count.load(Ordering::Acquire)
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire) || self.cmd_tx.is_closed()
    }

    fn close_now(&self) {
        self.closed.store(true, Ordering::Release);
        if let Ok(mut guard) = self.task.lock() {
            if let Some(handle) = guard.take() {
                handle.abort();
            }
        }
    }
}

/// Mobile controller tool bridge keying ALL clipboard streams, terminal streams/PTY handles,
/// and active `TransferManager` instances strictly by `session_id` (I20 + C18).
pub(crate) struct MobileToolsBridge {
    transfer_root: PathBuf,
    local_device_id: String,
    clipboard_sessions: Mutex<HashMap<Uuid, Arc<ClipboardSessionHandle>>>,
    terminal_sessions: Mutex<HashMap<Uuid, Arc<TerminalSessionHandle>>>,
    transfer_sessions: Mutex<HashMap<Uuid, Arc<TransferManager>>>,
}

impl MobileToolsBridge {
    pub(crate) fn new(transfer_root: PathBuf, local_device_id: String) -> Self {
        Self {
            transfer_root,
            local_device_id,
            clipboard_sessions: Mutex::new(HashMap::new()),
            terminal_sessions: Mutex::new(HashMap::new()),
            transfer_sessions: Mutex::new(HashMap::new()),
        }
    }

    /// Validates input args, enforces active authenticated session + `clipboard_write` permission,
    /// sends a real `ClipboardMessage::TextUpdate` over the session's `:48191` `Clipboard` stream,
    /// and awaits the host's real `ClipboardMessage::Ack`.
    pub(crate) async fn clipboard_sync_text(
        &self,
        target_device_id: &str,
        text: &str,
        session: Option<ActiveSessionContext>,
    ) -> Result<ClipboardSyncReceipt, LpFfiStatus> {
        let target = target_device_id.trim();
        if target.is_empty() || has_forbidden_control_chars(target) {
            return Err(LpFfiStatus::ErrInvalidArg);
        }
        if text.len() > DEFAULT_MAX_TEXT_BYTES {
            return Err(LpFfiStatus::ErrInvalidArg);
        }

        let session = session.ok_or(LpFfiStatus::ErrNotConnected)?;
        if session.is_cancelled() || session.target_device_id != target {
            return Err(LpFfiStatus::ErrNotConnected);
        }
        if session.view_only || !session.effective_permissions.tools.clipboard_write {
            return Err(LpFfiStatus::ErrUnauthorized);
        }

        let handle = self.get_or_open_clipboard_session(&session).await?;
        let seq = handle.next_outbound_seq();
        let (reply_tx, reply_rx) = oneshot::channel();
        if handle
            .cmd_tx
            .send(ClipboardCommand::PushText {
                seq,
                text: text.to_string(),
                reply: reply_tx,
            })
            .await
            .is_err()
        {
            self.evict_closed_clipboard(session.session_id, &handle);
            return Err(LpFfiStatus::ErrNotConnected);
        }

        let mut cancel_rx = session.cancel_rx.clone();
        let waited = tokio::select! {
            biased;
            _ = wait_watch_true(&mut cancel_rx) => {
                let _ = handle.cmd_tx.try_send(ClipboardCommand::CancelPending { seq });
                return Err(LpFfiStatus::ErrNotConnected);
            }
            res = tokio::time::timeout(CLIPBOARD_ACK_TIMEOUT, reply_rx) => res,
        };

        match waited {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => {
                self.evict_closed_clipboard(session.session_id, &handle);
                Err(LpFfiStatus::ErrNotConnected)
            }
            Err(_) => {
                let _ = handle.cmd_tx.try_send(ClipboardCommand::CancelPending { seq });
                Err(LpFfiStatus::ErrNotConnected)
            }
        }
    }

    async fn get_or_open_clipboard_session(
        &self,
        session: &ActiveSessionContext,
    ) -> Result<Arc<ClipboardSessionHandle>, LpFfiStatus> {
        {
            let guard = self
                .clipboard_sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = guard.get(&session.session_id) {
                if !existing.is_closed() {
                    return Ok(Arc::clone(existing));
                }
            }
        }

        let stream = session
            .bus_client
            .open_stream(BusStreamKind::Clipboard)
            .await
            .map_err(map_foundation_error)?;
        let created = ClipboardSessionHandle::spawn(self.local_device_id.clone(), session, stream);

        let mut guard = self
            .clipboard_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = guard.get(&session.session_id) {
            if !existing.is_closed() {
                created.close_now();
                return Ok(Arc::clone(existing));
            }
        }
        guard.insert(session.session_id, Arc::clone(&created));
        Ok(created)
    }

    fn evict_closed_clipboard(&self, session_id: Uuid, handle: &Arc<ClipboardSessionHandle>) {
        let mut guard = self
            .clipboard_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(current) = guard.get(&session_id) {
            if Arc::ptr_eq(current, handle) {
                guard.remove(&session_id);
            }
        }
    }

    /// Validates a `TransferRequest` JSON, strictly requires an active authenticated session and
    /// host-granted directional permission (`file_upload` / `file_download`), opens a real `:48191`
    /// `Transfer` bus stream, and executes the chunked SHA-256-verified transfer via the
    /// `session_id`-scoped `TransferManager`.
    pub(crate) async fn execute_file_transfer(
        &self,
        transfer_request_json: &str,
        session: Option<ActiveSessionContext>,
    ) -> Result<TransferItem, LpFfiStatus> {
        let input: TransferRequestInput =
            serde_json::from_str(transfer_request_json).map_err(|_| LpFfiStatus::ErrInvalidArg)?;

        if input.local_path.trim().is_empty()
            || input.local_path.contains('\0')
            || input.remote_dir.contains('\0')
        {
            return Err(LpFfiStatus::ErrInvalidArg);
        }
        // Pre-validate remote_dir traversal before opening any remote stream.
        normalize_relative_wire_path(&input.remote_dir).map_err(map_foundation_error)?;

        let session = session.ok_or(LpFfiStatus::ErrNotConnected)?;
        if session.is_cancelled() {
            return Err(LpFfiStatus::ErrNotConnected);
        }

        let allowed = match input.direction {
            TransferDirection::Upload => {
                !session.view_only && session.effective_permissions.tools.file_upload
            }
            TransferDirection::Download => session.effective_permissions.tools.file_download,
        };
        if !allowed {
            return Err(LpFfiStatus::ErrUnauthorized);
        }

        let manager = self.get_or_create_transfer_manager(session.session_id);

        let mut stream = session
            .bus_client
            .open_stream(BusStreamKind::Transfer)
            .await
            .map_err(map_foundation_error)?;

        let req = TransferRequest {
            transfer_id: input.transfer_id,
            direction: input.direction,
            source_kind: input.source_kind,
            local_path: input.local_path.clone(),
            remote_dir: input.remote_dir.clone(),
            conflict_policy: input.conflict_policy,
        };

        let mut cancel_rx = session.cancel_rx.clone();
        let result = match input.direction {
            TransferDirection::Upload => manager.upload_file(&mut stream, req, &mut cancel_rx).await,
            TransferDirection::Download => {
                let remote_file_name = input
                    .remote_file_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .or_else(|| {
                        Path::new(input.local_path.trim())
                            .file_name()
                            .and_then(|n| n.to_str())
                            .map(ToString::to_string)
                    })
                    .ok_or(LpFfiStatus::ErrInvalidArg)?;
                manager
                    .download_file(&mut stream, req, &remote_file_name, &mut cancel_rx)
                    .await
            }
        };

        result.map_err(map_foundation_error)
    }

    fn get_or_create_transfer_manager(&self, session_id: Uuid) -> Arc<TransferManager> {
        let mut guard = self
            .transfer_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        Arc::clone(guard.entry(session_id).or_insert_with(|| {
            Arc::new(TransferManager::new(TransferConfig::with_root(
                self.transfer_root.clone(),
            )))
        }))
    }

    /// Opens a real remote host PTY terminal over the active session's `:48191` `Terminal` stream,
    /// awaiting the host's `TerminalMessage::Opened { terminal_id, shell, pid }` before succeeding.
    pub(crate) async fn terminal_open(
        &self,
        open_request_json: &str,
        session: Option<ActiveSessionContext>,
    ) -> Result<TerminalSessionInfo, LpFfiStatus> {
        let req: TerminalOpenRequest =
            serde_json::from_str(open_request_json).map_err(|_| LpFfiStatus::ErrInvalidArg)?;
        validate_terminal_open_request(&req)?;

        let session = session.ok_or(LpFfiStatus::ErrNotConnected)?;
        if session.is_cancelled() {
            return Err(LpFfiStatus::ErrNotConnected);
        }
        if let Some(ref target) = req.target_device_id {
            if target.trim() != session.target_device_id {
                return Err(LpFfiStatus::ErrNotConnected);
            }
        }
        if session.view_only || !session.effective_permissions.tools.terminal {
            return Err(LpFfiStatus::ErrUnauthorized);
        }

        let terminal_id = req.terminal_id.unwrap_or_else(Uuid::new_v4);
        if terminal_id.is_nil() {
            return Err(LpFfiStatus::ErrInvalidArg);
        }

        let handle = self.get_or_open_terminal_session(&session).await?;

        let (reply_tx, reply_rx) = oneshot::channel();
        {
            let terminals = handle.terminals.lock().unwrap_or_else(|e| e.into_inner());
            let mut pending = handle
                .pending_opens
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if terminals.contains_key(&terminal_id) || pending.contains_key(&terminal_id) {
                return Err(LpFfiStatus::ErrInvalidArg);
            }
            if terminals.len() + pending.len() >= DEFAULT_MAX_TERMINALS_PER_SESSION {
                return Err(LpFfiStatus::ErrInvalidArg);
            }
            pending.insert(
                terminal_id,
                PendingTerminalOpen {
                    cols: req.cols,
                    rows: req.rows,
                    reply: reply_tx,
                },
            );
        }

        let open_frame = BusFrame::Terminal(TerminalMessage::Open {
            terminal_id,
            cols: req.cols,
            rows: req.rows,
            shell: req.shell.clone(),
            cwd: req.cwd.clone(),
        });

        let send_res = tokio::time::timeout(STREAM_SEND_TIMEOUT, handle.stream_tx.send(open_frame))
            .await;
        if !matches!(send_res, Ok(Ok(()))) {
            handle
                .pending_opens
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&terminal_id);
            self.evict_closed_terminal(session.session_id, &handle);
            return Err(LpFfiStatus::ErrNotConnected);
        }

        let mut cancel_rx = session.cancel_rx.clone();
        let waited = tokio::select! {
            biased;
            _ = wait_watch_true(&mut cancel_rx) => {
                handle
                    .pending_opens
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&terminal_id);
                return Err(LpFfiStatus::ErrNotConnected);
            }
            res = tokio::time::timeout(TERMINAL_OPEN_TIMEOUT, reply_rx) => res,
        };

        match waited {
            Ok(Ok(info_res)) => info_res,
            Ok(Err(_)) => {
                self.evict_closed_terminal(session.session_id, &handle);
                Err(LpFfiStatus::ErrNotConnected)
            }
            Err(_) => {
                handle
                    .pending_opens
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&terminal_id);
                Err(LpFfiStatus::ErrNotConnected)
            }
        }
    }

    /// Validates strict RFC 4648 Base64 payload, checks `session_id` ownership and permissions,
    /// and transmits `TerminalMessage::Input` over the active `:48191` `Terminal` stream.
    pub(crate) async fn terminal_write_b64(
        &self,
        terminal_id_str: &str,
        data_b64: &str,
        session: Option<ActiveSessionContext>,
    ) -> Result<usize, LpFfiStatus> {
        let terminal_id =
            Uuid::parse_str(terminal_id_str.trim()).map_err(|_| LpFfiStatus::ErrInvalidArg)?;
        let decoded = decode_base64_strict(data_b64).map_err(|_| LpFfiStatus::ErrInvalidArg)?;
        if decoded.len() > MAX_INPUT_BYTES {
            return Err(LpFfiStatus::ErrInvalidArg);
        }

        let session = session.ok_or(LpFfiStatus::ErrNotConnected)?;
        if session.is_cancelled() {
            return Err(LpFfiStatus::ErrNotConnected);
        }
        if session.view_only || !session.effective_permissions.tools.terminal {
            return Err(LpFfiStatus::ErrUnauthorized);
        }

        let handle = self
            .get_terminal_session(session.session_id)
            .ok_or(LpFfiStatus::ErrNotConnected)?;
        {
            let terminals = handle.terminals.lock().unwrap_or_else(|e| e.into_inner());
            let Some(term) = terminals.get(&terminal_id) else {
                return Err(LpFfiStatus::ErrNotConnected);
            };
            if term.session_id != session.session_id
                || term.target_device_id != session.target_device_id
            {
                return Err(LpFfiStatus::ErrNotConnected);
            }
        }

        let frame = BusFrame::Terminal(TerminalMessage::Input {
            terminal_id,
            data_b64: data_b64.to_string(),
        });
        match tokio::time::timeout(STREAM_SEND_TIMEOUT, handle.stream_tx.send(frame)).await {
            Ok(Ok(())) => Ok(decoded.len()),
            _ => {
                self.evict_closed_terminal(session.session_id, &handle);
                Err(LpFfiStatus::ErrNotConnected)
            }
        }
    }

    /// Validates terminal geometry bounds, checks `session_id` ownership and permissions,
    /// and transmits `TerminalMessage::Resize` over the active `:48191` `Terminal` stream.
    pub(crate) async fn terminal_resize(
        &self,
        terminal_id_str: &str,
        cols: u16,
        rows: u16,
        session: Option<ActiveSessionContext>,
    ) -> Result<(), LpFfiStatus> {
        let terminal_id =
            Uuid::parse_str(terminal_id_str.trim()).map_err(|_| LpFfiStatus::ErrInvalidArg)?;
        if !(MIN_TERMINAL_COLS..=MAX_TERMINAL_COLS).contains(&cols)
            || !(MIN_TERMINAL_ROWS..=MAX_TERMINAL_ROWS).contains(&rows)
        {
            return Err(LpFfiStatus::ErrInvalidArg);
        }

        let session = session.ok_or(LpFfiStatus::ErrNotConnected)?;
        if session.is_cancelled() {
            return Err(LpFfiStatus::ErrNotConnected);
        }
        if session.view_only || !session.effective_permissions.tools.terminal {
            return Err(LpFfiStatus::ErrUnauthorized);
        }

        let handle = self
            .get_terminal_session(session.session_id)
            .ok_or(LpFfiStatus::ErrNotConnected)?;
        {
            let terminals = handle.terminals.lock().unwrap_or_else(|e| e.into_inner());
            let Some(term) = terminals.get(&terminal_id) else {
                return Err(LpFfiStatus::ErrNotConnected);
            };
            if term.session_id != session.session_id
                || term.target_device_id != session.target_device_id
            {
                return Err(LpFfiStatus::ErrNotConnected);
            }
        }

        let frame = BusFrame::Terminal(TerminalMessage::Resize {
            terminal_id,
            cols,
            rows,
        });
        match tokio::time::timeout(STREAM_SEND_TIMEOUT, handle.stream_tx.send(frame)).await {
            Ok(Ok(())) => {
                if let Some(term) = handle
                    .terminals
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get_mut(&terminal_id)
                {
                    term.cols = cols;
                    term.rows = rows;
                }
                Ok(())
            }
            _ => {
                self.evict_closed_terminal(session.session_id, &handle);
                Err(LpFfiStatus::ErrNotConnected)
            }
        }
    }

    /// Closes a single remote terminal owned by the active `session_id`, transmitting
    /// `TerminalMessage::Close` over the `:48191` `Terminal` stream.
    pub(crate) async fn terminal_close(
        &self,
        terminal_id_str: &str,
        session: Option<ActiveSessionContext>,
    ) -> Result<TerminalSessionInfo, LpFfiStatus> {
        let terminal_id =
            Uuid::parse_str(terminal_id_str.trim()).map_err(|_| LpFfiStatus::ErrInvalidArg)?;
        let session = session.ok_or(LpFfiStatus::ErrNotConnected)?;

        let handle = self
            .get_terminal_session(session.session_id)
            .ok_or(LpFfiStatus::ErrNotConnected)?;
        let removed = {
            let mut terminals = handle.terminals.lock().unwrap_or_else(|e| e.into_inner());
            terminals
                .remove(&terminal_id)
                .ok_or(LpFfiStatus::ErrNotConnected)?
        };

        let _ = tokio::time::timeout(
            STREAM_SEND_TIMEOUT,
            handle
                .stream_tx
                .send(BusFrame::Terminal(TerminalMessage::Close { terminal_id })),
        )
        .await;

        Ok(removed.to_info())
    }

    async fn get_or_open_terminal_session(
        &self,
        session: &ActiveSessionContext,
    ) -> Result<Arc<TerminalSessionHandle>, LpFfiStatus> {
        if let Some(existing) = self.get_terminal_session(session.session_id) {
            return Ok(existing);
        }

        let stream = session
            .bus_client
            .open_stream(BusStreamKind::Terminal)
            .await
            .map_err(map_foundation_error)?;
        let created = TerminalSessionHandle::spawn(session, stream);

        let mut guard = self
            .terminal_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = guard.get(&session.session_id) {
            if !existing.is_closed() {
                let _ = created.drain_and_close();
                return Ok(Arc::clone(existing));
            }
        }
        guard.insert(session.session_id, Arc::clone(&created));
        Ok(created)
    }

    fn get_terminal_session(&self, session_id: Uuid) -> Option<Arc<TerminalSessionHandle>> {
        let guard = self
            .terminal_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard
            .get(&session_id)
            .filter(|h| !h.is_closed())
            .cloned()
    }

    fn evict_closed_terminal(&self, session_id: Uuid, handle: &Arc<TerminalSessionHandle>) {
        let mut guard = self
            .terminal_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(current) = guard.get(&session_id) {
            if Arc::ptr_eq(current, handle) {
                guard.remove(&session_id);
            }
        }
    }

    /// Immediately destroys and closes ALL resources (terminals, clipboard stream, transfer
    /// manager & active transfers) owned by `session_id`.
    pub(crate) fn destroy_session_resources(&self, session_id: Uuid) -> Vec<TerminalSessionInfo> {
        let closed_terminals = {
            let handle = self
                .terminal_sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&session_id);
            handle
                .map(|h| h.drain_and_close())
                .unwrap_or_default()
        };

        if let Some(cb) = self
            .clipboard_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&session_id)
        {
            cb.close_now();
        }

        if let Some(manager) = self
            .transfer_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&session_id)
        {
            for item in manager.list_items() {
                let _ = manager.cancel(item.transfer_id, Some("session_closed".to_string()));
            }
        }

        closed_terminals
    }

    /// Immediately destroys all resources across all sessions during client teardown.
    pub(crate) fn destroy_all_resources(&self) {
        let term_handles: Vec<Arc<TerminalSessionHandle>> = {
            let mut guard = self
                .terminal_sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.drain().map(|(_, h)| h).collect()
        };
        for handle in term_handles {
            let _ = handle.drain_and_close();
        }

        let cb_handles: Vec<Arc<ClipboardSessionHandle>> = {
            let mut guard = self
                .clipboard_sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.drain().map(|(_, h)| h).collect()
        };
        for handle in cb_handles {
            handle.close_now();
        }

        let managers: Vec<Arc<TransferManager>> = {
            let mut guard = self
                .transfer_sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.drain().map(|(_, m)| m).collect()
        };
        for manager in managers {
            for item in manager.list_items() {
                let _ = manager.cancel(item.transfer_id, Some("client_shutdown".to_string()));
            }
        }
    }

    /// Test-only / diagnostic count of active sessions holding tool state.
    #[allow(dead_code)]
    pub(crate) fn active_terminal_count_for_session(&self, session_id: Uuid) -> usize {
        self.terminal_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&session_id)
            .map(|h| h.terminals.lock().unwrap_or_else(|e| e.into_inner()).len())
            .unwrap_or(0)
    }
}

async fn wait_watch_true(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
}

fn validate_terminal_open_request(req: &TerminalOpenRequest) -> Result<(), LpFfiStatus> {
    if let Some(ref target_raw) = req.target_device_id {
        let target = target_raw.trim();
        if target.is_empty() || has_forbidden_control_chars(target) {
            return Err(LpFfiStatus::ErrInvalidArg);
        }
    }
    if !(MIN_TERMINAL_COLS..=MAX_TERMINAL_COLS).contains(&req.cols)
        || !(MIN_TERMINAL_ROWS..=MAX_TERMINAL_ROWS).contains(&req.rows)
    {
        return Err(LpFfiStatus::ErrInvalidArg);
    }
    if let Some(ref shell) = req.shell {
        if has_forbidden_control_chars(shell) || shell.split(['/', '\\']).any(|seg| seg == "..") {
            return Err(LpFfiStatus::ErrInvalidArg);
        }
    }
    if let Some(ref cwd) = req.cwd {
        if has_forbidden_control_chars(cwd) || cwd.split(['/', '\\']).any(|seg| seg == "..") {
            return Err(LpFfiStatus::ErrInvalidArg);
        }
    }
    Ok(())
}

fn has_forbidden_control_chars(s: &str) -> bool {
    s.chars().any(|c| c == '\0' || c.is_control())
}

pub(crate) fn map_foundation_error(err: FoundationError) -> LpFfiStatus {
    match err {
        FoundationError::InvalidInput(_) => LpFfiStatus::ErrInvalidArg,
        FoundationError::Unauthorized(_) => LpFfiStatus::ErrUnauthorized,
        FoundationError::Revoked(_) | FoundationError::Transport(_) => LpFfiStatus::ErrNotConnected,
        FoundationError::Unsupported(_) => LpFfiStatus::ErrUnsupported,
        FoundationError::Protocol(_) | FoundationError::Io(_) | FoundationError::Internal(_) => {
            LpFfiStatus::ErrInternal
        }
    }
}

fn map_clipboard_ack_error(reason: &str) -> LpFfiStatus {
    if reason.contains("权限") || reason.contains("clipboard_write") {
        LpFfiStatus::ErrUnauthorized
    } else if reason.contains("超出") || reason.contains("校验") || reason.contains("缺少") {
        LpFfiStatus::ErrInvalidArg
    } else if reason.contains("已关闭") {
        LpFfiStatus::ErrUnsupported
    } else {
        LpFfiStatus::ErrInternal
    }
}

fn map_terminal_error_message(message: &str) -> LpFfiStatus {
    if message.contains("权限") || message.contains("未授权") {
        LpFfiStatus::ErrUnauthorized
    } else if message.contains("不支持")
        || message.contains("上限")
        || message.contains("范围")
        || message.contains("路径")
        || message.contains("不存在")
        || message.contains("无效")
        || message.contains("已存在")
        || message.contains("非法")
        || message.contains("不能为空")
    {
        LpFfiStatus::ErrInvalidArg
    } else {
        LpFfiStatus::ErrInternal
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

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::pin::Pin;

    use super::*;

    #[test]
    fn clipboard_pending_prune_evicts_closed_and_expired_entries_and_respects_cap() {
        let base = Instant::now();
        let timeout = Duration::from_millis(200);
        let mut pending: HashMap<u64, PendingClipboardPush> = HashMap::new();

        // 1. Entry whose caller dropped its oneshot receiver (closed).
        let (tx_closed, rx_closed) = oneshot::channel();
        drop(rx_closed);
        pending.insert(
            1,
            PendingClipboardPush {
                sha256: "closed".to_string(),
                byte_len: 4,
                sent_at: base,
                reply: tx_closed,
            },
        );

        // 2. Entry that is still open, later expires.
        let (tx_expired, mut rx_expired) = oneshot::channel();
        pending.insert(
            2,
            PendingClipboardPush {
                sha256: "expired".to_string(),
                byte_len: 4,
                sent_at: base,
                reply: tx_expired,
            },
        );

        // 3. Fresh entry sent later that must survive pruning at base + 250ms.
        let (tx_fresh, mut rx_fresh) = oneshot::channel();
        pending.insert(
            3,
            PendingClipboardPush {
                sha256: "fresh".to_string(),
                byte_len: 4,
                sent_at: base + Duration::from_millis(150),
                reply: tx_fresh,
            },
        );

        // Before timeout: only closed entry (seq 1) is pruned.
        prune_pending_clipboard_pushes(&mut pending, base + Duration::from_millis(50), timeout);
        assert!(!pending.contains_key(&1));
        assert!(pending.contains_key(&2));
        assert!(pending.contains_key(&3));

        // After timeout for seq 2 (at base + 250ms): seq 2 is pruned with ErrNotConnected,
        // while seq 3 (only 100ms old) remains pending.
        prune_pending_clipboard_pushes(&mut pending, base + Duration::from_millis(250), timeout);
        assert!(!pending.contains_key(&2));
        assert_eq!(rx_expired.try_recv(), Ok(Err(LpFfiStatus::ErrNotConnected)));
        assert!(pending.contains_key(&3));
        assert!(rx_fresh.try_recv().is_err());

        assert_eq!(MAX_PENDING_CLIPBOARD_PUSHES, 64);
    }

    #[tokio::test]
    async fn clipboard_session_timeout_cancel_and_pending_cap_cleanup() {
        let dir = std::env::temp_dir().join(format!("lp-ffi-clip-cap-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let store = Arc::new(linkpulse_core::TrustStore::open(&dir).unwrap());
        let host_id = linkpulse_core::foundation::tls::generate_self_signed_identity(
            "clip-cap-host",
            &["127.0.0.1"],
        )
        .unwrap();
        let ctrl_id = linkpulse_core::foundation::tls::generate_self_signed_identity(
            "clip-cap-ctrl",
            &["127.0.0.1"],
        )
        .unwrap();

        struct SilentClipboardHandler;
        impl linkpulse_core::foundation::BusinessModule for SilentClipboardHandler {
            fn stream_kind(&self) -> BusStreamKind {
                BusStreamKind::Clipboard
            }
            fn handle<'life0, 'async_trait>(
                &'life0 self,
                _ctx: Arc<linkpulse_core::foundation::BusinessContext>,
                mut stream: BusStream,
            ) -> Pin<Box<dyn Future<Output = Result<(), FoundationError>> + Send + 'async_trait>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move {
                    while stream.recv().await.is_some() {
                        // Intentionally swallow frames without replying Ack to simulate peer stall.
                    }
                    Ok(())
                })
            }
        }

        let mut registry = linkpulse_core::foundation::BusinessRegistry::new();
        registry.register(Arc::new(SilentClipboardHandler));
        let authority = Arc::new(linkpulse_core::foundation::auth::DefaultSessionAuthority::new(
            "clip-cap-host",
            Arc::clone(&store),
        ));
        store
            .upsert_controller_with_tools(
                linkpulse_core::trust_store::TrustedControllerRecord {
                    client_device_id: "clip-cap-ctrl".to_string(),
                    client_name: "Clip Ctrl".to_string(),
                    client_os: linkpulse_proto::DeviceOs::Ios,
                    client_spki_sha256: ctrl_id.spki_sha256.clone(),
                    engine_client_uuid: None,
                    permission: linkpulse_proto::LinkPulsePermission::full_control(),
                    always_use_virtual_display: false,
                    origin: linkpulse_core::TrustOrigin::LanInteractive,
                    account_id: None,
                    trusted_at: linkpulse_proto::HostRuntimeStatus::unsupported("").updated_at,
                    last_seen_at: None,
                },
                linkpulse_proto::ToolPermission::all_enabled(),
            )
            .unwrap();

        let bus_server = linkpulse_core::foundation::BusServer::new(
            linkpulse_core::foundation::BusServerConfig {
                bind_addr: "127.0.0.1:0".parse().unwrap(),
                tls: linkpulse_core::foundation::tls::BusTlsServerConfig {
                    identity: host_id.clone(),
                    require_client_auth: true,
                },
            },
            Arc::new(registry),
        )
        .with_authority(authority)
        .start()
        .await
        .expect("start bus server");

        let bus_port = bus_server.local_addr().port();
        let route = linkpulse_core::PreparedRoute {
            dial_host: "127.0.0.1".to_string(),
            stream_http_port: 48189,
            stream_https_port: 48184,
            lan_ctrl_port: bus_port,
            kind: linkpulse_core::RouteKind::LanDirect,
            is_remote: false,
            mtu_packet_size: 1392,
            candidate: linkpulse_proto::ConnectionCandidate {
                candidate_type: linkpulse_proto::CandidateType::LanIpv4,
                addr: format!("127.0.0.1:{bus_port}"),
                priority: 100,
            },
            transport_name: "test-loopback",
            lease: Box::new(linkpulse_core::NoopRouteLease),
        };
        let client = Arc::new(
            BusClient::connect_pinned(&route, &ctrl_id, &host_id.spki_sha256)
                .await
                .expect("connect bus client"),
        );

        let session_id = Uuid::new_v4();
        let mut ctrl_stream = client.open_stream(BusStreamKind::Control).await.unwrap();
        let _ = client
            .hello(&mut ctrl_stream, linkpulse_proto::HostCapabilities::default())
            .await
            .unwrap();
        let auth_reply = client
            .authorize_session(
                &mut ctrl_stream,
                session_id,
                None,
                SessionPermission {
                    view: true,
                    input: true,
                    tools: linkpulse_proto::ToolPermission::all_enabled(),
                },
            )
            .await
            .unwrap();
        let effective_permissions = match auth_reply {
            linkpulse_proto::ControlMessage::AuthorizeResult {
                allowed: true,
                effective_permissions,
                ..
            } => effective_permissions,
            other => panic!("expected allowed AuthorizeResult, got {other:?}"),
        };

        let clip_stream = client.open_stream(BusStreamKind::Clipboard).await.unwrap();
        let (_cancel_tx, cancel_rx) = watch::channel(false);
        let ctx = ActiveSessionContext {
            session_id,
            attempt_id: Uuid::new_v4(),
            target_device_id: "clip-cap-host".to_string(),
            view_only: false,
            effective_permissions,
            bus_client: Arc::clone(&client),
            cancel_rx,
            tracker: Arc::new(MobileLifecycleTracker::new(Uuid::new_v4(), session_id)),
            callbacks: Arc::new(CallbackRegistry::new()),
        };

        let ack_timeout = Duration::from_millis(80);
        let handle = ClipboardSessionHandle::spawn_with_timeout(
            "clip-cap-ctrl".to_string(),
            &ctx,
            clip_stream,
            ack_timeout,
        );

        // 1. Push + caller timeout + CancelPending cleans up pending map to 0.
        let seq1 = handle.next_outbound_seq();
        let (tx1, rx1) = oneshot::channel();
        handle
            .cmd_tx
            .send(ClipboardCommand::PushText {
                seq: seq1,
                text: "hello-timeout".to_string(),
                reply: tx1,
            })
            .await
            .unwrap();
        assert!(tokio::time::timeout(Duration::from_millis(40), rx1)
            .await
            .is_err());
        handle
            .cmd_tx
            .send(ClipboardCommand::CancelPending { seq: seq1 })
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(
            handle.pending_len(),
            0,
            "CancelPending after timeout must clean up pending map"
        );

        // 2. Fill pending map to MAX_PENDING_CLIPBOARD_PUSHES (64); 65th push fails fast,
        //    and after ack_timeout elapses, pruning clears all 64 expired entries so a new push succeeds.
        let mut live_rxs = Vec::with_capacity(MAX_PENDING_CLIPBOARD_PUSHES);
        for i in 0..MAX_PENDING_CLIPBOARD_PUSHES {
            let seq = handle.next_outbound_seq();
            let (tx, rx) = oneshot::channel();
            handle
                .cmd_tx
                .send(ClipboardCommand::PushText {
                    seq,
                    text: format!("msg-{i}"),
                    reply: tx,
                })
                .await
                .unwrap();
            live_rxs.push(rx);
        }
        for _ in 0..20 {
            if handle.pending_len() == MAX_PENDING_CLIPBOARD_PUSHES {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(handle.pending_len(), MAX_PENDING_CLIPBOARD_PUSHES);

        // 65th push while all 64 are fresh must be rejected immediately.
        let (tx_over, rx_over) = oneshot::channel();
        handle
            .cmd_tx
            .send(ClipboardCommand::PushText {
                seq: handle.next_outbound_seq(),
                text: "overflow".to_string(),
                reply: tx_over,
            })
            .await
            .unwrap();
        assert_eq!(rx_over.await.unwrap(), Err(LpFfiStatus::ErrInternal));

        // After ack_timeout elapses, next push prunes all 64 expired entries and inserts itself.
        tokio::time::sleep(ack_timeout + Duration::from_millis(30)).await;
        let (tx_after, _rx_after) = oneshot::channel();
        handle
            .cmd_tx
            .send(ClipboardCommand::PushText {
                seq: handle.next_outbound_seq(),
                text: "after-prune".to_string(),
                reply: tx_after,
            })
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert_eq!(
            handle.pending_len(),
            1,
            "expired pending pushes must be pruned on subsequent push"
        );

        handle.close_now();
        bus_server.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
