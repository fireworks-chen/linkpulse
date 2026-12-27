//! Desktop Tauri IPC commands for P2–P4 ordinary-user host tools.
//!
//! Command names and parameter shapes are frozen to match `apps/desktop/src/lib/tauriBridge.ts`,
//! and `BusinessRuntime::{new, transfer_wiring}` signatures remain unchanged for `lib.rs`.
//!
//! Security & honesty boundaries:
//! - Ordinary-user privilege only (no elevation, never piggybacks on Apollo `server_cmd`).
//! - Central Rust-side `ClientLockStore::require_unlocked()` enforced at entry of every sensitive command.
//! - `:48191` bus SPKI pinning resolves ONLY from persisted `TrustStore`, active redeemed assist grants,
//!   or authenticated Control Server account-directory records (never unverified LAN discovery).
//! - `:48191` bus authorization forwards real redeemed assist grants or freshly scoped Control Server
//!   `SessionGrant`s, restricting grantless authorization solely to verified offline LAN-paired trust.
//! - Unified `DesktopTransferCoordinator` wraps core `TransferManager` with a real authorized background
//!   execution worker (`upload_file`/`download_file`) and mandatory peer association.
//! - Local fallback terminals reuse core `TerminalModule` ConPTY/PTY (default OS shell only, real resize,
//!   guaranteed map removal on exit).
//! - Port forwarding enforces `validate_forward_target_port`, strict `127.0.0.1`/`::1` bind, and a real
//!   core `PortForwardClient` listener before persisting `enabled: true`.
//! - Clipboard commits anti-loop hashes strictly after remote `Ack { accepted: true }` and maintains
//!   real inbound `:48191` subscriptions with separated local vs remote file offers.
//! - Remote assist unifies ticket creation/redemption via authenticated Control Server APIs, runs a
//!   lifecycle-owned periodic expiry reaper with `Drop` cancellation, and performs targeted session-only
//!   revocation without disturbing persistent trust or unrelated sessions.
//! - Partner favorites and device remarks are strictly scoped per authenticated `account_id`.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::{Duration, Instant};

use argon2::password_hash::rand_core::{OsRng, RngCore};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use linkpulse_core::business::file_transfer::{TransferConfig, TransferManager};
use linkpulse_core::business::port_mapping::{PortForwardClient, PortForwardPolicy as CorePortForwardPolicy};
use linkpulse_core::business::{PortMappingModule, TerminalModule};
use linkpulse_core::foundation::tls::{
    constant_time_eq, normalize_spki_sha256, verify_spki_sha256_constant_time,
};
use linkpulse_core::foundation::{
    BusClient, BusStream, BusinessContext, BusinessModule, DeviceIdentityRef, FoundationError,
    NoopTransferSink, SessionAuthority, TransferSink,
};
use linkpulse_core::{CoreError, EngineEvent, LinkPulseEngine, MergedDeviceView, TrustOrigin, TrustStore};
use linkpulse_proto::bus::validate_forward_target_port;
use linkpulse_proto::{
    AssistCodeMode, AssistCodeTicket, AssistDeviceIdentity, AssistRedeemRequest,
    AssistRedeemResponse, BusFrame, BusStreamKind, ClipboardFileDescriptor, ClipboardMessage,
    ConflictPolicy, ControlMessage, DeviceOs, DeviceRemarkRequest, HostCapabilities,
    PairedEngineClient, PartnerFavorite, PortForwardRule, QualityPreset, RemoteAuthPolicy,
    RemoteDirEntry, SessionGrant, SessionPermission, SessionRequest, TerminalMessage,
    ToolPermission, TransferDirection, TransferItem, TransferRequest, TransferSourceKind,
    TransferState,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tauri::{AppHandle, Emitter, State};
use tokio::sync::{mpsc, oneshot, watch, Semaphore};
use uuid::Uuid;

use crate::prefs::{write_json_atomic, ClientLockStore, DesktopPrefs, DesktopPrefsStore};
use crate::send_float::{
    build_send_float_transfer_requests, emit_transfer_event, expand_receive_dir_root,
    resolve_safe_receive_dir, validate_safe_file_name, validate_safe_relative_subpath,
    SendFloatController,
};
use crate::streaming::LiveStreamingController;
use crate::DesktopState;

const PORT_FORWARDS_FILENAME: &str = "port_forwards.json";

const MAX_TERMINAL_SESSIONS: usize = 8;
const MIN_TERMINAL_COLS: u16 = 20;
const MAX_TERMINAL_COLS: u16 = 500;
const MIN_TERMINAL_ROWS: u16 = 5;
const MAX_TERMINAL_ROWS: u16 = 200;
const MAX_TERMINAL_INPUT_BYTES: usize = 256 * 1024;
const MAX_CLIPBOARD_TEXT_BYTES: usize = 1024 * 1024;
const MAX_CLIPBOARD_PENDING_FILES: usize = 256;
const MAX_TRANSFER_QUEUE_ITEMS: usize = 512;
const MAX_CONCURRENT_TRANSFERS: usize = 2;
const MAX_REMARK_CHARS: usize = 120;
const MIN_ASSIST_DURATION_SECS: u64 = 60;
const MAX_ASSIST_DURATION_SECS: u64 = 7200;
const MAX_ASSIST_FAILED_ATTEMPTS: u32 = 5;
const ASSIST_LOCKOUT_SECS: u64 = 60;
const ASSIST_TEMP_CODE_LEN: usize = 6;
const ASSIST_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const DEFAULT_ASSIST_REAPER_INTERVAL: Duration = Duration::from_secs(1);

const TERMINAL_OUTPUT_EVENT: &str = "linkpulse://terminal-output";
const TERMINAL_EXITED_EVENT: &str = "linkpulse://terminal-exited";
const CLIPBOARD_UPDATED_EVENT: &str = "linkpulse://clipboard-updated";

// ---------------------------------------------------------------------------
// Zero-extra-dependency RFC 4648 Base64 & FIPS 180-4 SHA-256 helpers
// ---------------------------------------------------------------------------

#[cfg(test)]
const B64_ENCODE_TABLE: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

#[cfg(test)]
pub(crate) fn base64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut chunks = input.chunks_exact(3);
    for chunk in &mut chunks {
        let n = ((chunk[0] as u32) << 16) | ((chunk[1] as u32) << 8) | (chunk[2] as u32);
        out.push(B64_ENCODE_TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64_ENCODE_TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(B64_ENCODE_TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push(B64_ENCODE_TABLE[(n & 0x3f) as usize] as char);
    }
    let rem = chunks.remainder();
    match rem.len() {
        1 => {
            let n = (rem[0] as u32) << 16;
            out.push(B64_ENCODE_TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(B64_ENCODE_TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push('=');
            out.push('=');
        }
        2 => {
            let n = ((rem[0] as u32) << 16) | ((rem[1] as u32) << 8);
            out.push(B64_ENCODE_TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(B64_ENCODE_TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push(B64_ENCODE_TABLE[((n >> 6) & 0x3f) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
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

pub(crate) fn base64_decode(input: &str) -> Result<Vec<u8>, String> {
    let clean: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if clean.is_empty() {
        return Ok(Vec::new());
    }
    if clean.len() % 4 != 0 {
        return Err("无效的 Base64 数据长度".to_string());
    }
    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for (idx, chunk) in clean.chunks_exact(4).enumerate() {
        let is_last = (idx + 1) * 4 == clean.len();
        let a = b64_decode_val(chunk[0]).ok_or_else(|| "Base64 包含非法字符".to_string())?;
        let b = b64_decode_val(chunk[1]).ok_or_else(|| "Base64 包含非法字符".to_string())?;
        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' {
                return Err("Base64 填充位置非法".to_string());
            }
            out.push((a << 2) | (b >> 4));
        } else {
            let c = b64_decode_val(chunk[2]).ok_or_else(|| "Base64 包含非法字符".to_string())?;
            if chunk[3] == b'=' {
                if !is_last {
                    return Err("Base64 填充位置非法".to_string());
                }
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
            } else {
                let d =
                    b64_decode_val(chunk[3]).ok_or_else(|| "Base64 包含非法字符".to_string())?;
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
                out.push((c << 6) | d);
            }
        }
    }
    Ok(out)
}

pub(crate) fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(((data.len() + 9 + 63) / 64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 64];
    for block in padded.chunks_exact(64) {
        for (i, word) in block.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (idx, word) in h.iter().enumerate() {
        out[idx * 4..idx * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub(crate) fn sha256_hex(data: &[u8]) -> String {
    let digest = sha256_bytes(data);
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

// ---------------------------------------------------------------------------
// Lifecycle-owned background task handle (works on Tokio or Tauri async runtime)
// ---------------------------------------------------------------------------

enum BackgroundTaskHandle {
    Tokio(tokio::task::JoinHandle<()>),
    Tauri(tauri::async_runtime::JoinHandle<()>),
}

impl BackgroundTaskHandle {
    fn spawn<F>(fut: F) -> Self
    where
        F: Future<Output = ()> + Send + 'static,
    {
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            Self::Tokio(handle.spawn(fut))
        } else {
            Self::Tauri(tauri::async_runtime::spawn(fut))
        }
    }

    fn abort(&self) {
        match self {
            Self::Tokio(h) => h.abort(),
            Self::Tauri(h) => h.abort(),
        }
    }
}

// ---------------------------------------------------------------------------
// Subsystem A: Unified Core TransferManager + Authorized Background Worker (C11, I19)
// ---------------------------------------------------------------------------

/// Wire-compatible IPC request for `file_transfer_start` supporting optional `remote_name` (I19)
/// so callers cleanly separate `remote_dir` (parent directory ONLY) and `remote_name` (basename).
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct DesktopTransferStartRequest {
    pub(crate) transfer_id: Uuid,
    pub(crate) direction: TransferDirection,
    #[serde(default)]
    pub(crate) source_kind: TransferSourceKind,
    pub(crate) local_path: String,
    pub(crate) remote_dir: String,
    #[serde(default)]
    pub(crate) remote_name: Option<String>,
    #[serde(default)]
    pub(crate) conflict_policy: ConflictPolicy,
}

impl DesktopTransferStartRequest {
    fn into_parts(self) -> (TransferRequest, Option<String>) {
        let remote_name = self.remote_name;
        (
            TransferRequest {
                transfer_id: self.transfer_id,
                direction: self.direction,
                source_kind: self.source_kind,
                local_path: self.local_path,
                remote_dir: self.remote_dir,
                conflict_policy: self.conflict_policy,
            },
            remote_name,
        )
    }
}

/// Validates and resolves a destination path strictly inside `receive_root` with **zero**
/// filesystem side effects (never creates any directory outside `receive_root`, and never calls
/// `create_dir_all` on any caller-supplied path before canonical containment is proven) (I19).
///
/// Returns `(absolute_confined_path, relative_wire_path_inside_root)`.
pub(crate) fn validate_and_resolve_confined_destination(
    receive_root: &Path,
    data_dir: &Path,
    raw_dest: &str,
) -> Result<(PathBuf, String), String> {
    let trimmed = raw_dest.trim();
    if trimmed.is_empty() {
        return Err("目标路径不能为空".to_string());
    }
    if trimmed.contains('\0') {
        return Err("目标路径包含非法空字符".to_string());
    }
    for segment in trimmed.split(['/', '\\']) {
        if segment == ".." {
            return Err("拒绝路径穿越：目标路径包含「..」".to_string());
        }
    }

    // Canonicalize ONLY the configured receive_root (never arbitrary caller paths).
    let canonical_root = resolve_safe_receive_dir(receive_root, None)?;

    let raw_path = Path::new(trimmed);
    let candidate = if raw_path.is_absolute() || trimmed.starts_with('~') {
        expand_receive_dir_root(trimmed, data_dir)?
    } else {
        let rel_clean = validate_safe_relative_subpath(trimmed)?;
        // Walk component-by-component without creating any directories.
        let mut current = canonical_root.clone();
        for comp in rel_clean.components() {
            match comp {
                Component::Normal(part) => {
                    let next = current.join(part);
                    if fs::symlink_metadata(&next).is_ok() {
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
                    return Err("拒绝路径穿越：目标相对路径包含非法组件".to_string());
                }
            }
        }
        let rel_wire = current
            .strip_prefix(&canonical_root)
            .map_err(|_| "拒绝路径穿越：解析结果越出安全接收目录".to_string())?
            .to_string_lossy()
            .replace('\\', "/");
        return Ok((current, rel_wire));
    };

    // Absolute / `~`-expanded path: validate strict containment using ONLY existing ancestors
    // and lexical tail segments — ZERO `create_dir_all` calls!
    if candidate
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err("拒绝路径穿越：目标路径包含「..」".to_string());
    }

    let mut existing_ancestor = candidate.clone();
    let mut tail_segments: Vec<std::ffi::OsString> = Vec::new();
    while fs::symlink_metadata(&existing_ancestor).is_err() {
        let Some(name) = existing_ancestor.file_name() else {
            return Err(format!(
                "拒绝路径穿越：目标路径越出安全接收目录（{}）",
                canonical_root.display()
            ));
        };
        tail_segments.push(name.to_os_string());
        let Some(parent) = existing_ancestor.parent() else {
            return Err(format!(
                "拒绝路径穿越：目标路径越出安全接收目录（{}）",
                canonical_root.display()
            ));
        };
        existing_ancestor = parent.to_path_buf();
    }
    tail_segments.reverse();

    let canonical_ancestor = fs::canonicalize(&existing_ancestor).map_err(|err| {
        format!(
            "拒绝路径穿越：无法解析目标路径祖先目录 ({}): {err}",
            existing_ancestor.display()
        )
    })?;
    let mut resolved = canonical_ancestor;
    for seg in &tail_segments {
        let seg_str = seg.to_string_lossy();
        if seg_str == ".." || seg_str == "." || seg_str.contains('\0') {
            return Err("拒绝路径穿越：目标路径包含非法片段".to_string());
        }
        resolved.push(seg);
    }

    if !resolved.starts_with(&canonical_root) {
        return Err(format!(
            "拒绝路径穿越：目标路径越出安全接收目录（{}）",
            canonical_root.display()
        ));
    }

    let rel_path = resolved
        .strip_prefix(&canonical_root)
        .map_err(|_| "拒绝路径穿越：目标路径未落在安全接收目录内".to_string())?;
    let rel_wire = rel_path.to_string_lossy().replace('\\', "/");
    if !rel_wire.is_empty() {
        validate_safe_relative_subpath(&rel_wire)?;
    }
    Ok((resolved, rel_wire))
}

/// Separates download `remote_dir` (parent directory ONLY) and `remote_name` (basename) (I19).
///
/// - When explicit `remote_name` is supplied, validates it as a single filename and treats
///   `remote_dir` strictly as the parent directory.
/// - When `remote_name` is omitted (legacy caller passing full remote path as `remote_dir`),
///   strips a matching trailing basename from `remote_dir` so `remote_path` NEVER duplicates
///   the filename (`"docs/report.pdf/report.pdf"` -> `"docs/report.pdf"`).
pub(crate) fn resolve_download_remote_dir_and_name(
    raw_remote_dir: &str,
    explicit_remote_name: Option<&str>,
    local_file_name: &str,
) -> Result<(String, String, String), String> {
    let clean_local_name = validate_safe_file_name(local_file_name)?;
    let clean_dir_path = validate_safe_relative_subpath(raw_remote_dir)?;
    let mut segments: Vec<String> = clean_dir_path
        .components()
        .filter_map(|c| match c {
            Component::Normal(os) => Some(os.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();

    let (parent_dir, remote_name) = match explicit_remote_name.map(str::trim).filter(|s| !s.is_empty()) {
        Some(name) => {
            let safe_name = validate_safe_file_name(name)?;
            (segments.join("/"), safe_name)
        }
        None => {
            if segments
                .last()
                .is_some_and(|last| last == &clean_local_name)
            {
                let popped = segments.pop().expect("last exists");
                (segments.join("/"), popped)
            } else {
                (segments.join("/"), clean_local_name)
            }
        }
    };

    let remote_path = if parent_dir.is_empty() {
        remote_name.clone()
    } else {
        format!("{parent_dir}/{remote_name}")
    };
    Ok((parent_dir, remote_name, remote_path))
}

#[derive(Debug, Clone)]
struct ActiveWindowDropContext {
    session_id: Uuid,
    target_device_id: String,
    file_upload_granted: bool,
}

#[derive(Debug, Clone)]
struct QueuedTransferRecord {
    target_device_id: String,
    item: TransferItem,
    /// Separated parent remote dir (for core `TransferManager::upload_file`/`download_file`).
    remote_dir: String,
    /// Separated remote basename (for `TransferManager::download_file`).
    remote_name: String,
    /// Relative destination path inside `receive_root` (for `TransferManager::download_file`).
    rel_local_dest: String,
    /// Cancellation broadcaster bound to this transfer's active worker stream.
    cancel_tx: watch::Sender<bool>,
}

struct TransferWorkerBindings {
    engine: Weak<LinkPulseEngine>,
    streaming: Weak<LiveStreamingController>,
    trust_store: Weak<TrustStore>,
    assist: Arc<DesktopAssistManager>,
    prefs: Arc<DesktopPrefsStore>,
    app_handle: Option<AppHandle>,
}

struct TransferWorkJob {
    transfer_id: Uuid,
}

struct TransferCoordinatorInner {
    data_dir: PathBuf,
    prefs: Arc<DesktopPrefsStore>,
    /// Single core transfer manager kernel (used when receive_root matches its configured root,
    /// with dynamic safe root handling if the user changes `file_receive_dir` at runtime).
    core_manager: RwLock<Arc<TransferManager>>,
    records: RwLock<Vec<QueuedTransferRecord>>,
    active_drop: RwLock<Option<ActiveWindowDropContext>>,
    bindings: RwLock<Option<TransferWorkerBindings>>,
    work_tx: mpsc::UnboundedSender<TransferWorkJob>,
}

impl TransferCoordinatorInner {
    fn resolve_receive_root(&self) -> Result<PathBuf, String> {
        let raw = self.prefs.get().file_receive_dir;
        let root = expand_receive_dir_root(&raw, &self.data_dir)?;
        resolve_safe_receive_dir(&root, None)
    }

    fn core_manager_for_root(&self, receive_root: &Path) -> Arc<TransferManager> {
        {
            let guard = self.core_manager.read().unwrap_or_else(|e| e.into_inner());
            if guard.root_dir() == receive_root {
                return Arc::clone(&guard);
            }
        }
        let fresh = Arc::new(TransferManager::new(
            TransferConfig::with_root(receive_root)
                .with_max_concurrent_transfers(MAX_CONCURRENT_TRANSFERS),
        ));
        let mut guard = self.core_manager.write().unwrap_or_else(|e| e.into_inner());
        *guard = Arc::clone(&fresh);
        fresh
    }

    fn emit_event(&self, kind: &str, item: &TransferItem, message: impl Into<String>) {
        let app = self
            .bindings
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .and_then(|b| b.app_handle.clone());
        if let Some(ref app_handle) = app {
            emit_transfer_event(app_handle, kind, item, message);
        }
    }

    fn update_record_state(
        &self,
        transfer_id: Uuid,
        update: impl FnOnce(&mut TransferItem),
    ) -> Option<TransferItem> {
        let mut guard = self.records.write().unwrap_or_else(|e| e.into_inner());
        let rec = guard
            .iter_mut()
            .find(|r| r.item.transfer_id == transfer_id)?;
        update(&mut rec.item);
        Some(rec.item.clone())
    }

    fn snapshot_job(&self, transfer_id: Uuid) -> Option<(QueuedTransferRecord, watch::Receiver<bool>)> {
        let guard = self.records.read().unwrap_or_else(|e| e.into_inner());
        let rec = guard.iter().find(|r| r.item.transfer_id == transfer_id)?;
        Some((rec.clone(), rec.cancel_tx.subscribe()))
    }
}

/// Unified desktop transfer coordinator wrapping core [`TransferManager`] with a real authorized
/// background worker executing `upload_file` / `download_file` over `:48191` `BusClient` `Transfer`
/// streams and enforcing mandatory peer association for all four ingress paths (`FileManager`,
/// `WindowDrop`, `HostSendFloat`, `ClipboardFile`).
pub(crate) struct DesktopTransferCoordinator {
    inner: Arc<TransferCoordinatorInner>,
    worker_shutdown_tx: watch::Sender<bool>,
    worker_task: Mutex<Option<BackgroundTaskHandle>>,
}

impl Drop for DesktopTransferCoordinator {
    fn drop(&mut self) {
        let _ = self.worker_shutdown_tx.send(true);
        if let Ok(mut guard) = self.worker_task.lock() {
            if let Some(handle) = guard.take() {
                handle.abort();
            }
        }
    }
}

impl DesktopTransferCoordinator {
    pub(crate) fn new(data_dir: PathBuf, prefs: Arc<DesktopPrefsStore>) -> Self {
        let initial_root = expand_receive_dir_root(&prefs.get().file_receive_dir, &data_dir)
            .unwrap_or_else(|_| data_dir.join("received"));
        let core_manager = Arc::new(TransferManager::new(
            TransferConfig::with_root(initial_root)
                .with_max_concurrent_transfers(MAX_CONCURRENT_TRANSFERS),
        ));
        let (work_tx, work_rx) = mpsc::unbounded_channel();
        let (worker_shutdown_tx, worker_shutdown_rx) = watch::channel(false);

        let inner = Arc::new(TransferCoordinatorInner {
            data_dir,
            prefs,
            core_manager: RwLock::new(core_manager),
            records: RwLock::new(Vec::new()),
            active_drop: RwLock::new(None),
            bindings: RwLock::new(None),
            work_tx,
        });

        let worker_inner = Arc::clone(&inner);
        let handle = BackgroundTaskHandle::spawn(run_transfer_worker_loop(
            worker_inner,
            work_rx,
            worker_shutdown_rx,
        ));

        Self {
            inner,
            worker_shutdown_tx,
            worker_task: Mutex::new(Some(handle)),
        }
    }

    pub(crate) fn bind_runtime(&self, state: &DesktopState, app_handle: Option<AppHandle>) {
        let mut guard = self
            .inner
            .bindings
            .write()
            .unwrap_or_else(|e| e.into_inner());
        let existing_app = guard.as_ref().and_then(|b| b.app_handle.clone());
        *guard = Some(TransferWorkerBindings {
            engine: Arc::downgrade(&state.engine),
            streaming: Arc::downgrade(&state.streaming),
            trust_store: Arc::downgrade(&state.trust_store),
            assist: Arc::clone(&state.business.assist),
            prefs: Arc::clone(&state.business.prefs),
            app_handle: app_handle.or(existing_app),
        });
    }

    #[cfg(test)]
    pub(crate) fn bind_test_runtime(
        &self,
        engine: &Arc<LinkPulseEngine>,
        streaming: &Arc<LiveStreamingController>,
        trust_store: &Arc<TrustStore>,
        assist: Arc<DesktopAssistManager>,
        prefs: Arc<DesktopPrefsStore>,
    ) {
        let mut guard = self
            .inner
            .bindings
            .write()
            .unwrap_or_else(|e| e.into_inner());
        *guard = Some(TransferWorkerBindings {
            engine: Arc::downgrade(engine),
            streaming: Arc::downgrade(streaming),
            trust_store: Arc::downgrade(trust_store),
            assist,
            prefs,
            app_handle: None,
        });
    }

    /// Synchronizes the active GPU window drag-drop target and `file_upload` grant (C11).
    pub(crate) fn set_active_window_drop_context(
        &self,
        session_id: Uuid,
        target_device_id: String,
        file_upload_granted: bool,
    ) {
        let target = target_device_id.trim().to_string();
        let mut guard = self
            .inner
            .active_drop
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if target.is_empty() {
            *guard = None;
        } else {
            *guard = Some(ActiveWindowDropContext {
                session_id,
                target_device_id: target,
                file_upload_granted,
            });
        }
    }

    pub(crate) fn clear_active_window_drop_context_if_session(&self, session_id: Uuid) {
        let mut guard = self
            .inner
            .active_drop
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if guard
            .as_ref()
            .is_some_and(|ctx| ctx.session_id == session_id)
        {
            *guard = None;
        }
    }

    pub(crate) fn resolve_receive_root(&self) -> Result<PathBuf, String> {
        self.inner.resolve_receive_root()
    }

    fn build_validated_record(
        &self,
        target_device_id: String,
        req: TransferRequest,
        remote_name_override: Option<String>,
    ) -> Result<QueuedTransferRecord, FoundationError> {
        let target = target_device_id.trim().to_string();
        if target.is_empty() {
            return Err(FoundationError::InvalidInput(
                "文件传输必须绑定有效的目标设备 ID（禁止无目标入队）".to_string(),
            ));
        }
        let local_trimmed = req.local_path.trim();
        if local_trimmed.is_empty() {
            return Err(FoundationError::InvalidInput(
                "文件传输缺少有效的本地路径".to_string(),
            ));
        }
        if local_trimmed.contains('\0') {
            return Err(FoundationError::InvalidInput(
                "文件路径包含非法空字符".to_string(),
            ));
        }

        let (cancel_tx, _) = watch::channel(false);

        match req.direction {
            TransferDirection::Upload => {
                let clean_remote_dir = validate_safe_relative_subpath(&req.remote_dir)
                    .map_err(FoundationError::InvalidInput)?;
                let remote_dir_str = clean_remote_dir.to_string_lossy().replace('\\', "/");

                let path = Path::new(local_trimmed);
                let meta = fs::metadata(path).map_err(|err| {
                    FoundationError::InvalidInput(format!(
                        "待发送本地文件不可读取 ({}): {err}",
                        path.display()
                    ))
                })?;
                if !meta.is_file() {
                    return Err(FoundationError::InvalidInput(format!(
                        "仅支持发送普通文件（不支持目录或特殊设备）: {}",
                        path.display()
                    )));
                }
                let raw_name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .ok_or_else(|| FoundationError::InvalidInput("无法解析本地文件名".to_string()))?;
                let file_name =
                    validate_safe_file_name(raw_name).map_err(FoundationError::InvalidInput)?;
                let remote_path = if remote_dir_str.is_empty() {
                    file_name.clone()
                } else {
                    format!("{remote_dir_str}/{file_name}")
                };

                Ok(QueuedTransferRecord {
                    target_device_id: target,
                    item: TransferItem {
                        transfer_id: req.transfer_id,
                        direction: req.direction,
                        source_kind: req.source_kind,
                        file_name: file_name.clone(),
                        local_path: local_trimmed.to_string(),
                        remote_path,
                        total_bytes: meta.len(),
                        transferred_bytes: 0,
                        sha256: None,
                        state: TransferState::Pending,
                        conflict_policy: req.conflict_policy,
                        error: None,
                    },
                    remote_dir: remote_dir_str,
                    remote_name: file_name,
                    rel_local_dest: String::new(),
                    cancel_tx,
                })
            }
            TransferDirection::Download => {
                let path = Path::new(local_trimmed);
                let raw_name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .ok_or_else(|| {
                        FoundationError::InvalidInput("下载目标路径缺少有效文件名".to_string())
                    })?;
                let file_name =
                    validate_safe_file_name(raw_name).map_err(FoundationError::InvalidInput)?;

                // I19: Validate strict containment inside receive_root BEFORE any `create_dir_all`
                // so rejected out-of-root absolute paths cause ZERO filesystem side effects.
                let receive_root = self
                    .resolve_receive_root()
                    .map_err(FoundationError::InvalidInput)?;
                let (resolved_local, rel_local_dest) = validate_and_resolve_confined_destination(
                    &receive_root,
                    &self.inner.data_dir,
                    local_trimmed,
                )
                .map_err(FoundationError::InvalidInput)?;
                if rel_local_dest.is_empty() {
                    return Err(FoundationError::InvalidInput(
                        "下载目标路径缺少安全接收目录内的文件名".to_string(),
                    ));
                }

                // I19: Separate parent `remote_dir` and basename `remote_name` without duplicating filename.
                let (parent_remote_dir, remote_name, remote_path) =
                    resolve_download_remote_dir_and_name(
                        &req.remote_dir,
                        remote_name_override.as_deref(),
                        &file_name,
                    )
                    .map_err(FoundationError::InvalidInput)?;

                Ok(QueuedTransferRecord {
                    target_device_id: target,
                    item: TransferItem {
                        transfer_id: req.transfer_id,
                        direction: req.direction,
                        source_kind: req.source_kind,
                        file_name,
                        local_path: resolved_local.to_string_lossy().to_string(),
                        remote_path,
                        total_bytes: 0,
                        transferred_bytes: 0,
                        sha256: None,
                        state: TransferState::Pending,
                        conflict_policy: req.conflict_policy,
                        error: None,
                    },
                    remote_dir: parent_remote_dir,
                    remote_name,
                    rel_local_dest,
                    cancel_tx,
                })
            }
        }
    }

    /// Enqueues a transfer strictly bound to a concrete `target_device_id` and schedules it on
    /// the real background execution worker (C11).
    pub(crate) async fn enqueue_for_peer_and_dispatch(
        &self,
        target_device_id: String,
        req: TransferRequest,
        remote_name_override: Option<String>,
        state: Option<&DesktopState>,
        app_handle: Option<AppHandle>,
    ) -> Result<TransferItem, FoundationError> {
        if let Some(st) = state {
            self.bind_runtime(st, app_handle.clone());
        }
        let record = self.build_validated_record(target_device_id, req, remote_name_override)?;
        let item = record.item.clone();
        let transfer_id = item.transfer_id;

        {
            let mut guard = self
                .inner
                .records
                .write()
                .unwrap_or_else(|e| e.into_inner());
            if guard.iter().any(|r| r.item.transfer_id == transfer_id) {
                return Err(FoundationError::InvalidInput(format!(
                    "传输任务 ID 已存在: {transfer_id}"
                )));
            }
            if guard.len() >= MAX_TRANSFER_QUEUE_ITEMS {
                if let Some(pos) = guard.iter().position(|rec| {
                    matches!(
                        rec.item.state,
                        TransferState::Completed
                            | TransferState::Cancelled
                            | TransferState::Failed
                    )
                }) {
                    guard.remove(pos);
                } else {
                    return Err(FoundationError::InvalidInput(
                        "文件传输队列已达上限，请先清理或取消已有任务".to_string(),
                    ));
                }
            }
            guard.push(record);
        }

        if let Some(ref app) = app_handle {
            emit_transfer_event(
                app,
                "enqueued",
                &item,
                format!("已加入文件传输队列：{}", item.file_name),
            );
        } else {
            self.inner
                .emit_event("enqueued", &item, format!("已加入文件传输队列：{}", item.file_name));
        }

        // Dispatch to the background execution worker ONLY when runtime handles are bound.
        let has_runtime = self
            .inner
            .bindings
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .is_some();
        if has_runtime {
            let _ = self.inner.work_tx.send(TransferWorkJob { transfer_id });
        }

        Ok(item)
    }

    /// Executes a validated transfer directly over an already-authorized `:48191` `Transfer`
    /// [`BusStream`] through the real core [`TransferManager`] (`upload_file` / `download_file`).
    #[cfg(test)]
    pub(crate) async fn execute_transfer_on_stream(
        &self,
        stream: &mut BusStream,
        target_device_id: String,
        req: TransferRequest,
        remote_name_override: Option<String>,
        cancel_rx: &mut watch::Receiver<bool>,
    ) -> Result<TransferItem, FoundationError> {
        let record = self.build_validated_record(target_device_id, req, remote_name_override)?;
        let transfer_id = record.item.transfer_id;
        {
            let mut guard = self
                .inner
                .records
                .write()
                .unwrap_or_else(|e| e.into_inner());
            guard.retain(|r| r.item.transfer_id != transfer_id);
            guard.push(record.clone());
        }
        execute_record_with_core_manager(&self.inner, stream, &record, cancel_rx).await
    }

    pub(crate) fn list_queue(&self, target_device_id: Option<&str>) -> Vec<TransferItem> {
        let filter = target_device_id.map(str::trim).filter(|s| !s.is_empty());
        let guard = self
            .inner
            .records
            .read()
            .unwrap_or_else(|e| e.into_inner());
        guard
            .iter()
            .filter(|rec| match filter {
                Some(want) => rec.target_device_id == want,
                None => true,
            })
            .map(|rec| rec.item.clone())
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn target_device_for(&self, transfer_id: Uuid) -> Option<String> {
        let guard = self
            .inner
            .records
            .read()
            .unwrap_or_else(|e| e.into_inner());
        guard
            .iter()
            .find(|r| r.item.transfer_id == transfer_id)
            .map(|r| r.target_device_id.clone())
    }

    pub(crate) fn pause(&self, transfer_id: Uuid) -> Result<TransferItem, String> {
        let item = {
            let mut guard = self
                .inner
                .records
                .write()
                .unwrap_or_else(|e| e.into_inner());
            let rec = guard
                .iter_mut()
                .find(|r| r.item.transfer_id == transfer_id)
                .ok_or_else(|| format!("未找到传输任务 {transfer_id}"))?;
            match rec.item.state {
                TransferState::Pending | TransferState::Active => {
                    rec.item.state = TransferState::Paused;
                    let _ = rec.cancel_tx.send(true);
                    rec.item.clone()
                }
                TransferState::Paused => rec.item.clone(),
                other => return Err(format!("当前任务状态（{other:?}）无法暂停")),
            }
        };
        let core = self
            .inner
            .core_manager
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let _ = core.pause(transfer_id);
        self.inner
            .emit_event("paused", &item, format!("已暂停传输：{}", item.file_name));
        Ok(item)
    }

    pub(crate) fn resume(&self, transfer_id: Uuid) -> Result<TransferItem, String> {
        let (item, should_redispatch) = {
            let mut guard = self
                .inner
                .records
                .write()
                .unwrap_or_else(|e| e.into_inner());
            let rec = guard
                .iter_mut()
                .find(|r| r.item.transfer_id == transfer_id)
                .ok_or_else(|| format!("未找到传输任务 {transfer_id}"))?;
            match rec.item.state {
                TransferState::Paused => {
                    rec.item.state = TransferState::Pending;
                    rec.item.error = None;
                    let (new_tx, _) = watch::channel(false);
                    rec.cancel_tx = new_tx;
                    (rec.item.clone(), true)
                }
                TransferState::Pending | TransferState::Active => (rec.item.clone(), false),
                other => return Err(format!("当前任务状态（{other:?}）无法恢复")),
            }
        };
        if should_redispatch {
            let has_runtime = self
                .inner
                .bindings
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .is_some();
            if has_runtime {
                let _ = self.inner.work_tx.send(TransferWorkJob { transfer_id });
            }
            self.inner
                .emit_event("resumed", &item, format!("已恢复传输：{}", item.file_name));
        }
        Ok(item)
    }

    pub(crate) fn cancel(
        &self,
        transfer_id: Uuid,
        reason: Option<String>,
    ) -> Result<TransferItem, String> {
        let item = {
            let mut guard = self
                .inner
                .records
                .write()
                .unwrap_or_else(|e| e.into_inner());
            let rec = guard
                .iter_mut()
                .find(|r| r.item.transfer_id == transfer_id)
                .ok_or_else(|| format!("未找到传输任务 {transfer_id}"))?;
            if rec.item.state == TransferState::Completed {
                return Err("传输任务已完成，无法取消".to_string());
            }
            rec.item.state = TransferState::Cancelled;
            rec.item.error = Some(
                reason
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("用户已取消传输")
                    .to_string(),
            );
            let _ = rec.cancel_tx.send(true);
            let part_path = PathBuf::from(format!("{}.part", rec.item.local_path));
            if part_path.exists() {
                let _ = fs::remove_file(part_path);
            }
            rec.item.clone()
        };
        let core = self
            .inner
            .core_manager
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let _ = core.cancel(transfer_id, item.error.clone());
        self.inner
            .emit_event("cancelled", &item, format!("已取消传输：{}", item.file_name));
        Ok(item)
    }

    pub(crate) fn cancel_for_target(&self, target_device_id: &str, reason: &str) {
        let target = target_device_id.trim();
        if target.is_empty() {
            return;
        }
        let ids: Vec<Uuid> = {
            let guard = self
                .inner
                .records
                .read()
                .unwrap_or_else(|e| e.into_inner());
            guard
                .iter()
                .filter(|r| {
                    r.target_device_id == target
                        && matches!(
                            r.item.state,
                            TransferState::Pending | TransferState::Active | TransferState::Paused
                        )
                })
                .map(|r| r.item.transfer_id)
                .collect()
        };
        for id in ids {
            let _ = self.cancel(id, Some(reason.to_string()));
        }
    }

    /// Safely lists an ordinary-user directory confined strictly inside `root_dir`.
    pub(crate) fn list_safe_directory(
        root_dir: &Path,
        sub_path: &str,
    ) -> Result<Vec<RemoteDirEntry>, String> {
        let resolved = resolve_safe_receive_dir(root_dir, Some(sub_path))?;
        let canonical_root = fs::canonicalize(root_dir)
            .map_err(|err| format!("规范化浏览根目录失败: {err}"))?;

        let read_dir = fs::read_dir(&resolved)
            .map_err(|err| format!("读取目录失败 ({}): {err}", resolved.display()))?;
        let mut entries = Vec::new();
        for entry_res in read_dir {
            let Ok(entry) = entry_res else {
                continue;
            };
            let name = entry.file_name().to_string_lossy().to_string();
            let full_path = entry.path();
            if let Ok(canon) = fs::canonicalize(&full_path) {
                if !canon.starts_with(&canonical_root) {
                    continue;
                }
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            let rel = full_path
                .strip_prefix(&canonical_root)
                .unwrap_or(&full_path)
                .to_string_lossy()
                .replace('\\', "/");
            let modified_at = meta.modified().ok().map(DateTime::<Utc>::from);
            entries.push(RemoteDirEntry {
                name,
                path: rel,
                is_dir: meta.is_dir(),
                size_bytes: if meta.is_file() { meta.len() } else { 0 },
                modified_at,
            });
        }
        entries.sort_by(|a, b| {
            b.is_dir
                .cmp(&a.is_dir)
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        Ok(entries)
    }
}

/// Fail-closed [`TransferSink`] implementation (C11): NEVER enqueues with `target_device_id = None`!
/// Requires an active connected peer context (and `file_upload_granted == true` for uploads).
impl TransferSink for DesktopTransferCoordinator {
    fn enqueue<'life0, 'async_trait>(
        &'life0 self,
        req: TransferRequest,
    ) -> Pin<Box<dyn Future<Output = Result<TransferItem, FoundationError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            let active_ctx = self
                .inner
                .active_drop
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let Some(ctx) = active_ctx else {
                return Err(FoundationError::Unauthorized(
                    "当前无活跃已连接的远程会话，拒绝无目标入队文件传输".to_string(),
                ));
            };
            if req.direction == TransferDirection::Upload && !ctx.file_upload_granted {
                return Err(FoundationError::Unauthorized(
                    "当前远程会话未授予文件上传权限 (file_upload)，拒绝拖拽上传".to_string(),
                ));
            }
            self.enqueue_for_peer_and_dispatch(ctx.target_device_id, req, None, None, None)
                .await
        })
    }
}

async fn execute_record_with_core_manager(
    inner: &Arc<TransferCoordinatorInner>,
    stream: &mut BusStream,
    record: &QueuedTransferRecord,
    cancel_rx: &mut watch::Receiver<bool>,
) -> Result<TransferItem, FoundationError> {
    let receive_root = inner
        .resolve_receive_root()
        .map_err(FoundationError::InvalidInput)?;
    // Use a dedicated core TransferManager instance per execution run so resumed retries with the
    // same `transfer_id` never collide with prior entries while preserving full core `TransferManager`
    // rate-limiting, `.part` atomic staging, and SHA-256 verification.
    let exec_manager = Arc::new(TransferManager::new(
        TransferConfig::with_root(&receive_root)
            .with_max_concurrent_transfers(MAX_CONCURRENT_TRANSFERS),
    ));
    // Also refresh the coordinator's shared core manager root pointer.
    let _ = inner.core_manager_for_root(&receive_root);

    let tid = record.item.transfer_id;
    if let Some(active_item) = inner.update_record_state(tid, |it| {
        it.state = TransferState::Active;
        it.error = None;
    }) {
        inner.emit_event(
            "active",
            &active_item,
            format!("正在传输：{}", active_item.file_name),
        );
    }

    // Live progress mirror polling `exec_manager.get_item(tid)` while core streams chunks.
    let (progress_stop_tx, mut progress_stop_rx) = watch::channel(false);
    let inner_prog = Arc::clone(inner);
    let exec_prog = Arc::clone(&exec_manager);
    let progress_task = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_millis(80));
        let mut last_bytes = 0u64;
        loop {
            tokio::select! {
                biased;
                _ = wait_watch_true(&mut progress_stop_rx) => break,
                _ = ticker.tick() => {
                    if let Some(snapshot) = exec_prog.get_item(tid) {
                        if snapshot.transferred_bytes > last_bytes {
                            last_bytes = snapshot.transferred_bytes;
                            if let Some(updated) = inner_prog.update_record_state(tid, |it| {
                                it.transferred_bytes = snapshot.transferred_bytes;
                                if snapshot.total_bytes > 0 {
                                    it.total_bytes = snapshot.total_bytes;
                                }
                                it.state = snapshot.state;
                            }) {
                                inner_prog.emit_event(
                                    "progress",
                                    &updated,
                                    format!("传输进度：{}", updated.file_name),
                                );
                            }
                        }
                    }
                }
            }
        }
    });

    let outcome = match record.item.direction {
        TransferDirection::Upload => {
            let core_req = TransferRequest {
                transfer_id: tid,
                direction: TransferDirection::Upload,
                source_kind: record.item.source_kind,
                local_path: record.item.local_path.clone(),
                remote_dir: record.remote_dir.clone(),
                conflict_policy: record.item.conflict_policy,
            };
            exec_manager.upload_file(stream, core_req, cancel_rx).await
        }
        TransferDirection::Download => {
            let core_req = TransferRequest {
                transfer_id: tid,
                direction: TransferDirection::Download,
                source_kind: record.item.source_kind,
                local_path: record.rel_local_dest.clone(),
                remote_dir: record.remote_dir.clone(),
                conflict_policy: record.item.conflict_policy,
            };
            exec_manager
                .download_file(stream, core_req, &record.remote_name, cancel_rx)
                .await
        }
    };

    let _ = progress_stop_tx.send(true);
    let _ = progress_task.await;

    match outcome {
        Ok(completed) => {
            let updated = inner
                .update_record_state(tid, |it| {
                    it.state = TransferState::Completed;
                    it.transferred_bytes = completed.transferred_bytes;
                    it.total_bytes = completed.total_bytes;
                    it.sha256 = completed.sha256.clone();
                    if !completed.local_path.is_empty() {
                        it.local_path = completed.local_path.clone();
                    }
                    if !completed.remote_path.is_empty() {
                        it.remote_path = completed.remote_path.clone();
                    }
                    it.error = None;
                })
                .unwrap_or(completed);
            inner.emit_event(
                "completed",
                &updated,
                format!("传输完成：{}", updated.file_name),
            );
            Ok(updated)
        }
        Err(err) => {
            let err_str = err.to_string();
            let current_state = inner
                .records
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .find(|r| r.item.transfer_id == tid)
                .map(|r| r.item.state);
            if matches!(
                current_state,
                Some(TransferState::Paused) | Some(TransferState::Cancelled)
            ) {
                return Err(err);
            }
            let target_state = if *cancel_rx.borrow() {
                TransferState::Cancelled
            } else {
                TransferState::Failed
            };
            if let Some(updated) = inner.update_record_state(tid, |it| {
                it.state = target_state;
                it.error = Some(err_str.clone());
            }) {
                let kind = if target_state == TransferState::Cancelled {
                    "cancelled"
                } else {
                    "error"
                };
                inner.emit_event(kind, &updated, format!("传输失败：{err_str}"));
            }
            Err(err)
        }
    }
}

async fn run_transfer_worker_loop(
    inner: Arc<TransferCoordinatorInner>,
    mut work_rx: mpsc::UnboundedReceiver<TransferWorkJob>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_TRANSFERS));
    loop {
        let maybe_job = tokio::select! {
            biased;
            _ = wait_watch_true(&mut shutdown_rx) => break,
            job = work_rx.recv() => job,
        };
        let Some(job) = maybe_job else {
            break;
        };

        let permit = tokio::select! {
            biased;
            _ = wait_watch_true(&mut shutdown_rx) => break,
            p = Arc::clone(&sem).acquire_owned() => match p {
                Ok(p) => p,
                Err(_) => break,
            },
        };

        let inner_job = Arc::clone(&inner);
        let mut job_shutdown = shutdown_rx.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let Some((record, mut item_cancel_rx)) = inner_job.snapshot_job(job.transfer_id) else {
                return;
            };
            if record.item.state != TransferState::Pending {
                return;
            }

            let handles = {
                let guard = inner_job
                    .bindings
                    .read()
                    .unwrap_or_else(|e| e.into_inner());
                guard.as_ref().and_then(|b| {
                    Some((
                        b.engine.upgrade()?,
                        b.streaming.upgrade()?,
                        b.trust_store.upgrade()?,
                        Arc::clone(&b.assist),
                        Arc::clone(&b.prefs),
                    ))
                })
            };
            let Some((engine, streaming, trust_store, assist, prefs)) = handles else {
                if let Some(updated) = inner_job.update_record_state(job.transfer_id, |it| {
                    it.state = TransferState::Failed;
                    it.error = Some("传输工作线程缺少运行上下文，无法建立授权传输流".to_string());
                }) {
                    inner_job.emit_event("error", &updated, "传输工作线程未就绪");
                }
                return;
            };

            let req_perm = match record.item.direction {
                TransferDirection::Upload => SessionPermission {
                    view: false,
                    input: false,
                    tools: ToolPermission {
                        file_upload: true,
                        ..ToolPermission::none()
                    },
                },
                TransferDirection::Download => SessionPermission {
                    view: false,
                    input: false,
                    tools: ToolPermission {
                        file_download: true,
                        ..ToolPermission::none()
                    },
                },
            };

            let connect_res = tokio::select! {
                biased;
                _ = wait_watch_true(&mut job_shutdown) => return,
                _ = wait_watch_true(&mut item_cancel_rx) => return,
                res = connect_authorized_remote_bus_with_handles(
                    &record.target_device_id,
                    BusStreamKind::Transfer,
                    req_perm,
                    &engine,
                    &streaming,
                    &trust_store,
                    &assist,
                    &prefs,
                ) => res,
            };

            let (_client, _control, mut stream, _session_id, effective_perms) = match connect_res {
                Ok(conn) => conn,
                Err(err) => {
                    if let Some(updated) = inner_job.update_record_state(job.transfer_id, |it| {
                        if it.state == TransferState::Pending || it.state == TransferState::Active {
                            it.state = TransferState::Failed;
                            it.error = Some(err.clone());
                        }
                    }) {
                        inner_job.emit_event("error", &updated, format!("建立文件传输总线失败：{err}"));
                    }
                    return;
                }
            };

            // Enforce directional tool permission from authoritative AuthorizeResult.
            let dir_ok = match record.item.direction {
                TransferDirection::Upload => effective_perms.tools.file_upload,
                TransferDirection::Download => effective_perms.tools.file_download,
            };
            if !dir_ok {
                let msg = match record.item.direction {
                    TransferDirection::Upload => "对端会话未授予文件上传权限 (file_upload)",
                    TransferDirection::Download => "对端会话未授予文件下载权限 (file_download)",
                }
                .to_string();
                if let Some(updated) = inner_job.update_record_state(job.transfer_id, |it| {
                    it.state = TransferState::Failed;
                    it.error = Some(msg.clone());
                }) {
                    inner_job.emit_event("error", &updated, &msg);
                }
                return;
            }

            // Combine global shutdown and per-item cancel into one watch receiver.
            let (combined_tx, mut combined_rx) = watch::channel(false);
            let combined_tx_watch = combined_tx.clone();
            let mut global_rx = job_shutdown.clone();
            let mut local_rx = item_cancel_rx.clone();
            let cancel_bridge = tokio::spawn(async move {
                tokio::select! {
                    _ = wait_watch_true(&mut global_rx) => { let _ = combined_tx_watch.send(true); }
                    _ = wait_watch_true(&mut local_rx) => { let _ = combined_tx_watch.send(true); }
                }
            });

            let _ = execute_record_with_core_manager(
                &inner_job,
                &mut stream,
                &record,
                &mut combined_rx,
            )
            .await;

            cancel_bridge.abort();
        });
    }
}

// ---------------------------------------------------------------------------
// Subsystem B: Core ConPTY/PTY Local + Remote Bus Terminal Manager (I04)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
struct TerminalOpenRequestDto {
    target_device_id: String,
    cols: u16,
    rows: u16,
    #[serde(default)]
    shell: Option<String>,
    #[serde(default)]
    cwd: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct TerminalSessionInfoDto {
    terminal_id: String,
    target_device_id: String,
    shell: String,
    pid: Option<u32>,
    cols: u16,
    rows: u16,
}

struct ActiveTerminalSession {
    terminal_id: Uuid,
    bus_session_id: Option<Uuid>,
    tx: mpsc::Sender<BusFrame>,
    shutdown_tx: watch::Sender<bool>,
}

/// RAII guard guaranteeing exited/failed terminal sessions are ALWAYS removed from the map (I04).
struct TerminalSessionCleanupGuard {
    sessions: Arc<Mutex<HashMap<Uuid, ActiveTerminalSession>>>,
    terminal_id: Uuid,
}

impl Drop for TerminalSessionCleanupGuard {
    fn drop(&mut self) {
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.terminal_id);
    }
}

pub(crate) struct DesktopTerminalManager {
    sessions: Arc<Mutex<HashMap<Uuid, ActiveTerminalSession>>>,
    local_pty_module: Arc<TerminalModule>,
}

impl DesktopTerminalManager {
    pub(crate) fn new() -> Self {
        Self {
            sessions: Arc::new(Mutex::new(HashMap::new())),
            local_pty_module: Arc::new(TerminalModule::with_max_terminals_per_session(
                MAX_TERMINAL_SESSIONS,
            )),
        }
    }

    #[cfg(test)]
    pub(crate) fn active_session_count(&self) -> usize {
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    fn validate_open_request(req: &TerminalOpenRequestDto) -> Result<(), String> {
        if req.target_device_id.trim().is_empty() {
            return Err("目标设备 ID 不能为空".to_string());
        }
        if !(MIN_TERMINAL_COLS..=MAX_TERMINAL_COLS).contains(&req.cols)
            || !(MIN_TERMINAL_ROWS..=MAX_TERMINAL_ROWS).contains(&req.rows)
        {
            return Err(format!(
                "终端尺寸超出允许范围（列 {MIN_TERMINAL_COLS}–{MAX_TERMINAL_COLS}，行 {MIN_TERMINAL_ROWS}–{MAX_TERMINAL_ROWS}）"
            ));
        }
        if let Some(ref cwd) = req.cwd {
            let trimmed = cwd.trim();
            if trimmed.contains('\0') {
                return Err("终端工作目录包含非法空字符".to_string());
            }
            for seg in trimmed.split(['/', '\\']) {
                if seg == ".." {
                    return Err("终端工作目录禁止包含路径穿越「..」".to_string());
                }
            }
        }
        if let Some(ref shell) = req.shell {
            if shell.contains('\0') {
                return Err("终端 Shell 参数包含非法空字符".to_string());
            }
        }
        Ok(())
    }

    /// Strict I04 policy for local fallback terminals: NEVER allow caller-selected executable paths.
    fn validate_local_shell_policy(req: &TerminalOpenRequestDto) -> Result<(), String> {
        if let Some(raw_shell) = req.shell.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            return Err(format!(
                "安全策略禁止本机终端指定自定义可执行程序「{raw_shell}」，仅允许使用系统默认交互式 Shell"
            ));
        }
        Ok(())
    }

    fn check_capacity(&self) -> Result<(), String> {
        let guard = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= MAX_TERMINAL_SESSIONS {
            return Err(format!(
                "活动终端会话数量已达上限（最多 {MAX_TERMINAL_SESSIONS} 个），请先关闭闲置终端"
            ));
        }
        Ok(())
    }

    fn insert_session(&self, session: ActiveTerminalSession) -> Result<(), String> {
        let mut guard = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= MAX_TERMINAL_SESSIONS {
            return Err(format!(
                "活动终端会话数量已达上限（最多 {MAX_TERMINAL_SESSIONS} 个）"
            ));
        }
        guard.insert(session.terminal_id, session);
        Ok(())
    }

    fn remove_session(&self, terminal_id: Uuid) -> Option<ActiveTerminalSession> {
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&terminal_id)
    }

    pub(crate) async fn close_sessions_for_bus_session(&self, bus_session_id: Uuid) {
        let victims: Vec<ActiveTerminalSession> = {
            let mut guard = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            let ids: Vec<Uuid> = guard
                .iter()
                .filter(|(_, s)| s.bus_session_id == Some(bus_session_id))
                .map(|(id, _)| *id)
                .collect();
            ids.into_iter().filter_map(|id| guard.remove(&id)).collect()
        };
        for sess in victims {
            let _ = sess
                .tx
                .send(BusFrame::Terminal(TerminalMessage::Close {
                    terminal_id: sess.terminal_id,
                }))
                .await;
            let _ = sess.shutdown_tx.send(true);
        }
    }

    pub(crate) async fn write_base64(
        &self,
        terminal_id: Uuid,
        data_b64: String,
    ) -> Result<(), String> {
        let decoded = base64_decode(&data_b64)?;
        if decoded.len() > MAX_TERMINAL_INPUT_BYTES {
            return Err(format!(
                "单次终端输入超过大小上限（最大 {} KiB）",
                MAX_TERMINAL_INPUT_BYTES / 1024
            ));
        }
        let tx = {
            let guard = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            let sess = guard
                .get(&terminal_id)
                .ok_or_else(|| format!("终端会话 {terminal_id} 不存在或已关闭"))?;
            sess.tx.clone()
        };

        tx.send(BusFrame::Terminal(TerminalMessage::Input {
            terminal_id,
            data_b64,
        }))
        .await
        .map_err(|_| "终端会话已关闭，无法写入数据".to_string())
    }

    pub(crate) async fn resize(
        &self,
        terminal_id: Uuid,
        cols: u16,
        rows: u16,
    ) -> Result<(), String> {
        if !(MIN_TERMINAL_COLS..=MAX_TERMINAL_COLS).contains(&cols)
            || !(MIN_TERMINAL_ROWS..=MAX_TERMINAL_ROWS).contains(&rows)
        {
            return Err(format!(
                "终端尺寸超出允许范围（列 {MIN_TERMINAL_COLS}–{MAX_TERMINAL_COLS}，行 {MIN_TERMINAL_ROWS}–{MAX_TERMINAL_ROWS}）"
            ));
        }
        let tx = {
            let guard = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            let sess = guard
                .get(&terminal_id)
                .ok_or_else(|| format!("终端会话 {terminal_id} 不存在或已关闭"))?;
            sess.tx.clone()
        };

        tx.send(BusFrame::Terminal(TerminalMessage::Resize {
            terminal_id,
            cols,
            rows,
        }))
        .await
        .map_err(|_| "终端会话已关闭，无法调整窗口尺寸".to_string())
    }

    pub(crate) async fn close(&self, terminal_id: Uuid) -> Result<(), String> {
        let Some(sess) = self.remove_session(terminal_id) else {
            return Err(format!("终端会话 {terminal_id} 不存在或已关闭"));
        };
        let _ = sess
            .tx
            .send(BusFrame::Terminal(TerminalMessage::Close { terminal_id }))
            .await;
        let _ = sess.shutdown_tx.send(true);
        Ok(())
    }

    /// Opens a real ordinary-user local ConPTY/PTY terminal via core [`TerminalModule`] (I04):
    /// - Strictly rejects caller-selected executables (`shell` is always forced to OS default).
    /// - Performs real PTY resize and process-tree containment via `TerminalModule`.
    /// - Always removes exited session entries from `self.sessions` on exit.
    async fn open_local_ordinary_shell(
        &self,
        req: TerminalOpenRequestDto,
        app_handle: Option<AppHandle>,
    ) -> Result<TerminalSessionInfoDto, String> {
        Self::validate_open_request(&req)?;
        Self::validate_local_shell_policy(&req)?;
        self.check_capacity()?;

        let resolved_cwd = match req.cwd.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => {
                let p = Path::new(raw);
                if p.is_absolute() {
                    Some(raw.to_string())
                } else {
                    let base = std::env::var_os("USERPROFILE")
                        .or_else(|| std::env::var_os("HOME"))
                        .map(PathBuf::from)
                        .or_else(|| std::env::current_dir().ok())
                        .ok_or_else(|| "无法解析默认工作目录".to_string())?;
                    let sub = validate_safe_relative_subpath(raw)?;
                    Some(base.join(sub).to_string_lossy().into_owned())
                }
            }
            None => None,
        };

        let (host_stream, mut client_stream) = BusStream::pair(BusStreamKind::Terminal, 64);
        let (shutdown_tx, cancel_rx) = watch::channel(false);
        let (event_tx, _event_rx) = mpsc::channel(16);
        let ctx = Arc::new(BusinessContext {
            session_id: Uuid::new_v4(),
            attempt_id: None,
            peer_device_id: "local".to_string(),
            peer_spki_sha256: "local".to_string(),
            effective_permissions: SessionPermission {
                view: false,
                input: false,
                tools: ToolPermission {
                    terminal: true,
                    ..ToolPermission::none()
                },
            },
            host_capabilities: HostCapabilities::default(),
            cancel_rx,
            event_tx,
            transfer_sink: Arc::new(NoopTransferSink),
        });

        let module = Arc::clone(&self.local_pty_module);
        let module_task = tokio::spawn(async move {
            let _ = module.handle(ctx, host_stream).await;
        });

        let terminal_id = Uuid::new_v4();
        client_stream
            .send(BusFrame::Terminal(TerminalMessage::Open {
                terminal_id,
                cols: req.cols,
                rows: req.rows,
                shell: None, // Strictly OS default interactive shell only (I04)
                cwd: resolved_cwd,
            }))
            .await
            .map_err(|err| format!("启动本机 ConPTY/PTY 终端失败: {err}"))?;

        let opened = tokio::time::timeout(Duration::from_secs(10), client_stream.recv())
            .await
            .map_err(|_| {
                let _ = shutdown_tx.send(true);
                module_task.abort();
                "等待本机 PTY 终端初始化超时（10 秒）".to_string()
            })?
            .ok_or_else(|| {
                let _ = shutdown_tx.send(true);
                "本机 PTY 终端流在初始化完成前已关闭".to_string()
            })?;

        let (shell, pid) = match opened {
            BusFrame::Terminal(TerminalMessage::Opened { shell, pid, .. }) => (shell, pid),
            BusFrame::Terminal(TerminalMessage::Error { message, .. }) => {
                let _ = shutdown_tx.send(true);
                return Err(format!("启动本机 PTY 终端被拒绝: {message}"));
            }
            other => {
                let _ = shutdown_tx.send(true);
                return Err(format!(
                    "本机 PTY 终端返回非预期帧类型: {:?}",
                    other.stream_kind()
                ));
            }
        };

        let (_, tx, mut rx) = client_stream.split();
        self.insert_session(ActiveTerminalSession {
            terminal_id,
            bus_session_id: None,
            tx,
            shutdown_tx: shutdown_tx.clone(),
        })?;

        let sessions_ref = Arc::clone(&self.sessions);
        let tid_str = terminal_id.to_string();
        let mut shutdown_rx = shutdown_tx.subscribe();
        tokio::spawn(async move {
            let _cleanup_guard = TerminalSessionCleanupGuard {
                sessions: sessions_ref,
                terminal_id,
            };
            loop {
                tokio::select! {
                    biased;
                    _ = wait_watch_true(&mut shutdown_rx) => break,
                    maybe_frame = rx.recv() => {
                        match maybe_frame {
                            Some(BusFrame::Terminal(TerminalMessage::Output { data_b64, .. })) => {
                                if let Some(ref app) = app_handle {
                                    let _ = app.emit(
                                        TERMINAL_OUTPUT_EVENT,
                                        json!({
                                            "terminal_id": tid_str,
                                            "data_b64": data_b64,
                                        }),
                                    );
                                }
                            }
                            Some(BusFrame::Terminal(TerminalMessage::Exited { exit_code, reason, .. })) => {
                                if let Some(ref app) = app_handle {
                                    let _ = app.emit(
                                        TERMINAL_EXITED_EVENT,
                                        json!({
                                            "terminal_id": tid_str,
                                            "exit_code": exit_code,
                                            "reason": reason.unwrap_or_else(|| "本机终端进程已退出".to_string()),
                                        }),
                                    );
                                }
                                break;
                            }
                            Some(BusFrame::Terminal(TerminalMessage::Error { message, .. })) => {
                                if let Some(ref app) = app_handle {
                                    let _ = app.emit(
                                        TERMINAL_EXITED_EVENT,
                                        json!({
                                            "terminal_id": tid_str,
                                            "exit_code": null,
                                            "reason": message,
                                        }),
                                    );
                                }
                                break;
                            }
                            None => {
                                if let Some(ref app) = app_handle {
                                    let _ = app.emit(
                                        TERMINAL_EXITED_EVENT,
                                        json!({
                                            "terminal_id": tid_str,
                                            "exit_code": null,
                                            "reason": "本机终端流已关闭",
                                        }),
                                    );
                                }
                                break;
                            }
                            _ => {}
                        }
                    }
                }
            }
            let _ = shutdown_tx.send(true);
            let _ = tokio::time::timeout(Duration::from_secs(2), module_task).await;
        });

        Ok(TerminalSessionInfoDto {
            terminal_id: terminal_id.to_string(),
            target_device_id: req.target_device_id,
            shell,
            pid,
            cols: req.cols,
            rows: req.rows,
        })
    }

    async fn open_remote_bus_terminal(
        &self,
        req: TerminalOpenRequestDto,
        client: BusClient,
        control_stream: BusStream,
        mut term_stream: BusStream,
        bus_session_id: Uuid,
        app_handle: AppHandle,
    ) -> Result<TerminalSessionInfoDto, String> {
        self.check_capacity()?;
        let terminal_id = Uuid::new_v4();
        term_stream
            .send(BusFrame::Terminal(TerminalMessage::Open {
                terminal_id,
                cols: req.cols,
                rows: req.rows,
                shell: req.shell.clone(),
                cwd: req.cwd.clone(),
            }))
            .await
            .map_err(|err| format!("发送远端终端打开指令失败: {err}"))?;

        let opened = tokio::time::timeout(Duration::from_secs(10), term_stream.recv())
            .await
            .map_err(|_| "等待远端终端初始化超时（10 秒）".to_string())?
            .ok_or_else(|| "远端终端流在初始化完成前已关闭".to_string())?;

        let (shell, pid) = match opened {
            BusFrame::Terminal(TerminalMessage::Opened { shell, pid, .. }) => (shell, pid),
            BusFrame::Terminal(TerminalMessage::Error { message, .. }) => {
                return Err(format!("远端终端打开被拒绝: {message}"));
            }
            other => {
                return Err(format!(
                    "远端终端返回非预期帧类型: {:?}",
                    other.stream_kind()
                ));
            }
        };

        let (_, tx, mut rx) = term_stream.split();
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        self.insert_session(ActiveTerminalSession {
            terminal_id,
            bus_session_id: Some(bus_session_id),
            tx,
            shutdown_tx,
        })?;

        let sessions_ref = Arc::clone(&self.sessions);
        let tid_str = terminal_id.to_string();
        tokio::spawn(async move {
            let _cleanup_guard = TerminalSessionCleanupGuard {
                sessions: sessions_ref,
                terminal_id,
            };
            let _keep_client = client;
            let _keep_control = control_stream;
            loop {
                tokio::select! {
                    biased;
                    _ = wait_watch_true(&mut shutdown_rx) => break,
                    maybe_frame = rx.recv() => {
                        match maybe_frame {
                            Some(BusFrame::Terminal(TerminalMessage::Output { data_b64, .. })) => {
                                let _ = app_handle.emit(
                                    TERMINAL_OUTPUT_EVENT,
                                    json!({
                                        "terminal_id": tid_str,
                                        "data_b64": data_b64,
                                    }),
                                );
                            }
                            Some(BusFrame::Terminal(TerminalMessage::Exited { exit_code, reason, .. })) => {
                                let _ = app_handle.emit(
                                    TERMINAL_EXITED_EVENT,
                                    json!({
                                        "terminal_id": tid_str,
                                        "exit_code": exit_code,
                                        "reason": reason,
                                    }),
                                );
                                break;
                            }
                            Some(BusFrame::Terminal(TerminalMessage::Error { message, .. })) => {
                                let _ = app_handle.emit(
                                    TERMINAL_EXITED_EVENT,
                                    json!({
                                        "terminal_id": tid_str,
                                        "exit_code": null,
                                        "reason": message,
                                    }),
                                );
                                break;
                            }
                            None => {
                                let _ = app_handle.emit(
                                    TERMINAL_EXITED_EVENT,
                                    json!({
                                        "terminal_id": tid_str,
                                        "exit_code": null,
                                        "reason": "远端终端总线连接已断开",
                                    }),
                                );
                                break;
                            }
                            _ => {}
                        }
                    }
                }
            }
        });

        Ok(TerminalSessionInfoDto {
            terminal_id: terminal_id.to_string(),
            target_device_id: req.target_device_id,
            shell,
            pid,
            cols: req.cols,
            rows: req.rows,
        })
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

// ---------------------------------------------------------------------------
// Subsystem C: Strict Loopback Port Forwarding + Real Core PortForwardClient (C05, I05)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub(crate) struct PortForwardPolicy {
    /// Explicit extra allowed `(host_lowercase, port)` remote targets beyond loopback.
    pub(crate) extra_target_whitelist: HashSet<(String, u16)>,
}

impl PortForwardPolicy {
    /// Enforces frozen [`validate_forward_target_port`] BEFORE any allowlist or loopback check (C05).
    pub(crate) fn is_target_allowed(&self, host: &str, port: u16) -> bool {
        if validate_forward_target_port(port).is_err() {
            return false;
        }
        let norm = host.trim().trim_matches(|c| c == '[' || c == ']').to_ascii_lowercase();
        if norm == "127.0.0.1" || norm == "::1" || norm == "localhost" {
            return true;
        }
        if let Ok(ip) = norm.parse::<IpAddr>() {
            if ip == IpAddr::V4(Ipv4Addr::LOCALHOST) || ip == IpAddr::V6(Ipv6Addr::LOCALHOST) {
                return true;
            }
        }
        self.extra_target_whitelist.contains(&(norm, port))
    }
}

/// Strictly restricts `local_bind` to canonical `"127.0.0.1"` or `"::1"` (I05).
/// Rejects `0.0.0.0`, `::`, alternate loopback aliases like `127.0.0.2`, LAN/WAN IPs, and hostnames.
fn normalize_and_validate_loopback_bind(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok("127.0.0.1".to_string());
    }
    let unwrapped = if trimmed.starts_with('[') && trimmed.ends_with(']') && trimmed.len() >= 2 {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    };
    if unwrapped == "127.0.0.1" {
        return Ok("127.0.0.1".to_string());
    }
    if unwrapped == "::1" {
        return Ok("::1".to_string());
    }
    Err(format!(
        "安全策略拒绝绑定「{trimmed}」，端口映射仅允许绑定 127.0.0.1 或 ::1"
    ))
}

struct ActivePeerForwardTunnel {
    bus_session_id: Option<Uuid>,
    forward_client: Arc<PortForwardClient>,
    cancel_tx: watch::Sender<bool>,
    _keep_bus: Option<(BusClient, BusStream)>,
    _local_module_cancel_tx: Option<watch::Sender<bool>>,
    _local_module_task: Option<tokio::task::JoinHandle<()>>,
}

pub(crate) struct DesktopPortForwardManager {
    path: PathBuf,
    policy: RwLock<PortForwardPolicy>,
    rules: RwLock<HashMap<String, Vec<PortForwardRule>>>,
    tunnels: Mutex<HashMap<String, ActivePeerForwardTunnel>>,
}

impl Drop for DesktopPortForwardManager {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.tunnels.lock() {
            for (_, tunnel) in guard.drain() {
                let _ = tunnel.cancel_tx.send(true);
                if let Some(cancel_tx) = tunnel._local_module_cancel_tx {
                    let _ = cancel_tx.send(true);
                }
                if let Some(task) = tunnel._local_module_task {
                    task.abort();
                }
            }
        }
    }
}

impl DesktopPortForwardManager {
    pub(crate) fn open(data_dir: impl AsRef<Path>) -> Self {
        let path = data_dir.as_ref().join(PORT_FORWARDS_FILENAME);
        let mut loaded: HashMap<String, Vec<PortForwardRule>> = fs::read_to_string(&path)
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default();
        for list in loaded.values_mut() {
            for rule in list.iter_mut() {
                rule.active_connections = 0;
                rule.bytes_tx = 0;
                rule.bytes_rx = 0;
            }
        }
        Self {
            path,
            policy: RwLock::new(PortForwardPolicy::default()),
            rules: RwLock::new(loaded),
            tunnels: Mutex::new(HashMap::new()),
        }
    }

    #[cfg(test)]
    pub(crate) fn allow_target(&self, host: impl Into<String>, port: u16) -> Result<(), String> {
        validate_forward_target_port(port)?;
        self.policy
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .extra_target_whitelist
            .insert((host.into().trim().to_ascii_lowercase(), port));
        Ok(())
    }

    fn build_core_policy(&self) -> CorePortForwardPolicy {
        let mut core_policy = CorePortForwardPolicy::default();
        let guard = self.policy.read().unwrap_or_else(|e| e.into_inner());
        for (host, port) in &guard.extra_target_whitelist {
            if validate_forward_target_port(*port).is_ok() {
                if let Ok(updated) = core_policy.clone().with_allowed_target(host, *port) {
                    core_policy = updated;
                }
            }
        }
        core_policy
    }

    /// Validates rule fields and port/bind/target security policies WITHOUT persisting (C05, I05).
    pub(crate) fn validate_rule(
        &self,
        target_device_id: &str,
        rule: &mut PortForwardRule,
    ) -> Result<(), String> {
        let target = target_device_id.trim();
        if target.is_empty() {
            return Err("目标设备 ID 不能为空".to_string());
        }
        rule.name = rule.name.trim().to_string();
        if rule.name.is_empty() {
            return Err("端口映射规则名称不能为空".to_string());
        }
        if rule.local_port == 0 {
            return Err("本地监听端口必须在 1–65535 范围内".to_string());
        }

        // C05: Enforce shared reserved-port policy BEFORE any allowlist or loopback decision!
        validate_forward_target_port(rule.remote_port)?;

        // I05: Restrict local_bind strictly to 127.0.0.1 or ::1.
        rule.local_bind = normalize_and_validate_loopback_bind(&rule.local_bind)?;

        rule.remote_host = rule.remote_host.trim().to_string();
        if rule.remote_host.is_empty() {
            rule.remote_host = "127.0.0.1".to_string();
        }
        {
            let policy = self.policy.read().unwrap_or_else(|e| e.into_inner());
            if !policy.is_target_allowed(&rule.remote_host, rule.remote_port) {
                return Err(format!(
                    "目标地址 {}:{} 不在端口映射白名单内（默认仅允许映射目标主机回环地址 127.0.0.1 / ::1 且禁止保留端口）",
                    rule.remote_host, rule.remote_port
                ));
            }
        }

        if rule.id.trim().is_empty() {
            rule.id = Uuid::new_v4().to_string();
        } else {
            rule.id = rule.id.trim().to_string();
        }

        rule.active_connections = 0;
        rule.bytes_tx = 0;
        rule.bytes_rx = 0;

        let guard = self.rules.read().unwrap_or_else(|e| e.into_inner());
        if let Some(list) = guard.get(target) {
            let conflict = list.iter().any(|existing| {
                existing.id != rule.id
                    && existing.local_bind == rule.local_bind
                    && existing.local_port == rule.local_port
            });
            if conflict {
                return Err(format!(
                    "本地监听地址 {}:{} 已被其他映射规则占用",
                    rule.local_bind, rule.local_port
                ));
            }
        }
        Ok(())
    }

    fn persist_validated_rule(
        &self,
        target_device_id: &str,
        rule: PortForwardRule,
    ) -> Result<PortForwardRule, String> {
        let target = target_device_id.trim();
        let mut guard = self.rules.write().unwrap_or_else(|e| e.into_inner());
        let list = guard.entry(target.to_string()).or_default();
        if let Some(pos) = list.iter().position(|r| r.id == rule.id) {
            list[pos] = rule.clone();
        } else {
            list.push(rule.clone());
        }
        write_json_atomic(&self.path, &*guard, false)?;
        Ok(rule)
    }

    pub(crate) fn list(&self, target_device_id: &str) -> Result<Vec<PortForwardRule>, String> {
        let target = target_device_id.trim();
        if target.is_empty() {
            return Err("目标设备 ID 不能为空".to_string());
        }
        let mut rules = {
            let guard = self.rules.read().unwrap_or_else(|e| e.into_inner());
            guard.get(target).cloned().unwrap_or_default()
        };
        let active_client = {
            let guard = self.tunnels.lock().unwrap_or_else(|e| e.into_inner());
            guard
                .get(target)
                .filter(|t| !t.forward_client.is_closed())
                .map(|t| Arc::clone(&t.forward_client))
        };
        if let Some(client) = active_client {
            let live_listeners = client.listener_addrs();
            for rule in &mut rules {
                if let Some(stats) = client.local_stats(&rule.id) {
                    rule.active_connections = stats.active_connections;
                    rule.bytes_tx = stats.bytes_tx;
                    rule.bytes_rx = stats.bytes_rx;
                }
                if rule.enabled && !live_listeners.contains_key(&rule.id) {
                    rule.enabled = false;
                }
            }
        }
        Ok(rules)
    }

    /// Attaches a real core [`PortForwardClient`] over a `Forward` [`BusStream`], executes
    /// remote `upsert_rule`, starts the real local loopback TCP listener (`start_listener`),
    /// and ONLY persists/returns `enabled: true` when BOTH succeed (I05).
    pub(crate) async fn activate_rule_on_stream(
        &self,
        target_device_id: &str,
        mut rule: PortForwardRule,
        stream: BusStream,
        keep_bus: Option<(BusClient, BusStream)>,
        bus_session_id: Option<Uuid>,
        local_module_cancel_tx: Option<watch::Sender<bool>>,
        local_module_task: Option<tokio::task::JoinHandle<()>>,
    ) -> Result<(PortForwardRule, SocketAddr), String> {
        self.validate_rule(target_device_id, &mut rule)?;
        let target = target_device_id.trim().to_string();

        let (cancel_tx, cancel_rx) = watch::channel(false);
        let core_policy = self.build_core_policy();
        let client = Arc::new(
            PortForwardClient::with_policy_and_cancel(stream, core_policy, cancel_rx)
                .map_err(|err| format!("初始化核心端口映射控制器失败: {err}"))?,
        );

        let result = self
            .activate_rule_with_client(&target, rule, Arc::clone(&client))
            .await;

        match result {
            Ok((saved, local_addr)) => {
                let prev = {
                    let mut guard = self.tunnels.lock().unwrap_or_else(|e| e.into_inner());
                    guard.insert(
                        target,
                        ActivePeerForwardTunnel {
                            bus_session_id,
                            forward_client: client,
                            cancel_tx,
                            _keep_bus: keep_bus,
                            _local_module_cancel_tx: local_module_cancel_tx,
                            _local_module_task: local_module_task,
                        },
                    )
                };
                if let Some(old) = prev {
                    let _ = old.cancel_tx.send(true);
                    if let Some(tx) = old._local_module_cancel_tx {
                        let _ = tx.send(true);
                    }
                    old.forward_client.shutdown().await;
                    if let Some(t) = old._local_module_task {
                        t.abort();
                    }
                }
                Ok((saved, local_addr))
            }
            Err(err) => {
                let _ = cancel_tx.send(true);
                if let Some(tx) = local_module_cancel_tx {
                    let _ = tx.send(true);
                }
                client.shutdown().await;
                if let Some(t) = local_module_task {
                    t.abort();
                }
                Err(err)
            }
        }
    }

    async fn activate_rule_with_client(
        &self,
        target: &str,
        rule: PortForwardRule,
        client: Arc<PortForwardClient>,
    ) -> Result<(PortForwardRule, SocketAddr), String> {
        // 1. Remote upsert MUST succeed before we bind or persist `enabled: true`.
        client
            .upsert_rule(rule.clone())
            .await
            .map_err(|err| format!("远端端口映射规则下发失败（未启用规则）: {err}"))?;

        // 2. Real local loopback TCP listener MUST bind cleanly before persisting `enabled: true`.
        let handle = match client.start_listener(&rule).await {
            Ok(h) => h,
            Err(err) => {
                let _ = client.remove_rule(rule.id.clone()).await;
                return Err(format!("启动本地回环端口监听失败（未启用规则）: {err}"));
            }
        };
        let bound_addr = handle.local_addr();

        // 3. Persist `enabled: true` ONLY after BOTH remote upsert & local listener succeeded!
        let saved = match self.persist_validated_rule(target, rule.clone()) {
            Ok(s) => s,
            Err(err) => {
                let _ = client.stop_listener(&rule.id).await;
                let _ = client.remove_rule(rule.id.clone()).await;
                return Err(err);
            }
        };

        Ok((saved, bound_addr))
    }

    /// Reuses an existing active [`PortForwardClient`] for `target_device_id`, if alive.
    fn existing_active_client(&self, target_device_id: &str) -> Option<Arc<PortForwardClient>> {
        let guard = self.tunnels.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .get(target_device_id.trim())
            .filter(|t| !t.forward_client.is_closed())
            .map(|t| Arc::clone(&t.forward_client))
    }

    /// Activates an enabled rule against a local in-process core [`PortMappingModule`].
    async fn activate_local_loopback_rule(
        &self,
        target_device_id: &str,
        mut rule: PortForwardRule,
    ) -> Result<(PortForwardRule, SocketAddr), String> {
        self.validate_rule(target_device_id, &mut rule)?;
        let target = target_device_id.trim().to_string();

        if let Some(client) = self.existing_active_client(&target) {
            return self.activate_rule_with_client(&target, rule, client).await;
        }

        let core_policy = self.build_core_policy();
        let module = Arc::new(PortMappingModule::new(core_policy));
        let (host_stream, client_stream) = BusStream::pair(BusStreamKind::Forward, 64);
        let (module_cancel_tx, cancel_rx) = watch::channel(false);
        let (event_tx, _event_rx) = mpsc::channel(16);
        let ctx = Arc::new(BusinessContext {
            session_id: Uuid::new_v4(),
            attempt_id: None,
            peer_device_id: "local".to_string(),
            peer_spki_sha256: "local".to_string(),
            effective_permissions: SessionPermission {
                view: false,
                input: false,
                tools: ToolPermission {
                    port_mapping: true,
                    ..ToolPermission::none()
                },
            },
            host_capabilities: HostCapabilities::default(),
            cancel_rx,
            event_tx,
            transfer_sink: Arc::new(NoopTransferSink),
        });
        let module_task = tokio::spawn(async move {
            let _ = module.handle(ctx, host_stream).await;
        });

        self.activate_rule_on_stream(
            &target,
            rule,
            client_stream,
            None,
            None,
            Some(module_cancel_tx),
            Some(module_task),
        )
        .await
    }

    /// Disables an active rule's local listener and updates persisted config.
    pub(crate) async fn disable_and_persist_rule(
        &self,
        target_device_id: &str,
        mut rule: PortForwardRule,
    ) -> Result<PortForwardRule, String> {
        rule.enabled = false;
        self.validate_rule(target_device_id, &mut rule)?;
        if let Some(client) = self.existing_active_client(target_device_id) {
            let _ = client.stop_listener(&rule.id).await;
            let _ = client.upsert_rule(rule.clone()).await;
        }
        self.persist_validated_rule(target_device_id, rule)
    }

    pub(crate) async fn remove_async(
        &self,
        target_device_id: &str,
        rule_id: &str,
    ) -> Result<(), String> {
        let target = target_device_id.trim();
        let rid = rule_id.trim();
        if target.is_empty() || rid.is_empty() {
            return Err("目标设备 ID 与规则 ID 不能为空".to_string());
        }
        if let Some(client) = self.existing_active_client(target) {
            let _ = client.stop_listener(rid).await;
            let _ = client.remove_rule(rid.to_string()).await;
        }
        let mut guard = self.rules.write().unwrap_or_else(|e| e.into_inner());
        let Some(list) = guard.get_mut(target) else {
            return Err(format!("未找到设备 {target} 的端口映射规则 {rid}"));
        };
        let before = list.len();
        list.retain(|r| r.id != rid);
        if list.len() == before {
            return Err(format!("未找到端口映射规则 {rid}"));
        }
        if list.is_empty() {
            guard.remove(target);
        }
        write_json_atomic(&self.path, &*guard, false)?;
        Ok(())
    }

    pub(crate) async fn shutdown_for_bus_session(&self, bus_session_id: Uuid) {
        let victims: Vec<ActivePeerForwardTunnel> = {
            let mut guard = self.tunnels.lock().unwrap_or_else(|e| e.into_inner());
            let keys: Vec<String> = guard
                .iter()
                .filter(|(_, t)| t.bus_session_id == Some(bus_session_id))
                .map(|(k, _)| k.clone())
                .collect();
            keys.into_iter().filter_map(|k| guard.remove(&k)).collect()
        };
        for tunnel in victims {
            let _ = tunnel.cancel_tx.send(true);
            if let Some(tx) = tunnel._local_module_cancel_tx {
                let _ = tx.send(true);
            }
            tunnel.forward_client.shutdown().await;
            if let Some(t) = tunnel._local_module_task {
                t.abort();
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Subsystem D: Post-ACK Anti-Loop Clipboard + Real Inbound Subscription (I09)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct ClipboardStateSnapshotDto {
    pub(crate) enabled: bool,
    pub(crate) last_seq: u64,
    pub(crate) last_text_sha256: Option<String>,
    pub(crate) pending_files: Vec<ClipboardFileDescriptor>,
}

#[derive(Debug, Clone, Default)]
struct PeerClipboardState {
    enabled: bool,
    last_seq: u64,
    last_text_sha256: Option<String>,
    last_origin_device_id: Option<String>,
    /// Files offered BY THE REMOTE PEER via inbound `FileOffer` (pullable by `clipboard_request_files`).
    remote_offered_files: Vec<ClipboardFileDescriptor>,
    /// Files offered BY THIS LOCAL DEVICE via outbound `clipboard_offer_files` (NEVER returned as remote offers).
    local_offered_files: Vec<ClipboardFileDescriptor>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ClipboardOutboundPlan {
    SuppressedLoop { seq: u64, sha256: String },
    Dispatch { seq: u64, sha256: String },
}

#[derive(Debug, Clone)]
struct ClipboardAckReply {
    accepted: bool,
    reason: Option<String>,
}

struct ActiveClipboardSubscription {
    bus_session_id: Option<Uuid>,
    tx: mpsc::Sender<BusFrame>,
    pending_acks: Arc<Mutex<HashMap<u64, oneshot::Sender<ClipboardAckReply>>>>,
    shutdown_tx: watch::Sender<bool>,
}

pub(crate) struct DesktopClipboardManager {
    peers: Arc<RwLock<HashMap<String, PeerClipboardState>>>,
    subscriptions: Arc<Mutex<HashMap<String, ActiveClipboardSubscription>>>,
}

impl Drop for DesktopClipboardManager {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.subscriptions.lock() {
            for (_, sub) in guard.drain() {
                let _ = sub.shutdown_tx.send(true);
            }
        }
    }
}

impl DesktopClipboardManager {
    pub(crate) fn new() -> Self {
        Self {
            peers: Arc::new(RwLock::new(HashMap::new())),
            subscriptions: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub(crate) fn get_state(&self, target_device_id: Option<&str>) -> ClipboardStateSnapshotDto {
        let guard = self.peers.read().unwrap_or_else(|e| e.into_inner());
        let key = target_device_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("default");
        match guard.get(key) {
            Some(st) => ClipboardStateSnapshotDto {
                enabled: st.enabled,
                last_seq: st.last_seq,
                last_text_sha256: st.last_text_sha256.clone(),
                pending_files: st.remote_offered_files.clone(),
            },
            None => ClipboardStateSnapshotDto::default(),
        }
    }

    /// Evaluates anti-loop guard & size limit WITHOUT committing the hash (I09).
    /// Call [`Self::commit_outbound_text_acked`] ONLY AFTER remote bus `Ack { accepted: true }`!
    pub(crate) fn plan_outbound_text(
        &self,
        target_device_id: &str,
        text: &str,
    ) -> Result<ClipboardOutboundPlan, String> {
        let target = target_device_id.trim();
        if target.is_empty() {
            return Err("目标设备 ID 不能为空".to_string());
        }
        if text.len() > MAX_CLIPBOARD_TEXT_BYTES {
            return Err(format!(
                "剪贴板文本超过大小上限（最大 {} KiB），已拒绝同步以防内存溢出",
                MAX_CLIPBOARD_TEXT_BYTES / 1024
            ));
        }

        let digest = sha256_hex(text.as_bytes());
        let guard = self.peers.read().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = guard.get(target) {
            if entry.last_text_sha256.as_deref() == Some(digest.as_str()) {
                return Ok(ClipboardOutboundPlan::SuppressedLoop {
                    seq: entry.last_seq,
                    sha256: digest,
                });
            }
            let next_seq = entry.last_seq.saturating_add(1);
            return Ok(ClipboardOutboundPlan::Dispatch {
                seq: next_seq,
                sha256: digest,
            });
        }
        Ok(ClipboardOutboundPlan::Dispatch {
            seq: 1,
            sha256: digest,
        })
    }

    /// Commits outbound anti-loop digest ONLY AFTER confirmed remote `Ack { accepted: true }` (I09).
    /// Guards against clobbering a newer inbound clipboard state that arrived with a higher sequence.
    pub(crate) fn commit_outbound_text_acked(
        &self,
        target_device_id: &str,
        local_device_id: &str,
        seq: u64,
        sha256: String,
    ) {
        let mut guard = self.peers.write().unwrap_or_else(|e| e.into_inner());
        let entry = guard.entry(target_device_id.trim().to_string()).or_default();
        entry.enabled = true;
        if seq >= entry.last_seq {
            entry.last_seq = seq;
            entry.last_text_sha256 = Some(sha256);
            entry.last_origin_device_id = Some(local_device_id.to_string());
        }
    }

    fn validate_file_descriptors(files: &[ClipboardFileDescriptor]) -> Result<(), String> {
        if files.is_empty() {
            return Err("剪贴板文件列表不能为空".to_string());
        }
        if files.len() > MAX_CLIPBOARD_PENDING_FILES {
            return Err(format!(
                "单次剪贴板文件数量超过上限（最多 {MAX_CLIPBOARD_PENDING_FILES} 项）"
            ));
        }
        for file in files {
            if file.id.trim().is_empty() {
                return Err("剪贴板文件描述符缺少有效 id".to_string());
            }
            validate_safe_file_name(&file.name)?;
        }
        Ok(())
    }

    /// Computes next outbound sequence for a local `FileOffer` without mutating remote offers.
    pub(crate) fn plan_local_file_offer(
        &self,
        target_device_id: &str,
        files: &[ClipboardFileDescriptor],
    ) -> Result<u64, String> {
        let target = target_device_id.trim();
        if target.is_empty() {
            return Err("目标设备 ID 不能为空".to_string());
        }
        Self::validate_file_descriptors(files)?;
        let guard = self.peers.read().unwrap_or_else(|e| e.into_inner());
        let next_seq = guard
            .get(target)
            .map(|e| e.last_seq.saturating_add(1))
            .unwrap_or(1);
        Ok(next_seq)
    }

    /// Records locally offered files (kept strictly separate from remote peer offers) (I09).
    pub(crate) fn commit_local_file_offer(
        &self,
        target_device_id: &str,
        seq: u64,
        files: Vec<ClipboardFileDescriptor>,
    ) {
        let mut guard = self.peers.write().unwrap_or_else(|e| e.into_inner());
        let entry = guard.entry(target_device_id.trim().to_string()).or_default();
        entry.enabled = true;
        entry.last_seq = entry.last_seq.max(seq);
        entry.local_offered_files = files;
    }

    /// Resolves requested file descriptors STRICTLY against the remote peer's offered descriptors
    /// (`remote_offered_files`), NEVER against our own locally offered descriptors (I09).
    pub(crate) fn resolve_remote_requested_descriptors(
        &self,
        target_device_id: &str,
        descriptor_ids: &[String],
    ) -> Result<Vec<ClipboardFileDescriptor>, String> {
        let target = target_device_id.trim();
        if target.is_empty() {
            return Err("目标设备 ID 不能为空".to_string());
        }
        if descriptor_ids.is_empty() {
            return Err("请至少选择一个剪贴板文件描述符".to_string());
        }
        let guard = self.peers.read().unwrap_or_else(|e| e.into_inner());
        let entry = guard
            .get(target)
            .ok_or_else(|| "当前没有来自远端设备的待拉取剪贴板文件".to_string())?;
        if entry.remote_offered_files.is_empty() {
            return Err("远端设备尚未通告可拉取的剪贴板文件".to_string());
        }
        let mut resolved = Vec::with_capacity(descriptor_ids.len());
        for wanted in descriptor_ids {
            let trimmed = wanted.trim();
            let desc = entry
                .remote_offered_files
                .iter()
                .find(|f| f.id == trimmed)
                .ok_or_else(|| format!("未在远端剪贴板文件通告中找到描述符: {trimmed}"))?;
            resolved.push(desc.clone());
        }
        Ok(resolved)
    }

    /// Attaches a real live bidirectional `:48191` `Clipboard` stream subscription for `target_device_id`
    /// that processes inbound `TextUpdate`, `FileOffer`, and `Ack` frames continuously (I09).
    pub(crate) fn attach_subscription_stream(
        &self,
        target_device_id: String,
        local_device_id: String,
        stream: BusStream,
        keep_bus: Option<(BusClient, BusStream)>,
        bus_session_id: Option<Uuid>,
        app_handle: Option<AppHandle>,
    ) {
        let target = target_device_id.trim().to_string();
        let (_, tx, mut rx) = stream.split();
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let pending_acks: Arc<Mutex<HashMap<u64, oneshot::Sender<ClipboardAckReply>>>> =
            Arc::new(Mutex::new(HashMap::new()));

        let prev = {
            let mut guard = self.subscriptions.lock().unwrap_or_else(|e| e.into_inner());
            guard.insert(
                target.clone(),
                ActiveClipboardSubscription {
                    bus_session_id,
                    tx: tx.clone(),
                    pending_acks: Arc::clone(&pending_acks),
                    shutdown_tx: shutdown_tx.clone(),
                },
            )
        };
        if let Some(old) = prev {
            let _ = old.shutdown_tx.send(true);
        }

        let peers_ref = Arc::clone(&self.peers);
        let subs_ref = Arc::clone(&self.subscriptions);
        let acks_ref = Arc::clone(&pending_acks);
        let tx_reply = tx;
        tokio::spawn(async move {
            let _keep_bus = keep_bus;
            loop {
                tokio::select! {
                    biased;
                    _ = wait_watch_true(&mut shutdown_rx) => break,
                    maybe_frame = rx.recv() => {
                        let Some(frame) = maybe_frame else {
                            break;
                        };
                        let BusFrame::Clipboard(msg) = frame else {
                            continue;
                        };
                        match msg {
                            ClipboardMessage::TextUpdate {
                                origin_device_id,
                                seq,
                                sha256,
                                text,
                            } => {
                                let ack = if origin_device_id.trim().is_empty() {
                                    ClipboardMessage::Ack {
                                        seq,
                                        accepted: false,
                                        reason: Some("缺少 origin_device_id".to_string()),
                                    }
                                } else if !local_device_id.is_empty() && origin_device_id == local_device_id {
                                    ClipboardMessage::Ack {
                                        seq,
                                        accepted: false,
                                        reason: Some("防回环忽略源自本机的剪贴板帧".to_string()),
                                    }
                                } else if text.len() > MAX_CLIPBOARD_TEXT_BYTES {
                                    ClipboardMessage::Ack {
                                        seq,
                                        accepted: false,
                                        reason: Some("入站剪贴板文本超过 1 MiB 限制".to_string()),
                                    }
                                } else if !sha256.eq_ignore_ascii_case(&sha256_hex(text.as_bytes())) {
                                    ClipboardMessage::Ack {
                                        seq,
                                        accepted: false,
                                        reason: Some("入站剪贴板 SHA-256 校验失败".to_string()),
                                    }
                                } else {
                                    let mut guard = peers_ref.write().unwrap_or_else(|e| e.into_inner());
                                    let entry = guard.entry(target.clone()).or_default();
                                    let actual_hash = sha256_hex(text.as_bytes());
                                    let is_dup = entry.last_text_sha256.as_deref() == Some(actual_hash.as_str())
                                        && entry.last_origin_device_id.as_deref() == Some(origin_device_id.as_str());
                                    if !is_dup {
                                        entry.enabled = true;
                                        entry.last_seq = entry.last_seq.max(seq);
                                        entry.last_text_sha256 = Some(actual_hash.clone());
                                        entry.last_origin_device_id = Some(origin_device_id.clone());
                                    }
                                    drop(guard);
                                    if let Some(ref app) = app_handle {
                                        let _ = app.emit(
                                            CLIPBOARD_UPDATED_EVENT,
                                            json!({
                                                "target_device_id": target,
                                                "origin_device_id": origin_device_id,
                                                "seq": seq,
                                                "kind": "text",
                                                "sha256": actual_hash,
                                            }),
                                        );
                                    }
                                    ClipboardMessage::Ack {
                                        seq,
                                        accepted: true,
                                        reason: None,
                                    }
                                };
                                let _ = tx_reply.send(BusFrame::Clipboard(ack)).await;
                            }
                            ClipboardMessage::FileOffer {
                                origin_device_id,
                                seq,
                                files,
                            } => {
                                let ack = if origin_device_id.trim().is_empty()
                                    || (!local_device_id.is_empty() && origin_device_id == local_device_id)
                                {
                                    ClipboardMessage::Ack {
                                        seq,
                                        accepted: false,
                                        reason: Some("防回环忽略无效或源自本机的文件通告".to_string()),
                                    }
                                } else if let Err(reason) = Self::validate_file_descriptors(&files) {
                                    ClipboardMessage::Ack {
                                        seq,
                                        accepted: false,
                                        reason: Some(reason),
                                    }
                                } else {
                                    {
                                        let mut guard = peers_ref.write().unwrap_or_else(|e| e.into_inner());
                                        let entry = guard.entry(target.clone()).or_default();
                                        entry.enabled = true;
                                        entry.last_seq = entry.last_seq.max(seq);
                                        entry.last_origin_device_id = Some(origin_device_id.clone());
                                        entry.remote_offered_files = files.clone();
                                    }
                                    if let Some(ref app) = app_handle {
                                        let _ = app.emit(
                                            CLIPBOARD_UPDATED_EVENT,
                                            json!({
                                                "target_device_id": target,
                                                "origin_device_id": origin_device_id,
                                                "seq": seq,
                                                "kind": "file_offer",
                                                "files": files,
                                            }),
                                        );
                                    }
                                    ClipboardMessage::Ack {
                                        seq,
                                        accepted: true,
                                        reason: None,
                                    }
                                };
                                let _ = tx_reply.send(BusFrame::Clipboard(ack)).await;
                            }
                            ClipboardMessage::Ack {
                                seq,
                                accepted,
                                reason,
                            } => {
                                let waiter = acks_ref
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .remove(&seq);
                                if let Some(tx_ack) = waiter {
                                    let _ = tx_ack.send(ClipboardAckReply { accepted, reason });
                                }
                            }
                            ClipboardMessage::FileRequest { .. } => {}
                        }
                    }
                }
            }

            // Cleanup pending ack waiters & subscription slot on disconnect.
            acks_ref.lock().unwrap_or_else(|e| e.into_inner()).clear();
            let mut guard = subs_ref.lock().unwrap_or_else(|e| e.into_inner());
            if guard
                .get(&target)
                .is_some_and(|s| s.tx.same_channel(&tx_reply))
            {
                guard.remove(&target);
            }
        });
    }

    pub(crate) fn has_live_subscription(&self, target_device_id: &str) -> bool {
        let guard = self.subscriptions.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .get(target_device_id.trim())
            .is_some_and(|sub| !sub.tx.is_closed())
    }

    /// Sends a clipboard frame on the live peer subscription and awaits its remote `Ack`.
    pub(crate) async fn send_and_await_ack(
        &self,
        target_device_id: &str,
        seq: u64,
        msg: ClipboardMessage,
    ) -> Result<(), String> {
        let (tx, ack_rx) = {
            let guard = self.subscriptions.lock().unwrap_or_else(|e| e.into_inner());
            let sub = guard
                .get(target_device_id.trim())
                .filter(|s| !s.tx.is_closed())
                .ok_or_else(|| "当前没有活跃的对端剪贴板订阅流".to_string())?;
            let (ack_tx, ack_rx) = oneshot::channel();
            sub.pending_acks
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(seq, ack_tx);
            (sub.tx.clone(), ack_rx)
        };

        if let Err(err) = tx.send(BusFrame::Clipboard(msg)).await {
            if let Some(sub) = self
                .subscriptions
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(target_device_id.trim())
            {
                sub.pending_acks
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&seq);
            }
            return Err(format!("发送剪贴板帧失败: {err}"));
        }

        match tokio::time::timeout(Duration::from_secs(5), ack_rx).await {
            Ok(Ok(ClipboardAckReply { accepted: true, .. })) => Ok(()),
            Ok(Ok(ClipboardAckReply {
                accepted: false,
                reason,
            })) => Err(reason.unwrap_or_else(|| "对端拒绝剪贴板同步请求".to_string())),
            Ok(Err(_)) => Err("对端剪贴板通道在确认前已关闭".to_string()),
            Err(_) => {
                if let Some(sub) = self
                    .subscriptions
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(target_device_id.trim())
                {
                    sub.pending_acks
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&seq);
                }
                Err("等待对端剪贴板同步确认超时".to_string())
            }
        }
    }

    pub(crate) async fn send_fire_and_forget(
        &self,
        target_device_id: &str,
        msg: ClipboardMessage,
    ) -> Result<(), String> {
        let tx = {
            let guard = self.subscriptions.lock().unwrap_or_else(|e| e.into_inner());
            guard
                .get(target_device_id.trim())
                .filter(|s| !s.tx.is_closed())
                .map(|s| s.tx.clone())
        };
        if let Some(tx) = tx {
            tx.send(BusFrame::Clipboard(msg))
                .await
                .map_err(|_| "剪贴板通道已关闭".to_string())?;
        }
        Ok(())
    }

    /// Sends text over a live subscription and commits the anti-loop hash ONLY if `Ack { accepted: true }` (I09).
    #[cfg(test)]
    pub(crate) async fn dispatch_text_over_subscription(
        &self,
        target_device_id: &str,
        local_device_id: &str,
        text: String,
    ) -> Result<bool, String> {
        let plan = self.plan_outbound_text(target_device_id, &text)?;
        let ClipboardOutboundPlan::Dispatch { seq, sha256 } = plan else {
            return Ok(false);
        };
        self.send_and_await_ack(
            target_device_id,
            seq,
            ClipboardMessage::TextUpdate {
                origin_device_id: local_device_id.to_string(),
                seq,
                sha256: sha256.clone(),
                text,
            },
        )
        .await?;
        self.commit_outbound_text_acked(target_device_id, local_device_id, seq, sha256);
        Ok(true)
    }

    pub(crate) fn close_for_bus_session(&self, bus_session_id: Uuid) {
        let mut guard = self.subscriptions.lock().unwrap_or_else(|e| e.into_inner());
        let keys: Vec<String> = guard
            .iter()
            .filter(|(_, s)| s.bus_session_id == Some(bus_session_id))
            .map(|(k, _)| k.clone())
            .collect();
        for k in keys {
            if let Some(sub) = guard.remove(&k) {
                let _ = sub.shutdown_tx.send(true);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Subsystem E: Unified Remote Assist Tickets, Redeemed Grants & Targeted Expiry (C12, C13, I16)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct LocalAssistTicketEntry {
    ticket: AssistCodeTicket,
    issued_remotely: bool,
    redeemed: bool,
    revoked: bool,
    redeemed_session_id: Option<Uuid>,
    redeemed_by_spki: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ActiveHostedAssistSession {
    pub(crate) assist_id: Uuid,
    pub(crate) session_id: Uuid,
    pub(crate) controller_spki_sha256: String,
    pub(crate) allowed_permissions: SessionPermission,
    pub(crate) expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExpiredAssistSession {
    pub(crate) assist_id: Uuid,
    pub(crate) session_id: Option<Uuid>,
    pub(crate) target_device_id: Option<String>,
    pub(crate) controller_spki_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RevokedAssistTicketInfo {
    pub(crate) assist_id: Uuid,
    pub(crate) issued_remotely: bool,
    pub(crate) session_id: Option<Uuid>,
    pub(crate) target_device_id: Option<String>,
    pub(crate) controller_spki_sha256: Option<String>,
}

#[derive(Debug, Default)]
struct AssistInner {
    tickets: HashMap<Uuid, LocalAssistTicketEntry>,
    /// Controller-side active redeemed assist responses keyed by `target_device_id` (C02/C03/C12).
    redeemed_grants_by_target: HashMap<String, AssistRedeemResponse>,
    failed_attempts: HashMap<String, (u32, Option<Instant>)>,
    global_failed_attempts: u32,
    global_lockout_until: Option<Instant>,
}

pub(crate) struct DesktopAssistManager {
    inner: Mutex<AssistInner>,
}

impl DesktopAssistManager {
    pub(crate) fn new() -> Self {
        Self {
            inner: Mutex::new(AssistInner::default()),
        }
    }

    pub(crate) fn compute_nine_digit_code(device_id: &str, spki_sha256: Option<&str>) -> String {
        let seed = format!(
            "linkpulse-assist-v1:{}:{}",
            device_id.trim(),
            spki_sha256.unwrap_or("").trim().to_ascii_lowercase()
        );
        let digest = sha256_bytes(seed.as_bytes());
        let num = u64::from_be_bytes([
            digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
        ]);
        format!("{:09}", 100_000_000 + (num % 900_000_000))
    }

    pub(crate) fn normalize_nine_digit_code(raw: &str) -> Result<String, String> {
        let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
        if digits.len() != 9 {
            return Err("远程协助设备码必须为 9 位数字".to_string());
        }
        Ok(digits)
    }

    fn generate_random_temp_code() -> String {
        let mut bytes = [0u8; ASSIST_TEMP_CODE_LEN];
        OsRng.fill_bytes(&mut bytes);
        bytes
            .iter()
            .map(|b| ASSIST_ALPHABET[(*b as usize) % ASSIST_ALPHABET.len()] as char)
            .collect()
    }

    fn generate_random_grant_token() -> String {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        let mut out = String::with_capacity(64);
        for b in bytes {
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }

    pub(crate) fn identity(
        &self,
        device_id: &str,
        spki_sha256: Option<String>,
        allow_assist: bool,
        code_mode: AssistCodeMode,
    ) -> AssistDeviceIdentity {
        let nine_digit_code = Self::compute_nine_digit_code(device_id, spki_sha256.as_deref());
        AssistDeviceIdentity {
            device_id: device_id.to_string(),
            nine_digit_code,
            spki_sha256,
            allow_assist,
            code_mode,
        }
    }

    /// Stores a controller-side redeemed `AssistRedeemResponse` for `:48191` SPKI pinning (C02),
    /// bus grant forwarding (C03), and expiry reaping (C13).
    pub(crate) fn store_redeemed_grant(&self, resp: AssistRedeemResponse) {
        let target = resp.target_device_id.trim().to_string();
        if target.is_empty() {
            return;
        }
        let now = Utc::now();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .redeemed_grants_by_target
            .retain(|_, r| !r.grant.revoked && r.grant.expires_at > now);
        guard.redeemed_grants_by_target.insert(target, resp);
    }

    /// Returns an active, unexpired, non-revoked redeemed assist response for `target_device_id`.
    pub(crate) fn active_redeemed_grant(
        &self,
        target_device_id: &str,
        now: DateTime<Utc>,
    ) -> Option<AssistRedeemResponse> {
        let target = target_device_id.trim();
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .redeemed_grants_by_target
            .get(target)
            .filter(|r| !r.grant.revoked && r.grant.expires_at > now)
            .cloned()
    }

    /// Records a ticket issued via Control Server so expiry reaper & revoke track it cleanly.
    pub(crate) fn record_remote_issued_ticket(&self, ticket: &AssistCodeTicket) {
        let now = Utc::now();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .tickets
            .retain(|_, entry| !entry.revoked && entry.ticket.expires_at > now);
        guard.tickets.insert(
            ticket.assist_id,
            LocalAssistTicketEntry {
                ticket: ticket.clone(),
                issued_remotely: true,
                redeemed: false,
                revoked: false,
                redeemed_session_id: None,
                redeemed_by_spki: None,
            },
        );
    }

    /// Returns currently active redeemed host-side assist sessions (for I18 directional send-float gate).
    pub(crate) fn active_hosted_sessions(&self, now: DateTime<Utc>) -> Vec<ActiveHostedAssistSession> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .tickets
            .values()
            .filter_map(|entry| {
                if entry.revoked || !entry.redeemed || entry.ticket.expires_at <= now {
                    return None;
                }
                Some(ActiveHostedAssistSession {
                    assist_id: entry.ticket.assist_id,
                    session_id: entry.redeemed_session_id?,
                    controller_spki_sha256: entry.redeemed_by_spki.clone()?,
                    allowed_permissions: entry.ticket.allowed_permissions,
                    expires_at: entry.ticket.expires_at,
                })
            })
            .collect()
    }

    /// Reaps BOTH expired host-issued tickets AND expired controller-side redeemed assist grants (C13).
    pub(crate) fn reap_expired(&self, now: DateTime<Utc>) -> Vec<ExpiredAssistSession> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut expired = Vec::new();
        guard.tickets.retain(|_, entry| {
            if entry.revoked {
                return false;
            }
            if entry.ticket.expires_at <= now {
                expired.push(ExpiredAssistSession {
                    assist_id: entry.ticket.assist_id,
                    session_id: entry.redeemed_session_id,
                    target_device_id: Some(entry.ticket.device_id.clone()),
                    controller_spki_sha256: entry.redeemed_by_spki.clone(),
                });
                return false;
            }
            true
        });
        guard.redeemed_grants_by_target.retain(|_, resp| {
            if resp.grant.revoked || resp.grant.expires_at <= now {
                if !expired.iter().any(|e| e.assist_id == resp.assist_id) {
                    expired.push(ExpiredAssistSession {
                        assist_id: resp.assist_id,
                        session_id: Some(resp.grant.session_id),
                        target_device_id: Some(resp.target_device_id.clone()),
                        controller_spki_sha256: resp.grant.controller_spki_sha256.clone(),
                    });
                }
                return false;
            }
            true
        });
        expired
    }

    pub(crate) fn normalize_ticket_request(
        allow_assist: bool,
        allow_assist_file_transfer: bool,
        code_mode: AssistCodeMode,
        mut allowed_permissions: SessionPermission,
        max_duration_secs: u64,
    ) -> Result<SessionPermission, String> {
        if !allow_assist {
            return Err("本机未开启「允许他人远程协助」，无法签发临时协助票据".to_string());
        }
        if code_mode == AssistCodeMode::ManualOnly {
            return Err("当前远程协助模式为「仅手动确认」，不允许签发自动临时验证码".to_string());
        }
        if !(MIN_ASSIST_DURATION_SECS..=MAX_ASSIST_DURATION_SECS).contains(&max_duration_secs) {
            return Err(format!(
                "协助票据有效时长必须在 {MIN_ASSIST_DURATION_SECS}–{MAX_ASSIST_DURATION_SECS} 秒范围内"
            ));
        }
        if !allow_assist_file_transfer {
            allowed_permissions.tools.file_upload = false;
            allowed_permissions.tools.file_download = false;
        }
        if !allowed_permissions.view && !allowed_permissions.tools.has_any() {
            allowed_permissions = SessionPermission::view_only();
        }
        Ok(allowed_permissions)
    }

    pub(crate) fn create_ticket(
        &self,
        device_id: &str,
        spki_sha256: Option<&str>,
        allow_assist: bool,
        allow_assist_file_transfer: bool,
        code_mode: AssistCodeMode,
        allowed_permissions: SessionPermission,
        max_duration_secs: u64,
        now: DateTime<Utc>,
    ) -> Result<AssistCodeTicket, String> {
        let effective_perms = Self::normalize_ticket_request(
            allow_assist,
            allow_assist_file_transfer,
            code_mode,
            allowed_permissions,
            max_duration_secs,
        )?;
        self.create_ticket_with_exact_ttl(
            device_id,
            spki_sha256,
            effective_perms,
            ChronoDuration::seconds(max_duration_secs as i64),
            max_duration_secs,
            now,
        )
    }

    pub(crate) fn create_ticket_with_exact_ttl(
        &self,
        device_id: &str,
        spki_sha256: Option<&str>,
        allowed_permissions: SessionPermission,
        ttl: ChronoDuration,
        max_duration_secs: u64,
        now: DateTime<Utc>,
    ) -> Result<AssistCodeTicket, String> {
        let nine_digit_code = Self::compute_nine_digit_code(device_id, spki_sha256);
        let assist_id = Uuid::new_v4();
        let temp_code = Self::generate_random_temp_code();
        let expires_at = now + ttl;

        let ticket = AssistCodeTicket {
            assist_id,
            device_id: device_id.to_string(),
            nine_digit_code,
            temp_code,
            expires_at,
            allowed_permissions,
            max_duration_secs,
        };

        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .tickets
            .retain(|_, entry| !entry.revoked && entry.ticket.expires_at > now);
        guard.tickets.insert(
            assist_id,
            LocalAssistTicketEntry {
                ticket: ticket.clone(),
                issued_remotely: false,
                redeemed: false,
                revoked: false,
                redeemed_session_id: None,
                redeemed_by_spki: None,
            },
        );
        Ok(ticket)
    }

    pub(crate) fn redeem_local(
        &self,
        request: &AssistRedeemRequest,
        local_device_id: &str,
        local_spki_sha256: Option<String>,
        allow_assist: bool,
        now: DateTime<Utc>,
    ) -> Result<AssistRedeemResponse, String> {
        if !allow_assist {
            return Err("目标设备已关闭「允许他人远程协助」".to_string());
        }
        if request.controller_device_id.trim().is_empty()
            || request.controller_name.trim().is_empty()
        {
            return Err("主控端设备 ID 与设备名称不能为空".to_string());
        }
        let norm_controller_spki = normalize_spki_sha256(&request.controller_spki_sha256)
            .map_err(|_| "主控端证书 SPKI 指纹无效（必须为完整 64 位十六进制）".to_string())?;
        let norm_code = Self::normalize_nine_digit_code(&request.nine_digit_code)?;
        let expected_local_code =
            Self::compute_nine_digit_code(local_device_id, local_spki_sha256.as_deref());
        if norm_code != expected_local_code {
            return Err("9 位协助码与本机不匹配".to_string());
        }

        let temp_code = request.temp_code.trim().to_ascii_uppercase();
        if temp_code.len() < 4 {
            return Err("临时验证码格式无效".to_string());
        }

        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());

        let instant_now = Instant::now();
        if let Some(until) = guard.global_lockout_until {
            if instant_now < until {
                let remain = until.saturating_duration_since(instant_now).as_secs().max(1);
                return Err(format!("远程协助验证请求过于频繁，请 {remain} 秒后再试"));
            }
        }
        if let Some((_, Some(until))) = guard.failed_attempts.get(&norm_controller_spki) {
            if instant_now < *until {
                let remain = until.saturating_duration_since(instant_now).as_secs().max(1);
                return Err(format!("协助验证码错误次数过多，请 {remain} 秒后再试"));
            }
        }

        let matched_id = guard
            .tickets
            .iter()
            .find(|(_, entry)| {
                !entry.revoked
                    && entry.ticket.expires_at > now
                    && constant_time_eq(entry.ticket.temp_code.as_bytes(), temp_code.as_bytes())
            })
            .map(|(id, _)| *id);

        let Some(assist_id) = matched_id else {
            guard.global_failed_attempts = guard.global_failed_attempts.saturating_add(1);
            if guard.global_failed_attempts >= MAX_ASSIST_FAILED_ATTEMPTS * 4 {
                guard.global_lockout_until =
                    Some(Instant::now() + Duration::from_secs(ASSIST_LOCKOUT_SECS));
                guard.global_failed_attempts = 0;
            }
            let (count, lockout) = guard
                .failed_attempts
                .entry(norm_controller_spki)
                .or_insert((0, None));
            *count = count.saturating_add(1);
            if *count >= MAX_ASSIST_FAILED_ATTEMPTS {
                *lockout = Some(Instant::now() + Duration::from_secs(ASSIST_LOCKOUT_SECS));
                *count = 0;
            }
            return Err("临时协助验证码无效、已过期或已被撤销".to_string());
        };

        let entry = guard
            .tickets
            .get_mut(&assist_id)
            .ok_or_else(|| "协助票据状态异常".to_string())?;
        if entry.redeemed {
            return Err("该临时协助票据已被使用（一次性票据禁止重放）".to_string());
        }

        let session_id = Uuid::new_v4();
        let grant = SessionGrant {
            session_id,
            target_device_id: local_device_id.to_string(),
            token: Self::generate_random_grant_token(),
            expires_at: entry.ticket.expires_at,
            candidates: Vec::new(),
            controller_spki_sha256: Some(norm_controller_spki.clone()),
            allowed_permissions: entry.ticket.allowed_permissions,
            revoked: false,
        };

        entry.redeemed = true;
        entry.redeemed_session_id = Some(session_id);
        entry.redeemed_by_spki = Some(norm_controller_spki.clone());
        guard.failed_attempts.remove(&norm_controller_spki);

        Ok(AssistRedeemResponse {
            assist_id,
            target_device_id: local_device_id.to_string(),
            target_spki_sha256: local_spki_sha256,
            grant,
        })
    }

    /// Revokes ONLY the specified assist ticket / redeemed grant and returns its targeted session info (I16).
    pub(crate) fn revoke_ticket(&self, assist_id: Uuid) -> Result<RevokedAssistTicketInfo, String> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let local_removed = guard.tickets.remove(&assist_id);
        let redeemed_key = guard
            .redeemed_grants_by_target
            .iter()
            .find(|(_, resp)| resp.assist_id == assist_id)
            .map(|(k, _)| k.clone());
        let redeemed_removed = redeemed_key
            .and_then(|k| guard.redeemed_grants_by_target.remove(&k));

        match (local_removed, redeemed_removed) {
            (Some(mut entry), redeemed_opt) => {
                entry.revoked = true;
                let session_id = entry
                    .redeemed_session_id
                    .or_else(|| redeemed_opt.as_ref().map(|r| r.grant.session_id));
                let target_device_id = redeemed_opt
                    .as_ref()
                    .map(|r| r.target_device_id.clone())
                    .or_else(|| Some(entry.ticket.device_id));
                let controller_spki_sha256 = entry.redeemed_by_spki.or_else(|| {
                    redeemed_opt
                        .as_ref()
                        .and_then(|r| r.grant.controller_spki_sha256.clone())
                });
                Ok(RevokedAssistTicketInfo {
                    assist_id,
                    issued_remotely: entry.issued_remotely,
                    session_id,
                    target_device_id,
                    controller_spki_sha256,
                })
            }
            (None, Some(resp)) => Ok(RevokedAssistTicketInfo {
                assist_id,
                issued_remotely: true,
                session_id: Some(resp.grant.session_id),
                target_device_id: Some(resp.target_device_id),
                controller_spki_sha256: resp.grant.controller_spki_sha256,
            }),
            (None, None) => Err(format!(
                "未找到远程协助票据 {assist_id}（可能已过期或已撤销）"
            )),
        }
    }

    /// Removes any ticket or redeemed grant associated with a server-pushed `session_id` or `assist_id`.
    pub(crate) fn remove_by_session_or_assist(
        &self,
        session_id: Uuid,
        assist_id: Option<Uuid>,
    ) -> Option<String> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut found_spki = None;
        guard.tickets.retain(|aid, entry| {
            let matches = entry.redeemed_session_id == Some(session_id)
                || assist_id.is_some_and(|wanted| *aid == wanted);
            if matches && found_spki.is_none() {
                found_spki = entry.redeemed_by_spki.clone();
            }
            !matches
        });
        guard.redeemed_grants_by_target.retain(|_, resp| {
            let matches = resp.grant.session_id == session_id
                || assist_id.is_some_and(|wanted| resp.assist_id == wanted);
            if matches && found_spki.is_none() {
                found_spki = resp.grant.controller_spki_sha256.clone();
            }
            !matches
        });
        found_spki
    }

    /// Revokes all active assist tickets (e.g., when user disables `allow_assist`), returning
    /// targeted per-session records so callers NEVER wipe persistent controller trust (I16).
    pub(crate) fn revoke_all(&self) -> Vec<RevokedAssistTicketInfo> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        for (_, entry) in guard.tickets.drain() {
            out.push(RevokedAssistTicketInfo {
                assist_id: entry.ticket.assist_id,
                issued_remotely: entry.issued_remotely,
                session_id: entry.redeemed_session_id,
                target_device_id: Some(entry.ticket.device_id),
                controller_spki_sha256: entry.redeemed_by_spki,
            });
        }
        out
    }
}

// ---------------------------------------------------------------------------
// Subsystem F: Account-Scoped Partner Favorites & Device Remarks Store (C15)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct PartnerFavoriteInput {
    device_id: String,
    #[serde(default)]
    nine_digit_code: Option<String>,
    name: String,
    #[serde(default)]
    remark: Option<String>,
    os: DeviceOs,
    #[serde(default)]
    spki_sha256: Option<String>,
    #[serde(default)]
    added_at: Option<DateTime<Utc>>,
}

#[derive(Debug)]
struct ScopedPartnerCache {
    active_scope: String,
    favorites: Vec<PartnerFavorite>,
    remarks: HashMap<String, String>,
}

/// Computes the isolated storage scope key for an account (C15):
/// - Authenticated `account_id` -> lowercase SHA-256 hex digest (`<64hex>`)
/// - Unauthenticated / logged out -> `"local_offline"`
pub(crate) fn partner_account_scope_key(account_id: Option<&str>) -> String {
    match account_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(id) => sha256_hex(id.as_bytes()),
        None => "local_offline".to_string(),
    }
}

/// Strictly account-scoped favorites & remarks store (C15).
///
/// Storage files are named `favorites_<scope>.json` and `remarks_<scope>.json` inside `data_dir`.
/// Every read/write verifies the current `account_id`; account switch or logout immediately
/// clears and reloads in-memory caches so Account B NEVER observes Account A's data.
pub(crate) struct DesktopPartnerStore {
    data_dir: PathBuf,
    cache: RwLock<ScopedPartnerCache>,
}

impl DesktopPartnerStore {
    pub(crate) fn open(data_dir: impl AsRef<Path>) -> Self {
        let dir = data_dir.as_ref().to_path_buf();
        let initial_scope = partner_account_scope_key(None);
        let (favorites, remarks) = Self::load_scope_files(&dir, &initial_scope);
        Self {
            data_dir: dir,
            cache: RwLock::new(ScopedPartnerCache {
                active_scope: initial_scope,
                favorites,
                remarks,
            }),
        }
    }

    #[cfg(test)]
    pub(crate) fn favorites_path_for_account(&self, account_id: Option<&str>) -> PathBuf {
        let scope = partner_account_scope_key(account_id);
        Self::favorites_path_for_scope(&self.data_dir, &scope)
    }

    #[cfg(test)]
    pub(crate) fn remarks_path_for_account(&self, account_id: Option<&str>) -> PathBuf {
        let scope = partner_account_scope_key(account_id);
        Self::remarks_path_for_scope(&self.data_dir, &scope)
    }

    fn favorites_path_for_scope(data_dir: &Path, scope: &str) -> PathBuf {
        data_dir.join(format!("favorites_{scope}.json"))
    }

    fn remarks_path_for_scope(data_dir: &Path, scope: &str) -> PathBuf {
        data_dir.join(format!("remarks_{scope}.json"))
    }

    fn load_scope_files(
        data_dir: &Path,
        scope: &str,
    ) -> (Vec<PartnerFavorite>, HashMap<String, String>) {
        let fav_path = Self::favorites_path_for_scope(data_dir, scope);
        let rem_path = Self::remarks_path_for_scope(data_dir, scope);
        let favorites: Vec<PartnerFavorite> = fs::read_to_string(&fav_path)
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default();
        let remarks: HashMap<String, String> = fs::read_to_string(&rem_path)
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default();
        (favorites, remarks)
    }

    fn ensure_scope_loaded<'a>(
        &self,
        guard: &'a mut ScopedPartnerCache,
        account_id: Option<&str>,
    ) -> &'a mut ScopedPartnerCache {
        let desired = partner_account_scope_key(account_id);
        if guard.active_scope != desired {
            // Immediately purge previous account's in-memory cache before loading the new scope.
            guard.favorites.clear();
            guard.remarks.clear();
            let (favorites, remarks) = Self::load_scope_files(&self.data_dir, &desired);
            guard.active_scope = desired;
            guard.favorites = favorites;
            guard.remarks = remarks;
        }
        guard
    }

    pub(crate) fn list_favorites_for(&self, account_id: Option<&str>) -> Vec<PartnerFavorite> {
        let desired = partner_account_scope_key(account_id);
        {
            let guard = self.cache.read().unwrap_or_else(|e| e.into_inner());
            if guard.active_scope == desired {
                return guard.favorites.clone();
            }
        }
        let mut guard = self.cache.write().unwrap_or_else(|e| e.into_inner());
        let scoped = self.ensure_scope_loaded(&mut guard, account_id);
        scoped.favorites.clone()
    }

    pub(crate) fn add_favorite_for(
        &self,
        account_id: Option<&str>,
        raw: Value,
    ) -> Result<PartnerFavorite, String> {
        let input: PartnerFavoriteInput =
            serde_json::from_value(raw).map_err(|err| format!("收藏伙伴参数格式无效: {err}"))?;
        let device_id = input.device_id.trim().to_string();
        let name = input.name.trim().to_string();
        if device_id.is_empty() {
            return Err("收藏伙伴缺少 device_id".to_string());
        }
        if name.is_empty() {
            return Err("收藏伙伴名称不能为空".to_string());
        }
        let nine_digit_code = match input.nine_digit_code.as_deref().map(str::trim) {
            Some(s) if !s.is_empty() => Some(DesktopAssistManager::normalize_nine_digit_code(s)?),
            _ => None,
        };
        let spki_sha256 = match input.spki_sha256.as_deref().map(str::trim) {
            Some(s) if !s.is_empty() => Some(
                normalize_spki_sha256(s)
                    .map_err(|_| "收藏伙伴 SPKI 证书指纹格式无效".to_string())?,
            ),
            _ => None,
        };
        let remark = input
            .remark
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        if let Some(ref r) = remark {
            if r.chars().count() > MAX_REMARK_CHARS {
                return Err(format!("备注长度不能超过 {MAX_REMARK_CHARS} 个字符"));
            }
        }

        let entry = PartnerFavorite {
            device_id: device_id.clone(),
            nine_digit_code,
            name,
            remark,
            os: input.os,
            spki_sha256,
            added_at: input.added_at.unwrap_or_else(Utc::now),
        };

        let mut guard = self.cache.write().unwrap_or_else(|e| e.into_inner());
        let scoped = self.ensure_scope_loaded(&mut guard, account_id);
        let path = Self::favorites_path_for_scope(&self.data_dir, &scoped.active_scope);
        scoped.favorites.retain(|item| item.device_id != device_id);
        scoped.favorites.insert(0, entry.clone());
        write_json_atomic(&path, &scoped.favorites, false)?;
        Ok(entry)
    }

    pub(crate) fn remove_favorite_for(
        &self,
        account_id: Option<&str>,
        device_id: &str,
    ) -> Result<(), String> {
        let id = device_id.trim();
        if id.is_empty() {
            return Err("设备 ID 不能为空".to_string());
        }
        let mut guard = self.cache.write().unwrap_or_else(|e| e.into_inner());
        let scoped = self.ensure_scope_loaded(&mut guard, account_id);
        let path = Self::favorites_path_for_scope(&self.data_dir, &scoped.active_scope);
        scoped.favorites.retain(|item| item.device_id != id);
        write_json_atomic(&path, &scoped.favorites, false)?;
        Ok(())
    }

    pub(crate) fn list_remarks_for(&self, account_id: Option<&str>) -> HashMap<String, String> {
        let desired = partner_account_scope_key(account_id);
        {
            let guard = self.cache.read().unwrap_or_else(|e| e.into_inner());
            if guard.active_scope == desired {
                return guard.remarks.clone();
            }
        }
        let mut guard = self.cache.write().unwrap_or_else(|e| e.into_inner());
        let scoped = self.ensure_scope_loaded(&mut guard, account_id);
        scoped.remarks.clone()
    }

    pub(crate) fn set_remark_for(
        &self,
        account_id: Option<&str>,
        device_id: &str,
        remark: &str,
    ) -> Result<Value, String> {
        let id = device_id.trim();
        if id.is_empty() {
            return Err("设备 ID 不能为空".to_string());
        }
        let clean = remark.trim().to_string();
        if clean.chars().count() > MAX_REMARK_CHARS {
            return Err(format!("设备备注长度不能超过 {MAX_REMARK_CHARS} 个字符"));
        }
        let mut guard = self.cache.write().unwrap_or_else(|e| e.into_inner());
        let scoped = self.ensure_scope_loaded(&mut guard, account_id);
        let path = Self::remarks_path_for_scope(&self.data_dir, &scoped.active_scope);
        if clean.is_empty() {
            scoped.remarks.remove(id);
        } else {
            scoped.remarks.insert(id.to_string(), clean.clone());
        }
        write_json_atomic(&path, &scoped.remarks, false)?;
        Ok(json!({
            "device_id": id,
            "remark": clean,
            "updated_at": Utc::now(),
        }))
    }

    pub(crate) fn remove_remark_for(
        &self,
        account_id: Option<&str>,
        device_id: &str,
    ) -> Result<(), String> {
        let id = device_id.trim();
        if id.is_empty() {
            return Err("设备 ID 不能为空".to_string());
        }
        let mut guard = self.cache.write().unwrap_or_else(|e| e.into_inner());
        let scoped = self.ensure_scope_loaded(&mut guard, account_id);
        let path = Self::remarks_path_for_scope(&self.data_dir, &scoped.active_scope);
        scoped.remarks.remove(id);
        write_json_atomic(&path, &scoped.remarks, false)?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Lifecycle-Owned Assist Expiry & Server-Revocation Reaper (C13, I16)
// ---------------------------------------------------------------------------

struct AssistReaperBindings {
    authority: Arc<dyn SessionAuthority>,
    streaming: Weak<LiveStreamingController>,
    app_handle: Option<AppHandle>,
}

struct AssistReaperShared {
    assist: Arc<DesktopAssistManager>,
    send_float: Arc<SendFloatController>,
    terminals: Arc<DesktopTerminalManager>,
    port_forwards: Arc<DesktopPortForwardManager>,
    clipboard: Arc<DesktopClipboardManager>,
    transfers: Arc<DesktopTransferCoordinator>,
    bindings: RwLock<Option<AssistReaperBindings>>,
    engine_event_subscribed: Mutex<bool>,
}

/// Applies targeted revocation for a single expired or revoked assist session (C13 + I16):
/// - Calls `SessionAuthority::revoke_session(session_id, spki, reason)` (NEVER broad `authority.revoke`
///   which would wipe persistent paired trust!).
/// - Calls targeted `streaming.disconnect_if_session_or_peer(...)` (NEVER untargeted disconnect!).
/// - Tears down only bus tool sessions associated with `session_id`.
/// - Updates `send_float` only if the expired session matched the active hosted peer.
async fn apply_targeted_assist_session_teardown(
    shared: &AssistReaperShared,
    assist_id: Uuid,
    session_id: Option<Uuid>,
    target_device_id: Option<&str>,
    controller_spki: Option<&str>,
    reason: &str,
) {
    let (authority_opt, streaming_opt, app_opt) = {
        let guard = shared.bindings.read().unwrap_or_else(|e| e.into_inner());
        match guard.as_ref() {
            Some(b) => (
                Some(Arc::clone(&b.authority)),
                b.streaming.upgrade(),
                b.app_handle.clone(),
            ),
            None => (None, None, None),
        }
    };

    if let (Some(authority), Some(sid)) = (authority_opt, session_id) {
        let spki = controller_spki.unwrap_or("");
        if !spki.is_empty() {
            let _ = authority.revoke_session(sid, spki, reason).await;
        }
    }

    if let Some(streaming) = streaming_opt {
        streaming.remove_redeemed_assist_grant(assist_id, session_id);
        let _ = streaming
            .disconnect_if_session_or_peer(session_id, target_device_id, controller_spki, reason)
            .await;
    }

    if let Some(sid) = session_id {
        shared.terminals.close_sessions_for_bus_session(sid).await;
        shared.port_forwards.shutdown_for_bus_session(sid).await;
        shared.clipboard.close_for_bus_session(sid);
        shared
            .transfers
            .clear_active_window_drop_context_if_session(sid);
    }

    if let Some(target) = target_device_id {
        if session_id.is_some() {
            shared.transfers.cancel_for_target(target, reason);
        }
    }

    // Tear down send-float ONLY if it belonged to this expired/revoked assist peer.
    let gate = shared.send_float.gate_state();
    let float_matches = gate.active_peer_id.as_deref().is_some_and(|peer| {
        controller_spki.is_some_and(|s| peer.eq_ignore_ascii_case(s))
            || target_device_id.is_some_and(|t| peer == t)
            || session_id.is_some_and(|sid| peer == sid.to_string())
    });
    if float_matches {
        shared
            .send_float
            .on_session_ended_or_revoked(true, app_opt.as_ref());
    }
}

async fn run_assist_reaper_sweep_once(shared: &AssistReaperShared, now: DateTime<Utc>) -> usize {
    let mut expired = shared.assist.reap_expired(now);

    let streaming_opt = shared
        .bindings
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .and_then(|b| b.streaming.upgrade());
    if let Some(streaming) = streaming_opt {
        for resp in streaming.reap_expired_redeemed_assist_grants(now) {
            if !expired.iter().any(|e| e.assist_id == resp.assist_id) {
                expired.push(ExpiredAssistSession {
                    assist_id: resp.assist_id,
                    session_id: Some(resp.grant.session_id),
                    target_device_id: Some(resp.target_device_id),
                    controller_spki_sha256: resp.grant.controller_spki_sha256,
                });
            }
        }
    }

    let count = expired.len();
    for exp in expired {
        apply_targeted_assist_session_teardown(
            shared,
            exp.assist_id,
            exp.session_id,
            exp.target_device_id.as_deref(),
            exp.controller_spki_sha256.as_deref(),
            "远程协助会话已自动过期",
        )
        .await;
    }
    count
}

async fn run_assist_reaper_loop(
    shared: Arc<AssistReaperShared>,
    interval: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut ticker = tokio::time::interval(interval.max(Duration::from_millis(20)));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker.tick().await;
    loop {
        tokio::select! {
            biased;
            _ = wait_watch_true(&mut shutdown_rx) => break,
            _ = ticker.tick() => {
                let _ = run_assist_reaper_sweep_once(&shared, Utc::now()).await;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Unified BusinessRuntime (Mounted on DesktopState.business)
// ---------------------------------------------------------------------------

/// Ordinary-user desktop business runtime holding preferences, Argon2id client lock,
/// host send-float overlay controller, unified transfer coordinator, P2–P4 tool adapters,
/// and the lifecycle-owned periodic assist expiry reaper (C13).
pub(crate) struct BusinessRuntime {
    #[allow(dead_code)]
    pub(crate) data_dir: PathBuf,
    pub(crate) prefs: Arc<DesktopPrefsStore>,
    pub(crate) client_lock: Arc<ClientLockStore>,
    pub(crate) send_float: Arc<SendFloatController>,
    pub(crate) transfers: Arc<DesktopTransferCoordinator>,
    pub(crate) terminals: Arc<DesktopTerminalManager>,
    pub(crate) port_forwards: Arc<DesktopPortForwardManager>,
    pub(crate) clipboard: Arc<DesktopClipboardManager>,
    pub(crate) assist: Arc<DesktopAssistManager>,
    pub(crate) partners: Arc<DesktopPartnerStore>,
    transfer_sink: Arc<dyn TransferSink>,
    file_drop_enabled: bool,
    reaper_shared: Arc<AssistReaperShared>,
    reaper_shutdown_tx: watch::Sender<bool>,
    reaper_task: Mutex<Option<BackgroundTaskHandle>>,
    revocation_listener_task: Mutex<Option<BackgroundTaskHandle>>,
}

impl Drop for BusinessRuntime {
    fn drop(&mut self) {
        let _ = self.reaper_shutdown_tx.send(true);
        if let Ok(mut guard) = self.reaper_task.lock() {
            if let Some(handle) = guard.take() {
                handle.abort();
            }
        }
        if let Ok(mut guard) = self.revocation_listener_task.lock() {
            if let Some(handle) = guard.take() {
                handle.abort();
            }
        }
    }
}

impl BusinessRuntime {
    pub(crate) fn new(data_dir: PathBuf) -> Self {
        Self::new_with_reaper_interval(data_dir, DEFAULT_ASSIST_REAPER_INTERVAL)
    }

    pub(crate) fn new_with_reaper_interval(data_dir: PathBuf, reaper_interval: Duration) -> Self {
        let prefs = Arc::new(DesktopPrefsStore::open(&data_dir));
        let client_lock = Arc::new(ClientLockStore::open(&data_dir));
        let send_float = Arc::new(SendFloatController::new(prefs.get().drag_drop_float_enabled));
        let transfers = Arc::new(DesktopTransferCoordinator::new(
            data_dir.clone(),
            Arc::clone(&prefs),
        ));
        let transfer_sink: Arc<dyn TransferSink> = transfers.clone() as Arc<dyn TransferSink>;
        let terminals = Arc::new(DesktopTerminalManager::new());
        let port_forwards = Arc::new(DesktopPortForwardManager::open(&data_dir));
        let clipboard = Arc::new(DesktopClipboardManager::new());
        let assist = Arc::new(DesktopAssistManager::new());
        let partners = Arc::new(DesktopPartnerStore::open(&data_dir));

        let reaper_shared = Arc::new(AssistReaperShared {
            assist: Arc::clone(&assist),
            send_float: Arc::clone(&send_float),
            terminals: Arc::clone(&terminals),
            port_forwards: Arc::clone(&port_forwards),
            clipboard: Arc::clone(&clipboard),
            transfers: Arc::clone(&transfers),
            bindings: RwLock::new(None),
            engine_event_subscribed: Mutex::new(false),
        });

        let (reaper_shutdown_tx, reaper_shutdown_rx) = watch::channel(false);
        let reaper_task = BackgroundTaskHandle::spawn(run_assist_reaper_loop(
            Arc::clone(&reaper_shared),
            reaper_interval,
            reaper_shutdown_rx,
        ));

        Self {
            data_dir,
            prefs,
            client_lock,
            send_float,
            transfers,
            terminals,
            port_forwards,
            clipboard,
            assist,
            partners,
            transfer_sink,
            file_drop_enabled: true,
            reaper_shared,
            reaper_shutdown_tx,
            reaper_task: Mutex::new(Some(reaper_task)),
            revocation_listener_task: Mutex::new(None),
        }
    }

    pub(crate) fn transfer_wiring(&self) -> (Arc<dyn TransferSink>, Option<Arc<dyn TransferSink>>) {
        let active_drop = if self.file_drop_enabled {
            Some(Arc::clone(&self.transfer_sink))
        } else {
            None
        };
        (Arc::clone(&self.transfer_sink), active_drop)
    }

    /// Binds live desktop engine/streaming/authority handles to the background reaper & transfer worker
    /// and subscribes once to `EngineEvent::SessionGrantRevoked` for immediate server-push teardown (C13).
    pub(crate) fn bind_runtime_handles(&self, state: &DesktopState, app_handle: Option<AppHandle>) {
        self.transfers.bind_runtime(state, app_handle.clone());
        let authority: Arc<dyn SessionAuthority> = state.engine.session_authority();
        {
            let mut guard = self
                .reaper_shared
                .bindings
                .write()
                .unwrap_or_else(|e| e.into_inner());
            let prev_app = guard.as_ref().and_then(|b| b.app_handle.clone());
            *guard = Some(AssistReaperBindings {
                authority,
                streaming: Arc::downgrade(&state.streaming),
                app_handle: app_handle.or(prev_app),
            });
        }

        let should_subscribe = {
            let mut flag = self
                .reaper_shared
                .engine_event_subscribed
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if *flag {
                false
            } else {
                *flag = true;
                true
            }
        };
        if should_subscribe {
            let mut events_rx = state.engine.subscribe();
            let shared = Arc::clone(&self.reaper_shared);
            let mut shutdown_rx = self.reaper_shutdown_tx.subscribe();
            let handle = BackgroundTaskHandle::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        _ = wait_watch_true(&mut shutdown_rx) => break,
                        ev = events_rx.recv() => {
                            match ev {
                                Ok(EngineEvent::SessionGrantRevoked {
                                    session_id,
                                    target_device_id,
                                    assist_id,
                                    reason,
                                }) => {
                                    let spki = shared
                                        .assist
                                        .remove_by_session_or_assist(session_id, assist_id);
                                    let msg = reason
                                        .as_deref()
                                        .map(str::trim)
                                        .filter(|s| !s.is_empty())
                                        .unwrap_or("会话授权已被服务端撤销");
                                    apply_targeted_assist_session_teardown(
                                        &shared,
                                        assist_id.unwrap_or_else(Uuid::nil),
                                        Some(session_id),
                                        Some(target_device_id.as_str()),
                                        spki.as_deref(),
                                        msg,
                                    )
                                    .await;
                                }
                                Ok(_) => {}
                                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                            }
                        }
                    }
                }
            });
            *self
                .revocation_listener_task
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some(handle);
        }
    }

    #[cfg(test)]
    pub(crate) fn bind_test_reaper_targets(
        &self,
        authority: Arc<dyn SessionAuthority>,
        streaming: &Arc<LiveStreamingController>,
    ) {
        let mut guard = self
            .reaper_shared
            .bindings
            .write()
            .unwrap_or_else(|e| e.into_inner());
        *guard = Some(AssistReaperBindings {
            authority,
            streaming: Arc::downgrade(streaming),
            app_handle: None,
        });
    }
}

// ---------------------------------------------------------------------------
// Internal Security Helpers: C02 Verified SPKI, C03 Scoped Bus Auth, I18 Send-Float Gate
// ---------------------------------------------------------------------------

fn is_local_device_target(target_device_id: &str, state: &DesktopState) -> bool {
    let trimmed = target_device_id.trim();
    if trimmed.eq_ignore_ascii_case("local") || trimmed.eq_ignore_ascii_case("self") {
        return true;
    }
    let local_id = state.engine.local_host_state().device_id;
    !local_id.trim().is_empty() && local_id == trimmed
}

fn current_authenticated_account_id(engine: &LinkPulseEngine) -> Option<String> {
    let auth = engine.auth_state();
    if auth.authenticated {
        auth.user
            .map(|u| u.user_id)
            .filter(|id| !id.trim().is_empty())
    } else {
        None
    }
}

/// Resolves the pinned target SPKI strictly from verified trust anchors (C02):
/// (a) Persisted verified `trust_store.get_host(target)`, OR
/// (b) Active unexpired redeemed authenticated assist grant (`target_spki_sha256`), OR
/// (c) Authenticated Control Server account-directory device record
///     (`authenticated == true && from_account_directory == true && verified non-empty SPKI`).
///
/// NEVER falls back to unverified LAN-only discovery views! Fails closed otherwise.
pub(crate) fn resolve_verified_target_spki(
    target_device_id: &str,
    trust_store: &TrustStore,
    active_assist_grant: Option<&AssistRedeemResponse>,
    authenticated: bool,
    device_views: &[MergedDeviceView],
) -> Result<String, String> {
    let target = target_device_id.trim();
    if target.is_empty() {
        return Err("目标设备 ID 不能为空".to_string());
    }

    let stored_spki = match trust_store
        .get_host(target)
        .map(|h| h.spki_sha256)
        .filter(|s| !s.trim().is_empty())
    {
        Some(raw) => Some(
            normalize_spki_sha256(&raw)
                .map_err(|_| format!("目标设备 {target} 在信任库中的 SPKI 证书指纹格式无效"))?,
        ),
        None => None,
    };

    let assist_spki = match active_assist_grant
        .filter(|g| !g.grant.revoked && g.target_device_id == target)
        .and_then(|g| g.target_spki_sha256.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(
            normalize_spki_sha256(raw)
                .map_err(|_| format!("远程协助票据中目标设备 {target} 的 SPKI 证书指纹格式无效"))?,
        ),
        None => None,
    };

    // (a) + (b): If both persisted trust and active assist grant specify an SPKI, they MUST match.
    match (stored_spki, assist_spki) {
        (Some(stored), Some(assist)) => {
            if !verify_spki_sha256_constant_time(&stored, &assist) {
                return Err(format!(
                    "目标设备 {target} 的远程协助 SPKI 指纹与本地已固定信任记录不一致，已按 Fail-Closed 拒绝连接"
                ));
            }
            return Ok(stored);
        }
        (Some(stored), None) => return Ok(stored),
        (None, Some(assist)) => return Ok(assist),
        (None, None) => {}
    }

    // (c) Authenticated Control Server account-directory record ONLY (never unverified LAN discovery!).
    if authenticated {
        if let Some(view) = device_views.iter().find(|v| {
            v.device.device_id == target
                && v.from_account_directory
                && v.trust_origin == Some(TrustOrigin::SameAccount)
        }) {
            if let Some(raw_spki) = view
                .host_spki_sha256
                .as_deref()
                .or(view.device.spki_sha256.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let norm = normalize_spki_sha256(raw_spki).map_err(|_| {
                    format!("账号目录中目标设备 {target} 的 SPKI 证书指纹格式无效")
                })?;
                return Ok(norm);
            }
        }
    }

    Err(format!(
        "目标设备 {target} 缺少经验证的 SPKI 信任锚点（仅接受本地已配对信任库、有效远程协助授权或已登录账号目录记录，拒绝回退未认证局域网发现），已中止 :48191 工具连接"
    ))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BusAuthorizationPlan {
    pub(crate) session_id: Uuid,
    pub(crate) grant_token: Option<String>,
    pub(crate) effective_requested_permissions: SessionPermission,
}

/// Applies local offline tool policy intersection for pure LAN-paired trust (C03).
pub(crate) fn apply_local_offline_tool_policy(
    requested: SessionPermission,
    _prefs: &DesktopPrefs,
) -> SessionPermission {
    // Under offline LAN-paired trust, enforce non-elevated least privilege:
    // media bits stay false for pure business-bus tool streams while requested tool bits pass
    // for host-side `TrustStore::controller_session_permission_cap` intersection.
    SessionPermission {
        view: requested.view,
        input: requested.input && requested.view,
        tools: requested.tools,
    }
}

fn is_network_unreachable_core_error(err: &CoreError) -> bool {
    match err {
        CoreError::Network(reason) => {
            let lower = reason.to_ascii_lowercase();
            let is_parse = reason.contains("解析")
                || lower.contains("json")
                || lower.contains("decode")
                || lower.contains("protocol");
            !is_parse
        }
        _ => false,
    }
}

/// Resolves the `:48191` bus authorization credentials (`session_id`, `grant_token`, scoped
/// `requested_permissions`) strictly closing C03:
/// 1. Active redeemed assist grant -> forward real `grant.session_id` & `Some(grant.token)` + intersect permissions.
/// 2. Authenticated Control Server without cached grant -> request real scoped `SessionGrant` with
///    `requested_permissions`, validate & intersect, forward `grant.session_id` & `Some(grant.token)`.
/// 3. Pure offline LAN-paired trust -> require `policy != SameAccountRequired` AND persisted
///    `TrustStore` host trust AND intersect with local policy!
pub(crate) async fn resolve_bus_authorization_plan<F, Fut>(
    target_device_id: &str,
    stream_kind: BusStreamKind,
    requested_permissions: SessionPermission,
    local_spki: &str,
    auth_policy: RemoteAuthPolicy,
    authenticated: bool,
    trust_store: &TrustStore,
    active_assist_grant: Option<&AssistRedeemResponse>,
    prefs: &DesktopPrefs,
    now: DateTime<Utc>,
    request_scoped_grant: F,
) -> Result<BusAuthorizationPlan, String>
where
    F: FnOnce(SessionPermission) -> Fut,
    Fut: Future<Output = Result<SessionGrant, CoreError>>,
{
    let target = target_device_id.trim();

    // Path 1: Active redeemed assist grant exists for target_device_id.
    if let Some(assist) = active_assist_grant {
        let grant = &assist.grant;
        if grant.revoked || now >= grant.expires_at {
            return Err("远程协助授权已过期或已撤销，请重新获取协助码".to_string());
        }
        if grant.target_device_id != target {
            return Err("远程协助授权目标设备与当前请求不匹配".to_string());
        }
        if let Some(ref bound_spki) = grant.controller_spki_sha256 {
            if !verify_spki_sha256_constant_time(bound_spki, local_spki) {
                return Err("远程协助授权绑定的主控 SPKI 与本机证书不一致".to_string());
            }
        }
        if grant.token.trim().is_empty() {
            return Err("远程协助授权令牌为空，拒绝打开工具流".to_string());
        }
        let scoped = requested_permissions.intersect(&grant.allowed_permissions);
        if !scoped.tools.allows_stream(stream_kind) {
            return Err(format!(
                "当前远程协助授权未授予 {:?} 工具权限，已按最小权限原则拒绝",
                stream_kind
            ));
        }
        return Ok(BusAuthorizationPlan {
            session_id: grant.session_id,
            grant_token: Some(grant.token.clone()),
            effective_requested_permissions: scoped,
        });
    }

    // Path 2: Authenticated to Control Server -> request a real scoped SessionGrant!
    if authenticated {
        match request_scoped_grant(requested_permissions).await {
            Ok(grant) => {
                if grant.revoked || now >= grant.expires_at {
                    return Err("控制服务器签发的工具会话授权已过期或已撤销".to_string());
                }
                if grant.target_device_id != target {
                    return Err("控制服务器签发的工具授权目标设备不匹配".to_string());
                }
                if grant.token.trim().is_empty() {
                    return Err("控制服务器返回空工具会话令牌，已按 Fail-Closed 拒绝".to_string());
                }
                if let Some(ref bound_spki) = grant.controller_spki_sha256 {
                    if !verify_spki_sha256_constant_time(bound_spki, local_spki) {
                        return Err("工具会话授权绑定的主控 SPKI 与本机证书不匹配".to_string());
                    }
                }
                let scoped = requested_permissions.intersect(&grant.allowed_permissions);
                if !scoped.tools.allows_stream(stream_kind) {
                    return Err(format!(
                        "控制服务器签发的会话授权未授予 {:?} 工具权限，已按最小权限原则拒绝",
                        stream_kind
                    ));
                }
                return Ok(BusAuthorizationPlan {
                    session_id: grant.session_id,
                    grant_token: Some(grant.token),
                    effective_requested_permissions: scoped,
                });
            }
            Err(err) => {
                // Fail closed on any explicit server rejection or SameAccountRequired policy!
                if auth_policy == RemoteAuthPolicy::SameAccountRequired
                    || !is_network_unreachable_core_error(&err)
                {
                    return Err(format!(
                        "控制服务器拒绝签发 {:?} 工具会话授权（禁止降级无令牌连接）: {err}",
                        stream_kind
                    ));
                }
                tracing::warn!(
                    target = %target,
                    error = %err,
                    "Control Server unreachable while requesting scoped tool grant; checking offline LAN-paired TrustStore fallback"
                );
            }
        }
    }

    // Path 3: Pure offline LAN-paired trust ONLY (never under SameAccountRequired, requires TrustStore).
    if auth_policy == RemoteAuthPolicy::SameAccountRequired {
        return Err(
            "当前策略要求同账号强校验，禁止在未获取有效会话授权令牌的情况下打开 :48191 工具流"
                .to_string(),
        );
    }
    if trust_store.get_host(target).is_none() {
        return Err(format!(
            "离线局域网工具连接要求设备 {target} 已持久化存在于本地信任库（TrustStore），已按 Fail-Closed 拒绝"
        ));
    }

    let scoped = apply_local_offline_tool_policy(requested_permissions, prefs);
    if !scoped.tools.allows_stream(stream_kind) {
        return Err(format!(
            "本地离线策略未允许 {:?} 工具权限，已拒绝连接",
            stream_kind
        ));
    }

    Ok(BusAuthorizationPlan {
        session_id: Uuid::new_v4(),
        grant_token: None,
        effective_requested_permissions: scoped,
    })
}

#[allow(clippy::too_many_arguments)]
async fn connect_authorized_remote_bus_with_handles(
    target_device_id: &str,
    stream_kind: BusStreamKind,
    requested_permissions: SessionPermission,
    engine: &LinkPulseEngine,
    streaming: &LiveStreamingController,
    trust_store: &TrustStore,
    assist: &DesktopAssistManager,
    prefs: &DesktopPrefsStore,
) -> Result<(BusClient, BusStream, BusStream, Uuid, SessionPermission), String> {
    let target = target_device_id.trim();
    if target.is_empty() {
        return Err("目标设备 ID 不能为空".to_string());
    }

    let now = Utc::now();
    let active_assist = assist.active_redeemed_grant(target, now);
    let auth_state = engine.auth_state();
    let device_views = engine.device_views();

    // C02: Strictly verified SPKI anchor only (NO unverified LAN discovery fallback!).
    let expected_spki = resolve_verified_target_spki(
        target,
        trust_store,
        active_assist.as_ref(),
        auth_state.authenticated,
        &device_views,
    )?;

    let prepared = engine
        .prepare_route(target)
        .await
        .map_err(|err| format!("解析目标设备 {target} 路由失败（设备可能离线或未配对）: {err}"))?;

    let client_id = streaming.client_identity();
    let local_spki = client_id
        .spki_sha256()
        .map_err(|err| format!("计算本机客户端证书 SPKI 失败: {err}"))?;
    let local_host = engine.local_host_state();
    let identity_ref = DeviceIdentityRef {
        device_id: if local_host.device_id.trim().is_empty() {
            client_id.unique_id().to_string()
        } else {
            local_host.device_id.clone()
        },
        spki_sha256: local_spki.clone(),
        cert_pem: Some(client_id.cert_pem().to_string()),
        key_pem: Some(client_id.key_pem().to_string()),
    };

    // C03: Resolve real scoped SessionGrant / redeemed assist grant before opening the bus stream.
    let prefs_snapshot = prefs.get();
    let target_owned = target.to_string();
    let cert_pem = client_id.cert_pem().to_string();
    let unique_id = client_id.unique_id().to_string();
    let local_name = local_host.device_name.clone();
    let local_spki_for_req = local_spki.clone();
    let auth_plan = resolve_bus_authorization_plan(
        target,
        stream_kind,
        requested_permissions,
        &local_spki,
        engine.auth_policy(),
        auth_state.authenticated,
        trust_store,
        active_assist.as_ref(),
        &prefs_snapshot,
        now,
        move |req_perm| async move {
            let session_req = SessionRequest {
                target_device_id: target_owned,
                quality: QualityPreset::Balanced,
                view_only: !req_perm.input,
                virtual_display: false,
                client_width: 0,
                client_height: 0,
                client_fps: 0,
                client_cert_pem: Some(cert_pem),
                client_unique_id: Some(unique_id),
                client_name: Some(local_name),
                controller_spki_sha256: Some(local_spki_for_req),
                requested_permissions: Some(req_perm),
            };
            let (grant, _) = engine.request_session_grant(&session_req).await?;
            Ok(grant)
        },
    )
    .await?;

    let client = BusClient::connect_pinned(&prepared, &identity_ref, &expected_spki)
        .await
        .map_err(|err| format!("连接目标设备 :48191 TLS 1.3 业务总线失败: {err}"))?;

    let mut control = client
        .open_stream(BusStreamKind::Control)
        .await
        .map_err(|err| format!("打开 :48191 Control 流失败: {err}"))?;

    client
        .hello(&mut control, HostCapabilities::default())
        .await
        .map_err(|err| format!(":48191 总线 Hello 握手失败: {err}"))?;

    let auth_reply = client
        .authorize_session(
            &mut control,
            auth_plan.session_id,
            auth_plan.grant_token,
            auth_plan.effective_requested_permissions,
        )
        .await
        .map_err(|err| format!(":48191 工具会话鉴权失败: {err}"))?;

    let effective_permissions = match auth_reply {
        ControlMessage::AuthorizeResult {
            allowed: true,
            effective_permissions,
            ..
        } => {
            if !effective_permissions.tools.allows_stream(stream_kind) {
                return Err(format!(
                    "对端会话未授予 {:?} 工具权限，已按最小权限原则拒绝",
                    stream_kind
                ));
            }
            effective_permissions
        }
        ControlMessage::AuthorizeResult {
            allowed: false,
            reason,
            ..
        } => {
            return Err(reason.unwrap_or_else(|| "对端拒绝了当前工具会话授权请求".to_string()));
        }
        other => {
            return Err(format!("对端返回非预期 Control 鉴权响应: {other:?}"));
        }
    };

    let logical_stream = client
        .open_stream(stream_kind)
        .await
        .map_err(|err| format!("打开 :48191 {:?} 工具流失败: {err}", stream_kind))?;

    Ok((
        client,
        control,
        logical_stream,
        auth_plan.session_id,
        effective_permissions,
    ))
}

async fn connect_authorized_remote_bus(
    target_device_id: &str,
    stream_kind: BusStreamKind,
    requested_permissions: SessionPermission,
    state: &DesktopState,
) -> Result<(BusClient, BusStream, BusStream, Uuid, SessionPermission), String> {
    connect_authorized_remote_bus_with_handles(
        target_device_id,
        stream_kind,
        requested_permissions,
        &state.engine,
        &state.streaming,
        &state.trust_store,
        &state.business.assist,
        &state.business.prefs,
    )
    .await
}

/// Strictly evaluates whether the live hosted session holds directional `file_upload` permission
/// for showing the host-side send-float overlay (I18).
///
/// Security invariants:
/// - NEVER grants visibility based on `file_download` alone!
/// - NEVER falls back to broad legacy `client.permission.file_transfer`!
/// - Intersects active hosted assist grant permissions when an assist session is present.
pub(crate) fn evaluate_hosted_send_float_file_upload_grant(
    connected_clients: &[PairedEngineClient],
    trust_store: &TrustStore,
    active_hosted_assists: &[ActiveHostedAssistSession],
) -> (Option<String>, bool) {
    let mut connected_peer: Option<String> = None;

    for client in connected_clients.iter().filter(|c| c.connected) {
        if connected_peer.is_none() {
            connected_peer = Some(client.uuid.clone());
        }
        let Some(spki) = client
            .spki_sha256
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };

        let matching_assist = active_hosted_assists.iter().find(|a| {
            verify_spki_sha256_constant_time(&a.controller_spki_sha256, spki)
                || a.controller_spki_sha256.eq_ignore_ascii_case(spki)
        });
        let trust_cap = trust_store.controller_session_permission_cap(spki);

        let directional_file_upload = match (trust_cap, matching_assist) {
            (Some(cap), Some(assist)) => {
                cap.tools.file_upload && assist.allowed_permissions.tools.file_upload
            }
            (Some(cap), None) => cap.tools.file_upload,
            (None, Some(assist)) => assist.allowed_permissions.tools.file_upload,
            (None, None) => false,
        };

        if directional_file_upload {
            return (Some(client.uuid.clone()), true);
        }
    }

    (connected_peer, false)
}

async fn refresh_live_send_float_gate(state: &DesktopState, app_handle: &AppHandle) {
    state
        .business
        .bind_runtime_handles(state, Some(app_handle.clone()));

    let prefs = state.business.prefs.get();
    state
        .business
        .send_float
        .sync_drag_drop_enabled(prefs.drag_drop_float_enabled, Some(app_handle));

    // Opportunistic sweep alongside the always-on periodic reaper.
    let _ = run_assist_reaper_sweep_once(&state.business.reaper_shared, Utc::now()).await;

    let allow_remote = state.engine.local_host_state().allow_remote;
    if !allow_remote {
        state
            .business
            .send_float
            .on_session_ended_or_revoked(false, Some(app_handle));
        return;
    }

    let Ok(host_status) = state.host_control.status().await else {
        state
            .business
            .send_float
            .on_session_ended_or_revoked(false, Some(app_handle));
        return;
    };

    if !host_status.allow_remote || host_status.active_sessions == 0 {
        state
            .business
            .send_float
            .on_session_ended_or_revoked(false, Some(app_handle));
        return;
    }

    let clients = state.host_control.list_clients().await.unwrap_or_default();
    let active_assists = state.business.assist.active_hosted_sessions(Utc::now());
    let (connected_peer, file_upload_granted) =
        evaluate_hosted_send_float_file_upload_grant(&clients, &state.trust_store, &active_assists);

    state.business.send_float.sync_host_session(
        host_status.active_sessions > 0,
        connected_peer,
        file_upload_granted,
        false,
        Some(app_handle),
    );
}

fn parse_uuid_arg(raw: &str, label: &str) -> Result<Uuid, String> {
    Uuid::parse_str(raw.trim()).map_err(|_| format!("无效的 {label} UUID: {raw}"))
}

// ---------------------------------------------------------------------------
// Authenticated Control Server Assist HTTP Helpers (C12)
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
struct RemoteCreateAssistTicketBody {
    device_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    spki_sha256: Option<String>,
    allowed_permissions: SessionPermission,
    max_duration_secs: u64,
}

#[derive(Debug, Serialize)]
struct RemoteUpdateAssistConfigBody {
    device_id: String,
    allow_assist: bool,
    code_mode: AssistCodeMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    spki_sha256: Option<String>,
}

async fn assist_create_ticket_remote_http(
    server_base: &str,
    access_token: &str,
    device_id: &str,
    spki_sha256: Option<String>,
    allowed_permissions: SessionPermission,
    max_duration_secs: u64,
) -> Result<AssistCodeTicket, String> {
    let base = server_base.trim().trim_end_matches('/');
    if base.is_empty() {
        return Err("未配置控制服务器地址，无法签发远端协助票据".to_string());
    }
    if access_token.trim().is_empty() {
        return Err("缺少账号登录凭据（Bearer Token），无法签发远端协助票据".to_string());
    }
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|err| format!("初始化 HTTP 客户端失败: {err}"))?;
    let resp = http
        .post(format!("{base}/api/v1/assist/tickets"))
        .bearer_auth(access_token)
        .json(&RemoteCreateAssistTicketBody {
            device_id: device_id.to_string(),
            spki_sha256,
            allowed_permissions,
            max_duration_secs,
        })
        .send()
        .await
        .map_err(|err| format!("连接控制服务器签发远程协助票据失败: {err}"))?;

    if !resp.status().is_success() {
        let status = resp.status().as_u16();
        let body = resp.text().await.unwrap_or_default();
        return Err(format!(
            "控制服务器拒绝签发远程协助票据（HTTP {status}）{}",
            if body.trim().is_empty() {
                String::new()
            } else {
                format!(": {}", body.trim())
            }
        ));
    }

    resp.json::<AssistCodeTicket>()
        .await
        .map_err(|err| format!("解析控制服务器协助票据响应失败: {err}"))
}

async fn assist_redeem_remote_http(
    server_base: &str,
    access_token: &str,
    request: &AssistRedeemRequest,
) -> Result<AssistRedeemResponse, String> {
    let base = server_base.trim().trim_end_matches('/');
    if base.is_empty() {
        return Err("未配置控制服务器地址，无法兑换远端设备协助码".to_string());
    }
    if access_token.trim().is_empty() {
        return Err("远端远程协助兑换需要已登录账号凭据（Bearer Token），请先登录账号".to_string());
    }
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|err| format!("初始化 HTTP 客户端失败: {err}"))?;
    let resp = http
        .post(format!("{base}/api/v1/assist/redeem"))
        .bearer_auth(access_token)
        .json(request)
        .send()
        .await
        .map_err(|err| format!("连接控制服务器兑换远程协助码失败: {err}"))?;

    if !resp.status().is_success() {
        let status = resp.status().as_u16();
        let body = resp.text().await.unwrap_or_default();
        return Err(format!(
            "控制服务器拒绝远程协助兑换（HTTP {status}）{}",
            if body.trim().is_empty() {
                String::new()
            } else {
                format!(": {}", body.trim())
            }
        ));
    }

    let parsed: AssistRedeemResponse = resp
        .json()
        .await
        .map_err(|err| format!("解析控制服务器远程协助响应失败: {err}"))?;

    let bound_ok = parsed
        .grant
        .controller_spki_sha256
        .as_deref()
        .is_some_and(|actual| {
            verify_spki_sha256_constant_time(actual, &request.controller_spki_sha256)
        });
    if !bound_ok {
        return Err(
            "远端返回的协助授权未绑定当前主控端证书 SPKI，已按 Fail-Closed 拒绝".to_string(),
        );
    }
    if parsed.grant.revoked || Utc::now() >= parsed.grant.expires_at {
        return Err("远端返回的协助授权已过期或已撤销".to_string());
    }
    if parsed.grant.token.trim().is_empty() {
        return Err("远端返回的协助授权令牌为空".to_string());
    }
    let target_spki_ok = parsed
        .target_spki_sha256
        .as_deref()
        .is_some_and(|s| normalize_spki_sha256(s).is_ok());
    if !target_spki_ok {
        return Err(
            "远端返回的协助授权缺少有效的目标主机 SPKI 证书指纹，已按 Fail-Closed 拒绝".to_string(),
        );
    }
    Ok(parsed)
}

async fn assist_revoke_remote_http(
    server_base: &str,
    access_token: &str,
    assist_id: Uuid,
    reason: &str,
) -> Result<(), String> {
    let base = server_base.trim().trim_end_matches('/');
    if base.is_empty() || access_token.trim().is_empty() {
        return Ok(());
    }
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|err| format!("初始化 HTTP 客户端失败: {err}"))?;
    let resp = http
        .post(format!("{base}/api/v1/assist/tickets/{assist_id}/revoke"))
        .bearer_auth(access_token)
        .json(&json!({ "reason": reason }))
        .send()
        .await
        .map_err(|err| format!("通知控制服务器撤销远程协助票据失败: {err}"))?;
    if !resp.status().is_success() && resp.status().as_u16() != 404 {
        let status = resp.status().as_u16();
        let body = resp.text().await.unwrap_or_default();
        return Err(format!(
            "控制服务器撤销协助票据失败（HTTP {status}）{}",
            if body.trim().is_empty() {
                String::new()
            } else {
                format!(": {}", body.trim())
            }
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 37 Frozen Tauri Commands (Signatures strictly preserved for `lib.rs` & `tauriBridge.ts`)
// ---------------------------------------------------------------------------

#[tauri::command]
pub(crate) async fn terminal_open(
    request: Value,
    app_handle: AppHandle,
    state: State<'_, DesktopState>,
) -> Result<Value, String> {
    state.business.client_lock.require_unlocked()?;
    state
        .business
        .bind_runtime_handles(&state, Some(app_handle.clone()));

    let parsed: TerminalOpenRequestDto =
        serde_json::from_value(request).map_err(|err| format!("终端打开参数格式无效: {err}"))?;
    DesktopTerminalManager::validate_open_request(&parsed)?;

    let info = if is_local_device_target(&parsed.target_device_id, &state) {
        state
            .business
            .terminals
            .open_local_ordinary_shell(parsed, Some(app_handle))
            .await?
    } else {
        let req_perm = SessionPermission {
            view: false,
            input: false,
            tools: ToolPermission {
                terminal: true,
                ..ToolPermission::none()
            },
        };
        let (client, control, stream, bus_session_id, _) = connect_authorized_remote_bus(
            &parsed.target_device_id,
            BusStreamKind::Terminal,
            req_perm,
            &state,
        )
        .await?;
        state
            .business
            .terminals
            .open_remote_bus_terminal(
                parsed,
                client,
                control,
                stream,
                bus_session_id,
                app_handle,
            )
            .await?
    };

    serde_json::to_value(info).map_err(|err| format!("序列化终端会话信息失败: {err}"))
}

#[tauri::command]
pub(crate) async fn terminal_write(
    terminal_id: String,
    data_b64: String,
    state: State<'_, DesktopState>,
) -> Result<(), String> {
    state.business.client_lock.require_unlocked()?;
    let tid = parse_uuid_arg(&terminal_id, "terminal_id")?;
    state.business.terminals.write_base64(tid, data_b64).await
}

#[tauri::command]
pub(crate) async fn terminal_resize(
    terminal_id: String,
    cols: u16,
    rows: u16,
    state: State<'_, DesktopState>,
) -> Result<(), String> {
    state.business.client_lock.require_unlocked()?;
    let tid = parse_uuid_arg(&terminal_id, "terminal_id")?;
    state.business.terminals.resize(tid, cols, rows).await
}

#[tauri::command]
pub(crate) async fn terminal_close(
    terminal_id: String,
    state: State<'_, DesktopState>,
) -> Result<(), String> {
    state.business.client_lock.require_unlocked()?;
    let tid = parse_uuid_arg(&terminal_id, "terminal_id")?;
    state.business.terminals.close(tid).await
}

#[tauri::command]
pub(crate) async fn port_forward_list(
    target_device_id: String,
    state: State<'_, DesktopState>,
) -> Result<Vec<PortForwardRule>, String> {
    state.business.client_lock.require_unlocked()?;
    state.business.port_forwards.list(&target_device_id)
}

#[tauri::command]
pub(crate) async fn port_forward_upsert(
    target_device_id: String,
    mut rule: PortForwardRule,
    state: State<'_, DesktopState>,
) -> Result<PortForwardRule, String> {
    state.business.client_lock.require_unlocked()?;
    state.business.bind_runtime_handles(&state, None);

    // Always validate C05 reserved ports, I05 strict 127.0.0.1/::1 bind, and target allowlist first.
    state
        .business
        .port_forwards
        .validate_rule(&target_device_id, &mut rule)?;

    if !rule.enabled {
        return state
            .business
            .port_forwards
            .disable_and_persist_rule(&target_device_id, rule)
            .await;
    }

    if is_local_device_target(&target_device_id, &state) {
        let (saved, _bound_addr) = state
            .business
            .port_forwards
            .activate_local_loopback_rule(&target_device_id, rule)
            .await?;
        return Ok(saved);
    }

    // I05: Reuse or open a real authorized `:48191` `Forward` stream, upsert remotely, and
    // start the real core `PortForwardClient` local loopback listener. NEVER persist `enabled: true`
    // if either remote upsert or local listener bind fails!
    if let Some(existing_client) = state
        .business
        .port_forwards
        .existing_active_client(&target_device_id)
    {
        let (saved, _bound_addr) = state
            .business
            .port_forwards
            .activate_rule_with_client(target_device_id.trim(), rule, existing_client)
            .await?;
        return Ok(saved);
    }

    let req_perm = SessionPermission {
        view: false,
        input: false,
        tools: ToolPermission {
            port_mapping: true,
            ..ToolPermission::none()
        },
    };
    let (client, control, stream, bus_session_id, _) = connect_authorized_remote_bus(
        &target_device_id,
        BusStreamKind::Forward,
        req_perm,
        &state,
    )
    .await?;

    let (saved, _bound_addr) = state
        .business
        .port_forwards
        .activate_rule_on_stream(
            &target_device_id,
            rule,
            stream,
            Some((client, control)),
            Some(bus_session_id),
            None,
            None,
        )
        .await?;
    Ok(saved)
}

#[tauri::command]
pub(crate) async fn port_forward_remove(
    target_device_id: String,
    rule_id: String,
    state: State<'_, DesktopState>,
) -> Result<(), String> {
    state.business.client_lock.require_unlocked()?;
    state
        .business
        .port_forwards
        .remove_async(&target_device_id, &rule_id)
        .await
}

#[tauri::command]
pub(crate) async fn clipboard_get_state(
    target_device_id: Option<String>,
    state: State<'_, DesktopState>,
) -> Result<Value, String> {
    state.business.client_lock.require_unlocked()?;
    let snapshot = state
        .business
        .clipboard
        .get_state(target_device_id.as_deref());
    serde_json::to_value(snapshot).map_err(|err| format!("序列化剪贴板状态失败: {err}"))
}

#[tauri::command]
pub(crate) async fn clipboard_sync_text(
    target_device_id: String,
    text: String,
    app_handle: AppHandle,
    state: State<'_, DesktopState>,
) -> Result<(), String> {
    state.business.client_lock.require_unlocked()?;
    state
        .business
        .bind_runtime_handles(&state, Some(app_handle.clone()));

    let local_id = state.engine.local_host_state().device_id;
    let plan = state
        .business
        .clipboard
        .plan_outbound_text(&target_device_id, &text)?;
    let ClipboardOutboundPlan::Dispatch { seq, sha256 } = plan else {
        return Ok(());
    };

    if is_local_device_target(&target_device_id, &state) {
        state
            .business
            .clipboard
            .commit_outbound_text_acked(&target_device_id, &local_id, seq, sha256);
        return Ok(());
    }

    if !state.business.clipboard.has_live_subscription(&target_device_id) {
        let req_perm = SessionPermission {
            view: false,
            input: false,
            tools: ToolPermission {
                clipboard_read: true,
                clipboard_write: true,
                ..ToolPermission::none()
            },
        };
        let (client, control, stream, bus_session_id, effective_perms) =
            connect_authorized_remote_bus(
                &target_device_id,
                BusStreamKind::Clipboard,
                req_perm,
                &state,
            )
            .await?;
        if !effective_perms.tools.clipboard_write {
            return Err("对端会话未授予剪贴板写入权限 (clipboard_write)".to_string());
        }
        state.business.clipboard.attach_subscription_stream(
            target_device_id.clone(),
            local_id.clone(),
            stream,
            Some((client, control)),
            Some(bus_session_id),
            Some(app_handle),
        );
    }

    // I09: Commit anti-loop hash ONLY AFTER remote bus delivery + `Ack { accepted: true }` succeeds!
    state
        .business
        .clipboard
        .send_and_await_ack(
            &target_device_id,
            seq,
            ClipboardMessage::TextUpdate {
                origin_device_id: local_id.clone(),
                seq,
                sha256: sha256.clone(),
                text,
            },
        )
        .await?;

    state
        .business
        .clipboard
        .commit_outbound_text_acked(&target_device_id, &local_id, seq, sha256);
    Ok(())
}

#[tauri::command]
pub(crate) async fn clipboard_offer_files(
    target_device_id: String,
    files: Vec<ClipboardFileDescriptor>,
    app_handle: AppHandle,
    state: State<'_, DesktopState>,
) -> Result<(), String> {
    state.business.client_lock.require_unlocked()?;
    state
        .business
        .bind_runtime_handles(&state, Some(app_handle.clone()));

    let seq = state
        .business
        .clipboard
        .plan_local_file_offer(&target_device_id, &files)?;

    if is_local_device_target(&target_device_id, &state) {
        state
            .business
            .clipboard
            .commit_local_file_offer(&target_device_id, seq, files);
        return Ok(());
    }

    let local_id = state.engine.local_host_state().device_id;
    if !state.business.clipboard.has_live_subscription(&target_device_id) {
        let req_perm = SessionPermission {
            view: false,
            input: false,
            tools: ToolPermission {
                clipboard_read: true,
                clipboard_write: true,
                file_upload: true,
                ..ToolPermission::none()
            },
        };
        let (client, control, stream, bus_session_id, effective_perms) =
            connect_authorized_remote_bus(
                &target_device_id,
                BusStreamKind::Clipboard,
                req_perm,
                &state,
            )
            .await?;
        if !effective_perms.tools.clipboard_write {
            return Err("对端会话未授予剪贴板写入权限 (clipboard_write)".to_string());
        }
        state.business.clipboard.attach_subscription_stream(
            target_device_id.clone(),
            local_id.clone(),
            stream,
            Some((client, control)),
            Some(bus_session_id),
            Some(app_handle),
        );
    }

    state
        .business
        .clipboard
        .send_and_await_ack(
            &target_device_id,
            seq,
            ClipboardMessage::FileOffer {
                origin_device_id: local_id,
                seq,
                files: files.clone(),
            },
        )
        .await?;

    state
        .business
        .clipboard
        .commit_local_file_offer(&target_device_id, seq, files);
    Ok(())
}

#[tauri::command]
pub(crate) async fn clipboard_request_files(
    target_device_id: String,
    descriptor_ids: Vec<String>,
    local_dir: String,
    app_handle: AppHandle,
    state: State<'_, DesktopState>,
) -> Result<Vec<TransferItem>, String> {
    state.business.client_lock.require_unlocked()?;
    state
        .business
        .bind_runtime_handles(&state, Some(app_handle.clone()));

    // I09: Resolve strictly against remote peer's offered descriptors (NEVER local offers).
    let descriptors = state
        .business
        .clipboard
        .resolve_remote_requested_descriptors(&target_device_id, &descriptor_ids)?;

    // I19: Validate strict containment inside receive_root BEFORE any directory creation!
    let receive_root = state.business.transfers.resolve_receive_root()?;
    let target_dir = if local_dir.trim().is_empty() {
        receive_root.clone()
    } else {
        let (confined, _) = validate_and_resolve_confined_destination(
            &receive_root,
            &state.data_dir,
            &local_dir,
        )?;
        confined
    };

    let batch_transfer_id = Uuid::new_v4();
    let _ = state
        .business
        .clipboard
        .send_fire_and_forget(
            &target_device_id,
            ClipboardMessage::FileRequest {
                transfer_id: batch_transfer_id,
                descriptor_ids: descriptor_ids.clone(),
            },
        )
        .await;

    let mut items = Vec::with_capacity(descriptors.len());
    for (idx, desc) in descriptors.into_iter().enumerate() {
        let safe_name = validate_safe_file_name(&desc.name)?;
        let dest = target_dir.join(&safe_name);
        let req = TransferRequest {
            transfer_id: if idx == 0 {
                batch_transfer_id
            } else {
                Uuid::new_v4()
            },
            direction: TransferDirection::Download,
            source_kind: TransferSourceKind::ClipboardFile,
            local_path: dest.to_string_lossy().to_string(),
            remote_dir: "clipboard".to_string(),
            conflict_policy: ConflictPolicy::Rename,
        };
        let item = state
            .business
            .transfers
            .enqueue_for_peer_and_dispatch(
                target_device_id.clone(),
                req,
                Some(safe_name),
                Some(&state),
                Some(app_handle.clone()),
            )
            .await
            .map_err(|err| err.to_string())?;
        items.push(item);
    }

    Ok(items)
}

#[tauri::command]
pub(crate) async fn file_transfer_list_dir(
    target_device_id: String,
    remote_path: String,
    state: State<'_, DesktopState>,
) -> Result<Vec<RemoteDirEntry>, String> {
    state.business.client_lock.require_unlocked()?;
    state.business.bind_runtime_handles(&state, None);

    let clean_sub = validate_safe_relative_subpath(&remote_path)?;
    let clean_sub_str = clean_sub.to_string_lossy().replace('\\', "/");

    if is_local_device_target(&target_device_id, &state) {
        let root = state.business.transfers.resolve_receive_root()?;
        return DesktopTransferCoordinator::list_safe_directory(&root, &clean_sub_str);
    }

    let req_perm = SessionPermission {
        view: false,
        input: false,
        tools: ToolPermission {
            file_download: true,
            ..ToolPermission::none()
        },
    };
    let (_client, _control, mut stream, _session_id, effective_perms) =
        connect_authorized_remote_bus(
            &target_device_id,
            BusStreamKind::Transfer,
            req_perm,
            &state,
        )
        .await?;

    if !effective_perms.tools.file_download {
        return Err("对端会话未授予文件下载权限 (file_download)，拒绝浏览远端目录".to_string());
    }

    let receive_root = state.business.transfers.resolve_receive_root()?;
    let manager = state.business.transfers.inner.core_manager_for_root(&receive_root);
    tokio::time::timeout(
        Duration::from_secs(10),
        manager.list_remote_dir(&mut stream, &clean_sub_str),
    )
    .await
    .map_err(|_| "等待远端目录列表超时（10 秒）".to_string())?
    .map_err(|err| format!("远端目录浏览失败: {err}"))
}

#[tauri::command]
pub(crate) async fn file_transfer_list_queue(
    target_device_id: Option<String>,
    state: State<'_, DesktopState>,
) -> Result<Vec<TransferItem>, String> {
    state.business.client_lock.require_unlocked()?;
    Ok(state
        .business
        .transfers
        .list_queue(target_device_id.as_deref()))
}

#[tauri::command]
pub(crate) async fn file_transfer_start(
    target_device_id: String,
    request: DesktopTransferStartRequest,
    app_handle: AppHandle,
    state: State<'_, DesktopState>,
) -> Result<TransferItem, String> {
    state.business.client_lock.require_unlocked()?;
    state
        .business
        .bind_runtime_handles(&state, Some(app_handle.clone()));

    let target = target_device_id.trim();
    if target.is_empty() {
        return Err("目标设备 ID 不能为空".to_string());
    }

    // Verify target device has a verified trust anchor (C02) or active session before enqueueing.
    if !is_local_device_target(target, &state) {
        let active_matches = state
            .streaming
            .active_descriptor()
            .is_some_and(|d| d.target_device_id == target);
        let active_assist = state
            .business
            .assist
            .active_redeemed_grant(target, Utc::now());
        let auth = state.engine.auth_state();
        let views = state.engine.device_views();
        let has_verified_anchor = resolve_verified_target_spki(
            target,
            &state.trust_store,
            active_assist.as_ref(),
            auth.authenticated,
            &views,
        )
        .is_ok();
        if !active_matches && !has_verified_anchor {
            return Err(format!(
                "目标设备 {target} 尚未建立经验证的信任锚点或活跃会话，已拒绝启动文件传输"
            ));
        }
    }

    let (transfer_req, remote_name) = request.into_parts();
    state
        .business
        .transfers
        .enqueue_for_peer_and_dispatch(
            target.to_string(),
            transfer_req,
            remote_name,
            Some(&state),
            Some(app_handle),
        )
        .await
        .map_err(|err| err.to_string())
}

#[tauri::command]
pub(crate) async fn file_transfer_pause(
    transfer_id: String,
    state: State<'_, DesktopState>,
) -> Result<TransferItem, String> {
    state.business.client_lock.require_unlocked()?;
    let tid = parse_uuid_arg(&transfer_id, "transfer_id")?;
    state.business.transfers.pause(tid)
}

#[tauri::command]
pub(crate) async fn file_transfer_resume(
    transfer_id: String,
    state: State<'_, DesktopState>,
) -> Result<TransferItem, String> {
    state.business.client_lock.require_unlocked()?;
    let tid = parse_uuid_arg(&transfer_id, "transfer_id")?;
    state.business.transfers.resume(tid)
}

#[tauri::command]
pub(crate) async fn file_transfer_cancel(
    transfer_id: String,
    reason: Option<String>,
    state: State<'_, DesktopState>,
) -> Result<(), String> {
    state.business.client_lock.require_unlocked()?;
    let tid = parse_uuid_arg(&transfer_id, "transfer_id")?;
    let _ = state.business.transfers.cancel(tid, reason)?;
    Ok(())
}

#[tauri::command]
pub(crate) async fn send_float_set_visible(
    visible: bool,
    app_handle: AppHandle,
    state: State<'_, DesktopState>,
) -> Result<bool, String> {
    state.business.client_lock.require_unlocked()?;
    if !visible {
        return state
            .business
            .send_float
            .set_visible(false, Some(&app_handle));
    }

    refresh_live_send_float_gate(&state, &app_handle).await;
    state
        .business
        .send_float
        .set_visible(true, Some(&app_handle))
}

#[tauri::command]
pub(crate) async fn send_float_enqueue_drop(
    paths: Vec<String>,
    app_handle: AppHandle,
    state: State<'_, DesktopState>,
) -> Result<Vec<TransferItem>, String> {
    state.business.client_lock.require_unlocked()?;
    refresh_live_send_float_gate(&state, &app_handle).await;
    if let Err(reason) = state.business.send_float.evaluate_gate() {
        let _ = state
            .business
            .send_float
            .set_visible(false, Some(&app_handle));
        return Err(reason);
    }

    let peer_id = state
        .business
        .send_float
        .gate_state()
        .active_peer_id
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "当前被控会话缺少有效的对端标识，已拒绝通过发送浮窗入队".to_string())?;

    let requests = build_send_float_transfer_requests(paths, "Downloads")?;
    let mut enqueued = Vec::with_capacity(requests.len());

    for req in requests {
        let item = state
            .business
            .transfers
            .enqueue_for_peer_and_dispatch(
                peer_id.clone(),
                req,
                None,
                Some(&state),
                Some(app_handle.clone()),
            )
            .await
            .map_err(|err| err.to_string())?;
        enqueued.push(item);
    }

    Ok(enqueued)
}

#[tauri::command]
pub(crate) async fn assist_get_identity(
    state: State<'_, DesktopState>,
) -> Result<AssistDeviceIdentity, String> {
    state.business.client_lock.require_unlocked()?;
    state.business.bind_runtime_handles(&state, None);

    let local = state.engine.local_host_state();
    let prefs = state.business.prefs.get();
    let spki = state
        .engine
        .lan_pair_tls_spki()
        .or_else(|| state.streaming.client_identity().spki_sha256().ok());

    let auth_state = state.engine.auth_state();
    if auth_state.authenticated && !auth_state.server_url.trim().is_empty() {
        if let Ok(Some(token)) = state.streaming.load_access_token() {
            let base = auth_state.server_url.trim().trim_end_matches('/');
            if let Ok(http) = reqwest::Client::builder()
                .timeout(Duration::from_secs(5))
                .build()
            {
                let mut req = http
                    .get(format!("{base}/api/v1/assist/identity"))
                    .bearer_auth(&token)
                    .query(&[("device_id", local.device_id.as_str())]);
                if let Some(ref s) = spki {
                    req = req.query(&[("spki_sha256", s.as_str())]);
                }
                if let Ok(resp) = req.send().await {
                    if resp.status().is_success() {
                        if let Ok(server_id) = resp.json::<AssistDeviceIdentity>().await {
                            return Ok(server_id);
                        }
                    }
                }
            }
        }
    }

    Ok(state.business.assist.identity(
        &local.device_id,
        spki,
        prefs.allow_assist,
        prefs.assist_code_mode,
    ))
}

#[tauri::command]
pub(crate) async fn assist_set_config(
    allow_assist: bool,
    code_mode: AssistCodeMode,
    state: State<'_, DesktopState>,
) -> Result<AssistDeviceIdentity, String> {
    state.business.client_lock.require_unlocked()?;
    state.business.bind_runtime_handles(&state, None);

    let updated = state
        .business
        .prefs
        .update_assist_config(allow_assist, code_mode)?;
    let local = state.engine.local_host_state();
    let spki = state
        .engine
        .lan_pair_tls_spki()
        .or_else(|| state.streaming.client_identity().spki_sha256().ok());
    let auth_state = state.engine.auth_state();
    let maybe_token = if auth_state.authenticated {
        state.streaming.load_access_token().ok().flatten()
    } else {
        None
    };

    if !allow_assist {
        let revoked_entries = state.business.assist.revoke_all();
        for info in revoked_entries {
            if info.issued_remotely {
                if let Some(ref token) = maybe_token {
                    let _ = assist_revoke_remote_http(
                        &auth_state.server_url,
                        token,
                        info.assist_id,
                        "本机已关闭远程协助开关",
                    )
                    .await;
                }
            }
            apply_targeted_assist_session_teardown(
                &state.business.reaper_shared,
                info.assist_id,
                info.session_id,
                info.target_device_id.as_deref(),
                info.controller_spki_sha256.as_deref(),
                "本机已关闭远程协助开关",
            )
            .await;
        }
    }

    if auth_state.authenticated && !auth_state.server_url.trim().is_empty() {
        let token = maybe_token.ok_or_else(|| "缺少账号登录凭据，无法同步远程协助配置".to_string())?;
        let base = auth_state.server_url.trim().trim_end_matches('/');
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|err| format!("初始化 HTTP 客户端失败: {err}"))?;
        let resp = http
            .put(format!("{base}/api/v1/assist/config"))
            .bearer_auth(&token)
            .json(&RemoteUpdateAssistConfigBody {
                device_id: local.device_id.clone(),
                allow_assist: updated.allow_assist,
                code_mode: updated.assist_code_mode,
                spki_sha256: spki.clone(),
            })
            .send()
            .await
            .map_err(|err| format!("同步远程协助配置到控制服务器失败: {err}"))?;
        if resp.status().is_success() {
            if let Ok(server_id) = resp.json::<AssistDeviceIdentity>().await {
                return Ok(server_id);
            }
        } else {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            return Err(format!(
                "控制服务器拒绝更新远程协助配置（HTTP {status}）{}",
                if body.trim().is_empty() {
                    String::new()
                } else {
                    format!(": {}", body.trim())
                }
            ));
        }
    }

    Ok(state.business.assist.identity(
        &local.device_id,
        spki,
        updated.allow_assist,
        updated.assist_code_mode,
    ))
}

#[tauri::command]
pub(crate) async fn assist_create_ticket(
    allowed_permissions: SessionPermission,
    max_duration_secs: u64,
    state: State<'_, DesktopState>,
) -> Result<AssistCodeTicket, String> {
    state.business.client_lock.require_unlocked()?;
    state.business.bind_runtime_handles(&state, None);

    let _ = run_assist_reaper_sweep_once(&state.business.reaper_shared, Utc::now()).await;

    let local = state.engine.local_host_state();
    let prefs = state.business.prefs.get();
    let spki = state
        .engine
        .lan_pair_tls_spki()
        .or_else(|| state.streaming.client_identity().spki_sha256().ok());

    let effective_perms = DesktopAssistManager::normalize_ticket_request(
        prefs.allow_assist,
        prefs.allow_assist_file_transfer,
        prefs.assist_code_mode,
        allowed_permissions,
        max_duration_secs,
    )?;

    // C12: When Control Server auth is active, ALWAYS issue via authenticated Control Server API.
    // NEVER silently fabricate a local-only ticket when remote server auth is active!
    let auth_state = state.engine.auth_state();
    if auth_state.authenticated {
        let token = state
            .streaming
            .load_access_token()?
            .ok_or_else(|| "账号登录凭据缺失，无法通过控制服务器签发远程协助票据".to_string())?;
        let ticket = assist_create_ticket_remote_http(
            &auth_state.server_url,
            &token,
            &local.device_id,
            spki,
            effective_perms,
            max_duration_secs,
        )
        .await?;
        state.business.assist.record_remote_issued_ticket(&ticket);
        return Ok(ticket);
    }

    state.business.assist.create_ticket(
        &local.device_id,
        spki.as_deref(),
        prefs.allow_assist,
        prefs.allow_assist_file_transfer,
        prefs.assist_code_mode,
        effective_perms,
        max_duration_secs,
        Utc::now(),
    )
}

#[tauri::command]
pub(crate) async fn assist_redeem(
    request: AssistRedeemRequest,
    state: State<'_, DesktopState>,
) -> Result<AssistRedeemResponse, String> {
    state.business.client_lock.require_unlocked()?;
    state.business.bind_runtime_handles(&state, None);

    let now = Utc::now();
    let _ = run_assist_reaper_sweep_once(&state.business.reaper_shared, now).await;

    let norm_code = DesktopAssistManager::normalize_nine_digit_code(&request.nine_digit_code)?;
    let local = state.engine.local_host_state();
    let prefs = state.business.prefs.get();
    let local_spki = state
        .engine
        .lan_pair_tls_spki()
        .or_else(|| state.streaming.client_identity().spki_sha256().ok());
    let local_nine_digit =
        DesktopAssistManager::compute_nine_digit_code(&local.device_id, local_spki.as_deref());

    let auth_state = state.engine.auth_state();

    // Pure offline local assist redemption ONLY when not logged into Control Server AND targeting self.
    if !auth_state.authenticated && norm_code == local_nine_digit {
        let resp = state.business.assist.redeem_local(
            &request,
            &local.device_id,
            local_spki,
            prefs.allow_assist,
            now,
        )?;
        state
            .engine
            .session_authority()
            .register_grant(resp.grant.clone());
        state.business.assist.store_redeemed_grant(resp.clone());
        state.streaming.store_redeemed_assist_grant(resp.clone());
        return Ok(resp);
    }

    // C12: Remote assist ticket redemption REQUIRES authenticated Bearer request to Control Server.
    if !auth_state.authenticated {
        return Err("兑换远端设备协助码需要先登录瞬连账号（缺少已认证控制面凭据）".to_string());
    }
    let token = state
        .streaming
        .load_access_token()?
        .ok_or_else(|| "账号登录凭据缺失，无法向控制服务器发起已认证协助兑换".to_string())?;

    let parsed = assist_redeem_remote_http(&auth_state.server_url, &token, &request).await?;

    // Store in BOTH DesktopAssistManager (for :48191 C02/C03 bus & C13 reaper) AND
    // LiveStreamingController (for C12 direct streaming SessionGrant consumption!).
    state.business.assist.store_redeemed_grant(parsed.clone());
    state.streaming.store_redeemed_assist_grant(parsed.clone());
    Ok(parsed)
}

#[tauri::command]
pub(crate) async fn assist_revoke_ticket(
    assist_id: String,
    state: State<'_, DesktopState>,
) -> Result<(), String> {
    state.business.client_lock.require_unlocked()?;
    state.business.bind_runtime_handles(&state, None);

    let aid = parse_uuid_arg(&assist_id, "assist_id")?;
    let info = state.business.assist.revoke_ticket(aid)?;

    if info.issued_remotely {
        let auth_state = state.engine.auth_state();
        if auth_state.authenticated {
            if let Ok(Some(token)) = state.streaming.load_access_token() {
                let _ = assist_revoke_remote_http(
                    &auth_state.server_url,
                    &token,
                    aid,
                    "远程协助票据已被主动撤销",
                )
                .await;
            }
        }
    }

    // I16: Targeted revocation of ONLY this specific `assist_id` / `session_id`!
    // NEVER calls broad `authority.revoke(...)` (preserves persistent paired trust) and
    // NEVER calls untargeted `host_control.disconnect_session(None)` (preserves unrelated sessions)!
    apply_targeted_assist_session_teardown(
        &state.business.reaper_shared,
        aid,
        info.session_id,
        info.target_device_id.as_deref(),
        info.controller_spki_sha256.as_deref(),
        "远程协助票据已被主动撤销",
    )
    .await;

    Ok(())
}

#[tauri::command]
pub(crate) async fn favorite_list(
    state: State<'_, DesktopState>,
) -> Result<Vec<PartnerFavorite>, String> {
    state.business.client_lock.require_unlocked()?;
    let account_id = current_authenticated_account_id(&state.engine);
    Ok(state
        .business
        .partners
        .list_favorites_for(account_id.as_deref()))
}

#[tauri::command]
pub(crate) async fn favorite_add(
    favorite: Value,
    state: State<'_, DesktopState>,
) -> Result<PartnerFavorite, String> {
    state.business.client_lock.require_unlocked()?;
    let account_id = current_authenticated_account_id(&state.engine);
    state
        .business
        .partners
        .add_favorite_for(account_id.as_deref(), favorite)
}

#[tauri::command]
pub(crate) async fn favorite_remove(
    device_id: String,
    state: State<'_, DesktopState>,
) -> Result<(), String> {
    state.business.client_lock.require_unlocked()?;
    let account_id = current_authenticated_account_id(&state.engine);
    state
        .business
        .partners
        .remove_favorite_for(account_id.as_deref(), &device_id)
}

#[tauri::command]
pub(crate) async fn device_remark_list(
    state: State<'_, DesktopState>,
) -> Result<HashMap<String, String>, String> {
    state.business.client_lock.require_unlocked()?;
    let account_id = current_authenticated_account_id(&state.engine);
    Ok(state
        .business
        .partners
        .list_remarks_for(account_id.as_deref()))
}

#[tauri::command]
pub(crate) async fn device_remark_set(
    device_id: String,
    request: DeviceRemarkRequest,
    state: State<'_, DesktopState>,
) -> Result<Value, String> {
    state.business.client_lock.require_unlocked()?;
    let account_id = current_authenticated_account_id(&state.engine);
    state
        .business
        .partners
        .set_remark_for(account_id.as_deref(), &device_id, &request.remark)
}

#[tauri::command]
pub(crate) async fn device_remark_remove(
    device_id: String,
    state: State<'_, DesktopState>,
) -> Result<(), String> {
    state.business.client_lock.require_unlocked()?;
    let account_id = current_authenticated_account_id(&state.engine);
    state
        .business
        .partners
        .remove_remark_for(account_id.as_deref(), &device_id)
}

#[tauri::command]
pub(crate) async fn desktop_prefs_get(state: State<'_, DesktopState>) -> Result<Value, String> {
    Ok(state.business.prefs.get().to_ipc_value())
}

#[tauri::command]
pub(crate) async fn desktop_prefs_update(
    patch: Value,
    app_handle: AppHandle,
    state: State<'_, DesktopState>,
) -> Result<Value, String> {
    state.business.client_lock.require_unlocked()?;
    state
        .business
        .bind_runtime_handles(&state, Some(app_handle.clone()));

    let updated = state.business.prefs.update_patch(&patch)?;
    crate::tray_lifecycle::set_close_to_tray_preference(Some(updated.close_to_tray));
    state
        .business
        .send_float
        .sync_drag_drop_enabled(updated.drag_drop_float_enabled, Some(&app_handle));
    if !updated.allow_assist {
        let revoked_entries = state.business.assist.revoke_all();
        for info in revoked_entries {
            apply_targeted_assist_session_teardown(
                &state.business.reaper_shared,
                info.assist_id,
                info.session_id,
                info.target_device_id.as_deref(),
                info.controller_spki_sha256.as_deref(),
                "偏好设置已关闭远程协助开关",
            )
            .await;
        }
    }
    Ok(updated.to_ipc_value())
}

#[tauri::command]
pub(crate) async fn client_lock_status(state: State<'_, DesktopState>) -> Result<Value, String> {
    serde_json::to_value(state.business.client_lock.status())
        .map_err(|err| format!("序列化客户端锁状态失败: {err}"))
}

#[tauri::command]
pub(crate) async fn client_lock_set_password(
    password: String,
    state: State<'_, DesktopState>,
) -> Result<Value, String> {
    let status = state.business.client_lock.set_password(&password)?;
    serde_json::to_value(status).map_err(|err| format!("序列化客户端锁状态失败: {err}"))
}

#[tauri::command]
pub(crate) async fn client_lock_verify(
    password: String,
    state: State<'_, DesktopState>,
) -> Result<bool, String> {
    state.business.client_lock.verify(&password)
}

#[tauri::command]
pub(crate) async fn client_lock_clear(
    current_password: String,
    state: State<'_, DesktopState>,
) -> Result<Value, String> {
    let status = state.business.client_lock.clear(&current_password)?;
    serde_json::to_value(status).map_err(|err| format!("序列化客户端锁状态失败: {err}"))
}

#[tauri::command]
pub(crate) async fn client_lock_now(state: State<'_, DesktopState>) -> Result<Value, String> {
    let status = state.business.client_lock.lock_now()?;
    serde_json::to_value(status).map_err(|err| format!("序列化客户端锁状态失败: {err}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use linkpulse_core::business::FileTransferModule;
    use linkpulse_core::foundation::auth::{SessionAuthDecision, SessionAuthRequest};
    use linkpulse_core::foundation::tls::generate_self_signed_identity;
    use linkpulse_core::foundation::{BusServer, BusServerConfig, BusTlsServerConfig, BusinessRegistry};
    use linkpulse_core::storage::MemoryCredentialStore;
    use linkpulse_core::{TrustedControllerRecord, TrustedHostRecord};
    use linkpulse_proto::{DeviceCapabilities, DeviceInfo, DeviceStatus};
    use linkpulse_stream::ClientIdentity;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("lp-biz-{tag}-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn sample_device_view(
        device_id: &str,
        spki: Option<&str>,
        from_account: bool,
        discovered_on_lan: bool,
        trust_origin: Option<TrustOrigin>,
    ) -> MergedDeviceView {
        MergedDeviceView {
            device: DeviceInfo {
                device_id: device_id.to_string(),
                name: device_id.to_string(),
                os: DeviceOs::Windows,
                os_version: "Windows 11".to_string(),
                status: DeviceStatus::Online,
                latency_ms: Some(2),
                connection_label: "online".to_string(),
                display_label: "1080p".to_string(),
                codec_label: "H264".to_string(),
                capabilities: DeviceCapabilities {
                    os: DeviceOs::Windows,
                    max_resolution: "1920x1080".to_string(),
                    max_fps: 60,
                    codecs: vec![],
                    chroma_444: false,
                    virtual_display: false,
                },
                candidates: vec![],
                mac_address: None,
                allow_remote: true,
                last_seen: None,
                probe_port: None,
                is_self: false,
                apollo_http_port: Some(48189),
                apollo_https_port: Some(48184),
                is_trusted: trust_origin.is_some(),
                trust_origin: None,
                spki_sha256: spki.map(ToOwned::to_owned),
            },
            is_trusted: trust_origin.is_some(),
            discovered_on_lan,
            from_account_directory: from_account,
            host_spki_sha256: spki.map(ToOwned::to_owned),
            unverified_lan_spki_sha256: None,
            lan_ctrl_port: 48191,
            auth_policy: RemoteAuthPolicy::LanLocalTrust,
            trust_origin,
        }
    }

    struct RecordingAuthority {
        revoke_spki_calls: Mutex<Vec<(String, String)>>,
        revoke_session_calls: Mutex<Vec<(Uuid, String, String)>>,
    }

    impl RecordingAuthority {
        fn new() -> Self {
            Self {
                revoke_spki_calls: Mutex::new(Vec::new()),
                revoke_session_calls: Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait]
    impl SessionAuthority for RecordingAuthority {
        async fn authorize(
            &self,
            req: SessionAuthRequest,
        ) -> Result<SessionAuthDecision, FoundationError> {
            Ok(SessionAuthDecision {
                allowed: true,
                effective_permissions: req.requested_permissions,
                reason: "ok".to_string(),
            })
        }

        async fn revoke(&self, spki_sha256: &str, reason: &str) -> Result<(), FoundationError> {
            self.revoke_spki_calls
                .lock()
                .unwrap()
                .push((spki_sha256.to_string(), reason.to_string()));
            Ok(())
        }

        async fn revoke_session(
            &self,
            session_id: Uuid,
            spki_sha256: &str,
            reason: &str,
        ) -> Result<(), FoundationError> {
            self.revoke_session_calls.lock().unwrap().push((
                session_id,
                spki_sha256.to_string(),
                reason.to_string(),
            ));
            Ok(())
        }
    }

    #[test]
    fn base64_and_sha256_match_standard_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(
            base64_encode("瞬连 LinkPulse".as_bytes()),
            "556s6L+eIExpbmtQdWxzZQ=="
        );
        assert_eq!(
            base64_decode("556s6L+eIExpbmtQdWxzZQ==").expect("decode utf8"),
            "瞬连 LinkPulse".as_bytes()
        );
        assert!(base64_decode("bad!").is_err());

        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn c02_spki_resolution_rejects_unverified_lan_discovery_and_accepts_only_verified_anchors() {
        let dir = temp_dir("c02-spki");
        let trust_store = TrustStore::open(&dir).expect("open trust store");
        let lan_spki =
            "spki-1111111111111111111111111111111111111111111111111111111111111111";
        let trusted_spki =
            "spki-2222222222222222222222222222222222222222222222222222222222222222";
        let assist_spki =
            "spki-3333333333333333333333333333333333333333333333333333333333333333";
        let account_spki =
            "spki-4444444444444444444444444444444444444444444444444444444444444444";

        // 1. Unverified LAN-only discovery view MUST be rejected fail-closed (even when authenticated!).
        let lan_view = sample_device_view("lan-stranger", Some(lan_spki), false, true, None);
        assert!(resolve_verified_target_spki(
            "lan-stranger",
            &trust_store,
            None,
            false,
            std::slice::from_ref(&lan_view),
        )
        .is_err());
        assert!(resolve_verified_target_spki(
            "lan-stranger",
            &trust_store,
            None,
            true,
            std::slice::from_ref(&lan_view),
        )
        .is_err());

        // 2. Account-directory view rejected when NOT authenticated; accepted ONLY when authenticated.
        let acct_view = sample_device_view(
            "acct-peer",
            Some(account_spki),
            true,
            false,
            Some(TrustOrigin::SameAccount),
        );
        assert!(resolve_verified_target_spki(
            "acct-peer",
            &trust_store,
            None,
            false,
            std::slice::from_ref(&acct_view),
        )
        .is_err());
        assert_eq!(
            resolve_verified_target_spki(
                "acct-peer",
                &trust_store,
                None,
                true,
                std::slice::from_ref(&acct_view),
            )
            .expect("authenticated account directory anchor"),
            account_spki
        );

        // 3. Redeemed assist grant with verified target_spki_sha256 succeeds.
        let assist_resp = AssistRedeemResponse {
            assist_id: Uuid::new_v4(),
            target_device_id: "assist-peer".to_string(),
            target_spki_sha256: Some(assist_spki.to_string()),
            grant: SessionGrant {
                session_id: Uuid::new_v4(),
                target_device_id: "assist-peer".to_string(),
                token: "lpa_tok".to_string(),
                expires_at: Utc::now() + ChronoDuration::minutes(5),
                candidates: vec![],
                controller_spki_sha256: Some(lan_spki.to_string()),
                allowed_permissions: SessionPermission::control_only(),
                revoked: false,
            },
        };
        assert_eq!(
            resolve_verified_target_spki(
                "assist-peer",
                &trust_store,
                Some(&assist_resp),
                false,
                &[],
            )
            .expect("assist anchor"),
            assist_spki
        );

        // 4. Persisted TrustStore host anchor succeeds, and disagrees fail-closed against conflicting assist SPKI.
        trust_store
            .upsert_host(TrustedHostRecord {
                device_id: "trusted-peer".to_string(),
                name: "Trusted".to_string(),
                os: DeviceOs::Windows,
                spki_sha256: trusted_spki.to_string(),
                origin: TrustOrigin::LanOtpQr,
                last_known_addr: Some("127.0.0.1".to_string()),
                stream_http_port: Some(48189),
                stream_https_port: Some(48184),
                lan_ctrl_port: Some(48191),
                mac_address: None,
                account_id: None,
                trusted_at: Utc::now(),
                last_connected_at: None,
            })
            .unwrap();
        assert_eq!(
            resolve_verified_target_spki("trusted-peer", &trust_store, None, false, &[])
                .expect("trust store anchor"),
            trusted_spki
        );

        let mut conflicting_assist = assist_resp;
        conflicting_assist.target_device_id = "trusted-peer".to_string();
        assert!(
            resolve_verified_target_spki(
                "trusted-peer",
                &trust_store,
                Some(&conflicting_assist),
                false,
                &[],
            )
            .is_err(),
            "conflicting assist SPKI vs persisted TrustStore must fail closed"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn c03_bus_authorization_forwards_real_grants_and_gates_offline_lan_trust() {
        let dir = temp_dir("c03-auth");
        let trust_store = TrustStore::open(&dir).expect("open trust store");
        let prefs = DesktopPrefs::default();
        let ctrl_spki =
            "spki-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let host_spki =
            "spki-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let now = Utc::now();

        let term_perm = SessionPermission {
            view: false,
            input: false,
            tools: ToolPermission {
                terminal: true,
                ..ToolPermission::none()
            },
        };

        // 1. Active redeemed assist grant -> forwards real grant.token & grant.session_id!
        let assist_sid = Uuid::new_v4();
        let assist_resp = AssistRedeemResponse {
            assist_id: Uuid::new_v4(),
            target_device_id: "peer-1".to_string(),
            target_spki_sha256: Some(host_spki.to_string()),
            grant: SessionGrant {
                session_id: assist_sid,
                target_device_id: "peer-1".to_string(),
                token: "lpa_real_assist_token".to_string(),
                expires_at: now + ChronoDuration::minutes(10),
                candidates: vec![],
                controller_spki_sha256: Some(ctrl_spki.to_string()),
                allowed_permissions: term_perm,
                revoked: false,
            },
        };
        let plan_assist = resolve_bus_authorization_plan(
            "peer-1",
            BusStreamKind::Terminal,
            term_perm,
            ctrl_spki,
            RemoteAuthPolicy::SameAccountRequired,
            true,
            &trust_store,
            Some(&assist_resp),
            &prefs,
            now,
            |_| async { panic!("must NOT request second grant when active assist grant exists") },
        )
        .await
        .expect("assist plan");
        assert_eq!(plan_assist.session_id, assist_sid);
        assert_eq!(
            plan_assist.grant_token.as_deref(),
            Some("lpa_real_assist_token")
        );

        // 2. Authenticated without cached grant -> requests real scoped SessionGrant!
        let scoped_sid = Uuid::new_v4();
        let plan_scoped = resolve_bus_authorization_plan(
            "peer-1",
            BusStreamKind::Terminal,
            term_perm,
            ctrl_spki,
            RemoteAuthPolicy::SameAccountRequired,
            true,
            &trust_store,
            None,
            &prefs,
            now,
            move |req_p| async move {
                assert!(req_p.tools.terminal);
                Ok(SessionGrant {
                    session_id: scoped_sid,
                    target_device_id: "peer-1".to_string(),
                    token: "lpg_scoped_tool_token".to_string(),
                    expires_at: now + ChronoDuration::minutes(5),
                    candidates: vec![],
                    controller_spki_sha256: Some(ctrl_spki.to_string()),
                    allowed_permissions: req_p,
                    revoked: false,
                })
            },
        )
        .await
        .expect("scoped grant plan");
        assert_eq!(plan_scoped.session_id, scoped_sid);
        assert_eq!(
            plan_scoped.grant_token.as_deref(),
            Some("lpg_scoped_tool_token")
        );

        // 3. Explicit server denial NEVER falls back to grantless None!
        assert!(resolve_bus_authorization_plan(
            "peer-1",
            BusStreamKind::Terminal,
            term_perm,
            ctrl_spki,
            RemoteAuthPolicy::LanLocalTrust,
            true,
            &trust_store,
            None,
            &prefs,
            now,
            |_| async {
                Err(CoreError::Server {
                    status: 403,
                    message: "denied".to_string(),
                })
            },
        )
        .await
        .is_err());

        // 4. Offline without TrustStore entry MUST fail closed!
        assert!(resolve_bus_authorization_plan(
            "peer-1",
            BusStreamKind::Terminal,
            term_perm,
            ctrl_spki,
            RemoteAuthPolicy::LanLocalTrust,
            false,
            &trust_store,
            None,
            &prefs,
            now,
            |_| async { unreachable!() },
        )
        .await
        .is_err());

        // 5. Offline with TrustStore entry succeeds under LanLocalTrust, denied under SameAccountRequired!
        trust_store
            .upsert_host(TrustedHostRecord {
                device_id: "peer-1".to_string(),
                name: "Peer 1".to_string(),
                os: DeviceOs::Windows,
                spki_sha256: host_spki.to_string(),
                origin: TrustOrigin::LanOtpQr,
                last_known_addr: Some("127.0.0.1".to_string()),
                stream_http_port: Some(48189),
                stream_https_port: Some(48184),
                lan_ctrl_port: Some(48191),
                mac_address: None,
                account_id: None,
                trusted_at: now,
                last_connected_at: None,
            })
            .unwrap();
        assert!(resolve_bus_authorization_plan(
            "peer-1",
            BusStreamKind::Terminal,
            term_perm,
            ctrl_spki,
            RemoteAuthPolicy::SameAccountRequired,
            false,
            &trust_store,
            None,
            &prefs,
            now,
            |_| async { unreachable!() },
        )
        .await
        .is_err());
        let offline_plan = resolve_bus_authorization_plan(
            "peer-1",
            BusStreamKind::Terminal,
            term_perm,
            ctrl_spki,
            RemoteAuthPolicy::LanLocalTrust,
            false,
            &trust_store,
            None,
            &prefs,
            now,
            |_| async { unreachable!() },
        )
        .await
        .expect("offline trusted LAN plan");
        assert!(offline_plan.grant_token.is_none());
        assert!(offline_plan.effective_requested_permissions.tools.terminal);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn c11_and_i19_unified_transfer_requires_peer_executes_real_core_transfer_and_fixes_paths() {
        let dir = temp_dir("c11-i19");
        let host_root = dir.join("host_root");
        let recv_root = dir.join("recv_root");
        fs::create_dir_all(&host_root).unwrap();
        fs::create_dir_all(&recv_root).unwrap();

        let runtime = BusinessRuntime::new(dir.clone());
        runtime
            .prefs
            .update_patch(&json!({ "file_receive_dir": recv_root.to_string_lossy() }))
            .expect("set receive root");

        let sample_file = dir.join("release-notes.txt");
        let payload = b"hello linkpulse real core transfer payload with sha256 verification!";
        fs::write(&sample_file, payload).expect("write sample file");

        let (sink, active_drop) = runtime.transfer_wiring();
        assert!(active_drop.is_some());

        // C11: Raw TransferSink::enqueue WITHOUT an active connected peer MUST fail closed (never target=None)!
        assert!(sink
            .enqueue(TransferRequest {
                transfer_id: Uuid::new_v4(),
                direction: TransferDirection::Upload,
                source_kind: TransferSourceKind::WindowDrop,
                local_path: sample_file.to_string_lossy().to_string(),
                remote_dir: "Downloads".to_string(),
                conflict_policy: ConflictPolicy::Rename,
            })
            .await
            .is_err());

        // C11: Active peer WITHOUT file_upload permission MUST reject WindowDrop upload!
        let sid = Uuid::new_v4();
        runtime
            .transfers
            .set_active_window_drop_context(sid, "peer-live".to_string(), false);
        assert!(sink
            .enqueue(TransferRequest {
                transfer_id: Uuid::new_v4(),
                direction: TransferDirection::Upload,
                source_kind: TransferSourceKind::WindowDrop,
                local_path: sample_file.to_string_lossy().to_string(),
                remote_dir: "Downloads".to_string(),
                conflict_policy: ConflictPolicy::Rename,
            })
            .await
            .is_err());

        // C11: Active peer WITH file_upload permission enqueues with concrete target_device_id!
        runtime
            .transfers
            .set_active_window_drop_context(sid, "peer-live".to_string(), true);
        let wd_item = active_drop
            .unwrap()
            .enqueue(TransferRequest {
                transfer_id: Uuid::new_v4(),
                direction: TransferDirection::Upload,
                source_kind: TransferSourceKind::WindowDrop,
                local_path: sample_file.to_string_lossy().to_string(),
                remote_dir: "Downloads".to_string(),
                conflict_policy: ConflictPolicy::Rename,
            })
            .await
            .expect("enqueue window drop with live peer");
        assert_eq!(wd_item.source_kind, TransferSourceKind::WindowDrop);
        assert_eq!(
            runtime.transfers.target_device_for(wd_item.transfer_id).as_deref(),
            Some("peer-live")
        );

        // I19: Out-of-root absolute download path MUST fail with ZERO filesystem side effects!
        let outside_nonexistent_dir =
            std::env::temp_dir().join(format!("lp-i19-must-not-exist-{}", Uuid::new_v4()));
        let outside_file = outside_nonexistent_dir.join("sub").join("evil.bin");
        assert!(runtime
            .transfers
            .enqueue_for_peer_and_dispatch(
                "peer-live".to_string(),
                TransferRequest {
                    transfer_id: Uuid::new_v4(),
                    direction: TransferDirection::Download,
                    source_kind: TransferSourceKind::FileManager,
                    local_path: outside_file.to_string_lossy().to_string(),
                    remote_dir: "docs".to_string(),
                    conflict_policy: ConflictPolicy::Rename,
                },
                Some("evil.bin".to_string()),
                None,
                None,
            )
            .await
            .is_err());
        assert!(
            !outside_nonexistent_dir.exists(),
            "I19 violation: rejected out-of-root download path must NOT create directories on disk!"
        );

        // I19: Download remote_dir vs remote_name separation NEVER duplicates filename!
        let (pdir1, rname1, rpath1) =
            resolve_download_remote_dir_and_name("docs/2026/report.pdf", None, "report.pdf")
                .expect("legacy full path dedup");
        assert_eq!(pdir1, "docs/2026");
        assert_eq!(rname1, "report.pdf");
        assert_eq!(rpath1, "docs/2026/report.pdf");

        let (pdir2, rname2, rpath2) = resolve_download_remote_dir_and_name(
            "docs/2026",
            Some("server_file.bin"),
            "local_file.bin",
        )
        .expect("explicit remote_name");
        assert_eq!(pdir2, "docs/2026");
        assert_eq!(rname2, "server_file.bin");
        assert_eq!(rpath2, "docs/2026/server_file.bin");

        // C11 REAL END-TO-END BUS EXECUTION:
        // Spin up a real TLS 1.3 + HTTP/2 BusServer with FileTransferModule, connect via BusClient,
        // execute BOTH upload_file and download_file through DesktopTransferCoordinator -> core TransferManager!
        let server_id =
            generate_self_signed_identity("host-xfer", &["127.0.0.1", "localhost"])
                .expect("server id");
        let client_id =
            generate_self_signed_identity("ctrl-xfer", &["127.0.0.1", "localhost"])
                .expect("client id");
        let authority = Arc::new(RecordingAuthority::new());
        let mut registry = BusinessRegistry::new();
        let host_tm = Arc::new(TransferManager::with_root(&host_root));
        registry.register(Arc::new(FileTransferModule::new(Arc::clone(&host_tm))));

        let server = BusServer::new(
            BusServerConfig {
                bind_addr: "127.0.0.1:0".parse().unwrap(),
                tls: BusTlsServerConfig {
                    identity: server_id.clone(),
                    require_client_auth: true,
                },
            },
            Arc::new(registry),
        )
        .with_authority(authority)
        .start()
        .await
        .expect("start bus server");

        let client = BusClient::connect_addr(
            server.local_addr(),
            &linkpulse_core::foundation::BusTlsClientConfig {
                identity: client_id,
                expected_server_spki_sha256: Some(server_id.spki_sha256.clone()),
            },
        )
        .await
        .expect("connect bus client");

        let mut control = client.open_stream(BusStreamKind::Control).await.unwrap();
        client.hello(&mut control, HostCapabilities::default()).await.unwrap();
        let auth_res = client
            .authorize_session(
                &mut control,
                Uuid::new_v4(),
                Some("tok_xfer".to_string()),
                SessionPermission {
                    view: false,
                    input: false,
                    tools: ToolPermission {
                        file_upload: true,
                        file_download: true,
                        ..ToolPermission::none()
                    },
                },
            )
            .await
            .unwrap();
        assert!(matches!(
            auth_res,
            ControlMessage::AuthorizeResult { allowed: true, .. }
        ));

        let mut xfer_stream = client.open_stream(BusStreamKind::Transfer).await.unwrap();
        let (_cancel_tx, mut cancel_rx) = watch::channel(false);

        // Real upload via core TransferManager::upload_file
        let uploaded = runtime
            .transfers
            .execute_transfer_on_stream(
                &mut xfer_stream,
                "host-xfer".to_string(),
                TransferRequest {
                    transfer_id: Uuid::new_v4(),
                    direction: TransferDirection::Upload,
                    source_kind: TransferSourceKind::FileManager,
                    local_path: sample_file.to_string_lossy().to_string(),
                    remote_dir: "uploads".to_string(),
                    conflict_policy: ConflictPolicy::Overwrite,
                },
                None,
                &mut cancel_rx,
            )
            .await
            .expect("real upload must succeed");
        assert_eq!(uploaded.state, TransferState::Completed);
        assert_eq!(uploaded.transferred_bytes, payload.len() as u64);
        assert_eq!(uploaded.sha256.as_deref(), Some(sha256_hex(payload).as_str()));
        assert_eq!(
            fs::read(host_root.join("uploads").join("release-notes.txt")).unwrap(),
            payload
        );

        // Real download via core TransferManager::download_file (with legacy full remote_dir dedup!)
        let download_dest = recv_root.join("fetched").join("release-notes.txt");
        let downloaded = runtime
            .transfers
            .execute_transfer_on_stream(
                &mut xfer_stream,
                "host-xfer".to_string(),
                TransferRequest {
                    transfer_id: Uuid::new_v4(),
                    direction: TransferDirection::Download,
                    source_kind: TransferSourceKind::FileManager,
                    local_path: download_dest.to_string_lossy().to_string(),
                    remote_dir: "uploads/release-notes.txt".to_string(),
                    conflict_policy: ConflictPolicy::Overwrite,
                },
                None,
                &mut cancel_rx,
            )
            .await
            .expect("real download must succeed without filename duplication");
        assert_eq!(downloaded.state, TransferState::Completed);
        assert_eq!(downloaded.transferred_bytes, payload.len() as u64);
        assert_eq!(fs::read(&download_dest).unwrap(), payload);

        drop(xfer_stream);
        drop(control);
        drop(client);
        drop(server);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn c05_and_i05_port_forward_blocks_reserved_ports_strict_loopback_and_real_listener() {
        let dir = temp_dir("c05-i05-pf");
        let mgr = DesktopPortForwardManager::open(&dir);

        // C05: Reserved LinkPulse/Apollo ports (0, 47984..=48010, 48100..=48299) MUST be blocked
        // even for loopback 127.0.0.1 and CANNOT be allowlisted!
        for bad_port in [0u16, 47984, 47989, 48010, 48100, 48184, 48189, 48191, 48210, 48299] {
            let mut rule = PortForwardRule {
                id: format!("bad-{bad_port}"),
                name: "Reserved".to_string(),
                local_bind: "127.0.0.1".to_string(),
                local_port: 19000,
                remote_host: "127.0.0.1".to_string(),
                remote_port: bad_port,
                enabled: false,
                active_connections: 0,
                bytes_tx: 0,
                bytes_rx: 0,
            };
            assert!(
                mgr.validate_rule("dev-win", &mut rule).is_err(),
                "C05 must reject reserved port {bad_port}"
            );
            assert!(
                mgr.allow_target("10.0.0.5", bad_port).is_err(),
                "C05 must block allowlisting reserved port {bad_port}"
            );
        }

        // I05: Non-canonical loopback binds (0.0.0.0, 127.0.0.2, ::, LAN IP) MUST be rejected!
        for bad_bind in ["0.0.0.0", "::", "127.0.0.2", "192.168.1.10", "localhost"] {
            assert!(
                normalize_and_validate_loopback_bind(bad_bind).is_err(),
                "I05 must reject local_bind={bad_bind}"
            );
        }
        assert_eq!(normalize_and_validate_loopback_bind("").unwrap(), "127.0.0.1");
        assert_eq!(
            normalize_and_validate_loopback_bind("127.0.0.1").unwrap(),
            "127.0.0.1"
        );
        assert_eq!(normalize_and_validate_loopback_bind("::1").unwrap(), "::1");

        // I05: Real end-to-end TCP forwarding via core PortForwardClient + PortMappingModule!
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo_listener.local_addr().unwrap().port();
        let echo_task = tokio::spawn(async move {
            let (mut sock, _) = echo_listener.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let n = sock.read(&mut buf).await.unwrap();
            sock.write_all(&buf[..n]).await.unwrap();
        });

        // Pick a free ephemeral port for local_port.
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let free_local_port = probe.local_addr().unwrap().port();
        drop(probe);

        let (saved, bound_addr) = mgr
            .activate_local_loopback_rule(
                "local",
                PortForwardRule {
                    id: "rule-echo".to_string(),
                    name: "Echo".to_string(),
                    local_bind: "127.0.0.1".to_string(),
                    local_port: free_local_port,
                    remote_host: "127.0.0.1".to_string(),
                    remote_port: echo_port,
                    enabled: true,
                    active_connections: 0,
                    bytes_tx: 0,
                    bytes_rx: 0,
                },
            )
            .await
            .expect("activate real PortForwardClient listener");
        assert!(saved.enabled);
        assert_eq!(bound_addr.port(), free_local_port);

        // Send real TCP bytes through the forwarded local loopback port!
        let mut client_sock = tokio::net::TcpStream::connect(bound_addr).await.unwrap();
        client_sock.write_all(b"ping-i05").await.unwrap();
        let mut reply = [0u8; 8];
        client_sock.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ping-i05");
        drop(client_sock);
        echo_task.await.unwrap();

        // I05: If remote upsert fails (broken/closed stream), MUST NOT persist `enabled: true`!
        let (closed_host, closed_client) = BusStream::pair(BusStreamKind::Forward, 4);
        drop(closed_host);
        let fail_res = mgr
            .activate_rule_on_stream(
                "dead-peer",
                PortForwardRule {
                    id: "must-not-persist".to_string(),
                    name: "Broken".to_string(),
                    local_bind: "127.0.0.1".to_string(),
                    local_port: 19191,
                    remote_host: "127.0.0.1".to_string(),
                    remote_port: 8080,
                    enabled: true,
                    active_connections: 0,
                    bytes_tx: 0,
                    bytes_rx: 0,
                },
                closed_client,
                None,
                None,
                None,
                None,
            )
            .await;
        assert!(fail_res.is_err());
        assert!(
            mgr.list("dead-peer").unwrap().is_empty(),
            "I05 violation: failed remote upsert MUST NOT persist enabled rule"
        );

        // I05: If local listener bind fails (port already occupied), MUST NOT persist `enabled: true`!
        let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let occupied_port = occupied.local_addr().unwrap().port();
        let bind_fail = mgr
            .activate_local_loopback_rule(
                "local",
                PortForwardRule {
                    id: "occupied-rule".to_string(),
                    name: "Occupied".to_string(),
                    local_bind: "127.0.0.1".to_string(),
                    local_port: occupied_port,
                    remote_host: "127.0.0.1".to_string(),
                    remote_port: 8080,
                    enabled: true,
                    active_connections: 0,
                    bytes_tx: 0,
                    bytes_rx: 0,
                },
            )
            .await;
        assert!(bind_fail.is_err());
        assert!(
            !mgr.list("local")
                .unwrap()
                .iter()
                .any(|r| r.id == "occupied-rule"),
            "I05 violation: failed local listener bind MUST NOT persist enabled rule"
        );
        drop(occupied);

        // Persistence & removal check.
        mgr.remove_async("local", "rule-echo").await.unwrap();
        assert!(mgr.list("local").unwrap().is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn i09_clipboard_commits_after_ack_and_uses_real_inbound_subscription_and_remote_offers() {
        let clip = DesktopClipboardManager::new();
        let (mut peer_stream, local_stream) = BusStream::pair(BusStreamKind::Clipboard, 16);
        let push_inbound = Arc::new(tokio::sync::Notify::new());
        let push_inbound_srv = Arc::clone(&push_inbound);

        clip.attach_subscription_stream(
            "peer-a".to_string(),
            "local-dev".to_string(),
            local_stream,
            None,
            None,
            None,
        );

        // 1. Peer rejects first TextUpdate (Ack { accepted: false }) -> hash MUST NOT be committed,
        //    so retrying the EXACT SAME text dispatches again and succeeds!
        let responder = tokio::spawn(async move {
            // First send -> reject
            let f1 = peer_stream.recv().await.unwrap();
            let seq1 = match f1 {
                BusFrame::Clipboard(ClipboardMessage::TextUpdate { seq, .. }) => seq,
                other => panic!("unexpected frame 1: {other:?}"),
            };
            peer_stream
                .send(BusFrame::Clipboard(ClipboardMessage::Ack {
                    seq: seq1,
                    accepted: false,
                    reason: Some("transient failure".to_string()),
                }))
                .await
                .unwrap();

            // Retry of exact same text -> accept!
            let f2 = peer_stream.recv().await.unwrap();
            let seq2 = match f2 {
                BusFrame::Clipboard(ClipboardMessage::TextUpdate { seq, .. }) => seq,
                other => panic!("unexpected frame 2: {other:?}"),
            };
            peer_stream
                .send(BusFrame::Clipboard(ClipboardMessage::Ack {
                    seq: seq2,
                    accepted: true,
                    reason: None,
                }))
                .await
                .unwrap();

            // Wait until local side finishes asserting post-ack echo suppression before pushing
            // newer remote inbound frames.
            push_inbound_srv.notified().await;

            // Peer pushes inbound FileOffer (remote offer)
            peer_stream
                .send(BusFrame::Clipboard(ClipboardMessage::FileOffer {
                    origin_device_id: "peer-a".to_string(),
                    seq: 10,
                    files: vec![ClipboardFileDescriptor {
                        id: "remote-file-1".to_string(),
                        name: "design.png".to_string(),
                        size_bytes: 2048,
                        is_dir: false,
                        sha256: None,
                    }],
                }))
                .await
                .unwrap();
            let offer_ack = peer_stream.recv().await.unwrap();
            assert!(matches!(
                offer_ack,
                BusFrame::Clipboard(ClipboardMessage::Ack {
                    seq: 10,
                    accepted: true,
                    ..
                })
            ));

            // Peer pushes inbound TextUpdate -> triggers anti-loop suppression on subsequent outbound
            let inbound_text = "from-remote-peer";
            peer_stream
                .send(BusFrame::Clipboard(ClipboardMessage::TextUpdate {
                    origin_device_id: "peer-a".to_string(),
                    seq: 11,
                    sha256: sha256_hex(inbound_text.as_bytes()),
                    text: inbound_text.to_string(),
                }))
                .await
                .unwrap();
            let text_ack = peer_stream.recv().await.unwrap();
            assert!(matches!(
                text_ack,
                BusFrame::Clipboard(ClipboardMessage::Ack {
                    seq: 11,
                    accepted: true,
                    ..
                })
            ));
            peer_stream
        });

        // Attempt 1 fails -> MUST NOT commit hash!
        assert!(clip
            .dispatch_text_over_subscription("peer-a", "local-dev", "retry-me".to_string())
            .await
            .is_err());
        assert_eq!(clip.get_state(Some("peer-a")).last_text_sha256, None);

        // Attempt 2 with SAME text MUST dispatch (not suppressed!) and commit after Ack!
        assert_eq!(
            clip.dispatch_text_over_subscription("peer-a", "local-dev", "retry-me".to_string())
                .await
                .expect("retry must succeed"),
            true
        );
        // Attempt 3 with SAME text is now suppressed as anti-loop!
        assert_eq!(
            clip.dispatch_text_over_subscription("peer-a", "local-dev", "retry-me".to_string())
                .await
                .expect("post-ack echo must suppress"),
            false
        );

        // Now allow remote peer to push inbound FileOffer(seq=10) & TextUpdate(seq=11).
        push_inbound.notify_one();
        let _keep_peer = responder.await.unwrap();

        // A late/stale outbound Ack (seq=1 < 11) MUST NOT clobber newer inbound text!
        clip.commit_outbound_text_acked("peer-a", "local-dev", 1, sha256_hex(b"stale-text"));

        // Local file offer MUST NOT satisfy remote file descriptor resolution!
        clip.commit_local_file_offer(
            "peer-a",
            20,
            vec![ClipboardFileDescriptor {
                id: "local-only-file".to_string(),
                name: "mine.txt".to_string(),
                size_bytes: 10,
                is_dir: false,
                sha256: None,
            }],
        );
        assert!(
            clip.resolve_remote_requested_descriptors("peer-a", &["local-only-file".to_string()])
                .is_err(),
            "I09 violation: clipboard_request_files must NOT resolve locally offered descriptors!"
        );

        // Remote peer's offered descriptor resolves cleanly!
        let resolved = clip
            .resolve_remote_requested_descriptors("peer-a", &["remote-file-1".to_string()])
            .expect("remote file offer must resolve");
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].name, "design.png");

        // Inbound text recorded by live subscription suppresses outbound echo!
        assert!(matches!(
            clip.plan_outbound_text("peer-a", "from-remote-peer").unwrap(),
            ClipboardOutboundPlan::SuppressedLoop { .. }
        ));
    }

    #[tokio::test]
    async fn c13_and_i16_periodic_reaper_auto_expires_and_targeted_revoke_preserves_persistent_trust() {
        let dir = temp_dir("c13-i16-reaper");
        let runtime = BusinessRuntime::new_with_reaper_interval(dir.clone(), Duration::from_millis(30));

        let authority = Arc::new(RecordingAuthority::new());
        let id = Arc::new(ClientIdentity::generate_ephemeral().expect("id"));
        let streaming = Arc::new(LiveStreamingController::from_identity(id));
        runtime.bind_test_reaper_targets(authority.clone(), &streaming);

        let host_spki =
            "spki-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let ctrl_spki =
            "spki-fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
        let now = Utc::now();

        // Create a short-lived ticket (80ms) and redeem it locally.
        let ticket = runtime
            .assist
            .create_ticket_with_exact_ttl(
                "host-1",
                Some(host_spki),
                SessionPermission::view_only(),
                ChronoDuration::milliseconds(80),
                60,
                now,
            )
            .expect("create short ticket");
        let redeemed = runtime
            .assist
            .redeem_local(
                &AssistRedeemRequest {
                    nine_digit_code: ticket.nine_digit_code.clone(),
                    temp_code: ticket.temp_code.clone(),
                    controller_device_id: "ctrl-1".to_string(),
                    controller_spki_sha256: ctrl_spki.to_string(),
                    controller_name: "Helper".to_string(),
                },
                "host-1",
                Some(host_spki.to_string()),
                true,
                now,
            )
            .expect("redeem");
        let assist_sid = redeemed.grant.session_id;

        // Register a matching in-flight streaming attempt for `assist_sid`.
        streaming.register_test_pending_attempt_with_session(
            "host-1",
            Some(assist_sid),
            Some(ctrl_spki),
        );

        // Wait WITHOUT calling ANY Tauri command -> lifecycle-owned periodic reaper MUST auto-fire!
        tokio::time::sleep(Duration::from_millis(250)).await;

        assert!(
            streaming.is_test_pending_attempt_cancelled(),
            "C13: periodic reaper must automatically cancel matching streaming session on expiry"
        );
        let session_revokes = authority.revoke_session_calls.lock().unwrap().clone();
        assert!(
            session_revokes.iter().any(|(sid, spki, _)| *sid == assist_sid && spki == ctrl_spki),
            "C13+I16: reaper must invoke targeted SessionAuthority::revoke_session, saw {session_revokes:?}"
        );
        assert!(
            authority.revoke_spki_calls.lock().unwrap().is_empty(),
            "I16: expiring temporary assist session MUST NEVER invoke broad authority.revoke (persistent trust wipe)!"
        );

        // I16: Manual revoke of an assist ticket does NOT cancel an UNRELATED session to the same peer!
        let unrelated_sid = Uuid::new_v4();
        streaming.register_test_pending_attempt_with_session(
            "host-1",
            Some(unrelated_sid),
            Some(ctrl_spki),
        );
        let ticket2 = runtime
            .assist
            .create_ticket(
                "host-1",
                Some(host_spki),
                true,
                false,
                AssistCodeMode::Temporary,
                SessionPermission::view_only(),
                300,
                Utc::now(),
            )
            .unwrap();
        let redeemed2 = runtime
            .assist
            .redeem_local(
                &AssistRedeemRequest {
                    nine_digit_code: ticket2.nine_digit_code,
                    temp_code: ticket2.temp_code,
                    controller_device_id: "ctrl-1".to_string(),
                    controller_spki_sha256: ctrl_spki.to_string(),
                    controller_name: "Helper".to_string(),
                },
                "host-1",
                Some(host_spki.to_string()),
                true,
                Utc::now(),
            )
            .unwrap();
        let info = runtime.assist.revoke_ticket(ticket2.assist_id).unwrap();
        apply_targeted_assist_session_teardown(
            &runtime.reaper_shared,
            ticket2.assist_id,
            info.session_id,
            info.target_device_id.as_deref(),
            info.controller_spki_sha256.as_deref(),
            "manual revoke",
        )
        .await;
        assert!(
            !streaming.is_test_pending_attempt_cancelled(),
            "I16: revoking assist session MUST NOT disconnect unrelated active session"
        );
        assert!(authority
            .revoke_session_calls
            .lock()
            .unwrap()
            .iter()
            .any(|(sid, _, _)| *sid == redeemed2.grant.session_id));
        assert!(authority.revoke_spki_calls.lock().unwrap().is_empty());

        drop(runtime);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn c12_remote_assist_create_and_redeem_require_authenticated_bearer_requests() {
        let ctrl_spki =
            "spki-6666666666666666666666666666666666666666666666666666666666666666";
        let host_spki =
            "spki-7777777777777777777777777777777777777777777777777777777777777777";
        let assist_id = Uuid::new_v4();
        let grant_sid = Uuid::new_v4();

        // Missing Bearer token fails closed locally before making any unauthenticated request!
        let req = AssistRedeemRequest {
            nine_digit_code: "123456789".to_string(),
            temp_code: "ABCDEF".to_string(),
            controller_device_id: "ctrl-1".to_string(),
            controller_spki_sha256: ctrl_spki.to_string(),
            controller_name: "Ctrl".to_string(),
        };
        assert!(assist_redeem_remote_http("http://127.0.0.1:1", "", &req)
            .await
            .is_err());
        assert!(assist_create_ticket_remote_http(
            "http://127.0.0.1:1",
            "",
            "host-1",
            Some(host_spki.to_string()),
            SessionPermission::view_only(),
            300
        )
        .await
        .is_err());

        // Loopback Control Server verifying Authorization: Bearer header on BOTH create & redeem!
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ticket_json = serde_json::to_string(&AssistCodeTicket {
            assist_id,
            device_id: "host-1".to_string(),
            nine_digit_code: "123456789".to_string(),
            temp_code: "ABCDEF".to_string(),
            expires_at: Utc::now() + ChronoDuration::minutes(5),
            allowed_permissions: SessionPermission::view_only(),
            max_duration_secs: 300,
        })
        .unwrap();
        let redeem_json = serde_json::to_string(&AssistRedeemResponse {
            assist_id,
            target_device_id: "host-1".to_string(),
            target_spki_sha256: Some(host_spki.to_string()),
            grant: SessionGrant {
                session_id: grant_sid,
                target_device_id: "host-1".to_string(),
                token: "lpa_server_issued".to_string(),
                expires_at: Utc::now() + ChronoDuration::minutes(5),
                candidates: vec![],
                controller_spki_sha256: Some(ctrl_spki.to_string()),
                allowed_permissions: SessionPermission::view_only(),
                revoked: false,
            },
        })
        .unwrap();

        let srv = tokio::spawn(async move {
            for (expected_path, body) in [
                ("POST /api/v1/assist/tickets ", ticket_json),
                ("POST /api/v1/assist/redeem ", redeem_json),
            ] {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap();
                let text = String::from_utf8_lossy(&buf[..n]);
                assert!(text.starts_with(expected_path), "unexpected req: {text}");
                assert!(
                    text.to_ascii_lowercase()
                        .contains("authorization: bearer jwt-assist-auth"),
                    "C12 violation: missing Bearer auth header in {text}"
                );
                let http = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                sock.write_all(http.as_bytes()).await.unwrap();
            }
        });

        let created = assist_create_ticket_remote_http(
            &format!("http://{addr}"),
            "jwt-assist-auth",
            "host-1",
            Some(host_spki.to_string()),
            SessionPermission::view_only(),
            300,
        )
        .await
        .expect("remote ticket create");
        assert_eq!(created.assist_id, assist_id);

        let redeemed =
            assist_redeem_remote_http(&format!("http://{addr}"), "jwt-assist-auth", &req)
                .await
                .expect("remote redeem");
        assert_eq!(redeemed.grant.session_id, grant_sid);
        assert_eq!(redeemed.target_spki_sha256.as_deref(), Some(host_spki));
        srv.await.unwrap();
    }

    #[test]
    fn c15_partner_favorites_and_remarks_are_strictly_scoped_per_account_and_cleared_on_switch() {
        let dir = temp_dir("c15-partners");
        let store = DesktopPartnerStore::open(&dir);

        // Account A writes favorite + remark.
        let fav_a = store
            .add_favorite_for(
                Some("account-alice"),
                json!({
                    "device_id": "partner-mac",
                    "nine_digit_code": "641 730 578",
                    "name": "Alice MacBook",
                    "remark": "Alice 私密备注",
                    "os": "macos"
                }),
            )
            .expect("add fav A");
        assert_eq!(fav_a.nine_digit_code.as_deref(), Some("641730578"));
        store
            .set_remark_for(Some("account-alice"), "partner-mac", "主力剪辑机-A")
            .expect("set remark A");

        // Switch to Account B -> MUST NEVER see Account A's favorites or remarks!
        assert!(
            store.list_favorites_for(Some("account-bob")).is_empty(),
            "C15 violation: Account B saw Account A's favorites!"
        );
        assert!(
            store.list_remarks_for(Some("account-bob")).is_empty(),
            "C15 violation: Account B saw Account A's remarks!"
        );

        // Account B writes its own isolated data.
        store
            .add_favorite_for(
                Some("account-bob"),
                json!({
                    "device_id": "bob-win",
                    "name": "Bob Workstation",
                    "os": "windows"
                }),
            )
            .expect("add fav B");
        store
            .set_remark_for(Some("account-bob"), "bob-win", "Bob 备注")
            .expect("set remark B");

        // Logout (None -> "local_offline") -> MUST NOT see Account A or Account B!
        assert!(store.list_favorites_for(None).is_empty());
        assert!(store.list_remarks_for(None).is_empty());

        // Separate hashed files on disk for both favorites and remarks.
        let fav_a_path = store.favorites_path_for_account(Some("account-alice"));
        let fav_b_path = store.favorites_path_for_account(Some("account-bob"));
        let rem_a_path = store.remarks_path_for_account(Some("account-alice"));
        let rem_b_path = store.remarks_path_for_account(Some("account-bob"));
        assert_ne!(fav_a_path, fav_b_path);
        assert_ne!(rem_a_path, rem_b_path);
        assert!(fav_a_path.exists());
        assert!(fav_b_path.exists());
        assert!(rem_a_path.exists());
        assert!(rem_b_path.exists());

        // Reopen from disk and switch back to Account A -> ONLY Account A's data is restored.
        let reopened = DesktopPartnerStore::open(&dir);
        let restored_a_favs = reopened.list_favorites_for(Some("account-alice"));
        assert_eq!(restored_a_favs.len(), 1);
        assert_eq!(restored_a_favs[0].device_id, "partner-mac");
        assert_eq!(
            reopened
                .list_remarks_for(Some("account-alice"))
                .get("partner-mac")
                .map(String::as_str),
            Some("主力剪辑机-A")
        );

        reopened
            .remove_favorite_for(Some("account-alice"), "partner-mac")
            .unwrap();
        reopened
            .remove_remark_for(Some("account-alice"), "partner-mac")
            .unwrap();
        assert!(reopened.list_favorites_for(Some("account-alice")).is_empty());
        assert!(reopened.list_remarks_for(Some("account-alice")).is_empty());
        // Account B remains intact!
        assert_eq!(reopened.list_favorites_for(Some("account-bob")).len(), 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn c16_client_lock_require_unlocked_blocks_while_locked_and_allows_after_unlock() {
        let dir = temp_dir("c16-lock");
        let lock = ClientLockStore::open(&dir);
        assert!(lock.require_unlocked().is_ok());

        lock.set_password("Secret#2026").expect("set password");
        assert!(lock.require_unlocked().is_ok());

        lock.lock_now().expect("lock now");
        assert!(
            lock.require_unlocked().is_err(),
            "C16: locked client must reject sensitive biz operations"
        );

        assert!(!lock.verify("wrong-pass").expect("verify wrong"));
        assert!(lock.require_unlocked().is_err());

        assert!(lock.verify("Secret#2026").expect("verify right"));
        assert!(lock.require_unlocked().is_ok());

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn i04_local_terminal_rejects_custom_exe_uses_core_pty_resize_and_cleans_map_on_exit() {
        let mgr = DesktopTerminalManager::new();

        // 1. Arbitrary caller-selected executable MUST be rejected!
        for custom_shell in ["calc.exe", "C:\\Windows\\System32\\notepad.exe", "/usr/bin/python3"] {
            let err = mgr
                .open_local_ordinary_shell(
                    TerminalOpenRequestDto {
                        target_device_id: "local".to_string(),
                        cols: 80,
                        rows: 24,
                        shell: Some(custom_shell.to_string()),
                        cwd: None,
                    },
                    None,
                )
                .await
                .expect_err("I04 must reject arbitrary caller-selected executable");
            assert!(err.contains("默认交互式 Shell"));
        }
        assert_eq!(mgr.active_session_count(), 0);

        // 2. Opening default OS shell via core ConPTY/PTY succeeds, supports real PTY resize,
        //    and ALWAYS removes exited session from the map when the shell exits!
        let info = mgr
            .open_local_ordinary_shell(
                TerminalOpenRequestDto {
                    target_device_id: "local".to_string(),
                    cols: 80,
                    rows: 24,
                    shell: None,
                    cwd: None,
                },
                None,
            )
            .await
            .expect("open default OS PTY shell");
        let tid = Uuid::parse_str(&info.terminal_id).unwrap();
        assert_eq!(mgr.active_session_count(), 1);

        // Real PTY resize
        mgr.resize(tid, 120, 40)
            .await
            .expect("real PTY resize must succeed");

        // Send `exit\r\n` and wait for natural exit -> entry MUST be automatically removed!
        mgr.write_base64(tid, base64_encode(b"exit\r\n"))
            .await
            .expect("write exit to PTY");

        let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
        while mgr.active_session_count() > 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(
            mgr.active_session_count(),
            0,
            "I04 violation: exited local PTY terminal session must be removed from session map!"
        );
    }

    #[test]
    fn i18_send_float_gate_requires_directional_file_upload_and_ignores_legacy_file_transfer() {
        let dir = temp_dir("i18-send-float");
        let trust_store = TrustStore::open(&dir).expect("open trust store");
        let ctrl_spki =
            "spki-8888888888888888888888888888888888888888888888888888888888888888";

        // Client with legacy `permission.file_transfer = true` but NO TrustStore `file_upload`!
        let mut legacy_perm = SessionPermission::control_only().to_media_permission();
        legacy_perm.file_transfer = true;
        let connected_client = PairedEngineClient {
            uuid: "eng-client-1".to_string(),
            name: "Ctrl".to_string(),
            permission: legacy_perm,
            always_use_virtual_display: false,
            connected: true,
            spki_sha256: Some(ctrl_spki.to_string()),
            paired_at: None,
        };

        // Case 1: Only legacy `client.permission.file_transfer = true` -> MUST BE FALSE!
        let (_, allowed_legacy) = evaluate_hosted_send_float_file_upload_grant(
            std::slice::from_ref(&connected_client),
            &trust_store,
            &[],
        );
        assert!(
            !allowed_legacy,
            "I18 violation: legacy client.permission.file_transfer must NOT unlock send-float"
        );

        // Case 2: TrustStore grants ONLY `file_download = true, file_upload = false` -> MUST BE FALSE!
        trust_store
            .upsert_controller_with_tools(
                TrustedControllerRecord {
                    client_device_id: "ctrl-1".to_string(),
                    client_name: "Ctrl".to_string(),
                    client_os: DeviceOs::Macos,
                    client_spki_sha256: ctrl_spki.to_string(),
                    engine_client_uuid: Some("eng-client-1".to_string()),
                    permission: SessionPermission::control_only().to_media_permission(),
                    always_use_virtual_display: false,
                    origin: TrustOrigin::LanOtpQr,
                    account_id: None,
                    trusted_at: Utc::now(),
                    last_seen_at: None,
                },
                ToolPermission {
                    file_download: true,
                    file_upload: false,
                    ..ToolPermission::none()
                },
            )
            .unwrap();
        let (_, allowed_download_only) = evaluate_hosted_send_float_file_upload_grant(
            std::slice::from_ref(&connected_client),
            &trust_store,
            &[],
        );
        assert!(
            !allowed_download_only,
            "I18 violation: file_download alone must NOT unlock send-float"
        );

        // Case 3: TrustStore grants directional `file_upload = true` -> ALLOWED!
        trust_store
            .set_controller_tool_permission(
                ctrl_spki,
                ToolPermission {
                    file_upload: true,
                    ..ToolPermission::none()
                },
            )
            .unwrap();
        let (peer, allowed_upload) = evaluate_hosted_send_float_file_upload_grant(
            std::slice::from_ref(&connected_client),
            &trust_store,
            &[],
        );
        assert_eq!(peer.as_deref(), Some("eng-client-1"));
        assert!(allowed_upload);

        // Case 4: Active assist session denies `file_upload` even if TrustStore allowed it -> intersection denies!
        let assist_no_upload = ActiveHostedAssistSession {
            assist_id: Uuid::new_v4(),
            session_id: Uuid::new_v4(),
            controller_spki_sha256: ctrl_spki.to_string(),
            allowed_permissions: SessionPermission::view_only(),
            expires_at: Utc::now() + ChronoDuration::minutes(5),
        };
        let (_, allowed_assist_intersect) = evaluate_hosted_send_float_file_upload_grant(
            std::slice::from_ref(&connected_client),
            &trust_store,
            std::slice::from_ref(&assist_no_upload),
        );
        assert!(!allowed_assist_intersect);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn safe_directory_listing_and_terminal_validation_enforce_boundaries() {
        let dir = temp_dir("safe-list");
        let sub = dir.join("subdir");
        fs::create_dir_all(&sub).expect("create subdir");
        fs::write(sub.join("notes.md"), b"abc").expect("write file");

        let root_entries =
            DesktopTransferCoordinator::list_safe_directory(&dir, "").expect("list root");
        assert_eq!(root_entries.len(), 1);
        assert!(root_entries[0].is_dir);
        assert_eq!(root_entries[0].name, "subdir");

        let sub_entries =
            DesktopTransferCoordinator::list_safe_directory(&dir, "subdir").expect("list subdir");
        assert_eq!(sub_entries.len(), 1);
        assert!(!sub_entries[0].is_dir);
        assert_eq!(sub_entries[0].name, "notes.md");
        assert_eq!(sub_entries[0].size_bytes, 3);

        assert!(DesktopTransferCoordinator::list_safe_directory(&dir, "../").is_err());
        assert!(DesktopTransferCoordinator::list_safe_directory(&dir, "subdir/../../etc").is_err());

        assert!(DesktopTerminalManager::validate_open_request(&TerminalOpenRequestDto {
            target_device_id: "peer-1".to_string(),
            cols: 5,
            rows: 24,
            shell: None,
            cwd: None,
        })
        .is_err());
        assert!(DesktopTerminalManager::validate_open_request(&TerminalOpenRequestDto {
            target_device_id: "peer-1".to_string(),
            cols: 80,
            rows: 24,
            shell: None,
            cwd: Some("../../etc".to_string()),
        })
        .is_err());
        assert!(DesktopTerminalManager::validate_open_request(&TerminalOpenRequestDto {
            target_device_id: "peer-1".to_string(),
            cols: 120,
            rows: 36,
            shell: None,
            cwd: Some("workspace".to_string()),
        })
        .is_ok());

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn terminal_write_rejects_bad_base64_and_unknown_sessions() {
        let mgr = DesktopTerminalManager::new();
        let unknown = Uuid::new_v4();
        assert!(mgr
            .write_base64(unknown, "not-valid-b64!".to_string())
            .await
            .is_err());
        assert!(mgr.write_base64(unknown, "aGk=".to_string()).await.is_err());
        assert!(mgr.resize(unknown, 80, 24).await.is_err());
        assert!(mgr.close(unknown).await.is_err());
    }

    #[test]
    fn assist_tickets_enforce_spki_binding_one_time_redeem_expiry_and_revocation() {
        let assist = DesktopAssistManager::new();
        let host_spki =
            "spki-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let ctrl_spki =
            "spki-fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

        let id1 = assist.identity(
            "host-1",
            Some(host_spki.to_string()),
            true,
            AssistCodeMode::Temporary,
        );
        let id2 = assist.identity(
            "host-1",
            Some(host_spki.to_string()),
            true,
            AssistCodeMode::Temporary,
        );
        assert_eq!(id1.nine_digit_code.len(), 9);
        assert_eq!(id1.nine_digit_code, id2.nine_digit_code);

        let now = Utc::now();
        let requested = SessionPermission {
            view: true,
            input: true,
            tools: ToolPermission::all_enabled(),
        };
        let ticket = assist
            .create_ticket(
                "host-1",
                Some(host_spki),
                true,
                false,
                AssistCodeMode::Temporary,
                requested,
                300,
                now,
            )
            .expect("create ticket");
        assert!(!ticket.allowed_permissions.tools.file_upload);
        assert!(!ticket.allowed_permissions.tools.file_download);

        let bad_req = AssistRedeemRequest {
            nine_digit_code: ticket.nine_digit_code.clone(),
            temp_code: "WRONG1".to_string(),
            controller_device_id: "ctrl-1".to_string(),
            controller_spki_sha256: ctrl_spki.to_string(),
            controller_name: "Controller".to_string(),
        };
        assert!(assist
            .redeem_local(&bad_req, "host-1", Some(host_spki.to_string()), true, now)
            .is_err());

        let good_req = AssistRedeemRequest {
            temp_code: ticket.temp_code.clone(),
            ..bad_req
        };
        let redeemed = assist
            .redeem_local(&good_req, "host-1", Some(host_spki.to_string()), true, now)
            .expect("redeem once");
        assert_eq!(
            redeemed.grant.controller_spki_sha256.as_deref(),
            Some(ctrl_spki)
        );

        assert!(assist
            .redeem_local(&good_req, "host-1", Some(host_spki.to_string()), true, now)
            .is_err());

        let expired = assist.reap_expired(now + ChronoDuration::seconds(301));
        assert_eq!(expired.len(), 1);
        assert_eq!(
            expired[0].controller_spki_sha256.as_deref(),
            Some(ctrl_spki)
        );

        let ticket2 = assist
            .create_ticket(
                "host-1",
                Some(host_spki),
                true,
                false,
                AssistCodeMode::Temporary,
                SessionPermission::view_only(),
                300,
                now,
            )
            .expect("create second ticket");
        assist
            .revoke_ticket(ticket2.assist_id)
            .expect("revoke second ticket");
        let revoked_req = AssistRedeemRequest {
            nine_digit_code: ticket2.nine_digit_code,
            temp_code: ticket2.temp_code,
            controller_device_id: "ctrl-2".to_string(),
            controller_spki_sha256: ctrl_spki.to_string(),
            controller_name: "Controller 2".to_string(),
        };
        assert!(assist
            .redeem_local(&revoked_req, "host-1", Some(host_spki.to_string()), true, now)
            .is_err());

        let ticket3 = assist
            .create_ticket(
                "host-1",
                Some(host_spki),
                true,
                false,
                AssistCodeMode::Temporary,
                SessionPermission::view_only(),
                300,
                now,
            )
            .expect("create third ticket");
        for _ in 0..MAX_ASSIST_FAILED_ATTEMPTS {
            let _ = assist.redeem_local(
                &AssistRedeemRequest {
                    nine_digit_code: ticket3.nine_digit_code.clone(),
                    temp_code: "BAD999".to_string(),
                    controller_device_id: "ctrl-3".to_string(),
                    controller_spki_sha256: ctrl_spki.to_string(),
                    controller_name: "BruteForcer".to_string(),
                },
                "host-1",
                Some(host_spki.to_string()),
                true,
                now,
            );
        }
        let locked_err = assist
            .redeem_local(
                &AssistRedeemRequest {
                    nine_digit_code: ticket3.nine_digit_code,
                    temp_code: ticket3.temp_code,
                    controller_device_id: "ctrl-3".to_string(),
                    controller_spki_sha256: ctrl_spki.to_string(),
                    controller_name: "BruteForcer".to_string(),
                },
                "host-1",
                Some(host_spki.to_string()),
                true,
                now,
            )
            .expect_err("should be rate limited after 5 failures");
        assert!(locked_err.contains("错误次数过多"));
    }

    #[test]
    fn desktop_transfer_start_request_accepts_both_legacy_and_remote_name_payloads() {
        let tid = Uuid::new_v4();
        let legacy: DesktopTransferStartRequest = serde_json::from_value(json!({
            "transfer_id": tid,
            "direction": "download",
            "source_kind": "file_manager",
            "local_path": "report.pdf",
            "remote_dir": "docs/report.pdf",
            "conflict_policy": "rename"
        }))
        .expect("legacy json");
        assert!(legacy.remote_name.is_none());

        let modern: DesktopTransferStartRequest = serde_json::from_value(json!({
            "transfer_id": tid,
            "direction": "download",
            "source_kind": "file_manager",
            "local_path": "report.pdf",
            "remote_dir": "docs",
            "remote_name": "report.pdf",
            "conflict_policy": "rename"
        }))
        .expect("modern json with remote_name");
        assert_eq!(modern.remote_name.as_deref(), Some("report.pdf"));
    }

    #[tokio::test]
    async fn c11_background_transfer_worker_executes_against_real_bus_server_without_manual_pump() {
        // Proves DesktopTransferCoordinator's background worker actually connects and runs
        // TransferManager::upload_file end-to-end when runtime handles are bound!
        let dir = temp_dir("c11-bg-worker");
        let host_root = dir.join("host_root");
        let ctrl_dir = dir.join("ctrl_dir");
        fs::create_dir_all(&host_root).unwrap();
        fs::create_dir_all(&ctrl_dir).unwrap();

        let server_id =
            generate_self_signed_identity("bg-host", &["127.0.0.1", "localhost"]).unwrap();
        let ctrl_identity = Arc::new(ClientIdentity::generate_ephemeral().unwrap());
        let ctrl_spki = ctrl_identity.spki_sha256().unwrap();

        let mut registry = BusinessRegistry::new();
        let host_tm = Arc::new(TransferManager::with_root(&host_root));
        registry.register(Arc::new(FileTransferModule::new(host_tm)));

        let authority = Arc::new(RecordingAuthority::new());
        let server = BusServer::new(
            BusServerConfig {
                bind_addr: "127.0.0.1:0".parse().unwrap(),
                tls: BusTlsServerConfig {
                    identity: server_id.clone(),
                    require_client_auth: true,
                },
            },
            Arc::new(registry),
        )
        .with_authority(authority)
        .start()
        .await
        .expect("start bus server");

        let mut cfg = linkpulse_core::EngineConfig::new(ctrl_dir.clone());
        cfg.role = linkpulse_core::DeviceRole::ControllerOnly;
        cfg.enable_mdns = false;
        cfg.enable_udp_discovery = false;
        cfg.enable_lan_pair_server = false;
        cfg.rtt_probe_interval = Duration::from_secs(60);
        let engine = LinkPulseEngine::start_with_store(
            cfg,
            Arc::new(MemoryCredentialStore::default()),
        )
        .await
        .expect("start ctrl engine");

        // Persist verified host SPKI and bus port in TrustStore (C02 + C03 offline trusted path).
        engine
            .trust_store()
            .upsert_host(TrustedHostRecord {
                device_id: "bg-host".to_string(),
                name: "BG Host".to_string(),
                os: DeviceOs::Windows,
                spki_sha256: server_id.spki_sha256.clone(),
                origin: TrustOrigin::LanOtpQr,
                last_known_addr: Some("127.0.0.1".to_string()),
                stream_http_port: Some(48189),
                stream_https_port: Some(48184),
                lan_ctrl_port: Some(server.local_addr().port()),
                mac_address: None,
                account_id: None,
                trusted_at: Utc::now(),
                last_connected_at: None,
            })
            .unwrap();

        let runtime = BusinessRuntime::new(ctrl_dir.clone());
        let streaming = Arc::new(LiveStreamingController::new(
            Arc::clone(&ctrl_identity),
            Arc::new(MemoryCredentialStore::default()),
            None,
        ));
        runtime.transfers.bind_test_runtime(
            &engine,
            &streaming,
            &engine.trust_store(),
            Arc::clone(&runtime.assist),
            Arc::clone(&runtime.prefs),
        );

        let src_file = dir.join("bg_upload.txt");
        let content = b"background-worker-real-bus-upload-bytes";
        fs::write(&src_file, content).unwrap();

        let item = runtime
            .transfers
            .enqueue_for_peer_and_dispatch(
                "bg-host".to_string(),
                TransferRequest {
                    transfer_id: Uuid::new_v4(),
                    direction: TransferDirection::Upload,
                    source_kind: TransferSourceKind::HostSendFloat,
                    local_path: src_file.to_string_lossy().to_string(),
                    remote_dir: "inbox".to_string(),
                    conflict_policy: ConflictPolicy::Overwrite,
                },
                None,
                None,
                None,
            )
            .await
            .expect("enqueue for background worker");

        let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
        let mut final_item = item;
        while tokio::time::Instant::now() < deadline {
            if let Some(cur) = runtime
                .transfers
                .list_queue(Some("bg-host"))
                .into_iter()
                .find(|i| i.transfer_id == final_item.transfer_id)
            {
                final_item = cur;
                if matches!(
                    final_item.state,
                    TransferState::Completed | TransferState::Failed | TransferState::Cancelled
                ) {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }

        assert_eq!(
            final_item.state,
            TransferState::Completed,
            "background worker transfer failed: {:?}",
            final_item.error
        );
        assert_eq!(final_item.transferred_bytes, content.len() as u64);
        assert_eq!(
            fs::read(host_root.join("inbox").join("bg_upload.txt")).unwrap(),
            content
        );
        let _ = ctrl_spki;

        engine.shutdown().await;
        drop(runtime);
        drop(server);
        let _ = fs::remove_dir_all(&dir);
    }
}
