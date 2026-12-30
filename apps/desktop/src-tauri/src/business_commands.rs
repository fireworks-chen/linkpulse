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

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt::Write as _;
use std::fs;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::{Duration, Instant};

use argon2::password_hash::rand_core::{OsRng, RngCore};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use linkpulse_core::business::clipboard::{
    derive_clipboard_file_transfer_id, ClipboardBackend, ClipboardModule, ClipboardSessionKey,
    SystemClipboardBackend,
};
use linkpulse_core::business::file_transfer::{TransferConfig, TransferManager};
use linkpulse_core::business::port_mapping::{PortForwardClient, PortForwardPolicy as CorePortForwardPolicy};
use linkpulse_core::business::{PortMappingModule, TerminalModule};
use linkpulse_core::foundation::bus::LiveAuthorizedBusSession;
use linkpulse_core::foundation::tls::{
    constant_time_eq, normalize_spki_sha256, verify_spki_sha256_constant_time,
};
use linkpulse_core::foundation::{
    BusClient, BusStream, BusinessContext, BusinessModule, DeviceIdentityRef, FoundationError,
    NoopTransferSink, SessionAuthority, TransferSink,
};
use linkpulse_core::transport::PreparedRoute;
use linkpulse_core::{
    CoreError, EngineEvent, HostControlContract, LinkPulseEngine, MergedDeviceView, TrustOrigin,
    TrustStore, TrustedHostRecord,
};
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
use tokio::sync::{mpsc, oneshot, watch, Mutex as AsyncMutex, Semaphore};
use uuid::Uuid;

use crate::prefs::{write_json_atomic, ClientLockStore, DesktopPrefs, DesktopPrefsStore};
use crate::send_float::{
    build_send_float_transfer_requests, emit_transfer_event, expand_receive_dir_root,
    resolve_safe_receive_dir, validate_safe_file_name, validate_safe_relative_subpath,
    SendFloatController,
};
use crate::streaming::{LiveStreamingController, VerifiedConsumedGrant};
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
const MAX_CACHED_BUS_HANDLES_PER_ASSIST: usize = 16;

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

/// Keeps an authorized `:48191` HTTP/2 [`BusClient`], its `Control` stream, and its RAII
/// [`PreparedRoute`] (with [`linkpulse_core::transport::RouteLease`]) alive for the entire
/// lifetime of any active remote tool stream (terminal, port forward, clipboard, transfer) (I14).
pub(crate) struct AuthorizedBusHandle {
    pub(crate) client: BusClient,
    pub(crate) _control: BusStream,
    pub(crate) _prepared_route: PreparedRoute,
}

#[derive(Debug, Clone)]
struct ActiveWindowDropContext {
    session_id: Uuid,
    target_device_id: String,
    file_upload_granted: bool,
}

#[derive(Clone)]
pub(crate) struct PreservedTransferBus {
    pub(crate) bus: Arc<AuthorizedBusHandle>,
    pub(crate) transport_session_id: Uuid,
    pub(crate) effective_permissions: SessionPermission,
}

#[derive(Clone)]
struct QueuedTransferRecord {
    target_device_id: String,
    /// Originating assist/media/clipboard session ID that initiated this transfer (I16).
    /// NEVER overwritten when the background worker acquires a `:48191` bus transport session!
    originating_session_id: Option<Uuid>,
    /// Active `:48191` bus transport session ID assigned when the worker authorizes the bus (I16 + I10).
    transport_session_id: Option<Uuid>,
    /// Pre-bound originating `:48191` `AuthorizedBusHandle` (e.g., from a live clipboard
    /// subscription) or preserved live handle retained while paused so the transfer worker opens
    /// `BusStreamKind::Transfer` on the EXACT SAME authenticated `transport_session_id` (I10 + N13).
    paused_bus_handle: Option<PreservedTransferBus>,
    /// When `true`, the transfer worker MUST reuse the pre-bound/preserved `AuthorizedBusHandle`
    /// and fail closed if it is missing or closed rather than opening a mismatched new `:48191`
    /// connection with a different `session_id` (N13).
    require_bound_bus_session: bool,
    /// Per-transfer execution serializer preventing pause/resume re-entry races (I10).
    worker_lock: Arc<AsyncMutex<()>>,
    item: TransferItem,
    /// Separated parent remote dir (for core `TransferManager::upload_file`/`download_file`).
    remote_dir: String,
    /// Separated remote basename (for `TransferManager::download_file`).
    remote_name: String,
    /// Relative destination path inside `receive_root` (for `TransferManager::download_file`).
    rel_local_dest: String,
    /// Genuine cancellation broadcaster (NEVER fired on pause — only on cancel/revoke/shutdown!).
    cancel_tx: watch::Sender<bool>,
    /// Pause signal used to interrupt pre-transfer dialing and close the pause-vs-start race
    /// without ever invoking core cancellation (I10).
    pause_tx: watch::Sender<bool>,
    /// True once this transfer has paused and must resume via `core_manager.resume_upload` /
    /// `resume_download` from its persisted `.lp.part` / `.lp.upload.meta` offset (I10).
    resume_on_next_run: bool,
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
        let mut guard = self.core_manager.write().unwrap_or_else(|e| e.into_inner());
        if guard.root_dir() == receive_root {
            return Arc::clone(&guard);
        }
        let fresh = Arc::new(TransferManager::new(
            TransferConfig::with_root(receive_root)
                .with_max_concurrent_transfers(MAX_CONCURRENT_TRANSFERS),
        ));
        *guard = Arc::clone(&fresh);
        fresh
    }

    /// Binds ONLY `transport_session_id` during `:48191` bus dispatch while preserving
    /// `originating_session_id` intact (I16).
    fn set_record_transport_session_id(&self, transfer_id: Uuid, bus_session_id: Uuid) {
        let mut guard = self.records.write().unwrap_or_else(|e| e.into_inner());
        if let Some(rec) = guard.iter_mut().find(|r| r.item.transfer_id == transfer_id) {
            rec.transport_session_id = Some(bus_session_id);
        }
    }

    fn set_paused_bus_handle(
        &self,
        transfer_id: Uuid,
        preserved: Option<PreservedTransferBus>,
    ) {
        let displaced = {
            let mut guard = self.records.write().unwrap_or_else(|e| e.into_inner());
            guard
                .iter_mut()
                .find(|r| r.item.transfer_id == transfer_id)
                .and_then(|rec| std::mem::replace(&mut rec.paused_bus_handle, preserved))
        };
        drop(displaced);
    }

    fn set_record_resume_flag(&self, transfer_id: Uuid, resume_on_next_run: bool) {
        let mut guard = self.records.write().unwrap_or_else(|e| e.into_inner());
        if let Some(rec) = guard.iter_mut().find(|r| r.item.transfer_id == transfer_id) {
            rec.resume_on_next_run = resume_on_next_run;
        }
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

    fn snapshot_job(
        &self,
        transfer_id: Uuid,
    ) -> Option<(
        QueuedTransferRecord,
        watch::Receiver<bool>,
        watch::Receiver<bool>,
    )> {
        let guard = self.records.read().unwrap_or_else(|e| e.into_inner());
        let rec = guard.iter().find(|r| r.item.transfer_id == transfer_id)?;
        Some((
            rec.clone(),
            rec.cancel_tx.subscribe(),
            rec.pause_tx.subscribe(),
        ))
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
            .and_then(|root| resolve_safe_receive_dir(&root, None))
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

    #[allow(dead_code)]
    pub(crate) fn shared_core_manager(&self) -> Result<Arc<TransferManager>, String> {
        let root = self.inner.resolve_receive_root()?;
        Ok(self.inner.core_manager_for_root(&root))
    }

    /// Returns the ONE shared core [`TransferManager`] currently mounted on this coordinator (C11).
    pub(crate) fn current_core_manager(&self) -> Arc<TransferManager> {
        match self.inner.resolve_receive_root() {
            Ok(root) => self.inner.core_manager_for_root(&root),
            Err(_) => self
                .inner
                .core_manager
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
        }
    }

    /// Host-side inbound [`TransferSink`] backed directly by the ONE shared core [`TransferManager`]
    /// so inbound `:48191` `ClipboardModule` / `FileTransferModule` handoffs execute cleanly
    /// WITHOUT requiring any outbound active GPU window context (C11).
    pub(crate) fn host_inbound_transfer_sink(&self) -> Arc<dyn TransferSink> {
        Arc::new(HostInboundTransferSink {
            inner: Arc::clone(&self.inner),
        })
    }

    #[cfg(test)]
    pub(crate) fn record_session_bindings(
        &self,
        transfer_id: Uuid,
    ) -> Option<(Option<Uuid>, Option<Uuid>, bool)> {
        let guard = self
            .inner
            .records
            .read()
            .unwrap_or_else(|e| e.into_inner());
        guard.iter().find(|r| r.item.transfer_id == transfer_id).map(|r| {
            (
                r.originating_session_id,
                r.transport_session_id,
                r.paused_bus_handle.is_some(),
            )
        })
    }

    #[cfg(test)]
    pub(crate) fn record_preserved_bus_handle(
        &self,
        transfer_id: Uuid,
    ) -> Option<(Arc<AuthorizedBusHandle>, Uuid)> {
        let guard = self
            .inner
            .records
            .read()
            .unwrap_or_else(|e| e.into_inner());
        guard
            .iter()
            .find(|r| r.item.transfer_id == transfer_id)
            .and_then(|r| {
                r.paused_bus_handle
                    .as_ref()
                    .map(|p| (Arc::clone(&p.bus), p.transport_session_id))
            })
    }

    #[cfg(test)]
    pub(crate) fn set_test_transport_session_id(&self, transfer_id: Uuid, bus_session_id: Uuid) {
        self.inner
            .set_record_transport_session_id(transfer_id, bus_session_id);
    }

    #[cfg(test)]
    pub(crate) fn clear_test_paused_bus_handle(&self, transfer_id: Uuid) {
        self.inner.set_paused_bus_handle(transfer_id, None);
    }

    fn build_validated_record(
        &self,
        target_device_id: String,
        session_id: Option<Uuid>,
        prebound_bus_handle: Option<PreservedTransferBus>,
        require_bound_bus_session: bool,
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
        let (pause_tx, _) = watch::channel(false);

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

                let initial_transport_sid = prebound_bus_handle
                    .as_ref()
                    .map(|p| p.transport_session_id);
                Ok(QueuedTransferRecord {
                    target_device_id: target,
                    originating_session_id: session_id.or(initial_transport_sid),
                    transport_session_id: initial_transport_sid,
                    paused_bus_handle: prebound_bus_handle,
                    require_bound_bus_session,
                    worker_lock: Arc::new(AsyncMutex::new(())),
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
                    pause_tx,
                    resume_on_next_run: false,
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

                let initial_transport_sid = prebound_bus_handle
                    .as_ref()
                    .map(|p| p.transport_session_id);
                Ok(QueuedTransferRecord {
                    target_device_id: target,
                    originating_session_id: session_id.or(initial_transport_sid),
                    transport_session_id: initial_transport_sid,
                    paused_bus_handle: prebound_bus_handle,
                    require_bound_bus_session,
                    worker_lock: Arc::new(AsyncMutex::new(())),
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
                    pause_tx,
                    resume_on_next_run: false,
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
        self.enqueue_for_peer_with_session(
            target_device_id,
            None,
            req,
            remote_name_override,
            state,
            app_handle,
        )
        .await
    }

    /// Enqueues a transfer bound to both `target_device_id` and an optional `session_id` (C11 + I16).
    pub(crate) async fn enqueue_for_peer_with_session(
        &self,
        target_device_id: String,
        session_id: Option<Uuid>,
        req: TransferRequest,
        remote_name_override: Option<String>,
        state: Option<&DesktopState>,
        app_handle: Option<AppHandle>,
    ) -> Result<TransferItem, FoundationError> {
        self.enqueue_for_peer_with_bound_bus(
            target_device_id,
            session_id,
            None,
            false,
            req,
            remote_name_override,
            state,
            app_handle,
        )
        .await
    }

    /// Enqueues a transfer bound to `target_device_id`, optional originating `session_id`, and an
    /// optional pre-bound `:48191` [`PreservedTransferBus`] (N13 + I09 + I16) so clipboard file
    /// transfers open `BusStreamKind::Transfer` on the EXACT originating authenticated bus session.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn enqueue_for_peer_with_bound_bus(
        &self,
        target_device_id: String,
        session_id: Option<Uuid>,
        prebound_bus_handle: Option<PreservedTransferBus>,
        require_bound_bus_session: bool,
        req: TransferRequest,
        remote_name_override: Option<String>,
        state: Option<&DesktopState>,
        app_handle: Option<AppHandle>,
    ) -> Result<TransferItem, FoundationError> {
        if let Some(st) = state {
            self.bind_runtime(st, app_handle.clone());
        }
        let record = self.build_validated_record(
            target_device_id,
            session_id,
            prebound_bus_handle,
            require_bound_bus_session,
            req,
            remote_name_override,
        )?;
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
    /// [`BusStream`] through the shared core [`TransferManager`] (`upload_file` / `download_file`).
    #[cfg(test)]
    pub(crate) async fn execute_transfer_on_stream(
        &self,
        stream: &mut BusStream,
        target_device_id: String,
        req: TransferRequest,
        remote_name_override: Option<String>,
        cancel_rx: &mut watch::Receiver<bool>,
    ) -> Result<TransferItem, FoundationError> {
        let record = self.build_validated_record(
            target_device_id,
            None,
            None,
            false,
            req,
            remote_name_override,
        )?;
        let transfer_id = record.item.transfer_id;
        let pause_rx = record.pause_tx.subscribe();
        {
            let mut guard = self
                .inner
                .records
                .write()
                .unwrap_or_else(|e| e.into_inner());
            guard.retain(|r| r.item.transfer_id != transfer_id);
            guard.push(record.clone());
        }
        execute_record_with_core_manager(&self.inner, stream, &record, cancel_rx, pause_rx).await
    }

    /// Executes an already-queued or paused transfer record over an already-authorized `:48191`
    /// `Transfer` [`BusStream`], honoring `resume_on_next_run` via the shared `TransferManager`.
    #[cfg(test)]
    pub(crate) async fn execute_existing_record_on_stream(
        &self,
        transfer_id: Uuid,
        stream: &mut BusStream,
        cancel_rx: &mut watch::Receiver<bool>,
    ) -> Result<TransferItem, FoundationError> {
        let Some((record, _item_cancel_rx, pause_rx)) = self.inner.snapshot_job(transfer_id) else {
            return Err(FoundationError::InvalidInput(format!(
                "未找到传输任务 {transfer_id}"
            )));
        };
        execute_record_with_core_manager(&self.inner, stream, &record, cancel_rx, pause_rx).await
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
        // I10: Pause MUST NEVER fire `cancel_tx` (which cancels the transfer and deletes `.lp.part`)!
        // Instead signal `pause_tx` and invoke `core_manager.pause(transfer_id)` on the ONE shared
        // `TransferManager` so `.lp.part` staging & `TransferState::Paused` are cleanly preserved.
        let mut item = {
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
                    rec.resume_on_next_run = true;
                    rec.pause_tx.send_replace(true);
                    rec.item.clone()
                }
                TransferState::Paused => rec.item.clone(),
                other => return Err(format!("当前任务状态（{other:?}）无法暂停")),
            }
        };
        let core = match self.inner.resolve_receive_root() {
            Ok(root) => self.inner.core_manager_for_root(&root),
            Err(_) => self
                .inner
                .core_manager
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
        };
        if let Ok(core_paused) = core.pause(transfer_id) {
            if let Some(updated) = self.inner.update_record_state(transfer_id, |it| {
                it.state = TransferState::Paused;
                it.transferred_bytes = core_paused.transferred_bytes.max(it.transferred_bytes);
                if core_paused.total_bytes > 0 {
                    it.total_bytes = core_paused.total_bytes;
                }
            }) {
                item = updated;
            }
        }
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
                    rec.pause_tx.send_replace(false);
                    // Preserve `resume_on_next_run = true` so the worker invokes
                    // `core_manager.resume_upload` / `resume_download` from persisted offset!
                    rec.resume_on_next_run = true;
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
        let (item, displaced_bus) = {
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
            rec.resume_on_next_run = false;
            let displaced = rec.paused_bus_handle.take();
            rec.item.error = Some(
                reason
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("用户已取消传输")
                    .to_string(),
            );
            let _ = rec.cancel_tx.send(true);
            (rec.item.clone(), displaced)
        };
        drop(displaced_bus);
        let core = self.current_core_manager();
        let _ = core.cancel(transfer_id, item.error.clone());
        self.inner
            .emit_event("cancelled", &item, format!("已取消传输：{}", item.file_name));
        Ok(item)
    }

    /// Targeted session-scoped cancellation (I16): cancels ONLY transfers bound to `session_id`
    /// Returns all active `originating_session_id` and `transport_session_id` values across
    /// non-terminal transfers so C13 journal-wraparound recovery sweeps independent transfers too.
    pub(crate) fn active_session_ids(&self) -> Vec<Uuid> {
        let guard = self
            .inner
            .records
            .read()
            .unwrap_or_else(|e| e.into_inner());
        let mut out: HashSet<Uuid> = HashSet::new();
        for r in guard.iter() {
            if matches!(
                r.item.state,
                TransferState::Pending | TransferState::Active | TransferState::Paused
            ) {
                if let Some(sid) = r.originating_session_id.filter(|s| !s.is_nil()) {
                    out.insert(sid);
                }
                if let Some(sid) = r.transport_session_id.filter(|s| !s.is_nil()) {
                    out.insert(sid);
                }
            }
        }
        out.into_iter().collect()
    }

    /// via EITHER `originating_session_id` (assist/media session) OR `transport_session_id`
    /// (`:48191` bus session), NEVER touching independent transfers belonging to other sessions!
    pub(crate) fn cancel_for_session(&self, session_id: Uuid, reason: &str) -> usize {
        if session_id.is_nil() {
            return 0;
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
                    (r.originating_session_id == Some(session_id)
                        || r.transport_session_id == Some(session_id))
                        && matches!(
                            r.item.state,
                            TransferState::Pending | TransferState::Active | TransferState::Paused
                        )
                })
                .map(|r| r.item.transfer_id)
                .collect()
        };
        let count = ids.len();
        for id in ids {
            let _ = self.cancel(id, Some(reason.to_string()));
        }
        count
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

/// Host-side inbound [`TransferSink`] adapter delegating directly to the ONE shared core
/// [`TransferManager`] without requiring any outbound active GPU window context (C11).
struct HostInboundTransferSink {
    inner: Arc<TransferCoordinatorInner>,
}

impl HostInboundTransferSink {
    fn core_manager(&self) -> Arc<TransferManager> {
        match self.inner.resolve_receive_root() {
            Ok(root) => self.inner.core_manager_for_root(&root),
            Err(_) => self
                .inner
                .core_manager
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
        }
    }
}

impl TransferSink for HostInboundTransferSink {
    fn enqueue<'life0, 'async_trait>(
        &'life0 self,
        req: TransferRequest,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<TransferItem, FoundationError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move { self.core_manager().enqueue(req).await })
    }

    fn enqueue_for_session<'life0, 'life1, 'async_trait>(
        &'life0 self,
        req: TransferRequest,
        session_id: Uuid,
        peer_spki_sha256: &'life1 str,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<TransferItem, FoundationError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            self.core_manager()
                .enqueue_for_session(req, session_id, peer_spki_sha256)
                .await
        })
    }
}

/// Fail-closed [`TransferSink`] implementation on [`DesktopTransferCoordinator`] (C11):
/// - Outbound GPU window drops (`WindowDrop` / `active_file_drop_sink`) and untargeted uploads
///   ALWAYS require an active connected peer context (`active_drop`) and `file_upload_granted == true`!
/// - Host-side inbound `ClipboardFile` downloads (`TransferDirection::Download`) dispatch directly
///   through the ONE shared core [`TransferManager`] without requiring an outbound active GPU window!
impl TransferSink for DesktopTransferCoordinator {
    fn enqueue<'life0, 'async_trait>(
        &'life0 self,
        req: TransferRequest,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<TransferItem, FoundationError>> + Send + 'async_trait>>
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
            match active_ctx {
                Some(ctx) => {
                    if req.direction == TransferDirection::Upload && !ctx.file_upload_granted {
                        return Err(FoundationError::Unauthorized(
                            "当前远程会话未授予文件上传权限 (file_upload)，拒绝拖拽上传"
                                .to_string(),
                        ));
                    }
                    self.enqueue_for_peer_with_session(
                        ctx.target_device_id,
                        Some(ctx.session_id),
                        req,
                        None,
                        None,
                        None,
                    )
                    .await
                }
                None => {
                    if req.source_kind == TransferSourceKind::ClipboardFile
                        && req.direction == TransferDirection::Download
                    {
                        let manager = self.current_core_manager();
                        return manager.enqueue(req).await;
                    }
                    Err(FoundationError::Unauthorized(
                        "当前无活跃已连接的远程会话，拒绝无目标入队文件传输".to_string(),
                    ))
                }
            }
        })
    }

    fn enqueue_for_session<'life0, 'life1, 'async_trait>(
        &'life0 self,
        req: TransferRequest,
        session_id: Uuid,
        peer_spki_sha256: &'life1 str,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<TransferItem, FoundationError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            // Host-side inbound `ClipboardFile` handoffs bind directly to `(session_id, peer_spki_sha256)`
            // on the ONE shared core `TransferManager` without requiring an active outbound GPU window (C11).
            if req.source_kind == TransferSourceKind::ClipboardFile
                && req.direction == TransferDirection::Download
            {
                let manager = self.current_core_manager();
                return manager
                    .enqueue_for_session(req, session_id, peer_spki_sha256)
                    .await;
            }
            let active_ctx = self
                .inner
                .active_drop
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            match active_ctx {
                Some(ctx) => {
                    if req.direction == TransferDirection::Upload && !ctx.file_upload_granted {
                        return Err(FoundationError::Unauthorized(
                            "当前远程会话未授予文件上传权限 (file_upload)，拒绝拖拽上传"
                                .to_string(),
                        ));
                    }
                    let bound_sid = if session_id.is_nil() {
                        ctx.session_id
                    } else {
                        session_id
                    };
                    self.enqueue_for_peer_with_session(
                        ctx.target_device_id,
                        Some(bound_sid),
                        req,
                        None,
                        None,
                        None,
                    )
                    .await
                }
                None => Err(FoundationError::Unauthorized(
                    "当前无活跃已连接的远程会话，拒绝无目标入队文件传输".to_string(),
                )),
            }
        })
    }
}

async fn execute_record_with_core_manager(
    inner: &Arc<TransferCoordinatorInner>,
    stream: &mut BusStream,
    record: &QueuedTransferRecord,
    cancel_rx: &mut watch::Receiver<bool>,
    mut pause_rx: watch::Receiver<bool>,
) -> Result<TransferItem, FoundationError> {
    let receive_root = inner
        .resolve_receive_root()
        .map_err(FoundationError::InvalidInput)?;
    // C11 + I10: Reuse ONE single shared `Arc<TransferManager>` stored in `DesktopTransferCoordinator`
    // across ALL transfer jobs so pause/resume, concurrency permits, path reservations, and `.lp.part`
    // staging metadata stay authoritative and consistent.
    let exec_manager = inner.core_manager_for_root(&receive_root);

    let tid = record.item.transfer_id;
    let is_core_paused = exec_manager
        .get_item(tid)
        .is_some_and(|it| it.state == TransferState::Paused);
    let use_resume = is_core_paused
        || (record.resume_on_next_run
            && (record.item.transferred_bytes > 0 || exec_manager.get_item(tid).is_some()));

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

    // Live progress mirror + pause-race relay: if `pause(tid)` fired in the narrow window right
    // before `exec_manager.reserve_transfer_slot(tid)` registered the entry, propagate `pause(tid)`
    // cleanly to the shared `TransferManager` as soon as the slot is registered.
    let (progress_stop_tx, mut progress_stop_rx) = watch::channel(false);
    let inner_prog = Arc::clone(inner);
    let exec_prog = Arc::clone(&exec_manager);
    let progress_task = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_millis(20));
        let mut last_bytes = 0u64;
        let mut pause_forwarded = false;
        loop {
            tokio::select! {
                biased;
                _ = wait_watch_true(&mut progress_stop_rx) => break,
                _ = wait_watch_true(&mut pause_rx), if !pause_forwarded => {
                    if exec_prog.pause(tid).is_ok() {
                        pause_forwarded = true;
                    }
                }
                _ = ticker.tick() => {
                    if *pause_rx.borrow() && !pause_forwarded && exec_prog.pause(tid).is_ok() {
                        pause_forwarded = true;
                    }
                    if let Some(snapshot) = exec_prog.get_item(tid) {
                        if snapshot.transferred_bytes > last_bytes {
                            last_bytes = snapshot.transferred_bytes;
                            if let Some(updated) = inner_prog.update_record_state(tid, |it| {
                                it.transferred_bytes = snapshot.transferred_bytes;
                                if snapshot.total_bytes > 0 {
                                    it.total_bytes = snapshot.total_bytes;
                                }
                                if it.state != TransferState::Paused {
                                    it.state = snapshot.state;
                                }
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

    let outcome = match (record.item.direction, use_resume) {
        (TransferDirection::Upload, false) => {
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
        (TransferDirection::Upload, true) => {
            let core_req = TransferRequest {
                transfer_id: tid,
                direction: TransferDirection::Upload,
                source_kind: record.item.source_kind,
                local_path: record.item.local_path.clone(),
                remote_dir: record.remote_dir.clone(),
                conflict_policy: record.item.conflict_policy,
            };
            exec_manager.resume_upload(stream, core_req, cancel_rx).await
        }
        (TransferDirection::Download, false) => {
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
        (TransferDirection::Download, true) => {
            let core_req = TransferRequest {
                transfer_id: tid,
                direction: TransferDirection::Download,
                source_kind: record.item.source_kind,
                local_path: record.rel_local_dest.clone(),
                remote_dir: record.remote_dir.clone(),
                conflict_policy: record.item.conflict_policy,
            };
            exec_manager
                .resume_download(stream, core_req, &record.remote_name, cancel_rx)
                .await
        }
    };

    let _ = progress_stop_tx.send(true);
    let _ = progress_task.await;

    match outcome {
        Ok(result) if result.state == TransferState::Paused => {
            inner.set_record_resume_flag(tid, true);
            let updated = inner
                .update_record_state(tid, |it| {
                    it.state = TransferState::Paused;
                    it.transferred_bytes = result.transferred_bytes.max(it.transferred_bytes);
                    if result.total_bytes > 0 {
                        it.total_bytes = result.total_bytes;
                    }
                    it.error = None;
                })
                .unwrap_or(result);
            inner.emit_event(
                "paused",
                &updated,
                format!("已暂停传输：{}", updated.file_name),
            );
            Ok(updated)
        }
        Ok(completed) => {
            inner.set_record_resume_flag(tid, false);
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
            let Some((initial_record, _, _)) = inner_job.snapshot_job(job.transfer_id) else {
                return;
            };
            // I10: Serialize execution per transfer_id so rapid pause -> resume waits cleanly
            // for the pausing worker to finish dropping its old Transfer stream before resuming.
            let _exec_guard = initial_record.worker_lock.lock().await;

            let Some((record, mut item_cancel_rx, mut item_pause_rx)) =
                inner_job.snapshot_job(job.transfer_id)
            else {
                return;
            };
            if record.item.state != TransferState::Pending || *item_pause_rx.borrow() {
                return;
            }

            let req_perm = match record.item.direction {
                TransferDirection::Upload => SessionPermission::tools_only(ToolPermission {
                    file_upload: true,
                    ..ToolPermission::none()
                }),
                TransferDirection::Download => SessionPermission::tools_only(ToolPermission {
                    file_download: true,
                    ..ToolPermission::none()
                }),
            };

            // I10 + N13: When a pre-bound originating `:48191` `AuthorizedBusHandle` (clipboard
            // file transfer) OR a preserved paused handle is present, open `BusStreamKind::Transfer`
            // directly on THAT EXACT handle (preserving the originating `transport_session_id` and
            // `effective_permissions` so host owner checks pass!).
            let (bus_handle, mut stream, bus_session_id, effective_perms) =
                if let Some(preserved) = record.paused_bus_handle.clone() {
                    let reopen_res = tokio::select! {
                        biased;
                        _ = wait_watch_true(&mut job_shutdown) => return,
                        _ = wait_watch_true(&mut item_cancel_rx) => return,
                        _ = wait_watch_true(&mut item_pause_rx) => return,
                        res = preserved.bus.client.open_stream(BusStreamKind::Transfer) => res,
                    };
                    match reopen_res {
                        Ok(reopened_stream) => (
                            preserved.bus,
                            reopened_stream,
                            preserved.transport_session_id,
                            preserved.effective_permissions,
                        ),
                        Err(err) => {
                            // Fail closed cleanly when the originating/preserved bus connection
                            // died rather than silently opening a mismatched new `session_id`!
                            inner_job.set_paused_bus_handle(job.transfer_id, None);
                            let msg = if record.require_bound_bus_session {
                                format!(
                                    "原剪贴板已认证会话总线连接已断开，拒绝新建不匹配的传输会话: {err}"
                                )
                            } else {
                                format!(
                                    "原已认证传输会话连接已断开，无法在未重新授权会话绑定的情况下恢复断点续传: {err}"
                                )
                            };
                            if let Some(updated) =
                                inner_job.update_record_state(job.transfer_id, |it| {
                                    if it.state == TransferState::Pending
                                        || it.state == TransferState::Active
                                    {
                                        it.state = TransferState::Failed;
                                        it.error = Some(msg.clone());
                                    }
                                })
                            {
                                inner_job.emit_event("error", &updated, &msg);
                            }
                            return;
                        }
                    }
                } else if record.require_bound_bus_session {
                    // N13: Originating bound bus handle (e.g., ClipboardFile Download/Upload) is
                    // missing or dead -> fail closed cleanly instead of opening a new `:48191`
                    // connection with a mismatched `session_id`!
                    let msg = if record.item.source_kind == TransferSourceKind::ClipboardFile
                        && record.item.direction == TransferDirection::Download
                    {
                        "原剪贴板订阅会话的已认证总线句柄已失效，拒绝回退新会话以免发生会话归属不匹配"
                            .to_string()
                    } else {
                        "原绑定会话的已认证总线句柄已失效，拒绝回退新建不匹配的传输会话"
                            .to_string()
                    };
                    if let Some(updated) = inner_job.update_record_state(job.transfer_id, |it| {
                        if it.state == TransferState::Pending || it.state == TransferState::Active {
                            it.state = TransferState::Failed;
                            it.error = Some(msg.clone());
                        }
                    }) {
                        inner_job.emit_event("error", &updated, &msg);
                    }
                    return;
                } else if record.resume_on_next_run && record.transport_session_id.is_some() {
                    // Previously dispatched on a concrete transport_session_id whose preserved
                    // bus handle is no longer alive -> fail closed cleanly (I10 + C10).
                    let msg =
                        "原已认证传输会话句柄已失效，无法在未重新授权会话绑定的情况下恢复断点续传"
                            .to_string();
                    if let Some(updated) = inner_job.update_record_state(job.transfer_id, |it| {
                        if it.state == TransferState::Pending || it.state == TransferState::Active {
                            it.state = TransferState::Failed;
                            it.error = Some(msg.clone());
                        }
                    }) {
                        inner_job.emit_event("error", &updated, &msg);
                    }
                    return;
                } else {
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
                            it.error =
                                Some("传输工作线程缺少运行上下文，无法建立授权传输流".to_string());
                        }) {
                            inner_job.emit_event("error", &updated, "传输工作线程未就绪");
                        }
                        return;
                    };

                    let connect_res = tokio::select! {
                        biased;
                        _ = wait_watch_true(&mut job_shutdown) => return,
                        _ = wait_watch_true(&mut item_cancel_rx) => return,
                        _ = wait_watch_true(&mut item_pause_rx) => return,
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

                    match connect_res {
                        Ok(conn) => conn,
                        Err(err) => {
                            if let Some(updated) =
                                inner_job.update_record_state(job.transfer_id, |it| {
                                    if it.state == TransferState::Pending
                                        || it.state == TransferState::Active
                                    {
                                        it.state = TransferState::Failed;
                                        it.error = Some(err.clone());
                                    }
                                })
                            {
                                inner_job.emit_event(
                                    "error",
                                    &updated,
                                    format!("建立文件传输总线失败：{err}"),
                                );
                            }
                            return;
                        }
                    }
                };

            // I16: Record ONLY `transport_session_id` while NEVER overwriting `originating_session_id`!
            inner_job.set_record_transport_session_id(job.transfer_id, bus_session_id);

            // Enforce directional tool permission from authoritative AuthorizeResult.
            let dir_ok = match record.item.direction {
                TransferDirection::Upload => effective_perms.tools.file_upload,
                TransferDirection::Download => effective_perms.tools.file_download,
            };
            if !dir_ok {
                inner_job.set_paused_bus_handle(job.transfer_id, None);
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

            // I10 + I14: Preserve the live `AuthorizedBusHandle` BEFORE starting transfer execution
            // so even an immediate pause retains the exact `transport_session_id` & `RouteLease`.
            inner_job.set_paused_bus_handle(
                job.transfer_id,
                Some(PreservedTransferBus {
                    bus: Arc::clone(&bus_handle),
                    transport_session_id: bus_session_id,
                    effective_permissions: effective_perms,
                }),
            );

            if *item_pause_rx.borrow() {
                drop(stream);
                return;
            }

            // Combine global shutdown and per-item genuine cancel into one watch receiver.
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

            let exec_res = execute_record_with_core_manager(
                &inner_job,
                &mut stream,
                &record,
                &mut combined_rx,
                item_pause_rx,
            )
            .await;

            // Drop the completed/paused logical `Transfer` stream while retaining `bus_handle` ONLY
            // if the transfer is currently `Paused`! Terminal states release the bus handle cleanly.
            drop(stream);
            cancel_bridge.abort();

            let keep_preserved = match exec_res {
                Ok(ref it) if it.state == TransferState::Paused => true,
                _ => inner_job
                    .records
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .iter()
                    .find(|r| r.item.transfer_id == job.transfer_id)
                    .is_some_and(|r| r.item.state == TransferState::Paused),
            };
            if !keep_preserved {
                inner_job.set_paused_bus_handle(job.transfer_id, None);
            }
            drop(bus_handle);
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

    pub(crate) fn active_bus_session_ids(&self) -> Vec<Uuid> {
        let guard = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .values()
            .filter_map(|s| s.bus_session_id.filter(|id| !id.is_nil()))
            .collect()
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
        bus_handle: Arc<AuthorizedBusHandle>,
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
            // I14: Keep `bus_handle` (including `PreparedRoute` & `RouteLease`) alive until exit!
            let _keep_bus = bus_handle;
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

fn remote_hosts_equivalent(expected: &str, actual: &str) -> bool {
    let normalize = |raw: &str| {
        let trimmed = raw
            .trim()
            .trim_matches(|c| c == '[' || c == ']')
            .to_ascii_lowercase();
        if trimmed == "localhost" {
            "127.0.0.1".to_string()
        } else {
            trimmed
        }
    };
    normalize(expected) == normalize(actual)
}

struct ActivePeerForwardTunnel {
    bus_session_id: Option<Uuid>,
    forward_client: Arc<PortForwardClient>,
    cancel_tx: watch::Sender<bool>,
    _keep_bus: Option<Arc<AuthorizedBusHandle>>,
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
        // I05: Derive `rule.enabled` strictly from LIVE active listeners!
        // Persisted rules on cold start or without an active live `PortForwardClient` listener
        // MUST report `enabled: false` (never stale persisted `enabled: true`).
        match active_client {
            Some(client) => {
                let live_listeners = client.listener_addrs();
                for rule in &mut rules {
                    let is_live = live_listeners.contains_key(&rule.id);
                    rule.enabled = is_live;
                    if is_live {
                        if let Some(stats) = client.local_stats(&rule.id) {
                            rule.active_connections = stats.active_connections;
                            rule.bytes_tx = stats.bytes_tx;
                            rule.bytes_rx = stats.bytes_rx;
                        }
                    } else {
                        rule.active_connections = 0;
                        rule.bytes_tx = 0;
                        rule.bytes_rx = 0;
                    }
                }
            }
            None => {
                for rule in &mut rules {
                    rule.enabled = false;
                    rule.active_connections = 0;
                    rule.bytes_tx = 0;
                    rule.bytes_rx = 0;
                }
            }
        }
        Ok(rules)
    }

    /// Attaches a real core [`PortForwardClient`] over a `Forward` [`BusStream`], executes
    /// remote `upsert_rule`, verifies the returned `RulesSnapshot` confirms installation and
    /// `enabled == true`, starts the real local loopback TCP listener (`start_listener`),
    /// and ONLY persists/returns `enabled: true` when BOTH succeed (I05).
    pub(crate) async fn activate_rule_on_stream(
        &self,
        target_device_id: &str,
        mut rule: PortForwardRule,
        stream: BusStream,
        keep_bus: Option<Arc<AuthorizedBusHandle>>,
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
        // 1. Remote upsert MUST succeed AND return a `RulesSnapshot` confirming this exact rule
        //    is installed with `enabled == true` and matching remote target BEFORE we bind any
        //    local listener or persist `enabled: true` (I05)!
        let snapshot = client
            .upsert_rule(rule.clone())
            .await
            .map_err(|err| format!("远端端口映射规则下发失败（未启用规则）: {err}"))?;
        let remotely_confirmed = snapshot.iter().any(|r| {
            r.id == rule.id
                && r.enabled
                && r.remote_port == rule.remote_port
                && remote_hosts_equivalent(&rule.remote_host, &r.remote_host)
        });
        if !remotely_confirmed {
            return Err(format!(
                "远端主机未在 RulesSnapshot 中确认安装并启用端口映射规则「{}」，已中止本地监听",
                rule.id
            ));
        }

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

    pub(crate) fn active_bus_session_ids(&self) -> Vec<Uuid> {
        let guard = self.tunnels.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .values()
            .filter_map(|t| t.bus_session_id.filter(|id| !id.is_nil()))
            .collect()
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
    /// Maps each remote offered file descriptor ID -> the inbound `FileOffer.seq` that announced it (N08).
    remote_offer_seqs: HashMap<String, u64>,
    /// Files offered BY THIS LOCAL DEVICE via outbound `clipboard_offer_files` (NEVER returned as remote offers).
    local_offered_files: Vec<ClipboardFileDescriptor>,
    /// Maps each locally offered descriptor ID -> `(ClipboardFileDescriptor, local_path)` so inbound
    /// `ClipboardMessage::FileRequest` on an active peer subscription resolves ONLY previously offered local files (I09).
    local_offered_file_paths: HashMap<String, (ClipboardFileDescriptor, String)>,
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

/// Originating live `:48191` bus binding atomically captured under the peer subscription lock
/// alongside a `ClipboardMessage::FileRequest` send + ACK waiter registration so post-`.await`
/// transfer enqueue NEVER re-queries a potentially replaced peer subscription (N13).
#[derive(Clone)]
pub(crate) struct ClipboardFileRequestAckBinding {
    pub(crate) bus_handle: Option<Arc<AuthorizedBusHandle>>,
    pub(crate) bus_session_id: Option<Uuid>,
    pub(crate) effective_permissions: SessionPermission,
}

impl std::fmt::Debug for ClipboardFileRequestAckBinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClipboardFileRequestAckBinding")
            .field("has_bus_handle", &self.bus_handle.is_some())
            .field("bus_session_id", &self.bus_session_id)
            .field("effective_permissions", &self.effective_permissions)
            .finish()
    }
}

impl ClipboardFileRequestAckBinding {
    pub(crate) fn into_preserved_transfer_bus(self) -> Option<PreservedTransferBus> {
        let bus = self.bus_handle?;
        let sid = self.bus_session_id.filter(|sid| !sid.is_nil())?;
        Some(PreservedTransferBus {
            bus,
            transport_session_id: sid,
            effective_permissions: self.effective_permissions,
        })
    }
}

/// Correlated pending waiter for an in-flight `ClipboardMessage::FileRequest` (N08).
struct PendingFileRequestWaiter {
    request_ack_seq: u64,
    tx: oneshot::Sender<ClipboardAckReply>,
}

/// RAII guard removing the exact `request_id` waiter from the map on timeout, cancellation, or error (N08).
struct FileRequestWaiterGuard {
    waiters: Arc<Mutex<HashMap<Uuid, PendingFileRequestWaiter>>>,
    request_id: Uuid,
}

impl Drop for FileRequestWaiterGuard {
    fn drop(&mut self) {
        self.waiters
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.request_id);
    }
}

/// RAII guard removing the exact `seq` waiter on timeout, cancellation, or error (N08).
struct TextAckWaiterGuard {
    waiters: Arc<Mutex<HashMap<u64, oneshot::Sender<ClipboardAckReply>>>>,
    seq: u64,
}

impl Drop for TextAckWaiterGuard {
    fn drop(&mut self) {
        self.waiters
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.seq);
    }
}

const MAX_RECENT_OUTBOUND_CLIPBOARD_SEQS: usize = 256;

struct ActiveClipboardSubscription {
    bus_handle: Option<Arc<AuthorizedBusHandle>>,
    bus_session_id: Option<Uuid>,
    effective_permissions: SessionPermission,
    tx: mpsc::Sender<BusFrame>,
    pending_acks: Arc<Mutex<HashMap<u64, oneshot::Sender<ClipboardAckReply>>>>,
    /// Bounded history of outbound `TextUpdate`/`FileOffer` sequence numbers so late/stale ACKs
    /// from timed-out text/offer messages can NEVER satisfy an in-flight `FileRequest` waiter (N08).
    recent_outbound_seqs: Arc<Mutex<VecDeque<u64>>>,
    /// Pending correlated `FileRequest` ACK waiters keyed by unique `request_id` (N08).
    pending_file_request_acks: Arc<Mutex<HashMap<Uuid, PendingFileRequestWaiter>>>,
    /// Serializes in-flight `FileRequest`s per peer so concurrent requests never cross-correlate (N08).
    file_request_lock: Arc<AsyncMutex<()>>,
    shutdown_tx: watch::Sender<bool>,
}

pub(crate) struct DesktopClipboardManager {
    peers: Arc<RwLock<HashMap<String, PeerClipboardState>>>,
    subscriptions: Arc<Mutex<HashMap<String, ActiveClipboardSubscription>>>,
    backend: Arc<dyn ClipboardBackend>,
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
        Self::with_backend(Arc::new(SystemClipboardBackend::new()))
    }

    pub(crate) fn with_backend(backend: Arc<dyn ClipboardBackend>) -> Self {
        Self {
            peers: Arc::new(RwLock::new(HashMap::new())),
            subscriptions: Arc::new(Mutex::new(HashMap::new())),
            backend,
        }
    }

    fn purge_peer_remote_offers(
        peers: &RwLock<HashMap<String, PeerClipboardState>>,
        target: &str,
    ) {
        if let Ok(mut guard) = peers.write() {
            if let Some(entry) = guard.get_mut(target) {
                entry.remote_offered_files.clear();
                entry.remote_offer_seqs.clear();
                entry.local_offered_file_paths.clear();
                entry.enabled = false;
            }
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
    #[cfg(test)]
    pub(crate) fn commit_local_file_offer(
        &self,
        target_device_id: &str,
        seq: u64,
        files: Vec<ClipboardFileDescriptor>,
    ) {
        let with_paths = files
            .into_iter()
            .map(|desc| {
                let fallback_path = desc.name.clone();
                (desc, fallback_path)
            })
            .collect();
        self.commit_local_file_offer_with_paths(target_device_id, seq, with_paths);
    }

    /// Records locally offered files together with their verified local source paths so inbound
    /// `ClipboardMessage::FileRequest` frames on the peer subscription can validate & enqueue them (I09).
    pub(crate) fn commit_local_file_offer_with_paths(
        &self,
        target_device_id: &str,
        seq: u64,
        files: Vec<(ClipboardFileDescriptor, String)>,
    ) {
        let mut guard = self.peers.write().unwrap_or_else(|e| e.into_inner());
        let entry = guard.entry(target_device_id.trim().to_string()).or_default();
        entry.enabled = true;
        entry.last_seq = entry.last_seq.max(seq);
        entry.local_offered_files = files.iter().map(|(d, _)| d.clone()).collect();
        entry.local_offered_file_paths.clear();
        for (desc, local_path) in files {
            entry
                .local_offered_file_paths
                .insert(desc.id.clone(), (desc, local_path));
        }
    }

    /// Stages local offered file paths prior to sending outbound `FileOffer` (returning the
    /// previous map for rollback on send/Ack failure) so immediate inbound `FileRequest` frames
    /// never race with local state updates (I09).
    fn stage_local_file_offer_paths(
        &self,
        target_device_id: &str,
        files: &[(ClipboardFileDescriptor, String)],
    ) -> HashMap<String, (ClipboardFileDescriptor, String)> {
        let mut guard = self.peers.write().unwrap_or_else(|e| e.into_inner());
        let entry = guard.entry(target_device_id.trim().to_string()).or_default();
        let prev = entry.local_offered_file_paths.clone();
        entry.local_offered_file_paths.clear();
        for (desc, local_path) in files {
            entry
                .local_offered_file_paths
                .insert(desc.id.clone(), (desc.clone(), local_path.clone()));
        }
        prev
    }

    fn restore_local_file_offer_paths(
        &self,
        target_device_id: &str,
        previous: HashMap<String, (ClipboardFileDescriptor, String)>,
    ) {
        let mut guard = self.peers.write().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = guard.get_mut(target_device_id.trim()) {
            entry.local_offered_file_paths = previous;
        }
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
    /// that applies inbound `TextUpdate` directly to the local [`ClipboardBackend`], processes
    /// `FileOffer`, `FileRequest`, and `Ack` frames continuously, retains `keep_bus` (including
    /// `PreparedRoute` lease), and purges peer offers immediately on disconnect/replacement (I09 + I14).
    #[cfg(test)]
    pub(crate) fn attach_subscription_stream(
        &self,
        target_device_id: String,
        local_device_id: String,
        stream: BusStream,
        keep_bus: Option<Arc<AuthorizedBusHandle>>,
        bus_session_id: Option<Uuid>,
        app_handle: Option<AppHandle>,
    ) {
        self.attach_subscription_stream_with_context(
            target_device_id,
            local_device_id,
            stream,
            keep_bus,
            bus_session_id,
            SessionPermission::tools_only(ToolPermission {
                clipboard_read: true,
                clipboard_write: true,
                ..ToolPermission::none()
            }),
            None,
            app_handle,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn attach_subscription_stream_with_context(
        &self,
        target_device_id: String,
        local_device_id: String,
        stream: BusStream,
        keep_bus: Option<Arc<AuthorizedBusHandle>>,
        bus_session_id: Option<Uuid>,
        effective_permissions: SessionPermission,
        transfers: Option<Arc<DesktopTransferCoordinator>>,
        app_handle: Option<AppHandle>,
    ) {
        let target = target_device_id.trim().to_string();
        let (_, tx, mut rx) = stream.split();
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let pending_acks: Arc<Mutex<HashMap<u64, oneshot::Sender<ClipboardAckReply>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let recent_outbound_seqs: Arc<Mutex<VecDeque<u64>>> =
            Arc::new(Mutex::new(VecDeque::new()));
        let pending_file_request_acks: Arc<Mutex<HashMap<Uuid, PendingFileRequestWaiter>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let file_request_lock = Arc::new(AsyncMutex::new(()));

        let prev = {
            let mut guard = self.subscriptions.lock().unwrap_or_else(|e| e.into_inner());
            guard.insert(
                target.clone(),
                ActiveClipboardSubscription {
                    bus_handle: keep_bus.clone(),
                    bus_session_id,
                    effective_permissions,
                    tx: tx.clone(),
                    pending_acks: Arc::clone(&pending_acks),
                    recent_outbound_seqs: Arc::clone(&recent_outbound_seqs),
                    pending_file_request_acks: Arc::clone(&pending_file_request_acks),
                    file_request_lock,
                    shutdown_tx: shutdown_tx.clone(),
                },
            )
        };
        if let Some(old) = prev {
            let _ = old.shutdown_tx.send(true);
            Self::purge_peer_remote_offers(&self.peers, &target);
        }

        let peers_ref = Arc::clone(&self.peers);
        let subs_ref = Arc::clone(&self.subscriptions);
        let acks_ref = Arc::clone(&pending_acks);
        let outbound_seqs_ref = Arc::clone(&recent_outbound_seqs);
        let file_req_acks_ref = Arc::clone(&pending_file_request_acks);
        let backend_ref = Arc::clone(&self.backend);
        let transfers_ref = transfers;
        let tx_reply = tx;
        tokio::spawn(async move {
            // I14 + N13: Keep `keep_bus` (and its `PreparedRoute`/`RouteLease`) alive for the
            // subscription lifetime AND reuse it for inbound clipboard `FileRequest` uploads!
            let keep_bus = keep_bus;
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
                                    let actual_hash = sha256_hex(text.as_bytes());
                                    let is_dup = {
                                        let guard = peers_ref.read().unwrap_or_else(|e| e.into_inner());
                                        guard.get(&target).is_some_and(|entry| {
                                            entry.last_text_sha256.as_deref() == Some(actual_hash.as_str())
                                                && entry.last_origin_device_id.as_deref() == Some(origin_device_id.as_str())
                                        })
                                    };
                                    // I09: ACTUALLY write inbound clipboard text into the local ClipboardBackend
                                    // (guarded by anti-loop so identical echoes are skipped and writes update
                                    // `last_text_sha256` ONLY on successful write)!
                                    let write_result = if is_dup {
                                        Ok(())
                                    } else {
                                        let backend_clone = Arc::clone(&backend_ref);
                                        let text_clone = text.clone();
                                        match tokio::task::spawn_blocking(move || {
                                            backend_clone.write_text(&text_clone)
                                        })
                                        .await
                                        {
                                            Ok(Ok(())) => Ok(()),
                                            Ok(Err(err)) => Err(format!("写入本机系统剪贴板失败: {err}")),
                                            Err(err) => Err(format!("写入本机系统剪贴板任务异常: {err}")),
                                        }
                                    };
                                    match write_result {
                                        Ok(()) => {
                                            if !is_dup {
                                                let mut guard = peers_ref.write().unwrap_or_else(|e| e.into_inner());
                                                let entry = guard.entry(target.clone()).or_default();
                                                entry.enabled = true;
                                                entry.last_seq = entry.last_seq.max(seq);
                                                entry.last_text_sha256 = Some(actual_hash.clone());
                                                entry.last_origin_device_id = Some(origin_device_id.clone());
                                            }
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
                                        }
                                        Err(reason) => ClipboardMessage::Ack {
                                            seq,
                                            accepted: false,
                                            reason: Some(reason),
                                        },
                                    }
                                };
                                let ack = match ack {
                                    ClipboardMessage::Ack {
                                        seq,
                                        accepted: false,
                                        reason: Some(reason),
                                    } => ClipboardMessage::Ack {
                                        seq,
                                        accepted: false,
                                        reason: Some(sanitize_clipboard_ack_reason(&reason)),
                                    },
                                    other => other,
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
                                        entry.remote_offer_seqs.clear();
                                        for f in &files {
                                            entry.remote_offer_seqs.insert(f.id.clone(), seq);
                                        }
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
                                let ack = match ack {
                                    ClipboardMessage::Ack {
                                        seq,
                                        accepted: false,
                                        reason: Some(reason),
                                    } => ClipboardMessage::Ack {
                                        seq,
                                        accepted: false,
                                        reason: Some(sanitize_clipboard_ack_reason(&reason)),
                                    },
                                    other => other,
                                };
                                let _ = tx_reply.send(BusFrame::Clipboard(ack)).await;
                            }
                            ClipboardMessage::Ack {
                                seq,
                                accepted,
                                reason,
                            } => {
                                // 1. Correlate exact seq against in-flight outbound TextUpdate / FileOffer.
                                let waiter = acks_ref
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .remove(&seq);
                                if let Some(tx_ack) = waiter {
                                    let _ = tx_ack.send(ClipboardAckReply { accepted, reason });
                                } else {
                                    // 2. N08: NEVER allow a late/unrelated TextUpdate or FileOffer ACK
                                    //    (any seq previously sent outbound) to satisfy a FileRequest!
                                    let is_prior_outbound_seq = seq > 0
                                        && outbound_seqs_ref
                                            .lock()
                                            .unwrap_or_else(|e| e.into_inner())
                                            .contains(&seq);
                                    if !is_prior_outbound_seq {
                                        // 3. Correlate STRICTLY against the pending FileRequest waiter
                                        //    by its exact high-bit-tagged `request_ack_seq` derived
                                        //    from `transfer_id` (`ClipboardMessage::file_request_ack_seq`),
                                        //    rejecting `seq == 0` wildcards and delayed stale ACKs
                                        //    from previously timed-out requests (N08).
                                        let matched = if ClipboardMessage::is_file_request_ack_seq(seq) {
                                            let mut guard = file_req_acks_ref
                                                .lock()
                                                .unwrap_or_else(|e| e.into_inner());
                                            let matched_id = guard
                                                .iter()
                                                .find(|(_, w)| w.request_ack_seq == seq)
                                                .map(|(req_id, _)| *req_id);
                                            matched_id.and_then(|id| guard.remove(&id))
                                        } else {
                                            None
                                        };
                                        if let Some(file_waiter) = matched {
                                            let _ = file_waiter
                                                .tx
                                                .send(ClipboardAckReply { accepted, reason });
                                        }
                                    }
                                }
                            }
                            ClipboardMessage::FileRequest {
                                transfer_id,
                                descriptor_ids,
                            } => {
                                // I09 + N08: Validate inbound FileRequest against locally offered
                                // descriptors for THIS peer subscription, enforce directional
                                // permission, verify local file existence & enqueue via transfer
                                // coordinator, and reply with correlated `file_request_ack_seq`!
                                let req_ack_seq = ClipboardMessage::file_request_ack_seq(transfer_id);
                                let ack = if descriptor_ids.is_empty() {
                                    ClipboardMessage::Ack {
                                        seq: req_ack_seq,
                                        accepted: false,
                                        reason: Some(
                                            "剪贴板文件拉取请求 descriptor_ids 不能为空".to_string(),
                                        ),
                                    }
                                } else if descriptor_ids.len() > MAX_CLIPBOARD_PENDING_FILES {
                                    ClipboardMessage::Ack {
                                        seq: req_ack_seq,
                                        accepted: false,
                                        reason: Some(format!(
                                            "剪贴板文件拉取请求数量超出上限（最多 {MAX_CLIPBOARD_PENDING_FILES} 项）"
                                        )),
                                    }
                                } else if !effective_permissions.tools.file_upload {
                                    ClipboardMessage::Ack {
                                        seq: req_ack_seq,
                                        accepted: false,
                                        reason: Some(
                                            "当前剪贴板订阅会话未授予文件上传权限 (file_upload)，拒绝响应文件拉取请求"
                                                .to_string(),
                                        ),
                                    }
                                } else {
                                    let resolved: Result<
                                        Vec<(ClipboardFileDescriptor, String)>,
                                        String,
                                    > = {
                                        let guard = peers_ref
                                            .read()
                                            .unwrap_or_else(|e| e.into_inner());
                                        match guard.get(&target) {
                                            None => Err(
                                                "当前对端会话不存在本地已通告的剪贴板文件"
                                                    .to_string(),
                                            ),
                                            Some(entry) => {
                                                let mut seen =
                                                    HashSet::with_capacity(descriptor_ids.len());
                                                let mut out =
                                                    Vec::with_capacity(descriptor_ids.len());
                                                let mut err_msg = None;
                                                for raw_id in &descriptor_ids {
                                                    let id = raw_id.trim();
                                                    if id.is_empty() || !seen.insert(id) {
                                                        err_msg = Some(format!(
                                                            "剪贴板文件拉取请求包含无效或重复的 descriptor_id: {id}"
                                                        ));
                                                        break;
                                                    }
                                                    match entry.local_offered_file_paths.get(id) {
                                                        Some((desc, path))
                                                            if !path.trim().is_empty() =>
                                                        {
                                                            out.push((desc.clone(), path.clone()));
                                                        }
                                                        _ => {
                                                            err_msg = Some(format!(
                                                                "未在当前会话本地剪贴板文件通告中找到描述符: {id}"
                                                            ));
                                                            break;
                                                        }
                                                    }
                                                }
                                                match err_msg {
                                                    Some(reason) => Err(reason),
                                                    None => Ok(out),
                                                }
                                            }
                                        }
                                    };

                                    match resolved {
                                        Err(reason) => ClipboardMessage::Ack {
                                            seq: req_ack_seq,
                                            accepted: false,
                                            reason: Some(reason),
                                        },
                                        Ok(items) => {
                                            let mut invalid_file_reason = None;
                                            for (desc, local_path) in &items {
                                                match fs::metadata(local_path) {
                                                    Ok(meta) if meta.is_file() => {}
                                                    Ok(_) => {
                                                        invalid_file_reason = Some(format!(
                                                            "本地剪贴板通告目标不是普通文件: {}",
                                                            desc.name
                                                        ));
                                                        break;
                                                    }
                                                    Err(err) => {
                                                        // N17: Log raw OS error & local path ONLY locally; NEVER leak
                                                        // host filesystem paths over wire `ClipboardMessage::Ack`!
                                                        tracing::warn!(
                                                            file = %desc.name,
                                                            error = %err,
                                                            "Inbound clipboard FileRequest local file metadata check failed"
                                                        );
                                                        invalid_file_reason = Some(format!(
                                                            "本地剪贴板通告文件不存在或不可读取: {}",
                                                            desc.name
                                                        ));
                                                        break;
                                                    }
                                                }
                                            }

                                            if let Some(reason) = invalid_file_reason {
                                                ClipboardMessage::Ack {
                                                    seq: req_ack_seq,
                                                    accepted: false,
                                                    reason: Some(reason),
                                                }
                                            } else if let Some(ref coord) = transfers_ref {
                                                // N13: Preserve this subscription's originating
                                                // `:48191` `AuthorizedBusHandle` so controller-side
                                                // clipboard uploads reuse the exact same session_id!
                                                let prebound_bus = keep_bus.as_ref().and_then(|bus| {
                                                    bus_session_id
                                                        .filter(|sid| !sid.is_nil())
                                                        .map(|sid| PreservedTransferBus {
                                                            bus: Arc::clone(bus),
                                                            transport_session_id: sid,
                                                            effective_permissions,
                                                        })
                                                });
                                                let require_bound = prebound_bus.is_some();
                                                let mut enqueue_err = None;
                                                for (idx, (desc, local_path)) in
                                                    items.into_iter().enumerate()
                                                {
                                                    let req = TransferRequest {
                                                        transfer_id:
                                                            derive_clipboard_file_transfer_id(
                                                                transfer_id,
                                                                idx,
                                                            ),
                                                        direction: TransferDirection::Upload,
                                                        source_kind:
                                                            TransferSourceKind::ClipboardFile,
                                                        local_path,
                                                        remote_dir: "clipboard".to_string(),
                                                        conflict_policy: ConflictPolicy::Rename,
                                                    };
                                                    if let Err(err) = coord
                                                        .enqueue_for_peer_with_bound_bus(
                                                            target.clone(),
                                                            bus_session_id,
                                                            prebound_bus.clone(),
                                                            require_bound,
                                                            req,
                                                            Some(desc.name),
                                                            None,
                                                            None,
                                                        )
                                                        .await
                                                    {
                                                        // N17: `build_validated_record` errors may include local
                                                        // `path.display()`. Log locally ONLY and return a fixed,
                                                        // wire-safe rejection message in `ClipboardMessage::Ack`!
                                                        tracing::warn!(
                                                            %transfer_id,
                                                            error = %err,
                                                            "Inbound clipboard FileRequest enqueue failed"
                                                        );
                                                        enqueue_err = Some(
                                                            "入队本地剪贴板文件发送失败：目标文件不可用或传输队列拒绝"
                                                                .to_string(),
                                                        );
                                                        break;
                                                    }
                                                }
                                                match enqueue_err {
                                                    Some(reason) => ClipboardMessage::Ack {
                                                        seq: req_ack_seq,
                                                        accepted: false,
                                                        reason: Some(reason),
                                                    },
                                                    None => ClipboardMessage::Ack {
                                                        seq: req_ack_seq,
                                                        accepted: true,
                                                        reason: None,
                                                    },
                                                }
                                            } else {
                                                ClipboardMessage::Ack {
                                                    seq: req_ack_seq,
                                                    accepted: true,
                                                    reason: None,
                                                }
                                            }
                                        }
                                    }
                                };
                                let ack = match ack {
                                    ClipboardMessage::Ack {
                                        seq,
                                        accepted: false,
                                        reason: Some(reason),
                                    } => ClipboardMessage::Ack {
                                        seq,
                                        accepted: false,
                                        reason: Some(sanitize_clipboard_ack_reason(&reason)),
                                    },
                                    other => other,
                                };
                                let _ = tx_reply.send(BusFrame::Clipboard(ack)).await;
                            }
                        }
                    }
                }
            }

            // I09: Cleanup pending ack waiters, subscription slot, AND immediately purge ALL
            // `remote_offered_files` belonging to this disconnected peer so stale offers never survive!
            acks_ref.lock().unwrap_or_else(|e| e.into_inner()).clear();
            file_req_acks_ref
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
            let removed_active = {
                let mut guard = subs_ref.lock().unwrap_or_else(|e| e.into_inner());
                if guard
                    .get(&target)
                    .is_some_and(|s| s.tx.same_channel(&tx_reply))
                {
                    guard.remove(&target);
                    true
                } else {
                    false
                }
            };
            if removed_active {
                Self::purge_peer_remote_offers(&peers_ref, &target);
            }
        });
    }

    pub(crate) fn has_live_subscription(&self, target_device_id: &str) -> bool {
        let guard = self.subscriptions.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .get(target_device_id.trim())
            .is_some_and(|sub| !sub.tx.is_closed())
    }

    pub(crate) fn has_live_subscription_with_file_upload(&self, target_device_id: &str) -> bool {
        let guard = self.subscriptions.lock().unwrap_or_else(|e| e.into_inner());
        guard.get(target_device_id.trim()).is_some_and(|sub| {
            !sub.tx.is_closed() && sub.effective_permissions.tools.file_upload
        })
    }

    pub(crate) fn active_bus_session_id(&self, target_device_id: &str) -> Option<Uuid> {
        let guard = self.subscriptions.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .get(target_device_id.trim())
            .filter(|sub| !sub.tx.is_closed())
            .and_then(|sub| sub.bus_session_id)
    }

    /// Returns the live clipboard subscription's originating `(AuthorizedBusHandle, bus_session_id,
    /// effective_permissions)` for `target_device_id` so clipboard file transfers open
    /// `BusStreamKind::Transfer` on the EXACT same `:48191` session (N13 + I09).
    pub(crate) fn active_bus_binding(
        &self,
        target_device_id: &str,
    ) -> Option<(Arc<AuthorizedBusHandle>, Uuid, SessionPermission)> {
        let guard = self.subscriptions.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .get(target_device_id.trim())
            .filter(|sub| !sub.tx.is_closed())
            .and_then(|sub| {
                Some((
                    Arc::clone(sub.bus_handle.as_ref()?),
                    sub.bus_session_id.filter(|sid| !sid.is_nil())?,
                    sub.effective_permissions,
                ))
            })
    }

    /// Sends a clipboard frame on the live peer subscription and awaits its remote `Ack`.
    pub(crate) async fn send_and_await_ack(
        &self,
        target_device_id: &str,
        seq: u64,
        msg: ClipboardMessage,
    ) -> Result<(), String> {
        let (tx, pending_acks_ref, ack_rx) = {
            let guard = self.subscriptions.lock().unwrap_or_else(|e| e.into_inner());
            let sub = guard
                .get(target_device_id.trim())
                .filter(|s| !s.tx.is_closed())
                .ok_or_else(|| "当前没有活跃的对端剪贴板订阅流".to_string())?;
            if seq > 0 {
                let mut recent = sub
                    .recent_outbound_seqs
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if recent.len() >= MAX_RECENT_OUTBOUND_CLIPBOARD_SEQS {
                    recent.pop_front();
                }
                recent.push_back(seq);
            }
            let (ack_tx, ack_rx) = oneshot::channel();
            sub.pending_acks
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(seq, ack_tx);
            (sub.tx.clone(), Arc::clone(&sub.pending_acks), ack_rx)
        };
        let _waiter_guard = TextAckWaiterGuard {
            waiters: pending_acks_ref,
            seq,
        };

        if let Err(err) = tx.send(BusFrame::Clipboard(msg)).await {
            return Err(format!("发送剪贴板帧失败: {err}"));
        }

        match tokio::time::timeout(Duration::from_secs(5), ack_rx).await {
            Ok(Ok(ClipboardAckReply { accepted: true, .. })) => Ok(()),
            Ok(Ok(ClipboardAckReply {
                accepted: false,
                reason,
            })) => Err(reason.unwrap_or_else(|| "对端拒绝剪贴板同步请求".to_string())),
            Ok(Err(_)) => Err("对端剪贴板通道在确认前已关闭".to_string()),
            Err(_) => Err("等待对端剪贴板同步确认超时".to_string()),
        }
    }

    #[cfg(test)]
    pub(crate) fn pending_file_request_waiter_count(&self, target_device_id: &str) -> usize {
        let guard = self.subscriptions.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .get(target_device_id.trim())
            .map(|sub| {
                sub.pending_file_request_acks
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .len()
            })
            .unwrap_or(0)
    }

    /// Sends `ClipboardMessage::FileRequest` on the live peer subscription, atomically captures
    /// the originating `:48191` bus binding under the EXACT same subscription lock where the
    /// outbound sender and ACK waiter are registered, and STRICTLY awaits remote
    /// `ClipboardMessage::Ack { accepted: true }` correlated to this exact request (I09 + N08 + N13).
    pub(crate) async fn send_file_request_and_await_ack(
        &self,
        target_device_id: &str,
        transfer_id: Uuid,
        descriptor_ids: Vec<String>,
    ) -> Result<ClipboardFileRequestAckBinding, String> {
        self.send_file_request_and_await_ack_with_timeout(
            target_device_id,
            transfer_id,
            descriptor_ids,
            Duration::from_secs(5),
        )
        .await
    }

    pub(crate) async fn send_file_request_and_await_ack_with_timeout(
        &self,
        target_device_id: &str,
        transfer_id: Uuid,
        descriptor_ids: Vec<String>,
        timeout: Duration,
    ) -> Result<ClipboardFileRequestAckBinding, String> {
        let target = target_device_id.trim();
        let peer_lock = {
            let guard = self.subscriptions.lock().unwrap_or_else(|e| e.into_inner());
            let sub = guard
                .get(target)
                .filter(|s| !s.tx.is_closed())
                .ok_or_else(|| {
                    "当前没有活跃的对端剪贴板订阅流，无法请求远端剪贴板文件".to_string()
                })?;
            Arc::clone(&sub.file_request_lock)
        };

        // N08: Serialize in-flight FileRequests per peer! Declaring `_peer_guard` BEFORE
        // `_waiter_guard` guarantees LIFO drop removes the waiter BEFORE unlocking the next request.
        let _peer_guard = peer_lock.lock().await;

        let request_ack_seq = ClipboardMessage::file_request_ack_seq(transfer_id);
        let request_id = Uuid::new_v4();

        // N13: Atomically capture the originating `(bus_handle, bus_session_id,
        // effective_permissions)` under the EXACT SAME subscription map lock where `sub.tx` and
        // the `PendingFileRequestWaiter` are registered — BEFORE sending `FileRequest` and
        // awaiting ACK!
        let (tx, waiters_ref, ack_rx, originating_binding) = {
            let guard = self.subscriptions.lock().unwrap_or_else(|e| e.into_inner());
            let sub = guard
                .get(target)
                .filter(|s| !s.tx.is_closed())
                .ok_or_else(|| {
                    "当前没有活跃的对端剪贴板订阅流，无法请求远端剪贴板文件".to_string()
                })?;
            let (ack_tx, ack_rx) = oneshot::channel();
            sub.pending_file_request_acks
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(
                    request_id,
                    PendingFileRequestWaiter {
                        request_ack_seq,
                        tx: ack_tx,
                    },
                );
            let originating_binding = ClipboardFileRequestAckBinding {
                bus_handle: sub.bus_handle.clone(),
                bus_session_id: sub.bus_session_id,
                effective_permissions: sub.effective_permissions,
            };
            (
                sub.tx.clone(),
                Arc::clone(&sub.pending_file_request_acks),
                ack_rx,
                originating_binding,
            )
        };
        // N08: RAII guard guarantees immediate removal of `request_id` on timeout, cancel, or error!
        let _waiter_guard = FileRequestWaiterGuard {
            waiters: waiters_ref,
            request_id,
        };

        if let Err(err) = tx
            .send(BusFrame::Clipboard(ClipboardMessage::FileRequest {
                transfer_id,
                descriptor_ids,
            }))
            .await
        {
            return Err(format!("发送剪贴板文件拉取请求失败: {err}"));
        }

        match tokio::time::timeout(timeout, ack_rx).await {
            Ok(Ok(ClipboardAckReply { accepted: true, .. })) => Ok(originating_binding),
            Ok(Ok(ClipboardAckReply {
                accepted: false,
                reason,
            })) => Err(reason.unwrap_or_else(|| "对端拒绝了剪贴板文件拉取请求".to_string())),
            Ok(Err(_)) => Err("对端剪贴板通道在确认文件拉取请求前已关闭".to_string()),
            Err(_) => Err("等待对端剪贴板文件拉取确认超时".to_string()),
        }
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

    pub(crate) fn active_bus_session_ids(&self) -> Vec<Uuid> {
        let guard = self.subscriptions.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .values()
            .filter_map(|s| s.bus_session_id.filter(|id| !id.is_nil()))
            .collect()
    }

    pub(crate) fn close_for_bus_session(&self, bus_session_id: Uuid) {
        let keys: Vec<String> = {
            let mut guard = self.subscriptions.lock().unwrap_or_else(|e| e.into_inner());
            let keys: Vec<String> = guard
                .iter()
                .filter(|(_, s)| s.bus_session_id == Some(bus_session_id))
                .map(|(k, _)| k.clone())
                .collect();
            for k in &keys {
                if let Some(sub) = guard.remove(k) {
                    let _ = sub.shutdown_tx.send(true);
                }
            }
            keys
        };
        // I09: Immediately purge all `remote_offered_files` belonging to the revoked peer/session!
        for k in keys {
            Self::purge_peer_remote_offers(&self.peers, &k);
        }
    }
}

/// Validates remote clipboard descriptors, strictly awaits remote `ClipboardMessage::Ack { accepted: true }`,
/// and ONLY THEN enqueues the confined download transfer(s) (I09 + I16 + I19).
#[allow(clippy::too_many_arguments)]
async fn request_clipboard_files_and_enqueue(
    clipboard: &DesktopClipboardManager,
    transfers: &DesktopTransferCoordinator,
    data_dir: &Path,
    target_device_id: &str,
    descriptor_ids: Vec<String>,
    local_dir: &str,
    session_id: Option<Uuid>,
    state: Option<&DesktopState>,
    app_handle: Option<AppHandle>,
) -> Result<Vec<TransferItem>, String> {
    // I09: Resolve strictly against remote peer's offered descriptors (NEVER local offers).
    let descriptors = clipboard.resolve_remote_requested_descriptors(target_device_id, &descriptor_ids)?;

    // I19: Validate strict containment inside receive_root BEFORE any directory creation!
    let receive_root = transfers.resolve_receive_root()?;
    let target_dir = if local_dir.trim().is_empty() {
        receive_root.clone()
    } else {
        let (confined, _) =
            validate_and_resolve_confined_destination(&receive_root, data_dir, local_dir)?;
        confined
    };

    // I09 + N13: MUST await remote peer's `ClipboardMessage::Ack { accepted: true }` BEFORE
    // enqueueing any download transfer, AND retain the exact originating `AuthorizedBusHandle`
    // atomically captured alongside the `FileRequest` send/ACK waiter (NEVER re-querying
    // `clipboard.active_bus_binding(...)` after `.await`, which could race with subscription
    // replacement!).
    let batch_transfer_id = Uuid::new_v4();
    let ack_binding = clipboard
        .send_file_request_and_await_ack(
            target_device_id,
            batch_transfer_id,
            descriptor_ids.clone(),
        )
        .await?;

    let captured_sid = ack_binding.bus_session_id.filter(|sid| !sid.is_nil());
    let prebound_bus = ack_binding.into_preserved_transfer_bus();
    let effective_session_id = prebound_bus
        .as_ref()
        .map(|b| b.transport_session_id)
        .or(captured_sid)
        .or(session_id);

    let mut items = Vec::with_capacity(descriptors.len());
    for (idx, desc) in descriptors.into_iter().enumerate() {
        let safe_name = validate_safe_file_name(&desc.name)?;
        let dest = target_dir.join(&safe_name);
        let req = TransferRequest {
            transfer_id: derive_clipboard_file_transfer_id(batch_transfer_id, idx),
            direction: TransferDirection::Download,
            source_kind: TransferSourceKind::ClipboardFile,
            local_path: dest.to_string_lossy().to_string(),
            remote_dir: "clipboard".to_string(),
            conflict_policy: ConflictPolicy::Rename,
        };
        let item = transfers
            .enqueue_for_peer_with_bound_bus(
                target_device_id.trim().to_string(),
                effective_session_id,
                prebound_bus.clone(),
                true,
                req,
                Some(safe_name),
                state,
                app_handle.clone(),
            )
            .await
            .map_err(|err| err.to_string())?;
        items.push(item);
    }

    Ok(items)
}

/// Defense-in-depth wire sanitizer for `ClipboardMessage::Ack` rejection reasons (N17).
///
/// Rejects ANY path separator (`/` or `\`), Windows drive designator (`C:`), or raw OS error
/// string unconditionally (no finite directory-prefix blacklist!) so local filesystem paths on
/// any OS (`/Volumes/...`, `/mnt/...`, `/data/...`, `C:\...`, UNC) can NEVER leak over `:48191`.
fn sanitize_clipboard_ack_reason(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "剪贴板文件请求处理失败".to_string();
    }
    let has_windows_drive = trimmed
        .as_bytes()
        .windows(2)
        .enumerate()
        .any(|(i, w)| {
            w[0].is_ascii_alphabetic()
                && w[1] == b':'
                && (i == 0 || !trimmed.as_bytes()[i - 1].is_ascii_alphanumeric())
        });
    let has_path_leak = has_windows_drive
        || trimmed.contains('\\')
        || trimmed.contains('/')
        || trimmed.to_ascii_lowercase().contains("os error");
    if has_path_leak {
        "入队本地剪贴板文件发送失败：目标文件不可用、类型不符或无访问权限".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Resolves concrete local file paths for offered `ClipboardFileDescriptor`s so both host-side
/// `ClipboardModule::build_local_file_offer` and outbound peer subscriptions can serve inbound
/// `ClipboardMessage::FileRequest` frames (I09).
fn resolve_local_offer_paths(
    receive_root: Option<&Path>,
    files: &[ClipboardFileDescriptor],
) -> Vec<(ClipboardFileDescriptor, String)> {
    files
        .iter()
        .map(|desc| {
            let trimmed_id = desc.id.trim();
            let id_path = Path::new(trimmed_id);
            let local_path = if !trimmed_id.is_empty()
                && id_path.is_file()
                && id_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n == desc.name)
            {
                trimmed_id.to_string()
            } else if let Some(root) = receive_root {
                let clip_sub = root.join("clipboard").join(&desc.name);
                if clip_sub.is_file() {
                    clip_sub.to_string_lossy().to_string()
                } else {
                    root.join(&desc.name).to_string_lossy().to_string()
                }
            } else {
                desc.name.clone()
            };
            (desc.clone(), local_path)
        })
        .collect()
}

/// Registers locally offered clipboard files on the host-side `:48191` [`ClipboardModule`] for
/// matching active hosted bus sessions so remote peers pulling those files over `:48191` via
/// `ClipboardMessage::FileRequest` succeed cleanly (I09).
fn register_host_clipboard_local_offers(
    host_clipboard: &ClipboardModule,
    hosted_sessions: &[LiveAuthorizedBusSession],
    trust_store: Option<&TrustStore>,
    target_device_id: &str,
    include_all_hosted: bool,
    files: &[(ClipboardFileDescriptor, String)],
) -> usize {
    let target = target_device_id.trim();
    let mut registered = 0usize;
    for sess in hosted_sessions {
        if sess.session_id.is_nil() || sess.peer_spki_sha256.trim().is_empty() {
            continue;
        }
        if !include_all_hosted && !target.is_empty() {
            let direct_match = sess.peer_device_id.trim() == target;
            let trust_match = trust_store.is_some_and(|ts| {
                ts.get_controller_by_spki(&sess.peer_spki_sha256)
                    .is_some_and(|ctrl| ctrl.client_device_id.trim() == target)
            });
            if !direct_match && !trust_match {
                continue;
            }
        }
        let owner = ClipboardSessionKey::new(&sess.peer_spki_sha256, sess.session_id);
        if host_clipboard
            .publish_local_file_offer(&owner, files.to_vec())
            .is_ok()
        {
            registered += 1;
        }
    }
    registered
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
    redeemed_by_device_id: Option<String>,
    redeemed_by_spki: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HostedSendFloatSessionSource {
    /// Server-pushed `EngineEvent::AssistSessionActivated` carrying Control-Server-verified
    /// `(assist_id, session_id, controller_device_id, controller_spki_sha256, allowed_permissions)`.
    AssistSessionActivated,
    /// Live `:48191` bus / local session requiring a persisted `TrustStore` controller SPKI mapping
    /// (NEVER permits a candidate-ID fallback when trust mapping is missing).
    LiveAuthorizedBus,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ActiveHostedAssistSession {
    pub(crate) assist_id: Uuid,
    pub(crate) session_id: Uuid,
    pub(crate) target_device_id: String,
    pub(crate) controller_device_id: String,
    pub(crate) controller_spki_sha256: String,
    pub(crate) allowed_permissions: SessionPermission,
    pub(crate) expires_at: DateTime<Utc>,
    pub(crate) source: HostedSendFloatSessionSource,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExpiredAssistSession {
    pub(crate) assist_id: Uuid,
    pub(crate) session_id: Option<Uuid>,
    /// First expired secondary `bus_session_id` (kept for `lib.rs` compatibility).
    pub(crate) secondary_bus_session_id: Option<Uuid>,
    /// ALL expired child secondary `bus_session_id`s associated with this entry (N06 + N11).
    pub(crate) secondary_bus_session_ids: Vec<Uuid>,
    pub(crate) target_device_id: Option<String>,
    pub(crate) controller_device_id: Option<String>,
    pub(crate) controller_spki_sha256: Option<String>,
    pub(crate) media_allowed: bool,
    pub(crate) is_hosted_session: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RevokedAssistTicketInfo {
    pub(crate) assist_id: Uuid,
    pub(crate) issued_remotely: bool,
    pub(crate) session_id: Option<Uuid>,
    pub(crate) secondary_bus_session_ids: Vec<Uuid>,
    pub(crate) target_device_id: Option<String>,
    pub(crate) controller_device_id: Option<String>,
    pub(crate) controller_spki_sha256: Option<String>,
    pub(crate) expires_at: Option<DateTime<Utc>>,
    pub(crate) media_allowed: bool,
    pub(crate) is_hosted_session: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RemovedSessionTeardownInfo {
    controller_device_id: Option<String>,
    controller_spki_sha256: Option<String>,
    secondary_bus_session_ids: Vec<Uuid>,
    media_allowed: bool,
    is_hosted_session: bool,
}

/// Retains remote assist tickets whose Control Server revocation failed so the background reaper
/// keeps retrying until the server acknowledges revocation (N02 + C13).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PendingRemoteRevokeEntry {
    pub(crate) assist_id: Uuid,
    pub(crate) reason: String,
    pub(crate) expires_at: Option<DateTime<Utc>>,
    pub(crate) last_error: String,
    pub(crate) attempts: u32,
    pub(crate) queued_at: DateTime<Utc>,
}

/// Account-bound controller-side redeemed remote assist grant entry (N06).
#[derive(Debug, Clone)]
struct RedeemedAssistEntry {
    account_id: Option<String>,
    response: AssistRedeemResponse,
}

/// Lifecycle tracking record for an authorized child `:48191` bus session under a parent assist
/// session, retained independently of the 16-slot reusable handle cache (`assist_bus_handles`) so
/// cache eviction NEVER drops a child from revocation, expiry, or logout enumeration (N06 + N15).
#[derive(Debug, Clone)]
struct TrackedChildBusSession {
    account_id: Option<String>,
    expires_at: DateTime<Utc>,
    target_device_id: String,
    controller_spki_sha256: Option<String>,
}

struct CachedAssistBusSession {
    /// Owning account identity (`None` for offline local assist) enforced on every reuse (N06).
    account_id: Option<String>,
    /// Actual `:48191` bus `session_id` (equals assist `session_id` in bus-first mode, or the
    /// fresh scoped tool-only grant `session_id` in media-first mode) (C12).
    bus_session_id: Uuid,
    target_device_id: String,
    effective_permissions: SessionPermission,
    expires_at: DateTime<Utc>,
    bus: Arc<AuthorizedBusHandle>,
}

fn normalize_assist_account_id(account_id: Option<&str>) -> Option<String> {
    account_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

#[derive(Default)]
struct AssistInner {
    /// Tracks last observed account identity so logout/login/switch immediately evicts prior
    /// account caches (N06).
    last_account_id: Option<String>,
    account_tracking_initialized: bool,
    /// Monotonic generation counter incremented on EVERY account identity change and EVERY
    /// full logout/drain (`drain_all_cached_bus_handles`) so in-flight authorizations that started
    /// before logout/account-switch can NEVER insert stale handles after `.await` (N06).
    account_generation: u64,
    tickets: HashMap<Uuid, LocalAssistTicketEntry>,
    /// Verified live hosted assist sessions populated strictly from confirmed redemptions
    /// (`EngineEvent::AssistSessionActivated` or confirmed `redeem_local`), keyed by `session_id`.
    /// NEVER populated from unredeemed local assist tickets (C13 + I18).
    live_hosted_sessions: HashMap<Uuid, ActiveHostedAssistSession>,
    /// Account-bound controller-side active redeemed assist responses keyed by `target_device_id` (C02/C03/C12/N06).
    redeemed_grants_by_target: HashMap<String, RedeemedAssistEntry>,
    /// Remote-issued tickets awaiting Control Server revocation retry (N02 + C13).
    pending_remote_revocations: HashMap<Uuid, PendingRemoteRevokeEntry>,
    /// Account-bound reusable live authorized `:48191` bus handles keyed by assist `session_id` (C12 + N06).
    /// Capped at `MAX_CACHED_BUS_HANDLES_PER_ASSIST` purely for handle reuse; lifecycle ownership
    /// tracking lives separately in `tracked_child_bus_sessions` (N06 + N15).
    assist_bus_handles: HashMap<Uuid, Vec<CachedAssistBusSession>>,
    /// Unbounded-by-cache lifecycle tracking of EVERY live child `bus_session_id` under each
    /// parent `assist_session_id` (`parent_assist_sid -> (child_bus_sid -> TrackedChildBusSession)`),
    /// surviving 16-slot cache eviction until explicit expiry, revocation, or logout (N06 + N15).
    tracked_child_bus_sessions: HashMap<Uuid, HashMap<Uuid, TrackedChildBusSession>>,
    /// Parent assist `session_id`s whose single-use original `grant.token` was ALREADY consumed
    /// on `:48191` in bus-first mode, preventing accidental double-consume on subsequent tools (C12).
    consumed_original_assist_tokens: HashSet<Uuid>,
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

    /// Returns the current monotonic account generation counter for guarding in-flight bus
    /// authorizations against mid-flight logout or account switching (N06).
    pub(crate) fn account_generation(&self) -> u64 {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .account_generation
    }

    /// Detects account identity transitions (logout, login, switch) and IMMEDIATELY drains & drops
    /// ALL cached `AuthorizedBusHandle`s (including EVERY distinct child secondary `bus_session_id`
    /// across the entire `Vec`) and account-bound redeemed assist entries belonging to any prior
    /// account (N06). Returns all evicted session IDs so active tool streams are closed too.
    pub(crate) fn sync_account_identity(&self, current_account_id: Option<&str>) -> Vec<Uuid> {
        let current = normalize_assist_account_id(current_account_id);
        let (evicted_handles, evicted_sids) = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let changed = guard.last_account_id != current;
            if changed {
                guard.account_generation = guard.account_generation.saturating_add(1);
            }
            let transitioned = guard.account_tracking_initialized && changed;
            guard.last_account_id = current.clone();
            guard.account_tracking_initialized = true;

            let mut dropped = Vec::new();
            let mut sids = Vec::new();
            let mut push_unique = |sid: Uuid| {
                if !sid.is_nil() && !sids.contains(&sid) {
                    sids.push(sid);
                }
            };

            let mut empty_keys = Vec::new();
            for (&assist_sid, list) in guard.assist_bus_handles.iter_mut() {
                let mut kept = Vec::with_capacity(list.len());
                let mut any_evicted = false;
                for entry in list.drain(..) {
                    if transitioned || entry.account_id != current {
                        any_evicted = true;
                        push_unique(assist_sid);
                        push_unique(entry.bus_session_id);
                        dropped.push(entry);
                    } else {
                        kept.push(entry);
                    }
                }
                *list = kept;
                if list.is_empty() {
                    empty_keys.push(assist_sid);
                } else if any_evicted && transitioned {
                    empty_keys.push(assist_sid);
                }
            }
            for k in &empty_keys {
                guard.assist_bus_handles.remove(k);
                guard.consumed_original_assist_tokens.remove(k);
            }

            // N06 + N15: Also sweep `tracked_child_bus_sessions` so children previously evicted
            // from the 16-slot reusable handle cache are ALWAYS enumerated on logout/switch!
            let mut empty_tracked_keys = Vec::new();
            for (&assist_sid, children) in guard.tracked_child_bus_sessions.iter_mut() {
                children.retain(|&child_sid, tracked| {
                    let keep = !transitioned && tracked.account_id == current;
                    if !keep {
                        push_unique(assist_sid);
                        push_unique(child_sid);
                    }
                    keep
                });
                if children.is_empty() {
                    empty_tracked_keys.push(assist_sid);
                }
            }
            for k in &empty_tracked_keys {
                guard.tracked_child_bus_sessions.remove(k);
                guard.consumed_original_assist_tokens.remove(k);
            }
            if transitioned {
                guard.consumed_original_assist_tokens.clear();
            }

            let mut evicted_redeemed_sids = Vec::new();
            guard.redeemed_grants_by_target.retain(|_, entry| {
                let keep = !transitioned && entry.account_id == current;
                if !keep {
                    evicted_redeemed_sids.push(entry.response.grant.session_id);
                }
                keep
            });
            for sid in evicted_redeemed_sids {
                push_unique(sid);
                guard.consumed_original_assist_tokens.remove(&sid);
            }

            (dropped, sids)
        };
        // Drop evicted AuthorizedBusHandles OUTSIDE the mutex so HTTP/2 clients & RouteLeases close immediately!
        drop(evicted_handles);
        evicted_sids
    }

    /// Unconditionally drains and drops ALL cached `AuthorizedBusHandle`s AND lifecycle-tracked
    /// child bus sessions (returning both primary assist `session_id` keys and EVERY distinct child
    /// secondary `bus_session_id`, including children evicted from the 16-slot cache) for full
    /// account purge / logout / server-URL transitions (N06 + N15).
    pub(crate) fn drain_all_cached_bus_handles(&self) -> Vec<Uuid> {
        let (dropped, sids) = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.account_generation = guard.account_generation.saturating_add(1);
            let mut dropped = Vec::new();
            let mut sids = Vec::new();
            let mut push_unique = |sid: Uuid| {
                if !sid.is_nil() && !sids.contains(&sid) {
                    sids.push(sid);
                }
            };
            for (key, list) in guard.assist_bus_handles.drain() {
                push_unique(key);
                for entry in list {
                    push_unique(entry.bus_session_id);
                    dropped.push(entry);
                }
            }
            for (key, children) in guard.tracked_child_bus_sessions.drain() {
                push_unique(key);
                for child_sid in children.into_keys() {
                    push_unique(child_sid);
                }
            }
            guard.consumed_original_assist_tokens.clear();
            (dropped, sids)
        };
        drop(dropped);
        sids
    }

    /// Marks the original single-use assist `grant.token` for `assist_session_id` as already
    /// consumed on `:48191` in bus-first mode ONLY if `account_generation` and `last_account_id`
    /// still match `(expected_generation, account_id)` (C12 + N06).
    pub(crate) fn mark_original_assist_token_consumed_for_generation(
        &self,
        expected_generation: u64,
        account_id: Option<&str>,
        assist_session_id: Uuid,
    ) -> bool {
        if assist_session_id.is_nil() {
            return false;
        }
        let scope = normalize_assist_account_id(account_id);
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.account_generation != expected_generation || guard.last_account_id != scope {
            return false;
        }
        guard
            .consumed_original_assist_tokens
            .insert(assist_session_id);
        true
    }

    /// Returns `true` if `assist_session_id`'s original single-use `grant.token` was already
    /// consumed in bus-first mode (either recorded explicitly, present in the handle cache, or
    /// present in `tracked_child_bus_sessions`) (C12 + N15).
    pub(crate) fn has_consumed_original_assist_token(&self, assist_session_id: Uuid) -> bool {
        if assist_session_id.is_nil() {
            return false;
        }
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .consumed_original_assist_tokens
            .contains(&assist_session_id)
            || guard
                .assist_bus_handles
                .get(&assist_session_id)
                .is_some_and(|list| list.iter().any(|e| e.bus_session_id == assist_session_id))
            || guard
                .tracked_child_bus_sessions
                .get(&assist_session_id)
                .is_some_and(|children| children.contains_key(&assist_session_id))
    }

    /// Stores an account-bound controller-side redeemed `AssistRedeemResponse` for `:48191` SPKI
    /// pinning (C02), bus grant forwarding (C03), expiry reaping (C13), and N06 isolation.
    pub(crate) fn store_redeemed_grant_for_account(
        &self,
        account_id: Option<&str>,
        resp: AssistRedeemResponse,
    ) {
        let target = resp.target_device_id.trim().to_string();
        if target.is_empty() {
            return;
        }
        let scope = normalize_assist_account_id(account_id);
        let _ = self.sync_account_identity(scope.as_deref());
        let now = Utc::now();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.redeemed_grants_by_target.retain(|_, entry| {
            entry.account_id == scope
                && !entry.response.grant.revoked
                && entry.response.grant.expires_at > now
        });
        guard.redeemed_grants_by_target.insert(
            target,
            RedeemedAssistEntry {
                account_id: scope,
                response: resp,
            },
        );
    }

    /// Backward-compatible wrapper storing an offline/unscoped redeemed assist grant.
    #[allow(dead_code)]
    pub(crate) fn store_redeemed_grant(&self, resp: AssistRedeemResponse) {
        self.store_redeemed_grant_for_account(None, resp);
    }

    /// Returns an active, unexpired, non-revoked redeemed assist response strictly bound to
    /// `current_account_id` (N06).
    pub(crate) fn active_redeemed_grant_for_account(
        &self,
        current_account_id: Option<&str>,
        target_device_id: &str,
        now: DateTime<Utc>,
    ) -> Option<AssistRedeemResponse> {
        let scope = normalize_assist_account_id(current_account_id);
        let _ = self.sync_account_identity(scope.as_deref());
        let target = target_device_id.trim();
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .redeemed_grants_by_target
            .get(target)
            .filter(|entry| {
                entry.account_id == scope
                    && !entry.response.grant.revoked
                    && entry.response.grant.expires_at > now
            })
            .map(|entry| entry.response.clone())
    }

    /// Backward-compatible lookup for offline/unscoped callers.
    #[allow(dead_code)]
    pub(crate) fn active_redeemed_grant(
        &self,
        target_device_id: &str,
        now: DateTime<Utc>,
    ) -> Option<AssistRedeemResponse> {
        self.active_redeemed_grant_for_account(None, target_device_id, now)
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
                redeemed_by_device_id: None,
                redeemed_by_spki: None,
            },
        );
    }

    /// Returns ALL session IDs currently tracked across `live_hosted_sessions`, `tickets`,
    /// `redeemed_grants_by_target`, `assist_bus_handles`, and `tracked_child_bus_sessions` so
    /// C13 journal-wraparound recovery never misses any parent or secondary child session!
    pub(crate) fn all_tracked_session_ids(&self) -> Vec<(Uuid, Option<Uuid>)> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut by_sid: HashMap<Uuid, Option<Uuid>> = HashMap::new();
        for (sid, s) in &guard.live_hosted_sessions {
            if !sid.is_nil() {
                by_sid.insert(*sid, Some(s.assist_id));
            }
        }
        for (assist_id, t) in &guard.tickets {
            if let Some(sid) = t.redeemed_session_id.filter(|s| !s.is_nil()) {
                by_sid.entry(sid).or_insert(Some(*assist_id));
            }
        }
        for entry in guard.redeemed_grants_by_target.values() {
            let sid = entry.response.grant.session_id;
            if !sid.is_nil() {
                by_sid.entry(sid).or_insert(Some(entry.response.assist_id));
            }
        }
        for (parent_sid, handles) in &guard.assist_bus_handles {
            if !parent_sid.is_nil() {
                by_sid.entry(*parent_sid).or_insert(None);
            }
            for h in handles {
                if !h.bus_session_id.is_nil() {
                    by_sid.entry(h.bus_session_id).or_insert(None);
                }
            }
        }
        for (parent_sid, children) in &guard.tracked_child_bus_sessions {
            if !parent_sid.is_nil() {
                by_sid.entry(*parent_sid).or_insert(None);
            }
            for child_sid in children.keys() {
                if !child_sid.is_nil() {
                    by_sid.entry(*child_sid).or_insert(None);
                }
            }
        }
        by_sid.into_iter().collect()
    }

    /// Removes a stale/rejected hosted assist activation record for `session_id` so subsequent
    /// `refresh_live_send_float_gate` passes can NEVER restore a rejected grant (I18).
    pub(crate) fn invalidate_hosted_session(&self, session_id: Uuid) -> bool {
        if session_id.is_nil() {
            return false;
        }
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.live_hosted_sessions.remove(&session_id).is_some()
    }

    /// Persists a `file_upload = false` downgrade onto `live_hosted_sessions[session_id]` so
    /// subsequent `refresh_live_send_float_gate` passes also observe `file_upload == false` (I18).
    pub(crate) fn downgrade_hosted_session_file_upload(&self, session_id: Uuid) -> bool {
        if session_id.is_nil() {
            return false;
        }
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(sess) = guard.live_hosted_sessions.get_mut(&session_id) {
            sess.allowed_permissions.tools.file_upload = false;
            true
        } else {
            false
        }
    }

    /// Records a valid expired hosted activation with `file_upload = false` so the reaper
    /// immediately tears down any confirmed hosted media session without silently losing
    /// lifecycle ownership (N19).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_expired_hosted_session_for_teardown(
        &self,
        assist_id: Uuid,
        session_id: Uuid,
        target_device_id: String,
        controller_device_id: String,
        controller_spki_sha256: String,
        mut allowed_permissions: SessionPermission,
        expires_at: DateTime<Utc>,
    ) -> bool {
        if assist_id.is_nil() || session_id.is_nil() {
            return false;
        }
        let ctrl_dev = controller_device_id.trim().to_string();
        if ctrl_dev.is_empty() {
            return false;
        }
        let Ok(norm_spki) = normalize_spki_sha256(&controller_spki_sha256) else {
            return false;
        };
        // Immediately deny upload authorization while preserving lifecycle/media ownership!
        allowed_permissions.tools.file_upload = false;
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = guard.live_hosted_sessions.get_mut(&session_id) {
            existing.allowed_permissions.tools.file_upload = false;
            existing.allowed_permissions.view =
                existing.allowed_permissions.view || allowed_permissions.view;
            existing.expires_at = expires_at;
        } else {
            guard.live_hosted_sessions.insert(
                session_id,
                ActiveHostedAssistSession {
                    assist_id,
                    session_id,
                    target_device_id: target_device_id.trim().to_string(),
                    controller_device_id: ctrl_dev,
                    controller_spki_sha256: norm_spki,
                    allowed_permissions,
                    expires_at,
                    source: HostedSendFloatSessionSource::AssistSessionActivated,
                },
            );
        }
        true
    }

    /// Populates a verified live hosted assist session from Control-Server-pushed
    /// `EngineEvent::AssistSessionActivated` (C13 + I18 + N19).
    ///
    /// Malformed activations (`assist_id` nil, empty `controller_device_id`, or malformed
    /// `controller_spki_sha256`) purge stale hosted records; expired activations (`expires_at <= now`)
    /// preserve lifecycle ownership with `file_upload = false` so the reaper immediately executes
    /// targeted teardown rather than silently erasing teardown state (N19).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_activated_hosted_session(
        &self,
        assist_id: Uuid,
        session_id: Uuid,
        target_device_id: String,
        controller_device_id: String,
        controller_spki_sha256: String,
        allowed_permissions: SessionPermission,
        expires_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Option<ActiveHostedAssistSession> {
        if assist_id.is_nil() || session_id.is_nil() {
            if !session_id.is_nil() {
                self.invalidate_hosted_session(session_id);
            }
            return None;
        }
        let ctrl_dev = controller_device_id.trim().to_string();
        if ctrl_dev.is_empty() {
            self.invalidate_hosted_session(session_id);
            return None;
        }
        let Ok(norm_spki) = normalize_spki_sha256(&controller_spki_sha256) else {
            self.invalidate_hosted_session(session_id);
            return None;
        };
        if expires_at <= now {
            // N19: Do NOT silently discard lifecycle ownership on expired activation! Preserve
            // expired record with `file_upload = false` so the teardown reaper disconnects any
            // confirmed hosted media session and revokes SessionAuthority.
            let _ = self.record_expired_hosted_session_for_teardown(
                assist_id,
                session_id,
                target_device_id,
                ctrl_dev,
                norm_spki,
                allowed_permissions,
                expires_at,
            );
            return None;
        }
        let target_dev = target_device_id.trim().to_string();

        let record = ActiveHostedAssistSession {
            assist_id,
            session_id,
            target_device_id: target_dev,
            controller_device_id: ctrl_dev.clone(),
            controller_spki_sha256: norm_spki.clone(),
            allowed_permissions,
            expires_at,
            source: HostedSendFloatSessionSource::AssistSessionActivated,
        };

        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        // N19: NEVER silently drop expired hosted records here before `reap_expired` runs!
        // Expiry cleanup is owned exclusively by the teardown-producing reaper so confirmed
        // hosted media sessions always receive targeted disconnection when they expire.
        if let Some(entry) = guard.tickets.get_mut(&assist_id) {
            entry.redeemed = true;
            entry.redeemed_session_id = Some(session_id);
            entry.redeemed_by_device_id = Some(ctrl_dev);
            entry.redeemed_by_spki = Some(norm_spki);
            entry.ticket.allowed_permissions = allowed_permissions;
            entry.ticket.expires_at = expires_at;
        }
        guard.live_hosted_sessions.insert(session_id, record.clone());
        Some(record)
    }

    /// Atomically verifies `inner.account_generation == expected_generation` AND
    /// `inner.last_account_id == normalize(account_id)` under the `AssistInner` mutex BEFORE
    /// inserting a completed `:48191` `AuthorizedBusHandle` into `assist_bus_handles` and
    /// `tracked_child_bus_sessions` (C12 + N06 + N15).
    ///
    /// NEVER calls `sync_account_identity` with a stale captured `account_id`! If logout or an
    /// account switch occurred while authorization was in flight, returns `Err(...)`, inserts
    /// NOTHING into either map, and drops `bus` (closing TLS & releasing `RouteLease`) outside
    /// the mutex.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn cache_assist_bus_handle_for_generation(
        &self,
        expected_generation: u64,
        account_id: Option<&str>,
        assist_session_id: Uuid,
        bus_session_id: Uuid,
        target_device_id: &str,
        bus: Arc<AuthorizedBusHandle>,
        effective_permissions: SessionPermission,
        expires_at: DateTime<Utc>,
    ) -> Result<(), String> {
        let scope = normalize_assist_account_id(account_id);
        let target = target_device_id.trim().to_string();
        let now = Utc::now();
        let (result, displaced, rejected_bus) = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if guard.account_generation != expected_generation || guard.last_account_id != scope {
                (
                    Err("账号身份在授权期间已变更，拒绝缓存旧账号总线会话".to_string()),
                    Vec::new(),
                    Some(bus),
                )
            } else {
                guard.account_tracking_initialized = true;
                let mut expired_or_stale = Vec::new();
                guard.assist_bus_handles.retain(|_, list| {
                    let mut kept = Vec::with_capacity(list.len());
                    for entry in list.drain(..) {
                        if entry.expires_at <= now || entry.account_id != scope {
                            expired_or_stale.push(entry);
                        } else {
                            kept.push(entry);
                        }
                    }
                    *list = kept;
                    !list.is_empty()
                });
                // N06 + N15: ALWAYS record this child `bus_session_id` in `tracked_child_bus_sessions`
                // independently of the 16-slot reusable handle cache so cache eviction NEVER loses
                // lifecycle tracking for parent revocation, expiry, or logout!
                let controller_spki_sha256 = guard
                    .redeemed_grants_by_target
                    .get(&target)
                    .filter(|e| e.response.grant.session_id == assist_session_id)
                    .and_then(|e| e.response.grant.controller_spki_sha256.clone())
                    .or_else(|| {
                        guard
                            .live_hosted_sessions
                            .get(&assist_session_id)
                            .map(|h| h.controller_spki_sha256.clone())
                    });
                if !assist_session_id.is_nil() && !bus_session_id.is_nil() {
                    guard
                        .tracked_child_bus_sessions
                        .entry(assist_session_id)
                        .or_default()
                        .insert(
                            bus_session_id,
                            TrackedChildBusSession {
                                account_id: scope.clone(),
                                expires_at,
                                target_device_id: target.clone(),
                                controller_spki_sha256,
                            },
                        );
                }

                if expires_at > now {
                    let list = guard
                        .assist_bus_handles
                        .entry(assist_session_id)
                        .or_default();
                    let new_entry = CachedAssistBusSession {
                        account_id: scope,
                        bus_session_id,
                        target_device_id: target,
                        effective_permissions,
                        expires_at,
                        bus,
                    };
                    if let Some(pos) = list.iter().position(|e| e.bus_session_id == bus_session_id)
                    {
                        let prev = std::mem::replace(&mut list[pos], new_entry);
                        expired_or_stale.push(prev);
                    } else {
                        while list.len() >= MAX_CACHED_BUS_HANDLES_PER_ASSIST {
                            // Evict soonest-expiring entry from the 16-slot reusable handle cache ONLY;
                            // DO NOT remove it from `tracked_child_bus_sessions` (N06 + N15)!
                            let evict_idx = list
                                .iter()
                                .enumerate()
                                .min_by_key(|(_, e)| e.expires_at)
                                .map(|(i, _)| i)
                                .unwrap_or(0);
                            expired_or_stale.push(list.remove(evict_idx));
                        }
                        list.push(new_entry);
                    }
                }
                (Ok(()), expired_or_stale, None)
            }
        };
        drop(displaced);
        drop(rejected_bus);
        result
    }

    /// Test helper synchronizing account identity and seeding a cached `:48191` bus handle.
    /// Production callers MUST use [`Self::cache_assist_bus_handle_for_generation`] (N06).
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn cache_assist_bus_handle(
        &self,
        account_id: Option<&str>,
        assist_session_id: Uuid,
        bus_session_id: Uuid,
        target_device_id: String,
        effective_permissions: SessionPermission,
        expires_at: DateTime<Utc>,
        bus: Arc<AuthorizedBusHandle>,
    ) {
        let scope = normalize_assist_account_id(account_id);
        let _ = self.sync_account_identity(scope.as_deref());
        let expected_gen = self.account_generation();
        let _ = self.cache_assist_bus_handle_for_generation(
            expected_gen,
            scope.as_deref(),
            assist_session_id,
            bus_session_id,
            &target_device_id,
            bus,
            effective_permissions,
            expires_at,
        );
    }

    /// Looks up an unexpired cached live `:48191` assist bus handle matching `(account_id,
    /// assist_session_id, target_device_id)` whose `effective_permissions.tools` satisfies ALL
    /// `requested_tools` flags (`(effective ∩ requested) == requested` AND `allows_stream`) (C12 + N06).
    pub(crate) fn get_cached_assist_bus_handle_for_stream(
        &self,
        current_account_id: Option<&str>,
        assist_session_id: Uuid,
        target_device_id: &str,
        stream_kind: BusStreamKind,
        requested_tools: ToolPermission,
        now: DateTime<Utc>,
    ) -> Option<(Arc<AuthorizedBusHandle>, Uuid, SessionPermission)> {
        let scope = normalize_assist_account_id(current_account_id);
        let _ = self.sync_account_identity(scope.as_deref());
        let (result, displaced) = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let mut removed = Vec::new();
            guard.assist_bus_handles.retain(|_, list| {
                let mut kept = Vec::with_capacity(list.len());
                for entry in list.drain(..) {
                    if entry.account_id != scope {
                        removed.push(entry);
                    } else {
                        kept.push(entry);
                    }
                }
                *list = kept;
                !list.is_empty()
            });
            let found = guard.assist_bus_handles.get(&assist_session_id).and_then(|list| {
                list.iter()
                    .find(|v| {
                        v.account_id == scope
                            && v.target_device_id == target_device_id
                            && v.expires_at > now
                            && v.effective_permissions.tools.allows_stream(stream_kind)
                            && v.effective_permissions.tools.intersect(&requested_tools)
                                == requested_tools
                    })
                    .map(|v| (Arc::clone(&v.bus), v.bus_session_id, v.effective_permissions))
            });
            (found, removed)
        };
        drop(displaced);
        result
    }

    /// Looks up any unexpired cached live `:48191` assist bus handle strictly verifying
    /// `entry.account_id == current_account_id`, target match, and expiry (C12 + N06).
    #[allow(dead_code)]
    pub(crate) fn get_cached_assist_bus_handle(
        &self,
        current_account_id: Option<&str>,
        assist_session_id: Uuid,
        target_device_id: &str,
        now: DateTime<Utc>,
    ) -> Option<(Arc<AuthorizedBusHandle>, Uuid, SessionPermission)> {
        let scope = normalize_assist_account_id(current_account_id);
        let _ = self.sync_account_identity(scope.as_deref());
        let (result, displaced) = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let mut removed = Vec::new();
            guard.assist_bus_handles.retain(|_, list| {
                let mut kept = Vec::with_capacity(list.len());
                for entry in list.drain(..) {
                    if entry.account_id != scope {
                        removed.push(entry);
                    } else {
                        kept.push(entry);
                    }
                }
                *list = kept;
                !list.is_empty()
            });
            let found = guard.assist_bus_handles.get(&assist_session_id).and_then(|list| {
                list.iter()
                    .find(|v| {
                        v.account_id == scope
                            && v.target_device_id == target_device_id
                            && v.expires_at > now
                    })
                    .map(|v| (Arc::clone(&v.bus), v.bus_session_id, v.effective_permissions))
            });
            (found, removed)
        };
        drop(displaced);
        result
    }

    /// Removes and drops ONLY one broken/closed `bus_session_id` handle from the reusable cache
    /// `assist_bus_handles` under `assist_session_id` without disturbing healthy sibling cached
    /// handles AND intentionally preserving `tracked_child_bus_sessions` so the authorized child
    /// session remains tracked for later expiry, parent revocation, or logout (C12 + N06 + N15).
    pub(crate) fn remove_single_cached_bus_handle(
        &self,
        assist_session_id: Uuid,
        bus_session_id: Uuid,
    ) {
        let removed = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let mut dropped = Vec::new();
            let mut remove_key = false;
            if let Some(list) = guard.assist_bus_handles.get_mut(&assist_session_id) {
                let mut kept = Vec::with_capacity(list.len());
                for entry in list.drain(..) {
                    if entry.bus_session_id == bus_session_id {
                        dropped.push(entry);
                    } else {
                        kept.push(entry);
                    }
                }
                *list = kept;
                remove_key = list.is_empty();
            }
            if remove_key {
                guard.assist_bus_handles.remove(&assist_session_id);
            }
            dropped
        };
        drop(removed);
    }

    /// Removes and drops ALL cached assist bus handles AND lifecycle-tracked child bus sessions
    /// associated with `session_id` (N06 + N15):
    /// - If `session_id` is a parent `assist_session_id` key (in either `assist_bus_handles` OR
    ///   `tracked_child_bus_sessions`), removes EVERY child entry and returns EVERY distinct
    ///   secondary `bus_session_id` (including children evicted from the 16-slot handle cache!).
    /// - If `session_id` matches ONLY a child `bus_session_id` inside some parent, removes ONLY
    ///   that specific child from BOTH collections without disturbing sibling children or the
    ///   parent assist (N11).
    pub(crate) fn remove_all_cached_assist_bus_handles(&self, session_id: Uuid) -> Vec<Uuid> {
        let (removed, extra_sids) = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let parent_handles = guard.assist_bus_handles.remove(&session_id);
            let parent_tracked = guard.tracked_child_bus_sessions.remove(&session_id);
            if parent_handles.is_some() || parent_tracked.is_some() {
                guard.consumed_original_assist_tokens.remove(&session_id);
                let mut extras = Vec::new();
                let mut push_sec = |cid: Uuid| {
                    if cid != session_id && !cid.is_nil() && !extras.contains(&cid) {
                        extras.push(cid);
                    }
                };
                let mut dropped = Vec::new();
                if let Some(list) = parent_handles {
                    for entry in list {
                        push_sec(entry.bus_session_id);
                        dropped.push(entry);
                    }
                }
                if let Some(tracked) = parent_tracked {
                    for cid in tracked.into_keys() {
                        push_sec(cid);
                    }
                }
                (dropped, extras)
            } else {
                let mut dropped = Vec::new();
                guard.assist_bus_handles.retain(|_, list| {
                    let mut kept = Vec::with_capacity(list.len());
                    for entry in list.drain(..) {
                        if entry.bus_session_id == session_id {
                            dropped.push(entry);
                        } else {
                            kept.push(entry);
                        }
                    }
                    *list = kept;
                    !list.is_empty()
                });
                guard.tracked_child_bus_sessions.retain(|_, children| {
                    children.remove(&session_id);
                    !children.is_empty()
                });
                (dropped, Vec::new())
            }
        };
        drop(removed);
        extra_sids
    }

    /// Backward-compatible wrapper removing all cached assist bus handles for `session_id`.
    #[allow(dead_code)]
    pub(crate) fn remove_cached_assist_bus_handle(&self, session_id: Uuid) {
        let _ = self.remove_all_cached_assist_bus_handles(session_id);
    }

    #[cfg(test)]
    pub(crate) fn cached_assist_bus_handle_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .assist_bus_handles
            .values()
            .map(Vec::len)
            .sum()
    }

    #[cfg(test)]
    pub(crate) fn tracked_child_bus_session_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .tracked_child_bus_sessions
            .values()
            .map(HashMap::len)
            .sum()
    }

    #[cfg(test)]
    pub(crate) fn tracked_child_bus_sessions_for(&self, assist_session_id: Uuid) -> Vec<Uuid> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .tracked_child_bus_sessions
            .get(&assist_session_id)
            .map(|m| m.keys().copied().collect())
            .unwrap_or_default()
    }

    #[cfg(test)]
    pub(crate) async fn test_seed_cached_assist_bus_handle(
        &self,
        account_id: Option<&str>,
        assist_session_id: Uuid,
        bus_session_id: Uuid,
        target_device_id: &str,
        effective_permissions: SessionPermission,
        expires_at: DateTime<Utc>,
    ) -> Arc<std::sync::atomic::AtomicBool> {
        use std::sync::atomic::{AtomicBool, Ordering};
        use linkpulse_core::foundation::{
            BusServer, BusServerConfig, BusTlsClientConfig, BusTlsServerConfig, BusinessRegistry,
            DeviceIdentityRef,
        };
        use linkpulse_core::transport::{PreparedRoute, RouteKind, RouteLease};
        use linkpulse_proto::{CandidateType, ConnectionCandidate};
        use linkpulse_stream::ClientIdentity;

        #[derive(Debug)]
        struct DropFlagLease(Arc<AtomicBool>);
        impl RouteLease for DropFlagLease {
            fn label(&self) -> &'static str {
                "test-drop-flag-lease"
            }
        }
        impl Drop for DropFlagLease {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let make_id = |dev_id: &str| {
            let id = ClientIdentity::generate_ephemeral().expect("gen ephemeral identity");
            let spki = id.spki_sha256().expect("spki");
            DeviceIdentityRef {
                device_id: dev_id.to_string(),
                spki_sha256: spki,
                cert_pem: Some(id.cert_pem().to_string()),
                key_pem: Some(id.key_pem().to_string()),
            }
        };
        let server_id = make_id("test-srv");
        let client_id = make_id("test-cli");
        let server = BusServer::new(
            BusServerConfig {
                bind_addr: "127.0.0.1:0".parse().unwrap(),
                tls: BusTlsServerConfig {
                    identity: server_id.clone(),
                    require_client_auth: true,
                },
            },
            Arc::new(BusinessRegistry::new()),
        )
        .start()
        .await
        .expect("start test bus server");
        let addr = server.local_addr();

        let client = BusClient::connect_addr(
            addr,
            &BusTlsClientConfig {
                identity: client_id,
                expected_server_spki_sha256: Some(server_id.spki_sha256),
            },
        )
        .await
        .expect("connect test bus client");
        let control = client
            .open_stream(BusStreamKind::Control)
            .await
            .expect("open control stream");
        let dropped = Arc::new(AtomicBool::new(false));
        let prepared = PreparedRoute {
            dial_host: "127.0.0.1".to_string(),
            stream_http_port: 48189,
            stream_https_port: 48184,
            lan_ctrl_port: addr.port(),
            kind: RouteKind::Relay,
            is_remote: true,
            mtu_packet_size: 1024,
            candidate: ConnectionCandidate {
                candidate_type: CandidateType::Relay,
                addr: addr.to_string(),
                priority: 10,
            },
            transport_name: "test-relay",
            lease: Box::new(DropFlagLease(Arc::clone(&dropped))),
        };
        let _keep_server = server;
        self.cache_assist_bus_handle(
            account_id,
            assist_session_id,
            bus_session_id,
            target_device_id.to_string(),
            effective_permissions,
            expires_at,
            Arc::new(AuthorizedBusHandle {
                client,
                _control: control,
                _prepared_route: prepared,
            }),
        );
        dropped
    }

    /// Marks a remote-issued assist ticket as `pending_remote_revoke` after Control Server
    /// revocation failed so the background reaper keeps retrying until acknowledged (N02 + C13).
    pub(crate) fn mark_pending_remote_revoke(
        &self,
        assist_id: Uuid,
        reason: impl Into<String>,
        expires_at: Option<DateTime<Utc>>,
        error: impl Into<String>,
    ) {
        let now = Utc::now();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let entry = guard
            .pending_remote_revocations
            .entry(assist_id)
            .or_insert_with(|| PendingRemoteRevokeEntry {
                assist_id,
                reason: reason.into(),
                expires_at,
                last_error: String::new(),
                attempts: 0,
                queued_at: now,
            });
        entry.attempts = entry.attempts.saturating_add(1);
        entry.last_error = error.into();
        if entry.expires_at.is_none() {
            entry.expires_at = expires_at;
        }
    }

    pub(crate) fn clear_pending_remote_revoke(&self, assist_id: Uuid) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pending_remote_revocations
            .remove(&assist_id);
    }

    #[allow(dead_code)]
    pub(crate) fn is_pending_remote_revoke(&self, assist_id: Uuid) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pending_remote_revocations
            .contains_key(&assist_id)
    }

    pub(crate) fn pending_remote_revocations(&self, now: DateTime<Utc>) -> Vec<PendingRemoteRevokeEntry> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        // Retain entries until acknowledged OR safely past server ticket expiration (+5m skew buffer).
        guard.pending_remote_revocations.retain(|_, entry| {
            entry
                .expires_at
                .is_none_or(|exp| now < exp + ChronoDuration::minutes(5))
        });
        guard.pending_remote_revocations.values().cloned().collect()
    }

    /// Returns verified currently active hosted assist sessions (strictly from `live_hosted_sessions`,
    /// NEVER reading unredeemed local assist tickets!) (C13 + I18).
    pub(crate) fn active_hosted_sessions(&self, now: DateTime<Utc>) -> Vec<ActiveHostedAssistSession> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .live_hosted_sessions
            .values()
            .filter(|s| !s.session_id.is_nil() && s.expires_at > now)
            .cloned()
            .collect()
    }

    /// Reaps expired verified hosted sessions, host-issued tickets, controller-side redeemed grants,
    /// and expired cached bus handles (C13 + N06 + N07 + N11).
    ///
    /// Security invariant (N11): When a shorter-lived child secondary tool bus handle (`S_child`,
    /// `bus_session_id != assist_session_id`) expires while its parent assist `S_parent` is STILL
    /// active, emit ONLY `session_id: None, secondary_bus_session_ids: vec![S_child]` — NEVER
    /// emitting `session_id: Some(S_parent)` so parent assist media & grants remain intact!
    pub(crate) fn reap_expired(&self, now: DateTime<Utc>) -> Vec<ExpiredAssistSession> {
        let (expired, displaced_handles) = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let mut expired = Vec::new();
            let mut displaced = Vec::new();
            let mut expired_parent_sids = HashSet::new();

            guard.live_hosted_sessions.retain(|_, sess| {
                if sess.expires_at <= now {
                    expired_parent_sids.insert(sess.session_id);
                    expired.push(ExpiredAssistSession {
                        assist_id: sess.assist_id,
                        session_id: Some(sess.session_id),
                        secondary_bus_session_id: None,
                        secondary_bus_session_ids: Vec::new(),
                        target_device_id: Some(sess.target_device_id.clone()),
                        controller_device_id: Some(sess.controller_device_id.clone()),
                        controller_spki_sha256: Some(sess.controller_spki_sha256.clone()),
                        media_allowed: sess.allowed_permissions.view,
                        is_hosted_session: true,
                    });
                    return false;
                }
                true
            });

            guard.tickets.retain(|_, entry| {
                if entry.revoked {
                    return false;
                }
                if entry.ticket.expires_at <= now {
                    if let Some(rsid) = entry.redeemed_session_id {
                        expired_parent_sids.insert(rsid);
                    }
                    if !expired.iter().any(|e| e.assist_id == entry.ticket.assist_id) {
                        expired.push(ExpiredAssistSession {
                            assist_id: entry.ticket.assist_id,
                            session_id: entry.redeemed_session_id,
                            secondary_bus_session_id: None,
                            secondary_bus_session_ids: Vec::new(),
                            target_device_id: Some(entry.ticket.device_id.clone()),
                            controller_device_id: entry.redeemed_by_device_id.clone(),
                            controller_spki_sha256: entry.redeemed_by_spki.clone(),
                            media_allowed: entry.redeemed && entry.ticket.allowed_permissions.view,
                            is_hosted_session: entry.redeemed,
                        });
                    }
                    return false;
                }
                true
            });

            guard.redeemed_grants_by_target.retain(|_, entry| {
                let resp = &entry.response;
                if resp.grant.revoked || resp.grant.expires_at <= now {
                    expired_parent_sids.insert(resp.grant.session_id);
                    if !expired.iter().any(|e| e.assist_id == resp.assist_id) {
                        expired.push(ExpiredAssistSession {
                            assist_id: resp.assist_id,
                            session_id: Some(resp.grant.session_id),
                            secondary_bus_session_id: None,
                            secondary_bus_session_ids: Vec::new(),
                            target_device_id: Some(resp.target_device_id.clone()),
                            controller_device_id: None,
                            controller_spki_sha256: resp.grant.controller_spki_sha256.clone(),
                            media_allowed: resp.grant.allowed_permissions.view,
                            is_hosted_session: false,
                        });
                    }
                    return false;
                }
                true
            });

            // Collect currently live parent assist session IDs BEFORE sweeping `assist_bus_handles`.
            let mut live_parent_sids = HashSet::new();
            for &sid in guard.live_hosted_sessions.keys() {
                live_parent_sids.insert(sid);
            }
            for entry in guard.redeemed_grants_by_target.values() {
                if !entry.response.grant.revoked && entry.response.grant.expires_at > now {
                    live_parent_sids.insert(entry.response.grant.session_id);
                }
            }
            for entry in guard.tickets.values() {
                if !entry.revoked && entry.ticket.expires_at > now {
                    if let Some(sid) = entry.redeemed_session_id {
                        live_parent_sids.insert(sid);
                    }
                }
            }

            // Collect ALL parent keys across BOTH `assist_bus_handles` AND
            // `tracked_child_bus_sessions` so evicted children are ALWAYS reaped (N06 + N15)!
            let mut all_bus_keys: Vec<Uuid> = guard.assist_bus_handles.keys().copied().collect();
            for &k in guard.tracked_child_bus_sessions.keys() {
                if !all_bus_keys.contains(&k) {
                    all_bus_keys.push(k);
                }
            }
            for assist_sid in all_bus_keys {
                if expired_parent_sids.contains(&assist_sid) {
                    // Parent assist expired -> drain ALL child bus handles AND tracked child
                    // sessions under this assist (N06 + N15).
                    guard.consumed_original_assist_tokens.remove(&assist_sid);
                    let mut sec_sids = Vec::new();
                    let mut push_sec = |cid: Uuid| {
                        if cid != assist_sid && !cid.is_nil() && !sec_sids.contains(&cid) {
                            sec_sids.push(cid);
                        }
                    };
                    if let Some(list) = guard.assist_bus_handles.remove(&assist_sid) {
                        for h in list {
                            push_sec(h.bus_session_id);
                            displaced.push(h);
                        }
                    }
                    if let Some(tracked) = guard.tracked_child_bus_sessions.remove(&assist_sid) {
                        for cid in tracked.into_keys() {
                            push_sec(cid);
                        }
                    }
                    if let Some(existing) =
                        expired.iter_mut().find(|e| e.session_id == Some(assist_sid))
                    {
                        for sec in sec_sids {
                            if !existing.secondary_bus_session_ids.contains(&sec) {
                                existing.secondary_bus_session_ids.push(sec);
                            }
                        }
                        if existing.secondary_bus_session_id.is_none() {
                            existing.secondary_bus_session_id =
                                existing.secondary_bus_session_ids.first().copied();
                        }
                    }
                    continue;
                }

                let parent_still_live = live_parent_sids.contains(&assist_sid);
                let mut expired_entries = Vec::new();
                let mut remove_handle_key = false;
                if let Some(list) = guard.assist_bus_handles.get_mut(&assist_sid) {
                    let mut kept = Vec::with_capacity(list.len());
                    for entry in list.drain(..) {
                        if entry.expires_at <= now {
                            expired_entries.push(entry);
                        } else {
                            kept.push(entry);
                        }
                    }
                    *list = kept;
                    remove_handle_key = list.is_empty();
                }
                if remove_handle_key {
                    guard.assist_bus_handles.remove(&assist_sid);
                }

                let mut expired_tracked: Vec<(Uuid, TrackedChildBusSession)> = Vec::new();
                let mut remove_tracked_key = false;
                if let Some(children) = guard.tracked_child_bus_sessions.get_mut(&assist_sid) {
                    let expired_ids: Vec<Uuid> = children
                        .iter()
                        .filter(|(&cid, t)| {
                            t.expires_at <= now
                                || expired_entries.iter().any(|h| h.bus_session_id == cid)
                        })
                        .map(|(&cid, _)| cid)
                        .collect();
                    for cid in expired_ids {
                        if let Some(info) = children.remove(&cid) {
                            expired_tracked.push((cid, info));
                        }
                    }
                    remove_tracked_key = children.is_empty();
                }
                if remove_tracked_key {
                    guard.tracked_child_bus_sessions.remove(&assist_sid);
                }

                if !parent_still_live
                    && !guard.assist_bus_handles.contains_key(&assist_sid)
                    && !guard.tracked_child_bus_sessions.contains_key(&assist_sid)
                {
                    guard.consumed_original_assist_tokens.remove(&assist_sid);
                }

                // Deduplicate expired child bus_session_ids across BOTH collections while
                // preserving N11 child-only teardown when parent is still live!
                let mut emitted_child_sids = HashSet::new();
                for h in expired_entries {
                    let cid = h.bus_session_id;
                    let tracked_spki = expired_tracked
                        .iter()
                        .find(|(tid, _)| *tid == cid)
                        .and_then(|(_, t)| t.controller_spki_sha256.clone());
                    if emitted_child_sids.insert(cid) {
                        if cid != assist_sid || parent_still_live {
                            // N11: Child secondary tool session (or handle expiring earlier than
                            // its live parent assist) MUST emit `session_id: None` and ONLY its
                            // own `bus_session_id` in `secondary_bus_session_ids`!
                            expired.push(ExpiredAssistSession {
                                assist_id: Uuid::nil(),
                                session_id: None,
                                secondary_bus_session_id: Some(cid),
                                secondary_bus_session_ids: vec![cid],
                                target_device_id: Some(h.target_device_id.clone()),
                                controller_device_id: None,
                                controller_spki_sha256: tracked_spki,
                                media_allowed: false,
                                is_hosted_session: false,
                            });
                        } else {
                            expired.push(ExpiredAssistSession {
                                assist_id: Uuid::nil(),
                                session_id: Some(assist_sid),
                                secondary_bus_session_id: None,
                                secondary_bus_session_ids: Vec::new(),
                                target_device_id: Some(h.target_device_id.clone()),
                                controller_device_id: None,
                                controller_spki_sha256: tracked_spki,
                                media_allowed: false,
                                is_hosted_session: false,
                            });
                        }
                    }
                    displaced.push(h);
                }
                for (cid, tracked) in expired_tracked {
                    if !emitted_child_sids.insert(cid) {
                        continue;
                    }
                    if cid != assist_sid || parent_still_live {
                        // N06 + N11 + N15: Evicted child tracked solely in
                        // `tracked_child_bus_sessions` emits child-only teardown!
                        expired.push(ExpiredAssistSession {
                            assist_id: Uuid::nil(),
                            session_id: None,
                            secondary_bus_session_id: Some(cid),
                            secondary_bus_session_ids: vec![cid],
                            target_device_id: Some(tracked.target_device_id),
                            controller_device_id: None,
                            controller_spki_sha256: tracked.controller_spki_sha256,
                            media_allowed: false,
                            is_hosted_session: false,
                        });
                    } else {
                        expired.push(ExpiredAssistSession {
                            assist_id: Uuid::nil(),
                            session_id: Some(assist_sid),
                            secondary_bus_session_id: None,
                            secondary_bus_session_ids: Vec::new(),
                            target_device_id: Some(tracked.target_device_id),
                            controller_device_id: None,
                            controller_spki_sha256: tracked.controller_spki_sha256,
                            media_allowed: false,
                            is_hosted_session: false,
                        });
                    }
                }
            }

            for parent_sid in expired_parent_sids {
                guard.consumed_original_assist_tokens.remove(&parent_sid);
            }

            (expired, displaced)
        };
        drop(displaced_handles);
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
                redeemed_by_device_id: None,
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

        let ctrl_dev = request.controller_device_id.trim().to_string();
        let effective_perms = entry.ticket.allowed_permissions;
        let ticket_expires_at = entry.ticket.expires_at;
        entry.redeemed = true;
        entry.redeemed_session_id = Some(session_id);
        entry.redeemed_by_device_id = Some(ctrl_dev.clone());
        entry.redeemed_by_spki = Some(norm_controller_spki.clone());
        guard.live_hosted_sessions.insert(
            session_id,
            ActiveHostedAssistSession {
                assist_id,
                session_id,
                target_device_id: local_device_id.to_string(),
                controller_device_id: ctrl_dev,
                controller_spki_sha256: norm_controller_spki.clone(),
                allowed_permissions: effective_perms,
                expires_at: ticket_expires_at,
                // Offline local redemption still requires a verified TrustStore mapping for
                // send-float authorization (I18: zero unverified candidate-ID fallback).
                source: HostedSendFloatSessionSource::LiveAuthorizedBus,
            },
        );
        guard.failed_attempts.remove(&norm_controller_spki);

        Ok(AssistRedeemResponse {
            assist_id,
            target_device_id: local_device_id.to_string(),
            target_spki_sha256: local_spki_sha256,
            grant,
        })
    }

    /// Revokes ONLY the specified assist ticket / redeemed grant / hosted session and returns its
    /// targeted session info including EVERY child secondary `bus_session_id` (I16 + C13 + N06 + N07).
    pub(crate) fn revoke_ticket(&self, assist_id: Uuid) -> Result<RevokedAssistTicketInfo, String> {
        let (result, displaced_handles) = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let local_removed = guard.tickets.remove(&assist_id);
            let hosted_key = guard
                .live_hosted_sessions
                .iter()
                .find(|(_, s)| s.assist_id == assist_id)
                .map(|(k, _)| *k);
            let hosted_removed = hosted_key.and_then(|k| guard.live_hosted_sessions.remove(&k));
            let redeemed_key = guard
                .redeemed_grants_by_target
                .iter()
                .find(|(_, entry)| entry.response.assist_id == assist_id)
                .map(|(k, _)| k.clone());
            let redeemed_removed = redeemed_key
                .and_then(|k| guard.redeemed_grants_by_target.remove(&k))
                .map(|entry| entry.response);

            let drain_bus_for = |guard: &mut AssistInner, sid_opt: Option<Uuid>| -> (Vec<Uuid>, Vec<CachedAssistBusSession>) {
                let Some(sid) = sid_opt else {
                    return (Vec::new(), Vec::new());
                };
                guard.consumed_original_assist_tokens.remove(&sid);
                let mut sec = Vec::new();
                let mut push_sec = |cid: Uuid| {
                    if cid != sid && !cid.is_nil() && !sec.contains(&cid) {
                        sec.push(cid);
                    }
                };
                let list = guard.assist_bus_handles.remove(&sid).unwrap_or_default();
                for h in &list {
                    push_sec(h.bus_session_id);
                }
                if let Some(tracked) = guard.tracked_child_bus_sessions.remove(&sid) {
                    for cid in tracked.into_keys() {
                        push_sec(cid);
                    }
                }
                (sec, list)
            };

            match (local_removed, hosted_removed, redeemed_removed) {
                (Some(mut entry), hosted_opt, redeemed_opt) => {
                    entry.revoked = true;
                    let session_id = hosted_opt
                        .as_ref()
                        .map(|h| h.session_id)
                        .or(entry.redeemed_session_id)
                        .or_else(|| redeemed_opt.as_ref().map(|r| r.grant.session_id));
                    let (secondary_bus_session_ids, removed_bus) =
                        drain_bus_for(&mut guard, session_id);
                    let target_device_id = redeemed_opt
                        .as_ref()
                        .map(|r| r.target_device_id.clone())
                        .or_else(|| hosted_opt.as_ref().map(|h| h.target_device_id.clone()))
                        .or_else(|| Some(entry.ticket.device_id));
                    let controller_device_id = hosted_opt
                        .as_ref()
                        .map(|h| h.controller_device_id.clone())
                        .or(entry.redeemed_by_device_id);
                    let controller_spki_sha256 = hosted_opt
                        .as_ref()
                        .map(|h| h.controller_spki_sha256.clone())
                        .or(entry.redeemed_by_spki)
                        .or_else(|| {
                            redeemed_opt
                                .as_ref()
                                .and_then(|r| r.grant.controller_spki_sha256.clone())
                        });
                    let is_hosted_session = hosted_opt.is_some() || entry.redeemed;
                    let media_allowed = hosted_opt
                        .as_ref()
                        .map(|h| h.allowed_permissions.view)
                        .unwrap_or(entry.redeemed && entry.ticket.allowed_permissions.view);
                    let expires_at = Some(
                        hosted_opt
                            .as_ref()
                            .map(|h| h.expires_at)
                            .or_else(|| redeemed_opt.as_ref().map(|r| r.grant.expires_at))
                            .unwrap_or(entry.ticket.expires_at),
                    );
                    (
                        Ok(RevokedAssistTicketInfo {
                            assist_id,
                            issued_remotely: entry.issued_remotely,
                            session_id,
                            secondary_bus_session_ids,
                            target_device_id,
                            controller_device_id,
                            controller_spki_sha256,
                            expires_at,
                            media_allowed,
                            is_hosted_session,
                        }),
                        removed_bus,
                    )
                }
                (None, Some(hosted), redeemed_opt) => {
                    let (secondary_bus_session_ids, removed_bus) =
                        drain_bus_for(&mut guard, Some(hosted.session_id));
                    let target_device_id = redeemed_opt
                        .as_ref()
                        .map(|r| r.target_device_id.clone())
                        .or_else(|| Some(hosted.target_device_id));
                    (
                        Ok(RevokedAssistTicketInfo {
                            assist_id,
                            issued_remotely: true,
                            session_id: Some(hosted.session_id),
                            secondary_bus_session_ids,
                            target_device_id,
                            controller_device_id: Some(hosted.controller_device_id),
                            controller_spki_sha256: Some(hosted.controller_spki_sha256),
                            expires_at: Some(hosted.expires_at),
                            media_allowed: hosted.allowed_permissions.view,
                            is_hosted_session: true,
                        }),
                        removed_bus,
                    )
                }
                (None, None, Some(resp)) => {
                    let (secondary_bus_session_ids, removed_bus) =
                        drain_bus_for(&mut guard, Some(resp.grant.session_id));
                    (
                        Ok(RevokedAssistTicketInfo {
                            assist_id,
                            issued_remotely: true,
                            session_id: Some(resp.grant.session_id),
                            secondary_bus_session_ids,
                            target_device_id: Some(resp.target_device_id),
                            controller_device_id: None,
                            controller_spki_sha256: resp.grant.controller_spki_sha256,
                            expires_at: Some(resp.grant.expires_at),
                            media_allowed: resp.grant.allowed_permissions.view,
                            is_hosted_session: false,
                        }),
                        removed_bus,
                    )
                }
                (None, None, None) => {
                    if let Some(pending) = guard.pending_remote_revocations.get(&assist_id).cloned()
                    {
                        (
                            Ok(RevokedAssistTicketInfo {
                                assist_id,
                                issued_remotely: true,
                                session_id: None,
                                secondary_bus_session_ids: Vec::new(),
                                target_device_id: None,
                                controller_device_id: None,
                                controller_spki_sha256: None,
                                expires_at: pending.expires_at,
                                media_allowed: false,
                                is_hosted_session: false,
                            }),
                            Vec::new(),
                        )
                    } else {
                        (
                            Err(format!(
                                "未找到远程协助票据 {assist_id}（可能已过期或已撤销）"
                            )),
                            Vec::new(),
                        )
                    }
                }
            }
        };
        drop(displaced_handles);
        result
    }

    /// Backward-compatible wrapper removing any ticket, hosted session, or redeemed grant
    /// associated with `session_id` or `assist_id`, returning its controller SPKI if known.
    #[allow(dead_code)]
    pub(crate) fn remove_by_session_or_assist(
        &self,
        session_id: Uuid,
        assist_id: Option<Uuid>,
    ) -> Option<String> {
        self.remove_by_session_or_assist_detailed(session_id, assist_id)
            .controller_spki_sha256
    }

    /// Removes any ticket, hosted session, or redeemed grant associated with a server-pushed
    /// `session_id` or `assist_id`, returning targeted teardown metadata including EVERY child
    /// secondary `bus_session_id` (C13 + N06 + N07 + N11).
    fn remove_by_session_or_assist_detailed(
        &self,
        session_id: Uuid,
        assist_id: Option<Uuid>,
    ) -> RemovedSessionTeardownInfo {
        let (info, displaced_handles) = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let mut displaced = Vec::new();
            let mut secondary_bus_session_ids = Vec::new();

            let parent_handles = guard.assist_bus_handles.remove(&session_id);
            let parent_tracked = guard.tracked_child_bus_sessions.remove(&session_id);
            if parent_handles.is_some() || parent_tracked.is_some() {
                guard.consumed_original_assist_tokens.remove(&session_id);
                if let Some(list) = parent_handles {
                    for h in list {
                        if h.bus_session_id != session_id
                            && !h.bus_session_id.is_nil()
                            && !secondary_bus_session_ids.contains(&h.bus_session_id)
                        {
                            secondary_bus_session_ids.push(h.bus_session_id);
                        }
                        displaced.push(h);
                    }
                }
                if let Some(tracked) = parent_tracked {
                    for cid in tracked.into_keys() {
                        if cid != session_id
                            && !cid.is_nil()
                            && !secondary_bus_session_ids.contains(&cid)
                        {
                            secondary_bus_session_ids.push(cid);
                        }
                    }
                }
            } else {
                // If `session_id` matches ONLY a child secondary `bus_session_id`, remove ONLY
                // that child entry from BOTH collections without tearing down the parent assist
                // or sibling handles (N11 + N15).
                guard.assist_bus_handles.retain(|_, list| {
                    let mut kept = Vec::with_capacity(list.len());
                    for entry in list.drain(..) {
                        if entry.bus_session_id == session_id {
                            displaced.push(entry);
                        } else {
                            kept.push(entry);
                        }
                    }
                    *list = kept;
                    !list.is_empty()
                });
                guard.tracked_child_bus_sessions.retain(|_, children| {
                    children.remove(&session_id);
                    !children.is_empty()
                });
            }
            if let Some(aid) = assist_id {
                guard.pending_remote_revocations.remove(&aid);
            }

            let mut controller_device_id = None;
            let mut controller_spki_sha256 = None;
            let mut media_allowed = false;
            let mut is_hosted_session = false;
            let mut matched_parent_sids = Vec::new();

            guard.live_hosted_sessions.retain(|sid, sess| {
                let matches = *sid == session_id
                    || assist_id.is_some_and(|wanted| sess.assist_id == wanted);
                if matches {
                    is_hosted_session = true;
                    media_allowed |= sess.allowed_permissions.view;
                    matched_parent_sids.push(*sid);
                    if controller_device_id.is_none() {
                        controller_device_id = Some(sess.controller_device_id.clone());
                    }
                    if controller_spki_sha256.is_none() {
                        controller_spki_sha256 = Some(sess.controller_spki_sha256.clone());
                    }
                }
                !matches
            });

            guard.tickets.retain(|aid, entry| {
                let matches = entry.redeemed_session_id == Some(session_id)
                    || assist_id.is_some_and(|wanted| *aid == wanted);
                if matches {
                    if let Some(rsid) = entry.redeemed_session_id {
                        matched_parent_sids.push(rsid);
                    }
                    if entry.redeemed {
                        is_hosted_session = true;
                        media_allowed |= entry.ticket.allowed_permissions.view;
                    }
                    if controller_device_id.is_none() {
                        controller_device_id = entry.redeemed_by_device_id.clone();
                    }
                    if controller_spki_sha256.is_none() {
                        controller_spki_sha256 = entry.redeemed_by_spki.clone();
                    }
                }
                !matches
            });

            guard.redeemed_grants_by_target.retain(|_, entry| {
                let resp = &entry.response;
                let matches = resp.grant.session_id == session_id
                    || assist_id.is_some_and(|wanted| resp.assist_id == wanted);
                if matches {
                    matched_parent_sids.push(resp.grant.session_id);
                    if controller_spki_sha256.is_none() {
                        controller_spki_sha256 = resp.grant.controller_spki_sha256.clone();
                    }
                }
                !matches
            });

            // Also drain any child handles AND tracked child sessions keyed by a parent session
            // matched via `assist_id` (N06 + N15).
            for psid in matched_parent_sids {
                guard.consumed_original_assist_tokens.remove(&psid);
                if let Some(list) = guard.assist_bus_handles.remove(&psid) {
                    for h in list {
                        if h.bus_session_id != session_id
                            && !h.bus_session_id.is_nil()
                            && !secondary_bus_session_ids.contains(&h.bus_session_id)
                        {
                            secondary_bus_session_ids.push(h.bus_session_id);
                        }
                        displaced.push(h);
                    }
                }
                if let Some(tracked) = guard.tracked_child_bus_sessions.remove(&psid) {
                    for cid in tracked.into_keys() {
                        if cid != session_id
                            && !cid.is_nil()
                            && !secondary_bus_session_ids.contains(&cid)
                        {
                            secondary_bus_session_ids.push(cid);
                        }
                    }
                }
            }

            (
                RemovedSessionTeardownInfo {
                    controller_device_id,
                    controller_spki_sha256,
                    secondary_bus_session_ids,
                    media_allowed,
                    is_hosted_session,
                },
                displaced,
            )
        };
        drop(displaced_handles);
        info
    }

    /// Revokes all active assist tickets & hosted sessions (e.g., when user disables `allow_assist`),
    /// returning targeted per-session records (including EVERY child secondary `bus_session_id`)
    /// so callers NEVER wipe persistent controller trust (I16 + N06).
    pub(crate) fn revoke_all(&self) -> Vec<RevokedAssistTicketInfo> {
        let (out, displaced) = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let mut displaced = Vec::new();
            let drained_hosted: Vec<ActiveHostedAssistSession> =
                guard.live_hosted_sessions.drain().map(|(_, s)| s).collect();
            let drained_tickets: Vec<LocalAssistTicketEntry> =
                guard.tickets.drain().map(|(_, entry)| entry).collect();
            let mut out = Vec::with_capacity(drained_tickets.len() + drained_hosted.len());
            let mut seen_assist_ids = HashSet::new();

            let drain_bus_list = |guard: &mut AssistInner, sid: Uuid, displaced: &mut Vec<CachedAssistBusSession>| -> Vec<Uuid> {
                guard.consumed_original_assist_tokens.remove(&sid);
                let mut sec = Vec::new();
                let mut push_sec = |cid: Uuid| {
                    if cid != sid && !cid.is_nil() && !sec.contains(&cid) {
                        sec.push(cid);
                    }
                };
                if let Some(list) = guard.assist_bus_handles.remove(&sid) {
                    for h in list {
                        push_sec(h.bus_session_id);
                        displaced.push(h);
                    }
                }
                if let Some(tracked) = guard.tracked_child_bus_sessions.remove(&sid) {
                    for cid in tracked.into_keys() {
                        push_sec(cid);
                    }
                }
                sec
            };

            for hosted in drained_hosted {
                seen_assist_ids.insert(hosted.assist_id);
                let secondary_bus_session_ids =
                    drain_bus_list(&mut guard, hosted.session_id, &mut displaced);
                let issued_remotely = drained_tickets
                    .iter()
                    .find(|t| t.ticket.assist_id == hosted.assist_id)
                    .map(|t| t.issued_remotely)
                    .unwrap_or(true);
                out.push(RevokedAssistTicketInfo {
                    assist_id: hosted.assist_id,
                    issued_remotely,
                    session_id: Some(hosted.session_id),
                    secondary_bus_session_ids,
                    target_device_id: Some(hosted.target_device_id),
                    controller_device_id: Some(hosted.controller_device_id),
                    controller_spki_sha256: Some(hosted.controller_spki_sha256),
                    expires_at: Some(hosted.expires_at),
                    media_allowed: hosted.allowed_permissions.view,
                    is_hosted_session: true,
                });
            }

            for entry in drained_tickets {
                if !seen_assist_ids.insert(entry.ticket.assist_id) {
                    continue;
                }
                let secondary_bus_session_ids = entry
                    .redeemed_session_id
                    .map(|sid| drain_bus_list(&mut guard, sid, &mut displaced))
                    .unwrap_or_default();
                out.push(RevokedAssistTicketInfo {
                    assist_id: entry.ticket.assist_id,
                    issued_remotely: entry.issued_remotely,
                    session_id: entry.redeemed_session_id,
                    secondary_bus_session_ids,
                    target_device_id: Some(entry.ticket.device_id),
                    controller_device_id: entry.redeemed_by_device_id,
                    controller_spki_sha256: entry.redeemed_by_spki,
                    expires_at: Some(entry.ticket.expires_at),
                    media_allowed: entry.redeemed && entry.ticket.allowed_permissions.view,
                    is_hosted_session: entry.redeemed,
                });
            }
            (out, displaced)
        };
        drop(displaced);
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
    engine: Option<Weak<LinkPulseEngine>>,
    host_control: Option<Arc<dyn HostControlContract>>,
    trust_store: Option<Arc<TrustStore>>,
    hosted_media_sessions: Option<Arc<Mutex<HashMap<Uuid, crate::HostedMediaSessionRecord>>>>,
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

/// Immediately clears account-bound cached assist bus handles & redeemed grants on BOTH
/// `DesktopAssistManager` and `LiveStreamingController` whenever the active account changes or
/// logs out, closing any open tool streams bound to evicted assist bus sessions (N06).
async fn sync_account_identity_across_runtime(
    shared: &AssistReaperShared,
    current_account_id: Option<&str>,
) -> usize {
    let (authority_opt, streaming_opt) = {
        let guard = shared.bindings.read().unwrap_or_else(|e| e.into_inner());
        match guard.as_ref() {
            Some(b) => (Some(Arc::clone(&b.authority)), b.streaming.upgrade()),
            None => (None, None),
        }
    };
    if let Some(streaming) = streaming_opt {
        streaming.sync_account_identity(current_account_id);
    }
    let evicted_sids = shared.assist.sync_account_identity(current_account_id);
    let reason = "账号已退出或切换，已切断原账号远程协助会话";
    let mut seen = HashSet::new();
    for sid in &evicted_sids {
        if !sid.is_nil() && seen.insert(*sid) {
            shared.terminals.close_sessions_for_bus_session(*sid).await;
            shared.port_forwards.shutdown_for_bus_session(*sid).await;
            shared.clipboard.close_for_bus_session(*sid);
            shared
                .transfers
                .clear_active_window_drop_context_if_session(*sid);
            shared.transfers.cancel_for_session(*sid, reason);
            if let Some(ref authority) = authority_opt {
                let _ = authority.revoke_session(*sid, "", reason).await;
            }
        }
    }
    seen.len()
}

/// Resolves a LIVE connected host engine client UUID for targeted media disconnect (N07 + C13).
///
/// Strictly requires `c.connected == true` in `host_control.list_clients()` (never disconnecting an
/// unconnected peer or falling back to raw `controller_device_id` when no live stream is active).
async fn resolve_connected_hosted_disconnect_peer_uuid(
    controller_spki: Option<&str>,
    controller_device_id: Option<&str>,
    trust_store: Option<&TrustStore>,
    host_control: &dyn HostControlContract,
) -> Option<String> {
    let clients = host_control.list_clients().await.ok()?;
    if let Some(spki) = controller_spki
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Some(matched) = clients.iter().find(|c| {
            c.connected
                && c.spki_sha256
                    .as_deref()
                    .is_some_and(|s| s.trim().eq_ignore_ascii_case(spki))
        }) {
            return Some(matched.uuid.clone());
        }
        if let Some(ts) = trust_store {
            if let Some(trusted_uuid) = ts
                .get_controller_by_spki(spki)
                .and_then(|rec| rec.engine_client_uuid)
                .map(|u| u.trim().to_string())
                .filter(|u| !u.is_empty())
            {
                if let Some(live) = clients
                    .iter()
                    .find(|c| c.connected && c.uuid == trusted_uuid)
                {
                    return Some(live.uuid.clone());
                }
            }
        }
    }

    if let Some(ctrl_dev) = controller_device_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Some(matched) = clients.iter().find(|c| c.connected && c.uuid == ctrl_dev) {
            return Some(matched.uuid.clone());
        }
        if let Some(ts) = trust_store {
            if let Some(trusted_uuid) = ts
                .list_controllers()
                .into_iter()
                .find(|rec| rec.client_device_id == ctrl_dev)
                .and_then(|rec| rec.engine_client_uuid)
                .map(|u| u.trim().to_string())
                .filter(|u| !u.is_empty())
            {
                if let Some(live) = clients
                    .iter()
                    .find(|c| c.connected && c.uuid == trusted_uuid)
                {
                    return Some(live.uuid.clone());
                }
            }
        }
    }

    None
}

/// Applies targeted revocation for a single expired or revoked assist session (C13 + I16 + N06 + N07 + N11 + N12):
/// - Calls `SessionAuthority::revoke_session(sid, spki, reason)` for `session_id` AND every child
///   `secondary_bus_session_id` (NEVER broad `authority.revoke` which would wipe persistent trust!).
/// - **N11 invariant**: When `session_id` is `None` and only `extra_bus_session_ids` are non-empty
///   (shorter-lived secondary tool grant expired while parent assist media is still active), tears
///   down ONLY those `extra_bus_session_ids` (terminals, port forwards, clipboard, transfers,
///   `SessionAuthority`, and `send_float` ONLY if bound to that exact child `session_id`) — NEVER
///   calling `streaming.remove_redeemed_assist_grant`, `streaming.disconnect_if_session_or_peer`,
///   or `host_control.disconnect_session`, and NEVER hiding `send_float` belonging to `S_parent`!
/// - **N12 invariant**: For hosted media sessions (`!secondary_only && is_hosted_session && media_allowed`),
///   when `hosted_media_sessions` is bound, ONLY calls `host_control.disconnect_session(Some(peer_uuid))`
///   when `removed_hosted_rec.as_ref().is_some_and(|r| r.media_confirmed)` AND
///   `!has_other_confirmed_media_session_for_peer(...)` AND a live `connected == true` client matches!
#[allow(clippy::too_many_arguments)]
async fn apply_targeted_assist_session_teardown_full(
    shared: &AssistReaperShared,
    assist_id: Uuid,
    session_id: Option<Uuid>,
    extra_bus_session_ids: &[Uuid],
    target_device_id: Option<&str>,
    controller_device_id: Option<&str>,
    controller_spki: Option<&str>,
    media_allowed: bool,
    is_hosted_session: bool,
    reason: &str,
) {
    let (
        authority_opt,
        engine_opt,
        host_control_opt,
        trust_store_opt,
        hosted_media_opt,
        streaming_opt,
        app_opt,
    ) = {
        let guard = shared.bindings.read().unwrap_or_else(|e| e.into_inner());
        match guard.as_ref() {
            Some(b) => (
                Some(Arc::clone(&b.authority)),
                b.engine.as_ref().and_then(Weak::upgrade),
                b.host_control.clone(),
                b.trust_store.clone(),
                b.hosted_media_sessions.clone(),
                b.streaming.upgrade(),
                b.app_handle.clone(),
            ),
            None => (None, None, None, None, None, None, None),
        }
    };

    let local_device_id = engine_opt
        .as_ref()
        .map(|e| e.local_host_state().device_id)
        .filter(|s| !s.trim().is_empty());

    let effective_session_id = session_id.filter(|s| !s.is_nil());
    let valid_extra_sids: Vec<Uuid> = extra_bus_session_ids
        .iter()
        .copied()
        .filter(|s| !s.is_nil())
        .collect();
    // N11: Secondary-tool-only expiry/revocation MUST NEVER disturb longer-lived parent assist media!
    let secondary_only = effective_session_id.is_none() && !valid_extra_sids.is_empty();

    // Collect EVERY bus session ID to revoke & tear down (primary + all cached children, N06).
    let mut bus_sids_to_close = Vec::new();
    let mut push_unique_sid = |sid: Uuid| {
        if !sid.is_nil() && !bus_sids_to_close.contains(&sid) {
            bus_sids_to_close.push(sid);
        }
    };
    if let Some(sid) = effective_session_id {
        for secondary in shared.assist.remove_all_cached_assist_bus_handles(sid) {
            push_unique_sid(secondary);
        }
        push_unique_sid(sid);
    }
    for extra in &valid_extra_sids {
        for nested in shared.assist.remove_all_cached_assist_bus_handles(*extra) {
            push_unique_sid(nested);
        }
        push_unique_sid(*extra);
    }

    // 1. Targeted SessionAuthority revocation for EVERY affected session_id & child bus_session_id
    //    (never broad persistent trust wipe).
    if let Some(authority) = authority_opt {
        let spki = controller_spki.unwrap_or("");
        for &sid in &bus_sids_to_close {
            let _ = authority.revoke_session(sid, spki, reason).await;
        }
    }

    // 2. C13 + N07 + N11 + N12: Hosted media session disconnect ONLY when NOT `secondary_only`,
    //    `is_hosted_session && media_allowed`, `hosted_media_sessions` confirms positive
    //    `media_confirmed == true` ownership (when bound), the peer ACTUALLY has a live
    //    `connected == true` engine client, AND no other independent confirmed media session owns
    //    that peer in `hosted_media_sessions`!
    if !secondary_only && is_hosted_session && media_allowed {
        let removed_hosted_rec = match (hosted_media_opt.as_ref(), effective_session_id) {
            (Some(hms), Some(sid)) => crate::take_hosted_media_session(hms, sid),
            _ => None,
        };
        let confirmed_media_ownership = match hosted_media_opt.as_ref() {
            Some(_) => removed_hosted_rec
                .as_ref()
                .is_some_and(|r| r.media_confirmed),
            // Backward compatibility solely for isolated reaper unit tests that do not bind
            // `hosted_media_sessions` (production ALWAYS binds it via `bind_runtime_handles`).
            None => true,
        };
        if confirmed_media_ownership {
            if let Some(host_control) = host_control_opt {
                if let Some(peer_uuid) = resolve_connected_hosted_disconnect_peer_uuid(
                    controller_spki,
                    controller_device_id,
                    trust_store_opt.as_deref(),
                    host_control.as_ref(),
                )
                .await
                {
                    let effective_sid = effective_session_id.unwrap_or_else(Uuid::nil);
                    let spki_for_check = controller_spki.or_else(|| {
                        removed_hosted_rec
                            .as_ref()
                            .and_then(|r| r.peer_spki_sha256.as_deref())
                    });
                    let owned_by_other = hosted_media_opt.as_ref().is_some_and(|hms| {
                        crate::has_other_confirmed_media_session_for_peer(
                            hms,
                            effective_sid,
                            spki_for_check,
                            Some(peer_uuid.as_str()),
                        )
                    });
                    if !owned_by_other {
                        let _ = host_control.disconnect_session(Some(&peer_uuid)).await;
                    }
                }
            }
        }
    }

    // 3. Targeted outbound controller streaming teardown (SKIPPED completely on `secondary_only`, N11!).
    if !secondary_only {
        if let Some(streaming) = streaming_opt {
            streaming.remove_redeemed_assist_grant(assist_id, effective_session_id);
            let _ = streaming
                .disconnect_if_session_or_peer(
                    effective_session_id,
                    target_device_id,
                    controller_spki,
                    reason,
                )
                .await;
        }
    }

    // 4. Targeted bus tool & transfer teardown for EVERY `sid` in `bus_sids_to_close` (N06 + N11).
    for sid in bus_sids_to_close {
        if sid.is_nil() {
            continue;
        }
        shared.terminals.close_sessions_for_bus_session(sid).await;
        shared.port_forwards.shutdown_for_bus_session(sid).await;
        shared.clipboard.close_for_bus_session(sid);
        shared
            .transfers
            .clear_active_window_drop_context_if_session(sid);
        // I16: Cancel ONLY transfers bound to the revoked `sid` via originating OR transport session!
        shared.transfers.cancel_for_session(sid, reason);
    }

    // 5. Targeted send-float teardown via `send_float.on_session_grant_revoked(...)` (C13 + I18 + N11).
    if let Some(sid) = effective_session_id {
        let _ = shared.send_float.on_session_grant_revoked(
            sid,
            target_device_id,
            local_device_id.as_deref(),
            app_opt.as_ref(),
        );
    } else if secondary_only {
        // N11: Tear down `send_float` ONLY if its active `session_id` matches one of the expired
        // secondary `bus_session_id`s — NEVER hide `send_float` belonging to `S_parent`!
        let current_float_sid = shared.send_float.gate_state().session_id;
        if let Some(matched_child_sid) =
            current_float_sid.filter(|fsid| valid_extra_sids.contains(fsid))
        {
            let _ = shared.send_float.on_session_grant_revoked(
                matched_child_sid,
                target_device_id,
                local_device_id.as_deref(),
                app_opt.as_ref(),
            );
        }
    } else {
        let gate = shared.send_float.gate_state();
        let float_matches = gate.active_peer_id.as_deref().is_some_and(|peer| {
            controller_spki.is_some_and(|s| peer.eq_ignore_ascii_case(s))
                || controller_device_id.is_some_and(|c| peer == c)
                || target_device_id.is_some_and(|t| peer == t)
        });
        if float_matches {
            shared
                .send_float
                .on_session_ended_or_revoked(true, app_opt.as_ref());
        }
    }
}

#[cfg(test)]
async fn apply_targeted_assist_session_teardown(
    shared: &AssistReaperShared,
    assist_id: Uuid,
    session_id: Option<Uuid>,
    target_device_id: Option<&str>,
    controller_spki: Option<&str>,
    reason: &str,
) {
    apply_targeted_assist_session_teardown_full(
        shared,
        assist_id,
        session_id,
        &[],
        target_device_id,
        None,
        controller_spki,
        false,
        false,
        reason,
    )
    .await;
}

/// Revokes a single assist ticket with fail-honest remote synchronization (N02 + C13 + I16):
/// 1. Removes the ticket locally and IMMEDIATELY tears down local bus/media/transfers for its `session_id`.
/// 2. If the ticket was issued via Control Server (`issued_remotely == true`), awaits server revocation:
///    - On server acknowledgment (`Ok(())`), clears `pending_remote_revoke` and returns `Ok(())`.
///    - On failure (`Err(err)`), marks `pending_remote_revoke` for periodic background reaper retry
///      and returns an explicit `Err(...)` to the caller (NEVER silently discarding HTTP errors!).
async fn revoke_assist_ticket_with_remote_sync<F, Fut>(
    shared: &AssistReaperShared,
    assist_id: Uuid,
    reason: &str,
    remote_revoke: F,
) -> Result<(), String>
where
    F: FnOnce(Uuid, String) -> Fut,
    Fut: Future<Output = Result<(), String>>,
{
    let info = shared.assist.revoke_ticket(assist_id)?;

    // Always cut local bus/media/session immediately regardless of remote network reachability!
    apply_targeted_assist_session_teardown_full(
        shared,
        assist_id,
        info.session_id,
        &info.secondary_bus_session_ids,
        info.target_device_id.as_deref(),
        info.controller_device_id.as_deref(),
        info.controller_spki_sha256.as_deref(),
        info.media_allowed,
        info.is_hosted_session,
        reason,
    )
    .await;

    if !info.issued_remotely {
        return Ok(());
    }

    match remote_revoke(assist_id, reason.to_string()).await {
        Ok(()) => {
            shared.assist.clear_pending_remote_revoke(assist_id);
            Ok(())
        }
        Err(err) => {
            shared.assist.mark_pending_remote_revoke(
                assist_id,
                reason.to_string(),
                info.expires_at,
                err.clone(),
            );
            Err(format!(
                "本机协助会话已立即切断，但控制服务器撤销协助票据失败（已标记 pending_remote_revoke 并加入后台重试队列）: {err}"
            ))
        }
    }
}

async fn retry_pending_remote_revocations_once(shared: &AssistReaperShared, now: DateTime<Utc>) {
    let pending = shared.assist.pending_remote_revocations(now);
    if pending.is_empty() {
        return;
    }
    let (engine_opt, streaming_opt) = {
        let guard = shared.bindings.read().unwrap_or_else(|e| e.into_inner());
        match guard.as_ref() {
            Some(b) => (b.engine.as_ref().and_then(Weak::upgrade), b.streaming.upgrade()),
            None => (None, None),
        }
    };
    let (Some(engine), Some(streaming)) = (engine_opt, streaming_opt) else {
        return;
    };
    let auth_state = engine.auth_state();
    if !auth_state.authenticated || auth_state.server_url.trim().is_empty() {
        return;
    }
    let Ok(Some(token)) = streaming.load_access_token() else {
        return;
    };

    for entry in pending {
        match assist_revoke_remote_http(
            &auth_state.server_url,
            &token,
            entry.assist_id,
            &entry.reason,
        )
        .await
        {
            Ok(()) => {
                shared.assist.clear_pending_remote_revoke(entry.assist_id);
            }
            Err(err) => {
                shared.assist.mark_pending_remote_revoke(
                    entry.assist_id,
                    entry.reason,
                    entry.expires_at,
                    err,
                );
            }
        }
    }
}

/// Expiry reaper sweep routing expired hosted assist sessions directly through
/// `host_control.disconnect_session(...)` (only when `allowed_permissions.view == true`, per N07),
/// `authority.revoke_session(...)`, and `send_float.on_session_grant_revoked(...)`, while also
/// detecting account transitions (N06) and retrying pending remote revocations (N02).
async fn reap_expired_assist_sessions(shared: &AssistReaperShared, now: DateTime<Utc>) -> usize {
    // N06: Detect logout/account transitions on every reaper tick!
    let engine_opt = shared
        .bindings
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .and_then(|b| b.engine.as_ref().and_then(Weak::upgrade));
    if let Some(ref engine) = engine_opt {
        let acct = current_authenticated_account_id(engine);
        let _ = sync_account_identity_across_runtime(shared, acct.as_deref()).await;
    }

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
                    secondary_bus_session_id: None,
                    secondary_bus_session_ids: Vec::new(),
                    target_device_id: Some(resp.target_device_id),
                    controller_device_id: None,
                    controller_spki_sha256: resp.grant.controller_spki_sha256,
                    media_allowed: resp.grant.allowed_permissions.view,
                    is_hosted_session: false,
                });
            }
        }
    }

    let count = expired.len();
    for exp in expired {
        apply_targeted_assist_session_teardown_full(
            shared,
            exp.assist_id,
            exp.session_id,
            &exp.secondary_bus_session_ids,
            exp.target_device_id.as_deref(),
            exp.controller_device_id.as_deref(),
            exp.controller_spki_sha256.as_deref(),
            exp.media_allowed,
            exp.is_hosted_session,
            "远程协助会话已自动过期",
        )
        .await;
    }

    // N02 + C13: Retry any pending remote Control Server ticket revocations until acknowledged!
    retry_pending_remote_revocations_once(shared, now).await;

    count
}

async fn run_assist_reaper_sweep_once(shared: &AssistReaperShared, now: DateTime<Utc>) -> usize {
    reap_expired_assist_sessions(shared, now).await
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
    pub(crate) host_clipboard: Arc<ClipboardModule>,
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
        let host_clipboard = Arc::new(ClipboardModule::default());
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
            host_clipboard,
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

    pub(crate) fn host_clipboard_module(&self) -> Arc<ClipboardModule> {
        Arc::clone(&self.host_clipboard)
    }

    pub(crate) fn transfer_wiring(&self) -> (Arc<dyn TransferSink>, Option<Arc<dyn TransferSink>>) {
        let active_drop = if self.file_drop_enabled {
            Some(Arc::clone(&self.transfer_sink))
        } else {
            None
        };
        (Arc::clone(&self.transfer_sink), active_drop)
    }

    /// Exposes the ONE shared core [`TransferManager`] backing desktop transfers (C11).
    #[allow(dead_code)]
    pub(crate) fn shared_transfer_manager(&self) -> Arc<TransferManager> {
        self.transfers.current_core_manager()
    }

    /// Exposes a host-side inbound [`TransferSink`] delegating directly to the ONE shared
    /// [`TransferManager`] without requiring an outbound active GPU window context (C11).
    #[allow(dead_code)]
    pub(crate) fn host_inbound_transfer_sink(&self) -> Arc<dyn TransferSink> {
        self.transfers.host_inbound_transfer_sink()
    }

    /// Handles a single [`EngineEvent`] for the business runtime background listener:
    /// - `AssistSessionActivated`: immediately populates live hosted session records & send-float gate (C13 + I18).
    /// - `SessionGrantRevoked`: immediately severs targeted bus/media/host/send-float sessions (C13 + N07).
    /// - Account transitions on any event: immediately evicts prior account assist caches & handles (N06).
    async fn handle_engine_event_for_runtime(
        shared: &AssistReaperShared,
        engine: &LinkPulseEngine,
        event: EngineEvent,
    ) {
        let current_acct = current_authenticated_account_id(engine);
        let _ = sync_account_identity_across_runtime(shared, current_acct.as_deref()).await;

        match event {
            EngineEvent::AssistSessionActivated {
                assist_id,
                session_id,
                target_device_id,
                controller_device_id,
                controller_spki_sha256,
                allowed_permissions,
                expires_at,
            } => {
                let local_state = engine.local_host_state();
                if !local_state.device_id.trim().is_empty()
                    && !target_device_id.trim().is_empty()
                    && local_state.device_id.trim() != target_device_id.trim()
                {
                    return;
                }
                let (host_control_opt, trust_store_opt, app_opt) = {
                    let guard = shared.bindings.read().unwrap_or_else(|e| e.into_inner());
                    match guard.as_ref() {
                        Some(b) => (
                            b.host_control.clone(),
                            b.trust_store.clone(),
                            b.app_handle.clone(),
                        ),
                        None => (None, None, None),
                    }
                };
                let now = Utc::now();
                let recorded = shared.assist.record_activated_hosted_session(
                    assist_id,
                    session_id,
                    target_device_id.clone(),
                    controller_device_id,
                    controller_spki_sha256,
                    allowed_permissions,
                    expires_at,
                    now,
                );
                let Some(rec) = recorded else {
                    // I18 + N19: Immediately deny upload authorization on send-float AND run
                    // `reap_expired_assist_sessions` for expired activations so confirmed hosted
                    // media receives targeted disconnection instead of silently erasing teardown
                    // state! Malformed activations already purged stale records inside
                    // `record_activated_hosted_session`.
                    if !session_id.is_nil() {
                        let local_dev_opt = Some(local_state.device_id.as_str())
                            .map(str::trim)
                            .filter(|s| !s.is_empty());
                        let _ = shared.send_float.on_session_grant_revoked(
                            session_id,
                            Some(target_device_id.as_str()),
                            local_dev_opt,
                            app_opt.as_ref(),
                        );
                        if expires_at <= now {
                            let _ = reap_expired_assist_sessions(shared, now).await;
                        }
                    }
                    return;
                };

                if !local_state.allow_remote {
                    // I18 + N19: Hosting is disabled — persist `file_upload = false` on the hosted
                    // record (so re-enabling `allow_remote` + gate refresh CANNOT restore a
                    // rejected send-float grant) while preserving authoritative lifecycle/expiry
                    // tracking so the expiry reaper remains intact!
                    shared.assist.downgrade_hosted_session_file_upload(session_id);
                    shared.send_float.sync_hosted_session(
                        false,
                        None,
                        None,
                        false,
                        false,
                        app_opt.as_ref(),
                    );
                    return;
                }

                let host_control = host_control_opt.unwrap_or_else(|| engine.host_control());
                let trust_store = trust_store_opt.unwrap_or_else(|| engine.trust_store());
                let clients = host_control.list_clients().await.unwrap_or_default();
                let live_bus_sessions = engine.active_hosted_bus_sessions();

                // I18 + N19: Validate THIS incoming activation's SPKI/device identity and effective
                // permissions. When identity verification fails (e.g. disconnected or mismatched
                // client) or live `:48191` bus intersection narrows `file_upload`, persist
                // `file_upload = false` on `live_hosted_sessions[session_id]` WITHOUT deleting its
                // authoritative lifecycle/expiry entry — preventing `refresh_live_send_float_gate`
                // from restoring a rejected upload grant while ensuring the expiry reaper STILL
                // disconnects any later-confirmed media session at `expires_at`!
                if !verify_hosted_activation_identity(&clients, trust_store.as_ref(), &rec) {
                    shared.assist.downgrade_hosted_session_file_upload(session_id);
                } else {
                    let rec_spki = normalize_spki_sha256(&rec.controller_spki_sha256).ok();
                    let clients_for_rec: Vec<PairedEngineClient> = clients
                        .iter()
                        .filter(|c| {
                            c.connected
                                && rec_spki.as_deref().is_some_and(|rs| {
                                    c.spki_sha256
                                        .as_deref()
                                        .and_then(|cs| normalize_spki_sha256(cs).ok())
                                        .is_some_and(|cs| {
                                            verify_spki_sha256_constant_time(&cs, rs)
                                        })
                                })
                        })
                        .cloned()
                        .collect();
                    let this_granted = rec.allowed_permissions.tools.file_upload && {
                        let this_merged = merge_hosted_send_float_sessions(
                            vec![rec],
                            live_bus_sessions.clone(),
                        );
                        let this_decision = evaluate_hosted_send_float_file_upload_grant(
                            &clients_for_rec,
                            trust_store.as_ref(),
                            &this_merged,
                        );
                        this_decision.file_upload_granted
                            && this_decision.session_id == Some(session_id)
                    };
                    if !this_granted {
                        shared.assist.downgrade_hosted_session_file_upload(session_id);
                    }
                }

                // I18: Single authoritative send-float gate updater — ALWAYS verify SPKI against
                // connected clients / TrustStore AND intersect with any narrower live `:48191` bus
                // permissions, applying BOTH positive AND negative/downgraded decisions!
                let merged_sessions = merge_hosted_send_float_sessions(
                    shared.assist.active_hosted_sessions(now),
                    live_bus_sessions,
                );
                let decision = evaluate_hosted_send_float_file_upload_grant(
                    &clients,
                    trust_store.as_ref(),
                    &merged_sessions,
                );
                if decision.file_upload_granted
                    && decision.session_id.is_some_and(|s| !s.is_nil())
                    && decision
                        .peer_device_id
                        .as_deref()
                        .is_some_and(|p| !p.trim().is_empty())
                {
                    shared.send_float.sync_hosted_session(
                        true,
                        decision.session_id,
                        decision.peer_device_id,
                        true,
                        false,
                        app_opt.as_ref(),
                    );
                } else {
                    shared.send_float.sync_hosted_session(
                        false,
                        None,
                        None,
                        false,
                        false,
                        app_opt.as_ref(),
                    );
                }
            }
            EngineEvent::SessionGrantRevoked {
                session_id,
                target_device_id,
                assist_id,
                reason,
            } => {
                let removed = shared
                    .assist
                    .remove_by_session_or_assist_detailed(session_id, assist_id);
                let msg = reason
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("会话授权已被服务端撤销");
                // Host media disconnect on `EngineEvent::SessionGrantRevoked` is owned solely by
                // `lib.rs::handle_session_grant_revoked_event` (with full `hosted_media_sessions`
                // `view_permitted`/`media_confirmed`/`c.connected` isolation); tear down bus tools,
                // transfers, send-float, authority, and outbound controller streaming here without
                // duplicating an unguarded `host_control.disconnect_session` call (N07).
                apply_targeted_assist_session_teardown_full(
                    shared,
                    assist_id.unwrap_or_else(Uuid::nil),
                    Some(session_id),
                    &removed.secondary_bus_session_ids,
                    Some(target_device_id.as_str()),
                    removed.controller_device_id.as_deref(),
                    removed.controller_spki_sha256.as_deref(),
                    false,
                    false,
                    msg,
                )
                .await;
            }
            _ => {}
        }
    }

    /// Lossless lag-recovery helper for `BusinessRuntime`'s `EngineEvent` broadcast consumer (C13).
    ///
    /// Replays every missed `SessionGrantRevoked` record from [`LinkPulseEngine`]'s durable
    /// revocation journal since `last_revoked_seq` AND sweeps any tracked hosted sessions marked
    /// revoked in the engine so broadcast lag can never skip tool/transfer/send-float teardown.
    async fn recover_lagged_revocations_for_runtime(
        last_revoked_seq: u64,
        shared: &Arc<AssistReaperShared>,
        engine: &Arc<LinkPulseEngine>,
    ) -> u64 {
        let (new_seq, missed) = engine.recent_revoked_sessions_since(last_revoked_seq);
        let mut handled: HashSet<Uuid> = HashSet::new();
        for rec in missed {
            handled.insert(rec.session_id);
            Self::handle_engine_event_for_runtime(
                shared,
                engine,
                EngineEvent::SessionGrantRevoked {
                    session_id: rec.session_id,
                    target_device_id: rec.target_device_id,
                    assist_id: rec.assist_id,
                    reason: rec.reason,
                },
            )
            .await;
        }
        let local_device_id = engine.local_host_state().device_id;
        // C13 wraparound-complete fallback sweep: enumerate ALL tracked session IDs across
        // hosted assists, redeemed grants, tracked secondary children, terminals, port forwards,
        // clipboard subscriptions, active transfers, send-float, and active streaming so even
        // after >4,096 journal wraparound no revoked session can escape desktop teardown!
        let mut fallback_candidates: HashMap<Uuid, Option<Uuid>> = HashMap::new();
        for (sid, assist_id) in shared.assist.all_tracked_session_ids() {
            fallback_candidates.entry(sid).or_insert(assist_id);
        }
        for sid in shared.terminals.active_bus_session_ids() {
            fallback_candidates.entry(sid).or_insert(None);
        }
        for sid in shared.port_forwards.active_bus_session_ids() {
            fallback_candidates.entry(sid).or_insert(None);
        }
        for sid in shared.clipboard.active_bus_session_ids() {
            fallback_candidates.entry(sid).or_insert(None);
        }
        for sid in shared.transfers.active_session_ids() {
            fallback_candidates.entry(sid).or_insert(None);
        }
        if let Some(sid) = shared.send_float.gate_state().session_id.filter(|s| !s.is_nil()) {
            fallback_candidates.entry(sid).or_insert(None);
        }
        let streaming_sids: Vec<Uuid> = {
            let guard = shared.bindings.read().unwrap_or_else(|e| e.into_inner());
            guard
                .as_ref()
                .and_then(|b| b.streaming.upgrade())
                .map(|st| st.tracked_session_ids())
                .unwrap_or_default()
        };
        for sid in streaming_sids {
            fallback_candidates.entry(sid).or_insert(None);
        }

        for (sid, assist_id) in fallback_candidates {
            if handled.contains(&sid) || !engine.is_session_revoked(sid) {
                continue;
            }
            handled.insert(sid);
            Self::handle_engine_event_for_runtime(
                shared,
                engine,
                EngineEvent::SessionGrantRevoked {
                    session_id: sid,
                    target_device_id: local_device_id.clone(),
                    assist_id,
                    reason: Some("会话授权已在广播拥塞期间撤销，已自动补全清理".to_string()),
                },
            )
            .await;
        }
        new_seq
    }

    /// Binds live desktop engine/streaming/authority/host_control handles to the background reaper
    /// & transfer worker and subscribes once to `EngineEvent`s (`AssistSessionActivated`,
    /// `SessionGrantRevoked`, and account identity transitions) (C13 + I18 + N06).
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
                engine: Some(Arc::downgrade(&state.engine)),
                host_control: Some(Arc::clone(&state.host_control)),
                trust_store: Some(Arc::clone(&state.trust_store)),
                hosted_media_sessions: Some(Arc::clone(&state.hosted_media_sessions)),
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
            let mut last_revoked_seq = state.engine.latest_revoked_session_seq();
            let mut events_rx = state.engine.subscribe();
            let engine_weak = Arc::downgrade(&state.engine);
            let shared = Arc::clone(&self.reaper_shared);
            let mut shutdown_rx = self.reaper_shutdown_tx.subscribe();
            let handle = BackgroundTaskHandle::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        _ = wait_watch_true(&mut shutdown_rx) => break,
                        ev = events_rx.recv() => {
                            match ev {
                                Ok(event) => {
                                    if let Some(engine) = engine_weak.upgrade() {
                                        Self::handle_engine_event_for_runtime(&shared, &engine, event)
                                            .await;
                                    } else {
                                        break;
                                    }
                                }
                                Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                                    if let Some(engine) = engine_weak.upgrade() {
                                        tracing::warn!(
                                            skipped,
                                            last_revoked_seq,
                                            "BusinessRuntime EngineEvent broadcast lagged; recovering missed SessionGrantRevoked events from durable engine journal (C13)"
                                        );
                                        let acct = current_authenticated_account_id(&engine);
                                        let _ = sync_account_identity_across_runtime(
                                            &shared,
                                            acct.as_deref(),
                                        )
                                        .await;
                                        last_revoked_seq =
                                            Self::recover_lagged_revocations_for_runtime(
                                                last_revoked_seq,
                                                &shared,
                                                &engine,
                                            )
                                            .await;
                                    }
                                    continue;
                                }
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
            engine: None,
            host_control: None,
            trust_store: None,
            hosted_media_sessions: None,
            streaming: Arc::downgrade(streaming),
            app_handle: None,
        });
    }

    #[cfg(test)]
    pub(crate) fn bind_test_reaper_with_engine(
        &self,
        authority: Arc<dyn SessionAuthority>,
        engine: &Arc<LinkPulseEngine>,
        streaming: &Arc<LiveStreamingController>,
    ) {
        let mut guard = self
            .reaper_shared
            .bindings
            .write()
            .unwrap_or_else(|e| e.into_inner());
        *guard = Some(AssistReaperBindings {
            authority,
            engine: Some(Arc::downgrade(engine)),
            host_control: Some(engine.host_control()),
            trust_store: Some(engine.trust_store()),
            hosted_media_sessions: None,
            streaming: Arc::downgrade(streaming),
            app_handle: None,
        });
    }

    #[cfg(test)]
    pub(crate) fn bind_test_reaper_with_host_control(
        &self,
        authority: Arc<dyn SessionAuthority>,
        host_control: Arc<dyn HostControlContract>,
        trust_store: Option<Arc<TrustStore>>,
        streaming: &Arc<LiveStreamingController>,
    ) {
        let mut guard = self
            .reaper_shared
            .bindings
            .write()
            .unwrap_or_else(|e| e.into_inner());
        *guard = Some(AssistReaperBindings {
            authority,
            engine: None,
            host_control: Some(host_control),
            trust_store,
            hosted_media_sessions: None,
            streaming: Arc::downgrade(streaming),
            app_handle: None,
        });
    }

    #[cfg(test)]
    pub(crate) fn bind_test_reaper_with_host_control_and_media_sessions(
        &self,
        authority: Arc<dyn SessionAuthority>,
        streaming: &Arc<LiveStreamingController>,
        host_control: Arc<dyn HostControlContract>,
        trust_store: Arc<TrustStore>,
        hosted_media_sessions: Arc<Mutex<HashMap<Uuid, crate::HostedMediaSessionRecord>>>,
    ) {
        let mut guard = self
            .reaper_shared
            .bindings
            .write()
            .unwrap_or_else(|e| e.into_inner());
        *guard = Some(AssistReaperBindings {
            authority,
            engine: None,
            host_control: Some(host_control),
            trust_store: Some(trust_store),
            hosted_media_sessions: Some(hosted_media_sessions),
            streaming: Arc::downgrade(streaming),
            app_handle: None,
        });
    }

    #[cfg(test)]
    pub(crate) async fn handle_test_engine_event(
        &self,
        engine: &LinkPulseEngine,
        event: EngineEvent,
    ) {
        Self::handle_engine_event_for_runtime(&self.reaper_shared, engine, event).await;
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
    /// Originating assist session ID when this plan was derived from a redeemed assist grant (C12).
    pub(crate) assist_session_id: Option<Uuid>,
    pub(crate) grant_token: Option<String>,
    pub(crate) effective_requested_permissions: SessionPermission,
    pub(crate) used_assist_grant: bool,
    /// True when the single-use assist token had ALREADY been consumed by media-first (`streaming.rs`)
    /// so `:48191` authorization requested a fresh scoped tool-only `SessionGrant` bounded by the
    /// assist grant's tools and expiry (ZERO double-consume!) (C12).
    pub(crate) consumed_fresh_tool_grant: bool,
    pub(crate) effective_expires_at: Option<DateTime<Utc>>,
}

/// Host-side explicit tool consent provisioning helper (C03).
///
/// Persists explicit ordinary-user [`ToolPermission`] consent into [`TrustStore`] for an already
/// trusted controller identified by `controller_spki_sha256`. Fails closed for untrusted peers.
pub(crate) fn sync_controller_tool_consent(
    trust_store: &TrustStore,
    controller_spki_sha256: &str,
    tool_permission: ToolPermission,
) -> Result<ToolPermission, String> {
    let norm_spki = normalize_spki_sha256(controller_spki_sha256)
        .map_err(|_| "主控端证书 SPKI 指纹格式无效，拒绝配置工具权限同意".to_string())?;
    trust_store
        .set_controller_tool_permission(&norm_spki, tool_permission)
        .map_err(|err| format!("写入受信任主控端工具权限同意失败: {err}"))?;
    Ok(trust_store.get_controller_tool_permission(&norm_spki))
}

#[derive(Debug, Clone, Deserialize)]
struct ControllerToolConsentPatch {
    controller_spki_sha256: String,
    tools: ToolPermission,
}

/// Resolves persisted host-consented [`ToolPermission`] for offline LAN-paired trust (C03).
///
/// Checks persisted `TrustStore::controller_session_permission_cap` for the paired peer's SPKI
/// (or symmetric local controller SPKI), defaulting strictly fail-closed to `ToolPermission::none()`
/// whenever explicit tool consent has NOT been provisioned.
pub(crate) fn resolve_offline_consented_tool_permission(
    trust_store: &TrustStore,
    host_rec: &TrustedHostRecord,
    local_spki: &str,
) -> ToolPermission {
    trust_store
        .controller_session_permission_cap(&host_rec.spki_sha256)
        .or_else(|| trust_store.controller_session_permission_cap(local_spki))
        .map(|cap| cap.tools)
        .unwrap_or_else(ToolPermission::none)
}

/// Applies local offline tool policy intersection for pure LAN-paired trust (C03).
///
/// NEVER passes through arbitrary requested tools without explicit host-consented trust!
/// Strictly intersects `requested.tools` with `consented_tools` persisted in [`TrustStore`].
pub(crate) fn apply_local_offline_tool_policy(
    requested: SessionPermission,
    consented_tools: ToolPermission,
    _prefs: &DesktopPrefs,
) -> SessionPermission {
    SessionPermission {
        view: requested.view,
        input: requested.input && requested.view,
        tools: requested.tools.intersect(&consented_tools),
    }
}

/// Builds a Control Server [`SessionRequest`] for scoped `:48191` tool authorization (N01).
///
/// Security invariant:
/// NEVER derive `view_only = !requested.input` for tool-only sessions! Tool-only requests
/// (`view: false, input: false, tools: ...`) MUST send `view_only: false` alongside
/// `requested_permissions: Some(requested)` so `SessionPermission::resolve_requested` preserves
/// all requested tool bits cleanly instead of collapsing them to zero-tool `view_only`.
pub(crate) fn build_scoped_tool_session_request(
    target_device_id: String,
    requested: SessionPermission,
    client_cert_pem: String,
    client_unique_id: String,
    client_name: String,
    controller_spki_sha256: String,
) -> SessionRequest {
    SessionRequest {
        target_device_id,
        quality: QualityPreset::Balanced,
        view_only: requested.view && !requested.input,
        virtual_display: false,
        client_width: 0,
        client_height: 0,
        client_fps: 0,
        client_cert_pem: Some(client_cert_pem),
        client_unique_id: Some(client_unique_id),
        client_name: Some(client_name),
        controller_spki_sha256: Some(controller_spki_sha256),
        requested_permissions: Some(requested),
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
/// `requested_permissions`) strictly closing C03 and C12:
/// 1. Active redeemed assist grant:
///    - If `consumed_assist` indicates media-first ALREADY consumed the single-use assist token
///      (`consumed_by_media == true`), NEVER resend the spent single-use token to `:48191`!
///      Request a fresh scoped tool-only `SessionGrant` intersected with the assist grant's tools
///      and bounded by `assist_grant.expires_at`!
///    - Otherwise (bus-first), forward real `grant.session_id` & `Some(grant.token)` + intersect permissions.
/// 2. Authenticated Control Server without cached grant -> request real scoped `SessionGrant` with
///    `requested_permissions`, validate & intersect, forward `grant.session_id` & `Some(grant.token)`.
/// 3. Pure offline LAN-paired trust -> require `policy != SameAccountRequired` AND persisted
///    `TrustStore` host trust AND intersect with local policy!
#[allow(dead_code)]
#[allow(clippy::too_many_arguments)]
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
    resolve_bus_authorization_plan_with_consumed(
        target_device_id,
        stream_kind,
        requested_permissions,
        local_spki,
        auth_policy,
        authenticated,
        trust_store,
        active_assist_grant,
        None,
        prefs,
        now,
        request_scoped_grant,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn resolve_bus_authorization_plan_with_consumed<F, Fut>(
    target_device_id: &str,
    stream_kind: BusStreamKind,
    requested_permissions: SessionPermission,
    local_spki: &str,
    auth_policy: RemoteAuthPolicy,
    authenticated: bool,
    trust_store: &TrustStore,
    active_assist_grant: Option<&AssistRedeemResponse>,
    consumed_assist: Option<&VerifiedConsumedGrant>,
    prefs: &DesktopPrefs,
    now: DateTime<Utc>,
    request_scoped_grant: F,
) -> Result<BusAuthorizationPlan, String>
where
    F: FnOnce(SessionPermission) -> Fut,
    Fut: Future<Output = Result<SessionGrant, CoreError>>,
{
    resolve_bus_authorization_plan_with_consumed_flags(
        target_device_id,
        stream_kind,
        requested_permissions,
        local_spki,
        auth_policy,
        authenticated,
        trust_store,
        active_assist_grant,
        consumed_assist,
        false,
        prefs,
        now,
        request_scoped_grant,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn resolve_bus_authorization_plan_with_consumed_flags<F, Fut>(
    target_device_id: &str,
    stream_kind: BusStreamKind,
    requested_permissions: SessionPermission,
    local_spki: &str,
    auth_policy: RemoteAuthPolicy,
    authenticated: bool,
    trust_store: &TrustStore,
    active_assist_grant: Option<&AssistRedeemResponse>,
    consumed_assist: Option<&VerifiedConsumedGrant>,
    consumed_by_bus: bool,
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

        let matching_consumed = consumed_assist.filter(|c| {
            c.session_id == grant.session_id
                && c.target_device_id == target
                && verify_spki_sha256_constant_time(&c.controller_spki_sha256, local_spki)
        });

        let assist_effective_perms = match matching_consumed {
            Some(c) => grant.allowed_permissions.intersect(&c.allowed_permissions),
            None => grant.allowed_permissions,
        };
        let assist_expires_at = match matching_consumed {
            Some(c) => grant.expires_at.min(c.expires_at),
            None => grant.expires_at,
        };
        if now >= assist_expires_at {
            return Err("远程协助授权已过期，请重新获取协助码".to_string());
        }

        let scoped = requested_permissions.intersect(&assist_effective_perms);
        if !scoped.tools.allows_stream(stream_kind) {
            return Err(format!(
                "当前远程协助授权未授予 {:?} 工具权限，已按最小权限原则拒绝",
                stream_kind
            ));
        }

        // C12 media-first OR bus-first multi-tool: if the single-use original assist `grant.token`
        // was ALREADY consumed — either by `streaming.rs` (`consumed_by_media == true`) OR by an
        // earlier `:48191` bus-first tool session (`matching_consumed.is_some()` or
        // `consumed_by_bus == true`) — DO NOT resend that spent single-use token to `:48191`
        // `AuthorizeSession`! Request a fresh scoped tool-only secondary `SessionGrant` intersected
        // with the assist grant's tools and bounded by `assist_expires_at`!
        let original_token_already_consumed = matching_consumed.is_some() || consumed_by_bus;
        if original_token_already_consumed && authenticated {
            let scoped_tool_only = SessionPermission::tools_only(scoped.tools);
            let fresh_grant = request_scoped_grant(scoped_tool_only).await.map_err(|err| {
                format!(
                    "一次性协助令牌已被核销，申请新的受限工具会话授权失败（禁止重复核销已消耗令牌）: {err}"
                )
            })?;
            if fresh_grant.revoked || now >= fresh_grant.expires_at {
                return Err("控制服务器签发的工具会话授权已过期或已撤销".to_string());
            }
            if fresh_grant.target_device_id != target {
                return Err("控制服务器签发的工具授权目标设备不匹配".to_string());
            }
            if fresh_grant.token.trim().is_empty() {
                return Err("控制服务器返回空工具会话令牌，已按 Fail-Closed 拒绝".to_string());
            }
            if let Some(ref bound_spki) = fresh_grant.controller_spki_sha256 {
                if !verify_spki_sha256_constant_time(bound_spki, local_spki) {
                    return Err("工具会话授权绑定的主控 SPKI 与本机证书不匹配".to_string());
                }
            }
            let bounded_expires_at = fresh_grant.expires_at.min(assist_expires_at);
            if now >= bounded_expires_at {
                return Err("受协助有效期约束的工具会话授权已过期".to_string());
            }
            let fresh_scoped = scoped_tool_only.intersect(&fresh_grant.allowed_permissions);
            if !fresh_scoped.tools.allows_stream(stream_kind) {
                return Err(format!(
                    "控制服务器签发的工具会话授权未授予 {:?} 工具权限，已按最小权限原则拒绝",
                    stream_kind
                ));
            }
            return Ok(BusAuthorizationPlan {
                session_id: fresh_grant.session_id,
                assist_session_id: Some(grant.session_id),
                grant_token: Some(fresh_grant.token),
                effective_requested_permissions: fresh_scoped,
                used_assist_grant: true,
                consumed_fresh_tool_grant: true,
                effective_expires_at: Some(bounded_expires_at),
            });
        }

        if grant.token.trim().is_empty() {
            return Err("远程协助授权令牌为空，拒绝打开工具流".to_string());
        }
        return Ok(BusAuthorizationPlan {
            session_id: grant.session_id,
            assist_session_id: Some(grant.session_id),
            grant_token: Some(grant.token.clone()),
            effective_requested_permissions: scoped,
            used_assist_grant: true,
            consumed_fresh_tool_grant: false,
            effective_expires_at: Some(assist_expires_at),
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
                    assist_session_id: None,
                    grant_token: Some(grant.token),
                    effective_requested_permissions: scoped,
                    used_assist_grant: false,
                    consumed_fresh_tool_grant: false,
                    effective_expires_at: Some(grant.expires_at),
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

    // Path 3: Pure offline LAN-paired trust ONLY (never under SameAccountRequired, requires
    // persisted TrustStore host record AND explicit host-consented tool permissions!).
    if auth_policy == RemoteAuthPolicy::SameAccountRequired {
        return Err(
            "当前策略要求同账号强校验，禁止在未获取有效会话授权令牌的情况下打开 :48191 工具流"
                .to_string(),
        );
    }
    let Some(host_rec) = trust_store.get_host(target) else {
        return Err(format!(
            "离线局域网工具连接要求设备 {target} 已持久化存在于本地信任库（TrustStore），已按 Fail-Closed 拒绝"
        ));
    };

    let consented_tools = resolve_offline_consented_tool_permission(trust_store, &host_rec, local_spki);
    let scoped = apply_local_offline_tool_policy(requested_permissions, consented_tools, prefs);
    if !scoped.tools.allows_stream(stream_kind) {
        return Err(format!(
            "本地离线信任库未显式授予 {:?} 工具权限同意（请先在信任配置中显式授权），已按 Fail-Closed 拒绝",
            stream_kind
        ));
    }

    Ok(BusAuthorizationPlan {
        session_id: Uuid::new_v4(),
        assist_session_id: None,
        grant_token: None,
        effective_requested_permissions: scoped,
        used_assist_grant: false,
        consumed_fresh_tool_grant: false,
        effective_expires_at: None,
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
) -> Result<(Arc<AuthorizedBusHandle>, BusStream, Uuid, SessionPermission), String> {
    let target = target_device_id.trim();
    if target.is_empty() {
        return Err("目标设备 ID 不能为空".to_string());
    }

    let now = Utc::now();
    let auth_state = engine.auth_state();
    let current_account_id = current_authenticated_account_id(engine);
    // N06: Detect logout / account transitions synchronously before any cache lookup, and
    // snapshot `(auth_start_gen, auth_start_account)` BEFORE any network `.await` so a logout or
    // account switch mid-flight causes this in-flight authorization to be rejected!
    let _ = assist.sync_account_identity(current_account_id.as_deref());
    streaming.sync_account_identity(current_account_id.as_deref());
    let auth_start_gen = assist.account_generation();
    let auth_start_account = current_account_id.clone();

    let active_assist =
        assist.active_redeemed_grant_for_account(current_account_id.as_deref(), target, now);
    let device_views = engine.device_views();

    // C02: Strictly verified SPKI anchor only (NO unverified LAN discovery fallback!).
    let expected_spki = resolve_verified_target_spki(
        target,
        trust_store,
        active_assist.as_ref(),
        auth_state.authenticated,
        &device_views,
    )?;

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

    // C12 + N06 fast path: FIRST check if ANY account-bound live cached `AuthorizedBusHandle`
    // for `(current_account_id, target, assist_session_id)` ALREADY satisfies ALL desired tool
    // flags -> reuse directly (0 extra `/consume`, 0 extra Control Server grant requests)!
    if let Some(ref assist_resp) = active_assist {
        let assist_sid = assist_resp.grant.session_id;
        let desired_tools = requested_permissions
            .tools
            .intersect(&assist_resp.grant.allowed_permissions.tools);
        if desired_tools.allows_stream(stream_kind) {
            for _ in 0..MAX_CACHED_BUS_HANDLES_PER_ASSIST {
                if assist.account_generation() != auth_start_gen
                    || current_authenticated_account_id(engine) != auth_start_account
                {
                    return Err(
                        "账号身份在授权期间已变更，拒绝复用旧账号总线会话".to_string(),
                    );
                }
                let Some((cached_bus, cached_bus_sid, cached_perms)) = assist
                    .get_cached_assist_bus_handle_for_stream(
                        auth_start_account.as_deref(),
                        assist_sid,
                        target,
                        stream_kind,
                        desired_tools,
                        now,
                    )
                else {
                    break;
                };
                if let Ok(logical_stream) = cached_bus.client.open_stream(stream_kind).await {
                    if assist.account_generation() != auth_start_gen
                        || current_authenticated_account_id(engine) != auth_start_account
                    {
                        drop(logical_stream);
                        drop(cached_bus);
                        return Err(
                            "账号身份在授权期间已变更，拒绝复用旧账号总线会话".to_string(),
                        );
                    }
                    return Ok((cached_bus, logical_stream, cached_bus_sid, cached_perms));
                }
                // Evict ONLY the broken handle without disturbing healthy sibling bus handles (N06).
                assist.remove_single_cached_bus_handle(assist_sid, cached_bus_sid);
            }
        }
    }

    // Check if the redeemed single-use assist token was ALREADY consumed — either by media-first
    // (`streaming`) OR by an earlier bus-first tool session (`assist.has_consumed_original_assist_token`) (C12).
    let consumed_assist = active_assist.as_ref().and_then(|assist_resp| {
        let sid = assist_resp.grant.session_id;
        streaming
            .consumed_assist_grant_for_account(current_account_id.as_deref(), sid, now)
            .or_else(|| {
                streaming
                    .consumed_assist_grant_for_target(current_account_id.as_deref(), target, now)
                    .filter(|c| c.session_id == sid)
            })
    });
    let consumed_by_bus = active_assist
        .as_ref()
        .is_some_and(|a| assist.has_consumed_original_assist_token(a.grant.session_id));

    // C03 + C12 + N01 + I14: Resolve/acquire the real scoped `SessionGrant` FIRST (with honest
    // `view_only = requested.view && !requested.input`) BEFORE calling `engine.prepare_route`!
    let prefs_snapshot = prefs.get();
    let target_owned = target.to_string();
    let cert_pem = client_id.cert_pem().to_string();
    let unique_id = client_id.unique_id().to_string();
    let local_name = local_host.device_name.clone();
    let local_spki_for_req = local_spki.clone();
    let auth_plan = resolve_bus_authorization_plan_with_consumed_flags(
        target,
        stream_kind,
        requested_permissions,
        &local_spki,
        engine.auth_policy(),
        auth_state.authenticated,
        trust_store,
        active_assist.as_ref(),
        consumed_assist.as_ref(),
        consumed_by_bus,
        &prefs_snapshot,
        now,
        move |req_perm| async move {
            let session_req = build_scoped_tool_session_request(
                target_owned,
                req_perm,
                cert_pem,
                unique_id,
                local_name,
                local_spki_for_req,
            );
            let (grant, _) = engine.request_session_grant(&session_req).await?;
            Ok(grant)
        },
    )
    .await?;

    // I14 + C12: Register `(session_id, controller_spki, effective_expires_at)` with the relay
    // ticket provider BEFORE route preparation so relay tickets always bind to the exact authorized
    // session and cap tunnel lifetime to `effective_expires_at`!
    engine.register_relay_session_context_with_expiry(
        target,
        auth_plan.session_id,
        local_spki.clone(),
        auth_plan.effective_expires_at,
    );

    // C12 + I14: For cross-account WAN remote assist hosts (absent from `device_views()`), route
    // directly through `active_assist.grant.candidates` (+ optional live `/api/v1/relay/candidates`)
    // and `prepare_route_with_candidates` so `UnifiedRouteSelector` reaches `P2pRelayTransport`!
    let mut prepared = if let Some(ref assist_resp) = active_assist {
        let mut candidates = assist_resp.grant.candidates.clone();
        if auth_state.authenticated && !auth_state.server_url.trim().is_empty() {
            if let Ok(Some(token)) = streaming.load_access_token() {
                if let Ok(remote_cands) =
                    fetch_relay_candidates_http(&auth_state.server_url, &token, target).await
                {
                    for cand in remote_cands {
                        if !candidates.iter().any(|c| {
                            c.candidate_type == cand.candidate_type && c.addr == cand.addr
                        }) {
                            candidates.push(cand);
                        }
                    }
                }
            }
        }
        engine
            .prepare_route_with_candidates(
                target,
                &expected_spki,
                candidates,
                auth_state.authenticated,
            )
            .await
            .map_err(|err| {
                format!("解析远程协助目标设备 {target} 路由失败（设备可能离线或中转不可达）: {err}")
            })?
    } else if auth_state.authenticated {
        engine
            .prepare_route_with_candidates(target, &expected_spki, Vec::new(), true)
            .await
            .map_err(|err| format!("解析目标设备 {target} 路由失败（设备可能离线或未配对）: {err}"))?
    } else {
        engine
            .prepare_route(target)
            .await
            .map_err(|err| format!("解析目标设备 {target} 路由失败（设备可能离线或未配对）: {err}"))?
    };

    let client = match BusClient::connect_pinned(&prepared, &identity_ref, &expected_spki).await {
        Ok(c) => c,
        Err(first_err)
            if auth_state.authenticated
                && prepared.kind != linkpulse_core::transport::RouteKind::Relay
                && matches!(
                    first_err,
                    FoundationError::Transport(_) | FoundationError::Io(_)
                ) =>
        {
            // F1: If direct/mesh TCP transport dial failed (never on TLS SPKI pin mismatch /
            // Unauthorized!), retry once via pure Relay (`P2pRelayTransport` / `/api/v1/relay/ticket`)!
            let relay_only = engine
                .prepare_relay_only_route(target, &expected_spki)
                .await
                .map_err(|_| format!("连接目标设备 :48191 TLS 1.3 业务总线失败: {first_err}"))?;
            let c = BusClient::connect_pinned(&relay_only, &identity_ref, &expected_spki)
                .await
                .map_err(|err| format!("连接目标设备 :48191 TLS 1.3 业务总线失败: {err}"))?;
            prepared = relay_only;
            c
        }
        Err(err) => return Err(format!("连接目标设备 :48191 TLS 1.3 业务总线失败: {err}")),
    };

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
        } => effective_permissions,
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

    // I14: Wrap `(client, control, prepared)` together immediately after `AuthorizeSession`
    // succeeds so `PreparedRoute.lease` (`RouteLease`) stays alive across `open_stream`.
    let bus_handle = Arc::new(AuthorizedBusHandle {
        client,
        _control: control,
        _prepared_route: prepared,
    });

    // N06: Re-verify BOTH `assist.account_generation()` AND live `engine.auth_state()` account
    // identity immediately after `.await`ing network `prepare_route` / `connect` / `authorize_session`.
    // If logout or an account switch happened mid-flight, drop `bus_handle` immediately (releasing
    // its `RouteLease` and closing the TLS connection), revoke local authority state, and fail
    // closed WITHOUT inserting into `assist_bus_handles` or `tracked_child_bus_sessions`!
    if assist.account_generation() != auth_start_gen
        || current_authenticated_account_id(engine) != auth_start_account
    {
        drop(bus_handle);
        let _ = SessionAuthority::revoke_session(
            engine.session_authority().as_ref(),
            auth_plan.session_id,
            &local_spki,
            "账号身份在授权期间已变更，拒绝缓存旧账号总线会话",
        )
        .await;
        return Err("账号身份在授权期间已变更，拒绝缓存旧账号总线会话".to_string());
    }

    // C12 + N06 + N15: Record single-use assist token consumption AND cache/track the authorized
    // child `bus_session_id` IMMEDIATELY after `AuthorizeSession` succeeds — BEFORE fallible
    // `open_stream(stream_kind)` — atomically verifying `account_generation == auth_start_gen`
    // under the `AssistInner` mutex so a mid-flight logout/account-switch can NEVER cache stale
    // handles or discard evicted session IDs!
    let mut cached_assist_sid: Option<Uuid> = None;
    if auth_plan.used_assist_grant {
        if let Some(ref assist_resp) = active_assist {
            let assist_sid = auth_plan
                .assist_session_id
                .unwrap_or(assist_resp.grant.session_id);
            let cache_expires_at = auth_plan
                .effective_expires_at
                .unwrap_or(assist_resp.grant.expires_at)
                .min(assist_resp.grant.expires_at);
            if let Err(err) = assist.cache_assist_bus_handle_for_generation(
                auth_start_gen,
                auth_start_account.as_deref(),
                assist_sid,
                auth_plan.session_id,
                target,
                Arc::clone(&bus_handle),
                effective_permissions,
                cache_expires_at,
            ) {
                drop(bus_handle);
                let _ = SessionAuthority::revoke_session(
                    engine.session_authority().as_ref(),
                    auth_plan.session_id,
                    &local_spki,
                    "账号身份在授权期间已变更，拒绝缓存旧账号总线会话",
                )
                .await;
                return Err(err);
            }
            if !auth_plan.consumed_fresh_tool_grant
                && assist.mark_original_assist_token_consumed_for_generation(
                    auth_start_gen,
                    auth_start_account.as_deref(),
                    assist_sid,
                )
                && current_authenticated_account_id(engine) == auth_start_account
            {
                let account_id = auth_start_account.clone().unwrap_or_default();
                streaming.record_consumed_assist_grant(VerifiedConsumedGrant {
                    session_id: assist_sid,
                    account_id,
                    target_device_id: target.to_string(),
                    controller_spki_sha256: local_spki.clone(),
                    expires_at: cache_expires_at,
                    proof_signature: format!("consumed:{assist_sid}:{local_spki}"),
                    allowed_permissions: assist_resp.grant.allowed_permissions,
                    consumed_by_media: false,
                });
            }
            cached_assist_sid = Some(assist_sid);
        }
    }

    if !effective_permissions.tools.allows_stream(stream_kind) {
        return Err(format!(
            "对端会话未授予 {:?} 工具权限，已按最小权限原则拒绝",
            stream_kind
        ));
    }

    let logical_stream = match bus_handle.client.open_stream(stream_kind).await {
        Ok(stream) => stream,
        Err(err) => {
            // Drop the unusable handle from the reusable cache (releasing its RouteLease) while
            // preserving `tracked_child_bus_sessions` + consumed-token state recorded above (C12).
            if let Some(assist_sid) = cached_assist_sid {
                assist.remove_single_cached_bus_handle(assist_sid, auth_plan.session_id);
            }
            return Err(format!("打开 :48191 {:?} 工具流失败: {err}", stream_kind));
        }
    };

    // N06: Final post-`open_stream` generation & live account check before returning the stream!
    if assist.account_generation() != auth_start_gen
        || current_authenticated_account_id(engine) != auth_start_account
    {
        drop(logical_stream);
        if let Some(assist_sid) = cached_assist_sid {
            assist.remove_single_cached_bus_handle(assist_sid, auth_plan.session_id);
        }
        drop(bus_handle);
        let _ = SessionAuthority::revoke_session(
            engine.session_authority().as_ref(),
            auth_plan.session_id,
            &local_spki,
            "账号身份在授权期间已变更，拒绝使用旧账号总线会话",
        )
        .await;
        return Err("账号身份在授权期间已变更，拒绝缓存旧账号总线会话".to_string());
    }

    Ok((
        bus_handle,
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
) -> Result<(Arc<AuthorizedBusHandle>, BusStream, Uuid, SessionPermission), String> {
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

/// Live authorized hosted session context required to unlock the host send-float overlay (I18).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HostedSendFloatSession {
    pub(crate) session_id: Uuid,
    pub(crate) peer_device_id: String,
    pub(crate) peer_spki_sha256: String,
    pub(crate) effective_permissions: SessionPermission,
    pub(crate) verified_source: HostedSendFloatSessionSource,
}

/// Evaluated host send-float gate result carrying an authoritative non-nil `session_id` and
/// verified `peer_device_id` (NEVER an Apollo engine client UUID, local unredeemed assist ticket,
/// or candidate-ID fallback) (I18).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HostedSendFloatGateDecision {
    pub(crate) session_id: Option<Uuid>,
    pub(crate) peer_device_id: Option<String>,
    pub(crate) file_upload_granted: bool,
}

/// Merges Control-Server-pushed `AssistSessionActivated` entries with live authorized `:48191`
/// bus sessions by **INTERSECTING** `effective_permissions` (`assist_perms.intersect(&bus_perms)`)
/// whenever entries match by `session_id` OR constant-time normalized `peer_spki_sha256` (I18).
///
/// NEVER deduplicates by `session_id` while discarding narrower `LiveAuthorizedBus` permissions!
pub(crate) fn merge_hosted_send_float_sessions(
    assist_sessions: Vec<ActiveHostedAssistSession>,
    bus_sessions: Vec<LiveAuthorizedBusSession>,
) -> Vec<HostedSendFloatSession> {
    let mut merged: Vec<HostedSendFloatSession> = assist_sessions
        .into_iter()
        .filter(|a| !a.session_id.is_nil())
        .map(|a| HostedSendFloatSession {
            session_id: a.session_id,
            peer_device_id: a.controller_device_id,
            peer_spki_sha256: a.controller_spki_sha256,
            effective_permissions: a.allowed_permissions,
            verified_source: a.source,
        })
        .collect();

    for bus_sess in bus_sessions {
        if bus_sess.session_id.is_nil() {
            continue;
        }
        let norm_bus_spki = normalize_spki_sha256(&bus_sess.peer_spki_sha256).ok();
        let mut matched_same_session_id = false;
        let mut narrowed_bus_perms = bus_sess.effective_permissions;

        for existing in &mut merged {
            let same_sid = existing.session_id == bus_sess.session_id;
            let same_spki = norm_bus_spki.as_deref().is_some_and(|bs| {
                normalize_spki_sha256(&existing.peer_spki_sha256)
                    .is_ok_and(|es| verify_spki_sha256_constant_time(&es, bs))
            });
            if same_sid || same_spki {
                existing.effective_permissions = existing
                    .effective_permissions
                    .intersect(&bus_sess.effective_permissions);
                narrowed_bus_perms =
                    narrowed_bus_perms.intersect(&existing.effective_permissions);
                if same_sid {
                    matched_same_session_id = true;
                }
            }
        }

        if !matched_same_session_id {
            merged.push(HostedSendFloatSession {
                session_id: bus_sess.session_id,
                peer_device_id: bus_sess.peer_device_id,
                peer_spki_sha256: bus_sess.peer_spki_sha256,
                effective_permissions: narrowed_bus_perms,
                verified_source: HostedSendFloatSessionSource::LiveAuthorizedBus,
            });
        }
    }

    merged
}

/// Strictly evaluates whether a VERIFIED live authorized hosted session holds directional
/// `file_upload` permission for showing the host-side send-float overlay (I18).
///
/// Security invariants:
/// - ZERO unredeemed local assist ticket fallback & ZERO trust-cap fallback!
/// - Requires a LIVE `connected == true` engine client with exact constant-time SPKI match AND
///   verified peer identity:
///   - When `trust_store.get_controller_by_spki(spki)` exists, enforces exact match with the
///     persisted `client_device_id` (rejecting spoofed/mismatched strings!).
///   - When `TrustStore` has NO mapping, `LiveAuthorizedBus` ALWAYS fails closed (ZERO candidate-ID
///     fallback), and `AssistSessionActivated` is accepted ONLY when bound to a live connected
///     `PairedEngineClient` with exact SPKI match (never an empty/disconnected client or Apollo
///     engine `client.uuid`)!
/// - When BOTH `AssistSessionActivated` AND `LiveAuthorizedBus` entries exist for the same
///   `session_id` OR same `peer_spki_sha256`, **INTERSECTS** their `effective_permissions`
///   (`assist_perms.intersect(&bus_perms)`) so narrower live `:48191` bus permissions ALWAYS narrow
///   broader `AssistSessionActivated` grants!
/// - NEVER grants visibility based on `file_download` alone or legacy `client.permission.file_transfer`.
/// - Intersects live `effective_permissions.tools.file_upload` with any persisted `TrustStore` cap.
pub(crate) fn evaluate_hosted_send_float_file_upload_grant(
    connected_clients: &[PairedEngineClient],
    trust_store: &TrustStore,
    live_authorized_sessions: &[HostedSendFloatSession],
) -> HostedSendFloatGateDecision {
    if live_authorized_sessions.is_empty() {
        return HostedSendFloatGateDecision {
            session_id: None,
            peer_device_id: None,
            file_upload_granted: false,
        };
    }

    for client in connected_clients.iter().filter(|c| c.connected) {
        let Some(spki) = client
            .spki_sha256
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let Ok(norm_client_spki) = normalize_spki_sha256(spki) else {
            continue;
        };

        // Collect ALL live sessions matching this connected client's exact SPKI so narrower live
        // `:48191` bus sessions ALWAYS intersect with any broader `AssistSessionActivated` entry!
        let matching_sessions: Vec<&HostedSendFloatSession> = live_authorized_sessions
            .iter()
            .filter(|sess| {
                !sess.session_id.is_nil()
                    && !sess.peer_device_id.trim().is_empty()
                    && normalize_spki_sha256(&sess.peer_spki_sha256)
                        .is_ok_and(|s| verify_spki_sha256_constant_time(&s, &norm_client_spki))
            })
            .collect();
        if matching_sessions.is_empty() {
            continue;
        }

        // Compute the trust-store cap once for this verified SPKI.
        let trust_cap_allows = trust_store
            .controller_session_permission_cap(&norm_client_spki)
            .map(|cap| cap.tools.file_upload)
            .unwrap_or(true);
        if !trust_cap_allows {
            continue;
        }

        let trusted_ctrl = trust_store
            .get_controller_by_spki(&norm_client_spki)
            .filter(|ctrl| !ctrl.client_device_id.trim().is_empty());

        for live in &matching_sessions {
            let verified_peer_id = match trusted_ctrl.as_ref() {
                Some(ctrl) => {
                    if live.peer_device_id.trim() != ctrl.client_device_id.trim() {
                        continue;
                    }
                    ctrl.client_device_id.clone()
                }
                None => match live.verified_source {
                    HostedSendFloatSessionSource::AssistSessionActivated => {
                        let verified_ctrl_id = live.peer_device_id.trim();
                        if verified_ctrl_id.is_empty() || verified_ctrl_id == client.uuid.trim() {
                            continue;
                        }
                        verified_ctrl_id.to_string()
                    }
                    HostedSendFloatSessionSource::LiveAuthorizedBus => {
                        // Missing trust mapping MUST fail closed (ZERO candidate-ID fallback!).
                        continue;
                    }
                },
            };

            // I18: Intersect with EVERY matching session sharing the same `session_id` OR any
            // `LiveAuthorizedBus` entry for the same `peer_spki_sha256` (so narrower `:48191`
            // live bus permissions ALWAYS narrow broader `AssistSessionActivated` permissions!).
            let mut effective = live.effective_permissions;
            for other in &matching_sessions {
                let same_sid = other.session_id == live.session_id;
                let bus_narrows_assist = live.verified_source
                    == HostedSendFloatSessionSource::AssistSessionActivated
                    && other.verified_source == HostedSendFloatSessionSource::LiveAuthorizedBus;
                let assist_narrows_bus = live.verified_source
                    == HostedSendFloatSessionSource::LiveAuthorizedBus
                    && other.verified_source
                        == HostedSendFloatSessionSource::AssistSessionActivated;
                if same_sid || bus_narrows_assist || assist_narrows_bus {
                    effective = effective.intersect(&other.effective_permissions);
                }
            }

            if effective.tools.file_upload {
                return HostedSendFloatGateDecision {
                    session_id: Some(live.session_id),
                    peer_device_id: Some(verified_peer_id),
                    file_upload_granted: true,
                };
            }
        }
    }

    HostedSendFloatGateDecision {
        session_id: None,
        peer_device_id: None,
        file_upload_granted: false,
    }
}

/// Verifies that an incoming `AssistSessionActivated` record matches a live `connected == true`
/// engine client by constant-time SPKI comparison AND satisfies `TrustStore` controller identity
/// binding (rejecting unverified SPKIs, spoofed device IDs, or Apollo engine `client.uuid`) (I18).
fn verify_hosted_activation_identity(
    connected_clients: &[PairedEngineClient],
    trust_store: &TrustStore,
    rec: &ActiveHostedAssistSession,
) -> bool {
    if rec.session_id.is_nil() || rec.controller_device_id.trim().is_empty() {
        return false;
    }
    let Ok(norm_rec_spki) = normalize_spki_sha256(&rec.controller_spki_sha256) else {
        return false;
    };
    for client in connected_clients.iter().filter(|c| c.connected) {
        let Some(spki) = client
            .spki_sha256
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let Ok(norm_client_spki) = normalize_spki_sha256(spki) else {
            continue;
        };
        if !verify_spki_sha256_constant_time(&norm_rec_spki, &norm_client_spki) {
            continue;
        }
        let trusted_ctrl = trust_store
            .get_controller_by_spki(&norm_client_spki)
            .filter(|ctrl| !ctrl.client_device_id.trim().is_empty());
        match trusted_ctrl {
            Some(ctrl) => {
                if rec.controller_device_id.trim() == ctrl.client_device_id.trim() {
                    return true;
                }
            }
            None => {
                let verified_ctrl_id = rec.controller_device_id.trim();
                if !verified_ctrl_id.is_empty() && verified_ctrl_id != client.uuid.trim() {
                    return true;
                }
            }
        }
    }
    false
}

async fn refresh_live_send_float_gate_with_handles(
    engine: &LinkPulseEngine,
    host_control: &dyn HostControlContract,
    trust_store: &TrustStore,
    business: &BusinessRuntime,
    app_handle: Option<&AppHandle>,
) {
    let prefs = business.prefs.get();
    business
        .send_float
        .sync_drag_drop_enabled(prefs.drag_drop_float_enabled, app_handle);

    // Opportunistic sweep alongside the always-on periodic reaper.
    let _ = reap_expired_assist_sessions(&business.reaper_shared, Utc::now()).await;

    let allow_remote = engine.local_host_state().allow_remote;
    if !allow_remote {
        business
            .send_float
            .on_session_ended_or_revoked(false, app_handle);
        return;
    }

    let Ok(host_status) = host_control.status().await else {
        business
            .send_float
            .on_session_ended_or_revoked(false, app_handle);
        return;
    };

    if !host_status.allow_remote || host_status.active_sessions == 0 {
        business
            .send_float
            .on_session_ended_or_revoked(false, app_handle);
        return;
    }

    let clients = host_control.list_clients().await.unwrap_or_default();
    // I18: Merge Control-Server-pushed `AssistSessionActivated` AND live authorized `:48191` bus
    // sessions via permission intersection (`assist_perms ∩ bus_perms`), NEVER discarding narrower
    // bus permissions and NEVER reading unredeemed local assist tickets!
    let active_hosted = business.assist.active_hosted_sessions(Utc::now());
    let live_sessions = merge_hosted_send_float_sessions(
        active_hosted.clone(),
        engine.active_hosted_bus_sessions(),
    );
    // I18: Persist any newly observed bus-narrowing `file_upload = false` downgrade onto
    // `live_hosted_sessions` immediately so disconnecting the narrower bus later can NEVER
    // silently restore a downgraded upload grant without a fresh valid activation!
    for hosted in &active_hosted {
        if hosted.allowed_permissions.tools.file_upload {
            let still_allowed = live_sessions.iter().any(|merged| {
                merged.session_id == hosted.session_id
                    && merged.effective_permissions.tools.file_upload
            });
            if !still_allowed {
                business
                    .assist
                    .downgrade_hosted_session_file_upload(hosted.session_id);
            }
        }
    }
    let decision =
        evaluate_hosted_send_float_file_upload_grant(&clients, trust_store, &live_sessions);

    let has_live_authorized = host_status.active_sessions > 0
        && decision.session_id.is_some_and(|sid| !sid.is_nil())
        && decision
            .peer_device_id
            .as_deref()
            .is_some_and(|p| !p.trim().is_empty());

    business.send_float.sync_hosted_session(
        has_live_authorized,
        if has_live_authorized {
            decision.session_id
        } else {
            None
        },
        if has_live_authorized {
            decision.peer_device_id
        } else {
            None
        },
        has_live_authorized && decision.file_upload_granted,
        false,
        app_handle,
    );
}

async fn refresh_live_send_float_gate(state: &DesktopState, app_handle: &AppHandle) {
    state
        .business
        .bind_runtime_handles(state, Some(app_handle.clone()));
    refresh_live_send_float_gate_with_handles(
        &state.engine,
        state.host_control.as_ref(),
        &state.trust_store,
        &state.business,
        Some(app_handle),
    )
    .await;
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

async fn fetch_relay_candidates_http(
    server_base: &str,
    access_token: &str,
    target_device_id: &str,
) -> Result<Vec<linkpulse_proto::ConnectionCandidate>, String> {
    let base = server_base.trim().trim_end_matches('/');
    let target = target_device_id.trim();
    if base.is_empty() || access_token.trim().is_empty() || target.is_empty() {
        return Ok(Vec::new());
    }
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()
        .map_err(|err| format!("初始化 HTTP 客户端失败: {err}"))?;
    let resp = http
        .get(format!("{base}/api/v1/relay/candidates/{target}"))
        .bearer_auth(access_token)
        .send()
        .await
        .map_err(|err| format!("获取目标设备中转候选失败: {err}"))?;
    if !resp.status().is_success() {
        return Ok(Vec::new());
    }
    #[derive(Deserialize)]
    struct RelayCandidatesPayload {
        #[serde(default)]
        candidates: Vec<linkpulse_proto::ConnectionCandidate>,
    }
    let parsed: RelayCandidatesPayload = resp
        .json()
        .await
        .map_err(|err| format!("解析中转候选响应失败: {err}"))?;
    Ok(parsed.candidates)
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

#[derive(Debug, Deserialize)]
struct RemoteRevokeAssistAck {
    assist_id: Uuid,
    revoked: bool,
}

async fn assist_revoke_remote_http(
    server_base: &str,
    access_token: &str,
    assist_id: Uuid,
    reason: &str,
) -> Result<(), String> {
    let base = server_base.trim().trim_end_matches('/');
    if base.is_empty() {
        return Err("未配置控制服务器地址，无法撤销远端协助票据".to_string());
    }
    if access_token.trim().is_empty() {
        return Err("缺少账号登录凭据（Bearer Token），无法确认远端协助票据撤销".to_string());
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

    // N02: NEVER accept HTTP 404 (or any non-2xx) as acknowledged revocation!
    // The server also returns 404 for another account's ticket or mismatched account state.
    if !resp.status().is_success() {
        let status = resp.status().as_u16();
        let body = resp.text().await.unwrap_or_default();
        return Err(format!(
            "控制服务器未确认撤销协助票据（HTTP {status}）{}",
            if body.trim().is_empty() {
                String::new()
            } else {
                format!(": {}", body.trim())
            }
        ));
    }

    // Require an explicit matching `{ assist_id, revoked: true }` JSON acknowledgment body!
    let ack: RemoteRevokeAssistAck = resp.json().await.map_err(|err| {
        format!("解析控制服务器协助票据撤销确认响应失败（拒绝无有效 JSON 确认）: {err}")
    })?;
    if ack.assist_id != assist_id || !ack.revoked {
        return Err(format!(
            "控制服务器返回的撤销确认与目标 assist_id 不匹配或 revoked != true（expected={assist_id}, got={}, revoked={}）",
            ack.assist_id, ack.revoked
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
        let req_perm = SessionPermission::tools_only(ToolPermission {
            terminal: true,
            ..ToolPermission::none()
        });
        let (bus_handle, stream, bus_session_id, _) = connect_authorized_remote_bus(
            &parsed.target_device_id,
            BusStreamKind::Terminal,
            req_perm,
            &state,
        )
        .await?;
        state
            .business
            .terminals
            .open_remote_bus_terminal(parsed, bus_handle, stream, bus_session_id, app_handle)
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

    let req_perm = SessionPermission::tools_only(ToolPermission {
        port_mapping: true,
        ..ToolPermission::none()
    });
    let (bus_handle, stream, bus_session_id, _) = connect_authorized_remote_bus(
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
            Some(bus_handle),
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

/// Builds the scoped `:48191` clipboard subscription permission request (I09):
/// ALWAYS includes `file_download: true` alongside `clipboard_read`/`clipboard_write` so remote
/// `ClipboardModule` accepts `FileRequest` pulls on the live subscription stream!
pub(crate) fn clipboard_subscription_permissions(include_file_upload: bool) -> SessionPermission {
    SessionPermission::tools_only(ToolPermission {
        clipboard_read: true,
        clipboard_write: true,
        file_download: true,
        file_upload: include_file_upload,
        ..ToolPermission::none()
    })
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
        let req_perm = clipboard_subscription_permissions(false);
        let (bus_handle, stream, bus_session_id, effective_perms) = connect_authorized_remote_bus(
            &target_device_id,
            BusStreamKind::Clipboard,
            req_perm,
            &state,
        )
        .await?;
        if !effective_perms.tools.clipboard_write {
            return Err("对端会话未授予剪贴板写入权限 (clipboard_write)".to_string());
        }
        state
            .business
            .clipboard
            .attach_subscription_stream_with_context(
                target_device_id.clone(),
                local_id.clone(),
                stream,
                Some(bus_handle),
                Some(bus_session_id),
                effective_perms,
                Some(Arc::clone(&state.business.transfers)),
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

    let receive_root = state.business.transfers.resolve_receive_root().ok();
    let files_with_paths = resolve_local_offer_paths(receive_root.as_deref(), &files);
    let is_local = is_local_device_target(&target_device_id, &state);

    // I09: Register local file offers on host-side `:48191` `ClipboardModule` for active hosted
    // bus sessions so remote peers requesting those files via `FileRequest` succeed cleanly!
    let hosted_bus_sessions = state.engine.active_hosted_bus_sessions();
    let _ = register_host_clipboard_local_offers(
        &state.business.host_clipboard,
        &hosted_bus_sessions,
        Some(&state.trust_store),
        &target_device_id,
        is_local,
        &files_with_paths,
    );

    if is_local {
        state
            .business
            .clipboard
            .commit_local_file_offer_with_paths(&target_device_id, seq, files_with_paths);
        return Ok(());
    }

    let local_id = state.engine.local_host_state().device_id;
    if !state
        .business
        .clipboard
        .has_live_subscription_with_file_upload(&target_device_id)
    {
        let req_perm = clipboard_subscription_permissions(true);
        let (bus_handle, stream, bus_session_id, effective_perms) = connect_authorized_remote_bus(
            &target_device_id,
            BusStreamKind::Clipboard,
            req_perm,
            &state,
        )
        .await?;
        if !effective_perms.tools.clipboard_write {
            return Err("对端会话未授予剪贴板写入权限 (clipboard_write)".to_string());
        }
        state
            .business
            .clipboard
            .attach_subscription_stream_with_context(
                target_device_id.clone(),
                local_id.clone(),
                stream,
                Some(bus_handle),
                Some(bus_session_id),
                effective_perms,
                Some(Arc::clone(&state.business.transfers)),
                Some(app_handle),
            );
    }

    // Stage local offered paths BEFORE sending `FileOffer` so an immediate inbound `FileRequest`
    // from the remote peer never races; restore previous map if sending/ACK fails (I09).
    let prev_paths = state
        .business
        .clipboard
        .stage_local_file_offer_paths(&target_device_id, &files_with_paths);

    if let Err(err) = state
        .business
        .clipboard
        .send_and_await_ack(
            &target_device_id,
            seq,
            ClipboardMessage::FileOffer {
                origin_device_id: local_id,
                seq,
                files,
            },
        )
        .await
    {
        state
            .business
            .clipboard
            .restore_local_file_offer_paths(&target_device_id, prev_paths);
        return Err(err);
    }

    state
        .business
        .clipboard
        .commit_local_file_offer_with_paths(&target_device_id, seq, files_with_paths);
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

    let bound_session_id = state
        .business
        .clipboard
        .active_bus_binding(&target_device_id)
        .map(|(_, sid, _)| sid)
        .or_else(|| {
            state
                .business
                .clipboard
                .active_bus_session_id(&target_device_id)
        })
        .or_else(|| {
            state
                .streaming
                .active_descriptor()
                .filter(|d| d.target_device_id == target_device_id.trim())
                .map(|d| d.session_id)
        });

    request_clipboard_files_and_enqueue(
        &state.business.clipboard,
        &state.business.transfers,
        &state.data_dir,
        &target_device_id,
        descriptor_ids,
        &local_dir,
        bound_session_id,
        Some(&state),
        Some(app_handle),
    )
    .await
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

    let req_perm = SessionPermission::tools_only(ToolPermission {
        file_download: true,
        ..ToolPermission::none()
    });
    // I14: Keep `_bus_handle` (and its `PreparedRoute`/`RouteLease`) alive for the entire RPC!
    let (_bus_handle, mut stream, _session_id, effective_perms) = connect_authorized_remote_bus(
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
    let current_account_id = current_authenticated_account_id(&state.engine);
    if !is_local_device_target(target, &state) {
        let active_matches = state
            .streaming
            .active_descriptor()
            .is_some_and(|d| d.target_device_id == target);
        let active_assist = state.business.assist.active_redeemed_grant_for_account(
            current_account_id.as_deref(),
            target,
            Utc::now(),
        );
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

    let bound_session_id = state
        .streaming
        .active_descriptor()
        .filter(|d| d.target_device_id == target)
        .map(|d| d.session_id)
        .or_else(|| {
            state
                .business
                .assist
                .active_redeemed_grant_for_account(
                    current_account_id.as_deref(),
                    target,
                    Utc::now(),
                )
                .map(|g| g.grant.session_id)
        });

    let (transfer_req, remote_name) = request.into_parts();
    state
        .business
        .transfers
        .enqueue_for_peer_with_session(
            target.to_string(),
            bound_session_id,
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

    let float_gate = state.business.send_float.gate_state();
    let peer_id = float_gate
        .active_peer_id
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "当前被控会话缺少有效的对端标识，已拒绝通过发送浮窗入队".to_string())?;
    let session_id = float_gate
        .session_id
        .filter(|sid| !sid.is_nil())
        .ok_or_else(|| "当前被控会话缺少有效的已认证 session_id，已拒绝通过发送浮窗入队".to_string())?;

    let requests = build_send_float_transfer_requests(paths, "Downloads")?;
    let mut enqueued = Vec::with_capacity(requests.len());

    for req in requests {
        let item = state
            .business
            .transfers
            .enqueue_for_peer_with_session(
                peer_id.clone(),
                Some(session_id),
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
            apply_targeted_assist_session_teardown_full(
                &state.business.reaper_shared,
                info.assist_id,
                info.session_id,
                &info.secondary_bus_session_ids,
                info.target_device_id.as_deref(),
                info.controller_device_id.as_deref(),
                info.controller_spki_sha256.as_deref(),
                info.media_allowed,
                info.is_hosted_session,
                "本机已关闭远程协助开关",
            )
            .await;
            if info.issued_remotely {
                let remote_res = match maybe_token.as_deref() {
                    Some(token) => {
                        assist_revoke_remote_http(
                            &auth_state.server_url,
                            token,
                            info.assist_id,
                            "本机已关闭远程协助开关",
                        )
                        .await
                    }
                    None => Err("缺少账号登录凭据，无法确认远端协助票据撤销".to_string()),
                };
                if let Err(err) = remote_res {
                    state.business.assist.mark_pending_remote_revoke(
                        info.assist_id,
                        "本机已关闭远程协助开关",
                        info.expires_at,
                        err,
                    );
                }
            }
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

/// Authoritatively resolves `controller_spki_sha256` from the desktop controller's persistent
/// `ClientIdentity` (`state.streaming.client_identity().spki_sha256()`) (C12):
/// - If `incoming_spki` is empty -> derives `authoritative_spki` automatically.
/// - If `incoming_spki` is non-empty -> verifies constant-time equality against `authoritative_spki`
///   and fails closed if mismatched (preventing callers from substituting a local host SPKI!).
pub(crate) fn resolve_authoritative_controller_spki(
    incoming_spki: &str,
    authoritative_spki: &str,
) -> Result<String, String> {
    let auth_norm = normalize_spki_sha256(authoritative_spki)
        .map_err(|_| "本机主控端客户端证书 SPKI 指纹无效".to_string())?;
    let trimmed = incoming_spki.trim();
    if trimmed.is_empty() {
        return Ok(auth_norm);
    }
    let incoming_norm = normalize_spki_sha256(trimmed)
        .map_err(|_| "主控端证书 SPKI 指纹格式无效（必须为完整 64 位十六进制）".to_string())?;
    if !verify_spki_sha256_constant_time(&incoming_norm, &auth_norm) {
        return Err(
            "请求中的 controller_spki_sha256 与本机主控端客户端证书 SPKI 不一致（禁止混用本机主机 SPKI），已按 Fail-Closed 拒绝"
                .to_string(),
        );
    }
    Ok(auth_norm)
}

#[tauri::command]
pub(crate) async fn assist_redeem(
    mut request: AssistRedeemRequest,
    state: State<'_, DesktopState>,
) -> Result<AssistRedeemResponse, String> {
    state.business.client_lock.require_unlocked()?;
    state.business.bind_runtime_handles(&state, None);

    let now = Utc::now();
    let _ = run_assist_reaper_sweep_once(&state.business.reaper_shared, now).await;

    // C12: ALWAYS derive `controller_spki_sha256` authoritatively from the persistent controller
    // `ClientIdentity` (rejecting any conflicting non-empty value fail-closed!).
    let authoritative_ctrl_spki = state
        .streaming
        .client_identity()
        .spki_sha256()
        .map_err(|err| format!("获取本机主控端客户端证书 SPKI 指纹失败: {err}"))?;
    request.controller_spki_sha256 = resolve_authoritative_controller_spki(
        &request.controller_spki_sha256,
        &authoritative_ctrl_spki,
    )?;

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
        state
            .business
            .assist
            .store_redeemed_grant_for_account(None, resp.clone());
        state
            .streaming
            .store_redeemed_assist_grant_for_account(None, resp.clone());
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
    let current_account_id = current_authenticated_account_id(&state.engine);

    let parsed = assist_redeem_remote_http(&auth_state.server_url, &token, &request).await?;

    // Store account-bound redeemed grant in BOTH DesktopAssistManager (for :48191 C02/C03/N06 bus
    // & C13 reaper) AND LiveStreamingController (for C12 direct streaming SessionGrant consumption!).
    state
        .business
        .assist
        .store_redeemed_grant_for_account(current_account_id.as_deref(), parsed.clone());
    state
        .streaming
        .store_redeemed_assist_grant_for_account(current_account_id.as_deref(), parsed.clone());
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
    let auth_state = state.engine.auth_state();
    let token_res = state.streaming.load_access_token();

    // N02 + C13 + I16: Immediately sever local bus/media/transfers for this session AND await
    // authoritative Control Server revocation (never discarding HTTP errors while reporting Ok!).
    revoke_assist_ticket_with_remote_sync(
        &state.business.reaper_shared,
        aid,
        "远程协助票据已被主动撤销",
        |remote_aid, reason| async move {
            if !auth_state.authenticated || auth_state.server_url.trim().is_empty() {
                return Err("当前未登录控制服务器，无法确认远端协助票据撤销".to_string());
            }
            let token = token_res?
                .ok_or_else(|| "缺少账号登录凭据（Bearer Token），无法确认远端协助票据撤销".to_string())?;
            assist_revoke_remote_http(&auth_state.server_url, &token, remote_aid, &reason).await
        },
    )
    .await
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

fn desktop_prefs_ipc_value_with_consent(prefs: &DesktopPrefs, trust_store: &TrustStore) -> Value {
    let mut val = prefs.to_ipc_value();
    if let Some(obj) = val.as_object_mut() {
        let consent = trust_store.list_controller_tool_permissions();
        if let Ok(consent_json) = serde_json::to_value(consent) {
            obj.insert("controller_tool_permissions".to_string(), consent_json);
        }
    }
    val
}

#[tauri::command]
pub(crate) async fn desktop_prefs_get(state: State<'_, DesktopState>) -> Result<Value, String> {
    Ok(desktop_prefs_ipc_value_with_consent(
        &state.business.prefs.get(),
        &state.trust_store,
    ))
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

    // C03: Optional host-side explicit tool consent provisioning via TrustStore.
    if let Some(consent_val) = patch.get("controller_tool_consent") {
        let entries: Vec<ControllerToolConsentPatch> = if consent_val.is_array() {
            serde_json::from_value(consent_val.clone())
                .map_err(|err| format!("controller_tool_consent 列表格式无效: {err}"))?
        } else {
            vec![serde_json::from_value(consent_val.clone())
                .map_err(|err| format!("controller_tool_consent 格式无效: {err}"))?]
        };
        for entry in entries {
            sync_controller_tool_consent(
                &state.trust_store,
                &entry.controller_spki_sha256,
                entry.tools,
            )?;
        }
    }

    let updated = state.business.prefs.update_patch(&patch)?;
    crate::tray_lifecycle::set_close_to_tray_preference(Some(updated.close_to_tray));
    state
        .business
        .send_float
        .sync_drag_drop_enabled(updated.drag_drop_float_enabled, Some(&app_handle));
    if !updated.allow_assist {
        let auth_state = state.engine.auth_state();
        let maybe_token = if auth_state.authenticated {
            state.streaming.load_access_token().ok().flatten()
        } else {
            None
        };
        let revoked_entries = state.business.assist.revoke_all();
        for info in revoked_entries {
            apply_targeted_assist_session_teardown_full(
                &state.business.reaper_shared,
                info.assist_id,
                info.session_id,
                &info.secondary_bus_session_ids,
                info.target_device_id.as_deref(),
                info.controller_device_id.as_deref(),
                info.controller_spki_sha256.as_deref(),
                info.media_allowed,
                info.is_hosted_session,
                "偏好设置已关闭远程协助开关",
            )
            .await;
            if info.issued_remotely {
                let remote_res = match maybe_token.as_deref() {
                    Some(token) => {
                        assist_revoke_remote_http(
                            &auth_state.server_url,
                            token,
                            info.assist_id,
                            "偏好设置已关闭远程协助开关",
                        )
                        .await
                    }
                    None => Err("缺少账号登录凭据，无法确认远端协助票据撤销".to_string()),
                };
                if let Err(err) = remote_res {
                    state.business.assist.mark_pending_remote_revoke(
                        info.assist_id,
                        "偏好设置已关闭远程协助开关",
                        info.expires_at,
                        err,
                    );
                }
            }
        }
    }
    Ok(desktop_prefs_ipc_value_with_consent(
        &updated,
        &state.trust_store,
    ))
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
    use linkpulse_core::business::clipboard::MemoryClipboardBackend;
    use linkpulse_core::business::FileTransferModule;
    use linkpulse_core::foundation::auth::{SessionAuthDecision, SessionAuthRequest};
    use linkpulse_core::foundation::tls::generate_self_signed_identity;
    use linkpulse_core::foundation::{BusServer, BusServerConfig, BusTlsServerConfig, BusinessRegistry};
    use linkpulse_core::storage::{CredentialStore, MemoryCredentialStore, PersistedState};
    use linkpulse_core::transport::{RouteKind, RouteLease};
    use linkpulse_core::{TrustedControllerRecord, TrustedHostRecord};
    use linkpulse_proto::{
        CandidateType, ConnectionCandidate, DeviceCapabilities, DeviceInfo, DeviceStatus,
        ForwardMessage, TransferMessage, UserProfile,
    };
    use linkpulse_stream::ClientIdentity;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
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
                lan_ctrl_port: Some(48191),
                host_capabilities: None,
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
                media_spki_sha256: None,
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

        // 5. Offline with TrustStore host entry ALONE (no explicit tool consent) MUST fail closed!
        trust_store
            .upsert_host(TrustedHostRecord {
                device_id: "peer-1".to_string(),
                name: "Peer 1".to_string(),
                os: DeviceOs::Windows,
                spki_sha256: host_spki.to_string(),
                media_spki_sha256: None,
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
        assert!(
            resolve_bus_authorization_plan(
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
            .is_err(),
            "C03: offline LAN trust WITHOUT explicit persisted tool consent MUST fail closed"
        );

        // 6. Provision explicit host-consented tool permission (terminal ONLY!) via sync helper.
        trust_store
            .upsert_controller(TrustedControllerRecord {
                client_device_id: "peer-1".to_string(),
                client_name: "Peer 1".to_string(),
                client_os: DeviceOs::Windows,
                client_spki_sha256: host_spki.to_string(),
                engine_client_uuid: None,
                permission: SessionPermission::control_only().to_media_permission(),
                always_use_virtual_display: false,
                origin: TrustOrigin::LanOtpQr,
                account_id: None,
                trusted_at: now,
                last_seen_at: None,
            })
            .unwrap();
        let consented = sync_controller_tool_consent(
            &trust_store,
            host_spki,
            ToolPermission {
                terminal: true,
                ..ToolPermission::none()
            },
        )
        .expect("provision explicit terminal consent");
        assert!(consented.terminal);
        assert!(!consented.port_mapping);

        // Denied under SameAccountRequired even with local consent!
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

        // Allowed under LanLocalTrust for explicitly consented Terminal tool!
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
        .expect("offline trusted LAN plan with explicit consent");
        assert!(offline_plan.grant_token.is_none());
        assert!(offline_plan.effective_requested_permissions.tools.terminal);

        // Unconsented tool (PortMapping) STILL fails closed under LanLocalTrust!
        let fwd_perm = SessionPermission::tools_only(ToolPermission {
            port_mapping: true,
            ..ToolPermission::none()
        });
        assert!(
            resolve_bus_authorization_plan(
                "peer-1",
                BusStreamKind::Forward,
                fwd_perm,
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
            .is_err(),
            "C03: offline LAN trust MUST intersect with persisted consent and deny unconsented tools"
        );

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
        let backend = Arc::new(MemoryClipboardBackend::new());
        let clip = DesktopClipboardManager::with_backend(Arc::clone(&backend) as Arc<dyn ClipboardBackend>);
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

        // Inbound text ACTUALLY wrote to local ClipboardBackend AND suppresses outbound echo!
        assert_eq!(
            backend.read_text().expect("read memory clipboard").as_deref(),
            Some("from-remote-peer"),
            "I09 violation: inbound TextUpdate MUST write to local ClipboardBackend"
        );
        assert!(matches!(
            clip.plan_outbound_text("peer-a", "from-remote-peer").unwrap(),
            ClipboardOutboundPlan::SuppressedLoop { .. }
        ));

        // Dropping peer stream MUST immediately purge stale remote_offered_files!
        drop(_keep_peer);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while !clip.get_state(Some("peer-a")).pending_files.is_empty()
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            clip.get_state(Some("peer-a")).pending_files.is_empty(),
            "I09 violation: disconnecting peer stream MUST purge remote_offered_files"
        );
        assert!(clip
            .resolve_remote_requested_descriptors("peer-a", &["remote-file-1".to_string()])
            .is_err());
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

        // Client with legacy `permission.file_transfer = true` and Apollo engine UUID "eng-client-1".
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
        let d_legacy = evaluate_hosted_send_float_file_upload_grant(
            std::slice::from_ref(&connected_client),
            &trust_store,
            &[],
        );
        assert!(!d_legacy.file_upload_granted);
        assert!(d_legacy.session_id.is_none());
        assert!(d_legacy.peer_device_id.is_none());

        // Case 2: TrustStore grants `file_upload = true` WITHOUT a live authorized session
        // (trust-cap fallback!) -> MUST FAIL CLOSED!
        trust_store
            .upsert_controller_with_tools(
                TrustedControllerRecord {
                    client_device_id: "ctrl-verified-1".to_string(),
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
                    file_upload: true,
                    ..ToolPermission::none()
                },
            )
            .unwrap();
        let d_trust_cap_only = evaluate_hosted_send_float_file_upload_grant(
            std::slice::from_ref(&connected_client),
            &trust_store,
            &[],
        );
        assert!(
            !d_trust_cap_only.file_upload_granted,
            "I18 violation: trust-cap fallback without a live authorized session MUST fail closed"
        );
        assert!(d_trust_cap_only.session_id.is_none());
        assert!(d_trust_cap_only.peer_device_id.is_none());

        // Case 3: Nil session UUID -> MUST FAIL CLOSED!
        let nil_session = HostedSendFloatSession {
            session_id: Uuid::nil(),
            peer_device_id: "ctrl-verified-1".to_string(),
            peer_spki_sha256: ctrl_spki.to_string(),
            effective_permissions: SessionPermission::tools_only(ToolPermission {
                file_upload: true,
                ..ToolPermission::none()
            }),
            verified_source: HostedSendFloatSessionSource::LiveAuthorizedBus,
        };
        let d_nil = evaluate_hosted_send_float_file_upload_grant(
            std::slice::from_ref(&connected_client),
            &trust_store,
            std::slice::from_ref(&nil_session),
        );
        assert!(!d_nil.file_upload_granted);

        // Case 4: Live session with ONLY `file_download = true, file_upload = false` -> MUST FAIL CLOSED!
        let live_sid = Uuid::new_v4();
        let download_only_session = HostedSendFloatSession {
            session_id: live_sid,
            peer_device_id: "ctrl-verified-1".to_string(),
            peer_spki_sha256: ctrl_spki.to_string(),
            effective_permissions: SessionPermission::tools_only(ToolPermission {
                file_download: true,
                file_upload: false,
                ..ToolPermission::none()
            }),
            verified_source: HostedSendFloatSessionSource::LiveAuthorizedBus,
        };
        let d_dl_only = evaluate_hosted_send_float_file_upload_grant(
            std::slice::from_ref(&connected_client),
            &trust_store,
            std::slice::from_ref(&download_only_session),
        );
        assert!(!d_dl_only.file_upload_granted);

        // Case 5: Live authorized session with real non-nil session_id, verified peer_device_id,
        // matching SPKI, and directional `file_upload = true` -> ALLOWED with verified device ID
        // (NEVER Apollo engine UUID `"eng-client-1"`!).
        let valid_live_session = HostedSendFloatSession {
            session_id: live_sid,
            peer_device_id: "ctrl-verified-1".to_string(),
            peer_spki_sha256: ctrl_spki.to_string(),
            effective_permissions: SessionPermission {
                view: true,
                input: true,
                tools: ToolPermission {
                    file_upload: true,
                    ..ToolPermission::none()
                },
            },
            verified_source: HostedSendFloatSessionSource::LiveAuthorizedBus,
        };
        let d_ok = evaluate_hosted_send_float_file_upload_grant(
            std::slice::from_ref(&connected_client),
            &trust_store,
            std::slice::from_ref(&valid_live_session),
        );
        assert!(d_ok.file_upload_granted);
        assert_eq!(d_ok.session_id, Some(live_sid));
        assert_eq!(d_ok.peer_device_id.as_deref(), Some("ctrl-verified-1"));
        assert_ne!(
            d_ok.peer_device_id.as_deref(),
            Some("eng-client-1"),
            "I18 violation: must never emit Apollo engine client UUID"
        );

        // Case 6: TrustStore revokes `file_upload` cap -> intersection denies live session!
        trust_store
            .set_controller_tool_permission(
                ctrl_spki,
                ToolPermission {
                    file_download: true,
                    file_upload: false,
                    ..ToolPermission::none()
                },
            )
            .unwrap();
        let d_cap_denied = evaluate_hosted_send_float_file_upload_grant(
            std::slice::from_ref(&connected_client),
            &trust_store,
            std::slice::from_ref(&valid_live_session),
        );
        assert!(!d_cap_denied.file_upload_granted);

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

        // Persist verified host SPKI, bus port, and explicit offline file_upload consent (C02 + C03).
        engine
            .trust_store()
            .upsert_host(TrustedHostRecord {
                device_id: "bg-host".to_string(),
                name: "BG Host".to_string(),
                os: DeviceOs::Windows,
                spki_sha256: server_id.spki_sha256.clone(),
                media_spki_sha256: None,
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
        engine
            .trust_store()
            .upsert_controller(TrustedControllerRecord {
                client_device_id: "bg-host".to_string(),
                client_name: "BG Host".to_string(),
                client_os: DeviceOs::Windows,
                client_spki_sha256: server_id.spki_sha256.clone(),
                engine_client_uuid: None,
                permission: SessionPermission::control_only().to_media_permission(),
                always_use_virtual_display: false,
                origin: TrustOrigin::LanOtpQr,
                account_id: None,
                trusted_at: Utc::now(),
                last_seen_at: None,
            })
            .unwrap();
        sync_controller_tool_consent(
            &engine.trust_store(),
            &server_id.spki_sha256,
            ToolPermission {
                file_upload: true,
                ..ToolPermission::none()
            },
        )
        .expect("provision file_upload consent");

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

    #[tokio::test]
    async fn n01_and_c03_authenticated_tool_only_grants_preserve_all_four_tools_without_view_only_collapse() {
        // Production-path test proving tool-only grant requests for ALL FOUR tools
        // (terminal, port_mapping, clipboard, file_transfer) send `view_only: false` and preserve
        // their exact requested tool permissions cleanly via `SessionPermission::resolve_requested`.
        let dir = temp_dir("n01-all4-tools");
        let ctrl_id = Arc::new(ClientIdentity::generate_ephemeral().unwrap());
        let ctrl_spki = ctrl_id.spki_sha256().unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock server");
        let addr = listener.local_addr().expect("addr");
        let observed_requests = Arc::new(Mutex::new(Vec::<SessionRequest>::new()));
        let observed_srv = Arc::clone(&observed_requests);
        let spki_srv = ctrl_spki.clone();

        let (srv_stop_tx, mut srv_stop_rx) = watch::channel(false);
        let srv = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    biased;
                    _ = wait_watch_true(&mut srv_stop_rx) => break,
                    res = listener.accept() => res,
                };
                let Ok((mut sock, _)) = accepted else { break };
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                let mut content_len: Option<usize> = None;
                let mut header_end: Option<usize> = None;
                loop {
                    let n = match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    raw.extend_from_slice(&buf[..n]);
                    if header_end.is_none() {
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = Some(pos + 4);
                            let headers = String::from_utf8_lossy(&raw[..pos]);
                            for line in headers.lines() {
                                if let Some((k, v)) = line.split_once(':') {
                                    if k.trim().eq_ignore_ascii_case("content-length") {
                                        content_len = v.trim().parse::<usize>().ok();
                                    }
                                }
                            }
                            if content_len.unwrap_or(0) == 0 {
                                break;
                            }
                        }
                    }
                    if let (Some(he), Some(cl)) = (header_end, content_len) {
                        if raw.len() >= he + cl {
                            break;
                        }
                    }
                }
                let Some(he) = header_end else { continue };
                let head_line = String::from_utf8_lossy(&raw[..he])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                if !head_line.starts_with("POST /api/v1/sessions ") {
                    let empty = "[]";
                    let http = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        empty.len(),
                        empty
                    );
                    let _ = sock.write_all(http.as_bytes()).await;
                    continue;
                }
                let body_bytes = &raw[he..];
                let req: SessionRequest =
                    serde_json::from_slice(body_bytes).expect("parse SessionRequest JSON");
                // N01: Tool-only requests MUST NEVER send `view_only: true`!
                assert!(
                    !req.view_only,
                    "N01 violation: tool-only SessionRequest sent view_only=true: {req:?}"
                );
                let resolved = SessionPermission::resolve_requested(
                    req.view_only,
                    req.requested_permissions,
                )
                .expect("SessionPermission::resolve_requested must accept tool-only scope");
                observed_srv.lock().unwrap().push(req.clone());

                let grant = SessionGrant {
                    session_id: Uuid::new_v4(),
                    target_device_id: req.target_device_id.clone(),
                    token: format!("lpg_tool_{}", Uuid::new_v4()),
                    expires_at: Utc::now() + ChronoDuration::minutes(5),
                    candidates: vec![ConnectionCandidate {
                        candidate_type: CandidateType::LanIpv4,
                        addr: "127.0.0.1:48189".to_string(),
                        priority: 100,
                    }],
                    controller_spki_sha256: Some(spki_srv.clone()),
                    allowed_permissions: resolved,
                    revoked: false,
                };
                let body = serde_json::to_string(&grant).unwrap();
                let http = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(http.as_bytes()).await;
            }
        });

        let cred_store = Arc::new(MemoryCredentialStore::default());
        cred_store
            .save(&PersistedState {
                server_url: format!("http://{addr}"),
                access_token: Some("jwt-n01-auth".to_string()),
                user: Some(UserProfile {
                    user_id: "user-n01".to_string(),
                    account: "n01@example.com".to_string(),
                    display_name: "N01 Tester".to_string(),
                }),
                allow_remote: false,
                quality: QualityPreset::Balanced,
                device_id: "ctrl-n01".to_string(),
                device_name: Some("Ctrl N01".to_string()),
            })
            .unwrap();

        let mut cfg = linkpulse_core::EngineConfig::new(dir.clone());
        cfg.role = linkpulse_core::DeviceRole::ControllerOnly;
        cfg.enable_mdns = false;
        cfg.enable_udp_discovery = false;
        cfg.enable_lan_pair_server = false;
        cfg.rtt_probe_interval = Duration::from_secs(60);
        let engine = LinkPulseEngine::start_with_store(cfg, cred_store)
            .await
            .expect("start engine");

        let prefs = DesktopPrefs::default();
        let cases = [
            (
                BusStreamKind::Terminal,
                SessionPermission::tools_only(ToolPermission {
                    terminal: true,
                    ..ToolPermission::none()
                }),
            ),
            (
                BusStreamKind::Forward,
                SessionPermission::tools_only(ToolPermission {
                    port_mapping: true,
                    ..ToolPermission::none()
                }),
            ),
            (
                BusStreamKind::Clipboard,
                SessionPermission::tools_only(ToolPermission {
                    clipboard_read: true,
                    clipboard_write: true,
                    ..ToolPermission::none()
                }),
            ),
            (
                BusStreamKind::Transfer,
                SessionPermission::tools_only(ToolPermission {
                    file_upload: true,
                    ..ToolPermission::none()
                }),
            ),
            (
                BusStreamKind::Transfer,
                SessionPermission::tools_only(ToolPermission {
                    file_download: true,
                    ..ToolPermission::none()
                }),
            ),
        ];

        for (kind, req_perm) in cases {
            let engine_ref = &engine;
            let cert_pem = ctrl_id.cert_pem().to_string();
            let unique_id = ctrl_id.unique_id().to_string();
            let spki_req = ctrl_spki.clone();
            let plan = resolve_bus_authorization_plan(
                "host-n01",
                kind,
                req_perm,
                &ctrl_spki,
                RemoteAuthPolicy::SameAccountRequired,
                true,
                &engine.trust_store(),
                None,
                &prefs,
                Utc::now(),
                move |perm| async move {
                    let session_req = build_scoped_tool_session_request(
                        "host-n01".to_string(),
                        perm,
                        cert_pem,
                        unique_id,
                        "Ctrl N01".to_string(),
                        spki_req,
                    );
                    let (grant, _) = engine_ref.request_session_grant(&session_req).await?;
                    Ok(grant)
                },
            )
            .await
            .unwrap_or_else(|e| panic!("N01 tool-only grant for {kind:?} failed: {e}"));

            assert!(plan.grant_token.is_some());
            assert!(!plan.effective_requested_permissions.view);
            assert!(!plan.effective_requested_permissions.input);
            assert_eq!(plan.effective_requested_permissions.tools, req_perm.tools);
            assert!(plan.effective_requested_permissions.tools.allows_stream(kind));
        }

        let _ = srv_stop_tx.send(true);
        srv.await.unwrap();
        assert_eq!(observed_requests.lock().unwrap().len(), 5);
        engine.shutdown().await;
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn n02_and_c13_failed_remote_revoke_cuts_local_returns_err_and_reaper_retries_until_acked() {
        let dir = temp_dir("n02-remote-revoke");
        let runtime = BusinessRuntime::new_with_reaper_interval(dir.clone(), Duration::from_secs(60));
        let authority = Arc::new(RecordingAuthority::new());

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock server");
        let addr = listener.local_addr().expect("addr");
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_srv = Arc::clone(&attempts);
        let (srv_stop_tx, mut srv_stop_rx) = watch::channel(false);

        let srv = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    biased;
                    _ = wait_watch_true(&mut srv_stop_rx) => break,
                    res = listener.accept() => res,
                };
                let Ok((mut sock, _)) = accepted else { break };
                let mut buf = [0u8; 4096];
                let n = match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => continue,
                    Ok(n) => n,
                };
                let req_text = String::from_utf8_lossy(&buf[..n]);
                let first_line = req_text.lines().next().unwrap_or("");
                if first_line.starts_with("POST /api/v1/assist/tickets/")
                    && first_line.contains("/revoke ")
                {
                    let req_aid = first_line
                        .strip_prefix("POST /api/v1/assist/tickets/")
                        .and_then(|rest| rest.split("/revoke").next())
                        .unwrap_or("");
                    let prev = attempts_srv.fetch_add(1, Ordering::SeqCst);
                    let resp = if prev == 0 {
                        "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 18\r\nConnection: close\r\n\r\nserver unavailable".to_string()
                    } else {
                        let ack_body = format!(r#"{{"assist_id":"{req_aid}","revoked":true}}"#);
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            ack_body.len(),
                            ack_body
                        )
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else {
                    let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n[]";
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
            }
        });

        let cred_store = Arc::new(MemoryCredentialStore::default());
        cred_store
            .save(&PersistedState {
                server_url: format!("http://{addr}"),
                access_token: Some("jwt-n02-revoke".to_string()),
                user: Some(UserProfile {
                    user_id: "user-n02".to_string(),
                    account: "n02@example.com".to_string(),
                    display_name: "N02 Host".to_string(),
                }),
                allow_remote: false,
                quality: QualityPreset::Balanced,
                device_id: "host-n02".to_string(),
                device_name: Some("Host N02".to_string()),
            })
            .unwrap();
        let mut cfg = linkpulse_core::EngineConfig::new(dir.clone());
        cfg.role = linkpulse_core::DeviceRole::ControllerOnly;
        cfg.enable_mdns = false;
        cfg.enable_udp_discovery = false;
        cfg.enable_lan_pair_server = false;
        cfg.rtt_probe_interval = Duration::from_secs(60);
        let engine = LinkPulseEngine::start_with_store(cfg, cred_store.clone())
            .await
            .expect("start engine");

        let id = Arc::new(ClientIdentity::generate_ephemeral().unwrap());
        let streaming = Arc::new(LiveStreamingController::new(id, cred_store.clone(), None));
        runtime.bind_test_reaper_with_engine(authority.clone(), &engine, &streaming);

        // Record a remotely-issued redeemed assist grant and register a live streaming attempt.
        let assist_id = Uuid::new_v4();
        let assist_sid = Uuid::new_v4();
        let ctrl_spki =
            "spki-cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
        runtime.assist.store_redeemed_grant(AssistRedeemResponse {
            assist_id,
            target_device_id: "host-n02".to_string(),
            target_spki_sha256: Some(ctrl_spki.to_string()),
            grant: SessionGrant {
                session_id: assist_sid,
                target_device_id: "host-n02".to_string(),
                token: "lpa_remote_revoke_test".to_string(),
                expires_at: Utc::now() + ChronoDuration::minutes(10),
                candidates: vec![],
                controller_spki_sha256: Some(ctrl_spki.to_string()),
                allowed_permissions: SessionPermission::view_only(),
                revoked: false,
            },
        });
        streaming.register_test_pending_attempt_with_session(
            "host-n02",
            Some(assist_sid),
            Some(ctrl_spki),
        );

        // 1. Remote server returns HTTP 503 -> MUST STILL sever local session immediately,
        //    MUST return Err(...) (never silently Ok!), and MUST retain `pending_remote_revoke`!
        let server_url = format!("http://{addr}");
        let revoke_err = revoke_assist_ticket_with_remote_sync(
            &runtime.reaper_shared,
            assist_id,
            "owner revoked",
            |aid, reason| async move {
                assist_revoke_remote_http(&server_url, "jwt-n02-revoke", aid, &reason).await
            },
        )
        .await
        .expect_err("N02 violation: failed remote revocation MUST return Err");
        assert!(
            revoke_err.contains("pending_remote_revoke") || revoke_err.contains("503"),
            "unexpected error: {revoke_err}"
        );
        assert!(
            streaming.is_test_pending_attempt_cancelled(),
            "C13: local streaming attempt MUST still be cancelled immediately on remote failure"
        );
        assert!(
            authority
                .revoke_session_calls
                .lock()
                .unwrap()
                .iter()
                .any(|(sid, _, _)| *sid == assist_sid),
            "C13: local authority.revoke_session MUST still execute on remote failure"
        );
        assert!(
            runtime.assist.is_pending_remote_revoke(assist_id),
            "N02: failed remote revocation MUST retain pending_remote_revoke state for reaper retry"
        );

        // 2. Background reaper sweep retries against the now-healthy server -> clears pending state!
        let _ = run_assist_reaper_sweep_once(&runtime.reaper_shared, Utc::now()).await;
        let _ = srv_stop_tx.send(true);
        srv.await.unwrap();
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        assert!(
            !runtime.assist.is_pending_remote_revoke(assist_id),
            "N02: pending_remote_revoke must clear once server acknowledges revocation"
        );

        // 3. Purely local offline ticket revocation succeeds cleanly without pending_remote_revoke.
        let local_ticket = runtime
            .assist
            .create_ticket(
                "host-n02",
                Some(ctrl_spki),
                true,
                false,
                AssistCodeMode::Temporary,
                SessionPermission::view_only(),
                300,
                Utc::now(),
            )
            .unwrap();
        revoke_assist_ticket_with_remote_sync(
            &runtime.reaper_shared,
            local_ticket.assist_id,
            "local revoke",
            |_, _| async { panic!("local offline ticket must not call remote revoke") },
        )
        .await
        .expect("local offline revoke must succeed cleanly");
        assert!(!runtime.assist.is_pending_remote_revoke(local_ticket.assist_id));

        engine.shutdown().await;
        drop(runtime);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn c11_and_i10_shared_transfer_manager_preserves_paused_part_file_and_resumes_from_offset() {
        let dir = temp_dir("c11-i10-pause-resume");
        let host_root = dir.join("host_root");
        let recv_root = dir.join("recv_root");
        fs::create_dir_all(&host_root).unwrap();
        fs::create_dir_all(&recv_root).unwrap();

        let runtime = BusinessRuntime::new(dir.clone());
        runtime
            .prefs
            .update_patch(&json!({ "file_receive_dir": recv_root.to_string_lossy() }))
            .expect("set receive root");

        // C11: Verify DesktopTransferCoordinator always returns the EXACT SAME Arc<TransferManager>!
        let shared_tm_1 = runtime.transfers.shared_core_manager().expect("tm 1");
        let shared_tm_2 = runtime.transfers.shared_core_manager().expect("tm 2");
        assert!(
            Arc::ptr_eq(&shared_tm_1, &shared_tm_2),
            "C11 violation: coordinator must reuse ONE shared Arc<TransferManager>"
        );

        // Write a multi-chunk file (~320 KiB) and configure host pacing so the host is still
        // mid-stream when controller pauses after chunk 1 (preventing host from finishing into
        // the channel buffer before Pause arrives).
        let payload: Vec<u8> = (0..(320 * 1024)).map(|i| ((i * 31) % 251) as u8).collect();
        let expected_sha = sha256_hex(&payload);
        fs::write(host_root.join("archive.bin"), &payload).unwrap();

        let host_tm = Arc::new(TransferManager::new(
            TransferConfig::with_root(&host_root)
                .with_chunk_size(32 * 1024)
                .with_rate_limit(256 * 1024, 32 * 1024),
        ));
        let host_mod = Arc::new(FileTransferModule::new(Arc::clone(&host_tm)));

        let shared_session_id = Uuid::new_v4();
        let tid = Uuid::new_v4();
        let dest_path = recv_root.join("archive.bin");
        runtime
            .transfers
            .enqueue_for_peer_with_session(
                "peer-resume".to_string(),
                Some(shared_session_id),
                TransferRequest {
                    transfer_id: tid,
                    direction: TransferDirection::Download,
                    source_kind: TransferSourceKind::FileManager,
                    local_path: dest_path.to_string_lossy().to_string(),
                    remote_dir: String::new(),
                    conflict_policy: ConflictPolicy::Overwrite,
                },
                Some("archive.bin".to_string()),
                None,
                None,
            )
            .await
            .expect("enqueue download");

        // Phase 1: Start download on stream 1 with a deterministic proxy that pauses AFTER chunk 1!
        let (host_s1, mut proxy_host_s1) = BusStream::pair(BusStreamKind::Transfer, 32);
        let (mut proxy_ctrl_s1, mut ctrl_s1) = BusStream::pair(BusStreamKind::Transfer, 32);
        let (host_cancel_tx1, host_cancel_rx1) = watch::channel(false);
        let (ev_tx1, _ev_rx1) = mpsc::channel(8);
        let ctx1 = Arc::new(BusinessContext {
            session_id: shared_session_id,
            attempt_id: None,
            peer_device_id: "ctrl-resume".to_string(),
            peer_spki_sha256:
                "spki-a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1".to_string(),
            effective_permissions: SessionPermission::tools_only(ToolPermission {
                file_download: true,
                ..ToolPermission::none()
            }),
            host_capabilities: HostCapabilities::default(),
            cancel_rx: host_cancel_rx1,
            event_tx: ev_tx1,
            transfer_sink: Arc::new(NoopTransferSink),
        });
        let host_mod_1 = Arc::clone(&host_mod);
        let host_task_1 = tokio::spawn(async move {
            let _ = host_mod_1.handle(ctx1, host_s1).await;
        });

        let transfers_for_pause = Arc::clone(&runtime.transfers);
        let proxy_task_1 = tokio::spawn(async move {
            let mut forwarded_chunks = 0usize;
            let mut pause_triggered = false;
            loop {
                tokio::select! {
                    c2h = proxy_ctrl_s1.recv() => {
                        let Some(frame) = c2h else { break };
                        let is_pause = matches!(frame, BusFrame::Transfer(TransferMessage::Pause { .. }));
                        if proxy_host_s1.send(frame).await.is_err() {
                            break;
                        }
                        if is_pause {
                            break;
                        }
                    }
                    h2c = proxy_host_s1.recv() => {
                        let Some(frame) = h2c else { break };
                        let is_chunk = matches!(frame, BusFrame::Transfer(TransferMessage::Chunk { .. }));
                        if proxy_ctrl_s1.send(frame).await.is_err() {
                            break;
                        }
                        if is_chunk {
                            forwarded_chunks += 1;
                            if forwarded_chunks == 1 && !pause_triggered {
                                pause_triggered = true;
                                // Give controller a brief moment to write chunk 1, then pause!
                                tokio::time::sleep(Duration::from_millis(30)).await;
                                let _ = transfers_for_pause.pause(tid);
                                // Hold back remaining chunks briefly so Pause completes cleanly.
                                tokio::time::sleep(Duration::from_millis(150)).await;
                            }
                        }
                    }
                }
            }
        });

        let (_cancel_tx1, mut cancel_rx1) = watch::channel(false);
        let paused_item = runtime
            .transfers
            .execute_existing_record_on_stream(tid, &mut ctrl_s1, &mut cancel_rx1)
            .await
            .expect("pause must return Ok(Paused), never Cancel/Err");
        // Drop stream cleanly (WITHOUT firing session-revocation `host_cancel_tx1`!) so the host
        // processes `TransferMessage::Pause` cleanly and preserves `Paused` state for resume!
        drop(ctrl_s1);
        let _ = proxy_task_1.await;
        let _ = host_task_1.await;
        let _ = host_cancel_tx1;

        assert_eq!(
            paused_item.state,
            TransferState::Paused,
            "I10 violation: pause MUST preserve TransferState::Paused"
        );
        assert!(
            paused_item.transferred_bytes > 0 && paused_item.transferred_bytes < payload.len() as u64,
            "expected partial progress before pause, got {}",
            paused_item.transferred_bytes
        );

        // Shared TransferManager MUST also hold Paused state AND `.lp.part` staging file MUST exist!
        let core_paused = shared_tm_1
            .get_item(tid)
            .expect("shared core TransferManager must retain paused entry");
        assert_eq!(core_paused.state, TransferState::Paused);
        let part_files: Vec<PathBuf> = fs::read_dir(&recv_root)
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.to_string_lossy().ends_with(".lp.part"))
            .collect();
        assert_eq!(
            part_files.len(),
            1,
            "I10 violation: pause MUST preserve the .lp.part staging file on disk, saw: {part_files:?}"
        );
        assert!(fs::metadata(&part_files[0]).unwrap().len() > 0);

        // Phase 2: Resume via DesktopTransferCoordinator -> MUST invoke `core_manager.resume_download`
        // on the EXACT SAME shared `TransferManager` and send a non-zero `resume_offset` on the wire!
        let resumed_pending = runtime.transfers.resume(tid).expect("resume paused transfer");
        assert_eq!(resumed_pending.state, TransferState::Pending);

        let (host_s2, mut proxy_host_s2) = BusStream::pair(BusStreamKind::Transfer, 32);
        let (mut proxy_ctrl_s2, mut ctrl_s2) = BusStream::pair(BusStreamKind::Transfer, 32);
        let (host_cancel_tx2, host_cancel_rx2) = watch::channel(false);
        let (ev_tx2, _ev_rx2) = mpsc::channel(8);
        let ctx2 = Arc::new(BusinessContext {
            session_id: shared_session_id,
            attempt_id: None,
            peer_device_id: "ctrl-resume".to_string(),
            peer_spki_sha256:
                "spki-a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1".to_string(),
            effective_permissions: SessionPermission::tools_only(ToolPermission {
                file_download: true,
                ..ToolPermission::none()
            }),
            host_capabilities: HostCapabilities::default(),
            cancel_rx: host_cancel_rx2,
            event_tx: ev_tx2,
            transfer_sink: Arc::new(NoopTransferSink),
        });
        let host_task_2 = tokio::spawn(async move {
            let _ = host_mod.handle(ctx2, host_s2).await;
        });

        let observed_resume_offset = Arc::new(Mutex::new(None::<u64>));
        let observed_resume_srv = Arc::clone(&observed_resume_offset);
        let proxy_task_2 = tokio::spawn(async move {
            loop {
                tokio::select! {
                    c2h = proxy_ctrl_s2.recv() => {
                        let Some(frame) = c2h else { break };
                        if let BusFrame::Transfer(TransferMessage::Start { resume_offset, .. }) = &frame {
                            *observed_resume_srv.lock().unwrap() = Some(*resume_offset);
                        }
                        if proxy_host_s2.send(frame).await.is_err() {
                            break;
                        }
                    }
                    h2c = proxy_host_s2.recv() => {
                        let Some(frame) = h2c else { break };
                        if proxy_ctrl_s2.send(frame).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });

        let (_cancel_tx2, mut cancel_rx2) = watch::channel(false);
        let completed = runtime
            .transfers
            .execute_existing_record_on_stream(tid, &mut ctrl_s2, &mut cancel_rx2)
            .await
            .expect("resume_download must complete cleanly");
        drop(ctrl_s2);
        let _ = host_cancel_tx2.send(true);
        let _ = proxy_task_2.await;
        let _ = host_task_2.await;

        assert!(
            Arc::ptr_eq(&shared_tm_1, &runtime.transfers.shared_core_manager().unwrap()),
            "C11: same shared TransferManager instance must survive across pause & resume"
        );
        let wire_offset = observed_resume_offset
            .lock()
            .unwrap()
            .expect("must send Start frame on resume");
        assert!(
            wire_offset > 0,
            "I10 violation: resume MUST negotiate non-zero resume_offset from .lp.part, got {wire_offset}"
        );
        assert_eq!(completed.state, TransferState::Completed);
        assert_eq!(completed.transferred_bytes, payload.len() as u64);
        assert_eq!(completed.sha256.as_deref(), Some(expected_sha.as_str()));
        assert_eq!(fs::read(&dest_path).unwrap(), payload);

        drop(runtime);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn i05_port_forward_cold_start_reports_disabled_and_rejects_unconfirmed_remote_rules_snapshot() {
        let dir = temp_dir("i05-live-snapshot");
        // Seed port_forwards.json with a persisted `enabled: true` rule (simulating cold start).
        let persisted_path = dir.join(PORT_FORWARDS_FILENAME);
        let seeded: HashMap<String, Vec<PortForwardRule>> = HashMap::from([(
            "peer-cold".to_string(),
            vec![PortForwardRule {
                id: "persisted-rule".to_string(),
                name: "Cold Rule".to_string(),
                local_bind: "127.0.0.1".to_string(),
                local_port: 19222,
                remote_host: "127.0.0.1".to_string(),
                remote_port: 8080,
                enabled: true,
                active_connections: 3,
                bytes_tx: 512,
                bytes_rx: 1024,
            }],
        )]);
        write_json_atomic(&persisted_path, &seeded, false).unwrap();

        // 1. Cold start without any live PortForwardClient MUST report `enabled: false`!
        let mgr = DesktopPortForwardManager::open(&dir);
        let cold_rules = mgr.list("peer-cold").unwrap();
        assert_eq!(cold_rules.len(), 1);
        assert!(
            !cold_rules[0].enabled,
            "I05 violation: persisted rule on cold start without live listener MUST report enabled: false"
        );
        assert_eq!(cold_rules[0].active_connections, 0);

        // 2. Rejected remote `RulesSnapshot` (missing rule OR `enabled: false`) MUST fail activation
        //    cleanly WITHOUT binding the local port or reporting `enabled: true`!
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let test_local_port = probe.local_addr().unwrap().port();
        drop(probe);

        let (mut mock_host, client_stream) = BusStream::pair(BusStreamKind::Forward, 8);
        let keep_open = Arc::new(tokio::sync::Notify::new());
        let keep_open_srv = Arc::clone(&keep_open);
        let mock_task = tokio::spawn(async move {
            let frame = mock_host.recv().await.expect("receive UpsertRule");
            assert!(matches!(
                frame,
                BusFrame::Forward(ForwardMessage::UpsertRule { .. })
            ));
            // Remote host rejects installation by returning a RulesSnapshot WITHOUT the rule!
            mock_host
                .send(BusFrame::Forward(ForwardMessage::RulesSnapshot {
                    rules: vec![],
                }))
                .await
                .unwrap();
            // Keep mock stream open until caller receives RulesSnapshot and validates rejection.
            keep_open_srv.notified().await;
        });

        let err = mgr
            .activate_rule_on_stream(
                "peer-reject",
                PortForwardRule {
                    id: "rejected-rule".to_string(),
                    name: "Rejected".to_string(),
                    local_bind: "127.0.0.1".to_string(),
                    local_port: test_local_port,
                    remote_host: "127.0.0.1".to_string(),
                    remote_port: 8080,
                    enabled: true,
                    active_connections: 0,
                    bytes_tx: 0,
                    bytes_rx: 0,
                },
                client_stream,
                None,
                None,
                None,
                None,
            )
            .await
            .expect_err("I05 violation: rejected remote RulesSnapshot MUST fail activation");
        keep_open.notify_one();
        mock_task.await.unwrap();
        assert!(err.contains("RulesSnapshot"), "unexpected error: {err}");
        // Verify local TCP port was NEVER bound!
        let rebind_check = TcpListener::bind(("127.0.0.1", test_local_port)).await;
        assert!(
            rebind_check.is_ok(),
            "I05 violation: local listener must NOT bind when remote RulesSnapshot rejected rule"
        );
        drop(rebind_check);
        assert!(mgr.list("peer-reject").unwrap().is_empty());

        // 3. When a live listener IS confirmed active, list reports `enabled: true`, and when
        //    its bus session shuts down, list immediately reverts to `enabled: false`!
        let (saved, _addr) = mgr
            .activate_local_loopback_rule(
                "local",
                PortForwardRule {
                    id: "live-rule".to_string(),
                    name: "Live".to_string(),
                    local_bind: "127.0.0.1".to_string(),
                    local_port: test_local_port,
                    remote_host: "127.0.0.1".to_string(),
                    remote_port: 8080,
                    enabled: true,
                    active_connections: 0,
                    bytes_tx: 0,
                    bytes_rx: 0,
                },
            )
            .await
            .expect("activate live rule");
        assert!(saved.enabled);
        assert!(mgr.list("local").unwrap()[0].enabled);

        // Shut down live tunnel -> list MUST immediately report `enabled: false`!
        let sid_close = Uuid::new_v4();
        {
            let mut guard = mgr.tunnels.lock().unwrap();
            guard.get_mut("local").unwrap().bus_session_id = Some(sid_close);
        }
        mgr.shutdown_for_bus_session(sid_close).await;
        assert!(
            !mgr.list("local").unwrap()[0].enabled,
            "I05 violation: rule MUST report enabled: false after live tunnel shuts down"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn i09_clipboard_rejected_file_request_blocks_download_and_revoke_purges_offers() {
        let dir = temp_dir("i09-file-req");
        let recv_root = dir.join("recv");
        fs::create_dir_all(&recv_root).unwrap();

        let prefs = Arc::new(DesktopPrefsStore::open(&dir));
        prefs
            .update_patch(&json!({ "file_receive_dir": recv_root.to_string_lossy() }))
            .unwrap();
        let transfers = DesktopTransferCoordinator::new(dir.clone(), Arc::clone(&prefs));

        let backend = Arc::new(MemoryClipboardBackend::new());
        let clip =
            DesktopClipboardManager::with_backend(Arc::clone(&backend) as Arc<dyn ClipboardBackend>);
        let (mut peer_stream, local_stream) = BusStream::pair(BusStreamKind::Clipboard, 16);
        let bus_sid = Uuid::new_v4();

        clip.attach_subscription_stream(
            "peer-clip".to_string(),
            "local-dev".to_string(),
            local_stream,
            None,
            Some(bus_sid),
            None,
        );

        // Remote peer offers a file.
        peer_stream
            .send(BusFrame::Clipboard(ClipboardMessage::FileOffer {
                origin_device_id: "peer-clip".to_string(),
                seq: 1,
                files: vec![ClipboardFileDescriptor {
                    id: "f-1".to_string(),
                    name: "slides.pdf".to_string(),
                    size_bytes: 4096,
                    is_dir: false,
                    sha256: None,
                }],
            }))
            .await
            .unwrap();
        let ack = peer_stream.recv().await.unwrap();
        assert!(matches!(
            ack,
            BusFrame::Clipboard(ClipboardMessage::Ack {
                seq: 1,
                accepted: true,
                ..
            })
        ));

        // 1. Peer REJECTS FileRequest (`Ack { accepted: false }`) -> MUST return Err and enqueue ZERO downloads!
        let peer_responder = tokio::spawn(async move {
            // Request 1: reject with exact correlated FileRequest ack seq
            let f1 = peer_stream.recv().await.unwrap();
            let tid1 = match f1 {
                BusFrame::Clipboard(ClipboardMessage::FileRequest { transfer_id, .. }) => {
                    transfer_id
                }
                other => panic!("expected FileRequest 1, got {other:?}"),
            };
            peer_stream
                .send(BusFrame::Clipboard(ClipboardMessage::Ack {
                    seq: ClipboardMessage::file_request_ack_seq(tid1),
                    accepted: false,
                    reason: Some("当前会话未授予 file_download 权限".to_string()),
                }))
                .await
                .unwrap();

            // Request 2: accept with exact correlated FileRequest ack seq
            let f2 = peer_stream.recv().await.unwrap();
            let tid2 = match f2 {
                BusFrame::Clipboard(ClipboardMessage::FileRequest { transfer_id, .. }) => {
                    transfer_id
                }
                other => panic!("expected FileRequest 2, got {other:?}"),
            };
            peer_stream
                .send(BusFrame::Clipboard(ClipboardMessage::Ack {
                    seq: ClipboardMessage::file_request_ack_seq(tid2),
                    accepted: true,
                    reason: None,
                }))
                .await
                .unwrap();
            peer_stream
        });

        let reject_err = request_clipboard_files_and_enqueue(
            &clip,
            &transfers,
            &dir,
            "peer-clip",
            vec!["f-1".to_string()],
            "",
            Some(bus_sid),
            None,
            None,
        )
        .await
        .expect_err("I09 violation: rejected FileRequest MUST fail closed without starting download");
        assert!(reject_err.contains("file_download"));
        assert!(
            transfers.list_queue(None).is_empty(),
            "I09 violation: rejected FileRequest MUST NOT enqueue any download!"
        );

        // 2. Peer ACCEPTS FileRequest (`Ack { accepted: true }`) -> enqueues download cleanly!
        let items = request_clipboard_files_and_enqueue(
            &clip,
            &transfers,
            &dir,
            "peer-clip",
            vec!["f-1".to_string()],
            "",
            Some(bus_sid),
            None,
            None,
        )
        .await
        .expect("accepted FileRequest must enqueue download");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].file_name, "slides.pdf");
        let _keep_peer = peer_responder.await.unwrap();

        // 3. Revoking `bus_sid` MUST immediately purge all remote_offered_files!
        clip.close_for_bus_session(bus_sid);
        assert!(
            clip.get_state(Some("peer-clip")).pending_files.is_empty(),
            "I09 violation: close_for_bus_session MUST immediately purge remote_offered_files"
        );
        assert!(clip
            .resolve_remote_requested_descriptors("peer-clip", &["f-1".to_string()])
            .is_err());

        drop(transfers);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn i14_and_i16_bus_handle_retains_route_lease_and_session_revoke_preserves_independent_transfers() {
        #[derive(Debug)]
        struct TrackingRouteLease(Arc<AtomicBool>);
        impl RouteLease for TrackingRouteLease {
            fn label(&self) -> &'static str {
                "test-tracking-relay-lease"
            }
        }
        impl Drop for TrackingRouteLease {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        // Part A (I14): AuthorizedBusHandle keeps PreparedRoute's RouteLease alive until tool closes!
        let server_id =
            generate_self_signed_identity("lease-host", &["127.0.0.1", "localhost"]).unwrap();
        let client_id =
            generate_self_signed_identity("lease-ctrl", &["127.0.0.1", "localhost"]).unwrap();
        let authority = Arc::new(RecordingAuthority::new());
        let server = BusServer::new(
            BusServerConfig {
                bind_addr: "127.0.0.1:0".parse().unwrap(),
                tls: BusTlsServerConfig {
                    identity: server_id.clone(),
                    require_client_auth: true,
                },
            },
            Arc::new(BusinessRegistry::new()),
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
        let control = client.open_stream(BusStreamKind::Control).await.unwrap();

        let lease_dropped = Arc::new(AtomicBool::new(false));
        let prepared = PreparedRoute {
            dial_host: "127.0.0.1".to_string(),
            stream_http_port: 48189,
            stream_https_port: 48184,
            lan_ctrl_port: server.local_addr().port(),
            kind: RouteKind::Relay,
            is_remote: true,
            mtu_packet_size: 1024,
            candidate: ConnectionCandidate {
                candidate_type: CandidateType::Relay,
                addr: server.local_addr().to_string(),
                priority: 10,
            },
            transport_name: "test-relay",
            lease: Box::new(TrackingRouteLease(Arc::clone(&lease_dropped))),
        };
        let bus_handle = Arc::new(AuthorizedBusHandle {
            client,
            _control: control,
            _prepared_route: prepared,
        });

        let clip = DesktopClipboardManager::with_backend(Arc::new(MemoryClipboardBackend::new()));
        let (_peer_stream, local_stream) = BusStream::pair(BusStreamKind::Clipboard, 8);
        let bus_sid = Uuid::new_v4();
        clip.attach_subscription_stream(
            "lease-host".to_string(),
            "lease-ctrl".to_string(),
            local_stream,
            Some(bus_handle),
            Some(bus_sid),
            None,
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(
            !lease_dropped.load(Ordering::SeqCst),
            "I14 violation: RouteLease MUST remain alive while tool handle is active"
        );

        clip.close_for_bus_session(bus_sid);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while !lease_dropped.load(Ordering::SeqCst) && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            lease_dropped.load(Ordering::SeqCst),
            "I14: RouteLease should release cleanly once the active tool handle closes"
        );
        drop(server);

        // Part B (I16): Revoking temporary assist `session_id_a` cancels ONLY transfer A and
        // preserves independent transfer B under persistent `session_id_b` for the SAME target!
        let dir = temp_dir("i16-session-transfers");
        let runtime = BusinessRuntime::new_with_reaper_interval(dir.clone(), Duration::from_secs(60));
        let src_a = dir.join("assist_file.txt");
        let src_b = dir.join("persistent_file.txt");
        fs::write(&src_a, b"assist-transfer").unwrap();
        fs::write(&src_b, b"persistent-transfer").unwrap();

        let session_id_a = Uuid::new_v4();
        let session_id_b = Uuid::new_v4();
        let tid_a = Uuid::new_v4();
        let tid_b = Uuid::new_v4();

        runtime
            .transfers
            .enqueue_for_peer_with_session(
                "shared-target-host".to_string(),
                Some(session_id_a),
                TransferRequest {
                    transfer_id: tid_a,
                    direction: TransferDirection::Upload,
                    source_kind: TransferSourceKind::FileManager,
                    local_path: src_a.to_string_lossy().to_string(),
                    remote_dir: "uploads".to_string(),
                    conflict_policy: ConflictPolicy::Rename,
                },
                None,
                None,
                None,
            )
            .await
            .unwrap();
        runtime
            .transfers
            .enqueue_for_peer_with_session(
                "shared-target-host".to_string(),
                Some(session_id_b),
                TransferRequest {
                    transfer_id: tid_b,
                    direction: TransferDirection::Upload,
                    source_kind: TransferSourceKind::FileManager,
                    local_path: src_b.to_string_lossy().to_string(),
                    remote_dir: "uploads".to_string(),
                    conflict_policy: ConflictPolicy::Rename,
                },
                None,
                None,
                None,
            )
            .await
            .unwrap();

        // Revoke ONLY temporary assist `session_id_a`.
        apply_targeted_assist_session_teardown(
            &runtime.reaper_shared,
            Uuid::new_v4(),
            Some(session_id_a),
            Some("shared-target-host"),
            None,
            "temporary assist session revoked",
        )
        .await;

        let queue = runtime.transfers.list_queue(Some("shared-target-host"));
        let item_a = queue.iter().find(|i| i.transfer_id == tid_a).unwrap();
        let item_b = queue.iter().find(|i| i.transfer_id == tid_b).unwrap();
        assert_eq!(
            item_a.state,
            TransferState::Cancelled,
            "I16: transfer under revoked assist session_id_a MUST be cancelled"
        );
        assert_eq!(
            item_b.state,
            TransferState::Pending,
            "I16 violation: independent transfer under persistent session_id_b to SAME target MUST be preserved!"
        );

        drop(runtime);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn n06_logout_and_account_switch_immediately_evict_and_close_cached_assist_bus_handles() {
        #[derive(Debug)]
        struct TrackingLease(Arc<AtomicBool>);
        impl RouteLease for TrackingLease {
            fn label(&self) -> &'static str {
                "n06-tracking-lease"
            }
        }
        impl Drop for TrackingLease {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let dir = temp_dir("n06-account-cache");
        let runtime = BusinessRuntime::new_with_reaper_interval(dir.clone(), Duration::from_secs(60));
        let server_id =
            generate_self_signed_identity("n06-host", &["127.0.0.1", "localhost"]).unwrap();
        let client_id =
            generate_self_signed_identity("n06-ctrl", &["127.0.0.1", "localhost"]).unwrap();
        let authority = Arc::new(RecordingAuthority::new());
        let server = BusServer::new(
            BusServerConfig {
                bind_addr: "127.0.0.1:0".parse().unwrap(),
                tls: BusTlsServerConfig {
                    identity: server_id.clone(),
                    require_client_auth: true,
                },
            },
            Arc::new(BusinessRegistry::new()),
        )
        .with_authority(authority.clone())
        .start()
        .await
        .expect("start bus server");

        let make_bus_handle = |lease_flag: Arc<AtomicBool>| {
            let addr = server.local_addr();
            let cid = client_id.clone();
            let sid = server_id.spki_sha256.clone();
            async move {
                let client = BusClient::connect_addr(
                    addr,
                    &linkpulse_core::foundation::BusTlsClientConfig {
                        identity: cid,
                        expected_server_spki_sha256: Some(sid),
                    },
                )
                .await
                .unwrap();
                let control = client.open_stream(BusStreamKind::Control).await.unwrap();
                let prepared = PreparedRoute {
                    dial_host: "127.0.0.1".to_string(),
                    stream_http_port: 48189,
                    stream_https_port: 48184,
                    lan_ctrl_port: addr.port(),
                    kind: RouteKind::Relay,
                    is_remote: true,
                    mtu_packet_size: 1024,
                    candidate: ConnectionCandidate {
                        candidate_type: CandidateType::Relay,
                        addr: addr.to_string(),
                        priority: 10,
                    },
                    transport_name: "n06-relay",
                    lease: Box::new(TrackingLease(lease_flag)),
                };
                Arc::new(AuthorizedBusHandle {
                    client,
                    _control: control,
                    _prepared_route: prepared,
                })
            }
        };

        let now = Utc::now();
        let sid_a = Uuid::new_v4();
        let lease_dropped_1 = Arc::new(AtomicBool::new(false));
        let handle_a = make_bus_handle(Arc::clone(&lease_dropped_1)).await;
        let perms = SessionPermission::tools_only(ToolPermission {
            terminal: true,
            ..ToolPermission::none()
        });

        // 1. Account A stores redeemed assist grant AND caches AuthorizedBusHandle.
        runtime.assist.store_redeemed_grant_for_account(
            Some("account-alice"),
            AssistRedeemResponse {
                assist_id: Uuid::new_v4(),
                target_device_id: "n06-host".to_string(),
                target_spki_sha256: Some(server_id.spki_sha256.clone()),
                grant: SessionGrant {
                    session_id: sid_a,
                    target_device_id: "n06-host".to_string(),
                    token: "lpa_alice_secret".to_string(),
                    expires_at: now + ChronoDuration::minutes(10),
                    candidates: vec![],
                    controller_spki_sha256: Some(client_id.spki_sha256.clone()),
                    allowed_permissions: perms,
                    revoked: false,
                },
            },
        );
        runtime.assist.cache_assist_bus_handle(
            Some("account-alice"),
            sid_a,
            sid_a,
            "n06-host".to_string(),
            perms,
            now + ChronoDuration::minutes(10),
            handle_a,
        );
        assert_eq!(runtime.assist.cached_assist_bus_handle_count(), 1);
        assert!(runtime
            .assist
            .get_cached_assist_bus_handle(Some("account-alice"), sid_a, "n06-host", now)
            .is_some());
        assert!(!lease_dropped_1.load(Ordering::SeqCst));

        // 2. Account B tries to reuse Account A's cached handle / redeemed grant ->
        //    MUST be rejected AND immediately evict & close Account A's handle!
        assert!(
            runtime
                .assist
                .get_cached_assist_bus_handle(Some("account-bob"), sid_a, "n06-host", now)
                .is_none(),
            "N06 violation: Account B MUST NEVER reuse Account A's cached AuthorizedBusHandle!"
        );
        assert!(
            runtime
                .assist
                .active_redeemed_grant_for_account(Some("account-bob"), "n06-host", now)
                .is_none(),
            "N06 violation: Account B MUST NEVER see Account A's redeemed assist grant!"
        );
        assert_eq!(runtime.assist.cached_assist_bus_handle_count(), 0);
        assert!(
            lease_dropped_1.load(Ordering::SeqCst),
            "N06 violation: account switch MUST immediately close/drop Account A's AuthorizedBusHandle!"
        );

        // 3. Logout via engine (`Some("account-alice") -> None`) + engine event / reaper tick
        //    MUST IMMEDIATELY close/drop cached AuthorizedBusHandles and clear streaming caches!
        let cred_store = Arc::new(MemoryCredentialStore::default());
        cred_store
            .save(&PersistedState {
                server_url: "http://127.0.0.1:1".to_string(),
                access_token: Some("jwt-alice".to_string()),
                user: Some(UserProfile {
                    user_id: "account-alice".to_string(),
                    account: "alice@example.com".to_string(),
                    display_name: "Alice".to_string(),
                }),
                allow_remote: false,
                quality: QualityPreset::Balanced,
                device_id: "n06-ctrl".to_string(),
                device_name: Some("Alice PC".to_string()),
            })
            .unwrap();
        let mut cfg = linkpulse_core::EngineConfig::new(dir.clone());
        cfg.role = linkpulse_core::DeviceRole::ControllerOnly;
        cfg.enable_mdns = false;
        cfg.enable_udp_discovery = false;
        cfg.enable_lan_pair_server = false;
        cfg.rtt_probe_interval = Duration::from_secs(60);
        let engine = LinkPulseEngine::start_with_store(cfg, cred_store.clone())
            .await
            .unwrap();

        let ctrl_id = Arc::new(ClientIdentity::generate_ephemeral().unwrap());
        let streaming = Arc::new(LiveStreamingController::new(ctrl_id, cred_store, None));
        runtime.bind_test_reaper_with_engine(authority, &engine, &streaming);

        let sid_logout = Uuid::new_v4();
        let lease_dropped_2 = Arc::new(AtomicBool::new(false));
        let handle_logout = make_bus_handle(Arc::clone(&lease_dropped_2)).await;
        runtime.assist.cache_assist_bus_handle(
            Some("account-alice"),
            sid_logout,
            sid_logout,
            "n06-host".to_string(),
            perms,
            now + ChronoDuration::minutes(10),
            handle_logout,
        );
        streaming.record_consumed_assist_grant(VerifiedConsumedGrant {
            session_id: sid_logout,
            account_id: "account-alice".to_string(),
            target_device_id: "n06-host".to_string(),
            controller_spki_sha256: client_id.spki_sha256.clone(),
            expires_at: now + ChronoDuration::minutes(10),
            proof_signature: format!("consumed:{sid_logout}:{}", client_id.spki_sha256),
            allowed_permissions: perms,
            consumed_by_media: true,
        });
        assert_eq!(runtime.assist.cached_assist_bus_handle_count(), 1);

        // Logout transitions engine auth state from Some("account-alice") -> None.
        engine.logout().await.unwrap();
        BusinessRuntime::handle_engine_event_for_runtime(
            &runtime.reaper_shared,
            &engine,
            EngineEvent::ConnectionStateChanged(linkpulse_proto::ConnectionState::Disconnected),
        )
        .await;

        assert_eq!(
            runtime.assist.cached_assist_bus_handle_count(),
            0,
            "N06 violation: logout MUST immediately evict all cached AuthorizedBusHandles"
        );
        assert!(
            lease_dropped_2.load(Ordering::SeqCst),
            "N06 violation: logout MUST immediately drop/close Account A's AuthorizedBusHandle"
        );
        assert!(
            streaming
                .consumed_assist_grant_for_account(Some("account-alice"), sid_logout, now)
                .is_none(),
            "N06 violation: logout MUST also clear Account A's consumed assist grant cache"
        );

        engine.shutdown().await;
        drop(runtime);
        drop(server);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn c12_bidirectional_single_consume_media_first_and_bus_first_zero_double_consume() {
        // Proves BOTH directions on a redeemed single-use assist grant succeed with ZERO double-consume:
        // 1. Media-first -> Tool-open: media consumes the single-use assist token once (`consumed_by_media = true`);
        //    subsequent `:48191` tool open NEVER re-sends the spent assist token — instead requests a fresh
        //    scoped tool-only grant bounded by the assist grant's tools & expiry, then caches & reuses the bus handle!
        // 2. Bus-first -> Media-start: `:48191` consumes the assist grant once and records `consumed_by_media = false`;
        //    subsequent media lookup finds the verified consumed grant without any second `/consume`!
        struct SingleUseGrantAuthority {
            spent_tokens: Mutex<HashSet<String>>,
            authorize_tokens_seen: Mutex<Vec<(Uuid, Option<String>)>>,
        }
        #[async_trait]
        impl SessionAuthority for SingleUseGrantAuthority {
            async fn authorize(
                &self,
                req: SessionAuthRequest,
            ) -> Result<SessionAuthDecision, FoundationError> {
                let mut seen = self.authorize_tokens_seen.lock().unwrap();
                seen.push((req.session_id, req.grant_token.clone()));
                if let Some(ref tok) = req.grant_token {
                    let mut spent = self.spent_tokens.lock().unwrap();
                    if !spent.insert(tok.clone()) {
                        return Err(FoundationError::Unauthorized(format!(
                            "DOUBLE CONSUME DETECTED for single-use token {tok}"
                        )));
                    }
                }
                Ok(SessionAuthDecision {
                    allowed: true,
                    effective_permissions: req.requested_permissions,
                    reason: "ok".to_string(),
                })
            }
            async fn revoke(&self, _: &str, _: &str) -> Result<(), FoundationError> {
                Ok(())
            }
            async fn revoke_session(
                &self,
                _: Uuid,
                _: &str,
                _: &str,
            ) -> Result<(), FoundationError> {
                Ok(())
            }
        }

        let dir = temp_dir("c12-bidir");
        let server_id =
            generate_self_signed_identity("c12-host", &["127.0.0.1", "localhost"]).unwrap();
        let ctrl_id = Arc::new(ClientIdentity::generate_ephemeral().unwrap());
        let ctrl_spki = ctrl_id.spki_sha256().unwrap();

        let single_use_auth = Arc::new(SingleUseGrantAuthority {
            spent_tokens: Mutex::new(HashSet::new()),
            authorize_tokens_seen: Mutex::new(Vec::new()),
        });
        let mut registry = BusinessRegistry::new();
        registry.register(Arc::new(TerminalModule::default()));
        let bus_server = BusServer::new(
            BusServerConfig {
                bind_addr: "127.0.0.1:0".parse().unwrap(),
                tls: BusTlsServerConfig {
                    identity: server_id.clone(),
                    require_client_auth: true,
                },
            },
            Arc::new(registry),
        )
        .with_authority(single_use_auth.clone())
        .start()
        .await
        .expect("start bus server");

        // Mock Control Server issuing fresh scoped tool-only grants when requested.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let fresh_grant_count = Arc::new(AtomicUsize::new(0));
        let fresh_grant_count_srv = Arc::clone(&fresh_grant_count);
        let spki_srv = ctrl_spki.clone();
        let bus_port = bus_server.local_addr().port();
        let (srv_stop_tx, mut srv_stop_rx) = watch::channel(false);

        let srv = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    biased;
                    _ = wait_watch_true(&mut srv_stop_rx) => break,
                    res = listener.accept() => res,
                };
                let Ok((mut sock, _)) = accepted else { break };
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                let mut content_len: Option<usize> = None;
                let mut header_end: Option<usize> = None;
                loop {
                    let n = match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    raw.extend_from_slice(&buf[..n]);
                    if header_end.is_none() {
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = Some(pos + 4);
                            for line in String::from_utf8_lossy(&raw[..pos]).lines() {
                                if let Some((k, v)) = line.split_once(':') {
                                    if k.trim().eq_ignore_ascii_case("content-length") {
                                        content_len = v.trim().parse::<usize>().ok();
                                    }
                                }
                            }
                            if content_len.unwrap_or(0) == 0 {
                                break;
                            }
                        }
                    }
                    if let (Some(he), Some(cl)) = (header_end, content_len) {
                        if raw.len() >= he + cl {
                            break;
                        }
                    }
                }
                let Some(he) = header_end else { continue };
                let head_line = String::from_utf8_lossy(&raw[..he])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                if head_line.starts_with("POST /api/v1/sessions ") {
                    let req: SessionRequest = serde_json::from_slice(&raw[he..]).unwrap();
                    let resolved = SessionPermission::resolve_requested(
                        req.view_only,
                        req.requested_permissions,
                    )
                    .unwrap();
                    assert!(
                        !resolved.view && !resolved.input,
                        "C12 media-first tool grant MUST be tools_only (view=false, input=false)"
                    );
                    let idx = fresh_grant_count_srv.fetch_add(1, Ordering::SeqCst) + 1;
                    let grant = SessionGrant {
                        session_id: Uuid::new_v4(),
                        target_device_id: req.target_device_id,
                        token: format!("lpg_fresh_tool_{idx}"),
                        expires_at: Utc::now() + ChronoDuration::minutes(30),
                        candidates: vec![ConnectionCandidate {
                            candidate_type: CandidateType::LanIpv4,
                            addr: format!("127.0.0.1:{bus_port}"),
                            priority: 100,
                        }],
                        controller_spki_sha256: Some(spki_srv.clone()),
                        allowed_permissions: resolved,
                        revoked: false,
                    };
                    let body = serde_json::to_string(&grant).unwrap();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else {
                    let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n[]";
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
            }
        });

        let cred_store = Arc::new(MemoryCredentialStore::default());
        cred_store
            .save(&PersistedState {
                server_url: format!("http://{server_addr}"),
                access_token: Some("jwt-c12-user".to_string()),
                user: Some(UserProfile {
                    user_id: "user-c12".to_string(),
                    account: "c12@example.com".to_string(),
                    display_name: "C12 User".to_string(),
                }),
                allow_remote: false,
                quality: QualityPreset::Balanced,
                device_id: "ctrl-c12".to_string(),
                device_name: Some("C12 Ctrl".to_string()),
            })
            .unwrap();
        let mut cfg = linkpulse_core::EngineConfig::new(dir.clone());
        cfg.role = linkpulse_core::DeviceRole::ControllerOnly;
        cfg.enable_mdns = false;
        cfg.enable_udp_discovery = false;
        cfg.enable_lan_pair_server = false;
        cfg.rtt_probe_interval = Duration::from_secs(60);
        let engine = LinkPulseEngine::start_with_store(cfg, cred_store.clone())
            .await
            .unwrap();
        engine
            .trust_store()
            .upsert_host(TrustedHostRecord {
                device_id: "c12-host".to_string(),
                name: "C12 Host".to_string(),
                os: DeviceOs::Windows,
                spki_sha256: server_id.spki_sha256.clone(),
                media_spki_sha256: None,
                origin: TrustOrigin::LanOtpQr,
                last_known_addr: Some("127.0.0.1".to_string()),
                stream_http_port: Some(48189),
                stream_https_port: Some(48184),
                lan_ctrl_port: Some(bus_port),
                mac_address: None,
                account_id: Some("user-c12".to_string()),
                trusted_at: Utc::now(),
                last_connected_at: None,
            })
            .unwrap();

        let runtime = BusinessRuntime::new_with_reaper_interval(dir.clone(), Duration::from_secs(60));
        let streaming = Arc::new(LiveStreamingController::new(
            Arc::clone(&ctrl_id),
            cred_store.clone(),
            None,
        ));
        let now = Utc::now();
        let assist_perms = SessionPermission {
            view: true,
            input: true,
            tools: ToolPermission {
                terminal: true,
                clipboard_read: true,
                clipboard_write: true,
                ..ToolPermission::none()
            },
        };

        // --- Direction 1: Media-first -> Tool-open ---
        let media_first_sid = Uuid::new_v4();
        let spent_media_token = "lpa_spent_by_media_first".to_string();
        // Mark token as ALREADY spent by media-first on host authority & streaming cache!
        single_use_auth
            .spent_tokens
            .lock()
            .unwrap()
            .insert(spent_media_token.clone());
        runtime.assist.store_redeemed_grant_for_account(
            Some("user-c12"),
            AssistRedeemResponse {
                assist_id: Uuid::new_v4(),
                target_device_id: "c12-host".to_string(),
                target_spki_sha256: Some(server_id.spki_sha256.clone()),
                grant: SessionGrant {
                    session_id: media_first_sid,
                    target_device_id: "c12-host".to_string(),
                    token: spent_media_token.clone(),
                    expires_at: now + ChronoDuration::minutes(5),
                    candidates: vec![],
                    controller_spki_sha256: Some(ctrl_spki.clone()),
                    allowed_permissions: assist_perms,
                    revoked: false,
                },
            },
        );
        streaming.record_consumed_assist_grant(VerifiedConsumedGrant {
            session_id: media_first_sid,
            account_id: "user-c12".to_string(),
            target_device_id: "c12-host".to_string(),
            controller_spki_sha256: ctrl_spki.clone(),
            expires_at: now + ChronoDuration::minutes(5),
            proof_signature: format!("consumed:{media_first_sid}:{ctrl_spki}"),
            allowed_permissions: assist_perms,
            consumed_by_media: true,
        });

        let term_req = SessionPermission::tools_only(ToolPermission {
            terminal: true,
            ..ToolPermission::none()
        });
        let (bus_h1, _stream1, bus_sid_1, eff1) = connect_authorized_remote_bus_with_handles(
            "c12-host",
            BusStreamKind::Terminal,
            term_req,
            &engine,
            &streaming,
            &engine.trust_store(),
            &runtime.assist,
            &runtime.prefs,
        )
        .await
        .expect("C12 media-first -> tool-open MUST succeed via fresh scoped tool-only grant!");
        assert!(eff1.tools.terminal);
        assert_ne!(
            bus_sid_1, media_first_sid,
            "media-first tool open must use fresh scoped tool grant session_id, not spent assist token"
        );
        assert_eq!(fresh_grant_count.load(Ordering::SeqCst), 1);

        // Second tool open on same assist session reuses cached AuthorizedBusHandle (0 extra grants/consumes)!
        let (bus_h2, _stream2, bus_sid_2, _) = connect_authorized_remote_bus_with_handles(
            "c12-host",
            BusStreamKind::Terminal,
            term_req,
            &engine,
            &streaming,
            &engine.trust_store(),
            &runtime.assist,
            &runtime.prefs,
        )
        .await
        .expect("second tool open must reuse cached AuthorizedBusHandle");
        assert!(Arc::ptr_eq(&bus_h1, &bus_h2));
        assert_eq!(bus_sid_2, bus_sid_1);
        assert_eq!(fresh_grant_count.load(Ordering::SeqCst), 1);
        drop(_stream1);
        drop(_stream2);
        drop(bus_h1);
        drop(bus_h2);

        // --- Direction 2: Bus-first -> Media-start ---
        runtime.assist.remove_cached_assist_bus_handle(media_first_sid);
        let bus_first_sid = Uuid::new_v4();
        let bus_first_token = "lpa_fresh_bus_first_token".to_string();
        runtime.assist.store_redeemed_grant_for_account(
            Some("user-c12"),
            AssistRedeemResponse {
                assist_id: Uuid::new_v4(),
                target_device_id: "c12-host".to_string(),
                target_spki_sha256: Some(server_id.spki_sha256.clone()),
                grant: SessionGrant {
                    session_id: bus_first_sid,
                    target_device_id: "c12-host".to_string(),
                    token: bus_first_token.clone(),
                    expires_at: now + ChronoDuration::minutes(5),
                    candidates: vec![],
                    controller_spki_sha256: Some(ctrl_spki.clone()),
                    allowed_permissions: assist_perms,
                    revoked: false,
                },
            },
        );

        let (bf_handle, _bf_stream, bf_sid, bf_perms) = connect_authorized_remote_bus_with_handles(
            "c12-host",
            BusStreamKind::Terminal,
            term_req,
            &engine,
            &streaming,
            &engine.trust_store(),
            &runtime.assist,
            &runtime.prefs,
        )
        .await
        .expect("C12 bus-first must consume assist grant once and succeed");
        assert_eq!(bf_sid, bus_first_sid);
        assert!(bf_perms.tools.terminal);
        // No fresh Control Server grant requested in bus-first mode (still 1 from media-first)!
        assert_eq!(fresh_grant_count.load(Ordering::SeqCst), 1);
        // Streaming single-consume cache MUST now hold `bus_first_sid` with `consumed_by_media == false`
        // so media-start reuses it with ZERO second `/consume`!
        let cached_for_media = streaming
            .consumed_assist_grant_for_account(Some("user-c12"), bus_first_sid, Utc::now())
            .expect("bus-first must record VerifiedConsumedGrant for media reuse");
        assert!(!cached_for_media.consumed_by_media);
        assert_eq!(cached_for_media.session_id, bus_first_sid);
        assert!(cached_for_media.allowed_permissions.view);

        drop(_bf_stream);
        drop(bf_handle);
        let _ = srv_stop_tx.send(true);
        srv.await.unwrap();
        engine.shutdown().await;
        drop(runtime);
        drop(bus_server);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn c13_and_i18_remote_assist_activation_syncs_hosted_sessions_expiry_disconnects_media_only_and_no_candidate_fallback() {
        struct RecordingHostControl {
            clients: Mutex<Vec<PairedEngineClient>>,
            disconnect_calls: Mutex<Vec<Option<String>>>,
        }
        #[async_trait]
        impl HostControlContract for RecordingHostControl {
            async fn status(&self) -> Result<linkpulse_proto::HostRuntimeStatus, linkpulse_core::HostControlError> {
                Ok(linkpulse_proto::HostRuntimeStatus::unsupported("mock"))
            }
            async fn probe(&self, _: bool) -> Result<linkpulse_proto::HostRuntimeStatus, linkpulse_core::HostControlError> {
                Ok(linkpulse_proto::HostRuntimeStatus::unsupported("mock"))
            }
            async fn set_allow_remote(&self, _: bool) -> Result<linkpulse_proto::HostRuntimeStatus, linkpulse_core::HostControlError> {
                Ok(linkpulse_proto::HostRuntimeStatus::unsupported("mock"))
            }
            async fn issue_engine_otp(&self, _: &str) -> Result<linkpulse_proto::EngineOtpTicket, linkpulse_core::HostControlError> {
                Err(linkpulse_core::HostControlError::Unsupported)
            }
            async fn submit_engine_pin(&self, _: &str, _: &str) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn list_clients(&self) -> Result<Vec<PairedEngineClient>, linkpulse_core::HostControlError> {
                Ok(self.clients.lock().unwrap().clone())
            }
            async fn update_client_permission(
                &self,
                _: &str,
                _: linkpulse_proto::LinkPulsePermission,
                _: bool,
            ) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn revoke_client(&self, _: &str) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn disconnect_session(&self, uuid: Option<&str>) -> Result<(), linkpulse_core::HostControlError> {
                self.disconnect_calls
                    .lock()
                    .unwrap()
                    .push(uuid.map(ToOwned::to_owned));
                Ok(())
            }
            async fn send_sas(&self) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn open_permission_settings(
                &self,
                _: linkpulse_proto::PermissionKind,
            ) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn shutdown(&self) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
        }

        let dir = temp_dir("c13-i18-remote-activation");
        let runtime = BusinessRuntime::new_with_reaper_interval(dir.clone(), Duration::from_secs(60));
        let authority = Arc::new(RecordingAuthority::new());
        let trust_store = Arc::new(TrustStore::open(&dir).unwrap());
        let ctrl_spki =
            "spki-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let host_control = Arc::new(RecordingHostControl {
            clients: Mutex::new(vec![PairedEngineClient {
                uuid: "eng-remote-helper".to_string(),
                name: "Remote Helper".to_string(),
                permission: SessionPermission::control_only().to_media_permission(),
                always_use_virtual_display: false,
                connected: true,
                spki_sha256: Some(ctrl_spki.to_string()),
                paired_at: None,
            }]),
            disconnect_calls: Mutex::new(Vec::new()),
        });
        let id = Arc::new(ClientIdentity::generate_ephemeral().unwrap());
        let streaming = Arc::new(LiveStreamingController::from_identity(id));
        runtime.bind_test_reaper_with_host_control(
            authority.clone(),
            host_control.clone(),
            Some(Arc::clone(&trust_store)),
            &streaming,
        );

        let now = Utc::now();

        // I18 Check 1: Unredeemed local assist ticket with `file_upload: true` MUST NEVER populate
        // `active_hosted_sessions`!
        let _unredeemed = runtime
            .assist
            .create_ticket(
                "local-host",
                Some(ctrl_spki),
                true,
                true,
                AssistCodeMode::Temporary,
                SessionPermission {
                    view: true,
                    input: true,
                    tools: ToolPermission {
                        file_upload: true,
                        ..ToolPermission::none()
                    },
                },
                300,
                now,
            )
            .unwrap();
        assert!(
            runtime.assist.active_hosted_sessions(now).is_empty(),
            "I18 violation: unredeemed local assist ticket must NEVER populate active_hosted_sessions"
        );

        // I18 Check 2: Missing TrustStore mapping for `LiveAuthorizedBus` MUST fail closed with
        // ZERO candidate-ID fallback!
        let clients = host_control.list_clients().await.unwrap();
        let unverified_bus_sess = HostedSendFloatSession {
            session_id: Uuid::new_v4(),
            peer_device_id: "unverified-candidate-id".to_string(),
            peer_spki_sha256: ctrl_spki.to_string(),
            effective_permissions: SessionPermission {
                view: true,
                input: true,
                tools: ToolPermission {
                    file_upload: true,
                    ..ToolPermission::none()
                },
            },
            verified_source: HostedSendFloatSessionSource::LiveAuthorizedBus,
        };
        let d_no_trust = evaluate_hosted_send_float_file_upload_grant(
            &clients,
            &trust_store,
            std::slice::from_ref(&unverified_bus_sess),
        );
        assert!(
            !d_no_trust.file_upload_granted && d_no_trust.peer_device_id.is_none(),
            "I18 violation: missing trust mapping MUST NOT permit candidate-ID fallback!"
        );

        // C13 + I18 Check 3: Server-pushed `AssistSessionActivated` (with `view: true, file_upload: true`)
        // IMMEDIATELY populates verified live hosted sessions & unlocks send-float, and expiry routes
        // through `host_control.disconnect_session` + `authority.revoke_session` + `send_float.on_session_grant_revoked`!
        let media_assist_id = Uuid::new_v4();
        let media_sid = Uuid::new_v4();
        let activated = runtime
            .assist
            .record_activated_hosted_session(
                media_assist_id,
                media_sid,
                "local-host".to_string(),
                "remote-helper-dev".to_string(),
                ctrl_spki.to_string(),
                SessionPermission {
                    view: true,
                    input: true,
                    tools: ToolPermission {
                        file_upload: true,
                        ..ToolPermission::none()
                    },
                },
                now + ChronoDuration::seconds(60),
                now,
            )
            .expect("AssistSessionActivated must populate live hosted session");
        assert_eq!(activated.session_id, media_sid);

        let live_for_gate: Vec<HostedSendFloatSession> = runtime
            .assist
            .active_hosted_sessions(now)
            .into_iter()
            .map(|a| HostedSendFloatSession {
                session_id: a.session_id,
                peer_device_id: a.controller_device_id,
                peer_spki_sha256: a.controller_spki_sha256,
                effective_permissions: a.allowed_permissions,
                verified_source: a.source,
            })
            .collect();
        let d_assist =
            evaluate_hosted_send_float_file_upload_grant(&clients, &trust_store, &live_for_gate);
        assert!(d_assist.file_upload_granted);
        assert_eq!(d_assist.session_id, Some(media_sid));
        assert_eq!(d_assist.peer_device_id.as_deref(), Some("remote-helper-dev"));

        runtime.send_float.sync_hosted_session(
            true,
            d_assist.session_id,
            d_assist.peer_device_id.clone(),
            d_assist.file_upload_granted,
            false,
            None,
        );
        assert!(runtime.send_float.gate_state().active_hosted_session);

        // Expire the hosted media session -> MUST call host_control.disconnect_session(Some("eng-remote-helper")),
        // authority.revoke_session(media_sid), AND send_float.on_session_grant_revoked!
        let reaped =
            reap_expired_assist_sessions(&runtime.reaper_shared, now + ChronoDuration::seconds(61))
                .await;
        assert!(reaped >= 1);
        assert_eq!(
            host_control.disconnect_calls.lock().unwrap().as_slice(),
            &[Some("eng-remote-helper".to_string())],
            "C13 violation: expiring hosted media assist session MUST invoke targeted host_control.disconnect_session"
        );
        assert!(authority
            .revoke_session_calls
            .lock()
            .unwrap()
            .iter()
            .any(|(sid, _, _)| *sid == media_sid));
        assert!(!runtime.send_float.gate_state().active_hosted_session);
        assert!(runtime.send_float.gate_state().revoked);

        // N07 Check 4: Expiring a TOOL-ONLY hosted session (`view: false`) MUST revoke authority &
        // send-float, and MUST NOT call `host_control.disconnect_session`!
        host_control.disconnect_calls.lock().unwrap().clear();
        let tool_only_sid = Uuid::new_v4();
        runtime
            .assist
            .record_activated_hosted_session(
                Uuid::new_v4(),
                tool_only_sid,
                "local-host".to_string(),
                "remote-helper-dev".to_string(),
                ctrl_spki.to_string(),
                SessionPermission::tools_only(ToolPermission {
                    file_upload: true,
                    ..ToolPermission::none()
                }),
                now + ChronoDuration::seconds(120),
                now + ChronoDuration::seconds(62),
            )
            .expect("record tool-only hosted session");
        let _ = reap_expired_assist_sessions(
            &runtime.reaper_shared,
            now + ChronoDuration::seconds(121),
        )
        .await;
        assert!(
            host_control.disconnect_calls.lock().unwrap().is_empty(),
            "N07 violation: expiring tool-only session (view=false) MUST NOT disconnect media via host_control"
        );
        assert!(authority
            .revoke_session_calls
            .lock()
            .unwrap()
            .iter()
            .any(|(sid, _, _)| *sid == tool_only_sid));

        drop(runtime);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn n02_http_404_and_unmatched_json_on_remote_revoke_return_err_and_retain_pending() {
        let dir = temp_dir("n02-reject-404");
        let runtime = BusinessRuntime::new_with_reaper_interval(dir.clone(), Duration::from_secs(60));
        let authority = Arc::new(RecordingAuthority::new());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let assist_id = Uuid::new_v4();
        let wrong_id = Uuid::new_v4();
        let step = Arc::new(AtomicUsize::new(0));
        let step_srv = Arc::clone(&step);
        let (srv_stop_tx, mut srv_stop_rx) = watch::channel(false);

        let srv = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    biased;
                    _ = wait_watch_true(&mut srv_stop_rx) => break,
                    res = listener.accept() => res,
                };
                let Ok((mut sock, _)) = accepted else { break };
                let mut buf = [0u8; 4096];
                let n = match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => continue,
                    Ok(n) => n,
                };
                let first_line = String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                if first_line.starts_with("POST /api/v1/assist/tickets/")
                    && first_line.contains("/revoke ")
                {
                    let idx = step_srv.fetch_add(1, Ordering::SeqCst);
                    let resp = match idx {
                        // 0: HTTP 404 Not Found (e.g., wrong account's ticket) -> MUST fail!
                        0 => "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: 27\r\nConnection: close\r\n\r\n{\"error\":\"ticket not found\"}".to_string(),
                        // 1: HTTP 200 with empty JSON {} -> MUST fail!
                        1 => "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_string(),
                        // 2: HTTP 200 with wrong assist_id -> MUST fail!
                        2 => {
                            let b = format!(r#"{{"assist_id":"{wrong_id}","revoked":true}}"#);
                            format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", b.len(), b)
                        }
                        // 3: HTTP 200 with revoked: false -> MUST fail!
                        3 => {
                            let b = format!(r#"{{"assist_id":"{assist_id}","revoked":false}}"#);
                            format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", b.len(), b)
                        }
                        // 4: HTTP 200 with exact matching { assist_id, revoked: true } -> ACKED!
                        _ => {
                            let b = format!(r#"{{"assist_id":"{assist_id}","revoked":true}}"#);
                            format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", b.len(), b)
                        }
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else {
                    let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n[]";
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
            }
        });

        let cred_store = Arc::new(MemoryCredentialStore::default());
        cred_store
            .save(&PersistedState {
                server_url: format!("http://{addr}"),
                access_token: Some("jwt-n02-404".to_string()),
                user: Some(UserProfile {
                    user_id: "user-n02-404".to_string(),
                    account: "n02-404@example.com".to_string(),
                    display_name: "N02 404".to_string(),
                }),
                allow_remote: false,
                quality: QualityPreset::Balanced,
                device_id: "host-n02-404".to_string(),
                device_name: Some("Host N02 404".to_string()),
            })
            .unwrap();
        let mut cfg = linkpulse_core::EngineConfig::new(dir.clone());
        cfg.role = linkpulse_core::DeviceRole::ControllerOnly;
        cfg.enable_mdns = false;
        cfg.enable_udp_discovery = false;
        cfg.enable_lan_pair_server = false;
        cfg.rtt_probe_interval = Duration::from_secs(60);
        let engine = LinkPulseEngine::start_with_store(cfg, cred_store.clone())
            .await
            .unwrap();
        let id = Arc::new(ClientIdentity::generate_ephemeral().unwrap());
        let streaming = Arc::new(LiveStreamingController::new(id, cred_store, None));
        runtime.bind_test_reaper_with_engine(authority, &engine, &streaming);

        runtime.assist.record_remote_issued_ticket(&AssistCodeTicket {
            assist_id,
            device_id: "host-n02-404".to_string(),
            nine_digit_code: "123456789".to_string(),
            temp_code: "ABCDEF".to_string(),
            expires_at: Utc::now() + ChronoDuration::minutes(10),
            allowed_permissions: SessionPermission::view_only(),
            max_duration_secs: 600,
        });

        let server_url = format!("http://{addr}");
        // Step 0: HTTP 404 MUST return Err and retain PendingRemoteRevokeEntry!
        let err_404 = revoke_assist_ticket_with_remote_sync(
            &runtime.reaper_shared,
            assist_id,
            "revoke test",
            |aid, reason| async move {
                assist_revoke_remote_http(&server_url, "jwt-n02-404", aid, &reason).await
            },
        )
        .await
        .expect_err("N02 violation: HTTP 404 on remote revoke MUST return Err!");
        assert!(err_404.contains("404"), "unexpected error: {err_404}");
        assert!(
            runtime.assist.is_pending_remote_revoke(assist_id),
            "N02 violation: HTTP 404 MUST retain PendingRemoteRevokeEntry!"
        );

        // Steps 1, 2, 3: malformed / mismatched / revoked:false 200 responses MUST retain pending!
        for attempt in 1..=3 {
            let _ = reap_expired_assist_sessions(&runtime.reaper_shared, Utc::now()).await;
            assert!(
                runtime.assist.is_pending_remote_revoke(assist_id),
                "N02 violation: unacknowledged 200 response (step {attempt}) MUST retain pending entry"
            );
        }

        // Step 4: HTTP 200 with exact matching `{ assist_id, revoked: true }` clears pending!
        let _ = reap_expired_assist_sessions(&runtime.reaper_shared, Utc::now()).await;
        assert!(
            !runtime.assist.is_pending_remote_revoke(assist_id),
            "N02: exact matching {{assist_id, revoked: true}} must clear pending entry"
        );
        assert_eq!(step.load(Ordering::SeqCst), 5);

        let _ = srv_stop_tx.send(true);
        srv.await.unwrap();
        engine.shutdown().await;
        drop(runtime);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn i09_and_n08_clipboard_requests_file_download_and_correlates_file_acks_without_timeout_corruption() {
        // I09: Verify BOTH clipboard subscription permission builders request `file_download: true`!
        let text_sub_perm = clipboard_subscription_permissions(false);
        assert!(text_sub_perm.tools.clipboard_read);
        assert!(text_sub_perm.tools.clipboard_write);
        assert!(
            text_sub_perm.tools.file_download,
            "I09 violation: clipboard text subscription MUST request file_download: true"
        );
        let offer_sub_perm = clipboard_subscription_permissions(true);
        assert!(offer_sub_perm.tools.clipboard_read);
        assert!(offer_sub_perm.tools.clipboard_write);
        assert!(offer_sub_perm.tools.file_upload);
        assert!(
            offer_sub_perm.tools.file_download,
            "I09 violation: clipboard file-offer subscription MUST request file_download: true"
        );

        // N08: Reproduce timeout + subsequent unrelated TextUpdate/wrong-seq ACK + concurrent
        // second FileRequest -> ZERO cross-request ACK corruption and ZERO leftover waiters!
        let backend = Arc::new(MemoryClipboardBackend::new());
        let clip = Arc::new(DesktopClipboardManager::with_backend(
            Arc::clone(&backend) as Arc<dyn ClipboardBackend>,
        ));
        let (mut peer_stream, local_stream) = BusStream::pair(BusStreamKind::Clipboard, 32);
        clip.attach_subscription_stream(
            "peer-n08".to_string(),
            "local-n08".to_string(),
            local_stream,
            None,
            Some(Uuid::new_v4()),
            None,
        );

        // Peer sends FileOffer { seq: 10, files: [file-a] }.
        peer_stream
            .send(BusFrame::Clipboard(ClipboardMessage::FileOffer {
                origin_device_id: "peer-n08".to_string(),
                seq: 10,
                files: vec![ClipboardFileDescriptor {
                    id: "file-a".to_string(),
                    name: "report.pdf".to_string(),
                    size_bytes: 1024,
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

        // Send a TextUpdate { seq: 11 } that will be acknowledged late AFTER FileRequest #1 times out!
        let clip_text = Arc::clone(&clip);
        let text_fut = tokio::spawn(async move {
            let _ = tokio::time::timeout(
                Duration::from_millis(60),
                clip_text.send_and_await_ack(
                    "peer-n08",
                    11,
                    ClipboardMessage::TextUpdate {
                        origin_device_id: "local-n08".to_string(),
                        seq: 11,
                        sha256: sha256_hex(b"hello"),
                        text: "hello".to_string(),
                    },
                ),
            )
            .await;
        });
        let text_frame = peer_stream.recv().await.unwrap();
        assert!(matches!(
            text_frame,
            BusFrame::Clipboard(ClipboardMessage::TextUpdate { seq: 11, .. })
        ));
        text_fut.await.unwrap();

        // Request 1 times out (peer never replies in 80ms) -> RAII guard MUST immediately remove waiter!
        let r1_tid = Uuid::new_v4();
        let req1_err = clip
            .send_file_request_and_await_ack_with_timeout(
                "peer-n08",
                r1_tid,
                vec!["file-a".to_string()],
                Duration::from_millis(80),
            )
            .await
            .expect_err("request 1 must time out");
        assert!(req1_err.contains("超时"));
        let f1 = peer_stream.recv().await.unwrap();
        assert!(matches!(
            f1,
            BusFrame::Clipboard(ClipboardMessage::FileRequest { transfer_id, .. }) if transfer_id == r1_tid
        ));
        assert_eq!(
            clip.pending_file_request_waiter_count("peer-n08"),
            0,
            "N08 violation: timed-out FileRequest waiter MUST be removed immediately by RAII WaiterGuard!"
        );

        // Now start Request 2 AND concurrent Request 3 (serialized per peer by AsyncMutex!).
        let clip_r2 = Arc::clone(&clip);
        let clip_r3 = Arc::clone(&clip);
        let r2_tid = Uuid::new_v4();
        let r3_tid = Uuid::new_v4();
        let req2_task = tokio::spawn(async move {
            clip_r2
                .send_file_request_and_await_ack_with_timeout(
                    "peer-n08",
                    r2_tid,
                    vec!["file-a".to_string()],
                    Duration::from_secs(3),
                )
                .await
        });
        let req3_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            clip_r3
                .send_file_request_and_await_ack_with_timeout(
                    "peer-n08",
                    r3_tid,
                    vec!["file-a".to_string()],
                    Duration::from_secs(3),
                )
                .await
        });

        // Receive ONLY Request 2 first (Request 3 must still be blocked on per-peer mutex!).
        let f2 = peer_stream.recv().await.unwrap();
        assert!(matches!(
            f2,
            BusFrame::Clipboard(ClipboardMessage::FileRequest { transfer_id, .. }) if transfer_id == r2_tid
        ));

        // Peer injects FOUR unrelated/corrupting ACKs while Request 2 is waiting:
        // (a) Late TextUpdate Ack { seq: 11, accepted: false } -> MUST BE IGNORED!
        // (b) Out-of-order unrelated offer Ack { seq: 99, accepted: false } -> MUST BE IGNORED!
        // (c) Delayed ACK from timed-out Request 1 (`file_request_ack_seq(r1_tid)`) -> MUST BE IGNORED!
        // (d) Uncorrelated wildcard `seq: 0` ACK -> MUST BE IGNORED!
        peer_stream
            .send(BusFrame::Clipboard(ClipboardMessage::Ack {
                seq: 11,
                accepted: false,
                reason: Some("stale text ack must not corrupt FileRequest".to_string()),
            }))
            .await
            .unwrap();
        peer_stream
            .send(BusFrame::Clipboard(ClipboardMessage::Ack {
                seq: 99,
                accepted: false,
                reason: Some("unrelated seq ack must not corrupt FileRequest".to_string()),
            }))
            .await
            .unwrap();
        peer_stream
            .send(BusFrame::Clipboard(ClipboardMessage::Ack {
                seq: ClipboardMessage::file_request_ack_seq(r1_tid),
                accepted: true,
                reason: None,
            }))
            .await
            .unwrap();
        peer_stream
            .send(BusFrame::Clipboard(ClipboardMessage::Ack {
                seq: 0,
                accepted: true,
                reason: None,
            }))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(
            !req2_task.is_finished(),
            "N08 violation: stale/delayed/seq=0 ACKs corrupted in-flight FileRequest 2!"
        );

        // Now send the REAL correlated ACK matching `r2_tid` -> satisfies Request 2!
        peer_stream
            .send(BusFrame::Clipboard(ClipboardMessage::Ack {
                seq: ClipboardMessage::file_request_ack_seq(r2_tid),
                accepted: true,
                reason: None,
            }))
            .await
            .unwrap();
        req2_task
            .await
            .unwrap()
            .expect("Request 2 must succeed on exact correlated transfer_id ACK");

        // Now Request 3 is released and transmitted cleanly -> reply with exact correlated `r3_tid` ACK.
        let f3 = peer_stream.recv().await.unwrap();
        assert!(matches!(
            f3,
            BusFrame::Clipboard(ClipboardMessage::FileRequest { transfer_id, .. }) if transfer_id == r3_tid
        ));
        peer_stream
            .send(BusFrame::Clipboard(ClipboardMessage::Ack {
                seq: ClipboardMessage::file_request_ack_seq(r3_tid),
                accepted: true,
                reason: None,
            }))
            .await
            .unwrap();
        req3_task
            .await
            .unwrap()
            .expect("Request 3 must succeed cleanly after serialization");
        assert_eq!(clip.pending_file_request_waiter_count("peer-n08"), 0);
    }

    #[tokio::test]
    async fn i10_and_i16_pause_resume_reuses_exact_bus_handle_and_originating_session_revokes_transfer() {
        // Part A (I10): Real end-to-end background worker pause + resume over live TLS 1.3 `:48191`
        // BusServer proves `transfer_resume` opens a fresh `Transfer` stream on the EXACT preserved
        // `AuthorizedBusHandle` & `transport_session_id` (ZERO second `AuthorizeSession`!) and
        // completes with exact SHA-256 fidelity!
        struct CountingAuthority {
            authorize_calls: Mutex<Vec<Uuid>>,
        }
        #[async_trait]
        impl SessionAuthority for CountingAuthority {
            async fn authorize(
                &self,
                req: SessionAuthRequest,
            ) -> Result<SessionAuthDecision, FoundationError> {
                self.authorize_calls.lock().unwrap().push(req.session_id);
                Ok(SessionAuthDecision {
                    allowed: true,
                    effective_permissions: req.requested_permissions,
                    reason: "ok".to_string(),
                })
            }
            async fn revoke(&self, _: &str, _: &str) -> Result<(), FoundationError> {
                Ok(())
            }
            async fn revoke_session(
                &self,
                _: Uuid,
                _: &str,
                _: &str,
            ) -> Result<(), FoundationError> {
                Ok(())
            }
        }

        let dir = temp_dir("i10-i16-preserved-bus");
        let host_root = dir.join("host_root");
        let recv_root = dir.join("recv_root");
        let ctrl_dir = dir.join("ctrl_dir");
        fs::create_dir_all(&host_root).unwrap();
        fs::create_dir_all(&recv_root).unwrap();
        fs::create_dir_all(&ctrl_dir).unwrap();

        let payload: Vec<u8> = (0..(512 * 1024)).map(|i| ((i * 29) % 251) as u8).collect();
        let expected_sha = sha256_hex(&payload);
        fs::write(host_root.join("big.bin"), &payload).unwrap();

        let server_id =
            generate_self_signed_identity("i10-host", &["127.0.0.1", "localhost"]).unwrap();
        let ctrl_identity = Arc::new(ClientIdentity::generate_ephemeral().unwrap());

        let host_tm = Arc::new(TransferManager::new(
            TransferConfig::with_root(&host_root)
                .with_chunk_size(32 * 1024)
                .with_rate_limit(128 * 1024, 32 * 1024),
        ));
        let mut registry = BusinessRegistry::new();
        registry.register(Arc::new(FileTransferModule::new(host_tm)));

        let auth = Arc::new(CountingAuthority {
            authorize_calls: Mutex::new(Vec::new()),
        });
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
        .with_authority(auth.clone())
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
        .unwrap();
        engine
            .trust_store()
            .upsert_host(TrustedHostRecord {
                device_id: "i10-host".to_string(),
                name: "I10 Host".to_string(),
                os: DeviceOs::Windows,
                spki_sha256: server_id.spki_sha256.clone(),
                media_spki_sha256: None,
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
        engine
            .trust_store()
            .upsert_controller(TrustedControllerRecord {
                client_device_id: "i10-host".to_string(),
                client_name: "I10 Host".to_string(),
                client_os: DeviceOs::Windows,
                client_spki_sha256: server_id.spki_sha256.clone(),
                engine_client_uuid: None,
                permission: SessionPermission::control_only().to_media_permission(),
                always_use_virtual_display: false,
                origin: TrustOrigin::LanOtpQr,
                account_id: None,
                trusted_at: Utc::now(),
                last_seen_at: None,
            })
            .unwrap();
        sync_controller_tool_consent(
            &engine.trust_store(),
            &server_id.spki_sha256,
            ToolPermission {
                file_download: true,
                file_upload: true,
                ..ToolPermission::none()
            },
        )
        .unwrap();

        let runtime = BusinessRuntime::new_with_reaper_interval(ctrl_dir.clone(), Duration::from_secs(60));
        runtime
            .prefs
            .update_patch(&json!({ "file_receive_dir": recv_root.to_string_lossy() }))
            .unwrap();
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

        let origin_sid = Uuid::new_v4();
        let tid = Uuid::new_v4();
        let dest = recv_root.join("big.bin");
        runtime
            .transfers
            .enqueue_for_peer_with_session(
                "i10-host".to_string(),
                Some(origin_sid),
                TransferRequest {
                    transfer_id: tid,
                    direction: TransferDirection::Download,
                    source_kind: TransferSourceKind::FileManager,
                    local_path: dest.to_string_lossy().to_string(),
                    remote_dir: String::new(),
                    conflict_policy: ConflictPolicy::Overwrite,
                },
                Some("big.bin".to_string()),
                None,
                None,
            )
            .await
            .unwrap();

        // Wait until transfer has received at least 1 chunk, then pause!
        let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
        while tokio::time::Instant::now() < deadline {
            if let Some(it) = runtime
                .transfers
                .list_queue(Some("i10-host"))
                .into_iter()
                .find(|i| i.transfer_id == tid)
            {
                if it.transferred_bytes > 0 && it.state == TransferState::Active {
                    runtime.transfers.pause(tid).expect("pause in-flight transfer");
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }

        // Wait until worker settles in Paused state.
        let pause_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < pause_deadline {
            let item = runtime
                .transfers
                .list_queue(Some("i10-host"))
                .into_iter()
                .find(|i| i.transfer_id == tid)
                .unwrap();
            if item.state == TransferState::Paused {
                // Give worker a tiny moment to exit execute_record_with_core_manager cleanly.
                tokio::time::sleep(Duration::from_millis(60)).await;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        let (orig_b, transport_b, has_preserved_bus) = runtime
            .transfers
            .record_session_bindings(tid)
            .expect("bindings");
        assert_eq!(
            orig_b,
            Some(origin_sid),
            "I16 violation: bus dispatch MUST NOT overwrite originating_session_id!"
        );
        let transport_sid = transport_b.expect("transport_session_id must be recorded");
        assert_ne!(transport_sid, origin_sid);
        assert!(
            has_preserved_bus,
            "I10 violation: paused transfer MUST preserve live AuthorizedBusHandle!"
        );
        assert_eq!(auth.authorize_calls.lock().unwrap().as_slice(), &[transport_sid]);

        // Resume via coordinator -> MUST reuse EXACT preserved AuthorizedBusHandle & transport_sid!
        runtime.transfers.resume(tid).expect("resume paused transfer");
        let done_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let mut final_state = TransferState::Pending;
        while tokio::time::Instant::now() < done_deadline {
            if let Some(it) = runtime
                .transfers
                .list_queue(Some("i10-host"))
                .into_iter()
                .find(|i| i.transfer_id == tid)
            {
                final_state = it.state;
                if matches!(
                    final_state,
                    TransferState::Completed | TransferState::Failed | TransferState::Cancelled
                ) {
                    assert_eq!(
                        final_state,
                        TransferState::Completed,
                        "I10 resume failed: {:?}",
                        it.error
                    );
                    assert_eq!(it.sha256.as_deref(), Some(expected_sha.as_str()));
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        assert_eq!(final_state, TransferState::Completed);
        assert_eq!(
            auth.authorize_calls.lock().unwrap().as_slice(),
            &[transport_sid],
            "I10 violation: pause+resume MUST reuse the exact preserved AuthorizedBusHandle with ZERO second AuthorizeSession!"
        );
        assert_eq!(fs::read(&dest).unwrap(), payload);

        // Part B (I10 fail-closed when preserved bus handle died):
        let dead_tid = Uuid::new_v4();
        let src_dead = dir.join("dead.txt");
        fs::write(&src_dead, b"dead-bus-test").unwrap();
        let dead_origin = Uuid::new_v4();
        let dead_transport = Uuid::new_v4();
        runtime
            .transfers
            .enqueue_for_peer_with_session(
                "i10-host".to_string(),
                Some(dead_origin),
                TransferRequest {
                    transfer_id: dead_tid,
                    direction: TransferDirection::Upload,
                    source_kind: TransferSourceKind::FileManager,
                    local_path: src_dead.to_string_lossy().to_string(),
                    remote_dir: "uploads".to_string(),
                    conflict_policy: ConflictPolicy::Overwrite,
                },
                None,
                None,
                None,
            )
            .await
            .unwrap();
        // Simulate paused transfer whose preserved handle died (transport_session_id set, handle cleared).
        let _ = runtime.transfers.pause(dead_tid);
        runtime
            .transfers
            .set_test_transport_session_id(dead_tid, dead_transport);
        runtime.transfers.clear_test_paused_bus_handle(dead_tid);
        runtime.transfers.resume(dead_tid).unwrap();
        let fail_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        let mut dead_state = TransferState::Pending;
        while tokio::time::Instant::now() < fail_deadline {
            if let Some(it) = runtime
                .transfers
                .list_queue(Some("i10-host"))
                .into_iter()
                .find(|i| i.transfer_id == dead_tid)
            {
                dead_state = it.state;
                if dead_state == TransferState::Failed {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            dead_state,
            TransferState::Failed,
            "I10: resume with dead/missing preserved handle MUST fail closed cleanly"
        );

        // Part C (I16): Revoking `originating_session_id` cancels transfer even when
        // `transport_session_id` differs, while leaving unrelated sessions intact!
        let rt_i16 = BusinessRuntime::new_with_reaper_interval(dir.join("i16"), Duration::from_secs(60));
        let src_a = dir.join("i16_a.txt");
        let src_b = dir.join("i16_b.txt");
        fs::write(&src_a, b"aaa").unwrap();
        fs::write(&src_b, b"bbb").unwrap();

        let orig_a = Uuid::new_v4();
        let trans_a = Uuid::new_v4();
        let orig_b = Uuid::new_v4();
        let trans_b = Uuid::new_v4();
        let tid_a = Uuid::new_v4();
        let tid_b = Uuid::new_v4();

        rt_i16
            .transfers
            .enqueue_for_peer_with_session(
                "same-host".to_string(),
                Some(orig_a),
                TransferRequest {
                    transfer_id: tid_a,
                    direction: TransferDirection::Upload,
                    source_kind: TransferSourceKind::FileManager,
                    local_path: src_a.to_string_lossy().to_string(),
                    remote_dir: "uploads".to_string(),
                    conflict_policy: ConflictPolicy::Rename,
                },
                None,
                None,
                None,
            )
            .await
            .unwrap();
        rt_i16.transfers.set_test_transport_session_id(tid_a, trans_a);

        rt_i16
            .transfers
            .enqueue_for_peer_with_session(
                "same-host".to_string(),
                Some(orig_b),
                TransferRequest {
                    transfer_id: tid_b,
                    direction: TransferDirection::Upload,
                    source_kind: TransferSourceKind::FileManager,
                    local_path: src_b.to_string_lossy().to_string(),
                    remote_dir: "uploads".to_string(),
                    conflict_policy: ConflictPolicy::Rename,
                },
                None,
                None,
                None,
            )
            .await
            .unwrap();
        rt_i16.transfers.set_test_transport_session_id(tid_b, trans_b);

        // Revoking `orig_a` cancels transfer A even though `trans_a != orig_a`, preserving transfer B!
        assert_eq!(rt_i16.transfers.cancel_for_session(orig_a, "assist revoked"), 1);
        let q = rt_i16.transfers.list_queue(Some("same-host"));
        assert_eq!(
            q.iter().find(|i| i.transfer_id == tid_a).unwrap().state,
            TransferState::Cancelled
        );
        assert_eq!(
            q.iter().find(|i| i.transfer_id == tid_b).unwrap().state,
            TransferState::Pending
        );
        // Revoking `trans_b` cancels transfer B via transport_session_id!
        assert_eq!(rt_i16.transfers.cancel_for_session(trans_b, "bus revoked"), 1);
        let q2 = rt_i16.transfers.list_queue(Some("same-host"));
        assert_eq!(
            q2.iter().find(|i| i.transfer_id == tid_b).unwrap().state,
            TransferState::Cancelled
        );

        drop(rt_i16);
        engine.shutdown().await;
        drop(runtime);
        drop(server);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn c11_host_inbound_transfer_sink_dispatches_via_shared_manager_without_active_window() {
        let dir = temp_dir("c11-host-inbound-sink");
        let recv_root = dir.join("recv_root");
        fs::create_dir_all(&recv_root).unwrap();

        let runtime = BusinessRuntime::new_with_reaper_interval(dir.clone(), Duration::from_secs(60));
        runtime
            .prefs
            .update_patch(&json!({ "file_receive_dir": recv_root.to_string_lossy() }))
            .unwrap();

        let shared_tm = runtime.shared_transfer_manager();
        assert!(Arc::ptr_eq(
            &shared_tm,
            &runtime.transfers.shared_core_manager().unwrap()
        ));

        let sample = dir.join("inbound_clip.txt");
        fs::write(&sample, b"host inbound clipboard file").unwrap();

        // 1. WITHOUT any active outbound GPU window context, `host_inbound_transfer_sink()`
        //    cleanly dispatches inbound requests into the ONE shared core `TransferManager`!
        let inbound_tid = Uuid::new_v4();
        let inbound_item = runtime
            .host_inbound_transfer_sink()
            .enqueue(TransferRequest {
                transfer_id: inbound_tid,
                direction: TransferDirection::Download,
                source_kind: TransferSourceKind::ClipboardFile,
                local_path: sample.to_string_lossy().to_string(),
                remote_dir: "clipboard".to_string(),
                conflict_policy: ConflictPolicy::Rename,
            })
            .await
            .expect("C11: host inbound TransferSink must succeed without active outbound window");
        assert_eq!(inbound_item.transfer_id, inbound_tid);
        assert!(
            shared_tm.get_item(inbound_tid).is_some(),
            "C11: inbound sink item MUST reside in the ONE shared TransferManager!"
        );

        // 2. Direct `DesktopTransferCoordinator::enqueue` AND `enqueue_for_session` for host inbound
        //    ClipboardFile Download also route through the shared manager without requiring an outbound active window!
        let clip_dl_tid = Uuid::new_v4();
        let clip_dl_item = runtime
            .transfers
            .enqueue(TransferRequest {
                transfer_id: clip_dl_tid,
                direction: TransferDirection::Download,
                source_kind: TransferSourceKind::ClipboardFile,
                local_path: sample.to_string_lossy().to_string(),
                remote_dir: "clipboard".to_string(),
                conflict_policy: ConflictPolicy::Rename,
            })
            .await
            .expect("C11: inbound ClipboardFile Download must work without active outbound window");
        assert_eq!(clip_dl_item.transfer_id, clip_dl_tid);
        assert!(shared_tm.get_item(clip_dl_tid).is_some());

        let bound_sid = Uuid::new_v4();
        let peer_spki =
            "spki-c11c11c11c11c11c11c11c11c11c11c11c11c11c11c11c11c11c11c11c11c11c";
        let sink_bound_tid = Uuid::new_v4();
        let sink_bound_item = runtime
            .host_inbound_transfer_sink()
            .enqueue_for_session(
                TransferRequest {
                    transfer_id: sink_bound_tid,
                    direction: TransferDirection::Download,
                    source_kind: TransferSourceKind::ClipboardFile,
                    local_path: sample.to_string_lossy().to_string(),
                    remote_dir: "clipboard".to_string(),
                    conflict_policy: ConflictPolicy::Rename,
                },
                bound_sid,
                peer_spki,
            )
            .await
            .expect("C11: host_inbound_transfer_sink.enqueue_for_session must succeed");
        assert_eq!(sink_bound_item.transfer_id, sink_bound_tid);
        assert!(shared_tm.get_item(sink_bound_tid).is_some());

        let coord_bound_tid = Uuid::new_v4();
        let coord_bound_item = runtime
            .transfers
            .enqueue_for_session(
                TransferRequest {
                    transfer_id: coord_bound_tid,
                    direction: TransferDirection::Download,
                    source_kind: TransferSourceKind::ClipboardFile,
                    local_path: sample.to_string_lossy().to_string(),
                    remote_dir: "clipboard".to_string(),
                    conflict_policy: ConflictPolicy::Rename,
                },
                bound_sid,
                peer_spki,
            )
            .await
            .expect("C11: DesktopTransferCoordinator.enqueue_for_session must succeed for host inbound ClipboardFile");
        assert_eq!(coord_bound_item.transfer_id, coord_bound_tid);
        assert!(shared_tm.get_item(coord_bound_tid).is_some());

        // 3. Outbound GPU window drop (`active_file_drop_sink`, `WindowDrop` Upload) MUST STILL
        //    fail closed `Unauthorized` when no active connected peer session exists!
        let (_, active_drop) = runtime.transfer_wiring();
        let drop_err = active_drop
            .unwrap()
            .enqueue(TransferRequest {
                transfer_id: Uuid::new_v4(),
                direction: TransferDirection::Upload,
                source_kind: TransferSourceKind::WindowDrop,
                local_path: sample.to_string_lossy().to_string(),
                remote_dir: "Downloads".to_string(),
                conflict_policy: ConflictPolicy::Rename,
            })
            .await
            .expect_err("C11: outbound WindowDrop MUST fail closed without active peer session");
        assert!(matches!(drop_err, FoundationError::Unauthorized(_)));

        drop(runtime);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn f1_f2_f4_cross_account_candidates_route_independent_media_protection_and_prefs_consent_hydration() {
        use std::sync::atomic::AtomicBool;
        use linkpulse_core::{EngineConfig, TrustedControllerRecord};
        use linkpulse_proto::{
            CandidateType, ConnectionCandidate, EngineOtpTicket, HostRuntimeStatus,
            LinkPulsePermission, PermissionKind,
        };

        // --- Part A (F1): Cross-account WAN assist target NOT in `device_views()` resolves via
        //     `engine.prepare_route_with_candidates` instead of failing on `prepare_lan_route`! ---
        let dir = temp_dir("f1-f2-f4-convergence");
        let mut cfg = EngineConfig::new(dir.clone());
        cfg.role = linkpulse_core::DeviceRole::ControllerOnly;
        cfg.enable_mdns = false;
        cfg.enable_udp_discovery = false;
        cfg.enable_lan_pair_server = false;
        cfg.rtt_probe_interval = Duration::from_secs(60);
        let engine = LinkPulseEngine::start(cfg).await.expect("start engine");

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind listener");
        let addr = listener.local_addr().unwrap();
        let host_spki =
            "spki-f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1";

        // Confirm target is NOT in `device_views()` (so `prepare_route` alone fails).
        assert!(
            engine.prepare_route("cross-account-wan-host").await.is_err(),
            "baseline: unknown cross-account host is absent from device_views"
        );
        let prepared = engine
            .prepare_route_with_candidates(
                "cross-account-wan-host",
                host_spki,
                vec![ConnectionCandidate {
                    candidate_type: CandidateType::LanIpv4,
                    addr: addr.to_string(),
                    priority: 100,
                }],
                false,
            )
            .await
            .expect("F1: prepare_route_with_candidates must resolve cross-account assist candidates");
        assert_eq!(prepared.dial_host, "127.0.0.1");
        drop(listener);

        // F1 Relay fallback: when a cross-account WAN assist host advertises an UNREACHABLE
        // private LAN IPv4 candidate (RFC-1918 / closed port) alongside `allow_relay_fallback: true`,
        // `prepare_route_with_candidates` MUST probe, strip the unreachable LAN IPv4, and
        // automatically fall through to `RouteKind::Relay` via the installed relay transport!
        {
            use linkpulse_core::transport::{
                NoopRouteLease, PreparedRoute, ResolvedRoute, RouteKind, RouteRequest,
                TransportError, TransportLayer,
            };

            struct StubRelayTransport {
                seen_candidates: Mutex<Vec<Vec<CandidateType>>>,
            }
            #[async_trait::async_trait]
            impl TransportLayer for StubRelayTransport {
                async fn select_route(
                    &self,
                    candidates: &[ConnectionCandidate],
                ) -> Result<ResolvedRoute, TransportError> {
                    let cand = candidates
                        .first()
                        .cloned()
                        .ok_or(TransportError::NoReachableCandidate)?;
                    Ok(ResolvedRoute {
                        candidate: cand,
                        transport_name: "stub-relay-v1",
                    })
                }

                async fn prepare_route(
                    &self,
                    request: &RouteRequest,
                ) -> Result<PreparedRoute, TransportError> {
                    self.seen_candidates.lock().unwrap().push(
                        request
                            .candidates
                            .iter()
                            .map(|c| c.candidate_type)
                            .collect(),
                    );
                    Ok(PreparedRoute {
                        dial_host: "127.0.0.1".to_string(),
                        stream_http_port: request.stream_http_port,
                        stream_https_port: request.stream_https_port,
                        lan_ctrl_port: 48191,
                        kind: RouteKind::Relay,
                        is_remote: true,
                        mtu_packet_size: 1024,
                        candidate: ConnectionCandidate {
                            candidate_type: CandidateType::Relay,
                            addr: "relay://stub".to_string(),
                            priority: 10,
                        },
                        transport_name: "stub-relay-v1",
                        lease: Box::new(NoopRouteLease),
                    })
                }
            }

            let closed_port = {
                let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
                l.local_addr().unwrap().port()
            };
            let stub_relay = Arc::new(StubRelayTransport {
                seen_candidates: Mutex::new(Vec::new()),
            });
            engine
                .route_selector()
                .set_fallback(Some(Arc::clone(&stub_relay) as Arc<dyn TransportLayer>));

            let relay_route = engine
                .prepare_route_with_candidates(
                    "cross-account-wan-host",
                    host_spki,
                    vec![ConnectionCandidate {
                        candidate_type: CandidateType::LanIpv4,
                        addr: format!("127.0.0.1:{closed_port}"),
                        priority: 100,
                    }],
                    true,
                )
                .await
                .expect("F1: unreachable LAN candidate with allow_relay_fallback=true MUST fall back to Relay");
            assert_eq!(relay_route.kind, RouteKind::Relay);
            assert_eq!(relay_route.transport_name, "stub-relay-v1");
            let observed = stub_relay.seen_candidates.lock().unwrap();
            assert_eq!(observed.len(), 1);
            assert_eq!(
                observed[0],
                vec![CandidateType::Relay],
                "F1: probed unreachable LanIpv4 candidate must be stripped before invoking Relay fallback"
            );
        }

        // --- Part B (F4): `desktop_prefs_ipc_value_with_consent` hydrates persisted TrustStore
        //     controller tool consent across restarts! ---
        let ctrl_spki =
            "spki-f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4";
        let expected_tools = ToolPermission {
            terminal: true,
            file_upload: true,
            clipboard_read: true,
            ..ToolPermission::none()
        };
        engine
            .trust_store()
            .upsert_controller_with_tools(
                TrustedControllerRecord {
                    client_device_id: "ctrl-f4".to_string(),
                    client_name: "F4 Controller".to_string(),
                    client_os: DeviceOs::Macos,
                    client_spki_sha256: ctrl_spki.to_string(),
                    engine_client_uuid: Some("eng-f4".to_string()),
                    permission: LinkPulsePermission::full_control(),
                    always_use_virtual_display: false,
                    origin: TrustOrigin::LanOtpQr,
                    account_id: None,
                    trusted_at: Utc::now(),
                    last_seen_at: None,
                },
                expected_tools,
            )
            .expect("seed controller tool consent");
        let prefs_ipc = desktop_prefs_ipc_value_with_consent(
            &DesktopPrefs::default(),
            engine.trust_store().as_ref(),
        );
        let hydrated: HashMap<String, ToolPermission> = serde_json::from_value(
            prefs_ipc
                .get("controller_tool_permissions")
                .expect("F4: desktop_prefs_get must include controller_tool_permissions")
                .clone(),
        )
        .expect("parse controller_tool_consent map");
        assert_eq!(hydrated.get(ctrl_spki), Some(&expected_tools));

        // --- Part C (F2): `apply_targeted_assist_session_teardown_full` protects BOTH independent
        //     confirmed media sessions in `hosted_media_sessions` AND unconnected peers (`connected == false`)! ---
        struct MockDisconnectHostControl {
            clients: Mutex<Vec<PairedEngineClient>>,
            disconnects: Mutex<Vec<Option<String>>>,
        }
        #[async_trait::async_trait]
        impl HostControlContract for MockDisconnectHostControl {
            async fn status(&self) -> Result<HostRuntimeStatus, linkpulse_core::HostControlError> {
                Ok(HostRuntimeStatus::unsupported("mock"))
            }
            async fn probe(&self, _: bool) -> Result<HostRuntimeStatus, linkpulse_core::HostControlError> {
                Ok(HostRuntimeStatus::unsupported("mock"))
            }
            async fn set_allow_remote(&self, _: bool) -> Result<HostRuntimeStatus, linkpulse_core::HostControlError> {
                Ok(HostRuntimeStatus::unsupported("mock"))
            }
            async fn issue_engine_otp(&self, _: &str) -> Result<EngineOtpTicket, linkpulse_core::HostControlError> {
                Err(linkpulse_core::HostControlError::Unsupported)
            }
            async fn submit_engine_pin(&self, _: &str, _: &str) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn list_clients(&self) -> Result<Vec<PairedEngineClient>, linkpulse_core::HostControlError> {
                Ok(self.clients.lock().unwrap().clone())
            }
            async fn update_client_permission(
                &self,
                _: &str,
                _: LinkPulsePermission,
                _: bool,
            ) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn revoke_client(&self, _: &str) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn disconnect_session(&self, uuid: Option<&str>) -> Result<(), linkpulse_core::HostControlError> {
                self.disconnects
                    .lock()
                    .unwrap()
                    .push(uuid.map(ToOwned::to_owned));
                Ok(())
            }
            async fn send_sas(&self) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn open_permission_settings(&self, _: PermissionKind) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn shutdown(&self) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
        }

        let spki_indep =
            "spki-f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2";
        let spki_idle =
            "spki-f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3";
        let hc = Arc::new(MockDisconnectHostControl {
            clients: Mutex::new(vec![
                PairedEngineClient {
                    uuid: "eng-peer-f2".to_string(),
                    name: "Peer F2".to_string(),
                    permission: LinkPulsePermission::full_control(),
                    always_use_virtual_display: false,
                    connected: true,
                    spki_sha256: Some(spki_indep.to_string()),
                    paired_at: None,
                },
                PairedEngineClient {
                    uuid: "eng-idle-f2".to_string(),
                    name: "Idle Helper".to_string(),
                    permission: LinkPulsePermission::view_only(),
                    always_use_virtual_display: false,
                    connected: false,
                    spki_sha256: Some(spki_idle.to_string()),
                    paired_at: None,
                },
            ]),
            disconnects: Mutex::new(Vec::new()),
        });
        let hms: Arc<Mutex<HashMap<Uuid, crate::HostedMediaSessionRecord>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let sid_indep = Uuid::new_v4();
        assert!(crate::record_hosted_media_session(
            hms.as_ref(),
            sid_indep,
            Some("peer-f2"),
            Some(spki_indep),
            Some("eng-peer-f2"),
            true,
            None,
        ));

        let runtime = BusinessRuntime::new_with_reaper_interval(dir.clone(), Duration::from_secs(60));
        let stream_ctrl = Arc::new(LiveStreamingController::from_identity(Arc::new(
            linkpulse_stream::ClientIdentity::generate_ephemeral().unwrap(),
        )));
        let authority = Arc::new(RecordingAuthority::new());
        {
            let mut guard = runtime.reaper_shared.bindings.write().unwrap();
            *guard = Some(AssistReaperBindings {
                authority: Arc::clone(&authority) as Arc<dyn SessionAuthority>,
                engine: None,
                host_control: Some(Arc::clone(&hc) as Arc<dyn HostControlContract>),
                trust_store: Some(engine.trust_store()),
                hosted_media_sessions: Some(Arc::clone(&hms)),
                streaming: Arc::downgrade(&stream_ctrl),
                app_handle: None,
            });
        }

        // Overlapping `view: true` assist expiry on Peer F2 MUST NOT sever `sid_indep`!
        let sid_overlap = Uuid::new_v4();
        apply_targeted_assist_session_teardown_full(
            &runtime.reaper_shared,
            Uuid::new_v4(),
            Some(sid_overlap),
            &[],
            Some("local-host"),
            Some("peer-f2"),
            Some(spki_indep),
            true,
            true,
            "overlapping assist expired",
        )
        .await;
        assert!(
            hc.disconnects.lock().unwrap().is_empty(),
            "F2: overlapping assist teardown MUST NOT disconnect independent confirmed media session!"
        );

        // Unused assist (`connected: false`) MUST NOT call `disconnect_session` either!
        let sid_idle = Uuid::new_v4();
        apply_targeted_assist_session_teardown_full(
            &runtime.reaper_shared,
            Uuid::new_v4(),
            Some(sid_idle),
            &[],
            Some("local-host"),
            Some("idle-helper"),
            Some(spki_idle),
            true,
            true,
            "idle assist expired",
        )
        .await;
        assert!(
            hc.disconnects.lock().unwrap().is_empty(),
            "F2: unused unconnected assist teardown MUST NOT invoke host_control.disconnect_session!"
        );

        let _ = AtomicBool::new(false);
        engine.shutdown().await;
        drop(runtime);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn w7_c12_bus_first_multi_tool_requests_fresh_secondary_grant_and_authoritative_controller_spki() {
        // Part A: Authoritative controller SPKI validation on `assist_redeem`.
        let auth_spki =
            "spki-1111111111111111111111111111111111111111111111111111111111111111";
        let host_spki =
            "spki-2222222222222222222222222222222222222222222222222222222222222222";
        assert_eq!(
            resolve_authoritative_controller_spki("", auth_spki)
                .expect("empty incoming SPKI must derive authoritative controller SPKI"),
            auth_spki
        );
        assert_eq!(
            resolve_authoritative_controller_spki(&auth_spki.to_ascii_uppercase(), auth_spki)
                .expect("matching case-insensitive SPKI must succeed"),
            auth_spki
        );
        assert!(
            resolve_authoritative_controller_spki(host_spki, auth_spki).is_err(),
            "C12 violation: conflicting non-empty SPKI (e.g. local host SPKI) MUST fail closed"
        );
        assert!(
            resolve_authoritative_controller_spki("not-valid-spki", auth_spki).is_err(),
            "C12 violation: malformed non-empty SPKI MUST fail closed"
        );

        // Part B: Bus-first `terminal` -> subsequent `port_mapping` (outside first bus handle's
        // scope, inside assist grant scope) MUST request a fresh scoped tool-only secondary grant
        // instead of resending the already-spent single-use original assist token!
        struct SingleUseMultiToolAuthority {
            spent_tokens: Mutex<HashSet<String>>,
            seen_tokens: Mutex<Vec<(Uuid, Option<String>)>>,
        }
        #[async_trait]
        impl SessionAuthority for SingleUseMultiToolAuthority {
            async fn authorize(
                &self,
                req: SessionAuthRequest,
            ) -> Result<SessionAuthDecision, FoundationError> {
                self.seen_tokens
                    .lock()
                    .unwrap()
                    .push((req.session_id, req.grant_token.clone()));
                if let Some(ref tok) = req.grant_token {
                    let mut spent = self.spent_tokens.lock().unwrap();
                    if !spent.insert(tok.clone()) {
                        return Err(FoundationError::Unauthorized(format!(
                            "DOUBLE CONSUME DETECTED for single-use token {tok}"
                        )));
                    }
                }
                Ok(SessionAuthDecision {
                    allowed: true,
                    effective_permissions: req.requested_permissions,
                    reason: "ok".to_string(),
                })
            }
            async fn revoke(&self, _: &str, _: &str) -> Result<(), FoundationError> {
                Ok(())
            }
            async fn revoke_session(
                &self,
                _: Uuid,
                _: &str,
                _: &str,
            ) -> Result<(), FoundationError> {
                Ok(())
            }
        }

        let dir = temp_dir("w7-c12-bus-first-multi");
        let server_id =
            generate_self_signed_identity("c12-multi-host", &["127.0.0.1", "localhost"]).unwrap();
        let ctrl_id = Arc::new(ClientIdentity::generate_ephemeral().unwrap());
        let ctrl_spki = ctrl_id.spki_sha256().unwrap();

        let authority = Arc::new(SingleUseMultiToolAuthority {
            spent_tokens: Mutex::new(HashSet::new()),
            seen_tokens: Mutex::new(Vec::new()),
        });
        let mut registry = BusinessRegistry::new();
        registry.register(Arc::new(TerminalModule::default()));
        registry.register(Arc::new(PortMappingModule::default()));
        let bus_server = BusServer::new(
            BusServerConfig {
                bind_addr: "127.0.0.1:0".parse().unwrap(),
                tls: BusTlsServerConfig {
                    identity: server_id.clone(),
                    require_client_auth: true,
                },
            },
            Arc::new(registry),
        )
        .with_authority(authority.clone())
        .start()
        .await
        .expect("start bus server");

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let fresh_grant_count = Arc::new(AtomicUsize::new(0));
        let fresh_grant_count_srv = Arc::clone(&fresh_grant_count);
        let spki_srv = ctrl_spki.clone();
        let bus_port = bus_server.local_addr().port();
        let (srv_stop_tx, mut srv_stop_rx) = watch::channel(false);

        let srv = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    biased;
                    _ = wait_watch_true(&mut srv_stop_rx) => break,
                    res = listener.accept() => res,
                };
                let Ok((mut sock, _)) = accepted else { break };
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                let mut content_len: Option<usize> = None;
                let mut header_end: Option<usize> = None;
                loop {
                    let n = match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    raw.extend_from_slice(&buf[..n]);
                    if header_end.is_none() {
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = Some(pos + 4);
                            for line in String::from_utf8_lossy(&raw[..pos]).lines() {
                                if let Some((k, v)) = line.split_once(':') {
                                    if k.trim().eq_ignore_ascii_case("content-length") {
                                        content_len = v.trim().parse::<usize>().ok();
                                    }
                                }
                            }
                            if content_len.unwrap_or(0) == 0 {
                                break;
                            }
                        }
                    }
                    if let (Some(he), Some(cl)) = (header_end, content_len) {
                        if raw.len() >= he + cl {
                            break;
                        }
                    }
                }
                let Some(he) = header_end else { continue };
                let head_line = String::from_utf8_lossy(&raw[..he])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                if head_line.starts_with("POST /api/v1/sessions ") {
                    let req: SessionRequest = serde_json::from_slice(&raw[he..]).unwrap();
                    let resolved = SessionPermission::resolve_requested(
                        req.view_only,
                        req.requested_permissions,
                    )
                    .unwrap();
                    assert!(
                        !resolved.view && !resolved.input,
                        "C12 secondary tool grant MUST be tools_only (view=false, input=false)"
                    );
                    let idx = fresh_grant_count_srv.fetch_add(1, Ordering::SeqCst) + 1;
                    let grant = SessionGrant {
                        session_id: Uuid::new_v4(),
                        target_device_id: req.target_device_id,
                        token: format!("lpg_bus_first_sec_{idx}"),
                        expires_at: Utc::now() + ChronoDuration::minutes(30),
                        candidates: vec![ConnectionCandidate {
                            candidate_type: CandidateType::LanIpv4,
                            addr: format!("127.0.0.1:{bus_port}"),
                            priority: 100,
                        }],
                        controller_spki_sha256: Some(spki_srv.clone()),
                        allowed_permissions: resolved,
                        revoked: false,
                    };
                    let body = serde_json::to_string(&grant).unwrap();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else {
                    let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n[]";
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
            }
        });

        let cred_store = Arc::new(MemoryCredentialStore::default());
        cred_store
            .save(&PersistedState {
                server_url: format!("http://{server_addr}"),
                access_token: Some("jwt-c12-multi".to_string()),
                user: Some(UserProfile {
                    user_id: "user-c12-multi".to_string(),
                    account: "multi@example.com".to_string(),
                    display_name: "Multi User".to_string(),
                }),
                allow_remote: false,
                quality: QualityPreset::Balanced,
                device_id: "ctrl-c12-multi".to_string(),
                device_name: Some("Ctrl Multi".to_string()),
            })
            .unwrap();
        let mut cfg = linkpulse_core::EngineConfig::new(dir.clone());
        cfg.role = linkpulse_core::DeviceRole::ControllerOnly;
        cfg.enable_mdns = false;
        cfg.enable_udp_discovery = false;
        cfg.enable_lan_pair_server = false;
        cfg.rtt_probe_interval = Duration::from_secs(60);
        let engine = LinkPulseEngine::start_with_store(cfg, cred_store.clone())
            .await
            .unwrap();
        engine
            .trust_store()
            .upsert_host(TrustedHostRecord {
                device_id: "c12-multi-host".to_string(),
                name: "C12 Multi Host".to_string(),
                os: DeviceOs::Windows,
                spki_sha256: server_id.spki_sha256.clone(),
                media_spki_sha256: None,
                origin: TrustOrigin::LanOtpQr,
                last_known_addr: Some("127.0.0.1".to_string()),
                stream_http_port: Some(48189),
                stream_https_port: Some(48184),
                lan_ctrl_port: Some(bus_port),
                mac_address: None,
                account_id: Some("user-c12-multi".to_string()),
                trusted_at: Utc::now(),
                last_connected_at: None,
            })
            .unwrap();

        let runtime =
            BusinessRuntime::new_with_reaper_interval(dir.clone(), Duration::from_secs(60));
        let streaming = Arc::new(LiveStreamingController::new(
            Arc::clone(&ctrl_id),
            cred_store,
            None,
        ));
        let now = Utc::now();
        let assist_sid = Uuid::new_v4();
        let original_token = "lpa_single_use_bus_first_multi_tool".to_string();
        let assist_perms = SessionPermission {
            view: true,
            input: true,
            tools: ToolPermission {
                terminal: true,
                port_mapping: true,
                ..ToolPermission::none()
            },
        };
        runtime.assist.store_redeemed_grant_for_account(
            Some("user-c12-multi"),
            AssistRedeemResponse {
                assist_id: Uuid::new_v4(),
                target_device_id: "c12-multi-host".to_string(),
                target_spki_sha256: Some(server_id.spki_sha256.clone()),
                grant: SessionGrant {
                    session_id: assist_sid,
                    target_device_id: "c12-multi-host".to_string(),
                    token: original_token.clone(),
                    expires_at: now + ChronoDuration::minutes(10),
                    candidates: vec![],
                    controller_spki_sha256: Some(ctrl_spki.clone()),
                    allowed_permissions: assist_perms,
                    revoked: false,
                },
            },
        );

        // 1. Bus-first Tool #1 (`Terminal`) consumes the single-use assist token ONCE.
        let term_req = SessionPermission::tools_only(ToolPermission {
            terminal: true,
            ..ToolPermission::none()
        });
        let (h_term, _s_term, sid_term, eff_term) = connect_authorized_remote_bus_with_handles(
            "c12-multi-host",
            BusStreamKind::Terminal,
            term_req,
            &engine,
            &streaming,
            &engine.trust_store(),
            &runtime.assist,
            &runtime.prefs,
        )
        .await
        .expect("bus-first terminal must succeed");
        assert_eq!(sid_term, assist_sid);
        assert!(eff_term.tools.terminal && !eff_term.tools.port_mapping);
        assert_eq!(fresh_grant_count.load(Ordering::SeqCst), 0);
        assert!(runtime.assist.has_consumed_original_assist_token(assist_sid));

        // 2. Bus-first Tool #2 (`Forward` / `port_mapping`) is OUTSIDE `h_term`'s scope but INSIDE
        //    `assist.grant.allowed_permissions` -> MUST request a fresh scoped secondary tool grant
        //    instead of re-sending `original_token`!
        let fwd_req = SessionPermission::tools_only(ToolPermission {
            port_mapping: true,
            ..ToolPermission::none()
        });
        let (h_fwd, _s_fwd, sid_fwd, eff_fwd) = connect_authorized_remote_bus_with_handles(
            "c12-multi-host",
            BusStreamKind::Forward,
            fwd_req,
            &engine,
            &streaming,
            &engine.trust_store(),
            &runtime.assist,
            &runtime.prefs,
        )
        .await
        .expect("C12 bus-first -> second tool MUST succeed via fresh scoped secondary grant!");
        assert_ne!(
            sid_fwd, assist_sid,
            "second tool must get its own secondary grant session_id"
        );
        assert!(eff_fwd.tools.port_mapping && !eff_fwd.tools.terminal);
        assert_eq!(
            fresh_grant_count.load(Ordering::SeqCst),
            1,
            "must request exactly one fresh scoped tool-only secondary grant"
        );
        assert_eq!(
            runtime.assist.cached_assist_bus_handle_count(),
            2,
            "N06: BOTH bus-first terminal handle AND secondary port_mapping handle must be retained"
        );

        // 3. Re-opening BOTH `Terminal` AND `Forward` reuses their respective cached handles (0 new grants!).
        let (h_term_2, _s_term_2, sid_term_2, _) = connect_authorized_remote_bus_with_handles(
            "c12-multi-host",
            BusStreamKind::Terminal,
            term_req,
            &engine,
            &streaming,
            &engine.trust_store(),
            &runtime.assist,
            &runtime.prefs,
        )
        .await
        .expect("re-opening terminal must reuse cached handle 1");
        assert!(Arc::ptr_eq(&h_term, &h_term_2));
        assert_eq!(sid_term_2, assist_sid);

        let (h_fwd_2, _s_fwd_2, sid_fwd_2, _) = connect_authorized_remote_bus_with_handles(
            "c12-multi-host",
            BusStreamKind::Forward,
            fwd_req,
            &engine,
            &streaming,
            &engine.trust_store(),
            &runtime.assist,
            &runtime.prefs,
        )
        .await
        .expect("re-opening forward must reuse cached handle 2");
        assert!(Arc::ptr_eq(&h_fwd, &h_fwd_2));
        assert_eq!(sid_fwd_2, sid_fwd);
        assert_eq!(fresh_grant_count.load(Ordering::SeqCst), 1);

        // Verify `original_token` was presented to host authority AT MOST ONCE!
        let orig_uses = authority
            .seen_tokens
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, tok)| tok.as_deref() == Some(original_token.as_str()))
            .count();
        assert_eq!(orig_uses, 1, "single-use original assist token must NEVER be resent");

        drop(_s_term);
        drop(_s_term_2);
        drop(_s_fwd);
        drop(_s_fwd_2);
        drop(h_term);
        drop(h_term_2);
        drop(h_fwd);
        drop(h_fwd_2);
        let _ = srv_stop_tx.send(true);
        srv.await.unwrap();
        engine.shutdown().await;
        drop(runtime);
        drop(bus_server);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn w7_n06_multi_secondary_bus_handles_retained_and_all_evicted_on_logout_and_revoke() {
        let dir = temp_dir("w7-n06-multi-handles");
        let runtime =
            BusinessRuntime::new_with_reaper_interval(dir.clone(), Duration::from_secs(60));
        let now = Utc::now();

        let parent_sid = Uuid::new_v4();
        let bus_sid_1 = Uuid::new_v4();
        let bus_sid_2 = Uuid::new_v4();
        let term_perms = SessionPermission::tools_only(ToolPermission {
            terminal: true,
            ..ToolPermission::none()
        });
        let upload_perms = SessionPermission::tools_only(ToolPermission {
            file_upload: true,
            ..ToolPermission::none()
        });

        let drop_1 = runtime
            .assist
            .test_seed_cached_assist_bus_handle(
                Some("account-alice"),
                parent_sid,
                bus_sid_1,
                "host-multi",
                term_perms,
                now + ChronoDuration::minutes(10),
            )
            .await;
        let drop_2 = runtime
            .assist
            .test_seed_cached_assist_bus_handle(
                Some("account-alice"),
                parent_sid,
                bus_sid_2,
                "host-multi",
                upload_perms,
                now + ChronoDuration::minutes(10),
            )
            .await;

        // Opening second secondary tool session MUST retain BOTH (zero displacement!).
        assert_eq!(runtime.assist.cached_assist_bus_handle_count(), 2);
        assert!(!drop_1.load(Ordering::SeqCst));
        assert!(!drop_2.load(Ordering::SeqCst));

        // Stream-scoped lookup selects the exact matching handle for each tool!
        let (_, found_1, _) = runtime
            .assist
            .get_cached_assist_bus_handle_for_stream(
                Some("account-alice"),
                parent_sid,
                "host-multi",
                BusStreamKind::Terminal,
                term_perms.tools,
                now,
            )
            .expect("must find bus_sid_1 for Terminal");
        assert_eq!(found_1, bus_sid_1);

        let (_, found_2, _) = runtime
            .assist
            .get_cached_assist_bus_handle_for_stream(
                Some("account-alice"),
                parent_sid,
                "host-multi",
                BusStreamKind::Transfer,
                upload_perms.tools,
                now,
            )
            .expect("must find bus_sid_2 for Transfer/file_upload");
        assert_eq!(found_2, bus_sid_2);

        // Attach clipboard subscriptions bound to BOTH child sessions and bind SessionAuthority
        // to verify logout tears down BOTH!
        let authority = Arc::new(RecordingAuthority::new());
        let streaming = Arc::new(LiveStreamingController::from_identity(Arc::new(
            ClientIdentity::generate_ephemeral().unwrap(),
        )));
        runtime.bind_test_reaper_targets(authority.clone(), &streaming);
        let (_p1, l1) = BusStream::pair(BusStreamKind::Clipboard, 8);
        let (_p2, l2) = BusStream::pair(BusStreamKind::Clipboard, 8);
        runtime.clipboard.attach_subscription_stream(
            "peer-child-1".to_string(),
            "local".to_string(),
            l1,
            None,
            Some(bus_sid_1),
            None,
        );
        runtime.clipboard.attach_subscription_stream(
            "peer-child-2".to_string(),
            "local".to_string(),
            l2,
            None,
            Some(bus_sid_2),
            None,
        );
        assert!(runtime.clipboard.has_live_subscription("peer-child-1"));
        assert!(runtime.clipboard.has_live_subscription("peer-child-2"));

        // Logout (`sync_account_identity(None)`) via runtime MUST return & tear down BOTH!
        let evicted_count =
            sync_account_identity_across_runtime(&runtime.reaper_shared, None).await;
        assert!(
            evicted_count >= 2,
            "N06 violation: logout must evict BOTH child bus_session_ids (got {evicted_count})"
        );
        assert_eq!(runtime.assist.cached_assist_bus_handle_count(), 0);
        assert!(drop_1.load(Ordering::SeqCst), "bus_sid_1 handle must be dropped on logout");
        assert!(drop_2.load(Ordering::SeqCst), "bus_sid_2 handle must be dropped on logout");
        assert!(
            !runtime.clipboard.has_live_subscription("peer-child-1"),
            "bus_sid_1 clipboard subscription must be closed on logout"
        );
        assert!(
            !runtime.clipboard.has_live_subscription("peer-child-2"),
            "bus_sid_2 clipboard subscription must be closed on logout"
        );
        let revokes = authority.revoke_session_calls.lock().unwrap().clone();
        assert!(
            revokes.iter().any(|(sid, _, _)| *sid == bus_sid_1),
            "N06 violation: logout MUST revoke SessionAuthority for bus_sid_1"
        );
        assert!(
            revokes.iter().any(|(sid, _, _)| *sid == bus_sid_2),
            "N06 violation: logout MUST revoke SessionAuthority for bus_sid_2"
        );

        // Also verify `revoke_ticket` returns BOTH child secondary bus_session_ids!
        let assist_id = Uuid::new_v4();
        let parent_sid_2 = Uuid::new_v4();
        let child_a = Uuid::new_v4();
        let child_b = Uuid::new_v4();
        runtime.assist.store_redeemed_grant_for_account(
            Some("account-bob"),
            AssistRedeemResponse {
                assist_id,
                target_device_id: "host-rev".to_string(),
                target_spki_sha256: Some(
                    "spki-abababababababababababababababababababababababababababababababab"
                        .to_string(),
                ),
                grant: SessionGrant {
                    session_id: parent_sid_2,
                    target_device_id: "host-rev".to_string(),
                    token: "lpa_rev".to_string(),
                    expires_at: now + ChronoDuration::minutes(10),
                    candidates: vec![],
                    controller_spki_sha256: None,
                    allowed_permissions: SessionPermission {
                        view: true,
                        input: true,
                        tools: ToolPermission::all_enabled(),
                    },
                    revoked: false,
                },
            },
        );
        let drop_a = runtime
            .assist
            .test_seed_cached_assist_bus_handle(
                Some("account-bob"),
                parent_sid_2,
                child_a,
                "host-rev",
                term_perms,
                now + ChronoDuration::minutes(10),
            )
            .await;
        let drop_b = runtime
            .assist
            .test_seed_cached_assist_bus_handle(
                Some("account-bob"),
                parent_sid_2,
                child_b,
                "host-rev",
                upload_perms,
                now + ChronoDuration::minutes(10),
            )
            .await;
        let revoked_info = runtime.assist.revoke_ticket(assist_id).expect("revoke ticket");
        assert!(revoked_info.secondary_bus_session_ids.contains(&child_a));
        assert!(revoked_info.secondary_bus_session_ids.contains(&child_b));
        assert!(drop_a.load(Ordering::SeqCst));
        assert!(drop_b.load(Ordering::SeqCst));

        drop(runtime);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn w7_n11_secondary_tool_expiry_never_disconnects_longer_lived_parent_media() {
        use linkpulse_proto::{EngineOtpTicket, HostRuntimeStatus, LinkPulsePermission, PermissionKind};

        struct RecordingHostControl {
            clients: Mutex<Vec<PairedEngineClient>>,
            disconnects: Mutex<Vec<Option<String>>>,
        }
        #[async_trait]
        impl HostControlContract for RecordingHostControl {
            async fn status(&self) -> Result<HostRuntimeStatus, linkpulse_core::HostControlError> {
                Ok(HostRuntimeStatus::unsupported("mock"))
            }
            async fn probe(&self, _: bool) -> Result<HostRuntimeStatus, linkpulse_core::HostControlError> {
                Ok(HostRuntimeStatus::unsupported("mock"))
            }
            async fn set_allow_remote(&self, _: bool) -> Result<HostRuntimeStatus, linkpulse_core::HostControlError> {
                Ok(HostRuntimeStatus::unsupported("mock"))
            }
            async fn issue_engine_otp(&self, _: &str) -> Result<EngineOtpTicket, linkpulse_core::HostControlError> {
                Err(linkpulse_core::HostControlError::Unsupported)
            }
            async fn submit_engine_pin(&self, _: &str, _: &str) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn list_clients(&self) -> Result<Vec<PairedEngineClient>, linkpulse_core::HostControlError> {
                Ok(self.clients.lock().unwrap().clone())
            }
            async fn update_client_permission(
                &self,
                _: &str,
                _: LinkPulsePermission,
                _: bool,
            ) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn revoke_client(&self, _: &str) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn disconnect_session(&self, uuid: Option<&str>) -> Result<(), linkpulse_core::HostControlError> {
                self.disconnects
                    .lock()
                    .unwrap()
                    .push(uuid.map(ToOwned::to_owned));
                Ok(())
            }
            async fn send_sas(&self) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn open_permission_settings(&self, _: PermissionKind) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn shutdown(&self) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
        }

        let dir = temp_dir("w7-n11-secondary-expiry");
        let runtime =
            BusinessRuntime::new_with_reaper_interval(dir.clone(), Duration::from_secs(60));
        let authority = Arc::new(RecordingAuthority::new());
        let trust_store = Arc::new(TrustStore::open(&dir).unwrap());
        let ctrl_spki =
            "spki-7777777777777777777777777777777777777777777777777777777777777777";
        let hc = Arc::new(RecordingHostControl {
            clients: Mutex::new(vec![PairedEngineClient {
                uuid: "eng-parent-helper".to_string(),
                name: "Parent Helper".to_string(),
                permission: LinkPulsePermission::full_control(),
                always_use_virtual_display: false,
                connected: true,
                spki_sha256: Some(ctrl_spki.to_string()),
                paired_at: None,
            }]),
            disconnects: Mutex::new(Vec::new()),
        });
        let hms: Arc<Mutex<HashMap<Uuid, crate::HostedMediaSessionRecord>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let streaming = Arc::new(LiveStreamingController::from_identity(Arc::new(
            ClientIdentity::generate_ephemeral().unwrap(),
        )));
        {
            let mut guard = runtime.reaper_shared.bindings.write().unwrap();
            *guard = Some(AssistReaperBindings {
                authority: Arc::clone(&authority) as Arc<dyn SessionAuthority>,
                engine: None,
                host_control: Some(Arc::clone(&hc) as Arc<dyn HostControlContract>),
                trust_store: Some(Arc::clone(&trust_store)),
                hosted_media_sessions: Some(Arc::clone(&hms)),
                streaming: Arc::downgrade(&streaming),
                app_handle: None,
            });
        }

        let now = Utc::now();
        let assist_id = Uuid::new_v4();
        let s_parent = Uuid::new_v4();
        let s_child = Uuid::new_v4();
        let parent_exp = now + ChronoDuration::minutes(30);
        let child_exp = now + ChronoDuration::minutes(5);
        let parent_perms = SessionPermission {
            view: true,
            input: true,
            tools: ToolPermission {
                terminal: true,
                file_upload: true,
                ..ToolPermission::none()
            },
        };
        let redeem_resp = AssistRedeemResponse {
            assist_id,
            target_device_id: "host-n11".to_string(),
            target_spki_sha256: Some(
                "spki-8888888888888888888888888888888888888888888888888888888888888888".to_string(),
            ),
            grant: SessionGrant {
                session_id: s_parent,
                target_device_id: "host-n11".to_string(),
                token: "lpa_parent_30m".to_string(),
                expires_at: parent_exp,
                candidates: vec![],
                controller_spki_sha256: Some(ctrl_spki.to_string()),
                allowed_permissions: parent_perms,
                revoked: false,
            },
        };

        // Populate parent assist (T+30m) across assist manager, hosted media tracker, streaming, and send_float!
        runtime
            .assist
            .store_redeemed_grant_for_account(None, redeem_resp.clone());
        streaming.store_redeemed_assist_grant_for_account(None, redeem_resp);
        runtime.assist.record_activated_hosted_session(
            assist_id,
            s_parent,
            "host-n11".to_string(),
            "parent-helper-dev".to_string(),
            ctrl_spki.to_string(),
            parent_perms,
            parent_exp,
            now,
        );
        assert!(crate::record_hosted_media_session(
            hms.as_ref(),
            s_parent,
            Some("parent-helper-dev"),
            Some(ctrl_spki),
            Some("eng-parent-helper"),
            true,
            None,
        ));
        runtime.send_float.sync_hosted_session(
            true,
            Some(s_parent),
            Some("parent-helper-dev".to_string()),
            true,
            false,
            None,
        );

        // Seed shorter-lived child secondary tool bus handle (T+5m) under `s_parent`!
        let child_drop = runtime
            .assist
            .test_seed_cached_assist_bus_handle(
                None,
                s_parent,
                s_child,
                "host-n11",
                SessionPermission::tools_only(ToolPermission {
                    terminal: true,
                    ..ToolPermission::none()
                }),
                child_exp,
            )
            .await;

        // Attach clipboard subscriptions & pending transfers on BOTH `s_child` AND `s_parent`.
        let (_pc, lc) = BusStream::pair(BusStreamKind::Clipboard, 8);
        let (_pp, lp) = BusStream::pair(BusStreamKind::Clipboard, 8);
        runtime.clipboard.attach_subscription_stream(
            "peer-child".to_string(),
            "local".to_string(),
            lc,
            None,
            Some(s_child),
            None,
        );
        runtime.clipboard.attach_subscription_stream(
            "peer-parent".to_string(),
            "local".to_string(),
            lp,
            None,
            Some(s_parent),
            None,
        );

        let sample = dir.join("n11_test.txt");
        fs::write(&sample, b"n11 payload").unwrap();
        let tid_child = Uuid::new_v4();
        let tid_parent = Uuid::new_v4();
        runtime
            .transfers
            .enqueue_for_peer_with_session(
                "host-n11".to_string(),
                Some(s_child),
                TransferRequest {
                    transfer_id: tid_child,
                    direction: TransferDirection::Upload,
                    source_kind: TransferSourceKind::FileManager,
                    local_path: sample.to_string_lossy().to_string(),
                    remote_dir: "Downloads".to_string(),
                    conflict_policy: ConflictPolicy::Rename,
                },
                None,
                None,
                None,
            )
            .await
            .unwrap();
        runtime
            .transfers
            .enqueue_for_peer_with_session(
                "host-n11".to_string(),
                Some(s_parent),
                TransferRequest {
                    transfer_id: tid_parent,
                    direction: TransferDirection::Upload,
                    source_kind: TransferSourceKind::FileManager,
                    local_path: sample.to_string_lossy().to_string(),
                    remote_dir: "Downloads".to_string(),
                    conflict_policy: ConflictPolicy::Rename,
                },
                None,
                None,
                None,
            )
            .await
            .unwrap();

        // Advance time to T+6m: ONLY `s_child` expired while `s_parent` is still live (T+30m)!
        let t_plus_6m = now + ChronoDuration::minutes(6);
        let reaped = reap_expired_assist_sessions(&runtime.reaper_shared, t_plus_6m).await;
        assert_eq!(reaped, 1, "only S_child should have been reaped at T+6m");

        // 1. S_child MUST be completely torn down!
        assert!(child_drop.load(Ordering::SeqCst), "S_child bus handle must be dropped");
        assert_eq!(runtime.assist.cached_assist_bus_handle_count(), 0);
        assert!(!runtime.clipboard.has_live_subscription("peer-child"));
        let revokes = authority.revoke_session_calls.lock().unwrap().clone();
        assert!(
            revokes.iter().any(|(sid, _, _)| *sid == s_child),
            "S_child MUST be revoked on SessionAuthority"
        );
        assert!(
            !revokes.iter().any(|(sid, _, _)| *sid == s_parent),
            "N11 violation: S_parent MUST NOT be revoked when only S_child expires!"
        );
        let queue = runtime.transfers.list_queue(Some("host-n11"));
        assert_eq!(
            queue.iter().find(|i| i.transfer_id == tid_child).unwrap().state,
            TransferState::Cancelled,
            "S_child's transfer MUST be cancelled"
        );

        // 2. S_parent's media, redeemed grant, send_float, clipboard, and transfer MUST remain 100% INTACT!
        assert!(
            hc.disconnects.lock().unwrap().is_empty(),
            "N11 violation: expiring S_child MUST NOT call host_control.disconnect_session for S_parent!"
        );
        assert!(
            hms.lock().unwrap().contains_key(&s_parent),
            "N11 violation: S_parent must remain in hosted_media_sessions!"
        );
        assert!(
            runtime
                .assist
                .active_redeemed_grant_for_account(None, "host-n11", t_plus_6m)
                .is_some(),
            "N11 violation: S_parent redeemed grant must stay intact in DesktopAssistManager!"
        );
        assert!(
            streaming
                .reap_expired_redeemed_assist_grants(t_plus_6m)
                .is_empty(),
            "S_parent grant is not expired at T+6m"
        );
        assert!(
            !streaming
                .reap_expired_redeemed_assist_grants(now + ChronoDuration::minutes(31))
                .is_empty(),
            "N11 violation: S_parent redeemed grant must still be present in streaming until T+30m!"
        );
        let float_gate = runtime.send_float.gate_state();
        assert!(
            float_gate.active_hosted_session
                && float_gate.session_id == Some(s_parent)
                && !float_gate.revoked,
            "N11 violation: expiring S_child MUST NOT hide send_float belonging to S_parent!"
        );
        assert!(
            runtime.clipboard.has_live_subscription("peer-parent"),
            "N11 violation: S_parent clipboard subscription must remain intact!"
        );
        assert_eq!(
            queue.iter().find(|i| i.transfer_id == tid_parent).unwrap().state,
            TransferState::Pending,
            "N11 violation: S_parent transfer must remain Pending!"
        );

        drop(runtime);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn w7_n12_teardown_requires_media_confirmed_when_hosted_media_sessions_bound() {
        use linkpulse_proto::{EngineOtpTicket, HostRuntimeStatus, LinkPulsePermission, PermissionKind};

        struct RecordingHostControl {
            clients: Mutex<Vec<PairedEngineClient>>,
            disconnects: Mutex<Vec<Option<String>>>,
        }
        #[async_trait]
        impl HostControlContract for RecordingHostControl {
            async fn status(&self) -> Result<HostRuntimeStatus, linkpulse_core::HostControlError> {
                Ok(HostRuntimeStatus::unsupported("mock"))
            }
            async fn probe(&self, _: bool) -> Result<HostRuntimeStatus, linkpulse_core::HostControlError> {
                Ok(HostRuntimeStatus::unsupported("mock"))
            }
            async fn set_allow_remote(&self, _: bool) -> Result<HostRuntimeStatus, linkpulse_core::HostControlError> {
                Ok(HostRuntimeStatus::unsupported("mock"))
            }
            async fn issue_engine_otp(&self, _: &str) -> Result<EngineOtpTicket, linkpulse_core::HostControlError> {
                Err(linkpulse_core::HostControlError::Unsupported)
            }
            async fn submit_engine_pin(&self, _: &str, _: &str) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn list_clients(&self) -> Result<Vec<PairedEngineClient>, linkpulse_core::HostControlError> {
                Ok(self.clients.lock().unwrap().clone())
            }
            async fn update_client_permission(
                &self,
                _: &str,
                _: LinkPulsePermission,
                _: bool,
            ) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn revoke_client(&self, _: &str) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn disconnect_session(&self, uuid: Option<&str>) -> Result<(), linkpulse_core::HostControlError> {
                self.disconnects
                    .lock()
                    .unwrap()
                    .push(uuid.map(ToOwned::to_owned));
                Ok(())
            }
            async fn send_sas(&self) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn open_permission_settings(&self, _: PermissionKind) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn shutdown(&self) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
        }

        let dir = temp_dir("w7-n12-media-confirmed");
        let runtime =
            BusinessRuntime::new_with_reaper_interval(dir.clone(), Duration::from_secs(60));
        let authority = Arc::new(RecordingAuthority::new());
        let trust_store = Arc::new(TrustStore::open(&dir).unwrap());
        let peer_spki =
            "spki-9999999999999999999999999999999999999999999999999999999999999999";
        let hc = Arc::new(RecordingHostControl {
            clients: Mutex::new(vec![PairedEngineClient {
                uuid: "eng-untracked-lan".to_string(),
                name: "Untracked LAN Stream".to_string(),
                permission: LinkPulsePermission::full_control(),
                always_use_virtual_display: false,
                connected: true,
                spki_sha256: Some(peer_spki.to_string()),
                paired_at: None,
            }]),
            disconnects: Mutex::new(Vec::new()),
        });
        let hms: Arc<Mutex<HashMap<Uuid, crate::HostedMediaSessionRecord>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let streaming = Arc::new(LiveStreamingController::from_identity(Arc::new(
            ClientIdentity::generate_ephemeral().unwrap(),
        )));
        {
            let mut guard = runtime.reaper_shared.bindings.write().unwrap();
            *guard = Some(AssistReaperBindings {
                authority: Arc::clone(&authority) as Arc<dyn SessionAuthority>,
                engine: None,
                host_control: Some(Arc::clone(&hc) as Arc<dyn HostControlContract>),
                trust_store: Some(Arc::clone(&trust_store)),
                hosted_media_sessions: Some(Arc::clone(&hms)),
                streaming: Arc::downgrade(&streaming),
                app_handle: None,
            });
        }

        // Case 1: Unconfirmed (`media_confirmed == false`) view grant MUST NOT sever unrelated live stream!
        let sid_unconfirmed = Uuid::new_v4();
        assert!(crate::record_hosted_media_session(
            hms.as_ref(),
            sid_unconfirmed,
            Some("peer-lan"),
            Some(peer_spki),
            Some("eng-untracked-lan"),
            false,
            None,
        ));
        apply_targeted_assist_session_teardown_full(
            &runtime.reaper_shared,
            Uuid::new_v4(),
            Some(sid_unconfirmed),
            &[],
            Some("local-host"),
            Some("peer-lan"),
            Some(peer_spki),
            true,
            true,
            "unused view grant expired",
        )
        .await;
        assert!(
            hc.disconnects.lock().unwrap().is_empty(),
            "N12 violation: media_confirmed=false grant MUST NOT disconnect unrelated connected client!"
        );

        // Case 2: Grant absent from `hosted_media_sessions` MUST NOT disconnect either!
        apply_targeted_assist_session_teardown_full(
            &runtime.reaper_shared,
            Uuid::new_v4(),
            Some(Uuid::new_v4()),
            &[],
            Some("local-host"),
            Some("peer-lan"),
            Some(peer_spki),
            true,
            true,
            "absent view grant expired",
        )
        .await;
        assert!(
            hc.disconnects.lock().unwrap().is_empty(),
            "N12 violation: session absent from hosted_media_sessions MUST NOT disconnect!"
        );

        // Case 3: Confirmed (`media_confirmed == true`) hosted media session DOES disconnect!
        let sid_confirmed = Uuid::new_v4();
        assert!(crate::record_hosted_media_session(
            hms.as_ref(),
            sid_confirmed,
            Some("peer-lan"),
            Some(peer_spki),
            Some("eng-untracked-lan"),
            true,
            None,
        ));
        apply_targeted_assist_session_teardown_full(
            &runtime.reaper_shared,
            Uuid::new_v4(),
            Some(sid_confirmed),
            &[],
            Some("local-host"),
            Some("peer-lan"),
            Some(peer_spki),
            true,
            true,
            "confirmed media grant expired",
        )
        .await;
        assert_eq!(
            hc.disconnects.lock().unwrap().as_slice(),
            &[Some("eng-untracked-lan".to_string())],
            "N12: confirmed hosted media session MUST invoke targeted disconnect_session"
        );

        drop(runtime);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn w7_i09_host_clipboard_local_offers_and_inbound_subscription_file_request_handling() {
        let dir = temp_dir("w7-i09-inbound-file-req");
        let recv_root = dir.join("recv");
        fs::create_dir_all(&recv_root).unwrap();

        let runtime =
            BusinessRuntime::new_with_reaper_interval(dir.clone(), Duration::from_secs(60));
        runtime
            .prefs
            .update_patch(&json!({ "file_receive_dir": recv_root.to_string_lossy() }))
            .unwrap();

        let hosted_file = recv_root.join("host_shared.txt");
        fs::write(&hosted_file, b"shared from host clipboard").unwrap();

        // Part A: Registering local file offers on `runtime.host_clipboard` makes them pullable
        // via `:48191` `ClipboardModule` `FileRequest` and dispatches into `host_inbound_transfer_sink`!
        let hosted_sid = Uuid::new_v4();
        let peer_spki =
            "spki-5555555555555555555555555555555555555555555555555555555555555555";
        let host_desc = ClipboardFileDescriptor {
            id: "host-offer-1".to_string(),
            name: "host_shared.txt".to_string(),
            size_bytes: 26,
            is_dir: false,
            sha256: None,
        };
        let files_with_paths =
            resolve_local_offer_paths(Some(&recv_root), std::slice::from_ref(&host_desc));
        let registered = register_host_clipboard_local_offers(
            &runtime.host_clipboard,
            &[LiveAuthorizedBusSession {
                session_id: hosted_sid,
                peer_device_id: "remote-ctrl-1".to_string(),
                peer_spki_sha256: peer_spki.to_string(),
                effective_permissions: clipboard_subscription_permissions(true),
                expires_at: None,
            }],
            None,
            "remote-ctrl-1",
            false,
            &files_with_paths,
        );
        assert_eq!(registered, 1);
        assert_eq!(
            runtime
                .host_clipboard
                .local_offered_files_for_session(peer_spki, hosted_sid)
                .len(),
            1
        );

        let (mut peer_to_host, host_stream) = BusStream::pair(BusStreamKind::Clipboard, 16);
        let (host_cancel_tx, host_cancel_rx) = watch::channel(false);
        let (host_event_tx, _host_event_rx) = mpsc::channel(16);
        let host_ctx = Arc::new(BusinessContext {
            session_id: hosted_sid,
            attempt_id: None,
            peer_device_id: "remote-ctrl-1".to_string(),
            peer_spki_sha256: peer_spki.to_string(),
            effective_permissions: clipboard_subscription_permissions(true),
            host_capabilities: HostCapabilities::default(),
            transfer_sink: runtime.host_inbound_transfer_sink(),
            cancel_rx: host_cancel_rx,
            event_tx: host_event_tx,
        });
        let host_cb = runtime.host_clipboard_module();
        let host_task = tokio::spawn(async move {
            let _ = host_cb.handle(host_ctx, host_stream).await;
        });

        // Host ClipboardModule MUST push the published local FileOffer live over `:48191`!
        let pushed_offer = tokio::time::timeout(Duration::from_secs(3), peer_to_host.recv())
            .await
            .expect("host ClipboardModule must push local FileOffer over live stream")
            .unwrap();
        assert!(matches!(
            pushed_offer,
            BusFrame::Clipboard(ClipboardMessage::FileOffer { ref files, .. })
                if files.len() == 1 && files[0].id == "host-offer-1"
        ));

        let host_pull_tid = Uuid::new_v4();
        peer_to_host
            .send(BusFrame::Clipboard(ClipboardMessage::FileRequest {
                transfer_id: host_pull_tid,
                descriptor_ids: vec!["host-offer-1".to_string()],
            }))
            .await
            .unwrap();
        let host_ack = tokio::time::timeout(Duration::from_secs(3), peer_to_host.recv())
            .await
            .expect("host ClipboardModule must respond to FileRequest")
            .unwrap();
        assert!(matches!(
            host_ack,
            BusFrame::Clipboard(ClipboardMessage::Ack {
                seq,
                accepted: true,
                ..
            }) if seq == ClipboardMessage::file_request_ack_seq(host_pull_tid)
        ));
        assert!(
            runtime.shared_transfer_manager().get_item(host_pull_tid).is_some(),
            "I09 + C11: host ClipboardModule FileRequest MUST enqueue into shared TransferManager"
        );
        let _ = host_cancel_tx.send(true);
        let _ = host_task.await;

        // Part B: Inbound `ClipboardMessage::FileRequest` on `DesktopClipboardManager`'s active
        // peer subscription validates offered descriptors + permissions and replies with exact
        // correlated `Ack { seq: file_request_ack_seq(tid), accepted: true/false }`!
        let local_file = dir.join("offered_local.bin");
        fs::write(&local_file, b"local clipboard payload").unwrap();
        let local_desc = ClipboardFileDescriptor {
            id: "local-f1".to_string(),
            name: "offered_local.bin".to_string(),
            size_bytes: 23,
            is_dir: false,
            sha256: None,
        };

        // B1. Subscription WITHOUT `file_upload` permission -> MUST reject with correlated Ack!
        let (mut peer_no_perm, sub_no_perm) = BusStream::pair(BusStreamKind::Clipboard, 16);
        let no_perm_sid = Uuid::new_v4();
        runtime.clipboard.attach_subscription_stream_with_context(
            "peer-no-upload".to_string(),
            "local-dev".to_string(),
            sub_no_perm,
            None,
            Some(no_perm_sid),
            clipboard_subscription_permissions(false),
            Some(Arc::clone(&runtime.transfers)),
            None,
        );
        runtime.clipboard.commit_local_file_offer_with_paths(
            "peer-no-upload",
            1,
            vec![(local_desc.clone(), local_file.to_string_lossy().to_string())],
        );

        let tid_denied = Uuid::new_v4();
        peer_no_perm
            .send(BusFrame::Clipboard(ClipboardMessage::FileRequest {
                transfer_id: tid_denied,
                descriptor_ids: vec!["local-f1".to_string()],
            }))
            .await
            .unwrap();
        let ack_denied = tokio::time::timeout(Duration::from_secs(3), peer_no_perm.recv())
            .await
            .expect("must receive correlated rejection Ack")
            .unwrap();
        match ack_denied {
            BusFrame::Clipboard(ClipboardMessage::Ack {
                seq,
                accepted,
                reason,
            }) => {
                assert_eq!(seq, ClipboardMessage::file_request_ack_seq(tid_denied));
                assert!(!accepted);
                assert!(reason.unwrap_or_default().contains("file_upload"));
            }
            other => panic!("expected correlated rejection Ack, got {other:?}"),
        }
        assert!(runtime.transfers.list_queue(Some("peer-no-upload")).is_empty());

        // B2. Subscription WITH `file_upload: true` -> rejects empty/unknown/duplicate descriptors
        //     and ACCEPTS valid offered descriptor, enqueueing Upload in `DesktopTransferCoordinator`!
        let (mut peer_ok, sub_ok) = BusStream::pair(BusStreamKind::Clipboard, 16);
        let ok_sid = Uuid::new_v4();
        runtime.clipboard.attach_subscription_stream_with_context(
            "peer-with-upload".to_string(),
            "local-dev".to_string(),
            sub_ok,
            None,
            Some(ok_sid),
            clipboard_subscription_permissions(true),
            Some(Arc::clone(&runtime.transfers)),
            None,
        );
        runtime.clipboard.commit_local_file_offer_with_paths(
            "peer-with-upload",
            2,
            vec![(local_desc, local_file.to_string_lossy().to_string())],
        );

        // Empty descriptor_ids -> rejected
        let tid_empty = Uuid::new_v4();
        peer_ok
            .send(BusFrame::Clipboard(ClipboardMessage::FileRequest {
                transfer_id: tid_empty,
                descriptor_ids: vec![],
            }))
            .await
            .unwrap();
        let ack_empty = tokio::time::timeout(Duration::from_secs(3), peer_ok.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            ack_empty,
            BusFrame::Clipboard(ClipboardMessage::Ack { seq, accepted: false, .. })
                if seq == ClipboardMessage::file_request_ack_seq(tid_empty)
        ));

        // Unknown descriptor_id -> rejected
        let tid_unknown = Uuid::new_v4();
        peer_ok
            .send(BusFrame::Clipboard(ClipboardMessage::FileRequest {
                transfer_id: tid_unknown,
                descriptor_ids: vec!["unoffered-id".to_string()],
            }))
            .await
            .unwrap();
        let ack_unknown = tokio::time::timeout(Duration::from_secs(3), peer_ok.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            ack_unknown,
            BusFrame::Clipboard(ClipboardMessage::Ack { seq, accepted: false, .. })
                if seq == ClipboardMessage::file_request_ack_seq(tid_unknown)
        ));

        // Valid offered descriptor -> ACCEPTED + enqueued in transfer coordinator!
        let tid_ok = Uuid::new_v4();
        peer_ok
            .send(BusFrame::Clipboard(ClipboardMessage::FileRequest {
                transfer_id: tid_ok,
                descriptor_ids: vec!["local-f1".to_string()],
            }))
            .await
            .unwrap();
        let ack_ok = tokio::time::timeout(Duration::from_secs(3), peer_ok.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            ack_ok,
            BusFrame::Clipboard(ClipboardMessage::Ack {
                seq,
                accepted: true,
                reason: None
            }) if seq == ClipboardMessage::file_request_ack_seq(tid_ok)
        ));
        let queued = runtime.transfers.list_queue(Some("peer-with-upload"));
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].transfer_id, tid_ok);
        assert_eq!(queued[0].direction, TransferDirection::Upload);
        assert_eq!(queued[0].source_kind, TransferSourceKind::ClipboardFile);
        assert_eq!(
            runtime.transfers.record_session_bindings(tid_ok).unwrap().0,
            Some(ok_sid)
        );

        drop(peer_no_perm);
        drop(peer_ok);
        drop(runtime);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn w7_i18_send_float_rejects_unverified_spki_and_intersects_live_bus_permissions() {
        let dir = temp_dir("w7-i18-spki-and-bus-intersect");
        let trust_store = TrustStore::open(&dir).expect("open trust store");
        let spki_a =
            "spki-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let spki_other =
            "spki-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

        let sid_1 = Uuid::new_v4();
        let assist_upload_ok = ActiveHostedAssistSession {
            assist_id: Uuid::new_v4(),
            session_id: sid_1,
            target_device_id: "local-host".to_string(),
            controller_device_id: "caller-supplied-dev".to_string(),
            controller_spki_sha256: spki_a.to_string(),
            allowed_permissions: SessionPermission {
                view: true,
                input: true,
                tools: ToolPermission {
                    file_upload: true,
                    terminal: true,
                    ..ToolPermission::none()
                },
            },
            expires_at: Utc::now() + ChronoDuration::minutes(10),
            source: HostedSendFloatSessionSource::AssistSessionActivated,
        };
        let assist_session = HostedSendFloatSession {
            session_id: sid_1,
            peer_device_id: "caller-supplied-dev".to_string(),
            peer_spki_sha256: spki_a.to_string(),
            effective_permissions: assist_upload_ok.allowed_permissions,
            verified_source: HostedSendFloatSessionSource::AssistSessionActivated,
        };

        // 1. Missing trust/SPKI verification rejects unverified caller-supplied `controller_device_id`
        //    even for `AssistSessionActivated` when NO connected client matches that SPKI!
        let d_empty = evaluate_hosted_send_float_file_upload_grant(
            &[],
            &trust_store,
            std::slice::from_ref(&assist_session),
        );
        assert!(
            !d_empty.file_upload_granted && d_empty.peer_device_id.is_none(),
            "I18: AssistSessionActivated without any connected client matching SPKI MUST fail closed"
        );

        let disconnected_client = PairedEngineClient {
            uuid: "eng-disc".to_string(),
            name: "Disconnected".to_string(),
            permission: SessionPermission::control_only().to_media_permission(),
            always_use_virtual_display: false,
            connected: false,
            spki_sha256: Some(spki_a.to_string()),
            paired_at: None,
        };
        let d_disc = evaluate_hosted_send_float_file_upload_grant(
            std::slice::from_ref(&disconnected_client),
            &trust_store,
            std::slice::from_ref(&assist_session),
        );
        assert!(
            !d_disc.file_upload_granted,
            "I18: disconnected client MUST NOT satisfy SPKI verification"
        );

        let mismatched_spki_client = PairedEngineClient {
            uuid: "eng-other".to_string(),
            name: "Other".to_string(),
            permission: SessionPermission::control_only().to_media_permission(),
            always_use_virtual_display: false,
            connected: true,
            spki_sha256: Some(spki_other.to_string()),
            paired_at: None,
        };
        let d_mismatch = evaluate_hosted_send_float_file_upload_grant(
            std::slice::from_ref(&mismatched_spki_client),
            &trust_store,
            std::slice::from_ref(&assist_session),
        );
        assert!(
            !d_mismatch.file_upload_granted,
            "I18: connected client with different SPKI MUST NOT satisfy AssistSessionActivated"
        );

        // 2. Narrower live `:48191` bus permissions (`file_upload: false`) MUST narrow broader
        //    `AssistSessionActivated` (`file_upload: true`) via intersection (`true && false == false`)!
        let connected_match = PairedEngineClient {
            uuid: "eng-matched".to_string(),
            name: "Matched Peer".to_string(),
            permission: SessionPermission::control_only().to_media_permission(),
            always_use_virtual_display: false,
            connected: true,
            spki_sha256: Some(spki_a.to_string()),
            paired_at: None,
        };

        // 2a. Same `session_id` (`sid_1`) with narrower `LiveAuthorizedBus` (`file_upload: false`):
        let narrow_bus_same_sid = LiveAuthorizedBusSession {
            session_id: sid_1,
            peer_device_id: "caller-supplied-dev".to_string(),
            peer_spki_sha256: spki_a.to_string(),
            effective_permissions: SessionPermission::tools_only(ToolPermission {
                terminal: true,
                file_upload: false,
                ..ToolPermission::none()
            }),
            expires_at: None,
        };
        let merged_same_sid = merge_hosted_send_float_sessions(
            vec![assist_upload_ok.clone()],
            vec![narrow_bus_same_sid.clone()],
        );
        assert!(
            !merged_same_sid[0].effective_permissions.tools.file_upload,
            "I18: merge_hosted_send_float_sessions must intersect file_upload (true && false == false)"
        );
        let d_narrow_same = evaluate_hosted_send_float_file_upload_grant(
            std::slice::from_ref(&connected_match),
            &trust_store,
            &merged_same_sid,
        );
        assert!(
            !d_narrow_same.file_upload_granted,
            "I18: narrower live bus (same session_id) MUST deny send_float file_upload!"
        );

        // Also test unmerged slice passed directly to `evaluate_hosted_send_float_file_upload_grant`!
        let direct_unmerged = vec![
            assist_session.clone(),
            HostedSendFloatSession {
                session_id: sid_1,
                peer_device_id: "caller-supplied-dev".to_string(),
                peer_spki_sha256: spki_a.to_string(),
                effective_permissions: narrow_bus_same_sid.effective_permissions,
                verified_source: HostedSendFloatSessionSource::LiveAuthorizedBus,
            },
        ];
        let d_direct_same = evaluate_hosted_send_float_file_upload_grant(
            std::slice::from_ref(&connected_match),
            &trust_store,
            &direct_unmerged,
        );
        assert!(
            !d_direct_same.file_upload_granted,
            "I18: direct unmerged evaluation MUST also intersect narrower live bus permissions!"
        );

        // 2b. Different `session_id` (`sid_2 != sid_1`) on SAME `peer_spki_sha256` with `file_upload: false`:
        let narrow_bus_diff_sid = LiveAuthorizedBusSession {
            session_id: Uuid::new_v4(),
            peer_device_id: "caller-supplied-dev".to_string(),
            peer_spki_sha256: spki_a.to_string(),
            effective_permissions: SessionPermission::tools_only(ToolPermission {
                terminal: true,
                file_upload: false,
                ..ToolPermission::none()
            }),
            expires_at: None,
        };
        let merged_diff_sid = merge_hosted_send_float_sessions(
            vec![assist_upload_ok.clone()],
            vec![narrow_bus_diff_sid],
        );
        let d_narrow_diff = evaluate_hosted_send_float_file_upload_grant(
            std::slice::from_ref(&connected_match),
            &trust_store,
            &merged_diff_sid,
        );
        assert!(
            !d_narrow_diff.file_upload_granted,
            "I18: narrower live bus on same peer_spki_sha256 MUST intersect and deny file_upload!"
        );

        // 2c. Positive control: BOTH `AssistSessionActivated` AND `LiveAuthorizedBus` allow `file_upload: true`!
        let allow_bus = LiveAuthorizedBusSession {
            session_id: sid_1,
            peer_device_id: "caller-supplied-dev".to_string(),
            peer_spki_sha256: spki_a.to_string(),
            effective_permissions: SessionPermission::tools_only(ToolPermission {
                file_upload: true,
                ..ToolPermission::none()
            }),
            expires_at: None,
        };
        let merged_allow =
            merge_hosted_send_float_sessions(vec![assist_upload_ok], vec![allow_bus]);
        let d_allow = evaluate_hosted_send_float_file_upload_grant(
            std::slice::from_ref(&connected_match),
            &trust_store,
            &merged_allow,
        );
        assert!(d_allow.file_upload_granted);
        assert_eq!(d_allow.session_id, Some(sid_1));
        assert_eq!(d_allow.peer_device_id.as_deref(), Some("caller-supplied-dev"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn w8_n13_i09_clipboard_e2e_byte_delivery_all_three_modes() {
        // Real end-to-end byte & SHA-256 delivery across ALL 3 authorization modes using:
        // - Real in-process `BusServer` (TLS 1.3 mTLS + HTTP/2)
        // - Real `ClipboardModule` (`host_runtime.host_clipboard_module()`)
        // - Real `FileTransferModule` backed by host's ONE shared `TransferManager`
        // - Real `HostInboundTransferSink` (`host_runtime.host_inbound_transfer_sink()`)
        // - Real `DesktopClipboardManager` + real `DesktopTransferCoordinator` background worker!
        struct SingleUseTrackingAuthority {
            reject_reuse: bool,
            spent_tokens: Mutex<HashSet<String>>,
            authorized_sessions: Mutex<Vec<Uuid>>,
        }
        #[async_trait]
        impl SessionAuthority for SingleUseTrackingAuthority {
            async fn authorize(
                &self,
                req: SessionAuthRequest,
            ) -> Result<SessionAuthDecision, FoundationError> {
                if self.reject_reuse {
                    if let Some(ref tok) = req.grant_token {
                        let mut spent = self.spent_tokens.lock().unwrap();
                        if !spent.insert(tok.clone()) {
                            return Err(FoundationError::Unauthorized(format!(
                                "DOUBLE CONSUME DETECTED for token {tok}"
                            )));
                        }
                    }
                }
                self.authorized_sessions.lock().unwrap().push(req.session_id);
                Ok(SessionAuthDecision {
                    allowed: true,
                    effective_permissions: req.requested_permissions,
                    reason: "ok".to_string(),
                })
            }
            async fn revoke(&self, _: &str, _: &str) -> Result<(), FoundationError> {
                Ok(())
            }
            async fn revoke_session(
                &self,
                _: Uuid,
                _: &str,
                _: &str,
            ) -> Result<(), FoundationError> {
                Ok(())
            }
        }

        enum Mode {
            SameAccount,
            OfflineLan,
            AssistGrant,
        }

        for mode in [Mode::SameAccount, Mode::OfflineLan, Mode::AssistGrant] {
            let tag = match mode {
                Mode::SameAccount => "same-acct",
                Mode::OfflineLan => "offline-lan",
                Mode::AssistGrant => "assist-grant",
            };
            let dir = temp_dir(&format!("w8-n13-e2e-{tag}"));
            let host_dir = dir.join("host");
            let host_recv_root = host_dir.join("recv");
            let host_clip_dir = host_recv_root.join("clipboard");
            let ctrl_dir = dir.join("ctrl");
            let ctrl_recv_root = ctrl_dir.join("recv");
            fs::create_dir_all(&host_clip_dir).unwrap();
            fs::create_dir_all(&ctrl_recv_root).unwrap();

            let file_name = format!("clip_{tag}_payload.bin");
            let mut payload = Vec::with_capacity(65_536 + 64);
            for i in 0u32..(65_536 / 4) {
                payload.extend_from_slice(&i.wrapping_mul(2654435761).to_le_bytes());
            }
            payload.extend_from_slice(format!("linkpulse-w8-e2e-{tag}-瞬连校验").as_bytes());
            let expected_sha256 = sha256_hex(&payload);
            let offered_file_path = host_clip_dir.join(&file_name);
            fs::write(&offered_file_path, &payload).unwrap();

            // Host side: real BusinessRuntime + ClipboardModule + FileTransferModule + HostInboundTransferSink
            let host_runtime =
                BusinessRuntime::new_with_reaper_interval(host_dir.clone(), Duration::from_secs(60));
            host_runtime
                .prefs
                .update_patch(&json!({ "file_receive_dir": host_recv_root.to_string_lossy() }))
                .unwrap();

            let host_device_id = format!("host-clip-{tag}");
            let server_id =
                generate_self_signed_identity(&host_device_id, &["127.0.0.1", "localhost"])
                    .unwrap();
            let ctrl_id = Arc::new(ClientIdentity::generate_ephemeral().unwrap());
            let ctrl_spki = ctrl_id.spki_sha256().unwrap();

            let authority = Arc::new(SingleUseTrackingAuthority {
                reject_reuse: matches!(mode, Mode::AssistGrant),
                spent_tokens: Mutex::new(HashSet::new()),
                authorized_sessions: Mutex::new(Vec::new()),
            });
            let host_clipboard = host_runtime.host_clipboard_module();
            let host_transfer_mod = Arc::new(FileTransferModule::new(
                host_runtime.shared_transfer_manager(),
            ));
            let mut registry = BusinessRegistry::new();
            registry.register(Arc::clone(&host_clipboard) as Arc<dyn BusinessModule>);
            registry.register(host_transfer_mod);

            let bus_server = BusServer::new(
                BusServerConfig {
                    bind_addr: "127.0.0.1:0".parse().unwrap(),
                    tls: BusTlsServerConfig {
                        identity: server_id.clone(),
                        require_client_auth: true,
                    },
                },
                Arc::new(registry),
            )
            .with_authority(authority.clone())
            .with_transfer_sink(host_runtime.host_inbound_transfer_sink())
            .start()
            .await
            .expect("start real host bus server");
            let bus_port = bus_server.local_addr().port();

            // Optional mock Control Server (for SameAccount & AssistGrant modes):
            // Issues a BRAND-NEW random `session_id` on every `POST /api/v1/sessions` so any
            // accidental second connection from the transfer worker WOULD fail host C11 owner check!
            let session_grant_requests = Arc::new(AtomicUsize::new(0));
            let (srv_stop_tx, mut srv_stop_rx) = watch::channel(false);
            let mut srv_handle = None;
            let server_url = if !matches!(mode, Mode::OfflineLan) {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                let grant_counter = Arc::clone(&session_grant_requests);
                let spki_for_srv = ctrl_spki.clone();
                srv_handle = Some(tokio::spawn(async move {
                    loop {
                        let accepted = tokio::select! {
                            biased;
                            _ = wait_watch_true(&mut srv_stop_rx) => break,
                            res = listener.accept() => res,
                        };
                        let Ok((mut sock, _)) = accepted else { break };
                        let mut raw = Vec::new();
                        let mut buf = [0u8; 4096];
                        let mut content_len: Option<usize> = None;
                        let mut header_end: Option<usize> = None;
                        loop {
                            let n = match sock.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => n,
                            };
                            raw.extend_from_slice(&buf[..n]);
                            if header_end.is_none() {
                                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                                    header_end = Some(pos + 4);
                                    for line in String::from_utf8_lossy(&raw[..pos]).lines() {
                                        if let Some((k, v)) = line.split_once(':') {
                                            if k.trim().eq_ignore_ascii_case("content-length") {
                                                content_len = v.trim().parse::<usize>().ok();
                                            }
                                        }
                                    }
                                    if content_len.unwrap_or(0) == 0 {
                                        break;
                                    }
                                }
                            }
                            if let (Some(he), Some(cl)) = (header_end, content_len) {
                                if raw.len() >= he + cl {
                                    break;
                                }
                            }
                        }
                        let Some(he) = header_end else { continue };
                        let head_line = String::from_utf8_lossy(&raw[..he])
                            .lines()
                            .next()
                            .unwrap_or("")
                            .to_string();
                        if head_line.starts_with("POST /api/v1/sessions ") {
                            let req: SessionRequest = serde_json::from_slice(&raw[he..]).unwrap();
                            let resolved = SessionPermission::resolve_requested(
                                req.view_only,
                                req.requested_permissions,
                            )
                            .unwrap();
                            let idx = grant_counter.fetch_add(1, Ordering::SeqCst) + 1;
                            let grant = SessionGrant {
                                session_id: Uuid::new_v4(),
                                target_device_id: req.target_device_id,
                                token: format!("lpg_e2e_{idx}"),
                                expires_at: Utc::now() + ChronoDuration::minutes(10),
                                candidates: vec![ConnectionCandidate {
                                    candidate_type: CandidateType::LanIpv4,
                                    addr: format!("127.0.0.1:{bus_port}"),
                                    priority: 100,
                                }],
                                controller_spki_sha256: Some(spki_for_srv.clone()),
                                allowed_permissions: resolved,
                                revoked: false,
                            };
                            let body = serde_json::to_string(&grant).unwrap();
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = sock.write_all(resp.as_bytes()).await;
                        } else {
                            let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n[]";
                            let _ = sock.write_all(resp.as_bytes()).await;
                        }
                    }
                }));
                format!("http://{addr}")
            } else {
                String::new()
            };

            // Controller side: real LinkPulseEngine + LiveStreamingController + BusinessRuntime
            let cred_store = Arc::new(MemoryCredentialStore::default());
            if !matches!(mode, Mode::OfflineLan) {
                cred_store
                    .save(&PersistedState {
                        server_url,
                        access_token: Some(format!("jwt-e2e-{tag}")),
                        user: Some(UserProfile {
                            user_id: format!("user-e2e-{tag}"),
                            account: format!("{tag}@example.com"),
                            display_name: format!("E2E {tag}"),
                        }),
                        allow_remote: false,
                        quality: QualityPreset::Balanced,
                        device_id: format!("ctrl-e2e-{tag}"),
                        device_name: Some(format!("Ctrl {tag}")),
                    })
                    .unwrap();
            }
            let mut cfg = linkpulse_core::EngineConfig::new(ctrl_dir.clone());
            cfg.role = linkpulse_core::DeviceRole::ControllerOnly;
            cfg.auth_policy = match mode {
                Mode::SameAccount => RemoteAuthPolicy::SameAccountRequired,
                Mode::OfflineLan | Mode::AssistGrant => RemoteAuthPolicy::LanLocalTrust,
            };
            cfg.enable_mdns = false;
            cfg.enable_udp_discovery = false;
            cfg.enable_lan_pair_server = false;
            cfg.rtt_probe_interval = Duration::from_secs(60);
            let engine = LinkPulseEngine::start_with_store(cfg, cred_store.clone())
                .await
                .unwrap();

            engine
                .trust_store()
                .upsert_host(TrustedHostRecord {
                    device_id: host_device_id.clone(),
                    name: format!("Host {tag}"),
                    os: DeviceOs::Windows,
                    spki_sha256: server_id.spki_sha256.clone(),
                    media_spki_sha256: None,
                    origin: TrustOrigin::LanOtpQr,
                    last_known_addr: Some("127.0.0.1".to_string()),
                    stream_http_port: Some(48189),
                    stream_https_port: Some(48184),
                    lan_ctrl_port: Some(bus_port),
                    mac_address: None,
                    account_id: if matches!(mode, Mode::OfflineLan) {
                        None
                    } else {
                        Some(format!("user-e2e-{tag}"))
                    },
                    trusted_at: Utc::now(),
                    last_connected_at: None,
                })
                .unwrap();
            if matches!(mode, Mode::OfflineLan) {
                engine
                    .trust_store()
                    .upsert_controller_with_tools(
                        TrustedControllerRecord {
                            client_device_id: host_device_id.clone(),
                            client_name: format!("Host {tag}"),
                            client_os: DeviceOs::Windows,
                            client_spki_sha256: server_id.spki_sha256.clone(),
                            engine_client_uuid: None,
                            permission: SessionPermission::control_only().to_media_permission(),
                            always_use_virtual_display: false,
                            origin: TrustOrigin::LanOtpQr,
                            account_id: None,
                            trusted_at: Utc::now(),
                            last_seen_at: None,
                        },
                        ToolPermission {
                            clipboard_read: true,
                            clipboard_write: true,
                            file_download: true,
                            file_upload: true,
                            ..ToolPermission::none()
                        },
                    )
                    .unwrap();
            }

            let ctrl_runtime = BusinessRuntime::new_with_reaper_interval(
                ctrl_dir.clone(),
                Duration::from_secs(60),
            );
            ctrl_runtime
                .prefs
                .update_patch(&json!({ "file_receive_dir": ctrl_recv_root.to_string_lossy() }))
                .unwrap();
            let streaming = Arc::new(LiveStreamingController::new(
                Arc::clone(&ctrl_id),
                cred_store,
                None,
            ));
            ctrl_runtime.transfers.bind_test_runtime(
                &engine,
                &streaming,
                &engine.trust_store(),
                Arc::clone(&ctrl_runtime.assist),
                Arc::clone(&ctrl_runtime.prefs),
            );

            let assist_sid_expected = if matches!(mode, Mode::AssistGrant) {
                let sid = Uuid::new_v4();
                ctrl_runtime.assist.store_redeemed_grant_for_account(
                    Some(&format!("user-e2e-{tag}")),
                    AssistRedeemResponse {
                        assist_id: Uuid::new_v4(),
                        target_device_id: host_device_id.clone(),
                        target_spki_sha256: Some(server_id.spki_sha256.clone()),
                        grant: SessionGrant {
                            session_id: sid,
                            target_device_id: host_device_id.clone(),
                            token: "lpa_single_use_clip_e2e".to_string(),
                            expires_at: Utc::now() + ChronoDuration::minutes(10),
                            candidates: vec![ConnectionCandidate {
                                candidate_type: CandidateType::LanIpv4,
                                addr: format!("127.0.0.1:{bus_port}"),
                                priority: 100,
                            }],
                            controller_spki_sha256: Some(ctrl_spki.clone()),
                            allowed_permissions: clipboard_subscription_permissions(true),
                            revoked: false,
                        },
                    },
                );
                Some(sid)
            } else {
                None
            };

            // 1. Controller opens live `:48191` Clipboard subscription on the real host BusServer.
            let (bus_handle, clip_stream, clip_sid, eff_perms) =
                connect_authorized_remote_bus_with_handles(
                    &host_device_id,
                    BusStreamKind::Clipboard,
                    clipboard_subscription_permissions(true),
                    &engine,
                    &streaming,
                    &engine.trust_store(),
                    &ctrl_runtime.assist,
                    &ctrl_runtime.prefs,
                )
                .await
                .unwrap_or_else(|e| panic!("[{tag}] open clipboard subscription failed: {e}"));
            if let Some(expected) = assist_sid_expected {
                assert_eq!(clip_sid, expected, "[{tag}] assist grant must bind assist_sid");
            }
            ctrl_runtime
                .clipboard
                .attach_subscription_stream_with_context(
                    host_device_id.clone(),
                    format!("ctrl-e2e-{tag}"),
                    clip_stream,
                    Some(bus_handle),
                    Some(clip_sid),
                    eff_perms,
                    Some(Arc::clone(&ctrl_runtime.transfers)),
                    None,
                );
            let (_, bound_sid, bound_perms) = ctrl_runtime
                .clipboard
                .active_bus_binding(&host_device_id)
                .expect("active_bus_binding must expose live subscription AuthorizedBusHandle");
            assert_eq!(bound_sid, clip_sid);
            assert!(bound_perms.tools.file_download);

            // 2. Host publishes its local clipboard file offer for `(ctrl_spki, clip_sid)`.
            let desc = ClipboardFileDescriptor {
                id: format!("offer-{tag}-1"),
                name: file_name.clone(),
                size_bytes: payload.len() as u64,
                is_dir: false,
                sha256: Some(expected_sha256.clone()),
            };
            host_clipboard
                .publish_local_file_offer(
                    &ClipboardSessionKey::new(&ctrl_spki, clip_sid),
                    vec![(desc.clone(), offered_file_path.to_string_lossy().to_string())],
                )
                .expect("host publish_local_file_offer");

            // Wait until controller's `DesktopClipboardManager` receives the live `FileOffer` over `:48191`.
            let offer_deadline = Instant::now() + Duration::from_secs(5);
            loop {
                let pending = ctrl_runtime
                    .clipboard
                    .get_state(Some(&host_device_id))
                    .pending_files;
                if pending.iter().any(|f| f.id == desc.id) {
                    break;
                }
                assert!(
                    Instant::now() < offer_deadline,
                    "[{tag}] timed out waiting for live FileOffer over :48191"
                );
                tokio::time::sleep(Duration::from_millis(15)).await;
            }

            // 3. Controller requests the clipboard file -> sends `FileRequest`, awaits host `Ack`,
            //    and enqueues download on the real `DesktopTransferCoordinator` worker!
            let enqueued = request_clipboard_files_and_enqueue(
                &ctrl_runtime.clipboard,
                &ctrl_runtime.transfers,
                &ctrl_dir,
                &host_device_id,
                vec![desc.id.clone()],
                "",
                Some(clip_sid),
                None,
                None,
            )
            .await
            .unwrap_or_else(|e| panic!("[{tag}] request_clipboard_files_and_enqueue failed: {e}"));
            assert_eq!(enqueued.len(), 1);
            let tid = enqueued[0].transfer_id;

            // 4. Wait for the REAL background `DesktopTransferCoordinator` worker to stream actual
            //    bytes from host `FileTransferModule` over the EXACT SAME `AuthorizedBusHandle`!
            let dl_deadline = Instant::now() + Duration::from_secs(10);
            let completed = loop {
                let item = ctrl_runtime
                    .transfers
                    .list_queue(Some(&host_device_id))
                    .into_iter()
                    .find(|it| it.transfer_id == tid)
                    .expect("transfer record must exist");
                match item.state {
                    TransferState::Completed => break item,
                    TransferState::Failed | TransferState::Cancelled => {
                        panic!(
                            "[{tag}] N13/I09 E2E clipboard download FAILED (error={:?})",
                            item.error
                        );
                    }
                    _ => {
                        assert!(
                            Instant::now() < dl_deadline,
                            "[{tag}] timed out waiting for E2E clipboard byte delivery (state={:?})",
                            item.state
                        );
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                }
            };

            // 5. Verify EXACT bytes + SHA-256 on disk AND zero mismatched secondary session opens!
            let disk_bytes = fs::read(&completed.local_path)
                .unwrap_or_else(|e| panic!("[{tag}] read delivered file failed: {e}"));
            assert_eq!(
                disk_bytes.len(),
                payload.len(),
                "[{tag}] delivered byte length must match host payload"
            );
            assert_eq!(
                disk_bytes, payload,
                "[{tag}] delivered bytes must match host payload byte-for-byte"
            );
            assert_eq!(
                sha256_hex(&disk_bytes),
                expected_sha256,
                "[{tag}] delivered SHA-256 must match host payload"
            );
            assert_eq!(
                completed.sha256.as_deref(),
                Some(expected_sha256.as_str()),
                "[{tag}] TransferItem.sha256 must match delivered payload digest"
            );
            assert_eq!(
                ctrl_runtime.transfers.record_session_bindings(tid),
                Some((Some(clip_sid), Some(clip_sid), false)),
                "[{tag}] N13: transfer worker MUST reuse originating clip_sid and release bus handle on completion"
            );
            assert_eq!(
                authority.authorized_sessions.lock().unwrap().as_slice(),
                &[clip_sid],
                "[{tag}] N13 violation: host BusServer must see ONLY the originating clip_sid (zero mismatched second connection!)"
            );
            match mode {
                Mode::SameAccount => {
                    assert_eq!(
                        session_grant_requests.load(Ordering::SeqCst),
                        1,
                        "SameAccount mode must request exactly ONE SessionGrant total"
                    );
                }
                Mode::OfflineLan => {
                    assert_eq!(session_grant_requests.load(Ordering::SeqCst), 0);
                }
                Mode::AssistGrant => {
                    assert_eq!(
                        session_grant_requests.load(Ordering::SeqCst),
                        0,
                        "AssistGrant mode must deliver bytes on original assist bus with 0 extra grants"
                    );
                }
            }

            let _ = srv_stop_tx.send(true);
            if let Some(h) = srv_handle {
                let _ = h.await;
            }
            engine.shutdown().await;
            drop(ctrl_runtime);
            drop(host_runtime);
            drop(bus_server);
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[tokio::test]
    async fn w8_n13_clipboard_inbound_upload_reuses_bound_bus_and_missing_bound_bus_fails_closed() {
        struct CountingAuthority {
            authorized_sessions: Mutex<Vec<Uuid>>,
        }
        #[async_trait]
        impl SessionAuthority for CountingAuthority {
            async fn authorize(
                &self,
                req: SessionAuthRequest,
            ) -> Result<SessionAuthDecision, FoundationError> {
                self.authorized_sessions.lock().unwrap().push(req.session_id);
                Ok(SessionAuthDecision {
                    allowed: true,
                    effective_permissions: req.requested_permissions,
                    reason: "ok".to_string(),
                })
            }
            async fn revoke(&self, _: &str, _: &str) -> Result<(), FoundationError> {
                Ok(())
            }
            async fn revoke_session(
                &self,
                _: Uuid,
                _: &str,
                _: &str,
            ) -> Result<(), FoundationError> {
                Ok(())
            }
        }

        let dir = temp_dir("w8-n13-upload-and-failclosed");
        let host_dir = dir.join("host");
        let host_recv_root = host_dir.join("recv");
        let ctrl_dir = dir.join("ctrl");
        let ctrl_recv_root = ctrl_dir.join("recv");
        fs::create_dir_all(&host_recv_root).unwrap();
        fs::create_dir_all(&ctrl_recv_root).unwrap();

        let host_runtime =
            BusinessRuntime::new_with_reaper_interval(host_dir.clone(), Duration::from_secs(60));
        host_runtime
            .prefs
            .update_patch(&json!({ "file_receive_dir": host_recv_root.to_string_lossy() }))
            .unwrap();

        let host_device_id = "host-n13-up".to_string();
        let server_id =
            generate_self_signed_identity(&host_device_id, &["127.0.0.1", "localhost"]).unwrap();
        let ctrl_id = Arc::new(ClientIdentity::generate_ephemeral().unwrap());

        let authority = Arc::new(CountingAuthority {
            authorized_sessions: Mutex::new(Vec::new()),
        });
        let host_transfer_mod = Arc::new(FileTransferModule::new(
            host_runtime.shared_transfer_manager(),
        ));
        let mut registry = BusinessRegistry::new();
        registry.register(host_transfer_mod);
        let bus_server = BusServer::new(
            BusServerConfig {
                bind_addr: "127.0.0.1:0".parse().unwrap(),
                tls: BusTlsServerConfig {
                    identity: server_id.clone(),
                    require_client_auth: true,
                },
            },
            Arc::new(registry),
        )
        .with_authority(authority.clone())
        .with_transfer_sink(host_runtime.host_inbound_transfer_sink())
        .start()
        .await
        .expect("start host bus server");
        let bus_port = bus_server.local_addr().port();

        let cred_store = Arc::new(MemoryCredentialStore::default());
        let mut cfg = linkpulse_core::EngineConfig::new(ctrl_dir.clone());
        cfg.role = linkpulse_core::DeviceRole::ControllerOnly;
        cfg.auth_policy = RemoteAuthPolicy::LanLocalTrust;
        cfg.enable_mdns = false;
        cfg.enable_udp_discovery = false;
        cfg.enable_lan_pair_server = false;
        cfg.rtt_probe_interval = Duration::from_secs(60);
        let engine = LinkPulseEngine::start_with_store(cfg, cred_store.clone())
            .await
            .unwrap();
        engine
            .trust_store()
            .upsert_host(TrustedHostRecord {
                device_id: host_device_id.clone(),
                name: "Host Up".to_string(),
                os: DeviceOs::Windows,
                spki_sha256: server_id.spki_sha256.clone(),
                media_spki_sha256: None,
                origin: TrustOrigin::LanOtpQr,
                last_known_addr: Some("127.0.0.1".to_string()),
                stream_http_port: Some(48189),
                stream_https_port: Some(48184),
                lan_ctrl_port: Some(bus_port),
                mac_address: None,
                account_id: None,
                trusted_at: Utc::now(),
                last_connected_at: None,
            })
            .unwrap();
        engine
            .trust_store()
            .upsert_controller_with_tools(
                TrustedControllerRecord {
                    client_device_id: host_device_id.clone(),
                    client_name: "Host Up".to_string(),
                    client_os: DeviceOs::Windows,
                    client_spki_sha256: server_id.spki_sha256.clone(),
                    engine_client_uuid: None,
                    permission: SessionPermission::control_only().to_media_permission(),
                    always_use_virtual_display: false,
                    origin: TrustOrigin::LanOtpQr,
                    account_id: None,
                    trusted_at: Utc::now(),
                    last_seen_at: None,
                },
                ToolPermission {
                    clipboard_read: true,
                    clipboard_write: true,
                    file_download: true,
                    file_upload: true,
                    ..ToolPermission::none()
                },
            )
            .unwrap();

        let ctrl_runtime =
            BusinessRuntime::new_with_reaper_interval(ctrl_dir.clone(), Duration::from_secs(60));
        ctrl_runtime
            .prefs
            .update_patch(&json!({ "file_receive_dir": ctrl_recv_root.to_string_lossy() }))
            .unwrap();
        let streaming = Arc::new(LiveStreamingController::new(
            Arc::clone(&ctrl_id),
            cred_store,
            None,
        ));
        ctrl_runtime.transfers.bind_test_runtime(
            &engine,
            &streaming,
            &engine.trust_store(),
            Arc::clone(&ctrl_runtime.assist),
            Arc::clone(&ctrl_runtime.prefs),
        );

        // Part A: Establish ONE real authorized bus handle, attach it to DesktopClipboardManager,
        // send inbound `FileRequest` -> controller upload MUST reuse that EXACT bus handle & deliver bytes!
        let (bus_handle, _initial_stream, bus_sid, eff_perms) =
            connect_authorized_remote_bus_with_handles(
                &host_device_id,
                BusStreamKind::Transfer,
                clipboard_subscription_permissions(true),
                &engine,
                &streaming,
                &engine.trust_store(),
                &ctrl_runtime.assist,
                &ctrl_runtime.prefs,
            )
            .await
            .expect("open initial authorized bus handle");
        drop(_initial_stream);
        assert_eq!(authority.authorized_sessions.lock().unwrap().as_slice(), &[bus_sid]);

        let (mut peer_clip, local_clip) = BusStream::pair(BusStreamKind::Clipboard, 16);
        ctrl_runtime
            .clipboard
            .attach_subscription_stream_with_context(
                host_device_id.clone(),
                "ctrl-up".to_string(),
                local_clip,
                Some(bus_handle),
                Some(bus_sid),
                eff_perms,
                Some(Arc::clone(&ctrl_runtime.transfers)),
                None,
            );

        let upload_payload = b"controller-to-host clipboard upload payload via originating bus!";
        let upload_sha = sha256_hex(upload_payload);
        let local_src = ctrl_dir.join("ctrl_offered.bin");
        fs::write(&local_src, upload_payload).unwrap();
        let desc = ClipboardFileDescriptor {
            id: "ctrl-offer-1".to_string(),
            name: "ctrl_offered.bin".to_string(),
            size_bytes: upload_payload.len() as u64,
            is_dir: false,
            sha256: Some(upload_sha.clone()),
        };
        ctrl_runtime.clipboard.commit_local_file_offer_with_paths(
            &host_device_id,
            1,
            vec![(desc, local_src.to_string_lossy().to_string())],
        );

        let upload_tid = Uuid::new_v4();
        peer_clip
            .send(BusFrame::Clipboard(ClipboardMessage::FileRequest {
                transfer_id: upload_tid,
                descriptor_ids: vec!["ctrl-offer-1".to_string()],
            }))
            .await
            .unwrap();
        let ack = tokio::time::timeout(Duration::from_secs(3), peer_clip.recv())
            .await
            .expect("receive FileRequest ack")
            .unwrap();
        assert!(matches!(
            ack,
            BusFrame::Clipboard(ClipboardMessage::Ack { seq, accepted: true, .. })
                if seq == ClipboardMessage::file_request_ack_seq(upload_tid)
        ));

        let up_deadline = Instant::now() + Duration::from_secs(10);
        let up_done = loop {
            let item = ctrl_runtime
                .transfers
                .list_queue(Some(&host_device_id))
                .into_iter()
                .find(|it| it.transfer_id == upload_tid)
                .expect("upload record must exist");
            match item.state {
                TransferState::Completed => break item,
                TransferState::Failed | TransferState::Cancelled => {
                    panic!("N13 inbound upload failed: {:?}", item.error);
                }
                _ => {
                    assert!(Instant::now() < up_deadline, "timed out waiting for upload");
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
        };
        assert_eq!(up_done.sha256.as_deref(), Some(upload_sha.as_str()));
        let host_written = fs::read(host_recv_root.join("clipboard").join("ctrl_offered.bin"))
            .expect("host must receive uploaded clipboard file");
        assert_eq!(host_written, upload_payload);
        assert_eq!(
            authority.authorized_sessions.lock().unwrap().as_slice(),
            &[bus_sid],
            "N13: controller inbound FileRequest upload MUST reuse originating bus_sid with ZERO second authorize!"
        );

        // Part B: Missing bound bus handle on `ClipboardFile` download with
        // `require_bound_bus_session = true` MUST fail closed WITHOUT opening a mismatched session!
        let missing_tid = Uuid::new_v4();
        let _ = ctrl_runtime
            .transfers
            .enqueue_for_peer_with_bound_bus(
                host_device_id.clone(),
                Some(bus_sid),
                None,
                true,
                TransferRequest {
                    transfer_id: missing_tid,
                    direction: TransferDirection::Download,
                    source_kind: TransferSourceKind::ClipboardFile,
                    local_path: ctrl_recv_root
                        .join("should_fail_closed.bin")
                        .to_string_lossy()
                        .to_string(),
                    remote_dir: "clipboard".to_string(),
                    conflict_policy: ConflictPolicy::Rename,
                },
                Some("should_fail_closed.bin".to_string()),
                None,
                None,
            )
            .await
            .expect("enqueue fail-closed test record");

        let fail_deadline = Instant::now() + Duration::from_secs(5);
        let failed_item = loop {
            let item = ctrl_runtime
                .transfers
                .list_queue(Some(&host_device_id))
                .into_iter()
                .find(|it| it.transfer_id == missing_tid)
                .expect("fail-closed record must exist");
            if item.state == TransferState::Failed {
                break item;
            }
            assert!(
                Instant::now() < fail_deadline,
                "expected missing bound bus ClipboardFile download to fail closed (state={:?})",
                item.state
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        assert!(
            failed_item
                .error
                .as_deref()
                .unwrap_or("")
                .contains("总线句柄已失效"),
            "unexpected fail-closed error: {:?}",
            failed_item.error
        );
        assert_eq!(
            authority.authorized_sessions.lock().unwrap().as_slice(),
            &[bus_sid],
            "N13 violation: missing bound bus handle MUST fail closed with ZERO new authorize calls!"
        );

        drop(peer_clip);
        engine.shutdown().await;
        drop(ctrl_runtime);
        drop(host_runtime);
        drop(bus_server);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn w8_c12_open_stream_failure_after_authorize_preserves_consumed_token_and_child_tracking() {
        struct SingleUseTrackingAuthority {
            spent_tokens: Mutex<HashSet<String>>,
            seen_tokens: Mutex<Vec<(Uuid, Option<String>)>>,
        }
        #[async_trait]
        impl SessionAuthority for SingleUseTrackingAuthority {
            async fn authorize(
                &self,
                req: SessionAuthRequest,
            ) -> Result<SessionAuthDecision, FoundationError> {
                self.seen_tokens
                    .lock()
                    .unwrap()
                    .push((req.session_id, req.grant_token.clone()));
                if let Some(ref tok) = req.grant_token {
                    let mut spent = self.spent_tokens.lock().unwrap();
                    if !spent.insert(tok.clone()) {
                        return Err(FoundationError::Unauthorized(format!(
                            "DOUBLE CONSUME DETECTED for single-use token {tok}"
                        )));
                    }
                }
                Ok(SessionAuthDecision {
                    allowed: true,
                    effective_permissions: req.requested_permissions,
                    reason: "ok".to_string(),
                })
            }
            async fn revoke(&self, _: &str, _: &str) -> Result<(), FoundationError> {
                Ok(())
            }
            async fn revoke_session(
                &self,
                _: Uuid,
                _: &str,
                _: &str,
            ) -> Result<(), FoundationError> {
                Ok(())
            }
        }

        let dir = temp_dir("w8-c12-open-stream-fail");
        let server_id =
            generate_self_signed_identity("c12-openfail-host", &["127.0.0.1", "localhost"])
                .unwrap();
        let ctrl_id = Arc::new(ClientIdentity::generate_ephemeral().unwrap());
        let ctrl_spki = ctrl_id.spki_sha256().unwrap();

        let authority = Arc::new(SingleUseTrackingAuthority {
            spent_tokens: Mutex::new(HashSet::new()),
            seen_tokens: Mutex::new(Vec::new()),
        });
        // Register ONLY `PortMappingModule` (NOT `TerminalModule`!) so `AuthorizeSession` succeeds
        // and consumes the single-use token, while `client.open_stream(BusStreamKind::Terminal)`
        // fails deterministically with 501/404 Unsupported!
        let mut registry = BusinessRegistry::new();
        registry.register(Arc::new(PortMappingModule::default()));
        let bus_server = BusServer::new(
            BusServerConfig {
                bind_addr: "127.0.0.1:0".parse().unwrap(),
                tls: BusTlsServerConfig {
                    identity: server_id.clone(),
                    require_client_auth: true,
                },
            },
            Arc::new(registry),
        )
        .with_authority(authority.clone())
        .start()
        .await
        .expect("start bus server");
        let bus_port = bus_server.local_addr().port();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let issued_secondary_sids: Arc<Mutex<Vec<Uuid>>> = Arc::new(Mutex::new(Vec::new()));
        let issued_sids_srv = Arc::clone(&issued_secondary_sids);
        let spki_srv = ctrl_spki.clone();
        let (srv_stop_tx, mut srv_stop_rx) = watch::channel(false);
        let srv = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    biased;
                    _ = wait_watch_true(&mut srv_stop_rx) => break,
                    res = listener.accept() => res,
                };
                let Ok((mut sock, _)) = accepted else { break };
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                let mut content_len: Option<usize> = None;
                let mut header_end: Option<usize> = None;
                loop {
                    let n = match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    raw.extend_from_slice(&buf[..n]);
                    if header_end.is_none() {
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = Some(pos + 4);
                            for line in String::from_utf8_lossy(&raw[..pos]).lines() {
                                if let Some((k, v)) = line.split_once(':') {
                                    if k.trim().eq_ignore_ascii_case("content-length") {
                                        content_len = v.trim().parse::<usize>().ok();
                                    }
                                }
                            }
                            if content_len.unwrap_or(0) == 0 {
                                break;
                            }
                        }
                    }
                    if let (Some(he), Some(cl)) = (header_end, content_len) {
                        if raw.len() >= he + cl {
                            break;
                        }
                    }
                }
                let Some(he) = header_end else { continue };
                let head_line = String::from_utf8_lossy(&raw[..he])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                if head_line.starts_with("POST /api/v1/sessions ") {
                    let req: SessionRequest = serde_json::from_slice(&raw[he..]).unwrap();
                    let resolved = SessionPermission::resolve_requested(
                        req.view_only,
                        req.requested_permissions,
                    )
                    .unwrap();
                    let sid = Uuid::new_v4();
                    let idx = {
                        let mut g = issued_sids_srv.lock().unwrap();
                        g.push(sid);
                        g.len()
                    };
                    let grant = SessionGrant {
                        session_id: sid,
                        target_device_id: req.target_device_id,
                        token: format!("lpg_c12_openfail_sec_{idx}"),
                        expires_at: Utc::now() + ChronoDuration::minutes(30),
                        candidates: vec![ConnectionCandidate {
                            candidate_type: CandidateType::LanIpv4,
                            addr: format!("127.0.0.1:{bus_port}"),
                            priority: 100,
                        }],
                        controller_spki_sha256: Some(spki_srv.clone()),
                        allowed_permissions: resolved,
                        revoked: false,
                    };
                    let body = serde_json::to_string(&grant).unwrap();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else {
                    let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n[]";
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
            }
        });

        let cred_store = Arc::new(MemoryCredentialStore::default());
        cred_store
            .save(&PersistedState {
                server_url: format!("http://{server_addr}"),
                access_token: Some("jwt-c12-openfail".to_string()),
                user: Some(UserProfile {
                    user_id: "user-c12-openfail".to_string(),
                    account: "openfail@example.com".to_string(),
                    display_name: "OpenFail User".to_string(),
                }),
                allow_remote: false,
                quality: QualityPreset::Balanced,
                device_id: "ctrl-c12-openfail".to_string(),
                device_name: Some("Ctrl OpenFail".to_string()),
            })
            .unwrap();
        let mut cfg = linkpulse_core::EngineConfig::new(dir.clone());
        cfg.role = linkpulse_core::DeviceRole::ControllerOnly;
        cfg.enable_mdns = false;
        cfg.enable_udp_discovery = false;
        cfg.enable_lan_pair_server = false;
        cfg.rtt_probe_interval = Duration::from_secs(60);
        let engine = LinkPulseEngine::start_with_store(cfg, cred_store.clone())
            .await
            .unwrap();
        engine
            .trust_store()
            .upsert_host(TrustedHostRecord {
                device_id: "c12-openfail-host".to_string(),
                name: "C12 OpenFail Host".to_string(),
                os: DeviceOs::Windows,
                spki_sha256: server_id.spki_sha256.clone(),
                media_spki_sha256: None,
                origin: TrustOrigin::LanOtpQr,
                last_known_addr: Some("127.0.0.1".to_string()),
                stream_http_port: Some(48189),
                stream_https_port: Some(48184),
                lan_ctrl_port: Some(bus_port),
                mac_address: None,
                account_id: Some("user-c12-openfail".to_string()),
                trusted_at: Utc::now(),
                last_connected_at: None,
            })
            .unwrap();

        let runtime =
            BusinessRuntime::new_with_reaper_interval(dir.clone(), Duration::from_secs(60));
        let streaming = Arc::new(LiveStreamingController::new(
            Arc::clone(&ctrl_id),
            cred_store,
            None,
        ));
        let now = Utc::now();
        let assist_id = Uuid::new_v4();
        let assist_sid = Uuid::new_v4();
        let original_token = "lpa_single_use_open_stream_fail".to_string();
        runtime.assist.store_redeemed_grant_for_account(
            Some("user-c12-openfail"),
            AssistRedeemResponse {
                assist_id,
                target_device_id: "c12-openfail-host".to_string(),
                target_spki_sha256: Some(server_id.spki_sha256.clone()),
                grant: SessionGrant {
                    session_id: assist_sid,
                    target_device_id: "c12-openfail-host".to_string(),
                    token: original_token.clone(),
                    expires_at: now + ChronoDuration::minutes(10),
                    candidates: vec![],
                    controller_spki_sha256: Some(ctrl_spki.clone()),
                    allowed_permissions: SessionPermission {
                        view: true,
                        input: true,
                        tools: ToolPermission {
                            terminal: true,
                            port_mapping: true,
                            ..ToolPermission::none()
                        },
                    },
                    revoked: false,
                },
            },
        );

        // 1. First tool open (`Terminal`): `authorize_session` SUCCEEDS (consuming `original_token`),
        //    then `open_stream(Terminal)` FAILS!
        let term_err = connect_authorized_remote_bus_with_handles(
            "c12-openfail-host",
            BusStreamKind::Terminal,
            SessionPermission::tools_only(ToolPermission {
                terminal: true,
                ..ToolPermission::none()
            }),
            &engine,
            &streaming,
            &engine.trust_store(),
            &runtime.assist,
            &runtime.prefs,
        )
        .await
        .err()
        .expect("Terminal open_stream must fail when TerminalModule is unregistered");
        assert!(
            term_err.contains("打开 :48191 Terminal 工具流失败"),
            "unexpected error: {term_err}"
        );

        // C12 invariant: IMMEDIATELY after `authorize_session` succeeded, the original token MUST
        // ALREADY be marked consumed on BOTH `assist` AND `streaming`, and `assist_sid` tracked!
        assert!(
            runtime.assist.has_consumed_original_assist_token(assist_sid),
            "C12 violation: original assist token must be marked consumed BEFORE fallible open_stream!"
        );
        assert!(
            streaming
                .consumed_assist_grant_for_account(Some("user-c12-openfail"), assist_sid, now)
                .is_some(),
            "C12 violation: streaming consumed assist grant must be recorded BEFORE fallible open_stream!"
        );
        assert!(
            runtime
                .assist
                .tracked_child_bus_sessions_for(assist_sid)
                .contains(&assist_sid),
            "C12 violation: authorized session_id must remain tracked after open_stream failure!"
        );

        // 2. Next tool open (`Forward`): MUST request a fresh scoped secondary grant instead of
        //    replaying the already-spent single-use `original_token`!
        let (h_fwd, s_fwd, sid_fwd, eff_fwd) = connect_authorized_remote_bus_with_handles(
            "c12-openfail-host",
            BusStreamKind::Forward,
            SessionPermission::tools_only(ToolPermission {
                port_mapping: true,
                ..ToolPermission::none()
            }),
            &engine,
            &streaming,
            &engine.trust_store(),
            &runtime.assist,
            &runtime.prefs,
        )
        .await
        .expect("C12: next tool open after failed open_stream MUST acquire fresh secondary grant!");
        assert_ne!(sid_fwd, assist_sid);
        assert!(eff_fwd.tools.port_mapping);
        assert_eq!(issued_secondary_sids.lock().unwrap().len(), 1);

        // 3. Secondary grant whose `authorize_session` succeeds and `open_stream(Terminal)` fails:
        //    its child `bus_session_id` MUST ALSO remain tracked for revocation & logout!
        let _ = connect_authorized_remote_bus_with_handles(
            "c12-openfail-host",
            BusStreamKind::Terminal,
            SessionPermission::tools_only(ToolPermission {
                terminal: true,
                ..ToolPermission::none()
            }),
            &engine,
            &streaming,
            &engine.trust_store(),
            &runtime.assist,
            &runtime.prefs,
        )
        .await
        .err()
        .expect("secondary Terminal open_stream must fail");
        let secondary_sids = issued_secondary_sids.lock().unwrap().clone();
        assert_eq!(secondary_sids.len(), 2);
        let child_sid_failed = secondary_sids[1];
        assert!(
            runtime
                .assist
                .tracked_child_bus_sessions_for(assist_sid)
                .contains(&child_sid_failed),
            "C12 violation: secondary child_sid whose open_stream failed MUST remain tracked for revoke/logout!"
        );

        // Verify `original_token` was presented to host authority AT MOST ONCE!
        let orig_uses = authority
            .seen_tokens
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, tok)| tok.as_deref() == Some(original_token.as_str()))
            .count();
        assert_eq!(orig_uses, 1, "C12: original single-use assist token must NEVER be replayed");

        // Parent revoke MUST enumerate BOTH `sid_fwd` AND `child_sid_failed`!
        let revoked = runtime.assist.revoke_ticket(assist_id).expect("revoke ticket");
        assert!(
            revoked.secondary_bus_session_ids.contains(&sid_fwd),
            "revoke must enumerate healthy secondary child sid_fwd"
        );
        assert!(
            revoked.secondary_bus_session_ids.contains(&child_sid_failed),
            "C12 violation: revoke MUST enumerate failed-open_stream child_sid_failed!"
        );

        // Also prove logout (`sync_account_identity(None)`) enumerates a failed-open_stream child!
        let assist_sid_2 = Uuid::new_v4();
        runtime.assist.store_redeemed_grant_for_account(
            Some("user-c12-openfail"),
            AssistRedeemResponse {
                assist_id: Uuid::new_v4(),
                target_device_id: "c12-openfail-host".to_string(),
                target_spki_sha256: Some(server_id.spki_sha256.clone()),
                grant: SessionGrant {
                    session_id: assist_sid_2,
                    target_device_id: "c12-openfail-host".to_string(),
                    token: "lpa_single_use_open_stream_fail_logout".to_string(),
                    expires_at: now + ChronoDuration::minutes(10),
                    candidates: vec![],
                    controller_spki_sha256: Some(ctrl_spki.clone()),
                    allowed_permissions: SessionPermission::tools_only(ToolPermission {
                        terminal: true,
                        ..ToolPermission::none()
                    }),
                    revoked: false,
                },
            },
        );
        let _ = connect_authorized_remote_bus_with_handles(
            "c12-openfail-host",
            BusStreamKind::Terminal,
            SessionPermission::tools_only(ToolPermission {
                terminal: true,
                ..ToolPermission::none()
            }),
            &engine,
            &streaming,
            &engine.trust_store(),
            &runtime.assist,
            &runtime.prefs,
        )
        .await
        .err()
        .expect("Terminal open_stream must fail");
        let evicted_on_logout = runtime.assist.sync_account_identity(None);
        assert!(
            evicted_on_logout.contains(&assist_sid_2),
            "C12: logout MUST enumerate authorized session_id even when open_stream failed!"
        );

        drop(s_fwd);
        drop(h_fwd);
        let _ = srv_stop_tx.send(true);
        srv.await.unwrap();
        engine.shutdown().await;
        drop(runtime);
        drop(bus_server);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn w8_n06_n15_cache_eviction_beyond_16_children_retains_lifecycle_tracking_for_revoke_and_logout() {
        let dir = temp_dir("w8-n06-n15-beyond-16");
        let runtime =
            BusinessRuntime::new_with_reaper_interval(dir.clone(), Duration::from_secs(60));
        let authority = Arc::new(RecordingAuthority::new());
        let streaming = Arc::new(LiveStreamingController::from_identity(Arc::new(
            ClientIdentity::generate_ephemeral().unwrap(),
        )));
        runtime.bind_test_reaper_targets(authority.clone(), &streaming);

        let now = Utc::now();
        let sample_file = dir.join("n15_sample.txt");
        fs::write(&sample_file, b"n06-n15 lifecycle tracking payload").unwrap();

        let term_perms = SessionPermission::tools_only(ToolPermission {
            terminal: true,
            ..ToolPermission::none()
        });

        // Part A: Parent revoke with 18 child bus handles (children #1 and #2 evicted from 16-slot cache!)
        let assist_id_a = Uuid::new_v4();
        let parent_sid_a = Uuid::new_v4();
        runtime.assist.store_redeemed_grant_for_account(
            Some("account-n15-a"),
            AssistRedeemResponse {
                assist_id: assist_id_a,
                target_device_id: "host-n15".to_string(),
                target_spki_sha256: Some(
                    "spki-1515151515151515151515151515151515151515151515151515151515151515"
                        .to_string(),
                ),
                grant: SessionGrant {
                    session_id: parent_sid_a,
                    target_device_id: "host-n15".to_string(),
                    token: "lpa_n15_parent_a".to_string(),
                    expires_at: now + ChronoDuration::minutes(30),
                    candidates: vec![],
                    controller_spki_sha256: None,
                    allowed_permissions: SessionPermission {
                        view: true,
                        input: true,
                        tools: ToolPermission::all_enabled(),
                    },
                    revoked: false,
                },
            },
        );

        let mut children_a = Vec::with_capacity(18);
        let mut drops_a = Vec::with_capacity(18);
        for i in 0..18usize {
            let cid = Uuid::new_v4();
            // Strictly increasing expires_at so child #1 (i=0) and #2 (i=1) are deterministically
            // evicted from the 16-slot reusable handle cache!
            let drop_flag = runtime
                .assist
                .test_seed_cached_assist_bus_handle(
                    Some("account-n15-a"),
                    parent_sid_a,
                    cid,
                    "host-n15",
                    term_perms,
                    now + ChronoDuration::minutes(10 + i as i64),
                )
                .await;
            children_a.push(cid);
            drops_a.push(drop_flag);
        }

        assert_eq!(
            runtime.assist.cached_assist_bus_handle_count(),
            MAX_CACHED_BUS_HANDLES_PER_ASSIST,
            "reusable handle cache remains capped at 16 entries"
        );
        assert_eq!(
            runtime.assist.tracked_child_bus_session_count(),
            18,
            "N06 + N15: tracked_child_bus_sessions MUST retain ALL 18 live children past 16-slot cache eviction!"
        );
        assert!(drops_a[0].load(Ordering::SeqCst), "child #1 was evicted from 16-slot handle cache");
        assert!(drops_a[1].load(Ordering::SeqCst), "child #2 was evicted from 16-slot handle cache");
        assert!(!drops_a[17].load(Ordering::SeqCst), "child #18 remains in 16-slot handle cache");

        let child_1_a = children_a[0];
        let child_18_a = children_a[17];

        // Attach active clipboard subscriptions & pending transfers on evicted child #1 AND retained child #18!
        let (_p1a, l1a) = BusStream::pair(BusStreamKind::Clipboard, 8);
        let (_p18a, l18a) = BusStream::pair(BusStreamKind::Clipboard, 8);
        runtime.clipboard.attach_subscription_stream(
            "peer-n15-a1".to_string(),
            "local".to_string(),
            l1a,
            None,
            Some(child_1_a),
            None,
        );
        runtime.clipboard.attach_subscription_stream(
            "peer-n15-a18".to_string(),
            "local".to_string(),
            l18a,
            None,
            Some(child_18_a),
            None,
        );
        let tid_a1 = Uuid::new_v4();
        let tid_a18 = Uuid::new_v4();
        for (tid, sid) in [(tid_a1, child_1_a), (tid_a18, child_18_a)] {
            runtime
                .transfers
                .enqueue_for_peer_with_session(
                    "host-n15".to_string(),
                    Some(sid),
                    TransferRequest {
                        transfer_id: tid,
                        direction: TransferDirection::Upload,
                        source_kind: TransferSourceKind::FileManager,
                        local_path: sample_file.to_string_lossy().to_string(),
                        remote_dir: "Downloads".to_string(),
                        conflict_policy: ConflictPolicy::Rename,
                    },
                    None,
                    None,
                    None,
                )
                .await
                .unwrap();
        }

        // Revoke parent assist -> MUST enumerate & tear down ALL 18 children (including evicted #1 & retained #18)!
        let revoked_a = runtime
            .assist
            .revoke_ticket(assist_id_a)
            .expect("revoke parent A");
        for cid in &children_a {
            assert!(
                revoked_a.secondary_bus_session_ids.contains(cid),
                "N06 + N15 violation: parent revoke missed child {cid}!"
            );
        }
        apply_targeted_assist_session_teardown_full(
            &runtime.reaper_shared,
            assist_id_a,
            revoked_a.session_id,
            &revoked_a.secondary_bus_session_ids,
            revoked_a.target_device_id.as_deref(),
            revoked_a.controller_device_id.as_deref(),
            revoked_a.controller_spki_sha256.as_deref(),
            revoked_a.media_allowed,
            revoked_a.is_hosted_session,
            "parent revoked",
        )
        .await;

        assert_eq!(runtime.assist.cached_assist_bus_handle_count(), 0);
        assert_eq!(runtime.assist.tracked_child_bus_session_count(), 0);
        assert!(!runtime.clipboard.has_live_subscription("peer-n15-a1"));
        assert!(!runtime.clipboard.has_live_subscription("peer-n15-a18"));
        let queue_a = runtime.transfers.list_queue(Some("host-n15"));
        assert_eq!(
            queue_a.iter().find(|it| it.transfer_id == tid_a1).unwrap().state,
            TransferState::Cancelled,
            "evicted child #1's transfer MUST be cancelled on parent revoke"
        );
        assert_eq!(
            queue_a.iter().find(|it| it.transfer_id == tid_a18).unwrap().state,
            TransferState::Cancelled,
            "retained child #18's transfer MUST be cancelled on parent revoke"
        );
        let revokes_a = authority.revoke_session_calls.lock().unwrap().clone();
        assert!(revokes_a.iter().any(|(sid, _, _)| *sid == child_1_a));
        assert!(revokes_a.iter().any(|(sid, _, _)| *sid == child_18_a));

        // Part B: Logout with 18 child bus handles (evicted child #1 + retained child #18) -> BOTH torn down!
        authority.revoke_session_calls.lock().unwrap().clear();
        let parent_sid_b = Uuid::new_v4();
        let mut children_b = Vec::with_capacity(18);
        for i in 0..18usize {
            let cid = Uuid::new_v4();
            let _ = runtime
                .assist
                .test_seed_cached_assist_bus_handle(
                    Some("account-n15-b"),
                    parent_sid_b,
                    cid,
                    "host-n15-b",
                    term_perms,
                    now + ChronoDuration::minutes(10 + i as i64),
                )
                .await;
            children_b.push(cid);
        }
        assert_eq!(runtime.assist.cached_assist_bus_handle_count(), 16);
        assert_eq!(runtime.assist.tracked_child_bus_session_count(), 18);

        let child_1_b = children_b[0];
        let child_18_b = children_b[17];
        let (_p1b, l1b) = BusStream::pair(BusStreamKind::Clipboard, 8);
        let (_p18b, l18b) = BusStream::pair(BusStreamKind::Clipboard, 8);
        runtime.clipboard.attach_subscription_stream(
            "peer-n15-b1".to_string(),
            "local".to_string(),
            l1b,
            None,
            Some(child_1_b),
            None,
        );
        runtime.clipboard.attach_subscription_stream(
            "peer-n15-b18".to_string(),
            "local".to_string(),
            l18b,
            None,
            Some(child_18_b),
            None,
        );
        let tid_b1 = Uuid::new_v4();
        let tid_b18 = Uuid::new_v4();
        for (tid, sid) in [(tid_b1, child_1_b), (tid_b18, child_18_b)] {
            runtime
                .transfers
                .enqueue_for_peer_with_session(
                    "host-n15-b".to_string(),
                    Some(sid),
                    TransferRequest {
                        transfer_id: tid,
                        direction: TransferDirection::Upload,
                        source_kind: TransferSourceKind::FileManager,
                        local_path: sample_file.to_string_lossy().to_string(),
                        remote_dir: "Downloads".to_string(),
                        conflict_policy: ConflictPolicy::Rename,
                    },
                    None,
                    None,
                    None,
                )
                .await
                .unwrap();
        }

        let evicted_count =
            sync_account_identity_across_runtime(&runtime.reaper_shared, None).await;
        assert!(
            evicted_count >= 19,
            "N06 + N15: logout must enumerate parent + ALL 18 children (got {evicted_count})"
        );
        assert_eq!(runtime.assist.cached_assist_bus_handle_count(), 0);
        assert_eq!(runtime.assist.tracked_child_bus_session_count(), 0);
        assert!(!runtime.clipboard.has_live_subscription("peer-n15-b1"));
        assert!(!runtime.clipboard.has_live_subscription("peer-n15-b18"));
        let queue_b = runtime.transfers.list_queue(Some("host-n15-b"));
        assert_eq!(
            queue_b.iter().find(|it| it.transfer_id == tid_b1).unwrap().state,
            TransferState::Cancelled,
            "evicted child #1's transfer MUST be cancelled on logout"
        );
        assert_eq!(
            queue_b.iter().find(|it| it.transfer_id == tid_b18).unwrap().state,
            TransferState::Cancelled,
            "retained child #18's transfer MUST be cancelled on logout"
        );
        let revokes_b = authority.revoke_session_calls.lock().unwrap().clone();
        for cid in &children_b {
            assert!(
                revokes_b.iter().any(|(sid, _, _)| sid == cid),
                "N06 + N15 violation: logout MUST revoke SessionAuthority for child {cid}!"
            );
        }

        // Part C: Child-only expiry of evicted child #1 preserves live parent + child #18 (N11 + N15)!
        let parent_sid_c = Uuid::new_v4();
        runtime.assist.store_redeemed_grant_for_account(
            None,
            AssistRedeemResponse {
                assist_id: Uuid::new_v4(),
                target_device_id: "host-n15-c".to_string(),
                target_spki_sha256: Some(
                    "spki-1616161616161616161616161616161616161616161616161616161616161616"
                        .to_string(),
                ),
                grant: SessionGrant {
                    session_id: parent_sid_c,
                    target_device_id: "host-n15-c".to_string(),
                    token: "lpa_n15_c".to_string(),
                    expires_at: now + ChronoDuration::minutes(60),
                    candidates: vec![],
                    controller_spki_sha256: None,
                    allowed_permissions: SessionPermission::tools_only(ToolPermission::all_enabled()),
                    revoked: false,
                },
            },
        );
        let mut children_c = Vec::with_capacity(18);
        for i in 0..18usize {
            let cid = Uuid::new_v4();
            let exp = if i == 0 {
                now + ChronoDuration::minutes(5)
            } else {
                now + ChronoDuration::minutes(20 + i as i64)
            };
            let _ = runtime
                .assist
                .test_seed_cached_assist_bus_handle(
                    None,
                    parent_sid_c,
                    cid,
                    "host-n15-c",
                    term_perms,
                    exp,
                )
                .await;
            children_c.push(cid);
        }
        let evicted_early_child = children_c[0];
        let reaped = runtime
            .assist
            .reap_expired(now + ChronoDuration::minutes(6));
        assert_eq!(reaped.len(), 1);
        assert_eq!(reaped[0].session_id, None, "N11: parent must NOT be reaped");
        assert_eq!(reaped[0].secondary_bus_session_ids, vec![evicted_early_child]);
        assert!(!reaped[0].media_allowed && !reaped[0].is_hosted_session);
        assert_eq!(
            runtime.assist.tracked_child_bus_session_count(),
            17,
            "remaining 17 live children stay tracked"
        );

        drop(runtime);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn w8_i18_handle_engine_event_applies_positive_and_negative_send_float_decisions() {
        use linkpulse_core::foundation::BusTlsClientConfig;
        use linkpulse_proto::{
            EngineOtpTicket, HostRuntimeStatus, LinkPulsePermission, PermissionKind,
        };

        struct MutableClientsHostControl {
            clients: Mutex<Vec<PairedEngineClient>>,
            allow_remote: AtomicBool,
        }
        #[async_trait]
        impl HostControlContract for MutableClientsHostControl {
            async fn status(&self) -> Result<HostRuntimeStatus, linkpulse_core::HostControlError> {
                let mut st = HostRuntimeStatus::unsupported("mock");
                st.allow_remote = self.allow_remote.load(Ordering::SeqCst);
                Ok(st)
            }
            async fn probe(&self, _: bool) -> Result<HostRuntimeStatus, linkpulse_core::HostControlError> {
                self.status().await
            }
            async fn set_allow_remote(
                &self,
                allow: bool,
            ) -> Result<HostRuntimeStatus, linkpulse_core::HostControlError> {
                self.allow_remote.store(allow, Ordering::SeqCst);
                self.status().await
            }
            async fn issue_engine_otp(
                &self,
                _: &str,
            ) -> Result<EngineOtpTicket, linkpulse_core::HostControlError> {
                Err(linkpulse_core::HostControlError::Unsupported)
            }
            async fn submit_engine_pin(
                &self,
                _: &str,
                _: &str,
            ) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn list_clients(
                &self,
            ) -> Result<Vec<PairedEngineClient>, linkpulse_core::HostControlError> {
                Ok(self.clients.lock().unwrap().clone())
            }
            async fn update_client_permission(
                &self,
                _: &str,
                _: LinkPulsePermission,
                _: bool,
            ) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn revoke_client(&self, _: &str) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn disconnect_session(
                &self,
                _: Option<&str>,
            ) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn send_sas(&self) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn open_permission_settings(
                &self,
                _: PermissionKind,
            ) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn shutdown(&self) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
        }

        let dir = temp_dir("w8-i18-authoritative-handler");
        let ctrl_id = ClientIdentity::generate_ephemeral().unwrap();
        let ctrl_spki = ctrl_id.spki_sha256().unwrap();
        let other_spki =
            "spki-dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd".to_string();

        let hc = Arc::new(MutableClientsHostControl {
            clients: Mutex::new(vec![PairedEngineClient {
                uuid: "eng-client-verified".to_string(),
                name: "Verified Controller".to_string(),
                permission: LinkPulsePermission::full_control(),
                always_use_virtual_display: false,
                connected: true,
                spki_sha256: Some(ctrl_spki.clone()),
                paired_at: None,
            }]),
            allow_remote: AtomicBool::new(true),
        });

        let cred_store = Arc::new(MemoryCredentialStore::default());
        cred_store
            .save(&PersistedState {
                server_url: String::new(),
                access_token: None,
                user: None,
                allow_remote: true,
                quality: QualityPreset::Balanced,
                device_id: "local-host-i18".to_string(),
                device_name: Some("Local Host I18".to_string()),
            })
            .unwrap();
        let mut cfg = linkpulse_core::EngineConfig::new(dir.clone());
        cfg.role = linkpulse_core::DeviceRole::HostAndController;
        cfg.enable_lan_pair_server = true;
        cfg.lan_ctrl_port = 0;
        cfg.enable_mdns = false;
        cfg.enable_udp_discovery = false;
        cfg.rtt_probe_interval = Duration::from_secs(60);
        cfg.host_control = Arc::clone(&hc) as Arc<dyn HostControlContract>;
        let engine = LinkPulseEngine::start_with_store(cfg, cred_store)
            .await
            .expect("start host engine");
        let _ = engine.set_allow_remote(true).await;
        // TrustStore grants BOTH `terminal` and `file_upload` so step 4 proves narrowing comes
        // strictly from the live `:48191` bus session's `file_upload: false` intersection!
        engine
            .trust_store()
            .upsert_controller_with_tools(
                TrustedControllerRecord {
                    client_device_id: "ctrl-verified-dev".to_string(),
                    client_name: "Verified Controller".to_string(),
                    client_os: DeviceOs::Windows,
                    client_spki_sha256: ctrl_spki.clone(),
                    engine_client_uuid: Some("eng-client-verified".to_string()),
                    permission: LinkPulsePermission::full_control(),
                    always_use_virtual_display: false,
                    origin: TrustOrigin::LanOtpQr,
                    account_id: None,
                    trusted_at: Utc::now(),
                    last_seen_at: None,
                },
                ToolPermission {
                    terminal: true,
                    file_upload: true,
                    ..ToolPermission::none()
                },
            )
            .unwrap();

        let runtime =
            BusinessRuntime::new_with_reaper_interval(dir.clone(), Duration::from_secs(60));
        let streaming = Arc::new(LiveStreamingController::from_identity(Arc::new(
            ClientIdentity::generate_ephemeral().unwrap(),
        )));
        {
            let mut guard = runtime.reaper_shared.bindings.write().unwrap();
            *guard = Some(AssistReaperBindings {
                authority: engine.session_authority(),
                engine: Some(Arc::downgrade(&engine)),
                host_control: Some(Arc::clone(&hc) as Arc<dyn HostControlContract>),
                trust_store: Some(engine.trust_store()),
                hosted_media_sessions: None,
                streaming: Arc::downgrade(&streaming),
                app_handle: None,
            });
        }

        let assist_id = Uuid::new_v4();
        let sid = Uuid::new_v4();
        let future_exp = Utc::now() + ChronoDuration::minutes(15);

        // 1. Positive verified decision -> activates `send_float`!
        BusinessRuntime::handle_engine_event_for_runtime(
            &runtime.reaper_shared,
            &engine,
            EngineEvent::AssistSessionActivated {
                assist_id,
                session_id: sid,
                target_device_id: "local-host-i18".to_string(),
                controller_device_id: "ctrl-verified-dev".to_string(),
                controller_spki_sha256: ctrl_spki.clone(),
                allowed_permissions: SessionPermission {
                    view: true,
                    input: true,
                    tools: ToolPermission {
                        file_upload: true,
                        terminal: true,
                        ..ToolPermission::none()
                    },
                },
                expires_at: future_exp,
            },
        )
        .await;
        let g1 = runtime.send_float.gate_state();
        assert!(g1.active_hosted_session && g1.file_upload_granted);
        assert_eq!(g1.session_id, Some(sid));
        assert_eq!(g1.active_peer_id.as_deref(), Some("ctrl-verified-dev"));

        // 2. Downgraded `AssistSessionActivated` (`file_upload: false`) -> MUST explicitly clear `send_float`!
        BusinessRuntime::handle_engine_event_for_runtime(
            &runtime.reaper_shared,
            &engine,
            EngineEvent::AssistSessionActivated {
                assist_id,
                session_id: sid,
                target_device_id: "local-host-i18".to_string(),
                controller_device_id: "ctrl-verified-dev".to_string(),
                controller_spki_sha256: ctrl_spki.clone(),
                allowed_permissions: SessionPermission {
                    view: true,
                    input: false,
                    tools: ToolPermission {
                        file_upload: false,
                        file_download: true,
                        ..ToolPermission::none()
                    },
                },
                expires_at: future_exp,
            },
        )
        .await;
        let g2 = runtime.send_float.gate_state();
        assert!(
            !g2.active_hosted_session && !g2.file_upload_granted && g2.session_id.is_none(),
            "I18 violation: downgraded AssistSessionActivated MUST clear send_float (got {g2:?})"
        );

        // 3. Re-activate positive, then unverified SPKI (client SPKI mismatch) -> MUST explicitly clear `send_float`!
        BusinessRuntime::handle_engine_event_for_runtime(
            &runtime.reaper_shared,
            &engine,
            EngineEvent::AssistSessionActivated {
                assist_id,
                session_id: sid,
                target_device_id: "local-host-i18".to_string(),
                controller_device_id: "ctrl-verified-dev".to_string(),
                controller_spki_sha256: ctrl_spki.clone(),
                allowed_permissions: SessionPermission {
                    view: true,
                    input: true,
                    tools: ToolPermission {
                        file_upload: true,
                        ..ToolPermission::none()
                    },
                },
                expires_at: future_exp,
            },
        )
        .await;
        assert!(runtime.send_float.gate_state().file_upload_granted);

        hc.clients.lock().unwrap()[0].spki_sha256 = Some(other_spki.clone());
        BusinessRuntime::handle_engine_event_for_runtime(
            &runtime.reaper_shared,
            &engine,
            EngineEvent::AssistSessionActivated {
                assist_id,
                session_id: sid,
                target_device_id: "local-host-i18".to_string(),
                controller_device_id: "ctrl-verified-dev".to_string(),
                controller_spki_sha256: ctrl_spki.clone(),
                allowed_permissions: SessionPermission {
                    view: true,
                    input: true,
                    tools: ToolPermission {
                        file_upload: true,
                        ..ToolPermission::none()
                    },
                },
                expires_at: future_exp,
            },
        )
        .await;
        let g3 = runtime.send_float.gate_state();
        assert!(
            !g3.active_hosted_session && !g3.file_upload_granted,
            "I18 violation: unverified SPKI MUST explicitly clear send_float!"
        );

        // Restore verified SPKI and re-activate positive!
        hc.clients.lock().unwrap()[0].spki_sha256 = Some(ctrl_spki.clone());
        BusinessRuntime::handle_engine_event_for_runtime(
            &runtime.reaper_shared,
            &engine,
            EngineEvent::AssistSessionActivated {
                assist_id,
                session_id: sid,
                target_device_id: "local-host-i18".to_string(),
                controller_device_id: "ctrl-verified-dev".to_string(),
                controller_spki_sha256: ctrl_spki.clone(),
                allowed_permissions: SessionPermission {
                    view: true,
                    input: true,
                    tools: ToolPermission {
                        file_upload: true,
                        terminal: true,
                        ..ToolPermission::none()
                    },
                },
                expires_at: future_exp,
            },
        )
        .await;
        assert!(runtime.send_float.gate_state().file_upload_granted);

        // 4. Narrowed by REAL live `:48191` bus intersection (`terminal: true, file_upload: false`)
        //    -> `handle_engine_event_for_runtime` MUST explicitly clear `send_float`!
        let bus_handle = engine
            .bus_handle()
            .expect("host engine must have live :48191 bus handle");
        let host_spki = engine
            .lan_pair_tls_spki()
            .expect("host engine must have TLS SPKI");
        let narrow_bus_sid = Uuid::new_v4();
        let narrow_token = "lpg_i18_narrow_bus".to_string();
        engine.session_authority().register_grant(SessionGrant {
            session_id: narrow_bus_sid,
            target_device_id: "local-host-i18".to_string(),
            token: narrow_token.clone(),
            expires_at: future_exp,
            candidates: vec![],
            controller_spki_sha256: Some(ctrl_spki.clone()),
            allowed_permissions: SessionPermission::tools_only(ToolPermission {
                terminal: true,
                file_upload: false,
                ..ToolPermission::none()
            }),
            revoked: false,
        });
        let bus_connect_addr =
            SocketAddr::from((Ipv4Addr::LOCALHOST, bus_handle.local_addr().port()));
        let bus_client = BusClient::connect_addr(
            bus_connect_addr,
            &BusTlsClientConfig {
                identity: DeviceIdentityRef {
                    device_id: "ctrl-verified-dev".to_string(),
                    spki_sha256: ctrl_spki.clone(),
                    cert_pem: Some(ctrl_id.cert_pem().to_string()),
                    key_pem: Some(ctrl_id.key_pem().to_string()),
                },
                expected_server_spki_sha256: Some(host_spki),
            },
        )
        .await
        .expect("connect narrow bus client");
        let mut bus_ctrl = bus_client
            .open_stream(BusStreamKind::Control)
            .await
            .expect("open control");
        bus_client
            .hello(&mut bus_ctrl, HostCapabilities::default())
            .await
            .expect("hello");
        let auth_res = bus_client
            .authorize_session(
                &mut bus_ctrl,
                narrow_bus_sid,
                Some(narrow_token),
                SessionPermission::tools_only(ToolPermission {
                    terminal: true,
                    file_upload: false,
                    ..ToolPermission::none()
                }),
            )
            .await
            .expect("authorize narrow bus");
        assert!(matches!(
            auth_res,
            ControlMessage::AuthorizeResult { allowed: true, .. }
        ));

        BusinessRuntime::handle_engine_event_for_runtime(
            &runtime.reaper_shared,
            &engine,
            EngineEvent::AssistSessionActivated {
                assist_id,
                session_id: sid,
                target_device_id: "local-host-i18".to_string(),
                controller_device_id: "ctrl-verified-dev".to_string(),
                controller_spki_sha256: ctrl_spki.clone(),
                allowed_permissions: SessionPermission {
                    view: true,
                    input: true,
                    tools: ToolPermission {
                        file_upload: true,
                        terminal: true,
                        ..ToolPermission::none()
                    },
                },
                expires_at: future_exp,
            },
        )
        .await;
        let g4 = runtime.send_float.gate_state();
        assert!(
            !g4.active_hosted_session && !g4.file_upload_granted,
            "I18 violation: live :48191 bus intersection narrowing file_upload=false MUST clear send_float!"
        );

        // Close narrow bus client, verify positive re-activation works again, then test
        // `allow_remote == false` and expired activation clearing `send_float`!
        drop(bus_ctrl);
        drop(bus_client);
        let close_deadline = Instant::now() + Duration::from_secs(3);
        while !engine.active_hosted_bus_sessions().is_empty() && Instant::now() < close_deadline {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }

        BusinessRuntime::handle_engine_event_for_runtime(
            &runtime.reaper_shared,
            &engine,
            EngineEvent::AssistSessionActivated {
                assist_id,
                session_id: sid,
                target_device_id: "local-host-i18".to_string(),
                controller_device_id: "ctrl-verified-dev".to_string(),
                controller_spki_sha256: ctrl_spki.clone(),
                allowed_permissions: SessionPermission {
                    view: true,
                    input: true,
                    tools: ToolPermission {
                        file_upload: true,
                        ..ToolPermission::none()
                    },
                },
                expires_at: future_exp,
            },
        )
        .await;
        assert!(runtime.send_float.gate_state().file_upload_granted);

        // 5. `allow_remote == false` -> MUST explicitly clear `send_float`!
        let _ = engine.set_allow_remote(false).await;
        BusinessRuntime::handle_engine_event_for_runtime(
            &runtime.reaper_shared,
            &engine,
            EngineEvent::AssistSessionActivated {
                assist_id,
                session_id: sid,
                target_device_id: "local-host-i18".to_string(),
                controller_device_id: "ctrl-verified-dev".to_string(),
                controller_spki_sha256: ctrl_spki.clone(),
                allowed_permissions: SessionPermission {
                    view: true,
                    input: true,
                    tools: ToolPermission {
                        file_upload: true,
                        ..ToolPermission::none()
                    },
                },
                expires_at: future_exp,
            },
        )
        .await;
        assert!(
            !runtime.send_float.gate_state().active_hosted_session,
            "I18 violation: allow_remote=false MUST explicitly clear send_float!"
        );

        // 6. Re-enable `allow_remote`, re-activate positive, then expired `AssistSessionActivated`
        //    for the same `sid` -> MUST revoke/clear `send_float`!
        let _ = engine.set_allow_remote(true).await;
        BusinessRuntime::handle_engine_event_for_runtime(
            &runtime.reaper_shared,
            &engine,
            EngineEvent::AssistSessionActivated {
                assist_id,
                session_id: sid,
                target_device_id: "local-host-i18".to_string(),
                controller_device_id: "ctrl-verified-dev".to_string(),
                controller_spki_sha256: ctrl_spki.clone(),
                allowed_permissions: SessionPermission {
                    view: true,
                    input: true,
                    tools: ToolPermission {
                        file_upload: true,
                        ..ToolPermission::none()
                    },
                },
                expires_at: future_exp,
            },
        )
        .await;
        assert!(runtime.send_float.gate_state().file_upload_granted);

        BusinessRuntime::handle_engine_event_for_runtime(
            &runtime.reaper_shared,
            &engine,
            EngineEvent::AssistSessionActivated {
                assist_id,
                session_id: sid,
                target_device_id: "local-host-i18".to_string(),
                controller_device_id: "ctrl-verified-dev".to_string(),
                controller_spki_sha256: ctrl_spki,
                allowed_permissions: SessionPermission {
                    view: true,
                    input: true,
                    tools: ToolPermission {
                        file_upload: true,
                        ..ToolPermission::none()
                    },
                },
                expires_at: Utc::now() - ChronoDuration::seconds(5),
            },
        )
        .await;
        let g6 = runtime.send_float.gate_state();
        assert!(
            !g6.active_hosted_session && !g6.file_upload_granted,
            "I18 violation: expired AssistSessionActivated for active sid MUST clear send_float!"
        );

        engine.shutdown().await;
        drop(runtime);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn w9_n13_subscription_replaced_mid_file_request_retains_originating_bus_binding() {
        use linkpulse_core::foundation::BusTlsClientConfig;

        #[derive(Debug)]
        struct NoopLease;
        impl RouteLease for NoopLease {
            fn label(&self) -> &'static str {
                "w9-n13-test-lease"
            }
        }

        async fn make_test_bus_handle(
            tag: &str,
        ) -> (
            Arc<AuthorizedBusHandle>,
            linkpulse_core::foundation::bus::BusServerHandle,
        ) {
            let server_id = generate_self_signed_identity(
                &format!("srv-{tag}"),
                &["127.0.0.1", "localhost"],
            )
            .unwrap();
            let client_id = ClientIdentity::generate_ephemeral().unwrap();
            let client_spki = client_id.spki_sha256().unwrap();
            let server = BusServer::new(
                BusServerConfig {
                    bind_addr: "127.0.0.1:0".parse().unwrap(),
                    tls: BusTlsServerConfig {
                        identity: server_id.clone(),
                        require_client_auth: true,
                    },
                },
                Arc::new(BusinessRegistry::new()),
            )
            .start()
            .await
            .expect("start w9-n13 test bus server");
            let addr = server.local_addr();
            let client = BusClient::connect_addr(
                addr,
                &BusTlsClientConfig {
                    identity: DeviceIdentityRef {
                        device_id: format!("cli-{tag}"),
                        spki_sha256: client_spki,
                        cert_pem: Some(client_id.cert_pem().to_string()),
                        key_pem: Some(client_id.key_pem().to_string()),
                    },
                    expected_server_spki_sha256: Some(server_id.spki_sha256),
                },
            )
            .await
            .expect("connect w9-n13 test bus client");
            let control = client
                .open_stream(BusStreamKind::Control)
                .await
                .expect("open control");
            let prepared = PreparedRoute {
                dial_host: "127.0.0.1".to_string(),
                stream_http_port: 48189,
                stream_https_port: 48184,
                lan_ctrl_port: addr.port(),
                kind: RouteKind::LanDirect,
                is_remote: false,
                mtu_packet_size: 1392,
                candidate: ConnectionCandidate {
                    candidate_type: CandidateType::LanIpv4,
                    addr: addr.to_string(),
                    priority: 100,
                },
                transport_name: "w9-n13-lan",
                lease: Box::new(NoopLease),
            };
            (
                Arc::new(AuthorizedBusHandle {
                    client,
                    _control: control,
                    _prepared_route: prepared,
                }),
                server,
            )
        }

        let dir = temp_dir("w9-n13-mid-flight-swap");
        let recv_root = dir.join("recv");
        fs::create_dir_all(&recv_root).unwrap();
        let prefs = Arc::new(DesktopPrefsStore::open(&dir));
        prefs
            .update_patch(&json!({ "file_receive_dir": recv_root.to_string_lossy() }))
            .unwrap();
        let transfers = Arc::new(DesktopTransferCoordinator::new(
            dir.clone(),
            Arc::clone(&prefs),
        ));
        let clip = Arc::new(DesktopClipboardManager::with_backend(Arc::new(
            MemoryClipboardBackend::new(),
        )));

        let (bus_a, _srv_a) = make_test_bus_handle("sub-a").await;
        let (bus_b, _srv_b) = make_test_bus_handle("sub-b").await;
        let sid_a = Uuid::new_v4();
        let sid_b = Uuid::new_v4();
        assert_ne!(sid_a, sid_b);
        let perms = clipboard_subscription_permissions(true);

        // Part A: Swap the peer's subscription slot in DesktopClipboardManager from Subscription A
        // to Subscription B WHILE Subscription A's FileRequest ACK is still in flight, then deliver
        // Subscription A's ACK -> enqueued transfer MUST retain Subscription A's bus_handle & sid!
        let (mut peer_a, local_a) = BusStream::pair(BusStreamKind::Clipboard, 16);
        clip.attach_subscription_stream_with_context(
            "peer-n13".to_string(),
            "local-n13".to_string(),
            local_a,
            Some(Arc::clone(&bus_a)),
            Some(sid_a),
            perms,
            None,
            None,
        );
        peer_a
            .send(BusFrame::Clipboard(ClipboardMessage::FileOffer {
                origin_device_id: "peer-n13".to_string(),
                seq: 1,
                files: vec![ClipboardFileDescriptor {
                    id: "f-n13-a".to_string(),
                    name: "originating_a.bin".to_string(),
                    size_bytes: 1024,
                    is_dir: false,
                    sha256: None,
                }],
            }))
            .await
            .unwrap();
        let _offer_ack = peer_a.recv().await.unwrap();

        let clip_req = Arc::clone(&clip);
        let transfers_req = Arc::clone(&transfers);
        let dir_req = dir.clone();
        let req_task = tokio::spawn(async move {
            request_clipboard_files_and_enqueue(
                &clip_req,
                &transfers_req,
                &dir_req,
                "peer-n13",
                vec!["f-n13-a".to_string()],
                "",
                None,
                None,
                None,
            )
            .await
        });

        let req_frame = tokio::time::timeout(Duration::from_secs(3), peer_a.recv())
            .await
            .expect("peer A must receive FileRequest")
            .unwrap();
        let req_tid = match req_frame {
            BusFrame::Clipboard(ClipboardMessage::FileRequest { transfer_id, .. }) => transfer_id,
            other => panic!("expected FileRequest on Subscription A, got {other:?}"),
        };

        // Swap `clip.subscriptions["peer-n13"]` to Subscription B while Subscription A's ACK is
        // still in flight (holding `old_sub_a` so Subscription A can deliver its in-flight ACK).
        let (_peer_b, local_b) = BusStream::pair(BusStreamKind::Clipboard, 16);
        let (_, tx_b, _rx_b) = local_b.split();
        let (shutdown_tx_b, _shutdown_rx_b) = watch::channel(false);
        let old_sub_a = {
            let mut guard = clip.subscriptions.lock().unwrap();
            guard.insert(
                "peer-n13".to_string(),
                ActiveClipboardSubscription {
                    bus_handle: Some(Arc::clone(&bus_b)),
                    bus_session_id: Some(sid_b),
                    effective_permissions: perms,
                    tx: tx_b,
                    pending_acks: Arc::new(Mutex::new(HashMap::new())),
                    recent_outbound_seqs: Arc::new(Mutex::new(VecDeque::new())),
                    pending_file_request_acks: Arc::new(Mutex::new(HashMap::new())),
                    file_request_lock: Arc::new(AsyncMutex::new(())),
                    shutdown_tx: shutdown_tx_b,
                },
            )
        };
        let (live_bus_now, live_sid_now, _) = clip
            .active_bus_binding("peer-n13")
            .expect("peer-n13 must now point to Subscription B");
        assert_eq!(live_sid_now, sid_b);
        assert!(Arc::ptr_eq(&live_bus_now, &bus_b));

        // Now deliver Subscription A's correlated ACK!
        peer_a
            .send(BusFrame::Clipboard(ClipboardMessage::Ack {
                seq: ClipboardMessage::file_request_ack_seq(req_tid),
                accepted: true,
                reason: None,
            }))
            .await
            .unwrap();

        let enqueued_a = req_task
            .await
            .unwrap()
            .expect("request_clipboard_files_and_enqueue must succeed with Subscription A's ACK");
        assert_eq!(enqueued_a.len(), 1);
        let tid_a = enqueued_a[0].transfer_id;
        assert_eq!(
            transfers.record_session_bindings(tid_a),
            Some((Some(sid_a), Some(sid_a), true)),
            "N13 violation: enqueued transfer MUST bind Subscription A's sid_a, NOT Subscription B's sid_b!"
        );
        let (bound_bus_a, bound_sid_a) = transfers
            .record_preserved_bus_handle(tid_a)
            .expect("enqueued transfer must carry prebound AuthorizedBusHandle");
        assert_eq!(bound_sid_a, sid_a);
        assert!(
            Arc::ptr_eq(&bound_bus_a, &bus_a),
            "N13 violation: enqueued transfer MUST retain Subscription A's exact AuthorizedBusHandle!"
        );
        assert!(
            !Arc::ptr_eq(&bound_bus_a, &bus_b),
            "N13 violation: enqueued transfer must NOT pick up Subscription B's AuthorizedBusHandle!"
        );
        if let Some(old) = old_sub_a {
            let _ = old.shutdown_tx.send(true);
        }

        // Part B: Real `attach_subscription_stream_with_context` replacement between Subscription A2
        // delivering its ACK and `request_clipboard_files_and_enqueue` resuming past `.await`!
        let (mut peer_a2, local_a2) = BusStream::pair(BusStreamKind::Clipboard, 16);
        clip.attach_subscription_stream_with_context(
            "peer-n13-replace".to_string(),
            "local-n13".to_string(),
            local_a2,
            Some(Arc::clone(&bus_a)),
            Some(sid_a),
            perms,
            None,
            None,
        );
        peer_a2
            .send(BusFrame::Clipboard(ClipboardMessage::FileOffer {
                origin_device_id: "peer-n13-replace".to_string(),
                seq: 1,
                files: vec![ClipboardFileDescriptor {
                    id: "f-n13-b".to_string(),
                    name: "originating_b.bin".to_string(),
                    size_bytes: 2048,
                    is_dir: false,
                    sha256: None,
                }],
            }))
            .await
            .unwrap();
        let _offer_ack_2 = peer_a2.recv().await.unwrap();

        let mut req_fut = Box::pin(request_clipboard_files_and_enqueue(
            &clip,
            &transfers,
            &dir,
            "peer-n13-replace",
            vec!["f-n13-b".to_string()],
            "",
            None,
            None,
            None,
        ));
        let req_frame_2 = tokio::select! {
            _ = &mut req_fut => panic!("request_clipboard_files_and_enqueue cannot finish before ACK"),
            frame = peer_a2.recv() => frame.expect("peer A2 must receive FileRequest"),
        };
        let req_tid_2 = match req_frame_2 {
            BusFrame::Clipboard(ClipboardMessage::FileRequest { transfer_id, .. }) => transfer_id,
            other => panic!("expected FileRequest on Subscription A2, got {other:?}"),
        };

        // Deliver Subscription A2's ACK and wait for Subscription A2's reader task to fulfill the
        // oneshot waiter while `req_fut` is suspended before its post-`.await` continuation.
        peer_a2
            .send(BusFrame::Clipboard(ClipboardMessage::Ack {
                seq: ClipboardMessage::file_request_ack_seq(req_tid_2),
                accepted: true,
                reason: None,
            }))
            .await
            .unwrap();
        let ack_deadline = Instant::now() + Duration::from_secs(3);
        while clip.pending_file_request_waiter_count("peer-n13-replace") > 0 {
            assert!(
                Instant::now() < ack_deadline,
                "timed out waiting for Subscription A2 reader to deliver ACK"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        // Now perform a REAL `attach_subscription_stream_with_context` replacement to Subscription B!
        let (_peer_b2, local_b2) = BusStream::pair(BusStreamKind::Clipboard, 16);
        clip.attach_subscription_stream_with_context(
            "peer-n13-replace".to_string(),
            "local-n13".to_string(),
            local_b2,
            Some(Arc::clone(&bus_b)),
            Some(sid_b),
            perms,
            None,
            None,
        );
        let (replaced_bus, replaced_sid, _) = clip
            .active_bus_binding("peer-n13-replace")
            .expect("replaced subscription must expose Subscription B");
        assert_eq!(replaced_sid, sid_b);
        assert!(Arc::ptr_eq(&replaced_bus, &bus_b));

        // Resume `req_fut` -> MUST enqueue with Subscription A2's atomically captured `(bus_a, sid_a)`!
        let enqueued_b = req_fut
            .await
            .expect("suspended request_clipboard_files_and_enqueue must finish with Subscription A2 binding");
        assert_eq!(enqueued_b.len(), 1);
        let (bound_bus_b, bound_sid_b) = transfers
            .record_preserved_bus_handle(enqueued_b[0].transfer_id)
            .expect("enqueued transfer must hold originating bus handle");
        assert_eq!(bound_sid_b, sid_a);
        assert!(
            Arc::ptr_eq(&bound_bus_b, &bus_a),
            "N13 violation: post-replacement resume MUST use atomically captured Subscription A handle!"
        );
        assert!(!Arc::ptr_eq(&bound_bus_b, &bus_b));

        drop(clip);
        drop(transfers);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn w9_i09_multi_file_clipboard_request_delivers_all_files_end_to_end() {
        struct TrackingAuthority {
            authorized_sessions: Mutex<Vec<Uuid>>,
        }

        #[async_trait]
        impl SessionAuthority for TrackingAuthority {
            async fn authorize(
                &self,
                request: SessionAuthRequest,
            ) -> Result<SessionAuthDecision, FoundationError> {
                self.authorized_sessions
                    .lock()
                    .unwrap()
                    .push(request.session_id);
                Ok(SessionAuthDecision {
                    allowed: true,
                    effective_permissions: request.requested_permissions,
                    reason: "ok".to_string(),
                })
            }

            async fn revoke(&self, _: &str, _: &str) -> Result<(), FoundationError> {
                Ok(())
            }

            async fn revoke_session(
                &self,
                _: Uuid,
                _: &str,
                _: &str,
            ) -> Result<(), FoundationError> {
                Ok(())
            }
        }

        let dir = temp_dir("w9-i09-multi-file-e2e");
        let host_dir = dir.join("host");
        let host_recv_root = host_dir.join("recv");
        let host_clip_dir = host_recv_root.join("clipboard");
        let ctrl_dir = dir.join("ctrl");
        let ctrl_recv_root = ctrl_dir.join("recv");
        let ctrl_out_dir = ctrl_dir.join("outbound_multi");
        fs::create_dir_all(&host_clip_dir).unwrap();
        fs::create_dir_all(&ctrl_recv_root).unwrap();
        fs::create_dir_all(&ctrl_out_dir).unwrap();

        // Prepare 3 distinct host files with deterministic binary + UTF-8 payloads.
        let mut host_files: Vec<(ClipboardFileDescriptor, PathBuf, Vec<u8>, String)> = Vec::new();
        for (idx, (name, base_len)) in [
            ("multi_alpha_0.bin", 48 * 1024usize),
            ("multi_beta_1.txt", 17 * 1024usize),
            ("multi_gamma_2.dat", 81 * 1024usize),
        ]
        .into_iter()
        .enumerate()
        {
            let mut data = Vec::with_capacity(base_len + 64);
            for i in 0u32..((base_len / 4) as u32) {
                let word = i
                    .wrapping_mul(2654435761)
                    .wrapping_add((idx as u32).wrapping_mul(97_531));
                data.extend_from_slice(&word.to_le_bytes());
            }
            data.extend_from_slice(format!("linkpulse-w9-i09-host-file-{idx}-多文件校验").as_bytes());
            let sha = sha256_hex(&data);
            let path = host_clip_dir.join(name);
            fs::write(&path, &data).unwrap();
            let desc = ClipboardFileDescriptor {
                id: format!("host-multi-{idx}"),
                name: name.to_string(),
                size_bytes: data.len() as u64,
                is_dir: false,
                sha256: Some(sha.clone()),
            };
            host_files.push((desc, path, data, sha));
        }

        // Host side: real BusinessRuntime + ClipboardModule + FileTransferModule + BusServer.
        let host_runtime =
            BusinessRuntime::new_with_reaper_interval(host_dir.clone(), Duration::from_secs(60));
        host_runtime
            .prefs
            .update_patch(&json!({ "file_receive_dir": host_recv_root.to_string_lossy() }))
            .unwrap();

        let host_device_id = "host-i09-multi".to_string();
        let server_id =
            generate_self_signed_identity(&host_device_id, &["127.0.0.1", "localhost"]).unwrap();
        let ctrl_id = Arc::new(ClientIdentity::generate_ephemeral().unwrap());
        let ctrl_spki = ctrl_id.spki_sha256().unwrap();

        let authority = Arc::new(TrackingAuthority {
            authorized_sessions: Mutex::new(Vec::new()),
        });
        let host_clipboard = host_runtime.host_clipboard_module();
        let host_transfer_mod = Arc::new(FileTransferModule::new(
            host_runtime.shared_transfer_manager(),
        ));
        let mut registry = BusinessRegistry::new();
        registry.register(Arc::clone(&host_clipboard) as Arc<dyn BusinessModule>);
        registry.register(host_transfer_mod);

        let bus_server = BusServer::new(
            BusServerConfig {
                bind_addr: "127.0.0.1:0".parse().unwrap(),
                tls: BusTlsServerConfig {
                    identity: server_id.clone(),
                    require_client_auth: true,
                },
            },
            Arc::new(registry),
        )
        .with_authority(authority.clone())
        .with_transfer_sink(host_runtime.host_inbound_transfer_sink())
        .start()
        .await
        .expect("start real host bus server");
        let bus_port = bus_server.local_addr().port();

        // Controller side: real LinkPulseEngine + LiveStreamingController + BusinessRuntime.
        let cred_store = Arc::new(MemoryCredentialStore::default());
        let mut cfg = linkpulse_core::EngineConfig::new(ctrl_dir.clone());
        cfg.role = linkpulse_core::DeviceRole::ControllerOnly;
        cfg.auth_policy = RemoteAuthPolicy::LanLocalTrust;
        cfg.enable_mdns = false;
        cfg.enable_udp_discovery = false;
        cfg.enable_lan_pair_server = false;
        cfg.rtt_probe_interval = Duration::from_secs(60);
        let engine = LinkPulseEngine::start_with_store(cfg, cred_store.clone())
            .await
            .unwrap();

        engine
            .trust_store()
            .upsert_host(TrustedHostRecord {
                device_id: host_device_id.clone(),
                name: "Host I09 Multi".to_string(),
                os: DeviceOs::Windows,
                spki_sha256: server_id.spki_sha256.clone(),
                media_spki_sha256: None,
                origin: TrustOrigin::LanOtpQr,
                last_known_addr: Some("127.0.0.1".to_string()),
                stream_http_port: Some(48189),
                stream_https_port: Some(48184),
                lan_ctrl_port: Some(bus_port),
                mac_address: None,
                account_id: None,
                trusted_at: Utc::now(),
                last_connected_at: None,
            })
            .unwrap();
        engine
            .trust_store()
            .upsert_controller_with_tools(
                TrustedControllerRecord {
                    client_device_id: host_device_id.clone(),
                    client_name: "Host I09 Multi".to_string(),
                    client_os: DeviceOs::Windows,
                    client_spki_sha256: server_id.spki_sha256.clone(),
                    engine_client_uuid: None,
                    permission: SessionPermission::control_only().to_media_permission(),
                    always_use_virtual_display: false,
                    origin: TrustOrigin::LanOtpQr,
                    account_id: None,
                    trusted_at: Utc::now(),
                    last_seen_at: None,
                },
                ToolPermission {
                    clipboard_read: true,
                    clipboard_write: true,
                    file_download: true,
                    file_upload: true,
                    ..ToolPermission::none()
                },
            )
            .unwrap();

        let ctrl_runtime =
            BusinessRuntime::new_with_reaper_interval(ctrl_dir.clone(), Duration::from_secs(60));
        ctrl_runtime
            .prefs
            .update_patch(&json!({ "file_receive_dir": ctrl_recv_root.to_string_lossy() }))
            .unwrap();
        let streaming = Arc::new(LiveStreamingController::new(
            Arc::clone(&ctrl_id),
            cred_store,
            None,
        ));
        ctrl_runtime.transfers.bind_test_runtime(
            &engine,
            &streaming,
            &engine.trust_store(),
            Arc::clone(&ctrl_runtime.assist),
            Arc::clone(&ctrl_runtime.prefs),
        );

        // Part A: Host offers ALL 3 files -> controller requests ALL 3 in ONE FileRequest ->
        // deterministic derived transfer IDs + real E2E byte & SHA-256 delivery for all 3 files!
        let (bus_handle, clip_stream, clip_sid, eff_perms) =
            connect_authorized_remote_bus_with_handles(
                &host_device_id,
                BusStreamKind::Clipboard,
                clipboard_subscription_permissions(true),
                &engine,
                &streaming,
                &engine.trust_store(),
                &ctrl_runtime.assist,
                &ctrl_runtime.prefs,
            )
            .await
            .expect("open clipboard subscription on host BusServer");
        ctrl_runtime
            .clipboard
            .attach_subscription_stream_with_context(
                host_device_id.clone(),
                "ctrl-i09-multi".to_string(),
                clip_stream,
                Some(Arc::clone(&bus_handle)),
                Some(clip_sid),
                eff_perms,
                Some(Arc::clone(&ctrl_runtime.transfers)),
                None,
            );

        host_clipboard
            .publish_local_file_offer(
                &ClipboardSessionKey::new(&ctrl_spki, clip_sid),
                host_files
                    .iter()
                    .map(|(d, p, _, _)| (d.clone(), p.to_string_lossy().to_string()))
                    .collect(),
            )
            .expect("host publish 3-file clipboard offer");

        let offer_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let pending = ctrl_runtime
                .clipboard
                .get_state(Some(&host_device_id))
                .pending_files;
            if pending.len() == 3 {
                break;
            }
            assert!(
                Instant::now() < offer_deadline,
                "timed out waiting for 3-file FileOffer over :48191 (got {})",
                pending.len()
            );
            tokio::time::sleep(Duration::from_millis(15)).await;
        }

        let requested_ids: Vec<String> = host_files.iter().map(|(d, _, _, _)| d.id.clone()).collect();
        let enqueued = request_clipboard_files_and_enqueue(
            &ctrl_runtime.clipboard,
            &ctrl_runtime.transfers,
            &ctrl_dir,
            &host_device_id,
            requested_ids,
            "",
            Some(clip_sid),
            None,
            None,
        )
        .await
        .expect("3-file request_clipboard_files_and_enqueue must succeed");
        assert_eq!(enqueued.len(), 3);

        let batch_base_tid = enqueued[0].transfer_id;
        let mut distinct_dl_ids = HashSet::new();
        for (idx, item) in enqueued.iter().enumerate() {
            assert_eq!(
                item.transfer_id,
                derive_clipboard_file_transfer_id(batch_base_tid, idx),
                "I09: download transfer_id[{idx}] MUST match deterministic derive_clipboard_file_transfer_id"
            );
            assert!(distinct_dl_ids.insert(item.transfer_id));
        }

        // Wait for ALL 3 files to finish streaming via DesktopTransferCoordinator worker!
        let dl_deadline = Instant::now() + Duration::from_secs(15);
        for (idx, (_, _, expected_bytes, expected_sha)) in host_files.iter().enumerate() {
            let tid = enqueued[idx].transfer_id;
            let completed = loop {
                let item = ctrl_runtime
                    .transfers
                    .list_queue(Some(&host_device_id))
                    .into_iter()
                    .find(|it| it.transfer_id == tid)
                    .expect("download transfer record must exist");
                match item.state {
                    TransferState::Completed => break item,
                    TransferState::Failed | TransferState::Cancelled => {
                        panic!("I09 3-file download[{idx}] failed: {:?}", item.error);
                    }
                    _ => {
                        assert!(
                            Instant::now() < dl_deadline,
                            "timed out waiting for 3-file download[{idx}] (state={:?})",
                            item.state
                        );
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                }
            };
            let on_disk = fs::read(&completed.local_path).expect("read downloaded file");
            assert_eq!(
                on_disk, *expected_bytes,
                "I09: downloaded file[{idx}] bytes must match host byte-for-byte"
            );
            assert_eq!(
                sha256_hex(&on_disk),
                *expected_sha,
                "I09: downloaded file[{idx}] SHA-256 must match"
            );
            assert_eq!(completed.sha256.as_deref(), Some(expected_sha.as_str()));
        }
        assert_eq!(
            authority.authorized_sessions.lock().unwrap().as_slice(),
            &[clip_sid],
            "I09 + N13: all 3 clipboard downloads MUST reuse the single originating clip_sid!"
        );

        // Part B: Controller-side inbound 3-file `ClipboardMessage::FileRequest` on
        // `DesktopClipboardManager` MUST derive deterministic transfer IDs via
        // `derive_clipboard_file_transfer_id` AND upload ALL 3 files end-to-end onto host disk!
        let (mut peer_up_clip, local_up_clip) = BusStream::pair(BusStreamKind::Clipboard, 16);
        ctrl_runtime
            .clipboard
            .attach_subscription_stream_with_context(
                host_device_id.clone(),
                "ctrl-i09-multi".to_string(),
                local_up_clip,
                Some(Arc::clone(&bus_handle)),
                Some(clip_sid),
                eff_perms,
                Some(Arc::clone(&ctrl_runtime.transfers)),
                None,
            );
        let mut ctrl_up_files: Vec<(ClipboardFileDescriptor, PathBuf, Vec<u8>, String)> =
            Vec::new();
        for (idx, name) in ["up_one_0.bin", "up_two_1.txt", "up_three_2.dat"]
            .into_iter()
            .enumerate()
        {
            let data = format!(
                "ctrl-to-host-multi-file-upload-idx-{idx}-payload-{}",
                "X".repeat(4096 * (idx + 1))
            )
            .into_bytes();
            let sha = sha256_hex(&data);
            let path = ctrl_out_dir.join(name);
            fs::write(&path, &data).unwrap();
            let desc = ClipboardFileDescriptor {
                id: format!("ctrl-up-{idx}"),
                name: name.to_string(),
                size_bytes: data.len() as u64,
                is_dir: false,
                sha256: Some(sha.clone()),
            };
            ctrl_up_files.push((desc, path, data, sha));
        }
        ctrl_runtime.clipboard.commit_local_file_offer_with_paths(
            &host_device_id,
            10,
            ctrl_up_files
                .iter()
                .map(|(d, p, _, _)| (d.clone(), p.to_string_lossy().to_string()))
                .collect(),
        );

        let upload_base_tid = Uuid::new_v4();
        peer_up_clip
            .send(BusFrame::Clipboard(ClipboardMessage::FileRequest {
                transfer_id: upload_base_tid,
                descriptor_ids: ctrl_up_files
                    .iter()
                    .map(|(d, _, _, _)| d.id.clone())
                    .collect(),
            }))
            .await
            .unwrap();
        let up_ack = tokio::time::timeout(Duration::from_secs(3), peer_up_clip.recv())
            .await
            .expect("must receive correlated 3-file upload Ack")
            .unwrap();
        assert!(matches!(
            up_ack,
            BusFrame::Clipboard(ClipboardMessage::Ack { seq, accepted: true, reason: None })
                if seq == ClipboardMessage::file_request_ack_seq(upload_base_tid)
        ));

        let up_deadline = Instant::now() + Duration::from_secs(15);
        for (idx, (desc, _, expected_bytes, expected_sha)) in ctrl_up_files.iter().enumerate() {
            let derived_tid = derive_clipboard_file_transfer_id(upload_base_tid, idx);
            let completed = loop {
                let item = ctrl_runtime
                    .transfers
                    .list_queue(Some(&host_device_id))
                    .into_iter()
                    .find(|it| it.transfer_id == derived_tid)
                    .unwrap_or_else(|| {
                        panic!("I09: inbound 3-file FileRequest MUST enqueue deterministic transfer_id[{idx}]={derived_tid}")
                    });
                match item.state {
                    TransferState::Completed => break item,
                    TransferState::Failed | TransferState::Cancelled => {
                        panic!("I09 3-file upload[{idx}] failed: {:?}", item.error);
                    }
                    _ => {
                        assert!(
                            Instant::now() < up_deadline,
                            "timed out waiting for 3-file upload[{idx}] (state={:?})",
                            item.state
                        );
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                }
            };
            assert_eq!(completed.sha256.as_deref(), Some(expected_sha.as_str()));
            let host_written = fs::read(host_recv_root.join("clipboard").join(&desc.name))
                .expect("host must receive uploaded multi-file item");
            assert_eq!(host_written, *expected_bytes);
            assert_eq!(sha256_hex(&host_written), *expected_sha);
        }
        assert_eq!(
            authority.authorized_sessions.lock().unwrap().as_slice(),
            &[clip_sid],
            "I09 + N13: all 3 inbound uploads MUST also reuse the exact originating clip_sid!"
        );

        drop(peer_up_clip);
        drop(bus_handle);
        engine.shutdown().await;
        drop(ctrl_runtime);
        drop(host_runtime);
        drop(bus_server);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn w9_n06_inflight_authorization_rejected_when_account_generation_changes_mid_flight() {
        use linkpulse_core::foundation::BusTlsClientConfig;

        #[derive(Debug)]
        struct DropFlagLease(Arc<AtomicBool>);
        impl RouteLease for DropFlagLease {
            fn label(&self) -> &'static str {
                "w9-n06-drop-flag-lease"
            }
        }
        impl Drop for DropFlagLease {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        struct BlockingAuthority {
            entered_tx: Mutex<Option<oneshot::Sender<()>>>,
            release_rx: Mutex<Option<oneshot::Receiver<()>>>,
        }

        #[async_trait]
        impl SessionAuthority for BlockingAuthority {
            async fn authorize(
                &self,
                request: SessionAuthRequest,
            ) -> Result<SessionAuthDecision, FoundationError> {
                if let Some(tx) = self.entered_tx.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                let rx = self.release_rx.lock().unwrap().take();
                if let Some(rx) = rx {
                    let _ = rx.await;
                }
                Ok(SessionAuthDecision {
                    allowed: true,
                    effective_permissions: request.requested_permissions,
                    reason: "ok".to_string(),
                })
            }

            async fn revoke(&self, _: &str, _: &str) -> Result<(), FoundationError> {
                Ok(())
            }

            async fn revoke_session(
                &self,
                _: Uuid,
                _: &str,
                _: &str,
            ) -> Result<(), FoundationError> {
                Ok(())
            }
        }

        async fn make_bus_handle_with_drop_flag(
            addr: SocketAddr,
            server_spki: &str,
        ) -> (Arc<AuthorizedBusHandle>, Arc<AtomicBool>) {
            let client_id = ClientIdentity::generate_ephemeral().unwrap();
            let spki = client_id.spki_sha256().unwrap();
            let client = BusClient::connect_addr(
                addr,
                &BusTlsClientConfig {
                    identity: DeviceIdentityRef {
                        device_id: "n06-unit-cli".to_string(),
                        spki_sha256: spki,
                        cert_pem: Some(client_id.cert_pem().to_string()),
                        key_pem: Some(client_id.key_pem().to_string()),
                    },
                    expected_server_spki_sha256: Some(server_spki.to_string()),
                },
            )
            .await
            .expect("connect test bus client");
            let control = client
                .open_stream(BusStreamKind::Control)
                .await
                .expect("open control");
            let dropped = Arc::new(AtomicBool::new(false));
            let prepared = PreparedRoute {
                dial_host: "127.0.0.1".to_string(),
                stream_http_port: 48189,
                stream_https_port: 48184,
                lan_ctrl_port: addr.port(),
                kind: RouteKind::Relay,
                is_remote: true,
                mtu_packet_size: 1024,
                candidate: ConnectionCandidate {
                    candidate_type: CandidateType::Relay,
                    addr: addr.to_string(),
                    priority: 10,
                },
                transport_name: "w9-n06-relay",
                lease: Box::new(DropFlagLease(Arc::clone(&dropped))),
            };
            (
                Arc::new(AuthorizedBusHandle {
                    client,
                    _control: control,
                    _prepared_route: prepared,
                }),
                dropped,
            )
        }

        // Part A: Direct `DesktopAssistManager::cache_assist_bus_handle_for_generation` rejects
        // stale generations across logout, logout+re-login as the SAME account, AND full drain,
        // dropping the RouteLease immediately and leaving 0 cached handles & 0 tracked children!
        let srv_id =
            generate_self_signed_identity("n06-gen-srv", &["127.0.0.1", "localhost"]).unwrap();
        let unit_server = BusServer::new(
            BusServerConfig {
                bind_addr: "127.0.0.1:0".parse().unwrap(),
                tls: BusTlsServerConfig {
                    identity: srv_id.clone(),
                    require_client_auth: true,
                },
            },
            Arc::new(BusinessRegistry::new()),
        )
        .start()
        .await
        .expect("start unit bus server");
        let unit_addr = unit_server.local_addr();

        let assist = DesktopAssistManager::new();
        let perms = SessionPermission::tools_only(ToolPermission {
            terminal: true,
            ..ToolPermission::none()
        });
        let exp = Utc::now() + ChronoDuration::minutes(10);

        let _ = assist.sync_account_identity(Some("acct-alice"));
        let gen_alice = assist.account_generation();

        // A1. Logout mid-flight (`Some("acct-alice") -> None`):
        let (handle_1, dropped_1) =
            make_bus_handle_with_drop_flag(unit_addr, &srv_id.spki_sha256).await;
        let _ = assist.sync_account_identity(None);
        let gen_logged_out = assist.account_generation();
        assert!(gen_logged_out > gen_alice);
        let err_1 = assist
            .cache_assist_bus_handle_for_generation(
                gen_alice,
                Some("acct-alice"),
                Uuid::new_v4(),
                Uuid::new_v4(),
                "n06-target",
                handle_1,
                perms,
                exp,
            )
            .expect_err("N06 violation: logout mid-flight MUST reject stale cache insertion!");
        assert!(err_1.contains("账号身份"));
        assert!(
            dropped_1.load(Ordering::SeqCst),
            "N06 violation: rejected in-flight bus handle MUST immediately drop RouteLease!"
        );
        assert_eq!(assist.cached_assist_bus_handle_count(), 0);
        assert_eq!(assist.tracked_child_bus_session_count(), 0);

        // A2. Re-login as SAME user (`None -> Some("acct-alice")`): stale `gen_alice` MUST STILL FAIL!
        let (handle_2, dropped_2) =
            make_bus_handle_with_drop_flag(unit_addr, &srv_id.spki_sha256).await;
        let _ = assist.sync_account_identity(Some("acct-alice"));
        let gen_relogin = assist.account_generation();
        assert!(gen_relogin > gen_logged_out);
        let _ = assist
            .cache_assist_bus_handle_for_generation(
                gen_alice,
                Some("acct-alice"),
                Uuid::new_v4(),
                Uuid::new_v4(),
                "n06-target",
                handle_2,
                perms,
                exp,
            )
            .expect_err("N06 violation: re-login as same account MUST still reject pre-logout gen!");
        assert!(dropped_2.load(Ordering::SeqCst));
        assert_eq!(assist.cached_assist_bus_handle_count(), 0);
        assert_eq!(assist.tracked_child_bus_session_count(), 0);

        // A3. Unconditional drain (`drain_all_cached_bus_handles`) increments generation too!
        let (handle_3, dropped_3) =
            make_bus_handle_with_drop_flag(unit_addr, &srv_id.spki_sha256).await;
        let _ = assist.drain_all_cached_bus_handles();
        assert!(assist.account_generation() > gen_relogin);
        let _ = assist
            .cache_assist_bus_handle_for_generation(
                gen_relogin,
                Some("acct-alice"),
                Uuid::new_v4(),
                Uuid::new_v4(),
                "n06-target",
                handle_3,
                perms,
                exp,
            )
            .expect_err("N06 violation: drain_all_cached_bus_handles MUST reject prior gen!");
        assert!(dropped_3.load(Ordering::SeqCst));
        assert_eq!(assist.cached_assist_bus_handle_count(), 0);
        assert_eq!(assist.tracked_child_bus_session_count(), 0);
        drop(unit_server);

        // Part B: End-to-end in-flight `connect_authorized_remote_bus_with_handles` race:
        // logout occurs WHILE `authorize_session` is in flight over a real `:48191` BusServer!
        let dir = temp_dir("w9-n06-inflight-e2e");
        let host_id =
            generate_self_signed_identity("n06-inflight-host", &["127.0.0.1", "localhost"])
                .unwrap();
        let (entered_tx, entered_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        let blocking_auth = Arc::new(BlockingAuthority {
            entered_tx: Mutex::new(Some(entered_tx)),
            release_rx: Mutex::new(Some(release_rx)),
        });
        let e2e_server = BusServer::new(
            BusServerConfig {
                bind_addr: "127.0.0.1:0".parse().unwrap(),
                tls: BusTlsServerConfig {
                    identity: host_id.clone(),
                    require_client_auth: true,
                },
            },
            Arc::new(BusinessRegistry::new()),
        )
        .with_authority(blocking_auth)
        .start()
        .await
        .expect("start blocking auth bus server");
        let e2e_port = e2e_server.local_addr().port();

        let cred_store = Arc::new(MemoryCredentialStore::default());
        cred_store
            .save(&PersistedState {
                server_url: "http://127.0.0.1:1".to_string(),
                access_token: Some("jwt-n06-alice".to_string()),
                user: Some(UserProfile {
                    user_id: "acct-alice".to_string(),
                    account: "alice@example.com".to_string(),
                    display_name: "Alice".to_string(),
                }),
                allow_remote: false,
                quality: QualityPreset::Balanced,
                device_id: "n06-ctrl".to_string(),
                device_name: Some("Alice PC".to_string()),
            })
            .unwrap();
        let mut cfg = linkpulse_core::EngineConfig::new(dir.clone());
        cfg.role = linkpulse_core::DeviceRole::ControllerOnly;
        cfg.auth_policy = RemoteAuthPolicy::LanLocalTrust;
        cfg.enable_mdns = false;
        cfg.enable_udp_discovery = false;
        cfg.enable_lan_pair_server = false;
        cfg.rtt_probe_interval = Duration::from_secs(60);
        let engine = Arc::new(
            LinkPulseEngine::start_with_store(cfg, cred_store.clone())
                .await
                .unwrap(),
        );
        engine
            .trust_store()
            .upsert_host(TrustedHostRecord {
                device_id: "n06-inflight-host".to_string(),
                name: "N06 Host".to_string(),
                os: DeviceOs::Windows,
                spki_sha256: host_id.spki_sha256.clone(),
                media_spki_sha256: None,
                origin: TrustOrigin::LanOtpQr,
                last_known_addr: Some("127.0.0.1".to_string()),
                stream_http_port: Some(48189),
                stream_https_port: Some(48184),
                lan_ctrl_port: Some(e2e_port),
                mac_address: None,
                account_id: Some("acct-alice".to_string()),
                trusted_at: Utc::now(),
                last_connected_at: None,
            })
            .unwrap();

        let runtime =
            BusinessRuntime::new_with_reaper_interval(dir.clone(), Duration::from_secs(60));
        let ctrl_id = Arc::new(ClientIdentity::generate_ephemeral().unwrap());
        let ctrl_spki = ctrl_id.spki_sha256().unwrap();
        let streaming = Arc::new(LiveStreamingController::new(
            Arc::clone(&ctrl_id),
            cred_store,
            None,
        ));
        runtime.bind_test_reaper_with_engine(engine.session_authority(), &engine, &streaming);

        let assist_sid = Uuid::new_v4();
        let grant = SessionGrant {
            session_id: assist_sid,
            target_device_id: "n06-inflight-host".to_string(),
            token: "lpa_n06_inflight_token".to_string(),
            expires_at: Utc::now() + ChronoDuration::minutes(10),
            candidates: vec![ConnectionCandidate {
                candidate_type: CandidateType::LanIpv4,
                addr: format!("127.0.0.1:{e2e_port}"),
                priority: 100,
            }],
            controller_spki_sha256: Some(ctrl_spki.clone()),
            allowed_permissions: perms,
            revoked: false,
        };
        // Seed local session authority with the grant so we can prove mid-flight rejection
        // actually invokes `SessionAuthority::revoke_session(assist_sid)`!
        engine.session_authority().register_grant(grant.clone());
        runtime.assist.store_redeemed_grant_for_account(
            Some("acct-alice"),
            AssistRedeemResponse {
                assist_id: Uuid::new_v4(),
                target_device_id: "n06-inflight-host".to_string(),
                target_spki_sha256: Some(host_id.spki_sha256.clone()),
                grant,
            },
        );

        let eng_bg = Arc::clone(&engine);
        let stream_bg = Arc::clone(&streaming);
        let assist_bg = Arc::clone(&runtime.assist);
        let prefs_bg = Arc::clone(&runtime.prefs);
        let connect_task = tokio::spawn(async move {
            connect_authorized_remote_bus_with_handles(
                "n06-inflight-host",
                BusStreamKind::Terminal,
                perms,
                &eng_bg,
                &stream_bg,
                &eng_bg.trust_store(),
                &assist_bg,
                &prefs_bg,
            )
            .await
        });

        // Wait until the authorization is genuinely in flight on the remote BusServer!
        tokio::time::timeout(Duration::from_secs(5), entered_rx)
            .await
            .expect("authorization must reach BusServer authorize_session")
            .unwrap();

        // Logout mid-flight!
        let gen_before_logout = runtime.assist.account_generation();
        engine.logout().await.unwrap();
        sync_account_identity_across_runtime(&runtime.reaper_shared, None).await;
        assert!(runtime.assist.account_generation() > gen_before_logout);

        // Subscribe to local SessionAuthority revocations AFTER logout cleanup so we prove
        // `connect_authorized_remote_bus_with_handles` itself revokes `assist_sid` upon rejection!
        let mut rev_rx = engine.session_authority().subscribe_revocations();

        // Allow the remote BusServer's AuthorizeResult { allowed: true } to complete.
        let _ = release_tx.send(());

        let connect_err = connect_task
            .await
            .unwrap()
            .err()
            .expect("N06 violation: mid-flight logout MUST reject completed authorization!");
        assert!(
            connect_err.contains("账号身份"),
            "unexpected mid-flight logout error: {connect_err}"
        );
        assert_eq!(runtime.assist.cached_assist_bus_handle_count(), 0);
        assert_eq!(runtime.assist.tracked_child_bus_session_count(), 0);
        assert!(!runtime.assist.has_consumed_original_assist_token(assist_sid));
        assert!(streaming
            .consumed_assist_grant_for_account(Some("acct-alice"), assist_sid, Utc::now())
            .is_none());

        // Verify `connect_authorized_remote_bus_with_handles` revoked `assist_sid` on local authority!
        let rev_ev = tokio::time::timeout(Duration::from_secs(2), rev_rx.recv())
            .await
            .expect("N06: local SessionAuthority must emit revocation for mid-flight rejected sid")
            .unwrap();
        assert_eq!(rev_ev.session_id, Some(assist_sid));
        assert!(rev_ev.reason.contains("账号身份"));

        engine.shutdown().await;
        drop(runtime);
        drop(e2e_server);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn w9_i18_rejected_or_downgraded_activation_invalidates_stale_record_across_gate_refresh() {
        use linkpulse_core::foundation::BusTlsClientConfig;
        use linkpulse_proto::{
            EngineOtpTicket, HostRuntimeStatus, LinkPulsePermission, PermissionKind,
        };

        struct ActiveSessionMockHostControl {
            clients: Mutex<Vec<PairedEngineClient>>,
            allow_remote: AtomicBool,
        }

        #[async_trait]
        impl HostControlContract for ActiveSessionMockHostControl {
            async fn status(&self) -> Result<HostRuntimeStatus, linkpulse_core::HostControlError> {
                let mut st = HostRuntimeStatus::unsupported("mock");
                let allow = self.allow_remote.load(Ordering::SeqCst);
                st.allow_remote = allow;
                st.active_sessions = if allow { 1 } else { 0 };
                Ok(st)
            }
            async fn probe(&self, _: bool) -> Result<HostRuntimeStatus, linkpulse_core::HostControlError> {
                self.status().await
            }
            async fn set_allow_remote(
                &self,
                allow: bool,
            ) -> Result<HostRuntimeStatus, linkpulse_core::HostControlError> {
                self.allow_remote.store(allow, Ordering::SeqCst);
                self.status().await
            }
            async fn issue_engine_otp(
                &self,
                _: &str,
            ) -> Result<EngineOtpTicket, linkpulse_core::HostControlError> {
                Err(linkpulse_core::HostControlError::Unsupported)
            }
            async fn submit_engine_pin(
                &self,
                _: &str,
                _: &str,
            ) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn list_clients(
                &self,
            ) -> Result<Vec<PairedEngineClient>, linkpulse_core::HostControlError> {
                Ok(self.clients.lock().unwrap().clone())
            }
            async fn update_client_permission(
                &self,
                _: &str,
                _: LinkPulsePermission,
                _: bool,
            ) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn revoke_client(&self, _: &str) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn disconnect_session(
                &self,
                _: Option<&str>,
            ) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn send_sas(&self) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn open_permission_settings(
                &self,
                _: PermissionKind,
            ) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn shutdown(&self) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
        }

        let dir = temp_dir("w9-i18-gate-refresh-invalidation");
        let ctrl_id = ClientIdentity::generate_ephemeral().unwrap();
        let ctrl_spki = ctrl_id.spki_sha256().unwrap();
        let other_spki =
            "spki-eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee".to_string();

        let hc = Arc::new(ActiveSessionMockHostControl {
            clients: Mutex::new(vec![PairedEngineClient {
                uuid: "eng-client-i18-w9".to_string(),
                name: "Verified Controller".to_string(),
                permission: LinkPulsePermission::full_control(),
                always_use_virtual_display: false,
                connected: true,
                spki_sha256: Some(ctrl_spki.clone()),
                paired_at: None,
            }]),
            allow_remote: AtomicBool::new(true),
        });

        let cred_store = Arc::new(MemoryCredentialStore::default());
        cred_store
            .save(&PersistedState {
                server_url: String::new(),
                access_token: None,
                user: None,
                allow_remote: true,
                quality: QualityPreset::Balanced,
                device_id: "local-host-i18-w9".to_string(),
                device_name: Some("Local Host I18 W9".to_string()),
            })
            .unwrap();
        let mut cfg = linkpulse_core::EngineConfig::new(dir.clone());
        cfg.role = linkpulse_core::DeviceRole::HostAndController;
        cfg.enable_lan_pair_server = true;
        cfg.lan_ctrl_port = 0;
        cfg.enable_mdns = false;
        cfg.enable_udp_discovery = false;
        cfg.rtt_probe_interval = Duration::from_secs(60);
        cfg.host_control = Arc::clone(&hc) as Arc<dyn HostControlContract>;
        let engine = LinkPulseEngine::start_with_store(cfg, cred_store)
            .await
            .expect("start host engine");
        let _ = engine.set_allow_remote(true).await;
        engine
            .trust_store()
            .upsert_controller_with_tools(
                TrustedControllerRecord {
                    client_device_id: "ctrl-verified-w9".to_string(),
                    client_name: "Verified Controller W9".to_string(),
                    client_os: DeviceOs::Windows,
                    client_spki_sha256: ctrl_spki.clone(),
                    engine_client_uuid: Some("eng-client-i18-w9".to_string()),
                    permission: LinkPulsePermission::full_control(),
                    always_use_virtual_display: false,
                    origin: TrustOrigin::LanOtpQr,
                    account_id: None,
                    trusted_at: Utc::now(),
                    last_seen_at: None,
                },
                ToolPermission {
                    terminal: true,
                    file_upload: true,
                    ..ToolPermission::none()
                },
            )
            .unwrap();

        let runtime =
            BusinessRuntime::new_with_reaper_interval(dir.clone(), Duration::from_secs(60));
        let streaming = Arc::new(LiveStreamingController::from_identity(Arc::new(
            ClientIdentity::generate_ephemeral().unwrap(),
        )));
        {
            let mut guard = runtime.reaper_shared.bindings.write().unwrap();
            *guard = Some(AssistReaperBindings {
                authority: engine.session_authority(),
                engine: Some(Arc::downgrade(&engine)),
                host_control: Some(Arc::clone(&hc) as Arc<dyn HostControlContract>),
                trust_store: Some(engine.trust_store()),
                hosted_media_sessions: None,
                streaming: Arc::downgrade(&streaming),
                app_handle: None,
            });
        }

        let assist_id = Uuid::new_v4();
        let sid = Uuid::new_v4();
        let future_exp = Utc::now() + ChronoDuration::minutes(15);
        let activate_positive = |spki: String| EngineEvent::AssistSessionActivated {
            assist_id,
            session_id: sid,
            target_device_id: "local-host-i18-w9".to_string(),
            controller_device_id: "ctrl-verified-w9".to_string(),
            controller_spki_sha256: spki,
            allowed_permissions: SessionPermission {
                view: true,
                input: true,
                tools: ToolPermission {
                    file_upload: true,
                    terminal: true,
                    ..ToolPermission::none()
                },
            },
            expires_at: future_exp,
        };

        // 1. Valid `AssistSessionActivated` (`file_upload: true`) enables `send_float`, AND
        //    `refresh_live_send_float_gate_with_handles` preserves it!
        BusinessRuntime::handle_engine_event_for_runtime(
            &runtime.reaper_shared,
            &engine,
            activate_positive(ctrl_spki.clone()),
        )
        .await;
        assert!(runtime.send_float.gate_state().file_upload_granted);
        refresh_live_send_float_gate_with_handles(
            &engine,
            hc.as_ref(),
            &engine.trust_store(),
            &runtime,
            None,
        )
        .await;
        let g1 = runtime.send_float.gate_state();
        assert!(g1.active_hosted_session && g1.file_upload_granted && g1.session_id == Some(sid));

        // 2. Downgraded `AssistSessionActivated` (`file_upload: false`) clears `send_float`, AND
        //    subsequent `refresh_live_send_float_gate_with_handles` MUST keep `send_float` disabled!
        BusinessRuntime::handle_engine_event_for_runtime(
            &runtime.reaper_shared,
            &engine,
            EngineEvent::AssistSessionActivated {
                assist_id,
                session_id: sid,
                target_device_id: "local-host-i18-w9".to_string(),
                controller_device_id: "ctrl-verified-w9".to_string(),
                controller_spki_sha256: ctrl_spki.clone(),
                allowed_permissions: SessionPermission {
                    view: true,
                    input: false,
                    tools: ToolPermission {
                        file_upload: false,
                        file_download: true,
                        ..ToolPermission::none()
                    },
                },
                expires_at: future_exp,
            },
        )
        .await;
        assert!(!runtime.send_float.gate_state().file_upload_granted);
        refresh_live_send_float_gate_with_handles(
            &engine,
            hc.as_ref(),
            &engine.trust_store(),
            &runtime,
            None,
        )
        .await;
        let g2 = runtime.send_float.gate_state();
        assert!(
            !g2.active_hosted_session && !g2.file_upload_granted,
            "I18 violation: gate refresh restored downgraded file_upload=false grant ({g2:?})!"
        );

        // 3. Re-activate valid, then unverified SPKI (client SPKI mismatch) -> MUST purge stale
        //    hosted record so even after restoring client SPKI, gate refresh CANNOT restore it!
        BusinessRuntime::handle_engine_event_for_runtime(
            &runtime.reaper_shared,
            &engine,
            activate_positive(ctrl_spki.clone()),
        )
        .await;
        assert!(runtime.send_float.gate_state().file_upload_granted);

        hc.clients.lock().unwrap()[0].spki_sha256 = Some(other_spki);
        BusinessRuntime::handle_engine_event_for_runtime(
            &runtime.reaper_shared,
            &engine,
            activate_positive(ctrl_spki.clone()),
        )
        .await;
        assert!(!runtime.send_float.gate_state().file_upload_granted);
        let retained_after_unverified = runtime.assist.active_hosted_sessions(Utc::now());
        assert_eq!(
            retained_after_unverified.len(),
            1,
            "N19: valid unexpired activation must retain lifecycle/expiry record while denying send-float!"
        );
        assert!(
            !retained_after_unverified[0].allowed_permissions.tools.file_upload,
            "I18: unverified SPKI activation MUST persist file_upload=false downgrade!"
        );
        // Restore client SPKI WITHOUT sending a fresh valid activation -> refresh MUST stay disabled!
        hc.clients.lock().unwrap()[0].spki_sha256 = Some(ctrl_spki.clone());
        refresh_live_send_float_gate_with_handles(
            &engine,
            hc.as_ref(),
            &engine.trust_store(),
            &runtime,
            None,
        )
        .await;
        let g3 = runtime.send_float.gate_state();
        assert!(
            !g3.active_hosted_session && !g3.file_upload_granted,
            "I18 violation: gate refresh restored rejected unverified-SPKI grant ({g3:?})!"
        );

        // 4. Re-activate valid, then EXPIRED `AssistSessionActivated` for same `sid` -> MUST purge
        //    stale hosted record so gate refresh CANNOT restore the previous valid record!
        BusinessRuntime::handle_engine_event_for_runtime(
            &runtime.reaper_shared,
            &engine,
            activate_positive(ctrl_spki.clone()),
        )
        .await;
        assert!(runtime.send_float.gate_state().file_upload_granted);
        BusinessRuntime::handle_engine_event_for_runtime(
            &runtime.reaper_shared,
            &engine,
            EngineEvent::AssistSessionActivated {
                assist_id,
                session_id: sid,
                target_device_id: "local-host-i18-w9".to_string(),
                controller_device_id: "ctrl-verified-w9".to_string(),
                controller_spki_sha256: ctrl_spki.clone(),
                allowed_permissions: SessionPermission {
                    view: true,
                    input: true,
                    tools: ToolPermission {
                        file_upload: true,
                        ..ToolPermission::none()
                    },
                },
                expires_at: Utc::now() - ChronoDuration::seconds(5),
            },
        )
        .await;
        assert!(!runtime.send_float.gate_state().file_upload_granted);
        assert!(runtime.assist.active_hosted_sessions(Utc::now()).is_empty());
        refresh_live_send_float_gate_with_handles(
            &engine,
            hc.as_ref(),
            &engine.trust_store(),
            &runtime,
            None,
        )
        .await;
        let g4 = runtime.send_float.gate_state();
        assert!(
            !g4.active_hosted_session && !g4.file_upload_granted,
            "I18 violation: gate refresh restored expired activation record ({g4:?})!"
        );

        // 5. Re-activate valid, then MALFORMED-SPKI `AssistSessionActivated` for same `sid` ->
        //    MUST purge stale hosted record so gate refresh CANNOT restore it!
        BusinessRuntime::handle_engine_event_for_runtime(
            &runtime.reaper_shared,
            &engine,
            activate_positive(ctrl_spki.clone()),
        )
        .await;
        assert!(runtime.send_float.gate_state().file_upload_granted);
        BusinessRuntime::handle_engine_event_for_runtime(
            &runtime.reaper_shared,
            &engine,
            activate_positive("not-a-valid-spki".to_string()),
        )
        .await;
        assert!(!runtime.send_float.gate_state().file_upload_granted);
        assert!(runtime.assist.active_hosted_sessions(Utc::now()).is_empty());
        refresh_live_send_float_gate_with_handles(
            &engine,
            hc.as_ref(),
            &engine.trust_store(),
            &runtime,
            None,
        )
        .await;
        let g5 = runtime.send_float.gate_state();
        assert!(
            !g5.active_hosted_session && !g5.file_upload_granted,
            "I18 violation: gate refresh restored grant after malformed-SPKI activation ({g5:?})!"
        );

        // 6. Re-activate valid, then live `:48191` bus intersection narrows `file_upload = false` ->
        //    downgrades hosted record so even after the narrow bus disconnects, gate refresh stays off!
        BusinessRuntime::handle_engine_event_for_runtime(
            &runtime.reaper_shared,
            &engine,
            activate_positive(ctrl_spki.clone()),
        )
        .await;
        assert!(runtime.send_float.gate_state().file_upload_granted);

        let bus_handle = engine
            .bus_handle()
            .expect("host engine must have live :48191 bus handle");
        let host_spki = engine
            .lan_pair_tls_spki()
            .expect("host engine must have TLS SPKI");
        let narrow_bus_sid = Uuid::new_v4();
        let narrow_token = "lpg_w9_i18_narrow_bus".to_string();
        engine.session_authority().register_grant(SessionGrant {
            session_id: narrow_bus_sid,
            target_device_id: "local-host-i18-w9".to_string(),
            token: narrow_token.clone(),
            expires_at: future_exp,
            candidates: vec![],
            controller_spki_sha256: Some(ctrl_spki.clone()),
            allowed_permissions: SessionPermission::tools_only(ToolPermission {
                terminal: true,
                file_upload: false,
                ..ToolPermission::none()
            }),
            revoked: false,
        });
        let bus_client = BusClient::connect_addr(
            SocketAddr::from((Ipv4Addr::LOCALHOST, bus_handle.local_addr().port())),
            &BusTlsClientConfig {
                identity: DeviceIdentityRef {
                    device_id: "ctrl-verified-w9".to_string(),
                    spki_sha256: ctrl_spki.clone(),
                    cert_pem: Some(ctrl_id.cert_pem().to_string()),
                    key_pem: Some(ctrl_id.key_pem().to_string()),
                },
                expected_server_spki_sha256: Some(host_spki),
            },
        )
        .await
        .expect("connect narrow bus client");
        let mut bus_ctrl = bus_client
            .open_stream(BusStreamKind::Control)
            .await
            .expect("open control");
        bus_client
            .hello(&mut bus_ctrl, HostCapabilities::default())
            .await
            .expect("hello");
        let auth_res = bus_client
            .authorize_session(
                &mut bus_ctrl,
                narrow_bus_sid,
                Some(narrow_token),
                SessionPermission::tools_only(ToolPermission {
                    terminal: true,
                    file_upload: false,
                    ..ToolPermission::none()
                }),
            )
            .await
            .expect("authorize narrow bus");
        assert!(matches!(
            auth_res,
            ControlMessage::AuthorizeResult { allowed: true, .. }
        ));

        BusinessRuntime::handle_engine_event_for_runtime(
            &runtime.reaper_shared,
            &engine,
            activate_positive(ctrl_spki.clone()),
        )
        .await;
        assert!(!runtime.send_float.gate_state().file_upload_granted);

        drop(bus_ctrl);
        drop(bus_client);
        let close_deadline = Instant::now() + Duration::from_secs(3);
        while !engine.active_hosted_bus_sessions().is_empty() && Instant::now() < close_deadline {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        refresh_live_send_float_gate_with_handles(
            &engine,
            hc.as_ref(),
            &engine.trust_store(),
            &runtime,
            None,
        )
        .await;
        let g6 = runtime.send_float.gate_state();
        assert!(
            !g6.active_hosted_session && !g6.file_upload_granted,
            "I18 violation: gate refresh restored bus-downgraded grant after bus disconnect ({g6:?})!"
        );

        // 7. Re-activate valid, disable `allow_remote`, send `AssistSessionActivated` -> MUST
        //    invalidate record so re-enabling `allow_remote` + gate refresh CANNOT restore it!
        BusinessRuntime::handle_engine_event_for_runtime(
            &runtime.reaper_shared,
            &engine,
            activate_positive(ctrl_spki.clone()),
        )
        .await;
        assert!(runtime.send_float.gate_state().file_upload_granted);

        let _ = engine.set_allow_remote(false).await;
        BusinessRuntime::handle_engine_event_for_runtime(
            &runtime.reaper_shared,
            &engine,
            activate_positive(ctrl_spki),
        )
        .await;
        assert!(!runtime.send_float.gate_state().active_hosted_session);
        let retained_after_disallow = runtime.assist.active_hosted_sessions(Utc::now());
        assert_eq!(
            retained_after_disallow.len(),
            1,
            "N19: allow_remote=false must retain lifecycle/expiry record while denying send-float!"
        );
        assert!(
            !retained_after_disallow[0].allowed_permissions.tools.file_upload,
            "I18: allow_remote=false MUST persist file_upload=false downgrade!"
        );

        let _ = engine.set_allow_remote(true).await;
        refresh_live_send_float_gate_with_handles(
            &engine,
            hc.as_ref(),
            &engine.trust_store(),
            &runtime,
            None,
        )
        .await;
        let g7 = runtime.send_float.gate_state();
        assert!(
            !g7.active_hosted_session && !g7.file_upload_granted,
            "I18 violation: gate refresh restored grant rejected while allow_remote=false ({g7:?})!"
        );

        engine.shutdown().await;
        drop(runtime);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn w10_n17_desktop_clipboard_inbound_file_request_ack_never_leaks_local_paths() {
        let sentinel = "secret_desktop_user_n17_private_folder";
        let dir = temp_dir("w10-n17-ack").join(sentinel);
        fs::create_dir_all(&dir).unwrap();
        let runtime = BusinessRuntime::new_with_reaper_interval(dir.clone(), Duration::from_secs(60));

        // 1. Direct sanitizer check on Windows, UNC, and POSIX path errors (including `build_validated_record` format).
        let win_err = format!(
            "待上传本地文件不存在: C:\\Users\\{sentinel}\\Documents\\secret.bin (os error 2)"
        );
        let sanitized_win = sanitize_clipboard_ack_reason(&win_err);
        assert!(!sanitized_win.contains(sentinel), "must strip sentinel: {sanitized_win}");
        assert!(!sanitized_win.contains(":\\"), "must strip drive letter: {sanitized_win}");
        assert!(!sanitized_win.contains("os error"), "must strip raw os error: {sanitized_win}");

        let posix_err = format!("读取本地文件元信息失败 (/Users/{sentinel}/notes.txt): os error 13");
        let sanitized_posix = sanitize_clipboard_ack_reason(&posix_err);
        assert!(!sanitized_posix.contains(sentinel));
        assert!(!sanitized_posix.contains("/Users/"));

        // Unlisted POSIX mount roots (`/Volumes/...`, `/mnt/...`, `/data/...`) WITHOUT "os error"
        // (matching `build_validated_record` format) MUST ALSO be stripped!
        for custom_mount in [
            format!("待上传本地文件不存在: /Volumes/{sentinel}/archive.bin"),
            format!("待上传路径不是普通文件: /mnt/{sentinel}/secret.dat"),
            format!("待上传本地文件不存在: /data/private/{sentinel}/dump.tar"),
        ] {
            let cleaned = sanitize_clipboard_ack_reason(&custom_mount);
            assert!(
                !cleaned.contains(sentinel) && !cleaned.contains('/'),
                "N17 violation: unlisted POSIX mount leaked through sanitizer: {cleaned}"
            );
        }

        // 2. Live inbound `ClipboardMessage::FileRequest` on `DesktopClipboardManager` where the
        //    offered file inside `dir` (containing `sentinel`) disappears BEFORE the peer requests it!
        let secret_file = dir.join("disappearing.txt");
        fs::write(&secret_file, b"temp payload").unwrap();
        let desc = ClipboardFileDescriptor {
            id: "n17-desc-1".to_string(),
            name: "disappearing.txt".to_string(),
            size_bytes: 12,
            is_dir: false,
            sha256: None,
        };

        let (mut peer_stream, ctrl_stream) = BusStream::pair(BusStreamKind::Clipboard, 16);
        let sid = Uuid::new_v4();
        runtime.clipboard.attach_subscription_stream_with_context(
            "host-n17".to_string(),
            "ctrl-n17".to_string(),
            ctrl_stream,
            None,
            Some(sid),
            SessionPermission::tools_only(ToolPermission {
                clipboard_read: true,
                clipboard_write: true,
                file_upload: true,
                file_download: true,
                ..ToolPermission::none()
            }),
            Some(Arc::clone(&runtime.transfers)),
            None,
        );
        runtime.clipboard.commit_local_file_offer_with_paths(
            "host-n17",
            1,
            vec![(desc.clone(), secret_file.to_string_lossy().to_string())],
        );

        // Delete the file before peer sends `FileRequest`, forcing rejection on the live wire!
        fs::remove_file(&secret_file).unwrap();
        let req_tid = Uuid::new_v4();
        peer_stream
            .send(BusFrame::Clipboard(ClipboardMessage::FileRequest {
                transfer_id: req_tid,
                descriptor_ids: vec!["n17-desc-1".to_string()],
            }))
            .await
            .unwrap();
        let ack_frame = tokio::time::timeout(Duration::from_secs(3), peer_stream.recv())
            .await
            .expect("must receive Ack")
            .unwrap();
        match ack_frame {
            BusFrame::Clipboard(ClipboardMessage::Ack {
                seq,
                accepted: false,
                reason: Some(reason),
            }) => {
                assert_eq!(seq, ClipboardMessage::file_request_ack_seq(req_tid));
                assert!(
                    !reason.contains(sentinel) && !reason.contains(":\\") && !reason.contains("os error"),
                    "N17 violation: wire ClipboardMessage::Ack leaked local path/OS error: {reason}"
                );
            }
            other => panic!("expected rejected sanitized Ack, got {other:?}"),
        }

        // Also test replacing the file with a directory (hits `build_validated_record`/type rejection)
        fs::create_dir_all(&secret_file).unwrap();
        let req_tid2 = Uuid::new_v4();
        peer_stream
            .send(BusFrame::Clipboard(ClipboardMessage::FileRequest {
                transfer_id: req_tid2,
                descriptor_ids: vec!["n17-desc-1".to_string()],
            }))
            .await
            .unwrap();
        let ack_frame2 = tokio::time::timeout(Duration::from_secs(3), peer_stream.recv())
            .await
            .expect("must receive Ack 2")
            .unwrap();
        match ack_frame2 {
            BusFrame::Clipboard(ClipboardMessage::Ack {
                seq,
                accepted: false,
                reason: Some(reason),
            }) => {
                assert_eq!(seq, ClipboardMessage::file_request_ack_seq(req_tid2));
                assert!(
                    !reason.contains(sentinel) && !reason.contains(":\\"),
                    "N17 violation: directory rejection leaked local path: {reason}"
                );
            }
            other => panic!("expected rejected sanitized Ack 2, got {other:?}"),
        }

        runtime.clipboard.close_for_bus_session(sid);
        drop(runtime);
        let _ = fs::remove_dir_all(dir.parent().unwrap_or(&dir));
    }

    #[tokio::test]
    async fn w10_n19_disconnected_activation_preserves_expiry_reaping_while_denying_send_float() {
        use linkpulse_proto::{
            EngineOtpTicket, HostRuntimeStatus, LinkPulsePermission, PermissionKind,
        };

        struct RecordingHostControl {
            clients: Mutex<Vec<PairedEngineClient>>,
            disconnects: Mutex<Vec<Option<String>>>,
        }
        #[async_trait]
        impl HostControlContract for RecordingHostControl {
            async fn status(&self) -> Result<HostRuntimeStatus, linkpulse_core::HostControlError> {
                let active = self.clients.lock().unwrap().iter().filter(|c| c.connected).count();
                Ok(HostRuntimeStatus {
                    engine_installed: true,
                    engine_running: true,
                    allow_remote: true,
                    active_sessions: active as u32,
                    ..HostRuntimeStatus::unsupported("mock")
                })
            }
            async fn probe(&self, _allow: bool) -> Result<HostRuntimeStatus, linkpulse_core::HostControlError> {
                self.status().await
            }
            async fn set_allow_remote(&self, _allow: bool) -> Result<HostRuntimeStatus, linkpulse_core::HostControlError> {
                self.status().await
            }
            async fn issue_engine_otp(&self, _: &str) -> Result<EngineOtpTicket, linkpulse_core::HostControlError> {
                Err(linkpulse_core::HostControlError::Unsupported)
            }
            async fn submit_engine_pin(&self, _: &str, _: &str) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn list_clients(&self) -> Result<Vec<PairedEngineClient>, linkpulse_core::HostControlError> {
                Ok(self.clients.lock().unwrap().clone())
            }
            async fn update_client_permission(&self, _: &str, _: LinkPulsePermission, _: bool) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn revoke_client(&self, _: &str) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn disconnect_session(&self, client_uuid: Option<&str>) -> Result<(), linkpulse_core::HostControlError> {
                self.disconnects.lock().unwrap().push(client_uuid.map(ToOwned::to_owned));
                Ok(())
            }
            async fn send_sas(&self) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn open_permission_settings(&self, _: PermissionKind) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn shutdown(&self) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
        }

        let dir = temp_dir("w10-n19-expiry");
        let ctrl_spki =
            "spki-9191919191919191919191919191919191919191919191919191919191919191".to_string();
        let hc = Arc::new(RecordingHostControl {
            clients: Mutex::new(Vec::new()), // Controller NOT connected yet when activation arrives!
            disconnects: Mutex::new(Vec::new()),
        });

        let mut cfg = linkpulse_core::EngineConfig::new(dir.clone());
        cfg.device_name_override = Some("local-host-n19".to_string());
        cfg.enable_mdns = false;
        cfg.enable_udp_discovery = false;
        cfg.enable_lan_pair_server = false;
        cfg.host_control = Arc::clone(&hc) as Arc<dyn HostControlContract>;
        let engine = LinkPulseEngine::start(cfg).await.expect("start engine");
        let _ = engine.set_allow_remote(true).await;

        let runtime = BusinessRuntime::new_with_reaper_interval(dir.clone(), Duration::from_secs(60));
        let hms: Arc<Mutex<HashMap<Uuid, crate::HostedMediaSessionRecord>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let streaming = Arc::new(LiveStreamingController::from_identity(Arc::new(
            ClientIdentity::generate_ephemeral().expect("gen client id"),
        )));
        runtime.bind_test_reaper_with_host_control_and_media_sessions(
            engine.session_authority(),
            &streaming,
            Arc::clone(&hc) as Arc<dyn HostControlContract>,
            engine.trust_store(),
            Arc::clone(&hms),
        );

        let assist_id = Uuid::new_v4();
        let sid = Uuid::new_v4();
        let exp = Utc::now() + ChronoDuration::seconds(30);
        let local_dev = engine.local_host_state().device_id;

        // 1. Valid `AssistSessionActivated` arrives BEFORE controller connects (e.g. WS replay).
        BusinessRuntime::handle_engine_event_for_runtime(
            &runtime.reaper_shared,
            &engine,
            EngineEvent::AssistSessionActivated {
                assist_id,
                session_id: sid,
                target_device_id: local_dev.clone(),
                controller_device_id: "ctrl-n19".to_string(),
                controller_spki_sha256: ctrl_spki.clone(),
                allowed_permissions: SessionPermission {
                    view: true,
                    input: true,
                    tools: ToolPermission {
                        file_upload: true,
                        ..ToolPermission::none()
                    },
                },
                expires_at: exp,
            },
        )
        .await;

        // Send-float MUST remain denied, while lifecycle/expiry record MUST remain tracked!
        assert!(!runtime.send_float.gate_state().file_upload_granted);
        let tracked = runtime.assist.active_hosted_sessions(Utc::now());
        assert_eq!(tracked.len(), 1, "N19: disconnected activation MUST preserve expiry record!");
        assert_eq!(tracked[0].session_id, sid);
        assert!(tracked[0].allowed_permissions.view);
        assert!(!tracked[0].allowed_permissions.tools.file_upload);

        // 2. Controller subsequently connects and `hosted_media_sessions` confirms media ownership.
        hc.clients.lock().unwrap().push(PairedEngineClient {
            uuid: "eng-n19-uuid".to_string(),
            name: "Ctrl N19".to_string(),
            connected: true,
            spki_sha256: Some(ctrl_spki.clone()),
            permission: LinkPulsePermission::full_control(),
            always_use_virtual_display: false,
            paired_at: None,
        });
        assert!(crate::record_hosted_media_session(
            hms.as_ref(),
            sid,
            Some("ctrl-n19"),
            Some(&ctrl_spki),
            Some("eng-n19-uuid"),
            true,
            None,
        ));

        // 3. After `sid` expires (and BEFORE the reaper runs!), a SECOND activation `sid_2`
        //    arrives and is recorded. Recording `sid_2` MUST NOT silently discard expired `sid`
        //    before `reap_expired_assist_sessions` produces its targeted media disconnect (N19)!
        let after_exp = exp + ChronoDuration::seconds(2);
        let sid_2 = Uuid::new_v4();
        let other_spki =
            "spki-9292929292929292929292929292929292929292929292929292929292929292".to_string();
        assert!(runtime
            .assist
            .record_activated_hosted_session(
                Uuid::new_v4(),
                sid_2,
                local_dev.clone(),
                "ctrl-n19-second".to_string(),
                other_spki,
                SessionPermission::view_only(),
                after_exp + ChronoDuration::minutes(5),
                after_exp,
            )
            .is_some());

        // 4. Now the expiry reaper runs at `after_exp` -> MUST STILL reap `sid` and invoke
        //    targeted `disconnect_session` while keeping `sid_2` alive!
        let reaped = reap_expired_assist_sessions(&runtime.reaper_shared, after_exp).await;
        assert_eq!(
            reaped, 1,
            "N19: intervening activation MUST NOT discard expired hosted session before reaper tears it down"
        );
        assert_eq!(
            hc.disconnects.lock().unwrap().as_slice(),
            &[Some("eng-n19-uuid".to_string())],
            "N19: expiry reaper MUST disconnect confirmed media session even after intervening activation"
        );
        let remaining = runtime.assist.active_hosted_sessions(after_exp);
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].session_id, sid_2);

        engine.shutdown().await;
        drop(runtime);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn w10_i18_refresh_only_bus_narrowing_persists_downgrade_after_bus_disconnect() {
        use linkpulse_core::foundation::BusTlsClientConfig;
        use linkpulse_proto::{
            EngineOtpTicket, HostRuntimeStatus, LinkPulsePermission, PermissionKind,
        };

        struct MockHostControl {
            clients: Mutex<Vec<PairedEngineClient>>,
        }
        #[async_trait]
        impl HostControlContract for MockHostControl {
            async fn status(&self) -> Result<HostRuntimeStatus, linkpulse_core::HostControlError> {
                let active = self.clients.lock().unwrap().iter().filter(|c| c.connected).count();
                Ok(HostRuntimeStatus {
                    engine_installed: true,
                    engine_running: true,
                    allow_remote: true,
                    active_sessions: active as u32,
                    ..HostRuntimeStatus::unsupported("mock")
                })
            }
            async fn probe(&self, _allow: bool) -> Result<HostRuntimeStatus, linkpulse_core::HostControlError> {
                self.status().await
            }
            async fn set_allow_remote(&self, _allow: bool) -> Result<HostRuntimeStatus, linkpulse_core::HostControlError> {
                self.status().await
            }
            async fn issue_engine_otp(&self, _: &str) -> Result<EngineOtpTicket, linkpulse_core::HostControlError> {
                Err(linkpulse_core::HostControlError::Unsupported)
            }
            async fn submit_engine_pin(&self, _: &str, _: &str) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn list_clients(&self) -> Result<Vec<PairedEngineClient>, linkpulse_core::HostControlError> {
                Ok(self.clients.lock().unwrap().clone())
            }
            async fn update_client_permission(&self, _: &str, _: LinkPulsePermission, _: bool) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn revoke_client(&self, _: &str) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn disconnect_session(&self, _: Option<&str>) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn send_sas(&self) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn open_permission_settings(&self, _: PermissionKind) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn shutdown(&self) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
        }

        let dir = temp_dir("w10-i18-refresh-only");
        let ctrl_id = ClientIdentity::generate_ephemeral().expect("ctrl id");
        let ctrl_spki = ctrl_id.spki_sha256().expect("ctrl spki");
        let hc = Arc::new(MockHostControl {
            clients: Mutex::new(vec![PairedEngineClient {
                uuid: "eng-refresh-i18".to_string(),
                name: "Ctrl Refresh I18".to_string(),
                connected: true,
                spki_sha256: Some(ctrl_spki.clone()),
                permission: LinkPulsePermission::full_control(),
                always_use_virtual_display: false,
                paired_at: None,
            }]),
        });

        let mut cfg = linkpulse_core::EngineConfig::new(dir.clone());
        cfg.device_name_override = Some("local-host-i18-refresh".to_string());
        cfg.enable_mdns = false;
        cfg.enable_udp_discovery = false;
        cfg.enable_lan_pair_server = true;
        cfg.lan_ctrl_port = 0;
        cfg.host_control = Arc::clone(&hc) as Arc<dyn HostControlContract>;
        let engine = LinkPulseEngine::start(cfg).await.expect("start engine");
        let _ = engine.set_allow_remote(true).await;

        engine
            .trust_store()
            .upsert_controller_with_tools(
                TrustedControllerRecord {
                    client_device_id: "ctrl-refresh-i18".to_string(),
                    client_name: "Ctrl Refresh I18".to_string(),
                    client_os: DeviceOs::Windows,
                    client_spki_sha256: ctrl_spki.clone(),
                    engine_client_uuid: Some("eng-refresh-i18".to_string()),
                    account_id: None,
                    origin: TrustOrigin::LanOtpQr,
                    permission: LinkPulsePermission::full_control(),
                    always_use_virtual_display: false,
                    trusted_at: Utc::now(),
                    last_seen_at: None,
                },
                ToolPermission {
                    file_upload: true,
                    terminal: true,
                    ..ToolPermission::none()
                },
            )
            .expect("seed controller");

        let runtime = BusinessRuntime::new_with_reaper_interval(dir.clone(), Duration::from_secs(60));
        let hms: Arc<Mutex<HashMap<Uuid, crate::HostedMediaSessionRecord>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let streaming = Arc::new(LiveStreamingController::from_identity(Arc::new(ctrl_id.clone())));
        runtime.bind_test_reaper_with_host_control_and_media_sessions(
            engine.session_authority(),
            &streaming,
            Arc::clone(&hc) as Arc<dyn HostControlContract>,
            engine.trust_store(),
            Arc::clone(&hms),
        );

        let local_dev = engine.local_host_state().device_id;
        let sid = Uuid::new_v4();
        let future_exp = Utc::now() + ChronoDuration::minutes(10);

        // 1. Valid positive `AssistSessionActivated` enables `send_float`.
        BusinessRuntime::handle_engine_event_for_runtime(
            &runtime.reaper_shared,
            &engine,
            EngineEvent::AssistSessionActivated {
                assist_id: Uuid::new_v4(),
                session_id: sid,
                target_device_id: local_dev.clone(),
                controller_device_id: "ctrl-refresh-i18".to_string(),
                controller_spki_sha256: ctrl_spki.clone(),
                allowed_permissions: SessionPermission {
                    view: true,
                    input: true,
                    tools: ToolPermission {
                        file_upload: true,
                        ..ToolPermission::none()
                    },
                },
                expires_at: future_exp,
            },
        )
        .await;
        assert!(runtime.send_float.gate_state().file_upload_granted);

        // 2. Narrower `:48191` bus (`file_upload: false`) connects AFTER activation; NO second
        //    `AssistSessionActivated` arrives — ONLY `refresh_live_send_float_gate_with_handles` observes it!
        let bus_handle = engine.bus_handle().expect("bus handle");
        let host_spki = engine.lan_pair_tls_spki().expect("host spki");
        let narrow_sid = Uuid::new_v4();
        let narrow_tok = "lpg_w10_i18_refresh_only".to_string();
        engine.session_authority().register_grant(SessionGrant {
            session_id: narrow_sid,
            target_device_id: local_dev,
            token: narrow_tok.clone(),
            expires_at: future_exp,
            candidates: vec![],
            controller_spki_sha256: Some(ctrl_spki.clone()),
            allowed_permissions: SessionPermission::tools_only(ToolPermission {
                terminal: true,
                file_upload: false,
                ..ToolPermission::none()
            }),
            revoked: false,
        });
        let bus_client = BusClient::connect_addr(
            SocketAddr::from((Ipv4Addr::LOCALHOST, bus_handle.local_addr().port())),
            &BusTlsClientConfig {
                identity: DeviceIdentityRef {
                    device_id: "ctrl-refresh-i18".to_string(),
                    spki_sha256: ctrl_spki,
                    cert_pem: Some(ctrl_id.cert_pem().to_string()),
                    key_pem: Some(ctrl_id.key_pem().to_string()),
                },
                expected_server_spki_sha256: Some(host_spki),
            },
        )
        .await
        .expect("connect narrow bus");
        let mut bus_ctrl = bus_client.open_stream(BusStreamKind::Control).await.unwrap();
        bus_client.hello(&mut bus_ctrl, HostCapabilities::default()).await.unwrap();
        let auth = bus_client
            .authorize_session(
                &mut bus_ctrl,
                narrow_sid,
                Some(narrow_tok),
                SessionPermission::tools_only(ToolPermission {
                    terminal: true,
                    file_upload: false,
                    ..ToolPermission::none()
                }),
            )
            .await
            .unwrap();
        assert!(matches!(auth, ControlMessage::AuthorizeResult { allowed: true, .. }));

        // Refresh observes narrower bus -> MUST disable send-float AND persist `file_upload=false`!
        refresh_live_send_float_gate_with_handles(
            &engine,
            hc.as_ref(),
            &engine.trust_store(),
            &runtime,
            None,
        )
        .await;
        assert!(!runtime.send_float.gate_state().file_upload_granted);

        // 3. Disconnect narrower bus and call refresh again -> MUST NOT restore previous upload grant!
        drop(bus_ctrl);
        drop(bus_client);
        let deadline = Instant::now() + Duration::from_secs(3);
        while !engine.active_hosted_bus_sessions().is_empty() && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        refresh_live_send_float_gate_with_handles(
            &engine,
            hc.as_ref(),
            &engine.trust_store(),
            &runtime,
            None,
        )
        .await;
        let final_gate = runtime.send_float.gate_state();
        assert!(
            !final_gate.file_upload_granted && !final_gate.active_hosted_session,
            "I18 violation: disconnecting refresh-observed narrow bus restored upload grant ({final_gate:?})!"
        );

        engine.shutdown().await;
        drop(runtime);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn w10_c13_business_runtime_lagged_broadcast_recovers_missed_revocation() {
        let dir = temp_dir("w10-c13-biz-lag");
        let mut cfg = linkpulse_core::EngineConfig::new(dir.clone());
        cfg.enable_mdns = false;
        cfg.enable_udp_discovery = false;
        cfg.enable_lan_pair_server = false;
        let engine = LinkPulseEngine::start(cfg).await.expect("start engine");
        let _ = engine.set_allow_remote(true).await;

        let runtime = BusinessRuntime::new_with_reaper_interval(dir.clone(), Duration::from_secs(60));
        let hms: Arc<Mutex<HashMap<Uuid, crate::HostedMediaSessionRecord>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let streaming = Arc::new(LiveStreamingController::from_identity(Arc::new(
            ClientIdentity::generate_ephemeral().expect("gen id"),
        )));
        runtime.bind_test_reaper_with_host_control_and_media_sessions(
            engine.session_authority(),
            &streaming,
            engine.host_control(),
            engine.trust_store(),
            Arc::clone(&hms),
        );

        let sid = Uuid::new_v4();
        let sid_independent_transfer = Uuid::new_v4();
        let sid_pending_stream = Uuid::new_v4();
        let assist_id = Uuid::new_v4();
        let local_dev = engine.local_host_state().device_id;
        let spki = "spki-c13c13c13c13c13c13c13c13c13c13c13c13c13c13c13c13c13c13c13c13c13c";
        runtime.assist.record_activated_hosted_session(
            assist_id,
            sid,
            local_dev.clone(),
            "ctrl-c13-lag".to_string(),
            spki.to_string(),
            SessionPermission::view_only(),
            Utc::now() + ChronoDuration::minutes(10),
            Utc::now(),
        );
        assert_eq!(runtime.assist.active_hosted_sessions(Utc::now()).len(), 1);

        // Also register an in-flight PENDING streaming attempt bound to `sid_pending_stream`
        // (before active_descriptor is installed!) to verify C13 journal-wraparound recovery
        // cancels pending streaming attempts too!
        streaming.register_test_pending_attempt_with_session(
            "remote-peer-c13-pending-stream",
            Some(sid_pending_stream),
            None,
        );
        assert!(!streaming.is_test_pending_attempt_cancelled());

        // Also enqueue an independent transfer bound ONLY to `sid_independent_transfer` (no hosted
        // assist entry!) so we verify journal wraparound (>4,096 entries) STILL cancels it!
        let sample_file = dir.join("c13_wrap_transfer.bin");
        fs::write(&sample_file, b"wraparound transfer payload").unwrap();
        let queued = runtime
            .transfers
            .enqueue_for_peer_with_session(
                "remote-peer-c13-wrap".to_string(),
                Some(sid_independent_transfer),
                TransferRequest {
                    transfer_id: Uuid::new_v4(),
                    direction: TransferDirection::Upload,
                    source_kind: TransferSourceKind::FileManager,
                    local_path: sample_file.to_string_lossy().to_string(),
                    remote_dir: "uploads".to_string(),
                    conflict_policy: ConflictPolicy::Rename,
                },
                None,
                None,
                None,
            )
            .await
            .expect("enqueue independent transfer");

        let before_seq = engine.latest_revoked_session_seq();
        let mut lagged_rx = engine.subscribe();

        // Emit ALL 3 target revocations followed by 4,200 extra revocations (>4,096 journal cap!)
        // so BOTH the broadcast channel lags AND the bounded journal wraps around!
        engine.record_and_broadcast_session_grant_revoked(
            sid,
            local_dev.clone(),
            Some(assist_id),
            Some("lagged revocation".to_string()),
        );
        engine.record_and_broadcast_session_grant_revoked(
            sid_independent_transfer,
            local_dev.clone(),
            None,
            Some("wraparound transfer revocation".to_string()),
        );
        engine.record_and_broadcast_session_grant_revoked(
            sid_pending_stream,
            local_dev.clone(),
            None,
            Some("wraparound pending stream revocation".to_string()),
        );
        for _ in 0..4200 {
            engine.record_and_broadcast_session_grant_revoked(
                Uuid::new_v4(),
                local_dev.clone(),
                None,
                None,
            );
        }
        assert!(matches!(
            lagged_rx.recv().await,
            Err(tokio::sync::broadcast::error::RecvError::Lagged(_))
        ));

        let after_seq = BusinessRuntime::recover_lagged_revocations_for_runtime(
            before_seq,
            &runtime.reaper_shared,
            &engine,
        )
        .await;
        assert!(after_seq > before_seq);
        assert!(
            runtime.assist.active_hosted_sessions(Utc::now()).is_empty(),
            "C13: lagged BusinessRuntime consumer MUST recover missed revocation even after >4096 journal wraparound!"
        );
        assert!(
            streaming.is_test_pending_attempt_cancelled(),
            "C13: journal-wraparound fallback sweep MUST cancel in-flight pending streaming attempts!"
        );
        let transfer_after = runtime
            .transfers
            .list_queue(Some("remote-peer-c13-wrap"))
            .into_iter()
            .find(|t| t.transfer_id == queued.transfer_id)
            .expect("transfer record exists");
        assert_eq!(
            transfer_after.state,
            TransferState::Cancelled,
            "C13: journal-wraparound fallback sweep MUST cancel independent transfers bound to revoked sessions!"
        );

        engine.shutdown().await;
        drop(runtime);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn w12_n19_same_session_expired_activation_triggers_confirmed_media_teardown_and_denies_upload() {
        use linkpulse_proto::{
            EngineOtpTicket, HostRuntimeStatus, LinkPulsePermission, PermissionKind,
        };

        struct RecordingHostControl {
            clients: Mutex<Vec<PairedEngineClient>>,
            disconnects: Mutex<Vec<Option<String>>>,
        }
        #[async_trait]
        impl HostControlContract for RecordingHostControl {
            async fn status(&self) -> Result<HostRuntimeStatus, linkpulse_core::HostControlError> {
                let active = self.clients.lock().unwrap().iter().filter(|c| c.connected).count();
                Ok(HostRuntimeStatus {
                    engine_installed: true,
                    engine_running: true,
                    allow_remote: true,
                    active_sessions: active as u32,
                    ..HostRuntimeStatus::unsupported("mock")
                })
            }
            async fn probe(&self, _: bool) -> Result<HostRuntimeStatus, linkpulse_core::HostControlError> {
                self.status().await
            }
            async fn set_allow_remote(&self, _: bool) -> Result<HostRuntimeStatus, linkpulse_core::HostControlError> {
                self.status().await
            }
            async fn issue_engine_otp(&self, _: &str) -> Result<EngineOtpTicket, linkpulse_core::HostControlError> {
                Err(linkpulse_core::HostControlError::Unsupported)
            }
            async fn submit_engine_pin(&self, _: &str, _: &str) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn list_clients(&self) -> Result<Vec<PairedEngineClient>, linkpulse_core::HostControlError> {
                Ok(self.clients.lock().unwrap().clone())
            }
            async fn update_client_permission(&self, _: &str, _: LinkPulsePermission, _: bool) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn revoke_client(&self, _: &str) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn disconnect_session(&self, client_uuid: Option<&str>) -> Result<(), linkpulse_core::HostControlError> {
                self.disconnects.lock().unwrap().push(client_uuid.map(ToOwned::to_owned));
                Ok(())
            }
            async fn send_sas(&self) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn open_permission_settings(&self, _: PermissionKind) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn shutdown(&self) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
        }

        let dir = temp_dir("w12-n19-same-session-exp");
        let ctrl_spki =
            "spki-1919191919191919191919191919191919191919191919191919191919191919".to_string();
        let hc = Arc::new(RecordingHostControl {
            clients: Mutex::new(vec![PairedEngineClient {
                uuid: "eng-n19-same-uuid".to_string(),
                name: "Ctrl N19 Same".to_string(),
                connected: true,
                spki_sha256: Some(ctrl_spki.clone()),
                permission: LinkPulsePermission::full_control(),
                always_use_virtual_display: false,
                paired_at: None,
            }]),
            disconnects: Mutex::new(Vec::new()),
        });

        let mut cfg = linkpulse_core::EngineConfig::new(dir.clone());
        cfg.enable_mdns = false;
        cfg.enable_udp_discovery = false;
        cfg.enable_lan_pair_server = false;
        cfg.host_control = Arc::clone(&hc) as Arc<dyn HostControlContract>;
        let engine = LinkPulseEngine::start(cfg).await.expect("start engine");
        let _ = engine.set_allow_remote(true).await;

        let runtime = BusinessRuntime::new_with_reaper_interval(dir.clone(), Duration::from_secs(60));
        let hms: Arc<Mutex<HashMap<Uuid, crate::HostedMediaSessionRecord>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let streaming = Arc::new(LiveStreamingController::from_identity(Arc::new(
            ClientIdentity::generate_ephemeral().expect("gen client id"),
        )));
        runtime.bind_test_reaper_with_host_control_and_media_sessions(
            engine.session_authority(),
            &streaming,
            Arc::clone(&hc) as Arc<dyn HostControlContract>,
            engine.trust_store(),
            Arc::clone(&hms),
        );

        let local_dev = engine.local_host_state().device_id;
        let assist_id = Uuid::new_v4();
        let sid = Uuid::new_v4();

        // 1. Confirmed hosted media session is active (replayed without local ticket), with valid
        //    activation initially enabling send-float.
        assert!(crate::record_hosted_media_session(
            hms.as_ref(),
            sid,
            Some("ctrl-n19-same"),
            Some(&ctrl_spki),
            Some("eng-n19-same-uuid"),
            true,
            None,
        ));
        BusinessRuntime::handle_engine_event_for_runtime(
            &runtime.reaper_shared,
            &engine,
            EngineEvent::AssistSessionActivated {
                assist_id,
                session_id: sid,
                target_device_id: local_dev.clone(),
                controller_device_id: "ctrl-n19-same".to_string(),
                controller_spki_sha256: ctrl_spki.clone(),
                allowed_permissions: SessionPermission {
                    view: true,
                    input: true,
                    tools: ToolPermission {
                        file_upload: true,
                        ..ToolPermission::none()
                    },
                },
                expires_at: Utc::now() + ChronoDuration::minutes(5),
            },
        )
        .await;
        assert!(runtime.send_float.gate_state().file_upload_granted);

        // 2. Same-session EXPIRED `AssistSessionActivated` arrives -> MUST immediately deny upload
        //    AND run targeted teardown disconnecting the confirmed media session (N19)!
        BusinessRuntime::handle_engine_event_for_runtime(
            &runtime.reaper_shared,
            &engine,
            EngineEvent::AssistSessionActivated {
                assist_id,
                session_id: sid,
                target_device_id: local_dev,
                controller_device_id: "ctrl-n19-same".to_string(),
                controller_spki_sha256: ctrl_spki,
                allowed_permissions: SessionPermission {
                    view: true,
                    input: true,
                    tools: ToolPermission {
                        file_upload: true,
                        ..ToolPermission::none()
                    },
                },
                expires_at: Utc::now() - ChronoDuration::seconds(3),
            },
        )
        .await;

        assert!(!runtime.send_float.gate_state().file_upload_granted);
        assert!(runtime.assist.active_hosted_sessions(Utc::now()).is_empty());
        assert_eq!(
            hc.disconnects.lock().unwrap().as_slice(),
            &[Some("eng-n19-same-uuid".to_string())],
            "N19: same-session expired activation MUST tear down confirmed hosted media instead of silently erasing record!"
        );

        refresh_live_send_float_gate_with_handles(
            &engine,
            hc.as_ref(),
            &engine.trust_store(),
            &runtime,
            None,
        )
        .await;
        assert!(!runtime.send_float.gate_state().file_upload_granted);

        engine.shutdown().await;
        drop(runtime);
        let _ = fs::remove_dir_all(&dir);
    }
}
