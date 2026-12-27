//! Desktop Tauri IPC commands for P2–P4 ordinary-user host tools.
//!
//! Command names and parameter shapes are frozen to match `apps/desktop/src/lib/tauriBridge.ts`,
//! and `BusinessRuntime::{new, transfer_wiring}` signatures remain unchanged for `lib.rs`.
//!
//! Security & honesty boundaries:
//! - Ordinary-user privilege only (no elevation, never piggybacks on Apollo `server_cmd`).
//! - Never fabricates connected remote state when no authorized `:48191` bus / peer exists.
//! - Port forwarding enforces loopback bind (`127.0.0.1` / `::1`) and a default loopback target whitelist.
//! - Unified `TransferSink` serves all four ingress paths (`FileManager`, `WindowDrop`, `HostSendFloat`,
//!   `ClipboardFile`) with `file_drop_enabled = true` so `LiveStreamingController` activates native GPU drops.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::future::Future;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use argon2::password_hash::rand_core::{OsRng, RngCore};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use linkpulse_core::foundation::tls::{
    constant_time_eq, normalize_spki_sha256, verify_spki_sha256_constant_time,
};
use linkpulse_core::foundation::{
    BusClient, BusStream, DeviceIdentityRef, FoundationError, SessionAuthority, TransferSink,
};
use linkpulse_proto::{
    AssistCodeMode, AssistCodeTicket, AssistDeviceIdentity, AssistRedeemRequest,
    AssistRedeemResponse, BusFrame, BusStreamKind, ClipboardFileDescriptor, ClipboardMessage,
    ConflictPolicy, ControlMessage, DeviceOs, DeviceRemarkRequest, ForwardMessage,
    HostCapabilities, PartnerFavorite, PortForwardRule, RemoteDirEntry, SessionGrant,
    SessionPermission, TerminalMessage, ToolPermission, TransferDirection, TransferItem,
    TransferMessage, TransferRequest, TransferSourceKind, TransferState,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tauri::{AppHandle, Emitter, State};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::sync::{mpsc, watch};
use uuid::Uuid;

use crate::prefs::{write_json_atomic, ClientLockStore, DesktopPrefsStore};
use crate::send_float::{
    build_send_float_transfer_requests, emit_transfer_event, expand_receive_dir_root,
    resolve_safe_receive_dir, validate_safe_file_name, validate_safe_relative_subpath,
    SendFloatController,
};
use crate::DesktopState;

const PORT_FORWARDS_FILENAME: &str = "port_forwards.json";
const FAVORITES_FILENAME: &str = "partner_favorites.json";
const REMARKS_FILENAME: &str = "device_remarks.json";

const MAX_TERMINAL_SESSIONS: usize = 8;
const MIN_TERMINAL_COLS: u16 = 20;
const MAX_TERMINAL_COLS: u16 = 500;
const MIN_TERMINAL_ROWS: u16 = 5;
const MAX_TERMINAL_ROWS: u16 = 200;
const MAX_TERMINAL_INPUT_BYTES: usize = 256 * 1024;
const MAX_CLIPBOARD_TEXT_BYTES: usize = 1024 * 1024;
const MAX_CLIPBOARD_PENDING_FILES: usize = 256;
const MAX_TRANSFER_QUEUE_ITEMS: usize = 512;
const MAX_REMARK_CHARS: usize = 120;
const MIN_ASSIST_DURATION_SECS: u64 = 60;
const MAX_ASSIST_DURATION_SECS: u64 = 7200;
const MAX_ASSIST_FAILED_ATTEMPTS: u32 = 5;
const ASSIST_LOCKOUT_SECS: u64 = 60;
const ASSIST_TEMP_CODE_LEN: usize = 6;
const ASSIST_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

const TERMINAL_OUTPUT_EVENT: &str = "linkpulse://terminal-output";
const TERMINAL_EXITED_EVENT: &str = "linkpulse://terminal-exited";

// ---------------------------------------------------------------------------
// Zero-extra-dependency RFC 4648 Base64 & FIPS 180-4 SHA-256 helpers
// ---------------------------------------------------------------------------

const B64_ENCODE_TABLE: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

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
// Subsystem A: Unified TransferSink Coordinator (4 Ingress Sources)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct QueuedTransferRecord {
    target_device_id: Option<String>,
    item: TransferItem,
}

/// Unified desktop transfer queue coordinator implementing [`TransferSink`].
///
/// Receives tasks from all four ingress paths (`FileManager`, `WindowDrop`,
/// `HostSendFloat`, `ClipboardFile`) into one auditable queue with safe receive path checks.
pub(crate) struct DesktopTransferCoordinator {
    data_dir: PathBuf,
    prefs: Arc<DesktopPrefsStore>,
    records: RwLock<Vec<QueuedTransferRecord>>,
}

impl DesktopTransferCoordinator {
    pub(crate) fn new(data_dir: PathBuf, prefs: Arc<DesktopPrefsStore>) -> Self {
        Self {
            data_dir,
            prefs,
            records: RwLock::new(Vec::new()),
        }
    }

    pub(crate) fn resolve_receive_root(&self) -> Result<PathBuf, String> {
        let raw = self.prefs.get().file_receive_dir;
        let root = expand_receive_dir_root(&raw, &self.data_dir)?;
        resolve_safe_receive_dir(&root, None)
    }

    fn build_item(&self, req: TransferRequest) -> Result<TransferItem, FoundationError> {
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

        let clean_remote_dir = validate_safe_relative_subpath(&req.remote_dir)
            .map_err(FoundationError::InvalidInput)?;

        match req.direction {
            TransferDirection::Upload => {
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
                let remote_path = if clean_remote_dir.as_os_str().is_empty() {
                    file_name.clone()
                } else {
                    format!(
                        "{}/{}",
                        clean_remote_dir.to_string_lossy().replace('\\', "/"),
                        file_name
                    )
                };
                Ok(TransferItem {
                    transfer_id: req.transfer_id,
                    direction: req.direction,
                    source_kind: req.source_kind,
                    file_name,
                    local_path: local_trimmed.to_string(),
                    remote_path,
                    total_bytes: meta.len(),
                    transferred_bytes: 0,
                    sha256: None,
                    state: TransferState::Pending,
                    conflict_policy: req.conflict_policy,
                    error: None,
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

                // Strictly confine download destinations inside the configured safe receive root.
                let receive_root = self
                    .resolve_receive_root()
                    .map_err(FoundationError::InvalidInput)?;
                let resolved_local = if path.is_absolute() {
                    if path
                        .components()
                        .any(|c| matches!(c, std::path::Component::ParentDir))
                    {
                        return Err(FoundationError::InvalidInput(
                            "拒绝路径穿越：下载目标路径包含「..」".to_string(),
                        ));
                    }
                    let parent = path.parent().ok_or_else(|| {
                        FoundationError::InvalidInput("下载目标父目录无效".to_string())
                    })?;
                    let safe_parent = resolve_safe_receive_dir(parent, None)
                        .map_err(FoundationError::InvalidInput)?;
                    if !safe_parent.starts_with(&receive_root) {
                        return Err(FoundationError::InvalidInput(format!(
                            "拒绝路径穿越：下载目标路径越出安全接收目录（{}）",
                            receive_root.display()
                        )));
                    }
                    safe_parent.join(&file_name)
                } else {
                    resolve_safe_receive_dir(&receive_root, Some(local_trimmed))
                        .map_err(FoundationError::InvalidInput)?
                };

                let remote_path = if clean_remote_dir.as_os_str().is_empty() {
                    file_name.clone()
                } else {
                    format!(
                        "{}/{}",
                        clean_remote_dir.to_string_lossy().replace('\\', "/"),
                        file_name
                    )
                };
                Ok(TransferItem {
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
                })
            }
        }
    }

    pub(crate) fn enqueue_with_target(
        &self,
        target_device_id: Option<String>,
        req: TransferRequest,
    ) -> Result<TransferItem, FoundationError> {
        let item = self.build_item(req)?;
        let mut guard = self.records.write().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= MAX_TRANSFER_QUEUE_ITEMS {
            if let Some(pos) = guard.iter().position(|rec| {
                matches!(
                    rec.item.state,
                    TransferState::Completed | TransferState::Cancelled | TransferState::Failed
                )
            }) {
                guard.remove(pos);
            } else {
                return Err(FoundationError::InvalidInput(
                    "文件传输队列已达上限，请先清理或取消已有任务".to_string(),
                ));
            }
        }
        guard.push(QueuedTransferRecord {
            target_device_id,
            item: item.clone(),
        });
        Ok(item)
    }

    pub(crate) fn list_queue(&self, target_device_id: Option<&str>) -> Vec<TransferItem> {
        let filter = target_device_id.map(str::trim).filter(|s| !s.is_empty());
        let guard = self.records.read().unwrap_or_else(|e| e.into_inner());
        guard
            .iter()
            .filter(|rec| match filter {
                Some(want) => rec.target_device_id.as_deref() == Some(want),
                None => true,
            })
            .map(|rec| rec.item.clone())
            .collect()
    }

    pub(crate) fn set_target_for_transfer(&self, transfer_id: Uuid, target_device_id: String) {
        let mut guard = self.records.write().unwrap_or_else(|e| e.into_inner());
        if let Some(rec) = guard
            .iter_mut()
            .find(|rec| rec.item.transfer_id == transfer_id)
        {
            rec.target_device_id = Some(target_device_id);
        }
    }

    pub(crate) fn pause(&self, transfer_id: Uuid) -> Result<TransferItem, String> {
        let mut guard = self.records.write().unwrap_or_else(|e| e.into_inner());
        let rec = guard
            .iter_mut()
            .find(|r| r.item.transfer_id == transfer_id)
            .ok_or_else(|| format!("未找到传输任务 {transfer_id}"))?;
        match rec.item.state {
            TransferState::Pending | TransferState::Active => {
                rec.item.state = TransferState::Paused;
                Ok(rec.item.clone())
            }
            TransferState::Paused => Ok(rec.item.clone()),
            other => Err(format!("当前任务状态（{other:?}）无法暂停")),
        }
    }

    pub(crate) fn resume(&self, transfer_id: Uuid) -> Result<TransferItem, String> {
        let mut guard = self.records.write().unwrap_or_else(|e| e.into_inner());
        let rec = guard
            .iter_mut()
            .find(|r| r.item.transfer_id == transfer_id)
            .ok_or_else(|| format!("未找到传输任务 {transfer_id}"))?;
        match rec.item.state {
            TransferState::Paused => {
                rec.item.state = TransferState::Pending;
                Ok(rec.item.clone())
            }
            TransferState::Pending | TransferState::Active => Ok(rec.item.clone()),
            other => Err(format!("当前任务状态（{other:?}）无法恢复")),
        }
    }

    pub(crate) fn cancel(&self, transfer_id: Uuid, reason: Option<String>) -> Result<TransferItem, String> {
        let mut guard = self.records.write().unwrap_or_else(|e| e.into_inner());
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
        // Clean up any `.part` temp file if present on disk.
        let part_path = PathBuf::from(format!("{}.part", rec.item.local_path));
        if part_path.exists() {
            let _ = fs::remove_file(part_path);
        }
        Ok(rec.item.clone())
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
            // Skip symlinks pointing outside `canonical_root`.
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

impl TransferSink for DesktopTransferCoordinator {
    fn enqueue<'life0, 'async_trait>(
        &'life0 self,
        req: TransferRequest,
    ) -> Pin<Box<dyn Future<Output = Result<TransferItem, FoundationError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move { self.enqueue_with_target(None, req) })
    }
}

// ---------------------------------------------------------------------------
// Subsystem B: Remote / Local Ordinary-User Terminal Session Manager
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

enum TerminalBackendHandle {
    RemoteBus {
        tx: mpsc::Sender<BusFrame>,
        shutdown_tx: watch::Sender<bool>,
    },
    LocalProcess {
        stdin_tx: mpsc::Sender<Vec<u8>>,
        shutdown_tx: watch::Sender<bool>,
        size: Mutex<(u16, u16)>,
    },
}

struct ActiveTerminalSession {
    terminal_id: Uuid,
    backend: TerminalBackendHandle,
}

pub(crate) struct DesktopTerminalManager {
    sessions: Mutex<HashMap<Uuid, ActiveTerminalSession>>,
}

impl DesktopTerminalManager {
    pub(crate) fn new() -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
        }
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

    pub(crate) async fn write_base64(&self, terminal_id: Uuid, data_b64: String) -> Result<(), String> {
        let decoded = base64_decode(&data_b64)?;
        if decoded.len() > MAX_TERMINAL_INPUT_BYTES {
            return Err(format!(
                "单次终端输入超过大小上限（最大 {} KiB）",
                MAX_TERMINAL_INPUT_BYTES / 1024
            ));
        }
        let target = {
            let guard = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            let sess = guard
                .get(&terminal_id)
                .ok_or_else(|| format!("终端会话 {terminal_id} 不存在或已关闭"))?;
            match &sess.backend {
                TerminalBackendHandle::RemoteBus { tx, .. } => Ok(tx.clone()),
                TerminalBackendHandle::LocalProcess { stdin_tx, .. } => Err(stdin_tx.clone()),
            }
        };

        match target {
            Ok(bus_tx) => bus_tx
                .send(BusFrame::Terminal(TerminalMessage::Input {
                    terminal_id,
                    data_b64,
                }))
                .await
                .map_err(|_| "远端终端总线流已关闭，无法写入数据".to_string()),
            Err(stdin_tx) => stdin_tx
                .send(decoded)
                .await
                .map_err(|_| "本地终端进程已退出，无法写入数据".to_string()),
        }
    }

    pub(crate) async fn resize(&self, terminal_id: Uuid, cols: u16, rows: u16) -> Result<(), String> {
        if !(MIN_TERMINAL_COLS..=MAX_TERMINAL_COLS).contains(&cols)
            || !(MIN_TERMINAL_ROWS..=MAX_TERMINAL_ROWS).contains(&rows)
        {
            return Err(format!(
                "终端尺寸超出允许范围（列 {MIN_TERMINAL_COLS}–{MAX_TERMINAL_COLS}，行 {MIN_TERMINAL_ROWS}–{MAX_TERMINAL_ROWS}）"
            ));
        }
        let remote_tx = {
            let guard = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            let sess = guard
                .get(&terminal_id)
                .ok_or_else(|| format!("终端会话 {terminal_id} 不存在或已关闭"))?;
            match &sess.backend {
                TerminalBackendHandle::RemoteBus { tx, .. } => Some(tx.clone()),
                TerminalBackendHandle::LocalProcess { size, .. } => {
                    *size.lock().unwrap_or_else(|e| e.into_inner()) = (cols, rows);
                    None
                }
            }
        };

        if let Some(tx) = remote_tx {
            tx.send(BusFrame::Terminal(TerminalMessage::Resize {
                terminal_id,
                cols,
                rows,
            }))
            .await
            .map_err(|_| "远端终端总线流已关闭，无法调整窗口尺寸".to_string())?;
        }
        Ok(())
    }

    pub(crate) async fn close(&self, terminal_id: Uuid) -> Result<(), String> {
        let Some(sess) = self.remove_session(terminal_id) else {
            return Err(format!("终端会话 {terminal_id} 不存在或已关闭"));
        };
        match sess.backend {
            TerminalBackendHandle::RemoteBus { tx, shutdown_tx } => {
                let _ = tx
                    .send(BusFrame::Terminal(TerminalMessage::Close { terminal_id }))
                    .await;
                let _ = shutdown_tx.send(true);
            }
            TerminalBackendHandle::LocalProcess { shutdown_tx, .. } => {
                let _ = shutdown_tx.send(true);
            }
        }
        Ok(())
    }

    async fn open_local_ordinary_shell(
        &self,
        req: TerminalOpenRequestDto,
        app_handle: Option<AppHandle>,
    ) -> Result<TerminalSessionInfoDto, String> {
        self.check_capacity()?;

        let (shell_bin, shell_args): (String, Vec<&'static str>) =
            if let Some(custom) = req.shell.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                (custom.to_string(), Vec::new())
            } else if cfg!(target_os = "windows") {
                ("cmd.exe".to_string(), Vec::new())
            } else {
                let env_shell =
                    std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".to_string());
                (env_shell, Vec::new())
            };

        let mut cmd = Command::new(&shell_bin);
        cmd.args(&shell_args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        if let Some(ref cwd) = req.cwd {
            let trimmed = cwd.trim();
            if !trimmed.is_empty() {
                cmd.current_dir(trimmed);
            }
        }

        let mut child = cmd
            .spawn()
            .map_err(|err| format!("启动本机普通用户 Shell ({shell_bin}) 失败: {err}"))?;
        let pid = child.id();
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| "无法接管本机 Shell 标准输入".to_string())?;
        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| "无法接管本机 Shell 标准输出".to_string())?;
        let mut stderr = child.stderr.take();

        let terminal_id = Uuid::new_v4();
        let (stdin_tx, mut stdin_rx) = mpsc::channel::<Vec<u8>>(64);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let tid_str = terminal_id.to_string();
        let app_out = app_handle.clone();
        let mut shutdown_out = shutdown_tx.subscribe();
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                tokio::select! {
                    biased;
                    _ = wait_watch_true(&mut shutdown_out) => break,
                    res = stdout.read(&mut buf) => {
                        match res {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if let Some(ref app) = app_out {
                                    let _ = app.emit(
                                        TERMINAL_OUTPUT_EVENT,
                                        json!({
                                            "terminal_id": tid_str,
                                            "data_b64": base64_encode(&buf[..n]),
                                        }),
                                    );
                                }
                            }
                        }
                    }
                }
            }
        });

        if let Some(mut err_pipe) = stderr.take() {
            let tid_err = terminal_id.to_string();
            let app_err = app_handle.clone();
            let mut shutdown_err = shutdown_tx.subscribe();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    tokio::select! {
                        biased;
                        _ = wait_watch_true(&mut shutdown_err) => break,
                        res = err_pipe.read(&mut buf) => {
                            match res {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    if let Some(ref app) = app_err {
                                        let _ = app.emit(
                                            TERMINAL_OUTPUT_EVENT,
                                            json!({
                                                "terminal_id": tid_err,
                                                "data_b64": base64_encode(&buf[..n]),
                                            }),
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            });
        }

        let tid_exit = terminal_id.to_string();
        let app_exit = app_handle;
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = wait_watch_true(&mut shutdown_rx) => {
                        let _ = child.kill().await;
                        break;
                    }
                    maybe_bytes = stdin_rx.recv() => {
                        match maybe_bytes {
                            Some(bytes) => {
                                if stdin.write_all(&bytes).await.is_err() {
                                    break;
                                }
                                let _ = stdin.flush().await;
                            }
                            None => break,
                        }
                    }
                    status = child.wait() => {
                        let exit_code = status.ok().and_then(|s| s.code());
                        if let Some(ref app) = app_exit {
                            let _ = app.emit(
                                TERMINAL_EXITED_EVENT,
                                json!({
                                    "terminal_id": tid_exit,
                                    "exit_code": exit_code,
                                    "reason": "本机终端进程已退出",
                                }),
                            );
                        }
                        break;
                    }
                }
            }
        });

        self.insert_session(ActiveTerminalSession {
            terminal_id,
            backend: TerminalBackendHandle::LocalProcess {
                stdin_tx,
                shutdown_tx,
                size: Mutex::new((req.cols, req.rows)),
            },
        })?;

        Ok(TerminalSessionInfoDto {
            terminal_id: terminal_id.to_string(),
            target_device_id: req.target_device_id,
            shell: shell_bin,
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
        let tid_str = terminal_id.to_string();
        tokio::spawn(async move {
            // Keep BusClient and Control stream alive for the lifetime of this remote terminal.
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

        self.insert_session(ActiveTerminalSession {
            terminal_id,
            backend: TerminalBackendHandle::RemoteBus { tx, shutdown_tx },
        })?;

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
// Subsystem C: Loopback-Enforced Port Forwarding Rule Store + Target Whitelist
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub(crate) struct PortForwardPolicy {
    /// Explicit extra allowed `(host_lowercase, port)` remote targets beyond loopback.
    pub(crate) extra_target_whitelist: HashSet<(String, u16)>,
}

impl PortForwardPolicy {
    pub(crate) fn is_target_allowed(&self, host: &str, port: u16) -> bool {
        let norm = host.trim().to_ascii_lowercase();
        if norm == "127.0.0.1" || norm == "::1" || norm == "localhost" {
            return true;
        }
        if let Ok(ip) = norm.parse::<IpAddr>() {
            if ip.is_loopback() {
                return true;
            }
        }
        self.extra_target_whitelist.contains(&(norm, port))
    }
}

fn normalize_and_validate_loopback_bind(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("localhost") {
        return Ok("127.0.0.1".to_string());
    }
    if trimmed == "127.0.0.1" || trimmed == "::1" {
        return Ok(trimmed.to_string());
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        if ip.is_loopback() {
            return Ok(ip.to_string());
        }
    }
    Err(format!(
        "安全策略拒绝绑定非回环地址「{trimmed}」，端口映射默认强制仅监听 127.0.0.1 / ::1"
    ))
}

pub(crate) struct DesktopPortForwardManager {
    path: PathBuf,
    policy: RwLock<PortForwardPolicy>,
    rules: RwLock<HashMap<String, Vec<PortForwardRule>>>,
}

impl DesktopPortForwardManager {
    pub(crate) fn open(data_dir: impl AsRef<Path>) -> Self {
        let path = data_dir.as_ref().join(PORT_FORWARDS_FILENAME);
        let mut loaded: HashMap<String, Vec<PortForwardRule>> = fs::read_to_string(&path)
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default();
        // Reset transient connection stats on load so we never fake active remote tunnels.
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
        }
    }

    #[cfg(test)]
    pub(crate) fn allow_target(&self, host: impl Into<String>, port: u16) {
        self.policy
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .extra_target_whitelist
            .insert((host.into().trim().to_ascii_lowercase(), port));
    }

    pub(crate) fn list(&self, target_device_id: &str) -> Result<Vec<PortForwardRule>, String> {
        let target = target_device_id.trim();
        if target.is_empty() {
            return Err("目标设备 ID 不能为空".to_string());
        }
        let guard = self.rules.read().unwrap_or_else(|e| e.into_inner());
        Ok(guard.get(target).cloned().unwrap_or_default())
    }

    pub(crate) fn upsert(
        &self,
        target_device_id: &str,
        mut rule: PortForwardRule,
    ) -> Result<PortForwardRule, String> {
        let target = target_device_id.trim();
        if target.is_empty() {
            return Err("目标设备 ID 不能为空".to_string());
        }
        rule.name = rule.name.trim().to_string();
        if rule.name.is_empty() {
            return Err("端口映射规则名称不能为空".to_string());
        }
        if rule.local_port == 0 || rule.remote_port == 0 {
            return Err("本地端口与目标端口必须在 1–65535 范围内".to_string());
        }

        // Enforce loopback bind (default 127.0.0.1).
        rule.local_bind = normalize_and_validate_loopback_bind(&rule.local_bind)?;

        // Enforce target whitelist (default loopback-only to prevent arbitrary LAN scanning).
        rule.remote_host = rule.remote_host.trim().to_string();
        if rule.remote_host.is_empty() {
            rule.remote_host = "127.0.0.1".to_string();
        }
        {
            let policy = self.policy.read().unwrap_or_else(|e| e.into_inner());
            if !policy.is_target_allowed(&rule.remote_host, rule.remote_port) {
                return Err(format!(
                    "目标地址 {}:{} 不在端口映射白名单内（默认仅允许映射目标主机回环地址 127.0.0.1 / ::1）",
                    rule.remote_host, rule.remote_port
                ));
            }
        }

        if rule.id.trim().is_empty() {
            rule.id = Uuid::new_v4().to_string();
        } else {
            rule.id = rule.id.trim().to_string();
        }

        // Never fabricate live connection stats when persisting/updating rule config.
        rule.active_connections = 0;
        rule.bytes_tx = 0;
        rule.bytes_rx = 0;

        let mut guard = self.rules.write().unwrap_or_else(|e| e.into_inner());
        let list = guard.entry(target.to_string()).or_default();

        // Check for duplicate local bind + local port against other rules.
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

        if let Some(pos) = list.iter().position(|r| r.id == rule.id) {
            list[pos] = rule.clone();
        } else {
            list.push(rule.clone());
        }

        write_json_atomic(&self.path, &*guard, false)?;
        Ok(rule)
    }

    pub(crate) fn remove(&self, target_device_id: &str, rule_id: &str) -> Result<(), String> {
        let target = target_device_id.trim();
        let rid = rule_id.trim();
        if target.is_empty() || rid.is_empty() {
            return Err("目标设备 ID 与规则 ID 不能为空".to_string());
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
}

// ---------------------------------------------------------------------------
// Subsystem D: Anti-Loop Clipboard State & File Descriptor Handoff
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
    pending_files: Vec<ClipboardFileDescriptor>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ClipboardOutboundDecision {
    SuppressedLoop { seq: u64, sha256: String },
    Dispatch { seq: u64, sha256: String },
}

pub(crate) struct DesktopClipboardManager {
    peers: RwLock<HashMap<String, PeerClipboardState>>,
}

impl DesktopClipboardManager {
    pub(crate) fn new() -> Self {
        Self {
            peers: RwLock::new(HashMap::new()),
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
                pending_files: st.pending_files.clone(),
            },
            None => ClipboardStateSnapshotDto::default(),
        }
    }

    /// Evaluates anti-loop guard (`origin_device_id` + SHA-256) and size limit before syncing text.
    pub(crate) fn prepare_outbound_text(
        &self,
        target_device_id: &str,
        local_device_id: &str,
        text: &str,
    ) -> Result<ClipboardOutboundDecision, String> {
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
        let mut guard = self.peers.write().unwrap_or_else(|e| e.into_inner());
        let entry = guard.entry(target.to_string()).or_default();

        // Anti-loop check: if the exact content hash already came from the remote peer or was
        // just synced, suppress echo ping-pong cleanly.
        if entry.last_text_sha256.as_deref() == Some(digest.as_str()) {
            return Ok(ClipboardOutboundDecision::SuppressedLoop {
                seq: entry.last_seq,
                sha256: digest,
            });
        }

        entry.last_seq = entry.last_seq.saturating_add(1);
        entry.last_text_sha256 = Some(digest.clone());
        entry.last_origin_device_id = Some(local_device_id.to_string());
        Ok(ClipboardOutboundDecision::Dispatch {
            seq: entry.last_seq,
            sha256: digest,
        })
    }

    /// Records inbound text received from a remote peer so subsequent outbound checks suppress echo.
    #[cfg(test)]
    pub(crate) fn record_inbound_text(
        &self,
        target_device_id: &str,
        origin_device_id: &str,
        seq: u64,
        text: &str,
    ) -> Result<bool, String> {
        if text.len() > MAX_CLIPBOARD_TEXT_BYTES {
            return Err("入站剪贴板文本超过 1 MiB 限制".to_string());
        }
        let digest = sha256_hex(text.as_bytes());
        let mut guard = self.peers.write().unwrap_or_else(|e| e.into_inner());
        let entry = guard.entry(target_device_id.trim().to_string()).or_default();
        if entry.last_text_sha256.as_deref() == Some(digest.as_str())
            && entry.last_origin_device_id.as_deref() == Some(origin_device_id)
        {
            return Ok(false);
        }
        entry.enabled = true;
        entry.last_seq = entry.last_seq.max(seq);
        entry.last_text_sha256 = Some(digest);
        entry.last_origin_device_id = Some(origin_device_id.to_string());
        Ok(true)
    }

    pub(crate) fn record_file_offer(
        &self,
        target_device_id: &str,
        files: Vec<ClipboardFileDescriptor>,
    ) -> Result<u64, String> {
        let target = target_device_id.trim();
        if target.is_empty() {
            return Err("目标设备 ID 不能为空".to_string());
        }
        if files.is_empty() {
            return Err("剪贴板文件列表不能为空".to_string());
        }
        if files.len() > MAX_CLIPBOARD_PENDING_FILES {
            return Err(format!(
                "单次剪贴板文件数量超过上限（最多 {MAX_CLIPBOARD_PENDING_FILES} 项）"
            ));
        }
        for file in &files {
            if file.id.trim().is_empty() {
                return Err("剪贴板文件描述符缺少有效 id".to_string());
            }
            validate_safe_file_name(&file.name)?;
        }

        let mut guard = self.peers.write().unwrap_or_else(|e| e.into_inner());
        let entry = guard.entry(target.to_string()).or_default();
        entry.last_seq = entry.last_seq.saturating_add(1);
        entry.pending_files = files;
        Ok(entry.last_seq)
    }

    pub(crate) fn resolve_requested_descriptors(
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
            .ok_or_else(|| "当前没有来自该设备的待拉取剪贴板文件".to_string())?;
        let mut resolved = Vec::with_capacity(descriptor_ids.len());
        for wanted in descriptor_ids {
            let trimmed = wanted.trim();
            let desc = entry
                .pending_files
                .iter()
                .find(|f| f.id == trimmed)
                .ok_or_else(|| format!("未找到剪贴板文件描述符: {trimmed}"))?;
            resolved.push(desc.clone());
        }
        Ok(resolved)
    }
}

// ---------------------------------------------------------------------------
// Subsystem E: Remote Assist Identity, Expiring Tickets & Auto-Expiry Revocation
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct LocalAssistTicketEntry {
    ticket: AssistCodeTicket,
    redeemed: bool,
    revoked: bool,
    redeemed_session_id: Option<Uuid>,
    redeemed_by_spki: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExpiredAssistSession {
    pub(crate) assist_id: Uuid,
    pub(crate) session_id: Option<Uuid>,
    pub(crate) controller_spki_sha256: Option<String>,
}

#[derive(Debug, Default)]
struct AssistInner {
    tickets: HashMap<Uuid, LocalAssistTicketEntry>,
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

    /// Deterministically derives a canonical 9-digit discovery code (`100000000`–`999999999`)
    /// from `device_id` and `spki_sha256` (discovery only, never standalone trust).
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

    /// Reaps expired tickets and returns any redeemed sessions that must be immediately revoked.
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
                    controller_spki_sha256: entry.redeemed_by_spki.clone(),
                });
                return false;
            }
            true
        });
        expired
    }

    pub(crate) fn create_ticket(
        &self,
        device_id: &str,
        spki_sha256: Option<&str>,
        allow_assist: bool,
        allow_assist_file_transfer: bool,
        code_mode: AssistCodeMode,
        mut allowed_permissions: SessionPermission,
        max_duration_secs: u64,
        now: DateTime<Utc>,
    ) -> Result<AssistCodeTicket, String> {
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

        // Enforce least privilege: strip file transfer bits unless explicitly permitted in prefs.
        if !allow_assist_file_transfer {
            allowed_permissions.tools.file_upload = false;
            allowed_permissions.tools.file_download = false;
        }
        // An assist ticket always requires at least view permission to be meaningful.
        if !allowed_permissions.view && !allowed_permissions.tools.has_any() {
            allowed_permissions = SessionPermission::view_only();
        }

        let nine_digit_code = Self::compute_nine_digit_code(device_id, spki_sha256);
        let assist_id = Uuid::new_v4();
        let temp_code = Self::generate_random_temp_code();
        let expires_at = now + ChronoDuration::seconds(max_duration_secs as i64);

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
        if request.controller_device_id.trim().is_empty() || request.controller_name.trim().is_empty()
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

        // Check anti-brute-force rate limit (both global anti-rotation and per-SPKI).
        let instant_now = Instant::now();
        if let Some(until) = guard.global_lockout_until {
            if instant_now < until {
                let remain = until.saturating_duration_since(instant_now).as_secs().max(1);
                return Err(format!(
                    "远程协助验证请求过于频繁，请 {remain} 秒后再试"
                ));
            }
        }
        if let Some((_, Some(until))) = guard.failed_attempts.get(&norm_controller_spki) {
            if instant_now < *until {
                let remain = until.saturating_duration_since(instant_now).as_secs().max(1);
                return Err(format!(
                    "协助验证码错误次数过多，请 {remain} 秒后再试"
                ));
            }
        }

        // Locate matching ticket via constant-time comparison.
        let matched_id = guard
            .tickets
            .iter()
            .find(|(_, entry)| {
                !entry.revoked
                    && entry.ticket.expires_at > now
                    && constant_time_eq(
                        entry.ticket.temp_code.as_bytes(),
                        temp_code.as_bytes(),
                    )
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

    /// Revokes a specific assist ticket and returns any redeemed controller SPKI to kick immediately.
    pub(crate) fn revoke_ticket(&self, assist_id: Uuid) -> Result<Option<String>, String> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(mut entry) = guard.tickets.remove(&assist_id) else {
            return Err(format!("未找到远程协助票据 {assist_id}（可能已过期或已撤销）"));
        };
        entry.revoked = true;
        Ok(entry.redeemed_by_spki)
    }

    /// Revokes all active assist tickets (e.g., when user disables `allow_assist`), returning
    /// every redeemed controller SPKI that should be disconnected immediately.
    pub(crate) fn revoke_all(&self) -> Vec<String> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let spkis = guard
            .tickets
            .values()
            .filter_map(|e| e.redeemed_by_spki.clone())
            .collect();
        guard.tickets.clear();
        spkis
    }
}

// ---------------------------------------------------------------------------
// Subsystem F: Partner Favorites & Device Remarks Atomic Store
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

pub(crate) struct DesktopPartnerStore {
    favorites_path: PathBuf,
    remarks_path: PathBuf,
    favorites: RwLock<Vec<PartnerFavorite>>,
    remarks: RwLock<HashMap<String, String>>,
}

impl DesktopPartnerStore {
    pub(crate) fn open(data_dir: impl AsRef<Path>) -> Self {
        let dir = data_dir.as_ref();
        let favorites_path = dir.join(FAVORITES_FILENAME);
        let remarks_path = dir.join(REMARKS_FILENAME);

        let favorites: Vec<PartnerFavorite> = fs::read_to_string(&favorites_path)
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default();
        let remarks: HashMap<String, String> = fs::read_to_string(&remarks_path)
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default();

        Self {
            favorites_path,
            remarks_path,
            favorites: RwLock::new(favorites),
            remarks: RwLock::new(remarks),
        }
    }

    pub(crate) fn list_favorites(&self) -> Vec<PartnerFavorite> {
        self.favorites
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub(crate) fn add_favorite(&self, raw: Value) -> Result<PartnerFavorite, String> {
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

        let mut guard = self.favorites.write().unwrap_or_else(|e| e.into_inner());
        guard.retain(|item| item.device_id != device_id);
        guard.insert(0, entry.clone());
        write_json_atomic(&self.favorites_path, &*guard, false)?;
        Ok(entry)
    }

    pub(crate) fn remove_favorite(&self, device_id: &str) -> Result<(), String> {
        let id = device_id.trim();
        if id.is_empty() {
            return Err("设备 ID 不能为空".to_string());
        }
        let mut guard = self.favorites.write().unwrap_or_else(|e| e.into_inner());
        guard.retain(|item| item.device_id != id);
        write_json_atomic(&self.favorites_path, &*guard, false)?;
        Ok(())
    }

    pub(crate) fn list_remarks(&self) -> HashMap<String, String> {
        self.remarks
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub(crate) fn set_remark(&self, device_id: &str, remark: &str) -> Result<Value, String> {
        let id = device_id.trim();
        if id.is_empty() {
            return Err("设备 ID 不能为空".to_string());
        }
        let clean = remark.trim().to_string();
        if clean.chars().count() > MAX_REMARK_CHARS {
            return Err(format!("设备备注长度不能超过 {MAX_REMARK_CHARS} 个字符"));
        }
        let mut guard = self.remarks.write().unwrap_or_else(|e| e.into_inner());
        if clean.is_empty() {
            guard.remove(id);
        } else {
            guard.insert(id.to_string(), clean.clone());
        }
        write_json_atomic(&self.remarks_path, &*guard, false)?;
        Ok(json!({
            "device_id": id,
            "remark": clean,
            "updated_at": Utc::now(),
        }))
    }

    pub(crate) fn remove_remark(&self, device_id: &str) -> Result<(), String> {
        let id = device_id.trim();
        if id.is_empty() {
            return Err("设备 ID 不能为空".to_string());
        }
        let mut guard = self.remarks.write().unwrap_or_else(|e| e.into_inner());
        guard.remove(id);
        write_json_atomic(&self.remarks_path, &*guard, false)?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Unified BusinessRuntime (Mounted on DesktopState.business)
// ---------------------------------------------------------------------------

/// Ordinary-user desktop business runtime holding preferences, Argon2id client lock,
/// host send-float overlay controller, unified transfer coordinator, and P2–P4 tool adapters.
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
}

impl BusinessRuntime {
    pub(crate) fn new(data_dir: PathBuf) -> Self {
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
}

// ---------------------------------------------------------------------------
// Internal helpers for live `:48191` bus connections & hosted session probing
// ---------------------------------------------------------------------------

fn is_local_device_target(target_device_id: &str, state: &DesktopState) -> bool {
    let trimmed = target_device_id.trim();
    if trimmed.eq_ignore_ascii_case("local") || trimmed.eq_ignore_ascii_case("self") {
        return true;
    }
    let local_id = state.engine.local_host_state().device_id;
    !local_id.trim().is_empty() && local_id == trimmed
}

async fn connect_authorized_remote_bus(
    target_device_id: &str,
    stream_kind: BusStreamKind,
    requested_permissions: SessionPermission,
    state: &DesktopState,
) -> Result<(BusClient, BusStream, BusStream), String> {
    let target = target_device_id.trim();
    if target.is_empty() {
        return Err("目标设备 ID 不能为空".to_string());
    }

    let prepared = state
        .engine
        .prepare_route(target)
        .await
        .map_err(|err| format!("解析目标设备 {target} 路由失败（设备可能离线或未配对）: {err}"))?;

    let expected_spki = state
        .trust_store
        .get_host(target)
        .map(|h| h.spki_sha256)
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            state
                .engine
                .device_views()
                .into_iter()
                .find(|v| v.device.device_id == target)
                .and_then(|v| v.host_spki_sha256)
        })
        .ok_or_else(|| {
            format!("目标设备 {target} 缺少已固定的完整 SPKI 证书指纹，拒绝建立 :48191 工具连接")
        })?;

    let expected_spki = normalize_spki_sha256(&expected_spki)
        .map_err(|_| format!("目标设备 {target} 的 SPKI 证书指纹格式无效"))?;

    let client_id = state.streaming.client_identity();
    let local_spki = client_id
        .spki_sha256()
        .map_err(|err| format!("计算本机客户端证书 SPKI 失败: {err}"))?;
    let local_device_id = state.engine.local_host_state().device_id;
    let identity_ref = DeviceIdentityRef {
        device_id: if local_device_id.trim().is_empty() {
            client_id.unique_id().to_string()
        } else {
            local_device_id
        },
        spki_sha256: local_spki,
        cert_pem: Some(client_id.cert_pem().to_string()),
        key_pem: Some(client_id.key_pem().to_string()),
    };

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

    let session_id = Uuid::new_v4();
    let auth_reply = client
        .authorize_session(&mut control, session_id, None, requested_permissions)
        .await
        .map_err(|err| format!(":48191 工具会话鉴权失败: {err}"))?;

    match auth_reply {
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
    }

    let logical_stream = client
        .open_stream(stream_kind)
        .await
        .map_err(|err| format!("打开 :48191 {:?} 工具流失败: {err}", stream_kind))?;

    Ok((client, control, logical_stream))
}

async fn refresh_live_send_float_gate(state: &DesktopState, app_handle: &AppHandle) {
    let prefs = state.business.prefs.get();
    state
        .business
        .send_float
        .sync_drag_drop_enabled(prefs.drag_drop_float_enabled, Some(app_handle));

    // Reap expired assist tickets first; if any expired, revoke and close send-float.
    let expired = state.business.assist.reap_expired(Utc::now());
    for exp in &expired {
        if let Some(ref spki) = exp.controller_spki_sha256 {
            let _ = state
                .engine
                .session_authority()
                .revoke(spki, "远程协助票据已自动过期")
                .await;
        }
    }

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
    let mut connected_peer: Option<String> = None;
    let mut file_perm_granted = false;

    for client in clients.into_iter().filter(|c| c.connected) {
        if connected_peer.is_none() {
            connected_peer = Some(client.uuid.clone());
        }
        let cap_allows = client
            .spki_sha256
            .as_deref()
            .and_then(|spki| state.trust_store.controller_session_permission_cap(spki))
            .is_some_and(|cap| cap.tools.file_download || cap.tools.file_upload);
        if cap_allows || client.permission.file_transfer {
            file_perm_granted = true;
            connected_peer = Some(client.uuid);
            break;
        }
    }

    state.business.send_float.sync_host_session(
        host_status.active_sessions > 0,
        connected_peer,
        file_perm_granted,
        false,
        Some(app_handle),
    );
}

fn parse_uuid_arg(raw: &str, label: &str) -> Result<Uuid, String> {
    Uuid::parse_str(raw.trim()).map_err(|_| format!("无效的 {label} UUID: {raw}"))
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
        let (client, control, stream) = connect_authorized_remote_bus(
            &parsed.target_device_id,
            BusStreamKind::Terminal,
            req_perm,
            &state,
        )
        .await?;
        state
            .business
            .terminals
            .open_remote_bus_terminal(parsed, client, control, stream, app_handle)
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
    let tid = parse_uuid_arg(&terminal_id, "terminal_id")?;
    state.business.terminals.resize(tid, cols, rows).await
}

#[tauri::command]
pub(crate) async fn terminal_close(
    terminal_id: String,
    state: State<'_, DesktopState>,
) -> Result<(), String> {
    let tid = parse_uuid_arg(&terminal_id, "terminal_id")?;
    state.business.terminals.close(tid).await
}

#[tauri::command]
pub(crate) async fn port_forward_list(
    target_device_id: String,
    state: State<'_, DesktopState>,
) -> Result<Vec<PortForwardRule>, String> {
    state.business.port_forwards.list(&target_device_id)
}

#[tauri::command]
pub(crate) async fn port_forward_upsert(
    target_device_id: String,
    rule: PortForwardRule,
    state: State<'_, DesktopState>,
) -> Result<PortForwardRule, String> {
    let saved = state
        .business
        .port_forwards
        .upsert(&target_device_id, rule)?;

    // When a rule is enabled for a remote peer, attempt best-effort sync over `:48191` only if
    // the peer is reachable and authorized; never fake active remote tunnel counters.
    if saved.enabled && !is_local_device_target(&target_device_id, &state) {
        let req_perm = SessionPermission {
            view: false,
            input: false,
            tools: ToolPermission {
                port_mapping: true,
                ..ToolPermission::none()
            },
        };
        if let Ok((_client, _control, stream)) = connect_authorized_remote_bus(
            &target_device_id,
            BusStreamKind::Forward,
            req_perm,
            &state,
        )
        .await
        {
            let _ = stream
                .send(BusFrame::Forward(ForwardMessage::UpsertRule {
                    rule: saved.clone(),
                }))
                .await;
        }
    }

    Ok(saved)
}

#[tauri::command]
pub(crate) async fn port_forward_remove(
    target_device_id: String,
    rule_id: String,
    state: State<'_, DesktopState>,
) -> Result<(), String> {
    state
        .business
        .port_forwards
        .remove(&target_device_id, &rule_id)
}

#[tauri::command]
pub(crate) async fn clipboard_get_state(
    target_device_id: Option<String>,
    state: State<'_, DesktopState>,
) -> Result<Value, String> {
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
    state: State<'_, DesktopState>,
) -> Result<(), String> {
    let local_id = state.engine.local_host_state().device_id;
    let decision = state
        .business
        .clipboard
        .prepare_outbound_text(&target_device_id, &local_id, &text)?;

    let ClipboardOutboundDecision::Dispatch { seq, sha256 } = decision else {
        // Suppressed anti-loop echo.
        return Ok(());
    };

    if is_local_device_target(&target_device_id, &state) {
        return Ok(());
    }

    let req_perm = SessionPermission {
        view: false,
        input: false,
        tools: ToolPermission {
            clipboard_write: true,
            ..ToolPermission::none()
        },
    };
    let (_client, _control, mut stream) = connect_authorized_remote_bus(
        &target_device_id,
        BusStreamKind::Clipboard,
        req_perm,
        &state,
    )
    .await?;

    stream
        .send(BusFrame::Clipboard(ClipboardMessage::TextUpdate {
            origin_device_id: local_id,
            seq,
            sha256,
            text,
        }))
        .await
        .map_err(|err| format!("发送剪贴板文本帧失败: {err}"))?;

    match tokio::time::timeout(Duration::from_secs(5), stream.recv()).await {
        Ok(Some(BusFrame::Clipboard(ClipboardMessage::Ack {
            accepted: true, ..
        }))) => Ok(()),
        Ok(Some(BusFrame::Clipboard(ClipboardMessage::Ack {
            accepted: false,
            reason,
            ..
        }))) => Err(reason.unwrap_or_else(|| "对端拒绝写入剪贴板".to_string())),
        Ok(None) => Err("对端剪贴板通道在确认前已关闭".to_string()),
        Err(_) => Err("等待对端剪贴板同步确认超时".to_string()),
        _ => Err("收到非预期的剪贴板同步响应帧".to_string()),
    }
}

#[tauri::command]
pub(crate) async fn clipboard_offer_files(
    target_device_id: String,
    files: Vec<ClipboardFileDescriptor>,
    state: State<'_, DesktopState>,
) -> Result<(), String> {
    let seq = state
        .business
        .clipboard
        .record_file_offer(&target_device_id, files.clone())?;

    if is_local_device_target(&target_device_id, &state) {
        return Ok(());
    }

    let local_id = state.engine.local_host_state().device_id;
    let req_perm = SessionPermission {
        view: false,
        input: false,
        tools: ToolPermission {
            clipboard_write: true,
            file_upload: true,
            ..ToolPermission::none()
        },
    };
    let (_client, _control, stream) = connect_authorized_remote_bus(
        &target_device_id,
        BusStreamKind::Clipboard,
        req_perm,
        &state,
    )
    .await?;

    stream
        .send(BusFrame::Clipboard(ClipboardMessage::FileOffer {
            origin_device_id: local_id,
            seq,
            files,
        }))
        .await
        .map_err(|err| format!("发送剪贴板文件描述符失败: {err}"))
}

#[tauri::command]
pub(crate) async fn clipboard_request_files(
    target_device_id: String,
    descriptor_ids: Vec<String>,
    local_dir: String,
    state: State<'_, DesktopState>,
) -> Result<Vec<TransferItem>, String> {
    let descriptors = state
        .business
        .clipboard
        .resolve_requested_descriptors(&target_device_id, &descriptor_ids)?;

    // Strictly confine clipboard download target inside the configured safe receive root.
    let receive_root = state.business.transfers.resolve_receive_root()?;
    let target_dir = if local_dir.trim().is_empty() {
        receive_root.clone()
    } else {
        let raw_path = Path::new(local_dir.trim());
        if raw_path.is_absolute() || local_dir.trim().starts_with('~') {
            let expanded = expand_receive_dir_root(&local_dir, &state.data_dir)?;
            let resolved = resolve_safe_receive_dir(&expanded, None)?;
            if !resolved.starts_with(&receive_root) {
                return Err(format!(
                    "拒绝路径穿越：剪贴板文件接收目录必须位于安全接收目录内（{}）",
                    receive_root.display()
                ));
            }
            resolved
        } else {
            resolve_safe_receive_dir(&receive_root, Some(&local_dir))?
        }
    };

    let mut items = Vec::with_capacity(descriptors.len());
    for desc in descriptors {
        let safe_name = validate_safe_file_name(&desc.name)?;
        let dest = target_dir.join(&safe_name);
        let req = TransferRequest {
            transfer_id: Uuid::new_v4(),
            direction: TransferDirection::Download,
            source_kind: TransferSourceKind::ClipboardFile,
            local_path: dest.to_string_lossy().to_string(),
            remote_dir: desc.id.clone(),
            conflict_policy: ConflictPolicy::Rename,
        };
        let item = state
            .business
            .transfer_sink
            .enqueue(req)
            .await
            .map_err(|err| err.to_string())?;
        state
            .business
            .transfers
            .set_target_for_transfer(item.transfer_id, target_device_id.clone());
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
    let (_client, _control, mut stream) = connect_authorized_remote_bus(
        &target_device_id,
        BusStreamKind::Transfer,
        req_perm,
        &state,
    )
    .await?;

    stream
        .send(BusFrame::Transfer(TransferMessage::ListDir {
            path: clean_sub_str,
        }))
        .await
        .map_err(|err| format!("发送远端目录浏览请求失败: {err}"))?;

    match tokio::time::timeout(Duration::from_secs(10), stream.recv()).await {
        Ok(Some(BusFrame::Transfer(TransferMessage::DirListing { entries, .. }))) => Ok(entries),
        Ok(Some(BusFrame::Transfer(TransferMessage::Error { message, .. }))) => {
            Err(format!("远端目录浏览失败: {message}"))
        }
        Ok(None) => Err("远端文件传输通道在返回目录列表前已关闭".to_string()),
        Err(_) => Err("等待远端目录列表超时（10 秒）".to_string()),
        _ => Err("收到非预期的远端目录浏览响应帧".to_string()),
    }
}

#[tauri::command]
pub(crate) async fn file_transfer_list_queue(
    target_device_id: Option<String>,
    state: State<'_, DesktopState>,
) -> Result<Vec<TransferItem>, String> {
    Ok(state
        .business
        .transfers
        .list_queue(target_device_id.as_deref()))
}

#[tauri::command]
pub(crate) async fn file_transfer_start(
    target_device_id: String,
    request: TransferRequest,
    app_handle: AppHandle,
    state: State<'_, DesktopState>,
) -> Result<TransferItem, String> {
    let target = target_device_id.trim();
    if target.is_empty() {
        return Err("目标设备 ID 不能为空".to_string());
    }

    // Verify target device is local, currently streaming, or a known trusted peer so we never
    // pretend to transfer to an unknown/untrusted remote target.
    if !is_local_device_target(target, &state) {
        let active_matches = state
            .streaming
            .active_descriptor()
            .is_some_and(|d| d.target_device_id == target);
        let is_trusted = state.trust_store.get_host(target).is_some();
        if !active_matches && !is_trusted {
            return Err(format!(
                "目标设备 {target} 尚未建立信任关系或活跃会话，已拒绝启动文件传输"
            ));
        }
    }

    let item = state
        .business
        .transfer_sink
        .enqueue(request)
        .await
        .map_err(|err| err.to_string())?;
    state
        .business
        .transfers
        .set_target_for_transfer(item.transfer_id, target.to_string());

    emit_transfer_event(
        &app_handle,
        "enqueued",
        &item,
        format!("已加入文件传输队列：{}", item.file_name),
    );
    Ok(item)
}

#[tauri::command]
pub(crate) async fn file_transfer_pause(
    transfer_id: String,
    state: State<'_, DesktopState>,
) -> Result<TransferItem, String> {
    let tid = parse_uuid_arg(&transfer_id, "transfer_id")?;
    state.business.transfers.pause(tid)
}

#[tauri::command]
pub(crate) async fn file_transfer_resume(
    transfer_id: String,
    state: State<'_, DesktopState>,
) -> Result<TransferItem, String> {
    let tid = parse_uuid_arg(&transfer_id, "transfer_id")?;
    state.business.transfers.resume(tid)
}

#[tauri::command]
pub(crate) async fn file_transfer_cancel(
    transfer_id: String,
    reason: Option<String>,
    state: State<'_, DesktopState>,
) -> Result<(), String> {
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
    refresh_live_send_float_gate(&state, &app_handle).await;
    if let Err(reason) = state.business.send_float.evaluate_gate() {
        let _ = state
            .business
            .send_float
            .set_visible(false, Some(&app_handle));
        return Err(reason);
    }

    let requests = build_send_float_transfer_requests(paths, "Downloads")?;
    let peer_id = state.business.send_float.gate_state().active_peer_id;
    let mut enqueued = Vec::with_capacity(requests.len());

    for req in requests {
        let item = state
            .business
            .transfer_sink
            .enqueue(req)
            .await
            .map_err(|err| err.to_string())?;
        if let Some(ref peer) = peer_id {
            state
                .business
                .transfers
                .set_target_for_transfer(item.transfer_id, peer.clone());
        }
        emit_transfer_event(
            &app_handle,
            "enqueued",
            &item,
            format!("已通过被控端发送浮窗加入队列：{}", item.file_name),
        );
        enqueued.push(item);
    }

    Ok(enqueued)
}

#[tauri::command]
pub(crate) async fn assist_get_identity(
    state: State<'_, DesktopState>,
) -> Result<AssistDeviceIdentity, String> {
    let local = state.engine.local_host_state();
    let prefs = state.business.prefs.get();
    let spki = state
        .engine
        .lan_pair_tls_spki()
        .or_else(|| state.streaming.client_identity().spki_sha256().ok());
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
    let updated = state
        .business
        .prefs
        .update_assist_config(allow_assist, code_mode)?;
    if !allow_assist {
        let revoked_spkis = state.business.assist.revoke_all();
        for spki in revoked_spkis {
            let _ = state
                .engine
                .session_authority()
                .revoke(&spki, "本机已关闭远程协助开关")
                .await;
        }
        state
            .business
            .send_float
            .on_session_ended_or_revoked(true, None);
    }

    let local = state.engine.local_host_state();
    let spki = state
        .engine
        .lan_pair_tls_spki()
        .or_else(|| state.streaming.client_identity().spki_sha256().ok());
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
    let expired = state.business.assist.reap_expired(Utc::now());
    for exp in expired {
        if let Some(ref spki) = exp.controller_spki_sha256 {
            let _ = state
                .engine
                .session_authority()
                .revoke(spki, "远程协助票据已过期")
                .await;
        }
    }

    let local = state.engine.local_host_state();
    let prefs = state.business.prefs.get();
    let spki = state
        .engine
        .lan_pair_tls_spki()
        .or_else(|| state.streaming.client_identity().spki_sha256().ok());

    state.business.assist.create_ticket(
        &local.device_id,
        spki.as_deref(),
        prefs.allow_assist,
        prefs.allow_assist_file_transfer,
        prefs.assist_code_mode,
        allowed_permissions,
        max_duration_secs,
        Utc::now(),
    )
}

#[tauri::command]
pub(crate) async fn assist_redeem(
    request: AssistRedeemRequest,
    state: State<'_, DesktopState>,
) -> Result<AssistRedeemResponse, String> {
    let now = Utc::now();
    let expired = state.business.assist.reap_expired(now);
    for exp in expired {
        if let Some(ref spki) = exp.controller_spki_sha256 {
            let _ = state
                .engine
                .session_authority()
                .revoke(spki, "远程协助票据已过期")
                .await;
        }
    }

    let norm_code = DesktopAssistManager::normalize_nine_digit_code(&request.nine_digit_code)?;
    let local = state.engine.local_host_state();
    let prefs = state.business.prefs.get();
    let local_spki = state
        .engine
        .lan_pair_tls_spki()
        .or_else(|| state.streaming.client_identity().spki_sha256().ok());
    let local_nine_digit =
        DesktopAssistManager::compute_nine_digit_code(&local.device_id, local_spki.as_deref());

    if norm_code == local_nine_digit {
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
        return Ok(resp);
    }

    // Remote assist ticket redemption goes over Control Server; never fabricate a remote grant.
    let auth_state = state.engine.auth_state();
    let server_base = auth_state.server_url.trim_end_matches('/');
    if server_base.is_empty() {
        return Err("未配置控制服务器地址，无法兑换远端设备协助码".to_string());
    }

    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|err| format!("初始化 HTTP 客户端失败: {err}"))?;
    let resp = http
        .post(format!("{server_base}/api/v1/assist/redeem"))
        .json(&request)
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

    // Verify returned grant binds our requested controller SPKI before accepting.
    let bound_ok = parsed
        .grant
        .controller_spki_sha256
        .as_deref()
        .is_some_and(|actual| {
            verify_spki_sha256_constant_time(actual, &request.controller_spki_sha256)
        });
    if !bound_ok {
        return Err("远端返回的协助授权未绑定当前主控端证书 SPKI，已按 Fail-Closed 拒绝".to_string());
    }
    Ok(parsed)
}

#[tauri::command]
pub(crate) async fn assist_revoke_ticket(
    assist_id: String,
    state: State<'_, DesktopState>,
) -> Result<(), String> {
    let aid = parse_uuid_arg(&assist_id, "assist_id")?;
    let maybe_spki = state.business.assist.revoke_ticket(aid)?;
    if let Some(spki) = maybe_spki {
        let _ = state
            .engine
            .session_authority()
            .revoke(&spki, "远程协助票据已被主动撤销")
            .await;
        let _ = state.host_control.disconnect_session(None).await;
    }
    state
        .business
        .send_float
        .on_session_ended_or_revoked(true, None);
    Ok(())
}

#[tauri::command]
pub(crate) async fn favorite_list(
    state: State<'_, DesktopState>,
) -> Result<Vec<PartnerFavorite>, String> {
    Ok(state.business.partners.list_favorites())
}

#[tauri::command]
pub(crate) async fn favorite_add(
    favorite: Value,
    state: State<'_, DesktopState>,
) -> Result<PartnerFavorite, String> {
    state.business.partners.add_favorite(favorite)
}

#[tauri::command]
pub(crate) async fn favorite_remove(
    device_id: String,
    state: State<'_, DesktopState>,
) -> Result<(), String> {
    state.business.partners.remove_favorite(&device_id)
}

#[tauri::command]
pub(crate) async fn device_remark_list(
    state: State<'_, DesktopState>,
) -> Result<HashMap<String, String>, String> {
    Ok(state.business.partners.list_remarks())
}

#[tauri::command]
pub(crate) async fn device_remark_set(
    device_id: String,
    request: DeviceRemarkRequest,
    state: State<'_, DesktopState>,
) -> Result<Value, String> {
    state
        .business
        .partners
        .set_remark(&device_id, &request.remark)
}

#[tauri::command]
pub(crate) async fn device_remark_remove(
    device_id: String,
    state: State<'_, DesktopState>,
) -> Result<(), String> {
    state.business.partners.remove_remark(&device_id)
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
    let updated = state.business.prefs.update_patch(&patch)?;
    crate::tray_lifecycle::set_close_to_tray_preference(Some(updated.close_to_tray));
    state
        .business
        .send_float
        .sync_drag_drop_enabled(updated.drag_drop_float_enabled, Some(&app_handle));
    if !updated.allow_assist {
        let revoked_spkis = state.business.assist.revoke_all();
        for spki in revoked_spkis {
            let _ = state
                .engine
                .session_authority()
                .revoke(&spki, "偏好设置已关闭远程协助开关")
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

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("lp-biz-{tag}-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn base64_and_sha256_match_standard_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode("瞬连 LinkPulse".as_bytes()), "556s6L+eIExpbmtQdWxzZQ==");
        assert_eq!(
            base64_decode("556s6L+eIExpbmtQdWxzZQ==").expect("decode utf8"),
            "瞬连 LinkPulse".as_bytes()
        );
        assert!(base64_decode("bad!").is_err());

        // NIST FIPS 180-4 SHA-256 test vectors.
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[tokio::test]
    async fn unified_transfer_sink_enqueues_all_four_sources_and_supports_lifecycle() {
        let dir = temp_dir("transfer-sink");
        let sample_file = dir.join("release-notes.txt");
        fs::write(&sample_file, b"hello linkpulse unified transfer").expect("write sample file");

        let runtime = BusinessRuntime::new(dir.clone());
        let (sink, active_drop) = runtime.transfer_wiring();
        // Native GPU window drag-drop MUST be activated (`Some(...)`).
        assert!(active_drop.is_some());

        // 1. FileManager upload
        let fm_item = sink
            .enqueue(TransferRequest {
                transfer_id: Uuid::new_v4(),
                direction: TransferDirection::Upload,
                source_kind: TransferSourceKind::FileManager,
                local_path: sample_file.to_string_lossy().to_string(),
                remote_dir: "Docs".to_string(),
                conflict_policy: ConflictPolicy::Rename,
            })
            .await
            .expect("enqueue file manager");
        assert_eq!(fm_item.source_kind, TransferSourceKind::FileManager);
        assert_eq!(fm_item.total_bytes, 32);

        // 2. Native GPU WindowDrop upload
        let drop_sink = active_drop.expect("active drop sink");
        let wd_item = drop_sink
            .enqueue(TransferRequest {
                transfer_id: Uuid::new_v4(),
                direction: TransferDirection::Upload,
                source_kind: TransferSourceKind::WindowDrop,
                local_path: sample_file.to_string_lossy().to_string(),
                remote_dir: "Downloads".to_string(),
                conflict_policy: ConflictPolicy::Rename,
            })
            .await
            .expect("enqueue window drop");
        assert_eq!(wd_item.source_kind, TransferSourceKind::WindowDrop);

        // 3. HostSendFloat upload
        let float_reqs = build_send_float_transfer_requests(
            vec![sample_file.to_string_lossy().to_string()],
            "Downloads",
        )
        .expect("build float requests");
        let sf_item = sink
            .enqueue(float_reqs[0].clone())
            .await
            .expect("enqueue host send float");
        assert_eq!(sf_item.source_kind, TransferSourceKind::HostSendFloat);

        // 4. ClipboardFile download (confined safely inside receive dir)
        let cb_item = sink
            .enqueue(TransferRequest {
                transfer_id: Uuid::new_v4(),
                direction: TransferDirection::Download,
                source_kind: TransferSourceKind::ClipboardFile,
                local_path: "copied.txt".to_string(),
                remote_dir: "clip-1".to_string(),
                conflict_policy: ConflictPolicy::Rename,
            })
            .await
            .expect("enqueue clipboard file");
        assert_eq!(cb_item.source_kind, TransferSourceKind::ClipboardFile);

        let all = runtime.transfers.list_queue(None);
        assert_eq!(all.len(), 4);

        // Pause -> Resume -> Cancel lifecycle
        let paused = runtime
            .transfers
            .pause(fm_item.transfer_id)
            .expect("pause transfer");
        assert_eq!(paused.state, TransferState::Paused);
        let resumed = runtime
            .transfers
            .resume(fm_item.transfer_id)
            .expect("resume transfer");
        assert_eq!(resumed.state, TransferState::Pending);
        let cancelled = runtime
            .transfers
            .cancel(fm_item.transfer_id, Some("用户取消测试".to_string()))
            .expect("cancel transfer");
        assert_eq!(cancelled.state, TransferState::Cancelled);
        assert_eq!(cancelled.error.as_deref(), Some("用户取消测试"));

        // Absolute download path escaping configured safe receive dir must be rejected.
        let outside_download = std::env::temp_dir().join("outside-escape.bin");
        assert!(sink
            .enqueue(TransferRequest {
                transfer_id: Uuid::new_v4(),
                direction: TransferDirection::Download,
                source_kind: TransferSourceKind::ClipboardFile,
                local_path: outside_download.to_string_lossy().to_string(),
                remote_dir: "clip-escape".to_string(),
                conflict_policy: ConflictPolicy::Rename,
            })
            .await
            .is_err());

        // Path traversal & missing local file must be rejected.
        assert!(sink
            .enqueue(TransferRequest {
                transfer_id: Uuid::new_v4(),
                direction: TransferDirection::Upload,
                source_kind: TransferSourceKind::FileManager,
                local_path: sample_file.to_string_lossy().to_string(),
                remote_dir: "../../etc".to_string(),
                conflict_policy: ConflictPolicy::Rename,
            })
            .await
            .is_err());

        assert!(sink
            .enqueue(TransferRequest {
                transfer_id: Uuid::new_v4(),
                direction: TransferDirection::Upload,
                source_kind: TransferSourceKind::WindowDrop,
                local_path: dir.join("missing.bin").to_string_lossy().to_string(),
                remote_dir: "Downloads".to_string(),
                conflict_policy: ConflictPolicy::Rename,
            })
            .await
            .is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn port_forward_enforces_loopback_bind_target_whitelist_and_persistence() {
        let dir = temp_dir("port-fwd");
        let mgr = DesktopPortForwardManager::open(&dir);

        // Empty local_bind defaults to 127.0.0.1 and loopback target succeeds.
        let rule = mgr
            .upsert(
                "dev-win",
                PortForwardRule {
                    id: "".to_string(),
                    name: "本地开发服务".to_string(),
                    local_bind: "".to_string(),
                    local_port: 18080,
                    remote_host: "127.0.0.1".to_string(),
                    remote_port: 8080,
                    enabled: true,
                    active_connections: 99,
                    bytes_tx: 1234,
                    bytes_rx: 5678,
                },
            )
            .expect("upsert loopback rule");
        assert_eq!(rule.local_bind, "127.0.0.1");
        assert_eq!(rule.active_connections, 0);
        assert_eq!(rule.bytes_tx, 0);

        // Non-loopback bind (0.0.0.0) must be rejected.
        assert!(mgr
            .upsert(
                "dev-win",
                PortForwardRule {
                    id: "bad-bind".to_string(),
                    name: "危险公网监听".to_string(),
                    local_bind: "0.0.0.0".to_string(),
                    local_port: 18081,
                    remote_host: "127.0.0.1".to_string(),
                    remote_port: 8081,
                    enabled: true,
                    active_connections: 0,
                    bytes_tx: 0,
                    bytes_rx: 0,
                },
            )
            .is_err());

        // Non-whitelisted remote target IP must be rejected by default.
        assert!(mgr
            .upsert(
                "dev-win",
                PortForwardRule {
                    id: "bad-target".to_string(),
                    name: "未授权内网探测".to_string(),
                    local_bind: "127.0.0.1".to_string(),
                    local_port: 18082,
                    remote_host: "10.0.0.5".to_string(),
                    remote_port: 3306,
                    enabled: true,
                    active_connections: 0,
                    bytes_tx: 0,
                    bytes_rx: 0,
                },
            )
            .is_err());

        // Explicitly whitelisted target succeeds.
        mgr.allow_target("10.0.0.5", 3306);
        assert!(mgr
            .upsert(
                "dev-win",
                PortForwardRule {
                    id: "allowed-target".to_string(),
                    name: "已授权数据库".to_string(),
                    local_bind: "127.0.0.1".to_string(),
                    local_port: 18082,
                    remote_host: "10.0.0.5".to_string(),
                    remote_port: 3306,
                    enabled: true,
                    active_connections: 0,
                    bytes_tx: 0,
                    bytes_rx: 0,
                },
            )
            .is_ok());

        // Duplicate local_port rejected.
        assert!(mgr
            .upsert(
                "dev-win",
                PortForwardRule {
                    id: "dup-port".to_string(),
                    name: "端口冲突".to_string(),
                    local_bind: "127.0.0.1".to_string(),
                    local_port: 18080,
                    remote_host: "127.0.0.1".to_string(),
                    remote_port: 9000,
                    enabled: true,
                    active_connections: 0,
                    bytes_tx: 0,
                    bytes_rx: 0,
                },
            )
            .is_err());

        // Reopen verifies persistence, then remove.
        let reopened = DesktopPortForwardManager::open(&dir);
        assert_eq!(reopened.list("dev-win").expect("list").len(), 2);
        reopened
            .remove("dev-win", &rule.id)
            .expect("remove first rule");
        assert_eq!(reopened.list("dev-win").expect("list after remove").len(), 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn clipboard_anti_loop_guard_size_limit_and_file_offer_validation() {
        let clip = DesktopClipboardManager::new();
        assert!(!clip.get_state(Some("peer-a")).enabled);

        // Inbound text recorded -> identical outbound text suppressed as echo loop.
        assert!(clip
            .record_inbound_text("peer-a", "peer-a", 1, "hello-world")
            .expect("record inbound"));
        let suppressed = clip
            .prepare_outbound_text("peer-a", "local-dev", "hello-world")
            .expect("prepare loop");
        assert!(matches!(
            suppressed,
            ClipboardOutboundDecision::SuppressedLoop { .. }
        ));

        // New text dispatches with incremented seq and real SHA-256.
        let dispatched = clip
            .prepare_outbound_text("peer-a", "local-dev", "fresh-content")
            .expect("prepare fresh");
        assert!(matches!(
            dispatched,
            ClipboardOutboundDecision::Dispatch { seq: 2, .. }
        ));

        // Oversize (> 1 MiB) rejected.
        let huge = "x".repeat(MAX_CLIPBOARD_TEXT_BYTES + 1);
        assert!(clip
            .prepare_outbound_text("peer-a", "local-dev", &huge)
            .is_err());

        // Traversal filename in file offer rejected.
        assert!(clip
            .record_file_offer(
                "peer-a",
                vec![ClipboardFileDescriptor {
                    id: "f1".to_string(),
                    name: "../evil.exe".to_string(),
                    size_bytes: 10,
                    is_dir: false,
                    sha256: None,
                }]
            )
            .is_err());
    }

    #[test]
    fn assist_tickets_enforce_spki_binding_one_time_redeem_expiry_and_revocation() {
        let assist = DesktopAssistManager::new();
        let host_spki =
            "spki-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let ctrl_spki =
            "spki-fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

        let id1 = assist.identity("host-1", Some(host_spki.to_string()), true, AssistCodeMode::Temporary);
        let id2 = assist.identity("host-1", Some(host_spki.to_string()), true, AssistCodeMode::Temporary);
        assert_eq!(id1.nine_digit_code.len(), 9);
        assert_eq!(id1.nine_digit_code, id2.nine_digit_code);

        let now = Utc::now();
        // Least privilege: allow_assist_file_transfer=false strips file permissions.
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

        // Wrong code fails; valid code redeems once and binds controller SPKI.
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

        // Replay must be rejected.
        assert!(assist
            .redeem_local(&good_req, "host-1", Some(host_spki.to_string()), true, now)
            .is_err());

        // Advancing time past expires_at reaps ticket and reports controller SPKI for revocation.
        let expired = assist.reap_expired(now + ChronoDuration::seconds(301));
        assert_eq!(expired.len(), 1);
        assert_eq!(
            expired[0].controller_spki_sha256.as_deref(),
            Some(ctrl_spki)
        );

        // Manual revoke immediately invalidates an active ticket, and repeated wrong codes throttle.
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

        // 5 consecutive failed attempts trigger per-SPKI cooldown lockout.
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
    fn partner_favorites_and_device_remarks_persist_atomically() {
        let dir = temp_dir("partners");
        let store = DesktopPartnerStore::open(&dir);

        let fav = store
            .add_favorite(json!({
                "device_id": "partner-mac",
                "nine_digit_code": "641 730 578",
                "name": "设计师 MacBook",
                "remark": "办公室主屏",
                "os": "macos"
            }))
            .expect("add favorite");
        assert_eq!(fav.nine_digit_code.as_deref(), Some("641730578"));

        let rem = store
            .set_remark("partner-mac", "  主力剪辑机  ")
            .expect("set remark");
        assert_eq!(rem["remark"], "主力剪辑机");

        // Reopen from disk to prove atomic durability.
        let reopened = DesktopPartnerStore::open(&dir);
        assert_eq!(reopened.list_favorites().len(), 1);
        assert_eq!(
            reopened.list_remarks().get("partner-mac").map(String::as_str),
            Some("主力剪辑机")
        );

        reopened.remove_favorite("partner-mac").expect("remove fav");
        reopened.remove_remark("partner-mac").expect("remove remark");
        assert!(reopened.list_favorites().is_empty());
        assert!(reopened.list_remarks().is_empty());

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

        // Traversal must be rejected.
        assert!(DesktopTransferCoordinator::list_safe_directory(&dir, "../").is_err());
        assert!(DesktopTransferCoordinator::list_safe_directory(&dir, "subdir/../../etc").is_err());

        // Terminal open validation rejects invalid dimensions and cwd traversal.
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
}
