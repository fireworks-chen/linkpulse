use std::{
    collections::{BTreeMap, HashMap},
    fmt, fs,
    io::Write as _,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
    time::Duration as StdDuration,
};

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use linkpulse_proto::{
    AccountTrustAssertion, AssistCodeMode, AssistCodeTicket, AssistDeviceIdentity,
    AssistRedeemRequest, AssistRedeemResponse, AssistSessionState, PartnerFavorite, SessionGrant,
    SessionPermission,
};
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::{
    sync::{broadcast, watch},
    task::JoinHandle,
};
use uuid::Uuid;

use crate::{
    client::normalize_base_url,
    foundation::{
        tls::{constant_time_eq, normalize_spki_sha256, verify_spki_sha256_constant_time},
        FoundationError, SessionAuthority,
    },
    lan_pair::compute_account_hash,
    trust_store::replace_file_atomic,
};

/// Persisted JSON file name inside the configured `data_dir`.
pub const ASSIST_STATE_FILENAME: &str = "linkpulse_assist.json";
/// Default maximum lifetime of a temporary remote-assist ticket/session (30 minutes).
pub const DEFAULT_TICKET_DURATION_SECS: u64 = 1800;
/// Minimum allowed temporary assist ticket lifetime (1 second).
pub const MIN_TICKET_DURATION_SECS: u64 = 1;
/// Maximum allowed temporary assist ticket lifetime (2 hours; prevents immortal tickets).
pub const MAX_TICKET_DURATION_SECS: u64 = 7200;
/// Character length of CSPRNG temporary assist codes (32^6 = 2^30 combinations).
pub const ASSIST_TEMP_CODE_LEN: usize = 6;
/// Maximum consecutive failed redeem attempts per controller SPKI before entering cooldown.
pub const MAX_FAILED_ASSIST_ATTEMPTS: u32 = 5;
/// Cooldown duration (seconds) after exceeding [`MAX_FAILED_ASSIST_ATTEMPTS`].
pub const ASSIST_COOLDOWN_SECS: i64 = 60;
/// Maximum simultaneous pending/active remote-assist tickets per host.
pub const MAX_ACTIVE_TICKETS: usize = 32;
/// Maximum tracked per-SPKI rate limiter entries to bound memory under DoS.
pub const MAX_RATE_LIMIT_ENTRIES: usize = 1024;
/// Maximum character length of a user-defined device remark.
pub const MAX_REMARK_LEN: usize = 256;
/// Allowed clock skew window when locally validating `AccountTrustAssertion.issued_at`.
pub const ASSERTION_CLOCK_SKEW_SECS: i64 = 30;

const MAX_DEVICE_ID_LEN: usize = 128;
const MAX_DISPLAY_NAME_LEN: usize = 128;
const MAX_TOMBSTONE_TICKETS: usize = 128;
const TEMP_CODE_ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

/// Event emitted whenever a remote-assist ticket or active session is revoked or auto-expired.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssistRevocationEvent {
    pub assist_id: Uuid,
    #[serde(default)]
    pub session_id: Option<Uuid>,
    #[serde(default)]
    pub controller_spki_sha256: Option<String>,
    pub state: AssistSessionState,
    pub reason: String,
    pub occurred_at: DateTime<Utc>,
}

/// Callback invoked synchronously when a remote-assist ticket/session is revoked or expires.
pub type AssistRevocationCallback = Arc<dyn Fn(AssistRevocationEvent) + Send + Sync>;

/// Callback invoked synchronously when an active temporary remote-assist session expires or is
/// manually revoked, notifying active media-session managers with
/// `(session_id, controller_spki_sha256, reason)` so ONLY that temporary session is disconnected.
pub type AssistMediaRevocationCallback = Arc<dyn Fn(Uuid, &str, &str) + Send + Sync>;

/// Snapshot of an active remote-assist session currently bound to a controller SPKI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveAssistSession {
    pub assist_id: Uuid,
    pub session_id: Uuid,
    pub controller_device_id: String,
    pub controller_spki_sha256: String,
    pub controller_name: String,
    pub allowed_permissions: SessionPermission,
    pub redeemed_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub state: AssistSessionState,
}

/// Persisted device remark record returned on update.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRemarkRecord {
    pub device_id: String,
    pub remark: String,
    pub updated_at: DateTime<Utc>,
}

/// Verified account trust assertion payload returned by Control Server fail-closed verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedTrustAssertion {
    pub account_id: String,
    pub account_hash: String,
    pub client_device_id: String,
    pub client_spki_sha256: String,
    #[serde(default)]
    pub target_device_id: Option<String>,
    pub expires_at: DateTime<Utc>,
}

/// RAII handle for the background expiry scanner spawned by [`AssistModule::spawn_expiry_reaper`].
///
/// Dropping the handle automatically signals shutdown via its `watch::Sender<bool>` stop guard
/// and aborts the background task so no orphan reaper task outlives the host lifecycle.
pub struct AssistReaperHandle {
    shutdown_tx: watch::Sender<bool>,
    stopped_rx: watch::Receiver<bool>,
    task: Option<JoinHandle<()>>,
}

impl fmt::Debug for AssistReaperHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AssistReaperHandle")
            .field("running", &self.is_running())
            .finish()
    }
}

impl AssistReaperHandle {
    /// Returns `true` while the background expiry reaper task is still running.
    pub fn is_running(&self) -> bool {
        !*self.stopped_rx.borrow()
            && self.task.as_ref().is_some_and(|handle| !handle.is_finished())
    }

    /// Returns a `watch::Receiver<bool>` that flips to `true` once the reaper task has exited.
    pub fn subscribe_stopped(&self) -> watch::Receiver<bool> {
        self.stopped_rx.clone()
    }

    /// Signals the background expiry reaper to stop without consuming the handle.
    pub fn signal_stop(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    /// Gracefully stops the background expiry reaper and awaits its termination.
    pub async fn stop(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.task.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for AssistReaperHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.task.take() {
            handle.abort();
        }
    }
}

/// Deterministically derives a canonical 9-digit numeric discovery code from `(device_id, spki_sha256)`.
///
/// Security invariant: the 9-digit code is strictly for human-readable lookup/discovery and
/// MUST NEVER be used alone as an authentication or trust anchor.
pub fn generate_nine_digit_code(
    device_id: &str,
    spki_sha256: &str,
) -> Result<String, FoundationError> {
    let clean_device_id = validate_non_empty_id(device_id, "device_id")?;
    let canonical_spki = normalize_spki_sha256(spki_sha256)?;

    let mut hasher = Sha256::new();
    hasher.update(b"linkpulse-assist-nine-digit-v1\0");
    hasher.update((clean_device_id.len() as u32).to_be_bytes());
    hasher.update(clean_device_id.as_bytes());
    hasher.update((canonical_spki.len() as u32).to_be_bytes());
    hasher.update(canonical_spki.as_bytes());
    let digest = hasher.finalize();

    let raw = u64::from_be_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ]);
    // Always produce 9 digits in [100_000_000, 999_999_999] (no leading zero).
    let code_num = 100_000_000u64 + (raw % 900_000_000u64);
    Ok(format!("{code_num:09}"))
}

/// Normalizes a user-entered 9-digit device code by removing whitespace, hyphens, and underscores.
pub fn normalize_nine_digit_code(raw: &str) -> Result<String, FoundationError> {
    let mut digits = String::with_capacity(9);
    for ch in raw.chars() {
        if ch.is_ascii_digit() {
            digits.push(ch);
        } else if matches!(ch, ' ' | '-' | '_' | '\t' | '\r' | '\n') {
            continue;
        } else {
            return Err(FoundationError::InvalidInput(
                "9 位设备码仅允许包含数字及空格/连字符分隔符".to_string(),
            ));
        }
    }
    if digits.len() != 9 {
        return Err(FoundationError::InvalidInput(format!(
            "9 位设备码必须恰好包含 9 位数字（当前 {} 位）",
            digits.len()
        )));
    }
    Ok(digits)
}

/// Formats a canonical 9-digit device code into `"XXX XXX XXX"` for display.
pub fn format_nine_digit_code(code: &str) -> Result<String, FoundationError> {
    let clean = normalize_nine_digit_code(code)?;
    Ok(format!("{} {} {}", &clean[0..3], &clean[3..6], &clean[6..9]))
}

/// Normalizes a user-entered temporary assist code (strips spaces/hyphens, uppercases ASCII).
pub fn normalize_temp_code(raw: &str) -> Result<String, FoundationError> {
    let mut out = String::with_capacity(ASSIST_TEMP_CODE_LEN);
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_uppercase());
        } else if matches!(ch, ' ' | '-' | '_' | '\t' | '\r' | '\n') {
            continue;
        } else {
            return Err(FoundationError::InvalidInput(
                "临时协助码包含非法字符".to_string(),
            ));
        }
    }
    if out.len() < 6 || out.len() > 16 {
        return Err(FoundationError::InvalidInput(
            "临时协助码长度无效".to_string(),
        ));
    }
    Ok(out)
}

#[derive(Debug, Clone)]
struct LocalIdentityAnchor {
    device_id: String,
    spki_sha256: String,
    nine_digit_code: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedAssistState {
    #[serde(default = "default_allow_assist")]
    allow_assist: bool,
    #[serde(default)]
    code_mode: AssistCodeMode,
    #[serde(default)]
    favorites: Vec<PartnerFavorite>,
    #[serde(default)]
    remarks: BTreeMap<String, DeviceRemarkRecord>,
}

fn default_allow_assist() -> bool {
    true
}

impl Default for PersistedAssistState {
    fn default() -> Self {
        Self {
            allow_assist: true,
            code_mode: AssistCodeMode::Temporary,
            favorites: Vec::new(),
            remarks: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone)]
struct TicketRecord {
    assist_id: Uuid,
    temp_code_salt: [u8; 16],
    temp_code_hash: [u8; 32],
    created_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    max_duration_secs: u64,
    allowed_permissions: SessionPermission,
    state: AssistSessionState,
    session_id: Option<Uuid>,
    controller_device_id: Option<String>,
    controller_spki_sha256: Option<String>,
    controller_name: Option<String>,
    redeemed_at: Option<DateTime<Utc>>,
    session_expires_at: Option<DateTime<Utc>>,
    revocation_notified: bool,
    last_revocation_event: Option<AssistRevocationEvent>,
}

#[derive(Debug, Clone, Default)]
struct RateLimitEntry {
    failed_attempts: u32,
    cooldown_until: Option<DateTime<Utc>>,
    last_seen: DateTime<Utc>,
}

#[derive(Debug, Default)]
struct AssistRuntimeState {
    tickets: HashMap<Uuid, TicketRecord>,
    spki_rate_limits: HashMap<String, RateLimitEntry>,
    global_rate_limit: RateLimitEntry,
}

/// Remote-assist, expiring ticket/revocation coordinator, partner favorites, device remarks,
/// and Control Server account trust assertion verifier.
pub struct AssistModule {
    identity: Option<LocalIdentityAnchor>,
    storage_path: Option<PathBuf>,
    persisted: Mutex<PersistedAssistState>,
    runtime: Mutex<AssistRuntimeState>,
    session_authority: RwLock<Option<Arc<dyn SessionAuthority>>>,
    revocation_callback: RwLock<Option<AssistRevocationCallback>>,
    media_revocation_callback: RwLock<Option<AssistMediaRevocationCallback>>,
    revocation_tx: broadcast::Sender<AssistRevocationEvent>,
    max_failed_attempts: u32,
    cooldown_secs: i64,
    http: reqwest::Client,
}

impl fmt::Debug for AssistModule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AssistModule")
            .field("configured", &self.identity.is_some())
            .field("storage_path", &self.storage_path)
            .field("max_failed_attempts", &self.max_failed_attempts)
            .field("cooldown_secs", &self.cooldown_secs)
            .finish()
    }
}

impl Default for AssistModule {
    fn default() -> Self {
        let (revocation_tx, _) = broadcast::channel(64);
        Self {
            identity: None,
            storage_path: None,
            persisted: Mutex::new(PersistedAssistState::default()),
            runtime: Mutex::new(AssistRuntimeState::default()),
            session_authority: RwLock::new(None),
            revocation_callback: RwLock::new(None),
            media_revocation_callback: RwLock::new(None),
            revocation_tx,
            max_failed_attempts: MAX_FAILED_ASSIST_ATTEMPTS,
            cooldown_secs: ASSIST_COOLDOWN_SECS,
            http: build_http_client(),
        }
    }
}

impl AssistModule {
    /// Constructs a persistent [`AssistModule`] anchored to `(device_id, spki_sha256)` with
    /// atomic JSON storage under `data_dir`.
    pub fn new(
        data_dir: impl AsRef<Path>,
        device_id: impl Into<String>,
        spki_sha256: impl Into<String>,
    ) -> Result<Self, FoundationError> {
        let device_id_raw = device_id.into();
        let spki_raw = spki_sha256.into();
        let clean_device_id = validate_non_empty_id(&device_id_raw, "device_id")?;
        let canonical_spki = normalize_spki_sha256(&spki_raw)?;
        let nine_digit_code = generate_nine_digit_code(&clean_device_id, &canonical_spki)?;

        let storage_path = data_dir.as_ref().join(ASSIST_STATE_FILENAME);
        let loaded = if storage_path.exists() {
            load_persisted_state(&storage_path)?
        } else {
            PersistedAssistState::default()
        };

        let (revocation_tx, _) = broadcast::channel(64);
        Ok(Self {
            identity: Some(LocalIdentityAnchor {
                device_id: clean_device_id,
                spki_sha256: canonical_spki,
                nine_digit_code,
            }),
            storage_path: Some(storage_path),
            persisted: Mutex::new(loaded),
            runtime: Mutex::new(AssistRuntimeState::default()),
            session_authority: RwLock::new(None),
            revocation_callback: RwLock::new(None),
            media_revocation_callback: RwLock::new(None),
            revocation_tx,
            max_failed_attempts: MAX_FAILED_ASSIST_ATTEMPTS,
            cooldown_secs: ASSIST_COOLDOWN_SECS,
            http: build_http_client(),
        })
    }

    /// Binds a [`SessionAuthority`] whose `revoke_session()` is automatically invoked whenever an
    /// active temporary remote-assist session expires or is manually revoked, preserving
    /// independent persistent paired controller trust in `TrustStore`.
    pub fn with_session_authority(self, authority: Arc<dyn SessionAuthority>) -> Self {
        self.set_session_authority(Some(authority));
        self
    }

    /// Replaces or clears the bound [`SessionAuthority`].
    pub fn set_session_authority(&self, authority: Option<Arc<dyn SessionAuthority>>) {
        let mut guard = self
            .session_authority
            .write()
            .unwrap_or_else(|e| e.into_inner());
        *guard = authority;
    }

    /// Registers a callback invoked on every remote-assist revocation or expiry event.
    pub fn with_revocation_callback<F>(self, callback: F) -> Self
    where
        F: Fn(AssistRevocationEvent) + Send + Sync + 'static,
    {
        self.set_revocation_callback(Some(Arc::new(callback)));
        self
    }

    /// Replaces or clears the revocation callback.
    pub fn set_revocation_callback(&self, callback: Option<AssistRevocationCallback>) {
        let mut guard = self
            .revocation_callback
            .write()
            .unwrap_or_else(|e| e.into_inner());
        *guard = callback;
    }

    /// Registers an optional media-session revocation callback invoked with
    /// `(session_id, controller_spki_sha256, reason)` whenever an active temporary remote-assist
    /// session expires or is manually revoked, ensuring both host bus and active media sessions
    /// are notified immediately without disturbing persistent controller trust.
    pub fn with_media_revocation_callback<F>(self, callback: F) -> Self
    where
        F: Fn(Uuid, &str, &str) + Send + Sync + 'static,
    {
        self.set_media_revocation_callback(Some(Arc::new(callback)));
        self
    }

    /// Replaces or clears the optional media-session revocation callback.
    pub fn set_media_revocation_callback(
        &self,
        callback: Option<AssistMediaRevocationCallback>,
    ) {
        let mut guard = self
            .media_revocation_callback
            .write()
            .unwrap_or_else(|e| e.into_inner());
        *guard = callback;
    }

    /// Overrides the brute-force throttling threshold and cooldown window (clamped >= 1).
    pub fn with_rate_limit(mut self, max_failed_attempts: u32, cooldown_secs: i64) -> Self {
        self.max_failed_attempts = max_failed_attempts.max(1);
        self.cooldown_secs = cooldown_secs.max(1);
        self
    }

    /// Subscribes to out-of-band revocation/expiry broadcasts.
    pub fn subscribe_revocations(&self) -> broadcast::Receiver<AssistRevocationEvent> {
        self.revocation_tx.subscribe()
    }

    /// Returns the atomic JSON persistence file path, if configured via [`Self::new`].
    pub fn storage_path(&self) -> Option<&Path> {
        self.storage_path.as_deref()
    }

    /// Returns the local 9-digit discovery identity and assist configuration.
    pub fn local_identity(&self) -> Result<AssistDeviceIdentity, FoundationError> {
        let anchor = self.require_identity()?;
        let persisted = self.persisted.lock().unwrap_or_else(|e| e.into_inner());
        Ok(AssistDeviceIdentity {
            device_id: anchor.device_id.clone(),
            nine_digit_code: anchor.nine_digit_code.clone(),
            spki_sha256: Some(anchor.spki_sha256.clone()),
            allow_assist: persisted.allow_assist,
            code_mode: persisted.code_mode,
        })
    }

    /// Updates `allow_assist` and `code_mode`, persisting atomically to disk.
    ///
    /// Disabling `allow_assist` or switching to [`AssistCodeMode::ManualOnly`] immediately
    /// invalidates any pending unredeemed temporary tickets.
    pub fn set_config(
        &self,
        allow_assist: bool,
        code_mode: AssistCodeMode,
    ) -> Result<AssistDeviceIdentity, FoundationError> {
        let anchor = self.require_identity()?;
        {
            let mut guard = self.persisted.lock().unwrap_or_else(|e| e.into_inner());
            let mut candidate = guard.clone();
            candidate.allow_assist = allow_assist;
            candidate.code_mode = code_mode;
            self.persist_state_locked(&candidate)?;
            *guard = candidate;
        }

        if !allow_assist || code_mode == AssistCodeMode::ManualOnly {
            let now = Utc::now();
            let mut runtime = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            for ticket in runtime.tickets.values_mut() {
                if ticket.state == AssistSessionState::Pending {
                    ticket.state = AssistSessionState::Revoked;
                    ticket.revocation_notified = true;
                    ticket.last_revocation_event = Some(AssistRevocationEvent {
                        assist_id: ticket.assist_id,
                        session_id: None,
                        controller_spki_sha256: None,
                        state: AssistSessionState::Revoked,
                        reason: "assist_config_disabled".to_string(),
                        occurred_at: now,
                    });
                }
            }
        }

        Ok(AssistDeviceIdentity {
            device_id: anchor.device_id.clone(),
            nine_digit_code: anchor.nine_digit_code.clone(),
            spki_sha256: Some(anchor.spki_sha256.clone()),
            allow_assist,
            code_mode,
        })
    }

    /// Creates a short-lived temporary remote-assist ticket.
    ///
    /// Defaults to least-privilege [`SessionPermission::view_only`] and
    /// [`DEFAULT_TICKET_DURATION_SECS`]. Never accepts or stores a static password backdoor.
    pub fn create_ticket(
        &self,
        allowed_permissions: Option<SessionPermission>,
        max_duration_secs: Option<u64>,
    ) -> Result<AssistCodeTicket, FoundationError> {
        self.create_ticket_at(allowed_permissions, max_duration_secs, Utc::now())
    }

    /// Deterministic clock variant of [`Self::create_ticket`].
    pub fn create_ticket_at(
        &self,
        allowed_permissions: Option<SessionPermission>,
        max_duration_secs: Option<u64>,
        now: DateTime<Utc>,
    ) -> Result<AssistCodeTicket, FoundationError> {
        let anchor = self.require_identity()?;
        {
            let persisted = self.persisted.lock().unwrap_or_else(|e| e.into_inner());
            if !persisted.allow_assist {
                return Err(FoundationError::Unauthorized(
                    "本机已关闭远程协助开关，拒绝签发临时协助票据".to_string(),
                ));
            }
            if persisted.code_mode != AssistCodeMode::Temporary {
                return Err(FoundationError::Unauthorized(
                    "当前远程协助模式为仅手动确认，拒绝签发临时协助码".to_string(),
                ));
            }
        }

        let duration_secs = max_duration_secs.unwrap_or(DEFAULT_TICKET_DURATION_SECS);
        if !(MIN_TICKET_DURATION_SECS..=MAX_TICKET_DURATION_SECS).contains(&duration_secs) {
            return Err(FoundationError::InvalidInput(format!(
                "协助票据有效期必须在 {MIN_TICKET_DURATION_SECS}..={MAX_TICKET_DURATION_SECS} 秒之间"
            )));
        }

        let mut permissions = allowed_permissions.unwrap_or_else(SessionPermission::view_only);
        if !permissions.view {
            permissions.input = false;
        }
        if !permissions.view && !permissions.input && !permissions.tools.has_any() {
            return Err(FoundationError::InvalidInput(
                "协助票据允许的权限集不能为空".to_string(),
            ));
        }

        let assist_id = Uuid::new_v4();
        let expires_at = now + ChronoDuration::seconds(duration_secs as i64);

        let mut runtime = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
        prune_pending_and_tombstones(&mut runtime.tickets, now);

        let live_count = runtime
            .tickets
            .values()
            .filter(|t| matches!(t.state, AssistSessionState::Pending | AssistSessionState::Active))
            .count();
        if live_count >= MAX_ACTIVE_TICKETS {
            return Err(FoundationError::InvalidInput(
                "当前活跃或待使用的远程协助票据数量已达上限".to_string(),
            ));
        }

        // Guarantee fresh CSPRNG code does not collide with any currently tracked ticket.
        let mut temp_code = generate_temp_code();
        for _ in 0..8 {
            let collides = runtime.tickets.values().any(|existing| {
                let h = hash_temp_code(&existing.temp_code_salt, &temp_code);
                constant_time_eq(&h, &existing.temp_code_hash)
            });
            if !collides {
                break;
            }
            temp_code = generate_temp_code();
        }
        let salt = *Uuid::new_v4().as_bytes();
        let temp_code_hash = hash_temp_code(&salt, &temp_code);

        runtime.tickets.insert(
            assist_id,
            TicketRecord {
                assist_id,
                temp_code_salt: salt,
                temp_code_hash,
                created_at: now,
                expires_at,
                max_duration_secs: duration_secs,
                allowed_permissions: permissions,
                state: AssistSessionState::Pending,
                session_id: None,
                controller_device_id: None,
                controller_spki_sha256: None,
                controller_name: None,
                redeemed_at: None,
                session_expires_at: None,
                revocation_notified: false,
                last_revocation_event: None,
            },
        );

        Ok(AssistCodeTicket {
            assist_id,
            device_id: anchor.device_id.clone(),
            nine_digit_code: anchor.nine_digit_code.clone(),
            temp_code,
            expires_at,
            allowed_permissions: permissions,
            max_duration_secs: duration_secs,
        })
    }

    /// Redeems `(nine_digit_code, temp_code, controller_spki_sha256)` into a single-use
    /// SPKI-bound [`SessionGrant`].
    pub fn redeem_ticket(
        &self,
        nine_digit_code: &str,
        temp_code: &str,
        controller_spki_sha256: &str,
    ) -> Result<AssistRedeemResponse, FoundationError> {
        self.redeem_ticket_at(nine_digit_code, temp_code, controller_spki_sha256, Utc::now())
    }

    /// Deterministic clock variant of [`Self::redeem_ticket`].
    pub fn redeem_ticket_at(
        &self,
        nine_digit_code: &str,
        temp_code: &str,
        controller_spki_sha256: &str,
        now: DateTime<Utc>,
    ) -> Result<AssistRedeemResponse, FoundationError> {
        let req = AssistRedeemRequest {
            nine_digit_code: nine_digit_code.to_string(),
            temp_code: temp_code.to_string(),
            controller_device_id: "assist-controller".to_string(),
            controller_spki_sha256: controller_spki_sha256.to_string(),
            controller_name: "Remote Assist Controller".to_string(),
        };
        self.redeem_request_at(&req, now)
    }

    /// Redeems an [`AssistRedeemRequest`] into a single-use SPKI-bound [`SessionGrant`].
    pub fn redeem_request(
        &self,
        req: &AssistRedeemRequest,
    ) -> Result<AssistRedeemResponse, FoundationError> {
        self.redeem_request_at(req, Utc::now())
    }

    /// Deterministic clock variant of [`Self::redeem_request`].
    pub fn redeem_request_at(
        &self,
        req: &AssistRedeemRequest,
        now: DateTime<Utc>,
    ) -> Result<AssistRedeemResponse, FoundationError> {
        let anchor = self.require_identity()?;
        {
            let persisted = self.persisted.lock().unwrap_or_else(|e| e.into_inner());
            if !persisted.allow_assist {
                return Err(FoundationError::Unauthorized(
                    "本机已关闭远程协助开关，拒绝兑换协助票据".to_string(),
                ));
            }
            if persisted.code_mode != AssistCodeMode::Temporary {
                return Err(FoundationError::Unauthorized(
                    "当前远程协助模式为仅手动确认，拒绝使用临时协助码兑换".to_string(),
                ));
            }
        }

        // Strict SPKI requirement: 9-digit code + temp code alone can never produce an unbound grant.
        let controller_spki = normalize_spki_sha256(&req.controller_spki_sha256)?;
        let controller_device_id = if req.controller_device_id.trim().is_empty() {
            "assist-controller".to_string()
        } else {
            validate_non_empty_id(&req.controller_device_id, "controller_device_id")?
        };
        let controller_name = if req.controller_name.trim().is_empty() {
            "Remote Assist Controller".to_string()
        } else {
            validate_display_text(&req.controller_name, "controller_name", MAX_DISPLAY_NAME_LEN)?
        };

        let mut runtime = self.runtime.lock().unwrap_or_else(|e| e.into_inner());

        // Enforce per-SPKI and global brute-force cooldown BEFORE checking ticket secrets.
        check_rate_limit(&mut runtime, &controller_spki, now)?;

        let normalized_9d = match normalize_nine_digit_code(&req.nine_digit_code) {
            Ok(code) => code,
            Err(_) => {
                record_failed_attempt(
                    &mut runtime,
                    &controller_spki,
                    now,
                    self.max_failed_attempts,
                    self.cooldown_secs,
                );
                return Err(FoundationError::Unauthorized(
                    "9 位设备码或临时协助码无效".to_string(),
                ));
            }
        };
        if !constant_time_eq(
            normalized_9d.as_bytes(),
            anchor.nine_digit_code.as_bytes(),
        ) {
            record_failed_attempt(
                &mut runtime,
                &controller_spki,
                now,
                self.max_failed_attempts,
                self.cooldown_secs,
            );
            return Err(FoundationError::Unauthorized(
                "9 位设备码或临时协助码无效".to_string(),
            ));
        }

        let normalized_temp = match normalize_temp_code(&req.temp_code) {
            Ok(code) => code,
            Err(_) => {
                record_failed_attempt(
                    &mut runtime,
                    &controller_spki,
                    now,
                    self.max_failed_attempts,
                    self.cooldown_secs,
                );
                return Err(FoundationError::Unauthorized(
                    "9 位设备码或临时协助码无效".to_string(),
                ));
            }
        };

        // Mark any expired Pending tickets first.
        for ticket in runtime.tickets.values_mut() {
            if ticket.state == AssistSessionState::Pending && now >= ticket.expires_at {
                ticket.state = AssistSessionState::Expired;
                ticket.revocation_notified = true;
            }
        }

        // Constant-time scan across all tracked tickets to avoid leaking which entry matched.
        let mut matched_id: Option<Uuid> = None;
        for (&id, ticket) in runtime.tickets.iter() {
            let candidate_hash = hash_temp_code(&ticket.temp_code_salt, &normalized_temp);
            if constant_time_eq(&candidate_hash, &ticket.temp_code_hash) {
                matched_id = Some(id);
            }
        }

        let Some(assist_id) = matched_id else {
            record_failed_attempt(
                &mut runtime,
                &controller_spki,
                now,
                self.max_failed_attempts,
                self.cooldown_secs,
            );
            return Err(FoundationError::Unauthorized(
                "9 位设备码或临时协助码无效".to_string(),
            ));
        };

        let ticket_state = runtime
            .tickets
            .get(&assist_id)
            .expect("matched ticket exists")
            .state;

        match ticket_state {
            AssistSessionState::Pending => {
                let ticket = runtime
                    .tickets
                    .get_mut(&assist_id)
                    .expect("matched ticket exists");
                if now >= ticket.expires_at {
                    ticket.state = AssistSessionState::Expired;
                    ticket.revocation_notified = true;
                    record_failed_attempt(
                        &mut runtime,
                        &controller_spki,
                        now,
                        self.max_failed_attempts,
                        self.cooldown_secs,
                    );
                    return Err(FoundationError::Unauthorized(
                        "临时协助票据已过期".to_string(),
                    ));
                }

                let session_id = Uuid::new_v4();
                let grant_token = format!(
                    "lpa_{}{}",
                    Uuid::new_v4().simple(),
                    Uuid::new_v4().simple()
                );
                let session_expires_at =
                    (now + ChronoDuration::seconds(ticket.max_duration_secs as i64))
                        .min(ticket.expires_at);

                ticket.state = AssistSessionState::Active;
                ticket.session_id = Some(session_id);
                ticket.controller_device_id = Some(controller_device_id);
                ticket.controller_spki_sha256 = Some(controller_spki.clone());
                ticket.controller_name = Some(controller_name);
                ticket.redeemed_at = Some(now);
                ticket.session_expires_at = Some(session_expires_at);

                let allowed_permissions = ticket.allowed_permissions;

                // Reset per-SPKI failure counter on legitimate redemption.
                runtime.spki_rate_limits.remove(&controller_spki);

                let grant = SessionGrant {
                    session_id,
                    target_device_id: anchor.device_id.clone(),
                    token: grant_token,
                    expires_at: session_expires_at,
                    candidates: Vec::new(),
                    controller_spki_sha256: Some(controller_spki),
                    allowed_permissions,
                    revoked: false,
                };

                Ok(AssistRedeemResponse {
                    assist_id,
                    target_device_id: anchor.device_id.clone(),
                    target_spki_sha256: Some(anchor.spki_sha256.clone()),
                    grant,
                })
            }
            AssistSessionState::Active => {
                record_failed_attempt(
                    &mut runtime,
                    &controller_spki,
                    now,
                    self.max_failed_attempts,
                    self.cooldown_secs,
                );
                Err(FoundationError::Unauthorized(
                    "临时协助码已被兑换（单次票据拒绝重放）".to_string(),
                ))
            }
            AssistSessionState::Revoked => {
                record_failed_attempt(
                    &mut runtime,
                    &controller_spki,
                    now,
                    self.max_failed_attempts,
                    self.cooldown_secs,
                );
                Err(FoundationError::Revoked(
                    "临时协助票据已被撤销".to_string(),
                ))
            }
            AssistSessionState::Expired => {
                record_failed_attempt(
                    &mut runtime,
                    &controller_spki,
                    now,
                    self.max_failed_attempts,
                    self.cooldown_secs,
                );
                Err(FoundationError::Unauthorized(
                    "临时协助票据已过期".to_string(),
                ))
            }
        }
    }

    /// Manually revokes a pending or active remote-assist ticket and immediately disconnects
    /// any active session via the bound [`SessionAuthority`] and revocation callback.
    pub async fn revoke_ticket(
        &self,
        assist_id: Uuid,
    ) -> Result<AssistRevocationEvent, FoundationError> {
        self.revoke_ticket_with_reason(assist_id, "manual_revoke")
            .await
    }

    /// Manually revokes a remote-assist ticket with an explicit audit reason.
    pub async fn revoke_ticket_with_reason(
        &self,
        assist_id: Uuid,
        reason: &str,
    ) -> Result<AssistRevocationEvent, FoundationError> {
        let clean_reason = if reason.trim().is_empty() {
            "manual_revoke".to_string()
        } else {
            reason.trim().to_string()
        };
        let now = Utc::now();

        let (event, should_notify, spki_to_revoke) = {
            let mut runtime = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            let ticket = runtime.tickets.get_mut(&assist_id).ok_or_else(|| {
                FoundationError::InvalidInput("未找到指定的远程协助票据".to_string())
            })?;

            if ticket.state == AssistSessionState::Revoked && ticket.revocation_notified {
                let existing = ticket
                    .last_revocation_event
                    .clone()
                    .unwrap_or(AssistRevocationEvent {
                        assist_id,
                        session_id: ticket.session_id,
                        controller_spki_sha256: ticket.controller_spki_sha256.clone(),
                        state: AssistSessionState::Revoked,
                        reason: clean_reason,
                        occurred_at: now,
                    });
                (existing, false, None)
            } else {
                let spki = ticket.controller_spki_sha256.clone();
                let event = AssistRevocationEvent {
                    assist_id,
                    session_id: ticket.session_id,
                    controller_spki_sha256: spki.clone(),
                    state: AssistSessionState::Revoked,
                    reason: clean_reason,
                    occurred_at: now,
                };
                ticket.state = AssistSessionState::Revoked;
                ticket.revocation_notified = true;
                ticket.last_revocation_event = Some(event.clone());
                (event, true, spki)
            }
        };

        if should_notify {
            self.dispatch_revocation(&event, spki_to_revoke.as_deref())
                .await?;
        }
        Ok(event)
    }

    /// Immediately revokes all currently active remote-assist sessions (e.g., when disabling
    /// remote assist globally).
    pub async fn revoke_all_active_sessions(
        &self,
        reason: &str,
    ) -> Result<Vec<AssistRevocationEvent>, FoundationError> {
        let clean_reason = if reason.trim().is_empty() {
            "assist_revoked_all".to_string()
        } else {
            reason.trim().to_string()
        };
        let now = Utc::now();

        let pending_revocations: Vec<(AssistRevocationEvent, Option<String>)> = {
            let mut runtime = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            let mut list = Vec::new();
            for ticket in runtime.tickets.values_mut() {
                if ticket.state == AssistSessionState::Active && !ticket.revocation_notified {
                    let spki = ticket.controller_spki_sha256.clone();
                    let event = AssistRevocationEvent {
                        assist_id: ticket.assist_id,
                        session_id: ticket.session_id,
                        controller_spki_sha256: spki.clone(),
                        state: AssistSessionState::Revoked,
                        reason: clean_reason.clone(),
                        occurred_at: now,
                    };
                    ticket.state = AssistSessionState::Revoked;
                    ticket.revocation_notified = true;
                    ticket.last_revocation_event = Some(event.clone());
                    list.push((event, spki));
                }
            }
            list
        };

        let mut first_err: Option<FoundationError> = None;
        let mut events = Vec::with_capacity(pending_revocations.len());
        for (event, spki) in pending_revocations {
            if let Err(err) = self.dispatch_revocation(&event, spki.as_deref()).await {
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
            events.push(event);
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(events)
    }

    /// Scans all tickets and active sessions against the current UTC wall clock, automatically
    /// revoking and kicking every expired active temporary session via
    /// [`SessionAuthority::revoke_session`] and any registered revocation/media callbacks.
    pub async fn reap_expired_sessions(
        &self,
    ) -> Result<Vec<AssistRevocationEvent>, FoundationError> {
        self.reap_expired_sessions_at(Utc::now()).await
    }

    /// Deterministic clock variant of [`Self::reap_expired_sessions`].
    pub async fn reap_expired_sessions_at(
        &self,
        now: DateTime<Utc>,
    ) -> Result<Vec<AssistRevocationEvent>, FoundationError> {
        let to_revoke: Vec<(AssistRevocationEvent, Option<String>)> = {
            let mut runtime = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            let mut expired_active = Vec::new();

            for ticket in runtime.tickets.values_mut() {
                match ticket.state {
                    AssistSessionState::Pending if now >= ticket.expires_at => {
                        ticket.state = AssistSessionState::Expired;
                        ticket.revocation_notified = true;
                    }
                    AssistSessionState::Active => {
                        let deadline = ticket.session_expires_at.unwrap_or(ticket.expires_at);
                        if now >= deadline && !ticket.revocation_notified {
                            let spki = ticket.controller_spki_sha256.clone();
                            let event = AssistRevocationEvent {
                                assist_id: ticket.assist_id,
                                session_id: ticket.session_id,
                                controller_spki_sha256: spki.clone(),
                                state: AssistSessionState::Expired,
                                reason: "assist_session_expired".to_string(),
                                occurred_at: now,
                            };
                            ticket.state = AssistSessionState::Expired;
                            ticket.revocation_notified = true;
                            ticket.last_revocation_event = Some(event.clone());
                            expired_active.push((event, spki));
                        }
                    }
                    _ => {}
                }
            }

            prune_pending_and_tombstones(&mut runtime.tickets, now);
            expired_active
        };

        let mut first_err: Option<FoundationError> = None;
        let mut events = Vec::with_capacity(to_revoke.len());
        for (event, spki) in to_revoke {
            if let Err(err) = self.dispatch_revocation(&event, spki.as_deref()).await {
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
            events.push(event);
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(events)
    }

    /// Spawns a lifecycle-owned background Tokio task that periodically drives
    /// [`Self::reap_expired_sessions`].
    ///
    /// Dropping the returned [`AssistReaperHandle`] immediately triggers its `watch::Sender<bool>`
    /// stop guard and aborts the background task cleanly.
    pub fn spawn_expiry_reaper(self: &Arc<Self>, interval: StdDuration) -> AssistReaperHandle {
        let module = Arc::downgrade(self);
        let tick_interval = interval.max(StdDuration::from_millis(50));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let (stopped_tx, stopped_rx) = watch::channel(false);

        let task = tokio::spawn(async move {
            struct StoppedGuard(watch::Sender<bool>);
            impl Drop for StoppedGuard {
                fn drop(&mut self) {
                    let _ = self.0.send(true);
                }
            }
            let _stopped_guard = StoppedGuard(stopped_tx);

            let mut ticker = tokio::time::interval(tick_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            ticker.tick().await;
            loop {
                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = ticker.tick() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                        let Some(module) = module.upgrade() else {
                            break;
                        };
                        if let Err(err) = module.reap_expired_sessions().await {
                            tracing::warn!(error = %err, "Assist expiry reaper failed to revoke expired session");
                        }
                    }
                }
            }
        });

        AssistReaperHandle {
            shutdown_tx,
            stopped_rx,
            task: Some(task),
        }
    }

    /// Returns the lifecycle state of a tracked remote-assist ticket.
    pub fn ticket_state(&self, assist_id: Uuid) -> Option<AssistSessionState> {
        let runtime = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
        let ticket = runtime.tickets.get(&assist_id)?;
        let now = Utc::now();
        match ticket.state {
            AssistSessionState::Pending if now >= ticket.expires_at => {
                Some(AssistSessionState::Expired)
            }
            AssistSessionState::Active
                if now >= ticket.session_expires_at.unwrap_or(ticket.expires_at) =>
            {
                Some(AssistSessionState::Expired)
            }
            state => Some(state),
        }
    }

    /// Lists all currently active (non-expired, non-revoked) remote-assist sessions.
    pub fn list_active_sessions(&self) -> Vec<ActiveAssistSession> {
        let now = Utc::now();
        let runtime = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
        let mut active: Vec<ActiveAssistSession> = runtime
            .tickets
            .values()
            .filter_map(|ticket| {
                if ticket.state != AssistSessionState::Active {
                    return None;
                }
                let expires_at = ticket.session_expires_at.unwrap_or(ticket.expires_at);
                if now >= expires_at {
                    return None;
                }
                Some(ActiveAssistSession {
                    assist_id: ticket.assist_id,
                    session_id: ticket.session_id?,
                    controller_device_id: ticket.controller_device_id.clone()?,
                    controller_spki_sha256: ticket.controller_spki_sha256.clone()?,
                    controller_name: ticket.controller_name.clone()?,
                    allowed_permissions: ticket.allowed_permissions,
                    redeemed_at: ticket.redeemed_at?,
                    expires_at,
                    state: ticket.state,
                })
            })
            .collect();
        active.sort_by(|a, b| b.redeemed_at.cmp(&a.redeemed_at));
        active
    }

    /// Returns `true` if `session_id` belongs to a currently active, unexpired assist session.
    pub fn is_session_active(&self, session_id: Uuid) -> bool {
        let now = Utc::now();
        let runtime = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
        runtime.tickets.values().any(|ticket| {
            ticket.state == AssistSessionState::Active
                && ticket.session_id == Some(session_id)
                && now < ticket.session_expires_at.unwrap_or(ticket.expires_at)
        })
    }

    /// Lists all saved partner favorites (most recently added first).
    pub fn list_favorites(&self) -> Result<Vec<PartnerFavorite>, FoundationError> {
        let guard = self.persisted.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = guard.favorites.clone();
        out.sort_by(|a, b| {
            b.added_at
                .cmp(&a.added_at)
                .then_with(|| a.device_id.cmp(&b.device_id))
        });
        Ok(out)
    }

    /// Inserts or updates a saved partner favorite and persists atomically to JSON.
    pub fn upsert_favorite(
        &self,
        favorite: PartnerFavorite,
    ) -> Result<PartnerFavorite, FoundationError> {
        let clean_device_id = validate_non_empty_id(&favorite.device_id, "device_id")?;
        let clean_name = validate_display_text(&favorite.name, "name", MAX_DISPLAY_NAME_LEN)?;
        let clean_nine_digit = match favorite.nine_digit_code.as_deref() {
            Some(raw) if !raw.trim().is_empty() => Some(normalize_nine_digit_code(raw)?),
            _ => None,
        };
        let clean_spki = match favorite.spki_sha256.as_deref() {
            Some(raw) if !raw.trim().is_empty() => Some(normalize_spki_sha256(raw)?),
            _ => None,
        };
        let clean_remark = match favorite.remark.as_deref() {
            Some(raw) if !raw.trim().is_empty() => {
                Some(validate_display_text(raw, "remark", MAX_REMARK_LEN)?)
            }
            _ => None,
        };

        let normalized = PartnerFavorite {
            device_id: clean_device_id,
            nine_digit_code: clean_nine_digit,
            name: clean_name,
            remark: clean_remark,
            os: favorite.os,
            spki_sha256: clean_spki,
            added_at: favorite.added_at,
        };

        let mut guard = self.persisted.lock().unwrap_or_else(|e| e.into_inner());
        let mut candidate = guard.clone();
        candidate
            .favorites
            .retain(|item| item.device_id != normalized.device_id);
        candidate.favorites.push(normalized.clone());
        candidate.favorites.sort_by(|a, b| {
            b.added_at
                .cmp(&a.added_at)
                .then_with(|| a.device_id.cmp(&b.device_id))
        });
        self.persist_state_locked(&candidate)?;
        *guard = candidate;
        Ok(normalized)
    }

    /// Removes a saved partner favorite by `device_id` and persists atomically to JSON.
    pub fn remove_favorite(&self, device_id: &str) -> Result<bool, FoundationError> {
        let clean_device_id = validate_non_empty_id(device_id, "device_id")?;
        let mut guard = self.persisted.lock().unwrap_or_else(|e| e.into_inner());
        let before = guard.favorites.len();
        let mut candidate = guard.clone();
        candidate
            .favorites
            .retain(|item| item.device_id != clean_device_id);
        let removed = candidate.favorites.len() != before;
        if removed {
            self.persist_state_locked(&candidate)?;
            *guard = candidate;
        }
        Ok(removed)
    }

    /// Lists all saved user-defined device remarks (`device_id -> remark`).
    pub fn list_remarks(&self) -> Result<BTreeMap<String, String>, FoundationError> {
        let guard = self.persisted.lock().unwrap_or_else(|e| e.into_inner());
        Ok(guard
            .remarks
            .iter()
            .map(|(k, v)| (k.clone(), v.remark.clone()))
            .collect())
    }

    /// Looks up a single device remark by `device_id`.
    pub fn get_remark(&self, device_id: &str) -> Result<Option<String>, FoundationError> {
        let clean_device_id = validate_non_empty_id(device_id, "device_id")?;
        let guard = self.persisted.lock().unwrap_or_else(|e| e.into_inner());
        Ok(guard
            .remarks
            .get(&clean_device_id)
            .map(|record| record.remark.clone()))
    }

    /// Sets or updates a device remark and persists atomically to JSON.
    pub fn set_remark(
        &self,
        device_id: &str,
        remark: &str,
    ) -> Result<DeviceRemarkRecord, FoundationError> {
        let clean_device_id = validate_non_empty_id(device_id, "device_id")?;
        let clean_remark = validate_display_text(remark, "remark", MAX_REMARK_LEN)?;
        let record = DeviceRemarkRecord {
            device_id: clean_device_id.clone(),
            remark: clean_remark,
            updated_at: Utc::now(),
        };

        let mut guard = self.persisted.lock().unwrap_or_else(|e| e.into_inner());
        let mut candidate = guard.clone();
        candidate.remarks.insert(clean_device_id, record.clone());
        self.persist_state_locked(&candidate)?;
        *guard = candidate;
        Ok(record)
    }

    /// Removes a device remark and persists atomically to JSON.
    pub fn remove_remark(&self, device_id: &str) -> Result<bool, FoundationError> {
        let clean_device_id = validate_non_empty_id(device_id, "device_id")?;
        let mut guard = self.persisted.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.remarks.contains_key(&clean_device_id) {
            return Ok(false);
        }
        let mut candidate = guard.clone();
        candidate.remarks.remove(&clean_device_id);
        self.persist_state_locked(&candidate)?;
        *guard = candidate;
        Ok(true)
    }

    /// Requests a signed short-lived [`AccountTrustAssertion`] for this local device from the
    /// Control Server (`POST /api/v1/auth/trust-assertion`).
    pub async fn request_remote_trust_assertion(
        &self,
        server_url: &str,
        access_token: &str,
        target_device_id: Option<&str>,
        ttl_secs: Option<i64>,
    ) -> Result<AccountTrustAssertion, FoundationError> {
        let anchor = self.require_identity()?;
        fetch_remote_trust_assertion_with_client(
            &self.http,
            server_url,
            access_token,
            &anchor.device_id,
            &anchor.spki_sha256,
            target_device_id,
            ttl_secs,
        )
        .await
    }

    /// Verifies an [`AccountTrustAssertion`] using strict local clock/expiry/SPKI checks
    /// followed by fail-closed remote Control Server signature verification
    /// (`POST /api/v1/auth/trust-assertion/verify`).
    pub async fn verify_remote_trust_assertion(
        &self,
        server_url: &str,
        access_token: &str,
        assertion: &AccountTrustAssertion,
        expected_client_spki_sha256: &str,
    ) -> Result<VerifiedTrustAssertion, FoundationError> {
        self.verify_remote_trust_assertion_at(
            server_url,
            access_token,
            assertion,
            expected_client_spki_sha256,
            Utc::now(),
        )
        .await
    }

    /// Deterministic clock variant of [`Self::verify_remote_trust_assertion`].
    pub async fn verify_remote_trust_assertion_at(
        &self,
        server_url: &str,
        access_token: &str,
        assertion: &AccountTrustAssertion,
        expected_client_spki_sha256: &str,
        now: DateTime<Utc>,
    ) -> Result<VerifiedTrustAssertion, FoundationError> {
        let local_target = self.identity.as_ref().map(|a| a.device_id.as_str());
        self.verify_remote_trust_assertion_with_target(
            server_url,
            access_token,
            assertion,
            expected_client_spki_sha256,
            local_target,
            now,
        )
        .await
    }

    /// Verifies an [`AccountTrustAssertion`] against an explicit `expected_target_device_id`
    /// and clock timestamp `now`. Strictly fail-closed on any local, network, or remote error.
    pub async fn verify_remote_trust_assertion_with_target(
        &self,
        server_url: &str,
        access_token: &str,
        assertion: &AccountTrustAssertion,
        expected_client_spki_sha256: &str,
        expected_target_device_id: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<VerifiedTrustAssertion, FoundationError> {
        let base_url = normalize_base_url(server_url)
            .map_err(|err| FoundationError::InvalidInput(err.to_string()))?;
        let token = access_token.trim();
        if token.is_empty() {
            return Err(FoundationError::Unauthorized(
                "缺少控制服务器身份令牌，拒绝放行账号信任背书".to_string(),
            ));
        }

        // 1. Strict local structural, clock, expiry, account-hash, SPKI, and target-scope checks.
        if assertion.issuer.trim().is_empty()
            || assertion.account_id.trim().is_empty()
            || assertion.client_device_id.trim().is_empty()
            || assertion.signature.trim().is_empty()
        {
            return Err(FoundationError::Unauthorized(
                "账号信任背书缺少必要字段或签名".to_string(),
            ));
        }

        let expected_account_hash = compute_account_hash(&assertion.account_id);
        if assertion.account_hash.trim().is_empty()
            || !constant_time_eq(
                assertion.account_hash.as_bytes(),
                expected_account_hash.as_bytes(),
            )
        {
            return Err(FoundationError::Unauthorized(
                "账号信任背书账号摘要本地校验失败".to_string(),
            ));
        }

        if assertion.expires_at <= assertion.issued_at {
            return Err(FoundationError::Unauthorized(
                "账号信任背书有效时间窗口无效".to_string(),
            ));
        }
        if assertion.issued_at > now + ChronoDuration::seconds(ASSERTION_CLOCK_SKEW_SECS) {
            return Err(FoundationError::Unauthorized(
                "账号信任背书签发时间超前（本地时钟校验失败）".to_string(),
            ));
        }
        if assertion.is_expired(now) {
            return Err(FoundationError::Unauthorized(
                "账号信任背书已过期".to_string(),
            ));
        }

        let expected_spki_canonical = normalize_spki_sha256(expected_client_spki_sha256)?;
        if !verify_spki_sha256_constant_time(
            &assertion.client_spki_sha256,
            &expected_spki_canonical,
        ) {
            return Err(FoundationError::Unauthorized(
                "账号信任背书的主控端 SPKI 指纹与预期不匹配".to_string(),
            ));
        }

        let expected_target = expected_target_device_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        if let Some(ref bound_target) = assertion.target_device_id {
            let trimmed_bound = bound_target.trim();
            if trimmed_bound.is_empty() {
                return Err(FoundationError::Unauthorized(
                    "账号信任背书目标设备字段为空".to_string(),
                ));
            }
            if let Some(ref expected) = expected_target {
                if trimmed_bound != expected {
                    return Err(FoundationError::Unauthorized(
                        "账号信任背书的目标设备作用域与本机不匹配".to_string(),
                    ));
                }
            }
        }

        // 2. Fail-closed remote verification via Control Server `/api/v1/auth/trust-assertion/verify`.
        let payload = RemoteVerifyTrustAssertionRequest {
            assertion,
            expected_client_spki_sha256: assertion.client_spki_sha256.trim().to_string(),
            expected_target_device_id: expected_target.clone(),
        };

        let resp = self
            .http
            .post(format!("{base_url}/api/v1/auth/trust-assertion/verify"))
            .bearer_auth(token)
            .json(&payload)
            .send()
            .await
            .map_err(|err| {
                FoundationError::Transport(format!(
                    "控制服务器验签不可达，已 Fail-Closed 拒绝放行: {err}"
                ))
            })?;

        let status = resp.status();
        if !status.is_success() {
            let msg = parse_api_error_message(resp, status).await;
            return Err(FoundationError::Unauthorized(format!(
                "控制服务器拒绝账号信任背书 ({}): {msg}",
                status.as_u16()
            )));
        }

        let body = resp.bytes().await.map_err(|err| {
            FoundationError::Protocol(format!("读取控制服务器验签响应失败: {err}"))
        })?;
        let remote: RemoteVerifyTrustAssertionResponse =
            serde_json::from_slice(&body).map_err(|err| {
                FoundationError::Protocol(format!("解析控制服务器验签响应失败: {err}"))
            })?;

        // 3. Defense-in-depth cross-check of remote response against submitted assertion.
        if !remote.valid {
            return Err(FoundationError::Unauthorized(
                "控制服务器返回账号信任背书无效".to_string(),
            ));
        }
        if remote.account_id != assertion.account_id
            || !constant_time_eq(
                remote.account_hash.as_bytes(),
                expected_account_hash.as_bytes(),
            )
            || remote.client_device_id != assertion.client_device_id
            || !verify_spki_sha256_constant_time(
                &remote.client_spki_sha256,
                &expected_spki_canonical,
            )
            || now >= remote.expires_at
        {
            return Err(FoundationError::Unauthorized(
                "控制服务器验签返回字段与背书声明不一致，已拒绝放行".to_string(),
            ));
        }
        if let (Some(ref expected), Some(ref resp_target)) =
            (&expected_target, &remote.target_device_id)
        {
            if resp_target.trim() != expected {
                return Err(FoundationError::Unauthorized(
                    "控制服务器验签返回的目标设备作用域不匹配".to_string(),
                ));
            }
        }

        Ok(VerifiedTrustAssertion {
            account_id: remote.account_id,
            account_hash: remote.account_hash,
            client_device_id: remote.client_device_id,
            client_spki_sha256: expected_spki_canonical,
            target_device_id: remote.target_device_id,
            expires_at: remote.expires_at,
        })
    }

    fn require_identity(&self) -> Result<&LocalIdentityAnchor, FoundationError> {
        self.identity.as_ref().ok_or_else(|| {
            FoundationError::Unsupported("远程协助模块尚未初始化设备身份".to_string())
        })
    }

    fn persist_state_locked(&self, state: &PersistedAssistState) -> Result<(), FoundationError> {
        let Some(ref path) = self.storage_path else {
            return Ok(());
        };
        write_persisted_state_atomic(path, state)
    }

    async fn dispatch_revocation(
        &self,
        event: &AssistRevocationEvent,
        spki_to_revoke: Option<&str>,
    ) -> Result<(), FoundationError> {
        let mut auth_result = Ok(());
        if let (Some(session_id), Some(spki)) = (
            event.session_id,
            spki_to_revoke.map(str::trim).filter(|s| !s.is_empty()),
        ) {
            let media_cb = self
                .media_revocation_callback
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if let Some(cb) = media_cb {
                cb(session_id, spki, &event.reason);
            }

            let authority = self
                .session_authority
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if let Some(auth) = authority {
                auth_result = auth.revoke_session(session_id, spki, &event.reason).await;
            }
        }

        let callback = self
            .revocation_callback
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(cb) = callback {
            cb(event.clone());
        }
        let _ = self.revocation_tx.send(event.clone());

        auth_result
    }
}

/// Standalone helper calling Control Server `POST /api/v1/auth/trust-assertion` to obtain a
/// signed short-lived [`AccountTrustAssertion`].
pub async fn fetch_remote_trust_assertion(
    server_url: &str,
    access_token: &str,
    client_device_id: &str,
    client_spki_sha256: &str,
    target_device_id: Option<&str>,
    ttl_secs: Option<i64>,
) -> Result<AccountTrustAssertion, FoundationError> {
    let http = build_http_client();
    fetch_remote_trust_assertion_with_client(
        &http,
        server_url,
        access_token,
        client_device_id,
        client_spki_sha256,
        target_device_id,
        ttl_secs,
    )
    .await
}

async fn fetch_remote_trust_assertion_with_client(
    http: &reqwest::Client,
    server_url: &str,
    access_token: &str,
    client_device_id: &str,
    client_spki_sha256: &str,
    target_device_id: Option<&str>,
    ttl_secs: Option<i64>,
) -> Result<AccountTrustAssertion, FoundationError> {
    let base_url = normalize_base_url(server_url)
        .map_err(|err| FoundationError::InvalidInput(err.to_string()))?;
    let token = access_token.trim();
    if token.is_empty() {
        return Err(FoundationError::Unauthorized(
            "缺少控制服务器身份令牌，无法签发账号信任背书".to_string(),
        ));
    }
    let clean_device_id = validate_non_empty_id(client_device_id, "client_device_id")?;
    let canonical_spki = normalize_spki_sha256(client_spki_sha256)?;
    let clean_target = match target_device_id {
        Some(raw) if !raw.trim().is_empty() => {
            Some(validate_non_empty_id(raw, "target_device_id")?)
        }
        _ => None,
    };
    if let Some(ttl) = ttl_secs {
        if ttl <= 0 {
            return Err(FoundationError::InvalidInput(
                "ttl_secs 必须为正整数".to_string(),
            ));
        }
    }

    let req_payload = RemoteIssueTrustAssertionRequest {
        client_device_id: &clean_device_id,
        client_spki_sha256: &canonical_spki,
        target_device_id: clean_target.as_deref(),
        ttl_secs,
    };

    let resp = http
        .post(format!("{base_url}/api/v1/auth/trust-assertion"))
        .bearer_auth(token)
        .json(&req_payload)
        .send()
        .await
        .map_err(|err| {
            FoundationError::Transport(format!("请求控制服务器签发账号信任背书失败: {err}"))
        })?;

    let status = resp.status();
    if !status.is_success() {
        let msg = parse_api_error_message(resp, status).await;
        return Err(FoundationError::Unauthorized(format!(
            "控制服务器拒绝签发账号信任背书 ({}): {msg}",
            status.as_u16()
        )));
    }

    let body = resp.bytes().await.map_err(|err| {
        FoundationError::Protocol(format!("读取账号信任背书响应失败: {err}"))
    })?;
    let assertion: AccountTrustAssertion = serde_json::from_slice(&body).map_err(|err| {
        FoundationError::Protocol(format!("解析账号信任背书 JSON 失败: {err}"))
    })?;

    // Locally sanity-check issued assertion before handing it to callers.
    if assertion.signature.trim().is_empty()
        || assertion.account_id.trim().is_empty()
        || assertion.client_device_id != clean_device_id
        || !verify_spki_sha256_constant_time(&assertion.client_spki_sha256, &canonical_spki)
        || assertion.expires_at <= assertion.issued_at
        || assertion.is_expired(Utc::now())
    {
        return Err(FoundationError::Protocol(
            "控制服务器返回的账号信任背书结构或绑定不一致".to_string(),
        ));
    }
    let expected_hash = compute_account_hash(&assertion.account_id);
    if !constant_time_eq(assertion.account_hash.as_bytes(), expected_hash.as_bytes()) {
        return Err(FoundationError::Protocol(
            "控制服务器返回的账号信任背书账号摘要不一致".to_string(),
        ));
    }

    Ok(assertion)
}

#[derive(Serialize)]
struct RemoteIssueTrustAssertionRequest<'a> {
    client_device_id: &'a str,
    client_spki_sha256: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_device_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ttl_secs: Option<i64>,
}

#[derive(Serialize)]
struct RemoteVerifyTrustAssertionRequest<'a> {
    assertion: &'a AccountTrustAssertion,
    expected_client_spki_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    expected_target_device_id: Option<String>,
}

#[derive(Deserialize)]
struct RemoteVerifyTrustAssertionResponse {
    valid: bool,
    account_id: String,
    account_hash: String,
    client_device_id: String,
    client_spki_sha256: String,
    #[serde(default)]
    target_device_id: Option<String>,
    expires_at: DateTime<Utc>,
}

#[derive(Deserialize)]
struct ApiErrorBody {
    error: String,
}

async fn parse_api_error_message(resp: reqwest::Response, status: StatusCode) -> String {
    resp.json::<ApiErrorBody>()
        .await
        .map(|p| p.error)
        .unwrap_or_else(|_| format!("HTTP {}", status.as_u16()))
}

fn build_http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(StdDuration::from_secs(10))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

fn generate_temp_code() -> String {
    // Mix two OS-CSPRNG UUIDv4 values through SHA-256 and consume 5 bits per char
    // over the 32-character alphabet (zero modulo bias).
    let mut hasher = Sha256::new();
    hasher.update(Uuid::new_v4().as_bytes());
    hasher.update(Uuid::new_v4().as_bytes());
    let digest = hasher.finalize();

    let mut code = String::with_capacity(ASSIST_TEMP_CODE_LEN);
    for &byte in digest.iter().take(ASSIST_TEMP_CODE_LEN) {
        let idx = (byte & 0x1F) as usize;
        code.push(TEMP_CODE_ALPHABET[idx] as char);
    }
    code
}

fn hash_temp_code(salt: &[u8; 16], normalized_code: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"linkpulse-assist-temp-code-v1\0");
    hasher.update(salt);
    hasher.update(normalized_code.as_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest[..32]);
    out
}

fn check_rate_limit(
    runtime: &mut AssistRuntimeState,
    controller_spki: &str,
    now: DateTime<Utc>,
) -> Result<(), FoundationError> {
    if let Some(until) = runtime.global_rate_limit.cooldown_until {
        if now < until {
            return Err(FoundationError::Unauthorized(
                "远程协助试错次数过多，已触发全局冷却限流，请稍后再试".to_string(),
            ));
        }
        runtime.global_rate_limit.cooldown_until = None;
        runtime.global_rate_limit.failed_attempts = 0;
    }

    if let Some(entry) = runtime.spki_rate_limits.get_mut(controller_spki) {
        if let Some(until) = entry.cooldown_until {
            if now < until {
                return Err(FoundationError::Unauthorized(
                    "临时协助码错误次数过多，已进入冷却限流期，请稍后再试".to_string(),
                ));
            }
            entry.cooldown_until = None;
            entry.failed_attempts = 0;
        }
    }
    Ok(())
}

fn record_failed_attempt(
    runtime: &mut AssistRuntimeState,
    controller_spki: &str,
    now: DateTime<Utc>,
    max_failed_attempts: u32,
    cooldown_secs: i64,
) {
    if runtime.spki_rate_limits.len() >= MAX_RATE_LIMIT_ENTRIES
        && !runtime.spki_rate_limits.contains_key(controller_spki)
    {
        let cutoff = now - ChronoDuration::seconds(cooldown_secs.max(60));
        runtime.spki_rate_limits.retain(|_, entry| {
            entry.cooldown_until.is_some_and(|until| until > now) || entry.last_seen > cutoff
        });
        while runtime.spki_rate_limits.len() >= MAX_RATE_LIMIT_ENTRIES {
            let oldest = runtime
                .spki_rate_limits
                .iter()
                .min_by_key(|(_, e)| e.last_seen)
                .map(|(k, _)| k.clone());
            match oldest {
                Some(k) => {
                    runtime.spki_rate_limits.remove(&k);
                }
                None => break,
            }
        }
    }

    let entry = runtime
        .spki_rate_limits
        .entry(controller_spki.to_string())
        .or_default();
    if entry.cooldown_until.is_some_and(|until| now >= until) {
        entry.cooldown_until = None;
        entry.failed_attempts = 0;
    }
    entry.last_seen = now;
    entry.failed_attempts = entry.failed_attempts.saturating_add(1);
    if entry.failed_attempts >= max_failed_attempts {
        entry.cooldown_until = Some(now + ChronoDuration::seconds(cooldown_secs));
    }

    // Global anti-distributed-brute-force guard across rotating SPKIs.
    let global_max = max_failed_attempts.saturating_mul(4).max(max_failed_attempts);
    let global = &mut runtime.global_rate_limit;
    if global.cooldown_until.is_some_and(|until| now >= until)
        || (now - global.last_seen) > ChronoDuration::seconds(cooldown_secs.max(60))
    {
        global.cooldown_until = None;
        global.failed_attempts = 0;
    }
    global.last_seen = now;
    global.failed_attempts = global.failed_attempts.saturating_add(1);
    if global.failed_attempts >= global_max {
        global.cooldown_until = Some(now + ChronoDuration::seconds(cooldown_secs));
    }
}

fn prune_pending_and_tombstones(tickets: &mut HashMap<Uuid, TicketRecord>, now: DateTime<Utc>) {
    for ticket in tickets.values_mut() {
        if ticket.state == AssistSessionState::Pending && now >= ticket.expires_at {
            ticket.state = AssistSessionState::Expired;
            ticket.revocation_notified = true;
        }
    }

    let tombstone_count = tickets
        .values()
        .filter(|t| {
            matches!(
                t.state,
                AssistSessionState::Expired | AssistSessionState::Revoked
            ) && t.revocation_notified
        })
        .count();

    if tombstone_count > MAX_TOMBSTONE_TICKETS {
        let mut tombstones: Vec<(Uuid, DateTime<Utc>)> = tickets
            .iter()
            .filter(|(_, t)| {
                matches!(
                    t.state,
                    AssistSessionState::Expired | AssistSessionState::Revoked
                ) && t.revocation_notified
            })
            .map(|(&id, t)| (id, t.created_at))
            .collect();
        tombstones.sort_by_key(|(_, created_at)| *created_at);
        let to_drop = tombstone_count - MAX_TOMBSTONE_TICKETS;
        for (id, _) in tombstones.into_iter().take(to_drop) {
            tickets.remove(&id);
        }
    }
}

fn validate_non_empty_id(raw: &str, field: &str) -> Result<String, FoundationError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_DEVICE_ID_LEN {
        return Err(FoundationError::InvalidInput(format!(
            "{field} 不能为空且长度不得超过 {MAX_DEVICE_ID_LEN} 字符"
        )));
    }
    if trimmed.bytes().any(|b| b.is_ascii_control()) {
        return Err(FoundationError::InvalidInput(format!(
            "{field} 包含非法控制字符"
        )));
    }
    Ok(trimmed.to_string())
}

fn validate_display_text(
    raw: &str,
    field: &str,
    max_chars: usize,
) -> Result<String, FoundationError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(FoundationError::InvalidInput(format!("{field} 不能为空")));
    }
    if trimmed.chars().count() > max_chars {
        return Err(FoundationError::InvalidInput(format!(
            "{field} 长度不得超过 {max_chars} 个字符"
        )));
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(FoundationError::InvalidInput(format!(
            "{field} 包含非法控制字符"
        )));
    }
    Ok(trimmed.to_string())
}

fn load_persisted_state(path: &Path) -> Result<PersistedAssistState, FoundationError> {
    let raw = fs::read_to_string(path)
        .map_err(|err| FoundationError::Io(format!("读取远程协助持久化文件失败: {err}")))?;
    serde_json::from_str::<PersistedAssistState>(&raw)
        .map_err(|err| FoundationError::Protocol(format!("解析远程协助持久化 JSON 失败: {err}")))
}

fn write_persisted_state_atomic(
    path: &Path,
    state: &PersistedAssistState,
) -> Result<(), FoundationError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|err| {
                FoundationError::Io(format!("创建远程协助数据目录失败: {err}"))
            })?;
        }
    }

    let serialized = serde_json::to_string_pretty(state)
        .map_err(|err| FoundationError::Internal(format!("序列化远程协助状态失败: {err}")))?;
    let unique = Uuid::new_v4().simple().to_string();
    let tmp_name = match path.file_name().and_then(|n| n.to_str()) {
        Some(name) => format!("{name}.tmp.{}.{unique}", std::process::id()),
        None => format!("{ASSIST_STATE_FILENAME}.tmp.{}.{unique}", std::process::id()),
    };
    let tmp_path = path.with_file_name(tmp_name);

    {
        let mut file = fs::File::create(&tmp_path)
            .map_err(|err| FoundationError::Io(format!("创建远程协助临时文件失败: {err}")))?;
        file.write_all(serialized.as_bytes())
            .map_err(|err| FoundationError::Io(format!("写入远程协助临时文件失败: {err}")))?;
        file.sync_all()
            .map_err(|err| FoundationError::Io(format!("同步远程协助临时文件失败: {err}")))?;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
    }

    if let Err(err) = replace_file_atomic(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(FoundationError::Io(format!(
            "原子替换远程协助持久化文件失败: {err}"
        )));
    }
    Ok(())
}
