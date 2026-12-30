use std::{
    collections::{HashMap, VecDeque},
    fmt::Write as _,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};

use axum::{
    extract::{connect_info::ConnectInfo, Path, State},
    http::{Extensions, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use bytes::Bytes;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use linkpulse_proto::{
    DeviceOs, EncryptedOtpEnvelope, HostCapabilities, LanHostBanner, LanPairDecision,
    LanPairRequest, LanPairRequestResponse, LanPairStatus, LanPairStatusResponse, LanRedeemRequest,
    LanRedeemResponse, LanTrustCodeTicket, LinkPulsePermission, PermissionPreset, RemoteAuthPolicy,
    BUS_ALPN_H2, DEFAULT_LINKPULSE_HTTPS_PORT, DEFAULT_LINKPULSE_HTTP_PORT,
    DEFAULT_LINKPULSE_LAN_CTRL_PORT, HOST_CONTRACT_VERSION,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot},
    task::JoinHandle,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use uuid::Uuid;

use crate::{
    auth_policy::{AccountDirectoryProvider, AuthDecision, AuthGate, AuthGateError},
    business::default_tool_capabilities,
    foundation::{
        bus::{
            h2_send_bytes_and_finish, serve_unified_tls_h2_connection, BusServer, BusServerConfig,
            BusServerHandle, ConnectionAdmissionLimiter, BUS_MAX_GLOBAL_CONNECTIONS,
            BUS_MAX_PER_IP_CONNECTIONS, HANDSHAKE_TIMEOUT,
        },
        tls::{
            extract_peer_spki_sha256, normalize_spki_sha256, parse_identity_cert_and_key,
            ring_crypto_provider, tls_server_name, verify_spki_sha256_constant_time,
            verify_tls13_h2_negotiated, BusTlsClientConfig, BusTlsServerConfig,
            SpkiClientCertVerifier,
        },
        BusinessRegistry, SessionAuthority, TransferSink,
    },
    host_control::{HostControlContract, HostControlError},
    trust_store::{
        compute_spki_sha256_id_from_cert_pem, TrustOrigin, TrustStore, TrustedControllerRecord,
    },
};

/// Anti-DoS cap on concurrent unreviewed incoming pairing requests.
pub const MAX_PENDING_PAIR_REQUESTS: usize = 3;
/// Lifetime of an interactive LAN SAS pairing request (seconds).
pub const PAIR_REQUEST_TTL_SECS: i64 = 60;
/// Lifetime of a host-issued 6-digit trust code / QR URI (seconds).
pub const TRUST_CODE_TTL_SECS: i64 = 180;
/// Maximum consecutive failed trust-code / rejected pair attempts before cooldown.
pub const MAX_FAILED_PAIR_ATTEMPTS: u32 = 3;
/// Cooldown duration (seconds) triggered after exceeding [`MAX_FAILED_PAIR_ATTEMPTS`].
pub const PAIR_COOLDOWN_SECS: i64 = 60;
/// Algorithm identifier for RSA-OAEP-SHA256 + AES-256-GCM hybrid OTP envelopes injected by desktop/stream layers.
pub const RSA_OAEP_HYBRID_OTP_ALG: &str = "rsa-oaep-sha256-aes256gcm-v1";
/// Upper bound on tracked per-IP and per-SPKI rate limiter entries to prevent unbounded memory growth.
pub const MAX_LIMITER_ENTRIES: usize = 1024;

const SHA256_OTP_CIPHER_ALG: &str = "sha256-ctr-hmac-v1";
const PAIR_RATE_WINDOW_SECS: i64 = 60;
const MAX_PAIR_REQUESTS_PER_IP_PER_WINDOW: usize = 20;
const MAX_PAIR_REQUESTS_PER_SPKI_PER_WINDOW: usize = 10;
const MAX_TRACKED_REQUESTS: usize = 256;
const MAX_PENDING_PROMOTIONS: usize = 128;
const MAX_TRUST_CODES: usize = 32;
const MAX_CLIENT_CERT_PEM_BYTES: usize = 16 * 1024;

#[derive(Debug, Error)]
pub enum LanPairError {
    #[error("局域网配对服务不可用: {0}")]
    Unavailable(String),
    #[error("局域网配对参数无效: {0}")]
    InvalidRequest(String),
    #[error("鉴权策略拒绝局域网配对: {0}")]
    AuthDenied(#[from] AuthGateError),
    #[error("局域网配对请求超限或处于冷却期，请稍后再试")]
    RateLimited,
    #[error("配对请求不存在或已过期")]
    NotFoundOrExpired,
    #[error("6 位信任码无效或已过期")]
    InvalidTrustCode,
    #[error("被控引擎签发配对凭据失败: {0}")]
    HostControl(#[from] HostControlError),
    #[error("OTP 信封加解密失败: {0}")]
    Cipher(String),
    #[error("局域网配对网络请求失败: {0}")]
    Network(String),
    #[error("对端证书 SPKI 指纹校验失败（疑似中间人攻击）: {0}")]
    SpkiMismatch(String),
    #[error("对端拒绝请求 ({status}): {message}")]
    Remote { status: u16, message: String },
}

/// Parsed `linkpulse://pair?...` QR payload with strictly validated full SPKI SHA-256 fingerprint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPairQrUri {
    pub host_device_id: String,
    pub host: String,
    pub port: u16,
    pub code: String,
    pub host_spki_sha256: String,
}

/// Parses a `linkpulse://pair?v=1&id=...&host=...&port=...&code=...&fp=...` QR URI and enforces
/// presence of a complete 64-hex SPKI SHA-256 fingerprint (`fp`) before any pairing request is sent.
pub fn parse_pair_qr_uri(qr_uri: &str) -> Result<ParsedPairQrUri, LanPairError> {
    let trimmed = qr_uri.trim();
    let query = trimmed
        .strip_prefix("linkpulse://pair?")
        .ok_or_else(|| LanPairError::InvalidRequest("配对二维码 URI 格式无效".to_string()))?;

    let mut host_device_id = None;
    let mut host = None;
    let mut port = None;
    let mut code = None;
    let mut fp = None;

    for pair in query.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        match k {
            "id" => host_device_id = Some(v.trim().to_string()),
            "host" => host = Some(v.trim().to_string()),
            "port" => {
                let parsed = v.trim().parse::<u16>().map_err(|_| {
                    LanPairError::InvalidRequest("配对二维码端口字段无效".to_string())
                })?;
                if parsed == 0 {
                    return Err(LanPairError::InvalidRequest(
                        "配对二维码端口不能为 0".to_string(),
                    ));
                }
                port = Some(parsed);
            }
            "code" => code = Some(normalize_trust_code(v)),
            "fp" => fp = Some(v.trim().to_string()),
            _ => {}
        }
    }

    let host_device_id = host_device_id
        .filter(|s| !s.is_empty())
        .ok_or_else(|| LanPairError::InvalidRequest("配对二维码缺少主机设备标识 id".to_string()))?;
    let host = host
        .filter(|s| !s.is_empty())
        .ok_or_else(|| LanPairError::InvalidRequest("配对二维码缺少主机地址 host".to_string()))?;
    let port = port
        .ok_or_else(|| LanPairError::InvalidRequest("配对二维码缺少端口 port".to_string()))?;
    let code = code
        .filter(|s| !s.is_empty())
        .ok_or_else(|| LanPairError::InvalidRequest("配对二维码缺少 6 位信任码 code".to_string()))?;
    let raw_fp = fp.filter(|s| !s.is_empty()).ok_or_else(|| {
        LanPairError::InvalidRequest(
            "配对二维码缺少服务端 SPKI 指纹 fp，拒绝在未验指纹前发送信任码".to_string(),
        )
    })?;
    let host_spki_sha256 = normalize_spki_sha256(&raw_fp).map_err(|err| {
        LanPairError::InvalidRequest(format!("配对二维码 SPKI 指纹无效: {err}"))
    })?;

    Ok(ParsedPairQrUri {
        host_device_id,
        host,
        port,
        code,
        host_spki_sha256,
    })
}

/// Computes the deterministic 6-digit Short Authentication String (SAS) shown on both
/// controller and host during Track A interactive LAN pairing (formatted as `"482-910"`).
///
/// Formula: `Decimal6(SHA-256("LP-SAS-v1" || "|" || client_spki || "|" || host_spki || "|" || client_nonce || "|" || host_nonce))`.
pub fn compute_sas_code(
    client_spki: &str,
    host_spki: &str,
    client_nonce: &str,
    host_nonce: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"LP-SAS-v1");
    hasher.update(b"|");
    hasher.update(client_spki.as_bytes());
    hasher.update(b"|");
    hasher.update(host_spki.as_bytes());
    hasher.update(b"|");
    hasher.update(client_nonce.as_bytes());
    hasher.update(b"|");
    hasher.update(host_nonce.as_bytes());
    let digest = hasher.finalize();
    let raw = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]);
    let code = raw % 1_000_000;
    format!("{:03}-{:03}", code / 1000, code % 1000)
}

/// Normalizes a user-entered 6-digit trust code by stripping spaces and dashes.
pub fn normalize_trust_code(code: &str) -> String {
    code.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_uppercase()
}

/// Builds the deterministic shared pairing context secret for Track A SAS OTP envelopes.
pub fn sas_envelope_context(
    request_id: Uuid,
    client_nonce: &str,
    host_nonce: &str,
    host_spki_sha256: &str,
) -> Vec<u8> {
    format!("sas:{request_id}:{client_nonce}:{host_nonce}:{host_spki_sha256}").into_bytes()
}

/// Builds the deterministic shared pairing context secret for Track B 6-digit code OTP envelopes.
pub fn redeem_envelope_context(code: &str, host_spki_sha256: &str) -> Vec<u8> {
    let normalized = normalize_trust_code(code);
    format!("redeem:{normalized}:{host_spki_sha256}").into_bytes()
}

/// Strictly parses `client_cert_pem` as an X.509 PEM certificate and verifies that its
/// canonical SPKI SHA-256 fingerprint (`"spki-<64hex>"`) exactly matches `claimed_spki_sha256`.
///
/// Rejects empty, oversized, unparseable, non-certificate, or mismatched inputs without fallback.
pub fn verify_client_cert_pem_spki(
    client_cert_pem: &str,
    claimed_spki_sha256: &str,
) -> Result<(), LanPairError> {
    if client_cert_pem.trim().is_empty() {
        return Err(LanPairError::InvalidRequest(
            "缺少客户端 X.509 证书 PEM".to_string(),
        ));
    }
    if client_cert_pem.len() > MAX_CLIENT_CERT_PEM_BYTES {
        return Err(LanPairError::InvalidRequest(
            "客户端证书 PEM 超出允许大小".to_string(),
        ));
    }
    if claimed_spki_sha256.trim().is_empty() {
        return Err(LanPairError::InvalidRequest(
            "缺少客户端公钥指纹 client_spki_sha256".to_string(),
        ));
    }
    let computed_spki = compute_spki_sha256_id_from_cert_pem(client_cert_pem).map_err(|err| {
        LanPairError::InvalidRequest(format!("客户端证书 PEM 无效或无法解析: {err}"))
    })?;
    if computed_spki != claimed_spki_sha256 {
        return Err(LanPairError::InvalidRequest(
            "客户端证书公钥指纹与声明的 client_spki_sha256 不一致".to_string(),
        ));
    }
    Ok(())
}

/// Plaintext OTP payload carried inside [`EncryptedOtpEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtpEnvelopePayload {
    pub pin: String,
    pub passphrase: String,
    pub expires_at: DateTime<Utc>,
    /// Set to `true` when `issue_engine_otp` was unavailable and the host fell back to
    /// 4-digit `submit_engine_pin`.
    #[serde(default)]
    pub fallback_pin_only: bool,
}

/// Pluggable authenticated encryption trait for sealing/unsealing [`EncryptedOtpEnvelope`].
///
/// - Upper layers (`apps/desktop` / `linkpulse-stream`) can inject an OpenSSL RSA-OAEP SHA-256
///   adapter backed by `ClientIdentity::encrypt_with_public_key_pem` / `decrypt_with_private_key`.
/// - `linkpulse-core` defaults to [`Sha256StreamOtpCipher`] (zero external crypto dependencies:
///   SHA-256 CTR encryption + HMAC-SHA256 authentication bound to recipient SPKI & context secret).
pub trait OtpEnvelopeCipher: Send + Sync {
    fn algorithm(&self) -> &str;

    fn seal(
        &self,
        recipient_cert_pem: &str,
        recipient_spki_sha256: &str,
        payload: &OtpEnvelopePayload,
        context_secret: &[u8],
    ) -> Result<EncryptedOtpEnvelope, LanPairError>;

    fn open(
        &self,
        envelope: &EncryptedOtpEnvelope,
        expected_recipient_spki: &str,
        context_secret: &[u8],
    ) -> Result<OtpEnvelopePayload, LanPairError>;
}

/// Pure-Rust zero-dependency authenticated OTP envelope cipher (`SHA-256 CTR + HMAC-SHA256`).
#[derive(Debug, Default, Clone, Copy)]
pub struct Sha256StreamOtpCipher;

impl Sha256StreamOtpCipher {
    pub const fn new() -> Self {
        Self
    }

    fn derive_keys(
        recipient_spki_sha256: &str,
        context_secret: &[u8],
        salt: &[u8],
    ) -> ([u8; 32], [u8; 32]) {
        let mut enc_hasher = Sha256::new();
        enc_hasher.update(b"LP-OTP-ENC-v1|");
        enc_hasher.update(recipient_spki_sha256.as_bytes());
        enc_hasher.update(b"|");
        enc_hasher.update(context_secret);
        enc_hasher.update(b"|");
        enc_hasher.update(salt);
        let enc_key = finalize_sha256(enc_hasher);

        let mut mac_hasher = Sha256::new();
        mac_hasher.update(b"LP-OTP-MAC-v1|");
        mac_hasher.update(recipient_spki_sha256.as_bytes());
        mac_hasher.update(b"|");
        mac_hasher.update(context_secret);
        mac_hasher.update(b"|");
        mac_hasher.update(salt);
        let mac_key = finalize_sha256(mac_hasher);

        (enc_key, mac_key)
    }

    fn apply_keystream(enc_key: &[u8; 32], data: &mut [u8]) {
        for (block_idx, chunk) in data.chunks_mut(32).enumerate() {
            let mut h = Sha256::new();
            h.update(enc_key);
            h.update((block_idx as u32).to_be_bytes());
            let ks = h.finalize();
            for (dst, &k) in chunk.iter_mut().zip(ks.iter()) {
                *dst ^= k;
            }
        }
    }

    fn compute_tag(
        mac_key: &[u8; 32],
        recipient_spki_sha256: &str,
        salt: &[u8],
        ciphertext: &[u8],
    ) -> [u8; 32] {
        let mut msg =
            Vec::with_capacity(recipient_spki_sha256.len() + 1 + salt.len() + ciphertext.len());
        msg.extend_from_slice(recipient_spki_sha256.as_bytes());
        msg.push(b'|');
        msg.extend_from_slice(salt);
        msg.extend_from_slice(ciphertext);
        hmac_sha256(mac_key, &msg)
    }
}

impl OtpEnvelopeCipher for Sha256StreamOtpCipher {
    fn algorithm(&self) -> &str {
        SHA256_OTP_CIPHER_ALG
    }

    fn seal(
        &self,
        _recipient_cert_pem: &str,
        recipient_spki_sha256: &str,
        payload: &OtpEnvelopePayload,
        context_secret: &[u8],
    ) -> Result<EncryptedOtpEnvelope, LanPairError> {
        let mut buf = serde_json::to_vec(payload)
            .map_err(|err| LanPairError::Cipher(format!("serialize OTP payload failed: {err}")))?;
        let salt = *Uuid::new_v4().as_bytes();
        let (enc_key, mac_key) = Self::derive_keys(recipient_spki_sha256, context_secret, &salt);
        Self::apply_keystream(&enc_key, &mut buf);
        let tag = Self::compute_tag(&mac_key, recipient_spki_sha256, &salt, &buf);

        let mut blob = Vec::with_capacity(salt.len() + buf.len() + tag.len());
        blob.extend_from_slice(&salt);
        blob.extend_from_slice(&buf);
        blob.extend_from_slice(&tag);

        Ok(EncryptedOtpEnvelope {
            algorithm: SHA256_OTP_CIPHER_ALG.to_string(),
            recipient_spki_sha256: recipient_spki_sha256.to_string(),
            ciphertext_b64: base64_encode(&blob),
            expires_at: payload.expires_at,
        })
    }

    fn open(
        &self,
        envelope: &EncryptedOtpEnvelope,
        expected_recipient_spki: &str,
        context_secret: &[u8],
    ) -> Result<OtpEnvelopePayload, LanPairError> {
        if envelope.algorithm != SHA256_OTP_CIPHER_ALG {
            return Err(LanPairError::Cipher(format!(
                "unsupported OTP envelope algorithm: {}",
                envelope.algorithm
            )));
        }
        if envelope.recipient_spki_sha256 != expected_recipient_spki {
            return Err(LanPairError::Cipher(
                "OTP envelope recipient SPKI mismatch".to_string(),
            ));
        }
        let raw = base64_decode(&envelope.ciphertext_b64)?;
        if raw.len() < 16 + 32 {
            return Err(LanPairError::Cipher(
                "truncated OTP envelope payload".to_string(),
            ));
        }
        let salt = &raw[..16];
        let ciphertext = &raw[16..raw.len() - 32];
        let provided_tag = &raw[raw.len() - 32..];

        let (enc_key, mac_key) = Self::derive_keys(expected_recipient_spki, context_secret, salt);
        let expected_tag = Self::compute_tag(&mac_key, expected_recipient_spki, salt, ciphertext);
        if !ct_eq(provided_tag, &expected_tag) {
            return Err(LanPairError::Cipher(
                "OTP envelope HMAC authentication failed".to_string(),
            ));
        }

        let mut plaintext = ciphertext.to_vec();
        Self::apply_keystream(&enc_key, &mut plaintext);
        serde_json::from_slice::<OtpEnvelopePayload>(&plaintext)
            .map_err(|err| LanPairError::Cipher(format!("invalid OTP payload JSON: {err}")))
    }
}

/// Notification emitted when an incoming Track A LAN pairing request requires user approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanPairIncomingEvent {
    pub request_id: Uuid,
    pub client_device_id: String,
    pub client_name: String,
    pub client_os: DeviceOs,
    pub client_spki_sha256: String,
    pub sas_code: String,
    pub requested_permission: PermissionPreset,
    pub expires_at: DateTime<Utc>,
}

/// Live host metadata served by [`LanPairingServer`].
#[derive(Debug, Clone)]
pub struct LanPairHostMetadata {
    pub device_id: String,
    pub device_name: String,
    pub os: DeviceOs,
    pub arch: String,
    pub local_ip: String,
    pub allow_remote: bool,
    pub low_power_mode_enabled: bool,
    pub host_spki_sha256: String,
    pub stream_http_port: u16,
    pub stream_https_port: u16,
    pub lan_ctrl_port: u16,
    pub auth_policy: RemoteAuthPolicy,
    /// Dev / auto-trust mode: immediately approves incoming LAN pair requests under
    /// `LanLocalTrust` / `SameAccountPreferred` without requiring manual SAS confirmation.
    pub auto_approve_lan_pair: bool,
    pub account_id: Option<String>,
    pub account_hash: Option<String>,
    pub capabilities: HostCapabilities,
}

impl LanPairHostMetadata {
    pub fn new(
        device_id: impl Into<String>,
        device_name: impl Into<String>,
        os: DeviceOs,
        local_ip: impl Into<String>,
        host_spki_sha256: impl Into<String>,
    ) -> Self {
        Self {
            device_id: device_id.into(),
            device_name: device_name.into(),
            os,
            arch: std::env::consts::ARCH.to_string(),
            local_ip: local_ip.into(),
            allow_remote: true,
            low_power_mode_enabled: false,
            host_spki_sha256: host_spki_sha256.into(),
            stream_http_port: DEFAULT_LINKPULSE_HTTP_PORT,
            stream_https_port: DEFAULT_LINKPULSE_HTTPS_PORT,
            lan_ctrl_port: DEFAULT_LINKPULSE_LAN_CTRL_PORT,
            auth_policy: RemoteAuthPolicy::LanLocalTrust,
            auto_approve_lan_pair: false,
            account_id: None,
            account_hash: None,
            capabilities: HostCapabilities::default(),
        }
    }
}

#[derive(Debug, Clone)]
struct PendingPairRecord {
    request_id: Uuid,
    client_device_id: String,
    client_name: String,
    client_os: DeviceOs,
    client_spki_sha256: String,
    client_cert_pem: String,
    client_nonce: String,
    host_nonce: String,
    host_spki_sha256: String,
    sas_code: String,
    requested_permission: PermissionPreset,
    status: LanPairStatus,
    granted_permission: Option<LinkPulsePermission>,
    otp_envelope: Option<EncryptedOtpEnvelope>,
    message: Option<String>,
    peer_ip: Option<IpAddr>,
    expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
struct ActiveTrustCode {
    code: String,
    permission: LinkPulsePermission,
    expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
struct PendingPermissionPromotion {
    client_device_id: String,
    client_name: String,
    client_spki_sha256: String,
    permission: LinkPulsePermission,
    always_use_virtual_display: bool,
    created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
struct FailureTracker {
    consecutive_failures: u32,
    cooldown_until: Option<DateTime<Utc>>,
    last_activity: DateTime<Utc>,
}

impl Default for FailureTracker {
    fn default() -> Self {
        Self {
            consecutive_failures: 0,
            cooldown_until: None,
            last_activity: DateTime::<Utc>::UNIX_EPOCH,
        }
    }
}

impl FailureTracker {
    fn is_cooling_down(&mut self, now: DateTime<Utc>) -> bool {
        if let Some(until) = self.cooldown_until {
            if now < until {
                return true;
            }
            self.cooldown_until = None;
            self.consecutive_failures = 0;
        }
        false
    }

    /// Records a failed attempt and returns `true` if cooldown has now been triggered.
    fn record_failure(&mut self, now: DateTime<Utc>) -> bool {
        self.last_activity = now;
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        if self.consecutive_failures >= MAX_FAILED_PAIR_ATTEMPTS {
            self.cooldown_until = Some(now + ChronoDuration::seconds(PAIR_COOLDOWN_SECS));
            true
        } else {
            false
        }
    }

    fn is_idle(&self, now: DateTime<Utc>) -> bool {
        let idle_cutoff = now - ChronoDuration::seconds(PAIR_COOLDOWN_SECS.max(PAIR_RATE_WINDOW_SECS));
        let cooldown_active = self.cooldown_until.is_some_and(|until| now < until);
        !cooldown_active && self.last_activity < idle_cutoff
    }

    fn reset(&mut self) {
        self.consecutive_failures = 0;
        self.cooldown_until = None;
    }
}

#[derive(Debug, Clone)]
struct SlidingWindowLimiter {
    hits: VecDeque<DateTime<Utc>>,
    last_activity: DateTime<Utc>,
}

impl Default for SlidingWindowLimiter {
    fn default() -> Self {
        Self {
            hits: VecDeque::new(),
            last_activity: DateTime::<Utc>::UNIX_EPOCH,
        }
    }
}

impl SlidingWindowLimiter {
    fn check_and_record(&mut self, now: DateTime<Utc>, window_secs: i64, max_hits: usize) -> bool {
        let cutoff = now - ChronoDuration::seconds(window_secs);
        while self.hits.front().is_some_and(|&ts| ts <= cutoff) {
            self.hits.pop_front();
        }
        self.last_activity = now;
        if self.hits.len() >= max_hits {
            return false;
        }
        self.hits.push_back(now);
        true
    }

    fn is_idle(&self, now: DateTime<Utc>, window_secs: i64) -> bool {
        let cutoff = now - ChronoDuration::seconds(window_secs);
        self.last_activity < cutoff
    }
}

fn evict_oldest_if_full<K, V, F>(map: &mut HashMap<K, V>, max_entries: usize, last_activity: F)
where
    K: Eq + std::hash::Hash + Clone,
    F: Fn(&V) -> DateTime<Utc>,
{
    while map.len() >= max_entries {
        let oldest_key = map
            .iter()
            .min_by_key(|(_, v)| last_activity(v))
            .map(|(k, _)| k.clone());
        match oldest_key {
            Some(k) => {
                map.remove(&k);
            }
            None => break,
        }
    }
}

struct PairingInner {
    meta: LanPairHostMetadata,
    account_provider: Option<Arc<dyn AccountDirectoryProvider>>,
    requests: HashMap<Uuid, PendingPairRecord>,
    trust_codes: HashMap<String, ActiveTrustCode>,
    pending_promotions: HashMap<String, PendingPermissionPromotion>,
    redeem_limiter: FailureTracker,
    ip_rate_limiters: HashMap<IpAddr, SlidingWindowLimiter>,
    spki_rate_limiters: HashMap<String, SlidingWindowLimiter>,
    ip_failure_limiters: HashMap<IpAddr, FailureTracker>,
    spki_failure_limiters: HashMap<String, FailureTracker>,
}

impl PairingInner {
    fn prune_expired(&mut self, now: DateTime<Utc>) {
        for rec in self.requests.values_mut() {
            if rec.status == LanPairStatus::Pending && now >= rec.expires_at {
                rec.status = LanPairStatus::Expired;
                rec.message = Some("配对请求已超时过期".to_string());
            }
        }
        // Keep finished records briefly so clients can poll terminal state, prune old ones (>10 min).
        let retain_cutoff = now - ChronoDuration::minutes(10);
        self.requests.retain(|_, rec| rec.expires_at > retain_cutoff);

        self.trust_codes.retain(|_, ticket| ticket.expires_at > now);
        self.pending_promotions
            .retain(|_, p| p.created_at > now - ChronoDuration::minutes(30));

        self.ip_rate_limiters
            .retain(|_, lim| !lim.is_idle(now, PAIR_RATE_WINDOW_SECS));
        self.spki_rate_limiters
            .retain(|_, lim| !lim.is_idle(now, PAIR_RATE_WINDOW_SECS));
        self.ip_failure_limiters
            .retain(|_, lim| !lim.is_idle(now));
        self.spki_failure_limiters
            .retain(|_, lim| !lim.is_idle(now));
    }

    fn check_and_record_ip_rate(
        &mut self,
        peer_ip: Option<IpAddr>,
        now: DateTime<Utc>,
    ) -> Result<(), ApiError> {
        let Some(ip) = peer_ip else {
            return Ok(());
        };
        if let Some(limiter) = self.ip_failure_limiters.get_mut(&ip) {
            if limiter.is_cooling_down(now) {
                return Err(ApiError::new(
                    StatusCode::TOO_MANY_REQUESTS,
                    "rate_limited",
                    "来源 IP 配对失败次数过多，已触发冷却，请稍后再试",
                ));
            }
        }
        if !self.ip_rate_limiters.contains_key(&ip) {
            evict_oldest_if_full(&mut self.ip_rate_limiters, MAX_LIMITER_ENTRIES, |v| {
                v.last_activity
            });
        }
        let allowed = self
            .ip_rate_limiters
            .entry(ip)
            .or_default()
            .check_and_record(
                now,
                PAIR_RATE_WINDOW_SECS,
                MAX_PAIR_REQUESTS_PER_IP_PER_WINDOW,
            );
        if !allowed {
            return Err(ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                "来源 IP 配对请求过于频繁，请稍后再试",
            ));
        }
        Ok(())
    }

    fn check_and_record_spki_rate(
        &mut self,
        client_spki: &str,
        now: DateTime<Utc>,
    ) -> Result<(), ApiError> {
        if let Some(limiter) = self.spki_failure_limiters.get_mut(client_spki) {
            if limiter.is_cooling_down(now) {
                return Err(ApiError::new(
                    StatusCode::TOO_MANY_REQUESTS,
                    "rate_limited",
                    "该设备配对请求失败或被拒绝次数过多，请稍后再试",
                ));
            }
        }
        if !self.spki_rate_limiters.contains_key(client_spki) {
            evict_oldest_if_full(&mut self.spki_rate_limiters, MAX_LIMITER_ENTRIES, |v| {
                v.last_activity
            });
        }
        let allowed = self
            .spki_rate_limiters
            .entry(client_spki.to_string())
            .or_default()
            .check_and_record(
                now,
                PAIR_RATE_WINDOW_SECS,
                MAX_PAIR_REQUESTS_PER_SPKI_PER_WINDOW,
            );
        if !allowed {
            return Err(ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                "该设备配对请求过于频繁，请稍后再试",
            ));
        }
        Ok(())
    }

    fn record_client_failure(
        &mut self,
        client_spki: &str,
        peer_ip: Option<IpAddr>,
        now: DateTime<Utc>,
    ) {
        if !self.spki_failure_limiters.contains_key(client_spki) {
            evict_oldest_if_full(&mut self.spki_failure_limiters, MAX_LIMITER_ENTRIES, |v| {
                v.last_activity
            });
        }
        self.spki_failure_limiters
            .entry(client_spki.to_string())
            .or_default()
            .record_failure(now);

        if let Some(ip) = peer_ip {
            if !self.ip_failure_limiters.contains_key(&ip) {
                evict_oldest_if_full(&mut self.ip_failure_limiters, MAX_LIMITER_ENTRIES, |v| {
                    v.last_activity
                });
            }
            self.ip_failure_limiters
                .entry(ip)
                .or_default()
                .record_failure(now);
        }
    }

    fn insert_request_bounded(&mut self, rec: PendingPairRecord) {
        if self.requests.len() >= MAX_TRACKED_REQUESTS {
            let oldest_finished = self
                .requests
                .iter()
                .filter(|(_, r)| r.status != LanPairStatus::Pending)
                .min_by_key(|(_, r)| r.expires_at)
                .map(|(k, _)| *k);
            if let Some(key) = oldest_finished {
                self.requests.remove(&key);
            }
        }
        self.requests.insert(rec.request_id, rec);
    }

    fn insert_promotion_bounded(&mut self, promo: PendingPermissionPromotion) {
        if !self.pending_promotions.contains_key(&promo.client_spki_sha256) {
            evict_oldest_if_full(&mut self.pending_promotions, MAX_PENDING_PROMOTIONS, |v| {
                v.created_at
            });
        }
        self.pending_promotions
            .insert(promo.client_spki_sha256.clone(), promo);
    }

    fn active_pending_count(&self, now: DateTime<Utc>) -> usize {
        self.requests
            .values()
            .filter(|r| r.status == LanPairStatus::Pending && now < r.expires_at)
            .count()
    }
}

struct LanPairState {
    inner: RwLock<PairingInner>,
    trust_store: Arc<TrustStore>,
    host_control: Arc<dyn HostControlContract>,
    cipher: Arc<dyn OtpEnvelopeCipher>,
    incoming_tx: Option<mpsc::UnboundedSender<LanPairIncomingEvent>>,
    /// Immutable SPKI SHA-256 of the TLS 1.3 server certificate when started via `start_tls`/`bind_tls`
    /// or `start_tls_with_bus`/`bind_tls_with_bus`.
    tls_cert_spki: Option<String>,
    /// True when this listener also dispatches authenticated `/lp/bus/v1/*` business streams.
    bus_enabled: bool,
}

/// Embedded lightweight HTTP/TLS 1.3 + HTTP/2 `:48191` LAN pairing & unified host bus server.
pub struct LanPairingServer {
    local_addr: SocketAddr,
    state: Arc<LanPairState>,
    bus_handle: Option<Arc<BusServerHandle>>,
    shutdown_tx: Mutex<Option<oneshot::Sender<()>>>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl LanPairingServer {
    /// Starts the LAN pairing server on `0.0.0.0:{preferred_port}` (falling back to an ephemeral
    /// port if `preferred_port` is occupied on this host).
    pub async fn start(
        preferred_port: u16,
        meta: LanPairHostMetadata,
        trust_store: Arc<TrustStore>,
        host_control: Arc<dyn HostControlContract>,
        cipher: Option<Arc<dyn OtpEnvelopeCipher>>,
        account_provider: Option<Arc<dyn AccountDirectoryProvider>>,
        incoming_tx: Option<mpsc::UnboundedSender<LanPairIncomingEvent>>,
    ) -> Result<Arc<Self>, LanPairError> {
        let listener = match TcpListener::bind(("0.0.0.0", preferred_port)).await {
            Ok(l) => l,
            Err(err) if preferred_port != 0 => {
                tracing::warn!(
                    preferred_port,
                    error = %err,
                    "LAN pairing control port busy; falling back to ephemeral port"
                );
                TcpListener::bind("0.0.0.0:0")
                    .await
                    .map_err(|e| LanPairError::Unavailable(e.to_string()))?
            }
            Err(err) => return Err(LanPairError::Unavailable(err.to_string())),
        };
        Self::start_with_listener(
            listener,
            meta,
            trust_store,
            host_control,
            cipher,
            account_provider,
            incoming_tx,
        )
    }

    /// Binds the LAN pairing server to an exact [`SocketAddr`] (ideal for loopback tests).
    pub async fn bind(
        bind_addr: SocketAddr,
        meta: LanPairHostMetadata,
        trust_store: Arc<TrustStore>,
        host_control: Arc<dyn HostControlContract>,
        cipher: Option<Arc<dyn OtpEnvelopeCipher>>,
        account_provider: Option<Arc<dyn AccountDirectoryProvider>>,
        incoming_tx: Option<mpsc::UnboundedSender<LanPairIncomingEvent>>,
    ) -> Result<Arc<Self>, LanPairError> {
        let listener = TcpListener::bind(bind_addr)
            .await
            .map_err(|err| LanPairError::Unavailable(err.to_string()))?;
        Self::start_with_listener(
            listener,
            meta,
            trust_store,
            host_control,
            cipher,
            account_provider,
            incoming_tx,
        )
    }

    /// Starts the LAN pairing server over strict **TLS 1.3 + ALPN `h2`** on
    /// `0.0.0.0:{preferred_port}` (falling back to an ephemeral port if occupied).
    #[allow(clippy::too_many_arguments)]
    pub async fn start_tls(
        preferred_port: u16,
        tls: BusTlsServerConfig,
        meta: LanPairHostMetadata,
        trust_store: Arc<TrustStore>,
        host_control: Arc<dyn HostControlContract>,
        cipher: Option<Arc<dyn OtpEnvelopeCipher>>,
        account_provider: Option<Arc<dyn AccountDirectoryProvider>>,
        incoming_tx: Option<mpsc::UnboundedSender<LanPairIncomingEvent>>,
    ) -> Result<Arc<Self>, LanPairError> {
        let listener = match TcpListener::bind(("0.0.0.0", preferred_port)).await {
            Ok(l) => l,
            Err(err) if preferred_port != 0 => {
                tracing::warn!(
                    preferred_port,
                    error = %err,
                    "TLS LAN pairing control port busy; falling back to ephemeral port"
                );
                TcpListener::bind("0.0.0.0:0")
                    .await
                    .map_err(|e| LanPairError::Unavailable(e.to_string()))?
            }
            Err(err) => return Err(LanPairError::Unavailable(err.to_string())),
        };
        Self::start_tls_with_listener(
            listener,
            tls,
            meta,
            trust_store,
            host_control,
            cipher,
            account_provider,
            incoming_tx,
        )
    }

    /// Binds a strict **TLS 1.3 + ALPN `h2`** LAN pairing server to an exact [`SocketAddr`].
    ///
    /// Clients connecting via [`redeem_lan_trust_code_pinned`] verify this server's SPKI SHA-256
    /// during the TLS 1.3 handshake before a single byte of the trust code is sent.
    #[allow(clippy::too_many_arguments)]
    pub async fn bind_tls(
        bind_addr: SocketAddr,
        tls: BusTlsServerConfig,
        meta: LanPairHostMetadata,
        trust_store: Arc<TrustStore>,
        host_control: Arc<dyn HostControlContract>,
        cipher: Option<Arc<dyn OtpEnvelopeCipher>>,
        account_provider: Option<Arc<dyn AccountDirectoryProvider>>,
        incoming_tx: Option<mpsc::UnboundedSender<LanPairIncomingEvent>>,
    ) -> Result<Arc<Self>, LanPairError> {
        let listener = TcpListener::bind(bind_addr)
            .await
            .map_err(|err| LanPairError::Unavailable(err.to_string()))?;
        Self::start_tls_with_listener(
            listener,
            tls,
            meta,
            trust_store,
            host_control,
            cipher,
            account_provider,
            incoming_tx,
        )
    }

    /// Starts the unified `:48191` TLS 1.3 + ALPN `h2` server handling BOTH `/lp/v1/*` pairing
    /// (client cert optional) AND `/lp/bus/v1/*` authenticated business streams (fail-closed:
    /// mandatory verified TLS 1.3 client cert SPKI + `SessionAuthority` + registered business
    /// modules) on a single listening socket.
    #[allow(clippy::too_many_arguments)]
    pub async fn start_tls_with_bus(
        preferred_port: u16,
        tls: BusTlsServerConfig,
        meta: LanPairHostMetadata,
        trust_store: Arc<TrustStore>,
        host_control: Arc<dyn HostControlContract>,
        cipher: Option<Arc<dyn OtpEnvelopeCipher>>,
        account_provider: Option<Arc<dyn AccountDirectoryProvider>>,
        incoming_tx: Option<mpsc::UnboundedSender<LanPairIncomingEvent>>,
        bus_authority: Arc<dyn SessionAuthority>,
        bus_registry: Arc<BusinessRegistry>,
        bus_transfer_sink: Option<Arc<dyn TransferSink>>,
    ) -> Result<Arc<Self>, LanPairError> {
        let listener = match TcpListener::bind(("0.0.0.0", preferred_port)).await {
            Ok(l) => l,
            Err(err) if preferred_port != 0 => {
                tracing::warn!(
                    preferred_port,
                    error = %err,
                    "Unified TLS :48191 port busy; falling back to ephemeral port"
                );
                TcpListener::bind("0.0.0.0:0")
                    .await
                    .map_err(|e| LanPairError::Unavailable(e.to_string()))?
            }
            Err(err) => return Err(LanPairError::Unavailable(err.to_string())),
        };
        Self::start_tls_with_bus_listener(
            listener,
            tls,
            meta,
            trust_store,
            host_control,
            cipher,
            account_provider,
            incoming_tx,
            bus_authority,
            bus_registry,
            bus_transfer_sink,
        )
    }

    /// Binds the unified `:48191` TLS 1.3 + ALPN `h2` pairing + business bus server to an exact
    /// [`SocketAddr`] (ideal for deterministic loopback integration tests).
    #[allow(clippy::too_many_arguments)]
    pub async fn bind_tls_with_bus(
        bind_addr: SocketAddr,
        tls: BusTlsServerConfig,
        meta: LanPairHostMetadata,
        trust_store: Arc<TrustStore>,
        host_control: Arc<dyn HostControlContract>,
        cipher: Option<Arc<dyn OtpEnvelopeCipher>>,
        account_provider: Option<Arc<dyn AccountDirectoryProvider>>,
        incoming_tx: Option<mpsc::UnboundedSender<LanPairIncomingEvent>>,
        bus_authority: Arc<dyn SessionAuthority>,
        bus_registry: Arc<BusinessRegistry>,
        bus_transfer_sink: Option<Arc<dyn TransferSink>>,
    ) -> Result<Arc<Self>, LanPairError> {
        let listener = TcpListener::bind(bind_addr)
            .await
            .map_err(|err| LanPairError::Unavailable(err.to_string()))?;
        Self::start_tls_with_bus_listener(
            listener,
            tls,
            meta,
            trust_store,
            host_control,
            cipher,
            account_provider,
            incoming_tx,
            bus_authority,
            bus_registry,
            bus_transfer_sink,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn start_tls_with_bus_listener(
        listener: TcpListener,
        mut tls: BusTlsServerConfig,
        mut meta: LanPairHostMetadata,
        trust_store: Arc<TrustStore>,
        host_control: Arc<dyn HostControlContract>,
        cipher: Option<Arc<dyn OtpEnvelopeCipher>>,
        account_provider: Option<Arc<dyn AccountDirectoryProvider>>,
        incoming_tx: Option<mpsc::UnboundedSender<LanPairIncomingEvent>>,
        bus_authority: Arc<dyn SessionAuthority>,
        bus_registry: Arc<BusinessRegistry>,
        bus_transfer_sink: Option<Arc<dyn TransferSink>>,
    ) -> Result<Arc<Self>, LanPairError> {
        let (certs, key, cert_spki) = parse_identity_cert_and_key(&tls.identity)
            .map_err(|err| LanPairError::InvalidRequest(err.to_string()))?;
        if !meta.host_spki_sha256.trim().is_empty()
            && !verify_spki_sha256_constant_time(&meta.host_spki_sha256, &cert_spki)
        {
            return Err(LanPairError::InvalidRequest(
                "配对元数据 host_spki_sha256 与 TLS 服务端证书指纹不一致".to_string(),
            ));
        }
        meta.host_spki_sha256 = cert_spki.clone();
        tls.identity.device_id = meta.device_id.clone();
        tls.identity.spki_sha256 = cert_spki.clone();

        // Optional client cert verification on the TLS 1.3 acceptor (`client_auth_mandatory() == false`):
        // - Validates any presented X.509 client certificate and TLS 1.3 CertificateVerify signature
        // - Permits first-time `/lp/v1/*` pairing connections with no client cert
        // - `/lp/bus/v1/*` strictly enforces `peer_cert.is_some()` (401 Unauthorized otherwise)
        let provider = ring_crypto_provider();
        let client_verifier: Arc<dyn rustls::server::danger::ClientCertVerifier> =
            Arc::new(SpkiClientCertVerifier::any_valid(false));
        let mut rustls_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|err| LanPairError::Unavailable(format!("配置 TLS 1.3 服务端失败: {err}")))?
            .with_client_cert_verifier(client_verifier)
            .with_single_cert(certs, key)
            .map_err(|err| {
                LanPairError::InvalidRequest(format!("加载服务端证书/私钥失败: {err}"))
            })?;
        rustls_cfg.alpn_protocols = vec![BUS_ALPN_H2.to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(rustls_cfg));

        let local_addr = listener
            .local_addr()
            .map_err(|err| LanPairError::Unavailable(err.to_string()))?;
        meta.lan_ctrl_port = local_addr.port();
        meta.capabilities.lan_ctrl_port = local_addr.port();
        meta.capabilities.stream_http_port = meta.stream_http_port;
        meta.capabilities.stream_https_port = meta.stream_https_port;
        meta.capabilities.tools = default_tool_capabilities();

        let bus_caps = meta.capabilities.clone();
        let bus_server_cfg = BusServerConfig {
            bind_addr: local_addr,
            tls: BusTlsServerConfig {
                identity: tls.identity,
                require_client_auth: true,
            },
        };
        let mut bus_builder = BusServer::new(bus_server_cfg, bus_registry)
            .with_authority(bus_authority)
            .with_host_capabilities(bus_caps);
        if let Some(sink) = bus_transfer_sink {
            bus_builder = bus_builder.with_transfer_sink(sink);
        }
        let bus_handle = Arc::new(
            bus_builder
                .into_embedded_handle(local_addr, cert_spki.clone(), true)
                .map_err(|err| LanPairError::Unavailable(err.to_string()))?,
        );

        let cipher = cipher.unwrap_or_else(|| Arc::new(Sha256StreamOtpCipher::new()));
        let state = Arc::new(LanPairState {
            inner: RwLock::new(PairingInner {
                meta,
                account_provider,
                requests: HashMap::new(),
                trust_codes: HashMap::new(),
                pending_promotions: HashMap::new(),
                redeem_limiter: FailureTracker::default(),
                ip_rate_limiters: HashMap::new(),
                spki_rate_limiters: HashMap::new(),
                ip_failure_limiters: HashMap::new(),
                spki_failure_limiters: HashMap::new(),
            }),
            trust_store,
            host_control,
            cipher,
            incoming_tx,
            tls_cert_spki: Some(cert_spki),
            bus_enabled: true,
        });

        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
        let state_loop = Arc::clone(&state);
        let bus_loop = Arc::clone(&bus_handle);
        let admission = ConnectionAdmissionLimiter::new(
            BUS_MAX_GLOBAL_CONNECTIONS,
            BUS_MAX_PER_IP_CONNECTIONS,
        );
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = &mut shutdown_rx => break,
                    accept_res = listener.accept() => {
                        let (tcp_stream, peer_addr) = match accept_res {
                            Ok(pair) => pair,
                            Err(err) => {
                                tracing::warn!(error = %err, "Unified TLS :48191 accept failed");
                                continue;
                            }
                        };
                        let Some(admission_guard) = admission.try_acquire(peer_addr.ip()) else {
                            tracing::warn!(%peer_addr, "Unified TLS :48191 connection rejected by global/per-IP admission limit");
                            drop(tcp_stream);
                            continue;
                        };
                        let _ = tcp_stream.set_nodelay(true);
                        let acceptor_c = acceptor.clone();
                        let state_c = Arc::clone(&state_loop);
                        let bus_c = Arc::clone(&bus_loop);
                        tokio::spawn(async move {
                            let _admission_guard = admission_guard;
                            let Ok(Ok(tls_stream)) =
                                tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor_c.accept(tcp_stream))
                                    .await
                            else {
                                return;
                            };
                            let on_non_bus = Arc::new(
                                move |remote_addr: SocketAddr,
                                      req: http::Request<h2::RecvStream>,
                                      respond: h2::server::SendResponse<Bytes>| {
                                    let st = Arc::clone(&state_c);
                                    tokio::spawn(async move {
                                        dispatch_raw_h2_pair_stream(st, remote_addr, req, respond)
                                            .await;
                                    });
                                },
                            );
                            if let Err(err) = serve_unified_tls_h2_connection(
                                &bus_c,
                                tls_stream,
                                peer_addr,
                                on_non_bus,
                            )
                            .await
                            {
                                tracing::debug!(
                                    %peer_addr,
                                    error = %err,
                                    "Unified TLS :48191 connection closed"
                                );
                            }
                        });
                    }
                }
            }
        });

        tracing::info!(
            %local_addr,
            "Started unified LinkPulse TLS 1.3 + HTTP/2 :48191 pairing & business bus server"
        );

        Ok(Arc::new(Self {
            local_addr,
            state,
            bus_handle: Some(bus_handle),
            shutdown_tx: Mutex::new(Some(shutdown_tx)),
            task: Mutex::new(Some(task)),
        }))
    }

    #[allow(clippy::too_many_arguments)]
    fn start_tls_with_listener(
        listener: TcpListener,
        tls: BusTlsServerConfig,
        mut meta: LanPairHostMetadata,
        trust_store: Arc<TrustStore>,
        host_control: Arc<dyn HostControlContract>,
        cipher: Option<Arc<dyn OtpEnvelopeCipher>>,
        account_provider: Option<Arc<dyn AccountDirectoryProvider>>,
        incoming_tx: Option<mpsc::UnboundedSender<LanPairIncomingEvent>>,
    ) -> Result<Arc<Self>, LanPairError> {
        let (_, _, cert_spki) = parse_identity_cert_and_key(&tls.identity)
            .map_err(|err| LanPairError::InvalidRequest(err.to_string()))?;
        if !meta.host_spki_sha256.trim().is_empty()
            && !verify_spki_sha256_constant_time(&meta.host_spki_sha256, &cert_spki)
        {
            return Err(LanPairError::InvalidRequest(
                "配对元数据 host_spki_sha256 与 TLS 服务端证书指纹不一致".to_string(),
            ));
        }
        meta.host_spki_sha256 = cert_spki.clone();

        let rustls_cfg = tls
            .build_server_config()
            .map_err(|err| LanPairError::Unavailable(err.to_string()))?;
        let acceptor = TlsAcceptor::from(rustls_cfg);

        let local_addr = listener
            .local_addr()
            .map_err(|err| LanPairError::Unavailable(err.to_string()))?;
        meta.lan_ctrl_port = local_addr.port();
        meta.capabilities.lan_ctrl_port = local_addr.port();
        meta.capabilities.stream_http_port = meta.stream_http_port;
        meta.capabilities.stream_https_port = meta.stream_https_port;

        let cipher = cipher.unwrap_or_else(|| Arc::new(Sha256StreamOtpCipher::new()));
        let state = Arc::new(LanPairState {
            inner: RwLock::new(PairingInner {
                meta,
                account_provider,
                requests: HashMap::new(),
                trust_codes: HashMap::new(),
                pending_promotions: HashMap::new(),
                redeem_limiter: FailureTracker::default(),
                ip_rate_limiters: HashMap::new(),
                spki_rate_limiters: HashMap::new(),
                ip_failure_limiters: HashMap::new(),
                spki_failure_limiters: HashMap::new(),
            }),
            trust_store,
            host_control,
            cipher,
            incoming_tx,
            tls_cert_spki: Some(cert_spki),
            bus_enabled: false,
        });

        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
        let state_loop = Arc::clone(&state);
        let admission = ConnectionAdmissionLimiter::new(
            BUS_MAX_GLOBAL_CONNECTIONS,
            BUS_MAX_PER_IP_CONNECTIONS,
        );
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = &mut shutdown_rx => break,
                    accept_res = listener.accept() => {
                        let (tcp_stream, peer_addr) = match accept_res {
                            Ok(pair) => pair,
                            Err(err) => {
                                tracing::warn!(error = %err, "TLS LAN pairing accept failed");
                                continue;
                            }
                        };
                        let Some(admission_guard) = admission.try_acquire(peer_addr.ip()) else {
                            tracing::warn!(%peer_addr, "TLS LAN pairing connection rejected by global/per-IP admission limit");
                            drop(tcp_stream);
                            continue;
                        };
                        let _ = tcp_stream.set_nodelay(true);
                        let acceptor_c = acceptor.clone();
                        let state_c = Arc::clone(&state_loop);
                        tokio::spawn(async move {
                            let _admission_guard = admission_guard;
                            let Ok(Ok(tls_stream)) =
                                tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor_c.accept(tcp_stream))
                                    .await
                            else {
                                return;
                            };
                            if verify_tls13_h2_negotiated(tls_stream.get_ref().1).is_err() {
                                return;
                            }
                            let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                                let st = Arc::clone(&state_c);
                                async move {
                                    Ok::<_, std::convert::Infallible>(
                                        dispatch_tls_h2_pair_request(st, peer_addr, req).await,
                                    )
                                }
                            });
                            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                                .serve_connection(TokioIo::new(tls_stream), svc)
                                .await;
                        });
                    }
                }
            }
        });

        tracing::info!(%local_addr, "Started LinkPulse TLS 1.3 + HTTP/2 LAN pairing control server");

        Ok(Arc::new(Self {
            local_addr,
            state,
            bus_handle: None,
            shutdown_tx: Mutex::new(Some(shutdown_tx)),
            task: Mutex::new(Some(task)),
        }))
    }

    fn start_with_listener(
        listener: TcpListener,
        mut meta: LanPairHostMetadata,
        trust_store: Arc<TrustStore>,
        host_control: Arc<dyn HostControlContract>,
        cipher: Option<Arc<dyn OtpEnvelopeCipher>>,
        account_provider: Option<Arc<dyn AccountDirectoryProvider>>,
        incoming_tx: Option<mpsc::UnboundedSender<LanPairIncomingEvent>>,
    ) -> Result<Arc<Self>, LanPairError> {
        let local_addr = listener
            .local_addr()
            .map_err(|err| LanPairError::Unavailable(err.to_string()))?;
        meta.lan_ctrl_port = local_addr.port();
        meta.capabilities.lan_ctrl_port = local_addr.port();
        meta.capabilities.stream_http_port = meta.stream_http_port;
        meta.capabilities.stream_https_port = meta.stream_https_port;

        let cipher = cipher.unwrap_or_else(|| Arc::new(Sha256StreamOtpCipher::new()));
        let state = Arc::new(LanPairState {
            inner: RwLock::new(PairingInner {
                meta,
                account_provider,
                requests: HashMap::new(),
                trust_codes: HashMap::new(),
                pending_promotions: HashMap::new(),
                redeem_limiter: FailureTracker::default(),
                ip_rate_limiters: HashMap::new(),
                spki_rate_limiters: HashMap::new(),
                ip_failure_limiters: HashMap::new(),
                spki_failure_limiters: HashMap::new(),
            }),
            trust_store,
            host_control,
            cipher,
            incoming_tx,
            tls_cert_spki: None,
            bus_enabled: false,
        });

        let router = build_lan_pair_router(Arc::clone(&state));
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let serve_res = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            })
            .await;
            if let Err(err) = serve_res {
                tracing::warn!(error = %err, "LAN pairing HTTP server stopped with error");
            }
        });

        tracing::info!(%local_addr, "Started LinkPulse LAN pairing control server");

        Ok(Arc::new(Self {
            local_addr,
            state,
            bus_handle: None,
            shutdown_tx: Mutex::new(Some(shutdown_tx)),
            task: Mutex::new(Some(task)),
        }))
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn port(&self) -> u16 {
        self.local_addr.port()
    }

    pub fn is_tls_enabled(&self) -> bool {
        self.state.tls_cert_spki.is_some()
    }

    pub fn is_bus_enabled(&self) -> bool {
        self.bus_handle.is_some()
    }

    pub fn bus_handle(&self) -> Option<Arc<BusServerHandle>> {
        self.bus_handle.clone()
    }

    pub fn tls_spki_sha256(&self) -> Option<&str> {
        self.state.tls_cert_spki.as_deref()
    }

    pub fn set_allow_remote(&self, allow: bool) {
        let mut guard = self
            .state
            .inner
            .write()
            .unwrap_or_else(|e| e.into_inner());
        guard.meta.allow_remote = allow;
    }

    pub fn set_low_power_mode(&self, enabled: bool) {
        let mut guard = self
            .state
            .inner
            .write()
            .unwrap_or_else(|e| e.into_inner());
        guard.meta.low_power_mode_enabled = enabled;
    }

    pub fn set_auth_policy(&self, policy: RemoteAuthPolicy) {
        let mut guard = self
            .state
            .inner
            .write()
            .unwrap_or_else(|e| e.into_inner());
        guard.meta.auth_policy = policy;
    }

    pub fn set_account_context(
        &self,
        account_id: Option<String>,
        account_hash: Option<String>,
        account_provider: Option<Arc<dyn AccountDirectoryProvider>>,
    ) {
        let mut guard = self
            .state
            .inner
            .write()
            .unwrap_or_else(|e| e.into_inner());
        guard.meta.account_id = account_id;
        guard.meta.account_hash = account_hash;
        if account_provider.is_some() {
            guard.account_provider = account_provider;
        }
    }

    pub fn update_host_runtime_info(
        &self,
        spki_sha256: Option<String>,
        capabilities: Option<HostCapabilities>,
        local_ip: Option<String>,
    ) {
        let mut guard = self
            .state
            .inner
            .write()
            .unwrap_or_else(|e| e.into_inner());
        let normalized_media_spki = spki_sha256
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        // When running over TLS 1.3, the socket's actual TLS certificate SPKI is immutable and
        // authoritative so SPKI-pinned clients never observe banner/redeem fingerprint drift.
        if self.state.tls_cert_spki.is_none() {
            if let Some(spki) = normalized_media_spki.clone() {
                guard.meta.host_spki_sha256 = spki;
            }
        }
        if let Some(mut caps) = capabilities {
            caps.lan_ctrl_port = self.local_addr.port();
            if self.state.bus_enabled && self.local_addr.port() > 0 {
                caps.tools = default_tool_capabilities();
            }
            if caps.media_spki_sha256.is_none() {
                caps.media_spki_sha256 = normalized_media_spki
                    .clone()
                    .or_else(|| guard.meta.capabilities.media_spki_sha256.clone());
            }
            guard.meta.stream_http_port = caps.stream_http_port;
            guard.meta.stream_https_port = caps.stream_https_port;
            guard.meta.capabilities = caps;
        } else if let Some(media_spki) = normalized_media_spki {
            guard.meta.capabilities.media_spki_sha256 = Some(media_spki);
        }
        if let Some(ip) = local_ip.filter(|s| !s.trim().is_empty()) {
            guard.meta.local_ip = ip;
        }
        let updated_caps = guard.meta.capabilities.clone();
        drop(guard);
        if let Some(ref bus) = self.bus_handle {
            bus.update_host_capabilities(updated_caps);
        }
    }

    pub fn list_pending_requests(&self) -> Vec<LanPairIncomingEvent> {
        let now = Utc::now();
        let mut guard = self
            .state
            .inner
            .write()
            .unwrap_or_else(|e| e.into_inner());
        guard.prune_expired(now);
        guard
            .requests
            .values()
            .filter(|r| r.status == LanPairStatus::Pending && now < r.expires_at)
            .map(|r| LanPairIncomingEvent {
                request_id: r.request_id,
                client_device_id: r.client_device_id.clone(),
                client_name: r.client_name.clone(),
                client_os: r.client_os,
                client_spki_sha256: r.client_spki_sha256.clone(),
                sas_code: r.sas_code.clone(),
                requested_permission: r.requested_permission,
                expires_at: r.expires_at,
            })
            .collect()
    }

    /// Issues a single-use 180-second 6-digit trust code and `linkpulse://pair?...` QR URI
    /// for Track B pairing.
    pub fn create_trust_code(
        &self,
        preset: PermissionPreset,
        custom_permission: Option<LinkPulsePermission>,
    ) -> Result<LanTrustCodeTicket, LanPairError> {
        let now = Utc::now();
        let expires_at = now + ChronoDuration::seconds(TRUST_CODE_TTL_SECS);
        let permission = custom_permission.unwrap_or_else(|| LinkPulsePermission::from_preset(preset));
        let code = generate_6_digit_code();

        let mut guard = self
            .state
            .inner
            .write()
            .unwrap_or_else(|e| e.into_inner());
        guard.prune_expired(now);
        if guard.meta.host_spki_sha256.trim().is_empty() {
            return Err(LanPairError::Unavailable(
                "被控串流引擎尚未就绪，暂无有效证书指纹，无法签发配对信任码".to_string(),
            ));
        }
        guard.redeem_limiter.reset();
        evict_oldest_if_full(&mut guard.trust_codes, MAX_TRUST_CODES, |t| t.expires_at);

        guard.trust_codes.insert(
            code.clone(),
            ActiveTrustCode {
                code: code.clone(),
                permission,
                expires_at,
            },
        );

        let qr_uri = format!(
            "linkpulse://pair?v=1&id={}&host={}&port={}&code={}&fp={}",
            guard.meta.device_id,
            guard.meta.local_ip,
            guard.meta.lan_ctrl_port,
            code,
            guard.meta.host_spki_sha256
        );

        Ok(LanTrustCodeTicket {
            code,
            qr_uri,
            host_device_id: guard.meta.device_id.clone(),
            host_spki_sha256: guard.meta.host_spki_sha256.clone(),
            permission,
            expires_at,
        })
    }

    /// Host user approves or rejects a pending Track A LAN pairing request.
    pub async fn respond_pair_request(
        &self,
        request_id: Uuid,
        decision: LanPairDecision,
    ) -> Result<LanPairStatusResponse, LanPairError> {
        let now = Utc::now();

        let (rec, granted_permission) = {
            let mut guard = self
                .state
                .inner
                .write()
                .unwrap_or_else(|e| e.into_inner());
            let inner = &mut *guard;
            inner.prune_expired(now);

            let Some(rec) = inner.requests.get_mut(&request_id) else {
                return Err(LanPairError::NotFoundOrExpired);
            };
            if rec.status != LanPairStatus::Pending {
                return Err(LanPairError::NotFoundOrExpired);
            }

            if let Some(permission) = decision.resolved_permission() {
                (rec.clone(), permission)
            } else {
                rec.status = LanPairStatus::Rejected;
                rec.message = Some("被控端已拒绝本次局域网配对请求".to_string());
                let client_spki = rec.client_spki_sha256.clone();
                let peer_ip = rec.peer_ip;
                let resp = LanPairStatusResponse {
                    request_id,
                    status: LanPairStatus::Rejected,
                    host_spki_sha256: rec.host_spki_sha256.clone(),
                    granted_permission: None,
                    otp_envelope: None,
                    message: rec.message.clone(),
                };
                inner.record_client_failure(&client_spki, peer_ip, now);
                return Ok(resp);
            }
        };

        // Call host_control outside any lock to avoid holding RwLock across .await.
        let otp_payload =
            issue_otp_with_fallback(&self.state.host_control, &rec.client_name).await?;
        let context = sas_envelope_context(
            rec.request_id,
            &rec.client_nonce,
            &rec.host_nonce,
            &rec.host_spki_sha256,
        );
        let envelope = self.state.cipher.seal(
            &rec.client_cert_pem,
            &rec.client_spki_sha256,
            &otp_payload,
            &context,
        )?;

        let controller_record = TrustedControllerRecord {
            client_device_id: rec.client_device_id.clone(),
            client_name: rec.client_name.clone(),
            client_os: rec.client_os,
            client_spki_sha256: rec.client_spki_sha256.clone(),
            engine_client_uuid: None,
            permission: granted_permission,
            always_use_virtual_display: false,
            origin: TrustOrigin::LanInteractive,
            account_id: None,
            trusted_at: now,
            last_seen_at: Some(now),
        };
        if let Err(err) = self.state.trust_store.upsert_controller(controller_record) {
            tracing::warn!(error = %err, "Failed to persist trusted controller to TrustStore");
        }

        let mut guard = self
            .state
            .inner
            .write()
            .unwrap_or_else(|e| e.into_inner());
        guard.spki_failure_limiters.remove(&rec.client_spki_sha256);
        if let Some(ip) = rec.peer_ip {
            guard.ip_failure_limiters.remove(&ip);
        }
        guard.insert_promotion_bounded(PendingPermissionPromotion {
            client_device_id: rec.client_device_id.clone(),
            client_name: rec.client_name.clone(),
            client_spki_sha256: rec.client_spki_sha256.clone(),
            permission: granted_permission,
            always_use_virtual_display: false,
            created_at: now,
        });

        let entry = guard
            .requests
            .get_mut(&request_id)
            .ok_or(LanPairError::NotFoundOrExpired)?;
        entry.status = LanPairStatus::Approved;
        entry.granted_permission = Some(granted_permission);
        entry.otp_envelope = Some(envelope.clone());
        entry.message = Some("配对已通过".to_string());

        Ok(LanPairStatusResponse {
            request_id,
            status: LanPairStatus::Approved,
            host_spki_sha256: entry.host_spki_sha256.clone(),
            granted_permission: Some(granted_permission),
            otp_envelope: Some(envelope),
            message: entry.message.clone(),
        })
    }

    /// Promotes a newly paired client's permission via `HostControlContract::update_client_permission`,
    /// overcoming Apollo's 2nd-device default `view|list` permission trap.
    ///
    /// `client_spki_or_name` may match the client's `client_spki_sha256`, `client_device_id`, or `client_name`.
    pub async fn promote_paired_client_permission(
        &self,
        client_spki_or_name: &str,
        engine_client_uuid: Option<&str>,
    ) -> Result<Option<LinkPulsePermission>, LanPairError> {
        let lookup = {
            let guard = self
                .state
                .inner
                .read()
                .unwrap_or_else(|e| e.into_inner());
            guard
                .pending_promotions
                .get(client_spki_or_name)
                .cloned()
                .or_else(|| {
                    guard
                        .pending_promotions
                        .values()
                        .find(|p| {
                            p.client_name == client_spki_or_name
                                || p.client_device_id == client_spki_or_name
                        })
                        .cloned()
                })
        };

        let promotion = match lookup {
            Some(p) => p,
            None => match self
                .state
                .trust_store
                .get_controller_by_spki(client_spki_or_name)
            {
                Some(rec) => PendingPermissionPromotion {
                    client_device_id: rec.client_device_id,
                    client_name: rec.client_name,
                    client_spki_sha256: rec.client_spki_sha256,
                    permission: rec.permission,
                    always_use_virtual_display: rec.always_use_virtual_display,
                    created_at: Utc::now(),
                },
                None => return Ok(None),
            },
        };

        let resolved_uuid = match engine_client_uuid {
            Some(uuid) if !uuid.trim().is_empty() => uuid.to_string(),
            _ => {
                let known_uuid = self
                    .state
                    .trust_store
                    .get_controller_by_spki(&promotion.client_spki_sha256)
                    .and_then(|rec| rec.engine_client_uuid)
                    .filter(|u| !u.trim().is_empty());
                let clients = self.state.host_control.list_clients().await?;
                // Security invariant (P0-6): never fall back to matching by spoofable client.name.
                let matched = clients.iter().find(|c| {
                    c.spki_sha256.as_deref() == Some(promotion.client_spki_sha256.as_str())
                        || known_uuid.as_deref() == Some(c.uuid.as_str())
                });
                match matched {
                    Some(c) => c.uuid.clone(),
                    None => {
                        return Err(LanPairError::HostControl(HostControlError::ClientNotFound(
                            promotion.client_spki_sha256,
                        )));
                    }
                }
            }
        };

        self.state
            .host_control
            .update_client_permission(
                &resolved_uuid,
                promotion.permission,
                promotion.always_use_virtual_display,
            )
            .await?;

        if let Some(mut rec) = self
            .state
            .trust_store
            .get_controller_by_spki(&promotion.client_spki_sha256)
        {
            rec.engine_client_uuid = Some(resolved_uuid);
            rec.permission = promotion.permission;
            rec.last_seen_at = Some(Utc::now());
            let _ = self.state.trust_store.upsert_controller(rec);
        }

        let mut guard = self
            .state
            .inner
            .write()
            .unwrap_or_else(|e| e.into_inner());
        guard
            .pending_promotions
            .remove(&promotion.client_spki_sha256);

        Ok(Some(promotion.permission))
    }

    /// Scans `host_control.list_clients()` and promotes every newly paired client that still has a
    /// pending permission promotion recorded.
    pub async fn promote_all_pending_permissions(&self) -> Result<usize, LanPairError> {
        let pending: Vec<PendingPermissionPromotion> = {
            let guard = self
                .state
                .inner
                .read()
                .unwrap_or_else(|e| e.into_inner());
            guard.pending_promotions.values().cloned().collect()
        };
        if pending.is_empty() {
            return Ok(0);
        }

        let clients = self.state.host_control.list_clients().await?;
        let mut promoted = 0usize;
        for item in pending {
            let known_uuid = self
                .state
                .trust_store
                .get_controller_by_spki(&item.client_spki_sha256)
                .and_then(|rec| rec.engine_client_uuid)
                .filter(|u| !u.trim().is_empty());
            // Security invariant (P0-6): only match exact spki_sha256 or known engine_client_uuid.
            let matched = clients.iter().find(|c| {
                c.spki_sha256.as_deref() == Some(item.client_spki_sha256.as_str())
                    || known_uuid.as_deref() == Some(c.uuid.as_str())
            });
            if let Some(client) = matched {
                self.state
                    .host_control
                    .update_client_permission(
                        &client.uuid,
                        item.permission,
                        item.always_use_virtual_display,
                    )
                    .await?;
                if let Some(mut rec) = self
                    .state
                    .trust_store
                    .get_controller_by_spki(&item.client_spki_sha256)
                {
                    rec.engine_client_uuid = Some(client.uuid.clone());
                    rec.last_seen_at = Some(Utc::now());
                    let _ = self.state.trust_store.upsert_controller(rec);
                }
                let mut guard = self
                    .state
                    .inner
                    .write()
                    .unwrap_or_else(|e| e.into_inner());
                guard.pending_promotions.remove(&item.client_spki_sha256);
                promoted += 1;
            }
        }
        Ok(promoted)
    }

    pub fn shutdown(&self) {
        if let Some(ref bus) = self.bus_handle {
            bus.shutdown();
        }
        if let Ok(mut guard) = self.shutdown_tx.lock() {
            if let Some(tx) = guard.take() {
                let _ = tx.send(());
            }
        }
        if let Ok(mut guard) = self.task.lock() {
            if let Some(handle) = guard.take() {
                handle.abort();
            }
        }
    }
}

impl Drop for LanPairingServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn build_lan_pair_router(state: Arc<LanPairState>) -> Router {
    Router::new()
        .route("/lp/v1/info", get(handle_info))
        .route("/lp/v1/pair/request", post(handle_pair_request))
        .route("/lp/v1/pair/status/{request_id}", get(handle_pair_status))
        .route("/lp/v1/pair/redeem", post(handle_pair_redeem))
        .with_state(state)
}

#[derive(Debug, Serialize, Deserialize)]
struct LanErrorBody {
    error: String,
    #[serde(default)]
    code: Option<String>,
}

struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
}

impl ApiError {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(LanErrorBody {
                error: self.message,
                code: Some(self.code.to_string()),
            }),
        )
            .into_response()
    }
}

async fn handle_info(State(state): State<Arc<LanPairState>>) -> Json<LanHostBanner> {
    let mut meta = {
        let guard = state.inner.read().unwrap_or_else(|e| e.into_inner());
        guard.meta.clone()
    };

    let mut engine_running = None;
    if let Ok(runtime_status) = state.host_control.status().await {
        meta.allow_remote = runtime_status.allow_remote;
        meta.low_power_mode_enabled = runtime_status.low_power_mode_enabled;
        meta.capabilities.support_level = runtime_status.support_level;
        if !matches!(
            runtime_status.support_level,
            linkpulse_proto::HostSupportLevel::Unsupported
                | linkpulse_proto::HostSupportLevel::ControllerOnlyFallback
        ) {
            engine_running = Some(runtime_status.engine_running);
        }
        let prev_media_spki = meta.capabilities.media_spki_sha256.clone();
        let status_media_spki = runtime_status
            .host_spki_sha256
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        if state.tls_cert_spki.is_none() {
            if let Some(spki) = status_media_spki.clone() {
                meta.host_spki_sha256 = spki;
            }
        }
        if runtime_status.engine_installed || runtime_status.engine_running {
            let mut caps = runtime_status.capabilities;
            caps.support_level = runtime_status.support_level;
            caps.lan_ctrl_port = meta.lan_ctrl_port;
            if caps.media_spki_sha256.is_none() {
                caps.media_spki_sha256 = status_media_spki.or(prev_media_spki);
            }
            meta.stream_http_port = caps.stream_http_port;
            meta.stream_https_port = caps.stream_https_port;
            meta.capabilities = caps;
        } else if meta.capabilities.media_spki_sha256.is_none() {
            meta.capabilities.media_spki_sha256 = status_media_spki;
        }
    }

    meta.capabilities.lan_ctrl_port = meta.lan_ctrl_port;
    if state.bus_enabled && meta.lan_ctrl_port > 0 {
        meta.capabilities.tools = default_tool_capabilities();
    }

    Json(LanHostBanner {
        contract_version: HOST_CONTRACT_VERSION,
        device_id: meta.device_id,
        device_name: meta.device_name,
        os: meta.os,
        arch: meta.arch,
        allow_remote: meta.allow_remote,
        low_power_mode_enabled: meta.low_power_mode_enabled,
        auth_policy: meta.auth_policy,
        account_hash: meta.account_hash,
        host_spki_sha256: meta.host_spki_sha256,
        stream_http_port: meta.stream_http_port,
        stream_https_port: meta.stream_https_port,
        lan_ctrl_port: meta.lan_ctrl_port,
        engine_running,
        capabilities: meta.capabilities,
    })
}

async fn handle_pair_request(
    State(state): State<Arc<LanPairState>>,
    extensions: Extensions,
    Json(req): Json<LanPairRequest>,
) -> Result<Json<LanPairRequestResponse>, ApiError> {
    let peer_ip = extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(addr)| addr.ip());
    let now = Utc::now();

    // Enforce per-IP sliding window & cooldown before certificate parsing / auth work.
    {
        let mut guard = state.inner.write().unwrap_or_else(|e| e.into_inner());
        guard.prune_expired(now);
        if !guard.meta.allow_remote {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "remote_disabled",
                "目标设备当前未开启远程访问",
            ));
        }
        guard.check_and_record_ip_rate(peer_ip, now)?;
    }

    if req.client_device_id.trim().is_empty()
        || req.client_spki_sha256.trim().is_empty()
        || req.client_nonce.trim().is_empty()
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "缺少必需的客户端标识、SPKI 或随机数",
        ));
    }

    // Security invariant (P0-2): strictly parse X.509 PEM certificate and verify SPKI binding.
    verify_client_cert_pem_spki(&req.client_cert_pem, &req.client_spki_sha256)
        .map_err(|err| ApiError::new(StatusCode::BAD_REQUEST, "invalid_request", err.to_string()))?;

    let (meta, account_provider) = {
        let mut guard = state.inner.write().unwrap_or_else(|e| e.into_inner());
        guard.prune_expired(now);

        if !guard.meta.allow_remote {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "remote_disabled",
                "目标设备当前未开启远程访问",
            ));
        }
        guard.check_and_record_spki_rate(&req.client_spki_sha256, now)?;
        if guard.active_pending_count(now) >= MAX_PENDING_PAIR_REQUESTS {
            return Err(ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                "当前待确认的局域网配对请求已达上限，请稍后再试",
            ));
        }
        (guard.meta.clone(), guard.account_provider.clone())
    };

    let gate = AuthGate::new(meta.auth_policy)
        .with_local_account(meta.account_id.clone())
        .with_account_provider(account_provider);

    let decision = gate
        .evaluate_pair(&req.client_spki_sha256, req.account_assertion.as_ref())
        .await
        .map_err(|err| ApiError::new(StatusCode::FORBIDDEN, "auth_denied", err.to_string()))?;

    if decision == AuthDecision::Deny {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "auth_denied",
            "当前安全策略拒绝此配对请求",
        ));
    }

    let mut host_spki_sha256 = state
        .tls_cert_spki
        .clone()
        .unwrap_or_else(|| meta.host_spki_sha256.clone());
    if state.tls_cert_spki.is_none() {
        if let Ok(st) = state.host_control.status().await {
            if let Some(spki) = st.host_spki_sha256.filter(|s| !s.trim().is_empty()) {
                host_spki_sha256 = spki;
            }
        }
    }
    if host_spki_sha256.trim().is_empty() {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "host_not_ready",
            "被控串流引擎尚未就绪，暂无有效证书指纹",
        ));
    }

    // Security invariant (P0-2): always mint server-side request_id, ignoring client-supplied ID.
    let request_id = Uuid::new_v4();
    let host_nonce = Uuid::new_v4().simple().to_string();
    let sas_code = compute_sas_code(
        &req.client_spki_sha256,
        &host_spki_sha256,
        &req.client_nonce,
        &host_nonce,
    );
    let expires_at = now + ChronoDuration::seconds(PAIR_REQUEST_TTL_SECS);

    // Security invariant (P0-1): hard-isolate dev auto-approval to debug builds only.
    #[cfg(debug_assertions)]
    let auto_approved_dev =
        meta.auto_approve_lan_pair && decision == AuthDecision::RequireUserConfirmation;
    #[cfg(not(debug_assertions))]
    let auto_approved_dev = {
        if meta.auto_approve_lan_pair {
            tracing::warn!(
                "Ignoring auto_approve_lan_pair=true in release build; normal confirmation required"
            );
        }
        false
    };

    if decision == AuthDecision::AllowTrusted || auto_approved_dev {
        let granted_permission = LinkPulsePermission::from_preset(req.requested_permission);
        let otp_payload = issue_otp_with_fallback(&state.host_control, &req.client_name)
            .await
            .map_err(|err| {
                ApiError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "host_control_error",
                    err.to_string(),
                )
            })?;
        let context =
            sas_envelope_context(request_id, &req.client_nonce, &host_nonce, &host_spki_sha256);
        let envelope = state
            .cipher
            .seal(
                &req.client_cert_pem,
                &req.client_spki_sha256,
                &otp_payload,
                &context,
            )
            .map_err(|err| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "cipher", err.to_string()))?;

        let trust_origin = if auto_approved_dev {
            TrustOrigin::LanInteractive
        } else {
            TrustOrigin::SameAccount
        };
        let approval_message = if auto_approved_dev {
            "开发自动信任模式已放行配对".to_string()
        } else {
            "同账号已自动放行配对".to_string()
        };
        let verified_account_id = if decision == AuthDecision::AllowTrusted && !auto_approved_dev {
            meta.account_id
                .clone()
                .or_else(|| req.account_assertion.as_ref().map(|a| a.account_id.clone()))
        } else {
            None
        };

        let _ = state.trust_store.upsert_controller(TrustedControllerRecord {
            client_device_id: req.client_device_id.clone(),
            client_name: req.client_name.clone(),
            client_os: req.client_os,
            client_spki_sha256: req.client_spki_sha256.clone(),
            engine_client_uuid: None,
            permission: granted_permission,
            always_use_virtual_display: false,
            origin: trust_origin,
            account_id: verified_account_id,
            trusted_at: now,
            last_seen_at: Some(now),
        });

        let promo_spki = req.client_spki_sha256.clone();
        {
            let mut guard = state.inner.write().unwrap_or_else(|e| e.into_inner());
            guard.insert_promotion_bounded(PendingPermissionPromotion {
                client_device_id: req.client_device_id.clone(),
                client_name: req.client_name.clone(),
                client_spki_sha256: promo_spki.clone(),
                permission: granted_permission,
                always_use_virtual_display: false,
                created_at: now,
            });
            guard.insert_request_bounded(PendingPairRecord {
                request_id,
                client_device_id: req.client_device_id,
                client_name: req.client_name,
                client_os: req.client_os,
                client_spki_sha256: req.client_spki_sha256,
                client_cert_pem: req.client_cert_pem,
                client_nonce: req.client_nonce,
                host_nonce: host_nonce.clone(),
                host_spki_sha256: host_spki_sha256.clone(),
                sas_code: sas_code.clone(),
                requested_permission: req.requested_permission,
                status: LanPairStatus::Approved,
                granted_permission: Some(granted_permission),
                otp_envelope: Some(envelope.clone()),
                message: Some(approval_message),
                peer_ip,
                expires_at,
            });
        }

        // Elevate the newly paired client on the host engine once OTP pairing finishes,
        // matching strictly by SPKI or known engine_client_uuid (never by client name).
        spawn_background_permission_promotion(Arc::clone(&state), promo_spki, granted_permission);

        return Ok(Json(LanPairRequestResponse {
            request_id,
            status: LanPairStatus::Approved,
            host_device_id: meta.device_id,
            host_spki_sha256,
            host_nonce,
            sas_code,
            expires_at,
            otp_envelope: Some(envelope),
        }));
    }

    // Interactive Track A confirmation flow: re-check cap atomically under write lock.
    let incoming_event = LanPairIncomingEvent {
        request_id,
        client_device_id: req.client_device_id.clone(),
        client_name: req.client_name.clone(),
        client_os: req.client_os,
        client_spki_sha256: req.client_spki_sha256.clone(),
        sas_code: sas_code.clone(),
        requested_permission: req.requested_permission,
        expires_at,
    };

    {
        let mut guard = state.inner.write().unwrap_or_else(|e| e.into_inner());
        guard.prune_expired(now);
        if guard.active_pending_count(now) >= MAX_PENDING_PAIR_REQUESTS {
            return Err(ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                "当前待确认的局域网配对请求已达上限，请稍后再试",
            ));
        }
        guard.insert_request_bounded(PendingPairRecord {
            request_id,
            client_device_id: req.client_device_id,
            client_name: req.client_name,
            client_os: req.client_os,
            client_spki_sha256: req.client_spki_sha256,
            client_cert_pem: req.client_cert_pem,
            client_nonce: req.client_nonce,
            host_nonce: host_nonce.clone(),
            host_spki_sha256: host_spki_sha256.clone(),
            sas_code: sas_code.clone(),
            requested_permission: req.requested_permission,
            status: LanPairStatus::Pending,
            granted_permission: None,
            otp_envelope: None,
            message: Some("等待被控端确认 6 位核验码".to_string()),
            peer_ip,
            expires_at,
        });
    }

    if let Some(ref tx) = state.incoming_tx {
        let _ = tx.send(incoming_event);
    }

    Ok(Json(LanPairRequestResponse {
        request_id,
        status: LanPairStatus::Pending,
        host_device_id: meta.device_id,
        host_spki_sha256,
        host_nonce,
        sas_code,
        expires_at,
        otp_envelope: None,
    }))
}

async fn handle_pair_status(
    State(state): State<Arc<LanPairState>>,
    Path(request_id): Path<Uuid>,
) -> Result<Json<LanPairStatusResponse>, ApiError> {
    let now = Utc::now();
    let mut guard = state.inner.write().unwrap_or_else(|e| e.into_inner());
    guard.prune_expired(now);

    let Some(rec) = guard.requests.get(&request_id) else {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found_or_expired",
            "未找到对应的局域网配对请求",
        ));
    };

    Ok(Json(LanPairStatusResponse {
        request_id: rec.request_id,
        status: rec.status,
        host_spki_sha256: rec.host_spki_sha256.clone(),
        granted_permission: rec.granted_permission,
        otp_envelope: rec.otp_envelope.clone(),
        message: rec.message.clone(),
    }))
}

async fn handle_pair_redeem(
    State(state): State<Arc<LanPairState>>,
    extensions: Extensions,
    Json(req): Json<LanRedeemRequest>,
) -> Result<Json<LanRedeemResponse>, ApiError> {
    let peer_ip = extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(addr)| addr.ip());
    let now = Utc::now();

    {
        let mut guard = state.inner.write().unwrap_or_else(|e| e.into_inner());
        guard.prune_expired(now);

        if !guard.meta.allow_remote {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "remote_disabled",
                "目标设备当前未开启远程访问",
            ));
        }
        if guard.redeem_limiter.is_cooling_down(now) {
            return Err(ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                "信任码尝试次数过多，已触发安全冷却，请稍后再试",
            ));
        }
        guard.check_and_record_ip_rate(peer_ip, now)?;
    }

    if req.client_device_id.trim().is_empty() || req.client_spki_sha256.trim().is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "缺少必需的客户端标识或公钥指纹",
        ));
    }

    // Security invariant (P0-2): strictly parse X.509 PEM certificate and verify SPKI binding.
    verify_client_cert_pem_spki(&req.client_cert_pem, &req.client_spki_sha256)
        .map_err(|err| ApiError::new(StatusCode::BAD_REQUEST, "invalid_request", err.to_string()))?;

    let (meta, account_provider) = {
        let mut guard = state.inner.write().unwrap_or_else(|e| e.into_inner());
        guard.prune_expired(now);

        if !guard.meta.allow_remote {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "remote_disabled",
                "目标设备当前未开启远程访问",
            ));
        }
        if guard.redeem_limiter.is_cooling_down(now) {
            return Err(ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                "信任码尝试次数过多，已触发安全冷却，请稍后再试",
            ));
        }
        guard.check_and_record_spki_rate(&req.client_spki_sha256, now)?;
        (guard.meta.clone(), guard.account_provider.clone())
    };

    // Enforce RemoteAuthPolicy BEFORE checking trust codes (prevents unauthenticated code oracle
    // when SameAccountRequired is enabled).
    let gate = AuthGate::new(meta.auth_policy)
        .with_local_account(meta.account_id.clone())
        .with_account_provider(account_provider);
    let decision = gate
        .evaluate_pair(&req.client_spki_sha256, req.account_assertion.as_ref())
        .await
        .map_err(|err| ApiError::new(StatusCode::FORBIDDEN, "auth_denied", err.to_string()))?;

    let normalized_code = normalize_trust_code(&req.code);
    let ticket = {
        let mut guard = state.inner.write().unwrap_or_else(|e| e.into_inner());
        guard.prune_expired(now);

        if guard.redeem_limiter.is_cooling_down(now) {
            return Err(ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                "信任码尝试次数过多，已触发安全冷却，请稍后再试",
            ));
        }

        match guard.trust_codes.remove(&normalized_code) {
            Some(found) if now < found.expires_at => {
                guard.redeem_limiter.reset();
                found
            }
            _ => {
                let locked_out = guard.redeem_limiter.record_failure(now);
                if locked_out {
                    // Burn active trust codes after 3 wrong attempts to defeat brute-force guessing.
                    guard.trust_codes.clear();
                    return Err(ApiError::new(
                        StatusCode::TOO_MANY_REQUESTS,
                        "rate_limited",
                        "信任码连续输错 3 次，已作废当前信任码并进入冷却期",
                    ));
                }
                return Err(ApiError::new(
                    StatusCode::UNAUTHORIZED,
                    "invalid_trust_code",
                    "6 位信任码无效或已过期",
                ));
            }
        }
    };

    let mut host_spki_sha256 = state
        .tls_cert_spki
        .clone()
        .unwrap_or_else(|| meta.host_spki_sha256.clone());
    let mut stream_http_port = meta.stream_http_port;
    let mut stream_https_port = meta.stream_https_port;
    if let Ok(st) = state.host_control.status().await {
        if state.tls_cert_spki.is_none() {
            if let Some(spki) = st.host_spki_sha256.filter(|s| !s.trim().is_empty()) {
                host_spki_sha256 = spki;
            }
        }
        if st.engine_installed || st.engine_running {
            stream_http_port = st.capabilities.stream_http_port;
            stream_https_port = st.capabilities.stream_https_port;
        }
    }
    if host_spki_sha256.trim().is_empty() {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "host_not_ready",
            "被控串流引擎尚未就绪，暂无有效证书指纹",
        ));
    }

    let otp_payload = issue_otp_with_fallback(&state.host_control, &req.client_name)
        .await
        .map_err(|err| {
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "host_control_error",
                err.to_string(),
            )
        })?;
    let context = redeem_envelope_context(&ticket.code, &host_spki_sha256);
    let envelope = state
        .cipher
        .seal(
            &req.client_cert_pem,
            &req.client_spki_sha256,
            &otp_payload,
            &context,
        )
        .map_err(|err| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "cipher", err.to_string()))?;

    let verified_account_id = if decision == AuthDecision::AllowTrusted {
        meta.account_id
            .clone()
            .or_else(|| req.account_assertion.as_ref().map(|a| a.account_id.clone()))
    } else {
        None
    };

    let _ = state.trust_store.upsert_controller(TrustedControllerRecord {
        client_device_id: req.client_device_id.clone(),
        client_name: req.client_name.clone(),
        client_os: req.client_os,
        client_spki_sha256: req.client_spki_sha256.clone(),
        engine_client_uuid: None,
        permission: ticket.permission,
        always_use_virtual_display: false,
        origin: TrustOrigin::LanOtpQr,
        account_id: verified_account_id,
        trusted_at: now,
        last_seen_at: Some(now),
    });

    let promo_spki = req.client_spki_sha256.clone();
    {
        let mut guard = state.inner.write().unwrap_or_else(|e| e.into_inner());
        guard.insert_promotion_bounded(PendingPermissionPromotion {
            client_device_id: req.client_device_id,
            client_name: req.client_name,
            client_spki_sha256: req.client_spki_sha256,
            permission: ticket.permission,
            always_use_virtual_display: false,
            created_at: now,
        });
    }

    spawn_background_permission_promotion(Arc::clone(&state), promo_spki, ticket.permission);

    Ok(Json(LanRedeemResponse {
        host_device_id: meta.device_id,
        host_device_name: meta.device_name,
        host_spki_sha256,
        granted_permission: ticket.permission,
        stream_http_port,
        stream_https_port,
        otp_envelope: envelope,
    }))
}

fn spawn_background_permission_promotion(
    state: Arc<LanPairState>,
    client_spki: String,
    permission: LinkPulsePermission,
) {
    tokio::spawn(async move {
        for delay_ms in [1000u64, 2000, 3500, 5000] {
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            let Ok(clients) = state.host_control.list_clients().await else {
                continue;
            };
            let known_uuid = state
                .trust_store
                .get_controller_by_spki(&client_spki)
                .and_then(|rec| rec.engine_client_uuid)
                .filter(|u| !u.trim().is_empty());
            // Security invariant (P0-6): never promote by spoofable client.name;
            // require exact spki_sha256 or known engine_client_uuid match.
            let matched = clients.iter().find(|c| {
                c.spki_sha256.as_deref() == Some(client_spki.as_str())
                    || known_uuid.as_deref() == Some(c.uuid.as_str())
            });
            let Some(client) = matched else {
                continue;
            };
            if state
                .host_control
                .update_client_permission(&client.uuid, permission, false)
                .await
                .is_ok()
            {
                if let Some(mut rec) = state.trust_store.get_controller_by_spki(&client_spki) {
                    rec.engine_client_uuid = Some(client.uuid.clone());
                    rec.permission = permission;
                    rec.last_seen_at = Some(Utc::now());
                    let _ = state.trust_store.upsert_controller(rec);
                }
                let mut guard = state.inner.write().unwrap_or_else(|e| e.into_inner());
                guard.pending_promotions.remove(&client_spki);
                break;
            }
        }
    });
}

async fn issue_otp_with_fallback(
    host_control: &Arc<dyn HostControlContract>,
    client_name: &str,
) -> Result<OtpEnvelopePayload, LanPairError> {
    match host_control.issue_engine_otp(client_name).await {
        Ok(ticket) => Ok(OtpEnvelopePayload {
            pin: ticket.pin,
            passphrase: ticket.passphrase,
            expires_at: ticket.expires_at,
            fallback_pin_only: false,
        }),
        Err(otp_err) => {
            tracing::warn!(
                %client_name,
                error = %otp_err,
                "issue_engine_otp failed; falling back to submit_engine_pin"
            );
            let pin = generate_4_digit_pin();
            host_control
                .submit_engine_pin(&pin, client_name)
                .await
                .map_err(LanPairError::HostControl)?;
            Ok(OtpEnvelopePayload {
                pin,
                passphrase: String::new(),
                expires_at: Utc::now() + ChronoDuration::seconds(TRUST_CODE_TTL_SECS),
                fallback_pin_only: true,
            })
        }
    }
}

/// Fetches `GET /lp/v1/info` from a LAN host (always bypassing system HTTP proxies).
pub async fn fetch_lan_host_banner(
    host: &str,
    lan_ctrl_port: u16,
) -> Result<LanHostBanner, LanPairError> {
    let client = build_lan_http_client()?;
    let url = format!("{}/lp/v1/info", lan_base_url(host, lan_ctrl_port));
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|err| LanPairError::Network(err.to_string()))?;
    decode_lan_response(resp).await
}

/// Posts `POST /lp/v1/pair/request` to initiate Track A interactive SAS pairing (`.no_proxy()`).
pub async fn request_lan_pair(
    host: &str,
    lan_ctrl_port: u16,
    req: &LanPairRequest,
) -> Result<LanPairRequestResponse, LanPairError> {
    let client = build_lan_http_client()?;
    let url = format!("{}/lp/v1/pair/request", lan_base_url(host, lan_ctrl_port));
    let resp = client
        .post(url)
        .json(req)
        .send()
        .await
        .map_err(|err| LanPairError::Network(err.to_string()))?;
    decode_lan_response(resp).await
}

/// Polls `GET /lp/v1/pair/status/{request_id}` for approval and encrypted OTP envelope (`.no_proxy()`).
pub async fn poll_lan_pair_status(
    host: &str,
    lan_ctrl_port: u16,
    request_id: Uuid,
) -> Result<LanPairStatusResponse, LanPairError> {
    let client = build_lan_http_client()?;
    let url = format!(
        "{}/lp/v1/pair/status/{request_id}",
        lan_base_url(host, lan_ctrl_port)
    );
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|err| LanPairError::Network(err.to_string()))?;
    decode_lan_response(resp).await
}

/// Redeems a host-issued 6-digit trust code via strict **TLS 1.3 + ALPN `h2` + full SPKI pinning**.
///
/// Always delegates to [`redeem_lan_trust_code_pinned`] so that the server's complete 64-hex SPKI
/// SHA-256 fingerprint is verified in constant time during the TLS 1.3 handshake **BEFORE** any
/// trust-code bytes are transmitted. Plaintext HTTP redemption is disabled in production builds.
pub async fn redeem_lan_trust_code(
    host: &str,
    lan_ctrl_port: u16,
    expected_host_spki_sha256: &str,
    req: &LanRedeemRequest,
) -> Result<LanRedeemResponse, LanPairError> {
    redeem_lan_trust_code_pinned(host, lan_ctrl_port, expected_host_spki_sha256, req).await
}

/// Test-only plaintext HTTP redemption helper explicitly scoped to `#[cfg(test)]` for legacy
/// unit tests exercising [`LanPairingServer::bind`] rate-limiting / PEM-validation handlers.
#[cfg(test)]
async fn redeem_lan_trust_code_plaintext_for_test(
    host: &str,
    lan_ctrl_port: u16,
    req: &LanRedeemRequest,
) -> Result<LanRedeemResponse, LanPairError> {
    let client = build_lan_http_client()?;
    let url = format!("{}/lp/v1/pair/redeem", lan_base_url(host, lan_ctrl_port));
    let resp = client
        .post(url)
        .json(req)
        .send()
        .await
        .map_err(|err| LanPairError::Network(err.to_string()))?;
    decode_lan_response(resp).await
}

/// Strictly verifies a pairing server's TLS 1.3 + ALPN `h2` certificate SPKI SHA-256 in constant
/// time WITHOUT transmitting any HTTP request or trust code bytes.
pub async fn verify_host_tls_spki_before_redeem(
    host: &str,
    lan_ctrl_port: u16,
    expected_host_spki_sha256: &str,
) -> Result<String, LanPairError> {
    let (_, verified_spki, conn_task) =
        connect_pinned_pairing_h2(host, lan_ctrl_port, expected_host_spki_sha256).await?;
    conn_task.abort();
    Ok(verified_spki)
}

/// Fetches `GET /lp/v1/info` over **TLS 1.3 + ALPN `h2`** without a pre-existing SPKI pin.
///
/// Strictly enforces TLS 1.3 + ALPN `h2`, verifies private-key possession via TLS 1.3
/// `CertificateVerify`, and verifies that `banner.host_spki_sha256` matches the peer's TLS
/// certificate SPKI. Intended ONLY for non-security display capability hints and diagnostics
/// before trust is established — callers MUST NEVER treat the returned SPKI as a trust anchor!
pub async fn fetch_lan_host_banner_tls(
    host: &str,
    lan_ctrl_port: u16,
) -> Result<LanHostBanner, LanPairError> {
    let (mut sender, tls_spki, conn_task) =
        connect_tls13_h2_extract_spki(host, lan_ctrl_port).await?;
    let res = send_pinned_h2_request::<(), LanHostBanner>(
        &mut sender,
        hyper::Method::GET,
        "/lp/v1/info",
        None,
    )
    .await;
    conn_task.abort();
    let banner = res?;
    if !verify_spki_sha256_constant_time(&banner.host_spki_sha256, &tls_spki) {
        return Err(LanPairError::SpkiMismatch(format!(
            "主机响应中的 host_spki_sha256 ({}) 与 TLS 1.3 证书指纹 ({}) 不一致",
            banner.host_spki_sha256, tls_spki
        )));
    }
    Ok(banner)
}

/// Initiates first-time Track A interactive SAS pairing (`POST /lp/v1/pair/request`) over
/// **TLS 1.3 + ALPN `h2`**, extracting the peer's verified TLS 1.3 certificate SPKI (`tls_spki`)
/// and enforcing `resp.host_spki_sha256 == tls_spki`.
///
/// Security invariant:
/// - Returns `(resp, tls_spki)`. The caller MUST verify the 6-digit SAS code against `tls_spki`
///   and MUST use [`poll_lan_pair_status_pinned`] / [`fetch_lan_host_banner_pinned`] pinned to
///   `tls_spki` for all subsequent pairing steps.
/// - Never falls back to plaintext HTTP or TLS 1.2.
pub async fn request_lan_pair_tls_sas(
    host: &str,
    lan_ctrl_port: u16,
    req: &LanPairRequest,
) -> Result<(LanPairRequestResponse, String), LanPairError> {
    let (mut sender, tls_spki, conn_task) =
        connect_tls13_h2_extract_spki(host, lan_ctrl_port).await?;
    let res = send_pinned_h2_request(
        &mut sender,
        hyper::Method::POST,
        "/lp/v1/pair/request",
        Some(req),
    )
    .await;
    conn_task.abort();
    let body: LanPairRequestResponse = res?;
    if !verify_spki_sha256_constant_time(&body.host_spki_sha256, &tls_spki) {
        return Err(LanPairError::SpkiMismatch(format!(
            "主机响应中的 host_spki_sha256 ({}) 与 TLS 1.3 证书指纹 ({}) 不一致",
            body.host_spki_sha256, tls_spki
        )));
    }
    Ok((body, tls_spki))
}

/// Fetches `GET /lp/v1/info` over a **TLS 1.3 + ALPN `h2` SPKI-pinned** tunnel, verifying the
/// server's certificate SPKI in constant time before sending any HTTP data.
pub async fn fetch_lan_host_banner_pinned(
    host: &str,
    lan_ctrl_port: u16,
    expected_host_spki_sha256: &str,
) -> Result<LanHostBanner, LanPairError> {
    let (mut sender, verified_spki, conn_task) =
        connect_pinned_pairing_h2(host, lan_ctrl_port, expected_host_spki_sha256).await?;
    let res = send_pinned_h2_request::<(), LanHostBanner>(
        &mut sender,
        hyper::Method::GET,
        "/lp/v1/info",
        None,
    )
    .await;
    conn_task.abort();
    let banner = res?;
    if !verify_spki_sha256_constant_time(&banner.host_spki_sha256, &verified_spki) {
        return Err(LanPairError::SpkiMismatch(format!(
            "主机响应中的 host_spki_sha256 ({}) 与已验证的 TLS 证书指纹 ({}) 不一致",
            banner.host_spki_sha256, verified_spki
        )));
    }
    Ok(banner)
}

/// Initiates Track A interactive SAS pairing over a **TLS 1.3 + ALPN `h2` SPKI-pinned** tunnel.
pub async fn request_lan_pair_pinned(
    host: &str,
    lan_ctrl_port: u16,
    expected_host_spki_sha256: &str,
    req: &LanPairRequest,
) -> Result<LanPairRequestResponse, LanPairError> {
    let (mut sender, verified_spki, conn_task) =
        connect_pinned_pairing_h2(host, lan_ctrl_port, expected_host_spki_sha256).await?;
    let res = send_pinned_h2_request(
        &mut sender,
        hyper::Method::POST,
        "/lp/v1/pair/request",
        Some(req),
    )
    .await;
    conn_task.abort();
    let body: LanPairRequestResponse = res?;
    if !verify_spki_sha256_constant_time(&body.host_spki_sha256, &verified_spki) {
        return Err(LanPairError::SpkiMismatch(format!(
            "主机响应中的 host_spki_sha256 ({}) 与已验证的 TLS 证书指纹 ({}) 不一致",
            body.host_spki_sha256, verified_spki
        )));
    }
    Ok(body)
}

/// Polls `GET /lp/v1/pair/status/{request_id}` over a **TLS 1.3 + ALPN `h2` SPKI-pinned** tunnel.
pub async fn poll_lan_pair_status_pinned(
    host: &str,
    lan_ctrl_port: u16,
    expected_host_spki_sha256: &str,
    request_id: Uuid,
) -> Result<LanPairStatusResponse, LanPairError> {
    let (mut sender, verified_spki, conn_task) =
        connect_pinned_pairing_h2(host, lan_ctrl_port, expected_host_spki_sha256).await?;
    let path = format!("/lp/v1/pair/status/{request_id}");
    let res =
        send_pinned_h2_request::<(), LanPairStatusResponse>(&mut sender, hyper::Method::GET, &path, None)
            .await;
    conn_task.abort();
    let body = res?;
    if !verify_spki_sha256_constant_time(&body.host_spki_sha256, &verified_spki) {
        return Err(LanPairError::SpkiMismatch(format!(
            "主机响应中的 host_spki_sha256 ({}) 与已验证的 TLS 证书指纹 ({}) 不一致",
            body.host_spki_sha256, verified_spki
        )));
    }
    Ok(body)
}

/// Redeems a host-issued 6-digit trust code over **TLS 1.3 + ALPN `h2`**, strictly verifying the
/// server's X.509 certificate SPKI SHA-256 against `expected_host_spki_sha256` in constant time
/// **BEFORE** serializing or transmitting a single byte of `req.code`.
///
/// Never falls back to plaintext HTTP: any MITM certificate or plaintext downgrade aborts during
/// the TLS 1.3 handshake with zero leakage of the 6-digit trust code.
pub async fn redeem_lan_trust_code_pinned(
    host: &str,
    lan_ctrl_port: u16,
    expected_host_spki_sha256: &str,
    req: &LanRedeemRequest,
) -> Result<LanRedeemResponse, LanPairError> {
    // Step 1: Complete TLS 1.3 + ALPN h2 + constant-time SPKI verification BEFORE sending code.
    let (mut sender, verified_spki, conn_task) =
        connect_pinned_pairing_h2(host, lan_ctrl_port, expected_host_spki_sha256).await?;

    // Step 2: Only after server identity & private-key possession are proven, send redeem request.
    let res = send_pinned_h2_request(
        &mut sender,
        hyper::Method::POST,
        "/lp/v1/pair/redeem",
        Some(req),
    )
    .await;
    conn_task.abort();

    let redeemed: LanRedeemResponse = res?;
    if !verify_spki_sha256_constant_time(&redeemed.host_spki_sha256, &verified_spki) {
        return Err(LanPairError::SpkiMismatch(format!(
            "兑换响应中的 host_spki_sha256 ({}) 与已验证的 TLS 证书指纹 ({}) 不一致",
            redeemed.host_spki_sha256, verified_spki
        )));
    }
    Ok(redeemed)
}

const MAX_PAIR_H2_BODY_BYTES: usize = 64 * 1024;

async fn connect_tls13_h2_extract_spki(
    host: &str,
    lan_ctrl_port: u16,
) -> Result<
    (
        hyper::client::conn::http2::SendRequest<Full<Bytes>>,
        String,
        JoinHandle<()>,
    ),
    LanPairError,
> {
    let (tls_cfg, verifier) =
        BusTlsClientConfig::build_tls13_sas_bootstrap_client_config(vec![BUS_ALPN_H2.to_vec()])
            .map_err(|err| LanPairError::InvalidRequest(err.to_string()))?;

    let dial_addr = format_pair_dial_addr(host, lan_ctrl_port);
    let tcp = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(&dial_addr))
        .await
        .map_err(|_| LanPairError::Network(format!("连接配对服务端 {dial_addr} 超时")))?
        .map_err(|err| LanPairError::Network(format!("连接配对服务端失败: {err}")))?;
    let _ = tcp.set_nodelay(true);

    let connector = TlsConnector::from(tls_cfg);
    let tls_stream = match tokio::time::timeout(
        Duration::from_secs(10),
        connector.connect(tls_server_name(host), tcp),
    )
    .await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(io_err)) => {
            return Err(LanPairError::Network(format!(
                "TLS 1.3 配对握手失败: {io_err}"
            )));
        }
        Err(_) => {
            return Err(LanPairError::Network("TLS 1.3 配对握手超时".to_string()));
        }
    };

    let (_, client_conn) = tls_stream.get_ref();
    verify_tls13_h2_negotiated(client_conn)
        .map_err(|err| LanPairError::Network(err.to_string()))?;
    let verified_spki = extract_peer_spki_sha256(client_conn)
        .map_err(|err| LanPairError::Network(err.to_string()))?
        .or_else(|| verifier.verified_spki())
        .ok_or_else(|| LanPairError::SpkiMismatch("无法提取服务端 TLS 证书指纹".to_string()))?;

    let (sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls_stream))
            .await
            .map_err(|err| LanPairError::Network(format!("HTTP/2 配对握手失败: {err}")))?;

    let conn_task = tokio::spawn(async move {
        if let Err(err) = conn.await {
            tracing::debug!(error = %err, "TLS SAS pairing HTTP/2 connection ended");
        }
    });

    Ok((sender, verified_spki, conn_task))
}

async fn connect_pinned_pairing_h2(
    host: &str,
    lan_ctrl_port: u16,
    expected_host_spki_sha256: &str,
) -> Result<
    (
        hyper::client::conn::http2::SendRequest<Full<Bytes>>,
        String,
        JoinHandle<()>,
    ),
    LanPairError,
> {
    let expected_norm = normalize_spki_sha256(expected_host_spki_sha256).map_err(|err| {
        LanPairError::InvalidRequest(format!("缺少或无效的服务端预期 SPKI 指纹: {err}"))
    })?;

    let (tls_cfg, verifier) = BusTlsClientConfig::build_first_pair_client_config(
        &expected_norm,
        vec![BUS_ALPN_H2.to_vec()],
    )
    .map_err(|err| LanPairError::InvalidRequest(err.to_string()))?;

    let dial_addr = format_pair_dial_addr(host, lan_ctrl_port);
    let tcp = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(&dial_addr))
        .await
        .map_err(|_| LanPairError::Network(format!("连接配对服务端 {dial_addr} 超时")))?
        .map_err(|err| LanPairError::Network(format!("连接配对服务端失败: {err}")))?;
    let _ = tcp.set_nodelay(true);

    let connector = TlsConnector::from(tls_cfg);
    let tls_stream = match tokio::time::timeout(
        Duration::from_secs(10),
        connector.connect(tls_server_name(host), tcp),
    )
    .await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(io_err)) => {
            if let Some(mismatch) = verifier.take_mismatch() {
                return Err(LanPairError::SpkiMismatch(mismatch.to_string()));
            }
            return Err(LanPairError::Network(format!(
                "TLS 1.3 握手失败（未发送任何配对信任码）: {io_err}"
            )));
        }
        Err(_) => {
            return Err(LanPairError::Network(
                "TLS 1.3 配对握手超时（未发送任何配对信任码）".to_string(),
            ));
        }
    };

    let (_, client_conn) = tls_stream.get_ref();
    verify_tls13_h2_negotiated(client_conn)
        .map_err(|err| LanPairError::Network(err.to_string()))?;
    let verified_spki = extract_peer_spki_sha256(client_conn)
        .map_err(|err| LanPairError::Network(err.to_string()))?
        .or_else(|| verifier.verified_spki())
        .ok_or_else(|| LanPairError::SpkiMismatch("无法提取服务端 TLS 证书指纹".to_string()))?;

    if !verify_spki_sha256_constant_time(&verified_spki, &expected_norm) {
        return Err(LanPairError::SpkiMismatch(format!(
            "预期 {expected_norm}，实际 {verified_spki}"
        )));
    }

    let (sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls_stream))
            .await
            .map_err(|err| LanPairError::Network(format!("HTTP/2 配对握手失败: {err}")))?;

    let conn_task = tokio::spawn(async move {
        if let Err(err) = conn.await {
            tracing::debug!(error = %err, "Pinned TLS pairing HTTP/2 connection ended");
        }
    });

    Ok((sender, verified_spki, conn_task))
}

async fn send_pinned_h2_request<Req: Serialize, Resp: DeserializeOwned>(
    sender: &mut hyper::client::conn::http2::SendRequest<Full<Bytes>>,
    method: hyper::Method,
    path: &str,
    body: Option<&Req>,
) -> Result<Resp, LanPairError> {
    let payload = match body {
        Some(val) => Bytes::from(
            serde_json::to_vec(val)
                .map_err(|err| LanPairError::InvalidRequest(format!("序列化配对请求失败: {err}")))?,
        ),
        None => Bytes::new(),
    };

    let mut builder = hyper::Request::builder()
        .method(method)
        .uri(format!("https://linkpulse.local{path}"));
    if !payload.is_empty() {
        builder = builder.header(hyper::header::CONTENT_TYPE, "application/json");
    }
    let req = builder
        .body(Full::new(payload))
        .map_err(|err| LanPairError::InvalidRequest(format!("构造配对请求失败: {err}")))?;

    let resp = tokio::time::timeout(Duration::from_secs(10), sender.send_request(req))
        .await
        .map_err(|_| LanPairError::Network("等待配对响应超时".to_string()))?
        .map_err(|err| LanPairError::Network(format!("发送配对请求失败: {err}")))?;

    let status = resp.status();
    let collected = resp
        .into_body()
        .collect()
        .await
        .map_err(|err| LanPairError::Network(format!("读取配对响应体失败: {err}")))?
        .to_bytes();

    if status.is_success() {
        return serde_json::from_slice::<Resp>(&collected)
            .map_err(|err| LanPairError::Network(format!("解析局域网配对响应失败: {err}")));
    }

    let status_u16 = status.as_u16();
    let parsed_err = serde_json::from_slice::<LanErrorBody>(&collected).ok();
    let code = parsed_err.as_ref().and_then(|e| e.code.as_deref());
    let message = parsed_err
        .as_ref()
        .map(|e| e.error.clone())
        .unwrap_or_else(|| format!("对端返回 HTTP {status_u16}"));

    match (status_u16, code) {
        (429, _) | (_, Some("rate_limited")) => Err(LanPairError::RateLimited),
        (_, Some("invalid_trust_code")) => Err(LanPairError::InvalidTrustCode),
        (404 | 410, _) | (_, Some("not_found_or_expired")) => Err(LanPairError::NotFoundOrExpired),
        _ => Err(LanPairError::Remote {
            status: status_u16,
            message,
        }),
    }
}

async fn dispatch_raw_h2_pair_stream(
    state: Arc<LanPairState>,
    peer_addr: SocketAddr,
    req: http::Request<h2::RecvStream>,
    respond: h2::server::SendResponse<Bytes>,
) {
    let method = req.method().clone();
    let path = req.uri().path().to_string();

    let (status, raw_body) = match (method, path.as_str()) {
        (http::Method::GET, "/lp/v1/info") => {
            let Json(banner) = handle_info(State(state)).await;
            encode_json_pair_reply(StatusCode::OK, &banner)
        }
        (http::Method::POST, "/lp/v1/pair/request") => {
            match read_raw_h2_json_body::<LanPairRequest>(req.into_body()).await {
                Ok(payload) => {
                    let mut ext = Extensions::new();
                    ext.insert(ConnectInfo(peer_addr));
                    match handle_pair_request(State(state), ext, Json(payload)).await {
                        Ok(Json(body)) => encode_json_pair_reply(StatusCode::OK, &body),
                        Err(err) => encode_api_error_pair_reply(err),
                    }
                }
                Err(err) => encode_api_error_pair_reply(err),
            }
        }
        (http::Method::GET, p) if p.starts_with("/lp/v1/pair/status/") => {
            let id_str = &p["/lp/v1/pair/status/".len()..];
            match Uuid::parse_str(id_str) {
                Ok(request_id) => match handle_pair_status(State(state), Path(request_id)).await {
                    Ok(Json(body)) => encode_json_pair_reply(StatusCode::OK, &body),
                    Err(err) => encode_api_error_pair_reply(err),
                },
                Err(_) => encode_api_error_pair_reply(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "无效的配对请求 ID",
                )),
            }
        }
        (http::Method::POST, "/lp/v1/pair/redeem") => {
            match read_raw_h2_json_body::<LanRedeemRequest>(req.into_body()).await {
                Ok(payload) => {
                    let mut ext = Extensions::new();
                    ext.insert(ConnectInfo(peer_addr));
                    match handle_pair_redeem(State(state), ext, Json(payload)).await {
                        Ok(Json(body)) => encode_json_pair_reply(StatusCode::OK, &body),
                        Err(err) => encode_api_error_pair_reply(err),
                    }
                }
                Err(err) => encode_api_error_pair_reply(err),
            }
        }
        _ => encode_api_error_pair_reply(ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            "未知的局域网配对路径",
        )),
    };

    send_raw_h2_json_response(respond, status, raw_body).await;
}

async fn read_raw_h2_json_body<T: DeserializeOwned>(
    mut recv: h2::RecvStream,
) -> Result<T, ApiError> {
    let mut collected = Vec::new();
    while let Some(chunk_res) = recv.data().await {
        let chunk = chunk_res.map_err(|err| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                format!("读取请求体失败: {err}"),
            )
        })?;
        let len = chunk.len();
        let _ = recv.flow_control().release_capacity(len);
        if collected.len().saturating_add(len) > MAX_PAIR_H2_BODY_BYTES {
            return Err(ApiError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "invalid_request",
                "配对请求体超出大小上限",
            ));
        }
        collected.extend_from_slice(&chunk);
    }
    serde_json::from_slice::<T>(&collected).map_err(|err| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            format!("解析配对请求 JSON 失败: {err}"),
        )
    })
}

fn encode_json_pair_reply<T: Serialize>(status: StatusCode, body: &T) -> (StatusCode, Bytes) {
    let raw = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    (status, Bytes::from(raw))
}

fn encode_api_error_pair_reply(err: ApiError) -> (StatusCode, Bytes) {
    encode_json_pair_reply(
        err.status,
        &LanErrorBody {
            error: err.message,
            code: Some(err.code.to_string()),
        },
    )
}

async fn send_raw_h2_json_response(
    mut respond: h2::server::SendResponse<Bytes>,
    status: StatusCode,
    body: Bytes,
) {
    let resp = http::Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "application/json")
        .header(http::header::CONTENT_LENGTH, body.len().to_string())
        .body(())
        .expect("valid JSON HTTP/2 response");
    if body.is_empty() {
        let _ = respond.send_response(resp, true);
        return;
    }
    if let Ok(mut send_stream) = respond.send_response(resp, false) {
        let _ = h2_send_bytes_and_finish(&mut send_stream, body).await;
    }
}

async fn dispatch_tls_h2_pair_request(
    state: Arc<LanPairState>,
    peer_addr: SocketAddr,
    req: hyper::Request<hyper::body::Incoming>,
) -> hyper::Response<Full<Bytes>> {
    let method = req.method().clone();
    let path = req.uri().path().to_string();

    match (method, path.as_str()) {
        (hyper::Method::GET, "/lp/v1/info") => {
            let Json(banner) = handle_info(State(state)).await;
            json_h2_response(StatusCode::OK, &banner)
        }
        (hyper::Method::POST, "/lp/v1/pair/request") => {
            match read_h2_json_body::<LanPairRequest>(req).await {
                Ok(payload) => {
                    let mut ext = Extensions::new();
                    ext.insert(ConnectInfo(peer_addr));
                    match handle_pair_request(State(state), ext, Json(payload)).await {
                        Ok(Json(body)) => json_h2_response(StatusCode::OK, &body),
                        Err(err) => api_error_h2_response(err),
                    }
                }
                Err(err) => api_error_h2_response(err),
            }
        }
        (hyper::Method::GET, p) if p.starts_with("/lp/v1/pair/status/") => {
            let id_str = &p["/lp/v1/pair/status/".len()..];
            let Ok(request_id) = Uuid::parse_str(id_str) else {
                return api_error_h2_response(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "无效的配对请求 ID",
                ));
            };
            match handle_pair_status(State(state), Path(request_id)).await {
                Ok(Json(body)) => json_h2_response(StatusCode::OK, &body),
                Err(err) => api_error_h2_response(err),
            }
        }
        (hyper::Method::POST, "/lp/v1/pair/redeem") => {
            match read_h2_json_body::<LanRedeemRequest>(req).await {
                Ok(payload) => {
                    let mut ext = Extensions::new();
                    ext.insert(ConnectInfo(peer_addr));
                    match handle_pair_redeem(State(state), ext, Json(payload)).await {
                        Ok(Json(body)) => json_h2_response(StatusCode::OK, &body),
                        Err(err) => api_error_h2_response(err),
                    }
                }
                Err(err) => api_error_h2_response(err),
            }
        }
        _ => api_error_h2_response(ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            "未知的局域网配对路径",
        )),
    }
}

async fn read_h2_json_body<T: DeserializeOwned>(
    req: hyper::Request<hyper::body::Incoming>,
) -> Result<T, ApiError> {
    let mut body = req.into_body();
    let mut collected = Vec::new();
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|err| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                format!("读取请求体失败: {err}"),
            )
        })?;
        if let Ok(data) = frame.into_data() {
            if collected.len().saturating_add(data.len()) > MAX_PAIR_H2_BODY_BYTES {
                return Err(ApiError::new(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "invalid_request",
                    "配对请求体超出大小上限",
                ));
            }
            collected.extend_from_slice(&data);
        }
    }
    serde_json::from_slice::<T>(&collected).map_err(|err| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            format!("解析配对请求 JSON 失败: {err}"),
        )
    })
}

fn json_h2_response<T: Serialize>(status: StatusCode, body: &T) -> hyper::Response<Full<Bytes>> {
    let raw = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    hyper::Response::builder()
        .status(status)
        .header(hyper::header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(raw)))
        .expect("valid JSON HTTP/2 response")
}

fn api_error_h2_response(err: ApiError) -> hyper::Response<Full<Bytes>> {
    json_h2_response(
        err.status,
        &LanErrorBody {
            error: err.message,
            code: Some(err.code.to_string()),
        },
    )
}

fn format_pair_dial_addr(host: &str, port: u16) -> String {
    let trimmed = host.trim();
    if trimmed.contains(':') && !trimmed.starts_with('[') {
        format!("[{trimmed}]:{port}")
    } else {
        format!("{trimmed}:{port}")
    }
}

fn build_lan_http_client() -> Result<reqwest::Client, LanPairError> {
    reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|err| LanPairError::Network(err.to_string()))
}

fn lan_base_url(host: &str, port: u16) -> String {
    let trimmed = host.trim();
    if trimmed.contains(':') && !trimmed.starts_with('[') {
        format!("http://[{trimmed}]:{port}")
    } else {
        format!("http://{trimmed}:{port}")
    }
}

async fn decode_lan_response<T: DeserializeOwned>(
    resp: reqwest::Response,
) -> Result<T, LanPairError> {
    let status = resp.status();
    if status.is_success() {
        return resp
            .json::<T>()
            .await
            .map_err(|err| LanPairError::Network(format!("解析局域网配对响应失败: {err}")));
    }

    let status_u16 = status.as_u16();
    let parsed_err = resp.json::<LanErrorBody>().await.ok();
    let code = parsed_err.as_ref().and_then(|e| e.code.as_deref());
    let message = parsed_err
        .as_ref()
        .map(|e| e.error.clone())
        .unwrap_or_else(|| format!("对端返回 HTTP {status_u16}"));

    match (status_u16, code) {
        (429, _) | (_, Some("rate_limited")) => Err(LanPairError::RateLimited),
        (_, Some("invalid_trust_code")) => Err(LanPairError::InvalidTrustCode),
        (404 | 410, _) | (_, Some("not_found_or_expired")) => Err(LanPairError::NotFoundOrExpired),
        _ => Err(LanPairError::Remote {
            status: status_u16,
            message,
        }),
    }
}

fn generate_6_digit_code() -> String {
    let mut h = Sha256::new();
    h.update(Uuid::new_v4().as_bytes());
    h.update(Uuid::new_v4().as_bytes());
    let d = h.finalize();
    let raw = u32::from_be_bytes([d[0], d[1], d[2], d[3]]);
    format!("{:06}", raw % 1_000_000)
}

fn generate_4_digit_pin() -> String {
    let mut h = Sha256::new();
    h.update(Uuid::new_v4().as_bytes());
    let d = h.finalize();
    let raw = u32::from_be_bytes([d[0], d[1], d[2], d[3]]);
    format!("{:04}", raw % 10_000)
}

/// Computes a short stable hex hash of an account ID for mDNS TXT `ah` / `LanHostBanner`.
pub fn compute_account_hash(account_id: &str) -> String {
    let digest = Sha256::digest(account_id.as_bytes());
    let mut out = String::with_capacity(16);
    for b in &digest[..8] {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn finalize_sha256(hasher: Sha256) -> [u8; 32] {
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest[..32]);
    out
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = Sha256::digest(key);
        key_block[..32].copy_from_slice(&hashed[..32]);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = finalize_sha256(inner);

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    finalize_sha256(outer)
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn base64_decode(input: &str) -> Result<Vec<u8>, LanPairError> {
    let filtered: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if filtered.is_empty() || filtered.len() % 4 != 0 {
        return Err(LanPairError::Cipher(
            "invalid base64 payload length".to_string(),
        ));
    }

    let val = |byte: u8| -> Result<u8, LanPairError> {
        match byte {
            b'A'..=b'Z' => Ok(byte - b'A'),
            b'a'..=b'z' => Ok(byte - b'a' + 26),
            b'0'..=b'9' => Ok(byte - b'0' + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            other => Err(LanPairError::Cipher(format!(
                "invalid base64 byte: 0x{other:02x}"
            ))),
        }
    };

    let mut out = Vec::with_capacity((filtered.len() / 4) * 3);
    for (idx, chunk) in filtered.chunks_exact(4).enumerate() {
        let is_last = (idx + 1) * 4 == filtered.len();
        let v0 = val(chunk[0])?;
        let v1 = val(chunk[1])?;
        if chunk[2] == b'=' {
            if chunk[3] != b'=' || !is_last {
                return Err(LanPairError::Cipher("misplaced base64 padding".to_string()));
            }
            out.push((v0 << 2) | (v1 >> 4));
        } else if chunk[3] == b'=' {
            if !is_last {
                return Err(LanPairError::Cipher("misplaced base64 padding".to_string()));
            }
            let v2 = val(chunk[2])?;
            out.push((v0 << 2) | (v1 >> 4));
            out.push(((v1 & 0x0F) << 4) | (v2 >> 2));
        } else {
            let v2 = val(chunk[2])?;
            let v3 = val(chunk[3])?;
            out.push((v0 << 2) | (v1 >> 4));
            out.push(((v1 & 0x0F) << 4) | (v2 >> 2));
            out.push(((v2 & 0x03) << 6) | v3);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use async_trait::async_trait;
    use linkpulse_proto::{
        apollo_perm_bits, AccountTrustAssertion, EngineOtpTicket, HostRuntimeStatus,
        HostSupportLevel, PairedEngineClient, PermissionKind,
    };

    use super::*;

    struct MockHostControl {
        host_spki: String,
        fail_otp: AtomicBool,
        submitted_pins: Mutex<Vec<(String, String)>>,
        clients: Mutex<Vec<PairedEngineClient>>,
    }

    impl MockHostControl {
        fn new(host_spki: &str) -> Self {
            Self {
                host_spki: host_spki.to_string(),
                fail_otp: AtomicBool::new(false),
                submitted_pins: Mutex::new(Vec::new()),
                clients: Mutex::new(Vec::new()),
            }
        }

        fn register_apollo_second_device(&self, uuid: &str, name: &str, spki: &str) {
            // Simulate Apollo's 2nd-device default `view | list` permission trap.
            let trapped = LinkPulsePermission::from_apollo_bits(
                apollo_perm_bits::VIEW | apollo_perm_bits::LIST,
            );
            self.clients.lock().unwrap().push(PairedEngineClient {
                uuid: uuid.to_string(),
                name: name.to_string(),
                permission: trapped,
                always_use_virtual_display: false,
                connected: false,
                spki_sha256: Some(spki.to_string()),
                paired_at: Some(Utc::now()),
            });
        }
    }

    #[async_trait]
    impl HostControlContract for MockHostControl {
        async fn status(&self) -> Result<HostRuntimeStatus, HostControlError> {
            let mut st = HostRuntimeStatus::unsupported("mock host");
            st.support_level = HostSupportLevel::FullHost;
            st.allow_remote = true;
            st.engine_installed = true;
            st.engine_running = true;
            st.host_spki_sha256 = Some(self.host_spki.clone());
            Ok(st)
        }

        async fn probe(&self, _allow_remote: bool) -> Result<HostRuntimeStatus, HostControlError> {
            self.status().await
        }

        async fn set_allow_remote(
            &self,
            _allow: bool,
        ) -> Result<HostRuntimeStatus, HostControlError> {
            self.status().await
        }

        async fn issue_engine_otp(
            &self,
            _client_name: &str,
        ) -> Result<EngineOtpTicket, HostControlError> {
            if self.fail_otp.load(Ordering::SeqCst) {
                return Err(HostControlError::Unsupported);
            }
            Ok(EngineOtpTicket {
                pin: "7391".to_string(),
                passphrase: "lp-secret-passphrase".to_string(),
                expires_at: Utc::now() + ChronoDuration::seconds(180),
                host_spki_sha256: Some(self.host_spki.clone()),
            })
        }

        async fn submit_engine_pin(
            &self,
            pin: &str,
            client_name: &str,
        ) -> Result<(), HostControlError> {
            self.submitted_pins
                .lock()
                .unwrap()
                .push((pin.to_string(), client_name.to_string()));
            Ok(())
        }

        async fn list_clients(&self) -> Result<Vec<PairedEngineClient>, HostControlError> {
            Ok(self.clients.lock().unwrap().clone())
        }

        async fn update_client_permission(
            &self,
            uuid: &str,
            perm: LinkPulsePermission,
            always_vdisp: bool,
        ) -> Result<(), HostControlError> {
            let mut guard = self.clients.lock().unwrap();
            let client = guard
                .iter_mut()
                .find(|c| c.uuid == uuid)
                .ok_or_else(|| HostControlError::ClientNotFound(uuid.to_string()))?;
            client.permission = perm;
            client.always_use_virtual_display = always_vdisp;
            Ok(())
        }

        async fn revoke_client(&self, uuid: &str) -> Result<(), HostControlError> {
            self.clients.lock().unwrap().retain(|c| c.uuid != uuid);
            Ok(())
        }

        async fn disconnect_session(&self, _uuid: Option<&str>) -> Result<(), HostControlError> {
            Ok(())
        }

        async fn send_sas(&self) -> Result<(), HostControlError> {
            Ok(())
        }

        async fn open_permission_settings(
            &self,
            _kind: PermissionKind,
        ) -> Result<(), HostControlError> {
            Ok(())
        }

        async fn shutdown(&self) -> Result<(), HostControlError> {
            Ok(())
        }
    }

    struct MockAccountProvider {
        local_account_id: String,
        expected_signature: String,
    }

    #[async_trait]
    impl AccountDirectoryProvider for MockAccountProvider {
        async fn current_account_id(&self) -> Option<String> {
            Some(self.local_account_id.clone())
        }

        async fn verify_assertion(
            &self,
            assertion: &AccountTrustAssertion,
            expected_client_spki: &str,
        ) -> Result<String, AuthGateError> {
            if assertion.client_spki_sha256 != expected_client_spki {
                return Err(AuthGateError::AccountAssertionInvalid(
                    "SPKI mismatch".to_string(),
                ));
            }
            if assertion.signature != self.expected_signature {
                return Err(AuthGateError::AccountAssertionInvalid(
                    "invalid signature".to_string(),
                ));
            }
            Ok(assertion.account_id.clone())
        }

        async fn list_account_devices(
            &self,
        ) -> Result<Vec<linkpulse_proto::DeviceInfo>, crate::CoreError> {
            Ok(Vec::new())
        }
    }

    fn der_tlv_test(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = value.len();
        if len < 128 {
            out.push(len as u8);
        } else if len <= 0xFF {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.push(((len >> 8) & 0xFF) as u8);
            out.push((len & 0xFF) as u8);
        }
        out.extend_from_slice(value);
        out
    }

    fn make_test_cert_pem(seed: u8) -> (String, String) {
        let spki_alg = der_tlv_test(
            0x30,
            &[
                0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00,
            ],
        );
        let mut key_bits = vec![0x00u8];
        key_bits.extend((0u8..140u8).map(|i| i.wrapping_mul(13).wrapping_add(seed)));
        let spki_bits = der_tlv_test(0x03, &key_bits);
        let mut spki_inner = Vec::new();
        spki_inner.extend_from_slice(&spki_alg);
        spki_inner.extend_from_slice(&spki_bits);
        let spki_der = der_tlv_test(0x30, &spki_inner);

        let v3_int = der_tlv_test(0x02, &[0x02]);
        let mut tbs_body = Vec::new();
        tbs_body.extend_from_slice(&der_tlv_test(0xA0, &v3_int));
        tbs_body.extend_from_slice(&der_tlv_test(0x02, &[0x01, seed.max(1)]));
        let sig_alg = der_tlv_test(
            0x30,
            &[
                0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00,
            ],
        );
        tbs_body.extend_from_slice(&sig_alg);
        let cn_name = der_tlv_test(
            0x30,
            &der_tlv_test(
                0x31,
                &der_tlv_test(
                    0x30,
                    &[0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x04, b'T', b'e', b's', b't'],
                ),
            ),
        );
        tbs_body.extend_from_slice(&cn_name);
        let validity = der_tlv_test(
            0x30,
            &[
                0x17, 0x0D, b'2', b'6', b'0', b'1', b'0', b'1', b'0', b'0', b'0', b'0', b'0', b'0',
                b'Z', 0x17, 0x0D, b'3', b'6', b'0', b'1', b'0', b'1', b'0', b'0', b'0', b'0', b'0',
                b'0', b'Z',
            ],
        );
        tbs_body.extend_from_slice(&validity);
        tbs_body.extend_from_slice(&cn_name);
        tbs_body.extend_from_slice(&spki_der);

        let tbs_seq = der_tlv_test(0x30, &tbs_body);
        let sig_bits = der_tlv_test(0x03, &[0x00, 0xDE, 0xAD, 0xBE, seed]);
        let mut cert_body = Vec::new();
        cert_body.extend_from_slice(&tbs_seq);
        cert_body.extend_from_slice(&sig_alg);
        cert_body.extend_from_slice(&sig_bits);
        let cert_der = der_tlv_test(0x30, &cert_body);

        let b64 = base64_encode(&cert_der);
        let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(chunk).unwrap());
            pem.push('\n');
        }
        pem.push_str("-----END CERTIFICATE-----\n");
        let spki = compute_spki_sha256_id_from_cert_pem(&pem).expect("compute synthetic cert spki");
        (pem, spki)
    }

    #[test]
    fn rsa_oaep_hybrid_alg_constant_matches_contract() {
        assert_eq!(RSA_OAEP_HYBRID_OTP_ALG, "rsa-oaep-sha256-aes256gcm-v1");
    }

    #[test]
    fn verify_client_cert_pem_spki_rejects_missing_malformed_and_mismatched_pems() {
        let (cert_pem_a, spki_a) = make_test_cert_pem(1);
        let (_cert_pem_b, spki_b) = make_test_cert_pem(2);

        verify_client_cert_pem_spki(&cert_pem_a, &spki_a).expect("valid cert matches spki");
        assert!(verify_client_cert_pem_spki("", &spki_a).is_err());
        assert!(verify_client_cert_pem_spki("MOCK-PEM", &spki_a).is_err());
        assert!(verify_client_cert_pem_spki(&cert_pem_a, &spki_b).is_err());
        assert!(verify_client_cert_pem_spki(&cert_pem_a, "").is_err());
    }

    #[test]
    fn sas_code_is_deterministic_formatted_and_input_sensitive() {
        let s1 = compute_sas_code("spki-client", "spki-host", "nonce-c", "nonce-h");
        let s2 = compute_sas_code("spki-client", "spki-host", "nonce-c", "nonce-h");
        assert_eq!(s1, s2);
        assert_eq!(s1.len(), 7);
        assert_eq!(&s1[3..4], "-");
        assert!(s1[..3].chars().all(|c| c.is_ascii_digit()));
        assert!(s1[4..].chars().all(|c| c.is_ascii_digit()));

        let s3 = compute_sas_code("spki-client-2", "spki-host", "nonce-c", "nonce-h");
        assert_ne!(s1, s3);
    }

    #[test]
    fn sha256_otp_cipher_seals_opens_and_rejects_tampering() {
        let cipher = Sha256StreamOtpCipher::new();
        let payload = OtpEnvelopePayload {
            pin: "4829".to_string(),
            passphrase: "super-secret-passphrase".to_string(),
            expires_at: Utc::now() + ChronoDuration::seconds(180),
            fallback_pin_only: false,
        };
        let spki = "spki-1111111111111111111111111111111111111111111111111111111111111111";
        let ctx = b"sas:req-1:nc:nh:spki-host";

        let mut env = cipher.seal("PEM", spki, &payload, ctx).expect("seal");
        let opened = cipher.open(&env, spki, ctx).expect("open");
        assert_eq!(opened, payload);

        // Wrong context or SPKI must fail HMAC authentication.
        assert!(cipher.open(&env, spki, b"wrong-context").is_err());
        assert!(cipher.open(&env, "spki-other", ctx).is_err());

        // Tampering ciphertext must fail authentication.
        let mut raw = base64_decode(&env.ciphertext_b64).unwrap();
        raw[17] ^= 0x01;
        env.ciphertext_b64 = base64_encode(&raw);
        assert!(cipher.open(&env, spki, ctx).is_err());
    }

    #[tokio::test]
    async fn full_track_a_sas_pair_fallback_and_permission_promotion_flow() {
        let dir = std::env::temp_dir().join(format!("lp-lan-pair-test-{}", Uuid::new_v4()));
        let trust_store = Arc::new(TrustStore::open(&dir).expect("open trust store"));
        let host_spki = "spki-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let (client_cert_pem, client_spki) = make_test_cert_pem(10);
        let mock_host = Arc::new(MockHostControl::new(host_spki));
        let (incoming_tx, mut incoming_rx) = mpsc::unbounded_channel();

        let meta = LanPairHostMetadata::new(
            "host-win-1",
            "主力工作站",
            DeviceOs::Windows,
            "127.0.0.1",
            host_spki,
        );
        assert!(
            !meta.auto_approve_lan_pair,
            "auto_approve_lan_pair must default to false"
        );
        let server = LanPairingServer::bind(
            "127.0.0.1:0".parse().unwrap(),
            meta,
            Arc::clone(&trust_store),
            mock_host.clone(),
            None,
            None,
            Some(incoming_tx),
        )
        .await
        .expect("bind lan pair server");
        let port = server.port();

        // 1. Fetch host banner via HTTP (.no_proxy())
        let banner = fetch_lan_host_banner("127.0.0.1", port)
            .await
            .expect("fetch banner");
        assert_eq!(banner.device_id, "host-win-1");
        assert_eq!(banner.host_spki_sha256, host_spki);
        assert_eq!(banner.auth_policy, RemoteAuthPolicy::LanLocalTrust);

        // 2. Submit interactive SAS pair request; server must ignore client-supplied request_id.
        let client_supplied_id = Uuid::new_v4();
        let req = LanPairRequest {
            request_id: client_supplied_id,
            client_device_id: "mac-ctrl-1".to_string(),
            client_name: "MacBook Pro".to_string(),
            client_os: DeviceOs::Macos,
            client_spki_sha256: client_spki.clone(),
            client_cert_pem: client_cert_pem.clone(),
            client_nonce: "client-nonce-xyz".to_string(),
            requested_permission: PermissionPreset::FullControl,
            account_assertion: None,
        };
        let resp = request_lan_pair("127.0.0.1", port, &req)
            .await
            .expect("pair request");
        assert_eq!(resp.status, LanPairStatus::Pending);
        assert_ne!(
            resp.request_id, client_supplied_id,
            "server must generate its own request_id"
        );
        let server_req_id = resp.request_id;
        let expected_sas = compute_sas_code(
            &client_spki,
            host_spki,
            &req.client_nonce,
            &resp.host_nonce,
        );
        assert_eq!(resp.sas_code, expected_sas);

        // Host UI receives incoming notification with server-generated request_id and identical SAS.
        let incoming = incoming_rx.recv().await.expect("incoming event");
        assert_eq!(incoming.request_id, server_req_id);
        assert_eq!(incoming.sas_code, expected_sas);

        // 3. Approve on host -> OTP sealed & controller saved in TrustStore
        server
            .respond_pair_request(server_req_id, LanPairDecision::ApproveFullControl)
            .await
            .expect("approve");

        // 4. Controller polls status and unseals OTP
        let status = poll_lan_pair_status("127.0.0.1", port, server_req_id)
            .await
            .expect("poll status");
        assert_eq!(status.status, LanPairStatus::Approved);
        let envelope = status.otp_envelope.expect("otp envelope");
        let ctx = sas_envelope_context(server_req_id, &req.client_nonce, &resp.host_nonce, host_spki);
        let payload = Sha256StreamOtpCipher::new()
            .open(&envelope, &client_spki, &ctx)
            .expect("unseal otp");
        assert_eq!(payload.pin, "7391");
        assert_eq!(payload.passphrase, "lp-secret-passphrase");
        assert!(!payload.fallback_pin_only);

        // 5. Simulate Apollo's 2nd-device `view|list` trap and verify promotion fixes it
        mock_host.register_apollo_second_device("apollo-client-2", "MacBook Pro", &client_spki);
        let promoted = server
            .promote_paired_client_permission(&client_spki, None)
            .await
            .expect("promote");
        assert_eq!(promoted, Some(LinkPulsePermission::full_control()));
        let clients = mock_host.list_clients().await.unwrap();
        assert_eq!(clients[0].permission, LinkPulsePermission::full_control());

        // 6. Verify fallback to submit_engine_pin when issue_engine_otp fails
        mock_host.fail_otp.store(true, Ordering::SeqCst);
        let req2 = LanPairRequest {
            request_id: Uuid::new_v4(),
            client_nonce: "nonce-fallback".to_string(),
            ..req.clone()
        };
        let resp2 = request_lan_pair("127.0.0.1", port, &req2)
            .await
            .expect("pair request 2");
        let approved2 = server
            .respond_pair_request(resp2.request_id, LanPairDecision::ApproveViewOnly)
            .await
            .expect("approve fallback");
        let env2 = approved2.otp_envelope.expect("fallback envelope");
        let ctx2 = sas_envelope_context(
            resp2.request_id,
            &req2.client_nonce,
            &resp2.host_nonce,
            host_spki,
        );
        let payload2 = Sha256StreamOtpCipher::new()
            .open(&env2, &client_spki, &ctx2)
            .expect("open fallback envelope");
        assert!(payload2.fallback_pin_only);
        assert_eq!(payload2.pin.len(), 4);
        assert_eq!(mock_host.submitted_pins.lock().unwrap().len(), 1);

        server.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn pair_endpoints_strictly_reject_invalid_or_mismatched_cert_pem_and_never_overwrite_request_id() {
        let dir = std::env::temp_dir().join(format!("lp-lan-pem-strict-{}", Uuid::new_v4()));
        let trust_store = Arc::new(TrustStore::open(&dir).expect("open trust store"));
        let host_spki = "spki-abababababababababababababababababababababababababababababababab";
        let (cert_a, spki_a) = make_test_cert_pem(21);
        let (_cert_b, spki_b) = make_test_cert_pem(22);
        let mock_host = Arc::new(MockHostControl::new(host_spki));

        let meta = LanPairHostMetadata::new(
            "host-strict-pem",
            "Host",
            DeviceOs::Windows,
            "127.0.0.1",
            host_spki,
        );
        let server = LanPairingServer::bind(
            "127.0.0.1:0".parse().unwrap(),
            meta,
            trust_store,
            mock_host,
            None,
            None,
            None,
        )
        .await
        .expect("bind");
        let port = server.port();

        // Missing / unparseable / mismatched PEM must all be rejected with HTTP 400 on /pair/request.
        for (bad_pem, claimed_spki) in [
            ("", spki_a.as_str()),
            ("MOCK-PEM", spki_a.as_str()),
            (cert_a.as_str(), spki_b.as_str()),
        ] {
            let bad_req = LanPairRequest {
                request_id: Uuid::new_v4(),
                client_device_id: "bad-client".to_string(),
                client_name: "Bad".to_string(),
                client_os: DeviceOs::Macos,
                client_spki_sha256: claimed_spki.to_string(),
                client_cert_pem: bad_pem.to_string(),
                client_nonce: "n".to_string(),
                requested_permission: PermissionPreset::FullControl,
                account_assertion: None,
            };
            assert!(matches!(
                request_lan_pair("127.0.0.1", port, &bad_req).await,
                Err(LanPairError::Remote { status: 400, .. })
            ));
        }

        // Same strict PEM validation on /pair/redeem.
        let ticket = server
            .create_trust_code(PermissionPreset::ViewOnly, None)
            .expect("create code");
        for (bad_pem, claimed_spki) in [
            ("MOCK-PEM", spki_a.as_str()),
            (cert_a.as_str(), spki_b.as_str()),
        ] {
            let bad_redeem = LanRedeemRequest {
                code: ticket.code.clone(),
                client_device_id: "bad-redeem".to_string(),
                client_name: "Bad".to_string(),
                client_os: DeviceOs::Ios,
                client_spki_sha256: claimed_spki.to_string(),
                client_cert_pem: bad_pem.to_string(),
                account_assertion: None,
            };
            assert!(matches!(
                redeem_lan_trust_code_plaintext_for_test("127.0.0.1", port, &bad_redeem).await,
                Err(LanPairError::Remote { status: 400, .. })
            ));
        }

        // Submitting the same client-supplied request_id twice must mint two distinct server IDs.
        let fixed_client_id = Uuid::new_v4();
        let req = LanPairRequest {
            request_id: fixed_client_id,
            client_device_id: "legit-client".to_string(),
            client_name: "Legit".to_string(),
            client_os: DeviceOs::Macos,
            client_spki_sha256: spki_a.clone(),
            client_cert_pem: cert_a.clone(),
            client_nonce: "nonce-1".to_string(),
            requested_permission: PermissionPreset::FullControl,
            account_assertion: None,
        };
        let r1 = request_lan_pair("127.0.0.1", port, &req).await.expect("req 1");
        let r2 = request_lan_pair("127.0.0.1", port, &req).await.expect("req 2");
        assert_ne!(r1.request_id, fixed_client_id);
        assert_ne!(r2.request_id, fixed_client_id);
        assert_ne!(r1.request_id, r2.request_id);
        assert_eq!(server.list_pending_requests().len(), 2);

        server.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn permission_promotion_never_falls_back_to_client_name_matching() {
        let dir = std::env::temp_dir().join(format!("lp-lan-promo-spki-{}", Uuid::new_v4()));
        let trust_store = Arc::new(TrustStore::open(&dir).expect("open trust store"));
        let host_spki = "spki-1010101010101010101010101010101010101010101010101010101010101010";
        let (cert_legit, spki_legit) = make_test_cert_pem(31);
        let (_cert_other, spki_other) = make_test_cert_pem(32);
        let mock_host = Arc::new(MockHostControl::new(host_spki));

        let meta = LanPairHostMetadata::new(
            "host-promo",
            "Host",
            DeviceOs::Windows,
            "127.0.0.1",
            host_spki,
        );
        let server = LanPairingServer::bind(
            "127.0.0.1:0".parse().unwrap(),
            meta,
            trust_store,
            mock_host.clone(),
            None,
            None,
            None,
        )
        .await
        .expect("bind");
        let port = server.port();

        let req = LanPairRequest {
            request_id: Uuid::new_v4(),
            client_device_id: "mac-legit".to_string(),
            client_name: "Shared Name".to_string(),
            client_os: DeviceOs::Macos,
            client_spki_sha256: spki_legit.clone(),
            client_cert_pem: cert_legit,
            client_nonce: "nonce-promo".to_string(),
            requested_permission: PermissionPreset::FullControl,
            account_assertion: None,
        };
        let resp = request_lan_pair("127.0.0.1", port, &req).await.expect("req");
        server
            .respond_pair_request(resp.request_id, LanPairDecision::ApproveFullControl)
            .await
            .expect("approve");

        // Engine lists an impostor client with identical name "Shared Name" but different/missing SPKI.
        let trapped = LinkPulsePermission::from_apollo_bits(
            apollo_perm_bits::VIEW | apollo_perm_bits::LIST,
        );
        mock_host.clients.lock().unwrap().push(PairedEngineClient {
            uuid: "impostor-uuid-1".to_string(),
            name: "Shared Name".to_string(),
            permission: trapped,
            always_use_virtual_display: false,
            connected: false,
            spki_sha256: Some(spki_other),
            paired_at: Some(Utc::now()),
        });
        mock_host.clients.lock().unwrap().push(PairedEngineClient {
            uuid: "impostor-uuid-2".to_string(),
            name: "Shared Name".to_string(),
            permission: trapped,
            always_use_virtual_display: false,
            connected: false,
            spki_sha256: None,
            paired_at: Some(Utc::now()),
        });

        assert!(server
            .promote_paired_client_permission(&spki_legit, None)
            .await
            .is_err());
        assert_eq!(
            server.promote_all_pending_permissions().await.expect("scan"),
            0
        );
        for c in mock_host.list_clients().await.unwrap() {
            assert_eq!(
                c.permission, trapped,
                "impostor client with same name must NEVER be promoted"
            );
        }

        server.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn limiter_maps_enforce_upper_bound_to_prevent_memory_growth() {
        let now = Utc::now();
        let mut map: HashMap<String, SlidingWindowLimiter> = HashMap::new();
        for i in 0..(MAX_LIMITER_ENTRIES + 128) {
            let key = format!("spki-{i:064x}");
            evict_oldest_if_full(&mut map, MAX_LIMITER_ENTRIES, |v| v.last_activity);
            map.entry(key).or_default().check_and_record(
                now + ChronoDuration::milliseconds(i as i64),
                PAIR_RATE_WINDOW_SECS,
                MAX_PAIR_REQUESTS_PER_SPKI_PER_WINDOW,
            );
        }
        assert!(map.len() <= MAX_LIMITER_ENTRIES);
    }

    #[tokio::test]
    async fn per_spki_sliding_window_rate_limit_blocks_rapid_pair_flood() {
        let dir = std::env::temp_dir().join(format!("lp-lan-spki-rate-{}", Uuid::new_v4()));
        let trust_store = Arc::new(TrustStore::open(&dir).expect("open trust store"));
        let host_spki = "spki-9090909090909090909090909090909090909090909090909090909090909090";
        let (client_cert_pem, client_spki) = make_test_cert_pem(44);
        let mock_host = Arc::new(MockHostControl::new(host_spki));

        let meta = LanPairHostMetadata::new(
            "host-rate",
            "Host",
            DeviceOs::Windows,
            "127.0.0.1",
            host_spki,
        );
        let server = LanPairingServer::bind(
            "127.0.0.1:0".parse().unwrap(),
            meta,
            trust_store,
            mock_host,
            None,
            None,
            None,
        )
        .await
        .expect("bind");
        let port = server.port();

        let mut hit_rate_limit = false;
        for i in 0..(MAX_PAIR_REQUESTS_PER_SPKI_PER_WINDOW + 3) {
            let req = LanPairRequest {
                request_id: Uuid::new_v4(),
                client_device_id: format!("ctrl-rot-{i}"),
                client_name: "Flood Client".to_string(),
                client_os: DeviceOs::Macos,
                client_spki_sha256: client_spki.clone(),
                client_cert_pem: client_cert_pem.clone(),
                client_nonce: format!("nonce-{i}"),
                requested_permission: PermissionPreset::FullControl,
                account_assertion: None,
            };
            match request_lan_pair("127.0.0.1", port, &req).await {
                Ok(resp) => {
                    // Approve so we clear pending slots & isolate the per-SPKI rate limiter.
                    let _ = server
                        .respond_pair_request(resp.request_id, LanPairDecision::ApproveViewOnly)
                        .await;
                }
                Err(LanPairError::RateLimited) => {
                    hit_rate_limit = true;
                    break;
                }
                Err(other) => panic!("unexpected error: {other:?}"),
            }
        }
        assert!(
            hit_rate_limit,
            "rapid requests from same SPKI (even rotating device_id) must trigger 429 rate limit"
        );

        server.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn anti_dos_pending_cap_and_three_strike_trust_code_lockout() {
        let dir = std::env::temp_dir().join(format!("lp-lan-dos-test-{}", Uuid::new_v4()));
        let trust_store = Arc::new(TrustStore::open(&dir).expect("open trust store"));
        let host_spki = "spki-cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
        let (client_cert_pem, client_spki) = make_test_cert_pem(40);
        let mock_host = Arc::new(MockHostControl::new(host_spki));

        let meta = LanPairHostMetadata::new(
            "host-dos",
            "Host",
            DeviceOs::Windows,
            "127.0.0.1",
            host_spki,
        );
        let server = LanPairingServer::bind(
            "127.0.0.1:0".parse().unwrap(),
            meta,
            trust_store,
            mock_host,
            None,
            None,
            None,
        )
        .await
        .expect("bind");
        let port = server.port();

        // Max 3 concurrent pending requests; 4th must be rate limited (429).
        for i in 0..MAX_PENDING_PAIR_REQUESTS {
            let req = LanPairRequest {
                request_id: Uuid::new_v4(),
                client_device_id: format!("ctrl-{i}"),
                client_name: format!("Client {i}"),
                client_os: DeviceOs::Macos,
                client_spki_sha256: client_spki.clone(),
                client_cert_pem: client_cert_pem.clone(),
                client_nonce: format!("nonce-{i}"),
                requested_permission: PermissionPreset::FullControl,
                account_assertion: None,
            };
            request_lan_pair("127.0.0.1", port, &req)
                .await
                .expect("within pending limit");
        }
        let overflow_req = LanPairRequest {
            request_id: Uuid::new_v4(),
            client_device_id: "ctrl-overflow".to_string(),
            client_name: "Overflow".to_string(),
            client_os: DeviceOs::Macos,
            client_spki_sha256: client_spki.clone(),
            client_cert_pem: client_cert_pem.clone(),
            client_nonce: "nonce-overflow".to_string(),
            requested_permission: PermissionPreset::FullControl,
            account_assertion: None,
        };
        assert!(matches!(
            request_lan_pair("127.0.0.1", port, &overflow_req).await,
            Err(LanPairError::RateLimited)
        ));

        // Create a valid 6-digit trust code, fail 3 wrong attempts -> cooldown & valid code burned.
        let ticket = server
            .create_trust_code(PermissionPreset::ViewOnly, None)
            .expect("create trust code");
        assert_eq!(ticket.code.len(), 6);
        assert!(ticket.qr_uri.starts_with("linkpulse://pair?"));

        let wrong_code = if ticket.code == "000000" {
            "999999"
        } else {
            "000000"
        };
        let make_redeem = |code: &str| LanRedeemRequest {
            code: code.to_string(),
            client_device_id: "ctrl-redeem".to_string(),
            client_name: "iPad".to_string(),
            client_os: DeviceOs::Ios,
            client_spki_sha256: client_spki.clone(),
            client_cert_pem: client_cert_pem.clone(),
            account_assertion: None,
        };

        assert!(matches!(
            redeem_lan_trust_code_plaintext_for_test("127.0.0.1", port, &make_redeem(wrong_code)).await,
            Err(LanPairError::InvalidTrustCode)
        ));
        assert!(matches!(
            redeem_lan_trust_code_plaintext_for_test("127.0.0.1", port, &make_redeem(wrong_code)).await,
            Err(LanPairError::InvalidTrustCode)
        ));
        assert!(matches!(
            redeem_lan_trust_code_plaintext_for_test("127.0.0.1", port, &make_redeem(wrong_code)).await,
            Err(LanPairError::RateLimited)
        ));
        // Even the previously valid code is now rejected during cooldown!
        assert!(matches!(
            redeem_lan_trust_code_plaintext_for_test("127.0.0.1", port, &make_redeem(&ticket.code)).await,
            Err(LanPairError::RateLimited)
        ));

        server.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn same_account_required_blocks_unauthenticated_and_allows_valid_assertion() {
        let dir = std::env::temp_dir().join(format!("lp-lan-policy-test-{}", Uuid::new_v4()));
        let trust_store = Arc::new(TrustStore::open(&dir).expect("open trust store"));
        let host_spki = "spki-eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
        let (client_cert_pem, client_spki) = make_test_cert_pem(50);
        let mock_host = Arc::new(MockHostControl::new(host_spki));
        let provider = Arc::new(MockAccountProvider {
            local_account_id: "user-alice".to_string(),
            expected_signature: "valid-sig".to_string(),
        });

        let mut meta = LanPairHostMetadata::new(
            "host-strict",
            "Strict Host",
            DeviceOs::Windows,
            "127.0.0.1",
            host_spki,
        );
        meta.auth_policy = RemoteAuthPolicy::SameAccountRequired;
        meta.account_id = Some("user-alice".to_string());
        meta.account_hash = Some(compute_account_hash("user-alice"));

        let server = LanPairingServer::bind(
            "127.0.0.1:0".parse().unwrap(),
            meta,
            trust_store,
            mock_host,
            None,
            Some(provider),
            None,
        )
        .await
        .expect("bind");
        let port = server.port();

        // Missing assertion must be rejected with 403.
        let unauth_req = LanPairRequest {
            request_id: Uuid::new_v4(),
            client_device_id: "mac-1".to_string(),
            client_name: "Mac".to_string(),
            client_os: DeviceOs::Macos,
            client_spki_sha256: client_spki.clone(),
            client_cert_pem: client_cert_pem.clone(),
            client_nonce: "n1".to_string(),
            requested_permission: PermissionPreset::FullControl,
            account_assertion: None,
        };
        assert!(matches!(
            request_lan_pair("127.0.0.1", port, &unauth_req).await,
            Err(LanPairError::Remote { status: 403, .. })
        ));

        // Mismatched account must return sanitized HTTP 403 without leaking expected/actual account IDs.
        let now = Utc::now();
        let bob_req = LanPairRequest {
            request_id: Uuid::new_v4(),
            account_assertion: Some(AccountTrustAssertion {
                issuer: "https://control.linkpulse.local".to_string(),
                account_id: "user-bob-secret".to_string(),
                account_hash: compute_account_hash("user-bob-secret"),
                client_device_id: "mac-1".to_string(),
                client_spki_sha256: client_spki.clone(),
                target_device_id: Some("host-strict".to_string()),
                issued_at: now - ChronoDuration::seconds(5),
                expires_at: now + ChronoDuration::minutes(5),
                signature: "valid-sig".to_string(),
            }),
            ..unauth_req.clone()
        };
        match request_lan_pair("127.0.0.1", port, &bob_req).await {
            Err(LanPairError::Remote { status: 403, message }) => {
                assert_eq!(message, "非同一瞬连账号，已拒绝远程访问");
                assert!(!message.contains("user-alice"));
                assert!(!message.contains("user-bob-secret"));
            }
            other => panic!("expected sanitized 403 AccountMismatch, got {other:?}"),
        }

        // Valid same-account assertion auto-approves immediately with OTP envelope.
        let valid_req = LanPairRequest {
            request_id: Uuid::new_v4(),
            account_assertion: Some(AccountTrustAssertion {
                issuer: "https://control.linkpulse.local".to_string(),
                account_id: "user-alice".to_string(),
                account_hash: compute_account_hash("user-alice"),
                client_device_id: "mac-1".to_string(),
                client_spki_sha256: client_spki.clone(),
                target_device_id: Some("host-strict".to_string()),
                issued_at: now - ChronoDuration::seconds(5),
                expires_at: now + ChronoDuration::minutes(5),
                signature: "valid-sig".to_string(),
            }),
            ..unauth_req
        };
        let approved = request_lan_pair("127.0.0.1", port, &valid_req)
            .await
            .expect("same-account assertion approved");
        assert_eq!(approved.status, LanPairStatus::Approved);
        assert!(approved.otp_envelope.is_some());

        server.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn dev_auto_approve_respects_debug_assertions_gate() {
        let dir = std::env::temp_dir().join(format!("lp-lan-dev-auto-{}", Uuid::new_v4()));
        let trust_store = Arc::new(TrustStore::open(&dir).expect("open trust store"));
        let host_spki = "spki-1212121212121212121212121212121212121212121212121212121212121212";
        let (client_cert_pem, client_spki) = make_test_cert_pem(60);
        let mock_host = Arc::new(MockHostControl::new(host_spki));

        let mut meta = LanPairHostMetadata::new(
            "host-dev",
            "Dev Host",
            DeviceOs::Windows,
            "127.0.0.1",
            host_spki,
        );
        assert!(!meta.auto_approve_lan_pair);
        meta.auto_approve_lan_pair = true;

        let server = LanPairingServer::bind(
            "127.0.0.1:0".parse().unwrap(),
            meta,
            Arc::clone(&trust_store),
            mock_host,
            None,
            None,
            None,
        )
        .await
        .expect("bind");
        let port = server.port();

        let req = LanPairRequest {
            request_id: Uuid::new_v4(),
            client_device_id: "mac-dev".to_string(),
            client_name: "Mac Dev".to_string(),
            client_os: DeviceOs::Macos,
            client_spki_sha256: client_spki.clone(),
            client_cert_pem,
            client_nonce: "dev-nonce".to_string(),
            requested_permission: PermissionPreset::FullControl,
            account_assertion: None,
        };
        let resp = request_lan_pair("127.0.0.1", port, &req)
            .await
            .expect("pair request should succeed");

        #[cfg(debug_assertions)]
        {
            assert_eq!(resp.status, LanPairStatus::Approved);
            let envelope = resp.otp_envelope.expect("otp envelope present");
            let ctx =
                sas_envelope_context(resp.request_id, "dev-nonce", &resp.host_nonce, host_spki);
            let payload = Sha256StreamOtpCipher::new()
                .open(&envelope, &client_spki, &ctx)
                .expect("decrypt otp envelope");
            assert!(!payload.pin.is_empty());
            assert!(!payload.passphrase.is_empty());
            assert!(trust_store.get_controller_by_spki(&client_spki).is_some());
        }
        #[cfg(not(debug_assertions))]
        {
            assert_eq!(
                resp.status,
                LanPairStatus::Pending,
                "release build MUST ignore auto_approve_lan_pair=true"
            );
            assert!(resp.otp_envelope.is_none());
            assert!(trust_store.get_controller_by_spki(&client_spki).is_none());
        }

        server.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_pair_qr_uri_requires_valid_full_spki_fingerprint() {
        let fp = "spki-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let uri = format!("linkpulse://pair?v=1&id=host-1&host=192.168.1.9&port=48191&code=123-456&fp={fp}");
        let parsed = parse_pair_qr_uri(&uri).expect("valid qr uri");
        assert_eq!(parsed.host_device_id, "host-1");
        assert_eq!(parsed.host, "192.168.1.9");
        assert_eq!(parsed.port, 48191);
        assert_eq!(parsed.code, "123456");
        assert_eq!(parsed.host_spki_sha256, fp);

        // Missing or truncated fingerprint must be rejected before pairing begins.
        assert!(parse_pair_qr_uri("linkpulse://pair?v=1&id=host-1&host=127.0.0.1&port=48191&code=123456").is_err());
        assert!(parse_pair_qr_uri("linkpulse://pair?v=1&id=host-1&host=127.0.0.1&port=48191&code=123456&fp=spki-short").is_err());
    }

    #[tokio::test]
    async fn tls_pinned_redeem_verifies_spki_before_sending_code_and_blocks_mitm() {
        use std::sync::atomic::AtomicUsize;
        use tokio::io::AsyncReadExt;

        use crate::foundation::tls::generate_self_signed_identity;

        let dir = std::env::temp_dir().join(format!("lp-lan-tls-pin-{}", Uuid::new_v4()));
        let trust_store = Arc::new(TrustStore::open(&dir).expect("open trust store"));

        let legit_host =
            generate_self_signed_identity("host-tls-legit", &["localhost", "127.0.0.1"]).unwrap();
        let mitm_host =
            generate_self_signed_identity("host-tls-mitm", &["localhost", "127.0.0.1"]).unwrap();
        let client_id =
            generate_self_signed_identity("ctrl-tls-pin", &["localhost", "127.0.0.1"]).unwrap();

        let mock_host = Arc::new(MockHostControl::new(&legit_host.spki_sha256));
        let meta = LanPairHostMetadata::new(
            "host-tls-legit",
            "TLS Host",
            DeviceOs::Windows,
            "127.0.0.1",
            legit_host.spki_sha256.clone(),
        );
        let server = LanPairingServer::bind_tls(
            "127.0.0.1:0".parse().unwrap(),
            BusTlsServerConfig {
                identity: legit_host.clone(),
                require_client_auth: false,
            },
            meta,
            Arc::clone(&trust_store),
            mock_host,
            None,
            None,
            None,
        )
        .await
        .expect("bind TLS lan pair server");

        let ticket = server
            .create_trust_code(PermissionPreset::FullControl, None)
            .expect("create trust code");
        let parsed_qr = parse_pair_qr_uri(&ticket.qr_uri).expect("parse QR URI");

        // Pre-flight SPKI verification succeeds against legit host and rejects wrong SPKI.
        let verified =
            verify_host_tls_spki_before_redeem("127.0.0.1", server.port(), &legit_host.spki_sha256)
                .await
                .expect("pre-flight verify legit host");
        assert_eq!(verified, legit_host.spki_sha256);
        assert!(matches!(
            verify_host_tls_spki_before_redeem("127.0.0.1", server.port(), &mitm_host.spki_sha256)
                .await,
            Err(LanPairError::SpkiMismatch(_))
        ));

        // Active MITM with attacker cert MUST receive ZERO application bytes (no trust code leaked!).
        let mitm_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mitm_port = mitm_listener.local_addr().unwrap().port();
        let mitm_acceptor = TlsAcceptor::from(
            BusTlsServerConfig {
                identity: mitm_host,
                require_client_auth: false,
            }
            .build_server_config()
            .unwrap(),
        );
        let mitm_bytes = Arc::new(AtomicUsize::new(0));
        let mitm_bytes_c = Arc::clone(&mitm_bytes);
        let mitm_task = tokio::spawn(async move {
            if let Ok((tcp, _)) = mitm_listener.accept().await {
                if let Ok(mut tls_stream) = mitm_acceptor.accept(tcp).await {
                    let mut buf = [0u8; 2048];
                    if let Ok(n) = tls_stream.read(&mut buf).await {
                        mitm_bytes_c.fetch_add(n, Ordering::SeqCst);
                    }
                }
            }
        });

        let redeem_req = LanRedeemRequest {
            code: parsed_qr.code.clone(),
            client_device_id: client_id.device_id.clone(),
            client_name: "TLS Controller".to_string(),
            client_os: DeviceOs::Macos,
            client_spki_sha256: client_id.spki_sha256.clone(),
            client_cert_pem: client_id.cert_pem.clone().unwrap(),
            account_assertion: None,
        };
        let mitm_err = redeem_lan_trust_code(
            "127.0.0.1",
            mitm_port,
            &parsed_qr.host_spki_sha256,
            &redeem_req,
        )
        .await;
        assert!(matches!(mitm_err, Err(LanPairError::SpkiMismatch(_))));
        let _ = tokio::time::timeout(Duration::from_secs(1), mitm_task).await;
        assert_eq!(mitm_bytes.load(Ordering::SeqCst), 0);

        // Legitimate TLS 1.3 pinned banner + default redeem_lan_trust_code (pinned) succeeds.
        let banner = fetch_lan_host_banner_pinned(
            "127.0.0.1",
            server.port(),
            &parsed_qr.host_spki_sha256,
        )
        .await
        .expect("fetch pinned banner");
        assert_eq!(banner.host_spki_sha256, legit_host.spki_sha256);

        let redeemed = redeem_lan_trust_code(
            "127.0.0.1",
            server.port(),
            &parsed_qr.host_spki_sha256,
            &redeem_req,
        )
        .await
        .expect("legitimate pinned redeem succeeds");
        assert_eq!(redeemed.host_spki_sha256, legit_host.spki_sha256);
        assert_eq!(
            redeemed.granted_permission,
            LinkPulsePermission::full_control()
        );
        let ctx = redeem_envelope_context(&ticket.code, &redeemed.host_spki_sha256);
        let otp = Sha256StreamOtpCipher::new()
            .open(&redeemed.otp_envelope, &client_id.spki_sha256, &ctx)
            .expect("unseal OTP");
        assert_eq!(otp.pin, "7391");

        server.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn tls13_interactive_sas_pairing_and_banner_succeed_against_tls_server_and_preserve_media_spki() {
        use crate::foundation::tls::generate_self_signed_identity;

        let dir = std::env::temp_dir().join(format!("lp-tls-sas-{}", Uuid::new_v4()));
        let trust_store = Arc::new(TrustStore::open(&dir).expect("trust store"));

        let bus_host = generate_self_signed_identity("host-split-cert", &["127.0.0.1", "localhost"])
            .expect("bus cert");
        let media_spki =
            "spki-9999999999999999999999999999999999999999999999999999999999999999".to_string();
        assert_ne!(bus_host.spki_sha256, media_spki);

        let client_id = generate_self_signed_identity("ctrl-sas", &["localhost"]).expect("client");

        // Simulate macOS/Windows split-cert host: :48191 serves `bus_host` cert, while
        // `host_control.status()` reports `:48184` media cert `media_spki` (even if
        // `capabilities.media_spki_sha256` was left `None` like macOS gate.rs!).
        let mock_host = Arc::new(MockHostControl::new(&media_spki));
        let meta = LanPairHostMetadata::new(
            "host-split-cert",
            "Split-Cert MacBook",
            DeviceOs::Macos,
            "127.0.0.1",
            bus_host.spki_sha256.clone(),
        );
        let (incoming_tx, mut incoming_rx) = mpsc::unbounded_channel();
        let server = LanPairingServer::bind_tls(
            "127.0.0.1:0".parse().unwrap(),
            BusTlsServerConfig {
                identity: bus_host.clone(),
                require_client_auth: false,
            },
            meta,
            Arc::clone(&trust_store),
            mock_host,
            None,
            None,
            Some(incoming_tx),
        )
        .await
        .expect("bind TLS lan pair server");

        // Plaintext HTTP must still fail against the TLS 1.3 :48191 listener.
        let sas_req = LanPairRequest {
            request_id: Uuid::new_v4(),
            client_device_id: client_id.device_id.clone(),
            client_name: "Win Desktop".to_string(),
            client_os: DeviceOs::Windows,
            client_spki_sha256: client_id.spki_sha256.clone(),
            client_cert_pem: client_id.cert_pem.clone().unwrap(),
            client_nonce: "client-nonce-sas-1".to_string(),
            requested_permission: PermissionPreset::FullControl,
            account_assertion: None,
        };
        assert!(
            request_lan_pair("127.0.0.1", server.port(), &sas_req)
                .await
                .is_err(),
            "plaintext request_lan_pair must fail against TLS 1.3 server"
        );

        // 1. Unpinned TLS 1.3 banner probe succeeds and exposes split-cert media_spki_sha256.
        let banner = fetch_lan_host_banner_tls("127.0.0.1", server.port())
            .await
            .expect("TLS 1.3 banner probe must succeed");
        assert_eq!(banner.host_spki_sha256, bus_host.spki_sha256);
        assert_eq!(
            banner.capabilities.media_spki_sha256.as_deref(),
            Some(media_spki.as_str()),
            "GET /lp/v1/info must surface media engine SPKI in capabilities.media_spki_sha256"
        );

        // 2. Track A interactive SAS initiation over TLS 1.3 + ALPN h2 succeeds and binds TLS SPKI.
        let (pair_resp, tls_spki) =
            request_lan_pair_tls_sas("127.0.0.1", server.port(), &sas_req)
                .await
                .expect("TLS 1.3 SAS pair request must succeed");
        assert_eq!(tls_spki, bus_host.spki_sha256);
        assert_eq!(pair_resp.host_spki_sha256, tls_spki);
        assert_eq!(pair_resp.status, LanPairStatus::Pending);

        let expected_sas = compute_sas_code(
            &client_id.spki_sha256,
            &tls_spki,
            &sas_req.client_nonce,
            &pair_resp.host_nonce,
        );
        assert_eq!(pair_resp.sas_code, expected_sas);

        let incoming = incoming_rx.recv().await.expect("incoming SAS event");
        assert_eq!(incoming.request_id, pair_resp.request_id);
        assert_eq!(incoming.sas_code, expected_sas);

        // 3. Host approves; controller polls via SPKI-pinned TLS 1.3 and unseals OTP.
        server
            .respond_pair_request(pair_resp.request_id, LanPairDecision::ApproveFullControl)
            .await
            .expect("approve SAS request");

        let status = poll_lan_pair_status_pinned(
            "127.0.0.1",
            server.port(),
            &tls_spki,
            pair_resp.request_id,
        )
        .await
        .expect("pinned poll status");
        assert_eq!(status.status, LanPairStatus::Approved);
        let env = status.otp_envelope.expect("otp envelope");
        let ctx = sas_envelope_context(
            pair_resp.request_id,
            &sas_req.client_nonce,
            &pair_resp.host_nonce,
            &tls_spki,
        );
        let otp = Sha256StreamOtpCipher::new()
            .open(&env, &client_id.spki_sha256, &ctx)
            .expect("unseal SAS OTP");
        assert_eq!(otp.pin, "7391");

        // 4. Subsequent SPKI-pinned banner fetch returns authenticated split-cert media_spki_sha256.
        let pinned_banner = fetch_lan_host_banner_pinned("127.0.0.1", server.port(), &tls_spki)
            .await
            .expect("pinned banner after SAS");
        assert_eq!(
            pinned_banner.capabilities.media_spki_sha256.as_deref(),
            Some(media_spki.as_str())
        );

        server.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn handle_info_syncs_truthful_runtime_status_controller_only_and_bus_tools() {
        use tokio::sync::Mutex as TokioMutex;

        struct ConfigurableHostControl {
            status: TokioMutex<HostRuntimeStatus>,
        }

        #[async_trait]
        impl HostControlContract for ConfigurableHostControl {
            async fn status(&self) -> Result<HostRuntimeStatus, HostControlError> {
                Ok(self.status.lock().await.clone())
            }
            async fn probe(&self, _allow: bool) -> Result<HostRuntimeStatus, HostControlError> {
                self.status().await
            }
            async fn set_allow_remote(
                &self,
                allow: bool,
            ) -> Result<HostRuntimeStatus, HostControlError> {
                let mut guard = self.status.lock().await;
                guard.allow_remote = allow;
                Ok(guard.clone())
            }
            async fn issue_engine_otp(
                &self,
                _client_name: &str,
            ) -> Result<EngineOtpTicket, HostControlError> {
                Err(HostControlError::Unsupported)
            }
            async fn submit_engine_pin(
                &self,
                _pin: &str,
                _client_name: &str,
            ) -> Result<(), HostControlError> {
                Err(HostControlError::Unsupported)
            }
            async fn list_clients(&self) -> Result<Vec<PairedEngineClient>, HostControlError> {
                Ok(Vec::new())
            }
            async fn update_client_permission(
                &self,
                _uuid: &str,
                _perm: LinkPulsePermission,
                _vd: bool,
            ) -> Result<(), HostControlError> {
                Ok(())
            }
            async fn revoke_client(&self, _uuid: &str) -> Result<(), HostControlError> {
                Ok(())
            }
            async fn disconnect_session(
                &self,
                _uuid: Option<&str>,
            ) -> Result<(), HostControlError> {
                Ok(())
            }
            async fn send_sas(&self) -> Result<(), HostControlError> {
                Ok(())
            }
            async fn open_permission_settings(
                &self,
                _kind: PermissionKind,
            ) -> Result<(), HostControlError> {
                Ok(())
            }
            async fn shutdown(&self) -> Result<(), HostControlError> {
                Ok(())
            }
        }

        let dir = std::env::temp_dir().join(format!("lp-info-truth-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let store = Arc::new(TrustStore::open(&dir).unwrap());
        let host_id = crate::foundation::tls::generate_self_signed_identity(
            "info-truth-host",
            &["127.0.0.1"],
        )
        .unwrap();

        let mut initial_status = HostRuntimeStatus::unsupported("controller-only");
        initial_status.support_level = HostSupportLevel::ControllerOnlyFallback;
        initial_status.allow_remote = false;
        initial_status.low_power_mode_enabled = true;
        initial_status.engine_installed = false;
        initial_status.engine_running = false;
        let host_ctrl = Arc::new(ConfigurableHostControl {
            status: TokioMutex::new(initial_status),
        });

        let meta = LanPairHostMetadata::new(
            "info-truth-host",
            "Info Truth Host",
            DeviceOs::Macos,
            "127.0.0.1",
            host_id.spki_sha256.clone(),
        );
        let authority = Arc::new(crate::foundation::auth::DefaultSessionAuthority::new(
            "info-truth-host",
            Arc::clone(&store),
        ));
        let server = LanPairingServer::bind_tls_with_bus(
            "127.0.0.1:0".parse().unwrap(),
            BusTlsServerConfig {
                identity: host_id.clone(),
                require_client_auth: false,
            },
            meta,
            Arc::clone(&store),
            host_ctrl.clone(),
            None,
            None,
            None,
            authority,
            Arc::new(BusinessRegistry::new()),
            None,
        )
        .await
        .expect("start unified server");

        // 1. ControllerOnlyFallback: engine_running MUST be None, allow_remote=false,
        //    low_power_mode_enabled=true, and bus tools STILL advertised since bus_enabled=true.
        let banner1 =
            fetch_lan_host_banner_pinned("127.0.0.1", server.port(), &host_id.spki_sha256)
                .await
                .expect("fetch banner 1");
        assert_eq!(banner1.engine_running, None);
        assert!(!banner1.allow_remote);
        assert!(banner1.low_power_mode_enabled);
        assert_eq!(
            banner1.capabilities.support_level,
            HostSupportLevel::ControllerOnlyFallback
        );
        assert!(
            banner1.capabilities.tools.bus_tls_h2,
            "bus tools must be advertised when bus_enabled && lan_ctrl_port > 0 regardless of media engine state"
        );
        assert!(banner1.capabilities.tools.file_transfer);

        // 2. FullHost with engine stopped: engine_running MUST be Some(false), allow_remote synced.
        {
            let mut st = host_ctrl.status.lock().await;
            st.support_level = HostSupportLevel::FullHost;
            st.allow_remote = true;
            st.low_power_mode_enabled = false;
            st.engine_installed = true;
            st.engine_running = false;
        }
        let banner2 =
            fetch_lan_host_banner_pinned("127.0.0.1", server.port(), &host_id.spki_sha256)
                .await
                .expect("fetch banner 2");
        assert_eq!(banner2.engine_running, Some(false));
        assert!(banner2.allow_remote);
        assert!(!banner2.low_power_mode_enabled);
        assert_eq!(
            banner2.capabilities.support_level,
            HostSupportLevel::FullHost
        );
        assert!(banner2.capabilities.tools.bus_tls_h2);

        server.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn unified_tls_server_enforces_per_ip_connection_cap_before_spawn() {
        use tokio::io::AsyncReadExt as _;

        let dir = std::env::temp_dir().join(format!("lp-dos-cap-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let store = Arc::new(TrustStore::open(&dir).unwrap());
        let host_id = crate::foundation::tls::generate_self_signed_identity(
            "dos-cap-host",
            &["127.0.0.1"],
        )
        .unwrap();
        let meta = LanPairHostMetadata::new(
            "dos-cap-host",
            "DoS Cap Host",
            DeviceOs::Windows,
            "127.0.0.1",
            host_id.spki_sha256.clone(),
        );
        let host_ctrl = Arc::new(MockHostControl::new(&host_id.spki_sha256));
        let authority = Arc::new(crate::foundation::auth::DefaultSessionAuthority::new(
            "dos-cap-host",
            Arc::clone(&store),
        ));

        let server = LanPairingServer::bind_tls_with_bus(
            "127.0.0.1:0".parse().unwrap(),
            BusTlsServerConfig {
                identity: host_id,
                require_client_auth: false,
            },
            meta,
            Arc::clone(&store),
            host_ctrl,
            None,
            None,
            None,
            authority,
            Arc::new(BusinessRegistry::new()),
            None,
        )
        .await
        .expect("start unified server");

        // Open BUS_MAX_PER_IP_CONNECTIONS (16) silent TCP sockets stalled before TLS ClientHello.
        let mut held = Vec::with_capacity(BUS_MAX_PER_IP_CONNECTIONS);
        for _ in 0..BUS_MAX_PER_IP_CONNECTIONS {
            let tcp = TcpStream::connect(server.local_addr())
                .await
                .expect("connect within per-IP cap");
            held.push(tcp);
        }
        tokio::time::sleep(Duration::from_millis(80)).await;

        // The 17th connection from the same loopback IP must be dropped immediately by the
        // pre-spawn limiter rather than hanging until the 5s TLS timeout.
        let mut overflow = TcpStream::connect(server.local_addr())
            .await
            .expect("tcp connect for overflow");
        let mut buf = [0u8; 16];
        let res = tokio::time::timeout(Duration::from_millis(500), overflow.read(&mut buf))
            .await
            .expect("overflow connection must be closed immediately before spawn");
        match res {
            Ok(0) | Err(_) => {}
            Ok(n) => panic!("expected immediate EOF/reset on :48191 cap overflow, got {n} bytes"),
        }

        drop(held);
        server.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
