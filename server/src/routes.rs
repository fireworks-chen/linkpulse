use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
};

use axum::{
    extract::{connect_info::ConnectInfo, Path, State},
    http::{
        header::{COOKIE, SET_COOKIE},
        Extensions, HeaderMap, HeaderName, HeaderValue, StatusCode,
    },
    Json,
};
use chrono::{DateTime, Duration, Utc};
use linkpulse_proto::{
    AuthResponse, ConsumeSessionRequest, ConsumeSessionResponse, DeviceInfo, LoginRequest,
    QrSessionConfirmResponse, QrSessionCreateResponse, QrSessionState, QrSessionStatusResponse,
    RegisterRequest, SessionGrant, SessionRequest, SignalingMessage, UserProfile,
    WakeDeviceResponse,
};
use serde::Serialize;
use uuid::Uuid;

use crate::{
    auth::{hash_grant_token, hash_password, verify_password, AuthenticatedUser},
    db::normalize_account,
    error::ApiError,
    ws::apply_online_status,
    AppState,
};

/// Header returning/carrying the creator-bound secret required to poll QR login status & claim JWT.
pub const QR_POLL_TOKEN_HEADER: &str = "x-linkpulse-qr-token";
const QR_POLL_COOKIE_NAME: &str = "lp_qr_token";

const AUTH_RATE_WINDOW_SECS: i64 = 60;
const LOGIN_MAX_PER_IP_PER_WINDOW: usize = 20;
const LOGIN_MAX_PER_ACCOUNT_PER_WINDOW: usize = 10;
const REGISTER_MAX_PER_IP_PER_WINDOW: usize = 10;
const REGISTER_MAX_PER_ACCOUNT_PER_WINDOW: usize = 5;
const QR_MAX_PER_IP_PER_WINDOW: usize = 90;
const MAX_RATE_LIMIT_BUCKETS: usize = 4096;

#[derive(Default)]
struct RateBucket {
    hits: VecDeque<DateTime<Utc>>,
    last_seen: DateTime<Utc>,
}

impl RateBucket {
    fn check_and_record(&mut self, now: DateTime<Utc>, window_secs: i64, limit: usize) -> bool {
        let cutoff = now - Duration::seconds(window_secs);
        while self.hits.front().is_some_and(|&ts| ts <= cutoff) {
            self.hits.pop_front();
        }
        self.last_seen = now;
        if self.hits.len() >= limit {
            return false;
        }
        self.hits.push_back(now);
        true
    }
}

#[derive(Default)]
struct RateLimiterInner {
    buckets: HashMap<String, RateBucket>,
}

impl RateLimiterInner {
    fn check(&mut self, key: String, now: DateTime<Utc>, window_secs: i64, limit: usize) -> bool {
        let cutoff = now - Duration::seconds(window_secs);
        if self.buckets.len() >= MAX_RATE_LIMIT_BUCKETS && !self.buckets.contains_key(&key) {
            self.buckets.retain(|_, b| b.last_seen > cutoff);
            while self.buckets.len() >= MAX_RATE_LIMIT_BUCKETS {
                let oldest = self
                    .buckets
                    .iter()
                    .min_by_key(|(_, b)| b.last_seen)
                    .map(|(k, _)| k.clone());
                match oldest {
                    Some(k) => {
                        self.buckets.remove(&k);
                    }
                    None => break,
                }
            }
        }
        self.buckets
            .entry(key)
            .or_default()
            .check_and_record(now, window_secs, limit)
    }
}

/// Bounded in-memory sliding-window rate limiter protecting auth & QR endpoints.
#[derive(Clone, Default)]
pub struct AuthRateLimiter {
    inner: Arc<Mutex<RateLimiterInner>>,
}

impl AuthRateLimiter {
    pub fn check_login(&self, peer_ip: Option<IpAddr>, account: &str) -> Result<(), ApiError> {
        let now = Utc::now();
        let norm = normalize_account(account);
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(ip) = peer_ip {
            if !guard.check(
                format!("login:ip:{ip}"),
                now,
                AUTH_RATE_WINDOW_SECS,
                LOGIN_MAX_PER_IP_PER_WINDOW,
            ) {
                return Err(ApiError::TooManyRequests(
                    "登录请求过于频繁，请稍后再试".to_string(),
                ));
            }
        }
        if !norm.is_empty()
            && !guard.check(
                format!("login:acct:{norm}"),
                now,
                AUTH_RATE_WINDOW_SECS,
                LOGIN_MAX_PER_ACCOUNT_PER_WINDOW,
            )
        {
            return Err(ApiError::TooManyRequests(
                "该账号登录尝试次数过多，请稍后再试".to_string(),
            ));
        }
        Ok(())
    }

    pub fn check_register(&self, peer_ip: Option<IpAddr>, account: &str) -> Result<(), ApiError> {
        let now = Utc::now();
        let norm = normalize_account(account);
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(ip) = peer_ip {
            if !guard.check(
                format!("reg:ip:{ip}"),
                now,
                AUTH_RATE_WINDOW_SECS,
                REGISTER_MAX_PER_IP_PER_WINDOW,
            ) {
                return Err(ApiError::TooManyRequests(
                    "注册请求过于频繁，请稍后再试".to_string(),
                ));
            }
        }
        if !norm.is_empty()
            && !guard.check(
                format!("reg:acct:{norm}"),
                now,
                AUTH_RATE_WINDOW_SECS,
                REGISTER_MAX_PER_ACCOUNT_PER_WINDOW,
            )
        {
            return Err(ApiError::TooManyRequests(
                "该账号注册尝试次数过多，请稍后再试".to_string(),
            ));
        }
        Ok(())
    }

    pub fn check_qr(&self, peer_ip: Option<IpAddr>) -> Result<(), ApiError> {
        let Some(ip) = peer_ip else {
            return Ok(());
        };
        let now = Utc::now();
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !guard.check(
            format!("qr:ip:{ip}"),
            now,
            AUTH_RATE_WINDOW_SECS,
            QR_MAX_PER_IP_PER_WINDOW,
        ) {
            return Err(ApiError::TooManyRequests(
                "扫码请求过于频繁，请稍后再试".to_string(),
            ));
        }
        Ok(())
    }
}

#[derive(Serialize)]
pub struct HealthResponse {
    pub status: &'static str,
    pub service: &'static str,
    pub version: &'static str,
}

pub async fn health() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        service: "linkpulse-control-server",
        version: env!("CARGO_PKG_VERSION"),
    })
}

pub async fn register(
    State(state): State<AppState>,
    extensions: Extensions,
    Json(req): Json<RegisterRequest>,
) -> Result<(StatusCode, Json<AuthResponse>), ApiError> {
    let peer_ip = extract_peer_ip(&extensions);
    let account = req.account.trim().to_string();
    state.rate_limiter.check_register(peer_ip, &account)?;

    if account.len() < 3 || account.len() > 128 {
        return Err(ApiError::BadRequest(
            "账号长度需在 3 到 128 个字符之间".to_string(),
        ));
    }
    if req.password.len() < 6 || req.password.len() > 128 {
        return Err(ApiError::BadRequest(
            "密码长度需在 6 到 128 个字符之间".to_string(),
        ));
    }

    let display_name = req
        .display_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| derive_display_name(&account));

    let password = req.password;
    let password_hash = tokio::task::spawn_blocking(move || hash_password(&password))
        .await
        .map_err(|err| ApiError::Internal(format!("password hash task failed: {err}")))??;

    let user = state
        .db
        .create_user(&account, &display_name, &password_hash)?;
    let auth = state.auth.issue_token(&user)?;
    Ok((StatusCode::CREATED, Json(auth)))
}

pub async fn login(
    State(state): State<AppState>,
    extensions: Extensions,
    Json(req): Json<LoginRequest>,
) -> Result<Json<AuthResponse>, ApiError> {
    let peer_ip = extract_peer_ip(&extensions);
    let account = req.account.trim().to_string();
    state.rate_limiter.check_login(peer_ip, &account)?;

    if account.is_empty() || req.password.is_empty() {
        return Err(ApiError::BadRequest("请输入账号与密码".to_string()));
    }

    let Some((user, password_hash)) = state.db.find_user_by_account(&account)? else {
        return Err(ApiError::Unauthorized("账号或密码错误".to_string()));
    };

    let password = req.password;
    let verified = tokio::task::spawn_blocking(move || verify_password(&password, &password_hash))
        .await
        .map_err(|err| ApiError::Internal(format!("password verify task failed: {err}")))??;

    if !verified {
        return Err(ApiError::Unauthorized("账号或密码错误".to_string()));
    }

    let auth = state.auth.issue_token(&user)?;
    Ok(Json(auth))
}

pub async fn me(AuthenticatedUser(user): AuthenticatedUser) -> Json<UserProfile> {
    Json(user)
}

pub async fn create_qr_session(
    State(state): State<AppState>,
    extensions: Extensions,
) -> Result<(StatusCode, HeaderMap, Json<QrSessionCreateResponse>), ApiError> {
    let peer_ip = extract_peer_ip(&extensions);
    state.rate_limiter.check_qr(peer_ip)?;
    state.maybe_cleanup_expired_records();

    let qr_id = Uuid::new_v4().simple().to_string();
    let poll_token = format!("lpq_{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let poll_secret_hash = hash_grant_token(&poll_token);
    let creator_ip = peer_ip.map(|ip| ip.to_string());

    let now = Utc::now();
    let expires_at = now + Duration::seconds(state.qr_ttl_secs);
    state.db.create_qr_session(
        &qr_id,
        &poll_secret_hash,
        creator_ip.as_deref(),
        now,
        expires_at,
    )?;

    let mut headers = HeaderMap::new();
    if let Ok(val) = HeaderValue::from_str(&poll_token) {
        headers.insert(HeaderName::from_static(QR_POLL_TOKEN_HEADER), val);
    }
    if let Ok(cookie) = HeaderValue::from_str(&format!(
        "{QR_POLL_COOKIE_NAME}={poll_token}; HttpOnly; SameSite=Lax; Path=/api/v1/auth/qr; Max-Age={}",
        state.qr_ttl_secs
    )) {
        headers.insert(SET_COOKIE, cookie);
    }

    Ok((
        StatusCode::CREATED,
        headers,
        Json(QrSessionCreateResponse {
            qr_payload: format!("linkpulse://qr-login/{qr_id}"),
            qr_id,
            expires_at,
        }),
    ))
}

pub async fn poll_qr_session(
    State(state): State<AppState>,
    headers: HeaderMap,
    extensions: Extensions,
    Path(qr_id): Path<String>,
) -> Result<Json<QrSessionStatusResponse>, ApiError> {
    let peer_ip = extract_peer_ip(&extensions);
    state.rate_limiter.check_qr(peer_ip)?;
    state.maybe_cleanup_expired_records();

    if qr_id.len() != 32 || !qr_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ApiError::NotFound("扫码会话不存在".to_string()));
    }

    let Some(record) = state.db.get_qr_session(&qr_id)? else {
        return Err(ApiError::NotFound("扫码会话不存在".to_string()));
    };

    // Security invariant: require creator-bound poll token so knowing only the QR payload
    // (`qr_id`) cannot observe session state or hijack the victim's JWT after confirmation.
    let provided_token = extract_qr_poll_token(&headers).ok_or_else(|| {
        ApiError::Forbidden("缺少扫码会话创建端凭证，拒绝轮询".to_string())
    })?;
    let expected_hash = record.poll_secret_hash.as_deref().ok_or_else(|| {
        ApiError::Forbidden("扫码会话凭证无效，请重新生成二维码".to_string())
    })?;
    let provided_hash = hash_grant_token(&provided_token);
    if !ct_eq_bytes(provided_hash.as_bytes(), expected_hash.as_bytes()) {
        return Err(ApiError::Forbidden(
            "扫码会话创建端凭证校验失败".to_string(),
        ));
    }

    let now = Utc::now();
    if now >= record.expires_at {
        return Ok(Json(QrSessionStatusResponse {
            qr_id: record.qr_id,
            status: QrSessionState::Expired,
            expires_at: record.expires_at,
            auth: None,
        }));
    }

    if record.status == QrSessionState::Confirmed {
        let auth = if !record.consumed {
            state
                .db
                .claim_confirmed_qr_user(&qr_id, now)?
                .map(|user| state.auth.issue_token(&user))
                .transpose()?
        } else {
            None
        };

        return Ok(Json(QrSessionStatusResponse {
            qr_id: record.qr_id,
            status: QrSessionState::Confirmed,
            expires_at: record.expires_at,
            auth,
        }));
    }

    Ok(Json(QrSessionStatusResponse {
        qr_id: record.qr_id,
        status: record.status,
        expires_at: record.expires_at,
        auth: None,
    }))
}

pub async fn confirm_qr_session(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Path(qr_id): Path<String>,
) -> Result<Json<QrSessionConfirmResponse>, ApiError> {
    let status = state.db.confirm_qr_session(&qr_id, &user.user_id, Utc::now())?;
    Ok(Json(QrSessionConfirmResponse { qr_id, status }))
}

pub async fn list_devices(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
) -> Result<Json<Vec<DeviceInfo>>, ApiError> {
    let mut devices = state.db.list_devices_for_user(&user.user_id)?;
    let online_ids = state.hub.online_device_ids(&user.user_id).await;
    apply_online_status(&mut devices, &online_ids);
    Ok(Json(devices))
}

pub async fn create_session(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Json(req): Json<SessionRequest>,
) -> Result<Json<SessionGrant>, ApiError> {
    state.maybe_cleanup_expired_records();

    let Some(device) = state
        .db
        .get_device_for_user(&user.user_id, &req.target_device_id)?
    else {
        return Err(ApiError::NotFound("目标设备不存在或不属于当前账号".to_string()));
    };

    if !state
        .hub
        .is_device_online(&user.user_id, &req.target_device_id)
        .await
    {
        return Err(ApiError::Conflict(
            "目标设备当前离线，可先尝试局域网唤醒".to_string(),
        ));
    }

    if !device.allow_remote {
        return Err(ApiError::Forbidden(
            "目标设备已关闭「允许本机被远程」开关".to_string(),
        ));
    }

    let now = Utc::now();
    let expires_at = now + Duration::seconds(state.grant_ttl_secs);
    let session_id = Uuid::new_v4();
    let token = format!("lpg_{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let token_hash = hash_grant_token(&token);

    state.db.insert_session_grant(
        session_id,
        &user.user_id,
        &device.device_id,
        &token_hash,
        now,
        expires_at,
    )?;

    // If the controller supplied a client certificate, push a silent pairing directive over WS.
    if let Some(client_cert_pem) = req
        .client_cert_pem
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let _ = state
            .hub
            .send_to_device(
                &user.user_id,
                &device.device_id,
                SignalingMessage::SilentPairCertificate {
                    session_id,
                    client_cert_pem: client_cert_pem.to_string(),
                    client_unique_id: req.client_unique_id.clone(),
                    client_name: req.client_name.clone(),
                    expires_at,
                },
            )
            .await;
    }

    Ok(Json(SessionGrant {
        session_id,
        target_device_id: device.device_id,
        token,
        expires_at,
        candidates: device.candidates,
        controller_spki_sha256: req.controller_spki_sha256.clone(),
        allowed_permissions: req.requested_permissions.unwrap_or_else(|| {
            if req.view_only {
                linkpulse_proto::SessionPermission::view_only()
            } else {
                linkpulse_proto::SessionPermission::control_only()
            }
        }),
        revoked: false,
    }))
}

pub async fn consume_session(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Path(session_id): Path<Uuid>,
    Json(req): Json<ConsumeSessionRequest>,
) -> Result<Json<ConsumeSessionResponse>, ApiError> {
    let token_hash = hash_grant_token(req.token.trim());
    let Some(target_device_id) =
        state
            .db
            .consume_session_grant(session_id, &user.user_id, &token_hash, Utc::now())?
    else {
        return Err(ApiError::Unauthorized(
            "会话令牌无效、已过期或已被使用".to_string(),
        ));
    };

    Ok(Json(ConsumeSessionResponse {
        valid: true,
        session_id,
        target_device_id,
        controller_spki_sha256: req.controller_spki_sha256,
        allowed_permissions: linkpulse_proto::SessionPermission::view_only(),
    }))
}

pub async fn wake_device(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Path(device_id): Path<String>,
) -> Result<Json<WakeDeviceResponse>, ApiError> {
    let Some(device) = state.db.get_device_for_user(&user.user_id, &device_id)? else {
        return Err(ApiError::NotFound("目标设备不存在或不属于当前账号".to_string()));
    };

    let relayed_agents = state
        .hub
        .broadcast_wol_to_online_agents(&user.user_id, &device.device_id, device.mac_address.clone())
        .await;

    let message = match (&device.mac_address, relayed_agents) {
        (Some(_), n) if n > 0 => format!("已通知 {n} 台同账号在线节点代发 WOL 魔术包"),
        (Some(_), _) => "当前无其他在线代理节点，将由本机直接广播 WOL 魔术包".to_string(),
        (None, _) => "目标设备尚未上报网卡 MAC 地址，无法发送 WOL 魔术包".to_string(),
    };

    Ok(Json(WakeDeviceResponse {
        target_device_id: device.device_id,
        mac_address: device.mac_address,
        relayed_agents,
        message,
    }))
}

fn extract_peer_ip(extensions: &Extensions) -> Option<IpAddr> {
    extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(addr)| addr.ip())
}

fn extract_qr_poll_token(headers: &HeaderMap) -> Option<String> {
    if let Some(val) = headers
        .get(QR_POLL_TOKEN_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(val.to_string());
    }
    for cookie_hdr in headers.get_all(COOKIE) {
        if let Ok(raw) = cookie_hdr.to_str() {
            for part in raw.split(';') {
                if let Some((name, value)) = part.trim().split_once('=') {
                    if name.trim() == QR_POLL_COOKIE_NAME {
                        let trimmed = value.trim();
                        if !trimmed.is_empty() {
                            return Some(trimmed.to_string());
                        }
                    }
                }
            }
        }
    }
    None
}

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn derive_display_name(account: &str) -> String {
    if let Some((prefix, _)) = account.split_once('@') {
        if !prefix.is_empty() {
            return prefix.to_string();
        }
    }
    account.to_string()
}
