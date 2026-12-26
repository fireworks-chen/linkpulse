use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use chrono::{Duration, Utc};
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
    error::ApiError,
    ws::apply_online_status,
    AppState,
};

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
    Json(req): Json<RegisterRequest>,
) -> Result<(StatusCode, Json<AuthResponse>), ApiError> {
    let account = req.account.trim();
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
        .unwrap_or_else(|| derive_display_name(account));

    let password_hash = hash_password(&req.password)?;
    let user = state
        .db
        .create_user(account, &display_name, &password_hash)?;
    let auth = state.auth.issue_token(&user)?;
    Ok((StatusCode::CREATED, Json(auth)))
}

pub async fn login(
    State(state): State<AppState>,
    Json(req): Json<LoginRequest>,
) -> Result<Json<AuthResponse>, ApiError> {
    let account = req.account.trim();
    if account.is_empty() || req.password.is_empty() {
        return Err(ApiError::BadRequest("请输入账号与密码".to_string()));
    }

    let Some((user, password_hash)) = state.db.find_user_by_account(account)? else {
        return Err(ApiError::Unauthorized("账号或密码错误".to_string()));
    };

    if !verify_password(&req.password, &password_hash)? {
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
) -> Result<(StatusCode, Json<QrSessionCreateResponse>), ApiError> {
    let qr_id = Uuid::new_v4().simple().to_string();
    let now = Utc::now();
    let expires_at = now + Duration::seconds(state.qr_ttl_secs);
    state.db.create_qr_session(&qr_id, now, expires_at)?;

    Ok((
        StatusCode::CREATED,
        Json(QrSessionCreateResponse {
            qr_payload: format!("linkpulse://qr-login/{qr_id}"),
            qr_id,
            expires_at,
        }),
    ))
}

pub async fn poll_qr_session(
    State(state): State<AppState>,
    Path(qr_id): Path<String>,
) -> Result<Json<QrSessionStatusResponse>, ApiError> {
    let Some(record) = state.db.get_qr_session(&qr_id)? else {
        return Err(ApiError::NotFound("扫码会话不存在".to_string()));
    };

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

fn derive_display_name(account: &str) -> String {
    if let Some((prefix, _)) = account.split_once('@') {
        if !prefix.is_empty() {
            return prefix.to_string();
        }
    }
    account.to_string()
}
