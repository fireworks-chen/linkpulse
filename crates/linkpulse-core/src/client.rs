use std::time::Duration;

use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use linkpulse_proto::{
    AccountTrustAssertion, AuthResponse, ConnectionState, ConsumeSessionRequest,
    ConsumeSessionResponse, DeviceInfo, DeviceRegisterPayload, LoginRequest,
    QrSessionConfirmResponse, QrSessionCreateResponse, QrSessionStatusResponse, RegisterRequest,
    SessionGrant, SessionRequest, SignalingMessage, UserProfile, WakeDeviceResponse,
};
use reqwest::StatusCode;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use tokio::sync::{mpsc, watch};
use tokio_tungstenite::{
    connect_async,
    tungstenite::{
        client::IntoClientRequest,
        http::{header::AUTHORIZATION, HeaderValue},
        Message,
    },
};
use uuid::Uuid;

use crate::CoreError;

/// HTTP header carrying the creator-bound secret credential for polling QR login status.
pub const QR_POLL_TOKEN_HEADER: &str = "x-linkpulse-qr-token";

/// Request payload for `POST /api/v1/auth/trust-assertion`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustAssertionIssueRequest {
    pub client_device_id: String,
    pub client_spki_sha256: String,
    #[serde(default)]
    pub target_device_id: Option<String>,
}

/// Request payload for `POST /api/v1/auth/trust-assertion/verify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustAssertionVerifyRequest {
    pub assertion: AccountTrustAssertion,
    #[serde(rename = "expected_client_spki_sha256", alias = "expected_client_spki")]
    pub expected_client_spki: String,
}

/// Response payload returned by `POST /api/v1/auth/trust-assertion/verify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustAssertionVerifyResponse {
    pub valid: bool,
    pub account_id: String,
}

#[derive(Debug, Clone)]
pub struct ControlClient {
    base_url: String,
    http: reqwest::Client,
}

#[derive(Deserialize)]
struct ApiErrorPayload {
    error: String,
}

impl ControlClient {
    pub fn new(server_url: impl AsRef<str>) -> Result<Self, CoreError> {
        let base_url = normalize_base_url(server_url.as_ref())?;
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|err| CoreError::InvalidConfig(format!("初始化控制服务器 HTTP 客户端失败: {err}")))?;
        Ok(Self { base_url, http })
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn ws_signal_endpoint(&self) -> String {
        let ws_base = if let Some(rest) = self.base_url.strip_prefix("https://") {
            format!("wss://{rest}")
        } else if let Some(rest) = self.base_url.strip_prefix("http://") {
            format!("ws://{rest}")
        } else {
            format!("ws://{}", self.base_url)
        };
        format!("{ws_base}/ws/v1/signal")
    }

    pub fn ws_signal_url(&self, token: &str) -> String {
        format!("{}?token={token}", self.ws_signal_endpoint())
    }

    pub async fn health(&self) -> Result<(), CoreError> {
        let resp = self
            .http
            .get(format!("{}/health", self.base_url))
            .send()
            .await
            .map_err(map_reqwest_send_error)?;
        if resp.status().is_success() {
            Ok(())
        } else {
            Err(CoreError::Server {
                status: resp.status().as_u16(),
                message: format!("控制服务器健康检查失败 ({})", resp.status()),
            })
        }
    }

    pub async fn register(&self, req: &RegisterRequest) -> Result<AuthResponse, CoreError> {
        let resp = self
            .http
            .post(format!("{}/api/v1/auth/register", self.base_url))
            .json(req)
            .send()
            .await
            .map_err(map_reqwest_send_error)?;
        decode_response(resp).await
    }

    pub async fn login(&self, req: &LoginRequest) -> Result<AuthResponse, CoreError> {
        let resp = self
            .http
            .post(format!("{}/api/v1/auth/login", self.base_url))
            .json(req)
            .send()
            .await
            .map_err(map_reqwest_send_error)?;
        decode_response(resp).await
    }

    pub async fn me(&self, token: &str) -> Result<UserProfile, CoreError> {
        let resp = self
            .http
            .get(format!("{}/api/v1/auth/me", self.base_url))
            .bearer_auth(token)
            .send()
            .await
            .map_err(map_reqwest_send_error)?;
        decode_response(resp).await
    }

    pub async fn create_qr(&self) -> Result<QrSessionCreateResponse, CoreError> {
        let (body, _) = self.create_qr_with_token().await?;
        Ok(body)
    }

    pub async fn create_qr_with_token(
        &self,
    ) -> Result<(QrSessionCreateResponse, Option<String>), CoreError> {
        let resp = self
            .http
            .post(format!("{}/api/v1/auth/qr", self.base_url))
            .send()
            .await
            .map_err(map_reqwest_send_error)?;
        let poll_token = resp
            .headers()
            .get(QR_POLL_TOKEN_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let body = decode_response(resp).await?;
        Ok((body, poll_token))
    }

    pub async fn poll_qr(&self, qr_id: &str) -> Result<QrSessionStatusResponse, CoreError> {
        self.poll_qr_with_token(qr_id, None).await
    }

    pub async fn poll_qr_with_token(
        &self,
        qr_id: &str,
        poll_token: Option<&str>,
    ) -> Result<QrSessionStatusResponse, CoreError> {
        let mut req = self
            .http
            .get(format!("{}/api/v1/auth/qr/{qr_id}", self.base_url));
        if let Some(token) = poll_token.map(str::trim).filter(|s| !s.is_empty()) {
            req = req.header(QR_POLL_TOKEN_HEADER, token);
        }
        let resp = req
            .send()
            .await
            .map_err(map_reqwest_send_error)?;
        decode_response(resp).await
    }

    pub async fn confirm_qr(
        &self,
        token: &str,
        qr_id: &str,
    ) -> Result<QrSessionConfirmResponse, CoreError> {
        let resp = self
            .http
            .post(format!("{}/api/v1/auth/qr/{qr_id}/confirm", self.base_url))
            .bearer_auth(token)
            .send()
            .await
            .map_err(map_reqwest_send_error)?;
        decode_response(resp).await
    }

    pub async fn list_devices(&self, token: &str) -> Result<Vec<DeviceInfo>, CoreError> {
        let resp = self
            .http
            .get(format!("{}/api/v1/devices", self.base_url))
            .bearer_auth(token)
            .send()
            .await
            .map_err(map_reqwest_send_error)?;
        decode_response(resp).await
    }

    pub async fn create_session(
        &self,
        token: &str,
        req: &SessionRequest,
    ) -> Result<SessionGrant, CoreError> {
        let resp = self
            .http
            .post(format!("{}/api/v1/sessions", self.base_url))
            .bearer_auth(token)
            .json(req)
            .send()
            .await
            .map_err(map_reqwest_send_error)?;
        decode_response(resp).await
    }

    pub async fn consume_session(
        &self,
        token: &str,
        session_id: Uuid,
        req: &ConsumeSessionRequest,
    ) -> Result<ConsumeSessionResponse, CoreError> {
        let resp = self
            .http
            .post(format!(
                "{}/api/v1/sessions/{session_id}/consume",
                self.base_url
            ))
            .bearer_auth(token)
            .json(req)
            .send()
            .await
            .map_err(map_reqwest_send_error)?;
        decode_response(resp).await
    }

    pub async fn revoke_session(&self, token: &str, session_id: Uuid) -> Result<(), CoreError> {
        let resp = self
            .http
            .post(format!(
                "{}/api/v1/sessions/{session_id}/revoke",
                self.base_url
            ))
            .bearer_auth(token)
            .send()
            .await
            .map_err(map_reqwest_send_error)?;
        let status = resp.status();
        if status.is_success() {
            Ok(())
        } else {
            let fallback = match status {
                StatusCode::UNAUTHORIZED => "身份验证失败，请重新登录".to_string(),
                StatusCode::FORBIDDEN => "当前操作无权限".to_string(),
                StatusCode::NOT_FOUND => "请求的会话不存在".to_string(),
                _ => format!("服务器返回错误 ({status})"),
            };
            let message = resp
                .json::<ApiErrorPayload>()
                .await
                .map(|p| p.error)
                .unwrap_or(fallback);
            Err(CoreError::Server {
                status: status.as_u16(),
                message,
            })
        }
    }

    pub async fn issue_trust_assertion(
        &self,
        token: &str,
        req: &TrustAssertionIssueRequest,
    ) -> Result<AccountTrustAssertion, CoreError> {
        let resp = self
            .http
            .post(format!("{}/api/v1/auth/trust-assertion", self.base_url))
            .bearer_auth(token)
            .json(req)
            .send()
            .await
            .map_err(map_reqwest_send_error)?;
        decode_response(resp).await
    }

    pub async fn verify_trust_assertion(
        &self,
        token: &str,
        req: &TrustAssertionVerifyRequest,
    ) -> Result<TrustAssertionVerifyResponse, CoreError> {
        let resp = self
            .http
            .post(format!(
                "{}/api/v1/auth/trust-assertion/verify",
                self.base_url
            ))
            .bearer_auth(token)
            .json(req)
            .send()
            .await
            .map_err(map_reqwest_send_error)?;
        decode_response(resp).await
    }

    pub async fn wake_device(
        &self,
        token: &str,
        device_id: &str,
    ) -> Result<WakeDeviceResponse, CoreError> {
        let resp = self
            .http
            .post(format!("{}/api/v1/devices/{device_id}/wake", self.base_url))
            .bearer_auth(token)
            .send()
            .await
            .map_err(map_reqwest_send_error)?;
        decode_response(resp).await
    }
}

pub fn normalize_base_url(raw: &str) -> Result<String, CoreError> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(CoreError::InvalidConfig("控制服务器地址不能为空".to_string()));
    }
    if !trimmed.starts_with("http://") && !trimmed.starts_with("https://") {
        return Ok(format!("http://{trimmed}"));
    }
    Ok(trimmed.to_string())
}

fn map_reqwest_send_error(err: reqwest::Error) -> CoreError {
    if err.is_builder() {
        return CoreError::InvalidConfig(format!("控制服务器请求构造失败: {err}"));
    }
    if err.is_decode() || err.is_redirect() {
        return CoreError::Server {
            status: err.status().map(|s| s.as_u16()).unwrap_or(502),
            message: format!("控制服务器协议响应异常: {err}"),
        };
    }
    CoreError::Network(format!("无法连接控制服务器: {err}"))
}

async fn decode_response<T: DeserializeOwned>(resp: reqwest::Response) -> Result<T, CoreError> {
    let status = resp.status();
    if status.is_success() {
        let body = resp.bytes().await.map_err(|err| CoreError::Server {
            status: status.as_u16(),
            message: format!("读取控制服务器响应体失败（协议错误）: {err}"),
        })?;
        return serde_json::from_slice::<T>(&body).map_err(|err| CoreError::Server {
            status: status.as_u16(),
            message: format!("解析控制服务器响应失败（协议错误）: {err}"),
        });
    }

    let fallback = match status {
        StatusCode::UNAUTHORIZED => "身份验证失败，请重新登录".to_string(),
        StatusCode::FORBIDDEN => "当前操作无权限".to_string(),
        StatusCode::NOT_FOUND => "请求的资源不存在".to_string(),
        StatusCode::CONFLICT => "操作冲突".to_string(),
        _ => format!("服务器返回错误 ({status})"),
    };

    let message = resp
        .json::<ApiErrorPayload>()
        .await
        .map(|p| p.error)
        .unwrap_or(fallback);

    Err(CoreError::Server {
        status: status.as_u16(),
        message,
    })
}

fn try_send_state(tx: &mpsc::Sender<ConnectionState>, state: ConnectionState) {
    if let Err(mpsc::error::TrySendError::Full(_)) = tx.try_send(state) {
        tracing::warn!(?state, "Dropping signaling state transition: channel full");
    }
}

fn try_send_inbound(tx: &mpsc::Sender<SignalingMessage>, msg: SignalingMessage) {
    if let Err(mpsc::error::TrySendError::Full(_)) = tx.try_send(msg) {
        tracing::warn!("Dropping inbound signaling message: channel full");
    }
}

/// Runs a persistent WebSocket signaling loop with exponential-backoff reconnection and heartbeats.
///
/// Authenticates via `Authorization: Bearer <token>` header on `/ws/v1/signal` so tokens are never
/// placed into request URLs or access logs.
pub async fn run_signaling_loop<F>(
    client: ControlClient,
    token: String,
    register_payload_fn: F,
    mut outbound_rx: mpsc::Receiver<SignalingMessage>,
    inbound_tx: mpsc::Sender<SignalingMessage>,
    state_tx: mpsc::Sender<ConnectionState>,
    mut shutdown_rx: watch::Receiver<bool>,
) where
    F: Fn() -> DeviceRegisterPayload + Send + Sync + 'static,
{
    let mut backoff_secs = 1u64;
    let mut has_connected_once = false;

    loop {
        if *shutdown_rx.borrow() {
            break;
        }

        try_send_state(
            &state_tx,
            if has_connected_once {
                ConnectionState::Reconnecting
            } else {
                ConnectionState::Connecting
            },
        );

        let ws_endpoint = client.ws_signal_endpoint();
        let ws_request = match ws_endpoint.into_client_request() {
            Ok(mut req) => {
                match HeaderValue::from_str(&format!("Bearer {token}")) {
                    Ok(val) => {
                        req.headers_mut().insert(AUTHORIZATION, val);
                        req
                    }
                    Err(_) => {
                        tracing::warn!("Control Server WS auth token contains invalid header characters");
                        break;
                    }
                }
            }
            Err(err) => {
                tracing::warn!(error = %err, "Failed to build Control Server WS request");
                break;
            }
        };

        let connect_result = tokio::select! {
            res = connect_async(ws_request) => res,
            _ = shutdown_rx.changed() => break,
        };

        match connect_result {
            Ok((ws_stream, _)) => {
                backoff_secs = 1;
                has_connected_once = true;
                try_send_state(&state_tx, ConnectionState::Connected);
                tracing::info!("Connected to Control Server WebSocket signaling channel");

                let (mut ws_tx, mut ws_rx) = ws_stream.split();
                let payload = register_payload_fn();
                let device_id = payload.device_id.clone();

                let register_msg = SignalingMessage::RegisterDevice { device: payload };
                if let Ok(text) = serde_json::to_string(&register_msg) {
                    if ws_tx.send(Message::Text(text.into())).await.is_err() {
                        continue;
                    }
                }

                let mut heartbeat = tokio::time::interval(Duration::from_secs(15));
                heartbeat.tick().await;

                loop {
                    tokio::select! {
                        _ = shutdown_rx.changed() => {
                            let _ = ws_tx.send(Message::Close(None)).await;
                            try_send_state(&state_tx, ConnectionState::Disconnected);
                            return;
                        }
                        _ = heartbeat.tick() => {
                            let hb = SignalingMessage::Heartbeat {
                                device_id: device_id.clone(),
                                timestamp: Utc::now(),
                            };
                            if let Ok(text) = serde_json::to_string(&hb) {
                                if ws_tx.send(Message::Text(text.into())).await.is_err() {
                                    break;
                                }
                            }
                        }
                        Some(out_msg) = outbound_rx.recv() => {
                            if let Ok(text) = serde_json::to_string(&out_msg) {
                                if ws_tx.send(Message::Text(text.into())).await.is_err() {
                                    break;
                                }
                            }
                        }
                        incoming = ws_rx.next() => {
                            match incoming {
                                Some(Ok(Message::Text(text))) => {
                                    if let Ok(msg) = serde_json::from_str::<SignalingMessage>(&text) {
                                        try_send_inbound(&inbound_tx, msg);
                                    }
                                }
                                Some(Ok(Message::Ping(data))) => {
                                    if ws_tx.send(Message::Pong(data)).await.is_err() {
                                        break;
                                    }
                                }
                                Some(Ok(Message::Pong(_))) | Some(Ok(Message::Binary(_))) => {}
                                Some(Ok(Message::Close(_))) | Some(Err(_)) | None => {
                                    break;
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
            Err(err) => {
                tracing::warn!(error = %err, backoff_secs, "Control Server WS connect failed; retrying");
            }
        }

        if *shutdown_rx.borrow() {
            break;
        }

        try_send_state(&state_tx, ConnectionState::Reconnecting);
        let sleep = tokio::time::sleep(Duration::from_secs(backoff_secs));
        tokio::select! {
            _ = sleep => {}
            _ = shutdown_rx.changed() => break,
        }
        backoff_secs = (backoff_secs * 2).min(30);
    }

    try_send_state(&state_tx, ConnectionState::Disconnected);
}

#[cfg(test)]
mod tests {
    use super::*;
    use linkpulse_proto::{ConsumeSessionRequest, QualityPreset, SessionRequest};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_raw_http_server(status_line: &'static str, body: &'static str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut req_buf = [0u8; 2048];
                let _ = stream.read(&mut req_buf).await;
                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn decode_response_malformed_or_tampered_json_returns_server_error_not_network() {
        // 1. HTTP 200 with malformed non-JSON payload (e.g. captive portal / proxy tampering).
        let bad_url = spawn_raw_http_server("200 OK", "<html>tampered</html>").await;
        let client = ControlClient::new(&bad_url).expect("client");
        let session_req = SessionRequest {
            target_device_id: "host-1".to_string(),
            quality: QualityPreset::Balanced,
            view_only: false,
            virtual_display: false,
            client_width: 1920,
            client_height: 1080,
            client_fps: 60,
            client_cert_pem: None,
            client_unique_id: None,
            client_name: None,
            controller_spki_sha256: None,
            requested_permissions: None,
        };
        let err = client
            .create_session("tok", &session_req)
            .await
            .expect_err("malformed JSON must fail");
        assert!(
            matches!(err, CoreError::Server { status: 200, .. }),
            "malformed JSON must NOT be classified as CoreError::Network, got {err:?}"
        );

        // 2. HTTP 200 with structurally invalid/incomplete JSON missing required fields.
        let incomplete_url = spawn_raw_http_server("200 OK", r#"{"valid":true}"#).await;
        let client2 = ControlClient::new(&incomplete_url).expect("client2");
        let consume_req = ConsumeSessionRequest {
            token: "tok".to_string(),
            controller_spki_sha256: None,
        };
        let err2 = client2
            .consume_session("jwt", Uuid::new_v4(), &consume_req)
            .await
            .expect_err("incomplete JSON must fail");
        assert!(
            matches!(err2, CoreError::Server { status: 200, .. }),
            "tampered/incomplete JSON must NOT be classified as CoreError::Network, got {err2:?}"
        );

        // 3. Genuine connection refusal MUST still classify as CoreError::Network.
        let closed_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let closed_addr = closed_listener.local_addr().expect("local_addr");
        drop(closed_listener);
        let offline_client = ControlClient::new(format!("http://{closed_addr}")).expect("offline");
        let net_err = offline_client
            .create_session("tok", &session_req)
            .await
            .expect_err("closed port must fail");
        assert!(
            matches!(net_err, CoreError::Network(_)),
            "unreachable server must return CoreError::Network, got {net_err:?}"
        );
    }
}
