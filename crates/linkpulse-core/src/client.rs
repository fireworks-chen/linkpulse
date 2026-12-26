use std::time::Duration;

use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use linkpulse_proto::{
    AuthResponse, ConnectionState, DeviceInfo, DeviceRegisterPayload, LoginRequest,
    QrSessionConfirmResponse, QrSessionCreateResponse, QrSessionStatusResponse, RegisterRequest,
    SessionGrant, SessionRequest, SignalingMessage, UserProfile, WakeDeviceResponse,
};
use reqwest::StatusCode;
use serde::{de::DeserializeOwned, Deserialize};
use tokio::sync::{mpsc, watch};
use tokio_tungstenite::{connect_async, tungstenite::Message};

use crate::CoreError;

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
            .map_err(|err| CoreError::Network(err.to_string()))?;
        Ok(Self { base_url, http })
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn ws_signal_url(&self, token: &str) -> String {
        let ws_base = if let Some(rest) = self.base_url.strip_prefix("https://") {
            format!("wss://{rest}")
        } else if let Some(rest) = self.base_url.strip_prefix("http://") {
            format!("ws://{rest}")
        } else {
            format!("ws://{}", self.base_url)
        };
        format!("{ws_base}/ws/v1/signal?token={token}")
    }

    pub async fn health(&self) -> Result<(), CoreError> {
        let resp = self
            .http
            .get(format!("{}/health", self.base_url))
            .send()
            .await
            .map_err(|err| CoreError::Network(format!("无法连接控制服务器: {err}")))?;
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
            .map_err(|err| CoreError::Network(format!("无法连接控制服务器: {err}")))?;
        decode_response(resp).await
    }

    pub async fn login(&self, req: &LoginRequest) -> Result<AuthResponse, CoreError> {
        let resp = self
            .http
            .post(format!("{}/api/v1/auth/login", self.base_url))
            .json(req)
            .send()
            .await
            .map_err(|err| CoreError::Network(format!("无法连接控制服务器: {err}")))?;
        decode_response(resp).await
    }

    pub async fn me(&self, token: &str) -> Result<UserProfile, CoreError> {
        let resp = self
            .http
            .get(format!("{}/api/v1/auth/me", self.base_url))
            .bearer_auth(token)
            .send()
            .await
            .map_err(|err| CoreError::Network(format!("无法连接控制服务器: {err}")))?;
        decode_response(resp).await
    }

    pub async fn create_qr(&self) -> Result<QrSessionCreateResponse, CoreError> {
        let resp = self
            .http
            .post(format!("{}/api/v1/auth/qr", self.base_url))
            .send()
            .await
            .map_err(|err| CoreError::Network(format!("无法连接控制服务器: {err}")))?;
        decode_response(resp).await
    }

    pub async fn poll_qr(&self, qr_id: &str) -> Result<QrSessionStatusResponse, CoreError> {
        let resp = self
            .http
            .get(format!("{}/api/v1/auth/qr/{qr_id}", self.base_url))
            .send()
            .await
            .map_err(|err| CoreError::Network(format!("无法连接控制服务器: {err}")))?;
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
            .map_err(|err| CoreError::Network(format!("无法连接控制服务器: {err}")))?;
        decode_response(resp).await
    }

    pub async fn list_devices(&self, token: &str) -> Result<Vec<DeviceInfo>, CoreError> {
        let resp = self
            .http
            .get(format!("{}/api/v1/devices", self.base_url))
            .bearer_auth(token)
            .send()
            .await
            .map_err(|err| CoreError::Network(format!("无法连接控制服务器: {err}")))?;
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
            .map_err(|err| CoreError::Network(format!("无法连接控制服务器: {err}")))?;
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
            .map_err(|err| CoreError::Network(format!("无法连接控制服务器: {err}")))?;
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

async fn decode_response<T: DeserializeOwned>(resp: reqwest::Response) -> Result<T, CoreError> {
    let status = resp.status();
    if status.is_success() {
        return resp
            .json::<T>()
            .await
            .map_err(|err| CoreError::Network(format!("解析服务器响应失败: {err}")));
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

/// Runs a persistent WebSocket signaling loop with exponential-backoff reconnection and heartbeats.
pub async fn run_signaling_loop<F>(
    client: ControlClient,
    token: String,
    register_payload_fn: F,
    mut outbound_rx: mpsc::UnboundedReceiver<SignalingMessage>,
    inbound_tx: mpsc::UnboundedSender<SignalingMessage>,
    state_tx: mpsc::UnboundedSender<ConnectionState>,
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

        let _ = state_tx.send(if has_connected_once {
            ConnectionState::Reconnecting
        } else {
            ConnectionState::Connecting
        });

        let ws_url = client.ws_signal_url(&token);
        let connect_result = tokio::select! {
            res = connect_async(&ws_url) => res,
            _ = shutdown_rx.changed() => break,
        };

        match connect_result {
            Ok((ws_stream, _)) => {
                backoff_secs = 1;
                has_connected_once = true;
                let _ = state_tx.send(ConnectionState::Connected);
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
                            let _ = state_tx.send(ConnectionState::Disconnected);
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
                                        let _ = inbound_tx.send(msg);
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

        let _ = state_tx.send(ConnectionState::Reconnecting);
        let sleep = tokio::time::sleep(Duration::from_secs(backoff_secs));
        tokio::select! {
            _ = sleep => {}
            _ = shutdown_rx.changed() => break,
        }
        backoff_secs = (backoff_secs * 2).min(30);
    }

    let _ = state_tx.send(ConnectionState::Disconnected);
}
