use std::time::Duration;

use futures_util::{future::join_all, SinkExt, StreamExt};
use linkpulse_proto::{
    AccountTrustAssertion, AuthResponse, CandidateType, ConnectionCandidate,
    ConsumeSessionRequest, ConsumeSessionResponse, DeviceCapabilities, DeviceInfo, DeviceOs,
    DeviceRegisterPayload, DeviceStatus, LoginRequest, QrSessionConfirmResponse,
    QrSessionCreateResponse, QrSessionState, QrSessionStatusResponse, QualityPreset,
    RegisterRequest, SessionGrant, SessionPermission, SessionRequest, SignalingMessage,
    ToolPermission, VideoCodec, WakeDeviceResponse, DEFAULT_LINKPULSE_HTTPS_PORT,
    DEFAULT_LINKPULSE_HTTP_PORT,
};
use linkpulse_server::{build_router, db::Database, routes::QR_POLL_TOKEN_HEADER, AppState};
use tokio::net::TcpListener;
use tokio_tungstenite::{
    connect_async,
    tungstenite::{client::IntoClientRequest, http::HeaderValue, Message},
};
use uuid::Uuid;

async fn spawn_test_server() -> (String, String) {
    spawn_test_server_with_grant_ttl(300).await
}

async fn spawn_test_server_with_grant_ttl(grant_ttl_secs: i64) -> (String, String) {
    let db = Database::open_in_memory().expect("in-memory sqlite");
    let mut state = AppState::new(db, "test-jwt-secret-key-for-linkpulse-phase1".to_string());
    state.grant_ttl_secs = grant_ttl_secs;
    let app = build_router(state);

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let addr = listener.local_addr().expect("local_addr");

    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve test app");
    });

    (format!("http://{addr}"), format!("ws://{addr}"))
}

fn sample_device(id: &str, name: &str, mac: Option<&str>) -> DeviceRegisterPayload {
    DeviceRegisterPayload {
        device_id: id.to_string(),
        name: name.to_string(),
        os: DeviceOs::Macos,
        os_version: "macOS 15".to_string(),
        display_label: "2560×1600 120Hz".to_string(),
        codec_label: "HEVC 硬件".to_string(),
        capabilities: DeviceCapabilities {
            os: DeviceOs::Macos,
            max_resolution: "2560x1600".to_string(),
            max_fps: 120,
            codecs: vec![VideoCodec::Hevc, VideoCodec::H264],
            chroma_444: false,
            virtual_display: false,
        },
        candidates: vec![ConnectionCandidate {
            candidate_type: CandidateType::LanIpv4,
            addr: format!("192.168.1.50:{DEFAULT_LINKPULSE_HTTP_PORT}"),
            priority: 100,
        }],
        mac_address: mac.map(ToOwned::to_owned),
        allow_remote: true,
        probe_port: Some(47990),
        apollo_http_port: Some(DEFAULT_LINKPULSE_HTTP_PORT),
        apollo_https_port: Some(DEFAULT_LINKPULSE_HTTPS_PORT),
    }
}

async fn recv_signal<S>(ws: &mut S) -> SignalingMessage
where
    S: StreamExt<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
{
    let deadline = Duration::from_secs(5);
    let fut = async {
        while let Some(Ok(frame)) = ws.next().await {
            if let Message::Text(text) = frame {
                if let Ok(msg) = serde_json::from_str::<SignalingMessage>(&text) {
                    return msg;
                }
            }
        }
        panic!("ws closed before receiving expected signaling message");
    };
    tokio::time::timeout(deadline, fut)
        .await
        .expect("timed out waiting for ws signaling message")
}

#[tokio::test]
async fn full_phase1_control_plane_flow() {
    let (http_base, ws_base) = spawn_test_server().await;
    let client = reqwest::Client::new();

    // 1. Register user A and user B
    let reg_a: AuthResponse = client
        .post(format!("{http_base}/api/v1/auth/register"))
        .json(&RegisterRequest {
            account: "alice@example.com".to_string(),
            password: "password123".to_string(),
            display_name: Some("Alice".to_string()),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(reg_a.user.display_name, "Alice");

    // Duplicate registration should fail with 409 Conflict
    let dup = client
        .post(format!("{http_base}/api/v1/auth/register"))
        .json(&RegisterRequest {
            account: "ALICE@example.com".to_string(),
            password: "password123".to_string(),
            display_name: None,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(dup.status(), reqwest::StatusCode::CONFLICT);

    // Login with wrong password -> 401
    let bad_login = client
        .post(format!("{http_base}/api/v1/auth/login"))
        .json(&LoginRequest {
            account: "alice@example.com".to_string(),
            password: "wrong".to_string(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(bad_login.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Login with correct password -> 200
    let login_a: AuthResponse = client
        .post(format!("{http_base}/api/v1/auth/login"))
        .json(&LoginRequest {
            account: "alice@example.com".to_string(),
            password: "password123".to_string(),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    // Register user B for cross-account isolation check
    let reg_b: AuthResponse = client
        .post(format!("{http_base}/api/v1/auth/register"))
        .json(&RegisterRequest {
            account: "bob@example.com".to_string(),
            password: "password456".to_string(),
            display_name: Some("Bob".to_string()),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    // 2. QR Login flow: create -> verify creator token required -> confirm -> poll confirmed + JWT (one-time)
    let qr_create_resp = client
        .post(format!("{http_base}/api/v1/auth/qr"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let qr_poll_token = qr_create_resp
        .headers()
        .get(QR_POLL_TOKEN_HEADER)
        .expect("POST /api/v1/auth/qr must return creator poll token header")
        .to_str()
        .unwrap()
        .to_string();
    let qr_created: QrSessionCreateResponse = qr_create_resp.json().await.unwrap();

    // Polling without creator credential must be rejected (403) without leaking state.
    let unauth_qr_poll = client
        .get(format!("{http_base}/api/v1/auth/qr/{}", qr_created.qr_id))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_qr_poll.status(), reqwest::StatusCode::FORBIDDEN);

    let qr_pending: QrSessionStatusResponse = client
        .get(format!("{http_base}/api/v1/auth/qr/{}", qr_created.qr_id))
        .header(QR_POLL_TOKEN_HEADER, &qr_poll_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(qr_pending.status, QrSessionState::Pending);
    assert!(qr_pending.auth.is_none());

    let qr_confirmed: QrSessionConfirmResponse = client
        .post(format!(
            "{http_base}/api/v1/auth/qr/{}/confirm",
            qr_created.qr_id
        ))
        .bearer_auth(&login_a.access_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(qr_confirmed.status, QrSessionState::Confirmed);

    // Even after confirmation, polling without the creator token must still fail and NOT consume JWT.
    let hijack_poll = client
        .get(format!("{http_base}/api/v1/auth/qr/{}", qr_created.qr_id))
        .header(QR_POLL_TOKEN_HEADER, "wrong-creator-token")
        .send()
        .await
        .unwrap();
    assert_eq!(hijack_poll.status(), reqwest::StatusCode::FORBIDDEN);

    let qr_claimed: QrSessionStatusResponse = client
        .get(format!("{http_base}/api/v1/auth/qr/{}", qr_created.qr_id))
        .header(QR_POLL_TOKEN_HEADER, &qr_poll_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(qr_claimed.status, QrSessionState::Confirmed);
    let qr_auth = qr_claimed.auth.expect("first poll should receive JWT");
    assert_eq!(qr_auth.user.user_id, reg_a.user.user_id);

    // Second poll should NOT re-issue JWT
    let qr_second: QrSessionStatusResponse = client
        .get(format!("{http_base}/api/v1/auth/qr/{}", qr_created.qr_id))
        .header(QR_POLL_TOKEN_HEADER, &qr_poll_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(qr_second.auth.is_none());

    // 3. Connect two devices under Alice via WebSocket signaling
    let (mut ws1, _) = connect_async(format!(
        "{ws_base}/ws/v1/signal?token={}",
        login_a.access_token
    ))
    .await
    .expect("ws1 connect");
    let snap1 = recv_signal(&mut ws1).await;
    assert!(matches!(snap1, SignalingMessage::Snapshot { devices } if devices.is_empty()));

    let dev1_reg = SignalingMessage::RegisterDevice {
        device: sample_device("dev-mac-1", "MacBook Pro", Some("AA:BB:CC:DD:EE:01")),
    };
    ws1.send(Message::Text(serde_json::to_string(&dev1_reg).unwrap().into()))
        .await
        .unwrap();

    // Receive update + snapshot for ws1
    let _ = recv_signal(&mut ws1).await;
    let _ = recv_signal(&mut ws1).await;

    let (mut ws2, _) = connect_async(format!("{ws_base}/ws/v1/signal?token={}", qr_auth.access_token))
        .await
        .expect("ws2 connect");

    // ws2 immediately receives snapshot containing dev-mac-1 online
    match recv_signal(&mut ws2).await {
        SignalingMessage::Snapshot { devices } => {
            assert_eq!(devices.len(), 1);
            assert_eq!(devices[0].device_id, "dev-mac-1");
            assert_eq!(devices[0].status, DeviceStatus::Online);
        }
        other => panic!("expected Snapshot, got {other:?}"),
    }

    // ws2 registers dev-win-2 -> ws1 must receive DeviceStateUpdated(Online)
    let dev2_reg = SignalingMessage::RegisterDevice {
        device: sample_device("dev-win-2", "主力工作站", Some("AA:BB:CC:DD:EE:02")),
    };
    ws2.send(Message::Text(serde_json::to_string(&dev2_reg).unwrap().into()))
        .await
        .unwrap();

    match recv_signal(&mut ws1).await {
        SignalingMessage::DeviceStateUpdated { device } => {
            assert_eq!(device.device_id, "dev-win-2");
            assert_eq!(device.status, DeviceStatus::Online);
        }
        other => panic!("expected DeviceStateUpdated on ws1, got {other:?}"),
    }
    // Drain ws2's own update + snapshot
    let _ = recv_signal(&mut ws2).await;
    let _ = recv_signal(&mut ws2).await;

    // 4. REST GET /api/v1/devices lists both online devices
    let devices: Vec<DeviceInfo> = client
        .get(format!("{http_base}/api/v1/devices"))
        .bearer_auth(&login_a.access_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(devices.len(), 2);
    assert!(devices.iter().all(|d| d.status == DeviceStatus::Online));

    // 5. Cross-account SessionGrant must be rejected (404)
    let cross_res = client
        .post(format!("{http_base}/api/v1/sessions"))
        .bearer_auth(&reg_b.access_token)
        .json(&SessionRequest {
            target_device_id: "dev-win-2".to_string(),
            quality: QualityPreset::Original,
            view_only: false,
            virtual_display: true,
            client_width: 2560,
            client_height: 1440,
            client_fps: 120,
            client_cert_pem: None,
            client_unique_id: None,
            client_name: None,
            controller_spki_sha256: None,
            requested_permissions: None,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(cross_res.status(), reqwest::StatusCode::NOT_FOUND);

    // Same-account SessionGrant succeeds with valid X.509 cert, auto-binds SPKI, pushes SilentPairCertificate, and is one-time consumable
    let phase1_cert_pem = make_test_x509_cert_pem(1);
    let expected_phase1_spki =
        linkpulse_server::auth::extract_cert_spki_sha256_if_valid_x509(&phase1_cert_pem)
            .expect("phase1 test X.509 cert must have valid SPKI");
    let grant: SessionGrant = client
        .post(format!("{http_base}/api/v1/sessions"))
        .bearer_auth(&login_a.access_token)
        .json(&SessionRequest {
            target_device_id: "dev-win-2".to_string(),
            quality: QualityPreset::Original,
            view_only: false,
            virtual_display: true,
            client_width: 3840,
            client_height: 2160,
            client_fps: 120,
            client_cert_pem: Some(phase1_cert_pem),
            client_unique_id: Some("0123456789abcdef".to_string()),
            client_name: Some("MacBook Pro".to_string()),
            controller_spki_sha256: None,
            requested_permissions: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(grant.target_device_id, "dev-win-2");
    assert_eq!(
        grant.controller_spki_sha256.as_deref(),
        Some(expected_phase1_spki.as_str())
    );
    assert!(!grant.candidates.is_empty());

    match recv_signal(&mut ws2).await {
        SignalingMessage::SilentPairCertificate { session_id, .. } => {
            assert_eq!(session_id, grant.session_id);
        }
        other => panic!("expected SilentPairCertificate on ws2, got {other:?}"),
    }

    let consumed: ConsumeSessionResponse = client
        .post(format!(
            "{http_base}/api/v1/sessions/{}/consume",
            grant.session_id
        ))
        .bearer_auth(&login_a.access_token)
        .json(&ConsumeSessionRequest {
            token: grant.token.clone(),
            controller_spki_sha256: Some(expected_phase1_spki.clone()),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(consumed.valid);
    assert_eq!(consumed.expires_at, Some(grant.expires_at));

    // Reusing the one-time SessionGrant must fail with 401
    let replay = client
        .post(format!(
            "{http_base}/api/v1/sessions/{}/consume",
            grant.session_id
        ))
        .bearer_auth(&login_a.access_token)
        .json(&ConsumeSessionRequest {
            token: grant.token,
            controller_spki_sha256: Some(expected_phase1_spki),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(replay.status(), reqwest::StatusCode::UNAUTHORIZED);

    // 6. Disconnect ws2 -> ws1 receives real-time offline broadcast
    ws2.close(None).await.unwrap();
    drop(ws2);

    let first_off = recv_signal(&mut ws1).await;
    let second_off = recv_signal(&mut ws1).await;
    assert!(
        matches!(&first_off, SignalingMessage::DeviceOffline { device_id, .. } if device_id == "dev-win-2")
            || matches!(&second_off, SignalingMessage::DeviceOffline { device_id, .. } if device_id == "dev-win-2")
    );
    assert!(
        matches!(&first_off, SignalingMessage::DeviceStateUpdated { device } if device.device_id == "dev-win-2" && device.status == DeviceStatus::Offline)
            || matches!(&second_off, SignalingMessage::DeviceStateUpdated { device } if device.device_id == "dev-win-2" && device.status == DeviceStatus::Offline)
    );

    // 7. Request WOL for offline dev-win-2 -> ws1 (online peer) receives WakeOnLanRequested
    let wol_resp: WakeDeviceResponse = client
        .post(format!("{http_base}/api/v1/devices/dev-win-2/wake"))
        .bearer_auth(&login_a.access_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(wol_resp.relayed_agents, 1);
    assert_eq!(wol_resp.mac_address.as_deref(), Some("AA:BB:CC:DD:EE:02"));

    match recv_signal(&mut ws1).await {
        SignalingMessage::WakeOnLanRequested {
            target_device_id,
            mac_address,
        } => {
            assert_eq!(target_device_id, "dev-win-2");
            assert_eq!(mac_address.as_deref(), Some("AA:BB:CC:DD:EE:02"));
        }
        other => panic!("expected WakeOnLanRequested on ws1, got {other:?}"),
    }
}

#[tokio::test]
async fn ws_device_ownership_first_frame_auth_cors_and_login_rate_limit() {
    let (http_base, ws_base) = spawn_test_server().await;
    let client = reqwest::Client::new();

    // 1. CORS must reject arbitrary third-party web origins and allow desktop/localhost origins.
    let evil_cors = client
        .get(format!("{http_base}/health"))
        .header("Origin", "https://evil.example.com")
        .send()
        .await
        .unwrap();
    assert!(
        evil_cors
            .headers()
            .get("access-control-allow-origin")
            .is_none(),
        "arbitrary origin must not be echoed by CORS"
    );

    let tauri_cors = client
        .get(format!("{http_base}/health"))
        .header("Origin", "tauri://localhost")
        .send()
        .await
        .unwrap();
    assert_eq!(
        tauri_cors
            .headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some("tauri://localhost")
    );

    // 2. Register user and verify WS Authorization header auth + first-frame auth + device ownership.
    let reg: AuthResponse = client
        .post(format!("{http_base}/api/v1/auth/register"))
        .json(&RegisterRequest {
            account: "sec-user@example.com".to_string(),
            password: "password123".to_string(),
            display_name: Some("SecUser".to_string()),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    // Connect ws1 with Authorization header (no ?token= query param).
    let mut req1 = format!("{ws_base}/ws/v1/signal")
        .into_client_request()
        .unwrap();
    req1.headers_mut().insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {}", reg.access_token)).unwrap(),
    );
    let (mut ws1, _) = connect_async(req1).await.expect("ws1 header auth connect");
    let _ = recv_signal(&mut ws1).await; // initial Snapshot

    ws1.send(Message::Text(
        serde_json::to_string(&SignalingMessage::RegisterDevice {
            device: sample_device("dev-owner-1", "Owner 1", Some("AA:BB:CC:DD:EE:11")),
        })
        .unwrap()
        .into(),
    ))
    .await
    .unwrap();
    let _ = recv_signal(&mut ws1).await;
    let _ = recv_signal(&mut ws1).await;

    // Connect ws2 using first-frame JSON auth (no ?token= query param and no Authorization header).
    let (mut ws2, _) = connect_async(format!("{ws_base}/ws/v1/signal"))
        .await
        .expect("ws2 first-frame auth connect");
    ws2.send(Message::Text(
        serde_json::json!({ "type": "auth", "token": reg.access_token })
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let snap2 = recv_signal(&mut ws2).await;
    assert!(matches!(snap2, SignalingMessage::Snapshot { devices } if devices.len() == 1));

    // ws2 registers as dev-owner-2.
    ws2.send(Message::Text(
        serde_json::to_string(&SignalingMessage::RegisterDevice {
            device: sample_device("dev-owner-2", "Owner 2", Some("AA:BB:CC:DD:EE:22")),
        })
        .unwrap()
        .into(),
    ))
    .await
    .unwrap();
    let _ = recv_signal(&mut ws2).await;
    let _ = recv_signal(&mut ws2).await;

    // ws2 tries to spoof UpdateHostState & Heartbeat targeting dev-owner-1 -> MUST be rejected!
    ws2.send(Message::Text(
        serde_json::to_string(&SignalingMessage::UpdateHostState {
            device_id: "dev-owner-1".to_string(),
            allow_remote: false,
            candidates: vec![],
            mac_address: None,
            probe_port: None,
        })
        .unwrap()
        .into(),
    ))
    .await
    .unwrap();
    match recv_signal(&mut ws2).await {
        SignalingMessage::Error { message } => {
            assert!(message.contains("device_id"));
        }
        other => panic!("expected SignalingMessage::Error for spoofed UpdateHostState, got {other:?}"),
    }

    ws2.send(Message::Text(
        serde_json::to_string(&SignalingMessage::Heartbeat {
            device_id: "dev-owner-1".to_string(),
            timestamp: chrono::Utc::now(),
        })
        .unwrap()
        .into(),
    ))
    .await
    .unwrap();
    match recv_signal(&mut ws2).await {
        SignalingMessage::Error { message } => {
            assert!(message.contains("device_id"));
        }
        other => panic!("expected SignalingMessage::Error for spoofed Heartbeat, got {other:?}"),
    }

    // Confirm dev-owner-1 still has allow_remote=true.
    let devices: Vec<DeviceInfo> = client
        .get(format!("{http_base}/api/v1/devices"))
        .bearer_auth(&reg.access_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let dev1 = devices
        .iter()
        .find(|d| d.device_id == "dev-owner-1")
        .expect("dev-owner-1 present");
    assert!(dev1.allow_remote);

    // 3. Login endpoint enforces in-memory rate limiting (429 after exceeding per-account limit).
    let mut saw_429 = false;
    for _ in 0..12 {
        let resp = client
            .post(format!("{http_base}/api/v1/auth/login"))
            .json(&LoginRequest {
                account: "bruteforce-target@example.com".to_string(),
                password: "wrongpassword".to_string(),
            })
            .send()
            .await
            .unwrap();
        if resp.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
            saw_429 = true;
            break;
        }
    }
    assert!(saw_429, "login endpoint must trigger 429 Too Many Requests under brute force");
}

async fn assert_no_signal<S>(ws: &mut S, wait: Duration)
where
    S: StreamExt<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
{
    let result = tokio::time::timeout(wait, async {
        while let Some(Ok(frame)) = ws.next().await {
            if let Message::Text(text) = frame {
                if let Ok(msg) = serde_json::from_str::<SignalingMessage>(&text) {
                    return Some(msg);
                }
            }
        }
        None
    })
    .await;

    if let Ok(Some(unexpected)) = result {
        panic!("expected no signaling message, but received {unexpected:?}");
    }
}

async fn connect_ws_bearer(
    ws_base: &str,
    access_token: &str,
) -> tokio_tungstenite::WebSocketStream<
    tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
> {
    let mut req = format!("{ws_base}/ws/v1/signal")
        .into_client_request()
        .unwrap();
    req.headers_mut().insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {access_token}")).unwrap(),
    );
    let (mut ws, _) = connect_async(req).await.expect("ws bearer connect");
    let snap = recv_signal(&mut ws).await;
    assert!(matches!(snap, SignalingMessage::Snapshot { .. }));
    ws
}

async fn register_ws_device(
    ws: &mut tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
    device_id: &str,
    name: &str,
    mac: Option<&str>,
) {
    ws.send(Message::Text(
        serde_json::to_string(&SignalingMessage::RegisterDevice {
            device: sample_device(device_id, name, mac),
        })
        .unwrap()
        .into(),
    ))
    .await
    .unwrap();
    // Drain self DeviceStateUpdated + refreshed Snapshot.
    let _ = recv_signal(ws).await;
    let _ = recv_signal(ws).await;
}

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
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

fn base64_encode_test(input: &[u8]) -> String {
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

fn make_test_x509_cert_pem(seed: u8) -> String {
    let spki_alg = der_tlv(
        0x30,
        &[
            0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00,
        ],
    );
    let mut key_bits = vec![0x00u8];
    key_bits.extend((0u8..140u8).map(|i| i.wrapping_mul(17).wrapping_add(seed)));
    let spki_bits = der_tlv(0x03, &key_bits);
    let mut spki_inner = Vec::new();
    spki_inner.extend_from_slice(&spki_alg);
    spki_inner.extend_from_slice(&spki_bits);
    let spki_der = der_tlv(0x30, &spki_inner);

    let v3_int = der_tlv(0x02, &[0x02]);
    let mut tbs_body = Vec::new();
    tbs_body.extend_from_slice(&der_tlv(0xA0, &v3_int));
    tbs_body.extend_from_slice(&der_tlv(0x02, &[0x01, seed.max(1)]));
    let sig_alg = der_tlv(
        0x30,
        &[
            0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00,
        ],
    );
    tbs_body.extend_from_slice(&sig_alg);
    let cn_name = der_tlv(
        0x30,
        &der_tlv(
            0x31,
            &der_tlv(
                0x30,
                &[0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x03, b'T', b'S', b'T'],
            ),
        ),
    );
    tbs_body.extend_from_slice(&cn_name);
    let validity = der_tlv(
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

    let tbs_seq = der_tlv(0x30, &tbs_body);
    let sig_bits = der_tlv(0x03, &[0x00, 0xAA, 0xBB, 0xCC, seed]);
    let mut cert_body = Vec::new();
    cert_body.extend_from_slice(&tbs_seq);
    cert_body.extend_from_slice(&sig_alg);
    cert_body.extend_from_slice(&sig_bits);
    let cert_der = der_tlv(0x30, &cert_body);

    let b64 = base64_encode_test(&cert_der);
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).unwrap());
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    pem
}

#[tokio::test]
async fn session_grant_spki_binding_least_privilege_replay_and_revoke() {
    let (http_base, ws_base) = spawn_test_server().await;
    let client = reqwest::Client::new();

    let alice: AuthResponse = client
        .post(format!("{http_base}/api/v1/auth/register"))
        .json(&RegisterRequest {
            account: "alice-p0@example.com".to_string(),
            password: "password123".to_string(),
            display_name: Some("Alice P0".to_string()),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let bob: AuthResponse = client
        .post(format!("{http_base}/api/v1/auth/register"))
        .json(&RegisterRequest {
            account: "bob-p0@example.com".to_string(),
            password: "password456".to_string(),
            display_name: Some("Bob P0".to_string()),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let mut ws_host = connect_ws_bearer(&ws_base, &alice.access_token).await;
    register_ws_device(&mut ws_host, "dev-host-p0", "Host P0", Some("AA:BB:CC:DD:00:01")).await;

    let spki_a = "spki-1111111111111111111111111111111111111111111111111111111111111111";
    let spki_evil = "spki-9999999999999999999999999999999999999999999999999999999999999999";

    // 1. Blank SPKI rejected on POST /api/v1/sessions.
    let blank_spki_resp = client
        .post(format!("{http_base}/api/v1/sessions"))
        .bearer_auth(&alice.access_token)
        .json(&SessionRequest {
            target_device_id: "dev-host-p0".to_string(),
            quality: QualityPreset::Balanced,
            view_only: false,
            virtual_display: false,
            client_width: 1920,
            client_height: 1080,
            client_fps: 60,
            client_cert_pem: None,
            client_unique_id: None,
            client_name: None,
            controller_spki_sha256: Some("   ".to_string()),
            requested_permissions: None,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(blank_spki_resp.status(), reqwest::StatusCode::BAD_REQUEST);

    // 2. Real X.509 cert paired with mismatched controller_spki_sha256 rejected BEFORE SilentPairCertificate.
    let mismatch_cert_resp = client
        .post(format!("{http_base}/api/v1/sessions"))
        .bearer_auth(&alice.access_token)
        .json(&SessionRequest {
            target_device_id: "dev-host-p0".to_string(),
            quality: QualityPreset::Balanced,
            view_only: false,
            virtual_display: false,
            client_width: 1920,
            client_height: 1080,
            client_fps: 60,
            client_cert_pem: Some(make_test_x509_cert_pem(42)),
            client_unique_id: Some("uid-42".to_string()),
            client_name: Some("Mismatch Ctrl".to_string()),
            controller_spki_sha256: Some(spki_evil.to_string()),
            requested_permissions: None,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(mismatch_cert_resp.status(), reqwest::StatusCode::FORBIDDEN);
    assert_no_signal(&mut ws_host, Duration::from_millis(200)).await;

    // 3. Default least-privilege scopes: no requested_permissions -> control_only (tools all false) or view_only.
    let ctrl_grant: SessionGrant = client
        .post(format!("{http_base}/api/v1/sessions"))
        .bearer_auth(&alice.access_token)
        .json(&SessionRequest {
            target_device_id: "dev-host-p0".to_string(),
            quality: QualityPreset::Original,
            view_only: false,
            virtual_display: true,
            client_width: 2560,
            client_height: 1440,
            client_fps: 120,
            client_cert_pem: None,
            client_unique_id: Some("uid-ctrl-a".to_string()),
            client_name: Some("MacBook".to_string()),
            controller_spki_sha256: Some(spki_a.to_string()),
            requested_permissions: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ctrl_grant.controller_spki_sha256.as_deref(), Some(spki_a));
    assert_eq!(ctrl_grant.allowed_permissions, SessionPermission::control_only());
    assert!(!ctrl_grant.allowed_permissions.tools.has_any());
    assert!(!ctrl_grant.revoked);

    // Legacy view_only=true with requested_permissions=None still resolves to SessionPermission::view_only().
    let vo_grant: SessionGrant = client
        .post(format!("{http_base}/api/v1/sessions"))
        .bearer_auth(&alice.access_token)
        .json(&SessionRequest {
            target_device_id: "dev-host-p0".to_string(),
            quality: QualityPreset::Smooth,
            view_only: true,
            virtual_display: false,
            client_width: 1920,
            client_height: 1080,
            client_fps: 60,
            client_cert_pem: None,
            client_unique_id: None,
            client_name: None,
            controller_spki_sha256: Some(spki_a.to_string()),
            requested_permissions: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(vo_grant.allowed_permissions, SessionPermission::view_only());
    assert!(!vo_grant.allowed_permissions.input);
    assert!(!vo_grant.allowed_permissions.tools.has_any());

    // N01: view_only=true with explicit requested_permissions enforces input=false WITHOUT clobbering requested tools.
    let vo_with_tools_grant: SessionGrant = client
        .post(format!("{http_base}/api/v1/sessions"))
        .bearer_auth(&alice.access_token)
        .json(&SessionRequest {
            target_device_id: "dev-host-p0".to_string(),
            quality: QualityPreset::Smooth,
            view_only: true,
            virtual_display: false,
            client_width: 1920,
            client_height: 1080,
            client_fps: 60,
            client_cert_pem: None,
            client_unique_id: None,
            client_name: None,
            controller_spki_sha256: Some(spki_a.to_string()),
            requested_permissions: Some(SessionPermission {
                view: true,
                input: true,
                tools: ToolPermission::all_enabled(),
            }),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(vo_with_tools_grant.allowed_permissions.view);
    assert!(!vo_with_tools_grant.allowed_permissions.input);
    assert_eq!(
        vo_with_tools_grant.allowed_permissions.tools,
        ToolPermission::all_enabled()
    );

    // Explicit tool scope persists and is returned verbatim on consume.
    let explicit_perm = SessionPermission {
        view: true,
        input: true,
        tools: ToolPermission {
            terminal: true,
            clipboard_read: true,
            ..ToolPermission::none()
        },
    };
    let tool_grant: SessionGrant = client
        .post(format!("{http_base}/api/v1/sessions"))
        .bearer_auth(&alice.access_token)
        .json(&SessionRequest {
            target_device_id: "dev-host-p0".to_string(),
            quality: QualityPreset::Balanced,
            view_only: false,
            virtual_display: false,
            client_width: 1920,
            client_height: 1080,
            client_fps: 60,
            client_cert_pem: None,
            client_unique_id: None,
            client_name: None,
            controller_spki_sha256: Some(spki_a.to_string()),
            requested_permissions: Some(explicit_perm),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(tool_grant.allowed_permissions, explicit_perm);

    // 4. Consume SPKI-bound grant: missing SPKI, blank SPKI, mismatched SPKI, and cross-account MUST all fail.
    let missing_spki = client
        .post(format!(
            "{http_base}/api/v1/sessions/{}/consume",
            tool_grant.session_id
        ))
        .bearer_auth(&alice.access_token)
        .json(&ConsumeSessionRequest {
            token: tool_grant.token.clone(),
            controller_spki_sha256: None,
        })
        .send()
        .await
        .unwrap();
    assert!(
        missing_spki.status() == reqwest::StatusCode::FORBIDDEN
            || missing_spki.status() == reqwest::StatusCode::UNAUTHORIZED,
        "missing SPKI must be rejected with 401/403, got {}",
        missing_spki.status()
    );

    let blank_consume_spki = client
        .post(format!(
            "{http_base}/api/v1/sessions/{}/consume",
            tool_grant.session_id
        ))
        .bearer_auth(&alice.access_token)
        .json(&ConsumeSessionRequest {
            token: tool_grant.token.clone(),
            controller_spki_sha256: Some("  ".to_string()),
        })
        .send()
        .await
        .unwrap();
    assert!(
        blank_consume_spki.status() == reqwest::StatusCode::FORBIDDEN
            || blank_consume_spki.status() == reqwest::StatusCode::UNAUTHORIZED
    );

    let wrong_spki = client
        .post(format!(
            "{http_base}/api/v1/sessions/{}/consume",
            tool_grant.session_id
        ))
        .bearer_auth(&alice.access_token)
        .json(&ConsumeSessionRequest {
            token: tool_grant.token.clone(),
            controller_spki_sha256: Some(spki_evil.to_string()),
        })
        .send()
        .await
        .unwrap();
    assert!(
        wrong_spki.status() == reqwest::StatusCode::FORBIDDEN
            || wrong_spki.status() == reqwest::StatusCode::UNAUTHORIZED,
        "mismatched SPKI must be rejected with 401/403, got {}",
        wrong_spki.status()
    );

    let cross_acct_consume = client
        .post(format!(
            "{http_base}/api/v1/sessions/{}/consume",
            tool_grant.session_id
        ))
        .bearer_auth(&bob.access_token)
        .json(&ConsumeSessionRequest {
            token: tool_grant.token.clone(),
            controller_spki_sha256: Some(spki_a.to_string()),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(cross_acct_consume.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Matching SPKI succeeds and returns authoritative bound SPKI + allowed_permissions.
    let consumed: ConsumeSessionResponse = client
        .post(format!(
            "{http_base}/api/v1/sessions/{}/consume",
            tool_grant.session_id
        ))
        .bearer_auth(&alice.access_token)
        .json(&ConsumeSessionRequest {
            token: tool_grant.token.clone(),
            controller_spki_sha256: Some(spki_a.to_string()),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(consumed.valid);
    assert_eq!(consumed.session_id, tool_grant.session_id);
    assert_eq!(consumed.target_device_id, "dev-host-p0");
    assert_eq!(consumed.controller_spki_sha256.as_deref(), Some(spki_a));
    assert_eq!(consumed.allowed_permissions, explicit_perm);
    assert_eq!(consumed.expires_at, Some(tool_grant.expires_at));

    // Immediate replay MUST fail (401).
    let replay = client
        .post(format!(
            "{http_base}/api/v1/sessions/{}/consume",
            tool_grant.session_id
        ))
        .bearer_auth(&alice.access_token)
        .json(&ConsumeSessionRequest {
            token: tool_grant.token.clone(),
            controller_spki_sha256: Some(spki_a.to_string()),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(replay.status(), reqwest::StatusCode::UNAUTHORIZED);

    // 5. Concurrent atomic consume anti-replay: exactly 1 of 8 parallel consumers may win.
    let race_grant: SessionGrant = client
        .post(format!("{http_base}/api/v1/sessions"))
        .bearer_auth(&alice.access_token)
        .json(&SessionRequest {
            target_device_id: "dev-host-p0".to_string(),
            quality: QualityPreset::Balanced,
            view_only: false,
            virtual_display: false,
            client_width: 1920,
            client_height: 1080,
            client_fps: 60,
            client_cert_pem: None,
            client_unique_id: None,
            client_name: None,
            controller_spki_sha256: Some(spki_a.to_string()),
            requested_permissions: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let futs = (0..8).map(|_| {
        let c = client.clone();
        let url = format!("{http_base}/api/v1/sessions/{}/consume", race_grant.session_id);
        let jwt = alice.access_token.clone();
        let tok = race_grant.token.clone();
        async move {
            c.post(url)
                .bearer_auth(jwt)
                .json(&ConsumeSessionRequest {
                    token: tok,
                    controller_spki_sha256: Some(spki_a.to_string()),
                })
                .send()
                .await
                .unwrap()
                .status()
        }
    });
    let statuses = join_all(futs).await;
    let ok_count = statuses
        .iter()
        .filter(|&&s| s == reqwest::StatusCode::OK)
        .count();
    let reject_count = statuses
        .iter()
        .filter(|&&s| s == reqwest::StatusCode::UNAUTHORIZED)
        .count();
    assert_eq!(ok_count, 1, "exactly one concurrent consume must succeed");
    assert_eq!(reject_count, 7, "all concurrent replays must be rejected");

    // 6. Grant revoke endpoint: cross-account cannot revoke, owner revoke blocks consume with 403.
    let cross_revoke = client
        .post(format!(
            "{http_base}/api/v1/sessions/{}/revoke",
            ctrl_grant.session_id
        ))
        .bearer_auth(&bob.access_token)
        .send()
        .await
        .unwrap();
    assert_eq!(cross_revoke.status(), reqwest::StatusCode::NOT_FOUND);

    let owner_revoke = client
        .post(format!(
            "{http_base}/api/v1/sessions/{}/revoke",
            ctrl_grant.session_id
        ))
        .bearer_auth(&alice.access_token)
        .send()
        .await
        .unwrap();
    assert_eq!(owner_revoke.status(), reqwest::StatusCode::OK);
    let revoke_body: serde_json::Value = owner_revoke.json().await.unwrap();
    assert_eq!(revoke_body["revoked"], serde_json::json!(true));
    assert_eq!(
        revoke_body["session_id"],
        serde_json::json!(ctrl_grant.session_id.to_string())
    );

    // Host immediately receives SessionGrantRevoked over WS (C13).
    match recv_signal(&mut ws_host).await {
        SignalingMessage::SessionGrantRevoked {
            session_id,
            target_device_id,
            assist_id,
            ..
        } => {
            assert_eq!(session_id, ctrl_grant.session_id);
            assert_eq!(target_device_id, "dev-host-p0");
            assert_eq!(assist_id, None);
        }
        other => panic!("expected SessionGrantRevoked on ws_host, got {other:?}"),
    }

    // Consuming a revoked grant with valid token + matching SPKI MUST fail with 403 Forbidden.
    let revoked_consume = client
        .post(format!(
            "{http_base}/api/v1/sessions/{}/consume",
            ctrl_grant.session_id
        ))
        .bearer_auth(&alice.access_token)
        .json(&ConsumeSessionRequest {
            token: ctrl_grant.token.clone(),
            controller_spki_sha256: Some(spki_a.to_string()),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(revoked_consume.status(), reqwest::StatusCode::FORBIDDEN);

    // 7. Turning off allow_remote after grant issuance must block consumption (403 Forbidden).
    ws_host
        .send(Message::Text(
            serde_json::to_string(&SignalingMessage::UpdateHostState {
                device_id: "dev-host-p0".to_string(),
                allow_remote: false,
                candidates: vec![],
                mac_address: None,
                probe_port: None,
            })
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
    let _ = recv_signal(&mut ws_host).await;

    let disabled_consume = client
        .post(format!(
            "{http_base}/api/v1/sessions/{}/consume",
            vo_grant.session_id
        ))
        .bearer_auth(&alice.access_token)
        .json(&ConsumeSessionRequest {
            token: vo_grant.token.clone(),
            controller_spki_sha256: Some(spki_a.to_string()),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(disabled_consume.status(), reqwest::StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn account_trust_assertion_issue_and_verify_flow() {
    let (http_base, _ws_base) = spawn_test_server().await;
    let client = reqwest::Client::new();

    let alice: AuthResponse = client
        .post(format!("{http_base}/api/v1/auth/register"))
        .json(&RegisterRequest {
            account: "alice-assert@example.com".to_string(),
            password: "password123".to_string(),
            display_name: Some("Alice Assert".to_string()),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let bob: AuthResponse = client
        .post(format!("{http_base}/api/v1/auth/register"))
        .json(&RegisterRequest {
            account: "bob-assert@example.com".to_string(),
            password: "password456".to_string(),
            display_name: Some("Bob Assert".to_string()),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let spki_a = "spki-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let spki_b = "spki-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    // Unauthenticated request -> 401.
    let unauth = client
        .post(format!("{http_base}/api/v1/auth/trust-assertion"))
        .json(&serde_json::json!({
            "client_device_id": "mac-alice-1",
            "client_spki_sha256": spki_a,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Missing/blank SPKI -> 400.
    let bad_req = client
        .post(format!("{http_base}/api/v1/auth/trust-assertion"))
        .bearer_auth(&alice.access_token)
        .json(&serde_json::json!({
            "client_device_id": "mac-alice-1",
            "client_spki_sha256": "   ",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_req.status(), reqwest::StatusCode::BAD_REQUEST);

    // Authenticated issuance returns valid signed AccountTrustAssertion.
    let assertion: AccountTrustAssertion = client
        .post(format!("{http_base}/api/v1/auth/trust-assertion"))
        .bearer_auth(&alice.access_token)
        .json(&serde_json::json!({
            "client_device_id": "mac-alice-1",
            "client_spki_sha256": spki_a,
            "target_device_id": "win-alice-2",
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(assertion.account_id, alice.user.user_id);
    assert_eq!(assertion.account_hash.len(), 16);
    assert_eq!(assertion.client_device_id, "mac-alice-1");
    assert_eq!(assertion.client_spki_sha256, spki_a);
    assert_eq!(assertion.target_device_id.as_deref(), Some("win-alice-2"));
    assert!(assertion.expires_at > assertion.issued_at);
    assert!(!assertion.signature.is_empty());

    // Verification succeeds for authentic assertion with matching SPKI.
    let verify_ok = client
        .post(format!("{http_base}/api/v1/auth/trust-assertion/verify"))
        .bearer_auth(&alice.access_token)
        .json(&serde_json::json!({
            "assertion": assertion,
            "expected_client_spki_sha256": spki_a,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(verify_ok.status(), reqwest::StatusCode::OK);
    let verified: serde_json::Value = verify_ok.json().await.unwrap();
    assert_eq!(verified["valid"], serde_json::json!(true));
    assert_eq!(verified["account_id"], serde_json::json!(alice.user.user_id));

    // Verification rejects mismatched expected SPKI (403).
    let verify_wrong_spki = client
        .post(format!("{http_base}/api/v1/auth/trust-assertion/verify"))
        .bearer_auth(&alice.access_token)
        .json(&serde_json::json!({
            "assertion": assertion,
            "expected_client_spki_sha256": spki_b,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(verify_wrong_spki.status(), reqwest::StatusCode::FORBIDDEN);

    // Verification rejects mismatched expected target_device_id (403).
    let verify_wrong_target = client
        .post(format!("{http_base}/api/v1/auth/trust-assertion/verify"))
        .bearer_auth(&alice.access_token)
        .json(&serde_json::json!({
            "assertion": assertion,
            "expected_client_spki_sha256": spki_a,
            "expected_target_device_id": "win-alice-other",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(verify_wrong_target.status(), reqwest::StatusCode::FORBIDDEN);

    // Tampered account_id -> 401.
    let mut tampered_acct = assertion.clone();
    tampered_acct.account_id = bob.user.user_id.clone();
    let res_acct = client
        .post(format!("{http_base}/api/v1/auth/trust-assertion/verify"))
        .bearer_auth(&bob.access_token)
        .json(&serde_json::json!({
            "assertion": tampered_acct,
            "expected_client_spki_sha256": spki_a,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(res_acct.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Tampered SPKI -> 401.
    let mut tampered_spki = assertion.clone();
    tampered_spki.client_spki_sha256 = spki_b.to_string();
    let res_spki = client
        .post(format!("{http_base}/api/v1/auth/trust-assertion/verify"))
        .bearer_auth(&alice.access_token)
        .json(&serde_json::json!({
            "assertion": tampered_spki,
            "expected_client_spki_sha256": spki_b,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(res_spki.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Tampered expires_at -> 401.
    let mut tampered_exp = assertion.clone();
    tampered_exp.expires_at += chrono::Duration::hours(1);
    let res_exp = client
        .post(format!("{http_base}/api/v1/auth/trust-assertion/verify"))
        .bearer_auth(&alice.access_token)
        .json(&serde_json::json!({
            "assertion": tampered_exp,
            "expected_client_spki_sha256": spki_a,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(res_exp.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Tampered signature -> 401.
    let mut tampered_sig = assertion.clone();
    tampered_sig.signature = "hmac-sha256:0000000000000000000000000000000000000000000000000000000000000000".to_string();
    let res_sig = client
        .post(format!("{http_base}/api/v1/auth/trust-assertion/verify"))
        .bearer_auth(&alice.access_token)
        .json(&serde_json::json!({
            "assertion": tampered_sig,
            "expected_client_spki_sha256": spki_a,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(res_sig.status(), reqwest::StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn verify_trust_assertion_requires_non_empty_expected_client_spki_sha256() {
    let (http_base, _ws_base) = spawn_test_server().await;
    let client = reqwest::Client::new();

    let alice: AuthResponse = client
        .post(format!("{http_base}/api/v1/auth/register"))
        .json(&RegisterRequest {
            account: "alice-i01@example.com".to_string(),
            password: "password123".to_string(),
            display_name: Some("Alice I01".to_string()),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let spki_a = "spki-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let spki_b = "spki-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    let assertion: AccountTrustAssertion = client
        .post(format!("{http_base}/api/v1/auth/trust-assertion"))
        .bearer_auth(&alice.access_token)
        .json(&serde_json::json!({
            "client_device_id": "mac-i01-1",
            "client_spki_sha256": spki_a,
            "target_device_id": "win-i01-host",
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    // 1. Omitted expected_client_spki_sha256 -> 400 Bad Request (must NEVER skip SPKI check).
    let omitted = client
        .post(format!("{http_base}/api/v1/auth/trust-assertion/verify"))
        .bearer_auth(&alice.access_token)
        .json(&serde_json::json!({
            "assertion": assertion,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        omitted.status(),
        reqwest::StatusCode::BAD_REQUEST,
        "omitted expected_client_spki_sha256 must fail with 400 Bad Request"
    );

    // 2. Explicit null value -> 400 Bad Request.
    let null_spki = client
        .post(format!("{http_base}/api/v1/auth/trust-assertion/verify"))
        .bearer_auth(&alice.access_token)
        .json(&serde_json::json!({
            "assertion": assertion,
            "expected_client_spki_sha256": null,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        null_spki.status(),
        reqwest::StatusCode::BAD_REQUEST,
        "null expected_client_spki_sha256 must fail with 400 Bad Request"
    );

    // 3. Empty string & whitespace-only string -> 400 Bad Request.
    for empty_val in ["", "   "] {
        let resp = client
            .post(format!("{http_base}/api/v1/auth/trust-assertion/verify"))
            .bearer_auth(&alice.access_token)
            .json(&serde_json::json!({
                "assertion": assertion,
                "expected_client_spki_sha256": empty_val,
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::BAD_REQUEST,
            "empty/whitespace expected_client_spki_sha256 ({empty_val:?}) must fail with 400"
        );
    }

    // 4. Malformed SPKI -> 400 Bad Request.
    for malformed in ["spki-", "bad spki!", "invalid/chars$"] {
        let resp = client
            .post(format!("{http_base}/api/v1/auth/trust-assertion/verify"))
            .bearer_auth(&alice.access_token)
            .json(&serde_json::json!({
                "assertion": assertion,
                "expected_client_spki_sha256": malformed,
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::BAD_REQUEST,
            "malformed expected_client_spki_sha256 ({malformed:?}) must fail with 400"
        );
    }

    // 5. Valid format but mismatched SPKI -> 403 Forbidden.
    let mismatched = client
        .post(format!("{http_base}/api/v1/auth/trust-assertion/verify"))
        .bearer_auth(&alice.access_token)
        .json(&serde_json::json!({
            "assertion": assertion,
            "expected_client_spki_sha256": spki_b,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        mismatched.status(),
        reqwest::StatusCode::FORBIDDEN,
        "mismatched expected_client_spki_sha256 must fail with 403 Forbidden"
    );

    // 6. Exact matching SPKI -> 200 OK.
    let ok = client
        .post(format!("{http_base}/api/v1/auth/trust-assertion/verify"))
        .bearer_auth(&alice.access_token)
        .json(&serde_json::json!({
            "assertion": assertion,
            "expected_client_spki_sha256": spki_a,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), reqwest::StatusCode::OK);
}

#[tokio::test]
async fn silent_pair_signaling_enforces_grant_account_and_device_binding() {
    let (http_base, ws_base) = spawn_test_server_with_grant_ttl(2).await;
    let client = reqwest::Client::new();

    let alice: AuthResponse = client
        .post(format!("{http_base}/api/v1/auth/register"))
        .json(&RegisterRequest {
            account: "alice-sp@example.com".to_string(),
            password: "password123".to_string(),
            display_name: Some("Alice SP".to_string()),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let bob: AuthResponse = client
        .post(format!("{http_base}/api/v1/auth/register"))
        .json(&RegisterRequest {
            account: "bob-sp@example.com".to_string(),
            password: "password456".to_string(),
            display_name: Some("Bob SP".to_string()),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    // Connect Alice devices: host-1, host-2, ctrl-1, plus an UNBOUND WS connection.
    let mut ws_a_host1 = connect_ws_bearer(&ws_base, &alice.access_token).await;
    register_ws_device(&mut ws_a_host1, "alice-host-1", "Alice Host 1", Some("AA:BB:CC:01:00:01")).await;

    let mut ws_a_host2 = connect_ws_bearer(&ws_base, &alice.access_token).await;
    register_ws_device(&mut ws_a_host2, "alice-host-2", "Alice Host 2", Some("AA:BB:CC:01:00:02")).await;
    let _ = recv_signal(&mut ws_a_host1).await; // host2 online broadcast

    let mut ws_a_ctrl = connect_ws_bearer(&ws_base, &alice.access_token).await;
    register_ws_device(&mut ws_a_ctrl, "alice-ctrl-1", "Alice Ctrl", Some("AA:BB:CC:01:00:03")).await;
    let _ = recv_signal(&mut ws_a_host1).await;
    let _ = recv_signal(&mut ws_a_host2).await;

    let mut ws_a_unbound = connect_ws_bearer(&ws_base, &alice.access_token).await;

    // Connect Bob devices: bob-ctrl, bob-host.
    let mut ws_b_host = connect_ws_bearer(&ws_base, &bob.access_token).await;
    register_ws_device(&mut ws_b_host, "bob-host-1", "Bob Host", Some("AA:BB:CC:02:00:01")).await;

    let mut ws_b_ctrl = connect_ws_bearer(&ws_base, &bob.access_token).await;
    register_ws_device(&mut ws_b_ctrl, "bob-ctrl-1", "Bob Ctrl", Some("AA:BB:CC:02:00:02")).await;
    let _ = recv_signal(&mut ws_b_host).await;

    // 1. Forged/non-existent session_id MUST be rejected even on same-account bound WS.
    ws_a_ctrl
        .send(Message::Text(
            serde_json::to_string(&SignalingMessage::SilentPairPinRequested {
                session_id: Uuid::new_v4(),
                target_device_id: "alice-host-1".to_string(),
                pin: "1234".to_string(),
                client_name: "Alice Ctrl".to_string(),
                client_unique_id: "uid-alice-ctrl".to_string(),
            })
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
    match recv_signal(&mut ws_a_ctrl).await {
        SignalingMessage::SilentPairResult {
            success,
            error: Some(_),
            ..
        } => assert!(!success),
        other => panic!("expected failed SilentPairResult for forged session_id, got {other:?}"),
    }
    assert_no_signal(&mut ws_a_host1, Duration::from_millis(200)).await;

    // 2. Client-sent SilentPairCertificate over WS MUST be rejected and never relayed.
    ws_a_ctrl
        .send(Message::Text(
            serde_json::to_string(&SignalingMessage::SilentPairCertificate {
                session_id: Uuid::new_v4(),
                client_cert_pem: "-----BEGIN CERTIFICATE-----\nSPOOF\n-----END CERTIFICATE-----"
                    .to_string(),
                client_unique_id: Some("uid-spoof".to_string()),
                client_name: Some("Spoof".to_string()),
                expires_at: chrono::Utc::now() + chrono::Duration::minutes(5),
            })
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
    assert!(matches!(
        recv_signal(&mut ws_a_ctrl).await,
        SignalingMessage::Error { .. }
    ));
    assert_no_signal(&mut ws_a_host1, Duration::from_millis(200)).await;

    // Create and consume a valid SessionGrant for Alice -> alice-host-1 (ttl = 2s on this test server).
    let cert_a = make_test_x509_cert_pem(21);
    let spki_a = linkpulse_server::auth::extract_cert_spki_sha256_if_valid_x509(&cert_a)
        .expect("extract cert spki");
    let grant: SessionGrant = client
        .post(format!("{http_base}/api/v1/sessions"))
        .bearer_auth(&alice.access_token)
        .json(&SessionRequest {
            target_device_id: "alice-host-1".to_string(),
            quality: QualityPreset::Balanced,
            view_only: false,
            virtual_display: false,
            client_width: 1920,
            client_height: 1080,
            client_fps: 60,
            client_cert_pem: Some(cert_a.clone()),
            client_unique_id: Some("uid-alice-ctrl".to_string()),
            client_name: Some("Alice Ctrl".to_string()),
            controller_spki_sha256: Some(spki_a.clone()),
            requested_permissions: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let _ = recv_signal(&mut ws_a_host1).await; // SilentPairCertificate

    client
        .post(format!(
            "{http_base}/api/v1/sessions/{}/consume",
            grant.session_id
        ))
        .bearer_auth(&alice.access_token)
        .json(&ConsumeSessionRequest {
            token: grant.token.clone(),
            controller_spki_sha256: Some(spki_a.clone()),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    // 3. Unbound same-account WS connection MUST be rejected even with a valid session_id.
    ws_a_unbound
        .send(Message::Text(
            serde_json::to_string(&SignalingMessage::SilentPairPinRequested {
                session_id: grant.session_id,
                target_device_id: "alice-host-1".to_string(),
                pin: "1234".to_string(),
                client_name: "Unbound".to_string(),
                client_unique_id: "uid-alice-ctrl".to_string(),
            })
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
    match recv_signal(&mut ws_a_unbound).await {
        SignalingMessage::SilentPairResult {
            success,
            error: Some(_),
            ..
        } => assert!(!success),
        other => panic!("expected failed SilentPairResult for unbound WS, got {other:?}"),
    }
    assert_no_signal(&mut ws_a_host1, Duration::from_millis(200)).await;

    // 4. Cross-account WS (Bob using Alice's valid session_id) MUST be rejected.
    ws_b_ctrl
        .send(Message::Text(
            serde_json::to_string(&SignalingMessage::SilentPairPinRequested {
                session_id: grant.session_id,
                target_device_id: "alice-host-1".to_string(),
                pin: "5678".to_string(),
                client_name: "Bob Ctrl".to_string(),
                client_unique_id: "uid-alice-ctrl".to_string(),
            })
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
    match recv_signal(&mut ws_b_ctrl).await {
        SignalingMessage::SilentPairResult {
            success,
            error: Some(_),
            ..
        } => assert!(!success),
        other => panic!("expected failed SilentPairResult for cross-account WS, got {other:?}"),
    }
    assert_no_signal(&mut ws_a_host1, Duration::from_millis(200)).await;

    // 5. Target device mismatch (grant is for alice-host-1, request targets alice-host-2) MUST be rejected.
    ws_a_ctrl
        .send(Message::Text(
            serde_json::to_string(&SignalingMessage::SilentPairPinRequested {
                session_id: grant.session_id,
                target_device_id: "alice-host-2".to_string(),
                pin: "4321".to_string(),
                client_name: "Alice Ctrl".to_string(),
                client_unique_id: "uid-alice-ctrl".to_string(),
            })
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
    match recv_signal(&mut ws_a_ctrl).await {
        SignalingMessage::SilentPairResult {
            success,
            error: Some(_),
            ..
        } => assert!(!success),
        other => panic!("expected failed SilentPairResult for target mismatch, got {other:?}"),
    }
    assert_no_signal(&mut ws_a_host2, Duration::from_millis(200)).await;

    // 6. Legitimate bound controller + valid grant succeeds and host reply reaches controller.
    ws_a_ctrl
        .send(Message::Text(
            serde_json::to_string(&SignalingMessage::SilentPairPinRequested {
                session_id: grant.session_id,
                target_device_id: "alice-host-1".to_string(),
                pin: "2468".to_string(),
                client_name: "Alice Ctrl".to_string(),
                client_unique_id: "uid-alice-ctrl".to_string(),
            })
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
    match recv_signal(&mut ws_a_host1).await {
        SignalingMessage::SilentPairPinRequested {
            session_id,
            target_device_id,
            pin,
            ..
        } => {
            assert_eq!(session_id, grant.session_id);
            assert_eq!(target_device_id, "alice-host-1");
            assert_eq!(pin, "2468");
        }
        other => panic!("expected SilentPairPinRequested on alice-host-1, got {other:?}"),
    }

    // Spoofed SilentPairResult from non-target device (ws_a_ctrl) MUST be rejected.
    ws_a_ctrl
        .send(Message::Text(
            serde_json::to_string(&SignalingMessage::SilentPairResult {
                session_id: grant.session_id,
                target_device_id: "alice-host-1".to_string(),
                success: true,
                method: "spoof".to_string(),
                error: None,
            })
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
    assert!(matches!(
        recv_signal(&mut ws_a_ctrl).await,
        SignalingMessage::Error { .. }
    ));

    // Legitimate SilentPairResult from target host (ws_a_host1) reaches controller (ws_a_ctrl).
    ws_a_host1
        .send(Message::Text(
            serde_json::to_string(&SignalingMessage::SilentPairResult {
                session_id: grant.session_id,
                target_device_id: "alice-host-1".to_string(),
                success: true,
                method: "host_control_pin".to_string(),
                error: None,
            })
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
    match recv_signal(&mut ws_a_ctrl).await {
        SignalingMessage::SilentPairResult {
            session_id,
            target_device_id,
            success,
            ..
        } => {
            assert_eq!(session_id, grant.session_id);
            assert_eq!(target_device_id, "alice-host-1");
            assert!(success);
        }
        other => panic!("expected SilentPairResult on alice-ctrl-1, got {other:?}"),
    }
    let _ = recv_signal(&mut ws_a_host2).await;
    let _ = recv_signal(&mut ws_a_unbound).await;

    // 7. Revoking a consumed grant immediately blocks SilentPairPinRequested.
    let rev_grant: SessionGrant = client
        .post(format!("{http_base}/api/v1/sessions"))
        .bearer_auth(&alice.access_token)
        .json(&SessionRequest {
            target_device_id: "alice-host-1".to_string(),
            quality: QualityPreset::Balanced,
            view_only: false,
            virtual_display: false,
            client_width: 1920,
            client_height: 1080,
            client_fps: 60,
            client_cert_pem: Some(cert_a.clone()),
            client_unique_id: Some("uid-alice-ctrl".to_string()),
            client_name: Some("Alice Ctrl".to_string()),
            controller_spki_sha256: Some(spki_a.clone()),
            requested_permissions: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let _ = recv_signal(&mut ws_a_host1).await; // SilentPairCertificate

    client
        .post(format!(
            "{http_base}/api/v1/sessions/{}/consume",
            rev_grant.session_id
        ))
        .bearer_auth(&alice.access_token)
        .json(&ConsumeSessionRequest {
            token: rev_grant.token.clone(),
            controller_spki_sha256: Some(spki_a.clone()),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    let revoke_resp = client
        .post(format!(
            "{http_base}/api/v1/sessions/{}/revoke",
            rev_grant.session_id
        ))
        .bearer_auth(&alice.access_token)
        .send()
        .await
        .unwrap();
    assert_eq!(revoke_resp.status(), reqwest::StatusCode::OK);

    // Host immediately receives SessionGrantRevoked push over WS (C13).
    match recv_signal(&mut ws_a_host1).await {
        SignalingMessage::SessionGrantRevoked {
            session_id,
            target_device_id,
            assist_id,
            ..
        } => {
            assert_eq!(session_id, rev_grant.session_id);
            assert_eq!(target_device_id, "alice-host-1");
            assert_eq!(assist_id, None);
        }
        other => panic!("expected SessionGrantRevoked on ws_a_host1, got {other:?}"),
    }

    ws_a_ctrl
        .send(Message::Text(
            serde_json::to_string(&SignalingMessage::SilentPairPinRequested {
                session_id: rev_grant.session_id,
                target_device_id: "alice-host-1".to_string(),
                pin: "9999".to_string(),
                client_name: "Alice Ctrl".to_string(),
                client_unique_id: "uid-alice-ctrl".to_string(),
            })
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
    match recv_signal(&mut ws_a_ctrl).await {
        SignalingMessage::SilentPairResult {
            success,
            error: Some(_),
            ..
        } => assert!(!success),
        other => panic!("expected failed SilentPairResult after revoke, got {other:?}"),
    }
    assert_no_signal(&mut ws_a_host1, Duration::from_millis(200)).await;

    // 8. Expired consumed grant blocks SilentPairPinRequested.
    let exp_grant: SessionGrant = client
        .post(format!("{http_base}/api/v1/sessions"))
        .bearer_auth(&alice.access_token)
        .json(&SessionRequest {
            target_device_id: "alice-host-1".to_string(),
            quality: QualityPreset::Balanced,
            view_only: false,
            virtual_display: false,
            client_width: 1920,
            client_height: 1080,
            client_fps: 60,
            client_cert_pem: Some(cert_a),
            client_unique_id: Some("uid-alice-ctrl".to_string()),
            client_name: Some("Alice Ctrl".to_string()),
            controller_spki_sha256: Some(spki_a.clone()),
            requested_permissions: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let _ = recv_signal(&mut ws_a_host1).await; // SilentPairCertificate

    client
        .post(format!(
            "{http_base}/api/v1/sessions/{}/consume",
            exp_grant.session_id
        ))
        .bearer_auth(&alice.access_token)
        .json(&ConsumeSessionRequest {
            token: exp_grant.token.clone(),
            controller_spki_sha256: Some(spki_a),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    tokio::time::sleep(Duration::from_millis(2200)).await;

    ws_a_ctrl
        .send(Message::Text(
            serde_json::to_string(&SignalingMessage::SilentPairPinRequested {
                session_id: exp_grant.session_id,
                target_device_id: "alice-host-1".to_string(),
                pin: "1111".to_string(),
                client_name: "Alice Ctrl".to_string(),
                client_unique_id: "uid-alice-ctrl".to_string(),
            })
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
    match recv_signal(&mut ws_a_ctrl).await {
        SignalingMessage::SilentPairResult {
            success,
            error: Some(_),
            ..
        } => assert!(!success),
        other => panic!("expected failed SilentPairResult for expired grant, got {other:?}"),
    }
    assert_no_signal(&mut ws_a_host1, Duration::from_millis(200)).await;
}

#[tokio::test]
async fn create_session_rejects_unparseable_client_cert_pem_and_binds_valid_cert_spki() {
    let (http_base, ws_base) = spawn_test_server().await;
    let client = reqwest::Client::new();

    let alice: AuthResponse = client
        .post(format!("{http_base}/api/v1/auth/register"))
        .json(&RegisterRequest {
            account: "alice-cert-strict@example.com".to_string(),
            password: "password123".to_string(),
            display_name: Some("Alice Cert".to_string()),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let mut ws_host = connect_ws_bearer(&ws_base, &alice.access_token).await;
    register_ws_device(
        &mut ws_host,
        "dev-cert-host",
        "Cert Host",
        Some("AA:BB:CC:11:22:01"),
    )
    .await;

    let valid_pem = make_test_x509_cert_pem(7);
    let expected_spki = linkpulse_server::auth::extract_cert_spki_sha256_if_valid_x509(&valid_pem)
        .expect("test X.509 cert must yield SPKI");
    let other_spki = "spki-8888888888888888888888888888888888888888888888888888888888888888";

    // 1. Placeholder / non-DER PEM with controller_spki_sha256=None -> 400 Bad Request, no SilentPairCertificate.
    let bad_placeholder = client
        .post(format!("{http_base}/api/v1/sessions"))
        .bearer_auth(&alice.access_token)
        .json(&SessionRequest {
            target_device_id: "dev-cert-host".to_string(),
            quality: QualityPreset::Balanced,
            view_only: false,
            virtual_display: false,
            client_width: 1920,
            client_height: 1080,
            client_fps: 60,
            client_cert_pem: Some(
                "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----".to_string(),
            ),
            client_unique_id: Some("uid-bad-1".to_string()),
            client_name: Some("Bad Cert Ctrl".to_string()),
            controller_spki_sha256: None,
            requested_permissions: None,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(
        bad_placeholder.status(),
        reqwest::StatusCode::BAD_REQUEST,
        "unparseable placeholder PEM must be rejected with 400"
    );
    assert_no_signal(&mut ws_host, Duration::from_millis(200)).await;

    // 2. Corrupt base64/DER PEM even when controller_spki_sha256 is supplied -> 400 Bad Request.
    let bad_with_spki = client
        .post(format!("{http_base}/api/v1/sessions"))
        .bearer_auth(&alice.access_token)
        .json(&SessionRequest {
            target_device_id: "dev-cert-host".to_string(),
            quality: QualityPreset::Balanced,
            view_only: false,
            virtual_display: false,
            client_width: 1920,
            client_height: 1080,
            client_fps: 60,
            client_cert_pem: Some(
                "-----BEGIN CERTIFICATE-----\nNOT_VALID_BASE64!!!\n-----END CERTIFICATE-----"
                    .to_string(),
            ),
            client_unique_id: Some("uid-bad-2".to_string()),
            client_name: Some("Bad Cert Ctrl".to_string()),
            controller_spki_sha256: Some(expected_spki.clone()),
            requested_permissions: None,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(
        bad_with_spki.status(),
        reqwest::StatusCode::BAD_REQUEST,
        "unparseable PEM with claimed SPKI must be rejected with 400"
    );
    assert_no_signal(&mut ws_host, Duration::from_millis(200)).await;

    // 3. Whitespace-only client_cert_pem -> 400 Bad Request.
    let blank_cert = client
        .post(format!("{http_base}/api/v1/sessions"))
        .bearer_auth(&alice.access_token)
        .json(&SessionRequest {
            target_device_id: "dev-cert-host".to_string(),
            quality: QualityPreset::Balanced,
            view_only: false,
            virtual_display: false,
            client_width: 1920,
            client_height: 1080,
            client_fps: 60,
            client_cert_pem: Some("   ".to_string()),
            client_unique_id: None,
            client_name: None,
            controller_spki_sha256: None,
            requested_permissions: None,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(blank_cert.status(), reqwest::StatusCode::BAD_REQUEST);
    assert_no_signal(&mut ws_host, Duration::from_millis(200)).await;

    // 3b. Concatenated multi-certificate PEM bundle -> 400 Bad Request (no cert smuggling).
    let bundled_pem = format!("{}\n{}", valid_pem.trim(), make_test_x509_cert_pem(99).trim());
    let multi_cert = client
        .post(format!("{http_base}/api/v1/sessions"))
        .bearer_auth(&alice.access_token)
        .json(&SessionRequest {
            target_device_id: "dev-cert-host".to_string(),
            quality: QualityPreset::Balanced,
            view_only: false,
            virtual_display: false,
            client_width: 1920,
            client_height: 1080,
            client_fps: 60,
            client_cert_pem: Some(bundled_pem),
            client_unique_id: None,
            client_name: None,
            controller_spki_sha256: Some(expected_spki.clone()),
            requested_permissions: None,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(multi_cert.status(), reqwest::StatusCode::BAD_REQUEST);
    assert_no_signal(&mut ws_host, Duration::from_millis(200)).await;

    // 4. Valid X.509 PEM with controller_spki_sha256=None -> automatically binds cert SPKI!
    let auto_bound_grant: SessionGrant = client
        .post(format!("{http_base}/api/v1/sessions"))
        .bearer_auth(&alice.access_token)
        .json(&SessionRequest {
            target_device_id: "dev-cert-host".to_string(),
            quality: QualityPreset::Balanced,
            view_only: false,
            virtual_display: false,
            client_width: 1920,
            client_height: 1080,
            client_fps: 60,
            client_cert_pem: Some(valid_pem.clone()),
            client_unique_id: Some("uid-valid-7".to_string()),
            client_name: Some("Valid Ctrl".to_string()),
            controller_spki_sha256: None,
            requested_permissions: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        auto_bound_grant.controller_spki_sha256.as_deref(),
        Some(expected_spki.as_str()),
        "valid client_cert_pem must auto-bind controller_spki_sha256 on issued grant"
    );
    match recv_signal(&mut ws_host).await {
        SignalingMessage::SilentPairCertificate { session_id, .. } => {
            assert_eq!(session_id, auto_bound_grant.session_id);
        }
        other => panic!("expected SilentPairCertificate on host, got {other:?}"),
    }

    // Consuming auto-bound grant without SPKI or with mismatched SPKI must fail (403).
    let consume_no_spki = client
        .post(format!(
            "{http_base}/api/v1/sessions/{}/consume",
            auto_bound_grant.session_id
        ))
        .bearer_auth(&alice.access_token)
        .json(&ConsumeSessionRequest {
            token: auto_bound_grant.token.clone(),
            controller_spki_sha256: None,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(consume_no_spki.status(), reqwest::StatusCode::FORBIDDEN);

    let consume_wrong_spki = client
        .post(format!(
            "{http_base}/api/v1/sessions/{}/consume",
            auto_bound_grant.session_id
        ))
        .bearer_auth(&alice.access_token)
        .json(&ConsumeSessionRequest {
            token: auto_bound_grant.token.clone(),
            controller_spki_sha256: Some(other_spki.to_string()),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(consume_wrong_spki.status(), reqwest::StatusCode::FORBIDDEN);

    // Consuming with the cert-derived SPKI succeeds.
    let consume_ok: ConsumeSessionResponse = client
        .post(format!(
            "{http_base}/api/v1/sessions/{}/consume",
            auto_bound_grant.session_id
        ))
        .bearer_auth(&alice.access_token)
        .json(&ConsumeSessionRequest {
            token: auto_bound_grant.token.clone(),
            controller_spki_sha256: Some(expected_spki.clone()),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(consume_ok.valid);
    assert_eq!(
        consume_ok.controller_spki_sha256.as_deref(),
        Some(expected_spki.as_str())
    );
}

#[tokio::test]
async fn silent_pair_pin_requires_consumed_grant_and_blocks_replay_atomically() {
    let (http_base, ws_base) = spawn_test_server().await;
    let client = reqwest::Client::new();

    let alice: AuthResponse = client
        .post(format!("{http_base}/api/v1/auth/register"))
        .json(&RegisterRequest {
            account: "alice-pin-once@example.com".to_string(),
            password: "password123".to_string(),
            display_name: Some("Alice PinOnce".to_string()),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let mut ws_host = connect_ws_bearer(&ws_base, &alice.access_token).await;
    register_ws_device(
        &mut ws_host,
        "alice-pin-host",
        "Pin Host",
        Some("AA:BB:CC:22:33:01"),
    )
    .await;

    let mut ws_ctrl1 = connect_ws_bearer(&ws_base, &alice.access_token).await;
    register_ws_device(
        &mut ws_ctrl1,
        "alice-pin-ctrl-1",
        "Pin Ctrl 1",
        Some("AA:BB:CC:22:33:02"),
    )
    .await;
    let _ = recv_signal(&mut ws_host).await;

    let mut ws_ctrl2 = connect_ws_bearer(&ws_base, &alice.access_token).await;
    register_ws_device(
        &mut ws_ctrl2,
        "alice-pin-ctrl-2",
        "Pin Ctrl 2",
        Some("AA:BB:CC:22:33:03"),
    )
    .await;
    let _ = recv_signal(&mut ws_host).await;
    let _ = recv_signal(&mut ws_ctrl1).await;

    let cert_pem = make_test_x509_cert_pem(11);
    let cert_spki = linkpulse_server::auth::extract_cert_spki_sha256_if_valid_x509(&cert_pem)
        .expect("extract cert spki");

    let grant: SessionGrant = client
        .post(format!("{http_base}/api/v1/sessions"))
        .bearer_auth(&alice.access_token)
        .json(&SessionRequest {
            target_device_id: "alice-pin-host".to_string(),
            quality: QualityPreset::Balanced,
            view_only: false,
            virtual_display: false,
            client_width: 1920,
            client_height: 1080,
            client_fps: 60,
            client_cert_pem: Some(cert_pem.clone()),
            client_unique_id: Some("uid-pin-ctrl".to_string()),
            client_name: Some("Pin Ctrl 1".to_string()),
            controller_spki_sha256: Some(cert_spki.clone()),
            requested_permissions: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    // Drain SilentPairCertificate on host.
    match recv_signal(&mut ws_host).await {
        SignalingMessage::SilentPairCertificate { session_id, .. } => {
            assert_eq!(session_id, grant.session_id);
        }
        other => panic!("expected SilentPairCertificate, got {other:?}"),
    }

    // 1. Unconsumed grant MUST NOT forward SilentPairPinRequested.
    ws_ctrl1
        .send(Message::Text(
            serde_json::to_string(&SignalingMessage::SilentPairPinRequested {
                session_id: grant.session_id,
                target_device_id: "alice-pin-host".to_string(),
                pin: "1111".to_string(),
                client_name: "Pin Ctrl 1".to_string(),
                client_unique_id: "uid-pin-ctrl".to_string(),
            })
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
    match recv_signal(&mut ws_ctrl1).await {
        SignalingMessage::SilentPairResult {
            success,
            error: Some(_),
            ..
        } => assert!(!success),
        other => panic!("expected failed SilentPairResult before consume, got {other:?}"),
    }
    assert_no_signal(&mut ws_host, Duration::from_millis(200)).await;

    // 2. Unsolicited SilentPairResult before PIN claim MUST be rejected.
    ws_host
        .send(Message::Text(
            serde_json::to_string(&SignalingMessage::SilentPairResult {
                session_id: grant.session_id,
                target_device_id: "alice-pin-host".to_string(),
                success: true,
                method: "host_control_pin".to_string(),
                error: None,
            })
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
    assert!(matches!(
        recv_signal(&mut ws_host).await,
        SignalingMessage::Error { .. }
    ));

    // 3. Consume the grant, then send SilentPairPinRequested -> FIRST relay succeeds.
    let consumed: ConsumeSessionResponse = client
        .post(format!(
            "{http_base}/api/v1/sessions/{}/consume",
            grant.session_id
        ))
        .bearer_auth(&alice.access_token)
        .json(&ConsumeSessionRequest {
            token: grant.token.clone(),
            controller_spki_sha256: Some(cert_spki.clone()),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(consumed.valid);

    ws_ctrl1
        .send(Message::Text(
            serde_json::to_string(&SignalingMessage::SilentPairPinRequested {
                session_id: grant.session_id,
                target_device_id: "alice-pin-host".to_string(),
                pin: "2468".to_string(),
                client_name: "Pin Ctrl 1".to_string(),
                client_unique_id: "uid-pin-ctrl".to_string(),
            })
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
    match recv_signal(&mut ws_host).await {
        SignalingMessage::SilentPairPinRequested {
            session_id, pin, ..
        } => {
            assert_eq!(session_id, grant.session_id);
            assert_eq!(pin, "2468");
        }
        other => panic!("expected first SilentPairPinRequested on host, got {other:?}"),
    }

    // 4. Replaying SilentPairPinRequested with the same grant MUST be rejected!
    ws_ctrl1
        .send(Message::Text(
            serde_json::to_string(&SignalingMessage::SilentPairPinRequested {
                session_id: grant.session_id,
                target_device_id: "alice-pin-host".to_string(),
                pin: "9999".to_string(),
                client_name: "Pin Ctrl 1".to_string(),
                client_unique_id: "uid-pin-ctrl".to_string(),
            })
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
    match recv_signal(&mut ws_ctrl1).await {
        SignalingMessage::SilentPairResult {
            success,
            error: Some(_),
            ..
        } => assert!(!success),
        other => panic!("expected failed SilentPairResult on PIN replay, got {other:?}"),
    }
    assert_no_signal(&mut ws_host, Duration::from_millis(200)).await;

    // 5. Concurrent SilentPairPinRequested race across two controller connections: ONLY ONE may win.
    let race_grant: SessionGrant = client
        .post(format!("{http_base}/api/v1/sessions"))
        .bearer_auth(&alice.access_token)
        .json(&SessionRequest {
            target_device_id: "alice-pin-host".to_string(),
            quality: QualityPreset::Balanced,
            view_only: false,
            virtual_display: false,
            client_width: 1920,
            client_height: 1080,
            client_fps: 60,
            client_cert_pem: Some(cert_pem),
            client_unique_id: Some("uid-pin-ctrl".to_string()),
            client_name: Some("Pin Race".to_string()),
            controller_spki_sha256: Some(cert_spki.clone()),
            requested_permissions: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let _ = recv_signal(&mut ws_host).await; // SilentPairCertificate

    client
        .post(format!(
            "{http_base}/api/v1/sessions/{}/consume",
            race_grant.session_id
        ))
        .bearer_auth(&alice.access_token)
        .json(&ConsumeSessionRequest {
            token: race_grant.token.clone(),
            controller_spki_sha256: Some(cert_spki),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    let msg1 = serde_json::to_string(&SignalingMessage::SilentPairPinRequested {
        session_id: race_grant.session_id,
        target_device_id: "alice-pin-host".to_string(),
        pin: "3333".to_string(),
        client_name: "Pin Ctrl 1".to_string(),
        client_unique_id: "uid-pin-ctrl".to_string(),
    })
    .unwrap();
    let msg2 = serde_json::to_string(&SignalingMessage::SilentPairPinRequested {
        session_id: race_grant.session_id,
        target_device_id: "alice-pin-host".to_string(),
        pin: "4444".to_string(),
        client_name: "Pin Ctrl 2".to_string(),
        client_unique_id: "uid-pin-ctrl".to_string(),
    })
    .unwrap();
    let (r1, r2) = tokio::join!(
        ws_ctrl1.send(Message::Text(msg1.into())),
        ws_ctrl2.send(Message::Text(msg2.into())),
    );
    r1.unwrap();
    r2.unwrap();

    match recv_signal(&mut ws_host).await {
        SignalingMessage::SilentPairPinRequested { session_id, .. } => {
            assert_eq!(session_id, race_grant.session_id);
        }
        other => panic!("expected exactly one relayed SilentPairPinRequested, got {other:?}"),
    }
    // Host must NOT receive a second SilentPairPinRequested for race_grant!
    assert_no_signal(&mut ws_host, Duration::from_millis(250)).await;
}

#[tokio::test]
async fn consume_session_grant_rejects_deleted_target_device() {
    let (http_base, ws_base) = spawn_test_server().await;
    let client = reqwest::Client::new();

    let alice: AuthResponse = client
        .post(format!("{http_base}/api/v1/auth/register"))
        .json(&RegisterRequest {
            account: "alice-del-target@example.com".to_string(),
            password: "password123".to_string(),
            display_name: Some("Alice Del".to_string()),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let mut ws_old = connect_ws_bearer(&ws_base, &alice.access_token).await;
    register_ws_device(
        &mut ws_old,
        "dev-del-old",
        "Old Host Install",
        Some("AA:BB:CC:DD:99:01"),
    )
    .await;

    let spki = "spki-5555555555555555555555555555555555555555555555555555555555555555";
    let grant: SessionGrant = client
        .post(format!("{http_base}/api/v1/sessions"))
        .bearer_auth(&alice.access_token)
        .json(&SessionRequest {
            target_device_id: "dev-del-old".to_string(),
            quality: QualityPreset::Balanced,
            view_only: false,
            virtual_display: false,
            client_width: 1920,
            client_height: 1080,
            client_fps: 60,
            client_cert_pem: None,
            client_unique_id: None,
            client_name: None,
            controller_spki_sha256: Some(spki.to_string()),
            requested_permissions: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    // Disconnect old install so it becomes offline.
    ws_old.close(None).await.unwrap();
    drop(ws_old);
    tokio::time::sleep(Duration::from_millis(150)).await;

    // Register a reinstalled device with the same (user_id, os, mac), which deletes offline dev-del-old.
    let mut ws_new = connect_ws_bearer(&ws_base, &alice.access_token).await;
    register_ws_device(
        &mut ws_new,
        "dev-del-new",
        "New Host Install",
        Some("AA:BB:CC:DD:99:01"),
    )
    .await;

    // Verify dev-del-old is actually gone from the user's device list.
    let devices: Vec<DeviceInfo> = client
        .get(format!("{http_base}/api/v1/devices"))
        .bearer_auth(&alice.access_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        !devices.iter().any(|d| d.device_id == "dev-del-old"),
        "dev-del-old should have been deleted by MAC reinstall dedup"
    );

    // Consuming the grant issued for the now-deleted dev-del-old MUST be rejected (403 Forbidden)!
    let consume_resp = client
        .post(format!(
            "{http_base}/api/v1/sessions/{}/consume",
            grant.session_id
        ))
        .bearer_auth(&alice.access_token)
        .json(&ConsumeSessionRequest {
            token: grant.token,
            controller_spki_sha256: Some(spki.to_string()),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(
        consume_resp.status(),
        reqwest::StatusCode::FORBIDDEN,
        "consuming grant for a deleted target device must be rejected with 403 Forbidden"
    );
}

/// N01 regression: tool-only `POST /api/v1/sessions` requests (including legacy callers passing
/// `view_only: true`) MUST preserve all 4 tool kinds intact while enforcing `input = false`,
/// while legacy `requested_permissions: None` + `view_only: true` remains `view_only()`.
#[tokio::test]
async fn n01_tool_only_session_grants_preserve_all_four_tools_and_enforce_view_only_input() {
    let (http_base, ws_base) = spawn_test_server().await;
    let client = reqwest::Client::new();

    let alice: AuthResponse = client
        .post(format!("{http_base}/api/v1/auth/register"))
        .json(&RegisterRequest {
            account: "alice-n01@example.com".to_string(),
            password: "password123".to_string(),
            display_name: Some("Alice N01".to_string()),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let mut ws_host = connect_ws_bearer(&ws_base, &alice.access_token).await;
    register_ws_device(
        &mut ws_host,
        "dev-n01-host",
        "N01 Host",
        Some("AA:BB:CC:DD:55:01"),
    )
    .await;

    let spki = "spki-5151515151515151515151515151515151515151515151515151515151515151";

    let four_tool_scopes: [(&str, ToolPermission); 4] = [
        (
            "terminal",
            ToolPermission {
                terminal: true,
                ..ToolPermission::none()
            },
        ),
        (
            "port_mapping",
            ToolPermission {
                port_mapping: true,
                ..ToolPermission::none()
            },
        ),
        (
            "file_transfer",
            ToolPermission {
                file_upload: true,
                file_download: true,
                ..ToolPermission::none()
            },
        ),
        (
            "clipboard",
            ToolPermission {
                clipboard_read: true,
                clipboard_write: true,
                ..ToolPermission::none()
            },
        ),
    ];

    for (label, tools) in four_tool_scopes {
        for view_only_flag in [false, true] {
            let requested = SessionPermission::tools_only(tools);
            let grant: SessionGrant = client
                .post(format!("{http_base}/api/v1/sessions"))
                .bearer_auth(&alice.access_token)
                .json(&SessionRequest {
                    target_device_id: "dev-n01-host".to_string(),
                    quality: QualityPreset::Balanced,
                    view_only: view_only_flag,
                    virtual_display: false,
                    client_width: 1920,
                    client_height: 1080,
                    client_fps: 60,
                    client_cert_pem: None,
                    client_unique_id: None,
                    client_name: None,
                    controller_spki_sha256: Some(spki.to_string()),
                    requested_permissions: Some(requested),
                })
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap()
                .json()
                .await
                .unwrap();

            assert_eq!(
                grant.allowed_permissions, requested,
                "tool-only grant ({label}, view_only={view_only_flag}) must preserve requested tools verbatim"
            );
            assert!(!grant.allowed_permissions.view);
            assert!(!grant.allowed_permissions.input);

            let consumed: ConsumeSessionResponse = client
                .post(format!(
                    "{http_base}/api/v1/sessions/{}/consume",
                    grant.session_id
                ))
                .bearer_auth(&alice.access_token)
                .json(&ConsumeSessionRequest {
                    token: grant.token.clone(),
                    controller_spki_sha256: Some(spki.to_string()),
                })
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap()
                .json()
                .await
                .unwrap();
            assert!(consumed.valid);
            assert_eq!(consumed.allowed_permissions, requested);
            assert_eq!(consumed.expires_at, Some(grant.expires_at));
        }
    }

    // Attempted `view: false, input: true` with a tool must strip `input` while keeping the tool.
    let stripped_input_grant: SessionGrant = client
        .post(format!("{http_base}/api/v1/sessions"))
        .bearer_auth(&alice.access_token)
        .json(&SessionRequest {
            target_device_id: "dev-n01-host".to_string(),
            quality: QualityPreset::Balanced,
            view_only: false,
            virtual_display: false,
            client_width: 1920,
            client_height: 1080,
            client_fps: 60,
            client_cert_pem: None,
            client_unique_id: None,
            client_name: None,
            controller_spki_sha256: Some(spki.to_string()),
            requested_permissions: Some(SessionPermission {
                view: false,
                input: true,
                tools: ToolPermission {
                    terminal: true,
                    ..ToolPermission::none()
                },
            }),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!stripped_input_grant.allowed_permissions.view);
    assert!(!stripped_input_grant.allowed_permissions.input);
    assert!(stripped_input_grant.allowed_permissions.tools.terminal);

    // `view_only: true` with `view: true, input: true, tools: port_mapping` enforces `input = false`
    // while keeping `view = true` and `port_mapping = true`.
    let view_plus_tool: SessionGrant = client
        .post(format!("{http_base}/api/v1/sessions"))
        .bearer_auth(&alice.access_token)
        .json(&SessionRequest {
            target_device_id: "dev-n01-host".to_string(),
            quality: QualityPreset::Balanced,
            view_only: true,
            virtual_display: false,
            client_width: 1920,
            client_height: 1080,
            client_fps: 60,
            client_cert_pem: None,
            client_unique_id: None,
            client_name: None,
            controller_spki_sha256: Some(spki.to_string()),
            requested_permissions: Some(SessionPermission {
                view: true,
                input: true,
                tools: ToolPermission {
                    port_mapping: true,
                    ..ToolPermission::none()
                },
            }),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(view_plus_tool.allowed_permissions.view);
    assert!(!view_plus_tool.allowed_permissions.input);
    assert!(view_plus_tool.allowed_permissions.tools.port_mapping);

    // Legacy `requested_permissions: None` + `view_only: true` still resolves to `view_only()`.
    let legacy_vo: SessionGrant = client
        .post(format!("{http_base}/api/v1/sessions"))
        .bearer_auth(&alice.access_token)
        .json(&SessionRequest {
            target_device_id: "dev-n01-host".to_string(),
            quality: QualityPreset::Balanced,
            view_only: true,
            virtual_display: false,
            client_width: 1920,
            client_height: 1080,
            client_fps: 60,
            client_cert_pem: None,
            client_unique_id: None,
            client_name: None,
            controller_spki_sha256: Some(spki.to_string()),
            requested_permissions: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(legacy_vo.allowed_permissions, SessionPermission::view_only());

    // Empty scope (`view: false`, zero tools) MUST be rejected with 400 Bad Request.
    let empty_resp = client
        .post(format!("{http_base}/api/v1/sessions"))
        .bearer_auth(&alice.access_token)
        .json(&SessionRequest {
            target_device_id: "dev-n01-host".to_string(),
            quality: QualityPreset::Balanced,
            view_only: true,
            virtual_display: false,
            client_width: 1920,
            client_height: 1080,
            client_fps: 60,
            client_cert_pem: None,
            client_unique_id: None,
            client_name: None,
            controller_spki_sha256: Some(spki.to_string()),
            requested_permissions: Some(SessionPermission {
                view: false,
                input: true,
                tools: ToolPermission::none(),
            }),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(empty_resp.status(), reqwest::StatusCode::BAD_REQUEST);
}

/// C04 regression: `POST /api/v1/sessions/:id/consume` MUST return the exact authoritative
/// `grant.expires_at` originally persisted at issuance (never `None` and never a fabricated TTL).
#[tokio::test]
async fn c04_consume_session_grant_returns_exact_original_expires_at() {
    // Use a non-default 17s grant TTL so any fabricated 5-minute expiry is immediately caught.
    let (http_base, ws_base) = spawn_test_server_with_grant_ttl(17).await;
    let client = reqwest::Client::new();

    let alice: AuthResponse = client
        .post(format!("{http_base}/api/v1/auth/register"))
        .json(&RegisterRequest {
            account: "alice-c04@example.com".to_string(),
            password: "password123".to_string(),
            display_name: Some("Alice C04".to_string()),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let mut ws_host = connect_ws_bearer(&ws_base, &alice.access_token).await;
    register_ws_device(
        &mut ws_host,
        "dev-c04-host",
        "C04 Host",
        Some("AA:BB:CC:DD:04:01"),
    )
    .await;

    let spki = "spki-0404040404040404040404040404040404040404040404040404040404040404";
    let before = chrono::Utc::now();
    let grant: SessionGrant = client
        .post(format!("{http_base}/api/v1/sessions"))
        .bearer_auth(&alice.access_token)
        .json(&SessionRequest {
            target_device_id: "dev-c04-host".to_string(),
            quality: QualityPreset::Balanced,
            view_only: false,
            virtual_display: false,
            client_width: 1920,
            client_height: 1080,
            client_fps: 60,
            client_cert_pem: None,
            client_unique_id: None,
            client_name: None,
            controller_spki_sha256: Some(spki.to_string()),
            requested_permissions: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    // Sleep briefly so `Utc::now()` at consume time differs from issuance time.
    tokio::time::sleep(Duration::from_millis(120)).await;

    let consumed: ConsumeSessionResponse = client
        .post(format!(
            "{http_base}/api/v1/sessions/{}/consume",
            grant.session_id
        ))
        .bearer_auth(&alice.access_token)
        .json(&ConsumeSessionRequest {
            token: grant.token.clone(),
            controller_spki_sha256: Some(spki.to_string()),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    assert!(consumed.valid);
    assert_eq!(
        consumed.expires_at,
        Some(grant.expires_at),
        "consume must return the exact original grant.expires_at"
    );
    let returned_exp = consumed.expires_at.expect("expires_at must be Some");
    assert!(
        returned_exp <= before + chrono::Duration::seconds(25),
        "expires_at ({returned_exp}) must reflect the 17s grant TTL, not a fabricated 5-minute TTL"
    );
}

/// N07 regression: tool-only `POST /api/v1/sessions` grants (`view == false && input == false`)
/// MUST NEVER push `SignalingMessage::SilentPairCertificate` (even when `client_cert_pem` is
/// supplied for SPKI binding), nor permit `SilentPairPinRequested` over WS, whereas media-capable
/// sessions (`view == true`) WITH `client_cert_pem` MUST push `SilentPairCertificate`.
#[tokio::test]
async fn n07_tool_only_session_grant_never_pushes_silent_pair_certificate_while_media_session_does()
{
    let (http_base, ws_base) = spawn_test_server().await;
    let client = reqwest::Client::new();

    let alice: AuthResponse = client
        .post(format!("{http_base}/api/v1/auth/register"))
        .json(&RegisterRequest {
            account: "alice-n07@example.com".to_string(),
            password: "password123".to_string(),
            display_name: Some("Alice N07".to_string()),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let mut ws_host = connect_ws_bearer(&ws_base, &alice.access_token).await;
    register_ws_device(
        &mut ws_host,
        "dev-n07-host",
        "N07 Host",
        Some("AA:BB:CC:DD:07:01"),
    )
    .await;

    let mut ws_ctrl = connect_ws_bearer(&ws_base, &alice.access_token).await;
    register_ws_device(
        &mut ws_ctrl,
        "dev-n07-ctrl",
        "N07 Controller",
        Some("AA:BB:CC:DD:07:02"),
    )
    .await;
    // Drain host's DeviceStateUpdated for dev-n07-ctrl coming online.
    let _ = recv_signal(&mut ws_host).await;

    let cert_pem = make_test_x509_cert_pem(77);
    let expected_spki =
        linkpulse_server::auth::extract_cert_spki_sha256_if_valid_x509(&cert_pem)
            .expect("valid test X.509 cert");

    // 1. Tool-only grant (terminal only, view=false, input=false) WITH client_cert_pem:
    //    must still bind controller_spki_sha256 from cert, but push ZERO SilentPairCertificate frames.
    let terminal_only = SessionPermission {
        view: false,
        input: false,
        tools: ToolPermission {
            terminal: true,
            ..ToolPermission::none()
        },
    };
    let tool_grant: SessionGrant = client
        .post(format!("{http_base}/api/v1/sessions"))
        .bearer_auth(&alice.access_token)
        .json(&SessionRequest {
            target_device_id: "dev-n07-host".to_string(),
            quality: QualityPreset::Balanced,
            view_only: false,
            virtual_display: false,
            client_width: 1920,
            client_height: 1080,
            client_fps: 60,
            client_cert_pem: Some(cert_pem.clone()),
            client_unique_id: Some("uid-n07-ctrl".to_string()),
            client_name: Some("N07 Tool Controller".to_string()),
            controller_spki_sha256: None,
            requested_permissions: Some(terminal_only),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(tool_grant.allowed_permissions, terminal_only);
    assert_eq!(
        tool_grant.controller_spki_sha256.as_deref(),
        Some(expected_spki.as_str()),
        "tool-only grant with client_cert_pem must still bind SPKI"
    );
    assert_no_signal(&mut ws_host, Duration::from_millis(250)).await;

    // Defense-in-depth: even after consuming the tool-only grant, SilentPairPinRequested MUST be rejected.
    let consumed_tool: ConsumeSessionResponse = client
        .post(format!(
            "{http_base}/api/v1/sessions/{}/consume",
            tool_grant.session_id
        ))
        .bearer_auth(&alice.access_token)
        .json(&ConsumeSessionRequest {
            token: tool_grant.token.clone(),
            controller_spki_sha256: Some(expected_spki.clone()),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(consumed_tool.valid);
    assert_eq!(consumed_tool.allowed_permissions, terminal_only);

    ws_ctrl
        .send(Message::Text(
            serde_json::to_string(&SignalingMessage::SilentPairPinRequested {
                session_id: tool_grant.session_id,
                target_device_id: "dev-n07-host".to_string(),
                pin: "1357".to_string(),
                client_name: "N07 Tool Controller".to_string(),
                client_unique_id: "uid-n07-ctrl".to_string(),
            })
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
    match recv_signal(&mut ws_ctrl).await {
        SignalingMessage::SilentPairResult {
            session_id,
            success,
            error: Some(_),
            ..
        } => {
            assert_eq!(session_id, tool_grant.session_id);
            assert!(!success);
        }
        other => panic!("expected failed SilentPairResult for tool-only grant, got {other:?}"),
    }
    assert_no_signal(&mut ws_host, Duration::from_millis(200)).await;

    // 2. Multi-tool grant (port_mapping + clipboard + file_transfer, view=false) WITH client_cert_pem:
    //    must ALSO push ZERO SilentPairCertificate frames.
    let all_tools_no_media = SessionPermission::tools_only(ToolPermission {
        terminal: true,
        port_mapping: true,
        file_upload: true,
        file_download: true,
        clipboard_read: true,
        clipboard_write: true,
    });
    let _multi_tool_grant: SessionGrant = client
        .post(format!("{http_base}/api/v1/sessions"))
        .bearer_auth(&alice.access_token)
        .json(&SessionRequest {
            target_device_id: "dev-n07-host".to_string(),
            quality: QualityPreset::Balanced,
            view_only: false,
            virtual_display: false,
            client_width: 1920,
            client_height: 1080,
            client_fps: 60,
            client_cert_pem: Some(cert_pem.clone()),
            client_unique_id: Some("uid-n07-ctrl".to_string()),
            client_name: Some("N07 Multi-Tool".to_string()),
            controller_spki_sha256: Some(expected_spki.clone()),
            requested_permissions: Some(all_tools_no_media),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_no_signal(&mut ws_host, Duration::from_millis(250)).await;

    // 3. Media session grant (`view: true`) WITH client_cert_pem MUST push SilentPairCertificate.
    let media_grant: SessionGrant = client
        .post(format!("{http_base}/api/v1/sessions"))
        .bearer_auth(&alice.access_token)
        .json(&SessionRequest {
            target_device_id: "dev-n07-host".to_string(),
            quality: QualityPreset::Original,
            view_only: true,
            virtual_display: false,
            client_width: 2560,
            client_height: 1440,
            client_fps: 60,
            client_cert_pem: Some(cert_pem.clone()),
            client_unique_id: Some("uid-n07-ctrl".to_string()),
            client_name: Some("N07 Media Controller".to_string()),
            controller_spki_sha256: Some(expected_spki),
            requested_permissions: Some(SessionPermission::view_only()),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(media_grant.allowed_permissions.view);

    match recv_signal(&mut ws_host).await {
        SignalingMessage::SilentPairCertificate {
            session_id,
            client_cert_pem,
            client_unique_id,
            client_name,
            expires_at,
        } => {
            assert_eq!(session_id, media_grant.session_id);
            assert_eq!(client_cert_pem, cert_pem.trim());
            assert_eq!(client_unique_id.as_deref(), Some("uid-n07-ctrl"));
            assert_eq!(client_name.as_deref(), Some("N07 Media Controller"));
            assert_eq!(expires_at, media_grant.expires_at);
        }
        other => panic!("expected SilentPairCertificate for media grant, got {other:?}"),
    }
}
