use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use linkpulse_proto::{
    AuthResponse, CandidateType, ConnectionCandidate, ConsumeSessionRequest,
    ConsumeSessionResponse, DeviceCapabilities, DeviceInfo, DeviceOs, DeviceRegisterPayload,
    DeviceStatus, LoginRequest, QrSessionConfirmResponse, QrSessionCreateResponse, QrSessionState,
    QrSessionStatusResponse, QualityPreset, RegisterRequest, SessionGrant, SessionRequest,
    SignalingMessage, VideoCodec, WakeDeviceResponse,
};
use linkpulse_server::{build_router, db::Database, AppState};
use tokio::net::TcpListener;
use tokio_tungstenite::{connect_async, tungstenite::Message};

async fn spawn_test_server() -> (String, String) {
    let db = Database::open_in_memory().expect("in-memory sqlite");
    let state = AppState::new(db, "test-jwt-secret-key-for-linkpulse-phase1".to_string());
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
            addr: "192.168.1.50:47989".to_string(),
            priority: 100,
        }],
        mac_address: mac.map(ToOwned::to_owned),
        allow_remote: true,
        probe_port: Some(47990),
        apollo_http_port: Some(47989),
        apollo_https_port: Some(47984),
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

    // 2. QR Login flow: create -> poll pending -> confirm -> poll confirmed + JWT (one-time)
    let qr_created: QrSessionCreateResponse = client
        .post(format!("{http_base}/api/v1/auth/qr"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let qr_pending: QrSessionStatusResponse = client
        .get(format!("{http_base}/api/v1/auth/qr/{}", qr_created.qr_id))
        .send()
        .await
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

    let qr_claimed: QrSessionStatusResponse = client
        .get(format!("{http_base}/api/v1/auth/qr/{}", qr_created.qr_id))
        .send()
        .await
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
        .send()
        .await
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
        })
        .send()
        .await
        .unwrap();
    assert_eq!(cross_res.status(), reqwest::StatusCode::NOT_FOUND);

    // Same-account SessionGrant succeeds, pushes SilentPairCertificate, and is one-time consumable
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
            client_cert_pem: Some("-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----".to_string()),
            client_unique_id: Some("0123456789abcdef".to_string()),
            client_name: Some("MacBook Pro".to_string()),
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

    // Reusing the one-time SessionGrant must fail with 401
    let replay = client
        .post(format!(
            "{http_base}/api/v1/sessions/{}/consume",
            grant.session_id
        ))
        .bearer_auth(&login_a.access_token)
        .json(&ConsumeSessionRequest { token: grant.token })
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
