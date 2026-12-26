use std::{sync::Arc, time::Duration};

use linkpulse_core::{
    storage::MemoryCredentialStore, EngineConfig, EngineEvent, LinkPulseEngine,
};
use linkpulse_proto::{DeviceStatus, QualityPreset, SessionRequest};
use linkpulse_server::{build_router, db::Database, AppState};
use tokio::net::TcpListener;

async fn spawn_control_server() -> String {
    let db = Database::open_in_memory().expect("in-memory db");
    let state = AppState::new(db, "core-e2e-jwt-secret-key-0123456789".to_string());
    let app = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

async fn wait_for_condition<F>(mut check: F, timeout: Duration)
where
    F: FnMut() -> bool,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if check() {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for expected engine condition"
        );
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
}

#[tokio::test]
async fn dual_engine_lan_discovery_rtt_offline_and_wol_e2e() {
    let server_url = spawn_control_server().await;

    let mut cfg1 = EngineConfig::new(std::env::temp_dir().join("lp-e2e-1"));
    cfg1.server_url_override = Some(server_url.clone());
    cfg1.device_name_override = Some("主控 MacBook".to_string());
    cfg1.rtt_probe_interval = Duration::from_secs(1);

    let mut cfg2 = EngineConfig::new(std::env::temp_dir().join("lp-e2e-2"));
    cfg2.server_url_override = Some(server_url.clone());
    cfg2.device_name_override = Some("被控工作站".to_string());
    cfg2.rtt_probe_interval = Duration::from_secs(1);

    let engine1 = LinkPulseEngine::start_with_store(cfg1, Arc::new(MemoryCredentialStore::default()))
        .await
        .expect("start engine1");
    let engine2 = LinkPulseEngine::start_with_store(cfg2, Arc::new(MemoryCredentialStore::default()))
        .await
        .expect("start engine2");

    // Verify local host state detects real non-empty IP and unique probe ports
    let host1 = engine1.local_host_state();
    let host2 = engine2.local_host_state();
    assert!(!host1.local_ip.is_empty());
    assert!(!host2.local_ip.is_empty());
    assert_ne!(host1.probe_port, host2.probe_port);

    // 1. Register on engine1 and login on engine2 with same account
    engine1
        .register(
            "chenmo@linkpulse.dev".to_string(),
            "supersecret".to_string(),
            Some("陈默".to_string()),
        )
        .await
        .expect("engine1 register");

    engine2
        .login("chenmo@linkpulse.dev".to_string(), "supersecret".to_string())
        .await
        .expect("engine2 login");

    let dev2_id = host2.device_id.clone();
    let mut rx2 = engine2.subscribe();

    // 2. Engine1 discovers Engine2 online with real measured LAN RTT
    wait_for_condition(
        || {
            engine1.devices().iter().any(|d| {
                d.device_id == dev2_id
                    && d.status == DeviceStatus::Online
                    && d.latency_ms.is_some()
                    && d.connection_label.contains("局域网直连")
            })
        },
        Duration::from_secs(8),
    )
    .await;

    let peer_view = engine1
        .devices()
        .into_iter()
        .find(|d| d.device_id == dev2_id)
        .unwrap();
    assert!(peer_view.latency_ms.unwrap() >= 1);

    // 3. Toggle allow_remote=false on engine2 -> reflected on engine1 & blocks SessionGrant
    engine2.set_allow_remote(false).await.unwrap();
    wait_for_condition(
        || {
            engine1
                .devices()
                .iter()
                .any(|d| d.device_id == dev2_id && !d.allow_remote)
        },
        Duration::from_secs(5),
    )
    .await;

    let req = SessionRequest {
        target_device_id: dev2_id.clone(),
        quality: QualityPreset::Original,
        view_only: false,
        virtual_display: true,
        client_width: 2560,
        client_height: 1440,
        client_fps: 120,
        client_cert_pem: Some("-----BEGIN CERTIFICATE-----\nE2E\n-----END CERTIFICATE-----".to_string()),
        client_unique_id: Some("0123456789abcdef".to_string()),
        client_name: Some("主控 MacBook".to_string()),
    };
    assert!(engine1.request_session_grant(&req).await.is_err());

    // Re-enable allow_remote -> SessionGrant + TransportLayer route succeeds
    engine2.set_allow_remote(true).await.unwrap();
    wait_for_condition(
        || {
            engine1
                .devices()
                .iter()
                .any(|d| d.device_id == dev2_id && d.allow_remote)
        },
        Duration::from_secs(5),
    )
    .await;

    let (grant, route) = engine1
        .request_session_grant(&req)
        .await
        .expect("grant should succeed");
    assert_eq!(grant.target_device_id, dev2_id);
    assert_eq!(route.transport_name, "lan-direct-v1");

    // Verify engine2 received SilentPairReceived over WS
    let mut got_silent_pair = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Ok(EngineEvent::SilentPairReceived { session_id, .. })) =
            tokio::time::timeout(Duration::from_millis(300), rx2.recv()).await
        {
            if session_id == grant.session_id {
                got_silent_pair = true;
                break;
            }
        }
    }
    assert!(got_silent_pair, "engine2 should receive SilentPairReceived");

    // 4. Shut down engine2 -> engine1 immediately observes dev2 offline
    engine2.shutdown().await;
    drop(engine2);

    wait_for_condition(
        || {
            engine1
                .devices()
                .iter()
                .any(|d| d.device_id == dev2_id && d.status == DeviceStatus::Offline)
        },
        Duration::from_secs(6),
    )
    .await;

    // 5. Trigger WOL for offline engine2 from engine1
    let wake_resp = engine1
        .wake_device(&dev2_id)
        .await
        .expect("wake_device should succeed");
    assert_eq!(wake_resp.target_device_id, dev2_id);
    assert!(!wake_resp.message.is_empty());

    engine1.shutdown().await;
}
