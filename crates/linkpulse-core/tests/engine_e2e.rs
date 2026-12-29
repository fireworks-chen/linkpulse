use std::{
    net::{IpAddr, Ipv4Addr, UdpSocket},
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use chrono::{Duration as ChronoDuration, Utc};
use linkpulse_core::{
    compute_account_hash, compute_sas_code, compute_spki_sha256_id_from_cert_pem,
    fetch_lan_host_banner, redeem_envelope_context, redeem_lan_trust_code, rtt::RttResponder,
    sas_envelope_context, storage::MemoryCredentialStore,
    AccountDirectoryProvider, AuthGateError, CoreError, DeviceRole, DiscoveredPeer, EngineConfig,
    EngineEvent, HostControlContract, HostControlError, InMemoryDiscoveryBackend, LanPairError,
    LinkPulseEngine, OtpEnvelopeCipher, RouteKind, Sha256StreamOtpCipher, TrustOrigin,
    TrustStore, TrustedHostRecord,
};
use linkpulse_proto::{
    apollo_perm_bits, AccountTrustAssertion, CandidateType, ConnectionCandidate, ConnectionState,
    DeviceInfo, DeviceOs, DeviceStatus, EngineOtpTicket, HostRuntimeStatus, HostSupportLevel,
    LanPairDecision, LanPairRequest, LanPairStatus, LanRedeemRequest, LinkPulsePermission,
    PairedEngineClient, PermissionKind, PermissionPreset, QualityPreset, RemoteAuthPolicy,
    SessionRequest, VideoCodec, DEFAULT_LINKPULSE_HTTPS_PORT, DEFAULT_LINKPULSE_HTTP_PORT,
    DEFAULT_LINKPULSE_LAN_CTRL_PORT,
};
use linkpulse_server::{build_router, db::Database, AppState};
use tokio::net::TcpListener;
use uuid::Uuid;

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

struct MockApolloHostControl {
    host_spki: String,
    clients: Mutex<Vec<PairedEngineClient>>,
}

impl MockApolloHostControl {
    fn new(host_spki: &str) -> Self {
        Self {
            host_spki: host_spki.to_string(),
            clients: Mutex::new(Vec::new()),
        }
    }

    fn simulate_second_device_default_trap(&self, uuid: &str, name: &str, spki: &str) {
        let trapped =
            LinkPulsePermission::from_apollo_bits(apollo_perm_bits::VIEW | apollo_perm_bits::LIST);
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
impl HostControlContract for MockApolloHostControl {
    async fn status(&self) -> Result<HostRuntimeStatus, HostControlError> {
        let mut status = HostRuntimeStatus::unsupported("mock full host");
        status.support_level = HostSupportLevel::FullHost;
        status.allow_remote = true;
        status.engine_installed = true;
        status.engine_running = true;
        status.host_spki_sha256 = Some(self.host_spki.clone());
        Ok(status)
    }

    async fn probe(&self, _allow_remote: bool) -> Result<HostRuntimeStatus, HostControlError> {
        self.status().await
    }

    async fn set_allow_remote(&self, _allow: bool) -> Result<HostRuntimeStatus, HostControlError> {
        self.status().await
    }

    async fn issue_engine_otp(&self, _client_name: &str) -> Result<EngineOtpTicket, HostControlError> {
        Ok(EngineOtpTicket {
            pin: "6248".to_string(),
            passphrase: "e2e-otp-passphrase".to_string(),
            expires_at: Utc::now() + ChronoDuration::seconds(180),
            host_spki_sha256: Some(self.host_spki.clone()),
        })
    }

    async fn submit_engine_pin(&self, _pin: &str, _client_name: &str) -> Result<(), HostControlError> {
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
        let entry = guard
            .iter_mut()
            .find(|c| c.uuid == uuid)
            .ok_or_else(|| HostControlError::ClientNotFound(uuid.to_string()))?;
        entry.permission = perm;
        entry.always_use_virtual_display = always_vdisp;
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

    async fn open_permission_settings(&self, _kind: PermissionKind) -> Result<(), HostControlError> {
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

    async fn list_account_devices(&self) -> Result<Vec<DeviceInfo>, CoreError> {
        Ok(Vec::new())
    }
}

#[tokio::test]
async fn dual_engine_lan_discovery_rtt_offline_and_wol_e2e() {
    let server_url = spawn_control_server().await;

    let dir1 = std::env::temp_dir().join(format!("lp-e2e-1-{}", Uuid::new_v4()));
    let dir2 = std::env::temp_dir().join(format!("lp-e2e-2-{}", Uuid::new_v4()));

    let mut cfg1 = EngineConfig::new(dir1.clone());
    cfg1.server_url_override = Some(server_url.clone());
    cfg1.device_name_override = Some("主控 MacBook".to_string());
    cfg1.rtt_probe_interval = Duration::from_secs(1);
    cfg1.lan_ctrl_port = 0;

    let mut cfg2 = EngineConfig::new(dir2.clone());
    cfg2.server_url_override = Some(server_url.clone());
    cfg2.device_name_override = Some("被控工作站".to_string());
    cfg2.rtt_probe_interval = Duration::from_secs(1);
    cfg2.lan_ctrl_port = 0;

    let engine1 =
        LinkPulseEngine::start_with_store(cfg1, Arc::new(MemoryCredentialStore::default()))
            .await
            .expect("start engine1");
    let engine2 =
        LinkPulseEngine::start_with_store(cfg2, Arc::new(MemoryCredentialStore::default()))
            .await
            .expect("start engine2");

    // Verify local host state detects real non-empty IP and unique probe ports
    let host1 = engine1.local_host_state();
    let host2 = engine2.local_host_state();
    assert!(!host1.local_ip.is_empty());
    assert!(!host2.local_ip.is_empty());
    assert_ne!(host1.probe_port, host2.probe_port);

    // 1. Register on engine1 and login on engine2 with same account
    let auth1 = engine1
        .register(
            "chenmo@linkpulse.dev".to_string(),
            "supersecret".to_string(),
            Some("陈默".to_string()),
        )
        .await
        .expect("engine1 register");
    let control_client = linkpulse_core::client::ControlClient::new(&server_url).unwrap();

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

    // 3. Toggle allow_remote=false on engine2 -> reflected on engine1 & Control Server, blocks SessionGrant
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
    {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let server_devs = control_client
                .list_devices(&auth1.access_token)
                .await
                .expect("list_devices after disable");
            if server_devs
                .iter()
                .any(|d| d.device_id == dev2_id && !d.allow_remote)
            {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for Control Server to reflect allow_remote=false"
            );
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    }

    let (e2e_client_cert_pem, _e2e_client_spki) = make_e2e_client_cert_pem(70);
    let req = SessionRequest {
        target_device_id: dev2_id.clone(),
        quality: QualityPreset::Original,
        view_only: false,
        virtual_display: true,
        client_width: 2560,
        client_height: 1440,
        client_fps: 120,
        client_cert_pem: Some(e2e_client_cert_pem),
        client_unique_id: Some("0123456789abcdef".to_string()),
        client_name: Some("主控 MacBook".to_string()),
        controller_spki_sha256: None,
        requested_permissions: None,
    };
    assert!(engine1.request_session_grant(&req).await.is_err());

    // Re-enable allow_remote -> wait for both LAN view & Control Server WS sync before SessionGrant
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
    {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let server_devs = control_client
                .list_devices(&auth1.access_token)
                .await
                .expect("list_devices after re-enable");
            if server_devs
                .iter()
                .any(|d| d.device_id == dev2_id && d.allow_remote)
            {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for Control Server to reflect allow_remote=true"
            );
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    }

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
    let _ = std::fs::remove_dir_all(&dir1);
    let _ = std::fs::remove_dir_all(&dir2);
}

#[tokio::test]
async fn lan_discovery_merges_without_account_login() {
    let dir = std::env::temp_dir().join(format!("lp-zero-acct-merge-{}", Uuid::new_v4()));
    let backend = Arc::new(InMemoryDiscoveryBackend::new());
    let peer_rtt = RttResponder::start(None).await.expect("start rtt responder");

    let mut cfg = EngineConfig::new(dir.clone());
    cfg.enable_mdns = false;
    cfg.enable_udp_discovery = false;
    cfg.enable_lan_pair_server = false;
    cfg.discovery_backend = Some(backend.clone());
    cfg.rtt_probe_interval = Duration::from_secs(60);

    let engine = LinkPulseEngine::start_with_store(cfg, Arc::new(MemoryCredentialStore::default()))
        .await
        .expect("start zero-account engine");

    // Verify no account login and no Control Server WS connection.
    let auth = engine.auth_state();
    assert!(!auth.authenticated);
    assert_eq!(auth.connection_state, ConnectionState::Disconnected);

    let trusted_spki =
        "spki-1212121212121212121212121212121212121212121212121212121212121212";
    let offline_spki =
        "spki-3434343434343434343434343434343434343434343434343434343434343434";

    engine
        .trust_store()
        .upsert_host(TrustedHostRecord {
            device_id: "win-trusted-1".to_string(),
            name: "主力工作站".to_string(),
            os: DeviceOs::Windows,
            spki_sha256: trusted_spki.to_string(),
            media_spki_sha256: None,
            origin: TrustOrigin::LanInteractive,
            last_known_addr: Some("127.0.0.1".to_string()),
            stream_http_port: Some(DEFAULT_LINKPULSE_HTTP_PORT),
            stream_https_port: Some(DEFAULT_LINKPULSE_HTTPS_PORT),
            lan_ctrl_port: Some(DEFAULT_LINKPULSE_LAN_CTRL_PORT),
            mac_address: Some("AA:BB:CC:DD:EE:11".to_string()),
            account_id: None,
            trusted_at: Utc::now(),
            last_connected_at: None,
        })
        .expect("persist trusted online host");

    engine
        .trust_store()
        .upsert_host(TrustedHostRecord {
            device_id: "win-offline-2".to_string(),
            name: "离线渲染机".to_string(),
            os: DeviceOs::Windows,
            spki_sha256: offline_spki.to_string(),
            media_spki_sha256: None,
            origin: TrustOrigin::LanOtpQr,
            last_known_addr: Some("192.168.1.99".to_string()),
            stream_http_port: Some(DEFAULT_LINKPULSE_HTTP_PORT),
            stream_https_port: Some(DEFAULT_LINKPULSE_HTTPS_PORT),
            lan_ctrl_port: Some(DEFAULT_LINKPULSE_LAN_CTRL_PORT),
            mac_address: Some("AA:BB:CC:DD:EE:22".to_string()),
            account_id: None,
            trusted_at: Utc::now(),
            last_connected_at: None,
        })
        .expect("persist trusted offline host");

    // Discover the trusted host (with matching SPKI) and a new untrusted Mac on LAN.
    backend.upsert_peer(DiscoveredPeer {
        protocol_version: 2,
        device_id: "win-trusted-rotated-id".to_string(),
        name: "主力工作站".to_string(),
        os: DeviceOs::Windows,
        arch: "x86_64".to_string(),
        role: DeviceRole::HostAndController,
        ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        host_port: DEFAULT_LINKPULSE_HTTP_PORT,
        https_port: DEFAULT_LINKPULSE_HTTPS_PORT,
        lan_ctrl_port: DEFAULT_LINKPULSE_LAN_CTRL_PORT,
        probe_port: Some(peer_rtt.port()),
        allow_remote: true,
        virtual_display: true,
        codecs: vec![VideoCodec::Hevc, VideoCodec::Av1],
        host_spki_sha256: Some(trusted_spki.to_string()),
        mac_address: Some("AA:BB:CC:DD:EE:11".to_string()),
        auth_policy: RemoteAuthPolicy::LanLocalTrust,
        account_hash: None,
        candidate: ConnectionCandidate {
            candidate_type: CandidateType::LanIpv4,
            addr: format!("127.0.0.1:{DEFAULT_LINKPULSE_HTTP_PORT}"),
            priority: 110,
        },
        rtt_ms: None,
        last_seen: Utc::now(),
    });

    backend.upsert_peer(DiscoveredPeer {
        protocol_version: 2,
        device_id: "mac-nearby-3".to_string(),
        name: "附近 MacBook".to_string(),
        os: DeviceOs::Macos,
        arch: "aarch64".to_string(),
        role: DeviceRole::HostAndController,
        ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 77)),
        host_port: DEFAULT_LINKPULSE_HTTP_PORT,
        https_port: DEFAULT_LINKPULSE_HTTPS_PORT,
        lan_ctrl_port: DEFAULT_LINKPULSE_LAN_CTRL_PORT,
        probe_port: None,
        allow_remote: true,
        virtual_display: false,
        codecs: vec![VideoCodec::Hevc, VideoCodec::H264],
        host_spki_sha256: Some(
            "spki-5656565656565656565656565656565656565656565656565656565656565656".to_string(),
        ),
        mac_address: None,
        auth_policy: RemoteAuthPolicy::LanLocalTrust,
        account_hash: None,
        candidate: ConnectionCandidate {
            candidate_type: CandidateType::LanIpv4,
            addr: format!("192.168.1.77:{DEFAULT_LINKPULSE_HTTP_PORT}"),
            priority: 110,
        },
        rtt_ms: None,
        last_seen: Utc::now(),
    });

    // refresh_devices works without login and measures real RTT for LAN peers!
    let list = engine
        .refresh_devices()
        .await
        .expect("refresh_devices must succeed without login");
    assert_eq!(list.len(), 3);

    let views = engine.device_views();
    assert_eq!(views[0].device.device_id, "win-trusted-1");
    assert!(views[0].is_trusted);
    assert!(views[0].discovered_on_lan);
    assert_eq!(views[0].device.status, DeviceStatus::Online);
    assert!(views[0].device.latency_ms.is_some());
    assert!(views[0].device.connection_label.contains("局域网直连"));

    assert_eq!(views[1].device.device_id, "mac-nearby-3");
    assert!(!views[1].is_trusted);
    assert!(views[1].discovered_on_lan);
    assert_eq!(views[1].device.status, DeviceStatus::Online);

    assert_eq!(views[2].device.device_id, "win-offline-2");
    assert!(views[2].is_trusted);
    assert!(!views[2].discovered_on_lan);
    assert_eq!(views[2].device.status, DeviceStatus::Offline);

    // prepare_lan_route works without any account JWT!
    let route = engine
        .prepare_lan_route("win-trusted-1")
        .await
        .expect("prepare_lan_route must succeed without login");
    assert_eq!(route.dial_host, "127.0.0.1");
    assert_eq!(route.stream_http_port, DEFAULT_LINKPULSE_HTTP_PORT);
    assert_eq!(route.stream_https_port, DEFAULT_LINKPULSE_HTTPS_PORT);
    assert_eq!(route.lan_ctrl_port, DEFAULT_LINKPULSE_LAN_CTRL_PORT);
    assert_eq!(route.kind, RouteKind::LanDirect);
    assert!(!route.is_remote);
    assert_eq!(route.mtu_packet_size, 1392);

    engine.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn offline_trusted_host_wol_without_account_or_server() {
    let dir = std::env::temp_dir().join(format!("lp-zero-acct-wol-{}", Uuid::new_v4()));
    let mut cfg = EngineConfig::new(dir.clone());
    cfg.enable_mdns = false;
    cfg.enable_udp_discovery = false;
    cfg.enable_lan_pair_server = false;

    let engine = LinkPulseEngine::start_with_store(cfg, Arc::new(MemoryCredentialStore::default()))
        .await
        .expect("start engine");

    engine
        .trust_store()
        .upsert_host(TrustedHostRecord {
            device_id: "offline-workstation".to_string(),
            name: "离线工作站".to_string(),
            os: DeviceOs::Windows,
            spki_sha256: "spki-7878787878787878787878787878787878787878787878787878787878787878"
                .to_string(),
            media_spki_sha256: None,
            origin: TrustOrigin::LanInteractive,
            last_known_addr: Some("192.168.1.44".to_string()),
            stream_http_port: Some(DEFAULT_LINKPULSE_HTTP_PORT),
            stream_https_port: Some(DEFAULT_LINKPULSE_HTTPS_PORT),
            lan_ctrl_port: Some(DEFAULT_LINKPULSE_LAN_CTRL_PORT),
            mac_address: Some("DE:AD:BE:EF:42:99".to_string()),
            account_id: None,
            trusted_at: Utc::now(),
            last_connected_at: None,
        })
        .expect("save offline trusted host");

    // 1. Verify exact 102-byte magic packet delivered via wake_device_to without login.
    let rx = UdpSocket::bind("127.0.0.1:0").expect("bind udp listener");
    rx.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let target_addr = rx.local_addr().unwrap();

    let mut events = engine.subscribe();
    let directed = engine
        .wake_device_to("offline-workstation", target_addr)
        .expect("directed WOL without login");
    assert_eq!(directed.mac_address.as_deref(), Some("DE:AD:BE:EF:42:99"));
    assert_eq!(directed.relayed_agents, 0);

    let mut buf = [0u8; 128];
    let (len, _) = rx.recv_from(&mut buf).expect("receive WOL magic packet");
    assert_eq!(len, 102);
    assert_eq!(&buf[..6], &[0xFF; 6]);
    for chunk in buf[6..102].chunks_exact(6) {
        assert_eq!(chunk, &[0xDE, 0xAD, 0xBE, 0xEF, 0x42, 0x99]);
    }

    let ev = tokio::time::timeout(Duration::from_secs(1), events.recv())
        .await
        .expect("wol event timeout")
        .expect("wol event");
    assert!(matches!(
        ev,
        EngineEvent::WolExecuted {
            target_device_id,
            mac_address,
        } if target_device_id == "offline-workstation" && mac_address == "DE:AD:BE:EF:42:99"
    ));

    // 2. Verify async wake_device() also succeeds without login or Control Server.
    let broadcast_resp = engine
        .wake_device("offline-workstation")
        .await
        .expect("zero-account broadcast wake_device must succeed");
    assert_eq!(broadcast_resp.target_device_id, "offline-workstation");
    assert_eq!(
        broadcast_resp.mac_address.as_deref(),
        Some("DE:AD:BE:EF:42:99")
    );
    assert_eq!(broadcast_resp.relayed_agents, 0);

    engine.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

fn der_tlv_e2e(tag: u8, value: &[u8]) -> Vec<u8> {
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

fn base64_encode_e2e(input: &[u8]) -> String {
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

fn make_e2e_client_cert_pem(seed: u8) -> (String, String) {
    let spki_alg = der_tlv_e2e(
        0x30,
        &[
            0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00,
        ],
    );
    let mut key_bits = vec![0x00u8];
    key_bits.extend((0u8..140u8).map(|i| i.wrapping_mul(19).wrapping_add(seed)));
    let spki_bits = der_tlv_e2e(0x03, &key_bits);
    let mut spki_inner = Vec::new();
    spki_inner.extend_from_slice(&spki_alg);
    spki_inner.extend_from_slice(&spki_bits);
    let spki_der = der_tlv_e2e(0x30, &spki_inner);

    let v3_int = der_tlv_e2e(0x02, &[0x02]);
    let mut tbs_body = Vec::new();
    tbs_body.extend_from_slice(&der_tlv_e2e(0xA0, &v3_int));
    tbs_body.extend_from_slice(&der_tlv_e2e(0x02, &[0x01, seed.max(1)]));
    let sig_alg = der_tlv_e2e(
        0x30,
        &[
            0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00,
        ],
    );
    tbs_body.extend_from_slice(&sig_alg);
    let cn_name = der_tlv_e2e(
        0x30,
        &der_tlv_e2e(
            0x31,
            &der_tlv_e2e(
                0x30,
                &[0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x03, b'E', b'2', b'E'],
            ),
        ),
    );
    tbs_body.extend_from_slice(&cn_name);
    let validity = der_tlv_e2e(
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

    let tbs_seq = der_tlv_e2e(0x30, &tbs_body);
    let sig_bits = der_tlv_e2e(0x03, &[0x00, 0xAB, 0xCD, 0xEF, seed]);
    let mut cert_body = Vec::new();
    cert_body.extend_from_slice(&tbs_seq);
    cert_body.extend_from_slice(&sig_alg);
    cert_body.extend_from_slice(&sig_bits);
    let cert_der = der_tlv_e2e(0x30, &cert_body);

    let b64 = base64_encode_e2e(&cert_der);
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).unwrap());
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    let spki = compute_spki_sha256_id_from_cert_pem(&pem).expect("compute e2e cert spki");
    (pem, spki)
}

#[tokio::test]
async fn lan_sas_pair_48191_and_permission_promotion_e2e() {
    use linkpulse_core::foundation::tls::generate_self_signed_identity;
    use linkpulse_core::lan_pair::{
        fetch_lan_host_banner_pinned, poll_lan_pair_status_pinned, request_lan_pair_pinned,
    };

    let dir = std::env::temp_dir().join(format!("lp-sas-e2e-{}", Uuid::new_v4()));
    let host_tls_id =
        generate_self_signed_identity("host-sas-e2e", &["localhost", "127.0.0.1"]).unwrap();
    let host_spki = host_tls_id.spki_sha256.clone();
    let (client_cert_pem, client_spki) = make_e2e_client_cert_pem(71);
    let mock_host = Arc::new(MockApolloHostControl::new(&host_spki));

    let mut cfg = EngineConfig::new(dir.clone());
    cfg.enable_mdns = false;
    cfg.enable_udp_discovery = false;
    cfg.lan_ctrl_port = 0;
    cfg.host_control = mock_host.clone();
    cfg.host_spki_sha256 = Some(host_spki.clone());
    cfg.lan_pair_tls_identity = Some(host_tls_id);

    let host_engine =
        LinkPulseEngine::start_with_store(cfg, Arc::new(MemoryCredentialStore::default()))
            .await
            .expect("start host engine");
    assert!(host_engine.is_lan_pair_tls_enabled());
    let ctrl_port = host_engine.lan_ctrl_port().expect("lan pair server active");
    let mut host_events = host_engine.subscribe();

    // 1. Controller queries GET /lp/v1/info over TLS 1.3 + SPKI pinning.
    let banner = fetch_lan_host_banner_pinned("127.0.0.1", ctrl_port, &host_spki)
        .await
        .expect("fetch host banner over TLS 1.3");
    assert_eq!(banner.host_spki_sha256, host_spki);
    assert_eq!(banner.auth_policy, RemoteAuthPolicy::LanLocalTrust);
    assert_eq!(banner.stream_http_port, DEFAULT_LINKPULSE_HTTP_PORT);

    // 2. Controller submits Track A SAS pair request (server mints authoritative request_id).
    let client_req_id = Uuid::new_v4();
    let req = LanPairRequest {
        request_id: client_req_id,
        client_device_id: "mac-ctrl-e2e".to_string(),
        client_name: "MacBook Pro E2E".to_string(),
        client_os: DeviceOs::Macos,
        client_spki_sha256: client_spki.clone(),
        client_cert_pem,
        client_nonce: "nonce-client-e2e".to_string(),
        requested_permission: PermissionPreset::FullControl,
        account_assertion: None,
    };
    let req_resp = request_lan_pair_pinned("127.0.0.1", ctrl_port, &host_spki, &req)
        .await
        .expect("request lan pair over TLS 1.3");
    assert_eq!(req_resp.status, LanPairStatus::Pending);
    assert_ne!(req_resp.request_id, client_req_id);
    let server_req_id = req_resp.request_id;

    let expected_sas = compute_sas_code(
        &client_spki,
        &host_spki,
        &req.client_nonce,
        &req_resp.host_nonce,
    );
    assert_eq!(req_resp.sas_code, expected_sas);

    // 3. Host receives EngineEvent::LanPairIncoming with identical deterministic SAS
    let mut got_incoming = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Ok(EngineEvent::LanPairIncoming {
            request_id,
            sas_code,
            ..
        })) = tokio::time::timeout(Duration::from_millis(300), host_events.recv()).await
        {
            if request_id == server_req_id {
                assert_eq!(sas_code, expected_sas);
                got_incoming = true;
                break;
            }
        }
    }
    assert!(got_incoming, "host should emit EngineEvent::LanPairIncoming");

    // 4. Host approves with FullControl -> controller polls & decrypts OTP envelope
    host_engine
        .respond_lan_pair(server_req_id, LanPairDecision::ApproveFullControl)
        .await
        .expect("approve lan pair");

    let polled = poll_lan_pair_status_pinned("127.0.0.1", ctrl_port, &host_spki, server_req_id)
        .await
        .expect("poll status over TLS 1.3");
    assert_eq!(polled.status, LanPairStatus::Approved);
    assert_eq!(
        polled.granted_permission,
        Some(LinkPulsePermission::full_control())
    );
    let envelope = polled.otp_envelope.expect("encrypted otp envelope");
    let ctx = sas_envelope_context(
        server_req_id,
        &req.client_nonce,
        &req_resp.host_nonce,
        &host_spki,
    );
    let otp = Sha256StreamOtpCipher::new()
        .open(&envelope, &client_spki, &ctx)
        .expect("open otp envelope");
    assert_eq!(otp.pin, "6248");
    assert_eq!(otp.passphrase, "e2e-otp-passphrase");

    // 5. Simulate Apollo 2nd-device `view|list` trap and promote to FullControl
    mock_host.simulate_second_device_default_trap(
        "apollo-dev-2",
        "MacBook Pro E2E",
        &client_spki,
    );
    let promoted = host_engine
        .promote_paired_client_permission(&client_spki, None)
        .await
        .expect("promote permission");
    assert_eq!(promoted, Some(LinkPulsePermission::full_control()));

    let engine_clients = mock_host.list_clients().await.unwrap();
    assert_eq!(engine_clients[0].permission, LinkPulsePermission::full_control());
    assert_eq!(
        host_engine
            .trust_store()
            .get_controller_by_spki(&client_spki)
            .and_then(|c| c.engine_client_uuid),
        Some("apollo-dev-2".to_string())
    );

    host_engine.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn lan_qr_trust_code_redeem_and_three_strike_lockout_e2e() {
    use linkpulse_core::lan_pair::parse_pair_qr_uri;

    let dir = std::env::temp_dir().join(format!("lp-qr-e2e-{}", Uuid::new_v4()));
    let (client_cert_pem, client_spki) = make_e2e_client_cert_pem(72);
    let mock_host = Arc::new(MockApolloHostControl::new(
        "spki-9999999999999999999999999999999999999999999999999999999999999999",
    ));

    let mut cfg = EngineConfig::new(dir.clone());
    cfg.enable_mdns = false;
    cfg.enable_udp_discovery = false;
    cfg.lan_ctrl_port = 0;
    cfg.host_control = mock_host;

    let engine = LinkPulseEngine::start_with_store(cfg, Arc::new(MemoryCredentialStore::default()))
        .await
        .expect("start engine");
    assert!(engine.is_lan_pair_tls_enabled());
    let ctrl_port = engine.lan_ctrl_port().expect("lan ctrl port");
    let tls_host_spki = engine.lan_pair_tls_spki().expect("auto-generated TLS SPKI");

    // 1. Issue 6-digit code & trigger 3-strike lockout with wrong codes (all over TLS 1.3 + SPKI pinning)
    let ticket = engine
        .create_lan_trust_code(PermissionPreset::ViewOnly)
        .expect("create trust code");
    assert_eq!(ticket.code.len(), 6);
    assert!(ticket.qr_uri.starts_with("linkpulse://pair?"));
    let parsed_qr = parse_pair_qr_uri(&ticket.qr_uri).expect("parse QR URI");
    assert_eq!(parsed_qr.host_spki_sha256, tls_host_spki);

    let wrong = if ticket.code == "111111" {
        "222222"
    } else {
        "111111"
    };
    let make_req = |code: String| LanRedeemRequest {
        code,
        client_device_id: "ipad-ctrl".to_string(),
        client_name: "iPad Pro".to_string(),
        client_os: DeviceOs::Ios,
        client_spki_sha256: client_spki.clone(),
        client_cert_pem: client_cert_pem.clone(),
        account_assertion: None,
    };

    assert!(matches!(
        redeem_lan_trust_code("127.0.0.1", ctrl_port, &tls_host_spki, &make_req(wrong.to_string())).await,
        Err(LanPairError::InvalidTrustCode)
    ));
    assert!(matches!(
        redeem_lan_trust_code("127.0.0.1", ctrl_port, &tls_host_spki, &make_req(wrong.to_string())).await,
        Err(LanPairError::InvalidTrustCode)
    ));
    assert!(matches!(
        redeem_lan_trust_code("127.0.0.1", ctrl_port, &tls_host_spki, &make_req(wrong.to_string())).await,
        Err(LanPairError::RateLimited)
    ));
    assert!(matches!(
        redeem_lan_trust_code("127.0.0.1", ctrl_port, &tls_host_spki, &make_req(ticket.code.clone())).await,
        Err(LanPairError::RateLimited)
    ));

    // 2. Host explicitly issues a fresh trust code -> valid formatted redeem succeeds over TLS 1.3!
    let fresh = engine
        .create_lan_trust_code(PermissionPreset::ViewOnly)
        .expect("reissue fresh trust code");
    let dashed = format!("{}-{}", &fresh.code[..3], &fresh.code[3..]);
    let redeemed = redeem_lan_trust_code("127.0.0.1", ctrl_port, &tls_host_spki, &make_req(dashed))
        .await
        .expect("redeem fresh code");
    assert_eq!(redeemed.granted_permission, LinkPulsePermission::view_only());

    let ctx = redeem_envelope_context(&fresh.code, &tls_host_spki);
    let otp = Sha256StreamOtpCipher::new()
        .open(&redeemed.otp_envelope, &client_spki, &ctx)
        .expect("decrypt redeem otp");
    assert_eq!(otp.pin, "6248");

    engine.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

async fn start_policy_engine(
    dir: &std::path::Path,
    policy: RemoteAuthPolicy,
) -> Arc<LinkPulseEngine> {
    let mut cfg = EngineConfig::new(dir.to_path_buf());
    cfg.enable_mdns = false;
    cfg.enable_udp_discovery = false;
    cfg.enable_lan_pair_server = false;
    cfg.auth_policy = policy;
    LinkPulseEngine::start_with_store(cfg, Arc::new(MemoryCredentialStore::default()))
        .await
        .expect("start engine for auth policy test")
}

#[tokio::test]
async fn fresh_install_persists_configured_auth_policy() {
    let dir = std::env::temp_dir().join(format!("lp-policy-fresh-{}", Uuid::new_v4()));
    let preferred = RemoteAuthPolicy::SameAccountPreferred;
    let engine = start_policy_engine(&dir, preferred).await;
    assert_eq!(engine.auth_policy(), preferred);
    assert_eq!(TrustStore::open(&dir).unwrap().auth_policy(), preferred);
    engine.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn fresh_install_requires_durable_auth_policy() {
    let dir = std::env::temp_dir().join(format!("lp-policy-blocked-{}", Uuid::new_v4()));
    std::fs::write(&dir, b"blocked").unwrap();
    assert!(!TrustStore::open(&dir).unwrap().path().exists());
    let mut cfg = EngineConfig::new(dir.clone());
    cfg.enable_mdns = false;
    cfg.enable_udp_discovery = false;
    cfg.enable_lan_pair_server = false;
    cfg.auth_policy = RemoteAuthPolicy::SameAccountRequired;
    let result =
        LinkPulseEngine::start_with_store(cfg, Arc::new(MemoryCredentialStore::default())).await;
    std::fs::remove_file(&dir).unwrap();
    assert!(matches!(
        result,
        Err(CoreError::TrustStore(linkpulse_core::TrustStoreError::Io(_)))
    ));
}

#[tokio::test]
async fn saved_auth_policy_survives_restart_with_different_config() {
    use RemoteAuthPolicy::{LanLocalTrust, SameAccountPreferred, SameAccountRequired};

    for (saved, configured) in [
        (SameAccountRequired, SameAccountPreferred),
        (LanLocalTrust, SameAccountPreferred),
        (SameAccountPreferred, LanLocalTrust),
    ] {
        let dir = std::env::temp_dir().join(format!("lp-policy-restart-{}", Uuid::new_v4()));
        let engine = start_policy_engine(&dir, configured).await;
        engine.set_auth_policy(saved).unwrap();
        engine.shutdown().await;
        drop(engine);
        assert_eq!(TrustStore::open(&dir).unwrap().auth_policy(), saved);

        let restarted = start_policy_engine(&dir, configured).await;
        assert_eq!(restarted.auth_policy(), saved, "boot config {configured:?}");
        assert_eq!(TrustStore::open(&dir).unwrap().auth_policy(), saved);
        restarted.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[tokio::test]
async fn auth_policy_same_account_required_blocks_unauthenticated_lan_e2e() {
    use linkpulse_core::foundation::tls::generate_self_signed_identity;
    use linkpulse_core::lan_pair::request_lan_pair_pinned;

    let dir = std::env::temp_dir().join(format!("lp-same-acct-e2e-{}", Uuid::new_v4()));
    let host_tls_id =
        generate_self_signed_identity("host-strict-e2e", &["localhost", "127.0.0.1"]).unwrap();
    let host_spki = host_tls_id.spki_sha256.clone();
    let (client_cert_pem, client_spki) = make_e2e_client_cert_pem(73);
    let mock_host = Arc::new(MockApolloHostControl::new(&host_spki));
    let provider = Arc::new(MockAccountProvider {
        local_account_id: "user-alice".to_string(),
        expected_signature: "sig-ok".to_string(),
    });

    let mut cfg = EngineConfig::new(dir.clone());
    cfg.enable_mdns = false;
    cfg.enable_udp_discovery = false;
    cfg.lan_ctrl_port = 0;
    cfg.auth_policy = RemoteAuthPolicy::SameAccountRequired;
    cfg.host_control = mock_host;
    cfg.host_spki_sha256 = Some(host_spki.clone());
    cfg.lan_pair_tls_identity = Some(host_tls_id);
    cfg.account_provider = Some(provider);

    let engine = LinkPulseEngine::start_with_store(cfg, Arc::new(MemoryCredentialStore::default()))
        .await
        .expect("start strict host engine");
    assert_eq!(engine.auth_policy(), RemoteAuthPolicy::SameAccountRequired);
    assert!(engine.is_lan_pair_tls_enabled());
    let ctrl_port = engine.lan_ctrl_port().expect("lan ctrl port");

    let ticket = engine
        .create_lan_trust_code(PermissionPreset::FullControl)
        .expect("create trust code");

    // 1. Unauthenticated Track A pair request is blocked (HTTP 403).
    let base_req = LanPairRequest {
        request_id: Uuid::new_v4(),
        client_device_id: "mac-strict".to_string(),
        client_name: "Mac Strict".to_string(),
        client_os: DeviceOs::Macos,
        client_spki_sha256: client_spki.clone(),
        client_cert_pem: client_cert_pem.clone(),
        client_nonce: "nonce-strict".to_string(),
        requested_permission: PermissionPreset::FullControl,
        account_assertion: None,
    };
    assert!(matches!(
        request_lan_pair_pinned("127.0.0.1", ctrl_port, &host_spki, &base_req).await,
        Err(LanPairError::Remote { status: 403, .. })
    ));

    // 2. Unauthenticated Track B redeem is ALSO blocked (HTTP 403).
    let unauth_redeem = LanRedeemRequest {
        code: ticket.code,
        client_device_id: "mac-strict".to_string(),
        client_name: "Mac Strict".to_string(),
        client_os: DeviceOs::Macos,
        client_spki_sha256: client_spki.clone(),
        client_cert_pem,
        account_assertion: None,
    };
    assert!(matches!(
        redeem_lan_trust_code("127.0.0.1", ctrl_port, &host_spki, &unauth_redeem).await,
        Err(LanPairError::Remote { status: 403, .. })
    ));

    // 3. Different account assertion is rejected (HTTP 403) without leaking account IDs.
    let now = Utc::now();
    let bob_req = LanPairRequest {
        request_id: Uuid::new_v4(),
        account_assertion: Some(AccountTrustAssertion {
            issuer: "https://control.linkpulse.local".to_string(),
            account_id: "user-bob".to_string(),
            account_hash: compute_account_hash("user-bob"),
            client_device_id: "mac-strict".to_string(),
            client_spki_sha256: client_spki.clone(),
            target_device_id: None,
            issued_at: now - ChronoDuration::seconds(5),
            expires_at: now + ChronoDuration::minutes(5),
            signature: "sig-ok".to_string(),
        }),
        ..base_req.clone()
    };
    assert!(matches!(
        request_lan_pair_pinned("127.0.0.1", ctrl_port, &host_spki, &bob_req).await,
        Err(LanPairError::Remote { status: 403, .. })
    ));

    // 4. Verified same-account assertion auto-approves immediately!
    let alice_req = LanPairRequest {
        request_id: Uuid::new_v4(),
        account_assertion: Some(AccountTrustAssertion {
            issuer: "https://control.linkpulse.local".to_string(),
            account_id: "user-alice".to_string(),
            account_hash: compute_account_hash("user-alice"),
            client_device_id: "mac-strict".to_string(),
            client_spki_sha256: client_spki,
            target_device_id: None,
            issued_at: now - ChronoDuration::seconds(5),
            expires_at: now + ChronoDuration::minutes(5),
            signature: "sig-ok".to_string(),
        }),
        ..base_req
    };
    let approved = request_lan_pair_pinned("127.0.0.1", ctrl_port, &host_spki, &alice_req)
        .await
        .expect("same-account assertion should be approved");
    assert_eq!(approved.status, LanPairStatus::Approved);
    assert!(approved.otp_envelope.is_some());

    engine.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn controller_only_role_never_broadcasts_or_opens_lan_pair_port() {
    let dir = std::env::temp_dir().join(format!("lp-ctrl-only-{}", Uuid::new_v4()));
    let backend = Arc::new(InMemoryDiscoveryBackend::new());

    let mut cfg = EngineConfig::new(dir.clone());
    cfg.role = DeviceRole::ControllerOnly;
    cfg.enable_mdns = false;
    cfg.enable_udp_discovery = false;
    cfg.discovery_backend = Some(backend.clone());

    let engine = LinkPulseEngine::start_with_store(cfg, Arc::new(MemoryCredentialStore::default()))
        .await
        .expect("start controller-only engine");

    assert_eq!(engine.device_role(), DeviceRole::ControllerOnly);
    assert!(engine.lan_ctrl_port().is_none());
    assert!(backend.last_announcement().is_none());
    assert!(engine.create_lan_trust_code(PermissionPreset::FullControl).is_err());

    engine.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn controller_only_never_binds_rtt_responder_and_host_multiplexes_udp_48192_e2e() {
    let ctrl_dir = std::env::temp_dir().join(format!("lp-ctrl-nortt-{}", Uuid::new_v4()));
    let mut ctrl_cfg = EngineConfig::new(ctrl_dir.clone());
    ctrl_cfg.role = DeviceRole::ControllerOnly;
    ctrl_cfg.enable_mdns = false;
    ctrl_cfg.enable_udp_discovery = true;
    ctrl_cfg.udp_discovery_port = 0;
    ctrl_cfg.enable_lan_pair_server = false;

    let ctrl_engine =
        LinkPulseEngine::start_with_store(ctrl_cfg, Arc::new(MemoryCredentialStore::default()))
            .await
            .expect("start controller-only engine");
    assert_eq!(
        ctrl_engine.local_host_state().probe_port,
        0,
        "ControllerOnly must not expose or bind any RTT responder port"
    );

    let host_dir = std::env::temp_dir().join(format!("lp-host-rtt48192-{}", Uuid::new_v4()));
    let mut host_cfg = EngineConfig::new(host_dir.clone());
    host_cfg.role = DeviceRole::HostAndController;
    host_cfg.enable_mdns = false;
    host_cfg.enable_udp_discovery = true;
    host_cfg.enable_lan_pair_server = false;

    let host_engine =
        LinkPulseEngine::start_with_store(host_cfg, Arc::new(MemoryCredentialStore::default()))
            .await
            .expect("start host engine");
    let host_probe_port = host_engine.local_host_state().probe_port;
    assert_ne!(host_probe_port, 0);
    assert_ne!(
        host_probe_port, 47990,
        "legacy UDP 47990 must be completely removed"
    );

    // Probing host_probe_port directly gets an RTT echo over the multiplexed UDP discovery socket.
    let target = std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, host_probe_port));
    let rtt = linkpulse_core::rtt::measure_udp_rtt(target, Duration::from_millis(500)).await;
    assert!(
        rtt.is_some(),
        "HostAndController must answer RTT probes on its multiplexed UDP discovery socket"
    );

    ctrl_engine.shutdown().await;
    host_engine.shutdown().await;
    let _ = std::fs::remove_dir_all(&ctrl_dir);
    let _ = std::fs::remove_dir_all(&host_dir);
}

#[tokio::test]
async fn engine_secret_vault_jwt_and_unified_virtual_mesh_route_e2e() {
    let server_url = spawn_control_server().await;
    let dir = std::env::temp_dir().join(format!("lp-vault-route-e2e-{}", Uuid::new_v4()));
    let vault = Arc::new(linkpulse_core::trust_store::InMemorySecretVault::new());

    let mut cfg = EngineConfig::new(dir.clone());
    cfg.server_url_override = Some(server_url);
    cfg.enable_mdns = false;
    cfg.enable_udp_discovery = false;
    cfg.enable_lan_pair_server = false;
    cfg.secret_vault = Some(vault.clone());

    let engine = LinkPulseEngine::start(cfg).await.expect("start engine with vault");
    let auth = engine
        .register(
            "vault-e2e@linkpulse.dev".to_string(),
            "supersecret".to_string(),
            Some("Vault E2E".to_string()),
        )
        .await
        .expect("register");

    // 1. JWT must be stored in SecretVault and NEVER written plaintext to linkpulse_state.json.
    let state_json = std::fs::read_to_string(dir.join("linkpulse_state.json"))
        .expect("read linkpulse_state.json");
    assert!(
        !state_json.contains(&auth.access_token),
        "JWT must never appear in linkpulse_state.json when SecretVault is configured"
    );
    assert!(
        linkpulse_core::SecretVault::get_secret(
            vault.as_ref(),
            linkpulse_core::storage::ACCESS_TOKEN_VAULT_KEY
        )
        .expect("read vault")
        .is_some()
    );

    // 2. UnifiedRouteSelector routes Tailscale/WireGuard/EasyTier virtual mesh hosts cleanly.
    engine
        .trust_store()
        .upsert_host(TrustedHostRecord {
            device_id: "remote-tailscale-host".to_string(),
            name: "异地 Tailscale 工作站".to_string(),
            os: DeviceOs::Windows,
            spki_sha256: "spki-efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef"
                .to_string(),
            media_spki_sha256: None,
            origin: TrustOrigin::LanInteractive,
            last_known_addr: Some("100.88.10.20".to_string()),
            stream_http_port: Some(DEFAULT_LINKPULSE_HTTP_PORT),
            stream_https_port: Some(DEFAULT_LINKPULSE_HTTPS_PORT),
            lan_ctrl_port: Some(DEFAULT_LINKPULSE_LAN_CTRL_PORT),
            mac_address: None,
            account_id: None,
            trusted_at: Utc::now(),
            last_connected_at: None,
        })
        .expect("upsert virtual mesh host");

    let prepared = engine
        .prepare_route("remote-tailscale-host")
        .await
        .expect("prepare route for virtual mesh host");
    assert_eq!(prepared.dial_host, "100.88.10.20");
    assert_eq!(prepared.kind, RouteKind::P2pTunnel);
    assert!(prepared.is_remote);
    assert_eq!(prepared.mtu_packet_size, 1024);

    // 3. Real ControlServerAccountDirectory is automatically wired inside LinkPulseEngine.
    let acct_provider = engine
        .account_provider()
        .expect("ControlServerAccountDirectory should be wired automatically");
    assert_eq!(
        acct_provider.current_account_id().await.as_deref(),
        Some(auth.user.user_id.as_str())
    );

    // 4. End-to-end SessionGrant issuance + one-time consume_session_grant + DefaultSessionAuthority intersection & revoke.
    let host_dir = std::env::temp_dir().join(format!("lp-vault-host-e2e-{}", Uuid::new_v4()));
    let mut host_cfg = EngineConfig::new(host_dir.clone());
    host_cfg.server_url_override = Some(engine.server_url());
    host_cfg.enable_mdns = false;
    host_cfg.enable_udp_discovery = false;
    host_cfg.enable_lan_pair_server = false;
    let host_engine =
        LinkPulseEngine::start_with_store(host_cfg, Arc::new(MemoryCredentialStore::default()))
            .await
            .expect("start host engine");
    host_engine
        .login(
            "vault-e2e@linkpulse.dev".to_string(),
            "supersecret".to_string(),
        )
        .await
        .expect("host login");
    let host_id = host_engine.local_host_state().device_id;

    wait_for_condition(
        || {
            engine
                .devices()
                .iter()
                .any(|d| d.device_id == host_id && d.status == DeviceStatus::Online)
        },
        Duration::from_secs(6),
    )
    .await;

    let ctrl_spki = "spki-abababababababababababababababababababababababababababababababab";
    let grant_req = SessionRequest {
        target_device_id: host_id.clone(),
        quality: QualityPreset::Balanced,
        view_only: false,
        virtual_display: false,
        client_width: 1920,
        client_height: 1080,
        client_fps: 60,
        client_cert_pem: None,
        client_unique_id: None,
        client_name: Some("Vault Controller".to_string()),
        controller_spki_sha256: Some(ctrl_spki.to_string()),
        requested_permissions: Some(linkpulse_proto::SessionPermission {
            view: true,
            input: true,
            tools: linkpulse_proto::ToolPermission {
                clipboard_read: true,
                clipboard_write: false,
                file_upload: true,
                file_download: false,
                terminal: true,
                port_mapping: false,
            },
        }),
    };
    let (grant, prepared_grant_route) = engine
        .request_session_grant_prepared(&grant_req)
        .await
        .expect("request_session_grant_prepared");
    assert_eq!(prepared_grant_route.kind, RouteKind::LanDirect);

    // Host consumes the one-time grant against real Control Server; replay must be rejected.
    let consume_req = linkpulse_proto::ConsumeSessionRequest {
        token: grant.token.clone(),
        controller_spki_sha256: Some(ctrl_spki.to_string()),
    };
    let consumed = host_engine
        .consume_session_grant(grant.session_id, &consume_req)
        .await
        .expect("first consume_session_grant should succeed");
    assert!(consumed.valid);
    assert_eq!(consumed.target_device_id, host_id);
    assert!(
        host_engine
            .consume_session_grant(grant.session_id, &consume_req)
            .await
            .is_err(),
        "replaying a consumed SessionGrant must fail"
    );

    // Host DefaultSessionAuthority enforces requested ∩ trust_cap ∩ grant_scope and atomic revoke.
    host_engine
        .trust_store()
        .upsert_controller_with_tools(
            linkpulse_core::TrustedControllerRecord {
                client_device_id: engine.local_host_state().device_id,
                client_name: "Vault Controller".to_string(),
                client_os: DeviceOs::Windows,
                client_spki_sha256: ctrl_spki.to_string(),
                engine_client_uuid: None,
                permission: LinkPulsePermission::full_control(),
                always_use_virtual_display: false,
                origin: TrustOrigin::LanInteractive,
                account_id: None,
                trusted_at: Utc::now() - ChronoDuration::seconds(5),
                last_seen_at: None,
            },
            linkpulse_proto::ToolPermission {
                clipboard_read: true,
                clipboard_write: true,
                file_upload: false,
                file_download: false,
                terminal: false,
                port_mapping: false,
            },
        )
        .expect("seed host trust cap");

    use linkpulse_core::foundation::{SessionAuthRequest, SessionAuthority};
    let authority = host_engine.session_authority();
    let decision = authority
        .authorize(SessionAuthRequest {
            session_id: grant.session_id,
            controller_device_id: engine.local_host_state().device_id,
            controller_spki_sha256: ctrl_spki.to_string(),
            target_device_id: host_id.clone(),
            requested_permissions: linkpulse_proto::SessionPermission {
                view: true,
                input: true,
                tools: linkpulse_proto::ToolPermission::all_enabled(),
            },
            grant: Some(grant.clone()),
            grant_token: None,
            account_assertion: None,
            now: Utc::now(),
        })
        .await
        .expect("authorize intersected permissions");
    assert!(decision.allowed);
    assert!(decision.effective_permissions.view);
    assert!(decision.effective_permissions.input);
    assert!(decision.effective_permissions.tools.clipboard_read);
    assert!(!decision.effective_permissions.tools.clipboard_write);
    assert!(!decision.effective_permissions.tools.file_upload);
    assert!(!decision.effective_permissions.tools.terminal);

    authority
        .revoke(ctrl_spki, "e2e revoke")
        .await
        .expect("atomic revoke");
    assert!(
        authority
            .authorize(SessionAuthRequest {
                session_id: grant.session_id,
                controller_device_id: engine.local_host_state().device_id,
                controller_spki_sha256: ctrl_spki.to_string(),
                target_device_id: host_id,
                requested_permissions: linkpulse_proto::SessionPermission::control_only(),
                grant: Some(grant),
                grant_token: None,
                account_assertion: None,
                now: Utc::now(),
            })
            .await
            .is_err(),
        "revoked SPKI must be rejected"
    );

    host_engine.shutdown().await;
    engine.shutdown().await;
    let _ = std::fs::remove_dir_all(&host_dir);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn engine_default_lan_pair_server_enforces_tls13_and_rejects_plaintext_http() {
    use linkpulse_core::lan_pair::{parse_pair_qr_uri, redeem_lan_trust_code_pinned};

    let dir = std::env::temp_dir().join(format!("lp-engine-tls-default-{}", Uuid::new_v4()));
    let (client_cert_pem, client_spki) = make_e2e_client_cert_pem(77);

    let mut cfg = EngineConfig::new(dir.clone());
    cfg.enable_mdns = false;
    cfg.enable_udp_discovery = false;
    cfg.lan_ctrl_port = 0;
    // Note: no explicit TLS identity configured — LinkPulseEngine MUST still start :48191 with TLS 1.3!
    cfg.host_control = Arc::new(MockApolloHostControl::new(
        "spki-5555555555555555555555555555555555555555555555555555555555555555",
    ));

    let engine = LinkPulseEngine::start_with_store(cfg, Arc::new(MemoryCredentialStore::default()))
        .await
        .expect("start engine");
    assert!(engine.is_lan_pair_tls_enabled());
    let ctrl_port = engine.lan_ctrl_port().expect("lan ctrl port");

    // 1. Plaintext HTTP MUST fail against LinkPulseEngine's :48191 pairing server.
    assert!(
        fetch_lan_host_banner("127.0.0.1", ctrl_port).await.is_err(),
        "LinkPulseEngine :48191 pairing server MUST NOT serve plaintext HTTP by default"
    );

    // 2. Wrong SPKI MUST fail with SpkiMismatch via default redeem_lan_trust_code before sending code.
    let ticket = engine
        .create_lan_trust_code(PermissionPreset::ViewOnly)
        .expect("create trust code");
    let parsed_qr = parse_pair_qr_uri(&ticket.qr_uri).expect("parse QR URI");

    let req = LanRedeemRequest {
        code: parsed_qr.code.clone(),
        client_device_id: "tls-e2e-ctrl".to_string(),
        client_name: "TLS E2E Controller".to_string(),
        client_os: DeviceOs::Macos,
        client_spki_sha256: client_spki.clone(),
        client_cert_pem,
        account_assertion: None,
    };
    assert!(matches!(
        redeem_lan_trust_code(
            "127.0.0.1",
            ctrl_port,
            "spki-0000000000000000000000000000000000000000000000000000000000000000",
            &req,
        )
        .await,
        Err(LanPairError::SpkiMismatch(_))
    ));

    // 3. TLS 1.3 + SPKI-pinned redemption via default redeem_lan_trust_code MUST succeed.
    let redeemed = redeem_lan_trust_code(
        "127.0.0.1",
        ctrl_port,
        &parsed_qr.host_spki_sha256,
        &req,
    )
    .await
    .expect("TLS 1.3 pinned redeem against default LinkPulseEngine must succeed");
    assert_eq!(redeemed.host_spki_sha256, parsed_qr.host_spki_sha256);
    assert_eq!(redeemed.granted_permission, LinkPulsePermission::view_only());

    let _ = redeem_lan_trust_code_pinned;

    engine.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn bus_server_verifies_real_control_server_grant_token_via_engine_session_authority_e2e() {
    use linkpulse_core::foundation::bus::{BusClient, BusServer, BusServerConfig};
    use linkpulse_core::foundation::context::BusinessRegistry;
    use linkpulse_core::foundation::tls::{
        generate_self_signed_identity, BusTlsServerConfig,
    };
    use linkpulse_core::foundation::SessionAuthority;
    use linkpulse_core::{NoopRouteLease, PreparedRoute, TrustedControllerRecord};
    use linkpulse_proto::{
        BusStreamKind, ControlMessage, SessionPermission, ToolPermission,
    };

    let server_url = spawn_control_server().await;
    let ctrl_dir = std::env::temp_dir().join(format!("lp-bus-srv-ctrl-{}", Uuid::new_v4()));
    let host_dir = std::env::temp_dir().join(format!("lp-bus-srv-host-{}", Uuid::new_v4()));

    let mut ctrl_cfg = EngineConfig::new(ctrl_dir.clone());
    ctrl_cfg.server_url_override = Some(server_url.clone());
    ctrl_cfg.enable_mdns = false;
    ctrl_cfg.enable_udp_discovery = false;
    ctrl_cfg.enable_lan_pair_server = false;

    let mut host_cfg = EngineConfig::new(host_dir.clone());
    host_cfg.server_url_override = Some(server_url);
    host_cfg.enable_mdns = false;
    host_cfg.enable_udp_discovery = false;
    host_cfg.enable_lan_pair_server = false;

    let ctrl_engine =
        LinkPulseEngine::start_with_store(ctrl_cfg, Arc::new(MemoryCredentialStore::default()))
            .await
            .expect("start ctrl engine");
    let host_engine =
        LinkPulseEngine::start_with_store(host_cfg, Arc::new(MemoryCredentialStore::default()))
            .await
            .expect("start host engine");

    ctrl_engine
        .register(
            "bus-grant@linkpulse.dev".to_string(),
            "supersecret".to_string(),
            Some("Bus Grant User".to_string()),
        )
        .await
        .expect("register ctrl");
    host_engine
        .login(
            "bus-grant@linkpulse.dev".to_string(),
            "supersecret".to_string(),
        )
        .await
        .expect("login host");

    let host_device_id = host_engine.local_host_state().device_id;
    wait_for_condition(
        || {
            ctrl_engine
                .devices()
                .iter()
                .any(|d| d.device_id == host_device_id && d.status == DeviceStatus::Online)
        },
        Duration::from_secs(6),
    )
    .await;

    let host_tls_id =
        generate_self_signed_identity(&host_device_id, &["localhost", "127.0.0.1"]).unwrap();
    let ctrl_tls_id = generate_self_signed_identity(
        &ctrl_engine.local_host_state().device_id,
        &["localhost", "127.0.0.1"],
    )
    .unwrap();

    // Seed trusted controller with full tool permissions on host TrustStore.
    host_engine
        .trust_store()
        .upsert_controller_with_tools(
            TrustedControllerRecord {
                client_device_id: ctrl_tls_id.device_id.clone(),
                client_name: "Grant Bus Ctrl".to_string(),
                client_os: DeviceOs::Macos,
                client_spki_sha256: ctrl_tls_id.spki_sha256.clone(),
                engine_client_uuid: None,
                permission: LinkPulsePermission::full_control(),
                always_use_virtual_display: false,
                origin: TrustOrigin::LanInteractive,
                account_id: None,
                trusted_at: Utc::now() - ChronoDuration::seconds(5),
                last_seen_at: None,
            },
            ToolPermission::all_enabled(),
        )
        .expect("seed trusted controller");

    // Request a real Control Server SessionGrant scoped to view + input + clipboard_read ONLY (no terminal).
    let grant_scope = SessionPermission {
        view: true,
        input: true,
        tools: ToolPermission {
            clipboard_read: true,
            clipboard_write: false,
            file_upload: false,
            file_download: false,
            terminal: false,
            port_mapping: false,
        },
    };
    let (grant, _) = ctrl_engine
        .request_session_grant_prepared(&SessionRequest {
            target_device_id: host_device_id.clone(),
            quality: QualityPreset::Balanced,
            view_only: false,
            virtual_display: false,
            client_width: 1920,
            client_height: 1080,
            client_fps: 60,
            client_cert_pem: None,
            client_unique_id: None,
            client_name: Some("Grant Bus Ctrl".to_string()),
            controller_spki_sha256: Some(ctrl_tls_id.spki_sha256.clone()),
            requested_permissions: Some(grant_scope),
        })
        .await
        .expect("issue real session grant");

    // Start BusServer wired directly to host_engine.session_authority() (backed by ControlServerGrantVerifier).
    let bus_handle = BusServer::new(
        BusServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            tls: BusTlsServerConfig {
                identity: host_tls_id.clone(),
                require_client_auth: true,
            },
        },
        Arc::new(BusinessRegistry::new()),
    )
    .with_authority(host_engine.session_authority() as Arc<dyn SessionAuthority>)
    .start()
    .await
    .expect("start host bus server");

    let addr = bus_handle.local_addr();
    let route = PreparedRoute {
        dial_host: addr.ip().to_string(),
        stream_http_port: DEFAULT_LINKPULSE_HTTP_PORT,
        stream_https_port: DEFAULT_LINKPULSE_HTTPS_PORT,
        lan_ctrl_port: addr.port(),
        kind: RouteKind::LanDirect,
        is_remote: false,
        mtu_packet_size: 1392,
        candidate: ConnectionCandidate {
            candidate_type: CandidateType::LanIpv4,
            addr: addr.to_string(),
            priority: 100,
        },
        transport_name: "lan-direct-test",
        lease: Box::new(NoopRouteLease),
    };

    let bus_client = BusClient::connect_pinned(&route, &ctrl_tls_id, &host_tls_id.spki_sha256)
        .await
        .expect("connect bus client");
    let mut control = bus_client
        .open_stream(BusStreamKind::Control)
        .await
        .expect("open control");

    // Controller requests all_enabled, but real Control Server grant_token restricts to grant_scope!
    let full_req = SessionPermission {
        view: true,
        input: true,
        tools: ToolPermission::all_enabled(),
    };
    let auth_res = bus_client
        .authorize_session(
            &mut control,
            grant.session_id,
            Some(grant.token.clone()),
            full_req,
        )
        .await
        .expect("authorize with real grant token");
    assert_eq!(
        auth_res,
        ControlMessage::AuthorizeResult {
            allowed: true,
            effective_permissions: grant_scope,
            reason: None,
        }
    );

    // Replaying the same consumed Control Server grant_token MUST fail!
    let replay_res = bus_client
        .authorize_session(&mut control, grant.session_id, Some(grant.token), full_req)
        .await
        .expect("replay result");
    assert!(matches!(
        replay_res,
        ControlMessage::AuthorizeResult { allowed: false, .. }
    ));

    bus_handle.shutdown();
    host_engine.shutdown().await;
    ctrl_engine.shutdown().await;
    let _ = std::fs::remove_dir_all(&host_dir);
    let _ = std::fs::remove_dir_all(&ctrl_dir);
}

#[tokio::test]
async fn split_cert_engine_keeps_bus_spki_on_mdns_and_propagates_media_spki_to_banner_and_bus() {
    use linkpulse_core::{
        foundation::{
            bus::BusClient,
            tls::generate_self_signed_identity,
        },
        lan_pair::{fetch_lan_host_banner_pinned, parse_pair_qr_uri},
        discovery::InMemoryDiscoveryBackend,
        HostControlContract, HostControlError, NoopRouteLease, PreparedRoute, RouteKind,
    };
    use linkpulse_proto::{
        BusStreamKind, CandidateType, ConnectionCandidate, ControlMessage, EngineOtpTicket,
        HostRuntimeStatus, LinkPulsePermission, PairedEngineClient, PermissionKind,
        DEFAULT_LINKPULSE_HTTPS_PORT, DEFAULT_LINKPULSE_HTTP_PORT,
    };
    use std::sync::RwLock as StdRwLock;

    struct DeferredMediaSpkiHostControl {
        media_spki: StdRwLock<Option<String>>,
    }

    #[async_trait::async_trait]
    impl HostControlContract for DeferredMediaSpkiHostControl {
        async fn status(&self) -> Result<HostRuntimeStatus, HostControlError> {
            let spki = self.media_spki.read().unwrap().clone();
            let mut st = HostRuntimeStatus::unsupported("split-cert test");
            st.allow_remote = true;
            st.engine_installed = true;
            st.engine_running = spki.is_some();
            st.host_spki_sha256 = spki;
            // Deliberately leave capabilities.media_spki_sha256 = None (matching macOS gate.rs).
            st.capabilities.media_spki_sha256 = None;
            Ok(st)
        }
        async fn probe(&self, _allow: bool) -> Result<HostRuntimeStatus, HostControlError> {
            self.status().await
        }
        async fn set_allow_remote(&self, _allow: bool) -> Result<HostRuntimeStatus, HostControlError> {
            self.status().await
        }
        async fn issue_engine_otp(&self, _client_name: &str) -> Result<EngineOtpTicket, HostControlError> {
            Err(HostControlError::Unsupported)
        }
        async fn submit_engine_pin(&self, _pin: &str, _client_name: &str) -> Result<(), HostControlError> {
            Ok(())
        }
        async fn list_clients(&self) -> Result<Vec<PairedEngineClient>, HostControlError> {
            Ok(Vec::new())
        }
        async fn update_client_permission(
            &self,
            _uuid: &str,
            _perm: LinkPulsePermission,
            _always_vdisp: bool,
        ) -> Result<(), HostControlError> {
            Ok(())
        }
        async fn revoke_client(&self, _uuid: &str) -> Result<(), HostControlError> {
            Ok(())
        }
        async fn disconnect_session(&self, _uuid: Option<&str>) -> Result<(), HostControlError> {
            Ok(())
        }
        async fn send_sas(&self) -> Result<(), HostControlError> {
            Ok(())
        }
        async fn open_permission_settings(&self, _kind: PermissionKind) -> Result<(), HostControlError> {
            Ok(())
        }
        async fn shutdown(&self) -> Result<(), HostControlError> {
            Ok(())
        }
    }

    let dir = std::env::temp_dir().join(format!("lp-split-cert-e2e-{}", Uuid::new_v4()));
    let bus_tls_id = generate_self_signed_identity("host-split", &["127.0.0.1", "localhost"])
        .expect("generate bus cert");
    let ctrl_tls_id = generate_self_signed_identity("ctrl-split", &["127.0.0.1", "localhost"])
        .expect("generate ctrl cert");
    let bus_spki = bus_tls_id.spki_sha256.clone();
    let media_spki =
        "spki-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string();
    assert_ne!(bus_spki, media_spki);

    let disc_backend = Arc::new(InMemoryDiscoveryBackend::new());
    let host_control = Arc::new(DeferredMediaSpkiHostControl {
        media_spki: StdRwLock::new(None),
    });

    let mut cfg = EngineConfig::new(dir.clone());
    cfg.enable_mdns = false;
    cfg.enable_udp_discovery = false;
    cfg.lan_ctrl_port = 0;
    cfg.discovery_backend = Some(Arc::clone(&disc_backend) as Arc<dyn linkpulse_core::LanBrowserBackend>);
    cfg.lan_pair_tls_identity = Some(bus_tls_id.clone());
    cfg.host_control = Arc::clone(&host_control) as Arc<dyn HostControlContract>;

    let engine = LinkPulseEngine::start_with_store(cfg, Arc::new(MemoryCredentialStore::default()))
        .await
        .expect("start split-cert engine");
    let ctrl_port = engine.lan_ctrl_port().expect("lan ctrl port");

    // Simulate async host_control.probe() finishing AFTER startup with distinct :48184 media SPKI.
    *host_control.media_spki.write().unwrap() = Some(media_spki.clone());
    let live_status = host_control.status().await.expect("live status");
    engine.apply_host_runtime_status(&live_status);

    // 1. mDNS announcement `fp` MUST stay anchored to `:48191` bus_spki (NOT overwritten with media_spki)!
    let announced = disc_backend
        .last_announcement()
        .expect("recorded announcement");
    assert_eq!(
        announced.host_spki_sha256.as_deref(),
        Some(bus_spki.as_str()),
        "mDNS fp must remain anchored to :48191 TLS bus SPKI on split-cert hosts"
    );

    // 2. QR URI `fp` MUST match bus_spki.
    let ticket = engine
        .create_lan_trust_code(PermissionPreset::FullControl)
        .expect("create trust code");
    let parsed_qr = parse_pair_qr_uri(&ticket.qr_uri).expect("parse QR");
    assert_eq!(parsed_qr.host_spki_sha256, bus_spki);

    // 3. Pinned GET /lp/v1/info MUST return bus_spki in host_spki_sha256 and media_spki in capabilities.media_spki_sha256.
    let banner = fetch_lan_host_banner_pinned("127.0.0.1", ctrl_port, &bus_spki)
        .await
        .expect("fetch pinned banner");
    assert_eq!(banner.host_spki_sha256, bus_spki);
    assert_eq!(
        banner.capabilities.media_spki_sha256.as_deref(),
        Some(media_spki.as_str())
    );

    // 4. Unified :48191 BusClient Hello MUST also carry live capabilities.media_spki_sha256!
    let route = PreparedRoute {
        dial_host: "127.0.0.1".to_string(),
        stream_http_port: DEFAULT_LINKPULSE_HTTP_PORT,
        stream_https_port: DEFAULT_LINKPULSE_HTTPS_PORT,
        lan_ctrl_port: ctrl_port,
        kind: RouteKind::LanDirect,
        is_remote: false,
        mtu_packet_size: 1392,
        candidate: ConnectionCandidate {
            candidate_type: CandidateType::LanIpv4,
            addr: format!("127.0.0.1:{ctrl_port}"),
            priority: 100,
        },
        transport_name: "lan-direct-test",
        lease: Box::new(NoopRouteLease),
    };
    let bus_client = BusClient::connect_pinned(&route, &ctrl_tls_id, &bus_spki)
        .await
        .expect("connect unified :48191 bus client");
    let mut control = bus_client
        .open_stream(BusStreamKind::Control)
        .await
        .expect("open control stream");
    let hello = bus_client
        .hello(&mut control, linkpulse_proto::HostCapabilities::default())
        .await
        .expect("receive bus Hello");
    match hello {
        ControlMessage::Hello {
            spki_sha256,
            capabilities,
            ..
        } => {
            assert_eq!(spki_sha256, bus_spki);
            assert_eq!(
                capabilities.media_spki_sha256.as_deref(),
                Some(media_spki.as_str()),
                "unified :48191 Bus Hello must reflect live media_spki_sha256 updated after probe"
            );
        }
        other => panic!("expected ControlMessage::Hello, got {other:?}"),
    }

    engine.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn split_cert_engine_binds_48191_when_media_engine_already_running_at_startup() {
    use linkpulse_core::{
        foundation::tls::generate_self_signed_identity,
        lan_pair::fetch_lan_host_banner_pinned,
    };

    let dir = std::env::temp_dir().join(format!("lp-split-cert-boot-{}", Uuid::new_v4()));
    let bus_tls_id = generate_self_signed_identity("win-boot-split", &["127.0.0.1", "localhost"])
        .expect("generate bus cert");
    let bus_spki = bus_tls_id.spki_sha256.clone();
    let media_spki =
        "spki-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string();
    assert_ne!(bus_spki, media_spki);

    // Simulates Windows startup where LinkPulseService / linkpulse-engine.exe is ALREADY running
    // and reports its distinct :48184 media_spki during `LinkPulseEngine::start_with_store`,
    // while Desktop passes its persisted `:48191` `lan_pair_tls_identity` (`bus_tls_id`) with
    // `config.host_spki_sha256 == None`.
    let mut cfg = EngineConfig::new(dir.clone());
    cfg.enable_mdns = false;
    cfg.enable_udp_discovery = false;
    cfg.lan_ctrl_port = 0;
    cfg.host_spki_sha256 = None;
    cfg.lan_pair_tls_identity = Some(bus_tls_id);
    cfg.host_control = Arc::new(MockApolloHostControl::new(&media_spki));

    let engine = LinkPulseEngine::start_with_store(cfg, Arc::new(MemoryCredentialStore::default()))
        .await
        .expect("start engine with pre-running split-cert media engine");

    assert!(
        engine.is_lan_pair_tls_enabled(),
        ":48191 TLS pairing & bus server MUST bind even when media engine already reports distinct SPKI at startup"
    );
    let ctrl_port = engine
        .lan_ctrl_port()
        .expect(":48191 listener port must be bound");

    let banner = fetch_lan_host_banner_pinned("127.0.0.1", ctrl_port, &bus_spki)
        .await
        .expect("pinned TLS 1.3 banner must succeed on bound :48191");
    assert_eq!(banner.host_spki_sha256, bus_spki);
    assert_eq!(
        banner.capabilities.media_spki_sha256.as_deref(),
        Some(media_spki.as_str())
    );

    engine.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}
