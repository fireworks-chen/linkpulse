use std::{
    collections::HashMap,
    fs,
    net::{Ipv4Addr, SocketAddr, UdpSocket},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use async_trait::async_trait;
use chrono::{Duration as ChronoDuration, Utc};
use linkpulse_core::{
    auth_policy::{AccountDirectoryProvider, AuthGateError, ControlServerAccountDirectory},
    client::{ControlClient, TrustAssertionIssueRequest, TrustAssertionVerifyRequest},
    foundation::{
        auth::{DefaultSessionAuthority, SessionRevocationEvent},
        bus::{BusAuthCredential, BusClient, BusServer, BusServerConfig},
        context::{BusStream, BusinessContext, BusinessModule, BusinessRegistry},
        tls::{
            generate_self_signed_identity, parse_identity_cert_and_key, ring_crypto_provider,
            tls_server_name, BusTlsClientConfig, BusTlsServerConfig, SpkiServerCertVerifier,
        },
        FoundationError, SessionAuthDecision, SessionAuthRequest, SessionAuthority,
    },
    lan_pair::{
        compute_account_hash, fetch_lan_host_banner, fetch_lan_host_banner_pinned,
        parse_pair_qr_uri, redeem_envelope_context, redeem_lan_trust_code,
        redeem_lan_trust_code_pinned, verify_host_tls_spki_before_redeem, LanPairError,
        LanPairHostMetadata, LanPairingServer, OtpEnvelopeCipher, Sha256StreamOtpCipher,
    },
    rtt::{measure_udp_rtt, DEFAULT_RTT_PROBE_PORT},
    storage::{
        CredentialStore, FileCredentialStore, MemoryCredentialStore, PersistedState,
        ACCESS_TOKEN_VAULT_KEY,
    },
    trust_store::{
        FileSecretVault, SecretVault, TrustOrigin, TrustStore, TrustStoreError,
        TrustedControllerRecord,
    },
    CoreError, DeviceRole, EngineConfig, HostControlContract, HostControlError,
    InMemoryDiscoveryBackend, LocalMdnsAnnouncement, NoopRouteLease, PreparedRoute, RouteKind,
    UdpBroadcastDiscovery, UdpDiscoveryPacket, DEFAULT_UDP_DISCOVERY_PORT, LinkPulseEngine,
};
use linkpulse_proto::{
    AccountTrustAssertion, BusFrame, BusStreamKind, CandidateType,
    ClipboardMessage, ConnectionCandidate, ControlMessage, DeviceInfo, DeviceOs, DeviceStatus,
    EngineOtpTicket, ForwardMessage, HostCapabilities, HostRuntimeStatus, HostSupportLevel,
    LanPairDecision, LanRedeemRequest, LinkPulsePermission, PairedEngineClient, PermissionKind,
    PermissionPreset, QualityPreset, RemoteAuthPolicy, SessionGrant, SessionPermission,
    SessionRequest, TerminalMessage, ToolCapabilities, ToolPermission, TransferMessage,
    UserProfile, BUS_ALPN_H2, DEFAULT_LINKPULSE_HTTPS_PORT, DEFAULT_LINKPULSE_HTTP_PORT,
};
use linkpulse_server::{build_router, db::Database, AppState};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{broadcast, watch},
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Shared test helpers & mocks
// ---------------------------------------------------------------------------

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("lp-sec-p0-{prefix}-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).expect("create temp test dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn prepared_loopback_route(addr: SocketAddr) -> PreparedRoute {
    PreparedRoute {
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
        transport_name: "lan-direct-sec-test",
        lease: Box::new(NoopRouteLease),
    }
}

async fn spawn_control_server(custom_issuer_is_server_url: bool) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");

    let db = Database::open_in_memory().expect("in-memory db");
    let mut state = AppState::new(db, "p0-sec-e2e-jwt-secret-key-0123456789".to_string());
    if custom_issuer_is_server_url {
        state.auth = state.auth.with_assertion_issuer(base_url.clone());
    }
    let app = build_router(state);
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    base_url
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
            "timed out waiting for expected E2E condition"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn seed_trusted_controller(
    store: &TrustStore,
    device_id: &str,
    spki: &str,
    media_perm: LinkPulsePermission,
    tools: ToolPermission,
) {
    store
        .upsert_controller_with_tools(
            TrustedControllerRecord {
                client_device_id: device_id.to_string(),
                client_name: format!("Ctrl-{device_id}"),
                client_os: DeviceOs::Macos,
                client_spki_sha256: spki.to_string(),
                engine_client_uuid: Some(format!("eng-{device_id}")),
                permission: media_perm,
                always_use_virtual_display: false,
                origin: TrustOrigin::LanInteractive,
                account_id: None,
                trusted_at: Utc::now() - ChronoDuration::seconds(10),
                last_seen_at: None,
            },
            tools,
        )
        .expect("seed trusted controller with tools");
}

struct MockPairingHostControl {
    host_spki: String,
    pin: String,
    passphrase: String,
}

impl MockPairingHostControl {
    fn new(host_spki: &str) -> Self {
        Self {
            host_spki: host_spki.to_string(),
            pin: "9182".to_string(),
            passphrase: "p0-redteam-otp-passphrase".to_string(),
        }
    }
}

#[async_trait]
impl HostControlContract for MockPairingHostControl {
    async fn status(&self) -> Result<HostRuntimeStatus, HostControlError> {
        let mut st = HostRuntimeStatus::unsupported("mock-sec-host");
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

    async fn set_allow_remote(&self, _allow: bool) -> Result<HostRuntimeStatus, HostControlError> {
        self.status().await
    }

    async fn issue_engine_otp(
        &self,
        _client_name: &str,
    ) -> Result<EngineOtpTicket, HostControlError> {
        Ok(EngineOtpTicket {
            pin: self.pin.clone(),
            passphrase: self.passphrase.clone(),
            expires_at: Utc::now() + ChronoDuration::seconds(180),
            host_spki_sha256: Some(self.host_spki.clone()),
        })
    }

    async fn submit_engine_pin(
        &self,
        _pin: &str,
        _client_name: &str,
    ) -> Result<(), HostControlError> {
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

struct InstrumentedModule {
    kind: BusStreamKind,
    invocations: Arc<AtomicUsize>,
    cancelled_tx: watch::Sender<bool>,
}

#[async_trait]
impl BusinessModule for InstrumentedModule {
    fn stream_kind(&self) -> BusStreamKind {
        self.kind
    }

    async fn handle(
        &self,
        ctx: Arc<BusinessContext>,
        mut stream: BusStream,
    ) -> Result<(), FoundationError> {
        ctx.check_stream_allowed(self.kind)?;
        self.invocations.fetch_add(1, Ordering::SeqCst);
        loop {
            tokio::select! {
                biased;
                _ = ctx.cancelled() => {
                    let _ = self.cancelled_tx.send(true);
                    return Err(FoundationError::Revoked(format!("{:?} cancelled", self.kind)));
                }
                maybe_frame = stream.recv() => {
                    match maybe_frame {
                        Some(BusFrame::Terminal(TerminalMessage::Open { terminal_id, .. })) => {
                            stream.send(BusFrame::Terminal(TerminalMessage::Opened {
                                terminal_id,
                                shell: "mock-sh".to_string(),
                                pid: Some(777),
                            })).await?;
                        }
                        Some(BusFrame::Terminal(TerminalMessage::Input { terminal_id, data_b64 })) => {
                            stream.send(BusFrame::Terminal(TerminalMessage::Output {
                                terminal_id,
                                data_b64,
                            })).await?;
                        }
                        Some(BusFrame::Forward(ForwardMessage::ListRules)) => {
                            stream.send(BusFrame::Forward(ForwardMessage::RulesSnapshot {
                                rules: Vec::new(),
                            })).await?;
                        }
                        Some(BusFrame::Transfer(TransferMessage::Cancel { transfer_id, reason })) => {
                            stream.send(BusFrame::Transfer(TransferMessage::Cancel {
                                transfer_id,
                                reason,
                            })).await?;
                        }
                        Some(BusFrame::Clipboard(ClipboardMessage::TextUpdate { seq, .. })) => {
                            stream.send(BusFrame::Clipboard(ClipboardMessage::Ack {
                                seq,
                                accepted: true,
                                reason: None,
                            })).await?;
                        }
                        Some(_) => {}
                        None => {
                            if ctx.is_cancelled() {
                                let _ = self.cancelled_tx.send(true);
                                return Err(FoundationError::Revoked(format!("{:?} closed on cancel", self.kind)));
                            }
                            return Ok(());
                        }
                    }
                }
            }
        }
    }
}

struct ModuleCounters {
    terminal_invocations: Arc<AtomicUsize>,
    forward_invocations: Arc<AtomicUsize>,
    transfer_invocations: Arc<AtomicUsize>,
    clipboard_invocations: Arc<AtomicUsize>,
    terminal_cancelled_rx: watch::Receiver<bool>,
    forward_cancelled_rx: watch::Receiver<bool>,
    transfer_cancelled_rx: watch::Receiver<bool>,
    clipboard_cancelled_rx: watch::Receiver<bool>,
}

fn build_instrumented_registry() -> (Arc<BusinessRegistry>, ModuleCounters) {
    let terminal_invocations = Arc::new(AtomicUsize::new(0));
    let forward_invocations = Arc::new(AtomicUsize::new(0));
    let transfer_invocations = Arc::new(AtomicUsize::new(0));
    let clipboard_invocations = Arc::new(AtomicUsize::new(0));

    let (term_tx, terminal_cancelled_rx) = watch::channel(false);
    let (fwd_tx, forward_cancelled_rx) = watch::channel(false);
    let (xfer_tx, transfer_cancelled_rx) = watch::channel(false);
    let (clip_tx, clipboard_cancelled_rx) = watch::channel(false);

    let mut reg = BusinessRegistry::new();
    reg.register(Arc::new(InstrumentedModule {
        kind: BusStreamKind::Terminal,
        invocations: Arc::clone(&terminal_invocations),
        cancelled_tx: term_tx,
    }));
    reg.register(Arc::new(InstrumentedModule {
        kind: BusStreamKind::Forward,
        invocations: Arc::clone(&forward_invocations),
        cancelled_tx: fwd_tx,
    }));
    reg.register(Arc::new(InstrumentedModule {
        kind: BusStreamKind::Transfer,
        invocations: Arc::clone(&transfer_invocations),
        cancelled_tx: xfer_tx,
    }));
    reg.register(Arc::new(InstrumentedModule {
        kind: BusStreamKind::Clipboard,
        invocations: Arc::clone(&clipboard_invocations),
        cancelled_tx: clip_tx,
    }));

    (
        Arc::new(reg),
        ModuleCounters {
            terminal_invocations,
            forward_invocations,
            transfer_invocations,
            clipboard_invocations,
            terminal_cancelled_rx,
            forward_cancelled_rx,
            transfer_cancelled_rx,
            clipboard_cancelled_rx,
        },
    )
}

async fn wait_cancelled(rx: &mut watch::Receiver<bool>, label: &str) {
    tokio::time::timeout(Duration::from_secs(2), async {
        while !*rx.borrow() {
            rx.changed().await.expect("cancel watch alive");
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {label} cancel_tx broadcast"));
}

struct StubAccountProvider {
    local_account: String,
    expected_signature: String,
}

#[async_trait]
impl AccountDirectoryProvider for StubAccountProvider {
    async fn current_account_id(&self) -> Option<String> {
        Some(self.local_account.clone())
    }

    async fn verify_assertion(
        &self,
        assertion: &AccountTrustAssertion,
        expected_client_spki: &str,
    ) -> Result<String, AuthGateError> {
        if assertion.client_spki_sha256 != expected_client_spki {
            return Err(AuthGateError::AccountAssertionInvalid(
                "client SPKI mismatch".to_string(),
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

/// Authenticated-encrypting disk-backed `SecretVault` (SHA-256 CTR + HMAC-SHA256 + random salt)
/// simulating an OS-protected keystore (DPAPI / Keychain) that never writes plaintext secrets.
struct EncryptedDiskVault {
    path: PathBuf,
    master_key: [u8; 32],
    lock: Mutex<()>,
}

impl EncryptedDiskVault {
    fn new(path: PathBuf, master_key: [u8; 32]) -> Self {
        Self {
            path,
            master_key,
            lock: Mutex::new(()),
        }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn derive_keys(&self, key_name: &str, salt: &[u8; 16]) -> ([u8; 32], [u8; 32]) {
        let mut h_enc = Sha256::new();
        h_enc.update(b"LP-TEST-VAULT-ENC|");
        h_enc.update(self.master_key);
        h_enc.update(key_name.as_bytes());
        h_enc.update(salt);
        let enc: [u8; 32] = h_enc.finalize().into();

        let mut h_mac = Sha256::new();
        h_mac.update(b"LP-TEST-VAULT-MAC|");
        h_mac.update(self.master_key);
        h_mac.update(key_name.as_bytes());
        h_mac.update(salt);
        let mac: [u8; 32] = h_mac.finalize().into();

        (enc, mac)
    }

    fn xor_stream(enc_key: &[u8; 32], data: &mut [u8]) {
        for (idx, chunk) in data.chunks_mut(32).enumerate() {
            let mut h = Sha256::new();
            h.update(enc_key);
            h.update((idx as u32).to_be_bytes());
            let ks = h.finalize();
            for (b, k) in chunk.iter_mut().zip(ks.iter()) {
                *b ^= k;
            }
        }
    }

    fn compute_mac(mac_key: &[u8; 32], salt: &[u8; 16], ct: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(mac_key);
        h.update(salt);
        h.update(ct);
        h.finalize().into()
    }

    fn load_map(&self) -> Result<HashMap<String, Vec<u8>>, TrustStoreError> {
        if !self.path.exists() {
            return Ok(HashMap::new());
        }
        let raw = fs::read_to_string(&self.path)?;
        serde_json::from_str(&raw).map_err(|e| TrustStoreError::Serialization(e.to_string()))
    }
}

impl SecretVault for EncryptedDiskVault {
    fn get_secret(&self, key: &str) -> Result<Option<Vec<u8>>, TrustStoreError> {
        let _g = self
            .lock
            .lock()
            .map_err(|_| TrustStoreError::Vault("vault lock poisoned".to_string()))?;
        let map = self.load_map()?;
        let Some(blob) = map.get(key) else {
            return Ok(None);
        };
        if blob.len() < 16 + 32 {
            return Err(TrustStoreError::Vault("truncated ciphertext".to_string()));
        }
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&blob[..16]);
        let ct = &blob[16..blob.len() - 32];
        let tag = &blob[blob.len() - 32..];
        let (enc_key, mac_key) = self.derive_keys(key, &salt);
        let expected_tag = Self::compute_mac(&mac_key, &salt, ct);
        if expected_tag.as_slice() != tag {
            return Err(TrustStoreError::Vault(
                "ciphertext MAC verification failed (tampered vault)".to_string(),
            ));
        }
        let mut pt = ct.to_vec();
        Self::xor_stream(&enc_key, &mut pt);
        Ok(Some(pt))
    }

    fn set_secret(&self, key: &str, value: &[u8]) -> Result<(), TrustStoreError> {
        let _g = self
            .lock
            .lock()
            .map_err(|_| TrustStoreError::Vault("vault lock poisoned".to_string()))?;
        let mut map = self.load_map()?;
        let salt = *Uuid::new_v4().as_bytes();
        let (enc_key, mac_key) = self.derive_keys(key, &salt);
        let mut ct = value.to_vec();
        Self::xor_stream(&enc_key, &mut ct);
        let tag = Self::compute_mac(&mac_key, &salt, &ct);
        let mut blob = Vec::with_capacity(16 + ct.len() + 32);
        blob.extend_from_slice(&salt);
        blob.extend_from_slice(&ct);
        blob.extend_from_slice(&tag);
        map.insert(key.to_string(), blob);
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(&map)
            .map_err(|e| TrustStoreError::Serialization(e.to_string()))?;
        fs::write(&self.path, json)?;
        Ok(())
    }

    fn delete_secret(&self, key: &str) -> Result<(), TrustStoreError> {
        let _g = self
            .lock
            .lock()
            .map_err(|_| TrustStoreError::Vault("vault lock poisoned".to_string()))?;
        let mut map = self.load_map()?;
        if map.remove(key).is_some() {
            let json = serde_json::to_string_pretty(&map)
                .map_err(|e| TrustStoreError::Serialization(e.to_string()))?;
            fs::write(&self.path, json)?;
        }
        Ok(())
    }
}

// ===========================================================================
// P0-1: First-pair TLS 1.3 + ALPN `h2` full SPKI prior (zero-byte abort on
//       wrong SPKI / TLS 1.2 downgrade / plaintext HTTP / bad ALPN)
// ===========================================================================

#[tokio::test]
async fn p0_1_first_pair_spki_pin_blocks_wrong_spki_tls12_plaintext_and_bad_alpn_with_zero_trust_code_leak() {
    let dir = TempDirGuard::new("p01-client");
    let trust_store = Arc::new(TrustStore::open(dir.path()).expect("open trust store"));

    let legit_host =
        generate_self_signed_identity("host-p01-legit", &["localhost", "127.0.0.1"]).unwrap();
    let attacker_host =
        generate_self_signed_identity("host-p01-mitm", &["localhost", "127.0.0.1"]).unwrap();
    let client_id =
        generate_self_signed_identity("ctrl-p01", &["localhost", "127.0.0.1"]).unwrap();

    let mock_host = Arc::new(MockPairingHostControl::new(&legit_host.spki_sha256));
    let meta = LanPairHostMetadata::new(
        "host-p01-legit",
        "P01 Legit Host",
        DeviceOs::Windows,
        "127.0.0.1",
        legit_host.spki_sha256.clone(),
    );
    let legit_server = LanPairingServer::bind_tls(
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
    .expect("bind legit TLS 1.3 pairing server");

    let ticket = legit_server
        .create_trust_code(PermissionPreset::ViewOnly, None)
        .expect("create trust code");
    let parsed_qr = parse_pair_qr_uri(&ticket.qr_uri).expect("parse QR URI");
    assert_eq!(parsed_qr.host_spki_sha256, legit_host.spki_sha256);

    // 0. QR URI & local expected-SPKI validation rejects missing/truncated/malformed SPKI before any dial.
    assert!(parse_pair_qr_uri(
        "linkpulse://pair?v=1&id=h1&host=127.0.0.1&port=48191&code=123456"
    )
    .is_err());
    assert!(parse_pair_qr_uri(
        "linkpulse://pair?v=1&id=h1&host=127.0.0.1&port=48191&code=123456&fp=spki-deadbeef"
    )
    .is_err());

    let redeem_req = LanRedeemRequest {
        code: parsed_qr.code.clone(),
        client_device_id: client_id.device_id.clone(),
        client_name: "RedTeam Controller".to_string(),
        client_os: DeviceOs::Macos,
        client_spki_sha256: client_id.spki_sha256.clone(),
        client_cert_pem: client_id.cert_pem.clone().unwrap(),
        account_assertion: None,
    };

    for bad_spki in ["", "spki-1234", "spki-zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"] {
        let res = redeem_lan_trust_code("127.0.0.1", legit_server.port(), bad_spki, &redeem_req).await;
        assert!(
            matches!(res, Err(LanPairError::InvalidRequest(_))),
            "malformed SPKI '{bad_spki}' must fail locally before TCP connect, got {res:?}"
        );
    }

    // 1. Attack A: Wrong SPKI MITM (valid TLS 1.3 + ALPN h2, attacker certificate).
    //    MUST abort with SpkiMismatch and transmit ZERO decrypted application bytes!
    let mitm_app_bytes = Arc::new(AtomicUsize::new(0));
    let mitm_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mitm_port = mitm_listener.local_addr().unwrap().port();
    let mitm_acceptor = TlsAcceptor::from(
        BusTlsServerConfig {
            identity: attacker_host.clone(),
            require_client_auth: false,
        }
        .build_server_config()
        .unwrap(),
    );
    let mitm_bytes_c = Arc::clone(&mitm_app_bytes);
    let mitm_task = tokio::spawn(async move {
        if let Ok((tcp, _)) = mitm_listener.accept().await {
            if let Ok(mut tls) = mitm_acceptor.accept(tcp).await {
                let mut buf = [0u8; 4096];
                if let Ok(n) = tls.read(&mut buf).await {
                    mitm_bytes_c.fetch_add(n, Ordering::SeqCst);
                }
            }
        }
    });

    let err_mitm = redeem_lan_trust_code(
        "127.0.0.1",
        mitm_port,
        &parsed_qr.host_spki_sha256,
        &redeem_req,
    )
    .await;
    assert!(
        matches!(err_mitm, Err(LanPairError::SpkiMismatch(_))),
        "wrong SPKI MITM must return SpkiMismatch, got {err_mitm:?}"
    );
    let _ = tokio::time::timeout(Duration::from_secs(1), mitm_task).await;
    assert_eq!(
        mitm_app_bytes.load(Ordering::SeqCst),
        0,
        "wrong-SPKI MITM must receive ZERO application bytes (no trust code leaked)"
    );

    // 2. Attack B: TLS 1.2 downgrade MITM — even when presenting the LEGITIMATE host certificate!
    //    Client MUST abort at TLS handshake with ZERO application bytes transmitted!
    let (legit_certs, legit_key, _) = parse_identity_cert_and_key(&legit_host).unwrap();
    let mut tls12_server_cfg =
        rustls::ServerConfig::builder_with_provider(ring_crypto_provider())
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(legit_certs, legit_key)
            .unwrap();
    tls12_server_cfg.alpn_protocols = vec![BUS_ALPN_H2.to_vec()];
    let tls12_acceptor = TlsAcceptor::from(Arc::new(tls12_server_cfg));

    let tls12_app_bytes = Arc::new(AtomicUsize::new(0));
    let tls12_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls12_port = tls12_listener.local_addr().unwrap().port();
    let tls12_bytes_c = Arc::clone(&tls12_app_bytes);
    let tls12_task = tokio::spawn(async move {
        if let Ok((tcp, _)) = tls12_listener.accept().await {
            if let Ok(mut tls) = tls12_acceptor.accept(tcp).await {
                let mut buf = [0u8; 4096];
                if let Ok(n) = tls.read(&mut buf).await {
                    tls12_bytes_c.fetch_add(n, Ordering::SeqCst);
                }
            }
        }
    });

    let err_tls12 = redeem_lan_trust_code(
        "127.0.0.1",
        tls12_port,
        &parsed_qr.host_spki_sha256,
        &redeem_req,
    )
    .await;
    assert!(
        err_tls12.is_err(),
        "TLS 1.2 downgrade server (even with matching SPKI cert) MUST be rejected"
    );
    let _ = tokio::time::timeout(Duration::from_secs(1), tls12_task).await;
    assert_eq!(
        tls12_app_bytes.load(Ordering::SeqCst),
        0,
        "TLS 1.2 downgrade server must receive ZERO application bytes"
    );

    // 3. Attack C: Disguised plaintext HTTP server (simulating MITM stripping TLS / h2c downgrade).
    //    Client MUST abort with zero trust-code leakage on the raw TCP wire!
    let plain_captured = Arc::new(Mutex::new(Vec::<u8>::new()));
    let plain_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let plain_port = plain_listener.local_addr().unwrap().port();
    let plain_cap_c = Arc::clone(&plain_captured);
    let plain_task = tokio::spawn(async move {
        if let Ok((mut tcp, _)) = plain_listener.accept().await {
            let mut buf = [0u8; 4096];
            if let Ok(n) = tcp.read(&mut buf).await {
                plain_cap_c.lock().unwrap().extend_from_slice(&buf[..n]);
                let _ = tcp
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}")
                    .await;
            }
            // Drain any trailing bytes if client somehow continued writing.
            let mut extra = [0u8; 1024];
            if let Ok(Ok(n)) = tokio::time::timeout(Duration::from_millis(150), tcp.read(&mut extra)).await {
                if n > 0 {
                    plain_cap_c.lock().unwrap().extend_from_slice(&extra[..n]);
                }
            }
        }
    });

    let err_plain = redeem_lan_trust_code(
        "127.0.0.1",
        plain_port,
        &parsed_qr.host_spki_sha256,
        &redeem_req,
    )
    .await;
    assert!(
        err_plain.is_err(),
        "disguised plaintext HTTP server MUST be rejected"
    );
    let _ = tokio::time::timeout(Duration::from_secs(1), plain_task).await;
    let raw_wire = plain_captured.lock().unwrap().clone();
    assert!(
        raw_wire.len() >= 2 && raw_wire[0] == 0x16 && raw_wire[1] == 0x03,
        "client must speak TLS ClientHello first (0x16 0x03), never plaintext HTTP"
    );
    let wire_lossy = String::from_utf8_lossy(&raw_wire);
    assert!(
        !wire_lossy.contains(&ticket.code),
        "raw TCP capture to plaintext server must NEVER contain the 6-digit trust code"
    );
    assert!(
        !wire_lossy.contains("/lp/v1/pair/redeem"),
        "raw TCP capture to plaintext server must NEVER contain HTTP pairing path"
    );

    // 4. Attack D: TLS 1.3 server with LEGIT cert but wrong ALPN (`http/1.1`) or omitted ALPN.
    //    Client MUST reject before sending any HTTP/2 request / trust code (0 app bytes)!
    for rogue_alpn in [vec![b"http/1.1".to_vec()], Vec::new()] {
        let (certs, key, _) = parse_identity_cert_and_key(&legit_host).unwrap();
        let mut cfg = rustls::ServerConfig::builder_with_provider(ring_crypto_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        cfg.alpn_protocols = rogue_alpn;
        let acceptor = TlsAcceptor::from(Arc::new(cfg));

        let app_bytes = Arc::new(AtomicUsize::new(0));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let app_bytes_c = Arc::clone(&app_bytes);
        let srv_task = tokio::spawn(async move {
            if let Ok((tcp, _)) = listener.accept().await {
                if let Ok(mut tls) = acceptor.accept(tcp).await {
                    let mut buf = [0u8; 4096];
                    if let Ok(Ok(n)) =
                        tokio::time::timeout(Duration::from_millis(300), tls.read(&mut buf)).await
                    {
                        app_bytes_c.fetch_add(n, Ordering::SeqCst);
                    }
                }
            }
        });

        let err = redeem_lan_trust_code(
            "127.0.0.1",
            port,
            &parsed_qr.host_spki_sha256,
            &redeem_req,
        )
        .await;
        assert!(err.is_err(), "non-h2 ALPN server MUST be rejected");
        let _ = tokio::time::timeout(Duration::from_secs(1), srv_task).await;
        assert_eq!(
            app_bytes.load(Ordering::SeqCst),
            0,
            "non-h2 ALPN server must receive ZERO application bytes (no trust code leaked)"
        );
    }

    // 5. Pre-flight verification & legitimate TLS 1.3 + ALPN `h2` + full SPKI pinned redeem succeeds!
    assert_eq!(
        verify_host_tls_spki_before_redeem("127.0.0.1", legit_server.port(), &legit_host.spki_sha256)
            .await
            .expect("pre-flight verify legit SPKI"),
        legit_host.spki_sha256
    );
    assert!(matches!(
        verify_host_tls_spki_before_redeem("127.0.0.1", legit_server.port(), &attacker_host.spki_sha256)
            .await,
        Err(LanPairError::SpkiMismatch(_))
    ));

    // Also verify case-insensitive / bare-hex full SPKI works cleanly and unseals OTP.
    let bare_upper_spki = legit_host.spki_sha256[5..].to_ascii_uppercase();
    let redeemed = redeem_lan_trust_code_pinned(
        "127.0.0.1",
        legit_server.port(),
        &bare_upper_spki,
        &redeem_req,
    )
    .await
    .expect("legitimate TLS 1.3 + ALPN h2 + full SPKI redeem must succeed");
    assert_eq!(redeemed.host_spki_sha256, legit_host.spki_sha256);
    assert_eq!(redeemed.granted_permission, LinkPulsePermission::view_only());

    let ctx = redeem_envelope_context(&ticket.code, &redeemed.host_spki_sha256);
    let otp = Sha256StreamOtpCipher::new()
        .open(&redeemed.otp_envelope, &client_id.spki_sha256, &ctx)
        .expect("decrypt OTP envelope");
    assert_eq!(otp.pin, "9182");
    assert_eq!(otp.passphrase, "p0-redteam-otp-passphrase");

    legit_server.shutdown();
}

#[tokio::test]
async fn p0_1_pairing_server_and_engine_reject_plaintext_tls12_and_wrong_alpn_clients() {
    let dir = TempDirGuard::new("p01-server");
    let host_id =
        generate_self_signed_identity("host-p01-srv", &["localhost", "127.0.0.1"]).unwrap();
    let other_id =
        generate_self_signed_identity("host-p01-other", &["localhost", "127.0.0.1"]).unwrap();
    let client_id =
        generate_self_signed_identity("ctrl-p01-srv", &["localhost", "127.0.0.1"]).unwrap();

    // 1. LanPairingServer::bind_tls rejects mismatched metadata SPKI vs TLS certificate SPKI.
    let trust_store = Arc::new(TrustStore::open(dir.path()).unwrap());
    let bad_meta = LanPairHostMetadata::new(
        "host-p01-srv",
        "Mismatch Host",
        DeviceOs::Windows,
        "127.0.0.1",
        other_id.spki_sha256.clone(),
    );
    assert!(matches!(
        LanPairingServer::bind_tls(
            "127.0.0.1:0".parse().unwrap(),
            BusTlsServerConfig {
                identity: host_id.clone(),
                require_client_auth: false,
            },
            bad_meta,
            Arc::clone(&trust_store),
            Arc::new(MockPairingHostControl::new(&host_id.spki_sha256)),
            None,
            None,
            None,
        )
        .await,
        Err(LanPairError::InvalidRequest(_))
    ));

    // 2. Start LinkPulseEngine with default auto-generated TLS 1.3 :48191 pairing server.
    let eng_dir = TempDirGuard::new("p01-engine");
    let mut cfg = EngineConfig::new(eng_dir.path().to_path_buf());
    cfg.enable_mdns = false;
    cfg.enable_udp_discovery = false;
    cfg.lan_ctrl_port = 0;
    cfg.host_control = Arc::new(MockPairingHostControl::new(&host_id.spki_sha256));

    let engine = LinkPulseEngine::start_with_store(cfg, Arc::new(MemoryCredentialStore::default()))
        .await
        .expect("start engine");
    assert!(engine.is_lan_pair_tls_enabled());
    let port = engine.lan_ctrl_port().expect("pairing port active");
    let tls_spki = engine.lan_pair_tls_spki().expect("auto TLS SPKI");
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();

    // Plaintext HTTP client MUST fail.
    assert!(
        fetch_lan_host_banner("127.0.0.1", port).await.is_err(),
        "plaintext HTTP GET /lp/v1/info must fail against TLS 1.3 pairing server"
    );

    // TLS 1.2 client MUST fail handshake.
    let tls12_cli = rustls::ClientConfig::builder_with_provider(ring_crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(
            SpkiServerCertVerifier::pinned(&tls_spki).unwrap(),
        ))
        .with_no_client_auth();
    let tcp12 = TcpStream::connect(addr).await.unwrap();
    assert!(
        TlsConnector::from(Arc::new(tls12_cli))
            .connect(tls_server_name("127.0.0.1"), tcp12)
            .await
            .is_err(),
        "TLS 1.2 client must be rejected by TLS 1.3 pairing server"
    );

    // TLS 1.3 client offering wrong ALPN (`http/1.1`) MUST be rejected.
    let (wrong_alpn_cfg, _) =
        BusTlsClientConfig::build_first_pair_client_config(&tls_spki, vec![b"http/1.1".to_vec()])
            .unwrap();
    let tcp_alpn = TcpStream::connect(addr).await.unwrap();
    assert!(
        TlsConnector::from(wrong_alpn_cfg)
            .connect(tls_server_name("127.0.0.1"), tcp_alpn)
            .await
            .is_err(),
        "wrong ALPN http/1.1 client must be rejected by h2 pairing server"
    );

    // TLS 1.3 + ALPN h2 + full SPKI banner fetch succeeds, and forged client_cert_pem SPKI mismatch is rejected!
    let banner = fetch_lan_host_banner_pinned("127.0.0.1", port, &tls_spki)
        .await
        .expect("pinned banner fetch succeeds");
    assert_eq!(banner.host_spki_sha256, tls_spki);

    let ticket = engine
        .create_lan_trust_code(PermissionPreset::FullControl)
        .expect("create trust code");
    let spoofed_pem_req = LanRedeemRequest {
        code: ticket.code.clone(),
        client_device_id: "spoof-ctrl".to_string(),
        client_name: "Spoof".to_string(),
        client_os: DeviceOs::Macos,
        client_spki_sha256: other_id.spki_sha256.clone(),
        client_cert_pem: client_id.cert_pem.clone().unwrap(),
        account_assertion: None,
    };
    assert!(
        matches!(
            redeem_lan_trust_code("127.0.0.1", port, &tls_spki, &spoofed_pem_req).await,
            Err(LanPairError::Remote { status: 400, .. })
        ),
        "mismatched client_cert_pem vs client_spki_sha256 must return HTTP 400"
    );

    engine.shutdown().await;
}

// ===========================================================================
// P0-2: BusServer Fail-Closed without SessionAuthority, ungranted tools denied,
//       cross-device ControlMessage::Revoke strictly denied (self-revoke only)
// ===========================================================================

#[tokio::test]
async fn p0_2_bus_server_without_authority_fails_closed_for_authorize_and_all_business_streams() {
    let host_id =
        generate_self_signed_identity("host-p02-noauth", &["localhost", "127.0.0.1"]).unwrap();
    let client_id =
        generate_self_signed_identity("ctrl-p02-noauth", &["localhost", "127.0.0.1"]).unwrap();

    let (registry, counters) = build_instrumented_registry();
    let full_perm = SessionPermission {
        view: true,
        input: true,
        tools: ToolPermission::all_enabled(),
    };

    let handle = BusServer::new(
        BusServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            tls: BusTlsServerConfig {
                identity: host_id.clone(),
                require_client_auth: true,
            },
        },
        registry,
    )
    // Even if default_permission_cap was explicitly set to all_enabled, missing authority MUST fail closed!
    .with_default_permission_cap(full_perm)
    .start()
    .await
    .expect("start bus server without authority");

    let client = BusClient::connect_pinned(
        &prepared_loopback_route(handle.local_addr()),
        &client_id,
        &host_id.spki_sha256,
    )
    .await
    .expect("connect over TLS 1.3 + h2");

    // 1. Opening ANY non-Control stream before AuthorizeSession MUST fail with Unauthorized.
    for kind in [
        BusStreamKind::Events,
        BusStreamKind::Terminal,
        BusStreamKind::Forward,
        BusStreamKind::Transfer,
        BusStreamKind::Clipboard,
    ] {
        let res = client.open_stream(kind).await;
        assert!(
            matches!(res, Err(FoundationError::Unauthorized(_))),
            "expected Fail-Closed Unauthorized for {kind:?} without authority, got {res:?}"
        );
    }

    // 2. AuthorizeSession MUST return allowed=false and deny_all().
    let mut control = client.open_stream(BusStreamKind::Control).await.unwrap();
    let auth_reply = client
        .authorize_session(&mut control, Uuid::new_v4(), None, full_perm)
        .await
        .expect("authorize reply");
    assert!(matches!(
        auth_reply,
        ControlMessage::AuthorizeResult {
            allowed: false,
            effective_permissions,
            ..
        } if effective_permissions == SessionPermission::deny_all()
    ));

    // 3. After failed AuthorizeSession, ALL business streams MUST remain denied with 0 module invocations.
    for kind in [
        BusStreamKind::Events,
        BusStreamKind::Terminal,
        BusStreamKind::Forward,
        BusStreamKind::Transfer,
        BusStreamKind::Clipboard,
    ] {
        assert!(matches!(
            client.open_stream(kind).await,
            Err(FoundationError::Unauthorized(_))
        ));
    }
    assert_eq!(counters.terminal_invocations.load(Ordering::SeqCst), 0);
    assert_eq!(counters.forward_invocations.load(Ordering::SeqCst), 0);
    assert_eq!(counters.transfer_invocations.load(Ordering::SeqCst), 0);
    assert_eq!(counters.clipboard_invocations.load(Ordering::SeqCst), 0);

    handle.shutdown();
}

#[tokio::test]
async fn p0_2_bus_server_rejects_unauthenticated_and_ungranted_tool_streams_and_spki_spoof() {
    let dir = TempDirGuard::new("p02-tools");
    let trust_store = Arc::new(TrustStore::open(dir.path()).unwrap());

    let host_id =
        generate_self_signed_identity("host-p02-tools", &["localhost", "127.0.0.1"]).unwrap();
    let client_a =
        generate_self_signed_identity("ctrl-p02-a", &["localhost", "127.0.0.1"]).unwrap();
    let client_b =
        generate_self_signed_identity("ctrl-p02-b", &["localhost", "127.0.0.1"]).unwrap();

    // Seed client_a with FullControl media + ONLY clipboard_read enabled (no terminal/forward/transfer).
    let partial_tools = ToolPermission {
        clipboard_read: true,
        clipboard_write: false,
        file_upload: false,
        file_download: false,
        terminal: false,
        port_mapping: false,
    };
    seed_trusted_controller(
        &trust_store,
        &client_a.device_id,
        &client_a.spki_sha256,
        LinkPulsePermission::full_control(),
        partial_tools,
    );
    // Seed client_b with ALL tools so any SPKI spoof in Hello would be caught as privilege escalation!
    seed_trusted_controller(
        &trust_store,
        &client_b.device_id,
        &client_b.spki_sha256,
        LinkPulsePermission::full_control(),
        ToolPermission::all_enabled(),
    );

    let (registry, counters) = build_instrumented_registry();
    let authority = Arc::new(DefaultSessionAuthority::new(
        host_id.device_id.clone(),
        Arc::clone(&trust_store),
    ));

    let handle = BusServer::new(
        BusServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            tls: BusTlsServerConfig {
                identity: host_id.clone(),
                require_client_auth: true,
            },
        },
        registry,
    )
    .with_authority(authority)
    .start()
    .await
    .expect("start bus server");

    let client = BusClient::connect_pinned(
        &prepared_loopback_route(handle.local_addr()),
        &client_a,
        &host_id.spki_sha256,
    )
    .await
    .expect("connect client_a");

    // 1. Pre-auth tool stream MUST be rejected before AuthorizeSession.
    assert!(matches!(
        client.open_stream(BusStreamKind::Clipboard).await,
        Err(FoundationError::Unauthorized(_))
    ));
    assert_eq!(counters.clipboard_invocations.load(Ordering::SeqCst), 0);

    // 2. Spoofing privileged client_b's SPKI in ControlMessage::Hello under mTLS MUST be rejected
    //    (either via `spki_mismatch` error frame or immediate HTTP/2 RST_STREAM(REFUSED_STREAM))!
    let mut spoof_ctrl = client.open_stream(BusStreamKind::Control).await.unwrap();
    spoof_ctrl
        .send(BusFrame::Control(ControlMessage::Hello {
            protocol_version: linkpulse_proto::BUS_PROTOCOL_VERSION,
            device_id: client_b.device_id.clone(),
            spki_sha256: client_b.spki_sha256.clone(),
            capabilities: HostCapabilities::default(),
        }))
        .await
        .unwrap();
    let spoof_reply = tokio::time::timeout(Duration::from_secs(2), spoof_ctrl.recv())
        .await
        .expect("spoof hello reply timeout");
    match spoof_reply {
        None => {}
        Some(BusFrame::Control(ControlMessage::Error { ref code, .. }))
            if code == "spki_mismatch" => {}
        other => panic!(
            "mTLS Hello SPKI mismatch must be rejected or reset by server, got {other:?}"
        ),
    }

    // 3. Authorize requesting all tools -> intersected down to clipboard_read ONLY.
    let mut control = client.open_stream(BusStreamKind::Control).await.unwrap();
    let auth_reply = client
        .authorize_session(
            &mut control,
            Uuid::new_v4(),
            None,
            SessionPermission {
                view: true,
                input: true,
                tools: ToolPermission::all_enabled(),
            },
        )
        .await
        .expect("authorize");
    assert_eq!(
        auth_reply,
        ControlMessage::AuthorizeResult {
            allowed: true,
            effective_permissions: SessionPermission {
                view: true,
                input: true,
                tools: partial_tools,
            },
            reason: None,
        }
    );

    // 4. All ungranted tool streams MUST be denied and NEVER reach BusinessModule::handle.
    for denied in [
        BusStreamKind::Terminal,
        BusStreamKind::Forward,
        BusStreamKind::Transfer,
    ] {
        let res = client.open_stream(denied).await;
        assert!(
            matches!(res, Err(FoundationError::Unauthorized(_))),
            "ungranted {denied:?} stream must return Unauthorized, got {res:?}"
        );
    }
    assert_eq!(counters.terminal_invocations.load(Ordering::SeqCst), 0);
    assert_eq!(counters.forward_invocations.load(Ordering::SeqCst), 0);
    assert_eq!(counters.transfer_invocations.load(Ordering::SeqCst), 0);

    // 5. Granted Clipboard stream succeeds!
    let mut clip = client
        .open_stream(BusStreamKind::Clipboard)
        .await
        .expect("granted clipboard stream opens");
    clip.send(BusFrame::Clipboard(ClipboardMessage::TextUpdate {
        origin_device_id: client_a.device_id.clone(),
        seq: 1,
        sha256: "abc".to_string(),
        text: "hello".to_string(),
    }))
    .await
    .unwrap();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(2), clip.recv())
            .await
            .unwrap(),
        Some(BusFrame::Clipboard(ClipboardMessage::Ack {
            seq: 1,
            accepted: true,
            ..
        }))
    ));
    assert_eq!(counters.clipboard_invocations.load(Ordering::SeqCst), 1);

    handle.shutdown();
}

#[tokio::test]
async fn p0_2_bus_server_control_revoke_blocks_unauthenticated_and_cross_device_allows_self_only() {
    let dir = TempDirGuard::new("p02-revoke");
    let trust_store = Arc::new(TrustStore::open(dir.path()).unwrap());

    let host_id =
        generate_self_signed_identity("host-p02-rev", &["localhost", "127.0.0.1"]).unwrap();
    let client_a =
        generate_self_signed_identity("ctrl-p02-rev-a", &["localhost", "127.0.0.1"]).unwrap();
    let client_b =
        generate_self_signed_identity("ctrl-p02-rev-b", &["localhost", "127.0.0.1"]).unwrap();

    for c in [&client_a, &client_b] {
        seed_trusted_controller(
            &trust_store,
            &c.device_id,
            &c.spki_sha256,
            LinkPulsePermission::full_control(),
            ToolPermission::all_enabled(),
        );
    }

    let (registry, _counters) = build_instrumented_registry();
    let authority = Arc::new(DefaultSessionAuthority::new(
        host_id.device_id.clone(),
        Arc::clone(&trust_store),
    ));

    // Direct SessionAuthority::revoke_from_peer also enforces strict self-only semantics.
    assert!(matches!(
        authority
            .revoke_from_peer(&client_a.spki_sha256, &client_b.spki_sha256, "direct-cross")
            .await,
        Err(FoundationError::Unauthorized(_))
    ));
    assert!(matches!(
        authority
            .revoke_from_peer("", &client_b.spki_sha256, "empty-caller")
            .await,
        Err(FoundationError::Unauthorized(_))
    ));

    let handle = BusServer::new(
        BusServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            tls: BusTlsServerConfig {
                identity: host_id.clone(),
                require_client_auth: true,
            },
        },
        registry,
    )
    .with_authority(Arc::clone(&authority) as Arc<dyn SessionAuthority>)
    .start()
    .await
    .expect("start bus server");

    let full_perm = SessionPermission {
        view: true,
        input: true,
        tools: ToolPermission::all_enabled(),
    };

    // Establish active authorized victim session (client_b) with Terminal stream.
    let conn_b = BusClient::connect_pinned(
        &prepared_loopback_route(handle.local_addr()),
        &client_b,
        &host_id.spki_sha256,
    )
    .await
    .unwrap();
    let mut ctrl_b = conn_b.open_stream(BusStreamKind::Control).await.unwrap();
    conn_b
        .authorize_session(&mut ctrl_b, Uuid::new_v4(), None, full_perm)
        .await
        .unwrap();
    let mut term_b = conn_b.open_stream(BusStreamKind::Terminal).await.unwrap();
    let tid_b = Uuid::new_v4();
    term_b
        .send(BusFrame::Terminal(TerminalMessage::Open {
            terminal_id: tid_b,
            cols: 80,
            rows: 24,
            shell: None,
            cwd: None,
        }))
        .await
        .unwrap();
    assert!(tokio::time::timeout(Duration::from_secs(2), term_b.recv())
        .await
        .unwrap()
        .is_some());

    // 1. Unauthenticated client_a attempting Revoke (targeting client_b OR itself) MUST fail!
    let conn_a = BusClient::connect_pinned(
        &prepared_loopback_route(handle.local_addr()),
        &client_a,
        &host_id.spki_sha256,
    )
    .await
    .unwrap();
    let mut ctrl_a = conn_a.open_stream(BusStreamKind::Control).await.unwrap();
    for target in [client_b.spki_sha256.clone(), client_a.spki_sha256.clone()] {
        let res = conn_a
            .revoke_and_wait(&mut ctrl_a, target, Some("unauth-revoke".to_string()))
            .await;
        assert!(
            matches!(res, Err(FoundationError::Unauthorized(_))),
            "unauthenticated Revoke must return Unauthorized, got {res:?}"
        );
    }
    assert!(!handle.is_spki_revoked(&client_a.spki_sha256));
    assert!(!handle.is_spki_revoked(&client_b.spki_sha256));

    // 2. Authenticated client_a attempting cross-device Revoke(client_b) or malformed SPKI MUST fail!
    conn_a
        .authorize_session(&mut ctrl_a, Uuid::new_v4(), None, full_perm)
        .await
        .unwrap();
    let mut term_a = conn_a.open_stream(BusStreamKind::Terminal).await.unwrap();
    term_a
        .send(BusFrame::Terminal(TerminalMessage::Open {
            terminal_id: Uuid::new_v4(),
            cols: 80,
            rows: 24,
            shell: None,
            cwd: None,
        }))
        .await
        .unwrap();
    assert!(tokio::time::timeout(Duration::from_secs(2), term_a.recv())
        .await
        .unwrap()
        .is_some());

    for bad_target in [client_b.spki_sha256.clone(), "spki-short".to_string()] {
        let res = conn_a
            .revoke_and_wait(&mut ctrl_a, bad_target, Some("cross-revoke".to_string()))
            .await;
        assert!(
            matches!(res, Err(FoundationError::Unauthorized(_))),
            "cross-device / malformed Revoke must return Unauthorized, got {res:?}"
        );
    }

    // Victim client_b MUST remain completely intact in TrustStore & active Terminal stream!
    assert!(!handle.is_spki_revoked(&client_b.spki_sha256));
    assert!(trust_store.get_controller_by_spki(&client_b.spki_sha256).is_some());
    assert_eq!(
        trust_store.get_controller_tool_permission(&client_b.spki_sha256),
        ToolPermission::all_enabled()
    );
    term_b
        .send(BusFrame::Terminal(TerminalMessage::Input {
            terminal_id: tid_b,
            data_b64: "b2s=".to_string(),
        }))
        .await
        .unwrap();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(2), term_b.recv())
            .await
            .unwrap(),
        Some(BusFrame::Terminal(TerminalMessage::Output { data_b64, .. })) if data_b64 == "b2s="
    ));

    // 3. Authenticated client_a self-revoke succeeds, cancels ONLY client_a, and purges ONLY client_a!
    let self_reply = conn_a
        .revoke_and_wait(
            &mut ctrl_a,
            client_a.spki_sha256.clone(),
            Some("self-revoke".to_string()),
        )
        .await
        .expect("self-revoke should succeed");
    assert!(matches!(self_reply, ControlMessage::Revoke { .. }));
    assert!(
        tokio::time::timeout(Duration::from_secs(2), term_a.recv())
            .await
            .expect("term_a close timeout")
            .is_none(),
        "self-revoked client_a terminal stream must terminate"
    );
    assert!(handle.is_spki_revoked(&client_a.spki_sha256));
    assert!(trust_store.get_controller_by_spki(&client_a.spki_sha256).is_none());
    assert!(!trust_store
        .snapshot()
        .controller_tool_permissions
        .contains_key(&client_a.spki_sha256));

    // Victim client_b is STILL completely untouched!
    assert!(!handle.is_spki_revoked(&client_b.spki_sha256));
    assert!(trust_store.get_controller_by_spki(&client_b.spki_sha256).is_some());
    assert_eq!(
        trust_store.get_controller_tool_permission(&client_b.spki_sha256),
        ToolPermission::all_enabled()
    );

    handle.shutdown();
}

// ===========================================================================
// P0-3: DefaultSessionAuthority permission intersection (requested ∩ trust_cap ∩ grant_scope),
//       view_only Grant never escalates, SameAccountRequired strict enforcement
// ===========================================================================

#[tokio::test]
async fn p0_3_authority_permission_intersection_never_escalates_view_only_grant_or_legacy_trust() {
    let server_url = spawn_control_server(true).await;
    let ctrl_dir = TempDirGuard::new("p03-ctrl");
    let host_dir = TempDirGuard::new("p03-host");

    let mut ctrl_cfg = EngineConfig::new(ctrl_dir.path().to_path_buf());
    ctrl_cfg.server_url_override = Some(server_url.clone());
    ctrl_cfg.enable_mdns = false;
    ctrl_cfg.enable_udp_discovery = false;
    ctrl_cfg.enable_lan_pair_server = false;

    let mut host_cfg = EngineConfig::new(host_dir.path().to_path_buf());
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
            "p03-intersect@linkpulse.dev".to_string(),
            "supersecret".to_string(),
            Some("Alice P03".to_string()),
        )
        .await
        .expect("register ctrl");
    host_engine
        .login(
            "p03-intersect@linkpulse.dev".to_string(),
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

    // Seed controller with FULL trust_cap (FullControl + all 6 tools enabled).
    seed_trusted_controller(
        &host_engine.trust_store(),
        &ctrl_tls_id.device_id,
        &ctrl_tls_id.spki_sha256,
        LinkPulsePermission::full_control(),
        ToolPermission::all_enabled(),
    );

    let full_req = SessionPermission {
        view: true,
        input: true,
        tools: ToolPermission::all_enabled(),
    };

    // 1. Real Control Server issues a `view_only: true` Grant (requested_permissions: None)
    //    which MUST clamp strictly to view_only (no input, no tools).
    let (view_only_grant, _) = ctrl_engine
        .request_session_grant_prepared(&SessionRequest {
            target_device_id: host_device_id.clone(),
            quality: QualityPreset::Balanced,
            view_only: true,
            virtual_display: false,
            client_width: 1920,
            client_height: 1080,
            client_fps: 60,
            client_cert_pem: None,
            client_unique_id: None,
            client_name: Some("P03 Ctrl".to_string()),
            controller_spki_sha256: Some(ctrl_tls_id.spki_sha256.clone()),
            requested_permissions: None,
        })
        .await
        .expect("issue view_only session grant");
    assert_eq!(
        view_only_grant.allowed_permissions,
        SessionPermission::view_only(),
        "Control Server must strictly return view_only for a view_only session grant"
    );

    // 2. Wire BusServer to host_engine.session_authority() and attempt privilege escalation over the bus.
    let (registry, counters) = build_instrumented_registry();
    let bus_handle = BusServer::new(
        BusServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            tls: BusTlsServerConfig {
                identity: host_tls_id.clone(),
                require_client_auth: true,
            },
        },
        registry,
    )
    .with_authority(host_engine.session_authority() as Arc<dyn SessionAuthority>)
    .start()
    .await
    .expect("start bus server");

    let bus_client = BusClient::connect_pinned(
        &prepared_loopback_route(bus_handle.local_addr()),
        &ctrl_tls_id,
        &host_tls_id.spki_sha256,
    )
    .await
    .expect("connect bus");
    let mut control = bus_client.open_stream(BusStreamKind::Control).await.unwrap();

    let auth_res = bus_client
        .authorize_session(
            &mut control,
            view_only_grant.session_id,
            Some(view_only_grant.token.clone()),
            full_req,
        )
        .await
        .expect("authorize with view_only grant");
    assert_eq!(
        auth_res,
        ControlMessage::AuthorizeResult {
            allowed: true,
            effective_permissions: SessionPermission::view_only(),
            reason: None,
        },
        "view_only Grant must strictly cap effective_permissions to view_only (no input, no tools)"
    );

    // Every single tool stream MUST be denied by BusServer and never reach BusinessModule::handle!
    for denied in [
        BusStreamKind::Terminal,
        BusStreamKind::Forward,
        BusStreamKind::Transfer,
        BusStreamKind::Clipboard,
    ] {
        assert!(
            matches!(
                bus_client.open_stream(denied).await,
                Err(FoundationError::Unauthorized(_))
            ),
            "view_only session must deny {denied:?} stream"
        );
    }
    assert_eq!(counters.terminal_invocations.load(Ordering::SeqCst), 0);
    assert_eq!(counters.forward_invocations.load(Ordering::SeqCst), 0);
    assert_eq!(counters.transfer_invocations.load(Ordering::SeqCst), 0);
    assert_eq!(counters.clipboard_invocations.load(Ordering::SeqCst), 0);

    // 3. Exact 3-way asymmetric bitmask intersection: requested ∩ trust_cap ∩ grant_scope.
    let unit_dir = TempDirGuard::new("p03-3way");
    let store = Arc::new(TrustStore::open(unit_dir.path()).unwrap());
    let spki = "spki-1111111111111111111111111111111111111111111111111111111111111111";
    let trust_tools = ToolPermission {
        clipboard_read: true,
        clipboard_write: true,
        file_upload: true,
        file_download: false,
        terminal: true,
        port_mapping: false,
    };
    seed_trusted_controller(
        &store,
        "ctrl-3way",
        spki,
        LinkPulsePermission::full_control(),
        trust_tools,
    );
    let authority = DefaultSessionAuthority::new("host-3way", Arc::clone(&store));
    let now = Utc::now();
    let sid = Uuid::new_v4();

    let grant_tools = ToolPermission {
        clipboard_read: true,
        clipboard_write: false,
        file_upload: true,
        file_download: true,
        terminal: false,
        port_mapping: true,
    };
    let requested_tools = ToolPermission {
        clipboard_read: true,
        clipboard_write: true,
        file_upload: false,
        file_download: true,
        terminal: true,
        port_mapping: true,
    };
    let grant = SessionGrant {
        session_id: sid,
        target_device_id: "host-3way".to_string(),
        token: "tok-3way".to_string(),
        expires_at: now + ChronoDuration::minutes(5),
        candidates: Vec::new(),
        controller_spki_sha256: Some(spki.to_string()),
        allowed_permissions: SessionPermission {
            view: true,
            input: true,
            tools: grant_tools,
        },
        revoked: false,
    };
    let decision = authority
        .authorize(SessionAuthRequest {
            session_id: sid,
            controller_device_id: "ctrl-3way".to_string(),
            controller_spki_sha256: spki.to_string(),
            target_device_id: "host-3way".to_string(),
            requested_permissions: SessionPermission {
                view: true,
                input: true,
                tools: requested_tools,
            },
            grant: Some(grant.clone()),
            grant_token: None,
            account_assertion: None,
            now,
        })
        .await
        .expect("3-way intersection authorized");
    assert_eq!(
        decision.effective_permissions,
        SessionPermission {
            view: true,
            input: true,
            // Only clipboard_read is true in ALL THREE sets!
            tools: ToolPermission {
                clipboard_read: true,
                clipboard_write: false,
                file_upload: false,
                file_download: false,
                terminal: false,
                port_mapping: false,
            },
        }
    );

    // 4. Empty intersection (requested view=false with view_only grant) MUST fail closed!
    let mut vo_grant = grant.clone();
    vo_grant.allowed_permissions = SessionPermission::view_only();
    let empty_err = authority
        .authorize(SessionAuthRequest {
            session_id: sid,
            controller_device_id: "ctrl-3way".to_string(),
            controller_spki_sha256: spki.to_string(),
            target_device_id: "host-3way".to_string(),
            requested_permissions: SessionPermission {
                view: false,
                input: true,
                tools: ToolPermission::all_enabled(),
            },
            grant: Some(vo_grant),
            grant_token: None,
            account_assertion: None,
            now,
        })
        .await;
    assert!(matches!(empty_err, Err(FoundationError::Unauthorized(_))));

    // 5. Legacy TrustStore snapshot (no `controller_tool_permissions`) defaults all 6 tools to false
    //    even if media permission is FullControl and Grant allows all tools!
    let legacy_dir = TempDirGuard::new("p03-legacy");
    let legacy_spki = "spki-2222222222222222222222222222222222222222222222222222222222222222";
    let legacy_json = serde_json::json!({
        "version": 1,
        "auth_policy": "lan_local_trust",
        "trusted_hosts": {},
        "trusted_controllers": {
            legacy_spki: {
                "client_device_id": "legacy-ctrl",
                "client_name": "Legacy",
                "client_os": "macos",
                "client_spki_sha256": legacy_spki,
                "engine_client_uuid": "leg-1",
                "permission": LinkPulsePermission::full_control(),
                "always_use_virtual_display": false,
                "origin": "lan_interactive",
                "account_id": null,
                "trusted_at": now - ChronoDuration::minutes(1),
                "last_seen_at": null
            }
        }
    });
    fs::write(
        legacy_dir.path().join("linkpulse_trust.json"),
        serde_json::to_string_pretty(&legacy_json).unwrap(),
    )
    .unwrap();
    let legacy_store = Arc::new(TrustStore::open(legacy_dir.path()).unwrap());
    let legacy_auth = DefaultSessionAuthority::new("host-legacy", legacy_store);
    let legacy_sid = Uuid::new_v4();
    let legacy_dec = legacy_auth
        .authorize(SessionAuthRequest {
            session_id: legacy_sid,
            controller_device_id: "legacy-ctrl".to_string(),
            controller_spki_sha256: legacy_spki.to_string(),
            target_device_id: "host-legacy".to_string(),
            requested_permissions: full_req,
            grant: Some(SessionGrant {
                session_id: legacy_sid,
                target_device_id: "host-legacy".to_string(),
                token: "tok-leg".to_string(),
                expires_at: now + ChronoDuration::minutes(5),
                candidates: Vec::new(),
                controller_spki_sha256: Some(legacy_spki.to_string()),
                allowed_permissions: full_req,
                revoked: false,
            }),
            grant_token: None,
            account_assertion: None,
            now,
        })
        .await
        .expect("legacy control_only allowed");
    assert_eq!(
        legacy_dec.effective_permissions,
        SessionPermission::control_only(),
        "legacy trust snapshot must never escalate any tool permission"
    );

    bus_handle.shutdown();
    host_engine.shutdown().await;
    ctrl_engine.shutdown().await;
}

#[tokio::test]
async fn p0_3_same_account_required_blocks_missing_or_wrong_account_and_allows_verified_e2e() {
    // Part A: Real Control Server (with URL issuer) + ControlServerAccountDirectory + DefaultSessionAuthority + BusServer!
    let server_url = spawn_control_server(true).await;
    let client = ControlClient::new(&server_url).unwrap();

    let alice_auth = client
        .register(&linkpulse_proto::RegisterRequest {
            account: "alice-p03@linkpulse.dev".to_string(),
            password: "supersecret".to_string(),
            display_name: Some("Alice".to_string()),
        })
        .await
        .expect("register alice");
    let bob_auth = client
        .register(&linkpulse_proto::RegisterRequest {
            account: "bob-p03@linkpulse.dev".to_string(),
            password: "supersecret".to_string(),
            display_name: Some("Bob".to_string()),
        })
        .await
        .expect("register bob");

    let dir = TempDirGuard::new("p03-same-acct");
    let trust_store = Arc::new(TrustStore::open(dir.path()).unwrap());
    trust_store
        .set_auth_policy(RemoteAuthPolicy::SameAccountRequired)
        .unwrap();

    let host_id =
        generate_self_signed_identity("host-p03-strict", &["localhost", "127.0.0.1"]).unwrap();
    let ctrl_id =
        generate_self_signed_identity("ctrl-p03-strict", &["localhost", "127.0.0.1"]).unwrap();
    let untrusted_same_acct_ctrl =
        generate_self_signed_identity("ctrl-p03-untrusted", &["localhost", "127.0.0.1"]).unwrap();

    // Seed ctrl_id locally as fully trusted — SameAccountRequired must STILL demand valid same-account assertion!
    seed_trusted_controller(
        &trust_store,
        &ctrl_id.device_id,
        &ctrl_id.spki_sha256,
        LinkPulsePermission::full_control(),
        ToolPermission::all_enabled(),
    );

    let acct_dir = Arc::new(ControlServerAccountDirectory::with_credentials(
        client.clone(),
        alice_auth.access_token.clone(),
        Some(alice_auth.user.clone()),
    ));
    let authority = Arc::new(
        DefaultSessionAuthority::new(host_id.device_id.clone(), Arc::clone(&trust_store))
            .with_local_account(Some(alice_auth.user.user_id.clone()))
            .with_account_provider(Some(acct_dir)),
    );

    let (registry, counters) = build_instrumented_registry();
    let handle = BusServer::new(
        BusServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            tls: BusTlsServerConfig {
                identity: host_id.clone(),
                require_client_auth: true,
            },
        },
        registry,
    )
    .with_authority(Arc::clone(&authority) as Arc<dyn SessionAuthority>)
    .start()
    .await
    .expect("start strict bus server");

    let conn = BusClient::connect_pinned(
        &prepared_loopback_route(handle.local_addr()),
        &ctrl_id,
        &host_id.spki_sha256,
    )
    .await
    .unwrap();
    let mut ctrl = conn.open_stream(BusStreamKind::Control).await.unwrap();
    let full_req = SessionPermission {
        view: true,
        input: true,
        tools: ToolPermission::all_enabled(),
    };

    // 1. Missing assertion MUST be denied even for a locally trusted controller!
    let missing_res = conn
        .authorize_session(&mut ctrl, Uuid::new_v4(), None, full_req)
        .await
        .unwrap();
    assert!(
        matches!(
            missing_res,
            ControlMessage::AuthorizeResult {
                allowed: false,
                effective_permissions,
                ..
            } if effective_permissions == SessionPermission::deny_all()
        ),
        "SameAccountRequired must deny missing assertion, got {missing_res:?}"
    );

    // 2. Wrong account (Bob's real Control Server signed assertion) MUST be denied AND never leak account IDs!
    let bob_assertion = client
        .issue_trust_assertion(
            &bob_auth.access_token,
            &TrustAssertionIssueRequest {
                client_device_id: ctrl_id.device_id.clone(),
                client_spki_sha256: ctrl_id.spki_sha256.clone(),
                target_device_id: Some(host_id.device_id.clone()),
            },
        )
        .await
        .expect("issue bob assertion");
    let bob_cred = BusAuthCredential {
        grant_token: None,
        account_assertion: Some(bob_assertion.clone()),
    };
    let bob_res = conn
        .authorize_session(
            &mut ctrl,
            Uuid::new_v4(),
            Some(bob_cred.encode_token().unwrap()),
            full_req,
        )
        .await
        .unwrap();
    match bob_res {
        ControlMessage::AuthorizeResult {
            allowed,
            effective_permissions,
            reason,
        } => {
            assert!(!allowed, "wrong-account assertion must be denied");
            assert_eq!(effective_permissions, SessionPermission::deny_all());
            let msg = reason.unwrap_or_default();
            assert!(
                !msg.contains(&alice_auth.user.user_id) && !msg.contains(&bob_auth.user.user_id),
                "account mismatch error must never leak internal account IDs: {msg}"
            );
        }
        other => panic!("expected AuthorizeResult, got {other:?}"),
    }

    // 3. Forged signature / wrong target_device_id / expired assertion MUST be denied!
    let alice_assertion = client
        .issue_trust_assertion(
            &alice_auth.access_token,
            &TrustAssertionIssueRequest {
                client_device_id: ctrl_id.device_id.clone(),
                client_spki_sha256: ctrl_id.spki_sha256.clone(),
                target_device_id: Some(host_id.device_id.clone()),
            },
        )
        .await
        .expect("issue alice assertion");

    let mut forged = alice_assertion.clone();
    forged.signature = "hmac-sha256:0000000000000000000000000000000000000000000000000000000000000000".to_string();
    let forged_cred = BusAuthCredential {
        grant_token: None,
        account_assertion: Some(forged),
    };
    assert!(matches!(
        conn.authorize_session(
            &mut ctrl,
            Uuid::new_v4(),
            Some(forged_cred.encode_token().unwrap()),
            full_req,
        )
        .await
        .unwrap(),
        ControlMessage::AuthorizeResult { allowed: false, .. }
    ));

    let wrong_target_assertion = client
        .issue_trust_assertion(
            &alice_auth.access_token,
            &TrustAssertionIssueRequest {
                client_device_id: ctrl_id.device_id.clone(),
                client_spki_sha256: ctrl_id.spki_sha256.clone(),
                target_device_id: Some("some-other-host".to_string()),
            },
        )
        .await
        .expect("issue wrong-target assertion");
    let wrong_target_cred = BusAuthCredential {
        grant_token: None,
        account_assertion: Some(wrong_target_assertion),
    };
    assert!(matches!(
        conn.authorize_session(
            &mut ctrl,
            Uuid::new_v4(),
            Some(wrong_target_cred.encode_token().unwrap()),
            full_req,
        )
        .await
        .unwrap(),
        ControlMessage::AuthorizeResult { allowed: false, .. }
    ));

    // 4. Valid same-account assertion + view_only Grant -> authorized with ONLY view_only (no tools)!
    let sid = Uuid::new_v4();
    authority.register_grant(SessionGrant {
        session_id: sid,
        target_device_id: host_id.device_id.clone(),
        token: "tok-strict-vo".to_string(),
        expires_at: Utc::now() + ChronoDuration::minutes(5),
        candidates: Vec::new(),
        controller_spki_sha256: Some(ctrl_id.spki_sha256.clone()),
        allowed_permissions: SessionPermission::view_only(),
        revoked: false,
    });
    let valid_cred = BusAuthCredential {
        grant_token: Some("tok-strict-vo".to_string()),
        account_assertion: Some(alice_assertion.clone()),
    };
    let ok_res = conn
        .authorize_session(
            &mut ctrl,
            sid,
            Some(valid_cred.encode_token().unwrap()),
            full_req,
        )
        .await
        .unwrap();
    assert_eq!(
        ok_res,
        ControlMessage::AuthorizeResult {
            allowed: true,
            effective_permissions: SessionPermission::view_only(),
            reason: None,
        }
    );
    assert!(matches!(
        conn.open_stream(BusStreamKind::Terminal).await,
        Err(FoundationError::Unauthorized(_))
    ));
    assert_eq!(counters.terminal_invocations.load(Ordering::SeqCst), 0);

    // 5. Same-account peer NOT in local TrustStore gets least-privilege control_only (zero tools)!
    let untrusted_assertion = client
        .issue_trust_assertion(
            &alice_auth.access_token,
            &TrustAssertionIssueRequest {
                client_device_id: untrusted_same_acct_ctrl.device_id.clone(),
                client_spki_sha256: untrusted_same_acct_ctrl.spki_sha256.clone(),
                target_device_id: Some(host_id.device_id.clone()),
            },
        )
        .await
        .expect("issue untrusted same-account assertion");
    let untrusted_dec = authority
        .authorize(SessionAuthRequest {
            session_id: Uuid::new_v4(),
            controller_device_id: untrusted_same_acct_ctrl.device_id.clone(),
            controller_spki_sha256: untrusted_same_acct_ctrl.spki_sha256.clone(),
            target_device_id: host_id.device_id.clone(),
            requested_permissions: full_req,
            grant: None,
            grant_token: None,
            account_assertion: Some(untrusted_assertion),
            now: Utc::now(),
        })
        .await
        .expect("verified same-account peer gets least-privilege control_only");
    assert_eq!(
        untrusted_dec.effective_permissions,
        SessionPermission::control_only()
    );

    // 6. SameAccountRequired with account_provider = None MUST fail closed!
    let no_provider_auth =
        DefaultSessionAuthority::new(host_id.device_id.clone(), Arc::clone(&trust_store))
            .with_local_account(Some(alice_auth.user.user_id.clone()));
    assert!(matches!(
        no_provider_auth
            .authorize(SessionAuthRequest {
                session_id: Uuid::new_v4(),
                controller_device_id: ctrl_id.device_id.clone(),
                controller_spki_sha256: ctrl_id.spki_sha256.clone(),
                target_device_id: host_id.device_id.clone(),
                requested_permissions: SessionPermission::view_only(),
                grant: None,
                grant_token: None,
                account_assertion: Some(alice_assertion),
                now: Utc::now(),
            })
            .await,
        Err(FoundationError::Unauthorized(_))
    ));

    // Also test expired assertion directly via StubAccountProvider.
    let stub_auth = DefaultSessionAuthority::new("host-exp", Arc::clone(&trust_store))
        .with_local_account(Some("user-alice".to_string()))
        .with_account_provider(Some(Arc::new(StubAccountProvider {
            local_account: "user-alice".to_string(),
            expected_signature: "sig-ok".to_string(),
        })));
    let now = Utc::now();
    let expired_assn = AccountTrustAssertion {
        issuer: "http://127.0.0.1:8787".to_string(),
        account_id: "user-alice".to_string(),
        account_hash: compute_account_hash("user-alice"),
        client_device_id: ctrl_id.device_id.clone(),
        client_spki_sha256: ctrl_id.spki_sha256.clone(),
        target_device_id: Some("host-exp".to_string()),
        issued_at: now - ChronoDuration::minutes(10),
        expires_at: now - ChronoDuration::seconds(1),
        signature: "sig-ok".to_string(),
    };
    assert!(matches!(
        stub_auth
            .authorize(SessionAuthRequest {
                session_id: Uuid::new_v4(),
                controller_device_id: ctrl_id.device_id,
                controller_spki_sha256: ctrl_id.spki_sha256,
                target_device_id: "host-exp".to_string(),
                requested_permissions: SessionPermission::view_only(),
                grant: None,
                grant_token: None,
                account_assertion: Some(expired_assn),
                now,
            })
            .await,
        Err(FoundationError::Unauthorized(_))
    ));

    handle.shutdown();
}

// ===========================================================================
// P0-4: Atomic revocation full chain: block active BusServer sessions & new
//       streams FIRST, purge TrustStore & controller_tool_permissions, and
//       NEVER silently swallow persistence errors
// ===========================================================================

/// Spy wrapper proving that `BusServerHandle::revoke_spki` blocks active BusServer sessions &
/// new streams BEFORE `SessionAuthority::revoke` persists to disk.
struct OrderingProbeAuthority {
    inner: Arc<DefaultSessionAuthority>,
    bus_revoked_before_persist: Arc<AtomicBool>,
    observed_cancel_before_persist: Arc<AtomicBool>,
    check_cancel_rx: watch::Receiver<bool>,
    check_new_stream_tx: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    new_stream_blocked_rx: Mutex<Option<tokio::sync::oneshot::Receiver<bool>>>,
}

#[async_trait]
impl SessionAuthority for OrderingProbeAuthority {
    async fn authorize(
        &self,
        req: SessionAuthRequest,
    ) -> Result<SessionAuthDecision, FoundationError> {
        self.inner.authorize(req).await
    }

    async fn revoke(&self, spki_sha256: &str, reason: &str) -> Result<(), FoundationError> {
        // At entry to SessionAuthority::revoke (BEFORE TrustStore disk persistence):
        // 1. Verify active BusServer module cancel signal has already flipped to true!
        let mut rx = self.check_cancel_rx.clone();
        let cancelled_now = tokio::time::timeout(Duration::from_secs(1), async {
            while !*rx.borrow() {
                if rx.changed().await.is_err() {
                    break;
                }
            }
            *rx.borrow()
        })
        .await
        .unwrap_or(false);
        self.observed_cancel_before_persist
            .store(cancelled_now, Ordering::SeqCst);

        // 2. Ask client task to attempt open_stream() RIGHT NOW before persistence runs!
        if let Some(tx) = self.check_new_stream_tx.lock().unwrap().take() {
            let _ = tx.send(());
        }
        let rx_blocked_opt = self.new_stream_blocked_rx.lock().unwrap().take();
        if let Some(rx_blocked) = rx_blocked_opt {
            if let Ok(blocked) = tokio::time::timeout(Duration::from_secs(2), rx_blocked).await {
                self.bus_revoked_before_persist
                    .store(blocked.unwrap_or(false), Ordering::SeqCst);
            }
        }

        // 3. Only now execute TrustStore persistence.
        self.inner.revoke(spki_sha256, reason).await
    }

    fn subscribe_revocation_events(&self) -> Option<broadcast::Receiver<SessionRevocationEvent>> {
        self.inner.subscribe_revocation_events()
    }
}

#[tokio::test]
async fn p0_4_atomic_revoke_blocks_active_bus_streams_first_then_purges_trust_and_tool_permissions() {
    let dir = TempDirGuard::new("p04-happy");
    let trust_store = Arc::new(TrustStore::open(dir.path()).unwrap());

    let host_id =
        generate_self_signed_identity("host-p04-happy", &["localhost", "127.0.0.1"]).unwrap();
    let client_id =
        generate_self_signed_identity("ctrl-p04-happy", &["localhost", "127.0.0.1"]).unwrap();

    seed_trusted_controller(
        &trust_store,
        &client_id.device_id,
        &client_id.spki_sha256,
        LinkPulsePermission::full_control(),
        ToolPermission::all_enabled(),
    );
    assert!(trust_store.get_controller_by_spki(&client_id.spki_sha256).is_some());
    assert!(trust_store
        .snapshot()
        .controller_tool_permissions
        .contains_key(&client_id.spki_sha256));

    let (registry, mut counters) = build_instrumented_registry();
    let inner_auth = Arc::new(DefaultSessionAuthority::new(
        host_id.device_id.clone(),
        Arc::clone(&trust_store),
    ));

    let bus_revoked_before_persist = Arc::new(AtomicBool::new(false));
    let observed_cancel_before_persist = Arc::new(AtomicBool::new(false));
    let (trigger_probe_tx, trigger_probe_rx) = tokio::sync::oneshot::channel::<()>();
    let (probe_result_tx, probe_result_rx) = tokio::sync::oneshot::channel::<bool>();

    let spy_auth = Arc::new(OrderingProbeAuthority {
        inner: Arc::clone(&inner_auth),
        bus_revoked_before_persist: Arc::clone(&bus_revoked_before_persist),
        observed_cancel_before_persist: Arc::clone(&observed_cancel_before_persist),
        check_cancel_rx: counters.terminal_cancelled_rx.clone(),
        check_new_stream_tx: Mutex::new(Some(trigger_probe_tx)),
        new_stream_blocked_rx: Mutex::new(Some(probe_result_rx)),
    });

    let mut host_caps = HostCapabilities::default();
    host_caps.tools = ToolCapabilities {
        bus_tls_h2: true,
        terminal: true,
        port_mapping: true,
        clipboard_text: true,
        clipboard_files: true,
        file_transfer: true,
        drag_drop: true,
        host_send_float: true,
    };

    let handle = BusServer::new(
        BusServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            tls: BusTlsServerConfig {
                identity: host_id.clone(),
                require_client_auth: true,
            },
        },
        registry,
    )
    .with_authority(spy_auth)
    .with_host_capabilities(host_caps)
    .start()
    .await
    .expect("start bus server");

    let full_perm = SessionPermission {
        view: true,
        input: true,
        tools: ToolPermission::all_enabled(),
    };
    let client = Arc::new(
        BusClient::connect_pinned(
            &prepared_loopback_route(handle.local_addr()),
            &client_id,
            &host_id.spki_sha256,
        )
        .await
        .expect("connect"),
    );

    let mut control = client.open_stream(BusStreamKind::Control).await.unwrap();
    client
        .authorize_session(&mut control, Uuid::new_v4(), None, full_perm)
        .await
        .unwrap();

    // Open ALL 5 active non-Control logical streams before revocation.
    let events = client.open_stream(BusStreamKind::Events).await.unwrap();
    let mut terminal = client.open_stream(BusStreamKind::Terminal).await.unwrap();
    let mut transfer = client.open_stream(BusStreamKind::Transfer).await.unwrap();
    let mut forward = client.open_stream(BusStreamKind::Forward).await.unwrap();
    let mut clipboard = client.open_stream(BusStreamKind::Clipboard).await.unwrap();

    // Activate each module handler so all 4 are actively running inside BusinessModule::handle.
    terminal
        .send(BusFrame::Terminal(TerminalMessage::Open {
            terminal_id: Uuid::new_v4(),
            cols: 80,
            rows: 24,
            shell: None,
            cwd: None,
        }))
        .await
        .unwrap();
    assert!(tokio::time::timeout(Duration::from_secs(2), terminal.recv())
        .await
        .unwrap()
        .is_some());
    forward
        .send(BusFrame::Forward(ForwardMessage::ListRules))
        .await
        .unwrap();
    assert!(tokio::time::timeout(Duration::from_secs(2), forward.recv())
        .await
        .unwrap()
        .is_some());
    transfer
        .send(BusFrame::Transfer(TransferMessage::Cancel {
            transfer_id: Uuid::new_v4(),
            reason: Some("arm".to_string()),
        }))
        .await
        .unwrap();
    assert!(tokio::time::timeout(Duration::from_secs(2), transfer.recv())
        .await
        .unwrap()
        .is_some());
    clipboard
        .send(BusFrame::Clipboard(ClipboardMessage::TextUpdate {
            origin_device_id: client_id.device_id.clone(),
            seq: 1,
            sha256: "h".to_string(),
            text: "arm".to_string(),
        }))
        .await
        .unwrap();
    assert!(tokio::time::timeout(Duration::from_secs(2), clipboard.recv())
        .await
        .unwrap()
        .is_some());

    // Spawn a probe task that attempts open_stream() mid-revoke BEFORE TrustStore persistence runs!
    let client_for_probe = Arc::clone(&client);
    let probe_task = tokio::spawn(async move {
        if trigger_probe_rx.await.is_ok() {
            let blocked = matches!(
                client_for_probe.open_stream(BusStreamKind::Terminal).await,
                Err(FoundationError::Revoked(_))
            );
            let _ = probe_result_tx.send(blocked);
        }
    });

    // Execute full-chain atomic revoke!
    let cancelled_sessions = handle
        .revoke_spki(&client_id.spki_sha256, "p04-atomic-revoke")
        .await
        .expect("atomic revoke succeeds");
    assert_eq!(cancelled_sessions, 1);
    let _ = probe_task.await;

    // 1. Ordering invariant: BusServer MUST have cancelled live streams & blocked new openings
    //    BEFORE SessionAuthority::revoke persisted to disk!
    assert!(
        observed_cancel_before_persist.load(Ordering::SeqCst),
        "active BusServer sessions MUST be cancelled BEFORE TrustStore persistence"
    );
    assert!(
        bus_revoked_before_persist.load(Ordering::SeqCst),
        "new BusServer stream openings MUST already fail with Revoked BEFORE TrustStore persistence"
    );

    // 2. All 4 active business modules observed cancel_tx and all 5 client streams closed promptly.
    wait_cancelled(&mut counters.terminal_cancelled_rx, "terminal").await;
    wait_cancelled(&mut counters.forward_cancelled_rx, "forward").await;
    wait_cancelled(&mut counters.transfer_cancelled_rx, "transfer").await;
    wait_cancelled(&mut counters.clipboard_cancelled_rx, "clipboard").await;

    for (name, mut st) in [
        ("events", events),
        ("terminal", terminal),
        ("transfer", transfer),
        ("forward", forward),
        ("clipboard", clipboard),
    ] {
        assert!(
            tokio::time::timeout(Duration::from_secs(2), st.recv())
                .await
                .unwrap_or_else(|_| panic!("{name} stream close timeout"))
                .is_none(),
            "{name} stream must terminate immediately after atomic revoke"
        );
    }

    // 3. Reconnecting with a brand-new BusClient carrying the revoked cert is also rejected as Revoked!
    let fresh_conn = BusClient::connect_pinned(
        &prepared_loopback_route(handle.local_addr()),
        &client_id,
        &host_id.spki_sha256,
    )
    .await
    .expect("TLS connects, then bus rejects revoked SPKI");
    assert!(matches!(
        fresh_conn.open_stream(BusStreamKind::Control).await,
        Err(FoundationError::Revoked(_))
    ));
    assert!(matches!(
        fresh_conn.open_stream(BusStreamKind::Terminal).await,
        Err(FoundationError::Revoked(_))
    ));

    // 4. TrustStore (both live AND freshly reopened from disk) purged controller AND tool permissions!
    assert!(trust_store.get_controller_by_spki(&client_id.spki_sha256).is_none());
    assert_eq!(
        trust_store.get_controller_tool_permission(&client_id.spki_sha256),
        ToolPermission::none()
    );
    assert!(!trust_store
        .snapshot()
        .controller_tool_permissions
        .contains_key(&client_id.spki_sha256));

    let reopened = TrustStore::open(dir.path()).expect("reopen trust store from disk");
    assert!(reopened.get_controller_by_spki(&client_id.spki_sha256).is_none());
    assert!(!reopened
        .snapshot()
        .controller_tool_permissions
        .contains_key(&client_id.spki_sha256));

    // Re-adding controller without explicit tool permissions starts clean at ToolPermission::none().
    reopened
        .upsert_controller(TrustedControllerRecord {
            client_device_id: client_id.device_id.clone(),
            client_name: "Re-paired".to_string(),
            client_os: DeviceOs::Macos,
            client_spki_sha256: client_id.spki_sha256.clone(),
            engine_client_uuid: None,
            permission: LinkPulsePermission::full_control(),
            always_use_virtual_display: false,
            origin: TrustOrigin::LanInteractive,
            account_id: None,
            trusted_at: Utc::now(),
            last_seen_at: None,
        })
        .unwrap();
    assert_eq!(
        reopened.get_controller_tool_permission(&client_id.spki_sha256),
        ToolPermission::none()
    );

    handle.shutdown();
}

#[tokio::test]
async fn p0_4_atomic_revoke_never_swallows_persistence_errors_while_still_cutting_live_bus() {
    let dir = TempDirGuard::new("p04-persist-fail");
    let trust_store = Arc::new(TrustStore::open(dir.path()).unwrap());

    let host_id =
        generate_self_signed_identity("host-p04-fail", &["localhost", "127.0.0.1"]).unwrap();
    let client_1 =
        generate_self_signed_identity("ctrl-p04-f1", &["localhost", "127.0.0.1"]).unwrap();
    let client_2 =
        generate_self_signed_identity("ctrl-p04-f2", &["localhost", "127.0.0.1"]).unwrap();
    let client_3 =
        generate_self_signed_identity("ctrl-p04-f3", &["localhost", "127.0.0.1"]).unwrap();

    for c in [&client_1, &client_2, &client_3] {
        seed_trusted_controller(
            &trust_store,
            &c.device_id,
            &c.spki_sha256,
            LinkPulsePermission::full_control(),
            ToolPermission::all_enabled(),
        );
    }

    let (registry, _counters) = build_instrumented_registry();
    let authority = Arc::new(DefaultSessionAuthority::new(
        host_id.device_id.clone(),
        Arc::clone(&trust_store),
    ));
    let handle = BusServer::new(
        BusServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            tls: BusTlsServerConfig {
                identity: host_id.clone(),
                require_client_auth: true,
            },
        },
        registry,
    )
    .with_authority(Arc::clone(&authority) as Arc<dyn SessionAuthority>)
    .start()
    .await
    .expect("start bus server");

    let full_perm = SessionPermission {
        view: true,
        input: true,
        tools: ToolPermission::all_enabled(),
    };

    let open_active_session = |identity: linkpulse_core::foundation::DeviceIdentityRef| {
        let addr = handle.local_addr();
        let host_spki = host_id.spki_sha256.clone();
        async move {
            let conn =
                BusClient::connect_pinned(&prepared_loopback_route(addr), &identity, &host_spki)
                    .await
                    .unwrap();
            let mut ctrl = conn.open_stream(BusStreamKind::Control).await.unwrap();
            conn.authorize_session(&mut ctrl, Uuid::new_v4(), None, full_perm)
                .await
                .unwrap();
            let events = conn.open_stream(BusStreamKind::Events).await.unwrap();
            let mut term = conn.open_stream(BusStreamKind::Terminal).await.unwrap();
            term.send(BusFrame::Terminal(TerminalMessage::Open {
                terminal_id: Uuid::new_v4(),
                cols: 80,
                rows: 24,
                shell: None,
                cwd: None,
            }))
            .await
            .unwrap();
            assert!(tokio::time::timeout(Duration::from_secs(2), term.recv())
                .await
                .unwrap()
                .is_some());
            (conn, ctrl, events, term)
        }
    };

    let (conn1, _ctrl1, mut ev1, mut term1) = open_active_session(client_1.clone()).await;
    let (conn2, _ctrl2, mut ev2, mut term2) = open_active_session(client_2.clone()).await;
    let (conn3, mut ctrl3, mut ev3, mut term3) = open_active_session(client_3.clone()).await;

    // Break TrustStore persistence deterministically by replacing linkpulse_trust.json with a directory.
    fs::remove_file(trust_store.path()).unwrap();
    fs::create_dir(trust_store.path()).unwrap();

    // Path 1: DefaultSessionAuthority::revoke -> MUST return Err(Io), cut live BusServer via broadcast,
    //         block new streams & future authorize(), and purge in-memory TrustStore + tool permissions!
    let err1 = authority.revoke(&client_1.spki_sha256, "path1-persist-fail").await;
    assert!(
        matches!(err1, Err(FoundationError::Io(_))),
        "DefaultSessionAuthority::revoke must propagate TrustStore persistence error, got {err1:?}"
    );
    assert!(tokio::time::timeout(Duration::from_secs(2), term1.recv()).await.unwrap().is_none());
    assert!(tokio::time::timeout(Duration::from_secs(2), ev1.recv()).await.unwrap().is_none());
    assert!(handle.is_spki_revoked(&client_1.spki_sha256));
    assert!(matches!(
        conn1.open_stream(BusStreamKind::Terminal).await,
        Err(FoundationError::Revoked(_))
    ));
    assert!(trust_store.get_controller_by_spki(&client_1.spki_sha256).is_none());
    assert!(!trust_store
        .snapshot()
        .controller_tool_permissions
        .contains_key(&client_1.spki_sha256));

    // Path 2: BusServerHandle::revoke_spki -> MUST return Err(Io) AND still cut live streams!
    let err2 = handle
        .revoke_spki(&client_2.spki_sha256, "path2-persist-fail")
        .await;
    assert!(
        matches!(err2, Err(FoundationError::Io(_))),
        "BusServerHandle::revoke_spki must propagate TrustStore persistence error, got {err2:?}"
    );
    assert!(tokio::time::timeout(Duration::from_secs(2), term2.recv()).await.unwrap().is_none());
    assert!(tokio::time::timeout(Duration::from_secs(2), ev2.recv()).await.unwrap().is_none());
    assert!(handle.is_spki_revoked(&client_2.spki_sha256));
    assert!(matches!(
        conn2.open_stream(BusStreamKind::Terminal).await,
        Err(FoundationError::Revoked(_))
    ));
    assert!(trust_store.get_controller_by_spki(&client_2.spki_sha256).is_none());

    // Path 3: Remote self-revoke via ControlMessage::Revoke -> MUST surface Err(Io) AND still cut streams!
    let err3 = conn3
        .revoke_and_wait(
            &mut ctrl3,
            client_3.spki_sha256.clone(),
            Some("path3-persist-fail".to_string()),
        )
        .await;
    assert!(
        matches!(err3, Err(FoundationError::Io(_))),
        "ControlMessage::Revoke self-revoke must propagate persistence error, got {err3:?}"
    );
    assert!(tokio::time::timeout(Duration::from_secs(2), term3.recv()).await.unwrap().is_none());
    assert!(tokio::time::timeout(Duration::from_secs(2), ev3.recv()).await.unwrap().is_none());
    assert!(handle.is_spki_revoked(&client_3.spki_sha256));
    assert!(matches!(
        conn3.open_stream(BusStreamKind::Terminal).await,
        Err(FoundationError::Revoked(_))
    ));

    // Path 4 (Windows-specific): Exclusive share_mode(0) file lock triggers MoveFileExW failure
    // without corrupting/deleting linkpulse_trust.json AND still surfaces Err(Io) + cuts streams!
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;

        fs::remove_dir(trust_store.path()).unwrap();
        let client_4 =
            generate_self_signed_identity("ctrl-p04-winlock", &["localhost", "127.0.0.1"]).unwrap();
        seed_trusted_controller(
            &trust_store,
            &client_4.device_id,
            &client_4.spki_sha256,
            LinkPulsePermission::full_control(),
            ToolPermission::all_enabled(),
        );
        let (conn4, _ctrl4, mut ev4, mut term4) = open_active_session(client_4.clone()).await;

        let lock_file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(trust_store.path())
            .expect("exclusively lock linkpulse_trust.json");

        let win_err = handle
            .revoke_spki(&client_4.spki_sha256, "win-share-lock")
            .await;
        assert!(
            matches!(win_err, Err(FoundationError::Io(_))),
            "Windows MoveFileExW lock failure must return Err(Io), got {win_err:?}"
        );
        assert!(tokio::time::timeout(Duration::from_secs(2), term4.recv()).await.unwrap().is_none());
        assert!(tokio::time::timeout(Duration::from_secs(2), ev4.recv()).await.unwrap().is_none());
        assert!(matches!(
            conn4.open_stream(BusStreamKind::Terminal).await,
            Err(FoundationError::Revoked(_))
        ));
        drop(lock_file);
        assert!(
            trust_store.path().exists(),
            "failed atomic replace on Windows must never delete existing linkpulse_trust.json"
        );
    }

    handle.shutdown();
}

// ===========================================================================
// P0-5: FileCredentialStore + SecretVault encrypted JWT &
//       FileSecretVault::new strict no-plaintext-fallback
// ===========================================================================

#[tokio::test]
async fn p0_5_file_secret_vault_new_refuses_plaintext_fallback_and_fails_closed_with_credential_store() {
    let dir = TempDirGuard::new("p05-deny");

    // 1. FileSecretVault::new MUST reject all secret operations and never create a plaintext secrets file.
    #[allow(deprecated)]
    let denied_vault = Arc::new(FileSecretVault::new(dir.path()));
    assert!(matches!(
        denied_vault.set_secret(ACCESS_TOKEN_VAULT_KEY, b"eyJ.plaintext.denied"),
        Err(TrustStoreError::Vault(_))
    ));
    assert!(matches!(
        denied_vault.get_secret(ACCESS_TOKEN_VAULT_KEY),
        Err(TrustStoreError::Vault(_))
    ));
    assert!(matches!(
        denied_vault.delete_secret(ACCESS_TOKEN_VAULT_KEY),
        Err(TrustStoreError::Vault(_))
    ));
    assert!(
        !denied_vault.path().exists(),
        "FileSecretVault::new must never create linkpulse_secrets.json on disk"
    );

    // 2. FileCredentialStore::with_vault + FileSecretVault::new fails closed on save & load!
    let store = FileCredentialStore::with_vault(dir.path(), denied_vault.clone());
    let secret_jwt = "eyJhbGciOiJIUzI1NiJ9.super-secret-never-plaintext.sig999";
    let mut st = PersistedState::default();
    st.access_token = Some(secret_jwt.to_string());
    assert!(
        matches!(store.save(&st), Err(CoreError::Storage(_))),
        "FileCredentialStore::save must fail closed when vault refuses writes"
    );
    if store.path().exists() {
        let on_disk = fs::read_to_string(store.path()).unwrap_or_default();
        assert!(
            !on_disk.contains(secret_jwt),
            "JWT must NEVER fall back to plaintext linkpulse_state.json on vault error"
        );
    }

    // Legacy file with plaintext JWT + disabled FileSecretVault::new MUST fail closed on load()!
    let legacy_dir = TempDirGuard::new("p05-deny-load");
    let legacy_writer = FileCredentialStore::new(legacy_dir.path());
    legacy_writer.save(&st).expect("write legacy fixture");
    #[allow(deprecated)]
    let denied_vault_2 = Arc::new(FileSecretVault::new(legacy_dir.path()));
    let guarded_loader = FileCredentialStore::with_vault(legacy_dir.path(), denied_vault_2);
    assert!(
        matches!(guarded_loader.load(), Err(CoreError::Storage(_))),
        "loading state with disabled FileSecretVault::new must fail closed, never silently accept plaintext"
    );

    // 3. E2E LinkPulseEngine::start with disabled FileSecretVault::new against real Control Server:
    //    register() MUST fail closed and NEVER leak the issued JWT to linkpulse_state.json!
    let server_url = spawn_control_server(true).await;
    let eng_dir = TempDirGuard::new("p05-eng-deny");
    #[allow(deprecated)]
    let eng_denied_vault = Arc::new(FileSecretVault::new(eng_dir.path()));
    let mut cfg = EngineConfig::new(eng_dir.path().to_path_buf());
    cfg.server_url_override = Some(server_url);
    cfg.enable_mdns = false;
    cfg.enable_udp_discovery = false;
    cfg.enable_lan_pair_server = false;
    cfg.secret_vault = Some(eng_denied_vault);

    let engine = LinkPulseEngine::start(cfg)
        .await
        .expect("initial boot with empty state succeeds");
    let reg_res = engine
        .register(
            "p05-fail@linkpulse.dev".to_string(),
            "supersecret".to_string(),
            Some("FailClosed".to_string()),
        )
        .await;
    assert!(
        matches!(reg_res, Err(CoreError::Storage(_))),
        "register must fail closed when SecretVault rejects storing JWT, got {reg_res:?}"
    );
    let raw_state = fs::read_to_string(eng_dir.path().join("linkpulse_state.json")).unwrap();
    assert!(
        !raw_state.contains("eyJ"),
        "linkpulse_state.json must not contain any plaintext JWT after failed vault write"
    );
    engine.shutdown().await;
}

#[tokio::test]
async fn p0_5_file_credential_store_with_encrypted_vault_protects_migrates_detects_tamper_and_clears_jwt_e2e() {
    let dir = TempDirGuard::new("p05-enc");
    let vault_path = dir.path().join("sealed_os_vault.json");
    let master_key = [0x5Au8; 32];
    let vault = Arc::new(EncryptedDiskVault::new(vault_path.clone(), master_key));

    // 1. Save JWT via FileCredentialStore::with_vault -> zero plaintext on disk in BOTH files!
    let store = FileCredentialStore::with_vault(dir.path(), vault.clone());
    let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.p05-encrypted-payload.sig777";
    let mut state = store.load().expect("initial load");
    state.access_token = Some(jwt.to_string());
    state.user = Some(UserProfile {
        user_id: "u-p05".to_string(),
        account: "enc@linkpulse.dev".to_string(),
        display_name: "EncryptedUser".to_string(),
    });
    store.save(&state).expect("save encrypted state");

    let state_raw = fs::read_to_string(store.path()).expect("read linkpulse_state.json");
    assert!(
        !state_raw.contains(jwt) && !state_raw.contains("p05-encrypted-payload"),
        "linkpulse_state.json must NEVER contain plaintext JWT"
    );
    let vault_raw = fs::read_to_string(vault.path()).expect("read encrypted vault file");
    assert!(
        !vault_raw.contains(jwt) && !vault_raw.contains("p05-encrypted-payload"),
        "encrypted vault file on disk must store ciphertext only, never plaintext JWT"
    );

    // Reloading through a fresh FileCredentialStore recovers the exact JWT.
    let reloaded = FileCredentialStore::with_vault(dir.path(), vault.clone())
        .load()
        .expect("reload encrypted JWT");
    assert_eq!(reloaded.access_token.as_deref(), Some(jwt));

    // 2. Tampering with encrypted vault ciphertext MUST fail closed on load()!
    let mut tampered_map: HashMap<String, Vec<u8>> =
        serde_json::from_str(&fs::read_to_string(vault.path()).unwrap()).unwrap();
    let entry = tampered_map.get_mut(ACCESS_TOKEN_VAULT_KEY).unwrap();
    let last_idx = entry.len() - 1;
    entry[last_idx] ^= 0xFF;
    fs::write(vault.path(), serde_json::to_string_pretty(&tampered_map).unwrap()).unwrap();
    assert!(
        matches!(store.load(), Err(CoreError::Storage(_))),
        "tampered vault ciphertext must fail closed on load"
    );

    // 3. Legacy plaintext JWT migration: auto-encrypts into vault and immediately scrubs state file!
    let mig_dir = TempDirGuard::new("p05-migrate");
    let legacy_jwt = "eyJ.legacy-plaintext-jwt-to-scrub.12345";
    let legacy_store = FileCredentialStore::new(mig_dir.path());
    let mut legacy_state = PersistedState::default();
    legacy_state.access_token = Some(legacy_jwt.to_string());
    legacy_store.save(&legacy_state).unwrap();
    assert!(fs::read_to_string(legacy_store.path())
        .unwrap()
        .contains(legacy_jwt));

    let mig_vault = Arc::new(EncryptedDiskVault::new(
        mig_dir.path().join("sealed_mig_vault.json"),
        [0xA5u8; 32],
    ));
    let secured_store = FileCredentialStore::with_vault(mig_dir.path(), mig_vault.clone());
    let migrated = secured_store.load().expect("migrate legacy JWT");
    assert_eq!(migrated.access_token.as_deref(), Some(legacy_jwt));
    assert!(
        !fs::read_to_string(secured_store.path())
            .unwrap()
            .contains(legacy_jwt),
        "legacy plaintext JWT must be scrubbed from linkpulse_state.json immediately"
    );
    assert!(
        !fs::read_to_string(mig_vault.path())
            .unwrap()
            .contains(legacy_jwt),
        "migrated vault must store ciphertext only"
    );

    // 4. Full LinkPulseEngine E2E: register -> restart recovery -> logout clears vault!
    let server_url = spawn_control_server(true).await;
    let e2e_dir = TempDirGuard::new("p05-e2e");
    let e2e_vault = Arc::new(EncryptedDiskVault::new(
        e2e_dir.path().join("sealed_e2e_vault.json"),
        [0x3Cu8; 32],
    ));

    let make_cfg = |url: String, v: Arc<dyn SecretVault>| {
        let mut cfg = EngineConfig::new(e2e_dir.path().to_path_buf());
        cfg.server_url_override = Some(url);
        cfg.enable_mdns = false;
        cfg.enable_udp_discovery = false;
        cfg.enable_lan_pair_server = false;
        cfg.secret_vault = Some(v);
        cfg
    };

    let engine1 = LinkPulseEngine::start(make_cfg(server_url.clone(), e2e_vault.clone()))
        .await
        .expect("start engine1 with encrypted vault");
    let auth = engine1
        .register(
            "p05-e2e@linkpulse.dev".to_string(),
            "supersecret".to_string(),
            Some("VaultE2E".to_string()),
        )
        .await
        .expect("register");
    assert!(
        !fs::read_to_string(e2e_dir.path().join("linkpulse_state.json"))
            .unwrap()
            .contains(&auth.access_token),
        "LinkPulseEngine must never persist JWT plaintext when SecretVault is attached"
    );
    assert!(
        !fs::read_to_string(e2e_vault.path())
            .unwrap()
            .contains(&auth.access_token),
        "Encrypted vault file must not expose plaintext JWT"
    );
    engine1.shutdown().await;

    // Restart second engine on same data_dir & vault -> session is restored from encrypted vault.
    let engine2 = LinkPulseEngine::start(make_cfg(server_url, e2e_vault.clone()))
        .await
        .expect("restart engine2 with encrypted vault");
    assert!(engine2.auth_state().authenticated);
    assert_eq!(
        e2e_vault
            .get_secret(ACCESS_TOKEN_VAULT_KEY)
            .unwrap()
            .as_deref(),
        Some(auth.access_token.as_bytes())
    );

    // Logout removes JWT from SecretVault completely.
    engine2.logout().await.expect("logout");
    assert!(!engine2.auth_state().authenticated);
    assert_eq!(e2e_vault.get_secret(ACCESS_TOKEN_VAULT_KEY).unwrap(), None);
    engine2.shutdown().await;
}

// ===========================================================================
// P0-6: DeviceRole::ControllerOnly strictly starts no RTT responder / no host
//       broadcasts, and zero legacy port 47990 occupation
// ===========================================================================

#[tokio::test]
async fn p0_6_controller_only_never_broadcasts_or_answers_rtt_and_binds_ephemeral_udp() {
    assert_eq!(DEFAULT_RTT_PROBE_PORT, DEFAULT_UDP_DISCOVERY_PORT);
    assert_eq!(DEFAULT_RTT_PROBE_PORT, 48192);
    assert_ne!(DEFAULT_RTT_PROBE_PORT, 47990);
    assert!(!DeviceRole::ControllerOnly.can_host());

    // 1. Wire-level loopback sniffer verifies ControllerOnly NEVER emits Beacon or Goodbye,
    //    NEVER answers Discover with Beacon, and NEVER echoes LPNG RTT pings!
    let sniffer = UdpSocket::bind("127.0.0.1:0").expect("bind sniffer");
    sniffer
        .set_read_timeout(Some(Duration::from_millis(120)))
        .unwrap();
    let sniffer_addr = sniffer.local_addr().unwrap();

    let mut ctrl_ann = LocalMdnsAnnouncement::new(
        "ctrl-only-wire",
        "Pure Controller",
        DeviceOs::Ios,
        "127.0.0.1",
    );
    ctrl_ann.role = DeviceRole::ControllerOnly;
    ctrl_ann.allow_remote = false;

    let ctrl_udp = UdpBroadcastDiscovery::start_bound(
        "127.0.0.1:0".parse().unwrap(),
        vec![sniffer_addr],
        ctrl_ann.clone(),
    )
    .expect("start controller-only udp discovery");
    let ctrl_addr = ctrl_udp.local_addr();
    assert_ne!(ctrl_addr.port(), 47990);

    ctrl_udp.trigger_probe();
    ctrl_udp.update_announcement(&ctrl_ann);

    // Send a Discover packet FROM sniffer TO ControllerOnly -> must produce ZERO Beacon replies!
    let discover_wire = serde_json::to_vec(&UdpDiscoveryPacket::Discover {
        protocol_version: 2,
        sender_device_id: "probing-peer".to_string(),
    })
    .unwrap();
    sniffer.send_to(&discover_wire, ctrl_addr).unwrap();

    // Send LPNG RTT probe TO ControllerOnly socket -> must return None (no LPON echo)!
    let rtt_to_ctrl = measure_udp_rtt(ctrl_addr, Duration::from_millis(250)).await;
    assert!(
        rtt_to_ctrl.is_none(),
        "ControllerOnly UDP socket MUST NOT answer LPNG RTT probes, got {rtt_to_ctrl:?}"
    );

    // Shutdown ControllerOnly -> must NOT emit Goodbye either!
    ctrl_udp.shutdown();
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Inspect EVERY packet received by sniffer: Discover is allowed, Beacon & Goodbye are FORBIDDEN!
    let mut buf = [0u8; 2048];
    let mut discover_count = 0usize;
    while let Ok((len, _)) = sniffer.recv_from(&mut buf) {
        assert!(
            !buf[..len].starts_with(b"LPON"),
            "ControllerOnly must never emit LPON RTT replies"
        );
        if let Ok(pkt) = serde_json::from_slice::<UdpDiscoveryPacket>(&buf[..len]) {
            match pkt {
                UdpDiscoveryPacket::Discover { .. } => discover_count += 1,
                UdpDiscoveryPacket::Beacon { .. } => {
                    panic!("ControllerOnly MUST NEVER broadcast or reply with Beacon: {pkt:?}")
                }
                UdpDiscoveryPacket::Goodbye { .. } => {
                    panic!("ControllerOnly MUST NEVER broadcast Goodbye: {pkt:?}")
                }
            }
        }
    }
    assert!(
        discover_count >= 1,
        "ControllerOnly should still be able to emit Discover solicitations"
    );

    // 2. UdpBroadcastDiscovery::start(fixed_port, controller_only) MUST bind ephemeral (never fixed_port)!
    let probe_free = UdpSocket::bind("0.0.0.0:0").unwrap();
    let fixed_free_port = probe_free.local_addr().unwrap().port();
    drop(probe_free);

    let ctrl_ephemeral = UdpBroadcastDiscovery::start(fixed_free_port, ctrl_ann)
        .expect("start controller-only with fixed port arg");
    assert_ne!(
        ctrl_ephemeral.local_addr().port(),
        fixed_free_port,
        "ControllerOnly must never bind the fixed host discovery/RTT port"
    );
    assert_ne!(ctrl_ephemeral.local_addr().port(), 48192);
    assert_ne!(ctrl_ephemeral.local_addr().port(), 47990);

    // Confirm fixed_free_port is still genuinely free to bind!
    let verify_free = UdpSocket::bind(("0.0.0.0", fixed_free_port))
        .expect("fixed host port must remain unbound by ControllerOnly");
    drop(verify_free);
    ctrl_ephemeral.shutdown();
}

#[tokio::test]
async fn p0_6_controller_only_engine_disables_host_services_and_zero_legacy_47990_occupation() {
    // Check beforehand if 127.0.0.1:47990 is free on this host before starting any engines.
    let port_47990_initially_free = UdpSocket::bind("127.0.0.1:47990").is_ok();

    // 1. ControllerOnly with UDP discovery ENABLED and lan_pair_server requested -> STILL zero host services!
    let ctrl_dir_1 = TempDirGuard::new("p06-ctrl-udp");
    let backend_1 = Arc::new(InMemoryDiscoveryBackend::new());
    let mut cfg1 = EngineConfig::new(ctrl_dir_1.path().to_path_buf());
    cfg1.role = DeviceRole::ControllerOnly;
    cfg1.enable_mdns = false;
    cfg1.enable_udp_discovery = true;
    cfg1.udp_discovery_port = 0;
    cfg1.enable_lan_pair_server = true;
    cfg1.lan_ctrl_port = 0;
    cfg1.discovery_backend = Some(backend_1.clone());

    let ctrl_eng_1 =
        LinkPulseEngine::start_with_store(cfg1, Arc::new(MemoryCredentialStore::default()))
            .await
            .expect("start controller-only engine (udp=true)");

    assert_eq!(ctrl_eng_1.device_role(), DeviceRole::ControllerOnly);
    assert!(ctrl_eng_1.lan_ctrl_port().is_none());
    assert!(!ctrl_eng_1.is_lan_pair_tls_enabled());
    assert_eq!(ctrl_eng_1.local_host_state().probe_port, 0);
    assert!(!ctrl_eng_1.local_host_state().allow_remote);
    assert!(
        backend_1.last_announcement().is_none(),
        "ControllerOnly must never publish mDNS/LAN host announcements"
    );

    // Attempting host-only mutations on ControllerOnly must fail or remain unannounced!
    assert!(matches!(
        ctrl_eng_1.set_allow_remote(true).await,
        Err(CoreError::InvalidConfig(_))
    ));
    assert!(matches!(
        ctrl_eng_1.create_lan_trust_code(PermissionPreset::FullControl),
        Err(CoreError::LanPair(LanPairError::Unavailable(_)))
    ));
    assert!(matches!(
        ctrl_eng_1
            .respond_lan_pair(Uuid::new_v4(), LanPairDecision::ApproveViewOnly)
            .await,
        Err(CoreError::LanPair(LanPairError::Unavailable(_)))
    ));
    ctrl_eng_1
        .set_auth_policy(RemoteAuthPolicy::SameAccountRequired)
        .expect("policy update ok");
    assert!(
        backend_1.last_announcement().is_none(),
        "set_auth_policy must not trigger announcement on ControllerOnly"
    );

    // 2. ControllerOnly with UDP discovery DISABLED -> must STILL NOT spawn fallback RttResponder!
    let ctrl_dir_2 = TempDirGuard::new("p06-ctrl-noudp");
    let mut cfg2 = EngineConfig::new(ctrl_dir_2.path().to_path_buf());
    cfg2.role = DeviceRole::ControllerOnly;
    cfg2.enable_mdns = false;
    cfg2.enable_udp_discovery = false;
    cfg2.enable_lan_pair_server = true;
    let ctrl_eng_2 =
        LinkPulseEngine::start_with_store(cfg2, Arc::new(MemoryCredentialStore::default()))
            .await
            .expect("start controller-only engine (udp=false)");
    assert_eq!(ctrl_eng_2.local_host_state().probe_port, 0);
    assert!(ctrl_eng_2.lan_ctrl_port().is_none());

    // 3. HostAndController (both multiplexed UDP discovery AND fallback RttResponder) must NEVER occupy 47990!
    let host_dir_1 = TempDirGuard::new("p06-host-mux");
    let mut hcfg1 = EngineConfig::new(host_dir_1.path().to_path_buf());
    hcfg1.role = DeviceRole::HostAndController;
    hcfg1.enable_mdns = false;
    hcfg1.enable_udp_discovery = true;
    hcfg1.enable_lan_pair_server = false;
    let host_eng_1 =
        LinkPulseEngine::start_with_store(hcfg1, Arc::new(MemoryCredentialStore::default()))
            .await
            .expect("start host engine (mux)");

    let host_dir_2 = TempDirGuard::new("p06-host-ephem");
    let mut hcfg2 = EngineConfig::new(host_dir_2.path().to_path_buf());
    hcfg2.role = DeviceRole::HostAndController;
    hcfg2.enable_mdns = false;
    hcfg2.enable_udp_discovery = false;
    hcfg2.enable_lan_pair_server = false;
    let host_eng_2 =
        LinkPulseEngine::start_with_store(hcfg2, Arc::new(MemoryCredentialStore::default()))
            .await
            .expect("start host engine (ephemeral rtt)");

    let p1 = host_eng_1.local_host_state().probe_port;
    let p2 = host_eng_2.local_host_state().probe_port;
    assert_ne!(p1, 0);
    assert_ne!(p2, 0);
    assert_ne!(p1, 47990, "HostAndController mux probe_port must never be legacy 47990");
    assert_ne!(p2, 47990, "HostAndController fallback probe_port must never be legacy 47990");

    // HostAndController multiplexed socket answers LPNG RTT probes cleanly.
    assert!(
        measure_udp_rtt(
            SocketAddr::from((Ipv4Addr::LOCALHOST, p1)),
            Duration::from_millis(500),
        )
        .await
        .is_some(),
        "HostAndController must answer RTT probes on its multiplexed UDP port {p1}"
    );

    // Zero legacy 47990 occupation while all 4 engines are live!
    assert!(
        measure_udp_rtt(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 47990)),
            Duration::from_millis(250),
        )
        .await
        .is_none(),
        "No LinkPulse RTT responder may listen on legacy UDP 47990"
    );
    if port_47990_initially_free {
        let bind_47990 = UdpSocket::bind("127.0.0.1:47990");
        assert!(
            bind_47990.is_ok(),
            "Legacy UDP port 47990 must remain completely unoccupied by LinkPulse: {bind_47990:?}"
        );
    }

    ctrl_eng_1.shutdown().await;
    ctrl_eng_2.shutdown().await;
    host_eng_1.shutdown().await;
    host_eng_2.shutdown().await;
}

// ===========================================================================
// Red-team discovered cross-crate regression tests (FIXED & ACTIVE)
// ===========================================================================

#[tokio::test]
async fn defect_1_control_server_default_issuer_rejected_by_core_account_directory() {
    // Spawn real linkpulse-server with default AppState::new (identical to server/src/main.rs).
    let server_url = spawn_control_server(false).await;
    let client = ControlClient::new(&server_url).unwrap();

    let alice = client
        .register(&linkpulse_proto::RegisterRequest {
            account: "defect1-alice@linkpulse.dev".to_string(),
            password: "supersecret".to_string(),
            display_name: Some("Alice".to_string()),
        })
        .await
        .expect("register alice");

    let ctrl_spki = "spki-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let assertion = client
        .issue_trust_assertion(
            &alice.access_token,
            &TrustAssertionIssueRequest {
                client_device_id: "ctrl-d1".to_string(),
                client_spki_sha256: ctrl_spki.to_string(),
                target_device_id: Some("host-d1".to_string()),
            },
        )
        .await
        .expect("server issues valid assertion");

    let acct_dir = ControlServerAccountDirectory::with_credentials(
        client,
        alice.access_token,
        Some(alice.user.clone()),
    );
    let verified = acct_dir.verify_assertion(&assertion, ctrl_spki).await;
    assert_eq!(
        verified,
        Ok(alice.user.user_id),
        "ControlServerAccountDirectory MUST accept assertions issued by default linkpulse-server (issuer='{}')",
        assertion.issuer
    );
}

#[tokio::test]
async fn defect_2_control_client_verify_trust_assertion_spki_field_name_drift_bypass() {
    let server_url = spawn_control_server(false).await;
    let client = ControlClient::new(&server_url).unwrap();

    let alice = client
        .register(&linkpulse_proto::RegisterRequest {
            account: "defect2-alice@linkpulse.dev".to_string(),
            password: "supersecret".to_string(),
            display_name: Some("Alice".to_string()),
        })
        .await
        .expect("register alice");

    let spki_a = "spki-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let spki_b = "spki-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    let assertion_for_a = client
        .issue_trust_assertion(
            &alice.access_token,
            &TrustAssertionIssueRequest {
                client_device_id: "ctrl-a".to_string(),
                client_spki_sha256: spki_a.to_string(),
                target_device_id: Some("host-d2".to_string()),
            },
        )
        .await
        .expect("issue assertion for spki_a");

    // Calling ControlClient::verify_trust_assertion with expected_client_spki = spki_b MUST be rejected by server!
    let verify_res = client
        .verify_trust_assertion(
            &alice.access_token,
            &TrustAssertionVerifyRequest {
                assertion: assertion_for_a,
                expected_client_spki: spki_b.to_string(),
            },
        )
        .await;
    assert!(
        verify_res.is_err(),
        "server MUST reject assertion bound to spki_a when ControlClient specifies expected_client_spki=spki_b, got {verify_res:?}"
    );
}

#[tokio::test]
async fn i02_real_server_issued_trust_assertion_passes_core_local_hmac_verifier() {
    use linkpulse_core::auth_policy::{
        derive_assertion_hmac_key_from_jwt_secret, verify_assertion_hmac_signature,
    };

    // Spawn a real linkpulse-server with known jwt_secret (matching spawn_control_server).
    let jwt_secret = "p0-sec-e2e-jwt-secret-key-0123456789";
    let server_url = spawn_control_server(false).await;
    let client = ControlClient::new(&server_url).unwrap();

    let alice = client
        .register(&linkpulse_proto::RegisterRequest {
            account: "i02-local-hmac-alice@linkpulse.dev".to_string(),
            password: "supersecret".to_string(),
            display_name: Some("Alice I02".to_string()),
        })
        .await
        .expect("register alice");

    let ctrl_spki = "spki-1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef";
    let assertion = client
        .issue_trust_assertion(
            &alice.access_token,
            &TrustAssertionIssueRequest {
                client_device_id: "ctrl-i02".to_string(),
                client_spki_sha256: ctrl_spki.to_string(),
                target_device_id: Some("host-i02".to_string()),
            },
        )
        .await
        .expect("real linkpulse-server issues canonical AccountTrustAssertion");

    assert!(
        assertion
            .signature
            .starts_with(linkpulse_proto::TRUST_ASSERTION_SIG_PREFIX),
        "server assertion signature must start with canonical prefix, got: {}",
        assertion.signature
    );

    let derived_key = derive_assertion_hmac_key_from_jwt_secret(jwt_secret);
    assert!(
        verify_assertion_hmac_signature(&derived_key, &assertion),
        "core local HMAC verifier must verify real linkpulse-server assertion byte-for-byte"
    );

    // Use a dead server URL + NO credentials to prove ControlServerAccountDirectory verifies
    // purely locally using its HMAC verifier secret (zero remote network round-trip)!
    let offline_client = ControlClient::new("http://127.0.0.1:9").unwrap();
    let local_dir = ControlServerAccountDirectory::new(offline_client)
        .with_hmac_verifier_secret(derived_key.to_vec());

    let verified = local_dir.verify_assertion(&assertion, ctrl_spki).await;
    assert_eq!(
        verified,
        Ok(alice.user.user_id.clone()),
        "ControlServerAccountDirectory local HMAC verifier MUST accept real server-issued assertion"
    );

    // Stripping the canonical `hmac-sha256:` prefix MUST fail closed.
    let mut unprefixed = assertion.clone();
    unprefixed.signature = assertion
        .signature
        .trim_start_matches(linkpulse_proto::TRUST_ASSERTION_SIG_PREFIX)
        .to_string();
    assert!(!verify_assertion_hmac_signature(&derived_key, &unprefixed));
    assert!(matches!(
        local_dir.verify_assertion(&unprefixed, ctrl_spki).await,
        Err(AuthGateError::AccountAssertionInvalid(_))
    ));

    // Tampering target_device_id or wrong secret MUST fail closed.
    let mut tampered_target = assertion.clone();
    tampered_target.target_device_id = Some("host-evil".to_string());
    assert!(!verify_assertion_hmac_signature(
        &derived_key,
        &tampered_target
    ));
    assert!(matches!(
        local_dir.verify_assertion(&tampered_target, ctrl_spki).await,
        Err(AuthGateError::AccountAssertionInvalid(_))
    ));

    let wrong_key = derive_assertion_hmac_key_from_jwt_secret("wrong-jwt-secret");
    assert!(!verify_assertion_hmac_signature(&wrong_key, &assertion));
}

#[tokio::test]
async fn i14_authenticated_engine_auto_attaches_control_server_relay_fallback() {
    use axum::{routing::post, Json, Router};
    use linkpulse_proto::{RelayTicket, RelayTicketRequest};

    let host_spki = "spki-7777777777777777777777777777777777777777777777777777777777777777";
    let ctrl_spki = "spki-8888888888888888888888888888888888888888888888888888888888888888";
    let relay_hits = Arc::new(AtomicUsize::new(0));
    let relay_hits_route = Arc::clone(&relay_hits);

    // Mock Control Server implementing POST /api/v1/relay/ticket returning a real SPKI-bound ticket.
    let app = Router::new().route(
        "/api/v1/relay/ticket",
        post(move |Json(req): Json<RelayTicketRequest>| {
            let hits = Arc::clone(&relay_hits_route);
            async move {
                hits.fetch_add(1, Ordering::SeqCst);
                Json(RelayTicket {
                    ticket_id: Uuid::new_v4(),
                    relay_url: "lprelay://127.0.0.1:48999".to_string(),
                    session_id: req.session_id,
                    target_device_id: req.target_device_id,
                    controller_spki_sha256: req.controller_spki_sha256,
                    token: "lpr1.test-relay-token".to_string(),
                    expires_at: Utc::now() + ChronoDuration::minutes(3),
                    supports_business_bus: true,
                    supports_media_direct: false,
                })
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let dir = TempDirGuard::new("i14-auto-relay");
    let mut cfg = EngineConfig::new(dir.path().to_path_buf());
    cfg.server_url_override = Some(server_url.clone());
    cfg.enable_mdns = false;
    cfg.enable_udp_discovery = false;
    cfg.enable_lan_pair_server = false;

    let mem_store = Arc::new(MemoryCredentialStore::default());
    mem_store
        .save(&PersistedState {
            server_url,
            device_id: "ctrl-i14".to_string(),
            device_name: Some("Ctrl I14".to_string()),
            access_token: Some("valid-jwt-token".to_string()),
            user: Some(UserProfile {
                user_id: "user-i14".to_string(),
                account: "i14@linkpulse.dev".to_string(),
                display_name: "I14".to_string(),
            }),
            quality: QualityPreset::Balanced,
            allow_remote: false,
        })
        .unwrap();

    let engine = LinkPulseEngine::start_with_store(cfg, mem_store)
        .await
        .expect("start authenticated engine");

    // Seed trusted host in TrustStore with NO LAN/mesh candidates (offline/cross-NAT relay only).
    engine
        .trust_store()
        .upsert_host(linkpulse_core::TrustedHostRecord {
            device_id: "remote-relay-host".to_string(),
            name: "Remote Relay Host".to_string(),
            os: DeviceOs::Windows,
            spki_sha256: host_spki.to_string(),
            media_spki_sha256: None,
            origin: TrustOrigin::LanInteractive,
            last_known_addr: None,
            stream_http_port: Some(48189),
            stream_https_port: Some(48184),
            lan_ctrl_port: Some(48191),
            mac_address: None,
            account_id: Some("user-i14".to_string()),
            trusted_at: Utc::now(),
            last_connected_at: None,
        })
        .expect("upsert remote host");

    engine.register_relay_session_context(
        "remote-relay-host",
        Uuid::new_v4(),
        ctrl_spki.to_string(),
    );

    let route = engine
        .prepare_route("remote-relay-host")
        .await
        .expect("authenticated engine.prepare_route must auto-fallback to P2pRelayTransport");
    assert_eq!(route.kind, RouteKind::Relay);
    assert_eq!(route.stream_http_port, 0);
    assert_eq!(route.stream_https_port, 0);
    assert_ne!(route.lan_ctrl_port, 0);
    assert_eq!(relay_hits.load(Ordering::SeqCst), 1);

    drop(route);
    engine.shutdown().await;
}

#[tokio::test]
async fn c04_n05_i14_exact_server_grant_expiry_teardown_cleanup_and_relay_lease_e2e() {
    use axum::{extract::Path as AxumPath, routing::post, Json, Router};
    use linkpulse_core::foundation::auth::ControlServerGrantVerifier;
    use linkpulse_core::foundation::p2p_relay::{
        AuthenticatedRelayEndpoint, P2pRelayConfig, P2pRelayTransport, StaticRelayTicketProvider,
        StaticRelayTicketVerifier,
    };
    use linkpulse_core::{RouteRequest, TransportLayer};
    use linkpulse_proto::{ConsumeSessionResponse, RelayTicket};

    let host_id =
        generate_self_signed_identity("host-w5-sec", &["localhost", "127.0.0.1"]).unwrap();
    let client_id =
        generate_self_signed_identity("ctrl-w5-sec", &["localhost", "127.0.0.1"]).unwrap();

    let sid_short = Uuid::new_v4();
    let sid_missing_exp = Uuid::new_v4();
    let exact_short_expiry = Utc::now() + ChronoDuration::milliseconds(450);

    let host_dev_c = host_id.device_id.clone();
    let client_spki_c = client_id.spki_sha256.clone();
    let app = Router::new().route(
        "/api/v1/sessions/{session_id}/consume",
        post(move |AxumPath(session_id): AxumPath<Uuid>| {
            let target_dev = host_dev_c.clone();
            let spki = client_spki_c.clone();
            async move {
                let expires_at = if session_id == sid_short {
                    Some(exact_short_expiry)
                } else {
                    None
                };
                Json(ConsumeSessionResponse {
                    valid: true,
                    session_id,
                    target_device_id: target_dev,
                    controller_spki_sha256: Some(spki),
                    allowed_permissions: SessionPermission {
                        view: true,
                        input: true,
                        tools: ToolPermission::all_enabled(),
                    },
                    expires_at,
                })
            }
        }),
    );
    let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_url = format!("http://{}", mock_listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(mock_listener, app).await.unwrap();
    });

    let dir = TempDirGuard::new("w5-c04-n05-i14");
    let trust_store = Arc::new(TrustStore::open(dir.path()).unwrap());
    seed_trusted_controller(
        &trust_store,
        &client_id.device_id,
        &client_id.spki_sha256,
        LinkPulsePermission::full_control(),
        ToolPermission::all_enabled(),
    );

    let account_dir = Arc::new(ControlServerAccountDirectory::with_credentials(
        ControlClient::new(&mock_url).unwrap(),
        "jwt-w5-c04".to_string(),
        None,
    ));
    let grant_verifier = Arc::new(ControlServerGrantVerifier::new(account_dir));
    let authority = Arc::new(
        DefaultSessionAuthority::new(host_id.device_id.clone(), Arc::clone(&trust_store))
            .with_grant_verifier(Some(grant_verifier)),
    );

    let (registry, mut counters) = build_instrumented_registry();
    let bus_handle = BusServer::new(
        BusServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            tls: BusTlsServerConfig {
                identity: host_id.clone(),
                require_client_auth: true,
            },
        },
        registry,
    )
    .with_authority(Arc::clone(&authority) as Arc<dyn SessionAuthority>)
    .start()
    .await
    .expect("start bus server");

    // 1. C04: Missing expires_at from Control Server fails closed!
    let conn = BusClient::connect_pinned(
        &prepared_loopback_route(bus_handle.local_addr()),
        &client_id,
        &host_id.spki_sha256,
    )
    .await
    .unwrap();
    let mut ctrl = conn.open_stream(BusStreamKind::Control).await.unwrap();
    let full_req = SessionPermission {
        view: true,
        input: true,
        tools: ToolPermission::all_enabled(),
    };
    let denied_missing_exp = conn
        .authorize_session(
            &mut ctrl,
            sid_missing_exp,
            Some("tok-missing-exp".to_string()),
            full_req,
        )
        .await
        .unwrap();
    assert!(
        matches!(
            denied_missing_exp,
            ControlMessage::AuthorizeResult { allowed: false, .. }
        ),
        "C04: expires_at: None from Control Server MUST fail closed, got {denied_missing_exp:?}"
    );

    // 2. C04: Exact server-returned short expires_at (450ms) is enforced verbatim on live BusServer
    //    (cancelling live Terminal stream at ~450ms, NOT invented +5 minutes!).
    let ok_short = conn
        .authorize_session(
            &mut ctrl,
            sid_short,
            Some("tok-450ms".to_string()),
            full_req,
        )
        .await
        .unwrap();
    assert!(matches!(
        ok_short,
        ControlMessage::AuthorizeResult { allowed: true, .. }
    ));
    assert_eq!(authority.grant_expires_at(sid_short), Some(exact_short_expiry));

    let mut term = conn.open_stream(BusStreamKind::Terminal).await.unwrap();
    term.send(BusFrame::Terminal(TerminalMessage::Open {
        terminal_id: Uuid::new_v4(),
        cols: 80,
        rows: 24,
        shell: None,
        cwd: None,
    }))
    .await
    .unwrap();
    assert!(tokio::time::timeout(Duration::from_secs(1), term.recv())
        .await
        .unwrap()
        .is_some());

    wait_cancelled(&mut counters.terminal_cancelled_rx, "C04 server expires_at").await;
    assert!(
        tokio::time::timeout(Duration::from_secs(2), term.recv())
            .await
            .expect("term close timeout")
            .is_none(),
        "live Terminal stream must close automatically when server-returned expires_at passes"
    );

    drop(term);
    drop(ctrl);
    drop(conn);

    // 3. N05 + I14: Relay-bridged grantless connection keeps RelayRouteLease alive via
    //    BusClient::connect_pinned_route, then dropping BusClient tears down BOTH the relay
    //    bridge AND the cached authorization record via on_session_ended!
    let relay_sid = Uuid::new_v4();
    let relay_verifier = Arc::new(StaticRelayTicketVerifier::new());
    let relay_ep = AuthenticatedRelayEndpoint::start(
        "127.0.0.1:0".parse().unwrap(),
        bus_handle.local_addr(),
        Arc::clone(&relay_verifier) as Arc<dyn linkpulse_core::foundation::p2p_relay::RelayTicketVerifier>,
    )
    .await
    .expect("start relay endpoint");

    let ticket = RelayTicket {
        ticket_id: Uuid::new_v4(),
        relay_url: relay_ep.relay_url(),
        session_id: relay_sid,
        target_device_id: host_id.device_id.clone(),
        controller_spki_sha256: client_id.spki_sha256.clone(),
        token: "lpr1.w5-e2e-relay".to_string(),
        expires_at: Utc::now() + ChronoDuration::minutes(2),
        supports_business_bus: true,
        supports_media_direct: false,
    };
    relay_verifier.register_ticket(ticket.clone(), None);

    let transport = P2pRelayTransport::new(P2pRelayConfig::default())
        .with_ticket_provider(Arc::new(StaticRelayTicketProvider::new(ticket)))
        .with_allowed_relay_origins(vec![relay_ep.relay_url()])
        .with_expected_server_spki(host_id.spki_sha256.clone())
        .with_controller_spki(client_id.spki_sha256.clone());

    let prepared = transport
        .prepare_route(&RouteRequest::new(&host_id.device_id, vec![]))
        .await
        .expect("prepare relay route");
    let metrics = transport.last_relay_metrics().unwrap();

    let relay_client =
        BusClient::connect_pinned_route(prepared, &client_id, &host_id.spki_sha256)
            .await
            .expect("connect_pinned_route");
    let mut relay_ctrl = relay_client
        .open_stream(BusStreamKind::Control)
        .await
        .unwrap();
    relay_client
        .authorize_session(&mut relay_ctrl, relay_sid, None, SessionPermission::control_only())
        .await
        .unwrap();
    assert!(!metrics.is_closed());
    assert!(authority.has_authorized_session(relay_sid));

    drop(relay_ctrl);
    drop(relay_client);
    assert!(
        metrics.is_closed(),
        "I14: dropping BusClient must drop its retained RelayRouteLease"
    );
    wait_for_condition(
        || !authority.has_authorized_session(relay_sid),
        Duration::from_secs(3),
    )
    .await;

    relay_ep.shutdown();
    bus_handle.shutdown();
}

#[tokio::test]
async fn w6_c11_c13_i18_engine_shared_transfer_manager_clipboard_handoff_and_live_bus_sessions_e2e() {
    use linkpulse_core::business::build_default_registry_with_manager;
    use linkpulse_core::business::TransferManager;
    use linkpulse_proto::{ClipboardFileDescriptor, TransferSourceKind};

    let dir = TempDirGuard::new("w6-c11-c13-i18");
    let client_id =
        generate_self_signed_identity("ctrl-w6-sec", &["localhost", "127.0.0.1"]).unwrap();

    // 1. Default standalone engine (`business_registry: None, transfer_sink: None`):
    //    ONE shared TransferManager backs BOTH FileTransferModule and BusServer::with_transfer_sink!
    let mut cfg = EngineConfig::new(dir.path().to_path_buf());
    cfg.enable_mdns = false;
    cfg.enable_udp_discovery = false;
    cfg.enable_lan_pair_server = true;
    cfg.lan_ctrl_port = 0;

    let engine = LinkPulseEngine::start_with_store(cfg, Arc::new(MemoryCredentialStore::default()))
        .await
        .expect("start host engine");
    let host_mgr = engine
        .host_transfer_manager()
        .expect("default engine exposes shared host TransferManager");
    let port = engine.lan_ctrl_port().expect("bound :48191 port");
    let host_spki = engine.lan_pair_tls_spki().expect("host :48191 TLS SPKI");

    // Seed trusted controller with directional permissions (`clipboard_write`, `file_upload`, `clipboard_read=false`, `file_download=false`).
    let directional_tools = ToolPermission {
        clipboard_read: false,
        clipboard_write: true,
        file_upload: true,
        file_download: false,
        terminal: false,
        port_mapping: false,
    };
    seed_trusted_controller(
        &engine.trust_store(),
        &client_id.device_id,
        &client_id.spki_sha256,
        LinkPulsePermission::full_control(),
        directional_tools,
    );

    let route = prepared_loopback_route(SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
    let client = BusClient::connect_pinned(&route, &client_id, &host_spki)
        .await
        .expect("connect to engine :48191");
    let mut ctrl = client.open_stream(BusStreamKind::Control).await.unwrap();
    client
        .hello(&mut ctrl, HostCapabilities::default())
        .await
        .unwrap();

    let sid = Uuid::new_v4();
    let auth_res = client
        .authorize_session(
            &mut ctrl,
            sid,
            None,
            SessionPermission {
                view: true,
                input: true,
                tools: ToolPermission::all_enabled(),
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        auth_res,
        ControlMessage::AuthorizeResult { allowed: true, .. }
    ));

    // C13 + I18: Engine reports exact live directional permissions on :48191!
    let live = engine.active_hosted_bus_sessions();
    assert_eq!(live.len(), 1);
    assert_eq!(live[0].session_id, sid);
    assert_eq!(live[0].peer_device_id, client_id.device_id);
    assert_eq!(live[0].peer_spki_sha256, client_id.spki_sha256);
    assert_eq!(live[0].effective_permissions.tools, directional_tools);

    // C11: Clipboard FileRequest over :48191 hands off into the EXACT SAME shared TransferManager!
    let mut clip = client.open_stream(BusStreamKind::Clipboard).await.unwrap();
    clip.send(BusFrame::Clipboard(ClipboardMessage::FileOffer {
        origin_device_id: client_id.device_id.clone(),
        seq: 1,
        files: vec![ClipboardFileDescriptor {
            id: "c11-f1".to_string(),
            name: "handoff-c11.txt".to_string(),
            size_bytes: 128,
            is_dir: false,
            sha256: None,
        }],
    }))
    .await
    .unwrap();
    let offer_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let mut offer_accepted = false;
    while tokio::time::Instant::now() < offer_deadline {
        let rem = offer_deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(rem, clip.recv()).await {
            Ok(Some(BusFrame::Clipboard(ClipboardMessage::Ack {
                seq: 1, accepted, ..
            }))) => {
                offer_accepted = accepted;
                break;
            }
            Ok(Some(BusFrame::Clipboard(ClipboardMessage::TextUpdate { .. }))) => continue,
            Ok(other) => panic!("unexpected Clipboard frame waiting for offer ack: {other:?}"),
            Err(_) => break,
        }
    }
    assert!(offer_accepted, "FileOffer ack must be accepted");

    let handoff_transfer_id = Uuid::new_v4();
    clip.send(BusFrame::Clipboard(ClipboardMessage::FileRequest {
        transfer_id: handoff_transfer_id,
        descriptor_ids: vec!["c11-f1".to_string()],
    }))
    .await
    .unwrap();
    let req_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let mut req_accepted = None;
    while tokio::time::Instant::now() < req_deadline {
        let rem = req_deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(rem, clip.recv()).await {
            Ok(Some(BusFrame::Clipboard(ClipboardMessage::Ack {
                accepted, reason, ..
            }))) => {
                req_accepted = Some((accepted, reason));
                break;
            }
            Ok(Some(BusFrame::Clipboard(ClipboardMessage::TextUpdate { .. }))) => continue,
            Ok(other) => panic!("unexpected Clipboard frame waiting for file_request ack: {other:?}"),
            Err(_) => break,
        }
    }
    assert!(
        matches!(req_accepted, Some((true, _))),
        "FileRequest ack must be accepted, got {req_accepted:?}"
    );
    let queued = host_mgr.list_items_by_source(TransferSourceKind::ClipboardFile);
    assert!(
        queued.iter().any(|item| item.file_name == "handoff-c11.txt"),
        "Clipboard FileRequest handoff MUST enqueue directly into engine.host_transfer_manager(), got {queued:?}"
    );

    // Revoking SPKI immediately clears live hosted bus sessions!
    engine
        .bus_handle()
        .unwrap()
        .revoke_spki(&client_id.spki_sha256, "w6-revoke-test")
        .await
        .expect("revoke_spki");
    assert!(engine.active_hosted_bus_sessions().is_empty());

    drop(clip);
    drop(ctrl);
    drop(client);
    engine.shutdown().await;

    // 2. Custom shared manager via `build_default_registry_with_manager` works cleanly with EngineConfig.
    let dir2 = TempDirGuard::new("w6-c11-custom-mgr");
    let custom_mgr = Arc::new(TransferManager::with_root(dir2.path().join("transfers")));
    let (custom_reg, custom_sink) = build_default_registry_with_manager(Arc::clone(&custom_mgr));
    let mut cfg2 = EngineConfig::new(dir2.path().to_path_buf())
        .with_business_registry(Arc::new(custom_reg))
        .with_transfer_sink(custom_sink);
    cfg2.enable_mdns = false;
    cfg2.enable_udp_discovery = false;
    cfg2.enable_lan_pair_server = true;
    cfg2.lan_ctrl_port = 0;

    let engine2 =
        LinkPulseEngine::start_with_store(cfg2, Arc::new(MemoryCredentialStore::default()))
            .await
            .expect("start engine with custom shared TransferManager");
    let custom_tid = Uuid::new_v4();
    engine2
        .bus_handle()
        .unwrap()
        .transfer_sink()
        .enqueue(linkpulse_proto::TransferRequest {
            transfer_id: custom_tid,
            direction: linkpulse_proto::TransferDirection::Upload,
            source_kind: TransferSourceKind::ClipboardFile,
            local_path: "custom-shared.txt".to_string(),
            remote_dir: "clipboard".to_string(),
            conflict_policy: linkpulse_proto::ConflictPolicy::Rename,
        })
        .await
        .expect("custom shared sink enqueues");
    assert!(custom_mgr.get_item(custom_tid).is_some());
    engine2.shutdown().await;
}
