use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, RwLock},
    time::Duration,
};

use linkpulse_proto::{
    AuthResponse, ConnectionState, DeviceInfo, DeviceStatus, LocalHostState, LoginRequest,
    QrSessionConfirmResponse, QrSessionCreateResponse, QrSessionStatusResponse, QualityPreset,
    RegisterRequest, SessionGrant, SessionRequest, SignalingMessage, UserProfile,
    WakeDeviceResponse,
};
use serde::{Deserialize, Serialize};
use tokio::{
    sync::{broadcast, mpsc, Mutex as AsyncMutex, watch},
    task::JoinHandle,
};
use uuid::Uuid;

use crate::{
    client::{normalize_base_url, run_signaling_loop, ControlClient},
    discovery::{DiscoveredPeer, LanDiscovery, LocalMdnsAnnouncement},
    network::{LocalMachineProfile, DEFAULT_HOST_PORT},
    rtt::{probe_device_rtt, RttResponder, DEFAULT_PROBE_PORT},
    storage::{CredentialStore, FileCredentialStore, PersistedState, DEFAULT_SERVER_URL},
    transport::{LanDirectTransport, ResolvedRoute, TransportLayer},
    wol, CoreError,
};

#[derive(Debug, Clone)]
pub struct EngineConfig {
    pub data_dir: PathBuf,
    pub server_url_override: Option<String>,
    pub device_name_override: Option<String>,
    pub host_port: u16,
    pub enable_mdns: bool,
    pub rtt_probe_interval: Duration,
}

impl EngineConfig {
    pub fn new(data_dir: PathBuf) -> Self {
        Self {
            data_dir,
            server_url_override: None,
            device_name_override: None,
            host_port: DEFAULT_HOST_PORT,
            enable_mdns: true,
            rtt_probe_interval: Duration::from_secs(4),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthSessionState {
    pub authenticated: bool,
    pub server_url: String,
    pub user: Option<UserProfile>,
    pub connection_state: ConnectionState,
}

#[derive(Debug, Clone)]
pub enum EngineEvent {
    DevicesUpdated(Vec<DeviceInfo>),
    HostStateUpdated(LocalHostState),
    ConnectionStateChanged(ConnectionState),
    WolExecuted {
        target_device_id: String,
        mac_address: String,
    },
    SilentPairReceived {
        session_id: Uuid,
        client_cert_pem: String,
        client_unique_id: Option<String>,
        client_name: Option<String>,
    },
    SilentPairPinRequested {
        session_id: Uuid,
        target_device_id: String,
        pin: String,
        client_name: String,
        client_unique_id: String,
    },
    SilentPairResult {
        session_id: Uuid,
        target_device_id: String,
        success: bool,
        method: String,
        error: Option<String>,
    },
}

struct SignalingRuntime {
    outbound_tx: mpsc::UnboundedSender<SignalingMessage>,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl SignalingRuntime {
    fn stop(self) {
        let _ = self.shutdown_tx.send(true);
        for task in self.tasks {
            task.abort();
        }
    }
}

struct SharedState {
    persisted: PersistedState,
    profile: LocalMachineProfile,
    connection_state: ConnectionState,
    server_devices: HashMap<String, DeviceInfo>,
    rtt_map: HashMap<String, u32>,
    active_sessions: u32,
}

pub struct LinkPulseEngine {
    store: Arc<dyn CredentialStore>,
    shared: Arc<RwLock<SharedState>>,
    discovery: Option<Arc<LanDiscovery>>,
    _rtt_responder: RttResponder,
    signaling: AsyncMutex<Option<SignalingRuntime>>,
    events_tx: broadcast::Sender<EngineEvent>,
    background_tasks: AsyncMutex<Vec<JoinHandle<()>>>,
}

impl LinkPulseEngine {
    pub async fn start(config: EngineConfig) -> Result<Arc<Self>, CoreError> {
        let store: Arc<dyn CredentialStore> = Arc::new(FileCredentialStore::new(&config.data_dir));
        Self::start_with_store(config, store).await
    }

    pub async fn start_with_store(
        config: EngineConfig,
        store: Arc<dyn CredentialStore>,
    ) -> Result<Arc<Self>, CoreError> {
        let mut persisted = store.load()?;
        if let Some(ref url_override) = config.server_url_override {
            persisted.server_url = normalize_base_url(url_override)?;
        }
        if persisted.server_url.trim().is_empty() {
            persisted.server_url = DEFAULT_SERVER_URL.to_string();
        }

        let rtt_responder = RttResponder::start(Some(DEFAULT_PROBE_PORT))
            .await
            .map_err(|err| CoreError::Network(format!("failed to bind RTT probe port: {err}")))?;
        let probe_port = rtt_responder.port();

        let name_override = config
            .device_name_override
            .clone()
            .or_else(|| persisted.device_name.clone());
        let profile = LocalMachineProfile::detect(
            persisted.device_id.clone(),
            name_override,
            config.host_port,
            probe_port,
        );

        let discovery = if config.enable_mdns {
            let announcement = LocalMdnsAnnouncement {
                device_id: profile.device_id.clone(),
                name: profile.device_name.clone(),
                os: profile.os,
                local_ip: profile.local_ip.clone(),
                host_port: profile.host_port,
                probe_port: profile.probe_port,
                allow_remote: persisted.allow_remote,
            };
            match LanDiscovery::start(announcement) {
                Ok(disc) => Some(Arc::new(disc)),
                Err(err) => {
                    tracing::warn!(error = %err, "mDNS unavailable; continuing with Control Server candidates");
                    None
                }
            }
        } else {
            None
        };

        let should_connect = persisted.access_token.is_some();
        let (events_tx, _) = broadcast::channel(64);
        let shared = Arc::new(RwLock::new(SharedState {
            persisted,
            profile,
            connection_state: ConnectionState::Disconnected,
            server_devices: HashMap::new(),
            rtt_map: HashMap::new(),
            active_sessions: 0,
        }));

        let engine = Arc::new(Self {
            store,
            shared,
            discovery,
            _rtt_responder: rtt_responder,
            signaling: AsyncMutex::new(None),
            events_tx,
            background_tasks: AsyncMutex::new(Vec::new()),
        });

        engine.spawn_background_workers(config.rtt_probe_interval).await;

        if should_connect {
            engine.start_signaling().await;
        }

        Ok(engine)
    }

    pub fn subscribe(&self) -> broadcast::Receiver<EngineEvent> {
        self.events_tx.subscribe()
    }

    pub fn auth_state(&self) -> AuthSessionState {
        let guard = self.shared.read().expect("shared state poisoned");
        AuthSessionState {
            authenticated: guard.persisted.access_token.is_some() && guard.persisted.user.is_some(),
            server_url: guard.persisted.server_url.clone(),
            user: guard.persisted.user.clone(),
            connection_state: guard.connection_state,
        }
    }

    pub fn server_url(&self) -> String {
        self.shared
            .read()
            .expect("shared state poisoned")
            .persisted
            .server_url
            .clone()
    }

    pub async fn set_server_url(
        self: &Arc<Self>,
        raw_url: String,
    ) -> Result<AuthSessionState, CoreError> {
        let normalized = normalize_base_url(&raw_url)?;
        let changed = {
            let mut guard = self.shared.write().expect("shared state poisoned");
            let changed = guard.persisted.server_url != normalized;
            guard.persisted.server_url = normalized;
            if changed {
                guard.persisted.access_token = None;
                guard.persisted.user = None;
                guard.server_devices.clear();
                guard.rtt_map.clear();
                guard.connection_state = ConnectionState::Disconnected;
            }
            self.store.save(&guard.persisted)?;
            changed
        };

        if changed {
            self.stop_signaling().await;
            self.emit_devices_updated();
            let _ = self
                .events_tx
                .send(EngineEvent::ConnectionStateChanged(ConnectionState::Disconnected));
        }

        Ok(self.auth_state())
    }

    pub async fn register(
        self: &Arc<Self>,
        account: String,
        password: String,
        display_name: Option<String>,
    ) -> Result<AuthResponse, CoreError> {
        let client = self.control_client()?;
        let auth = client
            .register(&RegisterRequest {
                account,
                password,
                display_name,
            })
            .await?;
        self.apply_auth_response(&auth).await?;
        Ok(auth)
    }

    pub async fn login(
        self: &Arc<Self>,
        account: String,
        password: String,
    ) -> Result<AuthResponse, CoreError> {
        let client = self.control_client()?;
        let auth = client.login(&LoginRequest { account, password }).await?;
        self.apply_auth_response(&auth).await?;
        Ok(auth)
    }

    pub async fn logout(self: &Arc<Self>) -> Result<(), CoreError> {
        self.stop_signaling().await;
        {
            let mut guard = self.shared.write().expect("shared state poisoned");
            guard.persisted.access_token = None;
            guard.persisted.user = None;
            guard.server_devices.clear();
            guard.rtt_map.clear();
            guard.connection_state = ConnectionState::Disconnected;
            self.store.save(&guard.persisted)?;
        }
        self.emit_devices_updated();
        let _ = self
            .events_tx
            .send(EngineEvent::ConnectionStateChanged(ConnectionState::Disconnected));
        Ok(())
    }

    pub async fn create_qr_login(&self) -> Result<QrSessionCreateResponse, CoreError> {
        let client = self.control_client()?;
        client.create_qr().await
    }

    pub async fn poll_qr_login(
        self: &Arc<Self>,
        qr_id: &str,
    ) -> Result<QrSessionStatusResponse, CoreError> {
        let client = self.control_client()?;
        let status = client.poll_qr(qr_id).await?;
        if let Some(ref auth) = status.auth {
            self.apply_auth_response(auth).await?;
        }
        Ok(status)
    }

    pub async fn confirm_qr_login(&self, qr_id: &str) -> Result<QrSessionConfirmResponse, CoreError> {
        let token = self.require_token()?;
        let client = self.control_client()?;
        client.confirm_qr(&token, qr_id).await
    }

    pub async fn refresh_devices(&self) -> Result<Vec<DeviceInfo>, CoreError> {
        let token = self.require_token()?;
        let client = self.control_client()?;
        let list = client.list_devices(&token).await?;
        {
            let mut guard = self.shared.write().expect("shared state poisoned");
            guard.server_devices.clear();
            for dev in list {
                guard.server_devices.insert(dev.device_id.clone(), dev);
            }
        }
        let merged = self.devices();
        let _ = self.events_tx.send(EngineEvent::DevicesUpdated(merged.clone()));
        Ok(merged)
    }

    pub fn devices(&self) -> Vec<DeviceInfo> {
        let mdns_peers = self
            .discovery
            .as_ref()
            .map(|d| d.peers())
            .unwrap_or_default();

        let guard = self.shared.read().expect("shared state poisoned");
        merge_devices(
            &guard.server_devices,
            &mdns_peers,
            &guard.rtt_map,
            &guard.profile.device_id,
        )
    }

    pub fn local_host_state(&self) -> LocalHostState {
        let guard = self.shared.read().expect("shared state poisoned");
        LocalHostState {
            allow_remote: guard.persisted.allow_remote,
            local_ip: guard.profile.local_ip.clone(),
            host_port: guard.profile.host_port,
            active_sessions: guard.active_sessions,
            probe_port: guard.profile.probe_port,
            device_id: guard.profile.device_id.clone(),
            device_name: guard.profile.device_name.clone(),
            mac_address: guard.profile.mac_address.clone(),
        }
    }

    pub async fn set_allow_remote(&self, allow: bool) -> Result<LocalHostState, CoreError> {
        let (host_state, update_msg, mdns_ann) = {
            let mut guard = self.shared.write().expect("shared state poisoned");
            guard.persisted.allow_remote = allow;
            guard.profile.refresh_network();
            self.store.save(&guard.persisted)?;

            let candidates = guard.profile.candidates();
            let device_id = guard.profile.device_id.clone();
            if let Some(self_dev) = guard.server_devices.get_mut(&device_id) {
                self_dev.allow_remote = allow;
                self_dev.candidates = candidates.clone();
            }

            let update_msg = SignalingMessage::UpdateHostState {
                device_id: device_id.clone(),
                allow_remote: allow,
                candidates,
                mac_address: guard.profile.mac_address.clone(),
                probe_port: Some(guard.profile.probe_port),
            };
            let mdns_ann = LocalMdnsAnnouncement {
                device_id: guard.profile.device_id.clone(),
                name: guard.profile.device_name.clone(),
                os: guard.profile.os,
                local_ip: guard.profile.local_ip.clone(),
                host_port: guard.profile.host_port,
                probe_port: guard.profile.probe_port,
                allow_remote: allow,
            };
            let host_state = LocalHostState {
                allow_remote: allow,
                local_ip: guard.profile.local_ip.clone(),
                host_port: guard.profile.host_port,
                active_sessions: guard.active_sessions,
                probe_port: guard.profile.probe_port,
                device_id: guard.profile.device_id.clone(),
                device_name: guard.profile.device_name.clone(),
                mac_address: guard.profile.mac_address.clone(),
            };
            (host_state, update_msg, mdns_ann)
        };

        if let Some(ref disc) = self.discovery {
            let _ = disc.update_announcement(&mdns_ann);
        }

        if let Some(ref sig) = *self.signaling.lock().await {
            let _ = sig.outbound_tx.send(update_msg);
        }

        let _ = self
            .events_tx
            .send(EngineEvent::HostStateUpdated(host_state.clone()));
        self.emit_devices_updated();
        Ok(host_state)
    }

    pub fn quality_preset(&self) -> QualityPreset {
        self.shared
            .read()
            .expect("shared state poisoned")
            .persisted
            .quality
    }

    pub fn set_quality_preset(&self, quality: QualityPreset) -> Result<QualityPreset, CoreError> {
        let mut guard = self.shared.write().expect("shared state poisoned");
        guard.persisted.quality = quality;
        self.store.save(&guard.persisted)?;
        Ok(quality)
    }

    pub async fn request_session_grant(
        &self,
        req: &SessionRequest,
    ) -> Result<(SessionGrant, ResolvedRoute), CoreError> {
        let token = self.require_token()?;
        let client = self.control_client()?;
        let grant = client.create_session(&token, req).await?;

        // Merge mDNS-discovered direct LAN candidate if available for faster local dialing.
        let mut candidates = grant.candidates.clone();
        if let Some(ref disc) = self.discovery {
            if let Some(peer) = disc.peers().get(&req.target_device_id) {
                if !candidates.iter().any(|c| c.addr == peer.candidate.addr) {
                    candidates.push(peer.candidate.clone());
                }
            }
        }

        let route = LanDirectTransport
            .select_route(&candidates)
            .await
            .map_err(|err| CoreError::Transport(err.to_string()))?;

        Ok((grant, route))
    }

    pub async fn wake_device(&self, device_id: &str) -> Result<WakeDeviceResponse, CoreError> {
        let token = self.require_token()?;
        let client = self.control_client()?;
        let mut resp = client.wake_device(&token, device_id).await?;

        // Also send direct LAN WOL from the controller itself when the target MAC is known.
        let local_mac = resp.mac_address.clone().or_else(|| {
            self.shared
                .read()
                .ok()
                .and_then(|g| g.server_devices.get(device_id).and_then(|d| d.mac_address.clone()))
        });

        if let Some(mac) = local_mac {
            match wol::send_magic_packet(&mac) {
                Ok(targets) => {
                    tracing::info!(
                        %device_id,
                        %mac,
                        broadcast_count = targets.len(),
                        "Sent direct LAN WOL magic packet"
                    );
                    if resp.relayed_agents == 0 {
                        resp.message = format!("已向 {mac} 广播局域网 WOL 魔术包");
                    } else {
                        resp.message = format!(
                            "已由本机及 {} 台在线代理节点广播 WOL 魔术包",
                            resp.relayed_agents
                        );
                    }
                }
                Err(err) => {
                    tracing::warn!(%device_id, error = %err, "Direct LAN WOL broadcast failed");
                }
            }
        }

        Ok(resp)
    }

    pub async fn send_signaling(&self, msg: SignalingMessage) -> Result<(), CoreError> {
        let guard = self.signaling.lock().await;
        let Some(ref sig) = *guard else {
            return Err(CoreError::Network("信令通道未连接".to_string()));
        };
        sig.outbound_tx
            .send(msg)
            .map_err(|_| CoreError::Network("信令通道发送失败".to_string()))
    }

    pub async fn shutdown(&self) {
        self.stop_signaling().await;
        let mut tasks = self.background_tasks.lock().await;
        for task in tasks.drain(..) {
            task.abort();
        }
    }

    fn control_client(&self) -> Result<ControlClient, CoreError> {
        let url = self.server_url();
        ControlClient::new(url)
    }

    fn require_token(&self) -> Result<String, CoreError> {
        self.shared
            .read()
            .expect("shared state poisoned")
            .persisted
            .access_token
            .clone()
            .ok_or(CoreError::Unauthenticated)
    }

    async fn apply_auth_response(self: &Arc<Self>, auth: &AuthResponse) -> Result<(), CoreError> {
        {
            let mut guard = self.shared.write().expect("shared state poisoned");
            guard.persisted.access_token = Some(auth.access_token.clone());
            guard.persisted.user = Some(auth.user.clone());
            guard.server_devices.clear();
            guard.rtt_map.clear();
            self.store.save(&guard.persisted)?;
        }
        self.start_signaling().await;
        Ok(())
    }

    async fn stop_signaling(&self) {
        if let Some(rt) = self.signaling.lock().await.take() {
            rt.stop();
        }
    }

    async fn start_signaling(self: &Arc<Self>) {
        self.stop_signaling().await;

        let (server_url, token) = {
            let guard = self.shared.read().expect("shared state poisoned");
            let Some(token) = guard.persisted.access_token.clone() else {
                return;
            };
            (guard.persisted.server_url.clone(), token)
        };

        let Ok(client) = ControlClient::new(server_url) else {
            return;
        };

        let (outbound_tx, outbound_rx) = mpsc::unbounded_channel();
        let (inbound_tx, mut inbound_rx) = mpsc::unbounded_channel();
        let (state_tx, mut state_rx) = mpsc::unbounded_channel();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let shared_for_reg = Arc::clone(&self.shared);
        let ws_task = tokio::spawn(run_signaling_loop(
            client,
            token,
            move || {
                let mut guard = shared_for_reg.write().expect("shared state poisoned");
                guard.profile.refresh_network();
                let allow = guard.persisted.allow_remote;
                guard.profile.to_register_payload(allow)
            },
            outbound_rx,
            inbound_tx,
            state_tx,
            shutdown_rx,
        ));

        let engine_for_in = Arc::clone(self);
        let inbound_task = tokio::spawn(async move {
            while let Some(msg) = inbound_rx.recv().await {
                engine_for_in.handle_signaling_message(msg).await;
            }
        });

        let engine_for_state = Arc::clone(self);
        let state_task = tokio::spawn(async move {
            while let Some(conn_state) = state_rx.recv().await {
                {
                    let mut guard = engine_for_state.shared.write().expect("shared state poisoned");
                    guard.connection_state = conn_state;
                }
                let _ = engine_for_state
                    .events_tx
                    .send(EngineEvent::ConnectionStateChanged(conn_state));
            }
        });

        *self.signaling.lock().await = Some(SignalingRuntime {
            outbound_tx,
            shutdown_tx,
            tasks: vec![ws_task, inbound_task, state_task],
        });
    }

    async fn handle_signaling_message(&self, msg: SignalingMessage) {
        match msg {
            SignalingMessage::Snapshot { devices } => {
                {
                    let mut guard = self.shared.write().expect("shared state poisoned");
                    guard.server_devices.clear();
                    for dev in devices {
                        guard.server_devices.insert(dev.device_id.clone(), dev);
                    }
                }
                self.probe_all_online_once().await;
                self.emit_devices_updated();
            }
            SignalingMessage::DeviceStateUpdated { device } => {
                let should_probe = device.status == DeviceStatus::Online;
                let dev_id = device.device_id.clone();
                {
                    let mut guard = self.shared.write().expect("shared state poisoned");
                    if !should_probe {
                        guard.rtt_map.remove(&dev_id);
                    }
                    guard.server_devices.insert(dev_id.clone(), device);
                }
                if should_probe {
                    self.probe_single_device(&dev_id).await;
                }
                self.emit_devices_updated();
            }
            SignalingMessage::DeviceOffline {
                device_id,
                last_seen,
            } => {
                {
                    let mut guard = self.shared.write().expect("shared state poisoned");
                    guard.rtt_map.remove(&device_id);
                    if let Some(dev) = guard.server_devices.get_mut(&device_id) {
                        dev.status = DeviceStatus::Offline;
                        dev.latency_ms = None;
                        dev.connection_label = "离线".to_string();
                        dev.last_seen = Some(last_seen);
                    }
                }
                self.emit_devices_updated();
            }
            SignalingMessage::WakeOnLanRequested {
                target_device_id,
                mac_address,
            } => {
                if let Some(mac) = mac_address {
                    match wol::send_magic_packet(&mac) {
                        Ok(targets) => {
                            tracing::info!(
                                %target_device_id,
                                %mac,
                                broadcast_count = targets.len(),
                                "Relayed WOL magic packet on LAN"
                            );
                            let _ = self.events_tx.send(EngineEvent::WolExecuted {
                                target_device_id,
                                mac_address: mac,
                            });
                        }
                        Err(err) => {
                            tracing::warn!(%target_device_id, error = %err, "Failed to relay WOL packet");
                        }
                    }
                }
            }
            SignalingMessage::SilentPairCertificate {
                session_id,
                client_cert_pem,
                client_unique_id,
                client_name,
                ..
            } => {
                tracing::info!(%session_id, "Received SilentPairCertificate over signaling channel");
                let _ = self.events_tx.send(EngineEvent::SilentPairReceived {
                    session_id,
                    client_cert_pem,
                    client_unique_id,
                    client_name,
                });
            }
            SignalingMessage::SilentPairPinRequested {
                session_id,
                target_device_id,
                pin,
                client_name,
                client_unique_id,
            } => {
                tracing::info!(%session_id, %target_device_id, "Received SilentPairPinRequested over signaling channel");
                let _ = self.events_tx.send(EngineEvent::SilentPairPinRequested {
                    session_id,
                    target_device_id,
                    pin,
                    client_name,
                    client_unique_id,
                });
            }
            SignalingMessage::SilentPairResult {
                session_id,
                target_device_id,
                success,
                method,
                error,
            } => {
                let _ = self.events_tx.send(EngineEvent::SilentPairResult {
                    session_id,
                    target_device_id,
                    success,
                    method,
                    error,
                });
            }
            SignalingMessage::Error { message } => {
                tracing::warn!(%message, "Signaling error from Control Server");
            }
            _ => {}
        }
    }

    async fn spawn_background_workers(self: &Arc<Self>, rtt_interval: Duration) {
        let mut tasks = self.background_tasks.lock().await;

        // Periodic LAN RTT prober
        let engine_rtt = Arc::clone(self);
        tasks.push(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(rtt_interval);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let changed = engine_rtt.probe_all_online_once().await;
                if changed {
                    engine_rtt.emit_devices_updated();
                }
            }
        }));

        // React immediately to mDNS peer discovery updates
        if let Some(ref disc) = self.discovery {
            let mut mdns_rx = disc.subscribe_changes();
            let engine_mdns = Arc::clone(self);
            tasks.push(tokio::spawn(async move {
                while mdns_rx.changed().await.is_ok() {
                    engine_mdns.probe_all_online_once().await;
                    engine_mdns.emit_devices_updated();
                }
            }));
        }
    }

    async fn probe_single_device(&self, device_id: &str) -> bool {
        let mdns_peers = self
            .discovery
            .as_ref()
            .map(|d| d.peers())
            .unwrap_or_default();

        let target = {
            let guard = self.shared.read().expect("shared state poisoned");
            if guard.profile.device_id == device_id {
                return false;
            }
            guard.server_devices.get(device_id).and_then(|dev| {
                if dev.status == DeviceStatus::Online {
                    Some((dev.candidates.clone(), dev.probe_port))
                } else {
                    None
                }
            })
        };

        let Some((candidates, probe_port)) = target else {
            return false;
        };

        let mdns_ep = mdns_peers.get(device_id).map(|p| (p.ip, p.probe_port));
        let measured = probe_device_rtt(&candidates, probe_port, mdns_ep).await;

        let mut guard = self.shared.write().expect("shared state poisoned");
        let prev = guard.rtt_map.get(device_id).copied();
        match measured {
            Some(ms) => {
                guard.rtt_map.insert(device_id.to_string(), ms);
                prev != Some(ms)
            }
            None => {
                guard.rtt_map.remove(device_id);
                prev.is_some()
            }
        }
    }

    async fn probe_all_online_once(&self) -> bool {
        let online_ids: Vec<String> = {
            let guard = self.shared.read().expect("shared state poisoned");
            guard
                .server_devices
                .values()
                .filter(|d| d.status == DeviceStatus::Online && d.device_id != guard.profile.device_id)
                .map(|d| d.device_id.clone())
                .collect()
        };

        let mut any_changed = false;
        for id in online_ids {
            if self.probe_single_device(&id).await {
                any_changed = true;
            }
        }
        any_changed
    }

    fn emit_devices_updated(&self) {
        let merged = self.devices();
        let _ = self.events_tx.send(EngineEvent::DevicesUpdated(merged));
    }
}

fn merge_devices(
    server_devices: &HashMap<String, DeviceInfo>,
    mdns_peers: &HashMap<String, DiscoveredPeer>,
    rtt_map: &HashMap<String, u32>,
    self_device_id: &str,
) -> Vec<DeviceInfo> {
    let mut devices: Vec<DeviceInfo> = server_devices
        .values()
        .cloned()
        .map(|mut dev| {
            dev.is_self = dev.device_id == self_device_id;

            if let Some(peer) = mdns_peers.get(&dev.device_id) {
                if !dev.candidates.iter().any(|c| c.addr == peer.candidate.addr) {
                    dev.candidates.insert(0, peer.candidate.clone());
                }
            }

            if dev.status == DeviceStatus::Online {
                if dev.is_self {
                    dev.latency_ms = Some(1);
                    dev.connection_label = "本机 · 局域网就绪".to_string();
                } else if let Some(&rtt) = rtt_map.get(&dev.device_id) {
                    dev.latency_ms = Some(rtt);
                    dev.connection_label = format!("{rtt}ms · 局域网直连");
                } else if mdns_peers.contains_key(&dev.device_id) {
                    dev.latency_ms = None;
                    dev.connection_label = "局域网已发现".to_string();
                } else {
                    dev.latency_ms = None;
                    dev.connection_label = "在线 · 已连接控制面".to_string();
                }
            } else {
                dev.latency_ms = None;
                dev.connection_label = "离线".to_string();
            }

            dev
        })
        .collect();

    // Sort: online remote devices first, then online self, then offline devices, then by name.
    devices.sort_by(|a, b| {
        let rank = |d: &DeviceInfo| match (d.status == DeviceStatus::Online, d.is_self) {
            (true, false) => 0u8,
            (true, true) => 1u8,
            (false, false) => 2u8,
            (false, true) => 3u8,
        };
        rank(a)
            .cmp(&rank(b))
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.device_id.cmp(&b.device_id))
    });

    devices
}
