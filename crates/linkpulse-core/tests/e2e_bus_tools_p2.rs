use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use chrono::{Duration as ChronoDuration, Utc};
use linkpulse_core::business::build_default_registry;
use linkpulse_core::business::clipboard::{
    compute_text_sha256, ClipboardConfig, ClipboardModule, MemoryClipboardBackend,
    DEFAULT_MAX_TEXT_BYTES,
};
use linkpulse_core::business::port_mapping::{
    LocalForwardListener, PortForwardClient, DEFAULT_LOCAL_BIND,
};
use linkpulse_core::foundation::auth::DefaultSessionAuthority;
use linkpulse_core::foundation::bus::{BusClient, BusServer, BusServerConfig, BusServerHandle};
use linkpulse_core::foundation::context::{BusStream, BusinessContext, BusinessModule};
use linkpulse_core::foundation::tls::{generate_self_signed_identity, BusTlsServerConfig};
use linkpulse_core::foundation::{
    DeviceIdentityRef, FoundationError, NoopTransferSink, SessionAuthority,
};
use linkpulse_core::{
    NoopRouteLease, PreparedRoute, RouteKind, TrustOrigin, TrustStore, TrustedControllerRecord,
};
use linkpulse_proto::{
    BusEventMessage, BusFrame, BusStreamKind, CandidateType, ClipboardFileDescriptor,
    ClipboardMessage, ConnectionCandidate, ControlMessage, DeviceOs, ForwardMessage,
    HostCapabilities, LinkPulsePermission, PortForwardRule, SessionPermission, TerminalMessage,
    ToolCapabilities, ToolPermission, TransferMessage, BUS_ALPN_H2, BUS_PROTOCOL_VERSION,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use uuid::Uuid;

// ============================================================================
// Shared E2E Fixtures & Helpers
// ============================================================================

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!("lp-e2e-p2-{tag}-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn prepared_loopback_route(addr: SocketAddr) -> PreparedRoute {
    PreparedRoute {
        dial_host: addr.ip().to_string(),
        stream_http_port: 48189,
        stream_https_port: 48184,
        lan_ctrl_port: addr.port(),
        kind: RouteKind::LanDirect,
        is_remote: false,
        mtu_packet_size: 1392,
        candidate: ConnectionCandidate {
            candidate_type: CandidateType::LanIpv4,
            addr: addr.to_string(),
            priority: 100,
        },
        transport_name: "lan-direct-e2e-p2",
        lease: Box::new(NoopRouteLease),
    }
}

fn no_media_permission() -> LinkPulsePermission {
    // Explicitly zero all Apollo media/video/input bits to prove host tools operate
    // independently of video streaming.
    LinkPulsePermission::from_apollo_bits(0)
}

fn tools_only_session_permission(tools: ToolPermission) -> SessionPermission {
    SessionPermission {
        view: false,
        input: false,
        tools,
    }
}

fn seed_trusted_controller(
    store: &TrustStore,
    client_id: &DeviceIdentityRef,
    media_permission: LinkPulsePermission,
    tool_permission: ToolPermission,
) {
    store
        .upsert_controller_with_tools(
            TrustedControllerRecord {
                client_device_id: client_id.device_id.clone(),
                client_name: format!("Controller {}", client_id.device_id),
                client_os: DeviceOs::Windows,
                client_spki_sha256: client_id.spki_sha256.clone(),
                engine_client_uuid: None,
                permission: media_permission,
                always_use_virtual_display: false,
                origin: TrustOrigin::LanInteractive,
                account_id: None,
                trusted_at: Utc::now() - ChronoDuration::seconds(10),
                last_seen_at: None,
            },
            tool_permission,
        )
        .expect("seed trusted controller with tools");
}

fn host_capabilities_all_tools() -> HostCapabilities {
    let mut caps = HostCapabilities::default();
    caps.tools = ToolCapabilities {
        bus_tls_h2: true,
        terminal: true,
        port_mapping: true,
        clipboard_text: true,
        clipboard_files: true,
        file_transfer: true,
        drag_drop: true,
        host_send_float: true,
    };
    caps
}

async fn start_default_bus_server(
    host_id: &DeviceIdentityRef,
    authority: Arc<DefaultSessionAuthority>,
) -> BusServerHandle {
    let registry = build_default_registry();
    assert!(registry.contains(BusStreamKind::Terminal));
    assert!(registry.contains(BusStreamKind::Forward));
    assert!(registry.contains(BusStreamKind::Clipboard));
    assert!(registry.contains(BusStreamKind::Transfer));

    BusServer::new(
        BusServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            tls: BusTlsServerConfig {
                identity: host_id.clone(),
                require_client_auth: true,
            },
        },
        Arc::new(registry),
    )
    .with_authority(authority)
    .with_host_capabilities(host_capabilities_all_tools())
    .start()
    .await
    .expect("start unified TLS 1.3 + HTTP/2 BusServer on loopback")
}

async fn connect_and_authorize(
    server: &BusServerHandle,
    host_id: &DeviceIdentityRef,
    client_id: &DeviceIdentityRef,
    session_id: Uuid,
    requested: SessionPermission,
) -> (BusClient, BusStream, SessionPermission) {
    let route = prepared_loopback_route(server.local_addr());
    let client = BusClient::connect_pinned(&route, client_id, &host_id.spki_sha256)
        .await
        .expect("connect BusClient over TLS 1.3 + ALPN h2 + SPKI pin");

    assert_eq!(
        client.negotiated_tls_version(),
        rustls::ProtocolVersion::TLSv1_3,
        "unified bus MUST negotiate TLS 1.3"
    );
    assert_eq!(
        client.negotiated_alpn(),
        BUS_ALPN_H2,
        "unified bus MUST negotiate ALPN h2"
    );
    assert_eq!(client.server_spki_sha256, host_id.spki_sha256);

    let mut control = client
        .open_stream(BusStreamKind::Control)
        .await
        .expect("open Control stream");

    let hello = client
        .hello(&mut control, HostCapabilities::default())
        .await
        .expect("Control Hello handshake");
    match hello {
        ControlMessage::Hello {
            protocol_version,
            device_id,
            spki_sha256,
            capabilities,
        } => {
            assert_eq!(protocol_version, BUS_PROTOCOL_VERSION);
            assert_eq!(device_id, host_id.device_id);
            assert_eq!(spki_sha256, host_id.spki_sha256);
            assert!(capabilities.tools.bus_tls_h2);
            assert_eq!(capabilities.lan_ctrl_port, server.local_addr().port());
        }
        other => panic!("expected ControlMessage::Hello, got {other:?}"),
    }

    let auth = client
        .authorize_session(&mut control, session_id, None, requested)
        .await
        .expect("Control AuthorizeSession");
    match auth {
        ControlMessage::AuthorizeResult {
            allowed: true,
            effective_permissions,
            reason: None,
        } => (client, control, effective_permissions),
        other => panic!("expected allowed AuthorizeResult, got {other:?}"),
    }
}

fn b64_encode(input: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(input.as_bytes())
}

fn b64_decode(input: &str) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD
        .decode(input)
        .expect("valid base64 terminal output")
}

/// Strips ANSI CSI/OSC escape sequences so ConPTY/PSReadLine VT codes do not split markers.
fn strip_ansi(raw: &[u8]) -> String {
    let text = String::from_utf8_lossy(raw);
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1b {
            if i + 1 < bytes.len() && bytes[i + 1] == b'[' {
                i += 2;
                while i < bytes.len() && !(0x40..=0x7E).contains(&bytes[i]) {
                    i += 1;
                }
                if i < bytes.len() {
                    i += 1;
                }
                continue;
            } else if i + 1 < bytes.len() && bytes[i + 1] == b']' {
                i += 2;
                while i < bytes.len() {
                    if bytes[i] == 0x07 {
                        i += 1;
                        break;
                    }
                    if bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Generates a shell command whose evaluated output token never appears literally in stdin,
/// guaranteeing real shell execution instead of plain PTY local echo.
fn evaluated_marker_command(shell: &str, lhs: u32, rhs: u32) -> (String, String) {
    let expected = format!("LP_P2_EVAL_{}", lhs + rhs);
    let shell_lower = shell.to_ascii_lowercase();
    let cmd = if shell_lower.contains("powershell") || shell_lower.contains("pwsh") {
        format!("Write-Output (\"LP_P2_EVAL_\" + ({lhs} + {rhs}))\r\n")
    } else if shell_lower.ends_with("cmd.exe") || shell_lower == "cmd" {
        format!("set /a LP_P2_SUM={lhs}+{rhs} && call echo LP_P2_EVAL_%LP_P2_SUM%\r\n")
    } else {
        format!("printf 'LP_P2_EVAL_%d\\n' $(({lhs} + {rhs}))\n")
    };
    assert!(
        !cmd.contains(&expected),
        "evaluated command must not contain expected token literally"
    );
    (cmd, expected)
}

#[cfg(windows)]
fn is_process_alive(pid: u32) -> bool {
    use std::ffi::c_void;

    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const STILL_ACTIVE: u32 = 259;

    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(
            dw_desired_access: u32,
            b_inherit_handle: i32,
            dw_process_id: u32,
        ) -> *mut c_void;
        fn GetExitCodeProcess(h_process: *mut c_void, lp_exit_code: *mut u32) -> i32;
        fn CloseHandle(h_object: *mut c_void) -> i32;
    }

    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return false;
        }
        let mut exit_code: u32 = 0;
        let ok = GetExitCodeProcess(handle, &mut exit_code);
        CloseHandle(handle);
        ok != 0 && exit_code == STILL_ACTIVE
    }
}

#[cfg(unix)]
fn is_process_alive(pid: u32) -> bool {
    extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    let res = unsafe { kill(pid as i32, 0) };
    if res == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(1)
}

async fn wait_for_process_exit(pid: u32, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if !is_process_alive(pid) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    !is_process_alive(pid)
}

async fn wait_until<F>(timeout: Duration, mut pred: F)
where
    F: FnMut() -> bool,
{
    let deadline = Instant::now() + timeout;
    while !pred() {
        assert!(
            Instant::now() < deadline,
            "condition did not become true within {:?}",
            timeout
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

async fn wait_for_stream_closed(stream: &mut BusStream, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(remaining, stream.recv()).await {
            Ok(None) => return,
            Ok(Some(_)) => continue, // Drain any frame already buffered prior to reset
            Err(_) => break,
        }
    }
    panic!(
        "logical stream {:?} did not close within {:?}",
        stream.kind, timeout
    );
}

async fn recv_terminal_opened(
    stream: &mut BusStream,
    expected_tid: Uuid,
    timeout: Duration,
) -> (String, u32) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(remaining, stream.recv()).await {
            Ok(Some(BusFrame::Terminal(TerminalMessage::Opened {
                terminal_id,
                shell,
                pid,
            }))) if terminal_id == expected_tid => {
                assert!(!shell.trim().is_empty(), "opened shell must not be empty");
                return (shell, pid.expect("spawned PTY shell must expose OS PID"));
            }
            Ok(Some(BusFrame::Terminal(TerminalMessage::Output { .. }))) => continue,
            Ok(Some(other)) => panic!("expected TerminalMessage::Opened, got {other:?}"),
            Ok(None) => panic!("Terminal stream closed before Opened arrived"),
            Err(_) => break,
        }
    }
    panic!("timed out waiting for TerminalMessage::Opened ({expected_tid})");
}

async fn wait_for_terminal_marker(
    stream: &mut BusStream,
    expected_tid: Uuid,
    marker: &str,
    timeout: Duration,
) -> String {
    let deadline = Instant::now() + timeout;
    let mut raw_acc = Vec::new();
    while Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(remaining, stream.recv()).await {
            Ok(Some(BusFrame::Terminal(TerminalMessage::Output {
                terminal_id,
                data_b64,
            }))) if terminal_id == expected_tid => {
                raw_acc.extend_from_slice(&b64_decode(&data_b64));
                let cleaned = strip_ansi(&raw_acc);
                if cleaned.contains(marker) {
                    return cleaned;
                }
            }
            Ok(Some(BusFrame::Terminal(TerminalMessage::Error {
                terminal_id,
                message,
            }))) if terminal_id == expected_tid => {
                panic!("unexpected TerminalMessage::Error for {terminal_id}: {message}");
            }
            Ok(Some(BusFrame::Terminal(TerminalMessage::Exited {
                terminal_id,
                exit_code,
                reason,
            }))) if terminal_id == expected_tid => {
                let cleaned = strip_ansi(&raw_acc);
                if cleaned.contains(marker) {
                    return cleaned;
                }
                panic!(
                    "terminal {terminal_id} exited early before marker `{marker}` (code={exit_code:?}, reason={reason:?}); output: `{cleaned}`"
                );
            }
            Ok(Some(_)) => {}
            Ok(None) => {
                panic!(
                    "Terminal stream closed before marker `{marker}`; output: `{}`",
                    strip_ansi(&raw_acc)
                );
            }
            Err(_) => break,
        }
    }
    panic!(
        "timed out waiting for terminal marker `{marker}`; output so far: `{}`",
        strip_ansi(&raw_acc)
    );
}

async fn wait_for_terminal_exited(
    stream: &mut BusStream,
    expected_tid: Uuid,
    timeout: Duration,
) -> (Option<i32>, Option<String>, String) {
    let deadline = Instant::now() + timeout;
    let mut raw_acc = Vec::new();
    while Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(remaining, stream.recv()).await {
            Ok(Some(BusFrame::Terminal(TerminalMessage::Output {
                terminal_id,
                data_b64,
            }))) if terminal_id == expected_tid => {
                raw_acc.extend_from_slice(&b64_decode(&data_b64));
            }
            Ok(Some(BusFrame::Terminal(TerminalMessage::Exited {
                terminal_id,
                exit_code,
                reason,
            }))) if terminal_id == expected_tid => {
                return (exit_code, reason, strip_ansi(&raw_acc));
            }
            Ok(Some(BusFrame::Terminal(TerminalMessage::Error {
                terminal_id,
                message,
            }))) if terminal_id == expected_tid => {
                panic!("unexpected TerminalMessage::Error waiting for Exited: {message}");
            }
            Ok(Some(_)) => {}
            Ok(None) => panic!("Terminal stream closed before Exited arrived"),
            Err(_) => break,
        }
    }
    panic!("timed out waiting for TerminalMessage::Exited ({expected_tid})");
}

async fn wait_for_terminal_error(
    stream: &mut BusStream,
    expected_tid: Uuid,
    timeout: Duration,
) -> String {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(remaining, stream.recv()).await {
            Ok(Some(BusFrame::Terminal(TerminalMessage::Error {
                terminal_id,
                message,
            }))) if terminal_id == expected_tid => {
                return message;
            }
            Ok(Some(BusFrame::Terminal(TerminalMessage::Output { .. }))) => continue,
            Ok(Some(other)) => panic!("expected TerminalMessage::Error, got {other:?}"),
            Ok(None) => panic!("Terminal stream closed before Error arrived"),
            Err(_) => break,
        }
    }
    panic!("timed out waiting for TerminalMessage::Error ({expected_tid})");
}

async fn spawn_grandchild_and_get_pid(
    stream: &mut BusStream,
    terminal_id: Uuid,
    shell: &str,
    timeout: Duration,
) -> u32 {
    let cmd = if cfg!(windows) {
        if shell.to_ascii_lowercase().contains("powershell")
            || shell.to_ascii_lowercase().contains("pwsh")
        {
            "$p=Start-Process cmd '/c ping -n 60 127.0.0.1' -PassThru -WindowStyle Hidden;Write-Output ('LP_P2_G'+'PID_'+$p.Id+'_END')\r\n"
        } else {
            "powershell -NoProfile -Command \"$p=Start-Process cmd '/c ping -n 60 127.0.0.1' -PassThru -WindowStyle Hidden;Write-Output ('LP_P2_G'+'PID_'+$p.Id+'_END')\"\r\n"
        }
    } else {
        "sleep 60 & printf 'LP_P2_G%s_%s_END\\n' PID \"$!\"\n"
    };

    stream
        .send(BusFrame::Terminal(TerminalMessage::Input {
            terminal_id,
            data_b64: b64_encode(cmd),
        }))
        .await
        .expect("send grandchild spawn command");

    let deadline = Instant::now() + timeout;
    let mut raw_acc = Vec::new();
    while Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(remaining, stream.recv()).await {
            Ok(Some(BusFrame::Terminal(TerminalMessage::Output {
                terminal_id: tid,
                data_b64,
            }))) if tid == terminal_id => {
                raw_acc.extend_from_slice(&b64_decode(&data_b64));
                let cleaned = strip_ansi(&raw_acc);
                if let Some(gpid) = cleaned.split("LP_P2_GPID_").skip(1).find_map(|rest| {
                    let digits = rest.split("_END").next()?;
                    if rest.contains("_END")
                        && !digits.is_empty()
                        && digits.chars().all(|c| c.is_ascii_digit())
                    {
                        digits.parse::<u32>().ok()
                    } else {
                        None
                    }
                }) {
                    return gpid;
                }
            }
            Ok(Some(BusFrame::Terminal(TerminalMessage::Error { message, .. }))) => {
                panic!("unexpected Terminal error while spawning grandchild: {message}");
            }
            Ok(Some(_)) => {}
            Ok(None) => {
                panic!(
                    "Terminal stream closed before grandchild PID appeared; output: `{}`",
                    strip_ansi(&raw_acc)
                );
            }
            Err(_) => break,
        }
    }
    panic!(
        "timed out waiting for grandchild PID; output so far: `{}`",
        strip_ansi(&raw_acc)
    );
}

async fn wait_for_clipboard_ack(
    stream: &mut BusStream,
    expected_seq: u64,
    timeout: Duration,
) -> (bool, Option<String>) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(remaining, stream.recv()).await {
            Ok(Some(BusFrame::Clipboard(ClipboardMessage::Ack {
                seq,
                accepted,
                reason,
            }))) if seq == expected_seq => {
                return (accepted, reason);
            }
            // Ignore any unsolicited outbound TextUpdate emitted by clipboard polling.
            Ok(Some(BusFrame::Clipboard(ClipboardMessage::TextUpdate { .. }))) => continue,
            Ok(Some(other)) => panic!(
                "expected ClipboardMessage::Ack(seq={expected_seq}), got {other:?}"
            ),
            Ok(None) => panic!("Clipboard stream closed before Ack(seq={expected_seq}) arrived"),
            Err(_) => break,
        }
    }
    panic!("timed out waiting for ClipboardMessage::Ack(seq={expected_seq})");
}

async fn wait_for_memory_clipboard_text(
    backend: &MemoryClipboardBackend,
    expected: &str,
    timeout: Duration,
) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if backend.current_text().as_deref() == Some(expected) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    backend.current_text().as_deref() == Some(expected)
}

fn sample_forward_rule(
    id: &str,
    local_bind: &str,
    local_port: u16,
    remote_host: &str,
    remote_port: u16,
) -> PortForwardRule {
    PortForwardRule {
        id: id.to_string(),
        name: format!("p2-rule-{id}"),
        local_bind: local_bind.to_string(),
        local_port,
        remote_host: remote_host.to_string(),
        remote_port,
        enabled: true,
        active_connections: 0,
        bytes_tx: 0,
        bytes_rx: 0,
    }
}

async fn spawn_tcp_echo_server() -> (SocketAddr, Arc<AtomicUsize>, watch::Sender<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind local TCP echo server");
    let addr = listener.local_addr().expect("echo local_addr");
    let active = Arc::new(AtomicUsize::new(0));
    let active_loop = Arc::clone(&active);
    let (stop_tx, mut stop_rx) = watch::channel(false);

    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                biased;
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() {
                        break;
                    }
                    continue;
                }
                res = listener.accept() => res,
            };
            let Ok((mut socket, _)) = accepted else {
                break;
            };
            let _ = socket.set_nodelay(true);
            let active_conn = Arc::clone(&active_loop);
            active_conn.fetch_add(1, Ordering::SeqCst);
            let mut conn_stop = stop_rx.clone();

            tokio::spawn(async move {
                struct ActiveGuard(Arc<AtomicUsize>);
                impl Drop for ActiveGuard {
                    fn drop(&mut self) {
                        self.0.fetch_sub(1, Ordering::SeqCst);
                    }
                }
                let _guard = ActiveGuard(active_conn);
                let mut buf = vec![0u8; 16 * 1024];
                loop {
                    let read_res = tokio::select! {
                        biased;
                        _ = conn_stop.changed() => {
                            if *conn_stop.borrow() {
                                break;
                            }
                            continue;
                        }
                        res = socket.read(&mut buf) => res,
                    };
                    match read_res {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if socket.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });

    (addr, active, stop_tx)
}

// ============================================================================
// Test 1: Single-connection multiplexing of all 6 logical streams (Control +
// Events + Terminal + Forward + Clipboard + Transfer) on `build_default_registry()`
// WITHOUT any video/media permission (`view = false`, `input = false`).
// ============================================================================

#[tokio::test]
async fn p2_single_connection_multiplexes_all_six_streams_without_video_on_default_registry() {
    let dir = TempDirGuard::new("mux6");
    let trust_store = Arc::new(TrustStore::open(&dir.path).expect("open trust store"));

    let host_id =
        generate_self_signed_identity("host-p2-mux6", &["localhost", "127.0.0.1"]).unwrap();
    let client_id =
        generate_self_signed_identity("ctrl-p2-mux6", &["localhost", "127.0.0.1"]).unwrap();

    // Seed controller with ZERO video/media permissions and ALL ordinary-user tools enabled.
    seed_trusted_controller(
        &trust_store,
        &client_id,
        no_media_permission(),
        ToolPermission::all_enabled(),
    );

    let authority = Arc::new(DefaultSessionAuthority::new(
        host_id.device_id.clone(),
        Arc::clone(&trust_store),
    ));
    let server = start_default_bus_server(&host_id, Arc::clone(&authority)).await;

    let session_id = Uuid::new_v4();
    let requested = tools_only_session_permission(ToolPermission::all_enabled());
    let (client, mut control, effective) =
        connect_and_authorize(&server, &host_id, &client_id, session_id, requested).await;

    assert!(
        !effective.view && !effective.input,
        "tools-only session must run with view=false and input=false (no video stream)"
    );
    assert_eq!(effective.tools, ToolPermission::all_enabled());
    assert_eq!(server.active_session_count(), 1);

    // Open all remaining 5 logical streams simultaneously on the SINGLE TLS 1.3 + HTTP/2 connection.
    let mut events = client
        .open_stream(BusStreamKind::Events)
        .await
        .expect("open Events stream");
    let mut terminal = client
        .open_stream(BusStreamKind::Terminal)
        .await
        .expect("open Terminal stream");
    let forward_stream = client
        .open_stream(BusStreamKind::Forward)
        .await
        .expect("open Forward stream");
    let mut clipboard = client
        .open_stream(BusStreamKind::Clipboard)
        .await
        .expect("open Clipboard stream");
    let mut transfer = client
        .open_stream(BusStreamKind::Transfer)
        .await
        .expect("open Transfer stream");

    // Verify all 6 logical streams are concurrently active on the single connection.
    assert_eq!(server.active_session_count(), 1);
    assert!(
        server.scheduler().active_streams() >= 6,
        "expected >= 6 active multiplexed streams, got {}",
        server.scheduler().active_streams()
    );

    // 1-6. Exercise Control + Events + Terminal + Forward + Clipboard + Transfer CONCURRENTLY
    //      on the SAME single TLS 1.3 + HTTP/2 connection to prove zero head-of-line deadlock.
    let (echo_addr, echo_active, echo_stop) = spawn_tcp_echo_server().await;
    let forward_client =
        PortForwardClient::new(forward_stream).expect("create PortForwardClient");
    let fwd_rule = sample_forward_rule(
        "mux6-echo",
        DEFAULT_LOCAL_BIND,
        0,
        "127.0.0.1",
        echo_addr.port(),
    );
    let listener_handle = forward_client
        .start_listener(&fwd_rule)
        .await
        .expect("start local loopback forward listener");
    let fwd_local_addr = listener_handle.local_addr();

    let term_id = Uuid::new_v4();
    let echo_payload = b"multiplexed-over-tls13-h2-without-video";

    let control_and_events_fut = async {
        match client.ping(&mut control, 48_191).await.expect("control ping") {
            ControlMessage::Pong {
                sent_at_ms,
                host_at_ms,
            } => {
                assert_eq!(sent_at_ms, 48_191);
                assert!(host_at_ms > 0);
            }
            other => panic!("expected Pong, got {other:?}"),
        }
        server
            .broadcast_event(
                session_id,
                BusEventMessage::Notice {
                    level: "info".to_string(),
                    message: "p2-six-stream-ready".to_string(),
                },
            )
            .await
            .expect("broadcast Notice event");
        let ev = tokio::time::timeout(Duration::from_secs(3), events.recv())
            .await
            .expect("Events recv timeout")
            .expect("Events frame");
        assert_eq!(
            ev,
            BusFrame::Events(BusEventMessage::Notice {
                level: "info".to_string(),
                message: "p2-six-stream-ready".to_string(),
            })
        );
    };

    let terminal_fut = async {
        terminal
            .send(BusFrame::Terminal(TerminalMessage::Open {
                terminal_id: term_id,
                cols: 100,
                rows: 30,
                shell: None,
                cwd: None,
            }))
            .await
            .expect("send Terminal Open");
        let (shell, pid) =
            recv_terminal_opened(&mut terminal, term_id, Duration::from_secs(10)).await;
        assert!(is_process_alive(pid));

        let (cmd1, marker1) = evaluated_marker_command(&shell, 40_000, 8_191);
        terminal
            .send(BusFrame::Terminal(TerminalMessage::Input {
                terminal_id: term_id,
                data_b64: b64_encode(&cmd1),
            }))
            .await
            .expect("send Terminal Input");
        let out1 =
            wait_for_terminal_marker(&mut terminal, term_id, &marker1, Duration::from_secs(20))
                .await;
        assert!(out1.contains(&marker1));

        terminal
            .send(BusFrame::Terminal(TerminalMessage::Resize {
                terminal_id: term_id,
                cols: 132,
                rows: 42,
            }))
            .await
            .expect("send Terminal Resize");
        pid
    };

    let forward_fut = async {
        let mut tcp = TcpStream::connect(fwd_local_addr)
            .await
            .expect("connect forwarded local port");
        tcp.write_all(echo_payload).await.unwrap();
        let mut echoed = vec![0u8; echo_payload.len()];
        tcp.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, echo_payload);
        drop(tcp);
        wait_until(Duration::from_secs(3), || {
            echo_active.load(Ordering::SeqCst) == 0 && forward_client.active_connection_count() == 0
        })
        .await;
        let deadline = Instant::now() + Duration::from_secs(3);
        let fwd_stats = loop {
            let st = forward_client
                .query_stats("mux6-echo")
                .await
                .expect("query remote forward stats");
            if st.active_connections == 0 && st.bytes_tx == echo_payload.len() as u64 {
                break st;
            }
            assert!(Instant::now() < deadline, "mux6 forward stats did not settle: {st:?}");
            tokio::time::sleep(Duration::from_millis(15)).await;
        };
        assert_eq!(fwd_stats.bytes_tx, echo_payload.len() as u64);
        assert_eq!(fwd_stats.bytes_rx, echo_payload.len() as u64);
    };

    let clipboard_fut = async {
        // Verify FileOffer acceptance and >1 MiB TextUpdate rejection live on unmodified
        // `build_default_registry()` without mutating the host desktop's OS clipboard.
        clipboard
            .send(BusFrame::Clipboard(ClipboardMessage::FileOffer {
                origin_device_id: client_id.device_id.clone(),
                seq: 1,
                files: vec![ClipboardFileDescriptor {
                    id: "mux6-f1".to_string(),
                    name: "readme.txt".to_string(),
                    size_bytes: 128,
                    is_dir: false,
                    sha256: None,
                }],
            }))
            .await
            .expect("send Clipboard FileOffer");
        let (accepted_offer, reason_offer) =
            wait_for_clipboard_ack(&mut clipboard, 1, Duration::from_secs(3)).await;
        assert!(
            accepted_offer && reason_offer.is_none(),
            "default registry Clipboard FileOffer must succeed: accepted={accepted_offer}, reason={reason_offer:?}"
        );

        let over_1mib = "x".repeat(DEFAULT_MAX_TEXT_BYTES + 1);
        clipboard
            .send(BusFrame::Clipboard(ClipboardMessage::TextUpdate {
                origin_device_id: client_id.device_id.clone(),
                seq: 2,
                sha256: compute_text_sha256(&over_1mib),
                text: over_1mib,
            }))
            .await
            .expect("send oversized Clipboard TextUpdate");
        let (accepted_over, reason_over) =
            wait_for_clipboard_ack(&mut clipboard, 2, Duration::from_secs(5)).await;
        assert!(!accepted_over);
        assert!(
            reason_over.as_deref().is_some_and(|r| r.contains("上限")),
            "default registry Clipboard must reject >1 MiB text, got {reason_over:?}"
        );
    };

    let transfer_fut = async {
        transfer
            .send(BusFrame::Transfer(TransferMessage::ListDir {
                path: String::new(),
            }))
            .await
            .expect("send Transfer ListDir");
        let xfer_reply = tokio::time::timeout(Duration::from_secs(5), transfer.recv())
            .await
            .expect("Transfer ListDir timeout")
            .expect("Transfer reply frame");
        assert!(
            matches!(
                xfer_reply,
                BusFrame::Transfer(TransferMessage::DirListing { .. })
            ),
            "expected TransferMessage::DirListing, got {xfer_reply:?}"
        );
    };

    let ((), pid, (), (), ()) = tokio::join!(
        control_and_events_fut,
        terminal_fut,
        forward_fut,
        clipboard_fut,
        transfer_fut
    );

    // Clean teardown: verify Terminal Close exits the OS process and Forward releases its port.
    terminal
        .send(BusFrame::Terminal(TerminalMessage::Close {
            terminal_id: term_id,
        }))
        .await
        .unwrap();
    let (_code, reason, _tail) =
        wait_for_terminal_exited(&mut terminal, term_id, Duration::from_secs(5)).await;
    assert_eq!(reason.as_deref(), Some("closed_by_client"));
    assert!(
        wait_for_process_exit(pid, Duration::from_secs(5)).await,
        "PTY process pid={pid} must exit after Close"
    );

    forward_client.shutdown().await;
    let _ = echo_stop.send(true);
    server.shutdown();
}

// ============================================================================
// Test 2: Remote Terminal real ConPTY over `:48191` — evaluated command output,
// valid + invalid Resize, permission gating, and natural exit drain.
// ============================================================================

#[tokio::test]
async fn p2_remote_terminal_real_conpty_eval_output_and_resize_over_bus() {
    let dir = TempDirGuard::new("terminal");
    let trust_store = Arc::new(TrustStore::open(&dir.path).expect("open trust store"));

    let host_id =
        generate_self_signed_identity("host-p2-term", &["localhost", "127.0.0.1"]).unwrap();
    let client_id =
        generate_self_signed_identity("ctrl-p2-term", &["localhost", "127.0.0.1"]).unwrap();

    let term_only_tools = ToolPermission {
        terminal: true,
        ..ToolPermission::none()
    };
    seed_trusted_controller(
        &trust_store,
        &client_id,
        no_media_permission(),
        term_only_tools,
    );

    let authority = Arc::new(DefaultSessionAuthority::new(
        host_id.device_id.clone(),
        Arc::clone(&trust_store),
    ));
    let server = start_default_bus_server(&host_id, Arc::clone(&authority)).await;

    let session_id = Uuid::new_v4();
    let (client, _control, effective) = connect_and_authorize(
        &server,
        &host_id,
        &client_id,
        session_id,
        tools_only_session_permission(ToolPermission::all_enabled()),
    )
    .await;

    // Permission intersection via DefaultSessionAuthority + TrustStore must restrict strictly to terminal.
    assert!(!effective.view && !effective.input);
    assert_eq!(effective.tools, term_only_tools);

    // Non-granted tool streams must be denied fail-closed at the bus gate.
    assert!(matches!(
        client.open_stream(BusStreamKind::Forward).await,
        Err(FoundationError::Unauthorized(_))
    ));
    assert!(matches!(
        client.open_stream(BusStreamKind::Clipboard).await,
        Err(FoundationError::Unauthorized(_))
    ));

    let mut terminal = client
        .open_stream(BusStreamKind::Terminal)
        .await
        .expect("open Terminal stream");

    // Part A: Default OS shell (PowerShell ConPTY on Windows, $SHELL/sh on Unix)
    // Open -> evaluated arithmetic command -> Resize -> post-resize evaluated command -> invalid Resize -> Close.
    let tid1 = Uuid::new_v4();
    let cwd = std::env::temp_dir().to_string_lossy().into_owned();
    terminal
        .send(BusFrame::Terminal(TerminalMessage::Open {
            terminal_id: tid1,
            cols: 96,
            rows: 28,
            shell: None,
            cwd: Some(cwd),
        }))
        .await
        .expect("send Open");
    let (shell1, pid1) = recv_terminal_opened(&mut terminal, tid1, Duration::from_secs(10)).await;
    assert!(is_process_alive(pid1));

    let (cmd_before, marker_before) = evaluated_marker_command(&shell1, 48_000, 191);
    terminal
        .send(BusFrame::Terminal(TerminalMessage::Input {
            terminal_id: tid1,
            data_b64: b64_encode(&cmd_before),
        }))
        .await
        .expect("send pre-resize eval command");
    let out_before =
        wait_for_terminal_marker(&mut terminal, tid1, &marker_before, Duration::from_secs(20))
            .await;
    assert!(out_before.contains(&marker_before));

    // Send valid Resize over `:48191` and verify BOTH that the OS PTY/ConPTY reports the
    // updated dimensions AND that subsequent evaluated commands succeed cleanly.
    terminal
        .send(BusFrame::Terminal(TerminalMessage::Resize {
            terminal_id: tid1,
            cols: 140,
            rows: 44,
        }))
        .await
        .expect("send valid Resize");

    let shell1_lower = shell1.to_ascii_lowercase();
    if shell1_lower.contains("powershell") || shell1_lower.contains("pwsh") {
        // Query real ConPTY window size directly inside PowerShell (marker split so stdin echo never matches).
        let dim_cmd = "Write-Output ('LP_P2_' + 'DIM_' + $Host.UI.RawUI.WindowSize.Width + 'x' + $Host.UI.RawUI.WindowSize.Height)\r\n";
        terminal
            .send(BusFrame::Terminal(TerminalMessage::Input {
                terminal_id: tid1,
                data_b64: b64_encode(dim_cmd),
            }))
            .await
            .expect("query ConPTY WindowSize after Resize");
        let dim_out = wait_for_terminal_marker(
            &mut terminal,
            tid1,
            "LP_P2_DIM_140x44",
            Duration::from_secs(20),
        )
        .await;
        assert!(
            dim_out.contains("LP_P2_DIM_140x44"),
            "real ConPTY WindowSize must update to 140x44 after Resize; got `{dim_out}`"
        );
    }

    let (cmd_after, marker_after) = evaluated_marker_command(&shell1, 90_000, 2_026);
    terminal
        .send(BusFrame::Terminal(TerminalMessage::Input {
            terminal_id: tid1,
            data_b64: b64_encode(&cmd_after),
        }))
        .await
        .expect("send post-resize eval command");
    let out_after =
        wait_for_terminal_marker(&mut terminal, tid1, &marker_after, Duration::from_secs(20)).await;
    assert!(out_after.contains(&marker_after));

    // Out-of-range Resize must emit TerminalMessage::Error without killing the live shell.
    terminal
        .send(BusFrame::Terminal(TerminalMessage::Resize {
            terminal_id: tid1,
            cols: 0,
            rows: 44,
        }))
        .await
        .expect("send invalid Resize");
    let resize_err = wait_for_terminal_error(&mut terminal, tid1, Duration::from_secs(3)).await;
    assert!(!resize_err.is_empty());
    assert!(is_process_alive(pid1));

    terminal
        .send(BusFrame::Terminal(TerminalMessage::Close {
            terminal_id: tid1,
        }))
        .await
        .expect("send Close");
    let (_code, close_reason, _tail) =
        wait_for_terminal_exited(&mut terminal, tid1, Duration::from_secs(5)).await;
    assert_eq!(close_reason.as_deref(), Some("closed_by_client"));
    assert!(
        wait_for_process_exit(pid1, Duration::from_secs(5)).await,
        "ConPTY shell pid={pid1} must exit after Close"
    );

    // Part B: Secondary shell (`cmd.exe` on Windows / `/bin/sh` on Unix) natural `exit 0`
    // verifies evaluated output flushes BEFORE `Exited { exit_code: Some(0) }`.
    let tid2 = Uuid::new_v4();
    let secondary_shell = if cfg!(windows) { "cmd.exe" } else { "/bin/sh" };
    terminal
        .send(BusFrame::Terminal(TerminalMessage::Open {
            terminal_id: tid2,
            cols: 80,
            rows: 24,
            shell: Some(secondary_shell.to_string()),
            cwd: None,
        }))
        .await
        .expect("send secondary Open");
    let (shell2, pid2) = recv_terminal_opened(&mut terminal, tid2, Duration::from_secs(10)).await;

    let (cmd2, marker2) = evaluated_marker_command(&shell2, 13_000, 579);
    let combined = if cfg!(windows) {
        format!("{cmd2}exit 0\r\n")
    } else {
        format!("{cmd2}exit 0\n")
    };
    terminal
        .send(BusFrame::Terminal(TerminalMessage::Input {
            terminal_id: tid2,
            data_b64: b64_encode(&combined),
        }))
        .await
        .expect("send eval + exit 0");

    let (exit_code2, exit_reason2, out2) =
        wait_for_terminal_exited(&mut terminal, tid2, Duration::from_secs(20)).await;
    assert_eq!(exit_code2, Some(0));
    assert_eq!(exit_reason2, None);
    assert!(
        out2.contains(&marker2),
        "output drained before natural Exited must contain `{marker2}`; got `{out2}`"
    );
    assert!(wait_for_process_exit(pid2, Duration::from_secs(5)).await);

    server.shutdown();
}

// ============================================================================
// Test 3: Port Forwarding real TCP echo forwarding over `:48191` — multi-request
// exact byte counters + strict rejection of non-allowlisted intranet targets &
// non-loopback local binds on the SAME connection.
// ============================================================================

#[tokio::test]
async fn p2_port_forwarding_real_tcp_echo_exact_bytes_and_rejects_intranet_targets() {
    let dir = TempDirGuard::new("forward");
    let trust_store = Arc::new(TrustStore::open(&dir.path).expect("open trust store"));

    let host_id =
        generate_self_signed_identity("host-p2-fwd", &["localhost", "127.0.0.1"]).unwrap();
    let client_id =
        generate_self_signed_identity("ctrl-p2-fwd", &["localhost", "127.0.0.1"]).unwrap();

    let fwd_only_tools = ToolPermission {
        port_mapping: true,
        ..ToolPermission::none()
    };
    seed_trusted_controller(
        &trust_store,
        &client_id,
        no_media_permission(),
        fwd_only_tools,
    );

    let authority = Arc::new(DefaultSessionAuthority::new(
        host_id.device_id.clone(),
        Arc::clone(&trust_store),
    ));
    let server = start_default_bus_server(&host_id, Arc::clone(&authority)).await;

    let session_id = Uuid::new_v4();
    let (client, _control, effective) = connect_and_authorize(
        &server,
        &host_id,
        &client_id,
        session_id,
        tools_only_session_permission(fwd_only_tools),
    )
    .await;
    assert_eq!(effective.tools, fwd_only_tools);

    let mut events = client
        .open_stream(BusStreamKind::Events)
        .await
        .expect("open Events stream");
    let forward_stream = client
        .open_stream(BusStreamKind::Forward)
        .await
        .expect("open Forward stream");

    let (echo_addr, echo_active, echo_stop) = spawn_tcp_echo_server().await;
    let forward_client =
        PortForwardClient::new(forward_stream).expect("create PortForwardClient");

    let mut rule = sample_forward_rule(
        "p2-echo-multi",
        DEFAULT_LOCAL_BIND,
        0,
        "127.0.0.1",
        echo_addr.port(),
    );
    let listener = forward_client
        .start_listener(&rule)
        .await
        .expect("bind local loopback listener");
    let bound_addr = listener.local_addr();
    assert!(bound_addr.ip().is_loopback());

    rule.local_port = bound_addr.port();
    let snap = forward_client
        .upsert_rule(rule.clone())
        .await
        .expect("upsert enabled echo rule");
    assert_eq!(snap.len(), 1);
    assert_eq!(snap[0].id, "p2-echo-multi");

    // Run 5 concurrent TCP clients, each executing 3 multi-chunk echo requests (>16 KiB chunks).
    let num_conns: usize = 5;
    let req_sizes: [usize; 3] = [12_000, 18_500, 4_137];
    let per_conn_bytes: usize = req_sizes.iter().sum();
    let expected_total_bytes = (num_conns * per_conn_bytes) as u64;

    let mut tasks = Vec::with_capacity(num_conns);
    for conn_idx in 0..num_conns {
        tasks.push(tokio::spawn(async move {
            let mut tcp = TcpStream::connect(bound_addr)
                .await
                .expect("connect to local forwarded loopback port");
            let _ = tcp.set_nodelay(true);

            for (req_idx, &size) in req_sizes.iter().enumerate() {
                let payload: Vec<u8> = (0..size)
                    .map(|i| {
                        ((i.wrapping_mul(37)
                            ^ conn_idx.wrapping_mul(19)
                            ^ req_idx.wrapping_mul(11))
                            & 0xff) as u8
                    })
                    .collect();
                tcp.write_all(&payload).await.expect("write echo request");
                let mut echoed = vec![0u8; size];
                tcp.read_exact(&mut echoed)
                    .await
                    .expect("read echoed response");
                assert_eq!(
                    echoed, payload,
                    "conn={conn_idx} req={req_idx} payload mismatch"
                );
            }
        }));
    }

    for task in tasks {
        task.await.expect("echo client task panicked");
    }

    // Wait for all connections to drain on both ends and assert exact byte counts.
    wait_until(Duration::from_secs(5), || {
        echo_active.load(Ordering::SeqCst) == 0 && forward_client.active_connection_count() == 0
    })
    .await;

    // Poll remote stats briefly until host ConnectionPermit drops to 0.
    let deadline = Instant::now() + Duration::from_secs(5);
    let remote_stats = loop {
        let stats = forward_client
            .query_stats("p2-echo-multi")
            .await
            .expect("query remote stats over H2");
        if stats.active_connections == 0 && stats.bytes_tx == expected_total_bytes {
            break stats;
        }
        assert!(
            Instant::now() < deadline,
            "remote stats did not converge to exact bytes ({expected_total_bytes}): {stats:?}"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    };
    assert_eq!(remote_stats.active_connections, 0);
    assert_eq!(remote_stats.bytes_tx, expected_total_bytes);
    assert_eq!(remote_stats.bytes_rx, expected_total_bytes);

    let local_stats = forward_client
        .local_stats("p2-echo-multi")
        .expect("local stats exist");
    assert_eq!(local_stats.active_connections, 0);
    assert_eq!(local_stats.bytes_tx, expected_total_bytes);
    assert_eq!(local_stats.bytes_rx, expected_total_bytes);

    let listed = forward_client
        .list_rules()
        .await
        .expect("list_rules after traffic");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].bytes_tx, expected_total_bytes);
    assert_eq!(listed[0].bytes_rx, expected_total_bytes);

    // Non-loopback local bind MUST be rejected locally.
    for bad_bind in ["0.0.0.0", "::", "192.168.1.10"] {
        let bad_rule = sample_forward_rule("bad-bind", bad_bind, 0, "127.0.0.1", echo_addr.port());
        assert!(
            matches!(
                forward_client.start_listener(&bad_rule).await,
                Err(FoundationError::InvalidInput(_))
            ),
            "non-loopback local_bind={bad_bind} must be rejected"
        );
    }

    // Non-allowlisted intranet UpsertRule over `:48191` MUST be rejected by host PortMappingModule
    // and emit a warning Notice onto the SAME connection's Events stream.
    let intranet_rule = sample_forward_rule("intranet-deny", DEFAULT_LOCAL_BIND, 0, "192.168.1.50", 80);
    let snap_after_intranet = forward_client
        .upsert_rule(intranet_rule)
        .await
        .expect("upsert intranet rule returns current snapshot");
    assert!(
        snap_after_intranet.iter().all(|r| r.id != "intranet-deny"),
        "non-allowlisted intranet rule must NOT be persisted: {snap_after_intranet:?}"
    );
    let warn_ev = tokio::time::timeout(Duration::from_secs(3), events.recv())
        .await
        .expect("expected warn Notice event for rejected intranet rule")
        .expect("Events frame");
    assert!(
        matches!(
            warn_ev,
            BusFrame::Events(BusEventMessage::Notice { ref level, ref message })
                if level == "warn" && message.contains("intranet-deny")
        ),
        "expected warn Notice mentioning intranet-deny, got {warn_ev:?}"
    );

    // Connecting through a listener aimed at a non-allowlisted intranet address (10.0.0.1:22)
    // MUST be rejected by the host and immediately close the client socket.
    let probe_rule = sample_forward_rule("intranet-probe", DEFAULT_LOCAL_BIND, 0, "10.0.0.1", 22);
    let probe_listener = forward_client
        .start_listener(&probe_rule)
        .await
        .expect("bind local listener for rejection probe");
    let mut probe_tcp = TcpStream::connect(probe_listener.local_addr())
        .await
        .expect("connect to local probe listener");
    let mut probe_buf = [0u8; 32];
    let probe_read = tokio::time::timeout(Duration::from_secs(3), probe_tcp.read(&mut probe_buf))
        .await
        .expect("disallowed intranet target must close promptly without hang");
    assert!(
        matches!(probe_read, Ok(0) | Err(_)),
        "intranet forwarded connection must be closed, got {probe_read:?}"
    );
    wait_until(Duration::from_secs(3), || {
        forward_client.rejected_connection_count() >= 1 && forward_client.last_open_error().is_some()
    })
    .await;
    let err_diag = forward_client.last_open_error().unwrap();
    assert!(
        err_diag.contains("白名单"),
        "expected allowlist rejection diagnostic, got: {err_diag}"
    );
    assert!(probe_listener.stop().await);

    // Open a raw Forward stream on the SAME TLS 1.3 + HTTP/2 connection to directly verify
    // `StreamOpened { ok: false, error: Some(...) }` across all intranet / metadata / alias targets.
    let mut raw_forward = client
        .open_stream(BusStreamKind::Forward)
        .await
        .expect("open second Forward stream on same H2 connection");
    for (host, port) in [
        ("192.168.1.50", 80u16),
        ("10.0.0.1", 22),
        ("172.16.0.10", 5432),
        ("169.254.169.254", 80),
        ("0.0.0.0", 8080),
        ("127.0.0.2", 8080),
        ("::ffff:127.0.0.1", 8080),
        ("internal.corp.local", 8080),
    ] {
        let cid = Uuid::new_v4();
        raw_forward
            .send(BusFrame::Forward(ForwardMessage::OpenStream {
                rule_id: "p2-intranet-matrix".to_string(),
                conn_id: cid,
                target_host: host.to_string(),
                target_port: port,
            }))
            .await
            .unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(3), raw_forward.recv())
            .await
            .expect("disallowed target must reply promptly")
            .expect("StreamOpened frame");
        match reply {
            BusFrame::Forward(ForwardMessage::StreamOpened {
                conn_id,
                ok,
                error,
            }) => {
                assert_eq!(conn_id, cid);
                assert!(!ok, "target {host}:{port} MUST be rejected");
                assert!(
                    error.as_deref().is_some_and(|e| !e.is_empty()),
                    "rejected target {host}:{port} must return error message"
                );
            }
            other => panic!("expected StreamOpened(ok=false) for {host}:{port}, got {other:?}"),
        }
    }

    // Verify LocalForwardListener::bind also rejects non-loopback local bind directly.
    let raw_for_bind = client.open_stream(BusStreamKind::Forward).await.unwrap();
    assert!(matches!(
        LocalForwardListener::bind(
            raw_for_bind,
            sample_forward_rule("bad-local", "0.0.0.0", 0, "127.0.0.1", echo_addr.port()),
        )
        .await,
        Err(FoundationError::InvalidInput(_))
    ));

    // Verify the SAME Forward stream remains healthy for valid loopback echo traffic even
    // after all disallowed intranet probes were rejected.
    let post_probe_payload = b"forward-still-healthy-after-intranet-denials";
    {
        let mut post_tcp = TcpStream::connect(bound_addr).await.unwrap();
        post_tcp.write_all(post_probe_payload).await.unwrap();
        let mut post_buf = vec![0u8; post_probe_payload.len()];
        post_tcp.read_exact(&mut post_buf).await.unwrap();
        assert_eq!(post_buf, post_probe_payload);
    }
    wait_until(Duration::from_secs(3), || {
        echo_active.load(Ordering::SeqCst) == 0 && forward_client.active_connection_count() == 0
    })
    .await;
    let final_expected_bytes = expected_total_bytes + post_probe_payload.len() as u64;
    let deadline2 = Instant::now() + Duration::from_secs(3);
    let final_stats = loop {
        let st = forward_client
            .query_stats("p2-echo-multi")
            .await
            .expect("query final stats");
        if st.active_connections == 0 && st.bytes_tx == final_expected_bytes {
            break st;
        }
        assert!(Instant::now() < deadline2, "final stats mismatch: {st:?}");
        tokio::time::sleep(Duration::from_millis(15)).await;
    };
    assert_eq!(final_stats.bytes_tx, final_expected_bytes);
    assert_eq!(final_stats.bytes_rx, final_expected_bytes);

    forward_client.shutdown().await;
    let _ = echo_stop.send(true);
    server.shutdown();
}

// ============================================================================
// Test 4: Clipboard bidirectional sync over real TLS 1.3 + HTTP/2 — A->B->A
// zero ping-pong loop, independent read/write permission isolation, and exact
// 1 MiB payload boundary enforcement.
// ============================================================================

#[tokio::test]
async fn p2_clipboard_bidirectional_anti_loop_read_write_isolation_and_1mib_limit_over_bus() {
    assert_eq!(DEFAULT_MAX_TEXT_BYTES, 1024 * 1024);

    // ------------------------------------------------------------------------
    // Part A: True bidirectional A <-> B ClipboardModules across real TLS 1.3
    //         + HTTP/2 BusServer/BusClient verifying zero A->B->A ping-pong loop.
    // ------------------------------------------------------------------------
    {
        let dir = TempDirGuard::new("clip-bidir");
        let trust_store = Arc::new(TrustStore::open(&dir.path).expect("open trust store"));

        let host_id =
            generate_self_signed_identity("host-p2-clip-a", &["localhost", "127.0.0.1"]).unwrap();
        let client_id =
            generate_self_signed_identity("ctrl-p2-clip-b", &["localhost", "127.0.0.1"]).unwrap();

        let clip_rw = ToolPermission {
            clipboard_read: true,
            clipboard_write: true,
            ..ToolPermission::none()
        };
        seed_trusted_controller(&trust_store, &client_id, no_media_permission(), clip_rw);

        let (host_clip_mod, host_mem) = ClipboardModule::with_memory_backend("host-p2-clip-a");
        let host_clip_mod = Arc::new(host_clip_mod);

        let mut registry = build_default_registry();
        registry.register(Arc::clone(&host_clip_mod) as Arc<dyn BusinessModule>);

        let authority = Arc::new(DefaultSessionAuthority::new(
            host_id.device_id.clone(),
            Arc::clone(&trust_store),
        ));
        let server = BusServer::new(
            BusServerConfig {
                bind_addr: "127.0.0.1:0".parse().unwrap(),
                tls: BusTlsServerConfig {
                    identity: host_id.clone(),
                    require_client_auth: true,
                },
            },
            Arc::new(registry),
        )
        .with_authority(authority)
        .with_host_capabilities(host_capabilities_all_tools())
        .start()
        .await
        .expect("start clipboard bidirectional BusServer");

        let (client, _control, effective) = connect_and_authorize(
            &server,
            &host_id,
            &client_id,
            Uuid::new_v4(),
            tools_only_session_permission(clip_rw),
        )
        .await;
        assert_eq!(effective.tools, clip_rw);

        let clip_stream = client
            .open_stream(BusStreamKind::Clipboard)
            .await
            .expect("open Clipboard stream");

        // Mount controller-side ClipboardModule B directly on the real HTTP/2 client stream.
        let (ctrl_clip_mod, ctrl_mem) = ClipboardModule::with_memory_backend("ctrl-p2-clip-b");
        let ctrl_clip_mod = Arc::new(ctrl_clip_mod);
        let (cancel_b_tx, cancel_b_rx) = watch::channel(false);
        let (ev_tx, _ev_rx) = mpsc::channel(16);
        let ctx_b = Arc::new(BusinessContext {
            session_id: Uuid::new_v4(),
            attempt_id: None,
            peer_device_id: host_id.device_id.clone(),
            peer_spki_sha256: host_id.spki_sha256.clone(),
            effective_permissions: tools_only_session_permission(clip_rw),
            host_capabilities: host_capabilities_all_tools(),
            cancel_rx: cancel_b_rx,
            event_tx: ev_tx,
            transfer_sink: Arc::new(NoopTransferSink),
        });
        let ctrl_task = tokio::spawn({
            let m = Arc::clone(&ctrl_clip_mod);
            async move { m.handle(ctx_b, clip_stream).await }
        });

        // 1. User copies on A (Host) -> syncs over TLS 1.3 + HTTP/2 to B (Controller).
        let text_a1 = "hello-from-host-A — 双向防回环同步";
        host_mem.set_local_text(text_a1);
        assert!(
            wait_for_memory_clipboard_text(&ctrl_mem, text_a1, Duration::from_secs(3)).await,
            "Controller B must receive text copied on Host A"
        );
        // Wait several 15ms poll cycles to prove ZERO A->B->A ping-pong echo!
        tokio::time::sleep(Duration::from_millis(160)).await;
        assert_eq!(
            ctrl_mem.write_count(),
            1,
            "Controller B must write exactly once (zero loop)"
        );
        assert_eq!(
            host_mem.write_count(),
            0,
            "Host A must NEVER receive its own text echoed back (A->B->A zero loop)"
        );

        // 2. User copies on B (Controller) -> syncs over TLS 1.3 + HTTP/2 to A (Host).
        let text_b1 = "reply-from-controller-B 🚀";
        ctrl_mem.set_local_text(text_b1);
        assert!(
            wait_for_memory_clipboard_text(&host_mem, text_b1, Duration::from_secs(3)).await,
            "Host A must receive text copied on Controller B"
        );
        tokio::time::sleep(Duration::from_millis(160)).await;
        assert_eq!(host_mem.write_count(), 1, "Host A must write exactly once");
        assert_eq!(
            ctrl_mem.write_count(),
            1,
            "Controller B must NOT be rewritten by an echo from Host A"
        );

        // 3. Legitimate re-copy of earlier text on A after divergence syncs cleanly.
        host_mem.set_local_text(text_a1);
        assert!(
            wait_for_memory_clipboard_text(&ctrl_mem, text_a1, Duration::from_secs(3)).await,
            "Controller B must accept re-copy of earlier text after clipboard changed"
        );
        tokio::time::sleep(Duration::from_millis(140)).await;
        assert_eq!(ctrl_mem.write_count(), 2);
        assert_eq!(host_mem.write_count(), 1);

        let _ = cancel_b_tx.send(true);
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(3), ctrl_task)
                .await
                .unwrap()
                .unwrap(),
            Err(FoundationError::Revoked(_))
        ));

        // 4. Direct protocol-level anti-loop checks over real TLS 1.3 + HTTP/2:
        //    self-origin, duplicate hash, tampered SHA-256, and stale frame replay are all rejected.
        //    Stream #1 closed above (triggering I08 per-session purge), so wait for Host's initial
        //    clipboard push of `text_a1` on the fresh stream before echoing it back in 4b.
        let mut raw_clip = client
            .open_stream(BusStreamKind::Clipboard)
            .await
            .expect("open raw Clipboard stream");
        let initial_push = tokio::time::timeout(Duration::from_secs(3), raw_clip.recv())
            .await
            .expect("timed out waiting for initial Host TextUpdate on fresh Clipboard stream")
            .expect("Clipboard stream closed before initial Host TextUpdate");
        assert!(
            matches!(
                initial_push,
                BusFrame::Clipboard(ClipboardMessage::TextUpdate { ref text, .. }) if text == text_a1
            ),
            "expected initial Host TextUpdate(text_a1), got {initial_push:?}"
        );
        let writes_before = host_mem.write_count();

        // 4a. Self-origin (claiming host's own device_id) -> rejected.
        let self_text = "forged-self-origin-frame";
        raw_clip
            .send(BusFrame::Clipboard(ClipboardMessage::TextUpdate {
                origin_device_id: "host-p2-clip-a".to_string(),
                seq: 101,
                sha256: compute_text_sha256(self_text),
                text: self_text.to_string(),
            }))
            .await
            .unwrap();
        let (acc, reason) = wait_for_clipboard_ack(&mut raw_clip, 101, Duration::from_secs(3)).await;
        assert!(!acc && reason.as_deref().is_some_and(|r| r.contains("防回环")));
        assert_eq!(host_mem.write_count(), writes_before);

        // 4b. Duplicate hash of current synced text -> rejected without rewriting backend.
        raw_clip
            .send(BusFrame::Clipboard(ClipboardMessage::TextUpdate {
                origin_device_id: "ctrl-p2-clip-b".to_string(),
                seq: 102,
                sha256: compute_text_sha256(text_a1),
                text: text_a1.to_string(),
            }))
            .await
            .unwrap();
        let (acc, reason) = wait_for_clipboard_ack(&mut raw_clip, 102, Duration::from_secs(3)).await;
        assert!(!acc && reason.as_deref().is_some_and(|r| r.contains("防回环")));
        assert_eq!(host_mem.write_count(), writes_before);

        // 4c. Tampered SHA-256 -> rejected.
        let fresh_text = "distinct-valid-text-for-replay-check";
        raw_clip
            .send(BusFrame::Clipboard(ClipboardMessage::TextUpdate {
                origin_device_id: "ctrl-p2-clip-b".to_string(),
                seq: 103,
                sha256: "deadbeef".repeat(8),
                text: fresh_text.to_string(),
            }))
            .await
            .unwrap();
        let (acc, reason) = wait_for_clipboard_ack(&mut raw_clip, 103, Duration::from_secs(3)).await;
        assert!(!acc && reason.as_deref().is_some_and(|r| r.contains("SHA-256")));
        assert_eq!(host_mem.write_count(), writes_before);

        // 4d. Valid update (seq=104), then move to another text (seq=105), then replay stale (seq=104) -> rejected!
        raw_clip
            .send(BusFrame::Clipboard(ClipboardMessage::TextUpdate {
                origin_device_id: "ctrl-p2-clip-b".to_string(),
                seq: 104,
                sha256: compute_text_sha256(fresh_text),
                text: fresh_text.to_string(),
            }))
            .await
            .unwrap();
        let (acc, _) = wait_for_clipboard_ack(&mut raw_clip, 104, Duration::from_secs(3)).await;
        assert!(acc);

        let moved_text = "moved-clipboard-text";
        raw_clip
            .send(BusFrame::Clipboard(ClipboardMessage::TextUpdate {
                origin_device_id: "ctrl-p2-clip-b".to_string(),
                seq: 105,
                sha256: compute_text_sha256(moved_text),
                text: moved_text.to_string(),
            }))
            .await
            .unwrap();
        let (acc, _) = wait_for_clipboard_ack(&mut raw_clip, 105, Duration::from_secs(3)).await;
        assert!(acc);
        let writes_after_move = host_mem.write_count();

        raw_clip
            .send(BusFrame::Clipboard(ClipboardMessage::TextUpdate {
                origin_device_id: "ctrl-p2-clip-b".to_string(),
                seq: 104,
                sha256: compute_text_sha256(fresh_text),
                text: fresh_text.to_string(),
            }))
            .await
            .unwrap();
        let (acc, reason) = wait_for_clipboard_ack(&mut raw_clip, 104, Duration::from_secs(3)).await;
        assert!(!acc && reason.as_deref().is_some_and(|r| r.contains("防回环")));
        assert_eq!(host_mem.write_count(), writes_after_move);

        server.shutdown();
    }

    // ------------------------------------------------------------------------
    // Part B: Independent `clipboard_read` vs `clipboard_write` permission
    //         isolation enforced over real TLS 1.3 + HTTP/2 + TrustStore.
    // ------------------------------------------------------------------------
    {
        let dir = TempDirGuard::new("clip-perm");
        let trust_store = Arc::new(TrustStore::open(&dir.path).expect("open trust store"));

        let host_id =
            generate_self_signed_identity("host-p2-clip-perm", &["localhost", "127.0.0.1"])
                .unwrap();
        let ctrl_ro =
            generate_self_signed_identity("ctrl-p2-clip-ro", &["localhost", "127.0.0.1"]).unwrap();
        let ctrl_wo =
            generate_self_signed_identity("ctrl-p2-clip-wo", &["localhost", "127.0.0.1"]).unwrap();
        let ctrl_none =
            generate_self_signed_identity("ctrl-p2-clip-none", &["localhost", "127.0.0.1"])
                .unwrap();

        let ro_tools = ToolPermission {
            clipboard_read: true,
            clipboard_write: false,
            ..ToolPermission::none()
        };
        let wo_tools = ToolPermission {
            clipboard_read: false,
            clipboard_write: true,
            ..ToolPermission::none()
        };
        let no_clip_tools = ToolPermission {
            terminal: true,
            ..ToolPermission::none()
        };

        seed_trusted_controller(&trust_store, &ctrl_ro, no_media_permission(), ro_tools);
        seed_trusted_controller(&trust_store, &ctrl_wo, no_media_permission(), wo_tools);
        seed_trusted_controller(
            &trust_store,
            &ctrl_none,
            no_media_permission(),
            no_clip_tools,
        );

        let host_mem = Arc::new(MemoryClipboardBackend::new());
        let host_clip_mod = Arc::new(ClipboardModule::new(
            Arc::clone(&host_mem) as _,
            ClipboardConfig::default()
                .with_device_id("host-p2-clip-perm")
                .with_poll_interval(Duration::from_millis(15)),
        ));
        let mut registry = build_default_registry();
        registry.register(Arc::clone(&host_clip_mod) as Arc<dyn BusinessModule>);

        let authority = Arc::new(DefaultSessionAuthority::new(
            host_id.device_id.clone(),
            Arc::clone(&trust_store),
        ));
        let server = BusServer::new(
            BusServerConfig {
                bind_addr: "127.0.0.1:0".parse().unwrap(),
                tls: BusTlsServerConfig {
                    identity: host_id.clone(),
                    require_client_auth: true,
                },
            },
            Arc::new(registry),
        )
        .with_authority(authority)
        .with_host_capabilities(host_capabilities_all_tools())
        .start()
        .await
        .expect("start clipboard perm BusServer");

        // B1. Read-only (`clipboard_read=true, clipboard_write=false`):
        //     Inbound write MUST be rejected, while local host copy IS pushed outbound.
        {
            let (client_ro, _ctrl, eff_ro) = connect_and_authorize(
                &server,
                &host_id,
                &ctrl_ro,
                Uuid::new_v4(),
                tools_only_session_permission(ToolPermission::all_enabled()),
            )
            .await;
            assert!(eff_ro.tools.clipboard_read && !eff_ro.tools.clipboard_write);

            let mut stream_ro = client_ro
                .open_stream(BusStreamKind::Clipboard)
                .await
                .expect("open read-only Clipboard stream");

            let denied_write = "controller-write-blocked-in-ro-mode";
            stream_ro
                .send(BusFrame::Clipboard(ClipboardMessage::TextUpdate {
                    origin_device_id: ctrl_ro.device_id.clone(),
                    seq: 11,
                    sha256: compute_text_sha256(denied_write),
                    text: denied_write.to_string(),
                }))
                .await
                .unwrap();
            let (accepted, reason) =
                wait_for_clipboard_ack(&mut stream_ro, 11, Duration::from_secs(3)).await;
            assert!(
                !accepted,
                "read-only clipboard session MUST reject inbound write"
            );
            assert!(
                reason.as_deref().is_some_and(|r| r.contains("clipboard_write")),
                "rejection must cite clipboard_write, got {reason:?}"
            );
            assert_eq!(host_mem.write_count(), 0);
            assert_eq!(host_mem.current_text(), None);

            // Outbound read from host still works!
            let host_copy = "outbound-allowed-under-clipboard-read";
            host_mem.set_local_text(host_copy);
            let pushed = tokio::time::timeout(Duration::from_secs(2), stream_ro.recv())
                .await
                .expect("read-only session must receive outbound TextUpdate")
                .expect("TextUpdate frame");
            match pushed {
                BusFrame::Clipboard(ClipboardMessage::TextUpdate {
                    origin_device_id,
                    sha256,
                    text,
                    ..
                }) => {
                    assert_eq!(origin_device_id, "host-p2-clip-perm");
                    assert_eq!(text, host_copy);
                    assert_eq!(sha256, compute_text_sha256(host_copy));
                }
                other => panic!("expected outbound TextUpdate, got {other:?}"),
            }
        }

        // B2. Write-only (`clipboard_read=false, clipboard_write=true`):
        //     Host MUST NEVER read/push local clipboard, while inbound write IS accepted.
        {
            host_mem.set_local_text("host-local-secret-do-not-read");
            host_mem.reset_counters();

            let (client_wo, _ctrl, eff_wo) = connect_and_authorize(
                &server,
                &host_id,
                &ctrl_wo,
                Uuid::new_v4(),
                tools_only_session_permission(ToolPermission::all_enabled()),
            )
            .await;
            assert!(!eff_wo.tools.clipboard_read && eff_wo.tools.clipboard_write);

            let mut stream_wo = client_wo
                .open_stream(BusStreamKind::Clipboard)
                .await
                .expect("open write-only Clipboard stream");

            // Wait several poll cycles -> zero reads, zero outbound pushes.
            assert!(
                tokio::time::timeout(Duration::from_millis(120), stream_wo.recv())
                    .await
                    .is_err(),
                "clipboard_read=false MUST NEVER push host clipboard outbound"
            );
            assert_eq!(
                host_mem.read_count(),
                0,
                "clipboard_read=false MUST NEVER invoke backend.read_text()"
            );

            let allowed_write = "authorized-write-under-write-only";
            stream_wo
                .send(BusFrame::Clipboard(ClipboardMessage::TextUpdate {
                    origin_device_id: ctrl_wo.device_id.clone(),
                    seq: 21,
                    sha256: compute_text_sha256(allowed_write),
                    text: allowed_write.to_string(),
                }))
                .await
                .unwrap();
            let (accepted, reason) =
                wait_for_clipboard_ack(&mut stream_wo, 21, Duration::from_secs(3)).await;
            assert!(accepted && reason.is_none());
            assert_eq!(host_mem.current_text().as_deref(), Some(allowed_write));
            assert_eq!(host_mem.write_count(), 1);
            assert_eq!(host_mem.read_count(), 0);
        }

        // B3. Neither read nor write -> opening Clipboard stream fails with Unauthorized.
        {
            let (client_none, _ctrl, eff_none) = connect_and_authorize(
                &server,
                &host_id,
                &ctrl_none,
                Uuid::new_v4(),
                tools_only_session_permission(no_clip_tools),
            )
            .await;
            assert!(!eff_none.tools.clipboard_read && !eff_none.tools.clipboard_write);
            assert!(matches!(
                client_none.open_stream(BusStreamKind::Clipboard).await,
                Err(FoundationError::Unauthorized(_))
            ));
        }

        server.shutdown();
    }

    // ------------------------------------------------------------------------
    // Part C: Exact 1 MiB (`1024 * 1024` bytes) boundary over real TLS 1.3 + HTTP/2.
    //         Exact 1 MiB accepted; 1 MiB + 1 byte rejected inbound & never pushed outbound.
    // ------------------------------------------------------------------------
    {
        let dir = TempDirGuard::new("clip-1mib");
        let trust_store = Arc::new(TrustStore::open(&dir.path).expect("open trust store"));

        let host_id =
            generate_self_signed_identity("host-p2-clip-cap", &["localhost", "127.0.0.1"]).unwrap();
        let client_id =
            generate_self_signed_identity("ctrl-p2-clip-cap", &["localhost", "127.0.0.1"]).unwrap();
        let clip_rw = ToolPermission {
            clipboard_read: true,
            clipboard_write: true,
            ..ToolPermission::none()
        };
        seed_trusted_controller(&trust_store, &client_id, no_media_permission(), clip_rw);

        let host_mem = Arc::new(MemoryClipboardBackend::new());
        let host_clip_mod = Arc::new(ClipboardModule::new(
            Arc::clone(&host_mem) as _,
            ClipboardConfig::default()
                .with_device_id("host-p2-clip-cap")
                .with_poll_interval(Duration::from_millis(15)),
        ));
        let mut registry = build_default_registry();
        registry.register(Arc::clone(&host_clip_mod) as Arc<dyn BusinessModule>);

        let authority = Arc::new(DefaultSessionAuthority::new(
            host_id.device_id.clone(),
            Arc::clone(&trust_store),
        ));
        let server = BusServer::new(
            BusServerConfig {
                bind_addr: "127.0.0.1:0".parse().unwrap(),
                tls: BusTlsServerConfig {
                    identity: host_id.clone(),
                    require_client_auth: true,
                },
            },
            Arc::new(registry),
        )
        .with_authority(authority)
        .with_host_capabilities(host_capabilities_all_tools())
        .start()
        .await
        .expect("start 1 MiB clipboard BusServer");

        let (client, _control, _) = connect_and_authorize(
            &server,
            &host_id,
            &client_id,
            Uuid::new_v4(),
            tools_only_session_permission(clip_rw),
        )
        .await;
        let mut clip = client
            .open_stream(BusStreamKind::Clipboard)
            .await
            .expect("open Clipboard stream");

        // Exact 1 MiB (`1_048_576` bytes) streams cleanly across HTTP/2 DATA flow control.
        let exact_1mib = "A".repeat(DEFAULT_MAX_TEXT_BYTES);
        let exact_hash = compute_text_sha256(&exact_1mib);
        clip.send(BusFrame::Clipboard(ClipboardMessage::TextUpdate {
            origin_device_id: client_id.device_id.clone(),
            seq: 1,
            sha256: exact_hash,
            text: exact_1mib,
        }))
        .await
        .expect("send exact 1 MiB TextUpdate");
        let (acc_exact, reason_exact) =
            wait_for_clipboard_ack(&mut clip, 1, Duration::from_secs(10)).await;
        assert!(
            acc_exact && reason_exact.is_none(),
            "exact 1 MiB payload MUST be accepted, got accepted={acc_exact}, reason={reason_exact:?}"
        );
        assert_eq!(host_mem.write_count(), 1);
        assert_eq!(
            host_mem.current_text().as_ref().map(String::len),
            Some(DEFAULT_MAX_TEXT_BYTES)
        );

        // 1 MiB + 1 byte MUST be rejected and NEVER overwrite clipboard backend.
        let over_1mib = "B".repeat(DEFAULT_MAX_TEXT_BYTES + 1);
        clip.send(BusFrame::Clipboard(ClipboardMessage::TextUpdate {
            origin_device_id: client_id.device_id.clone(),
            seq: 2,
            sha256: compute_text_sha256(&over_1mib),
            text: over_1mib,
        }))
        .await
        .expect("send 1 MiB + 1 byte TextUpdate");
        let (acc_over, reason_over) =
            wait_for_clipboard_ack(&mut clip, 2, Duration::from_secs(10)).await;
        assert!(!acc_over, "1 MiB + 1 byte payload MUST be rejected");
        assert!(
            reason_over.as_deref().is_some_and(|r| r.contains("上限")),
            "expected size-cap rejection reason, got {reason_over:?}"
        );
        assert_eq!(host_mem.write_count(), 1);
        assert_eq!(
            host_mem.current_text().as_ref().map(String::len),
            Some(DEFAULT_MAX_TEXT_BYTES)
        );

        // Multi-byte UTF-8 text whose char count < 1 MiB but UTF-8 byte length > 1 MiB MUST also be rejected!
        let cjk_over_1mib = "中".repeat(DEFAULT_MAX_TEXT_BYTES / 3 + 1);
        assert!(cjk_over_1mib.chars().count() < DEFAULT_MAX_TEXT_BYTES);
        assert!(cjk_over_1mib.len() > DEFAULT_MAX_TEXT_BYTES);
        clip.send(BusFrame::Clipboard(ClipboardMessage::TextUpdate {
            origin_device_id: client_id.device_id.clone(),
            seq: 3,
            sha256: compute_text_sha256(&cjk_over_1mib),
            text: cjk_over_1mib,
        }))
        .await
        .expect("send multi-byte UTF-8 >1 MiB TextUpdate");
        let (acc_utf8, reason_utf8) =
            wait_for_clipboard_ack(&mut clip, 3, Duration::from_secs(10)).await;
        assert!(!acc_utf8, "UTF-8 byte length > 1 MiB MUST be rejected");
        assert!(reason_utf8.as_deref().is_some_and(|r| r.contains("上限")));
        assert_eq!(host_mem.write_count(), 1);

        // Oversized local text on host MUST NOT be pushed outbound over HTTP/2.
        host_mem.set_local_text("C".repeat(DEFAULT_MAX_TEXT_BYTES + 32));
        assert!(
            tokio::time::timeout(Duration::from_millis(120), clip.recv())
                .await
                .is_err(),
            "oversized local clipboard text MUST NOT be pushed over :48191"
        );

        // Normal-sized text resumes outbound sync immediately afterward.
        host_mem.set_local_text("back-within-1mib-limit");
        let resumed = tokio::time::timeout(Duration::from_secs(2), clip.recv())
            .await
            .expect("normal local text must resume outbound sync")
            .expect("TextUpdate frame");
        assert!(matches!(
            resumed,
            BusFrame::Clipboard(ClipboardMessage::TextUpdate { ref text, .. })
                if text == "back-within-1mib-limit"
        ));

        server.shutdown();
    }
}

// ============================================================================
// Test 5: One-click revocation immediate full reclamation — verifies BOTH
// `BusServerHandle::revoke_spki` (Part A) AND out-of-band
// `DefaultSessionAuthority::revoke` broadcast (Part B) on `build_default_registry()`:
//   - PTY child + grandchild processes forcefully killed
//   - Port-forwarding local listener port immediately released & rebindable
//   - Echo server remote TCP connections closed (zero leaks)
//   - Live Clipboard & Events streams immediately terminated
//   - All newly opened streams (on existing AND fresh connections) blocked with `Revoked`
// ============================================================================

#[tokio::test]
async fn p2_one_click_revocation_reclaims_pty_forward_port_clipboard_and_blocks_new_streams() {
    let dir = TempDirGuard::new("revoke-all");
    let trust_store = Arc::new(TrustStore::open(&dir.path).expect("open trust store"));

    let host_id =
        generate_self_signed_identity("host-p2-revoke", &["localhost", "127.0.0.1"]).unwrap();
    let client_a_id =
        generate_self_signed_identity("ctrl-p2-revoke-a", &["localhost", "127.0.0.1"]).unwrap();
    let client_b_id =
        generate_self_signed_identity("ctrl-p2-revoke-b", &["localhost", "127.0.0.1"]).unwrap();

    for cid in [&client_a_id, &client_b_id] {
        seed_trusted_controller(
            &trust_store,
            cid,
            no_media_permission(),
            ToolPermission::all_enabled(),
        );
    }

    let authority = Arc::new(DefaultSessionAuthority::new(
        host_id.device_id.clone(),
        Arc::clone(&trust_store),
    ));
    let server = start_default_bus_server(&host_id, Arc::clone(&authority)).await;
    let (echo_addr, echo_active, echo_stop) = spawn_tcp_echo_server().await;

    // Connect bystander controller `client_b` BEFORE revoking `client_a` so we also verify
    // per-SPKI revocation isolation (revoking A must NOT disconnect or disturb B), then
    // revoke B via out-of-band `DefaultSessionAuthority::revoke` broadcast in Part B.
    let (client_b, mut ctrl_b, _) = connect_and_authorize(
        &server,
        &host_id,
        &client_b_id,
        Uuid::new_v4(),
        tools_only_session_permission(ToolPermission::all_enabled()),
    )
    .await;

    let mut term_b = client_b.open_stream(BusStreamKind::Terminal).await.unwrap();
    let fwd_stream_b = client_b.open_stream(BusStreamKind::Forward).await.unwrap();
    let mut clip_b = client_b
        .open_stream(BusStreamKind::Clipboard)
        .await
        .unwrap();

    // Start real ConPTY shell (cmd.exe / sh for quick spawn) on client_b.
    let tid_b = Uuid::new_v4();
    let fast_shell = if cfg!(windows) { "cmd.exe" } else { "/bin/sh" };
    term_b
        .send(BusFrame::Terminal(TerminalMessage::Open {
            terminal_id: tid_b,
            cols: 80,
            rows: 24,
            shell: Some(fast_shell.to_string()),
            cwd: None,
        }))
        .await
        .unwrap();
    let (_shell_b, pid_b) =
        recv_terminal_opened(&mut term_b, tid_b, Duration::from_secs(10)).await;
    assert!(is_process_alive(pid_b));

    // Start real port-forward listener + active echo connection on client_b.
    let fwd_client_b = PortForwardClient::new(fwd_stream_b).unwrap();
    let rule_b = sample_forward_rule(
        "revoke-b-echo",
        DEFAULT_LOCAL_BIND,
        0,
        "127.0.0.1",
        echo_addr.port(),
    );
    let listener_b = fwd_client_b.start_listener(&rule_b).await.unwrap();
    let bound_addr_b = listener_b.local_addr();

    let mut live_tcp_b = TcpStream::connect(bound_addr_b).await.unwrap();
    live_tcp_b.write_all(b"alive-before-bcast").await.unwrap();
    let mut buf_b = [0u8; 18];
    live_tcp_b.read_exact(&mut buf_b).await.unwrap();
    assert_eq!(&buf_b, b"alive-before-bcast");
    wait_until(Duration::from_secs(2), || {
        echo_active.load(Ordering::SeqCst) == 1
    })
    .await;

    // ------------------------------------------------------------------------
    // Part A: `BusServerHandle::revoke_spki` immediate full reclamation for A
    //         while bystander B remains completely unaffected.
    // ------------------------------------------------------------------------
    {
        let (client_a, _ctrl_a, _) = connect_and_authorize(
            &server,
            &host_id,
            &client_a_id,
            Uuid::new_v4(),
            tools_only_session_permission(ToolPermission::all_enabled()),
        )
        .await;

        let mut events_a = client_a.open_stream(BusStreamKind::Events).await.unwrap();
        let mut term_a = client_a.open_stream(BusStreamKind::Terminal).await.unwrap();
        let fwd_stream_a = client_a.open_stream(BusStreamKind::Forward).await.unwrap();
        let mut clip_a = client_a
            .open_stream(BusStreamKind::Clipboard)
            .await
            .unwrap();

        // 1. Start real ConPTY shell + long-lived grandchild process.
        let tid_a = Uuid::new_v4();
        term_a
            .send(BusFrame::Terminal(TerminalMessage::Open {
                terminal_id: tid_a,
                cols: 120,
                rows: 32,
                shell: None,
                cwd: None,
            }))
            .await
            .unwrap();
        let (shell_a, pid_a) =
            recv_terminal_opened(&mut term_a, tid_a, Duration::from_secs(10)).await;
        assert!(is_process_alive(pid_a));

        let gpid_a =
            spawn_grandchild_and_get_pid(&mut term_a, tid_a, &shell_a, Duration::from_secs(20))
                .await;
        assert!(
            is_process_alive(gpid_a),
            "grandchild process pid={gpid_a} must be alive before revoke_spki"
        );

        // 2. Start real TCP port-forward listener + live Echo Server connection (now 2 active: B + A).
        let fwd_client_a = PortForwardClient::new(fwd_stream_a).unwrap();
        let rule_a = sample_forward_rule(
            "revoke-a-echo",
            DEFAULT_LOCAL_BIND,
            0,
            "127.0.0.1",
            echo_addr.port(),
        );
        let listener_a = fwd_client_a.start_listener(&rule_a).await.unwrap();
        let bound_addr_a = listener_a.local_addr();

        let mut live_tcp_a = TcpStream::connect(bound_addr_a).await.unwrap();
        live_tcp_a.write_all(b"alive-before-revoke-a").await.unwrap();
        let mut buf_a = [0u8; 21];
        live_tcp_a.read_exact(&mut buf_a).await.unwrap();
        assert_eq!(&buf_a, b"alive-before-revoke-a");
        wait_until(Duration::from_secs(2), || {
            echo_active.load(Ordering::SeqCst) == 2
        })
        .await;

        // 3. Verify Clipboard stream is live before revocation.
        clip_a
            .send(BusFrame::Clipboard(ClipboardMessage::FileOffer {
                origin_device_id: client_a_id.device_id.clone(),
                seq: 1,
                files: vec![ClipboardFileDescriptor {
                    id: "rev-a-f1".to_string(),
                    name: "before-revoke.txt".to_string(),
                    size_bytes: 16,
                    is_dir: false,
                    sha256: None,
                }],
            }))
            .await
            .unwrap();
        let (acc_pre, _) = wait_for_clipboard_ack(&mut clip_a, 1, Duration::from_secs(3)).await;
        assert!(acc_pre);

        // === Trigger ONE-CLICK HOST REVOCATION via `BusServerHandle::revoke_spki` ===
        let cancelled_count = server
            .revoke_spki(&client_a_id.spki_sha256, "p2-one-click-revoke-spki")
            .await
            .expect("revoke_spki must succeed and persist to TrustStore");
        assert_eq!(cancelled_count, 1);
        assert!(server.is_spki_revoked(&client_a_id.spki_sha256));
        assert!(!server.is_spki_revoked(&client_b_id.spki_sha256));
        assert!(
            trust_store
                .get_controller_by_spki(&client_a_id.spki_sha256)
                .is_none(),
            "revoked controller SPKI must be removed from TrustStore"
        );
        assert!(
            trust_store
                .get_controller_by_spki(&client_b_id.spki_sha256)
                .is_some(),
            "bystander controller B must remain trusted in TrustStore"
        );

        // Verification 1: PTY shell AND grandchild process tree forcefully killed!
        assert!(
            wait_for_process_exit(pid_a, Duration::from_secs(5)).await,
            "PTY shell pid={pid_a} leaked after revoke_spki!"
        );
        assert!(
            wait_for_process_exit(gpid_a, Duration::from_secs(5)).await,
            "PTY grandchild pid={gpid_a} leaked after revoke_spki!"
        );
        wait_for_stream_closed(&mut term_a, Duration::from_secs(3)).await;

        // Verification 2: Port-forwarding listen port immediately released & rebindable!
        tokio::time::timeout(Duration::from_secs(3), fwd_client_a.wait_closed())
            .await
            .expect("PortForwardClient must close promptly after revoke_spki");
        let rebound_a = TcpListener::bind(bound_addr_a)
            .await
            .expect("re-binding released port-forward address MUST succeed immediately");
        drop(rebound_a);

        let mut drain = [0u8; 16];
        let tcp_after = tokio::time::timeout(Duration::from_secs(3), live_tcp_a.read(&mut drain))
            .await
            .expect("active forwarded TCP client must disconnect promptly");
        assert!(matches!(tcp_after, Ok(0) | Err(_)));
        // Only bystander B's echo connection remains (2 -> 1).
        wait_until(Duration::from_secs(3), || {
            echo_active.load(Ordering::SeqCst) == 1
        })
        .await;

        // Verification 3: Clipboard & Events streams immediately terminated!
        wait_for_stream_closed(&mut clip_a, Duration::from_secs(3)).await;
        wait_for_stream_closed(&mut events_a, Duration::from_secs(3)).await;

        // Verification 4: Every newly opened logical stream on existing connection returns Revoked!
        for kind in [
            BusStreamKind::Control,
            BusStreamKind::Events,
            BusStreamKind::Terminal,
            BusStreamKind::Forward,
            BusStreamKind::Transfer,
            BusStreamKind::Clipboard,
        ] {
            let res = client_a.open_stream(kind).await;
            assert!(
                matches!(res, Err(FoundationError::Revoked(_))),
                "opening {kind:?} after revoke_spki MUST return FoundationError::Revoked, got {res:?}"
            );
        }

        // Verification 5: Even a brand-new TLS 1.3 + HTTP/2 reconnection from revoked SPKI is blocked with Revoked!
        let fresh_conn_a = BusClient::connect_pinned(
            &prepared_loopback_route(server.local_addr()),
            &client_a_id,
            &host_id.spki_sha256,
        )
        .await
        .expect("TCP/TLS handshake completes before stream-level Revoked gate");
        for kind in [
            BusStreamKind::Control,
            BusStreamKind::Terminal,
            BusStreamKind::Forward,
            BusStreamKind::Clipboard,
        ] {
            let res = fresh_conn_a.open_stream(kind).await;
            assert!(
                matches!(res, Err(FoundationError::Revoked(_))),
                "fresh connection {kind:?} from revoked SPKI MUST return Revoked, got {res:?}"
            );
        }

        // Verification 6: Bystander controller B's Control, Terminal, Forward, and Clipboard are untouched!
        assert!(matches!(
            client_b.ping(&mut ctrl_b, 999).await.unwrap(),
            ControlMessage::Pong { sent_at_ms: 999, .. }
        ));
        assert!(is_process_alive(pid_b));
        live_tcp_b.write_all(b"b-still-alive").await.unwrap();
        let mut buf_b2 = [0u8; 13];
        live_tcp_b.read_exact(&mut buf_b2).await.unwrap();
        assert_eq!(&buf_b2, b"b-still-alive");
    }

    // ------------------------------------------------------------------------
    // Part B: Out-of-band `DefaultSessionAuthority::revoke` broadcast on the
    //         SAME running BusServer reclaims every tool resource for client_b.
    // ------------------------------------------------------------------------
    {
        // Verify Clipboard stream live on client_b prior to broadcast revocation.
        clip_b
            .send(BusFrame::Clipboard(ClipboardMessage::FileOffer {
                origin_device_id: client_b_id.device_id.clone(),
                seq: 1,
                files: vec![ClipboardFileDescriptor {
                    id: "rev-b-f1".to_string(),
                    name: "before-bcast.txt".to_string(),
                    size_bytes: 32,
                    is_dir: false,
                    sha256: None,
                }],
            }))
            .await
            .unwrap();
        let (acc_b, _) = wait_for_clipboard_ack(&mut clip_b, 1, Duration::from_secs(3)).await;
        assert!(acc_b);

        // === Trigger out-of-band authority revocation broadcast ===
        authority
            .revoke(&client_b_id.spki_sha256, "p2-authority-broadcast-revoke")
            .await
            .expect("DefaultSessionAuthority::revoke broadcast must succeed");

        wait_until(Duration::from_secs(3), || {
            server.is_spki_revoked(&client_b_id.spki_sha256)
        })
        .await;
        assert!(trust_store
            .get_controller_by_spki(&client_b_id.spki_sha256)
            .is_none());

        // PTY shell forcefully killed!
        assert!(
            wait_for_process_exit(pid_b, Duration::from_secs(5)).await,
            "PTY shell pid={pid_b} leaked after authority revocation broadcast!"
        );
        wait_for_stream_closed(&mut term_b, Duration::from_secs(3)).await;

        // Forward listener port immediately released & rebindable, Echo connection closed!
        tokio::time::timeout(Duration::from_secs(3), fwd_client_b.wait_closed())
            .await
            .expect("PortForwardClient must close after revocation broadcast");
        let rebound_b = TcpListener::bind(bound_addr_b)
            .await
            .expect("re-binding released local port after broadcast revocation must succeed");
        drop(rebound_b);

        let mut drain_b = [0u8; 16];
        let tcp_b_after =
            tokio::time::timeout(Duration::from_secs(3), live_tcp_b.read(&mut drain_b))
                .await
                .expect("client_b TCP socket must disconnect promptly");
        assert!(matches!(tcp_b_after, Ok(0) | Err(_)));
        wait_until(Duration::from_secs(3), || {
            echo_active.load(Ordering::SeqCst) == 0
        })
        .await;

        // Clipboard stream closed & new streams all blocked with Revoked!
        wait_for_stream_closed(&mut clip_b, Duration::from_secs(3)).await;
        for kind in [
            BusStreamKind::Terminal,
            BusStreamKind::Forward,
            BusStreamKind::Clipboard,
            BusStreamKind::Transfer,
            BusStreamKind::Events,
            BusStreamKind::Control,
        ] {
            let res = client_b.open_stream(kind).await;
            assert!(
                matches!(res, Err(FoundationError::Revoked(_))),
                "opening {kind:?} after broadcast revocation MUST return Revoked, got {res:?}"
            );
        }
    }

    let _ = echo_stop.send(true);
    server.shutdown();
}

// ============================================================================
// Test 6 (C01 + C03 Production Path E2E): Starts a REAL `LinkPulseEngine` with
// its single unified `:48191` TLS 1.3 + HTTP/2 listener (NO standalone BusServer)
// and proves end-to-end:
//   1. `/lp/v1/info` and `/lp/v1/pair/redeem` work WITHOUT a client certificate
//   2. `/lp/bus/v1/*` rejects connections lacking a client cert with 401 Unauthorized
//   3. Paired controller defaults to `ToolPermission::none()` until explicit host
//      `grant_controller_tool_permission` consent is provisioned (C03)
//   4. Authenticated mTLS `BusClient` multiplexes real `Terminal`, `Forward`,
//      `Clipboard`, and `Transfer` modules directly on `engine.lan_ctrl_port()`!
// ============================================================================

#[tokio::test]
async fn c01_production_engine_single_listener_runs_pairing_and_all_four_business_tools() {
    use async_trait::async_trait;
    use linkpulse_core::foundation::tls::BusTlsClientConfig;
    use linkpulse_core::lan_pair::{
        fetch_lan_host_banner_pinned, parse_pair_qr_uri, redeem_lan_trust_code_pinned,
    };
    use linkpulse_core::storage::MemoryCredentialStore;
    use linkpulse_core::{
        DeviceRole, EngineConfig, HostControlContract, HostControlError, LinkPulseEngine,
    };
    use linkpulse_proto::{
        EngineOtpTicket, HostRuntimeStatus, HostSupportLevel, LanRedeemRequest,
        PairedEngineClient, PermissionKind, PermissionPreset,
    };

    struct EngineProdMockHost {
        host_spki: String,
    }

    #[async_trait]
    impl HostControlContract for EngineProdMockHost {
        async fn status(&self) -> Result<HostRuntimeStatus, HostControlError> {
            let mut st = HostRuntimeStatus::unsupported("prod-e2e");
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
        async fn set_allow_remote(
            &self,
            _allow: bool,
        ) -> Result<HostRuntimeStatus, HostControlError> {
            self.status().await
        }
        async fn issue_engine_otp(
            &self,
            _client_name: &str,
        ) -> Result<EngineOtpTicket, HostControlError> {
            Ok(EngineOtpTicket {
                pin: "6294".to_string(),
                passphrase: "prod-unified-listener-pass".to_string(),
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

    let dir = TempDirGuard::new("c01-prod-engine");
    let host_tls_id =
        generate_self_signed_identity("host-prod-c01", &["localhost", "127.0.0.1"]).unwrap();
    let client_id =
        generate_self_signed_identity("ctrl-prod-c01", &["localhost", "127.0.0.1"]).unwrap();

    let mut cfg = EngineConfig::new(dir.path.clone());
    cfg.role = DeviceRole::HostAndController;
    cfg.enable_mdns = false;
    cfg.enable_udp_discovery = false;
    cfg.enable_lan_pair_server = true;
    cfg.lan_ctrl_port = 0; // ephemeral loopback port for test isolation
    cfg.lan_pair_tls_identity = Some(host_tls_id.clone());
    cfg.host_control = Arc::new(EngineProdMockHost {
        host_spki: host_tls_id.spki_sha256.clone(),
    });

    let engine = LinkPulseEngine::start_with_store(cfg, Arc::new(MemoryCredentialStore::default()))
        .await
        .expect("start real LinkPulseEngine with unified :48191 listener");

    assert!(engine.is_lan_pair_tls_enabled());
    assert!(
        engine.is_bus_enabled(),
        "production LinkPulseEngine MUST start unified pairing + business bus listener"
    );
    let port = engine.lan_ctrl_port().expect("unified :48191 port bound");
    let host_spki = engine.lan_pair_tls_spki().expect("host TLS SPKI");
    assert_eq!(host_spki, host_tls_id.spki_sha256);
    let engine_device_id = engine.local_host_state().device_id;

    // 1. `/lp/v1/info` works WITHOUT client cert and advertises all 4 tools + bus_tls_h2!
    let banner = fetch_lan_host_banner_pinned("127.0.0.1", port, &host_spki)
        .await
        .expect("fetch /lp/v1/info over unified TLS 1.3 + HTTP/2 listener");
    assert_eq!(banner.device_id, engine_device_id);
    assert!(banner.capabilities.tools.bus_tls_h2);
    assert!(banner.capabilities.tools.terminal);
    assert!(banner.capabilities.tools.port_mapping);
    assert!(banner.capabilities.tools.clipboard_text);
    assert!(banner.capabilities.tools.file_transfer);

    // 2. `/lp/bus/v1/*` MUST reject a client that presents NO TLS 1.3 client cert (401 Unauthorized)!
    let unified_addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let route = prepared_loopback_route(unified_addr);
    let no_cert_cfg = BusTlsClientConfig {
        identity: DeviceIdentityRef {
            device_id: "unauth-no-cert".to_string(),
            spki_sha256: client_id.spki_sha256.clone(),
            cert_pem: None,
            key_pem: None,
        },
        expected_server_spki_sha256: Some(host_spki.clone()),
    };
    let no_cert_client = BusClient::connect(&route, &no_cert_cfg)
        .await
        .expect("TLS 1.3 optional-client-auth handshake connects before HTTP/2 route gate");
    assert!(
        matches!(
            no_cert_client.open_stream(BusStreamKind::Control).await,
            Err(FoundationError::Unauthorized(_))
        ),
        "/lp/bus/v1/control MUST return 401 Unauthorized when no TLS 1.3 client cert was presented"
    );
    drop(no_cert_client);

    // 3. Complete real Track B QR/6-digit pairing over the SAME unified `:48191` listener!
    let ticket = engine
        .create_lan_trust_code(PermissionPreset::FullControl)
        .expect("create trust code on engine");
    let parsed_qr = parse_pair_qr_uri(&ticket.qr_uri).expect("parse QR URI");
    assert_eq!(parsed_qr.host_spki_sha256, host_spki);

    let redeemed = redeem_lan_trust_code_pinned(
        "127.0.0.1",
        port,
        &parsed_qr.host_spki_sha256,
        &LanRedeemRequest {
            code: parsed_qr.code,
            client_device_id: client_id.device_id.clone(),
            client_name: "Prod Controller".to_string(),
            client_os: DeviceOs::Windows,
            client_spki_sha256: client_id.spki_sha256.clone(),
            client_cert_pem: client_id.cert_pem.clone().expect("client cert pem"),
            account_assertion: None,
        },
    )
    .await
    .expect("redeem 6-digit trust code over unified :48191 listener");
    assert_eq!(redeemed.host_spki_sha256, host_spki);

    // Paired controller starts with ZERO tool permissions until explicit host consent (C03)!
    assert_eq!(
        engine.get_controller_tool_permission(&client_id.spki_sha256),
        ToolPermission::none()
    );

    // 4. Connect mTLS `BusClient` to the EXACT SAME `engine` `:48191` port!
    let bus_client = BusClient::connect_pinned(&route, &client_id, &host_spki)
        .await
        .expect("connect mTLS BusClient to production LinkPulseEngine listener");
    assert_eq!(
        bus_client.negotiated_tls_version(),
        rustls::ProtocolVersion::TLSv1_3
    );
    assert_eq!(bus_client.negotiated_alpn(), BUS_ALPN_H2);

    let mut control = bus_client
        .open_stream(BusStreamKind::Control)
        .await
        .expect("open Control stream on production engine");
    let hello = bus_client
        .hello(&mut control, HostCapabilities::default())
        .await
        .expect("Control Hello on production engine");
    assert!(matches!(
        hello,
        ControlMessage::Hello {
            protocol_version,
            ref device_id,
            ref spki_sha256,
            ref capabilities,
        } if protocol_version == BUS_PROTOCOL_VERSION
            && device_id == &engine_device_id
            && spki_sha256 == &host_spki
            && capabilities.tools.bus_tls_h2
    ));

    // Before explicit tool consent, requesting all tools intersects down to control_only (no tools)!
    let full_req = SessionPermission {
        view: true,
        input: true,
        tools: ToolPermission::all_enabled(),
    };
    let auth_before_consent = bus_client
        .authorize_session(&mut control, Uuid::new_v4(), None, full_req)
        .await
        .unwrap();
    assert_eq!(
        auth_before_consent,
        ControlMessage::AuthorizeResult {
            allowed: true,
            effective_permissions: SessionPermission::control_only(),
            reason: None,
        }
    );
    assert!(matches!(
        bus_client.open_stream(BusStreamKind::Terminal).await,
        Err(FoundationError::Unauthorized(_))
    ));

    // 5. Explicit host-side tool consent via `engine.grant_controller_tool_permission` (C03)!
    engine
        .grant_controller_tool_permission(&client_id.spki_sha256, ToolPermission::all_enabled())
        .expect("grant tool permissions to paired controller");

    let session_id = Uuid::new_v4();
    let auth_after_consent = bus_client
        .authorize_session(&mut control, session_id, None, full_req)
        .await
        .unwrap();
    assert_eq!(
        auth_after_consent,
        ControlMessage::AuthorizeResult {
            allowed: true,
            effective_permissions: full_req,
            reason: None,
        }
    );

    // 6. Exercise ALL 4 real ordinary-user modules directly on `LinkPulseEngine`'s unified listener!
    // (a) Terminal: real OS PTY shell execution
    let mut term = bus_client
        .open_stream(BusStreamKind::Terminal)
        .await
        .expect("open real Terminal stream on engine");
    let tid = Uuid::new_v4();
    let fast_shell = if cfg!(windows) { "cmd.exe" } else { "/bin/sh" };
    term.send(BusFrame::Terminal(TerminalMessage::Open {
        terminal_id: tid,
        cols: 80,
        rows: 24,
        shell: Some(fast_shell.to_string()),
        cwd: None,
    }))
    .await
    .unwrap();
    let (opened_shell, pid) = recv_terminal_opened(&mut term, tid, Duration::from_secs(10)).await;
    let (eval_cmd, eval_marker) = evaluated_marker_command(&opened_shell, 200, 41);
    term.send(BusFrame::Terminal(TerminalMessage::Input {
        terminal_id: tid,
        data_b64: b64_encode(&eval_cmd),
    }))
    .await
    .unwrap();
    wait_for_terminal_marker(&mut term, tid, &eval_marker, Duration::from_secs(10)).await;

    // (b) Port Mapping: real TCP echo forwarding round-trip
    let (echo_addr, _echo_active, echo_stop) = spawn_tcp_echo_server().await;
    let fwd_stream = bus_client
        .open_stream(BusStreamKind::Forward)
        .await
        .expect("open real Forward stream on engine");
    let fwd_client = PortForwardClient::new(fwd_stream).expect("PortForwardClient");
    let fwd_rule = sample_forward_rule(
        "c01-engine-echo",
        DEFAULT_LOCAL_BIND,
        0,
        "127.0.0.1",
        echo_addr.port(),
    );
    let listener = fwd_client
        .start_listener(&fwd_rule)
        .await
        .expect("start forwarded local listener");
    let mut tcp = TcpStream::connect(listener.local_addr()).await.unwrap();
    tcp.write_all(b"unified-48191-ok").await.unwrap();
    let mut buf = [0u8; 16];
    tcp.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"unified-48191-ok");
    drop(tcp);

    // (c) Clipboard: real FileOffer Ack + FileRequest handoff to shared TransferManager (C11 — NEVER NoopTransferSink!)
    let mut clip = bus_client
        .open_stream(BusStreamKind::Clipboard)
        .await
        .expect("open real Clipboard stream on engine");
    clip.send(BusFrame::Clipboard(ClipboardMessage::FileOffer {
        origin_device_id: client_id.device_id.clone(),
        seq: 1,
        files: vec![ClipboardFileDescriptor {
            id: "c01-f1".to_string(),
            name: "engine-test.txt".to_string(),
            size_bytes: 12,
            is_dir: false,
            sha256: None,
        }],
    }))
    .await
    .unwrap();
    let (clip_ack, _) = wait_for_clipboard_ack(&mut clip, 1, Duration::from_secs(3)).await;
    assert!(clip_ack);

    clip.send(BusFrame::Clipboard(ClipboardMessage::FileRequest {
        transfer_id: Uuid::new_v4(),
        descriptor_ids: vec!["c01-f1".to_string()],
    }))
    .await
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut file_req_ack = None;
    while Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(rem, clip.recv()).await {
            Ok(Some(BusFrame::Clipboard(ClipboardMessage::Ack {
                accepted,
                reason,
                ..
            }))) => {
                file_req_ack = Some((accepted, reason));
                break;
            }
            Ok(Some(BusFrame::Clipboard(ClipboardMessage::TextUpdate { .. }))) => continue,
            Ok(other) => panic!("unexpected Clipboard frame waiting for FileRequest Ack: {other:?}"),
            Err(_) => break,
        }
    }
    let (accepted, reason) = file_req_ack.expect("Clipboard FileRequest Ack timeout");
    assert!(
        accepted,
        "C11: production LinkPulseEngine :48191 clipboard FileRequest MUST hand off to shared TransferManager (not NoopTransferSink), got reason={reason:?}"
    );

    // (d) File Transfer: real Transfer stream ListDir request/response
    let mut transfer = bus_client
        .open_stream(BusStreamKind::Transfer)
        .await
        .expect("open real Transfer stream on engine");
    transfer
        .send(BusFrame::Transfer(TransferMessage::ListDir {
            path: ".".to_string(),
        }))
        .await
        .unwrap();
    let list_reply = tokio::time::timeout(Duration::from_secs(5), transfer.recv())
        .await
        .expect("Transfer ListDir reply timeout")
        .expect("Transfer frame");
    assert!(matches!(
        list_reply,
        BusFrame::Transfer(TransferMessage::DirListing { .. })
    ));

    // Clean shutdown kills PTY process and tears down unified listener cleanly.
    let _ = echo_stop.send(true);
    engine.shutdown().await;
    assert!(
        wait_for_process_exit(pid, Duration::from_secs(5)).await,
        "engine shutdown must kill child PTY pid={pid}"
    );
}
