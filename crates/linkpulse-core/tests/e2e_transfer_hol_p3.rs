use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::Engine as _;
use linkpulse_core::business::clipboard::ClipboardModule;
use linkpulse_core::business::file_transfer::{
    compute_file_sha256, resolve_safe_path, staging_part_path_for, FileTransferModule,
    TransferConfig, TransferManager, DEFAULT_BURST_BYTES, DEFAULT_CHUNK_SIZE_BYTES,
};
use linkpulse_core::business::terminal::TerminalModule;
use linkpulse_core::foundation::bus::{BusClient, BusServer, BusServerConfig};
use linkpulse_core::foundation::context::{
    BusStream, BusinessModule, BusinessRegistry, TransferSink,
};
use linkpulse_core::foundation::messaging::StreamSchedulerConfig;
use linkpulse_core::foundation::tls::{generate_self_signed_identity, BusTlsServerConfig};
use linkpulse_core::foundation::{
    FoundationError, SessionAuthDecision, SessionAuthRequest, SessionAuthority,
};
use linkpulse_core::{NoopRouteLease, PreparedRoute, RouteKind};
use linkpulse_proto::{
    BusEventMessage, BusFrame, BusStreamKind, CandidateType, ClipboardFileDescriptor,
    ClipboardMessage, ConflictPolicy, ConnectionCandidate, ControlMessage, HostCapabilities,
    SessionPermission, TerminalMessage, ToolCapabilities, ToolPermission, TransferDirection,
    TransferMessage, TransferRequest, TransferSourceKind, TransferState, BUS_ALPN_H2,
    DEFAULT_LINKPULSE_LAN_CTRL_PORT,
};
use sha2::{Digest, Sha256};
use tokio::sync::watch;
use uuid::Uuid;

struct TempTestDir {
    path: PathBuf,
}

impl TempTestDir {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!("lp-p3-hol-{label}-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut s = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn make_deterministic_payload(len: usize, seed: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut state = (seed as u32).wrapping_add(31);
    for i in 0..len {
        state = state.wrapping_mul(1664525).wrapping_add(1013904223);
        out.push(((state >> 16) as u8) ^ (i as u8));
    }
    out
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
        transport_name: "lan-direct-p3-e2e",
        lease: Box::new(NoopRouteLease),
    }
}

fn full_p3_permissions() -> SessionPermission {
    SessionPermission {
        view: true,
        input: true,
        tools: ToolPermission {
            terminal: true,
            clipboard_read: true,
            clipboard_write: true,
            file_upload: true,
            file_download: true,
            port_mapping: false,
        },
    }
}

fn full_p3_capabilities() -> HostCapabilities {
    let mut caps = HostCapabilities::default();
    caps.tools = ToolCapabilities {
        bus_tls_h2: true,
        terminal: true,
        port_mapping: false,
        clipboard_text: true,
        clipboard_files: true,
        file_transfer: true,
        drag_drop: true,
        host_send_float: true,
    };
    caps
}

struct StaticAuthority {
    max_permissions: SessionPermission,
    revoked: Mutex<Vec<String>>,
}

impl StaticAuthority {
    fn new(max_permissions: SessionPermission) -> Self {
        Self {
            max_permissions,
            revoked: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl SessionAuthority for StaticAuthority {
    async fn authorize(
        &self,
        req: SessionAuthRequest,
    ) -> Result<SessionAuthDecision, FoundationError> {
        if self
            .revoked
            .lock()
            .unwrap()
            .iter()
            .any(|s| s == &req.controller_spki_sha256)
        {
            return Err(FoundationError::Revoked("控制器已被撤销".to_string()));
        }
        let effective = req.requested_permissions.intersect(&self.max_permissions);
        Ok(SessionAuthDecision {
            allowed: effective.view || effective.input || effective.tools.has_any(),
            effective_permissions: effective,
            reason: "ok".to_string(),
        })
    }

    async fn revoke(&self, spki_sha256: &str, _reason: &str) -> Result<(), FoundationError> {
        self.revoked.lock().unwrap().push(spki_sha256.to_string());
        Ok(())
    }
}

fn collect_part_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if let Ok(meta) = std::fs::symlink_metadata(&path) {
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                collect_part_files(&path, out);
            } else if entry.file_name().to_string_lossy().ends_with(".part") {
                out.push(path);
            }
        }
    }
}

fn find_part_files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    collect_part_files(dir, &mut out);
    out
}

async fn recv_transfer_msg(stream: &mut BusStream) -> TransferMessage {
    let frame = tokio::time::timeout(Duration::from_secs(10), stream.recv())
        .await
        .expect("timed out waiting for TransferMessage")
        .expect("transfer stream closed unexpectedly");
    match frame {
        BusFrame::Transfer(msg) => msg,
        other => panic!("expected Transfer frame, got {other:?}"),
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

/// Strips ANSI CSI/OSC sequences so marker checks work cleanly across ConPTY and Unix PTYs.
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

fn build_terminal_eval_cmd(shell: &str, token_lhs: u32, token_rhs: u32) -> (String, String) {
    let expected = format!("LPHOL_{}", token_lhs + token_rhs);
    let lower = shell.to_ascii_lowercase();
    let cmd = if lower.contains("powershell") || lower.contains("pwsh") {
        format!("Write-Output (\"LPHOL_\" + ({token_lhs} + {token_rhs}))\r\n")
    } else if lower.ends_with("cmd.exe") || lower == "cmd" {
        format!(
            "set /a LPH_{token_lhs}={token_lhs}+{token_rhs} && call echo LPHOL_%LPH_{token_lhs}%\r\n"
        )
    } else {
        format!("printf 'LPHOL_%d\\n' $(({token_lhs} + {token_rhs}))\n")
    };
    assert!(!cmd.contains(&expected));
    (cmd, expected)
}

async fn wait_for_terminal_marker(
    stream: &mut BusStream,
    expected_tid: Uuid,
    marker: &str,
    timeout: Duration,
) -> Duration {
    let started = Instant::now();
    let deadline = started + timeout;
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
                    return started.elapsed();
                }
            }
            Ok(Some(BusFrame::Terminal(TerminalMessage::Error { message, .. }))) => {
                panic!("terminal returned error waiting for {marker}: {message}");
            }
            Ok(Some(BusFrame::Terminal(TerminalMessage::Exited {
                exit_code,
                reason,
                ..
            }))) => {
                panic!(
                    "terminal exited early before marker {marker} (code={exit_code:?}, reason={reason:?})"
                );
            }
            Ok(Some(_)) => {}
            Ok(None) => panic!("terminal stream closed before marker {marker}"),
            Err(_) => break,
        }
    }
    panic!(
        "timed out waiting for terminal marker `{marker}`; output so far: `{}`",
        strip_ansi(&raw_acc)
    );
}

#[derive(Debug, Clone)]
struct LatencyStats {
    count: usize,
    min: Duration,
    p50: Duration,
    p95: Duration,
    p99: Duration,
    max: Duration,
    mean: Duration,
}

impl LatencyStats {
    fn from_samples(samples: &[Duration]) -> Self {
        assert!(!samples.is_empty(), "latency sample list must not be empty");
        let mut sorted = samples.to_vec();
        sorted.sort();
        let total_nanos: u128 = sorted.iter().map(|d| d.as_nanos()).sum();
        let mean_nanos = (total_nanos / sorted.len() as u128) as u64;

        Self {
            count: sorted.len(),
            min: sorted[0],
            p50: nearest_rank_percentile(&sorted, 50.0),
            p95: nearest_rank_percentile(&sorted, 95.0),
            p99: nearest_rank_percentile(&sorted, 99.0),
            max: *sorted.last().unwrap(),
            mean: Duration::from_nanos(mean_nanos),
        }
    }
}

fn nearest_rank_percentile(sorted: &[Duration], p: f64) -> Duration {
    let rank = ((p / 100.0) * sorted.len() as f64).ceil() as usize;
    let idx = rank.saturating_sub(1).min(sorted.len() - 1);
    sorted[idx]
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1_000.0
}

fn create_dir_link_for_test(link_path: &Path, target_dir: &Path) -> bool {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target_dir, link_path).is_ok()
    }
    #[cfg(windows)]
    {
        if std::os::windows::fs::symlink_dir(target_dir, link_path).is_ok() {
            return true;
        }
        std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &link_path.to_string_lossy(),
                &target_dir.to_string_lossy(),
            ])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
}

/// Isolates the real-time wall-clock HTTP/2 HoL latency benchmark (`write` lock) from sibling
/// bulk-transfer/symlink tests (`read` lock) in this binary so parallel `cargo test` runs do not
/// inject artificial ConPTY / disk / TLS-certgen scheduling contention into p95/p99 latency gates.
static HOL_BENCH_ISOLATION: tokio::sync::RwLock<()> = tokio::sync::RwLock::const_new(());

// ============================================================================
// 1. HTTP/2 Head-of-Line (HoL) Blocking Latency Quantile Stress Benchmark
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p3_http2_hol_latency_quantiles_under_concurrent_multimb_transfer() {
    let _hol_bench_guard = HOL_BENCH_ISOLATION.write().await;
    assert_eq!(DEFAULT_LINKPULSE_LAN_CTRL_PORT, 48191);
    assert_eq!(DEFAULT_CHUNK_SIZE_BYTES, 64 * 1024);

    let host_root = TempTestDir::new("hol-host");
    let ctrl_root = TempTestDir::new("hol-ctrl");

    // Prepare concurrent multi-MB payloads: 6 MiB upload + 6 MiB download (12 MiB raw bidirectional,
    // ~16 MiB Base64 JSON wire frames split into 64 KiB chunks).
    const BULK_FILE_BYTES: usize = 6 * 1024 * 1024;
    let upload_payload = make_deterministic_payload(BULK_FILE_BYTES + 137, 23);
    let upload_expected_sha = sha256_hex(&upload_payload);
    let upload_src = ctrl_root.path().join("bulk_upload_6mb.bin");
    std::fs::write(&upload_src, &upload_payload).expect("write upload source");

    let download_payload = make_deterministic_payload(BULK_FILE_BYTES + 271, 59);
    let download_expected_sha = sha256_hex(&download_payload);
    std::fs::create_dir_all(host_root.path().join("bulk")).expect("mkdir bulk");
    std::fs::write(
        host_root.path().join("bulk").join("bulk_download_6mb.bin"),
        &download_payload,
    )
    .expect("write download source");

    let host_id =
        generate_self_signed_identity("host-hol-p3", &["localhost", "127.0.0.1"]).unwrap();
    let client_id =
        generate_self_signed_identity("ctrl-hol-p3", &["localhost", "127.0.0.1"]).unwrap();

    // Production 64 KiB chunking + TokenBucketLimiter on FileTransferModule & StreamScheduler.
    let host_xfer_cfg = TransferConfig::with_root(host_root.path())
        .with_chunk_size(DEFAULT_CHUNK_SIZE_BYTES)
        .with_rate_limit(16 * 1024 * 1024, DEFAULT_BURST_BYTES)
        .with_max_concurrent_transfers(4);
    let host_transfer = Arc::new(FileTransferModule::with_config(host_xfer_cfg));
    let host_terminal = Arc::new(TerminalModule::default());

    let mut registry = BusinessRegistry::new();
    registry.register(Arc::clone(&host_transfer) as Arc<dyn BusinessModule>);
    registry.register(Arc::clone(&host_terminal) as Arc<dyn BusinessModule>);

    let perm = full_p3_permissions();
    let sched_cfg = StreamSchedulerConfig {
        max_concurrent_streams: 32,
        max_transfer_streams: 4,
        interactive_reserve_slots: 8,
        transfer_rate_bytes_per_sec: 16 * 1024 * 1024,
        transfer_burst_bytes: 256 * 1024,
    };

    let server_handle = BusServer::new(
        BusServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            tls: BusTlsServerConfig {
                identity: host_id.clone(),
                require_client_auth: true,
            },
        },
        Arc::new(registry),
    )
    .with_authority(Arc::new(StaticAuthority::new(perm)))
    .with_host_capabilities(full_p3_capabilities())
    .with_transfer_sink(Arc::clone(&host_transfer.manager) as Arc<dyn TransferSink>)
    .with_scheduler_config(sched_cfg)
    .start()
    .await
    .expect("start loopback TLS 1.3 + HTTP/2 BusServer");

    // Single multiplexed TLS 1.3 + HTTP/2 connection shared by Control, Terminal, Upload & Download.
    let client = Arc::new(
        BusClient::connect_pinned(
            &prepared_loopback_route(server_handle.local_addr()),
            &client_id,
            &host_id.spki_sha256,
        )
        .await
        .expect("connect pinned BusClient"),
    );
    assert_eq!(
        client.negotiated_tls_version(),
        rustls::ProtocolVersion::TLSv1_3
    );
    assert_eq!(client.negotiated_alpn(), BUS_ALPN_H2);

    let mut control = client.open_stream(BusStreamKind::Control).await.unwrap();
    let _ = client
        .hello(&mut control, HostCapabilities::default())
        .await
        .unwrap();
    let auth = client
        .authorize_session(&mut control, Uuid::new_v4(), None, perm)
        .await
        .unwrap();
    assert!(matches!(
        auth,
        ControlMessage::AuthorizeResult { allowed: true, .. }
    ));

    // Open real PTY Terminal stream on the SAME HTTP/2 connection and warm up shell.
    let mut terminal = client.open_stream(BusStreamKind::Terminal).await.unwrap();
    let terminal_id = Uuid::new_v4();
    let explicit_shell = if cfg!(windows) { "cmd.exe" } else { "/bin/sh" };
    terminal
        .send(BusFrame::Terminal(TerminalMessage::Open {
            terminal_id,
            cols: 120,
            rows: 30,
            shell: Some(explicit_shell.to_string()),
            cwd: Some(std::env::temp_dir().to_string_lossy().into_owned()),
        }))
        .await
        .unwrap();
    let opened_shell = match tokio::time::timeout(Duration::from_secs(10), terminal.recv())
        .await
        .expect("terminal open timeout")
        .expect("terminal open frame")
    {
        BusFrame::Terminal(TerminalMessage::Opened {
            terminal_id: tid,
            shell,
            ..
        }) if tid == terminal_id => shell,
        other => panic!("expected Terminal Opened, got {other:?}"),
    };

    // Warm up Control Ping and Terminal prompt before recording baseline.
    for seq in 1u64..=5 {
        let pong = client.ping(&mut control, seq).await.unwrap();
        assert!(matches!(pong, ControlMessage::Pong { sent_at_ms, .. } if sent_at_ms == seq));
    }
    let (warm_cmd, warm_marker) = build_terminal_eval_cmd(&opened_shell, 100, 1);
    terminal
        .send(BusFrame::Terminal(TerminalMessage::Input {
            terminal_id,
            data_b64: b64_encode(&warm_cmd),
        }))
        .await
        .unwrap();
    let _ = wait_for_terminal_marker(
        &mut terminal,
        terminal_id,
        &warm_marker,
        Duration::from_secs(10),
    )
    .await;

    // --- Phase A: Idle baseline (50 Control Ping/Pong + 10 Terminal interactive echoes) ---
    const PROBE_COUNT: usize = 50;
    const TERM_BASELINE_COUNT: usize = 10;
    const TERM_LOAD_COUNT: usize = 20;
    let mut baseline_ping_samples = Vec::with_capacity(PROBE_COUNT);
    for idx in 0..PROBE_COUNT {
        let seq = 1000 + idx as u64;
        let t0 = Instant::now();
        let pong = client.ping(&mut control, seq).await.expect("baseline ping");
        let rtt = t0.elapsed();
        assert!(matches!(pong, ControlMessage::Pong { sent_at_ms, .. } if sent_at_ms == seq));
        baseline_ping_samples.push(rtt);
    }

    let mut baseline_term_samples = Vec::with_capacity(TERM_BASELINE_COUNT);
    for idx in 0..TERM_BASELINE_COUNT as u32 {
        let (cmd, marker) = build_terminal_eval_cmd(&opened_shell, 2000 + idx * 10, 7);
        let t0 = Instant::now();
        terminal
            .send(BusFrame::Terminal(TerminalMessage::Input {
                terminal_id,
                data_b64: b64_encode(&cmd),
            }))
            .await
            .unwrap();
        let _ = wait_for_terminal_marker(
            &mut terminal,
            terminal_id,
            &marker,
            Duration::from_secs(10),
        )
        .await;
        baseline_term_samples.push(t0.elapsed());
    }

    let base_ping_stats = LatencyStats::from_samples(&baseline_ping_samples);
    let base_term_stats = LatencyStats::from_samples(&baseline_term_samples);

    // --- Phase B: Full-load concurrent 6 MiB Upload + 6 MiB Download + 50 Ping/Pong + Terminal ---
    let mut upload_stream = client.open_stream(BusStreamKind::Transfer).await.unwrap();
    let mut download_stream = client.open_stream(BusStreamKind::Transfer).await.unwrap();

    let ctrl_manager = Arc::new(TransferManager::new(
        TransferConfig::with_root(ctrl_root.path())
            .with_chunk_size(DEFAULT_CHUNK_SIZE_BYTES)
            .with_rate_limit(16 * 1024 * 1024, DEFAULT_BURST_BYTES)
            .with_max_concurrent_transfers(4),
    ));

    let upload_done = Arc::new(AtomicBool::new(false));
    let download_done = Arc::new(AtomicBool::new(false));
    let (_cancel_tx, cancel_rx) = watch::channel(false);

    let upload_id = Uuid::new_v4();
    let download_id = Uuid::new_v4();
    let transfer_started = Instant::now();

    let up_task = {
        let mgr = Arc::clone(&ctrl_manager);
        let mut crx = cancel_rx.clone();
        let done = Arc::clone(&upload_done);
        let src_str = upload_src.to_string_lossy().into_owned();
        tokio::spawn(async move {
            let res = mgr
                .upload_file(
                    &mut upload_stream,
                    TransferRequest {
                        transfer_id: upload_id,
                        direction: TransferDirection::Upload,
                        source_kind: TransferSourceKind::FileManager,
                        local_path: src_str,
                        remote_dir: "hol_uploads".to_string(),
                        conflict_policy: ConflictPolicy::Overwrite,
                    },
                    &mut crx,
                )
                .await;
            done.store(true, Ordering::Release);
            res
        })
    };

    let dl_task = {
        let mgr = Arc::clone(&ctrl_manager);
        let mut crx = cancel_rx.clone();
        let done = Arc::clone(&download_done);
        tokio::spawn(async move {
            let res = mgr
                .download_file(
                    &mut download_stream,
                    TransferRequest {
                        transfer_id: download_id,
                        direction: TransferDirection::Download,
                        source_kind: TransferSourceKind::FileManager,
                        local_path: "hol_downloads/bulk_download_6mb.bin".to_string(),
                        remote_dir: "bulk".to_string(),
                        conflict_policy: ConflictPolicy::Overwrite,
                    },
                    "bulk_download_6mb.bin",
                    &mut crx,
                )
                .await;
            done.store(true, Ordering::Release);
            res
        })
    };

    // Wait until bulk upload/download have actually started pushing bytes through the bus.
    let wait_start = Instant::now();
    while host_transfer.manager.paced_bytes() < (DEFAULT_CHUNK_SIZE_BYTES as u64) * 2 {
        assert!(
            wait_start.elapsed() < Duration::from_secs(5),
            "bulk transfer did not begin pacing bytes in time"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    let paced_before_probes = host_transfer.manager.paced_bytes();
    let active_probes_seen_under_load = Arc::new(AtomicU64::new(0));
    let probes_seen_under_both_active = Arc::new(AtomicU64::new(0));
    let term_probes_seen_under_load = Arc::new(AtomicU64::new(0));
    let term_probes_seen_under_both = Arc::new(AtomicU64::new(0));

    // Run 50 Control Ping/Pong probes AND 20 concurrent real Terminal interactive echoes while bulk
    // 6 MiB upload + 6 MiB download saturate the exact same TLS 1.3 + HTTP/2 connection!
    let client_for_ping = Arc::clone(&client);
    let up_done_for_ping = Arc::clone(&upload_done);
    let dl_done_for_ping = Arc::clone(&download_done);
    let under_load_counter = Arc::clone(&active_probes_seen_under_load);
    let under_both_counter = Arc::clone(&probes_seen_under_both_active);
    let ping_probe_task = tokio::spawn(async move {
        let mut samples = Vec::with_capacity(PROBE_COUNT);
        for idx in 0..PROBE_COUNT {
            let seq = 5000 + idx as u64;
            let up_active = !up_done_for_ping.load(Ordering::Acquire);
            let dl_active = !dl_done_for_ping.load(Ordering::Acquire);
            if up_active || dl_active {
                under_load_counter.fetch_add(1, Ordering::Relaxed);
            }
            if up_active && dl_active {
                under_both_counter.fetch_add(1, Ordering::Relaxed);
            }
            let t0 = Instant::now();
            let pong = client_for_ping
                .ping(&mut control, seq)
                .await
                .expect("loaded ping");
            let rtt = t0.elapsed();
            assert!(matches!(pong, ControlMessage::Pong { sent_at_ms, .. } if sent_at_ms == seq));
            samples.push(rtt);
            // Spread probes across the active bulk transfer window without counting sleep in RTT.
            tokio::time::sleep(Duration::from_millis(6)).await;
        }
        (samples, control)
    });

    let shell_for_term = opened_shell.clone();
    let up_done_for_term = Arc::clone(&upload_done);
    let dl_done_for_term = Arc::clone(&download_done);
    let term_under_load_counter = Arc::clone(&term_probes_seen_under_load);
    let term_under_both_counter = Arc::clone(&term_probes_seen_under_both);
    let term_probe_task = tokio::spawn(async move {
        let mut samples = Vec::with_capacity(TERM_LOAD_COUNT);
        for idx in 0..TERM_LOAD_COUNT as u32 {
            let up_active = !up_done_for_term.load(Ordering::Acquire);
            let dl_active = !dl_done_for_term.load(Ordering::Acquire);
            if up_active || dl_active {
                term_under_load_counter.fetch_add(1, Ordering::Relaxed);
            }
            if up_active && dl_active {
                term_under_both_counter.fetch_add(1, Ordering::Relaxed);
            }
            let (cmd, marker) = build_terminal_eval_cmd(&shell_for_term, 7000 + idx * 10, 9);
            let t0 = Instant::now();
            terminal
                .send(BusFrame::Terminal(TerminalMessage::Input {
                    terminal_id,
                    data_b64: b64_encode(&cmd),
                }))
                .await
                .unwrap();
            let _ = wait_for_terminal_marker(
                &mut terminal,
                terminal_id,
                &marker,
                Duration::from_secs(10),
            )
            .await;
            samples.push(t0.elapsed());
            // Spread terminal echoes across active bidirectional transfer without counting sleep in RTT.
            tokio::time::sleep(Duration::from_millis(12)).await;
        }
        (samples, terminal)
    });

    let (loaded_ping_samples, _control) = ping_probe_task.await.expect("ping probe task join");
    let (loaded_term_samples, terminal) = term_probe_task.await.expect("term probe task join");
    let paced_after_probes = host_transfer.manager.paced_bytes();
    let bytes_paced_during_probes = paced_after_probes.saturating_sub(paced_before_probes);
    let probes_under_active_bulk = active_probes_seen_under_load.load(Ordering::Relaxed);
    let probes_under_both_directions = probes_seen_under_both_active.load(Ordering::Relaxed);
    let term_probes_under_active_bulk = term_probes_seen_under_load.load(Ordering::Relaxed);
    let term_probes_under_both_directions = term_probes_seen_under_both.load(Ordering::Relaxed);

    // Wait for both 6 MiB transfers to finish and verify end-to-end SHA-256 integrity.
    let uploaded = up_task
        .await
        .expect("upload task join")
        .expect("6 MiB upload must succeed");
    let downloaded = dl_task
        .await
        .expect("download task join")
        .expect("6 MiB download must succeed");
    let transfer_elapsed = transfer_started.elapsed();

    assert_eq!(uploaded.state, TransferState::Completed);
    assert_eq!(uploaded.sha256.as_deref(), Some(upload_expected_sha.as_str()));
    assert_eq!(downloaded.state, TransferState::Completed);
    assert_eq!(
        downloaded.sha256.as_deref(),
        Some(download_expected_sha.as_str())
    );

    let host_saved = host_root
        .path()
        .join("hol_uploads")
        .join("bulk_upload_6mb.bin");
    let ctrl_saved = ctrl_root
        .path()
        .join("hol_downloads")
        .join("bulk_download_6mb.bin");
    assert_eq!(
        compute_file_sha256(&host_saved).await.unwrap(),
        upload_expected_sha
    );
    assert_eq!(
        compute_file_sha256(&ctrl_saved).await.unwrap(),
        download_expected_sha
    );
    assert!(find_part_files(host_root.path()).is_empty());
    assert!(find_part_files(ctrl_root.path()).is_empty());

    // Close terminal cleanly.
    let _ = terminal
        .send(BusFrame::Terminal(TerminalMessage::Close { terminal_id }))
        .await;

    let load_ping_stats = LatencyStats::from_samples(&loaded_ping_samples);
    let load_term_stats = LatencyStats::from_samples(&loaded_term_samples);

    let delta_p50 = load_ping_stats.p50.saturating_sub(base_ping_stats.p50);
    let delta_p95 = load_ping_stats.p95.saturating_sub(base_ping_stats.p95);
    let delta_p99 = load_ping_stats.p99.saturating_sub(base_ping_stats.p99);
    let term_delta_p50 = load_term_stats.p50.saturating_sub(base_term_stats.p50);
    let term_delta_p95 = load_term_stats.p95.saturating_sub(base_term_stats.p95);
    let term_delta_p99 = load_term_stats.p99.saturating_sub(base_term_stats.p99);

    let total_raw_mib =
        ((upload_payload.len() + download_payload.len()) as f64) / (1024.0 * 1024.0);
    let throughput_mib_s = total_raw_mib / transfer_elapsed.as_secs_f64();

    println!(
        "\n=== [P3 HTTP/2 HoL Latency Benchmark over TLS 1.3 + ALPN h2 (:48191)] ==="
    );
    println!(
        "Bulk workload      : 6 MiB upload + 6 MiB download ({total_raw_mib:.2} MiB raw, 64 KiB chunks) in {:.2}s ({throughput_mib_s:.2} MiB/s)",
        transfer_elapsed.as_secs_f64()
    );
    println!(
        "Limiter activity   : host_throttled={}, ctrl_throttled={}, sched_throttled={}, paced_during_probes={:.2} MiB, ping_under_bulk={}/{} (both_dir={}/{}), term_under_bulk={}/{} (both_dir={}/{})",
        host_transfer.manager.throttled_events(),
        ctrl_manager.throttled_events(),
        server_handle.scheduler().transfer_throttled_count(),
        (bytes_paced_during_probes as f64) / (1024.0 * 1024.0),
        probes_under_active_bulk,
        PROBE_COUNT,
        probes_under_both_directions,
        PROBE_COUNT,
        term_probes_under_active_bulk,
        TERM_LOAD_COUNT,
        term_probes_under_both_directions,
        TERM_LOAD_COUNT,
    );
    println!(
        "Control Ping base  : n={} min={:.3}ms p50={:.3}ms p95={:.3}ms p99={:.3}ms max={:.3}ms mean={:.3}ms",
        base_ping_stats.count,
        ms(base_ping_stats.min),
        ms(base_ping_stats.p50),
        ms(base_ping_stats.p95),
        ms(base_ping_stats.p99),
        ms(base_ping_stats.max),
        ms(base_ping_stats.mean),
    );
    println!(
        "Control Ping load  : n={} min={:.3}ms p50={:.3}ms p95={:.3}ms p99={:.3}ms max={:.3}ms mean={:.3}ms",
        load_ping_stats.count,
        ms(load_ping_stats.min),
        ms(load_ping_stats.p50),
        ms(load_ping_stats.p95),
        ms(load_ping_stats.p99),
        ms(load_ping_stats.max),
        ms(load_ping_stats.mean),
    );
    println!(
        "Control Ping delta : delta_p50={:.3}ms delta_p95={:.3}ms delta_p99={:.3}ms (signed: p50={:+.3}ms p95={:+.3}ms p99={:+.3}ms)",
        ms(delta_p50),
        ms(delta_p95),
        ms(delta_p99),
        ms(load_ping_stats.p50) - ms(base_ping_stats.p50),
        ms(load_ping_stats.p95) - ms(base_ping_stats.p95),
        ms(load_ping_stats.p99) - ms(base_ping_stats.p99),
    );
    println!(
        "Terminal Echo base : n={} min={:.3}ms p50={:.3}ms p95={:.3}ms p99={:.3}ms max={:.3}ms mean={:.3}ms",
        base_term_stats.count,
        ms(base_term_stats.min),
        ms(base_term_stats.p50),
        ms(base_term_stats.p95),
        ms(base_term_stats.p99),
        ms(base_term_stats.max),
        ms(base_term_stats.mean),
    );
    println!(
        "Terminal Echo load : n={} min={:.3}ms p50={:.3}ms p95={:.3}ms p99={:.3}ms max={:.3}ms mean={:.3}ms",
        load_term_stats.count,
        ms(load_term_stats.min),
        ms(load_term_stats.p50),
        ms(load_term_stats.p95),
        ms(load_term_stats.p99),
        ms(load_term_stats.max),
        ms(load_term_stats.mean),
    );
    println!(
        "Terminal Echo delta: delta_p50={:.3}ms delta_p95={:.3}ms delta_p99={:.3}ms (signed: p50={:+.3}ms p95={:+.3}ms p99={:+.3}ms)",
        ms(term_delta_p50),
        ms(term_delta_p95),
        ms(term_delta_p99),
        ms(load_term_stats.p50) - ms(base_term_stats.p50),
        ms(load_term_stats.p95) - ms(base_term_stats.p95),
        ms(load_term_stats.p99) - ms(base_term_stats.p99),
    );
    println!("=========================================================================\n");

    // Verify bulk load genuinely overlapped both Control Ping and Terminal echo probe windows
    // and engaged TokenBucketLimiter.
    assert!(
        probes_under_active_bulk >= 35,
        "at least 35/50 Control Ping probes must execute while bulk transfers are actively running (actual={probes_under_active_bulk})"
    );
    assert!(
        term_probes_under_active_bulk >= 15,
        "at least 15/20 Terminal echo probes must execute while bulk transfers are actively running (actual={term_probes_under_active_bulk})"
    );
    assert!(
        bytes_paced_during_probes >= 1024 * 1024,
        "at least 1 MiB must be paced through TokenBucketLimiter during the probe window (actual={bytes_paced_during_probes} bytes)"
    );
    assert!(
        host_transfer.manager.throttled_events() > 0
            || ctrl_manager.throttled_events() > 0
            || server_handle.scheduler().transfer_throttled_count() > 0,
        "TokenBucketLimiter must actively pace bulk transfer traffic"
    );

    // Strict, independent HTTP/2 HoL SLA assertions for BOTH Control Ping AND Terminal Echo:
    // - Control Ping: delta_p95 <= 50ms, load p95 <= 50ms, load p99 <= 100ms, delta_p99 <= 100ms
    // - Terminal Echo (real ConPTY/PTY on same HTTP/2 connection):
    //   load p95 <= 150ms, delta_p95 <= 150ms, load p99 <= 300ms, delta_p99 <= 300ms
    assert!(
        delta_p95 <= Duration::from_millis(50) && load_ping_stats.p95 <= Duration::from_millis(50),
        "HTTP/2 HoL SLA FAILED: Control Ping p95 {:.3} ms (delta {:.3} ms) > 50 ms (base p95={:.3}ms)",
        ms(load_ping_stats.p95),
        ms(delta_p95),
        ms(base_ping_stats.p95)
    );
    assert!(
        load_ping_stats.p99 <= Duration::from_millis(100) && delta_p99 <= Duration::from_millis(100),
        "HTTP/2 HoL SLA FAILED: Control Ping p99 {:.3} ms (delta {:.3} ms) > 100 ms",
        ms(load_ping_stats.p99),
        ms(delta_p99)
    );
    assert!(
        load_term_stats.p95 <= Duration::from_millis(150)
            && term_delta_p95 <= Duration::from_millis(150),
        "HTTP/2 HoL SLA FAILED: Terminal interactive echo p95 {:.3} ms (delta {:.3} ms) > 150 ms (base p95={:.3}ms)",
        ms(load_term_stats.p95),
        ms(term_delta_p95),
        ms(base_term_stats.p95)
    );
    assert!(
        load_term_stats.p99 <= Duration::from_millis(300)
            && term_delta_p99 <= Duration::from_millis(300),
        "HTTP/2 HoL SLA FAILED: Terminal interactive echo p99 {:.3} ms (delta {:.3} ms) > 300 ms (base p99={:.3}ms)",
        ms(load_term_stats.p99),
        ms(term_delta_p99),
        ms(base_term_stats.p99)
    );

    server_handle.shutdown();
}

// ============================================================================
// 2. Four Entry Points Unified TransferManager Regression
//    (FileManager, WindowDrop, HostSendFloat, ClipboardFile)
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p3_four_entry_points_unified_transfer_manager_sha256_and_atomic_commit() {
    let _hol_bench_guard = HOL_BENCH_ISOLATION.read().await;
    let host_root = TempTestDir::new("four-entries-host");
    let ctrl_root = TempTestDir::new("four-entries-ctrl");

    // Prepare distinct multi-chunk payloads (> 64 KiB each) for all 4 entry points + 1 download.
    let fm_payload = make_deterministic_payload(196 * 1024 + 11, 11);
    let wd_payload = make_deterministic_payload(164 * 1024 + 29, 22);
    let hsf_payload = make_deterministic_payload(150 * 1024 + 47, 33);
    let clip_payload = make_deterministic_payload(180 * 1024 + 63, 44);
    let host_dl_payload = make_deterministic_payload(140 * 1024 + 17, 55);

    let fm_sha = sha256_hex(&fm_payload);
    let wd_sha = sha256_hex(&wd_payload);
    let hsf_sha = sha256_hex(&hsf_payload);
    let clip_sha = sha256_hex(&clip_payload);
    let host_dl_sha = sha256_hex(&host_dl_payload);

    let fm_src = ctrl_root.path().join("fm_report.bin");
    let wd_src = ctrl_root.path().join("dropped_asset.bin");
    let hsf_src = ctrl_root.path().join("float_drop.bin");
    let clip_src = ctrl_root.path().join("clip_pasted.bin");
    std::fs::write(&fm_src, &fm_payload).unwrap();
    std::fs::write(&wd_src, &wd_payload).unwrap();
    std::fs::write(&hsf_src, &hsf_payload).unwrap();
    std::fs::write(&clip_src, &clip_payload).unwrap();

    // Seed pre-existing file for WindowDrop conflict Rename check and a host file for FileManager download.
    std::fs::create_dir_all(host_root.path().join("drop_zone")).unwrap();
    std::fs::write(
        host_root.path().join("drop_zone").join("dropped_asset.bin"),
        b"EXISTING_DROP_ORIGINAL",
    )
    .unwrap();
    std::fs::create_dir_all(host_root.path().join("export")).unwrap();
    std::fs::write(
        host_root.path().join("export").join("from_host.bin"),
        &host_dl_payload,
    )
    .unwrap();

    let host_id =
        generate_self_signed_identity("host-4entry", &["localhost", "127.0.0.1"]).unwrap();
    let client_id =
        generate_self_signed_identity("ctrl-4entry", &["localhost", "127.0.0.1"]).unwrap();

    // Single unified TransferManager shared by FileTransferModule and ClipboardModule (`TransferSink`).
    let host_transfer = Arc::new(FileTransferModule::with_root(host_root.path()));
    let (host_clipboard, _mem_cb) = ClipboardModule::with_memory_backend("host-4entry");
    let host_clipboard = Arc::new(host_clipboard);

    let mut registry = BusinessRegistry::new();
    registry.register(Arc::clone(&host_transfer) as Arc<dyn BusinessModule>);
    registry.register(Arc::clone(&host_clipboard) as Arc<dyn BusinessModule>);

    let perm = full_p3_permissions();
    let server_handle = BusServer::new(
        BusServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            tls: BusTlsServerConfig {
                identity: host_id.clone(),
                require_client_auth: true,
            },
        },
        Arc::new(registry),
    )
    .with_authority(Arc::new(StaticAuthority::new(perm)))
    .with_host_capabilities(full_p3_capabilities())
    .with_transfer_sink(Arc::clone(&host_transfer.manager) as Arc<dyn TransferSink>)
    .start()
    .await
    .expect("start bus server");

    let client = BusClient::connect_pinned(
        &prepared_loopback_route(server_handle.local_addr()),
        &client_id,
        &host_id.spki_sha256,
    )
    .await
    .expect("connect pinned bus client");

    let mut control = client.open_stream(BusStreamKind::Control).await.unwrap();
    client
        .authorize_session(&mut control, Uuid::new_v4(), None, perm)
        .await
        .unwrap();

    let mut events_stream = client.open_stream(BusStreamKind::Events).await.unwrap();
    let mut transfer_stream = client.open_stream(BusStreamKind::Transfer).await.unwrap();
    let mut clipboard_stream = client.open_stream(BusStreamKind::Clipboard).await.unwrap();

    let ctrl_manager = TransferManager::with_root(ctrl_root.path());
    let (_cancel_tx, mut cancel_rx) = watch::channel(false);

    // --- Entry 1: FileManager (Upload + ListDir + Download) ---
    let fm_up_id = Uuid::new_v4();
    let fm_item = ctrl_manager
        .upload_file(
            &mut transfer_stream,
            TransferRequest {
                transfer_id: fm_up_id,
                direction: TransferDirection::Upload,
                source_kind: TransferSourceKind::FileManager,
                local_path: fm_src.to_string_lossy().into_owned(),
                remote_dir: "fm_inbox".to_string(),
                conflict_policy: ConflictPolicy::Overwrite,
            },
            &mut cancel_rx,
        )
        .await
        .expect("FileManager upload");
    assert_eq!(fm_item.state, TransferState::Completed);
    assert_eq!(fm_item.sha256.as_deref(), Some(fm_sha.as_str()));

    let listing = ctrl_manager
        .list_remote_dir(&mut transfer_stream, "fm_inbox")
        .await
        .expect("ListDir fm_inbox");
    assert_eq!(listing.len(), 1);
    assert_eq!(listing[0].name, "fm_report.bin");
    assert_eq!(listing[0].size_bytes, fm_payload.len() as u64);

    let fm_dl_id = Uuid::new_v4();
    let fm_dl = ctrl_manager
        .download_file(
            &mut transfer_stream,
            TransferRequest {
                transfer_id: fm_dl_id,
                direction: TransferDirection::Download,
                source_kind: TransferSourceKind::FileManager,
                local_path: "downloads/from_host.bin".to_string(),
                remote_dir: "export".to_string(),
                conflict_policy: ConflictPolicy::Overwrite,
            },
            "from_host.bin",
            &mut cancel_rx,
        )
        .await
        .expect("FileManager download");
    assert_eq!(fm_dl.state, TransferState::Completed);
    assert_eq!(fm_dl.sha256.as_deref(), Some(host_dl_sha.as_str()));
    assert_eq!(
        compute_file_sha256(&ctrl_root.path().join("downloads").join("from_host.bin"))
            .await
            .unwrap(),
        host_dl_sha
    );

    // --- Entry 2: WindowDrop (conflict Rename preserves original + atomic commit) ---
    let wd_id = Uuid::new_v4();
    let wd_item = ctrl_manager
        .upload_file(
            &mut transfer_stream,
            TransferRequest {
                transfer_id: wd_id,
                direction: TransferDirection::Upload,
                source_kind: TransferSourceKind::WindowDrop,
                local_path: wd_src.to_string_lossy().into_owned(),
                remote_dir: "drop_zone".to_string(),
                conflict_policy: ConflictPolicy::Rename,
            },
            &mut cancel_rx,
        )
        .await
        .expect("WindowDrop upload");
    assert_eq!(wd_item.state, TransferState::Completed);
    assert_eq!(wd_item.remote_path, "drop_zone/dropped_asset (1).bin");
    assert_eq!(wd_item.sha256.as_deref(), Some(wd_sha.as_str()));
    assert_eq!(
        std::fs::read(host_root.path().join("drop_zone").join("dropped_asset.bin")).unwrap(),
        b"EXISTING_DROP_ORIGINAL"
    );

    // --- Entry 3: HostSendFloat (emits TransferOffered event on Events stream + SHA-256 commit) ---
    let hsf_id = Uuid::new_v4();
    let hsf_item = ctrl_manager
        .upload_file(
            &mut transfer_stream,
            TransferRequest {
                transfer_id: hsf_id,
                direction: TransferDirection::Upload,
                source_kind: TransferSourceKind::HostSendFloat,
                local_path: hsf_src.to_string_lossy().into_owned(),
                remote_dir: "float_recv".to_string(),
                conflict_policy: ConflictPolicy::Overwrite,
            },
            &mut cancel_rx,
        )
        .await
        .expect("HostSendFloat upload");
    assert_eq!(hsf_item.state, TransferState::Completed);
    assert_eq!(hsf_item.sha256.as_deref(), Some(hsf_sha.as_str()));

    let mut saw_transfer_offered = false;
    let ev_deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < ev_deadline {
        let rem = ev_deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(rem, events_stream.recv()).await {
            Ok(Some(BusFrame::Events(BusEventMessage::TransferOffered {
                transfer_id,
                file_name,
                size_bytes,
                from_host,
            }))) if transfer_id == hsf_id => {
                assert_eq!(file_name, "float_drop.bin");
                assert_eq!(size_bytes, hsf_payload.len() as u64);
                assert!(from_host);
                saw_transfer_offered = true;
                break;
            }
            Ok(Some(_)) => continue,
            _ => break,
        }
    }
    assert!(
        saw_transfer_offered,
        "HostSendFloat must broadcast TransferOffered onto the Events stream"
    );

    // --- Entry 4: ClipboardFile (Clipboard FileOffer -> FileRequest -> TransferSink -> Transfer) ---
    let clip_id = Uuid::new_v4();
    clipboard_stream
        .send(BusFrame::Clipboard(ClipboardMessage::FileOffer {
            origin_device_id: "ctrl-4entry".to_string(),
            seq: 1,
            files: vec![ClipboardFileDescriptor {
                id: "clip-desc-1".to_string(),
                name: "clip_pasted.bin".to_string(),
                size_bytes: clip_payload.len() as u64,
                is_dir: false,
                sha256: Some(clip_sha.clone()),
            }],
        }))
        .await
        .unwrap();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(2), clipboard_stream.recv())
            .await
            .unwrap(),
        Some(BusFrame::Clipboard(ClipboardMessage::Ack {
            seq: 1,
            accepted: true,
            reason: None,
        }))
    ));

    clipboard_stream
        .send(BusFrame::Clipboard(ClipboardMessage::FileRequest {
            transfer_id: clip_id,
            descriptor_ids: vec!["clip-desc-1".to_string()],
        }))
        .await
        .unwrap();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(2), clipboard_stream.recv())
            .await
            .unwrap(),
        Some(BusFrame::Clipboard(ClipboardMessage::Ack {
            accepted: true,
            reason: None,
            ..
        }))
    ));

    // Confirm ClipboardModule handed off directly into the SAME host TransferManager!
    let pre_queued = host_transfer
        .manager
        .get_item(clip_id)
        .expect("ClipboardModule must enqueue into unified TransferManager");
    assert_eq!(pre_queued.source_kind, TransferSourceKind::ClipboardFile);
    assert_eq!(pre_queued.state, TransferState::Pending);
    assert_eq!(pre_queued.remote_path, "clipboard/clip_pasted.bin");

    // Bind expected SHA-256 on host TransferManager so atomic rename verifies exact digest.
    host_transfer
        .manager
        .set_expected_sha256(clip_id, &clip_sha)
        .expect("bind expected sha256");

    let clip_item = ctrl_manager
        .upload_file(
            &mut transfer_stream,
            TransferRequest {
                transfer_id: clip_id,
                direction: TransferDirection::Upload,
                source_kind: TransferSourceKind::ClipboardFile,
                local_path: clip_src.to_string_lossy().into_owned(),
                remote_dir: "clipboard".to_string(),
                conflict_policy: ConflictPolicy::Overwrite,
            },
            &mut cancel_rx,
        )
        .await
        .expect("ClipboardFile upload");
    assert_eq!(clip_item.state, TransferState::Completed);
    assert_eq!(clip_item.sha256.as_deref(), Some(clip_sha.as_str()));

    // --- Unified Host TransferManager Verification across ALL 4 entry points ---
    for (source, expected_id, expected_rel, expected_sha, expected_bytes) in [
        (
            TransferSourceKind::FileManager,
            fm_up_id,
            "fm_inbox/fm_report.bin",
            fm_sha.as_str(),
            fm_payload.as_slice(),
        ),
        (
            TransferSourceKind::WindowDrop,
            wd_id,
            "drop_zone/dropped_asset (1).bin",
            wd_sha.as_str(),
            wd_payload.as_slice(),
        ),
        (
            TransferSourceKind::HostSendFloat,
            hsf_id,
            "float_recv/float_drop.bin",
            hsf_sha.as_str(),
            hsf_payload.as_slice(),
        ),
        (
            TransferSourceKind::ClipboardFile,
            clip_id,
            "clipboard/clip_pasted.bin",
            clip_sha.as_str(),
            clip_payload.as_slice(),
        ),
    ] {
        let by_source = host_transfer.manager.list_items_by_source(source);
        assert!(
            by_source
                .iter()
                .any(|item| item.transfer_id == expected_id
                    && item.state == TransferState::Completed
                    && item.sha256.as_deref() == Some(expected_sha)),
            "unified TransferManager missing completed item for {source:?}"
        );
        let on_disk = host_root.path().join(expected_rel);
        assert_eq!(std::fs::read(&on_disk).unwrap(), expected_bytes);
        assert_eq!(compute_file_sha256(&on_disk).await.unwrap(), expected_sha);
    }

    // Total 5 tasks in unified host manager (4 uploads across 4 entry points + 1 FileManager download).
    assert_eq!(host_transfer.manager.list_items().len(), 5);
    assert_eq!(host_transfer.manager.active_transfer_count(), 0);
    assert!(
        find_part_files(host_root.path()).is_empty(),
        "host must have zero residual .part files"
    );
    assert!(
        find_part_files(ctrl_root.path()).is_empty(),
        "controller must have zero residual .part files"
    );

    server_handle.shutdown();
}

// ============================================================================
// 3A. Cancel, Abrupt Disconnect / Stream Cut, Revocation & Integrity Failure
//     Must Leave Zero `.part` Residue
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p3_cancel_disconnect_and_revocation_leave_zero_part_residue() {
    let _hol_bench_guard = HOL_BENCH_ISOLATION.read().await;
    let host_root = TempTestDir::new("cleanup-host");
    let ctrl_root = TempTestDir::new("cleanup-ctrl");

    let dl_payload = make_deterministic_payload(512 * 1024, 83);
    std::fs::write(host_root.path().join("slow_source.bin"), &dl_payload).unwrap();
    let protected_existing = host_root.path().join("protected.bin");
    std::fs::write(&protected_existing, b"ORIGINAL_PROTECTED_BYTES").unwrap();

    let host_id =
        generate_self_signed_identity("host-clean", &["localhost", "127.0.0.1"]).unwrap();
    let client_a =
        generate_self_signed_identity("ctrl-clean-a", &["localhost", "127.0.0.1"]).unwrap();
    let client_b =
        generate_self_signed_identity("ctrl-clean-b", &["localhost", "127.0.0.1"]).unwrap();
    let client_c =
        generate_self_signed_identity("ctrl-clean-c", &["localhost", "127.0.0.1"]).unwrap();

    // Moderate rate limit so mid-flight cancel/disconnect/revoke reliably catches active transfers.
    let host_cfg = TransferConfig::with_root(host_root.path())
        .with_rate_limit(96 * 1024, 16 * 1024)
        .with_chunk_size(16 * 1024)
        .with_max_concurrent_transfers(4);
    let host_transfer = Arc::new(FileTransferModule::with_config(host_cfg));

    let mut registry = BusinessRegistry::new();
    registry.register(Arc::clone(&host_transfer) as Arc<dyn BusinessModule>);

    let perm = full_p3_permissions();
    let server_handle = BusServer::new(
        BusServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            tls: BusTlsServerConfig {
                identity: host_id.clone(),
                require_client_auth: true,
            },
        },
        Arc::new(registry),
    )
    .with_authority(Arc::new(StaticAuthority::new(perm)))
    .start()
    .await
    .expect("start bus server");
    let addr = server_handle.local_addr();

    // --- Case 1: Mid-transfer Cancel (Upload + Controller Download) + SHA-256 mismatch ---
    {
        let client = BusClient::connect_pinned(
            &prepared_loopback_route(addr),
            &client_a,
            &host_id.spki_sha256,
        )
        .await
        .unwrap();
        let mut control = client.open_stream(BusStreamKind::Control).await.unwrap();
        client
            .authorize_session(&mut control, Uuid::new_v4(), None, perm)
            .await
            .unwrap();
        let mut transfer = client.open_stream(BusStreamKind::Transfer).await.unwrap();

        // 1a. Active upload cancelled mid-flight -> `.part` deleted immediately.
        let cancel_up_id = Uuid::new_v4();
        transfer
            .send(BusFrame::Transfer(TransferMessage::Start {
                transfer_id: cancel_up_id,
                direction: TransferDirection::Upload,
                source_kind: TransferSourceKind::WindowDrop,
                file_name: "cancelled_up.bin".to_string(),
                remote_dir: String::new(),
                total_bytes: 128 * 1024,
                resume_offset: 0,
                conflict_policy: ConflictPolicy::Overwrite,
            }))
            .await
            .unwrap();
        assert!(matches!(
            recv_transfer_msg(&mut transfer).await,
            TransferMessage::Accept { accepted: true, .. }
        ));
        transfer
            .send(BusFrame::Transfer(TransferMessage::Chunk {
                transfer_id: cancel_up_id,
                offset: 0,
                data_b64: base64::engine::general_purpose::STANDARD.encode(&dl_payload[..16 * 1024]),
                eof: false,
            }))
            .await
            .unwrap();
        assert!(matches!(
            recv_transfer_msg(&mut transfer).await,
            TransferMessage::Progress {
                state: TransferState::Active,
                ..
            }
        ));
        let cancel_part =
            staging_part_path_for(&host_root.path().join("cancelled_up.bin"), cancel_up_id);
        assert!(cancel_part.exists(), ".part should exist mid-upload");

        transfer
            .send(BusFrame::Transfer(TransferMessage::Cancel {
                transfer_id: cancel_up_id,
                reason: Some("user cancelled mid-upload".to_string()),
            }))
            .await
            .unwrap();
        assert!(matches!(
            recv_transfer_msg(&mut transfer).await,
            TransferMessage::Progress {
                transfer_id,
                state: TransferState::Cancelled,
                ..
            } if transfer_id == cancel_up_id
        ));
        assert!(!cancel_part.exists(), "cancelled upload .part must be gone");
        assert!(!host_root.path().join("cancelled_up.bin").exists());
        assert!(find_part_files(host_root.path()).is_empty());

        // 1b. SHA-256 mismatch over TLS 1.3 + HTTP/2 -> `.part` deleted, existing file preserved.
        let bad_sha_id = Uuid::new_v4();
        host_transfer
            .manager
            .enqueue(TransferRequest {
                transfer_id: bad_sha_id,
                direction: TransferDirection::Upload,
                source_kind: TransferSourceKind::ClipboardFile,
                local_path: "protected.bin".to_string(),
                remote_dir: String::new(),
                conflict_policy: ConflictPolicy::Overwrite,
            })
            .await
            .unwrap();
        host_transfer
            .manager
            .set_expected_sha256(bad_sha_id, "f".repeat(64))
            .unwrap();
        let bad_body = b"CORRUPTED_UPLOAD_DATA";
        transfer
            .send(BusFrame::Transfer(TransferMessage::Start {
                transfer_id: bad_sha_id,
                direction: TransferDirection::Upload,
                source_kind: TransferSourceKind::ClipboardFile,
                file_name: "protected.bin".to_string(),
                remote_dir: String::new(),
                total_bytes: bad_body.len() as u64,
                resume_offset: 0,
                conflict_policy: ConflictPolicy::Overwrite,
            }))
            .await
            .unwrap();
        assert!(matches!(
            recv_transfer_msg(&mut transfer).await,
            TransferMessage::Accept { accepted: true, .. }
        ));
        transfer
            .send(BusFrame::Transfer(TransferMessage::Chunk {
                transfer_id: bad_sha_id,
                offset: 0,
                data_b64: base64::engine::general_purpose::STANDARD.encode(bad_body),
                eof: true,
            }))
            .await
            .unwrap();
        let _ = recv_transfer_msg(&mut transfer).await; // Progress
        assert!(matches!(
            recv_transfer_msg(&mut transfer).await,
            TransferMessage::Error { transfer_id, ref message }
                if transfer_id == bad_sha_id && message.contains("SHA-256")
        ));
        assert_eq!(
            std::fs::read(&protected_existing).unwrap(),
            b"ORIGINAL_PROTECTED_BYTES"
        );
        assert!(find_part_files(host_root.path()).is_empty());

        // 1b-2. Premature/truncated EOF upload -> host `.part` removed, zero residue.
        let trunc_id = Uuid::new_v4();
        transfer
            .send(BusFrame::Transfer(TransferMessage::Start {
                transfer_id: trunc_id,
                direction: TransferDirection::Upload,
                source_kind: TransferSourceKind::FileManager,
                file_name: "truncated_up.bin".to_string(),
                remote_dir: String::new(),
                total_bytes: 64 * 1024,
                resume_offset: 0,
                conflict_policy: ConflictPolicy::Overwrite,
            }))
            .await
            .unwrap();
        assert!(matches!(
            recv_transfer_msg(&mut transfer).await,
            TransferMessage::Accept { accepted: true, .. }
        ));
        transfer
            .send(BusFrame::Transfer(TransferMessage::Chunk {
                transfer_id: trunc_id,
                offset: 0,
                data_b64: base64::engine::general_purpose::STANDARD.encode(b"too-short-payload"),
                eof: true,
            }))
            .await
            .unwrap();
        let _ = recv_transfer_msg(&mut transfer).await; // Progress
        assert!(matches!(
            recv_transfer_msg(&mut transfer).await,
            TransferMessage::Error { transfer_id, .. } if transfer_id == trunc_id
        ));
        assert!(!host_root.path().join("truncated_up.bin").exists());
        assert!(find_part_files(host_root.path()).is_empty());

        // 1c. Controller-side download cancelled mid-flight -> local `.part` deleted cleanly.
        let ctrl_manager = Arc::new(TransferManager::with_root(ctrl_root.path()));
        let (dl_cancel_tx, mut dl_cancel_rx) = watch::channel(false);
        let dl_id = Uuid::new_v4();
        let mut dl_stream = client.open_stream(BusStreamKind::Transfer).await.unwrap();
        let dl_mgr = Arc::clone(&ctrl_manager);
        let dl_handle = tokio::spawn(async move {
            dl_mgr
                .download_file(
                    &mut dl_stream,
                    TransferRequest {
                        transfer_id: dl_id,
                        direction: TransferDirection::Download,
                        source_kind: TransferSourceKind::FileManager,
                        local_path: "aborted_dl.bin".to_string(),
                        remote_dir: String::new(),
                        conflict_policy: ConflictPolicy::Overwrite,
                    },
                    "slow_source.bin",
                    &mut dl_cancel_rx,
                )
                .await
        });

        let local_dl_part =
            staging_part_path_for(&ctrl_root.path().join("aborted_dl.bin"), dl_id);
        let wait_part = Instant::now();
        while !local_dl_part.exists() {
            assert!(
                wait_part.elapsed() < Duration::from_secs(3),
                "controller download .part did not appear"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let _ = dl_cancel_tx.send(true);
        let dl_res = dl_handle.await.unwrap();
        assert!(matches!(dl_res, Err(FoundationError::Revoked(_))));
        assert!(
            !local_dl_part.exists() && find_part_files(ctrl_root.path()).is_empty(),
            "controller local .part must be removed on download cancel"
        );
    }

    // --- Case 2: Simulated Session Disconnect (Control::Disconnect) mid-upload -> zero .part ---
    {
        let client = BusClient::connect_pinned(
            &prepared_loopback_route(addr),
            &client_b,
            &host_id.spki_sha256,
        )
        .await
        .unwrap();
        let mut control = client.open_stream(BusStreamKind::Control).await.unwrap();
        client
            .authorize_session(&mut control, Uuid::new_v4(), None, perm)
            .await
            .unwrap();
        let mut transfer = client.open_stream(BusStreamKind::Transfer).await.unwrap();

        let disc_up_id = Uuid::new_v4();
        transfer
            .send(BusFrame::Transfer(TransferMessage::Start {
                transfer_id: disc_up_id,
                direction: TransferDirection::Upload,
                source_kind: TransferSourceKind::HostSendFloat,
                file_name: "disconnected_up.bin".to_string(),
                remote_dir: String::new(),
                total_bytes: 256 * 1024,
                resume_offset: 0,
                conflict_policy: ConflictPolicy::Overwrite,
            }))
            .await
            .unwrap();
        assert!(matches!(
            recv_transfer_msg(&mut transfer).await,
            TransferMessage::Accept { accepted: true, .. }
        ));
        transfer
            .send(BusFrame::Transfer(TransferMessage::Chunk {
                transfer_id: disc_up_id,
                offset: 0,
                data_b64: base64::engine::general_purpose::STANDARD.encode(&dl_payload[..16 * 1024]),
                eof: false,
            }))
            .await
            .unwrap();
        assert!(matches!(
            recv_transfer_msg(&mut transfer).await,
            TransferMessage::Progress {
                state: TransferState::Active,
                ..
            }
        ));
        let disc_part =
            staging_part_path_for(&host_root.path().join("disconnected_up.bin"), disc_up_id);
        assert!(disc_part.exists(), ".part should exist before disconnect");

        // Trigger session disconnect while upload is still mid-flight.
        client
            .disconnect(&mut control, Some("simulated link cut".to_string()))
            .await
            .unwrap();

        let closed = tokio::time::timeout(Duration::from_secs(2), transfer.recv())
            .await
            .expect("transfer stream must close on session disconnect");
        assert!(closed.is_none());

        for _ in 0..40 {
            if !disc_part.exists() && host_transfer.manager.active_transfer_count() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            !disc_part.exists() && find_part_files(host_root.path()).is_empty(),
            "host .part must be cleaned up after session disconnect"
        );
        assert_eq!(host_transfer.manager.active_transfer_count(), 0);
    }

    // --- Case 3: Mid-flight SPKI Revocation (active upload + active download) -> zero .part ---
    {
        let client = BusClient::connect_pinned(
            &prepared_loopback_route(addr),
            &client_c,
            &host_id.spki_sha256,
        )
        .await
        .unwrap();
        let mut control = client.open_stream(BusStreamKind::Control).await.unwrap();
        client
            .authorize_session(&mut control, Uuid::new_v4(), None, perm)
            .await
            .unwrap();
        let mut transfer = client.open_stream(BusStreamKind::Transfer).await.unwrap();

        // Active upload holding `.part` on host.
        let rev_up_id = Uuid::new_v4();
        transfer
            .send(BusFrame::Transfer(TransferMessage::Start {
                transfer_id: rev_up_id,
                direction: TransferDirection::Upload,
                source_kind: TransferSourceKind::FileManager,
                file_name: "revoked_up.bin".to_string(),
                remote_dir: String::new(),
                total_bytes: 256 * 1024,
                resume_offset: 0,
                conflict_policy: ConflictPolicy::Overwrite,
            }))
            .await
            .unwrap();
        assert!(matches!(
            recv_transfer_msg(&mut transfer).await,
            TransferMessage::Accept { accepted: true, .. }
        ));
        transfer
            .send(BusFrame::Transfer(TransferMessage::Chunk {
                transfer_id: rev_up_id,
                offset: 0,
                data_b64: base64::engine::general_purpose::STANDARD.encode(&dl_payload[..16 * 1024]),
                eof: false,
            }))
            .await
            .unwrap();
        assert!(matches!(
            recv_transfer_msg(&mut transfer).await,
            TransferMessage::Progress {
                state: TransferState::Active,
                ..
            }
        ));
        let rev_part =
            staging_part_path_for(&host_root.path().join("revoked_up.bin"), rev_up_id);
        assert!(rev_part.exists());

        // Simultaneously start controller-side download into local `.part`.
        let ctrl_manager = Arc::new(TransferManager::with_root(ctrl_root.path()));
        let (_c_tx, mut c_rx) = watch::channel(false);
        let rev_dl_id = Uuid::new_v4();
        let mut dl_stream = client.open_stream(BusStreamKind::Transfer).await.unwrap();
        let dl_mgr = Arc::clone(&ctrl_manager);
        let dl_task = tokio::spawn(async move {
            dl_mgr
                .download_file(
                    &mut dl_stream,
                    TransferRequest {
                        transfer_id: rev_dl_id,
                        direction: TransferDirection::Download,
                        source_kind: TransferSourceKind::FileManager,
                        local_path: "revoked_dl.bin".to_string(),
                        remote_dir: String::new(),
                        conflict_policy: ConflictPolicy::Overwrite,
                    },
                    "slow_source.bin",
                    &mut c_rx,
                )
                .await
        });

        let local_rev_part =
            staging_part_path_for(&ctrl_root.path().join("revoked_dl.bin"), rev_dl_id);
        let wait_dl = Instant::now();
        while !local_rev_part.exists() {
            assert!(
                wait_dl.elapsed() < Duration::from_secs(3),
                "controller download .part did not appear prior to revocation"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // Revoke controller C's SPKI at BusServer level -> kills BOTH upload and download immediately!
        let revoked_sessions = server_handle
            .revoke_spki(&client_c.spki_sha256, "P3 revocation cleanup test")
            .await
            .expect("revoke_spki");
        assert_eq!(revoked_sessions, 1);

        // Both streams terminate immediately and clean up `.part` on BOTH host and controller.
        let up_after_rev = tokio::time::timeout(Duration::from_secs(2), transfer.recv())
            .await
            .expect("upload stream must close after revocation");
        assert!(up_after_rev.is_none());

        let dl_after_rev = tokio::time::timeout(Duration::from_secs(2), dl_task)
            .await
            .expect("download task must exit promptly after revocation")
            .expect("download task join");
        assert!(
            dl_after_rev.is_err(),
            "revoked mid-flight download must fail cleanly"
        );

        for _ in 0..40 {
            if !rev_part.exists() && host_transfer.manager.active_transfer_count() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            !rev_part.exists() && find_part_files(host_root.path()).is_empty(),
            "host .part must be removed after SPKI revocation"
        );
        assert!(
            !local_rev_part.exists() && find_part_files(ctrl_root.path()).is_empty(),
            "controller .part must be removed after server-side revocation cut"
        );
        assert_eq!(host_transfer.manager.active_transfer_count(), 0);

        // Subsequent Transfer stream open by revoked SPKI MUST fail with Revoked.
        let reopen = client.open_stream(BusStreamKind::Transfer).await;
        assert!(matches!(reopen, Err(FoundationError::Revoked(_))));
    }

    // --- Case 4: Abrupt mid-download server shutdown (simulated TCP cut) -> controller cleans .part ---
    {
        let cut_client_id =
            generate_self_signed_identity("ctrl-cut", &["localhost", "127.0.0.1"]).unwrap();
        let cut_client = BusClient::connect_pinned(
            &prepared_loopback_route(addr),
            &cut_client_id,
            &host_id.spki_sha256,
        )
        .await
        .unwrap();
        let mut cut_ctrl = cut_client.open_stream(BusStreamKind::Control).await.unwrap();
        cut_client
            .authorize_session(&mut cut_ctrl, Uuid::new_v4(), None, perm)
            .await
            .unwrap();

        let ctrl_manager = Arc::new(TransferManager::with_root(ctrl_root.path()));
        let (_c_tx, mut c_rx) = watch::channel(false);
        let mut cut_dl_stream = cut_client.open_stream(BusStreamKind::Transfer).await.unwrap();
        let cut_dl_id = Uuid::new_v4();
        let cut_dl_mgr = Arc::clone(&ctrl_manager);
        let cut_dl_task = tokio::spawn(async move {
            cut_dl_mgr
                .download_file(
                    &mut cut_dl_stream,
                    TransferRequest {
                        transfer_id: cut_dl_id,
                        direction: TransferDirection::Download,
                        source_kind: TransferSourceKind::FileManager,
                        local_path: "server_cut_dl.bin".to_string(),
                        remote_dir: String::new(),
                        conflict_policy: ConflictPolicy::Overwrite,
                    },
                    "slow_source.bin",
                    &mut c_rx,
                )
                .await
        });

        let cut_local_part =
            staging_part_path_for(&ctrl_root.path().join("server_cut_dl.bin"), cut_dl_id);
        let wait_cut = Instant::now();
        while !cut_local_part.exists() {
            assert!(
                wait_cut.elapsed() < Duration::from_secs(3),
                "controller download .part did not appear before simulated server cut"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // Abruptly shut down the host BusServer mid-download!
        server_handle.shutdown();

        let cut_res = tokio::time::timeout(Duration::from_secs(3), cut_dl_task)
            .await
            .expect("download task must exit promptly on server shutdown")
            .expect("download task join");
        assert!(
            matches!(cut_res, Err(FoundationError::Transport(_))),
            "expected Transport error on mid-download server cut, got {cut_res:?}"
        );
        assert!(
            !cut_local_part.exists() && find_part_files(ctrl_root.path()).is_empty(),
            "controller .part must be deleted after abrupt server cut"
        );
    }

    assert!(find_part_files(host_root.path()).is_empty());
    assert!(find_part_files(ctrl_root.path()).is_empty());
}

// ============================================================================
// 3B. Cross-Stream & Full Server-Restart Resume with 100% SHA-256 Fidelity
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p3_cross_stream_and_server_restart_resume_preserves_exact_sha256() {
    let _hol_bench_guard = HOL_BENCH_ISOLATION.read().await;
    let host_root = TempTestDir::new("restart-resume-host");
    let full_payload = make_deterministic_payload(512 * 1024 + 43, 91);
    let expected_sha = sha256_hex(&full_payload);
    let split1 = DEFAULT_CHUNK_SIZE_BYTES * 2; // 128 KiB
    let split2 = DEFAULT_CHUNK_SIZE_BYTES * 5; // 320 KiB

    let host_id =
        generate_self_signed_identity("host-resume", &["localhost", "127.0.0.1"]).unwrap();
    let client_id =
        generate_self_signed_identity("ctrl-resume", &["localhost", "127.0.0.1"]).unwrap();
    let perm = full_p3_permissions();
    let transfer_id = Uuid::new_v4();
    let session_id_1 = Uuid::new_v4();
    let session_id_2 = Uuid::new_v4();

    // --- Instance #1: Upload first 128 KiB, drop Transfer stream (simulated stream cut), then
    //     resume on stream #2 up to 320 KiB, pause, and shut down BusServer #1 completely! ---
    {
        let host_transfer1 = Arc::new(FileTransferModule::with_root(host_root.path()));
        let mut reg1 = BusinessRegistry::new();
        reg1.register(Arc::clone(&host_transfer1) as Arc<dyn BusinessModule>);

        let server1 = BusServer::new(
            BusServerConfig {
                bind_addr: "127.0.0.1:0".parse().unwrap(),
                tls: BusTlsServerConfig {
                    identity: host_id.clone(),
                    require_client_auth: true,
                },
            },
            Arc::new(reg1),
        )
        .with_authority(Arc::new(StaticAuthority::new(perm)))
        .start()
        .await
        .expect("start server1");

        let client1 = BusClient::connect_pinned(
            &prepared_loopback_route(server1.local_addr()),
            &client_id,
            &host_id.spki_sha256,
        )
        .await
        .unwrap();
        let mut control1 = client1.open_stream(BusStreamKind::Control).await.unwrap();
        client1
            .authorize_session(&mut control1, session_id_1, None, perm)
            .await
            .unwrap();

        // Stream #1: upload [0..split1] in 64 KiB chunks, then drop stream abruptly without EOF.
        let mut stream1 = client1.open_stream(BusStreamKind::Transfer).await.unwrap();
        stream1
            .send(BusFrame::Transfer(TransferMessage::Start {
                transfer_id,
                direction: TransferDirection::Upload,
                source_kind: TransferSourceKind::FileManager,
                file_name: "resumed_archive.bin".to_string(),
                remote_dir: "backups".to_string(),
                total_bytes: full_payload.len() as u64,
                resume_offset: 0,
                conflict_policy: ConflictPolicy::Overwrite,
            }))
            .await
            .unwrap();
        assert!(matches!(
            recv_transfer_msg(&mut stream1).await,
            TransferMessage::Accept {
                accepted: true,
                resume_offset: 0,
                ..
            }
        ));

        for chunk_start in (0..split1).step_by(DEFAULT_CHUNK_SIZE_BYTES) {
            let chunk_end = (chunk_start + DEFAULT_CHUNK_SIZE_BYTES).min(split1);
            stream1
                .send(BusFrame::Transfer(TransferMessage::Chunk {
                    transfer_id,
                    offset: chunk_start as u64,
                    data_b64: base64::engine::general_purpose::STANDARD
                        .encode(&full_payload[chunk_start..chunk_end]),
                    eof: false,
                }))
                .await
                .unwrap();
            assert!(matches!(
                recv_transfer_msg(&mut stream1).await,
                TransferMessage::Progress {
                    transferred_bytes,
                    state: TransferState::Active,
                    ..
                } if transferred_bytes == chunk_end as u64
            ));
        }

        // Simulate abrupt mid-transfer stream drop while H2 session stays alive.
        drop(stream1);
        for _ in 0..40 {
            if host_transfer1.manager.active_transfer_count() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert_eq!(host_transfer1.manager.active_transfer_count(), 0);
        let part_file = staging_part_path_for(
            &host_root
                .path()
                .join("backups")
                .join("resumed_archive.bin"),
            transfer_id,
        );
        assert_eq!(std::fs::metadata(&part_file).unwrap().len(), split1 as u64);

        // Stream #2 on same session: resume from split1 -> send up to split2 -> Pause.
        let mut stream2 = client1.open_stream(BusStreamKind::Transfer).await.unwrap();
        stream2
            .send(BusFrame::Transfer(TransferMessage::Start {
                transfer_id,
                direction: TransferDirection::Upload,
                source_kind: TransferSourceKind::FileManager,
                file_name: "resumed_archive.bin".to_string(),
                remote_dir: "backups".to_string(),
                total_bytes: full_payload.len() as u64,
                resume_offset: split1 as u64,
                conflict_policy: ConflictPolicy::Overwrite,
            }))
            .await
            .unwrap();
        assert!(matches!(
            recv_transfer_msg(&mut stream2).await,
            TransferMessage::Accept {
                accepted: true,
                resume_offset,
                ..
            } if resume_offset == split1 as u64
        ));

        for chunk_start in (split1..split2).step_by(DEFAULT_CHUNK_SIZE_BYTES) {
            let chunk_end = (chunk_start + DEFAULT_CHUNK_SIZE_BYTES).min(split2);
            stream2
                .send(BusFrame::Transfer(TransferMessage::Chunk {
                    transfer_id,
                    offset: chunk_start as u64,
                    data_b64: base64::engine::general_purpose::STANDARD
                        .encode(&full_payload[chunk_start..chunk_end]),
                    eof: false,
                }))
                .await
                .unwrap();
            assert!(matches!(
                recv_transfer_msg(&mut stream2).await,
                TransferMessage::Progress {
                    transferred_bytes,
                    state: TransferState::Active,
                    ..
                } if transferred_bytes == chunk_end as u64
            ));
        }

        stream2
            .send(BusFrame::Transfer(TransferMessage::Pause { transfer_id }))
            .await
            .unwrap();
        assert!(matches!(
            recv_transfer_msg(&mut stream2).await,
            TransferMessage::Progress {
                transferred_bytes,
                state: TransferState::Paused,
                ..
            } if transferred_bytes == split2 as u64
        ));

        // Cleanly close stream2 BEFORE shutting down server1 so `.part` stays persisted for restart!
        drop(stream2);
        for _ in 0..40 {
            if host_transfer1.manager.active_transfer_count() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        // Small grace period so server1 stream2 handler exits cleanly before server shutdown.
        tokio::time::sleep(Duration::from_millis(50)).await;
        server1.shutdown();
    }

    let final_path = host_root
        .path()
        .join("backups")
        .join("resumed_archive.bin");
    let part_path = staging_part_path_for(&final_path, transfer_id);
    assert!(!final_path.exists(), "final file must not exist before EOF");
    assert_eq!(
        std::fs::metadata(&part_path).unwrap().len(),
        split2 as u64,
        ".part must persist across server restart"
    );

    // --- Instance #2 (Full Host Restart: fresh BusServer + fresh FileTransferModule + fresh BusClient) ---
    let host_transfer2 = Arc::new(FileTransferModule::with_root(host_root.path()));
    let mut reg2 = BusinessRegistry::new();
    reg2.register(Arc::clone(&host_transfer2) as Arc<dyn BusinessModule>);

    let server2 = BusServer::new(
        BusServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            tls: BusTlsServerConfig {
                identity: host_id.clone(),
                require_client_auth: true,
            },
        },
        Arc::new(reg2),
    )
    .with_authority(Arc::new(StaticAuthority::new(perm)))
    .start()
    .await
    .expect("start server2 after restart");

    let client2 = BusClient::connect_pinned(
        &prepared_loopback_route(server2.local_addr()),
        &client_id,
        &host_id.spki_sha256,
    )
    .await
    .unwrap();
    let mut control2 = client2.open_stream(BusStreamKind::Control).await.unwrap();
    client2
        .authorize_session(&mut control2, session_id_2, None, perm)
        .await
        .unwrap();
    let mut stream3 = client2.open_stream(BusStreamKind::Transfer).await.unwrap();

    // 0. C10: Unauthorized different-session cross-restart resume MUST be REJECTED fail-closed
    //    (and MUST NOT leak the persisted `.lp.part` offset!).
    stream3
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::FileManager,
            file_name: "resumed_archive.bin".to_string(),
            remote_dir: "backups".to_string(),
            total_bytes: full_payload.len() as u64,
            resume_offset: split2 as u64,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
    assert!(
        matches!(
            recv_transfer_msg(&mut stream3).await,
            TransferMessage::Accept {
                transfer_id: tid,
                accepted: false,
                resume_offset: 0,
                ..
            } if tid == transfer_id
        ),
        "C10: different-session cross-restart resume without explicit authorize_restart_resume MUST be rejected fail-closed"
    );

    // Wrong original_session_id MUST be rejected by `authorize_restart_resume`.
    assert!(matches!(
        host_transfer2.manager.authorize_restart_resume(
            transfer_id,
            &client_id.spki_sha256,
            Uuid::new_v4(),
            session_id_2,
        ),
        Err(FoundationError::Unauthorized(_))
    ));

    // Register explicit one-time restart-resume grant binding `(transfer_id, client_spki, session_id_1 -> session_id_2)`.
    host_transfer2
        .manager
        .authorize_restart_resume(
            transfer_id,
            &client_id.spki_sha256,
            session_id_1,
            session_id_2,
        )
        .expect("explicit restart-resume authorization should succeed");

    // 1. Mismatched resume_offset MUST be rejected and report actual `.part` offset (`split2`),
    //    preserving the authorized one-time grant for the immediate offset retry!
    stream3
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::FileManager,
            file_name: "resumed_archive.bin".to_string(),
            remote_dir: "backups".to_string(),
            total_bytes: full_payload.len() as u64,
            resume_offset: 65536,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
    match recv_transfer_msg(&mut stream3).await {
        TransferMessage::Accept {
            accepted,
            resume_offset,
            ..
        } => {
            assert!(!accepted);
            assert_eq!(resume_offset, split2 as u64);
        }
        other => panic!("expected rejected Accept with actual offset, got {other:?}"),
    }

    // 2. Exact resume_offset succeeds on brand-new server instance and completes full SHA-256!
    stream3
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::FileManager,
            file_name: "resumed_archive.bin".to_string(),
            remote_dir: "backups".to_string(),
            total_bytes: full_payload.len() as u64,
            resume_offset: split2 as u64,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut stream3).await,
        TransferMessage::Accept {
            accepted: true,
            resume_offset,
            ..
        } if resume_offset == split2 as u64
    ));

    for chunk_start in (split2..full_payload.len()).step_by(DEFAULT_CHUNK_SIZE_BYTES) {
        let chunk_end = (chunk_start + DEFAULT_CHUNK_SIZE_BYTES).min(full_payload.len());
        let eof = chunk_end == full_payload.len();
        if eof {
            stream3
                .send(BusFrame::Transfer(TransferMessage::VerifyUpload {
                    transfer_id,
                    expected_sha256: expected_sha.clone(),
                }))
                .await
                .unwrap();
        }
        stream3
            .send(BusFrame::Transfer(TransferMessage::Chunk {
                transfer_id,
                offset: chunk_start as u64,
                data_b64: base64::engine::general_purpose::STANDARD
                    .encode(&full_payload[chunk_start..chunk_end]),
                eof,
            }))
            .await
            .unwrap();
        assert!(matches!(
            recv_transfer_msg(&mut stream3).await,
            TransferMessage::Progress {
                transferred_bytes,
                state: TransferState::Active,
                ..
            } if transferred_bytes == chunk_end as u64
        ));
    }

    match recv_transfer_msg(&mut stream3).await {
        TransferMessage::Complete {
            transfer_id: tid,
            sha256,
            saved_path,
        } => {
            assert_eq!(tid, transfer_id);
            assert_eq!(saved_path, "backups/resumed_archive.bin");
            assert_eq!(sha256, expected_sha);
        }
        other => panic!("expected Complete after restart resume, got {other:?}"),
    }

    assert_eq!(std::fs::read(&final_path).unwrap(), full_payload);
    assert_eq!(
        compute_file_sha256(&final_path).await.unwrap(),
        expected_sha
    );
    assert!(!part_path.exists());
    assert!(find_part_files(host_root.path()).is_empty());

    // 3. Download Resume from non-zero offset over TLS 1.3 + HTTP/2 -> 100% SHA-256 match!
    let dl_id = Uuid::new_v4();
    stream3
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: dl_id,
            direction: TransferDirection::Download,
            source_kind: TransferSourceKind::FileManager,
            file_name: "resumed_archive.bin".to_string(),
            remote_dir: "backups".to_string(),
            total_bytes: 0,
            resume_offset: split1 as u64,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut stream3).await,
        TransferMessage::Accept {
            accepted: true,
            resume_offset,
            ..
        } if resume_offset == split1 as u64
    ));

    let mut reassembled = full_payload[..split1].to_vec();
    let dl_sha = loop {
        match recv_transfer_msg(&mut stream3).await {
            TransferMessage::Chunk {
                transfer_id: tid,
                offset,
                data_b64,
                ..
            } if tid == dl_id => {
                assert_eq!(offset, reassembled.len() as u64);
                reassembled.extend_from_slice(
                    &base64::engine::general_purpose::STANDARD
                        .decode(&data_b64)
                        .unwrap(),
                );
            }
            TransferMessage::Complete {
                transfer_id: tid,
                sha256,
                ..
            } if tid == dl_id => break sha256,
            TransferMessage::Progress { .. } => {}
            other => panic!("unexpected download resume msg: {other:?}"),
        }
    };
    assert_eq!(reassembled, full_payload);
    assert_eq!(dl_sha, expected_sha);
    assert_eq!(sha256_hex(&reassembled), expected_sha);

    server2.shutdown();
}

// ============================================================================
// 3C. Path Traversal, Drive/UNC/ADS Injection & Symlink/Junction Escape Guard
//     over Real Loopback TLS 1.3 + HTTP/2
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p3_path_traversal_and_symlink_escape_attacks_blocked_over_tls_h2() {
    let _hol_bench_guard = HOL_BENCH_ISOLATION.read().await;
    let host_root = TempTestDir::new("sec-host");
    let outside = TempTestDir::new("sec-outside");
    let secret_path = outside.path().join("top_secret.txt");
    std::fs::write(&secret_path, b"DO_NOT_LEAK_OR_OVERWRITE").unwrap();

    std::fs::create_dir_all(host_root.path().join("safe_dir")).unwrap();
    std::fs::write(host_root.path().join("safe_dir").join("ok.txt"), b"SAFE_OK").unwrap();

    let link_escape = host_root.path().join("escape_link");
    let link_created = create_dir_link_for_test(&link_escape, outside.path());
    assert!(
        link_created,
        "test environment must support directory symlink or Windows NTFS junction"
    );

    let host_id =
        generate_self_signed_identity("host-sec-p3", &["localhost", "127.0.0.1"]).unwrap();
    let client_id =
        generate_self_signed_identity("ctrl-sec-p3", &["localhost", "127.0.0.1"]).unwrap();

    let host_transfer = Arc::new(FileTransferModule::with_root(host_root.path()));
    let (host_clipboard, _) = ClipboardModule::with_memory_backend("host-sec-p3");
    let host_clipboard = Arc::new(host_clipboard);

    let mut registry = BusinessRegistry::new();
    registry.register(Arc::clone(&host_transfer) as Arc<dyn BusinessModule>);
    registry.register(Arc::clone(&host_clipboard) as Arc<dyn BusinessModule>);

    let perm = full_p3_permissions();
    let server_handle = BusServer::new(
        BusServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            tls: BusTlsServerConfig {
                identity: host_id.clone(),
                require_client_auth: true,
            },
        },
        Arc::new(registry),
    )
    .with_authority(Arc::new(StaticAuthority::new(perm)))
    .with_transfer_sink(Arc::clone(&host_transfer.manager) as Arc<dyn TransferSink>)
    .start()
    .await
    .expect("start security bus server");

    let client = BusClient::connect_pinned(
        &prepared_loopback_route(server_handle.local_addr()),
        &client_id,
        &host_id.spki_sha256,
    )
    .await
    .unwrap();
    let mut control = client.open_stream(BusStreamKind::Control).await.unwrap();
    client
        .authorize_session(&mut control, Uuid::new_v4(), None, perm)
        .await
        .unwrap();
    let mut transfer = client.open_stream(BusStreamKind::Transfer).await.unwrap();
    let mut clipboard = client.open_stream(BusStreamKind::Clipboard).await.unwrap();

    // 1. Malicious directory targets blocked across resolve_safe_path, ListDir, Upload & Download.
    let malicious_dirs = [
        "..",
        "../sec-outside",
        "../../etc",
        "safe_dir/../../outside",
        "..\\..\\Windows\\System32",
        "/etc",
        "\\Windows",
        "C:\\Windows",
        "C:/Windows",
        "c:relative",
        "\\\\server\\share",
        "\\\\?\\C:\\Windows",
        "safe_dir:ads",
        "bad\0dir",
        "escape_link",
        "escape_link/sub",
    ];

    for bad_dir in malicious_dirs {
        assert!(
            resolve_safe_path(host_root.path(), bad_dir).is_err(),
            "resolve_safe_path must reject {bad_dir:?}"
        );

        // ListDir MUST return Error.
        transfer
            .send(BusFrame::Transfer(TransferMessage::ListDir {
                path: bad_dir.to_string(),
            }))
            .await
            .unwrap();
        assert!(
            matches!(
                recv_transfer_msg(&mut transfer).await,
                TransferMessage::Error { .. }
            ),
            "ListDir({bad_dir:?}) must return Error"
        );

        // Upload into malicious remote_dir MUST be rejected with accepted=false.
        let up_id = Uuid::new_v4();
        transfer
            .send(BusFrame::Transfer(TransferMessage::Start {
                transfer_id: up_id,
                direction: TransferDirection::Upload,
                source_kind: TransferSourceKind::WindowDrop,
                file_name: "pwned.txt".to_string(),
                remote_dir: bad_dir.to_string(),
                total_bytes: 16,
                resume_offset: 0,
                conflict_policy: ConflictPolicy::Overwrite,
            }))
            .await
            .unwrap();
        assert!(
            matches!(
                recv_transfer_msg(&mut transfer).await,
                TransferMessage::Accept {
                    transfer_id,
                    accepted: false,
                    ..
                } if transfer_id == up_id
            ),
            "Upload into malicious remote_dir {bad_dir:?} must be rejected"
        );

        // Download from malicious remote_dir MUST be rejected with accepted=false.
        let dl_id = Uuid::new_v4();
        transfer
            .send(BusFrame::Transfer(TransferMessage::Start {
                transfer_id: dl_id,
                direction: TransferDirection::Download,
                source_kind: TransferSourceKind::FileManager,
                file_name: "top_secret.txt".to_string(),
                remote_dir: bad_dir.to_string(),
                total_bytes: 0,
                resume_offset: 0,
                conflict_policy: ConflictPolicy::Overwrite,
            }))
            .await
            .unwrap();
        assert!(
            matches!(
                recv_transfer_msg(&mut transfer).await,
                TransferMessage::Accept {
                    transfer_id,
                    accepted: false,
                    ..
                } if transfer_id == dl_id
            ),
            "Download from malicious remote_dir {bad_dir:?} must be rejected"
        );
    }

    // 2. Malicious file_name payloads blocked across Upload, Download & Clipboard FileOffer.
    let malicious_names = [
        "",
        ".",
        "..",
        "../top_secret.txt",
        "..\\top_secret.txt",
        "sub/evil.txt",
        "sub\\evil.txt",
        "C:evil.txt",
        "evil.txt:ads",
        "evil\0.txt",
        "CON",
        "NUL.txt",
        "AUX",
        "COM1",
        "...",
    ];
    for (idx, bad_name) in malicious_names.iter().enumerate() {
        let up_id = Uuid::new_v4();
        transfer
            .send(BusFrame::Transfer(TransferMessage::Start {
                transfer_id: up_id,
                direction: TransferDirection::Upload,
                source_kind: TransferSourceKind::FileManager,
                file_name: (*bad_name).to_string(),
                remote_dir: String::new(),
                total_bytes: 8,
                resume_offset: 0,
                conflict_policy: ConflictPolicy::Overwrite,
            }))
            .await
            .unwrap();
        assert!(
            matches!(
                recv_transfer_msg(&mut transfer).await,
                TransferMessage::Accept {
                    transfer_id,
                    accepted: false,
                    ..
                } if transfer_id == up_id
            ),
            "Upload with malicious file_name {bad_name:?} must be rejected"
        );

        let dl_id = Uuid::new_v4();
        transfer
            .send(BusFrame::Transfer(TransferMessage::Start {
                transfer_id: dl_id,
                direction: TransferDirection::Download,
                source_kind: TransferSourceKind::FileManager,
                file_name: (*bad_name).to_string(),
                remote_dir: String::new(),
                total_bytes: 0,
                resume_offset: 0,
                conflict_policy: ConflictPolicy::Overwrite,
            }))
            .await
            .unwrap();
        assert!(
            matches!(
                recv_transfer_msg(&mut transfer).await,
                TransferMessage::Accept {
                    transfer_id,
                    accepted: false,
                    ..
                } if transfer_id == dl_id
            ),
            "Download with malicious file_name {bad_name:?} must be rejected"
        );

        if *bad_name == "."
            || *bad_name == ".."
            || bad_name.contains('/')
            || bad_name.contains('\\')
            || bad_name.contains('\0')
        {
            let seq = (idx + 1) as u64;
            clipboard
                .send(BusFrame::Clipboard(ClipboardMessage::FileOffer {
                    origin_device_id: "ctrl-sec-p3".to_string(),
                    seq,
                    files: vec![ClipboardFileDescriptor {
                        id: format!("bad-{idx}"),
                        name: (*bad_name).to_string(),
                        size_bytes: 8,
                        is_dir: false,
                        sha256: None,
                    }],
                }))
                .await
                .unwrap();
            assert!(
                matches!(
                    tokio::time::timeout(Duration::from_secs(2), clipboard.recv())
                        .await
                        .unwrap(),
                    Some(BusFrame::Clipboard(ClipboardMessage::Ack {
                        accepted: false,
                        ..
                    }))
                ),
                "Clipboard FileOffer with malicious name {bad_name:?} must be rejected"
            );
        } else if *bad_name == "..." || *bad_name == "CON" || *bad_name == "evil.txt:ads" {
            // Even if a Windows-reserved/ADS/all-dots descriptor reaches TransferSink via FileRequest,
            // TransferManager::enqueue MUST reject it fail-closed.
            let seq = (idx + 100) as u64;
            let desc_id = format!("sink-reject-{idx}");
            clipboard
                .send(BusFrame::Clipboard(ClipboardMessage::FileOffer {
                    origin_device_id: "ctrl-sec-p3".to_string(),
                    seq,
                    files: vec![ClipboardFileDescriptor {
                        id: desc_id.clone(),
                        name: (*bad_name).to_string(),
                        size_bytes: 8,
                        is_dir: false,
                        sha256: None,
                    }],
                }))
                .await
                .unwrap();
            let _ = tokio::time::timeout(Duration::from_secs(2), clipboard.recv())
                .await
                .unwrap();
            clipboard
                .send(BusFrame::Clipboard(ClipboardMessage::FileRequest {
                    transfer_id: Uuid::new_v4(),
                    descriptor_ids: vec![desc_id],
                }))
                .await
                .unwrap();
            assert!(
                matches!(
                    tokio::time::timeout(Duration::from_secs(2), clipboard.recv())
                        .await
                        .unwrap(),
                    Some(BusFrame::Clipboard(ClipboardMessage::Ack {
                        accepted: false,
                        ..
                    }))
                ),
                "Clipboard FileRequest for {bad_name:?} must be rejected by TransferManager::enqueue"
            );
        }
    }

    // 3. Valid ListDir("") MUST filter out the escaping symlink/junction completely.
    transfer
        .send(BusFrame::Transfer(TransferMessage::ListDir {
            path: String::new(),
        }))
        .await
        .unwrap();
    match recv_transfer_msg(&mut transfer).await {
        TransferMessage::DirListing { entries, .. } => {
            let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
            assert_eq!(names, vec!["safe_dir"]);
            assert!(!names.contains(&"escape_link"));
        }
        other => panic!("expected DirListing, got {other:?}"),
    }

    // 4. Outside directory untouched & zero `.part` files anywhere.
    assert_eq!(
        std::fs::read(&secret_path).unwrap(),
        b"DO_NOT_LEAK_OR_OVERWRITE"
    );
    assert!(!outside.path().join("pwned.txt").exists());
    assert!(find_part_files(outside.path()).is_empty());
    assert!(find_part_files(host_root.path()).is_empty());

    let _ = std::fs::remove_dir(&link_escape).or_else(|_| std::fs::remove_file(&link_escape));
    server_handle.shutdown();
}

// ============================================================================
// C11 Regression: Authenticated Clipboard-to-Transfer Owner & Metadata Binding
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c11_clipboard_transfer_owner_binding_blocks_cross_peer_and_cross_session_hijack_e2e() {
    use linkpulse_core::business::clipboard::ClipboardSessionKey;
    use linkpulse_core::business::file_transfer::TransferOwner;

    let _hol_bench_guard = HOL_BENCH_ISOLATION.read().await;

    let host_root = TempTestDir::new("c11-host");
    let peer_a_root = TempTestDir::new("c11-peer-a");

    // Prepare upload source on Peer A and local download source on Host.
    let upload_bytes = make_deterministic_payload(48 * 1024 + 17, 41);
    let upload_sha = sha256_hex(&upload_bytes);
    let upload_src = peer_a_root.path().join("peer_a_paste.bin");
    std::fs::write(&upload_src, &upload_bytes).unwrap();

    let download_bytes = make_deterministic_payload(40 * 1024 + 29, 73);
    let download_sha = sha256_hex(&download_bytes);
    std::fs::create_dir_all(host_root.path().join("clipboard")).unwrap();
    let host_offer_file = host_root.path().join("clipboard").join("host_shared.bin");
    std::fs::write(&host_offer_file, &download_bytes).unwrap();

    let host_id =
        generate_self_signed_identity("host-c11-e2e", &["localhost", "127.0.0.1"]).unwrap();
    let peer_a_id =
        generate_self_signed_identity("peer-a-c11", &["localhost", "127.0.0.1"]).unwrap();
    let peer_b_id =
        generate_self_signed_identity("peer-b-c11", &["localhost", "127.0.0.1"]).unwrap();

    let host_transfer = Arc::new(FileTransferModule::with_root(host_root.path()));
    let (host_clipboard, _) = ClipboardModule::with_memory_backend("host-c11-e2e");
    let host_clipboard = Arc::new(host_clipboard);

    let mut registry = BusinessRegistry::new();
    registry.register(Arc::clone(&host_transfer) as Arc<dyn BusinessModule>);
    registry.register(Arc::clone(&host_clipboard) as Arc<dyn BusinessModule>);

    let perm = full_p3_permissions();
    let server_handle = BusServer::new(
        BusServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            tls: BusTlsServerConfig {
                identity: host_id.clone(),
                require_client_auth: true,
            },
        },
        Arc::new(registry),
    )
    .with_authority(Arc::new(StaticAuthority::new(perm)))
    .with_host_capabilities(full_p3_capabilities())
    .with_transfer_sink(Arc::clone(&host_transfer.manager) as Arc<dyn TransferSink>)
    .start()
    .await
    .expect("start c11 bus server");

    let route = prepared_loopback_route(server_handle.local_addr());

    // Session A1: legitimate owner (peer_a_id, sid_a1).
    let sid_a1 = Uuid::new_v4();
    let client_a1 = BusClient::connect_pinned(&route, &peer_a_id, &host_id.spki_sha256)
        .await
        .unwrap();
    let mut ctrl_a1 = client_a1.open_stream(BusStreamKind::Control).await.unwrap();
    assert!(matches!(
        client_a1
            .authorize_session(&mut ctrl_a1, sid_a1, None, perm)
            .await
            .unwrap(),
        ControlMessage::AuthorizeResult { allowed: true, .. }
    ));
    let mut clip_a1 = client_a1.open_stream(BusStreamKind::Clipboard).await.unwrap();
    let mut xfer_a1 = client_a1.open_stream(BusStreamKind::Transfer).await.unwrap();

    // Session A2: SAME peer_a_id SPKI, DIFFERENT session_id (sid_a2).
    let sid_a2 = Uuid::new_v4();
    let client_a2 = BusClient::connect_pinned(&route, &peer_a_id, &host_id.spki_sha256)
        .await
        .unwrap();
    let mut ctrl_a2 = client_a2.open_stream(BusStreamKind::Control).await.unwrap();
    assert!(matches!(
        client_a2
            .authorize_session(&mut ctrl_a2, sid_a2, None, perm)
            .await
            .unwrap(),
        ControlMessage::AuthorizeResult { allowed: true, .. }
    ));
    let mut xfer_a2 = client_a2.open_stream(BusStreamKind::Transfer).await.unwrap();

    // Session B: DIFFERENT peer_b_id SPKI and DIFFERENT session_id (sid_b).
    let sid_b = Uuid::new_v4();
    let client_b = BusClient::connect_pinned(&route, &peer_b_id, &host_id.spki_sha256)
        .await
        .unwrap();
    let mut ctrl_b = client_b.open_stream(BusStreamKind::Control).await.unwrap();
    assert!(matches!(
        client_b
            .authorize_session(&mut ctrl_b, sid_b, None, perm)
            .await
            .unwrap(),
        ControlMessage::AuthorizeResult { allowed: true, .. }
    ));
    let mut xfer_b = client_b.open_stream(BusStreamKind::Transfer).await.unwrap();

    let owner_a1 = TransferOwner::new(&peer_a_id.spki_sha256, sid_a1);
    let owner_a2 = TransferOwner::new(&peer_a_id.spki_sha256, sid_a2);
    let owner_b = TransferOwner::new(&peer_b_id.spki_sha256, sid_b);

    // =========================================================================
    // Part 1: Peer A enqueues ClipboardFile Upload -> Peer B & Session A2 rejected, Peer A succeeds
    // =========================================================================
    let tid_up = Uuid::new_v4();
    clip_a1
        .send(BusFrame::Clipboard(ClipboardMessage::FileOffer {
            origin_device_id: "peer-a-c11".to_string(),
            seq: 1,
            files: vec![ClipboardFileDescriptor {
                id: "clip-up-1".to_string(),
                name: "peer_a_paste.bin".to_string(),
                size_bytes: upload_bytes.len() as u64,
                is_dir: false,
                sha256: Some(upload_sha.clone()),
            }],
        }))
        .await
        .unwrap();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(2), clip_a1.recv())
            .await
            .unwrap(),
        Some(BusFrame::Clipboard(ClipboardMessage::Ack {
            seq: 1,
            accepted: true,
            reason: None,
        }))
    ));

    clip_a1
        .send(BusFrame::Clipboard(ClipboardMessage::FileRequest {
            transfer_id: tid_up,
            descriptor_ids: vec!["clip-up-1".to_string()],
        }))
        .await
        .unwrap();
    let up_ack_seq = ClipboardMessage::file_request_ack_seq(tid_up);
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(2), clip_a1.recv())
            .await
            .unwrap(),
        Some(BusFrame::Clipboard(ClipboardMessage::Ack {
            seq,
            accepted: true,
            reason: None,
        })) if seq == up_ack_seq
    ));

    assert!(host_transfer.manager.get_item_for_owner(&owner_a1, tid_up).is_some());
    assert!(host_transfer.manager.get_item_for_owner(&owner_a2, tid_up).is_none());
    assert!(host_transfer.manager.get_item_for_owner(&owner_b, tid_up).is_none());

    // 1a. Peer B (different SPKI + session) tries StartUpload claiming tid_up -> REJECTED!
    xfer_b
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: tid_up,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::ClipboardFile,
            file_name: "peer_a_paste.bin".to_string(),
            remote_dir: "clipboard".to_string(),
            total_bytes: upload_bytes.len() as u64,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Rename,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut xfer_b).await,
        TransferMessage::Accept {
            transfer_id,
            accepted: false,
            reason: Some(ref r),
            ..
        } if transfer_id == tid_up && r.contains("权限不足")
    ));

    // 1b. Session A2 (SAME SPKI, DIFFERENT session_id) tries StartUpload claiming tid_up -> REJECTED!
    xfer_a2
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: tid_up,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::ClipboardFile,
            file_name: "peer_a_paste.bin".to_string(),
            remote_dir: "clipboard".to_string(),
            total_bytes: upload_bytes.len() as u64,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Rename,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut xfer_a2).await,
        TransferMessage::Accept {
            transfer_id,
            accepted: false,
            reason: Some(ref r),
            ..
        } if transfer_id == tid_up && r.contains("权限不足")
    ));

    // 1c. Peer B tries StartDownload claiming tid_up -> REJECTED!
    xfer_b
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: tid_up,
            direction: TransferDirection::Download,
            source_kind: TransferSourceKind::ClipboardFile,
            file_name: "peer_a_paste.bin".to_string(),
            remote_dir: "clipboard".to_string(),
            total_bytes: 0,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Rename,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut xfer_b).await,
        TransferMessage::Accept {
            transfer_id,
            accepted: false,
            reason: Some(ref r),
            ..
        } if transfer_id == tid_up && r.contains("权限不足")
    ));

    // 1d. Peer A1 with mismatched direction, mismatched file_name, or mismatched source_kind -> REJECTED!
    xfer_a1
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: tid_up,
            direction: TransferDirection::Download,
            source_kind: TransferSourceKind::ClipboardFile,
            file_name: "peer_a_paste.bin".to_string(),
            remote_dir: "clipboard".to_string(),
            total_bytes: 0,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Rename,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut xfer_a1).await,
        TransferMessage::Accept {
            transfer_id,
            accepted: false,
            ..
        } if transfer_id == tid_up
    ));

    xfer_a1
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: tid_up,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::ClipboardFile,
            file_name: "hijacked_other_name.bin".to_string(),
            remote_dir: "clipboard".to_string(),
            total_bytes: upload_bytes.len() as u64,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Rename,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut xfer_a1).await,
        TransferMessage::Accept {
            transfer_id,
            accepted: false,
            ..
        } if transfer_id == tid_up
    ));

    xfer_a1
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: tid_up,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::FileManager,
            file_name: "peer_a_paste.bin".to_string(),
            remote_dir: "clipboard".to_string(),
            total_bytes: upload_bytes.len() as u64,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Rename,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut xfer_a1).await,
        TransferMessage::Accept {
            transfer_id,
            accepted: false,
            ..
        } if transfer_id == tid_up
    ));

    // Pending record MUST remain completely intact for legitimate Peer A1!
    assert_eq!(
        host_transfer.manager.get_item(tid_up).unwrap().state,
        TransferState::Pending
    );

    // 1e. Legitimate Peer A1 with matching (session_id, peer_spki_sha256) and metadata completes cleanly!
    let ctrl_a_mgr = TransferManager::with_root(peer_a_root.path());
    let (_cancel_tx, mut cancel_rx) = watch::channel(false);
    let uploaded = ctrl_a_mgr
        .upload_file(
            &mut xfer_a1,
            TransferRequest {
                transfer_id: tid_up,
                direction: TransferDirection::Upload,
                source_kind: TransferSourceKind::ClipboardFile,
                local_path: upload_src.to_string_lossy().into_owned(),
                remote_dir: "clipboard".to_string(),
                conflict_policy: ConflictPolicy::Overwrite,
            },
            &mut cancel_rx,
        )
        .await
        .expect("Peer A1 legitimate ClipboardFile upload must succeed");
    assert_eq!(uploaded.state, TransferState::Completed);
    assert_eq!(uploaded.sha256.as_deref(), Some(upload_sha.as_str()));
    assert_eq!(
        compute_file_sha256(&host_root.path().join("clipboard").join("peer_a_paste.bin"))
            .await
            .unwrap(),
        upload_sha
    );

    // =========================================================================
    // Part 2: Host offers local ClipboardFile to Peer A1 -> Peer B & A2 StartDownload rejected, A1 succeeds
    // =========================================================================
    let clip_owner_a1 = ClipboardSessionKey::new(&peer_a_id.spki_sha256, sid_a1);
    host_clipboard
        .register_local_file_offer(
            &clip_owner_a1,
            ClipboardFileDescriptor {
                id: "host-dl-1".to_string(),
                name: "host_shared.bin".to_string(),
                size_bytes: download_bytes.len() as u64,
                is_dir: false,
                sha256: Some(download_sha.clone()),
            },
            host_offer_file.to_string_lossy().into_owned(),
        )
        .expect("register local host file offer for Peer A1");

    let tid_dl = Uuid::new_v4();
    clip_a1
        .send(BusFrame::Clipboard(ClipboardMessage::FileRequest {
            transfer_id: tid_dl,
            descriptor_ids: vec!["host-dl-1".to_string()],
        }))
        .await
        .unwrap();
    let dl_ack_seq = ClipboardMessage::file_request_ack_seq(tid_dl);
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(2), clip_a1.recv())
            .await
            .unwrap(),
        Some(BusFrame::Clipboard(ClipboardMessage::Ack {
            seq,
            accepted: true,
            reason: None,
        })) if seq == dl_ack_seq
    ));

    assert!(host_transfer.manager.get_item_for_owner(&owner_a1, tid_dl).is_some());
    assert!(host_transfer.manager.get_item_for_owner(&owner_a2, tid_dl).is_none());
    assert!(host_transfer.manager.get_item_for_owner(&owner_b, tid_dl).is_none());

    // 2a. Peer B attempts StartDownload claiming Peer A1's tid_dl -> REJECTED!
    xfer_b
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: tid_dl,
            direction: TransferDirection::Download,
            source_kind: TransferSourceKind::ClipboardFile,
            file_name: "host_shared.bin".to_string(),
            remote_dir: "clipboard".to_string(),
            total_bytes: 0,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut xfer_b).await,
        TransferMessage::Accept {
            transfer_id,
            accepted: false,
            reason: Some(ref r),
            ..
        } if transfer_id == tid_dl && r.contains("权限不足")
    ));

    // 2b. Session A2 (SAME SPKI, DIFFERENT session_id) attempts StartDownload -> REJECTED!
    xfer_a2
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: tid_dl,
            direction: TransferDirection::Download,
            source_kind: TransferSourceKind::ClipboardFile,
            file_name: "host_shared.bin".to_string(),
            remote_dir: "clipboard".to_string(),
            total_bytes: 0,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut xfer_a2).await,
        TransferMessage::Accept {
            transfer_id,
            accepted: false,
            reason: Some(ref r),
            ..
        } if transfer_id == tid_dl && r.contains("权限不足")
    ));

    // 2c. Peer A1 mismatched direction (StartUpload) or mismatched filename -> REJECTED!
    xfer_a1
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: tid_dl,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::ClipboardFile,
            file_name: "host_shared.bin".to_string(),
            remote_dir: "clipboard".to_string(),
            total_bytes: 16,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut xfer_a1).await,
        TransferMessage::Accept {
            transfer_id,
            accepted: false,
            ..
        } if transfer_id == tid_dl
    ));

    xfer_a1
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: tid_dl,
            direction: TransferDirection::Download,
            source_kind: TransferSourceKind::ClipboardFile,
            file_name: "peer_a_paste.bin".to_string(),
            remote_dir: "clipboard".to_string(),
            total_bytes: 0,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut xfer_a1).await,
        TransferMessage::Accept {
            transfer_id,
            accepted: false,
            ..
        } if transfer_id == tid_dl
    ));

    // 2d. Legitimate Peer A1 downloads host_shared.bin cleanly with verified SHA-256!
    let downloaded = ctrl_a_mgr
        .download_file(
            &mut xfer_a1,
            TransferRequest {
                transfer_id: tid_dl,
                direction: TransferDirection::Download,
                source_kind: TransferSourceKind::ClipboardFile,
                local_path: "downloads/host_shared.bin".to_string(),
                remote_dir: "clipboard".to_string(),
                conflict_policy: ConflictPolicy::Overwrite,
            },
            "host_shared.bin",
            &mut cancel_rx,
        )
        .await
        .expect("Peer A1 legitimate ClipboardFile download must succeed");
    assert_eq!(downloaded.state, TransferState::Completed);
    assert_eq!(downloaded.sha256.as_deref(), Some(download_sha.as_str()));
    assert_eq!(
        compute_file_sha256(&peer_a_root.path().join("downloads").join("host_shared.bin"))
            .await
            .unwrap(),
        download_sha
    );

    server_handle.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn i09_c11_clipboard_offered_file_outside_recv_root_downloads_cleanly_and_enforces_owner_and_source_kind()
{
    use linkpulse_core::business::clipboard::ClipboardSessionKey;
    use linkpulse_core::business::file_transfer::TransferOwner;

    let _hol_bench_guard = HOL_BENCH_ISOLATION.read().await;
    let host_recv_root = TempTestDir::new("i09-host-recv-root");
    let host_desktop = TempTestDir::new("i09-host-desktop-outside");
    let peer_a_root = TempTestDir::new("i09-peer-a");

    // Place offered file AND an unoffered sibling file OUTSIDE `host_recv_root`!
    let offered_bytes = make_deterministic_payload(160 * 1024 + 41, 131);
    let offered_sha = sha256_hex(&offered_bytes);
    let offered_path = host_desktop.path().join("desktop_offer.bin");
    std::fs::write(&offered_path, &offered_bytes).unwrap();

    let sibling_bytes = b"UNOFFERED_PRIVATE_DESKTOP_SIBLING_MUST_STAY_FORBIDDEN";
    let sibling_path = host_desktop.path().join("private_sibling.bin");
    std::fs::write(&sibling_path, sibling_bytes).unwrap();
    assert!(
        !offered_path.starts_with(host_recv_root.path()),
        "test setup requires offered file strictly outside host_recv_root"
    );

    let host_id =
        generate_self_signed_identity("host-i09-outside", &["localhost", "127.0.0.1"]).unwrap();
    let peer_a_id =
        generate_self_signed_identity("peer-a-i09", &["localhost", "127.0.0.1"]).unwrap();
    let peer_b_id =
        generate_self_signed_identity("peer-b-i09", &["localhost", "127.0.0.1"]).unwrap();

    let host_cfg = TransferConfig::with_root(host_recv_root.path())
        .with_chunk_size(16 * 1024)
        .with_rate_limit(256 * 1024, 16 * 1024);
    let host_transfer = Arc::new(FileTransferModule::with_config(host_cfg));
    let (host_clipboard, _mem_cb) = ClipboardModule::with_memory_backend("host-i09-outside");
    let host_clipboard = Arc::new(host_clipboard);

    let mut registry = BusinessRegistry::new();
    registry.register(Arc::clone(&host_transfer) as Arc<dyn BusinessModule>);
    registry.register(Arc::clone(&host_clipboard) as Arc<dyn BusinessModule>);

    let perm = full_p3_permissions();
    let server_handle = BusServer::new(
        BusServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            tls: BusTlsServerConfig {
                identity: host_id.clone(),
                require_client_auth: true,
            },
        },
        Arc::new(registry),
    )
    .with_authority(Arc::new(StaticAuthority::new(perm)))
    .with_host_capabilities(full_p3_capabilities())
    .with_transfer_sink(Arc::clone(&host_transfer.manager) as Arc<dyn TransferSink>)
    .start()
    .await
    .expect("start bus server for I09");

    let route = prepared_loopback_route(server_handle.local_addr());
    let client_a1 = BusClient::connect_pinned(&route, &peer_a_id, &host_id.spki_sha256)
        .await
        .unwrap();
    let client_a2 = BusClient::connect_pinned(&route, &peer_a_id, &host_id.spki_sha256)
        .await
        .unwrap();
    let client_b = BusClient::connect_pinned(&route, &peer_b_id, &host_id.spki_sha256)
        .await
        .unwrap();

    let sid_a1 = Uuid::new_v4();
    let sid_a2 = Uuid::new_v4();
    let sid_b = Uuid::new_v4();
    let mut ctrl_a1 = client_a1.open_stream(BusStreamKind::Control).await.unwrap();
    let mut ctrl_a2 = client_a2.open_stream(BusStreamKind::Control).await.unwrap();
    let mut ctrl_b = client_b.open_stream(BusStreamKind::Control).await.unwrap();
    client_a1
        .authorize_session(&mut ctrl_a1, sid_a1, None, perm)
        .await
        .unwrap();
    client_a2
        .authorize_session(&mut ctrl_a2, sid_a2, None, perm)
        .await
        .unwrap();
    client_b
        .authorize_session(&mut ctrl_b, sid_b, None, perm)
        .await
        .unwrap();

    let mut clip_a1 = client_a1
        .open_stream(BusStreamKind::Clipboard)
        .await
        .unwrap();
    let mut xfer_a1 = client_a1
        .open_stream(BusStreamKind::Transfer)
        .await
        .unwrap();
    let mut xfer_a2 = client_a2
        .open_stream(BusStreamKind::Transfer)
        .await
        .unwrap();
    let mut xfer_b = client_b
        .open_stream(BusStreamKind::Transfer)
        .await
        .unwrap();

    // 1. Host publishes local file offer OUTSIDE `host_recv_root` for Peer A1 via live push.
    let clip_owner_a1 = ClipboardSessionKey::new(&peer_a_id.spki_sha256, sid_a1);
    let offer_desc = ClipboardFileDescriptor {
        id: "desktop-offer-1".to_string(),
        name: "desktop_offer.bin".to_string(),
        size_bytes: offered_bytes.len() as u64,
        is_dir: false,
        sha256: Some(offered_sha.clone()),
    };
    host_clipboard
        .publish_local_file_offer(
            &clip_owner_a1,
            vec![(
                offer_desc.clone(),
                offered_path.to_string_lossy().into_owned(),
            )],
        )
        .expect("publish outside-root local file offer");

    // Controller A1 receives the live FileOffer push over `:48191` Clipboard stream!
    let pushed = tokio::time::timeout(Duration::from_secs(2), clip_a1.recv())
        .await
        .expect("timely FileOffer push")
        .expect("Clipboard stream open");
    assert!(matches!(
        pushed,
        BusFrame::Clipboard(ClipboardMessage::FileOffer { ref files, .. })
            if files.len() == 1 && files[0].id == "desktop-offer-1" && files[0].name == "desktop_offer.bin"
    ));

    // 2. Controller A1 sends FileRequest -> host enqueues owner-bound ClipboardFile Download!
    let tid_dl = Uuid::new_v4();
    clip_a1
        .send(BusFrame::Clipboard(ClipboardMessage::FileRequest {
            transfer_id: tid_dl,
            descriptor_ids: vec!["desktop-offer-1".to_string()],
        }))
        .await
        .unwrap();
    let expected_ack_seq = ClipboardMessage::file_request_ack_seq(tid_dl);
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(2), clip_a1.recv())
            .await
            .unwrap(),
        Some(BusFrame::Clipboard(ClipboardMessage::Ack {
            seq,
            accepted: true,
            reason: None,
        })) if seq == expected_ack_seq
    ));

    let owner_a1 = TransferOwner::new(&peer_a_id.spki_sha256, sid_a1);
    let queued = host_transfer
        .manager
        .get_item_for_owner(&owner_a1, tid_dl)
        .expect("host queued owner-bound clipboard download");
    assert_eq!(queued.source_kind, TransferSourceKind::ClipboardFile);
    assert_eq!(queued.direction, TransferDirection::Download);
    assert_eq!(queued.state, TransferState::Pending);

    // 3. Negative checks: wrong SPKI, wrong session_id, wrong source_kind, unoffered sibling,
    //    and non-clipboard FileManager download MUST ALL be rejected!
    xfer_b
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: tid_dl,
            direction: TransferDirection::Download,
            source_kind: TransferSourceKind::ClipboardFile,
            file_name: "desktop_offer.bin".to_string(),
            remote_dir: "clipboard".to_string(),
            total_bytes: 0,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut xfer_b).await,
        TransferMessage::Accept {
            transfer_id,
            accepted: false,
            reason: Some(ref r),
            ..
        } if transfer_id == tid_dl && r.contains("权限不足")
    ));

    xfer_a2
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: tid_dl,
            direction: TransferDirection::Download,
            source_kind: TransferSourceKind::ClipboardFile,
            file_name: "desktop_offer.bin".to_string(),
            remote_dir: "clipboard".to_string(),
            total_bytes: 0,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut xfer_a2).await,
        TransferMessage::Accept {
            transfer_id,
            accepted: false,
            reason: Some(ref r),
            ..
        } if transfer_id == tid_dl && r.contains("权限不足")
    ));

    // Wrong source_kind on offered Pending download -> rejected!
    xfer_a1
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: tid_dl,
            direction: TransferDirection::Download,
            source_kind: TransferSourceKind::FileManager,
            file_name: "desktop_offer.bin".to_string(),
            remote_dir: "clipboard".to_string(),
            total_bytes: 0,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut xfer_a1).await,
        TransferMessage::Accept {
            transfer_id,
            accepted: false,
            ..
        } if transfer_id == tid_dl
    ));

    // Unoffered sibling on same tid_dl -> rejected!
    xfer_a1
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: tid_dl,
            direction: TransferDirection::Download,
            source_kind: TransferSourceKind::ClipboardFile,
            file_name: "private_sibling.bin".to_string(),
            remote_dir: "clipboard".to_string(),
            total_bytes: 0,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut xfer_a1).await,
        TransferMessage::Accept {
            transfer_id,
            accepted: false,
            ..
        } if transfer_id == tid_dl
    ));

    // Unoffered sibling on brand-new tid -> stays confined to host_recv_root and fails!
    let bogus_sibling_tid = Uuid::new_v4();
    xfer_a1
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: bogus_sibling_tid,
            direction: TransferDirection::Download,
            source_kind: TransferSourceKind::ClipboardFile,
            file_name: "private_sibling.bin".to_string(),
            remote_dir: "clipboard".to_string(),
            total_bytes: 0,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut xfer_a1).await,
        TransferMessage::Accept {
            transfer_id,
            accepted: false,
            ..
        } if transfer_id == bogus_sibling_tid
    ));

    // Regular FileManager download on a new tid cannot access outside-root offered file!
    let bogus_fm_tid = Uuid::new_v4();
    xfer_a1
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: bogus_fm_tid,
            direction: TransferDirection::Download,
            source_kind: TransferSourceKind::FileManager,
            file_name: "desktop_offer.bin".to_string(),
            remote_dir: "clipboard".to_string(),
            total_bytes: 0,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut xfer_a1).await,
        TransferMessage::Accept {
            transfer_id,
            accepted: false,
            ..
        } if transfer_id == bogus_fm_tid
    ));

    // 4. Legitimate Peer A1 downloads outside-root offered file via `TransferManager::download_file`
    //    on the SAME authenticated session -> exact bytes & SHA-256 arrive cleanly!
    let ctrl_a_mgr = TransferManager::with_root(peer_a_root.path());
    let (_cancel_tx, mut cancel_rx) = watch::channel(false);
    let downloaded = ctrl_a_mgr
        .download_file(
            &mut xfer_a1,
            TransferRequest {
                transfer_id: tid_dl,
                direction: TransferDirection::Download,
                source_kind: TransferSourceKind::ClipboardFile,
                local_path: "downloads/desktop_offer.bin".to_string(),
                remote_dir: "clipboard".to_string(),
                conflict_policy: ConflictPolicy::Overwrite,
            },
            "desktop_offer.bin",
            &mut cancel_rx,
        )
        .await
        .expect("Peer A1 outside-root ClipboardFile download must succeed");
    assert_eq!(downloaded.state, TransferState::Completed);
    assert_eq!(downloaded.sha256.as_deref(), Some(offered_sha.as_str()));
    assert_eq!(
        downloaded.remote_path, "clipboard/desktop_offer.bin",
        "wire path must not leak host desktop absolute filesystem path"
    );
    let saved_path = peer_a_root
        .path()
        .join("downloads")
        .join("desktop_offer.bin");
    assert_eq!(std::fs::read(&saved_path).unwrap(), offered_bytes);
    assert_eq!(compute_file_sha256(&saved_path).await.unwrap(), offered_sha);

    // 5. Second offer verifying pause + C11 source_kind rejection + clean ClipboardFile resume
    //    on an outside-root offered file!
    let tid_dl_resume = Uuid::new_v4();
    clip_a1
        .send(BusFrame::Clipboard(ClipboardMessage::FileRequest {
            transfer_id: tid_dl_resume,
            descriptor_ids: vec!["desktop-offer-1".to_string()],
        }))
        .await
        .unwrap();
    let ack2_seq = ClipboardMessage::file_request_ack_seq(tid_dl_resume);
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(2), clip_a1.recv())
            .await
            .unwrap(),
        Some(BusFrame::Clipboard(ClipboardMessage::Ack {
            seq,
            accepted: true,
            reason: None,
        })) if seq == ack2_seq
    ));

    let mut received = Vec::new();
    {
        let mut xfer_pause = client_a1
            .open_stream(BusStreamKind::Transfer)
            .await
            .unwrap();
        xfer_pause
            .send(BusFrame::Transfer(TransferMessage::Start {
                transfer_id: tid_dl_resume,
                direction: TransferDirection::Download,
                source_kind: TransferSourceKind::ClipboardFile,
                file_name: "desktop_offer.bin".to_string(),
                remote_dir: "clipboard".to_string(),
                total_bytes: 0,
                resume_offset: 0,
                conflict_policy: ConflictPolicy::Overwrite,
            }))
            .await
            .unwrap();
        assert!(matches!(
            recv_transfer_msg(&mut xfer_pause).await,
            TransferMessage::Accept {
                transfer_id,
                accepted: true,
                resume_offset: 0,
                resolved_path: Some(ref p),
                ..
            } if transfer_id == tid_dl_resume && p == "clipboard/desktop_offer.bin"
        ));

        loop {
            match recv_transfer_msg(&mut xfer_pause).await {
                TransferMessage::Chunk {
                    transfer_id,
                    offset,
                    data_b64,
                    eof,
                } if transfer_id == tid_dl_resume => {
                    assert_eq!(offset, received.len() as u64);
                    let chunk = base64::engine::general_purpose::STANDARD
                        .decode(data_b64)
                        .unwrap();
                    received.extend_from_slice(&chunk);
                    assert!(!eof);
                    break;
                }
                TransferMessage::Progress { .. } => continue,
                other => panic!("unexpected frame before pause: {other:?}"),
            }
        }
        // Drop this transfer stream (keeping session sid_a1 alive) -> transitions tid_dl_resume to Paused!
        drop(xfer_pause);
    }

    // Wait briefly for host handler to observe stream close and transition to Paused.
    let wait_paused = Instant::now();
    while host_transfer
        .manager
        .get_item(tid_dl_resume)
        .map(|i| i.state)
        != Some(TransferState::Paused)
    {
        assert!(
            wait_paused.elapsed() < Duration::from_secs(3),
            "outside-root clipboard download did not transition to Paused"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    let resume_off = received.len() as u64;
    // C11: Attempting to resume paused ClipboardFile download as FileManager MUST be rejected!
    xfer_a1
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: tid_dl_resume,
            direction: TransferDirection::Download,
            source_kind: TransferSourceKind::FileManager,
            file_name: "desktop_offer.bin".to_string(),
            remote_dir: "clipboard".to_string(),
            total_bytes: 0,
            resume_offset: resume_off,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut xfer_a1).await,
        TransferMessage::Accept {
            transfer_id,
            accepted: false,
            ..
        } if transfer_id == tid_dl_resume
    ));
    let still_clip = host_transfer.manager.get_item(tid_dl_resume).unwrap();
    assert_eq!(still_clip.source_kind, TransferSourceKind::ClipboardFile);
    assert_eq!(still_clip.state, TransferState::Paused);

    // Resuming with matching ClipboardFile completes cleanly from the outside-root offered path!
    xfer_a1
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: tid_dl_resume,
            direction: TransferDirection::Download,
            source_kind: TransferSourceKind::ClipboardFile,
            file_name: "desktop_offer.bin".to_string(),
            remote_dir: "clipboard".to_string(),
            total_bytes: 0,
            resume_offset: resume_off,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut xfer_a1).await,
        TransferMessage::Accept {
            transfer_id,
            accepted: true,
            resume_offset,
            resolved_path: Some(ref p),
            ..
        } if transfer_id == tid_dl_resume
            && resume_offset == resume_off
            && p == "clipboard/desktop_offer.bin"
    ));

    loop {
        match recv_transfer_msg(&mut xfer_a1).await {
            TransferMessage::Chunk {
                transfer_id,
                offset,
                data_b64,
                ..
            } if transfer_id == tid_dl_resume => {
                assert_eq!(offset, received.len() as u64);
                let chunk = base64::engine::general_purpose::STANDARD
                    .decode(data_b64)
                    .unwrap();
                received.extend_from_slice(&chunk);
            }
            TransferMessage::Progress { .. } => continue,
            TransferMessage::Complete {
                transfer_id,
                sha256,
                saved_path,
            } if transfer_id == tid_dl_resume => {
                assert_eq!(sha256, offered_sha);
                assert_eq!(saved_path, "clipboard/desktop_offer.bin");
                break;
            }
            other => panic!("unexpected frame on resumed outside-root download: {other:?}"),
        }
    }
    assert_eq!(received, offered_bytes);

    server_handle.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn n17_outside_root_clipboard_download_failure_sanitizes_host_paths_on_wire() {
    use linkpulse_core::business::clipboard::{
        derive_clipboard_file_transfer_id, ClipboardSessionKey,
    };

    let _hol_bench_guard = HOL_BENCH_ISOLATION.read().await;
    let host_recv_root = TempTestDir::new("n17-host-recv-root");
    let host_outside_base = TempTestDir::new("n17-outside-base");
    let sentinel_component = "secret_host_user_n17_private_dir";
    let sentinel_dir = host_outside_base.path().join(sentinel_component);
    let sentinel_sub_component = "secret_sub_n17_parent";
    let sentinel_sub_dir = sentinel_dir.join(sentinel_sub_component);
    std::fs::create_dir_all(&sentinel_sub_dir).unwrap();

    // Prepare 3 outside-root offered files whose failure modes exercise:
    //  (1) missing target file (`open_confined_file` NotFound)
    //  (2) file replaced with a directory (`open_confined_file` PermissionDenied / non-regular)
    //  (3) missing offered parent directory (`canonicalize(parent_dir)` failure)
    let vanished_path = sentinel_dir.join("vanished_offer.bin");
    let dir_swapped_path = sentinel_dir.join("swapped_dir_offer.bin");
    let vanished_parent_file = sentinel_sub_dir.join("parent_gone_offer.bin");
    std::fs::write(&vanished_path, b"vanishing-payload").unwrap();
    std::fs::write(&dir_swapped_path, b"swapped-to-dir-payload").unwrap();
    std::fs::write(&vanished_parent_file, b"parent-removed-payload").unwrap();

    let host_id =
        generate_self_signed_identity("host-n17-sanitize", &["localhost", "127.0.0.1"]).unwrap();
    let ctrl_id =
        generate_self_signed_identity("ctrl-n17-sanitize", &["localhost", "127.0.0.1"]).unwrap();

    let host_transfer = Arc::new(FileTransferModule::with_root(host_recv_root.path()));
    let (host_clipboard, _mem_cb) = ClipboardModule::with_memory_backend("host-n17-sanitize");
    let host_clipboard = Arc::new(host_clipboard);

    let mut registry = BusinessRegistry::new();
    registry.register(Arc::clone(&host_transfer) as Arc<dyn BusinessModule>);
    registry.register(Arc::clone(&host_clipboard) as Arc<dyn BusinessModule>);

    let perm = full_p3_permissions();
    let server_handle = BusServer::new(
        BusServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            tls: BusTlsServerConfig {
                identity: host_id.clone(),
                require_client_auth: true,
            },
        },
        Arc::new(registry),
    )
    .with_authority(Arc::new(StaticAuthority::new(perm)))
    .with_host_capabilities(full_p3_capabilities())
    .with_transfer_sink(Arc::clone(&host_transfer.manager) as Arc<dyn TransferSink>)
    .start()
    .await
    .expect("start bus server for N17");

    let route = prepared_loopback_route(server_handle.local_addr());
    let client = BusClient::connect_pinned(&route, &ctrl_id, &host_id.spki_sha256)
        .await
        .unwrap();
    let sid = Uuid::new_v4();
    let mut ctrl = client.open_stream(BusStreamKind::Control).await.unwrap();
    client
        .authorize_session(&mut ctrl, sid, None, perm)
        .await
        .unwrap();

    let mut clip = client.open_stream(BusStreamKind::Clipboard).await.unwrap();
    let mut xfer = client.open_stream(BusStreamKind::Transfer).await.unwrap();

    let clip_owner = ClipboardSessionKey::new(&ctrl_id.spki_sha256, sid);
    host_clipboard
        .publish_local_file_offer(
            &clip_owner,
            vec![
                (
                    ClipboardFileDescriptor {
                        id: "n17-d0".to_string(),
                        name: "vanished_offer.bin".to_string(),
                        size_bytes: 17,
                        is_dir: false,
                        sha256: None,
                    },
                    vanished_path.to_string_lossy().into_owned(),
                ),
                (
                    ClipboardFileDescriptor {
                        id: "n17-d1".to_string(),
                        name: "swapped_dir_offer.bin".to_string(),
                        size_bytes: 22,
                        is_dir: false,
                        sha256: None,
                    },
                    dir_swapped_path.to_string_lossy().into_owned(),
                ),
                (
                    ClipboardFileDescriptor {
                        id: "n17-d2".to_string(),
                        name: "parent_gone_offer.bin".to_string(),
                        size_bytes: 22,
                        is_dir: false,
                        sha256: None,
                    },
                    vanished_parent_file.to_string_lossy().into_owned(),
                ),
            ],
        )
        .expect("publish N17 outside-root offers");

    let pushed = tokio::time::timeout(Duration::from_secs(2), clip.recv())
        .await
        .expect("timely FileOffer push")
        .expect("Clipboard stream open");
    assert!(matches!(
        pushed,
        BusFrame::Clipboard(ClipboardMessage::FileOffer { ref files, .. }) if files.len() == 3
    ));

    let base_tid = Uuid::new_v4();
    clip.send(BusFrame::Clipboard(ClipboardMessage::FileRequest {
        transfer_id: base_tid,
        descriptor_ids: vec![
            "n17-d0".to_string(),
            "n17-d1".to_string(),
            "n17-d2".to_string(),
        ],
    }))
    .await
    .unwrap();
    let expected_ack_seq = ClipboardMessage::file_request_ack_seq(base_tid);
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(2), clip.recv())
            .await
            .unwrap(),
        Some(BusFrame::Clipboard(ClipboardMessage::Ack {
            seq,
            accepted: true,
            reason: None,
        })) if seq == expected_ack_seq
    ));

    // Mutate host filesystem BEFORE controller sends StartDownload:
    std::fs::remove_file(&vanished_path).unwrap();
    std::fs::remove_file(&dir_swapped_path).unwrap();
    std::fs::create_dir(&dir_swapped_path).unwrap();
    std::fs::remove_dir_all(&sentinel_sub_dir).unwrap();

    let sentinel_dir_str = sentinel_dir.to_string_lossy().into_owned();
    let base_dir_str = host_outside_base.path().to_string_lossy().into_owned();
    let recv_root_str = host_recv_root.path().to_string_lossy().into_owned();

    let assert_wire_reason_sanitized = |label: &str, reason: &str| {
        assert!(!reason.trim().is_empty(), "{label}: reason must be non-empty");
        assert!(
            !reason.contains(sentinel_component),
            "{label}: wire reason leaked sentinel host dir `{sentinel_component}`: {reason}"
        );
        assert!(
            !reason.contains(sentinel_sub_component),
            "{label}: wire reason leaked sentinel subdir `{sentinel_sub_component}`: {reason}"
        );
        assert!(
            !reason.contains(&sentinel_dir_str),
            "{label}: wire reason leaked full sentinel parent path: {reason}"
        );
        assert!(
            !reason.contains(&base_dir_str),
            "{label}: wire reason leaked temp base dir path: {reason}"
        );
        assert!(
            !reason.contains(&recv_root_str),
            "{label}: wire reason leaked host recv_root path: {reason}"
        );
        assert!(
            !reason.contains(":\\") && !reason.contains("\\\\?\\") && !reason.contains('\\'),
            "{label}: wire reason leaked Windows absolute path / backslash: {reason}"
        );
        assert!(
            !reason.contains("(os error "),
            "{label}: wire reason leaked raw OS io::Error text: {reason}"
        );
        let lower = reason.to_ascii_lowercase();
        for unix_prefix in ["/users/", "/home/", "/tmp/", "/var/", "/private/"] {
            assert!(
                !lower.contains(unix_prefix),
                "{label}: wire reason leaked Unix host path prefix `{unix_prefix}`: {reason}"
            );
        }
    };

    let cases = [
        (
            "removed-outside-root-file",
            derive_clipboard_file_transfer_id(base_tid, 0),
            TransferSourceKind::ClipboardFile,
            "vanished_offer.bin",
            "clipboard",
        ),
        (
            "replaced-with-directory",
            derive_clipboard_file_transfer_id(base_tid, 1),
            TransferSourceKind::ClipboardFile,
            "swapped_dir_offer.bin",
            "clipboard",
        ),
        (
            "removed-parent-directory",
            derive_clipboard_file_transfer_id(base_tid, 2),
            TransferSourceKind::ClipboardFile,
            "parent_gone_offer.bin",
            "clipboard",
        ),
        (
            "missing-in-root-filemanager",
            Uuid::new_v4(),
            TransferSourceKind::FileManager,
            "does_not_exist_fm.bin",
            "",
        ),
    ];

    for (label, tid, source_kind, file_name, remote_dir) in cases {
        xfer.send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: tid,
            direction: TransferDirection::Download,
            source_kind,
            file_name: file_name.to_string(),
            remote_dir: remote_dir.to_string(),
            total_bytes: 0,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();

        match recv_transfer_msg(&mut xfer).await {
            TransferMessage::Accept {
                transfer_id,
                accepted: false,
                reason: Some(reason),
                ..
            } => {
                assert_eq!(transfer_id, tid);
                assert_wire_reason_sanitized(label, &reason);
            }
            other => panic!("{label}: expected rejected Accept with reason, got {other:?}"),
        }
    }

    server_handle.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn i09_multi_file_outside_root_clipboard_download_delivers_all_files_end_to_end() {
    use linkpulse_core::business::clipboard::{
        derive_clipboard_file_transfer_id, ClipboardSessionKey,
    };
    use linkpulse_core::business::file_transfer::TransferOwner;

    let _hol_bench_guard = HOL_BENCH_ISOLATION.read().await;
    let host_recv_root = TempTestDir::new("i09-multi-host-recv-root");
    let host_outside_a = TempTestDir::new("i09-multi-outside-a");
    let host_outside_b = TempTestDir::new("i09-multi-outside-b");
    let ctrl_recv_root = TempTestDir::new("i09-multi-ctrl-root");

    // Create 3 distinct files strictly OUTSIDE `host_recv_root` (spanning two outside directories).
    let file_specs = [
        (
            "multi-d0",
            "alpha_report.bin",
            host_outside_a.path().join("alpha_report.bin"),
            make_deterministic_payload(140 * 1024 + 13, 19),
        ),
        (
            "multi-d1",
            "beta_notes.txt",
            host_outside_a.path().join("beta_notes.txt"),
            make_deterministic_payload(75 * 1024 + 29, 47),
        ),
        (
            "multi-d2",
            "gamma_archive.dat",
            host_outside_b.path().join("gamma_archive.dat"),
            make_deterministic_payload(210 * 1024 + 7, 97),
        ),
    ];

    let mut offer_entries = Vec::with_capacity(file_specs.len());
    let mut expected_shas = Vec::with_capacity(file_specs.len());
    for (desc_id, name, path, payload) in &file_specs {
        assert!(
            !path.starts_with(host_recv_root.path()),
            "offered file `{name}` must reside strictly outside host_recv_root"
        );
        std::fs::write(path, payload).unwrap();
        let sha = sha256_hex(payload);
        offer_entries.push((
            ClipboardFileDescriptor {
                id: (*desc_id).to_string(),
                name: (*name).to_string(),
                size_bytes: payload.len() as u64,
                is_dir: false,
                sha256: Some(sha.clone()),
            },
            path.to_string_lossy().into_owned(),
        ));
        expected_shas.push(sha);
    }

    let host_id =
        generate_self_signed_identity("host-i09-multi", &["localhost", "127.0.0.1"]).unwrap();
    let ctrl_id =
        generate_self_signed_identity("ctrl-i09-multi", &["localhost", "127.0.0.1"]).unwrap();

    let host_cfg = TransferConfig::with_root(host_recv_root.path())
        .with_chunk_size(16 * 1024)
        .with_rate_limit(2 * 1024 * 1024, 64 * 1024)
        .with_max_concurrent_transfers(4);
    let host_transfer = Arc::new(FileTransferModule::with_config(host_cfg));
    let (host_clipboard, _mem_cb) = ClipboardModule::with_memory_backend("host-i09-multi");
    let host_clipboard = Arc::new(host_clipboard);

    let mut registry = BusinessRegistry::new();
    registry.register(Arc::clone(&host_transfer) as Arc<dyn BusinessModule>);
    registry.register(Arc::clone(&host_clipboard) as Arc<dyn BusinessModule>);

    let perm = full_p3_permissions();
    let server_handle = BusServer::new(
        BusServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            tls: BusTlsServerConfig {
                identity: host_id.clone(),
                require_client_auth: true,
            },
        },
        Arc::new(registry),
    )
    .with_authority(Arc::new(StaticAuthority::new(perm)))
    .with_host_capabilities(full_p3_capabilities())
    .with_transfer_sink(Arc::clone(&host_transfer.manager) as Arc<dyn TransferSink>)
    .start()
    .await
    .expect("start bus server for I09 multi-file");

    let route = prepared_loopback_route(server_handle.local_addr());
    let client = BusClient::connect_pinned(&route, &ctrl_id, &host_id.spki_sha256)
        .await
        .unwrap();
    let sid = Uuid::new_v4();
    let mut ctrl = client.open_stream(BusStreamKind::Control).await.unwrap();
    client
        .authorize_session(&mut ctrl, sid, None, perm)
        .await
        .unwrap();

    let mut clip = client.open_stream(BusStreamKind::Clipboard).await.unwrap();
    let mut xfer = client.open_stream(BusStreamKind::Transfer).await.unwrap();

    // 1. Host publishes all 3 outside-root files in ONE FileOffer.
    let clip_owner = ClipboardSessionKey::new(&ctrl_id.spki_sha256, sid);
    host_clipboard
        .publish_local_file_offer(&clip_owner, offer_entries)
        .expect("publish 3 outside-root local offers");

    let pushed = tokio::time::timeout(Duration::from_secs(2), clip.recv())
        .await
        .expect("timely 3-file FileOffer push")
        .expect("Clipboard stream open");
    match pushed {
        BusFrame::Clipboard(ClipboardMessage::FileOffer { files, .. }) => {
            assert_eq!(files.len(), 3);
            assert_eq!(files[0].id, "multi-d0");
            assert_eq!(files[1].id, "multi-d1");
            assert_eq!(files[2].id, "multi-d2");
        }
        other => panic!("expected 3-file FileOffer, got {other:?}"),
    }

    // 2. Controller sends ONE FileRequest referencing all 3 descriptors -> host queues all 3
    //    under deterministic `derive_clipboard_file_transfer_id(base_tid, 0..3)`.
    let base_tid = Uuid::new_v4();
    clip.send(BusFrame::Clipboard(ClipboardMessage::FileRequest {
        transfer_id: base_tid,
        descriptor_ids: vec![
            "multi-d0".to_string(),
            "multi-d1".to_string(),
            "multi-d2".to_string(),
        ],
    }))
    .await
    .unwrap();
    let expected_ack_seq = ClipboardMessage::file_request_ack_seq(base_tid);
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(2), clip.recv())
            .await
            .unwrap(),
        Some(BusFrame::Clipboard(ClipboardMessage::Ack {
            seq,
            accepted: true,
            reason: None,
        })) if seq == expected_ack_seq
    ));

    let owner = TransferOwner::new(&ctrl_id.spki_sha256, sid);
    for idx in 0..3 {
        let derived_tid = derive_clipboard_file_transfer_id(base_tid, idx);
        let queued = host_transfer
            .manager
            .get_item_for_owner(&owner, derived_tid)
            .expect("each derived transfer_id must be queued for authenticated owner");
        assert_eq!(queued.source_kind, TransferSourceKind::ClipboardFile);
        assert_eq!(queued.direction, TransferDirection::Download);
        assert_eq!(queued.state, TransferState::Pending);
    }

    // 3. Controller downloads ALL 3 files on the SAME authenticated session using the
    //    deterministic transfer IDs `derive_clipboard_file_transfer_id(base_tid, 0..3)`!
    let ctrl_mgr = TransferManager::with_root(ctrl_recv_root.path());
    let (_cancel_tx, mut cancel_rx) = watch::channel(false);

    for (idx, (_desc_id, name, _host_path, expected_payload)) in file_specs.iter().enumerate() {
        let derived_tid = derive_clipboard_file_transfer_id(base_tid, idx);
        let downloaded = ctrl_mgr
            .download_file(
                &mut xfer,
                TransferRequest {
                    transfer_id: derived_tid,
                    direction: TransferDirection::Download,
                    source_kind: TransferSourceKind::ClipboardFile,
                    local_path: format!("clipboard_batch/{name}"),
                    remote_dir: "clipboard".to_string(),
                    conflict_policy: ConflictPolicy::Overwrite,
                },
                name,
                &mut cancel_rx,
            )
            .await
            .unwrap_or_else(|err| {
                panic!("multi-file outside-root download idx={idx} ({name}) failed: {err}")
            });

        assert_eq!(downloaded.transfer_id, derived_tid);
        assert_eq!(downloaded.state, TransferState::Completed);
        assert_eq!(downloaded.source_kind, TransferSourceKind::ClipboardFile);
        assert_eq!(
            downloaded.sha256.as_deref(),
            Some(expected_shas[idx].as_str())
        );
        assert_eq!(
            downloaded.remote_path,
            format!("clipboard/{name}"),
            "wire path for idx={idx} must stay sanitized"
        );

        let saved_path = ctrl_recv_root
            .path()
            .join("clipboard_batch")
            .join(name);
        assert_eq!(std::fs::read(&saved_path).unwrap(), *expected_payload);
        assert_eq!(
            compute_file_sha256(&saved_path).await.unwrap(),
            expected_shas[idx]
        );
    }

    assert!(find_part_files(ctrl_recv_root.path()).is_empty());
    assert!(find_part_files(host_recv_root.path()).is_empty());

    server_handle.shutdown();
}
