use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::Engine as _;
use linkpulse_core::business::{build_default_registry, TerminalModule};
use linkpulse_core::foundation::bus::{BusClient, BusServer, BusServerConfig};
use linkpulse_core::foundation::context::{BusStream, BusinessContext, BusinessModule};
use linkpulse_core::foundation::tls::{generate_self_signed_identity, BusTlsServerConfig};
use linkpulse_core::foundation::{
    FoundationError, NoopTransferSink, SessionAuthDecision, SessionAuthRequest, SessionAuthority,
};
use linkpulse_core::{NoopRouteLease, PreparedRoute, RouteKind};
use linkpulse_proto::{
    BusEnvelope, BusFrame, BusStreamKind, CandidateType, ConnectionCandidate, HostCapabilities,
    SessionPermission, TerminalMessage, ToolPermission,
};
use tokio::sync::{mpsc, watch};
use uuid::Uuid;

fn make_context(
    effective_permissions: SessionPermission,
) -> (
    Arc<BusinessContext>,
    watch::Sender<bool>,
    mpsc::Receiver<BusEnvelope>,
) {
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let (event_tx, event_rx) = mpsc::channel(32);
    let ctx = Arc::new(BusinessContext {
        session_id: Uuid::new_v4(),
        attempt_id: Some(Uuid::new_v4()),
        peer_device_id: "test-controller".to_string(),
        peer_spki_sha256: "a".repeat(64),
        effective_permissions,
        host_capabilities: HostCapabilities::default(),
        cancel_rx,
        event_tx,
        transfer_sink: Arc::new(NoopTransferSink),
    });
    (ctx, cancel_tx, event_rx)
}

fn terminal_only_permissions() -> SessionPermission {
    // Explicitly disable video/view and input to prove Terminal works independently of media.
    SessionPermission {
        view: false,
        input: false,
        tools: ToolPermission {
            terminal: true,
            ..ToolPermission::none()
        },
    }
}

fn b64_encode(input: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(input.as_bytes())
}

fn b64_decode(input: &str) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD
        .decode(input)
        .expect("valid base64 output")
}

/// Strips ANSI CSI/OSC escape sequences so marker checks are resilient to ConPTY / PSReadLine VT codes.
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

/// Builds a shell command whose *evaluated* output (`expected_token`) does NOT literally appear
/// in the input command text — guaranteeing the shell actually executed the command rather than
/// merely echoing typed input.
fn evaluated_marker_command(shell: &str, lhs: u32, rhs: u32) -> (String, String) {
    let expected = format!("LP_EVAL_{}", lhs + rhs);
    let shell_lower = shell.to_ascii_lowercase();
    let cmd = if shell_lower.contains("powershell") || shell_lower.contains("pwsh") {
        format!("Write-Output (\"LP_EVAL_\" + ({lhs} + {rhs}))\r\n")
    } else if shell_lower.ends_with("cmd.exe") || shell_lower == "cmd" {
        format!("set /a LP_SUM={lhs}+{rhs} && call echo LP_EVAL_%LP_SUM%\r\n")
    } else {
        format!("printf 'LP_EVAL_%d\\n' $(({lhs} + {rhs}))\n")
    };
    assert!(
        !cmd.contains(&expected),
        "test bug: evaluated command must not contain expected token literally"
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

#[cfg(windows)]
fn is_process_in_any_job(pid: u32) -> bool {
    use std::ffi::c_void;

    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(
            dw_desired_access: u32,
            b_inherit_handle: i32,
            dw_process_id: u32,
        ) -> *mut c_void;
        fn IsProcessInJob(
            process_handle: *mut c_void,
            job_handle: *mut c_void,
            result: *mut i32,
        ) -> i32;
        fn CloseHandle(h_object: *mut c_void) -> i32;
    }

    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return false;
        }
        let mut in_job: i32 = 0;
        let ok = IsProcessInJob(handle, std::ptr::null_mut(), &mut in_job);
        CloseHandle(handle);
        ok != 0 && in_job != 0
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

async fn recv_terminal_msg(stream: &mut BusStream, timeout: Duration) -> TerminalMessage {
    let frame = tokio::time::timeout(timeout, stream.recv())
        .await
        .expect("timed out waiting for terminal frame")
        .expect("terminal stream closed unexpectedly");
    match frame {
        BusFrame::Terminal(msg) => msg,
        other => panic!("expected BusFrame::Terminal, got {other:?}"),
    }
}

async fn wait_for_output_marker(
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
            }))) => {
                if terminal_id != expected_tid {
                    continue;
                }
                raw_acc.extend_from_slice(&b64_decode(&data_b64));
                let cleaned = strip_ansi(&raw_acc);
                if cleaned.contains(marker) {
                    return cleaned;
                }
            }
            Ok(Some(BusFrame::Terminal(TerminalMessage::Error {
                terminal_id,
                message,
            }))) => {
                panic!("unexpected terminal Error for {terminal_id}: {message}");
            }
            Ok(Some(BusFrame::Terminal(TerminalMessage::Exited {
                terminal_id,
                exit_code,
                reason,
            }))) => {
                let cleaned = strip_ansi(&raw_acc);
                if cleaned.contains(marker) {
                    return cleaned;
                }
                panic!(
                    "terminal {terminal_id} exited early before marker `{marker}` appeared (code={exit_code:?}, reason={reason:?}); output so far: `{cleaned}`"
                );
            }
            Ok(Some(_)) => {}
            Ok(None) => {
                let cleaned = strip_ansi(&raw_acc);
                panic!("stream closed before marker `{marker}` appeared; output: `{cleaned}`");
            }
            Err(_) => break,
        }
    }
    let cleaned = strip_ansi(&raw_acc);
    panic!("timed out waiting for marker `{marker}`; output so far: `{cleaned}`");
}

async fn wait_for_exited(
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
                panic!("unexpected Error waiting for Exited: {message}");
            }
            Ok(Some(_)) => {}
            Ok(None) => panic!("stream closed before Exited frame arrived"),
            Err(_) => break,
        }
    }
    panic!("timed out waiting for TerminalMessage::Exited for {expected_tid}");
}

async fn wait_for_error_for_tid(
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
            Ok(Some(other)) => panic!("expected Error for {expected_tid}, got {other:?}"),
            Ok(None) => panic!("stream closed before Error arrived"),
            Err(_) => break,
        }
    }
    panic!("timed out waiting for TerminalMessage::Error for {expected_tid}");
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
        transport_name: "lan-direct-terminal-test",
        lease: Box::new(NoopRouteLease),
    }
}

struct StaticTerminalAuthority {
    max_permissions: SessionPermission,
    revoked: Mutex<Vec<String>>,
}

#[async_trait]
impl SessionAuthority for StaticTerminalAuthority {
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
            return Err(FoundationError::Revoked("revoked".to_string()));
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

#[tokio::test]
async fn unauthorized_without_terminal_permission_returns_unauthorized() {
    let module = TerminalModule::default();

    for perms in [
        SessionPermission::deny_all(),
        SessionPermission::view_only(),
        SessionPermission::control_only(),
    ] {
        let (ctx, _cancel_tx, _event_rx) = make_context(perms);
        let (_client_stream, server_stream) = BusStream::pair(BusStreamKind::Terminal, 32);

        let err = module
            .handle(ctx, server_stream)
            .await
            .expect_err("session without tools.terminal must be rejected");
        assert!(
            matches!(err, FoundationError::Unauthorized(_)),
            "expected FoundationError::Unauthorized for {perms:?}, got {err:?}"
        );
    }
}

#[tokio::test]
async fn real_local_pty_executes_command_and_resizes_without_video() {
    let module = Arc::new(TerminalModule::default());
    let (ctx, _cancel_tx, _event_rx) = make_context(terminal_only_permissions());
    let session_id = ctx.session_id;
    let (mut client_stream, server_stream) = BusStream::pair(BusStreamKind::Terminal, 64);

    let handle_task = tokio::spawn({
        let module = Arc::clone(&module);
        let ctx = Arc::clone(&ctx);
        async move { module.handle(ctx, server_stream).await }
    });

    let terminal_id = Uuid::new_v4();
    let cwd = std::env::temp_dir().to_string_lossy().into_owned();
    client_stream
        .send(BusFrame::Terminal(TerminalMessage::Open {
            terminal_id,
            cols: 100,
            rows: 30,
            shell: None,
            cwd: Some(cwd),
        }))
        .await
        .expect("send Open");

    let (shell, pid) = match recv_terminal_msg(&mut client_stream, Duration::from_secs(10)).await {
        TerminalMessage::Opened {
            terminal_id: tid,
            shell,
            pid,
        } => {
            assert_eq!(tid, terminal_id);
            assert!(!shell.trim().is_empty(), "resolved shell must be non-empty");
            (shell, pid.expect("spawned local PTY shell must report OS pid"))
        }
        other => panic!("expected Opened, got {other:?}"),
    };
    assert_eq!(module.active_terminals_for_session(session_id), 1);

    // Execute an evaluated expression whose expected output never appears literally in stdin.
    let (cmd_line, expected_marker) = evaluated_marker_command(&shell, 40_000, 8_191);
    client_stream
        .send(BusFrame::Terminal(TerminalMessage::Input {
            terminal_id,
            data_b64: b64_encode(&cmd_line),
        }))
        .await
        .expect("send Input");

    let output = wait_for_output_marker(
        &mut client_stream,
        terminal_id,
        &expected_marker,
        Duration::from_secs(15),
    )
    .await;
    assert!(output.contains(&expected_marker));

    // Valid Resize must succeed without emitting any Error frame.
    client_stream
        .send(BusFrame::Terminal(TerminalMessage::Resize {
            terminal_id,
            cols: 132,
            rows: 42,
        }))
        .await
        .expect("send Resize");

    let (cmd_after, expected_after) = evaluated_marker_command(&shell, 70_000, 1_234);
    client_stream
        .send(BusFrame::Terminal(TerminalMessage::Input {
            terminal_id,
            data_b64: b64_encode(&cmd_after),
        }))
        .await
        .expect("send Input after Resize");

    let output_after = wait_for_output_marker(
        &mut client_stream,
        terminal_id,
        &expected_after,
        Duration::from_secs(15),
    )
    .await;
    assert!(output_after.contains(&expected_after));

    // Out-of-range Resize must return TerminalMessage::Error without killing the terminal.
    client_stream
        .send(BusFrame::Terminal(TerminalMessage::Resize {
            terminal_id,
            cols: 0,
            rows: 42,
        }))
        .await
        .expect("send invalid Resize");
    let resize_err = wait_for_error_for_tid(&mut client_stream, terminal_id, Duration::from_secs(3)).await;
    assert!(!resize_err.is_empty());

    // Close terminal explicitly and verify Exited + process termination + quota reclamation.
    client_stream
        .send(BusFrame::Terminal(TerminalMessage::Close { terminal_id }))
        .await
        .expect("send Close");

    let (_code, reason, _tail) =
        wait_for_exited(&mut client_stream, terminal_id, Duration::from_secs(5)).await;
    assert_eq!(reason.as_deref(), Some("closed_by_client"));
    assert!(
        wait_for_process_exit(pid, Duration::from_secs(3)).await,
        "child PTY process pid={pid} must exit after Close"
    );
    assert_eq!(module.active_terminals_for_session(session_id), 0);

    drop(client_stream);
    let res = tokio::time::timeout(Duration::from_secs(3), handle_task)
        .await
        .expect("handle task must exit on stream close")
        .expect("handle task join");
    assert!(res.is_ok(), "expected clean Ok(()) on EOF, got {res:?}");
}

#[tokio::test]
async fn cancel_tx_forcibly_terminates_pty_process_tree_without_leak() {
    let module = Arc::new(TerminalModule::default());
    let (ctx, cancel_tx, _event_rx) = make_context(terminal_only_permissions());
    let session_id = ctx.session_id;
    let (mut client_stream, server_stream) = BusStream::pair(BusStreamKind::Terminal, 64);

    let handle_task = tokio::spawn({
        let module = Arc::clone(&module);
        let ctx = Arc::clone(&ctx);
        async move { module.handle(ctx, server_stream).await }
    });

    let terminal_id = Uuid::new_v4();
    client_stream
        .send(BusFrame::Terminal(TerminalMessage::Open {
            terminal_id,
            cols: 120,
            rows: 30,
            shell: None,
            cwd: None,
        }))
        .await
        .expect("send Open");

    let (shell, pid) = match recv_terminal_msg(&mut client_stream, Duration::from_secs(10)).await {
        TerminalMessage::Opened {
            terminal_id: tid,
            shell,
            pid,
        } => {
            assert_eq!(tid, terminal_id);
            (shell, pid.expect("spawned PTY shell must expose pid"))
        }
        other => panic!("expected Opened, got {other:?}"),
    };

    assert!(
        is_process_alive(pid),
        "spawned PTY shell pid={pid} should be alive before cancellation"
    );

    // Spawn a long-lived grandchild process inside the shell to verify whole process-tree kill.
    let spawn_grandchild_cmd = if cfg!(windows) {
        if shell.to_ascii_lowercase().contains("powershell")
            || shell.to_ascii_lowercase().contains("pwsh")
        {
            "$p=Start-Process cmd '/c ping -n 60 127.0.0.1' -PassThru -WindowStyle Hidden;Write-Output ('LP_G'+'PID_'+$p.Id+'_OK')\r\n"
        } else {
            "powershell -NoProfile -Command \"$p=Start-Process cmd '/c ping -n 60 127.0.0.1' -PassThru -WindowStyle Hidden;Write-Output ('LP_G'+'PID_'+$p.Id+'_OK')\"\r\n"
        }
    } else {
        "sleep 60 & printf 'LP_G%s_%s_OK\\n' PID \"$!\"\n"
    };
    client_stream
        .send(BusFrame::Terminal(TerminalMessage::Input {
            terminal_id,
            data_b64: b64_encode(spawn_grandchild_cmd),
        }))
        .await
        .expect("send grandchild spawn cmd");

    let deadline = Instant::now() + Duration::from_secs(15);
    let mut raw_acc = Vec::new();
    let grandchild_pid: u32 = loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(
            !remaining.is_zero(),
            "timed out waiting for grandchild pid output; output so far: `{}`",
            strip_ansi(&raw_acc)
        );
        match tokio::time::timeout(remaining, client_stream.recv()).await {
            Ok(Some(BusFrame::Terminal(TerminalMessage::Output {
                terminal_id: tid,
                data_b64,
            }))) if tid == terminal_id => {
                raw_acc.extend_from_slice(&b64_decode(&data_b64));
                let cleaned = strip_ansi(&raw_acc);
                if let Some(gpid) = cleaned.split("LP_GPID_").skip(1).find_map(|rest| {
                    let digits = rest.split("_OK").next()?;
                    if rest.contains("_OK") && !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()) {
                        digits.parse::<u32>().ok()
                    } else {
                        None
                    }
                }) {
                    break gpid;
                }
            }
            Ok(Some(BusFrame::Terminal(TerminalMessage::Error { message, .. }))) => {
                panic!("unexpected Error while spawning grandchild: {message}");
            }
            Ok(Some(_)) => {}
            Ok(None) => panic!(
                "stream closed before grandchild pid appeared; output: `{}`",
                strip_ansi(&raw_acc)
            ),
            Err(_) => panic!(
                "timed out waiting for grandchild pid; output: `{}`",
                strip_ansi(&raw_acc)
            ),
        }
    };

    assert!(
        is_process_alive(grandchild_pid),
        "grandchild process pid={grandchild_pid} should be alive before cancel_tx"
    );

    // Trigger session revocation / disconnect via cancel_tx.
    cancel_tx.send(true).expect("send cancel signal");

    let handle_res = tokio::time::timeout(Duration::from_secs(5), handle_task)
        .await
        .expect("TerminalModule::handle must terminate promptly on cancel_tx")
        .expect("handle task join");
    assert!(
        matches!(handle_res, Err(FoundationError::Revoked(_))),
        "expected FoundationError::Revoked on cancel_tx, got {handle_res:?}"
    );

    assert!(
        wait_for_process_exit(pid, Duration::from_secs(3)).await,
        "PTY child process pid={pid} leaked after cancel_tx revocation!"
    );
    assert!(
        wait_for_process_exit(grandchild_pid, Duration::from_secs(3)).await,
        "PTY grandchild process pid={grandchild_pid} leaked after cancel_tx revocation!"
    );
    assert_eq!(module.active_terminals_for_session(session_id), 0);
    assert_eq!(module.total_active_terminals(), 0);
}

#[tokio::test]
async fn stream_disconnect_cleans_up_active_pty_without_leak() {
    let module = Arc::new(TerminalModule::default());
    let (ctx, _cancel_tx, _event_rx) = make_context(terminal_only_permissions());
    let session_id = ctx.session_id;
    let (mut client_stream, server_stream) = BusStream::pair(BusStreamKind::Terminal, 64);

    let handle_task = tokio::spawn({
        let module = Arc::clone(&module);
        let ctx = Arc::clone(&ctx);
        async move { module.handle(ctx, server_stream).await }
    });

    let terminal_id = Uuid::new_v4();
    client_stream
        .send(BusFrame::Terminal(TerminalMessage::Open {
            terminal_id,
            cols: 80,
            rows: 24,
            shell: None,
            cwd: None,
        }))
        .await
        .unwrap();

    let pid = match recv_terminal_msg(&mut client_stream, Duration::from_secs(10)).await {
        TerminalMessage::Opened { pid, .. } => pid.expect("pid"),
        other => panic!("expected Opened, got {other:?}"),
    };
    assert!(is_process_alive(pid));

    // Abruptly drop client stream without sending Close.
    drop(client_stream);

    let res = tokio::time::timeout(Duration::from_secs(5), handle_task)
        .await
        .expect("handle must finish promptly when stream closes")
        .expect("join handle");
    assert!(res.is_ok(), "expected Ok(()) on clean EOF, got {res:?}");
    assert!(
        wait_for_process_exit(pid, Duration::from_secs(3)).await,
        "child PTY pid={pid} leaked after client stream drop"
    );
    assert_eq!(module.active_terminals_for_session(session_id), 0);
}

#[tokio::test]
async fn natural_shell_exit_emits_output_before_exited_and_reclaims_slot() {
    let module = Arc::new(TerminalModule::default());
    let (ctx, _cancel_tx, _event_rx) = make_context(terminal_only_permissions());
    let session_id = ctx.session_id;
    let (mut client_stream, server_stream) = BusStream::pair(BusStreamKind::Terminal, 64);

    let handle_task = tokio::spawn({
        let module = Arc::clone(&module);
        let ctx = Arc::clone(&ctx);
        async move { module.handle(ctx, server_stream).await }
    });

    // Explicitly select secondary shell (`cmd.exe` on Windows, `/bin/sh` on Unix).
    let explicit_shell = if cfg!(windows) { "cmd.exe" } else { "/bin/sh" };
    let terminal_id = Uuid::new_v4();
    client_stream
        .send(BusFrame::Terminal(TerminalMessage::Open {
            terminal_id,
            cols: 80,
            rows: 24,
            shell: Some(explicit_shell.to_string()),
            cwd: None,
        }))
        .await
        .unwrap();

    let (shell, pid) = match recv_terminal_msg(&mut client_stream, Duration::from_secs(10)).await {
        TerminalMessage::Opened {
            terminal_id: tid,
            shell,
            pid,
        } => {
            assert_eq!(tid, terminal_id);
            (shell, pid.expect("pid"))
        }
        other => panic!("expected Opened, got {other:?}"),
    };

    let (eval_cmd, expected) = evaluated_marker_command(&shell, 12_000, 345);
    let combined = if cfg!(windows) {
        format!("{eval_cmd}exit 0\r\n")
    } else {
        format!("{eval_cmd}exit 0\n")
    };
    client_stream
        .send(BusFrame::Terminal(TerminalMessage::Input {
            terminal_id,
            data_b64: b64_encode(&combined),
        }))
        .await
        .unwrap();

    let (exit_code, reason, accumulated_output) =
        wait_for_exited(&mut client_stream, terminal_id, Duration::from_secs(15)).await;
    assert_eq!(exit_code, Some(0));
    assert_eq!(reason, None);
    assert!(
        accumulated_output.contains(&expected),
        "output before Exited must contain evaluated marker `{expected}`; got `{accumulated_output}`"
    );
    assert!(wait_for_process_exit(pid, Duration::from_secs(3)).await);
    assert_eq!(module.active_terminals_for_session(session_id), 0);

    drop(client_stream);
    assert!(tokio::time::timeout(Duration::from_secs(3), handle_task)
        .await
        .unwrap()
        .unwrap()
        .is_ok());
}

#[tokio::test]
async fn per_session_concurrency_limit_and_security_validation_enforced() {
    let module = Arc::new(TerminalModule::with_max_terminals_per_session(2));
    let (ctx, _cancel_tx, _event_rx) = make_context(terminal_only_permissions());
    let session_id = ctx.session_id;
    let (mut client_stream, server_stream) = BusStream::pair(BusStreamKind::Terminal, 64);

    let handle_task = tokio::spawn({
        let module = Arc::clone(&module);
        let ctx = Arc::clone(&ctx);
        async move { module.handle(ctx, server_stream).await }
    });

    // 1. Invalid Open parameters must fail with TerminalMessage::Error and not consume quota.
    let bad_size_id = Uuid::new_v4();
    client_stream
        .send(BusFrame::Terminal(TerminalMessage::Open {
            terminal_id: bad_size_id,
            cols: 9999,
            rows: 24,
            shell: None,
            cwd: None,
        }))
        .await
        .unwrap();
    let _ = wait_for_error_for_tid(&mut client_stream, bad_size_id, Duration::from_secs(3)).await;

    let bad_cwd_id = Uuid::new_v4();
    let traversal_cwd = format!(
        "{}{}..",
        std::env::temp_dir().to_string_lossy(),
        std::path::MAIN_SEPARATOR
    );
    client_stream
        .send(BusFrame::Terminal(TerminalMessage::Open {
            terminal_id: bad_cwd_id,
            cols: 80,
            rows: 24,
            shell: None,
            cwd: Some(traversal_cwd),
        }))
        .await
        .unwrap();
    let _ = wait_for_error_for_tid(&mut client_stream, bad_cwd_id, Duration::from_secs(3)).await;

    let bad_shell_id = Uuid::new_v4();
    client_stream
        .send(BusFrame::Terminal(TerminalMessage::Open {
            terminal_id: bad_shell_id,
            cols: 80,
            rows: 24,
            shell: Some("sudo".to_string()),
            cwd: None,
        }))
        .await
        .unwrap();
    let _ = wait_for_error_for_tid(&mut client_stream, bad_shell_id, Duration::from_secs(3)).await;
    assert_eq!(module.active_terminals_for_session(session_id), 0);

    // 2. Open 2 terminals up to the per-session cap.
    let fast_shell = if cfg!(windows) {
        Some("cmd.exe".to_string())
    } else {
        Some("/bin/sh".to_string())
    };
    let t1 = Uuid::new_v4();
    let t2 = Uuid::new_v4();
    for tid in [t1, t2] {
        client_stream
            .send(BusFrame::Terminal(TerminalMessage::Open {
                terminal_id: tid,
                cols: 80,
                rows: 24,
                shell: fast_shell.clone(),
                cwd: None,
            }))
            .await
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let msg = recv_terminal_msg(&mut client_stream, deadline - Instant::now()).await;
            match msg {
                TerminalMessage::Opened { terminal_id, .. } if terminal_id == tid => break,
                TerminalMessage::Output { .. } => continue,
                other => panic!("expected Opened for {tid}, got {other:?}"),
            }
        }
    }
    assert_eq!(module.active_terminals_for_session(session_id), 2);

    // 3. 3rd concurrent terminal in same session MUST be rejected with Error.
    let t3 = Uuid::new_v4();
    client_stream
        .send(BusFrame::Terminal(TerminalMessage::Open {
            terminal_id: t3,
            cols: 80,
            rows: 24,
            shell: fast_shell.clone(),
            cwd: None,
        }))
        .await
        .unwrap();
    let cap_err = wait_for_error_for_tid(&mut client_stream, t3, Duration::from_secs(3)).await;
    assert!(
        cap_err.contains("上限"),
        "expected cap error message, got: {cap_err}"
    );
    assert_eq!(module.active_terminals_for_session(session_id), 2);

    // 4. Invalid Base64 input returns Error without terminating active terminals.
    client_stream
        .send(BusFrame::Terminal(TerminalMessage::Input {
            terminal_id: t1,
            data_b64: "!!!not-valid-base64!!!".to_string(),
        }))
        .await
        .unwrap();
    let _ = wait_for_error_for_tid(&mut client_stream, t1, Duration::from_secs(3)).await;

    // 5. Closing t1 frees a slot so t3 can now open cleanly.
    client_stream
        .send(BusFrame::Terminal(TerminalMessage::Close { terminal_id: t1 }))
        .await
        .unwrap();
    let _ = wait_for_exited(&mut client_stream, t1, Duration::from_secs(5)).await;
    assert_eq!(module.active_terminals_for_session(session_id), 1);

    client_stream
        .send(BusFrame::Terminal(TerminalMessage::Open {
            terminal_id: t3,
            cols: 80,
            rows: 24,
            shell: fast_shell,
            cwd: None,
        }))
        .await
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let msg = recv_terminal_msg(&mut client_stream, deadline - Instant::now()).await;
        match msg {
            TerminalMessage::Opened { terminal_id, .. } if terminal_id == t3 => break,
            TerminalMessage::Output { .. } => continue,
            other => panic!("expected Opened for {t3}, got {other:?}"),
        }
    }
    assert_eq!(module.active_terminals_for_session(session_id), 2);

    // Drop stream to tear down both remaining terminals cleanly.
    drop(client_stream);
    assert!(tokio::time::timeout(Duration::from_secs(5), handle_task)
        .await
        .unwrap()
        .unwrap()
        .is_ok());
    assert_eq!(module.total_active_terminals(), 0);
}

#[tokio::test]
async fn bus_48191_e2e_terminal_runs_independently_of_video_and_blocks_ungranted() {
    let host_id =
        generate_self_signed_identity("host-term-e2e", &["localhost", "127.0.0.1"]).unwrap();
    let client_id =
        generate_self_signed_identity("ctrl-term-e2e", &["localhost", "127.0.0.1"]).unwrap();

    // 1. Control-only session (no terminal tool permission) MUST be rejected with Unauthorized.
    let server_denied = BusServer::new(
        BusServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            tls: BusTlsServerConfig {
                identity: host_id.clone(),
                require_client_auth: true,
            },
        },
        Arc::new(build_default_registry()),
    )
    .with_authority(Arc::new(StaticTerminalAuthority {
        max_permissions: SessionPermission::control_only(),
        revoked: Mutex::new(Vec::new()),
    }))
    .start()
    .await
    .expect("start denied bus server");

    let client_denied = BusClient::connect_pinned(
        &prepared_loopback_route(server_denied.local_addr()),
        &client_id,
        &host_id.spki_sha256,
    )
    .await
    .expect("connect denied bus");
    let mut ctrl_denied = client_denied
        .open_stream(BusStreamKind::Control)
        .await
        .unwrap();
    client_denied
        .authorize_session(
            &mut ctrl_denied,
            Uuid::new_v4(),
            None,
            SessionPermission::control_only(),
        )
        .await
        .unwrap();
    let open_denied = client_denied.open_stream(BusStreamKind::Terminal).await;
    assert!(
        matches!(open_denied, Err(FoundationError::Unauthorized(_))),
        "expected Unauthorized on :48191 Terminal stream, got {open_denied:?}"
    );
    server_denied.shutdown();

    // 2. Terminal-only session (view=false, input=false, tools.terminal=true) MUST work over :48191.
    let server_ok = BusServer::new(
        BusServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            tls: BusTlsServerConfig {
                identity: host_id.clone(),
                require_client_auth: true,
            },
        },
        Arc::new(build_default_registry()),
    )
    .with_authority(Arc::new(StaticTerminalAuthority {
        max_permissions: terminal_only_permissions(),
        revoked: Mutex::new(Vec::new()),
    }))
    .start()
    .await
    .expect("start terminal-only bus server");

    let client_ok = BusClient::connect_pinned(
        &prepared_loopback_route(server_ok.local_addr()),
        &client_id,
        &host_id.spki_sha256,
    )
    .await
    .expect("connect terminal-only bus");
    let mut ctrl_ok = client_ok.open_stream(BusStreamKind::Control).await.unwrap();
    let session_id = Uuid::new_v4();
    client_ok
        .authorize_session(&mut ctrl_ok, session_id, None, terminal_only_permissions())
        .await
        .unwrap();

    let mut term_stream = client_ok
        .open_stream(BusStreamKind::Terminal)
        .await
        .expect("open :48191 Terminal stream without video");

    let tid = Uuid::new_v4();
    term_stream
        .send(BusFrame::Terminal(TerminalMessage::Open {
            terminal_id: tid,
            cols: 90,
            rows: 28,
            shell: None,
            cwd: None,
        }))
        .await
        .unwrap();

    let (shell, pid) = match recv_terminal_msg(&mut term_stream, Duration::from_secs(10)).await {
        TerminalMessage::Opened {
            terminal_id,
            shell,
            pid,
        } => {
            assert_eq!(terminal_id, tid);
            (shell, pid.expect("pid from :48191 Terminal Opened"))
        }
        other => panic!("expected Opened over :48191, got {other:?}"),
    };

    let (eval_cmd, marker) = evaluated_marker_command(&shell, 50_000, 9_999);
    term_stream
        .send(BusFrame::Terminal(TerminalMessage::Input {
            terminal_id: tid,
            data_b64: b64_encode(&eval_cmd),
        }))
        .await
        .unwrap();
    let out = wait_for_output_marker(&mut term_stream, tid, &marker, Duration::from_secs(15)).await;
    assert!(out.contains(&marker));

    term_stream
        .send(BusFrame::Terminal(TerminalMessage::Resize {
            terminal_id: tid,
            cols: 120,
            rows: 36,
        }))
        .await
        .unwrap();

    // Revoking the session on the BusServer must kill the child PTY process promptly.
    assert!(server_ok.revoke_session(session_id, "test_revoke").await);
    assert!(
        wait_for_process_exit(pid, Duration::from_secs(5)).await,
        "child PTY pid={pid} must exit after BusServer session revocation"
    );

    server_ok.shutdown();
}

#[tokio::test]
async fn close_kills_child_and_grandchild_under_mandatory_job_confinement_with_resize() {
    let module = Arc::new(TerminalModule::default());
    let (ctx, _cancel_tx, _event_rx) = make_context(terminal_only_permissions());
    let session_id = ctx.session_id;
    let (mut client_stream, server_stream) = BusStream::pair(BusStreamKind::Terminal, 64);

    let handle_task = tokio::spawn({
        let module = Arc::clone(&module);
        let ctx = Arc::clone(&ctx);
        async move { module.handle(ctx, server_stream).await }
    });

    let terminal_id = Uuid::new_v4();
    client_stream
        .send(BusFrame::Terminal(TerminalMessage::Open {
            terminal_id,
            cols: 96,
            rows: 28,
            shell: None,
            cwd: None,
        }))
        .await
        .expect("send Open");

    let (shell, pid) = match recv_terminal_msg(&mut client_stream, Duration::from_secs(10)).await {
        TerminalMessage::Opened {
            terminal_id: tid,
            shell,
            pid,
        } => {
            assert_eq!(tid, terminal_id);
            (shell, pid.expect("spawned PTY shell must expose pid"))
        }
        other => panic!("expected Opened, got {other:?}"),
    };

    assert!(is_process_alive(pid));
    #[cfg(windows)]
    assert!(
        is_process_in_any_job(pid),
        "Windows ConPTY shell pid={pid} MUST be confined inside a Job Object before execution"
    );

    // Execute an evaluated command, resize cleanly, and execute another evaluated command.
    let (cmd1, marker1) = evaluated_marker_command(&shell, 20_000, 4_321);
    client_stream
        .send(BusFrame::Terminal(TerminalMessage::Input {
            terminal_id,
            data_b64: b64_encode(&cmd1),
        }))
        .await
        .expect("send first command");
    let out1 =
        wait_for_output_marker(&mut client_stream, terminal_id, &marker1, Duration::from_secs(15))
            .await;
    assert!(out1.contains(&marker1));

    client_stream
        .send(BusFrame::Terminal(TerminalMessage::Resize {
            terminal_id,
            cols: 140,
            rows: 44,
        }))
        .await
        .expect("send Resize");

    let (cmd2, marker2) = evaluated_marker_command(&shell, 30_000, 5_678);
    client_stream
        .send(BusFrame::Terminal(TerminalMessage::Input {
            terminal_id,
            data_b64: b64_encode(&cmd2),
        }))
        .await
        .expect("send command after Resize");
    let out2 =
        wait_for_output_marker(&mut client_stream, terminal_id, &marker2, Duration::from_secs(15))
            .await;
    assert!(out2.contains(&marker2));

    // Spawn a long-lived grandchild process inside the confined ConPTY shell.
    let spawn_grandchild_cmd = if cfg!(windows) {
        if shell.to_ascii_lowercase().contains("powershell")
            || shell.to_ascii_lowercase().contains("pwsh")
        {
            "$p=Start-Process cmd '/c ping -n 60 127.0.0.1' -PassThru -WindowStyle Hidden;Write-Output ('LP_C'+'PID_'+$p.Id+'_OK')\r\n"
        } else {
            "powershell -NoProfile -Command \"$p=Start-Process cmd '/c ping -n 60 127.0.0.1' -PassThru -WindowStyle Hidden;Write-Output ('LP_C'+'PID_'+$p.Id+'_OK')\"\r\n"
        }
    } else {
        "sleep 60 & printf 'LP_C%s_%s_OK\\n' PID \"$!\"\n"
    };
    client_stream
        .send(BusFrame::Terminal(TerminalMessage::Input {
            terminal_id,
            data_b64: b64_encode(spawn_grandchild_cmd),
        }))
        .await
        .expect("send grandchild spawn cmd");

    let deadline = Instant::now() + Duration::from_secs(15);
    let mut raw_acc = Vec::new();
    let grandchild_pid: u32 = loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(
            !remaining.is_zero(),
            "timed out waiting for grandchild pid; output: `{}`",
            strip_ansi(&raw_acc)
        );
        match tokio::time::timeout(remaining, client_stream.recv()).await {
            Ok(Some(BusFrame::Terminal(TerminalMessage::Output {
                terminal_id: tid,
                data_b64,
            }))) if tid == terminal_id => {
                raw_acc.extend_from_slice(&b64_decode(&data_b64));
                let cleaned = strip_ansi(&raw_acc);
                if let Some(gpid) = cleaned.split("LP_CPID_").skip(1).find_map(|rest| {
                    let digits = rest.split("_OK").next()?;
                    if rest.contains("_OK")
                        && !digits.is_empty()
                        && digits.chars().all(|c| c.is_ascii_digit())
                    {
                        digits.parse::<u32>().ok()
                    } else {
                        None
                    }
                }) {
                    break gpid;
                }
            }
            Ok(Some(BusFrame::Terminal(TerminalMessage::Error { message, .. }))) => {
                panic!("unexpected Error: {message}");
            }
            Ok(Some(_)) => {}
            Ok(None) => panic!("stream closed before grandchild pid appeared"),
            Err(_) => panic!(
                "timed out waiting for grandchild pid; output: `{}`",
                strip_ansi(&raw_acc)
            ),
        }
    };

    assert!(is_process_alive(grandchild_pid));
    #[cfg(windows)]
    assert!(
        is_process_in_any_job(grandchild_pid),
        "grandchild process pid={grandchild_pid} MUST inherit mandatory Job Object confinement"
    );

    // Explicitly close the terminal and confirm BOTH child + grandchild are terminated cleanly.
    client_stream
        .send(BusFrame::Terminal(TerminalMessage::Close { terminal_id }))
        .await
        .expect("send Close");

    let (_code, reason, _tail) =
        wait_for_exited(&mut client_stream, terminal_id, Duration::from_secs(5)).await;
    assert_eq!(reason.as_deref(), Some("closed_by_client"));

    assert!(
        wait_for_process_exit(pid, Duration::from_secs(3)).await,
        "child PTY pid={pid} leaked after Close"
    );
    assert!(
        wait_for_process_exit(grandchild_pid, Duration::from_secs(3)).await,
        "grandchild pid={grandchild_pid} leaked after Close"
    );
    assert_eq!(module.active_terminals_for_session(session_id), 0);

    drop(client_stream);
    let res = tokio::time::timeout(Duration::from_secs(3), handle_task)
        .await
        .expect("handle must finish promptly")
        .expect("join handle");
    assert!(res.is_ok(), "expected clean Ok(()), got {res:?}");
}
