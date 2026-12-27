//! Windows Named Pipe (`\\.\pipe\LinkPulse.HostCtrl`) JSON-RPC 2.0 transport and
//! complete 12-method `HOST_CONTRACT_VERSION = 1` dispatcher.
//!
//! Security model (`P0-4`):
//! - Server enforces a protected DACL + Mandatory Integrity Label
//!   `D:P(D;;GA;;;AN)(D;;GA;;;AC)(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)S:(ML;;NW;;;ME)`
//!   (`SYSTEM`, Built-in Administrators, local Interactive Users at Medium+ integrity only;
//!   explicitly denying Anonymous, AppContainer, and Low/Untrusted integrity callers) together
//!   with `PIPE_REJECT_REMOTE_CLIENTS`.
//! - Every accepted Named Pipe client is additionally verified via Win32 token inspection
//!   (`GetNamedPipeClientProcessId` -> `OpenProcessToken` -> `TokenIntegrityLevel >= Medium`
//!   and `TokenIsAppContainer == 0`), failing closed if inspection fails.
//! - All JSON-RPC reads are strictly bounded via `AsyncReadExt::take((MAX_RPC_FRAME_BYTES + 1) as u64)`,
//!   enforced with a per-read timeout (`RPC_READ_TIMEOUT`, default 5s), and gated by a
//!   `tokio::sync::Semaphore` (`MAX_CONCURRENT_PIPE_CONNECTIONS`, default 16) to eliminate OOM
//!   and slowloris DoS against the `LocalSystem` service.
//! - `host.input.send_sas` loads `sas.dll` strictly via `LoadLibraryExW(..., LOAD_LIBRARY_SEARCH_SYSTEM32)`
//!   to prevent DLL search-order hijacking.

use std::{sync::Arc, time::Duration};

use linkpulse_core::{
    host_control::rpc_methods, HostControlContract, HostControlError,
};
use linkpulse_proto::{LinkPulsePermission, PermissionKind};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    sync::{watch, Semaphore},
};

/// Frozen Windows Named Pipe path for `LinkPulseService` IPC (`Plan 00 §4.2`).
pub const HOST_CTRL_PIPE_NAME: &str = r"\\.\pipe\LinkPulse.HostCtrl";

/// Strict protected SDDL allowing only LocalSystem (`SY`), Administrators (`BA`), and local
/// Interactive Users (`IU`) at Medium Integrity or higher (`S:(ML;;NW;;;ME)`), while explicitly
/// denying Anonymous (`AN`) and All Application Packages / AppContainer (`AC`) callers.
pub const HOST_CTRL_PIPE_SDDL: &str =
    "D:P(D;;GA;;;AN)(D;;GA;;;AC)(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)S:(ML;;NW;;;ME)";

/// Maximum allowed JSON-RPC frame size in bytes (bounded read via `AsyncReadExt::take`).
pub const MAX_RPC_FRAME_BYTES: usize = 1024 * 1024;
/// Per-request read timeout on the Named Pipe server to prevent slowloris / idle stalling.
pub const RPC_READ_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum concurrent Named Pipe RPC connections handled by `LinkPulseService`.
pub const MAX_CONCURRENT_PIPE_CONNECTIONS: usize = 16;
/// Minimum required Windows Mandatory Integrity Level RID (`SECURITY_MANDATORY_MEDIUM_RID`).
pub const SECURITY_MANDATORY_MEDIUM_RID: u32 = 0x2000;

const JSONRPC_VERSION: &str = "2.0";
#[cfg(target_os = "windows")]
const PIPE_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const RPC_IO_TIMEOUT: Duration = Duration::from_secs(20);

pub const RPC_ERR_PARSE: i32 = -32700;
pub const RPC_ERR_INVALID_REQUEST: i32 = -32600;
pub const RPC_ERR_METHOD_NOT_FOUND: i32 = -32601;
pub const RPC_ERR_INVALID_PARAMS: i32 = -32602;
pub const RPC_ERR_INTERNAL: i32 = -32000;
pub const RPC_ERR_UNSUPPORTED: i32 = -32001;
pub const RPC_ERR_UNAVAILABLE: i32 = -32002;
pub const RPC_ERR_PERMISSION_DENIED: i32 = -32003;
pub const RPC_ERR_ENGINE_NOT_RUNNING: i32 = -32004;
pub const RPC_ERR_CLIENT_NOT_FOUND: i32 = -32005;
pub const RPC_ERR_IPC: i32 = -32006;

/// JSON-RPC 2.0 request envelope sent over `\\.\pipe\LinkPulse.HostCtrl`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    #[serde(default)]
    pub id: Value,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

impl JsonRpcRequest {
    pub fn new(id: Value, method: impl Into<String>, params: Value) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_string(),
            id,
            method: method.into(),
            params,
        }
    }
}

/// JSON-RPC 2.0 error object.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcError {
    pub code: i32,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

/// JSON-RPC 2.0 response envelope returned over `\\.\pipe\LinkPulse.HostCtrl`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    pub id: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

impl JsonRpcResponse {
    pub fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_string(),
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn error(id: Value, code: i32, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_string(),
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
                data: None,
            }),
        }
    }

    pub fn from_host_error(id: Value, err: HostControlError) -> Self {
        let (code, message) = match err {
            HostControlError::Unsupported => (RPC_ERR_UNSUPPORTED, err.to_string()),
            HostControlError::Unavailable(msg) => (RPC_ERR_UNAVAILABLE, msg),
            HostControlError::PermissionDenied(msg) => (RPC_ERR_PERMISSION_DENIED, msg),
            HostControlError::InvalidRequest(msg) => (RPC_ERR_INVALID_PARAMS, msg),
            HostControlError::EngineNotRunning => (RPC_ERR_ENGINE_NOT_RUNNING, err.to_string()),
            HostControlError::ClientNotFound(uuid) => (RPC_ERR_CLIENT_NOT_FOUND, uuid),
            HostControlError::Ipc(msg) => (RPC_ERR_IPC, msg),
            HostControlError::Internal(msg) => (RPC_ERR_INTERNAL, msg),
        };
        Self::error(id, code, message)
    }

    pub fn into_result<R: DeserializeOwned>(self) -> Result<R, HostControlError> {
        if let Some(err) = self.error {
            return Err(match err.code {
                RPC_ERR_UNSUPPORTED | RPC_ERR_METHOD_NOT_FOUND => HostControlError::Unsupported,
                RPC_ERR_UNAVAILABLE => HostControlError::Unavailable(err.message),
                RPC_ERR_PERMISSION_DENIED => HostControlError::PermissionDenied(err.message),
                RPC_ERR_INVALID_PARAMS | RPC_ERR_INVALID_REQUEST => {
                    HostControlError::InvalidRequest(err.message)
                }
                RPC_ERR_ENGINE_NOT_RUNNING => HostControlError::EngineNotRunning,
                RPC_ERR_CLIENT_NOT_FOUND => HostControlError::ClientNotFound(err.message),
                RPC_ERR_IPC => HostControlError::Ipc(err.message),
                _ => HostControlError::Internal(err.message),
            });
        }

        let val = self.result.unwrap_or(Value::Null);
        serde_json::from_value(val).map_err(|err| {
            HostControlError::Ipc(format!("反序列化 JSON-RPC 响应负载失败: {err}"))
        })
    }
}

#[derive(Deserialize)]
struct ProbeParams {
    #[serde(default)]
    allow_remote: bool,
}

#[derive(Deserialize)]
struct SetAllowRemoteParams {
    allow: bool,
}

#[derive(Deserialize)]
struct IssueOtpParams {
    client_name: String,
}

#[derive(Deserialize)]
struct SubmitPinParams {
    pin: String,
    client_name: String,
}

#[derive(Deserialize)]
struct UpdateClientPermissionParams {
    uuid: String,
    #[serde(alias = "perm")]
    permission: LinkPulsePermission,
    #[serde(default, alias = "always_vdisp")]
    always_use_virtual_display: bool,
}

#[derive(Deserialize)]
struct ClientUuidParams {
    uuid: String,
}

#[derive(Deserialize)]
struct DisconnectSessionParams {
    #[serde(default)]
    uuid: Option<String>,
}

#[derive(Deserialize)]
struct OpenPermissionSettingsParams {
    kind: PermissionKind,
}

/// Dispatches a JSON-RPC 2.0 request across all 12 frozen `HOST_CONTRACT_VERSION = 1` methods.
pub async fn dispatch_rpc_request(
    handler: &dyn HostControlContract,
    req: JsonRpcRequest,
) -> JsonRpcResponse {
    let id = req.id;
    if req.jsonrpc != JSONRPC_VERSION {
        return JsonRpcResponse::error(id, RPC_ERR_INVALID_REQUEST, "jsonrpc must be \"2.0\"");
    }

    match req.method.as_str() {
        rpc_methods::GET_STATUS => encode_rpc_result(id, handler.status().await),
        rpc_methods::PROBE => match serde_json::from_value::<ProbeParams>(req.params) {
            Ok(p) => encode_rpc_result(id, handler.probe(p.allow_remote).await),
            Err(err) => JsonRpcResponse::error(id, RPC_ERR_INVALID_PARAMS, err.to_string()),
        },
        rpc_methods::SET_ALLOW_REMOTE => {
            match serde_json::from_value::<SetAllowRemoteParams>(req.params) {
                Ok(p) => encode_rpc_result(id, handler.set_allow_remote(p.allow).await),
                Err(err) => JsonRpcResponse::error(id, RPC_ERR_INVALID_PARAMS, err.to_string()),
            }
        }
        rpc_methods::ISSUE_OTP => match serde_json::from_value::<IssueOtpParams>(req.params) {
            Ok(p) => encode_rpc_result(id, handler.issue_engine_otp(&p.client_name).await),
            Err(err) => JsonRpcResponse::error(id, RPC_ERR_INVALID_PARAMS, err.to_string()),
        },
        rpc_methods::SUBMIT_PIN => match serde_json::from_value::<SubmitPinParams>(req.params) {
            Ok(p) => encode_rpc_unit(id, handler.submit_engine_pin(&p.pin, &p.client_name).await),
            Err(err) => JsonRpcResponse::error(id, RPC_ERR_INVALID_PARAMS, err.to_string()),
        },
        rpc_methods::LIST_CLIENTS => encode_rpc_result(id, handler.list_clients().await),
        rpc_methods::UPDATE_CLIENT_PERMISSION => {
            match serde_json::from_value::<UpdateClientPermissionParams>(req.params) {
                Ok(p) => encode_rpc_unit(
                    id,
                    handler
                        .update_client_permission(
                            &p.uuid,
                            p.permission,
                            p.always_use_virtual_display,
                        )
                        .await,
                ),
                Err(err) => JsonRpcResponse::error(id, RPC_ERR_INVALID_PARAMS, err.to_string()),
            }
        }
        rpc_methods::REVOKE_CLIENT => match serde_json::from_value::<ClientUuidParams>(req.params) {
            Ok(p) => encode_rpc_unit(id, handler.revoke_client(&p.uuid).await),
            Err(err) => JsonRpcResponse::error(id, RPC_ERR_INVALID_PARAMS, err.to_string()),
        },
        rpc_methods::DISCONNECT_SESSION => {
            let parsed = if req.params.is_null() {
                Ok(DisconnectSessionParams { uuid: None })
            } else {
                serde_json::from_value::<DisconnectSessionParams>(req.params)
            };
            match parsed {
                Ok(p) => encode_rpc_unit(id, handler.disconnect_session(p.uuid.as_deref()).await),
                Err(err) => JsonRpcResponse::error(id, RPC_ERR_INVALID_PARAMS, err.to_string()),
            }
        }
        rpc_methods::SEND_SAS => encode_rpc_unit(id, handler.send_sas().await),
        rpc_methods::OPEN_PERMISSION_SETTINGS => {
            match serde_json::from_value::<OpenPermissionSettingsParams>(req.params) {
                Ok(p) => encode_rpc_unit(id, handler.open_permission_settings(p.kind).await),
                Err(err) => JsonRpcResponse::error(id, RPC_ERR_INVALID_PARAMS, err.to_string()),
            }
        }
        rpc_methods::SHUTDOWN => encode_rpc_unit(id, handler.shutdown().await),
        unknown => JsonRpcResponse::error(
            id,
            RPC_ERR_METHOD_NOT_FOUND,
            format!("unknown host control method: {unknown}"),
        ),
    }
}

fn encode_rpc_result<T: Serialize>(
    id: Value,
    res: Result<T, HostControlError>,
) -> JsonRpcResponse {
    match res {
        Ok(val) => match serde_json::to_value(val) {
            Ok(json_val) => JsonRpcResponse::ok(id, json_val),
            Err(err) => JsonRpcResponse::error(id, RPC_ERR_INTERNAL, err.to_string()),
        },
        Err(err) => JsonRpcResponse::from_host_error(id, err),
    }
}

fn encode_rpc_unit(id: Value, res: Result<(), HostControlError>) -> JsonRpcResponse {
    match res {
        Ok(()) => JsonRpcResponse::ok(id, json!({ "ok": true })),
        Err(err) => JsonRpcResponse::from_host_error(id, err),
    }
}

/// Injects `Ctrl+Alt+Del` Secure Attention Sequence on Windows via dynamic `sas.dll::SendSAS(FALSE)`.
///
/// Requires `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\SoftwareSASGeneration = 1`
/// (or `3`) and `LocalSystem` / service privileges.
pub fn inject_sas_ctrl_alt_del() -> Result<(), HostControlError> {
    #[cfg(not(target_os = "windows"))]
    {
        Err(HostControlError::Unsupported)
    }

    #[cfg(target_os = "windows")]
    {
        use windows::core::{BOOL, PCSTR, PCWSTR};
        use windows::Win32::Foundation::{FreeLibrary, FALSE, HMODULE};
        use windows::Win32::System::LibraryLoader::{
            GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
        };

        let dll_wide: Vec<u16> = "sas.dll".encode_utf16().chain(std::iter::once(0)).collect();
        let module = unsafe {
            LoadLibraryExW(
                PCWSTR(dll_wide.as_ptr()),
                None,
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        }
        .map_err(|err| {
            HostControlError::Unavailable(format!("从 System32 安全加载 sas.dll 失败: {err}"))
        })?;

        struct ModuleGuard(HMODULE);
        impl Drop for ModuleGuard {
            fn drop(&mut self) {
                if !self.0.is_invalid() {
                    unsafe {
                        let _ = FreeLibrary(self.0);
                    }
                }
            }
        }
        let _guard = ModuleGuard(module);

        let proc = unsafe { GetProcAddress(module, PCSTR(b"SendSAS\0".as_ptr())) }.ok_or_else(
            || HostControlError::Unavailable("sas.dll 未导出 SendSAS 入口".to_string()),
        )?;

        // SAFETY: `sas.dll::SendSAS` has signature `VOID WINAPI SendSAS(BOOL AsUser)`.
        // Passing `FALSE` instructs Windows to inject SAS from the Session 0 LocalSystem service.
        let send_sas: unsafe extern "system" fn(BOOL) = unsafe { std::mem::transmute(proc) };
        unsafe { send_sas(FALSE) };
        Ok(())
    }
}

/// Evaluates whether a Windows client token satisfies the `LinkPulseService` Named Pipe policy.
///
/// Rejects AppContainer sandboxes and any process running below Medium Integrity Level (`0x2000`).
pub fn verify_client_integrity_policy(
    integrity_rid: u32,
    is_app_container: bool,
) -> Result<(), HostControlError> {
    if is_app_container {
        return Err(HostControlError::PermissionDenied(
            "拒绝 AppContainer 沙箱进程连接 LinkPulseService Named Pipe".to_string(),
        ));
    }
    if integrity_rid < SECURITY_MANDATORY_MEDIUM_RID {
        return Err(HostControlError::PermissionDenied(format!(
            "拒绝低完整性进程 (IL=0x{integrity_rid:04x} < 0x{SECURITY_MANDATORY_MEDIUM_RID:04x}) 连接 LinkPulseService Named Pipe"
        )));
    }
    Ok(())
}

#[derive(Debug)]
enum BoundedLineRead {
    Eof,
    Line(String),
}

#[derive(Debug)]
enum BoundedReadError {
    Timeout,
    FrameTooLarge,
    InvalidUtf8(std::string::FromUtf8Error),
    Io(std::io::Error),
}

/// Reads a single newline-delimited UTF-8 frame with a hard byte bound via `AsyncReadExt::take`
/// and a hard wall-clock timeout, eliminating unbounded memory growth (OOM DoS).
async fn read_bounded_line<R>(
    reader: &mut BufReader<R>,
    max_bytes: usize,
    timeout: Duration,
) -> Result<BoundedLineRead, BoundedReadError>
where
    R: AsyncRead + Unpin,
{
    let mut buf = Vec::new();
    let limit = (max_bytes as u64).saturating_add(1);

    let read_res = tokio::time::timeout(timeout, async {
        let mut limited = reader.take(limit);
        limited.read_until(b'\n', &mut buf).await
    })
    .await
    .map_err(|_| BoundedReadError::Timeout)?;

    let bytes_read = read_res.map_err(BoundedReadError::Io)?;
    if bytes_read == 0 {
        return Ok(BoundedLineRead::Eof);
    }
    if buf.len() > max_bytes {
        return Err(BoundedReadError::FrameTooLarge);
    }
    let text = String::from_utf8(buf).map_err(BoundedReadError::InvalidUtf8)?;
    Ok(BoundedLineRead::Line(text))
}

/// Serves newline-delimited JSON-RPC 2.0 requests on any bidirectional async stream using
/// default bounded frame size ([`MAX_RPC_FRAME_BYTES`]) and read timeout ([`RPC_READ_TIMEOUT`]).
pub async fn serve_rpc_stream<S>(stream: S, handler: Arc<dyn HostControlContract>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    serve_rpc_stream_with_limits(stream, handler, MAX_RPC_FRAME_BYTES, RPC_READ_TIMEOUT).await;
}

/// Serves newline-delimited JSON-RPC 2.0 requests with explicit frame-size and read-timeout bounds.
pub async fn serve_rpc_stream_with_limits<S>(
    stream: S,
    handler: Arc<dyn HostControlContract>,
    max_frame_bytes: usize,
    read_timeout: Duration,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = BufReader::new(read_half);

    loop {
        match read_bounded_line(&mut reader, max_frame_bytes, read_timeout).await {
            Ok(BoundedLineRead::Eof) => break,
            Ok(BoundedLineRead::Line(line)) => {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let resp = match serde_json::from_str::<JsonRpcRequest>(trimmed) {
                    Ok(req) => dispatch_rpc_request(handler.as_ref(), req).await,
                    Err(err) => JsonRpcResponse::error(
                        Value::Null,
                        RPC_ERR_PARSE,
                        format!("invalid JSON-RPC 2.0 request: {err}"),
                    ),
                };
                if write_json_line(&mut write_half, &resp).await.is_err() {
                    break;
                }
            }
            Err(BoundedReadError::FrameTooLarge) => {
                let resp = JsonRpcResponse::error(
                    Value::Null,
                    RPC_ERR_INVALID_REQUEST,
                    "RPC frame exceeds maximum allowed size",
                );
                let _ = write_json_line(&mut write_half, &resp).await;
                break;
            }
            Err(BoundedReadError::InvalidUtf8(err)) => {
                let resp = JsonRpcResponse::error(
                    Value::Null,
                    RPC_ERR_PARSE,
                    format!("invalid UTF-8 in JSON-RPC frame: {err}"),
                );
                let _ = write_json_line(&mut write_half, &resp).await;
                break;
            }
            Err(BoundedReadError::Timeout) => {
                tracing::debug!(
                    timeout_ms = read_timeout.as_millis() as u64,
                    "Closing idle or stalled JSON-RPC stream after read timeout"
                );
                break;
            }
            Err(BoundedReadError::Io(_)) => break,
        }
    }
}

/// Sends a single JSON-RPC 2.0 request on `stream` and reads back the typed response.
pub async fn call_rpc_stream<S, R>(
    stream: &mut S,
    method: &str,
    params: Value,
) -> Result<R, HostControlError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    R: DeserializeOwned,
{
    let req = JsonRpcRequest::new(json!(1), method, params);
    write_json_line(stream, &req).await?;

    let mut reader = BufReader::new(stream);
    match read_bounded_line(&mut reader, MAX_RPC_FRAME_BYTES, RPC_IO_TIMEOUT).await {
        Ok(BoundedLineRead::Eof) => Err(HostControlError::Ipc(format!(
            "RPC 方法 {method} 对端提前关闭连接"
        ))),
        Ok(BoundedLineRead::Line(line)) => {
            let resp: JsonRpcResponse = serde_json::from_str(line.trim()).map_err(|err| {
                HostControlError::Ipc(format!("解析 RPC 响应 JSON 失败 ({method}): {err}"))
            })?;
            resp.into_result()
        }
        Err(BoundedReadError::Timeout) => {
            Err(HostControlError::Ipc(format!("RPC 方法 {method} 响应超时")))
        }
        Err(BoundedReadError::FrameTooLarge) => Err(HostControlError::Ipc(format!(
            "RPC 方法 {method} 响应超出最大帧长度"
        ))),
        Err(BoundedReadError::InvalidUtf8(err)) => Err(HostControlError::Ipc(format!(
            "RPC 方法 {method} 响应包含非法 UTF-8: {err}"
        ))),
        Err(BoundedReadError::Io(err)) => Err(HostControlError::Ipc(format!(
            "读取 RPC 响应失败 ({method}): {err}"
        ))),
    }
}

async fn write_json_line<W, T>(writer: &mut W, payload: &T) -> Result<(), HostControlError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let mut serialized = serde_json::to_vec(payload)
        .map_err(|err| HostControlError::Internal(format!("序列化 JSON-RPC 失败: {err}")))?;
    serialized.push(b'\n');
    tokio::time::timeout(RPC_IO_TIMEOUT, writer.write_all(&serialized))
        .await
        .map_err(|_| HostControlError::Ipc("写入 JSON-RPC 帧超时".to_string()))?
        .map_err(|err| HostControlError::Ipc(format!("写入 JSON-RPC 帧失败: {err}")))?;
    writer
        .flush()
        .await
        .map_err(|err| HostControlError::Ipc(format!("刷新 JSON-RPC 管道失败: {err}")))?;
    Ok(())
}

/// Starts the Windows Named Pipe JSON-RPC 2.0 server using the frozen strict SDDL
/// (`HOST_CTRL_PIPE_SDDL`) and default concurrency/read limits.
pub async fn serve_named_pipe(
    pipe_name: String,
    handler: Arc<dyn HostControlContract>,
    shutdown: watch::Receiver<bool>,
) -> Result<(), HostControlError> {
    serve_named_pipe_with_sddl(pipe_name, HOST_CTRL_PIPE_SDDL.to_string(), handler, shutdown).await
}

/// Starts the Windows Named Pipe JSON-RPC 2.0 server with an explicit SDDL string and default
/// concurrency/read limits (`MAX_CONCURRENT_PIPE_CONNECTIONS`, `RPC_READ_TIMEOUT`).
pub async fn serve_named_pipe_with_sddl(
    pipe_name: String,
    sddl: String,
    handler: Arc<dyn HostControlContract>,
    shutdown: watch::Receiver<bool>,
) -> Result<(), HostControlError> {
    serve_named_pipe_with_options(
        pipe_name,
        sddl,
        handler,
        shutdown,
        MAX_CONCURRENT_PIPE_CONNECTIONS,
        MAX_RPC_FRAME_BYTES,
        RPC_READ_TIMEOUT,
    )
    .await
}

/// Starts the Windows Named Pipe JSON-RPC 2.0 server with explicit SDDL, concurrency limit,
/// maximum frame size, and per-request read timeout.
#[cfg(target_os = "windows")]
pub async fn serve_named_pipe_with_options(
    pipe_name: String,
    sddl: String,
    handler: Arc<dyn HostControlContract>,
    mut shutdown: watch::Receiver<bool>,
    max_concurrent_connections: usize,
    max_frame_bytes: usize,
    read_timeout: Duration,
) -> Result<(), HostControlError> {
    let conn_semaphore = Arc::new(Semaphore::new(max_concurrent_connections.max(1)));
    let mut server = create_pipe_server_instance(&pipe_name, &sddl, true)?;
    tracing::info!(
        pipe = %pipe_name,
        max_connections = max_concurrent_connections.max(1),
        read_timeout_ms = read_timeout.as_millis() as u64,
        "Listening on LinkPulse Named Pipe JSON-RPC 2.0 server"
    );

    loop {
        if *shutdown.borrow() {
            break;
        }

        // Acquire a concurrency permit BEFORE accepting the next client so an attacker cannot
        // spawn unbounded tasks inside the LocalSystem service.
        let permit = tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
                continue;
            }
            permit_res = Arc::clone(&conn_semaphore).acquire_owned() => {
                match permit_res {
                    Ok(permit) => permit,
                    Err(_) => break,
                }
            }
        };

        tokio::select! {
            _ = shutdown.changed() => {
                drop(permit);
                if *shutdown.borrow() {
                    break;
                }
            }
            connect_res = server.connect() => {
                match connect_res {
                    Ok(()) => {
                        let connected = server;
                        // Create the next listening instance immediately so normal clients
                        // never observe ERROR_FILE_NOT_FOUND.
                        server = create_pipe_server_instance(&pipe_name, &sddl, false)?;
                        let conn_handler = Arc::clone(&handler);
                        let pipe_label = pipe_name.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            match verify_named_pipe_client(&connected) {
                                Ok(client_pid) => {
                                    tracing::debug!(
                                        pipe = %pipe_label,
                                        client_pid,
                                        "Accepted verified Named Pipe client"
                                    );
                                }
                                Err(err) => {
                                    tracing::warn!(
                                        pipe = %pipe_label,
                                        error = %err,
                                        "Rejected Named Pipe client failing token/integrity check"
                                    );
                                    let _ = connected.disconnect();
                                    return;
                                }
                            }
                            serve_rpc_stream_with_limits(
                                connected,
                                conn_handler,
                                max_frame_bytes,
                                read_timeout,
                            )
                            .await;
                        });
                    }
                    Err(err) => {
                        drop(permit);
                        tracing::warn!(pipe = %pipe_name, error = %err, "Named Pipe accept failed; recreating instance");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        server = create_pipe_server_instance(&pipe_name, &sddl, false)?;
                    }
                }
            }
        }
    }

    tracing::info!(pipe = %pipe_name, "LinkPulse Named Pipe server stopped");
    Ok(())
}

#[cfg(not(target_os = "windows"))]
pub async fn serve_named_pipe_with_options(
    _pipe_name: String,
    _sddl: String,
    _handler: Arc<dyn HostControlContract>,
    _shutdown: watch::Receiver<bool>,
    _max_concurrent_connections: usize,
    _max_frame_bytes: usize,
    _read_timeout: Duration,
) -> Result<(), HostControlError> {
    Err(HostControlError::Unsupported)
}

#[cfg(target_os = "windows")]
struct OwnedPipeWinHandle(windows::Win32::Foundation::HANDLE);

#[cfg(target_os = "windows")]
impl Drop for OwnedPipeWinHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = windows::Win32::Foundation::CloseHandle(self.0);
            }
        }
    }
}

#[cfg(target_os = "windows")]
fn inspect_process_token_integrity(
    process_handle: windows::Win32::Foundation::HANDLE,
) -> Result<(u32, bool), HostControlError> {
    use std::ffi::c_void;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Security::{
        GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, TokenIntegrityLevel,
        TokenIsAppContainer, TOKEN_MANDATORY_LABEL, TOKEN_QUERY,
    };
    use windows::Win32::System::Threading::OpenProcessToken;

    let mut token = HANDLE::default();
    unsafe { OpenProcessToken(process_handle, TOKEN_QUERY, &mut token) }.map_err(|err| {
        HostControlError::PermissionDenied(format!("OpenProcessToken 校验失败: {err}"))
    })?;
    let token_guard = OwnedPipeWinHandle(token);

    // 1. Check TokenIsAppContainer
    let mut is_app_container_raw: u32 = 0;
    let mut app_container_len: u32 = 0;
    unsafe {
        GetTokenInformation(
            token_guard.0,
            TokenIsAppContainer,
            Some(&mut is_app_container_raw as *mut u32 as *mut c_void),
            std::mem::size_of::<u32>() as u32,
            &mut app_container_len,
        )
    }
    .map_err(|err| {
        HostControlError::PermissionDenied(format!(
            "GetTokenInformation(TokenIsAppContainer) 失败: {err}"
        ))
    })?;

    // 2. Check TokenIntegrityLevel
    let mut needed: u32 = 0;
    let _ = unsafe {
        GetTokenInformation(
            token_guard.0,
            TokenIntegrityLevel,
            None,
            0,
            &mut needed,
        )
    };
    if needed < std::mem::size_of::<TOKEN_MANDATORY_LABEL>() as u32 {
        return Err(HostControlError::PermissionDenied(
            "无法查询客户端令牌完整性级别 (TokenIntegrityLevel 缓冲区长度无效)".to_string(),
        ));
    }

    let mut buf = vec![0u8; needed as usize];
    unsafe {
        GetTokenInformation(
            token_guard.0,
            TokenIntegrityLevel,
            Some(buf.as_mut_ptr() as *mut c_void),
            needed,
            &mut needed,
        )
    }
    .map_err(|err| {
        HostControlError::PermissionDenied(format!(
            "GetTokenInformation(TokenIntegrityLevel) 失败: {err}"
        ))
    })?;

    let label = unsafe { &*(buf.as_ptr() as *const TOKEN_MANDATORY_LABEL) };
    if label.Label.Sid.is_invalid() {
        return Err(HostControlError::PermissionDenied(
            "客户端令牌完整性 SID 无效".to_string(),
        ));
    }

    let sub_auth_count_ptr = unsafe { GetSidSubAuthorityCount(label.Label.Sid) };
    if sub_auth_count_ptr.is_null() {
        return Err(HostControlError::PermissionDenied(
            "无法读取客户端完整性 SID SubAuthorityCount".to_string(),
        ));
    }
    let sub_auth_count = unsafe { *sub_auth_count_ptr };
    if sub_auth_count == 0 {
        return Err(HostControlError::PermissionDenied(
            "客户端完整性 SID 缺少 SubAuthority".to_string(),
        ));
    }

    let rid_ptr = unsafe { GetSidSubAuthority(label.Label.Sid, (sub_auth_count - 1) as u32) };
    if rid_ptr.is_null() {
        return Err(HostControlError::PermissionDenied(
            "无法读取客户端完整性 RID".to_string(),
        ));
    }
    let integrity_rid = unsafe { *rid_ptr };
    Ok((integrity_rid, is_app_container_raw != 0))
}

#[cfg(target_os = "windows")]
fn verify_named_pipe_client(
    pipe: &tokio::net::windows::named_pipe::NamedPipeServer,
) -> Result<u32, HostControlError> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::Pipes::GetNamedPipeClientProcessId;
    use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};

    let pipe_handle = HANDLE(pipe.as_raw_handle());
    let mut client_pid: u32 = 0;
    unsafe { GetNamedPipeClientProcessId(pipe_handle, &mut client_pid) }.map_err(|err| {
        HostControlError::PermissionDenied(format!(
            "GetNamedPipeClientProcessId 失败，拒绝未知客户端: {err}"
        ))
    })?;
    if client_pid == 0 {
        return Err(HostControlError::PermissionDenied(
            "Named Pipe 客户端 PID 为 0，拒绝连接".to_string(),
        ));
    }

    let proc_handle =
        unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, client_pid) }.map_err(
            |err| {
                HostControlError::PermissionDenied(format!(
                    "OpenProcess(pid={client_pid}) 失败，拒绝未验证客户端: {err}"
                ))
            },
        )?;
    let proc_guard = OwnedPipeWinHandle(proc_handle);

    let (integrity_rid, is_app_container) = inspect_process_token_integrity(proc_guard.0)?;
    verify_client_integrity_policy(integrity_rid, is_app_container)?;
    Ok(client_pid)
}

#[cfg(target_os = "windows")]
struct OwnedSecurityDescriptor {
    sd: windows::Win32::Security::PSECURITY_DESCRIPTOR,
}

#[cfg(target_os = "windows")]
impl OwnedSecurityDescriptor {
    fn from_sddl(sddl: &str) -> Result<Self, HostControlError> {
        use windows::core::PCWSTR;
        use windows::Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
        };
        use windows::Win32::Security::PSECURITY_DESCRIPTOR;

        let wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
        let mut sd = PSECURITY_DESCRIPTOR::default();
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(wide.as_ptr()),
                SDDL_REVISION_1,
                &mut sd,
                None,
            )
        }
        .map_err(|err| {
            HostControlError::Internal(format!(
                "ConvertStringSecurityDescriptorToSecurityDescriptorW 失败: {err}"
            ))
        })?;
        Ok(Self { sd })
    }

    fn security_attributes(&self) -> windows::Win32::Security::SECURITY_ATTRIBUTES {
        use windows::Win32::Foundation::FALSE;
        use windows::Win32::Security::SECURITY_ATTRIBUTES;

        SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.sd.0,
            bInheritHandle: FALSE,
        }
    }
}

#[cfg(target_os = "windows")]
impl Drop for OwnedSecurityDescriptor {
    fn drop(&mut self) {
        if !self.sd.is_invalid() {
            unsafe {
                let _ = windows::Win32::Foundation::LocalFree(Some(
                    windows::Win32::Foundation::HLOCAL(self.sd.0),
                ));
            }
        }
    }
}

#[cfg(target_os = "windows")]
fn create_pipe_server_instance(
    pipe_name: &str,
    sddl: &str,
    first_instance: bool,
) -> Result<tokio::net::windows::named_pipe::NamedPipeServer, HostControlError> {
    use std::ffi::c_void;
    use tokio::net::windows::named_pipe::{PipeMode, ServerOptions};
    use windows::Win32::Security::SECURITY_ATTRIBUTES;

    let owned_sd = OwnedSecurityDescriptor::from_sddl(sddl)?;
    let mut sa = owned_sd.security_attributes();
    let mut opts = ServerOptions::new();
    opts.pipe_mode(PipeMode::Byte)
        .first_pipe_instance(first_instance)
        .reject_remote_clients(true);

    unsafe {
        opts.create_with_security_attributes_raw(
            pipe_name,
            &mut sa as *mut SECURITY_ATTRIBUTES as *mut c_void,
        )
    }
    .map_err(|err| HostControlError::Ipc(format!("创建 Named Pipe {pipe_name} 失败: {err}")))
}

/// Lightweight asynchronous JSON-RPC 2.0 client connecting to `\\.\pipe\LinkPulse.HostCtrl`.
#[derive(Debug, Clone)]
pub struct PipeRpcClient {
    pipe_name: String,
}

impl Default for PipeRpcClient {
    fn default() -> Self {
        Self::new(HOST_CTRL_PIPE_NAME)
    }
}

impl PipeRpcClient {
    pub fn new(pipe_name: impl Into<String>) -> Self {
        Self {
            pipe_name: pipe_name.into(),
        }
    }

    pub fn pipe_name(&self) -> &str {
        &self.pipe_name
    }

    /// Connects to the Windows Named Pipe, executes one JSON-RPC 2.0 call, and closes cleanly.
    pub async fn call<R: DeserializeOwned>(
        &self,
        method: &str,
        params: Value,
    ) -> Result<R, HostControlError> {
        #[cfg(not(target_os = "windows"))]
        {
            let _ = (method, params);
            Err(HostControlError::Unsupported)
        }

        #[cfg(target_os = "windows")]
        {
            use tokio::net::windows::named_pipe::ClientOptions;
            use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY};

            let deadline = tokio::time::Instant::now() + PIPE_CONNECT_TIMEOUT;
            let mut client = loop {
                match ClientOptions::new().open(&self.pipe_name) {
                    Ok(pipe) => break pipe,
                    Err(err)
                        if err.raw_os_error() == Some(ERROR_PIPE_BUSY.0 as i32)
                            && tokio::time::Instant::now() < deadline =>
                    {
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                    Err(err) if err.raw_os_error() == Some(ERROR_FILE_NOT_FOUND.0 as i32) => {
                        return Err(HostControlError::Unavailable(format!(
                            "LinkPulseService 尚未运行或 Named Pipe ({}) 不可达",
                            self.pipe_name
                        )));
                    }
                    Err(err) => {
                        return Err(HostControlError::Ipc(format!(
                            "连接 Named Pipe {} 失败: {err}",
                            self.pipe_name
                        )));
                    }
                }
            };

            call_rpc_stream(&mut client, method, params).await
        }
    }

    /// Convenience helper for RPC methods that return `{ "ok": true }`.
    pub async fn call_unit(&self, method: &str, params: Value) -> Result<(), HostControlError> {
        let _: Value = self.call(method, params).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_rpc_error_roundtrip_preserves_host_control_error_variants() {
        let cases = [
            (HostControlError::Unsupported, RPC_ERR_UNSUPPORTED),
            (
                HostControlError::Unavailable("svc down".into()),
                RPC_ERR_UNAVAILABLE,
            ),
            (
                HostControlError::PermissionDenied("denied".into()),
                RPC_ERR_PERMISSION_DENIED,
            ),
            (
                HostControlError::InvalidRequest("bad".into()),
                RPC_ERR_INVALID_PARAMS,
            ),
            (
                HostControlError::EngineNotRunning,
                RPC_ERR_ENGINE_NOT_RUNNING,
            ),
            (
                HostControlError::ClientNotFound("uuid-1".into()),
                RPC_ERR_CLIENT_NOT_FOUND,
            ),
            (HostControlError::Ipc("broken".into()), RPC_ERR_IPC),
            (
                HostControlError::Internal("oops".into()),
                RPC_ERR_INTERNAL,
            ),
        ];

        for (err, expected_code) in cases {
            let resp = JsonRpcResponse::from_host_error(json!(1), err);
            assert_eq!(resp.error.as_ref().unwrap().code, expected_code);
            let mapped = resp.into_result::<Value>().expect_err("should fail");
            let resp2 = JsonRpcResponse::from_host_error(json!(1), mapped);
            assert_eq!(resp2.error.as_ref().unwrap().code, expected_code);
        }
    }

    #[test]
    fn production_sddl_enforces_mandatory_medium_integrity_and_protected_dacl() {
        assert!(
            HOST_CTRL_PIPE_SDDL.contains("S:(ML;;NW;;;ME)"),
            "SDDL must include Medium Mandatory Integrity Label S:(ML;;NW;;;ME)"
        );
        assert!(
            HOST_CTRL_PIPE_SDDL.starts_with("D:P"),
            "SDDL must protect DACL against weaker inherited ACEs"
        );
        assert!(
            HOST_CTRL_PIPE_SDDL.contains("(D;;GA;;;AN)"),
            "SDDL must explicitly deny Anonymous"
        );
        assert!(
            HOST_CTRL_PIPE_SDDL.contains("(D;;GA;;;AC)"),
            "SDDL must explicitly deny AppContainer / All Application Packages"
        );
    }

    #[test]
    fn client_integrity_policy_rejects_low_untrusted_and_appcontainer() {
        assert!(verify_client_integrity_policy(0x0000, false).is_err()); // Untrusted
        assert!(verify_client_integrity_policy(0x1000, false).is_err()); // Low
        assert!(verify_client_integrity_policy(0x1fff, false).is_err()); // Below Medium
        assert!(verify_client_integrity_policy(0x2000, true).is_err()); // AppContainer
        assert!(verify_client_integrity_policy(0x2000, false).is_ok()); // Medium
        assert!(verify_client_integrity_policy(0x3000, false).is_ok()); // High
        assert!(verify_client_integrity_policy(0x4000, false).is_ok()); // System
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn production_sddl_parses_via_win32_security_api() {
        let sd = OwnedSecurityDescriptor::from_sddl(HOST_CTRL_PIPE_SDDL)
            .expect("production SDDL must parse cleanly");
        assert!(!sd.sd.is_invalid());
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn current_process_token_passes_integrity_verification() {
        use windows::Win32::System::Threading::GetCurrentProcess;

        let (rid, is_app_container) =
            inspect_process_token_integrity(unsafe { GetCurrentProcess() })
                .expect("inspect current process token");
        assert!(!is_app_container);
        assert!(rid >= SECURITY_MANDATORY_MEDIUM_RID);
        verify_client_integrity_policy(rid, is_app_container).expect("must satisfy policy");
    }

    #[tokio::test]
    async fn oversized_frame_is_bounded_rejected_without_reading_unbounded_input() {
        let handler: Arc<dyn HostControlContract> =
            Arc::new(linkpulse_core::NoopHostControl::default());
        let (server_io, mut client_io) = tokio::io::duplex(4096);
        let max_bytes = 256;
        let server_task = tokio::spawn(serve_rpc_stream_with_limits(
            server_io,
            handler,
            max_bytes,
            Duration::from_secs(2),
        ));

        // Send > max_bytes bytes WITHOUT a trailing newline (classic unbounded read_line OOM vector).
        let huge_payload = vec![b'A'; max_bytes + 128];
        client_io.write_all(&huge_payload).await.unwrap();
        client_io.flush().await.unwrap();

        let mut reader = BufReader::new(&mut client_io);
        let mut resp_line = String::new();
        let n = tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut resp_line))
            .await
            .expect("server must reject oversized frame immediately without waiting for newline")
            .expect("read error response");
        assert!(n > 0);
        let resp: JsonRpcResponse = serde_json::from_str(resp_line.trim()).unwrap();
        assert_eq!(resp.error.as_ref().unwrap().code, RPC_ERR_INVALID_REQUEST);

        // Server must close connection immediately after rejecting the oversized frame.
        tokio::time::timeout(Duration::from_secs(2), server_task)
            .await
            .expect("server task should terminate promptly")
            .unwrap();
    }

    #[tokio::test]
    async fn idle_client_is_disconnected_on_read_timeout() {
        let handler: Arc<dyn HostControlContract> =
            Arc::new(linkpulse_core::NoopHostControl::default());
        let (server_io, _client_io) = tokio::io::duplex(1024);
        let server_task = tokio::spawn(serve_rpc_stream_with_limits(
            server_io,
            handler,
            MAX_RPC_FRAME_BYTES,
            Duration::from_millis(120),
        ));

        // Client never sends anything; server must close within timeout rather than hang forever.
        tokio::time::timeout(Duration::from_secs(2), server_task)
            .await
            .expect("idle stream must time out and exit")
            .unwrap();
    }

    #[cfg(target_os = "windows")]
    #[tokio::test]
    async fn named_pipe_semaphore_caps_concurrent_connections_and_recovers_after_timeout() {
        use tokio::net::windows::named_pipe::ClientOptions;
        use uuid::Uuid;

        let handler: Arc<dyn HostControlContract> =
            Arc::new(linkpulse_core::NoopHostControl::default());
        let pipe_name = format!(r"\\.\pipe\LinkPulse.SemTest.{}", Uuid::new_v4().simple());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server_pipe = pipe_name.clone();
        let server_task = tokio::spawn(async move {
            serve_named_pipe_with_options(
                server_pipe,
                HOST_CTRL_PIPE_SDDL.to_string(),
                handler,
                shutdown_rx,
                2,
                MAX_RPC_FRAME_BYTES,
                Duration::from_millis(250),
            )
            .await
        });

        tokio::time::sleep(Duration::from_millis(80)).await;

        async fn open_pipe_with_retry(
            pipe_name: &str,
        ) -> tokio::net::windows::named_pipe::NamedPipeClient {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            loop {
                match ClientOptions::new().open(pipe_name) {
                    Ok(c) => return c,
                    Err(err)
                        if err.raw_os_error() == Some(231)
                            && tokio::time::Instant::now() < deadline =>
                    {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    Err(err) => panic!("open idle pipe failed: {err}"),
                }
            }
        }

        // Hold 2 idle connections (exhausting the semaphore capacity of 2).
        let _idle1 = open_pipe_with_retry(&pipe_name).await;
        let _idle2 = open_pipe_with_retry(&pipe_name).await;

        // A 3rd RPC client starts while both slots are occupied. It must wait until the
        // idle connections time out (250ms), then succeed cleanly once permits are freed!
        let start = tokio::time::Instant::now();
        let rpc_client = PipeRpcClient::new(&pipe_name);
        let st: linkpulse_proto::HostRuntimeStatus = rpc_client
            .call(rpc_methods::GET_STATUS, json!({}))
            .await
            .expect("3rd client should succeed after idle connections time out");
        assert_eq!(st.contract_version, linkpulse_proto::HOST_CONTRACT_VERSION);
        assert!(
            start.elapsed() >= Duration::from_millis(180),
            "3rd client should have been gated by semaphore until idle timeout released a permit (elapsed={:?})",
            start.elapsed()
        );

        let _ = shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
    }
}
