//! Windows Named Pipe (`\\.\pipe\LinkPulse.HostCtrl`) JSON-RPC 2.0 transport and
//! complete 12-method `HOST_CONTRACT_VERSION = 1` dispatcher.
//!
//! Security model:
//! - Server enforces DACL `D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)` (`SYSTEM`, Built-in
//!   Administrators, Interactive Users only) and `PIPE_REJECT_REMOTE_CLIENTS` (blocks network
//!   and anonymous callers).
//! - `host.input.send_sas` dynamically loads `sas.dll` and invokes `SendSAS(FALSE)` from Session 0.

use std::{sync::Arc, time::Duration};

use linkpulse_core::{
    host_control::rpc_methods, HostControlContract, HostControlError,
};
use linkpulse_proto::{LinkPulsePermission, PermissionKind};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    sync::watch,
};

/// Frozen Windows Named Pipe path for `LinkPulseService` IPC (`Plan 00 §4.2`).
pub const HOST_CTRL_PIPE_NAME: &str = r"\\.\pipe\LinkPulse.HostCtrl";

/// Strict SDDL allowing only LocalSystem (`SY`), Administrators (`BA`), and local Interactive
/// Users (`IU`), rejecting remote/network/anonymous callers.
pub const HOST_CTRL_PIPE_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)";

const JSONRPC_VERSION: &str = "2.0";
const MAX_RPC_FRAME_BYTES: usize = 1024 * 1024;
#[cfg(target_os = "windows")]
const PIPE_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const RPC_IO_TIMEOUT: Duration = Duration::from_secs(15);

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
        use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

        let dll_wide: Vec<u16> = "sas.dll".encode_utf16().chain(std::iter::once(0)).collect();
        let module = unsafe { LoadLibraryW(PCWSTR(dll_wide.as_ptr())) }.map_err(|err| {
            HostControlError::Unavailable(format!("动态加载 sas.dll 失败: {err}"))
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

/// Serves newline-delimited JSON-RPC 2.0 requests on any bidirectional async stream.
pub async fn serve_rpc_stream<S>(stream: S, handler: Arc<dyn HostControlContract>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = BufReader::new(read_half);
    let mut line = String::new();

    loop {
        line.clear();
        match reader.read_line(&mut line).await {
            Ok(0) => break,
            Ok(n) if n > MAX_RPC_FRAME_BYTES => {
                let resp = JsonRpcResponse::error(
                    Value::Null,
                    RPC_ERR_INVALID_REQUEST,
                    "RPC frame exceeds maximum allowed size",
                );
                let _ = write_json_line(&mut write_half, &resp).await;
                break;
            }
            Ok(_) => {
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
            Err(_) => break,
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
    let mut line = String::new();
    let read_res = tokio::time::timeout(RPC_IO_TIMEOUT, reader.read_line(&mut line))
        .await
        .map_err(|_| HostControlError::Ipc(format!("RPC 方法 {method} 响应超时")))?;

    match read_res {
        Ok(0) => Err(HostControlError::Ipc(format!(
            "RPC 方法 {method} 对端提前关闭连接"
        ))),
        Ok(n) if n > MAX_RPC_FRAME_BYTES => Err(HostControlError::Ipc(format!(
            "RPC 方法 {method} 响应超出最大帧长度"
        ))),
        Ok(_) => {
            let resp: JsonRpcResponse = serde_json::from_str(line.trim()).map_err(|err| {
                HostControlError::Ipc(format!("解析 RPC 响应 JSON 失败 ({method}): {err}"))
            })?;
            resp.into_result()
        }
        Err(err) => Err(HostControlError::Ipc(format!(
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

/// Starts the Windows Named Pipe JSON-RPC 2.0 server using the frozen strict DACL
/// (`D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)`).
pub async fn serve_named_pipe(
    pipe_name: String,
    handler: Arc<dyn HostControlContract>,
    shutdown: watch::Receiver<bool>,
) -> Result<(), HostControlError> {
    serve_named_pipe_with_sddl(pipe_name, HOST_CTRL_PIPE_SDDL.to_string(), handler, shutdown).await
}

/// Starts the Windows Named Pipe JSON-RPC 2.0 server with an explicit SDDL string.
#[cfg(target_os = "windows")]
pub async fn serve_named_pipe_with_sddl(
    pipe_name: String,
    sddl: String,
    handler: Arc<dyn HostControlContract>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), HostControlError> {
    let mut server = create_pipe_server_instance(&pipe_name, &sddl, true)?;
    tracing::info!(pipe = %pipe_name, "Listening on LinkPulse Named Pipe JSON-RPC 2.0 server");

    loop {
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            connect_res = server.connect() => {
                match connect_res {
                    Ok(()) => {
                        let connected = server;
                        // Create the next listening instance immediately so concurrent clients
                        // never observe ERROR_FILE_NOT_FOUND.
                        server = create_pipe_server_instance(&pipe_name, &sddl, false)?;
                        let conn_handler = Arc::clone(&handler);
                        tokio::spawn(async move {
                            serve_rpc_stream(connected, conn_handler).await;
                        });
                    }
                    Err(err) => {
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
pub async fn serve_named_pipe_with_sddl(
    _pipe_name: String,
    _sddl: String,
    _handler: Arc<dyn HostControlContract>,
    _shutdown: watch::Receiver<bool>,
) -> Result<(), HostControlError> {
    Err(HostControlError::Unsupported)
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

    #[cfg(target_os = "windows")]
    #[test]
    fn production_sddl_parses_via_win32_security_api() {
        let sd = OwnedSecurityDescriptor::from_sddl(HOST_CTRL_PIPE_SDDL)
            .expect("production SDDL must parse cleanly");
        assert!(!sd.sd.is_invalid());
    }
}
