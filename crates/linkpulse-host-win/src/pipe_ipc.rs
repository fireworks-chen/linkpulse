//! Windows Named Pipe (`\\.\pipe\LinkPulse.HostCtrl`) JSON-RPC 2.0 transport and
//! `HOST_CONTRACT_VERSION = 1` dispatcher with hardened peer authentication.
//!
//! Security model (`P0-4` + Wave 1 hardening):
//! - Server enforces a protected DACL + Mandatory Integrity Label
//!   `D:P(D;;GA;;;AN)(D;;GA;;;AC)(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)S:(ML;;NW;;;ME)`
//!   (`SYSTEM`, Built-in Administrators, local Interactive Users at Medium+ integrity only;
//!   explicitly denying Anonymous, AppContainer, and Low/Untrusted integrity callers) together
//!   with `PIPE_REJECT_REMOTE_CLIENTS`.
//! - Every accepted Named Pipe client is verified via Win32 token & pipe inspection:
//!   `GetNamedPipeClientProcessId` + `GetNamedPipeClientSessionId` -> `OpenProcessToken` ->
//!   - `TokenIsAppContainer == 0`
//!   - `TokenIntegrityLevel >= Medium (0x2000)`
//!   - `TokenUser` actual Windows **SID** extracted and validated (rejecting Anonymous, Guest,
//!     LocalService, NetworkService, AppPackage, and mismatched user SIDs)
//!   - `TokenSessionId` cross-checked against both `GetNamedPipeClientSessionId` and the live
//!     active physical console session ID (`WTSGetActiveConsoleSessionId`) at connection accept
//!     AND refreshed live before every RPC request on long-lived pipe connections (immediately
//!     rejecting the RPC and disconnecting the pipe upon Fast User Switching or session mismatch)
//!   - Per-RPC method privilege policy enforced on every request (e.g. `host.shutdown` requires
//!     LocalSystem or elevated High+ Administrator; `host.input.send_sas` requires active console
//!     user or LocalSystem/Admin)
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
/// Windows High Mandatory Integrity Level RID (`SECURITY_MANDATORY_HIGH_RID`, elevated admin).
pub const SECURITY_MANDATORY_HIGH_RID: u32 = 0x3000;
/// Windows System Mandatory Integrity Level RID (`SECURITY_MANDATORY_SYSTEM_RID`, LocalSystem).
pub const SECURITY_MANDATORY_SYSTEM_RID: u32 = 0x4000;
/// Well-known Windows LocalSystem account SID (`NT AUTHORITY\SYSTEM`).
pub const LOCAL_SYSTEM_SID: &str = "S-1-5-18";
/// Sentinel returned by `WTSGetActiveConsoleSessionId` when no active physical console exists.
pub const INVALID_WTS_SESSION_ID: u32 = 0xFFFF_FFFF;

/// Extended JSON-RPC method for read-back client permission verification (`verify_client_permission`).
pub const RPC_METHOD_VERIFY_CLIENT_PERMISSION: &str = "host.clients.verify_permission";
/// Extended JSON-RPC method for fail-closed engine isolation (`isolate_engine`).
pub const RPC_METHOD_ISOLATE_ENGINE: &str = "host.engine.isolate";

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
struct VerifyClientPermissionParams {
    uuid: String,
    #[serde(alias = "perm", alias = "expected")]
    permission: LinkPulsePermission,
}

#[derive(Deserialize)]
struct IsolateEngineParams {
    #[serde(default)]
    reason: String,
}

#[derive(Deserialize)]
struct OpenPermissionSettingsParams {
    kind: PermissionKind,
}

/// Verified identity of a Windows Named Pipe peer extracted from its kernel process token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipeClientIdentity {
    pub pid: u32,
    pub user_sid: String,
    pub session_id: u32,
    pub integrity_rid: u32,
    pub is_app_container: bool,
    pub is_local_system: bool,
    pub is_administrator: bool,
}

impl PipeClientIdentity {
    /// Returns `true` when the caller is `NT AUTHORITY\SYSTEM` (`S-1-5-18`) at System IL.
    pub fn is_verified_local_system(&self) -> bool {
        self.is_local_system
            && self.user_sid.eq_ignore_ascii_case(LOCAL_SYSTEM_SID)
            && self.integrity_rid >= SECURITY_MANDATORY_SYSTEM_RID
            && !self.is_app_container
    }

    /// Returns `true` when the caller is an elevated Built-in Administrator (High+ IL).
    pub fn is_elevated_administrator(&self) -> bool {
        self.is_administrator
            && self.integrity_rid >= SECURITY_MANDATORY_HIGH_RID
            && !self.is_app_container
    }
}

/// Per-RPC method privilege classification enforced on Named Pipe requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RpcMethodPrivilege {
    /// Read-only inspection (`host.get_status`, `host.clients.list`, `host.clients.verify_permission`).
    ReadOnly,
    /// Host & session control (`probe`, `set_allow_remote`, `issue_otp`, `submit_pin`,
    /// `update_permission`, `revoke`, `disconnect`, `open_permission_settings`, `engine.isolate`).
    InteractiveControl,
    /// Secure Attention Sequence injection (`host.input.send_sas`).
    SecureAttention,
    /// Administrative lifecycle shutdown (`host.shutdown`).
    ServiceAdmin,
}

/// Classifies a JSON-RPC method into its required privilege tier.
pub fn classify_rpc_method(method: &str) -> Option<RpcMethodPrivilege> {
    match method {
        rpc_methods::GET_STATUS
        | rpc_methods::LIST_CLIENTS
        | RPC_METHOD_VERIFY_CLIENT_PERMISSION => Some(RpcMethodPrivilege::ReadOnly),
        rpc_methods::PROBE
        | rpc_methods::SET_ALLOW_REMOTE
        | rpc_methods::ISSUE_OTP
        | rpc_methods::SUBMIT_PIN
        | rpc_methods::UPDATE_CLIENT_PERMISSION
        | rpc_methods::REVOKE_CLIENT
        | rpc_methods::DISCONNECT_SESSION
        | rpc_methods::OPEN_PERMISSION_SETTINGS
        | RPC_METHOD_ISOLATE_ENGINE => Some(RpcMethodPrivilege::InteractiveControl),
        rpc_methods::SEND_SAS => Some(RpcMethodPrivilege::SecureAttention),
        rpc_methods::SHUTDOWN => Some(RpcMethodPrivilege::ServiceAdmin),
        _ => None,
    }
}

/// Authentication and per-method authorization policy for Named Pipe clients.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipeAuthPolicy {
    /// Minimum Mandatory Integrity Level RID required (defaults to Medium `0x2000`).
    pub min_integrity_rid: u32,
    /// Expected active console user SID (when `Some`, non-SYSTEM callers must match this SID
    /// or appear in `allowed_user_sids`).
    pub expected_user_sid: Option<String>,
    /// Additional explicitly allowlisted user SIDs.
    pub allowed_user_sids: Vec<String>,
    /// Whether `LocalSystem` (`S-1-5-18`, System IL) is permitted (including from Session 0).
    pub allow_local_system: bool,
    /// Whether to fail closed when neither `expected_user_sid` nor `allowed_user_sids` is known.
    pub require_known_user_sid: bool,
    /// Whether non-SYSTEM callers must reside in the active physical console Windows Session.
    pub require_active_console_session: bool,
    /// Active physical console session ID observed on the host (must be valid non-zero ID).
    pub active_console_session_id: Option<u32>,
    /// Whether `host.shutdown` strictly requires LocalSystem or elevated Administrator (High+ IL).
    pub require_elevated_for_shutdown: bool,
    /// Optional explicit deny list of JSON-RPC method names.
    pub denied_methods: Vec<String>,
}

impl PipeAuthPolicy {
    /// Builds the strict production default policy for `LinkPulseService` Named Pipe IPC.
    pub fn production_default(
        active_console_session_id: Option<u32>,
        expected_user_sid: Option<String>,
    ) -> Self {
        Self {
            min_integrity_rid: SECURITY_MANDATORY_MEDIUM_RID,
            expected_user_sid,
            allowed_user_sids: Vec::new(),
            allow_local_system: true,
            require_known_user_sid: true,
            require_active_console_session: true,
            active_console_session_id,
            require_elevated_for_shutdown: true,
            denied_methods: Vec::new(),
        }
    }
}

/// Returns `true` if `sid` is malformed or belongs to a restricted/untrusted account that must
/// never be granted control over `LinkPulseService` (Anonymous, Null, Everyone, Guest,
/// LocalService, NetworkService, AppContainer/AppPackage).
pub fn is_disallowed_user_sid(sid: &str) -> bool {
    let trimmed = sid.trim();
    if trimmed.is_empty() {
        return true;
    }
    let upper = trimmed.to_ascii_uppercase();
    if !upper.starts_with("S-1-") || upper.len() < 7 {
        return true;
    }
    // Validate SID numeric components after "S-1-"
    if !upper[4..]
        .split('-')
        .all(|seg| !seg.is_empty() && seg.chars().all(|c| c.is_ascii_digit()))
    {
        return true;
    }

    matches!(
        upper.as_str(),
        "S-1-0-0"      // Null SID
        | "S-1-1-0"    // World / Everyone
        | "S-1-5-7"    // Anonymous Logon
        | "S-1-5-19"   // NT AUTHORITY\LocalService
        | "S-1-5-20"   // NT AUTHORITY\NetworkService
        | "S-1-5-32-546" // BUILTIN\Guests
    ) || upper.starts_with("S-1-15-2-") // All Application Packages / AppContainer capability SIDs
        || upper.starts_with("S-1-15-3-")
        || upper.ends_with("-501") // Domain/Local Guest RID 501
}

/// Validates a peer's extracted Windows token identity (integrity, non-AppContainer, actual User
/// SID, and active physical console Session ID consistency) against `policy`.
pub fn verify_client_identity_policy(
    caller: &PipeClientIdentity,
    policy: &PipeAuthPolicy,
) -> Result<(), HostControlError> {
    if caller.pid == 0 {
        return Err(HostControlError::PermissionDenied(
            "Named Pipe 客户端 PID 为 0，拒绝连接".to_string(),
        ));
    }

    verify_client_integrity_policy(caller.integrity_rid, caller.is_app_container)?;
    if caller.integrity_rid < policy.min_integrity_rid {
        return Err(HostControlError::PermissionDenied(format!(
            "拒绝低于策略要求完整性级别的进程 (IL=0x{:04x} < 0x{:04x})",
            caller.integrity_rid, policy.min_integrity_rid
        )));
    }

    if is_disallowed_user_sid(&caller.user_sid) {
        return Err(HostControlError::PermissionDenied(format!(
            "拒绝受限或非法的 Windows 用户 SID 连接 Named Pipe: '{}'",
            caller.user_sid
        )));
    }

    // Verified LocalSystem (S-1-5-18 at System IL) is permitted when policy enables it
    // (including from Session 0 for service management / self-checks).
    if caller.is_verified_local_system() {
        if policy.allow_local_system {
            return Ok(());
        }
        return Err(HostControlError::PermissionDenied(
            "策略已禁止 LocalSystem 连接该 Named Pipe".to_string(),
        ));
    }

    // Non-SYSTEM callers MUST NEVER operate from Session 0 or invalid session IDs.
    if caller.session_id == 0 || caller.session_id == INVALID_WTS_SESSION_ID {
        return Err(HostControlError::PermissionDenied(format!(
            "拒绝来自 Session 0 或无效会话的非 SYSTEM 进程 (sid={}, session={})",
            caller.user_sid, caller.session_id
        )));
    }

    // Enforce consistency between caller's Windows Session ID and the live active physical console Session ID.
    if policy.require_active_console_session {
        let Some(active_console_sid) = policy.active_console_session_id else {
            return Err(HostControlError::PermissionDenied(
                "当前无活动物理控制台会话，拒绝非 SYSTEM 客户端连接 Named Pipe".to_string(),
            ));
        };
        if active_console_sid == 0 || active_console_sid == INVALID_WTS_SESSION_ID {
            return Err(HostControlError::PermissionDenied(format!(
                "当前活动控制台会话 ID 无效 (0x{active_console_sid:08x})，拒绝客户端连接"
            )));
        }
        if caller.session_id != active_console_sid {
            return Err(HostControlError::PermissionDenied(format!(
                "拒绝跨会话连接 LinkPulseService Named Pipe (client_session={}, active_console_session={})",
                caller.session_id, active_console_sid
            )));
        }
    }

    // Enforce actual Windows User SID match against active console user SID and/or explicit allowlist.
    let matches_expected = policy
        .expected_user_sid
        .as_deref()
        .is_some_and(|exp| exp.eq_ignore_ascii_case(&caller.user_sid));
    let matches_allowlist = policy
        .allowed_user_sids
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(&caller.user_sid));

    if policy.expected_user_sid.is_some() || !policy.allowed_user_sids.is_empty() {
        if !matches_expected && !matches_allowlist {
            return Err(HostControlError::PermissionDenied(format!(
                "拒绝未授权用户 SID 连接 LinkPulseService Named Pipe (caller_sid={}, expected_sid={:?})",
                caller.user_sid, policy.expected_user_sid
            )));
        }
    } else if policy.require_known_user_sid {
        return Err(HostControlError::PermissionDenied(format!(
            "无法确定当前活动控制台预期用户 SID，按 Fail-Closed 拒绝连接 (caller_sid={})",
            caller.user_sid
        )));
    }

    Ok(())
}

#[derive(Debug)]
enum RpcAuthOutcome {
    Allowed,
    /// Caller's session/identity still matches the active console, but this specific RPC method
    /// is denied by privilege tier or denylist (e.g. non-admin calling `host.shutdown`).
    MethodDenied(HostControlError),
    /// Caller's session or user identity no longer matches the live active console session/policy
    /// (e.g. Fast User Switching or console detach). Reject the RPC AND disconnect immediately.
    SessionMismatchDisconnect(HostControlError),
}

fn evaluate_rpc_auth(
    method: &str,
    caller: &PipeClientIdentity,
    policy: &PipeAuthPolicy,
) -> RpcAuthOutcome {
    if let Err(err) = verify_client_identity_policy(caller, policy) {
        return RpcAuthOutcome::SessionMismatchDisconnect(err);
    }

    if policy.denied_methods.iter().any(|m| m == method) {
        return RpcAuthOutcome::MethodDenied(HostControlError::PermissionDenied(format!(
            "策略明确禁止调用 RPC 方法 {method} (sid={}, session={})",
            caller.user_sid, caller.session_id
        )));
    }

    let Some(tier) = classify_rpc_method(method) else {
        // Unknown methods pass auth check so dispatcher returns standard JSON-RPC MethodNotFound (-32601).
        return RpcAuthOutcome::Allowed;
    };

    match tier {
        RpcMethodPrivilege::ReadOnly => RpcAuthOutcome::Allowed,
        RpcMethodPrivilege::InteractiveControl => {
            // Interactive control is allowed for verified LocalSystem, elevated Administrators,
            // or the verified active-console user (already validated by verify_client_identity_policy).
            RpcAuthOutcome::Allowed
        }
        RpcMethodPrivilege::SecureAttention => {
            if caller.is_verified_local_system() || caller.is_elevated_administrator() {
                return RpcAuthOutcome::Allowed;
            }
            // Non-admin caller invoking SendSAS MUST strictly match the active console session & user SID.
            let active_match = policy
                .active_console_session_id
                .is_some_and(|active| active != 0 && active != INVALID_WTS_SESSION_ID && caller.session_id == active);
            let sid_match = policy
                .expected_user_sid
                .as_deref()
                .is_some_and(|exp| exp.eq_ignore_ascii_case(&caller.user_sid));
            if active_match && sid_match {
                RpcAuthOutcome::Allowed
            } else if !active_match {
                RpcAuthOutcome::SessionMismatchDisconnect(HostControlError::PermissionDenied(
                    format!(
                        "拒绝非活动控制台会话调用 {method} (sid={}, session={}, active_console={:?})",
                        caller.user_sid, caller.session_id, policy.active_console_session_id
                    ),
                ))
            } else {
                RpcAuthOutcome::MethodDenied(HostControlError::PermissionDenied(format!(
                    "拒绝非活动控制台主用户调用 {method} (sid={}, session={})",
                    caller.user_sid, caller.session_id
                )))
            }
        }
        RpcMethodPrivilege::ServiceAdmin => {
            if !policy.require_elevated_for_shutdown
                || caller.is_verified_local_system()
                || caller.is_elevated_administrator()
            {
                RpcAuthOutcome::Allowed
            } else {
                RpcAuthOutcome::MethodDenied(HostControlError::PermissionDenied(format!(
                    "RPC 方法 {method} 需要 LocalSystem 或提权管理员权限 (caller_sid={}, IL=0x{:04x}, admin={})",
                    caller.user_sid, caller.integrity_rid, caller.is_administrator
                )))
            }
        }
    }
}

/// Enforces per-RPC-method privilege policy for an authenticated Named Pipe caller.
pub fn verify_rpc_method_policy(
    method: &str,
    caller: &PipeClientIdentity,
    policy: &PipeAuthPolicy,
) -> Result<(), HostControlError> {
    match evaluate_rpc_auth(method, caller, policy) {
        RpcAuthOutcome::Allowed => Ok(()),
        RpcAuthOutcome::MethodDenied(err)
        | RpcAuthOutcome::SessionMismatchDisconnect(err) => Err(err),
    }
}

/// Dispatches a JSON-RPC 2.0 request across all `HOST_CONTRACT_VERSION = 1` methods.
pub async fn dispatch_rpc_request(
    handler: &dyn HostControlContract,
    req: JsonRpcRequest,
) -> JsonRpcResponse {
    dispatch_rpc_request_inner(handler, req, None).await.0
}

/// Dispatches a JSON-RPC 2.0 request after verifying the per-RPC-method policy against
/// the authenticated Named Pipe caller identity.
pub async fn dispatch_rpc_request_with_policy(
    handler: &dyn HostControlContract,
    req: JsonRpcRequest,
    caller: &PipeClientIdentity,
    policy: &PipeAuthPolicy,
) -> JsonRpcResponse {
    dispatch_rpc_request_inner(handler, req, Some((caller, policy)))
        .await
        .0
}

async fn dispatch_rpc_request_inner(
    handler: &dyn HostControlContract,
    req: JsonRpcRequest,
    auth: Option<(&PipeClientIdentity, &PipeAuthPolicy)>,
) -> (JsonRpcResponse, bool) {
    let id = req.id;

    if let Some((caller, policy)) = auth {
        match evaluate_rpc_auth(req.method.as_str(), caller, policy) {
            RpcAuthOutcome::Allowed => {}
            RpcAuthOutcome::MethodDenied(err) => {
                tracing::warn!(
                    method = %req.method,
                    pid = caller.pid,
                    sid = %caller.user_sid,
                    session_id = caller.session_id,
                    error = %err,
                    "Blocked Named Pipe JSON-RPC request by per-method authorization policy"
                );
                return (JsonRpcResponse::from_host_error(id, err), false);
            }
            RpcAuthOutcome::SessionMismatchDisconnect(err) => {
                tracing::warn!(
                    method = %req.method,
                    pid = caller.pid,
                    sid = %caller.user_sid,
                    session_id = caller.session_id,
                    active_console_session_id = ?policy.active_console_session_id,
                    expected_user_sid = ?policy.expected_user_sid,
                    error = %err,
                    "Disconnecting Named Pipe client after live console session/user mismatch"
                );
                return (JsonRpcResponse::from_host_error(id, err), true);
            }
        }
    }

    if req.jsonrpc != JSONRPC_VERSION {
        return (
            JsonRpcResponse::error(id, RPC_ERR_INVALID_REQUEST, "jsonrpc must be \"2.0\""),
            false,
        );
    }

    let resp = match req.method.as_str() {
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
        RPC_METHOD_VERIFY_CLIENT_PERMISSION => {
            match serde_json::from_value::<VerifyClientPermissionParams>(req.params) {
                Ok(p) => encode_rpc_result(
                    id,
                    handler
                        .verify_client_permission(&p.uuid, p.permission)
                        .await,
                ),
                Err(err) => JsonRpcResponse::error(id, RPC_ERR_INVALID_PARAMS, err.to_string()),
            }
        }
        rpc_methods::REVOKE_CLIENT => match serde_json::from_value::<ClientUuidParams>(req.params) {
            Ok(p) => encode_rpc_unit(id, handler.revoke_client(&p.uuid).await),
            Err(err) => JsonRpcResponse::error(id, RPC_ERR_INVALID_PARAMS, err.to_string()),
        },
        RPC_METHOD_ISOLATE_ENGINE => {
            let parsed = if req.params.is_null() {
                Ok(IsolateEngineParams {
                    reason: "revoke failure isolation".to_string(),
                })
            } else {
                serde_json::from_value::<IsolateEngineParams>(req.params)
            };
            match parsed {
                Ok(p) => encode_rpc_result(id, handler.isolate_engine(&p.reason).await),
                Err(err) => JsonRpcResponse::error(id, RPC_ERR_INVALID_PARAMS, err.to_string()),
            }
        }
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
    };
    (resp, false)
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
    serve_rpc_stream_inner::<S, fn() -> PipeAuthPolicy>(
        stream,
        handler,
        max_frame_bytes,
        read_timeout,
        None,
    )
    .await;
}

/// Serves newline-delimited JSON-RPC 2.0 requests enforcing per-RPC-method authorization against
/// the authenticated Named Pipe caller identity and policy.
pub async fn serve_rpc_stream_with_caller<S>(
    stream: S,
    handler: Arc<dyn HostControlContract>,
    caller: PipeClientIdentity,
    policy: PipeAuthPolicy,
    max_frame_bytes: usize,
    read_timeout: Duration,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    serve_rpc_stream_with_live_policy(
        stream,
        handler,
        caller,
        move || policy.clone(),
        max_frame_bytes,
        read_timeout,
    )
    .await;
}

/// Serves newline-delimited JSON-RPC 2.0 requests while refreshing the live active console
/// session and authorization policy via `policy_provider` before every RPC request.
///
/// Whenever `policy_provider()` reveals a user switch, console detach, or session mismatch
/// against the connected `caller`, the server immediately rejects that RPC with
/// `PermissionDenied` and closes/disconnects the pipe stream.
pub async fn serve_rpc_stream_with_live_policy<S, F>(
    stream: S,
    handler: Arc<dyn HostControlContract>,
    caller: PipeClientIdentity,
    policy_provider: F,
    max_frame_bytes: usize,
    read_timeout: Duration,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    F: FnMut() -> PipeAuthPolicy + Send,
{
    serve_rpc_stream_inner(
        stream,
        handler,
        max_frame_bytes,
        read_timeout,
        Some((caller, policy_provider)),
    )
    .await;
}

async fn serve_rpc_stream_inner<S, F>(
    stream: S,
    handler: Arc<dyn HostControlContract>,
    max_frame_bytes: usize,
    read_timeout: Duration,
    mut auth: Option<(PipeClientIdentity, F)>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    F: FnMut() -> PipeAuthPolicy + Send,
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
                let (resp, should_disconnect) =
                    match serde_json::from_str::<JsonRpcRequest>(trimmed) {
                        Ok(req) => match auth.as_mut() {
                            Some((caller, policy_provider)) => {
                                let live_policy = policy_provider();
                                dispatch_rpc_request_inner(
                                    handler.as_ref(),
                                    req,
                                    Some((caller, &live_policy)),
                                )
                                .await
                            }
                            None => (dispatch_rpc_request(handler.as_ref(), req).await, false),
                        },
                        Err(err) => {
                            let disconnect =
                                auth.as_mut().is_some_and(|(caller, policy_provider)| {
                                    let live_policy = policy_provider();
                                    verify_client_identity_policy(caller, &live_policy).is_err()
                                });
                            (
                                JsonRpcResponse::error(
                                    Value::Null,
                                    RPC_ERR_PARSE,
                                    format!("invalid JSON-RPC 2.0 request: {err}"),
                                ),
                                disconnect,
                            )
                        }
                    };
                if write_json_line(&mut write_half, &resp).await.is_err() {
                    break;
                }
                if should_disconnect {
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
///
/// Every accepted connection refreshes the live active console session & user SID via
/// `WTSGetActiveConsoleSessionId()` / `WTSQueryUserToken()` at accept time AND before every
/// subsequent RPC request on that pipe connection, immediately disconnecting on session switch.
#[cfg(target_os = "windows")]
pub async fn serve_named_pipe_with_options(
    pipe_name: String,
    sddl: String,
    handler: Arc<dyn HostControlContract>,
    shutdown: watch::Receiver<bool>,
    max_concurrent_connections: usize,
    max_frame_bytes: usize,
    read_timeout: Duration,
) -> Result<(), HostControlError> {
    serve_named_pipe_with_policy_provider(
        pipe_name,
        sddl,
        handler,
        shutdown,
        max_concurrent_connections,
        max_frame_bytes,
        read_timeout,
        resolve_runtime_pipe_auth_policy,
    )
    .await
}

/// Starts the Windows Named Pipe JSON-RPC 2.0 server using a live `policy_provider` invoked both
/// when accepting a peer and before every RPC request on that long-lived connection.
#[cfg(target_os = "windows")]
#[allow(clippy::too_many_arguments)]
pub async fn serve_named_pipe_with_policy_provider<F>(
    pipe_name: String,
    sddl: String,
    handler: Arc<dyn HostControlContract>,
    mut shutdown: watch::Receiver<bool>,
    max_concurrent_connections: usize,
    max_frame_bytes: usize,
    read_timeout: Duration,
    policy_provider: F,
) -> Result<(), HostControlError>
where
    F: Fn() -> PipeAuthPolicy + Send + Sync + 'static,
{
    let policy_provider = Arc::new(policy_provider);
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
                        let conn_policy_provider = Arc::clone(&policy_provider);
                        tokio::spawn(async move {
                            let _permit = permit;
                            let initial_policy = conn_policy_provider();
                            let caller_identity =
                                match verify_named_pipe_client_with_policy(&connected, &initial_policy) {
                                    Ok(identity) => {
                                        tracing::debug!(
                                            pipe = %pipe_label,
                                            client_pid = identity.pid,
                                            user_sid = %identity.user_sid,
                                            session_id = identity.session_id,
                                            integrity_rid = format_args!("0x{:04x}", identity.integrity_rid),
                                            admin = identity.is_administrator,
                                            "Accepted verified Named Pipe client"
                                        );
                                        identity
                                    }
                                    Err(err) => {
                                        tracing::warn!(
                                            pipe = %pipe_label,
                                            error = %err,
                                            "Rejected Named Pipe client failing SID/Session/integrity verification"
                                        );
                                        let _ = connected.disconnect();
                                        return;
                                    }
                                };
                            serve_rpc_stream_with_live_policy(
                                connected,
                                conn_handler,
                                caller_identity,
                                move || conn_policy_provider(),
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

#[cfg(not(target_os = "windows"))]
#[allow(clippy::too_many_arguments)]
pub async fn serve_named_pipe_with_policy_provider<F>(
    _pipe_name: String,
    _sddl: String,
    _handler: Arc<dyn HostControlContract>,
    _shutdown: watch::Receiver<bool>,
    _max_concurrent_connections: usize,
    _max_frame_bytes: usize,
    _read_timeout: Duration,
    _policy_provider: F,
) -> Result<(), HostControlError>
where
    F: Fn() -> PipeAuthPolicy + Send + Sync + 'static,
{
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
fn sid_to_string_win32(sid: windows::Win32::Security::PSID) -> Result<String, HostControlError> {
    use std::ffi::c_void;
    use windows::core::PWSTR;
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Authorization::ConvertSidToStringSidW;

    if sid.is_invalid() {
        return Err(HostControlError::PermissionDenied(
            "客户端 Windows SID 无效".to_string(),
        ));
    }

    let mut sid_pwstr = PWSTR::null();
    unsafe { ConvertSidToStringSidW(sid, &mut sid_pwstr) }.map_err(|err| {
        HostControlError::PermissionDenied(format!("ConvertSidToStringSidW 失败: {err}"))
    })?;

    struct SidStringGuard(PWSTR);
    impl Drop for SidStringGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = LocalFree(Some(HLOCAL(self.0.0 as *mut c_void)));
                }
            }
        }
    }
    let _guard = SidStringGuard(sid_pwstr);

    unsafe { sid_pwstr.to_string() }.map_err(|err| {
        HostControlError::PermissionDenied(format!("解码 Windows SID 字符串失败: {err}"))
    })
}

#[cfg(target_os = "windows")]
fn query_token_user_sid(
    token: windows::Win32::Foundation::HANDLE,
) -> Result<(String, bool), HostControlError> {
    use std::ffi::c_void;
    use windows::Win32::Security::{
        GetTokenInformation, IsWellKnownSid, TokenUser, WinLocalSystemSid, TOKEN_USER,
    };

    let mut needed: u32 = 0;
    let _ = unsafe { GetTokenInformation(token, TokenUser, None, 0, &mut needed) };
    if needed < std::mem::size_of::<TOKEN_USER>() as u32 {
        return Err(HostControlError::PermissionDenied(
            "无法查询客户端令牌用户 SID (TokenUser 缓冲区长度无效)".to_string(),
        ));
    }

    let mut buf = vec![0u8; needed as usize];
    unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            Some(buf.as_mut_ptr() as *mut c_void),
            needed,
            &mut needed,
        )
    }
    .map_err(|err| {
        HostControlError::PermissionDenied(format!("GetTokenInformation(TokenUser) 失败: {err}"))
    })?;

    let token_user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
    let sid_str = sid_to_string_win32(token_user.User.Sid)?;
    let is_system = unsafe { IsWellKnownSid(token_user.User.Sid, WinLocalSystemSid) }.as_bool()
        || sid_str.eq_ignore_ascii_case(LOCAL_SYSTEM_SID);
    Ok((sid_str, is_system))
}

#[cfg(target_os = "windows")]
fn query_token_is_enabled_administrator(
    token: windows::Win32::Foundation::HANDLE,
) -> Result<bool, HostControlError> {
    use std::ffi::c_void;
    use windows::Win32::Security::{
        GetTokenInformation, IsWellKnownSid, TokenGroups, WinBuiltinAdministratorsSid,
        SID_AND_ATTRIBUTES, TOKEN_GROUPS,
    };

    const SE_GROUP_ENABLED: u32 = 0x0000_0004;
    const SE_GROUP_USE_FOR_DENY_ONLY: u32 = 0x0000_0010;

    let mut needed: u32 = 0;
    let _ = unsafe { GetTokenInformation(token, TokenGroups, None, 0, &mut needed) };
    if needed < std::mem::size_of::<u32>() as u32 {
        return Ok(false);
    }

    let mut buf = vec![0u8; needed as usize];
    unsafe {
        GetTokenInformation(
            token,
            TokenGroups,
            Some(buf.as_mut_ptr() as *mut c_void),
            needed,
            &mut needed,
        )
    }
    .map_err(|err| {
        HostControlError::PermissionDenied(format!(
            "GetTokenInformation(TokenGroups) 失败: {err}"
        ))
    })?;

    let groups = unsafe { &*(buf.as_ptr() as *const TOKEN_GROUPS) };
    let count = groups.GroupCount as usize;
    let header_offset = std::mem::size_of::<u32>();
    let required_bytes = header_offset.saturating_add(
        count.saturating_mul(std::mem::size_of::<SID_AND_ATTRIBUTES>()),
    );
    if required_bytes > buf.len() {
        return Err(HostControlError::PermissionDenied(
            "TokenGroups 缓冲区越界，拒绝客户端".to_string(),
        ));
    }

    let entries = unsafe { std::slice::from_raw_parts(groups.Groups.as_ptr(), count) };
    for entry in entries {
        let enabled = (entry.Attributes & SE_GROUP_ENABLED) != 0
            && (entry.Attributes & SE_GROUP_USE_FOR_DENY_ONLY) == 0;
        if enabled
            && !entry.Sid.is_invalid()
            && unsafe { IsWellKnownSid(entry.Sid, WinBuiltinAdministratorsSid) }.as_bool()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(target_os = "windows")]
fn inspect_process_token_identity(
    process_handle: windows::Win32::Foundation::HANDLE,
    pid: u32,
) -> Result<PipeClientIdentity, HostControlError> {
    use std::ffi::c_void;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Security::{
        GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, TokenIntegrityLevel,
        TokenIsAppContainer, TokenSessionId, TOKEN_MANDATORY_LABEL, TOKEN_QUERY,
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

    // 3. Extract TokenSessionId
    let mut session_id: u32 = INVALID_WTS_SESSION_ID;
    let mut session_len: u32 = 0;
    unsafe {
        GetTokenInformation(
            token_guard.0,
            TokenSessionId,
            Some(&mut session_id as *mut u32 as *mut c_void),
            std::mem::size_of::<u32>() as u32,
            &mut session_len,
        )
    }
    .map_err(|err| {
        HostControlError::PermissionDenied(format!(
            "GetTokenInformation(TokenSessionId) 失败: {err}"
        ))
    })?;

    // 4. Extract actual Windows User SID (TokenUser)
    let (user_sid, is_local_system) = query_token_user_sid(token_guard.0)?;

    // 5. Check active BUILTIN\Administrators membership (respecting UAC deny-only split token)
    let is_administrator = is_local_system || query_token_is_enabled_administrator(token_guard.0)?;

    Ok(PipeClientIdentity {
        pid,
        user_sid,
        session_id,
        integrity_rid,
        is_app_container: is_app_container_raw != 0,
        is_local_system,
        is_administrator,
    })
}

#[cfg(all(target_os = "windows", test))]
fn inspect_process_token_integrity(
    process_handle: windows::Win32::Foundation::HANDLE,
) -> Result<(u32, bool), HostControlError> {
    let identity = inspect_process_token_identity(process_handle, std::process::id())?;
    Ok((identity.integrity_rid, identity.is_app_container))
}

/// Queries the current process's Windows User SID (`S-1-5-...`).
#[cfg(target_os = "windows")]
pub fn current_process_user_sid() -> Result<String, HostControlError> {
    use windows::Win32::System::Threading::GetCurrentProcess;

    let identity = inspect_process_token_identity(unsafe { GetCurrentProcess() }, std::process::id())?;
    Ok(identity.user_sid)
}

/// Queries the live Windows active physical console session (`WTSGetActiveConsoleSessionId`)
/// and active console user SID (`WTSQueryUserToken`, falling back to the current process's own
/// SID only in non-SYSTEM dev/test mode when running in that active console session).
#[cfg(target_os = "windows")]
pub fn resolve_runtime_pipe_auth_policy() -> PipeAuthPolicy {
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::RemoteDesktop::{WTSGetActiveConsoleSessionId, WTSQueryUserToken};
    use windows::Win32::System::Threading::GetCurrentProcess;

    let raw_console_sid = unsafe { WTSGetActiveConsoleSessionId() };
    let active_console_session_id =
        if raw_console_sid != 0 && raw_console_sid != INVALID_WTS_SESSION_ID {
            Some(raw_console_sid)
        } else {
            None
        };

    // Determine the expected interactive console user SID:
    // 1. In Session 0 LocalSystem service mode (`SE_TCB_NAME`), `WTSQueryUserToken(active_console_sid)`
    //    returns the exact token of the currently logged-in physical console user.
    // 2. Outside LocalSystem (e.g. `--console` dev mode or unit tests without `SE_TCB_NAME`),
    //    fall back to the server process's own user SID so only the exact same Windows user may connect.
    let mut expected_user_sid = None;
    if let Some(console_sid) = active_console_session_id {
        let mut user_token = HANDLE::default();
        if unsafe { WTSQueryUserToken(console_sid, &mut user_token) }.is_ok() {
            let guard = OwnedPipeWinHandle(user_token);
            if let Ok((sid_str, _)) = query_token_user_sid(guard.0) {
                expected_user_sid = Some(sid_str);
            }
        }
    }

    if expected_user_sid.is_none() {
        if let Ok(self_id) =
            inspect_process_token_identity(unsafe { GetCurrentProcess() }, std::process::id())
        {
            if !self_id.is_local_system
                && !is_disallowed_user_sid(&self_id.user_sid)
                && active_console_session_id == Some(self_id.session_id)
            {
                expected_user_sid = Some(self_id.user_sid);
            }
        }
    }

    PipeAuthPolicy::production_default(active_console_session_id, expected_user_sid)
}

#[cfg(target_os = "windows")]
fn verify_named_pipe_client_with_policy(
    pipe: &tokio::net::windows::named_pipe::NamedPipeServer,
    policy: &PipeAuthPolicy,
) -> Result<PipeClientIdentity, HostControlError> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::Pipes::{
        GetNamedPipeClientProcessId, GetNamedPipeClientSessionId,
    };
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

    let mut pipe_session_id: u32 = INVALID_WTS_SESSION_ID;
    unsafe { GetNamedPipeClientSessionId(pipe_handle, &mut pipe_session_id) }.map_err(|err| {
        HostControlError::PermissionDenied(format!(
            "GetNamedPipeClientSessionId 失败，拒绝未验证会话客户端: {err}"
        ))
    })?;

    let proc_handle =
        unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, client_pid) }.map_err(
            |err| {
                HostControlError::PermissionDenied(format!(
                    "OpenProcess(pid={client_pid}) 失败，拒绝未验证客户端: {err}"
                ))
            },
        )?;
    let proc_guard = OwnedPipeWinHandle(proc_handle);

    let identity = inspect_process_token_identity(proc_guard.0, client_pid)?;
    if identity.session_id != pipe_session_id {
        return Err(HostControlError::PermissionDenied(format!(
            "Named Pipe 会话 ID 与进程令牌 Session ID 不一致 (pipe_session={pipe_session_id}, token_session={})",
            identity.session_id
        )));
    }

    verify_client_identity_policy(&identity, policy)?;
    Ok(identity)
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

    fn sample_console_user() -> PipeClientIdentity {
        PipeClientIdentity {
            pid: 4242,
            user_sid: "S-1-5-21-1111111111-2222222222-3333333333-1001".to_string(),
            session_id: 1,
            integrity_rid: SECURITY_MANDATORY_MEDIUM_RID,
            is_app_container: false,
            is_local_system: false,
            is_administrator: false,
        }
    }

    fn sample_system_caller() -> PipeClientIdentity {
        PipeClientIdentity {
            pid: 500,
            user_sid: LOCAL_SYSTEM_SID.to_string(),
            session_id: 0,
            integrity_rid: SECURITY_MANDATORY_SYSTEM_RID,
            is_app_container: false,
            is_local_system: true,
            is_administrator: true,
        }
    }

    #[test]
    fn client_sid_and_session_policy_rejects_mismatched_sid_cross_session_and_restricted_sids() {
        let user = sample_console_user();
        let policy = PipeAuthPolicy::production_default(Some(1), Some(user.user_sid.clone()));

        // Matching console session + matching user SID passes.
        verify_client_identity_policy(&user, &policy).expect("matching console user passes");

        // LocalSystem in Session 0 passes.
        verify_client_identity_policy(&sample_system_caller(), &policy)
            .expect("LocalSystem passes");

        // Cross-session caller (e.g. RDP Session 2 while active console is Session 1) MUST be rejected.
        let mut rdp_caller = user.clone();
        rdp_caller.session_id = 2;
        assert!(matches!(
            verify_client_identity_policy(&rdp_caller, &policy),
            Err(HostControlError::PermissionDenied(_))
        ));

        // Non-SYSTEM caller in Session 0 MUST be rejected.
        let mut session0_user = user.clone();
        session0_user.session_id = 0;
        assert!(matches!(
            verify_client_identity_policy(&session0_user, &policy),
            Err(HostControlError::PermissionDenied(_))
        ));

        // Detached console (0xFFFFFFFF / None) rejects non-SYSTEM callers fail-closed.
        let detached_policy =
            PipeAuthPolicy::production_default(Some(INVALID_WTS_SESSION_ID), Some(user.user_sid.clone()));
        assert!(matches!(
            verify_client_identity_policy(&user, &detached_policy),
            Err(HostControlError::PermissionDenied(_))
        ));
        let none_console_policy =
            PipeAuthPolicy::production_default(None, Some(user.user_sid.clone()));
        assert!(matches!(
            verify_client_identity_policy(&user, &none_console_policy),
            Err(HostControlError::PermissionDenied(_))
        ));

        // Different Windows user SID in the same console session MUST be rejected.
        let mut other_user = user.clone();
        other_user.user_sid = "S-1-5-21-1111111111-2222222222-3333333333-1002".to_string();
        assert!(matches!(
            verify_client_identity_policy(&other_user, &policy),
            Err(HostControlError::PermissionDenied(_))
        ));

        // Unknown expected user SID fails closed for non-SYSTEM callers.
        let no_expected_sid_policy = PipeAuthPolicy::production_default(Some(1), None);
        assert!(matches!(
            verify_client_identity_policy(&user, &no_expected_sid_policy),
            Err(HostControlError::PermissionDenied(_))
        ));

        // Disallowed / restricted SIDs are unconditionally rejected even if policy allowlisted.
        for bad_sid in [
            "",
            "not-a-sid",
            "S-1-0-0",
            "S-1-1-0",
            "S-1-5-7",
            "S-1-5-19",
            "S-1-5-20",
            "S-1-5-32-546",
            "S-1-15-2-12345",
            "S-1-5-21-1111111111-2222222222-3333333333-501",
        ] {
            assert!(is_disallowed_user_sid(bad_sid), "must reject {bad_sid}");
            let mut bad_caller = user.clone();
            bad_caller.user_sid = bad_sid.to_string();
            let permissive = PipeAuthPolicy::production_default(Some(1), Some(bad_sid.to_string()));
            assert!(verify_client_identity_policy(&bad_caller, &permissive).is_err());
        }
    }

    #[test]
    fn per_rpc_method_policy_gates_shutdown_sas_and_denied_methods() {
        let user = sample_console_user();
        let policy = PipeAuthPolicy::production_default(Some(1), Some(user.user_sid.clone()));

        // Regular Medium-IL active console user: allowed read-only, interactive control, and SAS.
        for allowed in [
            rpc_methods::GET_STATUS,
            rpc_methods::LIST_CLIENTS,
            RPC_METHOD_VERIFY_CLIENT_PERMISSION,
            rpc_methods::PROBE,
            rpc_methods::SET_ALLOW_REMOTE,
            rpc_methods::ISSUE_OTP,
            rpc_methods::SUBMIT_PIN,
            rpc_methods::UPDATE_CLIENT_PERMISSION,
            rpc_methods::REVOKE_CLIENT,
            RPC_METHOD_ISOLATE_ENGINE,
            rpc_methods::DISCONNECT_SESSION,
            rpc_methods::OPEN_PERMISSION_SETTINGS,
            rpc_methods::SEND_SAS,
        ] {
            verify_rpc_method_policy(allowed, &user, &policy)
                .unwrap_or_else(|e| panic!("expected {allowed} to be allowed for console user: {e}"));
        }

        // Medium-IL non-admin user MUST be denied `host.shutdown`!
        assert!(matches!(
            verify_rpc_method_policy(rpc_methods::SHUTDOWN, &user, &policy),
            Err(HostControlError::PermissionDenied(_))
        ));

        // Elevated Administrator (High IL + admin group) and LocalSystem ARE allowed `host.shutdown`.
        let mut elevated_admin = user.clone();
        elevated_admin.integrity_rid = SECURITY_MANDATORY_HIGH_RID;
        elevated_admin.is_administrator = true;
        verify_rpc_method_policy(rpc_methods::SHUTDOWN, &elevated_admin, &policy)
            .expect("elevated admin may call host.shutdown");
        verify_rpc_method_policy(rpc_methods::SHUTDOWN, &sample_system_caller(), &policy)
            .expect("LocalSystem may call host.shutdown");

        // Allowlisted secondary user (not the primary console user) cannot invoke SendSAS.
        let mut secondary = user.clone();
        secondary.user_sid = "S-1-5-21-1111111111-2222222222-3333333333-1099".to_string();
        let mut policy_with_secondary = policy.clone();
        policy_with_secondary
            .allowed_user_sids
            .push(secondary.user_sid.clone());
        verify_rpc_method_policy(rpc_methods::GET_STATUS, &secondary, &policy_with_secondary)
            .expect("allowlisted secondary user may read status");
        assert!(matches!(
            verify_rpc_method_policy(rpc_methods::SEND_SAS, &secondary, &policy_with_secondary),
            Err(HostControlError::PermissionDenied(_))
        ));

        // Explicit per-method denylist blocks targeted RPC.
        let mut deny_policy = policy.clone();
        deny_policy
            .denied_methods
            .push(rpc_methods::ISSUE_OTP.to_string());
        assert!(matches!(
            verify_rpc_method_policy(rpc_methods::ISSUE_OTP, &user, &deny_policy),
            Err(HostControlError::PermissionDenied(_))
        ));
    }

    #[tokio::test]
    async fn rpc_stream_with_caller_enforces_per_method_authorization() {
        let handler: Arc<dyn HostControlContract> =
            Arc::new(linkpulse_core::NoopHostControl::default());
        let user = sample_console_user();
        let policy = PipeAuthPolicy::production_default(Some(1), Some(user.user_sid.clone()));

        let (server_io, mut client_io) = tokio::io::duplex(16 * 1024);
        let server_task = tokio::spawn(serve_rpc_stream_with_caller(
            server_io,
            handler,
            user,
            policy,
            MAX_RPC_FRAME_BYTES,
            Duration::from_secs(2),
        ));

        // Allowed method succeeds.
        let st: linkpulse_proto::HostRuntimeStatus =
            call_rpc_stream(&mut client_io, rpc_methods::GET_STATUS, json!({}))
                .await
                .expect("get_status allowed for console user");
        assert_eq!(st.contract_version, linkpulse_proto::HOST_CONTRACT_VERSION);

        // Privileged `host.shutdown` is rejected with PermissionDenied for Medium-IL user.
        let shutdown_err = call_rpc_stream::<_, Value>(&mut client_io, rpc_methods::SHUTDOWN, json!({}))
            .await
            .expect_err("Medium-IL user must be denied host.shutdown");
        assert!(matches!(shutdown_err, HostControlError::PermissionDenied(_)));

        drop(client_io);
        let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
    }

    #[tokio::test]
    async fn rpc_stream_disconnects_immediately_when_caller_session_mismatches_policy() {
        let handler: Arc<dyn HostControlContract> =
            Arc::new(linkpulse_core::NoopHostControl::default());
        let user = sample_console_user(); // session 1
        // Active console has switched to session 2!
        let switched_policy = PipeAuthPolicy::production_default(
            Some(2),
            Some("S-1-5-21-1111111111-2222222222-3333333333-1002".to_string()),
        );

        let (server_io, mut client_io) = tokio::io::duplex(16 * 1024);
        let server_task = tokio::spawn(serve_rpc_stream_with_caller(
            server_io,
            handler,
            user,
            switched_policy,
            MAX_RPC_FRAME_BYTES,
            Duration::from_secs(5),
        ));

        let err = call_rpc_stream::<_, Value>(&mut client_io, rpc_methods::SEND_SAS, json!({}))
            .await
            .expect_err("mismatched session must be rejected");
        assert!(matches!(err, HostControlError::PermissionDenied(_)));

        // Server MUST disconnect immediately without waiting for client drop or read timeout!
        tokio::time::timeout(Duration::from_millis(500), server_task)
            .await
            .expect("server MUST disconnect stream immediately on session mismatch")
            .unwrap();
    }

    struct SpyHostControl {
        sensitive_calls: std::sync::atomic::AtomicUsize,
    }

    impl SpyHostControl {
        fn new() -> Self {
            Self {
                sensitive_calls: std::sync::atomic::AtomicUsize::new(0),
            }
        }

        fn sensitive_call_count(&self) -> usize {
            self.sensitive_calls
                .load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    #[async_trait::async_trait]
    impl HostControlContract for SpyHostControl {
        async fn status(&self) -> Result<linkpulse_proto::HostRuntimeStatus, HostControlError> {
            Ok(linkpulse_proto::HostRuntimeStatus::default())
        }

        async fn probe(
            &self,
            _allow_remote: bool,
        ) -> Result<linkpulse_proto::HostRuntimeStatus, HostControlError> {
            self.sensitive_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(linkpulse_proto::HostRuntimeStatus::default())
        }

        async fn set_allow_remote(
            &self,
            _allow: bool,
        ) -> Result<linkpulse_proto::HostRuntimeStatus, HostControlError> {
            self.sensitive_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(linkpulse_proto::HostRuntimeStatus::default())
        }

        async fn issue_engine_otp(
            &self,
            _client_name: &str,
        ) -> Result<linkpulse_proto::EngineOtpTicket, HostControlError> {
            self.sensitive_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err(HostControlError::Unsupported)
        }

        async fn submit_engine_pin(
            &self,
            _pin: &str,
            _client_name: &str,
        ) -> Result<(), HostControlError> {
            self.sensitive_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }

        async fn list_clients(
            &self,
        ) -> Result<Vec<linkpulse_proto::PairedEngineClient>, HostControlError> {
            self.sensitive_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(Vec::new())
        }

        async fn update_client_permission(
            &self,
            _uuid: &str,
            _perm: LinkPulsePermission,
            _always_vdisp: bool,
        ) -> Result<(), HostControlError> {
            self.sensitive_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }

        async fn revoke_client(&self, _uuid: &str) -> Result<(), HostControlError> {
            self.sensitive_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }

        async fn disconnect_session(&self, _uuid: Option<&str>) -> Result<(), HostControlError> {
            self.sensitive_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }

        async fn send_sas(&self) -> Result<(), HostControlError> {
            self.sensitive_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }

        async fn open_permission_settings(
            &self,
            _kind: PermissionKind,
        ) -> Result<(), HostControlError> {
            self.sensitive_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }

        async fn shutdown(&self) -> Result<(), HostControlError> {
            self.sensitive_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }

        async fn verify_client_permission(
            &self,
            _uuid: &str,
            _expected: LinkPulsePermission,
        ) -> Result<bool, HostControlError> {
            self.sensitive_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(true)
        }

        async fn isolate_engine(
            &self,
            _reason: &str,
        ) -> Result<linkpulse_proto::HostRuntimeStatus, HostControlError> {
            self.sensitive_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(linkpulse_proto::HostRuntimeStatus::default())
        }
    }

    #[tokio::test]
    async fn long_lived_rpc_stream_rejects_sensitive_rpcs_and_disconnects_on_session_switch() {
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Mutex,
        };

        let sensitive_cases: [(&str, Value); 11] = [
            (rpc_methods::SEND_SAS, json!({})),
            (rpc_methods::SET_ALLOW_REMOTE, json!({ "allow": false })),
            (rpc_methods::LIST_CLIENTS, json!({})),
            (
                rpc_methods::UPDATE_CLIENT_PERMISSION,
                json!({
                    "uuid": "client-1",
                    "permission": LinkPulsePermission::view_only(),
                    "always_use_virtual_display": false
                }),
            ),
            (
                RPC_METHOD_VERIFY_CLIENT_PERMISSION,
                json!({
                    "uuid": "client-1",
                    "permission": LinkPulsePermission::view_only()
                }),
            ),
            (rpc_methods::REVOKE_CLIENT, json!({ "uuid": "client-1" })),
            (rpc_methods::ISSUE_OTP, json!({ "client_name": "Peer" })),
            (
                rpc_methods::SUBMIT_PIN,
                json!({ "pin": "1234", "client_name": "Peer" }),
            ),
            (rpc_methods::SHUTDOWN, json!({})),
            (rpc_methods::DISCONNECT_SESSION, json!({ "uuid": null })),
            (RPC_METHOD_ISOLATE_ENGINE, json!({ "reason": "test" })),
        ];

        for (method, params) in sensitive_cases {
            let spy = Arc::new(SpyHostControl::new());
            let handler: Arc<dyn HostControlContract> = spy.clone();

            // Even an elevated Administrator in Session 1 MUST be rejected and disconnected once
            // Fast User Switching moves the active physical console to Session 2!
            let mut caller = sample_console_user();
            caller.integrity_rid = SECURITY_MANDATORY_HIGH_RID;
            caller.is_administrator = true;

            let initial_policy =
                PipeAuthPolicy::production_default(Some(1), Some(caller.user_sid.clone()));
            let live_policy = Arc::new(Mutex::new(initial_policy.clone()));
            let refresh_count = Arc::new(AtomicUsize::new(0));

            let policy_for_srv = Arc::clone(&live_policy);
            let refreshes_for_srv = Arc::clone(&refresh_count);
            let (server_io, mut client_io) = tokio::io::duplex(16 * 1024);
            let server_task = tokio::spawn(serve_rpc_stream_with_live_policy(
                server_io,
                handler,
                caller,
                move || {
                    refreshes_for_srv.fetch_add(1, Ordering::SeqCst);
                    policy_for_srv.lock().unwrap().clone()
                },
                MAX_RPC_FRAME_BYTES,
                Duration::from_secs(5),
            ));

            // 1. While Session 1 is active, RPC on the long-lived stream succeeds.
            let st: linkpulse_proto::HostRuntimeStatus =
                call_rpc_stream(&mut client_io, rpc_methods::GET_STATUS, json!({}))
                    .await
                    .expect("initial get_status while session 1 active");
            assert_eq!(st.contract_version, linkpulse_proto::HOST_CONTRACT_VERSION);
            assert_eq!(refresh_count.load(Ordering::SeqCst), 1);

            // 2. Simulate Fast User Switching: active console changes to Session 2 / User B.
            *live_policy.lock().unwrap() = PipeAuthPolicy::production_default(
                Some(2),
                Some("S-1-5-21-1111111111-2222222222-3333333333-1002".to_string()),
            );

            // 3. Sensitive RPC on the SAME long-lived stream MUST be rejected with PermissionDenied
            //    and MUST NEVER reach the underlying handler!
            let err = call_rpc_stream::<_, Value>(&mut client_io, method, params)
                .await
                .expect_err(&format!("{method} MUST be rejected after console session switch"));
            assert!(
                matches!(err, HostControlError::PermissionDenied(_)),
                "method={method}: expected PermissionDenied, got {err:?}"
            );
            assert_eq!(
                spy.sensitive_call_count(),
                0,
                "method={method}: handler MUST NOT execute after session switch"
            );
            assert_eq!(
                refresh_count.load(Ordering::SeqCst),
                2,
                "method={method}: policy provider MUST be refreshed before every RPC"
            );

            // 4. Server MUST close/disconnect the stream immediately (without client drop).
            tokio::time::timeout(Duration::from_millis(500), server_task)
                .await
                .expect(&format!("{method}: server MUST disconnect immediately"))
                .unwrap();

            // 5. Even if console switches BACK to Session 1, the old connection is already dead.
            *live_policy.lock().unwrap() = initial_policy;
            let after_err =
                call_rpc_stream::<_, Value>(&mut client_io, rpc_methods::GET_STATUS, json!({}))
                    .await
                    .expect_err("disconnected stream must not accept further RPCs");
            assert!(
                matches!(after_err, HostControlError::Ipc(_)),
                "method={method}: expected Ipc disconnect error, got {after_err:?}"
            );
        }
    }

    #[tokio::test]
    async fn long_lived_rpc_stream_handles_same_session_user_switch_console_detach_and_localsystem() {
        use std::sync::Mutex;

        // A. Same session ID (1), but logged-in user SID switches from User A to User B -> disconnect.
        {
            let spy = Arc::new(SpyHostControl::new());
            let handler: Arc<dyn HostControlContract> = spy.clone();
            let user_a = sample_console_user();
            let live_policy = Arc::new(Mutex::new(PipeAuthPolicy::production_default(
                Some(1),
                Some(user_a.user_sid.clone()),
            )));
            let policy_srv = Arc::clone(&live_policy);
            let (server_io, mut client_io) = tokio::io::duplex(16 * 1024);
            let server_task = tokio::spawn(serve_rpc_stream_with_live_policy(
                server_io,
                handler,
                user_a,
                move || policy_srv.lock().unwrap().clone(),
                MAX_RPC_FRAME_BYTES,
                Duration::from_secs(5),
            ));

            let _: linkpulse_proto::HostRuntimeStatus =
                call_rpc_stream(&mut client_io, rpc_methods::GET_STATUS, json!({}))
                    .await
                    .expect("initial call succeeds");

            // User B logs into session 1
            *live_policy.lock().unwrap() = PipeAuthPolicy::production_default(
                Some(1),
                Some("S-1-5-21-1111111111-2222222222-3333333333-1002".to_string()),
            );

            let err =
                call_rpc_stream::<_, Value>(&mut client_io, rpc_methods::ISSUE_OTP, json!({ "client_name": "Peer" }))
                    .await
                    .expect_err("user SID switch must reject RPC");
            assert!(matches!(err, HostControlError::PermissionDenied(_)));
            assert_eq!(spy.sensitive_call_count(), 0);
            tokio::time::timeout(Duration::from_millis(500), server_task)
                .await
                .expect("must disconnect on user SID switch")
                .unwrap();
        }

        // B. Console detaches (active_console_session_id -> None) -> disconnect.
        {
            let spy = Arc::new(SpyHostControl::new());
            let handler: Arc<dyn HostControlContract> = spy.clone();
            let user_a = sample_console_user();
            let live_policy = Arc::new(Mutex::new(PipeAuthPolicy::production_default(
                Some(1),
                Some(user_a.user_sid.clone()),
            )));
            let policy_srv = Arc::clone(&live_policy);
            let (server_io, mut client_io) = tokio::io::duplex(16 * 1024);
            let server_task = tokio::spawn(serve_rpc_stream_with_live_policy(
                server_io,
                handler,
                user_a,
                move || policy_srv.lock().unwrap().clone(),
                MAX_RPC_FRAME_BYTES,
                Duration::from_secs(5),
            ));

            let _: linkpulse_proto::HostRuntimeStatus =
                call_rpc_stream(&mut client_io, rpc_methods::GET_STATUS, json!({}))
                    .await
                    .expect("initial call succeeds");

            *live_policy.lock().unwrap() = PipeAuthPolicy::production_default(None, None);

            let err =
                call_rpc_stream::<_, Value>(&mut client_io, rpc_methods::SEND_SAS, json!({}))
                    .await
                    .expect_err("console detach must reject RPC");
            assert!(matches!(err, HostControlError::PermissionDenied(_)));
            assert_eq!(spy.sensitive_call_count(), 0);
            tokio::time::timeout(Duration::from_millis(500), server_task)
                .await
                .expect("must disconnect on console detach")
                .unwrap();
        }

        // C. Verified LocalSystem caller continues operating cleanly across console switches.
        {
            let handler: Arc<dyn HostControlContract> = Arc::new(SpyHostControl::new());
            let sys = sample_system_caller();
            let live_policy = Arc::new(Mutex::new(PipeAuthPolicy::production_default(
                Some(1),
                Some("S-1-5-21-1111111111-2222222222-3333333333-1001".to_string()),
            )));
            let policy_srv = Arc::clone(&live_policy);
            let (server_io, mut client_io) = tokio::io::duplex(16 * 1024);
            let server_task = tokio::spawn(serve_rpc_stream_with_live_policy(
                server_io,
                handler,
                sys,
                move || policy_srv.lock().unwrap().clone(),
                MAX_RPC_FRAME_BYTES,
                Duration::from_secs(5),
            ));

            let _: linkpulse_proto::HostRuntimeStatus =
                call_rpc_stream(&mut client_io, rpc_methods::GET_STATUS, json!({}))
                    .await
                    .expect("LocalSystem initial call");
            *live_policy.lock().unwrap() = PipeAuthPolicy::production_default(
                Some(2),
                Some("S-1-5-21-1111111111-2222222222-3333333333-1002".to_string()),
            );
            let _: Value =
                call_rpc_stream(&mut client_io, rpc_methods::SEND_SAS, json!({}))
                    .await
                    .expect("LocalSystem remains authorized across user switch");

            drop(client_io);
            let _ = tokio::time::timeout(Duration::from_secs(1), server_task).await;
        }
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn current_process_token_extracts_valid_windows_user_sid_and_session() {
        use windows::Win32::System::Threading::GetCurrentProcess;

        let id = inspect_process_token_identity(unsafe { GetCurrentProcess() }, std::process::id())
            .expect("inspect current process identity");
        assert!(
            id.user_sid.starts_with("S-1-"),
            "expected valid Windows SID, got {}",
            id.user_sid
        );
        assert!(!is_disallowed_user_sid(&id.user_sid));
        assert!(!id.is_app_container);
        assert!(id.integrity_rid >= SECURITY_MANDATORY_MEDIUM_RID);
        assert_eq!(current_process_user_sid().expect("current sid"), id.user_sid);
    }
}
