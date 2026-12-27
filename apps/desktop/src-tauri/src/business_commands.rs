//! Desktop Tauri IPC commands for P2–P4 ordinary-user host tools.
//!
//! Command names and parameter shapes are frozen here to match `apps/desktop/src/lib/tauriBridge.ts`.
//! Full business runtime implementations are filled in Wave 2 by `w2-tauri-business`.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use linkpulse_core::foundation::{NoopTransferSink, TransferSink};
use linkpulse_proto::{
    AssistCodeMode, AssistCodeTicket, AssistDeviceIdentity, AssistRedeemRequest,
    AssistRedeemResponse, ClipboardFileDescriptor, DeviceRemarkRequest, PartnerFavorite,
    PortForwardRule, RemoteDirEntry, SessionPermission, TransferItem, TransferRequest,
};
use serde_json::Value;
use tauri::{AppHandle, State};

use crate::DesktopState;

/// Ordinary-user desktop business runtime holding preferences, client lock, send-float,
/// and P2–P4 tool adapters.
pub(crate) struct BusinessRuntime {
    #[allow(dead_code)]
    pub(crate) data_dir: PathBuf,
    transfer_sink: Arc<dyn TransferSink>,
    file_drop_enabled: bool,
}

impl BusinessRuntime {
    pub(crate) fn new(data_dir: PathBuf) -> Self {
        Self {
            data_dir,
            transfer_sink: Arc::new(NoopTransferSink),
            file_drop_enabled: false,
        }
    }

    pub(crate) fn transfer_wiring(&self) -> (Arc<dyn TransferSink>, Option<Arc<dyn TransferSink>>) {
        let active_drop = if self.file_drop_enabled {
            Some(Arc::clone(&self.transfer_sink))
        } else {
            None
        };
        (Arc::clone(&self.transfer_sink), active_drop)
    }
}

fn unimplemented_tool(name: &str) -> String {
    format!("{name} 尚未启用")
}

#[tauri::command]
pub(crate) async fn terminal_open(
    _request: Value,
    _app_handle: AppHandle,
    _state: State<'_, DesktopState>,
) -> Result<Value, String> {
    Err(unimplemented_tool("远端终端服务"))
}

#[tauri::command]
pub(crate) async fn terminal_write(
    _terminal_id: String,
    _data_b64: String,
    _state: State<'_, DesktopState>,
) -> Result<(), String> {
    Err(unimplemented_tool("远端终端服务"))
}

#[tauri::command]
pub(crate) async fn terminal_resize(
    _terminal_id: String,
    _cols: u16,
    _rows: u16,
    _state: State<'_, DesktopState>,
) -> Result<(), String> {
    Err(unimplemented_tool("远端终端服务"))
}

#[tauri::command]
pub(crate) async fn terminal_close(
    _terminal_id: String,
    _state: State<'_, DesktopState>,
) -> Result<(), String> {
    Err(unimplemented_tool("远端终端服务"))
}

#[tauri::command]
pub(crate) async fn port_forward_list(
    _target_device_id: String,
    _state: State<'_, DesktopState>,
) -> Result<Vec<PortForwardRule>, String> {
    Err(unimplemented_tool("端口映射服务"))
}

#[tauri::command]
pub(crate) async fn port_forward_upsert(
    _target_device_id: String,
    _rule: PortForwardRule,
    _state: State<'_, DesktopState>,
) -> Result<PortForwardRule, String> {
    Err(unimplemented_tool("端口映射服务"))
}

#[tauri::command]
pub(crate) async fn port_forward_remove(
    _target_device_id: String,
    _rule_id: String,
    _state: State<'_, DesktopState>,
) -> Result<(), String> {
    Err(unimplemented_tool("端口映射服务"))
}

#[tauri::command]
pub(crate) async fn clipboard_get_state(
    _target_device_id: Option<String>,
    _state: State<'_, DesktopState>,
) -> Result<Value, String> {
    Err(unimplemented_tool("剪贴板同步服务"))
}

#[tauri::command]
pub(crate) async fn clipboard_sync_text(
    _target_device_id: String,
    _text: String,
    _state: State<'_, DesktopState>,
) -> Result<(), String> {
    Err(unimplemented_tool("剪贴板同步服务"))
}

#[tauri::command]
pub(crate) async fn clipboard_offer_files(
    _target_device_id: String,
    _files: Vec<ClipboardFileDescriptor>,
    _state: State<'_, DesktopState>,
) -> Result<(), String> {
    Err(unimplemented_tool("剪贴板文件同步服务"))
}

#[tauri::command]
pub(crate) async fn clipboard_request_files(
    _target_device_id: String,
    _descriptor_ids: Vec<String>,
    _local_dir: String,
    _state: State<'_, DesktopState>,
) -> Result<Vec<TransferItem>, String> {
    Err(unimplemented_tool("剪贴板文件同步服务"))
}

#[tauri::command]
pub(crate) async fn file_transfer_list_dir(
    _target_device_id: String,
    _remote_path: String,
    _state: State<'_, DesktopState>,
) -> Result<Vec<RemoteDirEntry>, String> {
    Err(unimplemented_tool("远端文件浏览服务"))
}

#[tauri::command]
pub(crate) async fn file_transfer_list_queue(
    _target_device_id: Option<String>,
    _state: State<'_, DesktopState>,
) -> Result<Vec<TransferItem>, String> {
    Err(unimplemented_tool("文件传输队列服务"))
}

#[tauri::command]
pub(crate) async fn file_transfer_start(
    _target_device_id: String,
    _request: TransferRequest,
    _app_handle: AppHandle,
    _state: State<'_, DesktopState>,
) -> Result<TransferItem, String> {
    Err(unimplemented_tool("文件传输服务"))
}

#[tauri::command]
pub(crate) async fn file_transfer_pause(
    _transfer_id: String,
    _state: State<'_, DesktopState>,
) -> Result<TransferItem, String> {
    Err(unimplemented_tool("文件传输服务"))
}

#[tauri::command]
pub(crate) async fn file_transfer_resume(
    _transfer_id: String,
    _state: State<'_, DesktopState>,
) -> Result<TransferItem, String> {
    Err(unimplemented_tool("文件传输服务"))
}

#[tauri::command]
pub(crate) async fn file_transfer_cancel(
    _transfer_id: String,
    _reason: Option<String>,
    _state: State<'_, DesktopState>,
) -> Result<(), String> {
    Err(unimplemented_tool("文件传输服务"))
}

#[tauri::command]
pub(crate) async fn send_float_set_visible(
    _visible: bool,
    _app_handle: AppHandle,
    _state: State<'_, DesktopState>,
) -> Result<bool, String> {
    Err(unimplemented_tool("被控端发送浮窗服务"))
}

#[tauri::command]
pub(crate) async fn send_float_enqueue_drop(
    _paths: Vec<String>,
    _app_handle: AppHandle,
    _state: State<'_, DesktopState>,
) -> Result<Vec<TransferItem>, String> {
    Err(unimplemented_tool("被控端拖拽发送服务"))
}

#[tauri::command]
pub(crate) async fn assist_get_identity(
    _state: State<'_, DesktopState>,
) -> Result<AssistDeviceIdentity, String> {
    Err(unimplemented_tool("远程协助模块"))
}

#[tauri::command]
pub(crate) async fn assist_set_config(
    _allow_assist: bool,
    _code_mode: AssistCodeMode,
    _state: State<'_, DesktopState>,
) -> Result<AssistDeviceIdentity, String> {
    Err(unimplemented_tool("远程协助模块"))
}

#[tauri::command]
pub(crate) async fn assist_create_ticket(
    _allowed_permissions: SessionPermission,
    _max_duration_secs: u64,
    _state: State<'_, DesktopState>,
) -> Result<AssistCodeTicket, String> {
    Err(unimplemented_tool("远程协助模块"))
}

#[tauri::command]
pub(crate) async fn assist_redeem(
    _request: AssistRedeemRequest,
    _state: State<'_, DesktopState>,
) -> Result<AssistRedeemResponse, String> {
    Err(unimplemented_tool("远程协助模块"))
}

#[tauri::command]
pub(crate) async fn assist_revoke_ticket(
    _assist_id: String,
    _state: State<'_, DesktopState>,
) -> Result<(), String> {
    Err(unimplemented_tool("远程协助模块"))
}

#[tauri::command]
pub(crate) async fn favorite_list(
    _state: State<'_, DesktopState>,
) -> Result<Vec<PartnerFavorite>, String> {
    Err(unimplemented_tool("收藏伙伴服务"))
}

#[tauri::command]
pub(crate) async fn favorite_add(
    _favorite: Value,
    _state: State<'_, DesktopState>,
) -> Result<PartnerFavorite, String> {
    Err(unimplemented_tool("收藏伙伴服务"))
}

#[tauri::command]
pub(crate) async fn favorite_remove(
    _device_id: String,
    _state: State<'_, DesktopState>,
) -> Result<(), String> {
    Err(unimplemented_tool("收藏伙伴服务"))
}

#[tauri::command]
pub(crate) async fn device_remark_list(
    _state: State<'_, DesktopState>,
) -> Result<HashMap<String, String>, String> {
    Err(unimplemented_tool("设备备注服务"))
}

#[tauri::command]
pub(crate) async fn device_remark_set(
    _device_id: String,
    _request: DeviceRemarkRequest,
    _state: State<'_, DesktopState>,
) -> Result<Value, String> {
    Err(unimplemented_tool("设备备注服务"))
}

#[tauri::command]
pub(crate) async fn device_remark_remove(
    _device_id: String,
    _state: State<'_, DesktopState>,
) -> Result<(), String> {
    Err(unimplemented_tool("设备备注服务"))
}

#[tauri::command]
pub(crate) async fn desktop_prefs_get(_state: State<'_, DesktopState>) -> Result<Value, String> {
    Err(unimplemented_tool("桌面偏好配置服务"))
}

#[tauri::command]
pub(crate) async fn desktop_prefs_update(
    _patch: Value,
    _app_handle: AppHandle,
    _state: State<'_, DesktopState>,
) -> Result<Value, String> {
    Err(unimplemented_tool("桌面偏好配置服务"))
}

#[tauri::command]
pub(crate) async fn client_lock_status(_state: State<'_, DesktopState>) -> Result<Value, String> {
    Err(unimplemented_tool("客户端锁定服务"))
}

#[tauri::command]
pub(crate) async fn client_lock_set_password(
    _password: String,
    _state: State<'_, DesktopState>,
) -> Result<Value, String> {
    Err(unimplemented_tool("客户端锁定服务"))
}

#[tauri::command]
pub(crate) async fn client_lock_verify(
    _password: String,
    _state: State<'_, DesktopState>,
) -> Result<bool, String> {
    Err(unimplemented_tool("客户端锁定服务"))
}

#[tauri::command]
pub(crate) async fn client_lock_clear(
    _current_password: String,
    _state: State<'_, DesktopState>,
) -> Result<Value, String> {
    Err(unimplemented_tool("客户端锁定服务"))
}

#[tauri::command]
pub(crate) async fn client_lock_now(_state: State<'_, DesktopState>) -> Result<Value, String> {
    Err(unimplemented_tool("客户端锁定服务"))
}
