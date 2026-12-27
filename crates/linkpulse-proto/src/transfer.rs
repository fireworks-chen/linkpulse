use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Direction of a file transfer relative to the initiating controller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferDirection {
    Upload,
    Download,
}

/// Lifecycle state of an active or completed transfer item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferState {
    Pending,
    Active,
    Paused,
    Completed,
    Cancelled,
    Failed,
}

/// Destination filename collision policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictPolicy {
    #[default]
    Rename,
    Overwrite,
    Skip,
}

/// Entry point that initiated a transfer—all converge into one `TransferManager`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferSourceKind {
    #[default]
    FileManager,
    WindowDrop,
    HostSendFloat,
    ClipboardFile,
}

/// Directory entry returned by remote filesystem browsing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteDirEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size_bytes: u64,
    #[serde(default)]
    pub modified_at: Option<DateTime<Utc>>,
}

/// Snapshot of a single transfer task rendered in UI and persisted for resume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferItem {
    pub transfer_id: Uuid,
    pub direction: TransferDirection,
    #[serde(default)]
    pub source_kind: TransferSourceKind,
    pub file_name: String,
    pub local_path: String,
    pub remote_path: String,
    pub total_bytes: u64,
    pub transferred_bytes: u64,
    #[serde(default)]
    pub sha256: Option<String>,
    pub state: TransferState,
    #[serde(default)]
    pub conflict_policy: ConflictPolicy,
    #[serde(default)]
    pub error: Option<String>,
}

/// Request accepted by `TransferSink::enqueue` from File Manager, GPU window drop,
/// host send-float overlay, or clipboard file paste.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferRequest {
    pub transfer_id: Uuid,
    pub direction: TransferDirection,
    #[serde(default)]
    pub source_kind: TransferSourceKind,
    pub local_path: String,
    pub remote_dir: String,
    #[serde(default)]
    pub conflict_policy: ConflictPolicy,
}

/// Wire protocol messages carried on the `:48191` `Transfer` stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum TransferMessage {
    ListDir {
        path: String,
    },
    DirListing {
        path: String,
        entries: Vec<RemoteDirEntry>,
    },
    Start {
        transfer_id: Uuid,
        direction: TransferDirection,
        #[serde(default)]
        source_kind: TransferSourceKind,
        file_name: String,
        remote_dir: String,
        total_bytes: u64,
        #[serde(default)]
        resume_offset: u64,
        #[serde(default)]
        conflict_policy: ConflictPolicy,
    },
    Accept {
        transfer_id: Uuid,
        accepted: bool,
        #[serde(default)]
        resume_offset: u64,
        #[serde(default)]
        resolved_path: Option<String>,
        #[serde(default)]
        reason: Option<String>,
    },
    Chunk {
        transfer_id: Uuid,
        offset: u64,
        data_b64: String,
        #[serde(default)]
        eof: bool,
    },
    Progress {
        transfer_id: Uuid,
        transferred_bytes: u64,
        total_bytes: u64,
        state: TransferState,
    },
    Complete {
        transfer_id: Uuid,
        sha256: String,
        saved_path: String,
    },
    VerifyUpload {
        transfer_id: Uuid,
        expected_sha256: String,
    },
    Pause {
        transfer_id: Uuid,
    },
    Resume {
        transfer_id: Uuid,
        offset: u64,
    },
    Cancel {
        transfer_id: Uuid,
        #[serde(default)]
        reason: Option<String>,
    },
    Error {
        transfer_id: Uuid,
        message: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transfer_message_serde_roundtrip() {
        let msg = TransferMessage::Start {
            transfer_id: Uuid::new_v4(),
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::WindowDrop,
            file_name: "demo.zip".to_string(),
            remote_dir: "Downloads".to_string(),
            total_bytes: 1024,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Rename,
        };
        let json = serde_json::to_string(&msg).expect("serialize transfer msg");
        let back: TransferMessage = serde_json::from_str(&json).expect("deserialize transfer msg");
        assert_eq!(back, msg);
    }
}
