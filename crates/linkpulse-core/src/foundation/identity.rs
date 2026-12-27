use serde::{Deserialize, Serialize};

/// Immutable device identity anchor pinned by full SPKI SHA-256 fingerprint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceIdentityRef {
    pub device_id: String,
    pub spki_sha256: String,
    #[serde(default)]
    pub cert_pem: Option<String>,
    #[serde(skip_serializing, default)]
    pub key_pem: Option<String>,
}

impl DeviceIdentityRef {
    pub fn public_only(device_id: impl Into<String>, spki_sha256: impl Into<String>) -> Self {
        Self {
            device_id: device_id.into(),
            spki_sha256: spki_sha256.into(),
            cert_pem: None,
            key_pem: None,
        }
    }
}
