use crate::foundation::{DeviceIdentityRef, FoundationError};

/// Frozen TLS 1.3 + ALPN `h2` server configuration builder for `:48191`.
#[derive(Debug, Clone)]
pub struct BusTlsServerConfig {
    pub identity: DeviceIdentityRef,
    pub require_client_auth: bool,
}

/// Frozen TLS 1.3 + ALPN `h2` client configuration builder with SPKI pinning for `:48191`.
#[derive(Debug, Clone)]
pub struct BusTlsClientConfig {
    pub identity: DeviceIdentityRef,
    pub expected_server_spki_sha256: Option<String>,
}

impl BusTlsServerConfig {
    pub fn validate(&self) -> Result<(), FoundationError> {
        if self.identity.cert_pem.is_none() || self.identity.key_pem.is_none() {
            return Err(FoundationError::InvalidInput(
                "服务端 TLS 身份缺少证书或私钥".to_string(),
            ));
        }
        Ok(())
    }
}

impl BusTlsClientConfig {
    pub fn validate(&self) -> Result<(), FoundationError> {
        if self.identity.spki_sha256.trim().is_empty() {
            return Err(FoundationError::InvalidInput(
                "客户端身份缺少 SPKI 指纹".to_string(),
            ));
        }
        Ok(())
    }
}
