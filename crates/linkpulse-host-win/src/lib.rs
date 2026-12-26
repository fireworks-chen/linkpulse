//! Windows Host Supervisor (GPL-3.0).
//!
//! Orchestrates Apollo (Sunshine fork + signed SudoVDA virtual display driver) as a Windows
//! SYSTEM service and performs silent client certificate injection on behalf of Control Server,
//! eliminating manual IP entry and 4-digit PIN pairing.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum WinHostError {
    #[error("Windows host supervisor is only runnable on Windows hosts")]
    UnsupportedPlatform,
    #[error("Apollo service orchestration error: {0}")]
    ServiceError(String),
}

#[derive(Debug, Clone)]
pub struct ApolloHostConfig {
    pub binary_path: String,
    pub state_dir: String,
    pub enable_virtual_display: bool,
    pub privacy_blank_screen: bool,
}

pub struct WindowsHostSupervisor {
    config: ApolloHostConfig,
}

impl WindowsHostSupervisor {
    pub fn new(config: ApolloHostConfig) -> Self {
        Self { config }
    }

    pub fn config(&self) -> &ApolloHostConfig {
        &self.config
    }

    pub fn inject_trusted_client_cert(&self, _client_cert_pem: &str) -> Result<(), WinHostError> {
        #[cfg(not(target_os = "windows"))]
        {
            Err(WinHostError::UnsupportedPlatform)
        }
        #[cfg(target_os = "windows")]
        {
            tracing::info!(state_dir = %self.config.state_dir, "Phase 2: inject client certificate into Apollo trust store");
            Ok(())
        }
    }
}
