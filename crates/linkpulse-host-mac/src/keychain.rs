//! macOS `Security.framework` Keychain implementation of [`linkpulse_core::SecretVault`].
//!
//! Uses service name `io.linkpulse.desktop.vault` on macOS and transparently falls back
//! to [`linkpulse_core::FileSecretVault`] on non-macOS targets (or when Keychain access
//! is unavailable in headless/CI environments if a fallback directory was configured).

use std::path::{Path, PathBuf};

use linkpulse_core::{FileSecretVault, SecretVault, TrustStoreError};

/// Canonical macOS Keychain `kSecAttrService` name for LinkPulse desktop secrets.
pub const KEYCHAIN_SERVICE_NAME: &str = "io.linkpulse.desktop.vault";

/// macOS Keychain-backed [`SecretVault`] with non-macOS [`FileSecretVault`] fallback.
pub struct MacKeychainVault {
    service: String,
    fallback: Option<FileSecretVault>,
}

impl MacKeychainVault {
    /// Creates a Keychain vault using the default `io.linkpulse.desktop.vault` service,
    /// with a `FileSecretVault` fallback inside `data_dir` for non-macOS builds or locked
    /// headless CI keychains.
    pub fn new(data_dir: impl AsRef<Path>) -> Self {
        Self {
            service: KEYCHAIN_SERVICE_NAME.to_string(),
            fallback: Some(FileSecretVault::new(data_dir)),
        }
    }

    /// Creates a Keychain vault with a custom service name and optional file fallback dir.
    pub fn with_service(service: impl Into<String>, fallback_dir: Option<PathBuf>) -> Self {
        Self {
            service: service.into(),
            fallback: fallback_dir.map(FileSecretVault::new),
        }
    }

    /// Returns the configured Keychain service name.
    pub fn service_name(&self) -> &str {
        &self.service
    }
}

impl SecretVault for MacKeychainVault {
    fn get_secret(&self, key: &str) -> Result<Option<Vec<u8>>, TrustStoreError> {
        #[cfg(target_os = "macos")]
        {
            match macos_keychain_get(&self.service, key) {
                Ok(val) => return Ok(val),
                Err(err) => {
                    if let Some(fallback) = &self.fallback {
                        tracing::warn!(
                            error = %err,
                            key,
                            "macOS Keychain get failed; falling back to FileSecretVault"
                        );
                        return fallback.get_secret(key);
                    }
                    return Err(err);
                }
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            match &self.fallback {
                Some(fallback) => fallback.get_secret(key),
                None => Err(TrustStoreError::Vault(
                    "macOS Keychain is unavailable on non-macOS platforms".to_string(),
                )),
            }
        }
    }

    fn set_secret(&self, key: &str, value: &[u8]) -> Result<(), TrustStoreError> {
        #[cfg(target_os = "macos")]
        {
            match macos_keychain_set(&self.service, key, value) {
                Ok(()) => return Ok(()),
                Err(err) => {
                    if let Some(fallback) = &self.fallback {
                        tracing::warn!(
                            error = %err,
                            key,
                            "macOS Keychain set failed; falling back to FileSecretVault"
                        );
                        return fallback.set_secret(key, value);
                    }
                    return Err(err);
                }
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            match &self.fallback {
                Some(fallback) => fallback.set_secret(key, value),
                None => Err(TrustStoreError::Vault(
                    "macOS Keychain is unavailable on non-macOS platforms".to_string(),
                )),
            }
        }
    }

    fn delete_secret(&self, key: &str) -> Result<(), TrustStoreError> {
        #[cfg(target_os = "macos")]
        {
            match macos_keychain_delete(&self.service, key) {
                Ok(()) => {
                    if let Some(fallback) = &self.fallback {
                        let _ = fallback.delete_secret(key);
                    }
                    return Ok(());
                }
                Err(err) => {
                    if let Some(fallback) = &self.fallback {
                        tracing::warn!(
                            error = %err,
                            key,
                            "macOS Keychain delete failed; falling back to FileSecretVault"
                        );
                        return fallback.delete_secret(key);
                    }
                    return Err(err);
                }
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            match &self.fallback {
                Some(fallback) => fallback.delete_secret(key),
                None => Err(TrustStoreError::Vault(
                    "macOS Keychain is unavailable on non-macOS platforms".to_string(),
                )),
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn macos_keychain_get(service: &str, key: &str) -> Result<Option<Vec<u8>>, TrustStoreError> {
    use std::ffi::CString;

    let c_service = CString::new(service)
        .map_err(|err| TrustStoreError::Vault(format!("invalid keychain service: {err}")))?;
    let c_account = CString::new(key)
        .map_err(|err| TrustStoreError::Vault(format!("invalid keychain key: {err}")))?;

    let mut out_ptr: *mut u8 = std::ptr::null_mut();
    let mut out_len: usize = 0;

    let status = unsafe {
        crate::native_bridge::ffi::lp_mac_keychain_get(
            c_service.as_ptr(),
            c_account.as_ptr(),
            &mut out_ptr,
            &mut out_len,
        )
    };

    if status == 1 {
        return Ok(None);
    }
    if status != 0 {
        if !out_ptr.is_null() {
            unsafe { crate::native_bridge::ffi::lp_mac_free_buffer(out_ptr) };
        }
        return Err(TrustStoreError::Vault(format!(
            "Security.framework SecItemCopyMatching failed (OSStatus {status})"
        )));
    }

    if out_ptr.is_null() || out_len == 0 {
        if !out_ptr.is_null() {
            unsafe { crate::native_bridge::ffi::lp_mac_free_buffer(out_ptr) };
        }
        return Ok(Some(Vec::new()));
    }

    let slice = unsafe { std::slice::from_raw_parts(out_ptr, out_len) };
    let owned = slice.to_vec();
    unsafe { crate::native_bridge::ffi::lp_mac_free_buffer(out_ptr) };
    Ok(Some(owned))
}

#[cfg(target_os = "macos")]
fn macos_keychain_set(service: &str, key: &str, value: &[u8]) -> Result<(), TrustStoreError> {
    use std::ffi::CString;

    let c_service = CString::new(service)
        .map_err(|err| TrustStoreError::Vault(format!("invalid keychain service: {err}")))?;
    let c_account = CString::new(key)
        .map_err(|err| TrustStoreError::Vault(format!("invalid keychain key: {err}")))?;

    let status = unsafe {
        crate::native_bridge::ffi::lp_mac_keychain_set(
            c_service.as_ptr(),
            c_account.as_ptr(),
            value.as_ptr(),
            value.len(),
        )
    };

    if status == 0 {
        Ok(())
    } else {
        Err(TrustStoreError::Vault(format!(
            "Security.framework SecItemAdd/Update failed (OSStatus {status})"
        )))
    }
}

#[cfg(target_os = "macos")]
fn macos_keychain_delete(service: &str, key: &str) -> Result<(), TrustStoreError> {
    use std::ffi::CString;

    let c_service = CString::new(service)
        .map_err(|err| TrustStoreError::Vault(format!("invalid keychain service: {err}")))?;
    let c_account = CString::new(key)
        .map_err(|err| TrustStoreError::Vault(format!("invalid keychain key: {err}")))?;

    let status = unsafe {
        crate::native_bridge::ffi::lp_mac_keychain_delete(c_service.as_ptr(), c_account.as_ptr())
    };

    if status == 0 {
        Ok(())
    } else {
        Err(TrustStoreError::Vault(format!(
            "Security.framework SecItemDelete failed (OSStatus {status})"
        )))
    }
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;

    #[test]
    fn keychain_vault_roundtrips_secrets() {
        let dir = std::env::temp_dir().join(format!("lp-mac-vault-test-{}", Uuid::new_v4()));
        let service = format!("{KEYCHAIN_SERVICE_NAME}.test.{}", Uuid::new_v4().simple());
        let vault = MacKeychainVault::with_service(service, Some(dir.clone()));

        assert_eq!(vault.get_secret("host-key").expect("get missing"), None);

        let secret = b"super-secret-256-bit-key-material";
        vault.set_secret("host-key", secret).expect("set secret");
        assert_eq!(
            vault.get_secret("host-key").expect("get set"),
            Some(secret.to_vec())
        );

        // Overwrite existing secret.
        let updated = b"rotated-secret-value";
        vault
            .set_secret("host-key", updated)
            .expect("overwrite secret");
        assert_eq!(
            vault.get_secret("host-key").expect("get updated"),
            Some(updated.to_vec())
        );

        vault.delete_secret("host-key").expect("delete secret");
        assert_eq!(vault.get_secret("host-key").expect("get after delete"), None);
        // Deleting twice is idempotent.
        vault
            .delete_secret("host-key")
            .expect("idempotent delete");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
