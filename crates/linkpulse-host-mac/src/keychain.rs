//! macOS `Security.framework` Keychain implementation of [`linkpulse_core::SecretVault`].
//!
//! Security invariant (P0):
//! - Uses service name `io.linkpulse.desktop.vault` via native `Security.framework` Keychain on macOS.
//! - **NEVER** silently falls back to hex-plaintext `FileSecretVault` on disk when Keychain is
//!   locked, unavailable, or returns an OSStatus error. Any failure returns an explicit
//!   [`TrustStoreError::Vault`].
//! - Only explicit `#[cfg(test)]` in-memory/failing test backends exist for deterministic unit tests.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use linkpulse_core::{SecretVault, TrustStoreError};

/// Canonical macOS Keychain `kSecAttrService` name for LinkPulse desktop secrets.
pub const KEYCHAIN_SERVICE_NAME: &str = "io.linkpulse.desktop.vault";

trait KeychainBackend: Send + Sync {
    fn get(&self, service: &str, key: &str) -> Result<Option<Vec<u8>>, TrustStoreError>;
    fn set(&self, service: &str, key: &str, value: &[u8]) -> Result<(), TrustStoreError>;
    fn delete(&self, service: &str, key: &str) -> Result<(), TrustStoreError>;
}

struct SystemKeychainBackend;

impl KeychainBackend for SystemKeychainBackend {
    fn get(&self, service: &str, key: &str) -> Result<Option<Vec<u8>>, TrustStoreError> {
        #[cfg(target_os = "macos")]
        {
            macos_keychain_get(service, key)
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (service, key);
            Err(TrustStoreError::Vault(
                "macOS Security.framework Keychain is unavailable on non-macOS platforms (plaintext file fallback is forbidden)"
                    .to_string(),
            ))
        }
    }

    fn set(&self, service: &str, key: &str, value: &[u8]) -> Result<(), TrustStoreError> {
        #[cfg(target_os = "macos")]
        {
            macos_keychain_set(service, key, value)
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (service, key, value);
            Err(TrustStoreError::Vault(
                "macOS Security.framework Keychain is unavailable on non-macOS platforms (plaintext file fallback is forbidden)"
                    .to_string(),
            ))
        }
    }

    fn delete(&self, service: &str, key: &str) -> Result<(), TrustStoreError> {
        #[cfg(target_os = "macos")]
        {
            macos_keychain_delete(service, key)
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (service, key);
            Err(TrustStoreError::Vault(
                "macOS Security.framework Keychain is unavailable on non-macOS platforms (plaintext file fallback is forbidden)"
                    .to_string(),
            ))
        }
    }
}

/// Strict macOS Keychain-backed [`SecretVault`] with zero plaintext file fallback.
pub struct MacKeychainVault {
    service: String,
    backend: Arc<dyn KeychainBackend>,
}

impl Default for MacKeychainVault {
    fn default() -> Self {
        Self {
            service: KEYCHAIN_SERVICE_NAME.to_string(),
            backend: Arc::new(SystemKeychainBackend),
        }
    }
}

impl MacKeychainVault {
    /// Creates a Keychain vault using the default `io.linkpulse.desktop.vault` service.
    ///
    /// Note: `_data_dir` is retained solely for constructor signature compatibility with
    /// cross-platform vault wiring; `MacKeychainVault` NEVER writes secrets to plaintext files.
    pub fn new(_data_dir: impl AsRef<Path>) -> Self {
        Self::default()
    }

    /// Creates a Keychain vault with a custom service name.
    ///
    /// Plaintext file fallback is permanently disabled; if `Some(_)` is passed for the legacy
    /// `_ignored_fallback_dir` parameter it is ignored and never written to.
    pub fn with_service(
        service: impl Into<String>,
        ignored_fallback_dir: Option<PathBuf>,
    ) -> Self {
        if ignored_fallback_dir.is_some() {
            tracing::warn!(
                "MacKeychainVault::with_service ignored fallback_dir: plaintext FileSecretVault fallback is permanently disabled"
            );
        }
        Self {
            service: service.into(),
            backend: Arc::new(SystemKeychainBackend),
        }
    }

    /// Returns the configured Keychain service name.
    pub fn service_name(&self) -> &str {
        &self.service
    }

    #[cfg(test)]
    pub(crate) fn in_memory_for_tests(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
            backend: Arc::new(tests::InMemoryKeychainBackend::default()),
        }
    }

    #[cfg(test)]
    pub(crate) fn failing_for_tests(service: impl Into<String>, err_msg: impl Into<String>) -> Self {
        Self {
            service: service.into(),
            backend: Arc::new(tests::FailingKeychainBackend {
                error_message: err_msg.into(),
            }),
        }
    }
}

impl SecretVault for MacKeychainVault {
    fn get_secret(&self, key: &str) -> Result<Option<Vec<u8>>, TrustStoreError> {
        self.backend.get(&self.service, key)
    }

    fn set_secret(&self, key: &str, value: &[u8]) -> Result<(), TrustStoreError> {
        self.backend.set(&self.service, key, value)
    }

    fn delete_secret(&self, key: &str) -> Result<(), TrustStoreError> {
        self.backend.delete(&self.service, key)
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
    use std::collections::HashMap;
    use std::sync::Mutex;

    use uuid::Uuid;

    use super::*;

    #[derive(Default)]
    pub(crate) struct InMemoryKeychainBackend {
        entries: Mutex<HashMap<(String, String), Vec<u8>>>,
    }

    impl KeychainBackend for InMemoryKeychainBackend {
        fn get(&self, service: &str, key: &str) -> Result<Option<Vec<u8>>, TrustStoreError> {
            let guard = self.entries.lock().unwrap();
            Ok(guard.get(&(service.to_string(), key.to_string())).cloned())
        }

        fn set(&self, service: &str, key: &str, value: &[u8]) -> Result<(), TrustStoreError> {
            let mut guard = self.entries.lock().unwrap();
            guard.insert((service.to_string(), key.to_string()), value.to_vec());
            Ok(())
        }

        fn delete(&self, service: &str, key: &str) -> Result<(), TrustStoreError> {
            let mut guard = self.entries.lock().unwrap();
            guard.remove(&(service.to_string(), key.to_string()));
            Ok(())
        }
    }

    pub(crate) struct FailingKeychainBackend {
        pub(crate) error_message: String,
    }

    impl KeychainBackend for FailingKeychainBackend {
        fn get(&self, _service: &str, _key: &str) -> Result<Option<Vec<u8>>, TrustStoreError> {
            Err(TrustStoreError::Vault(self.error_message.clone()))
        }

        fn set(&self, _service: &str, _key: &str, _value: &[u8]) -> Result<(), TrustStoreError> {
            Err(TrustStoreError::Vault(self.error_message.clone()))
        }

        fn delete(&self, _service: &str, _key: &str) -> Result<(), TrustStoreError> {
            Err(TrustStoreError::Vault(self.error_message.clone()))
        }
    }

    #[test]
    fn keychain_vault_roundtrips_secrets() {
        let service = format!("{KEYCHAIN_SERVICE_NAME}.test.{}", Uuid::new_v4().simple());
        let vault = MacKeychainVault::in_memory_for_tests(service);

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
    }

    #[test]
    fn keychain_vault_returns_explicit_error_without_plaintext_fallback_on_failure() {
        let service = format!("{KEYCHAIN_SERVICE_NAME}.fail.{}", Uuid::new_v4().simple());
        let vault = MacKeychainVault::failing_for_tests(
            service,
            "Security.framework SecItemAdd/Update failed (OSStatus -25308)",
        );

        let get_err = vault
            .get_secret("host-key")
            .expect_err("keychain get failure must return explicit TrustStoreError");
        assert!(matches!(get_err, TrustStoreError::Vault(ref m) if m.contains("-25308")));

        let set_err = vault
            .set_secret("host-key", b"top-secret")
            .expect_err("keychain set failure must return explicit TrustStoreError");
        assert!(matches!(set_err, TrustStoreError::Vault(ref m) if m.contains("-25308")));

        let del_err = vault
            .delete_secret("host-key")
            .expect_err("keychain delete failure must return explicit TrustStoreError");
        assert!(matches!(del_err, TrustStoreError::Vault(ref m) if m.contains("-25308")));
    }

    #[test]
    fn keychain_vault_constructors_never_write_plaintext_fallback_files() {
        let dir = std::env::temp_dir().join(format!("lp-mac-no-fallback-{}", Uuid::new_v4()));
        let service = format!("{KEYCHAIN_SERVICE_NAME}.nofallback.{}", Uuid::new_v4().simple());

        let v_default = MacKeychainVault::new(&dir);
        assert_eq!(v_default.service_name(), KEYCHAIN_SERVICE_NAME);

        let v_custom = MacKeychainVault::with_service(service.clone(), Some(dir.clone()));
        assert_eq!(v_custom.service_name(), service);

        #[cfg(not(target_os = "macos"))]
        {
            assert!(matches!(
                v_default.set_secret("jwt", b"token"),
                Err(TrustStoreError::Vault(_))
            ));
            assert!(matches!(
                v_default.get_secret("jwt"),
                Err(TrustStoreError::Vault(_))
            ));
            assert!(matches!(
                v_default.delete_secret("jwt"),
                Err(TrustStoreError::Vault(_))
            ));
            assert!(matches!(
                v_custom.set_secret("client_key", b"pem-secret"),
                Err(TrustStoreError::Vault(_))
            ));
            assert!(matches!(
                v_custom.get_secret("client_key"),
                Err(TrustStoreError::Vault(_))
            ));
            assert!(matches!(
                v_custom.delete_secret("client_key"),
                Err(TrustStoreError::Vault(_))
            ));
        }

        #[cfg(target_os = "macos")]
        {
            let _ = v_custom.set_secret("client_key", b"pem-secret");
            let _ = v_custom.delete_secret("client_key");
        }

        assert!(
            !dir.join("linkpulse_secrets.json").exists(),
            "MacKeychainVault must never create plaintext linkpulse_secrets.json"
        );
        assert!(
            !dir.exists(),
            "MacKeychainVault must not even create the ignored fallback directory"
        );
    }
}
