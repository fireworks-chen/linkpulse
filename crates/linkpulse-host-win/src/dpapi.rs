//! Windows DPAPI-backed implementation of [`linkpulse_core::trust_store::SecretVault`].
//!
//! On Windows, secrets are encrypted with `CryptProtectData` (`CRYPTPROTECT_UI_FORBIDDEN`)
//! bound to the current Windows user/service DPAPI scope and persisted atomically as hex blobs.
//! On non-Windows hosts (e.g. macOS/Linux workspace checks and unit tests), [`WindowsDpapiVault`]
//! gracefully delegates to [`linkpulse_core::trust_store::FileSecretVault`].

use std::{path::Path, sync::Arc};

#[cfg(target_os = "windows")]
use std::{collections::HashMap, fmt::Write as _, fs, path::PathBuf, sync::Mutex};

#[cfg(not(target_os = "windows"))]
use linkpulse_core::trust_store::FileSecretVault;
use linkpulse_core::trust_store::{SecretVault, TrustStoreError};

#[cfg(target_os = "windows")]
const DPAPI_VAULT_FILENAME: &str = "linkpulse_secrets_dpapi.json";

#[cfg(target_os = "windows")]
const DEFAULT_VAULT_ENTROPY: &[u8] = b"linkpulse.dpapi.vault.v1";

/// Encrypts `plaintext` using Windows DPAPI (`CryptProtectData` with `CRYPTPROTECT_UI_FORBIDDEN`).
#[cfg(target_os = "windows")]
pub fn dpapi_protect(
    plaintext: &[u8],
    optional_entropy: Option<&[u8]>,
) -> Result<Vec<u8>, TrustStoreError> {
    use std::ffi::c_void;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let cb_data = u32::try_from(plaintext.len())
        .map_err(|_| TrustStoreError::Vault("DPAPI plaintext exceeds u32::MAX bytes".to_string()))?;
    let mut empty_in = 0u8;
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: cb_data,
        pbData: if plaintext.is_empty() {
            &mut empty_in as *mut u8
        } else {
            plaintext.as_ptr() as *mut u8
        },
    };

    let mut empty_entropy = 0u8;
    let entropy_blob = match optional_entropy {
        Some(entropy) => {
            let cb = u32::try_from(entropy.len()).map_err(|_| {
                TrustStoreError::Vault("DPAPI entropy exceeds u32::MAX bytes".to_string())
            })?;
            Some(CRYPT_INTEGER_BLOB {
                cbData: cb,
                pbData: if entropy.is_empty() {
                    &mut empty_entropy as *mut u8
                } else {
                    entropy.as_ptr() as *mut u8
                },
            })
        }
        None => None,
    };
    let entropy_ptr = entropy_blob.as_ref().map(|b| b as *const CRYPT_INTEGER_BLOB);

    let mut out_blob = CRYPT_INTEGER_BLOB::default();
    unsafe {
        CryptProtectData(
            &in_blob,
            PCWSTR::null(),
            entropy_ptr,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
        .map_err(|err| TrustStoreError::Vault(format!("CryptProtectData failed: {err}")))?;
    }

    struct LocalMemGuard(*mut u8);
    impl Drop for LocalMemGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = LocalFree(Some(HLOCAL(self.0 as *mut c_void)));
                }
            }
        }
    }
    let _guard = LocalMemGuard(out_blob.pbData);

    if out_blob.cbData == 0 || out_blob.pbData.is_null() {
        return Ok(Vec::new());
    }
    let protected = unsafe {
        std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize).to_vec()
    };
    Ok(protected)
}

/// Non-Windows stub for raw DPAPI encryption.
#[cfg(not(target_os = "windows"))]
pub fn dpapi_protect(
    _plaintext: &[u8],
    _optional_entropy: Option<&[u8]>,
) -> Result<Vec<u8>, TrustStoreError> {
    Err(TrustStoreError::Vault(
        "Windows DPAPI is only available on Windows".to_string(),
    ))
}

/// Decrypts `ciphertext` produced by [`dpapi_protect`] using Windows DPAPI
/// (`CryptUnprotectData` with `CRYPTPROTECT_UI_FORBIDDEN`).
#[cfg(target_os = "windows")]
pub fn dpapi_unprotect(
    ciphertext: &[u8],
    optional_entropy: Option<&[u8]>,
) -> Result<Vec<u8>, TrustStoreError> {
    use std::ffi::c_void;
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    if ciphertext.is_empty() {
        return Err(TrustStoreError::Vault(
            "DPAPI ciphertext cannot be empty".to_string(),
        ));
    }

    let cb_data = u32::try_from(ciphertext.len()).map_err(|_| {
        TrustStoreError::Vault("DPAPI ciphertext exceeds u32::MAX bytes".to_string())
    })?;
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: cb_data,
        pbData: ciphertext.as_ptr() as *mut u8,
    };

    let mut empty_entropy = 0u8;
    let entropy_blob = match optional_entropy {
        Some(entropy) => {
            let cb = u32::try_from(entropy.len()).map_err(|_| {
                TrustStoreError::Vault("DPAPI entropy exceeds u32::MAX bytes".to_string())
            })?;
            Some(CRYPT_INTEGER_BLOB {
                cbData: cb,
                pbData: if entropy.is_empty() {
                    &mut empty_entropy as *mut u8
                } else {
                    entropy.as_ptr() as *mut u8
                },
            })
        }
        None => None,
    };
    let entropy_ptr = entropy_blob.as_ref().map(|b| b as *const CRYPT_INTEGER_BLOB);

    let mut out_blob = CRYPT_INTEGER_BLOB::default();
    unsafe {
        CryptUnprotectData(
            &in_blob,
            None,
            entropy_ptr,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
        .map_err(|err| TrustStoreError::Vault(format!("CryptUnprotectData failed: {err}")))?;
    }

    struct LocalMemGuard(*mut u8);
    impl Drop for LocalMemGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = LocalFree(Some(HLOCAL(self.0 as *mut c_void)));
                }
            }
        }
    }
    let _guard = LocalMemGuard(out_blob.pbData);

    if out_blob.cbData == 0 || out_blob.pbData.is_null() {
        return Ok(Vec::new());
    }
    let plaintext = unsafe {
        std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize).to_vec()
    };
    Ok(plaintext)
}

/// Non-Windows stub for raw DPAPI decryption.
#[cfg(not(target_os = "windows"))]
pub fn dpapi_unprotect(
    _ciphertext: &[u8],
    _optional_entropy: Option<&[u8]>,
) -> Result<Vec<u8>, TrustStoreError> {
    Err(TrustStoreError::Vault(
        "Windows DPAPI is only available on Windows".to_string(),
    ))
}

/// Persistent secret vault storing DPAPI-encrypted blobs on Windows, with automatic
/// [`FileSecretVault`] fallback on non-Windows platforms.
pub struct WindowsDpapiVault {
    #[cfg(target_os = "windows")]
    path: PathBuf,
    #[cfg(target_os = "windows")]
    entropy: Vec<u8>,
    #[cfg(target_os = "windows")]
    lock: Mutex<()>,
    #[cfg(not(target_os = "windows"))]
    fallback: FileSecretVault,
}

impl WindowsDpapiVault {
    /// Creates a new vault backed by `data_dir`.
    pub fn new(data_dir: impl AsRef<Path>) -> Self {
        #[cfg(target_os = "windows")]
        {
            Self {
                path: data_dir.as_ref().join(DPAPI_VAULT_FILENAME),
                entropy: DEFAULT_VAULT_ENTROPY.to_vec(),
                lock: Mutex::new(()),
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            Self {
                fallback: FileSecretVault::new(data_dir),
            }
        }
    }

    /// Creates a new vault with custom application-scoped DPAPI entropy bytes.
    pub fn with_entropy(data_dir: impl AsRef<Path>, entropy: impl Into<Vec<u8>>) -> Self {
        #[cfg(target_os = "windows")]
        {
            Self {
                path: data_dir.as_ref().join(DPAPI_VAULT_FILENAME),
                entropy: entropy.into(),
                lock: Mutex::new(()),
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = entropy.into();
            Self {
                fallback: FileSecretVault::new(data_dir),
            }
        }
    }

    /// Returns the underlying vault file path.
    pub fn path(&self) -> &Path {
        #[cfg(target_os = "windows")]
        {
            &self.path
        }
        #[cfg(not(target_os = "windows"))]
        {
            self.fallback.path()
        }
    }

    #[cfg(target_os = "windows")]
    fn load_map(&self) -> Result<HashMap<String, String>, TrustStoreError> {
        if !self.path.exists() {
            return Ok(HashMap::new());
        }
        let raw = fs::read_to_string(&self.path)?;
        if raw.trim().is_empty() {
            return Ok(HashMap::new());
        }
        serde_json::from_str(&raw).map_err(|err| TrustStoreError::Serialization(err.to_string()))
    }

    #[cfg(target_os = "windows")]
    fn save_map(&self, map: &HashMap<String, String>) -> Result<(), TrustStoreError> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let serialized = serde_json::to_string_pretty(map)
            .map_err(|err| TrustStoreError::Serialization(err.to_string()))?;
        let tmp_name = format!(
            "{}.{}.{}.tmp",
            DPAPI_VAULT_FILENAME,
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        );
        let tmp_path = self.path.with_file_name(tmp_name);
        fs::write(&tmp_path, serialized)?;
        if let Err(err) = fs::rename(&tmp_path, &self.path) {
            let _ = fs::remove_file(&self.path);
            if fs::rename(&tmp_path, &self.path).is_err() {
                let _ = fs::remove_file(&tmp_path);
                return Err(TrustStoreError::Io(err));
            }
        }
        Ok(())
    }
}

impl SecretVault for WindowsDpapiVault {
    fn get_secret(&self, key: &str) -> Result<Option<Vec<u8>>, TrustStoreError> {
        #[cfg(target_os = "windows")]
        {
            let _guard = self
                .lock
                .lock()
                .map_err(|_| TrustStoreError::Vault("DPAPI vault lock poisoned".to_string()))?;
            let map = self.load_map()?;
            match map.get(key) {
                Some(hex_blob) => {
                    let encrypted = hex_decode(hex_blob)?;
                    let plaintext = dpapi_unprotect(&encrypted, Some(&self.entropy))?;
                    Ok(Some(plaintext))
                }
                None => Ok(None),
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            self.fallback.get_secret(key)
        }
    }

    fn set_secret(&self, key: &str, value: &[u8]) -> Result<(), TrustStoreError> {
        #[cfg(target_os = "windows")]
        {
            let _guard = self
                .lock
                .lock()
                .map_err(|_| TrustStoreError::Vault("DPAPI vault lock poisoned".to_string()))?;
            let encrypted = dpapi_protect(value, Some(&self.entropy))?;
            let mut map = self.load_map()?;
            map.insert(key.to_string(), hex_encode(&encrypted));
            self.save_map(&map)
        }
        #[cfg(not(target_os = "windows"))]
        {
            self.fallback.set_secret(key, value)
        }
    }

    fn delete_secret(&self, key: &str) -> Result<(), TrustStoreError> {
        #[cfg(target_os = "windows")]
        {
            let _guard = self
                .lock
                .lock()
                .map_err(|_| TrustStoreError::Vault("DPAPI vault lock poisoned".to_string()))?;
            let mut map = self.load_map()?;
            if map.remove(key).is_some() {
                self.save_map(&map)?;
            }
            Ok(())
        }
        #[cfg(not(target_os = "windows"))]
        {
            self.fallback.delete_secret(key)
        }
    }
}

/// Returns the default platform [`SecretVault`] for Windows host components.
pub fn default_windows_secret_vault(data_dir: impl AsRef<Path>) -> Arc<dyn SecretVault> {
    Arc::new(WindowsDpapiVault::new(data_dir))
}

#[cfg(target_os = "windows")]
fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[cfg(target_os = "windows")]
fn hex_decode(raw: &str) -> Result<Vec<u8>, TrustStoreError> {
    if raw.len() % 2 != 0 {
        return Err(TrustStoreError::Vault(
            "corrupted DPAPI vault hex encoding (odd length)".to_string(),
        ));
    }
    let mut out = Vec::with_capacity(raw.len() / 2);
    for pair in raw.as_bytes().chunks_exact(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

#[cfg(target_os = "windows")]
fn hex_nibble(b: u8) -> Result<u8, TrustStoreError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        other => Err(TrustStoreError::Vault(format!(
            "invalid hex byte in DPAPI vault: 0x{other:02x}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn windows_dpapi_vault_roundtrip_and_delete() {
        let dir = std::env::temp_dir().join(format!("lp-dpapi-vault-{}", Uuid::new_v4()));
        let vault = WindowsDpapiVault::new(&dir);

        assert_eq!(vault.get_secret("missing").expect("get missing"), None);

        let secret = b"super-secret-linkpulse-key-0123456789";
        vault.set_secret("client_key", secret).expect("set secret");
        assert_eq!(
            vault.get_secret("client_key").expect("get secret").as_deref(),
            Some(secret.as_slice())
        );

        #[cfg(target_os = "windows")]
        {
            let on_disk = std::fs::read_to_string(vault.path()).expect("read vault file");
            assert!(
                !on_disk.contains("super-secret-linkpulse-key"),
                "DPAPI vault file must never store plaintext secrets"
            );
        }

        // Overwrite existing secret
        vault
            .set_secret("client_key", b"rotated-secret")
            .expect("overwrite secret");
        assert_eq!(
            vault.get_secret("client_key").expect("get rotated").as_deref(),
            Some(b"rotated-secret".as_slice())
        );

        // Delete secret
        vault.delete_secret("client_key").expect("delete secret");
        assert_eq!(vault.get_secret("client_key").expect("get deleted"), None);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn dpapi_protect_unprotect_handles_empty_binary_tamper_and_entropy() {
        let payload = b"\x00\x01\xfe\xfflinkpulse-dpapi-test";
        let encrypted = dpapi_protect(payload, Some(b"entropy-a")).expect("protect");
        assert_ne!(encrypted.as_slice(), payload.as_slice());

        let decrypted = dpapi_unprotect(&encrypted, Some(b"entropy-a")).expect("unprotect");
        assert_eq!(decrypted.as_slice(), payload.as_slice());

        // Wrong entropy must fail
        assert!(dpapi_unprotect(&encrypted, Some(b"entropy-b")).is_err());

        // Tampered ciphertext must fail
        let mut tampered = encrypted.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xFF;
        assert!(dpapi_unprotect(&tampered, Some(b"entropy-a")).is_err());

        // Empty plaintext roundtrip
        let empty_ct = dpapi_protect(b"", None).expect("protect empty");
        let empty_pt = dpapi_unprotect(&empty_ct, None).expect("unprotect empty");
        assert!(empty_pt.is_empty());
    }
}
