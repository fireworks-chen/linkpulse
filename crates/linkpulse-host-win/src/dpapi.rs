//! Windows DPAPI-backed implementation of [`linkpulse_core::trust_store::SecretVault`]
//! and DPAPI-protected [`linkpulse_core::storage::CredentialStore`].
//!
//! Security model (Fail-Closed):
//! - On Windows, secrets are encrypted with `CryptProtectData` (`CRYPTPROTECT_UI_FORBIDDEN`)
//!   bound to the current Windows user/service DPAPI scope and persisted atomically as hex blobs.
//! - NEVER silently falls back to plaintext files (`FileSecretVault`) on any platform or upon
//!   any DPAPI/decryption failure: non-Windows builds and corrupted entries always return an
//!   explicit [`TrustStoreError::Vault`] error.
//! - Provides explicit public helpers for the desktop app to store/load client private keys
//!   and account JWTs without writing plaintext credentials to disk.

use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

#[cfg(target_os = "windows")]
use std::{collections::HashMap, fmt::Write as _, fs, io::Write as _, sync::Mutex};

use linkpulse_core::{
    storage::{CredentialStore, FileCredentialStore, PersistedState},
    trust_store::{SecretVault, TrustStoreError},
    CoreError,
};

/// Canonical secret key under which desktop client private key material is stored in DPAPI.
pub const SECRET_KEY_CLIENT_PRIVATE_KEY: &str = "linkpulse.client.private_key.pem";
/// Canonical secret key under which Control Server access JWT is stored in DPAPI.
pub const SECRET_KEY_ACCESS_JWT: &str = "linkpulse.auth.access_token.jwt";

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

/// Persistent secret vault storing exclusively DPAPI-encrypted blobs on Windows.
///
/// Security invariant: NEVER silently falls back to plaintext storage (`FileSecretVault`).
/// On non-Windows platforms, all vault operations fail closed with [`TrustStoreError::Vault`].
pub struct WindowsDpapiVault {
    path: PathBuf,
    #[cfg(target_os = "windows")]
    entropy: Vec<u8>,
    #[cfg(target_os = "windows")]
    lock: Mutex<()>,
}

impl WindowsDpapiVault {
    /// Returns `true` when compiled for Windows where native DPAPI (`CryptProtectData`) is active.
    pub const fn is_supported_platform() -> bool {
        cfg!(target_os = "windows")
    }

    /// Creates a new DPAPI vault backed by `data_dir`.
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
                path: data_dir.as_ref().join(DPAPI_VAULT_FILENAME),
            }
        }
    }

    /// Creates a new DPAPI vault with custom application-scoped DPAPI entropy bytes.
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
                path: data_dir.as_ref().join(DPAPI_VAULT_FILENAME),
            }
        }
    }

    /// Returns the underlying DPAPI ciphertext vault file path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Converts this vault into a shared [`SecretVault`] trait object for dependency injection.
    pub fn into_secret_vault(self) -> Arc<dyn SecretVault> {
        Arc::new(self)
    }

    /// Returns `true` if `key` is currently stored and decryptable in the DPAPI vault.
    pub fn has_secret(&self, key: &str) -> Result<bool, TrustStoreError> {
        Ok(self.get_secret(key)?.is_some())
    }

    /// Encrypts and stores a UTF-8 secret string under `key` via Windows DPAPI.
    pub fn store_utf8_secret(&self, key: &str, value: &str) -> Result<(), TrustStoreError> {
        if key.trim().is_empty() {
            return Err(TrustStoreError::Vault(
                "DPAPI secret key must not be empty".to_string(),
            ));
        }
        self.set_secret(key, value.as_bytes())
    }

    /// Loads and decrypts a UTF-8 secret string under `key` via Windows DPAPI.
    pub fn load_utf8_secret(&self, key: &str) -> Result<Option<String>, TrustStoreError> {
        match self.get_secret(key)? {
            Some(bytes) => String::from_utf8(bytes).map(Some).map_err(|err| {
                TrustStoreError::Vault(format!(
                    "DPAPI secret '{key}' is not valid UTF-8: {err}"
                ))
            }),
            None => Ok(None),
        }
    }

    /// Encrypts and persists desktop client private key material (`client_key.pem`) in DPAPI.
    pub fn store_client_private_key(&self, key_pem: &[u8]) -> Result<(), TrustStoreError> {
        if key_pem.is_empty() {
            return Err(TrustStoreError::Vault(
                "client private key material must not be empty".to_string(),
            ));
        }
        self.set_secret(SECRET_KEY_CLIENT_PRIVATE_KEY, key_pem)
    }

    /// Loads and decrypts desktop client private key material from DPAPI.
    pub fn load_client_private_key(&self) -> Result<Option<Vec<u8>>, TrustStoreError> {
        self.get_secret(SECRET_KEY_CLIENT_PRIVATE_KEY)
    }

    /// Deletes persisted desktop client private key material from DPAPI.
    pub fn delete_client_private_key(&self) -> Result<(), TrustStoreError> {
        self.delete_secret(SECRET_KEY_CLIENT_PRIVATE_KEY)
    }

    /// Encrypts and persists the account Control Server JWT in DPAPI.
    pub fn store_jwt(&self, jwt: &str) -> Result<(), TrustStoreError> {
        let trimmed = jwt.trim();
        if trimmed.is_empty() {
            return Err(TrustStoreError::Vault(
                "JWT access token must not be empty".to_string(),
            ));
        }
        self.set_secret(SECRET_KEY_ACCESS_JWT, trimmed.as_bytes())
    }

    /// Loads and decrypts the account Control Server JWT from DPAPI.
    pub fn load_jwt(&self) -> Result<Option<String>, TrustStoreError> {
        self.load_utf8_secret(SECRET_KEY_ACCESS_JWT)
    }

    /// Deletes the account Control Server JWT from DPAPI.
    pub fn delete_jwt(&self) -> Result<(), TrustStoreError> {
        self.delete_secret(SECRET_KEY_ACCESS_JWT)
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
        let write_res = (|| -> std::io::Result<()> {
            let mut file = fs::File::create(&tmp_path)?;
            file.write_all(serialized.as_bytes())?;
            file.sync_all()?;
            Ok(())
        })();
        if let Err(err) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(TrustStoreError::Io(err));
        }
        if let Err(err) = replace_vault_file_atomic(&tmp_path, &self.path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(TrustStoreError::Io(err));
        }
        Ok(())
    }
}

#[cfg(target_os = "windows")]
fn replace_vault_file_atomic(src: &Path, dst: &Path) -> std::io::Result<()> {
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{
        MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    };

    let src_wide: Vec<u16> = src
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let dst_wide: Vec<u16> = dst
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        MoveFileExW(
            PCWSTR(src_wide.as_ptr()),
            PCWSTR(dst_wide.as_ptr()),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    }
    .map_err(|err| std::io::Error::from_raw_os_error(err.code().0))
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
            let _ = key;
            Err(TrustStoreError::Vault(
                "Windows DPAPI vault is only supported on Windows; plaintext file fallback is forbidden"
                    .to_string(),
            ))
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
            let _ = (key, value);
            Err(TrustStoreError::Vault(
                "Windows DPAPI vault is only supported on Windows; plaintext file fallback is forbidden"
                    .to_string(),
            ))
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
            let _ = key;
            Err(TrustStoreError::Vault(
                "Windows DPAPI vault is only supported on Windows; plaintext file fallback is forbidden"
                    .to_string(),
            ))
        }
    }
}

/// DPAPI-backed [`CredentialStore`] for Windows desktop/host apps.
///
/// Keeps non-secret state metadata in `linkpulse_state.json` while isolating the Control Server
/// JWT (`access_token`) exclusively inside [`WindowsDpapiVault`]. Never falls back to writing
/// plaintext JWTs to `linkpulse_state.json`; transparently migrates any legacy plaintext JWT
/// into DPAPI on first load and scrubs it from disk.
pub struct DpapiCredentialStore {
    meta_store: FileCredentialStore,
    vault: Arc<WindowsDpapiVault>,
}

impl DpapiCredentialStore {
    /// Creates a new DPAPI credential store backed by `data_dir`.
    pub fn new(data_dir: impl AsRef<Path>) -> Self {
        let dir = data_dir.as_ref();
        Self {
            meta_store: FileCredentialStore::new(dir),
            vault: Arc::new(WindowsDpapiVault::new(dir)),
        }
    }

    /// Creates a DPAPI credential store sharing an existing [`WindowsDpapiVault`] instance.
    pub fn with_vault(data_dir: impl AsRef<Path>, vault: Arc<WindowsDpapiVault>) -> Self {
        Self {
            meta_store: FileCredentialStore::new(data_dir),
            vault,
        }
    }

    pub fn metadata_path(&self) -> &Path {
        self.meta_store.path()
    }

    pub fn vault(&self) -> &Arc<WindowsDpapiVault> {
        &self.vault
    }
}

impl CredentialStore for DpapiCredentialStore {
    fn load(&self) -> Result<PersistedState, CoreError> {
        let mut state = self.meta_store.load()?;
        let legacy_plaintext_jwt = state
            .access_token
            .take()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let vaulted_jwt = self
            .vault
            .load_jwt()
            .map_err(|err| CoreError::Storage(format!("DPAPI JWT load failed: {err}")))?;

        match (vaulted_jwt, legacy_plaintext_jwt) {
            (Some(jwt), legacy) => {
                // If an old plaintext token was still sitting in linkpulse_state.json, scrub it.
                if legacy.is_some() {
                    let mut scrubbed = state.clone();
                    scrubbed.access_token = None;
                    let _ = self.meta_store.save(&scrubbed);
                }
                state.access_token = Some(jwt);
            }
            (None, Some(legacy_jwt)) => {
                // Migrate legacy plaintext JWT into DPAPI and scrub it from linkpulse_state.json.
                self.vault
                    .store_jwt(&legacy_jwt)
                    .map_err(|err| CoreError::Storage(format!("DPAPI JWT migration failed: {err}")))?;
                let mut scrubbed = state.clone();
                scrubbed.access_token = None;
                self.meta_store.save(&scrubbed)?;
                state.access_token = Some(legacy_jwt);
            }
            (None, None) => {
                state.access_token = None;
            }
        }

        Ok(state)
    }

    fn save(&self, state: &PersistedState) -> Result<(), CoreError> {
        // Persist JWT strictly via DPAPI FIRST; fail closed without touching plaintext file on error.
        match state
            .access_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(jwt) => {
                self.vault
                    .store_jwt(jwt)
                    .map_err(|err| CoreError::Storage(format!("DPAPI JWT save failed: {err}")))?;
            }
            None => {
                self.vault
                    .delete_jwt()
                    .map_err(|err| CoreError::Storage(format!("DPAPI JWT delete failed: {err}")))?;
            }
        }

        let mut sanitized = state.clone();
        sanitized.access_token = None;
        self.meta_store.save(&sanitized)
    }
}

/// Returns the default platform [`SecretVault`] for Windows host components.
pub fn default_windows_secret_vault(data_dir: impl AsRef<Path>) -> Arc<dyn SecretVault> {
    Arc::new(WindowsDpapiVault::new(data_dir))
}

/// Returns the default Windows DPAPI-backed [`CredentialStore`] for JWT persistence.
pub fn default_windows_credential_store(data_dir: impl AsRef<Path>) -> Arc<dyn CredentialStore> {
    Arc::new(DpapiCredentialStore::new(data_dir))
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

    #[cfg(target_os = "windows")]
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

        let on_disk = std::fs::read_to_string(vault.path()).expect("read vault file");
        assert!(
            !on_disk.contains("super-secret-linkpulse-key"),
            "DPAPI vault file must never store plaintext secrets"
        );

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

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn non_windows_dpapi_vault_fails_closed_without_plaintext_fallback() {
        let dir = std::env::temp_dir().join(format!("lp-dpapi-failclosed-{}", Uuid::new_v4()));
        let vault = WindowsDpapiVault::new(&dir);
        assert!(!WindowsDpapiVault::is_supported_platform());
        assert!(matches!(
            vault.set_secret("client_key", b"secret"),
            Err(TrustStoreError::Vault(_))
        ));
        assert!(matches!(
            vault.get_secret("client_key"),
            Err(TrustStoreError::Vault(_))
        ));
        assert!(matches!(
            vault.delete_secret("client_key"),
            Err(TrustStoreError::Vault(_))
        ));
        assert!(!dir.join("linkpulse_secrets.json").exists());
        assert!(!vault.path().exists());
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn dpapi_vault_private_key_jwt_api_and_never_accepts_plaintext_tamper() {
        let dir = std::env::temp_dir().join(format!("lp-dpapi-api-{}", Uuid::new_v4()));
        let vault = WindowsDpapiVault::new(&dir);

        // Empty private key / JWT rejected.
        assert!(vault.store_client_private_key(b"").is_err());
        assert!(vault.store_jwt("   ").is_err());

        let pem = b"-----BEGIN PRIVATE KEY-----\nTEST_KEY_BYTES_12345\n-----END PRIVATE KEY-----\n";
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9.signature-xyz";

        vault.store_client_private_key(pem).expect("store key");
        vault.store_jwt(jwt).expect("store jwt");

        assert!(vault.has_secret(SECRET_KEY_CLIENT_PRIVATE_KEY).unwrap());
        assert!(vault.has_secret(SECRET_KEY_ACCESS_JWT).unwrap());
        assert_eq!(
            vault.load_client_private_key().unwrap().as_deref(),
            Some(pem.as_slice())
        );
        assert_eq!(vault.load_jwt().unwrap().as_deref(), Some(jwt));

        // On-disk vault must never contain plaintext private key or JWT.
        let disk = std::fs::read_to_string(vault.path()).expect("read vault");
        assert!(!disk.contains("TEST_KEY_BYTES_12345"));
        assert!(!disk.contains("signature-xyz"));
        assert!(!dir.join("linkpulse_secrets.json").exists());

        // Injecting plaintext hex directly into the vault file MUST fail closed on read.
        let mut tampered_map: HashMap<String, String> = serde_json::from_str(&disk).unwrap();
        tampered_map.insert(
            SECRET_KEY_ACCESS_JWT.to_string(),
            hex_encode(b"raw-plaintext-jwt-not-dpapi"),
        );
        std::fs::write(vault.path(), serde_json::to_string_pretty(&tampered_map).unwrap()).unwrap();
        assert!(
            matches!(vault.load_jwt(), Err(TrustStoreError::Vault(_))),
            "plaintext hex injected into DPAPI vault must fail closed, never return raw bytes"
        );

        vault.delete_client_private_key().expect("delete key");
        vault.delete_jwt().expect("delete jwt");
        assert_eq!(vault.load_client_private_key().unwrap(), None);
        assert_eq!(vault.load_jwt().unwrap(), None);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn dpapi_credential_store_isolates_jwt_and_migrates_legacy_plaintext() {
        let dir = std::env::temp_dir().join(format!("lp-dpapi-creds-{}", Uuid::new_v4()));
        let store = DpapiCredentialStore::new(&dir);

        // 1. Seed legacy plaintext linkpulse_state.json containing an access_token.
        let legacy_file = FileCredentialStore::new(&dir);
        let mut legacy = PersistedState::default();
        legacy.access_token = Some("legacy-plaintext-jwt-001".to_string());
        legacy_file.save(&legacy).expect("seed legacy state");
        assert!(
            std::fs::read_to_string(legacy_file.path())
                .unwrap()
                .contains("legacy-plaintext-jwt-001")
        );

        // 2. Loading via DpapiCredentialStore migrates JWT into DPAPI and scrubs plaintext file.
        let loaded = store.load().expect("load & migrate");
        assert_eq!(
            loaded.access_token.as_deref(),
            Some("legacy-plaintext-jwt-001")
        );
        let scrubbed_disk = std::fs::read_to_string(store.metadata_path()).unwrap();
        assert!(
            !scrubbed_disk.contains("legacy-plaintext-jwt-001"),
            "legacy plaintext JWT must be scrubbed from linkpulse_state.json after migration"
        );
        assert_eq!(
            store.vault().load_jwt().unwrap().as_deref(),
            Some("legacy-plaintext-jwt-001")
        );

        // 3. Saving a rotated JWT writes ciphertext only to DPAPI vault, never to linkpulse_state.json.
        let mut rotated = loaded.clone();
        rotated.access_token = Some("rotated-dpapi-jwt-999".to_string());
        store.save(&rotated).expect("save rotated");
        assert!(
            !std::fs::read_to_string(store.metadata_path())
                .unwrap()
                .contains("rotated-dpapi-jwt-999")
        );
        assert_eq!(
            store.load().unwrap().access_token.as_deref(),
            Some("rotated-dpapi-jwt-999")
        );

        // 4. Clearing JWT removes it from DPAPI vault too.
        rotated.access_token = None;
        store.save(&rotated).expect("clear jwt");
        assert_eq!(store.load().unwrap().access_token, None);
        assert_eq!(store.vault().load_jwt().unwrap(), None);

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
