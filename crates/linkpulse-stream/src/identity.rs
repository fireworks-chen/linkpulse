//! Persistent GameStream / Apollo mTLS client identity (unique_id + RSA-2048 key + X.509 cert).

use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use openssl::asn1::Asn1Time;
use openssl::bn::BigNum;
use openssl::encrypt::{Decrypter, Encrypter};
use openssl::hash::{hash, MessageDigest};
use openssl::pkcs12::Pkcs12;
use openssl::pkey::{PKey, Private};
use openssl::rand::rand_bytes;
use openssl::rsa::{Padding, Rsa};
use openssl::symm::{decrypt_aead, encrypt_aead, Cipher};
use openssl::x509::extension::{
    BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectKeyIdentifier,
};
use openssl::x509::{X509NameBuilder, X509};

use crate::StreamError;

const UNIQUE_ID_FILE: &str = "unique_id";
const CLIENT_KEY_FILE: &str = "client_key.pem";
const CLIENT_CERT_FILE: &str = "client_cert.pem";

/// Canonical key identifier used when storing the PEM-encoded RSA private key inside an
/// external OS secret vault (e.g., Windows DPAPI or macOS Keychain).
pub const CLIENT_PRIVATE_KEY_SECRET_ID: &str = "linkpulse.client_identity.private_key_pem";

/// Object-safe secret-storage interface allowing desktop/host callers to back `ClientIdentity`
/// private keys with OS vaults (DPAPI / Keychain) without introducing a reverse dependency from
/// `linkpulse-stream` on `linkpulse-core`.
pub trait KeyMaterialStore: Send + Sync {
    fn read_secret(&self, key: &str) -> Result<Option<Vec<u8>>, String>;
    fn write_secret(&self, key: &str, value: &[u8]) -> Result<(), String>;
    fn delete_secret(&self, key: &str) -> Result<(), String> {
        let _ = key;
        Ok(())
    }
}

const DEFAULT_CLIENT_CERT_CN: &str = "NVIDIA GameStream Client";
const RSA_KEY_BITS: u32 = 2048;
const CERT_BACKDATE_SECS: i64 = 2 * 24 * 60 * 60;
const CERT_VALIDITY_SECS: i64 = 20 * 365 * 24 * 60 * 60;

const RSA_OAEP_HYBRID_VERSION: u8 = 1;
const RSA_OAEP_HYBRID_AES_KEY_LEN: usize = 32;
const RSA_OAEP_HYBRID_IV_LEN: usize = 12;
const RSA_OAEP_HYBRID_TAG_LEN: usize = 16;

/// Persistent client credentials used for GameStream / Apollo pairing and HTTPS mTLS.
#[derive(Clone)]
pub struct ClientIdentity {
    unique_id: String,
    cert_pem: String,
    key_pem: String,
}

impl fmt::Debug for ClientIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientIdentity")
            .field("unique_id", &self.unique_id)
            .field("cert_pem_len", &self.cert_pem.len())
            .field("key_pem", &"[REDACTED]")
            .finish()
    }
}

impl ClientIdentity {
    /// Returns the legacy plaintext private-key file path (`<data_dir>/client_key.pem`).
    pub fn legacy_plaintext_key_path(data_dir: impl AsRef<Path>) -> PathBuf {
        data_dir.as_ref().join(CLIENT_KEY_FILE)
    }

    /// Returns `true` if a legacy plaintext `client_key.pem` file currently exists in `data_dir`.
    pub fn has_legacy_plaintext_key(data_dir: impl AsRef<Path>) -> bool {
        Self::legacy_plaintext_key_path(data_dir).exists()
    }

    /// Loads existing `unique_id`, `client_key.pem`, and `client_cert.pem` from `data_dir`,
    /// or generates and atomically persists a fresh RSA-2048 self-signed identity if missing
    /// or corrupted.
    ///
    /// Prefer [`Self::load_or_generate_with_secret_store`] or
    /// [`Self::load_or_generate_with_key_store`] in production desktop/host applications so
    /// private key material is stored in DPAPI / Keychain instead of plaintext `client_key.pem`.
    pub fn load_or_generate(data_dir: impl AsRef<Path>) -> Result<Self, StreamError> {
        let dir = data_dir.as_ref();
        fs::create_dir_all(dir)?;

        let uid_path = dir.join(UNIQUE_ID_FILE);
        let key_path = dir.join(CLIENT_KEY_FILE);
        let cert_path = dir.join(CLIENT_CERT_FILE);

        if uid_path.exists() && key_path.exists() && cert_path.exists() {
            if let Ok(loaded) = Self::try_load_files(&uid_path, &cert_path, &key_path) {
                return Ok(loaded);
            }
            tracing::warn!(
                dir = %dir.display(),
                "Existing client identity files were unreadable or mismatched; regenerating"
            );
        }

        let existing_uid = fs::read_to_string(&uid_path)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| is_valid_unique_id(s));

        let identity = Self::generate_with_unique_id(existing_uid)?;

        write_atomic(&uid_path, identity.unique_id.as_bytes(), false)?;
        write_atomic(&key_path, identity.key_pem.as_bytes(), true)?;
        write_atomic(&cert_path, identity.cert_pem.as_bytes(), false)?;

        Ok(identity)
    }

    /// Loads or generates a `ClientIdentity` while storing `unique_id` and public
    /// `client_cert.pem` in `data_dir` and delegating private-key persistence exclusively to
    /// `read_key` / `write_key` (e.g., Windows DPAPI or macOS Keychain).
    ///
    /// Security & migration guarantees:
    /// - Never writes plaintext `client_key.pem` to disk.
    /// - Fail-closed on secret-store errors: if `read_key` or `write_key` fails, returns
    ///   `Err(StreamError::Identity(_))` without clobbering existing credentials or falling back
    ///   to plaintext disk storage.
    /// - Seamless migration: if the secret store has no key yet (or holds an invalid/mismatched
    ///   value) while a valid legacy plaintext `unique_id` + `client_cert.pem` + `client_key.pem`
    ///   triplet exists on disk, migrates the existing private key into `write_key`, preserving
    ///   the device's SPKI identity and all existing pairings, and then zero-overwrites and
    ///   deletes `client_key.pem`.
    /// - Residual cleanup: if a valid vaulted identity is loaded and a leftover plaintext
    ///   `client_key.pem` still exists on disk, zero-overwrites and deletes the leftover file.
    pub fn load_or_generate_with_secret_store<FRead, FWrite, ERead, EWrite>(
        data_dir: impl AsRef<Path>,
        read_key: FRead,
        write_key: FWrite,
    ) -> Result<Self, StreamError>
    where
        FRead: FnOnce() -> Result<Option<Vec<u8>>, ERead>,
        FWrite: FnOnce(&[u8]) -> Result<(), EWrite>,
        ERead: fmt::Display,
        EWrite: fmt::Display,
    {
        let dir = data_dir.as_ref();
        fs::create_dir_all(dir)?;

        let uid_path = dir.join(UNIQUE_ID_FILE);
        let cert_path = dir.join(CLIENT_CERT_FILE);
        let legacy_key_path = dir.join(CLIENT_KEY_FILE);

        // Step 1: Read private key from external secret store (fail-closed on vault error).
        let vault_key_opt = read_key().map_err(|err| {
            StreamError::Identity(format!(
                "failed to read client private key from secret store: {err}"
            ))
        })?;

        if let Some(vault_key_bytes) = vault_key_opt {
            let parsed_vault_key = match String::from_utf8(vault_key_bytes) {
                Ok(s) => Ok(s),
                Err(err) => {
                    let mut raw = err.into_bytes();
                    zeroize_bytes(&mut raw);
                    Err(())
                }
            };

            if let Ok(key_pem) = parsed_vault_key {
                if uid_path.exists() && cert_path.exists() {
                    if let (Ok(uid_raw), Ok(cert_pem)) =
                        (fs::read_to_string(&uid_path), fs::read_to_string(&cert_path))
                    {
                        if let Ok(loaded) =
                            Self::from_pem(uid_raw.trim().to_string(), cert_pem, key_pem)
                        {
                            // Clean up any lingering legacy plaintext key file left behind by an
                            // interrupted prior migration.
                            if legacy_key_path.exists() {
                                secure_remove_plaintext_file(&legacy_key_path)?;
                            }
                            return Ok(loaded);
                        }
                    }
                }
            }

            tracing::warn!(
                dir = %dir.display(),
                "Vaulted client private key was unreadable or mismatched with client_cert.pem"
            );
        }

        // Step 2: Migrate valid legacy plaintext `client_key.pem` into secret store, then wipe it.
        if uid_path.exists() && cert_path.exists() && legacy_key_path.exists() {
            if let Ok(legacy) = Self::try_load_files(&uid_path, &cert_path, &legacy_key_path) {
                write_key(legacy.key_pem.as_bytes()).map_err(|err| {
                    StreamError::Identity(format!(
                        "failed to migrate client private key into secret store: {err}"
                    ))
                })?;
                secure_remove_plaintext_file(&legacy_key_path)?;
                tracing::info!(
                    dir = %dir.display(),
                    "Migrated legacy plaintext client_key.pem into secret store and securely removed plaintext file"
                );
                return Ok(legacy);
            }
            tracing::warn!(
                dir = %dir.display(),
                "Existing legacy client identity files were unreadable or mismatched; regenerating in secret store"
            );
        }

        // Step 3: Generate fresh identity (preserving valid unique_id), persist key ONLY in vault.
        let existing_uid = fs::read_to_string(&uid_path)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| is_valid_unique_id(s));

        let identity = Self::generate_with_unique_id(existing_uid)?;

        write_key(identity.key_pem.as_bytes()).map_err(|err| {
            StreamError::Identity(format!(
                "failed to persist generated client private key into secret store: {err}"
            ))
        })?;

        write_atomic(&uid_path, identity.unique_id.as_bytes(), false)?;
        write_atomic(&cert_path, identity.cert_pem.as_bytes(), false)?;

        // Ensure no stale or corrupted plaintext `client_key.pem` remains on disk.
        if legacy_key_path.exists() {
            secure_remove_plaintext_file(&legacy_key_path)?;
        }

        Ok(identity)
    }

    /// Convenience wrapper around [`Self::load_or_generate_with_secret_store`] backed by a
    /// [`KeyMaterialStore`] implementation using [`CLIENT_PRIVATE_KEY_SECRET_ID`].
    pub fn load_or_generate_with_key_store<S: KeyMaterialStore + ?Sized>(
        data_dir: impl AsRef<Path>,
        store: &S,
    ) -> Result<Self, StreamError> {
        Self::load_or_generate_with_secret_store(
            data_dir,
            || store.read_secret(CLIENT_PRIVATE_KEY_SECRET_ID),
            |pem| store.write_secret(CLIENT_PRIVATE_KEY_SECRET_ID, pem),
        )
    }

    /// Generates an in-memory identity without touching disk (useful for tests).
    pub fn generate_ephemeral() -> Result<Self, StreamError> {
        Self::generate_with_unique_id(None)
    }

    /// Constructs and validates a `ClientIdentity` from existing strings.
    pub fn from_pem(
        unique_id: String,
        cert_pem: String,
        key_pem: String,
    ) -> Result<Self, StreamError> {
        if !is_valid_unique_id(&unique_id) {
            return Err(StreamError::Identity(format!(
                "invalid unique_id (expected 16 hex characters): {unique_id}"
            )));
        }

        let cert = X509::from_pem(cert_pem.as_bytes())
            .map_err(|e| StreamError::Identity(format!("invalid client_cert.pem: {e}")))?;
        let pkey = PKey::private_key_from_pem(key_pem.as_bytes())
            .map_err(|e| StreamError::Identity(format!("invalid client_key.pem: {e}")))?;
        let cert_pub = cert
            .public_key()
            .map_err(|e| StreamError::Identity(format!("failed to read cert public key: {e}")))?;

        if !cert_pub.public_eq(&pkey) {
            return Err(StreamError::Identity(
                "client certificate does not match client private key".into(),
            ));
        }

        Ok(Self {
            unique_id,
            cert_pem,
            key_pem,
        })
    }

    /// Returns the stable 16-hex client unique ID.
    pub fn unique_id(&self) -> &str {
        &self.unique_id
    }

    /// Returns the PEM-encoded X.509 client certificate.
    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }

    /// Returns the PEM-encoded RSA-2048 private key.
    pub fn key_pem(&self) -> &str {
        &self.key_pem
    }

    /// Parses and returns the OpenSSL `X509` client certificate.
    pub fn cert_x509(&self) -> Result<X509, StreamError> {
        X509::from_pem(self.cert_pem.as_bytes())
            .map_err(|e| StreamError::Identity(format!("failed to parse client cert: {e}")))
    }

    /// Parses and returns the OpenSSL private key.
    pub fn private_key(&self) -> Result<PKey<Private>, StreamError> {
        PKey::private_key_from_pem(self.key_pem.as_bytes())
            .map_err(|e| StreamError::Identity(format!("failed to parse client key: {e}")))
    }

    /// Extracts the raw ASN.1 signature bytes of the client certificate (used in GameStream pairing hashes).
    pub fn cert_signature_bytes(&self) -> Result<Vec<u8>, StreamError> {
        let cert = self.cert_x509()?;
        Ok(cert.signature().as_slice().to_vec())
    }

    /// Returns the DER-encoded X.509 client certificate.
    pub fn cert_der(&self) -> Result<Vec<u8>, StreamError> {
        self.cert_x509()?
            .to_der()
            .map_err(|e| StreamError::Identity(format!("failed to encode client cert DER: {e}")))
    }

    /// Returns the PKCS#8 DER-encoded client private key (for `rustls` mTLS).
    pub fn private_key_pkcs8_der(&self) -> Result<Vec<u8>, StreamError> {
        self.private_key()?
            .private_key_to_pkcs8()
            .map_err(|e| StreamError::Identity(format!("failed to encode client key PKCS#8 DER: {e}")))
    }

    /// Computes this client certificate's canonical SPKI SHA-256 fingerprint (`"spki-<64hex>"`).
    pub fn spki_sha256(&self) -> Result<String, StreamError> {
        let cert = self.cert_x509()?;
        let pubkey = cert
            .public_key()
            .map_err(|e| StreamError::Crypto(format!("failed to extract client pubkey: {e}")))?;
        let spki_der = pubkey
            .public_key_to_der()
            .map_err(|e| StreamError::Crypto(format!("failed to encode client SPKI DER: {e}")))?;
        let digest = hash(MessageDigest::sha256(), &spki_der)
            .map_err(|e| StreamError::Crypto(format!("failed to hash client SPKI: {e}")))?;
        Ok(format!("spki-{}", crate::apollo_http::hex_encode(&digest)))
    }

    /// Parses a PEM-encoded X.509 certificate with OpenSSL and verifies that its canonical
    /// SPKI SHA-256 fingerprint (`"spki-<64hex>"`) matches `expected_spki_sha256` exactly.
    pub fn verify_cert_pem_spki(
        cert_pem: &str,
        expected_spki_sha256: &str,
    ) -> Result<(), StreamError> {
        let expected_norm = normalize_spki_sha256(expected_spki_sha256)?;
        let actual_spki = crate::apollo_http::server_spki_sha256_from_pem(cert_pem)?;
        if constant_time_eq_bytes(actual_spki.as_bytes(), expected_norm.as_bytes()) {
            Ok(())
        } else {
            Err(StreamError::CertificatePinMismatch {
                expected: expected_norm,
                actual: actual_spki,
            })
        }
    }

    /// Seals an arbitrarily sized `plaintext` for `recipient_cert_pem` using RSA-OAEP-SHA256
    /// key encapsulation + AES-256-GCM AEAD (with `aad` bound as additional authenticated data).
    ///
    /// Wire format:
    /// `[version=1 (1B) | rsa_len (2B BE) | rsa_ct | iv (12B) | tag (16B) | gcm_ct]`
    pub fn seal_rsa_oaep_hybrid(
        recipient_cert_pem: &str,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, StreamError> {
        // Parse strictly as an X.509 certificate so this uses the exact same key verified
        // by `verify_cert_pem_spki`.
        let cert = X509::from_pem(recipient_cert_pem.as_bytes()).map_err(|e| {
            StreamError::Crypto(format!("failed to parse recipient certificate PEM: {e}"))
        })?;
        let pubkey = cert.public_key().map_err(|e| {
            StreamError::Crypto(format!("failed to extract certificate public key: {e}"))
        })?;

        let mut aes_key = [0u8; RSA_OAEP_HYBRID_AES_KEY_LEN];
        let mut iv = [0u8; RSA_OAEP_HYBRID_IV_LEN];
        rand_bytes(&mut aes_key).map_err(|e| {
            StreamError::Crypto(format!("failed to generate AES-256 session key: {e}"))
        })?;
        let seal_result = (|| -> Result<Vec<u8>, StreamError> {
            rand_bytes(&mut iv).map_err(|e| {
                StreamError::Crypto(format!("failed to generate AES-GCM IV: {e}"))
            })?;

            let mut encrypter = Encrypter::new(&pubkey).map_err(|e| {
                StreamError::Crypto(format!("RSA-OAEP Encrypter::new failed: {e}"))
            })?;
            encrypter
                .set_rsa_padding(Padding::PKCS1_OAEP)
                .map_err(|e| {
                    StreamError::Crypto(format!("set_rsa_padding(PKCS1_OAEP) failed: {e}"))
                })?;
            encrypter
                .set_rsa_oaep_md(MessageDigest::sha256())
                .map_err(|e| {
                    StreamError::Crypto(format!("set_rsa_oaep_md(sha256) failed: {e}"))
                })?;
            encrypter
                .set_rsa_mgf1_md(MessageDigest::sha256())
                .map_err(|e| {
                    StreamError::Crypto(format!("set_rsa_mgf1_md(sha256) failed: {e}"))
                })?;

            let rsa_buf_len = encrypter.encrypt_len(&aes_key).map_err(|e| {
                StreamError::Crypto(format!("RSA-OAEP encrypt_len failed: {e}"))
            })?;
            let mut rsa_ct = vec![0u8; rsa_buf_len];
            let rsa_written = encrypter.encrypt(&aes_key, &mut rsa_ct).map_err(|e| {
                StreamError::Crypto(format!("RSA-OAEP key wrap failed: {e}"))
            })?;
            rsa_ct.truncate(rsa_written);

            let rsa_len = u16::try_from(rsa_ct.len()).map_err(|_| {
                StreamError::Crypto(format!(
                    "RSA-OAEP ciphertext length {} exceeds u16::MAX",
                    rsa_ct.len()
                ))
            })?;
            if rsa_len == 0 {
                return Err(StreamError::Crypto(
                    "RSA-OAEP key wrap produced empty ciphertext".into(),
                ));
            }

            let mut tag = [0u8; RSA_OAEP_HYBRID_TAG_LEN];
            let gcm_ct = encrypt_aead(
                Cipher::aes_256_gcm(),
                &aes_key,
                Some(&iv),
                aad,
                plaintext,
                &mut tag,
            )
            .map_err(|e| StreamError::Crypto(format!("AES-256-GCM encrypt failed: {e}")))?;

            let total_len =
                1 + 2 + rsa_ct.len() + RSA_OAEP_HYBRID_IV_LEN + RSA_OAEP_HYBRID_TAG_LEN + gcm_ct.len();
            let mut blob = Vec::with_capacity(total_len);
            blob.push(RSA_OAEP_HYBRID_VERSION);
            blob.extend_from_slice(&rsa_len.to_be_bytes());
            blob.extend_from_slice(&rsa_ct);
            blob.extend_from_slice(&iv);
            blob.extend_from_slice(&tag);
            blob.extend_from_slice(&gcm_ct);
            Ok(blob)
        })();

        zeroize_bytes(&mut aes_key);
        seal_result
    }

    /// Unpacks, unwraps the ephemeral AES-256 key via RSA-OAEP-SHA256 using this identity's
    /// private key, and verifies & decrypts the AES-256-GCM payload with `aad`.
    pub fn open_rsa_oaep_hybrid(&self, aad: &[u8], blob: &[u8]) -> Result<Vec<u8>, StreamError> {
        const HEADER_LEN: usize = 1 + 2;
        if blob.len() < HEADER_LEN {
            return Err(StreamError::Crypto(
                "RSA-OAEP hybrid blob truncated before header".into(),
            ));
        }

        let version = blob[0];
        if version != RSA_OAEP_HYBRID_VERSION {
            return Err(StreamError::Crypto(format!(
                "unsupported RSA-OAEP hybrid blob version: {version}"
            )));
        }

        let rsa_len = u16::from_be_bytes([blob[1], blob[2]]) as usize;
        if rsa_len == 0 {
            return Err(StreamError::Crypto(
                "RSA-OAEP hybrid blob has zero RSA ciphertext length".into(),
            ));
        }

        let min_len = HEADER_LEN
            .checked_add(rsa_len)
            .and_then(|n| n.checked_add(RSA_OAEP_HYBRID_IV_LEN))
            .and_then(|n| n.checked_add(RSA_OAEP_HYBRID_TAG_LEN))
            .ok_or_else(|| StreamError::Crypto("RSA-OAEP hybrid blob length overflow".into()))?;
        if blob.len() < min_len {
            return Err(StreamError::Crypto(format!(
                "RSA-OAEP hybrid blob truncated: got {} bytes, need at least {min_len}",
                blob.len()
            )));
        }

        let rsa_ct_end = HEADER_LEN + rsa_len;
        let iv_end = rsa_ct_end + RSA_OAEP_HYBRID_IV_LEN;
        let tag_end = iv_end + RSA_OAEP_HYBRID_TAG_LEN;

        let rsa_ct = &blob[HEADER_LEN..rsa_ct_end];
        let iv = &blob[rsa_ct_end..iv_end];
        let tag = &blob[iv_end..tag_end];
        let gcm_ct = &blob[tag_end..];

        let mut aes_key = self.decrypt_with_private_key(rsa_ct).map_err(|e| match e {
            StreamError::Crypto(msg) => StreamError::Crypto(msg),
            other => StreamError::Crypto(format!("RSA-OAEP key unwrap failed: {other}")),
        })?;

        let open_result = if aes_key.len() != RSA_OAEP_HYBRID_AES_KEY_LEN {
            Err(StreamError::Crypto(format!(
                "unwrapped AES key length mismatch: expected {RSA_OAEP_HYBRID_AES_KEY_LEN}, got {}",
                aes_key.len()
            )))
        } else {
            decrypt_aead(Cipher::aes_256_gcm(), &aes_key, Some(iv), aad, gcm_ct, tag).map_err(|e| {
                StreamError::Crypto(format!("AES-256-GCM decrypt/verify failed: {e}"))
            })
        };

        zeroize_bytes(&mut aes_key);
        open_result
    }

    /// Encrypts `plaintext` with RSA-OAEP (SHA-256 OAEP + SHA-256 MGF1) using the public key
    /// extracted from a PEM-encoded X.509 certificate (`BEGIN CERTIFICATE`) or SPKI public key
    /// (`BEGIN PUBLIC KEY`).
    ///
    /// Used by Track A LAN pairing to seal one-time OTP envelopes to the controller's identity.
    pub fn encrypt_with_public_key_pem(
        cert_pem: &str,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, StreamError> {
        let pubkey = if cert_pem.contains("BEGIN PUBLIC KEY") {
            PKey::public_key_from_pem(cert_pem.as_bytes()).map_err(|e| {
                StreamError::Crypto(format!("failed to parse recipient public key PEM: {e}"))
            })?
        } else {
            let cert = X509::from_pem(cert_pem.as_bytes()).map_err(|e| {
                StreamError::Crypto(format!("failed to parse recipient certificate PEM: {e}"))
            })?;
            cert.public_key().map_err(|e| {
                StreamError::Crypto(format!("failed to extract certificate public key: {e}"))
            })?
        };

        let mut encrypter = Encrypter::new(&pubkey)
            .map_err(|e| StreamError::Crypto(format!("RSA-OAEP Encrypter::new failed: {e}")))?;
        encrypter
            .set_rsa_padding(Padding::PKCS1_OAEP)
            .map_err(|e| StreamError::Crypto(format!("set_rsa_padding(PKCS1_OAEP) failed: {e}")))?;
        encrypter
            .set_rsa_oaep_md(MessageDigest::sha256())
            .map_err(|e| StreamError::Crypto(format!("set_rsa_oaep_md(sha256) failed: {e}")))?;
        encrypter
            .set_rsa_mgf1_md(MessageDigest::sha256())
            .map_err(|e| StreamError::Crypto(format!("set_rsa_mgf1_md(sha256) failed: {e}")))?;

        let buf_len = encrypter
            .encrypt_len(plaintext)
            .map_err(|e| StreamError::Crypto(format!("RSA-OAEP encrypt_len failed: {e}")))?;
        let mut out = vec![0u8; buf_len];
        let written = encrypter
            .encrypt(plaintext, &mut out)
            .map_err(|e| StreamError::Crypto(format!("RSA-OAEP encrypt failed: {e}")))?;
        out.truncate(written);
        Ok(out)
    }

    /// Decrypts RSA-OAEP (SHA-256 OAEP + SHA-256 MGF1) `ciphertext` using this identity's
    /// RSA private key.
    pub fn decrypt_with_private_key(&self, ciphertext: &[u8]) -> Result<Vec<u8>, StreamError> {
        if ciphertext.is_empty() {
            return Err(StreamError::Crypto(
                "RSA-OAEP ciphertext must not be empty".into(),
            ));
        }
        let pkey = self.private_key()?;
        let mut decrypter = Decrypter::new(&pkey)
            .map_err(|e| StreamError::Crypto(format!("RSA-OAEP Decrypter::new failed: {e}")))?;
        decrypter
            .set_rsa_padding(Padding::PKCS1_OAEP)
            .map_err(|e| StreamError::Crypto(format!("set_rsa_padding(PKCS1_OAEP) failed: {e}")))?;
        decrypter
            .set_rsa_oaep_md(MessageDigest::sha256())
            .map_err(|e| StreamError::Crypto(format!("set_rsa_oaep_md(sha256) failed: {e}")))?;
        decrypter
            .set_rsa_mgf1_md(MessageDigest::sha256())
            .map_err(|e| StreamError::Crypto(format!("set_rsa_mgf1_md(sha256) failed: {e}")))?;

        let buf_len = decrypter
            .decrypt_len(ciphertext)
            .map_err(|e| StreamError::Crypto(format!("RSA-OAEP decrypt_len failed: {e}")))?;
        let mut out = vec![0u8; buf_len];
        let written = decrypter
            .decrypt(ciphertext, &mut out)
            .map_err(|e| StreamError::Crypto(format!("RSA-OAEP decrypt failed: {e}")))?;
        out.truncate(written);
        Ok(out)
    }

    /// Returns combined PEM (`client_cert.pem` + `client_key.pem`) for `reqwest` rustls mTLS.
    pub fn combined_pem(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(self.cert_pem.len() + self.key_pem.len() + 2);
        buf.extend_from_slice(self.cert_pem.as_bytes());
        if !self.cert_pem.ends_with('\n') {
            buf.push(b'\n');
        }
        buf.extend_from_slice(self.key_pem.as_bytes());
        buf
    }

    /// Builds a `reqwest::Identity` suitable for mTLS with `reqwest` (`rustls-tls`).
    pub fn reqwest_identity(&self) -> Result<reqwest::Identity, StreamError> {
        let pem = self.combined_pem();
        reqwest::Identity::from_pem(&pem)
            .map_err(|e| StreamError::Identity(format!("failed to build reqwest Identity: {e}")))
    }

    /// Builds a DER-encoded PKCS#12 archive containing the client certificate and private key.
    pub fn pkcs12_der(&self, password: &str) -> Result<Vec<u8>, StreamError> {
        let cert = self.cert_x509()?;
        let pkey = self.private_key()?;
        let p12 = Pkcs12::builder()
            .name("linkpulse-client")
            .pkey(&pkey)
            .cert(&cert)
            .build2(password)
            .map_err(|e| StreamError::Identity(format!("failed to build PKCS#12 bundle: {e}")))?;
        p12.to_der()
            .map_err(|e| StreamError::Identity(format!("failed to serialize PKCS#12 DER: {e}")))
    }

    fn try_load_files(
        uid_path: &Path,
        cert_path: &Path,
        key_path: &Path,
    ) -> Result<Self, StreamError> {
        let unique_id = fs::read_to_string(uid_path)?.trim().to_string();
        let cert_pem = fs::read_to_string(cert_path)?;
        let key_pem = fs::read_to_string(key_path)?;
        Self::from_pem(unique_id, cert_pem, key_pem)
    }

    fn generate_with_unique_id(existing_uid: Option<String>) -> Result<Self, StreamError> {
        let unique_id = match existing_uid {
            Some(uid) => uid,
            None => generate_unique_id()?,
        };

        let (cert_pem, key_pem) = generate_self_signed_rsa2048_cert(DEFAULT_CLIENT_CERT_CN)?;
        Self::from_pem(unique_id, cert_pem, key_pem)
    }
}

/// Generates a random 16-character uppercase hexadecimal unique ID (8 random bytes).
pub(crate) fn generate_unique_id() -> Result<String, StreamError> {
    let mut bytes = [0u8; 8];
    rand_bytes(&mut bytes)
        .map_err(|e| StreamError::Crypto(format!("failed to generate unique_id randomness: {e}")))?;
    let mut out = String::with_capacity(16);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02X}");
    }
    Ok(out)
}

fn is_valid_unique_id(s: &str) -> bool {
    s.len() == 16 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Generates an RSA-2048 private key and matching RFC 5280 self-signed X.509v3 certificate.
pub(crate) fn generate_self_signed_rsa2048_cert(
    common_name: &str,
) -> Result<(String, String), StreamError> {
    let rsa = Rsa::generate(RSA_KEY_BITS)
        .map_err(|e| StreamError::Crypto(format!("RSA-2048 key generation failed: {e}")))?;
    let pkey = PKey::from_rsa(rsa)
        .map_err(|e| StreamError::Crypto(format!("failed to wrap RSA key: {e}")))?;

    let mut name_builder = X509NameBuilder::new()
        .map_err(|e| StreamError::Crypto(format!("X509NameBuilder::new failed: {e}")))?;
    name_builder
        .append_entry_by_text("CN", common_name)
        .map_err(|e| StreamError::Crypto(format!("failed to set X.509 CN: {e}")))?;
    let name = name_builder.build();

    let mut serial_bytes = [0u8; 20];
    rand_bytes(&mut serial_bytes)
        .map_err(|e| StreamError::Crypto(format!("failed to generate cert serial: {e}")))?;
    // RFC 5280 §4.1.2.2: serial number must be a positive integer.
    serial_bytes[0] = (serial_bytes[0] & 0x7F) | 0x40;
    let serial_bn = BigNum::from_slice(&serial_bytes)
        .map_err(|e| StreamError::Crypto(format!("BigNum::from_slice failed: {e}")))?;
    let serial = serial_bn
        .to_asn1_integer()
        .map_err(|e| StreamError::Crypto(format!("to_asn1_integer failed: {e}")))?;

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| StreamError::Crypto(format!("system clock before UNIX_EPOCH: {e}")))?
        .as_secs() as i64;
    let not_before = Asn1Time::from_unix(now_unix - CERT_BACKDATE_SECS)
        .map_err(|e| StreamError::Crypto(format!("not_before Asn1Time failed: {e}")))?;
    let not_after = Asn1Time::from_unix(now_unix + CERT_VALIDITY_SECS)
        .map_err(|e| StreamError::Crypto(format!("not_after Asn1Time failed: {e}")))?;

    let mut builder = X509::builder()
        .map_err(|e| StreamError::Crypto(format!("X509::builder failed: {e}")))?;
    builder
        .set_version(2)
        .map_err(|e| StreamError::Crypto(format!("set_version failed: {e}")))?;
    builder
        .set_serial_number(&serial)
        .map_err(|e| StreamError::Crypto(format!("set_serial_number failed: {e}")))?;
    builder
        .set_subject_name(&name)
        .map_err(|e| StreamError::Crypto(format!("set_subject_name failed: {e}")))?;
    builder
        .set_issuer_name(&name)
        .map_err(|e| StreamError::Crypto(format!("set_issuer_name failed: {e}")))?;
    builder
        .set_not_before(&not_before)
        .map_err(|e| StreamError::Crypto(format!("set_not_before failed: {e}")))?;
    builder
        .set_not_after(&not_after)
        .map_err(|e| StreamError::Crypto(format!("set_not_after failed: {e}")))?;
    builder
        .set_pubkey(&pkey)
        .map_err(|e| StreamError::Crypto(format!("set_pubkey failed: {e}")))?;

    let basic_constraints = BasicConstraints::new()
        .critical()
        .build()
        .map_err(|e| StreamError::Crypto(format!("BasicConstraints build failed: {e}")))?;
    builder
        .append_extension(basic_constraints)
        .map_err(|e| StreamError::Crypto(format!("append BasicConstraints failed: {e}")))?;

    let key_usage = KeyUsage::new()
        .critical()
        .digital_signature()
        .build()
        .map_err(|e| StreamError::Crypto(format!("KeyUsage build failed: {e}")))?;
    builder
        .append_extension(key_usage)
        .map_err(|e| StreamError::Crypto(format!("append KeyUsage failed: {e}")))?;

    let ext_key_usage = ExtendedKeyUsage::new()
        .client_auth()
        .build()
        .map_err(|e| StreamError::Crypto(format!("ExtendedKeyUsage build failed: {e}")))?;
    builder
        .append_extension(ext_key_usage)
        .map_err(|e| StreamError::Crypto(format!("append ExtendedKeyUsage failed: {e}")))?;

    let ski = SubjectKeyIdentifier::new()
        .build(&builder.x509v3_context(None, None))
        .map_err(|e| StreamError::Crypto(format!("SubjectKeyIdentifier build failed: {e}")))?;
    builder
        .append_extension(ski)
        .map_err(|e| StreamError::Crypto(format!("append SubjectKeyIdentifier failed: {e}")))?;

    builder
        .sign(&pkey, MessageDigest::sha256())
        .map_err(|e| StreamError::Crypto(format!("X509::sign failed: {e}")))?;

    let cert = builder.build();
    let cert_pem_bytes = cert
        .to_pem()
        .map_err(|e| StreamError::Crypto(format!("cert to_pem failed: {e}")))?;
    let key_pem_bytes = pkey
        .private_key_to_pem_pkcs8()
        .map_err(|e| StreamError::Crypto(format!("key to_pem_pkcs8 failed: {e}")))?;

    let cert_pem = String::from_utf8(cert_pem_bytes)
        .map_err(|e| StreamError::Crypto(format!("cert PEM not UTF-8: {e}")))?;
    let key_pem = String::from_utf8(key_pem_bytes)
        .map_err(|e| StreamError::Crypto(format!("key PEM not UTF-8: {e}")))?;

    Ok((cert_pem, key_pem))
}

fn normalize_spki_sha256(raw: &str) -> Result<String, StreamError> {
    let normalized = raw.trim().to_ascii_lowercase();
    let Some(hex_part) = normalized.strip_prefix("spki-") else {
        return Err(StreamError::InvalidArgument(format!(
            "invalid SPKI fingerprint (must start with 'spki-'): {raw}"
        )));
    };
    if hex_part.len() != 64 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(StreamError::InvalidArgument(format!(
            "invalid SPKI fingerprint (expected 64 hex chars after 'spki-'): {raw}"
        )));
    }
    Ok(normalized)
}

fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Best-effort zero-overwrites a legacy plaintext key file in place, syncs it, and unlinks it.
fn secure_remove_plaintext_file(path: &Path) -> Result<(), StreamError> {
    if !path.exists() {
        return Ok(());
    }
    if let Ok(meta) = fs::metadata(path) {
        let len = meta.len() as usize;
        if len > 0 {
            if let Ok(mut file) = fs::OpenOptions::new().write(true).open(path) {
                let zeros = vec![0u8; len.min(64 * 1024)];
                let mut remaining = len;
                while remaining > 0 {
                    let chunk = remaining.min(zeros.len());
                    if file.write_all(&zeros[..chunk]).is_err() {
                        break;
                    }
                    remaining -= chunk;
                }
                let _ = file.sync_all();
            }
        }
    }
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(StreamError::Io(err)),
    }
}

#[cfg(windows)]
fn replace_file_atomic(src: &Path, dst: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;

    const MOVEFILE_REPLACE_EXISTING: u32 = 0x0000_0001;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x0000_0008;

    #[link(name = "kernel32")]
    extern "system" {
        fn MoveFileExW(
            lp_existing_file_name: *const u16,
            lp_new_file_name: *const u16,
            dw_flags: u32,
        ) -> i32;
    }

    fn to_wide_null(path: &Path) -> std::io::Result<Vec<u16>> {
        let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        if wide.contains(&0) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "path contains interior NUL byte",
            ));
        }
        wide.push(0);
        Ok(wide)
    }

    let src_wide = to_wide_null(src)?;
    let dst_wide = to_wide_null(dst)?;
    let ok = unsafe {
        MoveFileExW(
            src_wide.as_ptr(),
            dst_wide.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(not(windows))]
fn replace_file_atomic(src: &Path, dst: &Path) -> std::io::Result<()> {
    fs::rename(src, dst)
}

fn write_atomic(path: &Path, content: &[u8], restrict_permissions: bool) -> Result<(), StreamError> {
    let mut rand_suffix = [0u8; 4];
    rand_bytes(&mut rand_suffix)
        .map_err(|e| StreamError::Crypto(format!("failed to generate temp file suffix: {e}")))?;
    let suffix = format!(
        ".tmp.{}.{:02x}{:02x}{:02x}{:02x}",
        std::process::id(),
        rand_suffix[0],
        rand_suffix[1],
        rand_suffix[2],
        rand_suffix[3]
    );
    let tmp_path: PathBuf = match path.file_name().and_then(|n| n.to_str()) {
        Some(name) => path.with_file_name(format!("{name}{suffix}")),
        None => path.with_extension("tmp"),
    };

    let write_res = (|| -> std::io::Result<()> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;

        #[cfg(unix)]
        if restrict_permissions {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        #[cfg(not(unix))]
        let _ = restrict_permissions;

        file.write_all(content)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(StreamError::Io(err));
    }

    if let Err(err) = replace_file_atomic(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(StreamError::Io(err));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_cert_pem_spki_accepts_match_and_rejects_mismatch() {
        let id_a = ClientIdentity::generate_ephemeral().expect("id_a");
        let id_b = ClientIdentity::generate_ephemeral().expect("id_b");
        let spki_a = id_a.spki_sha256().expect("spki_a");
        let spki_b = id_b.spki_sha256().expect("spki_b");
        assert_ne!(spki_a, spki_b);

        // Exact lowercase match succeeds.
        ClientIdentity::verify_cert_pem_spki(id_a.cert_pem(), &spki_a)
            .expect("matching SPKI must verify");

        // Case-insensitive hex with surrounding whitespace normalizes cleanly.
        let upper = format!("  {}  ", spki_a.to_ascii_uppercase());
        ClientIdentity::verify_cert_pem_spki(id_a.cert_pem(), &upper)
            .expect("uppercase SPKI with whitespace must verify");

        // Different certificate SPKI must fail with CertificatePinMismatch.
        let err = ClientIdentity::verify_cert_pem_spki(id_a.cert_pem(), &spki_b).unwrap_err();
        assert!(
            matches!(
                err,
                StreamError::CertificatePinMismatch {
                    ref expected,
                    ref actual
                } if expected == &spki_b && actual == &spki_a
            ),
            "expected CertificatePinMismatch, got {err:?}"
        );

        // Malformed expected SPKI must fail.
        assert!(matches!(
            ClientIdentity::verify_cert_pem_spki(id_a.cert_pem(), "spki-1234"),
            Err(StreamError::InvalidArgument(_))
        ));
        assert!(matches!(
            ClientIdentity::verify_cert_pem_spki(id_a.cert_pem(), "not-a-pin"),
            Err(StreamError::InvalidArgument(_))
        ));

        // Malformed PEM or raw PUBLIC KEY PEM (not an X.509 cert) must fail.
        assert!(matches!(
            ClientIdentity::verify_cert_pem_spki("not a pem", &spki_a),
            Err(StreamError::Crypto(_))
        ));
        let raw_pub_pem = String::from_utf8(
            id_a.cert_x509()
                .unwrap()
                .public_key()
                .unwrap()
                .public_key_to_pem()
                .unwrap(),
        )
        .unwrap();
        assert!(matches!(
            ClientIdentity::verify_cert_pem_spki(&raw_pub_pem, &spki_a),
            Err(StreamError::Crypto(_))
        ));
    }

    #[test]
    fn rsa_oaep_hybrid_roundtrip_large_payload_and_tamper_rejection() {
        let recipient = ClientIdentity::generate_ephemeral().expect("recipient");
        let wrong_recipient = ClientIdentity::generate_ephemeral().expect("wrong recipient");
        let aad = b"linkpulse:otp:v1:host-abc->controller-xyz";

        // 1. Standard JSON payload roundtrip & compact binary layout verification.
        let small_json = br#"{"pin":"4829","passphrase":"otp-secret","host_id":"node-1"}"#;
        let blob = ClientIdentity::seal_rsa_oaep_hybrid(recipient.cert_pem(), aad, small_json)
            .expect("seal small JSON");
        assert_eq!(blob[0], RSA_OAEP_HYBRID_VERSION);
        let rsa_len = u16::from_be_bytes([blob[1], blob[2]]) as usize;
        assert_eq!(rsa_len, 256); // RSA-2048 modulus
        assert_eq!(
            blob.len(),
            1 + 2 + rsa_len + RSA_OAEP_HYBRID_IV_LEN + RSA_OAEP_HYBRID_TAG_LEN + small_json.len()
        );

        let opened = recipient
            .open_rsa_oaep_hybrid(aad, &blob)
            .expect("open small JSON");
        assert_eq!(opened.as_slice(), small_json);

        // Sealing identical plaintext twice produces distinct random blobs.
        let blob2 = ClientIdentity::seal_rsa_oaep_hybrid(recipient.cert_pem(), aad, small_json)
            .expect("seal small JSON 2");
        assert_ne!(blob, blob2);

        // 2. Large JSON payload well above RSA-2048 OAEP-SHA256 190-byte block limit (~16 KiB).
        let large_padding = "A".repeat(16_384);
        let large_json = format!(
            r#"{{"pin":"9102","passphrase":"long-secret","metadata":"{large_padding}"}}"#
        );
        let large_blob = ClientIdentity::seal_rsa_oaep_hybrid(
            recipient.cert_pem(),
            aad,
            large_json.as_bytes(),
        )
        .expect("seal large JSON");
        let large_opened = recipient
            .open_rsa_oaep_hybrid(aad, &large_blob)
            .expect("open large JSON");
        assert_eq!(large_opened.as_slice(), large_json.as_bytes());

        // 3. Empty plaintext & empty AAD roundtrip.
        let empty_blob = ClientIdentity::seal_rsa_oaep_hybrid(recipient.cert_pem(), b"", b"")
            .expect("seal empty");
        assert!(recipient
            .open_rsa_oaep_hybrid(b"", &empty_blob)
            .expect("open empty")
            .is_empty());

        // 4. AAD tampering must fail with StreamError::Crypto.
        assert!(matches!(
            recipient.open_rsa_oaep_hybrid(b"linkpulse:otp:v1:tampered", &blob),
            Err(StreamError::Crypto(_))
        ));

        // 5. Wrong private key must fail with StreamError::Crypto.
        assert!(matches!(
            wrong_recipient.open_rsa_oaep_hybrid(aad, &blob),
            Err(StreamError::Crypto(_))
        ));

        // 6. Tampering version, rsa_ct, iv, tag, or gcm_ct must fail with StreamError::Crypto.
        for tamper_idx in [
            0,                             // version byte
            3,                             // rsa_ct
            3 + rsa_len,                   // iv
            3 + rsa_len + 12,              // tag
            blob.len() - 1,                // gcm_ct
        ] {
            let mut tampered = blob.clone();
            tampered[tamper_idx] ^= 0x01;
            assert!(
                matches!(
                    recipient.open_rsa_oaep_hybrid(aad, &tampered),
                    Err(StreamError::Crypto(_))
                ),
                "tampering byte {tamper_idx} must fail with StreamError::Crypto"
            );
        }

        // 7. Truncated blobs at every boundary must fail with StreamError::Crypto.
        for cut in [0, 1, 2, 3, 10, 3 + rsa_len, 3 + rsa_len + 12, 3 + rsa_len + 27] {
            assert!(
                matches!(
                    recipient.open_rsa_oaep_hybrid(aad, &blob[..cut]),
                    Err(StreamError::Crypto(_))
                ),
                "truncated blob of length {cut} must fail with StreamError::Crypto"
            );
        }

        // 8. PEM smuggling (attacker PUBLIC KEY prepended before victim CERTIFICATE) MUST still
        // encrypt strictly to the X.509 certificate, NOT the prepended PUBLIC KEY.
        let attacker_pub_pem = String::from_utf8(
            wrong_recipient
                .cert_x509()
                .unwrap()
                .public_key()
                .unwrap()
                .public_key_to_pem()
                .unwrap(),
        )
        .unwrap();
        let smuggled = format!("{attacker_pub_pem}\n{}", recipient.cert_pem());
        let smuggled_blob =
            ClientIdentity::seal_rsa_oaep_hybrid(&smuggled, aad, small_json).expect("seal");
        assert_eq!(
            recipient.open_rsa_oaep_hybrid(aad, &smuggled_blob).unwrap(),
            small_json
        );
        assert!(matches!(
            wrong_recipient.open_rsa_oaep_hybrid(aad, &smuggled_blob),
            Err(StreamError::Crypto(_))
        ));
    }

    #[test]
    fn write_atomic_overwrites_cleanly_and_preserves_original_on_replace_failure() {
        let dir = std::env::temp_dir().join(format!(
            "linkpulse-identity-atomic-test-{}",
            uuid::Uuid::new_v4()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        let target = dir.join("client_key.pem");

        let v1 = b"-----BEGIN PRIVATE KEY-----\nVERSION-1\n-----END PRIVATE KEY-----\n";
        let v2 = b"-----BEGIN PRIVATE KEY-----\nVERSION-2-UPDATED\n-----END PRIVATE KEY-----\n";

        write_atomic(&target, v1, true).expect("initial atomic write");
        assert_eq!(fs::read(&target).expect("read v1"), v1);

        // Overwrite existing file atomically and confirm no temporary files remain.
        write_atomic(&target, v2, true).expect("atomic overwrite");
        assert_eq!(fs::read(&target).expect("read v2"), v2);

        let entries: Vec<String> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["client_key.pem".to_string()]);

        // On Windows, holding an exclusive handle (share_mode(0)) causes MoveFileExW to fail;
        // verify the original file is NOT deleted or corrupted and the temp file is cleaned up.
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;

            let lock_handle = fs::OpenOptions::new()
                .read(true)
                .share_mode(0)
                .open(&target)
                .expect("open target with exclusive share_mode(0)");

            let v3 = b"-----BEGIN PRIVATE KEY-----\nSHOULD-NOT-REPLACE\n-----END PRIVATE KEY-----\n";
            let err = write_atomic(&target, v3, true).unwrap_err();
            assert!(matches!(err, StreamError::Io(_)), "expected Io error, got {err:?}");
            drop(lock_handle);

            // Original v2 content MUST remain completely intact!
            assert_eq!(fs::read(&target).expect("read preserved v2"), v2);

            let entries_after: Vec<String> = fs::read_dir(&dir)
                .unwrap()
                .filter_map(|e| e.ok())
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect();
            assert_eq!(entries_after, vec!["client_key.pem".to_string()]);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn debug_redacts_private_key_material() {
        let id = ClientIdentity::generate_ephemeral().expect("ephemeral");
        let dbg = format!("{id:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("BEGIN PRIVATE KEY"));
    }

    #[test]
    fn secret_store_loads_generates_migrates_and_fails_closed() {
        use std::collections::HashMap;
        use std::sync::Mutex;

        struct InMemoryKeyStore {
            secrets: Mutex<HashMap<String, Vec<u8>>>,
        }

        impl InMemoryKeyStore {
            fn new() -> Self {
                Self {
                    secrets: Mutex::new(HashMap::new()),
                }
            }
        }

        impl KeyMaterialStore for InMemoryKeyStore {
            fn read_secret(&self, key: &str) -> Result<Option<Vec<u8>>, String> {
                Ok(self.secrets.lock().unwrap().get(key).cloned())
            }

            fn write_secret(&self, key: &str, value: &[u8]) -> Result<(), String> {
                self.secrets
                    .lock()
                    .unwrap()
                    .insert(key.to_string(), value.to_vec());
                Ok(())
            }
        }

        // 1. Fresh generation via KeyMaterialStore must NEVER write plaintext `client_key.pem`.
        let dir = std::env::temp_dir().join(format!(
            "linkpulse-identity-vault-test-{}",
            uuid::Uuid::new_v4()
        ));
        let store = InMemoryKeyStore::new();
        let created = ClientIdentity::load_or_generate_with_key_store(&dir, &store)
            .expect("generate via key store");
        assert!(dir.join(UNIQUE_ID_FILE).exists());
        assert!(dir.join(CLIENT_CERT_FILE).exists());
        assert!(
            !ClientIdentity::has_legacy_plaintext_key(&dir),
            "plaintext client_key.pem must NEVER be created when using secret store"
        );
        assert!(store
            .read_secret(CLIENT_PRIVATE_KEY_SECRET_ID)
            .unwrap()
            .is_some());

        // Reload must return identical identity byte-for-byte.
        let reloaded = ClientIdentity::load_or_generate_with_key_store(&dir, &store)
            .expect("reload via key store");
        assert_eq!(reloaded.unique_id(), created.unique_id());
        assert_eq!(reloaded.cert_pem(), created.cert_pem());
        assert_eq!(reloaded.key_pem(), created.key_pem());

        // 2. Fail-closed on secret store read error (must NOT overwrite cert/key).
        let read_err = ClientIdentity::load_or_generate_with_secret_store(
            &dir,
            || Err::<Option<Vec<u8>>, _>("keychain locked"),
            |_| Ok::<(), String>(()),
        )
        .unwrap_err();
        assert!(matches!(read_err, StreamError::Identity(_)));
        assert_eq!(
            fs::read_to_string(dir.join(CLIENT_CERT_FILE)).unwrap(),
            created.cert_pem()
        );

        // 3. Fail-closed on secret store write error (must NOT fall back to plaintext disk).
        let fresh_dir = std::env::temp_dir().join(format!(
            "linkpulse-identity-vault-failwrite-{}",
            uuid::Uuid::new_v4()
        ));
        let write_err = ClientIdentity::load_or_generate_with_secret_store(
            &fresh_dir,
            || Ok::<Option<Vec<u8>>, String>(None),
            |_| Err::<(), _>("dpapi protect failed"),
        )
        .unwrap_err();
        assert!(matches!(write_err, StreamError::Identity(_)));
        assert!(!ClientIdentity::has_legacy_plaintext_key(&fresh_dir));
        assert!(!fresh_dir.join(CLIENT_CERT_FILE).exists());

        // 4. Legacy plaintext migration preserves exact SPKI & unique_id, then deletes plaintext key.
        let legacy_dir = std::env::temp_dir().join(format!(
            "linkpulse-identity-legacy-migrate-{}",
            uuid::Uuid::new_v4()
        ));
        let legacy = ClientIdentity::load_or_generate(&legacy_dir).expect("create legacy");
        assert!(ClientIdentity::has_legacy_plaintext_key(&legacy_dir));

        let migrated_store = InMemoryKeyStore::new();
        let migrated =
            ClientIdentity::load_or_generate_with_key_store(&legacy_dir, &migrated_store)
                .expect("migrate legacy identity");
        assert_eq!(migrated.unique_id(), legacy.unique_id());
        assert_eq!(migrated.cert_pem(), legacy.cert_pem());
        assert_eq!(migrated.key_pem(), legacy.key_pem());
        assert_eq!(
            migrated.spki_sha256().unwrap(),
            legacy.spki_sha256().unwrap()
        );
        assert!(
            !ClientIdentity::has_legacy_plaintext_key(&legacy_dir),
            "legacy plaintext client_key.pem must be deleted after migration"
        );

        // 5. Corrupted `client_cert.pem` recovers cleanly into secret store while preserving
        //    `unique_id` and NEVER creating plaintext `client_key.pem`.
        fs::write(dir.join(CLIENT_CERT_FILE), "corrupted cert pem").expect("corrupt cert");
        let recovered = ClientIdentity::load_or_generate_with_key_store(&dir, &store)
            .expect("recover corrupted cert via key store");
        assert_eq!(recovered.unique_id(), created.unique_id());
        assert_ne!(recovered.cert_pem(), created.cert_pem());
        assert!(!ClientIdentity::has_legacy_plaintext_key(&dir));
        assert!(recovered.reqwest_identity().is_ok());

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&fresh_dir);
        let _ = fs::remove_dir_all(&legacy_dir);
    }
}
