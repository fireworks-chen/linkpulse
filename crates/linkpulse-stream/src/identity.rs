//! Persistent GameStream / Apollo mTLS client identity (unique_id + RSA-2048 key + X.509 cert).

use std::fs;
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
use openssl::x509::extension::{
    BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectKeyIdentifier,
};
use openssl::x509::{X509NameBuilder, X509};

use crate::StreamError;

const UNIQUE_ID_FILE: &str = "unique_id";
const CLIENT_KEY_FILE: &str = "client_key.pem";
const CLIENT_CERT_FILE: &str = "client_cert.pem";

const DEFAULT_CLIENT_CERT_CN: &str = "NVIDIA GameStream Client";
const RSA_KEY_BITS: u32 = 2048;
const CERT_BACKDATE_SECS: i64 = 2 * 24 * 60 * 60;
const CERT_VALIDITY_SECS: i64 = 20 * 365 * 24 * 60 * 60;

/// Persistent client credentials used for GameStream / Apollo pairing and HTTPS mTLS.
#[derive(Debug, Clone)]
pub struct ClientIdentity {
    unique_id: String,
    cert_pem: String,
    key_pem: String,
}

impl ClientIdentity {
    /// Loads existing `unique_id`, `client_key.pem`, and `client_cert.pem` from `data_dir`,
    /// or generates and atomically persists a fresh RSA-2048 self-signed identity if missing
    /// or corrupted.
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

fn write_atomic(path: &Path, content: &[u8], restrict_permissions: bool) -> Result<(), StreamError> {
    let mut rand_suffix = [0u8; 4];
    let _ = rand_bytes(&mut rand_suffix);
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

    fs::write(&tmp_path, content)?;

    #[cfg(unix)]
    if restrict_permissions {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    let _ = restrict_permissions;

    if let Err(err) = fs::rename(&tmp_path, path) {
        // On Windows, fs::rename may fail if the destination already exists.
        let _ = fs::remove_file(path);
        if let Err(err2) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(StreamError::Io(err2.kind().into()).into_io_fallback(err));
        }
    }
    Ok(())
}

trait IoFallback {
    fn into_io_fallback(self, original: std::io::Error) -> Self;
}

impl IoFallback for StreamError {
    fn into_io_fallback(self, original: std::io::Error) -> Self {
        StreamError::Io(original)
    }
}
