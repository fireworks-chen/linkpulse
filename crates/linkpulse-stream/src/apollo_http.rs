//! Real GameStream / Apollo HTTP + mTLS HTTPS client with strict SPKI certificate pinning.
//!
//! Implements:
//! - Strict `rustls` SPKI SHA-256 server certificate pinning (`SpkiPinServerCertVerifier`)
//! - `GET /serverinfo` (pinned HTTPS mTLS with HTTP fallback) + Apollo extended metadata
//! - Full 4-step GameStream `/pair` protocol + Apollo OTP pairing (`pair_with_otp`) + mTLS `pairchallenge`
//!   (SHA-256 + AES-128-ECB + RSA-SHA256 matching Moonlight / Sunshine / Apollo)
//! - `GET /applist` (mTLS) + desktop app selection
//! - `GET /launch` & `GET /resume` (mTLS) with Apollo virtual display, `scaleFactor`, `appuuid`, fractional FPS
//! - `GET/POST /actions/clipboard?type=text` (mTLS)
//! - `GET /cancel` (mTLS)

use std::collections::HashMap;
use std::fmt::{self, Display};
use std::future::Future;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use openssl::hash::{hash, MessageDigest};
use openssl::pkey::{PKey, Private};
use openssl::rand::rand_bytes;
use openssl::sign::{Signer, Verifier};
use openssl::symm::{Cipher, Crypter, Mode};
use openssl::x509::X509;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::Resumption;
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error as TlsError, OtherError,
    SignatureScheme,
};
use serde::{Deserialize, Serialize};

use crate::ffi::{self, AUDIO_CONFIGURATION_STEREO, SCM_H264};
use crate::identity::ClientIdentity;
use crate::session::StreamConfig;
use crate::StreamError;

pub const DEFAULT_APOLLO_HTTP_PORT: u16 = 47989;
pub const DEFAULT_APOLLO_HTTPS_PORT: u16 = 47984;

const DEFAULT_CLIENT_DEVICE_NAME: &str = "LinkPulse";
const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(10);
const PAIRING_GETSERVERCERT_TIMEOUT: Duration = Duration::from_secs(60);
const DEFAULT_PIN_DISPATCH_DELAY: Duration = Duration::from_millis(80);

/// Parsed fields from Apollo / Sunshine / GameStream `GET /serverinfo` XML.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerInfo {
    pub hostname: String,
    pub appversion: String,
    pub gfeversion: String,
    pub unique_id: String,
    pub mac: String,
    pub local_ip: String,
    pub https_port: u16,
    pub external_port: Option<u16>,
    pub pair_status: bool,
    pub current_game: u32,
    pub state: String,
    pub server_codec_mode_support: i32,
    pub max_luma_pixels_hevc: Option<u32>,
    #[serde(default)]
    pub permission: Option<u32>,
    #[serde(default)]
    pub virtual_display_capable: Option<bool>,
    #[serde(default)]
    pub virtual_display_driver_ready: Option<bool>,
    #[serde(default)]
    pub current_game_uuid: Option<String>,
}

/// Application entry returned by `GET /applist`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApolloApp {
    pub id: i32,
    pub title: String,
    pub hdr_supported: bool,
}

/// Result returned by `ApolloClient::pair_with_pin_callback` and `ApolloClient::pair_with_otp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingResult {
    pub pin: String,
    pub server_cert_pem: String,
    pub server_spki_sha256: String,
}

/// Computes canonical `"spki-<64 lowercase hex>"` from a PEM-encoded X.509 certificate using OpenSSL
/// (`X509::public_key()` -> `public_key_to_der()` -> SHA-256).
pub fn server_spki_sha256_from_pem(cert_pem: &str) -> Result<String, StreamError> {
    let cert = X509::from_pem(cert_pem.as_bytes())
        .map_err(|e| StreamError::Crypto(format!("failed to parse X.509 PEM: {e}")))?;
    spki_sha256_from_x509(&cert)
}

/// Computes canonical `"spki-<64 lowercase hex>"` from a DER-encoded X.509 certificate using OpenSSL
/// (`X509::public_key()` -> `public_key_to_der()` -> SHA-256), enforcing strict DER outer
/// SEQUENCE framing with zero trailing bytes.
pub fn server_spki_sha256_from_der(cert_der: &[u8]) -> Result<String, StreamError> {
    verify_exact_der_sequence_framing(cert_der)?;
    let cert = X509::from_der(cert_der)
        .map_err(|e| StreamError::Crypto(format!("failed to parse X.509 DER: {e}")))?;
    spki_sha256_from_x509(&cert)
}

fn verify_exact_der_sequence_framing(der: &[u8]) -> Result<(), StreamError> {
    if der.len() < 2 || der[0] != 0x30 {
        return Err(StreamError::Crypto(
            "invalid X.509 DER: expected top-level SEQUENCE (0x30)".into(),
        ));
    }
    let len_byte = der[1];
    let (header_len, content_len) = if (len_byte & 0x80) == 0 {
        (2usize, len_byte as usize)
    } else {
        let num_octets = (len_byte & 0x7F) as usize;
        if num_octets == 0 || num_octets > 4 || der.len() < 2 + num_octets {
            return Err(StreamError::Crypto(
                "invalid X.509 DER: malformed definite length encoding".into(),
            ));
        }
        if der[2] == 0 {
            return Err(StreamError::Crypto(
                "invalid X.509 DER: non-minimal length encoding".into(),
            ));
        }
        let mut len = 0usize;
        for &b in &der[2..2 + num_octets] {
            len = (len << 8) | (b as usize);
        }
        (2 + num_octets, len)
    };
    let total_len = header_len
        .checked_add(content_len)
        .ok_or_else(|| StreamError::Crypto("invalid X.509 DER: length overflow".into()))?;
    if total_len != der.len() {
        return Err(StreamError::Crypto(format!(
            "invalid X.509 DER: expected exactly {total_len} bytes, got {}",
            der.len()
        )));
    }
    Ok(())
}

/// Validates and canonicalizes a full 256-bit SPKI SHA-256 fingerprint (`"spki-<64 hex>"`).
///
/// Rejects truncated prefixes, missing `"spki-"` prefixes, or non-hexadecimal characters.
pub fn normalize_spki_sha256(raw: &str) -> Result<String, StreamError> {
    normalize_and_validate_spki(raw)
}

/// Verifies in constant time that two canonical full 256-bit SPKI SHA-256 fingerprints
/// (`"spki-<64 hex>"`) match identically.
///
/// Both arguments MUST be full 64-hex SPKI fingerprints; truncated prefixes are rejected with
/// [`StreamError::InvalidArgument`].
pub fn verify_full_spki_sha256(actual_spki: &str, expected_spki: &str) -> Result<(), StreamError> {
    let expected_norm = normalize_and_validate_spki(expected_spki)?;
    let actual_norm = normalize_and_validate_spki(actual_spki)?;
    if constant_time_eq_bytes(actual_norm.as_bytes(), expected_norm.as_bytes()) {
        Ok(())
    } else {
        Err(StreamError::CertificatePinMismatch {
            expected: expected_norm,
            actual: actual_norm,
        })
    }
}

/// Parses a PEM-encoded X.509 server certificate and verifies its full 256-bit SPKI SHA-256
/// fingerprint against `expected_spki` in constant time, returning the canonical fingerprint.
pub fn verify_server_cert_pem_spki(
    cert_pem: &str,
    expected_spki: &str,
) -> Result<String, StreamError> {
    let expected_norm = normalize_and_validate_spki(expected_spki)?;
    let actual_spki = server_spki_sha256_from_pem(cert_pem)?;
    verify_full_spki_sha256(&actual_spki, &expected_norm)?;
    Ok(actual_spki)
}

/// Parses a DER-encoded X.509 server certificate (rejecting trailing bytes) and verifies its
/// full 256-bit SPKI SHA-256 fingerprint against `expected_spki` in constant time.
pub fn verify_server_cert_der_spki(
    cert_der: &[u8],
    expected_spki: &str,
) -> Result<String, StreamError> {
    let expected_norm = normalize_and_validate_spki(expected_spki)?;
    let actual_spki = server_spki_sha256_from_der(cert_der)?;
    verify_full_spki_sha256(&actual_spki, &expected_norm)?;
    Ok(actual_spki)
}

fn spki_sha256_from_x509(cert: &X509) -> Result<String, StreamError> {
    let pubkey = cert
        .public_key()
        .map_err(|e| StreamError::Crypto(format!("failed to extract certificate public key: {e}")))?;
    let spki_der = pubkey
        .public_key_to_der()
        .map_err(|e| StreamError::Crypto(format!("failed to encode SPKI DER: {e}")))?;
    if spki_der.is_empty() {
        return Err(StreamError::Crypto("encoded SPKI DER is empty".into()));
    }
    let digest = hash(MessageDigest::sha256(), &spki_der)
        .map_err(|e| StreamError::Crypto(format!("SHA-256 over SPKI DER failed: {e}")))?;
    Ok(format!("spki-{}", hex_encode(&digest)))
}

fn normalize_and_validate_spki(raw: &str) -> Result<String, StreamError> {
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

fn spki_matches_prefix(actual_spki: &str, expected_prefix: &str) -> Result<bool, StreamError> {
    let actual_norm = normalize_and_validate_spki(actual_spki)?;
    let trimmed = expected_prefix.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return Err(StreamError::InvalidArgument(
            "expected SPKI prefix must not be empty".into(),
        ));
    }
    let hex_prefix = trimmed.strip_prefix("spki-").unwrap_or(&trimmed);
    if hex_prefix.is_empty()
        || hex_prefix.len() > 64
        || !hex_prefix.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(StreamError::InvalidArgument(format!(
            "invalid SPKI prefix: {expected_prefix}"
        )));
    }
    let actual_hex = actual_norm
        .strip_prefix("spki-")
        .unwrap_or(actual_norm.as_str());
    Ok(constant_time_eq_bytes(
        &actual_hex.as_bytes()[..hex_prefix.len()],
        hex_prefix.as_bytes(),
    ))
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

#[derive(Debug, Clone)]
struct SpkiPinMismatchError {
    expected: String,
    actual: String,
}

impl Display for SpkiPinMismatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "TLS server certificate SPKI pin mismatch (expected {}, actual {})",
            self.expected, self.actual
        )
    }
}

impl std::error::Error for SpkiPinMismatchError {}

#[derive(Debug, Clone)]
enum PinVerifyFailure {
    PinMismatch { expected: String, actual: String },
    InvalidCertificate(String),
    InvalidSignature(String),
}

type CachedPinnedHttpsClient = (
    String,
    reqwest::Client,
    Arc<Mutex<Option<PinVerifyFailure>>>,
);

/// Strict `rustls` `ServerCertVerifier` enforcing that the peer leaf certificate's SPKI SHA-256
/// equals `expected_server_spki` (`"spki-<64hex>"`) AND verifying TLS 1.2/1.3 handshake signatures.
#[derive(Debug)]
pub struct SpkiPinServerCertVerifier {
    expected_server_spki: String,
    crypto_provider: Arc<CryptoProvider>,
    last_failure: Arc<Mutex<Option<PinVerifyFailure>>>,
}

impl SpkiPinServerCertVerifier {
    /// Creates a new strict SPKI pin verifier using the `ring` crypto provider.
    pub fn new(expected_server_spki: impl AsRef<str>) -> Result<Self, StreamError> {
        let normalized = normalize_and_validate_spki(expected_server_spki.as_ref())?;
        Ok(Self {
            expected_server_spki: normalized,
            crypto_provider: Arc::new(rustls::crypto::ring::default_provider()),
            last_failure: Arc::new(Mutex::new(None)),
        })
    }

    pub fn expected_server_spki(&self) -> &str {
        &self.expected_server_spki
    }

    fn failure_slot(&self) -> Arc<Mutex<Option<PinVerifyFailure>>> {
        Arc::clone(&self.last_failure)
    }

    fn clear_failure(&self) {
        if let Ok(mut slot) = self.last_failure.lock() {
            *slot = None;
        }
    }

    fn record_failure(&self, failure: PinVerifyFailure) {
        if let Ok(mut slot) = self.last_failure.lock() {
            *slot = Some(failure);
        }
    }
}

impl ServerCertVerifier for SpkiPinServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        self.clear_failure();
        let actual_spki = match server_spki_sha256_from_der(end_entity.as_ref()) {
            Ok(spki) => spki,
            Err(err) => {
                self.record_failure(PinVerifyFailure::InvalidCertificate(err.to_string()));
                return Err(TlsError::InvalidCertificate(CertificateError::BadEncoding));
            }
        };

        if constant_time_eq_bytes(actual_spki.as_bytes(), self.expected_server_spki.as_bytes()) {
            Ok(ServerCertVerified::assertion())
        } else {
            tracing::warn!(
                expected = %self.expected_server_spki,
                actual = %actual_spki,
                "Rejecting TLS connection due to SPKI certificate pin mismatch"
            );
            self.record_failure(PinVerifyFailure::PinMismatch {
                expected: self.expected_server_spki.clone(),
                actual: actual_spki.clone(),
            });
            Err(TlsError::InvalidCertificate(CertificateError::Other(
                OtherError(Arc::new(SpkiPinMismatchError {
                    expected: self.expected_server_spki.clone(),
                    actual: actual_spki,
                })),
            )))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        let res = verify_tls12_signature(
            message,
            cert,
            dss,
            &self.crypto_provider.signature_verification_algorithms,
        );
        if let Err(ref err) = res {
            self.record_failure(PinVerifyFailure::InvalidSignature(err.to_string()));
        }
        res
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        let res = verify_tls13_signature(
            message,
            cert,
            dss,
            &self.crypto_provider.signature_verification_algorithms,
        );
        if let Err(ref err) = res {
            self.record_failure(PinVerifyFailure::InvalidSignature(err.to_string()));
        }
        res
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.crypto_provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Unpaired discovery-only verifier that validates TLS 1.2/1.3 handshake signatures (proving
/// private-key ownership) while capturing the server leaf certificate DER for SAS / QR checking.
///
/// Never used for trusted mTLS application requests.
#[derive(Debug)]
struct UnpairedCaptureServerCertVerifier {
    crypto_provider: Arc<CryptoProvider>,
    captured_cert_der: Arc<Mutex<Option<Vec<u8>>>>,
}

impl UnpairedCaptureServerCertVerifier {
    fn new(captured_cert_der: Arc<Mutex<Option<Vec<u8>>>>) -> Self {
        Self {
            crypto_provider: Arc::new(rustls::crypto::ring::default_provider()),
            captured_cert_der,
        }
    }
}

impl ServerCertVerifier for UnpairedCaptureServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        // Ensure the leaf certificate is structurally valid X.509 DER before capturing.
        let _ = server_spki_sha256_from_der(end_entity.as_ref())
            .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
        if let Ok(mut slot) = self.captured_cert_der.lock() {
            *slot = Some(end_entity.as_ref().to_vec());
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.crypto_provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.crypto_provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.crypto_provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Result returned by `ApolloClient::launch_or_resume` / `launch` / `resume`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchResponse {
    pub session_url: String,
    pub resumed: bool,
}

/// Low-level GameStream pairing crypto primitives (SHA-256 + AES-128-ECB + RSA-SHA256).
///
/// Exposed publicly so unit tests and callers can directly verify pairing cryptography
/// against Moonlight / Sunshine / Apollo test vectors.
pub struct PairingCrypto;

impl PairingCrypto {
    /// Generates a uniform random 4-digit pairing PIN (`"0000"`–`"9999"`) using rejection sampling.
    pub fn generate_pin() -> Result<String, StreamError> {
        loop {
            let mut buf = [0u8; 2];
            rand_bytes(&mut buf)
                .map_err(|e| StreamError::Crypto(format!("PIN RNG failed: {e}")))?;
            let val = u16::from_le_bytes(buf);
            if val < 60_000 {
                return Ok(format!("{:04}", val % 10_000));
            }
        }
    }

    /// Generates `N` cryptographically secure random bytes.
    pub fn random_bytes<const N: usize>() -> Result<[u8; N], StreamError> {
        let mut out = [0u8; N];
        rand_bytes(&mut out)
            .map_err(|e| StreamError::Crypto(format!("OpenSSL RAND_bytes failed: {e}")))?;
        Ok(out)
    }

    /// Generates a fresh 16-byte AES `rikey` and a positive 31-bit `rikey_id` for `/launch`.
    pub fn generate_rikey_and_id() -> Result<([u8; 16], u32), StreamError> {
        let rikey = Self::random_bytes::<16>()?;
        let id_bytes = Self::random_bytes::<4>()?;
        // Mask top bit so signed 32-bit and unsigned 32-bit parsers on the host agree.
        let mut rikey_id = u32::from_be_bytes(id_bytes) & 0x7FFF_FFFF;
        if rikey_id == 0 {
            rikey_id = 1;
        }
        Ok((rikey, rikey_id))
    }

    /// Converts a `rikey_id` into the 16-byte `STREAM_CONFIGURATION.remoteInputAesIv` buffer
    /// expected by `moonlight-common-c` (`AudioStream.c`: big-endian u32 in first 4 bytes).
    pub fn rikey_id_to_aes_iv(rikey_id: u32) -> [u8; 16] {
        let mut iv = [0u8; 16];
        iv[..4].copy_from_slice(&rikey_id.to_be_bytes());
        iv
    }

    /// Derives the 16-byte AES-128 pairing key: `SHA-256(salt || pin_ascii)[0..16]`.
    pub fn derive_aes_key(salt: &[u8], pin: &str) -> Result<[u8; 16], StreamError> {
        let mut input = Vec::with_capacity(salt.len() + pin.len());
        input.extend_from_slice(salt);
        input.extend_from_slice(pin.as_bytes());
        let digest = hash(MessageDigest::sha256(), &input)
            .map_err(|e| StreamError::Crypto(format!("SHA-256 failed: {e}")))?;
        let mut key = [0u8; 16];
        key.copy_from_slice(&digest[..16]);
        Ok(key)
    }

    /// Computes Apollo's `otpauth` query parameter: uppercase hex `SHA-256(pin || salt_hex || passphrase)`.
    ///
    /// Matches Apollo `src/nvhttp.cpp`:
    /// `util::hex(crypto::hash(one_time_pin + ptr->second.async_insert_pin.salt + otp_passphrase), true)`.
    pub fn compute_otp_auth_hash(
        pin: &str,
        salt_hex: &str,
        passphrase: &str,
    ) -> Result<String, StreamError> {
        let mut input = Vec::with_capacity(pin.len() + salt_hex.len() + passphrase.len());
        input.extend_from_slice(pin.as_bytes());
        input.extend_from_slice(salt_hex.as_bytes());
        input.extend_from_slice(passphrase.as_bytes());
        let digest = hash(MessageDigest::sha256(), &input)
            .map_err(|e| StreamError::Crypto(format!("OTP auth SHA-256 failed: {e}")))?;
        Ok(hex_encode_upper(&digest))
    }

    /// Encrypts block-aligned data using AES-128-ECB with padding disabled (matching `PltEncryptAesEcb`).
    pub fn aes_128_ecb_encrypt(key: &[u8; 16], plaintext: &[u8]) -> Result<Vec<u8>, StreamError> {
        Self::aes_128_ecb_crypt(Mode::Encrypt, key, plaintext)
    }

    /// Decrypts block-aligned data using AES-128-ECB with padding disabled (matching `PltDecryptAesEcb`).
    pub fn aes_128_ecb_decrypt(key: &[u8; 16], ciphertext: &[u8]) -> Result<Vec<u8>, StreamError> {
        Self::aes_128_ecb_crypt(Mode::Decrypt, key, ciphertext)
    }

    fn aes_128_ecb_crypt(
        mode: Mode,
        key: &[u8; 16],
        input: &[u8],
    ) -> Result<Vec<u8>, StreamError> {
        if input.is_empty() || input.len() % 16 != 0 {
            return Err(StreamError::Crypto(format!(
                "AES-128-ECB input length ({}) must be a non-zero multiple of 16",
                input.len()
            )));
        }

        let mut crypter = Crypter::new(Cipher::aes_128_ecb(), mode, key, None)
            .map_err(|e| StreamError::Crypto(format!("AES-128-ECB init failed: {e}")))?;
        crypter.pad(false);

        let mut out = vec![0u8; input.len() + 16];
        let mut count = crypter
            .update(input, &mut out)
            .map_err(|e| StreamError::Crypto(format!("AES-128-ECB update failed: {e}")))?;
        count += crypter
            .finalize(&mut out[count..])
            .map_err(|e| StreamError::Crypto(format!("AES-128-ECB finalize failed: {e}")))?;
        out.truncate(count);
        Ok(out)
    }

    /// Computes `SHA-256(challenge || cert_signature || secret)` matching `Pairing.c::computeChallengeHash`.
    pub fn compute_challenge_hash(
        challenge: &[u8],
        cert_signature: &[u8],
        secret: &[u8],
    ) -> Result<[u8; 32], StreamError> {
        let mut buf = Vec::with_capacity(challenge.len() + cert_signature.len() + secret.len());
        buf.extend_from_slice(challenge);
        buf.extend_from_slice(cert_signature);
        buf.extend_from_slice(secret);

        let digest = hash(MessageDigest::sha256(), &buf)
            .map_err(|e| StreamError::Crypto(format!("challenge SHA-256 failed: {e}")))?;
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest[..32]);
        Ok(out)
    }

    /// Signs `data` using the private key with SHA-256 (`RSA-SHA256` / `ECDSA-SHA256`).
    pub fn sign_sha256(key: &PKey<Private>, data: &[u8]) -> Result<Vec<u8>, StreamError> {
        let mut signer = Signer::new(MessageDigest::sha256(), key)
            .map_err(|e| StreamError::Crypto(format!("Signer::new failed: {e}")))?;
        signer
            .sign_oneshot_to_vec(data)
            .map_err(|e| StreamError::Crypto(format!("RSA-SHA256 sign failed: {e}")))
    }

    /// Verifies `signature` over `data` against an X.509 certificate's public key
    /// (tries SHA-256 first, then SHA-384 and SHA-512 matching `PlatformCrypto.c`).
    pub fn verify_cert_signature(
        cert: &X509,
        data: &[u8],
        signature: &[u8],
    ) -> Result<bool, StreamError> {
        if signature.is_empty() {
            return Ok(false);
        }
        let pubkey = cert
            .public_key()
            .map_err(|e| StreamError::Crypto(format!("failed to extract cert pubkey: {e}")))?;

        for md in [
            MessageDigest::sha256(),
            MessageDigest::sha384(),
            MessageDigest::sha512(),
        ] {
            if let Ok(mut verifier) = Verifier::new(md, &pubkey) {
                if verifier.verify_oneshot(signature, data).unwrap_or(false) {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Extracts raw ASN.1 BIT STRING signature bytes from an X.509 certificate.
    pub fn x509_signature_bytes(cert: &X509) -> Vec<u8> {
        cert.signature().as_slice().to_vec()
    }
}

/// HTTP + pinned mTLS HTTPS client for communicating with an Apollo / Sunshine host.
#[derive(Clone)]
pub struct ApolloClient {
    host: String,
    http_port: u16,
    https_port: u16,
    client_device_name: String,
    identity: ClientIdentity,
    http_client: reqwest::Client,
    /// Cached SPKI-pinned mTLS `reqwest::Client` keyed by normalized server SPKI,
    /// avoiding repeated rustls config rebuilds and TLS handshakes across heartbeats/clipboard calls.
    cached_https_client: Arc<RwLock<Option<CachedPinnedHttpsClient>>>,
    pin_dispatch_delay: Duration,
    pinned_server_spki: Arc<RwLock<Option<String>>>,
}

impl ApolloClient {
    /// Creates a new `ApolloClient` targeting `host` with explicit HTTP & HTTPS ports.
    pub fn new(
        host: impl Into<String>,
        http_port: u16,
        https_port: u16,
        identity: ClientIdentity,
    ) -> Result<Self, StreamError> {
        let raw_host = host.into();
        let clean_host = normalize_host(&raw_host);
        if clean_host.is_empty() {
            return Err(StreamError::InvalidArgument(
                "Apollo host address must not be empty".into(),
            ));
        }

        // Validate client mTLS identity upfront so misconfigured certs fail immediately.
        let _ = identity.reqwest_identity()?;
        let _ = identity.cert_der()?;
        let _ = identity.private_key_pkcs8_der()?;

        let http_client = reqwest::Client::builder()
            .no_proxy()
            .http1_only()
            .pool_max_idle_per_host(4)
            .pool_idle_timeout(Duration::from_secs(20))
            .connect_timeout(Duration::from_secs(5))
            .build()
            .map_err(|e| StreamError::Http(format!("failed to build HTTP client: {e}")))?;

        Ok(Self {
            host: clean_host,
            http_port,
            https_port,
            client_device_name: DEFAULT_CLIENT_DEVICE_NAME.to_string(),
            identity,
            http_client,
            cached_https_client: Arc::new(RwLock::new(None)),
            pin_dispatch_delay: DEFAULT_PIN_DISPATCH_DELAY,
            pinned_server_spki: Arc::new(RwLock::new(None)),
        })
    }

    /// Creates a new `ApolloClient` using standard Apollo/Sunshine ports (HTTP 47989, HTTPS 47984).
    pub fn with_default_ports(
        host: impl Into<String>,
        identity: ClientIdentity,
    ) -> Result<Self, StreamError> {
        Self::new(
            host,
            DEFAULT_APOLLO_HTTP_PORT,
            DEFAULT_APOLLO_HTTPS_PORT,
            identity,
        )
    }

    /// Configures the strict server SPKI SHA-256 fingerprint (`"spki-<64hex>"`) pinned for all
    /// trusted mTLS HTTPS connections.
    pub fn with_pinned_server_spki(mut self, spki: impl Into<String>) -> Self {
        let normalized = spki.into().trim().to_ascii_lowercase();
        self.pinned_server_spki = Arc::new(RwLock::new(Some(normalized)));
        self.cached_https_client = Arc::new(RwLock::new(None));
        self
    }

    /// Validating builder variant of [`Self::with_pinned_server_spki`] that immediately rejects
    /// malformed or truncated SPKI pins (requiring full 64-hex `"spki-<64hex>"`).
    pub fn try_with_pinned_server_spki(
        mut self,
        spki: impl AsRef<str>,
    ) -> Result<Self, StreamError> {
        let normalized = normalize_and_validate_spki(spki.as_ref())?;
        self.pinned_server_spki = Arc::new(RwLock::new(Some(normalized)));
        self.cached_https_client = Arc::new(RwLock::new(None));
        Ok(self)
    }

    /// Sets and validates the pinned server SPKI SHA-256 fingerprint on an existing client.
    pub fn set_pinned_server_spki(&self, spki: impl AsRef<str>) -> Result<(), StreamError> {
        let normalized = normalize_and_validate_spki(spki.as_ref())?;
        let mut slot = self
            .pinned_server_spki
            .write()
            .map_err(|_| StreamError::Http("pinned_server_spki lock poisoned".into()))?;
        let changed = slot.as_deref() != Some(normalized.as_str());
        *slot = Some(normalized);
        drop(slot);
        if changed {
            if let Ok(mut cache) = self.cached_https_client.write() {
                *cache = None;
            }
        }
        Ok(())
    }

    /// Returns the currently pinned server SPKI SHA-256 fingerprint, if configured.
    pub fn pinned_server_spki(&self) -> Option<String> {
        self.pinned_server_spki
            .read()
            .ok()
            .and_then(|g| g.clone())
    }

    /// Computes canonical `"spki-<64 lowercase hex>"` from a PEM-encoded X.509 server certificate
    /// using OpenSSL (`X509::public_key()` -> `public_key_to_der()` + SHA-256).
    pub fn server_spki_sha256_from_pem(cert_pem: &str) -> Result<String, StreamError> {
        server_spki_sha256_from_pem(cert_pem)
    }

    /// Computes canonical `"spki-<64 lowercase hex>"` from a DER-encoded X.509 server certificate.
    pub fn server_spki_sha256_from_der(cert_der: &[u8]) -> Result<String, StreamError> {
        server_spki_sha256_from_der(cert_der)
    }

    /// Explicitly probes an **unpaired** host over TLS to retrieve its live server certificate
    /// and SPKI SHA-256 fingerprint `(spki_sha256, cert_pem)` for SAS / QR verification.
    ///
    /// The TLS handshake signature is still verified to prove private-key possession, and the
    /// discovered certificate is **not** automatically trusted or pinned.
    pub async fn probe_unpaired_server_spki(&self) -> Result<(String, String), StreamError> {
        let captured = Arc::new(Mutex::new(None::<Vec<u8>>));
        let verifier = Arc::new(UnpairedCaptureServerCertVerifier::new(Arc::clone(&captured)));
        let client = self.build_https_client_with_verifier(verifier)?;
        let url = self.build_url(true, "/serverinfo", &[]);

        let _ = client
            .get(&url)
            .header(reqwest::header::CONNECTION, "close")
            .timeout(DEFAULT_HTTP_TIMEOUT)
            .send()
            .await
            .map_err(|e| map_reqwest_send_error("GET", &url, e))?;

        let cert_der = captured
            .lock()
            .ok()
            .and_then(|mut g| g.take())
            .ok_or_else(|| {
                StreamError::Http("server did not present a TLS certificate during probe".into())
            })?;
        let spki = server_spki_sha256_from_der(&cert_der)?;
        let cert_x509 = X509::from_der(&cert_der)
            .map_err(|e| StreamError::Crypto(format!("failed to parse probed server cert: {e}")))?;
        let cert_pem_bytes = cert_x509
            .to_pem()
            .map_err(|e| StreamError::Crypto(format!("failed to encode probed cert PEM: {e}")))?;
        let cert_pem = String::from_utf8(cert_pem_bytes)
            .map_err(|e| StreamError::Crypto(format!("probed cert PEM not UTF-8: {e}")))?;
        Ok((spki, cert_pem))
    }

    /// Overrides the `devicename` query parameter sent during `/pair`.
    pub fn with_device_name(mut self, name: impl AsRef<str>) -> Self {
        let sanitized = sanitize_device_name(name.as_ref());
        if !sanitized.is_empty() {
            self.client_device_name = sanitized;
        }
        self
    }

    /// Overrides the brief head-start given to `getservercert` before invoking `pin_dispatcher`.
    pub fn with_pin_dispatch_delay(mut self, delay: Duration) -> Self {
        self.pin_dispatch_delay = delay;
        self
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn http_port(&self) -> u16 {
        self.http_port
    }

    pub fn https_port(&self) -> u16 {
        self.https_port
    }

    pub fn set_https_port(&mut self, port: u16) {
        self.https_port = port;
    }

    pub fn identity(&self) -> &ClientIdentity {
        &self.identity
    }

    /// Queries `/serverinfo`, trying HTTPS mTLS first (so `pair_status` accurately reflects
    /// whether this `ClientIdentity` is paired) and falling back to HTTP ONLY when HTTPS is
    /// not yet pinned or the HTTPS transport is unreachable (e.g. host hasn't enabled HTTPS
    /// or refused the connection).
    ///
    /// Security invariant: any `CertificatePinMismatch` or TLS certificate/signature validation
    /// error MUST abort immediately and NEVER silently downgrade to plain HTTP.
    pub async fn server_info(&self) -> Result<ServerInfo, StreamError> {
        match self.server_info_https().await {
            Ok(info) => Ok(info),
            Err(err @ StreamError::CertificatePinMismatch { .. }) => {
                tracing::warn!(
                    host = %self.host,
                    https_port = self.https_port,
                    error = %err,
                    "Aborting /serverinfo: refusing HTTP downgrade after HTTPS SPKI pin mismatch"
                );
                Err(err)
            }
            Err(
                err @ (StreamError::Crypto(_)
                | StreamError::InvalidArgument(_)
                | StreamError::Identity(_)),
            ) => {
                tracing::warn!(
                    host = %self.host,
                    https_port = self.https_port,
                    error = %err,
                    "Aborting /serverinfo: refusing HTTP downgrade after TLS/pin validation error"
                );
                Err(err)
            }
            Err(https_err) => {
                tracing::debug!(
                    host = %self.host,
                    https_port = self.https_port,
                    error = %https_err,
                    "HTTPS /serverinfo unavailable; falling back to HTTP /serverinfo"
                );
                self.server_info_http().await
            }
        }
    }

    /// Queries `GET /serverinfo` over plain HTTP (port 47989).
    pub async fn server_info_http(&self) -> Result<ServerInfo, StreamError> {
        let url = self.build_url(false, "/serverinfo", &[]);
        let body = self.get_text(false, &url, DEFAULT_HTTP_TIMEOUT).await?;
        parse_server_info_xml(&body)
    }

    /// Queries `GET /serverinfo` over mTLS HTTPS (port 47984).
    pub async fn server_info_https(&self) -> Result<ServerInfo, StreamError> {
        let url = self.build_url(true, "/serverinfo", &[]);
        let body = self.get_text(true, &url, DEFAULT_HTTP_TIMEOUT).await?;
        parse_server_info_xml(&body)
    }

    /// Executes the real 4-step GameStream `/pair` protocol plus HTTPS mTLS `pairchallenge`:
    ///
    /// 1. Starts `GET /pair?phrase=getservercert&salt=...&clientcert=...` on HTTP while
    ///    concurrently invoking `pin_dispatcher(pin)` so LinkPulse can relay the 4-digit PIN
    ///    over Control Server WS to the Windows host's Apollo `/api/pin` endpoint.
    /// 2. Sends AES-128-ECB encrypted `clientchallenge`.
    /// 3. Decrypts `challengeresponse`, computes client challenge hash, sends `serverchallengeresp`.
    /// 4. Verifies server RSA signature and challenge hash (PIN check), signs `client_secret`,
    ///    and sends `clientpairingsecret`.
    /// 5. Completes HTTPS mTLS `GET /pair?phrase=pairchallenge`.
    pub async fn pair_with_pin_callback<F, Fut, E>(
        &self,
        pin_dispatcher: F,
    ) -> Result<PairingResult, StreamError>
    where
        F: FnOnce(String) -> Fut,
        Fut: Future<Output = Result<(), E>>,
        E: Display,
    {
        if let Some(existing_pin) = self.pinned_server_spki() {
            let _ = normalize_and_validate_spki(&existing_pin)?;
        }
        self.pair_with_pin_callback_inner(None, pin_dispatcher).await
    }

    /// Executes the 4-step GameStream `/pair` protocol + mTLS `pairchallenge` while strictly
    /// enforcing a mandatory full 256-bit SPKI SHA-256 pin (`"spki-<64hex>"`) on the server's
    /// `plaincert` and HTTPS handshake before pairing succeeds.
    pub async fn pair_with_pin_callback_strict<F, Fut, E>(
        &self,
        expected_full_spki: &str,
        pin_dispatcher: F,
    ) -> Result<PairingResult, StreamError>
    where
        F: FnOnce(String) -> Fut,
        Fut: Future<Output = Result<(), E>>,
        E: Display,
    {
        let expected_norm = normalize_and_validate_spki(expected_full_spki)?;
        if let Some(existing_pin) = self.pinned_server_spki() {
            verify_full_spki_sha256(&expected_norm, &existing_pin)?;
        }
        self.pair_with_pin_callback_inner(Some(&expected_norm), pin_dispatcher)
            .await
    }

    async fn pair_with_pin_callback_inner<F, Fut, E>(
        &self,
        expected_full_spki: Option<&str>,
        pin_dispatcher: F,
    ) -> Result<PairingResult, StreamError>
    where
        F: FnOnce(String) -> Fut,
        Fut: Future<Output = Result<(), E>>,
        E: Display,
    {
        let pin = PairingCrypto::generate_pin()?;
        let salt = PairingCrypto::random_bytes::<16>()?;
        let aes_key = PairingCrypto::derive_aes_key(&salt, &pin)?;

        let salt_hex = hex_encode(&salt);
        let client_cert_hex = hex_encode(self.identity.cert_pem().as_bytes());
        let get_cert_url = self.build_pair_url(
            false,
            &[
                ("phrase", "getservercert"),
                ("salt", &salt_hex),
                ("clientcert", &client_cert_hex),
            ],
        );

        // Apollo / Sunshine blocks the `getservercert` HTTP response until `/api/pin` receives
        // the PIN, so both futures MUST run concurrently.
        let get_cert_fut = async {
            self.get_text(false, &get_cert_url, PAIRING_GETSERVERCERT_TIMEOUT)
                .await
        };
        let pin_for_cb = pin.clone();
        let dispatch_delay = self.pin_dispatch_delay;
        let dispatch_fut = async move {
            if !dispatch_delay.is_zero() {
                tokio::time::sleep(dispatch_delay).await;
            }
            pin_dispatcher(pin_for_cb)
                .await
                .map_err(|e| StreamError::PairingFailed(format!("PIN dispatch failed: {e}")))
        };

        let (step1_body, ()) = match tokio::try_join!(get_cert_fut, dispatch_fut) {
            Ok(res) => res,
            Err(err) => {
                let _ = self.unpair().await;
                return Err(err);
            }
        };

        // From this point on, the host has started a pairing state machine; clean up with `/unpair` on error.
        let result = self
            .complete_pairing_after_getservercert(
                &step1_body,
                &aes_key,
                &pin,
                expected_full_spki,
                expected_full_spki.is_some(),
            )
            .await;

        if result.is_err() {
            let _ = self.unpair().await;
        }
        result
    }

    /// Executes Apollo's one-time-password (OTP) zero-restart pairing flow while strictly
    /// requiring a full 256-bit server SPKI SHA-256 fingerprint (`"spki-<64hex>"`).
    ///
    /// Rejects truncated prefixes upfront before sending any network traffic, verifies the
    /// server's `plaincert` SPKI in constant time, and pins the verified SPKI for mTLS.
    pub async fn pair_with_otp_strict(
        &self,
        pin: &str,
        passphrase: &str,
        expected_full_spki: &str,
    ) -> Result<PairingResult, StreamError> {
        let expected_norm = normalize_and_validate_spki(expected_full_spki)?;
        if let Some(existing_pin) = self.pinned_server_spki() {
            verify_full_spki_sha256(&expected_norm, &existing_pin)?;
        }
        self.pair_with_otp_inner(pin, passphrase, Some(&expected_norm), true)
            .await
    }

    /// Executes Apollo's one-time-password (OTP) zero-restart pairing flow using a host-issued
    /// `(pin, passphrase)` ticket.
    ///
    /// Computes `otpauth = UPPERCASE_HEX(SHA-256(pin || salt_hex || passphrase))` matching Apollo
    /// `src/nvhttp.cpp`, validates the server certificate's SPKI against `expected_spki_prefix`
    /// (and any already-pinned SPKI on this client), completes the 4-step GameStream pairing
    /// exchange plus SPKI-pinned mTLS `pairchallenge`, and pins the verified server SPKI on success.
    ///
    /// Prefer [`Self::pair_with_otp_strict`] with a full 64-hex `"spki-<64hex>"` fingerprint
    /// whenever the host SPKI is known.
    pub async fn pair_with_otp(
        &self,
        pin: &str,
        passphrase: &str,
        expected_spki_prefix: Option<&str>,
    ) -> Result<PairingResult, StreamError> {
        if let Some(existing_pin) = self.pinned_server_spki() {
            let _ = normalize_and_validate_spki(&existing_pin)?;
        }
        if let Some(prefix) = expected_spki_prefix {
            let trimmed = prefix.trim();
            let hex_len = trimmed
                .strip_prefix("spki-")
                .or_else(|| trimmed.strip_prefix("SPKI-"))
                .unwrap_or(trimmed)
                .len();
            if hex_len < 64 {
                tracing::warn!(
                    prefix_hex_len = hex_len,
                    "OTP pairing using truncated SPKI prefix; prefer full 64-hex SPKI via pair_with_otp_strict"
                );
            }
        }
        self.pair_with_otp_inner(pin, passphrase, expected_spki_prefix, false)
            .await
    }

    async fn pair_with_otp_inner(
        &self,
        pin: &str,
        passphrase: &str,
        expected_spki: Option<&str>,
        require_full_spki: bool,
    ) -> Result<PairingResult, StreamError> {
        if pin.is_empty() {
            return Err(StreamError::InvalidArgument(
                "OTP pairing PIN must not be empty".into(),
            ));
        }
        if passphrase.is_empty() {
            return Err(StreamError::InvalidArgument(
                "OTP pairing passphrase must not be empty".into(),
            ));
        }
        if let Some(spec) = expected_spki {
            if require_full_spki {
                let _ = normalize_and_validate_spki(spec)?;
            } else {
                // Validate prefix syntax upfront before touching the network.
                let _ = spki_matches_prefix(
                    "spki-0000000000000000000000000000000000000000000000000000000000000000",
                    spec,
                )?;
            }
        }

        let salt = PairingCrypto::random_bytes::<16>()?;
        let aes_key = PairingCrypto::derive_aes_key(&salt, pin)?;
        let salt_hex = hex_encode(&salt);
        let otp_auth = PairingCrypto::compute_otp_auth_hash(pin, &salt_hex, passphrase)?;
        let client_cert_hex = hex_encode(self.identity.cert_pem().as_bytes());

        let get_cert_url = self.build_pair_url(
            false,
            &[
                ("phrase", "getservercert"),
                ("salt", &salt_hex),
                ("clientcert", &client_cert_hex),
                ("otpauth", &otp_auth),
            ],
        );

        let step1_body = match self
            .get_text(false, &get_cert_url, Duration::from_secs(15))
            .await
        {
            Ok(body) => body,
            Err(err) => {
                let _ = self.unpair().await;
                return Err(err);
            }
        };

        let result = self
            .complete_pairing_after_getservercert(
                &step1_body,
                &aes_key,
                pin,
                expected_spki,
                require_full_spki,
            )
            .await;

        if result.is_err() {
            let _ = self.unpair().await;
        }
        result
    }

    async fn complete_pairing_after_getservercert(
        &self,
        step1_body: &str,
        aes_key: &[u8; 16],
        pin: &str,
        expected_spki: Option<&str>,
        require_full_spki: bool,
    ) -> Result<PairingResult, StreamError> {
        // Parse Step 1 response: <paired>1</paired><plaincert>...</plaincert>
        let step1 = parse_xml_root(step1_body)?;
        check_paired_tag(&step1, 1)?;
        let plaincert_hex = step1
            .get_tag("plaincert")
            .filter(|s| !s.is_empty())
            .ok_or(StreamError::PairingAlreadyInProgress)?;

        let server_cert_bytes = hex_decode(plaincert_hex)?;
        let server_cert_pem = String::from_utf8(server_cert_bytes).map_err(|e| {
            StreamError::PairingFailed(format!("server plaincert is not valid UTF-8 PEM: {e}"))
        })?;
        let server_cert = X509::from_pem(server_cert_pem.as_bytes()).map_err(|e| {
            StreamError::PairingFailed(format!("failed to parse server X.509 cert: {e}"))
        })?;
        let server_spki = spki_sha256_from_x509(&server_cert)?;

        // Enforce any pre-configured full SPKI pin before continuing pairing.
        if let Some(expected_pin) = self.pinned_server_spki() {
            verify_full_spki_sha256(&server_spki, &expected_pin)?;
        }

        // Enforce caller-supplied full SPKI or SAS/QR prefix if provided.
        if let Some(expected) = expected_spki {
            if require_full_spki {
                verify_full_spki_sha256(&server_spki, expected)?;
            } else if !spki_matches_prefix(&server_spki, expected)? {
                return Err(StreamError::CertificatePinMismatch {
                    expected: expected.trim().to_ascii_lowercase(),
                    actual: server_spki,
                });
            }
        }

        // Step 2: clientchallenge = AES-128-ECB(aes_key, random_16)
        let client_challenge = PairingCrypto::random_bytes::<16>()?;
        let enc_challenge = PairingCrypto::aes_128_ecb_encrypt(aes_key, &client_challenge)?;
        let enc_challenge_hex = hex_encode(&enc_challenge);

        let step2_url = self.build_pair_url(false, &[("clientchallenge", &enc_challenge_hex)]);
        let step2_body = self.get_text(false, &step2_url, DEFAULT_HTTP_TIMEOUT).await?;
        let step2 = parse_xml_root(&step2_body)?;
        check_paired_tag(&step2, 2)?;

        let challenge_resp_hex = step2.get_tag("challengeresponse").ok_or_else(|| {
            StreamError::PairingFailed("missing challengeresponse in pairing stage 2".into())
        })?;
        let enc_server_resp = hex_decode(challenge_resp_hex)?;
        if enc_server_resp.len() < 48 || enc_server_resp.len() % 16 != 0 {
            return Err(StreamError::PairingFailed(format!(
                "invalid challengeresponse length: {}",
                enc_server_resp.len()
            )));
        }

        let plain_server_resp = PairingCrypto::aes_128_ecb_decrypt(aes_key, &enc_server_resp)?;
        let server_response = &plain_server_resp[0..32];
        let server_challenge = &plain_server_resp[32..48];

        // Step 3: serverchallengeresp = AES-128-ECB(aes_key, SHA256(server_challenge || client_cert_sig || client_secret))
        let client_secret = PairingCrypto::random_bytes::<16>()?;
        let client_cert_sig = self.identity.cert_signature_bytes()?;
        let client_hash = PairingCrypto::compute_challenge_hash(
            server_challenge,
            &client_cert_sig,
            &client_secret,
        )?;
        let enc_client_hash = PairingCrypto::aes_128_ecb_encrypt(aes_key, &client_hash)?;
        let enc_client_hash_hex = hex_encode(&enc_client_hash);

        let step3_url =
            self.build_pair_url(false, &[("serverchallengeresp", &enc_client_hash_hex)]);
        let step3_body = self.get_text(false, &step3_url, DEFAULT_HTTP_TIMEOUT).await?;
        let step3 = parse_xml_root(&step3_body)?;
        check_paired_tag(&step3, 3)?;

        let pairing_secret_hex = step3.get_tag("pairingsecret").ok_or_else(|| {
            StreamError::PairingFailed("missing pairingsecret in pairing stage 3".into())
        })?;
        let server_pairing_secret = hex_decode(pairing_secret_hex)?;
        if server_pairing_secret.len() <= 16 {
            return Err(StreamError::PairingFailed(
                "pairingsecret shorter than 16-byte secret + signature".into(),
            ));
        }

        let server_secret = &server_pairing_secret[0..16];
        let server_signature = &server_pairing_secret[16..];

        // Verify server possesses the private key for `plaincert`.
        if !PairingCrypto::verify_cert_signature(&server_cert, server_secret, server_signature)? {
            return Err(StreamError::PairingFailed(
                "server pairing secret signature verification failed (possible MITM)".into(),
            ));
        }

        // Verify server proved knowledge of the PIN-derived AES key.
        let server_cert_sig = PairingCrypto::x509_signature_bytes(&server_cert);
        let expected_server_resp = PairingCrypto::compute_challenge_hash(
            &client_challenge,
            &server_cert_sig,
            server_secret,
        )?;
        if expected_server_resp.as_slice() != server_response {
            return Err(StreamError::IncorrectPin);
        }

        // Step 4: clientpairingsecret = hex(client_secret || sign(client_key, client_secret))
        let client_key = self.identity.private_key()?;
        let client_sig = PairingCrypto::sign_sha256(&client_key, &client_secret)?;
        let mut client_pairing_secret = Vec::with_capacity(16 + client_sig.len());
        client_pairing_secret.extend_from_slice(&client_secret);
        client_pairing_secret.extend_from_slice(&client_sig);
        let client_pairing_secret_hex = hex_encode(&client_pairing_secret);

        let step4_url = self.build_pair_url(
            false,
            &[("clientpairingsecret", &client_pairing_secret_hex)],
        );
        let step4_body = self.get_text(false, &step4_url, DEFAULT_HTTP_TIMEOUT).await?;
        let step4 = parse_xml_root(&step4_body)?;
        check_paired_tag(&step4, 4)?;

        // Step 5: HTTPS mTLS pairchallenge strictly pinned to the verified `plaincert` SPKI.
        let step5_url = self.build_pair_url(true, &[("phrase", "pairchallenge")]);
        let step5_body = self
            .get_text_https_pinned(&step5_url, &server_spki, DEFAULT_HTTP_TIMEOUT)
            .await?;
        let step5 = parse_xml_root(&step5_body)?;
        check_paired_tag(&step5, 5)?;

        // Persist the cryptographically verified SPKI pin onto this client for subsequent mTLS calls.
        self.set_pinned_server_spki(&server_spki)?;

        Ok(PairingResult {
            pin: pin.to_string(),
            server_cert_pem,
            server_spki_sha256: server_spki,
        })
    }

    /// Sends `GET /unpair` over HTTP to clean up any pending pairing state on the host.
    pub async fn unpair(&self) -> Result<(), StreamError> {
        let url = self.build_url(false, "/unpair", &[]);
        let _ = self.get_text(false, &url, DEFAULT_HTTP_TIMEOUT).await?;
        Ok(())
    }

    /// Queries `GET /applist` over mTLS HTTPS and returns the list of configured apps.
    pub async fn app_list(&self) -> Result<Vec<ApolloApp>, StreamError> {
        let url = self.build_url(true, "/applist", &[]);
        let body = self.get_text(true, &url, DEFAULT_HTTP_TIMEOUT).await?;
        parse_app_list_xml(&body)
    }

    /// Queries `/applist` and selects the desktop app ID (preferring `"Desktop"` / `"桌面"` or first app).
    pub async fn find_desktop_app_id(&self) -> Result<Option<i32>, StreamError> {
        let apps = self.app_list().await?;
        Ok(Self::select_desktop_app_id(&apps))
    }

    /// Selects the preferred desktop app ID from a parsed app list:
    /// 1. Exact case-insensitive match for `"Desktop"`, `"桌面"`, or `"Virtual Desktop"`.
    /// 2. Substring match containing `"desktop"` (case-insensitive) or `"桌面"`.
    /// 3. First app in the list.
    pub fn select_desktop_app_id(apps: &[ApolloApp]) -> Option<i32> {
        if let Some(app) = apps.iter().find(|app| {
            let t = app.title.trim();
            t.eq_ignore_ascii_case("desktop")
                || t.eq_ignore_ascii_case("virtual desktop")
                || t == "桌面"
                || t == "虚拟桌面"
        }) {
            return Some(app.id);
        }

        if let Some(app) = apps.iter().find(|app| {
            let lower = app.title.to_ascii_lowercase();
            lower.contains("desktop") || app.title.contains("桌面")
        }) {
            return Some(app.id);
        }

        apps.first().map(|app| app.id)
    }

    /// Launches or resumes `app_id` on Apollo over mTLS HTTPS, returning the RTSP `sessionUrl0`.
    ///
    /// Inspects `server_info().current_game` (and `current_game_uuid` when `config.app_uuid` is set):
    /// - If the requested app is already running, invokes `GET /resume`.
    /// - Otherwise invokes `GET /launch`.
    pub async fn launch_or_resume(
        &self,
        app_id: i32,
        config: &StreamConfig,
        rikey: &[u8; 16],
        rikey_id: u32,
    ) -> Result<LaunchResponse, StreamError> {
        let should_resume = match self.server_info().await {
            Ok(info) => {
                let id_match = info.current_game != 0 && info.current_game == (app_id as u32);
                let uuid_match = config
                    .app_uuid
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .is_some_and(|want| info.current_game_uuid.as_deref() == Some(want));
                id_match || uuid_match
            }
            Err(err @ StreamError::CertificatePinMismatch { .. }) => return Err(err),
            Err(_) => false,
        };

        if should_resume {
            self.resume(app_id, config, rikey, rikey_id).await
        } else {
            self.launch(app_id, config, rikey, rikey_id).await
        }
    }

    /// Explicitly invokes `GET /launch` over mTLS HTTPS.
    pub async fn launch(
        &self,
        app_id: i32,
        config: &StreamConfig,
        rikey: &[u8; 16],
        rikey_id: u32,
    ) -> Result<LaunchResponse, StreamError> {
        let url = self.build_launch_or_resume_url("/launch", app_id, config, rikey, rikey_id);
        let body = self.get_text(true, &url, Duration::from_secs(20)).await?;
        parse_launch_response_xml(&body, false)
    }

    /// Explicitly invokes `GET /resume` over mTLS HTTPS.
    pub async fn resume(
        &self,
        app_id: i32,
        config: &StreamConfig,
        rikey: &[u8; 16],
        rikey_id: u32,
    ) -> Result<LaunchResponse, StreamError> {
        let url = self.build_launch_or_resume_url("/resume", app_id, config, rikey, rikey_id);
        let body = self.get_text(true, &url, Duration::from_secs(20)).await?;
        parse_launch_response_xml(&body, true)
    }

    /// Invokes `GET /cancel` over mTLS HTTPS to terminate the active session on Apollo.
    pub async fn cancel_session(&self) -> Result<bool, StreamError> {
        let url = self.build_url(true, "/cancel", &[]);
        let body = self.get_text(true, &url, DEFAULT_HTTP_TIMEOUT).await?;
        let root = parse_xml_root(&body)?;
        Ok(root.get_tag("cancel").map(|v| v != "0").unwrap_or(true))
    }

    /// Reads the remote host's text clipboard over pinned mTLS HTTPS
    /// (`GET /actions/clipboard?type=text`).
    pub async fn get_clipboard_text(&self) -> Result<String, StreamError> {
        let url = self.build_url(true, "/actions/clipboard", &[("type", "text")]);
        self.get_text(true, &url, DEFAULT_HTTP_TIMEOUT).await
    }

    /// Writes `text` to the remote host's clipboard over pinned mTLS HTTPS
    /// (`POST /actions/clipboard?type=text`).
    pub async fn set_clipboard_text(&self, text: &str) -> Result<(), StreamError> {
        let url = self.build_url(true, "/actions/clipboard", &[("type", "text")]);
        let _ = self
            .post_text_https(&url, text, DEFAULT_HTTP_TIMEOUT)
            .await?;
        Ok(())
    }

    /// Builds the full URL for `/launch` or `/resume`, including Apollo virtual display,
    /// `scaleFactor` (`100..=300`), `appuuid`, fractional FPS (`mode=WxHxFPSx1000`), and
    /// `LiGetLaunchUrlQueryParameters()`.
    pub fn build_launch_or_resume_url(
        &self,
        path: &str,
        app_id: i32,
        config: &StreamConfig,
        rikey: &[u8; 16],
        rikey_id: u32,
    ) -> String {
        let app_id_s = app_id.to_string();
        let mode_fps = config
            .fractional_fps_x1000
            .filter(|&v| v > 0)
            .unwrap_or(config.fps);
        let mode = format!("{}x{}x{}", config.width, config.height, mode_fps);
        let rikey_hex = hex_encode(rikey);
        let rikey_id_s = rikey_id.to_string();
        let local_audio = if config.local_audio_play_mode { "1" } else { "0" };
        let surround_info =
            ffi::surround_audio_info_from_audio_configuration(AUDIO_CONFIGURATION_STEREO)
                .to_string();
        let hdr_mode = if config.hdr { "1" } else { "0" };
        let virtual_display = if config.virtual_display { "1" } else { "0" };
        let scale_factor_s = config
            .scale_factor
            .map(|sf| sf.clamp(100, 300).to_string());
        let app_uuid_s = config
            .app_uuid
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(sanitize_query_value)
            .filter(|s| !s.is_empty());

        let mut params: Vec<(&str, &str)> = Vec::with_capacity(16);
        if app_id != 0 || app_uuid_s.is_none() {
            params.push(("appid", &app_id_s));
        }
        if let Some(ref app_uuid) = app_uuid_s {
            params.push(("appuuid", app_uuid.as_str()));
        }
        params.extend_from_slice(&[
            ("mode", &mode),
            ("additionalStates", "1"),
            ("sops", "0"),
            ("rikey", &rikey_hex),
            ("rikeyid", &rikey_id_s),
            ("localAudioPlayMode", local_audio),
            ("surroundAudioInfo", &surround_info),
            ("remoteControllersBitmap", "0"),
            ("gcmap", "0"),
            ("gcpersist", "0"),
            ("hdrMode", hdr_mode),
        ]);

        if config.virtual_display {
            params.push(("virtualDisplay", virtual_display));
        }
        if let Some(ref sf) = scale_factor_s {
            params.push(("scaleFactor", sf.as_str()));
        }

        let mut url = self.build_url(true, path, &params);
        let core_suffix = ffi::launch_url_query_parameters();
        if !core_suffix.is_empty() {
            url.push_str(core_suffix);
        }
        url
    }

    fn build_pair_url(&self, use_https: bool, extra: &[(&str, &str)]) -> String {
        let mut params = Vec::with_capacity(extra.len() + 2);
        params.push(("devicename", self.client_device_name.as_str()));
        params.push(("updateState", "1"));
        params.extend_from_slice(extra);
        self.build_url(use_https, "/pair", &params)
    }

    fn build_url(&self, use_https: bool, path: &str, extra: &[(&str, &str)]) -> String {
        let scheme = if use_https { "https" } else { "http" };
        let port = if use_https {
            self.https_port
        } else {
            self.http_port
        };
        let host_authority = if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let req_uuid = uuid::Uuid::new_v4().simple().to_string();

        let mut url = format!(
            "{scheme}://{host_authority}:{port}{path}?uniqueid={}&uuid={req_uuid}",
            self.identity.unique_id()
        );
        for (k, v) in extra {
            url.push('&');
            url.push_str(k);
            url.push('=');
            url.push_str(v);
        }
        url
    }

    fn build_https_client_with_verifier(
        &self,
        verifier: Arc<dyn ServerCertVerifier>,
    ) -> Result<reqwest::Client, StreamError> {
        let cert_der = self.identity.cert_der()?;
        let key_pkcs8_der = self.identity.private_key_pkcs8_der()?;
        let cert_chain = vec![CertificateDer::from(cert_der)];
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pkcs8_der));

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls_config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| StreamError::Crypto(format!("rustls protocol versions error: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_client_auth_cert(cert_chain, key_der)
            .map_err(|e| {
                StreamError::Identity(format!("failed to configure rustls client mTLS cert: {e}"))
            })?;

        // Apollo/Sunshine rejects rustls TLS 1.3 session-ticket resumption because its
        // OpenSSL mTLS verify callback requires a fresh client certificate presentation
        // on each connection (preserve fix 57becb1).
        tls_config.resumption = Resumption::disabled();
        tls_config.alpn_protocols = vec![b"http/1.1".to_vec()];

        reqwest::Client::builder()
            .no_proxy() // Bypass system proxy for LAN Apollo connections (preserve fix d3ebaa5).
            .http1_only()
            .pool_max_idle_per_host(4)
            .pool_idle_timeout(Duration::from_secs(20))
            .connect_timeout(Duration::from_secs(5))
            .use_preconfigured_tls(tls_config)
            .build()
            .map_err(|e| StreamError::Http(format!("failed to build mTLS HTTPS client: {e}")))
    }

    fn build_pinned_https_client(
        &self,
        expected_spki: &str,
    ) -> Result<(reqwest::Client, Arc<Mutex<Option<PinVerifyFailure>>>), StreamError> {
        let verifier = Arc::new(SpkiPinServerCertVerifier::new(expected_spki)?);
        let failure_slot = verifier.failure_slot();
        let client = self.build_https_client_with_verifier(verifier)?;
        Ok((client, failure_slot))
    }

    /// Returns a cached SPKI-pinned mTLS `reqwest::Client` for `expected_spki`, building and
    /// caching one on first use (or after a SPKI change). Keeps `Resumption::disabled()` on the
    /// underlying rustls `ClientConfig` so new connections always present the client certificate
    /// to Apollo/Sunshine while live HTTP/1.1 keep-alive connections skip repeated TLS handshakes.
    fn get_or_build_pinned_https_client(
        &self,
        expected_spki: &str,
    ) -> Result<(reqwest::Client, Arc<Mutex<Option<PinVerifyFailure>>>), StreamError> {
        let normalized = normalize_and_validate_spki(expected_spki)?;
        if let Ok(guard) = self.cached_https_client.read() {
            if let Some((ref cached_spki, ref client, ref failure_slot)) = *guard {
                if constant_time_eq_bytes(cached_spki.as_bytes(), normalized.as_bytes()) {
                    return Ok((client.clone(), Arc::clone(failure_slot)));
                }
            }
        }
        let (client, failure_slot) = self.build_pinned_https_client(&normalized)?;
        if let Ok(mut guard) = self.cached_https_client.write() {
            *guard = Some((normalized, client.clone(), Arc::clone(&failure_slot)));
        }
        Ok((client, failure_slot))
    }

    fn invalidate_cached_https_client(&self) {
        if let Ok(mut cache) = self.cached_https_client.write() {
            *cache = None;
        }
    }

    fn require_pinned_spki(&self) -> Result<String, StreamError> {
        let raw = self
            .pinned_server_spki()
            .ok_or(StreamError::CertificatePinRequired)?;
        normalize_and_validate_spki(&raw)
    }

    async fn get_text(
        &self,
        use_https: bool,
        url: &str,
        timeout: Duration,
    ) -> Result<String, StreamError> {
        if use_https {
            let expected_spki = self.require_pinned_spki()?;
            self.get_text_https_pinned(url, &expected_spki, timeout)
                .await
        } else {
            let resp = self
                .http_client
                .get(url)
                .timeout(timeout)
                .send()
                .await
                .map_err(|e| map_reqwest_send_error("GET", url, e))?;
            read_checked_response(url, resp).await
        }
    }

    async fn get_text_https_pinned(
        &self,
        url: &str,
        expected_spki: &str,
        timeout: Duration,
    ) -> Result<String, StreamError> {
        let (https_client, failure_slot) = self.get_or_build_pinned_https_client(expected_spki)?;
        let resp = match https_client.get(url).timeout(timeout).send().await {
            Ok(resp) => {
                if let Ok(mut slot) = failure_slot.lock() {
                    *slot = None;
                }
                resp
            }
            Err(e) => {
                let err = map_pinned_send_error("GET", url, e, &failure_slot);
                if matches!(
                    err,
                    StreamError::CertificatePinMismatch { .. } | StreamError::Crypto(_)
                ) {
                    self.invalidate_cached_https_client();
                }
                return Err(err);
            }
        };
        read_checked_response(url, resp).await
    }

    async fn post_text_https(
        &self,
        url: &str,
        body: &str,
        timeout: Duration,
    ) -> Result<String, StreamError> {
        let expected_spki = self.require_pinned_spki()?;
        let (https_client, failure_slot) = self.get_or_build_pinned_https_client(&expected_spki)?;
        let resp = match https_client
            .post(url)
            .header(reqwest::header::CONTENT_TYPE, "text/plain; charset=utf-8")
            .body(body.to_string())
            .timeout(timeout)
            .send()
            .await
        {
            Ok(resp) => {
                if let Ok(mut slot) = failure_slot.lock() {
                    *slot = None;
                }
                resp
            }
            Err(e) => {
                let err = map_pinned_send_error("POST", url, e, &failure_slot);
                if matches!(
                    err,
                    StreamError::CertificatePinMismatch { .. } | StreamError::Crypto(_)
                ) {
                    self.invalidate_cached_https_client();
                }
                return Err(err);
            }
        };
        read_checked_response(url, resp).await
    }
}

async fn read_checked_response(url: &str, resp: reqwest::Response) -> Result<String, StreamError> {
    let status = resp.status();
    let body = resp
        .text()
        .await
        .map_err(|e| StreamError::Http(format!("failed to read response body: {e}")))?;

    if !status.is_success() {
        return Err(StreamError::Http(format!(
            "HTTP {} from {}: {}",
            status.as_u16(),
            url,
            body.chars().take(200).collect::<String>()
        )));
    }
    Ok(body)
}

fn map_pinned_send_error(
    method: &str,
    url: &str,
    err: reqwest::Error,
    failure_slot: &Arc<Mutex<Option<PinVerifyFailure>>>,
) -> StreamError {
    // Prefer the per-request TLS error chain so concurrent requests sharing a cached
    // pinned HTTPS client never race on the verifier's shared `failure_slot`.
    if let Some(pin_err) = extract_tls_pin_mismatch(&err) {
        if let Ok(mut slot) = failure_slot.lock() {
            *slot = None;
        }
        return pin_err;
    }
    if let Ok(mut slot) = failure_slot.lock() {
        if let Some(failure) = slot.take() {
            return match failure {
                PinVerifyFailure::PinMismatch { expected, actual } => {
                    StreamError::CertificatePinMismatch { expected, actual }
                }
                PinVerifyFailure::InvalidCertificate(msg) => {
                    StreamError::Crypto(format!("TLS server certificate invalid: {msg}"))
                }
                PinVerifyFailure::InvalidSignature(msg) => {
                    StreamError::Crypto(format!("TLS handshake signature invalid: {msg}"))
                }
            };
        }
    }
    map_reqwest_send_error(method, url, err)
}

fn extract_tls_pin_mismatch(err: &(dyn std::error::Error + 'static)) -> Option<StreamError> {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = cur {
        if let Some(mismatch) = e.downcast_ref::<SpkiPinMismatchError>() {
            return Some(StreamError::CertificatePinMismatch {
                expected: mismatch.expected.clone(),
                actual: mismatch.actual.clone(),
            });
        }
        if let Some(TlsError::InvalidCertificate(CertificateError::Other(other))) =
            e.downcast_ref::<TlsError>()
        {
            if let Some(mismatch) = other.0.as_ref().downcast_ref::<SpkiPinMismatchError>() {
                return Some(StreamError::CertificatePinMismatch {
                    expected: mismatch.expected.clone(),
                    actual: mismatch.actual.clone(),
                });
            }
        }
        if let Some(io_err) = e.downcast_ref::<std::io::Error>() {
            if let Some(inner) = io_err.get_ref() {
                if let Some(found) = extract_tls_pin_mismatch(inner) {
                    return Some(found);
                }
            }
        }
        cur = e.source();
    }
    None
}

fn map_reqwest_send_error(method: &str, url: &str, err: reqwest::Error) -> StreamError {
    if let Some(pin_err) = extract_tls_pin_mismatch(&err) {
        return pin_err;
    }
    StreamError::Http(format!("{method} {url} failed: {err:?}"))
}

/// Parses an Apollo / Sunshine / GameStream `/serverinfo` XML document.
pub fn parse_server_info_xml(xml: &str) -> Result<ServerInfo, StreamError> {
    let root = parse_xml_root(xml)?;

    let hostname = root.get_tag_ci("hostname").unwrap_or_default().to_string();
    let appversion = root
        .get_tag_ci("appversion")
        .ok_or_else(|| StreamError::XmlParse("missing <appversion> in /serverinfo".into()))?
        .to_string();
    let gfeversion = root.get_tag_ci("GfeVersion").unwrap_or_default().to_string();
    let unique_id = root.get_tag_ci("uniqueid").unwrap_or_default().to_string();
    let mac = root.get_tag_ci("mac").unwrap_or_default().to_string();
    let local_ip = root.get_tag_ci("LocalIP").unwrap_or_default().to_string();

    let https_port = root
        .get_tag_ci("HttpsPort")
        .and_then(|v| v.trim().parse::<u16>().ok())
        .unwrap_or(DEFAULT_APOLLO_HTTPS_PORT);

    let external_port = root
        .get_tag_ci("ExternalPort")
        .and_then(|v| v.trim().parse::<u16>().ok());

    let pair_status = root
        .get_tag_ci("PairStatus")
        .map(|v| v.trim() == "1")
        .unwrap_or(false);

    let current_game = root
        .get_tag_ci("currentgame")
        .and_then(|v| v.trim().parse::<u32>().ok())
        .unwrap_or(0);

    let state = root.get_tag_ci("state").unwrap_or_default().to_string();

    let server_codec_mode_support = root
        .get_tag_ci("ServerCodecModeSupport")
        .and_then(|v| parse_i32_dec_or_hex(v.trim()))
        .unwrap_or(SCM_H264);

    let max_luma_pixels_hevc = root
        .get_tag_ci("MaxLumaPixelsHEVC")
        .and_then(|v| v.trim().parse::<u32>().ok());

    let permission = root
        .get_tag_ci("Permission")
        .and_then(|v| parse_u32_dec_or_hex(v.trim()));

    let virtual_display_capable = root
        .get_tag_ci("VirtualDisplayCapable")
        .and_then(parse_xml_bool);

    let virtual_display_driver_ready = root
        .get_tag_ci("VirtualDisplayDriverReady")
        .and_then(parse_xml_bool);

    let current_game_uuid = root
        .get_tag_ci("currentgameuuid")
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());

    Ok(ServerInfo {
        hostname,
        appversion,
        gfeversion,
        unique_id,
        mac,
        local_ip,
        https_port,
        external_port,
        pair_status,
        current_game,
        state,
        server_codec_mode_support,
        max_luma_pixels_hevc,
        permission,
        virtual_display_capable,
        virtual_display_driver_ready,
        current_game_uuid,
    })
}

/// Parses an Apollo / Sunshine / GameStream `/applist` XML document.
pub fn parse_app_list_xml(xml: &str) -> Result<Vec<ApolloApp>, StreamError> {
    let body = strip_xml_prolog(xml);
    let (status_code, status_message, inner) = extract_root_element(body)?;
    if status_code != 200 {
        return Err(StreamError::RemoteError {
            code: status_code,
            message: status_message.unwrap_or_else(|| "applist failed".into()),
        });
    }

    let mut apps = Vec::new();
    let mut cursor = inner;
    while let Some(app_block_start) = find_open_tag(cursor, "App") {
        let after_open = &cursor[app_block_start..];
        let Some(close_idx) = after_open.find("</App>") else {
            return Err(StreamError::XmlParse("unclosed <App> element".into()));
        };
        let app_inner = &after_open[..close_idx];
        let fields = parse_flat_tags(app_inner);

        if let (Some(id_str), Some(title)) = (
            get_ci(&fields, "ID"),
            get_ci(&fields, "AppTitle"),
        ) {
            if let Ok(id) = id_str.trim().parse::<i32>() {
                let hdr_supported = get_ci(&fields, "IsHdrSupported")
                    .map(|v| v.trim() == "1")
                    .unwrap_or(false);
                apps.push(ApolloApp {
                    id,
                    title: title.to_string(),
                    hdr_supported,
                });
            }
        }

        cursor = &after_open[close_idx + "</App>".len()..];
    }

    Ok(apps)
}

/// Parses an Apollo / Sunshine / GameStream `/launch` or `/resume` XML response.
pub fn parse_launch_response_xml(
    xml: &str,
    resumed: bool,
) -> Result<LaunchResponse, StreamError> {
    let root = parse_xml_root(xml)?;

    if resumed {
        if let Some(resume_flag) = root.get_tag_ci("resume") {
            if resume_flag.trim() == "0" {
                return Err(StreamError::ConnectionFailed(
                    "host rejected /resume request (resume=0)".into(),
                ));
            }
        }
    } else if let Some(game_session) = root.get_tag_ci("gamesession") {
        if game_session.trim() == "0" {
            return Err(StreamError::ConnectionFailed(
                "host rejected /launch request (gamesession=0)".into(),
            ));
        }
    }

    let session_url = root
        .get_tag_ci("sessionUrl0")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            StreamError::XmlParse("missing <sessionUrl0> in /launch or /resume response".into())
        })?;

    Ok(LaunchResponse {
        session_url,
        resumed,
    })
}

fn check_paired_tag(root: &XmlRoot, stage_num: u8) -> Result<(), StreamError> {
    let paired = root.get_tag_ci("paired").ok_or_else(|| {
        StreamError::PairingFailed(format!("missing <paired> tag at pairing stage #{stage_num}"))
    })?;
    match paired.trim() {
        "1" => Ok(()),
        "0" => Err(StreamError::PairingFailed(format!(
            "host returned paired=0 at pairing stage #{stage_num}"
        ))),
        other => Err(StreamError::PairingFailed(format!(
            "unexpected paired={other} at pairing stage #{stage_num}"
        ))),
    }
}

struct XmlRoot {
    tags: HashMap<String, String>,
}

impl XmlRoot {
    fn get_tag(&self, name: &str) -> Option<&str> {
        self.tags.get(name).map(|s| s.as_str())
    }

    fn get_tag_ci(&self, name: &str) -> Option<&str> {
        get_ci(&self.tags, name)
    }
}

fn get_ci<'a>(map: &'a HashMap<String, String>, key: &str) -> Option<&'a str> {
    if let Some(v) = map.get(key) {
        return Some(v.as_str());
    }
    map.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.as_str())
}

fn parse_xml_root(xml: &str) -> Result<XmlRoot, StreamError> {
    let body = strip_xml_prolog(xml);
    let (status_code, status_message, inner) = extract_root_element(body)?;
    if status_code != 200 {
        return Err(StreamError::RemoteError {
            code: status_code,
            message: status_message.unwrap_or_else(|| format!("XML status_code={status_code}")),
        });
    }
    let tags = parse_flat_tags(inner);
    Ok(XmlRoot { tags })
}

/// Strips UTF-8 BOM and `<?xml ...?>` declaration (including legacy GFE `encoding="utf-16"` on UTF-8 bytes).
fn strip_xml_prolog(xml: &str) -> &str {
    let mut s = xml.trim_start_matches('\u{feff}').trim();
    while let Some(rest) = s.strip_prefix("<?xml") {
        if let Some(end) = rest.find("?>") {
            s = rest[end + 2..].trim_start();
        } else {
            break;
        }
    }
    s
}

fn extract_root_element(s: &str) -> Result<(i32, Option<String>, &str), StreamError> {
    let start = s
        .find("<root")
        .ok_or_else(|| StreamError::XmlParse("missing <root> element".into()))?;
    let after_root = &s[start + "<root".len()..];
    let open_end = after_root
        .find('>')
        .ok_or_else(|| StreamError::XmlParse("malformed <root> opening tag".into()))?;

    let attr_str = &after_root[..open_end];
    let self_closing = attr_str.trim_end().ends_with('/');
    let attrs = parse_xml_attrs(attr_str.trim_end_matches('/'));

    let status_code = attrs
        .get("status_code")
        .and_then(|v| v.parse::<i32>().ok())
        .ok_or_else(|| StreamError::XmlParse("missing or invalid status_code on <root>".into()))?;
    let status_message = attrs.get("status_message").cloned();

    if self_closing {
        return Ok((status_code, status_message, ""));
    }

    let content_start = start + "<root".len() + open_end + 1;
    let content_tail = &s[content_start..];
    let close_pos = content_tail
        .rfind("</root>")
        .ok_or_else(|| StreamError::XmlParse("missing </root> closing tag".into()))?;

    Ok((status_code, status_message, &content_tail[..close_pos]))
}

fn parse_xml_attrs(input: &str) -> HashMap<String, String> {
    let mut attrs = HashMap::new();
    let bytes = input.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let key_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'/'
        {
            i += 1;
        }
        let key = &input[key_start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1; // '='
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let quote = bytes[i];
        if quote != b'"' && quote != b'\'' {
            continue;
        }
        i += 1;
        let val_start = i;
        while i < bytes.len() && bytes[i] != quote {
            i += 1;
        }
        let val = unescape_xml(&input[val_start..i]);
        if !key.is_empty() {
            attrs.insert(key.to_string(), val);
        }
        if i < bytes.len() {
            i += 1;
        }
    }

    attrs
}

fn find_open_tag(s: &str, tag: &str) -> Option<usize> {
    let needle = format!("<{tag}");
    let mut offset = 0;
    while let Some(pos) = s[offset..].find(&needle) {
        let abs = offset + pos;
        let after = abs + needle.len();
        let next = s.as_bytes().get(after).copied();
        if matches!(next, Some(b'>') | Some(b' ') | Some(b'\t') | Some(b'\r') | Some(b'\n')) {
            if let Some(gt) = s[after..].find('>') {
                return Some(after + gt + 1);
            }
        }
        offset = after;
    }
    None
}

fn parse_flat_tags(inner: &str) -> HashMap<String, String> {
    let mut tags = HashMap::new();
    let bytes = inner.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let Some(rel_lt) = inner[i..].find('<') else {
            break;
        };
        i += rel_lt;

        // Skip comments <!-- ... -->
        if inner[i..].starts_with("<!--") {
            if let Some(end) = inner[i + 4..].find("-->") {
                i += 4 + end + 3;
                continue;
            } else {
                break;
            }
        }

        // Skip stray closing tags or processing instructions
        if inner[i..].starts_with("</") || inner[i..].starts_with("<?") {
            if let Some(gt) = inner[i..].find('>') {
                i += gt + 1;
                continue;
            } else {
                break;
            }
        }

        let Some(rel_gt) = inner[i..].find('>') else {
            break;
        };
        let open_tag = &inner[i + 1..i + rel_gt];
        let self_closing = open_tag.trim_end().ends_with('/');
        let tag_name = open_tag
            .trim_end_matches('/')
            .split_whitespace()
            .next()
            .unwrap_or("");
        i += rel_gt + 1;

        if tag_name.is_empty() {
            continue;
        }
        if self_closing {
            tags.entry(tag_name.to_string()).or_default();
            continue;
        }

        let close_tag = format!("</{tag_name}>");
        let Some(rel_close) = inner[i..].find(&close_tag) else {
            break;
        };
        let raw_val = &inner[i..i + rel_close];
        let val = if let Some(cdata) = raw_val
            .trim()
            .strip_prefix("<![CDATA[")
            .and_then(|s| s.strip_suffix("]]>"))
        {
            cdata.to_string()
        } else {
            unescape_xml(raw_val)
        };
        tags.entry(tag_name.to_string()).or_insert(val);
        i += rel_close + close_tag.len();
    }

    tags
}

fn unescape_xml(input: &str) -> String {
    if !input.contains('&') {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after_amp = &rest[amp + 1..];
        if let Some(semi) = after_amp.find(';') {
            let entity = &after_amp[..semi];
            match entity {
                "amp" => out.push('&'),
                "lt" => out.push('<'),
                "gt" => out.push('>'),
                "quot" => out.push('"'),
                "apos" => out.push('\''),
                num if num.starts_with("#x") || num.starts_with("#X") => {
                    if let Ok(cp) = u32::from_str_radix(&num[2..], 16) {
                        if let Some(ch) = char::from_u32(cp) {
                            out.push(ch);
                        }
                    }
                }
                num if num.starts_with('#') => {
                    if let Ok(cp) = num[1..].parse::<u32>() {
                        if let Some(ch) = char::from_u32(cp) {
                            out.push(ch);
                        }
                    }
                }
                _ => {
                    out.push('&');
                    out.push_str(entity);
                    out.push(';');
                }
            }
            rest = &after_amp[semi + 1..];
        } else {
            out.push_str(&rest[amp..]);
            break;
        }
    }
    out.push_str(rest);
    out
}

fn parse_i32_dec_or_hex(s: &str) -> Option<i32> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok().map(|v| v as i32)
    } else {
        s.parse::<i64>().ok().map(|v| v as i32)
    }
}

fn parse_u32_dec_or_hex(s: &str) -> Option<u32> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u32>().ok()
    }
}

fn parse_xml_bool(raw: &str) -> Option<bool> {
    let trimmed = raw.trim();
    if trimmed == "1" || trimmed.eq_ignore_ascii_case("true") {
        Some(true)
    } else if trimmed == "0" || trimmed.eq_ignore_ascii_case("false") {
        Some(false)
    } else {
        None
    }
}

fn normalize_host(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some(bracket_end) = rest.find(']') {
            return rest[..bracket_end].to_string();
        }
    }
    // Strip optional `:port` for IPv4 or hostname (single colon).
    if trimmed.matches(':').count() == 1 {
        if let Some((host, _port)) = trimmed.rsplit_once(':') {
            return host.to_string();
        }
    }
    trimmed.to_string()
}

fn sanitize_device_name(name: &str) -> String {
    name.chars()
        .filter(|&c| {
            c.is_ascii_graphic() && !matches!(c, '&' | '=' | '?' | '#' | '/' | '\\' | '%')
        })
        .take(32)
        .collect()
}

fn sanitize_query_value(val: &str) -> String {
    val.chars()
        .filter(|&c| {
            c.is_ascii_graphic() && !matches!(c, '&' | '=' | '?' | '#' | '/' | '\\' | '%')
        })
        .take(128)
        .collect()
}

/// Lowercase hexadecimal encoding helper.
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Uppercase hexadecimal encoding helper (used by Apollo `otpauth` SHA-256 verification).
pub fn hex_encode_upper(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Case-insensitive hexadecimal decoding helper.
pub fn hex_decode(hex: &str) -> Result<Vec<u8>, StreamError> {
    let s = hex.trim();
    if s.len() % 2 != 0 {
        return Err(StreamError::InvalidArgument(format!(
            "hex string must have even length, got {}",
            s.len()
        )));
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, StreamError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(StreamError::InvalidArgument(format!(
            "invalid hex character: 0x{b:02x}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use openssl::ssl::{SslAcceptor, SslMethod, SslVerifyMode};

    fn spawn_http_serverinfo_counter(https_port: u16) -> (u16, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock HTTP");
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);

        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let hits_conn = Arc::clone(&hits_bg);
                std::thread::spawn(move || {
                    let mut reader = BufReader::new(&mut stream);
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        return;
                    }
                    // Drain headers until blank line.
                    loop {
                        line.clear();
                        if reader.read_line(&mut line).unwrap_or(0) == 0 || line.trim().is_empty() {
                            break;
                        }
                    }
                    hits_conn.fetch_add(1, Ordering::SeqCst);
                    let body = format!(
                        r#"<?xml version="1.0" encoding="utf-8"?><root status_code="200"><hostname>HTTP-FALLBACK</hostname><appversion>7.1.431.-1</appversion><HttpsPort>{https_port}</HttpsPort><PairStatus>0</PairStatus></root>"#
                    );
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                });
            }
        });

        (port, hits)
    }

    fn spawn_https_serverinfo_with_identity(server_id: &ClientIdentity) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock HTTPS");
        let port = listener.local_addr().unwrap().port();
        let cert = server_id.cert_x509().expect("server cert");
        let key = server_id.private_key().expect("server key");

        let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        builder.set_private_key(&key).unwrap();
        builder.set_certificate(&cert).unwrap();
        builder.set_verify_callback(SslVerifyMode::PEER, |_, _| true);
        let acceptor = Arc::new(builder.build());

        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let acc = Arc::clone(&acceptor);
                std::thread::spawn(move || {
                    if let Ok(mut tls) = acc.accept(stream) {
                        let mut reader = BufReader::new(&mut tls);
                        let mut line = String::new();
                        if reader.read_line(&mut line).unwrap_or(0) == 0 {
                            return;
                        }
                        loop {
                            line.clear();
                            if reader.read_line(&mut line).unwrap_or(0) == 0
                                || line.trim().is_empty()
                            {
                                break;
                            }
                        }
                        let body = format!(
                            r#"<?xml version="1.0" encoding="utf-8"?><root status_code="200"><hostname>HTTPS-PINNED</hostname><appversion>7.1.431.-1</appversion><HttpsPort>{port}</HttpsPort><PairStatus>1</PairStatus></root>"#
                        );
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = tls.write_all(resp.as_bytes());
                        let _ = tls.flush();
                    }
                });
            }
        });

        port
    }

    #[test]
    fn apollo_client_caches_pinned_https_client_and_invalidates_on_pin_change() {
        let identity = ClientIdentity::generate_ephemeral().expect("ephemeral identity");
        let spki_a =
            "spki-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let spki_b =
            "spki-fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

        let client = ApolloClient::with_default_ports("127.0.0.1", identity)
            .expect("create ApolloClient")
            .with_pinned_server_spki(spki_a);

        // First call builds and populates the cached pinned HTTPS client.
        assert!(client.cached_https_client.read().unwrap().is_none());
        let _ = client
            .get_or_build_pinned_https_client(spki_a)
            .expect("build cached HTTPS client");
        assert_eq!(
            client
                .cached_https_client
                .read()
                .unwrap()
                .as_ref()
                .map(|(s, _, _)| s.as_str()),
            Some(spki_a)
        );

        // Updating pinned SPKI invalidates the stale cached client until rebuilt.
        client
            .set_pinned_server_spki(spki_b)
            .expect("update pinned SPKI");
        assert!(client.cached_https_client.read().unwrap().is_none());
        let _ = client
            .get_or_build_pinned_https_client(spki_b)
            .expect("rebuild cached HTTPS client");
        assert_eq!(
            client
                .cached_https_client
                .read()
                .unwrap()
                .as_ref()
                .map(|(s, _, _)| s.as_str()),
            Some(spki_b)
        );
    }

    #[tokio::test]
    async fn server_info_aborts_on_certificate_pin_mismatch_without_http_downgrade() {
        let server_id = ClientIdentity::generate_ephemeral().expect("server_id");
        let other_id = ClientIdentity::generate_ephemeral().expect("other_id");
        let client_id = ClientIdentity::generate_ephemeral().expect("client_id");

        let actual_spki = server_id.spki_sha256().expect("actual_spki");
        let wrong_spki = other_id.spki_sha256().expect("wrong_spki");
        assert_ne!(actual_spki, wrong_spki);

        let https_port = spawn_https_serverinfo_with_identity(&server_id);
        let (http_port, http_hits) = spawn_http_serverinfo_counter(https_port);

        // 1. Pinned client with mismatched SPKI MUST hard-abort and NEVER touch plain HTTP.
        let pinned_wrong = ApolloClient::new("127.0.0.1", http_port, https_port, client_id.clone())
            .expect("client")
            .with_pinned_server_spki(&wrong_spki);

        let err = pinned_wrong
            .server_info()
            .await
            .expect_err("SPKI pin mismatch must abort server_info()");
        assert!(
            matches!(
                err,
                StreamError::CertificatePinMismatch {
                    ref expected,
                    ref actual
                } if expected == &wrong_spki && actual == &actual_spki
            ),
            "expected CertificatePinMismatch(expected={wrong_spki}, actual={actual_spki}), got {err:?}"
        );
        assert_eq!(
            http_hits.load(Ordering::SeqCst),
            0,
            "plain HTTP /serverinfo MUST NOT be contacted after CertificatePinMismatch"
        );

        // 2. Pinned client with matching SPKI succeeds over HTTPS without hitting HTTP.
        let pinned_ok = ApolloClient::new("127.0.0.1", http_port, https_port, client_id.clone())
            .expect("client")
            .with_pinned_server_spki(&actual_spki);
        let ok_info = pinned_ok
            .server_info()
            .await
            .expect("matching SPKI pin should succeed over HTTPS");
        assert_eq!(ok_info.hostname, "HTTPS-PINNED");
        assert!(ok_info.pair_status);
        assert_eq!(http_hits.load(Ordering::SeqCst), 0);

        // 3. When HTTPS port is closed/refused (no pin mismatch), fallback to HTTP still works.
        let closed_listener = TcpListener::bind("127.0.0.1:0").expect("bind temp port");
        let closed_https_port = closed_listener.local_addr().unwrap().port();
        drop(closed_listener);

        let pinned_closed =
            ApolloClient::new("127.0.0.1", http_port, closed_https_port, client_id.clone())
                .expect("client")
                .with_pinned_server_spki(&actual_spki);
        let fallback_info = pinned_closed
            .server_info()
            .await
            .expect("connection refused on HTTPS should still fall back to HTTP");
        assert_eq!(fallback_info.hostname, "HTTP-FALLBACK");
        assert_eq!(http_hits.load(Ordering::SeqCst), 1);

        // 4. Unpinned client (pre-pairing discovery) still falls back to HTTP.
        let unpinned = ApolloClient::new("127.0.0.1", http_port, https_port, client_id.clone())
            .expect("unpinned client");
        let discovery_info = unpinned
            .server_info()
            .await
            .expect("unpinned client should fall back to HTTP");
        assert_eq!(discovery_info.hostname, "HTTP-FALLBACK");
        assert_eq!(http_hits.load(Ordering::SeqCst), 2);

        // 5. Malformed/truncated SPKI pin MUST fail closed without downgrading to plain HTTP.
        let truncated_pin =
            ApolloClient::new("127.0.0.1", http_port, https_port, client_id)
                .expect("client")
                .with_pinned_server_spki(&actual_spki[..17]);
        let invalid_err = truncated_pin
            .server_info()
            .await
            .expect_err("truncated SPKI pin must abort server_info()");
        assert!(matches!(invalid_err, StreamError::InvalidArgument(_)));
        assert_eq!(
            http_hits.load(Ordering::SeqCst),
            2,
            "plain HTTP /serverinfo MUST NOT be contacted when configured SPKI pin is truncated/malformed"
        );
    }
}
