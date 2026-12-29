use std::fmt::{self, Write as _};
use std::io::BufReader;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use linkpulse_proto::BUS_ALPN_H2;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CertificateError, CommonState, DigitallySignedStruct, DistinguishedName, Error as TlsError,
    OtherError, ProtocolVersion, SignatureScheme,
};

use crate::foundation::{DeviceIdentityRef, FoundationError};
use crate::trust_store::compute_spki_sha256_id_from_der_cert;

/// Error recorded and surfaced by [`SpkiServerCertVerifier`] when the remote peer's
/// certificate SPKI SHA-256 does not match the pinned fingerprint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpkiPinMismatchError {
    pub expected: String,
    pub actual: String,
}

impl fmt::Display for SpkiPinMismatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "对端证书 SPKI 指纹不匹配: expected={}, actual={}",
            self.expected, self.actual
        )
    }
}

impl std::error::Error for SpkiPinMismatchError {}

/// Returns the explicit `ring`-backed `rustls 0.23` crypto provider (does not depend on
/// process-global default provider installation).
#[allow(deprecated)]
pub fn ring_crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Constant-time byte-slice equality comparison preventing timing side-channel leaks
/// during SPKI SHA-256 fingerprint verification.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(diff) == 0
}

/// Parses a full SPKI SHA-256 fingerprint (`"spki-<64 hex>"` or bare `"<64 hex>"`)
/// into its raw 32-byte SHA-256 digest. Rejects truncated prefixes and malformed hex.
pub fn parse_spki_sha256_digest(spki: &str) -> Result<[u8; 32], FoundationError> {
    let trimmed = spki.trim();
    let hex_part = if trimmed.len() >= 5 && trimmed[..5].eq_ignore_ascii_case("spki-") {
        &trimmed[5..]
    } else {
        trimmed
    };
    if hex_part.len() != 64 {
        return Err(FoundationError::InvalidInput(format!(
            "SPKI SHA-256 指纹长度无效（需要完整 64 位十六进制，实际 {} 位）",
            hex_part.len()
        )));
    }
    let mut out = [0u8; 32];
    let bytes = hex_part.as_bytes();
    for (idx, pair) in bytes.chunks_exact(2).enumerate() {
        let hi = decode_hex_nibble(pair[0])?;
        let lo = decode_hex_nibble(pair[1])?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

/// Normalizes a full SPKI SHA-256 fingerprint to canonical `"spki-<64 lowercase hex>"`.
pub fn normalize_spki_sha256(spki: &str) -> Result<String, FoundationError> {
    let digest = parse_spki_sha256_digest(spki)?;
    let mut out = String::with_capacity(5 + 64);
    out.push_str("spki-");
    for byte in digest {
        let _ = write!(&mut out, "{byte:02x}");
    }
    Ok(out)
}

/// Constant-time comparison of two SPKI SHA-256 fingerprints (`"spki-<64 hex>"` or bare 64 hex).
pub fn verify_spki_sha256_constant_time(actual: &str, expected: &str) -> bool {
    let Ok(actual_digest) = parse_spki_sha256_digest(actual) else {
        return false;
    };
    let Ok(expected_digest) = parse_spki_sha256_digest(expected) else {
        return false;
    };
    constant_time_eq(&actual_digest, &expected_digest)
}

/// Converts a dial host string (IPv4, IPv6, or DNS hostname) into a `rustls` [`ServerName`].
pub fn tls_server_name(host: &str) -> ServerName<'static> {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return ServerName::from(ip);
    }
    ServerName::try_from(trimmed.to_string())
        .unwrap_or_else(|_| ServerName::try_from("linkpulse.local").expect("static server name"))
}

/// Generates a fresh self-signed X.509 certificate + private key via `rcgen` together with
/// its canonical `"spki-<64hex>"` fingerprint (ideal for tests and local ephemeral identities).
pub fn generate_self_signed_identity(
    device_id: impl Into<String>,
    subject_alt_names: &[&str],
) -> Result<DeviceIdentityRef, FoundationError> {
    let sans: Vec<String> = if subject_alt_names.is_empty() {
        vec![
            "localhost".to_string(),
            "127.0.0.1".to_string(),
            "::1".to_string(),
        ]
    } else {
        subject_alt_names.iter().map(|s| (*s).to_string()).collect()
    };

    let certified = rcgen::generate_simple_self_signed(sans)
        .map_err(|err| FoundationError::Internal(format!("生成自签测试证书失败: {err}")))?;
    let spki_sha256 = compute_spki_sha256_id_from_der_cert(certified.cert.der().as_ref())
        .map_err(|err| FoundationError::Internal(format!("计算自签证书 SPKI 失败: {err}")))?;

    Ok(DeviceIdentityRef {
        device_id: device_id.into(),
        spki_sha256,
        cert_pem: Some(certified.cert.pem()),
        key_pem: Some(certified.key_pair.serialize_pem()),
    })
}

/// Parses PEM certificate chain and private key from [`DeviceIdentityRef`], verifying that
/// the leaf certificate's SPKI SHA-256 matches `identity.spki_sha256` when provided.
pub fn parse_identity_cert_and_key(
    identity: &DeviceIdentityRef,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>, String), FoundationError> {
    let cert_pem = identity.cert_pem.as_deref().ok_or_else(|| {
        FoundationError::InvalidInput("TLS 身份缺少 X.509 证书 PEM".to_string())
    })?;
    let key_pem = identity
        .key_pem
        .as_deref()
        .ok_or_else(|| FoundationError::InvalidInput("TLS 身份缺少私钥 PEM".to_string()))?;

    let mut cert_reader = BufReader::new(cert_pem.as_bytes());
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| FoundationError::InvalidInput(format!("解析证书 PEM 失败: {err}")))?;
    if certs.is_empty() {
        return Err(FoundationError::InvalidInput(
            "证书 PEM 中未包含任何 X.509 证书".to_string(),
        ));
    }

    let mut key_reader = BufReader::new(key_pem.as_bytes());
    let key = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|err| FoundationError::InvalidInput(format!("解析私钥 PEM 失败: {err}")))?
        .ok_or_else(|| {
            FoundationError::InvalidInput("私钥 PEM 中未包含有效私钥".to_string())
        })?;

    let computed_spki = compute_spki_sha256_id_from_der_cert(certs[0].as_ref())
        .map_err(|err| FoundationError::InvalidInput(format!("提取证书 SPKI 失败: {err}")))?;

    if !identity.spki_sha256.trim().is_empty()
        && !verify_spki_sha256_constant_time(&computed_spki, &identity.spki_sha256)
    {
        return Err(FoundationError::InvalidInput(
            "身份证书的实际 SPKI 与声明的 spki_sha256 不一致".to_string(),
        ));
    }

    Ok((certs, key, computed_spki))
}

/// Extracts the leaf peer certificate's canonical SPKI SHA-256 fingerprint from a completed TLS session.
pub fn extract_peer_spki_sha256(conn: &CommonState) -> Result<Option<String>, FoundationError> {
    let Some(certs) = conn.peer_certificates() else {
        return Ok(None);
    };
    let Some(leaf) = certs.first() else {
        return Ok(None);
    };
    let spki = compute_spki_sha256_id_from_der_cert(leaf.as_ref())
        .map_err(|err| FoundationError::Protocol(format!("解析对端证书 SPKI 失败: {err}")))?;
    Ok(Some(spki))
}

/// Strictly verifies that the negotiated TLS connection uses **TLS 1.3** and (when required)
/// the expected ALPN protocol.
pub fn verify_tls13_negotiated(
    conn: &CommonState,
    expected_alpn: Option<&[u8]>,
) -> Result<(), FoundationError> {
    if conn.protocol_version() != Some(ProtocolVersion::TLSv1_3) {
        return Err(FoundationError::Transport(format!(
            "必须使用 TLS 1.3，实际协商版本: {:?}",
            conn.protocol_version()
        )));
    }
    if let Some(expected) = expected_alpn {
        if conn.alpn_protocol() != Some(expected) {
            return Err(FoundationError::Transport(format!(
                "ALPN 协商不匹配: expected={:?}, actual={:?}",
                String::from_utf8_lossy(expected),
                conn.alpn_protocol().map(|b| String::from_utf8_lossy(b).into_owned())
            )));
        }
    }
    Ok(())
}

/// Strictly verifies that the negotiated TLS connection uses **TLS 1.3** and ALPN **`h2`**.
pub fn verify_tls13_h2_negotiated(conn: &CommonState) -> Result<(), FoundationError> {
    verify_tls13_negotiated(conn, Some(BUS_ALPN_H2))
}

/// Constant-time SPKI SHA-256 server certificate verifier enforcing TLS 1.3 signatures.
///
/// Used in BOTH mutual-TLS (`mTLS`) bus sessions and first-time fingerprint-prior pairing
/// (e.g. QR `fp=` verification before transmitting any 6-digit trust code).
#[derive(Debug)]
pub struct SpkiServerCertVerifier {
    expected_digest: [u8; 32],
    expected_spki: String,
    provider: Arc<CryptoProvider>,
    last_mismatch: Mutex<Option<SpkiPinMismatchError>>,
    verified_spki: Mutex<Option<String>>,
}

impl SpkiServerCertVerifier {
    /// Creates a pinned verifier accepting ONLY certificates whose SPKI SHA-256 equals
    /// `expected_spki_sha256` in constant time.
    pub fn pinned(expected_spki_sha256: &str) -> Result<Self, FoundationError> {
        let expected_digest = parse_spki_sha256_digest(expected_spki_sha256)?;
        let expected_spki = normalize_spki_sha256(expected_spki_sha256)?;
        Ok(Self {
            expected_digest,
            expected_spki,
            provider: ring_crypto_provider(),
            last_mismatch: Mutex::new(None),
            verified_spki: Mutex::new(None),
        })
    }

    /// Returns and clears any SPKI mismatch recorded during the TLS handshake.
    pub fn take_mismatch(&self) -> Option<SpkiPinMismatchError> {
        self.last_mismatch
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
    }

    /// Returns the verified canonical SPKI SHA-256 string once certificate verification succeeds.
    pub fn verified_spki(&self) -> Option<String> {
        let verified_spki = self.verified_spki.lock().unwrap_or_else(|e| e.into_inner()).clone();
        verified_spki
    }
}

/// TLS 1.3 server certificate verifier that validates certificate syntax and TLS 1.3
/// `CertificateVerify` private-key possession without a pre-existing SPKI pin, extracting the
/// peer's canonical `"spki-<64hex>"` fingerprint for **Track A interactive SAS pairing** (where
/// human visual comparison of the 6-digit SAS cryptographically binds the extracted SPKI) or
/// non-security capability banner probes.
///
/// MUST NEVER be used for trust-code redemption (`/lp/v1/pair/redeem`), authenticated `:48191`
/// business bus sessions, or writing unverified SPKIs to `TrustStore`.
#[derive(Debug)]
pub struct Tls13ExtractSpkiServerCertVerifier {
    provider: Arc<CryptoProvider>,
    verified_spki: Mutex<Option<String>>,
}

impl Tls13ExtractSpkiServerCertVerifier {
    pub fn new() -> Self {
        Self {
            provider: ring_crypto_provider(),
            verified_spki: Mutex::new(None),
        }
    }

    pub fn verified_spki(&self) -> Option<String> {
        self.verified_spki
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

impl Default for Tls13ExtractSpkiServerCertVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl ServerCertVerifier for Tls13ExtractSpkiServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let actual_spki = compute_spki_sha256_id_from_der_cert(end_entity.as_ref())
            .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
        let _ = parse_spki_sha256_digest(&actual_spki)
            .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;

        if let Ok(mut guard) = self.verified_spki.lock() {
            *guard = Some(actual_spki);
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::General(
            "TLS 1.2 is disabled; LinkPulse requires TLS 1.3".to_string(),
        ))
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
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

impl ServerCertVerifier for SpkiServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let actual_spki = compute_spki_sha256_id_from_der_cert(end_entity.as_ref())
            .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
        let actual_digest = parse_spki_sha256_digest(&actual_spki)
            .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;

        if !constant_time_eq(&actual_digest, &self.expected_digest) {
            let mismatch = SpkiPinMismatchError {
                expected: self.expected_spki.clone(),
                actual: actual_spki,
            };
            if let Ok(mut guard) = self.last_mismatch.lock() {
                *guard = Some(mismatch.clone());
            }
            return Err(TlsError::InvalidCertificate(CertificateError::Other(
                OtherError(Arc::new(mismatch)),
            )));
        }

        if let Ok(mut guard) = self.verified_spki.lock() {
            *guard = Some(actual_spki);
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::General(
            "TLS 1.2 is disabled; LinkPulse requires TLS 1.3".to_string(),
        ))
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
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Constant-time SPKI SHA-256 client certificate verifier for host-side mTLS on `:48191`.
#[derive(Debug)]
pub struct SpkiClientCertVerifier {
    mandatory: bool,
    allowed_digests: Option<Vec<[u8; 32]>>,
    provider: Arc<CryptoProvider>,
}

impl SpkiClientCertVerifier {
    /// Accepts any syntactically valid X.509 client certificate whose TLS 1.3 signature
    /// proves private-key possession (the verified SPKI is then authorized by `SessionAuthority`).
    pub fn any_valid(mandatory: bool) -> Self {
        Self {
            mandatory,
            allowed_digests: None,
            provider: ring_crypto_provider(),
        }
    }

    /// Accepts ONLY client certificates whose SPKI SHA-256 appears in `allowed_spkis`,
    /// scanned in constant time across the full allowlist.
    pub fn allowlist(mandatory: bool, allowed_spkis: &[String]) -> Result<Self, FoundationError> {
        let mut digests = Vec::with_capacity(allowed_spkis.len());
        for spki in allowed_spkis {
            digests.push(parse_spki_sha256_digest(spki)?);
        }
        Ok(Self {
            mandatory,
            allowed_digests: Some(digests),
            provider: ring_crypto_provider(),
        })
    }
}

impl ClientCertVerifier for SpkiClientCertVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        self.mandatory
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        let actual_spki = compute_spki_sha256_id_from_der_cert(end_entity.as_ref())
            .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
        let actual_digest = parse_spki_sha256_digest(&actual_spki)
            .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;

        if let Some(ref allowed) = self.allowed_digests {
            let mut matched = 0u8;
            for candidate in allowed {
                if constant_time_eq(&actual_digest, candidate) {
                    matched |= 1;
                }
            }
            if std::hint::black_box(matched) == 0 {
                return Err(TlsError::InvalidCertificate(
                    CertificateError::ApplicationVerificationFailure,
                ));
            }
        }

        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::General(
            "TLS 1.2 is disabled; LinkPulse requires TLS 1.3".to_string(),
        ))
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
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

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
        let _ = parse_identity_cert_and_key(&self.identity)?;
        Ok(())
    }

    /// Builds a strict **TLS 1.3 only + ALPN `h2`** `rustls::ServerConfig`.
    pub fn build_server_config(&self) -> Result<Arc<rustls::ServerConfig>, FoundationError> {
        self.build_server_config_with_options(None, vec![BUS_ALPN_H2.to_vec()])
    }

    /// Builds a strict **TLS 1.3 only** `rustls::ServerConfig` with optional client SPKI
    /// allowlist and explicit ALPN protocols (defaults to `["h2"]`).
    pub fn build_server_config_with_options(
        &self,
        allowed_client_spkis: Option<&[String]>,
        alpn_protocols: Vec<Vec<u8>>,
    ) -> Result<Arc<rustls::ServerConfig>, FoundationError> {
        let (certs, key, _spki) = parse_identity_cert_and_key(&self.identity)?;
        let provider = ring_crypto_provider();
        let builder = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|err| FoundationError::Internal(format!("配置 TLS 1.3 服务端失败: {err}")))?;

        let mut cfg = if self.require_client_auth {
            let verifier: Arc<dyn ClientCertVerifier> = match allowed_client_spkis {
                Some(allowlist) => Arc::new(SpkiClientCertVerifier::allowlist(true, allowlist)?),
                None => Arc::new(SpkiClientCertVerifier::any_valid(true)),
            };
            builder
                .with_client_cert_verifier(verifier)
                .with_single_cert(certs, key)
                .map_err(|err| {
                    FoundationError::InvalidInput(format!("加载服务端证书/私钥失败: {err}"))
                })?
        } else {
            builder
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .map_err(|err| {
                    FoundationError::InvalidInput(format!("加载服务端证书/私钥失败: {err}"))
                })?
        };

        cfg.alpn_protocols = if alpn_protocols.is_empty() {
            vec![BUS_ALPN_H2.to_vec()]
        } else {
            alpn_protocols
        };

        Ok(Arc::new(cfg))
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

    /// Builds a strict **TLS 1.3 only + ALPN `h2` + SPKI-pinned** `rustls::ClientConfig`.
    ///
    /// Fails closed when `expected_server_spki_sha256` is absent or malformed.
    pub fn build_client_config(&self) -> Result<Arc<rustls::ClientConfig>, FoundationError> {
        self.build_client_config_with_alpn(vec![BUS_ALPN_H2.to_vec()])
    }

    /// Builds a strict **TLS 1.3 only + SPKI-pinned** `rustls::ClientConfig` with explicit ALPN list.
    pub fn build_client_config_with_alpn(
        &self,
        alpn_protocols: Vec<Vec<u8>>,
    ) -> Result<Arc<rustls::ClientConfig>, FoundationError> {
        let (cfg, _) = self.build_client_config_with_verifier(alpn_protocols)?;
        Ok(cfg)
    }

    /// Builds a strict **TLS 1.3 only + SPKI-pinned** `rustls::ClientConfig` and returns its
    /// [`SpkiServerCertVerifier`] handle so callers can deterministically detect SPKI mismatch.
    pub fn build_client_config_with_verifier(
        &self,
        alpn_protocols: Vec<Vec<u8>>,
    ) -> Result<(Arc<rustls::ClientConfig>, Arc<SpkiServerCertVerifier>), FoundationError> {
        self.validate()?;
        let expected_spki = self
            .expected_server_spki_sha256
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                FoundationError::InvalidInput(
                    "连接 :48191 总线必须提供服务端预期 SPKI 指纹（拒绝无指纹固定连接）"
                        .to_string(),
                )
            })?;

        let verifier = Arc::new(SpkiServerCertVerifier::pinned(expected_spki)?);
        let provider = ring_crypto_provider();
        let builder = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|err| FoundationError::Internal(format!("配置 TLS 1.3 客户端失败: {err}")))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::clone(&verifier) as Arc<dyn ServerCertVerifier>);

        let mut cfg = match (&self.identity.cert_pem, &self.identity.key_pem) {
            (Some(_), Some(_)) => {
                let (certs, key, _) = parse_identity_cert_and_key(&self.identity)?;
                builder.with_client_auth_cert(certs, key).map_err(|err| {
                    FoundationError::InvalidInput(format!("加载客户端 mTLS 证书/私钥失败: {err}"))
                })?
            }
            (None, None) => builder.with_no_client_auth(),
            _ => {
                return Err(FoundationError::InvalidInput(
                    "客户端 mTLS 身份的 cert_pem 与 key_pem 必须同时提供或同时留空".to_string(),
                ));
            }
        };

        cfg.alpn_protocols = if alpn_protocols.is_empty() {
            vec![BUS_ALPN_H2.to_vec()]
        } else {
            alpn_protocols
        };

        Ok((Arc::new(cfg), verifier))
    }

    /// Builds a first-time **fingerprint-prior** TLS 1.3 client config (no client mTLS cert
    /// required yet, strict constant-time server SPKI SHA-256 verification before any app data).
    pub fn build_first_pair_client_config(
        expected_server_spki_sha256: &str,
        alpn_protocols: Vec<Vec<u8>>,
    ) -> Result<(Arc<rustls::ClientConfig>, Arc<SpkiServerCertVerifier>), FoundationError> {
        let verifier = Arc::new(SpkiServerCertVerifier::pinned(expected_server_spki_sha256)?);
        let provider = ring_crypto_provider();
        let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|err| {
                FoundationError::Internal(format!("配置首次配对 TLS 1.3 客户端失败: {err}"))
            })?
            .dangerous()
            .with_custom_certificate_verifier(Arc::clone(&verifier) as Arc<dyn ServerCertVerifier>)
            .with_no_client_auth();

        cfg.alpn_protocols = if alpn_protocols.is_empty() {
            vec![BUS_ALPN_H2.to_vec()]
        } else {
            alpn_protocols
        };

        Ok((Arc::new(cfg), verifier))
    }

    /// Builds a strict **TLS 1.3 only + ALPN `h2`** client config for first-time Track A
    /// interactive SAS pairing or non-security capability banner probes where the peer's SPKI
    /// is extracted from the verified TLS 1.3 handshake (`CertificateVerify`).
    ///
    /// MUST NEVER be used for trust-code redemption (`/lp/v1/pair/redeem`) or `:48191` bus streams.
    pub fn build_tls13_sas_bootstrap_client_config(
        alpn_protocols: Vec<Vec<u8>>,
    ) -> Result<(Arc<rustls::ClientConfig>, Arc<Tls13ExtractSpkiServerCertVerifier>), FoundationError>
    {
        let verifier = Arc::new(Tls13ExtractSpkiServerCertVerifier::new());
        let provider = ring_crypto_provider();
        let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|err| {
                FoundationError::Internal(format!("配置 TLS 1.3 SAS 配对客户端失败: {err}"))
            })?
            .dangerous()
            .with_custom_certificate_verifier(Arc::clone(&verifier) as Arc<dyn ServerCertVerifier>)
            .with_no_client_auth();

        cfg.alpn_protocols = if alpn_protocols.is_empty() {
            vec![BUS_ALPN_H2.to_vec()]
        } else {
            alpn_protocols
        };

        Ok((Arc::new(cfg), verifier))
    }
}

fn decode_hex_nibble(b: u8) -> Result<u8, FoundationError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        other => Err(FoundationError::InvalidInput(format!(
            "SPKI 指纹包含非法十六进制字符: 0x{other:02x}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_signed_identity_and_constant_time_spki_verification() {
        let id_a =
            generate_self_signed_identity("dev-a", &["localhost", "127.0.0.1"]).expect("gen a");
        let id_b =
            generate_self_signed_identity("dev-b", &["localhost", "127.0.0.1"]).expect("gen b");

        assert!(id_a.spki_sha256.starts_with("spki-"));
        assert_eq!(id_a.spki_sha256.len(), 69);
        assert_ne!(id_a.spki_sha256, id_b.spki_sha256);

        let upper = id_a.spki_sha256.to_ascii_uppercase();
        assert!(verify_spki_sha256_constant_time(&id_a.spki_sha256, &upper));
        assert!(verify_spki_sha256_constant_time(
            &id_a.spki_sha256,
            &id_a.spki_sha256[5..]
        ));
        assert!(!verify_spki_sha256_constant_time(
            &id_a.spki_sha256,
            &id_b.spki_sha256
        ));
        // Reject truncated prefix in strict pinning mode.
        assert!(parse_spki_sha256_digest(&id_a.spki_sha256[..20]).is_err());

        let srv = BusTlsServerConfig {
            identity: id_a.clone(),
            require_client_auth: true,
        };
        srv.validate().expect("server cfg valid");
        let built_srv = srv.build_server_config().expect("build server config");
        assert_eq!(built_srv.alpn_protocols, vec![BUS_ALPN_H2.to_vec()]);

        let cli = BusTlsClientConfig {
            identity: id_b,
            expected_server_spki_sha256: Some(id_a.spki_sha256),
        };
        let built_cli = cli.build_client_config().expect("build client config");
        assert_eq!(built_cli.alpn_protocols, vec![BUS_ALPN_H2.to_vec()]);
    }
}
