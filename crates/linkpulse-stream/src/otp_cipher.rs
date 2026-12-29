//! Shared zero-Tauri RSA-OAEP-SHA256 + AES-256-GCM hybrid OTP envelope cipher.
//!
//! Used by both `apps/desktop` (via a thin `OtpEnvelopeCipher` trait adapter) and
//! `crates/linkpulse-ffi` (mobile LAN pairing redemption) so neither crate duplicates
//! envelope cryptography and `linkpulse-core` remains free of OpenSSL dependencies.
//!
//! Security invariants:
//! - `seal_bytes`: verifies `recipient_cert_pem` matches `recipient_spki_sha256` before
//!   encrypting with RSA-OAEP-SHA256 + AES-256-GCM bound to AAD
//!   `canonical_recipient_spki || "|" || context_secret`.
//! - `open_envelope_bytes`: strictly rejects non-`rsa-oaep-sha256-aes256gcm-v1` envelopes
//!   (including weak legacy `sha256-ctr-hmac-v1`), checks recipient SPKI binding in constant
//!   time, validates canonical Base64 encoding, verifies the AES-256-GCM authentication tag,
//!   and wraps decrypted plaintext in [`ZeroizingBytes`] so secret material is scrubbed on drop.

use std::fmt;
use std::ops::Deref;
use std::sync::Arc;

use linkpulse_proto::EncryptedOtpEnvelope;

use crate::{ClientIdentity, StreamError};

/// Canonical algorithm identifier for RSA-OAEP-SHA256 + AES-256-GCM hybrid OTP envelopes.
pub const RSA_OAEP_HYBRID_OTP_ALG: &str = "rsa-oaep-sha256-aes256gcm-v1";

/// Owned secret byte buffer that wipes its contents via volatile writes on [`Drop`].
#[derive(PartialEq, Eq)]
pub struct ZeroizingBytes(Vec<u8>);

impl fmt::Debug for ZeroizingBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ZeroizingBytes")
            .field("len", &self.0.len())
            .field("bytes", &"[REDACTED]")
            .finish()
    }
}

impl ZeroizingBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

impl Deref for ZeroizingBytes {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<[u8]> for ZeroizingBytes {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for ZeroizingBytes {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

/// Output fields of sealing an OTP payload, ready to populate [`EncryptedOtpEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedOtpCiphertext {
    pub algorithm: &'static str,
    pub recipient_spki_sha256: String,
    pub ciphertext_b64: String,
}

/// Shared production RSA-OAEP-SHA256 + AES-256-GCM hybrid envelope cipher backed by
/// [`ClientIdentity`].
#[derive(Debug, Clone)]
pub struct RsaOaepEnvelopeCipher {
    identity: Arc<ClientIdentity>,
}

impl RsaOaepEnvelopeCipher {
    pub fn new(identity: Arc<ClientIdentity>) -> Self {
        Self { identity }
    }

    pub const fn algorithm(&self) -> &'static str {
        RSA_OAEP_HYBRID_OTP_ALG
    }

    fn build_aad(recipient_spki_sha256: &str, context_secret: &[u8]) -> Vec<u8> {
        let mut aad = Vec::with_capacity(recipient_spki_sha256.len() + 1 + context_secret.len());
        aad.extend_from_slice(recipient_spki_sha256.as_bytes());
        aad.push(b'|');
        aad.extend_from_slice(context_secret);
        aad
    }

    /// Verifies `recipient_cert_pem` matches `recipient_spki_sha256`, seals `plaintext` with
    /// RSA-OAEP-SHA256 + AES-256-GCM bound to AAD `canonical_spki || "|" || context_secret`,
    /// and returns canonical envelope metadata + Base64 ciphertext.
    pub fn seal_bytes(
        &self,
        recipient_cert_pem: &str,
        recipient_spki_sha256: &str,
        plaintext: &[u8],
        context_secret: &[u8],
    ) -> Result<SealedOtpCiphertext, StreamError> {
        ClientIdentity::verify_cert_pem_spki(recipient_cert_pem, recipient_spki_sha256).map_err(
            |err| {
                StreamError::Crypto(format!(
                    "接收端 X.509 证书与声明的 SPKI 指纹不一致，已中止 OTP 封包: {err}"
                ))
            },
        )?;

        let canonical_spki = recipient_spki_sha256.trim().to_ascii_lowercase();
        if canonical_spki.is_empty() {
            return Err(StreamError::Crypto(
                "接收端 SPKI 指纹为空，已中止 OTP 封包".to_string(),
            ));
        }
        let aad = Self::build_aad(&canonical_spki, context_secret);
        let blob = ClientIdentity::seal_rsa_oaep_hybrid(recipient_cert_pem, &aad, plaintext)
            .map_err(|err| {
                StreamError::Crypto(format!("RSA-OAEP-SHA256 + AES-256-GCM 封包 OTP 失败: {err}"))
            })?;

        Ok(SealedOtpCiphertext {
            algorithm: RSA_OAEP_HYBRID_OTP_ALG,
            recipient_spki_sha256: canonical_spki,
            ciphertext_b64: base64_encode(&blob),
        })
    }

    /// Strictly authenticates and decrypts an [`EncryptedOtpEnvelope`] using this identity's
    /// RSA private key, rejecting weak/legacy algorithms, recipient SPKI mismatches, invalid
    /// Base64, AAD mismatches, or ciphertext/tag tampering.
    pub fn open_envelope_bytes(
        &self,
        envelope: &EncryptedOtpEnvelope,
        expected_recipient_spki: &str,
        context_secret: &[u8],
    ) -> Result<ZeroizingBytes, StreamError> {
        if envelope.algorithm != RSA_OAEP_HYBRID_OTP_ALG {
            return Err(StreamError::Crypto(format!(
                "已拒绝弱算法或过时的 OTP 信封算法 \"{}\"（当前仅接受 {}），请将对端瞬连 LinkPulse 升级至最新版本后重试",
                envelope.algorithm, RSA_OAEP_HYBRID_OTP_ALG
            )));
        }

        let expected_norm = expected_recipient_spki.trim().to_ascii_lowercase();
        let envelope_norm = envelope.recipient_spki_sha256.trim().to_ascii_lowercase();
        if expected_norm.is_empty()
            || !constant_time_eq(envelope_norm.as_bytes(), expected_norm.as_bytes())
        {
            return Err(StreamError::Crypto(
                "OTP 信封目标证书指纹与本机不匹配，已拒绝解包".to_string(),
            ));
        }

        let blob = base64_decode(&envelope.ciphertext_b64)?;
        let aad = Self::build_aad(&expected_norm, context_secret);
        let plaintext = self.identity.open_rsa_oaep_hybrid(&aad, &blob).map_err(|err| {
            StreamError::Crypto(format!(
                "RSA-OAEP-SHA256 + AES-256-GCM 解包或认证 OTP 信封失败: {err}"
            ))
        })?;

        Ok(ZeroizingBytes::new(plaintext))
    }
}

/// Wipes a mutable byte slice in place using volatile stores and a compiler fence.
pub fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encodes `input` into canonical standard Base64 with `=` padding.
pub fn base64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(B64_TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(B64_TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Decodes strict canonical standard Base64, rejecting ASCII whitespace, non-canonical
/// trailing bits, or bad padding so every accepted string equals `base64_encode(&decoded)`.
pub fn base64_decode(input: &str) -> Result<Vec<u8>, StreamError> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || bytes.len() % 4 != 0 {
        return Err(StreamError::Crypto(
            "OTP 信封 Base64 密文长度无效".to_string(),
        ));
    }

    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for (idx, chunk) in bytes.chunks_exact(4).enumerate() {
        let is_last = (idx + 1) * 4 == bytes.len();
        let v0 = decode_b64_char(chunk[0])?;
        let v1 = decode_b64_char(chunk[1])?;

        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' {
                return Err(StreamError::Crypto(
                    "OTP 信封 Base64 填充格式无效".to_string(),
                ));
            }
            if (v1 & 0x0F) != 0 {
                return Err(StreamError::Crypto(
                    "OTP 信封 Base64 末尾非规范比特".to_string(),
                ));
            }
            out.push((v0 << 2) | (v1 >> 4));
        } else if chunk[3] == b'=' {
            if !is_last {
                return Err(StreamError::Crypto(
                    "OTP 信封 Base64 填充位置无效".to_string(),
                ));
            }
            let v2 = decode_b64_char(chunk[2])?;
            if (v2 & 0x03) != 0 {
                return Err(StreamError::Crypto(
                    "OTP 信封 Base64 末尾非规范比特".to_string(),
                ));
            }
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
        } else {
            let v2 = decode_b64_char(chunk[2])?;
            let v3 = decode_b64_char(chunk[3])?;
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
            out.push((v2 << 6) | v3);
        }
    }

    Ok(out)
}

fn decode_b64_char(ch: u8) -> Result<u8, StreamError> {
    match ch {
        b'A'..=b'Z' => Ok(ch - b'A'),
        b'a'..=b'z' => Ok(ch - b'a' + 26),
        b'0'..=b'9' => Ok(ch - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(StreamError::Crypto(
            "OTP 信封包含非法 Base64 字符".to_string(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use linkpulse_proto::HostRuntimeStatus;

    fn make_envelope(sealed: SealedOtpCiphertext) -> EncryptedOtpEnvelope {
        EncryptedOtpEnvelope {
            algorithm: sealed.algorithm.to_string(),
            recipient_spki_sha256: sealed.recipient_spki_sha256,
            ciphertext_b64: sealed.ciphertext_b64,
            expires_at: HostRuntimeStatus::unsupported("test").updated_at,
        }
    }

    #[test]
    fn rsa_oaep_envelope_cipher_round_trip_succeeds() {
        let host_identity = Arc::new(ClientIdentity::generate_ephemeral().expect("host id"));
        let client_identity = Arc::new(ClientIdentity::generate_ephemeral().expect("client id"));
        let client_spki = client_identity.spki_sha256().expect("client spki");

        let host_cipher = RsaOaepEnvelopeCipher::new(host_identity);
        let client_cipher = RsaOaepEnvelopeCipher::new(Arc::clone(&client_identity));
        assert_eq!(host_cipher.algorithm(), RSA_OAEP_HYBRID_OTP_ALG);

        let plaintext = br#"{"pin":"4829","passphrase":"lp-otp-strong-passphrase"}"#;
        let ctx = b"redeem:123456:spki-host";

        let sealed = host_cipher
            .seal_bytes(client_identity.cert_pem(), &client_spki, plaintext, ctx)
            .expect("seal_bytes should succeed");
        assert_eq!(sealed.algorithm, RSA_OAEP_HYBRID_OTP_ALG);
        assert_eq!(sealed.recipient_spki_sha256, client_spki);

        let envelope = make_envelope(sealed);
        let opened = client_cipher
            .open_envelope_bytes(&envelope, &client_spki, ctx)
            .expect("open_envelope_bytes should succeed");
        assert_eq!(opened.as_slice(), plaintext);
    }

    #[test]
    fn rsa_oaep_envelope_cipher_rejects_legacy_algorithm_and_tampering() {
        let client_a = Arc::new(ClientIdentity::generate_ephemeral().expect("client a"));
        let client_b = Arc::new(ClientIdentity::generate_ephemeral().expect("client b"));
        let spki_a = client_a.spki_sha256().expect("spki a");
        let spki_b = client_b.spki_sha256().expect("spki b");

        let cipher_a = RsaOaepEnvelopeCipher::new(Arc::clone(&client_a));
        let cipher_b = RsaOaepEnvelopeCipher::new(Arc::clone(&client_b));
        let plaintext = b"secret-otp-payload";
        let ctx = b"sas:req-2:c:h:host";

        // seal_bytes rejects cert/SPKI mismatch
        assert!(cipher_a
            .seal_bytes(client_a.cert_pem(), &spki_b, plaintext, ctx)
            .is_err());

        let valid_envelope = make_envelope(
            cipher_a
                .seal_bytes(client_a.cert_pem(), &spki_a, plaintext, ctx)
                .expect("valid seal"),
        );

        // Legacy weak algorithm rejected with upgrade hint
        let mut legacy = valid_envelope.clone();
        legacy.algorithm = "sha256-ctr-hmac-v1".to_string();
        let err = cipher_a
            .open_envelope_bytes(&legacy, &spki_a, ctx)
            .expect_err("must reject legacy sha256-ctr-hmac-v1");
        let msg = err.to_string();
        assert!(
            msg.contains("sha256-ctr-hmac-v1") && msg.contains("升级"),
            "unexpected error: {msg}"
        );

        // Wrong recipient key, wrong expected SPKI, wrong AAD context, tampered ciphertext
        assert!(cipher_b
            .open_envelope_bytes(&valid_envelope, &spki_a, ctx)
            .is_err());
        assert!(cipher_a
            .open_envelope_bytes(&valid_envelope, &spki_b, ctx)
            .is_err());
        assert!(cipher_a
            .open_envelope_bytes(&valid_envelope, &spki_a, b"tampered-context")
            .is_err());

        let mut raw = base64_decode(&valid_envelope.ciphertext_b64).expect("decode b64");
        let last = raw.len() - 1;
        raw[last] ^= 0x01;
        let mut tampered = valid_envelope.clone();
        tampered.ciphertext_b64 = base64_encode(&raw);
        assert!(cipher_a
            .open_envelope_bytes(&tampered, &spki_a, ctx)
            .is_err());
    }

    #[test]
    fn base64_decode_rejects_non_canonical_padding_and_invalid_chars() {
        assert_eq!(base64_decode("YQ==").unwrap(), b"a");
        assert_eq!(base64_decode("YWI=").unwrap(), b"ab");
        assert_eq!(base64_decode("YWJj").unwrap(), b"abc");
        assert_eq!(base64_encode(&base64_decode("YQ==").unwrap()), "YQ==");
        // Non-zero trailing unused bits
        assert!(base64_decode("YR==").is_err());
        assert!(base64_decode("YWJ=").is_err());
        // ASCII whitespace must be rejected for strict canonical encoding
        assert!(base64_decode(" YQ==").is_err());
        assert!(base64_decode("YQ==\n").is_err());
        assert!(base64_decode("YW\r\nJj").is_err());
        assert!(base64_decode("YWJj    ").is_err());
        assert!(base64_decode("    ").is_err());
        // Invalid length / misplaced padding / invalid char
        assert!(base64_decode("").is_err());
        assert!(base64_decode("YWJ").is_err());
        assert!(base64_decode("Y===YWJj").is_err());
        assert!(base64_decode("YWJ!").is_err());
    }

    #[test]
    fn zeroizing_bytes_debug_redacts_plaintext() {
        let secret = ZeroizingBytes::new(b"top-secret-otp-passphrase".to_vec());
        let formatted = format!("{secret:?}");
        assert!(
            formatted.contains("REDACTED") && formatted.contains("25"),
            "unexpected Debug format: {formatted}"
        );
        assert!(
            !formatted.contains("top-secret") && !formatted.contains("116, 111"),
            "Debug must never expose plaintext secret bytes: {formatted}"
        );
    }
}
