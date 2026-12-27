//! Production RSA-OAEP-SHA256 + AES-256-GCM hybrid [`OtpEnvelopeCipher`] implementation.
//!
//! Bridges `linkpulse_core::lan_pair::OtpEnvelopeCipher` with `linkpulse_stream::ClientIdentity`:
//! - `seal`: verifies `recipient_cert_pem` matches `recipient_spki_sha256` before encrypting with
//!   RSA-OAEP-SHA256 + AES-256-GCM bound to AAD `canonical_recipient_spki || "|" || context_secret`.
//! - `open`: strictly rejects non-`rsa-oaep-sha256-aes256gcm-v1` envelopes (including legacy
//!   `sha256-ctr-hmac-v1`), verifies recipient SPKI binding, and authenticates & decrypts using the
//!   local `ClientIdentity` private key.

use std::sync::Arc;

use linkpulse_core::{
    LanPairError, OtpEnvelopeCipher, OtpEnvelopePayload, RSA_OAEP_HYBRID_OTP_ALG,
};
use linkpulse_proto::EncryptedOtpEnvelope;
use linkpulse_stream::ClientIdentity;

/// Production [`OtpEnvelopeCipher`] backed by OpenSSL RSA-OAEP-SHA256 + AES-256-GCM hybrid AEAD.
#[derive(Debug, Clone)]
pub struct RsaOaepOtpCipher {
    identity: Arc<ClientIdentity>,
}

impl RsaOaepOtpCipher {
    pub fn new(identity: Arc<ClientIdentity>) -> Self {
        Self { identity }
    }

    fn build_aad(recipient_spki_sha256: &str, context_secret: &[u8]) -> Vec<u8> {
        let mut aad = Vec::with_capacity(recipient_spki_sha256.len() + 1 + context_secret.len());
        aad.extend_from_slice(recipient_spki_sha256.as_bytes());
        aad.push(b'|');
        aad.extend_from_slice(context_secret);
        aad
    }
}

impl OtpEnvelopeCipher for RsaOaepOtpCipher {
    fn algorithm(&self) -> &str {
        RSA_OAEP_HYBRID_OTP_ALG
    }

    fn seal(
        &self,
        recipient_cert_pem: &str,
        recipient_spki_sha256: &str,
        payload: &OtpEnvelopePayload,
        context_secret: &[u8],
    ) -> Result<EncryptedOtpEnvelope, LanPairError> {
        ClientIdentity::verify_cert_pem_spki(recipient_cert_pem, recipient_spki_sha256).map_err(
            |err| {
                LanPairError::Cipher(format!(
                    "接收端 X.509 证书与声明的 SPKI 指纹不一致，已中止 OTP 封包: {err}"
                ))
            },
        )?;

        let canonical_spki = recipient_spki_sha256.trim().to_ascii_lowercase();
        let aad = Self::build_aad(&canonical_spki, context_secret);
        let mut plaintext = serde_json::to_vec(payload)
            .map_err(|err| LanPairError::Cipher(format!("序列化 OTP 凭据失败: {err}")))?;

        let sealed = ClientIdentity::seal_rsa_oaep_hybrid(recipient_cert_pem, &aad, &plaintext);
        zeroize_bytes(&mut plaintext);

        let blob = sealed.map_err(|err| {
            LanPairError::Cipher(format!("RSA-OAEP-SHA256 + AES-256-GCM 封包 OTP 失败: {err}"))
        })?;

        Ok(EncryptedOtpEnvelope {
            algorithm: RSA_OAEP_HYBRID_OTP_ALG.to_string(),
            recipient_spki_sha256: canonical_spki,
            ciphertext_b64: base64_encode(&blob),
            expires_at: payload.expires_at,
        })
    }

    fn open(
        &self,
        envelope: &EncryptedOtpEnvelope,
        expected_recipient_spki: &str,
        context_secret: &[u8],
    ) -> Result<OtpEnvelopePayload, LanPairError> {
        if envelope.algorithm != RSA_OAEP_HYBRID_OTP_ALG {
            return Err(LanPairError::Cipher(format!(
                "已拒绝弱算法或过时的 OTP 信封算法 \"{}\"（当前仅接受 {}），请将对端瞬连 LinkPulse 升级至最新版本后重试",
                envelope.algorithm, RSA_OAEP_HYBRID_OTP_ALG
            )));
        }

        let expected_norm = expected_recipient_spki.trim().to_ascii_lowercase();
        let envelope_norm = envelope.recipient_spki_sha256.trim().to_ascii_lowercase();
        if expected_norm.is_empty()
            || !constant_time_eq(envelope_norm.as_bytes(), expected_norm.as_bytes())
        {
            return Err(LanPairError::Cipher(
                "OTP 信封目标证书指纹与本机不匹配，已拒绝解包".to_string(),
            ));
        }

        let blob = base64_decode(&envelope.ciphertext_b64)?;
        let aad = Self::build_aad(&expected_norm, context_secret);
        let mut plaintext = self.identity.open_rsa_oaep_hybrid(&aad, &blob).map_err(|err| {
            LanPairError::Cipher(format!(
                "RSA-OAEP-SHA256 + AES-256-GCM 解包或认证 OTP 信封失败: {err}"
            ))
        })?;

        let parsed = serde_json::from_slice::<OtpEnvelopePayload>(&plaintext)
            .map_err(|err| LanPairError::Cipher(format!("解析 OTP 凭据 JSON 失败: {err}")));
        zeroize_bytes(&mut plaintext);
        parsed
    }
}

fn zeroize_bytes(buf: &mut [u8]) {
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

fn base64_encode(input: &[u8]) -> String {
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

fn base64_decode(input: &str) -> Result<Vec<u8>, LanPairError> {
    let bytes: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if bytes.is_empty() || bytes.len() % 4 != 0 {
        return Err(LanPairError::Cipher(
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
                return Err(LanPairError::Cipher(
                    "OTP 信封 Base64 填充格式无效".to_string(),
                ));
            }
            if (v1 & 0x0F) != 0 {
                return Err(LanPairError::Cipher(
                    "OTP 信封 Base64 末尾非规范比特".to_string(),
                ));
            }
            out.push((v0 << 2) | (v1 >> 4));
        } else if chunk[3] == b'=' {
            if !is_last {
                return Err(LanPairError::Cipher(
                    "OTP 信封 Base64 填充位置无效".to_string(),
                ));
            }
            let v2 = decode_b64_char(chunk[2])?;
            if (v2 & 0x03) != 0 {
                return Err(LanPairError::Cipher(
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

fn decode_b64_char(ch: u8) -> Result<u8, LanPairError> {
    match ch {
        b'A'..=b'Z' => Ok(ch - b'A'),
        b'a'..=b'z' => Ok(ch - b'a' + 26),
        b'0'..=b'9' => Ok(ch - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(LanPairError::Cipher(
            "OTP 信封包含非法 Base64 字符".to_string(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration as ChronoDuration, Utc};
    use linkpulse_core::Sha256StreamOtpCipher;

    fn sample_payload() -> OtpEnvelopePayload {
        OtpEnvelopePayload {
            pin: "4829".to_string(),
            passphrase: "lp-otp-strong-passphrase-1234567890".to_string(),
            expires_at: Utc::now() + ChronoDuration::seconds(180),
            fallback_pin_only: false,
        }
    }

    #[test]
    fn rsa_oaep_otp_cipher_round_trip_succeeds() {
        let host_identity = Arc::new(ClientIdentity::generate_ephemeral().expect("host id"));
        let client_identity = Arc::new(ClientIdentity::generate_ephemeral().expect("client id"));
        let client_spki = client_identity.spki_sha256().expect("client spki");

        let host_cipher = RsaOaepOtpCipher::new(host_identity);
        let client_cipher = RsaOaepOtpCipher::new(Arc::clone(&client_identity));
        assert_eq!(host_cipher.algorithm(), RSA_OAEP_HYBRID_OTP_ALG);

        let payload = sample_payload();
        let ctx = b"sas:req-1:cnonce:hnonce:spki-host";

        let envelope = host_cipher
            .seal(client_identity.cert_pem(), &client_spki, &payload, ctx)
            .expect("seal should succeed");
        assert_eq!(envelope.algorithm, RSA_OAEP_HYBRID_OTP_ALG);
        assert_eq!(envelope.recipient_spki_sha256, client_spki);

        let opened = client_cipher
            .open(&envelope, &client_spki, ctx)
            .expect("open should succeed");
        assert_eq!(opened, payload);
    }

    #[test]
    fn rsa_oaep_otp_cipher_rejects_weak_legacy_sha256_algorithm() {
        let client_identity = Arc::new(ClientIdentity::generate_ephemeral().expect("client id"));
        let client_spki = client_identity.spki_sha256().expect("client spki");
        let client_cipher = RsaOaepOtpCipher::new(Arc::clone(&client_identity));

        let payload = sample_payload();
        let ctx = b"redeem:482910:spki-host";
        let legacy_envelope = Sha256StreamOtpCipher::new()
            .seal(client_identity.cert_pem(), &client_spki, &payload, ctx)
            .expect("legacy seal");
        assert_eq!(legacy_envelope.algorithm, "sha256-ctr-hmac-v1");

        let err = client_cipher
            .open(&legacy_envelope, &client_spki, ctx)
            .expect_err("must reject weak sha256-ctr-hmac-v1 envelope");
        let msg = err.to_string();
        assert!(
            msg.contains("sha256-ctr-hmac-v1") && msg.contains("升级"),
            "unexpected error message: {msg}"
        );
    }

    #[test]
    fn rsa_oaep_otp_cipher_rejects_cert_spki_mismatch_and_aad_or_ciphertext_tampering() {
        let client_a = Arc::new(ClientIdentity::generate_ephemeral().expect("client a"));
        let client_b = Arc::new(ClientIdentity::generate_ephemeral().expect("client b"));
        let spki_a = client_a.spki_sha256().expect("spki a");
        let spki_b = client_b.spki_sha256().expect("spki b");

        let cipher_a = RsaOaepOtpCipher::new(Arc::clone(&client_a));
        let cipher_b = RsaOaepOtpCipher::new(Arc::clone(&client_b));
        let payload = sample_payload();
        let ctx = b"sas:req-2:c:h:host";

        // seal must reject mismatched cert vs spki
        assert!(cipher_a
            .seal(client_a.cert_pem(), &spki_b, &payload, ctx)
            .is_err());

        let envelope = cipher_a
            .seal(client_a.cert_pem(), &spki_a, &payload, ctx)
            .expect("valid seal");

        // Wrong recipient key cannot decrypt even if expected_spki matches envelope header.
        assert!(cipher_b.open(&envelope, &spki_a, ctx).is_err());
        // Mismatched expected_recipient_spki fails immediately.
        assert!(cipher_a.open(&envelope, &spki_b, ctx).is_err());
        // Wrong context_secret (AAD mismatch) fails AES-GCM authentication.
        assert!(cipher_a.open(&envelope, &spki_a, b"tampered-context").is_err());

        // Tampered ciphertext fails AES-GCM authentication.
        let mut raw = base64_decode(&envelope.ciphertext_b64).expect("decode b64");
        let last = raw.len() - 1;
        raw[last] ^= 0x01;
        let mut tampered = envelope.clone();
        tampered.ciphertext_b64 = base64_encode(&raw);
        assert!(cipher_a.open(&tampered, &spki_a, ctx).is_err());
    }
}
