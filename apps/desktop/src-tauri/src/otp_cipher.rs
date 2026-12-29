//! Production RSA-OAEP-SHA256 + AES-256-GCM hybrid [`OtpEnvelopeCipher`] adapter.
//!
//! Thin desktop wrapper delegating all envelope cryptography to the shared zero-Tauri
//! [`linkpulse_stream::otp_cipher::RsaOaepEnvelopeCipher`] implementation while bridging
//! `linkpulse_core::lan_pair::OtpEnvelopeCipher` + [`OtpEnvelopePayload`].

use std::sync::Arc;

use linkpulse_core::{
    LanPairError, OtpEnvelopeCipher, OtpEnvelopePayload, RSA_OAEP_HYBRID_OTP_ALG,
};
use linkpulse_proto::EncryptedOtpEnvelope;
use linkpulse_stream::otp_cipher::{RsaOaepEnvelopeCipher, ZeroizingBytes};
use linkpulse_stream::ClientIdentity;

/// Production [`OtpEnvelopeCipher`] backed by OpenSSL RSA-OAEP-SHA256 + AES-256-GCM hybrid AEAD.
#[derive(Debug, Clone)]
pub struct RsaOaepOtpCipher {
    inner: RsaOaepEnvelopeCipher,
}

impl RsaOaepOtpCipher {
    pub fn new(identity: Arc<ClientIdentity>) -> Self {
        Self {
            inner: RsaOaepEnvelopeCipher::new(identity),
        }
    }
}

impl OtpEnvelopeCipher for RsaOaepOtpCipher {
    fn algorithm(&self) -> &str {
        debug_assert_eq!(self.inner.algorithm(), RSA_OAEP_HYBRID_OTP_ALG);
        RSA_OAEP_HYBRID_OTP_ALG
    }

    fn seal(
        &self,
        recipient_cert_pem: &str,
        recipient_spki_sha256: &str,
        payload: &OtpEnvelopePayload,
        context_secret: &[u8],
    ) -> Result<EncryptedOtpEnvelope, LanPairError> {
        let plaintext = ZeroizingBytes::new(
            serde_json::to_vec(payload)
                .map_err(|err| LanPairError::Cipher(format!("序列化 OTP 凭据失败: {err}")))?,
        );
        let sealed = self
            .inner
            .seal_bytes(
                recipient_cert_pem,
                recipient_spki_sha256,
                &plaintext,
                context_secret,
            )
            .map_err(|err| LanPairError::Cipher(err.to_string()))?;

        Ok(EncryptedOtpEnvelope {
            algorithm: sealed.algorithm.to_string(),
            recipient_spki_sha256: sealed.recipient_spki_sha256,
            ciphertext_b64: sealed.ciphertext_b64,
            expires_at: payload.expires_at,
        })
    }

    fn open(
        &self,
        envelope: &EncryptedOtpEnvelope,
        expected_recipient_spki: &str,
        context_secret: &[u8],
    ) -> Result<OtpEnvelopePayload, LanPairError> {
        let plaintext = self
            .inner
            .open_envelope_bytes(envelope, expected_recipient_spki, context_secret)
            .map_err(|err| LanPairError::Cipher(err.to_string()))?;

        serde_json::from_slice::<OtpEnvelopePayload>(&plaintext)
            .map_err(|err| LanPairError::Cipher(format!("解析 OTP 凭据 JSON 失败: {err}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration as ChronoDuration, Utc};
    use linkpulse_core::Sha256StreamOtpCipher;
    use linkpulse_stream::otp_cipher::{base64_decode, base64_encode};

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
