use std::fmt::Write as _;

use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use axum::{
    extract::FromRequestParts,
    http::{header::AUTHORIZATION, request::Parts},
};
use chrono::{DateTime, Duration, Utc};
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use linkpulse_proto::{
    canonical_trust_assertion_bytes, AccountTrustAssertion, AuthResponse, UserProfile,
    TRUST_ASSERTION_SIG_PREFIX,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{error::ApiError, AppState};

pub const DEFAULT_TRUST_ASSERTION_ISSUER: &str = "linkpulse-control-server";
pub const DEFAULT_TRUST_ASSERTION_TTL_SECS: i64 = 300;
pub const MIN_TRUST_ASSERTION_TTL_SECS: i64 = 30;
pub const MAX_TRUST_ASSERTION_TTL_SECS: i64 = 900;

const ASSERTION_CLOCK_SKEW_SECS: i64 = 30;
const MAX_CLIENT_CERT_PEM_BYTES: usize = 16 * 1024;
const MAX_SPKI_LEN: usize = 128;
const MAX_DEVICE_ID_LEN: usize = 128;

#[derive(Clone)]
pub struct AuthConfig {
    jwt_secret: String,
    token_ttl_hours: i64,
    assertion_signing_key: [u8; 32],
    assertion_issuer: String,
    assertion_ttl_secs: i64,
}

impl AuthConfig {
    pub fn new(jwt_secret: String, token_ttl_hours: i64) -> Self {
        let assertion_signing_key = derive_assertion_signing_key(&jwt_secret);
        Self {
            jwt_secret,
            token_ttl_hours,
            assertion_signing_key,
            assertion_issuer: DEFAULT_TRUST_ASSERTION_ISSUER.to_string(),
            assertion_ttl_secs: DEFAULT_TRUST_ASSERTION_TTL_SECS,
        }
    }

    pub fn with_assertion_issuer(mut self, issuer: impl Into<String>) -> Self {
        let trimmed = issuer.into().trim().to_string();
        if !trimmed.is_empty() {
            self.assertion_issuer = trimmed;
        }
        self
    }

    pub fn with_assertion_ttl_secs(mut self, ttl_secs: i64) -> Self {
        self.assertion_ttl_secs =
            ttl_secs.clamp(MIN_TRUST_ASSERTION_TTL_SECS, MAX_TRUST_ASSERTION_TTL_SECS);
        self
    }

    pub fn assertion_issuer(&self) -> &str {
        &self.assertion_issuer
    }

    pub fn issue_token(&self, user: &UserProfile) -> Result<AuthResponse, ApiError> {
        let now = Utc::now();
        let expires_at = now + Duration::hours(self.token_ttl_hours);
        let claims = Claims {
            sub: user.user_id.clone(),
            account: user.account.clone(),
            display_name: user.display_name.clone(),
            iat: now.timestamp() as usize,
            exp: expires_at.timestamp() as usize,
        };

        let access_token = encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret(self.jwt_secret.as_bytes()),
        )
        .map_err(|err| ApiError::Internal(format!("jwt encode failed: {err}")))?;

        Ok(AuthResponse {
            access_token,
            expires_at,
            user: user.clone(),
        })
    }

    pub fn verify_token(&self, token: &str) -> Result<UserProfile, ApiError> {
        let data = decode::<Claims>(
            token,
            &DecodingKey::from_secret(self.jwt_secret.as_bytes()),
            &Validation::default(),
        )
        .map_err(|_| ApiError::Unauthorized("登录状态已失效，请重新登录".to_string()))?;

        Ok(UserProfile {
            user_id: data.claims.sub,
            account: data.claims.account,
            display_name: data.claims.display_name,
        })
    }

    /// Issues a signed short-lived [`AccountTrustAssertion`] binding `client_device_id` and
    /// `client_spki_sha256` to the authenticated account.
    pub fn issue_trust_assertion(
        &self,
        user: &UserProfile,
        client_device_id: &str,
        client_spki_sha256: &str,
        target_device_id: Option<&str>,
        ttl_secs: Option<i64>,
    ) -> Result<AccountTrustAssertion, ApiError> {
        let effective_ttl = match ttl_secs {
            Some(ttl) if ttl <= 0 => {
                return Err(ApiError::BadRequest(
                    "trust assertion ttl_secs 必须为正整数".to_string(),
                ));
            }
            Some(ttl) => ttl.clamp(MIN_TRUST_ASSERTION_TTL_SECS, MAX_TRUST_ASSERTION_TTL_SECS),
            None => self.assertion_ttl_secs,
        };
        self.issue_trust_assertion_at(
            user,
            client_device_id,
            client_spki_sha256,
            target_device_id,
            Utc::now(),
            effective_ttl,
        )
    }

    /// Deterministic variant of [`Self::issue_trust_assertion`] accepting an explicit timestamp and TTL.
    pub fn issue_trust_assertion_at(
        &self,
        user: &UserProfile,
        client_device_id: &str,
        client_spki_sha256: &str,
        target_device_id: Option<&str>,
        now: DateTime<Utc>,
        ttl_secs: i64,
    ) -> Result<AccountTrustAssertion, ApiError> {
        let client_device_id = validate_device_id(client_device_id, "client_device_id")?;
        let client_spki_sha256 = validate_spki_sha256(client_spki_sha256)?;
        let target_device_id = match target_device_id {
            Some(raw) => Some(validate_device_id(raw, "target_device_id")?),
            None => None,
        };
        if ttl_secs <= 0 {
            return Err(ApiError::BadRequest(
                "trust assertion ttl_secs 必须为正整数".to_string(),
            ));
        }

        let issued_at = DateTime::from_timestamp(now.timestamp(), 0).unwrap_or(now);
        let expires_at = issued_at + Duration::seconds(ttl_secs);
        let account_hash = compute_account_hash(&user.user_id);

        let mut assertion = AccountTrustAssertion {
            issuer: self.assertion_issuer.clone(),
            account_id: user.user_id.clone(),
            account_hash,
            client_device_id,
            client_spki_sha256,
            target_device_id,
            issued_at,
            expires_at,
            signature: String::new(),
        };
        assertion.signature = sign_trust_assertion(&self.assertion_signing_key, &assertion);
        Ok(assertion)
    }

    /// Cryptographically verifies an [`AccountTrustAssertion`] (issuer, account digest,
    /// timestamp window, HMAC-SHA256 signature, and mandatory expected client SPKI binding).
    pub fn verify_trust_assertion(
        &self,
        assertion: &AccountTrustAssertion,
        expected_client_spki: &str,
        now: DateTime<Utc>,
    ) -> Result<(), ApiError> {
        let expected_spki = validate_spki_sha256(expected_client_spki)?;

        if assertion.issuer != self.assertion_issuer {
            return Err(ApiError::Unauthorized("账号信任背书签发方无效".to_string()));
        }
        if assertion.account_id.trim().is_empty()
            || assertion.client_device_id.trim().is_empty()
            || assertion.client_spki_sha256.trim().is_empty()
        {
            return Err(ApiError::Unauthorized("账号信任背书缺少必要字段".to_string()));
        }
        let expected_account_hash = compute_account_hash(&assertion.account_id);
        if !ct_eq_bytes(
            assertion.account_hash.as_bytes(),
            expected_account_hash.as_bytes(),
        ) {
            return Err(ApiError::Unauthorized("账号信任背书账号摘要不匹配".to_string()));
        }
        if assertion.expires_at <= assertion.issued_at {
            return Err(ApiError::Unauthorized("账号信任背书时间范围无效".to_string()));
        }
        if assertion.issued_at > now + Duration::seconds(ASSERTION_CLOCK_SKEW_SECS) {
            return Err(ApiError::Unauthorized("账号信任背书签发时间无效".to_string()));
        }
        if assertion.is_expired(now) {
            return Err(ApiError::Unauthorized("账号信任背书已过期".to_string()));
        }

        let expected_sig = sign_trust_assertion(&self.assertion_signing_key, assertion);
        if !ct_eq_bytes(assertion.signature.as_bytes(), expected_sig.as_bytes()) {
            return Err(ApiError::Unauthorized("账号信任背书签名校验失败".to_string()));
        }

        if !ct_eq_bytes(
            assertion.client_spki_sha256.as_bytes(),
            expected_spki.as_bytes(),
        ) {
            return Err(ApiError::Forbidden(
                "账号信任背书与主控端 SPKI 指纹不匹配".to_string(),
            ));
        }

        Ok(())
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct Claims {
    sub: String,
    account: String,
    display_name: String,
    iat: usize,
    exp: usize,
}

pub fn hash_password(password: &str) -> Result<String, ApiError> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|err| ApiError::Internal(format!("password hash failed: {err}")))
}

pub fn verify_password(password: &str, password_hash: &str) -> Result<bool, ApiError> {
    let parsed = PasswordHash::new(password_hash)
        .map_err(|err| ApiError::Internal(format!("invalid stored password hash: {err}")))?;
    Ok(Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok())
}

pub fn hash_grant_token(token: &str) -> String {
    let digest = Sha256::digest(token.as_bytes());
    hex_encode(&digest)
}

/// Computes the canonical 16-hex-char account digest matching `linkpulse_core::compute_account_hash`.
pub fn compute_account_hash(account_id: &str) -> String {
    let digest = Sha256::digest(account_id.as_bytes());
    hex_encode(&digest[..8])
}

/// Constant-time byte slice comparison preventing timing side-channels on MACs, hashes, and SPKIs.
pub fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn validate_spki_sha256(raw: &str) -> Result<String, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_SPKI_LEN {
        return Err(ApiError::BadRequest(
            "controller_spki_sha256 / client_spki_sha256 不能为空且长度不得超过 128 字符"
                .to_string(),
        ));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':'))
    {
        return Err(ApiError::BadRequest(
            "SPKI SHA-256 指纹包含非法字符".to_string(),
        ));
    }
    if let Some(rest) = trimmed.strip_prefix("spki-") {
        if rest.is_empty() {
            return Err(ApiError::BadRequest(
                "SPKI SHA-256 指纹格式不完整".to_string(),
            ));
        }
    }
    Ok(trimmed.to_string())
}

pub fn validate_client_cert_pem(raw: &str) -> Result<&str, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ApiError::BadRequest("客户端证书 PEM 不能为空".to_string()));
    }
    if trimmed.len() > MAX_CLIENT_CERT_PEM_BYTES {
        return Err(ApiError::BadRequest("客户端证书 PEM 超出允许大小".to_string()));
    }
    let begin = "-----BEGIN CERTIFICATE-----";
    let end = "-----END CERTIFICATE-----";
    if !trimmed.starts_with(begin) || !trimmed.ends_with(end) {
        return Err(ApiError::BadRequest("客户端证书 PEM 边界格式无效".to_string()));
    }
    let body = trimmed[begin.len()..trimmed.len() - end.len()].trim();
    if body.is_empty() {
        return Err(ApiError::BadRequest("客户端证书 PEM 内容为空".to_string()));
    }
    Ok(trimmed)
}

/// If `cert_pem` contains a valid ASN.1 DER X.509 certificate, returns its canonical
/// `"spki-<64hex>"` SubjectPublicKeyInfo SHA-256 fingerprint. Returns `None` for non-DER
/// placeholder PEM payloads.
pub fn extract_cert_spki_sha256_if_valid_x509(cert_pem: &str) -> Option<String> {
    let trimmed = cert_pem.trim();
    let begin = "-----BEGIN CERTIFICATE-----";
    let end = "-----END CERTIFICATE-----";
    let start = trimmed.find(begin)? + begin.len();
    let stop = trimmed[start..].find(end)? + start;
    let body = &trimmed[start..stop];
    let der = decode_base64_pem_body(body)?;
    let spki_der = extract_spki_der_from_x509(&der)?;
    let digest = Sha256::digest(spki_der);
    Some(format!("spki-{}", hex_encode(&digest)))
}

fn validate_device_id(raw: &str, field: &str) -> Result<String, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_DEVICE_ID_LEN {
        return Err(ApiError::BadRequest(format!(
            "{field} 不能为空且长度不得超过 {MAX_DEVICE_ID_LEN} 字符"
        )));
    }
    if trimmed.bytes().any(|b| b.is_ascii_control()) {
        return Err(ApiError::BadRequest(format!("{field} 包含非法控制字符")));
    }
    Ok(trimmed.to_string())
}

fn derive_assertion_signing_key(jwt_secret: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"linkpulse-account-trust-assertion-key-v1:");
    hasher.update(jwt_secret.as_bytes());
    let digest = hasher.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(&digest[..32]);
    key
}

fn sign_trust_assertion(key: &[u8; 32], assertion: &AccountTrustAssertion) -> String {
    let payload = canonical_trust_assertion_bytes(assertion);
    let mac = hmac_sha256(key, &payload);
    format!("{TRUST_ASSERTION_SIG_PREFIX}{}", hex_encode(&mac))
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = Sha256::digest(key);
        key_block[..32].copy_from_slice(&hashed[..32]);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let outer_hash = outer.finalize();

    let mut out = [0u8; 32];
    out.copy_from_slice(&outer_hash[..32]);
    out
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn decode_base64_pem_body(body: &str) -> Option<Vec<u8>> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }

    let cleaned: Vec<u8> = body
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if cleaned.is_empty() || cleaned.len() % 4 != 0 {
        return None;
    }

    let mut out = Vec::with_capacity(cleaned.len() / 4 * 3);
    for (idx, chunk) in cleaned.chunks_exact(4).enumerate() {
        let is_last = (idx + 1) * 4 == cleaned.len();
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        let pad2 = chunk[2] == b'=';
        let pad3 = chunk[3] == b'=';
        if (pad2 || pad3) && !is_last {
            return None;
        }
        if pad2 && !pad3 {
            return None;
        }
        let c = if pad2 { 0 } else { val(chunk[2])? };
        let d = if pad3 { 0 } else { val(chunk[3])? };

        out.push((a << 2) | (b >> 4));
        if !pad2 {
            out.push(((b & 0x0F) << 4) | (c >> 2));
        }
        if !pad3 {
            out.push(((c & 0x03) << 6) | d);
        }
    }
    Some(out)
}

struct DerTlv<'a> {
    tag: u8,
    full: &'a [u8],
    value: &'a [u8],
    rest: &'a [u8],
}

fn parse_der_tlv(input: &[u8]) -> Option<DerTlv<'_>> {
    if input.len() < 2 {
        return None;
    }
    let tag = input[0];
    let len_byte = input[1];
    let (len, header_len) = if (len_byte & 0x80) == 0 {
        (len_byte as usize, 2usize)
    } else {
        let count = (len_byte & 0x7F) as usize;
        if count == 0 || count > 4 || input.len() < 2 + count {
            return None;
        }
        let mut len = 0usize;
        for &b in &input[2..2 + count] {
            len = (len << 8) | (b as usize);
        }
        (len, 2 + count)
    };
    let end = header_len.checked_add(len)?;
    if end > input.len() {
        return None;
    }
    Some(DerTlv {
        tag,
        full: &input[..end],
        value: &input[header_len..end],
        rest: &input[end..],
    })
}

fn extract_spki_der_from_x509(cert_der: &[u8]) -> Option<&[u8]> {
    let cert = parse_der_tlv(cert_der)?;
    if cert.tag != 0x30 || !cert.rest.is_empty() {
        return None;
    }
    let tbs = parse_der_tlv(cert.value)?;
    if tbs.tag != 0x30 {
        return None;
    }
    let mut cursor = tbs.value;
    let first = parse_der_tlv(cursor)?;
    let serial = if first.tag == 0xA0 {
        cursor = first.rest;
        parse_der_tlv(cursor)?
    } else {
        first
    };
    if serial.tag != 0x02 {
        return None;
    }
    cursor = serial.rest;

    // signature, issuer, validity, subject (4 SEQUENCEs)
    for _ in 0..4 {
        let field = parse_der_tlv(cursor)?;
        if field.tag != 0x30 {
            return None;
        }
        cursor = field.rest;
    }

    let spki = parse_der_tlv(cursor)?;
    if spki.tag != 0x30 {
        return None;
    }
    let alg = parse_der_tlv(spki.value)?;
    if alg.tag != 0x30 {
        return None;
    }
    let bits = parse_der_tlv(alg.rest)?;
    if bits.tag != 0x03 || !bits.rest.is_empty() {
        return None;
    }
    Some(spki.full)
}

pub fn extract_bearer_token(parts: &Parts) -> Option<&str> {
    parts
        .headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")))
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

pub struct AuthenticatedUser(pub UserProfile);

impl FromRequestParts<AppState> for AuthenticatedUser {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let token = extract_bearer_token(parts)
            .ok_or_else(|| ApiError::Unauthorized("缺少身份令牌".to_string()))?;
        let user = state.auth.verify_token(token)?;
        Ok(Self(user))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_sha256_matches_rfc4231_test_vectors() {
        // RFC 4231 Test Case 1
        let key1 = [0x0bu8; 20];
        let mac1 = hmac_sha256(&key1, b"Hi There");
        assert_eq!(
            hex_encode(&mac1),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );

        // RFC 4231 Test Case 2
        let mac2 = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex_encode(&mac2),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn trust_assertion_issue_verify_expiry_and_cross_key_rejection() {
        let auth = AuthConfig::new("secret-key-alpha-0123456789".to_string(), 24);
        let other_auth = AuthConfig::new("secret-key-beta-9876543210".to_string(), 24);
        let user = UserProfile {
            user_id: "uid-alice-001".to_string(),
            account: "alice@example.com".to_string(),
            display_name: "Alice".to_string(),
        };
        let spki = "spki-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let now = Utc::now();

        let assertion = auth
            .issue_trust_assertion_at(&user, "mac-ctrl-1", spki, Some("win-host-2"), now, 120)
            .expect("issue trust assertion");
        assert_eq!(assertion.account_id, user.user_id);
        assert_eq!(assertion.account_hash, compute_account_hash(&user.user_id));
        assert_eq!(assertion.client_spki_sha256, spki);
        assert_eq!(assertion.target_device_id.as_deref(), Some("win-host-2"));

        // Valid within window
        auth.verify_trust_assertion(&assertion, spki, now + Duration::seconds(30))
            .expect("valid assertion must pass verification");

        // Empty / whitespace / malformed expected SPKI -> BadRequest
        assert!(matches!(
            auth.verify_trust_assertion(&assertion, "", now + Duration::seconds(30)),
            Err(ApiError::BadRequest(_))
        ));
        assert!(matches!(
            auth.verify_trust_assertion(&assertion, "   ", now + Duration::seconds(30)),
            Err(ApiError::BadRequest(_))
        ));
        assert!(matches!(
            auth.verify_trust_assertion(&assertion, "spki-", now + Duration::seconds(30)),
            Err(ApiError::BadRequest(_))
        ));
        assert!(matches!(
            auth.verify_trust_assertion(&assertion, "bad spki!", now + Duration::seconds(30)),
            Err(ApiError::BadRequest(_))
        ));

        // Mismatched SPKI -> Forbidden
        let err = auth
            .verify_trust_assertion(&assertion, "spki-other", now + Duration::seconds(30))
            .expect_err("mismatched SPKI must fail");
        assert!(matches!(err, ApiError::Forbidden(_)));

        // Expired -> Unauthorized
        let exp_err = auth
            .verify_trust_assertion(&assertion, spki, now + Duration::seconds(121))
            .expect_err("expired assertion must fail");
        assert!(matches!(exp_err, ApiError::Unauthorized(_)));

        // Different server signing key -> Unauthorized
        let key_err = other_auth
            .verify_trust_assertion(&assertion, spki, now + Duration::seconds(30))
            .expect_err("wrong signing key must fail");
        assert!(matches!(key_err, ApiError::Unauthorized(_)));

        // Tampered target_device_id -> Unauthorized
        let mut tampered = assertion.clone();
        tampered.target_device_id = Some("win-host-999".to_string());
        assert!(matches!(
            auth.verify_trust_assertion(&tampered, spki, now + Duration::seconds(30)),
            Err(ApiError::Unauthorized(_))
        ));
    }

    #[test]
    fn trust_assertion_signature_matches_proto_canonical_trust_assertion_bytes() {
        let auth = AuthConfig::new("shared-canonical-secret-0123456789".to_string(), 24);
        let user = UserProfile {
            user_id: "uid-canonical-001".to_string(),
            account: "canonical@example.com".to_string(),
            display_name: "Canonical".to_string(),
        };
        let spki = "spki-1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef";
        let now = DateTime::from_timestamp(1_760_000_000, 0).expect("timestamp");

        for target in [Some("win-host-42"), None] {
            let assertion = auth
                .issue_trust_assertion_at(&user, "mac-ctrl-9", spki, target, now, 180)
                .expect("issue trust assertion");

            let proto_canonical = linkpulse_proto::canonical_trust_assertion_bytes(&assertion);
            let expected_mac = hmac_sha256(&auth.assertion_signing_key, &proto_canonical);
            let expected_sig = format!(
                "{}{}",
                linkpulse_proto::TRUST_ASSERTION_SIG_PREFIX,
                hex_encode(&expected_mac)
            );
            assert_eq!(
                assertion.signature, expected_sig,
                "server signature must match linkpulse_proto::canonical_trust_assertion_bytes"
            );
            assert!(assertion
                .signature
                .starts_with(linkpulse_proto::TRUST_ASSERTION_SIG_PREFIX));
            auth.verify_trust_assertion(&assertion, spki, now + Duration::seconds(10))
                .expect("assertion signed with proto canonical bytes must verify");
        }
    }

    #[test]
    fn client_cert_pem_validation_and_x509_spki_extraction() {
        assert!(validate_client_cert_pem("").is_err());
        assert!(validate_client_cert_pem("not a pem").is_err());
        let dummy = "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----";
        assert!(validate_client_cert_pem(dummy).is_ok());
        assert_eq!(extract_cert_spki_sha256_if_valid_x509(dummy), None);
    }
}
