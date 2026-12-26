use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use axum::{
    extract::FromRequestParts,
    http::{header::AUTHORIZATION, request::Parts},
};
use chrono::{Duration, Utc};
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use linkpulse_proto::{AuthResponse, UserProfile};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{error::ApiError, AppState};

#[derive(Clone)]
pub struct AuthConfig {
    jwt_secret: String,
    token_ttl_hours: i64,
}

impl AuthConfig {
    pub fn new(jwt_secret: String, token_ttl_hours: i64) -> Self {
        Self {
            jwt_secret,
            token_ttl_hours,
        }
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
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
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
