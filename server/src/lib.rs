pub mod assist;
pub mod auth;
pub mod db;
pub mod error;
pub mod partners;
pub mod relay;
pub mod routes;
pub mod ws;

use std::sync::{
    atomic::{AtomicI64, Ordering},
    Arc,
};

use axum::{
    http::{
        header::{AUTHORIZATION, CONTENT_TYPE},
        HeaderName, HeaderValue, Method, Request,
    },
    routing::{get, post},
    Router,
};
use chrono::{Duration, Utc};
use tower_http::{
    cors::{AllowOrigin, CorsLayer},
    trace::TraceLayer,
};

use crate::{
    auth::AuthConfig,
    db::Database,
    routes::{AuthRateLimiter, QR_POLL_TOKEN_HEADER},
    ws::SignalHub,
};

const CLEANUP_THROTTLE_SECS: i64 = 60;
const QR_EXPIRED_GRACE_SECS: i64 = 60;

#[derive(Clone)]
pub struct AppState {
    pub db: Database,
    pub auth: AuthConfig,
    pub hub: SignalHub,
    pub rate_limiter: AuthRateLimiter,
    pub qr_ttl_secs: i64,
    pub grant_ttl_secs: i64,
    last_cleanup_epoch: Arc<AtomicI64>,
}

impl AppState {
    pub fn new(db: Database, jwt_secret: String) -> Self {
        Self {
            db,
            auth: AuthConfig::new(jwt_secret, 24 * 7),
            hub: SignalHub::default(),
            rate_limiter: AuthRateLimiter::default(),
            qr_ttl_secs: 180,
            grant_ttl_secs: 300,
            last_cleanup_epoch: Arc::new(AtomicI64::new(0)),
        }
    }

    /// Opportunistically purges expired `qr_sessions` and expired/consumed `session_grants`
    /// at most once per [`CLEANUP_THROTTLE_SECS`].
    pub fn maybe_cleanup_expired_records(&self) {
        let now = Utc::now();
        let now_ts = now.timestamp();
        let last = self.last_cleanup_epoch.load(Ordering::Relaxed);
        if now_ts.saturating_sub(last) < CLEANUP_THROTTLE_SECS {
            return;
        }
        if self
            .last_cleanup_epoch
            .compare_exchange(last, now_ts, Ordering::SeqCst, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        let qr_cutoff = now - Duration::seconds(QR_EXPIRED_GRACE_SECS);
        if let Err(err) = self.db.cleanup_expired_auth_records(qr_cutoff, now) {
            tracing::warn!(error = %err, "Periodic cleanup of expired QR/grant records failed");
        }
    }
}

fn is_allowed_cors_origin(origin: &HeaderValue, extra_origins: &[String]) -> bool {
    let Ok(raw) = origin.to_str() else {
        return false;
    };
    let trimmed = raw.trim().trim_end_matches('/');
    if extra_origins.iter().any(|allowed| allowed == trimmed) {
        return true;
    }
    matches!(
        trimmed,
        "tauri://localhost" | "http://tauri.localhost" | "https://tauri.localhost"
    ) || trimmed == "http://localhost"
        || trimmed == "http://127.0.0.1"
        || trimmed.starts_with("http://localhost:")
        || trimmed.starts_with("http://127.0.0.1:")
}

pub fn build_router(state: AppState) -> Router {
    let extra_origins: Arc<Vec<String>> = Arc::new(
        std::env::var("LINKPULSE_CORS_ORIGINS")
            .unwrap_or_default()
            .split(',')
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty())
            .collect(),
    );
    let qr_header = HeaderName::from_static(QR_POLL_TOKEN_HEADER);
    let cors = CorsLayer::new()
        .allow_origin(AllowOrigin::predicate(move |origin, _| {
            is_allowed_cors_origin(origin, &extra_origins)
        }))
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([AUTHORIZATION, CONTENT_TYPE, qr_header.clone()])
        .expose_headers([qr_header]);

    // Sanitized HTTP tracing span: logs path only, NEVER query string (prevents `?token=` leaks).
    let trace_layer = TraceLayer::new_for_http().make_span_with(|request: &Request<_>| {
        tracing::info_span!(
            "http_request",
            method = %request.method(),
            path = %request.uri().path(),
            version = ?request.version(),
        )
    });

    Router::new()
        .route("/health", get(routes::health))
        .route("/api/v1/auth/register", post(routes::register))
        .route("/api/v1/auth/login", post(routes::login))
        .route("/api/v1/auth/me", get(routes::me))
        .route(
            "/api/v1/auth/trust-assertion",
            post(routes::issue_trust_assertion),
        )
        .route(
            "/api/v1/auth/trust-assertion/verify",
            post(routes::verify_trust_assertion),
        )
        .route("/api/v1/auth/qr", post(routes::create_qr_session))
        .route("/api/v1/auth/qr/{qr_id}", get(routes::poll_qr_session))
        .route(
            "/api/v1/auth/qr/{qr_id}/confirm",
            post(routes::confirm_qr_session),
        )
        .route("/api/v1/devices", get(routes::list_devices))
        .route("/api/v1/devices/{device_id}/wake", post(routes::wake_device))
        .route("/api/v1/sessions", post(routes::create_session))
        .route(
            "/api/v1/sessions/{session_id}/consume",
            post(routes::consume_session),
        )
        .route(
            "/api/v1/sessions/{session_id}/revoke",
            post(routes::revoke_session),
        )
        .route("/ws/v1/signal", get(ws::ws_signal_handler))
        .merge(assist::routes())
        .merge(partners::routes())
        .merge(relay::routes())
        .layer(cors)
        .layer(trace_layer)
        .with_state(state)
}
