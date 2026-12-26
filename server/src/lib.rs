pub mod auth;
pub mod db;
pub mod error;
pub mod routes;
pub mod ws;

use axum::{
    routing::{get, post},
    Router,
};
use tower_http::{
    cors::{Any, CorsLayer},
    trace::TraceLayer,
};

use crate::{auth::AuthConfig, db::Database, ws::SignalHub};

#[derive(Clone)]
pub struct AppState {
    pub db: Database,
    pub auth: AuthConfig,
    pub hub: SignalHub,
    pub qr_ttl_secs: i64,
    pub grant_ttl_secs: i64,
}

impl AppState {
    pub fn new(db: Database, jwt_secret: String) -> Self {
        Self {
            db,
            auth: AuthConfig::new(jwt_secret, 24 * 7),
            hub: SignalHub::default(),
            qr_ttl_secs: 180,
            grant_ttl_secs: 300,
        }
    }
}

pub fn build_router(state: AppState) -> Router {
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(Any)
        .allow_headers(Any);

    Router::new()
        .route("/health", get(routes::health))
        .route("/api/v1/auth/register", post(routes::register))
        .route("/api/v1/auth/login", post(routes::login))
        .route("/api/v1/auth/me", get(routes::me))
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
        .route("/ws/v1/signal", get(ws::ws_signal_handler))
        .layer(cors)
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}
