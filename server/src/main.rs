use std::net::SocketAddr;

use axum::{
    extract::State,
    routing::{get, post},
    Json, Router,
};
use chrono::{Duration, Utc};
use linkpulse_proto::{DeviceInfo, SessionGrant, SessionRequest};
use serde::Serialize;
use tracing_subscriber::EnvFilter;
use uuid::Uuid;

#[derive(Clone, Default)]
struct AppState;

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    service: &'static str,
    version: &'static str,
}

async fn health() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        service: "linkpulse-control-server",
        version: env!("CARGO_PKG_VERSION"),
    })
}

async fn list_devices(State(_state): State<AppState>) -> Json<Vec<DeviceInfo>> {
    // Phase 1 replaces demo devices with authenticated SQLite/Postgres + WS live registry.
    Json(linkpulse_core::demo_devices())
}

async fn create_session(
    State(_state): State<AppState>,
    Json(req): Json<SessionRequest>,
) -> Json<SessionGrant> {
    let candidates = linkpulse_core::demo_devices()
        .into_iter()
        .find(|d| d.device_id == req.target_device_id)
        .map(|d| d.candidates)
        .unwrap_or_default();

    Json(SessionGrant {
        session_id: Uuid::new_v4(),
        target_device_id: req.target_device_id,
        token: format!("lp_stub_{}", Uuid::new_v4().simple()),
        expires_at: Utc::now() + Duration::minutes(5),
        candidates,
    })
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    let app = Router::new()
        .route("/health", get(health))
        .route("/api/v1/devices", get(list_devices))
        .route("/api/v1/sessions", post(create_session))
        .with_state(AppState);

    let addr = SocketAddr::from(([127, 0, 0, 1], 8787));
    tracing::info!(%addr, "LinkPulse Control Server listening (Phase 0 scaffold)");

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("failed to bind control server port");
    axum::serve(listener, app)
        .await
        .expect("control server exited unexpectedly");
}
