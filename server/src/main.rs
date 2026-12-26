use std::net::SocketAddr;

use linkpulse_server::{build_router, db::Database, AppState};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "linkpulse_server=info,tower_http=info".into()),
        )
        .init();

    let bind_addr: SocketAddr = std::env::var("LINKPULSE_BIND_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8787".to_string())
        .parse()
        .expect("invalid LINKPULSE_BIND_ADDR (expected host:port)");

    let db_path = std::env::var("LINKPULSE_DB_PATH")
        .unwrap_or_else(|_| "./data/linkpulse.db".to_string());

    let db = Database::open(&db_path).expect("failed to initialize SQLite database");

    let jwt_secret = match std::env::var("LINKPULSE_JWT_SECRET") {
        Ok(secret) if secret.len() >= 16 => secret,
        Ok(secret) if !secret.is_empty() => {
            tracing::warn!(
                "LINKPULSE_JWT_SECRET is shorter than 16 chars; set a strong secret in production"
            );
            secret
        }
        _ => {
            tracing::info!(
                "LINKPULSE_JWT_SECRET not set; using persistent secret stored in SQLite"
            );
            db.get_or_init_jwt_secret()
                .expect("failed to initialize persistent jwt secret")
        }
    };

    let state = AppState::new(db, jwt_secret);
    let app = build_router(state);

    tracing::info!(%bind_addr, %db_path, "LinkPulse Control Server listening");

    let listener = tokio::net::TcpListener::bind(bind_addr)
        .await
        .expect("failed to bind control server port");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .expect("control server exited unexpectedly");
}
