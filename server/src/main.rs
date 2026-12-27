use std::{net::SocketAddr, time::Duration};

use chrono::Utc;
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

    let env_secret = std::env::var("LINKPULSE_JWT_SECRET")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let jwt_secret = match env_secret {
        Some(secret) if secret.len() >= 16 => secret,
        Some(secret) => {
            tracing::warn!(
                "LINKPULSE_JWT_SECRET is shorter than 16 chars; set a strong secret in production"
            );
            secret
        }
        None => {
            tracing::info!(
                "LINKPULSE_JWT_SECRET not set; using persistent random secret stored in SQLite"
            );
            db.get_or_init_jwt_secret()
                .expect("failed to initialize persistent jwt secret")
        }
    };

    let cleanup_db = db.clone();
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(60));
        ticker.tick().await;
        loop {
            ticker.tick().await;
            let now = Utc::now();
            let qr_cutoff = now - chrono::Duration::seconds(60);
            if let Err(err) = cleanup_db.cleanup_expired_auth_records(qr_cutoff, now) {
                tracing::warn!(error = %err, "Background cleanup of expired auth records failed");
            }
        }
    });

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
