use axum::Router;

use crate::AppState;

/// P4 remote-assist endpoints (9-digit identity, expiring assist tickets, redeem & revoke).
/// Implemented in Wave 2 by `w2-server-p4`.
pub fn routes() -> Router<AppState> {
    Router::new()
}
