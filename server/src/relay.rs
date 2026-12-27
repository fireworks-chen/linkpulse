use axum::Router;

use crate::AppState;

/// P4 cross-network candidate signaling and SPKI-bound business-bus relay ticket endpoints.
/// Implemented in Wave 2 by `w2-server-p4`.
pub fn routes() -> Router<AppState> {
    Router::new()
}
