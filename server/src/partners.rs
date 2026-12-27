use axum::Router;

use crate::AppState;

/// P4 partner favorites and user-defined device remarks endpoints.
/// Implemented in Wave 2 by `w2-server-p4`.
pub fn routes() -> Router<AppState> {
    Router::new()
}
