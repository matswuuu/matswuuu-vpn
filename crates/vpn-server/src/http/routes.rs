use axum::http::header;
use axum::routing::get;
use axum::Router;

use crate::api::{API_PREFIX, SUBSCRIPTION_PREFIX};

use super::server::Shared;
use super::subscription::subscription;

pub fn router(server: Shared) -> Router {
    let api = Router::new()
        .merge(super::subscription::routes())
        .merge(super::nodes::routes())
        .merge(super::protocols::routes())
        .merge(super::users::routes())
        .merge(super::accounts::routes())
        .merge(super::connectors::routes())
        .merge(super::local_connectors::routes())
        .merge(super::traffic::routes())
        .merge(crate::routing::routes())
        .merge(crate::cloud::routes::routes())
        .merge(crate::pool::routes())
        .merge(crate::cloud::dns::routes::routes())
        // A server that moved away changes nothing: only reads and /migration get through.
        .route_layer(axum::middleware::from_fn_with_state(
            server.clone(),
            crate::migration::refuse_changes_once_moving,
        ))
        .merge(crate::migration::routes())
        // Nothing changes while the server restarts into a new version.
        .route_layer(axum::middleware::from_fn_with_state(
            server.clone(),
            crate::update::refuse_changes_while_restarting,
        ))
        .merge(crate::update::routes())
        .fallback(|| async { super::error::ApiErr::not_found("endpoint") });
    Router::new()
        .nest(API_PREFIX, api)
        .merge(subscription_routes())
        .layer(axum::middleware::from_fn(in_callers_language))
        .with_state(server)
}
/// Answers a request in the language its `Accept-Language` asks for (the app sends its own);
/// English without one.
async fn in_callers_language(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let locale = request
        .headers()
        .get(header::ACCEPT_LANGUAGE)
        .and_then(|v| v.to_str().ok())
        .map_or_default(vpn_i18n::Locale::from_accept_language);
    vpn_i18n::scope(locale, next.run(request)).await
}

/// Only the subscription endpoint, for the plain-HTTP listener.
pub fn subscription_router(server: Shared) -> Router {
    subscription_routes()
        .layer(axum::middleware::from_fn(in_callers_language))
        .with_state(server)
}

fn subscription_routes() -> Router<Shared> {
    Router::new().route(
        &format!("{SUBSCRIPTION_PREFIX}/{{token}}"),
        get(subscription),
    )
}
