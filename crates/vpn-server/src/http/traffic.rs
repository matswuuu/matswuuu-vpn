use axum::extract::State as AxState;
use axum::routing::post;
use axum::{Json, Router};

use crate::api::TrafficCollected;

use super::auth::Caller;
use super::error::ApiResult;
use super::server::Shared;

/// Count the traffic of every node now: the server also does it every few minutes.
async fn collect_traffic(
    AxState(s): AxState<Shared>,
    caller: Caller,
) -> ApiResult<Json<TrafficCollected>> {
    caller.admin()?;
    let users = crate::traffic::collect(&s).await?;
    Ok(Json(TrafficCollected { users }))
}

pub(super) fn routes() -> Router<Shared> {
    Router::new().route("/traffic/collect", post(collect_traffic))
}
