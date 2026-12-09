use axum::extract::{Path, State as AxState};
use axum::http::{header, HeaderValue};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;

use crate::api::{Me, ProtocolUser};

use super::auth::Caller;
use super::error::{ApiResult, OrNotFound};
use super::server::Shared;
async fn me(AxState(s): AxState<Shared>, Caller(c): Caller) -> ApiResult<Json<Me>> {
    Ok(Json(Me {
        account: s.account_view(&c),
        server: s.info().await?,
    }))
}

/// The account's links, base64-encoded one per line: the format v2rayNG, Hiddify, Nekobox,
/// Streisand and others import.
pub(super) async fn subscription(
    AxState(s): AxState<Shared>,
    Path(token): Path<String>,
) -> ApiResult<Response> {
    let (name, links) = s
        .read(|st| {
            let account = st.account_by_token(&token)?;
            // Over a limit, its links are not handed out (new ones are refused too).
            let links: Vec<String> = st
                .users_of(&account.id)
                .filter(|_| !account.limit_reached())
                .filter(|u| account.can_use(&u.node))
                .filter(|u| st.node(&u.node).is_none_or(|n| !n.limit_reached()))
                .map(ProtocolUser::link)
                .collect();
            Some((account.name.clone(), links))
        })
        .await?
        .or_404("subscription")?;
    let title = format!("base64:{}", STANDARD.encode(format!("vpn-server: {name}")));
    let mut response = STANDARD.encode(links.join("\n")).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert("profile-update-interval", HeaderValue::from_static("12"));
    if let Ok(title) = HeaderValue::from_str(&title) {
        headers.insert("profile-title", title);
    }
    Ok(response)
}

pub(super) fn routes() -> Router<Shared> {
    Router::new().route("/me", get(me))
}
