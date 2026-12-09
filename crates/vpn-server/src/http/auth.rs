use axum::extract::FromRequestParts;
use axum::http::header;
use axum::http::request::Parts;

use crate::state::AccountRecord;

use super::error::{ApiErr, ApiResult};
use super::server::Shared;
/// The account whose key the request carries.
pub struct Caller(pub(crate) AccountRecord);

impl Caller {
    pub(crate) fn admin(&self) -> ApiResult<()> {
        if self.0.admin {
            Ok(())
        } else {
            Err(ApiErr::forbidden(vpn_i18n::tr!(
                "this needs an admin account"
            )))
        }
    }

    /// Admins may act on any account, others only on their own.
    pub(crate) fn admin_or_self(&self, account: &str) -> ApiResult<()> {
        if self.0.admin || self.0.id == account {
            Ok(())
        } else {
            Err(ApiErr::forbidden(vpn_i18n::tr!(
                "admins only, or your own account"
            )))
        }
    }
}

impl FromRequestParts<Shared> for Caller {
    type Rejection = ApiErr;

    async fn from_request_parts(parts: &mut Parts, server: &Shared) -> ApiResult<Self> {
        let key = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(str::trim)
            .filter(|k| !k.is_empty())
            .ok_or_else(|| {
                ApiErr::unauthorized(vpn_i18n::tr!("missing API key (Authorization: Bearer ...)"))
            })?
            .to_string();
        server
            .read(|s| s.account_by_key(&key).cloned())
            .await?
            .map(Caller)
            .ok_or_else(|| ApiErr::unauthorized(vpn_i18n::tr!("unknown API key")))
    }
}
