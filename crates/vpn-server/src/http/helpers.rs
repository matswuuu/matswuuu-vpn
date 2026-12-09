use crate::api::valid_user_name;
use crate::state;

use super::error::{ApiErr, ApiResult};
/// `s` trimmed, or `None` if nothing is left.
pub(super) fn trimmed(s: Option<String>) -> Option<String> {
    state::trimmed(s.as_deref()).map(str::to_string)
}

/// Refuse a name [`valid_user_name`] rejects; `what` names it in the message.
pub(super) fn check_name(what: &str, name: &str) -> ApiResult<()> {
    if valid_user_name(name) {
        Ok(())
    } else {
        let what = match what {
            "account" => vpn_i18n::tr!("account"),
            "user" => vpn_i18n::tr!("user"),
            other => other.to_string(),
        };
        Err(ApiErr::bad_request(vpn_i18n::tr!(
            "{what} names use {USER_NAME_CHARS}",
            USER_NAME_CHARS = vpn_i18n::tr!("letters, digits, '.', '_', '@' and '-'")
        )))
    }
}

pub(crate) fn sorted_unique(mut ids: Vec<String>) -> Vec<String> {
    ids.sort();
    ids.dedup();
    ids
}
