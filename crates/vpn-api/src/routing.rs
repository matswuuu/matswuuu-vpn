//! Split routing through several exits on a sing-box entry node (see
//! [`vpn_core::backend::singbox::routing`] for what the generated config looks like): the
//! pieces front ends need to turn the exits they know about into a [`RoutingPlan`].

use serde_json::Value;

pub use vpn_core::backend::country::{detect as detect_country, normalize as normalize_country};
pub use vpn_core::backend::singbox::routing::{
    exit_tag, final_tag, is_generated_tag, DefaultExit, DnsSettings, ExitOutbound, RoutingExit,
    RoutingPlan, ServiceRule, AUTO_TAG, COUNTRY_PREFIX, DNS_DIRECT, DNS_REMOTE, EXIT_PREFIX,
    RU_DOMAIN_SUFFIXES,
};
use vpn_core::backend::singbox::SingBoxClientConfig;

use crate::{AddUserResponse, ApiError, BackendError};

/// The sing-box outbound an entry uses to connect to an exit as the protocol user `config`,
/// tagged `tag`. xray users are converted (XHTTP ones need the entry to run
/// sing-box-extended, which the installer puts there); AmneziaWG users have no sing-box
/// outbound.
pub fn exit_outbound(config: &AddUserResponse, tag: &str) -> Result<Value, ApiError> {
    Ok(match config {
        AddUserResponse::SingBox(c) => c.outbound(tag),
        AddUserResponse::Xray(c) => SingBoxClientConfig::from_xray(c)?.outbound(tag),
        AddUserResponse::AmneziaWg(_) => {
            return Err(BackendError::Unsupported(
                "an AmneziaWG user can't be a sing-box exit; use an xray or sing-box protocol"
                    .into(),
            )
            .into())
        }
    })
}

/// `s` with what tags and user names don't allow replaced by `-`, at most `max` characters,
/// never empty.
pub fn slug(s: &str, max: usize) -> String {
    let mut out: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .take(max)
        .collect();
    while out.ends_with('-') && out.len() > 1 {
        out.pop();
    }
    if out.trim_matches('-').is_empty() {
        out = "x".into();
    }
    out
}

/// Name of the protocol user an exit node gets for the entry called `entry`: `exit-<entry>`.
/// It names the user on the exit, so the exit's admin can tell where it is used.
pub fn exit_user_name(entry: &str) -> String {
    format!("exit-{}", slug(entry, 59))
}

/// The outbound in `existing` (the entry's current exits) to keep for `tag`: same tag and the
/// same server, so the user it connects as is presumably still there. Re-running split
/// routing then keeps the exit's secrets instead of issuing new ones.
pub fn reusable_outbound(existing: &[Value], tag: &str, server: &str) -> Option<Value> {
    existing
        .iter()
        .find(|o| {
            o.get("tag").and_then(Value::as_str) == Some(tag)
                && o.get("server").and_then(Value::as_str) == Some(server)
        })
        .cloned()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn slug_and_user_names() {
        assert_eq!(slug("vps b (NL)", 64), "vps-b--NL");
        assert_eq!(slug("~~~", 64), "x");
        assert_eq!(slug("abcdef", 3), "abc");
        assert_eq!(exit_user_name("entry.ru"), "exit-entry.ru");
        assert!(crate::is_valid_user_name(&exit_user_name(&"я".repeat(80))));
    }

    #[test]
    fn reuse_needs_the_same_tag_and_server() {
        let existing =
            [json!({ "type": "vless", "tag": "exit-b", "server": "b.example.com", "uuid": "u" })];
        assert!(reusable_outbound(&existing, "exit-b", "b.example.com").is_some());
        assert!(reusable_outbound(&existing, "exit-b", "c.example.com").is_none());
        assert!(reusable_outbound(&existing, "exit-c", "b.example.com").is_none());
    }
}
