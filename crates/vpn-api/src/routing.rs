//! Split routing through several exits on a sing-box entry node (see
//! [`vpn_core::backend::singbox::routing`] for what the generated config looks like): the
//! pieces front ends need to turn the exits they know about into a [`RoutingPlan`].

use serde_json::Value;

pub use vpn_core::backend::country::{detect as detect_country, normalize as normalize_country};
pub use vpn_core::backend::region_constants::{REGION_GEOIP, REGION_GEOSITE};
pub use vpn_core::backend::singbox::routing::{
    apply, exit_tag, final_tag, is_generated_tag, BlockedInRegion, DefaultExit, DnsSettings,
    ExitOutbound, RoutingExit, RoutingPlan, ServiceRule, AUTO_TAG, COUNTRY_PREFIX, DNS_DIRECT,
    DNS_REMOTE, EXIT_PREFIX, REGION_DOMAIN_SUFFIXES,
};
use vpn_core::backend::singbox::SingBoxClientConfig;
use vpn_i18n::tr;

use crate::{AddUserResponse, ApiError, BackendError};

/// The sing-box outbound an entry uses to connect to an exit as the protocol user `config`,
/// tagged `tag`. xray users are converted (XHTTP ones need the entry to run
/// sing-box-extended, which the installer puts there); AmneziaWG users become a `wireguard`
/// endpoint with sing-box-extended's `amnezia` options (which [`RoutingPlan`] puts in
/// `endpoints`); naive users need a sing-box built with cronet, which the entry's isn't.
pub fn exit_outbound(config: &AddUserResponse, tag: &str) -> Result<Value, ApiError> {
    Ok(match config {
        AddUserResponse::SingBox(c) if c.credentials.needs_naive_outbound() => {
            return Err(BackendError::Unsupported(tr!(
                "a naive user can't be a sing-box exit: the entry's sing-box has no naive \
                 outbound; use another inbound of the exit"
            ))
            .into());
        }
        AddUserResponse::SingBox(c) => c.try_outbound(tag)?,
        AddUserResponse::Xray(c) => SingBoxClientConfig::from_xray(c)?.try_outbound(tag)?,
        AddUserResponse::AmneziaWg(c) => c.singbox_endpoint(tag)?,
        AddUserResponse::NaiveProxy(_) => {
            return Err(BackendError::Unsupported(tr!(
                "a naive user can't be a sing-box exit; use an xray or sing-box protocol"
            ))
            .into());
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
/// routing then keeps the exit's secrets instead of issuing new ones. A `wireguard` endpoint
/// (an AmneziaWG exit) names its server in its peer.
pub fn reusable_outbound(existing: &[Value], tag: &str, server: &str) -> Option<Value> {
    existing
        .iter()
        .find(|o| {
            let address = o
                .get("server")
                .or_else(|| o.pointer("/peers/0/address"))
                .and_then(Value::as_str);
            o.get("tag").and_then(Value::as_str) == Some(tag) && address == Some(server)
        })
        .cloned()
}

/// The REALITY server name of each exit outbound in `plan` that has one, as `(tag, name)`.
/// Unlike a TLS exit's own host, such a name belongs to a public site the entry can open
/// directly, so a name that doesn't get through from the entry (blocked by SNI there) means
/// the entry can't reach the exit; see [`crate::reality_discovery::unreachable`].
pub fn reality_server_names(plan: &RoutingPlan) -> Vec<(String, String)> {
    plan.exits
        .iter()
        .filter_map(|exit| {
            let ExitOutbound::Outbound(outbound) = &exit.outbound else {
                return None;
            };
            let tls = outbound.get("tls")?;
            if tls.pointer("/reality/enabled").and_then(Value::as_bool) != Some(true) {
                return None;
            }
            let name = tls.get("server_name").and_then(Value::as_str)?;
            Some((exit.tag.clone(), name.to_string()))
        })
        .collect()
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
        let endpoint = [json!({
            "type": "wireguard", "tag": "exit-b",
            "peers": [{ "address": "b.example.com", "port": 51820 }]
        })];
        assert!(reusable_outbound(&endpoint, "exit-b", "b.example.com").is_some());
        assert!(reusable_outbound(&endpoint, "exit-b", "c.example.com").is_none());
    }

    #[test]
    fn reality_server_names_of_exits() {
        let exit = |tag: &str, outbound: ExitOutbound| RoutingExit {
            tag: tag.into(),
            country: Some("DE".into()),
            outbound,
        };
        let plan = RoutingPlan {
            exits: vec![
                exit(
                    "exit-reality",
                    ExitOutbound::Outbound(json!({ "tls": {
                        "enabled": true,
                        "server_name": "www.speedtest.net",
                        "reality": { "enabled": true, "public_key": "k" }
                    }})),
                ),
                exit(
                    "exit-tls",
                    ExitOutbound::Outbound(
                        json!({ "tls": { "enabled": true, "server_name": "vpn.example.com" } }),
                    ),
                ),
                exit(
                    "exit-plain",
                    ExitOutbound::Outbound(json!({ "type": "shadowsocks" })),
                ),
                exit(
                    "exit-conn",
                    ExitOutbound::Existing("connector-x-out".into()),
                ),
            ],
            ..RoutingPlan::default()
        };
        assert_eq!(
            reality_server_names(&plan),
            vec![("exit-reality".to_string(), "www.speedtest.net".to_string())]
        );
    }
}
