use std::collections::BTreeSet;

use axum::extract::{Path, State as AxState};
use axum::http::StatusCode;
use axum::routing::{get, put};
use axum::{Json, Router};
use vpn_api::routing::{exit_outbound, normalize_country, RoutingPlan};

use crate::api::{
    LocalConnector, LocalConnectorMode, LocalConnectorSpec, LocalSplitDefault, LocalSplitSpec,
    ProtocolUser,
};
use crate::secrets;
use crate::state::State;

use super::auth::Caller;
use super::error::{ApiErr, ApiResult, OrNotFound};
use super::server::Shared;

/// Longest local connector name, in characters.
const MAX_NAME: usize = LocalConnector::MAX_NAME;

/// The caller's local connectors, oldest first. Admins too only get their own.
async fn list_local_connectors(
    AxState(s): AxState<Shared>,
    Caller(c): Caller,
) -> ApiResult<Json<Vec<LocalConnector>>> {
    let connectors = s
        .read(|st| st.local_connectors_of(&c.id).cloned().collect())
        .await?;
    Ok(Json(connectors))
}

/// Add a local connector of the caller's.
async fn create_local_connector(
    AxState(s): AxState<Shared>,
    Caller(c): Caller,
    Json(spec): Json<LocalConnectorSpec>,
) -> ApiResult<(StatusCode, Json<LocalConnector>)> {
    let connector = s
        .mutate(|st| {
            let (name, mode) = check_spec(st, &c.id, spec)?;
            let connector = LocalConnector {
                id: secrets::new_id(),
                account: c.id.clone(),
                name,
                mode,
            };
            st.local_connectors.push(connector.clone());
            Ok(connector)
        })
        .await?;
    Ok((StatusCode::CREATED, Json(connector)))
}

/// Replace the name and mode of one of the caller's local connectors. Anyone else's is not
/// found.
async fn update_local_connector(
    AxState(s): AxState<Shared>,
    Caller(c): Caller,
    Path(id): Path<String>,
    Json(spec): Json<LocalConnectorSpec>,
) -> ApiResult<Json<LocalConnector>> {
    let connector = s
        .mutate(|st| {
            let index = st
                .local_connectors
                .iter()
                .position(|l| l.id == id && l.account == c.id)
                .or_404("local connector")?;
            let (name, mode) = check_spec(st, &c.id, spec)?;
            let connector = &mut st.local_connectors[index];
            connector.name = name;
            connector.mode = mode;
            Ok(connector.clone())
        })
        .await?;
    Ok(Json(connector))
}

/// Delete one of the caller's local connectors. Anyone else's is not found.
async fn delete_local_connector(
    AxState(s): AxState<Shared>,
    Caller(c): Caller,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    s.mutate(|st| {
        let before = st.local_connectors.len();
        st.local_connectors
            .retain(|l| !(l.id == id && l.account == c.id));
        if st.local_connectors.len() == before {
            return Err(ApiErr::not_found("local connector"));
        }
        Ok(())
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Check `spec` for a local connector of `account`: its name and mode, normalized.
fn check_spec(
    st: &State,
    account: &str,
    spec: LocalConnectorSpec,
) -> ApiResult<(String, LocalConnectorMode)> {
    let name = spec.name.trim().to_string();
    if name.is_empty() || name.chars().count() > MAX_NAME || name.chars().any(char::is_control) {
        return Err(ApiErr::bad_request(vpn_i18n::tr!(
            "a local connector's name has 1-{MAX_NAME} characters, none of them control \
             characters"
        )));
    }
    let mode = match spec.mode {
        LocalConnectorMode::Simple { user } => {
            own_user(st, account, &user)?;
            LocalConnectorMode::Simple { user }
        }
        LocalConnectorMode::Split(split) => {
            LocalConnectorMode::Split(check_split(st, account, split)?)
        }
    };
    Ok((name, mode))
}

/// Protocol user `id` if it is `account`'s. Anyone else's is as unknown as a missing one.
fn own_user<'a>(st: &'a State, account: &str, id: &str) -> ApiResult<&'a ProtocolUser> {
    st.user(id)
        .filter(|u| u.owned_by(account))
        .ok_or_else(|| ApiErr::bad_request(vpn_i18n::tr!("you have no protocol user {id:?}")))
}

/// Check a split connector of `account`, as split routing checks a [`crate::api::RoutingSpec`]:
/// countries normalized, services, DNS and site lists as [`RoutingPlan::validate`] wants them.
fn check_split(st: &State, account: &str, mut split: LocalSplitSpec) -> ApiResult<LocalSplitSpec> {
    if split.exits.is_empty() {
        return Err(ApiErr::bad_request(vpn_i18n::tr!(
            "a split connector needs at least one exit"
        )));
    }
    let mut seen = BTreeSet::new();
    for id in &split.exits {
        if !seen.insert(id.as_str()) {
            return Err(ApiErr::bad_request(vpn_i18n::tr!(
                "exit {id:?} is listed twice"
            )));
        }
        let user = own_user(st, account, id)?;
        // The device's sing-box connects to it as an entry node's would.
        exit_outbound(&user.config, "exit-check").map_err(|e| {
            ApiErr::bad_request(vpn_i18n::tr!("exit {}: {e}", exit_label(st, user)))
        })?;
    }
    match &mut split.default {
        LocalSplitDefault::Auto => {}
        LocalSplitDefault::User(id) => {
            if !split.exits.contains(id) {
                return Err(ApiErr::bad_request(vpn_i18n::tr!(
                    "the default exit {id:?} is not one of the exits"
                )));
            }
        }
        LocalSplitDefault::Country(code) => *code = country(code)?,
    }
    for service in &mut split.services {
        for code in &mut service.countries {
            *code = country(code)?;
        }
    }
    if split
        .blocked_in_region
        .target
        .take()
        .is_some_and(|t| !t.trim().is_empty())
    {
        return Err(ApiErr::bad_request(vpn_i18n::tr!(
            "blocked_in_region.target must be empty: blocked sites go to the default exit"
        )));
    }
    // The exits are checked above; the rest as on an entry node.
    RoutingPlan {
        exits: Vec::new(),
        default: vpn_api::routing::DefaultExit::Auto,
        services: split.services.clone(),
        dns: split.dns.clone(),
        blocked_in_region: split.blocked_in_region.clone(),
        available_only_inside: split.available_only_inside.clone(),
        region_gateway: None,
    }
    .validate()
    .map_err(|e| ApiErr::bad_request(e.to_string()))?;
    Ok(split)
}

/// `code` as an upper-case ISO 3166-1 alpha-2 code.
fn country(code: &str) -> ApiResult<String> {
    normalize_country(code).map_err(|e| ApiErr::bad_request(e.to_string()))
}

/// How errors name `user` as an exit: `node (protocol)`, or its id if those are gone.
fn exit_label(st: &State, user: &ProtocolUser) -> String {
    st.node(&user.node)
        .and_then(|n| {
            Some(format!(
                "{} ({})",
                n.name,
                n.protocol(&user.protocol)?.label()
            ))
        })
        .unwrap_or_else(|| user.id.clone())
}

pub(super) fn routes() -> Router<Shared> {
    Router::new()
        .route(
            "/local-connectors",
            get(list_local_connectors).post(create_local_connector),
        )
        .route(
            "/local-connectors/{id}",
            put(update_local_connector).delete(delete_local_connector),
        )
}

#[cfg(test)]
mod tests {
    use vpn_api::naiveproxy::NaiveProxyClientConfig;
    use vpn_api::{AddUserResponse, ClientSecurity, InboundProtocol, Transport, XrayClientConfig};

    use super::*;
    use crate::api::{NodeProtocol, ServiceRule};
    use crate::state::{AccountRecord, NodeRecord};

    fn xray(name: &str) -> AddUserResponse {
        AddUserResponse::Xray(XrayClientConfig {
            name: name.into(),
            inbound: "main".into(),
            inbound_protocol: InboundProtocol::Vless,
            transport: Transport::Tcp,
            security: ClientSecurity::None,
            address: "203.0.113.10".into(),
            port: 443,
            secret: "11111111-2222-3333-4444-555555555555".into(),
            flow: None,
            remark: name.into(),
        })
    }

    fn naive(name: &str) -> AddUserResponse {
        AddUserResponse::NaiveProxy(NaiveProxyClientConfig {
            name: name.into(),
            username: name.into(),
            password: "secret".into(),
            address: "203.0.113.10".into(),
            port: 443,
            remark: name.into(),
            quic: false,
        })
    }

    fn user(id: &str, protocol: &str, account: &str, config: AddUserResponse) -> ProtocolUser {
        ProtocolUser {
            id: id.into(),
            node: "n".into(),
            protocol: protocol.into(),
            name: account.into(),
            account: Some(account.into()),
            config,
            usage: 0,
        }
    }

    /// Accounts `alice` and `bob` on node `n` (xray `x`, NaiveProxy `v`): alice has users `a1`
    /// and `a2` (xray) and `an` (naive), bob has `b1`.
    fn state() -> State {
        let mut st = State::default();
        for name in ["alice", "bob"] {
            let (account, _) = AccountRecord::new(name, false, vec!["n".into()]);
            st.accounts.push(AccountRecord {
                id: name.into(),
                ..account
            });
        }
        let protocol = |id: &str, protocol| NodeProtocol {
            id: id.into(),
            protocol,
            instance: None,
            config_path: None,
        };
        st.nodes.push(NodeRecord {
            protocols: vec![
                protocol("x", vpn_api::Protocol::Xray),
                protocol("v", vpn_api::Protocol::NaiveProxy),
            ],
            ..NodeRecord::test_ssh("203.0.113.10")
        });
        st.users = vec![
            user("a1", "x", "alice", xray("alice")),
            user("a2", "x", "alice", xray("alice")),
            user("an", "v", "alice", naive("alice")),
            user("b1", "x", "bob", xray("bob")),
        ];
        st
    }

    fn spec(name: &str, mode: LocalConnectorMode) -> LocalConnectorSpec {
        LocalConnectorSpec {
            name: name.into(),
            mode,
        }
    }

    fn simple(user: &str) -> LocalConnectorMode {
        LocalConnectorMode::Simple { user: user.into() }
    }

    fn split(exits: &[&str]) -> LocalSplitSpec {
        LocalSplitSpec {
            exits: exits.iter().map(|e| (*e).to_string()).collect(),
            ..LocalSplitSpec::default()
        }
    }

    fn check(st: &State, spec: LocalConnectorSpec) -> Result<(String, LocalConnectorMode), String> {
        check_spec(st, "alice", spec).map_err(|e| e.body.message)
    }

    #[test]
    fn names_are_trimmed_and_bounded() {
        let st = state();
        let (name, _) = check(&st, spec("  Phone ", simple("a1"))).unwrap();
        assert_eq!(name, "Phone");
        assert!(check(&st, spec(&"я".repeat(64), simple("a1"))).is_ok());
        for bad in ["", "   ", "a\tb", &"x".repeat(65)] {
            assert!(check(&st, spec(bad, simple("a1"))).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn simple_connectors_use_ones_own_user() {
        let st = state();
        // Any protocol will do, NaiveProxy too: it runs its own core.
        assert!(check(&st, spec("p", simple("an"))).is_ok());
        let err = check(&st, spec("p", simple("b1"))).unwrap_err();
        assert_eq!(err, "you have no protocol user \"b1\"");
        assert_eq!(
            check(&st, spec("p", simple("nope"))).unwrap_err(),
            "you have no protocol user \"nope\""
        );
    }

    #[test]
    fn split_exits_are_ones_own_sing_box_exits() {
        let st = state();
        let mode = |s: LocalSplitSpec| spec("s", LocalConnectorMode::Split(s));
        assert!(check(&st, mode(split(&["a1", "a2"]))).is_ok());
        assert!(check(&st, mode(split(&[]))).is_err());
        assert!(check(&st, mode(split(&["a1", "a1"])))
            .unwrap_err()
            .contains("twice"));
        assert!(check(&st, mode(split(&["a1", "b1"]))).is_err());
        let err = check(&st, mode(split(&["a1", "an"]))).unwrap_err();
        assert!(err.starts_with("exit vps (naiveproxy): "), "{err}");

        let mut s = split(&["a1"]);
        s.default = LocalSplitDefault::User("a2".into());
        assert!(check(&st, mode(s.clone())).is_err());
        s.default = LocalSplitDefault::User("a1".into());
        assert!(check(&st, mode(s.clone())).is_ok());
        s.default = LocalSplitDefault::Country("nl".into());
        s.services = vec![ServiceRule {
            geosite: vec!["openai".into()],
            countries: vec!["us".into(), "De".into()],
        }];
        let (_, LocalConnectorMode::Split(stored)) = check(&st, mode(s.clone())).unwrap() else {
            panic!("not split")
        };
        assert_eq!(stored.default, LocalSplitDefault::Country("NL".into()));
        assert_eq!(stored.services[0].countries, ["US", "DE"]);

        let mut bad = s.clone();
        bad.default = LocalSplitDefault::Country("Netherlands".into());
        assert!(check(&st, mode(bad)).is_err());
        let mut bad = s.clone();
        bad.services[0].geosite = vec!["open ai".into()];
        assert!(check(&st, mode(bad)).is_err());
        let mut bad = s.clone();
        bad.services[0].geosite.clear();
        assert!(check(&st, mode(bad)).is_err());
        let mut bad = s.clone();
        bad.dns.remote = "dns.example.com".into();
        assert!(check(&st, mode(bad)).is_err());
        let mut bad = s.clone();
        bad.blocked_in_region.target = Some("exit-a".into());
        assert!(check(&st, mode(bad)).is_err());
        // An empty target is no target.
        let mut ok = s;
        ok.blocked_in_region.target = Some(" ".into());
        let (_, LocalConnectorMode::Split(stored)) = check(&st, mode(ok)).unwrap() else {
            panic!("not split")
        };
        assert_eq!(stored.blocked_in_region.target, None);
    }

    #[test]
    fn subscriptions_get_direct_connectors_once() {
        let mut st = state();
        st.users.push(ProtocolUser {
            account: None,
            ..user("x0", "x", "routing", xray("routing"))
        });
        // bob already connects through his one.
        st.local_connectors.push(LocalConnector {
            id: "mine".into(),
            account: "bob".into(),
            name: "Mine".into(),
            mode: simple("b1"),
        });
        assert!(st.add_direct_connectors());
        let of = |st: &State, account: &str| -> Vec<(String, LocalConnectorMode)> {
            st.local_connectors_of(account)
                .map(|c| (c.name.clone(), c.mode.clone()))
                .collect()
        };
        assert_eq!(
            of(&st, "alice"),
            [
                ("vps".to_string(), simple("a1")),
                ("vps (xray)".to_string(), simple("a2")),
                ("vps (naiveproxy)".to_string(), simple("an")),
            ]
        );
        assert_eq!(of(&st, "bob"), [("Mine".to_string(), simple("b1"))]);
        // Users of no account (split routing's exits) get none.
        assert_eq!(st.local_connectors.len(), 4);

        // Deleted ones stay deleted.
        st.local_connectors.retain(|c| c.account != "alice");
        assert!(!st.add_direct_connectors());
        assert_eq!(of(&st, "alice"), []);

        // A new subscription gets its own.
        st.users.push(user("a3", "x", "alice", xray("alice")));
        st.add_direct_connector("a3");
        st.add_direct_connector("a3");
        assert_eq!(of(&st, "alice"), [("vps".to_string(), simple("a3"))]);
    }

    #[test]
    fn connectors_lose_what_is_gone() {
        let mut st = state();
        let connector = |id: &str, account: &str, mode| LocalConnector {
            id: id.into(),
            account: account.into(),
            name: id.into(),
            mode,
        };
        let mut two = split(&["a1", "a2"]);
        two.default = LocalSplitDefault::User("a1".into());
        st.local_connectors = vec![
            connector("simple", "alice", simple("a1")),
            connector("split", "alice", LocalConnectorMode::Split(two)),
            connector("only", "alice", LocalConnectorMode::Split(split(&["a1"]))),
            connector("bob", "bob", simple("b1")),
            // Someone else's user is as good as gone.
            connector("stolen", "alice", simple("b1")),
        ];
        st.prune_local_connectors();
        assert_eq!(st.local_connectors.len(), 4);

        st.forget_user("a1");
        st.prune_local_connectors();
        let names: Vec<&str> = st
            .local_connectors
            .iter()
            .map(|c| c.name.as_str())
            .collect();
        assert_eq!(names, ["split", "bob"]);
        let LocalConnectorMode::Split(left) = &st.local_connectors[0].mode else {
            panic!("not split")
        };
        assert_eq!(left.exits, ["a2"]);
        assert_eq!(left.default, LocalSplitDefault::Auto);

        // A deleted account's go with it.
        st.accounts.retain(|a| a.id != "bob");
        st.prune_local_connectors();
        assert_eq!(st.local_connectors_of("bob").count(), 0);
        assert_eq!(st.local_connectors_of("alice").count(), 1);
        st.remove_node("n");
        st.prune_local_connectors();
        assert!(st.local_connectors.is_empty());
    }
}
