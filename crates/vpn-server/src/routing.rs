//! Split routing of sing-box entries through exits on other nodes (see [`RoutingSpec`]).
//!
//! The server keeps each entry's [`Routing`]. Applying one makes sure every node exit has its
//! protocol user (and its node a country), builds the plan from what the state holds, and merges
//! it into the entry's config. Because the exits' credentials are stored protocol users, the
//! plan is the same every time until something changes, and the entry keeps its secrets.
//!
//! Whatever can change a plan (an exit node, protocol, user or connector forgotten, an exit
//! reinstalled, a country changed) calls [`reconcile_soon`]. It applies again, in the
//! background, the routings whose plan changed, and records on the routing why one failed.

use std::collections::BTreeSet;

use axum::extract::{Path, Query, State as AxState};
use axum::http::StatusCode;
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use vpn_api::amneziawg::AmneziaWgClientOptions;
use vpn_api::routing::{
    exit_outbound, exit_tag, exit_user_name, final_tag, normalize_country, reality_server_names,
    slug, DefaultExit, ExitOutbound, RoutingExit as PlanExit, RoutingPlan,
};
use vpn_api::singbox::SingBoxClientOptions;
use vpn_api::{AddUserRequest, Protocol, XrayClientOptions};

use crate::api::{
    Node, ProtocolUser, Routing, RoutingDefault, RoutingExit, RoutingExitSpec, RoutingSpec,
};
use crate::http::{protocol_of, sorted_unique, ApiErr, ApiResult, Caller, OrNotFound, Shared};
use crate::nodes;
use crate::secrets;
use crate::state::State;

pub fn routes() -> Router<Shared> {
    Router::new()
        .route("/routings", get(list))
        .route(
            "/nodes/{id}/protocols/{pid}/routing",
            put(set).delete(remove),
        )
        .route("/nodes/{id}/detect-country", post(detect_country))
}

/// The split routings this server keeps.
async fn list(AxState(s): AxState<Shared>, caller: Caller) -> ApiResult<Json<Vec<Routing>>> {
    caller.admin()?;
    Ok(Json(s.read(|st| st.routings.clone()).await?))
}

/// Set the split routing of a sing-box entry and apply it.
async fn set(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path((id, pid)): Path<(String, String)>,
    Json(mut spec): Json<RoutingSpec>,
) -> ApiResult<Json<Routing>> {
    caller.admin()?;
    for exit in &mut spec.exits {
        if let RoutingExitSpec::Connector {
            country: Some(code),
            ..
        } = exit
        {
            *code = normalize_country(code).map_err(|e| ApiErr::bad_request(e.to_string()))?;
        }
    }
    if let RoutingDefault::Country(code) = &mut spec.default {
        *code = normalize_country(code).map_err(|e| ApiErr::bad_request(e.to_string()))?;
    }
    Ok(Json(apply(&s, &id, &pid, spec, true).await?))
}

#[derive(Debug, Deserialize)]
struct RemoveQuery {
    /// Only forget it: the entry and the exits' users stay as they are.
    #[serde(default)]
    forget: bool,
}

/// Take the split routing off the entry, remove the exits' users from their nodes and forget
/// it; with `?forget=true` only forget it.
async fn remove(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path((id, pid)): Path<(String, String)>,
    Query(q): Query<RemoveQuery>,
) -> ApiResult<StatusCode> {
    caller.admin()?;
    let routing = s
        .read(|st| st.routing(&id, &pid).cloned())
        .await?
        .or_404("routing")?;
    if !q.forget {
        {
            let (_guard, node) = s.locked_node(&id).await?;
            let protocol = protocol_of(&node, &pid)?;
            // An empty plan removes what the last one added.
            s.on_node(&node, async |conn| {
                nodes::apply_routing(conn, &node, &protocol, &RoutingPlan::default()).await
            })
            .await?;
        }
        // Before forgetting it, so that trying again finishes the job.
        let users = s.read(|st| exit_users(st, &routing)).await?;
        s.revoke(users).await?;
    }
    s.mutate(|st| {
        st.routings.retain(|r| !(r.node == id && r.protocol == pid));
        Ok(())
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Ask the node which country it is in, from the node itself, and keep the answer.
async fn detect_country(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path(id): Path<String>,
) -> ApiResult<Json<Node>> {
    caller.admin()?;
    let view = {
        let (_guard, node) = s.locked_node(&id).await?;
        let code = s
            .on_node(&node, async |conn| nodes::detect_country(conn).await)
            .await?;
        s.mutate(|st| {
            let node = st.node_mut(&id).or_404("node")?;
            node.detected_country = Some(code);
            Ok(node.view(true))
        })
        .await?
    };
    reconcile_soon(&s, None);
    Ok(Json(view))
}

/// The protocol users `routing`'s node exits connect as.
fn exit_users(st: &State, routing: &Routing) -> Vec<ProtocolUser> {
    routing
        .exits
        .iter()
        .filter_map(|e| st.user(e.user.as_deref()?).cloned())
        .collect()
}

/// Check what `spec` refers to; the nodes to lock, sorted.
fn involved_nodes(st: &State, id: &str, pid: &str, spec: &RoutingSpec) -> ApiResult<Vec<String>> {
    let entry = st.node(id).or_404("node")?;
    if entry.protocol(pid).or_404("protocol")?.protocol != Protocol::SingBox {
        return Err(ApiErr::bad_request(vpn_i18n::tr!(
            "split routing needs a sing-box protocol as its entry",
        )));
    }
    let mut ids = vec![id.to_string()];
    for exit in &spec.exits {
        match exit {
            RoutingExitSpec::Node { node, protocol, .. } => {
                let n = st.node(node).ok_or_else(|| {
                    ApiErr::bad_request(vpn_i18n::tr!("exit node {node:?} not found"))
                })?;
                let p = n.protocol(protocol).ok_or_else(|| {
                    ApiErr::bad_request(vpn_i18n::tr!(
                        "node {:?} has no protocol {protocol:?}",
                        n.name
                    ))
                })?;
                if !matches!(
                    p.protocol,
                    Protocol::Xray | Protocol::SingBox | Protocol::AmneziaWg
                ) {
                    return Err(ApiErr::bad_request(vpn_i18n::tr!(
                        "{} on {:?} can't be an exit: only xray, sing-box and AmneziaWG can",
                        p.label(),
                        n.name
                    )));
                }
                if node == id && protocol == pid {
                    return Err(ApiErr::bad_request(vpn_i18n::tr!(
                        "the entry can't be its own exit"
                    )));
                }
                ids.push(node.clone());
            }
            RoutingExitSpec::Connector { connector, .. } => {
                let c = st
                    .connectors
                    .iter()
                    .find(|c| c.id == *connector)
                    .ok_or_else(|| {
                        ApiErr::bad_request(vpn_i18n::tr!("connector {connector:?} not found"))
                    })?;
                if c.a.node != id || c.a.protocol != pid {
                    return Err(ApiErr::bad_request(vpn_i18n::tr!(
                        "connector {:?} doesn't start at this entry",
                        c.name
                    )));
                }
            }
        }
    }
    Ok(sorted_unique(ids))
}

/// The user request that gives an exit its protocol user.
fn exit_user_request(
    protocol: Protocol,
    user: &str,
    inbound: Option<String>,
) -> ApiResult<AddUserRequest> {
    Ok(match protocol {
        Protocol::Xray => AddUserRequest::Xray {
            user: user.to_string(),
            options: XrayClientOptions {
                inbound_tag: inbound,
                ..Default::default()
            },
        },
        Protocol::SingBox => AddUserRequest::SingBox {
            user: user.to_string(),
            options: SingBoxClientOptions {
                inbound_tag: inbound,
                ..Default::default()
            },
        },
        // The entry connects as a full-tunnel peer (a sing-box-extended `wireguard` endpoint);
        // `inbound` doesn't apply, an AmneziaWG protocol is one interface.
        Protocol::AmneziaWg => AddUserRequest::AmneziaWg {
            user: user.to_string(),
            options: AmneziaWgClientOptions::default(),
        },
        // Its client is not a sing-box outbound.
        Protocol::NaiveProxy => {
            return Err(ApiErr::bad_request(vpn_i18n::tr!(
                "a NaiveProxy protocol can't be an exit",
            )));
        }
    })
}

/// Make sure every node exit has its protocol user and, if it can be found out, a country. The
/// user from the last application is kept (its secrets with it), else one with the usual name,
/// else one is added. Returns the user id for each exit (`None` for connectors).
async fn ensure_exits(
    s: &Shared,
    entry: &str,
    spec: &RoutingSpec,
    previous: Option<&Routing>,
    warnings: &mut Vec<String>,
) -> ApiResult<Vec<Option<String>>> {
    let entry_name = s
        .read(|st| st.node(entry).map(|n| n.name.clone()))
        .await?
        .or_404("node")?;
    let user_name = exit_user_name(&entry_name);
    let mut ids = Vec::new();
    for exit in &spec.exits {
        let RoutingExitSpec::Node {
            node,
            protocol,
            inbound,
        } = exit
        else {
            ids.push(None);
            continue;
        };
        let (record, proto, existing) = s
            .read(|st| {
                let n = st.node(node)?;
                let p = n.protocol(protocol)?.clone();
                let previous_id = previous
                    .and_then(|r| {
                        r.exits.iter().find(|e| {
                            e.node.as_deref() == Some(node)
                                && e.protocol.as_deref() == Some(protocol)
                        })
                    })
                    .and_then(|e| e.user.as_deref());
                let user = previous_id
                    .and_then(|u| st.user(u))
                    .filter(|u| u.node == *node && u.protocol == *protocol)
                    .or_else(|| st.user_named(node, protocol, &user_name))
                    .cloned();
                Some((n.clone(), p, user))
            })
            .await?
            .or_404("node")?;
        let needs_country = record.effective_country().is_none();
        if let (Some(user), false) = (&existing, needs_country) {
            ids.push(Some(user.id.clone()));
            continue;
        }
        let new_user = existing.is_none();
        let (user, country) = s
            .with_conn(&record, async |conn| {
                let user = if let Some(user) = existing {
                    user
                } else {
                    let request = exit_user_request(proto.protocol, &user_name, inbound.clone())?;
                    let config = nodes::add_user(conn, &record, &proto, &request)
                        .await
                        .map_err(|e| ApiErr::node(&record, e))?;
                    // Only keep a user the entry can connect as.
                    if let Err(e) = exit_outbound(&config, "exit-check") {
                        let _ = nodes::remove_user(conn, &record, &proto, &user_name).await;
                        return Err(ApiErr::bad_request(vpn_i18n::tr!(
                            "exit {} ({}): {e}",
                            record.name,
                            proto.label()
                        )));
                    }
                    ProtocolUser {
                        id: secrets::new_id(),
                        node: node.clone(),
                        protocol: protocol.clone(),
                        name: user_name.clone(),
                        account: None,
                        config,
                        usage: 0,
                    }
                };
                let country = if needs_country {
                    Some(nodes::detect_country(conn).await.map_err(|e| e.to_string()))
                } else {
                    None
                };
                Ok((user, country))
            })
            .await?;
        let detected = match country {
            Some(Ok(code)) => Some(code),
            Some(Err(e)) => {
                warnings.push(vpn_i18n::tr!(
                    "the country of {:?} is unknown ({e}); set it on the node",
                    record.name
                ));
                None
            }
            None => None,
        };
        let id = user.id.clone();
        s.mutate(|st| {
            if new_user {
                st.record_user(user);
            }
            if let (Some(code), Some(n)) = (detected, st.node_mut(node)) {
                n.detected_country = Some(code);
            }
            Ok(())
        })
        .await?;
        ids.push(Some(id));
    }
    Ok(ids)
}

/// A tag for the exit called `name` that no other exit has.
fn unique_tag(taken: &mut BTreeSet<String>, name: &str) -> String {
    let mut base = slug(name, 40);
    // `exit-auto` and `exit-country-*` are the groups'.
    if base == "auto" || base.starts_with("country-") {
        base = format!("{base}-node");
    }
    let mut tag = exit_tag(&base);
    let mut n = 2;
    while taken.contains(&tag) {
        tag = exit_tag(&format!("{base}-{n}"));
        n += 1;
    }
    taken.insert(tag.clone());
    tag
}

/// The plan for `spec` from what the state holds, with the exits as applied. `users` are the
/// node exits' user ids (see [`ensure_exits`]). Connector exits are left out with
/// `without_connectors`: reinstalling the entry drops their outbounds.
pub(crate) fn build_plan(
    st: &State,
    spec: &RoutingSpec,
    users: &[Option<String>],
    without_connectors: bool,
    warnings: &mut Vec<String>,
) -> ApiResult<(RoutingPlan, Vec<RoutingExit>)> {
    let mut taken = BTreeSet::new();
    let mut exits = Vec::new();
    let mut views = Vec::new();
    for (exit, user) in spec.exits.iter().zip(users) {
        match exit {
            RoutingExitSpec::Node { node, protocol, .. } => {
                let n = st
                    .node(node)
                    .ok_or_else(|| ApiErr::conflict(vpn_i18n::tr!("exit node {node:?} is gone")))?;
                let user = user.as_deref().and_then(|u| st.user(u)).ok_or_else(|| {
                    ApiErr::conflict(vpn_i18n::tr!(
                        "the exit user on {:?} is gone; apply again",
                        n.name
                    ))
                })?;
                let tag = unique_tag(&mut taken, &n.name);
                let outbound = exit_outbound(&user.config, &tag)
                    .map_err(|e| ApiErr::bad_request(vpn_i18n::tr!("exit {}: {e}", n.name)))?;
                let country = n.effective_country().map(str::to_string);
                exits.push(PlanExit {
                    tag: tag.clone(),
                    country: country.clone(),
                    outbound: ExitOutbound::Outbound(outbound),
                });
                views.push(RoutingExit {
                    tag,
                    country,
                    node: Some(node.clone()),
                    protocol: Some(protocol.clone()),
                    user: Some(user.id.clone()),
                    connector: None,
                });
            }
            RoutingExitSpec::Connector { connector, country } => {
                if without_connectors {
                    continue;
                }
                let c = st
                    .connectors
                    .iter()
                    .find(|c| c.id == *connector)
                    .ok_or_else(|| {
                        ApiErr::conflict(vpn_i18n::tr!("connector {connector:?} is gone"))
                    })?;
                let country = country.clone().or_else(|| {
                    st.node(&c.b.node)
                        .and_then(|n| n.effective_country())
                        .map(str::to_string)
                });
                let tag = unique_tag(&mut taken, &c.name);
                exits.push(PlanExit {
                    tag: tag.clone(),
                    country: country.clone(),
                    outbound: ExitOutbound::Existing(format!("connector-{}-out", c.name)),
                });
                views.push(RoutingExit {
                    tag,
                    country,
                    node: None,
                    protocol: None,
                    user: None,
                    connector: Some(c.id.clone()),
                });
            }
        }
    }
    let fallback = |warnings: &mut Vec<String>, what: String| {
        warnings.push(vpn_i18n::tr!(
            "{what}; the fastest exit is the default instead"
        ));
        DefaultExit::Auto
    };
    let default = match &spec.default {
        RoutingDefault::Auto => DefaultExit::Auto,
        RoutingDefault::Country(code) => {
            if exits.iter().any(|e| e.country.as_deref() == Some(code)) {
                DefaultExit::Country(code.clone())
            } else {
                fallback(warnings, vpn_i18n::tr!("no exit is in {code}"))
            }
        }
        RoutingDefault::Node(node) => {
            match views.iter().find(|v| v.node.as_deref() == Some(node)) {
                Some(v) => DefaultExit::Exit(v.tag.clone()),
                None => fallback(
                    warnings,
                    vpn_i18n::tr!("the default exit's node is not an exit"),
                ),
            }
        }
        RoutingDefault::Connector(id) => {
            match views.iter().find(|v| v.connector.as_deref() == Some(id)) {
                Some(v) => DefaultExit::Exit(v.tag.clone()),
                None => fallback(
                    warnings,
                    vpn_i18n::tr!("the default connector is not an exit"),
                ),
            }
        }
    };
    for exit in &exits {
        if exit.country.is_none() {
            warnings.push(vpn_i18n::tr!(
                "{} has no country: it only serves as a default",
                exit.tag
            ));
        }
    }
    let plan = RoutingPlan {
        exits,
        default,
        services: spec.services.clone(),
        dns: spec.dns.clone(),
        blocked_in_region: spec.blocked_in_region.clone(),
        available_only_inside: spec.available_only_inside.clone(),
        region_gateway: spec.region_gateway.clone(),
    };
    plan.validate()
        .map_err(|e| ApiErr::bad_request(e.to_string()))?;
    Ok((plan, views))
}

/// Identifies a plan, to tell whether it changed since it was applied.
pub(crate) fn plan_hash(plan: &RoutingPlan) -> String {
    // korsai-ignore[silent-error]: `RoutingPlan` derives `Serialize` over strings, numbers, vectors and enums (no maps with non-string keys, no custom serializers), so `to_vec` cannot fail
    let bytes = serde_json::to_vec(plan).unwrap_or_default();
    Sha256::digest(&bytes)
        .iter()
        .fold(String::with_capacity(64), |mut hex, b| {
            use std::fmt::Write;
            let _ = write!(hex, "{b:02x}");
            hex
        })
}

/// The routing record for a plan just applied.
pub(crate) fn applied(
    node: &str,
    protocol: &str,
    spec: RoutingSpec,
    plan: &RoutingPlan,
    exits: Vec<RoutingExit>,
    warnings: Vec<String>,
) -> Routing {
    Routing {
        node: node.to_string(),
        protocol: protocol.to_string(),
        spec,
        exits,
        final_tag: Some(final_tag(plan)).filter(|t| !t.is_empty()),
        error: None,
        warnings,
        applied: Some(plan_hash(plan)),
    }
}

/// Keep `routing` in the state, in place of the entry's previous one.
pub(crate) fn save(st: &mut State, routing: Routing) {
    match st
        .routings
        .iter_mut()
        .find(|r| r.node == routing.node && r.protocol == routing.protocol)
    {
        Some(r) => *r = routing,
        None => st.routings.push(routing),
    }
}

/// Apply split routing `spec` to the sing-box protocol `pid` of node `id` and keep it. Unless
/// `force`, the entry is only changed when the plan differs from the one applied last.
pub(crate) async fn apply(
    s: &Shared,
    id: &str,
    pid: &str,
    spec: RoutingSpec,
    force: bool,
) -> ApiResult<Routing> {
    let involved = s.read(|st| involved_nodes(st, id, pid, &spec)).await??;
    // In a fixed order, so two routings over the same nodes can't deadlock.
    let mut guards = Vec::new();
    for node in &involved {
        guards.push(s.lock_node(node).await);
    }
    let previous = s.read(|st| st.routing(id, pid).cloned()).await?;
    let mut warnings = Vec::new();
    let users = ensure_exits(s, id, &spec, previous.as_ref(), &mut warnings).await?;
    let (plan, exits) = s
        .read(|st| build_plan(st, &spec, &users, false, &mut warnings))
        .await??;
    let unchanged =
        previous.as_ref().and_then(|p| p.applied.as_deref()) == Some(plan_hash(&plan).as_str());
    let entry = s.node_record(id).await?;
    if force || !unchanged {
        let protocol = protocol_of(&entry, pid)?;
        s.on_node(&entry, async |conn| {
            nodes::apply_routing(conn, &entry, &protocol, &plan).await
        })
        .await?;
    }
    check_reality_names(s, &entry, &plan, &mut warnings).await;
    // Users of exits that are no longer exits served only this routing.
    let kept: BTreeSet<&str> = users.iter().flatten().map(String::as_str).collect();
    let dropped = s
        .read(|st| {
            previous
                .as_ref()
                .map_or_else(Vec::new, |p| exit_users(st, p))
                .into_iter()
                .filter(|u| !kept.contains(u.id.as_str()))
                .collect::<Vec<_>>()
        })
        .await?;
    let mut routing = applied(id, pid, spec, &plan, exits, warnings);
    let saved = routing.clone();
    s.mutate(|st| {
        save(st, saved);
        Ok(())
    })
    .await?;
    drop(guards);
    if !dropped.is_empty() {
        if let Err(e) = s.revoke(dropped).await {
            routing.warnings.push(vpn_i18n::tr!(
                "a former exit's user could not be removed: {}",
                e.body.message
            ));
        }
    }
    Ok(routing)
}

/// Warn about exits whose REALITY server name the entry can't open. The exit's site was
/// probed from the exit (see `vpn_api::reality_discovery`), but the entry is what sends the
/// name; one blocked by SNI where the entry is stalls every connection to that exit, with
/// sing-box only reporting a timeout. Run on every application, so the warning stays.
async fn check_reality_names(
    s: &Shared,
    entry: &crate::state::NodeRecord,
    plan: &RoutingPlan,
    warnings: &mut Vec<String>,
) {
    let names = reality_server_names(plan);
    let sites = sorted_unique(names.iter().map(|(_, name)| name.clone()).collect());
    if sites.is_empty() {
        return;
    }
    let result = s
        .on_node(entry, async |conn| {
            nodes::unreachable_sites(conn, &sites).await
        })
        .await;
    match result {
        Ok(blocked) => warnings.extend(reality_warnings(&entry.name, &names, &blocked)),
        Err(e) => warnings.push(vpn_i18n::tr!(
            "could not check from {:?} that the exits' REALITY server names get through: {}",
            entry.name,
            e.body.message
        )),
    }
}

/// The warning for each exit in `names` (`(tag, server name)`) whose name is in `blocked`.
fn reality_warnings(entry: &str, names: &[(String, String)], blocked: &[String]) -> Vec<String> {
    names
        .iter()
        .filter(|(_, name)| blocked.contains(name))
        .map(|(tag, name)| {
            vpn_i18n::tr!(
                "{tag}: {entry:?} can't complete a TLS handshake with {name}, the exit's REALITY \
                 server name; if it is blocked there, every connection to this exit times out. \
                 Reinstall the exit with another REALITY target"
            )
        })
        .collect()
}

/// The plan to reinstall entry `pid` of node `id` with, from its stored routing and without
/// contacting the exits: `None` when there is no routing or an exit user is missing (then the
/// entry is installed without it and [`reconcile_soon`] applies it afterwards). Connector exits
/// are left out, as reinstalling drops their outbounds.
pub(crate) fn plan_for_reinstall(
    st: &State,
    id: &str,
    pid: &str,
) -> Option<(Routing, RoutingPlan)> {
    let routing = st.routing(id, pid)?;
    let mut spec = routing.spec.clone();
    spec.exits
        .retain(|e| matches!(e, RoutingExitSpec::Node { .. }));
    // The users of the last application; a missing one makes `build_plan` fail.
    let users: Vec<Option<String>> = spec
        .exits
        .iter()
        .map(|e| {
            routing
                .exits
                .iter()
                .find(|v| match (v.node.as_deref(), v.protocol.as_deref()) {
                    (Some(node), Some(protocol)) => e.on(node, Some(protocol)),
                    _ => false,
                })
                .and_then(|v| v.user.clone())
        })
        .collect();
    let mut warnings = Vec::new();
    let (plan, exits) = build_plan(st, &spec, &users, true, &mut warnings).ok()?;
    Some((
        applied(id, pid, routing.spec.clone(), &plan, exits, warnings),
        plan,
    ))
}

/// Which routings [`reconcile_soon`] applies even if their plan is unchanged: those with an
/// exit (or the entry) on this node and protocol (any protocol with `None`).
pub(crate) type Touched = Option<(String, Option<String>)>;

/// Apply again, in the background, every routing whose plan changed, and those `force` names
/// even if theirs didn't. Failures are recorded on the routing (`error`).
pub(crate) fn reconcile_soon(s: &Shared, force: Touched) {
    let s = s.clone();
    tokio::spawn(vpn_i18n::scoped(async move { reconcile(&s, force).await }));
}

async fn reconcile(s: &Shared, force: Touched) {
    let Ok(routings) = s
        .read(|st| {
            st.routings
                .iter()
                .map(|r| {
                    let forced = force
                        .as_ref()
                        .is_some_and(|(node, protocol)| r.touches(node, protocol.as_deref()));
                    (r.node.clone(), r.protocol.clone(), r.spec.clone(), forced)
                })
                .collect::<Vec<_>>()
        })
        .await
    else {
        return;
    };
    for (node, protocol, spec, forced) in routings {
        if let Err(e) = apply(s, &node, &protocol, spec, forced).await {
            eprintln!(
                "vpn-server: split routing on {node}/{protocol}: {}",
                e.body.message
            );
            let kept = s
                .mutate(|st| {
                    if let Some(r) = st
                        .routings
                        .iter_mut()
                        .find(|r| r.node == node && r.protocol == protocol)
                    {
                        r.error = Some(e.body.message.clone());
                    }
                    Ok(())
                })
                .await;
            if let Err(kept) = kept {
                eprintln!(
                    "vpn-server: split routing on {node}/{protocol}: keeping its error failed: {}",
                    kept.body.message
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use vpn_api::routing::{AUTO_TAG, COUNTRY_PREFIX};

    use super::*;

    #[test]
    fn tags_are_unique_and_never_a_group() {
        let mut taken = BTreeSet::new();
        assert_eq!(unique_tag(&mut taken, "vps b"), "exit-vps-b");
        assert_eq!(unique_tag(&mut taken, "vps b"), "exit-vps-b-2");
        assert_eq!(unique_tag(&mut taken, "auto"), "exit-auto-node");
        assert_eq!(unique_tag(&mut taken, "country-de"), "exit-country-de-node");
        assert_ne!(unique_tag(&mut taken, "x"), AUTO_TAG);
        assert!(!unique_tag(&mut taken, "y").starts_with(COUNTRY_PREFIX));
    }

    #[test]
    fn warns_per_exit_with_a_blocked_reality_name() {
        let names = [
            ("exit-de-2".to_string(), "www.speedtest.net".to_string()),
            ("exit-nl".to_string(), "www.microsoft.com".to_string()),
            ("exit-de-3".to_string(), "www.speedtest.net".to_string()),
        ];
        let warnings = reality_warnings("ru-1", &names, &["www.speedtest.net".into()]);
        assert_eq!(warnings.len(), 2);
        assert!(warnings[0].starts_with("exit-de-2: \"ru-1\" can't complete"));
        assert!(warnings[0].contains("www.speedtest.net"));
        assert!(warnings[1].starts_with("exit-de-3:"));
        assert!(reality_warnings("ru-1", &names, &[]).is_empty());
    }
}
