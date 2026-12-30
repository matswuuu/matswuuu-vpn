use axum::extract::{Path, State as AxState};
use axum::routing::get;
use axum::{Json, Router};
use vpn_i18n::tr;

use super::super::bootstrap;
use super::super::{has_network_rules, ingress_rules};
use super::cloud_lock_key;
use super::provider::{provider_failed, provider_of};
use crate::api::{
    validate_sources, CloudServer, CloudServerStatus, Firewall, FirewallRule, FirewallSpec,
    MAX_FIREWALL_RULES,
};
use crate::http::{ApiErr, ApiResult, Caller, OrNotFound, Shared};
use crate::nodes::{NodeConn, NodeError};
use crate::state::{CloudServerRecord, NodeRecord, ProviderRecord};
pub(crate) fn check_rules(rules: &[FirewallRule], ssh_sources: &[String]) -> ApiResult<()> {
    if rules.len() > MAX_FIREWALL_RULES {
        return Err(ApiErr::bad_request(tr!(
            "at most {MAX_FIREWALL_RULES} firewall rules"
        )));
    }
    for rule in rules {
        rule.validate().map_err(ApiErr::bad_request)?;
    }
    validate_sources(ssh_sources).map_err(ApiErr::bad_request)
}

/// Where firewall rules of `v` apply now.
fn applies_to(
    v: &CloudServerRecord,
    provider: &ProviderRecord,
    node: Option<&NodeRecord>,
) -> Vec<String> {
    let mut applied = Vec::new();
    if has_network_rules(&provider.config) && !v.provider_data.is_null() {
        applied.push("provider".to_string());
    }
    if node.is_some() && v.server.status == CloudServerStatus::Ready {
        applied.push("host".to_string());
    }
    applied
}

fn firewall_view(server: &CloudServer, applied: Vec<String>) -> Firewall {
    Firewall {
        ssh_port: server.ssh_port,
        ssh_sources: server.ssh_sources.clone(),
        rules: server.firewall.clone(),
        applied,
    }
}

async fn get_firewall(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path(id): Path<String>,
) -> ApiResult<Json<Firewall>> {
    caller.admin()?;
    let view = s
        .read(|st| {
            let v = st.cloud_server(&id).or_404("server")?;
            let provider = st.provider(&v.server.provider).or_404("provider")?;
            let node = v.server.node.as_deref().and_then(|n| st.node(n));
            Ok(firewall_view(&v.server, applies_to(v, provider, node)))
        })
        .await??;
    Ok(Json(view))
}

/// Load `rules` (every rule, SSH included) as the server's own firewall.
pub(super) async fn apply_host_firewall(
    conn: &NodeConn,
    rules: &[FirewallRule],
) -> Result<(), NodeError> {
    let out = conn
        .runner()
        .run_with_stdin(
            "sh",
            &["-c".into(), bootstrap::apply_firewall_script()],
            bootstrap::nft_ruleset(rules).as_bytes(),
        )
        .await?;
    if out.success() {
        Ok(())
    } else {
        Err(NodeError::Failed(tr!(
            "loading the firewall: {e}",
            e = out.error_text()
        )))
    }
}

/// Replace the rules on the server itself (once it is ready and a node) and at the provider.
/// Nothing is saved unless both took them; sending the same rules again applies both.
async fn set_firewall(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path(id): Path<String>,
    Json(spec): Json<FirewallSpec>,
) -> ApiResult<Json<Firewall>> {
    caller.admin()?;
    let _guard = s.lock_node(&cloud_lock_key(&id)).await;
    let (v, node) = s
        .read(|st| {
            let v = st.cloud_server(&id).cloned().or_404("server")?;
            let node = v.server.node.as_deref().and_then(|n| st.node(n)).cloned();
            Ok((v, node))
        })
        .await??;
    if v.server.status == CloudServerStatus::Deleting {
        return Err(ApiErr::conflict(tr!("the server is being deleted")));
    }
    let mut server = v.server.clone();
    server.firewall = spec.rules;
    if let Some(sources) = spec.ssh_sources {
        server.ssh_sources = sources;
    }
    check_rules(&server.firewall, &server.ssh_sources)?;
    let rules = ingress_rules(&server);
    let (provider_record, provider) = provider_of(&s, &v.server.provider).await?;
    let applied = applies_to(&v, &provider_record, node.as_ref());

    if let Some(node) = node
        .as_ref()
        .filter(|_| applied.iter().any(|a| a == "host"))
    {
        let _node_guard = s.lock_node(&node.id).await;
        let conn = s
            .connector
            .connect(node)
            .await
            .map_err(|e| ApiErr::node(node, e))?;
        let result = apply_host_firewall(&conn, &rules).await;
        conn.close().await;
        result.map_err(|e| ApiErr::node(node, e))?;
    }
    if applied.iter().any(|a| a == "provider") {
        provider
            .set_rules(&v.provider_data, &rules)
            .await
            .map_err(|e| provider_failed(tr!("updating the provider's network rules: {e}")))?;
    }
    let view = firewall_view(&server, applied);
    s.mutate(|st| {
        // A pool's next servers get the rules of the one its node runs on.
        if let Some(pool) = st
            .pools
            .iter_mut()
            .find(|p| p.pool.server.as_deref() == Some(id.as_str()))
        {
            pool.pool.firewall.clone_from(&server.firewall);
            pool.pool.ssh_sources.clone_from(&server.ssh_sources);
        }
        let v = st.cloud_server_mut(&id).or_404("server")?;
        v.server.firewall = server.firewall;
        v.server.ssh_sources = server.ssh_sources;
        Ok(())
    })
    .await?;
    Ok(Json(view))
}

pub(super) fn routes() -> Router<Shared> {
    Router::new().route(
        "/cloud/servers/{id}/firewall",
        get(get_firewall).put(set_firewall),
    )
}
