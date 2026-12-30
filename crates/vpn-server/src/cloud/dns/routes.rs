//! `/dns/provider`: the server's DNS provider account (one per server);
//! `/nodes/{id}/dns` and `/cloud/servers/{id}/dns`: the A records that point at nodes and
//! cloud servers (see [`crate::api`]).
//!
//! A node's record is made when it is added or set, pointing at the node's address. A cloud
//! server's record is made by provisioning once the server has its address, and moves to the
//! node when the server becomes one. Records go when their node is removed or their server
//! deleted, and when they are replaced by another name: they are queued in
//! [`State::dns_cleanup`](crate::state::State::dns_cleanup) and deleted in the background,
//! again after a restart if need be ([`resume`]).

use std::net::{IpAddr, Ipv4Addr};
use std::time::Instant;

use axum::extract::{Path, State as AxState};
use axum::http::StatusCode;
use axum::routing::{get, put};
use axum::{Json, Router};
use vpn_i18n::tr;

use super::{validate_config, DnsProvider};
use crate::api::{
    normalize_dns_name, CloudServer, CloudServerStatus, DnsConfig, DnsRecord, DnsRecordSpec, Node,
    NodeKind, DEFAULT_DNS_TTL, DNS_TTL_RANGE,
};
use crate::cloud::routes::{cloud_lock_key, provider_failed};
use crate::http::{ApiErr, ApiResult, Caller, OrNotFound, Shared};
use crate::state::{self, DnsCleanup, DnsOwner, NodeRecord, State};

pub fn routes() -> Router<Shared> {
    Router::new()
        .route(
            "/dns/provider",
            get(get_provider).put(set_provider).delete(delete_provider),
        )
        .route(
            "/nodes/{id}/dns",
            put(set_node_record).delete(delete_node_record),
        )
        .route(
            "/cloud/servers/{id}/dns",
            put(set_server_record).delete(delete_server_record),
        )
}

/// Lock for changing node `id`'s record; separate from the node's own lock, so DNS calls
/// don't hold up work on the node.
fn node_dns_lock_key(id: &str) -> String {
    format!("dns:{id}")
}

fn provider_view(st: &State) -> Option<crate::api::DnsProvider> {
    st.dns_provider.as_ref().map(|c| crate::api::DnsProvider {
        config: c.redacted(),
        records: st.dns_records(),
    })
}

// ---- the provider ---------------------------------------------------------------------------

async fn get_provider(
    AxState(s): AxState<Shared>,
    caller: Caller,
) -> ApiResult<Json<Option<crate::api::DnsProvider>>> {
    caller.admin()?;
    Ok(Json(s.read(provider_view).await?))
}

/// Add the DNS provider, or change it. Secrets left empty keep the stored ones; another kind
/// replaces the account, which only works while it has no records.
async fn set_provider(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Json(mut config): Json<DnsConfig>,
) -> ApiResult<Json<crate::api::DnsProvider>> {
    caller.admin()?;
    let view = s
        .mutate(|st| {
            if let Some(old) = &st.dns_provider {
                if old.kind() == config.kind() {
                    config.keep_secrets(old);
                } else if st.dns_records() > 0 || !st.dns_cleanup.is_empty() {
                    return Err(ApiErr::conflict(tr!(
                        "records were made at {}: remove them from their nodes and servers before \
                         switching to {}",
                        old.label(),
                        config.label()
                    )));
                }
            }
            validate_config(&config).map_err(ApiErr::bad_request)?;
            st.dns_provider = Some(config);
            provider_view(st).or_404("DNS provider")
        })
        .await?;
    Ok(Json(view))
}

async fn delete_provider(AxState(s): AxState<Shared>, caller: Caller) -> ApiResult<StatusCode> {
    caller.admin()?;
    s.mutate(|st| {
        st.dns_provider.as_ref().or_404("DNS provider")?;
        if st.dns_records() > 0 {
            return Err(ApiErr::conflict(tr!(
                "nodes or servers still have DNS records there: remove those first"
            )));
        }
        if !st.dns_cleanup.is_empty() {
            return Err(ApiErr::conflict(tr!(
                "DNS records there are still being deleted; try again in a moment"
            )));
        }
        st.dns_provider = None;
        Ok(())
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The server's DNS provider.
async fn dns(s: &Shared) -> ApiResult<Box<dyn DnsProvider>> {
    let config = s
        .read(|st| st.dns_provider.clone())
        .await?
        .ok_or_else(no_provider)?;
    s.providers.dns(&config).map_err(ApiErr::internal)
}

fn no_provider() -> ApiErr {
    ApiErr::conflict(tr!(
        "this server has no DNS provider: add one first (PUT /dns/provider)"
    ))
}

// ---- checking records -----------------------------------------------------------------------

/// The record `spec` asks for, for `owner`, not made yet.
pub(crate) async fn check_spec(
    s: &Shared,
    spec: &DnsRecordSpec,
    owner: DnsOwner<'_>,
) -> ApiResult<DnsRecord> {
    let name = normalize_dns_name(&spec.name).map_err(ApiErr::bad_request)?;
    let ttl = spec.ttl.unwrap_or(DEFAULT_DNS_TTL);
    if !DNS_TTL_RANGE.contains(&ttl) {
        return Err(ApiErr::bad_request(tr!(
            "DNS TTLs are {}-{} seconds",
            DNS_TTL_RANGE.start(),
            DNS_TTL_RANGE.end()
        )));
    }
    if matches!(owner, DnsOwner::CloudServer(_)) && spec.ip.is_some() {
        return Err(ApiErr::bad_request(tr!(
            "a cloud server's record points at the server's own address: leave out ip"
        )));
    }
    let (provider, user) = s
        .read(|st| (st.dns_provider.is_some(), st.dns_name_user(&name, owner)))
        .await?;
    if !provider {
        return Err(no_provider());
    }
    if let Some(user) = user {
        return Err(ApiErr::conflict(tr!(
            "{name} is the DNS record of {user} already"
        )));
    }
    Ok(DnsRecord {
        name,
        ttl,
        ip: None,
        error: None,
    })
}

/// The IPv4 address node `node`'s record `name` points at: `ip`, or else the node's public
/// address or host if one is an IPv4 address, or else what one of those names resolves to
/// (not `name` itself: it may still point somewhere else).
async fn node_address(node: &NodeRecord, ip: Option<&str>, name: &str) -> ApiResult<String> {
    if let Some(ip) = state::trimmed(ip) {
        return ip
            .parse::<Ipv4Addr>()
            .map(|a| a.to_string())
            .map_err(|_| ApiErr::bad_request(tr!("{ip:?} is not an IPv4 address")));
    }
    let host = (node.kind == NodeKind::Ssh).then_some(node.host.as_str());
    let candidates: Vec<&str> = [state::trimmed(node.public_host.as_deref()), host]
        .into_iter()
        .flatten()
        .map(vpn_api::bare_host)
        .filter(|h| !h.is_empty())
        .collect();
    if let Some(ip) = candidates.iter().find_map(|h| h.parse::<Ipv4Addr>().ok()) {
        return Ok(ip.to_string());
    }
    for h in candidates
        .iter()
        .filter(|h| h.parse::<IpAddr>().is_err() && !h.eq_ignore_ascii_case(name))
    {
        // korsai-ignore[silent-error]: a host that doesn't resolve just gives no address; when none does, the caller gets the 400 "has no IPv4 address to point ... at: give the record's address"
        let Ok(addrs) = tokio::net::lookup_host((*h, 0)).await else {
            continue;
        };
        let v4 = addrs
            .filter_map(|a| match a.ip() {
                IpAddr::V4(ip) => Some(ip),
                IpAddr::V6(_) => None,
            })
            .next();
        if let Some(ip) = v4 {
            return Ok(ip.to_string());
        }
    }
    Err(ApiErr::bad_request(tr!(
        "node {:?} has no IPv4 address to point {name} at: give the record's address",
        node.name
    )))
}

/// The record `spec` asks for at `node` (a node being added, or one there is), checked, and
/// the address it is to point at.
pub(crate) async fn plan_node_record(
    s: &Shared,
    node: &NodeRecord,
    spec: &DnsRecordSpec,
) -> ApiResult<(DnsRecord, String)> {
    let record = check_spec(s, spec, DnsOwner::Node(&node.id)).await?;
    let ip = node_address(node, spec.ip.as_deref(), &record.name).await?;
    Ok((record, ip))
}

// ---- node records ---------------------------------------------------------------------------

/// Make node `id`'s record, asked for and not made yet, point at `ip`. A failure is kept in
/// the record (`error`), not returned: the node is fine without it.
pub(crate) async fn make_node_record(s: &Shared, id: &str, ip: String) {
    let _guard = s.lock_node(&node_dns_lock_key(id)).await;
    let Ok(Some(record)) = s.read(|st| st.node(id).and_then(|n| n.dns.clone())).await else {
        return;
    };
    let made = match dns(s).await {
        Ok(dns) => dns.set_a(&record.name, &ip, record.ttl).await,
        Err(e) => Err(e.body.message),
    };
    if let Err(e) = &made {
        eprintln!("vpn-server: node {id}: making its DNS record failed: {e}");
    }
    let cleanup = s
        .mutate(|st| {
            let made_record = DnsRecord {
                ip: Some(ip.clone()),
                ..record.clone()
            };
            let Some(node) = st
                .node_mut(id)
                .filter(|n| n.dns.as_ref().is_some_and(|d| d.name == record.name))
            else {
                // Removed or changed meanwhile: the record made here is nobody's.
                let gone = made
                    .as_ref()
                    .ok()
                    .and_then(|data| DnsCleanup::of(Some(made_record), data.clone()));
                return Ok(st.queue_dns_cleanup(gone));
            };
            let d = node.dns.as_mut().or_404("DNS record")?;
            match &made {
                Ok(data) => {
                    d.ip = Some(ip.clone());
                    d.error = None;
                    node.dns_data = data.clone();
                }
                Err(e) => d.error = Some(e.clone()),
            }
            Ok(Vec::new())
        })
        .await;
    if let Ok(ids) = cleanup {
        spawn_cleanup(s, ids);
    }
}

/// Point a node's A record at it, replacing the record it had. Nothing changes if the DNS
/// provider refuses.
async fn set_node_record(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path(id): Path<String>,
    Json(spec): Json<DnsRecordSpec>,
) -> ApiResult<Json<Node>> {
    caller.admin()?;
    let _guard = s.lock_node(&node_dns_lock_key(&id)).await;
    let node = s.read(|st| st.node(&id).cloned()).await?.or_404("node")?;
    let (mut record, ip) = plan_node_record(&s, &node, &spec).await?;
    let data = dns(&s)
        .await?
        .set_a(&record.name, &ip, record.ttl)
        .await
        .map_err(|e| provider_failed(tr!("making the DNS record: {e}")))?;
    record.ip = Some(ip);
    let (view, cleanup) = s
        .mutate(|st| {
            let Some(node) = st.node_mut(&id) else {
                let gone = DnsCleanup::of(Some(record), data);
                return Ok((None, st.queue_dns_cleanup(gone)));
            };
            // The old record goes, unless the new one took its place.
            let replaced = node.dns.as_ref().is_some_and(|d| d.name == record.name);
            let old = if replaced { None } else { node.take_dns() };
            node.dns = Some(record);
            node.dns_data = data;
            let view = node.view(true);
            Ok((Some(view), st.queue_dns_cleanup(old)))
        })
        .await?;
    spawn_cleanup(&s, cleanup);
    Ok(Json(view.or_404("node")?))
}

/// Delete a node's A record at the DNS provider and forget it.
async fn delete_node_record(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    caller.admin()?;
    let _guard = s.lock_node(&node_dns_lock_key(&id)).await;
    let node = s.read(|st| st.node(&id).cloned()).await?.or_404("node")?;
    let record = node.dns.clone().or_404("DNS record")?;
    delete_now(&s, &record, &node.dns_data).await?;
    s.mutate(|st| {
        if let Some(node) = st.node_mut(&id) {
            node.dns = None;
            node.dns_data = serde_json::Value::Null;
        }
        Ok(())
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Delete `record` at the provider, if it was made (and there is a provider to delete it
/// with).
async fn delete_now(s: &Shared, record: &DnsRecord, data: &serde_json::Value) -> ApiResult<()> {
    let Some(ip) = &record.ip else {
        return Ok(());
    };
    if s.read(|st| st.dns_provider.is_none()).await? {
        return Ok(());
    }
    dns(s)
        .await?
        .delete_a(&record.name, ip, data)
        .await
        .map_err(|e| provider_failed(tr!("deleting the DNS record: {e}")))
}

// ---- cloud server records -------------------------------------------------------------------

fn is_a_node_now(server: &CloudServer) -> ApiResult<()> {
    match &server.node {
        Some(node) => Err(ApiErr::conflict(tr!(
            "the server is a node now, which has its DNS record: use /nodes/{node}/dns"
        ))),
        None => Ok(()),
    }
}

/// Point a cloud server's A record at it (now, or once it has an address), replacing the
/// record it had. Nothing changes if the DNS provider refuses. Once the server is a node,
/// its record is the node's.
async fn set_server_record(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path(id): Path<String>,
    Json(spec): Json<DnsRecordSpec>,
) -> ApiResult<Json<CloudServer>> {
    caller.admin()?;
    let mut record = check_spec(&s, &spec, DnsOwner::CloudServer(&id)).await?;
    let _guard = s.lock_node(&cloud_lock_key(&id)).await;
    let v = s
        .read(|st| st.cloud_server(&id).cloned())
        .await?
        .or_404("server")?;
    if v.server.status == CloudServerStatus::Deleting {
        return Err(ApiErr::conflict(tr!("the server is being deleted")));
    }
    is_a_node_now(&v.server)?;
    let mut data = serde_json::Value::Null;
    if let Some(ip) = v.server.public_ip.clone() {
        data = dns(&s)
            .await?
            .set_a(&record.name, &ip, record.ttl)
            .await
            .map_err(|e| provider_failed(tr!("making the DNS record: {e}")))?;
        record.ip = Some(ip);
    }
    let (server, cleanup) = s
        .mutate(|st| {
            let v = st.cloud_server_mut(&id).or_404("server")?;
            // The old record goes, unless the new one took its place.
            let replaced = v.server.dns.as_ref().is_some_and(|d| d.name == record.name);
            let old = if replaced { None } else { v.take_dns() };
            v.server.dns = Some(record);
            v.dns_data = data;
            let server = v.server.clone();
            Ok((server, st.queue_dns_cleanup(old)))
        })
        .await?;
    spawn_cleanup(&s, cleanup);
    Ok(Json(server))
}

/// Delete a cloud server's A record at the DNS provider and forget it.
async fn delete_server_record(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    caller.admin()?;
    let _guard = s.lock_node(&cloud_lock_key(&id)).await;
    let v = s
        .read(|st| st.cloud_server(&id).cloned())
        .await?
        .or_404("server")?;
    is_a_node_now(&v.server)?;
    let record = v.server.dns.clone().or_404("DNS record")?;
    delete_now(&s, &record, &v.dns_data).await?;
    s.mutate(|st| {
        let v = st.cloud_server_mut(&id).or_404("server")?;
        v.server.dns = None;
        v.dns_data = serde_json::Value::Null;
        Ok(())
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Make cloud server `id`'s A record if it asked for one and it doesn't point at the
/// server's address yet. A failure is kept in the record (`error`), not returned: the
/// server is fine without it.
pub(crate) async fn ensure_record(s: &Shared, id: &str) {
    let _guard = s.lock_node(&cloud_lock_key(id)).await;
    let Ok(Some(v)) = s.read(|st| st.cloud_server(id).cloned()).await else {
        return;
    };
    let (Some(record), Some(ip)) = (v.server.dns.clone(), v.server.public_ip.clone()) else {
        return;
    };
    if record.ip.as_deref() == Some(ip.as_str()) || v.server.status == CloudServerStatus::Deleting {
        return;
    }
    let made = match dns(s).await {
        Ok(dns) => dns.set_a(&record.name, &ip, record.ttl).await,
        Err(e) => Err(e.body.message),
    };
    if let Err(e) = &made {
        eprintln!("vpn-server: server {id}: making its DNS record failed: {e}");
    }
    let kept = s
        .mutate(|st| {
            let Some(v) = st.cloud_server_mut(id) else {
                return Ok(());
            };
            // Changed or removed meanwhile: leave the new one alone.
            if v.server.dns.as_ref().map(|d| &d.name) != Some(&record.name) {
                return Ok(());
            }
            let d = v.server.dns.as_mut().or_404("DNS record")?;
            match made {
                Ok(data) => {
                    d.ip = Some(ip);
                    d.error = None;
                    v.dns_data = data;
                }
                Err(e) => d.error = Some(e),
            }
            Ok(())
        })
        .await;
    if let Err(e) = kept {
        eprintln!(
            "vpn-server: server {id}: keeping its DNS record's state failed: {}",
            e.body.message
        );
    }
}

// ---- deleting records of servers and nodes that are gone -----------------------------------

/// Delete the queued records `ids` in the background.
pub(crate) fn spawn_cleanup(s: &Shared, ids: Vec<String>) {
    for id in ids {
        let s = s.clone();
        tokio::spawn(vpn_i18n::scoped(async move {
            if let Err(e) = cleanup(&s, &id).await {
                eprintln!("vpn-server: deleting DNS record {id} failed: {e}; trying again when the server restarts");
            }
        }));
    }
}

/// Pick up deleting the queued records.
pub fn resume(s: &Shared) {
    let s = s.clone();
    tokio::spawn(async move {
        if let Ok(ids) = s
            .read(|st| st.dns_cleanup.iter().map(|c| c.id.clone()).collect())
            .await
        {
            spawn_cleanup(&s, ids);
        }
    });
}

async fn cleanup(s: &Shared, id: &str) -> Result<(), String> {
    let t = s.cloud_timings;
    let deadline = Instant::now() + t.delete;
    let err = |e: ApiErr| e.body.message;
    let Some((entry, config)) = s
        .read(|st| {
            let entry = st.dns_cleanup.iter().find(|c| c.id == id).cloned()?;
            Some((entry, st.dns_provider.clone()))
        })
        .await
        .map_err(err)?
    else {
        return Ok(());
    };
    let result = match config {
        // The account is gone: nothing to delete it with.
        None => Ok(()),
        Some(config) => {
            let dns = s.providers.dns(&config)?;
            loop {
                match dns.delete_a(&entry.name, &entry.ip, &entry.data).await {
                    Ok(()) => break Ok(()),
                    Err(e) if Instant::now() > deadline => break Err(e),
                    Err(e) => eprintln!("vpn-server: deleting DNS record {}: {e}", entry.name),
                }
                tokio::time::sleep(t.poll).await;
            }
        }
    };
    result?;
    s.mutate(|st| {
        st.dns_cleanup.retain(|c| c.id != id);
        Ok(())
    })
    .await
    .map_err(err)
}
