//! `/dns/...`: DNS provider accounts; `/cloud/servers/{id}/dns`: a cloud server's A record
//! (see [`crate::api`]).
//!
//! A record asked for before the server has its address is made by provisioning once it
//! has one. Records go when their server is deleted or its node is removed: they are queued
//! in [`State::dns_cleanup`](crate::state::State::dns_cleanup) and deleted in the
//! background, again after a restart if need be ([`resume`]).

use std::time::Instant;

use axum::extract::{Path, State as AxState};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};

use super::{validate_config, DnsProvider};
use crate::api::{
    normalize_dns_name, CloudServer, CloudServerStatus, DnsProviderSpec, DnsRecord, DnsRecordSpec,
    DEFAULT_DNS_TTL, DNS_TTL_RANGE,
};
use crate::cloud::routes::{check_name, cloud_lock_key, provider_failed};
use crate::http::{ApiErr, ApiResult, Caller, OrNotFound, Shared};
use crate::secrets;
use crate::state::{DnsCleanup, DnsProviderRecord};

pub fn routes() -> Router<Shared> {
    Router::new()
        .route("/dns/providers", get(list_providers).post(create_provider))
        .route(
            "/dns/providers/{id}",
            axum::routing::put(update_provider).delete(delete_provider),
        )
        .route(
            "/cloud/servers/{id}/dns",
            axum::routing::put(set_record).delete(delete_record),
        )
}

fn provider_view(p: &DnsProviderRecord) -> crate::api::DnsProvider {
    crate::api::DnsProvider {
        id: p.id.clone(),
        name: p.name.clone(),
        config: p.config.redacted(),
    }
}

// ---- providers ------------------------------------------------------------------------------

async fn list_providers(
    AxState(s): AxState<Shared>,
    caller: Caller,
) -> ApiResult<Json<Vec<crate::api::DnsProvider>>> {
    caller.admin()?;
    let list = s
        .read(|st| st.dns_providers.iter().map(provider_view).collect())
        .await?;
    Ok(Json(list))
}

async fn create_provider(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Json(spec): Json<DnsProviderSpec>,
) -> ApiResult<(StatusCode, Json<crate::api::DnsProvider>)> {
    caller.admin()?;
    let name = spec.name.trim().to_string();
    check_name("DNS provider", &name)?;
    validate_config(&spec.config).map_err(ApiErr::bad_request)?;
    let record = DnsProviderRecord {
        id: secrets::new_id(),
        name,
        config: spec.config,
    };
    let view = provider_view(&record);
    s.mutate(|st| {
        st.dns_providers.push(record);
        Ok(())
    })
    .await?;
    Ok((StatusCode::CREATED, Json(view)))
}

async fn update_provider(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path(id): Path<String>,
    Json(spec): Json<DnsProviderSpec>,
) -> ApiResult<Json<crate::api::DnsProvider>> {
    caller.admin()?;
    let name = spec.name.trim().to_string();
    check_name("DNS provider", &name)?;
    let view = s
        .mutate(|st| {
            let p = st
                .dns_providers
                .iter_mut()
                .find(|p| p.id == id)
                .or_404("DNS provider")?;
            if p.config.kind() != spec.config.kind() {
                return Err(ApiErr::bad_request(
                    "a DNS provider can't change its kind; add a new one",
                ));
            }
            let mut config = spec.config;
            config.keep_secrets(&p.config);
            validate_config(&config).map_err(ApiErr::bad_request)?;
            p.name = name;
            p.config = config;
            Ok(provider_view(p))
        })
        .await?;
    Ok(Json(view))
}

async fn delete_provider(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    caller.admin()?;
    s.mutate(|st| {
        st.dns_provider(&id).or_404("DNS provider")?;
        let in_use = st
            .cloud_servers
            .iter()
            .any(|v| v.server.dns.as_ref().is_some_and(|d| d.provider == id));
        if in_use {
            return Err(ApiErr::conflict(
                "servers still have DNS records there: delete those first",
            ));
        }
        if st.dns_cleanup.iter().any(|c| c.provider == id) {
            return Err(ApiErr::conflict(
                "DNS records there are still being deleted; try again in a moment",
            ));
        }
        st.dns_providers.retain(|p| p.id != id);
        Ok(())
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The DNS provider with id `id`.
async fn dns_of(s: &Shared, id: &str) -> ApiResult<std::sync::Arc<dyn DnsProvider>> {
    let record = s
        .read(|st| st.dns_provider(id).cloned())
        .await?
        .or_404("DNS provider")?;
    s.providers.dns(&record.config).map_err(ApiErr::internal)
}

// ---- records --------------------------------------------------------------------------------

/// The record `spec` asks for, not made yet.
pub(crate) async fn check_spec(s: &Shared, spec: &DnsRecordSpec) -> ApiResult<DnsRecord> {
    let name = normalize_dns_name(&spec.name).map_err(ApiErr::bad_request)?;
    let ttl = spec.ttl.unwrap_or(DEFAULT_DNS_TTL);
    if !DNS_TTL_RANGE.contains(&ttl) {
        return Err(ApiErr::bad_request(format!(
            "DNS TTLs are {}-{} seconds",
            DNS_TTL_RANGE.start(),
            DNS_TTL_RANGE.end()
        )));
    }
    s.read(|st| st.dns_provider(&spec.provider).map(|_| ()))
        .await?
        .or_404("DNS provider")?;
    Ok(DnsRecord {
        provider: spec.provider.clone(),
        name,
        ttl,
        ip: None,
        error: None,
    })
}

/// Point a server's A record at it (now, or once it has an address), replacing the record
/// it had. Nothing changes if the DNS provider refuses.
async fn set_record(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path(id): Path<String>,
    Json(spec): Json<DnsRecordSpec>,
) -> ApiResult<Json<CloudServer>> {
    caller.admin()?;
    let mut record = check_spec(&s, &spec).await?;
    let _guard = s.lock_node(&cloud_lock_key(&id)).await;
    let v = s
        .read(|st| st.cloud_server(&id).cloned())
        .await?
        .or_404("server")?;
    if v.server.status == CloudServerStatus::Deleting {
        return Err(ApiErr::conflict("the server is being deleted"));
    }
    let mut data = serde_json::Value::Null;
    if let Some(ip) = v.server.public_ip.clone() {
        let dns = dns_of(&s, &record.provider).await?;
        data = dns
            .set_a(&record.name, &ip, record.ttl)
            .await
            .map_err(|e| provider_failed(format!("making the DNS record: {e}")))?;
        record.ip = Some(ip);
    }
    let (server, cleanup) = s
        .mutate(|st| {
            let v = st.cloud_server_mut(&id).or_404("server")?;
            // The old record goes, unless the new one took its place.
            let replaced = v
                .server
                .dns
                .as_ref()
                .is_some_and(|d| d.provider == record.provider && d.name == record.name);
            let old = if replaced { None } else { v.take_dns() };
            v.server.dns = Some(record);
            v.dns_data = data;
            let server = v.server.clone();
            let cleanup: Vec<String> = old.iter().map(|c| c.id.clone()).collect();
            st.dns_cleanup.extend(old);
            Ok((server, cleanup))
        })
        .await?;
    spawn_cleanup(&s, cleanup);
    Ok(Json(server))
}

/// Delete a server's A record at the DNS provider and forget it.
async fn delete_record(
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
    let record = v.server.dns.clone().or_404("DNS record")?;
    if let Some(ip) = &record.ip {
        let dns = dns_of(&s, &record.provider).await?;
        dns.delete_a(&record.name, ip, &v.dns_data)
            .await
            .map_err(|e| provider_failed(format!("deleting the DNS record: {e}")))?;
    }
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
    let made = match dns_of(s, &record.provider).await {
        Ok(dns) => dns.set_a(&record.name, &ip, record.ttl).await,
        Err(e) => Err(e.body.message),
    };
    if let Err(e) = &made {
        eprintln!("vpn-server: server {id}: making its DNS record failed: {e}");
    }
    let _ = s
        .mutate(|st| {
            let Some(v) = st.cloud_server_mut(id) else {
                return Ok(());
            };
            // Changed or removed meanwhile: leave the new one alone.
            if v.server.dns.as_ref().map(|d| (&d.provider, &d.name))
                != Some((&record.provider, &record.name))
            {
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
}

// ---- deleting records of servers and nodes that are gone -----------------------------------

/// Delete the queued records `ids` in the background.
pub(crate) fn spawn_cleanup(s: &Shared, ids: Vec<String>) {
    for id in ids {
        let s = s.clone();
        tokio::spawn(async move {
            if let Err(e) = cleanup(&s, &id).await {
                eprintln!("vpn-server: deleting DNS record {id} failed: {e}; trying again when the server restarts");
            }
        });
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
    let Some(entry): Option<DnsCleanup> = s
        .read(|st| st.dns_cleanup.iter().find(|c| c.id == id).cloned())
        .await
        .map_err(err)?
    else {
        return Ok(());
    };
    let provider = s
        .read(|st| st.dns_provider(&entry.provider).cloned())
        .await
        .map_err(err)?;
    let result = match provider {
        // The account is gone: nothing to delete it with.
        None => Ok(()),
        Some(p) => {
            let dns = s.providers.dns(&p.config)?;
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
