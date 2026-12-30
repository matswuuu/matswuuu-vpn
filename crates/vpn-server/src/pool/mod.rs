//! Pools: a node on rented cloud servers, one at a time, moved to a new server once its
//! address is blocked (see [`crate::api::PoolSpec`]).
//!
//! What a pool does runs in its steps ([`spawn_step`]), one at a time per pool: rent its first
//! server, check the address when that is due (or asked for), rent a server to take over once
//! the address is blocked, and move the node there when that server is ready ([`rebuild`]). A
//! step runs when something happens to the pool (it is created, asked to check or to replace
//! its server), and for every pool every few seconds ([`spawn`]): that is how a pool learns
//! that its new server is ready or failed (see `cloud::routes::provision`), and how it picks
//! up after a restart.

mod check;
mod rebuild;
mod subscribe;

use axum::extract::{Path, Query, State as AxState};
use axum::http::StatusCode;
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use vpn_i18n::tr;

pub(crate) use check::{AddressCheck, AddressVerdict, BlockLists};
pub(crate) use subscribe::subscribe_soon;

use crate::api::{
    CloudServerStatus, Pool, PoolCheck, PoolSettings, PoolSpec, PoolStatus, DEFAULT_CLOUD_USER,
    DEFAULT_POOL_CHECK_MINUTES, MAX_POOL_NAME, POOL_CHECK_MINUTES,
};
use crate::cloud::routes::{check_name, check_rules, launch, spawn_delete, Launch};
use crate::cloud::{random_ssh_port, validate_admin_user, validate_machine};
use crate::http::{ApiErr, ApiResult, Caller, OrNotFound, Shared};
use crate::secrets;
use crate::state::{CloudServerRecord, PoolRecord, State};
use crate::util::now;

/// Servers in a row that may fail to take over before the pool stops trying until its next
/// check finds the address still blocked.
const MAX_FAILURES: u32 = 3;
/// Checks in a row that must find the address dropped by the DPI before it is replaced (a
/// probe can miss once); being in the list of blocked subnets is enough at once.
const STRIKES: u32 = 2;

pub(crate) fn routes() -> Router<Shared> {
    Router::new()
        .route("/pools", get(list).post(create))
        .route("/pools/{id}", put(update).delete(remove))
        .route("/pools/{id}/check", post(check_now))
        .route("/pools/{id}/replace", post(replace_now))
}

/// Step every pool now and then: checks fall due, their servers get ready (or fail) while
/// being set up, and a restart left steps undone. Checks interrupted by the restart are no
/// longer running.
pub(crate) fn spawn(s: Shared) {
    tokio::spawn(async move {
        let reset = s
            .mutate(|st| {
                for p in &mut st.pools {
                    p.pool.checking = false;
                }
                Ok(())
            })
            .await;
        if let Err(e) = reset {
            eprintln!("vpn-server: pools: {}", e.body.message);
        }
        // Subscriptions that could not be added before the restart.
        subscribe_soon(&s, None);
        loop {
            // A server that moved away leaves its pools to the new one.
            if let Ok(Some(ids)) = s
                .read(|st| {
                    st.migration.is_none().then(|| {
                        st.pools
                            .iter()
                            .map(|p| p.pool.id.clone())
                            .collect::<Vec<_>>()
                    })
                })
                .await
            {
                for id in ids {
                    spawn_step(&s, &id);
                }
            }
            tokio::time::sleep(s.cloud_timings.poll).await;
        }
    });
}

// ---- routes ---------------------------------------------------------------------------------

async fn list(AxState(s): AxState<Shared>, caller: Caller) -> ApiResult<Json<Vec<Pool>>> {
    caller.admin()?;
    let pools = s
        .read(|st| st.pools.iter().map(|p| p.pool.clone()).collect())
        .await?;
    Ok(Json(pools))
}

fn check_minutes(minutes: u32) -> ApiResult<u32> {
    if POOL_CHECK_MINUTES.contains(&minutes) {
        Ok(minutes)
    } else {
        Err(ApiErr::bad_request(tr!(
            "pools check every {}-{} minutes",
            POOL_CHECK_MINUTES.start(),
            POOL_CHECK_MINUTES.end()
        )))
    }
}

/// Create a pool and rent its first server; the provider's answer to that shows here (no
/// capacity, say), and then there is no pool.
async fn create(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Json(spec): Json<PoolSpec>,
) -> ApiResult<(StatusCode, Json<Pool>)> {
    caller.admin()?;
    let name = spec.name.trim().to_string();
    check_name(&tr!("pool"), &name)?;
    if name.len() > MAX_POOL_NAME {
        return Err(ApiErr::bad_request(tr!(
            "pool names are at most {MAX_POOL_NAME} characters"
        )));
    }
    let user = spec
        .user
        .as_deref()
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .unwrap_or(DEFAULT_CLOUD_USER)
        .to_string();
    validate_admin_user(&user).map_err(ApiErr::bad_request)?;
    check_rules(&spec.firewall, &spec.ssh_sources)?;
    let check_minutes = check_minutes(spec.check_minutes.unwrap_or(DEFAULT_POOL_CHECK_MINUTES))?;
    let pool = Pool {
        id: secrets::new_id(),
        name,
        provider: spec.provider,
        machine: spec.machine,
        user,
        ssh_sources: spec.ssh_sources,
        firewall: spec.firewall,
        check_minutes,
        auto: true,
        status: PoolStatus::Starting,
        message: Some(tr!("renting its first server")),
        node: None,
        server: None,
        pending: None,
        last_check: None,
        checking: false,
        replaced: 0,
        created: now(),
    };
    let id = pool.id.clone();
    let turn = Turn::first(&s, &id).await;
    s.mutate(|st| {
        let provider = st.provider(&pool.provider).or_404("provider")?;
        validate_machine(&provider.config, &pool.machine).map_err(ApiErr::bad_request)?;
        if st.pools.iter().any(|p| p.pool.name == pool.name) {
            return Err(ApiErr::conflict(tr!(
                "there is a pool called {:?} already",
                pool.name
            )));
        }
        st.pools.push(PoolRecord {
            pool,
            installs: Vec::new(),
            users: Vec::new(),
            connectors: Vec::new(),
            strikes: 0,
            failures: 0,
            check_asked: false,
            launched: 0,
        });
        Ok(())
    })
    .await?;
    if let Err(e) = rent(&s, &id).await {
        s.mutate(|st| {
            st.pools.retain(|p| p.pool.id != id);
            Ok(())
        })
        .await?;
        return Err(e);
    }
    turn.release().await;
    let view = s
        .read(|st| st.pool(&id).map(|p| p.pool.clone()))
        .await?
        .or_404("pool")?;
    Ok((StatusCode::CREATED, Json(view)))
}

async fn update(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path(id): Path<String>,
    Json(settings): Json<PoolSettings>,
) -> ApiResult<Json<Pool>> {
    caller.admin()?;
    let minutes = settings.check_minutes.map(check_minutes).transpose()?;
    let view = s
        .mutate(|st| {
            let provider = {
                let p = st.pool(&id).or_404("pool")?;
                st.provider(&p.pool.provider).cloned().or_404("provider")?
            };
            let p = st.pool_mut(&id).or_404("pool")?;
            if let Some(machine) = settings.machine {
                validate_machine(&provider.config, &machine).map_err(ApiErr::bad_request)?;
                p.pool.machine = machine;
            }
            if let Some(minutes) = minutes {
                p.pool.check_minutes = minutes;
            }
            if let Some(auto) = settings.auto {
                p.pool.auto = auto;
            }
            Ok(p.pool.clone())
        })
        .await?;
    // A check may be due now, or a blocked address be replaced.
    spawn_step(&s, &id);
    Ok(Json(view))
}

#[derive(Debug, Deserialize)]
struct RemoveQuery {
    /// Only forget the pool: its node and servers stay, as an ordinary node and servers.
    #[serde(default)]
    forget: bool,
}

/// Delete a pool: its node is forgotten (with its DNS record) and its servers are deleted at
/// the provider, in the background. With `forget=true` its node and servers stay as they are,
/// no longer a pool's.
async fn remove(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path(id): Path<String>,
    Query(q): Query<RemoveQuery>,
) -> ApiResult<StatusCode> {
    caller.admin()?;
    let (deleting, cleanup) = s
        .mutate(|st| {
            let p = st.pool(&id).cloned().or_404("pool")?;
            if q.forget {
                if matches!(p.pool.status, PoolStatus::Starting | PoolStatus::Replacing) {
                    return Err(ApiErr::conflict(tr!(
                        "the pool is setting up a server: delete the pool, or forget it once \
                         that is done"
                    )));
                }
                for v in &mut st.cloud_servers {
                    if v.server.pool.as_deref() == Some(id.as_str()) {
                        v.server.pool = None;
                    }
                }
                st.pools.retain(|p| p.pool.id != id);
                return Ok((Vec::new(), Vec::new()));
            }
            let creating = st.cloud_servers.iter().find(|v| {
                v.server.pool.as_deref() == Some(id.as_str())
                    && v.provider_data.is_null()
                    && v.server.status == CloudServerStatus::Provisioning
            });
            if creating.is_some() {
                return Err(ApiErr::conflict(tr!(
                    "the provider is still creating a server of the pool; try again in a moment"
                )));
            }
            let mut cleanup = p
                .pool
                .node
                .as_deref()
                .map(|node| st.remove_node(node))
                .unwrap_or_default();
            let mut deleting = Vec::new();
            let mut records = Vec::new();
            for v in &mut st.cloud_servers {
                if v.server.pool.as_deref() != Some(id.as_str()) {
                    continue;
                }
                v.server.node = None;
                v.pending_auth = None;
                if v.server.status != CloudServerStatus::Deleting {
                    v.server.status = CloudServerStatus::Deleting;
                    v.server.message = Some(tr!("deleting it at the provider"));
                    deleting.push(v.server.id.clone());
                }
                records.extend(v.take_dns());
            }
            // Deleted at the DNS provider in the background, like the node's.
            cleanup.extend(st.queue_dns_cleanup(records));
            st.pools.retain(|p| p.pool.id != id);
            Ok((deleting, cleanup))
        })
        .await?;
    crate::cloud::dns::routes::spawn_cleanup(&s, cleanup);
    // Its node may have been a split-routing exit.
    crate::routing::reconcile_soon(&s, None);
    for server in deleting {
        spawn_delete(&s, server);
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Check the pool's address now (in the background: `202`); the answer is its `last_check`.
async fn check_now(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path(id): Path<String>,
) -> ApiResult<(StatusCode, Json<Pool>)> {
    caller.admin()?;
    let view = s
        .mutate(|st| {
            let p = st.pool_mut(&id).or_404("pool")?;
            if p.pool.server.is_none() {
                return Err(ApiErr::conflict(tr!("the pool has no server to check yet")));
            }
            p.check_asked = true;
            Ok(p.pool.clone())
        })
        .await?;
    spawn_step(&s, &id);
    Ok((StatusCode::ACCEPTED, Json(view)))
}

/// Move the pool's node to a new server now, blocked or not (in the background: `202`); a pool
/// that failed to start tries again.
async fn replace_now(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path(id): Path<String>,
) -> ApiResult<(StatusCode, Json<Pool>)> {
    caller.admin()?;
    let view = s
        .mutate(|st| {
            let p = st.pool_mut(&id).or_404("pool")?;
            if matches!(p.pool.status, PoolStatus::Starting | PoolStatus::Replacing) {
                return Err(ApiErr::conflict(tr!(
                    "the pool is setting up a server already"
                )));
            }
            p.pool.status = if p.pool.node.is_some() {
                PoolStatus::Replacing
            } else {
                PoolStatus::Starting
            };
            p.pool.pending = None;
            p.failures = 0;
            p.pool.message = Some(tr!("renting a new server, as asked"));
            Ok(p.pool.clone())
        })
        .await?;
    spawn_step(&s, &id);
    Ok((StatusCode::ACCEPTED, Json(view)))
}

// ---- steps ----------------------------------------------------------------------------------

/// Run a step of pool `id` in the background (see [`step`]), unless one runs already: that one
/// then runs once more.
pub(crate) fn spawn_step(s: &Shared, id: &str) {
    let s = s.clone();
    let id = id.to_string();
    tokio::spawn(vpn_i18n::scoped(async move {
        if let Some(turn) = Turn::take(&s, &id).await {
            turn.run().await;
        }
    }));
}

/// A pool's turn to run steps: its entry in [`crate::http::Server::pool_runs`], whose flag asks
/// for another round. One at a time per pool.
struct Turn {
    s: Shared,
    id: String,
    held: bool,
}

impl Turn {
    fn new(s: &Shared, id: &str) -> Self {
        Self {
            s: s.clone(),
            id: id.to_string(),
            held: true,
        }
    }

    /// The turn of pool `id`, being created: nothing else knows it yet.
    async fn first(s: &Shared, id: &str) -> Self {
        s.pool_runs.lock().await.insert(id.to_string(), false);
        Self::new(s, id)
    }

    /// The pool's turn, unless its steps run already: then they run once more.
    async fn take(s: &Shared, id: &str) -> Option<Self> {
        let mut runs = s.pool_runs.lock().await;
        if let Some(again) = runs.get_mut(id) {
            *again = true;
            return None;
        }
        runs.insert(id.to_string(), false);
        Some(Self::new(s, id))
    }

    /// Whether another round was asked for meanwhile; if not, the turn is given up.
    async fn again(&mut self) -> bool {
        let mut runs = self.s.pool_runs.lock().await;
        match runs.get_mut(&self.id) {
            Some(again) if *again => {
                *again = false;
                true
            }
            _ => {
                runs.remove(&self.id);
                self.held = false;
                false
            }
        }
    }

    /// Run steps until no more are asked for.
    async fn run(mut self) {
        loop {
            step(&self.s, &self.id).await;
            if !self.again().await {
                break;
            }
        }
    }

    /// Give the turn up; steps asked for meanwhile run now, in the background.
    async fn release(mut self) {
        if self.again().await {
            tokio::spawn(vpn_i18n::scoped(self.run()));
        }
    }
}

impl Drop for Turn {
    /// A step that panicked, or a pool that could not be created, gives the turn up too: at
    /// once, or in the background while the table is busy.
    fn drop(&mut self) {
        if !self.held {
            return;
        }
        let id = std::mem::take(&mut self.id);
        if let Ok(mut runs) = self.s.pool_runs.try_lock() {
            runs.remove(&id);
        } else {
            let s = self.s.clone();
            tokio::spawn(async move {
                s.pool_runs.lock().await.remove(&id);
            });
        }
    }
}

/// Do what pool `id` needs next: set up a server, take one over, or check the address.
async fn step(s: &Shared, id: &str) {
    let Ok(Some((p, pending))) = s
        .read(|st| {
            let p = st.pool(id).filter(|_| st.migration.is_none())?.clone();
            let pending = p
                .pool
                .pending
                .as_deref()
                .and_then(|v| st.cloud_server(v))
                .cloned();
            Some((p, pending))
        })
        .await
    else {
        return;
    };
    match p.pool.status {
        PoolStatus::Starting | PoolStatus::Replacing => match (&p.pool.pending, pending) {
            (None, _) => {
                if let Err(e) = rent(s, id).await {
                    failed(s, id, None, e.body.message).await;
                }
            }
            (Some(_), None) => {
                failed(s, id, None, tr!("its new server was forgotten")).await;
            }
            (Some(_), Some(v)) => match v.server.status {
                // Being set up, in the background (see `cloud::routes::provision`).
                CloudServerStatus::Provisioning | CloudServerStatus::Configuring => {}
                CloudServerStatus::Failed => {
                    let message = v
                        .server
                        .message
                        .clone()
                        .unwrap_or_else(|| tr!("setting it up failed"));
                    failed(s, id, Some(&v), message).await;
                }
                CloudServerStatus::Deleting => {
                    failed(s, id, None, tr!("its new server is being deleted")).await;
                }
                CloudServerStatus::Ready => take_over(s, &p, &v).await,
            },
        },
        PoolStatus::Active | PoolStatus::Failed => {
            if due(&p, now()) {
                check(s, &p).await;
            }
        }
    }
}

/// Rent the pool's next server; it takes over once it is ready. The pool's message, set by
/// whatever asked for it (a blocked address, say), stays.
async fn rent(s: &Shared, id: &str) -> ApiResult<()> {
    let server = secrets::new_id();
    let p = s
        .mutate(|st| {
            let p = st.pool_mut(id).or_404("pool")?;
            p.launched += 1;
            p.pool.pending = Some(server.clone());
            Ok(p.clone())
        })
        .await?;
    launch(
        s,
        Launch {
            id: server,
            provider: p.pool.provider.clone(),
            name: format!("{}-{}", p.pool.name, p.launched),
            machine: p.pool.machine.clone(),
            user: p.pool.user.clone(),
            ssh_port: random_ssh_port(),
            ssh_sources: p.pool.ssh_sources.clone(),
            firewall: p.pool.firewall.clone(),
            keep_key: true,
            dns: None,
            pool: Some(p.pool.id.clone()),
        },
    )
    .await
    .map(|_| ())
}

/// A server for pool `id` could not take over (`v`, if there is one, is deleted): try another,
/// or after [`MAX_FAILURES`] in a row stop until the next check.
async fn failed(s: &Shared, id: &str, v: Option<&CloudServerRecord>, message: String) {
    eprintln!("vpn-server: pool {id}: {message}");
    let server = v.map(|v| v.server.id.clone());
    let outcome = s
        .mutate(|st| {
            let delete = server.as_deref().and_then(|v| discard(st, v));
            let Some(p) = st.pool_mut(id) else {
                return Ok((delete, false));
            };
            p.pool.pending = None;
            p.failures += 1;
            let retry = p.failures < MAX_FAILURES;
            if retry {
                p.pool.message = Some(tr!("{message}; trying another server"));
            } else {
                p.pool.status = PoolStatus::Failed;
                p.pool.message = Some(tr!(
                    "{} servers in a row failed, the last one: {message}",
                    p.failures
                ));
            }
            Ok((delete, retry))
        })
        .await;
    match outcome {
        Ok((delete, retry)) => {
            if let Some(v) = delete {
                spawn_delete(s, v);
            }
            if retry {
                spawn_step(s, id);
            }
        }
        Err(e) => eprintln!("vpn-server: pool {id}: {}", e.body.message),
    }
}

/// Let go of cloud server `id`, no longer of use: deleted at the provider (returned, to delete
/// in the background) or, if the provider never made it, only forgotten.
fn discard(st: &mut State, id: &str) -> Option<String> {
    let v = st.cloud_server_mut(id)?;
    if v.provider_data.is_null() {
        st.cloud_servers.retain(|v| v.server.id != id);
        return None;
    }
    v.server.node = None;
    v.pending_auth = None;
    if v.server.status == CloudServerStatus::Deleting {
        return None;
    }
    v.server.status = CloudServerStatus::Deleting;
    v.server.message = Some(tr!("deleting it at the provider"));
    Some(id.to_string())
}

/// Whether pool `p` checks its address now: asked to, or `check_minutes` after the last check.
fn due(p: &PoolRecord, now: u64) -> bool {
    if p.pool.server.is_none() || p.pool.node.is_none() {
        return false;
    }
    p.check_asked
        || p.pool
            .last_check
            .as_ref()
            .is_none_or(|c| now >= c.at + u64::from(p.pool.check_minutes) * 60)
}

/// What a check of `ip` found, as kept on the pool.
fn check_record(ip: &str, result: &Result<AddressVerdict, String>) -> PoolCheck {
    match result {
        Ok(v) => PoolCheck {
            at: now(),
            ip: ip.to_string(),
            blocked: v.blocked(),
            findings: v.findings.clone(),
            error: None,
        },
        Err(e) => PoolCheck {
            at: now(),
            ip: ip.to_string(),
            blocked: false,
            findings: Vec::new(),
            error: Some(e.clone()),
        },
    }
}

/// Check the address of pool `p`'s server; once it is blocked, and the pool replaces blocked
/// servers, rent one to take over.
async fn check(s: &Shared, p: &PoolRecord) {
    let id = &p.pool.id;
    let ip = s
        .read(|st| {
            let server = p.pool.server.as_deref().and_then(|v| st.cloud_server(v));
            server.and_then(|v| v.server.public_ip.clone()).or_else(|| {
                p.pool
                    .node
                    .as_deref()
                    .and_then(|n| st.node(n))
                    .map(|n| n.host.clone())
            })
        })
        .await;
    let Ok(Some(ip)) = ip else {
        return;
    };
    let started = s
        .mutate(|st| {
            if let Some(p) = st.pool_mut(id) {
                p.pool.checking = true;
                p.check_asked = false;
            }
            Ok(())
        })
        .await;
    if let Err(e) = started {
        eprintln!("vpn-server: pool {id}: {}", e.body.message);
        return;
    }
    let result = s.check_address(&ip).await;
    let record = check_record(&ip, &result);
    let replace = s
        .mutate(|st| {
            let server = {
                let Some(p) = st.pool_mut(id) else {
                    return Ok(false);
                };
                p.pool.checking = false;
                p.pool.last_check = Some(record);
                let Ok(v) = &result else {
                    return Ok(false);
                };
                p.strikes = if !v.listed.is_empty() {
                    STRIKES
                } else if v.dropped {
                    p.strikes + 1
                } else {
                    0
                };
                let replace = v.blocked()
                    && p.strikes >= STRIKES
                    && p.pool.auto
                    && p.pool.status != PoolStatus::Replacing;
                if replace {
                    p.pool.status = PoolStatus::Replacing;
                    p.pool.pending = None;
                    p.failures = 0;
                    p.pool.message = Some(tr!("{ip} is blocked: renting a server to take over"));
                }
                p.pool.server.clone()
            };
            let blocked = result.as_ref().is_ok_and(AddressVerdict::blocked);
            if let Some(v) = server.and_then(|v| st.cloud_server_mut(&v)) {
                v.server.blocked = blocked;
            }
            Ok(st
                .pool(id)
                .is_some_and(|p| p.pool.status == PoolStatus::Replacing))
        })
        .await;
    match replace {
        Ok(true) => spawn_step(s, id),
        Ok(false) => {}
        Err(e) => eprintln!("vpn-server: pool {id}: {}", e.body.message),
    }
}

/// Make server `v`, ready, the pool's: its first server becomes its node, a later one takes the
/// node over (see [`rebuild::take_over`]). An address found blocked already doesn't.
async fn take_over(s: &Shared, p: &PoolRecord, v: &CloudServerRecord) {
    let id = &p.pool.id;
    let Some(ip) = &v.server.public_ip else {
        failed(s, id, Some(v), tr!("its new server has no address")).await;
        return;
    };
    let result = s.check_address(ip).await;
    if let Ok(verdict) = &result {
        if verdict.blocked() {
            let message = tr!(
                "the new server's address {ip} is blocked too: {}",
                verdict.findings.join("; ")
            );
            failed(s, id, Some(v), message).await;
            return;
        }
    }
    let checked = check_record(ip, &result);
    let moved = match &p.pool.node {
        None => rebuild::first_node(s, p, v, checked).await,
        Some(node) => rebuild::take_over(s, p, node, v, checked).await,
    };
    if let Err(message) = moved {
        failed(s, id, Some(v), message).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool(last: Option<u64>) -> PoolRecord {
        PoolRecord {
            pool: Pool {
                id: "p".into(),
                name: "edge".into(),
                provider: "oci".into(),
                machine: crate::api::Machine {
                    name: "VM.Standard.E2.1.Micro".into(),
                    ocpus: None,
                    memory_gb: None,
                },
                user: DEFAULT_CLOUD_USER.into(),
                ssh_sources: Vec::new(),
                firewall: Vec::new(),
                check_minutes: 30,
                auto: true,
                status: PoolStatus::Active,
                message: None,
                node: Some("n".into()),
                server: Some("v".into()),
                pending: None,
                last_check: last.map(|at| PoolCheck {
                    at,
                    ip: "203.0.113.7".into(),
                    blocked: false,
                    findings: Vec::new(),
                    error: None,
                }),
                checking: false,
                replaced: 0,
                created: 0,
            },
            installs: Vec::new(),
            users: Vec::new(),
            connectors: Vec::new(),
            strikes: 0,
            failures: 0,
            check_asked: false,
            launched: 1,
        }
    }

    #[test]
    fn checks_fall_due_every_check_minutes_or_when_asked() {
        assert!(due(&pool(None), 1_000));
        assert!(!due(&pool(Some(1_000)), 1_000 + 29 * 60));
        assert!(due(&pool(Some(1_000)), 1_000 + 30 * 60));
        let mut asked = pool(Some(1_000));
        asked.check_asked = true;
        assert!(due(&asked, 1_000));
        // Nothing to check without a server.
        let mut starting = pool(None);
        starting.pool.server = None;
        assert!(!due(&starting, 1_000));
    }
}
