use axum::extract::{Path, State as AxState};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use vpn_i18n::tr;

use super::super::{has_network_rules, validate_config, CloudProvider};
use super::check_name;
use crate::api::{codes, MachineType, Provider, ProviderSpec};
use crate::http::{ApiErr, ApiResult, Caller, OrNotFound, Shared};
use crate::secrets;
use crate::state::ProviderRecord;
pub(crate) fn provider_failed(message: impl Into<String>) -> ApiErr {
    ApiErr::new(StatusCode::BAD_GATEWAY, codes::PROVIDER_FAILED, message)
}

fn provider_view(p: &ProviderRecord) -> Provider {
    Provider {
        id: p.id.clone(),
        name: p.name.clone(),
        config: p.config.redacted(),
        network_rules: has_network_rules(&p.config),
    }
}

// ---- providers ------------------------------------------------------------------------------

async fn list_providers(
    AxState(s): AxState<Shared>,
    caller: Caller,
) -> ApiResult<Json<Vec<Provider>>> {
    caller.admin()?;
    let list = s
        .read(|st| st.providers.iter().map(provider_view).collect())
        .await?;
    Ok(Json(list))
}

async fn create_provider(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Json(spec): Json<ProviderSpec>,
) -> ApiResult<(StatusCode, Json<Provider>)> {
    caller.admin()?;
    let name = spec.name.trim().to_string();
    check_name(&tr!("provider"), &name)?;
    validate_config(&spec.config).map_err(ApiErr::bad_request)?;
    let record = ProviderRecord {
        id: secrets::new_id(),
        name,
        config: spec.config,
    };
    let view = provider_view(&record);
    s.mutate(|st| {
        st.providers.push(record);
        Ok(())
    })
    .await?;
    Ok((StatusCode::CREATED, Json(view)))
}

async fn update_provider(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path(id): Path<String>,
    Json(spec): Json<ProviderSpec>,
) -> ApiResult<Json<Provider>> {
    caller.admin()?;
    let name = spec.name.trim().to_string();
    check_name(&tr!("provider"), &name)?;
    let view = s
        .mutate(|st| {
            let p = st
                .providers
                .iter_mut()
                .find(|p| p.id == id)
                .or_404("provider")?;
            if p.config.kind() != spec.config.kind() {
                return Err(ApiErr::bad_request(tr!(
                    "a provider can't change its kind; add a new one"
                )));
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
        st.provider(&id).or_404("provider")?;
        if st.cloud_servers.iter().any(|v| v.server.provider == id) {
            return Err(ApiErr::conflict(tr!(
                "the provider still has servers here: delete or forget them first"
            )));
        }
        if st.pools.iter().any(|p| p.pool.provider == id) {
            return Err(ApiErr::conflict(tr!(
                "pools rent their servers from this provider: delete them first"
            )));
        }
        st.providers.retain(|p| p.id != id);
        Ok(())
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The machine types new servers at the provider can have, cheapest first, as it lists them.
async fn list_machines(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path(id): Path<String>,
) -> ApiResult<Json<Vec<MachineType>>> {
    caller.admin()?;
    let (_, provider) = provider_of(&s, &id).await?;
    let types = provider.machine_types().await.map_err(provider_failed)?;
    Ok(Json(types))
}

/// The provider of cloud server record `v`.
pub(super) async fn provider_of(
    s: &Shared,
    provider: &str,
) -> ApiResult<(ProviderRecord, Box<dyn CloudProvider>)> {
    let record = s
        .read(|st| st.provider(provider).cloned())
        .await?
        .or_404("provider")?;
    let provider = s
        .providers
        .provider(&record.config)
        .map_err(ApiErr::internal)?;
    Ok((record, provider))
}

pub(super) fn routes() -> Router<Shared> {
    Router::new()
        .route(
            "/cloud/providers",
            get(list_providers).post(create_provider),
        )
        .route(
            "/cloud/providers/{id}",
            axum::routing::put(update_provider).delete(delete_provider),
        )
        .route("/cloud/providers/{id}/machines", get(list_machines))
}
