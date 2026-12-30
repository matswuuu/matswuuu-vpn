use tauri::{AppHandle, State};
use vpn_i18n::tr;
use vpn_server::cloud::{Providers, RealProviders};

use crate::cloud::{CloudServerForm, DnsProviderForm, FirewallForm, ProviderForm, ProviderKind};
use crate::view::{machine_items, AppView, MachineItem, Shown};
use crate::{App, CmdResult, Done};
// ---- cloud accounts and servers -----------------------------------------------------------

/// Reload everything from the open server, quietly (cloud servers change by themselves).
#[tauri::command]
pub(crate) async fn refresh(state: State<'_, App>) -> CmdResult<AppView> {
    let (client, id) = state.client()?;
    let snapshot = client.snapshot().await?;
    state.apply(&id, snapshot);
    Ok(state.view())
}

/// Add a cloud provider account (`id: None`) or change one; returns its id.
#[tauri::command]
pub(crate) async fn save_provider(
    state: State<'_, App>,
    id: Option<String>,
    form: ProviderForm,
) -> CmdResult<Done<String>> {
    // The stored account keeps its secrets where the form leaves them empty.
    let stored = match &id {
        None => None,
        Some(id) => Some(
            state
                .session(|s| {
                    s.snapshot
                        .cloud
                        .as_ref()
                        .and_then(|c| c.providers.iter().find(|p| &p.id == id))
                        .map(|p| p.config.clone())
                })?
                .ok_or_else(|| tr!("that cloud account is gone"))?,
        ),
    };
    let spec = form.spec(stored.as_ref())?;
    let name = spec.name.clone();
    let (provider, error) = state
        .remote(|c| async move {
            match id {
                None => c.create_provider(&spec).await,
                Some(id) => c.update_provider(&id, &spec).await,
            }
        })
        .await?;
    Ok(state.done(provider.id, tr!("cloud account {name:?} saved"), error))
}

/// The machine types a new server at cloud account `id` can have, cheapest first, as the
/// vpn-server lists them.
#[tauri::command]
pub(crate) async fn cloud_machines(
    state: State<'_, App>,
    id: String,
) -> CmdResult<Vec<MachineItem>> {
    let kind = state
        .session(|s| {
            s.snapshot
                .cloud
                .as_ref()
                .and_then(|c| c.providers.iter().find(|p| p.id == id))
                .map(|p| ProviderKind::of(&p.config))
        })?
        .ok_or_else(|| tr!("that cloud account is gone"))?;
    let (client, _) = state.client()?;
    let types = client.machine_types(&id).await?;
    Ok(machine_items(kind, &types))
}

/// The machine types a server for a new vpn-server can have at the account as filled in
/// (asked of the provider straight away: there is no vpn-server yet), cheapest first.
#[tauri::command]
pub(crate) async fn deploy_machines(provider: ProviderForm) -> CmdResult<Vec<MachineItem>> {
    let config = provider.config(None)?;
    let types = RealProviders.provider(&config)?.machine_types().await?;
    Ok(machine_items(provider.kind, &types))
}

#[tauri::command]
pub(crate) async fn delete_provider(state: State<'_, App>, id: String) -> CmdResult<Done<()>> {
    let ((), error) = state
        .remote(|c| async move { c.delete_provider(&id).await })
        .await?;
    Ok(state.done((), tr!("cloud account deleted"), error))
}

/// Add the server's DNS provider, or change it.
#[tauri::command]
pub(crate) async fn save_dns_provider(
    state: State<'_, App>,
    form: DnsProviderForm,
) -> CmdResult<Done<()>> {
    // An empty secret keeps the stored one, if the provider stays the same kind.
    let stored = state.session(|s| {
        s.snapshot
            .dns
            .as_ref()
            .and_then(|d| d.provider.as_ref())
            .map(|p| p.config.kind())
    })?;
    let config = form.config(stored == Some(form.kind.name()))?;
    let label = config.label();
    let (_, error) = state
        .remote(|c| async move { c.set_dns_provider(&config).await })
        .await?;
    Ok(state.done((), tr!("DNS provider {label} saved"), error))
}

#[tauri::command]
pub(crate) async fn delete_dns_provider(state: State<'_, App>) -> CmdResult<Done<()>> {
    let ((), error) = state
        .remote(|c| async move { c.delete_dns_provider().await })
        .await?;
    Ok(state.done((), tr!("DNS provider removed"), error))
}

/// Rent a new server through the vpn-server, which adds it as a node once it is set up.
/// Shows its SSH key, which the vpn-server returns only this once.
#[tauri::command]
pub(crate) async fn create_cloud_server(
    app: AppHandle,
    state: State<'_, App>,
    form: CloudServerForm,
) -> CmdResult<Done<Shown>> {
    let spec = form.spec()?;
    let what = tr!("Ordering {:?} from the cloud provider", spec.name);
    let (created, error) = state
        .remote_steps(
            app,
            what,
            |c| async move { c.create_cloud_server(&spec).await },
        )
        .await?;
    let s = &created.server;
    let shown = Shown::ssh_key(&s.name, &created.ssh_private_key, None);
    Ok(state.done(
        shown,
        tr!(
            "{} is starting; it becomes a node in a few minutes. Save its SSH key now: it is \
             shown only once.",
            s.name
        ),
        error,
    ))
}

/// Delete a cloud server at its provider (and its node), or with `forget` only forget it.
#[tauri::command]
pub(crate) async fn delete_cloud_server(
    state: State<'_, App>,
    id: String,
    forget: bool,
) -> CmdResult<Done<()>> {
    let ((), error) = state
        .remote(|c| async move { c.delete_cloud_server(&id, forget).await })
        .await?;
    let info = if forget {
        tr!("forgotten; the server keeps running at the provider")
    } else {
        tr!("the server is being deleted at the provider")
    };
    Ok(state.done((), info, error))
}

/// Replace a cloud server's firewall, on the server itself and at the provider.
#[tauri::command]
pub(crate) async fn set_firewall(
    app: AppHandle,
    state: State<'_, App>,
    id: String,
    form: FirewallForm,
) -> CmdResult<Done<()>> {
    let spec = form.spec()?;
    let what = tr!("Applying the firewall on the server and at the provider");
    let (firewall, error) = state
        .remote_steps(
            app,
            what,
            |c| async move { c.set_firewall(&id, &spec).await },
        )
        .await?;
    let places = firewall
        .applied
        .iter()
        .map(|a| match a.as_str() {
            "provider" => tr!("at the provider"),
            "host" => tr!("on the server"),
            other => other.to_string(),
        })
        .collect::<Vec<_>>()
        .join(&tr!(" and "));
    let info = if places.is_empty() {
        tr!("firewall saved; it applies once the server is ready")
    } else {
        tr!("firewall applied {places}")
    };
    Ok(state.done((), info, error))
}
