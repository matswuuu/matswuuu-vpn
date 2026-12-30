use tauri::{AppHandle, State};
use vpn_api::routing::{exit_tag, slug, DefaultExit};
use vpn_i18n::tr;
use vpn_server::api::{LocalConnectorMode, LocalSplitDefault};

use super::device::{target, widget_changed};
use crate::forms::LocalConnectorForm;
use crate::store::LastTunnel;
use crate::tunnel::{SplitConfig, SplitExit, Tunnel, TunnelConfig, TunnelStatus};
use crate::view::Session;
use crate::{App, CmdResult, Done};

// ---- local connectors: how this account's devices connect ---------------------------------

#[tauri::command]
pub(crate) fn check_local_connector(form: LocalConnectorForm) -> CmdResult<()> {
    form.spec()?;
    Ok(())
}

/// Add a local connector of the account, or with `id` change that one. Returns its id.
#[tauri::command]
pub(crate) async fn save_local_connector(
    state: State<'_, App>,
    id: Option<String>,
    form: LocalConnectorForm,
) -> CmdResult<Done<String>> {
    let spec = form.spec()?;
    let (saved, error) = state
        .remote(|c| async move { c.save_local_connector(id.as_deref(), &spec).await })
        .await?;
    let info = tr!("{name} saved", name = saved.name);
    Ok(state.done(saved.id, info, error))
}

#[tauri::command]
// korsai-ignore[blocking-in-async]: the blocking part is `Store::save` writing state.json (a few KB, in the app's own data folder) under the store lock, which keeps concurrent saves in order; moving it off this thread would need an ordered async save
pub(crate) async fn delete_local_connector(
    state: State<'_, App>,
    id: String,
) -> CmdResult<Done<()>> {
    let name = state
        .session(|s| s.local_connector(&id).map(|c| c.name.clone()))?
        .unwrap_or_else(|| id.clone());
    let gone = id.clone();
    let ((), error) = state
        .remote(|c| async move { c.delete_local_connector(&gone).await })
        .await?;
    state.forget_tunnel(&id);
    Ok(state.done((), tr!("{name} removed"), error))
}

/// Connect this device through the account's local connector `id`: through its one protocol
/// user, or with split routing through its exits. Replaces the connection there is.
#[tauri::command]
// korsai-ignore[blocking-in-async]: the blocking part is `Store::save` in `remember_tunnel`, which saves only on Android (`cfg!(target_os = "android")`): state.json there, a few KB in the app's own data folder
pub(crate) async fn connect_local(
    app: AppHandle,
    state: State<'_, App>,
    tunnel: State<'_, Tunnel>,
    id: String,
) -> CmdResult<TunnelStatus> {
    let last = state.session(|s| {
        local_tunnel(s, &id).map(|(label, config)| LastTunnel {
            remote: s.server.id.clone(),
            user: id.clone(),
            label,
            config,
        })
    })??;
    let status = tunnel.connect(&app, target(&last)).await?;
    state.remember_tunnel(last);
    widget_changed(&app);
    Ok(status)
}

/// What connecting through local connector `id` of the open session takes: its name, and the
/// config built from the protocol users it goes through, as the session has them now.
pub(crate) fn local_tunnel(s: &Session, id: &str) -> Result<(String, TunnelConfig), String> {
    let c = s
        .local_connector(id)
        .ok_or_else(|| tr!("that connection is gone"))?;
    let config = match &c.mode {
        LocalConnectorMode::Simple { user } => TunnelConfig::Single(
            s.user(user)
                .ok_or_else(|| tr!("the subscription of {name} is gone", name = c.name))?
                .config
                .clone(),
        ),
        LocalConnectorMode::Split(spec) => {
            // Tags from the exits' nodes, numbered so that two on one node stay apart.
            let mut tags = Vec::new();
            let exits: Vec<SplitExit> = spec
                .exits
                .iter()
                .filter_map(|id| s.user(id).map(|u| (id, u)))
                .enumerate()
                .map(|(i, (id, u))| {
                    let node = s.user_label(u);
                    let tag = exit_tag(&format!("{}-{}", slug(&node, 40), i + 1));
                    tags.push((id.as_str(), tag.clone()));
                    SplitExit {
                        tag,
                        country: s.user_country(u),
                        label: node,
                        config: u.config.clone(),
                    }
                })
                .collect();
            if exits.is_empty() {
                return Err(tr!("the exits of {name} are gone", name = c.name));
            }
            let default = match &spec.default {
                LocalSplitDefault::Auto => DefaultExit::Auto,
                LocalSplitDefault::Country(cc) => DefaultExit::Country(cc.clone()),
                LocalSplitDefault::User(user) => tags
                    .iter()
                    .find(|(id, _)| id == user)
                    .map_or(DefaultExit::Auto, |(_, tag)| DefaultExit::Exit(tag.clone())),
            };
            TunnelConfig::Split(SplitConfig {
                exits,
                default,
                services: spec.services.clone(),
                dns: spec.dns.clone(),
                blocked_in_region: spec.blocked_in_region.clone(),
                available_only_inside: spec.available_only_inside.clone(),
            })
        }
    };
    Ok((c.name.clone(), config))
}

#[cfg(test)]
mod tests {
    use vpn_server::api::{LocalConnector, LocalSplitSpec};

    use super::*;
    use crate::view::tests::session;

    #[test]
    fn local_connectors_become_tunnel_configs() {
        let mut s = session();
        s.snapshot.local_connectors = Some(vec![
            LocalConnector {
                id: "l1".into(),
                account: "a1".into(),
                name: "Laptop".into(),
                mode: LocalConnectorMode::Simple { user: "u1".into() },
            },
            LocalConnector {
                id: "l2".into(),
                account: "a1".into(),
                name: "Split".into(),
                mode: LocalConnectorMode::Split(LocalSplitSpec {
                    exits: vec!["gone".into(), "u1".into()],
                    default: LocalSplitDefault::User("u1".into()),
                    ..LocalSplitSpec::default()
                }),
            },
        ]);
        let (label, config) = local_tunnel(&s, "l1").unwrap();
        assert_eq!(label, "Laptop");
        assert!(matches!(config, TunnelConfig::Single(_)));

        let (_, config) = local_tunnel(&s, "l2").unwrap();
        let TunnelConfig::Split(split) = config else {
            panic!("{config:?}")
        };
        // The exit that is gone is left out.
        assert_eq!(split.exits.len(), 1);
        assert_eq!(split.exits[0].tag, "exit-vps---xray-1");
        assert_eq!(split.exits[0].country.as_deref(), Some("NL"));
        assert_eq!(split.default, DefaultExit::Exit("exit-vps---xray-1".into()));
        assert!(local_tunnel(&s, "nope").is_err());
    }
}
