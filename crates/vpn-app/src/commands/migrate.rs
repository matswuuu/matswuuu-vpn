use tauri::{AppHandle, State};
use vpn_i18n::tr;
use vpn_server::api::{default_ssh_port, default_ssh_user, MigrationImport, NodeKind, NodeSpec};

use super::deploy::{deploy_over_ssh, deployed_certs, wait_until_up};
use crate::forms::MigrateForm;
use crate::ops::{self, OpError};
use crate::progress::Progress;
use crate::remote::{Client, ServerUrl};
use crate::store::RemoteServer;
use crate::{lock, App, CmdResult, Done};
// ---- moving a server to another machine ---------------------------------------------------

/// Move the open vpn-server to another machine: install vpn-server there over SSH (as "Create a
/// new server" does), freeze the old one and hand everything it keeps over, then record on the
/// old one where it went and point this app's logins to it at the new address.
#[tauri::command]
// korsai-ignore[blocking-in-async]: the blocking part is `Store::save` writing state.json (a few KB, in the app's own data folder) under the store lock, which keeps concurrent saves in order; moving it off this thread would need an ordered async save
pub(crate) async fn migrate(
    app: AppHandle,
    state: State<'_, App>,
    form: MigrateForm,
) -> CmdResult<Done<()>> {
    let (old, admin, has_local) = state.session(|s| {
        (
            s.server.clone(),
            s.snapshot.me.account.admin,
            s.has_local_node(),
        )
    })?;
    if !admin {
        return Err(tr!("only admins can move the server").into());
    }
    let plan = form.parse(has_local)?;
    let old_url = ServerUrl::parse(&old.url)?;
    if vpn_api::bare_host(&plan.machine.host).eq_ignore_ascii_case(&old_url.host) {
        return Err(tr!(
            "{} is where the server runs now: pick another machine",
            plan.machine.host
        )
        .into());
    }
    let (old_client, _) = state.client()?;
    // Don't set up a new machine for a server that can't be moved.
    let me = old_client.me().await?;
    if let Some(to) = me
        .server
        .migration
        .as_ref()
        .and_then(|m| m.moved_to.as_ref())
    {
        return Err(tr!("this server has moved to {to} already").into());
    }

    let known = lock(&state.known_hosts).clone();
    // Deploy, wait, freeze, hand over, record, [remove the old one], [add the node], open.
    let steps = ops::DEPLOY_STEPS + 5 + u32::from(plan.remove_old) + u32::from(plan.add_node);
    let progress = Progress::to_window(app, steps);
    let deployed = deploy_over_ssh(&plan.machine, &known, &plan.options, &progress).await?;
    progress.step(tr!("Waiting for the new vpn-server to answer"));
    let (new_client, _) = wait_until_up(&deployed).await.map_err(|e| {
        tr!(
            "vpn-server was installed on {}, but this app can't reach it at {}: {e}. Nothing \
             changed on the old server; move again once it can be reached.",
            plan.machine.host,
            deployed.url
        )
    })?;

    progress.step(tr!("Freezing {} and exporting what it keeps", old_url.host));
    let bundle = old_client.export_migration().await?;
    progress.step(tr!("Handing everything over to the new server"));
    let import = MigrationImport {
        bundle,
        local_node: plan.local_node.clone(),
        replace: plan.replace,
    };
    let imported = match new_client.import_migration(&import).await {
        Ok(imported) => imported,
        Err(e) => {
            let undo = match old_client.cancel_migration().await {
                Ok(()) => tr!("The old server manages everything again."),
                Err(c) => tr!(
                    "Unfreezing the old server failed too ({}): try again, or cancel the move on \
                     the Home page.",
                    OpError::from(c)
                ),
            };
            return Err(tr!(
                "handing over to {} failed: {}. {undo}",
                deployed.url,
                OpError::from(e)
            )
            .into());
        }
    };
    drop(import);

    // The new server has everything now, with the old keys: the rest only reports problems.
    let mut problems = Vec::new();
    progress.step(tr!("Recording the new address on the old server"));
    let completed = match old_client.complete_migration(&deployed.url).await {
        Ok(_) => true,
        Err(e) => {
            problems.push(tr!(
                "recording the new address on the old server failed ({}); it stays frozen{}",
                OpError::from(e),
                if plan.remove_old {
                    tr!(" and was not removed from its machine")
                } else {
                    String::new()
                }
            ));
            false
        }
    };
    // Clear the old server off its machine (and that machine's protocols, if nothing uses
    // them anymore).
    let mut removed = None;
    if completed && plan.remove_old {
        progress.step(tr!("Removing vpn-server from {}", old_url.host));
        match old_client
            .uninstall_migrated(plan.remove_old_protocols())
            .await
        {
            Ok(u) => removed = Some(u),
            Err(e) => problems.push(tr!(
                "removing vpn-server from the old machine failed ({}); it stays there, \
                 read-only: remove it by hand",
                OpError::from(e)
            )),
        }
    }
    let certs = deployed_certs(&deployed)?;
    let client = Client::new(&deployed.url, &old.key, &certs)?;
    if plan.add_node {
        let host = plan.machine.link_host();
        let spec = NodeSpec {
            name: host.clone().unwrap_or_else(|| plan.machine.host.clone()),
            kind: NodeKind::Local,
            host: String::new(),
            port: default_ssh_port(),
            user: default_ssh_user(),
            auth: None,
            sudo: false,
            public_host: host,
            dns: None,
            country: None,
            limit: None,
        };
        progress.step(tr!("Adding the new machine as a node"));
        if let Err(e) = client.create_node(&spec).await {
            problems.push(tr!(
                "adding the new machine as a node failed ({}); add it on the Nodes page",
                OpError::from(e)
            ));
        }
    }
    {
        let mut store = lock(&state.store);
        if let (Some(fp), Ok(url)) = (&deployed.fingerprint, ServerUrl::parse(&deployed.url)) {
            store.known_certs.insert(url.endpoint(), fp.clone());
        }
        store.repoint(&old.url, &deployed.url);
    }
    let remote = state
        .saved_remote(&old.id)
        // korsai-ignore[silent-error]: `saved_remote` fails only when the login was removed meanwhile; then the old login, pointed at the new address, is used instead
        .unwrap_or_else(|_| RemoteServer {
            url: deployed.url.clone(),
            ..old.clone()
        });
    let old_fate = match &removed {
        Some(u) => {
            let protocols = if plan.remove_old_protocols() {
                tr!("Its machine's VPN protocols were uninstalled; ")
            } else {
                String::new()
            };
            tr!(
                "{protocols}vpn-server is being removed from the old machine: {}. Tell the other \
                 accounts the new address.",
                u.removing.join(", ")
            )
        }
        None => tr!(
            "The old server answers read-only and serves the old subscriptions until you \
             stop it there (systemctl disable --now vpn-server)."
        ),
    };
    let mut info =
        tr!(
        "vpn-server moved to {} with {} account(s), {} node(s) and {} VPN user(s); the same keys \
         log in there. Subscription URLs now start with the new address: subscribers import theirs \
         again. {old_fate} Open TCP port {} on the new machine if clients can't reach it.",
        deployed.url, imported.accounts, imported.nodes, imported.users, plan.options.port
    );
    if let Some(u) = &removed {
        for line in &u.leftovers {
            info.push(' ');
            info.push_str(line.trim_end_matches('.'));
            info.push('.');
        }
    }
    for note in &imported.notes {
        info.push(' ');
        info.push_str(note.trim_end_matches('.'));
        info.push('.');
    }
    progress.step(tr!("Opening the server at its new address"));
    let snapshot = match client.snapshot().await {
        Ok(s) => s,
        Err(e) => {
            *lock(&state.session) = None;
            let save_error = state.save();
            problems.push(tr!(
                "opening it failed: {}. The login now points there; press Log in again on the Home page{}",
                OpError::from(e),
                save_error.map_or_else(String::new, |e| tr!(" ({e})"))
            ));
            return Ok(state.done((), info, Some(problems.join("; "))));
        }
    };
    let mut done = state.enter(remote, snapshot);
    done.info = Some(info);
    if !problems.is_empty() {
        done.error = Some(tr!("{}.", problems.join("; ")));
    }
    Ok(done)
}

/// The open server moved to another machine: point its logins to the new address and open it
/// there (the keys are the same).
#[tauri::command]
// korsai-ignore[blocking-in-async]: the blocking part is `Store::save` writing state.json (a few KB, in the app's own data folder) under the store lock, which keeps concurrent saves in order; moving it off this thread would need an ordered async save
pub(crate) async fn follow_move(state: State<'_, App>) -> CmdResult<Done<()>> {
    let (old, moved_to) = state.session(|s| (s.server.clone(), s.moved_to()))?;
    let moved_to = moved_to.ok_or_else(|| tr!("this server has not moved"))?;
    let client = Client::new(&moved_to, &old.key, &lock(&state.store).known_certs)?;
    let snapshot = client.snapshot().await?;
    lock(&state.store).repoint(&old.url, &moved_to);
    let remote = state.saved_remote(&old.id)?;
    let mut done = state.enter(remote, snapshot);
    done.info = Some(tr!(
        "the server moved to {moved_to}: this login opens it there from now on"
    ));
    Ok(done)
}

/// Unfreeze the open server after a move that didn't finish: it manages everything again.
#[tauri::command]
pub(crate) async fn cancel_migration(state: State<'_, App>) -> CmdResult<Done<()>> {
    let ((), error) = state
        .remote(|c| async move { c.cancel_migration().await })
        .await?;
    Ok(state.done(
        (),
        tr!("the move was cancelled: this server manages everything again"),
        error,
    ))
}
