use std::collections::BTreeMap;
use std::time::Duration;

use tauri::{AppHandle, State};
use vpn_api::runner::ssh_client::ConnectError;
use vpn_i18n::tr;
use vpn_server::api::{default_ssh_port, default_ssh_user, CloudServerImport, NodeKind, NodeSpec};

use crate::cloud::{self, CloudDeployForm};
use crate::forms::DeployForm;
use crate::ops::{self, OpError};
use crate::progress::Progress;
use crate::remote::{Client, RemoteError, ServerUrl, Snapshot};
use crate::store::{Auth, RemoteServer, SshMachine};
use crate::view::Shown;
use crate::{lock, App, CmdResult, Done};
/// Install vpn-server on a machine over SSH, then log in to it as its admin.
#[tauri::command]
// korsai-ignore[blocking-in-async]: the blocking part is `Store::save` writing state.json (a few KB, in the app's own data folder) under the store lock, which keeps concurrent saves in order; moving it off this thread would need an ordered async save
pub(crate) async fn deploy(
    app: AppHandle,
    state: State<'_, App>,
    form: DeployForm,
) -> CmdResult<Done<()>> {
    let (machine, options) = form.parse()?;
    let known = lock(&state.known_hosts).clone();
    let progress = Progress::to_window(app, ops::DEPLOY_STEPS + first_login_steps(form.add_node));
    let name = machine.link_host().unwrap_or_else(|| machine.host.clone());
    let node = form.add_node.then(|| NodeSpec {
        name: name.clone(),
        kind: NodeKind::Local,
        host: String::new(),
        port: default_ssh_port(),
        user: default_ssh_user(),
        auth: None,
        sudo: false,
        public_host: machine.link_host(),
        dns: None,
        country: None,
        limit: None,
    });
    let deployed = ops::deploy_server(&machine, &known, &options, &progress).await?;
    // The server is installed now: whatever happens next, keep its key.
    let login = first_login(&deployed, node, &progress).await;
    if let (Some(fp), Ok(url)) = (&deployed.fingerprint, ServerUrl::parse(&deployed.url)) {
        lock(&state.store)
            .known_certs
            .insert(url.endpoint(), fp.clone());
    }
    let remote = RemoteServer::new(name, &deployed.url, &deployed.key);
    Ok(match login {
        Ok(snapshot) => {
            let mut done = state.enter(remote, snapshot);
            done.info = Some(tr!(
                "vpn-server is running at {}; its admin key is saved in this app. Open TCP \
                 port {} in the machine's firewall if clients can't reach it.",
                deployed.url,
                options.port
            ));
            done
        }
        Err(e) => {
            let save_error = state.keep_login(remote);
            let error = tr!(
                "vpn-server was installed at {}, but logging in failed: {e}. The login is saved: \
                 open the port in the firewall and press Log in again on the Home page.{}",
                deployed.url,
                save_error.map_or_else(String::new, |e| tr!(" ({e})"))
            );
            state.done((), None, Some(error))
        }
    })
}

/// Wait for a freshly started server to answer, add the machine as a node if asked, and
/// fetch everything.
pub(crate) async fn first_login(
    deployed: &ops::Deployed,
    node: Option<NodeSpec>,
    progress: &Progress,
) -> Result<Snapshot, OpError> {
    progress.step(tr!("Waiting for vpn-server to answer"));
    let (client, snapshot) = wait_until_up(deployed).await?;
    let has_local = snapshot.nodes.iter().any(|n| {
        n.connection
            .as_ref()
            .is_some_and(|c| c.kind == NodeKind::Local)
    });
    match node {
        Some(spec) if !has_local => {
            progress.step(tr!("Adding this machine as a node"));
            client.create_node(&spec).await?;
            Ok(client.snapshot().await?)
        }
        _ => Ok(snapshot),
    }
}

/// The steps [`first_login`] reports: waiting, and adding the node if asked.
pub(crate) fn first_login_steps(add_node: bool) -> u32 {
    1 + u32::from(add_node)
}

/// The certificate a freshly set up server has (read over SSH), to trust it without asking.
pub(crate) fn deployed_certs(
    deployed: &ops::Deployed,
) -> Result<BTreeMap<String, String>, OpError> {
    let mut certs = BTreeMap::new();
    if let Some(fp) = &deployed.fingerprint {
        certs.insert(ServerUrl::parse(&deployed.url)?.endpoint(), fp.clone());
    }
    Ok(certs)
}

/// Wait for a freshly started server to answer; a client for it with its admin key, and what
/// it has.
pub(crate) async fn wait_until_up(deployed: &ops::Deployed) -> Result<(Client, Snapshot), OpError> {
    let client = Client::new(&deployed.url, &deployed.key, &deployed_certs(deployed)?)?;
    let (mut attempt, mut timeouts) = (0, 0);
    loop {
        match client.snapshot().await {
            Ok(s) => return Ok((client, s)),
            // A server still starting refuses connections; one that times out is behind a
            // firewall, and waiting longer won't change that.
            Err(e @ (RemoteError::Other(_) | RemoteError::TimedOut { .. }))
                if attempt < 15 && timeouts < 2 =>
            {
                attempt += 1;
                if matches!(e, RemoteError::TimedOut { .. }) {
                    timeouts += 1;
                }
                tokio::time::sleep(Duration::from_millis(700)).await;
            }
            Err(e @ RemoteError::TimedOut { .. }) => {
                let port = ServerUrl::parse(&deployed.url).map_or(0, |u| u.port);
                return Err(OpError::Failed(tr!(
                    "{e}: vpn-server runs, but a firewall drops connections to TCP port {port}. \
                     Allow incoming TCP {port} at the hosting provider (security group, cloud \
                     firewall) and in the machine's own firewall"
                )));
            }
            Err(e) => return Err(e.into()),
        }
    }
}

/// Rent a server from a cloud provider, protected on its first boot, install vpn-server on it
/// over SSH, and log in to it. Shows the server's SSH key (its admin user's, shown only once).
#[tauri::command]
// korsai-ignore[blocking-in-async]: the blocking part is `Store::save` writing state.json (a few KB, in the app's own data folder) under the store lock, which keeps concurrent saves in order; moving it off this thread would need an ordered async save
pub(crate) async fn deploy_cloud(
    app: AppHandle,
    state: State<'_, App>,
    form: CloudDeployForm,
) -> CmdResult<Done<Shown>> {
    let plan = form.parse()?;
    let steps = cloud::RENT_STEPS
        + ops::DEPLOY_STEPS
        + first_login_steps(form.add_node)
        + u32::from(form.keep_provider);
    let progress = Progress::to_window(app, steps);
    let rented = cloud::rent(&plan.rent, &progress).await?;
    let ip = &rented.public_ip;
    let machine = SshMachine {
        host: ip.clone(),
        port: plan.rent.ssh_port,
        user: plan.rent.user.clone(),
        auth: Auth::Key {
            private_key: rented.key.private.clone(),
            passphrase: String::new(),
        },
        sudo: true,
    };
    // The host key the machine reported through the provider: nothing to ask about.
    let known = BTreeMap::from([(machine.endpoint(), rented.host_key.clone())]);
    let deployed = match deploy_over_ssh(&machine, &known, &plan.options, &progress).await {
        Ok(d) => d,
        Err(e) => {
            let id = &rented.server.id;
            return Err(cloud::remove_after(
                &plan.rent.config,
                rented.provider.as_ref(),
                &rented.data,
                id,
                e,
                &progress,
            )
            .await
            .into());
        }
    };
    let name = &plan.rent.name;
    let shown = Shown::ssh_key(
        name,
        &rented.key.private,
        Some((&machine.user, ip, machine.port)),
    );
    let node = form.add_node.then(|| NodeSpec {
        name: name.clone(),
        kind: NodeKind::Local,
        host: String::new(),
        port: default_ssh_port(),
        user: default_ssh_user(),
        auth: None,
        sudo: false,
        public_host: Some(ip.clone()),
        dns: None,
        country: None,
        limit: None,
    });
    // vpn-server is installed now: whatever happens next, keep the server and its key.
    let login = first_login(&deployed, node, &progress).await;
    let mut certs = BTreeMap::new();
    if let (Some(fp), Ok(url)) = (&deployed.fingerprint, ServerUrl::parse(&deployed.url)) {
        lock(&state.store)
            .known_certs
            .insert(url.endpoint(), fp.clone());
        certs.insert(url.endpoint(), fp.clone());
    }
    let remote = RemoteServer::new(name.clone(), &deployed.url, &deployed.key);
    let snapshot = match login {
        Ok(snapshot) => snapshot,
        Err(e) => {
            let save_error = state.keep_login(remote);
            let error = tr!(
                "vpn-server was installed at {}, but logging in failed: {e}. The login is saved: \
                 press Log in again on the Home page to try again.{}",
                deployed.url,
                save_error.map_or_else(String::new, |e| tr!(" ({e})"))
            );
            return Ok(state.done(shown, None, Some(error)));
        }
    };
    // Hand the account and the machine to the new server, so it can rent nodes and keep the
    // machine's firewall.
    let mut error = None;
    let mut snapshot = snapshot;
    let label = plan.rent.config.label();
    if form.keep_provider {
        progress.step(tr!("Saving the {label} account on the new server"));
        let client = Client::new(&deployed.url, &deployed.key, &certs)?;
        let handed = async {
            let provider = client.create_provider(&plan.provider).await?;
            let s = &rented.server;
            client
                .import_cloud_server(&CloudServerImport {
                    provider: provider.id,
                    name: s.name.clone(),
                    machine: plan.rent.machine.clone(),
                    provider_data: rented.data.clone(),
                    public_ip: s.public_ip.clone(),
                    ssh_port: s.ssh_port,
                    user: s.user.clone(),
                    ssh_sources: s.ssh_sources.clone(),
                    firewall: s.firewall.clone(),
                    host_key: s.host_key.clone(),
                    node: snapshot
                        .nodes
                        .iter()
                        .find(|n| {
                            n.connection
                                .as_ref()
                                .is_some_and(|c| c.kind == NodeKind::Local)
                        })
                        .map(|n| n.id.clone()),
                })
                .await?;
            client.snapshot().await
        }
        .await;
        match handed {
            Ok(s) => snapshot = s,
            Err(e) => {
                error = Some(tr!(
                    "vpn-server is running at {}, but saving the {label} account on it \
                     failed: {}. Add it on the Nodes page.",
                    deployed.url,
                    OpError::from(e)
                ));
            }
        }
    }
    let mut done = state.enter(remote, snapshot);
    done.info = Some(tr!(
        "vpn-server is running at {} on a new {label} server; its admin key is saved in \
         this app. Save the server's SSH key now: it is shown only once.",
        deployed.url
    ));
    done.error = error.or(done.error);
    Ok(Done {
        view: done.view,
        value: shown,
        info: done.info,
        error: done.error,
    })
}

/// [`ops::deploy_server`], waiting a little for SSH if it doesn't answer yet.
pub(crate) async fn deploy_over_ssh(
    machine: &SshMachine,
    known: &BTreeMap<String, String>,
    options: &ops::DeployOptions,
    progress: &Progress,
) -> Result<ops::Deployed, OpError> {
    let mut attempt = 0;
    let mark = progress.mark();
    loop {
        match ops::deploy_server(machine, known, options, progress).await {
            Err(OpError::Connect(ConnectError::Other(e))) if attempt < 6 => {
                attempt += 1;
                progress.note(tr!("Waiting for SSH on {} ({e})", machine.endpoint()));
                progress.rewind(mark);
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
            other => return other,
        }
    }
}
