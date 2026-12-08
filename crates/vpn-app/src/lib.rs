//! Cross-platform GUI for matswuuu-vpn: a client of `vpn-server`, which keeps the nodes, their
//! protocols and users, and the accounts. Through it the app installs xray / sing-box on
//! nodes, manages their users and chains nodes with connectors; it also sets up new
//! vpn-servers over SSH. A Tauri app: this crate is the backend, `ui/` the React frontend.
//!
//! Every command returns the new [`AppView`] (inside a [`Done`]) or a [`CmdError`]. An
//! unknown host key or certificate comes back as [`CmdError::Trust`]: the UI asks the user,
//! calls [`trust`], and retries the command.

mod cloud;
mod forms;
mod ops;
mod progress;
mod qr;
mod releases;
mod remote;
pub mod store;
mod templates;
pub mod tunnel;
mod view;
#[cfg(target_os = "android")]
mod widget;

use std::collections::BTreeMap;
use std::future::Future;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, State};
use vpn_api::runner::ssh_client::ConnectError;
use vpn_api::{AddUserRequest, ConnectorType, Protocol, TemplateKind};
use vpn_i18n::tr;
use vpn_server::api::{
    default_ssh_port, default_ssh_user, Account, CloudServerImport, MapPositions, MigrationImport,
    NewProtocolUser, NodeKind, NodeSpec, OracleConfig, OracleShapes, ProtocolUser, ProviderConfig,
};

use crate::cloud::{
    CloudDeployForm, CloudServerForm, DnsProviderForm, DnsRecordForm, FirewallForm, ProviderForm,
};
use crate::forms::{
    AccountForm, AddUserForm, ConnectorForm, DeployForm, DeployPlan, InstallForm, MigrateForm,
    NodeForm, RoutingForm,
};
use crate::ops::OpError;
use crate::progress::Progress;
use crate::remote::{Client, RemoteError, ServerUrl, Snapshot};
use crate::store::{Auth, LastTunnel, RemoteServer, SshMachine, Store};
use crate::tunnel::{Target, Tunnel, TunnelStatus, TunnelSupport};
use crate::view::{AppView, Session, Shown, SizeItem};

pub use crate::progress::{ProgressEvent, PROGRESS_EVENT};

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A port number, 1-65535.
fn parse_port(s: &str) -> Option<u16> {
    s.parse().ok().filter(|p| *p != 0)
}

/// What the user is asked to trust.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TrustKind {
    /// The SSH host key of a machine vpn-server is being set up on.
    Ssh,
    /// The SSH host key of a vpn-server node (stored on the server).
    Node,
    /// A vpn-server's TLS certificate.
    Cert,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum CmdError {
    /// Ask the user to trust `fingerprint`, then retry.
    Trust {
        trust: TrustKind,
        endpoint: String,
        fingerprint: String,
        /// The node, for [`TrustKind::Node`].
        node: Option<String>,
    },
    Failed {
        message: String,
    },
}

impl From<OpError> for CmdError {
    fn from(e: OpError) -> Self {
        match e {
            OpError::Connect(ConnectError::UnknownHostKey {
                endpoint,
                fingerprint,
            }) => Self::Trust {
                trust: TrustKind::Ssh,
                endpoint,
                fingerprint,
                node: None,
            },
            OpError::NodeHostKey {
                node,
                endpoint,
                fingerprint,
            } => Self::Trust {
                trust: TrustKind::Node,
                endpoint,
                fingerprint,
                node: Some(node),
            },
            OpError::UnknownCert {
                endpoint,
                fingerprint,
            } => Self::Trust {
                trust: TrustKind::Cert,
                endpoint,
                fingerprint,
                node: None,
            },
            other => Self::Failed {
                message: other.to_string(),
            },
        }
    }
}

impl From<RemoteError> for CmdError {
    fn from(e: RemoteError) -> Self {
        OpError::from(e).into()
    }
}

impl From<String> for CmdError {
    fn from(message: String) -> Self {
        Self::Failed { message }
    }
}

impl From<&str> for CmdError {
    fn from(message: &str) -> Self {
        Self::Failed {
            message: message.into(),
        }
    }
}

type CmdResult<T> = Result<T, CmdError>;

/// A finished command: the new state, its result, and what to tell the user. `error` is set
/// when the change was made but something after it failed (e.g. reloading).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Done<T> {
    pub view: AppView,
    pub value: T,
    pub info: Option<String>,
    pub error: Option<String>,
}

/// The app's state: saved logins, and the open vpn-server.
pub struct App {
    store: Mutex<Store>,
    store_path: PathBuf,
    /// SSH host keys trusted while setting up vpn-servers, by `host:port`. Not saved: the
    /// app keeps no SSH logins.
    known_hosts: Mutex<BTreeMap<String, String>>,
    /// The open vpn-server, if any.
    session: Mutex<Option<Session>>,
    /// Why the saved state could not be read, reported once.
    load_error: Mutex<Option<String>>,
}

impl App {
    /// Load the saved state under `data_dir`. An unreadable file is moved aside, so the next
    /// save doesn't overwrite it.
    /// Messages are in the saved language from now on.
    pub fn load(data_dir: PathBuf) -> Self {
        let store_path = data_dir.join("state.json");
        let (store, load_error) = match Store::load(&store_path) {
            Ok(store) => (store, None),
            Err(e) => {
                let backup = store_path.with_extension("json.broken");
                let _ = std::fs::rename(&store_path, &backup);
                (
                    Store::default(),
                    Some(tr!(
                        "could not read saved state: {e}; moved it to {backup}",
                        backup = backup.display()
                    )),
                )
            }
        };
        if let Some(locale) = store.locale.as_deref().and_then(vpn_i18n::Locale::from_tag) {
            vpn_i18n::set_locale(locale);
        }
        Self {
            store: Mutex::new(store),
            store_path,
            known_hosts: Mutex::default(),
            session: Mutex::new(None),
            load_error: Mutex::new(load_error),
        }
    }

    fn save(&self) -> Option<String> {
        lock(&self.store).save(&self.store_path).err()
    }

    fn view(&self) -> AppView {
        let store = lock(&self.store);
        let session = lock(&self.session);
        AppView::new(&store, session.as_ref())
    }

    fn done<T>(&self, value: T, info: impl Into<Option<String>>, error: Option<String>) -> Done<T> {
        Done {
            view: self.view(),
            value,
            info: info.into(),
            error,
        }
    }

    /// Read the open session.
    fn session<R>(&self, f: impl FnOnce(&Session) -> R) -> CmdResult<R> {
        lock(&self.session)
            .as_ref()
            .map(f)
            .ok_or_else(|| tr!("log in to a vpn-server first").into())
    }

    /// Read the protocol user `id` of the open session.
    fn user<R>(&self, id: &str, f: impl FnOnce(&Session, &ProtocolUser) -> R) -> CmdResult<R> {
        self.session(|s| s.user(id).map(|u| f(s, u)))?
            .ok_or_else(|| tr!("that user is gone").into())
    }

    /// Read the account `id` of the open session.
    fn account<R>(&self, id: &str, f: impl FnOnce(&Session, &Account) -> R) -> CmdResult<R> {
        self.session(|s| s.account(id).map(|a| f(s, a)))?
            .ok_or_else(|| tr!("that account is gone").into())
    }

    /// A saved login.
    fn saved_remote(&self, id: &str) -> CmdResult<RemoteServer> {
        lock(&self.store)
            .remote(id)
            .cloned()
            .ok_or_else(|| tr!("that login is gone").into())
    }

    /// A client for the open server, and the session's login id.
    fn client(&self) -> CmdResult<(Client, String)> {
        let (url, key, id) = self.session(|s| {
            (
                s.server.url.clone(),
                s.server.key.clone(),
                s.server.id.clone(),
            )
        })?;
        let client = Client::new(&url, &key, &lock(&self.store).known_certs)?;
        Ok((client, id))
    }

    /// Take a new snapshot of the session `id` (unless another server was opened since).
    fn apply(&self, id: &str, snapshot: Snapshot) {
        if let Some(s) = lock(&self.session).as_mut() {
            if s.server.id == id {
                s.snapshot = snapshot;
            }
        }
    }

    /// Reload everything of the session `id` through `client`. A failure comes back as the
    /// error message, saying `what` was done first.
    async fn reload(&self, client: &Client, id: &str, what: &str) -> Option<String> {
        match client.snapshot().await {
            Ok(snapshot) => {
                self.apply(id, snapshot);
                None
            }
            Err(e) => Some(tr!(
                "{what}, but reloading from the server failed: {}",
                OpError::from(e)
            )),
        }
    }

    /// Run `op` against the open server, then reload everything from it. A failed reload
    /// comes back as the error message: the change itself is made.
    async fn remote<T, F, Fut>(&self, op: F) -> CmdResult<(T, Option<String>)>
    where
        F: FnOnce(Client) -> Fut,
        Fut: Future<Output = Result<T, RemoteError>>,
    {
        let (client, id) = self.client()?;
        let value = op(client.clone()).await?;
        let reload = self.reload(&client, &id, &tr!("done")).await;
        Ok((value, reload))
    }

    /// [`App::remote`] in two steps for the busy overlay: `what`, then the reload.
    async fn remote_steps<T, F, Fut>(
        &self,
        app: AppHandle,
        what: impl Into<String>,
        op: F,
    ) -> CmdResult<(T, Option<String>)>
    where
        F: FnOnce(Client) -> Fut,
        Fut: Future<Output = Result<T, RemoteError>>,
    {
        let progress = Progress::to_window(app, 2);
        let (client, id) = self.client()?;
        progress.step(what);
        let value = op(client.clone()).await?;
        progress.step(tr!("Reloading from the server"));
        let reload = self.reload(&client, &id, &tr!("done")).await;
        Ok((value, reload))
    }

    async fn login(&self, remote: RemoteServer) -> CmdResult<Done<()>> {
        let client = Client::new(&remote.url, &remote.key, &lock(&self.store).known_certs)?;
        let snapshot = client.snapshot().await?;
        Ok(self.enter(remote, snapshot))
    }

    /// Open `remote` with its first `snapshot`, and save the login.
    fn enter(&self, mut remote: RemoteServer, snapshot: Snapshot) -> Done<()> {
        let account = &snapshot.me.account;
        remote.account_id = account.id.clone();
        if remote.name.trim().is_empty() {
            let host =
                ServerUrl::parse(&remote.url).map_or_else(|_| remote.url.clone(), |u| u.host);
            remote.name = format!("{}@{host}", account.name);
        }
        let info = tr!(
            "logged in to {} as {}{}",
            remote.name,
            account.name,
            if account.admin {
                tr!(" (admin)")
            } else {
                String::new()
            }
        );
        let server = {
            let mut store = lock(&self.store);
            let id = store.upsert_remote(remote);
            store.workspace = Some(id.clone());
            store.remote(&id).cloned().expect("just saved")
        };
        let error = self.save();
        *lock(&self.session) = Some(Session { server, snapshot });
        self.done((), info, error)
    }

    /// Change the saved state with `f`, which says whether it changed anything, and save it
    /// if it did.
    fn change_store(&self, f: impl FnOnce(&mut Store) -> bool) {
        let changed = f(&mut lock(&self.store));
        if changed {
            // Nothing important is lost if this fails.
            let _ = self.save();
        }
    }

    /// The UI's language, to start in next time.
    fn remember_locale(&self, locale: vpn_i18n::Locale) {
        self.change_store(|store| {
            let tag = Some(locale.tag().to_string());
            let changed = store.locale != tag;
            store.locale = tag;
            changed
        });
    }

    /// Android: `last` is the VPN connected through last, for the widget.
    fn remember_tunnel(&self, last: LastTunnel) {
        if cfg!(target_os = "android") {
            self.change_store(|store| {
                let changed = store.last_tunnel.as_ref() != Some(&last);
                store.last_tunnel = Some(last);
                changed
            });
        }
    }

    /// The protocol user `id` is gone: so is the VPN connected through last, if it was theirs.
    fn forget_tunnel(&self, id: &str) {
        self.change_store(|store| {
            let gone = store.last_tunnel.as_ref().is_some_and(|t| t.user == id);
            if gone {
                store.last_tunnel = None;
            }
            gone
        });
    }

    /// The VPN connected through last, as the open vpn-server has it now when it is open
    /// there (its config may have changed), else as saved.
    #[cfg(target_os = "android")]
    fn last_tunnel(&self) -> Result<Option<LastTunnel>, String> {
        let Some(mut last) = lock(&self.store).last_tunnel.clone() else {
            return Ok(None);
        };
        let fresh = lock(&self.session)
            .as_ref()
            .filter(|s| s.server.id == last.remote)
            .map(|s| {
                s.user(&last.user).map(|u| {
                    (
                        view::user_title(&u.name, &s.user_label(u)),
                        u.config.clone(),
                    )
                })
            });
        match fresh {
            Some(Some((label, config))) => {
                last.label = label;
                last.config = config;
            }
            Some(None) => {
                self.forget_tunnel(&last.user);
                return Err(tr!(
                    "{label} is no longer on its vpn-server",
                    label = last.label
                ));
            }
            None => {}
        }
        Ok(Some(last))
    }

    fn log_out(&self) -> AppView {
        *lock(&self.session) = None;
        lock(&self.store).workspace = None;
        // Nothing important is lost if this fails: the login itself is saved already.
        let _ = self.save();
        self.view()
    }
}

// ---- start --------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Template {
    pub name: &'static str,
    pub json: &'static str,
    /// Where an xray or sing-box server template stands (recommended VLESS + REALITY + XHTTP,
    /// alternative, legacy raw TCP); `None` for AmneziaWG.
    pub status: Option<TemplateKind>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectorTemplate {
    pub name: &'static str,
    pub json: &'static str,
    pub kind: ConnectorType,
}

/// Example server and connector settings from `configs/`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Templates {
    pub xray: Vec<Template>,
    pub sing_box: Vec<Template>,
    pub amneziawg: Vec<Template>,
    pub connectors: Vec<ConnectorTemplate>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InitData {
    pub templates: Templates,
    /// Placeholders server configs may use, one description each.
    pub placeholders: Vec<String>,
    pub view: AppView,
    /// The login that was open last: reopen it.
    pub last: Option<String>,
    pub load_error: Option<String>,
    /// This device's VPN connection.
    pub tunnel: TunnelStatus,
    pub tunnel_support: TunnelSupport,
    /// What the sizes of a new Oracle Cloud server are, for setting up a vpn-server there.
    pub cloud_sizes: Vec<SizeItem>,
}

/// The sizes of an Oracle Cloud account with the default shapes.
fn oracle_sizes() -> Vec<SizeItem> {
    let config = ProviderConfig::Oracle(OracleConfig {
        region: String::new(),
        tenancy: String::new(),
        user: String::new(),
        fingerprint: String::new(),
        private_key: String::new(),
        compartment: None,
        subnet: None,
        availability_domain: None,
        image: None,
        ubuntu_version: None,
        shapes: OracleShapes::default(),
        boot_volume_gb: None,
    });
    view::size_items(&vpn_server::cloud::sizes(&config))
}

fn templates() -> Templates {
    // Self-steal templates need the own site set up first (`xray self-steal install` in the
    // CLI), which the app doesn't do; installed as they are, they would only fail.
    let self_steal = |json: &str| {
        vpn_api::placeholders::SELF_STEAL_PLACEHOLDERS
            .iter()
            .any(|p| json.contains(p))
    };
    // Recommended first, legacy (raw TCP) last; by name within each.
    let list = |l: &'static [(&'static str, &'static str)],
                classify: Option<fn(&serde_json::Value) -> TemplateKind>| {
        let mut list: Vec<Template> = l
            .iter()
            .filter(|(_, json)| !self_steal(json))
            .map(|&(name, json)| Template {
                name,
                json,
                status: classify.and_then(|c| serde_json::from_str(json).ok().map(|v| c(&v))),
            })
            .collect();
        list.sort_by_key(|t| t.status);
        list
    };
    Templates {
        xray: list(templates::XRAY, Some(vpn_api::lint::classify_xray)),
        sing_box: list(templates::SINGBOX, Some(vpn_api::lint::classify_singbox)),
        amneziawg: list(templates::AMNEZIAWG, None),
        connectors: templates::CONNECTORS
            .iter()
            .filter_map(|&(name, json)| {
                Some(ConnectorTemplate {
                    name,
                    json,
                    kind: ConnectorType::from_file_name(name)?,
                })
            })
            .collect(),
    }
}

/// The language the UI shows (`en-US`, `ru`), from its settings or the device's: messages from
/// here, and from the server, are worded in it. Returns the view in it.
#[tauri::command]
fn set_locale(app: AppHandle, state: State<'_, App>, locale: &str) -> AppView {
    let locale = vpn_i18n::Locale::from_tag(locale).unwrap_or_default();
    vpn_i18n::set_locale(locale);
    state.remember_locale(locale);
    widget_changed(&app);
    state.view()
}

#[tauri::command]
fn init(state: State<'_, App>, tunnel: State<'_, Tunnel>) -> InitData {
    let last = {
        let store = lock(&state.store);
        store
            .workspace
            .as_ref()
            .and_then(|id| store.remote(id))
            .map(|r| r.id.clone())
    };
    InitData {
        templates: templates(),
        placeholders: vpn_api::placeholders::PLACEHOLDERS
            .iter()
            .map(std::string::ToString::to_string)
            .collect(),
        view: state.view(),
        last,
        load_error: lock(&state.load_error).take(),
        tunnel: tunnel.status(),
        tunnel_support: tunnel::support(),
        cloud_sizes: oracle_sizes(),
    }
}

// ---- workspace ----------------------------------------------------------------------------

#[tauri::command]
async fn login(state: State<'_, App>, url: String, key: String) -> CmdResult<Done<()>> {
    state
        .login(RemoteServer::new(String::new(), url.trim(), key.trim()))
        .await
}

/// Open a saved login (again: reload it).
#[tauri::command]
async fn open_remote(state: State<'_, App>, id: String) -> CmdResult<Done<()>> {
    let remote = state.saved_remote(&id)?;
    state.login(remote).await
}

/// Close the open vpn-server; its login stays saved.
#[tauri::command]
fn log_out(state: State<'_, App>) -> AppView {
    state.log_out()
}

/// Forget a saved login and its key. Nothing changes on the server.
#[tauri::command]
fn remove_remote(app: AppHandle, state: State<'_, App>, id: String) -> CmdResult<Done<()>> {
    let remote = state.saved_remote(&id)?;
    let active = lock(&state.session)
        .as_ref()
        .is_some_and(|s| s.server.id == id);
    if active {
        state.log_out();
    }
    let endpoint = ServerUrl::parse(&remote.url).ok().map(|u| u.endpoint());
    lock(&state.store).remove_remote(&id, endpoint.as_deref());
    let error = state.save();
    widget_changed(&app);
    Ok(state.done((), tr!("login {:?} removed", remote.name), error))
}

/// The vpn-server versions "Create a new server" can install, newest first.
#[tauri::command]
async fn server_releases() -> CmdResult<Vec<releases::ServerRelease>> {
    Ok(releases::server_releases().await?)
}

/// Check the deploy form and say what it will do.
#[tauri::command]
fn check_deploy(form: DeployForm) -> CmdResult<DeployPlan> {
    Ok(form.plan()?)
}

/// Install vpn-server on a machine over SSH, then log in to it as its admin.
#[tauri::command]
async fn deploy(app: AppHandle, state: State<'_, App>, form: DeployForm) -> CmdResult<Done<()>> {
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
            lock(&state.store).remotes.push(remote);
            let save_error = state.save();
            let error = tr!(
                "vpn-server was installed at {}, but logging in failed: {e}. The login is saved \
                 on the Workspace page; open the port in the firewall and press Open.{}",
                deployed.url,
                save_error.map_or_else(String::new, |e| tr!(" ({e})"))
            );
            state.done((), None, Some(error))
        }
    })
}

/// Wait for a freshly started server to answer, add the machine as a node if asked, and
/// fetch everything.
async fn first_login(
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
fn first_login_steps(add_node: bool) -> u32 {
    1 + u32::from(add_node)
}

/// The certificate a freshly set up server has (read over SSH), to trust it without asking.
fn deployed_certs(deployed: &ops::Deployed) -> Result<BTreeMap<String, String>, OpError> {
    let mut certs = BTreeMap::new();
    if let Some(fp) = &deployed.fingerprint {
        certs.insert(ServerUrl::parse(&deployed.url)?.endpoint(), fp.clone());
    }
    Ok(certs)
}

/// Wait for a freshly started server to answer; a client for it with its admin key, and what
/// it has.
async fn wait_until_up(deployed: &ops::Deployed) -> Result<(Client, Snapshot), OpError> {
    let client = Client::new(&deployed.url, &deployed.key, &deployed_certs(deployed)?)?;
    let (mut attempt, mut timeouts) = (0, 0);
    loop {
        match client.snapshot().await {
            Ok(s) => return Ok((client, s)),
            // A server still starting refuses connections; one that times out is behind a
            // firewall, and waiting longer won't change that.
            Err(RemoteError::Other(e)) if attempt < 15 && timeouts < 2 => {
                attempt += 1;
                if timed_out(&e) {
                    timeouts += 1;
                }
                tokio::time::sleep(Duration::from_millis(700)).await;
            }
            Err(RemoteError::Other(e)) if timed_out(&e) => {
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

/// Whether connecting failed by timing out (ours, or the system's `ETIMEDOUT`).
fn timed_out(error: &str) -> bool {
    error.to_ascii_lowercase().contains("timed out")
}

// ---- moving a server to another machine ---------------------------------------------------

/// Move the open vpn-server to another machine: install vpn-server there over SSH (as "Create a
/// new server" does), freeze the old one and hand everything it keeps over, then record on the
/// old one where it went and point this app's logins to it at the new address.
#[tauri::command]
async fn migrate(app: AppHandle, state: State<'_, App>, form: MigrateForm) -> CmdResult<Done<()>> {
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
                     the Workspace page.",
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
            lock(&state.store).workspace = None;
            let save_error = state.save();
            problems.push(tr!(
                "opening it failed: {}. The login now points there; press Open on the Workspace page{}",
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
async fn follow_move(state: State<'_, App>) -> CmdResult<Done<()>> {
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
async fn cancel_migration(state: State<'_, App>) -> CmdResult<Done<()>> {
    let ((), error) = state
        .remote(|c| async move { c.cancel_migration().await })
        .await?;
    Ok(state.done(
        (),
        tr!("the move was cancelled: this server manages everything again"),
        error,
    ))
}

// ---- updating the server ------------------------------------------------------------------

/// How long a server that restarts into a new version gets to answer again.
const RESTART_WAIT: Duration = Duration::from_secs(90);

/// Wait for a server restarting into a new version to answer with one other than `old`
/// (with any version, without `old`); the version it runs then.
async fn wait_for_restart(client: &Client, old: Option<&str>) -> Result<String, String> {
    let start = tokio::time::Instant::now();
    loop {
        let why = match client.me().await {
            Ok(me) if old != Some(me.server.version.as_str()) => return Ok(me.server.version),
            Ok(me) => tr!("it still runs {}", me.server.version),
            Err(e) => OpError::from(e).to_string(),
        };
        if start.elapsed() > RESTART_WAIT {
            return Err(why);
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// The open server, which the caller must be an admin of.
fn admin_client(state: &App, what: &str) -> CmdResult<(Client, String)> {
    if !state.session(|s| s.snapshot.me.account.admin)? {
        return Err(tr!("only admins can {what}").into());
    }
    state.client()
}

/// Update the open vpn-server to the newest release: it installs it and restarts into it.
#[tauri::command]
async fn update_server(app: AppHandle, state: State<'_, App>) -> CmdResult<Done<()>> {
    let (client, id) = admin_client(&state, &tr!("update the server"))?;
    let progress = Progress::to_window(app, 3);
    progress.step(tr!(
        "Downloading and checking the new version on the server"
    ));
    let started = client.update_server(None).await?;
    progress.step(tr!("Restarting into {}", started.to));
    let waited = wait_for_restart(&client, Some(&started.from)).await;
    progress.step(tr!("Reloading from the server"));
    let reload = state.reload(&client, &id, &tr!("updated")).await;
    Ok(match waited {
        Ok(version) => state.done(
            (),
            tr!("vpn-server was updated from {} to {version}", started.from),
            reload,
        ),
        Err(e) => state.done(
            (),
            None,
            Some(tr!(
                "{} was installed, but the server did not come back with it ({e}): look at \
                 journalctl -u vpn-server on the server",
                started.to
            )),
        ),
    })
}

/// Look for a new vpn-server release now.
#[tauri::command]
async fn check_server_update(state: State<'_, App>) -> CmdResult<Done<()>> {
    admin_client(&state, &tr!("update the server"))?;
    let (status, reload) = state
        .remote(|c| async move { c.check_update().await })
        .await?;
    let (info, error) = match (&status.latest, &status.error) {
        (_, Some(e)) => (None, Some(e.clone())),
        (Some(latest), None) if status.available => (
            Some(tr!(
                "vpn-server {latest} is out (this server runs {})",
                status.version
            )),
            None,
        ),
        _ => (
            Some(tr!("vpn-server {} is up to date", status.version)),
            None,
        ),
    };
    Ok(state.done((), info, error.or(reload)))
}

/// Turn automatic updates of the open vpn-server on or off.
#[tauri::command]
async fn set_auto_update(state: State<'_, App>, auto: bool) -> CmdResult<Done<()>> {
    admin_client(&state, &tr!("change how the server updates"))?;
    let (_, reload) = state
        .remote(|c| async move { c.set_auto_update(auto).await })
        .await?;
    let info = if auto {
        tr!(
            "automatic updates are on: the server looks for a new release every hour and installs \
             it right away"
        )
    } else {
        tr!("automatic updates are off")
    };
    Ok(state.done((), info, reload))
}

/// Update a vpn-server too old to update itself: replace its binary over SSH and restart it.
/// Its data stays; from then on it updates itself.
#[tauri::command]
async fn update_over_ssh(
    app: AppHandle,
    state: State<'_, App>,
    form: DeployForm,
) -> CmdResult<Done<()>> {
    let (client, id) = admin_client(&state, &tr!("update the server"))?;
    let (machine, options) = form.parse()?;
    let old = state.session(|s| s.snapshot.me.server.version.clone())?;
    let known = lock(&state.known_hosts).clone();
    let progress = Progress::to_window(app, ops::UPGRADE_STEPS + 1);
    let printed = ops::upgrade_server(&machine, &known, &options.source, &progress).await?;
    progress.step(tr!("Waiting for the server to answer"));
    // The same version again is fine too: whatever answers runs the new binary.
    let waited = wait_for_restart(&client, None).await;
    let reload = state.reload(&client, &id, &tr!("updated")).await;
    Ok(match waited {
        Ok(version) => {
            let mut info = tr!("vpn-server was updated from {old} to {version}");
            let supports = state
                .session(|s| s.snapshot.update.is_some())
                .unwrap_or(false);
            if supports {
                info.push_str(&tr!("; from now on it can update itself"));
            }
            state.done((), info, reload)
        }
        Err(e) => state.done(
            (),
            None,
            Some(tr!(
                "{printed} was installed on {} and its service restarted, but the server does \
                 not answer ({e})",
                machine.host
            )),
        ),
    })
}

/// Rent a server from Oracle Cloud, protected on its first boot, install vpn-server on it
/// over SSH, and log in to it. Shows the server's SSH key (its admin user's, shown only once).
#[tauri::command]
async fn deploy_cloud(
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
    let ip = rented.public_ip.clone();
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
            return Err(
                cloud::remove_after(&rented.provider, &rented.data, id, e, &progress)
                    .await
                    .into(),
            );
        }
    };
    let name = plan.rent.name.clone();
    let shown = Shown::ssh_key(
        &name,
        &rented.key.private,
        Some((&machine.user, &ip, machine.port)),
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
            lock(&state.store).remotes.push(remote);
            let save_error = state.save();
            let error = tr!(
                "vpn-server was installed at {}, but logging in failed: {e}. The login is saved \
                 on the Workspace page; press Open to try again.{}",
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
    if form.keep_provider {
        progress.step(tr!("Saving the Oracle Cloud account on the new server"));
        let client = Client::new(&deployed.url, &deployed.key, &certs)?;
        let handed = async {
            let provider = client.create_provider(&plan.provider).await?;
            let s = &rented.server;
            client
                .import_cloud_server(&CloudServerImport {
                    provider: provider.id,
                    name: s.name.clone(),
                    size: s.size,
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
                    "vpn-server is running at {}, but saving the Oracle Cloud account on it \
                     failed: {}. Add it on the Nodes page.",
                    deployed.url,
                    OpError::from(e)
                ));
            }
        }
    }
    let mut done = state.enter(remote, snapshot);
    done.info = Some(tr!(
        "vpn-server is running at {} on a new Oracle Cloud server; its admin key is saved in \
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
async fn deploy_over_ssh(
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

/// The user trusted what a [`CmdError::Trust`] asked about: remember it. Retry the command
/// afterwards.
#[tauri::command]
async fn trust(
    state: State<'_, App>,
    trust: TrustKind,
    endpoint: String,
    fingerprint: String,
    node: Option<String>,
) -> CmdResult<Done<()>> {
    match trust {
        TrustKind::Ssh => {
            lock(&state.known_hosts).insert(endpoint.clone(), fingerprint);
            Ok(state.done((), tr!("{endpoint} trusted"), None))
        }
        TrustKind::Cert => {
            lock(&state.store)
                .known_certs
                .insert(endpoint.clone(), fingerprint);
            let error = state.save();
            Ok(state.done((), tr!("{endpoint} trusted"), error))
        }
        TrustKind::Node => {
            let node = node.ok_or_else(|| tr!("no node to trust the key of"))?;
            let (_, error) = state
                .remote(|c| async move { c.set_host_key(&node, Some(fingerprint)).await })
                .await?;
            Ok(state.done((), tr!("{endpoint} trusted"), error))
        }
    }
}

// ---- nodes --------------------------------------------------------------------------------

fn node_name(state: &App, id: &str) -> CmdResult<String> {
    state
        .session(|s| {
            s.snapshot
                .nodes
                .iter()
                .find(|n| n.id == id)
                .map(|n| n.name.clone())
        })?
        .ok_or_else(|| tr!("that node is gone").into())
}

/// Create a node (`id: None`) or change one; returns its id.
#[tauri::command]
async fn save_node(
    app: AppHandle,
    state: State<'_, App>,
    id: Option<String>,
    form: NodeForm,
) -> CmdResult<Done<String>> {
    let spec = form.spec(id.is_none())?;
    let name = spec.name.clone();
    let what = if id.is_none() {
        tr!("Connecting to {name:?} and adding it as a node")
    } else {
        tr!("Saving node {name:?}")
    };
    let (node, error) = state
        .remote_steps(app, what, |c| async move {
            match id {
                None => c.create_node(&spec).await,
                Some(id) => c.update_node(&id, &spec).await,
            }
        })
        .await?;
    // The node is added even when its DNS record is refused: say so.
    let dns_error = node.dns.as_ref().and_then(|d| {
        let e = d.error.as_ref()?;
        Some(tr!(
            "node {name:?} saved, but making its DNS record {} failed: {e}. Try again with DNS \
             on its card.",
            d.name
        ))
    });
    Ok(state.done(node.id, tr!("node {name:?} saved"), dns_error.or(error)))
}

/// Point a node's DNS record at it (a new name replaces the old record).
#[tauri::command]
async fn set_node_dns(
    app: AppHandle,
    state: State<'_, App>,
    id: String,
    form: DnsRecordForm,
) -> CmdResult<Done<()>> {
    let spec = form.spec()?;
    let name = node_name(&state, &id)?;
    let what = tr!("Pointing the DNS record at {name}");
    let (node, error) = state
        .remote_steps(
            app,
            what,
            |c| async move { c.set_node_dns(&id, &spec).await },
        )
        .await?;
    let info = match node.dns.and_then(|d| d.ip.map(|ip| (d.name, ip))) {
        Some((record, ip)) => tr!("{record} points at {name} ({ip})"),
        None => tr!("DNS record of {name} saved"),
    };
    Ok(state.done((), info, error))
}

/// Delete a node's DNS record at the provider.
#[tauri::command]
async fn delete_node_dns(state: State<'_, App>, id: String) -> CmdResult<Done<()>> {
    let name = node_name(&state, &id)?;
    let ((), error) = state
        .remote(|c| async move { c.delete_node_dns(&id).await })
        .await?;
    Ok(state.done((), tr!("DNS record of {name} deleted"), error))
}

#[tauri::command]
async fn forget_host_key(state: State<'_, App>, id: String) -> CmdResult<Done<()>> {
    let (node, error) = state
        .remote(|c| async move { c.set_host_key(&id, None).await })
        .await?;
    Ok(state.done((), tr!("host key of node {:?} forgotten", node.name), error))
}

#[tauri::command]
async fn check_node(app: AppHandle, state: State<'_, App>, id: String) -> CmdResult<Done<()>> {
    let name = node_name(&state, &id)?;
    let what = tr!("Connecting to {name} over SSH");
    let (result, error) = state
        .remote_steps(app, what, |c| async move { c.check_node(&id).await })
        .await?;
    Ok(state.done((), tr!("{name}: connected\n{}", result.info), error))
}

/// Forget a node on the vpn-server (nothing changes on the node).
#[tauri::command]
async fn delete_node(state: State<'_, App>, id: String) -> CmdResult<Done<()>> {
    let name = node_name(&state, &id)?;
    let ((), error) = state
        .remote(|c| async move { c.delete_node(&id).await })
        .await?;
    Ok(state.done((), tr!("node {name:?} deleted"), error))
}

/// `node`'s name and the label of its protocol `protocol`.
fn protocol_name(state: &App, node: &str, protocol: &str) -> CmdResult<(String, String)> {
    state
        .session(|s| {
            let n = s.snapshot.nodes.iter().find(|n| n.id == node)?;
            let p = n.protocols.iter().find(|p| p.id == protocol)?;
            Some((n.name.clone(), p.label()))
        })?
        .ok_or_else(|| tr!("that protocol is gone").into())
}

/// Remove a protocol from its node: its service, config, users and connectors, and the
/// backend's software once nothing else on the node uses it.
#[tauri::command]
async fn uninstall_protocol(
    app: AppHandle,
    state: State<'_, App>,
    node: String,
    protocol: String,
) -> CmdResult<Done<String>> {
    let (name, label) = protocol_name(&state, &node, &protocol)?;
    let what = tr!("Uninstalling {label} from {name}");
    let (done, error) = state
        .remote_steps(app, what, |c| async move {
            c.uninstall_protocol(&node, &protocol).await
        })
        .await?;
    let mut details = done.report;
    if !done.leftovers.is_empty() {
        details.push_str(&tr!("\n\nConnectors left on other protocols:\n"));
        details.push_str(&done.leftovers.join("\n"));
    }
    Ok(state.done(details, tr!("{label} uninstalled from {name}"), error))
}

/// A protocol's config file as it is on its node, with its secrets hidden.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtocolConfigView {
    /// `protocol on node`.
    pub title: String,
    /// The config file on the node.
    pub path: String,
    pub text: String,
}

/// Read a protocol's config from its node (through the vpn-server), secrets hidden.
#[tauri::command]
async fn protocol_config(
    app: AppHandle,
    state: State<'_, App>,
    node: String,
    protocol: String,
) -> CmdResult<Done<ProtocolConfigView>> {
    let (name, label) = protocol_name(&state, &node, &protocol)?;
    let (client, _) = state.client()?;
    Progress::to_window(app, 1).step(tr!("Reading the {label} config from {name}"));
    let config = client.protocol_config(&node, &protocol).await?;
    let view = ProtocolConfigView {
        title: tr!("{label} on {name}"),
        path: config.path,
        text: config.text,
    };
    Ok(state.done(view, None, None))
}

/// Forget a protocol and its users on the vpn-server (nothing changes on the node).
#[tauri::command]
async fn forget_protocol(
    state: State<'_, App>,
    node: String,
    protocol: String,
) -> CmdResult<Done<()>> {
    let (name, label) = protocol_name(&state, &node, &protocol)?;
    let ((), error) = state
        .remote(|c| async move { c.forget_protocol(&node, &protocol).await })
        .await?;
    Ok(state.done((), tr!("{label} on {name} forgotten"), error))
}

// ---- cloud accounts and servers -----------------------------------------------------------

/// Reload everything from the open server, quietly (cloud servers change by themselves).
#[tauri::command]
async fn refresh(state: State<'_, App>) -> CmdResult<AppView> {
    let (client, id) = state.client()?;
    let snapshot = client.snapshot().await?;
    state.apply(&id, snapshot);
    Ok(state.view())
}

/// Add a cloud provider account (`id: None`) or change one; returns its id.
#[tauri::command]
async fn save_provider(
    state: State<'_, App>,
    id: Option<String>,
    form: ProviderForm,
) -> CmdResult<Done<String>> {
    // The form doesn't edit the shapes: keep the stored ones.
    let shapes = match &id {
        None => OracleShapes::default(),
        Some(id) => state
            .session(|s| {
                s.snapshot
                    .cloud
                    .as_ref()
                    .and_then(|c| c.providers.iter().find(|p| &p.id == id))
                    .map(|p| {
                        let ProviderConfig::Oracle(c) = &p.config;
                        c.shapes.clone()
                    })
            })?
            .ok_or_else(|| tr!("that cloud account is gone"))?,
    };
    let spec = form.spec(id.is_none(), shapes)?;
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

#[tauri::command]
async fn delete_provider(state: State<'_, App>, id: String) -> CmdResult<Done<()>> {
    let ((), error) = state
        .remote(|c| async move { c.delete_provider(&id).await })
        .await?;
    Ok(state.done((), tr!("cloud account deleted"), error))
}

/// Add the server's DNS provider, or change it.
#[tauri::command]
async fn save_dns_provider(state: State<'_, App>, form: DnsProviderForm) -> CmdResult<Done<()>> {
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
async fn delete_dns_provider(state: State<'_, App>) -> CmdResult<Done<()>> {
    let ((), error) = state
        .remote(|c| async move { c.delete_dns_provider().await })
        .await?;
    Ok(state.done((), tr!("DNS provider removed"), error))
}

/// Rent a new server through the vpn-server, which adds it as a node once it is set up.
/// Shows its SSH key, which the vpn-server returns only this once.
#[tauri::command]
async fn create_cloud_server(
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
async fn delete_cloud_server(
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
async fn set_firewall(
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

/// Check the install form; returns the protocol's label.
#[tauri::command]
fn check_install(form: InstallForm) -> CmdResult<String> {
    Ok(form.spec()?.1)
}

#[tauri::command]
async fn install(
    app: AppHandle,
    state: State<'_, App>,
    node: String,
    form: InstallForm,
) -> CmdResult<Done<()>> {
    let (spec, label) = form.spec()?;
    let name = node_name(&state, &node)?;
    let what = tr!("Installing and configuring {label} on {name}");
    let (installed, error) = state
        .remote_steps(app, what, |c| async move { c.install(&node, &spec).await })
        .await?;
    // The notes say whether clients get through the node's firewall.
    let info = std::iter::once(tr!("{label} installed and configured on {name}"))
        .chain(installed.notes)
        .collect::<Vec<_>>()
        .join("\n");
    Ok(state.done((), info, error))
}

#[tauri::command]
fn check_connector(form: ConnectorForm) -> CmdResult<()> {
    form.spec()?;
    Ok(())
}

#[tauri::command]
async fn install_connector(
    app: AppHandle,
    state: State<'_, App>,
    form: ConnectorForm,
) -> CmdResult<Done<()>> {
    let spec = form.spec()?;
    let what = tr!("Configuring both ends of the connector");
    let (result, error) = state
        .remote_steps(
            app,
            what,
            |c| async move { c.install_connector(&spec).await },
        )
        .await?;
    Ok(state.done(
        (),
        tr!(
            "connector {:?} installed: {}",
            result.id,
            result.steps.join(&tr!(", then "))
        ),
        error,
    ))
}

/// Forget a connector on the vpn-server; what it added to the nodes' configs stays.
#[tauri::command]
async fn forget_connector(state: State<'_, App>, id: String) -> CmdResult<Done<()>> {
    let label = state
        .session(|s| {
            s.snapshot
                .connectors
                .iter()
                .find(|c| c.id == id)
                .map(|c| format!("{} {:?}", view::connector_kind(c.kind), c.name))
        })?
        .ok_or_else(|| CmdError::from(tr!("that connector is gone")))?;
    let ((), error) = state
        .remote(|c| async move { c.forget_connector(&id).await })
        .await?;
    Ok(state.done((), tr!("connector {label} forgotten"), error))
}

/// Keep where the nodes are on the network map on the vpn-server, for every admin's app;
/// `None` if the server is too old to keep them (the UI keeps them on this device then).
/// Nothing is reloaded: only the places change.
#[tauri::command]
async fn save_map_positions(
    state: State<'_, App>,
    positions: MapPositions,
) -> CmdResult<Option<AppView>> {
    let (client, id) = state.client()?;
    if client.set_map_positions(&positions).await?.is_none() {
        return Ok(None);
    }
    if let Some(s) = lock(&state.session).as_mut() {
        if s.server.id == id {
            for node in &mut s.snapshot.nodes {
                node.position = positions.get(&node.id).copied();
            }
        }
    }
    Ok(Some(state.view()))
}

// ---- split routing ------------------------------------------------------------------------

#[tauri::command]
fn check_routing(form: RoutingForm) -> CmdResult<()> {
    form.spec()?;
    Ok(())
}

/// Set the split routing of a sing-box entry and apply it: each exit node gets a protocol
/// user the entry connects as.
#[tauri::command]
async fn set_routing(
    app: AppHandle,
    state: State<'_, App>,
    node: String,
    protocol: String,
    form: RoutingForm,
) -> CmdResult<Done<()>> {
    let spec = form.spec()?;
    let (_, label) = protocol_of(&state, &node, &protocol)?;
    let what = tr!("Setting up split routing on {label}");
    let (routing, error) = state
        .remote_steps(app, what, |c| async move {
            c.set_routing(&node, &protocol, &spec).await
        })
        .await?;
    let none = tr!("none");
    let info = std::iter::once(tr!(
        "split routing on {label}: {} exit(s), default {}",
        routing.exits.len(),
        routing.final_tag.as_deref().unwrap_or(none.as_str())
    ))
    .chain(routing.warnings.iter().cloned())
    .collect::<Vec<_>>()
    .join("\n");
    Ok(state.done((), info, error))
}

/// Take the split routing off its entry and remove the exits' users; with `forget`, only
/// forget it on the vpn-server.
#[tauri::command]
async fn remove_routing(
    state: State<'_, App>,
    node: String,
    protocol: String,
    forget: bool,
) -> CmdResult<Done<()>> {
    let (_, label) = protocol_of(&state, &node, &protocol)?;
    let ((), error) = state
        .remote(|c| async move { c.delete_routing(&node, &protocol, forget).await })
        .await?;
    let what = if forget {
        tr!("forgotten")
    } else {
        tr!("removed")
    };
    Ok(state.done((), tr!("split routing on {label} {what}"), error))
}

/// Ask a node which country it is in, from the node itself.
#[tauri::command]
async fn detect_country(
    app: AppHandle,
    state: State<'_, App>,
    id: String,
) -> CmdResult<Done<Option<String>>> {
    let name = node_name(&state, &id)?;
    let what = tr!("Asking {name} where it is");
    let (node, error) = state
        .remote_steps(app, what, |c| async move { c.detect_country(&id).await })
        .await?;
    let info = match &node.detected_country {
        Some(code) => tr!("{name} is in {code}"),
        None => tr!("{name} could not tell its country"),
    };
    Ok(state.done(node.detected_country, info, error))
}

// ---- protocol users -----------------------------------------------------------------------

/// The `protocol` of `node`: its backend and `node · protocol`.
fn protocol_of(state: &App, node: &str, protocol: &str) -> CmdResult<(Protocol, String)> {
    state
        .session(|s| {
            s.protocol(node, protocol)
                .map(|(n, p)| (p.protocol, format!("{} · {}", n.name, p.label())))
        })?
        .ok_or_else(|| tr!("choose a node and a protocol installed on it").into())
}

/// Add the protocol user `body` to `label` (`node · protocol`); returns its name and config.
async fn add_protocol_user(
    app: AppHandle,
    state: &App,
    body: NewProtocolUser,
    label: &str,
) -> CmdResult<(String, Shown, Option<String>)> {
    let what = tr!("Adding the user to {label}");
    let (user, error) = state
        .remote_steps(app, what, |c| async move { c.add_user(&body).await })
        .await?;
    let shown = Shown::client_config(&view::user_title(&user.name, label), &user.config);
    Ok((user.name, shown, error))
}

/// Add a protocol user; shows its config.
#[tauri::command]
async fn add_user(
    app: AppHandle,
    state: State<'_, App>,
    form: AddUserForm,
) -> CmdResult<Done<Shown>> {
    let (protocol, label) = protocol_of(&state, &form.node, &form.protocol)?;
    let body = NewProtocolUser {
        node: form.node.clone(),
        protocol: form.protocol.clone(),
        account: form.account.clone(),
        request: form.request(protocol)?,
    };
    let (name, shown, error) = add_protocol_user(app, &state, body, &label).await?;
    Ok(state.done(shown, tr!("{name} added to {label}"), error))
}

/// Subscribe the logged-in account to `protocol` of `node`.
#[tauri::command]
async fn subscribe(
    app: AppHandle,
    state: State<'_, App>,
    node: String,
    protocol: String,
) -> CmdResult<Done<Shown>> {
    let (backend, label) = protocol_of(&state, &node, &protocol)?;
    let me = state.session(|s| s.snapshot.me.account.clone())?;
    let body = NewProtocolUser {
        node,
        protocol,
        request: AddUserRequest::new(backend, me.name),
        account: Some(me.id),
    };
    let (_, shown, error) = add_protocol_user(app, &state, body, &label).await?;
    Ok(state.done(shown, tr!("subscribed to {label}"), error))
}

/// A protocol user's share link and config.
#[tauri::command]
fn user_config(state: State<'_, App>, id: String) -> CmdResult<Shown> {
    // Titled `user · protocol`, without the node (unlike `add_user` and `connect`).
    state.user(&id, |s, u| {
        let label = s.protocol_label(&u.node, &u.protocol);
        Shown::client_config(&view::user_title(&u.name, &label), &u.config)
    })
}

/// Remove a protocol user from its node.
#[tauri::command]
async fn delete_user(app: AppHandle, state: State<'_, App>, id: String) -> CmdResult<Done<()>> {
    let name = state.user(&id, |_, u| u.name.clone())?;
    let ((), error) = state
        .remote(|c| {
            let id = id.clone();
            async move { c.delete_user(&id).await }
        })
        .await?;
    state.forget_tunnel(&id);
    widget_changed(&app);
    Ok(state.done((), tr!("{name} removed"), error))
}

// ---- accounts, keys and subscription URLs -------------------------------------------------

/// An account's subscription URL, with a QR code.
#[tauri::command]
fn subscription(state: State<'_, App>, account: String) -> CmdResult<Shown> {
    state.account(&account, Shown::subscription)
}

/// Issue a new subscription URL for `account`; the old one stops working.
#[tauri::command]
async fn new_subscription_url(state: State<'_, App>, account: String) -> CmdResult<Done<Shown>> {
    let (account, error) = state
        .remote(|c| async move { c.new_subscription_token(&account).await })
        .await?;
    let shown = state.session(|s| Shown::subscription(s, &account))?;
    Ok(state.done(
        shown,
        tr!("new subscription URL for {}", account.name),
        error,
    ))
}

/// Issue a new API key for `account`. For one's own account the saved login switches to it.
#[tauri::command]
async fn new_key(state: State<'_, App>, account: String) -> CmdResult<Done<Shown>> {
    let (name, mine, url) = state.account(&account, |s, a| {
        (
            a.name.clone(),
            a.id == s.snapshot.me.account.id,
            s.server.url.clone(),
        )
    })?;
    let (client, id) = state.client()?;
    let key = client.new_key(&account).await?.key;
    let save_error = if mine {
        if let Some(r) = lock(&state.store).remotes.iter_mut().find(|r| r.id == id) {
            r.key = key.clone();
        }
        if let Some(s) = lock(&state.session).as_mut() {
            if s.server.id == id {
                s.server.key = key.clone();
            }
        }
        state.save()
    } else {
        None
    };
    // The old key is gone now: keep the new one even if reloading fails.
    let client = if mine { client.with_key(&key) } else { client };
    let error = state
        .reload(&client, &id, &tr!("new key issued"))
        .await
        .or(save_error);
    Ok(state.done(
        Shown::key(&url, &name, &key),
        tr!("new API key for {name}"),
        error,
    ))
}

/// Create an account (`id: None`; shows its key) or change one.
#[tauri::command]
async fn save_account(
    state: State<'_, App>,
    id: Option<String>,
    form: AccountForm,
) -> CmdResult<Done<Option<Shown>>> {
    let spec = form.spec()?;
    let name = spec.name.clone();
    match id {
        None => {
            let (created, error) = state
                .remote(|c| async move { c.create_account(&spec).await })
                .await?;
            let url = state.session(|s| s.server.url.clone())?;
            let shown = Shown::key(&url, &created.account.name, &created.key);
            Ok(state.done(Some(shown), tr!("account {name:?} created"), error))
        }
        Some(id) => {
            let (_, error) = state
                .remote(|c| async move { c.update_account(&id, &spec).await })
                .await?;
            Ok(state.done(None, tr!("account {name:?} saved"), error))
        }
    }
}

/// Delete an account and its subscriptions.
#[tauri::command]
async fn delete_account(state: State<'_, App>, id: String) -> CmdResult<Done<()>> {
    let name = state.account(&id, |_, a| a.name.clone())?;
    let ((), error) = state
        .remote(|c| async move { c.delete_account(&id).await })
        .await?;
    Ok(state.done((), tr!("account {name:?} deleted"), error))
}

// ---- this device's VPN connection ---------------------------------------------------------

#[tauri::command]
fn tunnel_status(tunnel: State<'_, Tunnel>) -> TunnelStatus {
    tunnel.status()
}

/// Connect this device through a protocol user: all its traffic goes through the user's
/// server. Replaces the connection there is.
#[tauri::command]
async fn connect(
    app: AppHandle,
    state: State<'_, App>,
    tunnel: State<'_, Tunnel>,
    id: String,
) -> CmdResult<TunnelStatus> {
    let last = state.user(&id, |s, u| LastTunnel {
        remote: s.server.id.clone(),
        user: u.id.clone(),
        label: view::user_title(&u.name, &s.user_label(u)),
        config: u.config.clone(),
    })?;
    let status = tunnel.connect(&app, target(&last)).await?;
    state.remember_tunnel(last);
    widget_changed(&app);
    Ok(status)
}

/// What to connect through for `last`.
fn target(last: &LastTunnel) -> Target {
    Target {
        user: last.user.clone(),
        label: last.label.clone(),
        config: last.config.clone(),
    }
}

/// Android: what the home-screen widget shows may have changed.
fn widget_changed(app: &AppHandle) {
    #[cfg(target_os = "android")]
    widget::changed(app);
    #[cfg(not(target_os = "android"))]
    let _ = app;
}

#[tauri::command]
async fn disconnect(app: AppHandle, tunnel: State<'_, Tunnel>) -> CmdResult<TunnelStatus> {
    Ok(tunnel.disconnect(&app).await)
}

/// Desktop: run as the privileged helper that keeps a connection up (see [`tunnel::helper`]),
/// when the binary was started with [`HELPER_ARG`] first. Returns the exit code.
#[cfg(desktop)]
pub fn tunnel_helper(args: &[String]) -> i32 {
    tunnel::helper::main(args)
}

#[cfg(desktop)]
pub use tunnel::helper::HELPER_ARG;

// ---- entry point --------------------------------------------------------------------------

/// Where the app keeps its state: the same place as earlier versions on desktop, the app's
/// own storage on phones.
fn data_dir(app: &tauri::App) -> Result<PathBuf, Box<dyn std::error::Error>> {
    #[cfg(mobile)]
    {
        use tauri::Manager;
        Ok(app.path().app_data_dir()?)
    }
    #[cfg(not(mobile))]
    {
        let _ = app;
        Ok(store::default_data_dir())
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_clipboard_manager::init())
        .plugin(tauri_plugin_vpn_tunnel::init())
        .setup(|app| {
            use tauri::Manager;
            let dir = data_dir(app)?;
            app.manage(App::load(dir));
            app.manage(Tunnel::default());
            #[cfg(target_os = "android")]
            widget::init(app.handle());
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            set_locale,
            init,
            login,
            open_remote,
            log_out,
            remove_remote,
            server_releases,
            check_deploy,
            deploy,
            deploy_cloud,
            migrate,
            follow_move,
            cancel_migration,
            update_server,
            check_server_update,
            set_auto_update,
            update_over_ssh,
            trust,
            refresh,
            save_provider,
            delete_provider,
            create_cloud_server,
            delete_cloud_server,
            set_firewall,
            save_dns_provider,
            delete_dns_provider,
            save_node,
            set_node_dns,
            delete_node_dns,
            forget_host_key,
            check_node,
            delete_node,
            uninstall_protocol,
            protocol_config,
            forget_protocol,
            check_install,
            install,
            check_connector,
            install_connector,
            forget_connector,
            save_map_positions,
            check_routing,
            set_routing,
            remove_routing,
            detect_country,
            add_user,
            subscribe,
            user_config,
            delete_user,
            subscription,
            new_subscription_url,
            new_key,
            save_account,
            delete_account,
            tunnel_status,
            connect,
            disconnect,
        ])
        .build(tauri::generate_context!())
        .expect("error while building matswuuu-vpn")
        .run(on_event);
}

/// Android: closing the app (swiping it away from the recents screen, or backing out of it)
/// destroys its only window, which would end the process, and with it the connection: the
/// core and tun2proxy run in it. While connected the exit is prevented, the VPN service in
/// the foreground keeps the process alive, and reopening the app gets a new window for it.
#[cfg(target_os = "android")]
fn on_event(app: &tauri::AppHandle, event: tauri::RunEvent) {
    use tauri::Manager;
    match event {
        // `code` is `None` only when the last window went away, not for an `exit` asked for.
        tauri::RunEvent::ExitRequested {
            code: None, api, ..
        } => {
            let connected = app
                .try_state::<Tunnel>()
                .is_some_and(|t| !matches!(t.status(), TunnelStatus::Off { .. }));
            if connected {
                api.prevent_exit();
            }
        }
        // A tap on the home-screen widget.
        tauri::RunEvent::Opened { urls } => widget::opened(app, &urls),
        tauri::RunEvent::ActivityRequested { activity_id, .. } => {
            let Some(config) = app.config().app.windows.first() else {
                return;
            };
            let built = tauri::WebviewWindowBuilder::from_config(app, config)
                .map(|b| b.activity_id(activity_id))
                .and_then(|b| b.build());
            if let Err(e) = built {
                eprintln!("could not open the app's window again: {e}");
            }
        }
        _ => {}
    }
}

#[cfg(not(target_os = "android"))]
fn on_event(_app: &tauri::AppHandle, _event: tauri::RunEvent) {}

#[cfg(test)]
mod tests {
    use super::*;

    fn app() -> (tempfile::TempDir, App) {
        let dir = tempfile::tempdir().unwrap();
        let app = App::load(dir.path().to_path_buf());
        (dir, app)
    }

    #[test]
    fn errors_ask_for_trust() {
        let e: CmdError = OpError::NodeHostKey {
            node: "n1".into(),
            endpoint: "203.0.113.10:22".into(),
            fingerprint: "SHA256:x".into(),
        }
        .into();
        assert_eq!(
            serde_json::to_value(&e).unwrap(),
            serde_json::json!({
                "kind": "trust",
                "trust": "node",
                "endpoint": "203.0.113.10:22",
                "fingerprint": "SHA256:x",
                "node": "n1",
            })
        );
        let e: CmdError = RemoteError::UnknownCert {
            endpoint: "h:8443".into(),
            fingerprint: "SHA256:y".into(),
        }
        .into();
        assert!(matches!(
            e,
            CmdError::Trust {
                trust: TrustKind::Cert,
                ..
            }
        ));
        let e: CmdError = "nope".into();
        assert_eq!(
            serde_json::to_value(&e).unwrap(),
            serde_json::json!({ "kind": "failed", "message": "nope" })
        );
    }

    /// Opening a server saves the login; logging out keeps it and empties the session.
    #[test]
    fn enter_and_log_out() {
        let (dir, app) = app();
        assert!(app.view().session.is_none());
        let login = RemoteServer {
            id: "r1".into(),
            name: String::new(),
            url: "https://203.0.113.10:8443".into(),
            key: "vpns_x".into(),
            account_id: String::new(),
        };
        let done = app.enter(login, view::tests::snapshot());
        assert_eq!(done.error, None);
        assert_eq!(
            done.info.as_deref(),
            Some("logged in to admin@203.0.113.10 as admin (admin)")
        );
        let session = done.view.session.unwrap();
        assert_eq!(session.name, "admin@203.0.113.10");
        assert!(session.admin);
        assert!(done.view.remotes[0].active);
        {
            let store = lock(&app.store);
            assert_eq!(store.workspace.as_deref(), Some("r1"));
            assert_eq!(store.remotes[0].account_id, "a1");
        }
        assert_eq!(app.client().unwrap().1, "r1");

        let view = app.log_out();
        assert!(view.session.is_none());
        assert!(!view.remotes[0].active);
        assert!(app.client().is_err());
        let saved = Store::load(&dir.path().join("state.json")).unwrap();
        assert_eq!(saved.remotes.len(), 1);
        assert_eq!(saved.workspace, None);
    }

    #[test]
    fn broken_state_is_kept_aside() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("state.json"), "{not json").unwrap();
        let app = App::load(dir.path().to_path_buf());
        assert!(lock(&app.load_error).is_some());
        assert!(dir.path().join("state.json.broken").exists());
    }

    #[test]
    fn templates_have_kinds() {
        let t = templates();
        assert!(!t.xray.is_empty() && !t.sing_box.is_empty() && !t.amneziawg.is_empty());
        assert_eq!(t.connectors.len(), templates::CONNECTORS.len());
        assert!(t
            .connectors
            .iter()
            .filter(|c| c.kind == ConnectorType::Vless)
            .all(|c| !c.name.starts_with("vless-kcp-")));
        assert!(t.xray.iter().any(|x| x.name == "vless-reality-vision.json"));
        // The recommended setup comes first and the legacy raw-TCP ones last, marked.
        for list in [&t.xray, &t.sing_box] {
            assert_eq!(list[0].name, "vless-reality-xhttp.json");
            assert_eq!(list[0].status, Some(TemplateKind::Recommended));
            assert!(list.windows(2).all(|w| w[0].status <= w[1].status));
            let vision = list
                .iter()
                .find(|x| x.name == "vless-reality-vision.json")
                .unwrap();
            assert_eq!(vision.status, Some(TemplateKind::Legacy));
        }
        assert!(t.amneziawg.iter().all(|x| x.status.is_none()));
        // Self-steal ones need the CLI's site setup.
        assert!(templates::XRAY
            .iter()
            .any(|(n, _)| n.contains("self-steal")));
        assert!(t
            .xray
            .iter()
            .chain(&t.sing_box)
            .all(|x| !x.name.contains("self-steal")));
    }
}
