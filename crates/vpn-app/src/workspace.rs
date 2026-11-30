//! The vpn-server workspace: logging in, setting up a new server, and the Nodes, Install,
//! Users, Connectors, Accounts and Subscriptions pages of the open vpn-server.

use std::collections::BTreeMap;
use std::rc::Rc;
use std::time::Duration;

use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};
use vpn_api::singbox::SingBoxClientOptions;
use vpn_api::{AddUserRequest, ConnectorSettings, Protocol, XrayClientOptions};
use vpn_server::api::{
    AccountSpec, ConnectorEndSpec, ConnectorSpec, InstallSpec, NewProtocolUser, Node, NodeKind,
    NodeProtocol, NodeSpec, ProtocolUser,
};

use crate::ops::{self, DeployOptions, OpError, OpResult};
use crate::remote::{Client, RemoteError, ServerUrl, Snapshot};
use crate::store::{Auth, RemoteServer, SshMachine};
use crate::{
    opt, user_subtitle, AccountEditor, AccountItem, AddUserForm, AppState, ConnectorForm,
    Controller, DeployForm, Forms, NodeCheck, RemoteItem, Retry, ServerEditor, ServerItem,
    UserItem,
};

/// The open vpn-server.
pub struct RemoteSession {
    pub server: RemoteServer,
    pub snapshot: Snapshot,
    /// Node the Install and Users pages act on.
    pub node: Option<String>,
}

impl RemoteSession {
    fn admin(&self) -> bool {
        self.snapshot.me.account.admin
    }

    pub fn node(&self) -> Option<&Node> {
        let id = self.node.as_ref()?;
        self.snapshot.nodes.iter().find(|n| n.id == *id)
    }

    fn node_by_id(&self, id: &str) -> Option<&Node> {
        self.snapshot.nodes.iter().find(|n| n.id == id)
    }

    fn protocol_label(&self, node: &str, protocol: &str) -> String {
        self.node_by_id(node)
            .and_then(|n| n.protocols.iter().find(|p| p.id == protocol))
            .map_or_else(|| "?".into(), NodeProtocol::label)
    }

    /// Protocol users of the selected node.
    pub fn node_users(&self) -> Vec<&ProtocolUser> {
        match &self.node {
            Some(id) => self
                .snapshot
                .users
                .iter()
                .filter(|u| u.node == *id)
                .collect(),
            None => Vec::new(),
        }
    }

    pub fn my_subscriptions(&self) -> Vec<&ProtocolUser> {
        let me = &self.snapshot.me.account.id;
        self.snapshot
            .users
            .iter()
            .filter(|u| u.account.as_ref() == Some(me))
            .collect()
    }

    /// Nodes this account may subscribe to (the server only lists those to non-admins).
    pub fn subscription_nodes(&self) -> Vec<&Node> {
        self.snapshot.nodes.iter().collect()
    }

    pub fn subscription_url(&self, account: &vpn_server::api::Account) -> String {
        let base = ServerUrl::parse(&self.server.url)
            .map(|u| u.base())
            .unwrap_or_else(|_| self.server.url.clone());
        account.subscription_url_from(&base)
    }
}

fn nth<T>(list: &[T], i: i32) -> Option<&T> {
    usize::try_from(i).ok().and_then(|i| list.get(i))
}

fn strings(items: impl IntoIterator<Item = String>) -> ModelRc<SharedString> {
    ModelRc::new(VecModel::from(
        items
            .into_iter()
            .map(SharedString::from)
            .collect::<Vec<_>>(),
    ))
}

/// Pages shown when logged out (`None`), to admins and to other accounts: see the navigation
/// in `app.slint`.
fn page_valid(admin: Option<bool>, page: i32) -> bool {
    match admin {
        None => matches!(page, 4 | 7),
        Some(true) => matches!(page, 0..=5 | 7),
        Some(false) => matches!(page, 4 | 6 | 7),
    }
}

/// SSH auth from the editor's or deploy form's fields: 0 = private key, 1 = password.
fn auth_of(kind: i32, private_key: &str, passphrase: &str, password: &str) -> Auth {
    if kind == 0 {
        Auth::Key {
            private_key: private_key.to_string(),
            passphrase: passphrase.to_string(),
        }
    } else {
        Auth::Password {
            password: password.to_string(),
        }
    }
}

fn ssh_port(port: &str) -> Result<u16, String> {
    match port.trim() {
        "" => Ok(22),
        p => p
            .parse::<u16>()
            .ok()
            .filter(|p| *p > 0)
            .ok_or_else(|| "SSH port must be 1-65535".to_string()),
    }
}

impl Controller {
    fn remote_client(&self) -> Option<Client> {
        let remote = self.remote.borrow();
        let session = remote.as_ref()?;
        match Client::new(
            &session.server.url,
            &session.server.key,
            &self.store.borrow().known_certs,
        ) {
            Ok(client) => Some(client),
            Err(e) => {
                self.error(e);
                None
            }
        }
    }

    /// Run `op` against the open server, then reload everything from it.
    fn remote_run<T, F, Fut>(
        self: &Rc<Self>,
        busy: String,
        retry: Retry,
        op: F,
        done: impl FnOnce(&Rc<Self>, T) + 'static,
    ) where
        T: Send + 'static,
        F: FnOnce(Client) -> Fut,
        Fut: std::future::Future<Output = Result<T, RemoteError>> + Send + 'static,
    {
        let Some(client) = self.remote_client() else {
            return;
        };
        let fut = op(client.clone());
        self.run(
            busy,
            retry,
            async move {
                let value = fut.await?;
                // The change is made: report it even if reloading fails.
                let snapshot = client.snapshot().await.map_err(OpError::from);
                Ok((value, snapshot))
            },
            move |c, (value, snapshot)| {
                let reload_error = match snapshot {
                    Ok(snapshot) => {
                        c.apply_snapshot(snapshot);
                        None
                    }
                    Err(e) => Some(e),
                };
                done(c, value);
                if let Some(e) = reload_error {
                    c.error(format!("done, but reloading from the server failed: {e}"));
                }
            },
        );
    }

    fn apply_snapshot(&self, snapshot: Snapshot) {
        if let Some(session) = self.remote.borrow_mut().as_mut() {
            session.snapshot = snapshot;
            if session.node().is_none() {
                session.node = session.snapshot.nodes.first().map(|n| n.id.clone());
            }
        }
        self.refresh();
    }

    /// Something that logs progress messages from the tokio runtime.
    pub(crate) fn progress_logger(&self) -> impl Fn(String) + Send + Sync + 'static {
        let ui = self.ui.clone();
        move |msg: String| {
            let _ = ui.upgrade_in_event_loop(move |ui| {
                let log = ui.global::<AppState>().get_log();
                if let Some(log) = log.as_any().downcast_ref::<VecModel<crate::LogItem>>() {
                    log.insert(
                        0,
                        crate::LogItem {
                            time: crate::utc_time().into(),
                            text: msg.into(),
                            error: false,
                        },
                    );
                }
            });
        }
    }

    fn go_to_valid_page(&self, main: i32) {
        let ui = self.ui();
        let state = ui.global::<AppState>();
        let mode = self.remote.borrow().as_ref().map(RemoteSession::admin);
        let page = state.get_page();
        if page == 7 || !page_valid(mode, page) {
            state.set_page(main);
        }
    }

    // ---- workspace ------------------------------------------------------------------------

    /// Close the open vpn-server; its login stays saved.
    pub(crate) fn log_out(&self) {
        *self.remote.borrow_mut() = None;
        self.store.borrow_mut().workspace = None;
        self.save();
        self.refresh();
        self.ui().global::<AppState>().set_page(7);
    }

    pub(crate) fn login(self: &Rc<Self>, remote: RemoteServer) {
        let client = match Client::new(&remote.url, &remote.key, &self.store.borrow().known_certs) {
            Ok(c) => c,
            Err(e) => return self.error(e),
        };
        let retry: Retry = {
            let remote = remote.clone();
            Rc::new(move |c| c.login(remote.clone()))
        };
        self.run(
            format!("Logging in to {}…", client.url().base()),
            retry,
            async move { Ok(client.snapshot().await?) },
            move |c, snapshot| c.enter_remote(remote, snapshot),
        );
    }

    fn enter_remote(&self, mut remote: RemoteServer, snapshot: Snapshot) {
        let account = &snapshot.me.account;
        remote.account_id = account.id.clone();
        if remote.name.trim().is_empty() {
            let host =
                ServerUrl::parse(&remote.url).map_or_else(|_| remote.url.clone(), |u| u.host);
            remote.name = format!("{}@{host}", account.name);
        }
        let name = account.name.clone();
        let admin = account.admin;
        let server = {
            let mut store = self.store.borrow_mut();
            let id = store.upsert_remote(remote);
            store.workspace = Some(id.clone());
            store.remote(&id).cloned().expect("just saved")
        };
        self.save();
        let title = server.name.clone();
        *self.remote.borrow_mut() = Some(RemoteSession {
            node: snapshot.nodes.first().map(|n| n.id.clone()),
            server,
            snapshot,
        });
        self.refresh();
        self.go_to_valid_page(if admin { 0 } else { 6 });
        self.info(format!(
            "logged in to {title} as {name}{}",
            if admin { " (admin)" } else { "" }
        ));
    }

    pub(crate) fn open_remote(self: &Rc<Self>, i: i32) {
        let remote = nth(&self.store.borrow().remotes, i).cloned();
        if let Some(remote) = remote {
            self.login(remote);
        }
    }

    pub(crate) fn remove_remote(self: &Rc<Self>, i: i32) {
        let Some(remote) = nth(&self.store.borrow().remotes, i).cloned() else {
            return;
        };
        let text = format!(
            "Remove the login {:?} ({}) from this app, with its key? Nothing changes on the \
             server.",
            remote.name, remote.url
        );
        self.confirm("Remove login", text, "Remove", move |c| {
            let active = c
                .remote
                .borrow()
                .as_ref()
                .is_some_and(|s| s.server.id == remote.id);
            if active {
                c.log_out();
            }
            let endpoint = ServerUrl::parse(&remote.url).ok().map(|u| u.endpoint());
            c.store
                .borrow_mut()
                .remove_remote(&remote.id, endpoint.as_deref());
            c.save();
            c.refresh();
            c.info(format!("login {:?} removed", remote.name));
        });
    }

    pub(crate) fn deploy(self: &Rc<Self>, form: DeployForm) {
        let machine = match ssh_port(&form.ssh_port) {
            Ok(port) => SshMachine {
                host: form.host.trim().to_string(),
                port,
                user: opt(&form.user).unwrap_or_else(|| "root".into()),
                auth: auth_of(
                    form.auth,
                    &form.private_key,
                    &form.passphrase,
                    &form.password,
                ),
                sudo: form.sudo,
            },
            Err(e) => return self.error(e),
        };
        if let Err(e) = machine.validate() {
            return self.error(e);
        }
        let port = match form.port.trim() {
            "" => vpn_server::api::DEFAULT_PORT,
            p => match p.parse::<u16>() {
                Ok(p) if p > 0 => p,
                _ => return self.error("port must be 1-65535"),
            },
        };
        let options = DeployOptions {
            binary: form.binary.trim().to_string(),
            port,
            admin: opt(&form.admin).unwrap_or_else(|| "admin".into()),
        };
        let text = format!(
            "Install vpn-server on {}@{} as a systemd service listening on port {port}, and \
             issue a new key for its admin account {:?}? If vpn-server runs there already, it \
             is updated and keeps its data.",
            machine.user,
            machine.endpoint(),
            options.admin
        );
        let add_node = form.add_node;
        self.confirm("Create server", text, "Create", move |c| {
            c.deploy_confirmed(machine, options, add_node)
        });
    }

    fn deploy_confirmed(
        self: &Rc<Self>,
        machine: SshMachine,
        options: DeployOptions,
        add_node: bool,
    ) {
        let known = self.known_hosts();
        let retry: Retry = {
            let (machine, options) = (machine.clone(), options.clone());
            Rc::new(move |c| c.deploy_confirmed(machine.clone(), options.clone(), add_node))
        };
        let progress = self.progress_logger();
        let name = machine.link_host().unwrap_or_else(|| machine.host.clone());
        let node = add_node.then(|| NodeSpec {
            name: name.clone(),
            kind: NodeKind::Local,
            host: String::new(),
            port: 22,
            user: "root".into(),
            auth: None,
            sudo: false,
            public_host: machine.link_host(),
        });
        let m = machine.clone();
        self.run(
            format!("Setting up vpn-server on {name}…"),
            retry,
            async move {
                let deployed = ops::deploy_server(&m, &known, &options, progress).await?;
                // The server is installed now: whatever happens next, keep its key.
                let login = first_login(&deployed, node).await;
                Ok((deployed, login))
            },
            move |c, (deployed, login)| {
                if let (Some(fp), Ok(url)) =
                    (&deployed.fingerprint, ServerUrl::parse(&deployed.url))
                {
                    c.store
                        .borrow_mut()
                        .known_certs
                        .insert(url.endpoint(), fp.clone());
                }
                let remote = RemoteServer {
                    id: uuid::Uuid::new_v4().to_string(),
                    name,
                    url: deployed.url.clone(),
                    key: deployed.key.clone(),
                    account_id: String::new(),
                };
                match login {
                    Ok(snapshot) => {
                        c.enter_remote(remote, snapshot);
                        c.info(format!(
                            "vpn-server is running at {}; its admin key is saved in this app. \
                             Open TCP port {port} in the machine's firewall if clients can't \
                             reach it.",
                            deployed.url,
                            port = ServerUrl::parse(&deployed.url).map_or(0, |u| u.port)
                        ));
                    }
                    Err(e) => {
                        c.store.borrow_mut().remotes.push(remote);
                        c.save();
                        c.refresh();
                        c.error(format!(
                            "vpn-server was installed at {}, but logging in failed: {e}. The \
                             login is saved on the Workspace page; open the port in the \
                             firewall and press Open.",
                            deployed.url
                        ));
                    }
                }
            },
        );
    }

    // ---- refresh --------------------------------------------------------------------------

    /// Fill the workspace-related properties; `refresh` calls it.
    pub(crate) fn refresh_workspace(&self) {
        let ui = self.ui();
        let state = ui.global::<AppState>();
        let store = self.store.borrow();
        let remote = self.remote.borrow();
        let active = remote.as_ref().map(|s| s.server.id.clone());
        state.set_remote(remote.is_some());
        state.set_remotes(ModelRc::new(VecModel::from(
            store
                .remotes
                .iter()
                .map(|r| RemoteItem {
                    name: r.name.clone().into(),
                    subtitle: r.url.clone().into(),
                    active: active.as_deref() == Some(r.id.as_str()),
                })
                .collect::<Vec<_>>(),
        )));
        state.set_workspace_name(
            remote
                .as_ref()
                .map(|s| s.server.name.clone())
                .unwrap_or_default()
                .into(),
        );
        if remote.is_none() {
            // Nothing to show until a vpn-server is open.
            state.set_remote_admin(false);
            state.set_servers(ModelRc::default());
            state.set_server_names(ModelRc::default());
            state.set_current_server(-1);
            state.set_users(ModelRc::default());
            state.set_user_protocols(ModelRc::default());
            state.set_user_protocol_xray(ModelRc::default());
            state.set_account_names(ModelRc::default());
            state.set_accounts(ModelRc::default());
            state.set_account_name("".into());
            state.set_subscription_url("".into());
            state.set_subscriptions(ModelRc::default());
            state.set_subscription_nodes(ModelRc::default());
        }
    }

    /// Fill the pages from the open server's snapshot.
    pub(crate) fn refresh_remote(&self, session: &RemoteSession) {
        let ui = self.ui();
        let state = ui.global::<AppState>();
        let snap = &session.snapshot;
        let admin = session.admin();
        state.set_remote_admin(admin);
        // Bindings that call back into Rust (protocols-for-node) re-run when this changes.
        state.set_revision(state.get_revision().wrapping_add(1));

        let items: Vec<ServerItem> = snap
            .nodes
            .iter()
            .map(|n| {
                let protocols = if n.protocols.is_empty() {
                    "nothing installed".to_string()
                } else {
                    n.protocols
                        .iter()
                        .map(NodeProtocol::label)
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                let subtitle = match &n.connection {
                    Some(c) if c.kind == NodeKind::Local => {
                        format!("the vpn-server machine · {protocols}")
                    }
                    Some(c) => format!(
                        "{}@{} · {}{} · {protocols}",
                        c.user,
                        vpn_api::runner::ssh_client::endpoint(&c.host, c.port),
                        c.auth,
                        if c.sudo { " · sudo" } else { "" }
                    ),
                    None => protocols,
                };
                ServerItem {
                    id: n.id.clone().into(),
                    name: n.name.clone().into(),
                    subtitle: subtitle.into(),
                    local: n
                        .connection
                        .as_ref()
                        .is_some_and(|c| c.kind == NodeKind::Local),
                }
            })
            .collect();
        state.set_server_names(strings(snap.nodes.iter().map(|n| n.name.clone())));
        state.set_servers(ModelRc::new(VecModel::from(items)));
        let current = session
            .node
            .as_ref()
            .and_then(|id| snap.nodes.iter().position(|n| n.id == *id))
            .map_or(-1, |i| i as i32);
        state.set_current_server(current);

        let protocols = session
            .node()
            .map(|n| n.protocols.clone())
            .unwrap_or_default();
        state.set_user_protocols(strings(protocols.iter().map(NodeProtocol::label)));
        state.set_user_protocol_xray(ModelRc::new(VecModel::from(
            protocols
                .iter()
                .map(|p| p.protocol == Protocol::Xray)
                .collect::<Vec<_>>(),
        )));

        let account_name = |id: &Option<String>| {
            id.as_ref().map_or_else(
                || "no owner".to_string(),
                |id| {
                    snap.accounts
                        .iter()
                        .find(|a| a.id == *id)
                        .map_or_else(|| "an account".into(), |a| a.name.clone())
                },
            )
        };
        state.set_users(ModelRc::new(VecModel::from(
            session
                .node_users()
                .into_iter()
                .map(|u| UserItem {
                    protocol: session.protocol_label(&u.node, &u.protocol).into(),
                    user: u.name.clone().into(),
                    subtitle: format!(
                        "{} · {}",
                        account_name(&u.account),
                        user_subtitle(&u.config)
                    )
                    .into(),
                })
                .collect::<Vec<_>>(),
        )));
        state.set_account_names(strings(
            std::iter::once("(no owner)".to_string())
                .chain(snap.accounts.iter().map(|a| a.name.clone())),
        ));
        state.set_accounts(ModelRc::new(VecModel::from(
            snap.accounts
                .iter()
                .map(|a| {
                    let subs = snap
                        .users
                        .iter()
                        .filter(|u| u.account.as_ref() == Some(&a.id))
                        .count();
                    let nodes = if a.admin {
                        "all nodes".to_string()
                    } else if a.nodes.is_empty() {
                        "no nodes".to_string()
                    } else {
                        let names: Vec<String> = a
                            .nodes
                            .iter()
                            .filter_map(|id| session.node_by_id(id).map(|n| n.name.clone()))
                            .collect();
                        format!("nodes: {}", names.join(", "))
                    };
                    AccountItem {
                        name: a.name.clone().into(),
                        subtitle: format!("{nodes} · {subs} subscription(s)").into(),
                        admin: a.admin,
                        me: a.id == snap.me.account.id,
                    }
                })
                .collect::<Vec<_>>(),
        )));

        state.set_account_name(snap.me.account.name.clone().into());
        state.set_subscription_url(session.subscription_url(&snap.me.account).into());
        state.set_subscriptions(ModelRc::new(VecModel::from(
            session
                .my_subscriptions()
                .into_iter()
                .map(|u| UserItem {
                    protocol: format!(
                        "{} · {}",
                        session.node_by_id(&u.node).map_or("?", |n| n.name.as_str()),
                        session.protocol_label(&u.node, &u.protocol)
                    )
                    .into(),
                    user: u.name.clone().into(),
                    subtitle: user_subtitle(&u.config).into(),
                })
                .collect::<Vec<_>>(),
        )));
        state.set_subscription_nodes(strings(
            session.subscription_nodes().iter().map(|n| n.name.clone()),
        ));
    }

    /// Labels of the protocols of the `index`th node one can subscribe to.
    pub(crate) fn protocols_for_node(&self, i: i32) -> ModelRc<SharedString> {
        let remote = self.remote.borrow();
        let labels = remote
            .as_ref()
            .and_then(|s| nth(&s.subscription_nodes(), i).map(|n| n.protocols.clone()))
            .unwrap_or_default()
            .iter()
            .map(NodeProtocol::label)
            .collect::<Vec<_>>();
        strings(labels)
    }

    // ---- nodes ----------------------------------------------------------------------------

    pub(crate) fn node_at(&self, i: i32) -> Option<Node> {
        let remote = self.remote.borrow();
        nth(&remote.as_ref()?.snapshot.nodes, i).cloned()
    }

    pub(crate) fn select_node(&self, i: i32) {
        if let Some(node) = self.node_at(i) {
            if let Some(s) = self.remote.borrow_mut().as_mut() {
                s.node = Some(node.id);
            }
            self.refresh();
        }
    }

    pub(crate) fn open_node_editor(&self, node: Option<Node>) {
        let connection = node.as_ref().and_then(|n| n.connection.clone());
        let ui = self.ui();
        let e = ui.global::<ServerEditor>();
        e.set_is_new(node.is_none());
        e.set_name(
            node.as_ref()
                .map(|n| n.name.clone())
                .unwrap_or_default()
                .into(),
        );
        e.set_local(
            connection
                .as_ref()
                .is_some_and(|c| c.kind == NodeKind::Local),
        );
        e.set_host(
            connection
                .as_ref()
                .map(|c| c.host.clone())
                .unwrap_or_default()
                .into(),
        );
        e.set_port(
            connection
                .as_ref()
                .map_or(22, |c| c.port)
                .to_string()
                .into(),
        );
        e.set_user(
            connection
                .as_ref()
                .map_or_else(|| "root".into(), |c| c.user.clone())
                .into(),
        );
        // Secrets never come back from the server: empty fields keep the stored ones.
        e.set_auth(i32::from(
            connection.as_ref().is_some_and(|c| c.auth == "password"),
        ));
        e.set_private_key("".into());
        e.set_passphrase("".into());
        e.set_password("".into());
        e.set_sudo(connection.as_ref().is_some_and(|c| c.sudo));
        e.set_public_host(
            connection
                .as_ref()
                .and_then(|c| c.public_host.clone())
                .unwrap_or_default()
                .into(),
        );
        e.set_known_key(
            connection
                .and_then(|c| c.host_key)
                .unwrap_or_default()
                .into(),
        );
        e.set_error("".into());
        e.set_visible(true);
        *self.editing.borrow_mut() = node.map(|n| n.id);
    }

    /// The node as filled in the editor.
    fn editor_node_spec(&self) -> Result<NodeSpec, String> {
        let ui = self.ui();
        let e = ui.global::<ServerEditor>();
        let name = e.get_name().trim().to_string();
        if name.is_empty() {
            return Err("name is required".into());
        }
        let local = e.get_local();
        let auth = auth_of(
            e.get_auth(),
            &e.get_private_key(),
            &e.get_passphrase(),
            &e.get_password(),
        );
        // Editing a node: empty credentials keep the stored ones.
        let keep_auth = !e.get_is_new() && auth.is_empty();
        let machine = SshMachine {
            host: e.get_host().trim().to_string(),
            port: ssh_port(&e.get_port())?,
            user: e.get_user().trim().to_string(),
            auth: if keep_auth {
                Auth::Password {
                    password: "kept".into(),
                }
            } else {
                auth.clone()
            },
            sudo: e.get_sudo(),
        };
        if !local {
            machine.validate()?;
        }
        Ok(NodeSpec {
            name,
            kind: if local {
                NodeKind::Local
            } else {
                NodeKind::Ssh
            },
            host: machine.host,
            port: machine.port,
            user: machine.user,
            auth: (!local && !keep_auth).then_some(auth),
            sudo: machine.sudo,
            public_host: opt(&e.get_public_host()),
        })
    }

    /// Save the node editor through the server; it stays open if that fails.
    pub(crate) fn save_node_editor(self: &Rc<Self>) {
        let spec = match self.editor_node_spec() {
            Ok(spec) => spec,
            Err(err) => return self.ui().global::<ServerEditor>().set_error(err.into()),
        };
        let id = self.editing.borrow().clone();
        let name = spec.name.clone();
        let retry: Retry = Rc::new(|c| c.save_node_editor());
        self.remote_run(
            format!("Saving node {name}…"),
            retry,
            move |client| async move {
                match id {
                    None => client.create_node(&spec).await,
                    Some(id) => client.update_node(&id, &spec).await,
                }
            },
            move |c, node| {
                if let Some(s) = c.remote.borrow_mut().as_mut() {
                    s.node = Some(node.id);
                }
                c.close_editor();
                c.refresh();
                c.info(format!("node {name:?} saved"));
            },
        );
    }

    pub(crate) fn forget_node_host_key(self: &Rc<Self>) {
        let Some(id) = self.editing.borrow().clone() else {
            return;
        };
        let retry: Retry = Rc::new(|c| c.forget_node_host_key());
        self.remote_run(
            "Forgetting the host key…".into(),
            retry,
            move |client| async move { client.set_host_key(&id, None).await },
            |c, node| {
                c.ui().global::<ServerEditor>().set_known_key("".into());
                c.info(format!("host key of node {:?} forgotten", node.name));
            },
        );
    }

    pub(crate) fn trust_node_key(self: &Rc<Self>, node: String, fingerprint: String, then: Retry) {
        let retry: Retry = {
            let (node, fingerprint, then) = (node.clone(), fingerprint.clone(), then.clone());
            Rc::new(move |c| c.trust_node_key(node.clone(), fingerprint.clone(), then.clone()))
        };
        self.remote_run(
            "Trusting the node's host key…".into(),
            retry,
            move |client| async move { client.set_host_key(&node, Some(fingerprint)).await },
            move |c, _| then(c),
        );
    }

    pub(crate) fn check_node(self: &Rc<Self>, i: i32) {
        let Some(node) = self.node_at(i) else { return };
        let retry: Retry = Rc::new(move |c| c.check_node(i));
        let (id, name) = (node.id.clone(), node.name.clone());
        self.remote_run(
            format!("Connecting to {name}…"),
            retry,
            move |client| async move { client.check_node(&id).await },
            move |c, result| c.info(format!("{name}: connected\n{}", result.info)),
        );
    }

    pub(crate) fn delete_node(self: &Rc<Self>, i: i32) {
        let Some(node) = self.node_at(i) else { return };
        let users = self.remote.borrow().as_ref().map_or(0, |s| {
            s.snapshot
                .users
                .iter()
                .filter(|u| u.node == node.id)
                .count()
        });
        let text = format!(
            "Forget the node {:?} on the vpn-server? Nothing changes on the node itself.{}",
            node.name,
            if users > 0 {
                format!(" Its {users} user(s) are forgotten too, but keep working until removed from the node.")
            } else {
                String::new()
            }
        );
        self.confirm("Delete node", text, "Delete", move |c| {
            let id = node.id.clone();
            let name = node.name.clone();
            let retry: Retry = Rc::new(move |c| c.delete_node(i));
            c.remote_run(
                format!("Deleting node {name}…"),
                retry,
                move |client| async move { client.delete_node(&id).await },
                move |c, ()| c.info(format!("node {name:?} deleted")),
            );
        });
    }

    // ---- install --------------------------------------------------------------------------

    pub(crate) fn remote_install(self: &Rc<Self>) {
        let Some(node) = self
            .remote
            .borrow()
            .as_ref()
            .and_then(|s| s.node().cloned())
        else {
            return self.error("select a node on the Nodes page first");
        };
        let ui = self.ui();
        let forms = ui.global::<Forms>();
        let protocol = crate::protocol_at(forms.get_install_protocol());
        let json = forms.get_install_settings().to_string();
        let install = match ops::install_request(protocol, &json) {
            Ok(r) => r,
            Err(e) => return self.error(format!("server config: {e}")),
        };
        let (instance, config_path) = match protocol {
            Protocol::SingBox => (None, opt(&forms.get_install_singbox_config())),
            _ => (
                opt(&forms.get_install_xray_instance()),
                opt(&forms.get_install_xray_config()),
            ),
        };
        if let Some(instance) = &instance {
            if let Err(e) = vpn_api::validate_xray_instance(instance) {
                return self.error(e.to_string());
            }
        }
        let label = NodeProtocol {
            id: String::new(),
            protocol,
            instance: instance.clone(),
            config_path: None,
        }
        .label();
        let text = format!(
            "Install {label} on the node {:?} and replace its server config{} with this one? \
             Existing users of inbounds whose tag and protocol stay the same are kept.",
            node.name,
            config_path
                .as_ref()
                .map(|p| format!(" {p}"))
                .unwrap_or_default()
        );
        let spec = InstallSpec {
            instance,
            config_path,
            install,
        };
        self.confirm("Install", text, "Install", move |c| {
            c.remote_install_confirmed(node.id.clone(), node.name.clone(), label, spec)
        });
    }

    fn remote_install_confirmed(
        self: &Rc<Self>,
        node: String,
        name: String,
        label: String,
        spec: InstallSpec,
    ) {
        let retry: Retry = {
            let (node, name, label, spec) =
                (node.clone(), name.clone(), label.clone(), spec.clone());
            Rc::new(move |c| {
                c.remote_install_confirmed(node.clone(), name.clone(), label.clone(), spec.clone())
            })
        };
        self.remote_run(
            format!("Installing {label} on {name}…"),
            retry,
            move |client| async move { client.install(&node, &spec).await },
            move |c, _| c.info(format!("{label} installed and configured on {name}")),
        );
    }

    // ---- connectors -----------------------------------------------------------------------

    pub(crate) fn remote_install_connector(self: &Rc<Self>, form: ConnectorForm) {
        let kind = crate::connector_type_at(form.kind);
        let settings: serde_json::Value = match serde_json::from_str(&form.settings) {
            Ok(v) => v,
            Err(e) => return self.error(format!("connector settings: {e}")),
        };
        // Report mistakes before anything is sent.
        if let Err(e) = ConnectorSettings::from_json(kind, form.settings.as_bytes()) {
            return self.error(e.to_string());
        }
        let end = |node: i32, protocol: i32, name: &str| {
            let node = self
                .node_at(node)
                .ok_or_else(|| format!("choose node {name}"))?;
            let protocol = nth(&node.protocols, protocol).cloned().ok_or_else(|| {
                format!("node {name} ({}): install a backend on it first", node.name)
            })?;
            Ok::<_, String>((node, protocol))
        };
        let ends = end(form.server_a, form.protocol_a, "A")
            .and_then(|a| Ok((a, end(form.server_b, form.protocol_b, "B")?)));
        let ((a, a_protocol), (b, b_protocol)) = match ends {
            Ok(ends) => ends,
            Err(e) => return self.error(e),
        };
        let kind_name = serde_json::to_value(kind)
            .ok()
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_default();
        let text = if a.id == b.id && a_protocol.id == b_protocol.id {
            format!(
                "Install a {} connector within {} on {:?}? It is restarted.",
                kind_name,
                a_protocol.label(),
                a.name
            )
        } else {
            format!(
                "Install a {} connector: {:?} ({}) gets the inbound, then {:?} ({}) gets the \
                 outbound. Both backends are restarted.",
                kind_name,
                b.name,
                b_protocol.label(),
                a.name,
                a_protocol.label()
            )
        };
        let spec = ConnectorSpec {
            kind,
            settings,
            a: ConnectorEndSpec {
                node: a.id,
                protocol: a_protocol.id,
            },
            b: ConnectorEndSpec {
                node: b.id,
                protocol: b_protocol.id,
            },
        };
        self.confirm("Install connector", text, "Install", move |c| {
            c.install_connector_confirmed(spec)
        });
    }

    fn install_connector_confirmed(self: &Rc<Self>, spec: ConnectorSpec) {
        let retry: Retry = {
            let spec = spec.clone();
            Rc::new(move |c| c.install_connector_confirmed(spec.clone()))
        };
        self.remote_run(
            "Installing the connector…".into(),
            retry,
            move |client| async move { client.install_connector(&spec).await },
            |c, result| {
                c.info(format!(
                    "connector {:?} installed: {}",
                    result.id,
                    result.steps.join(", then ")
                ))
            },
        );
    }

    // ---- protocol users -------------------------------------------------------------------

    /// Request for `protocol`'s backend from the Users page form.
    fn request_for(protocol: &NodeProtocol, form: &AddUserForm) -> Result<AddUserRequest, String> {
        let mut form = form.clone();
        form.protocol = if protocol.protocol == Protocol::SingBox {
            1
        } else {
            0
        };
        Controller::add_user_request(&form)
    }

    pub(crate) fn remote_add_user(self: &Rc<Self>, form: AddUserForm) {
        let (node, protocol, account) = {
            let remote = self.remote.borrow();
            let Some(session) = remote.as_ref() else {
                return;
            };
            let Some(node) = session.node() else {
                return self.error("select a node on the Nodes page first");
            };
            let Some(protocol) = nth(&node.protocols, form.protocol).cloned() else {
                return self.error("install a backend on this node first");
            };
            let account = match form.account {
                i if i <= 0 => None,
                i => nth(&session.snapshot.accounts, i - 1).map(|a| a.id.clone()),
            };
            (node.clone(), protocol, account)
        };
        let request = match Self::request_for(&protocol, &form) {
            Ok(r) => r,
            Err(e) => return self.error(e),
        };
        let body = NewProtocolUser {
            node: node.id.clone(),
            protocol: protocol.id.clone(),
            account,
            request,
        };
        let retry: Retry = Rc::new(move |c| c.remote_add_user(form.clone()));
        let (name, label) = (node.name.clone(), protocol.label());
        self.remote_run(
            format!("Adding a user on {name}…"),
            retry,
            move |client| async move { client.add_user(&body).await },
            move |c, user| {
                c.info(format!("{} added to {label} on {name}", user.name));
                c.show_client_config(&format!("{} · {label}", user.name), &user.config);
            },
        );
    }

    fn node_user_at(&self, i: i32) -> Option<ProtocolUser> {
        let remote = self.remote.borrow();
        nth(&remote.as_ref()?.node_users(), i).map(|u| (*u).clone())
    }

    fn subscription_at(&self, i: i32) -> Option<ProtocolUser> {
        let remote = self.remote.borrow();
        nth(&remote.as_ref()?.my_subscriptions(), i).map(|u| (*u).clone())
    }

    fn show_protocol_user(&self, user: &ProtocolUser) {
        let label = self
            .remote
            .borrow()
            .as_ref()
            .map(|s| s.protocol_label(&user.node, &user.protocol))
            .unwrap_or_default();
        self.show_client_config(&format!("{} · {label}", user.name), &user.config);
    }

    pub(crate) fn show_node_user(&self, i: i32) {
        if let Some(u) = self.node_user_at(i) {
            self.show_protocol_user(&u);
        }
    }

    pub(crate) fn show_subscription(&self, i: i32) {
        if let Some(u) = self.subscription_at(i) {
            self.show_protocol_user(&u);
        }
    }

    fn delete_protocol_user(self: &Rc<Self>, user: ProtocolUser) {
        let label = self
            .remote
            .borrow()
            .as_ref()
            .map(|s| s.protocol_label(&user.node, &user.protocol))
            .unwrap_or_default();
        let text = format!(
            "Remove {:?} from every {label} inbound on the node? Their links stop working.",
            user.name
        );
        self.confirm("Remove user", text, "Remove", move |c| {
            c.delete_protocol_user_confirmed(user)
        });
    }

    fn delete_protocol_user_confirmed(self: &Rc<Self>, user: ProtocolUser) {
        let retry: Retry = {
            let user = user.clone();
            Rc::new(move |c| c.delete_protocol_user_confirmed(user.clone()))
        };
        let (id, name) = (user.id.clone(), user.name.clone());
        self.remote_run(
            format!("Removing {name}…"),
            retry,
            move |client| async move { client.delete_user(&id).await },
            move |c, ()| c.info(format!("{name} removed")),
        );
    }

    pub(crate) fn remove_node_user(self: &Rc<Self>, i: i32) {
        if let Some(u) = self.node_user_at(i) {
            self.delete_protocol_user(u);
        }
    }

    pub(crate) fn remove_subscription(self: &Rc<Self>, i: i32) {
        if let Some(u) = self.subscription_at(i) {
            self.delete_protocol_user(u);
        }
    }

    pub(crate) fn remote_remove_by_name(self: &Rc<Self>, protocol: i32, name: String) {
        let Some((node, protocol)) = self.remote.borrow().as_ref().and_then(|s| {
            let node = s.node()?;
            Some((node.clone(), nth(&node.protocols, protocol)?.clone()))
        }) else {
            return self.error("select a node and a backend first");
        };
        let text = format!(
            "Remove {name:?} from every {} inbound on {:?}? Their links stop working.",
            protocol.label(),
            node.name
        );
        self.confirm("Remove user", text, "Remove", move |c| {
            c.remove_by_name_confirmed(node, protocol, name)
        });
    }

    fn remove_by_name_confirmed(self: &Rc<Self>, node: Node, protocol: NodeProtocol, name: String) {
        let retry: Retry = {
            let (node, protocol, name) = (node.clone(), protocol.clone(), name.clone());
            Rc::new(move |c| {
                c.remove_by_name_confirmed(node.clone(), protocol.clone(), name.clone())
            })
        };
        let (n, p, user) = (node.id.clone(), protocol.id.clone(), name.clone());
        self.remote_run(
            format!("Removing {name} on {}…", node.name),
            retry,
            move |client| async move { client.remove_by_name(&n, &p, &user).await },
            move |c, ()| c.info(format!("{name} removed from {}", protocol.label())),
        );
    }

    /// Subscribe to the `protocol`th protocol of the `node`th node one may use.
    pub(crate) fn subscribe(self: &Rc<Self>, node: i32, protocol: i32) {
        let ids = self.remote.borrow().as_ref().and_then(|s| {
            let node = *nth(&s.subscription_nodes(), node)?;
            Some((node.id.clone(), nth(&node.protocols, protocol)?.id.clone()))
        });
        match ids {
            Some((node, protocol)) => self.subscribe_to(node, protocol),
            None => self.error("choose a node and a protocol"),
        }
    }

    fn subscribe_to(self: &Rc<Self>, node: String, protocol: String) {
        let found = self.remote.borrow().as_ref().and_then(|s| {
            let node = s.node_by_id(&node)?.clone();
            let protocol = node.protocols.iter().find(|p| p.id == protocol)?.clone();
            Some((node, protocol, s.snapshot.me.account.clone()))
        });
        let Some((node, protocol, me)) = found else {
            return self.error("that node or protocol is gone");
        };
        let request = match protocol.protocol {
            Protocol::SingBox => AddUserRequest::SingBox {
                user: me.name.clone(),
                options: SingBoxClientOptions::default(),
            },
            _ => AddUserRequest::Xray {
                user: me.name.clone(),
                options: XrayClientOptions::default(),
            },
        };
        let body = NewProtocolUser {
            node: node.id.clone(),
            protocol: protocol.id.clone(),
            account: Some(me.id),
            request,
        };
        let retry: Retry = {
            let (n, p) = (node.id.clone(), protocol.id.clone());
            Rc::new(move |c| c.subscribe_to(n.clone(), p.clone()))
        };
        let label = format!("{} · {}", node.name, protocol.label());
        self.remote_run(
            format!("Subscribing to {label}…"),
            retry,
            move |client| async move { client.add_user(&body).await },
            move |c, user| {
                c.info(format!("subscribed to {label}"));
                c.show_client_config(&format!("{} · {label}", user.name), &user.config);
            },
        );
    }

    // ---- subscription URL and keys --------------------------------------------------------

    fn show_subscription_of(&self, account: &vpn_server::api::Account) {
        let url = self
            .remote
            .borrow()
            .as_ref()
            .map(|s| s.subscription_url(account))
            .unwrap_or_default();
        self.show_text(
            &format!("Subscription of {}", account.name),
            "Subscription URL",
            &url,
            "Add this URL as a subscription in v2rayNG, Hiddify, Nekobox, Streisand or a similar \
             app. It lists every subscription of the account. Keep it secret.",
            true,
        );
    }

    pub(crate) fn show_my_subscription_url(&self) {
        let me = self
            .remote
            .borrow()
            .as_ref()
            .map(|s| s.snapshot.me.account.clone());
        if let Some(me) = me {
            self.show_subscription_of(&me);
        }
    }

    fn new_subscription_url_for(self: &Rc<Self>, account: vpn_server::api::Account) {
        let text = format!(
            "Issue a new subscription URL for {:?}? The current one stops working, and client \
             apps must import the new one.",
            account.name
        );
        self.confirm("New subscription URL", text, "Issue", move |c| {
            let id = account.id.clone();
            c.remote_run(
                "Issuing a new subscription URL…".into(),
                Rc::new(|_| {}),
                move |client| async move { client.new_subscription_token(&id).await },
                |c, account| c.show_subscription_of(&account),
            );
        });
    }

    pub(crate) fn new_my_subscription_url(self: &Rc<Self>) {
        let me = self
            .remote
            .borrow()
            .as_ref()
            .map(|s| s.snapshot.me.account.clone());
        if let Some(me) = me {
            self.new_subscription_url_for(me);
        }
    }

    fn show_key(&self, account: &str, key: &str) {
        let url = self
            .remote
            .borrow()
            .as_ref()
            .map(|s| s.server.url.clone())
            .unwrap_or_default();
        self.show_text(
            &format!("API key of {account}"),
            "API key",
            key,
            &format!(
                "Log in with it at {url} (Workspace → Log in to a server). It is shown only \
                 once; the server keeps just a hash."
            ),
            false,
        );
    }

    /// Issue a new key for `account`; for one's own account, the saved login switches to it.
    fn new_key_for(self: &Rc<Self>, account: vpn_server::api::Account) {
        let mine = self
            .remote
            .borrow()
            .as_ref()
            .is_some_and(|s| s.snapshot.me.account.id == account.id);
        let text = format!(
            "Issue a new API key for {:?}? The current key stops working{}.",
            account.name,
            if mine {
                "; this app switches to the new one"
            } else {
                ""
            }
        );
        self.confirm("New API key", text, "Issue", move |c| {
            let Some(client) = c.remote_client() else {
                return;
            };
            let id = account.id.clone();
            let name = account.name.clone();
            c.run(
                "Issuing a new key…".into(),
                Rc::new(|_| {}),
                async move {
                    let key = client.new_key(&id).await?.key;
                    let client = if mine { client.with_key(&key) } else { client };
                    // The old key is gone now: keep the new one even if reloading fails.
                    let snapshot = client.snapshot().await.map_err(OpError::from);
                    Ok((key, snapshot))
                },
                move |c, (key, snapshot)| {
                    if mine {
                        let id = c.remote.borrow().as_ref().map(|s| s.server.id.clone());
                        if let Some(id) = id {
                            if let Some(r) =
                                c.store.borrow_mut().remotes.iter_mut().find(|r| r.id == id)
                            {
                                r.key = key.clone();
                            }
                            if let Some(s) = c.remote.borrow_mut().as_mut() {
                                s.server.key = key.clone();
                            }
                            c.save();
                        }
                    }
                    c.show_key(&name, &key);
                    match snapshot {
                        Ok(snapshot) => c.apply_snapshot(snapshot),
                        Err(e) => c.error(format!(
                            "new key issued, but reloading from the server failed: {e}"
                        )),
                    }
                },
            );
        });
    }

    pub(crate) fn new_my_key(self: &Rc<Self>) {
        let me = self
            .remote
            .borrow()
            .as_ref()
            .map(|s| s.snapshot.me.account.clone());
        if let Some(me) = me {
            self.new_key_for(me);
        }
    }

    // ---- accounts -------------------------------------------------------------------------

    fn account_at(&self, i: i32) -> Option<vpn_server::api::Account> {
        let remote = self.remote.borrow();
        nth(&remote.as_ref()?.snapshot.accounts, i).cloned()
    }

    pub(crate) fn account_subscription(&self, i: i32) {
        if let Some(a) = self.account_at(i) {
            self.show_subscription_of(&a);
        }
    }

    pub(crate) fn account_key(self: &Rc<Self>, i: i32) {
        if let Some(a) = self.account_at(i) {
            self.new_key_for(a);
        }
    }

    pub(crate) fn open_account_editor(&self, account: Option<vpn_server::api::Account>) {
        let nodes: Vec<(String, String, bool)> = self
            .remote
            .borrow()
            .as_ref()
            .map(|s| {
                s.snapshot
                    .nodes
                    .iter()
                    .map(|n| {
                        let checked = account.as_ref().is_some_and(|a| a.nodes.contains(&n.id));
                        (n.id.clone(), n.name.clone(), checked)
                    })
                    .collect()
            })
            .unwrap_or_default();
        let ui = self.ui();
        let e = ui.global::<AccountEditor>();
        e.set_is_new(account.is_none());
        e.set_name(
            account
                .as_ref()
                .map(|a| a.name.clone())
                .unwrap_or_default()
                .into(),
        );
        e.set_admin(account.as_ref().is_some_and(|a| a.admin));
        e.set_error("".into());
        *self.account_editing.borrow_mut() = Some((account.map(|a| a.id), nodes));
        self.refresh_account_nodes();
        e.set_visible(true);
    }

    fn refresh_account_nodes(&self) {
        let checks: Vec<NodeCheck> = self
            .account_editing
            .borrow()
            .as_ref()
            .map(|(_, nodes)| {
                nodes
                    .iter()
                    .map(|(_, name, checked)| NodeCheck {
                        name: name.clone().into(),
                        checked: *checked,
                    })
                    .collect()
            })
            .unwrap_or_default();
        self.ui()
            .global::<AccountEditor>()
            .set_nodes(ModelRc::new(VecModel::from(checks)));
    }

    pub(crate) fn toggle_account_node(&self, i: i32) {
        if let Some((_, nodes)) = self.account_editing.borrow_mut().as_mut() {
            if let Some(n) = usize::try_from(i).ok().and_then(|i| nodes.get_mut(i)) {
                n.2 = !n.2;
            }
        }
        self.refresh_account_nodes();
    }

    pub(crate) fn close_account_editor(&self) {
        self.ui().global::<AccountEditor>().set_visible(false);
        *self.account_editing.borrow_mut() = None;
    }

    pub(crate) fn save_account_editor(self: &Rc<Self>) {
        let Some((id, nodes)) = self.account_editing.borrow().clone() else {
            return;
        };
        let ui = self.ui();
        let e = ui.global::<AccountEditor>();
        let name = e.get_name().trim().to_string();
        if !vpn_server::api::valid_user_name(&name) {
            return e.set_error("names use letters, digits, '.', '_', '@' and '-'".into());
        }
        let admin = e.get_admin();
        let spec = AccountSpec {
            name: name.clone(),
            admin,
            nodes: nodes
                .iter()
                .filter(|(_, _, checked)| *checked && !admin)
                .map(|(id, _, _)| id.clone())
                .collect(),
        };
        let retry: Retry = Rc::new(|c| c.save_account_editor());
        match id {
            None => self.remote_run(
                format!("Creating account {name}…"),
                retry,
                move |client| async move { client.create_account(&spec).await },
                move |c, created| {
                    c.close_account_editor();
                    c.info(format!("account {name:?} created"));
                    c.show_key(&created.account.name, &created.key);
                },
            ),
            Some(id) => self.remote_run(
                format!("Saving account {name}…"),
                retry,
                move |client| async move { client.update_account(&id, &spec).await },
                move |c, _| {
                    c.close_account_editor();
                    c.info(format!("account {name:?} saved"));
                },
            ),
        }
    }

    pub(crate) fn account_editor_new_subscription_url(self: &Rc<Self>) {
        let id = self
            .account_editing
            .borrow()
            .as_ref()
            .and_then(|(id, _)| id.clone());
        let account = id.and_then(|id| {
            self.remote
                .borrow()
                .as_ref()?
                .snapshot
                .accounts
                .iter()
                .find(|a| a.id == id)
                .cloned()
        });
        if let Some(account) = account {
            self.close_account_editor();
            self.new_subscription_url_for(account);
        }
    }

    pub(crate) fn delete_account(self: &Rc<Self>, i: i32) {
        let Some(account) = self.account_at(i) else {
            return;
        };
        let subs = self.remote.borrow().as_ref().map_or(0, |s| {
            s.snapshot
                .users
                .iter()
                .filter(|u| u.account.as_ref() == Some(&account.id))
                .count()
        });
        let text = format!(
            "Delete the account {:?}? Its key and subscription URL stop working{}.",
            account.name,
            if subs > 0 {
                format!(", and its {subs} subscription(s) are removed from the nodes")
            } else {
                String::new()
            }
        );
        self.confirm("Delete account", text, "Delete", move |c| {
            c.delete_account_confirmed(account.id, account.name)
        });
    }

    fn delete_account_confirmed(self: &Rc<Self>, id: String, name: String) {
        let retry: Retry = {
            let (id, name) = (id.clone(), name.clone());
            Rc::new(move |c| c.delete_account_confirmed(id.clone(), name.clone()))
        };
        self.remote_run(
            format!("Deleting account {name}…"),
            retry,
            move |client| async move { client.delete_account(&id).await },
            move |c, ()| c.info(format!("account {name:?} deleted")),
        );
    }
}

/// Wait for a freshly started server to answer, add the machine as a node if asked, and
/// fetch everything.
async fn first_login(deployed: &ops::Deployed, node: Option<NodeSpec>) -> OpResult<Snapshot> {
    let mut certs = BTreeMap::new();
    if let Some(fp) = &deployed.fingerprint {
        certs.insert(ServerUrl::parse(&deployed.url)?.endpoint(), fp.clone());
    }
    let client = Client::new(&deployed.url, &deployed.key, &certs).map_err(OpError::Failed)?;
    let mut attempt = 0;
    let snapshot = loop {
        match client.snapshot().await {
            Ok(s) => break s,
            Err(RemoteError::Other(_)) if attempt < 15 => {
                attempt += 1;
                tokio::time::sleep(Duration::from_millis(700)).await;
            }
            Err(e) => return Err(e.into()),
        }
    };
    let has_local = snapshot.nodes.iter().any(|n| {
        n.connection
            .as_ref()
            .is_some_and(|c| c.kind == NodeKind::Local)
    });
    match node {
        Some(spec) if !has_local => {
            client.create_node(&spec).await?;
            Ok(client.snapshot().await?)
        }
        _ => Ok(snapshot),
    }
}

impl From<String> for OpError {
    fn from(e: String) -> Self {
        OpError::Failed(e)
    }
}

#[cfg(test)]
mod tests {
    use vpn_api::{AddUserResponse, ClientSecurity, InboundProtocol, Transport, XrayClientConfig};
    use vpn_server::api::{Account, Me, NodeConnection, ServerInfo};

    use super::*;
    use crate::ResultView;

    fn account(id: &str, name: &str, admin: bool, nodes: &[&str]) -> Account {
        Account {
            id: id.into(),
            name: name.into(),
            admin,
            nodes: nodes.iter().map(|n| n.to_string()).collect(),
            subscription_path: format!("/sub/{id}-token"),
            subscription_url: None,
        }
    }

    fn snapshot() -> Snapshot {
        let protocol = |id: &str, protocol| NodeProtocol {
            id: id.into(),
            protocol,
            instance: None,
            config_path: None,
        };
        let node = Node {
            id: "n1".into(),
            name: "vps".into(),
            protocols: vec![
                protocol("p1", Protocol::Xray),
                protocol("p2", Protocol::SingBox),
            ],
            connection: Some(NodeConnection {
                kind: NodeKind::Ssh,
                host: "203.0.113.10".into(),
                port: 22,
                user: "root".into(),
                auth: "key".into(),
                sudo: false,
                public_host: None,
                host_key: Some("SHA256:node".into()),
            }),
        };
        let user = ProtocolUser {
            id: "u1".into(),
            node: "n1".into(),
            protocol: "p1".into(),
            name: "alice".into(),
            account: Some("a2".into()),
            config: AddUserResponse::Xray(XrayClientConfig {
                name: "alice".into(),
                inbound: "main".into(),
                inbound_protocol: InboundProtocol::Vless,
                transport: Transport::Tcp,
                security: ClientSecurity::None,
                address: "203.0.113.10".into(),
                port: 443,
                secret: "id".into(),
                flow: None,
                remark: "alice".into(),
            }),
        };
        let admin = account("a1", "admin", true, &[]);
        Snapshot {
            me: Me {
                account: admin.clone(),
                server: ServerInfo {
                    version: "0.1.0".into(),
                    public_url: None,
                },
            },
            nodes: vec![node],
            users: vec![user],
            accounts: vec![admin, account("a2", "alice", false, &["n1"])],
        }
    }

    /// The pages fill from a vpn-server snapshot, with the headless Slint backend.
    #[test]
    fn remote_pages_fill_from_snapshot() {
        i_slint_backend_testing::init_no_event_loop();
        let dir = tempfile::tempdir().unwrap();
        let (ui, c, last) = crate::start(dir.path().to_path_buf()).unwrap();
        assert!(last.is_none());
        let state = ui.global::<AppState>();
        // Nothing saved yet: start on the Workspace page.
        assert_eq!(state.get_page(), 7);
        assert!(!state.get_remote());

        let login = RemoteServer {
            id: "r1".into(),
            name: String::new(),
            url: "https://203.0.113.10:8443".into(),
            key: "vpns_x".into(),
            account_id: String::new(),
        };
        c.enter_remote(login, snapshot());
        assert!(state.get_remote() && state.get_remote_admin());
        assert_eq!(state.get_page(), 0);
        assert_eq!(state.get_workspace_name(), "admin@203.0.113.10");
        assert_eq!(state.get_servers().row_count(), 1);
        assert!(state
            .get_servers()
            .row_data(0)
            .unwrap()
            .subtitle
            .contains("xray, sing-box"));
        assert_eq!(state.get_current_server(), 0);
        let labels: Vec<String> = state
            .get_user_protocols()
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(labels, ["xray", "sing-box"]);
        let xray: Vec<bool> = state.get_user_protocol_xray().iter().collect();
        assert_eq!(xray, [true, false]);
        let users = state.get_users();
        assert_eq!(users.row_count(), 1);
        assert!(users.row_data(0).unwrap().subtitle.starts_with("alice ·"));
        assert_eq!(state.get_account_names().row_count(), 3);
        assert_eq!(state.get_accounts().row_count(), 2);
        assert!(state.get_accounts().row_data(0).unwrap().me);
        assert!(state
            .get_accounts()
            .row_data(1)
            .unwrap()
            .subtitle
            .contains("nodes: vps"));
        assert_eq!(
            state.get_subscription_url(),
            "https://203.0.113.10:8443/sub/a1-token"
        );
        assert_eq!(c.protocols_for_node(0).row_count(), 2);
        assert_eq!(c.protocols_for_node(5).row_count(), 0);
        {
            let store = c.store.borrow();
            assert_eq!(store.workspace.as_deref(), Some("r1"));
            assert_eq!(store.remotes[0].account_id, "a1");
        }
        assert!(state.get_remotes().row_data(0).unwrap().active);

        // Editing a node shows how it is reached, never a secret.
        c.open_node_editor(c.node_at(0));
        let editor = ui.global::<ServerEditor>();
        assert!(editor.get_visible() && !editor.get_is_new() && !editor.get_local());
        assert_eq!(editor.get_host(), "203.0.113.10");
        assert_eq!(editor.get_known_key(), "SHA256:node");
        assert_eq!(editor.get_private_key(), "");
        // Empty credentials keep the stored ones.
        let spec = c.editor_node_spec().unwrap();
        assert_eq!((spec.kind, spec.auth, spec.port), (NodeKind::Ssh, None, 22));
        editor.set_host("".into());
        assert!(c.editor_node_spec().is_err());
        c.close_editor();

        // Node access in the account editor.
        let alice = c.account_at(1);
        c.open_account_editor(alice);
        let accounts = ui.global::<AccountEditor>();
        assert!(accounts.get_nodes().row_data(0).unwrap().checked);
        c.toggle_account_node(0);
        assert!(!accounts.get_nodes().row_data(0).unwrap().checked);
        c.close_account_editor();

        c.show_node_user(0);
        let view = ui.global::<ResultView>();
        assert!(view.get_visible() && view.get_link().starts_with("vless://"));
        assert!(view.get_has_qr());
        c.show_my_subscription_url();
        assert_eq!(view.get_link(), "https://203.0.113.10:8443/sub/a1-token");
        assert_eq!(view.get_client_config(), "");

        // Logging out empties the pages: the app keeps nothing but the login.
        c.log_out();
        assert!(!state.get_remote());
        assert_eq!(state.get_page(), 7);
        assert_eq!(state.get_servers().row_count(), 0);
        assert_eq!(state.get_users().row_count(), 0);
        assert_eq!(state.get_user_protocols().row_count(), 0);
        assert_eq!(c.store.borrow().workspace, None);
        let saved = crate::store::Store::load(&dir.path().join("state.json")).unwrap();
        assert_eq!(saved.remotes.len(), 1);
    }

    #[test]
    fn pages_per_workspace() {
        assert!(page_valid(None, 7) && page_valid(None, 4));
        assert!(!page_valid(None, 0) && !page_valid(None, 3));
        assert!(page_valid(Some(true), 5));
        assert!(page_valid(Some(true), 3));
        assert!(!page_valid(Some(true), 6));
        assert!(page_valid(Some(false), 6));
        assert!(!page_valid(Some(false), 0));
    }

    #[test]
    fn editor_and_deploy_fields() {
        assert_eq!(ssh_port(""), Ok(22));
        assert_eq!(ssh_port(" 2222 "), Ok(2222));
        assert!(ssh_port("0").is_err() && ssh_port("x").is_err());
        assert!(matches!(auth_of(0, "k", "", "pw"), Auth::Key { .. }));
        assert!(matches!(auth_of(1, "k", "", "pw"), Auth::Password { .. }));
    }
}
