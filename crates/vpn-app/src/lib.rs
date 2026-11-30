//! Cross-platform GUI for matswuuu-vpn: a client of `vpn-server`, which keeps the nodes, their
//! protocols and users, and the accounts. Through it the app installs xray / sing-box on
//! nodes, manages their users and chains nodes with connectors; it also sets up new
//! vpn-servers over SSH. Built with Slint for Android, iOS, Windows and Linux.

mod ops;
mod qr;
mod remote;
pub mod store;
mod templates;
mod workspace;

use std::cell::RefCell;
use std::future::Future;
use std::path::PathBuf;
use std::rc::Rc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};
use vpn_api::singbox::SingBoxClientOptions;
use vpn_api::{
    AddUserRequest, AddUserResponse, ClientConfig, ConnectorType, Flow, Protocol, XrayClientOptions,
};

use crate::ops::{OpError, OpResult};
use crate::store::{RemoteServer, Store};
use vpn_api::runner::ssh_client::ConnectError;

slint::include_modules!();

const PROTOCOLS: [Protocol; 2] = [Protocol::Xray, Protocol::SingBox];
const CONNECTOR_TYPES: [ConnectorType; 4] = [
    ConnectorType::Socks5,
    ConnectorType::Interface,
    ConnectorType::Vless,
    ConnectorType::VlessKcp,
];

fn protocol_at(index: i32) -> Protocol {
    PROTOCOLS[(index.max(0) as usize).min(PROTOCOLS.len() - 1)]
}

fn connector_type_at(index: i32) -> ConnectorType {
    CONNECTOR_TYPES[(index.max(0) as usize).min(CONNECTOR_TYPES.len() - 1)]
}

fn opt(s: &SharedString) -> Option<String> {
    let s = s.trim();
    (!s.is_empty()).then(|| s.to_string())
}

fn templates_of(kind: i32) -> &'static [(&'static str, &'static str)] {
    match kind {
        0 => templates::XRAY,
        1 => templates::SINGBOX,
        _ => templates::CONNECTORS,
    }
}

fn template_names(list: &[(&str, &str)]) -> ModelRc<SharedString> {
    ModelRc::new(VecModel::from(
        list.iter()
            .map(|(n, _)| SharedString::from(*n))
            .collect::<Vec<_>>(),
    ))
}

fn connector_templates(kind: ConnectorType) -> Vec<(&'static str, &'static str)> {
    templates::CONNECTORS
        .iter()
        .copied()
        .filter(|(name, _)| ops::connector_type_of(name) == Some(kind))
        .collect()
}

fn utc_time() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let day = secs % 86_400;
    format!(
        "{:02}:{:02}:{:02} UTC",
        day / 3600,
        (day % 3600) / 60,
        day % 60
    )
}

fn shorten(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        s.chars().take(max).collect::<String>() + "…"
    }
}

fn user_subtitle(config: &AddUserResponse) -> String {
    let (inbound, address, port) = match config {
        AddUserResponse::Xray(c) => (&c.inbound, &c.address, c.port),
        AddUserResponse::SingBox(c) => (&c.inbound, &c.address, c.port),
    };
    format!("inbound {inbound} · {address}:{port}")
}

/// Re-runs an action, e.g. after the user trusted a new host key.
type Retry = Rc<dyn Fn(&Rc<Controller>)>;

/// What the user is asked to trust.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Trust {
    /// The SSH host key of a machine vpn-server is being set up on.
    Ssh,
    /// The SSH host key of a vpn-server node (stored on the server).
    Node(String),
    /// A vpn-server's TLS certificate.
    Cert,
}

struct PendingTrust {
    endpoint: String,
    fingerprint: String,
    kind: Trust,
    retry: Retry,
}
/// Runs once the user confirms.
type Confirmed = Box<dyn FnOnce(&Rc<Controller>)>;

type AccountEditing = (Option<String>, Vec<(String, String, bool)>);

struct Controller {
    ui: slint::Weak<AppWindow>,
    store: RefCell<Store>,
    store_path: PathBuf,
    /// SSH host keys trusted while setting up vpn-servers, by `host:port`. Not saved: the
    /// app keeps no SSH logins.
    known_hosts: RefCell<std::collections::BTreeMap<String, String>>,
    /// Id of the node being edited, if the node editor is open on an existing node.
    editing: RefCell<Option<String>>,
    /// Action waiting for the host-key decision.
    pending_retry: RefCell<Option<PendingTrust>>,
    /// The open vpn-server, if any. Without one only the Workspace and Activity pages work.
    remote: RefCell<Option<workspace::RemoteSession>>,
    /// Account being edited: its id (`None` for a new one) and (node id, name, access).
    account_editing: RefCell<Option<AccountEditing>>,
    /// Action waiting for the confirm dialog.
    pending_confirm: RefCell<Option<Confirmed>>,
    runtime: tokio::runtime::Runtime,
    log: Rc<VecModel<LogItem>>,
    toast_timer: slint::Timer,
}

impl Controller {
    fn ui(&self) -> AppWindow {
        self.ui.upgrade().expect("window alive while callbacks run")
    }

    fn save(&self) {
        if let Err(e) = self.store.borrow().save(&self.store_path) {
            self.error(e);
        }
    }

    // ---- feedback -------------------------------------------------------------------------

    fn push_log(&self, text: String, error: bool) {
        self.log.insert(
            0,
            LogItem {
                time: utc_time().into(),
                text: text.into(),
                error,
            },
        );
        while self.log.row_count() > 200 {
            self.log.remove(self.log.row_count() - 1);
        }
    }

    fn toast(&self, text: &str, error: bool) {
        let ui = self.ui();
        let state = ui.global::<AppState>();
        state.set_toast(shorten(text, 300).into());
        state.set_toast_error(error);
        let ui = self.ui.clone();
        self.toast_timer.start(
            slint::TimerMode::SingleShot,
            Duration::from_secs(if error { 12 } else { 5 }),
            move || {
                if let Some(ui) = ui.upgrade() {
                    ui.global::<AppState>().set_toast("".into());
                }
            },
        );
    }

    fn info(&self, text: impl Into<String>) {
        let text = text.into();
        self.toast(&text, false);
        self.push_log(text, false);
    }

    fn error(&self, text: impl Into<String>) {
        let text = text.into();
        self.toast(&text, true);
        self.push_log(text, true);
    }

    fn set_busy(&self, text: Option<&str>) {
        let ui = self.ui();
        let state = ui.global::<AppState>();
        state.set_busy(text.is_some());
        state.set_busy_text(text.unwrap_or_default().into());
    }

    fn confirm(
        &self,
        title: &str,
        text: String,
        ok: &str,
        action: impl FnOnce(&Rc<Controller>) + 'static,
    ) {
        *self.pending_confirm.borrow_mut() = Some(Box::new(action));
        let ui = self.ui();
        let d = ui.global::<ConfirmDialog>();
        d.set_title(title.into());
        d.set_text(text.into());
        d.set_ok_text(ok.into());
        d.set_visible(true);
    }

    // ---- model refresh --------------------------------------------------------------------

    fn refresh(&self) {
        self.refresh_workspace();
        if let Some(session) = self.remote.borrow().as_ref() {
            self.refresh_remote(session);
        }
    }

    // ---- running operations ---------------------------------------------------------------

    /// Run `fut` on the tokio runtime with the busy overlay up, then `done` on the UI thread.
    /// An unknown host key asks the user and, if trusted, runs `retry`.
    fn run<T: Send + 'static>(
        self: &Rc<Self>,
        busy: String,
        retry: Retry,
        fut: impl Future<Output = OpResult<T>> + Send + 'static,
        done: impl FnOnce(&Rc<Self>, T) + 'static,
    ) {
        self.set_busy(Some(&busy));
        let handle = self.runtime.spawn(fut);
        let this = self.clone();
        let spawned = slint::spawn_local(async move {
            let result = handle
                .await
                .unwrap_or_else(|e| Err(OpError::Failed(format!("operation crashed: {e}"))));
            this.set_busy(None);
            match result {
                Ok(value) => done(&this, value),
                Err(OpError::Connect(ConnectError::UnknownHostKey {
                    endpoint,
                    fingerprint,
                })) => this.ask_trust(Trust::Ssh, endpoint, fingerprint, retry),
                Err(OpError::NodeHostKey {
                    node,
                    endpoint,
                    fingerprint,
                }) => this.ask_trust(Trust::Node(node), endpoint, fingerprint, retry),
                Err(OpError::UnknownCert {
                    endpoint,
                    fingerprint,
                }) => this.ask_trust(Trust::Cert, endpoint, fingerprint, retry),
                Err(e) => this.error(e.to_string()),
            }
        });
        if let Err(e) = spawned {
            self.set_busy(None);
            self.error(format!("could not start operation: {e}"));
        }
    }

    fn ask_trust(&self, kind: Trust, endpoint: String, fingerprint: String, retry: Retry) {
        let ui = self.ui();
        let d = ui.global::<HostKeyDialog>();
        d.set_kind(match kind {
            Trust::Ssh => 0,
            Trust::Node(_) => 1,
            Trust::Cert => 2,
        });
        d.set_endpoint(endpoint.clone().into());
        d.set_fingerprint(fingerprint.clone().into());
        d.set_visible(true);
        *self.pending_retry.borrow_mut() = Some(PendingTrust {
            endpoint,
            fingerprint,
            kind,
            retry,
        });
    }

    /// The user trusted what `pending` asked about: remember it and retry.
    fn trusted(self: &Rc<Self>, pending: PendingTrust) {
        let PendingTrust {
            endpoint,
            fingerprint,
            kind,
            retry,
        } = pending;
        match kind {
            Trust::Ssh => {
                self.known_hosts
                    .borrow_mut()
                    .insert(endpoint.clone(), fingerprint.clone());
            }
            Trust::Cert => {
                self.store
                    .borrow_mut()
                    .known_certs
                    .insert(endpoint.clone(), fingerprint.clone());
                self.save();
            }
            Trust::Node(node) => {
                self.push_log(
                    format!("trusting host key of node {endpoint}: {fingerprint}"),
                    false,
                );
                return self.trust_node_key(node, fingerprint, retry);
            }
        }
        self.push_log(format!("trusted {endpoint}: {fingerprint}"), false);
        retry(self);
    }

    fn known_hosts(&self) -> std::collections::BTreeMap<String, String> {
        self.known_hosts.borrow().clone()
    }

    fn close_editor(&self) {
        let ui = self.ui();
        let e = ui.global::<ServerEditor>();
        e.set_visible(false);
        // Don't keep secrets in UI properties longer than needed.
        e.set_private_key("".into());
        e.set_passphrase("".into());
        e.set_password("".into());
        *self.editing.borrow_mut() = None;
    }

    // ---- users ----------------------------------------------------------------------------

    fn add_user_request(form: &AddUserForm) -> Result<AddUserRequest, String> {
        let user = form.user.trim().to_string();
        let port = opt(&form.port)
            .map(|p| {
                p.parse::<u16>()
                    .map_err(|_| "port must be 1-65535".to_string())
            })
            .transpose()?;
        let flow = match form.flow {
            1 => Some(Flow::None),
            2 => Some(Flow::Vision),
            _ => None,
        };
        Ok(match protocol_at(form.protocol) {
            Protocol::SingBox => AddUserRequest::SingBox {
                user,
                options: SingBoxClientOptions {
                    inbound_tag: opt(&form.inbound),
                    flow,
                    address: opt(&form.address),
                    port,
                    server_name: opt(&form.sni),
                    fingerprint: opt(&form.fingerprint),
                    short_id: opt(&form.short_id),
                    remark: opt(&form.remark),
                },
            },
            _ => AddUserRequest::Xray {
                user,
                options: XrayClientOptions {
                    inbound_tag: opt(&form.inbound),
                    flow,
                    address: opt(&form.address),
                    port,
                    server_name: opt(&form.sni),
                    fingerprint: opt(&form.fingerprint),
                    short_id: opt(&form.short_id),
                    level: opt(&form.level)
                        .map(|l| l.parse::<u32>().map_err(|_| "level must be a number"))
                        .transpose()?
                        .unwrap_or(0),
                    remark: opt(&form.remark),
                },
            },
        })
    }

    /// Show a user's share link (with QR code), client config and everything as JSON.
    fn show_client_config(&self, title: &str, config: &AddUserResponse) {
        let link = config.share_string();
        let client = match config {
            AddUserResponse::Xray(x) => serde_json::to_string_pretty(&x.client_json()),
            AddUserResponse::SingBox(s) => serde_json::to_string_pretty(&s.client_json()),
        }
        .unwrap_or_else(|e| e.to_string());
        let json = serde_json::to_string_pretty(config).unwrap_or_else(|e| e.to_string());
        self.show_text(
            title,
            "Share link",
            &link,
            "Scan the QR code or import the link in v2rayNG, v2rayN, Nekobox, Hiddify, \
             Streisand or a similar client.",
            true,
        );
        let ui = self.ui();
        let v = ui.global::<ResultView>();
        v.set_client_config(client.into());
        v.set_json(json.into());
    }

    /// Show `text` to copy, with a QR code of it if `qr`.
    fn show_text(&self, title: &str, label: &str, text: &str, hint: &str, qr: bool) {
        let ui = self.ui();
        let v = ui.global::<ResultView>();
        match qr.then(|| qr::image(text)).flatten() {
            Some(img) => {
                v.set_qr(img);
                v.set_has_qr(true);
            }
            None => v.set_has_qr(false),
        }
        v.set_title(title.into());
        v.set_hint(hint.into());
        v.set_link_label(label.into());
        v.set_link(text.into());
        v.set_client_config("".into());
        v.set_json("".into());
        v.set_visible(true);
    }
}

fn wire(c: &Rc<Controller>) {
    let ui = c.ui();
    let state = ui.global::<AppState>();
    state.set_xray_templates(template_names(templates::XRAY));
    state.set_singbox_templates(template_names(templates::SINGBOX));
    state.set_connector_templates(template_names(templates::CONNECTORS));
    state.set_placeholders_help(
        vpn_api::placeholders::PLACEHOLDERS
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join("\n")
            .into(),
    );
    state.set_log(ModelRc::from(c.log.clone()));
    let forms = ui.global::<Forms>();
    // The quick-start example from the README, if present.
    let start = templates::XRAY
        .iter()
        .position(|(n, _)| *n == "vless-reality-vision.json")
        .unwrap_or(0);
    if let Some((_, json)) = templates::XRAY.get(start) {
        forms.set_install_template(start as i32);
        forms.set_install_settings((*json).into());
    }
    if let Some((_, json)) = connector_templates(ConnectorType::Socks5).first() {
        forms.set_connector_settings((*json).into());
    }

    let actions = ui.global::<Actions>();
    let weak = Rc::downgrade(c);
    // Wraps a handler so it gets the controller (held weakly: the UI owns the callbacks).
    macro_rules! on {
        ($register:ident, |$c:ident $(, $arg:ident: $ty:ty)*| $body:expr) => {{
            let weak = weak.clone();
            actions.$register(move |$($arg: $ty),*| {
                if let Some($c) = weak.upgrade() {
                    $body
                }
            });
        }};
    }

    on!(on_new_server, |c| c.open_node_editor(None));
    on!(on_edit_server, |c, i: i32| if let Some(n) = c.node_at(i) {
        c.open_node_editor(Some(n))
    });
    on!(on_delete_server, |c, i: i32| c.delete_node(i));
    on!(on_select_server, |c, i: i32| c.select_node(i));
    on!(on_check_server, |c, i: i32| c.check_node(i));
    on!(on_load_template, |c, kind: i32, name: SharedString| {
        if let Some((_, json)) = templates_of(kind).iter().find(|(n, _)| *n == name.as_str()) {
            let ui = c.ui();
            let forms = ui.global::<Forms>();
            if kind == 2 {
                forms.set_connector_settings((*json).into());
            } else {
                forms.set_install_settings((*json).into());
            }
        }
    });
    on!(on_install, |c| c.remote_install());
    on!(on_add_user, |c, form: AddUserForm| c.remote_add_user(form));
    on!(on_remove_user, |c, protocol: i32, user: SharedString| c
        .remote_remove_by_name(protocol, user.trim().to_string()));
    on!(on_remove_issued_user, |c, i: i32| c.remove_node_user(i));
    on!(on_show_user, |c, i: i32| c.show_node_user(i));
    on!(on_install_connector, |c, form: ConnectorForm| c
        .remote_install_connector(form));
    actions.on_connector_templates_for(|kind| {
        let kind = connector_type_at(kind);
        let names: Vec<SharedString> = connector_templates(kind)
            .into_iter()
            .map(|(n, _)| n.into())
            .collect();
        ModelRc::new(VecModel::from(names))
    });
    on!(on_clear_log, |c| c.log.set_vec(Vec::new()));

    // Workspace and vpn-server.
    on!(on_log_out, |c| c.log_out());
    on!(on_open_remote, |c, i: i32| c.open_remote(i));
    on!(on_remove_remote, |c, i: i32| c.remove_remote(i));
    on!(on_login, |c, url: SharedString, key: SharedString| {
        c.login(RemoteServer {
            id: uuid::Uuid::new_v4().to_string(),
            name: String::new(),
            url: url.trim().to_string(),
            key: key.trim().to_string(),
            account_id: String::new(),
        })
    });
    on!(on_deploy, |c, form: DeployForm| c.deploy(form));
    on!(on_new_account, |c| c.open_account_editor(None));
    on!(on_edit_account, |c, i: i32| {
        let account = c.remote.borrow().as_ref().and_then(|s| {
            usize::try_from(i)
                .ok()
                .and_then(|i| s.snapshot.accounts.get(i).cloned())
        });
        if let Some(a) = account {
            c.open_account_editor(Some(a))
        }
    });
    on!(on_delete_account, |c, i: i32| c.delete_account(i));
    on!(on_account_key, |c, i: i32| c.account_key(i));
    on!(on_account_subscription, |c, i: i32| c
        .account_subscription(i));
    on!(on_subscribe, |c, node: i32, protocol: i32| c
        .subscribe(node, protocol));
    on!(on_show_subscription, |c, i: i32| c.show_subscription(i));
    on!(on_remove_subscription, |c, i: i32| c.remove_subscription(i));
    on!(on_show_subscription_url, |c| c.show_my_subscription_url());
    on!(on_new_subscription_url, |c| c.new_my_subscription_url());
    on!(on_new_own_key, |c| c.new_my_key());
    {
        let weak = weak.clone();
        actions.on_protocols_for_node(move |i, _revision| match weak.upgrade() {
            Some(c) => c.protocols_for_node(i),
            None => ModelRc::default(),
        });
    }
    let account_editor = ui.global::<AccountEditor>();
    {
        let weak = weak.clone();
        account_editor.on_toggle_node(move |i| {
            if let Some(c) = weak.upgrade() {
                c.toggle_account_node(i)
            }
        });
    }
    {
        let weak = weak.clone();
        account_editor.on_save(move || {
            if let Some(c) = weak.upgrade() {
                c.save_account_editor()
            }
        });
    }
    {
        let weak = weak.clone();
        account_editor.on_cancel(move || {
            if let Some(c) = weak.upgrade() {
                c.close_account_editor()
            }
        });
    }
    {
        let weak = weak.clone();
        account_editor.on_new_subscription_url(move || {
            if let Some(c) = weak.upgrade() {
                c.account_editor_new_subscription_url()
            }
        });
    }
    on!(on_dismiss_toast, |c| {
        c.toast_timer.stop();
        c.ui().global::<AppState>().set_toast("".into());
    });

    // Node editor.
    let editor = ui.global::<ServerEditor>();
    {
        let weak = weak.clone();
        editor.on_save(move || {
            if let Some(c) = weak.upgrade() {
                c.save_node_editor()
            }
        });
    }
    {
        let weak = weak.clone();
        editor.on_cancel(move || {
            if let Some(c) = weak.upgrade() {
                c.close_editor()
            }
        });
    }
    {
        let weak = weak.clone();
        editor.on_forget_host_key(move || {
            if let Some(c) = weak.upgrade() {
                c.forget_node_host_key()
            }
        });
    }

    // Dialogs.
    let confirm = ui.global::<ConfirmDialog>();
    {
        let weak = weak.clone();
        confirm.on_ok(move || {
            if let Some(c) = weak.upgrade() {
                c.ui().global::<ConfirmDialog>().set_visible(false);
                let action = c.pending_confirm.borrow_mut().take();
                if let Some(action) = action {
                    action(&c);
                }
            }
        });
    }
    {
        let weak = weak.clone();
        confirm.on_cancel(move || {
            if let Some(c) = weak.upgrade() {
                c.ui().global::<ConfirmDialog>().set_visible(false);
                c.pending_confirm.borrow_mut().take();
            }
        });
    }
    let host_key = ui.global::<HostKeyDialog>();
    {
        let weak = weak.clone();
        host_key.on_trust(move || {
            if let Some(c) = weak.upgrade() {
                c.ui().global::<HostKeyDialog>().set_visible(false);
                let pending = c.pending_retry.borrow_mut().take();
                if let Some(pending) = pending {
                    c.trusted(pending);
                }
            }
        });
    }
    {
        let weak = weak.clone();
        host_key.on_reject(move || {
            if let Some(c) = weak.upgrade() {
                c.ui().global::<HostKeyDialog>().set_visible(false);
                if let Some(pending) = c.pending_retry.borrow_mut().take() {
                    c.push_log(format!("{} not trusted", pending.endpoint), true);
                }
            }
        });
    }
}

/// Create the window and run the app, keeping state under `data_dir`.
pub fn run_with_data_dir(data_dir: PathBuf) -> Result<(), slint::PlatformError> {
    let (ui, controller, last) = start(data_dir)?;
    // Reopen the vpn-server used last.
    if let Some(remote) = last {
        controller.login(remote);
    }
    let result = ui.run();
    drop(controller);
    result
}

/// The window and its controller with the saved state loaded, plus the vpn-server login
/// that was open last.
fn start(
    data_dir: PathBuf,
) -> Result<(AppWindow, Rc<Controller>, Option<RemoteServer>), slint::PlatformError> {
    let ui = AppWindow::new()?;
    let store_path = data_dir.join("state.json");
    let (store, load_error) = match Store::load(&store_path) {
        Ok(store) => (store, None),
        Err(e) => {
            // Keep the unreadable file for the user instead of overwriting it on next save.
            let backup = store_path.with_extension("json.broken");
            let _ = std::fs::rename(&store_path, &backup);
            (
                Store::default(),
                Some(format!("{e}; moved it to {}", backup.display())),
            )
        }
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| slint::PlatformError::Other(format!("tokio runtime: {e}")))?;
    let controller = Rc::new(Controller {
        ui: ui.as_weak(),
        store: RefCell::new(store),
        store_path,
        known_hosts: RefCell::new(Default::default()),
        editing: RefCell::new(None),
        pending_retry: RefCell::new(None),
        remote: RefCell::new(None),
        account_editing: RefCell::new(None),
        pending_confirm: RefCell::new(None),
        runtime,
        log: Rc::new(VecModel::default()),
        toast_timer: slint::Timer::default(),
    });
    wire(&controller);
    controller.refresh();
    if let Some(e) = load_error {
        controller.error(format!("could not read saved state: {e}"));
    }
    let last = {
        let store = controller.store.borrow();
        store
            .workspace
            .as_ref()
            .and_then(|id| store.remote(id))
            .cloned()
    };
    // Nothing works without a vpn-server: start on the Workspace page, where one is opened.
    ui.global::<AppState>().set_page(7);
    Ok((ui, controller, last))
}

/// Entry point for desktop and iOS.
pub fn run() -> Result<(), slint::PlatformError> {
    run_with_data_dir(store::default_data_dir())
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
fn android_main(app: slint::android::AndroidApp) {
    let data_dir = app
        .internal_data_path()
        .unwrap_or_else(|| PathBuf::from("."));
    slint::android::init(app).expect("initializing the Slint Android backend");
    if let Err(e) = run_with_data_dir(data_dir) {
        eprintln!("matswuuu-vpn: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_user_form_maps_to_request() {
        let form = AddUserForm {
            protocol: 0,
            user: " alice ".into(),
            inbound: "main".into(),
            flow: 2,
            port: "8443".into(),
            level: "3".into(),
            ..Default::default()
        };
        let AddUserRequest::Xray { user, options } = Controller::add_user_request(&form).unwrap()
        else {
            panic!("expected xray")
        };
        assert_eq!(user, "alice");
        assert_eq!(options.inbound_tag.as_deref(), Some("main"));
        assert_eq!(options.flow, Some(Flow::Vision));
        assert_eq!(options.port, Some(8443));
        assert_eq!(options.level, 3);
        assert_eq!(options.address, None);

        let sb = AddUserForm {
            protocol: 1,
            user: "bob".into(),
            ..Default::default()
        };
        assert!(matches!(
            Controller::add_user_request(&sb).unwrap(),
            AddUserRequest::SingBox { .. }
        ));
        let bad = AddUserForm {
            port: "99999".into(),
            ..form
        };
        assert!(Controller::add_user_request(&bad).is_err());
    }

    #[test]
    fn connector_templates_by_type() {
        let socks = connector_templates(ConnectorType::Socks5);
        assert!(socks.iter().all(|(n, _)| n.starts_with("socks5-")));
        assert!(!socks.is_empty());
        let vless = connector_templates(ConnectorType::Vless);
        assert!(vless.iter().all(|(n, _)| !n.starts_with("vless-kcp-")));
    }
}
