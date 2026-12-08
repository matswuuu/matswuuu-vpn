//! The HTTP API (see [`crate::api`] for the endpoints) and the subscription endpoint.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::SystemTime;

use axum::extract::{FromRequestParts, Path, Query, State as AxState};
use axum::http::request::Parts;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::Deserialize;
use tokio::sync::{Mutex, OwnedMutexGuard};
use vpn_api::runner::ssh_client::ConnectError;
use vpn_api::{AddUserRequest, ConnectorSettings, ConnectorSide, InstallRequest, Link, Protocol};

use crate::api::{
    codes, valid_user_name, Account, AccountSpec, CheckResult, ConnectorResult, ConnectorSpec,
    ErrorBody, HostKey, InstallSpec, InstalledConnector, Me, NewAccount, NewKey, NewProtocolUser,
    Node, NodeKind, NodeProtocol, NodeSpec, ProtocolConfig, ProtocolInstalled, ProtocolUninstalled,
    ProtocolUser, RemoveByName, ServerInfo, API_PREFIX, SUBSCRIPTION_PREFIX,
};
use crate::cloud::{self, Providers, RealProviders, Timings};
use crate::nodes::{self, Connector, NodeConn, NodeError};
use crate::secrets;
use crate::state::{self, AccountRecord, NodeRecord, State};

/// An API error: a status and an [`ErrorBody`].
#[derive(Debug)]
pub struct ApiErr {
    pub status: StatusCode,
    pub body: Box<ErrorBody>,
}

impl ApiErr {
    pub(crate) fn new(status: StatusCode, code: &str, message: impl Into<String>) -> Self {
        Self {
            status,
            body: Box::new(ErrorBody {
                error: code.into(),
                message: message.into(),
                node: None,
                endpoint: None,
                fingerprint: None,
            }),
        }
    }

    fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, codes::UNAUTHORIZED, message)
    }

    fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, codes::FORBIDDEN, message)
    }

    pub(crate) fn not_found(what: &str) -> Self {
        // Kept in English for matching by older clients (vpn-app checks it on old servers).
        if what == "endpoint" {
            return Self::new(
                StatusCode::NOT_FOUND,
                codes::NOT_FOUND,
                "endpoint not found",
            );
        }
        let what = match what {
            "account" => vpn_i18n::tr!("account"),
            "connector" => vpn_i18n::tr!("connector"),
            "DNS provider" => vpn_i18n::tr!("DNS provider"),
            "DNS record" => vpn_i18n::tr!("DNS record"),
            "node" => vpn_i18n::tr!("node"),
            "protocol" => vpn_i18n::tr!("protocol"),
            "provider" => vpn_i18n::tr!("provider"),
            "routing" => vpn_i18n::tr!("routing"),
            "server" => vpn_i18n::tr!("server"),
            "subscription" => vpn_i18n::tr!("subscription"),
            "user" => vpn_i18n::tr!("user"),
            other => other.to_string(),
        };
        Self::new(
            StatusCode::NOT_FOUND,
            codes::NOT_FOUND,
            vpn_i18n::tr!("{what} not found"),
        )
    }

    pub(crate) fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, codes::BAD_REQUEST, message)
    }

    pub(crate) fn conflict(message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, codes::CONFLICT, message)
    }

    pub(crate) fn internal(message: impl Into<String>) -> Self {
        let message = message.into();
        eprintln!("vpn-server: internal error: {message}");
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, codes::INTERNAL, message)
    }

    pub(crate) fn node(node: &NodeRecord, e: NodeError) -> Self {
        let (status, code, endpoint, fingerprint) = match &e {
            NodeError::Connect(ConnectError::UnknownHostKey {
                endpoint,
                fingerprint,
            }) => (
                StatusCode::CONFLICT,
                codes::UNKNOWN_HOST_KEY,
                Some(endpoint.clone()),
                Some(fingerprint.clone()),
            ),
            NodeError::Connect(ConnectError::HostKeyChanged {
                endpoint, actual, ..
            }) => (
                StatusCode::CONFLICT,
                codes::HOST_KEY_CHANGED,
                Some(endpoint.clone()),
                Some(actual.clone()),
            ),
            _ => (StatusCode::BAD_GATEWAY, codes::NODE_FAILED, None, None),
        };
        let mut err = Self::new(
            status,
            code,
            vpn_i18n::tr!("node {:?}: {e}", node.name, e = e),
        );
        err.body.node = Some(node.id.clone());
        err.body.endpoint = endpoint;
        err.body.fingerprint = fingerprint;
        err
    }

    /// What a non-admin may see of a node error: not how the node is reached.
    fn for_caller(self, admin: bool) -> Self {
        let node_error = [
            codes::NODE_FAILED,
            codes::UNKNOWN_HOST_KEY,
            codes::HOST_KEY_CHANGED,
        ]
        .contains(&self.body.error.as_str());
        if admin || !node_error {
            return self;
        }
        eprintln!(
            "vpn-server: node error for a non-admin: {}",
            self.body.message
        );
        Self::new(
            StatusCode::BAD_GATEWAY,
            codes::NODE_FAILED,
            vpn_i18n::tr!(
                "the node could not be reached or refused the change; ask an admin of this server"
            ),
        )
    }
}

impl IntoResponse for ApiErr {
    fn into_response(self) -> Response {
        (self.status, Json(*self.body)).into_response()
    }
}

pub(crate) type ApiResult<T> = Result<T, ApiErr>;

pub(crate) trait OrNotFound<T> {
    /// The value, or a 404 saying `what` was not found.
    fn or_404(self, what: &str) -> ApiResult<T>;
}

impl<T> OrNotFound<T> for Option<T> {
    fn or_404(self, what: &str) -> ApiResult<T> {
        self.ok_or_else(|| ApiErr::not_found(what))
    }
}

pub(crate) fn protocol_of(node: &NodeRecord, id: &str) -> ApiResult<NodeProtocol> {
    node.protocol(id).cloned().or_404("protocol")
}

/// `s` trimmed, or `None` if nothing is left.
fn trimmed(s: Option<String>) -> Option<String> {
    state::trimmed(s.as_deref()).map(str::to_string)
}

/// Refuse a name [`valid_user_name`] rejects; `what` names it in the message.
fn check_name(what: &str, name: &str) -> ApiResult<()> {
    if valid_user_name(name) {
        Ok(())
    } else {
        let what = match what {
            "account" => vpn_i18n::tr!("account"),
            "user" => vpn_i18n::tr!("user"),
            other => other.to_string(),
        };
        Err(ApiErr::bad_request(vpn_i18n::tr!(
            "{what} names use {USER_NAME_CHARS}",
            USER_NAME_CHARS = vpn_i18n::tr!("letters, digits, '.', '_', '@' and '-'")
        )))
    }
}

struct Loaded {
    state: State,
    /// Modification time of the state file when it was last read or written, to pick up
    /// changes `vpn-server init` makes while the server runs.
    modified: Option<SystemTime>,
}

pub struct Server {
    state_path: PathBuf,
    public_url: Option<String>,
    loaded: Mutex<Loaded>,
    pub(crate) connector: Arc<dyn Connector>,
    /// Operations on one node run one at a time: each reads, changes and writes its config.
    node_locks: StdMutex<HashMap<String, Arc<Mutex<()>>>>,
    pub(crate) providers: Arc<dyn Providers>,
    pub(crate) cloud_timings: Timings,
    /// Removes the server from its machine once it moved away.
    pub(crate) self_removal: Arc<dyn crate::migration::SelfRemoval>,
    /// Installs new vpn-server releases and restarts into them.
    pub(crate) updater: Arc<dyn crate::update::Updater>,
    pub(crate) update: StdMutex<crate::update::Runtime>,
}

pub type Shared = Arc<Server>;

fn mtime(path: &std::path::Path) -> Option<SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

impl Server {
    pub fn new(
        state_path: PathBuf,
        public_url: Option<String>,
        connector: Arc<dyn Connector>,
    ) -> Result<Self, String> {
        let state = State::load(&state_path)?;
        Ok(Self {
            loaded: Mutex::new(Loaded {
                state,
                modified: mtime(&state_path),
            }),
            state_path,
            public_url,
            connector,
            node_locks: StdMutex::new(HashMap::new()),
            providers: Arc::new(RealProviders),
            cloud_timings: Timings::default(),
            self_removal: Arc::new(crate::migration::SystemdSelfRemoval),
            updater: crate::update::real(),
            update: StdMutex::default(),
        })
    }

    /// Install updates with `updater` (tests use a fake).
    pub fn with_updater(mut self, updater: Arc<dyn crate::update::Updater>) -> Self {
        self.updater = updater;
        self
    }

    /// Run `f` while nothing writes the state file.
    pub(crate) async fn with_state_at_rest<T>(&self, f: impl FnOnce() -> T) -> T {
        let _loaded = self.loaded.lock().await;
        f()
    }

    /// Remove the server from its machine with `removal` (tests use a fake).
    pub fn with_self_removal(mut self, removal: Arc<dyn crate::migration::SelfRemoval>) -> Self {
        self.self_removal = removal;
        self
    }

    /// The data directory: where the state file is.
    pub(crate) fn data_dir(&self) -> PathBuf {
        self.state_path
            .parent()
            .map_or_else(|| PathBuf::from("."), std::path::Path::to_path_buf)
    }

    /// Use `providers` for cloud providers (tests use fakes), waiting as `timings` say.
    pub fn with_providers(mut self, providers: Arc<dyn Providers>, timings: Timings) -> Self {
        self.providers = providers;
        self.cloud_timings = timings;
        self
    }

    fn reload_if_changed(&self, loaded: &mut Loaded) -> ApiResult<()> {
        let modified = mtime(&self.state_path);
        if modified != loaded.modified {
            loaded.state = State::load(&self.state_path).map_err(ApiErr::internal)?;
            loaded.modified = modified;
        }
        Ok(())
    }

    pub(crate) async fn read<T>(&self, f: impl FnOnce(&State) -> T) -> ApiResult<T> {
        let mut loaded = self.loaded.lock().await;
        self.reload_if_changed(&mut loaded)?;
        Ok(f(&loaded.state))
    }

    /// Change the state and save it; nothing changes if `f` fails or saving does.
    pub(crate) async fn mutate<T>(
        &self,
        f: impl FnOnce(&mut State) -> ApiResult<T>,
    ) -> ApiResult<T> {
        let mut loaded = self.loaded.lock().await;
        self.reload_if_changed(&mut loaded)?;
        let mut next = loaded.state.clone();
        let out = f(&mut next)?;
        next.save(&self.state_path).map_err(ApiErr::internal)?;
        loaded.modified = mtime(&self.state_path);
        loaded.state = next;
        Ok(out)
    }

    /// Everything [`lock_node`](Self::lock_node) has locked so far.
    pub(crate) fn lock_keys(&self) -> Vec<String> {
        self.node_locks.lock().unwrap().keys().cloned().collect()
    }

    pub(crate) async fn lock_node(&self, id: &str) -> OwnedMutexGuard<()> {
        let lock = self
            .node_locks
            .lock()
            .unwrap()
            .entry(id.to_string())
            .or_default()
            .clone();
        lock.lock_owned().await
    }

    async fn connect(&self, node: &NodeRecord) -> ApiResult<NodeConn> {
        self.connector
            .connect(node)
            .await
            .map_err(|e| ApiErr::node(node, e))
    }

    async fn info(&self) -> ApiResult<ServerInfo> {
        Ok(ServerInfo {
            version: env!("CARGO_PKG_VERSION").into(),
            public_url: self.public_url.clone(),
            migration: self.read(|st| st.migration.clone()).await?,
        })
    }

    fn account_view(&self, account: &AccountRecord) -> Account {
        account.view(self.public_url.as_deref())
    }

    pub(crate) async fn node_record(&self, id: &str) -> ApiResult<NodeRecord> {
        self.read(|s| s.node(id).cloned()).await?.or_404("node")
    }

    /// Lock node `id`, then read it: what operations on one node start with.
    pub(crate) async fn locked_node(
        &self,
        id: &str,
    ) -> ApiResult<(OwnedMutexGuard<()>, NodeRecord)> {
        let guard = self.lock_node(id).await;
        Ok((guard, self.node_record(id).await?))
    }

    /// Connect to `node`, run `op` and close the connection, whatever `op` returned.
    pub(crate) async fn with_conn<T>(
        &self,
        node: &NodeRecord,
        op: impl AsyncFnOnce(&NodeConn) -> ApiResult<T>,
    ) -> ApiResult<T> {
        let conn = self.connect(node).await?;
        let result = op(&conn).await;
        conn.close().await;
        result
    }

    /// [`with_conn`](Self::with_conn) for one operation on the node.
    pub(crate) async fn on_node<T>(
        &self,
        node: &NodeRecord,
        op: impl AsyncFnOnce(&NodeConn) -> Result<T, NodeError>,
    ) -> ApiResult<T> {
        self.with_conn(node, async |conn| {
            op(conn).await.map_err(|e| ApiErr::node(node, e))
        })
        .await
    }

    /// Remove `users` from their nodes, forgetting each one that is gone. Stops at the first
    /// failure.
    pub(crate) async fn revoke(&self, users: Vec<ProtocolUser>) -> ApiResult<()> {
        let mut by_node: Vec<(String, Vec<ProtocolUser>)> = Vec::new();
        for user in users {
            match by_node.iter_mut().find(|(n, _)| *n == user.node) {
                Some((_, list)) => list.push(user),
                None => by_node.push((user.node.clone(), vec![user])),
            }
        }
        for (node_id, users) in by_node {
            let Some(node) = self.read(|s| s.node(&node_id).cloned()).await? else {
                continue;
            };
            let _guard = self.lock_node(&node.id).await;
            self.with_conn(&node, async |conn| {
                for user in &users {
                    let Some(protocol) = node.protocol(&user.protocol) else {
                        continue;
                    };
                    nodes::remove_user(conn, &node, protocol, &user.name)
                        .await
                        .map_err(|e| ApiErr::node(&node, e))?;
                    self.mutate(|s| {
                        s.users.retain(|u| u.id != user.id);
                        Ok(())
                    })
                    .await?;
                }
                Ok(())
            })
            .await?;
        }
        Ok(())
    }

    /// Revoke `users`, then run `finish` on the state. It either completes the change, or
    /// returns the subscriptions added meanwhile: those are revoked in the next round.
    async fn revoke_then<T>(
        &self,
        mut users: Vec<ProtocolUser>,
        mut finish: impl FnMut(&mut State) -> ApiResult<Result<T, Vec<ProtocolUser>>>,
    ) -> ApiResult<T> {
        for _ in 0..REVOKE_ROUNDS {
            self.revoke(users).await?;
            match self.mutate(&mut finish).await? {
                Ok(done) => return Ok(done),
                Err(remaining) => users = remaining,
            }
        }
        Err(ApiErr::conflict(vpn_i18n::tr!(
            "the account keeps getting new subscriptions; try again",
        )))
    }
}

/// The account whose key the request carries.
pub struct Caller(AccountRecord);

impl Caller {
    pub(crate) fn admin(&self) -> ApiResult<()> {
        if self.0.admin {
            Ok(())
        } else {
            Err(ApiErr::forbidden(vpn_i18n::tr!(
                "this needs an admin account"
            )))
        }
    }

    /// Admins may act on any account, others only on their own.
    fn admin_or_self(&self, account: &str) -> ApiResult<()> {
        if self.0.admin || self.0.id == account {
            Ok(())
        } else {
            Err(ApiErr::forbidden(vpn_i18n::tr!(
                "admins only, or your own account"
            )))
        }
    }
}

impl FromRequestParts<Shared> for Caller {
    type Rejection = ApiErr;

    async fn from_request_parts(parts: &mut Parts, server: &Shared) -> ApiResult<Self> {
        let key = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(str::trim)
            .filter(|k| !k.is_empty())
            .ok_or_else(|| {
                ApiErr::unauthorized(vpn_i18n::tr!("missing API key (Authorization: Bearer ...)"))
            })?
            .to_string();
        server
            .read(|s| s.account_by_key(&key).cloned())
            .await?
            .map(Caller)
            .ok_or_else(|| ApiErr::unauthorized(vpn_i18n::tr!("unknown API key")))
    }
}

pub fn router(server: Shared) -> Router {
    let api = Router::new()
        .route("/me", get(me))
        .route("/nodes", get(list_nodes).post(create_node))
        .route("/nodes/{id}", put(update_node).delete(delete_node))
        .route("/nodes/{id}/check", post(check_node))
        .route("/nodes/{id}/host-key", put(set_host_key))
        .route("/nodes/{id}/protocols", post(install))
        .route("/nodes/{id}/protocols/{pid}", delete(delete_protocol))
        .route(
            "/nodes/{id}/protocols/{pid}/uninstall",
            post(uninstall_protocol),
        )
        .route("/nodes/{id}/protocols/{pid}/config", get(protocol_config))
        .route(
            "/nodes/{id}/protocols/{pid}/remove-user",
            post(remove_by_name),
        )
        .route("/users", get(list_users).post(add_user))
        .route("/users/{id}", delete(delete_user))
        .route("/accounts", get(list_accounts).post(create_account))
        .route("/accounts/{id}", put(update_account).delete(delete_account))
        .route("/accounts/{id}/key", post(new_key))
        .route(
            "/accounts/{id}/subscription-token",
            post(new_subscription_token),
        )
        .route("/connectors", get(list_connectors).post(install_connector))
        .route("/connectors/{id}", delete(forget_connector))
        .route("/map/positions", put(set_map_positions))
        .merge(crate::routing::routes())
        .merge(cloud::routes::routes())
        .merge(cloud::dns::routes::routes())
        // A server that moved away changes nothing: only reads and /migration get through.
        .route_layer(axum::middleware::from_fn_with_state(
            server.clone(),
            crate::migration::refuse_changes_once_moving,
        ))
        .merge(crate::migration::routes())
        // Nothing changes while the server restarts into a new version.
        .route_layer(axum::middleware::from_fn_with_state(
            server.clone(),
            crate::update::refuse_changes_while_restarting,
        ))
        .merge(crate::update::routes())
        .fallback(|| async { ApiErr::not_found("endpoint") });
    Router::new()
        .nest(API_PREFIX, api)
        .merge(subscription_routes())
        .layer(axum::middleware::from_fn(in_callers_language))
        .with_state(server)
}

/// Answers a request in the language its `Accept-Language` asks for (the app sends its own);
/// English without one.
async fn in_callers_language(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let locale = request
        .headers()
        .get(header::ACCEPT_LANGUAGE)
        .and_then(|v| v.to_str().ok())
        .map(vpn_i18n::Locale::from_accept_language)
        .unwrap_or_default();
    vpn_i18n::scope(locale, next.run(request)).await
}

/// Only the subscription endpoint, for the plain-HTTP listener.
pub fn subscription_router(server: Shared) -> Router {
    subscription_routes()
        .layer(axum::middleware::from_fn(in_callers_language))
        .with_state(server)
}

fn subscription_routes() -> Router<Shared> {
    Router::new().route(
        &format!("{SUBSCRIPTION_PREFIX}/{{token}}"),
        get(subscription),
    )
}

// ---- me, subscription -----------------------------------------------------------------------

async fn me(AxState(s): AxState<Shared>, Caller(c): Caller) -> ApiResult<Json<Me>> {
    Ok(Json(Me {
        account: s.account_view(&c),
        server: s.info().await?,
    }))
}

/// The account's links, base64-encoded one per line: the format v2rayNG, Hiddify, Nekobox,
/// Streisand and others import.
async fn subscription(
    AxState(s): AxState<Shared>,
    Path(token): Path<String>,
) -> ApiResult<Response> {
    let (name, links) = s
        .read(|st| {
            let account = st.account_by_token(&token)?;
            let links: Vec<String> = st
                .users_of(&account.id)
                .filter(|u| account.can_use(&u.node))
                .map(ProtocolUser::link)
                .collect();
            Some((account.name.clone(), links))
        })
        .await?
        .or_404("subscription")?;
    let title = format!("base64:{}", STANDARD.encode(format!("vpn-server: {name}")));
    let mut response = STANDARD.encode(links.join("\n")).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert("profile-update-interval", HeaderValue::from_static("12"));
    if let Ok(title) = HeaderValue::from_str(&title) {
        headers.insert("profile-title", title);
    }
    Ok(response)
}

// ---- nodes ----------------------------------------------------------------------------------

async fn list_nodes(AxState(s): AxState<Shared>, Caller(c): Caller) -> ApiResult<Json<Vec<Node>>> {
    let nodes = s
        .read(|st| {
            st.nodes
                .iter()
                .filter(|n| c.can_use(&n.id))
                .map(|n| n.view(c.admin))
                .collect()
        })
        .await?;
    Ok(Json(nodes))
}

/// Check `spec`; `stored` is the auth kept when the spec has none.
pub(crate) fn check_node_spec(spec: &NodeSpec, stored: Option<&vpn_api::SshAuth>) -> ApiResult<()> {
    if spec.name.trim().is_empty() {
        return Err(ApiErr::bad_request(vpn_i18n::tr!("node name is required")));
    }
    if let Some(Some(country)) = &spec.country {
        if !country.trim().is_empty() {
            vpn_api::routing::normalize_country(country)
                .map_err(|e| ApiErr::bad_request(e.to_string()))?;
        }
    }
    if spec.kind == NodeKind::Local {
        return Ok(());
    }
    let host = spec.host.trim();
    if host.is_empty() || host.chars().any(char::is_whitespace) || host.starts_with('-') {
        return Err(ApiErr::bad_request(vpn_i18n::tr!(
            "host must be an IP address or domain name",
        )));
    }
    let user = spec.user.trim();
    if user.is_empty() || user.chars().any(char::is_whitespace) || user.contains('@') {
        return Err(ApiErr::bad_request(vpn_i18n::tr!(
            "user must be a plain user name"
        )));
    }
    if spec.port == 0 {
        return Err(ApiErr::bad_request(vpn_i18n::tr!("port must be 1-65535")));
    }
    match spec.auth.as_ref().or(stored) {
        Some(auth) if !auth.is_empty() => Ok(()),
        _ => Err(ApiErr::bad_request(vpn_i18n::tr!(
            "SSH credentials are required: a private key or a password",
        ))),
    }
}

fn apply_node_spec(node: &mut NodeRecord, spec: NodeSpec) {
    let host = spec.host.trim().to_string();
    if node.kind != spec.kind || node.host != host || node.port != spec.port {
        // The trusted key was for the old endpoint.
        node.host_key = None;
    }
    node.name = spec.name.trim().to_string();
    node.kind = spec.kind;
    node.host = host;
    node.port = spec.port;
    node.user = spec.user.trim().to_string();
    node.sudo = spec.sudo;
    node.public_host = trimmed(spec.public_host);
    // Checked by `check_node_spec`; left out, the stored one stays.
    if let Some(country) = spec.country {
        node.country = trimmed(country).and_then(|c| vpn_api::routing::normalize_country(&c).ok());
    }
    match spec.kind {
        NodeKind::Local => node.auth = None,
        NodeKind::Ssh => {
            if let Some(auth) = spec.auth {
                node.auth = Some(auth);
            }
        }
    }
}

/// Add a node, and make the DNS record it asks for. The node is added even if the DNS
/// provider refuses the record: the record then keeps the error.
async fn create_node(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Json(mut spec): Json<NodeSpec>,
) -> ApiResult<(StatusCode, Json<Node>)> {
    caller.admin()?;
    check_node_spec(&spec, None)?;
    let dns = spec.dns.take();
    let mut node = NodeRecord {
        id: secrets::new_id(),
        name: String::new(),
        kind: spec.kind,
        host: String::new(),
        port: spec.port,
        user: String::new(),
        auth: None,
        sudo: false,
        public_host: None,
        host_key: None,
        protocols: Vec::new(),
        dns: None,
        dns_data: serde_json::Value::Null,
        country: None,
        detected_country: None,
        position: None,
    };
    apply_node_spec(&mut node, spec);
    let ip = match &dns {
        Some(spec) => {
            let (record, ip) = cloud::dns::routes::plan_node_record(&s, &node, spec).await?;
            node.dns = Some(record);
            Some(ip)
        }
        None => None,
    };
    let id = node.id.clone();
    s.mutate(|st| {
        st.nodes.push(node);
        Ok(())
    })
    .await?;
    if let Some(ip) = ip {
        cloud::dns::routes::make_node_record(&s, &id, ip).await;
    }
    let view = s
        .read(|st| st.node(&id).map(|n| n.view(true)))
        .await?
        .or_404("node")?;
    Ok((StatusCode::CREATED, Json(view)))
}

async fn update_node(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path(id): Path<String>,
    Json(spec): Json<NodeSpec>,
) -> ApiResult<Json<Node>> {
    caller.admin()?;
    if spec.dns.is_some() {
        return Err(ApiErr::bad_request(vpn_i18n::tr!(
            "a node's DNS record changes with PUT /nodes/{id}/dns"
        )));
    }
    let view = s
        .mutate(|st| {
            let node = st.node_mut(&id).or_404("node")?;
            check_node_spec(&spec, node.auth.as_ref())?;
            apply_node_spec(node, spec);
            Ok(node.view(true))
        })
        .await?;
    // A new country or name changes the split routings it is an exit of.
    crate::routing::reconcile_soon(&s, None);
    Ok(Json(view))
}

/// Forget the node, its protocols and protocol users. Nothing changes on the node; its DNS
/// record is deleted (in the background).
async fn delete_node(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    caller.admin()?;
    let cleanup = s
        .mutate(|st| {
            st.node(&id).or_404("node")?;
            Ok(st.remove_node(&id))
        })
        .await?;
    cloud::dns::routes::spawn_cleanup(&s, cleanup);
    crate::routing::reconcile_soon(&s, None);
    Ok(StatusCode::NO_CONTENT)
}

/// Report the node's OS and backends. The first successful check also asks the node which
/// country it is in (from the node itself), unless that is known; failing to tell is no error.
async fn check_node(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path(id): Path<String>,
) -> ApiResult<Json<CheckResult>> {
    caller.admin()?;
    let (guard, node) = s.locked_node(&id).await?;
    let detect = node.detected_country.is_none();
    let (info, country) = s
        .on_node(&node, async |conn| {
            let info = nodes::check(conn).await?;
            let country = if detect {
                nodes::detect_country(conn).await.ok()
            } else {
                None
            };
            Ok((info, country))
        })
        .await?;
    if let Some(code) = country {
        s.mutate(|st| {
            if let Some(n) = st.node_mut(&id) {
                n.detected_country = Some(code);
            }
            Ok(())
        })
        .await?;
        drop(guard);
        crate::routing::reconcile_soon(&s, None);
    }
    Ok(Json(CheckResult { info }))
}

async fn set_host_key(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path(id): Path<String>,
    Json(body): Json<HostKey>,
) -> ApiResult<Json<Node>> {
    caller.admin()?;
    let fingerprint = trimmed(body.fingerprint);
    if let Some(fp) = &fingerprint {
        if !fp.starts_with("SHA256:") || fp.chars().any(char::is_whitespace) {
            return Err(ApiErr::bad_request(vpn_i18n::tr!(
                "fingerprint must look like SHA256:..."
            )));
        }
    }
    let view = s
        .mutate(|st| {
            let node = st.node_mut(&id).or_404("node")?;
            node.host_key = fingerprint;
            Ok(node.view(true))
        })
        .await?;
    Ok(Json(view))
}

// ---- protocols ------------------------------------------------------------------------------

async fn install(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path(id): Path<String>,
    Json(spec): Json<InstallSpec>,
) -> ApiResult<Json<ProtocolInstalled>> {
    caller.admin()?;
    let protocol = spec.install.protocol();
    let instance = trimmed(spec.instance);
    let config_path = trimmed(spec.config_path);
    if let Some(instance) = &instance {
        if protocol != Protocol::Xray {
            return Err(ApiErr::bad_request(vpn_i18n::tr!(
                "instances only apply to xray"
            )));
        }
        vpn_api::validate_xray_instance(instance)
            .map_err(|e| ApiErr::bad_request(e.to_string()))?;
    }
    if config_path.as_deref().is_some_and(|p| !p.starts_with('/')) {
        return Err(ApiErr::bad_request(vpn_i18n::tr!(
            "config path must be absolute"
        )));
    }
    // awg-quick@<interface> only reads /etc/amnezia/amneziawg/<interface>.conf.
    if protocol == Protocol::AmneziaWg {
        if let Some(path) = &config_path {
            let interface = path
                .strip_prefix(vpn_api::amneziawg::CONFIG_DIR)
                .and_then(|p| p.strip_prefix('/'))
                .and_then(|p| p.strip_suffix(".conf"))
                .filter(|i| vpn_api::Bound::validate(&vpn_api::LinuxInterface::new(*i)).is_ok());
            if interface.is_none() {
                return Err(ApiErr::bad_request(vpn_i18n::tr!(
                    "amneziawg config path must be {}/<interface>.conf",
                    vpn_api::amneziawg::CONFIG_DIR,
                )));
            }
        }
    }
    let (guard, node) = s.locked_node(&id).await?;
    let new = NodeProtocol {
        id: secrets::new_id(),
        protocol,
        instance,
        config_path,
    };
    let entry = node
        .protocols
        .iter()
        .find(|p| p.same_install(&new))
        .cloned()
        .unwrap_or(new);
    // A split-routing entry is reinstalled with its routing merged in, so it never runs
    // without its exits; that needs every exit user on record, else it is applied afterwards.
    let routed = match &spec.install {
        InstallRequest::SingBox { config } => s
            .read(|st| crate::routing::plan_for_reinstall(st, &id, &entry.id))
            .await?
            .map(|(routing, plan)| (config, routing, plan)),
        _ => None,
    };
    let notes = s
        .on_node(&node, async |conn| match &routed {
            Some((settings, _, plan)) => {
                nodes::install_routed(conn, &node, &entry, settings, plan).await
            }
            None => nodes::install(conn, &node, &entry, &spec.install).await,
        })
        .await?;
    let saved = entry.clone();
    let routed_install = routed.is_some();
    let (is_entry, is_exit) = s
        .mutate(|st| {
            // First, so forgetting the connectors below prunes its connector exits.
            if let Some((_, routing, _)) = routed {
                crate::routing::save(st, routing);
            }
            let node = st.node_mut(&id).or_404("node")?;
            let same = |p: &NodeProtocol| p.id == saved.id || p.same_install(&saved);
            if !node.protocols.iter().any(same) {
                node.protocols.push(saved);
            } else {
                // The new config replaced the old one, with what connectors added to it.
                st.forget_connectors_on(&id, Some(&saved.id));
            }
            let is_entry = st.routing(&id, &entry.id).is_some();
            let is_exit = st
                .routings
                .iter()
                .any(|r| r.spec.exits.iter().any(|e| e.on(&id, Some(&entry.id))));
            Ok((is_entry, is_exit))
        })
        .await?;
    drop(guard);
    let this = Some((id.clone(), Some(entry.id.clone())));
    if is_exit || (is_entry && !routed_install) {
        // An exit's connectors are gone (its users stay, but apply again to be sure); an entry
        // installed without its routing needs it back even though its plan is unchanged.
        crate::routing::reconcile_soon(&s, this);
    } else if is_entry {
        // Its connector exits went with the old config.
        crate::routing::reconcile_soon(&s, None);
    }
    Ok(Json(ProtocolInstalled {
        protocol: entry,
        notes,
    }))
}

/// Forget a protocol and its users. Nothing changes on the node.
async fn delete_protocol(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path((id, pid)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    caller.admin()?;
    s.mutate(|st| {
        let node = st.node_mut(&id).or_404("node")?;
        let before = node.protocols.len();
        node.protocols.retain(|p| p.id != pid);
        if node.protocols.len() == before {
            return Err(ApiErr::not_found("protocol"));
        }
        st.users.retain(|u| !(u.node == id && u.protocol == pid));
        st.forget_connectors_on(&id, Some(&pid));
        Ok(())
    })
    .await?;
    crate::routing::reconcile_soon(&s, None);
    Ok(StatusCode::NO_CONTENT)
}

/// A protocol's config file as it is on its node, with its secrets hidden (see
/// [`vpn_api::VpnManager::server_config`]).
async fn protocol_config(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path((id, pid)): Path<(String, String)>,
) -> ApiResult<Json<ProtocolConfig>> {
    caller.admin()?;
    let node = s.node_record(&id).await?;
    let protocol = protocol_of(&node, &pid)?;
    let config = s
        .on_node(&node, async |conn| {
            nodes::server_config(conn, &node, &protocol).await
        })
        .await?;
    Ok(Json(config))
}

/// Uninstall a protocol from its node (see [`vpn_api::VpnManager::uninstall`]), then forget it
/// with its users and connectors. Nothing is forgotten if the node fails.
async fn uninstall_protocol(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path((id, pid)): Path<(String, String)>,
) -> ApiResult<Json<ProtocolUninstalled>> {
    caller.admin()?;
    let (guard, node) = s.locked_node(&id).await?;
    let protocol = protocol_of(&node, &pid)?;
    let report = s
        .on_node(&node, async |conn| {
            nodes::uninstall(conn, &node, &protocol).await
        })
        .await?;
    let leftovers = s
        .mutate(|st| {
            let leftovers = st.connector_leftovers(&id, &pid);
            if let Some(node) = st.node_mut(&id) {
                node.protocols.retain(|p| p.id != pid);
            }
            st.users.retain(|u| !(u.node == id && u.protocol == pid));
            st.forget_connectors_on(&id, Some(&pid));
            Ok(leftovers)
        })
        .await?;
    drop(guard);
    crate::routing::reconcile_soon(&s, None);
    Ok(Json(ProtocolUninstalled { report, leftovers }))
}

/// Remove a user by name, also one this server didn't add.
async fn remove_by_name(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path((id, pid)): Path<(String, String)>,
    Json(body): Json<RemoveByName>,
) -> ApiResult<StatusCode> {
    caller.admin()?;
    let name = body.name.trim().to_string();
    check_name("user", &name)?;
    let (_guard, node) = s.locked_node(&id).await?;
    let protocol = protocol_of(&node, &pid)?;
    s.on_node(&node, async |conn| {
        nodes::remove_user(conn, &node, &protocol, &name).await
    })
    .await?;
    s.mutate(|st| {
        st.forget_user_named(&id, &pid, &name);
        Ok(())
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---- connectors -----------------------------------------------------------------------------

/// The connectors installed through this server, oldest first.
async fn list_connectors(
    AxState(s): AxState<Shared>,
    caller: Caller,
) -> ApiResult<Json<Vec<InstalledConnector>>> {
    caller.admin()?;
    Ok(Json(s.read(|st| st.connectors.clone()).await?))
}

/// Forget a connector. Nothing changes on the nodes.
async fn forget_connector(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    caller.admin()?;
    s.mutate(|st| {
        let before = st.connectors.len();
        st.connectors.retain(|c| c.id != id);
        if st.connectors.len() == before {
            return Err(ApiErr::not_found("connector"));
        }
        st.prune_routings();
        Ok(())
    })
    .await?;
    crate::routing::reconcile_soon(&s, None);
    Ok(StatusCode::NO_CONTENT)
}

/// Put the nodes on the network map where `positions` says, the others back to automatic.
async fn set_map_positions(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Json(positions): Json<crate::api::MapPositions>,
) -> ApiResult<StatusCode> {
    caller.admin()?;
    s.mutate(|st| {
        for node in &mut st.nodes {
            node.position = positions.get(&node.id).copied();
        }
        Ok(())
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Chain two protocols: B gets the inbound, then A the outbound (or one protocol gets both).
/// Every node is connected before anything changes.
async fn install_connector(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Json(spec): Json<ConnectorSpec>,
) -> ApiResult<Json<ConnectorResult>> {
    caller.admin()?;
    let bytes = serde_json::to_vec(&spec.settings).map_err(|e| ApiErr::internal(e.to_string()))?;
    let settings = ConnectorSettings::from_json(spec.kind, &bytes)
        .map_err(|e| ApiErr::bad_request(e.to_string()))?;
    // Lock in a fixed order, so two connectors between the same nodes can't deadlock.
    let mut guards = Vec::new();
    for id in &sorted_unique(vec![spec.a.node.clone(), spec.b.node.clone()]) {
        guards.push(s.lock_node(id).await);
    }
    let a_node = s.node_record(&spec.a.node).await?;
    let a_protocol = protocol_of(&a_node, &spec.a.protocol)?;
    let b_node = s.node_record(&spec.b.node).await?;
    let b_protocol = protocol_of(&b_node, &spec.b.protocol)?;
    let same_node = a_node.id == b_node.id;
    spec.kind
        .check_ends(a_protocol.protocol, b_protocol.protocol, same_node)
        .map_err(|e| ApiErr::bad_request(e.to_string()))?;
    let connector = settings
        .build(&Link::new(same_node, || b_node.link_host()))
        .map_err(|e| ApiErr::bad_request(e.to_string()))?;
    let same_instance = same_node && a_protocol.id == b_protocol.id;
    let steps = vpn_api::connector_steps_for(
        spec.kind,
        (a_node, a_protocol),
        (b_node, b_protocol),
        same_instance,
    );

    let mut conns: Vec<(String, NodeConn)> = Vec::new();
    let mut result = Ok(Vec::new());
    for ((node, _), _) in &steps {
        if conns.iter().any(|(id, _)| *id == node.id) {
            continue;
        }
        match s.connect(node).await {
            Ok(conn) => conns.push((node.id.clone(), conn)),
            Err(e) => {
                result = Err(e);
                break;
            }
        }
    }
    if let Ok(done) = &mut result {
        for ((node, protocol), side) in &steps {
            let conn = &conns
                .iter()
                .find(|(id, _)| *id == node.id)
                .expect("connected")
                .1;
            let notes = match nodes::apply_connector(conn, node, protocol, &connector, *side).await
            {
                Ok(notes) => notes,
                Err(e) => {
                    result = Err(ApiErr::node(node, e));
                    break;
                }
            };
            let step = vpn_i18n::tr!(
                "{} on {} ({})",
                side_text(*side),
                node.name,
                protocol.label()
            );
            let step = if notes.is_empty() {
                step
            } else {
                vpn_i18n::tr!("{step}: {}", notes.join("; "))
            };
            done.push(step);
        }
    }
    for (_, conn) in conns {
        conn.close().await;
    }
    let steps = result?;
    s.mutate(|st| {
        st.record_connector(InstalledConnector {
            id: secrets::new_id(),
            name: connector.id.clone(),
            kind: spec.kind,
            a: spec.a.clone(),
            b: spec.b.clone(),
            port: settings.port(),
        });
        Ok(())
    })
    .await?;
    drop(guards);
    // It may have replaced a connector a split routing goes through.
    crate::routing::reconcile_soon(&s, None);
    Ok(Json(ConnectorResult {
        id: connector.id.clone(),
        steps,
    }))
}

/// How a connector step reports `side`.
fn side_text(side: ConnectorSide) -> String {
    match side {
        ConnectorSide::Inbound => vpn_i18n::tr!("inbound"),
        ConnectorSide::Outbound => vpn_i18n::tr!("outbound"),
        ConnectorSide::Both => vpn_i18n::tr!("both sides"),
    }
}

// ---- protocol users -------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct UsersQuery {
    node: Option<String>,
    account: Option<String>,
}

async fn list_users(
    AxState(s): AxState<Shared>,
    Caller(c): Caller,
    Query(q): Query<UsersQuery>,
) -> ApiResult<Json<Vec<ProtocolUser>>> {
    let users = s
        .read(|st| {
            st.users
                .iter()
                .filter(|u| c.admin || u.owned_by(&c.id))
                .filter(|u| q.node.as_ref().is_none_or(|n| *n == u.node))
                .filter(|u| q.account.as_ref().is_none_or(|a| u.owned_by(a)))
                .cloned()
                .collect()
        })
        .await?;
    Ok(Json(users))
}

async fn add_user(
    AxState(s): AxState<Shared>,
    Caller(c): Caller,
    Json(body): Json<NewProtocolUser>,
) -> ApiResult<Json<ProtocolUser>> {
    let NewProtocolUser {
        node,
        protocol,
        account,
        mut request,
    } = body;
    // Everything below runs under the node lock, so it sees what other operations on the
    // node did.
    let _guard = s.lock_node(&node).await;
    let (node, owner) = s
        .read(|st| {
            let node = st.node(&node).cloned().or_404("node")?;
            let owner = match account {
                Some(id) if c.admin => Some(st.account(&id).cloned().or_404("account")?),
                Some(id) if id != c.id => {
                    return Err(ApiErr::forbidden(vpn_i18n::tr!(
                        "you can only add your own subscriptions"
                    )))
                }
                _ if c.admin => None,
                _ => Some(c.clone()),
            };
            Ok((node, owner))
        })
        .await??;
    if let Some(owner) = &owner {
        if !owner.can_use(&node.id) {
            return Err(if c.admin {
                ApiErr::bad_request(vpn_i18n::tr!(
                    "account {:?} has no access to node {:?}",
                    owner.name,
                    node.name,
                ))
            } else {
                ApiErr::forbidden(vpn_i18n::tr!("you have no access to this node"))
            });
        }
    }
    let protocol = protocol_of(&node, &protocol)?;
    if !c.admin {
        reset_options(&mut request);
    }
    if request.protocol() != protocol.protocol {
        return Err(ApiErr::bad_request(vpn_i18n::tr!(
            "the request is for {} but the protocol is {}",
            request.protocol(),
            protocol.label(),
        )));
    }
    let name = request.user_mut();
    *name = name.trim().to_string();
    if let Some(owner) = owner.as_ref().filter(|_| !c.admin || name.is_empty()) {
        *name = owner.name.clone();
    }
    check_name("user", name)?;
    let name = name.clone();
    let owner_id = owner.map(|o| o.id);
    let taken_by = s
        .read(|st| {
            st.user_named(&node.id, &protocol.id, &name)
                .map(|u| u.account.clone())
        })
        .await?;
    if let Some(existing_owner) = taken_by {
        if !c.admin && existing_owner != owner_id {
            return Err(ApiErr::conflict(vpn_i18n::tr!(
                "{name:?} on {} is someone else's user",
                protocol.label(),
            )));
        }
    }

    let user = s
        .with_conn(&node, async |conn| {
            let config = nodes::add_user(conn, &node, &protocol, &request)
                .await
                .map_err(|e| ApiErr::node(&node, e))?;
            let user = ProtocolUser {
                id: secrets::new_id(),
                node: node.id.clone(),
                protocol: protocol.id.clone(),
                name,
                account: owner_id,
                config,
            };
            let recorded = s.mutate(|st| record_new_user(st, user.clone())).await;
            if recorded.is_err() {
                // Take the credential back off the node: nobody may hold it.
                if let Err(e) = nodes::remove_user(conn, &node, &protocol, &user.name).await {
                    eprintln!(
                        "vpn-server: could not remove {:?} from node {:?} again: {e}",
                        user.name, node.name
                    );
                }
            }
            recorded.map(|()| user)
        })
        .await
        .map_err(|e| e.for_caller(c.admin))?;
    Ok(Json(user))
}

/// Non-admins get the defaults (first user inbound, no level, ...); only the remark is theirs
/// to choose.
fn reset_options(request: &mut AddUserRequest) {
    match request {
        AddUserRequest::Xray { options, .. } => {
            *options = vpn_api::XrayClientOptions {
                remark: options.remark.take(),
                ..Default::default()
            };
        }
        AddUserRequest::SingBox { options, .. } => {
            *options = vpn_api::singbox::SingBoxClientOptions {
                remark: options.remark.take(),
                ..Default::default()
            };
        }
        AddUserRequest::AmneziaWg { options, .. } => *options = Default::default(),
        AddUserRequest::NaiveProxy { options, .. } => {
            *options = vpn_api::naiveproxy::NaiveProxyClientOptions {
                remark: options.remark.take(),
                ..Default::default()
            }
        }
    }
}

/// Record `user`, just added to its node, unless its node or protocol is gone by now.
fn record_new_user(st: &mut State, user: ProtocolUser) -> ApiResult<()> {
    if st
        .node(&user.node)
        .and_then(|n| n.protocol(&user.protocol))
        .is_none()
    {
        return Err(ApiErr::conflict(vpn_i18n::tr!(
            "the node or protocol was removed meanwhile",
        )));
    }
    // The owner may have been deleted or lost access while the node was busy.
    if let Some(owner) = &user.account {
        if !st.account(owner).is_some_and(|a| a.can_use(&user.node)) {
            return Err(ApiErr::conflict(vpn_i18n::tr!(
                "the account was deleted or lost access to the node meanwhile",
            )));
        }
    }
    st.record_user(user);
    Ok(())
}

async fn delete_user(
    AxState(s): AxState<Shared>,
    Caller(c): Caller,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    let user = s
        .read(|st| st.user(&id).cloned())
        .await?
        .filter(|u| c.admin || u.owned_by(&c.id))
        .or_404("user")?;
    // Users of no account may be split-routing exits: those get a new user.
    let unowned = user.account.is_none();
    s.revoke(vec![user])
        .await
        .map_err(|e| e.for_caller(c.admin))?;
    if unowned {
        crate::routing::reconcile_soon(&s, None);
    }
    Ok(StatusCode::NO_CONTENT)
}

// ---- accounts -------------------------------------------------------------------------------

async fn list_accounts(
    AxState(s): AxState<Shared>,
    caller: Caller,
) -> ApiResult<Json<Vec<Account>>> {
    caller.admin()?;
    let accounts = s
        .read(|st| st.accounts.iter().map(|a| s.account_view(a)).collect())
        .await?;
    Ok(Json(accounts))
}

/// Check `spec` for account `id` (`None` for a new one) against `st`.
fn check_account_spec(st: &State, id: Option<&str>, spec: &AccountSpec) -> ApiResult<()> {
    check_name("account", spec.name.trim())?;
    if st
        .account_by_name(spec.name.trim())
        .is_some_and(|a| Some(a.id.as_str()) != id)
    {
        return Err(ApiErr::conflict(vpn_i18n::tr!(
            "an account called {:?} exists",
            spec.name.trim(),
        )));
    }
    if let Some(missing) = spec.nodes.iter().find(|n| st.node(n).is_none()) {
        return Err(ApiErr::bad_request(vpn_i18n::tr!(
            "no node with id {missing:?}"
        )));
    }
    Ok(())
}

/// Refuse to leave the server without an admin. `spec` is what `account` changes to, `None`
/// when it is deleted.
fn keep_an_admin(st: &State, account: &AccountRecord, spec: Option<&AccountSpec>) -> ApiResult<()> {
    if !account.admin || spec.is_some_and(|s| s.admin) || st.admins() != 1 {
        return Ok(());
    }
    Err(ApiErr::conflict(match spec {
        Some(_) => vpn_i18n::tr!("the last admin must stay an admin"),
        None => vpn_i18n::tr!("the last admin can't be deleted"),
    }))
}

pub(crate) fn sorted_unique(mut ids: Vec<String>) -> Vec<String> {
    ids.sort();
    ids.dedup();
    ids
}

async fn create_account(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Json(spec): Json<AccountSpec>,
) -> ApiResult<(StatusCode, Json<NewAccount>)> {
    caller.admin()?;
    let nodes = sorted_unique(spec.nodes.clone());
    let (record, key) = AccountRecord::new(spec.name.trim(), spec.admin, nodes);
    let account = s.account_view(&record);
    s.mutate(|st| {
        check_account_spec(st, None, &spec)?;
        st.accounts.push(record);
        Ok(())
    })
    .await?;
    Ok((StatusCode::CREATED, Json(NewAccount { account, key })))
}

/// Change an account. Subscriptions on nodes it loses access to are removed from them first.
async fn update_account(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path(id): Path<String>,
    Json(spec): Json<AccountSpec>,
) -> ApiResult<Json<Account>> {
    caller.admin()?;
    let nodes = sorted_unique(spec.nodes.clone());
    let lost = s
        .read(|st| {
            let account = st.account(&id).or_404("account")?;
            check_account_spec(st, Some(&id), &spec)?;
            keep_an_admin(st, account, Some(&spec))?;
            Ok(owned_outside(st, &id, &spec, &nodes))
        })
        .await??;
    let account = s
        .revoke_then(lost, |st| {
            check_account_spec(st, Some(&id), &spec)?;
            let remaining = owned_outside(st, &id, &spec, &nodes);
            if !remaining.is_empty() {
                return Ok(Err(remaining));
            }
            keep_an_admin(st, st.account(&id).or_404("account")?, Some(&spec))?;
            let account = st.account_mut(&id).or_404("account")?;
            account.name = spec.name.trim().to_string();
            account.admin = spec.admin;
            account.nodes = nodes.clone();
            Ok(Ok(account.clone()))
        })
        .await?;
    Ok(Json(s.account_view(&account)))
}

/// How often account changes revoke subscriptions added meanwhile before giving up.
const REVOKE_ROUNDS: usize = 5;

/// Subscriptions of account `id` on nodes outside `nodes` (none if `spec` makes the account
/// an admin).
fn owned_outside(st: &State, id: &str, spec: &AccountSpec, nodes: &[String]) -> Vec<ProtocolUser> {
    st.users_of(id)
        .filter(|_| !spec.admin)
        .filter(|u| !nodes.contains(&u.node))
        .cloned()
        .collect()
}

/// Delete an account after removing its subscriptions from the nodes.
async fn delete_account(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    caller.admin()?;
    let subscriptions = |st: &State| {
        keep_an_admin(st, st.account(&id).or_404("account")?, None)?;
        Ok(st.users_of(&id).cloned().collect::<Vec<_>>())
    };
    let first = s.read(subscriptions).await??;
    s.revoke_then(first, |st| {
        let remaining = subscriptions(st)?;
        if !remaining.is_empty() {
            return Ok(Err(remaining));
        }
        st.accounts.retain(|a| a.id != id);
        Ok(Ok(()))
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Issue a new API key; the old one stops working.
async fn new_key(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path(id): Path<String>,
) -> ApiResult<Json<NewKey>> {
    caller.admin_or_self(&id)?;
    let key = secrets::new_key();
    let hash = secrets::hash_key(&key);
    s.mutate(|st| {
        st.account_mut(&id).or_404("account")?.key_hash = hash;
        Ok(())
    })
    .await?;
    Ok(Json(NewKey { key }))
}

/// Issue a new subscription URL; the old one stops working.
async fn new_subscription_token(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path(id): Path<String>,
) -> ApiResult<Json<Account>> {
    caller.admin_or_self(&id)?;
    let account = s
        .mutate(|st| {
            let account = st.account_mut(&id).or_404("account")?;
            account.subscription_token = secrets::new_token();
            Ok(account.clone())
        })
        .await?;
    Ok(Json(s.account_view(&account)))
}
