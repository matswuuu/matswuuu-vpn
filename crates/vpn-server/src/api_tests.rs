//! The HTTP API end to end, with nodes whose commands are faked (files are real, in a
//! temporary directory).

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::api::{MachineType, Price, API_PREFIX};
use crate::cloud::dns::DnsProvider;
use crate::cloud::{CloudProvider, CreateRequest, InstanceState, Phase, Providers, Timings};
use crate::config::DataDir;
use crate::daemon::{self, InitOptions};
use crate::http::{router, Server, Shared};
use crate::migration::SelfRemoval;
use crate::nodes::{Connector, NodeConn, NodeError};
use crate::state::NodeRecord;
use crate::traffic::{Counter, TrafficMeter};
use crate::update::Updater;
use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use base64::Engine;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;
use vpn_api::runner::ssh_client::ConnectError;
use vpn_core::test_support::{example_config, FakeRunner};

/// A cloud provider that creates servers instantly, records what it is asked, and whose
/// servers report a finished first boot on their console.
#[derive(Clone, Default)]
struct FakeProviders {
    log: Arc<Mutex<Vec<String>>>,
    /// The last first-boot script it got.
    user_data: Arc<Mutex<String>>,
    /// Addresses for the next servers it creates, in turn; then [`FAKE_IP`].
    ips: Arc<Mutex<Vec<String>>>,
    /// The address of each server it created with one of `ips`, by instance.
    given: Arc<Mutex<HashMap<String, String>>>,
}

const FAKE_IP: &str = "203.0.113.50";
const FAKE_HOST_KEY: &str = "SHA256:fakehostkey";

impl FakeProviders {
    fn log(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }

    /// The next servers get `ips`, in turn.
    fn give_ips(&self, ips: &[&str]) {
        self.ips
            .lock()
            .unwrap()
            .extend(ips.iter().map(ToString::to_string));
    }
}

impl Providers for FakeProviders {
    fn provider(
        &self,
        _config: &crate::api::ProviderConfig,
    ) -> Result<Box<dyn CloudProvider>, String> {
        Ok(Box::new(self.clone()))
    }

    fn dns(&self, _config: &crate::api::DnsConfig) -> Result<Box<dyn DnsProvider>, String> {
        Ok(Box::new(self.clone()))
    }
}

/// DNS records: logged, and refused for names under `refused.example`.
#[async_trait]
impl DnsProvider for FakeProviders {
    async fn set_a(&self, name: &str, ip: &str, ttl: u32) -> Result<Value, String> {
        if name.ends_with(".refused.example") {
            return Err("no such zone".into());
        }
        self.log
            .lock()
            .unwrap()
            .push(format!("dns set {name} {ip} {ttl}"));
        Ok(json!({ "record": name }))
    }

    async fn delete_a(&self, name: &str, ip: &str, data: &Value) -> Result<(), String> {
        assert_eq!(data["record"], name);
        self.log
            .lock()
            .unwrap()
            .push(format!("dns delete {name} {ip}"));
        Ok(())
    }
}

#[async_trait]
impl CloudProvider for FakeProviders {
    async fn machine_types(&self) -> Result<Vec<MachineType>, String> {
        Ok(vec![MachineType {
            name: "VM.Standard.E2.1.Micro".into(),
            cpus: 1.0,
            memory_gb: 1.0,
            arch: None,
            processor: None,
            network: None,
            free: true,
            flex: None,
            price: Some(Price {
                currency: "USD".into(),
                hour: 0.0,
                ocpu_hour: 0.0,
                gb_hour: 0.0,
            }),
        }])
    }

    async fn create(&self, request: &CreateRequest<'_>) -> Result<Value, String> {
        if request.name.starts_with("no-capacity") {
            return Err("Out of host capacity.".into());
        }
        *self.user_data.lock().unwrap() = request.user_data.to_string();
        self.log.lock().unwrap().push(format!(
            "create {} {} rules={}",
            request.name,
            request.machine.describe(),
            request.rules.len()
        ));
        let instance = format!("i-{}", request.name);
        let mut ips = self.ips.lock().unwrap();
        if !ips.is_empty() {
            let ip = ips.remove(0);
            self.given.lock().unwrap().insert(instance.clone(), ip);
        }
        Ok(json!({ "instance": instance }))
    }

    async fn state(&self, data: &Value) -> Result<InstanceState, String> {
        let given = self.given.lock().unwrap();
        let ip = data["instance"]
            .as_str()
            .and_then(|i| given.get(i))
            .map_or(FAKE_IP, String::as_str);
        Ok(InstanceState {
            phase: Phase::Running,
            public_ip: Some(ip.into()),
        })
    }

    async fn console(&self, _data: &Value) -> Result<Option<String>, String> {
        Ok(Some(format!(
            "boot noise\r\nvpn-server-bootstrap: host-key {FAKE_HOST_KEY}\r\nvpn-server-bootstrap: done\r\n"
        )))
    }

    async fn set_rules(
        &self,
        data: &Value,
        rules: &[crate::api::FirewallRule],
    ) -> Result<(), String> {
        let ports: Vec<String> = rules.iter().map(|r| r.port.to_string()).collect();
        self.log.lock().unwrap().push(format!(
            "rules {} {}",
            data["instance"].as_str().unwrap(),
            ports.join(",")
        ));
        Ok(())
    }

    async fn delete(&self, data: &Value) -> Result<bool, String> {
        let mut log = self.log.lock().unwrap();
        let entry = format!("delete {}", data["instance"].as_str().unwrap());
        // Takes two rounds, like a real termination.
        let done = log.contains(&entry);
        log.push(entry);
        Ok(done)
    }
}

/// Host whose SSH key has to be trusted before it connects.
const PICKY_HOST: &str = "203.0.113.99";
const PICKY_KEY: &str = "SHA256:picky";
/// Host whose first command answers the country probe: it is in Finland.
const FINNISH_HOST: &str = "203.0.113.77";

/// Connects to every node, but those on hosts the test blocked (see [`FakeConnector::block`]).
#[derive(Clone, Default)]
struct FakeConnector {
    blocked: Arc<Mutex<Vec<String>>>,
}

impl FakeConnector {
    /// SSH to `host` times out from now on, as if it was blocked.
    fn block(&self, host: &str) {
        self.blocked.lock().unwrap().push(host.to_string());
    }
}

#[async_trait]
impl Connector for FakeConnector {
    async fn connect(&self, node: &NodeRecord) -> Result<NodeConn, NodeError> {
        if self.blocked.lock().unwrap().contains(&node.host) {
            return Err(NodeError::Connect(ConnectError::Other(format!(
                "{}:{}: connection timed out",
                node.host, node.port
            ))));
        }
        if node.host == PICKY_HOST && node.host_key.as_deref() != Some(PICKY_KEY) {
            return Err(NodeError::Connect(ConnectError::UnknownHostKey {
                endpoint: format!("{PICKY_HOST}:22"),
                fingerprint: PICKY_KEY.into(),
            }));
        }
        let responses = if node.host == FINNISH_HOST {
            vec![vpn_api::runner::CommandOutput::ok(
                "cloudflare FI\nipinfo FI\nifconfig FI\n",
            )]
        } else {
            vec![]
        };
        Ok(NodeConn::new(Arc::new(FakeRunner::new(responses))))
    }
}

/// Reports the counters the test sets, as if read from the nodes.
#[derive(Clone, Default)]
struct FakeMeter {
    counters: Arc<Mutex<Vec<Counter>>>,
}

#[async_trait]
impl TrafficMeter for FakeMeter {
    async fn read(&self, _conn: &NodeConn, _node: &NodeRecord) -> Result<Vec<Counter>, NodeError> {
        Ok(self.counters.lock().unwrap().clone())
    }
}

/// Records which data directories it was asked to remove; refuses once `refuse` is set.
#[derive(Clone, Default)]
struct FakeSelfRemoval {
    removed: Arc<Mutex<Vec<std::path::PathBuf>>>,
    refuse: Arc<Mutex<bool>>,
}

impl SelfRemoval for FakeSelfRemoval {
    fn schedule(&self, data_dir: &Path) -> Result<Vec<String>, String> {
        if *self.refuse.lock().unwrap() {
            return Err("not a systemd service".into());
        }
        self.removed.lock().unwrap().push(data_dir.to_path_buf());
        Ok(vec![data_dir.display().to_string()])
    }
}

/// Releases that are whatever the test says; records what it installs and restarts into.
#[derive(Clone)]
struct FakeUpdater {
    latest: Arc<Mutex<String>>,
    fail_install: Arc<Mutex<bool>>,
    installed: Arc<Mutex<Vec<String>>>,
    restarts: Arc<Mutex<usize>>,
}

impl Default for FakeUpdater {
    fn default() -> Self {
        Self {
            latest: Arc::new(Mutex::new(format!("v{}", env!("CARGO_PKG_VERSION")))),
            fail_install: Arc::default(),
            installed: Arc::default(),
            restarts: Arc::default(),
        }
    }
}

#[async_trait]
impl Updater for FakeUpdater {
    fn unsupported(&self) -> Option<String> {
        None
    }

    async fn latest(&self) -> Result<String, String> {
        Ok(self.latest.lock().unwrap().clone())
    }

    /// A newer Xray; every other core is up to date, but NaiveProxy can't be looked up.
    async fn latest_core(&self, core: &crate::cores::Core) -> Result<String, String> {
        match core.name {
            "Xray" => Ok("v99.1.0".into()),
            "NaiveProxy" => Err("HTTP 403 rate limit exceeded".into()),
            _ => Ok(core.version.into()),
        }
    }

    async fn install(&self, tag: &str) -> Result<(), String> {
        if *self.fail_install.lock().unwrap() {
            return Err("SHA-256 mismatch".into());
        }
        self.installed.lock().unwrap().push(tag.to_string());
        Ok(())
    }

    fn restart(&self) -> Result<(), String> {
        *self.restarts.lock().unwrap() += 1;
        Ok(())
    }
}

struct Api {
    app: Router,
    /// The server behind `app`, for what runs beside the API (e.g. [`crate::pool::spawn`]).
    server: Shared,
    admin_key: String,
    removal: FakeSelfRemoval,
    updater: FakeUpdater,
    meter: FakeMeter,
    connector: FakeConnector,
}

impl Api {
    /// `path` is the whole path, not one under the API prefix.
    async fn raw(
        &self,
        method: &str,
        path: &str,
        key: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder().method(method).uri(path);
        if let Some(key) = key {
            request = request.header("authorization", format!("Bearer {key}"));
        }
        let request = match body {
            Some(body) => request
                .header("content-type", "application/json")
                .body(Body::from(body.to_string())),
            None => request.body(Body::empty()),
        }
        .unwrap();
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let value = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
        (status, value)
    }

    /// An API call; `path` is under the API prefix.
    async fn call(
        &self,
        method: &str,
        path: &str,
        key: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        self.raw(method, &format!("{API_PREFIX}{path}"), key, body)
            .await
    }

    async fn admin(&self, method: &str, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        self.call(method, path, Some(&self.admin_key), body).await
    }

    async fn create_node(&self, spec: Value) -> (StatusCode, Value) {
        self.admin("POST", "/nodes", Some(spec)).await
    }

    async fn create_account(&self, spec: Value) -> (StatusCode, Value) {
        self.admin("POST", "/accounts", Some(spec)).await
    }

    async fn install(&self, node: &str, spec: Value) -> (StatusCode, Value) {
        self.admin("POST", &format!("/nodes/{node}/protocols"), Some(spec))
            .await
    }

    async fn set_host_key(&self, node: &str, fingerprint: Option<&str>) -> (StatusCode, Value) {
        self.admin(
            "PUT",
            &format!("/nodes/{node}/host-key"),
            Some(json!({ "fingerprint": fingerprint })),
        )
        .await
    }

    /// `POST /users` with `key` for `request` on `protocol` of `node`, for `account`.
    async fn add_user(
        &self,
        key: &str,
        account: &str,
        node: &str,
        protocol: &str,
        request: Value,
    ) -> (StatusCode, Value) {
        let body = json!({
            "node": node, "protocol": protocol, "account": account, "request": request
        });
        self.call("POST", "/users", Some(key), Some(body)).await
    }

    /// The admin account's id.
    async fn admin_id(&self) -> String {
        let (_, me) = self.admin("GET", "/me", None).await;
        me["account"]["id"].as_str().unwrap().to_string()
    }
}

fn api(dir: &Path) -> Api {
    api_with(dir, FakeProviders::default())
}

fn api_with(dir: &Path, providers: FakeProviders) -> Api {
    let data = DataDir(dir.join("data"));
    let init = daemon::init(&data, &InitOptions::default()).unwrap();
    open_api(dir, init.key.unwrap(), providers)
}

/// The server on the data directory in `dir` as it is, e.g. after its state was edited.
fn open_api(dir: &Path, admin_key: String, providers: FakeProviders) -> Api {
    let data = DataDir(dir.join("data"));
    let fast = Duration::from_millis(5);
    let long = Duration::from_secs(10);
    let connector = FakeConnector::default();
    let server = Server::new(
        data.state(),
        Some("https://vpn.example.com:8443".into()),
        Box::new(connector.clone()),
    )
    .unwrap()
    .with_providers(
        Box::new(providers),
        Timings {
            poll: fast,
            console_poll: fast,
            boot: long,
            setup: long,
            delete: long,
        },
    );
    let removal = FakeSelfRemoval::default();
    let updater = FakeUpdater::default();
    let meter = FakeMeter::default();
    let server = server
        .with_self_removal(Arc::new(removal.clone()))
        .with_updater(Arc::new(updater.clone()))
        .with_traffic_meter(Box::new(meter.clone()));
    let server = Arc::new(server);
    Api {
        app: router(server.clone()),
        server,
        admin_key,
        removal,
        updater,
        meter,
        connector,
    }
}

fn read_json(path: impl AsRef<Path>) -> Value {
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn xray_example() -> Value {
    read_json(example_config("xray/vless-reality-vision.json"))
}

/// Install request for xray with the example config at `config_path`.
fn xray_install(config_path: impl AsRef<Path>) -> Value {
    json!({
        "config_path": config_path.as_ref(),
        "install": { "protocol": "xray", "config": xray_example() }
    })
}

async fn node_with_xray(api: &Api, dir: &Path, host: &str) -> (String, String) {
    let (status, node) = api
        .create_node(json!({
            "name": "vps", "kind": "ssh", "host": host,
            "auth": { "type": "password", "password": "hunter2" }
        }))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{node}");
    let node_id = node["id"].as_str().unwrap().to_string();
    let (status, protocol) = api
        .install(&node_id, xray_install(dir.join(format!("{host}.json"))))
        .await;
    assert_eq!(status, StatusCode::OK, "{protocol}");
    // The install reports on the node's firewall (the fake node has none in the way).
    assert_eq!(
        protocol["notes"],
        json!(["no firewall on the server needed opening for TCP 443"]),
        "{protocol}"
    );
    (node_id, protocol["id"].as_str().unwrap().to_string())
}

#[tokio::test]
async fn keys_are_required() {
    let dir = tempfile::tempdir().unwrap();
    let api = api(dir.path());
    let (status, body) = api.call("GET", "/me", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "unauthorized");
    let (status, _) = api.call("GET", "/me", Some("vpns_nope"), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, me) = api.admin("GET", "/me", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(me["account"]["name"], "admin");
    assert_eq!(me["account"]["admin"], true);
    assert!(me["account"]["subscription_url"]
        .as_str()
        .unwrap()
        .starts_with("https://vpn.example.com:8443/sub/"));
    let (status, _) = api.admin("GET", "/nothing", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn accounts_subscribe_to_their_nodes() {
    let dir = tempfile::tempdir().unwrap();
    let api = api(dir.path());
    let (node, protocol) = node_with_xray(&api, dir.path(), "203.0.113.10").await;

    // Admins see how nodes are reached, but never the secrets.
    let (_, nodes) = api.admin("GET", "/nodes", None).await;
    assert_eq!(nodes[0]["connection"]["auth"], "password");
    assert!(!nodes.to_string().contains("hunter2"));

    let (status, alice) = api
        .create_account(json!({ "name": "alice", "nodes": [node] }))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{alice}");
    let alice_key = alice["key"].as_str().unwrap().to_string();
    let alice_id = alice["account"]["id"].as_str().unwrap().to_string();
    let (status, _) = api.create_account(json!({ "name": "alice" })).await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Alice sees her node without connection details and can't manage anything.
    let (_, nodes) = api.call("GET", "/nodes", Some(&alice_key), None).await;
    assert_eq!(nodes.as_array().unwrap().len(), 1);
    assert!(nodes[0]["connection"].is_null());
    let (status, _) = api.call("GET", "/accounts", Some(&alice_key), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = api
        .call(
            "POST",
            &format!("/nodes/{node}/check"),
            Some(&alice_key),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // She subscribes to xray on it; the user is named after her whatever she asks for.
    let (status, sub) = api
        .add_user(
            &alice_key,
            &alice_id,
            &node,
            &protocol,
            json!({ "protocol": "xray", "user": "root" }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{sub}");
    assert_eq!(sub["name"], "alice");
    assert_eq!(sub["account"], alice_id.as_str());
    let config = std::fs::read_to_string(dir.path().join("203.0.113.10.json")).unwrap();
    assert!(config.contains("\"alice\""));

    // A subscription always belongs to an account.
    let (status, _) = api
        .call(
            "POST",
            "/users",
            Some(&alice_key),
            Some(json!({
                "node": node, "protocol": protocol,
                "request": { "protocol": "xray", "user": "alice" }
            })),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    // A sing-box request on an xray protocol is refused.
    let (status, _) = api
        .add_user(
            &alice_key,
            &alice_id,
            &node,
            &protocol,
            json!({ "protocol": "singbox", "user": "" }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Her subscription URL lists the link.
    let (_, me) = api.call("GET", "/me", Some(&alice_key), None).await;
    let path = me["account"]["subscription_path"]
        .as_str()
        .unwrap()
        .to_string();
    let (status, body) = api.raw("GET", &path, None, None).await;
    assert_eq!(status, StatusCode::OK);
    let links = base64::engine::general_purpose::STANDARD
        .decode(body.as_str().unwrap())
        .unwrap();
    let links = String::from_utf8(links).unwrap();
    assert!(links.starts_with("vless://"), "{links}");
    assert!(links.contains("@203.0.113.10:443"), "{links}");
    let (status, _) = api.raw("GET", "/sub/wrong", None, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // A new subscription token retires the old URL.
    let (_, account) = api
        .call(
            "POST",
            &format!("/accounts/{alice_id}/subscription-token"),
            Some(&alice_key),
            None,
        )
        .await;
    assert_ne!(account["subscription_path"], path.as_str());
    let (status, _) = api.raw("GET", &path, None, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Users only see their own protocol users; admins filter by account.
    let (_, mine) = api.call("GET", "/users", Some(&alice_key), None).await;
    assert_eq!(mine.as_array().unwrap().len(), 1);
    let (_, hers) = api
        .admin("GET", &format!("/users?account={alice_id}"), None)
        .await;
    assert_eq!(hers.as_array().unwrap().len(), 1);

    // Bob has no access to the node, and Alice can't add subscriptions for him.
    let (_, bob) = api.create_account(json!({ "name": "bob" })).await;
    let bob_key = bob["key"].as_str().unwrap();
    let bob_id = bob["account"]["id"].as_str().unwrap();
    let (status, _) = api
        .add_user(
            bob_key,
            bob_id,
            &node,
            &protocol,
            json!({ "protocol": "xray", "user": "bob" }),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = api
        .add_user(
            &alice_key,
            bob_id,
            &node,
            &protocol,
            json!({ "protocol": "xray", "user": "bob" }),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let sub_id = sub["id"].as_str().unwrap();
    let (status, _) = api
        .call("DELETE", &format!("/users/{sub_id}"), Some(bob_key), None)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Taking away her access removes her subscription from the node.
    let (status, _) = api
        .admin(
            "PUT",
            &format!("/accounts/{alice_id}"),
            Some(json!({ "name": "alice", "nodes": [] })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (_, hers) = api
        .admin("GET", &format!("/users?account={alice_id}"), None)
        .await;
    assert!(hers.as_array().unwrap().is_empty());
    let config = std::fs::read_to_string(dir.path().join("203.0.113.10.json")).unwrap();
    assert!(!config.contains("\"alice\""));

    // A new key replaces the old one.
    let (_, new) = api
        .call(
            "POST",
            &format!("/accounts/{alice_id}/key"),
            Some(&alice_key),
            None,
        )
        .await;
    let (status, _) = api.call("GET", "/me", Some(&alice_key), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = api
        .call("GET", "/me", Some(new["key"].as_str().unwrap()), None)
        .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = api
        .admin("DELETE", &format!("/accounts/{alice_id}"), None)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn admins_manage_protocol_users() {
    let dir = tempfile::tempdir().unwrap();
    let api = api(dir.path());
    let (node, protocol) = node_with_xray(&api, dir.path(), "203.0.113.10").await;
    let config = dir.path().join("203.0.113.10.json");
    let (_, carol) = api
        .create_account(json!({ "name": "carol", "nodes": [node] }))
        .await;
    let carol_id = carol["account"]["id"].as_str().unwrap().to_string();

    let (status, user) = api
        .add_user(
            &api.admin_key,
            &carol_id,
            &node,
            &protocol,
            json!({ "protocol": "xray", "user": "someone else", "options": { "remark": "phone" } }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{user}");
    // The account's name is the user name, whatever the request asked for.
    assert_eq!(user["name"], "carol");
    assert_eq!(user["account"], carol_id.as_str());
    assert_eq!(user["config"]["remark"], "phone");
    // Adding the same name again replaces the record, as on the node.
    api.add_user(
        &api.admin_key,
        &carol_id,
        &node,
        &protocol,
        json!({ "protocol": "xray", "user": "carol" }),
    )
    .await;
    let (_, users) = api.admin("GET", &format!("/users?node={node}"), None).await;
    assert_eq!(users.as_array().unwrap().len(), 1);

    // Its subscription carries its name, so it can't be renamed under it.
    let (status, err) = api
        .admin(
            "PUT",
            &format!("/accounts/{carol_id}"),
            Some(json!({ "name": "carol2", "nodes": [node] })),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{err}");

    let (status, _) = api
        .admin(
            "POST",
            &format!("/nodes/{node}/protocols/{protocol}/remove-user"),
            Some(json!({ "name": "carol" })),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(!std::fs::read_to_string(&config).unwrap().contains("carol"));
    let (_, users) = api.admin("GET", "/users", None).await;
    assert!(users.as_array().unwrap().is_empty());

    // A user's name is its account's: no subscription, no rename problem.
    let (status, renamed) = api
        .admin(
            "PUT",
            &format!("/accounts/{carol_id}"),
            Some(json!({ "name": "carol2", "nodes": [node] })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{renamed}");
    assert_eq!(renamed["name"], "carol2");

    // Reinstalling the same backend keeps the protocol's id.
    let (_, again) = api.install(&node, xray_install(&config)).await;
    assert_eq!(again["id"], protocol.as_str());
    let (status, _) = api
        .install(
            &node,
            json!({
                "instance": "relay",
                "install": { "protocol": "singbox", "config": {} }
            }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // awg-quick@ only reads /etc/amnezia/amneziawg/<interface>.conf.
    for config_path in ["/etc/awg0.conf", "/etc/amnezia/amneziawg/a b.conf"] {
        let (status, _) = api
            .install(
                &node,
                json!({
                    "config_path": config_path,
                    "install": { "protocol": "amneziawg", "config": {} }
                }),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{config_path}");
    }

    // The last admin stays.
    let (_, me) = api.admin("GET", "/me", None).await;
    let admin_id = me["account"]["id"].as_str().unwrap();
    let (status, _) = api
        .admin(
            "PUT",
            &format!("/accounts/{admin_id}"),
            Some(json!({ "name": "admin", "admin": false })),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _) = api
        .admin("DELETE", &format!("/accounts/{admin_id}"), None)
        .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Forgetting the node forgets its protocols; nothing else changes.
    let (status, _) = api.admin("DELETE", &format!("/nodes/{node}"), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, nodes) = api.admin("GET", "/nodes", None).await;
    assert!(nodes.as_array().unwrap().is_empty());
}

#[tokio::test]
async fn unknown_host_keys_are_reported_and_trusted() {
    let dir = tempfile::tempdir().unwrap();
    let api = api(dir.path());
    let (status, node) = api
        .create_node(json!({
            "name": "picky", "kind": "ssh", "host": PICKY_HOST,
            "auth": { "type": "key", "private_key": "-----BEGIN OPENSSH PRIVATE KEY-----" }
        }))
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let id = node["id"].as_str().unwrap();
    let check = format!("/nodes/{id}/check");
    let (status, err) = api.admin("POST", &check, None).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(err["error"], "unknown_host_key");
    assert_eq!(err["node"], id);
    assert_eq!(err["fingerprint"], PICKY_KEY);

    let (status, _) = api.set_host_key(id, Some(PICKY_KEY)).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = api.admin("POST", &check, None).await;
    assert_eq!(status, StatusCode::OK);

    // A new address forgets the trusted key; `auth: null` keeps the credentials.
    let (status, updated) = api
        .admin(
            "PUT",
            &format!("/nodes/{id}"),
            Some(json!({ "name": "picky", "kind": "ssh", "host": "203.0.113.98" })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert!(updated["connection"]["host_key"].is_null());
    assert_eq!(updated["connection"]["auth"], "key");

    let (status, _) = api
        .create_node(json!({ "name": "nokey", "kind": "ssh", "host": "203.0.113.5" }))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn non_admins_get_defaults_and_no_node_details() {
    let dir = tempfile::tempdir().unwrap();
    let api = api(dir.path());
    let (node, protocol) = node_with_xray(&api, dir.path(), "203.0.113.10").await;
    let (_, alice) = api
        .create_account(json!({ "name": "alice", "nodes": [node] }))
        .await;
    let key = alice["key"].as_str().unwrap();
    let alice_id = alice["account"]["id"].as_str().unwrap().to_string();

    // Options other than the remark are ignored: a missing inbound would fail otherwise.
    let (status, sub) = api
        .add_user(
            key,
            &alice_id,
            &node,
            &protocol,
            json!({ "protocol": "xray", "user": "alice",
                    "options": { "inbound_tag": "nope", "level": 7, "remark": "phone" } }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{sub}");
    assert_eq!(sub["config"]["remark"], "phone");

    // A node that fails shows non-admins no address or host key.
    let (_, picky) = api
        .create_node(json!({
            "name": "picky", "kind": "ssh", "host": PICKY_HOST,
            "auth": { "type": "password", "password": "x" }
        }))
        .await;
    let picky = picky["id"].as_str().unwrap();
    api.set_host_key(picky, Some(PICKY_KEY)).await;
    let (_, sb) = api
        .install(picky, xray_install(dir.path().join("picky.json")))
        .await;
    api.set_host_key(picky, None).await;
    api.admin(
        "PUT",
        &format!("/accounts/{alice_id}"),
        Some(json!({ "name": "alice", "nodes": [node, picky] })),
    )
    .await;
    let (status, err) = api
        .add_user(
            key,
            &alice_id,
            picky,
            sb["id"].as_str().unwrap(),
            json!({ "protocol": "xray", "user": "alice" }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{err}");
    assert_eq!(err["error"], "node_failed");
    assert!(err["fingerprint"].is_null() && err["endpoint"].is_null());
    assert!(!err.to_string().contains(PICKY_HOST));
}

#[tokio::test]
async fn connectors_chain_two_nodes() {
    let dir = tempfile::tempdir().unwrap();
    let api = api(dir.path());
    let (a, a_protocol) = node_with_xray(&api, dir.path(), "203.0.113.10").await;
    let (b, b_protocol) = node_with_xray(&api, dir.path(), "203.0.113.20").await;
    let settings = json!({
        "id": "a-to-b", "port": 10800,
        "auth": { "user": "chain", "pass": "{{RANDOM_PASSWORD}}" }
    });
    let connector = |settings: &Value, a_protocol: &str| {
        json!({
            "type": "socks5", "settings": settings,
            "a": { "node": a, "protocol": a_protocol },
            "b": { "node": b, "protocol": b_protocol }
        })
    };
    let (status, result) = api
        .admin(
            "POST",
            "/connectors",
            Some(connector(&settings, &a_protocol)),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{result}");
    assert_eq!(result["id"], "a-to-b");
    // B's inbound listens on every address: its port opens on B's firewall.
    assert_eq!(
        result["steps"],
        json!([
            "inbound on vps (xray): no firewall on the server needed opening for TCP 10800 and \
             UDP 10800",
            "outbound on vps (xray)"
        ])
    );
    let a_config = read_json(dir.path().join("203.0.113.10.json"));
    let b_config = read_json(dir.path().join("203.0.113.20.json"));
    // A sends to B's address, with the password B got.
    let out = &a_config["outbounds"][0];
    assert_eq!(out["tag"], "connector-a-to-b-out");
    assert_eq!(out["settings"]["servers"][0]["address"], "203.0.113.20");
    let inbound = b_config["inbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["tag"] == "connector-a-to-b-in")
        .expect("B's inbound");
    let pass = inbound["settings"]["accounts"][0]["pass"].as_str().unwrap();
    assert_eq!(out["settings"]["servers"][0]["users"][0]["pass"], pass);
    assert!(!pass.contains("{{"));

    // The server remembers it, without its secrets.
    let (status, list) = api.admin("GET", "/connectors", None).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    let list = list.as_array().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["name"], "a-to-b");
    assert_eq!(list[0]["type"], "socks5");
    assert_eq!(list[0]["port"], 10800);
    assert_eq!(list[0]["a"], json!({ "node": a, "protocol": a_protocol }));
    assert_eq!(list[0]["b"], json!({ "node": b, "protocol": b_protocol }));
    assert!(!list[0].to_string().contains(pass));
    // Installing it again replaces it rather than adding another.
    let (status, _) = api
        .admin(
            "POST",
            "/connectors",
            Some(connector(&settings, &a_protocol)),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (_, list) = api.admin("GET", "/connectors", None).await;
    assert_eq!(list.as_array().unwrap().len(), 1);
    let id = list[0]["id"].as_str().unwrap().to_string();

    // Bad settings and unknown protocols are refused before anything changes.
    let (status, _) = api
        .admin(
            "POST",
            "/connectors",
            Some(connector(&json!({ "id": "x" }), &a_protocol)),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = api
        .admin(
            "POST",
            "/connectors",
            Some(connector(&settings, &b_protocol)),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Forgetting it only forgets it.
    let path = format!("/connectors/{id}");
    let (status, _) = api.admin("DELETE", &path, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, list) = api.admin("GET", "/connectors", None).await;
    assert_eq!(list, json!([]));
    let (status, _) = api.admin("DELETE", &path, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(
        read_json(dir.path().join("203.0.113.10.json"))["outbounds"][0]["tag"],
        "connector-a-to-b-out"
    );

    // Deleting a node forgets the connectors to and from it.
    api.admin(
        "POST",
        "/connectors",
        Some(connector(&settings, &a_protocol)),
    )
    .await;
    let (status, _) = api.admin("DELETE", &format!("/nodes/{b}"), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, list) = api.admin("GET", "/connectors", None).await;
    assert_eq!(list, json!([]));
}

/// Node places on the network map are kept on the server: admins move them, every account
/// sees them.
#[tokio::test]
async fn map_positions_are_kept_for_everyone() {
    let dir = tempfile::tempdir().unwrap();
    let api = api(dir.path());
    let (a, _) = node_with_xray(&api, dir.path(), "203.0.113.10").await;
    let (b, _) = node_with_xray(&api, dir.path(), "203.0.113.20").await;
    let position = |nodes: &Value, id: &str| {
        nodes
            .as_array()
            .unwrap()
            .iter()
            .find(|n| n["id"] == id)
            .unwrap()["position"]
            .clone()
    };
    let (_, nodes) = api.admin("GET", "/nodes", None).await;
    assert!(position(&nodes, &a).is_null() && position(&nodes, &b).is_null());

    let (status, _) = api
        .admin(
            "PUT",
            "/map/positions",
            Some(json!({ a.clone(): { "x": 10, "y": -20 }, "gone": { "x": 0, "y": 0 } })),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, nodes) = api.admin("GET", "/nodes", None).await;
    assert_eq!(position(&nodes, &a), json!({ "x": 10, "y": -20 }));
    assert!(position(&nodes, &b).is_null());

    // The whole map is replaced: left out, a node goes back to automatic.
    api.admin(
        "PUT",
        "/map/positions",
        Some(json!({ b.clone(): { "x": 300, "y": 0 } })),
    )
    .await;
    let (_, nodes) = api.admin("GET", "/nodes", None).await;
    assert!(position(&nodes, &a).is_null());
    assert_eq!(position(&nodes, &b), json!({ "x": 300, "y": 0 }));

    // Others see them on the nodes they may use, in the same places, but don't move them.
    let (_, alice) = api
        .create_account(json!({ "name": "alice", "nodes": [b] }))
        .await;
    let alice_key = alice["key"].as_str().unwrap().to_string();
    let (_, nodes) = api.call("GET", "/nodes", Some(&alice_key), None).await;
    assert_eq!(nodes.as_array().unwrap().len(), 1);
    assert_eq!(position(&nodes, &b), json!({ "x": 300, "y": 0 }));
    let (status, _) = api
        .call("PUT", "/map/positions", Some(&alice_key), Some(json!({})))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

/// An amneziawg connector from AmneziaWG to sing-box on one node: stored like the others,
/// refused across nodes or with the ends the wrong way round. AmneziaWG can't be installed
/// here (its config lives in /etc/amnezia), so its protocol is put into the state directly.
#[tokio::test]
async fn amneziawg_connector_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let api = api(dir.path());
    let (node, xray) = node_with_xray(&api, dir.path(), "203.0.113.10").await;
    let entry = dir.path().join("entry.json");
    let (status, sb) = api
        .install(
            &node,
            json!({
                "config_path": entry,
                "install": { "protocol": "singbox", "config": read_json(example_config("sing-box/split-ru-multi.json")) }
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{sb}");
    let sb = sb["id"].as_str().unwrap().to_string();
    let (_, other) = api
        .create_node(json!({
            "name": "far", "kind": "ssh", "host": "203.0.113.20",
            "auth": { "type": "password", "password": "x" }
        }))
        .await;
    let other = other["id"].as_str().unwrap().to_string();

    let state_path = dir.path().join("data/state.json");
    let mut state = read_json(&state_path);
    for n in state["nodes"].as_array_mut().unwrap() {
        n["protocols"].as_array_mut().unwrap().push(json!({
            "id": "awg", "protocol": "amneziawg", "instance": null, "config_path": null
        }));
    }
    std::fs::write(&state_path, state.to_string()).unwrap();
    let api = open_api(dir.path(), api.admin_key.clone(), FakeProviders::default());

    let connector = |a: (&str, &str), b: (&str, &str)| {
        json!({
            "type": "amneziawg", "settings": { "id": "ru" },
            "a": { "node": a.0, "protocol": a.1 },
            "b": { "node": b.0, "protocol": b.1 }
        })
    };
    let (status, result) = api
        .admin(
            "POST",
            "/connectors",
            Some(connector((&node, "awg"), (&node, &sb))),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{result}");
    assert_eq!(
        result["steps"],
        json!(["inbound on vps (sing-box)", "outbound on vps (amneziawg)"])
    );
    let tun = read_json(&entry)["inbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["tag"] == "connector-ru-in")
        .cloned()
        .expect("the tun inbound");
    assert_eq!(tun["interface_name"], "awg-ru");
    assert_eq!(tun["auto_route"], false);

    let (_, list) = api.admin("GET", "/connectors", None).await;
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(list[0]["type"], "amneziawg");
    assert_eq!(list[0]["port"], Value::Null);
    assert_eq!(list[0]["a"], json!({ "node": node, "protocol": "awg" }));
    // Again: replaced.
    let (status, _) = api
        .admin(
            "POST",
            "/connectors",
            Some(connector((&node, "awg"), (&node, &sb))),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (_, list) = api.admin("GET", "/connectors", None).await;
    assert_eq!(list.as_array().unwrap().len(), 1);

    // The wrong way round, across nodes, from sing-box, or AmneziaWG in another type.
    for bad in [
        connector((&node, &sb), (&node, "awg")),
        connector((&other, "awg"), (&node, &sb)),
        connector((&node, &xray), (&node, &sb)),
        json!({
            "type": "socks5", "settings": { "id": "s", "port": 1080 },
            "a": { "node": node, "protocol": "awg" }, "b": { "node": node, "protocol": sb }
        }),
    ] {
        let (status, err) = api.admin("POST", "/connectors", Some(bad.clone())).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {err}");
    }

    // A split routing can't take it as an exit: it doesn't start at the entry.
    let (status, _) = api
        .admin(
            "PUT",
            &format!("/nodes/{node}/protocols/{sb}/routing"),
            Some(json!({ "exits": [{ "kind": "connector", "connector": list[0]["id"] }] })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Uninstalling sing-box says what AmneziaWG keeps doing.
    let (status, done) = api
        .admin(
            "POST",
            &format!("/nodes/{node}/protocols/{sb}/uninstall"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{done}");
    assert!(
        done["leftovers"][0]
            .as_str()
            .unwrap()
            .contains("still routes its clients into this protocol's tun"),
        "{done}"
    );
}

#[tokio::test]
async fn uninstalling_a_protocol_forgets_it_with_its_users_and_connectors() {
    let dir = tempfile::tempdir().unwrap();
    let api = api(dir.path());
    let (a, a_protocol) = node_with_xray(&api, dir.path(), "203.0.113.10").await;
    let (b, b_protocol) = node_with_xray(&api, dir.path(), "203.0.113.20").await;
    let admin_id = api.admin_id().await;
    let (status, _) = api
        .add_user(
            &api.admin_key,
            &admin_id,
            &b,
            &b_protocol,
            json!({ "protocol": "xray", "user": "carol" }),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = api
        .admin(
            "POST",
            "/connectors",
            Some(json!({
                "type": "socks5", "settings": { "id": "a-to-b", "port": 10800 },
                "a": { "node": a, "protocol": a_protocol },
                "b": { "node": b, "protocol": b_protocol }
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let uninstall = format!("/nodes/{b}/protocols/{b_protocol}/uninstall");

    // Admins only.
    let (_, alice) = api
        .create_account(json!({ "name": "alice", "nodes": [b] }))
        .await;
    let alice_key = alice["key"].as_str().unwrap();
    let (status, _) = api.call("POST", &uninstall, Some(alice_key), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, done) = api.admin("POST", &uninstall, None).await;
    assert_eq!(status, StatusCode::OK, "{done}");
    // A still sends its traffic to B's inbound, which is gone.
    assert_eq!(
        done["leftovers"],
        json!([
            "a-to-b: vps (xray) still sends its traffic here, which now goes nowhere; reinstall it"
        ])
    );
    let (_, nodes) = api.admin("GET", "/nodes", None).await;
    let b_node = nodes
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == b.as_str())
        .unwrap();
    assert_eq!(b_node["protocols"], json!([]));
    let (_, users) = api.admin("GET", "/users", None).await;
    assert_eq!(users, json!([]));
    let (_, list) = api.admin("GET", "/connectors", None).await;
    assert_eq!(list, json!([]));
    let (status, _) = api.admin("POST", &uninstall, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn protocol_config_comes_from_the_node_with_secrets_hidden() {
    let dir = tempfile::tempdir().unwrap();
    let api = api(dir.path());
    let (node, protocol) = node_with_xray(&api, dir.path(), "203.0.113.10").await;
    let admin_id = api.admin_id().await;
    let (status, user) = api
        .add_user(
            &api.admin_key,
            &admin_id,
            &node,
            &protocol,
            json!({ "protocol": "xray", "user": "carol" }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{user}");
    let path = dir.path().join("203.0.113.10.json");
    let live: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let inbound = &live["inbounds"][0];
    let secrets = [
        inbound["settings"]["clients"][0]["id"].as_str().unwrap(),
        inbound["streamSettings"]["realitySettings"]["privateKey"]
            .as_str()
            .unwrap(),
    ];
    let url = format!("/nodes/{node}/protocols/{protocol}/config");

    // Admins only.
    let (_, alice) = api
        .create_account(json!({ "name": "alice", "nodes": [node] }))
        .await;
    let (status, _) = api
        .call("GET", &url, Some(alice["key"].as_str().unwrap()), None)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, config) = api.admin("GET", &url, None).await;
    assert_eq!(status, StatusCode::OK, "{config}");
    assert_eq!(config["path"], path.to_string_lossy().as_ref());
    let text = config["text"].as_str().unwrap();
    for secret in secrets {
        assert!(!text.contains(secret), "{secret} in {text}");
    }
    assert!(
        text.contains("\"admin\"") && text.contains("<hidden>"),
        "{text}"
    );

    let (status, _) = api
        .admin("GET", &format!("/nodes/{node}/protocols/nope/config"), None)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn routes_are_traced_from_nodes_for_their_users() {
    let dir = tempfile::tempdir().unwrap();
    let api = api(dir.path());
    let (node, _) = node_with_xray(&api, dir.path(), "203.0.113.10").await;
    let (other, _) = node_with_xray(&api, dir.path(), "203.0.113.11").await;
    let (_, alice) = api
        .create_account(json!({ "name": "alice", "nodes": [node] }))
        .await;
    let key = alice["key"].as_str().unwrap();
    let url = format!("/nodes/{node}/trace?host=example.com&port=8443");

    let (status, trace) = api.call("GET", &url, Some(key), None).await;
    assert_eq!(status, StatusCode::OK, "{trace}");
    assert_eq!(trace["host"], "example.com");
    assert!(trace["hops"].as_array().unwrap().is_empty());
    assert_eq!(trace["reached"], false);
    let (status, _) = api.admin("GET", &url, None).await;
    assert_eq!(status, StatusCode::OK);

    // Not from a node the account may not use.
    let (status, _) = api
        .call(
            "GET",
            &format!("/nodes/{other}/trace?host=example.com"),
            Some(key),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    for bad in ["-x", "a%20b", "a;b", ""] {
        let (status, _) = api
            .call(
                "GET",
                &format!("/nodes/{node}/trace?host={bad}"),
                Some(key),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
    }
}

#[tokio::test]
async fn uninstalling_from_an_unreachable_node_forgets_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let api = api(dir.path());
    let (status, node) = api
        .create_node(json!({
            "name": "picky", "kind": "ssh", "host": PICKY_HOST,
            "auth": { "type": "password", "password": "hunter2" }
        }))
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let node = node["id"].as_str().unwrap().to_string();
    api.set_host_key(&node, Some(PICKY_KEY)).await;
    let (status, protocol) = api
        .install(&node, xray_install(dir.path().join("picky.json")))
        .await;
    assert_eq!(status, StatusCode::OK, "{protocol}");
    let protocol = protocol["id"].as_str().unwrap();
    api.set_host_key(&node, None).await;

    let (status, err) = api
        .admin(
            "POST",
            &format!("/nodes/{node}/protocols/{protocol}/uninstall"),
            None,
        )
        .await;
    assert_ne!(status, StatusCode::OK, "{err}");
    let (_, nodes) = api.admin("GET", "/nodes", None).await;
    assert_eq!(nodes[0]["protocols"].as_array().unwrap().len(), 1);
}

// ---- Cloud providers and servers --------------------------------------------------------------

/// A throwaway RSA key, only for tests.
const OCI_TEST_KEY: &str = include_str!("../src/cloud/testdata/oci_test_key.pem");

fn oracle_provider(name: &str) -> Value {
    json!({
        "name": name,
        "config": {
            "kind": "oracle",
            "region": "eu-frankfurt-1",
            "tenancy": "ocid1.tenancy.oc1..aaaa",
            "user": "ocid1.user.oc1..bbbb",
            "fingerprint": "12:34:56:78:9a:bc:de:f0:12:34:56:78:9a:bc:de:f0",
            "private_key": OCI_TEST_KEY,
        }
    })
}

fn aws_provider(name: &str) -> Value {
    json!({
        "name": name,
        "config": {
            "kind": "aws",
            "region": "eu-central-1",
            "access_key_id": "AKIAIOSFODNN7EXAMPLE",
            "secret_access_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        }
    })
}

/// A new server `name` at Oracle account `provider`, on the Always Free shape.
fn micro_server(provider: &str, name: &str) -> Value {
    json!({
        "provider": provider, "name": name,
        "machine": { "name": "VM.Standard.E2.1.Micro" },
    })
}

#[tokio::test]
async fn aws_accounts_keep_their_secret() {
    let dir = tempfile::tempdir().unwrap();
    let api = api_with(dir.path(), FakeProviders::default());
    let state_file = dir.path().join("data/state.json");

    let (status, provider) = api
        .admin("POST", "/cloud/providers", Some(aws_provider("aws")))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{provider}");
    let id = provider["id"].as_str().unwrap().to_string();
    assert_eq!(provider["config"]["kind"], "aws");
    assert!(provider["config"].get("secret_access_key").is_none());
    assert_eq!(provider["network_rules"], true);

    // Changing it without the secret keeps the stored one.
    let mut spec = aws_provider("aws-2");
    spec["config"]["secret_access_key"] = json!("");
    let (status, updated) = api
        .admin("PUT", &format!("/cloud/providers/{id}"), Some(spec))
        .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["name"], "aws-2");
    assert!(std::fs::read_to_string(&state_file)
        .unwrap()
        .contains("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"));

    // Nor can it become another kind.
    let (status, _) = api
        .admin(
            "PUT",
            &format!("/cloud/providers/{id}"),
            Some(oracle_provider("aws")),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let mut bad = aws_provider("bad");
    bad["config"]["access_key_id"] = json!("ASIAIOSFODNN7EXAMPLE");
    let (status, _) = api.admin("POST", "/cloud/providers", Some(bad)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

/// Poll cloud server `id` until `done` says so.
async fn wait_for(api: &Api, id: &str, done: impl Fn(StatusCode, &Value) -> bool) -> Value {
    for _ in 0..400 {
        let (status, server) = api
            .admin("GET", &format!("/cloud/servers/{id}"), None)
            .await;
        if done(status, &server) {
            return server;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("server {id} did not get there");
}

#[tokio::test]
async fn cloud_servers_are_created_protected_and_deleted() {
    let dir = tempfile::tempdir().unwrap();
    let fake = FakeProviders::default();
    let api = api_with(dir.path(), fake.clone());
    let state_file = dir.path().join("data/state.json");

    // A provider account: its key is kept, never shown.
    let (status, provider) = api
        .admin("POST", "/cloud/providers", Some(oracle_provider("oci")))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{provider}");
    let provider_id = provider["id"].as_str().unwrap().to_string();
    assert!(provider["config"].get("private_key").is_none());
    assert_eq!(provider["network_rules"], true);
    // Its machine types, as the provider lists them.
    let (status, machines) = api
        .admin(
            "GET",
            &format!("/cloud/providers/{provider_id}/machines"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{machines}");
    assert_eq!(machines[0]["name"], "VM.Standard.E2.1.Micro");
    assert_eq!(machines[0]["free"], true);
    assert_eq!(machines[0]["price"]["currency"], "USD");
    let (status, _) = api
        .admin("GET", "/cloud/providers/nope/machines", None)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // Changing it without a key keeps the stored one.
    let mut spec = oracle_provider("oci-2");
    spec["config"]["private_key"] = json!("");
    let (status, updated) = api
        .admin(
            "PUT",
            &format!("/cloud/providers/{provider_id}"),
            Some(spec),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["name"], "oci-2");
    assert!(std::fs::read_to_string(&state_file)
        .unwrap()
        .contains("BEGIN PRIVATE KEY"));
    let mut bad = oracle_provider("bad");
    bad["config"]["private_key"] = json!("not a key");
    let (status, _) = api.admin("POST", "/cloud/providers", Some(bad)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Bad server specs never reach the provider.
    for (field, value) in [
        ("ssh_port", json!(22)),
        ("user", json!("root")),
        ("ssh_sources", json!(["not-an-ip"])),
        (
            "firewall",
            json!([{ "protocol": "tcp", "port": 443, "to_port": 80 }]),
        ),
        ("name", json!("a b")),
        ("machine", json!({ "name": "" })),
        // Flexible shapes are given a size; fixed ones aren't.
        ("machine", json!({ "name": "VM.Standard.A1.Flex" })),
        (
            "machine",
            json!({ "name": "VM.Standard.E2.1.Micro", "ocpus": 1, "memory_gb": 1 }),
        ),
    ] {
        let mut spec = micro_server(&provider_id, "edge");
        spec[field] = value;
        let (status, body) = api.admin("POST", "/cloud/servers", Some(spec)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{field}: {body}");
    }
    let (status, body) = api
        .admin(
            "POST",
            "/cloud/servers",
            Some(micro_server(&provider_id, "no-capacity")),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_eq!(body["error"], "provider_failed");
    let (_, list) = api.admin("GET", "/cloud/servers", None).await;
    assert_eq!(list, json!([]));
    assert!(fake.log().is_empty());

    // A new server: the admin user's key comes back once and isn't kept.
    let (status, created) = api
        .admin(
            "POST",
            "/cloud/servers",
            Some(json!({
                "provider": provider_id, "name": "edge-1",
                "machine": { "name": "VM.Standard.E4.Flex", "ocpus": 1, "memory_gb": 8 },
                "firewall": [{ "protocol": "tcp", "port": 443, "description": "xray" }],
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let private_key = created["ssh_private_key"].as_str().unwrap();
    assert!(private_key.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));
    let public_key = created["ssh_public_key"].as_str().unwrap();
    assert!(public_key.starts_with("ssh-ed25519 "));
    assert_eq!(created["ssh_key_file"], "edge-1_ed25519");
    let server = &created["server"];
    let id = server["id"].as_str().unwrap().to_string();
    assert_eq!(server["machine"]["name"], "VM.Standard.E4.Flex");
    assert_eq!(server["user"], "vpnadmin");
    let ssh_port = server["ssh_port"].as_u64().unwrap();
    assert!((20000..=60999).contains(&ssh_port));
    assert_eq!(
        fake.log(),
        vec!["create edge-1 VM.Standard.E4.Flex (1 OCPU, 8 GB) rules=2"]
    );
    // The first boot authorizes only the user's key, which this server keeps for the node.
    let user_data = fake.user_data.lock().unwrap().clone();
    let keys: Vec<&str> = user_data
        .lines()
        .filter(|l| l.starts_with("ssh-ed25519 "))
        .collect();
    assert_eq!(keys, vec![public_key]);
    assert!(user_data.contains(&format!("SSH_PORT={ssh_port}")));
    assert!(user_data.contains("tcp dport 443 accept"));
    let private_line = private_key.lines().nth(1).unwrap();
    assert!(std::fs::read_to_string(&state_file)
        .unwrap()
        .contains(private_line));

    // It becomes ready: checked over SSH with the reported host key, and a node.
    let server = wait_for(&api, &id, |_, s| s["status"] == "ready").await;
    assert_eq!(server["verified"], true, "{server}");
    assert_eq!(server["public_ip"], FAKE_IP);
    assert_eq!(server["host_key"], FAKE_HOST_KEY);
    let node_id = server["node"].as_str().unwrap().to_string();
    let (_, nodes) = api.admin("GET", "/nodes", None).await;
    let node = &nodes[0];
    assert_eq!(node["id"], node_id.as_str());
    assert_eq!(node["name"], "edge-1");
    let c = &node["connection"];
    assert_eq!(
        (c["host"].as_str(), c["port"].as_u64(), c["user"].as_str()),
        (Some(FAKE_IP), Some(ssh_port), Some("vpnadmin"))
    );
    assert_eq!(
        (c["auth"].as_str(), c["sudo"].as_bool()),
        (Some("key"), Some(true))
    );
    assert_eq!(c["host_key"], FAKE_HOST_KEY);
    let state = std::fs::read_to_string(&state_file).unwrap();
    assert!(!state.contains("pending_auth"));
    // Now only in the node.
    assert_eq!(state.matches(private_line).count(), 1);

    // Its firewall: replaced at the provider and on the host.
    let (status, fw) = api
        .admin(
            "PUT",
            &format!("/cloud/servers/{id}/firewall"),
            Some(json!({
                "rules": [{ "protocol": "udp", "port": 51820 }],
                "ssh_sources": ["198.51.100.0/24"],
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{fw}");
    assert_eq!(fw["applied"], json!(["provider", "host"]));
    assert_eq!(fw["ssh_sources"], json!(["198.51.100.0/24"]));
    assert_eq!(
        fake.log().last().unwrap(),
        &format!("rules i-edge-1 {ssh_port},51820")
    );
    let (_, fw) = api
        .admin("GET", &format!("/cloud/servers/{id}/firewall"), None)
        .await;
    assert_eq!(fw["rules"][0]["port"], 51820);
    let (status, _) = api
        .admin(
            "PUT",
            &format!("/cloud/servers/{id}/firewall"),
            Some(json!({ "rules": [{ "protocol": "udp", "port": 0 }] })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // The provider can't go while it has servers; the server goes with its node.
    let (status, _) = api
        .admin("DELETE", &format!("/cloud/providers/{provider_id}"), None)
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, deleting) = api
        .admin("DELETE", &format!("/cloud/servers/{id}"), None)
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{deleting}");
    assert_eq!(deleting["status"], "deleting");
    let (_, nodes) = api.admin("GET", "/nodes", None).await;
    assert_eq!(nodes, json!([]));
    wait_for(&api, &id, |status, _| status == StatusCode::NOT_FOUND).await;
    assert_eq!(
        fake.log()
            .iter()
            .filter(|l| l.starts_with("delete "))
            .count(),
        2
    );
    let (status, _) = api
        .admin("DELETE", &format!("/cloud/providers/{provider_id}"), None)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn cloud_servers_without_a_node_and_for_admins_only() {
    let dir = tempfile::tempdir().unwrap();
    let fake = FakeProviders::default();
    let api = api_with(dir.path(), fake.clone());
    let (_, provider) = api
        .admin("POST", "/cloud/providers", Some(oracle_provider("oci")))
        .await;
    let provider_id = provider["id"].as_str().unwrap();

    let (_, alice) = api.create_account(json!({ "name": "alice" })).await;
    let alice_key = alice["key"].as_str().unwrap();
    for (method, path) in [("GET", "/cloud/providers"), ("GET", "/cloud/servers")] {
        let (status, _) = api.call(method, path, Some(alice_key), None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
    }

    let (status, created) = api
        .admin(
            "POST",
            "/cloud/servers",
            Some(json!({
                "provider": provider_id, "name": "plain",
                "machine": { "name": "VM.Standard2.1" },
                "user": "ops", "ssh_port": 40022, "add_node": false,
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["server"]["id"].as_str().unwrap().to_string();
    assert_eq!(fake.log(), vec!["create plain VM.Standard2.1 rules=1"]);
    // Only the user's key gets in.
    let user_data = fake.user_data.lock().unwrap().clone();
    assert_eq!(
        user_data
            .lines()
            .filter(|l| l.starts_with("ssh-ed25519 "))
            .count(),
        1
    );
    assert!(user_data.contains("ADMIN_USER='ops'"));
    // Without a node the key isn't kept.
    let plain_key = created["ssh_private_key"].as_str().unwrap();
    assert!(!std::fs::read_to_string(dir.path().join("data/state.json"))
        .unwrap()
        .contains(plain_key.lines().nth(1).unwrap()));

    let server = wait_for(&api, &id, |_, s| s["status"] == "ready").await;
    assert_eq!(server["verified"], false);
    assert!(server.get("node").is_none());
    assert_eq!(server["host_key"], FAKE_HOST_KEY);
    let (_, nodes) = api.admin("GET", "/nodes", None).await;
    assert_eq!(nodes, json!([]));
    // Without a node only the provider's rules change.
    let (_, fw) = api
        .admin(
            "PUT",
            &format!("/cloud/servers/{id}/firewall"),
            Some(json!({ "rules": [] })),
        )
        .await;
    assert_eq!(fw["applied"], json!(["provider"]));

    // Forgetting leaves it at the provider.
    let (status, _) = api
        .admin("DELETE", &format!("/cloud/servers/{id}?forget=true"), None)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(!fake.log().iter().any(|l| l.starts_with("delete ")));
    let (status, _) = api
        .admin("GET", &format!("/cloud/servers/{id}"), None)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn servers_set_up_by_a_client_are_imported() {
    let dir = tempfile::tempdir().unwrap();
    let fake = FakeProviders::default();
    let api = api_with(dir.path(), fake.clone());
    let (_, provider) = api
        .admin("POST", "/cloud/providers", Some(oracle_provider("oci")))
        .await;
    let provider_id = provider["id"].as_str().unwrap();
    let (status, node) = api
        .create_node(json!({ "name": "self", "kind": "local" }))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{node}");
    let node_id = node["id"].as_str().unwrap();

    let import = |node: &str, data: Value| {
        json!({
            "provider": provider_id, "name": "vpn-server", "provider_data": data,
            "machine": { "name": "VM.Standard.E2.1.Micro" }, "public_ip": "203.0.113.50", "ssh_port": 40022, "user": "vpnadmin",
            "firewall": [{ "protocol": "tcp", "port": 8443 }], "node": node,
        })
    };
    let (status, _) = api
        .admin(
            "POST",
            "/cloud/servers/import",
            Some(import(node_id, json!(null))),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = api
        .admin(
            "POST",
            "/cloud/servers/import",
            Some(import("nope", json!({ "instance": "i-self" }))),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, server) = api
        .admin(
            "POST",
            "/cloud/servers/import",
            Some(import(node_id, json!({ "instance": "i-self" }))),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{server}");
    assert_eq!(server["status"], "ready");
    assert_eq!(server["node"], node_id);
    let id = server["id"].as_str().unwrap();
    let (status, _) = api
        .admin(
            "POST",
            "/cloud/servers/import",
            Some(import(node_id, json!({ "instance": "i-2" }))),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Its firewall is managed like any other's, on the machine and at the provider.
    let (status, fw) = api
        .admin(
            "PUT",
            &format!("/cloud/servers/{id}/firewall"),
            Some(json!({ "rules": [
                { "protocol": "tcp", "port": 8443 }, { "protocol": "tcp", "port": 443 }
            ] })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{fw}");
    assert_eq!(fw["applied"], json!(["provider", "host"]));
    assert!(
        fake.log().iter().any(|l| l.starts_with("rules i-self")),
        "{:?}",
        fake.log()
    );

    // The server can't delete the machine it runs on; forgetting keeps the node.
    let (status, _) = api
        .admin("DELETE", &format!("/cloud/servers/{id}"), None)
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _) = api
        .admin("DELETE", &format!("/cloud/servers/{id}?forget=true"), None)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, nodes) = api.admin("GET", "/nodes", None).await;
    assert_eq!(nodes.as_array().unwrap().len(), 1);
    assert!(!fake.log().iter().any(|l| l.starts_with("delete ")));
}

fn dns_logged(fake: &FakeProviders) -> Vec<String> {
    fake.log()
        .into_iter()
        .filter(|l| l.starts_with("dns "))
        .collect()
}

/// Wait until `fake` logged `entry`.
async fn wait_logged(fake: &FakeProviders, entry: &str) {
    for _ in 0..400 {
        if fake.log().iter().any(|l| l == entry) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("never logged {entry:?}: {:?}", fake.log());
}

/// Wait until the server's DNS provider can be removed: its queued records are deleted.
async fn remove_dns_provider(api: &Api) {
    for _ in 0..400 {
        let (status, _) = api.admin("DELETE", "/dns/provider", None).await;
        if status == StatusCode::NO_CONTENT {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the DNS provider could not be removed");
}

#[tokio::test]
async fn the_dns_provider_is_one_per_server() {
    let dir = tempfile::tempdir().unwrap();
    let api = api(dir.path());
    let state_file = dir.path().join("data/state.json");
    let (status, none) = api.admin("GET", "/dns/provider", None).await;
    assert_eq!((status, none), (StatusCode::OK, Value::Null));
    let (status, _) = api.admin("DELETE", "/dns/provider", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, body) = api
        .admin(
            "PUT",
            "/dns/provider",
            Some(json!({ "kind": "namecheap", "api_user": "me", "api_key": "k", "client_ip": "nope" })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    // Secrets are kept, never shown.
    let (status, cf) = api
        .admin(
            "PUT",
            "/dns/provider",
            Some(json!({ "kind": "cloudflare", "api_token": "cf-secret-token" })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{cf}");
    assert_eq!(cf["config"]["kind"], "cloudflare");
    assert!(cf["config"].get("api_token").is_none());
    assert_eq!(cf["records"], 0);
    let zone = "0123456789abcdef0123456789abcdef";
    let (status, cf) = api
        .admin(
            "PUT",
            "/dns/provider",
            Some(json!({ "kind": "cloudflare", "zone_id": zone })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{cf}");
    assert_eq!(cf["config"]["zone_id"], zone);
    assert!(std::fs::read_to_string(&state_file)
        .unwrap()
        .contains("cf-secret-token"));
    let (_, shown) = api.admin("GET", "/dns/provider", None).await;
    assert_eq!(shown, cf);

    // While a record is there, the provider can neither go nor switch to another kind.
    let (status, node) = api
        .create_node(json!({
            "name": "vps", "kind": "ssh", "host": "203.0.113.10",
            "auth": { "type": "password", "password": "hunter2" },
            "dns": { "name": "vpn.example.com" },
        }))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{node}");
    let node = node["id"].as_str().unwrap().to_string();
    let namecheap = json!({ "kind": "namecheap", "api_user": "me", "api_key": "k", "client_ip": "203.0.113.1" });
    let (status, _) = api
        .admin("PUT", "/dns/provider", Some(namecheap.clone()))
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _) = api.admin("DELETE", "/dns/provider", None).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (_, shown) = api.admin("GET", "/dns/provider", None).await;
    assert_eq!(shown["records"], 1);

    let (status, _) = api.admin("DELETE", &format!("/nodes/{node}"), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    // Once its record is deleted, another provider may take its place.
    for _ in 0..400 {
        let (status, _) = api
            .admin("PUT", "/dns/provider", Some(namecheap.clone()))
            .await;
        if status == StatusCode::OK {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let (_, shown) = api.admin("GET", "/dns/provider", None).await;
    assert_eq!(shown["config"]["kind"], "namecheap");
    assert!(!std::fs::read_to_string(&state_file)
        .unwrap()
        .contains("cf-secret-token"));
    remove_dns_provider(&api).await;

    // Others don't see it.
    let (_, alice) = api.create_account(json!({ "name": "alice" })).await;
    let (status, _) = api
        .call("GET", "/dns/provider", alice["key"].as_str(), None)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn dns_records_follow_nodes() {
    let dir = tempfile::tempdir().unwrap();
    let fake = FakeProviders::default();
    let api = api_with(dir.path(), fake.clone());
    let ssh_node = |name: &str, host: &str, dns: Value| {
        json!({
            "name": name, "kind": "ssh", "host": host,
            "auth": { "type": "password", "password": "hunter2" },
            "dns": dns,
        })
    };
    let node_count = async || {
        let (_, nodes) = api.admin("GET", "/nodes", None).await;
        nodes.as_array().unwrap().len()
    };

    // Without a provider, nothing is added.
    let (status, body) = api
        .create_node(ssh_node(
            "vps",
            "203.0.113.10",
            json!({ "name": "vpn.example.com" }),
        ))
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(node_count().await, 0);
    api.admin(
        "PUT",
        "/dns/provider",
        Some(json!({ "kind": "cloudflare", "api_token": "t" })),
    )
    .await;

    // Bad records never reach the provider, and add no node.
    for (host, dns) in [
        ("203.0.113.10", json!({ "name": "localhost" })),
        (
            "203.0.113.10",
            json!({ "name": "vpn.example.com", "ttl": 1 }),
        ),
        (
            "203.0.113.10",
            json!({ "name": "vpn.example.com", "ip": "nope" }),
        ),
        ("2001:db8::1", json!({ "name": "vpn.example.com" })),
    ] {
        let (status, body) = api.create_node(ssh_node("vps", host, dns.clone())).await;
        assert!(status.is_client_error(), "{dns}: {body}");
    }
    assert_eq!(node_count().await, 0);
    assert!(fake.log().is_empty());

    // The record points at the node's address, and links name it.
    let (status, node) = api
        .create_node(ssh_node(
            "vps",
            "203.0.113.10",
            json!({ "name": "VPN.Example.com." }),
        ))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{node}");
    assert_eq!(node["dns"]["name"], "vpn.example.com");
    assert_eq!(node["dns"]["ip"], "203.0.113.10");
    assert_eq!(
        dns_logged(&fake),
        ["dns set vpn.example.com 203.0.113.10 300"]
    );
    let node = node["id"].as_str().unwrap().to_string();
    let (_, protocol) = api
        .install(&node, xray_install(dir.path().join("vps.json")))
        .await;
    let admin_id = api.admin_id().await;
    let (status, user) = api
        .add_user(
            &api.admin_key,
            &admin_id,
            &node,
            protocol["id"].as_str().unwrap(),
            json!({ "protocol": "xray", "user": "carol" }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{user}");
    assert_eq!(user["config"]["address"], "vpn.example.com");
    // Non-admins don't see it.
    let (_, alice) = api
        .create_account(json!({ "name": "alice", "nodes": [node] }))
        .await;
    let (_, nodes) = api.call("GET", "/nodes", alice["key"].as_str(), None).await;
    assert!(nodes[0].get("dns").is_none(), "{nodes}");

    // A name has one record.
    let (status, _) = api
        .create_node(ssh_node(
            "other",
            "203.0.113.11",
            json!({ "name": "vpn.example.com" }),
        ))
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    // Records change on their own endpoint.
    let (status, _) = api
        .admin(
            "PUT",
            &format!("/nodes/{node}"),
            Some(ssh_node(
                "vps",
                "203.0.113.10",
                json!({ "name": "x.example.com" }),
            )),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // A record the provider refuses leaves the node added, with the error; links keep the
    // host.
    let (status, refused) = api
        .create_node(ssh_node(
            "other",
            "203.0.113.11",
            json!({ "name": "a.refused.example" }),
        ))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{refused}");
    assert!(refused["dns"].get("ip").is_none());
    assert_eq!(refused["dns"]["error"], "no such zone");
    let other = refused["id"].as_str().unwrap().to_string();
    // Setting it again tries again; a refusal changes nothing.
    let (status, _) = api
        .admin(
            "PUT",
            &format!("/nodes/{other}/dns"),
            Some(json!({ "name": "b.refused.example" })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    let (status, fixed) = api
        .admin(
            "PUT",
            &format!("/nodes/{other}/dns"),
            Some(json!({ "name": "other.example.com", "ttl": 120 })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{fixed}");
    assert_eq!(fixed["dns"]["ip"], "203.0.113.11");
    assert!(fixed["dns"].get("error").is_none());
    assert!(fake
        .log()
        .contains(&"dns set other.example.com 203.0.113.11 120".to_string()));

    // The vpn-server machine has no address of its own here: the record needs one.
    let local = |dns: Value| json!({ "name": "here", "kind": "local", "dns": dns });
    let (status, _) = api
        .create_node(local(json!({ "name": "here.example.com" })))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, here) = api
        .create_node(local(
            json!({ "name": "here.example.com", "ip": "198.51.100.7" }),
        ))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{here}");
    assert_eq!(here["dns"]["ip"], "198.51.100.7");

    // Another name replaces the record: the old one goes.
    let (status, renamed) = api
        .admin(
            "PUT",
            &format!("/nodes/{node}/dns"),
            Some(json!({ "name": "edge.example.com" })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{renamed}");
    assert_eq!(renamed["dns"]["name"], "edge.example.com");
    wait_logged(&fake, "dns delete vpn.example.com 203.0.113.10").await;

    // Deleting it deletes it.
    let (status, _) = api
        .admin("DELETE", &format!("/nodes/{node}/dns"), None)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(
        fake.log().last().unwrap(),
        "dns delete edge.example.com 203.0.113.10"
    );
    let (status, _) = api
        .admin("DELETE", &format!("/nodes/{node}/dns"), None)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Removing a node deletes its record.
    let (status, _) = api.admin("DELETE", &format!("/nodes/{other}"), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    wait_logged(&fake, "dns delete other.example.com 203.0.113.11").await;
    let here = here["id"].as_str().unwrap().to_string();
    api.admin("DELETE", &format!("/nodes/{here}"), None).await;
    wait_logged(&fake, "dns delete here.example.com 198.51.100.7").await;
    remove_dns_provider(&api).await;
}

#[tokio::test]
async fn dns_records_follow_cloud_servers() {
    let dir = tempfile::tempdir().unwrap();
    let fake = FakeProviders::default();
    let api = api_with(dir.path(), fake.clone());
    let (_, provider) = api
        .admin("POST", "/cloud/providers", Some(oracle_provider("oci")))
        .await;
    let provider_id = provider["id"].as_str().unwrap().to_string();
    api.admin(
        "PUT",
        "/dns/provider",
        Some(json!({ "kind": "cloudflare", "api_token": "t" })),
    )
    .await;

    // Bad records never reach a provider.
    for dns in [
        json!({ "name": "localhost" }),
        json!({ "name": "vpn.example.com", "ttl": 1 }),
        json!({ "name": "vpn.example.com", "ip": "198.51.100.7" }),
    ] {
        let (status, body) = api
            .admin(
                "POST",
                "/cloud/servers",
                Some(json!({
                    "provider": provider_id, "name": "edge", "dns": dns,
                    "machine": { "name": "VM.Standard.E2.1.Micro" },
                })),
            )
            .await;
        assert!(status.is_client_error(), "{dns}: {body}");
    }
    assert!(fake.log().is_empty());

    // The record is made once the server has its address, and moves to its node.
    let (status, created) = api
        .admin(
            "POST",
            "/cloud/servers",
            Some(json!({
                "provider": provider_id, "name": "edge",
                "machine": { "name": "VM.Standard.E2.1.Micro" },
                "dns": { "name": "VPN.Example.com." },
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    // (The fake provider is quick: the record may have moved to the node already.)
    let id = created["server"]["id"].as_str().unwrap().to_string();
    let server = wait_for(&api, &id, |_, s| s["status"] == "ready").await;
    assert!(server.get("dns").is_none(), "{server}");
    let node = server["node"].as_str().unwrap().to_string();
    let (_, nodes) = api.admin("GET", "/nodes", None).await;
    assert_eq!(nodes[0]["dns"]["name"], "vpn.example.com", "{nodes}");
    assert_eq!(nodes[0]["dns"]["ip"], FAKE_IP);
    assert_eq!(
        dns_logged(&fake),
        vec![format!("dns set vpn.example.com {FAKE_IP} 300")]
    );
    // The node has it now.
    let (status, _) = api
        .admin(
            "PUT",
            &format!("/cloud/servers/{id}/dns"),
            Some(json!({ "name": "edge.example.com" })),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, renamed) = api
        .admin(
            "PUT",
            &format!("/nodes/{node}/dns"),
            Some(json!({ "name": "edge.example.com", "ttl": 120 })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{renamed}");
    wait_logged(&fake, &format!("dns delete vpn.example.com {FAKE_IP}")).await;
    assert!(fake
        .log()
        .contains(&format!("dns set edge.example.com {FAKE_IP} 120")));

    // Removing the node deletes the record; the server stays.
    let (status, _) = api.admin("DELETE", &format!("/nodes/{node}"), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    wait_logged(&fake, &format!("dns delete edge.example.com {FAKE_IP}")).await;
    let (_, server) = api
        .admin("GET", &format!("/cloud/servers/{id}"), None)
        .await;
    assert!(
        server.get("dns").is_none() && server.get("node").is_none(),
        "{server}"
    );

    // A server that is no node has its own: made at once, and deleted when asked.
    let (status, server) = api
        .admin(
            "PUT",
            &format!("/cloud/servers/{id}/dns"),
            Some(json!({ "name": "vpn.example.com" })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{server}");
    assert_eq!(server["dns"]["ip"], FAKE_IP);
    // A provider that refuses changes nothing.
    let (status, body) = api
        .admin(
            "PUT",
            &format!("/cloud/servers/{id}/dns"),
            Some(json!({ "name": "a.refused.example" })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    let (status, _) = api
        .admin("DELETE", &format!("/cloud/servers/{id}/dns"), None)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(
        fake.log().last().unwrap(),
        &format!("dns delete vpn.example.com {FAKE_IP}")
    );
    let (status, _) = api
        .admin("DELETE", &format!("/cloud/servers/{id}/dns"), None)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Deleting the server deletes its record too.
    api.admin(
        "PUT",
        &format!("/cloud/servers/{id}/dns"),
        Some(json!({ "name": "last.example.com" })),
    )
    .await;
    let (status, _) = api
        .admin("DELETE", &format!("/cloud/servers/{id}"), None)
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    wait_logged(&fake, &format!("dns delete last.example.com {FAKE_IP}")).await;
    wait_for(&api, &id, |status, _| status == StatusCode::NOT_FOUND).await;
    remove_dns_provider(&api).await;
}

#[tokio::test]
async fn the_server_moves_to_another_machine() {
    let dir = tempfile::tempdir().unwrap();
    let old = api(&dir.path().join("old"));
    let new = api(&dir.path().join("new"));

    // The old server manages its own machine and another one, with a subscriber.
    let (status, local) = old
        .create_node(json!({ "name": "self", "kind": "local", "public_host": "203.0.113.10" }))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{local}");
    let local = local["id"].as_str().unwrap().to_string();
    let (node, protocol) = node_with_xray(&old, dir.path(), "203.0.113.20").await;
    let (_, alice) = old
        .create_account(json!({ "name": "alice", "nodes": [node] }))
        .await;
    let alice_key = alice["key"].as_str().unwrap().to_string();
    let alice_id = alice["account"]["id"].as_str().unwrap().to_string();
    let (status, sub) = old
        .add_user(
            &alice_key,
            &alice_id,
            &node,
            &protocol,
            json!({ "protocol": "xray", "user": "" }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{sub}");
    let (_, me) = old.call("GET", "/me", Some(&alice_key), None).await;
    let sub_path = me["account"]["subscription_path"]
        .as_str()
        .unwrap()
        .to_string();
    let (_, links) = old.raw("GET", &sub_path, None, None).await;
    assert!(me["server"]["migration"].is_null());

    // Only admins export; exporting freezes the old server, which still answers reads.
    let (status, _) = old
        .call("POST", "/migration/export", Some(&alice_key), None)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, bundle) = old.admin("POST", "/migration/export", None).await;
    assert_eq!(status, StatusCode::OK, "{bundle}");
    assert_eq!(bundle["format"], 1);
    assert!(bundle.to_string().contains("hunter2"), "secrets go along");
    let (status, err) = old.create_account(json!({ "name": "bob" })).await;
    assert_eq!(
        (status, err["error"].as_str()),
        (StatusCode::CONFLICT, Some("moved"))
    );
    let (status, _) = old
        .call(
            "DELETE",
            &format!("/users/{}", sub["id"].as_str().unwrap()),
            Some(&alice_key),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, nodes) = old.admin("GET", "/nodes", None).await;
    assert_eq!(
        (status, nodes.as_array().unwrap().len()),
        (StatusCode::OK, 2)
    );
    let (_, me) = old.admin("GET", "/me", None).await;
    assert_eq!(me["server"]["migration"]["state"], "migrating");
    assert_eq!(old.raw("GET", &sub_path, None, None).await.1, links);
    // Exporting again gives the same.
    let (_, again) = old.admin("POST", "/migration/export", None).await;
    assert_eq!(again["state"], bundle["state"]);

    // The new server needs to know what becomes of the old machine.
    let import = |local_node: Value, replace: bool| json!({ "bundle": bundle.clone(), "local_node": local_node, "replace": replace });
    let (status, err) = new
        .admin(
            "POST",
            "/migration/import",
            Some(json!({ "bundle": bundle.clone() })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{err}");
    let mut newer = bundle.clone();
    newer["version"] = json!("999.0.0");
    let (status, _) = new
        .admin(
            "POST",
            "/migration/import",
            Some(json!({ "bundle": newer, "local_node": { "mode": "forget" } })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let ssh = json!({
        "mode": "ssh", "host": "203.0.113.10", "port": 2222,
        "auth": { "type": "password", "password": "old-machine" }
    });
    let (status, imported) = new
        .admin(
            "POST",
            "/migration/import",
            Some(import(ssh.clone(), false)),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{imported}");
    assert_eq!(
        (
            imported["accounts"].as_u64(),
            imported["nodes"].as_u64(),
            imported["users"].as_u64()
        ),
        (Some(2), Some(2), Some(1))
    );
    assert_eq!(imported["notes"].as_array().unwrap().len(), 1, "{imported}");

    // The old keys and subscription URLs work there; the new server's own key doesn't.
    let (status, _) = new.admin("GET", "/me", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, me) = new.call("GET", "/me", Some(&old.admin_key), None).await;
    assert_eq!(status, StatusCode::OK, "{me}");
    assert!(me["server"]["migration"].is_null());
    let (status, _) = new.call("GET", "/me", Some(&alice_key), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(new.raw("GET", &sub_path, None, None).await.1, links);
    let (_, nodes) = new.call("GET", "/nodes", Some(&old.admin_key), None).await;
    let moved = nodes
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == local.as_str())
        .unwrap();
    assert_eq!(moved["connection"]["kind"], "ssh");
    assert_eq!(moved["connection"]["port"], 2222);
    // ... and it manages everything again.
    let (status, _) = new
        .call(
            "POST",
            "/accounts",
            Some(&old.admin_key),
            Some(json!({ "name": "bob" })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    // Importing again would replace that: only when asked.
    let again = |body| {
        new.call(
            "POST",
            "/migration/import",
            Some(&old.admin_key),
            Some(body),
        )
    };
    let (status, _) = again(import(json!({ "mode": "forget" }), false)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, imported) = again(import(json!({ "mode": "forget" }), true)).await;
    assert_eq!(status, StatusCode::OK, "{imported}");
    assert_eq!(
        (imported["nodes"].as_u64(), imported["accounts"].as_u64()),
        (Some(1), Some(2))
    );

    // The old server records where it went, and can be unfrozen.
    let (status, _) = old
        .admin(
            "POST",
            "/migration/complete",
            Some(json!({ "moved_to": "not a url" })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, done) = old
        .admin(
            "POST",
            "/migration/complete",
            Some(json!({ "moved_to": "https://203.0.113.30:8443" })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{done}");
    let (_, me) = old.call("GET", "/me", Some(&alice_key), None).await;
    assert_eq!(me["server"]["migration"]["state"], "moved");
    assert_eq!(
        me["server"]["migration"]["moved_to"],
        "https://203.0.113.30:8443"
    );
    // A moving server takes no imports itself.
    let (status, _) = old
        .admin(
            "POST",
            "/migration/import",
            Some(import(json!({ "mode": "forget" }), true)),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _) = old.admin("POST", "/migration/cancel", None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = old.create_account(json!({ "name": "bob" })).await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = old
        .admin(
            "POST",
            "/migration/complete",
            Some(json!({ "moved_to": "https://203.0.113.30:8443" })),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "only after an export");
}

#[tokio::test]
async fn a_moved_server_clears_itself_off_its_machine() {
    let dir = tempfile::tempdir().unwrap();
    let old = api(dir.path());
    let (_, local) = old
        .create_node(json!({ "name": "self", "kind": "local", "public_host": "203.0.113.10" }))
        .await;
    let local = local["id"].as_str().unwrap().to_string();
    let (status, protocol) = old
        .install(&local, xray_install(dir.path().join("self.json")))
        .await;
    assert_eq!(status, StatusCode::OK, "{protocol}");
    let uninstall = |protocols: bool| {
        old.admin(
            "POST",
            "/migration/uninstall",
            Some(json!({ "protocols": protocols })),
        )
    };

    // Only once it moved away.
    let (status, _) = uninstall(true).await;
    assert_eq!(status, StatusCode::CONFLICT);
    old.admin("POST", "/migration/export", None).await;
    let (status, _) = uninstall(true).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _) = old
        .admin(
            "POST",
            "/migration/complete",
            Some(json!({ "moved_to": "https://203.0.113.30:8443" })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    // A machine where it can't remove itself says so; its protocols are gone by then.
    *old.removal.refuse.lock().unwrap() = true;
    let (status, err) = uninstall(true).await;
    assert_eq!(status, StatusCode::CONFLICT, "{err}");
    assert_eq!(err["message"], "not a systemd service");
    let (_, nodes) = old.admin("GET", "/nodes", None).await;
    assert_eq!(nodes[0]["protocols"], json!([]));

    *old.removal.refuse.lock().unwrap() = false;
    let (status, done) = uninstall(false).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{done}");
    assert_eq!(done["report"], json!([]));
    let removed = old.removal.removed.lock().unwrap().clone();
    assert_eq!(removed, [dir.path().join("data")]);
    assert_eq!(
        done["removing"][0],
        dir.path().join("data").display().to_string()
    );
}

#[tokio::test]
async fn uninstalling_a_moved_server_removes_its_protocols_first() {
    let dir = tempfile::tempdir().unwrap();
    let old = api(dir.path());
    let (_, local) = old
        .create_node(json!({ "name": "self", "kind": "local" }))
        .await;
    let local = local["id"].as_str().unwrap().to_string();
    old.install(&local, xray_install(dir.path().join("self.json")))
        .await;
    old.admin("POST", "/migration/export", None).await;
    old.admin(
        "POST",
        "/migration/complete",
        Some(json!({ "moved_to": "https://203.0.113.30:8443" })),
    )
    .await;
    let (status, done) = old
        .admin(
            "POST",
            "/migration/uninstall",
            Some(json!({ "protocols": true })),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{done}");
    let (_, nodes) = old.admin("GET", "/nodes", None).await;
    assert_eq!(nodes[0]["protocols"], json!([]));
    assert_eq!(old.removal.removed.lock().unwrap().len(), 1);
}

/// Waits until `done` holds, for a few seconds.
async fn eventually(what: &str, done: impl Fn() -> bool) {
    for _ in 0..100 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

#[tokio::test]
async fn the_server_updates_itself() {
    let dir = tempfile::tempdir().unwrap();
    let api = api(dir.path());
    let own = env!("CARGO_PKG_VERSION");
    let fake = api.updater.clone();

    let (status, update) = api.admin("GET", "/server/update", None).await;
    assert_eq!(status, StatusCode::OK, "{update}");
    assert_eq!(update["version"], own);
    assert_eq!(update["auto"], false);
    assert_eq!(update["available"], false);
    assert!(update.get("latest").is_none(), "nothing checked yet");
    let cores = update["cores"].as_array().unwrap();
    assert_eq!(cores.len(), crate::cores::SERVER_CORES.len());
    assert!(cores
        .iter()
        .all(|c| c.get("latest").is_none() && c["available"] == false));

    let (_, alice) = api
        .create_account(json!({ "name": "alice", "admin": false }))
        .await;
    let alice_key = alice["key"].as_str().unwrap();
    for (method, path) in [
        ("GET", "/server/update"),
        ("POST", "/server/update"),
        ("POST", "/server/update/check"),
    ] {
        let (status, _) = api.call(method, path, Some(alice_key), None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {path}");
    }

    // Up to date: nothing to install.
    let (status, checked) = api.admin("POST", "/server/update/check", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(checked["latest"], format!("v{own}"));
    assert_eq!(checked["available"], false);
    assert!(checked["checked"].as_u64().is_some());
    let core = |name: &str| {
        checked["cores"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == name)
            .unwrap()
            .clone()
    };
    assert_eq!(core("Xray")["latest"], "v99.1.0");
    assert_eq!(core("Xray")["available"], true);
    assert_eq!(core("sing-box-extended")["available"], false);
    assert!(core("NaiveProxy").get("latest").is_none());
    assert!(checked["cores_error"]
        .as_str()
        .unwrap()
        .contains("NaiveProxy: HTTP 403"));
    let (status, body) = api.admin("POST", "/server/update", None).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");

    // A new release whose download fails: reported, nothing restarts.
    *fake.latest.lock().unwrap() = "v99.0.0".into();
    *fake.fail_install.lock().unwrap() = true;
    let (status, body) = api.admin("POST", "/server/update", None).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    let (_, update) = api.admin("GET", "/server/update", None).await;
    assert_eq!(update["available"], true);
    assert!(update["error"]
        .as_str()
        .unwrap()
        .contains("SHA-256 mismatch"));
    assert!(update.get("updating").is_none());

    // Installed, then restarted into.
    *fake.fail_install.lock().unwrap() = false;
    let (status, started) = api.admin("POST", "/server/update", Some(json!({}))).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{started}");
    assert_eq!(started, json!({ "from": own, "to": "v99.0.0" }));
    assert_eq!(*fake.installed.lock().unwrap(), ["v99.0.0"]);
    eventually("the restart", || *fake.restarts.lock().unwrap() == 1).await;

    // Any release on request, older ones too; not just anything.
    let (status, body) = api
        .admin(
            "POST",
            "/server/update",
            Some(json!({ "tag": "v1;reboot" })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, _) = api
        .admin("POST", "/server/update", Some(json!({ "tag": "v0.0.1" })))
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    eventually("the second restart", || *fake.restarts.lock().unwrap() == 2).await;

    // Auto-update is kept in the state, and turning it on looks for a release at once.
    let (status, update) = api
        .admin("PUT", "/server/update", Some(json!({ "auto": true })))
        .await;
    assert_eq!(status, StatusCode::OK, "{update}");
    assert_eq!(update["auto"], true);
    assert_eq!(
        read_json(dir.path().join("data/state.json"))["auto_update"],
        true
    );
    eventually("the automatic update", || {
        fake.installed.lock().unwrap().len() == 3 && *fake.restarts.lock().unwrap() == 3
    })
    .await;
    assert_eq!(fake.installed.lock().unwrap()[2], "v99.0.0");
    let (_, update) = api
        .admin("PUT", "/server/update", Some(json!({ "auto": false })))
        .await;
    assert_eq!(update["auto"], false);
    assert!(read_json(dir.path().join("data/state.json"))
        .get("auto_update")
        .is_none());
}

#[tokio::test]
async fn the_nodes_are_looked_after() {
    let dir = tempfile::tempdir().unwrap();
    let api = api(dir.path());
    let (node, _) = node_with_xray(&api, dir.path(), "203.0.113.10").await;

    let (_, update) = api.admin("GET", "/server/update", None).await;
    assert!(update.get("nodes").is_none(), "no round yet: {update}");

    let (_, alice) = api
        .create_account(json!({ "name": "alice", "admin": false }))
        .await;
    let (status, _) = api
        .call("POST", "/server/maintenance", alice["key"].as_str(), None)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, started) = api.admin("POST", "/server/maintenance", None).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{started}");
    assert_eq!(started, json!({ "nodes": 1 }));

    // The fake node is current: the round finds nothing to do, and says when it looked.
    let mut update = Value::Null;
    for _ in 0..100 {
        update = api.admin("GET", "/server/update", None).await.1;
        if update.get("maintaining").is_none() && update.get("nodes").is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let nodes = update["nodes"].as_array().expect("the round's report");
    assert_eq!(nodes.len(), 1, "{update}");
    assert_eq!(nodes[0]["node"], node.as_str());
    assert_eq!(nodes[0]["name"], "vps");
    assert!(nodes[0]["checked"].as_u64().is_some());
    assert!(nodes[0].get("error").is_none(), "{update}");
    assert!(nodes[0].get("done").is_none(), "{update}");
}

// ---- split routing --------------------------------------------------------------------------

/// A node called `name` at `host` with `protocol` installed from the example `config`; its
/// node and protocol ids.
async fn node_with(
    api: &Api,
    dir: &Path,
    name: &str,
    host: &str,
    protocol: &str,
    config: &str,
) -> (String, String) {
    let (status, node) = api
        .create_node(json!({
            "name": name, "kind": "ssh", "host": host,
            "auth": { "type": "password", "password": "hunter2" }
        }))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{node}");
    let node_id = node["id"].as_str().unwrap().to_string();
    let backend = if protocol == "xray" {
        "xray"
    } else {
        "sing-box"
    };
    let install = json!({
        "config_path": dir.join(format!("{name}.json")),
        "install": { "protocol": protocol, "config": read_json(example_config(&format!("{backend}/{config}"))) }
    });
    let (status, installed) = api.install(&node_id, install).await;
    assert_eq!(status, StatusCode::OK, "{installed}");
    (node_id, installed["id"].as_str().unwrap().to_string())
}

/// Set a node's country by hand.
async fn set_country(api: &Api, node: &str, name: &str, host: &str, country: Value) -> Value {
    let (status, view) = api
        .admin(
            "PUT",
            &format!("/nodes/{node}"),
            Some(json!({ "name": name, "kind": "ssh", "host": host, "country": country })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{view}");
    view
}

/// The routings once `done` holds for them.
async fn routings_when(api: &Api, what: &str, done: impl Fn(&Value) -> bool) -> Value {
    for _ in 0..100 {
        let (_, routings) = api.admin("GET", "/routings", None).await;
        if done(&routings) {
            return routings;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out waiting for {what}");
}

fn outbound<'a>(config: &'a Value, tag: &str) -> Option<&'a Value> {
    config["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["tag"] == tag)
}

#[tokio::test]
async fn nodes_have_a_country() {
    let dir = tempfile::tempdir().unwrap();
    let api = api(dir.path());
    let (node, _) = node_with_xray(&api, dir.path(), "203.0.113.10").await;

    let view = set_country(&api, &node, "vps", "203.0.113.10", json!("nl")).await;
    assert_eq!(view["country"], "NL");
    assert_eq!(view["country_override"], "NL");
    let (status, body) = api
        .admin(
            "PUT",
            &format!("/nodes/{node}"),
            Some(json!({ "name": "vps", "kind": "ssh", "host": "203.0.113.10", "country": "NLD" })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    // Left out, the country stays; null goes back to the detected one (none here).
    let (_, view) = api
        .admin(
            "PUT",
            &format!("/nodes/{node}"),
            Some(json!({ "name": "vps 2", "kind": "ssh", "host": "203.0.113.10" })),
        )
        .await;
    assert_eq!(view["country"], "NL");
    let view = set_country(&api, &node, "vps", "203.0.113.10", Value::Null).await;
    assert!(view.get("country").is_none());

    // Detected on the node itself; an override still wins.
    let (finn, _) = node_with_xray(&api, dir.path(), FINNISH_HOST).await;
    let (status, view) = api
        .admin("POST", &format!("/nodes/{finn}/detect-country"), None)
        .await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["detected_country"], "FI");
    assert_eq!(view["country"], "FI");
    let view = set_country(&api, &finn, "vps", FINNISH_HOST, json!("SE")).await;
    assert_eq!(view["country"], "SE");
    assert_eq!(view["detected_country"], "FI");
    // A node that can't tell: an error, nothing stored.
    let (status, _) = api
        .admin("POST", &format!("/nodes/{node}/detect-country"), None)
        .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);

    // State files from before countries existed still load.
    let state = dir.path().join("data/state.json");
    let mut old = read_json(&state);
    for n in old["nodes"].as_array_mut().unwrap() {
        n.as_object_mut().unwrap().remove("country");
        n.as_object_mut().unwrap().remove("detected_country");
    }
    std::fs::write(&state, old.to_string()).unwrap();
    let (status, nodes) = api.admin("GET", "/nodes", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(nodes[0].get("country").is_none());
}

#[tokio::test]
async fn split_routing_through_exit_nodes() {
    let dir = tempfile::tempdir().unwrap();
    let api = api(dir.path());
    let entry_path = dir.path().join("ru.json");
    let (ru, sb) = node_with(
        &api,
        dir.path(),
        "ru",
        "203.0.113.10",
        "singbox",
        "split-ru-multi.json",
    )
    .await;
    let (nl1, nl1_x) = node_with(
        &api,
        dir.path(),
        "nl1",
        "203.0.113.21",
        "xray",
        "vless-reality-vision.json",
    )
    .await;
    let (nl2, nl2_x) = node_with(
        &api,
        dir.path(),
        "nl2",
        "203.0.113.22",
        "xray",
        "vless-reality-grpc.json",
    )
    .await;
    let (de, de_sb) = node_with(
        &api,
        dir.path(),
        "de",
        "203.0.113.30",
        "singbox",
        "vless-reality-vision.json",
    )
    .await;
    set_country(&api, &nl1, "nl1", "203.0.113.21", json!("NL")).await;
    set_country(&api, &nl2, "nl2", "203.0.113.22", json!("NL")).await;
    set_country(&api, &de, "de", "203.0.113.30", json!("DE")).await;

    let path = format!("/nodes/{ru}/protocols/{sb}/routing");
    let spec = json!({
        "exits": [
            { "kind": "node", "node": nl1, "protocol": nl1_x },
            { "kind": "node", "node": nl2, "protocol": nl2_x },
            { "kind": "node", "node": de, "protocol": de_sb }
        ],
        "default": { "country": "de" },
        "services": [{ "geosite": ["openai"], "countries": ["US", "NL"] }]
    });
    let (status, routing) = api.admin("PUT", &path, Some(spec.clone())).await;
    assert_eq!(status, StatusCode::OK, "{routing}");
    assert_eq!(routing["final"], "exit-de");
    let tags: Vec<&str> = routing["exits"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["tag"].as_str().unwrap())
        .collect();
    assert_eq!(tags, ["exit-nl1", "exit-nl2", "exit-de"]);
    assert_eq!(routing["exits"][0]["country"], "NL");
    assert!(routing.get("error").is_none());

    // Each exit got a protocol user of no account, which the entry connects as.
    let (_, users) = api.admin("GET", "/users", None).await;
    let exit_users: Vec<&Value> = users
        .as_array()
        .unwrap()
        .iter()
        .filter(|u| u["name"] == "exit-ru")
        .collect();
    assert_eq!(exit_users.len(), 3);
    assert!(exit_users.iter().all(|u| u["account"].is_null()));
    let entry = read_json(&entry_path);
    let nl1_user = exit_users.iter().find(|u| u["node"] == nl1).unwrap();
    assert_eq!(
        outbound(&entry, "exit-nl1").unwrap()["uuid"],
        nl1_user["config"]["secret"]
    );
    assert_eq!(
        outbound(&entry, "exit-nl1").unwrap()["server"],
        "203.0.113.21"
    );
    assert_eq!(
        outbound(&entry, "exit-nl2").unwrap()["transport"]["type"],
        "grpc"
    );
    assert_eq!(
        outbound(&entry, "exit-country-nl").unwrap()["outbounds"],
        json!(["exit-nl1", "exit-nl2"])
    );
    assert_eq!(entry["route"]["final"], "exit-de");
    assert_eq!(entry["dns"]["servers"][1]["detour"], "exit-de");
    assert!(entry["route"]["rules"]
        .to_string()
        .contains("geosite-openai"));
    // The exit's config has the user.
    assert!(std::fs::read_to_string(dir.path().join("nl1.json"))
        .unwrap()
        .contains("exit-ru"));

    // Setting it again keeps the users and their secrets, and the entry as it is.
    let (status, again) = api.admin("PUT", &path, Some(spec.clone())).await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(again["exits"], routing["exits"]);
    assert_eq!(read_json(&entry_path), entry);

    // Reinstalling the entry puts the routing back in the same write.
    let reinstall = json!({
        "config_path": entry_path,
        "install": { "protocol": "singbox", "config": read_json(example_config("sing-box/split-ru-multi.json")) }
    });
    let (status, _) = api.install(&ru, reinstall).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(read_json(&entry_path)["outbounds"], entry["outbounds"]);

    // Reinstalling an exit keeps its user (and so the entry's outbound) and applies again.
    let (status, _) = api
        .install(&nl1, json!({
            "config_path": dir.path().join("nl1.json"),
            "install": { "protocol": "xray", "config": read_json(example_config("xray/vless-reality-vision.json")) }
        }))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(std::fs::read_to_string(dir.path().join("nl1.json"))
        .unwrap()
        .contains("exit-ru"));
    let routings = routings_when(&api, "the exit applied again", |r| {
        r[0].get("error").is_none()
    })
    .await;
    assert_eq!(routings[0]["exits"], routing["exits"]);
    assert_eq!(read_json(&entry_path)["outbounds"], entry["outbounds"]);

    // A country change moves the exit to another group.
    set_country(&api, &nl2, "nl2", "203.0.113.22", json!("FI")).await;
    routings_when(&api, "nl2 in Finland", |r| {
        r[0]["exits"][1]["country"] == "FI"
    })
    .await;
    let entry = read_json(&entry_path);
    assert!(outbound(&entry, "exit-country-nl").is_none());
    assert!(entry["route"]["rule_set"].to_string().contains("geoip-fi"));

    // Forgetting an exit node takes it out of the routing and off the entry.
    let (status, _) = api.admin("DELETE", &format!("/nodes/{nl2}"), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let routings = routings_when(&api, "nl2 gone", |r| {
        r[0]["exits"].as_array().unwrap().len() == 2
    })
    .await;
    assert_eq!(routings[0]["spec"]["exits"].as_array().unwrap().len(), 2);
    let entry = read_json(&entry_path);
    assert!(outbound(&entry, "exit-nl2").is_none());
    assert!(!entry.to_string().contains("geoip-fi"));

    // The default exit's protocol forgotten: the fastest exit instead.
    let (status, _) = api
        .admin("DELETE", &format!("/nodes/{de}/protocols/{de_sb}"), None)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let routings = routings_when(&api, "de gone", |r| r[0]["final"] == "exit-nl1").await;
    assert!(routings[0]["warnings"]
        .to_string()
        .contains("no exit is in DE"));
    assert_eq!(read_json(&entry_path)["route"]["final"], "exit-nl1");

    // Taking it off: the entry is back to its settings file, the exit users are gone.
    let (status, _) = api.admin("DELETE", &path, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let entry = read_json(&entry_path);
    assert!(entry.get("dns").is_none());
    assert!(!entry.to_string().contains("exit-"));
    let (_, users) = api.admin("GET", "/users", None).await;
    assert!(!users.to_string().contains("exit-ru"));
    assert!(!std::fs::read_to_string(dir.path().join("nl1.json"))
        .unwrap()
        .contains("exit-ru"));
    let (_, routings) = api.admin("GET", "/routings", None).await;
    assert_eq!(routings, json!([]));
}

/// The installer puts sing-box-extended on entries, which has XRAY's XHTTP transport.
#[tokio::test]
async fn split_routing_through_an_xhttp_exit() {
    let dir = tempfile::tempdir().unwrap();
    let api = api(dir.path());
    let (ru, sb) = node_with(
        &api,
        dir.path(),
        "ru",
        "203.0.113.10",
        "singbox",
        "split-ru-multi.json",
    )
    .await;
    let (nl, x) = node_with(
        &api,
        dir.path(),
        "nl",
        "203.0.113.21",
        "xray",
        "vless-reality-xhttp.json",
    )
    .await;
    set_country(&api, &nl, "nl", "203.0.113.21", json!("NL")).await;
    let path = format!("/nodes/{ru}/protocols/{sb}/routing");
    let spec = json!({ "exits": [{ "kind": "node", "node": nl, "protocol": x }] });
    let (status, routing) = api.admin("PUT", &path, Some(spec)).await;
    assert_eq!(status, StatusCode::OK, "{routing}");
    let entry = read_json(dir.path().join("ru.json"));
    let transport = &outbound(&entry, "exit-nl").unwrap()["transport"];
    assert_eq!(transport["type"], "xhttp", "{transport}");
    assert_eq!(transport["mode"], "stream-one", "{transport}");
}

#[tokio::test]
async fn split_routing_refuses_what_cant_work() {
    let dir = tempfile::tempdir().unwrap();
    let api = api(dir.path());
    let (ru, sb) = node_with(
        &api,
        dir.path(),
        "ru",
        "203.0.113.10",
        "singbox",
        "split-ru-multi.json",
    )
    .await;
    let (nl, x) = node_with(
        &api,
        dir.path(),
        "nl",
        "203.0.113.21",
        "xray",
        "vless-reality-xhttp.json",
    )
    .await;
    let path = format!("/nodes/{ru}/protocols/{sb}/routing");
    let exit = |node: &str, protocol: &str| json!({ "exits": [{ "kind": "node", "node": node, "protocol": protocol }] });

    // An xray entry, the entry as its own exit, unknown exits.
    let (status, _) = api
        .admin(
            "PUT",
            &format!("/nodes/{nl}/protocols/{x}/routing"),
            Some(exit(&ru, &sb)),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = api.admin("PUT", &path, Some(exit(&ru, &sb))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = api.admin("PUT", &path, Some(exit("nope", &x))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (_, users) = api.admin("GET", "/users", None).await;
    assert_eq!(users, json!([]));
    // Unknown fields are refused, as sing-box would.
    let (status, _) = api
        .admin("PUT", &path, Some(json!({ "exits": [], "exitz": [] })))
        .await;
    assert!(status.is_client_error());

    // Non-admins can't see or set routings.
    let (_, bob) = api.create_account(json!({ "name": "bob" })).await;
    let bob_key = bob["key"].as_str().unwrap();
    let (status, _) = api.call("GET", "/routings", Some(bob_key), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn split_routing_through_a_connector() {
    let dir = tempfile::tempdir().unwrap();
    let api = api(dir.path());
    let entry_path = dir.path().join("ru.json");
    let (ru, sb) = node_with(
        &api,
        dir.path(),
        "ru",
        "203.0.113.10",
        "singbox",
        "split-ru-multi.json",
    )
    .await;
    let (us, x) = node_with(&api, dir.path(), "us", "203.0.113.40", "xray", "relay.json").await;
    set_country(&api, &us, "us", "203.0.113.40", json!("US")).await;
    let (status, installed) = api
        .admin(
            "POST",
            "/connectors",
            Some(json!({
                "type": "socks5",
                "settings": { "id": "to-us", "port": 10800, "auth": { "user": "chain", "pass": "{{RANDOM_PASSWORD}}" } },
                "a": { "node": ru, "protocol": sb },
                "b": { "node": us, "protocol": x }
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{installed}");
    let (_, connectors) = api.admin("GET", "/connectors", None).await;
    let connector = connectors[0]["id"].as_str().unwrap().to_string();

    let path = format!("/nodes/{ru}/protocols/{sb}/routing");
    let (status, routing) = api
        .admin(
            "PUT",
            &path,
            Some(json!({
                "exits": [{ "kind": "connector", "connector": connector }],
                "default": { "connector": connector }
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{routing}");
    // Its country is that of the connector's other end.
    assert_eq!(routing["exits"][0]["country"], "US");
    assert_eq!(routing["final"], "exit-to-us");
    let entry = read_json(&entry_path);
    assert_eq!(
        outbound(&entry, "exit-to-us").unwrap(),
        &json!({ "type": "selector", "tag": "exit-to-us", "outbounds": ["connector-to-us-out"] })
    );
    assert!(outbound(&entry, "connector-to-us-out").is_some());

    // The connector installed again on the routed entry: the routing's default stays.
    let (status, again) = api
        .admin(
            "POST",
            "/connectors",
            Some(json!({
                "type": "socks5",
                "settings": { "id": "to-us", "port": 10800, "auth": { "user": "chain", "pass": "{{RANDOM_PASSWORD}}" } },
                "a": { "node": ru, "protocol": sb },
                "b": { "node": us, "protocol": x }
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{again}");
    // The new one replaced the old one, and the routing goes through it now.
    let (_, connectors) = api.admin("GET", "/connectors", None).await;
    let newer = connectors[0]["id"].as_str().unwrap().to_string();
    assert_ne!(newer, connector);
    let routings = routings_when(&api, "the connector exit moved over", |r| {
        r[0]["exits"][0]["connector"] == newer.as_str()
    })
    .await;
    assert_eq!(
        routings[0]["spec"]["default"],
        json!({ "connector": newer })
    );
    assert_eq!(read_json(&entry_path)["route"]["final"], "exit-to-us");

    // Reinstalling the entry drops its connectors, and with them that exit.
    let reinstall = json!({
        "config_path": entry_path,
        "install": { "protocol": "singbox", "config": read_json(example_config("sing-box/split-ru-multi.json")) }
    });
    let (status, _) = api.install(&ru, reinstall).await;
    assert_eq!(status, StatusCode::OK);
    let routings = routings_when(&api, "the connector exit dropped", |r| {
        r[0]["exits"].as_array().unwrap().is_empty()
    })
    .await;
    assert_eq!(routings[0]["spec"]["default"], "auto");
    let entry = read_json(&entry_path);
    assert!(entry["route"].get("final").is_none());
    assert!(!entry.to_string().contains("to-us"));
}

/// The links a subscription URL serves, decoded.
async fn subscription_links(api: &Api, path: &str) -> String {
    let (status, body) = api.raw("GET", path, None, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let links = base64::engine::general_purpose::STANDARD
        .decode(body.as_str().unwrap())
        .unwrap();
    String::from_utf8(links).unwrap()
}

#[tokio::test]
async fn traffic_limits_stop_new_users_and_subscriptions() {
    let dir = tempfile::tempdir().unwrap();
    let api = api(dir.path());
    let (node, protocol) = node_with_xray(&api, dir.path(), "203.0.113.10").await;
    const GB: u64 = 1_000_000_000;
    let (status, alice) = api
        .create_account(json!({ "name": "alice", "nodes": [node], "limit": GB }))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{alice}");
    let alice_key = alice["key"].as_str().unwrap().to_string();
    let alice_id = alice["account"]["id"].as_str().unwrap().to_string();
    // Left out, the limit stays; 0 removes it.
    let (status, updated) = api
        .admin(
            "PUT",
            &format!("/accounts/{alice_id}"),
            Some(json!({ "name": "alice", "nodes": [node] })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["limit"], GB);
    let (status, updated) = api
        .admin(
            "PUT",
            &format!("/accounts/{alice_id}"),
            Some(json!({ "name": "alice", "nodes": [node], "limit": 0 })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert!(updated["limit"].is_null());
    api.admin(
        "PUT",
        &format!("/accounts/{alice_id}"),
        Some(json!({ "name": "alice", "nodes": [node], "limit": GB })),
    )
    .await;
    let (status, user) = api
        .add_user(
            &alice_key,
            &alice_id,
            &node,
            &protocol,
            json!({ "protocol": "xray", "user": "" }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{user}");
    let user_name = user["name"].as_str().unwrap().to_string();
    assert_eq!(user_name, "alice");

    // The nodes' counters count for the user, its node and its account; only gains count.
    let count = |rx: u64, tx: u64| {
        *api.meter.counters.lock().unwrap() = vec![Counter {
            protocol: protocol.clone(),
            user: user_name.clone(),
            rx,
            tx,
        }];
    };
    count(300_000_000, 300_000_000);
    let (status, counted) = api.admin("POST", "/traffic/collect", None).await;
    assert_eq!(status, StatusCode::OK, "{counted}");
    assert_eq!(counted["users"], 1);
    let (_, me) = api.call("GET", "/me", Some(&alice_key), None).await;
    assert_eq!(me["account"]["usage"], 600_000_000);
    assert_eq!(me["account"]["limit"], GB);
    // Only the gain since the last reading.
    count(400_000_000, 400_000_000);
    api.admin("POST", "/traffic/collect", None).await;

    // Admins see every account's limit and usage.
    let (_, accounts) = api.admin("GET", "/accounts", None).await;
    let listed = accounts
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["id"] == alice_id.as_str())
        .unwrap();
    assert_eq!(listed["usage"], 800_000_000);
    let (_, nodes) = api.admin("GET", "/nodes", None).await;
    assert_eq!(nodes[0]["usage"], 800_000_000);

    // Over its limit: no new users, and subscriptions hand nothing out.
    count(600_000_000, 600_000_000);
    api.admin("POST", "/traffic/collect", None).await;
    let (status, body) = api
        .add_user(
            &alice_key,
            &alice_id,
            &node,
            &protocol,
            json!({ "protocol": "xray", "user": "" }),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    let (_, me) = api.call("GET", "/me", Some(&alice_key), None).await;
    let path = me["account"]["subscription_path"].as_str().unwrap();
    assert!(subscription_links(&api, path).await.is_empty());

    // Only admins reset usage; counting goes on from the last reading afterwards.
    let (status, _) = api
        .call(
            "POST",
            &format!("/accounts/{alice_id}/usage/reset"),
            Some(&alice_key),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, account) = api
        .admin("POST", &format!("/accounts/{alice_id}/usage/reset"), None)
        .await;
    assert_eq!(status, StatusCode::OK, "{account}");
    assert_eq!(account["usage"], 0);
    assert!(!subscription_links(&api, path).await.is_empty());
    let (_, counted) = api.admin("POST", "/traffic/collect", None).await;
    assert_eq!(counted["users"], 1);
    let (_, me) = api.call("GET", "/me", Some(&alice_key), None).await;
    assert_eq!(me["account"]["usage"], 0);

    // The node's own limit is shared by everyone using it.
    let (status, _) = api
        .admin(
            "PUT",
            &format!("/nodes/{node}"),
            Some(json!({ "name": "vps", "kind": "ssh", "host": "203.0.113.10", "limit": 1_000 })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    count(700_000_000, 700_000_000);
    api.admin("POST", "/traffic/collect", None).await;
    let (status, body) = api
        .add_user(
            &alice_key,
            &alice_id,
            &node,
            &protocol,
            json!({ "protocol": "xray", "user": "" }),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    let (status, node_view) = api
        .admin("POST", &format!("/nodes/{node}/usage/reset"), None)
        .await;
    assert_eq!(status, StatusCode::OK, "{node_view}");
    assert_eq!(node_view["usage"], 0);
}

#[tokio::test]
async fn accounts_keep_their_own_local_connectors() {
    let dir = tempfile::tempdir().unwrap();
    let api = api(dir.path());
    let (n1, p1) = node_with_xray(&api, dir.path(), "203.0.113.10").await;
    let (n2, p2) = node_with_xray(&api, dir.path(), "203.0.113.11").await;
    let (_, alice) = api
        .create_account(json!({ "name": "alice", "nodes": [n1, n2] }))
        .await;
    let alice_key = alice["key"].as_str().unwrap().to_string();
    let alice_id = alice["account"]["id"].as_str().unwrap().to_string();
    let (_, bob) = api
        .create_account(json!({ "name": "bob", "nodes": [n1] }))
        .await;
    let bob_key = bob["key"].as_str().unwrap().to_string();
    let bob_id = bob["account"]["id"].as_str().unwrap().to_string();
    let xray = json!({ "protocol": "xray", "user": "" });
    let mut ids = Vec::new();
    for (key, account, node, protocol) in [
        (&alice_key, &alice_id, &n1, &p1),
        (&alice_key, &alice_id, &n2, &p2),
        (&bob_key, &bob_id, &n1, &p1),
    ] {
        let (status, user) = api
            .add_user(key, account, node, protocol, xray.clone())
            .await;
        assert_eq!(status, StatusCode::OK, "{user}");
        ids.push(user["id"].as_str().unwrap().to_string());
    }
    let [a1, a2, b1] = <[String; 3]>::try_from(ids).unwrap();
    let state_file = dir.path().join("data/state.json");
    let stored = || read_json(&state_file)["local_connectors"].clone();

    // Each subscription came with a direct connector of its account; deleted, they stay gone.
    for (key, users) in [(&alice_key, vec![&a1, &a2]), (&bob_key, vec![&b1])] {
        let (_, direct) = api.call("GET", "/local-connectors", Some(key), None).await;
        let through: Vec<&str> = direct
            .as_array()
            .unwrap()
            .iter()
            .map(|c| {
                assert_eq!(c["mode"]["kind"], "simple", "{c}");
                c["mode"]["user"].as_str().unwrap()
            })
            .collect();
        assert_eq!(through, users, "{direct}");
        for c in direct.as_array().unwrap() {
            let path = format!("/local-connectors/{}", c["id"].as_str().unwrap());
            let (status, _) = api.call("DELETE", &path, Some(key), None).await;
            assert_eq!(status, StatusCode::NO_CONTENT);
        }
    }

    // A non-admin manages its own: through one of its users, or split over several.
    let (status, phone) = api
        .call(
            "POST",
            "/local-connectors",
            Some(&alice_key),
            Some(json!({ "name": " Phone ", "mode": { "kind": "simple", "user": a1 } })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{phone}");
    assert_eq!(phone["name"], "Phone");
    assert_eq!(phone["account"], alice_id.as_str());
    let phone_id = phone["id"].as_str().unwrap().to_string();
    let (status, split) = api
        .call(
            "POST",
            "/local-connectors",
            Some(&alice_key),
            Some(json!({ "name": "Split", "mode": {
                "kind": "split", "exits": [a1, a2], "default": { "user": a2 },
                "services": [{ "geosite": ["openai"], "countries": ["us"] }]
            } })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{split}");
    assert_eq!(split["mode"]["services"][0]["countries"], json!(["US"]));
    let split_id = split["id"].as_str().unwrap().to_string();

    // Someone else's user is unknown, and so is a user that can't be a sing-box exit.
    for mode in [
        json!({ "kind": "simple", "user": b1 }),
        json!({ "kind": "split", "exits": [a1, b1] }),
        json!({ "kind": "split", "exits": [] }),
        json!({ "kind": "split", "exits": [a1], "default": { "user": a2 } }),
    ] {
        let (status, err) = api
            .call(
                "POST",
                "/local-connectors",
                Some(&alice_key),
                Some(json!({ "name": "x", "mode": mode })),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{mode}: {err}");
    }

    // Each account sees its own only, admins too.
    let (_, mine) = api
        .call("GET", "/local-connectors", Some(&alice_key), None)
        .await;
    assert_eq!(mine.as_array().unwrap().len(), 2, "{mine}");
    let (_, theirs) = api
        .call("GET", "/local-connectors", Some(&bob_key), None)
        .await;
    assert_eq!(theirs, json!([]));
    let (_, admins) = api.admin("GET", "/local-connectors", None).await;
    assert_eq!(admins, json!([]));

    // Nobody else can change or delete them, an admin neither: they are not found.
    let path = format!("/local-connectors/{phone_id}");
    let change = json!({ "name": "Mine", "mode": { "kind": "simple", "user": b1 } });
    for key in [&bob_key, &api.admin_key] {
        let (status, _) = api
            .call("PUT", &path, Some(key), Some(change.clone()))
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _) = api.call("DELETE", &path, Some(key), None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
    let (status, laptop) = api
        .call(
            "PUT",
            &path,
            Some(&alice_key),
            Some(json!({ "name": "Laptop", "mode": { "kind": "simple", "user": a2 } })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{laptop}");
    assert_eq!(laptop["id"], phone_id.as_str());
    assert_eq!(laptop["mode"]["user"], a2.as_str());
    let (status, bobs) = api
        .call(
            "POST",
            "/local-connectors",
            Some(&bob_key),
            Some(json!({ "name": "Bob", "mode": { "kind": "simple", "user": b1 } })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{bobs}");

    // A user that is removed leaves the connectors: a simple one goes, a split one loses the
    // exit and its default falls back to the fastest exit.
    let (status, _) = api
        .call("DELETE", &format!("/users/{a2}"), Some(&alice_key), None)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, mine) = api
        .call("GET", "/local-connectors", Some(&alice_key), None)
        .await;
    assert_eq!(mine.as_array().unwrap().len(), 1, "{mine}");
    assert_eq!(mine[0]["id"], split_id.as_str());
    assert_eq!(mine[0]["mode"]["exits"], json!([a1]));
    assert_eq!(mine[0]["mode"]["default"], "auto");

    // A deleted account's go with it.
    let (status, _) = api
        .admin("DELETE", &format!("/accounts/{bob_id}"), None)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(stored().as_array().unwrap().len(), 1);

    // So does a split connector whose last exit's node is forgotten.
    let (status, _) = api.admin("DELETE", &format!("/nodes/{n1}"), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, mine) = api
        .call("GET", "/local-connectors", Some(&alice_key), None)
        .await;
    assert_eq!(mine, json!([]));
    assert!(stored().is_null());
    let (status, _) = api
        .call(
            "DELETE",
            &format!("/local-connectors/{split_id}"),
            Some(&alice_key),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// Poll pool `id` until `done` says so.
async fn wait_pool(api: &Api, id: &str, done: impl Fn(&Value) -> bool) -> Value {
    for _ in 0..400 {
        let (_, pools) = api.admin("GET", "/pools", None).await;
        let pool = pools
            .as_array()
            .and_then(|p| p.iter().find(|p| p["id"] == id))
            .cloned()
            .unwrap_or(Value::Null);
        if done(&pool) {
            return pool;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("pool {id} did not get there");
}

/// Poll the subscriptions of account `account` until `done` says so.
async fn wait_users(api: &Api, account: &str, done: impl Fn(&Value) -> bool) -> Value {
    for _ in 0..400 {
        let (_, users) = api
            .admin("GET", &format!("/users?account={account}"), None)
            .await;
        if done(&users) {
            return users;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the subscriptions of {account} did not get there");
}

#[tokio::test]
async fn pools_move_their_node_off_blocked_servers() {
    let dir = tempfile::tempdir().unwrap();
    let fake = FakeProviders::default();
    let api = api_with(dir.path(), fake.clone());
    // Pools take their servers over as they step, every few milliseconds here.
    crate::pool::spawn(api.server.clone());
    let (_, provider) = api
        .admin("POST", "/cloud/providers", Some(oracle_provider("oci")))
        .await;
    let provider_id = provider["id"].as_str().unwrap().to_string();
    let spec = |name: &str| {
        json!({
            "provider": provider_id, "name": name,
            "machine": { "name": "VM.Standard.E2.1.Micro" },
            "firewall": [{ "protocol": "tcp", "port": 443 }],
        })
    };

    // Bad pools never reach the provider; pools are for admins only.
    for (field, value) in [
        ("name", json!("a b")),
        ("name", json!("x".repeat(57))),
        ("check_minutes", json!(1)),
        ("user", json!("root")),
        ("machine", json!({ "name": "VM.Standard.A1.Flex" })),
    ] {
        let mut spec = spec("edge");
        spec[field] = value;
        let (status, body) = api.admin("POST", "/pools", Some(spec)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{field}: {body}");
    }
    let (status, _) = api.admin("POST", "/pools", Some(spec("no-capacity"))).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(fake.log().is_empty());
    let (_, pools) = api.admin("GET", "/pools", None).await;
    assert_eq!(pools, json!([]));
    let (_, alice) = api.create_account(json!({ "name": "alice" })).await;
    let alice_key = alice["key"].as_str().unwrap().to_string();
    let (status, _) = api.call("GET", "/pools", Some(&alice_key), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Its first server becomes its node.
    fake.give_ips(&["198.51.100.10", "198.51.100.20"]);
    let (status, pool) = api.admin("POST", "/pools", Some(spec("edge"))).await;
    assert_eq!(status, StatusCode::CREATED, "{pool}");
    assert_eq!(pool["status"], "starting");
    assert_eq!(pool["check_minutes"], 30);
    assert_eq!(pool["auto"], true);
    let id = pool["id"].as_str().unwrap().to_string();
    let pool = wait_pool(&api, &id, |p| p["status"] == "active").await;
    let node = pool["node"].as_str().unwrap().to_string();
    let first = pool["server"].as_str().unwrap().to_string();
    assert_eq!(pool["last_check"]["ip"], "198.51.100.10", "{pool}");
    assert!(pool.get("pending").is_none(), "{pool}");
    let (_, server) = api
        .admin("GET", &format!("/cloud/servers/{first}"), None)
        .await;
    assert_eq!(server["name"], "edge-1");
    assert_eq!(server["pool"], id.as_str());
    assert_eq!(server["node"], node.as_str());
    let (_, nodes) = api.admin("GET", "/nodes", None).await;
    assert_eq!(nodes[0]["id"], node.as_str());
    assert_eq!(nodes[0]["name"], "edge");
    assert_eq!(nodes[0]["connection"]["host"], "198.51.100.10");
    assert_eq!(nodes[0]["connection"]["host_key"], FAKE_HOST_KEY);
    // Its node and server go with the pool only.
    let (status, _) = api.admin("DELETE", &format!("/nodes/{node}"), None).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _) = api
        .admin("DELETE", &format!("/cloud/servers/{first}"), None)
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _) = api
        .admin("DELETE", &format!("/cloud/providers/{provider_id}"), None)
        .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Set up on its node: a protocol, a subscription, and a connector from another node.
    let (status, protocol) = api
        .install(&node, xray_install(dir.path().join("edge.json")))
        .await;
    assert_eq!(status, StatusCode::OK, "{protocol}");
    let protocol = protocol["id"].as_str().unwrap().to_string();
    let (status, carol) = api
        .create_account(json!({ "name": "carol", "nodes": [node] }))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{carol}");
    let carol_id = carol["account"]["id"].as_str().unwrap().to_string();
    // Access to a pool's node subscribes her to its protocols by itself.
    let auto = wait_users(&api, &carol_id, |u| {
        u.as_array().is_some_and(|u| u.len() == 1)
    })
    .await;
    assert_eq!(auto[0]["node"], node.as_str(), "{auto}");
    assert_eq!(auto[0]["protocol"], protocol.as_str());
    assert_eq!(auto[0]["config"]["address"], "198.51.100.10");
    // Asking for one with her own options replaces it.
    let (status, user) = api
        .add_user(
            &api.admin_key,
            &carol_id,
            &node,
            &protocol,
            json!({ "protocol": "xray", "user": "carol", "options": { "remark": "phone" } }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{user}");
    assert_eq!(user["config"]["address"], "198.51.100.10");
    let user_id = user["id"].as_str().unwrap().to_string();
    let (a, a_protocol) = node_with_xray(&api, dir.path(), "203.0.113.10").await;
    let (status, connector) = api
        .admin(
            "POST",
            "/connectors",
            Some(json!({
                "type": "socks5",
                "settings": { "id": "to-edge", "port": 10800 },
                "a": { "node": a, "protocol": a_protocol },
                "b": { "node": node, "protocol": protocol }
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{connector}");

    // A check that finds nothing changes nothing.
    let (status, _) = api.admin("POST", &format!("/pools/{id}/check"), None).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let checked = pool["last_check"]["at"].as_u64().unwrap();
    let pool = wait_pool(&api, &id, |p| {
        p["checking"].is_null() && p["last_check"]["at"].as_u64() >= Some(checked)
    })
    .await;
    assert_eq!(pool["last_check"]["blocked"], false, "{pool}");
    assert_eq!(pool["server"], first.as_str());

    // Once this server can't reach it over SSH, on two checks in a row, the node moves to a
    // new server and the old one goes.
    api.connector.block("198.51.100.10");
    api.admin("POST", &format!("/pools/{id}/check"), None).await;
    let pool = wait_pool(&api, &id, |p| {
        p["checking"].is_null() && p["last_check"]["blocked"] == true
    })
    .await;
    assert_eq!(pool["status"], "active", "{pool}");
    assert_eq!(pool["server"], first.as_str());
    let finding = pool["last_check"]["findings"][0].as_str().unwrap();
    assert!(
        finding.starts_with("this server can't connect to it over SSH: 198.51.100.10:"),
        "{pool}"
    );
    api.admin("POST", &format!("/pools/{id}/check"), None).await;
    let pool = wait_pool(&api, &id, |p| p["replaced"] == 1).await;
    assert_eq!(pool["status"], "active", "{pool}");
    assert!(pool["message"].is_null(), "{pool}");
    assert_eq!(pool["node"], node.as_str());
    assert_eq!(pool["last_check"]["ip"], "198.51.100.20");
    let second = pool["server"].as_str().unwrap().to_string();
    assert_ne!(second, first);
    wait_for(&api, &first, |status, _| status == StatusCode::NOT_FOUND).await;
    let (_, server) = api
        .admin("GET", &format!("/cloud/servers/{second}"), None)
        .await;
    assert_eq!(server["name"], "edge-2");
    assert_eq!(server["node"], node.as_str());
    // Everything that refers to the node and its subscriptions stays; their address moved.
    let (_, nodes) = api.admin("GET", "/nodes", None).await;
    let edge = nodes
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == node.as_str())
        .unwrap();
    assert_eq!(edge["connection"]["host"], "198.51.100.20");
    assert_eq!(edge["protocols"][0]["id"], protocol.as_str());
    let (_, users) = api.admin("GET", &format!("/users?node={node}"), None).await;
    assert_eq!(users[0]["id"], user_id.as_str(), "{users}");
    assert_eq!(users[0]["config"]["address"], "198.51.100.20");
    assert_eq!(users[0]["config"]["remark"], "phone");
    let (_, connectors) = api.admin("GET", "/connectors", None).await;
    assert_eq!(connectors.as_array().unwrap().len(), 1, "{connectors}");
    assert_eq!(connectors[0]["name"], "to-edge");
    // Only accounts given the node are subscribed, once each.
    assert_eq!(users.as_array().unwrap().len(), 1, "{users}");
    let (_, dave) = api.create_account(json!({ "name": "dave" })).await;
    let dave_id = dave["account"]["id"].as_str().unwrap().to_string();
    let (status, _) = api
        .admin(
            "PUT",
            &format!("/accounts/{dave_id}"),
            Some(json!({ "name": "dave", "nodes": [node] })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let auto = wait_users(&api, &dave_id, |u| {
        u.as_array().is_some_and(|u| u.len() == 1)
    })
    .await;
    assert_eq!(auto[0]["config"]["address"], "198.51.100.20", "{auto}");

    // A new server that fails to set up (its SSH host key is not the one on its console) is let
    // go; the next one takes over.
    fake.give_ips(&[PICKY_HOST, "198.51.100.40"]);
    let (status, _) = api
        .admin("POST", &format!("/pools/{id}/replace"), None)
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let pool = wait_pool(&api, &id, |p| p["replaced"] == 2).await;
    assert_eq!(pool["last_check"]["ip"], "198.51.100.40", "{pool}");
    let created: Vec<String> = fake
        .log()
        .into_iter()
        .filter(|l| l.starts_with("create "))
        .collect();
    assert_eq!(created.len(), 4, "{created:?}");
    assert!(created[2].starts_with("create edge-3 ") && created[3].starts_with("create edge-4 "));

    // Its settings.
    let (status, pool) = api
        .admin(
            "PUT",
            &format!("/pools/{id}"),
            Some(json!({ "auto": false, "check_minutes": 60 })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{pool}");
    assert_eq!(
        (pool["auto"].as_bool(), pool["check_minutes"].as_u64()),
        (Some(false), Some(60))
    );
    let (status, _) = api
        .admin(
            "PUT",
            &format!("/pools/{id}"),
            Some(json!({ "check_minutes": 2 })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Deleting it deletes its node and servers.
    let current = pool["server"].as_str().unwrap().to_string();
    let (status, _) = api.admin("DELETE", &format!("/pools/{id}"), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, pools) = api.admin("GET", "/pools", None).await;
    assert_eq!(pools, json!([]));
    let (_, nodes) = api.admin("GET", "/nodes", None).await;
    assert_eq!(nodes.as_array().unwrap().len(), 1);
    assert_eq!(nodes[0]["id"], a.as_str());
    wait_for(&api, &current, |status, _| status == StatusCode::NOT_FOUND).await;
    let (_, servers) = api.admin("GET", "/cloud/servers", None).await;
    assert_eq!(servers, json!([]));
}
