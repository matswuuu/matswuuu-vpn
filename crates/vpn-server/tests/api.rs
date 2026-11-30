//! The HTTP API end to end, with nodes whose commands are faked (files are real, in a
//! temporary directory).

use std::path::Path;
use std::sync::Arc;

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
use vpn_server::api::API_PREFIX;
use vpn_server::config::DataDir;
use vpn_server::daemon::{self, InitOptions};
use vpn_server::http::{router, Server};
use vpn_server::nodes::{Connector, NodeConn, NodeError};
use vpn_server::state::NodeRecord;

/// Host whose SSH key has to be trusted before it connects.
const PICKY_HOST: &str = "203.0.113.99";
const PICKY_KEY: &str = "SHA256:picky";

struct FakeConnector;

#[async_trait]
impl Connector for FakeConnector {
    async fn connect(&self, node: &NodeRecord) -> Result<NodeConn, NodeError> {
        if node.host == PICKY_HOST && node.host_key.as_deref() != Some(PICKY_KEY) {
            return Err(NodeError::Connect(ConnectError::UnknownHostKey {
                endpoint: format!("{PICKY_HOST}:22"),
                fingerprint: PICKY_KEY.into(),
            }));
        }
        Ok(NodeConn::new(Arc::new(FakeRunner::new(vec![]))))
    }
}

struct Api {
    app: Router,
    admin_key: String,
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

    /// `POST /users` with `key` for `request` on `protocol` of `node`.
    async fn add_user(
        &self,
        key: &str,
        node: &str,
        protocol: &str,
        request: Value,
    ) -> (StatusCode, Value) {
        let body = json!({ "node": node, "protocol": protocol, "request": request });
        self.call("POST", "/users", Some(key), Some(body)).await
    }
}

fn api(dir: &Path) -> Api {
    let data = DataDir(dir.join("data"));
    let init = daemon::init(
        &data,
        &InitOptions {
            admin: "admin".into(),
            ..Default::default()
        },
    )
    .unwrap();
    let server = Server::new(
        data.state(),
        Some("https://vpn.example.com:8443".into()),
        Arc::new(FakeConnector),
    )
    .unwrap();
    Api {
        app: router(Arc::new(server)),
        admin_key: init.key.unwrap(),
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

    // A sing-box request on an xray protocol is refused.
    let (status, _) = api
        .add_user(
            &alice_key,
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

    // Bob has no access to the node.
    let (_, bob) = api.create_account(json!({ "name": "bob" })).await;
    let bob_key = bob["key"].as_str().unwrap();
    let (status, _) = api
        .add_user(
            bob_key,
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

    let (status, user) = api
        .add_user(
            &api.admin_key,
            &node,
            &protocol,
            json!({ "protocol": "xray", "user": "carol", "options": { "remark": "phone" } }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{user}");
    assert!(user["account"].is_null());
    assert_eq!(user["config"]["remark"], "phone");
    // Adding the same name again replaces the record, as on the node.
    api.add_user(
        &api.admin_key,
        &node,
        &protocol,
        json!({ "protocol": "xray", "user": "carol" }),
    )
    .await;
    let (_, users) = api.admin("GET", &format!("/users?node={node}"), None).await;
    assert_eq!(users.as_array().unwrap().len(), 1);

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

    // Options other than the remark are ignored: a missing inbound would fail otherwise.
    let (status, sub) = api
        .add_user(
            key,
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
    let alice_id = alice["account"]["id"].as_str().unwrap();
    api.admin(
        "PUT",
        &format!("/accounts/{alice_id}"),
        Some(json!({ "name": "alice", "nodes": [node, picky] })),
    )
    .await;
    let (status, err) = api
        .add_user(
            key,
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
    assert_eq!(
        result["steps"],
        json!(["inbound on vps (xray)", "outbound on vps (xray)"])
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
}
