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
use vpn_core::test_support::FakeRunner;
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
    async fn call(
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

    async fn admin(&self, method: &str, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        self.call(method, path, Some(&self.admin_key), body).await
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

fn xray_example() -> Value {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../configs/xray/vless-reality-vision.json");
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

async fn node_with_xray(api: &Api, dir: &Path, host: &str) -> (String, String) {
    let (status, node) = api
        .admin(
            "POST",
            "/api/v1/nodes",
            Some(json!({
                "name": "vps", "kind": "ssh", "host": host,
                "auth": { "type": "password", "password": "hunter2" }
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{node}");
    let node_id = node["id"].as_str().unwrap().to_string();
    let config = dir.join(format!("{host}.json"));
    let (status, protocol) = api
        .admin(
            "POST",
            &format!("/api/v1/nodes/{node_id}/protocols"),
            Some(json!({
                "config_path": config,
                "install": { "protocol": "xray", "config": xray_example() }
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{protocol}");
    (node_id, protocol["id"].as_str().unwrap().to_string())
}

#[tokio::test]
async fn keys_are_required() {
    let dir = tempfile::tempdir().unwrap();
    let api = api(dir.path());
    let (status, body) = api.call("GET", "/api/v1/me", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "unauthorized");
    let (status, _) = api.call("GET", "/api/v1/me", Some("vpns_nope"), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, me) = api.admin("GET", "/api/v1/me", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(me["account"]["name"], "admin");
    assert_eq!(me["account"]["admin"], true);
    assert!(me["account"]["subscription_url"]
        .as_str()
        .unwrap()
        .starts_with("https://vpn.example.com:8443/sub/"));
    let (status, _) = api.admin("GET", "/api/v1/nothing", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn accounts_subscribe_to_their_nodes() {
    let dir = tempfile::tempdir().unwrap();
    let api = api(dir.path());
    let (node, protocol) = node_with_xray(&api, dir.path(), "203.0.113.10").await;

    // Admins see how nodes are reached, but never the secrets.
    let (_, nodes) = api.admin("GET", "/api/v1/nodes", None).await;
    assert_eq!(nodes[0]["connection"]["auth"], "password");
    assert!(!nodes.to_string().contains("hunter2"));

    let (status, alice) = api
        .admin(
            "POST",
            "/api/v1/accounts",
            Some(json!({ "name": "alice", "nodes": [node] })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{alice}");
    let alice_key = alice["key"].as_str().unwrap().to_string();
    let alice_id = alice["account"]["id"].as_str().unwrap().to_string();
    let (status, _) = api
        .admin("POST", "/api/v1/accounts", Some(json!({ "name": "alice" })))
        .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Alice sees her node without connection details and can't manage anything.
    let (_, nodes) = api
        .call("GET", "/api/v1/nodes", Some(&alice_key), None)
        .await;
    assert_eq!(nodes.as_array().unwrap().len(), 1);
    assert!(nodes[0]["connection"].is_null());
    let (status, _) = api
        .call("GET", "/api/v1/accounts", Some(&alice_key), None)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = api
        .call(
            "POST",
            &format!("/api/v1/nodes/{node}/check"),
            Some(&alice_key),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // She subscribes to xray on it; the user is named after her whatever she asks for.
    let (status, sub) = api
        .call(
            "POST",
            "/api/v1/users",
            Some(&alice_key),
            Some(json!({
                "node": node, "protocol": protocol,
                "request": { "protocol": "xray", "user": "root" }
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{sub}");
    assert_eq!(sub["name"], "alice");
    assert_eq!(sub["account"], alice_id.as_str());
    let config = std::fs::read_to_string(dir.path().join("203.0.113.10.json")).unwrap();
    assert!(config.contains("\"alice\""));

    // A sing-box request on an xray protocol is refused.
    let (status, _) = api
        .call(
            "POST",
            "/api/v1/users",
            Some(&alice_key),
            Some(json!({
                "node": node, "protocol": protocol,
                "request": { "protocol": "singbox", "user": "" }
            })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Her subscription URL lists the link.
    let (_, me) = api.call("GET", "/api/v1/me", Some(&alice_key), None).await;
    let path = me["account"]["subscription_path"]
        .as_str()
        .unwrap()
        .to_string();
    let (status, body) = api.call("GET", &path, None, None).await;
    assert_eq!(status, StatusCode::OK);
    let links = base64::engine::general_purpose::STANDARD
        .decode(body.as_str().unwrap())
        .unwrap();
    let links = String::from_utf8(links).unwrap();
    assert!(links.starts_with("vless://"), "{links}");
    assert!(links.contains("@203.0.113.10:443"), "{links}");
    let (status, _) = api.call("GET", "/sub/wrong", None, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // A new subscription token retires the old URL.
    let (_, account) = api
        .call(
            "POST",
            &format!("/api/v1/accounts/{alice_id}/subscription-token"),
            Some(&alice_key),
            None,
        )
        .await;
    assert_ne!(account["subscription_path"], path.as_str());
    let (status, _) = api.call("GET", &path, None, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Users only see their own protocol users; admins filter by account.
    let (_, mine) = api
        .call("GET", "/api/v1/users", Some(&alice_key), None)
        .await;
    assert_eq!(mine.as_array().unwrap().len(), 1);
    let (_, hers) = api
        .admin("GET", &format!("/api/v1/users?account={alice_id}"), None)
        .await;
    assert_eq!(hers.as_array().unwrap().len(), 1);

    // Bob has no access to the node.
    let (_, bob) = api
        .admin("POST", "/api/v1/accounts", Some(json!({ "name": "bob" })))
        .await;
    let bob_key = bob["key"].as_str().unwrap();
    let (status, _) = api
        .call(
            "POST",
            "/api/v1/users",
            Some(bob_key),
            Some(json!({
                "node": node, "protocol": protocol,
                "request": { "protocol": "xray", "user": "bob" }
            })),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let sub_id = sub["id"].as_str().unwrap();
    let (status, _) = api
        .call(
            "DELETE",
            &format!("/api/v1/users/{sub_id}"),
            Some(bob_key),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Taking away her access removes her subscription from the node.
    let (status, _) = api
        .admin(
            "PUT",
            &format!("/api/v1/accounts/{alice_id}"),
            Some(json!({ "name": "alice", "nodes": [] })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (_, hers) = api
        .admin("GET", &format!("/api/v1/users?account={alice_id}"), None)
        .await;
    assert!(hers.as_array().unwrap().is_empty());
    let config = std::fs::read_to_string(dir.path().join("203.0.113.10.json")).unwrap();
    assert!(!config.contains("\"alice\""));

    // A new key replaces the old one.
    let (_, new) = api
        .call(
            "POST",
            &format!("/api/v1/accounts/{alice_id}/key"),
            Some(&alice_key),
            None,
        )
        .await;
    let (status, _) = api.call("GET", "/api/v1/me", Some(&alice_key), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = api
        .call(
            "GET",
            "/api/v1/me",
            Some(new["key"].as_str().unwrap()),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = api
        .admin("DELETE", &format!("/api/v1/accounts/{alice_id}"), None)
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
        .admin(
            "POST",
            "/api/v1/users",
            Some(json!({
                "node": node, "protocol": protocol,
                "request": { "protocol": "xray", "user": "carol", "options": { "remark": "phone" } }
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{user}");
    assert!(user["account"].is_null());
    assert_eq!(user["config"]["remark"], "phone");
    // Adding the same name again replaces the record, as on the node.
    api.admin(
        "POST",
        "/api/v1/users",
        Some(json!({
            "node": node, "protocol": protocol,
            "request": { "protocol": "xray", "user": "carol" }
        })),
    )
    .await;
    let (_, users) = api
        .admin("GET", &format!("/api/v1/users?node={node}"), None)
        .await;
    assert_eq!(users.as_array().unwrap().len(), 1);

    let (status, _) = api
        .admin(
            "POST",
            &format!("/api/v1/nodes/{node}/protocols/{protocol}/remove-user"),
            Some(json!({ "name": "carol" })),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(!std::fs::read_to_string(&config).unwrap().contains("carol"));
    let (_, users) = api.admin("GET", "/api/v1/users", None).await;
    assert!(users.as_array().unwrap().is_empty());

    // Reinstalling the same backend keeps the protocol's id.
    let (_, again) = api
        .admin(
            "POST",
            &format!("/api/v1/nodes/{node}/protocols"),
            Some(json!({
                "config_path": config,
                "install": { "protocol": "xray", "config": xray_example() }
            })),
        )
        .await;
    assert_eq!(again["id"], protocol.as_str());
    let (status, _) = api
        .admin(
            "POST",
            &format!("/api/v1/nodes/{node}/protocols"),
            Some(json!({
                "instance": "relay",
                "install": { "protocol": "singbox", "config": {} }
            })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // The last admin stays.
    let (_, me) = api.admin("GET", "/api/v1/me", None).await;
    let admin_id = me["account"]["id"].as_str().unwrap();
    let (status, _) = api
        .admin(
            "PUT",
            &format!("/api/v1/accounts/{admin_id}"),
            Some(json!({ "name": "admin", "admin": false })),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _) = api
        .admin("DELETE", &format!("/api/v1/accounts/{admin_id}"), None)
        .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Forgetting the node forgets its protocols; nothing else changes.
    let (status, _) = api
        .admin("DELETE", &format!("/api/v1/nodes/{node}"), None)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, nodes) = api.admin("GET", "/api/v1/nodes", None).await;
    assert!(nodes.as_array().unwrap().is_empty());
}

#[tokio::test]
async fn unknown_host_keys_are_reported_and_trusted() {
    let dir = tempfile::tempdir().unwrap();
    let api = api(dir.path());
    let (status, node) = api
        .admin(
            "POST",
            "/api/v1/nodes",
            Some(json!({
                "name": "picky", "kind": "ssh", "host": PICKY_HOST,
                "auth": { "type": "key", "private_key": "-----BEGIN OPENSSH PRIVATE KEY-----" }
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let id = node["id"].as_str().unwrap();
    let check = format!("/api/v1/nodes/{id}/check");
    let (status, err) = api.admin("POST", &check, None).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(err["error"], "unknown_host_key");
    assert_eq!(err["node"], id);
    assert_eq!(err["fingerprint"], PICKY_KEY);

    let (status, _) = api
        .admin(
            "PUT",
            &format!("/api/v1/nodes/{id}/host-key"),
            Some(json!({ "fingerprint": PICKY_KEY })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = api.admin("POST", &check, None).await;
    assert_eq!(status, StatusCode::OK);

    // A new address forgets the trusted key; `auth: null` keeps the credentials.
    let (status, updated) = api
        .admin(
            "PUT",
            &format!("/api/v1/nodes/{id}"),
            Some(json!({ "name": "picky", "kind": "ssh", "host": "203.0.113.98" })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert!(updated["connection"]["host_key"].is_null());
    assert_eq!(updated["connection"]["auth"], "key");

    let (status, _) = api
        .admin(
            "POST",
            "/api/v1/nodes",
            Some(json!({ "name": "nokey", "kind": "ssh", "host": "203.0.113.5" })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn non_admins_get_defaults_and_no_node_details() {
    let dir = tempfile::tempdir().unwrap();
    let api = api(dir.path());
    let (node, protocol) = node_with_xray(&api, dir.path(), "203.0.113.10").await;
    let (_, alice) = api
        .admin(
            "POST",
            "/api/v1/accounts",
            Some(json!({ "name": "alice", "nodes": [node] })),
        )
        .await;
    let key = alice["key"].as_str().unwrap();

    // Options other than the remark are ignored: a missing inbound would fail otherwise.
    let (status, sub) = api
        .call(
            "POST",
            "/api/v1/users",
            Some(key),
            Some(json!({
                "node": node, "protocol": protocol,
                "request": { "protocol": "xray", "user": "alice",
                             "options": { "inbound_tag": "nope", "level": 7, "remark": "phone" } }
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{sub}");
    assert_eq!(sub["config"]["remark"], "phone");

    // A node that fails shows non-admins no address or host key.
    let (_, picky) = api
        .admin(
            "POST",
            "/api/v1/nodes",
            Some(json!({
                "name": "picky", "kind": "ssh", "host": PICKY_HOST,
                "auth": { "type": "password", "password": "x" }
            })),
        )
        .await;
    let picky = picky["id"].as_str().unwrap();
    let config = dir.path().join("picky.json");
    api.admin(
        "PUT",
        &format!("/api/v1/nodes/{picky}/host-key"),
        Some(json!({ "fingerprint": PICKY_KEY })),
    )
    .await;
    let (_, sb) = api
        .admin(
            "POST",
            &format!("/api/v1/nodes/{picky}/protocols"),
            Some(json!({
                "config_path": config,
                "install": { "protocol": "xray", "config": xray_example() }
            })),
        )
        .await;
    api.admin(
        "PUT",
        &format!("/api/v1/nodes/{picky}/host-key"),
        Some(json!({ "fingerprint": null })),
    )
    .await;
    let alice_id = alice["account"]["id"].as_str().unwrap();
    api.admin(
        "PUT",
        &format!("/api/v1/accounts/{alice_id}"),
        Some(json!({ "name": "alice", "nodes": [node, picky] })),
    )
    .await;
    let (status, err) = api
        .call(
            "POST",
            "/api/v1/users",
            Some(key),
            Some(json!({
                "node": picky, "protocol": sb["id"],
                "request": { "protocol": "xray", "user": "alice" }
            })),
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
    let (status, result) = api
        .admin(
            "POST",
            "/api/v1/connectors",
            Some(json!({
                "type": "socks5", "settings": settings,
                "a": { "node": a, "protocol": a_protocol },
                "b": { "node": b, "protocol": b_protocol }
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{result}");
    assert_eq!(result["id"], "a-to-b");
    assert_eq!(
        result["steps"],
        json!(["inbound on vps (xray)", "outbound on vps (xray)"])
    );
    let a_config: Value =
        serde_json::from_slice(&std::fs::read(dir.path().join("203.0.113.10.json")).unwrap())
            .unwrap();
    let b_config: Value =
        serde_json::from_slice(&std::fs::read(dir.path().join("203.0.113.20.json")).unwrap())
            .unwrap();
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
            "/api/v1/connectors",
            Some(json!({
                "type": "socks5", "settings": { "id": "x" },
                "a": { "node": a, "protocol": a_protocol },
                "b": { "node": b, "protocol": b_protocol }
            })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = api
        .admin(
            "POST",
            "/api/v1/connectors",
            Some(json!({
                "type": "socks5", "settings": settings,
                "a": { "node": a, "protocol": b_protocol },
                "b": { "node": b, "protocol": b_protocol }
            })),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}
