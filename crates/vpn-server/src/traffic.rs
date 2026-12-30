//! Counting protocol users' traffic, to show and enforce node and account limits.
//!
//! The counters are the backends' own, read from each node: AmneziaWG's peer transfer
//! (`awg show <interface> transfer`, matched to users by the `# Name` of their `[Peer]`) and
//! Xray's stats API (`xray api statsquery`, for configs that have `stats` and the
//! `StatsService` API enabled). Sing-box and NaiveProxy report no per-user byte counts here,
//! so their users count nothing.
//!
//! `record_traffic` keeps the last reading per user: what the counters gained since then is
//! added to the user, its node and its account (see [`State::record_traffic`]).

use std::collections::HashMap;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::Value;
use vpn_api::runner::CommandRunner;
use vpn_api::Protocol;

use crate::api::NodeProtocol;
use crate::http::{ApiErr, Shared};
use crate::nodes::{self, NodeConn, NodeError};
use crate::state::NodeRecord;

/// How often traffic is counted from the nodes.
pub const INTERVAL: Duration = Duration::from_secs(300);

/// One protocol user's byte counters as its backend reports them since it started.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Counter {
    /// [`NodeProtocol::id`].
    pub protocol: String,
    pub user: String,
    /// Bytes the user sent.
    pub rx: u64,
    /// Bytes the user received.
    pub tx: u64,
}

/// Reads the running backends' per-user counters.
#[async_trait]
pub trait TrafficMeter: Send + Sync + 'static {
    /// Every user's counters on `node`; backends that can't report them are left out.
    async fn read(&self, conn: &NodeConn, node: &NodeRecord) -> Result<Vec<Counter>, NodeError>;
}

/// Reads the counters from the backends themselves.
pub struct BackendMeter;

#[async_trait]
impl TrafficMeter for BackendMeter {
    async fn read(&self, conn: &NodeConn, node: &NodeRecord) -> Result<Vec<Counter>, NodeError> {
        let mut counters = Vec::new();
        for protocol in &node.protocols {
            let found = match protocol.protocol {
                Protocol::AmneziaWg => amneziawg_counters(conn, node, protocol).await,
                Protocol::Xray => xray_counters(conn, node, protocol).await,
                // No per-user byte counts are read from these.
                Protocol::SingBox | Protocol::NaiveProxy => continue,
            };
            match found {
                Ok(found) => counters.extend(found.into_iter().map(|(user, rx, tx)| Counter {
                    protocol: protocol.id.clone(),
                    user,
                    rx,
                    tx,
                })),
                // One backend failing (not installed, config unreadable, ...) doesn't hide
                // the others' counters.
                Err(e) => {
                    eprintln!(
                        "vpn-server: traffic: {} ({}): {e}",
                        node.name,
                        protocol.label()
                    );
                }
            }
        }
        Ok(counters)
    }
}

/// `awg show <interface> transfer`, with peers named by their config's `# Name` comments.
async fn amneziawg_counters(
    conn: &NodeConn,
    node: &NodeRecord,
    protocol: &NodeProtocol,
) -> Result<Vec<(String, u64, u64)>, NodeError> {
    let path = nodes::manager_config(node, protocol).amneziawg.config_path;
    let Some(interface) = path
        .file_stem()
        .and_then(|name| name.to_str())
        .map(str::to_string)
    else {
        return Ok(Vec::new());
    };
    let runner = conn.runner();
    let transfer = runner
        .run(
            "awg",
            &["show".to_string(), interface, "transfer".to_string()],
        )
        .await?;
    if !transfer.success() {
        // The interface isn't running: there is no traffic to read.
        return Ok(Vec::new());
    }
    let Some(conf) = runner.read_file(&path).await? else {
        return Ok(Vec::new());
    };
    let names = peer_names(&String::from_utf8_lossy(&conf));
    Ok(parse_transfer(&transfer.stdout, &names))
}

/// `# Name = <user>` per peer, by the peer's public key.
fn peer_names(conf: &str) -> HashMap<String, String> {
    let mut names = HashMap::new();
    let (mut public, mut name): (Option<String>, Option<String>) = (None, None);
    for line in conf.lines().map(str::trim) {
        if line.starts_with('[') {
            if let (Some(public), Some(name)) = (public.take(), name.take()) {
                names.insert(public, name);
            }
            continue;
        }
        let Some((key, value)) = line.trim_start_matches('#').split_once('=') else {
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        if line.starts_with('#') {
            if key.eq_ignore_ascii_case("name") && !value.is_empty() {
                name = Some(value.to_string());
            }
        } else if key.eq_ignore_ascii_case("publickey") {
            public = Some(value.to_string());
        }
    }
    if let (Some(public), Some(name)) = (public, name) {
        names.insert(public, name);
    }
    names
}

/// `awg show ... transfer` lines (`<public key> <rx> <tx>`), for the peers named in `names`.
fn parse_transfer(text: &str, names: &HashMap<String, String>) -> Vec<(String, u64, u64)> {
    text.lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let public = fields.next()?;
            let rx = fields.next()?.parse().ok()?;
            let tx = fields.next()?.parse().ok()?;
            Some((names.get(public)?.clone(), rx, tx))
        })
        .collect()
}

/// `xray api statsquery`, when the config has the stats API.
async fn xray_counters(
    conn: &NodeConn,
    node: &NodeRecord,
    protocol: &NodeProtocol,
) -> Result<Vec<(String, u64, u64)>, NodeError> {
    let path = nodes::manager_config(node, protocol).xray.path();
    let runner = conn.runner();
    let Some(config) = runner.read_file(&path).await? else {
        return Ok(Vec::new());
    };
    // korsai-ignore[silent-error]: a config that is not JSON doesn't run xray, so there is no stats API to ask; and xray's byte counters are totals since it started and `State::record_traffic` counts the difference to the last total, so a round that reads none loses no traffic: the next round counts it
    let Ok(config) = serde_json::from_slice::<Value>(&config) else {
        return Ok(Vec::new());
    };
    let Some(address) = stats_api(&config) else {
        return Ok(Vec::new());
    };
    let out = runner
        .run(
            "xray",
            &[
                "api".to_string(),
                "statsquery".to_string(),
                format!("--server={address}"),
                "-pattern".to_string(),
                "user>>>".to_string(),
            ],
        )
        .await?;
    if !out.success() {
        return Ok(Vec::new());
    }
    Ok(parse_xray_stats(&out.stdout))
}

/// The `host:port` of the stats API, if `config` enables it (`stats`, an `api` with
/// `StatsService`, and the inbound it listens on).
fn stats_api(config: &Value) -> Option<String> {
    config.get("stats")?;
    let tag = config.get("api")?.get("tag")?.as_str()?;
    let services = config.get("api")?.get("services")?.as_array()?;
    if !services.iter().any(|s| s.as_str() == Some("StatsService")) {
        return None;
    }
    let inbound = config
        .get("inbounds")?
        .as_array()?
        .iter()
        .find(|i| i.get("tag").and_then(Value::as_str) == Some(tag))?;
    let port = inbound.get("port")?.as_u64()?;
    let host = match inbound.get("listen").and_then(Value::as_str) {
        None | Some("" | "0.0.0.0" | "::") => "127.0.0.1",
        Some(host) => host,
    };
    Some(if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    })
}

/// `xray api statsquery` output: `user>>>NAME>>>traffic>>>uplink|downlink` stats.
fn parse_xray_stats(text: &str) -> Vec<(String, u64, u64)> {
    // korsai-ignore[silent-error]: output that is not JSON has no counters to read; xray's byte counters are totals since it started and `State::record_traffic` counts the difference to the last total, so a round that reads none loses no traffic: the next round counts it
    let Ok(value) = serde_json::from_str::<Value>(text) else {
        return Vec::new();
    };
    let mut users: Vec<(String, u64, u64)> = Vec::new();
    let Some(stats) = value.get("stat").and_then(Value::as_array) else {
        return users;
    };
    for stat in stats {
        let Some(name) = stat.get("name").and_then(Value::as_str) else {
            continue;
        };
        let parts: Vec<&str> = name.split(">>>").collect();
        let [scope, user, kind, direction] = parts.as_slice() else {
            continue;
        };
        if *scope != "user" || *kind != "traffic" {
            continue;
        }
        let bytes = stat
            .get("value")
            .and_then(|v| {
                v.as_u64()
                    .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
            })
            .unwrap_or(0);
        let index = if let Some(index) = users.iter().position(|(name, _, _)| name == user) {
            index
        } else {
            users.push(((*user).to_string(), 0, 0));
            users.len() - 1
        };
        let entry = &mut users[index];
        match *direction {
            "uplink" => entry.1 = entry.1.saturating_add(bytes),
            "downlink" => entry.2 = entry.2.saturating_add(bytes),
            _ => {}
        }
    }
    users
}

/// Read every node's counters and count what is new. Returns how many users were counted.
pub async fn collect(server: &Shared) -> Result<usize, ApiErr> {
    let nodes = server.read(|st| st.nodes.clone()).await?;
    let mut counted = 0;
    for node in nodes {
        let has_users = server
            .read(|st| st.users.iter().any(|u| u.node == node.id))
            .await?;
        if !has_users {
            continue;
        }
        // No install or user change on the node meanwhile.
        let _guard = server.lock_node(&node.id).await;
        let conn = match server.connect(&node).await {
            Ok(conn) => conn,
            Err(e) => {
                eprintln!("vpn-server: traffic: {}", e.body.message);
                continue;
            }
        };
        let counters = server.traffic.read(&conn, &node).await;
        conn.close().await;
        let counters = match counters {
            Ok(counters) => counters,
            Err(e) => {
                eprintln!("vpn-server: traffic: {}: {e}", node.name);
                continue;
            }
        };
        counted += server
            .mutate(|st| {
                let mut counted = 0;
                for c in counters {
                    if st.record_traffic(&node.id, &c.protocol, &c.user, c.rx, c.tx) {
                        counted += 1;
                    }
                }
                Ok(counted)
            })
            .await?;
    }
    Ok(counted)
}

/// Count traffic every [`INTERVAL`], in the background.
pub fn spawn(server: Shared) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // The first tick comes at once: count after one interval instead.
        ticker.tick().await;
        loop {
            ticker.tick().await;
            if let Err(e) = collect(&server).await {
                eprintln!("vpn-server: traffic: {}", e.body.message);
            }
        }
    });
}

#[cfg(test)]
impl crate::http::Server {
    /// Use `meter` to read traffic counters: tests put in a fake.
    pub(crate) fn with_traffic_meter(mut self, meter: Box<dyn TrafficMeter>) -> Self {
        self.traffic = meter;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peers_are_named_by_their_comment() {
        let conf = "\
[Interface]
Address = 10.8.0.1/24

[Peer]
# Name = alice
PublicKey = alice-key=

[Peer]
# Name = bob
PublicKey = bob-key=
";
        let names = peer_names(conf);
        assert_eq!(names.get("alice-key=").map(String::as_str), Some("alice"));
        assert_eq!(names.get("bob-key=").map(String::as_str), Some("bob"));
        let transfer = "\
alice-key=	100	200
bob-key=	5	7
unnamed-key=	1	1
";
        assert_eq!(
            parse_transfer(transfer, &names),
            [("alice".to_string(), 100, 200), ("bob".to_string(), 5, 7)]
        );
    }

    #[test]
    fn xray_stats_need_the_api() {
        let config = serde_json::json!({
            "inbounds": [{ "tag": "api", "listen": "127.0.0.1", "port": 10085 }],
            "api": { "tag": "api", "services": ["StatsService"] },
            "stats": {},
        });
        assert_eq!(stats_api(&config).as_deref(), Some("127.0.0.1:10085"));
        let no_stats = serde_json::json!({
            "inbounds": [{ "tag": "api", "port": 10085 }],
            "api": { "tag": "api", "services": ["StatsService"] },
        });
        assert_eq!(stats_api(&no_stats), None);
        let no_service = serde_json::json!({
            "inbounds": [{ "tag": "api", "port": 10085 }],
            "api": { "tag": "api" },
            "stats": {},
        });
        assert_eq!(stats_api(&no_service), None);
    }

    #[test]
    fn xray_stats_are_summed_per_user() {
        let text = serde_json::json!({
            "stat": [
                { "name": "user>>>alice>>>traffic>>>uplink", "value": "100" },
                { "name": "user>>>alice>>>traffic>>>downlink", "value": 200 },
                { "name": "user>>>bob>>>traffic>>>uplink", "value": "5" },
                { "name": "inbound>>>main>>>traffic>>>uplink", "value": "999" },
            ]
        })
        .to_string();
        assert_eq!(
            parse_xray_stats(&text),
            [("alice".to_string(), 100, 200), ("bob".to_string(), 5, 0)]
        );
        assert!(parse_xray_stats("not json").is_empty());
    }
}
