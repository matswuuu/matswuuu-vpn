use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Serialize;
use tauri::{AppHandle, Emitter, State};
use tokio::task::JoinSet;
use vpn_i18n::tr;
use vpn_server::api::NodeKind;

use crate::ipcheck::{self, IpReport};
use crate::net::{self, Fetch};
use crate::remote::ServerUrl;
use crate::trace;
use crate::tunnel::check::Probe;
use crate::tunnel::Tunnel;
use crate::view::Session;
use crate::{App, CmdResult};

/// Attempts (best one wins) and time per attempt when pinging a server.
const PING_TRIES: usize = 3;
const PING_TIMEOUT: Duration = Duration::from_secs(2);

/// The speed test server: Cloudflare's public one, which needs no key.
const SPEED_HOST: &str = "speed.cloudflare.com";
/// Bytes to download (at most: the deadline may cut it short) and to upload.
const DOWNLOAD_BYTES: u64 = 20_000_000;
const UPLOAD_BYTES: usize = 1_000_000;
/// How long each half of the speed test may take.
const SPEED_DEADLINE: Duration = Duration::from_secs(10);
/// Event with the live readings of a running speed test.
const SPEED_TEST_EVENT: &str = "speed_test";
/// At most one live reading this often, in milliseconds.
const SPEED_REPORT_MS: u64 = 120;

// ---- pings ----------------------------------------------------------------------------------

/// How far one protocol user's connection is.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionPing {
    /// The protocol user's id.
    pub id: String,
    /// The best round-trip, in milliseconds.
    pub ms: Option<u64>,
    /// Why it didn't answer.
    pub error: Option<String>,
}

/// The TCP address of a node's machine, for pinging a server whose VPN port speaks no TCP
/// (AmneziaWG, mKCP): its SSH port, or the vpn-server's own address for the local node.
fn node_endpoint(s: &Session, node: &str) -> Option<(String, u16)> {
    let n = s.snapshot.nodes.iter().find(|n| n.id == node)?;
    match &n.connection {
        Some(c) if c.kind == NodeKind::Ssh => Some((c.host.clone(), c.port)),
        _ => {
            let url = ServerUrl::parse(&s.server.url).ok()?;
            Some((url.host, url.port))
        }
    }
}

/// Ping the servers of these protocol users (the best of a few TCP round-trips), in
/// parallel. A VPN endpoint that doesn't answer is tried over the node's SSH address.
#[tauri::command]
pub(crate) async fn ping_connections(
    state: State<'_, App>,
    ids: Vec<String>,
) -> CmdResult<Vec<ConnectionPing>> {
    let targets = state.session(|s| {
        ids.iter()
            .filter_map(|id| {
                let u = s.user(id)?;
                let (host, port) = u.config.server();
                Some((
                    id.clone(),
                    host.to_string(),
                    port,
                    node_endpoint(s, &u.node),
                ))
            })
            .collect::<Vec<_>>()
    })?;
    let mut set = JoinSet::new();
    for (id, host, port, fallback) in targets {
        set.spawn(vpn_i18n::scoped(async move {
            let (ms, error) = match net::ping(&Probe::Direct, &host, port, PING_TRIES, PING_TIMEOUT)
                .await
            {
                Ok(ms) => (Some(ms), None),
                Err(e) => match fallback {
                    Some((host, port)) => {
                        match net::ping(&Probe::Direct, &host, port, PING_TRIES, PING_TIMEOUT).await
                        {
                            Ok(ms) => (Some(ms), None),
                            Err(_) => (None, Some(e)),
                        }
                    }
                    None => (None, Some(e)),
                },
            };
            ConnectionPing { id, ms, error }
        }));
    }
    let mut pings = Vec::new();
    while let Some(joined) = set.join_next().await {
        if let Ok(ping) = joined {
            pings.push(ping);
        }
    }
    // The order asked for, for a stable list.
    pings.sort_by_key(|p| ids.iter().position(|id| *id == p.id).unwrap_or(usize::MAX));
    Ok(pings)
}

// ---- route ----------------------------------------------------------------------------------

/// Where this device connects to `node`: a protocol user's server on it; else its machine
/// (known to admins only).
fn route_target(s: &Session, node: &str) -> Option<trace::Target> {
    let n = s.snapshot.nodes.iter().find(|n| n.id == node)?;
    let machine = n.connection.as_ref().and_then(|c| match c.kind {
        NodeKind::Ssh => Some((c.host.clone(), c.port)),
        NodeKind::Local => ServerUrl::parse(&s.server.url)
            .ok()
            .map(|url| (url.host, url.port)),
    });
    // The account's own subscriptions first: what this device would connect through.
    let me = &s.snapshot.me.account.id;
    let user = s
        .snapshot
        .users
        .iter()
        .filter(|u| u.node == node)
        .min_by_key(|u| u.account.as_ref() != Some(me));
    match user {
        Some(u) => {
            let (host, port) = u.config.server();
            Some(trace::Target {
                host: host.to_string(),
                port,
                fallback: machine,
            })
        }
        None => machine.map(|(host, port)| trace::Target {
            host,
            port,
            fallback: None,
        }),
    }
}

/// The route from this device to `node`: the routers on the way, their round trips, and
/// roughly where they are. With `url`, on from the node to that site too, as the node traces it
/// (through the vpn-server), both at once.
#[tauri::command]
pub(crate) async fn trace_route(
    app: AppHandle,
    state: State<'_, App>,
    tunnel: State<'_, Tunnel>,
    node: String,
    url: Option<String>,
) -> CmdResult<trace::Route> {
    let target = state
        .session(|s| route_target(s, &node))?
        .ok_or_else(|| tr!("this device has no address of that server"))?;
    let site = url
        .as_deref()
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .map(trace::site)
        .transpose()?;
    let client = match &site {
        Some(_) => Some(state.client()?.0),
        None => None,
    };
    let from_node = async {
        let (Some(site), Some(client)) = (&site, &client) else {
            return None;
        };
        Some(
            client
                .trace_from_node(&node, &site.host, site.port)
                .await
                .map_err(|e| e.to_string()),
        )
    };
    let (route, traced) = tokio::join!(trace::trace(target, trace::Context::new(&app)), from_node);
    let mut route = route?;
    if let (Some(site), Some(traced)) = (&site, traced) {
        trace::onward(&mut route, site, traced);
    }
    let probe = tunnel.probe().await;
    trace::locate(&probe, &mut route).await;
    Ok(route)
}

// ---- speed test -----------------------------------------------------------------------------

/// A speed test: round-trip, download and upload rates, and how much was moved.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SpeedTest {
    pub ping_ms: Option<u64>,
    /// Megabits per second.
    pub download_mbps: Option<f64>,
    pub upload_mbps: Option<f64>,
    pub download_bytes: u64,
    pub upload_bytes: u64,
    /// What failed, if something did (the rest is still measured).
    pub error: Option<String>,
}

/// A live reading of a running speed test: what is measured now, and what is known so far.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SpeedReading {
    /// What runs now: "ping", "download" or "upload".
    pub phase: &'static str,
    pub ping_ms: Option<u64>,
    pub download_mbps: Option<f64>,
    pub upload_mbps: Option<f64>,
    /// Bytes moved so far in this phase.
    pub bytes: u64,
}

fn report(
    app: &AppHandle,
    phase: &'static str,
    ping_ms: Option<u64>,
    download_mbps: Option<f64>,
    upload_mbps: Option<f64>,
    bytes: u64,
) {
    // korsai-ignore[silent-error]: live progress for the window, which may be closed meanwhile; the command's result carries the outcome (the speed test's final numbers)
    let _ = app.emit(
        SPEED_TEST_EVENT,
        SpeedReading {
            phase,
            ping_ms,
            download_mbps,
            upload_mbps,
            bytes,
        },
    );
}

/// A `net::fetch` progress callback: the phase's running rate, reported every so often.
/// `download_mbps` is the finished download's, for the upload phase to carry along.
fn watcher(
    app: &AppHandle,
    phase: &'static str,
    ping_ms: Option<u64>,
    download_mbps: Option<f64>,
) -> Arc<dyn Fn(u64) + Send + Sync> {
    let app = app.clone();
    let started = Instant::now();
    let last = Arc::new(AtomicU64::new(0));
    Arc::new(move |bytes| {
        let ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        if ms < last.load(Ordering::Relaxed) + SPEED_REPORT_MS {
            return;
        }
        last.store(ms, Ordering::Relaxed);
        let mbps = net::mbps(bytes, started.elapsed());
        let (down, up) = if phase == "download" {
            (Some(mbps), None)
        } else {
            (download_mbps, Some(mbps))
        };
        report(&app, phase, ping_ms, down, up, bytes);
    })
}

/// Measure the route in use (through the VPN when one is up): ping, download and upload.
/// Live readings go to the window as [`SPEED_TEST_EVENT`]s while it runs.
#[tauri::command]
pub(crate) async fn speed_test(app: AppHandle, tunnel: State<'_, Tunnel>) -> CmdResult<SpeedTest> {
    let probe = tunnel.probe().await;
    let mut result = SpeedTest {
        ping_ms: None,
        download_mbps: None,
        upload_mbps: None,
        download_bytes: 0,
        upload_bytes: 0,
        error: None,
    };

    report(&app, "ping", None, None, None, 0);
    result.ping_ms = net::ping(&probe, SPEED_HOST, 443, PING_TRIES, PING_TIMEOUT)
        .await
        .ok();

    // Download: streamed, keeping what arrives before the deadline.
    report(&app, "download", result.ping_ms, None, None, 0);
    let path = format!("/__down?bytes={DOWNLOAD_BYTES}");
    let download = net::fetch(
        &probe,
        Fetch {
            host: SPEED_HOST,
            port: 443,
            tls: true,
            method: hyper::Method::GET,
            path: &path,
            body: hyper::body::Bytes::new(),
            deadline: SPEED_DEADLINE,
            progress: Some(watcher(&app, "download", result.ping_ms, None)),
        },
    )
    .await;
    match download {
        Ok(x) if x.bytes > 0 => {
            result.download_bytes = x.bytes;
            result.download_mbps = Some(net::mbps(x.bytes, x.elapsed));
            report(
                &app,
                "download",
                result.ping_ms,
                result.download_mbps,
                None,
                x.bytes,
            );
        }
        Ok(_) => result.error = Some(tr!("the speed test server sent nothing")),
        Err(e) => result.error = Some(e),
    }

    // Upload: the whole body, or nothing measured.
    report(
        &app,
        "upload",
        result.ping_ms,
        result.download_mbps,
        None,
        0,
    );
    let upload = net::fetch(
        &probe,
        Fetch {
            host: SPEED_HOST,
            port: 443,
            tls: true,
            method: hyper::Method::POST,
            path: "/__up",
            body: vec![0u8; UPLOAD_BYTES].into(),
            deadline: SPEED_DEADLINE,
            progress: Some(watcher(
                &app,
                "upload",
                result.ping_ms,
                result.download_mbps,
            )),
        },
    )
    .await;
    match upload {
        Ok(x) => {
            result.upload_bytes = UPLOAD_BYTES as u64;
            result.upload_mbps = Some(net::mbps(UPLOAD_BYTES as u64, x.elapsed));
            report(
                &app,
                "upload",
                result.ping_ms,
                result.download_mbps,
                result.upload_mbps,
                UPLOAD_BYTES as u64,
            );
            if !(200..300).contains(&x.status) {
                result
                    .error
                    .get_or_insert(tr!("the speed test server answered HTTP {}", x.status));
            }
        }
        Err(e) => {
            result.error.get_or_insert(e);
        }
    }
    Ok(result)
}

// ---- IP check -------------------------------------------------------------------------------

/// Event with every IP checking service's answer so far.
const IP_CHECK_EVENT: &str = "ip_check";

#[derive(Debug, Clone, Serialize)]
struct IpCheckEvent<'a> {
    /// The check the UI asked for, so it can tell an older one's answers apart.
    run: u32,
    reports: &'a [IpReport],
}

/// Which IP address popular services (in Russia and worldwide) see over the route in use, and
/// what they tell about it. Each service's answer goes to the window as an [`IP_CHECK_EVENT`]
/// as it comes; `run` is passed back in them.
#[tauri::command]
pub(crate) async fn ip_check(
    app: AppHandle,
    tunnel: State<'_, Tunnel>,
    run: u32,
) -> CmdResult<Vec<IpReport>> {
    let probe = tunnel.probe().await;
    let update = move |reports: &[IpReport]| {
        // korsai-ignore[silent-error]: live progress for the window, which may be closed meanwhile; the command's result carries the outcome (every report the IP check made)
        let _ = app.emit(IP_CHECK_EVENT, IpCheckEvent { run, reports });
    };
    Ok(ipcheck::check(&probe, update).await?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_check_events_serialize_for_the_ui() {
        let reports = ipcheck::pending();
        let v = serde_json::to_value(IpCheckEvent {
            run: 3,
            reports: &reports,
        })
        .unwrap();
        assert_eq!(v["run"], 3);
        assert_eq!(v["reports"].as_array().unwrap().len(), reports.len());
        assert_eq!(v["reports"][0]["done"], false);
    }

    #[test]
    fn results_serialize_for_the_ui() {
        let ping = ConnectionPing {
            id: "u1".into(),
            ms: Some(42),
            error: None,
        };
        assert_eq!(
            serde_json::to_value(&ping).unwrap(),
            serde_json::json!({ "id": "u1", "ms": 42, "error": null })
        );
        let speed = SpeedTest {
            ping_ms: Some(10),
            download_mbps: Some(1.5),
            upload_mbps: None,
            download_bytes: 100,
            upload_bytes: 0,
            error: None,
        };
        let v = serde_json::to_value(&speed).unwrap();
        assert_eq!(v["pingMs"], 10);
        assert_eq!(v["downloadMbps"], 1.5);
        assert_eq!(v["uploadMbps"], serde_json::Value::Null);
        let reading = SpeedReading {
            phase: "upload",
            ping_ms: Some(10),
            download_mbps: Some(1.5),
            upload_mbps: Some(0.4),
            bytes: 300,
        };
        assert_eq!(
            serde_json::to_value(&reading).unwrap(),
            serde_json::json!({ "phase": "upload", "pingMs": 10, "downloadMbps": 1.5, "uploadMbps": 0.4, "bytes": 300 })
        );
    }
}
