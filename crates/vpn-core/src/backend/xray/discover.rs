//! Picks the site a REALITY inbound borrows its TLS handshake from (`realitySettings.target`
//! and `serverNames`) by probing well-known sites from the server itself.
//!
//! A good target answers with TLS 1.3 and HTTP/2 over X25519 and is close to the server, so
//! the handshake a prober sees looks like the real site's. Each candidate is fetched a few
//! times with curl on the server; those that complete TLS 1.3 + HTTP/2 in all attempts but at
//! most one are ranked by their fastest TLS handshake.

use std::collections::BTreeMap;
use vpn_i18n::tr;

use serde_json::Value;

use super::template::{AUTO_REALITY_SERVER_NAME, AUTO_REALITY_TARGET, XRAY_DISCOVERED};
use crate::backend::inbound::find_tagged;
use crate::error::{config_err, BackendError};
use crate::runner::CommandRunner;

/// Sites probed, all large, long-lived and serving TLS 1.3 + HTTP/2 on their own (not a
/// shared CDN front such as Cloudflare's, whose IP ranges are blocked or watched).
///
/// The probe runs on the server, but the name must also get through the clients' networks:
/// a site blocked by SNI where the clients are (`www.speedtest.net` in a restricted region, for one) works
/// from the server and stalls every client handshake. Sites blocked in the usual client
/// countries stay off this list; [`unreachable`] checks a name from the client side.
pub const CANDIDATES: &[&str] = &[
    "www.microsoft.com",
    "www.apple.com",
    "swdist.apple.com",
    "dl.google.com",
    "www.google.com",
    "www.amazon.com",
    "aws.amazon.com",
    "addons.mozilla.org",
    "www.mozilla.org",
    "www.samsung.com",
    "www.nvidia.com",
    "www.amd.com",
    "www.intel.com",
    "www.oracle.com",
    "www.dell.com",
    "www.hp.com",
    "www.asus.com",
    "www.logitech.com",
    "www.sony.com",
    "www.yahoo.com",
    "www.bing.com",
    "www.wikipedia.org",
    "github.com",
];

/// Probes per candidate; a candidate must pass every one but one.
const ATTEMPTS: usize = 3;

/// Fetches `https://<site>/` for each site argument, `ATTEMPTS` times, all sites in
/// parallel. Prints `<site> <http version> <seconds until TLS was up>` per successful fetch.
/// curl must negotiate TLS 1.3 (and X25519 where it can pin curves) or the fetch fails.
const PROBE_SCRIPT: &str = r#"command -v curl >/dev/null 2>&1 || { echo "curl is not installed" >&2; exit 127; }
curves=
curl --help all 2>/dev/null | grep -q -- '--curves' && curves='--curves X25519'
attempts=$1; shift
for site in "$@"; do
  (
    i=0
    while [ "$i" -lt "$attempts" ]; do
      i=$((i + 1))
      if out=$(curl -s -o /dev/null --max-time 4 --tlsv1.3 --http2 $curves -w '%{http_version} %{time_appconnect}' "https://$site/" 2>/dev/null); then
        echo "$site $out"
      fi
    done
  ) &
done
wait
"#;

/// Replace [`AUTO_REALITY_TARGET`] and [`AUTO_REALITY_SERVER_NAME`] in the REALITY inbounds of
/// `config`. An inbound whose previous version (same tag, in `previous`) had a real target
/// keeps it, and with it the server name in existing client links; otherwise the candidates
/// are probed from the server (once, however many inbounds ask).
pub(super) async fn fill_auto_targets<R: CommandRunner + ?Sized>(
    runner: &R,
    config: &mut Value,
    previous: Option<&Value>,
) -> Result<(), BackendError> {
    if !mentions_auto(config) {
        return Ok(());
    }
    let old_inbounds = previous
        .and_then(|p| p.get("inbounds"))
        .and_then(Value::as_array);
    let mut discovered: Option<String> = None;
    if let Some(inbounds) = config.get_mut("inbounds").and_then(Value::as_array_mut) {
        for inbound in inbounds {
            let old = inbound
                .get("tag")
                .and_then(Value::as_str)
                .and_then(|tag| find_tagged(old_inbounds?, tag))
                .and_then(|old| old.pointer("/streamSettings/realitySettings"))
                .and_then(previous_site);
            let Some(reality) = inbound.pointer_mut("/streamSettings/realitySettings") else {
                continue;
            };
            if !mentions_auto(reality) {
                continue;
            }
            let (target, name) = if let Some(old) = old {
                old
            } else {
                let site = match &discovered {
                    Some(site) => site.clone(),
                    None => discovered.insert(discover(runner).await?).clone(),
                };
                (format!("{site}:443"), site)
            };
            fill(reality, &target, &name)?;
        }
    }
    if mentions_auto(config) {
        return Err(config_err(tr!(
            "{AUTO_REALITY_TARGET} and {AUTO_REALITY_SERVER_NAME} only work as \
             streamSettings.realitySettings.target and serverNames[] of an inbound"
        )));
    }
    Ok(())
}

/// Probe [`CANDIDATES`] from the server and return the best site.
pub async fn discover<R: CommandRunner + ?Sized>(runner: &R) -> Result<String, BackendError> {
    let args: Vec<String> = ["-c", PROBE_SCRIPT, "sh"]
        .into_iter()
        .map(str::to_string)
        .chain([ATTEMPTS.to_string()])
        .chain(CANDIDATES.iter().map(ToString::to_string))
        .collect();
    let out = runner
        .run("sh", &args)
        .await?
        .check(tr!("REALITY target discovery"))?;
    best_site(&out.stdout).ok_or_else(|| {
        config_err(tr!(
            "no candidate site completed TLS 1.3 + HTTP/2 reliably from this server; set \
             realitySettings.target and serverNames yourself"
        ))
    })
}

/// Attempts per site in [`unreachable`]; one completed handshake is enough.
const REACH_ATTEMPTS: usize = 2;

/// Opens `https://<site>/` for each site argument, `$1` times, every attempt in parallel.
/// Prints `<site>` per attempt whose TLS handshake completed, whatever the HTTP answer.
const REACH_SCRIPT: &str = r#"command -v curl >/dev/null 2>&1 || { echo "curl is not installed" >&2; exit 127; }
attempts=$1; shift
for site in "$@"; do
  i=0
  while [ "$i" -lt "$attempts" ]; do
    i=$((i + 1))
    (
      t=$(curl -s -o /dev/null --max-time 5 -w '%{time_appconnect}' "https://$site/" 2>/dev/null)
      case "$t" in ''|0|0.0*) ;; *) echo "$site" ;; esac
    ) &
  done
done
wait
"#;

/// Of the server names `sites`, those whose TLS handshake never completes from the machine
/// `runner` runs commands on, in the order given. Run on a client-side node (a split routing
/// entry) to find REALITY server names blocked by SNI there: the entry then can't connect to
/// an exit that uses one, though the exit itself serves it fine.
pub async fn unreachable<R: CommandRunner + ?Sized>(
    runner: &R,
    sites: &[String],
) -> Result<Vec<String>, BackendError> {
    if sites.is_empty() {
        return Ok(Vec::new());
    }
    for site in sites {
        crate::backend::validate_host(site)?;
    }
    let args: Vec<String> = ["-c", REACH_SCRIPT, "sh"]
        .into_iter()
        .map(str::to_string)
        .chain([REACH_ATTEMPTS.to_string()])
        .chain(sites.iter().cloned())
        .collect();
    let out = runner
        .run("sh", &args)
        .await?
        .check(tr!("REALITY server name check"))?;
    let reached: Vec<&str> = out.stdout.lines().map(str::trim).collect();
    Ok(sites
        .iter()
        .filter(|s| !reached.contains(&s.as_str()))
        .cloned()
        .collect())
}

/// The site with the fastest handshake among those that passed enough probes.
fn best_site(output: &str) -> Option<String> {
    let mut times: BTreeMap<&str, Vec<f64>> = BTreeMap::new();
    for line in output.lines() {
        let mut fields = line.split_whitespace();
        let (Some(site), Some(version), Some(time)) = (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        // korsai-ignore[silent-error]: a handshake time curl printed that is no number counts as a failed attempt for that site, as a missing line does
        let Ok(time) = time.parse::<f64>() else {
            continue;
        };
        // Only sites we asked about: the output is the server's and the result goes into the
        // config.
        if version == "2" && time > 0.0 && CANDIDATES.contains(&site) {
            times.entry(site).or_default().push(time);
        }
    }
    times
        .into_iter()
        .filter(|(_, t)| t.len() + 1 >= ATTEMPTS)
        .map(|(site, t)| (site, t.into_iter().fold(f64::INFINITY, f64::min)))
        .min_by(|a, b| a.1.total_cmp(&b.1))
        .map(|(site, _)| site.to_string())
}

/// Target and first server name of an already installed REALITY inbound, if both are real.
fn previous_site(reality: &Value) -> Option<(String, String)> {
    let real = |v: &Value| {
        v.as_str()
            .filter(|s| !s.is_empty() && !XRAY_DISCOVERED.contains(s))
            .map(str::to_string)
    };
    let target = reality
        .get("target")
        .or_else(|| reality.get("dest"))
        .and_then(real)?;
    let name = reality
        .get("serverNames")
        .and_then(|n| n.get(0))
        .and_then(real)?;
    Some((target, name))
}

/// Put `target` and `name` in place of the placeholders of one `realitySettings`.
fn fill(reality: &mut Value, target: &str, name: &str) -> Result<(), BackendError> {
    let map = reality
        .as_object_mut()
        .ok_or_else(|| config_err(tr!("realitySettings must be an object")))?;
    let mut auto_target = false;
    for key in ["target", "dest"] {
        if let Some(v) = map.get_mut(key) {
            if v.as_str() == Some(AUTO_REALITY_TARGET) {
                *v = Value::from(target);
                auto_target = true;
            }
        }
    }
    let names = map.get_mut("serverNames").and_then(Value::as_array_mut);
    let auto_name = match names {
        Some(names) if names.is_empty() && auto_target => {
            names.push(Value::from(name));
            true
        }
        Some(names) => {
            let mut any = false;
            for n in names.iter_mut() {
                if n.as_str() == Some(AUTO_REALITY_SERVER_NAME) {
                    *n = Value::from(name);
                    any = true;
                }
            }
            any
        }
        None if auto_target => {
            map.insert("serverNames".into(), Value::from(vec![name]));
            true
        }
        None => false,
    };
    if auto_target != auto_name {
        return Err(config_err(tr!(
            "use {AUTO_REALITY_TARGET} (realitySettings.target) together with \
             {AUTO_REALITY_SERVER_NAME} (realitySettings.serverNames): the server name must be \
             served by the target"
        )));
    }
    Ok(())
}

/// Whether `v` contains a discovery placeholder anywhere.
fn mentions_auto(v: &Value) -> bool {
    match v {
        Value::String(s) => XRAY_DISCOVERED.contains(&s.as_str()),
        Value::Array(items) => items.iter().any(mentions_auto),
        Value::Object(map) => map.values().any(mentions_auto),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::runner::CommandOutput;
    use crate::test_support::FakeRunner;

    fn config(reality: Value) -> Value {
        json!({ "inbounds": [{
            "tag": "in",
            "protocol": "vless",
            "streamSettings": { "security": "reality", "realitySettings": reality }
        }]})
    }

    fn auto() -> Value {
        json!({ "target": AUTO_REALITY_TARGET, "serverNames": [AUTO_REALITY_SERVER_NAME] })
    }

    fn reality(config: &Value) -> &Value {
        &config["inbounds"][0]["streamSettings"]["realitySettings"]
    }

    const PROBES: &str = "\
www.apple.com 2 0.120
www.microsoft.com 2 0.050
www.microsoft.com 2 0.060
www.apple.com 2 0.110
dl.google.com 2 0.010
www.amazon.com 1.1 0.001
www.amazon.com 1.1 0.001
www.amazon.com 1.1 0.001
evil.example 2 0.000001
evil.example 2 0.000001
evil.example 2 0.000001
garbage
";

    #[test]
    fn best_site_needs_reliable_tls13_h2() {
        // dl.google.com passed once of three; amazon spoke HTTP/1.1; evil was never asked.
        assert_eq!(best_site(PROBES).as_deref(), Some("www.microsoft.com"));
        assert_eq!(best_site(""), None);
    }

    #[tokio::test]
    async fn fills_from_probe_once() {
        let runner = FakeRunner::new(vec![CommandOutput::ok(PROBES)]);
        let handle = runner.clone();
        let mut c = config(auto());
        let mut second = c["inbounds"][0].clone();
        second["tag"] = json!("b");
        c["inbounds"].as_array_mut().unwrap().push(second);
        fill_auto_targets(&runner, &mut c, None).await.unwrap();
        for inbound in c["inbounds"].as_array().unwrap() {
            let r = &inbound["streamSettings"]["realitySettings"];
            assert_eq!(r["target"], "www.microsoft.com:443");
            assert_eq!(r["serverNames"], json!(["www.microsoft.com"]));
        }
        let calls = handle.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "sh");
        assert_eq!(calls[0].1[3], ATTEMPTS.to_string());
        assert_eq!(
            calls[0].1[4..],
            CANDIDATES
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        );
    }

    #[tokio::test]
    async fn reinstall_keeps_previous_site_without_probing() {
        let runner = FakeRunner::new(vec![]);
        let handle = runner.clone();
        let previous =
            config(json!({ "target": "www.apple.com:443", "serverNames": ["www.apple.com"] }));
        let mut c = config(auto());
        fill_auto_targets(&runner, &mut c, Some(&previous))
            .await
            .unwrap();
        assert_eq!(reality(&c)["target"], "www.apple.com:443");
        assert_eq!(reality(&c)["serverNames"], json!(["www.apple.com"]));
        assert!(handle.calls().is_empty());
    }

    #[tokio::test]
    async fn empty_server_names_get_the_site() {
        let runner = FakeRunner::new(vec![CommandOutput::ok(PROBES)]);
        let mut c = config(json!({ "target": AUTO_REALITY_TARGET }));
        fill_auto_targets(&runner, &mut c, None).await.unwrap();
        assert_eq!(reality(&c)["serverNames"], json!(["www.microsoft.com"]));
    }

    #[tokio::test]
    async fn literal_config_is_untouched() {
        let runner = FakeRunner::new(vec![]);
        let handle = runner.clone();
        let literal = config(json!({ "target": "a.com:443", "serverNames": ["a.com"] }));
        let mut c = literal.clone();
        fill_auto_targets(&runner, &mut c, None).await.unwrap();
        assert_eq!(c, literal);
        assert!(handle.calls().is_empty());
    }

    #[tokio::test]
    async fn rejects_misuse() {
        let ok = || FakeRunner::new(vec![CommandOutput::ok(PROBES)]);
        // A server name not served by the discovered target.
        let mut c = config(json!({ "target": AUTO_REALITY_TARGET, "serverNames": ["a.com"] }));
        assert!(fill_auto_targets(&ok(), &mut c, None).await.is_err());
        // A placeholder outside realitySettings.
        let mut c = config(auto());
        c["log"] = json!({ "access": AUTO_REALITY_TARGET });
        assert!(fill_auto_targets(&ok(), &mut c, None).await.is_err());
        // Nothing passed the probes.
        let mut c = config(auto());
        let none = FakeRunner::new(vec![CommandOutput::ok("")]);
        let err = fill_auto_targets(&none, &mut c, None).await.unwrap_err();
        assert!(err.to_string().contains("no candidate site"), "{err}");
    }

    #[test]
    fn candidates_leave_out_sites_blocked_where_clients_are() {
        assert!(!CANDIDATES.contains(&"www.speedtest.net"));
    }

    #[tokio::test]
    async fn unreachable_lists_names_without_a_handshake() {
        let sites: Vec<String> = ["www.microsoft.com", "www.speedtest.net", "dl.google.com"]
            .map(String::from)
            .into();
        // microsoft completed once of two, google twice, speedtest never; noise is ignored.
        let runner = FakeRunner::new(vec![CommandOutput::ok(
            "dl.google.com\nwww.microsoft.com\ndl.google.com\nevil.example\n",
        )]);
        let handle = runner.clone();
        assert_eq!(
            unreachable(&runner, &sites).await.unwrap(),
            vec!["www.speedtest.net".to_string()]
        );
        let calls = handle.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].1[3], REACH_ATTEMPTS.to_string());
        assert_eq!(calls[0].1[4..], sites[..]);
    }

    #[tokio::test]
    async fn unreachable_checks_names_and_skips_empty() {
        let runner = FakeRunner::new(vec![]);
        let handle = runner.clone();
        assert!(unreachable(&runner, &[]).await.unwrap().is_empty());
        assert!(unreachable(&runner, &["a.com; reboot".into()])
            .await
            .is_err());
        assert!(handle.calls().is_empty());
    }

    #[test]
    fn probe_scripts_are_valid_sh() {
        for script in [PROBE_SCRIPT, REACH_SCRIPT] {
            let out = std::process::Command::new("sh")
                .args(["-n", "-c", script])
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}
