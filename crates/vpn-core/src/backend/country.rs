//! The country a node is in (ISO 3166-1 alpha-2), as split routing uses it to pick an exit.
//!
//! Detection runs on the node itself: it asks a few public "where am I" endpoints with curl and
//! keeps the answer they agree on. Nothing about the node is sent from the machine running
//! vpn-server or the app; the endpoints only see the node's own address, as any site it visits
//! does.

use std::collections::BTreeMap;
use vpn_i18n::tr;

use crate::error::{config_err, BackendError};
use crate::runner::CommandRunner;

/// `code` as an upper-case ISO 3166-1 alpha-2 code, or an error. Only the shape is checked
/// (two ASCII letters), not the list of assigned codes: a new or reserved code only means its
/// rule set doesn't exist, which the probe or `sing-box` reports.
pub fn normalize(code: &str) -> Result<String, BackendError> {
    let code = code.trim();
    if code.len() == 2 && code.chars().all(|c| c.is_ascii_alphabetic()) {
        Ok(code.to_ascii_uppercase())
    } else {
        Err(config_err(tr!(
            "invalid country {code:?}: expected an ISO 3166-1 alpha-2 code such as DE"
        )))
    }
}

/// Endpoints asked, in order of preference when they disagree. Each prints the caller's
/// country; `trace` prints `key=value` lines, of which `loc` is the country.
const SOURCES: &[&str] = &["cloudflare", "ipinfo", "ifconfig"];

/// Prints `<source> <answer>` for each endpoint that answered, all in parallel.
const PROBE_SCRIPT: &str = r#"command -v curl >/dev/null 2>&1 || { echo "curl is not installed" >&2; exit 127; }
( v=$(curl -s --max-time 5 https://1.1.1.1/cdn-cgi/trace 2>/dev/null | sed -n 's/^loc=//p'); [ -n "$v" ] && echo "cloudflare $v" ) &
( v=$(curl -s --max-time 5 https://ipinfo.io/country 2>/dev/null); [ -n "$v" ] && echo "ipinfo $v" ) &
( v=$(curl -s --max-time 5 https://ifconfig.co/country-iso 2>/dev/null); [ -n "$v" ] && echo "ifconfig $v" ) &
wait
"#;

/// Detect the country of the machine `runner` runs commands on.
pub async fn detect<R: CommandRunner + ?Sized>(runner: &R) -> Result<String, BackendError> {
    let args = ["-c", PROBE_SCRIPT].map(str::to_string);
    let out = runner
        .run("sh", &args)
        .await?
        .check(tr!("country detection"))?;
    pick(&out.stdout).ok_or_else(|| {
        config_err(tr!(
            "could not tell the node's country: the lookup services gave no usable or \
             matching answer; set the country by hand"
        ))
    })
}

/// The country from the probe output: the answer most sources gave. When two or more sources
/// answered, at least two must agree; a single answer is taken as it is.
fn pick(output: &str) -> Option<String> {
    let mut votes: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut answered = 0;
    for line in output.lines() {
        let mut fields = line.split_whitespace();
        let (Some(source), Some(answer)) = (fields.next(), fields.next()) else {
            continue;
        };
        // Only sources we asked: the output is the node's and the result goes into routing.
        let Some(rank) = SOURCES.iter().position(|s| *s == source) else {
            continue;
        };
        // Cloudflare answers `XX` for unknown and `T1` for Tor.
        let Ok(code) = normalize(answer) else {
            continue;
        };
        if code == "XX" {
            continue;
        }
        answered += 1;
        votes.entry(code).or_default().push(rank);
    }
    let needed = if answered >= 2 { 2 } else { 1 };
    votes
        .into_iter()
        .filter(|(_, ranks)| ranks.len() >= needed)
        // Most votes, then the most preferred source.
        .max_by_key(|(_, ranks)| (ranks.len(), std::cmp::Reverse(ranks.iter().min().copied())))
        .map(|(code, _)| code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::CommandOutput;
    use crate::test_support::FakeRunner;

    #[test]
    fn normalize_accepts_two_letters_only() {
        assert_eq!(normalize(" de ").unwrap(), "DE");
        for bad in ["", "D", "DEU", "D1", "дe"] {
            assert!(normalize(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn pick_needs_agreement_when_several_answer() {
        assert_eq!(
            pick("cloudflare NL\nipinfo NL\nifconfig DE\n").as_deref(),
            Some("NL")
        );
        assert_eq!(pick("ipinfo fi\n").as_deref(), Some("FI"));
        // Two disagreeing answers: no country.
        assert_eq!(pick("cloudflare NL\nipinfo DE\n"), None);
        // Unknown sources, garbage and Cloudflare's XX don't count.
        assert_eq!(
            pick("evil US\nevil US\ncloudflare XX\nipinfo <html>\nifconfig SE\n").as_deref(),
            Some("SE")
        );
        assert_eq!(pick(""), None);
    }

    #[tokio::test]
    async fn detect_runs_the_probe_on_the_node() {
        let runner = FakeRunner::new(vec![CommandOutput::ok("cloudflare DE\nipinfo DE\n")]);
        let handle = runner.clone();
        assert_eq!(detect(&runner).await.unwrap(), "DE");
        let calls = handle.calls();
        assert_eq!(calls[0].0, "sh");
        assert!(calls[0].1[1].contains("cdn-cgi/trace"));

        let runner = FakeRunner::new(vec![CommandOutput::ok("")]);
        assert!(detect(&runner).await.is_err());
    }

    #[test]
    fn probe_script_is_valid_sh() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("probe.sh");
        std::fs::write(&path, PROBE_SCRIPT).unwrap();
        crate::test_support::assert_command_ok("sh", &["-n"], &path);
    }
}
