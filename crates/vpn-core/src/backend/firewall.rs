//! Opening ports in a server's own firewall, so clients get to what was just set up there.
//!
//! The firewalls handled are an active ufw, an active firewalld, or iptables/ip6tables rules
//! that reject what they don't allow (as Oracle Cloud's Ubuntu images have: only port 22, then
//! `-A INPUT -j REJECT`). A firewall at the provider (security group, cloud firewall) is out
//! of reach from here.
//!
//! Ports are only ever opened. Removing a protocol leaves its rules alone: another service may
//! listen on the same port, and closing it would cut that off.

use std::fmt;
use std::net::IpAddr;

use vpn_i18n::tr;

use crate::error::BackendError;
use crate::runner::CommandRunner;

/// The transport protocol a port is opened for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

impl fmt::Display for Proto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A port, or an inclusive range of ports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PortRange {
    pub first: u16,
    pub last: u16,
}

impl PortRange {
    /// `first..=last`, or `None` unless `0 < first <= last`.
    pub fn new(first: u16, last: u16) -> Option<Self> {
        (first != 0 && first <= last).then_some(Self { first, last })
    }

    /// The ranges in a port list like xray's: `443`, `1000-2000` or `80,443,1000-2000`.
    /// Parts that aren't ports are left out.
    pub fn parse_list(s: &str) -> Vec<Self> {
        s.split(',')
            .filter_map(|part| {
                let part = part.trim();
                let (first, last) = part.split_once('-').unwrap_or((part, part));
                Self::new(first.trim().parse().ok()?, last.trim().parse().ok()?)
            })
            .collect()
    }
}

impl From<u16> for PortRange {
    fn from(port: u16) -> Self {
        Self {
            first: port,
            last: port,
        }
    }
}

impl fmt::Display for PortRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.first == self.last {
            write!(f, "{}", self.first)
        } else {
            write!(f, "{}-{}", self.first, self.last)
        }
    }
}

/// Whether an inbound listening on `listen` (unset: every address) is reachable from other
/// machines: not a loopback address (`127.0.0.0/8`, `::1`, `localhost`) or a unix socket.
pub(crate) fn listens_publicly(listen: Option<&str>) -> bool {
    let Some(listen) = listen.map(str::trim).filter(|l| !l.is_empty()) else {
        return true;
    };
    if listen.starts_with('/') || listen.starts_with('@') {
        return false;
    }
    let bare = listen.trim_start_matches('[').trim_end_matches(']');
    if bare.eq_ignore_ascii_case("localhost") {
        return false;
    }
    !bare.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// `ports` sorted, without repeats.
pub(crate) fn dedup(mut ports: Vec<(PortRange, Proto)>) -> Vec<(PortRange, Proto)> {
    ports.sort_by_key(|(range, proto)| (*proto, *range));
    ports.dedup();
    ports
}

/// Opens each `$N` (`<port>/<proto>` or `<first>-<last>/<proto>`) in the machine's own
/// firewall, if one is active: ufw, firewalld, or iptables rules that reject what they don't
/// allow. Prints what it opened them in, one per line; prints nothing when no firewall is in
/// the way. Fails, saying what went wrong, if a firewall didn't take a port.
pub const OPEN_PORTS_SCRIPT: &str = r#"managed=""
failed=""
fail() { echo "$1" >&2; failed=1; }
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active'; then
  managed=1
  ok=1
  for a in "$@"; do
    ufw allow "$(printf '%s' "$a" | tr - :)" >/dev/null || { fail "ufw allow $a failed"; ok=""; }
  done
  [ -n "$ok" ] && echo ufw
fi
if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
  managed=1
  ok=1
  for a in "$@"; do
    firewall-cmd --permanent --add-port="$a" >/dev/null || { fail "firewall-cmd --add-port=$a failed"; ok=""; }
  done
  firewall-cmd --reload >/dev/null || { fail "firewall-cmd --reload failed"; ok=""; }
  [ -n "$ok" ] && echo firewalld
fi
# ufw and firewalld keep iptables' rules themselves.
if [ -z "$managed" ]; then
  saved=""
  for t in iptables ip6tables; do
    command -v "$t" >/dev/null 2>&1 || continue
    rules="$("$t" -S INPUT 2>/dev/null)" || continue
    printf '%s\n' "$rules" | grep -Eq '^-P INPUT DROP|^-A INPUT -j (REJECT|DROP)' || continue
    ok=1
    for a in "$@"; do
      proto="${a#*/}"
      port="$(printf '%s' "${a%/*}" | tr - :)"
      "$t" -C INPUT -p "$proto" --dport "$port" -j ACCEPT 2>/dev/null ||
        "$t" -I INPUT 1 -p "$proto" --dport "$port" -j ACCEPT ||
        { fail "$t: accepting $a failed"; ok=""; }
    done
    [ -n "$ok" ] && echo "$t"
    saved=1
  done
  if [ -n "$saved" ]; then
    if command -v netfilter-persistent >/dev/null 2>&1; then netfilter-persistent save >/dev/null 2>&1
    elif [ -d /etc/iptables ]; then
      iptables-save > /etc/iptables/rules.v4 2>/dev/null
      command -v ip6tables-save >/dev/null 2>&1 && ip6tables-save > /etc/iptables/rules.v6 2>/dev/null
    elif command -v service >/dev/null 2>&1; then service iptables save >/dev/null 2>&1
    fi
  fi
fi
[ -z "$failed" ]"#;

/// What [`open_ports`] names in its error.
fn program() -> String {
    tr!("opening ports in the firewall")
}

/// Open `ports` in the server's own firewall (see the [module docs](self)), in one run.
/// Returns what they were opened in (`ufw`, `firewalld`, `iptables`, `ip6tables`): nothing
/// when no firewall is in the way, or when there are no ports (then nothing runs).
///
/// Rules are only added, never removed: uninstalling what needed them leaves them, since
/// another service may share the port.
pub async fn open_ports<R: CommandRunner + ?Sized>(
    runner: &R,
    ports: &[(PortRange, Proto)],
) -> Result<Vec<String>, BackendError> {
    if ports.is_empty() {
        return Ok(Vec::new());
    }
    let mut args = vec![
        "-c".to_string(),
        OPEN_PORTS_SCRIPT.to_string(),
        "sh".to_string(),
    ];
    args.extend(
        ports
            .iter()
            .map(|(range, proto)| format!("{range}/{proto}")),
    );
    let out = runner.run("sh", &args).await?.check(program())?;
    Ok(out
        .stdout
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect())
}

/// `ports` for people: `TCP 443, 8443 and UDP 443`.
pub fn describe(ports: &[(PortRange, Proto)]) -> String {
    let parts: Vec<String> = [Proto::Tcp, Proto::Udp]
        .into_iter()
        .filter_map(|proto| {
            let list: Vec<String> = ports
                .iter()
                .filter(|(_, p)| *p == proto)
                .map(|(range, _)| range.to_string())
                .collect();
            (!list.is_empty()).then(|| tr!("{} {}", proto.as_str().to_uppercase(), list.join(", ")))
        })
        .collect();
    let and = tr!(" and ");
    parts.join(&and)
}

/// Why opening ports failed, without repeating that it was opening ports that failed.
pub fn failure_reason(e: &BackendError) -> String {
    match e {
        BackendError::CommandFailed { stderr, .. } if !stderr.trim().is_empty() => {
            stderr.trim().to_string()
        }
        other => other.to_string(),
    }
}

/// [`open_ports`] for an install: never fails, and says what happened as a note (none
/// without ports). The install stands either way; a port left closed is for the admin to
/// open.
pub(crate) async fn open_and_report<R: CommandRunner + ?Sized>(
    runner: &R,
    ports: &[(PortRange, Proto)],
) -> Vec<String> {
    if ports.is_empty() {
        return Vec::new();
    }
    let what = describe(ports);
    let note = match open_ports(runner, ports).await {
        Ok(opened) if opened.is_empty() => {
            tr!("no firewall on the server needed opening for {what}")
        }
        Ok(opened) => tr!(
            "opened {what} in the server's firewall ({})",
            opened.join(", ")
        ),
        Err(e) => tr!(
            "opening {what} in the server's firewall failed, so clients may not get through: {}",
            failure_reason(&e)
        ),
    };
    vec![note]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::CommandOutput;
    use crate::test_support::FakeRunner;

    fn tcp(port: u16) -> (PortRange, Proto) {
        (port.into(), Proto::Tcp)
    }

    fn udp(port: u16) -> (PortRange, Proto) {
        (port.into(), Proto::Udp)
    }

    #[test]
    fn port_lists_parse() {
        let range = |a, b| PortRange::new(a, b).unwrap();
        assert_eq!(PortRange::parse_list("443"), [443.into()]);
        assert_eq!(
            PortRange::parse_list("80, 443,1000-2000"),
            [80.into(), 443.into(), range(1000, 2000)]
        );
        assert_eq!(
            PortRange::parse_list("0,2000-1000,x,70000,8443"),
            [8443.into()]
        );
        assert!(PortRange::parse_list("env:PORT").is_empty());
        assert_eq!(range(1000, 2000).to_string(), "1000-2000");
        assert_eq!(PortRange::from(443).to_string(), "443");
    }

    #[test]
    fn loopback_and_sockets_are_not_public() {
        for listen in [
            "127.0.0.1",
            "127.8.9.1",
            "::1",
            "[::1]",
            "localhost",
            "/run/x.sock",
            "@x",
        ] {
            assert!(!listens_publicly(Some(listen)), "{listen}");
        }
        for listen in [
            None,
            Some(""),
            Some("0.0.0.0"),
            Some("::"),
            Some("10.0.0.2"),
        ] {
            assert!(listens_publicly(listen), "{listen:?}");
        }
    }

    #[test]
    fn describes_ports_by_protocol() {
        let ports = [tcp(443), tcp(8443), udp(443)];
        assert_eq!(describe(&ports), "TCP 443, 8443 and UDP 443");
        assert_eq!(describe(&[udp(51820)]), "UDP 51820");
        assert_eq!(
            dedup(vec![udp(1), tcp(2), tcp(2), tcp(1)]),
            [tcp(1), tcp(2), udp(1)]
        );
    }

    #[tokio::test]
    async fn open_ports_passes_every_port_and_reads_the_firewalls() {
        let runner = FakeRunner::new(vec![CommandOutput::ok("iptables\nip6tables\n\n")]);
        let handle = runner.clone();
        let ports = [tcp(443), (PortRange::new(1000, 2000).unwrap(), Proto::Udp)];
        let opened = open_ports(&runner, &ports).await.unwrap();
        assert_eq!(opened, ["iptables", "ip6tables"]);
        let calls = handle.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "sh");
        assert_eq!(
            calls[0].1,
            ["-c", OPEN_PORTS_SCRIPT, "sh", "443/tcp", "1000-2000/udp"]
        );
    }

    #[tokio::test]
    async fn open_ports_without_ports_runs_nothing() {
        let runner = FakeRunner::new(vec![]);
        let handle = runner.clone();
        assert!(open_ports(&runner, &[]).await.unwrap().is_empty());
        assert!(open_and_report(&runner, &[]).await.is_empty());
        assert!(handle.calls().is_empty());
    }

    #[tokio::test]
    async fn open_ports_reports_the_scripts_error() {
        let runner = FakeRunner::new(vec![CommandOutput::fail(1, "ufw allow 443/tcp failed\n")]);
        let err = open_ports(&runner, &[tcp(443)]).await.unwrap_err();
        assert!(matches!(err, BackendError::CommandFailed { .. }));
        assert_eq!(failure_reason(&err), "ufw allow 443/tcp failed");
    }

    #[tokio::test]
    async fn reports_never_fail() {
        let report = |out| async move {
            open_and_report(&FakeRunner::new(vec![out]), &[tcp(443), udp(443)]).await
        };
        assert_eq!(
            report(CommandOutput::ok("ufw\n")).await,
            ["opened TCP 443 and UDP 443 in the server's firewall (ufw)"]
        );
        assert_eq!(
            report(CommandOutput::ok("")).await,
            ["no firewall on the server needed opening for TCP 443 and UDP 443"]
        );
        let failed = report(CommandOutput::fail(1, "iptables: accepting 443/udp failed")).await;
        assert_eq!(failed.len(), 1);
        assert!(
            failed[0].starts_with("opening TCP 443 and UDP 443 in the server's firewall failed")
        );
        assert!(failed[0].ends_with(": iptables: accepting 443/udp failed"));
    }

    #[test]
    #[ignore = "needs sh"]
    fn script_is_valid_sh() {
        let ok = std::process::Command::new("sh")
            .args(["-n", "-c", OPEN_PORTS_SCRIPT])
            .status()
            .unwrap()
            .success();
        assert!(ok);
    }

    /// The script against stub firewalls first in PATH (ufw and firewalld inactive, the
    /// Oracle-style iptables rules): every port goes into both iptables, as one rule each.
    #[test]
    #[ignore = "needs sh"]
    fn script_opens_ports_in_rejecting_iptables() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("log");
        let iptables = format!(
            "#!/bin/sh\necho \"$(basename \"$0\") $*\" >> '{}'\n\
             case \"$1\" in -S) echo '-P INPUT ACCEPT'; echo '-A INPUT -j REJECT';; -C) exit 1;; esac\n",
            log.display()
        );
        let stubs = [
            ("iptables", iptables.as_str()),
            ("ip6tables", iptables.as_str()),
            ("ufw", "#!/bin/sh\nexit 1\n"),
            ("firewall-cmd", "#!/bin/sh\nexit 1\n"),
            ("netfilter-persistent", "#!/bin/sh\nexit 0\n"),
        ];
        for (name, script) in stubs {
            let path = dir.path().join(name);
            std::fs::write(&path, script).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let out = std::process::Command::new("sh")
            .args(["-c", OPEN_PORTS_SCRIPT, "sh", "443/tcp", "1000-2000/udp"])
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    dir.path().display(),
                    std::env::var("PATH").unwrap_or_default()
                ),
            )
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            "iptables\nip6tables\n"
        );
        let log = std::fs::read_to_string(&log).unwrap();
        for t in ["iptables", "ip6tables"] {
            for rule in ["-p tcp --dport 443", "-p udp --dport 1000:2000"] {
                let insert = format!("{t} -I INPUT 1 {rule} -j ACCEPT");
                assert_eq!(log.lines().filter(|l| *l == insert).count(), 1, "{log}");
            }
        }
    }
}
