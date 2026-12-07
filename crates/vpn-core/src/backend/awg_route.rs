//! What an amneziawg connector puts on the server outside the configs: policy routing that
//! sends the AmneziaWG clients' packets into the tun of a sing-box or xray instance, and the
//! systemd hooks that keep it in place.
//!
//! # Why systemd drop-ins
//!
//! The routing is kernel state (`ip rule`, routes in a table of its own, the tun's
//! `rp_filter`) that nothing persists, and part of it goes with the tun: sing-box creates the
//! tun again on every restart, which `install`, every connector and `install-split` cause, and
//! the kernel drops the default route through it each time. So the routing is set up by one
//! idempotent script, [`script_path`] (`up [--wait]` / `down`), run on each event that needs
//! it:
//!
//! - **B's unit starts** (`sing-box`, `xray` or `xray@<instance>`): a drop-in on that unit
//!   ([`b_dropin`]) runs `up --wait` as `ExecStartPost`, which waits up to 10 s for the tun and
//!   then routes into it. It is written by the sing-box or xray backend when it applies the
//!   connector's inbound, since only that backend knows its unit. It does nothing until the
//!   script exists, and its failure never fails the unit.
//! - **The AmneziaWG interface starts** (`awg-quick@<interface>`, also at boot): a drop-in on
//!   that unit ([`a_dropin`]) runs `up`, so the rule (and, fail-closed, the blackhole) is in
//!   place even when B doesn't start. With `fail_closed`, a script that fails there fails the
//!   interface: no clients rather than clients leaving the server directly.
//! - **The connector is applied** on the AmneziaWG side: the backend writes the script and its
//!   drop-in and runs `up --wait` (`resources/awg-route/apply.sh`).
//!
//! A dedicated unit would have to follow B's restarts too (`PartOf=`, whose stop would also
//! take the fail-closed blackhole away), and udev or `.device` units for the tun aren't there
//! on every VPS (containers have no udev). Drop-ins hang the hooks on the units that already
//! cause the events, survive reinstalls of either side (which only rewrite configs) and are
//! plain files that each side's uninstall removes: `amneziawg uninstall` the script, the
//! routing and both drop-ins of the connectors starting at that interface; `sing-box
//! uninstall` and `xray uninstall` the drop-in on their unit (the AmneziaWG side stays, so
//! fail-closed clients stay offline instead of leaking).
//!
//! The rule names its interface (`iif`), which the kernel keeps while the interface is gone
//! (detached), so restarting awg-quick needs nothing; the routes name the tun or nothing.
//! Two connectors need their own `table`, `priority` and tun, which applying one checks
//! against the scripts of the others.

use crate::backend::connector::{AwgPolicyRoute, AwgTun, Connector, ConnectorSide};
use crate::error::{config_err, BackendError};
use crate::runner::CommandRunner;
use vpn_i18n::tr;

/// Where the route scripts live.
pub const LIB_DIR: &str = "/usr/local/lib/matswuuu-vpn";
/// Where the drop-ins go: `<unit>.service.d/` under it.
pub const SYSTEMD_DIR: &str = "/etc/systemd/system";
/// File name prefix of the drop-ins, followed by `<id>.conf`. The uninstall scripts find the
/// drop-ins (and from them the connectors) by it.
const DROPIN_PREFIX: &str = "matswuuu-vpn-awg-route-";
/// The line in each route script saying what it routes, so other connectors can be checked
/// against it.
const META: &str = "# matswuuu-vpn awg-route";
/// Metric of the route into the tun; the blackhole's is higher, so it only serves while the
/// tun route is gone.
const TUN_METRIC: u32 = 1;
const BLACKHOLE_METRIC: u32 = 4096;
/// How long `up --wait` waits for the tun: 50 times 0.2 s.
const WAIT_STEPS: u32 = 50;

const APPLY_SCRIPT: &str = include_str!("../../resources/awg-route/apply.sh");
const HOOK_SCRIPT: &str = include_str!("../../resources/awg-route/hook.sh");

/// The route script of connector `id`.
pub fn script_path(id: &str) -> String {
    format!("{LIB_DIR}/awg-route-{id}.sh")
}

/// The drop-in of connector `id` on systemd `unit` (without `.service`).
pub fn dropin_path(unit: &str, id: &str) -> String {
    format!("{SYSTEMD_DIR}/{unit}.service.d/{DROPIN_PREFIX}{id}.conf")
}

/// The unit running AmneziaWG interface `interface`.
fn awg_unit(interface: &str) -> String {
    format!("awg-quick@{interface}")
}

/// The route script of connector `id` from AmneziaWG interface `interface` (see the module
/// docs). POSIX sh; every value in it is validated to need no quoting.
pub fn route_script(id: &str, interface: &str, route: &AwgPolicyRoute) -> String {
    let AwgPolicyRoute {
        tun,
        table,
        priority,
        fail_closed,
    } = route;
    let fail_closed = u8::from(*fail_closed);
    format!(
        r#"#!/bin/sh
# Managed by matswuuu-vpn: the policy routing of AmneziaWG connector "{id}", which sends the
# clients of {interface} into {tun}, the tun of a sing-box or xray instance on this server.
# Run with `up` by awg-quick@{interface} and by that instance's unit (systemd drop-ins named
# {DROPIN_PREFIX}{id}.conf), with `down` when the connector goes; running it again changes
# nothing.
{META} id={id} interface={interface} tun={tun} table={table} priority={priority}
set -u
IFACE={interface}
TUN={tun}
TABLE={table}
PRIORITY={priority}
FAIL_CLOSED={fail_closed}

tun_up() {{
  [ -n "$(ip link show dev "$TUN" up 2>/dev/null)" ]
}}

drop_rules() {{
  while ip rule del iif "$IFACE" lookup "$TABLE" priority "$PRIORITY" 2>/dev/null; do :; done
}}

case "${{1:-}}" in
up)
  drop_rules
  ip rule add iif "$IFACE" lookup "$TABLE" priority "$PRIORITY" || exit 1
  if [ "$FAIL_CLOSED" = 1 ]; then
    # While the tun is gone the clients get nothing, rather than leaving this server directly.
    ip route replace blackhole default table "$TABLE" metric {BLACKHOLE_METRIC} || exit 1
  fi
  if [ "${{2:-}}" = --wait ]; then
    i=0
    while ! tun_up && [ "$i" -lt {WAIT_STEPS} ]; do
      sleep 0.2
      i=$((i + 1))
    done
  fi
  if ! tun_up; then
    echo "awg-route {id}: $TUN is not up; its unit routes into it once it starts" >&2
    exit 0
  fi
  # Replies come in on the tun from internet addresses routed elsewhere, which strict
  # reverse path filtering drops. The kernel takes the higher of this and conf/all.
  echo 2 >"/proc/sys/net/ipv4/conf/$TUN/rp_filter" || exit 1
  ip route replace default dev "$TUN" table "$TABLE" metric {TUN_METRIC} || exit 1
  ;;
down)
  drop_rules
  ip route del default table "$TABLE" metric {TUN_METRIC} 2>/dev/null
  ip route del blackhole default table "$TABLE" metric {BLACKHOLE_METRIC} 2>/dev/null
  exit 0
  ;;
*)
  echo "usage: $0 up [--wait] | down" >&2
  exit 2
  ;;
esac
"#
    )
}

/// The drop-in on B's `unit` for connector `id`: after the unit starts, route into its tun
/// again. Ignored (`-`) when it fails, and a no-op until the route script exists.
pub fn b_dropin(unit: &str, id: &str) -> String {
    let script = script_path(id);
    format!(
        "# Managed by matswuuu-vpn: AmneziaWG connector \"{id}\". {unit} creates the connector's tun\n\
         # on every start, and the kernel drops the route into it when it goes: route into it again.\n\
         [Service]\n\
         ExecStartPost=-/bin/sh -c 'if [ -x {script} ]; then exec {script} up --wait; fi'\n"
    )
}

/// The drop-in on `awg-quick@<interface>` for connector `id`: set the routing up when the
/// interface starts. Fail-closed, its failure fails the interface.
pub fn a_dropin(interface: &str, id: &str, route: &AwgPolicyRoute) -> String {
    let script = script_path(id);
    let (ignore, why) = if route.fail_closed {
        ("", "without it (fail-closed) the interface doesn't start")
    } else {
        ("-", "if it fails, the clients leave this server directly")
    };
    format!(
        "# Managed by matswuuu-vpn: AmneziaWG connector \"{id}\". Routes the clients of {interface}\n\
         # into {tun}; {why}.\n\
         [Service]\n\
         ExecStartPost={ignore}{script} up\n",
        tun = route.tun
    )
}

/// The tun inbound of `connector` when `side` makes this instance its B end.
pub(crate) fn inbound_tun(connector: &Connector, side: ConnectorSide) -> Option<&AwgTun> {
    side.has_inbound()
        .then(|| connector.inbound.as_any().downcast_ref::<AwgTun>())
        .flatten()
}

/// On B (the sing-box or xray instance run by `unit`): install the drop-in that routes into
/// the tun of `connector` whenever `unit` starts, when `side` gives this instance the tun.
/// Before the restart that creates the tun, so it already runs then.
pub(crate) async fn install_b_hook<R: CommandRunner + ?Sized>(
    runner: &R,
    unit: &str,
    connector: &Connector,
    side: ConnectorSide,
) -> Result<(), BackendError> {
    if inbound_tun(connector, side).is_none() {
        return Ok(());
    }
    let args = [
        "-c".to_string(),
        HOOK_SCRIPT.to_string(),
        "bash".to_string(),
        dropin_path(unit, &connector.id),
        b_dropin(unit, &connector.id),
    ];
    runner.run("bash", &args).await?.check(tr!(
        "installing the {unit} hook of connector {:?}",
        connector.id
    ))?;
    Ok(())
}

/// What an installed route script says it routes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Installed {
    pub id: String,
    pub interface: String,
    pub tun: String,
    pub table: u32,
    pub priority: u32,
}

/// Parse the [`META`] lines of the route scripts.
fn parse_installed(text: &str) -> Vec<Installed> {
    text.lines()
        .filter_map(|line| {
            let rest = line.strip_prefix(META)?;
            let field = |key: &str| {
                rest.split_whitespace()
                    .find_map(|kv| kv.strip_prefix(key)?.strip_prefix('='))
            };
            Some(Installed {
                id: field("id")?.to_string(),
                interface: field("interface")?.to_string(),
                tun: field("tun")?.to_string(),
                table: field("table")?.parse().ok()?,
                priority: field("priority")?.parse().ok()?,
            })
        })
        .collect()
}

/// The amneziawg connectors set up on the server, from their route scripts.
async fn installed<R: CommandRunner + ?Sized>(runner: &R) -> Result<Vec<Installed>, BackendError> {
    const LIST: &str = r#"for f in "$1"/awg-route-*.sh; do
  [ -f "$f" ] && grep -h -e "^$2 " -- "$f"
done
exit 0"#;
    let args = ["-c", LIST, "sh", LIB_DIR, META].map(str::to_string);
    let out = runner
        .run("sh", &args)
        .await?
        .check(tr!("listing amneziawg connectors"))?;
    Ok(parse_installed(&out.stdout))
}

/// Refuse a connector whose table, rule priority or tun another one (another id) uses.
fn check_conflicts(
    id: &str,
    route: &AwgPolicyRoute,
    others: &[Installed],
) -> Result<(), BackendError> {
    for other in others.iter().filter(|o| o.id != id) {
        let clash = if other.table == route.table {
            tr!("routing table {}", route.table)
        } else if other.priority == route.priority {
            tr!("ip rule priority {}", route.priority)
        } else if other.tun == route.tun {
            tr!("tun {}", route.tun)
        } else {
            continue;
        };
        return Err(config_err(tr!(
            "amneziawg connector {:?} (from {}) already uses {clash}; give connector {id:?} \
             another one",
            other.id,
            other.interface
        )));
    }
    Ok(())
}

/// On A (AmneziaWG `interface`): install and bring up the routing of connector `id` into the
/// tun of `route`, replacing an earlier apply of the same id.
pub(crate) async fn apply_route<R: CommandRunner + ?Sized>(
    runner: &R,
    id: &str,
    interface: &str,
    route: &AwgPolicyRoute,
) -> Result<(), BackendError> {
    check_conflicts(id, route, &installed(runner).await?)?;
    let args = [
        "-c".to_string(),
        APPLY_SCRIPT.to_string(),
        "bash".to_string(),
        id.to_string(),
        script_path(id),
        route_script(id, interface, route),
        dropin_path(&awg_unit(interface), id),
        a_dropin(interface, id, route),
    ];
    runner
        .run("bash", &args)
        .await?
        .check(tr!("amneziawg connector {id:?}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::connector::{sample_awg_route, sample_awg_tun};
    use crate::backend::Socks5;
    use crate::runner::CommandOutput;
    use crate::test_support::FakeRunner;

    #[test]
    fn paths() {
        assert_eq!(
            script_path("ru"),
            "/usr/local/lib/matswuuu-vpn/awg-route-ru.sh"
        );
        assert_eq!(
            dropin_path("xray@relay", "ru"),
            "/etc/systemd/system/xray@relay.service.d/matswuuu-vpn-awg-route-ru.conf"
        );
    }

    #[test]
    fn route_script_routes_into_the_tun() {
        let script = route_script("ru", "awg0", &sample_awg_route());
        assert!(script.starts_with("#!/bin/sh\n"));
        assert!(script.contains(
            "\n# matswuuu-vpn awg-route id=ru interface=awg0 tun=awg-sb table=100 priority=100\n"
        ));
        for line in [
            "IFACE=awg0",
            "TUN=awg-sb",
            "TABLE=100",
            "PRIORITY=100",
            "FAIL_CLOSED=1",
            r#"  ip rule add iif "$IFACE" lookup "$TABLE" priority "$PRIORITY" || exit 1"#,
            r#"    ip route replace blackhole default table "$TABLE" metric 4096 || exit 1"#,
            r#"  echo 2 >"/proc/sys/net/ipv4/conf/$TUN/rp_filter" || exit 1"#,
            r#"  ip route replace default dev "$TUN" table "$TABLE" metric 1 || exit 1"#,
            r#"    while ! tun_up && [ "$i" -lt 50 ]; do"#,
        ] {
            assert!(script.lines().any(|l| l == line), "missing {line:?}");
        }
        // It never touches the main table or other rules.
        assert!(!script.contains("table main"));
        assert!(!script.contains("auto_route"));

        let open = AwgPolicyRoute {
            fail_closed: false,
            ..sample_awg_route()
        };
        assert!(route_script("ru", "awg0", &open).contains("\nFAIL_CLOSED=0\n"));
    }

    /// The generated script is valid POSIX sh, and `down`/unknown commands behave without
    /// root: `ip` is replaced by a stub that logs its arguments.
    #[test]
    fn route_script_runs() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        let log = dir.path().join("ip.log");
        let ip = bin.join("ip");
        // `ip rule del` succeeds once, so the loop removes exactly one copy.
        std::fs::write(
            &ip,
            format!(
                "#!/bin/sh\necho \"$*\" >>{log}\ncase \"$*\" in\n  'rule del'*) [ -e {log}.done ] && exit 2; touch {log}.done ;;\n  'link show'*) exit 0 ;;\nesac\nexit 0\n",
                log = log.display()
            ),
        )
        .unwrap();
        let exec = <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o755);
        std::fs::set_permissions(&ip, exec).unwrap();
        let script = dir.path().join("route.sh");
        std::fs::write(&script, route_script("ru", "awg0", &sample_awg_route())).unwrap();
        crate::test_support::assert_command_ok("sh", &["-n"], &script);

        let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
        let run = |arg: &str| {
            std::process::Command::new("sh")
                .arg(&script)
                .arg(arg)
                .env("PATH", &path)
                .output()
                .unwrap()
        };
        let out = run("down");
        assert!(out.status.success(), "{out:?}");
        assert_eq!(
            std::fs::read_to_string(&log).unwrap(),
            "rule del iif awg0 lookup 100 priority 100\n\
             rule del iif awg0 lookup 100 priority 100\n\
             route del default table 100 metric 1\n\
             route del blackhole default table 100 metric 4096\n"
        );

        // `up` while the tun is missing: the rule and the blackhole, then it stops quietly.
        std::fs::remove_file(&log).unwrap();
        let out = run("up");
        assert!(out.status.success(), "{out:?}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("awg-sb is not up"));
        assert_eq!(
            std::fs::read_to_string(&log).unwrap(),
            "rule del iif awg0 lookup 100 priority 100\n\
             rule add iif awg0 lookup 100 priority 100\n\
             route replace blackhole default table 100 metric 4096\n\
             link show dev awg-sb up\n"
        );
        assert_eq!(run("sideways").status.code(), Some(2));
    }

    #[test]
    fn dropins() {
        let b = b_dropin("sing-box", "ru");
        assert!(b.contains("\n[Service]\nExecStartPost=-/bin/sh -c 'if [ -x /usr/local/lib/matswuuu-vpn/awg-route-ru.sh ]; then exec /usr/local/lib/matswuuu-vpn/awg-route-ru.sh up --wait; fi'\n"));
        assert!(b.starts_with("# Managed by matswuuu-vpn"));

        let a = a_dropin("awg0", "ru", &sample_awg_route());
        assert!(a.ends_with(
            "[Service]\nExecStartPost=/usr/local/lib/matswuuu-vpn/awg-route-ru.sh up\n"
        ));
        let open = AwgPolicyRoute {
            fail_closed: false,
            ..sample_awg_route()
        };
        assert!(a_dropin("awg0", "ru", &open)
            .ends_with("ExecStartPost=-/usr/local/lib/matswuuu-vpn/awg-route-ru.sh up\n"));
    }

    fn resources() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("resources")
    }

    /// The scripts, and each uninstall script with the functions put in front of it.
    #[test]
    fn scripts_are_valid_bash() {
        let dir = resources().join("awg-route");
        for script in ["apply.sh", "hook.sh", "uninstall.sh"] {
            crate::test_support::assert_command_ok("bash", &["-n"], &dir.join(script));
        }
        let lib = std::fs::read_to_string(dir.join("uninstall.sh")).unwrap();
        let tmp = tempfile::tempdir().unwrap();
        for backend in ["amneziawg", "sing-box", "xray"] {
            let main =
                std::fs::read_to_string(resources().join(backend).join("uninstall.sh")).unwrap();
            let path = tmp.path().join(format!("{backend}.sh"));
            std::fs::write(&path, format!("{lib}{main}")).unwrap();
            crate::test_support::assert_command_ok("bash", &["-n"], &path);
        }
    }

    /// What the uninstall scripts run, on a fake root: B's uninstall takes its own drop-ins,
    /// AmneziaWG's the connectors starting at its interface, and nothing else goes.
    #[test]
    fn uninstall_functions_remove_what_belongs_to_the_unit() {
        let root = tempfile::tempdir().unwrap();
        let systemd = root.path().join("systemd");
        let lib = root.path().join("lib");
        let bin = root.path().join("bin");
        let put = |rel: &str, text: &str| {
            let path = root.path().join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, text).unwrap();
        };
        let drop =
            |unit: &str, id: &str| format!("systemd/{unit}.service.d/{DROPIN_PREFIX}{id}.conf");
        for (unit, id) in [
            ("awg-quick@awg0", "ru"),
            ("sing-box", "ru"),
            ("awg-quick@awg1", "de"),
            ("xray@relay", "de"),
        ] {
            put(&drop(unit, id), "[Service]\n");
        }
        put("systemd/sing-box.service.d/mine.conf", "[Service]\n");
        let down = root.path().join("down.log");
        for id in ["ru", "de"] {
            put(
                &format!("lib/awg-route-{id}.sh"),
                &format!("echo \"{id} $1\" >>{}\n", down.display()),
            );
        }
        put(
            "bin/systemctl",
            &format!(
                "#!/bin/sh\necho \"$*\" >>{}/systemctl.log\n",
                root.path().display()
            ),
        );
        let exec = <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o755);
        std::fs::set_permissions(bin.join("systemctl"), exec).unwrap();
        let functions =
            std::fs::read_to_string(resources().join("awg-route/uninstall.sh")).unwrap();
        let run = |call: &str| {
            let out = std::process::Command::new("bash")
                .arg("-c")
                .arg(format!("set -eo pipefail\n{functions}\n{call}"))
                .env("MATSWUUU_VPN_SYSTEMD_DIR", &systemd)
                .env("MATSWUUU_VPN_LIB_DIR", &lib)
                .env(
                    "PATH",
                    format!("{}:{}", bin.display(), std::env::var("PATH").unwrap()),
                )
                .output()
                .unwrap();
            assert!(out.status.success(), "{call}: {out:?}");
            String::from_utf8(out.stdout).unwrap()
        };
        let exists = |rel: &str| root.path().join(rel).exists();

        // sing-box goes: its hook, not the user's own drop-in, nor the AmneziaWG side.
        assert_eq!(
            run("awg_route_remove_hooks sing-box"),
            "removed the sing-box hook of AmneziaWG connector ru; its policy routing stays with AmneziaWG\n"
        );
        assert!(!exists(&drop("sing-box", "ru")));
        assert!(exists("systemd/sing-box.service.d/mine.conf"));
        assert!(exists(&drop("awg-quick@awg0", "ru")) && exists("lib/awg-route-ru.sh"));
        // Nothing left to remove: no output, no reload.
        assert_eq!(run("awg_route_remove_hooks sing-box"), "");
        assert_eq!(run("awg_route_remove_hooks xray"), "");

        // awg0 goes: connector ru entirely (routing down first), de stays.
        let out = run("awg_route_remove_connectors awg-quick@awg0");
        assert_eq!(
            out,
            format!(
                "removed AmneziaWG connector ru: its policy routing, {}/awg-route-ru.sh and its systemd drop-ins\n",
                lib.display()
            )
        );
        assert_eq!(std::fs::read_to_string(&down).unwrap(), "ru down\n");
        assert!(!exists("lib/awg-route-ru.sh"));
        assert!(!exists("systemd/awg-quick@awg0.service.d"));
        assert!(exists("lib/awg-route-de.sh") && exists(&drop("xray@relay", "de")));

        // awg1 goes: de with its hook on xray@relay, and the now empty directories.
        run("awg_route_remove_connectors awg-quick@awg1");
        assert!(!exists("systemd/xray@relay.service.d"));
        assert!(!lib.exists());
        assert_eq!(
            std::fs::read_to_string(root.path().join("systemctl.log")).unwrap(),
            "daemon-reload\ndaemon-reload\ndaemon-reload\n"
        );
    }

    #[tokio::test]
    async fn b_hook_only_for_the_tun_inbound() {
        let runner = FakeRunner::new(vec![]);
        let handle = runner.clone();
        let connector = Connector::new("ru", sample_awg_tun(), sample_awg_route());
        install_b_hook(&runner, "sing-box", &connector, ConnectorSide::Inbound)
            .await
            .unwrap();
        let calls = handle.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "bash");
        assert_eq!(
            calls[0].1,
            [
                "-c".to_string(),
                HOOK_SCRIPT.into(),
                "bash".into(),
                "/etc/systemd/system/sing-box.service.d/matswuuu-vpn-awg-route-ru.conf".into(),
                b_dropin("sing-box", "ru"),
            ]
        );

        // Not B, or not this connector type: nothing.
        install_b_hook(&runner, "sing-box", &connector, ConnectorSide::Outbound)
            .await
            .unwrap();
        let socks = Connector::new(
            "s",
            Socks5::new("127.0.0.1", 1),
            Socks5::new("127.0.0.1", 1),
        );
        install_b_hook(&runner, "sing-box", &socks, ConnectorSide::Inbound)
            .await
            .unwrap();
        assert_eq!(handle.calls().len(), 1);

        let failing = FakeRunner::new(vec![CommandOutput::fail(1, "read-only file system")]);
        let err = install_b_hook(&failing, "xray", &connector, ConnectorSide::Inbound)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("read-only"), "{err}");
    }

    #[test]
    fn installed_scripts_parse() {
        let text =
            "# matswuuu-vpn awg-route id=a interface=awg0 tun=awg-a table=100 priority=100\n\
                    # matswuuu-vpn awg-route id=b interface=awg1 tun=t2 table=x priority=1\n\
                    # matswuuu-vpn awg-route id=c interface=awg1 tun=t3 table=101 priority=101\n";
        assert_eq!(
            parse_installed(text),
            [
                Installed {
                    id: "a".into(),
                    interface: "awg0".into(),
                    tun: "awg-a".into(),
                    table: 100,
                    priority: 100
                },
                Installed {
                    id: "c".into(),
                    interface: "awg1".into(),
                    tun: "t3".into(),
                    table: 101,
                    priority: 101
                },
            ]
        );
        // A script parses back to what it was made from.
        let script = route_script("ru", "awg0", &sample_awg_route());
        assert_eq!(parse_installed(&script)[0].tun, "awg-sb");
    }

    #[test]
    fn conflicts() {
        let other = |id: &str, tun: &str, table, priority| Installed {
            id: id.into(),
            interface: "awg0".into(),
            tun: tun.into(),
            table,
            priority,
        };
        let route = sample_awg_route();
        // The same id is the connector itself, applied again.
        check_conflicts("ru", &route, &[other("ru", "awg-sb", 100, 100)]).unwrap();
        check_conflicts("ru", &route, &[other("de", "awg-de", 101, 101)]).unwrap();
        for (clash, others) in [
            ("routing table 100", other("de", "awg-de", 100, 101)),
            ("ip rule priority 100", other("de", "awg-de", 101, 100)),
            ("tun awg-sb", other("de", "awg-sb", 101, 101)),
        ] {
            let err = check_conflicts("ru", &route, &[others]).unwrap_err();
            assert!(err.to_string().contains(clash), "{err}");
        }
    }

    #[tokio::test]
    async fn apply_route_checks_then_installs() {
        let runner = FakeRunner::new(vec![]);
        let handle = runner.clone();
        apply_route(&runner, "ru", "awg0", &sample_awg_route())
            .await
            .unwrap();
        let calls = handle.calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].0, "sh");
        assert_eq!(calls[0].1[3..], [LIB_DIR, META]);
        assert_eq!(calls[1].0, "bash");
        assert_eq!(
            calls[1].1,
            [
                "-c".to_string(),
                APPLY_SCRIPT.into(),
                "bash".into(),
                "ru".into(),
                "/usr/local/lib/matswuuu-vpn/awg-route-ru.sh".into(),
                route_script("ru", "awg0", &sample_awg_route()),
                "/etc/systemd/system/awg-quick@awg0.service.d/matswuuu-vpn-awg-route-ru.conf"
                    .into(),
                a_dropin("awg0", "ru", &sample_awg_route()),
            ]
        );

        // Another connector on table 100: refused before anything is written.
        let runner = FakeRunner::new(vec![CommandOutput::ok(
            "# matswuuu-vpn awg-route id=de interface=awg1 tun=awg-de table=100 priority=200\n",
        )]);
        let handle = runner.clone();
        let err = apply_route(&runner, "ru", "awg0", &sample_awg_route())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("routing table 100"), "{err}");
        assert_eq!(handle.calls().len(), 1);
    }
}
