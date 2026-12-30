//! AmneziaWG: WireGuard with traffic obfuscation, run by `awg-quick@<interface>` from
//! `/etc/amnezia/amneziawg/<interface>.conf`.
//!
//! Users are `[Peer]`s named by a `# Name = <user>` comment. Their keys are generated here;
//! the server config only keeps a user's public and preshared keys, so the client config
//! (with the private key) is only available from `add_user`.

mod client;
mod conf;
mod settings;

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use vpn_i18n::tr;

use async_trait::async_trait;

use crate::backend::connector::{AwgPolicyRoute, LinuxInterface};
use crate::backend::firewall::{self, PortRange, Proto};
use crate::backend::service::{self, Package};
use crate::backend::{awg_route, backend_new, backend_with_runner, maintenance, redact};
use crate::backend::{
    check_running, keys, validate_user, Bound, Connector, ConnectorSide, Protocol, VpnBackend,
};
use crate::error::{config_err, BackendError};
use crate::runner::{CommandOutput, CommandRunner, SystemRunner};

pub use client::{AmneziaWgClientConfig, PERSISTENT_KEEPALIVE};
pub use settings::{
    AmneziaWgClientOptions, AmneziaWgServerSettings, AwgVersion, ParamValue, DEFAULT_ADDRESS,
    DEFAULT_ALLOWED_IPS, DEFAULT_LISTEN_PORT,
};

use conf::{split_list, Conf, Section};
use settings::{broadcast, ipv4_net, obfuscation_of, parse_cidr, META_CLIENT_DNS};

/// Where `awg-quick` (and so the `awg-quick@` service) looks for `<interface>.conf`.
pub const CONFIG_DIR: &str = "/etc/amnezia/amneziawg";
pub const DEFAULT_INTERFACE: &str = "awg0";
pub const DEFAULT_CONFIG_PATH: &str = "/etc/amnezia/amneziawg/awg0.conf";
const NAME: &str = Protocol::AmneziaWg.name();
/// Peer metadata naming the user.
const META_NAME: &str = "Name";
const HEADER: &str =
    "Managed by matswuuu-vpn: install, add-user and remove-user rewrite this file.";
pub(crate) const PACKAGE: Package = Package {
    name: NAME,
    check: "command -v awg >/dev/null && command -v awg-quick >/dev/null",
    install_check: None,
    // The module and the tools come from Amnezia's package repository: the OS's package
    // upgrades keep them current (see `maintenance`).
    pinned_check: None,
    restart_units: &[],
    install_script: include_str!("../../../resources/amneziawg/install.sh"),
    // Stops the interface and deletes its config and its amneziawg connectors (routing, route
    // scripts, drop-ins); AmneziaWG goes once no interface is left.
    uninstall_script: concat!(
        include_str!("../../../resources/awg-route/uninstall.sh"),
        include_str!("../../../resources/amneziawg/uninstall.sh")
    ),
};
/// Applies peer changes without dropping other peers' sessions: `awg syncconf` when the
/// interface is up, otherwise (re)start it. `$1` interface, `$2` config file, `$3` service.
const RELOAD_SCRIPT: &str = r#"if systemctl is-active --quiet -- "$3"; then
  awg syncconf "$1" <(awg-quick strip "$2")
else
  systemctl restart -- "$3"
fi"#;

/// Config file of `interface`: `/etc/amnezia/amneziawg/<interface>.conf`.
pub fn interface_config_path(interface: &str) -> PathBuf {
    PathBuf::from(CONFIG_DIR).join(format!("{interface}.conf"))
}

pub struct AmneziaWgBackend<R: CommandRunner> {
    runner: R,
    config_path: PathBuf,
    server_host: String,
    lock: tokio::sync::Mutex<()>,
}

impl AmneziaWgBackend<SystemRunner> {
    backend_new!(DEFAULT_CONFIG_PATH);
}

impl<R: CommandRunner> AmneziaWgBackend<R> {
    // `config_path` names the interface: `.../awg1.conf` is interface `awg1`, run as
    // `awg-quick@awg1`, which reads `/etc/amnezia/amneziawg/awg1.conf`.
    backend_with_runner!();

    /// The interface name: the config file name without `.conf`.
    fn interface(&self) -> Result<String, BackendError> {
        let name = self
            .config_path
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.strip_suffix(".conf"))
            .ok_or_else(|| {
                config_err(tr!(
                    "amneziawg config {} must be named <interface>.conf",
                    self.config_path.display()
                ))
            })?;
        LinuxInterface::new(name).validate()?;
        Ok(name.to_string())
    }

    fn service(interface: &str) -> String {
        format!("awg-quick@{interface}")
    }

    /// The config file's bytes and contents, if it exists.
    async fn read_conf_if_exists(&self) -> Result<Option<(Vec<u8>, Conf)>, BackendError> {
        let Some(bytes) = self.runner.read_file(&self.config_path).await? else {
            return Ok(None);
        };
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| config_err(tr!("amneziawg config is not UTF-8")))?;
        let conf = conf::parse(text)?;
        Ok(Some((bytes, conf)))
    }

    async fn read_conf(&self) -> Result<(Vec<u8>, Conf), BackendError> {
        self.read_conf_if_exists()
            .await?
            .ok_or_else(|| service::config_not_found(NAME, &self.config_path))
    }

    /// The installed config file with its private and preshared keys hidden (see [`redact`]).
    pub async fn redacted_config(&self) -> Result<String, BackendError> {
        let (bytes, _) = self.read_conf().await?;
        // `read_conf` checked it is UTF-8.
        Ok(redact::conf(&String::from_utf8_lossy(&bytes)))
    }

    /// Write `data` to the config file through a temp file next to it.
    async fn write(&self, data: &[u8]) -> Result<(), BackendError> {
        let target = self.runner.canonicalize(&self.config_path).await;
        // Not `.conf`: awg-quick only reads `<interface>.conf`, but keep the directory tidy.
        let tmp = target.with_extension("conf.tmp");
        service::replace_file(&self.runner, &target, &tmp, data, &target, None).await
    }

    /// Write `conf` and make the interface use it: a restart for interface changes, a reload
    /// for peer changes. If that fails, `previous` (the file as it was) is put back and applied
    /// again, so a bad config doesn't stay live.
    async fn apply(
        &self,
        conf: &Conf,
        previous: Option<&[u8]>,
        restart: bool,
    ) -> Result<(), BackendError> {
        let interface = self.interface()?;
        self.write(conf::render(conf, HEADER).as_bytes()).await?;
        let result = self.activate(&interface, restart).await;
        if result.is_err() {
            if let Some(previous) = previous {
                if self.write(previous).await.is_ok() {
                    // korsai-ignore[silent-error]: restoring the old config is best effort; `apply` still returns the activation error of the new one (`result`), so the failure is reported either way
                    let _ = self.activate(&interface, true).await;
                }
            }
        }
        result
    }

    async fn activate(&self, interface: &str, restart: bool) -> Result<(), BackendError> {
        let service = Self::service(interface);
        if restart {
            let out = self
                .runner
                .run("systemctl", &["restart".to_string(), service.clone()])
                .await?;
            if !out.success() {
                return Err(self
                    .service_failed(&service, "systemctl restart", out)
                    .await);
            }
            return check_running(&self.runner, &service).await;
        }
        let path = self.runner.canonicalize(&self.config_path).await;
        let args = [
            "-c".to_string(),
            RELOAD_SCRIPT.to_string(),
            "bash".to_string(),
            interface.to_string(),
            path.to_string_lossy().into_owned(),
            service.clone(),
        ];
        let out = self.runner.run("bash", &args).await?;
        if out.success() {
            Ok(())
        } else {
            Err(self.service_failed(&service, "awg syncconf", out).await)
        }
    }

    /// A failed command's error, with the service's last log lines when it printed nothing.
    async fn service_failed(
        &self,
        service: &str,
        program: &str,
        out: CommandOutput,
    ) -> BackendError {
        let code = out.status;
        let mut stderr = out.error_text();
        if stderr.trim().is_empty() {
            let args = ["-u", service, "-n", "20", "--no-pager", "-o", "cat"].map(str::to_string);
            if let Ok(log) = self.runner.run("journalctl", &args).await {
                stderr = log.stdout;
            }
        }
        BackendError::CommandFailed {
            program: program.to_string(),
            code: Some(code),
            stderr,
        }
    }
}

/// The port clients reach `conf`'s interface on, for the firewall: its `ListenPort`, UDP.
/// WireGuard listens on every address, so there is no loopback to leave out.
fn public_ports(conf: &Conf) -> Vec<(PortRange, Proto)> {
    conf.interface
        .get("ListenPort")
        .and_then(|p| p.trim().parse::<u16>().ok())
        .filter(|p| *p != 0)
        .map(|p| (PortRange::from(p), Proto::Udp))
        .into_iter()
        .collect()
}

fn is_user(peer: &Section, user: &str) -> bool {
    peer.meta(META_NAME) == Some(user)
}

/// The lowest address of the server's IPv4 subnet that is neither the server's nor a peer's.
fn free_address(conf: &Conf) -> Result<Ipv4Addr, BackendError> {
    let (server, net, len) = conf
        .interface
        .list("Address")
        .into_iter()
        .find_map(ipv4_net)
        .ok_or_else(|| config_err(tr!("amneziawg config has no IPv4 Address")))?;
    let taken: Vec<Ipv4Addr> = conf
        .peers
        .iter()
        .flat_map(|p| p.list("AllowedIPs"))
        .filter_map(parse_cidr)
        .filter_map(|(ip, _)| match ip {
            IpAddr::V4(ip) => Some(ip),
            IpAddr::V6(_) => None,
        })
        .chain([server])
        .collect();
    let first = u32::from(net) + 1;
    (first..u32::from(broadcast(net, len)))
        .map(Ipv4Addr::from)
        .find(|ip| !taken.contains(ip))
        .ok_or_else(|| config_err(tr!("no free address left in {net}/{len}")))
}

#[async_trait]
impl<R: CommandRunner + 'static> VpnBackend for AmneziaWgBackend<R> {
    type ServerSettings = AmneziaWgServerSettings;
    type ClientOptions = AmneziaWgClientOptions;
    type ClientConfig = AmneziaWgClientConfig;

    fn name(&self) -> &'static str {
        NAME
    }

    /// Install AmneziaWG if needed and write the interface config from `settings`, keeping
    /// the peers (and, unless the settings set them, the server key and obfuscation
    /// parameters, so existing client configs keep working). Then (re)start the interface and
    /// open its port in the firewall (see [`VpnBackend::install`]).
    async fn install(
        &self,
        settings: &AmneziaWgServerSettings,
    ) -> Result<Vec<String>, BackendError> {
        settings.validate()?;
        let interface = self.interface()?;
        PACKAGE.install(&self.runner).await?;
        // A reboot into a kernel the module wasn't built for builds it before the interface
        // comes up. Not worth failing the install over: the hourly maintenance retries it.
        let mut notes = Vec::new();
        if let Err(e) = maintenance::install_module_guard(&self.runner).await {
            notes.push(tr!(
                "installing the boot check of the amneziawg module failed: {e}"
            ));
        }
        let _guard = self.lock.lock().await;

        let existing = self.read_conf_if_exists().await?;
        let conf = settings.resolve(existing.as_ref().map(|(_, c)| c))?;
        service::systemctl(&self.runner, "enable", &Self::service(&interface)).await?;
        self.apply(&conf, existing.as_ref().map(|(b, _)| b.as_slice()), true)
            .await?;
        notes.extend(firewall::open_and_report(&self.runner, &public_ports(&conf)).await);
        Ok(notes)
    }

    /// Add a peer with the first free address of the server's subnet. A user with the same
    /// name is replaced (and their old client config stops working).
    async fn add_user(
        &self,
        user: &str,
        options: &AmneziaWgClientOptions,
    ) -> Result<AmneziaWgClientConfig, BackendError> {
        validate_user(user)?;
        options.validate()?;
        self.interface()?;
        PACKAGE.ensure_installed(&self.runner).await?;
        let _guard = self.lock.lock().await;

        let (bytes, mut conf) = self.read_conf().await?;
        let interface = &conf.interface;
        let server_private = interface
            .get("PrivateKey")
            .ok_or_else(|| config_err(tr!("amneziawg config has no PrivateKey")))?;
        let server_public_key = keys::wg_public_key(server_private)?;
        let port = match options.port {
            Some(port) => port,
            None => interface
                .get("ListenPort")
                .and_then(|p| p.parse().ok())
                .ok_or_else(|| config_err(tr!("amneziawg config has no valid ListenPort")))?,
        };
        let mtu = interface.get("MTU").and_then(|m| m.parse().ok());
        let obfuscation = obfuscation_of(interface).into_iter().collect();
        let dns = match &options.dns {
            Some(dns) => dns.clone(),
            None => interface
                .meta(META_CLIENT_DNS)
                .map_or_else(Vec::new, |v| split_list(v).map(str::to_string).collect()),
        };

        conf.peers.retain(|p| !is_user(p, user));
        let ip = free_address(&conf)?;
        let private_key = keys::generate_wg_private_key()?;
        let preshared_key = keys::random_base64::<32>()?;
        let mut peer = Section::default();
        peer.push_meta(META_NAME, user);
        peer.push("PublicKey", keys::wg_public_key(&private_key)?);
        peer.push("PresharedKey", &preshared_key);
        peer.push("AllowedIPs", format!("{ip}/32"));
        conf.peers.push(peer);

        let config = AmneziaWgClientConfig {
            name: user.to_string(),
            private_key,
            tunnel_address: format!("{ip}/32"),
            dns,
            mtu,
            obfuscation,
            server_public_key,
            preshared_key,
            allowed_ips: options
                .allowed_ips
                .clone()
                .unwrap_or_else(|| DEFAULT_ALLOWED_IPS.map(String::from).to_vec()),
            address: options
                .address
                .clone()
                .unwrap_or_else(|| self.server_host.clone()),
            port,
        };
        self.apply(&conf, Some(&bytes), false).await?;
        Ok(config)
    }

    async fn remove_user(&self, user: &str) -> Result<(), BackendError> {
        validate_user(user)?;
        self.interface()?;
        PACKAGE.ensure_installed(&self.runner).await?;
        let _guard = self.lock.lock().await;
        let (bytes, mut conf) = self.read_conf().await?;
        let before = conf.peers.len();
        conf.peers.retain(|p| !is_user(p, user));
        if conf.peers.len() == before {
            return Ok(());
        }
        self.apply(&conf, Some(&bytes), false).await
    }

    /// Stop and disable `awg-quick@<interface>` and delete its config. AmneziaWG itself (the
    /// module, the packages and their repository, or the tools built from source) is removed
    /// once no other interface is configured, up or enabled.
    async fn uninstall(&self) -> Result<String, BackendError> {
        let interface = self.interface()?;
        let _guard = self.lock.lock().await;
        let args = [interface, self.config_path.to_string_lossy().into_owned()];
        PACKAGE.uninstall(&self.runner, &args).await
    }

    /// AmneziaWG only plays A of an amneziawg connector: its clients' packets go on into the
    /// tun of a sing-box or xray instance on this server, by policy routing (see `awg_route`).
    /// The connector's inbound (the tun) goes to that instance first. AmneziaWG has no
    /// inbounds or outbounds otherwise: to send xray or sing-box traffic through an AmneziaWG
    /// tunnel, apply an interface connector with outbound `awg0` to that instance instead.
    /// Being only A, it opens no ports.
    async fn apply_connector(
        &self,
        connector: &Connector,
        side: ConnectorSide,
    ) -> Result<Vec<String>, BackendError> {
        let route = connector.outbound.as_any().downcast_ref::<AwgPolicyRoute>();
        let route = match (side, route) {
            (ConnectorSide::Outbound, Some(route)) => route,
            (ConnectorSide::Outbound, None) => {
                return Err(BackendError::Unsupported(tr!(
                    "amneziawg can only send its clients on through an amneziawg connector (into \
                     a sing-box or xray tun on this server), not a {} one; apply interface \
                     connectors to the xray or sing-box instance",
                    connector.outbound.kind()
                )))
            }
            _ => {
                return Err(BackendError::Unsupported(tr!(
                    "amneziawg can't be the receiving end (B) of a {} connector; it can only be \
                     A of an amneziawg connector",
                    connector.inbound.kind()
                )))
            }
        };
        connector.validate()?;
        let interface = self.interface()?;
        PACKAGE.ensure_installed(&self.runner).await?;
        let _guard = self.lock.lock().await;
        awg_route::apply_route(&self.runner, &connector.id, &interface, route).await?;
        Ok(Vec::new())
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use serde_json::json;

    use super::*;
    use crate::backend::{ClientConfig, Protocol, Socks5};
    use crate::runner::CommandOutput;
    use crate::test_support::FakeRunner;

    fn temp_path() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("awg0.conf");
        (dir, path)
    }

    fn backend(runner: FakeRunner, path: &Path) -> AmneziaWgBackend<FakeRunner> {
        AmneziaWgBackend::with_runner(runner, path, "vpn.example.com")
    }

    #[tokio::test]
    async fn uninstall_runs_script_for_the_interface() {
        let runner = FakeRunner::new(vec![CommandOutput::ok("kept AmneziaWG\n")]);
        let handle = runner.clone();
        let b = backend(runner, Path::new("/etc/amnezia/amneziawg/awg2.conf"));
        assert_eq!(b.uninstall().await.unwrap(), "kept AmneziaWG");
        let calls = handle.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "bash");
        assert_eq!(calls[0].1[1], PACKAGE.uninstall_script);
        assert_eq!(
            calls[0].1[2..],
            ["bash", "awg2", "/etc/amnezia/amneziawg/awg2.conf"]
        );
    }

    #[tokio::test]
    async fn uninstall_rejects_a_config_not_named_after_an_interface() {
        let runner = FakeRunner::new(vec![]);
        let handle = runner.clone();
        let b = backend(runner, Path::new("/etc/amnezia/amneziawg/awg2.txt"));
        assert!(b.uninstall().await.is_err());
        assert!(handle.calls().is_empty());
    }

    #[test]
    fn uninstall_script_is_valid_bash() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("resources/amneziawg/uninstall.sh");
        crate::test_support::assert_command_ok("bash", &["-n"], &path);
    }

    fn read(path: &Path) -> Conf {
        conf::parse(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    async fn installed(settings: serde_json::Value) -> (tempfile::TempDir, PathBuf) {
        let (dir, path) = temp_path();
        let settings = AmneziaWgServerSettings::from_json(settings.to_string().as_bytes()).unwrap();
        backend(FakeRunner::new(vec![]), &path)
            .install(&settings)
            .await
            .unwrap();
        (dir, path)
    }

    fn programs(runner: &FakeRunner) -> Vec<String> {
        runner.calls().into_iter().map(|(p, _)| p).collect()
    }

    #[tokio::test]
    async fn redacted_config_hides_the_keys() {
        let (_d, path) = installed(serde_json::json!({})).await;
        let b = backend(FakeRunner::new(vec![]), &path);
        b.add_user("alice", &AmneziaWgClientOptions::default())
            .await
            .unwrap();
        let conf = read(&path);
        let private = conf.interface.get("PrivateKey").unwrap().to_string();
        let psk = conf.peers[0].get("PresharedKey").unwrap().to_string();
        let public = conf.peers[0].get("PublicKey").unwrap().to_string();

        let shown = b.redacted_config().await.unwrap();
        assert!(
            !shown.contains(&private) && !shown.contains(&psk),
            "{shown}"
        );
        assert!(shown.contains(&format!("PublicKey = {public}")), "{shown}");
        assert!(shown.contains("PrivateKey = <hidden>"), "{shown}");
        assert!(shown.contains("PresharedKey = <hidden>"), "{shown}");
        assert!(shown.contains("# Name = alice"), "{shown}");

        let (_d, missing) = temp_path();
        let err = backend(FakeRunner::new(vec![]), &missing)
            .redacted_config()
            .await
            .unwrap_err();
        assert!(err.to_string().contains("not found"), "{err}");
    }

    #[tokio::test]
    async fn install_writes_config_and_restarts() {
        let firewall = CommandOutput::ok("iptables\nip6tables\n");
        let ok = || CommandOutput::ok("");
        // The package check, the boot check of the module, enable, restart, the running check,
        // the firewall.
        let runner = FakeRunner::new(vec![ok(), ok(), ok(), ok(), ok(), firewall]);
        let handle = runner.clone();
        let (_d, path) = temp_path();
        let notes = backend(runner, &path)
            .install(&AmneziaWgServerSettings::default())
            .await
            .unwrap();
        assert_eq!(
            notes,
            ["opened UDP 51820 in the server's firewall (iptables, ip6tables)"]
        );

        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.starts_with("# Managed by matswuuu-vpn"));
        let conf = read(&path);
        assert!(keys::wg_key_bytes(conf.interface.get("PrivateKey").unwrap()).is_some());
        assert_eq!(conf.interface.get("ListenPort"), Some("51820"));
        assert_eq!(conf.interface.get("Address"), Some("10.8.0.1/24"));
        assert!(conf.interface.get("H4").is_some());

        let calls = handle.calls();
        assert_eq!(
            programs(&handle),
            ["sh", "systemctl", "systemctl", "sh", "sh"]
        );
        assert_eq!(calls[1].1, ["enable", "awg-quick@awg0"]);
        assert_eq!(calls[2].1, ["restart", "awg-quick@awg0"]);
        assert_eq!(calls[3].1[3], "awg-quick@awg0");
        // The port opens once the interface runs with the new config.
        assert_eq!(
            calls[4].1,
            ["-c", firewall::OPEN_PORTS_SCRIPT, "sh", "51820/udp"]
        );
        assert!(!path.with_extension("conf.tmp").exists());
    }

    /// A firewall that won't take the port leaves the install standing, and says why.
    #[tokio::test]
    async fn install_survives_a_firewall_failure() {
        let ok = || CommandOutput::ok("");
        let denied = CommandOutput::fail(1, "iptables: accepting 51820/udp failed");
        let runner = FakeRunner::new(vec![ok(), ok(), ok(), ok(), ok(), denied]);
        let (_d, path) = temp_path();
        let notes = backend(runner, &path)
            .install(&AmneziaWgServerSettings::default())
            .await
            .unwrap();
        assert_eq!(notes.len(), 1);
        assert!(notes[0].starts_with("opening UDP 51820 in the server's firewall failed"));
        assert!(notes[0].ends_with("iptables: accepting 51820/udp failed"));
        assert!(path.exists());
    }

    #[test]
    fn listen_port_is_the_public_port() {
        let conf = |text: &str| conf::parse(text).unwrap();
        assert_eq!(
            public_ports(&conf("[Interface]\nListenPort = 443\n")),
            [(PortRange::from(443), Proto::Udp)]
        );
        assert!(public_ports(&conf("[Interface]\nAddress = 10.8.0.1/24\n")).is_empty());
        assert!(public_ports(&conf("[Interface]\nListenPort = 0\n")).is_empty());
    }

    #[tokio::test]
    async fn install_runs_script_when_missing() {
        let runner = FakeRunner::new(vec![CommandOutput::fail(1, "")]);
        let handle = runner.clone();
        let (_d, path) = temp_path();
        backend(runner, &path)
            .install(&AmneziaWgServerSettings::default())
            .await
            .unwrap();
        assert_eq!(handle.calls()[1].0, "bash");
        assert!(handle.calls()[1].1[1].contains("ppa:amnezia/ppa"));
    }

    #[tokio::test]
    async fn install_rejects_bad_path_and_settings() {
        let dir = tempfile::tempdir().unwrap();
        let b = backend(FakeRunner::new(vec![]), &dir.path().join("awg0.json"));
        let err = b.install(&AmneziaWgServerSettings::default()).await;
        assert!(matches!(err, Err(BackendError::Config(_))));
        let (_d, path) = temp_path();
        let bad = AmneziaWgServerSettings {
            listen_port: 0,
            ..Default::default()
        };
        assert!(backend(FakeRunner::new(vec![]), &path)
            .install(&bad)
            .await
            .is_err());
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn reinstall_keeps_keys_parameters_and_peers() {
        let (_d, path) = installed(json!({})).await;
        let b = backend(FakeRunner::new(vec![]), &path);
        b.add_user("alice", &Default::default()).await.unwrap();
        let before = read(&path);

        let settings = AmneziaWgServerSettings {
            listen_port: 443,
            ..Default::default()
        };
        b.install(&settings).await.unwrap();
        let after = read(&path);
        assert_eq!(after.peers, before.peers);
        assert_eq!(
            after.interface.get("PrivateKey"),
            before.interface.get("PrivateKey")
        );
        assert_eq!(
            obfuscation_of(&after.interface),
            obfuscation_of(&before.interface)
        );
        assert_eq!(after.interface.get("ListenPort"), Some("443"));
    }

    #[tokio::test]
    async fn add_user_allocates_addresses_and_builds_client_config() {
        let (_d, path) = installed(json!({ "mtu": 1280, "dns": ["9.9.9.9"] })).await;
        let runner = FakeRunner::new(vec![]);
        let handle = runner.clone();
        let b = backend(runner, &path);
        let alice = b.add_user("alice", &Default::default()).await.unwrap();
        let bob = b.add_user("bob", &Default::default()).await.unwrap();
        assert_eq!(alice.tunnel_address, "10.8.0.2/32");
        assert_eq!(bob.tunnel_address, "10.8.0.3/32");
        assert_eq!(alice.protocol(), Protocol::AmneziaWg);

        let conf = read(&path);
        assert_eq!(conf.peers.len(), 2);
        let peer = &conf.peers[0];
        assert_eq!(peer.meta("Name"), Some("alice"));
        assert_eq!(
            peer.get("PublicKey").unwrap(),
            keys::wg_public_key(&alice.private_key).unwrap()
        );
        assert_eq!(peer.get("PresharedKey"), Some(alice.preshared_key.as_str()));
        assert_eq!(peer.get("AllowedIPs"), Some("10.8.0.2/32"));
        assert_eq!(
            alice.server_public_key,
            keys::wg_public_key(conf.interface.get("PrivateKey").unwrap()).unwrap()
        );
        assert_eq!(alice.dns, ["9.9.9.9"]);
        assert_eq!(alice.mtu, Some(1280));
        assert_eq!(alice.obfuscation.len(), 9);
        assert_eq!(alice.obfuscation["Jc"], conf.interface.get("Jc").unwrap());

        let text = alice.share_string();
        assert!(text.contains("Endpoint = vpn.example.com:51820\n"));
        assert!(text.contains("AllowedIPs = 0.0.0.0/0, ::/0\n"));
        assert!(text.contains(&format!("H1 = {}\n", conf.interface.get("H1").unwrap())));

        // Peer changes are reloaded, not restarted.
        let calls = handle.calls();
        let reload = calls.iter().find(|(p, _)| p == "bash").unwrap();
        assert_eq!(reload.1[1], RELOAD_SCRIPT);
        assert_eq!(reload.1[3], "awg0");
        assert!(reload.1[4].ends_with("awg0.conf"));
        assert!(!calls
            .iter()
            .any(|(p, a)| p == "systemctl" && a[0] == "restart"));
    }

    #[tokio::test]
    async fn add_user_options_replace_and_reuse() {
        let (_d, path) = installed(json!({})).await;
        let b = backend(FakeRunner::new(vec![]), &path);
        b.add_user("alice", &Default::default()).await.unwrap();
        b.add_user("bob", &Default::default()).await.unwrap();
        b.remove_user("alice").await.unwrap();
        // The freed address is handed out again.
        let options = AmneziaWgClientOptions {
            address: Some("203.0.113.5".into()),
            port: Some(443),
            allowed_ips: Some(vec!["10.8.0.0/24".into()]),
            dns: Some(vec![]),
        };
        let carol = b.add_user("carol", &options).await.unwrap();
        assert_eq!(carol.tunnel_address, "10.8.0.2/32");
        let text = carol.share_string();
        assert!(text.contains("Endpoint = 203.0.113.5:443\n"));
        assert!(text.contains("AllowedIPs = 10.8.0.0/24\n"));
        assert!(!text.contains("DNS"));

        // Same name again: replaced, not duplicated.
        b.add_user("carol", &Default::default()).await.unwrap();
        let names: Vec<_> = read(&path)
            .peers
            .iter()
            .map(|p| p.meta("Name").unwrap().to_string())
            .collect();
        assert_eq!(names, ["bob", "carol"]);
    }

    #[tokio::test]
    async fn add_user_fails_when_subnet_is_full() {
        let (_d, path) = installed(json!({ "address": "10.8.0.1/30" })).await;
        let b = backend(FakeRunner::new(vec![]), &path);
        b.add_user("a", &Default::default()).await.unwrap();
        let err = b.add_user("b", &Default::default()).await.unwrap_err();
        assert!(err.to_string().contains("no free address"), "{err}");
        assert!(b.add_user("bad name", &Default::default()).await.is_err());
    }

    #[tokio::test]
    async fn failed_reload_restores_previous_config() {
        let (_d, path) = installed(json!({})).await;
        let before = std::fs::read_to_string(&path).unwrap();
        let runner = FakeRunner::new(vec![
            CommandOutput::ok(""),
            CommandOutput::fail(1, "Line unrecognized"),
        ]);
        let handle = runner.clone();
        let err = backend(runner, &path)
            .add_user("alice", &Default::default())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("Line unrecognized"), "{err}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
        // The old config is applied again with a restart.
        assert!(handle
            .calls()
            .iter()
            .any(|(p, a)| p == "systemctl" && a == &["restart", "awg-quick@awg0"]));
    }

    #[tokio::test]
    async fn remove_user_only_reloads_on_change() {
        let (_d, path) = installed(json!({})).await;
        backend(FakeRunner::new(vec![]), &path)
            .add_user("alice", &Default::default())
            .await
            .unwrap();
        let runner = FakeRunner::new(vec![]);
        let handle = runner.clone();
        let b = backend(runner, &path);
        b.remove_user("alice").await.unwrap();
        assert!(read(&path).peers.is_empty());
        assert_eq!(programs(&handle), ["sh", "bash"]);
        b.remove_user("alice").await.unwrap();
        assert_eq!(programs(&handle), ["sh", "bash", "sh"]);
    }

    #[tokio::test]
    async fn not_installed_and_no_connectors() {
        let (_d, path) = installed(json!({})).await;
        let b = backend(FakeRunner::new(vec![CommandOutput::fail(1, "")]), &path);
        let err = b.add_user("alice", &Default::default()).await.unwrap_err();
        assert!(matches!(
            err,
            BackendError::NotInstalled {
                backend: "amneziawg"
            }
        ));
        let connector = Connector::new(
            "a-b",
            Socks5::new("0.0.0.0", 1080),
            Socks5::new("10.0.0.2", 1080),
        );
        let err = b
            .apply_connector(&connector, ConnectorSide::Both)
            .await
            .unwrap_err();
        assert!(matches!(err, BackendError::Unsupported(_)));
    }

    fn awg_connector() -> Connector {
        use crate::backend::connector::{sample_awg_route, sample_awg_tun};
        Connector::new("ru", sample_awg_tun(), sample_awg_route())
    }

    /// The AmneziaWG side is commands only: the install check, the list of other connectors,
    /// then the script that writes the route script and drop-in and brings the routing up.
    #[tokio::test]
    async fn amneziawg_connector_installs_policy_routing() {
        use crate::backend::connector::sample_awg_route;
        let runner = FakeRunner::new(vec![]);
        let handle = runner.clone();
        let b = backend(runner, Path::new("/etc/amnezia/amneziawg/awg1.conf"));
        b.apply_connector(&awg_connector(), ConnectorSide::Outbound)
            .await
            .unwrap();
        let calls = handle.calls();
        assert_eq!(programs(&handle), ["sh", "sh", "bash"]);
        assert_eq!(calls[0].1[1], PACKAGE.check);
        let apply = &calls[2].1;
        assert_eq!(apply[3], "ru");
        assert_eq!(apply[4], "/usr/local/lib/matswuuu-vpn/awg-route-ru.sh");
        assert_eq!(
            apply[5],
            awg_route::route_script("ru", "awg1", &sample_awg_route())
        );
        assert!(apply[5].contains("\nIFACE=awg1\n"));
        assert_eq!(
            apply[6],
            "/etc/systemd/system/awg-quick@awg1.service.d/matswuuu-vpn-awg-route-ru.conf"
        );
        assert_eq!(
            apply[7],
            awg_route::a_dropin("awg1", "ru", &sample_awg_route())
        );
        // No file is written here, and the interface isn't restarted.
        assert!(!calls.iter().any(|(p, _)| p == "systemctl"));

        // Applying it again runs the same: the script on the server replaces, never adds.
        b.apply_connector(&awg_connector(), ConnectorSide::Outbound)
            .await
            .unwrap();
        let again = handle.calls();
        assert_eq!(again[3..], calls[..]);
    }

    #[tokio::test]
    async fn amneziawg_connector_rejections() {
        let runner = FakeRunner::new(vec![]);
        let handle = runner.clone();
        let b = backend(runner, Path::new("/etc/amnezia/amneziawg/awg0.conf"));

        // AmneziaWG is never B, and only takes the amneziawg connector.
        for side in [ConnectorSide::Inbound, ConnectorSide::Both] {
            let err = b.apply_connector(&awg_connector(), side).await.unwrap_err();
            assert!(err.to_string().contains("receiving end"), "{err}");
        }
        let iface = Connector::new(
            "i",
            LinuxInterface::new("tun0"),
            LinuxInterface::new("awg0"),
        );
        let err = b
            .apply_connector(&iface, ConnectorSide::Outbound)
            .await
            .unwrap_err();
        assert!(matches!(err, BackendError::Unsupported(_)), "{err}");

        // Bad settings: a tun name over 15 characters, a bad address, a reserved table.
        let mut long = awg_connector();
        long.outbound = Box::new(crate::backend::AwgPolicyRoute {
            tun: "awg-much-too-long".into(),
            ..crate::backend::connector::sample_awg_route()
        });
        let mut cidr = awg_connector();
        cidr.inbound = Box::new(crate::backend::AwgTun {
            address: "172.19.0.1/33".into(),
            ..crate::backend::connector::sample_awg_tun()
        });
        let mut table = awg_connector();
        table.outbound = Box::new(crate::backend::AwgPolicyRoute {
            table: 254,
            ..crate::backend::connector::sample_awg_route()
        });
        for bad in [long, cidr, table] {
            let err = b
                .apply_connector(&bad, ConnectorSide::Outbound)
                .await
                .unwrap_err();
            assert!(matches!(err, BackendError::Config(_)), "{err}");
        }
        assert!(handle.calls().is_empty());

        // A config not named after an interface.
        let b = backend(FakeRunner::new(vec![]), Path::new("/etc/awg.txt"));
        assert!(b
            .apply_connector(&awg_connector(), ConnectorSide::Outbound)
            .await
            .is_err());

        // Not installed.
        let b = backend(
            FakeRunner::new(vec![CommandOutput::fail(1, "")]),
            Path::new("/etc/amnezia/amneziawg/awg0.conf"),
        );
        let err = b
            .apply_connector(&awg_connector(), ConnectorSide::Outbound)
            .await
            .unwrap_err();
        assert!(matches!(err, BackendError::NotInstalled { .. }), "{err}");
    }

    /// Uninstalling the interface removes the connectors starting at it.
    #[test]
    fn uninstall_script_removes_its_connectors() {
        let script = PACKAGE.uninstall_script;
        assert!(script.contains("awg_route_remove_connectors() {"));
        assert!(script.contains("\nawg_route_remove_connectors \"$service\"\n"));
    }

    #[test]
    fn interface_paths() {
        assert_eq!(
            interface_config_path("awg1"),
            PathBuf::from("/etc/amnezia/amneziawg/awg1.conf")
        );
        assert_eq!(
            interface_config_path(DEFAULT_INTERFACE),
            PathBuf::from(DEFAULT_CONFIG_PATH)
        );
    }

    fn example_settings() -> Vec<(PathBuf, AmneziaWgServerSettings)> {
        crate::test_support::example_configs("amneziawg", 1, AmneziaWgServerSettings::from_json)
    }

    /// Every example installs, takes users, and reinstalling it changes nothing.
    #[tokio::test]
    async fn example_configs_install_and_accept_users() {
        for (file, settings) in example_settings() {
            let name = file.display();
            settings
                .validate()
                .unwrap_or_else(|e| panic!("{name}: {e}"));
            let (_d, path) = temp_path();
            let b = backend(FakeRunner::new(vec![]), &path);
            b.install(&settings).await.unwrap();
            let cfg = b.add_user("tester", &Default::default()).await.unwrap();
            let text = std::fs::read_to_string(&path).unwrap();
            assert!(!text.contains("{{"), "{name}");
            assert!(!cfg.share_string().contains("{{"), "{name}");
            b.install(&settings).await.unwrap();
            assert_eq!(std::fs::read_to_string(&path).unwrap(), text, "{name}");
        }
    }
}
