mod highlight;
mod self_steal;
mod split;

use std::error::Error;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};
use qrcode::render::unicode::Dense1x2;
use qrcode::QrCode;
use vpn_api::amneziawg::{interface_config_path, AmneziaWgClientOptions, DEFAULT_INTERFACE};
use vpn_api::singbox::SingBoxClientOptions;
use vpn_api::{
    connector_steps_for, lint, AddUserRequest, AddUserResponse, AmneziaWgConfig, Connector,
    ConnectorSettings, ConnectorSide, ConnectorType, Flow, InstallRequest, Link, LintFinding,
    LintOptions, ManagerConfig, Protocol, RemoveUserRequest, SingBoxConfig, SshTarget, Target,
    VpnManager, XrayClientOptions, XrayConfig, DEFAULT_SINGBOX_CONFIG_PATH,
};

type CliResult<T> = Result<T, Box<dyn Error>>;

#[derive(Debug, Parser)]
#[command(
    name = "matswuuu-vpn",
    version,
    about = "Install VPN servers and manage their users"
)]
struct Cli {
    #[command(flatten)]
    target: TargetArgs,
    /// Colorize printed configs (and share links): `auto`, `always`, `never`. `auto` colors
    /// only a terminal; `NO_COLOR` disables color. JSON, `.conf` and link formats are
    /// syntax-colored.
    #[arg(long, global = true, value_enum, default_value = "auto")]
    color: highlight::ColorChoice,
    #[command(subcommand)]
    backend: Backend,
}

#[derive(Debug, Args)]
struct TargetArgs {
    /// Manage a remote server over SSH (`user@host` or an ssh config alias)
    /// instead of this machine.
    #[arg(
        long,
        global = true,
        env = "MATSWUUU_VPN_SSH",
        value_name = "DESTINATION"
    )]
    ssh: Option<String>,
    /// SSH port.
    #[arg(long, global = true, requires = "ssh")]
    ssh_port: Option<u16>,
    /// SSH private key.
    #[arg(long, global = true, requires = "ssh", value_name = "FILE")]
    identity: Option<PathBuf>,
    /// Run remote commands with `sudo -n` (for non-root SSH users with passwordless sudo).
    #[arg(long, global = true, requires = "ssh")]
    sudo: bool,
}

impl TargetArgs {
    fn target(&self) -> Target {
        match &self.ssh {
            None => Target::Local,
            Some(destination) => Target::Ssh(SshTarget {
                destination: destination.clone(),
                port: self.ssh_port,
                identity_file: self.identity.clone(),
                sudo: self.sudo,
            }),
        }
    }
}

#[derive(Debug, Subcommand)]
enum Backend {
    /// Xray (VLESS / VMess / Trojan)
    Xray(XrayArgs),
    /// sing-box (VLESS / VMess / Trojan / Shadowsocks-2022 / Hysteria2 / TUIC / NaiveProxy)
    SingBox(SingBoxArgs),
    /// AmneziaWG (WireGuard with DPI obfuscation)
    #[command(name = "amneziawg")]
    AmneziaWg(AmneziaWgArgs),
    /// Connectors that chain servers (or instances on one server) together.
    Connector(ConnectorArgs),
}

#[derive(Debug, Args)]
struct ConnectorArgs {
    #[command(subcommand)]
    command: ConnectorCommand,
}

#[derive(Debug, Subcommand)]
enum ConnectorCommand {
    /// Connect server A to server B from a settings file: traffic leaving A goes on to B.
    Install(ConnectorInstallArgs),
}

#[derive(Debug, Args)]
struct ConnectorInstallArgs {
    /// Kind of connector, which decides the settings file's format.
    #[arg(long = "type", value_enum)]
    kind: ConnectorTypeArg,
    /// Connector settings (JSON).
    #[arg(long, value_name = "FILE")]
    settings: PathBuf,
    /// Server that sends traffic on: `local` or an SSH destination (`user@host` or an alias).
    #[arg(long, value_name = "SERVER")]
    server_a: String,
    /// Server that receives it: `local` or an SSH destination; may be the same as A.
    /// Not needed for `--type warp`, which only changes A.
    #[arg(long, value_name = "SERVER")]
    server_b: Option<String>,
    /// What sends traffic on; `amneziawg` only with `--type amneziawg`, which needs it.
    #[arg(long, value_enum, default_value_t = ProtocolArg::Xray)]
    protocol_a: ProtocolArg,
    /// What receives it (never `amneziawg`).
    #[arg(long, value_enum, default_value_t = ProtocolArg::Xray)]
    protocol_b: ProtocolArg,
    /// AmneziaWG interface on A, with `--protocol-a amneziawg`.
    #[arg(long, value_name = "NAME", default_value = DEFAULT_INTERFACE)]
    interface_a: String,
    /// Named xray instance on A (`xray@NAME`, config `/usr/local/etc/xray/NAME.json`).
    #[arg(long, value_name = "NAME")]
    instance_a: Option<String>,
    /// Named xray instance on B.
    #[arg(long, value_name = "NAME")]
    instance_b: Option<String>,
    /// Run remote commands with `sudo -n` on both servers.
    #[arg(long = "remote-sudo")]
    sudo: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ConnectorTypeArg {
    /// socks5 inbound on B, socks5 outbound on A.
    Socks5,
    /// Linux network interfaces: tun inbound on B, outbound bound to an interface on A.
    Interface,
    /// VLESS + REALITY + XHTTP inbound on B, matching outbound on A (xray only).
    Vless,
    /// VLESS over mKCP (UDP) inbound on B, matching outbound on A (xray only). For paths that
    /// stall TCP connections.
    VlessKcp,
    /// AmneziaWG clients (A, `--protocol-a amneziawg`) into a tun of sing-box or xray (B) on
    /// the same server, whose routing then applies to them.
    Amneziawg,
    /// A Cloudflare WARP output of A (existing WARP interface or WireGuard credentials),
    /// fail-closed: nothing falls back to a direct connection.
    Warp,
}

impl From<ConnectorTypeArg> for ConnectorType {
    fn from(arg: ConnectorTypeArg) -> Self {
        match arg {
            ConnectorTypeArg::Socks5 => Self::Socks5,
            ConnectorTypeArg::Interface => Self::Interface,
            ConnectorTypeArg::Vless => Self::Vless,
            ConnectorTypeArg::VlessKcp => Self::VlessKcp,
            ConnectorTypeArg::Amneziawg => Self::Amneziawg,
            ConnectorTypeArg::Warp => Self::Warp,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ProtocolArg {
    Xray,
    SingBox,
    #[value(name = "amneziawg")]
    AmneziaWg,
}

impl From<ProtocolArg> for Protocol {
    fn from(arg: ProtocolArg) -> Self {
        match arg {
            ProtocolArg::Xray => Self::Xray,
            ProtocolArg::SingBox => Self::SingBox,
            ProtocolArg::AmneziaWg => Self::AmneziaWg,
        }
    }
}

/// One server's part of a connector install.
#[derive(Debug, PartialEq, Eq)]
struct ConnectorStep {
    target: Target,
    protocol: Protocol,
    /// Named xray instance, if any.
    instance: Option<String>,
    /// AmneziaWG interface, for an AmneziaWG step.
    interface: Option<String>,
    side: ConnectorSide,
}

#[derive(Debug)]
struct ConnectorPlan {
    connector: Connector,
    /// B's inbound first, so A only routes traffic to B once B accepts it.
    steps: Vec<ConnectorStep>,
}

fn server_target(server: &str, sudo: bool) -> Target {
    if server == "local" {
        Target::Local
    } else {
        Target::Ssh(SshTarget {
            sudo,
            ..SshTarget::new(server)
        })
    }
}

fn connector_plan(args: &ConnectorInstallArgs) -> CliResult<ConnectorPlan> {
    let path = &args.settings;
    let bytes = std::fs::read(path).map_err(|e| format!("reading {}: {e}", path.display()))?;
    let settings = ConnectorSettings::from_json(args.kind.into(), &bytes)
        .map_err(|e| format!("{}: {e}", path.display()))?;

    let kind = ConnectorType::from(args.kind);
    let a = server_target(&args.server_a, args.sudo);
    // A WARP connector only changes A: B is not needed and not touched.
    let b = match &args.server_b {
        Some(server) => server_target(server, args.sudo),
        None if kind == ConnectorType::Warp => a.clone(),
        None => return Err("--server-b is required for this connector type".into()),
    };
    let (protocol_a, protocol_b): (Protocol, Protocol) =
        (args.protocol_a.into(), args.protocol_b.into());
    for (protocol, instance, flag) in [
        (protocol_a, &args.instance_a, "--instance-a"),
        (protocol_b, &args.instance_b, "--instance-b"),
    ] {
        if instance.is_some() && protocol != Protocol::Xray {
            return Err(format!("{flag} only applies to xray").into());
        }
    }
    if kind == ConnectorType::Amneziawg && protocol_a != Protocol::AmneziaWg {
        return Err("--type amneziawg needs --protocol-a amneziawg".into());
    }
    if protocol_a == Protocol::AmneziaWg && kind != ConnectorType::Amneziawg {
        return Err("--protocol-a amneziawg only goes with --type amneziawg".into());
    }
    kind.check_ends(protocol_a, protocol_b, a == b)?;
    let interface_a = (protocol_a == Protocol::AmneziaWg).then(|| args.interface_a.clone());
    let link = Link::new(a == b, || match &b {
        Target::Ssh(ssh) => ssh.public_host().map(str::to_string),
        Target::Local => None,
    });
    let connector = settings.build(&link)?;
    let same_instance = a == b && protocol_a == protocol_b && args.instance_a == args.instance_b;
    let steps = connector_steps_for(
        kind,
        (a, protocol_a, &args.instance_a, interface_a),
        (b, protocol_b, &args.instance_b, None),
        same_instance,
    )
    .into_iter()
    .map(
        |((target, protocol, instance, interface), side)| ConnectorStep {
            target,
            protocol,
            instance: instance.clone(),
            interface,
            side,
        },
    )
    .collect();
    Ok(ConnectorPlan { connector, steps })
}

// korsai-ignore[blocking-in-async]: the one blocking call is `connector_plan` reading the local `--settings` file once, before anything else runs on the CLI's runtime; it stays sync for its sync unit tests
async fn install_connector(args: &ConnectorInstallArgs) -> CliResult<()> {
    let plan = connector_plan(args)?;
    for step in &plan.steps {
        let mut amneziawg = AmneziaWgConfig::default();
        if let Some(interface) = &step.interface {
            amneziawg.config_path = interface_config_path(interface);
        }
        let manager = VpnManager::new(ManagerConfig {
            target: step.target.clone(),
            xray: XrayConfig {
                instance: step.instance.clone(),
                ..Default::default()
            },
            amneziawg,
            ..Default::default()
        })?;
        let notes = manager
            .apply_connector(step.protocol, &plan.connector, step.side)
            .await?;
        let server = match &step.target {
            Target::Local => "local",
            Target::Ssh(ssh) => ssh.destination.as_str(),
        };
        let instance = match (&step.instance, &step.interface) {
            (Some(i), _) => format!(" (instance {i})"),
            (None, Some(i)) => format!(" (interface {i})"),
            (None, None) => String::new(),
        };
        eprintln!(
            "connector {:?}: {:?} side applied on {server}{instance}",
            plan.connector.id, step.side
        );
        for note in notes {
            eprintln!("{note}");
        }
    }
    Ok(())
}

#[derive(Debug, Args)]
struct XrayArgs {
    /// Path of the xray server config [default: /usr/local/etc/xray/config.json, or
    /// /usr/local/etc/xray/NAME.json with --instance].
    #[arg(long, global = true, env = "MATSWUUU_VPN_XRAY_CONFIG")]
    config: Option<PathBuf>,
    /// Manage a named xray instance, run as the `xray@NAME` systemd service, instead of the
    /// main `xray` one; lets several xray configs run on one server.
    #[arg(
        long,
        global = true,
        env = "MATSWUUU_VPN_XRAY_INSTANCE",
        value_name = "NAME"
    )]
    instance: Option<String>,
    /// Public address of the server, used in client links. Defaults to the --ssh host.
    #[arg(long, global = true, env = "MATSWUUU_VPN_HOST")]
    host: Option<String>,
    #[command(subcommand)]
    command: XrayCommand,
}

#[derive(Debug, Subcommand)]
enum XrayCommand {
    /// Install xray and write the server config from a settings file.
    Install(InstallArgs),
    /// Add a user and print their client config.
    AddUser(AddUserArgs),
    /// Remove a user from every inbound.
    RemoveUser { user: String },
    /// Stop and disable this instance and delete its config; xray itself goes too once no
    /// other xray unit runs or is enabled.
    Uninstall,
    /// Print the installed server config with its secrets (user ids and passwords, private
    /// and preshared keys, REALITY short ids, TLS keys) hidden.
    ShowConfig,
    /// VLESS + REALITY + XHTTP borrowing its TLS handshake from the server's own site on its
    /// own domain (self-steal SNI) instead of a foreign site.
    SelfSteal(self_steal::SelfStealArgs),
    /// Check a settings file (or the installed config) against the recommended VLESS +
    /// REALITY + XHTTP setup: no REALITY or vision over raw TCP, no `go` fingerprint, sniffing
    /// on, `IPOnDemand` with IP rules. Fails when anything is found.
    Lint(LintArgs),
}

#[derive(Debug, Args)]
struct SingBoxArgs {
    /// Path of the sing-box server config.
    #[arg(long, global = true, env = "MATSWUUU_VPN_SINGBOX_CONFIG", default_value = DEFAULT_SINGBOX_CONFIG_PATH)]
    config: PathBuf,
    /// Public address of the server, used in client links. Defaults to the --ssh host.
    #[arg(long, global = true, env = "MATSWUUU_VPN_HOST")]
    host: Option<String>,
    #[command(subcommand)]
    command: SingBoxCommand,
}

#[derive(Debug, Subcommand)]
enum SingBoxCommand {
    /// Install sing-box and write the server config from a settings file.
    Install(InstallArgs),
    /// Add a user and print their client config.
    AddUser(SingBoxAddUserArgs),
    /// Remove a user from every inbound.
    RemoveUser { user: String },
    /// Stop and disable sing-box, delete its config and remove the package (unless a
    /// sing-box@ unit still runs).
    Uninstall,
    /// Print the installed server config with its secrets (user ids and passwords, private
    /// and preshared keys, REALITY short ids, TLS keys) hidden.
    ShowConfig,
    /// Split routing on an entry node: Region destinations directly, the rest through exits
    /// picked by the destination's country. Each exit server gets a protocol user that the
    /// entry connects as; running it again keeps them.
    InstallSplit(split::InstallSplitArgs),
    /// VLESS + REALITY + XHTTP (sing-box-extended) borrowing its TLS handshake from the
    /// server's own site on its own domain (self-steal SNI) instead of a foreign site.
    SelfSteal(self_steal::SelfStealArgs),
    /// Check a settings file (or the installed config) against the recommended VLESS +
    /// REALITY + XHTTP setup, as `xray lint`. Fails when anything is found.
    Lint(LintArgs),
}

#[derive(Debug, Args)]
struct AmneziaWgArgs {
    /// Interface to manage: config /etc/amnezia/amneziawg/NAME.conf, service awg-quick@NAME.
    #[arg(
        long,
        global = true,
        env = "MATSWUUU_VPN_AWG_INTERFACE",
        value_name = "NAME",
        default_value = DEFAULT_INTERFACE
    )]
    interface: String,
    /// Public address of the server, used in client configs. Defaults to the --ssh host.
    #[arg(long, global = true, env = "MATSWUUU_VPN_HOST")]
    host: Option<String>,
    #[command(subcommand)]
    command: AmneziaWgCommand,
}

#[derive(Debug, Subcommand)]
enum AmneziaWgCommand {
    /// Install AmneziaWG and write the interface config from a settings file.
    Install(InstallArgs),
    /// Add a peer and print their client config.
    AddUser(AmneziaWgAddUserArgs),
    /// Remove a peer.
    RemoveUser { user: String },
    /// Stop and disable the interface and delete its config; AmneziaWG itself goes too once
    /// no other interface is left.
    Uninstall,
    /// Print the installed server config with its secrets (user ids and passwords, private
    /// and preshared keys, REALITY short ids, TLS keys) hidden.
    ShowConfig,
}

#[derive(Debug, Args)]
struct AmneziaWgAddUserArgs {
    user: String,
    /// Server address in the client's Endpoint; defaults to --host.
    #[arg(long)]
    address: Option<String>,
    /// Port in the client's Endpoint; defaults to the server's listen port.
    #[arg(long)]
    port: Option<u16>,
    /// What the client routes through the tunnel, comma-separated [default: 0.0.0.0/0,::/0].
    #[arg(long, value_delimiter = ',', value_name = "CIDRS")]
    allowed_ips: Option<Vec<String>>,
    /// DNS servers for the client, comma-separated; defaults to the server settings' dns.
    #[arg(long, value_delimiter = ',', value_name = "IPS")]
    dns: Option<Vec<String>>,
    #[arg(long, value_enum, default_value_t = Output::Link)]
    output: Output,
}

#[derive(Debug, Args)]
struct InstallArgs {
    /// Server settings to install. For xray and sing-box, a config.json in the backend's own
    /// format, where string values such as "{{RANDOM_UUID}}" or "{{RANDOM_REALITY_PRIVATE_KEY}}"
    /// are replaced with generated values; for AmneziaWG, a JSON file as in configs/amneziawg.
    #[arg(long, value_name = "FILE")]
    settings: PathBuf,
    /// Upstream DNS servers, comma-separated, written into the config: `IP[:PORT]`,
    /// `tcp://HOST[:PORT]`, `tls://HOST[:PORT]` (sing-box), `https://HOST[:PORT][/PATH]`,
    /// `quic://HOST[:PORT]`, `h3://HOST[:PORT][/PATH]` (sing-box) or `local`. xray and sing-box
    /// resolve through them; AmneziaWG clients get them as DNS (plain IPs only).
    #[arg(long, value_delimiter = ',', value_name = "SERVERS")]
    dns: Option<Vec<String>>,
    /// xray and sing-box: refuse to install settings that fail `lint` (REALITY or vision over
    /// raw TCP, a `go` fingerprint, sniffing off, ...), checked before anything runs.
    #[arg(long)]
    modern_only: bool,
    #[command(flatten)]
    lint: LintRules,
}

/// What `lint` and `install --modern-only` tolerate.
#[derive(Debug, Clone, Copy, Args)]
struct LintRules {
    /// Accept REALITY and xtls-rprx-vision over raw TCP (the legacy templates).
    #[arg(long)]
    allow_raw_tcp: bool,
    /// Strict self-steal: refuse REALITY inbounds that borrow a foreign site's handshake
    /// instead of the own site's on loopback.
    #[arg(long)]
    reject_foreign_sni: bool,
}

impl From<LintRules> for LintOptions {
    fn from(r: LintRules) -> Self {
        Self {
            allow_raw_tcp: r.allow_raw_tcp,
            reject_foreign_sni: r.reject_foreign_sni,
        }
    }
}

#[derive(Debug, Args)]
struct LintArgs {
    /// Settings file to check; without it, the installed config.
    #[arg(long, value_name = "FILE")]
    settings: Option<PathBuf>,
    /// Repair what can be repaired without changing client links (sniffing, IPOnDemand,
    /// fingerprint, mux or vision on XHTTP). With --settings, print the repaired file and leave
    /// the file as it is; otherwise apply it to the installed config (checked, then restarted).
    #[arg(long)]
    fix: bool,
    #[command(flatten)]
    rules: LintRules,
}

fn validate_fingerprint_value(s: &str) -> Result<String, Box<dyn Error + Send + Sync + 'static>> {
    vpn_api::validate_fingerprint(s)?;
    Ok(s.to_string())
}

/// The add-user flags xray and sing-box share.
#[derive(Debug, Args)]
struct UserArgs {
    user: String,
    /// Tag of the inbound to add the user to; defaults to the first VLESS + REALITY + XHTTP
    /// one (the recommended setup), else the first that takes users.
    #[arg(long)]
    inbound: Option<String>,
    #[arg(long, value_enum, default_value_t = FlowArg::Auto)]
    flow: FlowArg,
    /// Address in the client link; defaults to --host.
    #[arg(long)]
    address: Option<String>,
    /// Port in the client link; defaults to the inbound port.
    #[arg(long)]
    port: Option<u16>,
    /// SNI for the client.
    #[arg(long)]
    sni: Option<String>,
    /// uTLS fingerprint of a browser [default: chrome] (for sing-box, TCP protocols only);
    /// `chrome`, `firefox`, `safari`, `ios`, `android`, `edge`, `random`, `randomized`,
    /// `360`, `qq`. Rejects `go`, `Go`, `GO`, `golang`, `none`, `off`, `unsafe`, `raw`,
    /// unknown, empty; Go's default TLS fingerprint exposes proxying.
    #[arg(long, value_parser = validate_fingerprint_value)]
    fingerprint: Option<String>,
    /// REALITY short id to hand out.
    #[arg(long)]
    short_id: Option<String>,
    /// Name shown in client apps; defaults to the user name.
    #[arg(long)]
    remark: Option<String>,
    #[arg(long, value_enum, default_value_t = Output::Link)]
    output: Output,
}

#[derive(Debug, Args)]
struct SingBoxAddUserArgs {
    #[command(flatten)]
    user: UserArgs,
}

#[derive(Debug, Args)]
struct AddUserArgs {
    #[command(flatten)]
    user: UserArgs,
    #[arg(long, default_value_t = 0)]
    level: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum FlowArg {
    /// Vision when the inbound supports it.
    Auto,
    None,
    Vision,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Output {
    /// Share link (vless://, vmess://, trojan://, ss://, hysteria2://, tuic://,
    /// naive+https://, naive+quic://), or for AmneziaWG the client .conf.
    Link,
    /// Share link as a QR code drawn in the terminal.
    Qr,
    /// Full client config for the backend's own client (xray or sing-box config.json,
    /// AmneziaWG .conf).
    ClientConfig,
    /// Everything as JSON.
    Json,
}

/// The request installing `protocol` with the settings file of `args`.
fn install_request(protocol: Protocol, args: &InstallArgs) -> CliResult<InstallRequest> {
    let path = &args.settings;
    let bytes = std::fs::read(path).map_err(|e| format!("reading {}: {e}", path.display()))?;
    let mut request = InstallRequest::from_json(protocol, &bytes)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if args.modern_only {
        let findings = request.lint(&args.lint.into())?;
        lint::check(&findings).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    if let Some(dns) = &args.dns {
        request.set_dns(dns).map_err(|e| format!("--dns: {e}"))?;
    }
    Ok(request)
}

/// Print `findings` (to stderr when stdout carries a config); an error when there are any.
fn report(findings: &[LintFinding], what: &str, to_stderr: bool) -> CliResult<()> {
    if findings.is_empty() {
        eprintln!("ok: {what} follows the recommended setup");
        return Ok(());
    }
    for f in findings {
        let fix = if f.fixable { " (--fix repairs it)" } else { "" };
        if to_stderr {
            eprintln!("{f}{fix}");
        } else {
            println!("{f}{fix}");
        }
    }
    Err(format!("{what}: {} finding(s)", findings.len()).into())
}

/// `xray lint` / `sing-box lint`.
async fn run_lint(
    config: ManagerConfig,
    protocol: Protocol,
    args: &LintArgs,
    color: bool,
) -> CliResult<()> {
    let options = args.rules.into();
    if let Some(path) = &args.settings {
        let bytes = tokio::fs::read(path)
            .await
            .map_err(|e| format!("reading {}: {e}", path.display()))?;
        let mut request = InstallRequest::from_json(protocol, &bytes)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if args.fix {
            for change in request.fix_lint()? {
                eprintln!("fixed {change}");
            }
            println!("{}", highlight::colorize(&request.to_json_pretty()?, color));
        }
        let what = path.display().to_string();
        return report(&request.lint(&options)?, &what, args.fix);
    }
    let manager = VpnManager::new(config)?;
    if args.fix {
        for change in manager.fix_lint(protocol).await? {
            eprintln!("fixed {change}");
        }
    }
    report(
        &manager.lint(protocol, &options).await?,
        "the installed config",
        false,
    )
}

impl FlowArg {
    fn flow(self) -> Option<Flow> {
        match self {
            Self::Auto => None,
            Self::None => Some(Flow::None),
            Self::Vision => Some(Flow::Vision),
        }
    }
}

fn amneziawg_add_user_request(args: &AmneziaWgAddUserArgs) -> AddUserRequest {
    AddUserRequest::AmneziaWg {
        user: args.user.clone(),
        options: AmneziaWgClientOptions {
            address: args.address.clone(),
            port: args.port,
            allowed_ips: args.allowed_ips.clone(),
            dns: args.dns.clone(),
        },
    }
}

fn singbox_add_user_request(args: &SingBoxAddUserArgs) -> AddUserRequest {
    let u = &args.user;
    AddUserRequest::SingBox {
        user: u.user.clone(),
        options: SingBoxClientOptions {
            inbound_tag: u.inbound.clone(),
            flow: u.flow.flow(),
            address: u.address.clone(),
            port: u.port,
            server_name: u.sni.clone(),
            fingerprint: u.fingerprint.clone(),
            short_id: u.short_id.clone(),
            remark: u.remark.clone(),
            xhttp_tuning: None,
        },
    }
}

fn add_user_request(args: &AddUserArgs) -> AddUserRequest {
    let u = &args.user;
    AddUserRequest::Xray {
        user: u.user.clone(),
        options: XrayClientOptions {
            inbound_tag: u.inbound.clone(),
            flow: u.flow.flow(),
            address: u.address.clone(),
            port: u.port,
            server_name: u.sni.clone(),
            fingerprint: u.fingerprint.clone(),
            short_id: u.short_id.clone(),
            level: args.level,
            remark: u.remark.clone(),
            xhttp_tuning: None,
        },
    }
}

fn render(cfg: &AddUserResponse, output: Output) -> CliResult<String> {
    Ok(match output {
        Output::Link => cfg.try_share_string()?,
        Output::Qr => qr(&cfg.try_share_string()?)?,
        Output::ClientConfig => cfg.try_client_config_text()?,
        Output::Json => {
            let _ = cfg.try_share_string()?;
            serde_json::to_string_pretty(cfg)?
        }
    })
}

/// Text QR code for terminals with a dark background: light modules are drawn as blocks.
fn qr(data: &str) -> CliResult<String> {
    Ok(QrCode::new(data)?
        .render::<Dense1x2>()
        .dark_color(Dense1x2::Light)
        .light_color(Dense1x2::Dark)
        .build())
}

/// What to do with a backend, whichever one it is.
enum Action {
    Install(InstallArgs),
    AddUser(Box<AddUserRequest>, Output),
    RemoveUser(String),
    Uninstall,
    ShowConfig,
}

/// A backend command other than the common [`Action`]s.
enum Special {
    InstallSplit(Box<split::InstallSplitArgs>),
    SelfSteal(Box<self_steal::SelfStealArgs>),
    Lint(LintArgs),
}

impl Special {
    async fn run(self, config: ManagerConfig, protocol: Protocol, color: bool) -> CliResult<()> {
        match self {
            Self::InstallSplit(args) => split::install_split(config, &args).await,
            Self::SelfSteal(args) => self_steal::run(config, protocol, *args).await,
            Self::Lint(args) => run_lint(config, protocol, &args, color).await,
        }
    }
}

impl XrayCommand {
    /// The common action, or `Err` with the command's own arguments.
    fn action(self) -> Result<Action, Special> {
        Ok(match self {
            Self::Install(install) => Action::Install(install),
            Self::AddUser(add) => {
                Action::AddUser(Box::new(add_user_request(&add)), add.user.output)
            }
            Self::RemoveUser { user } => Action::RemoveUser(user),
            Self::Uninstall => Action::Uninstall,
            Self::ShowConfig => Action::ShowConfig,
            Self::SelfSteal(args) => return Err(Special::SelfSteal(Box::new(args))),
            Self::Lint(args) => return Err(Special::Lint(args)),
        })
    }
}

impl SingBoxCommand {
    /// The common action, or `Err` with the command's own arguments.
    fn action(self) -> Result<Action, Special> {
        Ok(match self {
            Self::Install(install) => Action::Install(install),
            Self::AddUser(add) => {
                Action::AddUser(Box::new(singbox_add_user_request(&add)), add.user.output)
            }
            Self::RemoveUser { user } => Action::RemoveUser(user),
            Self::Uninstall => Action::Uninstall,
            Self::ShowConfig => Action::ShowConfig,
            Self::InstallSplit(args) => return Err(Special::InstallSplit(Box::new(args))),
            Self::SelfSteal(args) => return Err(Special::SelfSteal(Box::new(args))),
            Self::Lint(args) => return Err(Special::Lint(args)),
        })
    }
}

impl AmneziaWgCommand {
    fn action(self) -> Action {
        match self {
            Self::Install(install) => Action::Install(install),
            Self::AddUser(add) => {
                Action::AddUser(Box::new(amneziawg_add_user_request(&add)), add.output)
            }
            Self::RemoveUser { user } => Action::RemoveUser(user),
            Self::Uninstall => Action::Uninstall,
            Self::ShowConfig => Action::ShowConfig,
        }
    }
}

/// Do `action` with the `protocol` backend of `config`; `installed` is what to report after
/// an install. `color` syntax-colors printed configs (and share links).
// korsai-ignore[blocking-in-async]: the one blocking call is `install_request` reading the local `--settings` file once, before anything else runs on the CLI's runtime; it stays sync for its sync unit tests
async fn execute(
    config: ManagerConfig,
    protocol: Protocol,
    action: Action,
    installed: &str,
    color: bool,
) -> CliResult<()> {
    let manager = VpnManager::new(config)?;
    match action {
        Action::Install(install) => {
            let notes = manager
                .install(&install_request(protocol, &install)?)
                .await?;
            eprintln!("{installed}");
            for note in notes {
                eprintln!("{note}");
            }
        }
        Action::AddUser(request, output) => {
            let cfg = manager.add_user(request.as_ref()).await?;
            let rendered = render(&cfg, output)?;
            if !color || output == Output::Qr {
                println!("{rendered}");
            } else {
                let trimmed = rendered.trim_end_matches(['\r', '\n']);
                println!("{}", highlight::colorize(trimmed, true));
            }
        }
        Action::RemoveUser(user) => {
            manager
                .remove_user(&RemoveUserRequest { protocol, user })
                .await?;
        }
        Action::Uninstall => {
            eprintln!("{}", manager.uninstall(protocol).await?);
        }
        Action::ShowConfig => {
            let shown = manager.server_config(protocol).await?;
            println!("{}", highlight::colorize(shown.text.trim_end(), color));
        }
    }
    Ok(())
}

async fn run(cli: Cli) -> CliResult<()> {
    let target = cli.target.target();
    let color = highlight::color_enabled(cli.color);
    match cli.backend {
        Backend::Connector(args) => {
            if cli.target.ssh.is_some() {
                return Err(
                    "connector commands take --server-a/--server-b instead of --ssh".into(),
                );
            }
            match args.command {
                ConnectorCommand::Install(install) => install_connector(&install).await,
            }
        }
        Backend::Xray(args) => {
            let config = ManagerConfig {
                target,
                xray: XrayConfig {
                    config_path: args.config,
                    instance: args.instance,
                    server_host: args.host,
                },
                ..Default::default()
            };
            let installed = "xray installed and configured";
            match args.command.action() {
                Ok(action) => execute(config, Protocol::Xray, action, installed, color).await,
                Err(special) => special.run(config, Protocol::Xray, color).await,
            }
        }
        Backend::SingBox(args) => {
            let config = ManagerConfig {
                target,
                singbox: SingBoxConfig {
                    config_path: args.config,
                    server_host: args.host,
                },
                ..Default::default()
            };
            let installed = "sing-box installed and configured";
            match args.command.action() {
                Ok(action) => execute(config, Protocol::SingBox, action, installed, color).await,
                Err(special) => special.run(config, Protocol::SingBox, color).await,
            }
        }
        Backend::AmneziaWg(args) => {
            let config = ManagerConfig {
                target,
                amneziawg: AmneziaWgConfig {
                    config_path: interface_config_path(&args.interface),
                    server_host: args.host,
                },
                ..Default::default()
            };
            let installed = format!("amneziawg installed and {} configured", args.interface);
            execute(
                config,
                Protocol::AmneziaWg,
                args.command.action(),
                &installed,
                color,
            )
            .await
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    match run(Cli::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn add_user_rejects_go_fingerprint_cli_xray_and_singbox() {
        for backend in ["xray", "sing-box"] {
            for fp in ["go", "Go", "GO"] {
                let err = Cli::try_parse_from([
                    "matswuuu-vpn",
                    backend,
                    "add-user",
                    "alice",
                    "--fingerprint",
                    fp,
                ])
                .unwrap_err();
                let msg = err.to_string();
                assert!(msg.contains("invalid fingerprint"), "{backend} {fp}: {msg}");
                assert!(msg.contains("chrome"), "{backend} {fp}: {msg}");
                assert!(msg.contains("firefox"), "{backend} {fp}: {msg}");
                assert!(msg.contains("randomized"), "{backend} {fp}: {msg}");
            }
            for fp in [
                "go ", "Go\t", "golang", "none", "off", "disable", "disabled", "unsafe", "native",
                "tls", "tls-go", "raw", "", "unknown", "Chrome",
            ] {
                assert!(
                    Cli::try_parse_from([
                        "matswuuu-vpn",
                        backend,
                        "add-user",
                        "alice",
                        "--fingerprint",
                        fp,
                    ])
                    .is_err(),
                    "{backend} {fp:?}"
                );
            }
            for fp in ["null", "raw"] {
                assert!(Cli::try_parse_from([
                    "matswuuu-vpn",
                    backend,
                    "add-user",
                    "alice",
                    &format!("--fingerprint={fp}"),
                ])
                .is_err());
            }
            assert!(Cli::try_parse_from([
                "matswuuu-vpn",
                backend,
                "add-user",
                "alice",
                "--fingerprint",
                "chrome",
                "--allow-go",
            ])
            .is_err());
            for fp in [
                "chrome",
                "firefox",
                "safari",
                "ios",
                "android",
                "edge",
                "random",
                "randomized",
                "360",
                "qq",
            ] {
                assert!(
                    Cli::try_parse_from([
                        "matswuuu-vpn",
                        backend,
                        "add-user",
                        "alice",
                        "--fingerprint",
                        fp,
                    ])
                    .is_ok(),
                    "{backend} {fp}"
                );
            }
        }
    }

    use clap::CommandFactory;
    use vpn_api::{ClientSecurity, InboundProtocol, Transport, XrayClientConfig};

    use super::*;

    fn parse(args: &[&str]) -> Cli {
        Cli::try_parse_from(std::iter::once("matswuuu-vpn").chain(args.iter().copied())).unwrap()
    }

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn show_config_parses_for_every_backend() {
        let Backend::Xray(XrayArgs { command, .. }) = parse(&["xray", "show-config"]).backend
        else {
            panic!("expected xray");
        };
        assert!(matches!(command.action(), Ok(Action::ShowConfig)));
        let Backend::SingBox(SingBoxArgs { command, .. }) =
            parse(&["sing-box", "show-config"]).backend
        else {
            panic!("expected sing-box");
        };
        assert!(matches!(command.action(), Ok(Action::ShowConfig)));
        let Backend::AmneziaWg(AmneziaWgArgs { command, .. }) =
            parse(&["amneziawg", "show-config", "--interface", "awg1"]).backend
        else {
            panic!("expected amneziawg");
        };
        assert!(matches!(command.action(), Action::ShowConfig));
    }

    #[test]
    fn install_reads_settings_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("server.json");
        std::fs::write(
            &file,
            r#"{"inbounds":[{"tag":"main","port":443,"protocol":"vless"}]}"#,
        )
        .unwrap();
        let Backend::Xray(XrayArgs {
            command: XrayCommand::Install(args),
            config,
            ..
        }) = parse(&["xray", "install", "--settings", file.to_str().unwrap()]).backend
        else {
            panic!("expected install");
        };
        assert_eq!(config, None);
        let Ok(InstallRequest::Xray { config }) = install_request(Protocol::Xray, &args) else {
            panic!("expected xray install");
        };
        assert_eq!(config.config()["inbounds"][0]["port"], 443);

        std::fs::write(&file, "not json").unwrap();
        assert!(install_request(Protocol::Xray, &args).is_err());
    }

    fn shipped(rel: &str) -> String {
        format!("{}/../../configs/{rel}", env!("CARGO_MANIFEST_DIR"))
    }

    fn xray_install(args: &[&str]) -> InstallArgs {
        let argv: Vec<&str> = ["xray", "install"].iter().chain(args).copied().collect();
        let Backend::Xray(XrayArgs {
            command: XrayCommand::Install(args),
            ..
        }) = parse(&argv).backend
        else {
            panic!("expected install");
        };
        args
    }

    /// `install --modern-only` refuses the legacy raw-TCP templates before anything runs,
    /// unless raw TCP is allowed; the recommended ones pass. Without the flag, anything goes.
    #[test]
    fn install_modern_only_checks_the_settings() {
        let vision = shipped("xray/vless-reality-vision.json");
        let xhttp = shipped("xray/vless-reality-xhttp.json");
        assert!(install_request(Protocol::Xray, &xray_install(&["--settings", &vision])).is_ok());
        let err = install_request(
            Protocol::Xray,
            &xray_install(&["--settings", &vision, "--modern-only"]),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("[raw-tcp-reality]"), "{err}");
        assert!(err.contains("vless-reality-vision.json"), "{err}");
        assert!(install_request(
            Protocol::Xray,
            &xray_install(&["--settings", &vision, "--modern-only", "--allow-raw-tcp"])
        )
        .is_ok());
        assert!(install_request(
            Protocol::Xray,
            &xray_install(&["--settings", &xhttp, "--modern-only"])
        )
        .is_ok());
        // Strict self-steal refuses the foreign-site XHTTP template.
        let err = install_request(
            Protocol::Xray,
            &xray_install(&[
                "--settings",
                &xhttp,
                "--modern-only",
                "--reject-foreign-sni",
            ]),
        )
        .unwrap_err();
        assert!(err.to_string().contains("[foreign-sni]"), "{err}");
    }

    #[test]
    fn lint_parses_for_xray_and_sing_box() {
        let Backend::Xray(XrayArgs { command, .. }) = parse(&[
            "xray",
            "lint",
            "--settings",
            "a.json",
            "--fix",
            "--allow-raw-tcp",
        ])
        .backend
        else {
            panic!("expected xray");
        };
        let Err(Special::Lint(args)) = command.action() else {
            panic!("expected lint");
        };
        assert_eq!(args.settings, Some(PathBuf::from("a.json")));
        assert!(args.fix && args.rules.allow_raw_tcp && !args.rules.reject_foreign_sni);

        let Backend::SingBox(SingBoxArgs { command, .. }) =
            parse(&["sing-box", "lint", "--reject-foreign-sni"]).backend
        else {
            panic!("expected sing-box");
        };
        let Err(Special::Lint(args)) = command.action() else {
            panic!("expected lint");
        };
        assert!(args.settings.is_none() && !args.fix && args.rules.reject_foreign_sni);
    }

    /// `lint --settings` reports findings (and fails) without a server; `--fix` repairs the
    /// fixable ones in the printed copy only.
    #[tokio::test]
    async fn lint_checks_settings_files() {
        let lint = |settings: String, fix: bool, protocol| async move {
            let args = LintArgs {
                settings: Some(PathBuf::from(settings)),
                fix,
                rules: LintRules {
                    allow_raw_tcp: false,
                    reject_foreign_sni: false,
                },
            };
            run_lint(ManagerConfig::default(), protocol, &args, false).await
        };
        assert!(lint(
            shipped("xray/vless-reality-xhttp.json"),
            false,
            Protocol::Xray
        )
        .await
        .is_ok());
        assert!(lint(
            shipped("sing-box/vless-reality-xhttp.json"),
            false,
            Protocol::SingBox
        )
        .await
        .is_ok());
        let err = lint(
            shipped("xray/vless-reality-vision.json"),
            false,
            Protocol::Xray,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("1 finding(s)"), "{err}");

        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("asis.json");
        let original = std::fs::read_to_string(shipped("xray/vless-reality-xhttp.json"))
            .unwrap()
            .replace("IPOnDemand", "AsIs");
        std::fs::write(&file, &original).unwrap();
        let path = file.to_string_lossy().into_owned();
        assert!(lint(path.clone(), false, Protocol::Xray).await.is_err());
        assert!(lint(path, true, Protocol::Xray).await.is_ok());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), original);
    }

    #[test]
    fn install_writes_dns_servers_into_the_settings() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("server.json");
        std::fs::write(
            &file,
            r#"{"inbounds":[{"type":"vless","tag":"main","listen_port":443}]}"#,
        )
        .unwrap();
        let path = file.to_str().unwrap();
        let args = |dns: &str| {
            let Backend::SingBox(SingBoxArgs {
                command: SingBoxCommand::Install(args),
                ..
            }) = parse(&["sing-box", "install", "--settings", path, "--dns", dns]).backend
            else {
                panic!("expected install");
            };
            args
        };
        let install = args("https://1.1.1.1, 8.8.8.8");
        assert_eq!(
            install.dns.as_deref(),
            Some(&["https://1.1.1.1".to_string(), " 8.8.8.8".to_string()][..])
        );
        let Ok(InstallRequest::SingBox { config }) = install_request(Protocol::SingBox, &install)
        else {
            panic!("expected sing-box install");
        };
        assert_eq!(config.config()["dns"]["servers"][1]["server"], "8.8.8.8");
        assert_eq!(
            config.config()["route"]["default_domain_resolver"],
            "dns-custom-0"
        );

        let err = install_request(Protocol::SingBox, &args("ftp://1.1.1.1")).unwrap_err();
        assert!(err.to_string().starts_with("--dns: "), "{err}");
    }

    #[test]
    fn install_requires_settings_only() {
        assert!(Cli::try_parse_from(["matswuuu-vpn", "xray", "install"]).is_err());
        let res = Cli::try_parse_from([
            "matswuuu-vpn",
            "xray",
            "install",
            "--settings",
            "s.json",
            "--port",
            "8443",
        ]);
        assert!(res.is_err());
    }

    #[test]
    fn ssh_flags_build_target() {
        let cli = parse(&[
            "xray",
            "install",
            "--settings",
            "s.json",
            "--ssh",
            "admin@1.2.3.4",
            "--ssh-port",
            "2222",
            "--sudo",
        ]);
        assert_eq!(
            cli.target.target(),
            Target::Ssh(SshTarget {
                destination: "admin@1.2.3.4".into(),
                port: Some(2222),
                identity_file: None,
                sudo: true,
            })
        );
        assert_eq!(
            parse(&["xray", "remove-user", "bob"]).target.target(),
            Target::Local
        );
    }

    #[test]
    fn ssh_options_require_ssh() {
        let res = Cli::try_parse_from(["matswuuu-vpn", "--sudo", "xray", "remove-user", "bob"]);
        assert!(res.is_err());
    }

    #[test]
    fn add_user_maps_flags_to_options() {
        let Backend::Xray(XrayArgs {
            command: XrayCommand::AddUser(args),
            host,
            ..
        }) = parse(&[
            "xray",
            "add-user",
            "alice",
            "--host",
            "vpn.example.com",
            "--inbound",
            "main",
            "--flow",
            "none",
            "--port",
            "8443",
            "--output",
            "client-config",
        ])
        .backend
        else {
            panic!("expected add-user");
        };
        assert_eq!(host.as_deref(), Some("vpn.example.com"));
        assert_eq!(args.user.output, Output::ClientConfig);
        let AddUserRequest::Xray { user, options } = add_user_request(&args) else {
            panic!("expected xray request");
        };
        assert_eq!(user, "alice");
        assert_eq!(options.inbound_tag.as_deref(), Some("main"));
        assert_eq!(options.flow, Some(Flow::None));
        assert_eq!(options.port, Some(8443));
    }

    #[test]
    fn singbox_commands() {
        let Backend::SingBox(SingBoxArgs {
            command: SingBoxCommand::AddUser(args),
            config,
            host,
        }) = parse(&[
            "sing-box",
            "add-user",
            "alice",
            "--host",
            "vpn.example.com",
            "--inbound",
            "ss-2022",
            "--flow",
            "vision",
            "--output",
            "client-config",
        ])
        .backend
        else {
            panic!("expected sing-box add-user");
        };
        assert_eq!(config, PathBuf::from(DEFAULT_SINGBOX_CONFIG_PATH));
        assert_eq!(host.as_deref(), Some("vpn.example.com"));
        let AddUserRequest::SingBox { user, options } = singbox_add_user_request(&args) else {
            panic!("expected sing-box request");
        };
        assert_eq!(user, "alice");
        assert_eq!(options.inbound_tag.as_deref(), Some("ss-2022"));
        assert_eq!(options.flow, Some(Flow::Vision));
        // xray-only flags are rejected.
        assert!(
            Cli::try_parse_from(["matswuuu-vpn", "sing-box", "add-user", "a", "--level", "1"])
                .is_err()
        );

        let example = format!(
            "{}/../../configs/sing-box/multi-inbound.json",
            env!("CARGO_MANIFEST_DIR")
        );
        let Backend::SingBox(SingBoxArgs {
            command: SingBoxCommand::Install(install),
            ..
        }) = parse(&["sing-box", "install", "--settings", &example]).backend
        else {
            panic!("expected sing-box install");
        };
        let Ok(InstallRequest::SingBox { config }) = install_request(Protocol::SingBox, &install)
        else {
            panic!("expected sing-box install request");
        };
        assert_eq!(config.config()["inbounds"][0]["type"], "vless");
    }

    #[test]
    fn amneziawg_commands() {
        let Backend::AmneziaWg(AmneziaWgArgs {
            command: AmneziaWgCommand::AddUser(args),
            interface,
            ..
        }) = parse(&[
            "amneziawg",
            "add-user",
            "alice",
            "--interface",
            "awg1",
            "--allowed-ips",
            "10.8.0.0/24,192.168.0.0/16",
            "--dns",
            "9.9.9.9",
        ])
        .backend
        else {
            panic!("expected amneziawg add-user");
        };
        assert_eq!(interface, "awg1");
        let AddUserRequest::AmneziaWg { user, options } = amneziawg_add_user_request(&args) else {
            panic!("expected amneziawg request");
        };
        assert_eq!(user, "alice");
        assert_eq!(
            options.allowed_ips,
            Some(vec!["10.8.0.0/24".into(), "192.168.0.0/16".into()])
        );
        assert_eq!(options.dns, Some(vec!["9.9.9.9".into()]));
        assert_eq!(options.port, None);

        let example = format!(
            "{}/../../configs/amneziawg/awg2-ranges.json",
            env!("CARGO_MANIFEST_DIR")
        );
        let Backend::AmneziaWg(AmneziaWgArgs {
            command: AmneziaWgCommand::Install(install),
            interface,
            ..
        }) = parse(&["amneziawg", "install", "--settings", &example]).backend
        else {
            panic!("expected amneziawg install");
        };
        assert_eq!(interface, DEFAULT_INTERFACE);
        let Ok(InstallRequest::AmneziaWg { config }) =
            install_request(Protocol::AmneziaWg, &install)
        else {
            panic!("expected amneziawg install request");
        };
        assert_eq!(config.listen_port, 44333);
    }

    fn connector_args(args: &[&str]) -> ConnectorInstallArgs {
        let Backend::Connector(ConnectorArgs {
            command: ConnectorCommand::Install(install),
        }) = parse(args).backend
        else {
            panic!("expected connector install");
        };
        install
    }

    fn example(name: &str) -> String {
        format!(
            "{}/../../configs/connectors/{name}",
            env!("CARGO_MANIFEST_DIR")
        )
    }

    #[test]
    fn connector_across_servers_applies_b_then_a() {
        let settings = example("socks5-chain.json");
        let args = connector_args(&[
            "connector",
            "install",
            "--type",
            "socks5",
            "--settings",
            &settings,
            "--server-a",
            "root@203.0.113.10",
            "--server-b",
            "root@203.0.113.20",
            "--remote-sudo",
        ]);
        let plan = connector_plan(&args).unwrap();
        assert_eq!(plan.connector.id, "a-to-b");
        let sides: Vec<_> = plan.steps.iter().map(|s| (s.side, s.protocol)).collect();
        assert_eq!(
            sides,
            [
                (ConnectorSide::Inbound, Protocol::Xray),
                (ConnectorSide::Outbound, Protocol::Xray)
            ]
        );
        let Target::Ssh(b) = &plan.steps[0].target else {
            panic!("expected ssh")
        };
        assert_eq!(b.destination, "root@203.0.113.20");
        assert!(b.sudo);
        let out = plan
            .connector
            .outbound
            .as_any()
            .downcast_ref::<vpn_api::Socks5>();
        assert_eq!(out.unwrap().address, "203.0.113.20");
    }

    #[test]
    fn connector_on_one_server_uses_both_sides() {
        let settings = example("socks5-local.json");
        let args = connector_args(&[
            "connector",
            "install",
            "--type",
            "socks5",
            "--settings",
            &settings,
            "--server-a",
            "local",
            "--server-b",
            "local",
        ]);
        let plan = connector_plan(&args).unwrap();
        assert_eq!(
            plan.steps,
            [ConnectorStep {
                target: Target::Local,
                protocol: Protocol::Xray,
                instance: None,
                interface: None,
                side: ConnectorSide::Both
            }]
        );
    }

    #[test]
    fn connector_between_protocols_on_one_server_uses_two_steps() {
        let settings = example("socks5-local.json");
        let args = connector_args(&[
            "connector",
            "install",
            "--type",
            "socks5",
            "--settings",
            &settings,
            "--server-a",
            "local",
            "--server-b",
            "local",
            "--protocol-b",
            "sing-box",
        ]);
        let plan = connector_plan(&args).unwrap();
        let sides: Vec<_> = plan.steps.iter().map(|s| (s.side, s.protocol)).collect();
        assert_eq!(
            sides,
            [
                (ConnectorSide::Inbound, Protocol::SingBox),
                (ConnectorSide::Outbound, Protocol::Xray)
            ]
        );
    }

    /// The chain from docs/connectors.md: xray-in -> sing-box -> xray@relay on A -> xray on B.
    #[test]
    fn connector_chain_with_instances() {
        let a = "root@203.0.113.10";
        let plan = |args: &[&str]| connector_plan(&connector_args(args)).unwrap();
        let step = |target: &str, protocol, instance: Option<&str>, side| ConnectorStep {
            target: server_target(target, false),
            protocol,
            instance: instance.map(str::to_string),
            interface: None,
            side,
        };

        let socks = example("socks5-relay.json");
        let p = plan(&[
            "connector",
            "install",
            "--type",
            "socks5",
            "--settings",
            &socks,
            "--server-a",
            a,
            "--protocol-a",
            "sing-box",
            "--server-b",
            a,
            "--instance-b",
            "relay",
        ]);
        assert_eq!(
            p.steps,
            [
                step(a, Protocol::Xray, Some("relay"), ConnectorSide::Inbound),
                step(a, Protocol::SingBox, None, ConnectorSide::Outbound),
            ]
        );

        let vless = example("vless-chain.json");
        let p = plan(&[
            "connector",
            "install",
            "--type",
            "vless",
            "--settings",
            &vless,
            "--server-a",
            a,
            "--instance-a",
            "relay",
            "--server-b",
            "root@203.0.113.20",
        ]);
        assert_eq!(
            p.steps,
            [
                step(
                    "root@203.0.113.20",
                    Protocol::Xray,
                    None,
                    ConnectorSide::Inbound
                ),
                step(a, Protocol::Xray, Some("relay"), ConnectorSide::Outbound),
            ]
        );
        let out = p
            .connector
            .outbound
            .as_any()
            .downcast_ref::<vpn_api::VlessReality>();
        assert_eq!(out.unwrap().address, "203.0.113.20");

        let kcp = example("vless-kcp-chain.json");
        let p = plan(&[
            "connector",
            "install",
            "--type",
            "vless-kcp",
            "--settings",
            &kcp,
            "--server-a",
            a,
            "--instance-a",
            "relay",
            "--server-b",
            "root@203.0.113.20",
        ]);
        assert_eq!(
            p.steps[1],
            step(a, Protocol::Xray, Some("relay"), ConnectorSide::Outbound)
        );
        let out = p
            .connector
            .outbound
            .as_any()
            .downcast_ref::<vpn_api::VlessKcp>();
        assert_eq!(out.unwrap().address, "203.0.113.20");

        // Two instances of xray on one server are two ends, not one.
        let p = plan(&[
            "connector",
            "install",
            "--type",
            "socks5",
            "--settings",
            &socks,
            "--server-a",
            a,
            "--server-b",
            a,
            "--instance-b",
            "relay",
        ]);
        assert_eq!(p.steps.len(), 2);

        let args = connector_args(&[
            "connector",
            "install",
            "--type",
            "socks5",
            "--settings",
            &socks,
            "--server-a",
            a,
            "--protocol-a",
            "sing-box",
            "--instance-a",
            "x",
            "--server-b",
            a,
        ]);
        assert!(connector_plan(&args).is_err());
    }

    /// `connector install --type amneziawg`: B's tun first, then AmneziaWG's routing.
    #[test]
    fn amneziawg_connector() {
        let settings = example("amneziawg-singbox.json");
        let base = |extra: &[&str]| {
            let mut args = vec![
                "connector",
                "install",
                "--type",
                "amneziawg",
                "--settings",
                &settings,
                "--server-a",
                "ru-1",
                "--server-b",
                "ru-1",
            ];
            args.extend_from_slice(extra);
            connector_args(&args)
        };
        let plan = connector_plan(&base(&[
            "--protocol-a",
            "amneziawg",
            "--interface-a",
            "awg1",
            "--protocol-b",
            "sing-box",
        ]))
        .unwrap();
        let ru = server_target("ru-1", false);
        assert_eq!(
            plan.steps,
            [
                ConnectorStep {
                    target: ru.clone(),
                    protocol: Protocol::SingBox,
                    instance: None,
                    interface: None,
                    side: ConnectorSide::Inbound,
                },
                ConnectorStep {
                    target: ru,
                    protocol: Protocol::AmneziaWg,
                    instance: None,
                    interface: Some("awg1".into()),
                    side: ConnectorSide::Outbound,
                },
            ]
        );
        assert_eq!(plan.connector.id, "awg-entry");
        assert!(plan
            .connector
            .inbound
            .as_any()
            .downcast_ref::<vpn_api::AwgTun>()
            .is_some());

        // The interface defaults to awg0; B may be an xray instance.
        let plan = connector_plan(&base(&[
            "--protocol-a",
            "amneziawg",
            "--instance-b",
            "relay",
        ]))
        .unwrap();
        assert_eq!(plan.steps[0].protocol, Protocol::Xray);
        assert_eq!(plan.steps[0].instance.as_deref(), Some("relay"));
        assert_eq!(plan.steps[1].interface.as_deref(), Some(DEFAULT_INTERFACE));

        for bad in [
            // --type amneziawg needs --protocol-a amneziawg.
            vec!["--protocol-b", "sing-box"],
            // AmneziaWG is never B.
            vec!["--protocol-a", "amneziawg", "--protocol-b", "amneziawg"],
            // --instance-a is for xray.
            vec!["--protocol-a", "amneziawg", "--instance-a", "x"],
        ] {
            assert!(connector_plan(&base(&bad)).is_err(), "{bad:?}");
        }
        // A and B on different servers.
        let args = connector_args(&[
            "connector",
            "install",
            "--type",
            "amneziawg",
            "--settings",
            &settings,
            "--server-a",
            "root@203.0.113.10",
            "--protocol-a",
            "amneziawg",
            "--server-b",
            "root@203.0.113.20",
            "--protocol-b",
            "sing-box",
        ]);
        let err = connector_plan(&args).unwrap_err();
        assert!(err.to_string().contains("same server"), "{err}");

        // --protocol-a amneziawg only goes with --type amneziawg.
        let socks = example("socks5-local.json");
        let args = connector_args(&[
            "connector",
            "install",
            "--type",
            "socks5",
            "--settings",
            &socks,
            "--server-a",
            "local",
            "--protocol-a",
            "amneziawg",
            "--server-b",
            "local",
        ]);
        assert!(connector_plan(&args).is_err());
        let args = connector_args(&[
            "connector",
            "install",
            "--type",
            "socks5",
            "--settings",
            &socks,
            "--server-a",
            "local",
            "--server-b",
            "local",
            "--protocol-b",
            "amneziawg",
        ]);
        assert!(connector_plan(&args).is_err());
    }

    #[test]
    fn xray_instance_flag() {
        let Backend::Xray(XrayArgs {
            instance, config, ..
        }) = parse(&["xray", "--instance", "relay", "remove-user", "bob"]).backend
        else {
            panic!("expected xray");
        };
        assert_eq!(instance.as_deref(), Some("relay"));
        assert_eq!(config, None);
    }

    #[test]
    fn connector_errors() {
        // B is an alias, so A can't know its address.
        let settings = example("socks5-chain.json");
        let args = connector_args(&[
            "connector",
            "install",
            "--type",
            "socks5",
            "--settings",
            &settings,
            "--server-a",
            "local",
            "--server-b",
            "myvps",
        ]);
        assert!(connector_plan(&args).is_err());
        // Settings of another type.
        let args = connector_args(&[
            "connector",
            "install",
            "--type",
            "interface",
            "--settings",
            &settings,
            "--server-a",
            "local",
            "--server-b",
            "local",
        ]);
        assert!(connector_plan(&args).is_err());
        // --server-b is optional at parse time (WARP doesn't need it), but other types do.
        let args = connector_args(&[
            "connector",
            "install",
            "--type",
            "socks5",
            "--settings",
            &settings,
            "--server-a",
            "local",
        ]);
        assert!(connector_plan(&args).is_err());
    }

    #[test]
    fn warp_connector_changes_a_only() {
        let settings = example("warp.json");
        let args = connector_args(&[
            "connector",
            "install",
            "--type",
            "warp",
            "--settings",
            &settings,
            "--server-a",
            "local",
        ]);
        let plan = connector_plan(&args).unwrap();
        assert_eq!(
            plan.steps.iter().map(|s| s.side).collect::<Vec<_>>(),
            vec![ConnectorSide::Outbound]
        );
        assert_eq!(plan.steps[0].target, Target::Local);

        // WARP on AmneziaWG is refused.
        let args = connector_args(&[
            "connector",
            "install",
            "--type",
            "warp",
            "--settings",
            &settings,
            "--server-a",
            "local",
            "--protocol-a",
            "amneziawg",
        ]);
        assert!(connector_plan(&args).is_err());
    }

    #[test]
    fn render_outputs() {
        let cfg = AddUserResponse::Xray(XrayClientConfig {
            name: "alice".into(),
            inbound: "main".into(),
            inbound_protocol: InboundProtocol::Vless,
            transport: Transport::Tcp,
            security: ClientSecurity::None,
            address: "1.2.3.4".into(),
            port: 443,
            secret: "id".into(),
            flow: None,
            remark: "alice".into(),
        });
        assert!(render(&cfg, Output::Link)
            .unwrap()
            .starts_with("vless://id@1.2.3.4:443?"));
        assert!(render(&cfg, Output::ClientConfig)
            .unwrap()
            .contains("\"outbounds\""));
        assert!(render(&cfg, Output::Json).unwrap().contains("\"secret\""));
        let qr = render(&cfg, Output::Qr).unwrap();
        assert!(qr.lines().count() > 10);
        assert!(qr.contains('█'));
    }
}
