mod client;
mod connector;
pub mod discover;
mod import;
mod link;
mod settings;
mod template;

use std::path::{Path, PathBuf};
use vpn_i18n::tr;

use async_trait::async_trait;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::backend::awg_route;
use crate::backend::backend_new;
use crate::backend::firewall::{self, PortRange, Proto};
use crate::backend::inbound::{self, pick_short_id, resolve_flow};
use crate::backend::service::{self, ConfigCheck, Package};
use crate::backend::{
    check_running, keys, lint, redact, self_steal, validate_user, Connector, ConnectorSide,
    Protocol, VpnBackend, DEFAULT_FINGERPRINT,
};
use crate::error::{config_err, BackendError};
use crate::runner::{CommandRunner, SystemRunner};

pub use crate::backend::xhttp::XHttpTuning;
pub use client::{ClientSecurity, XrayClientConfig};
pub(crate) use link::xhttp_extra;
pub(crate) use settings::OutboundEndpoints;
pub use settings::{
    render_xhttp_tuning_server, Flow, InboundProtocol, InboundSettings, RealitySettings, Security,
    TlsSettings, Transport, XHttpMode, XrayClientOptions, VISION_FLOW,
};
use template::USERS;
pub use template::{
    resolve_placeholder, XrayServerSettings, AUTO_REALITY_SERVER_NAME, AUTO_REALITY_TARGET,
    PLACEHOLDERS, RANDOM_BASE64_16, RANDOM_BASE64_32, RANDOM_HEX, RANDOM_PASSWORD, RANDOM_PATH,
    RANDOM_REALITY_PRIVATE_KEY, RANDOM_SHORT_ID, RANDOM_UUID, SELF_STEAL_PLACEHOLDERS,
    SELF_STEAL_REALITY_SERVER_NAME, SELF_STEAL_REALITY_TARGET, XRAY_DISCOVERED,
};

pub const DEFAULT_CONFIG_PATH: &str = "/usr/local/etc/xray/config.json";
const CONFIG_DIR: &str = "/usr/local/etc/xray";
/// Backend name, also the name of the binary and of the default systemd unit.
const NAME: &str = Protocol::Xray.name();
pub(crate) const PACKAGE: Package = Package {
    name: NAME,
    check: "command -v xray",
    install_check: None,
    // `xray version`: `Xray 26.11.9 (Xray, Penetrates Everything.) ...`; the version is
    // install.sh's `VERSION` (a test checks).
    pinned_check: Some("xray version 2>/dev/null | head -n 1 | grep -qF 'Xray 26.11.9 '"),
    // The official installer restarts `xray`, but not the `xray@` instances.
    restart_units: &["xray.service", "xray@*.service"],
    // Installs curl if a fresh server lacks it, then runs the official XTLS installer.
    install_script: include_str!("../../../resources/xray/install.sh"),
    // Stops this instance and deletes its config and its amneziawg connector drop-ins; xray
    // goes once no other unit uses it.
    uninstall_script: concat!(
        include_str!("../../../resources/awg-route/uninstall.sh"),
        include_str!("../../../resources/xray/uninstall.sh")
    ),
};

/// Config file of xray instance `name`: what the installer's `xray@<name>` service runs.
pub fn instance_config_path(name: &str) -> PathBuf {
    // Built as a string: the path is on the server, so it keeps `/` even on a Windows client.
    PathBuf::from(format!("{CONFIG_DIR}/{name}.json"))
}

/// `name` in the directory of the server path `path`, joined with `/` whatever the client OS.
fn sibling(path: &Path, name: &str) -> PathBuf {
    let path = path.to_string_lossy();
    match path.rsplit_once('/') {
        Some((dir, _)) => PathBuf::from(format!("{dir}/{name}")),
        None => PathBuf::from(name),
    }
}

/// Name of a second (third, ...) xray instance on one server, run as `xray@<name>`.
pub fn validate_instance(name: &str) -> Result<(), BackendError> {
    // No dots: `<name>.json` must not collide with temp files like `config.tmp.json`.
    let ok = super::is_name(name, 32, &['_', '-']) && name != "config" && !name.starts_with('-');
    if ok {
        Ok(())
    } else {
        Err(config_err(tr!(
            "invalid xray instance name {name:?}: use letters, digits, '_' and '-' (not \"config\")"
        )))
    }
}

pub struct XrayBackend<R: CommandRunner> {
    runner: R,
    config_path: PathBuf,
    /// systemd unit: `xray`, or `xray@<name>` for a named instance.
    service: String,
    server_host: String,
    lock: tokio::sync::Mutex<()>,
}

impl XrayBackend<SystemRunner> {
    backend_new!(DEFAULT_CONFIG_PATH);
}

impl<R: CommandRunner> XrayBackend<R> {
    pub fn with_runner(
        runner: R,
        config_path: impl Into<PathBuf>,
        server_host: impl Into<String>,
    ) -> Self {
        Self {
            runner,
            config_path: config_path.into(),
            service: NAME.to_string(),
            server_host: server_host.into(),
            lock: tokio::sync::Mutex::new(()),
        }
    }

    /// Backend for the named instance `xray@<instance>`, whose config defaults to
    /// [`instance_config_path`]. The official installer ships the `xray@.service` template.
    pub fn with_instance(
        runner: R,
        instance: &str,
        config_path: Option<PathBuf>,
        server_host: impl Into<String>,
    ) -> Result<Self, BackendError> {
        validate_instance(instance)?;
        let path = config_path.unwrap_or_else(|| instance_config_path(instance));
        let mut backend = Self::with_runner(runner, path, server_host);
        backend.service = format!("{NAME}@{instance}");
        Ok(backend)
    }

    async fn read_config(&self) -> Result<Value, BackendError> {
        service::read_config(&self.runner, &self.config_path, NAME).await
    }

    async fn read_config_if_exists(&self) -> Result<Option<Value>, BackendError> {
        service::read_json_config(&self.runner, &self.config_path, NAME).await
    }

    /// The installed config, pretty-printed, with its secrets hidden (see [`redact`]).
    pub async fn redacted_config(&self) -> Result<String, BackendError> {
        redact::json_text(self.read_config().await?)
    }

    /// Run the strict self-steal checks ([`self_steal::check_xray`]) on the installed config.
    pub async fn check_self_steal(&self, s: &self_steal::SelfSteal) -> Result<(), BackendError> {
        s.validate()?;
        self_steal::check_xray(&self.read_config().await?, s)
    }

    /// The modern-only checks ([`lint::lint_xray`]) on the installed config.
    pub async fn lint(
        &self,
        options: &lint::LintOptions,
    ) -> Result<Vec<lint::LintFinding>, BackendError> {
        Ok(lint::lint_xray(&self.read_config().await?, options))
    }

    /// Repair the fixable findings of the installed config ([`lint::fix_xray`]); a changed
    /// config goes live like any other (`xray run -test`, then a restart). Returns what
    /// changed, nothing (and no restart) for a clean config.
    pub async fn fix_lint(&self) -> Result<Vec<String>, BackendError> {
        PACKAGE.ensure_installed(&self.runner).await?;
        let _guard = self.lock.lock().await;
        let mut root = self.read_config().await?;
        let fixed = lint::fix_xray(&mut root);
        if !fixed.is_empty() {
            self.apply_config(&root).await?;
        }
        Ok(fixed)
    }

    /// Write `value` to a temp file, check it with `xray run -test`, then move it into place
    /// and restart the service. A config xray rejects never replaces the live one.
    async fn apply_config(&self, value: &Value) -> Result<(), BackendError> {
        crate::backend::validate_template_fingerprints(value)?;
        let data = serde_json::to_vec_pretty(value).map_err(|e| config_err(e.to_string()))?;
        let target = self.runner.canonicalize(&self.config_path).await;
        // Keep a .json extension: xray picks the config format from it.
        let tmp = target.with_extension("tmp.json");
        // A new instance config takes the main config's permissions, which the installer made
        // readable for the service user.
        let perms_from = if self.runner.read_file(&target).await?.is_some() {
            target.clone()
        } else {
            sibling(&target, "config.json")
        };
        let check = ConfigCheck {
            label: "xray run -test",
            program: NAME,
            args: ["run", "-test", "-config"]
                .into_iter()
                .map(str::to_string)
                .chain([tmp.to_string_lossy().into_owned()])
                .collect(),
        };
        service::replace_file(&self.runner, &target, &tmp, &data, &perms_from, Some(check)).await?;
        service::systemctl(&self.runner, "restart", &self.service).await?;
        check_running(&self.runner, &self.service).await
    }

    fn client_config(
        &self,
        user: &str,
        inbound: &InboundSettings,
        secret: String,
        flow: Option<&'static str>,
        options: &XrayClientOptions,
    ) -> Result<XrayClientConfig, BackendError> {
        let fingerprint = options
            .fingerprint
            .clone()
            .unwrap_or_else(|| DEFAULT_FINGERPRINT.to_string());
        let security = match &inbound.security {
            Security::None => ClientSecurity::None,
            Security::Tls(tls) => ClientSecurity::Tls {
                server_name: options
                    .server_name
                    .clone()
                    .unwrap_or_else(|| tls.server_name.clone()),
                fingerprint,
                alpn: tls.alpn.clone(),
            },
            Security::Reality(reality) => {
                let server_name = match &options.server_name {
                    Some(name) if !reality.server_names.contains(name) => {
                        return Err(config_err(tr!(
                            "server name {name:?} is not in the inbound's reality serverNames"
                        )))
                    }
                    Some(name) => name.clone(),
                    None => reality
                        .server_names
                        .first()
                        .cloned()
                        .ok_or_else(|| config_err(tr!("reality inbound has no serverNames")))?,
                };
                let private_key = reality
                    .private_key
                    .as_deref()
                    .ok_or_else(|| config_err(tr!("reality inbound has no privateKey")))?;
                ClientSecurity::Reality {
                    server_name,
                    fingerprint,
                    public_key: keys::reality_public_key(private_key)?,
                    short_id: pick_short_id(
                        options.short_id.as_ref(),
                        &reality.short_ids,
                        "shortIds",
                    )?,
                }
            }
        };
        let mut transport = inbound.transport.clone();
        if let Transport::XHttp { mode, tuning, .. } = &mut transport {
            if let Some(overrides) = &options.xhttp_tuning {
                *tuning = overrides.clone();
            }
            tuning.validate(*mode)?;
        }
        // A self-steal inbound's domain points at this server (that's how it got its
        // certificate), so clients connect to it by name, like visitors of the site do.
        let own_domain = match &inbound.security {
            Security::Reality(reality) if self_steal::loopback_port(&reality.dest).is_some() => {
                reality
                    .server_names
                    .first()
                    .filter(|n| self_steal::validate_domain(n).is_ok())
                    .cloned()
            }
            _ => None,
        };
        Ok(XrayClientConfig {
            name: user.to_string(),
            inbound: inbound.tag.clone(),
            inbound_protocol: inbound.protocol,
            transport,
            security,
            address: options
                .address
                .clone()
                .or(own_domain)
                .unwrap_or_else(|| self.server_host.clone()),
            port: options.port.unwrap_or(inbound.port),
            secret,
            flow: flow.map(str::to_string),
            remark: options.remark.clone().unwrap_or_else(|| user.to_string()),
        })
    }
}

/// Whether clients can be added to `inbound`: a vless, vmess or trojan inbound.
fn takes_clients(inbound: &Value) -> bool {
    inbound
        .get("protocol")
        .and_then(Value::as_str)
        .and_then(InboundProtocol::parse)
        .is_some()
}

/// Whether `inbound` is the recommended VLESS + REALITY + XHTTP (see [`lint`]).
fn is_recommended(inbound: &Value) -> bool {
    settings::parse_inbound(inbound).is_ok_and(|i| {
        i.protocol == InboundProtocol::Vless
            && matches!(i.transport, Transport::XHttp { .. })
            && matches!(i.security, Security::Reality(_))
    })
}

/// The inbound tagged `tag`, or by default the first VLESS + REALITY + XHTTP one (the
/// recommended setup, e.g. `vless-xhttp` of `multi-inbound.json`), else the first that takes
/// clients.
fn find_inbound(inbounds: &[Value], tag: Option<&str>) -> Result<usize, BackendError> {
    match tag {
        Some(tag) => inbound::position_tagged(inbounds, tag),
        None => inbounds
            .iter()
            .position(is_recommended)
            .or_else(|| inbounds.iter().position(takes_clients))
            .ok_or_else(|| config_err(tr!("no vless/vmess/trojan inbound in config"))),
    }
}

/// Keep the clients of inbounds whose tag and protocol are unchanged (see
/// [`UserLayout::carry_users`](crate::backend::template::UserLayout::carry_users)).
fn carry_clients(config: &mut Value, previous: &Value) -> Result<(), BackendError> {
    USERS.carry_users(
        config,
        previous,
        |new, old| takes_clients(new) && new.get("protocol") == old.get("protocol"),
        |inbound| settings::parse_inbound(inbound).is_ok_and(|i| i.supports_vision()),
    )
}

/// The networks in an xray `network` setting (`"tcp,udp"`, or a list), `default` if unset.
fn networks(value: Option<&Value>, default: &str) -> Vec<String> {
    let text = match value {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(","),
        _ => default.to_string(),
    };
    text.split(',')
        .map(|n| n.trim().to_ascii_lowercase())
        .collect()
}

/// What `inbound` takes on its port: UDP for mKCP and QUIC transports and WireGuard, TCP
/// otherwise, plus UDP for inbounds that relay it on their own port (dokodemo-door and
/// shadowsocks with `udp` in their network, socks with `udp`).
fn inbound_protos(inbound: &Value) -> Vec<Proto> {
    let protocol = inbound
        .get("protocol")
        .and_then(Value::as_str)
        .unwrap_or("");
    let settings = inbound.get("settings");
    let setting = |key: &str| settings.and_then(|s| s.get(key));
    let transport = inbound
        .pointer("/streamSettings/network")
        .and_then(Value::as_str)
        .unwrap_or("raw")
        .to_ascii_lowercase();
    if protocol == "wireguard" || matches!(transport.as_str(), "kcp" | "mkcp" | "quic") {
        return vec![Proto::Udp];
    }
    match protocol {
        "dokodemo-door" | "tunnel" | "shadowsocks" => {
            let networks = networks(setting("network"), "tcp");
            [(Proto::Tcp, "tcp"), (Proto::Udp, "udp")]
                .into_iter()
                .filter(|(_, n)| networks.iter().any(|x| x == n))
                .map(|(p, _)| p)
                .collect()
        }
        "socks" if setting("udp").and_then(Value::as_bool) == Some(true) => {
            vec![Proto::Tcp, Proto::Udp]
        }
        _ => vec![Proto::Tcp],
    }
}

/// The ports other machines reach the inbounds of `config` on (only the one tagged `tag`, if
/// given), for the firewall. Inbounds without a port (tun) or listening only on loopback or a
/// unix socket are left out.
fn public_ports(config: &Value, tag: Option<&str>) -> Vec<(PortRange, Proto)> {
    let inbounds = config.get("inbounds").and_then(Value::as_array);
    let ports = inbounds
        .into_iter()
        .flatten()
        .filter(|i| tag.is_none_or(|tag| i.get("tag").and_then(Value::as_str) == Some(tag)))
        .filter(|i| firewall::listens_publicly(i.get("listen").and_then(Value::as_str)))
        .flat_map(|inbound| {
            let ranges = match inbound.get("port") {
                Some(Value::Number(n)) => n
                    .as_u64()
                    .and_then(|n| u16::try_from(n).ok())
                    .and_then(|n| PortRange::new(n, n))
                    .into_iter()
                    .collect(),
                Some(Value::String(s)) => PortRange::parse_list(s),
                _ => Vec::new(),
            };
            let protos = inbound_protos(inbound);
            ranges
                .into_iter()
                .flat_map(move |r| protos.clone().into_iter().map(move |p| (r, p)))
        })
        .collect();
    firewall::dedup(ports)
}

#[async_trait]
impl<R: CommandRunner + 'static> VpnBackend for XrayBackend<R> {
    type ServerSettings = XrayServerSettings;
    type ClientOptions = XrayClientOptions;
    type ClientConfig = XrayClientConfig;

    fn name(&self) -> &'static str {
        NAME
    }

    /// Install xray if needed and write `settings` as the server config, with placeholders
    /// replaced. Values a placeholder had in the previous config (same inbound tag) are reused,
    /// and users of inbounds whose tag and protocol are unchanged are kept. A REALITY target
    /// left to [`AUTO_REALITY_TARGET`] is picked by probing sites from the server (see
    /// [`discover`]). Then the inbounds' ports are opened in the firewall (see
    /// [`VpnBackend::install`]).
    async fn install(&self, settings: &XrayServerSettings) -> Result<Vec<String>, BackendError> {
        settings.validate()?;
        crate::backend::validate_template_fingerprints(settings.config())?;
        self_steal::reject_unfilled(settings.config())?;
        PACKAGE.install(&self.runner).await?;
        let _guard = self.lock.lock().await;

        let existing = self.read_config_if_exists().await?;
        let mut template = settings.config().clone();
        discover::fill_auto_targets(&self.runner, &mut template, existing.as_ref()).await?;
        let mut config = XrayServerSettings::from_value(template).resolve(existing.as_ref())?;
        if let Some(existing) = &existing {
            carry_clients(&mut config, existing)?;
        }
        service::systemctl(&self.runner, "enable", &self.service).await?;
        self.apply_config(&config).await?;
        Ok(firewall::open_and_report(&self.runner, &public_ports(&config, None)).await)
    }

    async fn add_user(
        &self,
        user: &str,
        options: &XrayClientOptions,
    ) -> Result<XrayClientConfig, BackendError> {
        validate_user(user)?;
        options.validate()?;
        PACKAGE.ensure_installed(&self.runner).await?;
        let _guard = self.lock.lock().await;

        let mut root = self.read_config().await?;
        let inbounds = inbound::inbounds_mut(&mut root)?;
        let idx = find_inbound(inbounds, options.inbound_tag.as_deref())?;
        let inbound = settings::parse_inbound(&inbounds[idx])?;
        let flow = resolve_flow(
            &inbound.tag,
            inbound.supports_vision(),
            options.flow,
            &tr!("vless over tcp with tls/reality"),
        )?;

        let (secret, mut entry) = match inbound.protocol {
            InboundProtocol::Vless | InboundProtocol::Vmess => {
                let id = Uuid::new_v4().to_string();
                (id.clone(), json!({ "id": id }))
            }
            InboundProtocol::Trojan => {
                let password = keys::random_password()?;
                (password.clone(), json!({ "password": password }))
            }
        };
        entry["email"] = json!(user);
        entry["level"] = json!(options.level);
        if let Some(flow) = flow {
            entry["flow"] = json!(flow);
        }

        let config = self.client_config(user, &inbound, secret, flow, options)?;
        let clients = USERS.users_or_insert(&mut inbounds[idx])?;
        clients.retain(|c| !USERS.is_user(c, user));
        clients.push(entry);
        self.apply_config(&root).await?;

        Ok(config)
    }

    /// Remove the user from every inbound.
    async fn remove_user(&self, user: &str) -> Result<(), BackendError> {
        validate_user(user)?;
        PACKAGE.ensure_installed(&self.runner).await?;
        let _guard = self.lock.lock().await;
        let mut root = self.read_config().await?;
        let removed = match root.get_mut("inbounds").and_then(Value::as_array_mut) {
            Some(inbounds) => USERS.remove_user(inbounds, user, |_| true),
            None => false,
        };
        if !removed {
            return Ok(());
        }
        self.apply_config(&root).await
    }

    /// Stop and disable this instance's unit and delete its config. xray itself (binary,
    /// units, `/usr/local/etc/xray`, geo data, logs) is removed once no other xray unit runs or
    /// is enabled.
    async fn uninstall(&self) -> Result<String, BackendError> {
        let _guard = self.lock.lock().await;
        let args = [
            self.service.clone(),
            self.config_path.to_string_lossy().into_owned(),
        ];
        PACKAGE.uninstall(&self.runner, &args).await
    }

    /// Add the connector's inbound/outbound (see `connector::apply`). Like users, these are not
    /// carried over by `install`; apply connectors again after reinstalling. The tun of an
    /// amneziawg connector also gets a drop-in on this instance's unit that routes the
    /// AmneziaWG clients into it again on every start (see `awg_route`).
    async fn apply_connector(
        &self,
        connector: &Connector,
        side: ConnectorSide,
    ) -> Result<Vec<String>, BackendError> {
        connector.validate()?;
        PACKAGE.ensure_installed(&self.runner).await?;
        let _guard = self.lock.lock().await;
        let mut root = self.read_config().await?;
        connector::apply(&mut root, connector, side)?;
        awg_route::install_b_hook(&self.runner, &self.service, connector, side).await?;
        self.apply_config(&root).await?;
        let ports = if side.has_inbound() {
            public_ports(&root, Some(&connector.inbound_tag()))
        } else {
            Vec::new()
        };
        Ok(firewall::open_and_report(&self.runner, &ports).await)
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use serde_json::{json, Value};

    use crate::backend::{ClientConfig, Protocol, VpnBackend};
    use crate::error::BackendError;
    use crate::test_support::{assert_command_ok, read_json, temp_config, FakeRunner};

    use super::*;
    use crate::runner::CommandOutput;

    fn reality_inbound() -> Value {
        json!({
            "tag": "vless-reality",
            "port": 443,
            "protocol": "vless",
            "settings": { "clients": [], "decryption": "none" },
            "streamSettings": {
                "network": "raw",
                "security": "reality",
                "realitySettings": {
                    "target": "www.microsoft.com:443",
                    "serverNames": ["www.microsoft.com"],
                    "privateKey": RANDOM_REALITY_PRIVATE_KEY,
                    "shortIds": [RANDOM_SHORT_ID]
                }
            }
        })
    }

    fn trojan_ws_inbound() -> Value {
        json!({
            "tag": "trojan-ws",
            "listen": "127.0.0.1",
            "port": 8080,
            "protocol": "trojan",
            "settings": { "clients": [] },
            "streamSettings": { "network": "ws", "wsSettings": { "path": "/t" }, "security": "none" }
        })
    }

    fn server_config(inbounds: Vec<Value>) -> Value {
        json!({
            "log": { "loglevel": "warning" },
            "inbounds": inbounds,
            "outbounds": [{ "tag": "direct", "protocol": "freedom" }],
        })
    }

    fn reality_settings() -> XrayServerSettings {
        XrayServerSettings::from_value(server_config(vec![reality_inbound()]))
    }

    /// Config as produced by `install` with short id `abcd`, plus a trojan inbound.
    fn installed_config() -> String {
        let template = server_config(vec![reality_inbound(), trojan_ws_inbound()]);
        let mut config = XrayServerSettings::from_value(template)
            .resolve(None)
            .unwrap();
        config["inbounds"][0]["streamSettings"]["realitySettings"]["shortIds"] = json!(["abcd"]);
        config.to_string()
    }

    fn backend(runner: FakeRunner, path: &Path) -> XrayBackend<FakeRunner> {
        XrayBackend::with_runner(runner, path, "vpn.example.com")
    }

    #[tokio::test]
    async fn install_writes_resolved_config_and_restarts() {
        let runner = FakeRunner::new(vec![CommandOutput::ok("/usr/bin/xray")]);
        let handle = runner.clone();
        let (_d, path) = temp_config("{}");
        backend(runner, &path)
            .install(&reality_settings())
            .await
            .unwrap();

        let saved = read_json(&path);
        assert!(!saved.to_string().contains("{{"));
        let inbound = &saved["inbounds"][0];
        assert_eq!(inbound["tag"], "vless-reality");
        let reality = &inbound["streamSettings"]["realitySettings"];
        keys::reality_public_key(reality["privateKey"].as_str().unwrap()).unwrap();
        assert_eq!(reality["shortIds"][0].as_str().unwrap().len(), 16);
        assert_eq!(saved["outbounds"][0]["protocol"], "freedom");

        let calls = handle.calls();
        let programs: Vec<&str> = calls.iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(
            programs,
            ["sh", "systemctl", "xray", "systemctl", "sh", "sh"]
        );
        assert_eq!(calls[0].1, ["-c", "command -v xray"]);
        assert_eq!(calls[1].1, ["enable", "xray"]);
        assert_eq!(calls[2].1[..3], ["run", "-test", "-config"]);
        assert_eq!(calls[3].1, ["restart", "xray"]);
        assert_eq!(calls[4].1[2..], ["sh", "xray"]);
        // Once xray runs the new config, its port opens.
        assert_eq!(
            calls[5].1,
            ["-c", firewall::OPEN_PORTS_SCRIPT, "sh", "443/tcp"]
        );
        assert!(!path.with_extension("tmp.json").exists());
    }

    #[tokio::test]
    async fn install_reports_the_firewall() {
        let ok = || CommandOutput::ok("");
        let runner = FakeRunner::new(vec![ok(), ok(), ok(), ok(), ok(), CommandOutput::ok("ufw")]);
        let (_d, path) = temp_config("{}");
        let notes = backend(runner, &path)
            .install(&reality_settings())
            .await
            .unwrap();
        assert_eq!(notes, ["opened TCP 443 in the server's firewall (ufw)"]);

        // A failure is a note too: the config stays installed.
        let denied = CommandOutput::fail(1, "ufw allow 443/tcp failed");
        let runner = FakeRunner::new(vec![ok(), ok(), ok(), ok(), ok(), denied]);
        let (_d, path) = temp_config("{}");
        let notes = backend(runner, &path)
            .install(&reality_settings())
            .await
            .unwrap();
        assert!(
            notes[0].ends_with(": ufw allow 443/tcp failed"),
            "{notes:?}"
        );
        assert_eq!(read_json(&path)["inbounds"][0]["port"], 443);
    }

    fn ports(config: Value, tag: Option<&str>) -> Vec<String> {
        public_ports(&config, tag)
            .into_iter()
            .map(|(range, proto)| format!("{range}/{proto}"))
            .collect()
    }

    #[test]
    fn public_ports_follow_port_listen_and_transport() {
        let config = json!({ "inbounds": [
            { "tag": "reality", "port": 443, "protocol": "vless" },
            { "tag": "local", "listen": "127.0.0.1", "port": 8080, "protocol": "trojan" },
            { "tag": "v6-local", "listen": "::1", "port": 8081, "protocol": "vless" },
            { "tag": "named-local", "listen": "localhost", "port": 8082, "protocol": "vless" },
            { "tag": "socket", "listen": "/run/xray.sock", "protocol": "vless" },
            { "tag": "kcp", "listen": "0.0.0.0", "port": "2000-2010", "protocol": "vless",
              "streamSettings": { "network": "kcp" } },
            { "tag": "list", "port": "80,8443", "protocol": "vmess",
              "streamSettings": { "network": "ws" } },
            { "tag": "dns", "port": 53, "protocol": "dokodemo-door",
              "settings": { "network": "tcp,udp" } },
            { "tag": "udp-only", "port": 5353, "protocol": "dokodemo-door",
              "settings": { "network": "udp" } },
            { "tag": "ss", "port": 8388, "protocol": "shadowsocks",
              "settings": { "network": ["tcp", "udp"] } },
            { "tag": "socks", "port": 1080, "protocol": "socks", "settings": { "udp": true } },
            { "tag": "wg", "port": 51820, "protocol": "wireguard" },
            { "tag": "tun", "protocol": "tun", "settings": { "name": "xray0" } },
            { "tag": "again", "port": 443, "protocol": "trojan" }
        ]});
        assert_eq!(
            ports(config.clone(), None),
            [
                "53/tcp",
                "80/tcp",
                "443/tcp",
                "1080/tcp",
                "8388/tcp",
                "8443/tcp",
                "53/udp",
                "1080/udp",
                "2000-2010/udp",
                "5353/udp",
                "8388/udp",
                "51820/udp"
            ]
        );
        assert_eq!(ports(config.clone(), Some("kcp")), ["2000-2010/udp"]);
        assert!(ports(config, Some("local")).is_empty());
    }

    /// B of a connector across servers listens on every address: its port opens. Same-server
    /// inbounds (on loopback) and A's outbound open nothing.
    #[tokio::test]
    async fn connector_inbound_opens_its_port_on_b() {
        let apply = |listen: &str, side| {
            let connector = Connector::new(
                "a-b",
                crate::backend::Socks5::new(listen, 1080),
                crate::backend::Socks5::new("10.0.0.2", 1080),
            );
            async move {
                let runner = FakeRunner::new(vec![]);
                let handle = runner.clone();
                let (_d, path) = temp_config(&installed_config());
                backend(runner, &path)
                    .apply_connector(&connector, side)
                    .await
                    .unwrap();
                let calls = handle.calls();
                let firewall = calls
                    .iter()
                    .position(|(p, a)| p == "sh" && a[1] == firewall::OPEN_PORTS_SCRIPT);
                let restart = calls
                    .iter()
                    .position(|(p, a)| p == "systemctl" && a[0] == "restart");
                firewall.map(|f| (calls[f].1[3..].to_vec(), f > restart.unwrap()))
            }
        };
        assert_eq!(
            apply("0.0.0.0", ConnectorSide::Inbound).await,
            Some((vec!["1080/tcp".to_string(), "1080/udp".to_string()], true))
        );
        assert_eq!(apply("127.0.0.1", ConnectorSide::Inbound).await, None);
        assert_eq!(apply("0.0.0.0", ConnectorSide::Outbound).await, None);
    }

    #[tokio::test]
    async fn install_discovers_reality_target_on_the_server() {
        let mut inbound = reality_inbound();
        inbound["streamSettings"]["realitySettings"]["target"] = json!(AUTO_REALITY_TARGET);
        inbound["streamSettings"]["realitySettings"]["serverNames"] =
            json!([AUTO_REALITY_SERVER_NAME]);
        let settings = XrayServerSettings::from_value(server_config(vec![inbound]));
        let probes = "www.apple.com 2 0.02\nwww.apple.com 2 0.03\nwww.apple.com 2 0.02\n";
        let runner = FakeRunner::new(vec![
            CommandOutput::ok("/usr/bin/xray"),
            CommandOutput::ok(probes),
        ]);
        let handle = runner.clone();
        let (_d, path) = temp_config("{}");
        let b = backend(runner, &path);
        b.install(&settings).await.unwrap();

        let reality = &read_json(&path)["inbounds"][0]["streamSettings"]["realitySettings"];
        assert_eq!(reality["target"], "www.apple.com:443");
        assert_eq!(reality["serverNames"], json!(["www.apple.com"]));
        let programs: Vec<String> = handle.calls().into_iter().map(|(p, _)| p).collect();
        assert_eq!(
            programs,
            ["sh", "sh", "systemctl", "xray", "systemctl", "sh", "sh"]
        );

        // Reinstalling keeps the site (and client links) without probing again.
        b.install(&settings).await.unwrap();
        let again = &read_json(&path)["inbounds"][0]["streamSettings"]["realitySettings"];
        assert_eq!(again["target"], "www.apple.com:443");
        assert_eq!(handle.calls().len(), 7 + 6);
    }

    #[tokio::test]
    async fn named_instance_uses_its_own_service_and_file() {
        use std::os::unix::fs::PermissionsExt;

        let runner = FakeRunner::new(vec![]);
        let handle = runner.clone();
        let dir = tempfile::tempdir().unwrap();
        let main = dir.path().join("config.json");
        std::fs::write(&main, "{}").unwrap();
        std::fs::set_permissions(&main, std::fs::Permissions::from_mode(0o644)).unwrap();
        let path = dir.path().join("out.json");
        let b = XrayBackend::with_instance(runner, "out", Some(path.clone()), "h").unwrap();
        b.install(&reality_settings()).await.unwrap();

        assert_eq!(std::fs::read_to_string(&main).unwrap(), "{}");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);
        let systemctl: Vec<_> = handle
            .calls()
            .into_iter()
            .filter(|(p, _)| p == "systemctl")
            .map(|(_, a)| a)
            .collect();
        assert_eq!(systemctl, [["enable", "xray@out"], ["restart", "xray@out"]]);

        assert_eq!(
            instance_config_path("out"),
            PathBuf::from("/usr/local/etc/xray/out.json")
        );
        for bad in ["", "config", "a.b", "-x", "a/b", "a b"] {
            assert!(validate_instance(bad).is_err(), "{bad:?}");
        }
    }

    #[tokio::test]
    async fn install_fails_when_service_dies_after_restart() {
        let runner = FakeRunner::new(vec![
            CommandOutput::ok("/usr/bin/xray"),
            CommandOutput::ok(""),
            CommandOutput::ok(""),
            CommandOutput::ok(""),
            CommandOutput {
                status: 1,
                stdout: "open /usr/local/etc/xray/config.json: permission denied".into(),
                stderr: String::new(),
            },
        ]);
        let (_d, path) = temp_config("{}");
        let err = backend(runner, &path)
            .install(&reality_settings())
            .await
            .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("xray is not running after restart"), "{msg}");
        assert!(msg.contains("permission denied"), "{msg}");
    }

    #[tokio::test]
    async fn uninstall_runs_script_for_the_instance() {
        let report = "stopped and disabled xray@out\nkept xray: still used by xray\n";
        let runner = FakeRunner::new(vec![CommandOutput::ok(report)]);
        let handle = runner.clone();
        let b = XrayBackend::with_instance(runner, "out", None, "h").unwrap();
        assert_eq!(b.uninstall().await.unwrap(), report.trim());

        let calls = handle.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "bash");
        assert_eq!(calls[0].1[0], "-c");
        assert_eq!(calls[0].1[1], PACKAGE.uninstall_script);
        assert_eq!(
            calls[0].1[2..],
            ["bash", "xray@out", "/usr/local/etc/xray/out.json"]
        );
    }

    #[tokio::test]
    async fn uninstall_reports_script_failure() {
        let runner = FakeRunner::new(vec![CommandOutput::fail(1, "rm: Permission denied")]);
        let b = XrayBackend::with_runner(runner, DEFAULT_CONFIG_PATH, "h");
        let err = b.uninstall().await.unwrap_err().to_string();
        assert!(err.contains("xray-uninstall"), "{err}");
        assert!(err.contains("Permission denied"), "{err}");
    }

    #[test]
    fn uninstall_script_is_valid_bash() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("resources/xray/uninstall.sh");
        assert_command_ok("bash", &["-n"], &path);
    }

    #[test]
    fn uninstall_script_removes_amneziawg_hooks() {
        let script = PACKAGE.uninstall_script;
        assert!(script.contains("awg_route_remove_hooks() {"));
        assert!(script.contains("\nawg_route_remove_hooks \"$service\"\n"));
    }

    #[tokio::test]
    async fn install_runs_script_when_missing() {
        let runner = FakeRunner::new(vec![CommandOutput::fail(1, "not found")]);
        let handle = runner.clone();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("xray/config.json");
        backend(runner, &path)
            .install(&reality_settings())
            .await
            .unwrap();
        assert_eq!(handle.calls()[1].0, "bash");
        assert!(path.exists());
    }

    #[tokio::test]
    async fn install_keeps_users_and_keys_on_reinstall() {
        let (_d, path) = temp_config(&installed_config());
        let mut before = read_json(&path);
        before["inbounds"][0]["settings"]["clients"] =
            json!([{ "id": "u1", "email": "alice", "flow": VISION_FLOW }]);
        before["inbounds"][1]["settings"]["clients"] = json!([{ "password": "p", "email": "bob" }]);
        std::fs::write(&path, before.to_string()).unwrap();

        // Reinstall: same reality inbound, trojan inbound switches to vless -> its users drop.
        let mut vless_ws = trojan_ws_inbound();
        vless_ws["protocol"] = json!("vless");
        let settings =
            XrayServerSettings::from_value(server_config(vec![reality_inbound(), vless_ws]));
        backend(FakeRunner::new(vec![]), &path)
            .install(&settings)
            .await
            .unwrap();

        let after = read_json(&path);
        assert_eq!(
            after["inbounds"][0]["settings"]["clients"],
            before["inbounds"][0]["settings"]["clients"]
        );
        assert_eq!(
            after["inbounds"][0]["streamSettings"]["realitySettings"],
            before["inbounds"][0]["streamSettings"]["realitySettings"]
        );
        assert_eq!(after["inbounds"][1]["settings"]["clients"], json!([]));
    }

    #[tokio::test]
    async fn install_merges_listed_clients_with_existing_ones() {
        let (_d, path) = temp_config(&installed_config());
        let mut before = read_json(&path);
        before["inbounds"][0]["settings"]["clients"] =
            json!([{ "id": "u1", "email": "alice" }, { "id": "old-admin", "email": "admin" }]);
        std::fs::write(&path, before.to_string()).unwrap();

        let mut inbound = reality_inbound();
        inbound["settings"]["clients"] = json!([{ "id": RANDOM_UUID, "email": "admin" }]);
        let settings = XrayServerSettings::from_value(server_config(vec![inbound]));
        backend(FakeRunner::new(vec![]), &path)
            .install(&settings)
            .await
            .unwrap();

        let clients = read_json(&path)["inbounds"][0]["settings"]["clients"].clone();
        // The placeholder reuses admin's old id; alice is carried over after the listed clients.
        assert_eq!(
            clients,
            json!([{ "id": "old-admin", "email": "admin" }, { "id": "u1", "email": "alice" }])
        );
    }

    #[tokio::test]
    async fn install_strips_vision_flow_when_inbound_no_longer_supports_it() {
        let (_d, path) = temp_config(&installed_config());
        let mut before = read_json(&path);
        before["inbounds"][0]["settings"]["clients"] =
            json!([{ "id": "u1", "email": "alice", "flow": VISION_FLOW }]);
        std::fs::write(&path, before.to_string()).unwrap();

        let mut inbound = reality_inbound();
        inbound["streamSettings"]["network"] = json!("grpc");
        inbound["streamSettings"]["grpcSettings"] = json!({ "serviceName": "g" });
        backend(FakeRunner::new(vec![]), &path)
            .install(&XrayServerSettings::from_value(server_config(vec![
                inbound,
            ])))
            .await
            .unwrap();
        let client = &read_json(&path)["inbounds"][0]["settings"]["clients"][0];
        assert_eq!(client["email"], "alice");
        assert!(client.get("flow").is_none());
    }

    #[tokio::test]
    async fn install_rejects_invalid_settings_before_running_anything() {
        let runner = FakeRunner::new(vec![]);
        let handle = runner.clone();
        let (_d, path) = temp_config("{}");
        let mut inbound = reality_inbound();
        inbound["streamSettings"]["realitySettings"]["privateKey"] = json!("{{RANDOM_KEY}}");
        let settings = XrayServerSettings::from_value(server_config(vec![inbound]));
        let err = backend(runner, &path).install(&settings).await.unwrap_err();
        assert!(matches!(err, BackendError::Config(_)));
        assert!(handle.calls().is_empty());
    }

    #[tokio::test]
    async fn install_keeps_live_config_when_xray_test_fails() {
        let runner = FakeRunner::new(vec![
            CommandOutput::ok("/usr/bin/xray"),
            CommandOutput::ok(""),
            CommandOutput::fail(23, "bad config"),
        ]);
        let handle = runner.clone();
        let (_d, path) = temp_config("{}");
        let err = backend(runner, &path)
            .install(&reality_settings())
            .await
            .unwrap_err();
        assert!(matches!(err, BackendError::CommandFailed { .. }));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{}");
        assert!(!path.with_extension("tmp.json").exists());
        assert!(!handle
            .calls()
            .iter()
            .any(|(_, a)| a.first().map(String::as_str) == Some("restart")));
    }

    /// The examples, self-steal ones filled with [`SELF_STEAL_DOMAIN`].
    fn example_configs() -> Vec<(PathBuf, XrayServerSettings)> {
        let mut examples =
            crate::test_support::example_configs("xray", 3, XrayServerSettings::from_json);
        for (_, settings) in &mut examples {
            if self_steal::mentions_placeholders(settings.config()) {
                let s = self_steal::SelfSteal::new(SELF_STEAL_DOMAIN).unwrap();
                settings.set_self_steal(&s).unwrap();
            }
        }
        examples
    }

    const SELF_STEAL_DOMAIN: &str = "home.owner-site.net";

    /// A self-steal install keeps keys, path, the own site and users on reinstall; clients
    /// connect to the own domain with SNI of it and `fp=chrome`.
    #[tokio::test]
    async fn self_steal_installs_and_links_to_the_own_domain() {
        let mut settings =
            XrayServerSettings::from_json(self_steal::XRAY_TEMPLATE.as_bytes()).unwrap();
        // Not without the domain.
        let (_d, path) = temp_config("{}");
        let runner = FakeRunner::new(vec![]);
        let handle = runner.clone();
        let err = backend(runner, &path).install(&settings).await.unwrap_err();
        assert!(err.to_string().contains("self-steal install"), "{err}");
        assert!(handle.calls().is_empty());

        let s = self_steal::SelfSteal::new(SELF_STEAL_DOMAIN).unwrap();
        settings.set_self_steal(&s).unwrap();
        let b = backend(FakeRunner::new(vec![]), &path);
        b.install(&settings).await.unwrap();
        let cfg = b
            .add_user("alice", &XrayClientOptions::default())
            .await
            .unwrap();
        let installed = read_json(&path);
        let inbound = &installed["inbounds"][0];
        let reality = &inbound["streamSettings"]["realitySettings"];
        assert_eq!(reality["target"], "127.0.0.1:8443");
        assert_eq!(reality["serverNames"], json!([SELF_STEAL_DOMAIN]));
        let pbk = keys::reality_public_key(reality["privateKey"].as_str().unwrap()).unwrap();
        let sid = reality["shortIds"][0].as_str().unwrap();
        let xhttp_path = inbound["streamSettings"]["xhttpSettings"]["path"]
            .as_str()
            .unwrap();
        let id = inbound["settings"]["clients"][0]["id"].as_str().unwrap();

        let link = cfg.share_string();
        let expected = format!(
            "vless://{id}@{SELF_STEAL_DOMAIN}:443?encryption=none&security=reality&sni={SELF_STEAL_DOMAIN}&fp=chrome&pbk={pbk}&sid={sid}&type=xhttp&path={}&mode=auto",
            xhttp_path.replace('/', "%2F")
        );
        assert!(link.starts_with(&format!("{expected}&extra=")), "{link}");
        assert!(link.ends_with("#alice"), "{link}");
        for absent in ["fp=go", "flow=", "dl.google.com", "www.microsoft.com"] {
            assert!(!link.contains(absent), "{absent}: {link}");
        }
        let out = &cfg.client_json()["outbounds"][0];
        assert_eq!(
            out["streamSettings"]["realitySettings"]["serverName"],
            SELF_STEAL_DOMAIN
        );
        assert_eq!(
            out["streamSettings"]["realitySettings"]["fingerprint"],
            "chrome"
        );
        // An explicit address still wins.
        let other = XrayClientOptions {
            address: Some("203.0.113.7".into()),
            ..Default::default()
        };
        assert_eq!(
            b.add_user("bob", &other).await.unwrap().address,
            "203.0.113.7"
        );

        // Reinstalling changes nothing: same keys, short ids, path, site and users.
        let before = read_json(&path);
        b.install(&settings).await.unwrap();
        assert_eq!(read_json(&path), before);
        b.check_self_steal(&s).await.unwrap();

        // The secrets don't show.
        let shown = b.redacted_config().await.unwrap();
        for secret in [reality["privateKey"].as_str().unwrap(), sid, id] {
            assert!(!shown.contains(secret), "{secret}");
        }
        assert!(shown.contains(SELF_STEAL_DOMAIN));

        // The installed config fails the checks for another domain or port.
        let other_domain = self_steal::SelfSteal::new("other.owner-site.net").unwrap();
        assert!(b.check_self_steal(&other_domain).await.is_err());
    }

    fn example(name: &str) -> XrayServerSettings {
        let path = crate::test_support::example_config(&format!("xray/{name}"));
        XrayServerSettings::from_json(&std::fs::read(path).unwrap()).unwrap()
    }

    /// The recommended template: VLESS + REALITY + XHTTP, clean for the modern-only checks,
    /// with a link of `type=xhttp`, REALITY, `fp=chrome` and no flow.
    #[tokio::test]
    async fn recommended_template_links_xhttp_without_flow() {
        let settings = example("vless-reality-xhttp.json");
        assert!(settings.lint(&lint::LintOptions::default()).is_empty());
        assert_eq!(
            lint::classify_xray(settings.config()),
            lint::TemplateKind::Recommended
        );
        let installed_routing = settings.config()["routing"]["domainStrategy"].clone();
        assert_eq!(installed_routing, "IPOnDemand");

        let (_d, path) = temp_config("{}");
        let b = backend(FakeRunner::new(vec![]), &path);
        b.install(&settings).await.unwrap();
        let cfg = b
            .add_user("alice", &XrayClientOptions::default())
            .await
            .unwrap();
        let installed = read_json(&path);
        let inbound = &installed["inbounds"][0];
        assert_eq!(inbound["sniffing"]["enabled"], true);
        let client = &inbound["settings"]["clients"][0];
        assert!(client.get("flow").is_none());
        let reality = &inbound["streamSettings"]["realitySettings"];
        let pbk = keys::reality_public_key(reality["privateKey"].as_str().unwrap()).unwrap();
        let sid = reality["shortIds"][0].as_str().unwrap();
        let xpath = inbound["streamSettings"]["xhttpSettings"]["path"]
            .as_str()
            .unwrap();
        let link = cfg.share_string();
        let base = format!(
            "vless://{}@vpn.example.com:443?encryption=none&security=reality&sni=dl.google.com&fp=chrome&pbk={pbk}&sid={sid}&type=xhttp&path={}&mode=auto",
            client["id"].as_str().unwrap(),
            xpath.replace('/', "%2F")
        );
        assert!(link.starts_with(&format!("{base}&extra=")), "{link}");
        assert!(link.ends_with("#alice"), "{link}");
        assert!(!link.contains("flow="), "{link}");
        let out = &cfg.client_json()["outbounds"][0];
        assert!(out["settings"].get("flow").is_none());
        assert!(out["settings"].get("vnext").is_none());
        assert_eq!(out["streamSettings"]["network"], "xhttp");
        assert_eq!(out["streamSettings"]["xhttpSettings"]["path"], xpath);
        assert_eq!(out["streamSettings"]["xhttpSettings"]["mode"], "auto");
        let r = &out["streamSettings"]["realitySettings"];
        assert_eq!(r["fingerprint"], "chrome");
        assert_eq!(r["serverName"], "dl.google.com");
        assert_eq!(r["publicKey"], pbk);
        assert!(out.get("mux").is_none());
        assert!(lint::lint_xray(&cfg.client_json(), &lint::LintOptions::default()).is_empty());

        // A host on the inbound goes into the link.
        let mut with_host = settings.config().clone();
        with_host["inbounds"][0]["streamSettings"]["xhttpSettings"]["host"] = json!("cdn.test");
        let (_d, path) = temp_config("{}");
        let b = backend(FakeRunner::new(vec![]), &path);
        b.install(&XrayServerSettings::from_value(with_host))
            .await
            .unwrap();
        let link = b
            .add_user("bob", &XrayClientOptions::default())
            .await
            .unwrap()
            .share_string();
        assert!(link.contains("&host=cdn.test"), "{link}");
    }

    /// Without `--inbound`, a config with raw TCP and XHTTP inbounds gets the user on the
    /// XHTTP one; the legacy one still takes vision when asked for by tag.
    #[tokio::test]
    async fn add_user_prefers_the_xhttp_inbound() {
        let (_d, path) = temp_config("{}");
        let b = backend(FakeRunner::new(vec![]), &path);
        b.install(&example("multi-inbound.json")).await.unwrap();
        let cfg = b
            .add_user("alice", &XrayClientOptions::default())
            .await
            .unwrap();
        assert_eq!(cfg.inbound, "vless-xhttp");
        assert_eq!(cfg.port, 8443);
        assert_eq!(cfg.flow, None);
        let link = cfg.share_string();
        assert!(
            link.contains("type=xhttp") && !link.contains("flow="),
            "{link}"
        );

        let legacy = XrayClientOptions {
            inbound_tag: Some("vless-reality".into()),
            ..Default::default()
        };
        let cfg = b.add_user("bob", &legacy).await.unwrap();
        assert_eq!(cfg.flow.as_deref(), Some(VISION_FLOW));
        assert!(cfg.share_string().contains("flow=xtls-rprx-vision"));

        // Vision is refused on the XHTTP inbound.
        let vision = XrayClientOptions {
            flow: Some(Flow::Vision),
            ..Default::default()
        };
        assert!(b.add_user("carol", &vision).await.is_err());

        // Without an XHTTP + REALITY inbound, the first one as before.
        let inbounds = vec![trojan_ws_inbound(), reality_inbound()];
        assert_eq!(find_inbound(&inbounds, None).unwrap(), 0);
    }

    /// The legacy raw-TCP templates still install, reinstall unchanged and hand out vision.
    #[tokio::test]
    async fn legacy_templates_still_work() {
        for name in ["vless-reality-vision.json", "trojan-reality.json"] {
            let settings = example(name);
            assert_eq!(
                lint::classify_xray(settings.config()),
                lint::TemplateKind::Legacy,
                "{name}"
            );
            let modern = settings.lint(&lint::LintOptions::default());
            assert!(
                modern
                    .iter()
                    .all(|f| f.rule == lint::LintRule::RawTcpReality),
                "{name}: {modern:?}"
            );
            let (_d, path) = temp_config("{}");
            let b = backend(FakeRunner::new(vec![]), &path);
            b.install(&settings).await.unwrap();
            let cfg = b
                .add_user("alice", &XrayClientOptions::default())
                .await
                .unwrap();
            if name.starts_with("vless") {
                assert_eq!(cfg.flow.as_deref(), Some(VISION_FLOW), "{name}");
            }
            let before = read_json(&path);
            b.install(&settings).await.unwrap();
            assert_eq!(read_json(&path), before, "{name}");
        }
    }

    /// No rewrite happens while any TLS fingerprint is insecure or unknown, even when
    /// `fix_lint` found unrelated repairs. Nothing is converted to `chrome`.
    #[tokio::test]
    async fn apply_config_rejects_insecure_or_unknown_fingerprints_without_touching_file() {
        for invalid in [
            json!("go"),
            json!("Go"),
            json!("GO"),
            json!("golang"),
            json!("none"),
            json!("off"),
            json!("unsafe"),
            json!("native"),
            json!("raw"),
            json!(""),
            json!(" "),
            json!("Chrome"),
            json!("unknown"),
            Value::Null,
        ] {
            let mut inbound = reality_inbound();
            inbound["streamSettings"]["realitySettings"]["fingerprint"] = invalid.clone();
            let config = server_config(vec![inbound]);
            let (_d, path) = temp_config(&config.to_string());
            let before = read_json(&path);
            let b = backend(FakeRunner::new(vec![]), &path);
            let err = b.apply_config(&config).await.unwrap_err();
            assert!(
                err.to_string().contains("invalid fingerprint"),
                "{invalid}: {err}"
            );
            assert_eq!(read_json(&path), before, "{invalid}");
        }
    }

    /// `fix_lint` repairs an installed config through the checked path and leaves a clean one
    /// alone (no restart).
    #[tokio::test]
    async fn fix_lint_repairs_the_installed_config() {
        let mut inbound = reality_inbound();
        inbound["streamSettings"]["network"] = json!("xhttp");
        inbound["streamSettings"]["xhttpSettings"] = json!({ "path": "/x" });
        inbound["streamSettings"]["realitySettings"]["privateKey"] =
            json!(keys::generate_reality_private_key().unwrap());
        inbound["settings"]["clients"] =
            json!([{ "id": "u1", "email": "alice", "flow": VISION_FLOW }]);
        let mut config = server_config(vec![inbound]);
        config["routing"] =
            json!({ "rules": [{ "ip": ["geoip:private"], "outboundTag": "block" }] });
        let (_d, path) = temp_config(&config.to_string());

        let runner = FakeRunner::new(vec![]);
        let handle = runner.clone();
        let b = backend(runner, &path);
        let found = b.lint(&lint::LintOptions::default()).await.unwrap();
        let rules: Vec<_> = found.iter().map(|f| f.rule).collect();
        assert_eq!(
            rules,
            [
                lint::LintRule::XhttpVision,
                lint::LintRule::SniffingDisabled,
                lint::LintRule::AsIsWithIpRules
            ]
        );
        let fixed = b.fix_lint().await.unwrap();
        assert_eq!(fixed.len(), 3, "{fixed:?}");
        let saved = read_json(&path);
        assert_eq!(saved["routing"]["domainStrategy"], "IPOnDemand");
        assert_eq!(saved["inbounds"][0]["sniffing"]["enabled"], true);
        assert_eq!(
            saved["inbounds"][0]["settings"]["clients"],
            json!([{ "id": "u1", "email": "alice" }])
        );
        let calls = handle.calls();
        assert!(calls.iter().any(|(p, a)| p == "xray" && a[0] == "run"));
        assert!(calls
            .iter()
            .any(|(p, a)| p == "systemctl" && a == &["restart", "xray"]));
        assert!(b
            .lint(&lint::LintOptions::default())
            .await
            .unwrap()
            .is_empty());

        let restarts = handle.calls().len();
        assert!(b.fix_lint().await.unwrap().is_empty());
        let after: Vec<_> = handle.calls()[restarts..].to_vec();
        assert!(
            !after.iter().any(|(p, _)| p == "systemctl" || p == "xray"),
            "{after:?}"
        );
    }

    /// vless/vmess/trojan inbounds take users; others (e.g. the relay's socks) are left alone.
    fn has_users(inbound: &Value) -> bool {
        inbound["protocol"]
            .as_str()
            .and_then(InboundProtocol::parse)
            .is_some()
    }

    /// Every example installs, and every vless/vmess/trojan inbound in it can take users.
    #[tokio::test]
    async fn example_configs_install_and_accept_users() {
        for (file, settings) in example_configs() {
            let name = file.display();
            settings
                .validate()
                .unwrap_or_else(|e| panic!("{name}: {e}"));
            let (_d, path) = temp_config("{}");
            let b = backend(FakeRunner::new(vec![]), &path);
            b.install(&settings)
                .await
                .unwrap_or_else(|e| panic!("{name}: {e}"));
            let installed = read_json(&path);
            assert!(!installed.to_string().contains("{{"), "{name}");

            for inbound in installed["inbounds"].as_array().unwrap() {
                if !has_users(inbound) {
                    continue;
                }
                let tag = inbound["tag"].as_str().unwrap();
                let options = XrayClientOptions {
                    inbound_tag: Some(tag.into()),
                    ..Default::default()
                };
                let cfg = b
                    .add_user("tester", &options)
                    .await
                    .unwrap_or_else(|e| panic!("{name} {tag}: {e}"));
                let address = if file.to_string_lossy().contains("self-steal") {
                    SELF_STEAL_DOMAIN
                } else {
                    "vpn.example.com"
                };
                assert_eq!(cfg.address, address, "{name} {tag}");
                assert_eq!(
                    Some(u64::from(cfg.port)),
                    inbound["port"].as_u64(),
                    "{name} {tag}"
                );
                assert!(!cfg.share_string().contains("{{"), "{name} {tag}");
            }

            // Reinstalling the same file keeps keys, paths and the users added since.
            let with_users = read_json(&path);
            b.install(&settings).await.unwrap();
            assert_eq!(read_json(&path), with_users, "{name}");
            if installed["inbounds"]
                .as_array()
                .unwrap()
                .iter()
                .any(has_users)
            {
                assert!(
                    read_json(&path).to_string().contains("\"tester\""),
                    "{name}"
                );
            }
        }
    }

    /// Checks the examples, with a user in every inbound, using a real xray binary:
    /// `cargo test -p vpn-core -- --ignored` with `xray` in PATH.
    #[tokio::test]
    #[ignore = "needs an xray binary in PATH"]
    async fn example_configs_pass_xray_test() {
        for (file, settings) in example_configs() {
            let (_d, path) = temp_config("{}");
            let b = backend(FakeRunner::new(vec![]), &path);
            b.install(&settings).await.unwrap();
            for inbound in read_json(&path)["inbounds"].as_array().unwrap() {
                if !has_users(inbound) {
                    continue;
                }
                let options = XrayClientOptions {
                    inbound_tag: inbound["tag"].as_str().map(str::to_string),
                    ..Default::default()
                };
                b.add_user("tester", &options).await.unwrap();
            }
            println!("{}", file.display());
            assert_command_ok("xray", &["run", "-test", "-config"], &path);
        }
    }

    /// The recommended template's client config, and a config `fix_lint` repaired, pass a
    /// real `xray run -test`: `cargo test -p vpn-core -- --ignored` with `xray` in PATH.
    #[tokio::test]
    #[ignore = "needs an xray binary in PATH"]
    async fn recommended_client_and_fixed_configs_pass_xray_test() {
        let (_d, path) = temp_config("{}");
        let b = backend(FakeRunner::new(vec![]), &path);
        b.install(&example("vless-reality-xhttp.json"))
            .await
            .unwrap();
        let cfg = b
            .add_user("alice", &XrayClientOptions::default())
            .await
            .unwrap();
        let (_c, client) = temp_config(&cfg.client_json().to_string());
        assert_command_ok("xray", &["run", "-test", "-config"], &client);

        let mut broken = read_json(&path);
        broken["routing"]["domainStrategy"] = json!("AsIs");
        broken["inbounds"][0]["sniffing"] = json!({ "enabled": false });
        std::fs::write(&path, broken.to_string()).unwrap();
        assert_eq!(b.fix_lint().await.unwrap().len(), 2);
        assert_command_ok("xray", &["run", "-test", "-config"], &path);
    }

    /// The examples with custom DNS servers of every kind xray takes pass `xray run -test`:
    /// `cargo test -p vpn-core -- --ignored` with `xray` in PATH.
    #[tokio::test]
    #[ignore = "needs an xray binary in PATH"]
    async fn custom_dns_passes_xray_test() {
        let servers = crate::backend::dns::parse_servers(&[
            "1.1.1.1",
            "2606:4700::1111",
            "[2606:4700::1111]:53",
            "9.9.9.9:5353",
            "tcp://9.9.9.9",
            "tcp://[2620:fe::fe]:53",
            "https://1.1.1.1/dns-query",
            "https://[2606:4700::1111]:443/dns-query",
            "https://dns.google",
            "quic://dns.adguard-dns.com",
            "local",
        ])
        .unwrap();
        for (file, mut settings) in example_configs() {
            settings.set_dns(&servers).unwrap();
            let (_d, path) = temp_config("{}");
            backend(FakeRunner::new(vec![]), &path)
                .install(&settings)
                .await
                .unwrap();
            println!("{}", file.display());
            assert_command_ok("xray", &["run", "-test", "-config"], &path);
        }
    }

    #[tokio::test]
    async fn add_user_defaults_to_first_inbound_with_vision() {
        let runner = FakeRunner::new(vec![]);
        let handle = runner.clone();
        let (_d, path) = temp_config(&installed_config());
        let cfg = backend(runner, &path)
            .add_user("alice", &XrayClientOptions::default())
            .await
            .unwrap();

        assert_eq!(cfg.protocol(), Protocol::Xray);
        let saved = read_json(&path);
        let client = &saved["inbounds"][0]["settings"]["clients"][0];
        assert_eq!(client["email"], "alice");
        assert_eq!(client["flow"], VISION_FLOW);

        let private = saved["inbounds"][0]["streamSettings"]["realitySettings"]["privateKey"]
            .as_str()
            .unwrap();
        let pbk = keys::reality_public_key(private).unwrap();
        let link = cfg.share_string();
        assert!(link.starts_with(&format!(
            "vless://{}@vpn.example.com:443?",
            client["id"].as_str().unwrap()
        )));
        assert!(link.contains(&format!("pbk={pbk}")));
        assert!(link.contains("sid=abcd"));
        assert!(link.contains("flow=xtls-rprx-vision"));
        assert!(link.ends_with("#alice"));

        assert_eq!(
            cfg.client_json()["outbounds"][0]["streamSettings"]["realitySettings"]["publicKey"],
            pbk
        );
        assert!(handle
            .calls()
            .iter()
            .any(|(p, a)| p == "systemctl" && a == &["restart", "xray"]));
    }

    #[tokio::test]
    async fn add_user_to_tagged_inbound_with_overrides() {
        let (_d, path) = temp_config(&installed_config());
        let options = XrayClientOptions {
            inbound_tag: Some("trojan-ws".into()),
            address: Some("cdn.example.com".into()),
            port: Some(443),
            remark: Some("bob laptop".into()),
            ..Default::default()
        };
        let cfg = backend(FakeRunner::new(vec![]), &path)
            .add_user("bob", &options)
            .await
            .unwrap();

        let saved = read_json(&path);
        assert_eq!(saved["inbounds"][0]["settings"]["clients"], json!([]));
        let client = &saved["inbounds"][1]["settings"]["clients"][0];
        assert_eq!(client["email"], "bob");
        assert!(client.get("flow").is_none());
        let password = client["password"].as_str().unwrap();
        assert_eq!(password.len(), 32);
        let link = cfg.share_string();
        assert!(link.starts_with(&format!("trojan://{password}@cdn.example.com:443?")));
        assert!(link.ends_with("#bob%20laptop"));
        assert_eq!(cfg.inbound, "trojan-ws");
        assert_eq!(cfg.secret, password);
    }

    #[tokio::test]
    async fn add_user_replaces_existing_client_in_same_inbound() {
        let (_d, path) = temp_config(&installed_config());
        let b = backend(FakeRunner::new(vec![]), &path);
        b.add_user("alice", &XrayClientOptions::default())
            .await
            .unwrap();
        b.add_user("alice", &XrayClientOptions::default())
            .await
            .unwrap();
        let saved = read_json(&path);
        assert_eq!(
            saved["inbounds"][0]["settings"]["clients"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn add_user_unknown_tag_errors() {
        let (_d, path) = temp_config(&installed_config());
        let options = XrayClientOptions {
            inbound_tag: Some("nope".into()),
            ..Default::default()
        };
        let err = backend(FakeRunner::new(vec![]), &path)
            .add_user("alice", &options)
            .await
            .unwrap_err();
        assert!(matches!(err, BackendError::Config(_)));
    }

    #[tokio::test]
    async fn add_user_rejects_vision_on_unsupported_inbound() {
        let (_d, path) = temp_config(&installed_config());
        let options = XrayClientOptions {
            inbound_tag: Some("trojan-ws".into()),
            flow: Some(Flow::Vision),
            ..Default::default()
        };
        let before = std::fs::read_to_string(&path).unwrap();
        let err = backend(FakeRunner::new(vec![]), &path)
            .add_user("alice", &options)
            .await
            .unwrap_err();
        assert!(matches!(err, BackendError::Config(_)));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
    }

    #[tokio::test]
    async fn add_user_rejects_unknown_short_id() {
        let (_d, path) = temp_config(&installed_config());
        let options = XrayClientOptions {
            short_id: Some("ffff".into()),
            ..Default::default()
        };
        let err = backend(FakeRunner::new(vec![]), &path)
            .add_user("alice", &options)
            .await
            .unwrap_err();
        assert!(matches!(err, BackendError::Config(_)));
    }

    #[tokio::test]
    async fn add_user_without_install_errors() {
        let runner = FakeRunner::new(vec![CommandOutput::fail(1, "not found")]);
        let (_d, path) = temp_config(&installed_config());
        let err = backend(runner, &path)
            .add_user("alice", &XrayClientOptions::default())
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            BackendError::NotInstalled { backend: "xray" }
        ));
    }

    #[tokio::test]
    async fn add_user_rejects_invalid_name() {
        let runner = FakeRunner::new(vec![]);
        let handle = runner.clone();
        let (_d, path) = temp_config(&installed_config());
        let err = backend(runner, &path)
            .add_user("bad name", &XrayClientOptions::default())
            .await
            .unwrap_err();
        assert!(matches!(err, BackendError::Config(_)));
        assert!(handle.calls().is_empty());
    }

    #[tokio::test]
    async fn remove_user_drops_client_from_all_inbounds() {
        let (_d, path) = temp_config(&installed_config());
        let mut config = read_json(&path);
        config["inbounds"][0]["settings"]["clients"] = json!([{ "id": "u1", "email": "alice" }]);
        config["inbounds"][1]["settings"]["clients"] =
            json!([{ "password": "p", "email": "alice" }, { "password": "q", "email": "bob" }]);
        std::fs::write(&path, config.to_string()).unwrap();

        let runner = FakeRunner::new(vec![]);
        let handle = runner.clone();
        backend(runner, &path).remove_user("alice").await.unwrap();
        let saved = std::fs::read_to_string(&path).unwrap();
        assert!(!saved.contains("alice"));
        assert!(saved.contains("bob"));
        assert!(handle.calls().iter().any(|(p, _)| p == "systemctl"));
    }

    #[tokio::test]
    async fn apply_connector_writes_config_and_restarts() {
        let runner = FakeRunner::new(vec![]);
        let handle = runner.clone();
        let (_d, path) = temp_config(&installed_config());
        let connector = Connector::new(
            "a-b",
            crate::backend::Socks5::new("0.0.0.0", 1080),
            crate::backend::Socks5::new("10.0.0.2", 1080),
        );
        backend(runner, &path)
            .apply_connector(&connector, ConnectorSide::Outbound)
            .await
            .unwrap();
        let saved = read_json(&path);
        assert_eq!(saved["outbounds"][0]["tag"], "connector-a-b-out");
        assert_eq!(saved["inbounds"].as_array().unwrap().len(), 2);
        assert!(handle
            .calls()
            .iter()
            .any(|(p, a)| p == "systemctl" && a == &["restart", "xray"]));
    }

    /// An instance hooks its own unit (`xray@relay`), before the restart.
    #[tokio::test]
    async fn amneziawg_connector_hooks_the_instance_unit() {
        use crate::backend::connector::{sample_awg_route, sample_awg_tun};
        let runner = FakeRunner::new(vec![]);
        let handle = runner.clone();
        let (_d, path) = temp_config(&installed_config());
        let b = XrayBackend::with_instance(runner, "relay", Some(path.clone()), "h").unwrap();
        let connector = Connector::new("ru", sample_awg_tun(), sample_awg_route());
        b.apply_connector(&connector, ConnectorSide::Inbound)
            .await
            .unwrap();
        let calls = handle.calls();
        let hook = calls.iter().position(|(p, _)| p == "bash").unwrap();
        let restart = calls
            .iter()
            .position(|(p, a)| p == "systemctl" && a == &["restart", "xray@relay"])
            .unwrap();
        assert!(hook < restart);
        assert_eq!(
            calls[hook].1[3],
            "/etc/systemd/system/xray@relay.service.d/matswuuu-vpn-awg-route-ru.conf"
        );
        assert_eq!(calls[hook].1[4], awg_route::b_dropin("xray@relay", "ru"));
        assert_eq!(read_json(&path)["inbounds"][2]["protocol"], "tun");
    }

    #[tokio::test]
    async fn apply_connector_rejects_invalid_connector_before_running_anything() {
        let runner = FakeRunner::new(vec![]);
        let handle = runner.clone();
        let (_d, path) = temp_config(&installed_config());
        let connector = Connector::new(
            "a-b",
            crate::backend::Socks5::new("0.0.0.0", 0),
            crate::backend::Socks5::new("10.0.0.2", 1080),
        );
        let err = backend(runner, &path)
            .apply_connector(&connector, ConnectorSide::Inbound)
            .await
            .unwrap_err();
        assert!(matches!(err, BackendError::Config(_)));
        assert!(handle.calls().is_empty());
    }

    #[tokio::test]
    async fn remove_user_absent_is_noop() {
        let runner = FakeRunner::new(vec![CommandOutput::ok("/usr/bin/xray")]);
        let handle = runner.clone();
        let (_d, path) =
            temp_config(r#"{"inbounds":[{"settings":{"clients":[{"id":"u1","email":"bob"}]}}]}"#);
        backend(runner, &path).remove_user("alice").await.unwrap();
        assert!(!handle.calls().iter().any(|(p, _)| p == "systemctl"));
    }
}
