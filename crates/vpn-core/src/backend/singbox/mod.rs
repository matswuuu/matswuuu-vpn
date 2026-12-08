mod client;
mod connector;
mod link;
pub mod routing;
mod settings;
mod template;

use std::path::PathBuf;
use vpn_i18n::tr;

use async_trait::async_trait;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::backend::firewall::{self, PortRange, Proto};
use crate::backend::inbound::{self, pick_short_id, resolve_flow};
use crate::backend::service::{self, ConfigCheck, Package};
use crate::backend::{awg_route, lint, redact, self_steal};
use crate::backend::{
    check_running, keys, validate_user, Connector, ConnectorSide, Protocol, VpnBackend,
    DEFAULT_FINGERPRINT,
};
use crate::error::{config_err, BackendError};
use crate::runner::{CommandRunner, SystemRunner};

pub use client::{ClientSecurity, Credentials, SingBoxClientConfig};
pub use routing::{
    BlockedInRussia, DefaultExit, DnsSettings, ExitOutbound, RoutingExit, RoutingPlan, ServiceRule,
};
pub use settings::{
    InboundProtocol, InboundSettings, RealitySettings, Security, SingBoxClientOptions, TlsSettings,
    Transport,
};
pub use template::SingBoxServerSettings;
use template::USERS;

pub const DEFAULT_CONFIG_PATH: &str = "/etc/sing-box/config.json";
/// Backend name, also the name of the binary and of the systemd unit.
const NAME: &str = Protocol::SingBox.name();
const PACKAGE: Package = Package {
    name: NAME,
    check: "command -v sing-box",
    // `install` replaces a stock sing-box (`sing-box version`: `sing-box version 1.14.6`) with
    // sing-box-extended (`... 1.14.6-extended-2.7.4`); the other commands work with either.
    install_check: Some("sing-box version 2>/dev/null | grep -q -- -extended-"),
    // Installs sing-box-extended at a pinned version from its GitHub release, with the official
    // packages' systemd units, in place of a sing-box package if there is one.
    install_script: include_str!("../../../resources/sing-box/install.sh"),
    // Stops sing-box and deletes its config and its amneziawg connector drop-ins; the package
    // goes once no `sing-box@` unit is used.
    uninstall_script: concat!(
        include_str!("../../../resources/awg-route/uninstall.sh"),
        include_str!("../../../resources/sing-box/uninstall.sh")
    ),
};

pub struct SingBoxBackend<R: CommandRunner> {
    runner: R,
    config_path: PathBuf,
    server_host: String,
    lock: tokio::sync::Mutex<()>,
}

impl SingBoxBackend<SystemRunner> {
    pub fn new(server_host: impl Into<String>) -> Self {
        Self::with_runner(SystemRunner, DEFAULT_CONFIG_PATH, server_host)
    }
}

impl<R: CommandRunner> SingBoxBackend<R> {
    pub fn with_runner(
        runner: R,
        config_path: impl Into<PathBuf>,
        server_host: impl Into<String>,
    ) -> Self {
        Self {
            runner,
            config_path: config_path.into(),
            server_host: server_host.into(),
            lock: tokio::sync::Mutex::new(()),
        }
    }

    async fn read_config(&self) -> Result<Value, BackendError> {
        self.read_config_if_exists()
            .await?
            .ok_or_else(|| service::config_not_found(NAME, &self.config_path))
    }

    async fn read_config_if_exists(&self) -> Result<Option<Value>, BackendError> {
        service::read_json_config(&self.runner, &self.config_path, NAME).await
    }

    /// The installed config, pretty-printed, with its secrets hidden (see [`redact`]).
    pub async fn redacted_config(&self) -> Result<String, BackendError> {
        redact::json_text(self.read_config().await?)
    }

    /// Run the strict self-steal checks ([`self_steal::check_singbox`]) on the installed
    /// config.
    pub async fn check_self_steal(&self, s: &self_steal::SelfSteal) -> Result<(), BackendError> {
        s.validate()?;
        self_steal::check_singbox(&self.read_config().await?, s)
    }

    /// The modern-only checks ([`lint::lint_singbox`]) on the installed config.
    pub async fn lint(
        &self,
        options: &lint::LintOptions,
    ) -> Result<Vec<lint::LintFinding>, BackendError> {
        Ok(lint::lint_singbox(&self.read_config().await?, options))
    }

    /// Repair the fixable findings of the installed config ([`lint::fix_singbox`]); a
    /// changed config goes live like any other (`sing-box check`, then a restart). Returns
    /// what changed, nothing (and no restart) for a clean config.
    pub async fn fix_lint(&self) -> Result<Vec<String>, BackendError> {
        PACKAGE.ensure_installed(&self.runner).await?;
        let _guard = self.lock.lock().await;
        let mut root = self.read_config().await?;
        let fixed = lint::fix_singbox(&mut root);
        if !fixed.is_empty() {
            self.apply_config(&root).await?;
        }
        Ok(fixed)
    }

    /// Write `value` to a temp file, check it with `sing-box check`, then move it into place
    /// and restart the service. A config sing-box rejects never replaces the live one.
    async fn apply_config(&self, value: &Value) -> Result<(), BackendError> {
        crate::backend::validate_template_fingerprints(value)?;
        let data = serde_json::to_vec_pretty(value).map_err(|e| config_err(e.to_string()))?;
        let target = self.runner.canonicalize(&self.config_path).await;
        // Not `.json`: the packaged service runs with `-C /etc/sing-box`, which loads every
        // .json file in the directory.
        let tmp = target.with_extension("json.tmp");
        let check = ConfigCheck {
            label: "sing-box check",
            program: NAME,
            args: vec![
                "check".to_string(),
                "-c".to_string(),
                tmp.to_string_lossy().into_owned(),
            ],
        };
        service::replace_file(&self.runner, &target, &tmp, &data, &target, Some(check)).await?;
        service::systemctl(&self.runner, "restart", NAME).await?;
        check_running(&self.runner, NAME).await
    }

    /// Install sing-box if needed and write `settings` (see [`VpnBackend::install`]), with
    /// `plan` merged in when given before the config goes live: one check and one restart, so
    /// an entry never runs, even briefly, with its exits gone and everything leaving through
    /// its first outbound.
    async fn install_with(
        &self,
        settings: &SingBoxServerSettings,
        plan: Option<&RoutingPlan>,
    ) -> Result<Vec<String>, BackendError> {
        settings.validate()?;
        crate::backend::validate_template_fingerprints(settings.config())?;
        self_steal::reject_unfilled(settings.config())?;
        if let Some(plan) = plan {
            plan.validate()?;
        }
        PACKAGE.install(&self.runner).await?;
        let _guard = self.lock.lock().await;

        let existing = self.read_config_if_exists().await?;
        let mut config = settings.resolve(existing.as_ref())?;
        if let Some(existing) = &existing {
            carry_users(&mut config, existing)?;
        }
        if let Some(plan) = plan {
            routing::apply(&mut config, plan)?;
        }
        service::systemctl(&self.runner, "enable", NAME).await?;
        self.apply_config(&config).await?;
        Ok(firewall::open_and_report(&self.runner, &public_ports(&config, None)).await)
    }

    /// Install `settings` as [`VpnBackend::install`] does, with split routing `plan` merged in
    /// (see [`routing::apply`]). Returns the same notes.
    pub async fn install_routed(
        &self,
        settings: &SingBoxServerSettings,
        plan: &RoutingPlan,
    ) -> Result<Vec<String>, BackendError> {
        self.install_with(settings, Some(plan)).await
    }

    /// Merge split routing `plan` into the installed config (see [`routing::apply`]) and
    /// restart. Applying the same plan again changes nothing; an empty plan removes what an
    /// earlier one added.
    pub async fn apply_routing(&self, plan: &RoutingPlan) -> Result<(), BackendError> {
        plan.validate()?;
        PACKAGE.ensure_installed(&self.runner).await?;
        let _guard = self.lock.lock().await;
        let mut root = self.read_config().await?;
        let before = root.clone();
        routing::apply(&mut root, plan)?;
        if root == before {
            return Ok(());
        }
        self.apply_config(&root).await
    }

    /// The exit outbounds (`exit-*`, without the groups) of the installed config; none when
    /// there is no config yet. Re-running split routing reuses their credentials.
    pub async fn exit_outbounds(&self) -> Result<Vec<Value>, BackendError> {
        let Some(config) = self.read_config_if_exists().await? else {
            return Ok(Vec::new());
        };
        Ok(config
            .get("outbounds")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|o| {
                o.get("tag")
                    .and_then(Value::as_str)
                    .is_some_and(routing::is_generated_tag)
                    && !matches!(
                        o.get("type").and_then(Value::as_str),
                        Some("urltest" | "selector")
                    )
            })
            .cloned()
            .collect())
    }

    fn client_security(
        &self,
        inbound: &InboundSettings,
        options: &SingBoxClientOptions,
    ) -> Result<ClientSecurity, BackendError> {
        let fingerprint = options
            .fingerprint
            .clone()
            .unwrap_or_else(|| DEFAULT_FINGERPRINT.to_string());
        if matches!(inbound.protocol, InboundProtocol::Shadowsocks { .. }) {
            return Ok(ClientSecurity::None);
        }
        if inbound.protocol.needs_tls() && !matches!(inbound.security, Security::Tls(_)) {
            return Err(config_err(tr!(
                "{} inbound {:?} needs tls (without reality)",
                inbound.protocol.as_str(),
                inbound.tag
            )));
        }
        let naive = matches!(inbound.protocol, InboundProtocol::Naive { .. });
        Ok(match &inbound.security {
            Security::None => ClientSecurity::None,
            Security::Tls(tls) => ClientSecurity::Tls {
                server_name: options
                    .server_name
                    .clone()
                    .unwrap_or_else(|| tls.server_name.clone()),
                fingerprint: (!inbound.protocol.needs_tls()).then_some(fingerprint),
                // A naive client negotiates ALPN itself (Chromium's stack).
                alpn: if naive { Vec::new() } else { tls.alpn.clone() },
            },
            Security::Reality(reality) => {
                if reality.server_name.is_empty() {
                    return Err(config_err(tr!("reality inbound has no tls.server_name")));
                }
                if let Some(name) = options
                    .server_name
                    .as_ref()
                    .filter(|n| **n != reality.server_name)
                {
                    return Err(config_err(tr!(
                        "server name {name:?} is not the reality inbound's server_name {:?}",
                        reality.server_name
                    )));
                }
                let private_key = reality
                    .private_key
                    .as_deref()
                    .ok_or_else(|| config_err(tr!("reality inbound has no private_key")))?;
                ClientSecurity::Reality {
                    server_name: reality.server_name.clone(),
                    fingerprint,
                    public_key: keys::reality_public_key(private_key)?,
                    short_id: pick_short_id(
                        options.short_id.as_ref(),
                        &reality.short_ids,
                        "short_id",
                    )?,
                }
            }
        })
    }
}

/// What a sing-box inbound or endpoint of type `kind` takes on its port: UDP for the QUIC
/// protocols and WireGuard, TCP otherwise. Types with a `network` setting (shadowsocks, naive,
/// direct) take what it says, both when it is unset.
fn inbound_protos(kind: &str, network: Option<&str>) -> Vec<Proto> {
    match kind {
        "hysteria" | "hysteria2" | "tuic" | "naive-quic" | "wireguard" => vec![Proto::Udp],
        "shadowsocks" | "naive" | "direct" => match network {
            Some("tcp") => vec![Proto::Tcp],
            Some("udp") => vec![Proto::Udp],
            _ => vec![Proto::Tcp, Proto::Udp],
        },
        _ => vec![Proto::Tcp],
    }
}

/// The ports other machines reach the inbounds (and WireGuard endpoints) of `config` on (only
/// the inbound tagged `tag`, if given), for the firewall. Those without a `listen_port` (tun,
/// redirect) or listening only on loopback are left out.
fn public_ports(config: &Value, tag: Option<&str>) -> Vec<(PortRange, Proto)> {
    let list = |key| {
        config
            .get(key)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
    };
    let endpoints = if tag.is_some() {
        None
    } else {
        Some(list("endpoints"))
    };
    let ports = list("inbounds")
        .filter(|i| tag.is_none_or(|tag| i.get("tag").and_then(Value::as_str) == Some(tag)))
        .chain(endpoints.into_iter().flatten())
        .filter(|i| firewall::listens_publicly(i.get("listen").and_then(Value::as_str)))
        .filter_map(|i| {
            let port = i.get("listen_port").and_then(Value::as_u64)?;
            let range = PortRange::from(u16::try_from(port).ok().filter(|p| *p != 0)?);
            let kind = i.get("type").and_then(Value::as_str).unwrap_or("");
            let network = i.get("network").and_then(Value::as_str);
            Some(
                inbound_protos(kind, network)
                    .into_iter()
                    .map(move |p| (range, p)),
            )
        })
        .flatten()
        .collect();
    firewall::dedup(ports)
}

/// A new user of `inbound`: the entry for its `users` and the client's credentials.
fn new_user(
    user: &str,
    inbound: &InboundSettings,
    flow: Option<&'static str>,
) -> Result<(Value, Credentials), BackendError> {
    Ok(match &inbound.protocol {
        InboundProtocol::Vless => {
            let uuid = Uuid::new_v4().to_string();
            let mut entry = json!({ "name": user, "uuid": uuid });
            if let Some(flow) = flow {
                entry["flow"] = json!(flow);
            }
            let flow = flow.map(str::to_string);
            (entry, Credentials::Vless { uuid, flow })
        }
        InboundProtocol::Vmess => {
            let uuid = Uuid::new_v4().to_string();
            (
                json!({ "name": user, "uuid": uuid, "alterId": 0 }),
                Credentials::Vmess { uuid },
            )
        }
        InboundProtocol::Trojan => {
            let password = keys::random_password()?;
            (
                json!({ "name": user, "password": password }),
                Credentials::Trojan { password },
            )
        }
        InboundProtocol::Shadowsocks { method, password } => {
            let key = match settings::shadowsocks_key_len(method) {
                Some(16) => keys::random_base64::<16>()?,
                Some(_) => keys::random_base64::<32>()?,
                None => {
                    return Err(BackendError::Unsupported(tr!(
                        "shadowsocks method {method:?} has no users; use a 2022-blake3-* method"
                    )))
                }
            };
            if password.is_empty() {
                return Err(config_err(tr!(
                    "shadowsocks inbound {:?} has no password",
                    inbound.tag
                )));
            }
            (
                json!({ "name": user, "password": key }),
                Credentials::Shadowsocks {
                    method: method.clone(),
                    password: format!("{password}:{key}"),
                },
            )
        }
        InboundProtocol::Hysteria2 { obfs_password } => {
            let password = keys::random_password()?;
            (
                json!({ "name": user, "password": password }),
                Credentials::Hysteria2 {
                    password,
                    obfs_password: obfs_password.clone(),
                },
            )
        }
        InboundProtocol::Tuic { congestion_control } => {
            let uuid = Uuid::new_v4().to_string();
            let password = keys::random_password()?;
            (
                json!({ "name": user, "uuid": uuid, "password": password }),
                Credentials::Tuic {
                    uuid,
                    password,
                    congestion_control: congestion_control.clone(),
                },
            )
        }
        // Naive users are `username`/`password`, the name doubling as the login.
        InboundProtocol::Naive {
            quic,
            congestion_control,
        } => {
            let password = keys::random_password()?;
            (
                json!({ "username": user, "password": password }),
                Credentials::Naive {
                    username: user.to_string(),
                    password,
                    quic: *quic,
                    congestion_control: congestion_control.clone(),
                },
            )
        }
    })
}

/// Whether `inbound` is the recommended VLESS + REALITY + XHTTP (see [`lint`](crate::backend::lint)).
fn is_recommended(inbound: &Value) -> bool {
    settings::parse_inbound(inbound).is_ok_and(|i| {
        i.protocol == InboundProtocol::Vless
            && matches!(i.transport, Transport::XHttp { .. })
            && matches!(i.security, Security::Reality(_))
    })
}

/// The inbound tagged `tag`, or by default the first VLESS + REALITY + XHTTP one (the
/// recommended setup), else the first that takes users.
fn find_inbound(inbounds: &[Value], tag: Option<&str>) -> Result<usize, BackendError> {
    match tag {
        Some(tag) => inbound::position_tagged(inbounds, tag),
        None => inbounds
            .iter()
            .position(is_recommended)
            .or_else(|| inbounds.iter().position(settings::is_user_type))
            .ok_or_else(|| {
                config_err(tr!(
                    "no {} inbound in config",
                    settings::USER_TYPES.join("/")
                ))
            }),
    }
}

/// Whether users of `old` still work in `new`: same type, and for shadowsocks the same method
/// (user keys are sized for it).
fn same_user_kind(new: &Value, old: &Value) -> bool {
    settings::is_user_type(new)
        && new.get("type") == old.get("type")
        && (new.get("type").and_then(Value::as_str) != Some("shadowsocks")
            || new.get("method") == old.get("method"))
}

/// Keep the users of inbounds whose tag and kind are unchanged (see
/// [`UserLayout::carry_users`](crate::backend::template::UserLayout::carry_users)).
fn carry_users(config: &mut Value, previous: &Value) -> Result<(), BackendError> {
    USERS.carry_users(config, previous, same_user_kind, |inbound| {
        settings::parse_inbound(inbound).is_ok_and(|i| i.supports_vision())
    })
}

#[async_trait]
impl<R: CommandRunner + 'static> VpnBackend for SingBoxBackend<R> {
    type ServerSettings = SingBoxServerSettings;
    type ClientOptions = SingBoxClientOptions;
    type ClientConfig = SingBoxClientConfig;

    fn name(&self) -> &'static str {
        NAME
    }

    /// Install sing-box if needed and write `settings` as the server config, with placeholders
    /// replaced. Values a placeholder had in the previous config (same inbound tag) are reused,
    /// and users of inbounds whose tag and type are unchanged are kept. Then the inbounds'
    /// ports are opened in the firewall (see [`VpnBackend::install`]).
    async fn install(&self, settings: &SingBoxServerSettings) -> Result<Vec<String>, BackendError> {
        self.install_with(settings, None).await
    }

    async fn add_user(
        &self,
        user: &str,
        options: &SingBoxClientOptions,
    ) -> Result<SingBoxClientConfig, BackendError> {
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
            &tr!("vless without transport, with tls/reality"),
        )?;
        let security = self.client_security(&inbound, options)?;
        // A self-steal inbound's domain points at this server (see the xray backend).
        let own_domain = match &inbound.security {
            Security::Reality(reality)
                if inbounds[idx]
                    .pointer("/tls/reality/handshake/server")
                    .and_then(Value::as_str)
                    .is_some_and(self_steal::is_loopback_host)
                    && self_steal::validate_domain(&reality.server_name).is_ok() =>
            {
                Some(reality.server_name.clone())
            }
            _ => None,
        };
        let (entry, credentials) = new_user(user, &inbound, flow)?;
        let mut transport = match inbound.protocol {
            InboundProtocol::Vless | InboundProtocol::Vmess | InboundProtocol::Trojan => {
                inbound.transport.clone()
            }
            _ => Transport::Tcp,
        };
        if let Transport::XHttp { mode, tuning, .. } = &mut transport {
            if let Some(overrides) = &options.xhttp_tuning {
                *tuning = overrides.clone();
            }
            tuning.validate(*mode)?;
        }
        let config = SingBoxClientConfig {
            name: user.to_string(),
            inbound: inbound.tag.clone(),
            credentials,
            transport,
            security,
            address: options
                .address
                .clone()
                .or(own_domain)
                .unwrap_or_else(|| self.server_host.clone()),
            port: options.port.unwrap_or(inbound.port),
            remark: options.remark.clone().unwrap_or_else(|| user.to_string()),
        };

        let users = USERS.users_or_insert(&mut inbounds[idx])?;
        users.retain(|u| !USERS.is_user(u, user));
        users.push(entry);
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
            Some(inbounds) => USERS.remove_user(inbounds, user, settings::is_user_type),
            None => false,
        };
        if !removed {
            return Ok(());
        }
        self.apply_config(&root).await
    }

    /// Stop and disable the `sing-box` unit and delete the config. The package, with
    /// `/etc/sing-box` and `/var/lib/sing-box`, is removed unless a `sing-box@` unit runs or is
    /// enabled.
    async fn uninstall(&self) -> Result<String, BackendError> {
        let _guard = self.lock.lock().await;
        let args = [self.config_path.to_string_lossy().into_owned()];
        PACKAGE.uninstall(&self.runner, &args).await
    }

    /// Add the connector's inbound/outbound (see `connector::apply`). Like users, these are not
    /// carried over by `install`; apply connectors again after reinstalling. The tun of an
    /// amneziawg connector also gets a drop-in on the `sing-box` unit that routes the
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
        awg_route::install_b_hook(&self.runner, NAME, connector, side).await?;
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

    use crate::backend::template::{
        RANDOM_BASE64_16, RANDOM_REALITY_PRIVATE_KEY, RANDOM_SHORT_ID, RANDOM_UUID,
    };
    use crate::backend::xray::{Flow, VISION_FLOW};
    use crate::backend::{ClientConfig, Protocol, Socks5, VpnBackend};
    use crate::error::BackendError;
    use crate::runner::CommandOutput;
    use crate::test_support::{assert_command_ok, read_json, temp_config, FakeRunner};

    use super::*;

    fn reality_inbound() -> Value {
        json!({
            "type": "vless",
            "tag": "vless-reality",
            "listen": "::",
            "listen_port": 443,
            "users": [],
            "tls": {
                "enabled": true,
                "server_name": "www.microsoft.com",
                "reality": {
                    "enabled": true,
                    "handshake": { "server": "www.microsoft.com", "server_port": 443 },
                    "private_key": RANDOM_REALITY_PRIVATE_KEY,
                    "short_id": [RANDOM_SHORT_ID]
                }
            }
        })
    }

    fn shadowsocks_inbound() -> Value {
        json!({
            "type": "shadowsocks",
            "tag": "ss",
            "listen": "::",
            "listen_port": 8388,
            "method": "2022-blake3-aes-128-gcm",
            "password": RANDOM_BASE64_16,
            "users": []
        })
    }

    fn server_config(inbounds: Vec<Value>) -> Value {
        json!({
            "log": { "level": "warn" },
            "inbounds": inbounds,
            "outbounds": [{ "type": "direct", "tag": "direct" }],
        })
    }

    fn reality_settings() -> SingBoxServerSettings {
        SingBoxServerSettings::from_value(server_config(vec![reality_inbound()]))
    }

    /// Config as produced by `install` with short id `abcd`, plus a shadowsocks inbound.
    fn installed_config() -> String {
        let template = server_config(vec![reality_inbound(), shadowsocks_inbound()]);
        let mut config = SingBoxServerSettings::from_value(template)
            .resolve(None)
            .unwrap();
        config["inbounds"][0]["tls"]["reality"]["short_id"] = json!(["abcd"]);
        config.to_string()
    }

    fn backend(runner: FakeRunner, path: &Path) -> SingBoxBackend<FakeRunner> {
        SingBoxBackend::with_runner(runner, path, "vpn.example.com")
    }

    #[tokio::test]
    async fn uninstall_runs_script_with_the_config() {
        let runner = FakeRunner::new(vec![CommandOutput::ok("removed sing-box\n")]);
        let handle = runner.clone();
        let b = backend(runner, Path::new(DEFAULT_CONFIG_PATH));
        assert_eq!(b.uninstall().await.unwrap(), "removed sing-box");
        let calls = handle.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "bash");
        assert_eq!(calls[0].1[1], PACKAGE.uninstall_script);
        assert_eq!(calls[0].1[2..], ["bash", DEFAULT_CONFIG_PATH]);
    }

    #[test]
    fn uninstall_script_is_valid_bash() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("resources/sing-box/uninstall.sh");
        crate::test_support::assert_command_ok("bash", &["-n"], &path);
    }

    #[test]
    fn uninstall_script_removes_amneziawg_hooks() {
        let script = PACKAGE.uninstall_script;
        assert!(script.contains("awg_route_remove_hooks() {"));
        assert!(script.contains("\nawg_route_remove_hooks sing-box\n"));
    }

    #[tokio::test]
    async fn install_writes_resolved_config_and_restarts() {
        let runner = FakeRunner::new(vec![CommandOutput::ok("/usr/bin/sing-box")]);
        let handle = runner.clone();
        let (_d, path) = temp_config("{}");
        backend(runner, &path)
            .install(&reality_settings())
            .await
            .unwrap();

        let saved = read_json(&path);
        assert!(!saved.to_string().contains("{{"));
        let reality = &saved["inbounds"][0]["tls"]["reality"];
        keys::reality_public_key(reality["private_key"].as_str().unwrap()).unwrap();
        assert_eq!(reality["short_id"][0].as_str().unwrap().len(), 16);

        let calls = handle.calls();
        let programs: Vec<&str> = calls.iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(
            programs,
            ["sh", "systemctl", "sing-box", "systemctl", "sh", "sh"]
        );
        assert_eq!(calls[0].1, ["-c", PACKAGE.install_check.unwrap()]);
        assert_eq!(calls[1].1, ["enable", "sing-box"]);
        assert_eq!(calls[2].1[..2], ["check", "-c"]);
        assert!(calls[2].1[2].ends_with("config.json.tmp"));
        assert_eq!(calls[3].1, ["restart", "sing-box"]);
        // Once sing-box runs the new config, its port opens.
        assert_eq!(
            calls[5].1,
            ["-c", firewall::OPEN_PORTS_SCRIPT, "sh", "443/tcp"]
        );
        assert!(!path.with_extension("json.tmp").exists());
    }

    fn ports(config: Value, tag: Option<&str>) -> Vec<String> {
        public_ports(&config, tag)
            .into_iter()
            .map(|(range, proto)| format!("{range}/{proto}"))
            .collect()
    }

    #[test]
    fn public_ports_follow_type_listen_and_network() {
        let config = json!({
            "inbounds": [
                { "type": "vless", "tag": "reality", "listen": "::", "listen_port": 443 },
                { "type": "hysteria2", "tag": "hy2", "listen": "::", "listen_port": 443 },
                { "type": "tuic", "tag": "tuic", "listen": "0.0.0.0", "listen_port": 8443 },
                { "type": "hysteria", "tag": "hy", "listen": "::", "listen_port": 9443 },
                { "type": "naive", "tag": "naive", "listen": "::", "listen_port": 7443,
                  "network": "udp" },
                { "type": "naive-quic", "tag": "nq", "listen": "::", "listen_port": 6443 },
                { "type": "shadowsocks", "tag": "ss", "listen": "::", "listen_port": 8388 },
                { "type": "shadowsocks", "tag": "ss-tcp", "listen": "::", "listen_port": 8389,
                  "network": "tcp" },
                { "type": "trojan", "tag": "local", "listen": "127.0.0.1", "listen_port": 8080 },
                { "type": "vmess", "tag": "v6-local", "listen": "::1", "listen_port": 8081 },
                { "type": "socks", "tag": "named-local", "listen": "localhost", "listen_port": 1081 },
                { "type": "tun", "tag": "tun", "interface_name": "sb0" },
                { "type": "redirect", "tag": "redirect", "listen": "::" }
            ],
            "endpoints": [
                { "type": "wireguard", "tag": "wg", "listen_port": 51820 }
            ]
        });
        assert_eq!(
            ports(config.clone(), None),
            [
                "443/tcp",
                "8388/tcp",
                "8389/tcp",
                "443/udp",
                "6443/udp",
                "7443/udp",
                "8388/udp",
                "8443/udp",
                "9443/udp",
                "51820/udp"
            ]
        );
        assert_eq!(ports(config.clone(), Some("ss")), ["8388/tcp", "8388/udp"]);
        assert!(ports(config, Some("local")).is_empty());
    }

    /// The sing-box B of a connector across servers opens its inbound's port, after the
    /// restart; one on loopback (same server) opens nothing.
    #[tokio::test]
    async fn connector_inbound_opens_its_port_on_b() {
        for (listen, expected) in [("0.0.0.0", Some("1080/tcp")), ("127.0.0.1", None)] {
            let runner = FakeRunner::new(vec![]);
            let handle = runner.clone();
            let (_d, path) = temp_config(&installed_config());
            let connector = Connector::new(
                "a-b",
                Socks5::new(listen, 1080),
                Socks5::new("10.0.0.2", 1080),
            );
            backend(runner, &path)
                .apply_connector(&connector, ConnectorSide::Inbound)
                .await
                .unwrap();
            let calls = handle.calls();
            let opened = calls
                .iter()
                .position(|(p, a)| p == "sh" && a[1] == firewall::OPEN_PORTS_SCRIPT);
            assert_eq!(opened.map(|i| calls[i].1[3].as_str()), expected, "{listen}");
            if let Some(opened) = opened {
                let restart = calls
                    .iter()
                    .position(|(p, a)| p == "systemctl" && a[0] == "restart")
                    .unwrap();
                assert!(restart < opened);
            }
        }
    }

    #[tokio::test]
    async fn install_runs_script_when_missing() {
        let runner = FakeRunner::new(vec![CommandOutput::fail(1, "not found")]);
        let handle = runner.clone();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sing-box/config.json");
        backend(runner, &path)
            .install(&reality_settings())
            .await
            .unwrap();
        assert_eq!(handle.calls()[1].0, "bash");
        assert!(handle.calls()[1].1[1]
            .contains("github.com/shtorm-7/sing-box-extended/releases/download/"));
        assert!(path.exists());
    }

    #[test]
    fn install_check_tells_extended_from_stock() {
        let check = PACKAGE.install_check.unwrap();
        let run = |version: &str| {
            let script = check.replace("sing-box version", &format!("echo '{version}'"));
            std::process::Command::new("sh")
                .args(["-c", &script])
                .status()
                .unwrap()
                .success()
        };
        assert!(run("sing-box version 1.14.6-extended-2.7.4"));
        assert!(!run("sing-box version 1.14.6"));
        assert!(!run(""));
    }

    #[test]
    fn install_script_is_valid_bash() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("resources/sing-box/install.sh");
        crate::test_support::assert_command_ok("bash", &["-n"], &path);
    }

    #[tokio::test]
    async fn install_keeps_users_and_keys_on_reinstall() {
        let (_d, path) = temp_config(&installed_config());
        let mut before = read_json(&path);
        before["inbounds"][0]["users"] =
            json!([{ "name": "alice", "uuid": "u1", "flow": VISION_FLOW }]);
        before["inbounds"][1]["users"] = json!([{ "name": "bob", "password": "k" }]);
        std::fs::write(&path, before.to_string()).unwrap();

        // Reinstall: same reality inbound; the shadowsocks method changes, so its users drop.
        let mut ss = shadowsocks_inbound();
        ss["method"] = json!("2022-blake3-aes-256-gcm");
        ss["password"] = json!(crate::backend::template::RANDOM_BASE64_32);
        let settings =
            SingBoxServerSettings::from_value(server_config(vec![reality_inbound(), ss]));
        backend(FakeRunner::new(vec![]), &path)
            .install(&settings)
            .await
            .unwrap();

        let after = read_json(&path);
        assert_eq!(
            after["inbounds"][0]["users"],
            before["inbounds"][0]["users"]
        );
        assert_eq!(after["inbounds"][0]["tls"], before["inbounds"][0]["tls"]);
        assert_eq!(after["inbounds"][1]["users"], json!([]));
    }

    #[tokio::test]
    async fn install_merges_listed_users_and_strips_vision() {
        let (_d, path) = temp_config(&installed_config());
        let mut before = read_json(&path);
        before["inbounds"][0]["users"] = json!([
            { "name": "alice", "uuid": "u1", "flow": VISION_FLOW },
            { "name": "admin", "uuid": "old-admin" }
        ]);
        std::fs::write(&path, before.to_string()).unwrap();

        let mut inbound = reality_inbound();
        inbound["users"] = json!([{ "name": "admin", "uuid": RANDOM_UUID }]);
        inbound["transport"] = json!({ "type": "grpc", "service_name": "g" });
        backend(FakeRunner::new(vec![]), &path)
            .install(&SingBoxServerSettings::from_value(server_config(vec![
                inbound,
            ])))
            .await
            .unwrap();
        assert_eq!(
            read_json(&path)["inbounds"][0]["users"],
            json!([{ "name": "admin", "uuid": "old-admin" }, { "name": "alice", "uuid": "u1" }])
        );
    }

    #[tokio::test]
    async fn install_keeps_live_config_when_check_fails() {
        let runner = FakeRunner::new(vec![
            CommandOutput::ok("/usr/bin/sing-box"),
            CommandOutput::ok(""),
            CommandOutput::fail(1, "FATAL decode config"),
        ]);
        let handle = runner.clone();
        let (_d, path) = temp_config("{}");
        let err = backend(runner, &path)
            .install(&reality_settings())
            .await
            .unwrap_err();
        assert!(matches!(err, BackendError::CommandFailed { .. }), "{err}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{}");
        assert!(!path.with_extension("json.tmp").exists());
        assert!(!handle
            .calls()
            .iter()
            .any(|(_, a)| a.first().map(String::as_str) == Some("restart")));
    }

    #[tokio::test]
    async fn add_user_defaults_to_first_inbound_with_vision() {
        let (_d, path) = temp_config(&installed_config());
        let cfg = backend(FakeRunner::new(vec![]), &path)
            .add_user("alice", &SingBoxClientOptions::default())
            .await
            .unwrap();
        assert_eq!(cfg.protocol(), Protocol::SingBox);

        let saved = read_json(&path);
        let user = &saved["inbounds"][0]["users"][0];
        assert_eq!(user["name"], "alice");
        assert_eq!(user["flow"], VISION_FLOW);
        let private = saved["inbounds"][0]["tls"]["reality"]["private_key"]
            .as_str()
            .unwrap();
        let pbk = keys::reality_public_key(private).unwrap();
        let link = cfg.share_string();
        assert!(link.starts_with(&format!(
            "vless://{}@vpn.example.com:443?",
            user["uuid"].as_str().unwrap()
        )));
        assert!(link.contains(&format!("pbk={pbk}")));
        assert!(link.contains("sid=abcd"));
        assert!(link.contains("flow=xtls-rprx-vision"));
        assert_eq!(
            cfg.client_json()["outbounds"][0]["tls"]["reality"]["public_key"],
            pbk
        );
    }

    #[tokio::test]
    async fn add_user_to_shadowsocks_combines_keys() {
        let (_d, path) = temp_config(&installed_config());
        let options = SingBoxClientOptions {
            inbound_tag: Some("ss".into()),
            address: Some("1.2.3.4".into()),
            ..Default::default()
        };
        let cfg = backend(FakeRunner::new(vec![]), &path)
            .add_user("bob", &options)
            .await
            .unwrap();
        let saved = read_json(&path);
        let server_key = saved["inbounds"][1]["password"].as_str().unwrap();
        let user_key = saved["inbounds"][1]["users"][0]["password"]
            .as_str()
            .unwrap();
        assert_eq!(user_key.len(), 24);
        assert_eq!(
            cfg.credentials,
            Credentials::Shadowsocks {
                method: "2022-blake3-aes-128-gcm".into(),
                password: format!("{server_key}:{user_key}"),
            }
        );
        assert!(cfg
            .share_string()
            .starts_with("ss://2022-blake3-aes-128-gcm:"));
        assert!(cfg.share_string().contains("@1.2.3.4:8388#bob"));
    }

    #[tokio::test]
    async fn add_user_replaces_existing_user() {
        let (_d, path) = temp_config(&installed_config());
        let b = backend(FakeRunner::new(vec![]), &path);
        b.add_user("alice", &SingBoxClientOptions::default())
            .await
            .unwrap();
        b.add_user("alice", &SingBoxClientOptions::default())
            .await
            .unwrap();
        assert_eq!(
            read_json(&path)["inbounds"][0]["users"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn add_user_errors() {
        let (_d, path) = temp_config(&installed_config());
        let before = std::fs::read_to_string(&path).unwrap();
        let b = backend(FakeRunner::new(vec![]), &path);
        let cases = [
            SingBoxClientOptions {
                inbound_tag: Some("nope".into()),
                ..Default::default()
            },
            SingBoxClientOptions {
                inbound_tag: Some("ss".into()),
                flow: Some(Flow::Vision),
                ..Default::default()
            },
            SingBoxClientOptions {
                short_id: Some("ffff".into()),
                ..Default::default()
            },
            SingBoxClientOptions {
                server_name: Some("other.example.com".into()),
                ..Default::default()
            },
        ];
        for options in cases {
            let err = b.add_user("alice", &options).await.unwrap_err();
            assert!(matches!(err, BackendError::Config(_)), "{options:?}: {err}");
        }
        assert!(b.add_user("bad name", &Default::default()).await.is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
    }

    #[tokio::test]
    async fn add_user_rejects_unsupported_inbounds() {
        let config = server_config(vec![
            json!({ "type": "shadowsocks", "tag": "old", "listen_port": 1, "method": "aes-128-gcm", "password": "p" }),
            json!({ "type": "hysteria2", "tag": "hy", "listen_port": 2 }),
        ]);
        let (_d, path) = temp_config(&config.to_string());
        let b = backend(FakeRunner::new(vec![]), &path);
        let err = b.add_user("a", &Default::default()).await.unwrap_err();
        assert!(matches!(err, BackendError::Unsupported(_)), "{err}");
        let options = SingBoxClientOptions {
            inbound_tag: Some("hy".into()),
            ..Default::default()
        };
        let err = b.add_user("a", &options).await.unwrap_err();
        assert!(err.to_string().contains("needs tls"), "{err}");
    }

    #[tokio::test]
    async fn add_user_quic_accepts_none_rejects_go_but_does_not_render_fingerprint() {
        let config = server_config(vec![json!({
            "type": "tuic",
            "tag": "tuic",
            "listen_port": 443,
            "congestion_control": "bbr",
            "tls": { "enabled": true, "server_name": "vpn.example.com", "alpn": ["h3"] }
        })]);
        let (_d, path) = temp_config(&config.to_string());
        let b = backend(FakeRunner::new(vec![]), &path);
        let cfg = b.add_user("carol", &Default::default()).await.unwrap();
        let user = &read_json(&path)["inbounds"][0]["users"][0];
        assert!(cfg.share_string().starts_with(&format!(
            "tuic://{}:{}@vpn.example.com:443?sni=vpn.example.com&alpn=h3&congestion_control=bbr",
            user["uuid"].as_str().unwrap(),
            user["password"].as_str().unwrap()
        )));
        assert_eq!(
            cfg.security,
            ClientSecurity::Tls {
                server_name: "vpn.example.com".into(),
                fingerprint: None,
                alpn: vec!["h3".into()]
            }
        );
        for invalid in [
            "go", "Go", "GO", "golang", "none", "off", "raw", "unknown", "",
        ] {
            let err = b
                .add_user(
                    "carol",
                    &SingBoxClientOptions {
                        fingerprint: Some(invalid.into()),
                        ..Default::default()
                    },
                )
                .await
                .unwrap_err();
            assert!(
                err.to_string().contains("invalid fingerprint"),
                "{invalid}: {err}"
            );
        }
    }

    fn naive_inbound(tag: &str, network: Option<&str>) -> Value {
        let mut inbound = json!({
            "type": "naive",
            "tag": tag,
            "listen": "::",
            "listen_port": 443,
            "users": [],
            "quic_congestion_control": "bbr",
            "tls": {
                "enabled": true,
                "server_name": "vpn.example.com",
                "alpn": ["h2", "h3"],
                "certificate_path": "/c.pem",
                "key_path": "/k.pem"
            }
        });
        if let Some(network) = network {
            inbound["network"] = json!(network);
        }
        inbound
    }

    /// Naive users are `username`/`password` entries; removing one finds it by `username`.
    #[tokio::test]
    async fn naive_users_come_and_go() {
        let config = server_config(vec![
            naive_inbound("naive", None),
            naive_inbound("naive-quic", Some("udp")),
        ]);
        let (_d, path) = temp_config(&config.to_string());
        let b = backend(FakeRunner::new(vec![]), &path);
        let cfg = b.add_user("dave", &Default::default()).await.unwrap();
        let user = &read_json(&path)["inbounds"][0]["users"][0];
        assert_eq!(user["username"], "dave");
        assert!(user.get("name").is_none());
        let password = user["password"].as_str().unwrap();
        assert_eq!(
            cfg.credentials,
            Credentials::Naive {
                username: "dave".into(),
                password: password.into(),
                quic: false,
                congestion_control: None,
            }
        );
        assert_eq!(
            cfg.security,
            ClientSecurity::Tls {
                server_name: "vpn.example.com".into(),
                fingerprint: None,
                alpn: Vec::new(),
            }
        );
        assert_eq!(
            cfg.share_string(),
            format!("naive+https://dave:{password}@vpn.example.com:443#dave")
        );

        let options = SingBoxClientOptions {
            inbound_tag: Some("naive-quic".into()),
            ..Default::default()
        };
        let quic = b.add_user("dave", &options).await.unwrap();
        assert!(quic.share_string().starts_with("naive+quic://dave:"));
        let out = &quic.client_json()["outbounds"][0];
        assert_eq!(out["quic"], true);
        assert_eq!(out["quic_congestion_control"], "bbr");
        assert_eq!(
            out["tls"],
            json!({ "enabled": true, "server_name": "vpn.example.com" })
        );

        b.remove_user("dave").await.unwrap();
        assert!(!std::fs::read_to_string(&path).unwrap().contains("dave"));
    }

    #[tokio::test]
    async fn naive_needs_tls_without_reality() {
        let mut reality = reality_inbound();
        reality["type"] = json!("naive");
        let (_d, path) = temp_config(&server_config(vec![reality]).to_string());
        let err = backend(FakeRunner::new(vec![]), &path)
            .add_user("a", &Default::default())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("needs tls"), "{err}");
    }

    /// A naive inbound (HTTP/2 and QUIC) as `add_user` leaves it passes `sing-box check`, with
    /// a certificate sing-box makes: `cargo test -p vpn-core -- --ignored` with `sing-box` in PATH.
    #[tokio::test]
    #[ignore = "needs a sing-box binary in PATH"]
    async fn naive_inbound_passes_sing_box_check() {
        let dir = tempfile::tempdir().unwrap();
        let out = std::process::Command::new("sing-box")
            .args(["generate", "tls-keypair", "vpn.example.com"])
            .output()
            .unwrap();
        let pem = String::from_utf8(out.stdout).unwrap();
        let block = |label: &str| {
            let begin = format!("-----BEGIN {label}-----");
            let end = format!("-----END {label}-----");
            let start = pem.find(&begin).unwrap();
            let stop = pem.find(&end).unwrap() + end.len();
            format!("{}\n", &pem[start..stop])
        };
        let (cert, key) = (dir.path().join("c.pem"), dir.path().join("k.pem"));
        std::fs::write(&cert, block("CERTIFICATE")).unwrap();
        std::fs::write(&key, block("PRIVATE KEY")).unwrap();
        let mut inbounds = vec![
            naive_inbound("naive", None),
            naive_inbound("naive-quic", Some("udp")),
        ];
        for inbound in &mut inbounds {
            inbound["tls"]["certificate_path"] = json!(cert);
            inbound["tls"]["key_path"] = json!(key);
        }
        let path = dir.path().join("config.json");
        std::fs::write(&path, server_config(inbounds).to_string()).unwrap();
        let b = backend(FakeRunner::new(vec![]), &path);
        for tag in ["naive", "naive-quic"] {
            let options = SingBoxClientOptions {
                inbound_tag: Some(tag.into()),
                ..Default::default()
            };
            b.add_user("dave", &options).await.unwrap();
        }
        sing_box_check(&path);
    }

    #[tokio::test]
    async fn add_user_without_install_errors() {
        let runner = FakeRunner::new(vec![CommandOutput::fail(1, "not found")]);
        let (_d, path) = temp_config(&installed_config());
        let err = backend(runner, &path)
            .add_user("alice", &SingBoxClientOptions::default())
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            BackendError::NotInstalled {
                backend: "sing-box"
            }
        ));
    }

    #[tokio::test]
    async fn remove_user_drops_user_from_all_inbounds() {
        let (_d, path) = temp_config(&installed_config());
        let mut config = read_json(&path);
        config["inbounds"][0]["users"] = json!([{ "name": "alice", "uuid": "u1" }]);
        config["inbounds"][1]["users"] =
            json!([{ "name": "alice", "password": "p" }, { "name": "bob", "password": "q" }]);
        std::fs::write(&path, config.to_string()).unwrap();

        let runner = FakeRunner::new(vec![]);
        let handle = runner.clone();
        backend(runner, &path).remove_user("alice").await.unwrap();
        let saved = std::fs::read_to_string(&path).unwrap();
        assert!(!saved.contains("alice"));
        assert!(saved.contains("bob"));
        assert!(handle.calls().iter().any(|(p, _)| p == "systemctl"));

        let runner = FakeRunner::new(vec![]);
        let handle = runner.clone();
        backend(runner, &path).remove_user("alice").await.unwrap();
        assert!(!handle.calls().iter().any(|(p, _)| p == "systemctl"));
    }

    #[tokio::test]
    async fn apply_connector_writes_config_and_restarts() {
        let runner = FakeRunner::new(vec![]);
        let handle = runner.clone();
        let (_d, path) = temp_config(&installed_config());
        let connector = Connector::new(
            "a-b",
            Socks5::new("0.0.0.0", 1080),
            Socks5::new("10.0.0.2", 1080),
        );
        backend(runner, &path)
            .apply_connector(&connector, ConnectorSide::Outbound)
            .await
            .unwrap();
        assert_eq!(read_json(&path)["outbounds"][0]["tag"], "connector-a-b-out");
        assert!(handle
            .calls()
            .iter()
            .any(|(p, a)| p == "systemctl" && a == &["restart", "sing-box"]));
    }

    fn awg_connector() -> Connector {
        use crate::backend::connector::{sample_awg_route, sample_awg_tun};
        Connector::new("ru", sample_awg_tun(), sample_awg_route())
    }

    fn has_tun(path: &Path) -> bool {
        read_json(path)["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["tag"] == "connector-ru-in" && i["type"] == "tun")
    }

    /// The hook on the unit is in place before the restart that creates the tun.
    #[tokio::test]
    async fn amneziawg_connector_hooks_the_unit_before_restarting() {
        let runner = FakeRunner::new(vec![]);
        let handle = runner.clone();
        let (_d, path) = temp_config(&installed_config());
        backend(runner, &path)
            .apply_connector(&awg_connector(), ConnectorSide::Inbound)
            .await
            .unwrap();
        assert!(has_tun(&path));
        let calls = handle.calls();
        let programs: Vec<&str> = calls.iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(programs, ["sh", "bash", "sing-box", "systemctl", "sh"]);
        assert_eq!(
            calls[1].1[3],
            "/etc/systemd/system/sing-box.service.d/matswuuu-vpn-awg-route-ru.conf"
        );
        assert_eq!(calls[1].1[4], awg_route::b_dropin("sing-box", "ru"));
        assert_eq!(calls[3].1, ["restart", "sing-box"]);

        // A connector of another type leaves the unit alone.
        let runner = FakeRunner::new(vec![]);
        let handle = runner.clone();
        let socks = Connector::new(
            "s",
            Socks5::new("127.0.0.1", 1081),
            Socks5::new("127.0.0.1", 1081),
        );
        backend(runner, &path)
            .apply_connector(&socks, ConnectorSide::Inbound)
            .await
            .unwrap();
        assert!(!handle.calls().iter().any(|(p, _)| p == "bash"));
    }

    /// `install` drops connector inbounds, the tun included; `install-split` without settings
    /// (`apply_routing`) keeps it.
    #[tokio::test]
    async fn amneziawg_tun_survives_routing_but_not_install() {
        let (_d, path) = routed_entry().await;
        let b = backend(FakeRunner::new(vec![]), &path);
        b.apply_connector(&awg_connector(), ConnectorSide::Inbound)
            .await
            .unwrap();
        b.apply_routing(&split_plan()).await.unwrap();
        assert!(has_tun(&path));
        let mut plan = split_plan();
        plan.default = DefaultExit::Exit("exit-nl2".into());
        b.apply_routing(&plan).await.unwrap();
        assert!(has_tun(&path));
        assert_eq!(read_json(&path)["route"]["final"], "exit-nl2");

        b.install(&split_settings()).await.unwrap();
        assert!(!has_tun(&path));
    }

    /// The tun inbound on a split-routed entry passes `sing-box check`: `cargo test -p
    /// vpn-core -- --ignored` with `sing-box` in PATH.
    #[tokio::test]
    #[ignore = "needs a sing-box binary in PATH"]
    async fn amneziawg_tun_passes_sing_box_check() {
        let (_d, path) = routed_entry().await;
        backend(FakeRunner::new(vec![]), &path)
            .apply_connector(&awg_connector(), ConnectorSide::Inbound)
            .await
            .unwrap();
        sing_box_check(&path);
    }

    /// The examples, self-steal ones filled with [`SELF_STEAL_DOMAIN`].
    fn example_configs() -> Vec<(PathBuf, SingBoxServerSettings)> {
        let mut examples =
            crate::test_support::example_configs("sing-box", 3, SingBoxServerSettings::from_json);
        for (_, settings) in &mut examples {
            if self_steal::mentions_placeholders(settings.config()) {
                let s = self_steal::SelfSteal::new(SELF_STEAL_DOMAIN).unwrap();
                settings.set_self_steal(&s).unwrap();
            }
        }
        examples
    }

    const SELF_STEAL_DOMAIN: &str = "home.owner-site.net";

    /// The address clients of an example connect to: the own domain for self-steal.
    fn example_address(file: &Path) -> &'static str {
        if file.to_string_lossy().contains("self-steal") {
            SELF_STEAL_DOMAIN
        } else {
            "vpn.example.com"
        }
    }

    /// A self-steal install: XHTTP + REALITY with the own site as handshake, clients connect
    /// to the own domain with its SNI and `fp=chrome`; reinstalling keeps everything.
    #[tokio::test]
    async fn self_steal_installs_and_links_to_the_own_domain() {
        let mut settings =
            SingBoxServerSettings::from_json(self_steal::SINGBOX_TEMPLATE.as_bytes()).unwrap();
        let (_d, path) = temp_config("{}");
        let err = backend(FakeRunner::new(vec![]), &path)
            .install(&settings)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("self-steal install"), "{err}");

        let s = self_steal::SelfSteal::new(SELF_STEAL_DOMAIN).unwrap();
        settings.set_self_steal(&s).unwrap();
        let (_d, path, clients) = install_with_users(&settings).await;
        let installed = read_json(&path);
        let inbound = &installed["inbounds"][0];
        assert_eq!(inbound["tls"]["server_name"], SELF_STEAL_DOMAIN);
        assert_eq!(
            inbound["tls"]["reality"]["handshake"],
            json!({ "server": "127.0.0.1", "server_port": 8443 })
        );
        let link = clients[0].share_string();
        assert!(
            link.starts_with(&format!(
                "vless://{}@{SELF_STEAL_DOMAIN}:443?",
                inbound["users"][0]["uuid"].as_str().unwrap()
            )),
            "{link}"
        );
        for part in [
            "security=reality",
            &format!("sni={SELF_STEAL_DOMAIN}"),
            "fp=chrome",
            "type=xhttp",
            "encryption=none",
        ] {
            assert!(link.contains(part), "{part}: {link}");
        }
        for absent in ["fp=go", "flow=", "www.microsoft.com"] {
            assert!(!link.contains(absent), "{absent}: {link}");
        }
        let out = &clients[0].client_json()["outbounds"][0];
        assert_eq!(out["server"], SELF_STEAL_DOMAIN);
        assert_eq!(out["tls"]["server_name"], SELF_STEAL_DOMAIN);
        assert_eq!(out["tls"]["utls"]["fingerprint"], "chrome");

        let b = backend(FakeRunner::new(vec![]), &path);
        let before = read_json(&path);
        b.install(&settings).await.unwrap();
        assert_eq!(read_json(&path), before);
        b.check_self_steal(&s).await.unwrap();
        let shown = b.redacted_config().await.unwrap();
        let private = inbound["tls"]["reality"]["private_key"].as_str().unwrap();
        assert!(!shown.contains(private));
    }

    fn example(name: &str) -> SingBoxServerSettings {
        let path = crate::test_support::example_config(&format!("sing-box/{name}"));
        SingBoxServerSettings::from_json(&std::fs::read(path).unwrap()).unwrap()
    }

    /// The recommended sing-box template: VLESS + REALITY + XHTTP (sing-box-extended), with
    /// links of `type=xhttp`, `fp=chrome` and no flow, and a client config that passes the
    /// modern-only checks.
    #[tokio::test]
    async fn recommended_template_links_xhttp_without_flow() {
        let settings = example("vless-reality-xhttp.json");
        assert!(settings.lint(&lint::LintOptions::default()).is_empty());
        assert_eq!(
            lint::classify_singbox(settings.config()),
            lint::TemplateKind::Recommended
        );
        let (_d, path) = temp_config("{}");
        let b = backend(FakeRunner::new(vec![]), &path);
        b.install(&settings).await.unwrap();
        let cfg = b
            .add_user("alice", &SingBoxClientOptions::default())
            .await
            .unwrap();
        let installed = read_json(&path);
        let inbound = &installed["inbounds"][0];
        let user = &inbound["users"][0];
        assert!(user.get("flow").is_none());
        let link = cfg.share_string();
        assert!(
            link.starts_with(&format!(
                "vless://{}@vpn.example.com:443?encryption=none&security=reality&sni=dl.google.com&fp=chrome&pbk=",
                user["uuid"].as_str().unwrap()
            )),
            "{link}"
        );
        let sid = inbound["tls"]["reality"]["short_id"][0].as_str().unwrap();
        let xpath = inbound["transport"]["path"].as_str().unwrap();
        for part in [
            format!("&sid={sid}"),
            format!("&type=xhttp&path={}", xpath.replace('/', "%2F")),
            "&mode=auto".to_string(),
        ] {
            assert!(link.contains(&part), "{part}: {link}");
        }
        assert!(!link.contains("flow="), "{link}");

        let out = &cfg.client_json()["outbounds"][0];
        assert!(out.get("flow").is_none());
        assert_eq!(out["transport"]["type"], "xhttp");
        assert_eq!(out["transport"]["path"], xpath);
        // xray's client picks stream-one over REALITY for `auto`; so does this one.
        assert_eq!(out["transport"]["mode"], "stream-one");
        assert_eq!(
            out["transport"]["x_padding_bytes"],
            inbound["transport"]["x_padding_bytes"]
        );
        assert!(out["transport"].get("xmux").is_some());
        assert!(!out["transport"].get("sc_min_posts_interval_ms").is_some()); // stream-one
        let xpad = out["transport"]["x_padding_bytes"].as_str().unwrap();
        let (lo, hi) = xpad.split_once('-').unwrap();
        let lo: u32 = lo.parse().unwrap();
        let hi: u32 = hi.parse().unwrap();
        assert!(lo < hi && lo >= 100 && hi <= 1000, "{xpad}");
        assert_eq!(out["tls"]["utls"]["fingerprint"], "chrome");
        assert_eq!(out["tls"]["server_name"], "dl.google.com");
        assert!(out.get("multiplex").is_none());
        assert!(lint::lint_singbox(&cfg.client_json(), &lint::LintOptions::default()).is_empty());

        // Reinstalling changes nothing: same key, short id, path and users.
        let reinstall = read_json(&path);
        b.install(&settings).await.unwrap();
        assert_eq!(read_json(&path), reinstall);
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
            inbound["tls"]["utls"] = json!({
                "enabled": true,
                "fingerprint": invalid.clone(),
            });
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

    /// The recommended template's sing-box client config, and a config `fix_lint` repaired,
    /// pass `sing-box check`: `cargo test -p vpn-core -- --ignored` with `sing-box`
    /// (sing-box-extended) in PATH.
    #[tokio::test]
    #[ignore = "needs a sing-box binary in PATH"]
    async fn recommended_client_config_passes_sing_box_check() {
        let (_d, path) = temp_config("{}");
        let b = backend(FakeRunner::new(vec![]), &path);
        b.install(&example("vless-reality-xhttp.json"))
            .await
            .unwrap();
        let cfg = b
            .add_user("alice", &SingBoxClientOptions::default())
            .await
            .unwrap();
        let (_c, client) = temp_config(&cfg.client_json().to_string());
        assert_command_ok("sing-box", &["check", "-c"], &client);

        let mut broken = read_json(&path);
        broken["route"]["rules"]
            .as_array_mut()
            .unwrap()
            .retain(|r| r["action"] != "sniff");
        std::fs::write(&path, broken.to_string()).unwrap();
        assert_eq!(b.fix_lint().await.unwrap().len(), 1);
        assert_command_ok("sing-box", &["check", "-c"], &path);
    }

    /// Without `--inbound`, the XHTTP + REALITY inbound wins over an earlier raw-TCP one.
    #[tokio::test]
    async fn add_user_prefers_the_xhttp_inbound() {
        let mut xhttp = reality_inbound();
        xhttp["tag"] = json!("vless-xhttp");
        xhttp["listen_port"] = json!(8443);
        xhttp["transport"] =
            json!({ "type": "xhttp", "path": "/x", "mode": "auto", "x_padding_bytes": "100-1000" });
        let settings =
            SingBoxServerSettings::from_value(server_config(vec![reality_inbound(), xhttp]));
        let (_d, path) = temp_config("{}");
        let b = backend(FakeRunner::new(vec![]), &path);
        b.install(&settings).await.unwrap();
        let cfg = b
            .add_user("alice", &SingBoxClientOptions::default())
            .await
            .unwrap();
        assert_eq!(cfg.port, 8443);
        assert!(cfg.share_string().contains("type=xhttp"));
        assert!(!cfg.share_string().contains("flow="));
        // By tag, the legacy one with vision.
        let legacy = SingBoxClientOptions {
            inbound_tag: Some("vless-reality".into()),
            ..Default::default()
        };
        let cfg = b.add_user("bob", &legacy).await.unwrap();
        assert!(cfg.share_string().contains("flow=xtls-rprx-vision"));

        // The raw-TCP legacy templates keep vision by default.
        let (_d, _path, clients) = install_with_users(&example("vless-reality-vision.json")).await;
        assert!(clients[0].share_string().contains("flow=xtls-rprx-vision"));
    }

    /// Installs `settings` and adds a user `tester` to every user inbound; returns the
    /// config path and the client configs.
    async fn install_with_users(
        settings: &SingBoxServerSettings,
    ) -> (tempfile::TempDir, PathBuf, Vec<SingBoxClientConfig>) {
        let (dir, path) = temp_config("{}");
        let b = backend(FakeRunner::new(vec![]), &path);
        b.install(settings).await.unwrap();
        let mut clients = Vec::new();
        for inbound in read_json(&path)["inbounds"].as_array().unwrap() {
            if !settings::is_user_type(inbound) {
                continue;
            }
            let options = SingBoxClientOptions {
                inbound_tag: inbound["tag"].as_str().map(str::to_string),
                ..Default::default()
            };
            clients.push(b.add_user("tester", &options).await.unwrap());
        }
        (dir, path, clients)
    }

    /// Every example installs, and every user inbound in it can take users.
    #[tokio::test]
    async fn example_configs_install_and_accept_users() {
        for (file, settings) in example_configs() {
            let name = file.display();
            settings
                .validate()
                .unwrap_or_else(|e| panic!("{name}: {e}"));
            // Proxy-only examples (socks5 in, socks5 out) have no user inbounds.
            let (_d, path, clients) = install_with_users(&settings).await;
            assert!(!read_json(&path).to_string().contains("{{"), "{name}");
            for cfg in &clients {
                assert_eq!(cfg.address, example_address(&file), "{name}");
                assert!(!cfg.share_string().contains("{{"), "{name}");
            }

            // Reinstalling the same file keeps keys, paths and the users added since.
            let with_users = read_json(&path);
            backend(FakeRunner::new(vec![]), &path)
                .install(&settings)
                .await
                .unwrap();
            assert_eq!(read_json(&path), with_users, "{name}");
        }
    }

    fn sing_box_check(path: &Path) {
        assert_command_ok("sing-box", &["check", "-c"], path);
    }

    fn split_settings() -> SingBoxServerSettings {
        let path = crate::test_support::example_config("sing-box/split-ru-multi.json");
        SingBoxServerSettings::from_json(&std::fs::read(path).unwrap()).unwrap()
    }

    /// Exits of every kind: a REALITY user of another node, a socks5 server, two exits in
    /// one country, a connector, and a service rule.
    fn split_plan() -> RoutingPlan {
        // Fixed, so the same plan is the same outbound (a real key: sing-box checks it).
        let public_key =
            keys::reality_public_key("8J0AHx2lchneVeIWODG233W6jt2C9OiRkzr01mUJqlk").unwrap();
        let reality_user = SingBoxClientConfig {
            name: "exit-a".into(),
            inbound: "vless-reality".into(),
            credentials: Credentials::Vless {
                uuid: "0dd0f606-c6ee-4733-9d88-a8802aa47bf1".into(),
                flow: Some(crate::backend::xray::VISION_FLOW.into()),
            },
            transport: Transport::Tcp,
            security: ClientSecurity::Reality {
                server_name: "www.microsoft.com".into(),
                fingerprint: "chrome".into(),
                public_key,
                short_id: Some("abcd".into()),
            },
            address: "nl1.example.com".into(),
            port: 443,
            remark: "exit-a".into(),
        };
        let socks = json!({
            "type": "socks", "server": "203.0.113.30", "server_port": 10800,
            "version": "5", "username": "chain", "password": "p"
        });
        RoutingPlan {
            exits: vec![
                RoutingExit {
                    tag: "exit-nl1".into(),
                    country: Some("NL".into()),
                    outbound: ExitOutbound::Outbound(reality_user.outbound("x")),
                },
                RoutingExit {
                    tag: "exit-nl2".into(),
                    country: Some("NL".into()),
                    outbound: ExitOutbound::Outbound(socks),
                },
                RoutingExit {
                    tag: "exit-relay".into(),
                    country: Some("US".into()),
                    outbound: ExitOutbound::Existing("connector-relay-out".into()),
                },
            ],
            default: DefaultExit::Auto,
            services: vec![ServiceRule {
                geosite: vec!["openai".into()],
                countries: vec!["US".into()],
            }],
            dns: DnsSettings::default(),
            ..Default::default()
        }
    }

    /// An entry installed from `split-ru-multi.json` with a connector to a relay and
    /// `split_plan()`.
    async fn routed_entry() -> (tempfile::TempDir, PathBuf) {
        routed_entry_from(&split_settings()).await
    }

    /// [`routed_entry`] installed from `settings`.
    async fn routed_entry_from(settings: &SingBoxServerSettings) -> (tempfile::TempDir, PathBuf) {
        let (dir, path) = temp_config("{}");
        let b = backend(FakeRunner::new(vec![]), &path);
        b.install(settings).await.unwrap();
        let relay = Connector::new(
            "relay",
            Socks5::new("127.0.0.1", 10802),
            Socks5::new("127.0.0.1", 10802),
        );
        b.apply_connector(&relay, ConnectorSide::Outbound)
            .await
            .unwrap();
        b.apply_routing(&split_plan()).await.unwrap();
        (dir, path)
    }

    #[tokio::test]
    async fn split_routing_installs_and_reapplies_idempotently() {
        let (_d, path) = routed_entry().await;
        let routed = read_json(&path);
        assert_eq!(routed["route"]["final"], "exit-auto");
        assert_eq!(routed["dns"]["final"], "dns-remote");
        assert_eq!(routed["outbounds"][0]["tag"], "connector-relay-out");

        // The same plan again: nothing changes, sing-box isn't restarted.
        let runner = FakeRunner::new(vec![]);
        let handle = runner.clone();
        let b = backend(runner, &path);
        b.apply_routing(&split_plan()).await.unwrap();
        assert_eq!(read_json(&path), routed);
        assert!(!handle
            .calls()
            .iter()
            .any(|(_, a)| a.first().map(String::as_str) == Some("restart")));

        // The connector can be applied again on the routed entry; the default stays.
        let relay = Connector::new(
            "relay",
            Socks5::new("127.0.0.1", 10802),
            Socks5::new("127.0.0.1", 10802),
        );
        b.apply_connector(&relay, ConnectorSide::Outbound)
            .await
            .unwrap();
        assert_eq!(read_json(&path)["route"]["final"], "exit-auto");

        let exits = b.exit_outbounds().await.unwrap();
        let tags: Vec<&str> = exits.iter().map(|o| o["tag"].as_str().unwrap()).collect();
        assert_eq!(tags, ["exit-nl1", "exit-nl2"]);

        // Reinstalling the settings file with a plan keeps users and puts the routing back in
        // one write; the connector's outbound is gone, so the plan can't name it any more.
        let mut config = read_json(&path);
        config["inbounds"][0]["users"] = json!([{ "name": "alice", "uuid": "u1" }]);
        std::fs::write(&path, config.to_string()).unwrap();
        assert!(b
            .install_routed(&split_settings(), &split_plan())
            .await
            .is_err());
        let mut plan = split_plan();
        plan.exits.pop();
        plan.services.clear();
        b.install_routed(&split_settings(), &plan).await.unwrap();
        let reinstalled = read_json(&path);
        assert_eq!(reinstalled["inbounds"][0]["users"][0]["name"], "alice");
        assert_eq!(reinstalled["route"]["final"], "exit-auto");
        assert!(!reinstalled.to_string().contains("exit-relay"));

        // No exits: the settings file again (with its users).
        b.apply_routing(&RoutingPlan::default()).await.unwrap();
        let cleared = read_json(&path);
        assert!(cleared.get("dns").is_none());
        assert!(cleared["route"].get("final").is_none());
        assert_eq!(
            cleared["route"]["rules"],
            split_settings().config()["route"]["rules"]
        );
    }

    /// The generated split routing passes `sing-box check`: `cargo test -p vpn-core --
    /// --ignored` with `sing-box` in PATH.
    #[tokio::test]
    #[ignore = "needs a sing-box binary in PATH"]
    async fn split_routing_passes_sing_box_check() {
        let (_d, path) = routed_entry().await;
        sing_box_check(&path);

        // Without resolving, with a fixed default and a plain UDP resolver.
        let mut plan = split_plan();
        plan.default = DefaultExit::Exit("exit-relay".into());
        plan.dns = DnsSettings {
            direct: "77.88.8.8".into(),
            remote: "8.8.8.8".into(),
            resolve: false,
        };
        backend(FakeRunner::new(vec![]), &path)
            .apply_routing(&plan)
            .await
            .unwrap();
        sing_box_check(&path);
    }

    /// Finding-15 generated checks render `logical` rules sing-box accepts; real `.srs` sets.
    #[tokio::test]
    #[ignore = "needs a sing-box binary in PATH"]
    async fn russian_cascade_blocked_available_gateway_pass_sing_box_check() {
        let (_d, path) = routed_entry().await;
        let mut config = read_json(&path);
        config["outbounds"]
            .as_array_mut()
            .unwrap()
            .push(json!({ "type": "direct", "tag": "ru-gateway" }));
        let mut p = split_plan();
        p.blocked_in_russia = crate::backend::singbox::routing::BlockedInRussia {
            domain_suffix: vec![".ru".into(), "vk.com".into(), "yandex.com".into()],
            domain_keyword: vec!["gosuslugi".into()],
            domain_rule_sets: vec!["geosite-category-ru".into()],
            ip_cidr: vec!["192.0.2.0/24".into(), "2001:db8::/32".into()],
            ip_rule_sets: vec!["geoip-ru".into()],
            target: Some("exit-nl1".into()),
        };
        p.available_only_inside = vec!["ozon.ru".into(), "vk.com".into()]; // blocked wins on vk.com
        p.russian_gateway = Some("ru-gateway".into());
        crate::backend::singbox::routing::apply(&mut config, &p).unwrap();
        std::fs::write(&path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
        sing_box_check(&path);
    }

    /// Every DNS server form sing-box takes.
    const CUSTOM_DNS: [&str; 7] = [
        "https://dns.google",
        "1.1.1.1",
        "[2620:fe::fe]:5353",
        "tcp://9.9.9.9",
        "tls://1.1.1.1",
        "quic://dns.adguard-dns.com",
        "h3://1.1.1.1/dns-query",
    ];

    fn split_settings_with_dns() -> SingBoxServerSettings {
        let mut settings = split_settings();
        settings
            .set_dns(&crate::backend::dns::parse_servers(&CUSTOM_DNS).unwrap())
            .unwrap();
        settings
    }

    /// Split routing answers clients' lookups with its own resolvers, but leaves custom DNS
    /// servers the default domain resolver; taking the routing off leaves them in charge.
    #[tokio::test]
    async fn split_routing_keeps_custom_dns_servers() {
        let (_d, path) = routed_entry_from(&split_settings_with_dns()).await;
        let routed = read_json(&path);
        assert_eq!(routed["dns"]["servers"][0]["tag"], "dns-custom-0");
        assert_eq!(routed["dns"]["final"], "dns-remote");
        assert_eq!(routed["route"]["default_domain_resolver"], "dns-custom-0");

        backend(FakeRunner::new(vec![]), &path)
            .apply_routing(&RoutingPlan::default())
            .await
            .unwrap();
        let cleared = read_json(&path);
        let tags: Vec<&str> = cleared["dns"]["servers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["tag"].as_str().unwrap())
            .collect();
        assert!(
            tags.iter().all(|t| t.starts_with("dns-custom-")),
            "{tags:?}"
        );
        // Without `final`, sing-box uses the first server: the first custom one.
        assert!(cleared["dns"].get("final").is_none());
        assert_eq!(cleared["route"]["default_domain_resolver"], "dns-custom-0");
    }

    /// The examples with custom DNS servers of every kind, and a split-routed entry with them,
    /// pass `sing-box check`: `cargo test -p vpn-core -- --ignored` with `sing-box` in PATH.
    #[tokio::test]
    #[ignore = "needs a sing-box binary in PATH"]
    async fn custom_dns_passes_sing_box_check() {
        let servers = crate::backend::dns::parse_servers(&CUSTOM_DNS).unwrap();
        for (file, mut settings) in example_configs() {
            settings.set_dns(&servers).unwrap();
            let (_d, path, _) = install_with_users(&settings).await;
            println!("{}", file.display());
            sing_box_check(&path);
        }
        let (_d, path) = routed_entry_from(&split_settings_with_dns()).await;
        sing_box_check(&path);
    }

    /// Checks the examples, with a user in every inbound, and every client config made for
    /// them, using a real sing-box binary: `cargo test -p vpn-core -- --ignored` with
    /// `sing-box` in PATH.
    #[tokio::test]
    #[ignore = "needs a sing-box binary in PATH"]
    async fn example_configs_pass_sing_box_check() {
        for (_file, settings) in example_configs() {
            let (dir, path, clients) = install_with_users(&settings).await;
            sing_box_check(&path);
            for (i, cfg) in clients.iter().enumerate() {
                let client = dir.path().join(format!("client-{i}.json"));
                std::fs::write(&client, cfg.client_json().to_string()).unwrap();
                // sing-box-extended has no naive outbound: naive clients are checked with a
                // cronet build (stock sing-box's release) given as SING_BOX_CRONET, if any.
                if cfg.credentials.needs_naive_outbound() {
                    if let Ok(cronet) = std::env::var("SING_BOX_CRONET") {
                        assert_command_ok(&cronet, &["check", "-c"], &client);
                    }
                    continue;
                }
                sing_box_check(&client);
            }
        }
    }
}
