mod client;
mod connector;
pub mod discover;
mod link;
mod settings;
mod template;

use std::path::{Path, PathBuf};

use async_trait::async_trait;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::backend::awg_route;
use crate::backend::inbound::{self, pick_short_id, resolve_flow};
use crate::backend::service::{self, ConfigCheck, Package};
use crate::backend::{
    check_running, keys, redact, validate_user, Connector, ConnectorSide, Protocol, VpnBackend,
    DEFAULT_FINGERPRINT,
};
use crate::error::{config_err, BackendError};
use crate::runner::{CommandRunner, SystemRunner};

pub use client::{ClientSecurity, XrayClientConfig};
pub use settings::{
    Flow, InboundProtocol, InboundSettings, RealitySettings, Security, TlsSettings, Transport,
    XHttpMode, XrayClientOptions, VISION_FLOW,
};
use template::USERS;
pub use template::{
    resolve_placeholder, XrayServerSettings, AUTO_REALITY_SERVER_NAME, AUTO_REALITY_TARGET,
    PLACEHOLDERS, RANDOM_BASE64_16, RANDOM_BASE64_32, RANDOM_HEX, RANDOM_PASSWORD, RANDOM_PATH,
    RANDOM_REALITY_PRIVATE_KEY, RANDOM_SHORT_ID, RANDOM_UUID, XRAY_DISCOVERED,
};

pub const DEFAULT_CONFIG_PATH: &str = "/usr/local/etc/xray/config.json";
const CONFIG_DIR: &str = "/usr/local/etc/xray";
/// Backend name, also the name of the binary and of the default systemd unit.
const NAME: &str = Protocol::Xray.name();
const PACKAGE: Package = Package {
    name: NAME,
    check: "command -v xray",
    install_check: None,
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
        Err(config_err(format!(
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
    pub fn new(server_host: impl Into<String>) -> Self {
        Self::with_runner(SystemRunner, DEFAULT_CONFIG_PATH, server_host)
    }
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

    /// Write `value` to a temp file, check it with `xray run -test`, then move it into place
    /// and restart the service. A config xray rejects never replaces the live one.
    async fn apply_config(&self, value: &Value) -> Result<(), BackendError> {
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
                        return Err(config_err(format!(
                            "server name {name:?} is not in the inbound's reality serverNames"
                        )))
                    }
                    Some(name) => name.clone(),
                    None => reality
                        .server_names
                        .first()
                        .cloned()
                        .ok_or_else(|| config_err("reality inbound has no serverNames"))?,
                };
                let private_key = reality
                    .private_key
                    .as_deref()
                    .ok_or_else(|| config_err("reality inbound has no privateKey"))?;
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
        Ok(XrayClientConfig {
            name: user.to_string(),
            inbound: inbound.tag.clone(),
            inbound_protocol: inbound.protocol,
            transport: inbound.transport.clone(),
            security,
            address: options
                .address
                .clone()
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

fn find_inbound(inbounds: &[Value], tag: Option<&str>) -> Result<usize, BackendError> {
    match tag {
        Some(tag) => inbound::position_tagged(inbounds, tag),
        None => inbounds
            .iter()
            .position(takes_clients)
            .ok_or_else(|| config_err("no vless/vmess/trojan inbound in config")),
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
    /// [`discover`]).
    async fn install(&self, settings: &XrayServerSettings) -> Result<(), BackendError> {
        settings.validate()?;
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
        self.apply_config(&config).await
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
            "vless over tcp with tls/reality",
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
    ) -> Result<(), BackendError> {
        connector.validate()?;
        PACKAGE.ensure_installed(&self.runner).await?;
        let _guard = self.lock.lock().await;
        let mut root = self.read_config().await?;
        connector::apply(&mut root, connector, side)?;
        awg_route::install_b_hook(&self.runner, &self.service, connector, side).await?;
        self.apply_config(&root).await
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
        assert_eq!(programs, ["sh", "systemctl", "xray", "systemctl", "sh"]);
        assert_eq!(calls[0].1, ["-c", "command -v xray"]);
        assert_eq!(calls[1].1, ["enable", "xray"]);
        assert_eq!(calls[2].1[..3], ["run", "-test", "-config"]);
        assert_eq!(calls[3].1, ["restart", "xray"]);
        assert_eq!(calls[4].1[2..], ["sh", "xray"]);
        assert!(!path.with_extension("tmp.json").exists());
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
            ["sh", "sh", "systemctl", "xray", "systemctl", "sh"]
        );

        // Reinstalling keeps the site (and client links) without probing again.
        b.install(&settings).await.unwrap();
        let again = &read_json(&path)["inbounds"][0]["streamSettings"]["realitySettings"];
        assert_eq!(again["target"], "www.apple.com:443");
        assert_eq!(handle.calls().len(), 6 + 5);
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

    fn example_configs() -> Vec<(PathBuf, XrayServerSettings)> {
        crate::test_support::example_configs("xray", 3, XrayServerSettings::from_json)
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
                assert_eq!(cfg.address, "vpn.example.com", "{name} {tag}");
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
