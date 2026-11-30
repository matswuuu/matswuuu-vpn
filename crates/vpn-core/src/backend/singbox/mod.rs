mod client;
mod connector;
mod link;
mod settings;
mod template;

use std::path::{Path, PathBuf};

use async_trait::async_trait;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::backend::xray::{Flow, VISION_FLOW};
use crate::backend::{check_running, keys, validate_user, Connector, ConnectorSide, VpnBackend};
use crate::error::BackendError;
use crate::runner::{CommandRunner, SystemRunner};

pub use client::{ClientSecurity, Credentials, SingBoxClientConfig};
pub use settings::{
    InboundProtocol, InboundSettings, RealitySettings, Security, SingBoxClientOptions, TlsSettings,
    Transport,
};
pub use template::SingBoxServerSettings;

pub const DEFAULT_CONFIG_PATH: &str = "/etc/sing-box/config.json";
const DEFAULT_FINGERPRINT: &str = "chrome";
const SERVICE: &str = "sing-box";
/// Installs curl if a fresh server lacks it, then runs the official sing-box installer.
const INSTALL_SCRIPT: &str = include_str!("../../../resources/sing-box/install.sh");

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

    async fn is_installed(&self) -> Result<bool, BackendError> {
        let args = ["-c", "command -v sing-box"].map(str::to_string);
        Ok(self.runner.run("sh", &args).await?.success())
    }

    async fn ensure_installed(&self) -> Result<(), BackendError> {
        if self.is_installed().await? {
            Ok(())
        } else {
            Err(BackendError::NotInstalled { backend: SERVICE })
        }
    }

    async fn install_binary(&self) -> Result<(), BackendError> {
        if self.is_installed().await? {
            return Ok(());
        }
        let out = self
            .runner
            .run("bash", &["-c".to_string(), INSTALL_SCRIPT.to_string()])
            .await?;
        if out.success() {
            Ok(())
        } else {
            Err(BackendError::CommandFailed {
                program: "sing-box-install".to_string(),
                code: Some(out.status),
                stderr: out.error_text(),
            })
        }
    }

    async fn read_config(&self) -> Result<Value, BackendError> {
        self.read_config_if_exists().await?.ok_or_else(|| {
            BackendError::Config(format!(
                "sing-box config {} not found; run install first",
                self.config_path.display()
            ))
        })
    }

    async fn read_config_if_exists(&self) -> Result<Option<Value>, BackendError> {
        match self.runner.read_file(&self.config_path).await? {
            Some(bytes) => serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(|e| BackendError::Config(format!("sing-box config: {e}"))),
            None => Ok(None),
        }
    }

    /// Write `value` to a temp file, check it with `sing-box check`, then move it into place
    /// and restart the service. A config sing-box rejects never replaces the live one.
    async fn apply_config(&self, value: &Value) -> Result<(), BackendError> {
        let data =
            serde_json::to_vec_pretty(value).map_err(|e| BackendError::Config(e.to_string()))?;
        let target = self.runner.canonicalize(&self.config_path).await;
        // Not `.json`: the packaged service runs with `-C /etc/sing-box`, which loads every
        // .json file in the directory.
        let tmp = target.with_extension("json.tmp");
        self.runner.write_file(&tmp, &data, &target).await?;
        let result = self.check_and_commit(&tmp, &target).await;
        if result.is_err() {
            let _ = self.runner.remove_file(&tmp).await;
        }
        result?;
        self.systemctl("restart").await?;
        check_running(&self.runner, SERVICE).await
    }

    async fn check_and_commit(&self, tmp: &Path, target: &Path) -> Result<(), BackendError> {
        let args = [
            "check".to_string(),
            "-c".to_string(),
            tmp.to_string_lossy().into_owned(),
        ];
        let out = self.runner.run("sing-box", &args).await?;
        if !out.success() {
            return Err(BackendError::CommandFailed {
                program: "sing-box check".to_string(),
                code: Some(out.status),
                stderr: out.error_text(),
            });
        }
        self.runner.rename(tmp, target).await
    }

    async fn systemctl(&self, action: &str) -> Result<(), BackendError> {
        let out = self
            .runner
            .run("systemctl", &[action.to_string(), SERVICE.to_string()])
            .await?;
        if out.success() {
            Ok(())
        } else {
            Err(BackendError::CommandFailed {
                program: "systemctl".to_string(),
                code: Some(out.status),
                stderr: out.stderr,
            })
        }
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
        if inbound.protocol.is_quic() && !matches!(inbound.security, Security::Tls(_)) {
            return Err(BackendError::Config(format!(
                "{} inbound {:?} needs tls (without reality)",
                inbound.protocol.as_str(),
                inbound.tag
            )));
        }
        Ok(match &inbound.security {
            Security::None => ClientSecurity::None,
            Security::Tls(tls) => ClientSecurity::Tls {
                server_name: options
                    .server_name
                    .clone()
                    .unwrap_or_else(|| tls.server_name.clone()),
                fingerprint: (!inbound.protocol.is_quic()).then_some(fingerprint),
                alpn: tls.alpn.clone(),
            },
            Security::Reality(reality) => {
                if reality.server_name.is_empty() {
                    return Err(BackendError::Config(
                        "reality inbound has no tls.server_name".into(),
                    ));
                }
                if let Some(name) = options
                    .server_name
                    .as_ref()
                    .filter(|n| **n != reality.server_name)
                {
                    return Err(BackendError::Config(format!(
                        "server name {name:?} is not the reality inbound's server_name {:?}",
                        reality.server_name
                    )));
                }
                let private_key = reality.private_key.as_deref().ok_or_else(|| {
                    BackendError::Config("reality inbound has no private_key".into())
                })?;
                let short_id = match &options.short_id {
                    Some(id) if !reality.short_ids.contains(id) => {
                        return Err(BackendError::Config(format!(
                            "short id {id:?} is not in the inbound's reality short_id"
                        )))
                    }
                    Some(id) => Some(id.clone()),
                    None => reality.short_ids.first().cloned(),
                };
                ClientSecurity::Reality {
                    server_name: reality.server_name.clone(),
                    fingerprint,
                    public_key: keys::reality_public_key(private_key)?,
                    short_id,
                }
            }
        })
    }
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
            let password = keys::random_hex::<16>()?;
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
                    return Err(BackendError::Unsupported(format!(
                        "shadowsocks method {method:?} has no users; use a 2022-blake3-* method"
                    )))
                }
            };
            if password.is_empty() {
                return Err(BackendError::Config(format!(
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
            let password = keys::random_hex::<16>()?;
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
            let password = keys::random_hex::<16>()?;
            (
                json!({ "name": user, "uuid": uuid, "password": password }),
                Credentials::Tuic {
                    uuid,
                    password,
                    congestion_control: congestion_control.clone(),
                },
            )
        }
    })
}

fn find_inbound(inbounds: &[Value], tag: Option<&str>) -> Result<usize, BackendError> {
    match tag {
        Some(tag) => inbounds
            .iter()
            .position(|i| i.get("tag").and_then(Value::as_str) == Some(tag))
            .ok_or_else(|| BackendError::Config(format!("inbound with tag {tag:?} not found"))),
        None => inbounds
            .iter()
            .position(settings::is_user_type)
            .ok_or_else(|| {
                BackendError::Config(format!(
                    "no {} inbound in config",
                    settings::USER_TYPES.join("/")
                ))
            }),
    }
}

fn resolve_flow(
    inbound: &InboundSettings,
    requested: Option<Flow>,
) -> Result<Option<&'static str>, BackendError> {
    match requested {
        Some(Flow::None) => Ok(None),
        Some(Flow::Vision) if !inbound.supports_vision() => Err(BackendError::Config(format!(
            "inbound {:?} does not support the vision flow (needs vless without transport, with tls/reality)",
            inbound.tag
        ))),
        Some(Flow::Vision) => Ok(Some(VISION_FLOW)),
        None => Ok(inbound.supports_vision().then_some(VISION_FLOW)),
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

/// Keep the users of inbounds whose tag and kind are unchanged: old users are appended unless
/// the settings already list a user with the same name. The vision flow is dropped from users
/// of an inbound that no longer supports it.
fn carry_users(config: &mut Value, previous: &Value) -> Result<(), BackendError> {
    let Some(old_inbounds) = previous.get("inbounds").and_then(Value::as_array) else {
        return Ok(());
    };
    let Some(inbounds) = config.get_mut("inbounds").and_then(Value::as_array_mut) else {
        return Ok(());
    };
    for inbound in inbounds {
        let tag = inbound.get("tag").and_then(Value::as_str);
        let Some(old) = tag.and_then(|tag| {
            old_inbounds
                .iter()
                .find(|o| o.get("tag").and_then(Value::as_str) == Some(tag))
        }) else {
            continue;
        };
        if !same_user_kind(inbound, old) {
            continue;
        }
        let vision = settings::parse_inbound(inbound).is_ok_and(|i| i.supports_vision());
        let old_users = old
            .get("users")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let users = users_mut(inbound)?;
        for mut user in old_users {
            let listed = user
                .get("name")
                .and_then(Value::as_str)
                .is_some_and(|name| users.iter().any(|u| is_user(u, name)));
            if listed {
                continue;
            }
            if !vision {
                if let Some(obj) = user.as_object_mut() {
                    obj.remove("flow");
                }
            }
            users.push(user);
        }
    }
    Ok(())
}

fn users_mut(inbound: &mut Value) -> Result<&mut Vec<Value>, BackendError> {
    inbound
        .as_object_mut()
        .ok_or_else(|| BackendError::Config("inbound must be an object".into()))?
        .entry("users")
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .ok_or_else(|| BackendError::Config("inbound users must be an array".into()))
}

fn is_user(entry: &Value, user: &str) -> bool {
    entry.get("name").and_then(Value::as_str) == Some(user)
}

#[async_trait]
impl<R: CommandRunner + 'static> VpnBackend for SingBoxBackend<R> {
    type ServerSettings = SingBoxServerSettings;
    type ClientOptions = SingBoxClientOptions;
    type ClientConfig = SingBoxClientConfig;

    fn name(&self) -> &'static str {
        SERVICE
    }

    /// Install sing-box if needed and write `settings` as the server config, with placeholders
    /// replaced. Values a placeholder had in the previous config (same inbound tag) are reused,
    /// and users of inbounds whose tag and type are unchanged are kept.
    async fn install(&self, settings: &SingBoxServerSettings) -> Result<(), BackendError> {
        settings.validate()?;
        self.install_binary().await?;
        let _guard = self.lock.lock().await;

        let existing = self.read_config_if_exists().await?;
        let mut config = settings.resolve(existing.as_ref())?;
        if let Some(existing) = &existing {
            carry_users(&mut config, existing)?;
        }
        self.systemctl("enable").await?;
        self.apply_config(&config).await
    }

    async fn add_user(
        &self,
        user: &str,
        options: &SingBoxClientOptions,
    ) -> Result<SingBoxClientConfig, BackendError> {
        validate_user(user)?;
        options.validate()?;
        self.ensure_installed().await?;
        let _guard = self.lock.lock().await;

        let mut root = self.read_config().await?;
        let inbounds = root
            .pointer_mut("/inbounds")
            .and_then(Value::as_array_mut)
            .ok_or_else(|| BackendError::Config("config has no inbounds array".into()))?;
        let idx = find_inbound(inbounds, options.inbound_tag.as_deref())?;
        let inbound = settings::parse_inbound(&inbounds[idx])?;
        let flow = resolve_flow(&inbound, options.flow)?;
        let security = self.client_security(&inbound, options)?;
        let (entry, credentials) = new_user(user, &inbound, flow)?;
        let transport = match inbound.protocol {
            InboundProtocol::Vless | InboundProtocol::Vmess | InboundProtocol::Trojan => {
                inbound.transport.clone()
            }
            _ => Transport::Tcp,
        };
        let config = SingBoxClientConfig {
            name: user.to_string(),
            inbound: inbound.tag.clone(),
            credentials,
            transport,
            security,
            address: options
                .address
                .clone()
                .unwrap_or_else(|| self.server_host.clone()),
            port: options.port.unwrap_or(inbound.port),
            remark: options.remark.clone().unwrap_or_else(|| user.to_string()),
        };

        let users = users_mut(&mut inbounds[idx])?;
        users.retain(|u| !is_user(u, user));
        users.push(entry);
        self.apply_config(&root).await?;
        Ok(config)
    }

    /// Remove the user from every inbound.
    async fn remove_user(&self, user: &str) -> Result<(), BackendError> {
        validate_user(user)?;
        self.ensure_installed().await?;
        let _guard = self.lock.lock().await;
        let mut root = self.read_config().await?;
        let mut changed = false;
        if let Some(inbounds) = root.pointer_mut("/inbounds").and_then(Value::as_array_mut) {
            for inbound in inbounds.iter_mut().filter(|i| settings::is_user_type(i)) {
                if let Some(users) = inbound.get_mut("users").and_then(Value::as_array_mut) {
                    let before = users.len();
                    users.retain(|u| !is_user(u, user));
                    changed |= users.len() != before;
                }
            }
        }
        if !changed {
            return Ok(());
        }
        self.apply_config(&root).await
    }

    /// Add the connector's inbound/outbound (see `connector::apply`). Like users, these are not
    /// carried over by `install`; apply connectors again after reinstalling.
    async fn apply_connector(
        &self,
        connector: &Connector,
        side: ConnectorSide,
    ) -> Result<(), BackendError> {
        connector.validate()?;
        self.ensure_installed().await?;
        let _guard = self.lock.lock().await;
        let mut root = self.read_config().await?;
        connector::apply(&mut root, connector, side)?;
        self.apply_config(&root).await
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use serde_json::{json, Value};

    use crate::backend::template::{
        RANDOM_BASE64_16, RANDOM_REALITY_PRIVATE_KEY, RANDOM_SHORT_ID, RANDOM_UUID,
    };
    use crate::backend::{ClientConfig, Protocol, Socks5, VpnBackend};
    use crate::error::BackendError;
    use crate::runner::CommandOutput;
    use crate::test_support::FakeRunner;

    use super::*;

    fn temp_config(json: &str) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        std::fs::write(&path, json).unwrap();
        (dir, path)
    }

    fn read_json(path: &PathBuf) -> Value {
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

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

    fn backend(runner: FakeRunner, path: &PathBuf) -> SingBoxBackend<FakeRunner> {
        SingBoxBackend::with_runner(runner, path, "vpn.example.com")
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
        assert_eq!(programs, ["sh", "systemctl", "sing-box", "systemctl", "sh"]);
        assert_eq!(calls[0].1, ["-c", "command -v sing-box"]);
        assert_eq!(calls[1].1, ["enable", "sing-box"]);
        assert_eq!(calls[2].1[..2], ["check", "-c"]);
        assert!(calls[2].1[2].ends_with("config.json.tmp"));
        assert_eq!(calls[3].1, ["restart", "sing-box"]);
        assert!(!path.with_extension("json.tmp").exists());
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
        assert!(handle.calls()[1].1[1].contains("sing-box.app/install.sh"));
        assert!(path.exists());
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
    async fn add_user_quic_has_no_fingerprint() {
        let config = server_config(vec![json!({
            "type": "tuic",
            "tag": "tuic",
            "listen_port": 443,
            "congestion_control": "bbr",
            "tls": { "enabled": true, "server_name": "vpn.example.com", "alpn": ["h3"] }
        })]);
        let (_d, path) = temp_config(&config.to_string());
        let cfg = backend(FakeRunner::new(vec![]), &path)
            .add_user("carol", &Default::default())
            .await
            .unwrap();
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

    fn example_configs() -> Vec<(PathBuf, SingBoxServerSettings)> {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../configs/sing-box");
        let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|e| e == "json"))
            .collect();
        files.sort();
        assert!(
            files.len() >= 3,
            "expected example configs in {}",
            dir.display()
        );
        files
            .into_iter()
            .map(|path| {
                let settings = SingBoxServerSettings::from_json(&std::fs::read(&path).unwrap())
                    .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
                (path, settings)
            })
            .collect()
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
                assert_eq!(cfg.address, "vpn.example.com", "{name}");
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
        let out = std::process::Command::new("sing-box")
            .args(["check", "-c"])
            .arg(path)
            .output()
            .expect("running sing-box");
        assert!(
            out.status.success(),
            "{}: {}{}",
            path.display(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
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
                sing_box_check(&client);
            }
        }
    }
}
