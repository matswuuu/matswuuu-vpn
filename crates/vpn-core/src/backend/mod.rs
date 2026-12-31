pub mod amneziawg;
pub(crate) mod awg_route;
pub mod connector;
pub mod country;
pub mod dns;
pub mod firewall;
pub(crate) mod inbound;
pub(crate) mod json;
pub(crate) mod keys;
pub mod lint;
pub mod maintenance;
pub mod naiveproxy;
pub mod redact;

pub mod region_constants;
pub mod self_steal;
pub(crate) mod service;
pub mod singbox;
pub mod template;
pub mod trace;
pub mod types;
pub(crate) mod uri;
pub mod xhttp;
pub mod xray;

use async_trait::async_trait;
use serde_json::Value;
use vpn_i18n::tr;

use crate::error::{config_err, BackendError};
use crate::runner::CommandRunner;
pub use connector::{
    AwgPolicyRoute, AwgTun, Bound, Connector, ConnectorSide, LinuxInterface, Socks5, Socks5Auth,
    VlessKcp, VlessReality, Warp, WarpInbound, WarpMode, WarpWireGuard,
};
pub use types::{ClientConfig, Protocol};

/// uTLS fingerprint client configs use unless told otherwise.
pub const DEFAULT_FINGERPRINT: &str = "chrome";

/// Smallest MTU an interface may have: what IPv4 requires every link to carry.
pub(crate) const MIN_MTU: u16 = 576;

/// For `#[serde(default = "default_true")]`.
/// The `new` of a backend struct: a backend for `server_host` at its default config path.
macro_rules! backend_new {
    ($path:expr) => {
        pub fn new(server_host: impl Into<String>) -> Self {
            Self::with_runner(SystemRunner, $path, server_host)
        }
    };
}

/// The `with_runner` of a backend struct with `runner`, `config_path`, `server_host` and
/// `lock` fields (see [`backend_new!`]).
macro_rules! backend_with_runner {
    () => {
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
    };
}

pub(crate) use backend_new;
pub(crate) use backend_with_runner;

pub(crate) fn default_true() -> bool {
    true
}

/// Whether `s` has 1 to `max_len` characters, each an ASCII letter or digit or one of `extra`.
pub(crate) fn is_name(s: &str, max_len: usize, extra: &[char]) -> bool {
    !s.is_empty()
        && s.len() <= max_len
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || extra.contains(&c))
}

/// Whether `name` is a valid user name: what [`VpnBackend::add_user`] accepts.
pub fn is_valid_user_name(name: &str) -> bool {
    is_name(name, 64, &['.', '_', '@', '-'])
}

pub(crate) fn validate_user(user: &str) -> Result<(), BackendError> {
    if is_valid_user_name(user) {
        Ok(())
    } else {
        Err(config_err(tr!("invalid user name: {user:?}")))
    }
}

/// Hostname or IP address (IPv6 optionally in brackets).
pub(crate) fn validate_host(host: &str) -> Result<(), BackendError> {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if is_name(bare, 253, &['.', '-', ':']) {
        Ok(())
    } else {
        Err(config_err(tr!("invalid address: {host:?}")))
    }
}

pub(crate) fn validate_tag(tag: &str) -> Result<(), BackendError> {
    if is_name(tag, 64, &['.', '_', '-']) {
        Ok(())
    } else {
        Err(config_err(tr!("invalid inbound tag: {tag:?}")))
    }
}

pub(crate) fn validate_short_id(id: &str) -> Result<(), BackendError> {
    let ok =
        id.len() <= 16 && id.len().is_multiple_of(2) && id.chars().all(|c| c.is_ascii_hexdigit());
    if ok {
        Ok(())
    } else {
        Err(config_err(tr!(
            "invalid reality short id {id:?}: expected up to 16 hex chars of even length"
        )))
    }
}

/// Browser/randomized uTLS fingerprints accepted by pinned Xray-core + sing-box-extended.
/// `chrome` default. `go`, `Go`, `GO`, `golang`, `none`, `off`, `disable`, `disabled`,
/// `unsafe`, `native`, `tls`, `tls-go`, `raw`, `""`, whitespace-only, unknown: rejected.
/// Checked pinned sources for `360`, `qq`, `randomizednoalpn`; only names BOTH cores accept
/// are listed (`randomizednoalpn` is Xray-only; not rendered for sing-box).
pub const ACCEPTED_FINGERPRINTS: &[&str] = &[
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
];

/// Reject insecure, default-fallback, unknown, empty, case-mismatched `go`, or
/// malformed uTLS `fingerprint`. Shared by CLI, API, connector, render + share-link paths.
pub fn validate_fingerprint(fp: &str) -> Result<(), BackendError> {
    if ACCEPTED_FINGERPRINTS.contains(&fp) {
        return Ok(());
    }
    let accepted = ACCEPTED_FINGERPRINTS.join(", ");
    let folded = fp.trim().to_ascii_lowercase();
    let extra = match folded.as_str() {
        "go" | "golang" => concat!(
            ": Go's default TLS fingerprint exposes proxying; ",
            "use \"chrome\", \"firefox\", \"safari\", \"random\", or \"randomized\""
        ),
        "" => ": empty/whitespace is not allowed",
        _ => "",
    };
    Err(config_err(tr!(
        "invalid fingerprint {fp:?}{extra}; accepted: {accepted}"
    )))
}

/// The options xray and sing-box clients have in common: inbound tag, address, port,
/// fingerprint and REALITY short id.
/// Reject insecure/default-fallback/unknown uTLS `fingerprint` fields in a raw backend
/// template anywhere they can appear (Xray `tlsSettings`/`realitySettings`, sing-box `utls`,
/// generated client outputs), not only repo-built clients. `go`, `Go`, `GO`, `golang`, `none`,
/// `off`, `unsafe`, `native`, `raw`, `""`, whitespace, unknown are errors; nothing converts.
pub fn validate_template_fingerprints(v: &Value) -> Result<(), BackendError> {
    fn check(location: &str, value: Option<&Value>) -> Result<(), BackendError> {
        let Some(value) = value else { return Ok(()) };
        let fp = value.as_str().ok_or_else(|| {
            config_err(tr!(
                "invalid fingerprint at {location}: expected a known uTLS name"
            ))
        })?;
        validate_fingerprint(fp).map_err(|e| config_err(tr!("{location}: {e}")))
    }
    fn walk(v: &Value, path: &str) -> Result<(), BackendError> {
        match v {
            Value::Object(map) => {
                if let Some(fp) = map.get("fingerprint") {
                    check(path, Some(fp))?;
                }
                for (key, value) in map {
                    let child = format!("{path}/{key}");
                    walk(value, &child)?;
                }
            }
            Value::Array(items) => {
                for (i, value) in items.iter().enumerate() {
                    walk(value, &format!("{path}/{i}"))?;
                }
            }
            _ => {}
        }
        Ok(())
    }
    walk(v, "")
}

pub(crate) fn validate_client_options(
    inbound_tag: Option<&str>,
    address: Option<&str>,
    port: Option<u16>,
    fingerprint: Option<&str>,
    short_id: Option<&str>,
) -> Result<(), BackendError> {
    inbound_tag.map(validate_tag).transpose()?;
    address.map(validate_host).transpose()?;
    if port == Some(0) {
        return Err(config_err(tr!("client port must be non-zero")));
    }
    fingerprint.map(validate_fingerprint).transpose()?;
    short_id.map(validate_short_id).transpose()?;
    Ok(())
}

/// Fail unless `service` is still running a moment after a restart. `systemctl restart`
/// returns as soon as a simple service has started, even if it exits right after (e.g. on a
/// config it can't read), so check again and report its last log lines.
pub(crate) async fn check_running<R: CommandRunner + ?Sized>(
    runner: &R,
    service: &str,
) -> Result<(), BackendError> {
    const SCRIPT: &str = r#"sleep 2
systemctl is-active --quiet -- "$1" && exit 0
journalctl -u "$1" -n 20 --no-pager -o cat
exit 1"#;
    let args = ["-c", SCRIPT, "sh", service].map(str::to_string);
    runner.run("sh", &args).await?.check(tr!(
        "{service} is not running after restart; systemctl status {service}"
    ))?;
    Ok(())
}

#[async_trait]
pub trait VpnBackend: Send + Sync {
    /// Protocol-specific server settings applied by `install`.
    type ServerSettings: Send + Sync;
    /// Per-user options for `add_user`, e.g. which inbound the user goes into.
    type ClientOptions: Send + Sync;
    /// Config returned by `add_user`.
    type ClientConfig: ClientConfig;

    fn name(&self) -> &'static str;
    /// Install the backend if needed, apply `settings` and open the ports of the config's
    /// public inbounds in the server's own firewall (see [`firewall`]). Returns notes, one
    /// line each, on what didn't fail the install but is worth knowing: what the ports were
    /// opened in, or why they couldn't be.
    async fn install(&self, settings: &Self::ServerSettings) -> Result<Vec<String>, BackendError>;
    async fn add_user(
        &self,
        user: &str,
        options: &Self::ClientOptions,
    ) -> Result<Self::ClientConfig, BackendError>;
    async fn remove_user(&self, user: &str) -> Result<(), BackendError>;
    /// Stop and disable this instance and delete its config, with its users and connectors.
    /// The backend's software goes too once no other instance on the server uses it. Returns
    /// what was done, one line per step. Safe to run again, or on a server without it.
    /// Ports `install` opened in the firewall stay open: another service may share them.
    async fn uninstall(&self) -> Result<String, BackendError>;
    /// Edit the current server config so this instance plays `side` of `connector`, then apply
    /// it. Applying a connector with the same id again replaces what the earlier one added.
    /// A connector inbound other machines connect to gets its port opened in the server's
    /// firewall, as `install` does; the notes say how that went.
    async fn apply_connector(
        &self,
        connector: &Connector,
        side: ConnectorSide,
    ) -> Result<Vec<String>, BackendError>;
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict_fingerprint_validation_rejects_insecure_default_and_unknown() {
        let invalid = [
            "go",
            "Go",
            "GO",
            "go ",
            "Go\t",
            "golang",
            "Golang",
            "none",
            "NONE",
            "off",
            "disable",
            "disabled",
            "unsafe",
            "native",
            "tls",
            "tls-go",
            "raw",
            "",
            " ",
            "\t\n",
            "chrome ",
            "Chrome",
            "unknown",
            "randomizednoalpn", // Xray-only; not rendered to sing-box; not in shared list
        ];
        for fp in invalid {
            let err = validate_fingerprint(fp).unwrap_err();
            let msg = err.to_string();
            assert!(msg.contains("invalid fingerprint"), "{fp:?}: {msg}");
            assert!(msg.contains("chrome"), "{fp:?}: {msg}");
            assert!(msg.contains("firefox"), "{fp:?}: {msg}");
            assert!(msg.contains("randomized"), "{fp:?}: {msg}");
        }
        let accepted = [
            DEFAULT_FINGERPRINT,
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
        ];
        for fp in accepted {
            validate_fingerprint(fp).unwrap();
        }
    }

    #[test]
    fn go_fingerprint_error_names_rationale_and_accepted_replacements() {
        let msg = validate_fingerprint("go").unwrap_err().to_string();
        assert!(msg.contains("invalid fingerprint \"go\""), "{msg}");
        assert!(
            msg.contains("Go's default TLS fingerprint exposes proxying"),
            "{msg}"
        );
        for replacement in ["chrome", "firefox", "safari", "random", "randomized"] {
            assert!(msg.contains(replacement), "{replacement}: {msg}");
        }
    }

    #[test]
    fn raw_template_fingerprints_are_checked_recursively() {
        for fp in ["go", "Go", "GO", "golang", "none", "off", "unsafe", "", " "] {
            let v = serde_json::json!({"outbounds": [{"tls": {"utls": {"fingerprint": fp}}}]});
            assert!(validate_template_fingerprints(&v).is_err(), "{fp:?}");
        }
        assert!(
            validate_template_fingerprints(&serde_json::json!({"x": [{"fingerprint": null}]}))
                .is_err()
        );
        assert!(validate_template_fingerprints(
            &serde_json::json!({"x": [{"fingerprint": "chrome"}]})
        )
        .is_ok());
    }

    struct Dummy;

    struct DummyConfig(String);

    impl ClientConfig for DummyConfig {
        fn name(&self) -> &str {
            &self.0
        }
        fn protocol(&self) -> Protocol {
            Protocol::Xray
        }
        fn share_string(&self) -> String {
            format!("dummy://{}", self.0)
        }
    }

    #[async_trait]
    impl VpnBackend for Dummy {
        type ServerSettings = ();
        type ClientOptions = ();
        type ClientConfig = DummyConfig;

        fn name(&self) -> &'static str {
            "dummy"
        }
        async fn install(&self, _settings: &()) -> Result<Vec<String>, BackendError> {
            Ok(Vec::new())
        }
        async fn add_user(&self, user: &str, _options: &()) -> Result<DummyConfig, BackendError> {
            Ok(DummyConfig(user.to_string()))
        }
        async fn remove_user(&self, _user: &str) -> Result<(), BackendError> {
            Ok(())
        }
        async fn uninstall(&self) -> Result<String, BackendError> {
            Ok(String::new())
        }
        async fn apply_connector(
            &self,
            _connector: &Connector,
            _side: ConnectorSide,
        ) -> Result<Vec<String>, BackendError> {
            Ok(Vec::new())
        }
    }

    #[tokio::test]
    async fn trait_is_object_safe() {
        let backend: Box<
            dyn VpnBackend<ServerSettings = (), ClientOptions = (), ClientConfig = DummyConfig>,
        > = Box::new(Dummy);
        assert_eq!(backend.name(), "dummy");
        backend.install(&()).await.unwrap();
        let cfg = backend.add_user("alice", &()).await.unwrap();
        let cfg: &dyn ClientConfig = &cfg;
        assert_eq!(cfg.name(), "alice");
        assert_eq!(cfg.share_string(), "dummy://alice");
    }
}
