pub mod amneziawg;
pub(crate) mod awg_route;
pub mod connector;
pub mod country;
pub mod dns;
pub mod firewall;
pub(crate) mod inbound;
pub(crate) mod json;
pub(crate) mod keys;
pub mod redact;
pub(crate) mod service;
pub mod singbox;
pub mod template;
pub mod types;
pub(crate) mod uri;
pub mod xray;

use async_trait::async_trait;
use vpn_i18n::tr;

use crate::error::{config_err, BackendError};
use crate::runner::CommandRunner;
pub use connector::{
    AwgPolicyRoute, AwgTun, Bound, Connector, ConnectorSide, LinuxInterface, Socks5, Socks5Auth,
    VlessKcp, VlessReality,
};
pub use types::{ClientConfig, Protocol};

/// uTLS fingerprint client configs use unless told otherwise.
pub const DEFAULT_FINGERPRINT: &str = "chrome";

/// Smallest MTU an interface may have: what IPv4 requires every link to carry.
pub(crate) const MIN_MTU: u16 = 576;

/// For `#[serde(default = "default_true")]`.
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

/// Whether `fp` can be a uTLS fingerprint name, e.g. `chrome`.
pub(crate) fn is_fingerprint(fp: &str) -> bool {
    is_name(fp, usize::MAX, &['_'])
}

pub(crate) fn validate_fingerprint(fp: &str) -> Result<(), BackendError> {
    if is_fingerprint(fp) {
        Ok(())
    } else {
        Err(config_err(tr!("invalid fingerprint: {fp:?}")))
    }
}

/// The options xray and sing-box clients have in common: inbound tag, address, port,
/// fingerprint and REALITY short id.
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
