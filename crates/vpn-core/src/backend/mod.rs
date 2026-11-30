pub mod connector;
pub(crate) mod keys;
pub mod singbox;
pub mod template;
pub mod types;
pub(crate) mod uri;
pub mod xray;

use async_trait::async_trait;

use crate::error::BackendError;
pub use connector::{
    Bound, Connector, ConnectorSide, LinuxInterface, Socks5, Socks5Auth, VlessKcp, VlessReality,
};
pub use types::{ClientConfig, Protocol};

pub(crate) fn validate_user(user: &str) -> Result<(), BackendError> {
    let ok = !user.is_empty()
        && user.len() <= 64
        && user
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '@' | '-'));
    if ok {
        Ok(())
    } else {
        Err(BackendError::Config(format!("invalid user name: {user:?}")))
    }
}

/// Hostname or IP address (IPv6 optionally in brackets).
pub(crate) fn validate_host(host: &str) -> Result<(), BackendError> {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let ok = !bare.is_empty()
        && bare.len() <= 253
        && bare
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'));
    if ok {
        Ok(())
    } else {
        Err(BackendError::Config(format!("invalid address: {host:?}")))
    }
}

pub(crate) fn validate_tag(tag: &str) -> Result<(), BackendError> {
    let ok = !tag.is_empty()
        && tag.len() <= 64
        && tag
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if ok {
        Ok(())
    } else {
        Err(BackendError::Config(format!(
            "invalid inbound tag: {tag:?}"
        )))
    }
}

pub(crate) fn validate_short_id(id: &str) -> Result<(), BackendError> {
    let ok =
        id.len() <= 16 && id.len().is_multiple_of(2) && id.chars().all(|c| c.is_ascii_hexdigit());
    if ok {
        Ok(())
    } else {
        Err(BackendError::Config(format!(
            "invalid reality short id {id:?}: expected up to 16 hex chars of even length"
        )))
    }
}

/// Fail unless `service` is still running a moment after a restart. `systemctl restart`
/// returns as soon as a simple service has started, even if it exits right after (e.g. on a
/// config it can't read), so check again and report its last log lines.
pub(crate) async fn check_running<R: crate::runner::CommandRunner + ?Sized>(
    runner: &R,
    service: &str,
) -> Result<(), BackendError> {
    const SCRIPT: &str = r#"sleep 2
systemctl is-active --quiet -- "$1" && exit 0
journalctl -u "$1" -n 20 --no-pager -o cat
exit 1"#;
    let args = ["-c", SCRIPT, "sh", service].map(str::to_string);
    let out = runner.run("sh", &args).await?;
    if out.success() {
        Ok(())
    } else {
        Err(BackendError::CommandFailed {
            program: format!("{service} is not running after restart; systemctl status {service}"),
            code: Some(out.status),
            stderr: out.error_text(),
        })
    }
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
    async fn install(&self, settings: &Self::ServerSettings) -> Result<(), BackendError>;
    async fn add_user(
        &self,
        user: &str,
        options: &Self::ClientOptions,
    ) -> Result<Self::ClientConfig, BackendError>;
    async fn remove_user(&self, user: &str) -> Result<(), BackendError>;
    /// Edit the current server config so this instance plays `side` of `connector`, then apply
    /// it. Applying a connector with the same id again replaces what the earlier one added.
    async fn apply_connector(
        &self,
        connector: &Connector,
        side: ConnectorSide,
    ) -> Result<(), BackendError>;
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
        async fn install(&self, _settings: &()) -> Result<(), BackendError> {
            Ok(())
        }
        async fn add_user(&self, user: &str, _options: &()) -> Result<DummyConfig, BackendError> {
            Ok(DummyConfig(user.to_string()))
        }
        async fn remove_user(&self, _user: &str) -> Result<(), BackendError> {
            Ok(())
        }
        async fn apply_connector(
            &self,
            _connector: &Connector,
            _side: ConnectorSide,
        ) -> Result<(), BackendError> {
            Ok(())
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
