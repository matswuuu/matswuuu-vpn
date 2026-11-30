//! The server's own settings and the files in its data directory.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::api::DEFAULT_PORT;

pub const DEFAULT_DATA_DIR: &str = "/var/lib/vpn-server";

/// Files under the data directory.
#[derive(Debug, Clone)]
pub struct DataDir(pub PathBuf);

impl DataDir {
    pub fn config(&self) -> PathBuf {
        self.0.join("config.json")
    }
    pub fn state(&self) -> PathBuf {
        self.0.join("state.json")
    }
    pub fn self_signed_cert(&self) -> PathBuf {
        self.0.join("tls/cert.pem")
    }
    pub fn self_signed_key(&self) -> PathBuf {
        self.0.join("tls/key.pem")
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "kebab-case")]
pub enum Tls {
    /// A certificate generated on `init` (`tls/cert.pem`); clients pin its fingerprint.
    #[default]
    SelfSigned,
    /// PEM files, e.g. from Let's Encrypt.
    Files { cert: PathBuf, key: PathBuf },
    /// Plain HTTP, for running behind a TLS-terminating reverse proxy on the same machine.
    None,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerConfig {
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    #[serde(default)]
    pub tls: Tls,
    /// Base URL clients reach the server at, e.g. `https://vpn.example.com:8443`. Used for
    /// the subscription URLs the API reports.
    #[serde(default)]
    pub public_url: Option<String>,
    /// Also serve subscriptions (and nothing else) over plain HTTP here. VPN client apps
    /// reject self-signed certificates, so with `self-signed` TLS this is how they fetch
    /// subscriptions; `public_url`, if set, should then point here.
    #[serde(default)]
    pub subscription_listen: Option<SocketAddr>,
}

fn default_listen() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], DEFAULT_PORT))
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: default_listen(),
            tls: Tls::default(),
            public_url: None,
            subscription_listen: None,
        }
    }
}

impl ServerConfig {
    pub fn load(path: &Path) -> Result<Option<Self>, String> {
        match std::fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(|e| format!("{}: {e}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        let data = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        crate::state::write_private(path, &data)
    }

    /// Certificate and key files, if TLS is on.
    pub fn tls_files(&self, data: &DataDir) -> Option<(PathBuf, PathBuf)> {
        match &self.tls {
            Tls::SelfSigned => Some((data.self_signed_cert(), data.self_signed_key())),
            Tls::Files { cert, key } => Some((cert.clone(), key.clone())),
            Tls::None => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_modes() {
        let c: ServerConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(c, ServerConfig::default());
        assert_eq!(c.listen.port(), DEFAULT_PORT);
        let c: ServerConfig = serde_json::from_str(
            r#"{"tls":{"mode":"files","cert":"/c.pem","key":"/k.pem"},"subscription_listen":"0.0.0.0:8080"}"#,
        )
        .unwrap();
        let data = DataDir("/d".into());
        assert_eq!(
            c.tls_files(&data),
            Some((PathBuf::from("/c.pem"), PathBuf::from("/k.pem")))
        );
        let c: ServerConfig = serde_json::from_str(r#"{"tls":{"mode":"none"}}"#).unwrap();
        assert_eq!(c.tls_files(&data), None);
    }
}
