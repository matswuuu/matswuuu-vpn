//! The server's own settings and the files in its data directory.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::api::DEFAULT_PORT;
use crate::state::{load_json, save_json};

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
    /// The certificate (chain) the ACME CA issued last, with `tls: acme`.
    pub fn acme_cert(&self) -> PathBuf {
        self.0.join("tls/acme/cert.pem")
    }
    pub fn acme_key(&self) -> PathBuf {
        self.0.join("tls/acme/key.pem")
    }
    /// The ACME account's key and the CA it is registered with.
    pub fn acme_account(&self) -> PathBuf {
        self.0.join("tls/acme/account.json")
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
    /// A certificate from Let's Encrypt (or another ACME CA) that the server gets and renews
    /// itself (see [`crate::acme`]); the self-signed one until it has it.
    Acme(AcmeConfig),
    /// Plain HTTP, for running behind a TLS-terminating reverse proxy on the same machine.
    None,
}

/// Let's Encrypt's production directory, the default CA.
pub const LETS_ENCRYPT: &str = "https://acme-v02.api.letsencrypt.org/directory";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcmeConfig {
    /// The server's domains; their A/AAAA records must point at it.
    pub domains: Vec<String>,
    /// Contact address for the CA (expiry warnings, policy changes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// The CA's ACME directory [default: Let's Encrypt; its staging CA for tests is
    /// `https://acme-staging-v02.api.letsencrypt.org/directory`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directory: Option<String>,
    /// PEM root certificate to trust for the CA's own HTTPS API, besides the public roots: for
    /// a private ACME CA (step-ca, Pebble).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_cert: Option<PathBuf>,
    /// Where HTTP-01 challenges are answered while a certificate is issued. The CA always
    /// connects to port 80, so anything else only makes sense behind a port forward.
    #[serde(default = "default_challenge_listen")]
    pub challenge_listen: SocketAddr,
}

fn default_challenge_listen() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], 80))
}

impl AcmeConfig {
    pub fn new(domains: Vec<String>, email: Option<String>) -> Self {
        Self {
            domains,
            email,
            directory: None,
            root_cert: None,
            challenge_listen: default_challenge_listen(),
        }
    }

    pub fn directory_url(&self) -> &str {
        self.directory.as_deref().unwrap_or(LETS_ENCRYPT)
    }

    /// The domains can get a certificate with HTTP-01 challenges.
    pub fn check(&self) -> Result<(), String> {
        if self.domains.is_empty() {
            return Err(vpn_i18n::tr!("ACME needs at least one domain"));
        }
        for domain in &self.domains {
            let valid = domain.contains('.')
                && domain.parse::<std::net::IpAddr>().is_err()
                && domain.split('.').all(|l| {
                    !l.is_empty() && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                });
            if !valid {
                return Err(vpn_i18n::tr!(
                    "{domain:?} is not a domain a certificate can be issued for (no IP addresses or wildcards)"
                ));
            }
        }
        Ok(())
    }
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
        load_json(path)
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        save_json(path, self)
    }

    /// Certificate and key files, if TLS is on. With ACME, the self-signed ones until the CA
    /// has issued a certificate.
    pub fn tls_files(&self, data: &DataDir) -> Option<(PathBuf, PathBuf)> {
        match &self.tls {
            Tls::SelfSigned => Some((data.self_signed_cert(), data.self_signed_key())),
            Tls::Files { cert, key } => Some((cert.clone(), key.clone())),
            Tls::Acme(_) if data.acme_cert().exists() && data.acme_key().exists() => {
                Some((data.acme_cert(), data.acme_key()))
            }
            Tls::Acme(_) => Some((data.self_signed_cert(), data.self_signed_key())),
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

    #[test]
    fn acme() {
        let c: ServerConfig =
            serde_json::from_str(r#"{"tls":{"mode":"acme","domains":["vpn.example.com"]}}"#)
                .unwrap();
        let Tls::Acme(acme) = &c.tls else {
            panic!("{:?}", c.tls)
        };
        assert_eq!(acme, &AcmeConfig::new(vec!["vpn.example.com".into()], None));
        assert_eq!(acme.directory_url(), LETS_ENCRYPT);
        assert_eq!(acme.challenge_listen.port(), 80);
        acme.check().unwrap();
        assert_eq!(
            serde_json::to_value(&c.tls).unwrap(),
            serde_json::json!({"mode":"acme","domains":["vpn.example.com"],"challenge_listen":"0.0.0.0:80"})
        );

        // The self-signed certificate until the CA's exists.
        let dir = tempfile::tempdir().unwrap();
        let data = DataDir(dir.path().into());
        assert_eq!(c.tls_files(&data).unwrap().0, data.self_signed_cert());
        std::fs::create_dir_all(data.acme_cert().parent().unwrap()).unwrap();
        std::fs::write(data.acme_cert(), "c").unwrap();
        std::fs::write(data.acme_key(), "k").unwrap();
        assert_eq!(c.tls_files(&data).unwrap().0, data.acme_cert());

        for bad in [
            &[][..],
            &["203.0.113.10".into()],
            &["*.example.com".into()],
            &["localhost".into()],
        ] {
            assert!(
                AcmeConfig::new(bad.to_vec(), None).check().is_err(),
                "{bad:?}"
            );
        }
    }
}
