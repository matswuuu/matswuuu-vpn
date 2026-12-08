//! What the app remembers between runs: its vpn-server logins and their certificates, its
//! language, and (Android) the VPN it connected through last. Everything else (nodes,
//! protocols, users, accounts) is kept by the vpn-server.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

pub use vpn_api::runner::ssh_client::SshAuth as Auth;
use vpn_api::runner::ssh_client::{self, SshLogin};
use vpn_api::AddUserResponse;

/// A machine to set up vpn-server on, reached over SSH. Only used while setting it up: the
/// app saves no SSH logins (nodes and their credentials live on the vpn-server).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshMachine {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub auth: Auth,
    /// Run remote commands with `sudo -n` (for non-root users with passwordless sudo).
    pub sudo: bool,
}

impl SshMachine {
    /// `host:port` (IPv6 hosts in brackets): the key trusted host keys are kept under.
    pub fn endpoint(&self) -> String {
        ssh_client::endpoint(&self.host, self.port)
    }

    /// What the SSH client needs to log in.
    pub fn login(&self) -> SshLogin<'_> {
        SshLogin {
            host: &self.host,
            port: self.port,
            user: &self.user,
            auth: &self.auth,
        }
    }

    /// The host without IPv6 brackets: its public address.
    pub fn link_host(&self) -> Option<String> {
        let host = vpn_api::bare_host(&self.host);
        (!host.is_empty()).then(|| host.to_string())
    }

    /// Problems that make the login unusable, for the form.
    pub fn validate(&self) -> Result<(), String> {
        let host = self.host.trim();
        if host.is_empty() || host.chars().any(char::is_whitespace) || host.starts_with('-') {
            return Err(vpn_i18n::tr!("host must be an IP address or domain name"));
        }
        let user = self.user.trim();
        if user.is_empty() || user.chars().any(char::is_whitespace) || user.contains('@') {
            return Err(vpn_i18n::tr!("user must be a plain user name"));
        }
        if self.port == 0 {
            return Err(vpn_i18n::tr!("port must be 1-65535"));
        }
        match &self.auth {
            a @ Auth::Key { .. } if a.is_empty() => Err(vpn_i18n::tr!(
                "paste the private key (OpenSSH or PEM format)"
            )),
            a @ Auth::Password { .. } if a.is_empty() => Err(vpn_i18n::tr!("password is required")),
            _ => Ok(()),
        }
    }
}

/// A `vpn-server` the app logs in to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteServer {
    pub id: String,
    pub name: String,
    /// `https://host:port`.
    pub url: String,
    /// API key.
    pub key: String,
    /// Id of the key's account on the server, to tell logins to the same account apart.
    #[serde(default)]
    pub account_id: String,
}

impl RemoteServer {
    /// A new login, with a new id; its account is set when it is opened.
    pub fn new(name: impl Into<String>, url: impl Into<String>, key: impl Into<String>) -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            name: name.into(),
            url: url.into(),
            key: key.into(),
            account_id: String::new(),
        }
    }
}

/// The VPN this device connected through last: a protocol user, with its config as it was
/// then, so it connects again without its vpn-server (Android's home-screen widget).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LastTunnel {
    /// Id of the login the user is from.
    pub remote: String,
    /// The protocol user's id.
    pub user: String,
    /// `user · node · protocol`, for showing.
    pub label: String,
    pub config: AddUserResponse,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Store {
    #[serde(default)]
    pub remotes: Vec<RemoteServer>,
    /// Trusted vpn-server certificate fingerprints by `host:port`.
    #[serde(default)]
    pub known_certs: BTreeMap<String, String>,
    /// Id of the vpn-server opened last.
    #[serde(default)]
    pub workspace: Option<String>,
    /// BCP 47 tag of the UI's language: messages are in it from the start, also when the app
    /// is started by something other than its UI (the widget).
    #[serde(default)]
    pub locale: Option<String>,
    /// Android: the VPN connected through last, for the home-screen widget.
    #[serde(default)]
    pub last_tunnel: Option<LastTunnel>,
}

impl Store {
    pub fn load(path: &Path) -> Result<Self, String> {
        match std::fs::read(path) {
            Ok(bytes) => {
                serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", path.display()))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    /// Write atomically, readable by the owner only: the file holds API keys.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        let err = |e: std::io::Error| vpn_i18n::tr!("saving {}: {e}", path.display());
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(err)?;
        }
        let data = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        let tmp = path.with_extension("json.tmp");
        let _ = std::fs::remove_file(&tmp);
        {
            use std::io::Write;
            let mut file = create_private(&tmp).map_err(err)?;
            file.write_all(&data).map_err(err)?;
            file.sync_all().map_err(err)?;
        }
        std::fs::rename(&tmp, path).map_err(err)
    }

    pub fn remote(&self, id: &str) -> Option<&RemoteServer> {
        self.remotes.iter().find(|r| r.id == id)
    }

    /// Save a login. A login to an account that is saved already (same URL and account)
    /// replaces it, keeping its id; returns the id.
    pub fn upsert_remote(&mut self, remote: RemoteServer) -> String {
        let same = |r: &RemoteServer| {
            r.id == remote.id
                || (!remote.account_id.is_empty()
                    && r.account_id == remote.account_id
                    && r.url == remote.url)
        };
        if let Some(existing) = self.remotes.iter_mut().find(|r| same(r)) {
            let id = existing.id.clone();
            *existing = RemoteServer {
                id: id.clone(),
                ..remote
            };
            id
        } else {
            let id = remote.id.clone();
            self.remotes.push(remote);
            id
        }
    }

    /// The server at `old_url` moved to `new_url`: point every login to it there. Names made
    /// from the old address (`admin@<host>`) get the new one.
    pub fn repoint(&mut self, old_url: &str, new_url: &str) {
        let host = |url: &str| crate::remote::ServerUrl::parse(url).ok().map(|u| u.host);
        let (old_host, new_host) = (host(old_url), host(new_url));
        for r in self.remotes.iter_mut().filter(|r| r.url == old_url) {
            r.url = new_url.to_string();
            if let (Some(old), Some(new)) = (&old_host, &new_host) {
                if let Some(account) = r.name.strip_suffix(&format!("@{old}")) {
                    r.name = format!("{account}@{new}");
                }
            }
        }
    }

    /// Forget a login, the VPN connected through last if it is the login's, and the
    /// certificate of its server once no login uses it.
    pub fn remove_remote(&mut self, id: &str, endpoint: Option<&str>) {
        self.remotes.retain(|r| r.id != id);
        if self.workspace.as_deref() == Some(id) {
            self.workspace = None;
        }
        if self.last_tunnel.as_ref().is_some_and(|t| t.remote == id) {
            self.last_tunnel = None;
        }
        if let Some(endpoint) = endpoint {
            let used = self.remotes.iter().any(|r| {
                crate::remote::ServerUrl::parse(&r.url).is_ok_and(|u| u.endpoint() == endpoint)
            });
            if !used {
                self.known_certs.remove(endpoint);
            }
        }
    }
}

/// Create the new file `path`, readable and writable by its owner only. Fails if anything is
/// there already, symlinks included.
pub fn create_private(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)
}

/// Where the app keeps its state on this platform.
pub fn default_data_dir() -> PathBuf {
    let env = |k: &str| {
        std::env::var_os(k)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    let base = if cfg!(target_os = "windows") {
        env("APPDATA").unwrap_or_else(|| PathBuf::from("."))
    } else if cfg!(any(target_os = "ios", target_os = "macos")) {
        // On iOS, HOME is the app's sandbox container.
        env("HOME").map_or_else(
            || PathBuf::from("."),
            |h| h.join("Library/Application Support"),
        )
    } else {
        env("XDG_DATA_HOME")
            .or_else(|| env("HOME").map(|h| h.join(".local/share")))
            .unwrap_or_else(|| PathBuf::from("."))
    };
    base.join("matswuuu-vpn")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn machine(host: &str) -> SshMachine {
        SshMachine {
            host: host.into(),
            port: 22,
            user: "root".into(),
            auth: Auth::Password {
                password: "pw".into(),
            },
            sudo: false,
        }
    }

    #[test]
    fn machines() {
        let m = machine("203.0.113.10");
        assert_eq!(m.endpoint(), "203.0.113.10:22");
        assert_eq!(m.link_host().as_deref(), Some("203.0.113.10"));
        let v6 = machine("2001:db8::1");
        assert_eq!(v6.endpoint(), "[2001:db8::1]:22");
        assert_eq!(v6.link_host().as_deref(), Some("2001:db8::1"));
        assert!(m.validate().is_ok());
        assert!(machine("").validate().is_err());
        assert!(machine("-oProxyCommand=x").validate().is_err());
        let no_key = SshMachine {
            auth: Auth::Key {
                private_key: String::new(),
                passphrase: String::new(),
            },
            ..machine("h.example.com")
        };
        assert!(no_key.validate().is_err());
    }

    #[test]
    fn save_load_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub/state.json");
        assert_eq!(Store::load(&path).unwrap(), Store::default());

        let mut store = Store::default();
        store.upsert_remote(RemoteServer {
            id: "r".into(),
            name: "vpn".into(),
            url: "https://203.0.113.10:8443".into(),
            key: "vpns_x".into(),
            account_id: "a".into(),
        });
        store
            .known_certs
            .insert("203.0.113.10:8443".into(), "SHA256:x".into());
        store.workspace = Some("r".into());
        store.locale = Some("ru".into());
        store.last_tunnel = Some(LastTunnel {
            remote: "r".into(),
            user: "u".into(),
            label: "alice · n1 · xray".into(),
            config: AddUserResponse::Xray(crate::tunnel::config::tests::xray_user()),
        });
        store.save(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        assert_eq!(Store::load(&path).unwrap(), store);
    }

    /// State from versions that kept SSH servers and users in the app still loads; those
    /// are dropped on the next save.
    #[test]
    fn old_local_state_loads() {
        let json = r#"{"servers":[{"id":"x","name":"vps","kind":"ssh","host":"h",
            "auth":{"type":"password","password":"pw"}}],"known_hosts":{"h:22":"SHA256:a"},
            "users":[],"selected":"x","remotes":[],"workspace":null}"#;
        let store: Store = serde_json::from_str(json).unwrap();
        assert_eq!(store, Store::default());
        assert!(!serde_json::to_string(&store).unwrap().contains("pw"));
    }

    #[test]
    fn logins_follow_a_moved_server() {
        let mut store = Store::default();
        let remote = |id: &str, name: &str, url: &str| RemoteServer {
            id: id.into(),
            name: name.into(),
            url: url.into(),
            key: "vpns_x".into(),
            account_id: id.into(),
        };
        store.remotes = vec![
            remote("a", "admin@203.0.113.10", "https://203.0.113.10:8443"),
            remote("b", "home", "https://203.0.113.10:8443"),
            remote("c", "other@203.0.113.10", "https://203.0.113.10:9443"),
        ];
        store.repoint("https://203.0.113.10:8443", "https://198.51.100.7:8443");
        let names: Vec<(&str, &str)> = store
            .remotes
            .iter()
            .map(|r| (r.name.as_str(), r.url.as_str()))
            .collect();
        assert_eq!(
            names,
            [
                ("admin@198.51.100.7", "https://198.51.100.7:8443"),
                ("home", "https://198.51.100.7:8443"),
                ("other@203.0.113.10", "https://203.0.113.10:9443"),
            ]
        );
    }

    #[test]
    fn remotes_dedupe_by_account() {
        let mut store = Store::default();
        let remote = |id: &str, account: &str, key: &str| RemoteServer {
            id: id.into(),
            name: "vpn".into(),
            url: "https://203.0.113.10:8443".into(),
            key: key.into(),
            account_id: account.into(),
        };
        assert_eq!(store.upsert_remote(remote("a", "acc1", "k1")), "a");
        // Same account again: replaces the key, keeps the id.
        assert_eq!(store.upsert_remote(remote("b", "acc1", "k2")), "a");
        assert_eq!(store.remotes.len(), 1);
        assert_eq!(store.remote("a").unwrap().key, "k2");
        assert_eq!(store.upsert_remote(remote("c", "acc2", "k3")), "c");
        store
            .known_certs
            .insert("203.0.113.10:8443".into(), "SHA256:x".into());
        store.workspace = Some("a".into());
        store.last_tunnel = Some(LastTunnel {
            remote: "a".into(),
            user: "u".into(),
            label: "alice".into(),
            config: AddUserResponse::Xray(crate::tunnel::config::tests::xray_user()),
        });
        store.remove_remote("c", None);
        assert!(store.last_tunnel.is_some());
        store.upsert_remote(remote("c", "acc2", "k3"));
        store.remove_remote("a", Some("203.0.113.10:8443"));
        assert_eq!(store.workspace, None);
        assert_eq!(store.last_tunnel, None);
        assert!(store.known_certs.contains_key("203.0.113.10:8443"));
        store.remove_remote("c", Some("203.0.113.10:8443"));
        assert!(store.known_certs.is_empty());
    }
}
