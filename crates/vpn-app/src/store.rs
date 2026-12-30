//! What the app remembers between runs: its vpn-server logins and their certificates, its
//! language, and (Android) the VPN it connected through last. Everything else (nodes,
//! protocols, users, accounts) is kept by the vpn-server.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

pub use vpn_api::runner::ssh_client::SshAuth as Auth;
use vpn_api::runner::ssh_client::{self, SshLogin};

use crate::tunnel::TunnelConfig;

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
    // korsai-ignore[stringly-error]: its callers, the deploy and migrate forms, put the message on the form as is; none tells failures apart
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

/// The VPN this device connected through last: a protocol user (or a local connector), with
/// its config as it was then, so it connects again without its vpn-server (Android's
/// home-screen widget).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LastTunnel {
    /// Id of the login the user is from.
    pub remote: String,
    /// What was connected through: a protocol user's or a local connector's id.
    pub user: String,
    /// `user · node · protocol` (or the local connector's name), for showing.
    pub label: String,
    /// Older versions saved a bare protocol user's config here, which reads as
    /// [`TunnelConfig::Single`].
    pub config: TunnelConfig,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Store {
    /// The vpn-server login: the app is logged in to one server at a time, and opens it on
    /// start.
    #[serde(default)]
    pub remote: Option<RemoteServer>,
    /// Trusted vpn-server certificate fingerprints by `host:port`.
    #[serde(default)]
    pub known_certs: BTreeMap<String, String>,
    /// BCP 47 tag of the UI's language: messages are in it from the start, also when the app
    /// is started by something other than its UI (the widget).
    #[serde(default)]
    pub locale: Option<String>,
    /// Android: the VPN connected through last, for the home-screen widget.
    #[serde(default)]
    pub last_tunnel: Option<LastTunnel>,
    /// Android: the VPN's notification only says it is connected, without the server, the
    /// protocol, the speed and the traffic. Set from the UI's settings, kept here for when the
    /// app is started by something other than its UI (the widget).
    #[serde(default)]
    // korsai-ignore[field-leak]: a lone saved preference, tied to no other field: the app sets and reads it as is
    pub plain_notification: bool,
    /// AmneziaWG sends from a new UDP port every few datagrams (port hopping). Set from the
    /// UI's settings, kept here for when the app is started by something other than its UI
    /// (the widget).
    #[serde(default)]
    // korsai-ignore[field-leak]: a lone saved preference, tied to no other field: the app sets and reads it as is
    pub awg_port_hopping: bool,
    /// Older versions kept several logins, and the id of the one open: read once, to keep
    /// one of them (see [`Store::keep_one_login`]), and never written.
    #[serde(default, skip_serializing)]
    remotes: Vec<RemoteServer>,
    #[serde(default, skip_serializing)]
    workspace: Option<String>,
}

/// `host:port` of a vpn-server URL: the key its trusted certificate is kept under.
fn endpoint(url: &str) -> Option<String> {
    crate::remote::ServerUrl::parse(url)
        .ok()
        .map(|u| u.endpoint())
}

impl Store {
    // korsai-ignore[stringly-error]: its one caller, `App::load`, logs the message and shows it once as the load error; nothing tells failures apart
    pub fn load(path: &Path) -> Result<Self, String> {
        match std::fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map(|mut store: Self| {
                    store.keep_one_login();
                    store
                })
                .map_err(|e| format!("{}: {e}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    /// State from versions that kept several logins: keep the one open then, else the one
    /// the VPN connected through last is from, else the first; forget the others (with the
    /// certificates only they used).
    fn keep_one_login(&mut self) {
        let mut old = std::mem::take(&mut self.remotes);
        let open = self.workspace.take();
        if self.remote.is_some() || old.is_empty() {
            return;
        }
        let tunnel = self.last_tunnel.as_ref().map(|t| t.remote.as_str());
        let pick = old
            .iter()
            .position(|r| open.as_deref() == Some(r.id.as_str()))
            .or_else(|| old.iter().position(|r| tunnel == Some(r.id.as_str())))
            .unwrap_or(0);
        let kept = old.swap_remove(pick);
        let kept_endpoint = endpoint(&kept.url);
        for r in &old {
            if let Some(e) = endpoint(&r.url).filter(|e| Some(e) != kept_endpoint.as_ref()) {
                self.known_certs.remove(&e);
            }
        }
        if tunnel.is_some_and(|t| t != kept.id) {
            self.last_tunnel = None;
        }
        self.remote = Some(kept);
    }

    /// Write atomically, readable by the owner only: the file holds API keys.
    // korsai-ignore[stringly-error]: its one caller, `App::save`, passes the message on to be shown as the command's error; nothing tells failures apart
    pub fn save(&self, path: &Path) -> Result<(), String> {
        let err = |e: std::io::Error| vpn_i18n::tr!("saving {}: {e}", path.display());
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(err)?;
        }
        let data = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        let tmp = path.with_extension("json.tmp");
        // korsai-ignore[silent-error]: clears a temp file left by a crashed save; if it can't be removed, `create_private` (`create_new`) below fails and that error is returned
        let _ = std::fs::remove_file(&tmp);
        {
            use std::io::Write;
            let mut file = create_private(&tmp).map_err(err)?;
            file.write_all(&data).map_err(err)?;
            file.sync_all().map_err(err)?;
        }
        std::fs::rename(&tmp, path).map_err(err)
    }

    /// The saved login, if it is `id`.
    pub fn remote(&self, id: &str) -> Option<&RemoteServer> {
        self.remote.as_ref().filter(|r| r.id == id)
    }

    /// Save a login in place of the one saved before: the app is logged in to one server at
    /// a time. A login to the saved account (same URL and account) keeps its id; returns the
    /// id.
    pub fn set_remote(&mut self, remote: RemoteServer) -> String {
        let same = self.remote.as_ref().filter(|r| {
            r.id == remote.id
                || (!remote.account_id.is_empty()
                    && r.account_id == remote.account_id
                    && r.url == remote.url)
        });
        let remote = if let Some(r) = same {
            RemoteServer {
                id: r.id.clone(),
                ..remote
            }
        } else {
            self.drop_remote(endpoint(&remote.url).as_deref());
            remote
        };
        let id = remote.id.clone();
        self.remote = Some(remote);
        id
    }

    /// The server at `old_url` moved to `new_url`: point the login to it there. A name made
    /// from the old address (`admin@<host>`) gets the new one.
    pub fn repoint(&mut self, old_url: &str, new_url: &str) {
        let host = |url: &str| crate::remote::ServerUrl::parse(url).ok().map(|u| u.host);
        let (old_host, new_host) = (host(old_url), host(new_url));
        if let Some(r) = self.remote.as_mut().filter(|r| r.url == old_url) {
            r.url = new_url.to_string();
            if let (Some(old), Some(new)) = (&old_host, &new_host) {
                if let Some(account) = r.name.strip_suffix(&format!("@{old}")) {
                    r.name = format!("{account}@{new}");
                }
            }
        }
    }

    /// Forget the login (returned), the VPN connected through last if it is the login's, and
    /// the certificate of its server.
    pub fn forget_remote(&mut self) -> Option<RemoteServer> {
        self.drop_remote(None)
    }

    /// [`Store::forget_remote`], keeping the certificate of `keep` (`host:port`): the
    /// server of the login saved next.
    fn drop_remote(&mut self, keep: Option<&str>) -> Option<RemoteServer> {
        let gone = self.remote.take()?;
        if self
            .last_tunnel
            .as_ref()
            .is_some_and(|t| t.remote == gone.id)
        {
            self.last_tunnel = None;
        }
        if let Some(e) = endpoint(&gone.url).filter(|e| Some(e.as_str()) != keep) {
            self.known_certs.remove(&e);
        }
        Some(gone)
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
    use vpn_api::AddUserResponse;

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
        store.set_remote(RemoteServer {
            id: "r".into(),
            name: "vpn".into(),
            url: "https://203.0.113.10:8443".into(),
            key: "vpns_x".into(),
            account_id: "a".into(),
        });
        store
            .known_certs
            .insert("203.0.113.10:8443".into(), "SHA256:x".into());
        store.locale = Some("ru".into());
        store.last_tunnel = Some(LastTunnel {
            remote: "r".into(),
            user: "u".into(),
            label: "alice · n1 · xray".into(),
            config: TunnelConfig::Single(AddUserResponse::Xray(
                crate::tunnel::config::tests::xray_user(),
            )),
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

    /// state.json of older versions, whose last VPN had a bare protocol user's config, still
    /// loads; a split routing one is kept as saved.
    #[test]
    fn last_tunnels_load_old_and_new() {
        let xray = AddUserResponse::Xray(crate::tunnel::config::tests::xray_user());
        let old = serde_json::json!({ "last_tunnel": {
            "remote": "r", "user": "u", "label": "alice", "config": xray,
        }});
        let store: Store = serde_json::from_value(old).unwrap();
        let last = store.last_tunnel.unwrap();
        assert_eq!(last.config, TunnelConfig::Single(xray));

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let split = Store {
            last_tunnel: Some(LastTunnel {
                remote: "r".into(),
                user: "lc1".into(),
                label: "Split".into(),
                config: TunnelConfig::Split(crate::tunnel::split::tests::split()),
            }),
            ..Store::default()
        };
        split.save(&path).unwrap();
        assert_eq!(Store::load(&path).unwrap(), split);
    }

    fn login(id: &str, name: &str, url: &str) -> RemoteServer {
        RemoteServer {
            id: id.into(),
            name: name.into(),
            url: url.into(),
            key: format!("vpns_{id}"),
            account_id: id.into(),
        }
    }

    fn tunnel_of(remote: &str) -> LastTunnel {
        LastTunnel {
            remote: remote.into(),
            user: "u".into(),
            label: "alice".into(),
            config: TunnelConfig::Single(AddUserResponse::Xray(
                crate::tunnel::config::tests::xray_user(),
            )),
        }
    }

    #[test]
    fn the_login_follows_a_moved_server() {
        let mut store = Store::default();
        store.set_remote(login(
            "a",
            "admin@203.0.113.10",
            "https://203.0.113.10:8443",
        ));
        store.repoint("https://203.0.113.10:9443", "https://198.51.100.7:8443");
        assert_eq!(
            store.remote.as_ref().unwrap().url,
            "https://203.0.113.10:8443"
        );
        store.repoint("https://203.0.113.10:8443", "https://198.51.100.7:8443");
        let r = store.remote.as_ref().unwrap();
        assert_eq!(
            (r.name.as_str(), r.url.as_str()),
            ("admin@198.51.100.7", "https://198.51.100.7:8443")
        );
    }

    /// One login at a time: another one replaces it, a login to the same account updates it.
    #[test]
    fn one_login_at_a_time() {
        let mut store = Store::default();
        let same_server = |id: &str, account: &str, key: &str| RemoteServer {
            key: key.into(),
            account_id: account.into(),
            ..login(id, "vpn", "https://203.0.113.10:8443")
        };
        assert_eq!(store.set_remote(same_server("a", "acc1", "k1")), "a");
        // Same account again: replaces the key, keeps the id.
        assert_eq!(store.set_remote(same_server("b", "acc1", "k2")), "a");
        assert_eq!(store.remote("a").unwrap().key, "k2");
        store
            .known_certs
            .insert("203.0.113.10:8443".into(), "SHA256:x".into());
        store.last_tunnel = Some(tunnel_of("a"));

        // Another account of the same server: the old login and its VPN go, the certificate
        // stays.
        assert_eq!(store.set_remote(same_server("c", "acc2", "k3")), "c");
        assert!(store.remote("a").is_none());
        assert_eq!(store.last_tunnel, None);
        assert!(store.known_certs.contains_key("203.0.113.10:8443"));

        // Another server: its certificate goes too.
        store.last_tunnel = Some(tunnel_of("c"));
        store.set_remote(login("d", "other", "https://198.51.100.7:8443"));
        assert_eq!(store.last_tunnel, None);
        assert!(store.known_certs.is_empty());

        store
            .known_certs
            .insert("198.51.100.7:8443".into(), "SHA256:y".into());
        store.last_tunnel = Some(tunnel_of("d"));
        assert_eq!(store.forget_remote().unwrap().id, "d");
        assert_eq!(store.remote, None);
        assert_eq!(store.last_tunnel, None);
        assert!(store.known_certs.is_empty());
        assert_eq!(store.forget_remote(), None);
    }

    /// State from versions that kept several logins keeps the one open then, with its
    /// certificate and VPN; the others go.
    #[test]
    fn several_old_logins_become_one() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let json = r#"{"remotes":[
              {"id":"a","name":"a","url":"https://203.0.113.10:8443","key":"vpns_a"},
              {"id":"b","name":"b","url":"https://198.51.100.7:8443","key":"vpns_b"},
              {"id":"c","name":"c","url":"https://203.0.113.10:8443","key":"vpns_c"}],
            "workspace":"c",
            "known_certs":{"203.0.113.10:8443":"SHA256:x","198.51.100.7:8443":"SHA256:y"}}"#;
        std::fs::write(&path, json).unwrap();
        let store = Store::load(&path).unwrap();
        assert_eq!(store.remote.as_ref().unwrap().id, "c");
        assert_eq!(store.known_certs.len(), 1);
        assert!(store.known_certs.contains_key("203.0.113.10:8443"));
        store.save(&path).unwrap();
        let saved = std::fs::read_to_string(&path).unwrap();
        assert!(!saved.contains("vpns_a") && !saved.contains("workspace"));
        assert_eq!(Store::load(&path).unwrap(), store);

        // Logged out then: the one the VPN connected through last, else the first.
        let mut old: Store = serde_json::from_str(
            r#"{"remotes":[{"id":"a","name":"a","url":"https://203.0.113.10:8443","key":"k"},
                {"id":"b","name":"b","url":"https://198.51.100.7:8443","key":"k"}]}"#,
        )
        .unwrap();
        let mut first = old.clone();
        old.last_tunnel = Some(tunnel_of("b"));
        old.keep_one_login();
        assert_eq!(old.remote.as_ref().unwrap().id, "b");
        assert!(old.last_tunnel.is_some());
        first.keep_one_login();
        assert_eq!(first.remote.as_ref().unwrap().id, "a");
    }
}
