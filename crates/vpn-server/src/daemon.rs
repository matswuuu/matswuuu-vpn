//! `vpn-server init` and `vpn-server serve`.

use std::net::SocketAddr;
use std::sync::Arc;

use serde::Serialize;

use crate::acme;
use crate::config::{AcmeConfig, DataDir, ServerConfig, Tls};
use crate::http::{router, subscription_router, Server};
use crate::nodes::RealConnector;
use crate::secrets;
use crate::state::{trimmed, AccountRecord, State};
use crate::tls;

/// Name of the admin account `init` creates (or issues a key to).
pub const ADMIN_NAME: &str = "admin";

#[derive(Debug, Clone, Default)]
pub struct InitOptions {
    pub listen: Option<SocketAddr>,
    /// Names the self-signed certificate is for (the server's address).
    pub hosts: Vec<String>,
    pub public_url: Option<String>,
    pub subscription_listen: Option<SocketAddr>,
    /// Get a certificate for these domains from Let's Encrypt (`tls: acme`).
    pub acme_domains: Vec<String>,
    /// Contact address for Let's Encrypt.
    pub acme_email: Option<String>,
    /// Issue a new key for the [`ADMIN_NAME`] account on an initialized server.
    pub new_admin_key: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct InitResult {
    pub admin: String,
    /// The admin's new key; `None` if the server was initialized already and no new key was
    /// asked for.
    pub key: Option<String>,
    /// Fingerprint of the TLS certificate, for clients to pin.
    pub fingerprint: Option<String>,
    pub listen: SocketAddr,
    pub tls: bool,
}

/// Set up the data directory: config, self-signed certificate and the first admin. Safe to
/// run again: existing settings stay unless given, and keys only change when asked.
// korsai-ignore[stringly-error]: `vpn-server init` prints the message and exits with failure; the only other callers, the app's tests, unwrap it; no caller tells failures apart
pub fn init(data: &DataDir, options: &InitOptions) -> Result<InitResult, String> {
    let admin = ADMIN_NAME;
    std::fs::create_dir_all(&data.0)
        .map_err(|e| vpn_i18n::tr!("{}: {e}", data.0.display(), e = e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = std::fs::set_permissions(&data.0, std::fs::Permissions::from_mode(0o700)) {
            eprintln!("vpn-server: making {} private: {e}", data.0.display());
        }
    }

    let mut config = ServerConfig::load(&data.config())?.unwrap_or_default();
    if let Some(listen) = options.listen {
        config.listen = listen;
    }
    if let Some(url) = &options.public_url {
        config.public_url = trimmed(Some(url.as_str())).map(str::to_string);
    }
    if let Some(addr) = options.subscription_listen {
        config.subscription_listen = Some(addr);
    }
    if !options.acme_domains.is_empty() {
        let domains = options
            .acme_domains
            .iter()
            .map(String::as_str)
            .map(acme_name)
            .collect();
        let email = trimmed(options.acme_email.as_deref()).map(str::to_string);
        // Settings only the config file sets (another CA, the challenge port) stay.
        config.tls = Tls::Acme(match config.tls {
            Tls::Acme(acme) => AcmeConfig {
                domains,
                email: email.or(acme.email),
                ..acme
            },
            _ => AcmeConfig::new(domains, email),
        });
    } else if options.acme_email.is_some() {
        return Err(vpn_i18n::tr!("--acme-email needs --acme-domain"));
    }
    if let Tls::Acme(acme) = &config.tls {
        acme.check()?;
    }
    config.save(&data.config())?;
    ensure_self_signed(data, &config, &options.hosts)?;

    let mut state = State::load(&data.state())?;
    let key = if state.accounts.is_empty() || options.new_admin_key {
        let key = if let Some(account) = state.accounts.iter_mut().find(|a| a.name == admin) {
            let key = secrets::new_key();
            account.admin = true;
            account.key_hash = secrets::hash_key(&key);
            key
        } else {
            let (account, key) = AccountRecord::new(admin, true, Vec::new());
            state.accounts.push(account);
            key
        };
        state.save(&data.state())?;
        Some(key)
    } else {
        None
    };

    // A CA's certificate needs no pinning (and changes with each renewal); the self-signed
    // one served until the CA issues one does.
    let fingerprint = match (&config.tls, config.tls_files(data)) {
        (_, None) => None,
        (Tls::Acme(_), _) if data.acme_cert().exists() => None,
        (_, Some((cert, _))) => Some(tls::fingerprint_of(&cert)?),
    };
    Ok(InitResult {
        admin: admin.to_string(),
        key,
        fingerprint,
        listen: config.listen,
        tls: config.tls != Tls::None,
    })
}

/// A domain in lower case, or an IP address in its canonical form, without IPv6 brackets.
fn acme_name(name: &str) -> String {
    let bare = vpn_api::bare_host(name.trim());
    bare.parse::<std::net::IpAddr>()
        .map_or_else(|_| bare.to_ascii_lowercase(), |ip| ip.to_string())
}

/// The self-signed certificate, if TLS needs it and it is missing: with `self-signed`, and
/// with `acme` until the CA has issued one (for the domains and `hosts`).
fn ensure_self_signed(
    data: &DataDir,
    config: &ServerConfig,
    hosts: &[String],
) -> Result<(), String> {
    let hosts: Vec<String> = match &config.tls {
        Tls::SelfSigned => hosts.to_vec(),
        Tls::Acme(acme) if !data.acme_cert().exists() => {
            acme.domains.iter().chain(hosts).cloned().collect()
        }
        _ => return Ok(()),
    };
    if data.self_signed_cert().exists() {
        return Ok(());
    }
    tls::generate_self_signed(&hosts, &data.self_signed_cert(), &data.self_signed_key())
}

/// Run the server until it is stopped.
// korsai-ignore[blocking-in-async]: the reported calls stat the ACME certificate and key in the local data directory (`tls_files`), once at startup before anything is served
// korsai-ignore[stringly-error]: `vpn-server serve` prints the message and exits with failure (the app's tests only spawn it); no caller tells failures apart
pub async fn serve(data: DataDir) -> Result<(), String> {
    let config_path = data.config();
    let config = ServerConfig::load(&config_path)?.ok_or_else(|| {
        vpn_i18n::tr!(
            "{} not found: run `vpn-server init` first",
            config_path.display()
        )
    })?;
    let _ = rustls::crypto::ring::default_provider().install_default();
    let server = Arc::new(Server::new(
        data.state(),
        config.public_url.clone(),
        Box::new(RealConnector),
    )?);
    // Servers being created or deleted at a cloud provider when the server last stopped.
    crate::cloud::routes::resume(&server);
    // New releases: looked for every hour, installed at once with auto-update on.
    crate::update::spawn_checks(server.clone());
    // Traffic of protocol users: counted for limits and their usage.
    crate::traffic::spawn(server.clone());
    // The block lists: kept up to date for block checks.
    crate::blockcheck::spawn(server.clone());
    // Pools: their addresses checked when due, blocked servers replaced.
    crate::pool::spawn(server.clone());

    let acme = match &config.tls {
        Tls::Acme(acme) => {
            acme.check()?;
            ensure_self_signed(&data, &config, &[])?;
            Some(acme.clone())
        }
        _ => None,
    };
    let challenges = acme::Challenges::default();

    if let Some(addr) = config.subscription_listen {
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .map_err(|e| vpn_i18n::tr!("listening on {addr}: {e}"))?;
        eprintln!("vpn-server: subscriptions on http://{addr}");
        let mut app = subscription_router(server.clone());
        if acme.is_some() {
            app = app.merge(acme::routes(challenges.clone()));
        }
        tokio::spawn(async move {
            if let Err(e) = axum::serve(listener, app).await {
                eprintln!("vpn-server: subscription listener failed: {e}");
            }
        });
    }

    let app = router(server);
    let addr = config.listen;
    if let Some((cert, key)) = config.tls_files(&data) {
        let tls = axum_server::tls_rustls::RustlsConfig::from_pem_file(&cert, &key)
            .await
            .map_err(|e| {
                vpn_i18n::tr!("loading {} / {}: {e}", cert.display(), key.display(), e = e)
            })?;
        if let Some(acme) = acme {
            // The subscription listener answers challenges if it is where the CA connects.
            let listen = (config.subscription_listen != Some(acme.challenge_listen))
                .then_some(acme.challenge_listen);
            acme::spawn(data.clone(), acme, challenges, listen, tls.clone());
        }
        eprintln!(
            "vpn-server {}: listening on https://{addr}",
            env!("CARGO_PKG_VERSION")
        );
        axum_server::bind_rustls(addr, tls)
            .serve(app.into_make_service())
            .await
            .map_err(|e| vpn_i18n::tr!("serving on {addr}: {e}"))
    } else {
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .map_err(|e| vpn_i18n::tr!("listening on {addr}: {e}"))?;
        eprintln!(
            "vpn-server {}: listening on http://{addr} (no TLS)",
            env!("CARGO_PKG_VERSION")
        );
        axum::serve(listener, app)
            .await
            .map_err(|e| vpn_i18n::tr!("serving on {addr}: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_is_rerunnable() {
        let dir = tempfile::tempdir().unwrap();
        let data = DataDir(dir.path().join("data"));
        let options = InitOptions {
            hosts: vec!["203.0.113.10".into()],
            ..Default::default()
        };
        let first = init(&data, &options).unwrap();
        let key = first.key.clone().unwrap();
        let fp = first.fingerprint.clone().unwrap();
        assert!(first.tls);

        // Again: same certificate, no new key.
        let again = init(&data, &options).unwrap();
        assert_eq!(again.key, None);
        assert_eq!(again.fingerprint.as_deref(), Some(fp.as_str()));
        let state = State::load(&data.state()).unwrap();
        assert_eq!(state.account_by_key(&key).unwrap().name, "admin");

        // A new key replaces the old one.
        let rotated = init(
            &data,
            &InitOptions {
                new_admin_key: true,
                listen: Some("127.0.0.1:9443".parse().unwrap()),
                ..options
            },
        )
        .unwrap();
        let state = State::load(&data.state()).unwrap();
        assert!(state.account_by_key(&key).is_none());
        assert!(state.account_by_key(&rotated.key.unwrap()).is_some());
        assert_eq!(state.accounts.len(), 1);
        assert_eq!(rotated.listen.port(), 9443);
    }

    #[test]
    fn init_with_acme() {
        let dir = tempfile::tempdir().unwrap();
        let data = DataDir(dir.path().join("data"));
        let options = InitOptions {
            acme_domains: vec![" VPN.example.com ".into()],
            acme_email: Some("ops@example.com".into()),
            ..Default::default()
        };
        let first = init(&data, &options).unwrap();
        assert!(first.tls);
        // The self-signed certificate is served until the CA's comes: clients pin it.
        assert_eq!(
            first.fingerprint,
            Some(tls::fingerprint_of(&data.self_signed_cert()).unwrap())
        );
        let config = ServerConfig::load(&data.config()).unwrap().unwrap();
        let Tls::Acme(acme) = &config.tls else {
            panic!("{:?}", config.tls)
        };
        assert_eq!(acme.domains, ["vpn.example.com"]);
        assert_eq!(acme.email.as_deref(), Some("ops@example.com"));
        // Served until the CA's certificate comes.
        assert!(data.self_signed_cert().exists());
        assert_eq!(config.tls_files(&data).unwrap().0, data.self_signed_cert());

        // Settings only the config file has stay; the email too unless given.
        let mut config = config;
        if let Tls::Acme(acme) = &mut config.tls {
            acme.directory = Some("https://acme.example.com/dir".into());
        }
        config.save(&data.config()).unwrap();
        init(
            &data,
            &InitOptions {
                acme_domains: vec!["vpn.example.com".into(), "b.example.com".into()],
                ..Default::default()
            },
        )
        .unwrap();
        let config = ServerConfig::load(&data.config()).unwrap().unwrap();
        let Tls::Acme(acme) = &config.tls else {
            panic!("{:?}", config.tls)
        };
        assert_eq!(acme.domains, ["vpn.example.com", "b.example.com"]);
        assert_eq!(acme.email.as_deref(), Some("ops@example.com"));
        assert_eq!(acme.directory_url(), "https://acme.example.com/dir");

        // Once the CA's certificate is there, nothing is to be pinned.
        std::fs::create_dir_all(data.acme_cert().parent().unwrap()).unwrap();
        std::fs::copy(data.self_signed_cert(), data.acme_cert()).unwrap();
        std::fs::copy(data.self_signed_key(), data.acme_key()).unwrap();
        assert_eq!(
            init(&data, &InitOptions::default()).unwrap().fingerprint,
            None
        );

        let bad = InitOptions {
            acme_domains: vec!["10.0.0.1".into()],
            ..Default::default()
        };
        assert!(init(&data, &bad).is_err());
    }

    #[test]
    fn init_with_acme_for_an_ip_address() {
        let dir = tempfile::tempdir().unwrap();
        let data = DataDir(dir.path().join("data"));
        let first = init(
            &data,
            &InitOptions {
                hosts: vec!["2001:DB8::1".into()],
                acme_domains: vec!["[2001:DB8:0::1]".into()],
                ..Default::default()
            },
        )
        .unwrap();
        assert!(first.fingerprint.is_some());
        let config = ServerConfig::load(&data.config()).unwrap().unwrap();
        let Tls::Acme(acme) = &config.tls else {
            panic!("{:?}", config.tls)
        };
        assert_eq!(acme.domains, ["2001:db8::1"]);
        assert_eq!(acme.profile(), Some(crate::config::SHORTLIVED_PROFILE));
    }
}
