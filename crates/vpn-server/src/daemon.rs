//! `vpn-server init` and `vpn-server serve`.

use std::net::SocketAddr;
use std::sync::Arc;

use serde::Serialize;

use crate::config::{DataDir, ServerConfig, Tls};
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
pub fn init(data: &DataDir, options: &InitOptions) -> Result<InitResult, String> {
    let admin = ADMIN_NAME;
    std::fs::create_dir_all(&data.0)
        .map_err(|e| vpn_i18n::tr!("{}: {e}", data.0.display(), e = e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&data.0, std::fs::Permissions::from_mode(0o700));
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
    config.save(&data.config())?;
    if config.tls == Tls::SelfSigned && !data.self_signed_cert().exists() {
        tls::generate_self_signed(
            &options.hosts,
            &data.self_signed_cert(),
            &data.self_signed_key(),
        )?;
    }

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

    let fingerprint = match config.tls_files(data) {
        Some((cert, _)) => Some(tls::fingerprint_of(&cert)?),
        None => None,
    };
    Ok(InitResult {
        admin: admin.to_string(),
        key,
        fingerprint,
        listen: config.listen,
        tls: config.tls != Tls::None,
    })
}

/// Run the server until it is stopped.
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
        Arc::new(RealConnector),
    )?);
    // Servers being created or deleted at a cloud provider when the server last stopped.
    crate::cloud::routes::resume(&server);
    // New releases: looked for every hour, installed at once with auto-update on.
    crate::update::spawn_checks(server.clone());
    // Traffic of protocol users: counted for limits and their usage.
    crate::traffic::spawn(server.clone());

    if let Some(addr) = config.subscription_listen {
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .map_err(|e| vpn_i18n::tr!("listening on {addr}: {e}"))?;
        eprintln!("vpn-server: subscriptions on http://{addr}");
        let app = subscription_router(server.clone());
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
}
