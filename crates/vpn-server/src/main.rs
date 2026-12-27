use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use vpn_server::config::{DataDir, ServerConfig, DEFAULT_DATA_DIR};
use vpn_server::daemon::{self, InitOptions};
use vpn_server::tls;

#[derive(Debug, Parser)]
#[command(
    name = "vpn-server",
    version,
    about = "Manage VPN nodes, their protocols and users for several accounts"
)]
struct Cli {
    /// Where the config, state and TLS certificate live.
    #[arg(long, global = true, env = "VPN_SERVER_DATA_DIR", default_value = DEFAULT_DATA_DIR)]
    data_dir: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Create the config, a self-signed certificate and the first admin account, and print
    /// the admin's API key. Safe to run again; stop the service first.
    Init {
        /// Address to listen on [default: 0.0.0.0:8443].
        #[arg(long)]
        listen: Option<SocketAddr>,
        /// The server's address, for the self-signed certificate (repeatable).
        #[arg(long = "host")]
        hosts: Vec<String>,
        /// Base URL clients reach the server at; used in subscription URLs.
        #[arg(long)]
        public_url: Option<String>,
        /// Also serve subscriptions over plain HTTP here (VPN apps reject self-signed
        /// certificates).
        #[arg(long)]
        subscription_listen: Option<SocketAddr>,
        /// Get a certificate for this domain or public IP address from Let's Encrypt and renew
        /// it automatically (repeatable). The domain must point at the server, and port 80 must
        /// reach it. VPN apps only fetch subscriptions from a server with such a certificate.
        #[arg(long = "acme-domain", value_name = "DOMAIN|IP")]
        acme_domains: Vec<String>,
        /// Contact address for Let's Encrypt.
        #[arg(long, value_name = "EMAIL", requires = "acme_domains")]
        acme_email: Option<String>,
        /// Issue a new key for the admin account on an initialized server (the old key
        /// stops working). Also creates the account if missing.
        #[arg(long)]
        new_admin_key: bool,
        /// Print the result as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Run the server.
    Serve,
    /// Print the TLS certificate's fingerprint, to compare with what a client shows.
    Fingerprint,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let data = DataDir(cli.data_dir);
    let result = match cli.command {
        Command::Init {
            listen,
            hosts,
            public_url,
            subscription_listen,
            acme_domains,
            acme_email,
            new_admin_key,
            json,
        } => {
            let options = InitOptions {
                listen,
                hosts,
                public_url,
                subscription_listen,
                acme_domains,
                acme_email,
                new_admin_key,
            };
            daemon::init(&data, &options).map(|r| {
                if json {
                    println!("{}", serde_json::to_string_pretty(&r).unwrap());
                    return;
                }
                let scheme = if r.tls { "https" } else { "http" };
                println!(
                    "{}",
                    vpn_i18n::tr!(
                        "listening on: {url}",
                        url = format!("{scheme}://{}", r.listen)
                    )
                );
                if let Some(fp) = &r.fingerprint {
                    println!("{}", vpn_i18n::tr!("certificate:  {fp}"));
                }
                match &r.key {
                    Some(key) => println!(
                        "{}",
                        vpn_i18n::tr!(
                            "admin {admin:?} key: {key}\n(shown once; keep it)",
                            admin = r.admin,
                        )
                    ),
                    None => {
                        println!(
                            "{}",
                            vpn_i18n::tr!(
                                "already initialized; pass --new-admin-key for a new admin key"
                            )
                        );
                    }
                }
            })
        }
        Command::Serve => tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|e| e.to_string())
            .and_then(|rt| rt.block_on(daemon::serve(data))),
        Command::Fingerprint => ServerConfig::load(&data.config())
            .and_then(|c| c.ok_or_else(|| vpn_i18n::tr!("not initialized: run `vpn-server init`")))
            .and_then(|c| {
                let (cert, _) = c
                    .tls_files(&data)
                    .ok_or_else(|| vpn_i18n::tr!("TLS is off"))?;
                tls::fingerprint_of(&cert)
            })
            .map(|fp| println!("{fp}")),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("vpn-server: {e}");
            ExitCode::FAILURE
        }
    }
}
