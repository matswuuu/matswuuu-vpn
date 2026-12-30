//! `xray self-steal` / `sing-box self-steal`: VLESS + REALITY + XHTTP that borrows its TLS
//! handshake from the server's own website on its own domain instead of a foreign site.
//!
//! `install` checks that the domain points at the server, sets up the site (nginx on loopback
//! with a certificate for the domain), installs the config and checks the result; `render`
//! prints the config without touching a server; `check` checks an installed setup.

use std::path::PathBuf;

use clap::{Args, Subcommand};
use vpn_api::self_steal::{self, DEFAULT_LOCAL_PORT};
use vpn_api::{CertificateFiles, InstallRequest, ManagerConfig, Protocol, SelfSteal, VpnManager};

use crate::CliResult;

#[derive(Debug, Args)]
pub struct SelfStealArgs {
    #[command(subcommand)]
    command: SelfStealCommand,
}

#[derive(Debug, Subcommand)]
enum SelfStealCommand {
    /// Check the domain points at the server, set up the own site (nginx on 127.0.0.1 with a
    /// certificate for the domain), install the self-steal config and check the result.
    Install(InstallArgs),
    /// Print the settings with the self-steal values filled in, as `install` would install
    /// them (random values such as keys are generated on install). Touches no server.
    Render(RenderArgs),
    /// Check an installed self-steal setup: the config, the site on 127.0.0.1, port 443 as a
    /// visitor without credentials sees it, and that the domain points at the server.
    Check(CheckArgs),
}

#[derive(Debug, Args)]
struct SiteArgs {
    /// The server's own domain, e.g. www.your-domain.net; its A (and AAAA) records must point
    /// at the server. Not an IP address, a wildcard or someone else's site.
    #[arg(long)]
    domain: String,
    /// Port the own site listens on, on 127.0.0.1 only.
    #[arg(long, default_value_t = DEFAULT_LOCAL_PORT, value_name = "PORT")]
    local_port: u16,
    /// Let other REALITY inbounds in the config borrow a foreign site (the self-steal ones are
    /// checked either way).
    #[arg(long)]
    allow_foreign_sni: bool,
}

#[derive(Debug, Args)]
struct RenderArgs {
    #[command(flatten)]
    site: SiteArgs,
    /// Settings with self-steal placeholders ({{SELF_STEAL_REALITY_TARGET}},
    /// {{SELF_STEAL_REALITY_SERVER_NAME}}) [default: the shipped VLESS + REALITY + XHTTP
    /// template, configs/<backend>/vless-reality-xhttp-self-steal.json].
    #[arg(long, value_name = "FILE")]
    settings: Option<PathBuf>,
    /// Upstream DNS servers, comma-separated, as for `install`.
    #[arg(long, value_delimiter = ',', value_name = "SERVERS")]
    dns: Option<Vec<String>>,
}

#[derive(Debug, Args)]
struct InstallArgs {
    #[command(flatten)]
    render: RenderArgs,
    /// Contact address for Let's Encrypt.
    #[arg(long)]
    email: Option<String>,
    /// Directory the site is served from [default: /var/www/DOMAIN]. Files there are kept;
    /// an empty one gets a placeholder page to replace with your own.
    #[arg(long, value_name = "DIR")]
    site_dir: Option<String>,
    /// Certificate (PEM chain) on the server to use instead of one from Let's Encrypt.
    #[arg(long, value_name = "FILE", requires = "key_path")]
    cert_path: Option<String>,
    /// Its private key on the server.
    #[arg(long, value_name = "FILE", requires = "cert_path")]
    key_path: Option<String>,
    /// Don't set up nginx: the site is yours, served on 127.0.0.1:LOCAL_PORT with a
    /// certificate for the domain. It is checked before the config is installed.
    #[arg(long, conflicts_with_all = ["email", "site_dir", "cert_path", "key_path"])]
    external_site: bool,
    /// Don't check that the domain points at this server.
    #[arg(long)]
    skip_dns_check: bool,
}

#[derive(Debug, Args)]
struct CheckArgs {
    #[command(flatten)]
    site: SiteArgs,
    /// Don't check that the domain points at this server.
    #[arg(long)]
    skip_dns_check: bool,
}

impl SiteArgs {
    fn self_steal(&self) -> CliResult<SelfSteal> {
        let mut s = SelfSteal::new(&self.domain).map_err(|e| format!("--domain: {e}"))?;
        s.local_port = self.local_port;
        s.allow_foreign_sni = self.allow_foreign_sni;
        s.validate()?;
        Ok(s)
    }
}

impl InstallArgs {
    fn self_steal(&self) -> CliResult<SelfSteal> {
        let mut s = self.render.site.self_steal()?;
        s.email.clone_from(&self.email);
        s.site_dir.clone_from(&self.site_dir);
        if let (Some(cert), Some(key)) = (&self.cert_path, &self.key_path) {
            s.certificate = Some(CertificateFiles {
                certificate_path: cert.clone(),
                key_path: key.clone(),
            });
        }
        s.validate()?;
        Ok(s)
    }
}

/// The install request of `args`: the settings (or the shipped template) with `s` filled in
/// and checked, and the DNS servers set.
fn request(protocol: Protocol, args: &RenderArgs, s: &SelfSteal) -> CliResult<InstallRequest> {
    let (bytes, source) = if let Some(path) = &args.settings {
        (
            std::fs::read(path).map_err(|e| format!("reading {}: {e}", path.display()))?,
            path.display().to_string(),
        )
    } else {
        let template = match protocol {
            Protocol::Xray => self_steal::XRAY_TEMPLATE,
            Protocol::SingBox => self_steal::SINGBOX_TEMPLATE,
            Protocol::AmneziaWg | Protocol::NaiveProxy => {
                return Err("self-steal is for xray and sing-box".into())
            }
        };
        (
            template.as_bytes().to_vec(),
            "the shipped template".to_string(),
        )
    };
    let mut request =
        InstallRequest::from_json(protocol, &bytes).map_err(|e| format!("{source}: {e}"))?;
    request
        .set_self_steal(s)
        .map_err(|e| format!("{source}: {e}"))?;
    if let Some(dns) = &args.dns {
        request.set_dns(dns).map_err(|e| format!("--dns: {e}"))?;
    }
    Ok(request)
}

fn config_text(request: &InstallRequest) -> CliResult<String> {
    let config = match request {
        InstallRequest::Xray { config } => config.config(),
        InstallRequest::SingBox { config } => config.config(),
        InstallRequest::AmneziaWg { .. } | InstallRequest::NaiveProxy { .. } => {
            return Err("self-steal is for xray and sing-box".into())
        }
    };
    Ok(serde_json::to_string_pretty(config)?)
}

/// Run a self-steal command for `protocol` on the server of `config`.
// korsai-ignore[blocking-in-async]: the one blocking call is `request` reading the local `--settings` file once, before anything else runs on the CLI's runtime; it stays sync for its sync unit tests
pub async fn run(config: ManagerConfig, protocol: Protocol, args: SelfStealArgs) -> CliResult<()> {
    match args.command {
        SelfStealCommand::Render(args) => {
            let s = args.site.self_steal()?;
            println!("{}", config_text(&request(protocol, &args, &s)?)?);
            Ok(())
        }
        SelfStealCommand::Install(args) => install(config, protocol, &args).await,
        SelfStealCommand::Check(args) => {
            let s = args.site.self_steal()?;
            let manager = VpnManager::new(config)?;
            if !args.skip_dns_check {
                eprintln!("{}", manager.check_self_steal_dns(&s).await?);
            }
            for line in manager.check_self_steal(&s, Some(protocol)).await? {
                eprintln!("{line}");
            }
            Ok(())
        }
    }
}

// korsai-ignore[blocking-in-async]: the one blocking call is `request` reading the local `--settings` file once, before anything else runs on the CLI's runtime; it stays sync for its sync unit tests
async fn install(config: ManagerConfig, protocol: Protocol, args: &InstallArgs) -> CliResult<()> {
    let s = args.self_steal()?;
    // Everything that needs no server first: a bad template fails before anything changes.
    let request = request(protocol, &args.render, &s)?;
    let manager = VpnManager::new(config)?;
    if !args.skip_dns_check {
        eprintln!("{}", manager.check_self_steal_dns(&s).await?);
    }
    if !args.external_site {
        for note in manager.install_self_steal_site(&s).await? {
            eprintln!("{note}");
        }
    }
    // The proxy only goes live in front of a site that works.
    for line in manager.check_self_steal(&s, None).await? {
        eprintln!("{line}");
    }
    for note in manager.install(&request).await? {
        eprintln!("{note}");
    }
    eprintln!(
        "{protocol} installed with self-steal REALITY for {}",
        s.domain
    );
    let lines = manager
        .check_self_steal(&s, Some(protocol))
        .await
        .map_err(|e| format!("installed, but the check failed: {e}"))?;
    for line in lines {
        eprintln!("{line}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;

    #[derive(Debug, Parser)]
    struct Cli {
        #[command(flatten)]
        args: SelfStealArgs,
    }

    fn parse(args: &[&str]) -> Result<SelfStealCommand, clap::Error> {
        Cli::try_parse_from(std::iter::once("x").chain(args.iter().copied()))
            .map(|c| c.args.command)
    }

    fn render_args(args: &[&str]) -> RenderArgs {
        match parse(&[&["render"], args].concat()).unwrap() {
            SelfStealCommand::Render(r) => r,
            other => panic!("{other:?}"),
        }
    }

    fn rendered(protocol: Protocol, args: &[&str]) -> CliResult<serde_json::Value> {
        let args = render_args(args);
        let s = args.site.self_steal()?;
        Ok(serde_json::from_str(&config_text(&request(
            protocol, &args, &s,
        )?)?)?)
    }

    #[test]
    fn render_fills_the_shipped_templates() {
        let xray = rendered(Protocol::Xray, &["--domain", "Home.Owner-Site.net"]).unwrap();
        let reality = &xray["inbounds"][0]["streamSettings"]["realitySettings"];
        assert_eq!(reality["target"], "127.0.0.1:8443");
        assert_eq!(reality["serverNames"][0], "home.owner-site.net");
        assert_eq!(xray["inbounds"][0]["streamSettings"]["network"], "xhttp");

        let sb = rendered(
            Protocol::SingBox,
            &[
                "--domain",
                "home.owner-site.net",
                "--local-port",
                "9443",
                "--dns",
                "1.1.1.1",
            ],
        )
        .unwrap();
        assert_eq!(
            sb["inbounds"][0]["tls"]["server_name"],
            "home.owner-site.net"
        );
        assert_eq!(
            sb["inbounds"][0]["tls"]["reality"]["handshake"]["server_port"],
            9443
        );
        assert!(sb.get("dns").is_some());
    }

    #[test]
    fn render_refuses_foreign_or_bad_domains_and_templates() {
        for domain in [
            "dl.google.com",
            "203.0.113.7",
            "*.owner-site.net",
            "localhost",
        ] {
            let err = rendered(Protocol::Xray, &["--domain", domain]).unwrap_err();
            assert!(err.to_string().contains("--domain"), "{domain}: {err}");
        }
        assert!(rendered(
            Protocol::Xray,
            &["--domain", "a.owner-site.net", "--local-port", "443"]
        )
        .is_err());

        // A template that still borrows a foreign site, unless allowed.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mixed.json");
        let mut mixed: serde_json::Value = serde_json::from_str(self_steal::XRAY_TEMPLATE).unwrap();
        let mut legacy = mixed["inbounds"][0].clone();
        legacy["tag"] = "legacy".into();
        legacy["port"] = 8444.into();
        legacy["streamSettings"]["realitySettings"]["target"] = "dl.google.com:443".into();
        legacy["streamSettings"]["realitySettings"]["serverNames"] =
            serde_json::json!(["dl.google.com"]);
        mixed["inbounds"].as_array_mut().unwrap().push(legacy);
        std::fs::write(&path, mixed.to_string()).unwrap();
        let file = path.to_str().unwrap();
        let err = rendered(
            Protocol::Xray,
            &["--domain", "a.owner-site.net", "--settings", file],
        )
        .unwrap_err();
        assert!(err.to_string().contains("dl.google.com:443"), "{err}");
        rendered(
            Protocol::Xray,
            &[
                "--domain",
                "a.owner-site.net",
                "--settings",
                file,
                "--allow-foreign-sni",
            ],
        )
        .unwrap();
        // A template without self-steal inbounds.
        let plain = dir.path().join("plain.json");
        std::fs::write(
            &plain,
            include_str!("../../../configs/xray/vless-reality-xhttp.json"),
        )
        .unwrap();
        assert!(rendered(
            Protocol::Xray,
            &[
                "--domain",
                "a.owner-site.net",
                "--settings",
                plain.to_str().unwrap()
            ]
        )
        .is_err());
    }

    #[test]
    fn install_flags() {
        let install = |args: &[&str]| match parse(
            &[&["install", "--domain", "a.owner-site.net"], args].concat(),
        ) {
            Ok(SelfStealCommand::Install(i)) => Ok(i),
            Ok(other) => panic!("{other:?}"),
            Err(e) => Err(e),
        };
        let i = install(&[
            "--email",
            "me@owner-site.net",
            "--cert-path",
            "/etc/ssl/a.pem",
            "--key-path",
            "/etc/ssl/a.key",
        ])
        .unwrap();
        let s = i.self_steal().unwrap();
        assert_eq!(s.email.as_deref(), Some("me@owner-site.net"));
        assert_eq!(s.certificate.unwrap().key_path, "/etc/ssl/a.key");
        assert!(install(&["--cert-path", "/etc/ssl/a.pem"]).is_err());
        assert!(install(&["--external-site", "--email", "me@owner-site.net"]).is_err());
        assert!(install(&["--site-dir", "relative"])
            .unwrap()
            .self_steal()
            .is_err());
        assert!(parse(&["check"]).is_err(), "--domain is required");
    }
}
