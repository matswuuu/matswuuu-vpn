//! Cloud providers: renting servers, protecting them on their first boot, and keeping their
//! firewall (the provider's network rules and the server's own) in line.
//!
//! A [`CloudProvider`] does what only the provider can: list the machine types it rents out,
//! create and delete a server, report its state and address, apply network rules in front of
//! it, and show its serial console. The rest is the same everywhere: the first-boot script
//! ([`bootstrap`]) sets up the admin user, SSH, the firewall and fail2ban, and reports the SSH
//! host key on the console, so this server can pin it before it ever connects.

pub mod aws;
pub mod bootstrap;
mod cache;
mod clock;
pub mod dns;
pub(crate) mod https;
pub mod oracle;
#[cfg(feature = "server")]
pub mod routes;

use std::time::Duration;

use async_trait::async_trait;
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::keys::ssh_key::LineEnding;
use russh::keys::PrivateKey;
use vpn_i18n::tr;

use crate::api::{
    CloudServer, DnsConfig, FirewallProtocol, FirewallRule, Machine, MachineType, ProviderConfig,
};

/// What a new server should be.
#[derive(Debug, Clone)]
pub struct CreateRequest<'a> {
    /// This server's id for it; providers tag their resources with it.
    pub id: &'a str,
    pub name: &'a str,
    /// Checked by [`validate_machine`].
    pub machine: &'a Machine,
    /// The first-boot script ([`bootstrap::user_data`]).
    pub user_data: &'a str,
    /// Every rule that lets traffic in, SSH included ([`ingress_rules`]).
    pub rules: &'a [FirewallRule],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Phase {
    /// Being created or started.
    Starting,
    Running,
    /// Stopped, or being stopped.
    Stopped,
    /// Terminated, or being terminated, or not found.
    Gone,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstanceState {
    pub phase: Phase,
    pub public_ip: Option<String>,
}

/// One provider account. `data` is what [`create`](Self::create) returned, kept with the
/// server: the provider's ids for what it created.
#[async_trait]
pub trait CloudProvider: Send + Sync {
    /// The machine types new servers can have, cheapest first, with their prices where the
    /// provider publishes them (those without a price last).
    async fn machine_types(&self) -> Result<Vec<MachineType>, String>;

    /// Create the server (and whatever it needs, like its security group) and start it.
    async fn create(&self, request: &CreateRequest<'_>) -> Result<serde_json::Value, String>;

    async fn state(&self, data: &serde_json::Value) -> Result<InstanceState, String>;

    /// The server's serial console output, if the provider shows it. The first-boot script
    /// reports there ([`ConsoleReport`]).
    async fn console(&self, _data: &serde_json::Value) -> Result<Option<String>, String> {
        Ok(None)
    }

    /// Replace the provider's network rules for the server with `rules` (every rule, SSH
    /// included). Only called if [`has_network_rules`] says the provider has them.
    async fn set_rules(
        &self,
        _data: &serde_json::Value,
        _rules: &[FirewallRule],
    ) -> Result<(), String> {
        Ok(())
    }

    /// One step of deleting the server and what was created for it; `true` once all of it is
    /// gone. Called again until then, so each step must be safe to repeat.
    async fn delete(&self, data: &serde_json::Value) -> Result<bool, String>;
}

/// Builds providers from their configs; tests swap in fakes.
pub trait Providers: Send + Sync + 'static {
    fn provider(&self, config: &ProviderConfig) -> Result<Box<dyn CloudProvider>, String>;

    /// The DNS provider of `config`.
    fn dns(&self, config: &DnsConfig) -> Result<Box<dyn dns::DnsProvider>, String> {
        Ok(dns::provider(config))
    }
}

/// The real providers.
pub struct RealProviders;

impl Providers for RealProviders {
    fn provider(&self, config: &ProviderConfig) -> Result<Box<dyn CloudProvider>, String> {
        match config {
            ProviderConfig::Oracle(c) => Ok(Box::new(oracle::Oracle::new(c.clone())?)),
            ProviderConfig::Aws(c) => Ok(Box::new(aws::Aws::new(c.clone()))),
        }
    }
}

/// Check the machine of a new server at the provider of `config`: a name its machine types
/// could have, and the OCPUs and memory exactly where a flexible shape needs them. Whether the
/// provider has it is up to the provider.
// korsai-ignore[stringly-error]: the message goes as is to whoever chose the machine (an HTTP 400 body, the app's form); no caller tells failures apart, as with `validate_config`
pub fn validate_machine(config: &ProviderConfig, machine: &Machine) -> Result<(), String> {
    let name = &machine.name;
    let named = !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
    if !named {
        return Err(tr!("choose a machine type"));
    }
    match config {
        ProviderConfig::Oracle(_) => oracle::validate_machine(machine),
        ProviderConfig::Aws(_) => aws::validate_machine(machine),
    }
}

/// Machine types sorted for choosing: cheapest first (flexible shapes by their default size),
/// those without a price last, by name.
pub(crate) fn sort_machine_types(types: &mut [MachineType]) {
    let cost = |t: &MachineType| {
        t.price
            .as_ref()
            .map_or(f64::INFINITY, |p| p.hourly(t.cpus, t.memory_gb))
    };
    types.sort_by(|a, b| {
        cost(a)
            .total_cmp(&cost(b))
            .then_with(|| a.name.cmp(&b.name))
    });
}

/// Whether the provider of `config` has network rules of its own.
pub fn has_network_rules(config: &ProviderConfig) -> bool {
    match config {
        ProviderConfig::Oracle(_) | ProviderConfig::Aws(_) => true,
    }
}

/// Check a provider config before it is stored.
// korsai-ignore[stringly-error]: the message goes as is to whoever entered the config (an HTTP 400 body from the provider routes, the app's provider form); no caller tells failures apart
pub fn validate_config(config: &ProviderConfig) -> Result<(), String> {
    match config {
        ProviderConfig::Oracle(c) => oracle::validate(c),
        ProviderConfig::Aws(c) => aws::validate(c),
    }
}

/// How long provisioning and deleting wait, and how often they look.
#[derive(Debug, Clone, Copy)]
pub struct Timings {
    /// Between looks at the instance's state.
    pub poll: Duration,
    /// Between looks at the console (capturing it takes a while at some providers).
    pub console_poll: Duration,
    /// For the instance to run and get its address.
    pub boot: Duration,
    /// For the first-boot script to finish, from when the instance runs.
    pub setup: Duration,
    /// For the provider to delete everything.
    pub delete: Duration,
}

impl Default for Timings {
    fn default() -> Self {
        Self {
            poll: Duration::from_secs(10),
            console_poll: Duration::from_secs(30),
            boot: Duration::from_secs(15 * 60),
            setup: Duration::from_secs(25 * 60),
            delete: Duration::from_secs(20 * 60),
        }
    }
}

/// The SSH rule and then `server`'s own rules: everything that may come in.
pub fn ingress_rules(server: &CloudServer) -> Vec<FirewallRule> {
    let mut rules = vec![FirewallRule {
        protocol: FirewallProtocol::Tcp,
        port: server.ssh_port,
        to_port: None,
        sources: server.ssh_sources.clone(),
        description: Some("SSH".into()),
    }];
    rules.extend(server.firewall.iter().cloned());
    rules
}

/// A new ed25519 key pair.
pub struct KeyPair {
    /// OpenSSH format, no passphrase.
    pub private: String,
    /// `ssh-ed25519 AAAA... comment`.
    pub public: String,
}

// korsai-ignore[stringly-error]: the message (an SSH key encoding failure) only ends up shown: an HTTP 500 body through `ApiErr::internal`, or the app's error for renting a server; no caller tells failures apart
pub fn new_ssh_key(comment: &str) -> Result<KeyPair, String> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|e| tr!("the random number generator failed: {e}"))?;
    let mut key = PrivateKey::from(Ed25519Keypair::from_seed(&seed));
    seed.fill(0);
    key.set_comment(comment);
    let private = key
        .to_openssh(LineEnding::LF)
        .map_err(|e| tr!("encoding the SSH key: {e}"))?
        .to_string();
    let public = key
        .public_key()
        .to_openssh()
        .map_err(|e| tr!("encoding the SSH key: {e}"))?;
    Ok(KeyPair { private, public })
}

/// Prefix of the lines the first-boot script writes to the console.
pub const CONSOLE_PREFIX: &str = "vpn-server-bootstrap:";

/// What the first-boot script reported on the console so far.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConsoleReport {
    pub host_key: Option<String>,
    pub done: bool,
    pub failed: Option<String>,
}

impl ConsoleReport {
    /// Read the script's lines out of console output. Consoles mix in other output, may
    /// repeat lines and use `\r\n`; the last report of each kind counts.
    pub fn parse(console: &str) -> Self {
        let mut report = Self::default();
        for line in console.lines() {
            let Some(rest) = line
                .find(CONSOLE_PREFIX)
                .map(|i| line[i + CONSOLE_PREFIX.len()..].trim())
            else {
                continue;
            };
            let (word, arg) = rest.split_once(' ').unwrap_or((rest, ""));
            let arg = arg.trim();
            match word {
                "host-key" if arg.starts_with("SHA256:") && !arg.contains(char::is_whitespace) => {
                    report.host_key = Some(arg.to_string());
                }
                "done" => report.done = true,
                "failed" => report.failed = Some(arg.to_string()),
                _ => {}
            }
        }
        report
    }
}

/// A random SSH port in 20000-60999, away from the well-known and the ephemeral ranges' most
/// scanned parts.
pub fn random_ssh_port() -> u16 {
    let mut b = [0u8; 2];
    // korsai-ignore[silent-error]: getrandom fails only without an OS random source; the port is then 20000, still in range and working, and `new_ssh_key`, which both callers run right after, reports that failure
    let _ = getrandom::fill(&mut b);
    20000 + (u16::from_le_bytes(b) % 41000)
}

/// Valid admin user names: what `useradd` takes everywhere, and not one that is already a
/// system account on the images.
// korsai-ignore[stringly-error]: the message goes as is to whoever chose the user name (an HTTP 400 body from the server routes, the app's form); no caller tells failures apart
pub fn validate_admin_user(user: &str) -> Result<(), String> {
    let ok = !user.is_empty()
        && user.len() <= 32
        && user
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b == b'_')
        && user
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
    if !ok {
        return Err(tr!(
            "user names are lowercase letters, digits, '_' and '-', starting with a letter, at most 32"
        ));
    }
    const RESERVED: [&str; 12] = [
        "root", "daemon", "bin", "sys", "sync", "nobody", "sshd", "ubuntu", "opc", "admin",
        "debian", "ec2-user",
    ];
    if RESERVED.contains(&user) {
        return Err(tr!("{user:?} is a system or image account; pick another"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_openssh() {
        let a = new_ssh_key("me@vpn").unwrap();
        let b = new_ssh_key("me@vpn").unwrap();
        assert_ne!(a.private, b.private);
        assert!(a.private.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));
        assert!(a.public.starts_with("ssh-ed25519 ") && a.public.ends_with(" me@vpn"));
        // russh can log in with it.
        russh::keys::decode_secret_key(&a.private, None).unwrap();
    }

    #[test]
    fn console_reports() {
        let console = "[  OK  ] Started foo\r\n\
            cloud-init[900]: vpn-server-bootstrap: host-key SHA256:abc+/x\r\n\
            noise vpn-server-bootstrap: unknown thing\n";
        let r = ConsoleReport::parse(console);
        assert_eq!(r.host_key.as_deref(), Some("SHA256:abc+/x"));
        assert!(!r.done && r.failed.is_none());
        let r = ConsoleReport::parse(&format!(
            "{console}vpn-server-bootstrap: failed at line 12\nvpn-server-bootstrap: done\n"
        ));
        assert!(r.done);
        assert_eq!(r.failed.as_deref(), Some("at line 12"));
        assert_eq!(
            ConsoleReport::parse("vpn-server-bootstrap: host-key nope").host_key,
            None
        );
    }

    #[test]
    fn admin_users_and_ports() {
        validate_admin_user("vpnadmin").unwrap();
        validate_admin_user("ops_1-a").unwrap();
        for bad in [
            "",
            "root",
            "Admin",
            "1abc",
            "a b",
            "ubuntu",
            &"a".repeat(33),
        ] {
            assert!(validate_admin_user(bad).is_err(), "{bad}");
        }
        for _ in 0..100 {
            assert!((20000..=60999).contains(&random_ssh_port()));
        }
    }
}
