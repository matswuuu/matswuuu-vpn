//! What runs on a new server: the first-boot script that protects it, the server's own
//! firewall (nftables), and the checks this server runs over SSH afterwards.
//!
//! The script targets Debian and Ubuntu (the default images); on RHEL-like systems it does
//! the same with `dnf` and EPEL's fail2ban, as far as they allow.

use std::fmt::Write;

use crate::api::{parse_cidr, FirewallRule};
use crate::cloud::CONSOLE_PREFIX;

/// Where the server's own firewall rules live on the server.
pub const FIREWALL_FILE: &str = "/etc/vpn-server/firewall.nft";
/// The nftables table they make up.
pub const FIREWALL_TABLE: &str = "vpn_server";
/// Written when the first-boot script has finished.
pub const DONE_FILE: &str = "/var/lib/vpn-server-bootstrap/done";

/// `s` in single quotes for `sh`.
fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// A description as an nftables comment line: printable ASCII only.
fn comment(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_graphic() || c == ' ' {
                c
            } else {
                '?'
            }
        })
        .collect()
}

/// The server's own firewall: an nftables table that drops everything coming in except
/// replies, loopback, the ICMP that keeps networking working, DHCP replies, and `rules`.
/// Loading it replaces the previous version atomically. Outgoing and forwarded traffic is
/// left alone (VPN servers forward their clients' traffic).
pub fn nft_ruleset(rules: &[FirewallRule]) -> String {
    let mut out = String::new();
    let t = FIREWALL_TABLE;
    let _ = write!(
        out,
        "#!/usr/sbin/nft -f\n\
         # Managed by vpn-server: it replaces this file when the server's firewall changes.\n\
         table inet {t}\n\
         delete table inet {t}\n\
         table inet {t} {{\n\
         \tchain input {{\n\
         \t\ttype filter hook input priority 0; policy drop;\n\
         \t\tct state established,related accept\n\
         \t\tct state invalid drop\n\
         \t\tiif \"lo\" accept\n\
         \t\tmeta l4proto icmp icmp type {{ destination-unreachable, time-exceeded, parameter-problem }} accept\n\
         \t\tmeta l4proto ipv6-icmp icmpv6 type {{ destination-unreachable, packet-too-big, time-exceeded, parameter-problem, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert }} accept\n\
         \t\tudp sport 67 udp dport 68 accept\n\
         \t\tudp sport 547 udp dport 546 accept\n"
    );
    for rule in rules {
        if let Some(d) = &rule.description {
            let _ = writeln!(out, "\t\t# {}", comment(d));
        }
        let (from, to) = rule.ports();
        let ports = if from == to {
            from.to_string()
        } else {
            format!("{from}-{to}")
        };
        let proto = rule.protocol.name();
        if rule.sources.is_empty() {
            let _ = writeln!(out, "\t\t{proto} dport {ports} accept");
            continue;
        }
        let (mut v4, mut v6) = (Vec::new(), Vec::new());
        for (addr, prefix) in rule.sources.iter().filter_map(|s| parse_cidr(s)) {
            let net = format!("{addr}/{prefix}");
            if addr.is_ipv4() {
                v4.push(net);
            } else {
                v6.push(net);
            }
        }
        for (family, nets) in [("ip", v4), ("ip6", v6)] {
            if !nets.is_empty() {
                let _ = writeln!(
                    out,
                    "\t\t{family} saddr {{ {} }} {proto} dport {ports} accept",
                    nets.join(", ")
                );
            }
        }
    }
    out.push_str("\t}\n}\n");
    out
}

/// What the first-boot script sets up.
#[derive(Debug, Clone)]
pub struct Bootstrap<'a> {
    pub user: &'a str,
    pub ssh_port: u16,
    /// OpenSSH public key lines for the user's `authorized_keys`.
    pub authorized_keys: &'a [String],
    /// Every rule that lets traffic in, SSH included.
    pub rules: &'a [FirewallRule],
}

/// The first-boot script (cloud-init runs user data that starts with `#!` once, as root).
///
/// It reports on the console, as `vpn-server-bootstrap: ...` lines: first the SSH host key's
/// fingerprint, then `done`, or `failed ...` if a step failed.
pub fn user_data(b: &Bootstrap<'_>) -> String {
    let keys = b.authorized_keys.join("\n");
    let mut script = String::new();
    let _ = write!(
        script,
        r#"#!/bin/bash
# First-boot setup by vpn-server: an admin user that logs in with SSH keys only, SSH on its
# own port without root logins or passwords, a firewall that drops whatever it doesn't list,
# and fail2ban.
set -euo pipefail
exec >>/var/log/vpn-server-bootstrap.log 2>&1
say() {{ echo "{prefix} $*"; echo "{prefix} $*" >/dev/console 2>/dev/null || true; }}
trap 'say "failed at line $LINENO"' ERR
export DEBIAN_FRONTEND=noninteractive PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

ADMIN_USER={user}
SSH_PORT={port}

# The host key this server pins before it connects (sshd below offers only this one).
[ -f /etc/ssh/ssh_host_ed25519_key ] || ssh-keygen -q -t ed25519 -N '' -f /etc/ssh/ssh_host_ed25519_key
say "host-key $(ssh-keygen -l -E sha256 -f /etc/ssh/ssh_host_ed25519_key.pub | awk '{{print $2}}')"

# ---- packages
if command -v apt-get >/dev/null 2>&1; then
  for i in 1 2 3 4 5 6; do
    apt-get -o DPkg::Lock::Timeout=600 update &&
      apt-get -o DPkg::Lock::Timeout=600 install -y nftables fail2ban python3-systemd && break
    if [ "$i" = 6 ]; then say "failed installing nftables and fail2ban"; exit 1; fi
    sleep 20
  done
elif command -v dnf >/dev/null 2>&1; then
  dnf install -y nftables
  dnf install -y fail2ban || {{
    dnf install -y "oracle-epel-release-el$(rpm -E %rhel)" || dnf install -y epel-release
    dnf install -y fail2ban
  }}
else
  say "failed: no apt-get or dnf"; exit 1
fi

# ---- the admin user: no password (keys only), sudo without one
id -u "$ADMIN_USER" >/dev/null 2>&1 || useradd --create-home --shell /bin/bash "$ADMIN_USER"
usermod -p '*' "$ADMIN_USER"
if getent group sudo >/dev/null; then usermod -aG sudo "$ADMIN_USER"; else usermod -aG wheel "$ADMIN_USER"; fi
printf '%s ALL=(ALL) NOPASSWD:ALL\n' "$ADMIN_USER" >/etc/sudoers.d/90-vpn-server
chmod 0440 /etc/sudoers.d/90-vpn-server
visudo -cf /etc/sudoers.d/90-vpn-server
HOME_DIR=$(getent passwd "$ADMIN_USER" | cut -d: -f6)
GROUP=$(id -gn "$ADMIN_USER")
install -d -m 700 -o "$ADMIN_USER" -g "$GROUP" "$HOME_DIR/.ssh"
cat >"$HOME_DIR/.ssh/authorized_keys" <<'VPN_SERVER_KEYS'
{keys}
VPN_SERVER_KEYS
chown "$ADMIN_USER:$GROUP" "$HOME_DIR/.ssh/authorized_keys"
chmod 600 "$HOME_DIR/.ssh/authorized_keys"

# ---- root: no password, no keys
passwd -l root
rm -f /root/.ssh/authorized_keys

# ---- firewall
# Other firewalls would drop what this one lets in. Oracle's Ubuntu images reject all but
# port 22 in iptables' INPUT chain, and all forwarding (which AmneziaWG needs): let those
# chains accept instead, and keep their other rules (like the ones guarding instance services).
for unit in ufw firewalld nftables; do systemctl disable --now "$unit" 2>/dev/null || true; done
for t in iptables ip6tables; do
  for chain in INPUT FORWARD; do
    if command -v "$t" >/dev/null 2>&1 && "$t" -S "$chain" >/dev/null 2>&1; then
      "$t" -C "$chain" -m comment --comment vpn-server -j ACCEPT 2>/dev/null ||
        "$t" -I "$chain" 1 -m comment --comment vpn-server -j ACCEPT
    fi
  done
done
if command -v netfilter-persistent >/dev/null 2>&1; then netfilter-persistent save; fi
install -d -m 700 /etc/vpn-server
cat >{fw_file} <<'VPN_SERVER_FIREWALL'
{ruleset}VPN_SERVER_FIREWALL
nft -c -f {fw_file}
nft -f {fw_file}
cat >/etc/systemd/system/vpn-server-firewall.service <<VPN_SERVER_UNIT
[Unit]
Description=Firewall managed by vpn-server
DefaultDependencies=no
Wants=network-pre.target
Before=network-pre.target shutdown.target
After=netfilter-persistent.service
Conflicts=shutdown.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$(command -v nft) -f {fw_file}

[Install]
WantedBy=sysinit.target
VPN_SERVER_UNIT
systemctl daemon-reload
systemctl enable vpn-server-firewall.service

# ---- SSH: its own port, keys only, the admin user only
CONF=/etc/ssh/sshd_config
sed -i -E 's/^[[:space:]]*(Port|ListenAddress)[[:space:]]/# &/I' "$CONF"
for f in /etc/ssh/sshd_config.d/*.conf; do
  if [ -f "$f" ]; then sed -i -E 's/^[[:space:]]*(Port|ListenAddress)[[:space:]]/# &/I' "$f"; fi
done
grep -qiE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/\*\.conf' "$CONF" ||
  sed -i '1i Include /etc/ssh/sshd_config.d/*.conf' "$CONF"
mkdir -p /etc/ssh/sshd_config.d
# Missing until sshd first runs when it is socket-activated; `sshd -t` needs it.
install -d -m 755 /run/sshd
# sshd takes the first value it reads, so this file goes first.
cat >/etc/ssh/sshd_config.d/00-vpn-server.conf <<VPN_SERVER_SSHD
# Set up by vpn-server.
Port $SSH_PORT
HostKey /etc/ssh/ssh_host_ed25519_key
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
PubkeyAuthentication yes
AuthenticationMethods publickey
AllowUsers $ADMIN_USER
MaxAuthTries 3
LoginGraceTime 30
X11Forwarding no
VPN_SERVER_SSHD
sshd -t
if command -v semanage >/dev/null 2>&1; then
  semanage port -a -t ssh_port_t -p tcp "$SSH_PORT" 2>/dev/null || semanage port -m -t ssh_port_t -p tcp "$SSH_PORT"
fi
# Ubuntu 22.10+ starts sshd from ssh.socket, which ignores Port.
systemctl disable --now ssh.socket 2>/dev/null || true
rm -f /etc/systemd/system/ssh.service.d/00-socket.conf /etc/systemd/system/ssh.socket.d/addresses.conf
systemctl daemon-reload
if systemctl cat ssh.service >/dev/null 2>&1; then SSHD=ssh; else SSHD=sshd; fi
systemctl enable "$SSHD"
systemctl restart "$SSHD"

# ---- fail2ban
F2B_BACKEND=auto
if python3 -c 'import systemd.journal' 2>/dev/null; then F2B_BACKEND=systemd; fi
cat >/etc/fail2ban/jail.d/vpn-server.local <<VPN_SERVER_F2B
# Set up by vpn-server.
[DEFAULT]
banaction = nftables-multiport
banaction_allports = nftables-allports
bantime = 1h
bantime.increment = true
bantime.maxtime = 1w
findtime = 10m
maxretry = 5
ignoreip = 127.0.0.1/8 ::1

[sshd]
enabled = true
port = $SSH_PORT
backend = $F2B_BACKEND
VPN_SERVER_F2B
systemctl enable fail2ban
systemctl restart fail2ban

install -d -m 755 "$(dirname {done_file})"
date -u >{done_file}
say "done"
"#,
        prefix = CONSOLE_PREFIX,
        user = sh_quote(b.user),
        port = b.ssh_port,
        keys = keys,
        fw_file = FIREWALL_FILE,
        ruleset = nft_ruleset(b.rules),
        done_file = DONE_FILE,
    );
    script
}

/// Checks, over SSH as the admin user with sudo, that the first-boot script finished and the
/// protection is in place. Prints what is wrong and fails if anything is.
pub fn verify_script(user: &str, ssh_port: u16) -> String {
    // `user` passed `validate_admin_user`: lowercase letters, digits, '_' and '-'.
    format!(
        r#"set -u
fail() {{ echo "$*"; exit 1; }}
[ -f {DONE_FILE} ] || fail "the first-boot setup has not finished (see /var/log/vpn-server-bootstrap.log)"
cfg=$(sshd -T 2>&1) || fail "sshd -T: $cfg"
for want in "port {ssh_port}" "permitrootlogin no" "passwordauthentication no" "kbdinteractiveauthentication no" "pubkeyauthentication yes" "authenticationmethods publickey" "allowusers {user}"; do
  printf '%s\n' "$cfg" | grep -qix "$want" || fail "sshd is not set to '$want'"
done
passwd -S root 2>/dev/null | awk '{{print $2}}' | grep -q '^L' || fail "root still has a password"
nft list table inet {FIREWALL_TABLE} >/dev/null 2>&1 || fail "the firewall is not loaded"
systemctl is-enabled --quiet vpn-server-firewall.service || fail "the firewall does not load on boot"
systemctl is-active --quiet fail2ban || fail "fail2ban is not running"
fail2ban-client status sshd >/dev/null 2>&1 || fail "fail2ban does not watch sshd"
echo ok"#,
    )
}

/// Replaces the server's own firewall with the ruleset on stdin: checked first, then loaded
/// and kept for the next boot.
pub fn apply_firewall_script() -> String {
    let f = FIREWALL_FILE;
    format!(
        "set -e\n\
         umask 077\n\
         mkdir -p /etc/vpn-server\n\
         cat >{f}.new\n\
         nft -c -f {f}.new\n\
         mv {f}.new {f}\n\
         nft -f {f}\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::FirewallProtocol;

    fn rule(
        protocol: FirewallProtocol,
        port: u16,
        to: Option<u16>,
        sources: &[&str],
    ) -> FirewallRule {
        FirewallRule {
            protocol,
            port,
            to_port: to,
            sources: sources.iter().map(ToString::to_string).collect(),
            description: None,
        }
    }

    #[test]
    fn ruleset_lists_only_what_is_allowed() {
        let mut ssh = rule(
            FirewallProtocol::Tcp,
            2222,
            None,
            &["198.51.100.7", "2001:db8::/32"],
        );
        ssh.description = Some("SSH\nnewline".into());
        let rules = [
            ssh,
            rule(FirewallProtocol::Tcp, 443, None, &[]),
            rule(
                FirewallProtocol::Udp,
                50000,
                Some(50010),
                &["203.0.113.0/24"],
            ),
        ];
        let nft = nft_ruleset(&rules);
        assert!(nft.contains("policy drop;"));
        assert!(nft.contains("# SSH?newline\n"));
        assert!(nft.contains("ip saddr { 198.51.100.7/32 } tcp dport 2222 accept"));
        assert!(nft.contains("ip6 saddr { 2001:db8::/32 } tcp dport 2222 accept"));
        assert!(nft.contains("\t\ttcp dport 443 accept\n"));
        assert!(nft.contains("ip saddr { 203.0.113.0/24 } udp dport 50000-50010 accept"));
        assert!(!nft.contains("dport 22 "));
        assert_eq!(nft.matches('{').count(), nft.matches('}').count());
    }

    #[test]
    fn user_data_sets_everything_up() {
        let keys = vec![
            "ssh-ed25519 AAAA me".to_string(),
            "ssh-ed25519 BBBB vpn-server".into(),
        ];
        let rules = [rule(FirewallProtocol::Tcp, 40022, None, &[])];
        let script = user_data(&Bootstrap {
            user: "vpnadmin",
            ssh_port: 40022,
            authorized_keys: &keys,
            rules: &rules,
        });
        assert!(script.starts_with("#!/bin/bash\n"));
        for needle in [
            "ADMIN_USER='vpnadmin'",
            "SSH_PORT=40022",
            "ssh-ed25519 AAAA me\nssh-ed25519 BBBB vpn-server\nVPN_SERVER_KEYS",
            "PermitRootLogin no",
            "PasswordAuthentication no",
            "passwd -l root",
            "NOPASSWD:ALL",
            "tcp dport 40022 accept",
            "[sshd]\nenabled = true\nport = $SSH_PORT",
            "vpn-server-bootstrap: $*",
            "say \"done\"",
        ] {
            assert!(script.contains(needle), "missing {needle:?}");
        }
        // OCI accepts at most 32 KB of user data.
        assert!(script.len() < 16 * 1024);
    }

    #[test]
    #[ignore = "needs bash"]
    fn user_data_is_valid_bash() {
        let keys = vec!["ssh-ed25519 AAAA me".to_string()];
        let script = user_data(&Bootstrap {
            user: "vpnadmin",
            ssh_port: 40022,
            authorized_keys: &keys,
            rules: &[],
        });
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.sh");
        std::fs::write(&path, script).unwrap();
        let ok = std::process::Command::new("bash")
            .arg("-n")
            .arg(&path)
            .status()
            .unwrap()
            .success();
        assert!(ok);
        let path = dir.path().join("v.sh");
        std::fs::write(&path, verify_script("vpnadmin", 40022)).unwrap();
        let ok = std::process::Command::new("sh")
            .arg("-n")
            .arg(&path)
            .status()
            .unwrap()
            .success();
        assert!(ok);
    }
}
