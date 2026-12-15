# CLI (`matswuuu-vpn`)

## Quick start: a new server

All you need is SSH access as root (or as a user with passwordless sudo) to a
Linux server with systemd.

```sh
# 1. Install xray with VLESS + REALITY + XHTTP on port 443, borrowing the TLS handshake of
#    your own site on your own domain (self-steal; point its A record at the server first)
matswuuu-vpn --ssh root@203.0.113.10 xray self-steal install --domain www.your-domain.net

#    No domain? The same transport, borrowing a foreign site's handshake (dl.google.com):
#    matswuuu-vpn --ssh root@203.0.113.10 xray install --settings configs/xray/vless-reality-xhttp.json

# 2. Add a user: prints a vless:// link (type=xhttp, fp=chrome, no flow) for a client app
matswuuu-vpn --ssh root@203.0.113.10 xray add-user alice

# 3. Remove the user again
matswuuu-vpn --ssh root@203.0.113.10 xray remove-user alice
```

Why this setup and not the older raw-TCP ones: see [Recommended setup](recommended-setup.md#recommended-setup-vless--reality--xhttp).
`self-steal install` is described in [`xray self-steal`](#xray-self-steal-installrendercheck-own-domain-reality);
it sets up the site and then installs like `xray install`.

`install` does the following on the server:

1. Installs curl if it is missing (apt, dnf or yum).
2. Installs xray at the pinned version (`VERSION` in `install.sh`) with the official
   [XTLS installer](https://github.com/XTLS/Xray-install).
3. Replaces the placeholders in the settings file with generated values, such as
   the REALITY private key and short id.
4. Writes the result to `/usr/local/etc/xray/config.json`.
5. Validates the config with `xray run -test`.
6. Enables and restarts the `xray` systemd service.
7. Opens the inbounds' ports (443/tcp here) in the server's own firewall: an active
   ufw or firewalld, or iptables rules that reject what they don't allow (as Oracle
   Cloud's Ubuntu images have). mKCP/QUIC inbounds get UDP; inbounds listening only on
   loopback are skipped. A failure here doesn't fail the install, it is reported.
   A firewall at your cloud provider (security group) you still open yourself, and
   uninstalling leaves the rules in place, since another service may share the port.


## Where it runs

| Mode   | How                    | Notes                                                              |
|--------|------------------------|--------------------------------------------------------------------|
| Local  | omit `--ssh`           | Run on the server itself, as root.                                 |
| Remote | `--ssh user@host`      | Uses your system `ssh`, so `~/.ssh/config`, keys and the agent apply. |

SSH options (they can go before or after the subcommand):

| Flag                | Env               | Meaning                                                   |
|---------------------|-------------------|-----------------------------------------------------------|
| `--ssh DESTINATION` | `MATSWUUU_VPN_SSH` | `user@host`, `host`, or an ssh config alias               |
| `--ssh-port PORT`   |                   | SSH port                                                  |
| `--identity FILE`   |                   | Private key (only this key is offered)                    |
| `--sudo`            |                   | Prefix remote commands with `sudo -n` (needs passwordless sudo) |

A single command opens one SSH connection and reuses it, so you authenticate
once per command.

## Commands

Every command lives under a protocol subcommand: `matswuuu-vpn xray <command>`.

Options shared by all xray commands:

| Flag            | Env                       | Default                           |
|-----------------|---------------------------|-----------------------------------|
| `--config PATH` | `MATSWUUU_VPN_XRAY_CONFIG` | `/usr/local/etc/xray/config.json` (`/usr/local/etc/xray/NAME.json` with `--instance`) |
| `--instance NAME` | `MATSWUUU_VPN_XRAY_INSTANCE` | none: the main `xray` service |
| `--host HOST`   | `MATSWUUU_VPN_HOST`        | host part of `--ssh`, if it is an IP or domain |

`--instance NAME` manages a second (third, ...) xray on the same server. It
runs as the `xray@NAME` systemd service, which the official installer ships,
and its config is `/usr/local/etc/xray/NAME.json`. Instance names use letters,
digits, `_` and `-`; `config` is reserved. Every command (`install`,
`add-user`, `remove-user`) then restarts only `xray@NAME`. A new instance
config gets the same permissions as `config.json`, so the service user can
read it.

`--host` is the public address that goes into client links. You must set it
when running locally, or when `--ssh` is an alias such as `myvps`.

### `xray install --settings FILE`

`FILE` is a complete xray server `config.json`, in xray's own format (see the
[xray docs](https://xtls.github.io/en/config/)). It is installed as is, except
for the placeholders described in [Server settings file](server-settings.md#server-settings-file)
and the DNS servers of `--dns` (see [Custom DNS servers](#custom-dns-servers-install---dns)).
`--settings` is required.

```sh
matswuuu-vpn --ssh root@203.0.113.10 xray install --settings configs/xray/vless-reality-xhttp.json
```

Running `install` again is safe:

- A placeholder reuses the value it got last time, as long as the inbound keeps
  its tag. REALITY keys, short ids and random paths stay the same, so existing
  client links keep working.
- Users of any inbound whose tag and protocol stay the same are kept.
- An inbound whose protocol changed starts with no users.

### Custom DNS servers: `install --dns`

`xray install`, `sing-box install` and `amneziawg install` take `--dns SERVERS`, a
comma-separated list of upstream DNS servers. They are written into the settings before
anything is installed, so the server resolves through them instead of its system resolver
(for AmneziaWG, clients get them). Without `--dns` the settings file is installed as it is.

```sh
matswuuu-vpn --ssh root@203.0.113.10 xray install --settings configs/xray/vless-reality-xhttp.json \
  --dns https://1.1.1.1/dns-query,8.8.8.8
matswuuu-vpn --ssh root@203.0.113.10 sing-box install --settings configs/sing-box/vless-reality-xhttp.json \
  --dns tls://9.9.9.9,https://dns.google
matswuuu-vpn --ssh root@203.0.113.10 amneziawg install --settings configs/amneziawg/basic.json --dns 9.9.9.9,149.112.112.112
```

| Server                        | Kind                                     | xray | sing-box | AmneziaWG |
|-------------------------------|------------------------------------------|------|----------|-----------|
| `IP`, `IP:PORT`, `udp://IP[:PORT]` | plain DNS (port 53)                 | yes  | yes      | `IP` only |
| `tcp://HOST[:PORT]`           | DNS over TCP (53)                        | yes  | yes      |           |
| `tls://HOST[:PORT]`           | DNS over TLS (853)                       |      | yes      |           |
| `https://HOST[:PORT][/PATH]`  | DNS over HTTPS (443, `/dns-query`)       | yes  | yes      |           |
| `quic://HOST[:PORT]`          | DNS over QUIC (853)                      | yes  | yes      |           |
| `h3://HOST[:PORT][/PATH]`     | DNS over HTTP/3 (443, `/dns-query`)      |      | yes      |           |
| `local`                       | the server's own resolver                | yes  | yes      |           |

`HOST` is an IP address (IPv6 in brackets before a port or path: `[2606:4700::1111]:53`)
or a domain name; plain DNS needs an IP. A server a backend can't use fails the install
before anything runs on the server. What each backend gets:

- **xray**: `dns.servers` becomes the list, in order (xray tries the next one when a server
  fails); the rest of `dns` (`hosts`, `queryStrategy`, ...) stays. Servers given by domain name
  are queried in xray's local mode (`https+local://`, `tcp+local://`; DNS over QUIC always
  is), so resolving their own name can't loop back into xray's DNS. Freedom outbounds of the
  settings file that choose no domain strategy get `streamSettings.sockopt.domainStrategy:
  "UseIPv4v6"`: the sites clients visit are resolved through these servers, preferring IPv4.
  Without it xray hands domains to the system resolver and `dns` only serves routing.
- **sing-box**: the servers go first in `dns.servers`, tagged `dns-custom-0`, `dns-custom-1`, …
  (installing again replaces them). The first becomes `dns.final` and
  `route.default_domain_resolver`, which resolves the domains `direct` outbounds connect to.
  sing-box doesn't fall back from one server to the next, so the others only serve the
  config's own DNS rules. A server given by domain name looks its name up through `local`
  (the listed one, else an added `dns-custom-local`). [Split routing](sing-box.md#split-tunneling-through-several-exits)
  keeps them as the default domain resolver, but answers lookups with its own `dns-direct` /
  `dns-remote` (set those with `--dns-direct` / `--dns-remote`).
- **AmneziaWG**: the settings' `dns`, which goes into every new client config's `DNS =`; plain
  IP addresses only. Configs already handed out keep their DNS. `add-user --dns` still
  overrides it per client.

In the app, this is the **DNS servers** field under the server config in *Install protocol*
(click a node on the *Network* map).

### `xray add-user USER`

Adds `USER` and prints their client config. User names may contain letters,
digits, `.`, `_`, `@` and `-`. Adding an existing user to the same inbound
replaces them, which issues new credentials.

| Flag                         | Default                          |                                                       |
|------------------------------|----------------------------------|-------------------------------------------------------|
| `--inbound TAG`              | first VLESS + REALITY + XHTTP inbound, else the first VLESS/VMess/Trojan one | which inbound to add the user to |
| `--flow auto\|none\|vision`  | `auto`                           | `auto` uses `xtls-rprx-vision` when the inbound supports it (VLESS over raw TCP with TLS/REALITY, legacy); never on XHTTP |
| `--address HOST`             | `--host`                         | address in the link, e.g. a CDN domain               |
| `--port PORT`                | inbound port                     | port in the link, e.g. when behind a proxy           |
| `--sni NAME`                 | inbound's (first) server name    | must be one of the REALITY server names              |
| `--fingerprint FP`           | `chrome`                         | browser/randomized uTLS `fp=`; accepted `chrome`, `firefox`, `safari`, `ios`, `android`, `edge`, `random`, `randomized`, `360`, `qq`; rejects `go`, `Go`, `GO`, `golang`, `none`, `off`, `disable`, `disabled`, `unsafe`, `native`, `tls`, `tls-go`, `raw`, empty, unknown, case-mismatched `go`; **Go's default TLS fingerprint exposes proxying**; never converted to `chrome`. Sing-box QUIC has no uTLS; `None` ok. |
| `--short-id ID`              | first short id                   | must be one of the inbound's short ids               |
| `--level N`                  | `0`                              | xray user level                                       |
| `--remark TEXT`              | user name                        | name shown in client apps                            |
| `--output link\|client-config\|json` | `link`                   | what to print (see below)                            |

Without `--inbound`, a config with both a raw-TCP and an XHTTP inbound (such as
`multi-inbound.json`: vision on 443, XHTTP on 8443) gets the user on the XHTTP one
(`vless-xhttp`); pass `--inbound vless-reality` for the legacy one. A config with one
user inbound works as before.

Outputs:

- `link` is a share link (`vless://`, `vmess://` or `trojan://`) that v2rayN,
  v2rayNG, Nekobox, Hiddify, Streisand and similar apps can import.
- `client-config` is a complete xray client `config.json`. It opens a SOCKS
  proxy on `127.0.0.1:10808` and an HTTP proxy on `127.0.0.1:10809`.
- `json` gives everything as JSON: the link, the credentials (uuid or password,
  endpoint, inbound) and the client config.

```sh
matswuuu-vpn --ssh root@203.0.113.10 xray add-user bob --inbound vless-xhttp --remark "bob's phone"
matswuuu-vpn --ssh root@203.0.113.10 xray add-user carol --output client-config > carol.json
xray run -config carol.json      # on carol's machine
```

### `xray remove-user USER`

Removes `USER` from every inbound and restarts xray. Removing a user that does
not exist does nothing.

### `xray uninstall`

Stops and disables the instance's unit (`xray`, or `xray@NAME` with
`--instance`) and deletes its config, with its users and the connectors in it.
When no other xray unit on the server is running or enabled, xray itself goes
too, as the official installer's `remove --purge` does: the binary, the units,
`/usr/local/etc/xray`, the geo data and the logs. It prints what it did and is
safe to run again. `sing-box uninstall` and `amneziawg uninstall` do the same for
their backends (see [sing-box](sing-box.md#sing-box) and [AmneziaWG](amneziawg.md#amneziawg)).
Connectors on other instances that point here keep their outbound until those
instances are installed again.

### `xray show-config`

Prints the instance's config as it is on the server, with its secrets replaced by
`<hidden>`: user ids and passwords, the REALITY private key and short ids, inline
TLS keys, preshared keys, seeds and tokens. Everything else, such as ports,
transports, SNI, routing and DNS, shows as it is, so the output is safe to paste
when asking for help. `sing-box show-config` does the same for sing-box, and
`amneziawg show-config` prints the interface's `.conf` with its `PrivateKey`
and every peer's `PresharedKey` hidden; public keys and the obfuscation
parameters stay visible. An empty REALITY short id stays visible as `""`,
because it only means clients may send none.

Printed configs (and share links) are syntax-colored when output goes to a
terminal: JSON, wg-quick `.conf`, share-link and plain formats, with keys,
strings, numbers, booleans, `null`, sections, comments, query keys and link
schemes in color. `--color always` colors even piped output, `--color never`
disables it, and `--color auto` (the default) colors only a terminal;
`NO_COLOR` turns color off. The flag applies to `show-config`, `add-user`
output and every backend.

### `xray lint` and `install --modern-only`

`lint` checks a config against the [recommended setup](recommended-setup.md#recommended-setup-vless--reality--xhttp):
a settings file with `--settings FILE`, otherwise the installed config. It prints one line
per finding and exits with an error when there are any. Nothing runs these checks unless
you ask: `install` takes any config xray accepts.

```sh
matswuuu-vpn xray lint --settings configs/xray/vless-reality-xhttp.json          # ok
matswuuu-vpn xray lint --settings configs/xray/vless-reality-vision.json         # fails: raw TCP
matswuuu-vpn --ssh root@203.0.113.10 xray lint                                   # the installed config
matswuuu-vpn --ssh root@203.0.113.10 xray lint --fix                             # repair it on the server
matswuuu-vpn xray lint --settings my.json --fix > fixed.json                     # print a repaired copy
matswuuu-vpn --ssh root@203.0.113.10 xray install --settings my.json --modern-only
```

| Rule                  | Finds                                                                 | `--fix` |
|-----------------------|-----------------------------------------------------------------------|---------|
| `raw-tcp-reality`     | REALITY over raw TCP (`network` `raw`/`tcp`/unset; sing-box: no `transport`), in an inbound or outbound | no: needs a new inbound and new links |
| `raw-tcp-vision`      | `xtls-rprx-vision` over raw TCP                                       | no |
| `xhttp-vision`        | `xtls-rprx-vision` on XHTTP with TLS/REALITY, which doesn't carry it  | drops the flow |
| `mux-over-xhttp`      | legacy Mux.Cool (`mux`, sing-box `multiplex`) on an XHTTP outbound    | removes it |
| `go-fingerprint`      | uTLS fingerprint `go` (any case): Go's own TLS stack                  | no: rejected, not converted; choose `chrome`, `firefox`, `safari`, `random`, `randomized`, … |
| `as-is-with-ip-rules` | xray `domainStrategy` `AsIs` (or unset) with `ip` routing rules (`geoip:…`, CIDRs), which then never see a domain's address | sets `IPOnDemand` |
| `sniffing-disabled`   | a VLESS/VMess/Trojan/Shadowsocks inbound without sniffing (sing-box: no `sniff` rule) | enables `http`, `tls`, `quic` (sing-box: a `sniff` rule first) |
| `foreign-sni`         | with `--reject-foreign-sni`: a REALITY inbound borrowing a foreign site instead of the own one on loopback | no |

`--allow-raw-tcp` accepts the legacy raw-TCP findings; `--reject-foreign-sni` adds the
strict self-steal check. Inbounds a connector manages (`connector-*`) are left out of the
sniffing check, since applying the connector again rewrites them.

`--fix` repairs only what keeps every client link valid. With `--settings` it prints the
repaired file and leaves the file alone; on the installed config it goes live like any
change: `xray run -test` first, then a restart, and nothing happens when there is nothing
to fix. Findings `--fix` can't repair are still reported (and fail the command).

`install --modern-only` runs the same checks (with `--allow-raw-tcp` /
`--reject-foreign-sni`) on the settings before anything touches the server, and refuses
to install when they fail. `sing-box lint` and `sing-box install --modern-only` do the same
for sing-box; `as-is-with-ip-rules` is xray-only.

### `xray self-steal install|render|check` (own-domain REALITY)

A REALITY inbound borrows its TLS handshake from a site. With a foreign site
(`dl.google.com`, `www.microsoft.com`, ...) the server claims to be a name it
doesn't host, and anyone can see that the address belongs to some VPS rather
than to that company. *Self-steal* borrows the handshake from the server's own
website on your own domain instead. The domain points at the server, the server
holds a real certificate for it, and anyone who connects without client
credentials gets an ordinary website.

```sh
# Point an A (and AAAA, if you use IPv6) record for www.your-domain.net at the server first.
matswuuu-vpn --ssh root@203.0.113.10 xray self-steal install \
  --domain www.your-domain.net --email you@your-domain.net
matswuuu-vpn --ssh root@203.0.113.10 xray add-user alice
# vless://…@www.your-domain.net:443?encryption=none&security=reality&sni=www.your-domain.net&fp=chrome&pbk=…&sid=…&type=xhttp&path=…&mode=auto#alice
```

`self-steal install` does this, stopping at the first problem:

1. It checks `--domain`. The domain must be one fully qualified name: not an IP
   address, a wildcard, a reserved name (`.local`, `.test`, `example.com`, ...)
   or a well-known site (the REALITY targets the probe below uses, public
   resolvers such as `dns.google`).
2. It fills the self-steal placeholders of the settings and runs the strict
   checks below. The settings default to the shipped VLESS + REALITY + XHTTP
   template (`configs/xray/vless-reality-xhttp-self-steal.json`); pass your own
   with `--settings FILE`. Nothing has touched the server yet.
3. It checks that the domain points at the server. Every address the domain
   resolves to (resolved on the server) must be one of the server's: on its
   interfaces, or as Cloudflare's `cdn-cgi/trace` sees it (the endpoint country
   detection already uses). DNS records are never changed. `--skip-dns-check`
   skips this step.
4. It sets up the site with nginx (see below), unless you pass
   `--external-site`.
5. It checks the site on `127.0.0.1:LOCAL_PORT`: it must answer with a
   certificate valid for the domain. Only then does the proxy go live in front
   of it.
6. It installs the config, like `xray install` (`xray run -test` first, users
   and keys kept on reinstall).
7. It checks again, through port 443: a visitor without credentials must get
   the same site with the same certificate. `https://DOMAIN` through public DNS
   is also checked, but only as a warning, since some networks don't route a
   server's own public address back to it.

**The site.** nginx serves `--site-dir` (default `/var/www/DOMAIN`) on
`127.0.0.1:LOCAL_PORT` only (`--local-port`, default 8443), with HTTP/2. An
empty directory gets a placeholder page. Replace it with your own content: a
real-looking site is the point. Files that exist are never replaced. Port 80
answers the ACME challenge and redirects everything else to `https://DOMAIN`,
as a normal site does. The nginx config is
`/etc/nginx/conf.d/matswuuu-vpn-self-steal-DOMAIN.conf`. Every change is checked
with `nginx -t` and rolled back if nginx rejects it.

**The certificate.** By default it comes from Let's Encrypt: `certbot certonly
--webroot` (HTTP-01 through port 80, which is opened in the server's firewall;
open it in your cloud provider's firewall too). certbot's own timer renews it
and reloads nginx. `--email` is the contact address; without one, certbot
registers without one. To use a certificate you already have, pass
`--cert-path FILE --key-path FILE` (paths on the server). It must be valid for
the domain, and renewing it is then up to you.

**What it won't take over.** It refuses, and changes nothing, when:

- port 443 is used by anything but xray or sing-box;
- port 80 or `LOCAL_PORT` is used by anything but nginx;
- another nginx site serves the domain or listens on `LOCAL_PORT`;
- a file at the config's path exists that it didn't write.

It never stops a service. With `--external-site` it doesn't touch nginx at all.
You then serve the site yourself on `127.0.0.1:LOCAL_PORT` with a certificate
for the domain, and step 5 checks it.

**Strict checks.** Every REALITY inbound in the config must target the own
site (`127.0.0.1:LOCAL_PORT`, or `[::1]`/`localhost`), list only the domain in
`serverNames` (sing-box: `tls.server_name`), and have `show: false` and
`xver: 0` (nginx takes no PROXY protocol). An inbound that still borrows a
foreign site fails the install. `--allow-foreign-sni` tolerates such inbounds
next to the self-steal ones; the self-steal ones are checked either way.

**Clients.** `add-user` on a self-steal inbound puts the domain into the link
as the address (pass `--address` to override), with `sni=DOMAIN` and
`fp=chrome`. Reinstalling keeps the REALITY key, short ids, XHTTP path and
users, so links stay valid.

`self-steal render --domain DOMAIN [--settings FILE]` prints the settings with
the self-steal values filled in and checked, without touching a server. The
random placeholders are left for `install`, so the output is itself a settings
file for `xray install`. `self-steal check --domain DOMAIN` checks an installed
setup: the config, the site, port 443 and DNS.

`matswuuu-vpn sing-box self-steal install|render|check` does the same for
sing-box-extended, the sing-box fork the installer puts on servers. It uses
`configs/sing-box/vless-reality-xhttp-self-steal.json`, where
`tls.reality.handshake` becomes `127.0.0.1:LOCAL_PORT` and `tls.server_name`
the domain. The app doesn't set up the site, so it doesn't offer the
self-steal templates; use the CLI for them.

Not covered yet: setting the domain's DNS record through a configured DNS
provider (see [DNS names for nodes](vpn-server.md#dns-names-for-nodes)), and certificates
over DNS-01. Manage the record yourself; the install checks it.
