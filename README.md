# matswuuu-vpn

Install a VPN server and manage its users from the command line, either on the
machine itself or on a remote server over SSH. There is also a GUI app for
phones and desktops, and `vpn-server`, which manages nodes, their users and
subscriptions for several people (see [vpn-server](#vpn-server-several-people-one-place)).

Supported protocols:

- **Xray**: VLESS, VMess, Trojan over TCP, WebSocket, gRPC, HTTPUpgrade or
  XHTTP, secured with REALITY, TLS or nothing.
- **sing-box** (sing-box-extended): VLESS, VMess, Trojan over TCP, WebSocket, gRPC,
  HTTPUpgrade or XHTTP (REALITY, TLS or nothing), plus Shadowsocks-2022, Hysteria2, TUIC
  and NaiveProxy. See [sing-box](#sing-box).

The recommended setup is VLESS + REALITY + XHTTP with your own domain (self-steal); REALITY
over raw TCP is legacy. See [Recommended setup](#recommended-setup-vless--reality--xhttp).
- **AmneziaWG**: WireGuard with DPI obfuscation (junk packets, padded and
  relabeled handshakes). See [AmneziaWG](#amneziawg).

## Build

```sh
cargo build --release -p vpn-cli          # binary: target/release/matswuuu-vpn
# or install it into ~/.cargo/bin
cargo install --path crates/vpn-cli
cargo build --release -p vpn-server       # binary: target/release/vpn-server
```

### Releases (GitHub Actions)

`.github/workflows/release.yml` builds vpn-server (static musl, x86_64 and aarch64)
and the GUI app (Linux x86_64/aarch64 `.deb` and `.AppImage`, Windows x86_64 installer and
`.zip`, macOS universal, Android APK, unsigned iOS `.ipa`), then publishes them with
`SHA256SUMS.txt` as a GitHub release:

```sh
git tag v0.1.0 && git push origin v0.1.0   # or Actions → Release → Run workflow with an existing tag
```

Tags with a `-` (`v1.0.0-rc.1`) become pre-releases. Set the repository secrets
`ANDROID_KEYSTORE_BASE64` (`base64 -w0 ~/.android/matswuuu-vpn-release.jks`) and
`ANDROID_KEYSTORE_PASSWORD` to sign the APK with your release key; otherwise it is
signed with a throwaway key. `ci.yml` builds and tests every push and pull request, and
type-checks and builds the app's frontend.

#### The app updating itself

The app looks for a new stable release 15 seconds after it starts and then every 6 hours.
With **Settings → Updates → Update automatically** on (the default), it downloads what it
finds, checks the file against the release's `SHA256SUMS.txt`, and installs it as far as the
platform lets it:

| Installed as | What happens |
|---|---|
| Linux AppImage | The new AppImage replaces the old one (`$APPIMAGE`); the new version runs from the next start, or *Restart* now |
| Linux `.deb` | Downloaded; *Install* runs `apt-get install` through pkexec (asks for a password) and restarts |
| macOS `.app` | The new bundle replaces the old one; runs from the next start, or *Restart* now. Not from a translocated copy: move it to Applications first |
| Windows installer | Downloaded; *Install*, or the next start, runs the setup passively (`/P /R /UPDATE`), which restarts the app |
| Windows `.zip` | The new programs replace the old ones (renamed to `.old` while they run); next start, or *Restart* now |
| Android APK | Downloaded; *Install* hands it to the system installer, which asks to confirm (and, the first time, to allow installing apps). Only works when both APKs are signed with the same key |
| Nix, builds from source, iOS, development builds | Only says that a new version is out |

Turned off, the app only checks and shows what is out; *Check now* and *Update* on the same
page still work. A connection is closed before the app restarts into the new version.

### Nix (Linux)

```sh
nix run .                      # CLI (matswuuu-vpn)
nix run .#gui                  # desktop app (matswuuu-vpn-app)
nix profile install .          # both, plus a .desktop entry
nix build .#matswuuu-vpn        # CLI only; .#matswuuu-vpn-app for the GUI, .#vpn-server for the server
nix develop                    # shell with cargo, rust-analyzer, cargo-tauri, Node.js, Go and WebKitGTK
```

On NixOS, add the flake as an input and use `inputs.matswuuu-vpn.packages.${system}.default`
or `overlays.default`. The CLI is wrapped with `openssh` on `PATH`; the app has its own
SSH client.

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

Why this setup and not the older raw-TCP ones: see [Recommended setup](#recommended-setup-vless--reality--xhttp).
`self-steal install` is described in [`xray self-steal`](#xray-self-steal-installrendercheck-own-domain-reality);
it sets up the site and then installs like `xray install`.

`install` does the following on the server:

1. Installs curl if it is missing (apt, dnf or yum).
2. Installs xray with the official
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

## Recommended setup: VLESS + REALITY + XHTTP

On the networks that matter today (Region's TSPU in particular), VLESS + REALITY over
**raw TCP** is cut massively: the connection works for the first ~16 KB, then stalls.
`xtls-rprx-vision` on raw TCP doesn't help against that. **XHTTP** sends the proxied
traffic as ordinary HTTP/2 requests inside the REALITY TLS session, which is what
passes. So the recommended shape, and what the quick start installs, is:

- **VLESS + REALITY + XHTTP**: `configs/xray/vless-reality-xhttp-self-steal.json` (or
  `vless-reality-xhttp.json` without a domain); for sing-box-extended the files of the same
  names in `configs/sing-box/`.
- **Self-steal SNI**: REALITY borrows the handshake of your own site on your own domain
  ([`self-steal install`](#xray-self-steal-installrendercheck-own-domain-reality)), not of a
  foreign one such as `dl.google.com` that obviously isn't hosted on a VPS. `{{AUTO_REALITY_TARGET}}`
  (probing well-known sites) still works for backwards compatibility, but it picks a foreign
  site too: it is not the recommended setup.
- **No flow.** XHTTP doesn't carry `xtls-rprx-vision` over TLS/REALITY; `add-user` leaves
  the flow off on XHTTP inbounds, and links have no `flow=`.
- **No Mux.Cool.** XHTTP multiplexes by itself (XMUX) and pads its requests
  (`x_padding_bytes` / `xPaddingBytes`); don't turn on the legacy `mux` (sing-box
  `multiplex`) on an XHTTP outbound.

### XHTTP anti-pattern tuning

Explicit `XHttpTuning` (all fields optional; `Default` emits nothing new;
`XHttpTuning::non_patterned()` picks per-instance randomized safe in-range values).
`RangeU32` renders a number or `"min-max"`; rejects negative, reversed, overflow and
invalid strings; render `"min-max"` instead of a fixed value where a range is allowed.
Shipped `vless-reality-xhttp*` templates render conservative per-instance ranges;
reinstall reuses existing values; explicitly rendered values win; reapplying a template
keeps XHTTP tuning. Ranges are chosen per connection inside `[min,max]`, not a startup
burst; `xmux.maxConcurrency` lets connections grow with load (not `maxConnections`,
which would open up to N connections; don't set both; `0` isn't rendered);
`maxConcurrency=1`, `maxConnections`, reuse, `hMaxRequestTimes`, `hMaxReusableSecs`
and keepalive are only rendered in core-accepted combinations.

Fields (names verified against **pinned Xray-core 26.11.9** and
**sing-box-extended 1.14.6-extended-2.7.4**; stock sing-box doesn't take XHTTP):

| `XHttpTuning` | Xray `xhttpSettings` | sing-box `transport` | Side | Applies `mode` | Security + transport | Requested-but-unsupported → error |
|---|---|---|---|---|---|---|
| `x_padding_bytes` | `xPaddingBytes` | `x_padding_bytes` | client + server; both read matching range | all modes | VLESS + REALITY + XHTTP and any XHTTP | invalid range; sing-box requires padding, repo renders `100-1000` default when `None` |
| `x_padding_obfs_mode` | `xPaddingObfsMode` | `x_padding_obfs_mode` | client + server | all | XHTTP | invalid bool; both ends must match |
| `x_padding_key` | `xPaddingKey` | `x_padding_key` | client + server | all when obfs mode; rendered when set | XHTTP | invalid HTTP token; mismatch breaks padding |
| `x_padding_header` | `xPaddingHeader` | `x_padding_header` | client + server | all when obfs mode; rendered when set | XHTTP | invalid header-name token |
| `x_padding_placement` | `xPaddingPlacement` | `x_padding_placement` | client + server | all when obfs mode; rendered when set | XHTTP | `queryInHeader`, `query`, `header`, `cookie` only |
| `x_padding_method` | `xPaddingMethod` | `x_padding_method` | client + server | all when obfs mode; rendered when set | XHTTP | `repeat-x`, `tokenish` only |
| `sc_max_each_post_bytes` | `scMaxEachPostBytes` | `sc_max_each_post_bytes` | client chunking + server clamp | `packet-up` | XHTTP; not `stream-one`, `stream-up` per P3 checks | `min >= 1`, `min <= max`; rejected for incompatible rendered modes |
| `sc_min_posts_interval_ms` | `scMinPostsIntervalMs` | `sc_min_posts_interval_ms` | client | `packet-up` | XHTTP; not `stream-one`, `stream-up` | invalid range; rejected for incompatible rendered modes |
| `sc_max_buffered_posts` | `scMaxBufferedPosts` | `sc_max_buffered_posts` | server | `packet-up`; not `stream-one`, `stream-up` | XHTTP | number `>= 1`, no range; rejected for incompatible rendered modes |
| `sc_stream_up_server_secs` | `scStreamUpServerSecs` | `sc_stream_up_server_secs` | server | `stream-up`; `packet-up` where required; not `stream-one` | XHTTP | `min >= 1`, `min <= max`; rejected for incompatible rendered modes |
| `xmux.max_concurrency` | `xmux.maxConcurrency` | `xmux.max_concurrency` | client | `auto`, `packet-up`, `stream-up`, `stream-one` | XHTTP; with or without REALITY | `min >= 1`; conflicts with `maxConnections` |
| `xmux.max_connections` | `xmux.maxConnections` | `xmux.max_connections` | client | `auto`, `packet-up`, `stream-up`, `stream-one` | XHTTP; with or without REALITY | `min >= 1`; conflicts with `maxConcurrency`; not shipped |
| `xmux.c_max_reuse_times` | `xmux.cMaxReuseTimes` | `xmux.c_max_reuse_times` | client | `auto`, `packet-up`, `stream-up`, `stream-one` | XHTTP; with or without REALITY | `min >= 1` |
| `xmux.h_max_request_times` | `xmux.hMaxRequestTimes` | `xmux.h_max_request_times` | client | `auto`, `packet-up`, `stream-up`, `stream-one` | XHTTP; with or without REALITY | `min >= 1` |
| `xmux.h_max_reusable_secs` | `xmux.hMaxReusableSecs` | `xmux.h_max_reusable_secs` | client | `auto`, `packet-up`, `stream-up`, `stream-one` | XHTTP; with or without REALITY | `min >= 1` |
| `xmux.h_keep_alive_period` | `xmux.hKeepAlivePeriod` | `xmux.h_keep_alive_period` | client | `auto`, `packet-up`, `stream-up`, `stream-one` | XHTTP; with or without REALITY | positive seconds or unset; `0`, `-1`, negative rejected; core `-1` disable isn't rendered; no range |

Generated Xray + sing-box `client-config`, VLESS share links (XHTTP `extra`, base64url
JSON, where supported; `type=xhttp`, `mode`, `path`, `host`, `fp=chrome`, `sni`, `pbk`,
`sid`, `encryption=none`, no `flow`) render chosen fields; requested unsupported or
mode-incompatible fields are rejected, not silently dropped. `XrayClientOptions` /
`SingBoxClientOptions` `xhttp_tuning` can override per client. REALITY itself doesn't
change XHTTP; raw TCP + REALITY + VLESS is legacy, XHTTP + REALITY + VLESS is
recommended; no XHTTP + `xtls-rprx-vision`; no Mux.Cool; XHTTP uses XMUX /
`x_padding_bytes`, not `multiplex`. `mode=stream-one` emits no incompatible packet-up
fields; `mode=packet-up`, `mode=stream-up`, `mode=auto`, `mode=stream-one` differ;
`scMaxEachPostBytes`, `scMinPostsIntervalMs`, `scMaxBufferedPosts`,
`scStreamUpServerSecs` render only on cores/modes that read them; `xmux` never renders
on server-only output. `xPadding*`, `sc*`, `xmux`, `x_padding_*`, `sc_*` placeholders
(see shipped templates) preserve tuning across reinstall; `{{XHTTP_X_PADDING_BYTES}}`
etc. render per instance.

Omitted `scMaxConcurrentPosts` / `scMaxReusableSecs`: pinned Xray-core has no such
XHTTP fields (`hMaxReusableSecs`, `hMaxRequestTimes` are XMUX); don't render unknown
JSON. `xPadding*`, `sc*` core version requirements: Xray-core `xhttpSettings`, pinned
26.11.9; sing-box-extended XHTTP transport, pinned 1.14.6-extended-2.7.4; stock
sing-box unsupported.
- **A browser's TLS fingerprint**: Xray renders `fingerprint=chrome`; sing-box renders
  `tls.utls.fingerprint=chrome`; share links render `fp=chrome`. CLI `--fingerprint` /
  API `fingerprint`, `fp`, `fingerprint`, uTLS, Xray + sing-box outputs require a real
  browser/randomized uTLS name, not `go`. `chrome` is `DEFAULT_FINGERPRINT`; accepted
  names are `chrome`, `firefox`, `safari`, `ios`, `android`, `edge`, `random`,
  `randomized`, `360`, `qq`, and every accepted choice is preserved on reinstall.
  Reject case-insensitive `go`, `Go`, `GO`, `go `, `Go\t`, `golang`, `none`, `off`,
  `disable`, `disabled`, `unsafe`, `native`, `tls`, `tls-go`, `raw`, `""`, whitespace-only,
  unknown names; `null` where it would mean Go's default; nothing converts `go` or `Go`
  to `chrome`. **Rationale:** Go's implicit/default TLS fingerprint exposes proxying;
  use browser uTLS `fp=chrome`. Sing-box QUIC has no uTLS; `None` is ok when no
  fingerprint applies, but an explicitly passed `go` is rejected.
- **Sniffing on and `IPOnDemand`**: the shipped xray templates sniff `http`, `tls` and
  `quic` and route with `domainStrategy: "IPOnDemand"`, so the `geoip:private` → `block`
  (blackhole) rule also catches domains that resolve to private addresses.

A link of the recommended setup looks like
`vless://UUID@www.your-domain.net:443?encryption=none&security=reality&sni=www.your-domain.net&fp=chrome&pbk=…&sid=…&type=xhttp&path=%2F…&mode=auto#alice`;
`--output client-config` gives the same as an xray (or sing-box) client config.

The raw-TCP templates (`vless-reality-vision.json`, `trojan-reality.json`,
`multi-inbound.json`, sing-box's `split-ru-multi.json`) are **legacy**: they still install,
reinstall and take users exactly as before, and existing configs are never rewritten, but
don't start new servers with them. gRPC, WebSocket, HTTPUpgrade, mKCP, Shadowsocks-2022,
Hysteria2, TUIC, NaiveProxy and AmneziaWG stay available as explicit **alternatives**. The
[template tables](#example-configs) mark each file.

To check a config against all this, use [`xray lint`](#xray-lint-and-install---modern-only)
(`sing-box lint`), or `install --modern-only`, which refuses to install a config that fails
it. Neither is on by default.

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
for the placeholders described in [Server settings file](#server-settings-file)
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
  (the listed one, else an added `dns-custom-local`). [Split routing](#split-tunneling-through-several-exits)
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
their backends (see [sing-box](#sing-box) and [AmneziaWG](#amneziawg)).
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

`lint` checks a config against the [recommended setup](#recommended-setup-vless--reality--xhttp):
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
provider (see [DNS names for nodes](#dns-names-for-nodes)), and certificates
over DNS-01. Manage the record yourself; the install checks it.

### `connector install`

Chains server A to server B: traffic leaving A goes on to B and exits there.
Use it to build multi-hop setups (client → A → B → internet), or to link
instances on one server.

```sh
matswuuu-vpn connector install --type socks5 --settings configs/connectors/socks5-chain.json \
  --server-a root@203.0.113.10 --server-b root@203.0.113.20
```

| Flag                          | Default |                                                            |
|-------------------------------|---------|------------------------------------------------------------|
| `--type socks5\|interface\|vless\|vless-kcp\|amneziawg\|warp` | | connector kind; decides the settings file format |
| `--settings FILE`             |         | connector settings (see below)                             |
| `--server-a SERVER`           |         | sends traffic on: `local` or an SSH destination           |
| `--server-b SERVER`           |         | receives it: `local` or an SSH destination; may equal A; not needed for `warp`, which only changes A |
| `--protocol-a xray\|sing-box\|amneziawg` | `xray` | protocol instance on A; `amneziawg` only with `--type amneziawg`, which needs it |
| `--protocol-b xray\|sing-box` | `xray`  | protocol instance on B                                     |
| `--interface-a NAME`          | `awg0`  | AmneziaWG interface on A, with `--protocol-a amneziawg`    |
| `--instance-a NAME`           |         | named xray instance on A (see `xray --instance`)          |
| `--instance-b NAME`           |         | named xray instance on B                                   |
| `--remote-sudo`               |         | `sudo -n` on both servers                                  |

B is set up first (it gets the inbound), then A (it gets the outbound). The
outbound becomes A's first outbound and so its default route: all of A's
traffic that no routing rule sends elsewhere goes to B. When A and B are the
same server and protocol, that one instance gets both ends, plus a routing rule
that sends the connector's incoming traffic to the previous default outbound
(so it can't loop).

Everything a connector adds is tagged `connector-<id>-in` / `-out`, so
installing the same `id` again replaces it. `xray install` drops connectors;
install them again afterwards (the same goes for `sing-box install`). When A
and B are the same server but different protocols (e.g. xray sends on to a
local sing-box), each instance gets its own end. For other SSH options (port, key) use an alias
from `~/.ssh/config`.

**`socks5` settings**: a socks5 inbound on B and a socks5 outbound on A.

| Field     | Default                                                          |
|-----------|------------------------------------------------------------------|
| `id`      | required; letters, digits, `.`, `_`, `-`                        |
| `port`    | required                                                         |
| `listen`  | `127.0.0.1` on one server, `0.0.0.0` across servers (B listens)  |
| `address` | `127.0.0.1` on one server, otherwise B's SSH host (A connects)   |
| `auth`    | none; `{ "user": ..., "pass": ... }`, placeholders allowed       |
| `udp`     | `true`                                                           |

socks5 is not encrypted. Across servers, set `auth` and allow the port in B's
firewall only from A.

**`interface` settings**: `{ "id", "inbound": { "name", "mtu" }, "outbound": { "name" } }`.
B gets an xray `tun` inbound that creates interface `inbound.name` (needs a
recent xray). A gets a `freedom` outbound that sends traffic through the
existing interface `outbound.name`, e.g. an AmneziaWG/WireGuard tunnel `awg0`.

Examples in `configs/connectors/` (the file name starts with the type):

| File                   | What it does                                                          |
|------------------------|-----------------------------------------------------------------------|
| `socks5-chain.json`    | A → B across servers on port 10800, password generated on each install |
| `socks5-local.json`    | two instances (or one) on the same server over `127.0.0.1:10801`      |
| `interface-awg.json`   | A sends traffic out through `awg0`; B gets a `xray-tun0` tun inbound  |
| `socks5-relay.json`    | sing-box → a local xray relay instance over `127.0.0.1:10802`        |
| `vless-chain.json`     | A → B over VLESS + REALITY + XHTTP on port 8443, all secrets generated |
| `vless-kcp-chain.json` | A → B over VLESS + mKCP on UDP port 8444, all secrets generated       |
| `warp.json`            | A sends traffic out through an existing WARP interface (`CloudflareWARP`), fail-closed |
| `amneziawg-singbox.json` | AmneziaWG clients into tun `awg-sb` of sing-box (or xray) on the same server, fail-closed |

**`vless` settings**: a VLESS + REALITY + XHTTP inbound on B and the matching
outbound on A (xray only; sing-box has no XHTTP).

| Field         | Default                                                          |
|---------------|------------------------------------------------------------------|
| `id`, `port`  | required                                                         |
| `server_name` | required; the SNI A sends, e.g. `dl.google.com`                 |
| `target`      | `<server_name>:443`; the site B's REALITY borrows its handshake from |
| `listen`, `address` | as for `socks5`                                            |
| `path`        | `{{RANDOM_PATH}}`                                                |
| `uuid`        | `{{RANDOM_UUID}}`                                                |
| `private_key` | `{{RANDOM_REALITY_PRIVATE_KEY}}`; A gets the matching public key |
| `short_id`    | `{{RANDOM_SHORT_ID}}`                                            |
| `fingerprint` | `chrome`                                                         |

**`vless-kcp` settings**: a VLESS inbound on B over mKCP (UDP) and the
matching outbound on A (xray 26 or newer; sing-box has no mKCP). Use it where
the path from A to B stalls TCP connections: some Region networks freeze TCP
connections to foreign hosts after about 13–16 KB, which breaks the `vless`
connector while UDP still gets through. REALITY needs TCP, so this link uses
VLESS Encryption (`mlkem768x25519plus`, X25519 authentication) for the stream
and encrypts each mKCP packet (`mkcp-aes128gcm` finalmask), so the packets
have no recognizable header.

| Field         | Default                                                          |
|---------------|------------------------------------------------------------------|
| `id`, `port`  | required; `port` is UDP                                          |
| `listen`, `address` | as for `socks5`                                            |
| `uuid`        | `{{RANDOM_UUID}}`                                                |
| `private_key` | `{{RANDOM_REALITY_PRIVATE_KEY}}`; B's VLESS Encryption key, A gets the public key |
| `password`    | `{{RANDOM_PASSWORD}}`; the mKCP packet key, at least 16 characters |

Placeholders are generated once per `connector install`, so both ends match.
Installing again issues new secrets to both. B's inbound has one client,
`connector-<id>-in`. Its port is opened in B's own firewall like an install's
(UDP for `vless-kcp`); a provider firewall in front of B you open yourself.

**`warp` settings**: a Cloudflare WARP output of A (xray or sing-box), applied as
A's outbound only (`--server-b` is not needed). WARP never falls back to a direct
connection: the generated routing names an explicit `block` target (xray
`blackhole`, sing-box `block`), and no balancer fallback or `route.final` points at
`freedom`/`direct`.

| Field         | Default                                                          |
|---------------|------------------------------------------------------------------|
| `id`          | required                                                         |
| `mode`        | `warp-only`: `existing-interface`, `warp-only`, `gateway-fallback`, `warp-fallback` or `region-direct-rest-warp` |
| `interface`   | none; the WARP interface for `existing-interface`, e.g. `CloudflareWARP` or `wgcf`, checked with `ip link show` |
| `gateway`     | none; outbound tag of the other fallback member; defaults to the outbound that was the default (xray) / `route.final` (sing-box) |
| `wireguard`   | none; required for every mode but `existing-interface`           |
| `fail_open`   | `false`; `true` is rejected                                      |

`wireguard` is a WARP endpoint's credentials: `private_key`, `address` (list of
CIDRs), `peer_public_key`, `endpoint` (`host:port`), and optionally
`preshared_key`, `reserved` (the three WARP bytes), `mtu` and `allowed_ips`.
`allowed_ips` defaults to `0.0.0.0/0`, plus `::/0` only when `address` has an
IPv6 address, so WARP can't leak IPv6 it doesn't carry. This repo does not
register with Cloudflare (no WARP API call): run the WARP client and use
`existing-interface`, or export the credentials from `wgcf`/`warp-cli` and put
them in the settings. They end up in the server config (like every other
connector secret) and `show-config` prints them as `<hidden>`.

- `existing-interface` / `warp-only`: WARP is the route. The first binds to an
  interface WARP already runs; the second dials the WireGuard endpoint itself.
- `gateway-fallback` / `warp-fallback`: xray gets an observatory and a
  `leastPing` balancer over the gateway and WARP with `fallbackTag` set to the
  blackhole (`block`); sing-box gets a `urltest` over both as `route.final`.
  This is latency-based selection between live members, not a strict order;
  sing-box's `urltest` has no "all dead → block" member, but a failed
  connection never falls through to `direct`.
- `region-direct-rest-warp`: Region domains (`REGION_DOMAIN_SUFFIXES`, `REGION_GEOSITE`)
  and addresses (`REGION_GEOIP`) go out directly, everything else through WARP.
  Blocked-vs-Region ordering is the split-routing work in
  [split tunneling](#example-split-tunneling-through-a-relay-chain).

A native WARP endpoint is an xray `wireguard` outbound (`secretKey`,
`address`, `peers[].endpoint/publicKey/allowedIPs`, `reserved`, `mtu`,
`noKernelTun`) and a sing-box `wireguard` **endpoint** (`address`,
`private_key`, `peers[].address/port/public_key/allowed_ips/reserved`) in
`endpoints`, not the deprecated WireGuard outbound removed in sing-box 1.13.
Both shapes were checked against the pinned cores' docs, and the sing-box
ones with `sing-box check`. The WARP endpoint is dialed outside WARP
(xray routes it to a direct outbound, sing-box sets the endpoint's
`detour`), so it can't loop into the tunnel it establishes.

Not covered yet: registering, rotating or removing the WARP account. This
never calls Cloudflare's API; use the WARP client or `wgcf` for that and put
the result in the settings (or bind their interface).

**`amneziawg` settings**: the clients of an AmneziaWG interface (A,
`--protocol-a amneziawg --interface-a awg0`) enter sing-box or xray (B) on the
**same server**, so that instance's routing applies to them, split routing
included: Region sites go out directly, the rest to the exits.

```sh
matswuuu-vpn connector install --type amneziawg --settings configs/connectors/amneziawg-singbox.json \
  --server-a ru-1 --protocol-a amneziawg --interface-a awg0 \
  --server-b ru-1 --protocol-b sing-box
```

| Field         | Default          |                                                              |
|---------------|------------------|--------------------------------------------------------------|
| `id`          | required         | as for the other types                                       |
| `tun`         | `awg-<id>`, cut to 15 characters | the tun interface B creates (at most 15 characters) |
| `address`     | `172.19.0.1/30`  | the tun's IPv4 address (sing-box needs one; xray gets it as its `gateway`) |
| `mtu`         | `1420`           | the tun's MTU                                                |
| `table`       | `100`            | routing table of the AmneziaWG clients' packets              |
| `priority`    | `100`            | priority of the `ip rule` that sends them there (1-32765)    |
| `fail_closed` | `true`           | a blackhole default route in `table`: while B is down, the clients get no internet instead of leaving this server directly |

B gets a `tun` inbound, `connector-<id>-in` (sing-box: `auto_route: false`,
`stack: gvisor`; xray: no system routes). It never routes anything itself, and
gets no loop rule: its traffic meets the config's own rules, split routing's
`exit-*` rules and `route.final` like any inbound's. A, the AmneziaWG side,
gets policy routing instead of config: `ip rule add iif awg0 lookup 100
priority 100`, a default route into the tun in table 100 (plus the blackhole
when fail-closed), and loose reverse path filtering on the tun (replies come in
there from internet addresses). AmneziaWG's own NAT and FORWARD rules stay:
packets from `awg0` leave into the tun masqueraded to the tun's address, and
the replies come back through `awg0`. Only IPv4 is redirected.

sing-box creates the tun again on every restart (each `install`, connector and
`install-split`), and the kernel drops the route into it each time. So the
routing lives in one idempotent script,
`/usr/local/lib/matswuuu-vpn/awg-route-<id>.sh up|down`, run by systemd
drop-ins named `matswuuu-vpn-awg-route-<id>.conf`: one on B's unit
(`sing-box.service.d/`, `xray.service.d/` or `xray@NAME.service.d/`) routes
into the tun after each start (waiting up to 10 s for it), one on
`awg-quick@awg0` sets the rule (and blackhole) up whenever the interface comes
up, at boot too. With `fail_closed`, AmneziaWG doesn't start if that fails.
Applying the same `id` again replaces everything; another connector needs its
own `table`, `priority` and `tun`, which is checked. `amneziawg uninstall`
removes the connectors starting at its interface (routing, script and both
drop-ins); `sing-box uninstall` and `xray uninstall` remove their drop-in and
say so, while the routing stays with AmneziaWG (fail-closed clients stay
offline rather than leak). A and B must be the same server, and AmneziaWG is
never B, nor an end of another type.

### Example: split tunneling through a relay chain

Clients connect to xray on A. sing-box on A sends Region sites out directly
and everything else to a second xray on A (`relay`), which forwards it to xray
on B over VLESS + mKCP (UDP), because TCP from Region servers to foreign
hosts often stalls (see `vless-kcp` above). Where TCP works, the `vless`
connector (`vless-chain.json`, TCP port 8443) works here too:

```
client ─vless─▶ A: xray ─socks─▶ A: sing-box ─┬─▶ direct (Region sites)
                                               └─socks─▶ A: xray@relay ─vless─▶ B: xray ─▶ internet
```

```sh
A=root@203.0.113.10
B=root@203.0.113.20

# xray on server B: no public inbound of its own, only the connector's (UDP 8444)
matswuuu-vpn --ssh $B xray install --settings configs/xray/relay.json
# server A: inbound xray (clients, port 443), outbound xray instance, sing-box
matswuuu-vpn --ssh $A xray install --settings configs/xray/vless-reality-xhttp.json
matswuuu-vpn --ssh $A xray --instance relay install --settings configs/xray/relay.json
matswuuu-vpn --ssh $A sing-box install --settings configs/sing-box/split-ru.json
# inbound xray -> sing-box (socks5, 127.0.0.1:10801)
matswuuu-vpn connector install --type socks5 --settings configs/connectors/socks5-local.json \
  --server-a $A --server-b $A --protocol-b sing-box
# sing-box -> outbound xray (socks5, 127.0.0.1:10802)
matswuuu-vpn connector install --type socks5 --settings configs/connectors/socks5-relay.json \
  --server-a $A --protocol-a sing-box --server-b $A --instance-b relay
# outbound xray on A -> xray on B (VLESS over mKCP, UDP port 8444 on B)
matswuuu-vpn connector install --type vless-kcp --settings configs/connectors/vless-kcp-chain.json \
  --server-a $A --instance-a relay --server-b $B
# client links
matswuuu-vpn --ssh $A xray add-user alice
```

`scripts/chain-split-ru.sh` runs all of the above:

```sh
scripts/chain-split-ru.sh root@203.0.113.10 root@203.0.113.20
scripts/chain-split-ru.sh -n root@203.0.113.10 root@203.0.113.20   # print the commands only
scripts/chain-split-ru.sh --skip-install A B                       # only re-apply the connectors
```

It only installs; add clients with `xray add-user` as above. It takes `--sudo`
for non-root SSH users. Set `MATSWUUU_VPN` to use a binary that is not in
`PATH`.

Only TCP port 443 on A and UDP port 8444 on B need to be open. B uses
`relay.json` too: it serves no clients itself, so it leaves 443 to anything
else running there. Everything else on
A stays on loopback. Reinstalling any of these drops the connectors it
had, so apply them again afterwards. To test A → B without a client, run
`curl -x socks5h://127.0.0.1:10810 https://example.com` on A. That goes
through the relay's `local-test` inbound.

## Server settings file

The settings file is a real xray server config. Wherever a string value should
be random, write one of these placeholders as the whole string:

| Placeholder                       | Replaced with                                   | Typical use                     |
|-----------------------------------|-------------------------------------------------|---------------------------------|
| `{{RANDOM_REALITY_PRIVATE_KEY}}`  | x25519 private key (base64url, like `xray x25519`) | `realitySettings.privateKey` |
| `{{RANDOM_SHORT_ID}}`             | 16 hex chars                                    | `realitySettings.shortIds[]`    |
| `{{RANDOM_UUID}}`                 | UUIDv4                                          | vless/vmess client `id`         |
| `{{RANDOM_PASSWORD}}`             | 32 hex chars                                    | trojan client `password`        |
| `{{RANDOM_PATH}}`                 | `/` and 16 hex chars                            | ws/httpupgrade/xhttp `path`     |
| `{{RANDOM_HEX}}`                  | 16 hex chars                                    | grpc `serviceName`              |
| `{{RANDOM_BASE64_16}}`            | 16 random bytes, base64                         | `2022-blake3-aes-128-gcm` key   |
| `{{RANDOM_BASE64_32}}`            | 32 random bytes, base64                         | `2022-blake3-aes-256-gcm` / `chacha20-poly1305` key |

Each occurrence gets its own value. Any other `{{...}}` string is rejected, so a
typo cannot reach the server.

xray can also pick the site a REALITY inbound borrows its handshake from. This is kept
for backwards compatibility; it is not the recommended setup (it still picks a foreign
site, see [Recommended setup](#recommended-setup-vless--reality--xhttp)):

| Placeholder                       | Replaced with                                   | Where                           |
|-----------------------------------|-------------------------------------------------|---------------------------------|
| `{{AUTO_REALITY_TARGET}}`         | `<site>:443`                                    | `realitySettings.target`        |
| `{{AUTO_REALITY_SERVER_NAME}}`    | `<site>`                                        | `realitySettings.serverNames[]` |

Use them together; an empty or missing `serverNames` is filled in too. On install the
server runs `curl` against a built-in list of well-known sites, three times each. It
keeps the sites that answered with TLS 1.3 (over X25519 where curl can require it) and
HTTP/2 in at least two of the three tries. Of those, it picks the one with the fastest
TLS handshake. If no site passes, the install fails and the live config is left as it
is. On reinstall, an inbound with the same tag keeps its earlier site without new
probes, so client links stay valid. In the app, this is the **Pick the REALITY site
automatically** switch under the server config.

The automatic pick still borrows a foreign site. Prefer your own domain with
`self-steal` (see [`xray self-steal`](#xray-self-steal-installrendercheck-own-domain-reality)),
which fills these two:

| Placeholder                          | Replaced with                     | Where                                                    |
|--------------------------------------|-----------------------------------|----------------------------------------------------------|
| `{{SELF_STEAL_REALITY_TARGET}}`      | `127.0.0.1:<local port>`          | xray `realitySettings.target`; sing-box `tls.reality.handshake.server` (and `server_port`) |
| `{{SELF_STEAL_REALITY_SERVER_NAME}}` | the own domain                    | xray `realitySettings.serverNames[]`; sing-box `tls.server_name` |

Use them together. A plain `install` refuses a config that still holds them: the
domain and site come from `self-steal install`.

On reinstall, a placeholder takes the value at the same place in the old
inbound with the same tag. Clients are matched by `email` instead of by their
position in the list. Values written out literally are always used as written.

```json
{
  "log": { "loglevel": "warning" },
  "inbounds": [
    {
      "tag": "vless-xhttp",
      "port": 443,
      "protocol": "vless",
      "settings": { "clients": [], "decryption": "none" },
      "streamSettings": {
        "network": "xhttp",
        "xhttpSettings": { "path": "{{RANDOM_PATH}}", "mode": "auto" },
        "security": "reality",
        "realitySettings": {
          "target": "www.example.com:443",
          "serverNames": ["www.example.com"],
          "privateKey": "{{RANDOM_REALITY_PRIVATE_KEY}}",
          "shortIds": ["{{RANDOM_SHORT_ID}}"]
        }
      },
      "sniffing": { "enabled": true, "destOverride": ["http", "tls", "quic"] }
    }
  ],
  "outbounds": [{ "tag": "direct", "protocol": "freedom" }]
}
```

Before anything runs on the server, `install` checks that the file is a JSON
object with a non-empty `inbounds` array, that inbound tags are unique and that
every placeholder is known. On the server, xray checks the rest with
`xray run -test`. A config that fails this check never replaces the live one.

`add-user` and `remove-user` work with `vless`, `vmess` and `trojan` inbounds
over `raw`/`tcp`, `ws`, `httpupgrade`, `grpc` or `xhttp`, secured with
`reality`, `tls` or `none`. Users are identified by their `email`. Other
inbounds and outbounds are kept as they are.

### Example configs

`configs/xray/` has ready-to-use configs, the recommended ones first. Each one works on a
fresh server without certificates or a domain, except the self-steal one. *Status* is
what [`xray lint`](#xray-lint-and-install---modern-only) makes of it (the test suite keeps
this table and the files in step):

| File                        | Status | Inbounds                                              |
|-----------------------------|--------|-------------------------------------------------------|
| `vless-reality-xhttp-self-steal.json` | **recommended** | VLESS + REALITY over XHTTP on 443, borrowing the handshake of the server's own site (needs a domain; install with `xray self-steal install`) |
| `vless-reality-xhttp.json`  | **recommended** | VLESS + REALITY over XHTTP, port 443, borrowing `dl.google.com`'s handshake (no domain needed) |
| `vless-reality-grpc.json`   | **alternative** | VLESS + REALITY over gRPC, port 443                |
| `vmess-ws.json`             | **alternative** | VMess over WebSocket without TLS, port 8080        |
| `relay.json`                | **alternative** | no client inbounds: a base for a relay or exit server that connectors fill in, with a test socks on `127.0.0.1:10810` |
| `vless-reality-vision.json` | **legacy** | VLESS + REALITY over raw TCP with `xtls-rprx-vision`, port 443 |
| `trojan-reality.json`       | **legacy** | Trojan + REALITY over raw TCP, port 443                 |
| `multi-inbound.json`        | **legacy** | vision on 443, XHTTP on 8443, Trojan on 2053 and VMess-WS on 8080, with an `admin` user preset on the first and third; `add-user` defaults to the XHTTP one |

Change `target`/`serverNames` to a TLS 1.3 site that is reachable from your
server and not too popular (xray warns about well-known ones).

The test suite installs every example and adds a user to each inbound. To also
check them with a real xray binary, put `xray` in `PATH` and run
`cargo test -p vpn-core -- --ignored`. `cargo test -p vpn-api -- --ignored`
does the same for every example connector on every side.

## sing-box

`matswuuu-vpn sing-box install|add-user|remove-user` work like the xray
commands, with a [sing-box](https://sing-box.sagernet.org/configuration/)
server config as the settings file and the same placeholders.

```sh
matswuuu-vpn --ssh root@203.0.113.10 sing-box install --settings configs/sing-box/vless-reality-xhttp.json
matswuuu-vpn --ssh root@203.0.113.10 sing-box add-user alice
matswuuu-vpn --ssh root@203.0.113.10 sing-box add-user bob --inbound ss-2022 --output qr
```

| Flag            | Env                          | Default                     |
|-----------------|------------------------------|-----------------------------|
| `--config PATH` | `MATSWUUU_VPN_SINGBOX_CONFIG` | `/etc/sing-box/config.json` |
| `--host HOST`   | `MATSWUUU_VPN_HOST`           | host part of `--ssh`        |

The sing-box this project installs and connects with is
[sing-box-extended](https://github.com/shtorm-7/sing-box-extended), a sing-box fork
with more protocols and transports, at a pinned release (1.14.6-extended-2.7.4, based
on sing-box 1.14.6).

`install` installs curl if needed, then downloads sing-box-extended's release
build for the server's architecture (amd64, arm64, armv7 or 386), checks it against
a pinned SHA-256 sum and installs it as `/usr/bin/sing-box`, with the `sing-box`
and `sing-box@` systemd units the official sing-box packages ship. A sing-box
package already on the server (from `sing-box.app/install.sh` or the distro) is
replaced; `/etc/sing-box` is kept, and units that were running or enabled are
again. That also happens when you run `install` again on a server set up by an
earlier version; the other commands work with either. `install` then writes the
config, checks it with `sing-box check`, and enables and restarts `sing-box`. The
unit loads every `.json` file in `/etc/sing-box`, so keep other `.json` files out of
that directory.

`add-user` takes the same flags as xray's, except `--level`. Users are the
`users` entries of an inbound and are identified by `name` (naive users by
`username`). Per inbound type:

| `type`        | User entry                         | Link          | Notes |
|---------------|------------------------------------|---------------|-------|
| `vless`       | `uuid`, `flow` (vision when possible) | `vless://` | vision needs no `transport` and TLS/REALITY |
| `vmess`       | `uuid`                             | `vmess://`    | |
| `trojan`      | `password`                         | `trojan://`   | |
| `shadowsocks` | `password` (user key)              | `ss://`       | `2022-blake3-*` methods only; the client password is `<server key>:<user key>` |
| `hysteria2`   | `password`                         | `hysteria2://`| needs `tls` with a certificate; salamander `obfs` is passed on |
| `tuic`        | `uuid`, `password`                 | `tuic://`     | needs `tls` with a certificate |
| `naive`       | `username` (the user name), `password` | `naive+https://` or `naive+quic://` | needs `tls` with a certificate; clients use HTTP/2, or HTTP/3 when the inbound's `network` is `udp` |

NaiveProxy (`naive`) has the most to gain from a real domain and certificate:
its client is Chromium's network stack, so its TLS and HTTP/2 look like a
browser's. `configs/sing-box/naive.json` gets the certificate from Let's Encrypt
(set your domain in `server_name` and `domain`, pointed at the server first). Naive
users connect with client apps that support NaiveProxy, such as NekoBox, Karing,
v2rayN or the official sing-box apps. The sing-box client config
(`--output client-config`) needs a sing-box built with the naive outbound (the
official releases). sing-box-extended isn't, so a naive user can't be a [split
routing exit](#split-tunneling-through-several-exits), and the app can't connect
as one.

With REALITY, sing-box accepts one SNI, `tls.server_name`; `--sni` must match
it. `--output client-config` prints a sing-box client config with a mixed
(SOCKS + HTTP) proxy on `127.0.0.1:2080`.

Unlike xray, a sing-box settings file may have no inbounds, e.g. when its
input comes from a connector. XHTTP is a sing-box-extended transport (`transport.type:
"xhttp"` with `path`, `mode` and `x_padding_bytes`; stock sing-box rejects it), which is
what this project installs, so a sing-box XHTTP inbound takes xray and sing-box-extended
clients alike. Without `--inbound`, `add-user` picks the first VLESS + REALITY + XHTTP
inbound, else the first user inbound.

On reinstall, users of an inbound are kept when its tag and `type` stay the
same (for shadowsocks, also the `method`, since user keys are sized for it).

The app can also install NaiveProxy on a node **without sing-box**: pick the
`naiveproxy` backend in the install panel. It sets up Caddy with klzgrad's
forwardproxy plugin (the naive server) as `naiveproxy.service`, from a small JSON
settings file (`configs/naiveproxy/naive.json`): `domain` (required; Caddy gets its
certificate over ACME, so point it at the node first), optional `email`, `port`
(443), `probe_resistance`, `acme_ca` and `users` (passwords may be
`{{RANDOM_PASSWORD}}`). Users are added and removed like the other backends', and
their links are `naive+https://` or `naive+quic://`. The prebuilt Caddy is
linux/amd64 only. This is a separate server from a `naive` inbound of sing-box:
it needs no sing-box at all.

As a connector end, sing-box gets a `socks` inbound / outbound or, for
`interface`, a `tun` inbound and a `direct` outbound with `bind_interface`. As B
of an [`amneziawg` connector](#connector-install) it gets a `tun` inbound with
`auto_route: false` and a drop-in on the `sing-box` unit; that tun's traffic
follows the config's rules, split routing included, and `install-split` keeps it
(`sing-box install` drops it, like every connector).
The outbound side makes the connector the first outbound, which is only the
default route when `route.final` is unset, so it refuses configs that set it.
The one exception is a `route.final` that [split routing through several
exits](#split-tunneling-through-several-exits) set (an `exit-*` tag): the connector's
outbound is then added, but the default stays the routing's. To send traffic through
the connector there, name it as an exit.

Examples in `configs/sing-box/` (no certificates or domain needed, except for `naive.json`):

| File                        | Status | Inbounds                                              |
|-----------------------------|--------|-------------------------------------------------------|
| `vless-reality-xhttp-self-steal.json` | **recommended** | VLESS + REALITY over XHTTP (sing-box-extended) on 443, borrowing the handshake of the server's own site (needs a domain; install with `sing-box self-steal install`) |
| `vless-reality-xhttp.json`  | **recommended** | VLESS + REALITY over XHTTP (sing-box-extended) on 443, borrowing `dl.google.com`'s handshake (no domain needed) |
| `vless-reality-grpc.json`   | **alternative** | VLESS + REALITY over gRPC, port 443                |
| `vmess-ws.json`             | **alternative** | VMess over WebSocket without TLS, port 8080        |
| `shadowsocks-2022.json`     | **alternative** | Shadowsocks `2022-blake3-aes-128-gcm`, port 8388   |
| `naive.json`                | **alternative** | NaiveProxy (HTTP/2 and HTTP/3) on 443 with an `admin` user; **needs a domain**: replace `vpn.example.com`, and sing-box gets a certificate for it over ACME |
| `split-ru-socks5.json`      | **alternative** | split tunneling on server A: socks5 in on 1080, Region sites direct, the rest to server B over socks5 |
| `socks5-exit.json`          | **alternative** | server B for the above: socks5 in on 10800, everything out directly |
| `split-ru.json`             | **alternative** | the same split rules for use with connectors: socks5 on `127.0.0.1:1080`, the rest to whichever outbound a connector adds (see [the relay chain](#example-split-tunneling-through-a-relay-chain)) |
| `vless-reality-vision.json` | **legacy** | VLESS + REALITY over raw TCP with `xtls-rprx-vision`, port 443 |
| `trojan-reality.json`       | **legacy** | Trojan + REALITY over raw TCP, port 443                 |
| `multi-inbound.json`        | **legacy** | vision, gRPC, Trojan, VMess-WS and Shadowsocks on 443, 8443, 2053, 8080 and 8388, with an `admin` user on the first and third |
| `split-ru-multi.json`       | **legacy** | an entry for [split routing through several exits](#split-tunneling-through-several-exits): VLESS + REALITY vision (raw TCP) on 443 for clients, socks5 on `127.0.0.1:1080` for connectors, the same Region `direct` rules; the exits are added by `sing-box install-split` or vpn-server |
| `socks5-to-vless-reality.json` | | no inbounds (add one with a connector), everything out to an xray VLESS + REALITY vision server; fill the outbound from that server's `xray add-user --output json` |

`sing-box uninstall` stops and disables `sing-box`, deletes the config and, unless a
`sing-box@` unit still runs or is enabled, removes sing-box (the binary and units, or a
sing-box package from before) with `/etc/sing-box` and `/var/lib/sing-box`.

### Split tunneling (Region sites direct, the rest through server B)

`split-ru-socks5.json` goes on server A and `socks5-exit.json` on server B:

```sh
matswuuu-vpn --ssh root@203.0.113.20 sing-box install --settings configs/sing-box/socks5-exit.json
matswuuu-vpn --ssh root@203.0.113.10 sing-box install --settings configs/sing-box/split-ru-socks5.json
```

Clients connect to A's socks5 proxy on port 1080 as user `admin`. The password
is generated on the first install and kept on reinstall; read it from
`/etc/sing-box/config.json` on A. A sends traffic **directly** when:

- the destination is a private address,
- the domain ends in `.ru`, `.su`, `.рф`, `.рус`, `.москва`, `.дети`,
  `.moscow` or `.tatar`,
- the domain is in [`geosite-category-ru`](https://github.com/SagerNet/sing-geosite)
  (Region sites on other TLDs, e.g. `vk.com`), or
- the destination IP is in [`geoip-ru`](https://github.com/SagerNet/sing-geoip).

Everything else goes to B (`route.final`), which sends it out directly. A
downloads both rule sets from GitHub when it starts, and refreshes them later.

Before installing, edit both files:

- In A, set `server` of the `server-b` outbound to B's address.
- Replace `REPLACE_WITH_SHARED_SECRET` with the same long random password in
  both files. A placeholder would not work here, because each server would
  generate a different value.

The geoip rule only applies when a client sends an IP address. When a client
sends a domain (socks5h, which most apps do), A routes by domain and does not
resolve it, so DNS for foreign sites happens on B. socks5 is not encrypted:
restrict B's port 10800 to A's address in B's firewall, and A's port 1080 to
your clients. Because `route.final` is set, `connector install` refuses to add
an outbound to A; the `server-b` outbound already does that job.

`cargo test -p vpn-core -- --ignored` with `sing-box` in `PATH` runs
`sing-box check` on every example (with a user in each inbound) and on the
client config made for each user; `cargo test -p vpn-api -- --ignored` checks
every example connector on sing-box too.

### Split tunneling through several exits

An entry node (usually in region) runs sing-box: Region sites go out directly, and
everything else goes to one of several exit nodes, chosen by the destination's country. You
don't write the exits' outbounds by hand. Each exit gets a protocol user, `exit-<entry>`, on
an inbound it already has, and the entry's sing-box connects as that user (encrypted,
usually VLESS + REALITY on the exit's port 443, so no new port is opened).

```
client ─vless─▶ entry (RU): sing-box ─┬─▶ direct              private, Region TLDs, geosite-category-ru, geoip-ru
                                      ├─▶ exit-nl1 ┐ exit-country-nl (urltest)   .nl and geoip-nl
                                      ├─▶ exit-nl2 ┘
                                      ├─▶ exit-de                                .de, geoip-de, and the default
                                      └─▶ connector-…-out (through exit-<name>)  a connector named as an exit
```

From the command line:

```sh
matswuuu-vpn --ssh root@203.0.113.10 sing-box install-split \
  --settings configs/sing-box/split-ru-multi.json \
  --exit nl1=root@203.0.113.21 --exit nl2=root@203.0.113.22 \
  --exit de=root@203.0.113.30,protocol=sing-box,country=DE \
  --default country:DE --service openai,anthropic=US,NL
matswuuu-vpn --ssh root@203.0.113.10 sing-box add-user alice    # client link to the entry
```

| Flag | Default | |
|------|---------|-|
| `--settings FILE` | none: the routing is merged into the installed config | entry settings; the install and the routing go live together, in one write and one restart |
| `--exit SPEC` | required, repeatable | `NAME=SSH_DESTINATION[,protocol=xray\|sing-box][,instance=NAME][,inbound=TAG][,host=ADDRESS][,country=CC]`, or `NAME=connector:ID[,country=CC]` for a connector already on the entry. The outbound is tagged `exit-NAME` |
| `--default EXIT` | `auto` | `route.final`: an exit `NAME`, `country:CC` (the fastest exit there), or `auto` (the fastest of all exits) |
| `--service RULE` | none | `GEOSITE[,…]=CC[,…]`: those sing-geosite lists go to the first listed country that has an exit |
| `--blocked-in-region-domain-suffix` | none | domains blocked in region, checked before Region; target is foreign; repeatable |
| `--blocked-in-region-domain-keyword` | none | blocked-in-region domain keywords; checked before Region; repeatable |
| `--blocked-in-region-domain-rule-set` | none | verified sing-geosite / custom domain rule-set tags for blocked-in-region; repeatable |
| `--blocked-in-region-ip-cidr` | none | blocked-in-region IP / CIDR, checked before `geoip-ru`; repeatable |
| `--blocked-in-region-ip-rule-set` | none | verified sing-geoip / custom address rule-set tags; repeatable |
| `--blocked-in-region-target` | `route.final` | foreign target tag; never `direct`, `block`, `freedom`, or `region_gateway` |
| `--available-only-inside` | none | domain suffixes available only inside region; checked before Region; `direct` / `region_gateway`; repeatable |
| `--region-gateway` | `direct` | separate Region outbound tag; blocked checks stay foreign; generated `exit-*` can't be used |
| `--dns-direct` / `--dns-remote` | `local` / `1.1.1.1` | resolver for Region domains; DoH server (an IP) for the rest |
| `--no-resolve` | | don't resolve domains on the entry (see DNS below) |
| `--entry-name NAME` | the `--ssh` host | the exits' users are called `exit-NAME` |
| `--remote-sudo` | | `sudo -n` on the exits |

An exit's country is the one you give, or the one the exit itself reports: the CLI runs `curl`
on the exit against Cloudflare's `/cdn-cgi/trace`, ipinfo.io and ifconfig.co, and keeps the
answer two of them agree on. Only the exit's own address reaches those services. Nothing is
sent from the machine running the CLI, the app or vpn-server.

Running `install-split` again is safe. An exit whose `exit-NAME` outbound still points at the
same server keeps it, with its secrets; only new exits get a new user. Exits left out
disappear from the entry, along with their country groups, rules and rule sets. An exit needs
an xray or sing-box inbound over raw TCP (vision), gRPC, WebSocket, HTTPUpgrade or XHTTP (or a
sing-box shadowsocks/trojan/hysteria2/tuic one; not naive, see [sing-box](#sing-box)). XHTTP exits need the entry to run
sing-box-extended, which `sing-box install` puts there; mKCP exits can't work. Where TCP to
the exit stalls, put a [`vless-kcp` connector](#connector-install) behind the entry's xray
relay and name it as an exit.

**Routing order.** The settings file's own rules stay; `apply` inserts generated checks at
the proper point and removes only what it previously generated. The generated order (with
shipped `split-ru*` checks counted in their Region slots) is:

1. `sniff`;
2. private addresses → `direct`;
3. **blocked in region, by domain** (checked BEFORE any Region check): `domain_suffix`,
   `domain_keyword`, `domain_rule_sets` → `blocked_in_region.target`, or `route.final` when
   unset. `.ru`, `.xn--p1ai`, `vk.com`, `yandex.com`, `ozon.ru`, `gosuslugi.ru`, … can be
   listed. Blocked target must be a foreign `exit-*`, `connector-*-out`, other existing
   foreign outbound, or `route.final`; never `direct`, `block`, `freedom`, or `region_gateway`;
4. `resolve` when needed for address checks, so blocked/Region/`geoip-ru` address matching
   sees the address;
5. **blocked in region, by address**: `ip_cidr`, `ip_rule_sets` → foreign target;
6. **`available_only_inside`**: domain suffixes checked before Region checks →
   `region_gateway` or `direct`. `blocked_in_region` still wins;
7. Region domain checks: `REGION_DOMAIN_SUFFIXES` (`.ru`, `.su`, `.рф`, `.рус`, `.москва`,
   `.дети`, `.moscow`, `.tatar`, in rendered/punycode form), `geosite-category-ru`, shipped
   explicit domains → `region_gateway` or `direct`. Anything else on Region sites is
   `available_only_inside` or your own earlier rule;
8. Region address checks: `geoip-ru`, explicit Region CIDRs (as user rules); `resolve` if
   needed → `region_gateway` or `direct`;
9. generated `services`; `services` never override `blocked_in_region`, `available_only_inside`
   or Region matching that already matched; `blocked_in_region` always wins. The first rule a
   destination matches wins;
10. generated country rules → `exit-*`; `blocked_in_region` was checked first, so a site
    blocked in region can't fall through to `direct`;
11. `route.final`: a foreign exit (`exit-*`, connector `exit-*`, …); never `direct` for
    generated output.

**Region gateway.** `region_gateway: Option<String>` names an existing outbound (`direct`
or a separate Region gateway; not a generated `exit-*`). When set, Region checks target it
instead of `direct`, and `available_only_inside` targets it. It is separate from
`blocked_in_region.target`, which is always foreign.

Only rule sets something refers to are added, as remote `.srs` files from SagerNet's
sing-geoip / sing-geosite (or a custom local/remote list you provide), downloaded directly by
the entry (`download_detour: direct`). sing-geosite has no per-country lists (`geosite-de`
doesn't exist), so countries match by TLD and geoip. A service or blocked rule-set name that
no verified list provides keeps sing-box from starting, because its rule set can't be
downloaded; verify upstream `.srs` availability. No blocked/available-only-inside list name
is assumed. sing-geosite has no per-country lists (`geosite-de` doesn't exist).

**CLI.** `install-split` accepts `--blocked-in-region-domain-suffix`, `--blocked-in-region-domain`
(alias), `--blocked-in-region-domain-keyword`, `--blocked-in-region-domain-rule-set`,
`--blocked-in-region-ip-cidr`, `--blocked-in-region-ip`, `--blocked-in-region-ip-rule-set`,
`--blocked-in-region-target`, `--available-only-inside`, `--region-gateway`. `vpn-server`
and the app expose `blocked_in_region`, `available_only_inside`, `region_gateway` /
`blockedInRegion*`, `availableOnlyInside`, `regionGateway`. JSON `RoutingPlan` fields are
optional with serde defaults; `deny_unknown_fields` still applies.

Blocked checks include domain + address and come first; `available_only_inside` comes before
Region. `direct` / `block` fallback for blocked-in-region or foreign output is never used.
**DNS.** Region domains (the TLDs and `geosite-category-ru`) are resolved by the entry's own
resolver (`dns-direct`, `type: local`). Everything else goes over DoH to 1.1.1.1 through the
default exit (`dns-remote`), so lookups of foreign sites neither leak from the entry nor get
Region answers, and geoip matches the addresses the exit would reach. `route.default_domain_resolver`
is `dns-direct`, for exits given by domain name. With `--no-resolve` there is no `resolve`
rule: domains reach the exits as they are and are resolved there (socks5h style), and geoip
rules then only match connections to bare addresses.

**What it owns.** Every run first removes what an earlier run added, then adds the new plan:
outbounds tagged `exit-*`, rules whose outbound is an `exit-*` tag, the `resolve` rule and the
`geoip-ru` rule after it, `route.final` when it is an `exit-*` tag, the `dns-direct` /
`dns-remote` servers with their rules, and `geoip-*` / `geosite-*` rule sets nothing refers to
any more. Inbounds, users, your own rules and outbounds, and connector entries stay. An empty
plan (vpn-server with no exits left) puts the settings file's routing back.

**Connectors.** A connector's outbound can be an exit (`NAME=connector:ID`). The generated
config reaches it through a one-member selector, `exit-NAME`, so every generated reference
stays an `exit-*` tag. `connector install` still works on a split-routed entry: it adds the
outbound without making it the default (see [sing-box](#sing-box)). Reinstalling the entry
drops its connectors, as always; apply them again, then the routing.

**With vpn-server** (admins; the app's *Split routing* button on a sing-box protocol does the
same):

```sh
curl ... -X PUT https://localhost:8443/api/v1/nodes/$ENTRY/protocols/$SINGBOX/routing -d '{
  "exits": [
    { "kind": "node", "node": "'$NL1'", "protocol": "'$XRAY1'" },
    { "kind": "node", "node": "'$DE'", "protocol": "'$SB'", "inbound": "vless-reality" },
    { "kind": "connector", "connector": "'$CONNECTOR'", "country": "US" }
  ],
  "default": { "country": "DE" },
  "services": [{ "geosite": ["openai", "anthropic"], "countries": ["US", "NL"] }],
  "dns": { "direct": "local", "remote": "1.1.1.1", "resolve": true }
}'
```

`default` is `"auto"`, `{"node": id}`, `{"connector": id}` or `{"country": "DE"}`. The answer
(and `GET /routings`) shows the exits as applied, with their tags, countries and users,
`final`, and any `warnings` (an exit with no country, a default that fell back to `auto`).
`DELETE …/routing` takes the routing off the entry and removes the exits' users from their
nodes; `?forget=true` only forgets it. The server keeps the routing in `state.json` and
applies it again by itself:

- when an exit node, protocol, connector or exit user is forgotten or uninstalled. The exit
  leaves the routing, and a default that named it falls back to `auto`;
- when an exit's protocol is reinstalled. Its user is kept, as users always are;
- when an exit node's country or name changes, or a connector named as an exit is installed
  again (the routing follows the new one);
- when the entry is reinstalled: the routing goes in with the install, in the same write.

A re-application only touches the entry when the result differs from what it applied last.
If one fails (a node is down), the routing's `error` says why until the next one succeeds.

Nodes have a country (ISO 3166-1 alpha-2) for this. Set it in the node editor (`"country"` in
`PUT /nodes/{id}`; `null` or `""` goes back to the detected one), or have the node report it:
`POST /nodes/{id}/detect-country`, done automatically on the first successful *Check* and when
a routing needs an exit's country. Detection runs `curl` on the node, as above.

## AmneziaWG

```sh
matswuuu-vpn --ssh root@203.0.113.10 amneziawg install --settings configs/amneziawg/basic.json
matswuuu-vpn --ssh root@203.0.113.10 amneziawg add-user alice --output qr
matswuuu-vpn --ssh root@203.0.113.10 amneziawg add-user bob --allowed-ips 10.8.0.0/24 > bob.conf
matswuuu-vpn --ssh root@203.0.113.10 amneziawg remove-user alice
matswuuu-vpn --ssh root@203.0.113.10 amneziawg --interface awg1 uninstall
```

| Flag               | Env                          | Default              |
|--------------------|------------------------------|----------------------|
| `--interface NAME` | `MATSWUUU_VPN_AWG_INTERFACE` | `awg0`               |
| `--host HOST`      | `MATSWUUU_VPN_HOST`          | host part of `--ssh` |

The interface's config is `/etc/amnezia/amneziawg/NAME.conf`, run by the
`awg-quick@NAME` systemd unit; use another `--interface` for a second server
on the same machine.

`install` installs AmneziaWG from Amnezia's packages if `awg` is missing (the
Launchpad PPA on Ubuntu and Debian, Copr on Fedora/RHEL; the kernel module is
built with DKMS, so the running kernel's headers must be available and APT
source repositories get enabled), plus iptables. If APT can't install
`amneziawg-tools` (Ubuntu 26.04's PPA doesn't publish it for the `amd64v3`
variant, for example), the tools are built from the upstream release instead. Then it writes the interface
config, and enables and restarts `awg-quick@NAME`. The settings file is JSON,
and every field is optional, so `{}` works:

| Field          | Default             | |
|----------------|---------------------|-|
| `listen_port`  | `51820`             | UDP port |
| `address`      | `10.8.0.1/24`       | server's tunnel address; clients get the free addresses of the subnet |
| `private_key`  | kept, or generated  | server key (base64) |
| `mtu`          | awg-quick's choice  | server and client MTU |
| `dns`          | `1.1.1.1`, `1.0.0.1`| DNS servers put into client configs |
| `nat`          | `true`              | masquerade client traffic and turn on IPv4 forwarding while the interface is up |
| `version`      | unset               | `"1.0"` or `"3.1"`: generate random parameters for that AmneziaWG version |
| `obfuscation`  | kept, or generated  | AmneziaWG parameters, copied into the server and every client config as given; with `version`, overrides of single generated parameters |

With neither `version` nor `obfuscation`, the first install generates
`version` 1.0 parameters, and reinstalls keep whatever the config has. The
generated values follow the AmneziaWG docs
([amneziawg-go](https://github.com/amnezia-vpn/amneziawg-go#configuration)):

| Parameter                | `1.0`                               | `3.1` |
|--------------------------|-------------------------------------|-------|
| `Jc` / `Jmin` / `Jmax`   | 4-12 / 8 / 80                       | the same |
| `S1`-`S4`                | `S1`, `S2` 15-150, `S1 + 56 != S2`  | one value of 15-32 for all four: equal paddings are what the docs advise with random trailers, header protection needs at least 12, and `S4` pads every data packet |
| `H1`-`H4`                | distinct numbers in 5-2^31-1        | random ranges in 5-2^31-1 that don't overlap |
| `HeaderProtectionKey`    | -                                   | a new key (like `awg genkey`) |
| `RandomTrailers`         | -                                   | `1` |

Every AmneziaWG version understands 1.0 parameters. Only clients of
AmneziaWG 3.1 or newer can connect to a 3.1 server. 3.1 leaves out a few
parameters on purpose. `DisableCookies` also turns off the protection against
handshake floods. `ContentPaddingAddition` would replace the random trailers
on data packets. The timings keep WireGuard's defaults. Set any of them in
`obfuscation` if you want them. The version is stored as a
`# AwgVersion = ...` comment in the interface config. A reinstall with the same
`version` keeps the generated values, so client configs keep working. If an
override changed one of them, the reinstall keeps the overridden value. A
different `version` generates new ones, and every user then needs a new config
from `add-user`. Since `S4` pads every data packet, a 3.1 server should get an
`mtu` a bit below awg-quick's usual 1420, e.g. 1380, so full-size packets
aren't fragmented.

```json
{ "version": "3.1", "mtu": 1380, "obfuscation": { "I1": "<b 0xc000><r 16>" } }
```

Without `version`, `obfuscation` is the complete parameter set, written
exactly as given. Besides `Jc`/`Jmin`/`Jmax`, `S1`-`S4`, `H1`-`H4` and the
`I1`-`I5` signature packets, it takes the 3.x parameters:
`HeaderProtectionKey` (a 32-byte base64 key), `RandomTrailers` and
`DisableCookies` (`true`/`false`, written as `1`/`0`), and the 16-bit ranges
`ContentPaddingAddition`, `RekeyAfterTime`, `RekeyTimeout`, `RejectAfterTime`,
`KeepaliveTimeout` and `MaxHandshakeAttempts` (`x` or `x-y`, at most 65535).
Values are checked before anything is written. The checks catch combinations
AmneziaWG would refuse when the interface comes up: `Jmin` above `Jmax`,
overlapping `H1`-`H4` ranges, and a `HeaderProtectionKey` with any of `S1`-`S4`
below 12 (an unset padding counts as 0). String values may be placeholders,
e.g. `"{{RANDOM_BASE64_32}}"` for `HeaderProtectionKey`. Only clients of a
version that knows a parameter can connect.

Reinstalling keeps the peers. When the settings leave out `private_key`, or
both `version` and `obfuscation`, it also keeps the server key or the
parameters, so existing client configs keep working.

`uninstall` stops and disables `awg-quick@NAME` (its `PostDown` undoes the NAT
rules) and deletes the interface's config with its peers. Once no other
interface is configured, up or enabled, AmneziaWG itself goes too: the kernel
module, the packages and the repository `install` added (or the tools it built
from source), and `/etc/amnezia`. The source repositories `install` enabled for
the DKMS build and iptables stay.

`add-user` adds a `[Peer]` named by a `# Name = USER` comment, with the next
free address and a preshared key. The client's keys are generated locally, and
the server keeps only the public one. Its `.conf` (the `link` / `client-config`
output, also as a QR code) can only be had from `add-user`: adding the same
name again replaces the peer and issues new keys. Peer changes are applied with
`awg syncconf`, without dropping other clients. If applying a config fails, the
previous file is restored and applied again.

| Flag                 | Default                          |
|----------------------|----------------------------------|
| `--address HOST`     | `--host`                         |
| `--port PORT`        | the server's `listen_port`       |
| `--allowed-ips CIDRS`| `0.0.0.0/0,::/0` (full tunnel)   |
| `--dns IPS`          | the settings' `dns`              |

AmneziaWG can be one connector end: A of an [`amneziawg`
connector](#connector-install), which sends its clients into a sing-box or xray
tun on the same server, so that instance's routing (split routing included)
applies to them. `uninstall` removes those connectors' policy routing, route
scripts and drop-ins. The other direction, xray or sing-box traffic through an
AmneziaWG tunnel, is an `interface` connector with outbound `awg0` applied to
that instance.

### Example: AmneziaWG clients through split routing, xray relays and two exits

AmneziaWG clients connect to the Region server A. Their packets enter
sing-box on A, which sends Region sites out directly and the rest, by country,
to one of two xray relay instances on A, each forwarding over VLESS to its own
exit (NL on B, DE on C):

```
client ─awg─▶ A: awg0 ─tun─▶ A: sing-box ─┬─▶ direct (Region sites)
                                          ├─socks─▶ A: xray@nl ─vless─▶ B (NL): xray ─▶ internet
                                          └─socks─▶ A: xray@de ─vless─▶ C (DE): xray ─▶ internet
```

```sh
A=root@203.0.113.10 B=root@203.0.113.20 C=root@203.0.113.30
# exits: no public inbound of their own, only the connectors'
matswuuu-vpn --ssh $B xray install --settings configs/xray/relay.json
matswuuu-vpn --ssh $C xray install --settings configs/xray/relay.json
# A: AmneziaWG, two relay instances, sing-box
matswuuu-vpn --ssh $A amneziawg install --settings configs/amneziawg/basic.json
# (relay.json's local-test inbound is on 127.0.0.1:10810; the second relay needs another port)
sed 's/10810/10820/' configs/xray/relay.json > relay-de.json
matswuuu-vpn --ssh $A xray --instance nl install --settings configs/xray/relay.json
matswuuu-vpn --ssh $A xray --instance de install --settings relay-de.json
matswuuu-vpn --ssh $A sing-box install --settings configs/sing-box/split-ru-multi.json
# relays -> exits (VLESS + REALITY + XHTTP, TCP 8443 on B and C; use vless-kcp where TCP stalls)
matswuuu-vpn connector install --type vless --settings configs/connectors/vless-chain.json \
  --server-a $A --instance-a nl --server-b $B
matswuuu-vpn connector install --type vless --settings configs/connectors/vless-chain.json \
  --server-a $A --instance-a de --server-b $C
# sing-box -> relays (socks5 on loopback; one settings file per relay, its own id and port)
echo '{ "id": "to-nl", "port": 10811 }' > to-nl.json
echo '{ "id": "to-de", "port": 10812 }' > to-de.json
matswuuu-vpn connector install --type socks5 --settings to-nl.json \
  --server-a $A --protocol-a sing-box --server-b $A --instance-b nl
matswuuu-vpn connector install --type socks5 --settings to-de.json \
  --server-a $A --protocol-a sing-box --server-b $A --instance-b de
# AmneziaWG clients -> sing-box
matswuuu-vpn connector install --type amneziawg --settings configs/connectors/amneziawg-singbox.json \
  --server-a $A --protocol-a amneziawg --interface-a awg0 --server-b $A --protocol-b sing-box
# routing last: the connectors as exits
matswuuu-vpn --ssh $A sing-box install-split \
  --exit nl=connector:to-nl,country=NL --exit de=connector:to-de,country=DE --default nl
matswuuu-vpn --ssh $A amneziawg add-user alice --output qr
```

The relays' `vless-chain.json` connectors share the id `a-to-b` and so the tag
`connector-a-to-b-out`, which is fine: each lives in its own instance. The
socks5 connectors into sing-box need distinct ids, since both go into the same
config.

**Reinstall order.** Reinstalling sing-box (`sing-box install`, or
`install-split --settings`) drops every connector on it: the socks5 outbounds
to the relays and the AmneziaWG tun. Until the tun is back, fail-closed
AmneziaWG clients have no internet. Apply the connectors again (socks5 ones,
then the `amneziawg` one), then the routing last (`install-split` without
`--settings`), since its exits name the connectors. Reinstalling a relay
instance drops its two connectors (the socks5 inbound and the VLESS outbound):
apply both again. Reinstalling AmneziaWG keeps the routing: its drop-in sets it
up again when the interface restarts.

Examples in `configs/amneziawg/`:

| File                | |
|---------------------|-|
| `basic.json`        | the defaults written out, with generated parameters |
| `awg2-ranges.json`  | AmneziaWG 2.0 parameters: `S3`/`S4` and `H1`-`H4` ranges, MTU 1280. Change the values before using it, since a published set is easier to fingerprint. |
| `awg3-random.json`  | `version` 3.1: random 3.1 parameters with header protection and random trailers, MTU 1380 |
| `awg3.1-ranges.json`| AmneziaWG 3.1 parameters written out: equal `S1`-`S4`, `H1`-`H4` ranges, a `HeaderProtectionKey` generated on the first install, `RandomTrailers`, MTU 1380. Change the values before using it, since a published set is easier to fingerprint. |

## vpn-server (several people, one place)

`vpn-server` (`crates/vpn-server`) is a daemon that manages VPN nodes for
several people. It keeps:

- **nodes**: machines it reaches over SSH (key or password; host keys are
  pinned), or the machine it runs on;
- the **protocols** installed on each node through it: xray, named xray
  instances, sing-box;
- its own **accounts**, which log in with an API key. An account is the same
  identity as its **user** on the protocols: every subscription is named after
  its account, and there is no separate user name to set. Admins manage
  everything; other accounts can only use the nodes an admin gave them access
  to, and add their own **subscriptions** there (protocol identities with their
  client configs).

Each account has a **subscription URL** (`/sub/<token>`) that v2rayNG, Hiddify,
Nekobox, Streisand and similar apps import. It returns the links of all the
account's subscriptions, base64-encoded one per line, and client apps pick up
changes when they refresh it.

### Set it up

The easiest way is the GUI: *Home → Create a new server* installs it on a
machine over SSH (see [below](#gui-app-android-ios-windows-macos-linux)). By hand, on
a Linux machine with systemd, as root:

```sh
cargo build --release -p vpn-server --target x86_64-unknown-linux-musl   # a static binary
install -m 755 target/x86_64-unknown-linux-musl/release/vpn-server /usr/local/bin/
vpn-server init --host 203.0.113.10        # prints the admin key and the certificate fingerprint
vpn-server serve                           # or as a systemd service, see below
```

```ini
# /etc/systemd/system/vpn-server.service
[Unit]
Description=matswuuu-vpn server
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/vpn-server --data-dir /var/lib/vpn-server serve
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

| Command                   | What it does |
|---------------------------|--------------|
| `vpn-server init`         | Creates the config, a self-signed certificate and the admin account (always named `admin`), and prints the admin's key (shown once). Running it again keeps everything. `--new-admin-key` issues a new key for the admin, which is how you recover a lost key. |
| `vpn-server serve`        | Runs the server. |
| `vpn-server fingerprint`  | Prints the certificate fingerprint, to compare with the one the app shows. |

`init` options: `--listen ADDR` (default `0.0.0.0:8443`), `--host NAME` (put
in the certificate; repeatable), `--public-url URL`,
`--subscription-listen ADDR`, `--acme-domain DOMAIN` (repeatable) and
`--acme-email EMAIL` (see below), `--json`. All
commands take `--data-dir DIR` (`VPN_SERVER_DATA_DIR`, default
`/var/lib/vpn-server`). It holds:

| File          | Contents |
|---------------|----------|
| `config.json` | `listen`, `tls`, `public_url`, `subscription_listen` |
| `state.json`  | accounts (key hashes), nodes with their SSH credentials, protocols, protocol users (each account's subscriptions, and the split routing's own), cloud provider accounts with their API keys and the servers rented from them, the DNS provider with its key and the nodes' DNS records, the nodes' countries and the split routings. Mode 0600. |
| `tls/`        | the self-signed certificate and its key; with `acme`, `tls/acme/` holds the issued certificate, its key and the ACME account |

`tls` is `{"mode": "self-signed"}` (the default), `{"mode": "acme", ...}` for
a Let's Encrypt certificate the server gets and renews itself, `{"mode":
"files", "cert": "...", "key": "..."}` for a certificate from a CA, or
`{"mode": "none"}` behind a TLS-terminating reverse proxy on the same machine.
The app trusts a self-signed certificate like an SSH host key: on the first
connection it shows the fingerprint and asks. It accepts a CA's certificate as
is.

**Let's Encrypt.** `vpn-server init --acme-domain vpn.example.com
--acme-email you@example.com` writes:

```json
{"mode": "acme", "domains": ["vpn.example.com"], "email": "you@example.com",
 "challenge_listen": "0.0.0.0:80"}
```

The domain's A/AAAA records must point at the server and **TCP port 80 must
reach it**: the CA checks the domain with an HTTP-01 challenge. The server
listens on port 80 only while it gets a certificate. Until it has one it serves
the self-signed certificate. It asks for a new one when a third of the
certificate's lifetime is left (about 30 days for Let's Encrypt's 90-day
certificates) or when the configured domains change, and switches to it
without a restart. Failures are logged and retried after 15 minutes, then with
growing gaps up to 6 hours. `directory` picks another ACME CA (for tests,
Let's Encrypt staging: `https://acme-staging-v02.api.letsencrypt.org/directory`),
and `root_cert` (a PEM file) trusts a private CA's own HTTPS certificate.
Connect the app with the domain (`https://vpn.example.com:8443`), not the IP
address: the certificate names only the domain.

VPN apps refuse self-signed certificates when they fetch subscriptions. With
the default TLS, set `subscription_listen` (e.g. `0.0.0.0:8080`) to serve
`/sub/...`, and nothing else, over plain HTTP. Then set `public_url` to
`http://<host>:8080` so the subscription URLs point there. Plain HTTP exposes
the URL and links to anyone who can watch the traffic, so a CA certificate
(`acme` or `files`) is the better choice where you have a domain.

Open the port in the firewall. The server runs as root because it also manages
the machine it runs on. Changing `config.json` takes a restart. `init` may run
while the server is up: the server picks up changes to `state.json`.

### API

JSON over HTTPS under `/api/v1`, with `Authorization: Bearer <key>`. The
endpoints and who may call them are listed in `crates/vpn-server/src/api.rs`,
which also holds the request and response types. Some behaviour to know about:

- `POST /nodes/{id}/protocols` installs a backend on a node, or reinstalls it
  (same backend, instance and config path). It works like `xray install`. The
  response is the protocol plus `notes`: what its ports were opened in on the node,
  or why they couldn't be. `POST /connectors` puts the same after each step.
- A node's first connection fails with `unknown_host_key`, which carries the
  fingerprint. Trust it with `PUT /nodes/{id}/host-key`, then retry.
- `POST /users` adds a subscription: `{"node", "protocol", "account", "request"}`.
  Non-admins can only add their own, on nodes they may use. The user name is the
  account's name, whatever the request asks for; non-admins get the default
  options (the first user inbound) and only the remark is theirs to choose.
- Node errors shown to non-admins don't include the node's address or host key.
- If an account loses access to a node, or is deleted, its subscriptions are
  removed from the node first. An account with subscriptions can't be renamed:
  its users on the protocols carry its name.
- Forgetting a node or a protocol does not change the node. Its users keep
  working until they are removed there.
- `POST /nodes/{id}/protocols/{pid}/uninstall` removes the protocol from the
  node, like `xray uninstall`, then forgets it with its users and connectors
  (nothing is forgotten if the node fails). The answer has the node's `report`
  and `leftovers`: connectors whose other end, on another protocol, still has
  an outbound to it or an inbound for it, which reinstalling that protocol
  removes.
- `GET /nodes/{id}/protocols/{pid}/config` (admins) reads the protocol's config
  from the node, like `xray show-config`: `{"path", "text"}`, secrets replaced by
  `<hidden>`.
- `POST /connectors` chains two protocols of its nodes, like `matswuuu-vpn
  connector install`: `{"type": "socks5", "settings": {...}, "a": {"node",
  "protocol"}, "b": {"node", "protocol"}}`, with protocol ids from the nodes
  and the settings of `configs/connectors`. B's side is applied first. When
  the nodes differ, A reaches B at B's public address, or its host if B has
  none. Installing a protocol again drops its connectors, as on the command
  line. `"type": "amneziawg"` goes from an AmneziaWG protocol (`a`) to a
  sing-box or xray protocol (`b`) of the same node; other ends, or AmneziaWG in
  another type, are refused with `400` before any node is touched. Its
  `InstalledConnector` has `"port": null`. Uninstalling B lists it in
  `leftovers` (AmneziaWG still routes its clients into the gone tun).
- `PUT /nodes/{id}/protocols/{pid}/routing` sets the split routing of a
  sing-box entry through exits on other nodes, which the server keeps and
  applies again when they change (see [Split tunneling through several
  exits](#split-tunneling-through-several-exits)). Nodes have a `country`,
  set by hand or detected on the node (`POST /nodes/{id}/detect-country`).
- The server remembers which connectors it installed, without their settings
  or secrets: `GET /connectors` lists them (`id`, `name` from the settings,
  `type`, `a`, `b`, `port`), and the app draws them on its network map.
  Installing one with the same `name` on the same output (A) or input (B)
  replaces the old one. `DELETE /connectors/{id}` only forgets one; like
  forgetting a node or protocol, it doesn't change the nodes. Connectors on a
  forgotten or reinstalled protocol are forgotten with it.

```sh
curl --cacert /var/lib/vpn-server/tls/cert.pem https://localhost:8443/api/v1/me \
  -H "Authorization: Bearer $KEY"
```

### Moving the server to another machine

Four admin endpoints move a vpn-server, with everything it keeps, to a vpn-server on another
machine. The app does all of it in one step (see [Servers](#servers)):

1. `POST /migration/export` on the old server freezes it, then returns everything in its
   `state.json`, secrets included (node credentials, provider keys, API key hashes, subscription
   tokens): `{"format": 1, "version", "exported", "state"}`. Keep it as secret as `state.json`.
   Operations that were already running finish first. A server with a cloud server still being
   set up or deleted refuses (`409`) until that is done.
2. `POST /migration/import` on the new server, with `{"bundle": <the export>, "local_node",
   "replace"}`, replaces its accounts, nodes, users, connectors, cloud and DNS providers with
   the export's. Every account keeps its key and its subscription token, and the new server's
   own key stops working. Without `"replace": true` the new server refuses if it already has
   anything besides the admin account `init` made. The new server refuses an export from a
   newer vpn-server.
3. `POST /migration/complete` on the old server, with `{"moved_to": "https://<new>:8443"}`,
   records where it went. Or `POST /migration/cancel` lets it manage everything again (do this
   only if no other server took over).
4. Optionally, `POST /migration/uninstall` on the old server, with `{}` or `{"protocols":
   true}`, clears it off its machine once it has moved. It answers `202` with what it will
   remove, then a transient systemd unit stops and disables its service and deletes the unit
   file, the binary and the data directory. The data directory holds the state with its secrets,
   and the self-signed certificate. A unit file outside `/etc/systemd/system`, a binary outside
   `/usr/local` or `/opt` (from a package or Nix), and `tls` files outside the data directory
   stay. A server that doesn't run as a systemd service refuses (`409`). With `"protocols":
   true` it first uninstalls the protocols of its own machine's node, like `POST
   /nodes/{id}/protocols/{pid}/uninstall`, and reports them (`report`, `leftovers`). Only ask for
   that if the new server forgot that node: otherwise those protocols serve its VPN users. The
   machine's firewall and fail2ban stay.

`local_node` says what becomes of the old server's own machine, its `local` node, since `local`
means the new machine there. It is required when there is such a node:

- `{"mode": "ssh", "host", "port", "user", "auth", "sudo", "host_key"}`: the new server
  reaches it over SSH, with its protocols and users.
- `{"mode": "forget"}`: the new server forgets it with its protocols, users and connectors.
  Nothing changes on the machine, and its DNS record stays. Its cloud server stays, no longer
  a node, so the new server can still delete it at the provider.

From the export on, the old server changes nothing. It answers every other request with `409`
`moved`. It still answers reads, and `GET /me` shows `server.migration` (`state`: `migrating` or
`moved`, `moved_to`). It serves the subscriptions as they were at the export and runs no
background work (the new server picks that up). Stop it on the old machine once everyone has
switched, or uninstall it as above. Subscription URLs keep their token but take the new server's address, so subscribers
import them again (unless `public_url` is a name you point at the new machine). `public_url`,
`subscription_listen` and TLS are in `config.json`, which does not move: set them on the new
server.

To move it by hand without the API: stop the old server, copy its `state.json` into the new
server's data directory, start the new server, and make the old local node an SSH node with
`PUT /nodes/{id}`.

### Updating vpn-server

vpn-server updates itself to a release from GitHub (the app's *Update* button and *Update
automatically* switch use this):

- `GET /server/update` returns the running `version`, the `auto` setting, and what the last check
  found: `latest` (the newest stable release with a build for this machine), `available`,
  `checked`, `error`, and `updating`. On machines it can't update itself on (not Linux, or no
  release build for the architecture) it also returns `unsupported`.
- `POST /server/update/check` looks for a new release right away.
- `PUT /server/update` with `{"auto": true}` turns automatic updates on. The setting is kept in
  `state.json`.
- `POST /server/update` with `{}` installs the newest stable release, if it is newer. With
  `{"tag": "v0.3.0"}` it installs that release, which may also be an older one.

The server checks GitHub for a new stable release a minute after it starts, then every hour.
With `auto` on, it installs a new release as soon as it finds it (pre-releases never). To install
one, it downloads the release's build for its architecture, checks it against the release's
`SHA256SUMS.txt`, and checks that the binary runs and reports the expected version. It then moves
the binary over its own and keeps the old one next to it as `vpn-server.previous`. It answers
`202 {"from", "to"}`, stops taking changes (`503`), lets the operations already running finish,
and re-executes itself as the new binary. It keeps the same process, so systemd doesn't notice,
and is back after a few seconds. The machine needs `curl` or `wget`, `sha256sum` and `tar`, and
the binary's directory must be writable (it is for a server set up by the app, which runs as
root). A server that has moved to another machine doesn't update itself automatically. To go
back to the previous version, run `mv /usr/local/bin/vpn-server.previous
/usr/local/bin/vpn-server && systemctl restart vpn-server`.

Servers older than this have no `/server/update`. The app updates them over SSH instead (*Update
over SSH* on the *vpn-server* card on *Home*): it replaces the binary the `vpn-server` systemd service runs
and restarts the service. The data directory, keys and certificate stay as they are. To do the
same by hand, download a release archive, replace `/usr/local/bin/vpn-server` with the
`vpn-server` binary in it, and run `systemctl restart vpn-server`.

### Cloud providers: renting new servers

vpn-server can rent servers from a cloud provider, protect them on their first boot and add
them as nodes. Oracle Cloud (OCI) is the provider implemented so far. All of it is for admins,
under `/api/v1/cloud` (types in `crates/vpn-server/src/api.rs`, the provider interface in
`crates/vpn-server/src/cloud/mod.rs`).

**Add a provider account** with an OCI API signing key (*Profile → API keys → Add API key*
shows every field but the key):

```sh
curl ... -X POST https://localhost:8443/api/v1/cloud/providers -d '{
  "name": "oci",
  "config": {
    "kind": "oracle",
    "region": "eu-frankfurt-1",
    "tenancy": "ocid1.tenancy.oc1..aaaa...",
    "user": "ocid1.user.oc1..aaaa...",
    "fingerprint": "12:34:...:ef",
    "private_key": "-----BEGIN PRIVATE KEY-----\n..."
  }
}'
```

The key is kept in `state.json` like node credentials and is never sent back; `PUT
/cloud/providers/{id}` with an empty `private_key` keeps it. The key must be unencrypted. The
user needs `manage instance-family` and `manage virtual-network-family` in the compartment.
Optional fields:

| Field                 | Default |
|-----------------------|---------|
| `compartment`         | the tenancy (root compartment) |
| `subnet`              | a VCN and public subnet called `vpn-server`, set up on first use and shared by every server. Its security list lets nothing in, so each server's own network security group decides what reaches it. With your own subnet, its security lists apply on top of that. |
| `availability_domain` | each one in turn until one has capacity |
| `image`               | the newest Canonical Ubuntu `ubuntu_version` (`24.04`) image for the shape |
| `shapes`              | per size, e.g. `{"minimal": {"shape": "VM.Standard.A1.Flex", "ocpus": 1, "memory_gb": 6}}` |
| `boot_volume_gb`      | the image's |

| Size                | OCI shape |
|---------------------|-----------|
| `minimal` (default) | `VM.Standard.E2.1.Micro`: 1 OCPU, 1 GB (Always Free) |
| `small`             | `VM.Standard.E3.Flex`: 1 OCPU, 1 GB (paid; for when the Always Free micro has no capacity) |
| `medium`            | `VM.Standard.E4.Flex`: 1 OCPU, 8 GB |
| `high`              | `VM.Standard.E4.Flex`: 2 OCPU, 16 GB |

**Create a server:**

```sh
curl ... -X POST https://localhost:8443/api/v1/cloud/servers -d '{
  "provider": "<provider id>", "name": "edge-1", "size": "minimal",
  "firewall": [{ "protocol": "tcp", "port": 443, "description": "xray" }]
}'
```

| Field         | Default |
|---------------|---------|
| `size`        | `minimal` |
| `user`        | `vpnadmin`: the admin user to create |
| `ssh_port`    | random, 20000-60999 (never 22) |
| `ssh_sources` | anywhere; addresses or CIDR blocks SSH may come from |
| `firewall`    | nothing; `{"protocol": "tcp"\|"udp", "port", "to_port", "sources", "description"}` rules for what else may come in |
| `add_node`    | `true`: add the server as a node when it is ready |
| `dns`         | none; `{"name": "edge.example.com", "ttl"}` registers a DNS name for the server once it has its address (see [DNS names](#dns-names-for-nodes)) |

The answer (`201`) has `ssh_private_key`, the admin user's ed25519 key. **It is shown only
this once:** vpn-server does not keep it, so save it right away (`chmod 600`). The call returns
once OCI has started the server; `GET /cloud/servers/{id}` shows its `status`: `provisioning`,
`configuring` (its first-boot setup is running), then `ready`, or `failed` with a
`message`. Then: `ssh -i edge-1_ed25519 -p <ssh_port> vpnadmin@<public_ip>`.

On its first boot (cloud-init user data, before anything can log in), the server:

- creates the admin user with that key, no password, and sudo without one;
- locks root's password and drops root's keys;
- moves SSH to `ssh_port`, allows only public keys, no root login, only the admin user,
  and only an ed25519 host key;
- drops everything coming in except replies, the SSH port, the `firewall` rules and the ICMP
  that networking needs, with an nftables table (`/etc/vpn-server/firewall.nft`, loaded on
  boot). Oracle's iptables rules that reject all but port 22 are made to accept instead.
  Outgoing and forwarded traffic is left alone;
- installs fail2ban: 5 failed logins in 10 minutes ban the address for an hour, longer each
  time it comes back.

OCI also gets the rules: every server has its own network security group with exactly the SSH
rule and the `firewall` rules, so the other ports are closed before traffic reaches the
server. The first-boot script reports the SSH host key on the serial console. vpn-server reads
it from OCI's console history, pins it, logs in, checks that all of the above is in place
(`verified`), and adds the node. That node logs in as the admin user with the same key that
was returned to you, which vpn-server keeps. With `add_node: false` vpn-server forgets the
key once it has returned it, and nothing is checked over SSH. The script
logs to `/var/log/vpn-server-bootstrap.log`. It targets Debian and Ubuntu.

**Firewall:** `GET /cloud/servers/{id}/firewall`, and `PUT` with `{"rules": [...],
"ssh_sources": [...]}` to replace the rules on the server itself (once it is a ready node)
and at the provider. The answer's `applied` says where they went. Nothing is saved unless both
took the rules, so sending them again is the way to retry. Open the ports of the protocols you
install. If `ssh_sources` leaves out the address vpn-server connects from, it locks itself
out of the node.

**Delete:** `DELETE /cloud/servers/{id}` forgets its node at once and terminates the server and
its security group at OCI in the background (`202`, status `deleting`). `?forget=true` only
forgets it here and leaves it running. A provider with servers can't be deleted.
Provisioning and deleting carry on when vpn-server restarts.

**Import:** `POST /cloud/servers/import` keeps a server that a client rented and protected
itself with the same first-boot script, `ready` at once: `{"provider", "name", "size",
"provider_data", "public_ip", "ssh_port", "user", "ssh_sources", "firewall", "host_key",
"node"}`, with `provider_data` as the provider returned it. The app does this for the machine
it sets up a vpn-server on (see [Servers](#servers)), so that machine's firewall can be
changed like any other's. vpn-server can't delete the machine it runs on (`409`):
`?forget=true` stops managing it and keeps its node.

The providers' clients and the first-boot script are in the crate's `cloud` feature too
(without the routes), which the app uses to rent a server before there is a vpn-server.

### DNS names for nodes

vpn-server can register a DNS name for each node: an A record at its DNS provider that points
at the node. **Each vpn-server has one DNS provider**, Cloudflare or Namecheap. All of it is for
admins (types in `crates/vpn-server/src/api.rs`).

**Set the provider** with `PUT /api/v1/dns/provider`; `GET` shows it (or `null`), without its
secret:

```sh
curl ... -X PUT https://localhost:8443/api/v1/dns/provider -d '{"kind": "cloudflare", "api_token": "..."}'
curl ... -X PUT https://localhost:8443/api/v1/dns/provider -d '{
  "kind": "namecheap", "api_user": "me", "api_key": "...", "client_ip": "203.0.113.10"
}'
```

| Provider     | Fields |
|--------------|--------|
| `cloudflare` | `api_token`: a token with *Zone → DNS → Edit*, and *Zone → Zone → Read* unless you give `zone_id`. `zone_id` (optional) puts every record in that zone; otherwise the zone is found by the record's name. |
| `namecheap`  | `api_user`, `api_key` (*Profile → Tools → Namecheap API Access*), `client_ip`: the vpn-server's public IPv4 address, which must be on the API's whitelist. Optional: `username` (the account the domains are in; defaults to `api_user`), `sandbox: true`. The domains must use Namecheap's own DNS. |

`PUT` again with the secret left out keeps the stored one. Another kind replaces the provider,
and so does `DELETE /dns/provider`, but only while no node or server has a record there: those
records can only be deleted through the account that made them.

**Register a name** when you add a node: `POST /nodes` with `"dns": {"name":
"vpn.example.com"}`, or for a cloud server `POST /cloud/servers` with the same `dns` (the record
is made once the server has its address and becomes its node's). Later, `PUT
/nodes/{id}/dns` sets or renames a node's record and `DELETE /nodes/{id}/dns` deletes it.

| Field  | Default |
|--------|---------|
| `name` | required: the full name, in a zone of the provider's account |
| `ttl`  | `300` seconds (60-86400) |
| `ip`   | the node's address: its public address or host if that is an IPv4 address, else what that name resolves to. The vpn-server machine itself (a `local` node) needs it unless its public address is set. Not for cloud servers, which always use their own address. |

- A record of the same name that is there already is replaced. A name belongs to one node.
- New client links use the name, unless the node has a public address of its own (which still
  wins). Links already given out keep their address.
- If the provider refuses the record when a node is added, the node is added anyway: its
  record shows the `error`, and `PUT /nodes/{id}/dns` tries again. A refused `PUT` changes
  nothing.
- Renaming deletes the old record; removing the node (or deleting its cloud server) deletes
  the record too, in the background, and again after a restart if it failed. Records are only
  deleted while they still point at the node, so a name moved elsewhere meanwhile stays.
- The record doesn't follow the node's address by itself: after changing the node's host, `PUT`
  its record again.

## GUI app (Android, iOS, Windows, macOS, Linux)

`crates/vpn-app` is a [Tauri](https://tauri.app) app: a React frontend
(`crates/vpn-app/ui`, Material Design 3) over a Rust backend (`crates/vpn-app/src`).
It is a client of
[vpn-server](#vpn-server-several-people-one-place), and can also [connect this device](#connect-use-a-vpn-user-on-this-device)
through any VPN user. It needs a vpn-server, and
the server is the only place where nodes, protocols, VPN users and accounts are
stored. The app keeps only its login. Through the server it offers what the
CLI does: nodes, `install` (xray, sing-box or AmneziaWG, starting from any example in
`configs/`, with optional [custom DNS servers](#custom-dns-servers-install---dns)), `add-user` (all options, with the share link, a QR code, the
client `config.json` and the full JSON), `remove-user`, and `connector install`
between nodes. Everything that talks to the network (the vpn-server API with
certificate pinning, SSH for setting up a server) runs in Rust; the web view
only renders and calls the backend's commands.

### Servers

Nothing works until a vpn-server is open. The app is logged in to one vpn-server at a time and
opens it on start. With no login, *Home* offers:

- **Log in to a server**: its URL (e.g. `https://203.0.113.10:8443`) and an API
  key. Admins get *Network* and *Accounts*.
  *Accounts* creates accounts, chooses which nodes each may use, issues keys,
  and shows or replaces subscription URLs. Opening an account shows its nodes
  with their protocols and its subscription on each (or a button to add one),
  so an account and its user on the protocols are managed as one identity.
  On *Network* (*Cloud and DNS*), admins can add the server's DNS
  provider (Cloudflare or Namecheap) and register a DNS name for a node when they add it,
  whether it is an existing machine or a new cloud server, or later with *DNS* in its menu
  (see [DNS names](#dns-names-for-nodes)). Other accounts get *Subscriptions*:
  their subscription URL (with a QR code), and their nodes with the protocols
  they can subscribe to there.
- **Create a new server**: sets up vpn-server on a Linux machine with systemd,
  over the app's own SSH client ([russh](https://crates.io/crates/russh), so no
  `ssh` binary is needed). You enter the host, port, user, and either a pasted
  private key (OpenSSH or PEM, optionally with a passphrase) or a password. The
  app uses them for this setup only and doesn't save them. It asks you to
  confirm the machine's host key fingerprint on the first connection. You pick
  the vpn-server version from this project's GitHub releases (by default the
  one matching the app's version). The machine downloads that release's
  `vpn-server-<tag>-<arch>-linux-musl.tar.gz` for its architecture (x86_64 or
  aarch64) and checks it against the release's `SHA256SUMS.txt`, so it needs
  `curl` or `wget`, `tar` and `sha256sum`, and must be able to reach
  github.com. Then it installs
  the systemd service, runs `vpn-server init`, logs in as the admin, and
  optionally adds the machine as the first node. Its certificate is read over
  SSH, so the app doesn't ask about it. Running it again on the same machine
  updates the binary, keeps the data and issues a new admin key.
- **Create a new server → New cloud server**: the same, on a server the app rents from
  Oracle Cloud first. You enter the account's API signing key (as for
  [vpn-server](#cloud-providers-renting-new-servers)), a name, a size and the ports to open
  besides the API port. The app creates the server with vpn-server's own first-boot script, so
  it is protected the same way (a `vpnadmin` user with a new ed25519 key, SSH on a random port,
  the firewall at OCI and on the machine, fail2ban). It waits for the script to report the SSH
  host key on the serial console, pins it, and installs vpn-server over SSH as above. That
  takes 5-15 minutes. The admin user's SSH key is shown once at the end: save it. With *Keep
  the Oracle Cloud account on the server* (the default), the account is saved on the new
  vpn-server and the machine is imported as its cloud server, so it can rent nodes and change
  this machine's firewall. If anything fails before vpn-server answers, the app deletes the
  server at OCI again.
- **Server card**: once logged in, *Home* shows, under the connect button, the server's name, address and version. Its
  menu has *Reload* and *Log out*. Logging out forgets the login with its key, and nothing
  changes on the server; log out to use another server. If the server can't be reached on
  start, the card offers *Log in again*.
- **Move to another machine** (in the Server card's menu, for admins) moves the vpn-server and
  everything it keeps to another machine (see [Moving the server](#moving-the-server-to-another-machine)).
  You enter the new machine's SSH login and the vpn-server version, as for *Create a new
  server*. If the server manages its own machine as a node, you also choose what happens to
  that node: the new server either reaches the old machine over SSH (enter that login too), or
  forgets the node. The app installs vpn-server on the new machine, freezes the old server,
  hands everything over, and records the new address on the old server. With *Remove vpn-server
  from the old machine* (the default) the old server then clears itself off its machine
  (`/migration/uninstall`). If you chose to forget its node, that machine's VPN protocols go
  too. Then the app points its login for the old server at the new address and opens it there.
  If the handover fails, the old server is unfrozen again. When the old server is kept, other
  people's apps show *This server has moved* when they open it, and *Open at new address* moves
  their login over with the same key. When it was removed, tell them the new address. *Cancel
  the move* unfreezes a server whose move didn't finish.
- **Updates** (on the Server card, for admins): the card shows whether a newer release
  is out (see [Updating vpn-server](#updating-vpn-server)). *Update to vX* installs it, and the
  app waits until the server is back with the new version. *Check for updates* looks right away.
  *Update automatically* makes the server install each new stable release within the hour it
  comes out. A server too old to update itself shows *Update over SSH* instead. That page, under
  *Home*, asks for the SSH login of the machine the server runs on, which is used once and not
  saved, and for the version to install. The app then replaces the server's binary and restarts its
  service, and the server keeps all its data. From then on the server updates itself.

### Network map

Admins also get *Network*: a canvas, like a node editor, with a card for every node and
a row for every protocol on it. Each protocol has an input on the left and an output on the
right, and every connector the server installed is an arrow from A's output to B's input,
named and colored by its type, with dashes flowing the way the traffic goes.

- **Connect**: drag from an output to an input (or click one port, then the other; ports
  also work from the keyboard). The dialog starts from an example of the chosen type, with
  an `id` made from the node names, and installs it like a connector drawn on the *Network* page.
  Connecting a protocol's output to its own input installs a connector within it.
  Drawing from an AmneziaWG protocol's output picks the `amneziawg` type, which installs
  only into a sing-box or xray protocol on the same node; the node menu's connector panel
  then offers just those as A and B.
- **Click an arrow** (or its label) to see it, *Reinstall* it (same type, id and port,
  fresh secrets) or *Forget* it, which takes it off the map but doesn't change the nodes.
- **Split routing** shows as dashed arrows from a sing-box entry to each exit, labelled
  with the exit's country (solid to the default exit). Click a label to edit the routing.
  Set one up from a node's menu: the *Split routing* button on a sing-box protocol picks
  the exits (xray and sing-box protocols of other nodes, and connectors leaving the entry),
  the default and the service rules (see [Split tunneling through several
  exits](#split-tunneling-through-several-exits)). Node cards show their country; set it, or
  have the node detect it, in the node editor.
- Drag cards by their header to move them; the places are kept on this device, per server.
  Scroll or drag the background to pan, Ctrl + scroll or pinch to zoom; the toolbar zooms,
  fits the map to the screen, and arranges the cards in columns along the chains.

Connectors installed before the server remembered them (or with the CLI) aren't on the map;
installing them again from the app adds them.

### Connect (use a VPN user on this device)

The *Home* page, the main screen, is this device's connection: its state (not connected,
connecting, reconnecting, connected with how long, disconnecting, or why it failed), the
power button, and what it connects through. That opens the account's subscriptions sorted by
ping (admins also see everyone else's). Under it, one *Server* card shows the vpn-server logged
in to (with reloading, moving and logging out), where the connection goes (node and country), its
address, protocol and ping, the account's traffic, and, while connected, the tunnel and since
when; then the vpn-server's version and updates. *Speed test*, a destination of its own in the
navigation, measures ping, download and upload over the route in use (through the VPN while
connected); a running test keeps going while another page is open. Every subscription in the app (on *Accounts* for admins, *Subscriptions*
for others) also has a power button: **Connect** sends all of this device's traffic through that
user's server, as a full-system VPN (a TUN, IPv4 and IPv6, DNS included). One connection at a
time; connecting through another user replaces it, after asking. The connection belongs to the
device, not to the open server: logging out keeps it. A banner at the top of *Accounts* and
*Subscriptions* shows it and has *Disconnect*.

| Platform | xray users | sing-box users | AmneziaWG users |
|----------|------------|----------------|-----------------|
| Linux, macOS | bundled xray behind a sing-box TUN | bundled sing-box TUN | bundled amneziawg-go (AmneziaWG up to 3.1) behind a sing-box TUN |
| Windows | as above (sing-box brings Wintun) | as above | as above; nothing to install |
| Android | bundled xray, in the system VPN (VpnService) | bundled sing-box, likewise | bundled amneziawg-go (AmneziaWG up to 3.1), likewise |
| iOS | xray (LibXray) in a Packet Tunnel extension | VLESS, VMess and Trojan users, converted to xray | not yet |

How it works:

- **Desktop**: changing routes needs administrator rights, so the app starts a copy of itself
  as a helper (`matswuuu-vpn-app --tunnel-helper`) through pkexec (Linux; polkit asks for the
  password), an administrator prompt (macOS) or UAC (Windows). The helper connects back to
  the app over loopback, proves itself with a one-time token, and runs the cores: for xray
  users, xray serves a password-protected SOCKS port on `127.0.0.1` and sing-box owns the TUN
  and sends everything there; sing-box users need only sing-box. AmneziaWG users are the
  same as xray users, with the app's own AmneziaWG program in xray's place
  (`matswuuu-vpn-amneziawg`, built from `crates/tauri-plugin-vpn-tunnel/amneziawg`):
  amneziawg-go with the tunnel in userspace (gVisor's netstack, with the user's tunnel
  address), served as a password-protected SOCKS port (TCP and UDP), so no kernel module,
  awg-quick or AmneziaWG app is needed. It gets its settings over stdin and counts as
  connected once the server answers the handshake; `AllowedIPs` that don't take everything
  send the rest (and DNS) around the tunnel. The server's address is resolved before
  connecting and routed around the TUN. The helper builds the core configs itself from the
  user's client config and runs only the cores bundled next to it, and it stops everything
  when the app closes or quits.
- **Android**: the app asks once to be allowed to set up a VPN. The core runs as a child
  process with a password-protected SOCKS port on loopback, the VpnService's TUN takes all
  traffic except the app's own, and [tun2proxy](https://crates.io/crates/tun2proxy) turns its
  packets into connections through that port (DNS over TCP). AmneziaWG users get a TUN with
  their own tunnel address, MTU, DNS servers and `AllowedIPs`, and amneziawg-go (a small
  program in `crates/tauri-plugin-vpn-tunnel/amneziawg`) runs on it as a child process,
  configured over its stdin; they count as connected once the server answers the handshake.
  A notification shows while it's on.
  A home-screen widget connects through the VPN connected through last, or disconnects:
  a tap opens the app, which does that and goes back to the background (it stays open when
  connecting fails, saying why). The VPN's client config is saved for it, so it connects also
  before its vpn-server is opened; with that vpn-server open, its current config is used.
- **iOS**: the Packet Tunnel extension gets the xray config from the app and runs xray on the
  tunnel itself.

The cores are pinned (xray 26.11.9, [sing-box-extended](https://github.com/shtorm-7/sing-box-extended)
1.14.6-extended-2.7.4, LibXray 26.11.9) and checked against SHA-256 sums by
`scripts/fetch-cores.sh`, which downloads them from their GitHub releases and builds the
AmneziaWG program from source (amneziawg-go v3.1, pinned in that program's `go.sum`) with Go
1.25+:

```sh
scripts/fetch-cores.sh                       # desktop cores for this machine, into crates/vpn-app/binaries
scripts/fetch-cores.sh --target x86_64-pc-windows-msvc   # or another target; universal-apple-darwin on macOS
scripts/fetch-cores.sh --android             # arm64-v8a and x86_64, into the plugin's jniLibs (build-apk.sh does this)
scripts/fetch-cores.sh --ios                 # LibXray.xcframework (scripts/ios-tunnel.sh does this)
```

Release builds refuse to build without the desktop cores (`MATSWUUU_VPN_NO_CORES=1` builds
without them; connecting then says they're missing). Without Go, `fetch-cores.sh` warns and
leaves the AmneziaWG program out (`REQUIRE_AMNEZIAWG=1` makes that an error, as in the release
workflow). Debug builds get empty placeholders and fall back to the `xray`, `sing-box` and
`matswuuu-vpn-amneziawg` in `PATH`. The Nix package bundles nixpkgs' xray,
sing-box-extended's release build and the AmneziaWG program (`.#matswuuu-vpn-amneziawg`). On Android the cores are packaged as `libxray.so` / `libsingbox.so` (Android only
runs executables from the native library directory), which makes the APK about 55 MB bigger
per ABI (sing-box-extended alone is about 34 MB compressed); they are packaged for arm64-v8a and x86_64. `fetch-cores.sh --android` also builds
`libamneziawg.so` from the same source with the NDK's clang (`NDK_HOME`); without Go it warns
and leaves it out, so AmneziaWG users can't connect from that build (`REQUIRE_AMNEZIAWG=1`
makes that an error).

Some combinations can't connect: xray users whose inbound sing-box can't reach are fine (xray
does the connecting), but on iOS sing-box users with Shadowsocks, Hysteria2 or TUIC can't, as
the extension only has xray. sing-box naive users can't connect from the app anywhere (the
bundled sing-box-extended has no naive client); import their share link into a client app
instead. VLESS without TLS or REALITY to a public address is refused by xray itself.

Logins are saved, and the last one opens on start. *Log out* closes it and
keeps the login. The app only sends API keys over `https://` (plain `http://`
only to `localhost`).

Nodes are added on the *Network* page (*Add node*) with the SSH key or password the
*vpn-server* uses to reach them. Node secrets go to the server and never come
back: when you edit a node, empty fields keep the stored ones. The first time
the server connects to a node, the app shows the node's host key fingerprint
and asks whether to trust it. The server then keeps the trusted key, and
*Forget host key* in the node's settings removes it.

Clicking a node on the map opens its menu: *Check*, *Firewall*, *DNS*, *Edit*, *Delete*,
its protocols and *Install protocol*. The menu lists the protocols with their users and any custom config path.
The delete button next to one offers *Uninstall*, which removes it from the node
(the service, the config, its users and connectors, and the software once nothing
else on the node uses it, as `xray uninstall` does) and shows what the node did,
or *Only forget it*, which leaves the node as it is.
The eye button next to a protocol (admins) reads its config from the node and shows it
with its secrets hidden, as `xray show-config` does, with a button to copy it. Configs are
syntax-colored: JSON (xray, sing-box), AmneziaWG `.conf`, share links and plain text,
with keys, strings, numbers, booleans, `null`, sections, comments, query keys and link
schemes in color; the copy button copies the plain text.

*Add node → New cloud server* has the vpn-server rent a server from one of its cloud
accounts and add it as a node once it is set up (`POST /cloud/servers`). The accounts are
listed, added and edited under *Cloud and DNS* (the cloud button in the map's toolbar). While a
server is starting it has a card of its own over the map, and the page reloads every 10 seconds until it is
a node. The server's SSH key is shown once, when it is created. Nodes that are cloud servers
have a *Firewall* action: the ports that may come in, one rule per line (`tcp 443`,
`udp 51820-51830`, `tcp 8080 from 203.0.113.0/24 # note`), and where SSH may come from.
Open the ports of the protocols you install there. *Delete* on such a node terminates the
server at the provider, or only forgets it.

The app keeps its logins (with their API keys, in plain text) and the trusted
server certificates in `state.json`, along with the UI's language and, on
Android, the client config of the VPN connected through last (for the home-screen
widget). On Unix the file is created mode 0600.
Older versions also kept SSH servers and their users there. Those are ignored,
and the next save removes them; add the machines as nodes of a vpn-server
instead. The file lives in:

| Platform | Directory                                                          |
|----------|--------------------------------------------------------------------|
| Linux    | `$XDG_DATA_HOME/matswuuu-vpn` (default `~/.local/share/matswuuu-vpn`) |
| Windows  | `%APPDATA%\matswuuu-vpn`                                            |
| Android  | the app's internal storage                                         |
| macOS    | `~/Library/Application Support/matswuuu-vpn`                         |
| iOS      | the app's data directory                                           |

### Development

You need Rust, Node.js 20.19+ (or 22.12+), and on Linux the WebKitGTK 4.1, GTK 3,
librsvg and libsoup 3 development packages (Debian/Ubuntu:
`libwebkit2gtk-4.1-dev libgtk-3-dev librsvg2-dev libsoup-3.0-dev libxdo-dev`).
`nix develop` provides all of it, including `cargo tauri`; on NixOS use that
CLI, as the one from npm doesn't run there.

```sh
cd crates/vpn-app
npm ci
npm run tauri dev       # or `cargo tauri dev`: the app with hot reload of the UI
npm run tauri build     # release build and installers, in target/release/bundle
npm run build           # just type-check and build the frontend (into dist/)
```

The frontend lives in `ui/`: `app.tsx` (window, navigation, shared dialogs),
`pages/`, `dialogs/`, `api.ts` (the backend's commands and their types) and
`m3/` (the Material 3 tokens and components; the colors are the M3 baseline
scheme, in light and dark, following the system or *Settings*). Plain `cargo build -p
vpn-app` builds a debug binary that loads the UI from the dev server
(`npm run dev`); release builds through the Tauri CLI embed it. The app icons
in `icons/` are generated from `app-icon.svg` with `npm run tauri icon
app-icon.svg`.

Release builds on Windows have no console window. The installer needs
WebView2, which Windows 10 and 11 include.

### Android

Install the Android SDK, an NDK, Java 17 and the Rust targets
(`rustup target add aarch64-linux-android armv7-linux-androideabi
i686-linux-android x86_64-linux-android`), and set `ANDROID_HOME` and
`NDK_HOME`. The Gradle project is in `crates/vpn-app/gen/android`:

```sh
cd crates/vpn-app
npm run tauri android dev                 # on a connected device or emulator
npm run tauri android build -- --apk      # release APK
```

Or use the scripts, which find the SDK (default `~/Android/Sdk`) and the newest
NDK themselves:

```sh
scripts/build-apk.sh      # release APK for aarch64; --debug, --target, --all-targets
scripts/install-apk.sh    # build, install on the first adb device and start it; --debug, --no-build, --no-launch
```

`build-apk.sh` signs release builds with `ANDROID_KEYSTORE` and
`ANDROID_KEYSTORE_PASSWORD` (alias `ANDROID_KEY_ALIAS`, default `matswuuu-vpn`),
by default `~/.android/matswuuu-vpn-release.jks` with its password in
`~/.android/matswuuu-vpn-release.pass`. It hands them to Gradle in a temporary
`gen/android/keystore.properties`. Keep that keystore: Android refuses updates
signed with a different key. Without `keystore.properties`, Gradle leaves
release APKs unsigned.

The app needs Android 8.0 (API 26) or newer.

### iOS

This needs macOS, Xcode, [XcodeGen](https://github.com/yonaskolb/XcodeGen) and the targets
from `rustup target add aarch64-apple-ios aarch64-apple-ios-sim`:

```sh
cd crates/vpn-app
npm run tauri ios init        # creates the Xcode project in gen/apple
../../scripts/ios-tunnel.sh   # adds the Packet Tunnel extension (for Connect) and LibXray
npm run tauri ios dev         # simulator or device; set your team in Xcode first
npm run tauri ios build
```

Connect needs the Network Extensions capability on both App IDs, the app's
(`dev.matswuuu.vpn`) and the extension's (`dev.matswuuu.vpn.PacketTunnel`), so a paid Apple
developer account; `DEVELOPMENT_TEAM=... scripts/ios-tunnel.sh` sets the team. The iOS part
(`crates/tauri-plugin-vpn-tunnel/ios`, the extension and the script) was written without a
Mac to build it on: expect to fix things the first time.

### Tests

`cargo test -p vpn-app` covers the saved logins, the views built from a
vpn-server snapshot, the forms, the errors that ask the user to trust a key,
the QR codes, the bundled examples and the configs Connect builds. It also runs the
vpn-server client against a real `vpn-server` on localhost: certificate pinning, keys and
permissions. `cargo test -p vpn-app -- --ignored`, with `xray` and `sing-box` in `PATH`,
checks every config Connect builds with both cores, and runs the desktop helper as far as it
gets without root (xray starts, then sing-box can't open the TUN and that is reported).
`cargo test -p vpn-server` tests the API end to end with faked nodes, split routing included.
`cargo test -p vpn-core -- --ignored`, with `sing-box` in `PATH`, also runs `sing-box check`
on the split routing generated for `split-ru-multi.json` (exits of every kind, with and
without resolving), and on that entry with an `amneziawg` connector's tun.
`cargo test -p vpn-core --features russh -- --ignored`, with OpenSSH's `sshd`
and `ssh-keygen` in `PATH`, also starts a throwaway `sshd` as the current user.
It then tests the in-process SSH client against it: host-key checks, command
quoting, exit codes, large stdin, and the remote file operations.

## Troubleshooting

- **`ssh user@host failed (code 255)`**: SSH itself failed (unreachable host,
  rejected key, unknown host key). Run `ssh user@host` by hand once to check
  access and accept the host key.
- **`sudo: a password is required`**: `--sudo` uses `sudo -n`. Log in as root
  or set up passwordless sudo for the SSH user.
- **`no server host configured`**: pass `--host`. This happens when running
  locally or when `--ssh` is an alias rather than an IP or domain.
- **`xray run -test failed`**: xray rejected the settings file. The live
  config was left untouched, and the error shows xray's message.
- **`backend xray is not installed`**: run `xray install` first (likewise
  `sing-box install`).
- **`sing-box check failed`**: sing-box rejected the config; the live one was
  left untouched. sing-box rejects unknown fields, so check field names.
- **Clients connect but get no traffic**: check that the inbound port is open
  in the server's firewall or your cloud provider's security group.

## Project layout

| Crate              | Role                                                                         |
|--------------------|------------------------------------------------------------------------------|
| `crates/vpn-core`  | backends (`VpnBackend` trait, Xray, sing-box, AmneziaWG), local and SSH command runners, and the in-process SSH client (`russh` feature) |
| `crates/vpn-api`   | `VpnManager` facade plus serializable request and response types for clients |
| `crates/vpn-cli`   | the `matswuuu-vpn` binary                                                     |
| `crates/vpn-server`| the `vpn-server` daemon; without default features, just its API types       |
| `crates/vpn-app`   | the GUI for Android, iOS, Windows, macOS and Linux: Tauri, with a React frontend in `ui/` |
| `crates/tauri-plugin-vpn-tunnel` | the system VPN for Connect on Android (VpnService, Kotlin) and iOS (Network Extension, Swift) |

Run the tests with `cargo test --workspace`.


# Features
- Traffic limits per node (shared by everyone using it) and per account (across all
  nodes), with the usage of each subscription, node and account shown: admins see every
  account's. The vpn-server counts usage from the nodes' own counters every few minutes
  (AmneziaWG peers; Xray's stats API when its config enables it). Over a limit, no new
  subscriptions are added and subscriptions hand out no links until an admin resets the
  usage.
