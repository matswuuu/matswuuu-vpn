# Connectors

## `connector install`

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

## Example: split tunneling through a relay chain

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
