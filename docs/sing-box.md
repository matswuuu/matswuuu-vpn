# sing-box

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
with more protocols and transports, at a pinned release (1.14.10-extended-2.7.6, based
on sing-box 1.14.10).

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
of an [`amneziawg` connector](connectors.md#connector-install) it gets a `tun` inbound with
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
| `split-ru.json`             | **alternative** | the same split rules for use with connectors: socks5 on `127.0.0.1:1080`, the rest to whichever outbound a connector adds (see [the relay chain](connectors.md#example-split-tunneling-through-a-relay-chain)) |
| `vless-reality-vision.json` | **legacy** | VLESS + REALITY over raw TCP with `xtls-rprx-vision`, port 443 |
| `trojan-reality.json`       | **legacy** | Trojan + REALITY over raw TCP, port 443                 |
| `multi-inbound.json`        | **legacy** | vision, gRPC, Trojan, VMess-WS and Shadowsocks on 443, 8443, 2053, 8080 and 8388, with an `admin` user on the first and third |
| `split-ru-multi.json`       | **legacy** | an entry for [split routing through several exits](#split-tunneling-through-several-exits): VLESS + REALITY vision (raw TCP) on 443 for clients, socks5 on `127.0.0.1:1080` for connectors, the same Region `direct` rules; the exits are added by `sing-box install-split` or vpn-server |
| `socks5-to-vless-reality.json` | | no inbounds (add one with a connector), everything out to an xray VLESS + REALITY vision server; fill the outbound from that server's `xray add-user --output json` |

`sing-box uninstall` stops and disables `sing-box`, deletes the config and, unless a
`sing-box@` unit still runs or is enabled, removes sing-box (the binary and units, or a
sing-box package from before) with `/etc/sing-box` and `/var/lib/sing-box`.

## Split tunneling (Region sites direct, the rest through server B)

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

## Split tunneling through several exits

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
| `--exit SPEC` | required, repeatable | `NAME=SSH_DESTINATION[,protocol=xray\|sing-box\|amneziawg][,instance=NAME][,inbound=TAG][,interface=NAME][,host=ADDRESS][,country=CC]`, or `NAME=connector:ID[,country=CC]` for a connector already on the entry. `instance=` is for xray, `interface=` (default `awg0`) for amneziawg. The outbound is tagged `exit-NAME` |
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
the exit stalls, put a [`vless-kcp` connector](connectors.md#connector-install) behind the entry's xray
relay and name it as an exit.

**AmneziaWG exits.** An exit can also be an [AmneziaWG](amneziawg.md#amneziawg) server
(`protocol=amneziawg`, or an AmneziaWG protocol in the app and vpn-server). The entry connects
to it natively: the exit gets a full-tunnel peer `exit-<entry>` (like `amneziawg add-user`),
and the entry's sing-box-extended gets a `wireguard` **endpoint** (not an outbound) tagged
`exit-NAME`, with the peer's keys and the server's obfuscation parameters in its `amnezia`
object (`jc`, `jmin`, `jmax`, `s1`-`s4`, `h1`-`h4`, `i1`-`i5`, `header_protection_key`,
`random_trailers`, `disable_cookies` and the 3.x timing ranges). Rules, country groups,
`exit-auto` and `route.final` name it like any exit, and `install-split` removes it like the
others. A parameter sing-box-extended has no field for is refused rather than left out, since
the handshake would then not match the server's. The exit's server needs its UDP port reachable
from the entry; re-running keeps the endpoint (and its keys) while its peer is still that
server.

```sh
matswuuu-vpn --ssh root@203.0.113.30 amneziawg install --settings configs/amneziawg/awg3-random.json
matswuuu-vpn --ssh root@203.0.113.10 sing-box install-split \
  --settings configs/sing-box/split-ru-multi.json \
  --exit fi=root@203.0.113.30,protocol=amneziawg,country=FI
```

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
