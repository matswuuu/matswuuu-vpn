# AmneziaWG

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
variant, for example), the tools are built from the upstream release instead.

The kernel headers it installs are the running kernel's and also the metapackage
that follows kernel upgrades (`linux-headers-cloud-amd64` next to
`linux-image-cloud-amd64`, `kernel-devel` on Fedora). That way DKMS builds the
module for every new kernel as it is installed. With only the running kernel's
headers, the first reboot into an upgraded kernel leaves the interface down with
`Unknown device type`. `install` also sets up the `matswuuu-vpn-awg-module` unit.
It runs `/usr/local/lib/matswuuu-vpn/awg-ensure-module.sh --boot` before every
`awg-quick@` interface comes up, which installs missing headers, builds the
module for the running kernel if needed, and loads it. vpn-server does the same
on its nodes every hour (see [Keeping the nodes up to date](vpn-server.md#keeping-the-nodes-up-to-date)),
and also starts enabled interfaces that are down.

Then it writes the interface config, and enables and restarts `awg-quick@NAME`.
The settings file is JSON, and every field is optional, so `{}` works:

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
from source), the `matswuuu-vpn-awg-module` unit, and `/etc/amnezia`. The source repositories `install` enabled for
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
connector](connectors.md#connector-install), which sends its clients into a sing-box or xray
tun on the same server, so that instance's routing (split routing included)
applies to them. `uninstall` removes those connectors' policy routing, route
scripts and drop-ins. The other direction, xray or sing-box traffic through an
AmneziaWG tunnel, is an `interface` connector with outbound `awg0` applied to
that instance.

AmneziaWG can also be a **split-routing exit** of a sing-box entry on another server:
the entry's sing-box-extended connects to it natively, as a `wireguard` endpoint with
`amnezia` options, with no xray or sing-box on the exit. See [AmneziaWG
exits](sing-box.md#split-tunneling-through-several-exits).

## Example: AmneziaWG clients through split routing, xray relays and two exits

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
