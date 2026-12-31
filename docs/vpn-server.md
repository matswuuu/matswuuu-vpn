# vpn-server (several people, one place)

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

## Set it up

The easiest way is the GUI: *Home → Create a new server* installs it on a
machine over SSH (see [below](app.md#gui-app-android-ios-windows-macos-linux)). By hand, on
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
--acme-email you@example.com` (or `--acme-domain 203.0.113.10` for the server's
public IP address) writes:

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

Without a domain, use the public IP address instead. Let's Encrypt issues IP
address certificates only with its `shortlived` profile, valid for about six
days. The server asks for that profile when the list has an IP address and
renews the certificate after four to five days. `profile` in the config picks
another profile.

VPN apps refuse self-signed certificates when they fetch subscriptions:
Hiddify, for example, reports `x509: certificate signed by unknown authority`.
So subscriptions need a CA certificate (`acme` or `files`). The app's *Create a
new server* sets up `acme` for the machine's address, and opens TCP port 80 for
the CA. When that is not possible (an older vpn-server, a private address, or
TLS you set up by hand), the server keeps its current certificate. On a server
that already runs with the default TLS, run `vpn-server init --acme-domain
<its public IP or domain>` and restart it, or run *Create a new server* on the
machine again. Port 80 must not be taken by anything else on the machine, such
as nginx for a self-steal site.

`subscription_listen` (e.g. `0.0.0.0:8080`) serves `/sub/...`, and nothing
else, over plain HTTP. Then set `public_url` to `http://<host>:8080` so the
subscription URLs point there. Plain HTTP exposes the URL and links to anyone
who can watch the traffic, and Hiddify refuses plain HTTP subscription URLs, so
use it only for apps that accept them.

Open the port in the firewall. The server runs as root because it also manages
the machine it runs on. Changing `config.json` takes a restart. `init` may run
while the server is up: the server picks up changes to `state.json`.

## API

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
- `GET /nodes/{id}/trace?host=example.com&port=443` (anyone who may use the
  node) traces the route from the node to `host`, as the app's route dialog
  shows it past the node: `{"host", "ip", "hops": [{"ttl", "ip", "ms"}],
  "reached", "connectMs"}`, `connectMs` being the best TCP connect to `port`
  (443 if left out). It runs a small `python3` probe on the node (unprivileged
  UDP probes, as `traceroute` does), else `traceroute -n` with `curl`; a node
  with neither can't trace. Nothing on the node changes.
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
  exits](sing-box.md#split-tunneling-through-several-exits)). Nodes have a `country`,
  set by hand or detected on the node (`POST /nodes/{id}/detect-country`).
- The server remembers which connectors it installed, without their settings
  or secrets: `GET /connectors` lists them (`id`, `name` from the settings,
  `type`, `a`, `b`, `port`), and the app draws them on its network map.
  Installing one with the same `name` on the same output (A) or input (B)
  replaces the old one. `DELETE /connectors/{id}` only forgets one; like
  forgetting a node or protocol, it doesn't change the nodes. Connectors on a
  forgotten or reinstalled protocol are forgotten with it.
- Local connectors say how an account's devices connect; the app draws them
  from its *This device* node. The server only keeps them, and each one is
  its account's: `GET /local-connectors` lists the caller's own (admins too
  only see theirs), `POST /local-connectors` adds one, `PUT` and `DELETE
  /local-connectors/{id}` change or delete it. Anyone else's answers `404`.
  The body is `{"name", "mode"}`, with a name of 1-64 characters. A
  `{"kind": "simple", "user"}` mode connects through one of the caller's
  protocol users, with that protocol's own core. A `{"kind": "split",
  "exits": [...], ...}` mode runs sing-box on the device and splits traffic
  over exits, as split routing does on an entry node: the exits are the
  caller's xray, sing-box or AmneziaWG users (not naive ones), `default` is
  `"auto"`, `{"user": id}` (one of the exits) or `{"country": "NL"}`, and
  `services`, `dns`, `blocked_in_region` (without a `target`) and
  `available_only_inside` are checked like a routing's. When a user goes
  (deleted, or with its protocol, node or account), a simple connector
  through it goes too; a split one loses the exit, and goes when it has none
  left. Each new subscription comes with a simple connector through it for its
  account, named after its node (with the protocol when that name is taken);
  subscriptions from before this got theirs once, when the server first
  started with it, and deleted ones stay deleted.

```sh
curl --cacert /var/lib/vpn-server/tls/cert.pem https://localhost:8443/api/v1/me \
  -H "Authorization: Bearer $KEY"
```

## Moving the server to another machine

Four admin endpoints move a vpn-server, with everything it keeps, to a vpn-server on another
machine. The app does all of it in one step (see [Servers](app.md#servers)):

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

## Updating vpn-server

vpn-server updates itself to a release from GitHub (the app's *Update* button and *Update
automatically* switch use this):

- `GET /server/update` returns the running `version`, the `auto` setting, and what the last check
  found: `latest` (the newest stable release with a build for this machine), `available`,
  `checked`, `error`, and `updating`. On machines it can't update itself on (not Linux, or no
  release build for the architecture) it also returns `unsupported`. `cores` lists the cores
  ("protocols") the server installs on nodes, each with its pinned `current` version, the
  `latest` release of its GitHub project and `available`; `cores_error` says why looking them
  up failed, if it did. The app shows them on Home under the vpn-server version.
- `POST /server/update/check` looks for a new release, and new core versions, right away.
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

### Keeping the nodes up to date

The same hourly round then looks after every node, all nodes at once and one operation at a
time on each (installs and user changes on a node wait for it). A round that installed a new
vpn-server release stops there: the new version does the nodes a minute after it starts, with
the core versions it pins.

| Step | When | What |
|------|------|------|
| OS packages | `auto` on | `apt-get upgrade --with-new-pkgs` (or `dnf upgrade`): security fixes, new kernels with their headers, Amnezia's packages. Changed config files are kept, nothing is removed, and the node is never rebooted; the report says when it wants a reboot. |
| amneziawg module | nodes with AmneziaWG, always | The kernel headers that follow kernel upgrades (`linux-headers-cloud-amd64` next to `linux-image-cloud-amd64`, ...), a DKMS build for every installed kernel that has none, the module loaded, and enabled `awg-quick@` interfaces that are down started again. It also installs the `matswuuu-vpn-awg-module` unit, which does the same at boot before any `awg-quick@` interface comes up. |
| Cores | `auto` on | xray, sing-box-extended and NaiveProxy, where installed, brought to the versions this vpn-server pins (`cores` above), and their running units restarted. AmneziaWG's packages come with the OS packages. |

The module step runs whether `auto` is on or not, since it only puts back what is installed. It
exists because of what happens without it: a kernel upgrade installs no headers for the new
kernel, DKMS can't build the module for it, and after the next reboot `awg-quick@` fails with
`Unknown device type`. That takes AmneziaWG down on the node, and with it every connector and
split-routing exit that goes through it.

- `GET /server/update` also returns `nodes`: one report per node, with `name`, `checked`, `done`
  (what it changed, one line each; empty when everything was current) and `error`.
  `maintaining` is `true` while a round runs.
- `POST /server/maintenance` starts a full round now (OS packages and cores included, whatever
  `auto` says) and answers `202 {"nodes": N}`. The reports come in `GET /server/update`. A
  round that is already running answers `409`.

One node's upkeep may take up to 45 minutes; one taking longer is reported and tried again in
the next round.

## Cloud providers: renting new servers

vpn-server can rent servers from a cloud provider, protect them on their first boot and add
them as nodes. Oracle Cloud (OCI) and Amazon Web Services (AWS, EC2) are the providers
implemented so far. All of it is for admins,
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
| `boot_volume_gb`      | the image's |

**Or an AWS account**, with an IAM user's access key (*IAM → Users → the user → Security
credentials → Create access key*):

```sh
curl ... -X POST https://localhost:8443/api/v1/cloud/providers -d '{
  "name": "aws",
  "config": {
    "kind": "aws",
    "region": "eu-central-1",
    "access_key_id": "AKIA...",
    "secret_access_key": "..."
  }
}'
```

The secret is kept like the OCI key and never sent back; `PUT` with an empty
`secret_access_key` keeps it. Temporary keys (`ASIA...`) are refused: they expire. The user
needs, in the region: `ec2:RunInstances`, `ec2:TerminateInstances`, `ec2:CreateTags`,
`ec2:Describe*`, `ec2:GetConsoleOutput`, `ec2:CreateSecurityGroup`,
`ec2:DeleteSecurityGroup`, `ec2:AuthorizeSecurityGroupIngress` and
`ec2:RevokeSecurityGroupIngress` (the `AmazonEC2FullAccess` policy has them all), and
`pricing:GetProducts` to show what the instance types cost (without it they are listed
without prices). Optional fields:

| Field               | Default |
|---------------------|---------|
| `subnet`            | the default subnets of the region's default VPC (`aws ec2 create-default-vpc` makes one if it was deleted). A subnet of your own needs a route to an internet gateway. |
| `availability_zone` | each zone's default subnet in turn until one has capacity (ignored with `subnet`) |
| `image`             | the newest Canonical Ubuntu `ubuntu_version` (`24.04`) AMI for the instance type's architecture (x86_64 or arm64) |
| `boot_volume_gb`    | the image's (8 GB); otherwise a gp3 root volume of that size |

Burstable types (`t2`, `t3`, `t4g`, ...) are launched with `standard` CPU credits, so they slow down instead of
billing for CPU beyond their credits. Every server gets a public IPv4 address (which AWS bills
by the hour), IMDSv2 only, no key pair, and the tag `vpn-server=<id>` on the instance, its
volume, its network interface and its security group. First-boot scripts longer than the
16 KB EC2 takes (many rules with long descriptions) are sent gzipped.

**Machine types:** `GET /cloud/providers/{id}/machines` lists what new servers at the
account can run on, as the provider lists it, cheapest first: OCI's shapes for the compartment
(and `availability_domain`, if set), or the EC2 instance types the region offers on demand
(on x86_64 or arm64). Each has its `name`, `cpus` (OCPUs at OCI, vCPUs at AWS), `memory_gb`,
`processor`, `network`, `arch` (AWS), `free` (in the provider's free tier: Always Free or
free up to an allowance at OCI, free-tier eligible at AWS), and, where the provider publishes
it, a pay-as-you-go `price`: `{"currency": "USD", "hour", "ocpu_hour", "gb_hour"}`, per hour of
the machine alone, plus per OCPU and per GB of memory for a flexible shape. A day is 24 hours,
a month 730. Storage and traffic cost extra.

| Provider | Prices |
|----------|--------|
| OCI      | Oracle's public [price list](https://www.oracle.com/cloud/price-list/) has each part's price, and the shape list of Oracle's [cost estimator](https://www.oracle.com/cloud/costestimator.html) which parts (OCPUs, memory, GPUs, local NVMe) a shape is billed by; a shape on neither has no price. Arm cores free up to an allowance are priced at what is paid beyond it. |
| AWS      | the [Price List Query API](https://docs.aws.amazon.com/awsaccountbilling/latest/aboutv2/using-price-list-query-api.html): on-demand Linux, shared tenancy. It takes `pricing:GetProducts`; GovCloud has no prices. |

Prices are kept for a day, the lists of machine types for an hour.

**Create a server:**

```sh
curl ... -X POST https://localhost:8443/api/v1/cloud/servers -d '{
  "provider": "<provider id>", "name": "edge-1",
  "machine": { "name": "VM.Standard.E2.1.Micro" },
  "firewall": [{ "protocol": "tcp", "port": 443, "description": "xray" }]
}'
```

`machine` is one of the provider's machine types by `name`; a flexible OCI shape (`*.Flex`)
also takes `ocpus` and `memory_gb`, within the shape's `flex` ranges, e.g.
`{"name": "VM.Standard.A1.Flex", "ocpus": 1, "memory_gb": 6}`.

| Field         | Default |
|---------------|---------|
| `user`        | `vpnadmin`: the admin user to create |
| `ssh_port`    | random, 20000-60999 (never 22) |
| `ssh_sources` | anywhere; addresses or CIDR blocks SSH may come from |
| `firewall`    | nothing; `{"protocol": "tcp"\|"udp", "port", "to_port", "sources", "description"}` rules for what else may come in |
| `add_node`    | `true`: add the server as a node when it is ready |
| `dns`         | none; `{"name": "edge.example.com", "ttl"}` registers a DNS name for the server once it has its address (see [DNS names](#dns-names-for-nodes)) |

The answer (`201`) has `ssh_private_key`, the admin user's ed25519 key. **It is shown only
this once:** vpn-server does not keep it, so save it right away (`chmod 600`). The call returns
once the provider has started the server; `GET /cloud/servers/{id}` shows its `status`: `provisioning`,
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

The provider also gets the rules: every server has its own network security group (OCI) or
security group (AWS) with exactly the SSH rule and the `firewall` rules (one entry per source,
and ICMP "fragmentation needed" for path MTU discovery), so the other ports are closed before
traffic reaches the server. AWS allows 60 inbound rules per security group by default. The
first-boot script reports the SSH host key on the serial console. vpn-server reads it from
OCI's console history or EC2's console output, pins it, logs in, checks that all of the above is in place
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
its security group at the provider in the background (`202`, status `deleting`).
`?forget=true` only forgets it here and leaves it running. A provider with servers can't be
deleted.
Provisioning and deleting carry on when vpn-server restarts.

**Import:** `POST /cloud/servers/import` keeps a server that a client rented and protected
itself with the same first-boot script, `ready` at once: `{"provider", "name", "machine",
"provider_data", "public_ip", "ssh_port", "user", "ssh_sources", "firewall", "host_key",
"node"}`, with `provider_data` as the provider returned it. The app does this for the machine
it sets up a vpn-server on (see [Servers](app.md#servers)), so that machine's firewall can be
changed like any other's. vpn-server can't delete the machine it runs on (`409`):
`?forget=true` stops managing it and keeps its node.

The providers' clients and the first-boot script are in the crate's `cloud` feature too
(without the routes), which the app uses to rent a server before there is a vpn-server.

### Pools: moving a node off blocked servers

A pool is one node on servers rented from a provider account, one server at a time. vpn-server
checks the address of the current server. Once the address is blocked, it rents a new server
like it, moves the node there and deletes the blocked one. It works with every provider above.
All of it is for admins (types in `crates/vpn-server/src/api/pool.rs`).

```sh
curl ... -X POST https://localhost:8443/api/v1/pools -d '{
  "provider": "<provider id>", "name": "edge",
  "machine": { "name": "VM.Standard.E2.1.Micro" },
  "firewall": [{ "protocol": "tcp", "port": 443 }]
}'
```

`machine`, `user`, `ssh_sources` and `firewall` are as for a server, and hold for every server
of the pool. `check_minutes` (5-1440, default 30) is how often the server is checked. Names
are at most 56 characters: the servers are called `<name>-1`, `<name>-2` and so on, each with a
random SSH port. The answer (`201`) is the pool with `status: "starting"`; its first server
becomes its node (named like the pool) once it is ready. No SSH key is returned: only the node
keeps it. `GET /pools` lists the pools, with `status` (`starting`, `active`, `replacing`,
`failed`), `message`, `node`, `server` (the one the node runs on), `pending` (one being set up),
`last_check` and `replaced` (how often the node moved).

**Blocked** means that **this vpn-server** can't connect to the pool's node over SSH. The
devices using the node have no say. A check opens an SSH connection to the node and closes it
again; a failed one (timed out, refused, the host key or the login no longer accepted) counts
against the server, and `last_check.findings` says why. Once a check fails the next one is
due a minute later instead of after `check_minutes`, and the server is replaced after two
failed checks in a row; a check that connects starts the count over. So a pool's vpn-server
should be where the node's users are: in Russia, for servers blocked from Russia.

**Moving the node.** The blocked server may be out of reach, so nothing is copied from it. The
pool keeps what was set up on its node through this API, and sets it up again on the new
server: each protocol's install request, each subscription's request, and each connector's
settings with its secrets. The node keeps its id, its protocols and subscriptions theirs, so
accounts' access, connectors, split routings and local connectors stay as they are. Only the
addresses and keys in the subscriptions' configs change, and client apps pick those up when
they next refresh their subscriptions. Then the node's DNS record moves to the new address,
split routings through the node are applied again (their exit users on it are made anew), and
the old server is deleted. A protocol that was not installed through vpn-server can't be set
up again; the pool's `message` says so. A new server vpn-server can't connect to over SSH
while setting it up is deleted and another one rented. After 3 failed servers in a row the
pool is `failed` and replaces nothing by itself until asked.

| Call | What it does |
|------|--------------|
| `PUT /pools/{id}` | `{"check_minutes", "auto", "machine"}`, each optional. `auto: false` only checks: the pool moves when asked |
| `POST /pools/{id}/check` | check the address now (`202`; the result is the next `last_check`) |
| `POST /pools/{id}/replace` | move the node to a new server now, blocked or not (`202`); a failed pool tries again |
| `DELETE /pools/{id}` | delete the pool, its node and its servers (in the background). `?forget=true` keeps the node and servers as ordinary ones |

The node and servers of a pool can't be deleted by themselves (`409`): delete the pool. The
same goes for a provider account that pools use. Changing the firewall of the pool's current
server changes it for its next servers too. Pools carry on when vpn-server restarts. A server
can't be moved to another machine while a pool is setting a server up.

## DNS names for nodes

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

## Traffic limits

- Traffic limits per node (shared by everyone using it) and per account (across all
  nodes), with the usage of each subscription, node and account shown: admins see every
  account's. The vpn-server counts usage from the nodes' own counters every few minutes
  (AmneziaWG peers; Xray's stats API when its config enables it). Over a limit, no new
  subscriptions are added and subscriptions hand out no links until an admin resets the
  usage.
