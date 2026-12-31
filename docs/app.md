# GUI app (Android, iOS, Windows, macOS, Linux)

`crates/vpn-app` is a [Tauri](https://tauri.app) app: a React frontend
(`crates/vpn-app/ui`, Material Design 3) over a Rust backend (`crates/vpn-app/src`).
It is a client of
[vpn-server](vpn-server.md#vpn-server-several-people-one-place), and can also [connect this device](#connect-use-a-vpn-user-on-this-device)
through any VPN user. It needs a vpn-server, and
the server is the only place where nodes, protocols, VPN users and accounts are
stored. The app keeps only its login. Through the server it offers what the
CLI does: nodes, `install` (xray, sing-box or AmneziaWG, starting from any example in
`configs/`, with optional [custom DNS servers](cli.md#custom-dns-servers-install---dns)), `add-user` (all options, with the share link, a QR code, the
client `config.json` and the full JSON), `remove-user`, and `connector install`
between nodes. Everything that talks to the network (the vpn-server API with
certificate pinning, SSH for setting up a server) runs in Rust; the web view
only renders and calls the backend's commands.

## Servers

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
  (see [DNS names](vpn-server.md#dns-names-for-nodes)). Other accounts get *Subscriptions*:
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
  SSH, so the app doesn't ask about it. When the machine's address is a public
  IP or a domain, the server also gets a certificate for it from Let's Encrypt
  (an IP address one lasts six days and is renewed automatically). VPN apps such
  as Hiddify fetch subscriptions only from a server with such a certificate. The
  app opens TCP port 80 in the machine's firewall for that; open it at the
  hosting provider too. Until the certificate arrives, the server keeps the
  self-signed one. Running it again on the same machine
  updates the binary, keeps the data and issues a new admin key. It also
  switches a server that still has the self-signed certificate to Let's Encrypt.
- **Create a new server → New cloud server**: the same, on a server the app rents from
  Oracle Cloud or AWS first. You pick the provider and enter the account's key (an OCI API
  signing key or an AWS access key, as for
  [vpn-server](vpn-server.md#cloud-providers-renting-new-servers)), a name, a machine type and the ports to open
  besides the API port and port 80 (for the Let's Encrypt certificate). The machine types are
  the account's own, as the provider lists them, cheapest first, with what each costs per hour,
  day and month where the provider publishes it (OCPUs and memory of a flexible OCI shape are
  chosen too). The app creates the server with vpn-server's own first-boot script, so
  it is protected the same way (a `vpnadmin` user with a new ed25519 key, SSH on a random port,
  the firewall at the provider and on the machine, fail2ban). It waits for the script to report
  the SSH host key on the serial console, pins it, and installs vpn-server over SSH as above.
  That takes 5-15 minutes. The admin user's SSH key is shown once at the end: save it. With
  *Keep the cloud account on the server* (the default), the account is saved on the new
  vpn-server and the machine is imported as its cloud server, so it can rent nodes and change
  this machine's firewall. If anything fails before vpn-server answers, the app deletes the
  server at the provider again.
- **Server card**: once logged in, *Home* shows, under the connect button, the server's name, address and version. Its
  menu has *Reload* and *Log out*. Logging out forgets the login with its key, and nothing
  changes on the server; log out to use another server. If the server can't be reached on
  start, the card offers *Log in again*.
- **Move to another machine** (in the Server card's menu, for admins) moves the vpn-server and
  everything it keeps to another machine (see [Moving the server](vpn-server.md#moving-the-server-to-another-machine)).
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
  is out (see [Updating vpn-server](vpn-server.md#updating-vpn-server)). *Update to vX* installs it, and the
  app waits until the server is back with the new version. *Check for updates* looks right away.
  *Update automatically* makes the server install each new stable release within the hour it
  comes out. A server too old to update itself shows *Update over SSH* instead. That page, under
  *Home*, asks for the SSH login of the machine the server runs on, which is used once and not
  saved, and for the version to install. The app then replaces the server's binary and restarts its
  service, and the server keeps all its data. From then on the server updates itself.

## Network map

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
  the exits (xray, sing-box and AmneziaWG protocols of other nodes, and connectors leaving the entry),
  the default and the service rules (see [Split tunneling through several
  exits](sing-box.md#split-tunneling-through-several-exits)). Node cards show their country; set it, or
  have the node detect it, in the node editor.
- **This device**: a small card with one output, for how this account's devices connect
  ("local connectors", kept on the vpn-server per account, so every device of the account can
  use them; see [Connect](#connect-use-a-vpn-user-on-this-device)). Draw from its output to the
  input of a protocol you have a subscription on (only those light up), or click the card for
  its menu: the connections with a power button each, *Edit* and *New connection*. A
  connection is either *One subscription* (all traffic through it, with its protocol's own
  core, as Connect always did) or *Split routing*: sing-box on the device sends private
  addresses and Region sites out directly and the rest through exits (your xray, sing-box and
  AmneziaWG subscriptions) by the destination's country, with the default exit, service rules
  and DNS options of a node's split routing. Drawing to a subscription when there are split
  connections asks whether to add it to one of them as an exit. Simple connections are a solid
  arrow, split ones dashed to each exit (solid to the default); dashes flow along the one in
  use. Click a label to connect through it or edit it. Every subscription of the account comes
  with its own *One subscription* connection, named after its node, which you can rename or
  remove (it doesn't come back). A connection whose subscriptions are all
  removed is removed with them; a split one only loses that exit. The card's own place is
  kept on this device.
- **Pools**: *Add node* → *Pool* has a form of its own. It sets up a node on servers the
  vpn-server rents from a cloud account, one at a time: once the vpn-server finds the address
  blocked, it rents a new server and moves the node there (see [Pools](vpn-server.md#pools-moving-a-node-off-blocked-servers)).
  A pool is a frame round its node's card. The node keeps its ports and arrows like any other.
  The frame's head shows the last check, or the server being set up; it is dashed while the
  pool sets something up and red once the address is blocked. Drag the head to move both, and
  click it for the pool's menu: *Check now*, *Move now*, the last check's findings, moving by
  itself on or off, how often to check, and *Delete* (with its node and servers, or only
  forgetting the pool). A pool that has no node yet is a card beside the map, as servers
  being set up are.
- Drag cards by their header to move them; the places are kept on this device, per server.
  Scroll or drag the background to pan, Ctrl + scroll or pinch to zoom; the toolbar zooms,
  fits the map to the screen, and arranges the cards in columns along the chains.

Connectors installed before the server remembered them (or with the CLI) aren't on the map;
installing them again from the app adds them.

## Connect (use a VPN user on this device)

The *Home* page, the main screen, is this device's connection: its state (not connected,
connecting, reconnecting, connected with how long, disconnecting, or why it failed), the
power button, and what it connects through. That opens the account's local connectors (the
connections of *This device* on the network map) that this device can use; an account without
any, or a vpn-server too old to keep them, gets its subscriptions sorted by ping instead.
Split routing connects on Linux, macOS, Windows and Android (it needs sing-box, which the iOS
app doesn't have). Under it, one *Server* card shows the vpn-server logged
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

The cores are pinned (xray 26.12.31, [sing-box-extended](https://github.com/shtorm-7/sing-box-extended)
1.14.10-extended-2.7.6, LibXray 26.12.22) and checked against SHA-256 sums by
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
accounts and add it as a node once it is set up (`POST /cloud/servers`), on a machine type
picked from the account's own (`GET /cloud/providers/{id}/machines`, with prices). The accounts are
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
