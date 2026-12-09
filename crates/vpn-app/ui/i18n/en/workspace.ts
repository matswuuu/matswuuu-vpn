// The Workspace page: opening, creating, moving and updating a vpn-server, this device's
// connection, and installing a backend on a node.
export const workspace = {
  "workspace.title": "Workspace",
  "workspace.open": "Open",
  "workspace.reload": "Reload",
  "workspace.logOut": "Log out",
  "workspace.moveToAnother": "Move to another machine",
  "workspace.cancelMove": "Cancel the move",
  "workspace.openAtNew": "Open at new address",
  "workspace.opening": "Opening {url}…",
  "workspace.movedHint":
    "This server has moved to {url}. It only shows what it had then and changes nothing. Your key works there: open it at the new address.",
  "workspace.movingHint": "This server is being moved to another machine and changes nothing meanwhile.",
  "workspace.movingHintAdmin":
    "This server is being moved to another machine and changes nothing meanwhile. If the move didn't finish, cancel it to manage everything here again.",
  "workspace.removeTitle": "Remove login",
  "workspace.removeText": "Remove the login {name} ({url}) from this app, with its key? Nothing changes on the server.",
  "workspace.removeBusy": "Removing the login…",
  "workspace.cancelMoveText":
    "Let this server manage everything again? Do this only if no other server took it over: two servers managing the same nodes get in each other's way.",
  "workspace.cancelMoveBusy": "Cancelling the move…",
  "workspace.addTitle": "Add a server",
  "workspace.addHint":
    "Log in to a vpn-server you already run, or set up a new one: on a machine you have, over SSH, or on a new Oracle Cloud server.",
  "workspace.logInToServer": "Log in to a server",
  "workspace.createNew": "Create a new server",
  "workspace.updateServer": "Update vpn-server",

  // Logging in.
  "workspace.login.server": "Server",
  "workspace.login.supporting": "Open a vpn-server you already run with an API key issued for your account.",
  "workspace.login.urlLabel": "Server URL",
  "workspace.login.keyLabel": "API key",
  "workspace.login.logIn": "Log in",
  "workspace.login.useHttps": "Use an https:// address",
  "workspace.login.fullAddress": "Enter a full address, such as https://203.0.113.10:8443",

  // Where vpn-server comes from.
  "workspace.source.release": "GitHub release",
  "workspace.source.url": "Custom URL",
  "workspace.source.binary": "Binary",
  "workspace.source.version": "Version",
  "workspace.source.thisVersion": "{tag} (this app's version)",
  "workspace.source.prerelease": "{tag} (pre-release)",
  "workspace.source.noRelease": "No vpn-server release is published on GitHub yet",
  "workspace.source.loading": "Loading the releases from GitHub…",
  "workspace.source.refresh": "Refresh releases",
  "workspace.source.binaryUrl": "Binary URL",
  "workspace.source.binaryUrlHint": "The vpn-server binary, or a .tar.gz with it. {arch} becomes x86_64 or aarch64.",
  "workspace.source.sha256Hint": "Of the downloaded file. Leave empty to skip the check.",
  "workspace.source.urlEmpty": "Enter the URL of the vpn-server binary",
  "workspace.source.urlSpaces": "A URL has no spaces",
  "workspace.source.urlScheme": "Use an https:// or http:// address",
  "workspace.source.urlFull": "Enter a full address",
  "workspace.source.urlExample": "Enter a full address, such as https://example.com/vpn-server-{arch}",
  "workspace.source.sha256Bad": "A SHA-256 is 64 hexadecimal digits",
  "workspace.source.apiPort": "API port",
  "workspace.source.addNode": "Manage this machine as a node",
  "workspace.source.addNodeSupporting": "Add it to the network, to install VPN protocols on it",

  // Creating a server.
  "workspace.create.where": "Where to set it up",
  "workspace.create.ssh": "Existing machine",
  "workspace.create.cloud": "New cloud server",
  "workspace.create.machine": "Machine",
  "workspace.create.button": "Create server",
  "workspace.create.busy": "Setting up vpn-server on {host}…",
  "workspace.create.cloudBusy": "Setting up vpn-server on Oracle Cloud…",
  "workspace.create.oracleAccount": "Oracle Cloud account",
  "workspace.create.server": "Server",
  "workspace.create.serverSupporting":
    "On its first boot the server protects itself before anything can log in: SSH with keys only, on a random port, as a new admin user; a firewall that drops everything but SSH, the API port and the ports below; fail2ban. It reports its SSH host key through Oracle Cloud, so the app trusts it without asking. Creating it and setting it up takes 5–15 minutes.",
  "workspace.create.name": "Name",
  "workspace.create.size": "Size",
  "workspace.create.openPorts": "Open ports (besides the API)",
  "workspace.create.keepProvider": "Keep the Oracle Cloud account on the server",
  "workspace.create.keepProviderSupporting":
    "To rent more servers as nodes from the Network page, and to change this machine's firewall",

  // Moving a server.
  "workspace.move.title": "Move the server",
  "workspace.move.ok": "Move",
  "workspace.move.textKeep":
    "Set up vpn-server on {host} and move {name} there? The server at {url} is frozen first and changes nothing from then on. Every account keeps its key, but subscription URLs get the new address.",
  "workspace.move.textRemove":
    "Set up vpn-server on {host} and move {name} there? The server at {url} is frozen first and is then removed from its machine. Every account keeps its key, but subscription URLs get the new address.",
  "workspace.move.textRemoveNode":
    "Set up vpn-server on {host} and move {name} there? The server at {url} is frozen first and is then removed from its machine, with the VPN protocols of node {node}. Every account keeps its key, but subscription URLs get the new address.",
  "workspace.move.busy": "Moving the server to {host}…",
  "workspace.move.newMachine": "New machine",
  "workspace.move.newMachineSupporting":
    "vpn-server is set up there over SSH, as for a new server; the login is used for this only and not saved. Nodes, VPN users, accounts with their keys and subscriptions, cloud and DNS providers all move there; the nodes themselves don't change.",
  "workspace.move.replace": "Replace what is there",
  "workspace.move.replaceSupporting":
    "If the new machine runs a vpn-server with nodes or accounts of its own, replace them",
  "workspace.move.oldMachine": "Old machine",
  "workspace.move.oldMachineSupporting":
    "The server manages the machine it runs on now as node {node}. On the new server it is just another machine: reach it over SSH to keep its protocols and VPN users, or forget them.",
  "workspace.move.oldSsh": "Manage it over SSH",
  "workspace.move.oldForget": "Forget it",
  "workspace.move.afterwards": "Afterwards",
  "workspace.move.removeOld": "Remove vpn-server from the old machine",
  "workspace.move.removeOldSupporting":
    "Its service, binary and data (with the keys it kept) go once the move is done. Tell the other accounts the new address yourself.",
  "workspace.move.removeOldSupportingForget":
    "Its service, binary and data (with the keys it kept) go once the move is done, and so do the VPN protocols of node {node}, which nothing uses anymore. Tell the other accounts the new address yourself.",
  "workspace.move.removeOldSupportingKeep":
    "Its service, binary and data (with the keys it kept) go once the move is done; the VPN protocols of node {node} stay, for the new server. Tell the other accounts the new address yourself.",
  "workspace.move.keepOldSupporting":
    "It stays up, read-only: it shows other accounts where it moved (Open at new address) and serves the subscriptions as they were. Stop it there once everyone has switched.",
  "workspace.move.button": "Move server",

  // The server's version and updates.
  "workspace.version.tooOld": "Too old to update itself",
  "workspace.version.tooOldHint":
    "Update it once over SSH: the app replaces its binary and restarts the service; its keys and everything it keeps stay. From then on it updates itself, from here or automatically.",
  "workspace.version.overSsh": "Update over SSH",
  "workspace.version.installing": "Installing {version}…",
  "workspace.version.installingLabel": "Installing {version}",
  "workspace.version.outChecked": "{version} is out · checked {date}",
  "workspace.version.outNotChecked": "{version} is out · not checked yet",
  "workspace.version.upToDateChecked": "Up to date · checked {date}",
  "workspace.version.upToDateNotChecked": "Up to date · not checked yet",
  "workspace.version.checked": "Checked {date}",
  "workspace.version.notChecked": "Not checked yet",
  "workspace.version.title": "Update vpn-server",
  "workspace.version.text":
    "Update {name} from {from} to {to}? The server downloads it from GitHub, checks it and restarts into it: it doesn't answer for a few seconds. VPN connections are not affected.",
  "workspace.version.ok": "Update",
  "workspace.version.busy": "Updating vpn-server to {version}…",
  "workspace.version.available": "Update available",
  "workspace.version.auto": "Update automatically",
  "workspace.version.autoSupporting":
    "Look for a new release every hour and install it right away; the server restarts for a few seconds",
  "workspace.version.autoOn": "Turning automatic updates on…",
  "workspace.version.autoOff": "Turning automatic updates off…",
  "workspace.version.check": "Check for updates",
  "workspace.version.checking": "Looking for a new version…",
  "workspace.version.updateTo": "Update to {version}",

  // Updating over SSH.
  "workspace.ssh.textVersion":
    "Replace vpn-server {from} on {host} with {to} and restart its service? Its keys and everything it keeps stay; it doesn't answer for a few seconds.",
  "workspace.ssh.textUrl":
    "Replace vpn-server {from} on {host} with the binary at that URL and restart its service? Its keys and everything it keeps stay; it doesn't answer for a few seconds.",
  "workspace.ssh.busy": "Updating vpn-server on {host}…",
  "workspace.ssh.machine": "Machine",
  "workspace.ssh.machineSupporting":
    "The machine {name} runs on, set up by this app (the vpn-server systemd service). The login is used for this only and not saved.",

  // This device's connection.
  "workspace.tunnel.connecting": "Connecting…",
  "workspace.tunnel.connected": "Connected",
  "workspace.tunnel.notConnected": "Not connected",
  "workspace.tunnel.connect": "Connect",
  "workspace.tunnel.disconnect": "Disconnect",
  "workspace.tunnel.through": "Connect through",
  "workspace.tunnel.ping": "{ms} ms",
  "workspace.tunnel.noAnswer": "No answer",
  "workspace.tunnel.pinging": "Measuring ping…",
  "workspace.tunnel.fastest": "Connect to the fastest",

  // The speed test.
  "workspace.speed.title": "Speed test",
  "workspace.speed.direct": "Measures this device's internet: through the VPN once you connect.",
  "workspace.speed.throughVpn": "Measures through your VPN connection.",
  "workspace.speed.ping": "Ping",
  "workspace.speed.download": "Download",
  "workspace.speed.upload": "Upload",
  "workspace.speed.run": "Run speed test",
  "workspace.speed.running": "Testing…",
  "workspace.speed.failed": "The speed test failed: {error}",

  // Installing a backend.
  "workspace.install.title": "Install",
  "workspace.install.ok": "Install",
  "workspace.install.awgText":
    "Install {label} on the node {node} and rewrite its interface config from these settings? Existing peers are kept.",
  "workspace.install.awgTextPath":
    "Install {label} on the node {node} and rewrite its interface config {path} from these settings? Existing peers are kept.",
  "workspace.install.text":
    "Install {label} on the node {node} and replace its server config with this one? Existing users of inbounds whose tag and protocol stay the same are kept.",
  "workspace.install.textPath":
    "Install {label} on the node {node} and replace its server config {path} with this one? Existing users of inbounds whose tag and protocol stay the same are kept.",
  "workspace.install.busy": "Installing {label} on {node}…",
  "workspace.install.backend": "Backend",
  "workspace.install.location": "Install location",
  "workspace.install.xrayInstance": "xray instance",
  "workspace.install.xrayConfig": "xray config path",
  "workspace.install.awgInterface": "AmneziaWG interface",
  "workspace.install.singBoxConfig": "sing-box config path",
  "workspace.install.interfaceSettings": "Interface settings (JSON)",
  "workspace.install.serverConfig": "Server config (JSON)",
  "workspace.install.autoReality": "Pick the REALITY site automatically",
  "workspace.install.autoRealitySupporting":
    "The node tries well-known sites and uses the fastest one that speaks TLS 1.3 and HTTP/2. On reinstall it keeps the site it picked before, so client links stay valid.",
  "workspace.install.dns": "DNS servers",
  "workspace.install.dnsXray":
    "Comma-separated: 1.1.1.1, tcp://, https://…/dns-query, quic:// or local. Replaces the config's dns.servers; freedom outbounds resolve through them. Empty keeps the config as it is.",
  "workspace.install.dnsSingBox":
    "Comma-separated: 1.1.1.1, tcp://, tls://, https://…/dns-query, quic://, h3:// or local. The first one resolves for the node (dns.final and the default domain resolver). Empty keeps the config as it is.",
  "workspace.install.dnsAwg":
    "Comma-separated IP addresses, handed to clients as their DNS. Overrides dns in the settings; empty keeps them.",
  "workspace.install.dnsNaive": "Not set on naiveproxy: Caddy resolves with the system's DNS. Leave empty.",
  "workspace.install.button": "Install on {node}",
} as const;
