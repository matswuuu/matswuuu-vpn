// A node's menu, cloud servers being set up, cloud and DNS providers, VPN users, connectors and
// split routing.
export const nodes = {
  // Busy texts many actions share.
  "nodes.forgetting": "Forgetting {name}…",
  "nodes.deleting": "Deleting {name}…",
  "nodes.forget": "Forget",
  "nodes.onlyForget": "Only forget it",
  "nodes.cantUndo": "This can't be undone.",

  // Deleting a cloud server.
  "nodes.cloudDelete.forgetTitle": "Forget cloud server",
  "nodes.cloudDelete.localText":
    "{name} is the machine this vpn-server runs on, which can't delete itself. Forgetting it here keeps it running and keeps its node, but its firewall can't be changed from the app anymore. To get rid of it, terminate it in the {provider} console.",
  "nodes.cloudDelete.title": "Delete cloud server",
  "nodes.cloudDelete.ok": "Delete server",
  "nodes.cloudDelete.text":
    "Terminate {name} at {provider}, with its disk and firewall? Its node and the VPN users on it are forgotten here at once. This can't be undone.",
  "nodes.cloudDelete.orForget": "Or only forget it here, and leave it running at the provider.",

  // A protocol on a node.
  "nodes.protocol.users": { one: "{count} user", other: "{count} users" },
  "nodes.protocol.readingConfig": "Reading the {label} config from {node}…",
  "nodes.protocol.viewConfig": "View the config of {label} on {node}",
  "nodes.protocol.splitRouting": "Split routing on {label} of {node}",
  "nodes.protocol.configHint":
    "Read from the node just now. User ids and passwords, private and preshared keys, REALITY short ids, TLS keys and tokens read as <hidden>.",

  // Uninstalling a protocol.
  "nodes.uninstall.title": "Uninstall {label}",
  "nodes.uninstall.ok": "Uninstall",
  "nodes.uninstall.busy": "Uninstalling {label} from {node}…",
  "nodes.uninstall.done": "{label} uninstalled from {node}",
  "nodes.uninstall.label": "Uninstall {label} from {node}",
  "nodes.uninstall.stopInterface":
    "Stop the {label} interface on {node} and delete its config, with its users and connectors?",
  "nodes.uninstall.stopInstance":
    "Stop the {label} instance on {node} and delete its config, with its users and connectors?",
  "nodes.uninstall.stopService":
    "Stop the {label} service on {node} and delete its config, with its users and connectors?",
  "nodes.uninstall.usersLose": { one: "Its user loses access.", other: "Its {count} users lose access." },
  "nodes.uninstall.software": "If nothing else on the node uses {software}, {software} itself is removed from the node too.",
  "nodes.uninstall.connectors": {
    one: "A connector ends here. Protocols at the other end keep what the connector added to them until they are reinstalled.",
    other:
      "{count} connectors end here. Protocols at the other end keep what the connector added to them until they are reinstalled.",
  },
  "nodes.uninstall.orForget": "Or only forget it here, and leave it running on the node.",

  // Cloud accounts.
  "nodes.cloud.deleteTitle": "Delete cloud account",
  "nodes.cloud.deleteText":
    "Delete the cloud account {name} from the vpn-server, with its API key? Nothing changes at the provider.",
  "nodes.cloud.title": "Cloud accounts",
  "nodes.cloud.hint":
    "With an account the vpn-server rents new servers and adds them as nodes: Add node → New cloud server, on the Network page.",
  "nodes.cloud.add": "Add cloud account",

  // The DNS provider.
  "nodes.dns.removeTitle": "Remove DNS provider",
  "nodes.dns.removeText": "Remove {label} from the vpn-server, with its key? Nothing changes at the provider.",
  "nodes.dns.removeTextUnnamed": "Remove the DNS provider from the vpn-server, with its key? Nothing changes at the provider.",
  "nodes.dns.removing": "Removing the DNS provider…",
  "nodes.dns.title": "DNS provider",
  "nodes.dns.hint":
    "With a DNS provider the vpn-server registers a DNS name for a node when you add it (or later, with DNS in its menu), and deletes it with the node.",
  "nodes.dns.add": "Add Cloudflare or Namecheap",

  // A cloud server being set up.
  "nodes.setup.deleting": "Deleting {name}",
  "nodes.setup.step": "Step {current} of {total}: {status}",
  "nodes.setup.hint": "It becomes a node once it is set up; this looks again every few seconds.",
  "nodes.setup.reload": "Reload",

  // Cloud and DNS providers.
  "nodes.providers.title": "Cloud and DNS",
  "nodes.providers.none": "This vpn-server can't use cloud or DNS providers.",

  // A node's menu.
  "nodes.menu.thisServer": "This server",
  "nodes.menu.inPool": "Pool {name}",
  "nodes.menu.poolHint":
    "This node belongs to pool {name}: it moves to a new server whenever its address is blocked. It goes with the pool: delete the pool from its head on the map.",
  "nodes.menu.deleteTitle": "Delete node",
  "nodes.menu.deleteText": "Forget the node {name} on the vpn-server? Nothing changes on the node itself.",
  "nodes.menu.deleteTextUsers": {
    one: "Forget the node {name} on the vpn-server? Nothing changes on the node itself. Its user is forgotten too, but keeps working until removed from the node.",
    other:
      "Forget the node {name} on the vpn-server? Nothing changes on the node itself. Its {count} users are forgotten too, but keep working until removed from the node.",
  },
  "nodes.menu.deletingNode": "Deleting node {name}…",
  "nodes.menu.online": "Online",
  "nodes.menu.offline": "Offline",
  "nodes.menu.checking": "Checking",
  "nodes.resetUsage": "Reset usage",
  "nodes.resetUsageTitle": "Reset traffic usage",
  "nodes.resetUsageText":
    "Start counting the traffic on {name} again from zero? Its users' and accounts' usage goes down too.",
  "nodes.resettingUsage": "Resetting {name}'s usage…",
  "nodes.menu.firewall": "Firewall",
  "nodes.menu.dnsLabel": "DNS name",
  "nodes.menu.dns": "DNS",
  "nodes.menu.protocols": "Protocols",
  "nodes.menu.noProtocols": "Nothing is installed on this node yet.",
  "nodes.menu.install": "Install protocol",

  // VPN users.
  "nodes.users.removeTitle": "Remove user",
  "nodes.users.removeText": "Remove {name} from every {protocol} inbound on the node? Their links stop working.",
  "nodes.users.removing": "Removing {name}…",
  "nodes.users.connected": "Connected",
  "nodes.users.connecting": "Connecting",
  "nodes.users.disconnect": "Disconnect this device",
  "nodes.users.connect": "Connect this device through {name}",
  "nodes.users.showConfig": "Show config of {name}",
  "nodes.users.remove": "Remove {name}",

  // Connectors.
  "nodes.connector.type": "Connector type",
  "nodes.connector.settings": "Connector settings (JSON)",
  "nodes.connector.installTitle": "Install connector",
  "nodes.connector.install": "Install",
  "nodes.connector.installing": "Installing the connector…",
  "nodes.connector.confirmAwg":
    "Send the AmneziaWG clients of {a} on {node} into {b}, whose routing then applies to them? {b} gets a tun and is restarted, then the AmneziaWG side gets the policy routing.",
  "nodes.connector.confirmSame": "Install a {kind} connector within {a} on {node}? It is restarted.",
  "nodes.connector.confirm":
    "Install a {kind} connector: {nodeB} ({b}) gets the inbound, then {nodeA} ({a}) gets the outbound. Both backends are restarted.",
  "nodes.connector.nothing": "Nothing is installed on this node yet: install a protocol on it first.",
  "nodes.connector.noAwg": "An amneziawg connector starts at AmneziaWG: install it on this node first.",
  "nodes.connector.noTarget": "An amneziawg connector ends at sing-box or xray on the same node: install one here first.",
  "nodes.connector.nodeA": "Node A: {name}",
  "nodes.connector.nodeB": "Node B",
  "nodes.connector.nodeBSame": "Node B: {name} (the same node)",
  "nodes.connector.backend": "Backend",
  "nodes.connector.singboxOrXray": "sing-box or xray",
  "nodes.connector.reinstallTitle": "Reinstall connector",
  "nodes.connector.connectTitle": "Connect",
  "nodes.connector.awgText":
    "The AmneziaWG clients of {a} go into a tun of {b}, whose routing (split routing included) then applies to them. {b} gets the tun first and is restarted, then the AmneziaWG side gets the policy routing.",
  "nodes.connector.awgWrong":
    "An amneziawg connector goes from an AmneziaWG protocol (A) to sing-box or xray (B) on the same node: draw it between those.",
  "nodes.connector.sameText":
    "{a} gets both ends: what comes in through the connector leaves as before, everything else goes through it. It is restarted.",
  "nodes.connector.text":
    "Traffic leaving {a} goes on through {b}. {b} gets the inbound first, then {a} the outbound; both are restarted.",
  "nodes.connector.reinstallHint":
    "The vpn-server keeps no connector settings, so this starts from an example with the same id: installing it replaces what the connector added on both ends.",

  // Split routing.
  "nodes.routing.connectorExit": "connector {name} → {place}",
  "nodes.routing.fastest": "The fastest exit",
  "nodes.routing.fastestIn": "The fastest exit in {country}",
  "nodes.routing.saving": "Setting up split routing on {name}…",
  "nodes.routing.removeTitle": "Remove split routing",
  "nodes.routing.removeText":
    "Take the split routing off {name}? Its sing-box goes back to its own config (everything leaves directly, or through a connector), and the exit users are removed from their nodes.",
  "nodes.routing.removing": "Removing split routing from {name}…",
  "nodes.routing.title": "Split routing · {name}",
  "nodes.routing.apply": "Apply",
  "nodes.routing.hint":
    "Private addresses and region sites (region TLDs, region rule sets shipped in the settings file) leave {name} directly. The rest goes to the exit in the destination's country (its TLD and geoip), else to the default. Each exit node gets a user that this sing-box connects as; several exits in one country share the load by speed.",
  "nodes.routing.failed": "Applying it again failed: {error}",
  "nodes.routing.exits": "Exits",
  "nodes.routing.noExits": "No xray, sing-box or AmneziaWG protocol on another node yet: install one there first.",
  "nodes.routing.exitLabel": "{label} · {country}",
  "nodes.routing.countryUnknown": "country unknown",
  "nodes.routing.noCountry":
    "An exit without a country only serves as the default. Set or detect it in the node's editor (it is asked from the node itself when the routing is applied).",
  "nodes.routing.default": "Default exit",
  "nodes.routing.defaultHint": "Where traffic goes that no country or service rule sends elsewhere",
  "nodes.routing.services": "Service rules",
  "nodes.routing.servicesHint":
    "One per line: sing-geosite lists = countries in order of preference; the first with an exit gets them",
  "nodes.routing.fewer": "Fewer options",
  "nodes.routing.dnsOptions": "DNS options",
  "nodes.routing.dnsDirect": "Region domains resolver",
  "nodes.routing.dnsDirectHint": "local, or an IP address",
  "nodes.routing.dnsRemote": "DoH server for the rest",
  "nodes.routing.dnsRemoteHint": "An IP address, reached through the default exit",
  "nodes.routing.resolve": "Resolve domains on the entry",
  "nodes.routing.resolveHint": "So geoip rules match sites by where they are; off, domains go to the exits as they are",
  "nodes.routing.regionCascade": "Region cascade: blocked vs available-only-inside",
  "nodes.routing.regionCascadeHint":
    "Blocked checks run BEFORE Region checks (domain + address); available-only-inside runs before Region checks. Blocked target must be a foreign exit; blocked wins.",
  "nodes.routing.blockedDomainSuffix": "Blocked in region: domain suffixes",
  "nodes.routing.blockedDomainSuffixHint":
    "Comma-separated; checked before region; e.g. example.com, example.org, .example",
  "nodes.routing.blockedDomainKeyword": "Blocked in region: domain keywords",
  "nodes.routing.blockedDomainRuleSets": "Blocked in region: domain rule sets",
  "nodes.routing.blockedIpCidr": "Blocked in region: IPs / CIDRs",
  "nodes.routing.blockedIpRuleSets": "Blocked in region: address rule sets",
  "nodes.routing.blockedTarget": "Blocked-in-region foreign target",
  "nodes.routing.blockedTargetHint": "Empty = routing default; exit-* / connector-*-out / foreign outbound; never direct / block / freedom / Region gateway",
  "nodes.routing.availableOnlyInside": "Available only inside region: domain suffixes",
  "nodes.routing.regionGateway": "Separate Region gateway",
  "nodes.routing.regionGatewayHint": "direct or an existing outbound tag; region + available-only-inside; not a generated exit-*",
  "nodes.routing.remove": "Remove split routing",
} as const;
