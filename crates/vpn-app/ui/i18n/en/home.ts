// The Home page: this device's VPN connection, and the vpn-server logged in to.
export const home = {
  "home.title": "Home",
  "home.status": "Connection status",
  "home.reconnecting": "Reconnecting…",
  "home.disconnecting": "Disconnecting…",
  "home.failed": "Connection failed",
  "home.stopConnecting": "Stop",
  "home.connectedFor": "Connected for {time}",
  "home.noServerText": "Log in to a vpn-server, or set up a new one, to connect this device.",
  "home.serverNotOpenText": "{name} isn't open: log in to it again to connect this device.",
  "home.noConnectionsAdmin":
    "Your account has no subscription this device can connect through. Add one for your account on the Accounts page.",
  "home.noConnectionsUser":
    "Your account has no subscription this device can connect through. Add one on the Subscriptions page.",
  "home.noDeviceConnections":
    "This device has no connection yet. Set one up from This device on the Network page.",
  "home.openNetwork": "Open Network",
  "home.openAccounts": "Open Accounts",
  "home.openSubscriptions": "Open Subscriptions",
  "home.server": "Server",
  "home.connectedThrough": "Connected through",
  "home.location": "Location",
  "home.address": "Address",
  "home.traffic": "Your traffic",
  "home.protocol": "Protocol",
  "home.showServer": "Show server details",
  "home.hideServer": "Hide server details",

  // The globe with the servers.
  "home.map.label": "A globe with your servers and the links between them",
  "home.map.drag": "Drag to turn the globe",
  // Where this device is on it (its location), linked to the server it connects through.
  "home.map.device": "This device",

  // The route from this device to a server: the routers on the way, with their round trips.
  "home.route.open": "Trace the route",
  "home.route.title": "Route to {name}",
  "home.route.tracing": "Tracing the route…",
  "home.route.again": "Trace again",
  "home.route.label": "A globe with the route from this device to {name}",
  "home.route.steps": "Steps of the route",
  "home.route.summary": {
    one: "{count} step, {ms} to {host} and back",
    other: "{count} steps, {ms} to {host} and back",
  },
  "home.route.unreached": "{host} didn't answer: the route is shown as far as it got.",
  "home.route.failed": "Couldn't trace the route: {error}",
  "home.route.local": "Local network",
  "home.route.noAnswer": "No answer",
  "home.route.noAnswerText": "This router doesn't answer traces",
  "home.route.unknownPlace": "Unknown place",
  "home.route.overTcp": "over TCP",
  "home.route.ms": "{ms} ms",
  // How much a step adds to the round trip of the one before it.
  "home.route.added": "+{ms}",
  "home.route.slowest": "The slowest step",
  "home.route.approximate":
    "Times are round trips from this device. Where routers are comes from their addresses, so it is only rough.",
  // On from the server to a site, as the server traces it.
  "home.route.site": "Site",
  "home.route.siteHint": "Its address or a link to it, to see the route on from {name} to it too",
  "home.route.trace": "Trace",
  "home.route.onward.title": "From {name} to {host}",
  "home.route.onward.label": "A globe with the route from this device through {name} to {host}",
  "home.route.onward.steps": "Steps of the route on to {host}",
  "home.route.onward.summary": {
    one: "{count} step, {ms} from {name} to {host} and back",
    other: "{count} steps, {ms} from {name} to {host} and back",
  },
  "home.route.onward.unreached": "{host} didn't answer the server: the route is shown as far as it got.",
  "home.route.onward.total": "About {ms} from this device to {host} and back",
  "home.route.onward.approximate":
    "Times are round trips: up to {name} from this device, past it from {name}. Where routers are comes from their addresses, so it is only rough.",

  // The IP address the internet sees.
  "home.ip.title": "Your IP address",
  "home.ip.dialogTitle": "IP address",
  "home.ip.checking": "Checking…",
  "home.ip.checkAgain": "Check again",
  "home.ip.unknown": "Couldn't find out",
  "home.ip.failed": "Couldn't check the IP address: {error}",
  "home.ip.address": "IP address",
  "home.ip.ipv6": "IPv6 address",
  "home.ip.isp": "Provider",
  "home.ip.asn": "Network (AS)",
  "home.ip.timezone": "Time zone",
  "home.ip.hostname": "Host name",
  "home.ip.checkedAt": "Checked at {time}",
  "home.ip.differs": "Other IP",
  "home.ip.othersVpn":
    "Some services see another address: traffic to them doesn't leave through the VPN server. With split routing, sites in Russia are reached directly.",
  "home.ip.othersDirect":
    "Some services see another address: traffic to them leaves this network another way (another provider or a proxy).",
  "home.ip.servicesRu": "Services in Russia",
  "home.ip.servicesWorld": "Worldwide services",
  "home.ip.asking": "Asking…",
} as const;
