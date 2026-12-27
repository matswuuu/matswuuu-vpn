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

  // The globe with the servers.
  "home.map.label": "A globe with your servers and the links between them",
  "home.map.drag": "Drag to turn the globe",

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
