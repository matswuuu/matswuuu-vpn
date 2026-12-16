// The network map.
export const network = {
  "network.addNode": "Add node",
  "network.emptyCloud": "No nodes yet. Add a machine over SSH or rent a cloud server.",
  "network.empty": "No nodes yet. Add a machine over SSH.",
  "network.cloudAndDns": "Cloud and DNS",

  // Forgetting a connector.
  "network.forgetTitle": "Forget connector",
  "network.forgetText":
    "Remove {name} ({subtitle}) from the map? Only the vpn-server forgets it: both nodes keep what it added to their configs, so traffic keeps flowing that way until the protocols are reinstalled.",
  "network.forgetOk": "Forget",
  "network.forgetting": "Forgetting {name}…",

  // The hint under the map.
  "network.hintChooseInput": "Choose an input for {place}. Esc cancels.",
  "network.hintChooseOutput": "Choose an output for {place}. Esc cancels.",
  "network.hintNarrow": "Tap a node to manage it. Drag output → input to connect.",
  "network.hintWide": "Click a node to manage it. Drag output → input to connect. Ctrl + scroll zooms.",

  // Node cards.
  "network.thisServer": "This server",
  "network.cloudServer": "Cloud server",
  "network.nodeLabel": "Node {name}",
  "network.nodeHeadTitle": "{subtitle}",
  "network.manageNode": "Manage {name}",
  "network.nothingInstalled": "Nothing installed",
  "network.outputLabel": "Output of {node} · {protocol}",
  "network.inputLabel": "Input of {node} · {protocol}",
  "network.outputTitle": "Output",
  "network.inputTitle": "Input",
  "network.users": { one: "{count} user", other: "{count} users" },

  // Split routing arrows.
  "network.routeTitle": "{entry} → {exit} ({tag})",
  "network.routeTitleDefault": "{entry} → {exit} ({tag}), default",
  "network.routeDefault": "{country} · default",

  // Toolbar and connector panel.
  "network.map": "Map",
  "network.zoomIn": "Zoom in",
  "network.zoomOut": "Zoom out",
  "network.fit": "Fit to screen",
  "network.arrange": "Arrange automatically",
  "network.providers": "Cloud and DNS providers",
  "network.connector": "Connector",
  "network.reinstall": "Reinstall",
  "network.forget": "Forget",

  // This device and its local connectors: how the account's devices connect.
  "network.device.title": "This device",
  "network.device.headTitle": "How this account's devices connect",
  "network.device.manage": "Manage how this device connects",
  "network.device.connections": { one: "{count} connection", other: "{count} connections" },
  "network.device.outputLabel": "Output of this device",
  "network.device.outputTitle": "Connect to a protocol you have a subscription on",
  "network.device.hintChoose": "Choose the input of a protocol you have a subscription on. Esc cancels.",
  "network.device.connection": "Connection of this device",
  "network.device.menuHint":
    "The ways this account's devices connect; Home lists them. Draw from This device to a protocol you have a subscription on, or add one here.",
  "network.device.none": "None yet: Home offers your subscriptions instead.",
  "network.device.edit": "Edit {name}",
  "network.device.editOnMap": "Change on the network map",
  "network.device.newConnection": "New connection",
  "network.device.newTitle": "New connection",
  "network.device.editTitle": "Connection {name}",
  "network.device.hint":
    "Kept on the vpn-server for your account, so every device of yours can connect through it.",
  "network.device.addTo": "Add to",
  "network.device.name": "Name",
  "network.device.mode": "How it connects",
  "network.device.simple": "One subscription",
  "network.device.split": "Split routing",
  "network.device.simpleHint": "All traffic goes through one subscription, with its protocol's own core.",
  "network.device.through": "Subscription",
  "network.device.splitHint":
    "sing-box on the device: private addresses and Region sites go out directly, the rest through the exit in the destination's country, else through the default.",
  "network.device.splitUnsupported":
    "This device can't connect with split routing (it needs sing-box); your other devices can.",
  "network.device.noSubscriptions": "You have no subscriptions yet: add one on Accounts first.",
  "network.device.splitName": "Split routing",
  "network.device.saving": "Saving {name}…",
  "network.device.remove": "Remove connection",
  "network.device.removeTitle": "Remove connection",
  "network.device.removeText":
    "Remove {name}? Your devices can't connect through it any more; the subscriptions stay.",
  "network.device.removing": "Removing {name}…",
} as const;
