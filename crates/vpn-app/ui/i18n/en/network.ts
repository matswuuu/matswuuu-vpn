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
} as const;
