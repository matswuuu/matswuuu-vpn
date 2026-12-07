// The network map.
export const network = {
  "network.addNode": "Add node",
  "network.emptyCloud":
    "No nodes yet. Add a machine you have with its address and an SSH key or password, or rent a new cloud server. Then click a node to install a protocol on it, and connect them here.",
  "network.empty":
    "No nodes yet. Add one with its address and an SSH key or password; the vpn-server connects to it. Then click a node to install a protocol on it, and connect them here.",
  "network.cloudAndDns": "Cloud and DNS",

  // Forgetting a connector.
  "network.forgetTitle": "Forget connector",
  "network.forgetText":
    "Remove {name} ({subtitle}) from the map? Only the vpn-server forgets it: both nodes keep what it added to their configs, so traffic keeps flowing that way until the protocols are reinstalled.",
  "network.forgetOk": "Forget",
  "network.forgetting": "Forgetting {name}…",

  // The hint under the map.
  "network.hintChooseInput": "Now choose an input (left side) to connect {place} to. Esc cancels.",
  "network.hintChooseOutput": "Now choose an output (right side) to connect {place} to. Esc cancels.",
  "network.hintNarrow":
    "Tap a node to manage it. Drag from an output (right) to an input (left) to connect two protocols.",
  "network.hintWide":
    "Click a node to manage it and install protocols. Drag from a protocol's output (right) to another's input (left): traffic leaving the first goes on through the second. Drag cards to move them; scroll to pan, Ctrl + scroll to zoom.",

  // Node cards.
  "network.thisServer": "This server",
  "network.cloudServer": "Cloud server",
  "network.nodeLabel": "Node {name}",
  "network.nodeHeadTitle": "{subtitle}\nClick to manage the node and install protocols; drag to move it.",
  "network.manageNode": "Manage {name}",
  "network.nothingInstalled": "Nothing installed",
  "network.outputLabel": "Output of {node} · {protocol}",
  "network.inputLabel": "Input of {node} · {protocol}",
  "network.outputTitle": "Output: drag to an input to send this traffic on",
  "network.inputTitle": "Input: drag to an output to take its traffic",
  "network.users": { one: "{count} user", other: "{count} users" },

  // Split routing arrows.
  "network.routeTitle": "Split routing of {entry} → {exit} ({tag}). Click to edit.",
  "network.routeTitleDefault": "Split routing of {entry} → {exit} ({tag}), the default exit. Click to edit.",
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
