// The window, shared components and dialogs, and words many pages use.
export const common = {
  // Words many pages and dialogs use.
  "common.cancel": "Cancel",
  "common.close": "Close",
  "common.back": "Back",
  "common.dismiss": "Dismiss",
  "common.save": "Save",
  "common.edit": "Edit",
  "common.remove": "Remove",
  "common.delete": "Delete",
  "common.retry": "Retry",
  "common.open": "Open",
  "common.working": "Working",
  "common.show": "Show {label}",
  "common.hide": "Hide {label}",
  "common.password": "password",
  "common.copyLabel": "Copy {label}",
  "common.more": "More options",

  // Navigation.
  "nav.label": "Main",
  "nav.home": "Home",
  "nav.network": "Network",
  "nav.accounts": "Accounts",
  "nav.subscriptions": "Subscriptions",
  "nav.speedtest": "Speed",
  "nav.settings": "Settings",

  // The window.
  "app.name": "matswuuu VPN",
  "app.couldNotStart": "Could not start: {error}",
  "app.couldNotStartTitle": "The app could not start",
  "app.connectedThrough": "Connected through {label}",
  "app.switchTitle": "Switch connection",
  "app.switchText":
    "This device is connected through {current}. Disconnect and connect through {user} · {label} instead?",
  "app.switchOk": "Switch",
  "app.disconnected": "Disconnected",
  "app.copied": "Copied to the clipboard",
  "app.couldNotCopy": "Could not copy: {error}",
  "app.loggingIn": "Logging in to {url}…",
  "app.trusting": "Trusting…",
  "app.notTrusted": "{endpoint} not trusted",

  // The busy overlay.
  "busy.step": "Step {current} of {total}",

  // Trusting a server.
  "trust.titleVpnServer": "Trust this vpn-server?",
  "trust.titleServer": "Trust this server?",
  "trust.ok": "Trust and continue",
  "trust.cert":
    "First connection to {endpoint}, which has a self-signed certificate. Check that its fingerprint matches before trusting it (on the server: vpn-server fingerprint).",
  "trust.node":
    "The vpn-server connects to the node {endpoint} for the first time. Check that the node's host key fingerprint matches before trusting it (on the node: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub).",
  "trust.ssh":
    "First connection to {endpoint}, to set up vpn-server there. Check that the machine's host key fingerprint matches before trusting it (on the machine: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub).",

  // A link, config or key shown to copy and scan.
  "result.qrAlt": "QR code of the {label}",
  "result.clientConfig": "Client config.json",
  "result.everything": "Everything (JSON)",
  "result.server": "Server address",

  // Issuing new secrets.
  "issue.ok": "Issue",
  "issue.subscriptionTitle": "New subscription URL",
  "issue.subscriptionText":
    "Issue a new subscription URL for {name}? The current one stops working, and client apps must import the new one.",
  "issue.subscriptionBusy": "Issuing a new subscription URL…",
  "issue.keyTitle": "New API key",
  "issue.keyText": "Issue a new API key for {name}? The current key stops working.",
  "issue.keyTextMine": "Issue a new API key for {name}? The current key stops working; this app switches to the new one.",
  "issue.keyBusy": "Issuing a new key…",
} as const;
