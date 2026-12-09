// vpn-server accounts, the account's own subscriptions, and the editors of accounts, cloud
// accounts, the DNS provider and DNS records.
export const accounts = {
  // The Accounts page.
  "accounts.title": "Accounts",
  "accounts.newAccount": "New account",
  "accounts.tagAdmin": "Admin",
  "accounts.tagYou": "You",
  "accounts.subscription": "Subscription",
  "accounts.newKey": "New key",
  "accounts.resetUsage": "Reset usage",
  "accounts.resetUsageTitle": "Reset traffic usage",
  "accounts.resetUsageText":
    "Start counting {name}'s traffic again from zero? Its nodes' usage goes down too.",
  "accounts.resettingUsage": "Resetting {name}'s usage…",
  "accounts.unowned": "Users without an account",
  "accounts.deleteTitle": "Delete account",
  "accounts.deleteText":
    "Delete the account {name}? Its key and subscription URL stop working.",
  "accounts.deleteTextUsers": {
    one: "Delete the account {name}? Its key and subscription URL stop working, and its {count} subscription is removed from the nodes.",
    other:
      "Delete the account {name}? Its key and subscription URL stop working, and its {count} subscriptions are removed from the nodes.",
  },
  "accounts.deleteBusy": "Deleting account {name}…",

  // An account's panel.
  "accounts.access": "Access",
  "accounts.noNodes": "No nodes.",
  "accounts.users": "Users",
  "accounts.usersEmpty": "None yet. Users added here are this account's subscriptions.",

  // Adding a user.
  "accounts.addUser.title": "Add user",
  "accounts.addUser.button": "Add user",
  "accounts.addUser.empty":
    "Nothing is installed on this node yet: click the node on the Network page to install a protocol.",
  "accounts.addUser.userName": "User name",
  "accounts.addUser.moreOptions": "More options",
  "accounts.addUser.endpointAddress": "Endpoint address",
  "accounts.addUser.endpointPort": "Endpoint port",
  "accounts.addUser.allowedIps": "Allowed IPs",
  "accounts.addUser.inbound": "Inbound tag",
  "accounts.addUser.flow": "Flow",
  "accounts.addUser.addressInLink": "Address in link",
  "accounts.addUser.portInLink": "Port in link",
  "accounts.addUser.fingerprint": "uTLS fingerprint",
  "accounts.addUser.shortId": "REALITY short id",
  "accounts.addUser.level": "User level (xray)",
  "accounts.addUser.remark": "Remark",
  "accounts.addUser.busy": "Adding a user on {node}…",

  // The Subscriptions page.
  "accounts.subs.title": "Subscriptions",
  "accounts.subs.yourUrl": "Your subscription URL",
  "accounts.subs.url": "URL",
  "accounts.subs.traffic": "Traffic",
  "accounts.subs.limitReached": "Limit reached",
  "accounts.subs.qrCode": "QR code",
  "accounts.subs.newUrl": "New URL",
  "accounts.subs.newUrlShort": "URL",
  "accounts.subs.newKey": "New API key",
  "accounts.subs.newKeyShort": "Key",
  "accounts.subs.subscribe": "Subscribe",
  "accounts.subs.noAccess": "You have no access to any node yet. Ask an admin of this server.",
  "accounts.subs.nothingInstalled": "Nothing is installed on this node yet.",
  "accounts.subs.yours": "Your subscriptions",
  "accounts.subs.none": "None yet.",
  "accounts.subs.busy": "Subscribing to {node} · {protocol}…",

  // The account editor.
  "accounts.editor.newTitle": "New account",
  "accounts.editor.editTitle": "Edit account",
  "accounts.editor.create": "Create",
  "accounts.editor.name": "Name",
  "accounts.editor.admin": "Admin",
  "accounts.editor.limit": "Traffic limit (GB)",
  "accounts.editor.limitHint": "All nodes together; empty is unlimited",
  "accounts.editor.access": "Access to nodes",
  "accounts.editor.noNodes": "No nodes yet.",
  "accounts.editor.newSubscriptionUrl": "New subscription URL",
  "accounts.editor.creating": "Creating account {name}…",
  "accounts.editor.saving": "Saving account {name}…",

  // The cloud account editor.
  "accounts.provider.addTitle": "Add Oracle Cloud account",
  "accounts.provider.editTitle": "Edit {name}",
  "accounts.provider.hint":
    "{help} The vpn-server keeps the key to rent servers; the app never shows it again.",
  "accounts.provider.busy": "Saving the cloud account…",

  // The DNS provider editor.
  "accounts.dns.addTitle": "Add DNS provider",
  "accounts.dns.editTitle": "Edit {name}",
  "accounts.dns.hint":
    "The vpn-server registers DNS names of nodes here: an A record per node, pointing at its address. It has one provider; the key stays on the vpn-server and the app never shows it again.",
  "accounts.dns.locked": {
    one: "{count} node or server has records at {provider}: remove those to switch providers.",
    other: "{count} nodes or servers have records at {provider}: remove those to switch providers.",
  },
  "accounts.dns.provider": "DNS provider",
  "accounts.dns.keepHint": "Leave empty to keep the stored one",
  "accounts.dns.busy": "Saving the DNS provider…",
  "accounts.dns.cloudflareHint":
    "Create an API token under My Profile → API Tokens with Zone → DNS → Edit (and Zone → Zone → Read, unless you give the zone id) for the zones the names are in.",
  "accounts.dns.apiToken": "API token",
  "accounts.dns.zoneId": "Zone id",
  "accounts.dns.optional": "optional",
  "accounts.dns.zoneIdHint":
    "Puts every record in this zone (its Overview shows the id); by default the zone is found by the name",
  "accounts.dns.namecheapHint":
    "Turn on Profile → Tools → Namecheap API Access and whitelist the vpn-server's public IPv4 address there. The domains must use Namecheap's own DNS.",
  "accounts.dns.apiUser": "API user",
  "accounts.dns.account": "Account",
  "accounts.dns.accountPlaceholder": "the API user",
  "accounts.dns.apiKey": "API key",
  "accounts.dns.clientIp": "Whitelisted address",
  "accounts.dns.clientIpHint": "The vpn-server's public IPv4 address, as whitelisted",
  "accounts.dns.sandbox": "Sandbox",
  "accounts.dns.sandboxHint": "Use api.sandbox.namecheap.com, for a sandbox account",

  // A node's DNS record.
  "accounts.record.title": "DNS name of {node}",
  "accounts.record.hint":
    "An A record at {provider} that points at the node. Another name replaces the record; the old one is deleted.",
  "accounts.record.noProvider":
    "The vpn-server has no DNS provider anymore: add one with Cloud and DNS on the Network page.",
  "accounts.record.failed": "Making {name} failed: {error}",
  "accounts.record.name": "DNS name",
  "accounts.record.address": "Record address",
  "accounts.record.automatic": "automatic",
  "accounts.record.addressHint": "IPv4; leave empty for the node's address",
  "accounts.record.seconds": "Seconds",
  "accounts.record.publicHost":
    "Client links use the public address {host}, which the node has set; clear it to use the name. Links already given out keep their address.",
  "accounts.record.usesName": "New client links use the name. Links already given out keep their address.",
  "accounts.record.delete": "Delete record",
  "accounts.record.saving": "Pointing {name} at {node}…",
  "accounts.record.deleting": "Deleting the DNS record of {node}…",
} as const;
