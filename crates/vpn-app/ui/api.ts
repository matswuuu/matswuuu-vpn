// The Rust side's commands and the types they exchange (see src/lib.rs, view.rs, forms.rs).
import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";

// ---- views ----------------------------------------------------------------------------------

export interface AppView {
  /** The vpn-server login: the app is logged in to one server at a time. */
  remote: RemoteItem | null;
  /** The open vpn-server, if any. Without one only Home and Settings work. */
  session: SessionView | null;
}

/** The saved login (never its key); `active` while its server is open. */
export interface RemoteItem {
  id: string;
  name: string;
  url: string;
  active: boolean;
}

export interface SessionView {
  name: string;
  admin: boolean;
  accountId: string;
  accountName: string;
  subscriptionUrl: string;
  /** The logged-in account's traffic: `12.0 GB of 50.0 GB used`. */
  traffic: string;
  /** Its limit is used up. */
  limited: boolean;
  nodes: NodeItem[];
  /** Empty for non-admins. */
  accounts: AccountItem[];
  users: UserItem[];
  /** Cloud accounts and the servers rented from them; admins of servers that can rent them. */
  cloud: CloudView | null;
  /** Installed connectors, for the network map; empty for non-admins. */
  connectors: ConnectorItem[];
  /** Split routings of sing-box entries; empty for non-admins. */
  routings: RoutingItem[];
  /** The account's local connectors: how its devices connect. `null` when the server is too old to keep them. */
  localConnectors: LocalConnectorItem[] | null;
  /** DNS records; admins of servers that make them only. */
  dns: DnsView | null;
  /** The server is being moved to another machine, or has moved: it changes nothing. */
  moving: boolean;
  /** Where it moved to, once it has. */
  movedTo: string | null;
  /** The vpn-server version, like 0.2.0. */
  version: string;
  /** How it updates itself; admins of servers that do only (older ones are updated over SSH). */
  update: UpdateView | null;
}

/** What a vpn-server says about updating itself. */
export interface UpdateView {
  /** Installs new stable releases as soon as its hourly check finds them. */
  auto: boolean;
  /** The newest stable release, like v0.3.0, as of the last check. */
  latest: string | null;
  /** Whether `latest` is newer than what runs. */
  available: boolean;
  /** Unix time of the last check. */
  checked: number | null;
  /** Why the last check or update failed. */
  error: string | null;
  /** The release being installed now. */
  updating: string | null;
  /** Why it can't update itself, if it can't. */
  unsupported: string | null;
  /** The cores ("protocols") it installs on nodes; empty from servers too old to tell. */
  cores: CoreVersion[];
  /** Why its last look for new core versions failed (in part). */
  coresError: string | null;
}

/** A core ("protocol", like Xray) at the version used, and the newest one out. */
export interface CoreVersion {
  /** Like `Xray`. */
  name: string;
  /** The version used, like v26.11.9. */
  current: string;
  /** The newest version out, as of the last check that got an answer. */
  latest?: string | null;
  /** Whether `latest` is newer than `current`. */
  available: boolean;
}

export interface DnsView {
  /** The server's DNS provider (one at most); null until one is added. */
  provider: DnsProviderItem | null;
}

export interface DnsProviderItem {
  /** `Cloudflare`, `Namecheap`. */
  label: string;
  subtitle: string;
  /** Nodes and servers with a record there: while any do, it can't go or change its kind. */
  records: number;
  /** The editor's fields; secrets are never sent back, so they are empty. */
  form: DnsProviderForm;
}

/** A node's or cloud server's A record. */
export interface DnsItem {
  name: string;
  /** The address it points at, once made. */
  ip: string | null;
  ttl: number;
  /** Why making it failed. */
  error: string | null;
  /** `→ 203.0.113.10 · TTL 300`. */
  subtitle: string;
}

/** A protocol on a node: one end of a connector. */
export interface ConnectorEnd {
  node: string;
  protocol: string;
}

/** A connector between two protocols: traffic leaving `a` goes on to `b`. */
export interface ConnectorItem {
  id: string;
  /** Its settings' `id`. */
  name: string;
  kind: ConnectorKind;
  /** `socks5 · a-to-b`. */
  label: string;
  /** `vps-a (xray) → vps-b (xray) · port 10800`. */
  subtitle: string;
  port: number | null;
  a: ConnectorEnd;
  b: ConnectorEnd;
}

/** The split routing of a sing-box entry: Region direct, the rest through exits by country. */
export interface RoutingItem {
  /** The entry. */
  node: string;
  protocol: string;
  /** `node · sing-box`. */
  label: string;
  subtitle: string;
  /** `route.final` as applied, e.g. `exit-auto`. */
  finalTag: string | null;
  exits: RoutingExitItem[];
  /** Why applying it again failed, if it did. */
  error: string | null;
  warnings: string[];
  /** What the editor starts from. */
  form: RoutingForm;
}

/** A local connector: how the account's devices connect, through one subscription or with split routing through several. */
export interface LocalConnectorItem {
  id: string;
  name: string;
  mode: "simple" | "split";
  /** `node · protocol`, or `Region direct · NL, DE · default: fastest`. */
  subtitle: string;
  /** Where it goes: the one subscription of a simple connector, the exits of a split one. */
  exits: LocalExitItem[];
  /** The core that connects a simple one (a split one needs sing-box). */
  backend: UserBackend | null;
  /** What the editor starts from. */
  form: LocalConnectorForm;
}

/** Where a local connector sends traffic: one of the account's protocol users. */
export interface LocalExitItem {
  user: string;
  /** Empty when the subscription is gone. */
  node: string;
  protocol: string;
  country: string | null;
  /** `node · protocol`. */
  label: string;
  /** Where what no rule picks goes (none for `auto` and country defaults). */
  default: boolean;
}

/** An exit as applied. */
export interface RoutingExitItem {
  /** Outbound tag on the entry, `exit-<name>`. */
  tag: string;
  country: string | null;
  /** The exit node's name, or `connector <name>`. */
  label: string;
  node: string | null;
  protocol: string | null;
  connector: string | null;
}

export interface CloudView {
  providers: ProviderItem[];
  servers: CloudServerItem[];
  /** Nodes that move to a new server once their address is blocked. */
  pools: PoolItem[];
}

/**
 * A node on rented servers, one at a time, moved to a new one once the vpn-server finds the
 * address of its server blocked. The map draws it as a box holding its node.
 */
export interface PoolItem {
  id: string;
  name: string;
  provider: string;
  /** `Oracle Cloud`, `AWS`. */
  providerKind: string;
  /** `Starting`, `Active`, `Moving`, `Failed`, in the app's language. */
  status: string;
  /** Renting its first server: it has no node yet. */
  starting: boolean;
  /** Setting up a new server for its node, which still runs on the old one. */
  replacing: boolean;
  /** Setting servers up failed several times in a row; it replaces nothing until asked. */
  failed: boolean;
  /** Still changing by itself: worth reloading. */
  busy: boolean;
  /** What is going on, or what went wrong. */
  message: string | null;
  subtitle: string;
  /** The machine type of its next servers. */
  machine: string;
  /** Its node, once its first server is ready. */
  node: string | null;
  /** The cloud server its node runs on. */
  server: string | null;
  /** That server's address. */
  ip: string | null;
  /** The cloud server being set up for it. */
  pending: string | null;
  checkMinutes: number;
  /** Replaces a blocked server by itself. */
  auto: boolean;
  /** How many times its node moved to a new server. */
  replaced: number;
  /** A check of its address runs now. */
  checking: boolean;
  lastCheck: PoolCheckItem | null;
}

/** The last check of a pool's address. */
export interface PoolCheckItem {
  /** Unix time. */
  at: number;
  ip: string;
  blocked: boolean;
  /** Why the check could not tell. */
  error: string | null;
  /** What was found, one line each. */
  findings: string[];
}

/** A machine type to choose for a new cloud server (an OCI shape, an EC2 instance type). */
export interface MachineItem {
  /** `VM.Standard.E4.Flex`, `t3.micro`. */
  name: string;
  /** `2 vCPU · 1 GB`; a flexible shape's range: `1-64 OCPU · 1-1024 GB`. */
  specs: string;
  /** The processor, network and architecture, where known. */
  details: string;
  /** In the provider's free tier. */
  free: boolean;
  /** A flexible shape, whose OCPUs and memory are chosen. */
  flex: FlexItem | null;
  /** Pay-as-you-go, where the provider publishes it. */
  price: PriceItem | null;
}

/** What a flexible shape takes, and its smallest size (the default). */
export interface FlexItem {
  minOcpus: number;
  maxOcpus: number;
  minMemoryGb: number;
  maxMemoryGb: number;
  minMemoryPerOcpuGb: number;
  maxMemoryPerOcpuGb: number;
  ocpus: number;
  memoryGb: number;
}

/** Per hour: `hour`, plus `ocpuHour` per OCPU and `gbHour` per GB of a flexible shape. */
export interface PriceItem {
  /** ISO 4217: `USD`. */
  currency: string;
  hour: number;
  ocpuHour: number;
  gbHour: number;
  /** Hours in a month, for monthly prices. */
  hoursPerMonth: number;
}

/** A cloud provider account. */
export interface ProviderItem {
  id: string;
  name: string;
  /** `Oracle Cloud`, `AWS`. */
  kind: string;
  subtitle: string;
  servers: number;
  /** The editor's fields; secrets are never sent back, so they are empty. */
  form: ProviderForm;
}

/** A server rented from a cloud provider. */
export interface CloudServerItem {
  id: string;
  name: string;
  provider: string;
  providerKind: string;
  /** `Starting`, `Setting up`, `Ready`, `Failed`, `Deleting`, in the app's language. */
  status: string;
  /** How far setting it up is: 0 starting, 1 setting up, 2 ready; null when failed or deleting. */
  stage: number | null;
  failed: boolean;
  deleting: boolean;
  /** Still changing by itself: worth reloading. */
  busy: boolean;
  subtitle: string;
  /** Its node, once it is one. */
  node: string | null;
  /** Its node is the vpn-server machine itself, which can't delete itself. */
  local: boolean;
  sshPort: number;
  /** The rules besides SSH, one per line. */
  firewall: string;
  /** Comma-separated; empty is anywhere. */
  sshSources: string;
  /** The provider has a firewall of its own in front of the server. */
  networkRules: boolean;
  /** Its DNS record, until it is a node (then the node has it). */
  dns: DnsItem | null;
  /** The pool it was rented for; the map shows it inside the pool. */
  pool: string | null;
  /** Its pool found its address blocked. */
  blocked: boolean;
}

export interface NodeItem {
  id: string;
  name: string;
  subtitle: string;
  summary: string;
  local: boolean;
  protocols: ProtocolItem[];
  connection: ConnectionItem | null;
  users: number;
  /** Total traffic allowed on the node, shared by everyone using it; null is unlimited. */
  limit: number | null;
  /** Bytes counted on it so far. */
  usage: number;
  /** The cloud server it is, if it was rented from a provider. */
  cloud: string | null;
  /** The pool it belongs to: the map draws it inside the pool, not as a node of its own. */
  pool: string | null;
  /** Its DNS record; admins only. */
  dns: DnsItem | null;
  /** ISO 3166-1 alpha-2: set by hand, else detected on the node. */
  country: string | null;
  /** The country set by hand; admins only. */
  countryOverride: string | null;
  /** The country the node reported. */
  detectedCountry: string | null;
  /** Where its card is on the network map, kept on the vpn-server: the same for every account, moved by admins. */
  position: MapPosition | null;
}

/** A node card's top left corner on the network map, in map units. */
export interface MapPosition {
  x: number;
  y: number;
}

export interface ProtocolItem {
  id: string;
  label: string;
  /** The config file, when it isn't the backend's default. */
  configPath: string | null;
  /** How many VPN users the vpn-server knows on it. */
  users: number;
  xray: boolean;
  amneziawg: boolean;
  /** sing-box, which can be a split-routing entry. */
  singbox: boolean;
  naiveproxy: boolean;
}

export interface ConnectionItem {
  host: string;
  port: number;
  user: string;
  password: boolean;
  sudo: boolean;
  publicHost: string | null;
  hostKey: string | null;
}

export interface AccountItem {
  id: string;
  name: string;
  subtitle: string;
  admin: boolean;
  me: boolean;
  nodes: string[];
  /** Its protocol users (subscriptions). */
  subscriptions: number;
  /** Total traffic it may use across all nodes; null is unlimited. */
  limit: number | null;
  /** Bytes counted for it so far. */
  usage: number;
}

export interface UserItem {
  id: string;
  name: string;
  node: string;
  protocol: string;
  account: string | null;
  /** `node · protocol`. */
  label: string;
  subtitle: string;
  /** Bytes counted for it so far. */
  usage: number;
  /** Which core connects through it. */
  backend: UserBackend;
}

export type UserBackend = "xray" | "singbox" | "amneziawg" | "naiveproxy";

/** This device's VPN connection ("Connect"). */
export type TunnelStatus =
  | { state: "off"; /** Why the connection ended, if it ended by itself. */ error: string | null }
  | { state: "connecting"; /** The protocol user's or local connector's id. */ user: string; label: string; step: string }
  | { state: "on"; user: string; label: string; /** Unix time, s. */ since: number; detail: string };

/** How far one protocol user's connection is (see `pingConnections`). */
export interface ConnectionPing {
  /** The protocol user's id. */
  id: string;
  /** The best TCP round-trip, in milliseconds. */
  ms: number | null;
  /** Why it didn't answer. */
  error: string | null;
}

/** A speed test over the route in use (through the VPN when one is up). */
export interface SpeedTest {
  pingMs: number | null;
  /** Megabits per second. */
  downloadMbps: number | null;
  uploadMbps: number | null;
  downloadBytes: number;
  uploadBytes: number;
  /** What failed, if something did. */
  error: string | null;
}

/** Where an address is, roughly (routers' places are often where their network is registered). */
export interface RoutePlace {
  lat: number;
  lon: number;
  /** ISO 3166-1 alpha-2. */
  country: string | null;
  city: string | null;
  isp: string | null;
  /** `AS13335`. */
  asn: string | null;
}

/** One step of the route to a node (see `traceRoute`). */
export interface RouteHop {
  /** How many routers away it is; null for the node when only a TCP connect reached it. */
  ttl: number | null;
  /** Who answered; null when nothing did. */
  ip: string | null;
  /** Each answer's round trip, in milliseconds, the fastest first. */
  ms: number[];
  /** The node itself. */
  node: boolean;
  /** An address of a local network (the home router, the provider's NAT): it has no place. */
  private: boolean;
  place: RoutePlace | null;
}

/** The route from this device to a node: the routers on the way, and how long each takes to answer. */
export interface RouteTrace {
  /** What was traced to, as this device connects to it, and the address it is. */
  host: string;
  ip: string;
  hops: RouteHop[];
  /** The node answered: the last hop is it. */
  reached: boolean;
  /** On from the node to a site, when one was asked for and the node could trace it. */
  onward: RouteOnward | null;
  /** What could not be found out, if anything. */
  notes: string[];
}

/** The route on from a node to a site, as the node traced it (see `traceRoute`). */
export interface RouteOnward {
  /** The site as asked for, and the address the node found for it. */
  host: string;
  ip: string | null;
  /** The routers from the node on; a hop's `node` marks the site itself here. Round trips are the node's. */
  hops: RouteHop[];
  /** The site answered: the last hop is it. */
  reached: boolean;
}

/** A live reading of a running speed test (see `onSpeedTest`). */
export interface SpeedReading {
  /** What is measured now. */
  phase: "ping" | "download" | "upload";
  pingMs: number | null;
  /** Megabits per second; the running rate of the phase measured now. */
  downloadMbps: number | null;
  uploadMbps: number | null;
  /** Bytes moved so far in this phase. */
  bytes: number;
}

/** One IP checking service's answer: the address it sees over this device's route, and what it tells about it. */
export interface IpReport {
  id: string;
  /** `Яндекс`, `ipinfo.io`. */
  name: string;
  /** Where it is, `yandex.ru`. */
  site: string;
  /** In Russia, or anywhere: sites in Russia may be reached another way (split routing). */
  group: "ru" | "world";
  /** It answered or failed; false while it is still asked. */
  done: boolean;
  ip: string | null;
  /** ISO 3166-1 alpha-2. */
  country: string | null;
  region: string | null;
  city: string | null;
  isp: string | null;
  /** `AS13335`. */
  asn: string | null;
  timezone: string | null;
  hostname: string | null;
  /** How long it took to answer. */
  ms: number | null;
  error: string | null;
}

/** Every service's answer so far, in a running IP check (see `onIpCheck`). */
export interface IpCheckEvent {
  /** The `run` passed to `ipCheck`. */
  run: number;
  reports: IpReport[];
}

/** Which backends can connect on this device. */
export interface TunnelSupport {
  xray: boolean;
  singBox: boolean;
  amneziawg: boolean;
  /** Split routing on this device (it needs sing-box). */
  split: boolean;
  note: string | null;
}

/** Whether this device can connect through local connector `c`. */
export function canConnectLocal(support: TunnelSupport, c: LocalConnectorItem): boolean {
  if (c.mode === "split") return support.split && c.exits.some((e) => e.node);
  return !!c.backend && canConnect(support, c.backend);
}

export function canConnect(support: TunnelSupport, backend: UserBackend): boolean {
  switch (backend) {
    case "xray":
      return support.xray;
    case "singbox":
      return support.singBox;
    case "amneziawg":
      return support.amneziawg;
    // The bundled sing-box has no naive client: import the link into a client app.
    case "naiveproxy":
      return false;
  }
}

/** A share link with its config, a subscription URL or an API key, to copy or scan. */
export interface Shown {
  title: string;
  hint: string;
  linkLabel: string;
  link: string;
  /** QR code of `link`, as SVG. */
  qr: string | null;
  clientConfig: string | null;
  json: string | null;
  /** The server address to log in at with an API key. */
  server: string | null;
}

/** A protocol's config file as it is on its node, with its secrets replaced by `<hidden>`. */
export interface ProtocolConfig {
  /** `protocol on node`. */
  title: string;
  /** The config file on the node. */
  path: string;
  text: string;
}

export interface Done<T> {
  view: AppView;
  value: T;
  info: string | null;
  /** The change was made, but something after it failed. */
  error: string | null;
}

export type TrustKind = "ssh" | "node" | "cert";

export type CmdError =
  | {
      kind: "trust";
      trust: TrustKind;
      endpoint: string;
      fingerprint: string;
      node: string | null;
    }
  | { kind: "failed"; message: string };

export type TrustError = Extract<CmdError, { kind: "trust" }>;

/** What went wrong, for a message. */
export function errorText(e: unknown): string {
  const err = cmdError(e);
  return err.kind === "failed" ? err.message : `${err.endpoint}: unknown key ${err.fingerprint}`;
}

/** Whatever a command rejected with, as a `CmdError`. */
export function cmdError(e: unknown): CmdError {
  if (e && typeof e === "object" && "kind" in e) return e as CmdError;
  return { kind: "failed", message: e instanceof Error ? e.message : String(e) };
}

/** Where an example stands: VLESS + REALITY + XHTTP is recommended, raw TCP legacy (see the README). */
export type TemplateKind = "recommended" | "alternative" | "legacy";

export interface Template {
  name: string;
  json: string;
  /** Server templates of xray and sing-box; none for AmneziaWG and connectors. */
  status?: TemplateKind | null;
}

/** `amneziawg`: an AmneziaWG protocol's clients (A) into a sing-box or xray tun (B) on the same node.
 *  `warp`: a Cloudflare WARP output of A only, fail-closed. */
export type ConnectorKind = "socks5" | "interface" | "vless" | "vless-kcp" | "amneziawg" | "warp";

export interface ConnectorTemplate extends Template {
  kind: ConnectorKind;
}

export interface InitData {
  templates: { xray: Template[]; singBox: Template[]; amneziawg: Template[]; connectors: ConnectorTemplate[] };
  placeholders: string[];
  /** With the saved login, which is opened on start. */
  view: AppView;
  loadError: string | null;
  tunnel: TunnelStatus;
  tunnelSupport: TunnelSupport;
}

// ---- forms ----------------------------------------------------------------------------------

export type AuthKind = "key" | "password";
export type Backend = "xray" | "sing-box" | "amneziawg" | "naiveproxy";
export type Flow = "auto" | "none" | "vision";

export type BinarySource = "release" | "url";

export interface DeployForm {
  host: string;
  sshPort: string;
  user: string;
  auth: AuthKind;
  privateKey: string;
  passphrase: string;
  password: string;
  sudo: boolean;
  /** Where vpn-server comes from: a GitHub release, or a custom URL. */
  source: BinarySource;
  /** Release tag of vpn-server to install, with the `release` source. */
  version: string;
  /** The vpn-server binary, or a .tar.gz with it, with the `url` source; `{arch}` becomes the machine's. */
  binaryUrl: string;
  /** SHA-256 of what `binaryUrl` downloads; optional. */
  sha256: string;
  port: string;
  addNode: boolean;
}

/** The end of this app's own log. */
export interface AppLogs {
  /** Its last lines, oldest first. */
  text: string;
  /** The file it is kept in. */
  path: string;
}

/** A GitHub release with a vpn-server build. */
export interface ServerRelease {
  tag: string;
  prerelease: boolean;
  /** The release of this app's own version. */
  current: boolean;
}

export interface DeployPlan {
  user: string;
  endpoint: string;
  port: number;
}

export type ProviderKind = "oracle" | "aws";

/** A cloud provider account: its API key, and where servers go. One form for every kind. */
export interface ProviderForm {
  kind: ProviderKind;
  name: string;
  region: string;
  /** Oracle Cloud. */
  tenancy: string;
  user: string;
  fingerprint: string;
  /** PEM; empty keeps the stored one when editing. */
  privateKey: string;
  compartment: string;
  availabilityDomain: string;
  /** AWS. */
  accessKeyId: string;
  /** Empty keeps the stored one when editing. */
  secretAccessKey: string;
  availabilityZone: string;
  /** Both. */
  subnet: string;
  image: string;
  ubuntuVersion: string;
  bootVolumeGb: string;
}

/** The machine type of a new server: its name, and a flexible shape's OCPUs and memory (else empty). */
export interface MachineForm {
  name: string;
  ocpus: string;
  memoryGb: string;
}

/** A new server rented through the vpn-server, which adds it as a node. */
export interface CloudServerForm {
  provider: string;
  name: string;
  machine: MachineForm;
  user: string;
  sshPort: string;
  sshSources: string;
  /** Rules besides SSH, one per line: `tcp 443`, `udp 51820-51830 from 203.0.113.0/24 # wg`. */
  firewall: string;
  /** Register a DNS name for the server. */
  dns: boolean;
  dnsName: string;
}

/** A new pool: a node on servers the vpn-server rents, moved off any whose address is blocked. */
export interface PoolForm {
  provider: string;
  /** The node's name; its servers are `<name>-<n>`. */
  name: string;
  machine: MachineForm;
  user: string;
  sshSources: string;
  /** Rules besides SSH, one per line, for every server of the pool. */
  firewall: string;
  /** Minutes between checks of the address; empty for the default (30). */
  checkMinutes: string;
}

export type DnsKind = "cloudflare" | "namecheap";

/** The server's DNS provider: one form for every kind. */
export interface DnsProviderForm {
  kind: DnsKind;
  /** Cloudflare; empty keeps the stored one when editing. */
  apiToken: string;
  zoneId: string;
  /** Namecheap. */
  apiUser: string;
  /** Empty keeps the stored one when editing. */
  apiKey: string;
  username: string;
  clientIp: string;
  sandbox: boolean;
}

/** A node's A record. */
export interface DnsRecordForm {
  name: string;
  /** Empty: the node's address. */
  ip: string;
  /** Empty: the default. */
  ttl: string;
}

export interface FirewallForm {
  rules: string;
  sshSources: string;
}

/** A new vpn-server on a server the app rents from a cloud provider. */
export interface CloudDeployForm {
  provider: ProviderForm;
  name: string;
  machine: MachineForm;
  firewall: string;
  sshSources: string;
  /** Save the account on the new vpn-server, to rent nodes there. */
  keepProvider: boolean;
  source: BinarySource;
  version: string;
  binaryUrl: string;
  sha256: string;
  port: string;
  addNode: boolean;
}

export type OldMachineMode = "ssh" | "forget";

/** How the new server reaches the machine the open server runs on now, or that it forgets it. */
export interface OldMachineForm {
  mode: OldMachineMode;
  host: string;
  sshPort: string;
  user: string;
  auth: AuthKind;
  privateKey: string;
  passphrase: string;
  password: string;
  sudo: boolean;
}

/** Move the open vpn-server to another machine. */
export interface MigrateForm {
  /** The new machine and the vpn-server to install there; `addNode` adds it as a node. */
  target: DeployForm;
  /** Only used when the open server manages its own machine as a node. */
  old: OldMachineForm;
  /** Replace what a vpn-server on the new machine has already. */
  replace: boolean;
  /** Once moved, clear the old server off its machine (and that machine's protocols, if forgotten). */
  removeOld: boolean;
}

export interface NodeForm {
  name: string;
  local: boolean;
  host: string;
  port: string;
  user: string;
  auth: AuthKind;
  privateKey: string;
  passphrase: string;
  password: string;
  sudo: boolean;
  publicHost: string;
  /** Register a DNS name for a new node. */
  dns: boolean;
  dnsName: string;
  /** The address the record points at; empty for the node's. */
  dnsIp: string;
  /** ISO 3166-1 alpha-2 set by hand; empty for the one detected on the node. */
  country: string;
  /** Total traffic allowed on the node, in GB; empty is unlimited. */
  limit: string;
}

export interface RoutingExitForm {
  kind: "node" | "connector";
  node: string;
  protocol: string;
  connector: string;
  /** For connectors: the country, when not their other end's. */
  country: string;
}

export interface RoutingForm {
  exits: RoutingExitForm[];
  /** `auto`, `node:<id>`, `connector:<id>` or `country:<CC>`. */
  default: string;
  /** One rule per line: `openai, anthropic = US, NL`. */
  services: string;
  /** `local` or an IP address. */
  dnsDirect: string;
  dnsRemote: string;
  /** Resolve domains on the entry so geoip rules see them; off, domains pass to the exits. */
  resolve: boolean;
  /** Blocked-in-region checks inserted BEFORE region `direct`; target is foreign. */
  blockedInRegionDomainSuffix: string;
  blockedInRegionDomainKeyword: string;
  blockedInRegionDomainRuleSets: string;
  blockedInRegionIpCidr: string;
  blockedInRegionIpRuleSets: string;
  blockedInRegionTarget: string;
  /** Sites reachable only from inside region; checked before region. */
  availableOnlyInside: string;
  /** Separate Region gateway outbound (`direct` or existing); empty = `direct`. */
  regionGateway: string;
}

/** The editor of a local connector. */
export interface LocalConnectorForm {
  name: string;
  mode: "simple" | "split";
  /** Simple: the protocol user everything goes through. */
  user: string;
  /** Split: the protocol users that are its exits. */
  exits: string[];
  /** Split: `auto`, `user:<id>` or `country:<CC>`. */
  default: string;
  /** Split: the rules (its exits, default, blocked target and Region gateway are unused). */
  routing: RoutingForm;
}

export interface InstallForm {
  backend: Backend;
  settings: string;
  instance: string;
  configPath: string;
  /** Upstream DNS servers, comma-separated, written into the config; empty keeps its own. */
  dns: string;
}

export interface ConnectorForm {
  kind: ConnectorKind;
  settings: string;
  a: ConnectorEnd;
  b: ConnectorEnd;
}

export interface AddUserForm {
  node: string;
  protocol: string;
  account: string | null;
  inbound?: string;
  flow?: Flow;
  address?: string;
  port?: string;
  sni?: string;
  fingerprint?: string;
  shortId?: string;
  level?: string;
  remark?: string;
  /** AmneziaWG, comma-separated. */
  allowedIps?: string;
  dns?: string;
}

export interface AccountForm {
  name: string;
  admin: boolean;
  nodes: string[];
  /** Total traffic it may use across all nodes, in GB; empty is unlimited. */
  limit: string;
}

// ---- commands -------------------------------------------------------------------------------

export const api = {
  init: () => invoke<InitData>("init"),
  /** The language messages from the Rust side (and the server) are worded in; the view in it. */
  setLocale: (locale: string) => invoke<AppView>("set_locale", { locale }),
  /** Android: whether the VPN's notification shows the connection's details (the setting). */
  setNotificationDetails: (show: boolean) => invoke<null>("set_notification_details", { show }),
  /** AmneziaWG: whether to hop UDP ports (the setting), from the next connection on. */
  setAwgPortHopping: (on: boolean) => invoke<null>("set_awg_port_hopping", { on }),

  /** Log in to a vpn-server, in place of the saved login. */
  login: (url: string, key: string) => invoke<Done<null>>("login", { url, key }),
  /** Open the saved login (again: reload it). */
  openServer: () => invoke<Done<null>>("open_server"),
  /** Close the open server and forget its login, with its key. */
  logOut: () => invoke<Done<null>>("log_out"),
  serverReleases: () => invoke<ServerRelease[]>("server_releases"),
  /** The end of this app's own log. */
  appLogs: () => invoke<AppLogs>("app_logs"),
  /** Empty this app's own log. */
  clearAppLogs: () => invoke<Done<null>>("clear_app_logs"),
  /** What is known about new versions of this app. */
  appUpdateStatus: () => invoke<AppUpdateStatus>("app_update_status"),
  /** Look for a new version of this app. */
  checkAppUpdate: () => invoke<AppUpdateStatus>("check_app_update"),
  /** Look for a new version and download it (and put it in place where the app can); failures are in the status. */
  downloadAppUpdate: () => invoke<AppUpdateStatus>("download_app_update"),
  /** Install the downloaded version if it still needs that, and restart into it (the app exits). */
  applyAppUpdate: () => invoke<null>("apply_app_update"),
  checkDeploy: (form: DeployForm) => invoke<DeployPlan>("check_deploy", { form }),
  deploy: (form: DeployForm) => invoke<Done<null>>("deploy", { form }),
  /** Rent a server from a cloud provider and set up vpn-server on it; shows its SSH key. */
  deployCloud: (form: CloudDeployForm) => invoke<Done<Shown>>("deploy_cloud", { form }),
  /** Move the open vpn-server to another machine; this login then opens it there. */
  migrate: (form: MigrateForm) => invoke<Done<null>>("migrate", { form }),
  /** The open server moved: point the login to the new address and open it there. */
  followMove: () => invoke<Done<null>>("follow_move"),
  /** Unfreeze the open server after a move that didn't finish. */
  cancelMigration: () => invoke<Done<null>>("cancel_migration"),
  /** Update the open vpn-server to the newest release; it restarts into it. */
  updateServer: () => invoke<Done<null>>("update_server"),
  /** Look for a new vpn-server release now. */
  checkServerUpdate: () => invoke<Done<null>>("check_server_update"),
  /** Turn installing new releases as soon as they are out on or off. */
  setAutoUpdate: (auto: boolean) => invoke<Done<null>>("set_auto_update", { auto }),
  /** Update a vpn-server too old to update itself, over SSH; the port and node fields are unused. */
  updateOverSsh: (form: DeployForm) => invoke<Done<null>>("update_over_ssh", { form }),
  trust: ({ trust, endpoint, fingerprint, node }: TrustError) =>
    invoke<Done<null>>("trust", { trust, endpoint, fingerprint, node }),

  /** Reload everything from the open server, quietly. */
  refresh: () => invoke<AppView>("refresh"),
  saveProvider: (id: string | null, form: ProviderForm) => invoke<Done<string>>("save_provider", { id, form }),
  deleteProvider: (id: string) => invoke<Done<null>>("delete_provider", { id }),
  /** The machine types of cloud account `id` (as the vpn-server lists them), cheapest first. */
  cloudMachines: (id: string) => invoke<MachineItem[]>("cloud_machines", { id }),
  /** The machine types at the account as filled in, asked of the provider itself; cheapest first. */
  deployMachines: (provider: ProviderForm) => invoke<MachineItem[]>("deploy_machines", { provider }),
  /** Rent a server through the vpn-server; shows its SSH key. */
  createCloudServer: (form: CloudServerForm) => invoke<Done<Shown>>("create_cloud_server", { form }),
  /** Delete a cloud server at its provider, or with `forget` only forget it. */
  deleteCloudServer: (id: string, forget: boolean) => invoke<Done<null>>("delete_cloud_server", { id, forget }),
  setFirewall: (id: string, form: FirewallForm) => invoke<Done<null>>("set_firewall", { id, form }),
  /** Create a pool; its first server becomes its node in a few minutes. Returns its id. */
  createPool: (form: PoolForm) => invoke<Done<string>>("create_pool", { form }),
  /** Change how a pool checks its address and whether it moves off a blocked server by itself. */
  updatePool: (id: string, settings: { auto?: boolean; checkMinutes?: string }) =>
    invoke<Done<null>>("update_pool", { id, auto: settings.auto ?? null, checkMinutes: settings.checkMinutes ?? null }),
  /** Delete a pool with its node and servers, or with `forget` only forget it. */
  deletePool: (id: string, forget: boolean) => invoke<Done<null>>("delete_pool", { id, forget }),
  /** Check the address of a pool's server now, from the vpn-server. */
  checkPool: (id: string) => invoke<Done<null>>("check_pool", { id }),
  /** Move a pool's node to a new server now, blocked or not. */
  replacePoolServer: (id: string) => invoke<Done<null>>("replace_pool_server", { id }),
  saveDnsProvider: (form: DnsProviderForm) => invoke<Done<null>>("save_dns_provider", { form }),
  deleteDnsProvider: () => invoke<Done<null>>("delete_dns_provider"),

  saveNode: (id: string | null, form: NodeForm) => invoke<Done<string>>("save_node", { id, form }),
  forgetHostKey: (id: string) => invoke<Done<null>>("forget_host_key", { id }),
  resetNodeUsage: (id: string) => invoke<Done<null>>("reset_node_usage", { id }),
  /** Point a node's DNS record at it; a new name replaces the old record. */
  setNodeDns: (id: string, form: DnsRecordForm) => invoke<Done<null>>("set_node_dns", { id, form }),
  deleteNodeDns: (id: string) => invoke<Done<null>>("delete_node_dns", { id }),
  /** Whether the vpn-server reaches the node over SSH; quiet, admins only. */
  nodeOnline: (id: string) => invoke<boolean>("node_online", { id }),
  deleteNode: (id: string) => invoke<Done<null>>("delete_node", { id }),
  /** Remove a protocol from its node; the value is what the node reports having done. */
  uninstallProtocol: (node: string, protocol: string) =>
    invoke<Done<string>>("uninstall_protocol", { node, protocol }),
  /** A protocol's config file, read from its node, with its secrets hidden. */
  protocolConfig: (node: string, protocol: string) =>
    invoke<Done<ProtocolConfig>>("protocol_config", { node, protocol }),
  forgetProtocol: (node: string, protocol: string) => invoke<Done<null>>("forget_protocol", { node, protocol }),
  checkInstall: (form: InstallForm) => invoke<string>("check_install", { form }),
  install: (node: string, form: InstallForm) => invoke<Done<null>>("install", { node, form }),
  checkConnector: (form: ConnectorForm) => invoke<null>("check_connector", { form }),
  installConnector: (form: ConnectorForm) => invoke<Done<null>>("install_connector", { form }),
  /** Forget a connector on the vpn-server; the nodes keep what it added. */
  forgetConnector: (id: string) => invoke<Done<null>>("forget_connector", { id }),
  /**
   * Keep the nodes' places on the network map on the vpn-server (left out: placed
   * automatically). `null` if the server is too old to keep them.
   */
  saveMapPositions: (positions: Record<string, MapPosition>) =>
    invoke<AppView | null>("save_map_positions", { positions }),
  checkRouting: (form: RoutingForm) => invoke<null>("check_routing", { form }),
  /** Set and apply the split routing of a sing-box entry. */
  setRouting: (node: string, protocol: string, form: RoutingForm) =>
    invoke<Done<null>>("set_routing", { node, protocol, form }),
  /** Take the split routing off its entry, or with `forget` only forget it. */
  removeRouting: (node: string, protocol: string, forget: boolean) =>
    invoke<Done<null>>("remove_routing", { node, protocol, forget }),
  checkLocalConnector: (form: LocalConnectorForm) => invoke<null>("check_local_connector", { form }),
  /** Add a local connector of the account (or change `id`); the value is its id. */
  saveLocalConnector: (id: string | null, form: LocalConnectorForm) =>
    invoke<Done<string>>("save_local_connector", { id, form }),
  deleteLocalConnector: (id: string) => invoke<Done<null>>("delete_local_connector", { id }),
  /** Ask a node which country it is in, from the node itself. */
  detectCountry: (id: string) => invoke<Done<string | null>>("detect_country", { id }),

  addUser: (form: AddUserForm) => invoke<Done<Shown>>("add_user", { form }),
  subscribe: (node: string, protocol: string) => invoke<Done<Shown>>("subscribe", { node, protocol }),
  userConfig: (id: string) => invoke<Shown>("user_config", { id }),
  deleteUser: (id: string) => invoke<Done<null>>("delete_user", { id }),

  subscription: (account: string) => invoke<Shown>("subscription", { account }),
  newSubscriptionUrl: (account: string) => invoke<Done<Shown>>("new_subscription_url", { account }),
  resetAccountUsage: (account: string) => invoke<Done<null>>("reset_account_usage", { account }),
  newKey: (account: string) => invoke<Done<Shown>>("new_key", { account }),
  saveAccount: (id: string | null, form: AccountForm) =>
    invoke<Done<Shown | null>>("save_account", { id, form }),
  deleteAccount: (id: string) => invoke<Done<null>>("delete_account", { id }),

  tunnelStatus: () => invoke<TunnelStatus>("tunnel_status"),
  /** Connect this device through a protocol user; replaces the connection there is. */
  connect: (id: string) => invoke<TunnelStatus>("connect", { id }),
  /** Connect this device through a local connector of the account; replaces the connection there is. */
  connectLocal: (id: string) => invoke<TunnelStatus>("connect_local", { id }),
  disconnect: () => invoke<TunnelStatus>("disconnect"),
  /** Ping the servers of these protocol users (the best of a few TCP round-trips each). */
  pingConnections: (ids: string[]) => invoke<ConnectionPing[]>("ping_connections", { ids }),
  /**
   * The route from this device to a node: the routers its packets pass, each one's round trip,
   * and roughly where they are. Takes a few seconds.
   */
  /** The route to `node`; with `url` (a site's address or URL), on from the node to it too. */
  traceRoute: (node: string, url?: string) => invoke<RouteTrace>("trace_route", { node, url: url || null }),
  /** Measure ping, download and upload over this device's route, through the VPN when connected. */
  speedTest: () => invoke<SpeedTest>("speed_test"),
  /**
   * Ask popular IP checking services (in Russia and worldwide) which address they see over
   * this device's route; `run` comes back in the `onIpCheck` events, as each one answers.
   */
  ipCheck: (run: number) => invoke<IpReport[]>("ip_check", { run }),
};

/** What a downloaded update still needs: `restart` (it is installed) or `install` (by the system's installer). */
export type UpdateApply = "restart" | "install";

/** What this app's updater is doing (see src/app_update/mod.rs). */
export type AppUpdatePhase =
  | { state: "idle" }
  | { state: "checking" }
  | { state: "downloading"; tag: string; received: number; total: number | null }
  | { state: "installing"; tag: string }
  | { state: "ready"; tag: string; apply: UpdateApply };

/** This app's version and what is known about newer ones. */
export interface AppUpdateStatus {
  /** The version that runs, like 0.1.0. */
  version: string;
  /** The newest stable release, like v0.2.0, as of the last check. */
  latest: string | null;
  /** `latest` is newer than what runs. */
  available: boolean;
  /** Unix time of the last check that worked. */
  checked: number | null;
  phase: AppUpdatePhase;
  /** Why the last check, download or install failed. */
  error: string | null;
  /** Why this copy can't update itself (it still tells about new versions). */
  unsupported: string | null;
  /** Where new versions are, for those who update by hand. */
  releasesUrl: string;
  /** The cores ("protocols") this app connects with. */
  cores: CoreVersion[];
  /** Why the last look for new core versions failed (in part). */
  coresError: string | null;
}

/** Every change of this app's updater. */
export function onAppUpdate(handler: (status: AppUpdateStatus) => void): Promise<UnlistenFn> {
  return listen<AppUpdateStatus>("app_update", (e) => handler(e.payload));
}

/** Every change of this device's VPN connection. */
export function onTunnel(handler: (status: TunnelStatus) => void): Promise<UnlistenFn> {
  return listen<TunnelStatus>("tunnel", (e) => handler(e.payload));
}

/** The live readings of a running speed test, as they come. */
export function onSpeedTest(handler: (reading: SpeedReading) => void): Promise<UnlistenFn> {
  return listen<SpeedReading>("speed_test", (e) => handler(e.payload));
}

/** The answers of a running IP check, as they come. */
export function onIpCheck(handler: (event: IpCheckEvent) => void): Promise<UnlistenFn> {
  return listen<IpCheckEvent>("ip_check", (e) => handler(e.payload));
}

/** One report of a running command (see src/progress.rs). */
export interface ProgressEvent {
  /** What the step does, or a note about it. */
  message: string;
  /** The step running now, from 1. */
  step: number;
  /** How many steps there are, as far as is known (never below `step`). */
  total: number;
  /** `message` is a note about step `step`, not the step itself. */
  note: boolean;
}

/** The steps of a running command. */
export function onProgress(handler: (event: ProgressEvent) => void): Promise<UnlistenFn> {
  return listen<ProgressEvent>("progress", (e) => handler(e.payload));
}
