// The Rust side's commands and the types they exchange (see src/lib.rs, view.rs, forms.rs).
import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";

// ---- views ----------------------------------------------------------------------------------

export interface AppView {
  remotes: RemoteItem[];
  /** The open vpn-server, if any. Without one only the Workspace page works. */
  session: SessionView | null;
}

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
  nodes: NodeItem[];
  /** Empty for non-admins. */
  accounts: AccountItem[];
  users: UserItem[];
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
}

export interface ProtocolItem {
  id: string;
  label: string;
  xray: boolean;
  amneziawg: boolean;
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
  users: number;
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
  /** Which core connects through it. */
  backend: UserBackend;
}

export type UserBackend = "xray" | "singbox" | "amneziawg";

/** This device's VPN connection ("Connect"). */
export type TunnelStatus =
  | { state: "off"; /** Why the connection ended, if it ended by itself. */ error: string | null }
  | { state: "connecting"; /** The protocol user's id. */ user: string; label: string; step: string }
  | { state: "on"; user: string; label: string; /** Unix time, s. */ since: number; detail: string };

/** Which backends can connect on this device. */
export interface TunnelSupport {
  xray: boolean;
  singBox: boolean;
  amneziawg: boolean;
  note: string | null;
}

export function canConnect(support: TunnelSupport, backend: UserBackend): boolean {
  return backend === "xray" ? support.xray : backend === "singbox" ? support.singBox : support.amneziawg;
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

export interface Template {
  name: string;
  json: string;
}

export type ConnectorKind = "socks5" | "interface" | "vless" | "vless-kcp";

export interface ConnectorTemplate extends Template {
  kind: ConnectorKind;
}

export interface InitData {
  templates: { xray: Template[]; singBox: Template[]; amneziawg: Template[]; connectors: ConnectorTemplate[] };
  placeholders: string[];
  view: AppView;
  last: string | null;
  loadError: string | null;
  tunnel: TunnelStatus;
  tunnelSupport: TunnelSupport;
}

// ---- forms ----------------------------------------------------------------------------------

export type AuthKind = "key" | "password";
export type Backend = "xray" | "sing-box" | "amneziawg";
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
}

export interface InstallForm {
  backend: Backend;
  settings: string;
  instance: string;
  configPath: string;
}

export interface ConnectorForm {
  kind: ConnectorKind;
  settings: string;
  a: { node: string; protocol: string };
  b: { node: string; protocol: string };
}

export interface AddUserForm {
  node: string;
  protocol: string;
  account: string | null;
  user: string;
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
}

// ---- commands -------------------------------------------------------------------------------

export const api = {
  init: () => invoke<InitData>("init"),

  login: (url: string, key: string) => invoke<Done<null>>("login", { url, key }),
  openRemote: (id: string) => invoke<Done<null>>("open_remote", { id }),
  logOut: () => invoke<AppView>("log_out"),
  removeRemote: (id: string) => invoke<Done<null>>("remove_remote", { id }),
  serverReleases: () => invoke<ServerRelease[]>("server_releases"),
  checkDeploy: (form: DeployForm) => invoke<DeployPlan>("check_deploy", { form }),
  deploy: (form: DeployForm) => invoke<Done<null>>("deploy", { form }),
  trust: ({ trust, endpoint, fingerprint, node }: TrustError) =>
    invoke<Done<null>>("trust", { trust, endpoint, fingerprint, node }),

  saveNode: (id: string | null, form: NodeForm) => invoke<Done<string>>("save_node", { id, form }),
  forgetHostKey: (id: string) => invoke<Done<null>>("forget_host_key", { id }),
  checkNode: (id: string) => invoke<Done<null>>("check_node", { id }),
  deleteNode: (id: string) => invoke<Done<null>>("delete_node", { id }),
  checkInstall: (form: InstallForm) => invoke<string>("check_install", { form }),
  install: (node: string, form: InstallForm) => invoke<Done<null>>("install", { node, form }),
  checkConnector: (form: ConnectorForm) => invoke<null>("check_connector", { form }),
  installConnector: (form: ConnectorForm) => invoke<Done<null>>("install_connector", { form }),

  addUser: (form: AddUserForm) => invoke<Done<Shown>>("add_user", { form }),
  subscribe: (node: string, protocol: string) => invoke<Done<Shown>>("subscribe", { node, protocol }),
  userConfig: (id: string) => invoke<Shown>("user_config", { id }),
  deleteUser: (id: string) => invoke<Done<null>>("delete_user", { id }),

  subscription: (account: string) => invoke<Shown>("subscription", { account }),
  newSubscriptionUrl: (account: string) => invoke<Done<Shown>>("new_subscription_url", { account }),
  newKey: (account: string) => invoke<Done<Shown>>("new_key", { account }),
  saveAccount: (id: string | null, form: AccountForm) =>
    invoke<Done<Shown | null>>("save_account", { id, form }),
  deleteAccount: (id: string) => invoke<Done<null>>("delete_account", { id }),

  tunnelStatus: () => invoke<TunnelStatus>("tunnel_status"),
  /** Connect this device through a protocol user; replaces the connection there is. */
  connect: (id: string) => invoke<TunnelStatus>("connect", { id }),
  disconnect: () => invoke<TunnelStatus>("disconnect"),
};

/** Every change of this device's VPN connection. */
export function onTunnel(handler: (status: TunnelStatus) => void): Promise<UnlistenFn> {
  return listen<TunnelStatus>("tunnel", (e) => handler(e.payload));
}

/** Progress messages of a running deploy. */
export function onProgress(handler: (message: string) => void): Promise<UnlistenFn> {
  return listen<string>("progress", (e) => handler(e.payload));
}
