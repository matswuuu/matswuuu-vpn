// A fake backend for running the UI in a plain browser (`npm run dev`, then open
// http://localhost:5173). Only loaded outside Tauri, in dev builds; see main.tsx.
//
// URL switches:  ?as=user   log in as a non-admin account
//                ?state=in  start with a saved login, opened on start
//                ?fail=1    make every mutating command fail, to see the error UI
//                ?moved=1   the server opened has moved to another machine
//                ?old=1     the server opened is too old to update itself
import { mockIPC } from "@tauri-apps/api/mocks";
import { emit } from "@tauri-apps/api/event";
import type {
  AccountItem,
  AppUpdateStatus,
  AppView,
  CloudServerItem,
  CloudView,
  ConnectorItem,
  ConnectorKind,
  CoreVersion,
  DnsItem,
  DnsView,
  Done,
  InitData,
  IpReport,
  MachineItem,
  NodeItem,
  PoolItem,
  ProgressEvent,
  RemoteItem,
  RouteHop,
  RouteTrace,
  RoutingExitItem,
  RoutingForm,
  RoutingItem,
  LocalConnectorForm,
  LocalConnectorItem,
  SessionView,
  Shown,
  SpeedReading,
  TunnelStatus,
  UpdateView,
  UserItem,
} from "./api";

const params = new URLSearchParams(location.search);
const asAdmin = params.get("as") !== "user";
const failAll = params.has("fail");
/** Where the open server moved to, if it has. */
let movedTo: string | null = params.has("moved") ? "https://198.51.100.7:8443" : null;
/** The open server's version, and how it updates itself (`null`: too old to). */
let serverVersion = params.has("old") ? "0.0.9" : "0.1.0";
/** What the server installs on nodes: an Xray newer than its pin is out, NaiveProxy not checked. */
const SERVER_CORES: CoreVersion[] = [
  { name: "Xray", current: "v26.11.9", latest: "v26.12.1", available: true },
  { name: "sing-box-extended", current: "v1.14.6-extended-2.7.4", latest: "v1.14.6-extended-2.7.4", available: false },
  { name: "amneziawg-tools", current: "v3.1.20260812", latest: "v3.1.20260812", available: false },
  { name: "NaiveProxy", current: "v2.11.7-naive2", available: false },
];
let update: UpdateView | null = params.has("old")
  ? null
  : {
      auto: false,
      latest: "v0.2.0",
      available: true,
      checked: Math.floor(Date.now() / 1000) - 600,
      error: null,
      updating: null,
      unsupported: null,
      cores: SERVER_CORES,
      coresError: null,
    };

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const id = () => Math.random().toString(36).slice(2, 10);

// ---- state ----------------------------------------------------------------------------------

const nodes: NodeItem[] = [
  {
    id: "n1",
    name: "Frankfurt",
    subtitle: "root@fra.example.com:22",
    summary: "Xray · 2 inbounds",
    local: false,
    protocols: [
      { id: "vless-reality", label: "VLESS Reality", configPath: null, users: 2, xray: true, amneziawg: false, singbox: false, naiveproxy: false },
      { id: "vless-ws", label: "VLESS WS", configPath: "/usr/local/etc/xray/ws.json", users: 0, xray: true, amneziawg: false, singbox: false, naiveproxy: false },
    ],
    connection: {
      host: "fra.example.com",
      port: 22,
      user: "root",
      password: false,
      sudo: false,
      publicHost: null,
      hostKey: "SHA256:3f9a…c1",
    },
    users: 2,
    limit: 50 * 1024 ** 3,
    usage: 12 * 1024 ** 3,
    cloud: "c1",
    pool: null,
    dns: dnsItem("fra.vpn.example.com", "198.51.100.9"),
    country: "DE",
    countryOverride: null,
    detectedCountry: "DE",
    position: null,
  },
  {
    id: "n2",
    name: "Amsterdam",
    subtitle: "deploy@ams.example.com:2222",
    summary: "AmneziaWG",
    local: false,
    protocols: [{ id: "awg", label: "AmneziaWG", configPath: null, users: 1, xray: false, amneziawg: true, singbox: false, naiveproxy: false }],
    connection: {
      host: "ams.example.com",
      port: 2222,
      user: "deploy",
      password: true,
      sudo: true,
      publicHost: "vpn.ams.example.com",
      hostKey: null,
    },
    users: 1,
    limit: null,
    usage: 0,
    cloud: null,
    pool: null,
    dns: {
      ...dnsItem("ams.vpn.example.com", null),
      error: "no zone of this Cloudflare account holds ams.vpn.example.com",
      subtitle: "failed: no zone of this Cloudflare account holds ams.vpn.example.com · TTL 300",
    },
    country: "NL",
    countryOverride: "NL",
    detectedCountry: null,
    position: null,
  },
  {
    id: "n3",
    name: "This server",
    subtitle: "local",
    summary: "sing-box · 1 inbound, AmneziaWG",
    local: true,
    protocols: [
      { id: "hy2", label: "Hysteria2", configPath: null, users: 0, xray: false, amneziawg: false, singbox: true, naiveproxy: false },
      { id: "awg-ru", label: "AmneziaWG", configPath: null, users: 0, xray: false, amneziawg: true, singbox: false, naiveproxy: false },
    ],
    connection: null,
    users: 0,
    limit: null,
    usage: 0,
    cloud: null,
    pool: null,
    dns: null,
    country: "RU",
    countryOverride: null,
    detectedCountry: "RU",
    position: null,
  },
  {
    id: "n4",
    name: "edge",
    subtitle: "vpnadmin@198.51.100.31:41022 · key · sudo",
    summary: "Xray · 1 inbound",
    local: false,
    protocols: [{ id: "edge-reality", label: "VLESS Reality", configPath: null, users: 1, xray: true, amneziawg: false, singbox: false, naiveproxy: false }],
    connection: { host: "198.51.100.31", port: 41022, user: "vpnadmin", password: false, sudo: true, publicHost: null, hostKey: "SHA256:7be1…09" },
    users: 1,
    limit: null,
    usage: 3 * 1024 ** 3,
    cloud: "c2",
    pool: "pl1",
    dns: null,
    country: "DE",
    countryOverride: null,
    detectedCountry: "DE",
    position: null,
  },
];

function dnsItem(name: string, ip: string | null, ttl = 300): DnsItem {
  return { name, ip, ttl, error: null, subtitle: `${ip ? `→ ${ip}` : "made once the server has its address"} · TTL ${ttl}` };
}

const dns: DnsView = {
  provider: {
    label: "Cloudflare",
    subtitle: "Cloudflare · zones found by name · 2 record(s)",
    records: 2,
    form: { kind: "cloudflare", apiToken: "", zoneId: "", apiUser: "", apiKey: "", username: "", clientIp: "", sandbox: false },
  },
};
const dnsRecords = () => nodes.filter((n) => n.dns).length + cloud.servers.filter((s) => s.dns).length;
function updateDnsProvider() {
  const p = dns.provider;
  if (p) {
    p.records = dnsRecords();
    p.subtitle = p.subtitle.replace(/\d+ record\(s\)$/, `${p.records} record(s)`);
  }
}

const usd = (hour: number, ocpuHour = 0, gbHour = 0) => ({ currency: "USD", hour, ocpuHour, gbHour, hoursPerMonth: 730 });
const flex = (maxOcpus: number, maxMemoryGb: number, perOcpu: number) => ({
  minOcpus: 1,
  maxOcpus,
  minMemoryGb: 1,
  maxMemoryGb,
  minMemoryPerOcpuGb: 1,
  maxMemoryPerOcpuGb: perOcpu,
  ocpus: 1,
  memoryGb: 1,
});
/** Machine types as the app lists them: cheapest first. */
const ociMachines: MachineItem[] = [
  { name: "VM.Standard.E2.1.Micro", specs: "1 OCPU · 1 GB", details: "2.0 GHz AMD EPYC 7551 · 0.48 Gbps", free: true, flex: null, price: usd(0) },
  { name: "VM.Standard.A1.Flex", specs: "1-76 OCPU · 1-472 GB", details: "3.0 GHz Ampere Altra · 1 Gbps", free: true, flex: flex(76, 472, 64), price: usd(0, 0.01, 0.0015) },
  { name: "VM.Standard.E4.Flex", specs: "1-64 OCPU · 1-1024 GB", details: "2.55 GHz AMD EPYC 7J13 · 1 Gbps", free: false, flex: flex(64, 1024, 64), price: usd(0, 0.025, 0.0015) },
  { name: "VM.Standard.E5.Flex", specs: "1-94 OCPU · 1-1049 GB", details: "2.4 GHz AMD EPYC 9J14 · 1 Gbps", free: false, flex: flex(94, 1049, 64), price: usd(0, 0.03, 0.002) },
  { name: "VM.Standard2.1", specs: "1 OCPU · 15 GB", details: "2.0 GHz Intel Xeon Platinum 8167M · 1 Gbps", free: false, flex: null, price: usd(0.0638) },
  { name: "VM.GPU.A10.1", specs: "15 OCPU · 240 GB", details: "2.6 GHz Intel Xeon Platinum 8358 · 24 Gbps", free: false, flex: null, price: usd(2) },
  { name: "BM.Standard.E2.64", specs: "64 OCPU · 512 GB", details: "2.0 GHz AMD EPYC 7551 · 2x25 Gbps", free: false, flex: null, price: null },
];
const awsMachines: MachineItem[] = [
  { name: "t4g.nano", specs: "2 vCPU · 0.5 GB", details: "AWS, 2.5 GHz · Up to 5 Gigabit · arm64", free: false, flex: null, price: usd(0.0048) },
  { name: "t3.nano", specs: "2 vCPU · 0.5 GB", details: "Intel, 2.5 GHz · Up to 5 Gigabit · x86_64", free: false, flex: null, price: usd(0.006) },
  { name: "t4g.micro", specs: "2 vCPU · 1 GB", details: "AWS, 2.5 GHz · Up to 5 Gigabit · arm64", free: true, flex: null, price: usd(0.0096) },
  { name: "t3.micro", specs: "2 vCPU · 1 GB", details: "Intel, 2.5 GHz · Up to 5 Gigabit · x86_64", free: true, flex: null, price: usd(0.012) },
  { name: "t3.small", specs: "2 vCPU · 2 GB", details: "Intel, 2.5 GHz · Up to 5 Gigabit · x86_64", free: false, flex: null, price: usd(0.024) },
  { name: "c7i.large", specs: "2 vCPU · 4 GB", details: "Intel, 3.2 GHz · Up to 12.5 Gigabit · x86_64", free: false, flex: null, price: usd(0.0997) },
];
const kindLabel = (kind: string) => (kind === "aws" ? "AWS" : "Oracle Cloud");

/** A cloud server status's setup stage, as `CloudServerItem.stage`. */
function stageOf(status: string): number | null {
  const stage = ["Starting", "Setting up", "Ready"].indexOf(status);
  return stage < 0 ? null : stage;
}

function cloudServer(id: string, name: string, node: string | null, status: string): CloudServerItem {
  return {
    id,
    name,
    provider: "p1",
    providerKind: "Oracle Cloud",
    status,
    stage: stageOf(status),
    failed: status === "Failed",
    deleting: status === "Deleting",
    busy: status === "Starting" || status === "Setting up" || status === "Deleting",
    subtitle: `oci · VM.Standard.E2.1.Micro${node ? " · vpnadmin@fra.example.com:40022" : " · creating it at the provider"}`,
    node,
    local: false,
    sshPort: 40022,
    firewall: "tcp 443 # xray",
    sshSources: "",
    networkRules: true,
    dns: null,
    pool: null,
    blocked: false,
  };
}

const cloud: CloudView = {
  providers: [
    {
      id: "p1",
      name: "oci",
      kind: "Oracle Cloud",
      subtitle: "Oracle Cloud · eu-frankfurt-1 · 1 server(s)",
      servers: 1,
      form: {
        kind: "oracle",
        name: "oci",
        region: "eu-frankfurt-1",
        tenancy: "ocid1.tenancy.oc1..aaaa",
        user: "ocid1.user.oc1..bbbb",
        fingerprint: "12:34:56:78:9a:bc:de:f0:12:34:56:78:9a:bc:de:f0",
        privateKey: "",
        compartment: "",
        availabilityDomain: "",
        accessKeyId: "",
        secretAccessKey: "",
        availabilityZone: "",
        subnet: "",
        image: "",
        ubuntuVersion: "",
        bootVolumeGb: "",
      },
    },
  ],
  servers: [
    cloudServer("c1", "Frankfurt", "n1", "Ready"),
    { ...cloudServer("c2", "edge-3", "n4", "Ready"), pool: "pl1", subtitle: "oci · VM.Standard.E2.1.Micro · vpnadmin@198.51.100.31:41022" },
  ],
  pools: [
    {
      id: "pl1",
      name: "edge",
      provider: "p1",
      providerKind: "Oracle Cloud",
      status: "Active",
      starting: false,
      replacing: false,
      failed: false,
      busy: false,
      message: null,
      subtitle: "oci · VM.Standard.E2.1.Micro · checked every 30 min · moved 2 times",
      machine: "VM.Standard.E2.1.Micro",
      node: "n4",
      server: "c2",
      ip: "198.51.100.31",
      pending: null,
      checkMinutes: 30,
      auto: true,
      replaced: 2,
      checking: false,
      lastCheck: { at: Math.floor(Date.now() / 1000) - 540, ip: "198.51.100.31", blocked: false, error: null, findings: [] },
    },
  ],
};

/** The subtitle of pool `p`, as the app builds it. */
function poolSubtitle(p: PoolItem) {
  const parts = ["oci", p.machine, `checked every ${p.checkMinutes} min`];
  if (p.replaced > 0) parts.push(`moved ${p.replaced} times`);
  if (!p.auto) parts.push("moves only when asked");
  return parts.join(" · ");
}

/** Pool `p` rents a server to move to (or its first one). */
function rentForPool(p: PoolItem, why: string) {
  const s: CloudServerItem = { ...cloudServer(id(), `${p.name}-${p.replaced + 4}`, null, "Starting"), pool: p.id };
  cloud.servers.push(s);
  Object.assign(p, { pending: s.id, busy: true, message: why });
  if (p.node) Object.assign(p, { status: "Moving", replacing: true });
  refreshes = 0;
}

/** A pool's new server is ready: its node moves there (or it becomes the pool's node). */
function settlePool(p: PoolItem) {
  const s = cloud.servers.find((s) => s.id === p.pending);
  if (!s) return;
  const ip = `198.51.100.${40 + Math.floor(Math.random() * 50)}`;
  Object.assign(s, { status: "Ready", stage: 2, busy: false, subtitle: `oci · ${p.machine} · vpnadmin@${ip}:41022` });
  let n = nodes.find((n) => n.id === p.node);
  if (!n) {
    n = { ...structuredClone(nodes.find((n) => n.id === "n4") ?? nodes[0]!), id: id(), name: p.name, protocols: [], summary: "nothing installed", users: 0, usage: 0, pool: p.id };
    nodes.push(n);
  } else {
    const old = cloud.servers.find((x) => x.id === p.server);
    if (old) Object.assign(old, { status: "Deleting", stage: null, deleting: true, busy: true, node: null, blocked: true });
    p.replaced++;
  }
  Object.assign(n, { cloud: s.id, subtitle: `vpnadmin@${ip}:41022 · key · sudo` });
  n.connection = { ...(n.connection ?? { port: 41022, user: "vpnadmin", password: false, sudo: true, publicHost: null, hostKey: null }), host: ip };
  s.node = n.id;
  Object.assign(p, {
    status: "Active",
    starting: false,
    replacing: false,
    busy: false,
    message: null,
    node: n.id,
    server: s.id,
    ip,
    pending: null,
    lastCheck: { at: Math.floor(Date.now() / 1000), ip, blocked: false, error: null, findings: [] },
  });
  p.subtitle = poolSubtitle(p);
}
/** Refreshes until a starting server is a node. */
let refreshes = 0;
/** Checks of pools' addresses so far: every other one finds it blocked. */
let poolChecks = 0;

const accounts: AccountItem[] = [
  { id: "a1", name: "admin", subtitle: "Admin · all nodes", admin: true, me: asAdmin, nodes: ["n1", "n2", "n3"], subscriptions: 2, limit: null, usage: 0 },
  { id: "a2", name: "alice", subtitle: "Frankfurt, Amsterdam", admin: false, me: !asAdmin, nodes: ["n1", "n2"], subscriptions: 1, limit: 100 * 1024 ** 3, usage: 32 * 1024 ** 3 },
  { id: "a3", name: "bob-with-a-really-long-account-name", subtitle: "Frankfurt", admin: false, me: false, nodes: ["n1"], subscriptions: 0, limit: 10 * 1024 ** 3, usage: 10 * 1024 ** 3 },
];

const users: UserItem[] = [
  user("u1", "admin", nodes[0]!, "vless-reality", "a1", "xray"),
  user("u2", "admin", nodes[0]!, "vless-ws", "a1", "singbox"),
  user("u3", "alice", nodes[1]!, "awg", "a2", "amneziawg"),
];

function user(id: string, name: string, node: NodeItem, protocol: string, account: string | null, backend: UserItem["backend"]): UserItem {
  const p = node.protocols.find((p) => p.id === protocol);
  return { id, name, node: node.id, protocol, account, label: `${node.name} · ${p?.label ?? protocol}`, subtitle: account ?? "", usage: 0, backend };
}

const connectors: ConnectorItem[] = [];

function addConnector(kind: ConnectorKind, settings: string, a: ConnectorItem["a"], b: ConnectorItem["b"]) {
  let parsed: { id?: string; port?: number } = {};
  try {
    parsed = JSON.parse(settings);
  } catch {
    throw failed("connector settings: expected JSON");
  }
  const name = parsed.id ?? "a-to-b";
  const place = (e: ConnectorItem["a"]) => {
    const n = nodes.find((n) => n.id === e.node);
    return `${n?.name ?? "?"} (${n?.protocols.find((p) => p.id === e.protocol)?.label ?? "?"})`;
  };
  const same = (x: ConnectorItem["a"], y: ConnectorItem["a"]) => x.node === y.node && x.protocol === y.protocol;
  // As the server does: the same id on the same output or input replaces the old one.
  for (let i = connectors.length - 1; i >= 0; i--) {
    const c = connectors[i]!;
    if (c.name === name && (same(c.a, a) || same(c.b, b))) connectors.splice(i, 1);
  }
  const port = typeof parsed.port === "number" ? parsed.port : null;
  connectors.push({
    id: id(),
    name,
    kind,
    label: `${kind} · ${name}`,
    subtitle: `${place(a)} → ${place(b)}${port ? ` · port ${port}` : ""}`,
    port,
    a,
    b,
  });
}
addConnector("vless", '{ "id": "fra-to-ams", "port": 8443 }', { node: "n1", protocol: "vless-reality" }, { node: "n2", protocol: "awg" });
addConnector("socks5", '{ "id": "local-exit", "port": 10800 }', { node: "n3", protocol: "hy2" }, { node: "n1", protocol: "vless-ws" });
addConnector("amneziawg", '{ "id": "awg-entry" }', { node: "n3", protocol: "awg-ru" }, { node: "n3", protocol: "hy2" });

// As the vpn-server does: one exit per chosen protocol, tagged after its node.
const routings: RoutingItem[] = [];

function setRouting(node: string, protocol: string, form: RoutingForm) {
  const entry = nodes.find((n) => n.id === node)!;
  const exits: RoutingExitItem[] = form.exits.flatMap((e): RoutingExitItem[] => {
    if (e.kind === "connector") {
      const c = connectors.find((c) => c.id === e.connector);
      if (!c) return [];
      const country = e.country || nodes.find((n) => n.id === c.b.node)?.country || null;
      return [{ tag: `exit-${c.name}`, country, label: `connector ${c.name}`, node: null, protocol: null, connector: c.id }];
    }
    const n = nodes.find((n) => n.id === e.node);
    if (!n) return [];
    const tag = `exit-${n.name.toLowerCase().replace(/[^a-z0-9._-]+/g, "-")}`;
    return [{ tag, country: n.country, label: n.name, node: n.id, protocol: e.protocol, connector: null }];
  });
  const inCountry = (cc: string) => exits.filter((e) => e.country === cc);
  const group = (list: RoutingExitItem[], tag: string) => (list.length === 1 ? list[0]!.tag : tag);
  const [kind, ref] = form.default.split(":") as [string, string | undefined];
  const finalTag =
    exits.length === 0
      ? null
      : kind === "country" && ref
        ? group(inCountry(ref), `exit-country-${ref.toLowerCase()}`)
        : kind === "node"
          ? (exits.find((e) => e.node === ref)?.tag ?? null)
          : kind === "connector"
            ? (exits.find((e) => e.connector === ref)?.tag ?? null)
            : group(exits, "exit-auto");
  const countries = exits.map((e) => (e.country ? `${e.label} (${e.country})` : e.label));
  const item: RoutingItem = {
    node,
    protocol,
    label: `${entry.name} · ${entry.protocols.find((p) => p.id === protocol)?.label ?? "?"}`,
    subtitle: exits.length ? `Region direct · ${countries.join(", ")} · default ${finalTag}` : "no exits: everything goes out directly",
    finalTag,
    exits,
    error: null,
    warnings: exits.filter((e) => !e.country).map((e) => `${e.tag} has no country: it only serves as a default`),
    form,
  };
  const i = routings.findIndex((r) => r.node === node && r.protocol === protocol);
  if (i >= 0) routings[i] = item;
  else routings.push(item);
  return item;
}
setRouting("n3", "hy2", {
  exits: [{ kind: "node", node: "n1", protocol: "vless-reality", connector: "", country: "" }],
  default: "auto",
  services: "openai, anthropic = US, DE",
  dnsDirect: "local",
  dnsRemote: "1.1.1.1",
  resolve: true,
  blockedInRegionDomainSuffix: "",
  blockedInRegionDomainKeyword: "",
  blockedInRegionDomainRuleSets: "",
  blockedInRegionIpCidr: "",
  blockedInRegionIpRuleSets: "",
  blockedInRegionTarget: "",
  availableOnlyInside: "",
  regionGateway: "",
});

// The logged-in account's local connectors, built as the app builds them from the server's.
const localConnectors: LocalConnectorItem[] = [];

function saveLocal(id: string | null, form: LocalConnectorForm): LocalConnectorItem {
  const exitOf = (user: string, isDefault: boolean) => {
    const u = users.find((x) => x.id === user);
    const n = nodes.find((x) => x.id === u?.node);
    return {
      user,
      node: u?.node ?? "",
      protocol: u?.protocol ?? "",
      country: n?.country ?? null,
      label: u?.label ?? "a subscription that is gone",
      default: isDefault,
    };
  };
  const split = form.mode === "split";
  const exits = split
    ? form.exits.map((u) => exitOf(u, form.default === `user:${u}` || form.exits.length === 1))
    : [exitOf(form.user, true)];
  const item: LocalConnectorItem = {
    id: id ?? `l${localConnectors.length + 1}`,
    name: form.name,
    mode: form.mode,
    subtitle: split
      ? `Region direct · ${exits.map((e) => e.country ?? e.label).join(", ")} · default: ${form.default === "auto" ? "fastest" : form.default}`
      : (exits[0]?.label ?? ""),
    exits,
    backend: split ? null : (users.find((u) => u.id === form.user)?.backend ?? null),
    form,
  };
  const i = localConnectors.findIndex((c) => c.id === item.id);
  if (i >= 0) localConnectors[i] = item;
  else localConnectors.push(item);
  return item;
}
if (asAdmin) {
  const routing: RoutingForm = { ...routings[0]!.form, exits: [], default: "auto", services: "" };
  saveLocal(null, { name: "Frankfurt", mode: "simple", user: "u1", exits: [], default: "auto", routing });
  saveLocal(null, { name: "Split RU", mode: "split", user: "", exits: ["u1", "u2"], default: "user:u1", routing });
}

/** The saved login: `?state=in` starts with one (opened on start). */
let remote: RemoteItem | null =
  params.get("state") === "in" ? { id: "r1", name: "main", url: "https://vpn.example.com:8443", active: false } : null;

let session: SessionView | null = null;
let tunnel: TunnelStatus = { state: "off", error: null };

/** Open the saved login; saved first from `url` when given, in place of the one before. */
function login(url?: string) {
  if (url !== undefined && remote?.url !== url) remote = { id: id(), name: new URL(url).hostname, url, active: false };
  remote!.active = true;
  const me = accounts.find((a) => a.me)!;
  session = {
    name: remote!.name,
    admin: me.admin,
    accountId: me.id,
    accountName: me.name,
    subscriptionUrl: `https://vpn.example.com:8443/sub/${me.id}-${id()}`,
    traffic: me.limit
      ? `${(me.usage / 1024 ** 3).toFixed(1)} GB of ${(me.limit / 1024 ** 3).toFixed(1)} GB used`
      : `${(me.usage / 1024 ** 3).toFixed(1)} GB used`,
    limited: me.limit !== null && me.usage >= me.limit,
    nodes: me.admin ? nodes : nodes.filter((n) => me.nodes.includes(n.id)),
    accounts: me.admin ? accounts : [],
    users: me.admin ? users : users.filter((u) => u.account === me.id),
    cloud: me.admin ? cloud : null,
    connectors: me.admin ? connectors : [],
    routings: me.admin ? routings : [],
    localConnectors,
    dns: me.admin ? dns : null,
    moving: movedTo !== null,
    movedTo,
    version: serverVersion,
    update: me.admin ? update : null,
  };
}

const view = (): AppView => {
  updateDnsProvider();
  return structuredClone({ remote, session });
};
const done = <T>(value: T, info: string | null = null): Done<T> => ({ view: view(), value, info, error: null });
const failed = (message: string) => ({ kind: "failed", message });

function shown(title: string, link: string): Shown {
  return {
    title,
    hint: "Scan it in the client app, or copy the link.",
    linkLabel: "Link",
    link,
    qr: fakeQr(link),
    clientConfig: "[Interface]\nPrivateKey = mock\nAddress = 10.8.0.2/32\n\n[Peer]\nPublicKey = mock\nEndpoint = vpn.example.com:51820",
    json: JSON.stringify({ outbounds: [{ protocol: "vless", settings: { address: "vpn.example.com" } }] }, null, 2),
    server: null,
  };
}

function apiKey(title: string): Shown {
  return {
    title,
    hint: "",
    linkLabel: "API key",
    link: `vpns_${id()}${id()}`,
    qr: null,
    clientConfig: null,
    json: null,
    server: "https://vpn.example.com:8443",
  };
}

/** Not a real QR code: a deterministic grid of squares, enough to judge the layout. */
function fakeQr(text: string): string {
  let h = 0;
  const cells: string[] = [];
  for (let y = 0; y < 25; y++)
    for (let x = 0; x < 25; x++) {
      h = (h * 31 + text.charCodeAt((x + y * 25) % text.length)) >>> 0;
      const finder = (x < 7 || x > 17) && y < 7 || (x < 7 && y > 17);
      if (finder ? (x % 6 === 0 || y % 6 === 0 || (x % 18 > 1 && x % 18 < 5 && y % 18 > 1 && y % 18 < 5)) : h % 3 === 0)
        cells.push(`<rect x="${x}" y="${y}" width="1" height="1"/>`);
    }
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="-2 -2 29 29"><rect x="-2" y="-2" width="29" height="29" fill="#fff"/><g fill="#000">${cells.join("")}</g></svg>`;
}

function sshKey(server: string): Shown {
  return {
    title: `SSH key of ${server}`,
    hint: `Shown only this once: save it as ${server}_ed25519 (chmod 600).`,
    linkLabel: `Private key (${server}_ed25519)`,
    link: "-----BEGIN OPENSSH PRIVATE KEY-----\nmock\n-----END OPENSSH PRIVATE KEY-----",
    qr: null,
    clientConfig: null,
    json: null,
    server: null,
  };
}

const template = (name: string) => ({ name, json: JSON.stringify({ inbounds: [{ port: 443, protocol: name }] }, null, 2) });

// ---- commands -------------------------------------------------------------------------------

/** Reports `steps` as the backend does (see src/progress.rs); `+text` is a note on the step before. */
async function progress(...steps: string[]) {
  const total = steps.filter((s) => !s.startsWith("+")).length;
  let step = 0;
  for (const s of steps) {
    const note = s.startsWith("+");
    if (!note) step++;
    const event: ProgressEvent = { message: note ? s.slice(1) : s, step, total, note };
    await emit("progress", event);
    await sleep(note ? 900 : 1200);
  }
}

async function setTunnel(t: TunnelStatus) {
  tunnel = t;
  await emit("tunnel", t);
}

type Args = Record<string, any>;

let appLog = [
  "2026-12-10 08:30:00Z INFO  matswuuu-vpn 0.0.0-mock started (linux x86_64)",
  "2026-12-10 08:30:02Z INFO  VPN (alice · vless-reality): Looking up the server…",
  "2026-12-10 08:30:04Z INFO  VPN connected through alice · vless-reality: 10.8.0.2 · mock",
  "2026-12-10 08:41:17Z ERROR could not reach vpn.example.com:8443: connection timed out",
  "",
].join("\n");

let appUpdate: AppUpdateStatus = {
  version: "0.0.0-mock",
  latest: null,
  available: false,
  checked: null,
  phase: { state: "idle" },
  error: null,
  unsupported: null,
  releasesUrl: "https://github.com/matswuuu/matswuuu-vpn/releases/latest",
  cores: [
    { name: "Xray", current: "v26.11.9", available: false },
    { name: "sing-box-extended", current: "v1.14.6-extended-2.7.4", available: false },
    { name: "AmneziaWG", current: "v3.1.20261116", available: false },
  ],
  coresError: null,
};

async function setAppUpdate(patch: Partial<AppUpdateStatus>) {
  appUpdate = { ...appUpdate, ...patch };
  await emit("app_update", appUpdate);
  return appUpdate;
}

const readOnly = new Set(["app_update_status", "check_app_update", "download_app_update", "init", "tunnel_status", "user_config", "protocol_config", "subscription", "server_releases", "app_logs", "check_deploy", "check_install", "check_connector", "ping_connections", "trace_route", "speed_test", "ip_check"]);

async function handle(cmd: string, a: Args): Promise<unknown> {
  await sleep(250 + Math.random() * 350);
  if (failAll && !readOnly.has(cmd) && !cmd.startsWith("plugin:")) throw failed(`${cmd}: mock failure (?fail=1)`);

  switch (cmd) {
    case "set_locale":
      return view();
    case "set_notification_details":
    case "set_awg_port_hopping":
      return null;
    case "init":
      return {
        templates: {
          xray: [template("vless-reality"), template("vless-ws")],
          singBox: [template("hysteria2")],
          amneziawg: [template("awg")],
          connectors: [{ ...template("socks5"), kind: "socks5" }, { ...template("vless"), kind: "vless" }],
        },
        placeholders: ["{{host}}", "{{port}}", "{{uuid}}"],
        view: view(),
        loadError: null,
        tunnel,
        tunnelSupport: { xray: true, singBox: true, amneziawg: false, split: true, note: "AmneziaWG needs the kernel module (mock)." },
      } satisfies InitData;

    case "login": {
      if (!String(a.key).trim()) throw failed("The API key is empty");
      if (String(a.url).includes("trust"))
        throw { kind: "trust", trust: "cert", endpoint: a.url, fingerprint: "SHA256:aa:bb:cc:dd", node: null };
      login(String(a.url));
      return done(null);
    }
    case "open_server":
      if (!remote) throw failed("no vpn-server login is saved");
      login();
      return done(null);
    case "log_out": {
      const name = remote?.name;
      session = null;
      remote = null;
      return done(null, name ? `logged out of ${name}` : null);
    }
    case "trust":
      return done(null, "Trusted");

    case "server_releases":
      return [
        { tag: "v0.2.0-rc.1", prerelease: true, current: false },
        { tag: "v0.1.0", prerelease: false, current: true },
      ];
    case "app_logs":
      return { text: appLog, path: "~/.local/share/matswuuu-vpn/app.log" };
    case "clear_app_logs":
      appLog = "";
      return done(null, "Log cleared");
    case "app_update_status":
      return appUpdate;
    case "check_app_update":
      await setAppUpdate({ phase: { state: "checking" } });
      await sleep(800);
      return setAppUpdate({
        phase: { state: "idle" },
        latest: "v0.1.0",
        available: true,
        checked: Date.now() / 1000,
        cores: [
          { name: "Xray", current: "v26.11.9", latest: "v26.11.9", available: false },
          { name: "sing-box-extended", current: "v1.14.6-extended-2.7.4", latest: "v1.14.9-extended-2.7.5", available: true },
          { name: "AmneziaWG", current: "v3.1.20261116", latest: "v3.1.20261116", available: false },
        ],
      });
    case "download_app_update": {
      if (appUpdate.phase.state === "ready") return appUpdate;
      const total = 48 << 20;
      for (let received = 0; received <= total; received += 6 << 20) {
        await setAppUpdate({ latest: "v0.1.0", available: true, phase: { state: "downloading", tag: "v0.1.0", received, total } });
        await sleep(300);
      }
      return setAppUpdate({ phase: { state: "ready", tag: "v0.1.0", apply: "restart" }, checked: Date.now() / 1000 });
    }
    case "apply_app_update":
      window.location.reload();
      return null;
    case "check_deploy":
      return { user: a.form.user || "root", endpoint: `${a.form.host}:${a.form.port || 8443}`, port: Number(a.form.port) || 8443 };
    case "deploy":
      await progress(`Connecting to ${a.form.host}:22 over SSH`, "Downloading vpn-server v0.2.0 (x86_64)", "Initializing vpn-server", "Starting the vpn-server service", "+Opened TCP port 8443 in ufw", "Waiting for vpn-server to answer", ...(a.form.addNode ? ["Adding this machine as a node"] : []));
      return done(null, "Deployed");
    case "deploy_cloud":
      await progress(`Creating vpn-server at ${kindLabel(a.form.provider.kind)} (${a.form.provider.region || "eu-frankfurt-1"})`, "Waiting for the server to start", "+Still waiting (429 Too Many Requests)", "203.0.113.10 is running; waiting for its first-boot setup (SSH, firewall, fail2ban; a few minutes)", "Connecting to 203.0.113.10:22 over SSH", "Downloading vpn-server v0.2.0 (aarch64)", "Initializing vpn-server", "Starting the vpn-server service", "Waiting for vpn-server to answer");
      login("https://203.0.113.10:8443");
      return done(sshKey(a.form.name || "vpn-server"), `Deployed on ${kindLabel(a.form.provider.kind)}`);
    case "migrate": {
      if (a.form.target.host === "trust")
        throw { kind: "trust", trust: "ssh", endpoint: "trust:22", fingerprint: "SHA256:ee:ff", node: null };
      await progress(
        `Connecting to ${a.form.target.host}:22 over SSH`,
        "Downloading vpn-server v0.2.0 (x86_64)",
        "Initializing vpn-server",
        "Starting the vpn-server service",
        "Waiting for the new vpn-server to answer",
        "Freezing vpn.example.com and exporting what it keeps",
        "Handing everything over to the new server",
        "Recording the new address on the old server",
        ...(a.form.removeOld ? ["Removing vpn-server from vpn.example.com"] : []),
        "Opening the server at its new address",
      );
      remote!.url = `https://${a.form.target.host}:${a.form.target.port || 8443}`;
      if (a.form.old.mode === "forget") nodes.splice(0, nodes.length, ...nodes.filter((n) => !n.local));
      login();
      return done(null, `vpn-server moved to ${remote!.url}; the same keys log in there.`);
    }
    case "follow_move": {
      remote!.url = movedTo!;
      movedTo = null;
      login();
      return done(null, `the server moved to ${remote!.url}: this login opens it there from now on`);
    }
    case "cancel_migration":
      movedTo = null;
      login();
      return done(null, "the move was cancelled");
    case "update_server": {
      const from = serverVersion;
      await progress("Downloading and checking the new version on the server", "Restarting into v0.2.0", "Reloading from the server");
      serverVersion = "0.2.0";
      update = { ...update!, available: false };
      login();
      return done(null, `vpn-server was updated from ${from} to ${serverVersion}`);
    }
    case "check_server_update":
      update = { ...update!, checked: Math.floor(Date.now() / 1000) };
      login();
      return done(null, update.available ? `vpn-server ${update.latest} is out` : `vpn-server ${serverVersion} is up to date`);
    case "set_auto_update":
      update = { ...update!, auto: a.auto };
      login();
      return done(null, a.auto ? "automatic updates are on" : "automatic updates are off");
    case "update_over_ssh": {
      if (a.form.host === "trust")
        throw { kind: "trust", trust: "ssh", endpoint: "trust:22", fingerprint: "SHA256:ee:ff", node: null };
      const from = serverVersion;
      await progress(`Connecting to ${a.form.host}:22 over SSH`, `Downloading vpn-server ${a.form.version} (x86_64)`, "Restarting the vpn-server service", "Waiting for the server to answer");
      serverVersion = a.form.version.replace(/^v/, "");
      update = { auto: false, latest: a.form.version, available: false, checked: Math.floor(Date.now() / 1000), error: null, updating: null, unsupported: null, cores: SERVER_CORES, coresError: null };
      login();
      return done(null, `vpn-server was updated from ${from} to ${serverVersion}; from now on it can update itself`);
    }

    case "refresh":
      if (++refreshes >= 2) {
        for (const p of cloud.pools) if (p.pending) settlePool(p);
        for (const p of cloud.pools) p.checking = false;
      }
      if (refreshes >= 2)
        for (const s of cloud.servers.filter((s) => s.busy && !s.deleting && !s.pool)) {
          const record = s.dns && { ...s.dns, ip: "198.51.100.9", subtitle: `→ 198.51.100.9 · TTL ${s.dns.ttl}` };
          const n = { id: id(), name: s.name, subtitle: "vpnadmin@198.51.100.9:40022 · key · sudo", summary: "nothing installed", local: false, protocols: [], connection: null, users: 0, limit: null, usage: 0, cloud: s.id, pool: null, dns: record, country: "DE", countryOverride: null, detectedCountry: "DE", position: null };
          nodes.push(n);
          Object.assign(s, { status: "Ready", stage: 2, busy: false, node: n.id, subtitle: "oci · VM.Standard.E2.1.Micro · vpnadmin@198.51.100.9:40022", dns: null });
        }
      cloud.servers = cloud.servers.filter((s) => !s.deleting);
      return view();
    case "save_provider": {
      let p = cloud.providers.find((p) => p.id === a.id);
      if (!p) cloud.providers.push((p = { ...structuredClone(cloud.providers[0]!), id: id(), servers: 0 }));
      const aws = a.form.kind === "aws";
      p.name = a.form.name || (aws ? "aws" : "oci");
      p.form = { ...a.form, name: p.name, privateKey: "", secretAccessKey: "" };
      p.kind = kindLabel(a.form.kind);
      p.subtitle = `${p.kind} · ${a.form.region} · ${p.servers} server(s)`;
      return done(p.id, "Saved");
    }
    case "cloud_machines": {
      await new Promise((r) => setTimeout(r, 600));
      const p = cloud.providers.find((p) => p.id === a.id);
      if (!p) throw failed("that cloud account is gone");
      return p.form.kind === "aws" ? awsMachines : ociMachines;
    }
    case "deploy_machines":
      await new Promise((r) => setTimeout(r, 1200));
      if (String(a.provider.region).includes("fail")) throw failed("Oracle Cloud: 401 NotAuthenticated: The required information to complete authentication was not provided.");
      return a.provider.kind === "aws" ? awsMachines.map((m) => ({ ...m, price: null })) : ociMachines;
    case "delete_provider":
      cloud.providers = cloud.providers.filter((p) => p.id !== a.id);
      return done(null);
    case "create_cloud_server":
      cloud.servers.push({
        ...cloudServer(id(), a.form.name || "edge", null, "Starting"),
        dns: a.form.dns ? dnsItem(String(a.form.dnsName).toLowerCase(), null) : null,
      });
      refreshes = 0;
      return done(sshKey(a.form.name || "edge"), "Starting");
    case "delete_cloud_server": {
      const s = cloud.servers.find((s) => s.id === a.id)!;
      if (s.node) nodes.splice(nodes.findIndex((n) => n.id === s.node), 1);
      if (a.forget) cloud.servers = cloud.servers.filter((x) => x.id !== a.id);
      else Object.assign(s, { status: "Deleting", stage: null, deleting: true, busy: true, node: null });
      return done(null);
    }
    case "set_firewall": {
      const s = cloud.servers.find((s) => s.id === a.id)!;
      Object.assign(s, { firewall: a.form.rules, sshSources: a.form.sshSources });
      return done(null, "firewall applied at the provider and on the server");
    }
    case "create_pool": {
      const f = a.form;
      const name = String(f.name).trim();
      if (!/^[A-Za-z0-9._-]{1,56}$/.test(name)) throw failed("pool names are at most 56 characters: letters, digits, '.', '_' and '-'");
      if (f.checkMinutes && !(Number(f.checkMinutes) >= 5 && Number(f.checkMinutes) <= 1440)) throw failed("check every 5-1440 minutes");
      await progress(`Ordering the first server of "${name}" from the cloud provider`, "Reloading from the server");
      const p: PoolItem = {
        ...structuredClone(cloud.pools[0] ?? ({} as PoolItem)),
        id: id(),
        name,
        provider: f.provider || "p1",
        status: "Starting",
        starting: true,
        replacing: false,
        failed: false,
        machine: f.machine?.name || "VM.Standard.E2.1.Micro",
        node: null,
        server: null,
        ip: null,
        pending: null,
        checkMinutes: Number(f.checkMinutes) || 30,
        auto: true,
        replaced: 0,
        checking: false,
        lastCheck: null,
      };
      p.subtitle = poolSubtitle(p);
      cloud.pools.push(p);
      rentForPool(p, "renting its first server");
      return done(p.id, `${name} is starting; its node is ready in a few minutes`);
    }
    case "update_pool": {
      const p = cloud.pools.find((p) => p.id === a.id)!;
      if (a.checkMinutes != null) {
        const m = Number(a.checkMinutes);
        if (!(m >= 5 && m <= 1440)) throw failed("check every 5-1440 minutes");
        p.checkMinutes = m;
      }
      if (a.auto != null) p.auto = a.auto;
      p.subtitle = poolSubtitle(p);
      return done(null, "pool saved");
    }
    case "delete_pool": {
      const p = cloud.pools.find((p) => p.id === a.id)!;
      cloud.pools = cloud.pools.filter((x) => x.id !== a.id);
      if (a.forget) {
        for (const s of cloud.servers) if (s.pool === p.id) s.pool = null;
        for (const n of nodes) if (n.pool === p.id) n.pool = null;
        return done(null, "pool forgotten; its node and server stay");
      }
      const i = nodes.findIndex((n) => n.id === p.node);
      if (i >= 0) nodes.splice(i, 1);
      for (const s of cloud.servers.filter((s) => s.pool === p.id))
        Object.assign(s, { status: "Deleting", stage: null, deleting: true, busy: true, node: null });
      return done(null, "pool deleted; its servers are being deleted at the provider");
    }
    case "check_pool": {
      const p = cloud.pools.find((p) => p.id === a.id)!;
      await sleep(800);
      // Every other check finds the address blocked, to show the move.
      const blocked = poolChecks++ % 2 === 1;
      p.lastCheck = {
        at: Math.floor(Date.now() / 1000),
        ip: p.ip ?? "?",
        blocked,
        error: null,
        findings: blocked ? [`this server can't connect to it over SSH: ${p.ip ?? "?"}:22: connection timed out`] : [],
      };
      const old = cloud.servers.find((s) => s.id === p.server);
      if (old) old.blocked = blocked;
      if (blocked && p.auto) rentForPool(p, `${p.ip} can't be reached over SSH: renting a server to take over`);
      return done(null, "checking its address");
    }
    case "replace_pool_server": {
      const p = cloud.pools.find((p) => p.id === a.id)!;
      if (p.pending) throw failed("the pool is setting up a server already");
      Object.assign(p, { failed: false });
      rentForPool(p, "renting a new server, as asked");
      return done(null, "renting a new server; the node moves there once it is ready");
    }

    case "save_node": {
      const f = a.form;
      let n = nodes.find((n) => n.id === a.id);
      if (!n) {
        await progress(`Connecting to "${f.name}" and adding it as a node`, "Reloading from the server");
        nodes.push((n = { id: id(), name: "", subtitle: "", summary: "Nothing installed", local: false, protocols: [], connection: null, users: 0, limit: null, usage: 0, cloud: null, pool: null, dns: null, country: null, countryOverride: null, detectedCountry: null, position: null }));
        if (f.dns) n.dns = dnsItem(String(f.dnsName).toLowerCase(), f.dnsIp || (f.local ? null : f.host) || "198.51.100.20");
      }
      n.name = f.name;
      n.local = f.local;
      n.limit = f.limit ? Number(f.limit) * 1024 ** 3 : null;
      n.countryOverride = f.country ? String(f.country).toUpperCase() : null;
      n.country = n.countryOverride ?? n.detectedCountry;
      n.subtitle = f.local ? "local" : `${f.user}@${f.host}:${f.port || 22}`;
      n.connection = f.local
        ? null
        : { host: f.host, port: Number(f.port) || 22, user: f.user, password: f.auth === "password", sudo: f.sudo, publicHost: f.publicHost || null, hostKey: null };
      return done(n.id, "Saved");
    }
    case "set_node_dns": {
      const n = nodes.find((n) => n.id === a.id)!;
      if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(String(a.form.name).trim())) throw failed(`${JSON.stringify(a.form.name)} is not a fully qualified host name (like vpn.example.com)`);
      n.dns = dnsItem(String(a.form.name).trim().toLowerCase(), a.form.ip || n.dns?.ip || n.connection?.host || "198.51.100.20", Number(a.form.ttl) || 300);
      return done(null, `${n.dns.name} points at ${n.name}`);
    }
    case "delete_node_dns":
      nodes.find((n) => n.id === a.id)!.dns = null;
      return done(null, "DNS record deleted");
    case "save_dns_provider": {
      const f = a.form;
      const label = f.kind === "cloudflare" ? "Cloudflare" : "Namecheap";
      if (dns.provider && dns.provider.form.kind !== f.kind && dnsRecords() > 0)
        throw failed(`records were made at ${dns.provider.label}: remove them from their nodes and servers before switching to ${label}`);
      const detail = f.kind === "cloudflare" ? (f.zoneId ? `zone ${f.zoneId}` : "zones found by name") : `${f.username || f.apiUser} · calls from ${f.clientIp}`;
      dns.provider = { label, subtitle: `${label} · ${detail} · 0 record(s)`, records: 0, form: { ...f, apiToken: "", apiKey: "" } };
      return done(null, `DNS provider ${label} saved`);
    }
    case "delete_dns_provider":
      dns.provider = null;
      return done(null, "DNS provider removed");
    case "forget_host_key":
      nodes.find((n) => n.id === a.id)!.connection!.hostKey = null;
      return done(null);
    case "node_online":
      return a.id !== "n2";
    case "delete_node":
      nodes.splice(nodes.findIndex((n) => n.id === a.id), 1);
      for (let i = connectors.length - 1; i >= 0; i--)
        if (connectors[i]!.a.node === a.id || connectors[i]!.b.node === a.id) connectors.splice(i, 1);
      return done(null);
    case "uninstall_protocol":
    case "forget_protocol": {
      const n = nodes.find((n) => n.id === a.node)!;
      n.protocols.splice(n.protocols.findIndex((p) => p.id === a.protocol), 1);
      for (let i = connectors.length - 1; i >= 0; i--) {
        const c = connectors[i]!;
        if ((c.a.node === a.node && c.a.protocol === a.protocol) || (c.b.node === a.node && c.b.protocol === a.protocol))
          connectors.splice(i, 1);
      }
      if (cmd === "forget_protocol") return done(null, "Forgotten");
      await progress("Uninstalling the protocol", "Reloading from the server");
      return done("stopped and disabled xray\ndeleted /usr/local/etc/xray/config.json\nremoved xray: nothing else on this machine used it", "Uninstalled");
    }
    case "protocol_config": {
      const n = nodes.find((n) => n.id === a.node)!;
      const p = n.protocols.find((p) => p.id === a.protocol)!;
      await progress(`Reading the ${p.label} config from ${n.name}`);
      if (p.amneziawg)
        return done({
          title: `${p.label} on ${n.name}`,
          path: p.configPath ?? "/etc/amnezia/amneziawg/awg0.conf",
          text: "# Managed by matswuuu-vpn: install, add-user and remove-user rewrite this file.\n[Interface]\nPrivateKey = <hidden>\nAddress = 10.8.0.1/24\nListenPort = 51820\nJc = 4\n\n[Peer]\n# Name = alice\nPublicKey = mBf4…=\nPresharedKey = <hidden>\nAllowedIPs = 10.8.0.2/32\n",
        });
      const config = {
        inbounds: [{
          port: 443,
          protocol: "vless",
          settings: { clients: [{ email: "alice", flow: "xtls-rprx-vision", id: "<hidden>" }], decryption: "none" },
          streamSettings: { network: "raw", security: "reality", realitySettings: { privateKey: "<hidden>", serverNames: ["www.microsoft.com"], shortIds: ["<hidden>"], target: "www.microsoft.com:443" } },
          tag: "main",
        }],
        outbounds: [{ protocol: "freedom" }],
      };
      return done({ title: `${p.label} on ${n.name}`, path: p.configPath ?? (p.singbox ? "/etc/sing-box/config.json" : "/usr/local/etc/xray/config.json"), text: JSON.stringify(config, null, 2) });
    }
    case "check_install":
      return `Will install ${a.form.backend} as ${a.form.instance || "default"}`;
    case "install":
      await progress("Installing and configuring the protocol on the node", "Reloading from the server");
      return done(null, "Installed");
    case "check_connector":
      return null;
    case "install_connector":
      addConnector(a.form.kind, a.form.settings, a.form.a, a.form.b);
      await progress("Configuring both ends of the connector", "Reloading from the server");
      return done(null, "Connected");
    case "save_map_positions":
      for (const n of nodes) n.position = a.positions[n.id] ?? null;
      return view();
    case "forget_connector":
      connectors.splice(connectors.findIndex((c) => c.id === a.id), 1);
      return done(null, "Forgotten");
    case "check_routing":
      return null;
    case "set_routing": {
      const lines = String(a.form.services).split("\n").map((l) => l.trim()).filter(Boolean);
      if (lines.some((l) => !/^[^=]+=[^=]+$/.test(l))) throw failed("service rule: expected geosite lists = countries");
      await progress("Adding the exit users", "Merging the routing into the entry's sing-box", "Reloading from the server");
      const r = setRouting(a.node, a.protocol, a.form);
      return done(null, `split routing on ${r.label}: ${r.exits.length} exit(s), default ${r.finalTag ?? "none"}`);
    }
    case "remove_routing": {
      const i = routings.findIndex((r) => r.node === a.node && r.protocol === a.protocol);
      if (i >= 0) routings.splice(i, 1);
      return done(null, a.forget ? "split routing forgotten" : "split routing removed");
    }
    case "check_local_connector":
      return null;
    case "save_local_connector": {
      if (a.form.mode === "split" && a.form.exits.length === 0) throw failed("choose at least one exit");
      if (a.form.mode === "simple" && !a.form.user) throw failed("choose the subscription to connect through");
      const c = saveLocal(a.id, a.form);
      return done(c.id, `${c.name} saved`);
    }
    case "delete_local_connector": {
      const i = localConnectors.findIndex((c) => c.id === a.id);
      const name = localConnectors[i]?.name;
      if (i >= 0) localConnectors.splice(i, 1);
      return done(null, `${name} removed`);
    }
    case "detect_country": {
      const n = nodes.find((n) => n.id === a.id)!;
      if (n.id === "n2") throw failed("could not tell the node's country: the lookup services gave no usable or matching answer; set the country by hand");
      n.detectedCountry ??= "DE";
      n.country = n.countryOverride ?? n.detectedCountry;
      return done(n.detectedCountry, `${n.name} is in ${n.detectedCountry}`);
    }

    case "add_user": {
      const n = nodes.find((n) => n.id === a.form.node)!;
      const name = accounts.find((x) => x.id === a.form.account)?.name ?? "new-user";
      const u = user(id(), name, n, a.form.protocol, a.form.account, n.protocols.find((p) => p.id === a.form.protocol)?.amneziawg ? "amneziawg" : "xray");
      users.push(u);
      n.users++;
      // The server gives each new subscription a direct connector of its account.
      if (a.form.account === accounts.find((x) => x.me)?.id) {
        const routing: RoutingForm = { ...routings[0]!.form, exits: [], default: "auto", services: "" };
        const taken = localConnectors.some((c) => c.name === n.name);
        const name = taken ? `${n.name} (${u.label.split(" · ").pop()})` : n.name;
        saveLocal(null, { name, mode: "simple", user: u.id, exits: [], default: "auto", routing });
      }
      return done(shown(`User ${u.name}`, `vless://${u.id}@vpn.example.com:443#${u.name}`));
    }
    case "subscribe":
      return done(shown("Subscribed", `vless://${id()}@vpn.example.com:443`));
    case "user_config": {
      const u = users.find((u) => u.id === a.id)!;
      return shown(u.name, `vless://${u.id}@vpn.example.com:443#${u.name}`);
    }
    case "delete_user":
      users.splice(users.findIndex((u) => u.id === a.id), 1);
      return done(null);

    case "subscription":
      return shown("Subscription", `https://vpn.example.com:8443/sub/${a.account}`);
    case "new_subscription_url":
      return done(shown("New subscription URL", `https://vpn.example.com:8443/sub/${a.account}-${id()}`));
    case "new_key":
      return done(apiKey("New API key"));
    case "save_account": {
      const f = a.form;
      let acc = accounts.find((x) => x.id === a.id);
      const isNew = !acc;
      if (!acc) accounts.push((acc = { id: id(), name: "", subtitle: "", admin: false, me: false, nodes: [], subscriptions: 0, limit: null, usage: 0 }));
      Object.assign(acc, { name: f.name, admin: f.admin, nodes: f.nodes, limit: f.limit ? Number(f.limit) * 1024 ** 3 : null, subtitle: f.admin ? "Admin" : `${f.nodes.length} nodes` });
      return done(isNew ? apiKey(`API key for ${acc.name}`) : null);
    }
    case "delete_account":
      accounts.splice(accounts.findIndex((x) => x.id === a.id), 1);
      return done(null);

    case "tunnel_status":
      return tunnel;
    case "connect": {
      const u = users.find((u) => u.id === a.id)!;
      const t: TunnelStatus = { state: "connecting", user: u.id, label: u.label, step: "Starting the core…" };
      void (async () => {
        await sleep(1500);
        await setTunnel({ state: "connecting", user: u.id, label: u.label, step: "Checking that traffic goes through…" });
        await sleep(1000);
        await setTunnel({ state: "on", user: u.id, label: u.label, since: Math.floor(Date.now() / 1000), detail: "10.8.0.2 · mock" });
      })();
      tunnel = t;
      return t;
    }
    case "connect_local": {
      const c = localConnectors.find((c) => c.id === a.id)!;
      const t: TunnelStatus = { state: "connecting", user: c.id, label: c.name, step: "Starting the TUN (sing-box)…" };
      void (async () => {
        await sleep(1500);
        const detail = c.mode === "split" ? `sing-box TUN, split routing through ${c.exits.length} exits` : "mock";
        await setTunnel({ state: "on", user: c.id, label: c.name, since: Math.floor(Date.now() / 1000), detail });
      })();
      tunnel = t;
      return t;
    }
    case "disconnect":
      tunnel = { state: "off", error: null };
      return tunnel;
    case "ping_connections":
      return ((a.ids as string[]) ?? []).map((id, i) => ({ id, ms: 12 + ((i * 37) % 90), error: null }));
    case "trace_route": {
      // A route from Moscow, through Stockholm, to where the node is.
      await sleep(2500);
      const n = nodes.find((x) => x.id === a.node);
      const ends: Record<string, [number, number, string]> = {
        DE: [50.11, 8.68, "Frankfurt am Main"],
        NL: [52.37, 4.9, "Amsterdam"],
        RU: [59.93, 30.36, "Saint Petersburg"],
      };
      const [lat, lon, city] = ends[n?.country ?? ""] ?? [48.85, 2.35, "Paris"];
      const place = (lat: number, lon: number, country: string, city: string, isp: string, asn: string) => ({ lat, lon, country, city, isp, asn });
      const hop = (ttl: number | null, ip: string | null, ms: number[], extra: Partial<RouteHop> = {}): RouteHop => ({
        ttl,
        ip,
        ms,
        node: false,
        private: false,
        place: null,
        ...extra,
      });
      const hops: RouteHop[] = [
        hop(1, "192.168.1.1", [1.2, 1.4, 2.1], { private: true }),
        hop(2, "100.64.12.1", [4.8, 5.1, 6.3], { private: true }),
        hop(3, "195.34.53.1", [6.1, 6.4, 7.0], { place: place(55.75, 37.62, "RU", "Moscow", "MTS PJSC", "AS8359") }),
        hop(4, null, []),
        hop(5, "80.239.128.1", [24.9, 25.3, 26.0], { place: place(59.33, 18.07, "SE", "Stockholm", "Arelion Sweden AB", "AS1299") }),
        hop(6, "62.115.123.1", [38.2, 38.9, 40.4], { place: place(lat + 0.4, lon - 0.3, n?.country ?? "FR", city, "Arelion Sweden AB", "AS1299") }),
        hop(null, "203.0.113.10", [41], { node: true, place: place(lat, lon, n?.country ?? "FR", city, "Hetzner Online GmbH", "AS24940") }),
      ];
      // On from the node to a site: across the Atlantic.
      const url = typeof a.url === "string" ? a.url.trim() : "";
      const host = url.replace(/^[a-z]+:\/\//i, "").split(/[/?#:]/)[0]!.toLowerCase();
      const onward = host
        ? {
            host,
            ip: "203.0.113.80",
            reached: true,
            hops: [
              hop(1, "10.10.0.1", [0.4, 0.5, 0.6], { private: true }),
              hop(2, "213.239.229.1", [0.9, 1.1, 1.2], { place: place(lat + 0.1, lon, n?.country ?? "FR", city, "Hetzner Online GmbH", "AS24940") }),
              hop(3, null, []),
              hop(4, "62.115.140.1", [6.8, 7.0, 7.4], { place: place(51.51, -0.13, "GB", "London", "Arelion Sweden AB", "AS1299") }),
              hop(5, "62.115.112.1", [78.1, 78.6, 79.0], { place: place(40.71, -74.01, "US", "New York", "Arelion Sweden AB", "AS1299") }),
              hop(6, "203.0.113.80", [80.2, 80.5, 81.1], { node: true, place: place(37.39, -122.08, "US", "Mountain View", "Example LLC", "AS64500") }),
            ],
          }
        : null;
      return { host: "203.0.113.10", ip: "203.0.113.10", hops, reached: true, onward, notes: [] } satisfies RouteTrace;
    }
    case "speed_test": {
      // Live readings over time, as the real command reports them.
      const reading = (
        phase: SpeedReading["phase"],
        pingMs: number | null,
        downloadMbps: number | null,
        uploadMbps: number | null,
        bytes = 0,
      ): SpeedReading => ({ phase, pingMs, downloadMbps, uploadMbps, bytes });
      await sleep(400);
      await emit("speed_test", reading("ping", 18, null, null));
      await sleep(300);
      await emit("speed_test", reading("download", 18, null, null));
      for (const [mbps, bytes] of [[42, 2_000_000], [118, 9_000_000], [156.2, 20_000_000]] as const) {
        await sleep(350);
        await emit("speed_test", reading("download", 18, mbps, null, bytes));
      }
      await emit("speed_test", reading("upload", 18, 156.2, null));
      for (const [mbps, bytes] of [[12, 200_000], [31, 700_000], [38.4, 1_000_000]] as const) {
        await sleep(350);
        await emit("speed_test", reading("upload", 18, 156.2, mbps, bytes));
      }
      return { pingMs: 18, downloadMbps: 156.2, uploadMbps: 38.4, downloadBytes: 20000000, uploadBytes: 1000000, error: null };
    }
    case "ip_check": {
      // Through the VPN the services abroad see the exit in NL, while split routing sends
      // Yandex and Mail.ru directly; without it they all see the home address.
      const vpn = tunnel.state === "on";
      const home = { ip: "203.0.113.50", country: "RU", region: "Moscow", city: "Moscow", isp: "Rostelecom", asn: "AS12389", timezone: "Europe/Moscow", hostname: null };
      const exit = { ip: "198.51.100.9", country: "NL", region: "North Holland", city: "Amsterdam", isp: "Hostox Group", asn: "AS218721", timezone: "Europe/Amsterdam", hostname: "vpn.example.com" };
      const none = { ip: null, country: null, region: null, city: null, isp: null, asn: null, timezone: null, hostname: null };
      const services: [string, string, string, "ru" | "world", "full" | "country" | "ip" | "fail"][] = [
        ["ipinfo", "ipinfo.io", "ipinfo.io", "world", "full"],
        ["ip-api", "ip-api", "ip-api.com", "world", "full"],
        ["ipwhois", "ipwho.is", "ipwho.is", "world", "full"],
        ["ipsb", "IP.SB", "ip.sb", "world", "full"],
        ["ifconfig", "ifconfig.co", "ifconfig.co", "world", "fail"],
        ["cloudflare", "Cloudflare", "cloudflare.com", "world", "country"],
        ["ipify", "ipify", "ipify.org", "world", "ip"],
        ["aws", "Amazon AWS", "checkip.amazonaws.com", "world", "ip"],
        ["2ip", "2ip", "2ip.ru", "ru", "full"],
        ["sypexgeo", "Sypex Geo", "sypexgeo.net", "ru", "country"],
        ["yandex", "Яндекс", "yandex.ru", "ru", "ip"],
        ["mailru", "Mail.ru", "ip.mail.ru", "ru", "ip"],
        ["nicru", "RU-CENTER", "ip.nic.ru", "ru", "ip"],
      ];
      const reports: IpReport[] = services.map(([id, name, site, group]) => ({ id, name, site, group, done: false, ...none, ms: null, error: null }));
      const run = a.run as number;
      await emit("ip_check", { run, reports });
      for (const [i, [id, , , group, detail]] of services.entries()) {
        await sleep(80 + Math.random() * 150);
        const seen = vpn && !(group === "ru" && (id === "yandex" || id === "mailru")) ? exit : home;
        const r = reports[i]!;
        if (detail === "fail") Object.assign(r, { done: true, error: "ifconfig.co: no answer in time" });
        else if (detail === "full") Object.assign(r, { done: true, ...seen, hostname: id === "ipinfo" ? seen.hostname : null, ms: 90 + i * 23 });
        else if (detail === "country") Object.assign(r, { done: true, ip: seen.ip, country: seen.country, ms: 60 + i * 11 });
        else Object.assign(r, { done: true, ip: seen.ip, ms: 40 + i * 9 });
        await emit("ip_check", { run, reports: reports.map((x) => ({ ...x })) });
      }
      return reports;
    }

    case "plugin:app|version":
      return "0.0.0-mock";
    case "plugin:clipboard-manager|write_text":
      await navigator.clipboard?.writeText(a.text ?? a.data ?? "").catch(() => {});
      return null;
  }
  console.warn("[mock] unhandled command", cmd, a);
  throw failed(`Not mocked: ${cmd}`);
}

export function install() {
  mockIPC(
    (cmd, payload) => {
      const args = (payload ?? {}) as Args;
      return handle(cmd, args).then(
        (r) => (console.debug("[mock]", cmd, args, "→", r), r),
        (e) => (console.debug("[mock]", cmd, args, "✗", e), Promise.reject(e)),
      );
    },
    { shouldMockEvents: true },
  );
  console.info("[mock] Fake backend installed. Switches: ?as=user, ?state=in, ?fail=1");
}
