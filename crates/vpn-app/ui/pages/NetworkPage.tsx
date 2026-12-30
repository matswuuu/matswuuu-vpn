// The network map: every node is a card listing its protocols, every connector an arrow from
// the protocol that sends traffic on (its output, on the right) to the one that receives it
// (its input, on the left). Dragging from a port to another one connects them; clicking a node
// opens its menu, to manage it and install protocols. Split routings are dashed arrows from a
// sing-box entry to each exit node, labelled with the exit's country. A pool's node sits in a
// frame of the pool's: its head says how the pool is and opens its menu; the node keeps its own
// ports, so it connects like any other.
import {
  useCallback,
  useEffect,
  useId,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type CSSProperties,
  type KeyboardEvent as ReactKeyboardEvent,
  type MouseEvent as ReactMouseEvent,
  type PointerEvent as ReactPointerEvent,
  type ReactNode,
} from "react";
import type {
  CloudServerItem,
  ConnectorEnd,
  ConnectorItem,
  LocalConnectorItem,
  LocalExitItem,
  NodeItem,
  ProtocolItem,
  RoutingExitItem,
  RoutingItem,
  SessionView,
} from "../api";
import { api } from "../api";
import { q, useApp, useSession } from "../context";
import { ConnectorDialog, type ConnectorDraft } from "../dialogs/ConnectorDialog";
import {
  DeviceDialog,
  LocalConnectorDialog,
  LocalConnectorPanel,
  type LocalConnectorDraft,
} from "../dialogs/LocalConnectorDialog";
import { RoutingEditor } from "../dialogs/RoutingEditor";
import { Actions, Button, EmptyState, ExtendedFab, Icon, IconButton, Page, useLayout } from "../m3/components";
import { useT } from "../i18n";
import { countryColor } from "../globe/countries";
import { useInstallState } from "./InstallPanel";
import { CloudDeleteDialog, NodeMenu, PendingServer, ProvidersDialog, useCloudPolling } from "./NodeTools";
import { PoolCard, PoolMenu, poolLine, poolTone } from "./PoolTools";

// ---- geometry, in map units (CSS pixels at 100%) --------------------------------------------

const NODE_W = 240;
const HEAD_H = 56;
const ROW_H = 40;
const PAD_B = 8;
const COL_GAP = 150;
const ROW_GAP = 48;
const MIN_ZOOM = 0.25;
const MAX_ZOOM = 2;
/** "Fit" zooms out no further than this. */
const FIT_MIN_ZOOM = 0.6;
/** Pointer travel (screen px) before a press becomes a drag. */
const SLOP = 4;
/** The "This device" card, where local connectors start: its id among the places, and size. */
const DEVICE = "@device";
const DEVICE_W = 200;
const DEVICE_H = 56;

interface Point {
  x: number;
  y: number;
}

/** The map's pan (screen px) and zoom. */
interface Viewport extends Point {
  k: number;
}

type Side = "in" | "out";

interface Port extends ConnectorEnd {
  side: Side;
}

type Positions = Record<string, Point>;

const clamp = (k: number) => Math.min(MAX_ZOOM, Math.max(MIN_ZOOM, k));
const distance = (a: Point, b: Point) => Math.hypot(a.x - b.x, a.y - b.y);
const cx = (...classes: (string | false | null | undefined)[]) => classes.filter(Boolean).join(" ");
const samePort = (a: Port | null, b: Port | null) =>
  !!a && !!b && a.node === b.node && a.protocol === b.protocol && a.side === b.side;

const nodeHeight = (n: NodeItem) => HEAD_H + Math.max(1, n.protocols.length) * ROW_H + PAD_B;

/** A pool's frame round its node: its head above the node's card, and a margin round the rest. */
const POOL_HEAD_H = 60;
const POOL_PAD = 10;

/** How far a node's room on the map reaches past its card: a pool's frame, if it is in one. */
function frameOf(n: NodeItem) {
  return n.pool ? { top: POOL_HEAD_H, side: POOL_PAD, bottom: POOL_PAD } : { top: 0, side: 0, bottom: 0 };
}

/** The height of a node's room on the map: its card and its pool's frame. */
const roomHeight = (n: NodeItem) => {
  const f = frameOf(n);
  return f.top + nodeHeight(n) + f.bottom;
};

/** Where the room of a node placed at `at` ends below. */
const roomBottom = (n: NodeItem, at: Point) => at.y + nodeHeight(n) + frameOf(n).bottom;

/** Where a port is on the map, if its node and protocol still exist. */
function portPoint(nodes: NodeItem[], positions: Positions, port: Port): Point | null {
  if (port.node === DEVICE) {
    const at = positions[DEVICE];
    return at ? { x: at.x + DEVICE_W, y: at.y + DEVICE_H / 2 } : null;
  }
  const node = nodes.find((n) => n.id === port.node);
  const at = positions[port.node];
  const row = node?.protocols.findIndex((p) => p.id === port.protocol) ?? -1;
  if (!node || !at || row < 0) return null;
  return { x: at.x + (port.side === "out" ? NODE_W : 0), y: at.y + HEAD_H + row * ROW_H + ROW_H / 2 };
}

/** An arrow between two protocols: a connector, or a split routing's way to an exit. */
interface Arrow {
  a: ConnectorEnd;
  b: ConnectorEnd;
}

/** A split routing's ways from its entry to its exit nodes (connector exits have their arrow). */
function routingLinks(routings: RoutingItem[]): Arrow[] {
  return routings.flatMap((r) =>
    r.exits.flatMap((e) =>
      e.node && e.protocol ? [{ a: { node: r.node, protocol: r.protocol }, b: { node: e.node, protocol: e.protocol } }] : [],
    ),
  );
}

/** Columns by how far down the chains a node is, so arrows mostly run left to right. */
function autoLayout(nodes: NodeItem[], connectors: Arrow[]): Positions {
  const layer = new Map(nodes.map((n) => [n.id, 0]));
  const edges = connectors.filter((c) => c.a.node !== c.b.node && layer.has(c.a.node) && layer.has(c.b.node));
  // Longest path from the sources; in a cycle this stops after as many rounds as there are nodes.
  for (let round = 0; round < nodes.length; round++) {
    let changed = false;
    for (const c of edges) {
      const next = layer.get(c.a.node)! + 1;
      if (next > layer.get(c.b.node)!) {
        layer.set(c.b.node, next);
        changed = true;
      }
    }
    if (!changed) break;
  }
  const columns: NodeItem[][] = [];
  for (const n of nodes) (columns[layer.get(n.id)!] ??= []).push(n);
  const height = (col: NodeItem[]) => col.reduce((h, n) => h + roomHeight(n) + ROW_GAP, -ROW_GAP);
  const tallest = Math.max(0, ...columns.filter(Boolean).map(height));
  const out: Positions = {};
  let x = 0;
  for (const col of columns) {
    if (!col) continue;
    let y = (tallest - height(col)) / 2;
    for (const n of col) {
      out[n.id] = { x, y: y + frameOf(n).top };
      y += roomHeight(n) + ROW_GAP;
    }
    x += NODE_W + COL_GAP;
  }
  return out;
}

/** The saved places, with nodes that have none put in a row under the others. */
function placeAll(nodes: NodeItem[], connectors: Arrow[], saved: Positions): Positions {
  const placed = nodes.filter((n) => saved[n.id]);
  if (placed.length === 0) return autoLayout(nodes, connectors);
  const bottom = Math.max(...placed.map((n) => roomBottom(n, saved[n.id]!))) + ROW_GAP;
  let x = Math.min(...placed.map((n) => saved[n.id]!.x));
  const out: Positions = {};
  for (const n of nodes) {
    const at = saved[n.id];
    if (at) out[n.id] = at;
    else {
      const f = frameOf(n);
      out[n.id] = { x: x + f.side, y: bottom + f.top };
      x += NODE_W + 2 * f.side + ROW_GAP;
    }
  }
  return out;
}

function bounds(nodes: NodeItem[], positions: Positions) {
  const boxes = nodes.flatMap((n) => {
    const p = positions[n.id];
    const f = frameOf(n);
    return p ? [{ x0: p.x - f.side, y0: p.y - f.top, x1: p.x + NODE_W + f.side, y1: roomBottom(n, p) }] : [];
  });
  const device = positions[DEVICE];
  if (device) boxes.push({ x0: device.x, y0: device.y, x1: device.x + DEVICE_W, y1: device.y + DEVICE_H });
  if (boxes.length === 0) return null;
  return {
    x0: Math.min(...boxes.map((b) => b.x0)),
    y0: Math.min(...boxes.map((b) => b.y0)),
    x1: Math.max(...boxes.map((b) => b.x1)),
    y1: Math.max(...boxes.map((b) => b.y1)),
  };
}

// ---- arrows ---------------------------------------------------------------------------------

interface Edge {
  connector: ConnectorItem;
  d: string;
  start: Point;
  /** Where the label goes. */
  mid: Point;
  end: Point;
}

/**
 * The path of an arrow from output `a` to input `b`. Forwards it is one S-curve; backwards
 * (into its own node, or one to the left) it loops under both nodes, down to `below`.
 * `offset` keeps arrows between the same two protocols apart.
 */
function route(a: Point, b: Point, offset: number, below: number): { d: string; mid: Point } {
  if (b.x >= a.x + 40) {
    const dx = Math.max(50, (b.x - a.x) / 2);
    const c1 = { x: a.x + dx, y: a.y + offset };
    const c2 = { x: b.x - dx, y: b.y + offset };
    return {
      d: `M${a.x},${a.y} C${c1.x},${c1.y} ${c2.x},${c2.y} ${b.x},${b.y}`,
      // The curve's point at t = ½.
      mid: { x: (a.x + 3 * c1.x + 3 * c2.x + b.x) / 8, y: (a.y + 3 * c1.y + 3 * c2.y + b.y) / 8 },
    };
  }
  const y = below + 40 + Math.abs(offset);
  const mx = (a.x + b.x) / 2;
  return {
    d: `M${a.x},${a.y} C${a.x + 90},${a.y} ${a.x + 90},${y} ${mx},${y} C${b.x - 90},${y} ${b.x - 90},${b.y} ${b.x},${b.y}`,
    mid: { x: mx, y },
  };
}

/**
 * An arrow's colors: from its start's country color to its end's, across the map (the arrow's
 * strokes and head are painted with it, as `url(#id)`).
 */
function EdgeGradient({ id, start, end, from, to }: { id: string; start: Point; end: Point; from: string; to: string }) {
  return (
    <linearGradient id={id} gradientUnits="userSpaceOnUse" x1={start.x} y1={start.y} x2={end.x} y2={end.y}>
      <stop offset="0" style={{ stopColor: from }} />
      <stop offset="1" style={{ stopColor: to }} />
    </linearGradient>
  );
}

/** The arrowhead at input `b`, just outside its port. */
const arrowHead = (b: Point) => `M${b.x - 19},${b.y - 6} L${b.x - 8},${b.y} L${b.x - 19},${b.y + 6} Z`;

function edgesOf(nodes: NodeItem[], positions: Positions, connectors: ConnectorItem[]): Edge[] {
  const seen = new Map<string, number>();
  const pair = (c: ConnectorItem) => `${c.a.node}/${c.a.protocol}>${c.b.node}/${c.b.protocol}`;
  const count = new Map<string, number>();
  for (const c of connectors) count.set(pair(c), (count.get(pair(c)) ?? 0) + 1);
  return connectors.flatMap((c) => {
    const a = portPoint(nodes, positions, { ...c.a, side: "out" });
    const b = portPoint(nodes, positions, { ...c.b, side: "in" });
    if (!a || !b) return [];
    const key = pair(c);
    const index = seen.get(key) ?? 0;
    seen.set(key, index + 1);
    const offset = (index - ((count.get(key) ?? 1) - 1) / 2) * 28;
    const bottom = (id: string) => roomBottom(nodes.find((n) => n.id === id)!, positions[id]!);
    const { d, mid } = route(a, b, offset, Math.max(bottom(c.a.node), bottom(c.b.node)));
    return [{ connector: c, d, mid, start: a, end: b }];
  });
}

/** A split routing's arrow from its entry to one exit node. */
interface RouteEdge {
  key: string;
  routing: RoutingItem;
  exit: RoutingExitItem;
  /** The exit is `route.final`. */
  isDefault: boolean;
  d: string;
  start: Point;
  mid: Point;
  end: Point;
}

function routeEdgesOf(nodes: NodeItem[], positions: Positions, routings: RoutingItem[]): RouteEdge[] {
  const bottom = (id: string) => {
    const n = nodes.find((n) => n.id === id);
    return n && positions[id] ? roomBottom(n, positions[id]) : 0;
  };
  return routings.flatMap((r) =>
    r.exits.flatMap((exit) => {
      if (!exit.node || !exit.protocol) return [];
      const a = portPoint(nodes, positions, { node: r.node, protocol: r.protocol, side: "out" });
      const b = portPoint(nodes, positions, { node: exit.node, protocol: exit.protocol, side: "in" });
      if (!a || !b) return [];
      // Offset, so it doesn't hide a connector between the same two protocols.
      const { d, mid } = route(a, b, 14, Math.max(bottom(r.node), bottom(exit.node)));
      return [
        { key: `${r.node}/${r.protocol}>${exit.tag}`, routing: r, exit, isDefault: r.finalTag === exit.tag, d, mid, start: a, end: b },
      ];
    }),
  );
}

/** A local connector's arrow from the device to one of its subscriptions. */
interface LocalEdge {
  key: string;
  connector: LocalConnectorItem;
  exit: LocalExitItem;
  d: string;
  start: Point;
  mid: Point;
  end: Point;
}

function localEdgesOf(nodes: NodeItem[], positions: Positions, locals: LocalConnectorItem[]): LocalEdge[] {
  const a = portPoint(nodes, positions, { node: DEVICE, protocol: DEVICE, side: "out" });
  if (!a) return [];
  const ends = locals.flatMap((c) => c.exits.filter((e) => e.node).map((exit) => ({ c, exit })));
  // Arrows into the same protocol fan out.
  const target = (e: LocalExitItem) => `${e.node}/${e.protocol}`;
  const count = new Map<string, number>();
  for (const { exit } of ends) count.set(target(exit), (count.get(target(exit)) ?? 0) + 1);
  const seen = new Map<string, number>();
  return ends.flatMap(({ c, exit }) => {
    const b = portPoint(nodes, positions, { node: exit.node, protocol: exit.protocol, side: "in" });
    const n = nodes.find((x) => x.id === exit.node);
    if (!b || !n) return [];
    const index = seen.get(target(exit)) ?? 0;
    seen.set(target(exit), index + 1);
    const offset = (index - ((count.get(target(exit)) ?? 1) - 1) / 2) * 24;
    const below = Math.max(positions[DEVICE]!.y + DEVICE_H, roomBottom(n, positions[n.id]!));
    const { d, mid } = route(a, b, offset, below);
    return [{ key: `${c.id}>${exit.user}`, connector: c, exit, d, mid, start: a, end: b }];
  });
}

/** Where the device goes until it is moved: left of everything, level with what it connects to. */
function autoDevice(nodes: NodeItem[], positions: Positions, locals: LocalConnectorItem[]): Point {
  const box = bounds(nodes, positions) ?? { x0: 0, y0: 0, x1: 0, y1: 0 };
  const ys = locals.flatMap((c) =>
    c.exits.flatMap((e) => portPoint(nodes, positions, { node: e.node, protocol: e.protocol, side: "in" })?.y ?? []),
  );
  const y = ys.length ? ys.reduce((s, v) => s + v, 0) / ys.length : (box.y0 + box.y1) / 2;
  return { x: box.x0 - DEVICE_W - COL_GAP, y: Math.round(y - DEVICE_H / 2) };
}

// ---- saved places ---------------------------------------------------------------------------

// The device's place is this device's own, so it is kept here rather than on the server.
const deviceKey = (server: string) => `network-map-device:${server}`;

/** Where the device card is, kept on this device per server; `null`: placed automatically. */
function useDevicePosition(server: string): [Point | null, (p: Point | null) => void, (p: Point | null) => void] {
  const load = (): Point | null => {
    try {
      const v: unknown = JSON.parse(localStorage.getItem(deviceKey(server)) ?? "null");
      return v && typeof v === "object" && "x" in v && "y" in v ? (v as Point) : null;
    } catch {
      return null;
    }
  };
  const [state, setState] = useState<{ server: string; at: Point | null }>(() => ({ server, at: load() }));
  if (state.server !== server) setState({ server, at: load() });
  const move = useCallback((at: Point | null) => setState({ server, at }), [server]);
  const save = useCallback(
    (at: Point | null) => {
      setState({ server, at });
      try {
        if (at) localStorage.setItem(deviceKey(server), JSON.stringify(at));
        else localStorage.removeItem(deviceKey(server));
      } catch {
        // Storage full or off: the place lasts until the app closes.
      }
    },
    [server],
  );
  return [state.server === server ? state.at : null, move, save];
}

// Places kept on this device: by older apps, and now only for vpn-servers too old to keep them.
const storageKey = (server: string) => `network-map:${server}`;

function loadLocal(server: string): Positions {
  try {
    const value: unknown = JSON.parse(localStorage.getItem(storageKey(server)) ?? "{}");
    return value && typeof value === "object" ? (value as Positions) : {};
  } catch {
    return {};
  }
}

function storeLocal(server: string, positions: Positions) {
  try {
    if (Object.keys(positions).length === 0) localStorage.removeItem(storageKey(server));
    else localStorage.setItem(storageKey(server), JSON.stringify(positions));
  } catch {
    // Storage full or off: the places last until the app closes.
  }
}

/**
 * Node places on the map of one vpn-server, kept on the server so every account's app shows
 * the same map. `move` only shows a place (while dragging); `save` also keeps it. Only admins
 * move nodes: for others (`editable` false) the server's places are all there is.
 */
function usePositions(
  server: string,
  nodes: NodeItem[],
  editable: boolean,
): { positions: Positions; move: (p: Positions) => void; save: (p: Positions) => void } {
  const { setView, attempt } = useApp();
  const stored = useMemo(() => {
    const out: Positions = {};
    for (const n of nodes) if (n.position) out[n.id] = n.position;
    return out;
  }, [nodes]);
  const storedNone = Object.keys(stored).length === 0;
  // Places shown that the server doesn't have (yet): being dragged or saved, not saved, or
  // kept on this device because the server can't keep them. `offer`: kept on this device by
  // an older app, to be moved to the server.
  const [draft, setDraft] = useState<{ server: string; positions: Positions; offer?: boolean } | null>(null);
  const [opened, setOpened] = useState<string | null>(null);
  if (opened !== server) {
    // A server opened: show the places kept on this device while it has none.
    setOpened(server);
    const local = storedNone && editable ? loadLocal(server) : {};
    setDraft(Object.keys(local).length > 0 ? { server, positions: local, offer: true } : null);
  }
  const positions = editable && draft?.server === server ? draft.positions : stored;

  // Counts moves and saves, so a save done after another move leaves that one shown.
  const edits = useRef(0);
  const move = useCallback(
    (p: Positions) => {
      edits.current++;
      setDraft({ server, positions: p });
    },
    [server],
  );
  const save = useCallback(
    (p: Positions) => {
      const edit = ++edits.current;
      setDraft({ server, positions: p });
      void attempt(() => api.saveMapPositions(p)).then((r) => {
        if (r.ok && r.value) {
          storeLocal(server, {});
          setView(r.value);
          if (edit === edits.current) setDraft((d) => (d?.server === server ? null : d));
        } else storeLocal(server, p);
      });
    },
    [server, attempt, setView],
  );

  const offer = draft?.offer && draft.server === server ? draft.positions : null;
  useEffect(() => {
    if (offer && editable) save(offer);
  }, [offer, editable, save]);
  // The server's places win over ones left on this device.
  useEffect(() => {
    if (!storedNone && editable) storeLocal(server, {});
  }, [server, storedNone, editable]);

  return { positions, move, save };
}

// ---- interaction ----------------------------------------------------------------------------

type Drag =
  | { kind: "pan"; start: Point; origin: Point; moved: boolean; edge: string | null }
  | { kind: "node"; id: string; pool?: string; grab: Point; start: Point; base: Positions; moved: boolean; last?: Positions }
  | { kind: "link"; from: Port; start: Point; moved: boolean; over: Port | null }
  | { kind: "pinch"; k: number; dist: number; anchor: Point };

/** A link being drawn: from a port to the pointer, or to the port under it. */
interface Link {
  from: Port;
  to: Point;
  over: Port | null;
}

function portOf(el: Element | null | undefined): Port | null {
  const port = el?.closest<HTMLElement>("[data-port]");
  if (!port) return null;
  const { node, protocol, port: side } = port.dataset;
  return node && protocol && (side === "in" || side === "out") ? { node, protocol, side } : null;
}

/** `a` and `b` as a connector's ends, if they are an output and an input (of nodes). */
function ends(a: Port, b: Port): ConnectorDraft | null {
  if (a.side === b.side || a.node === DEVICE || b.node === DEVICE) return null;
  const [out, inp] = a.side === "out" ? [a, b] : [b, a];
  return { a: { node: out.node, protocol: out.protocol }, b: { node: inp.node, protocol: inp.protocol } };
}

/** The input `a` and `b` link the device to, if one is the device's output and the other an input. */
function deviceInput(a: Port, b: Port): Port | null {
  const [device, other] = a.node === DEVICE ? [a, b] : [b, a];
  return device.node === DEVICE && other.node !== DEVICE && other.side === "in" ? other : null;
}

export function NetworkPage({ hidden }: { hidden: boolean }) {
  const t = useT();
  const session = useSession();
  const { editNode } = useApp();
  // The node whose menu is open.
  const [menu, setMenu] = useState<string | null>(null);
  const [deleting, setDeleting] = useState<CloudServerItem | null>(null);
  const [providers, setProviders] = useState(false);
  // Kept here so the form survives closing the menu and switching nodes.
  const install = useInstallState();
  // The pool whose menu is open.
  const [poolMenu, setPoolMenu] = useState<string | null>(null);
  const cloud = session?.cloud ?? null;
  useCloudPolling(!hidden && ((cloud?.servers.some((s) => s.busy) || cloud?.pools.some((p) => p.busy)) ?? false));
  const closeMenu = useCallback(() => setMenu(null), []);
  const closePoolMenu = useCallback(() => setPoolMenu(null), []);
  if (!session) return <Page title={t("nav.network")} hidden={hidden} />;

  const pools = cloud?.pools ?? [];
  // Cloud servers that are no node (yet): starting, failed, being deleted. A pool's servers
  // show in the pool.
  const pending = (cloud?.servers ?? []).filter(
    (s) => !session.nodes.some((n) => n.id === s.node) && !pools.some((p) => p.id === s.pool),
  );
  // Pools without a node on the map: renting their first server, or failed to.
  const homeless = pools.filter((p) => !session.nodes.some((n) => n.id === p.node));
  const pendingCards = [
    ...homeless.map((p) => <PoolCard key={p.id} pool={p} onOpen={() => setPoolMenu(p.id)} />),
    ...pending.map((s) => <PendingServer key={s.id} server={s} onDelete={() => setDeleting(s)} />),
  ];
  const hasProviders = !!session.dns || !!cloud;

  return (
    <Page
      title={t("nav.network")}
      hidden={hidden}
      fill
      fab={
        session.admin ? (
          <ExtendedFab icon="add" onClick={() => editNode(null)}>
            {t("network.addNode")}
          </ExtendedFab>
        ) : undefined
      }
    >
      {session.nodes.length === 0 ? (
        <div className="graph-empty">
          <div className="graph-empty-content">
            <EmptyState icon="hub">
              {!session.admin
                ? t("accounts.subs.noAccess")
                : cloud
                  ? t("network.emptyCloud")
                  : t("network.empty")}
            </EmptyState>
            {pendingCards}
            {hasProviders && (
              <Actions start>
                <Button variant="tonal" icon="cloud" onClick={() => setProviders(true)}>
                  {t("network.cloudAndDns")}
                </Button>
              </Actions>
            )}
          </div>
        </div>
      ) : (
        <NetworkMap
          session={session}
          hidden={hidden}
          pending={pendingCards}
          onOpenNode={setMenu}
          onOpenPool={setPoolMenu}
          onProviders={hasProviders ? () => setProviders(true) : undefined}
        />
      )}
      {menu && <NodeMenu nodeId={menu} install={install} onDeleteCloud={setDeleting} onClose={closeMenu} />}
      {poolMenu && (
        <PoolMenu
          poolId={poolMenu}
          onOpenNode={(id) => {
            setPoolMenu(null);
            setMenu(id);
          }}
          onClose={closePoolMenu}
        />
      )}
      {providers && <ProvidersDialog onClose={() => setProviders(false)} />}
      {deleting && <CloudDeleteDialog server={deleting} onClose={() => setDeleting(null)} />}
    </Page>
  );
}

function NetworkMap({
  session,
  hidden,
  pending: pendingServers,
  onOpenNode,
  onOpenPool,
  onProviders,
}: {
  session: SessionView;
  hidden: boolean;
  /** Cards of the cloud servers being set up, shown over the map. */
  pending: ReactNode[];
  onOpenNode: (id: string) => void;
  onOpenPool: (id: string) => void;
  onProviders?: () => void;
}) {
  const t = useT();
  const { view: appView, run, confirmRun, busy, tunnel } = useApp();
  const { narrow } = useLayout();
  const { nodes, connectors, routings } = session;
  // Admins only: the frames their nodes sit in.
  const pools = session.cloud?.pools ?? [];
  const cloudServers = session.cloud?.servers ?? [];
  // Admins manage the nodes, move them and connect them; other accounts see the nodes they may
  // use where the admins put them, and connect this device to them.
  const admin = session.admin;
  // No device on servers too old to keep local connectors.
  const locals = session.localConnectors;
  const server = (appView.remote?.active ? appView.remote.id : null) ?? session.name;
  const { positions: saved, move, save } = usePositions(server, nodes, admin);
  const [devicePlace, moveDevice, saveDevice] = useDevicePosition(server);
  const links = useMemo(() => [...connectors, ...routingLinks(routings)], [connectors, routings]);
  const nodePositions = useMemo(() => placeAll(nodes, links, saved), [nodes, links, saved]);
  // The nodes' places and the device's.
  const positions: Positions = useMemo(
    () =>
      locals
        ? { ...nodePositions, [DEVICE]: devicePlace ?? autoDevice(nodes, nodePositions, locals) }
        : nodePositions,
    [nodes, nodePositions, locals, devicePlace],
  );
  const edges = useMemo(() => edgesOf(nodes, positions, connectors), [nodes, positions, connectors]);
  const routeEdges = useMemo(() => routeEdgesOf(nodes, positions, routings), [nodes, positions, routings]);
  const localEdges = useMemo(() => localEdgesOf(nodes, positions, locals ?? []), [nodes, positions, locals]);
  // Each node in its country's color (gray where that isn't known, as for this device); arrows
  // go from one end's color to the other's, by gradients with ids unique to this map.
  const nodeColors = useMemo(() => new Map(nodes.map((n) => [n.id, countryColor(n.country)])), [nodes]);
  const colorOf = (id: string | null) => (id && nodeColors.get(id)) || countryColor(null);
  const uid = `edge${useId().replace(/[^a-zA-Z0-9_-]/g, "")}`;
  const edgeStyle = (gradient: string) => ({ "--edge": `url(#${gradient})` }) as CSSProperties;
  // The device's menu, a local connector being edited, and the one whose panel is open.
  const [deviceMenu, setDeviceMenu] = useState(false);
  const [localDraft, setLocalDraft] = useState<LocalConnectorDraft | null>(null);
  const [selectedLocal, setSelectedLocal] = useState<string | null>(null);
  const selectedConnector = locals?.find((c) => c.id === selectedLocal) ?? null;
  /** The account's subscription on `protocol` of `node`, which the device can connect through. */
  const ownUser = (node: string, protocol: string) =>
    session.users.find((u) => u.account === session.accountId && u.node === node && u.protocol === protocol);
  /** The node and protocol of input `port`, if they are still there. */
  const protocolAt = (port: Port) => {
    const node = nodes.find((n) => n.id === port.node);
    const protocol = node?.protocols.find((p) => p.id === port.protocol);
    return node && protocol ? { node, protocol } : null;
  };
  /**
   * What `a` and `b` would link: a connector between nodes, or the device to a protocol's input
   * (through the account's subscription there, added first when it has none).
   */
  const linkable = (a: Port, b: Port): boolean => {
    if (admin && ends(a, b)) return true;
    const input = deviceInput(a, b);
    return !!input && !!protocolAt(input);
  };
  /** Whether a link may start at `port`: for non-admins only the device's, to an input. */
  const canStart = (port: Port) => admin || port.node === DEVICE || port.side === "in";
  // The split routing being edited, from its arrow's label.
  const [routing, setRouting] = useState<{ node: NodeItem; protocol: ProtocolItem } | null>(null);
  const editRouting = (r: RoutingItem) => {
    const node = nodes.find((n) => n.id === r.node);
    const protocol = node?.protocols.find((p) => p.id === r.protocol);
    if (node && protocol) setRouting({ node, protocol });
  };

  const [viewport, setViewport] = useState<Viewport>({ x: 48, y: 48, k: 1 });
  const [selected, setSelected] = useState<string | null>(null);
  const [link, setLink] = useState<Link | null>(null);
  // A port chosen by clicking (or the keyboard), waiting for the port to connect it to.
  const [pending, setPending] = useState<Port | null>(null);
  const [draft, setDraft] = useState<ConnectorDraft | null>(null);
  const [panning, setPanning] = useState(false);

  const canvas = useRef<HTMLDivElement>(null);
  const drag = useRef<Drag | null>(null);
  const pointers = useRef(new Map<number, Point>());
  const latest = useRef({ viewport, positions, nodePositions });
  latest.current = { viewport, positions, nodePositions };

  const selectedEdge = edges.find((e) => e.connector.id === selected) ?? null;
  useEffect(() => {
    if (selected && !connectors.some((c) => c.id === selected)) setSelected(null);
  }, [selected, connectors]);

  // ---- viewport ----

  const local = (e: { clientX: number; clientY: number }): Point => {
    const r = canvas.current!.getBoundingClientRect();
    return { x: e.clientX - r.left, y: e.clientY - r.top };
  };
  const toMap = (p: Point, v = latest.current.viewport): Point => ({ x: (p.x - v.x) / v.k, y: (p.y - v.y) / v.k });

  const zoomAt = useCallback((factor: number, at?: Point) => {
    setViewport((v) => {
      const el = canvas.current;
      const p = at ?? { x: (el?.clientWidth ?? 0) / 2, y: (el?.clientHeight ?? 0) / 2 };
      const k = clamp(v.k * factor);
      const f = k / v.k;
      return { k, x: p.x - (p.x - v.x) * f, y: p.y - (p.y - v.y) * f };
    });
  }, []);

  /** Zoom and pan to show every node; false while the map has no size (hidden). */
  const fit = useCallback((): boolean => {
    const el = canvas.current;
    const box = bounds(nodes, latest.current.positions);
    if (!el || !box || el.clientWidth === 0 || el.clientHeight === 0) return false;
    const pad = 56;
    const w = box.x1 - box.x0;
    // Room for the arrows that loop under the nodes.
    const h = box.y1 - box.y0 + 60;
    // Never so small the cards can't be read (on phones): a bigger map then starts at its
    // top left, where the chains begin, and the rest is a pan away.
    const k = clamp(Math.max(FIT_MIN_ZOOM, Math.min(1, (el.clientWidth - 2 * pad) / w, (el.clientHeight - 2 * pad) / h)));
    const place = (room: number, size: number, start: number) =>
      (size * k <= room - 2 * pad ? (room - size * k) / 2 : pad) - start * k;
    setViewport({ k, x: place(el.clientWidth, w, box.x0), y: place(el.clientHeight, h, box.y0) });
    return true;
  }, [nodes]);

  // Fit the map once it first shows for a server, and after "Arrange".
  const fitted = useRef<string | null>(null);
  const fitNext = useRef(false);
  useLayoutEffect(() => {
    if (hidden || (fitted.current === server && !fitNext.current)) return;
    if (fit()) {
      fitted.current = server;
      fitNext.current = false;
    }
  }, [hidden, server, positions, fit]);

  const arrange = () => {
    fitNext.current = true;
    saveDevice(null);
    save({});
  };

  // Scrolling pans; with Ctrl (and pinching on a touchpad) it zooms.
  useEffect(() => {
    const el = canvas.current;
    if (!el) return;
    const onWheel = (e: WheelEvent) => {
      if ((e.target as Element).closest(".graph-side")) return;
      e.preventDefault();
      const unit = e.deltaMode === 1 ? 16 : e.deltaMode === 2 ? el.clientHeight : 1;
      if (e.ctrlKey || e.metaKey) zoomAt(Math.exp((-e.deltaY * unit) / 300), local(e));
      else setViewport((v) => ({ ...v, x: v.x - e.deltaX * unit, y: v.y - e.deltaY * unit }));
    };
    el.addEventListener("wheel", onWheel, { passive: false });
    return () => el.removeEventListener("wheel", onWheel);
  }, [zoomAt]);

  // Escape lets go of whatever is half done.
  useEffect(() => {
    if (hidden || draft) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      setPending(null);
      setSelected(null);
      setSelectedLocal(null);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [hidden, draft]);

  // ---- connecting ----

  /**
   * Subscribe the account to the protocol at `input`, then start a local connector through the
   * new subscription.
   */
  const subscribeAndWire = async (input: Port) => {
    const at = protocolAt(input);
    if (!at || busy) return;
    // The new subscription, found in the view the command returns.
    const added: { id: string | null } = { id: null };
    const r = await run(t("accounts.subs.busy", { node: at.node.name, protocol: at.protocol.label }), async () => {
      const done = await api.subscribe(input.node, input.protocol);
      added.id =
        done.view.session?.users.find(
          (u) => u.account === session.accountId && u.node === input.node && u.protocol === input.protocol,
        )?.id ?? null;
      return done;
    });
    if (r.ok && added.id) setLocalDraft({ connector: null, add: added.id });
  };

  /**
   * Connect `a` and `b` if they are an output and an input: a connector between nodes, or the
   * device to a protocol of a node (a local connector through the account's subscription there,
   * subscribing first when it has none). Says whether they were.
   */
  const connect = (a: Port, b: Port): boolean => {
    const input = deviceInput(a, b);
    if (input) {
      const user = ownUser(input.node, input.protocol);
      if (user) setLocalDraft({ connector: null, add: user.id });
      else if (protocolAt(input)) void subscribeAndWire(input);
      else return false;
      return true;
    }
    const d = admin ? ends(a, b) : null;
    if (d) setDraft(d);
    return !!d;
  };

  /** A port clicked (or pressed with the keyboard) instead of dragged. */
  const choosePort = (port: Port) => {
    if (!canStart(port)) return;
    setSelected(null);
    if (pending && !samePort(pending, port) && connect(pending, port)) setPending(null);
    else setPending(samePort(pending, port) ? null : port);
  };

  // ---- pointer ----

  const onPointerDown = (e: ReactPointerEvent<HTMLDivElement>) => {
    if (e.pointerType === "mouse" && e.button !== 0) return;
    const target = e.target as Element;
    // A port nothing can start from pans, like the card it is on.
    const found = portOf(target);
    const port = found && canStart(found) ? found : null;
    if (!port && target.closest("button:not([data-port]), .graph-toolbar, .graph-side")) return;
    const at = local(e);
    pointers.current.set(e.pointerId, at);
    canvas.current!.setPointerCapture(e.pointerId);

    if (pointers.current.size === 2) {
      // A second finger: pinch to zoom around the point between them.
      const [p1, p2] = [...pointers.current.values()] as [Point, Point];
      const mid = { x: (p1.x + p2.x) / 2, y: (p1.y + p2.y) / 2 };
      setLink(null);
      drag.current = { kind: "pinch", k: latest.current.viewport.k, dist: Math.max(1, distance(p1, p2)), anchor: toMap(mid) };
      return;
    }
    if (pointers.current.size > 2) return;
    if (port) {
      drag.current = { kind: "link", from: port, start: at, moved: false, over: null };
      return;
    }
    // A pool's head moves its node too, and opens the pool.
    const head = target.closest<HTMLElement>("[data-node-head]");
    const id = head?.dataset.nodeHead;
    const pool = head?.dataset.pool;
    const p = id ? latest.current.positions[id] : undefined;
    if (id && p) {
      const m = toMap(at);
      const base = latest.current.nodePositions;
      drag.current = { kind: "node", id, pool, grab: { x: m.x - p.x, y: m.y - p.y }, start: at, base, moved: false };
      return;
    }
    const edge = target.closest<SVGElement>("[data-edge]")?.dataset.edge ?? null;
    const v = latest.current.viewport;
    drag.current = { kind: "pan", start: at, origin: { x: v.x, y: v.y }, moved: false, edge };
  };

  const onPointerMove = (e: ReactPointerEvent<HTMLDivElement>) => {
    if (!pointers.current.has(e.pointerId)) return;
    const at = local(e);
    pointers.current.set(e.pointerId, at);
    const d = drag.current;
    if (!d) return;
    if (d.kind === "pinch") {
      const [p1, p2] = [...pointers.current.values()] as [Point, Point];
      const mid = { x: (p1.x + p2.x) / 2, y: (p1.y + p2.y) / 2 };
      const k = clamp((d.k * distance(p1, p2)) / d.dist);
      setViewport({ k, x: mid.x - d.anchor.x * k, y: mid.y - d.anchor.y * k });
      return;
    }
    if (!d.moved && distance(at, d.start) < SLOP) return;
    d.moved = true;
    if (d.kind === "pan") {
      setPanning(true);
      setViewport((v) => ({ ...v, x: d.origin.x + at.x - d.start.x, y: d.origin.y + at.y - d.start.y }));
    } else if (d.kind === "node") {
      const m = toMap(at);
      const place = { x: Math.round(m.x - d.grab.x), y: Math.round(m.y - d.grab.y) };
      d.last = { ...d.base, [d.id]: place };
      if (d.id === DEVICE) moveDevice(place);
      else move(d.last);
    } else {
      const over = portOf(document.elementFromPoint(e.clientX, e.clientY));
      d.over = over && linkable(d.from, over) ? over : null;
      setLink({ from: d.from, to: toMap(at), over: d.over });
    }
  };

  const release = (e: ReactPointerEvent<HTMLDivElement>, cancelled: boolean) => {
    if (!pointers.current.delete(e.pointerId)) return;
    const d = drag.current;
    // After a pinch the finger left behind does nothing until it lifts too.
    if (d?.kind === "pinch" || pointers.current.size > 0) {
      if (pointers.current.size === 0) drag.current = null;
      return;
    }
    drag.current = null;
    setPanning(false);
    setLink(null);
    if (d?.kind === "node" && d.last) {
      // Keep where it was dropped.
      if (d.id === DEVICE) saveDevice(d.last[DEVICE] ?? null);
      else save(d.last);
      return;
    }
    if (!d || cancelled) return;
    if (d.kind === "link") {
      if (!d.moved) choosePort(d.from);
      else if (d.over) {
        setPending(null);
        connect(d.from, d.over);
      }
    } else if (!d.moved) {
      // A click: on a node opens its menu, on an arrow selects it, anywhere else lets go of
      // the selection.
      setSelected(d.kind === "pan" ? d.edge : null);
      setSelectedLocal(null);
      if (d.kind === "node") {
        setPending(null);
        if (d.id === DEVICE) setDeviceMenu(true);
        else if (d.pool) onOpenPool(d.pool);
        else onOpenNode(d.id);
      } else if (!d.edge) setPending(null);
    }
  };

  // Keyboard users press ports like buttons (a pointer press is handled above).
  const onPortClick = (e: ReactMouseEvent<HTMLButtonElement>) => {
    if (e.detail !== 0) return;
    const port = portOf(e.currentTarget);
    if (port) choosePort(port);
  };

  // ---- rendering ----

  const usersOn = (node: string, protocol: string) =>
    session.users.filter((u) => u.node === node && u.protocol === protocol).length;
  const connected = (port: Port) =>
    connectors.some((c) => {
      const end = port.side === "out" ? c.a : c.b;
      return end.node === port.node && end.protocol === port.protocol;
    }) ||
    (port.side === "in" && localEdges.some((e) => e.exit.node === port.node && e.exit.protocol === port.protocol));
  /** The local connector this device is connected (or connecting) through, if it is one. */
  const activeLocal = tunnel.state !== "off" ? (locals?.find((c) => c.id === tunnel.user) ?? null) : null;
  const source = link?.from ?? pending;
  const linkPath = (() => {
    if (!link) return null;
    const from = portPoint(nodes, positions, link.from);
    if (!from) return null;
    const to = link.over ? (portPoint(nodes, positions, link.over) ?? link.to) : link.to;
    const [a, b] = link.from.side === "out" ? [from, to] : [to, from];
    const dx = Math.max(50, Math.abs(b.x - a.x) / 2);
    return `M${a.x},${a.y} C${a.x + dx},${a.y} ${b.x - dx},${b.y} ${b.x},${b.y}`;
  })();

  const box = bounds(nodes, positions) ?? { x0: 0, y0: 0, x1: 0, y1: 0 };
  const svgBox = { x: box.x0 - 600, y: box.y0 - 600, w: box.x1 - box.x0 + 1200, h: box.y1 - box.y0 + 1200 };
  const { x, y, k } = viewport;

  const forget = (c: ConnectorItem) =>
    confirmRun(
      {
        title: t("network.forgetTitle"),
        text: t("network.forgetText", { name: q(c.name), subtitle: c.subtitle }),
        ok: t("network.forgetOk"),
      },
      t("network.forgetting", { name: c.name }),
      () => api.forgetConnector(c.id),
      { onDone: () => setSelected(null) },
    );

  const place = (port: Port) => {
    const node = nodes.find((n) => n.id === port.node);
    return `${node?.name ?? "?"} · ${node?.protocols.find((p) => p.id === port.protocol)?.label ?? "?"}`;
  };
  const hint = pending
    ? pending.node === DEVICE
      ? t("network.device.hintChoose")
      : t(pending.side === "out" ? "network.hintChooseInput" : "network.hintChooseOutput", { place: place(pending) })
    : admin
      ? t(narrow ? "network.hintNarrow" : "network.hintWide")
      : locals
        ? t(narrow ? "network.hintUserNarrow" : "network.hintUserWide")
        : narrow
          ? null
          : t("network.hintZoom");

  return (
    <>
    <div
      ref={canvas}
      className={cx("graph", panning && "panning", (link || pending) && "linking")}
      style={{ backgroundSize: `${24 * k}px ${24 * k}px`, backgroundPosition: `${x}px ${y}px` }}
      onPointerDown={onPointerDown}
      onPointerMove={onPointerMove}
      onPointerUp={(e) => release(e, false)}
      onPointerCancel={(e) => release(e, true)}
    >
      <div className="graph-world" style={{ transform: `translate(${x}px, ${y}px) scale(${k})` }}>
        <svg
          className="graph-edges"
          style={{ left: svgBox.x, top: svgBox.y, width: svgBox.w, height: svgBox.h }}
          viewBox={`${svgBox.x} ${svgBox.y} ${svgBox.w} ${svgBox.h}`}
          aria-hidden="true"
        >
          <defs>
            {edges.map(({ connector: c, start, end }, i) => (
              <EdgeGradient key={c.id} id={`${uid}-c${i}`} start={start} end={end} from={colorOf(c.a.node)} to={colorOf(c.b.node)} />
            ))}
            {routeEdges.map((e, i) => (
              <EdgeGradient key={e.key} id={`${uid}-r${i}`} start={e.start} end={e.end} from={colorOf(e.routing.node)} to={colorOf(e.exit.node)} />
            ))}
            {localEdges.map((e, i) => (
              <EdgeGradient key={e.key} id={`${uid}-l${i}`} start={e.start} end={e.end} from={colorOf(DEVICE)} to={colorOf(e.exit.node)} />
            ))}
          </defs>
          {edges.map(({ connector: c, d, end }, i) => (
            <g
              key={c.id}
              className={cx("graph-edge", `kind-${c.kind}`, c.id === selected && "selected")}
              style={edgeStyle(`${uid}-c${i}`)}
              data-edge={c.id}
            >
              <path className="hit" d={d} />
              <path className="line" d={d} />
              <path className="flow" d={d} />
              <path className="arrow" d={arrowHead(end)} />
            </g>
          ))}
          {routeEdges.map((e, i) => (
            <g key={e.key} className={cx("graph-edge", "kind-routing", e.isDefault && "default")} style={edgeStyle(`${uid}-r${i}`)}>
              <path className="line" d={e.d} />
              <path className="arrow" d={arrowHead(e.end)} />
            </g>
          ))}
          {localEdges.map((e, i) => (
            <g
              key={e.key}
              style={edgeStyle(`${uid}-l${i}`)}
              className={cx(
                "graph-edge",
                "kind-local",
                e.connector.mode === "split" && "split",
                e.exit.default && "default",
                e.connector.id === selectedLocal && "selected",
              )}
            >
              <path className="line" d={e.d} />
              {/* Dashes flow only along the connection in use. */}
              {e.connector.id === activeLocal?.id && <path className="flow" d={e.d} />}
              <path className="arrow" d={arrowHead(e.end)} />
            </g>
          ))}
          {linkPath && <path className="graph-link" d={linkPath} />}
        </svg>

        {nodes.map((n) => {
          const pool = pools.find((p) => p.id === n.pool);
          const at = positions[n.id];
          if (!pool || !at) return null;
          const moving = cloudServers.find((s) => s.id === pool.pending) ?? null;
          return (
            <section
              key={`pool-${pool.id}`}
              className={cx("graph-pool", pool.busy && "busy", poolTone(pool))}
              style={
                {
                  left: at.x - POOL_PAD,
                  top: at.y - POOL_HEAD_H,
                  width: NODE_W + 2 * POOL_PAD,
                  height: roomHeight(n),
                  "--node": colorOf(n.id),
                } as CSSProperties
              }
              aria-label={t("network.pool.label", { name: pool.name })}
            >
              <div
                className="graph-pool-head"
                data-node-head={n.id}
                data-pool={pool.id}
                role="button"
                tabIndex={0}
                title={pool.message ?? pool.subtitle}
                aria-label={t("network.pool.manageLabel", { name: pool.name })}
                onKeyDown={(e: ReactKeyboardEvent) => {
                  if (e.key !== "Enter" && e.key !== " ") return;
                  e.preventDefault();
                  onOpenPool(pool.id);
                }}
              >
                <span className="graph-node-icon">
                  <Icon name="sync" small />
                </span>
                <span className="graph-node-title">
                  <span className="title-small">{pool.name}</span>
                  <span className="label-medium">{poolLine(t, pool, moving)}</span>
                </span>
                <span className="graph-pool-status label-small">{pool.status}</span>
              </div>
            </section>
          );
        })}

        {nodes.map((n) => {
          const at = positions[n.id]!;
          const where = n.local
            ? t("network.thisServer")
            : n.pool
              ? (n.connection?.host ?? t("network.cloudServer"))
              : n.cloud
                ? t("network.cloudServer")
                : (n.connection?.host ?? "");
          const tag = [n.country, where].filter(Boolean).join(" · ");
          return (
            <section
              key={n.id}
              className={cx("graph-node", "country", n.local && "local", n.pool && "in-pool")}
              style={{ left: at.x, top: at.y, width: NODE_W, "--node": colorOf(n.id) } as CSSProperties}
              aria-label={t("network.nodeLabel", { name: n.name })}
            >
              <div
                className="graph-node-head"
                title={t("network.nodeHeadTitle", { subtitle: n.subtitle })}
                // Only admins open, and move, nodes.
                {...(admin && {
                  "data-node-head": n.id,
                  role: "button",
                  tabIndex: 0,
                  "aria-label": t("network.manageNode", { name: n.name }),
                  onKeyDown: (e: ReactKeyboardEvent) => {
                    if (e.key !== "Enter" && e.key !== " ") return;
                    e.preventDefault();
                    onOpenNode(n.id);
                  },
                })}
              >
                <span className="graph-node-icon">
                  <Icon name={n.cloud ? "cloud" : "dns"} small />
                </span>
                <span className="graph-node-title">
                  <span className="title-small">{n.name}</span>
                  {tag && <span className="label-medium">{tag}</span>}
                </span>
              </div>
              {n.protocols.length === 0 && <div className="graph-row empty body-small">{t("network.nothingInstalled")}</div>}
              {n.protocols.map((p) => {
                const users = usersOn(n.id, p.id);
                const port = (side: Side) => {
                  const me: Port = { node: n.id, protocol: p.id, side };
                  const target = !!source && linkable(source, me);
                  return (
                    <button
                      type="button"
                      className={cx(
                        "graph-port",
                        side,
                        connected(me) && "connected",
                        samePort(source, me) && "source",
                        target && "target",
                        samePort(link?.over ?? null, me) && "over",
                      )}
                      data-port={side}
                      data-node={n.id}
                      data-protocol={p.id}
                      aria-label={t(side === "out" ? "network.outputLabel" : "network.inputLabel", { node: n.name, protocol: p.label })}
                      title={side === "out" ? t("network.outputTitle") : t("network.inputTitle")}
                      disabled={busy}
                      onClick={onPortClick}
                    />
                  );
                };
                return (
                  <div key={p.id} className="graph-row">
                    {port("in")}
                    <span className="graph-row-label body-medium">{p.label}</span>
                    {users > 0 && (
                      <span className="graph-row-users label-medium" title={t("network.users", { count: users })}>
                        <Icon name="person" small />
                        {users}
                      </span>
                    )}
                    {/* Only admins connect nodes: others only see where this device goes in. */}
                    {admin && port("out")}
                  </div>
                );
              })}
            </section>
          );
        })}

        {locals && positions[DEVICE] && (
          <section
            className={cx("graph-node", "graph-device", activeLocal && "active")}
            style={{ left: positions[DEVICE].x, top: positions[DEVICE].y, width: DEVICE_W }}
            aria-label={t("network.device.title")}
          >
            <div
              className="graph-node-head"
              data-node-head={DEVICE}
              title={t("network.device.headTitle")}
              role="button"
              tabIndex={0}
              aria-label={t("network.device.manage")}
              onKeyDown={(e) => {
                if (e.key !== "Enter" && e.key !== " ") return;
                e.preventDefault();
                setDeviceMenu(true);
              }}
            >
              <span className="graph-node-icon">
                <Icon name="devices" small />
              </span>
              <span className="graph-node-title">
                <span className="title-small">{t("network.device.title")}</span>
                <span className="label-medium">
                  {activeLocal ? activeLocal.name : t("network.device.connections", { count: locals.length })}
                </span>
              </span>
            </div>
            {(() => {
              const me: Port = { node: DEVICE, protocol: DEVICE, side: "out" };
              return (
                <button
                  type="button"
                  className={cx(
                    "graph-port",
                    "out",
                    localEdges.length > 0 && "connected",
                    samePort(source, me) && "source",
                    !!source && linkable(source, me) && "target",
                    samePort(link?.over ?? null, me) && "over",
                  )}
                  data-port="out"
                  data-node={DEVICE}
                  data-protocol={DEVICE}
                  aria-label={t("network.device.outputLabel")}
                  title={t("network.device.outputTitle")}
                  disabled={busy}
                  onClick={onPortClick}
                />
              );
            })()}
          </section>
        )}

        {localEdges.map((e) => (
          <button
            key={e.key}
            type="button"
            className={cx("graph-edge-label", "kind-local", e.connector.id === selectedLocal && "selected")}
            style={{ left: e.mid.x, top: e.mid.y }}
            title={`${e.connector.name}: ${e.exit.label}`}
            onClick={() => {
              setPending(null);
              setSelected(null);
              setSelectedLocal(e.connector.id === selectedLocal ? null : e.connector.id);
            }}
          >
            {e.connector.mode === "split"
              ? `${e.connector.name} · ${e.exit.country ?? "?"}`
              : e.connector.name}
          </button>
        ))}

        {edges.map(({ connector: c, mid }) => (
          <button
            key={c.id}
            type="button"
            className={cx("graph-edge-label", `kind-${c.kind}`, c.id === selected && "selected")}
            style={{ left: mid.x, top: mid.y }}
            title={c.subtitle}
            onClick={() => {
              setPending(null);
              setSelectedLocal(null);
              setSelected(c.id === selected ? null : c.id);
            }}
          >
            {c.kind} · {c.name}
          </button>
        ))}
        {routeEdges.map((e) => (
          <button
            key={e.key}
            type="button"
            className="graph-edge-label kind-routing"
            style={{ left: e.mid.x, top: e.mid.y }}
            title={t(e.isDefault ? "network.routeTitleDefault" : "network.routeTitle", {
              entry: e.routing.label,
              exit: e.exit.label,
              tag: e.exit.tag,
            })}
            onClick={() => editRouting(e.routing)}
          >
            {e.isDefault ? t("network.routeDefault", { country: e.exit.country ?? "?" }) : (e.exit.country ?? "?")}
          </button>
        ))}
      </div>

      <div className="graph-toolbar" role="toolbar" aria-label={t("network.map")}>
        <IconButton icon="add" label={t("network.zoomIn")} onClick={() => zoomAt(1.25)} />
        <IconButton icon="remove" label={t("network.zoomOut")} onClick={() => zoomAt(0.8)} />
        <IconButton icon="fitScreen" label={t("network.fit")} onClick={() => void fit()} />
        {admin && <IconButton icon="autoArrange" label={t("network.arrange")} onClick={arrange} />}
        {onProviders && <IconButton icon="cloud" label={t("network.providers")} onClick={onProviders} />}
      </div>

      {(selectedEdge || selectedConnector || pendingServers.length > 0) && (
      <div className="graph-side">
      {pendingServers}
      {selectedConnector && (
        <LocalConnectorPanel
          connector={selectedConnector}
          onEdit={() => setLocalDraft({ connector: selectedConnector })}
          onClose={() => setSelectedLocal(null)}
        />
      )}
      {selectedEdge && (
        <div className="graph-panel" role="region" aria-label={t("network.connector")}>
          <div className="graph-panel-text">
            <span className={cx("graph-swatch", `kind-${selectedEdge.connector.kind}`)} />
            <div>
              <div className="title-medium">{selectedEdge.connector.label}</div>
              <div className="body-medium">{selectedEdge.connector.subtitle}</div>
            </div>
          </div>
          <Actions>
            <Button
              icon="sync"
              disabled={busy}
              onClick={() => {
                const c = selectedEdge.connector;
                setDraft({ a: c.a, b: c.b, kind: c.kind, name: c.name, port: c.port });
              }}
            >
              {t("network.reinstall")}
            </Button>
            <Button icon="delete" destructive disabled={busy} onClick={() => forget(selectedEdge.connector)}>
              {t("network.forget")}
            </Button>
            <IconButton icon="close" label={t("common.close")} onClick={() => setSelected(null)} />
          </Actions>
        </div>
      )}
      </div>
      )}
      {!selectedEdge && !selectedConnector && hint && (
        <p className={cx("graph-hint body-small", pending && "active")} aria-live="polite">
          {hint}
        </p>
      )}
    </div>
    {/* Outside the map, so its pointer handling leaves the dialog alone. */}
    {routing && <RoutingEditor node={routing.node} protocol={routing.protocol} onClose={() => setRouting(null)} />}
    {deviceMenu && locals && (
      <DeviceDialog
        connectors={locals}
        onEdit={(connector) => {
          setDeviceMenu(false);
          setLocalDraft({ connector });
        }}
        onClose={() => setDeviceMenu(false)}
      />
    )}
    {localDraft && (
      <LocalConnectorDialog
        draft={localDraft}
        onClose={() => {
          setLocalDraft(null);
          setPending(null);
        }}
      />
    )}
    {draft && (
      <ConnectorDialog
        draft={draft}
        onClose={() => {
          setDraft(null);
          setPending(null);
        }}
      />
    )}
    </>
  );
}
