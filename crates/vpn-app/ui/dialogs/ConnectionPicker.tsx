// Choosing the connection to go through: every server with its ping, the fastest first. A
// bottom sheet on phones, a dialog on larger windows.
import { useState } from "react";
import type { LocalConnectorItem, NodeItem, ProtocolItem, UserItem } from "../api";
import { useSession } from "../context";
import { useT, type Translate } from "../i18n";
import { Actions, Button, IconButton, Icon, LinearProgress, Dialog, Menu, Spinner, type MenuItem } from "../m3/components";
import { protocolIcon, type IconName } from "../m3/icons";
import type { Pings } from "../ping";

/** How far `u`'s server is, once measured. */
export function pingText(t: Translate, pings: Pings, pinging: boolean, u: UserItem): string {
  const p = pings[u.id];
  if (p?.ms != null) return t("workspace.tunnel.ping", { ms: p.ms });
  if (p) return t("workspace.tunnel.noAnswer");
  return pinging ? t("workspace.tunnel.pinging") : "";
}

/** `u`'s ping at the end of its row: a spinner while it's being measured. */
export function PingTrailing({ t, pings, pinging, user }: { t: Translate; pings: Pings; pinging: boolean; user?: UserItem | null }) {
  if (!user) return null;
  if (pinging && !pings[user.id]) return <Spinner small />;
  const ms = pingText(t, pings, pinging, user);
  return ms ? <span className="conn-ping label-large">{ms}</span> : null;
}

// Square country flags (flag-icons, MIT), by lowercase ISO code; only URLs, each loaded when shown.
const FLAGS = import.meta.glob<string>("../../node_modules/flag-icons/flags/1x1/*.svg", {
  eager: true,
  query: "?url&no-inline",
  import: "default",
});

/** `country`'s flag, if there is one for that code. */
export function flagUrl(country: string): string | undefined {
  return FLAGS[`../../node_modules/flag-icons/flags/1x1/${country.toLowerCase()}.svg`];
}

/**
 * A location's avatar: its country's flag (or code, without one), or a generic icon; with the
 * protocol's logo in a badge at its bottom right.
 */
export function PlaceAvatar({
  country,
  protocol,
  icon = "vpnLock",
}: {
  country: string | null;
  protocol?: ProtocolItem | null;
  /** Without a country. */
  icon?: IconName;
}) {
  const flag = country ? flagUrl(country) : undefined;
  return (
    <span className="place-avatar" aria-hidden="true">
      {flag ? (
        <img className="avatar flag" src={flag} alt="" draggable={false} />
      ) : country ? (
        <span className="avatar secondary country">{country}</span>
      ) : (
        <span className="avatar secondary">
          <Icon name={icon} />
        </span>
      )}
      {protocol && (
        <span className="place-badge">
          <Icon name={protocolIcon(protocol)} small />
        </span>
      )}
    </span>
  );
}

/**
 * Choosing the local connector to go through: the account's ways of connecting its devices,
 * as drawn on the network map, in their order there. A simple one shows its server's ping; a
 * split one its default exit's.
 */
export function LocalConnectionPicker({
  connectors,
  users,
  pings,
  pinging,
  current,
  onPick,
  onEdit,
  onRefresh,
  onClose,
}: {
  connectors: LocalConnectorItem[];
  /** The account's subscriptions, for their pings. */
  users: UserItem[];
  pings: Pings;
  pinging: boolean;
  current: string | null;
  onPick: (connector: LocalConnectorItem) => void;
  /** Change them (on the network map). */
  onEdit?: () => void;
  onRefresh: () => void;
  onClose: () => void;
}) {
  const t = useT();
  const session = useSession();
  return (
    <Dialog
      title={t("workspace.tunnel.through")}
      dismissText=""
      sheetWhenCompact
      onDismiss={onClose}
      headerAction={
        <IconButton icon="sync" label={t("workspace.tunnel.measureAgain")} disabled={pinging} onClick={onRefresh} />
      }
    >
      {pinging && <LinearProgress label={t("workspace.tunnel.pinging")} />}
      <ul className="picker-list" aria-label={t("workspace.tunnel.through")}>
        {connectors.map((c) => {
          const exit = c.exits.find((e) => e.default && e.node) ?? c.exits.find((e) => e.node);
          const node = session?.nodes.find((n) => n.id === exit?.node);
          const protocol = node?.protocols.find((p) => p.id === exit?.protocol);
          const user = users.find((u) => u.id === exit?.user);
          const selected = c.id === current;
          return (
            <li key={c.id}>
              <button
                type="button"
                className={selected ? "picker-item state-layer selected" : "picker-item state-layer"}
                aria-current={selected ? "true" : undefined}
                onClick={() => onPick(c)}
              >
                {c.mode === "split" ? (
                  <PlaceAvatar country={null} icon="altRoute" />
                ) : (
                  <PlaceAvatar country={exit?.country ?? null} protocol={protocol} />
                )}
                <span className="list-text">
                  <span className="title-medium">{c.name}</span>
                  <span className="body-medium">{c.subtitle}</span>
                </span>
                <PingTrailing t={t} pings={pings} pinging={pinging} user={user} />
                {selected && <Icon name="check" />}
              </button>
            </li>
          );
        })}
      </ul>
      {onEdit && (
        <Actions start>
          <Button icon="devices" onClick={onEdit}>
            {t("network.device.editOnMap")}
          </Button>
        </Actions>
      )}
    </Dialog>
  );
}

/** `u`'s ping, for sorting: servers that didn't answer go last. */
const pingOf = (u: UserItem, pings: Pings) => pings[u.id]?.ms ?? Infinity;

/** One server in the list: the connections whose nodes share an address, the fastest first. */
interface ServerGroup {
  key: string;
  nodes: NodeItem[];
  users: UserItem[];
}

/** Where `node` is reached: its public address, else the one it is managed at, else itself. */
function addressOf(node: NodeItem | undefined, u: UserItem): string {
  const c = node?.connection;
  const host = c?.publicHost ?? c?.host;
  return host ? `host:${host.trim().toLowerCase()}` : `node:${u.node}`;
}

/** `users` by their server's address, the fastest server first. */
function groupByServer(users: UserItem[], nodes: NodeItem[], pings: Pings): ServerGroup[] {
  const groups = new Map<string, ServerGroup>();
  for (const u of [...users].sort((a, b) => pingOf(a, pings) - pingOf(b, pings))) {
    const node = nodes.find((n) => n.id === u.node);
    const key = addressOf(node, u);
    let g = groups.get(key);
    if (!g) groups.set(key, (g = { key, nodes: [], users: [] }));
    if (node && !g.nodes.includes(node)) g.nodes.push(node);
    g.users.push(u);
  }
  // Insertion order follows each server's fastest connection.
  return [...groups.values()];
}

/** How a connection is told apart from the others on its server: its protocol, then its name if needed. */
function protocolLabel(u: UserItem, protocol: ProtocolItem | undefined, siblings: { u: UserItem; protocol?: ProtocolItem }[]): string {
  const label = protocol?.label ?? u.label;
  const twins = siblings.filter((s) => (s.protocol?.label ?? s.u.label) === label).length > 1;
  return twins && u.name ? `${label} · ${u.name}` : label;
}

/** The protocol dropdown at the end of a server's row: picking one connects through it. */
function ProtocolDropdown({
  server,
  options,
  chosen,
  pings,
  pinging,
  onPick,
}: {
  server: string;
  options: { u: UserItem; protocol?: ProtocolItem; label: string }[];
  chosen: { u: UserItem; protocol?: ProtocolItem; label: string };
  pings: Pings;
  pinging: boolean;
  onPick: (user: UserItem) => void;
}) {
  const t = useT();
  const [anchor, setAnchor] = useState<HTMLElement | null>(null);
  const items: MenuItem[] = options.map((o) => ({
    label: o.label,
    icon: o.protocol ? protocolIcon(o.protocol) : undefined,
    trailing: pingText(t, pings, pinging, o.u) || undefined,
    selected: o.u.id === chosen.u.id,
    onClick: () => onPick(o.u),
  }));
  return (
    <>
      <button
        type="button"
        className="protocol-chip state-layer label-large"
        aria-label={t("workspace.tunnel.protocolOf", { name: server, protocol: chosen.label })}
        aria-haspopup="menu"
        aria-expanded={anchor !== null}
        onClick={(e) => setAnchor(anchor ? null : e.currentTarget)}
      >
        <span className="protocol-chip-label">{chosen.label}</span>
        <Icon name="expandMore" small />
      </button>
      {anchor && <Menu anchor={anchor} items={items} onClose={() => setAnchor(null)} />}
    </>
  );
}

/**
 * Choosing the connection to go through: one row per server (nodes at the same address are one
 * server), the fastest first. A server with several protocols has a dropdown to choose one; the
 * row itself connects through the current one there, else the fastest.
 */
export function ConnectionPicker({
  users,
  pings,
  pinging,
  current,
  onPick,
  onRefresh,
  onClose,
}: {
  users: UserItem[];
  pings: Pings;
  pinging: boolean;
  /** The connection chosen now, marked in the list. */
  current: string | null;
  onPick: (user: UserItem) => void;
  /** Measure the pings again. */
  onRefresh: () => void;
  onClose: () => void;
}) {
  const t = useT();
  const session = useSession();
  const groups = groupByServer(users, session?.nodes ?? [], pings);
  return (
    <Dialog
      title={t("workspace.tunnel.through")}
      dismissText=""
      sheetWhenCompact
      onDismiss={onClose}
      headerAction={
        <IconButton
          icon="sync"
          label={t("workspace.tunnel.measureAgain")}
          disabled={pinging}
          onClick={onRefresh}
        />
      }
    >
      {pinging && <LinearProgress label={t("workspace.tunnel.pinging")} />}
      <ul className="picker-list" aria-label={t("workspace.tunnel.through")}>
        {groups.map((g) => {
          const withProtocols = g.users.map((u) => ({
            u,
            protocol: g.nodes.find((n) => n.id === u.node)?.protocols.find((p) => p.id === u.protocol),
          }));
          const options = withProtocols.map((o) => ({ ...o, label: protocolLabel(o.u, o.protocol, withProtocols) }));
          // The row goes through the current connection when it's on this server, else the fastest.
          const chosen = options.find((o) => o.u.id === current) ?? options[0]!;
          const selected = chosen.u.id === current;
          const node = g.nodes.find((n) => n.id === chosen.u.node) ?? g.nodes[0];
          const name = node?.name ?? chosen.u.label;
          const several = options.length > 1;
          const supporting = several
            ? t("workspace.tunnel.protocols", { count: options.length })
            : [chosen.protocol?.label, chosen.u.name].filter(Boolean).join(" · ");
          return (
            <li key={g.key} className={selected ? "picker-row selected" : "picker-row"}>
              <button
                type="button"
                className="picker-item state-layer"
                aria-current={selected ? "true" : undefined}
                onClick={() => onPick(chosen.u)}
              >
                <PlaceAvatar country={node?.country ?? null} protocol={chosen.protocol} />
                <span className="list-text">
                  <span className="title-medium">{name}</span>
                  <span className="body-medium">{supporting}</span>
                </span>
                <PingTrailing t={t} pings={pings} pinging={pinging} user={chosen.u} />
                {selected && <Icon name="check" />}
              </button>
              {several && (
                <ProtocolDropdown
                  server={name}
                  options={options}
                  chosen={chosen}
                  pings={pings}
                  pinging={pinging}
                  onPick={onPick}
                />
              )}
            </li>
          );
        })}
      </ul>
    </Dialog>
  );
}
