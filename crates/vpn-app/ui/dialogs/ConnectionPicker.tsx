// Choosing the connection to go through: every server with its ping, the fastest first. A
// bottom sheet on phones, a dialog on larger windows.
import type { LocalConnectorItem, ProtocolItem, UserItem } from "../api";
import { useSession } from "../context";
import { useT, type Translate } from "../i18n";
import { Actions, Button, IconButton, Icon, LinearProgress, Dialog } from "../m3/components";
import { protocolIcon, type IconName } from "../m3/icons";
import type { Pings } from "../ping";

/** How far `u`'s server is, once measured. */
export function pingText(t: Translate, pings: Pings, pinging: boolean, u: UserItem): string {
  const p = pings[u.id];
  if (p?.ms != null) return t("workspace.tunnel.ping", { ms: p.ms });
  if (p) return t("workspace.tunnel.noAnswer");
  return pinging ? t("workspace.tunnel.pinging") : "";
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
  /** Change them (on the network map); admins only. */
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
          const ms = user ? pingText(t, pings, pinging, user) : "";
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
                {ms && <span className="conn-ping label-large">{ms}</span>}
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
  const sorted = [...users].sort((a, b) => pingOf(a, pings) - pingOf(b, pings));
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
        {sorted.map((u) => {
          const node = session?.nodes.find((n) => n.id === u.node);
          const protocol = node?.protocols.find((p) => p.id === u.protocol);
          const selected = u.id === current;
          const ms = pingText(t, pings, pinging, u);
          return (
            <li key={u.id}>
              <button
                type="button"
                className={selected ? "picker-item state-layer selected" : "picker-item state-layer"}
                aria-current={selected ? "true" : undefined}
                onClick={() => onPick(u)}
              >
                <PlaceAvatar country={node?.country ?? null} protocol={protocol} />
                <span className="list-text">
                  <span className="title-medium">{node?.name ?? u.label}</span>
                  <span className="body-medium">{[protocol?.label, u.name].filter(Boolean).join(" · ")}</span>
                </span>
                {ms && <span className="conn-ping label-large">{ms}</span>}
                {selected && <Icon name="check" />}
              </button>
            </li>
          );
        })}
      </ul>
    </Dialog>
  );
}
