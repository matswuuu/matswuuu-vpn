// This device's VPN connection: the Home page's status and button, what it connects
// through, the details of where it connects, and a slim banner for the other pages.
import { useState, type ReactNode } from "react";
import {
  canConnect,
  canConnectLocal,
  type LocalConnectorItem,
  type LocalExitItem,
  type NodeItem,
  type SessionView,
  type TunnelStatus,
  type UserItem,
} from "../api";
import { isTransient, PHASE_ICON, PHASE_TEXT, duration, type ConnectionPhase } from "../connection";
import { q, useApp, type HomeSubPage } from "../context";
import { useElapsed } from "../dialogs/common";
import { ConnectionPicker, LocalConnectionPicker, PingTrailing, PlaceAvatar, pingText } from "../dialogs/ConnectionPicker";
import { useT } from "../i18n";
import { usePings, type Pings } from "../ping";
import { Button, Icon, IconButton, ListButton, Spinner, type Detail } from "../m3/components";
import { protocolIcon } from "../m3/icons";

const LAST_USER = "connect.user";

/** Time connected so far, ticking; 0 while not connected. */
function useConnectedFor(tunnel: TunnelStatus): number {
  const on = tunnel.state === "on";
  return useElapsed(on ? tunnel.since * 1000 : 0, on);
}

/** Where a protocol user connects to: its node (with its country) and protocol. */
function placeOf(session: SessionView | null, u: UserItem) {
  const node = session?.nodes.find((n) => n.id === u.node);
  const protocol = node?.protocols.find((p) => p.id === u.protocol);
  return { node: node?.name ?? u.label, country: node?.country ?? null, protocol: protocol ?? null };
}

/** A country's name in the UI's language, from its ISO code; the code where that is unknown. */
export function countryName(code: string, locale: string): string {
  try {
    return new Intl.DisplayNames([locale], { type: "region" }).of(code) ?? code;
  } catch {
    return code;
  }
}

/** The state's icon, or a spinner while it changes. */
function PhaseIcon({ phase }: { phase: ConnectionPhase }) {
  return isTransient(phase) ? <Spinner small /> : <Icon name={PHASE_ICON[phase]} />;
}

/** The connections this device can use, the one chosen, and how far each one's server is. */
export interface ConnectionChoice {
  /**
   * The account's local connectors this device can use: what Home connects through and lists.
   * Its subscriptions are listed instead only when it can't have any (see `localOnly`).
   */
  locals: LocalConnectorItem[];
  /**
   * Home offers only local connectors ("This device" on the Network page), never the account's
   * subscriptions: for admins, on a server that has them. Other accounts, and older servers
   * without local connectors, keep picking a subscription.
   */
  localOnly: boolean;
  /** The local connector in use or chosen, when there are any. */
  local: LocalConnectorItem | undefined;
  candidates: UserItem[];
  /**
   * In use while connected (if this account may see it); else the one chosen last, or the first.
   * With local connectors: the chosen one's subscription (a split one's default exit, or its first).
   */
  user: UserItem | undefined;
  /** Choose a subscription, or a local connector. */
  choose(id: string): void;
  pings: Pings;
  pinging: boolean;
  ping(): Promise<Pings>;
}

/** The subscription that stands for local connector `c`: its one, its default exit, or its first. */
function mainExit(c: LocalConnectorItem): LocalExitItem | undefined {
  return c.exits.find((e) => e.default && e.node) ?? c.exits.find((e) => e.node);
}

/** What the Home page connects through, shared by its parts. */
export function useConnectionChoice(): ConnectionChoice {
  const { view, tunnel, init } = useApp();
  const session = view.session;
  const [chosen, setChosen] = useState(() => localStorage.getItem(LAST_USER) ?? "");
  // Only the account's own users, even for admins: everyone else's are theirs to use.
  const candidates: UserItem[] = (session?.users ?? []).filter(
    (u) => u.account === session?.accountId && canConnect(init.tunnelSupport, u.backend),
  );
  const locals = (session?.localConnectors ?? []).filter((c) => canConnectLocal(init.tunnelSupport, c));
  const localOnly = !!session?.admin && session.localConnectors !== null;
  const { pings, pinging, ping } = usePings(candidates);
  const active = tunnel.state !== "off" ? tunnel.user : null;
  const local =
    locals.length === 0
      ? undefined
      : active
        ? locals.find((c) => c.id === active)
        : (locals.find((c) => c.id === chosen) ?? locals[0]);
  // A subscription only stands for itself while it is the one connected (from elsewhere), or
  // where Home still offers subscriptions.
  const user = local
    ? candidates.find((u) => u.id === mainExit(local)?.user)
    : active
      ? candidates.find((u) => u.id === active)
      : localOnly
        ? undefined
        : (candidates.find((u) => u.id === chosen) ?? candidates[0]);
  const choose = (id: string) => {
    setChosen(id);
    localStorage.setItem(LAST_USER, id);
  };
  return { locals, localOnly, local, candidates, user, choose, pings, pinging, ping };
}

/**
 * The Home page's main part, in order of what matters: the state and the button that connects or
 * disconnects. What it connects through is `ConnectionThrough`, at the bottom of the screen.
 */
export function ConnectionHero({ choice }: { choice: ConnectionChoice }) {
  const t = useT();
  const { view, tunnel, connect, connectLocal, disconnect, phase, tunnelError, dismissTunnelError } = useApp();
  const session = view.session;
  const connectedFor = useConnectedFor(tunnel);
  const { local, user, choose } = choice;

  const on = tunnel.state !== "off";
  const press = () => {
    if (on) disconnect();
    else if (local) {
      choose(local.id);
      connectLocal(local);
    } else if (user) {
      choose(user.id);
      connect(user);
    }
  };

  const toggleLabel = !on
    ? t("workspace.tunnel.connect")
    : phase === "connected"
      ? t("workspace.tunnel.disconnect")
      : t("home.stopConnecting");

  let supporting: ReactNode;
  if (phase === "connected") {
    supporting = (
      <span className="title-large tabular on-surface" aria-label={t("home.connectedFor", { time: duration(connectedFor) })}>
        {duration(connectedFor)}
      </span>
    );
  } else if (phase === "error") {
    supporting = (
      <div className="conn-error">
        <p className="body-medium pre-line" role="alert">
          {tunnelError}
        </p>
        <Button onClick={dismissTunnelError}>{t("common.dismiss")}</Button>
      </div>
    );
  } else if (tunnel.state === "connecting") {
    supporting = (
      <p className="body-medium" aria-live="polite">
        {tunnel.step}
      </p>
    );
  }

  // Not logged in to any server (and no tunnel left running): nothing to connect, so no button or state.
  const loggedOut = !session && !view.remote && !on;

  return (
    <section className="conn-hero" data-phase={phase} aria-label={t("home.status")}>
      {!loggedOut && (
        <>
          <div className="conn-toggle-wrap">
            <svg className="conn-ring" viewBox="0 0 100 100" aria-hidden="true">
              <circle className="track" cx="50" cy="50" r="48" />
              <circle className="arc" cx="50" cy="50" r="48" pathLength={300} />
            </svg>
            <button
              type="button"
              className="conn-toggle state-layer"
              disabled={on ? phase === "disconnecting" : !local && !user}
              aria-label={toggleLabel}
              title={toggleLabel}
              onClick={press}
            >
              <Icon name="power" />
            </button>
          </div>
          <div className="conn-status">
            <h2 className="conn-status-title headline-small" aria-live="polite">
              <PhaseIcon phase={phase} />
              <span>{t(PHASE_TEXT[phase])}</span>
            </h2>
            {supporting}
          </div>
        </>
      )}
    </section>
  );
}

/**
 * What the connection goes through: a button opening the list to choose another from, or what
 * to do when there is nothing to connect through.
 */
export function ConnectionThrough({ choice, onSub }: { choice: ConnectionChoice; onSub: (sub: HomeSubPage) => void }) {
  const t = useT();
  const { view, tunnel, connect, connectLocal, init, attempt, phase, navigate, busy } = useApp();
  const session = view.session;
  const [picking, setPicking] = useState(false);
  const { locals, localOnly, local, candidates, user, choose, pings, pinging, ping } = choice;
  const active = tunnel.state !== "off" ? tunnel.user : null;

  const on = tunnel.state !== "off";
  const transient = isTransient(phase);

  /** Open the connection list, measuring the pings it is sorted by again. */
  const openPicker = () => {
    setPicking(true);
    void attempt(ping);
  };
  const pick = (u: UserItem) => {
    setPicking(false);
    choose(u.id);
    // The same connection again changes nothing; another one connects (or switches to it).
    if (!(on && u.id === active)) connect(u);
  };
  const pickLocal = (c: LocalConnectorItem) => {
    setPicking(false);
    choose(c.id);
    if (!(on && c.id === active)) connectLocal(c);
  };

  // What it connects through; when nothing can, what to do about it.
  let through: ReactNode;
  if (local) {
    const exit = mainExit(local);
    const node = session?.nodes.find((n) => n.id === exit?.node);
    const protocol = local.mode === "simple" ? node?.protocols.find((p) => p.id === exit?.protocol) : null;
    const ms = user ? pingText(t, pings, pinging, user) : "";
    const canPick = !transient && !busy;
    const overline = on ? t("home.connectedThrough") : t("workspace.tunnel.through");
    through = (
      <div className="conn-server">
        <ListButton
          filled
          leading={
            local.mode === "split" ? (
              <PlaceAvatar country={null} icon="altRoute" />
            ) : (
              <PlaceAvatar country={exit?.country ?? null} protocol={protocol} />
            )
          }
          overline={overline}
          headline={local.name}
          supporting={local.subtitle}
          trailing={<PingTrailing t={t} pings={pings} pinging={pinging} user={user} />}
          disabled={!canPick}
          label={`${overline}: ${[local.name, local.subtitle, ms].filter(Boolean).join(", ")}`}
          onClick={openPicker}
        />
      </div>
    );
  } else if (user || on) {
    const place = user ? placeOf(session, user) : { node: tunnel.state !== "off" ? tunnel.label : "", country: null, protocol: null };
    const secondary = user ? [place.protocol?.label, user.name].filter(Boolean).join(" · ") : "";
    const ms = user ? pingText(t, pings, pinging, user) : "";
    const choices = localOnly ? locals.length : candidates.length;
    const canPick = !!session && choices > 0 && !transient && !busy;
    const overline = on ? t("home.connectedThrough") : t("workspace.tunnel.through");
    through = (
      <div className="conn-server">
        <ListButton
          filled
          leading={<PlaceAvatar country={place.country} protocol={place.protocol} />}
          overline={overline}
          headline={place.node}
          supporting={secondary || undefined}
          trailing={<PingTrailing t={t} pings={pings} pinging={pinging} user={user} />}
          disabled={!canPick}
          label={`${overline}: ${[place.node, secondary, ms].filter(Boolean).join(", ")}`}
          onClick={openPicker}
        />
      </div>
    );
  } else if (!session && view.remote) {
    // Logged in, but its server couldn't be opened: its card says so and opens it again.
    through = (
      <div className="conn-empty">
        <p className="body-medium">{t("home.serverNotOpenText", { name: q(view.remote.name) })}</p>
      </div>
    );
  } else if (!session) {
    through = (
      <div className="conn-empty">
        <p className="body-medium">{t("home.noServerText")}</p>
        <div className="actions">
          <Button variant="tonal" disabled={busy} onClick={() => onSub("login")}>
            {t("workspace.logInToServer")}
          </Button>
          <Button variant="filled" disabled={busy} onClick={() => onSub("create")}>
            {t("workspace.createNew")}
          </Button>
        </div>
      </div>
    );
  } else if (localOnly) {
    through = (
      <div className="conn-empty">
        <p className="body-medium">{t("home.noDeviceConnections")}</p>
        {init.tunnelSupport.note && <p className="body-small">{init.tunnelSupport.note}</p>}
        <div className="actions">
          <Button variant="tonal" onClick={() => navigate("network")}>
            {t("home.openNetwork")}
          </Button>
        </div>
      </div>
    );
  } else {
    through = (
      <div className="conn-empty">
        <p className="body-medium">{t(session.admin ? "home.noConnectionsAdmin" : "home.noConnectionsUser")}</p>
        {init.tunnelSupport.note && <p className="body-small">{init.tunnelSupport.note}</p>}
        <div className="actions">
          <Button variant="tonal" onClick={() => navigate(session.admin ? "accounts" : "subscriptions")}>
            {t(session.admin ? "home.openAccounts" : "home.openSubscriptions")}
          </Button>
        </div>
      </div>
    );
  }

  return (
    <>
      {through}
      {picking && locals.length > 0 && (
        <LocalConnectionPicker
          connectors={locals}
          users={candidates}
          pings={pings}
          pinging={pinging}
          current={local?.id ?? null}
          onPick={pickLocal}
          onEdit={() => navigate("network")}
          onRefresh={() => void attempt(ping)}
          onClose={() => setPicking(false)}
        />
      )}
      {picking && locals.length === 0 && !localOnly && (
        <ConnectionPicker
          users={candidates}
          pings={pings}
          pinging={pinging}
          current={user?.id ?? null}
          onPick={pick}
          onRefresh={() => void attempt(ping)}
          onClose={() => setPicking(false)}
        />
      )}
    </>
  );
}

/**
 * The server this device connects (or would connect) through: where it is and how it is reached;
 * then the account's traffic. Shown in
 * the server's card on the Home page; none while not logged in or with nothing to connect through.
 */
export function useServerDetails(choice: ConnectionChoice, onRoute: (node: NodeItem) => void): Detail[] {
  const t = useT();
  const { view, tunnel } = useApp();
  const session = view.session;
  const { user } = choice;
  if (!session || (!user && tunnel.state === "off")) return [];
  const node = user ? session.nodes.find((n) => n.id === user.node) : undefined;
  const protocol = node?.protocols.find((p) => p.id === user?.protocol);
  const country = node?.country ? countryName(node.country, t.locale) : null;
  const host = node?.connection ? (node.connection.publicHost ?? node.connection.host) : null;
  const rows: (Detail | null)[] = [
    {
      icon: "locationOn",
      label: t("home.location"),
      value: node ? [node.name, country].filter(Boolean).join(" · ") : tunnel.state !== "off" ? tunnel.label : "",
      action: node ? <IconButton icon="route" label={t("home.route.open")} onClick={() => onRoute(node)} /> : undefined,
    },
    host ? { icon: "dns", label: t("home.address"), value: host } : null,
    choice.local?.mode === "split"
      ? { icon: "altRoute", label: t("network.device.split"), value: choice.local.subtitle }
      : protocol
        ? { icon: protocolIcon(protocol), label: t("home.protocol"), value: protocol.label }
        : null,
    {
      icon: "swapVert",
      label: t("home.traffic"),
      value: (
        <span className="detail-value-tags">
          <span>{session.traffic}</span>
          {session.limited && <span className="tag error label-medium">{t("accounts.subs.limitReached")}</span>}
        </span>
      ),
    },
  ];
  return rows.filter((r): r is Detail => r !== null && r.value !== "");
}

/**
 * The connection on pages other than Home, while there is one: its state, what it goes through,
 * and a way to end it.
 */
export function ConnectionBanner() {
  const t = useT();
  const { tunnel, disconnect, phase } = useApp();
  const connectedFor = useConnectedFor(tunnel);
  if (tunnel.state === "off") return null;
  const title =
    phase === "connected" ? `${t(PHASE_TEXT[phase])} · ${duration(connectedFor)}` : t(PHASE_TEXT[phase]);
  return (
    <div className="conn-banner" data-phase={phase} role="status">
      <PhaseIcon phase={phase} />
      <span className="list-text">
        <span className="title-small tabular">{title}</span>
        <span className="body-medium">{tunnel.state === "connecting" ? `${tunnel.label} · ${tunnel.step}` : tunnel.label}</span>
      </span>
      <Button icon="power" disabled={phase === "disconnecting"} onClick={disconnect}>
        {phase === "connected" ? t("workspace.tunnel.disconnect") : t("home.stopConnecting")}
      </Button>
    </div>
  );
}
