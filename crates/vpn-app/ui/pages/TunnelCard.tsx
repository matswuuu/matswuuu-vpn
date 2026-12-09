// This device's VPN connection: what it goes through, and a way to start or end it.
import { useState } from "react";
import { canConnect, type TunnelStatus, type UserItem } from "../api";
import { useApp, useSession } from "../context";
import { clock, useElapsed } from "../dialogs/common";
import { useT } from "../i18n";
import { fastestUser, usePings } from "../ping";
import { Actions, Button, Card, Icon, ListItem, Select, Spinner } from "../m3/components";

const LAST_USER = "connect.user";

/** What the connection goes through and how it is going; nothing when off. */
function useTunnelText(tunnel: TunnelStatus): string {
  const on = tunnel.state === "on";
  const elapsed = useElapsed(on ? tunnel.since * 1000 : 0, on);
  switch (tunnel.state) {
    case "off":
      return "";
    case "connecting":
      return `${tunnel.label}\n${tunnel.step}`;
    case "on":
      return `${tunnel.label}\n${tunnel.detail} · ${clock(elapsed)}`;
  }
}

/** Shown while connecting or connected. */
export function TunnelCard() {
  const t = useT();
  const { tunnel, disconnect } = useApp();
  const text = useTunnelText(tunnel);
  switch (tunnel.state) {
    case "off":
      return null;
    case "connecting":
      return (
        <Card selected>
          <ListItem icon="vpnLock" headline={t("workspace.tunnel.connecting")} supporting={text}>
            <Spinner />
          </ListItem>
        </Card>
      );
    case "on":
      return (
        <Card selected>
          <ListItem icon="vpnLock" headline={t("workspace.tunnel.connected")} supporting={text} />
          <Actions>
            <Button variant="filled" icon="power" onClick={disconnect}>
              {t("workspace.tunnel.disconnect")}
            </Button>
          </Actions>
        </Card>
      );
  }
}

/** The main screen's big power button, with the VPN user it connects through. */
export function ConnectPanel() {
  const t = useT();
  const session = useSession();
  const { tunnel, connect, disconnect, init, attempt } = useApp();
  const [chosen, setChosen] = useState(() => localStorage.getItem(LAST_USER) ?? "");
  const detail = useTunnelText(tunnel);
  // The account's own users first; admins may also use everyone else's.
  const usable = (session?.users ?? []).filter((u) => canConnect(init.tunnelSupport, u.backend));
  const mine = usable.filter((u) => u.account === session?.accountId);
  const candidates: UserItem[] = session?.admin ? [...mine, ...usable.filter((u) => !mine.includes(u))] : mine;
  // Hooks come before the early return, so logging in and out keeps their order.
  const { pings, pinging, ping } = usePings(candidates);
  // Measured and none answered: nothing to connect to as the fastest.
  const noFastest = Object.keys(pings).length > 0 && !candidates.some((u) => pings[u.id]?.ms != null);
  if (!session) return null;

  const active = tunnel.state !== "off" ? tunnel.user : null;
  const user =
    candidates.find((u) => u.id === (active ?? chosen)) ?? candidates.find((u) => u.id === chosen) ?? candidates[0];

  const choose = (id: string) => {
    setChosen(id);
    localStorage.setItem(LAST_USER, id);
  };

  const press = () => {
    if (tunnel.state !== "off") disconnect();
    else if (user) {
      choose(user.id);
      connect(user);
    }
  };

  /** How far `u`'s server is, once measured. */
  const pingText = (u: UserItem): string => {
    const p = pings[u.id];
    if (p?.ms != null) return t("workspace.tunnel.ping", { ms: p.ms });
    if (p) return t("workspace.tunnel.noAnswer");
    return pinging ? t("workspace.tunnel.pinging") : "";
  };

  /** Ping every connection again, and connect to the one that answers fastest. */
  const fastest = async () => {
    const r = await attempt(ping);
    if (!r.ok) return;
    const best = fastestUser(candidates, r.value);
    if (best) {
      choose(best.id);
      connect(best);
    }
  };

  const state = tunnel.state;
  const disabled = state === "off" && !user;
  const title =
    state === "on"
      ? t("workspace.tunnel.connected")
      : state === "connecting"
        ? t("workspace.tunnel.connecting")
        : t("workspace.tunnel.notConnected");

  return (
    <div className="connect-panel">
      <button
        type="button"
        className={`connect-button state-layer ${state}`}
        disabled={disabled}
        aria-label={state === "off" ? t("workspace.tunnel.connect") : t("workspace.tunnel.disconnect")}
        onClick={press}
      >
        {state === "connecting" && <Spinner />}
        <Icon name="power" />
      </button>
      <span className="headline-small">{title}</span>
      {detail && <span className="body-medium pre-line center">{detail}</span>}
      {user && (
        <span className="connect-ping body-medium" aria-live="polite">
          {pingText(user)}
        </span>
      )}
      {candidates.length > 1 && (
        <div className="connect-select connect-picks">
          <Select
            label={t("workspace.tunnel.through")}
            value={user?.id ?? ""}
            disabled={state !== "off"}
            options={candidates.map((u) => ({
              value: u.id,
              label: [u.name, u.label, pingText(u)].filter(Boolean).join(" · "),
            }))}
            onChange={choose}
          />
          <Button
            variant="outlined"
            icon="networkCheck"
            disabled={state !== "off" || pinging || noFastest}
            onClick={() => void fastest()}
          >
            {pinging ? t("workspace.tunnel.pinging") : t("workspace.tunnel.fastest")}
          </Button>
        </div>
      )}
    </div>
  );
}
