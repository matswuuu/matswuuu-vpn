// This device's VPN connection: what it goes through, and a way to start or end it.
import { useState } from "react";
import { canConnect, type TunnelStatus, type UserItem } from "../api";
import { useApp, useSession } from "../context";
import { Actions, Button, Card, Icon, ListItem, Select, Spinner } from "../m3/components";

const time = (unix: number) => new Date(unix * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });

const LAST_USER = "connect.user";

/** What the connection goes through and how it is going; nothing when off. */
function tunnelText(tunnel: TunnelStatus): string {
  switch (tunnel.state) {
    case "off":
      return "";
    case "connecting":
      return `${tunnel.label}\n${tunnel.step}`;
    case "on":
      return `${tunnel.label}\n${tunnel.detail} · since ${time(tunnel.since)}`;
  }
}

/** Shown while connecting or connected. */
export function TunnelCard() {
  const { tunnel, disconnect } = useApp();
  switch (tunnel.state) {
    case "off":
      return null;
    case "connecting":
      return (
        <Card selected>
          <ListItem icon="vpnLock" headline="Connecting…" supporting={tunnelText(tunnel)}>
            <Spinner />
          </ListItem>
        </Card>
      );
    case "on":
      return (
        <Card selected>
          <ListItem icon="vpnLock" headline="Connected" supporting={tunnelText(tunnel)} />
          <Actions>
            <Button variant="filled" icon="power" onClick={disconnect}>
              Disconnect
            </Button>
          </Actions>
        </Card>
      );
  }
}

/** The main screen's big power button, with the VPN user it connects through. */
export function ConnectPanel() {
  const session = useSession();
  const { tunnel, connect, disconnect, init } = useApp();
  const [chosen, setChosen] = useState(() => localStorage.getItem(LAST_USER) ?? "");
  if (!session) return null;

  // The account's own users first; admins may also use everyone else's.
  const usable = session.users.filter((u) => canConnect(init.tunnelSupport, u.backend));
  const mine = usable.filter((u) => u.account === session.accountId);
  const candidates: UserItem[] = session.admin ? [...mine, ...usable.filter((u) => !mine.includes(u))] : mine;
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

  const state = tunnel.state;
  const disabled = state === "off" && !user;
  const title = state === "on" ? "Connected" : state === "connecting" ? "Connecting…" : "Not connected";
  const detail = tunnelText(tunnel);

  return (
    <div className="connect-panel">
      <button
        type="button"
        className={`connect-button state-layer ${state}`}
        disabled={disabled}
        aria-label={state === "off" ? "Connect" : "Disconnect"}
        onClick={press}
      >
        {state === "connecting" && <Spinner />}
        <Icon name="power" />
      </button>
      <span className="headline-small">{title}</span>
      {detail && <span className="body-medium pre-line center">{detail}</span>}
      {candidates.length > 1 && (
        <div className="connect-select">
          <Select
            label="Connect through"
            value={user?.id ?? ""}
            disabled={state !== "off"}
            options={candidates.map((u) => ({ value: u.id, label: `${u.name} · ${u.label}` }))}
            onChange={choose}
          />
        </div>
      )}
    </div>
  );
}
