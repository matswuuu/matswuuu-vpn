// What this device's VPN connection is doing, as people see it. The tunnel itself reports
// three states (off, connecting, on); what the app asked of it tells the rest apart: a
// "connecting" after a disconnect request is disconnecting, one while switching from a working
// connection is reconnecting, and an "off" that says why is an error.
import type { TunnelStatus } from "./api";
import type { IconName } from "./m3/icons";
import type { MessageKey } from "./i18n";

export type ConnectionPhase =
  | "disconnected"
  | "connecting"
  | "reconnecting"
  | "connected"
  | "disconnecting"
  | "error";

/** What the app asked the tunnel to do last, until it settles. */
export type TunnelIntent = "none" | "switch" | "disconnect";

export function connectionPhase(tunnel: TunnelStatus, intent: TunnelIntent, error: string | null): ConnectionPhase {
  switch (tunnel.state) {
    case "off":
      return error ? "error" : "disconnected";
    case "on":
      return "connected";
    case "connecting":
      return intent === "disconnect" ? "disconnecting" : intent === "switch" ? "reconnecting" : "connecting";
  }
}

/** Whether the phase is on its way somewhere: the button waits, a progress indicator runs. */
export const isTransient = (phase: ConnectionPhase) =>
  phase === "connecting" || phase === "reconnecting" || phase === "disconnecting";

/** Each phase's name and icon: the state is never told by color alone. */
export const PHASE_TEXT: Record<ConnectionPhase, MessageKey> = {
  disconnected: "workspace.tunnel.notConnected",
  connecting: "workspace.tunnel.connecting",
  reconnecting: "home.reconnecting",
  connected: "workspace.tunnel.connected",
  disconnecting: "home.disconnecting",
  error: "home.failed",
};

export const PHASE_ICON: Record<ConnectionPhase, IconName> = {
  disconnected: "wifiOff",
  connecting: "sync",
  reconnecting: "sync",
  connected: "checkCircle",
  disconnecting: "sync",
  error: "error",
};

/** A duration as `h:mm:ss`, hours always shown, for a running connection. */
export function duration(ms: number): string {
  const s = Math.floor(ms / 1000);
  const two = (n: number) => String(n).padStart(2, "0");
  return `${Math.floor(s / 3600)}:${two(Math.floor((s % 3600) / 60))}:${two(s % 60)}`;
}
