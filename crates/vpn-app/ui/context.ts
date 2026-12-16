import { createContext, useContext } from "react";
import type {
  AccountItem,
  AppView,
  Done,
  InitData,
  LocalConnectorItem,
  NodeItem,
  ProviderItem,
  SessionView,
  Shown,
  TunnelStatus,
  UserItem,
} from "./api";
import type { ConnectionPhase } from "./connection";

/** The destinations: Home (the connection and the server) first, the app's settings last. */
export type PageName = "home" | "network" | "accounts" | "subscriptions" | "speedtest" | "settings";

/**
 * A page under Home: logging in to a server or setting up a new one (with no login saved);
 * moving the open server or updating it over SSH (its admins).
 */
export type HomeSubPage = "login" | "create" | "move" | "update";

export type RunResult<T> = { ok: true; value: T } | { ok: false; error?: string };

export interface RunOptions {
  /** Don't show a failure as a snackbar: the caller shows it (e.g. in its form). */
  quiet?: boolean;
  /** After a login: go to the Home page, the main screen. */
  enter?: boolean;
}

/** A question before an action: its dialog's title, text and confirming button. */
export interface Ask {
  title: string;
  text: string;
  ok: string;
}

export interface AppContext {
  init: InitData;
  view: AppView;
  busy: boolean;
  /**
   * Run a command with the busy overlay up, apply the view it returns, and say how it went.
   * An unknown host key or certificate asks the user and, if trusted, runs it again.
   */
  run<T>(busy: string, command: () => Promise<Done<T>>, options?: RunOptions): Promise<RunResult<T>>;
  /** Ask, then `run` the command; `onDone` gets its value if it succeeds. */
  confirmRun<T>(
    ask: Ask,
    busy: string,
    command: () => Promise<Done<T>>,
    options?: RunOptions & { onDone?: (value: T) => void },
  ): void;
  /** Call a command that changes nothing (e.g. a check); a failure becomes a snackbar. */
  attempt<T>(command: () => Promise<T>): Promise<RunResult<T>>;
  /** Show a link, config or key to copy and scan. */
  show(shown: Shown): void;
  /** Fetch and show something; failures become a snackbar. */
  showFrom(fetch: () => Promise<Shown>): void;
  copy(text: string): void;
  setView(view: AppView): void;
  editNode(node: NodeItem | null): void;
  editAccount(account: AccountItem | null): void;
  /** Edit a cloud account, or add one (`null`); `onAdded` gets a new one's id. */
  editProvider(provider: ProviderItem | null, onAdded?: (id: string) => void): void;
  /** Add or change the server's DNS provider; `onSaved` runs once it is saved. */
  editDnsProvider(onSaved?: () => void): void;
  /** This device's VPN connection. */
  tunnel: TunnelStatus;
  /** Connect this device through a protocol user (after asking, when it replaces another). */
  connect(user: UserItem): void;
  /** Connect this device through a local connector of the account (after asking, when it replaces another). */
  connectLocal(connector: LocalConnectorItem): void;
  disconnect(): void;
  /** What the connection is doing, for people (see connection.ts). */
  phase: ConnectionPhase;
  /** Why the last connection failed or ended by itself, until the next one or dismissed. */
  tunnelError: string | null;
  dismissTunnelError(): void;
  /** Go to a destination; for Home, optionally straight to one of its sub-pages. */
  navigate(page: PageName, sub?: HomeSubPage): void;
}

export const Ctx = createContext<AppContext | null>(null);

export function useApp(): AppContext {
  const ctx = useContext(Ctx);
  if (!ctx) throw new Error("useApp outside the app");
  return ctx;
}

/** The open server; pages only render with one. */
export function useSession(): SessionView | null {
  return useApp().view.session;
}

/** `"name"`, as the messages quote names. */
export const q = (s: string) => JSON.stringify(s);
