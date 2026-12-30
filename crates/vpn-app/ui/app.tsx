// The window: navigation, the pages, and the dialogs every page shares.
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { writeText } from "@tauri-apps/plugin-clipboard-manager";
import { BackLevel, useBack } from "./back";
import {
  api,
  cmdError,
  errorText,
  onProgress,
  onTunnel,
  type AccountItem,
  type AppView,
  type Done,
  type InitData,
  type LocalConnectorItem,
  type NodeItem,
  type ProviderItem,
  type SessionView,
  type Shown,
  type TrustError,
  type TunnelStatus,
  type UserItem,
} from "./api";
import { connectionPhase, type TunnelIntent } from "./connection";
import {
  Ctx,
  type AppContext,
  type HomeSubPage,
  type PageName,
  type RunOptions,
  type RunResult,
} from "./context";
import { useTauriEvent } from "./hooks";
import { useT, type MessageKey } from "./i18n";
import { useSettings } from "./settings";
import { Button, EmptyState, Navigation, Snackbar, Spinner, useLayout, type Destination } from "./m3/components";
import { UpdateSnackbar } from "./update";
import { AccountEditor } from "./dialogs/AccountEditor";
import {
  applyProgress,
  BusyDialog,
  ConfirmDialog,
  startBusy,
  TrustDialog,
  type Busy,
  type Confirm,
} from "./dialogs/common";
import { NodeEditor } from "./dialogs/NodeEditor";
import { DnsProviderEditor } from "./dialogs/DnsProviderEditor";
import { ProviderEditor } from "./dialogs/ProviderEditor";
import { ResultDialog } from "./dialogs/ResultDialog";
import { AccountsPage } from "./pages/AccountsPage";
import { HomePage } from "./pages/HomePage";
import { NetworkPage } from "./pages/NetworkPage";
import { SettingsPage } from "./pages/SettingsPage";
import { SpeedTestPage } from "./pages/SpeedTest";
import { SubscriptionsPage } from "./pages/SubscriptionsPage";

const DESTINATIONS: Record<PageName, Omit<Destination<PageName>, "label"> & { label: MessageKey }> = {
  home: { page: "home", label: "nav.home", icon: "home", activeIcon: "homeFill" },
  network: { page: "network", label: "nav.network", icon: "hub", activeIcon: "hubFill" },
  accounts: { page: "accounts", label: "nav.accounts", icon: "group", activeIcon: "groupFill" },
  subscriptions: { page: "subscriptions", label: "nav.subscriptions", icon: "rss", activeIcon: "rssFill" },
  speedtest: { page: "speedtest", label: "nav.speedtest", icon: "speed", activeIcon: "speed" },
  settings: { page: "settings", label: "nav.settings", icon: "settings", activeIcon: "settingsFill" },
};

/**
 * Pages shown when logged out, to admins and to other accounts: the connection and the server
 * first, then what the open server manages, the speed test, and the app's settings last. At
 * most five, as a navigation bar holds.
 */
function pagesFor(session: SessionView | null): PageName[] {
  const server: PageName[] = !session ? [] : ["network", session.admin ? "accounts" : "subscriptions"];
  return ["home", ...server, "speedtest", "settings"];
}

const shorten = (s: string, max = 300) => (s.length <= max ? s : s.slice(0, max) + "…");

interface Toast {
  text: string;
  error: boolean;
}

export function App() {
  const t = useT();
  const [init, setInit] = useState<InitData | null>(null);
  const [fatal, setFatal] = useState<string | null>(null);
  // The Rust side words its messages in the UI's language from the start.
  const locale = t.locale;
  const started = useRef(false);
  useEffect(() => {
    if (started.current) return;
    started.current = true;
    api
      .setLocale(locale)
      .then(() => api.init())
      .then(setInit, (e) => setFatal(errorText(e)));
  }, [locale]);
  if (fatal)
    return (
      <div className="splash" role="alert">
        <EmptyState
          icon="error"
          title={t("app.couldNotStartTitle")}
          actions={
            <Button variant="filled" onClick={() => window.location.reload()}>
              {t("common.retry")}
            </Button>
          }
        >
          {fatal}
        </EmptyState>
      </div>
    );
  if (!init)
    return (
      <div className="splash" aria-busy="true">
        <Spinner />
      </div>
    );
  return <Shell init={init} />;
}

function Shell({ init }: { init: InitData }) {
  const t = useT();
  const { wide, navigation } = useLayout();
  // The Rust side shows the VPN's notification (also when connected from the widget).
  const { notificationDetails, awgPortHopping } = useSettings().settings;
  useEffect(() => void api.setNotificationDetails(notificationDetails).catch(() => {}), [notificationDetails]);
  // The Rust side starts AmneziaWG (also from the widget).
  useEffect(() => void api.setAwgPortHopping(awgPortHopping).catch(() => {}), [awgPortHopping]);
  const [view, setView] = useState<AppView>(init.view);
  const [page, setPage] = useState<PageName>("home");
  const [homeSub, setHomeSub] = useState<HomeSubPage | null>(null);
  // Where the connection's state shows: the Home page itself, not one under it.
  const onHomeRef = useRef(true);
  onHomeRef.current = page === "home" && homeSub === null;
  const [busy, setBusy] = useState<Busy | null>(null);
  const [toast, setToast] = useState<Toast | null>(null);
  const [confirm, setConfirm] = useState<Confirm | null>(null);
  const [trust, setTrust] = useState<{ error: TrustError; retry: () => void; reject: () => void } | null>(null);
  const [shown, setShown] = useState<Shown | null>(null);
  const [nodeEditor, setNodeEditor] = useState<{ node: NodeItem | null } | null>(null);
  const [accountEditor, setAccountEditor] = useState<{ account: AccountItem | null } | null>(null);
  const [providerEditor, setProviderEditor] = useState<{
    provider: ProviderItem | null;
    onAdded?: (id: string) => void;
  } | null>(null);
  const [dnsEditor, setDnsEditor] = useState<{ onSaved?: () => void } | null>(null);
  const [tunnel, setTunnel] = useState<TunnelStatus>(init.tunnel);
  const [intent, setIntent] = useState<TunnelIntent>("none");
  const [tunnelError, setTunnelError] = useState<string | null>(
    init.tunnel.state === "off" ? init.tunnel.error : null,
  );
  const toastTimer = useRef<number | undefined>(undefined);

  const say = useCallback((text: string, error: boolean) => {
    window.clearTimeout(toastTimer.current);
    setToast({ text: shorten(text), error });
    toastTimer.current = window.setTimeout(() => setToast(null), error ? 12_000 : 5_000);
  }, []);

  const fail = useCallback((e: unknown) => say(errorText(e), true), [say]);

  /** A connection failed or ended: the Home page shows why; elsewhere a snackbar says it. */
  const tunnelFailed = useCallback(
    (error: string) => {
      setTunnelError(error);
      if (!onHomeRef.current) say(error, true);
    },
    [say],
  );

  // The connection reports every change; one that ends by itself says why. Once it settles,
  // what the app asked of it is done.
  useTauriEvent(onTunnel, (status) => {
    setTunnel(status);
    if (status.state !== "connecting") setIntent("none");
    if (status.state === "off" && status.error) tunnelFailed(status.error);
  });
  // A change may have come before listening started.
  useEffect(() => void api.tunnelStatus().then(setTunnel), []);

  // Another language: the Rust side words its messages in it from now on, and what is shown
  // already (statuses, labels, the server's texts) is fetched again in it.
  const shownLocale = useRef(t.locale);
  useEffect(() => {
    if (shownLocale.current === t.locale) return;
    shownLocale.current = t.locale;
    void api.setLocale(t.locale).then((v) => {
      setView(v);
      if (v.session) api.refresh().then(setView, () => {});
      void api.tunnelStatus().then(setTunnel);
    });
  }, [t.locale]);

  /** Connect through `id` (a protocol user or a local connector) with `call`, named `name` and `label`. */
  const startTunnel = useCallback(
    (id: string, name: string, label: string, call: () => Promise<TunnelStatus>) => {
      const go = () => {
        setTunnelError(null);
        // Connecting while connected replaces that connection: it reconnects.
        setIntent(tunnel.state === "on" ? "switch" : "none");
        return call().then(
          (status) => {
            setTunnel(status);
            if (status.state !== "connecting") setIntent("none");
            if (status.state === "on") say(t("app.connectedThrough", { label: status.label }), false);
          },
          (e) => {
            setIntent("none");
            tunnelFailed(errorText(e));
          },
        );
      };
      if (tunnel.state === "on" && tunnel.user !== id) {
        setConfirm({
          title: t("app.switchTitle"),
          text: t("app.switchText", { current: tunnel.label, user: name, label }),
          ok: t("app.switchOk"),
          action: () => void go(),
        });
      } else {
        void go();
      }
    },
    [tunnel, say, tunnelFailed, t],
  );
  const connect = useCallback(
    (user: UserItem) => startTunnel(user.id, user.name, user.label, () => api.connect(user.id)),
    [startTunnel],
  );
  const connectLocal = useCallback(
    (c: LocalConnectorItem) => startTunnel(c.id, c.name, c.subtitle, () => api.connectLocal(c.id)),
    [startTunnel],
  );

  const disconnect = useCallback(() => {
    setIntent("disconnect");
    setTunnelError(null);
    api.disconnect().then(
      (status) => {
        setTunnel(status);
        setIntent("none");
        say(t("app.disconnected"), false);
      },
      (e) => {
        setIntent("none");
        fail(e);
      },
    );
  }, [say, fail, t]);

  const phase = connectionPhase(tunnel, intent, tunnelError);

  const navigate = useCallback((to: PageName, sub?: HomeSubPage) => {
    setPage(to);
    if (to === "home") setHomeSub(sub ?? null);
  }, []);

  // Long commands report their steps under the busy overlay.
  useTauriEvent(onProgress, (event) => setBusy((b) => (b === null ? b : applyProgress(b, event))));

  const pages = useMemo(() => pagesFor(view.session), [view.session]);
  // Logging out or losing admin rights leaves pages that no longer exist: go Home.
  useEffect(() => {
    if (!pages.includes(page)) setPage("home");
  }, [pages, page]);

  const run = useCallback(
    async <T,>(text: string, command: () => Promise<Done<T>>, options: RunOptions = {}): Promise<RunResult<T>> => {
      setBusy(startBusy(text));
      let result: { done: Done<T> } | { failed: unknown };
      try {
        result = { done: await command() };
      } catch (e) {
        result = { failed: e };
      }
      setBusy(null);
      if ("done" in result) {
        const { done } = result;
        setView(done.view);
        if (done.error) say(done.error, true);
        else if (done.info) say(done.info, false);
        // The Home page, with the connect button, is the main screen after a login.
        if (options.enter && done.view.session) {
          setPage("home");
          setHomeSub(null);
        }
        return { ok: true, value: done.value };
      }
      const error = cmdError(result.failed);
      if (error.kind === "trust") {
        // Settles with the retry's outcome once the user decides, so callers can carry on.
        return new Promise((resolve) =>
          setTrust({
            error,
            retry: () => void run(text, command, options).then(resolve),
            reject: () => resolve({ ok: false }),
          }),
        );
      }
      if (!options.quiet) say(error.message, true);
      return { ok: false, error: error.message };
    },
    [say],
  );

  // Not `busy` itself, which changes with every step: only pages' buttons depend on it.
  const isBusy = busy !== null;
  const ctx = useMemo<AppContext>(
    () => ({
      init,
      view,
      busy: isBusy,
      run,
      confirmRun: (ask, busyText, command, { onDone, ...options } = {}) =>
        setConfirm({
          ...ask,
          action: async () => {
            const r = await run(busyText, command, options);
            if (r.ok) onDone?.(r.value);
          },
        }),
      attempt: <T,>(command: () => Promise<T>) =>
        command().then(
          (value): RunResult<T> => ({ ok: true, value }),
          (e): RunResult<T> => {
            fail(e);
            return { ok: false };
          },
        ),
      show: setShown,
      showFrom: (fetch) => {
        fetch().then(setShown, fail);
      },
      copy: (text) => {
        writeText(text).then(
          () => say(t("app.copied"), false),
          (e) => say(t("app.couldNotCopy", { error: String(e) }), true),
        );
      },
      setView,
      editNode: (node) => setNodeEditor({ node }),
      editAccount: (account) => setAccountEditor({ account }),
      editProvider: (provider, onAdded) => setProviderEditor({ provider, onAdded }),
      editDnsProvider: (onSaved) => setDnsEditor({ onSaved }),
      tunnel,
      connect,
      connectLocal,
      disconnect,
      phase,
      tunnelError,
      dismissTunnelError: () => setTunnelError(null),
      navigate,
    }),
    [init, view, isBusy, run, say, fail, tunnel, connect, connectLocal, disconnect, t, phase, tunnelError, navigate],
  );

  // Report a broken state file, and open the saved server.
  const started = useRef(false);
  useEffect(() => {
    if (started.current) return;
    started.current = true;
    if (init.loadError) say(init.loadError, true);
    const saved = init.view.remote;
    if (saved) void run(t("app.loggingIn", { url: saved.url }), () => api.openServer(), { enter: true });
  }, [init, run, say, t]);

  const onTrusted = () => {
    if (!trust) return;
    const { error, retry, reject } = trust;
    setTrust(null);
    void run(t("app.trusting"), () => api.trust(error)).then((r) => (r.ok ? retry() : reject()));
  };

  // Back leaves another tab for the Home page; while busy it does nothing.
  useBack(BackLevel.tab, () => setPage("home"), page !== "home");
  useBack(BackLevel.busy, () => {}, isBusy);

  // Home's icon carries the connection's state where the page doesn't show: a working
  // connection, or one that failed.
  const homeBadge =
    phase === "connected"
      ? { color: "var(--app-success)", label: t("workspace.tunnel.connected") }
      : phase === "error"
        ? { color: "var(--md-error)", label: t("home.failed") }
        : undefined;
  const destinations = pages.map((p) => ({
    ...DESTINATIONS[p],
    label: t(DESTINATIONS[p].label),
    badge: p === "home" ? homeBadge : undefined,
  }));
  const nav = (
    <Navigation
      kind={navigation}
      label={t("nav.label")}
      brand={{ icon: "shieldLock", name: t("app.name") }}
      destinations={destinations}
      current={page}
      // Choosing Home again leaves the page under it for Home itself.
      onNavigate={(p) => {
        if (p === "home" && page === "home") setHomeSub(null);
        setPage(p);
      }}
    />
  );
  // Above the navigation bar, and above the FAB of the Network and Accounts pages.
  const fab = (page === "network" && !!view.session?.admin) || page === "accounts";
  const snackbarBottom = `calc(env(safe-area-inset-bottom) + ${(wide ? 0 : 80) + 16 + (fab ? 72 : 0)}px)`;

  return (
    <Ctx.Provider value={ctx}>
      <div className="app">
        <div className="app-main">
          {wide && nav}
          <HomePage hidden={page !== "home"} sub={homeSub} onSub={setHomeSub} />
          <NetworkPage hidden={page !== "network"} />
          <AccountsPage hidden={page !== "accounts"} />
          <SubscriptionsPage hidden={page !== "subscriptions"} />
          <SpeedTestPage hidden={page !== "speedtest"} />
          <SettingsPage hidden={page !== "settings"} />
        </div>
        {!wide && nav}
      </div>

      {/* One snackbar at a time: what just happened goes first. */}
      {!toast && <UpdateSnackbar bottom={snackbarBottom} />}
      {toast && (
        <Snackbar
          text={toast.text}
          error={toast.error}
          bottom={snackbarBottom}
          onDismiss={() => {
            window.clearTimeout(toastTimer.current);
            setToast(null);
          }}
        />
      )}
      {nodeEditor && <NodeEditor node={nodeEditor.node} onClose={() => setNodeEditor(null)} />}
      {/* After the node editor: adding an account from it opens on top. */}
      {providerEditor && (
        <ProviderEditor
          provider={providerEditor.provider}
          onClose={(added) => {
            setProviderEditor(null);
            if (added) providerEditor.onAdded?.(added);
          }}
        />
      )}
      {dnsEditor && (
        <DnsProviderEditor
          onClose={(saved) => {
            setDnsEditor(null);
            if (saved) dnsEditor.onSaved?.();
          }}
        />
      )}
      {accountEditor && (
        <AccountEditor account={accountEditor.account} onClose={() => setAccountEditor(null)} />
      )}
      {shown && <ResultDialog shown={shown} onClose={() => setShown(null)} />}
      {confirm && (
        <ConfirmDialog
          confirm={confirm}
          onOk={() => {
            setConfirm(null);
            confirm.action();
          }}
          onCancel={() => setConfirm(null)}
        />
      )}
      {trust && (
        <TrustDialog
          error={trust.error}
          onTrust={onTrusted}
          onReject={() => {
            say(t("app.notTrusted", { endpoint: trust.error.endpoint }), true);
            setTrust(null);
            trust.reject();
          }}
        />
      )}
      {busy !== null && <BusyDialog busy={busy} />}
    </Ctx.Provider>
  );
}
