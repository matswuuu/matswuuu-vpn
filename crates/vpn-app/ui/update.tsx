// This app's own updates: what the Rust side's updater knows (src/app_update), and when it
// looks for new versions. With automatic updates on (a setting), whatever a check finds is
// downloaded and put in place as far as the platform lets the app do that by itself; then a
// snackbar offers to restart into it (or to install it, where that takes the user).
import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { api, onAppUpdate, type AppUpdateStatus } from "./api";
import { useApp } from "./context";
import { useTauriEvent } from "./hooks";
import { useT } from "./i18n";
import { IconButton } from "./m3/components";
import { useSettings } from "./settings";

/** The first look, once the app has settled after starting. */
const FIRST_CHECK_MS = 15_000;
/** Then, while the app stays open. */
const CHECK_EVERY_MS = 6 * 60 * 60 * 1000;

interface UpdateContext {
  /** `null` until the Rust side said. */
  status: AppUpdateStatus | null;
  /** Look for a new version now. */
  check(): Promise<void>;
  /** Download the new version (and put it in place where the app can). */
  download(): Promise<void>;
  /** The update whose snackbar was dismissed, so it doesn't come back this time. */
  dismissed: string | null;
  dismiss(tag: string): void;
}

const Ctx = createContext<UpdateContext | null>(null);

export function AppUpdateProvider({ children }: { children: ReactNode }) {
  const { settings } = useSettings();
  const [status, setStatus] = useState<AppUpdateStatus | null>(null);
  const [dismissed, setDismissed] = useState<string | null>(null);

  useTauriEvent(onAppUpdate, setStatus);
  useEffect(() => void api.appUpdateStatus().then(setStatus, () => {}), []);

  // Failures are in the status (and the Settings page shows them).
  const check = useCallback(() => api.checkAppUpdate().then(setStatus, () => {}), []);
  const download = useCallback(() => api.downloadAppUpdate().then(setStatus, () => {}), []);

  // With automatic updates a check downloads what it finds; without, it only tells.
  const auto = settings.autoUpdate;
  useEffect(() => {
    const look = () => void (auto ? download() : check());
    const first = window.setTimeout(look, FIRST_CHECK_MS);
    const every = window.setInterval(look, CHECK_EVERY_MS);
    return () => {
      window.clearTimeout(first);
      window.clearInterval(every);
    };
  }, [auto, check, download]);

  const value = useMemo(
    () => ({ status, check, download, dismissed, dismiss: setDismissed }),
    [status, check, download, dismissed],
  );
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useAppUpdate(): UpdateContext {
  const ctx = useContext(Ctx);
  if (!ctx) throw new Error("useAppUpdate outside AppUpdateProvider");
  return ctx;
}

/** Restart into the downloaded version, installing it first where that is still to do. */
export function useApplyUpdate(): { apply: () => void; applying: boolean } {
  const { attempt } = useApp();
  const [applying, setApplying] = useState(false);
  const apply = useCallback(() => {
    setApplying(true);
    // On success the app exits (or, on Android, the system's installer takes over).
    void attempt(api.applyAppUpdate).then(() => setApplying(false));
  }, [attempt]);
  return { apply, applying };
}

/** A downloaded update: says so, with the action that finishes it, until dismissed. */
export function UpdateSnackbar({ bottom }: { bottom: string }) {
  const t = useT();
  const { status, dismissed, dismiss } = useAppUpdate();
  const { apply, applying } = useApplyUpdate();
  const phase = status?.phase;
  if (phase?.state !== "ready" || dismissed === phase.tag) return null;
  const restart = phase.apply === "restart";
  return (
    <div className="snackbar body-medium" role="status" style={{ bottom }}>
      <span className="text">
        {t(restart ? "update.readyRestart" : "update.readyInstall", { tag: phase.tag })}
      </span>
      <button
        type="button"
        className="btn btn-text state-layer"
        style={{ color: "var(--md-inverse-primary)" }}
        disabled={applying}
        onClick={apply}
      >
        <span>{t(restart ? "update.restart" : "update.install")}</span>
      </button>
      <IconButton icon="close" label={t("common.dismiss")} onClick={() => dismiss(phase.tag)} />
    </div>
  );
}
