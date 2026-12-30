// This app's own settings, kept on this device only (not on any vpn-server).
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";

/** A language the UI is translated to. */
export const LOCALES = ["en-US", "ru"] as const;
export type Locale = (typeof LOCALES)[number];

/** The chosen language, or "system": follow the device's. */
export type LanguageSetting = "system" | Locale;

/** The chosen color scheme, or "system": follow the device's. */
export type ThemeSetting = "system" | "light" | "dark";

export interface AppSettings {
  language: LanguageSetting;
  theme: ThemeSetting;
  /** Download and install new versions of this app as soon as they are out (see update.tsx). */
  autoUpdate: boolean;
  /**
   * Android: the VPN's notification shows the server, the protocol, the speed and the traffic;
   * otherwise only that it is connected. The Rust side keeps it too (for the widget).
   */
  notificationDetails: boolean;
  /**
   * AmneziaWG sends from a new UDP port every few packets, for networks that drop a UDP flow
   * after its first packets. The Rust side keeps it too (for the widget).
   */
  awgPortHopping: boolean;
}

const DEFAULTS: AppSettings = {
  language: "system",
  theme: "system",
  autoUpdate: true,
  notificationDetails: true,
  awgPortHopping: false,
};

const STORAGE_KEY = "vpn-app.settings";

const isLanguage = (v: unknown): v is LanguageSetting =>
  v === "system" || (LOCALES as readonly unknown[]).includes(v);

const isTheme = (v: unknown): v is ThemeSetting =>
  v === "system" || v === "light" || v === "dark";

/** The saved settings; anything missing or unreadable is the default. */
function load(): AppSettings {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return DEFAULTS;
    const saved = JSON.parse(raw) as Partial<Record<keyof AppSettings, unknown>> | null;
    return {
      language: isLanguage(saved?.language) ? saved.language : DEFAULTS.language,
      theme: isTheme(saved?.theme) ? saved.theme : DEFAULTS.theme,
      autoUpdate: typeof saved?.autoUpdate === "boolean" ? saved.autoUpdate : DEFAULTS.autoUpdate,
      notificationDetails:
        typeof saved?.notificationDetails === "boolean" ? saved.notificationDetails : DEFAULTS.notificationDetails,
      awgPortHopping: typeof saved?.awgPortHopping === "boolean" ? saved.awgPortHopping : DEFAULTS.awgPortHopping,
    };
  } catch {
    return DEFAULTS;
  }
}

function save(settings: AppSettings) {
  try {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(settings));
  } catch (e) {
    console.error("saving settings:", e);
  }
}

interface SettingsContext {
  settings: AppSettings;
  /** Change some settings; they are saved right away. */
  update(patch: Partial<AppSettings>): void;
}

/** The device's color scheme, kept current when it changes. */
function useSystemDark(): boolean {
  const [dark, setDark] = useState(
    () => window.matchMedia?.("(prefers-color-scheme: dark)").matches ?? false,
  );
  useEffect(() => {
    const query = window.matchMedia?.("(prefers-color-scheme: dark)");
    if (!query) return;
    const update = () => setDark(query.matches);
    update();
    query.addEventListener("change", update);
    return () => query.removeEventListener("change", update);
  }, []);
  return dark;
}

const Ctx = createContext<SettingsContext | null>(null);

export function SettingsProvider({ children }: { children: ReactNode }) {
  const [settings, setSettings] = useState<AppSettings>(load);
  const update = useCallback((patch: Partial<AppSettings>) => {
    setSettings((s) => {
      const next = { ...s, ...patch };
      save(next);
      return next;
    });
  }, []);
  const systemDark = useSystemDark();
  // What is shown: the chosen scheme, or the device's when it chooses "system".
  const scheme = settings.theme === "system" ? (systemDark ? "dark" : "light") : settings.theme;
  useEffect(() => {
    document.documentElement.dataset.theme = scheme;
  }, [scheme]);
  const value = useMemo(() => ({ settings, update }), [settings, update]);
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useSettings(): SettingsContext {
  const ctx = useContext(Ctx);
  if (!ctx) throw new Error("useSettings outside SettingsProvider");
  return ctx;
}
