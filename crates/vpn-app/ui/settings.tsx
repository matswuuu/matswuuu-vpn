// This app's own settings, kept on this device only (not on any vpn-server).
import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from "react";

/** A language the UI is translated to. */
export const LOCALES = ["en-US", "ru"] as const;
export type Locale = (typeof LOCALES)[number];

/** The chosen language, or "system": follow the device's. */
export type LanguageSetting = "system" | Locale;

export interface AppSettings {
  language: LanguageSetting;
}

const DEFAULTS: AppSettings = { language: "system" };

const STORAGE_KEY = "vpn-app.settings";

const isLanguage = (v: unknown): v is LanguageSetting =>
  v === "system" || (LOCALES as readonly unknown[]).includes(v);

/** The saved settings; anything missing or unreadable is the default. */
function load(): AppSettings {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return DEFAULTS;
    const saved = JSON.parse(raw) as Partial<Record<keyof AppSettings, unknown>> | null;
    return {
      language: isLanguage(saved?.language) ? saved.language : DEFAULTS.language,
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
  const value = useMemo(() => ({ settings, update }), [settings, update]);
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useSettings(): SettingsContext {
  const ctx = useContext(Ctx);
  if (!ctx) throw new Error("useSettings outside SettingsProvider");
  return ctx;
}
