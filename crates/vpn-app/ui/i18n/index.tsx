// Translations of the UI. Texts are looked up by key in the language the settings choose, or
// the device's when they choose "system"; a key a language lacks falls back to English.
//
// Messages are in ./en and ./ru, one file per area of the app. `{name}` in a message is
// replaced by the parameter `name`; a `Plural` message picks its form by the parameter `count`.
import {
  createContext,
  Fragment,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import { LOCALES, useSettings, type Locale } from "../settings";
import { en, type MessageKey } from "./en";
import { ru } from "./ru";
import type { Message } from "./types";

export type { MessageKey } from "./en";

const DICTIONARIES: Record<Locale, Partial<Record<MessageKey, Message>>> = { "en-US": en, ru };

/** Each language's name in itself, for the language picker. */
export const LOCALE_NAMES: Record<Locale, string> = { "en-US": "English (USA)", ru: "Русский" };

/** The first of the device's languages that the UI is translated to; else English. */
export function systemLocale(): Locale {
  const preferred = navigator.languages?.length ? navigator.languages : [navigator.language];
  for (const tag of preferred) {
    if (!tag) continue;
    const lower = tag.toLowerCase();
    const exact = LOCALES.find((l) => l.toLowerCase() === lower);
    if (exact) return exact;
    const lang = lower.split("-")[0];
    const same = LOCALES.find((l) => l.toLowerCase().split("-")[0] === lang);
    if (same) return same;
  }
  return "en-US";
}

export type Params = Record<string, string | number>;

/** Looks up a message by key and fills in its parameters. */
export interface Translate {
  (key: MessageKey, params?: Params): string;
  /** The same, with parameters that can be elements (e.g. a link or `<code>`). */
  rich(key: MessageKey, params: Record<string, ReactNode>): ReactNode;
  /** The language the texts are in, for `Intl` and `toLocaleString`. */
  locale: Locale;
}

const PLACEHOLDER = /\{(\w+)\}/g;

function makeTranslate(locale: Locale): Translate {
  const dict = DICTIONARIES[locale];
  const rules = new Intl.PluralRules(locale);
  const pick = (key: MessageKey, params: Record<string, unknown> | undefined): string => {
    const message: Message | undefined = dict[key] ?? en[key];
    if (message === undefined) return key;
    if (typeof message === "string") return message;
    const count = Number(params?.count ?? 0);
    const category = rules.select(count);
    return message[category] ?? message.other;
  };
  const t = ((key, params) => {
    const text = pick(key, params);
    if (!params) return text;
    return text.replace(PLACEHOLDER, (whole, name: string) =>
      name in params ? String(params[name]) : whole,
    );
  }) as Translate;
  t.rich = (key, params) => {
    const parts = pick(key, params).split(PLACEHOLDER);
    // Odd parts are parameter names.
    return parts.map((part, i) => (
      <Fragment key={i}>{i % 2 === 0 ? part : part in params ? params[part] : `{${part}}`}</Fragment>
    ));
  };
  t.locale = locale;
  return t;
}

const Ctx = createContext<Translate>(makeTranslate("en-US"));

/** The device's language, kept current when it changes. */
function useSystemLocale(): Locale {
  const [locale, setLocale] = useState(systemLocale);
  useEffect(() => {
    const update = () => setLocale(systemLocale());
    window.addEventListener("languagechange", update);
    return () => window.removeEventListener("languagechange", update);
  }, []);
  return locale;
}

export function I18nProvider({ children }: { children: ReactNode }) {
  const { settings } = useSettings();
  const system = useSystemLocale();
  const locale = settings.language === "system" ? system : settings.language;
  const t = useMemo(() => makeTranslate(locale), [locale]);
  useEffect(() => {
    document.documentElement.lang = locale;
  }, [locale]);
  return <Ctx.Provider value={t}>{children}</Ctx.Provider>;
}

/** The translate function of the chosen language. */
export function useT(): Translate {
  return useContext(Ctx);
}
