import type { settings as en } from "../en/settings";
import type { Messages } from "../types";

export const settings: Messages<typeof en> = {
  "settings.title": "Настройки",
  "settings.languageSection": "Язык",
  "settings.languageSupporting": "Язык приложения. Эти настройки хранятся только на этом устройстве.",
  "settings.language": "Язык",
  "settings.system": "Как в системе ({language})",
  "settings.themeSection": "Тема",
  "settings.themeSupporting": "Светлые или тёмные цвета. Эти настройки хранятся только на этом устройстве.",
  "settings.theme": "Тема",
  "settings.themeSystem": "Как в системе",
  "settings.themeLight": "Светлая",
  "settings.themeDark": "Тёмная",
};
