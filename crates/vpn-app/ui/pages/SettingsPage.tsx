// This app's own settings, kept on this device: they need no server and work logged out.
import { LOCALE_NAMES, systemLocale, useT } from "../i18n";
import { Form, FormSection, Page, Select, type Choice } from "../m3/components";
import { LOCALES, useSettings, type LanguageSetting, type ThemeSetting } from "../settings";

export function SettingsPage({ hidden }: { hidden: boolean }) {
  const t = useT();
  const { settings, update } = useSettings();
  const languages: Choice<LanguageSetting>[] = [
    { value: "system", label: t("settings.system", { language: LOCALE_NAMES[systemLocale()] }) },
    ...LOCALES.map((l) => ({ value: l, label: LOCALE_NAMES[l] })),
  ];
  const themes: Choice<ThemeSetting>[] = [
    { value: "system", label: t("settings.themeSystem") },
    { value: "light", label: t("settings.themeLight") },
    { value: "dark", label: t("settings.themeDark") },
  ];
  return (
    <Page title={t("settings.title")} hidden={hidden}>
      <Form>
        <FormSection title={t("settings.languageSection")} supporting={t("settings.languageSupporting")}>
          <Select
            label={t("settings.language")}
            value={settings.language}
            options={languages}
            onChange={(language) => update({ language })}
          />
        </FormSection>
        <FormSection title={t("settings.themeSection")} supporting={t("settings.themeSupporting")}>
          <Select
            label={t("settings.theme")}
            value={settings.theme}
            options={themes}
            onChange={(theme) => update({ theme })}
          />
        </FormSection>
      </Form>
    </Page>
  );
}
