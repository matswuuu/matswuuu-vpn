// This app's own settings, kept on this device: they need no server and work logged out.
// Then what this app is, and its log (a page under Settings).
import { getVersion } from "@tauri-apps/api/app";
import { useCallback, useEffect, useRef, useState } from "react";
import { api, type AppLogs, type AppUpdateStatus } from "../api";
import { android, BackLevel, useBack } from "../back";
import { useApp } from "../context";
import { CodeView } from "../CodeView";
import { LOCALE_NAMES, useT } from "../i18n";
import {
  EmptyState,
  Button,
  Form,
  FormSection,
  Hint,
  IconButton,
  LinearProgress,
  ListButton,
  ListItem,
  Page,
  SegmentedButton,
  Select,
  Spinner,
  SwitchItem,
  type Choice,
} from "../m3/components";
import type { IconName } from "../m3/icons";
import { LOCALES, useSettings, type LanguageSetting, type ThemeSetting } from "../settings";
import { useAppUpdate, useApplyUpdate } from "../update";
import { CoreVersions } from "./CoreVersions";

const THEMES: { value: ThemeSetting; icon: IconName }[] = [
  { value: "system", icon: "brightnessAuto" },
  { value: "light", icon: "lightMode" },
  { value: "dark", icon: "darkMode" },
];

/** This app's version, when the platform tells it. */
function useAppVersion(): string | null {
  const [version, setVersion] = useState<string | null>(null);
  useEffect(() => {
    getVersion().then(setVersion, () => setVersion(null));
  }, []);
  return version;
}

/** `v1.2.3` as `1.2.3`. */
const bare = (tag: string) => tag.replace(/^v/, "");

export function SettingsPage({ hidden }: { hidden: boolean }) {
  const t = useT();
  const { settings, update } = useSettings();
  const { init } = useApp();
  const version = useAppVersion();
  const appUpdate = useAppUpdate().status;
  const latest = appUpdate?.latest ? bare(appUpdate.latest) : null;
  const [logsOpen, setLogsOpen] = useState(false);
  const closeLogs = useCallback(() => setLogsOpen(false), []);
  useBack(BackLevel.subPage, closeLogs, logsOpen && !hidden);

  const languages: Choice<LanguageSetting>[] = [
    { value: "system", label: t("settings.system") },
    ...LOCALES.map((l) => ({ value: l, label: LOCALE_NAMES[l] })),
  ];
  const themeLabels: Record<ThemeSetting, string> = {
    system: t("settings.themeSystem"),
    light: t("settings.themeLight"),
    dark: t("settings.themeDark"),
  };
  const versionText = !version
    ? undefined
    : latest === null
      ? t("settings.appVersion", { version })
      : bare(version) === latest
        ? t("settings.appVersionLatest", { version })
        : t("settings.appVersionNewer", { version, latest });
  return (
    <>
      <Page title={t("settings.title")} hidden={hidden || logsOpen}>
        <Form>
          <FormSection title={t("settings.appearance")}>
            <div className="form-control">
              <span className="label-large">{t("settings.theme")}</span>
              <SegmentedButton
                label={t("settings.theme")}
                options={THEMES.map((o) => themeLabels[o.value])}
                icons={THEMES.map((o) => o.icon)}
                selected={THEMES.findIndex((o) => o.value === settings.theme)}
                onSelect={(i) => update({ theme: THEMES[i]?.value ?? "system" })}
              />
            </div>
          </FormSection>
          <FormSection title={t("settings.languageSection")}>
            <Select
              label={t("settings.language")}
              leadingIcon="translate"
              value={settings.language}
              options={languages}
              onChange={(language) => update({ language })}
            />
          </FormSection>
          {init.tunnelSupport.amneziawg && (
            <FormSection title={t("settings.connection")}>
              <SwitchItem
                text={t("settings.awgPortHopping")}
                supporting={t("settings.awgPortHoppingSupporting")}
                checked={settings.awgPortHopping}
                onChange={(awgPortHopping) => update({ awgPortHopping })}
              />
            </FormSection>
          )}
          {android && (
            <FormSection title={t("settings.notification")}>
              <SwitchItem
                text={t("settings.notificationDetails")}
                supporting={t("settings.notificationDetailsSupporting")}
                checked={settings.notificationDetails}
                onChange={(notificationDetails) => update({ notificationDetails })}
              />
            </FormSection>
          )}
          <FormSection title={t("settings.updates")}>
            <SwitchItem
              text={t("settings.autoUpdate")}
              supporting={t(appUpdate?.unsupported ? "settings.autoUpdateNotify" : "settings.autoUpdateSupporting")}
              checked={settings.autoUpdate}
              onChange={(autoUpdate) => update({ autoUpdate })}
            />
            {appUpdate && <UpdateRow status={appUpdate} />}
          </FormSection>
          {appUpdate && appUpdate.cores.length > 0 && (
            <FormSection title={t("settings.protocols")} supporting={t("settings.protocolsSupporting")}>
              <CoreVersions cores={appUpdate.cores} error={appUpdate.coresError} label={t("cores.label")} />
            </FormSection>
          )}
          <FormSection title={t("settings.about")}>
            <ListItem headline={t("app.name")} supporting={versionText} />
            <ListButton
              icon="terminal"
              headline={t("settings.logs")}
              supporting={t("settings.logsSupporting")}
              onClick={() => setLogsOpen(true)}
            />
          </FormSection>
        </Form>
      </Page>
      {logsOpen && <LogsPage hidden={hidden} onBack={closeLogs} />}
    </>
  );
}

/** Where updating this app is at, with what can be done next: check, update, restart or install. */
function UpdateRow({ status }: { status: AppUpdateStatus }) {
  const t = useT();
  const { copy } = useApp();
  const { check, download } = useAppUpdate();
  const { apply, applying } = useApplyUpdate();
  const phase = status.phase;

  let text: string;
  let progress: number | undefined;
  switch (phase.state) {
    case "checking":
      text = t("settings.updateChecking");
      break;
    case "downloading":
      progress = phase.total ? phase.received / phase.total : undefined;
      text =
        progress === undefined
          ? t("settings.updateDownloading", { tag: phase.tag })
          : t("settings.updateDownloadingPercent", { tag: phase.tag, percent: Math.floor(progress * 100) });
      break;
    case "installing":
      text = t("settings.updateInstalling", { tag: phase.tag });
      break;
    case "ready":
      text = t(phase.apply === "restart" ? "settings.updateReadyRestart" : "settings.updateReadyInstall", {
        tag: phase.tag,
      });
      break;
    case "idle":
      text =
        status.available && status.latest
          ? t("settings.updateAvailable", { latest: status.latest })
          : status.checked === null
            ? t("settings.updateNotChecked")
            : t("settings.updateUpToDate");
      break;
  }
  const working = phase.state === "checking" || phase.state === "downloading" || phase.state === "installing";
  const supporting =
    status.error ?? (status.unsupported ? t("settings.updateManual", { reason: status.unsupported }) : undefined);

  let action;
  if (phase.state === "ready") {
    action = (
      <Button variant="tonal" disabled={applying} onClick={apply}>
        {t(phase.apply === "restart" ? "update.restart" : "update.install")}
      </Button>
    );
  } else if (phase.state === "idle" && status.available && !status.unsupported) {
    action = (
      <Button variant="tonal" icon="download" onClick={() => void download()}>
        {t("settings.updateDownload")}
      </Button>
    );
  } else {
    action = (
      <Button disabled={working} onClick={() => void check()}>
        {t("settings.updateCheck")}
      </Button>
    );
  }
  return (
    <>
      <ListItem icon={status.available ? "newReleases" : "sync"} headline={text} supporting={supporting}>
        {status.unsupported && (
          <IconButton icon="link" label={t("settings.updateCopyLink")} onClick={() => copy(status.releasesUrl)} />
        )}
        {action}
      </ListItem>
      {phase.state === "downloading" && <LinearProgress value={progress} label={text} />}
    </>
  );
}

/** This app's own log, newest last: to read, copy or clear. Read again each time it opens. */
function LogsPage({ hidden, onBack }: { hidden: boolean; onBack: () => void }) {
  const t = useT();
  const { attempt, confirmRun, copy } = useApp();
  const [logs, setLogs] = useState<AppLogs | null>(null);
  const end = useRef<HTMLDivElement>(null);

  const load = useCallback(async () => {
    const r = await attempt(api.appLogs);
    if (r.ok) setLogs(r.value);
  }, [attempt]);
  useEffect(() => {
    void load();
  }, [load]);
  // The newest lines are at the end: show them.
  useEffect(() => {
    end.current?.scrollIntoView({ block: "end" });
  }, [logs]);

  const empty = logs !== null && logs.text.trim() === "";
  const clear = () =>
    confirmRun(
      { title: t("settings.logsClearTitle"), text: t("settings.logsClearText"), ok: t("settings.logsClear") },
      t("settings.logsClearing"),
      api.clearAppLogs,
      { onDone: () => void load() },
    );
  return (
    <Page
      title={t("settings.logs")}
      hidden={hidden}
      wide
      onBack={onBack}
      actions={
        <>
          <IconButton icon="sync" label={t("settings.logsRefresh")} onClick={() => void load()} />
          <IconButton
            icon="copy"
            label={t("settings.logsCopy")}
            disabled={logs === null || empty}
            onClick={() => logs && copy(logs.text)}
          />
          <IconButton
            icon="delete"
            label={t("settings.logsClear")}
            disabled={logs === null || empty}
            onClick={clear}
          />
        </>
      }
    >
      {logs === null ? (
        <Spinner />
      ) : empty ? (
        <EmptyState icon="terminal">{t("settings.logsEmpty")}</EmptyState>
      ) : (
        <>
          {logs.path && <Hint>{t("settings.logsPath", { path: logs.path })}</Hint>}
          <CodeView code={logs.text} format="text" label={t("settings.logs")} />
        </>
      )}
      <div ref={end} />
    </Page>
  );
}
