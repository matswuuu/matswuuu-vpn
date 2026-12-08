// Installs a backend on a node.
import { api, type Backend, type InitData, type InstallForm, type NodeItem } from "../api";
import { q, useApp } from "../context";
import { startFrom, TemplateEditor, type TemplateChoice } from "../forms";
import { useForm } from "../hooks";
import { useT, type Translate } from "../i18n";
import { Actions, Button, Card, SectionTitle, Select, SwitchItem, TextField } from "../m3/components";
import { autoReality, setAutoReality } from "../reality";

/** The README's recommended setup that needs no domain (the app doesn't set up self-steal sites). */
const START = "vless-reality-xhttp.json";

const BACKENDS: Backend[] = ["xray", "sing-box", "amneziawg", "naiveproxy"];

export interface InstallState extends TemplateChoice {
  backend: Backend;
  xrayInstance: string;
  xrayConfig: string;
  singBoxConfig: string;
  awgInterface: string;
  /** Upstream DNS servers, comma-separated; empty keeps the config's own. */
  dns: string;
  /** The config before its REALITY site was left to the node, to switch back to. */
  realityBackup: string;
}

/** What the DNS servers field does for each backend. */
function dnsHint(t: Translate, backend: Backend): string {
  switch (backend) {
    case "xray":
      return t("workspace.install.dnsXray");
    case "sing-box":
      return t("workspace.install.dnsSingBox");
    case "amneziawg":
      return t("workspace.install.dnsAwg");
    case "naiveproxy":
      return t("workspace.install.dnsNaive");
  }
}

function templatesOf(init: InitData, backend: Backend) {
  switch (backend) {
    case "xray":
      return init.templates.xray;
    case "sing-box":
      return init.templates.singBox;
    case "amneziawg":
      return init.templates.amneziawg;
    // The naive settings are a short JSON (the Caddyfile is made from them).
    case "naiveproxy":
      return [
        {
          name: "naive.json",
          json: JSON.stringify(
            {
              domain: "vpn.example.com",
              port: 443,
              users: [{ username: "admin", password: "{{RANDOM_PASSWORD}}" }],
            },
            null,
            2,
          ),
        },
      ];
  }
}

function configPathOf(s: InstallState): string {
  switch (s.backend) {
    case "xray":
      return s.xrayConfig;
    case "sing-box":
      return s.singBoxConfig;
    case "amneziawg": {
      const iface = s.awgInterface.trim();
      return iface ? `/etc/amnezia/amneziawg/${iface}.conf` : "";
    }
    case "naiveproxy":
      return "";
  }
}

export function useInstallState(): [InstallState, (s: Partial<InstallState>) => void] {
  const { init } = useApp();
  const [state, , patch] = useForm<InstallState>(() => ({
    backend: "xray",
    ...startFrom(init.templates.xray.find((t) => t.name === START) ?? init.templates.xray[0]),
    xrayInstance: "",
    xrayConfig: "",
    singBoxConfig: "",
    awgInterface: "",
    dns: "",
    realityBackup: "",
  }));
  return [state, patch];
}

export function InstallPanel({
  node,
  state: [s, set],
  disabled,
}: {
  node: NodeItem;
  state: ReturnType<typeof useInstallState>;
  disabled: boolean;
}) {
  const t = useT();
  const { init, confirmRun, attempt } = useApp();
  const awg = s.backend === "amneziawg";

  const selectBackend = (backend: Backend) =>
    set({ backend, ...startFrom(templatesOf(init, backend)[0]), realityBackup: "" });

  // Only for xray configs with a REALITY inbound.
  const auto = s.backend === "xray" ? autoReality(s.settings) : undefined;
  const toggleAuto = (on: boolean) => {
    if (on) {
      set({ settings: setAutoReality(s.settings, true, ""), realityBackup: s.settings });
    } else {
      const template = templatesOf(init, s.backend).find((t) => t.name === s.template)?.json ?? "";
      set({ settings: setAutoReality(s.settings, false, s.realityBackup || template), realityBackup: "" });
    }
  };

  const installNow = async () => {
    const form: InstallForm = {
      backend: s.backend,
      settings: s.settings,
      instance: s.backend === "xray" ? s.xrayInstance : "",
      configPath: configPathOf(s),
      dns: s.dns,
    };
    const checked = await attempt(() => api.checkInstall(form));
    if (!checked.ok) return;
    const label = checked.value;
    const path = form.configPath.trim();
    confirmRun(
      {
        title: t("workspace.install.title"),
        text: t(
          awg
            ? path
              ? "workspace.install.awgTextPath"
              : "workspace.install.awgText"
            : path
              ? "workspace.install.textPath"
              : "workspace.install.text",
          { label, node: q(node.name), path },
        ),
        ok: t("workspace.install.ok"),
      },
      t("workspace.install.busy", { label, node: node.name }),
      () => api.install(node.id, form),
    );
  };

  return (
    <div className="stack">
      <Select label={t("workspace.install.backend")} value={s.backend} options={BACKENDS} onChange={selectBackend} />
      <Card kind="filled">
        <SectionTitle>{t("workspace.install.location")}</SectionTitle>
        {s.backend === "xray" ? (
          <>
            <TextField
              label={t("workspace.install.xrayInstance")}
              value={s.xrayInstance}
              onChange={(v) => set({ xrayInstance: v })}
            />
            <TextField
              label={t("workspace.install.xrayConfig")}
              value={s.xrayConfig}
              onChange={(v) => set({ xrayConfig: v })}
            />
          </>
        ) : awg ? (
          <TextField
            label={t("workspace.install.awgInterface")}
            value={s.awgInterface}
            onChange={(v) => set({ awgInterface: v })}
          />
        ) : s.backend === "sing-box" ? (
          <TextField
            label={t("workspace.install.singBoxConfig")}
            value={s.singBoxConfig}
            onChange={(v) => set({ singBoxConfig: v })}
          />
        ) : null}
      </Card>
      <TemplateEditor
        templates={templatesOf(init, s.backend)}
        value={s}
        onChange={(change) => set(change.template !== undefined ? { ...change, realityBackup: "" } : change)}
        label={awg ? t("workspace.install.interfaceSettings") : t("workspace.install.serverConfig")}
        rows={16}
      />
      {auto !== undefined && (
        <SwitchItem
          text={t("workspace.install.autoReality")}
          supporting={t("workspace.install.autoRealitySupporting")}
          checked={auto}
          onChange={toggleAuto}
        />
      )}
      <TextField
        label={t("workspace.install.dns")}
        hint={dnsHint(t, s.backend)}
        placeholder={awg ? "1.1.1.1, 1.0.0.1" : "https://1.1.1.1/dns-query, 8.8.8.8"}
        value={s.dns}
        onChange={(v) => set({ dns: v })}
      />
      <Actions>
        <Button variant="filled" icon="download" disabled={disabled} onClick={installNow}>
          {t("workspace.install.button", { node: node.name })}
        </Button>
      </Actions>
    </div>
  );
}
