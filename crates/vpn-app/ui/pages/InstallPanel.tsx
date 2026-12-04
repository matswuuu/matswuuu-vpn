// Installs a backend on a node.
import { api, type Backend, type InitData, type InstallForm, type NodeItem } from "../api";
import { q, useApp } from "../context";
import { startFrom, TemplateEditor, type TemplateChoice } from "../forms";
import { useForm } from "../hooks";
import { Actions, Button, Card, SectionTitle, Select, SwitchItem, TextField } from "../m3/components";
import { autoReality, setAutoReality } from "../reality";

/** The quick-start example from the README. */
const START = "vless-reality-vision.json";

const BACKENDS: Backend[] = ["xray", "sing-box", "amneziawg"];

export interface InstallState extends TemplateChoice {
  backend: Backend;
  xrayInstance: string;
  xrayConfig: string;
  singBoxConfig: string;
  awgInterface: string;
  /** The config before its REALITY site was left to the node, to switch back to. */
  realityBackup: string;
}

function templatesOf(init: InitData, backend: Backend) {
  switch (backend) {
    case "xray":
      return init.templates.xray;
    case "sing-box":
      return init.templates.singBox;
    case "amneziawg":
      return init.templates.amneziawg;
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
    };
    const checked = await attempt(() => api.checkInstall(form));
    if (!checked.ok) return;
    const label = checked.value;
    const path = form.configPath.trim();
    confirmRun(
      {
        title: "Install",
        text: awg
          ? `Install ${label} on the node ${q(node.name)} and rewrite its interface config${path ? ` ${path}` : ""} from these settings? Existing peers are kept.`
          : `Install ${label} on the node ${q(node.name)} and replace its server config${path ? ` ${path}` : ""} with this one? Existing users of inbounds whose tag and protocol stay the same are kept.`,
        ok: "Install",
      },
      `Installing ${label} on ${node.name}…`,
      () => api.install(node.id, form),
    );
  };

  return (
    <div className="stack">
      <Select label="Backend" value={s.backend} options={BACKENDS} onChange={selectBackend} />
      <Card kind="filled">
        <SectionTitle>Install location</SectionTitle>
        {s.backend === "xray" ? (
          <>
            <TextField
              label="xray instance"
              value={s.xrayInstance}
              onChange={(v) => set({ xrayInstance: v })}
            />
            <TextField
              label="xray config path"
              value={s.xrayConfig}
              onChange={(v) => set({ xrayConfig: v })}
            />
          </>
        ) : awg ? (
          <TextField
            label="AmneziaWG interface"
            value={s.awgInterface}
            onChange={(v) => set({ awgInterface: v })}
          />
        ) : (
          <TextField
            label="sing-box config path"
            value={s.singBoxConfig}
            onChange={(v) => set({ singBoxConfig: v })}
          />
        )}
      </Card>
      <TemplateEditor
        templates={templatesOf(init, s.backend)}
        value={s}
        onChange={(change) => set(change.template !== undefined ? { ...change, realityBackup: "" } : change)}
        label={awg ? "Interface settings (JSON)" : "Server config (JSON)"}
        rows={16}
      />
      {auto !== undefined && (
        <SwitchItem
          text="Pick the REALITY site automatically"
          supporting="The node tries well-known sites and uses the fastest one that speaks TLS 1.3 and HTTP/2. On reinstall it keeps the site it picked before, so client links stay valid."
          checked={auto}
          onChange={toggleAuto}
        />
      )}
      <Actions>
        <Button variant="filled" icon="download" disabled={disabled} onClick={installNow}>
          {`Install on ${node.name}`}
        </Button>
      </Actions>
    </div>
  );
}
