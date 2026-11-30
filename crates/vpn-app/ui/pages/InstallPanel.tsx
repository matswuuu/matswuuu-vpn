// Installs a backend on a node.
import { api, type Backend, type InitData, type InstallForm, type NodeItem } from "../api";
import { q, useApp } from "../context";
import { startFrom, TemplateEditor, type TemplateChoice } from "../forms";
import { useForm } from "../hooks";
import { Actions, Button, Card, SectionTitle, Select, TextField } from "../m3/components";

/** The quick-start example from the README. */
const START = "vless-reality-vision.json";

const BACKENDS: Backend[] = ["xray", "sing-box", "amneziawg"];

export interface InstallState extends TemplateChoice {
  backend: Backend;
  xrayInstance: string;
  xrayConfig: string;
  singBoxConfig: string;
  awgInterface: string;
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

  const selectBackend = (backend: Backend) => set({ backend, ...startFrom(templatesOf(init, backend)[0]) });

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
        onChange={set}
        label={awg ? "Interface settings (JSON)" : "Server config (JSON)"}
        rows={16}
      />
      <Actions>
        <Button variant="filled" icon="download" disabled={disabled} onClick={installNow}>
          {`Install on ${node.name}`}
        </Button>
      </Actions>
    </div>
  );
}
