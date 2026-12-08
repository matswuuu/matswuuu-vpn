// Chains a node (A) to another node or backend (B).
import { api, type ConnectorForm, type ConnectorKind, type NodeItem, type ProtocolItem } from "../api";
import { q, useApp } from "../context";
import { NodeProtocolSelect, pick, protocolChoices, startFrom, TemplateEditor, type TemplateChoice } from "../forms";
import { useForm } from "../hooks";
import { useT } from "../i18n";
import { Actions, Button, Card, Hint, SectionTitle, Select } from "../m3/components";

export const CONNECTOR_KINDS: ConnectorKind[] = ["socks5", "interface", "vless", "vless-kcp", "amneziawg", "warp"];

/** The protocols that can be A of an amneziawg connector: AmneziaWG interfaces. */
export const awgSources = (node: NodeItem | undefined): ProtocolItem[] => (node?.protocols ?? []).filter((p) => p.amneziawg);

/** The protocols that can be B of an amneziawg connector: sing-box and xray, on A's node. */
export const awgTargets = (node: NodeItem | undefined): ProtocolItem[] =>
  (node?.protocols ?? []).filter((p) => p.singbox || p.xray);

export interface ConnectorState extends TemplateChoice {
  kind: ConnectorKind;
  protocolA: string;
  nodeB: string;
  protocolB: string;
}

export function useConnectorState(): [ConnectorState, (s: Partial<ConnectorState>) => void] {
  const { init } = useApp();
  const [state, , patch] = useForm<ConnectorState>(() => ({
    kind: "socks5",
    ...startFrom(init.templates.connectors.find((t) => t.kind === "socks5")),
    protocolA: "",
    nodeB: "",
    protocolB: "",
  }));
  return [state, patch];
}

export function ConnectorPanel({
  node: a,
  nodes,
  state: [s, set],
  disabled,
}: {
  node: NodeItem;
  nodes: NodeItem[];
  state: ReturnType<typeof useConnectorState>;
  disabled: boolean;
}) {
  const t = useT();
  const { init, confirmRun, attempt } = useApp();
  const templates = init.templates.connectors.filter((t) => t.kind === s.kind);
  // An amneziawg connector stays on A's node: AmneziaWG there, sing-box or xray there too.
  const awg = s.kind === "amneziawg";
  // WARP is an outbound of A only, on xray or sing-box; B is not used.
  const warp = s.kind === "warp";
  const sourcesA = awg
    ? awgSources(a)
    : warp
      ? a.protocols.filter((p) => p.xray || p.singbox)
      : a.protocols;
  const b = awg || warp ? a : pick(nodes, s.nodeB);
  const targetsB = awg ? awgTargets(a) : (b?.protocols ?? []);
  const protocolA = pick(sourcesA, s.protocolA)?.id ?? "";
  const protocolB = pick(targetsB, s.protocolB);

  const selectKind = (kind: ConnectorKind) =>
    set({ kind, ...startFrom(init.templates.connectors.find((t) => t.kind === kind)) });

  const installNow = async () => {
    if (!b) return;
    const form: ConnectorForm = {
      kind: s.kind,
      settings: s.settings,
      a: { node: a.id, protocol: protocolA },
      b: { node: b.id, protocol: protocolB?.id ?? "" },
    };
    if (!(await attempt(() => api.checkConnector(form))).ok) return;
    const label = (n: NodeItem, id: string) => n.protocols.find((p) => p.id === id)?.label ?? "?";
    const text = awg
      ? t("nodes.connector.confirmAwg", { a: label(a, form.a.protocol), node: q(a.name), b: label(a, form.b.protocol) })
      : a.id === b.id && form.a.protocol === form.b.protocol
        ? t("nodes.connector.confirmSame", { kind: s.kind, a: label(a, form.a.protocol), node: q(a.name) })
        : t("nodes.connector.confirm", {
            kind: s.kind,
            nodeB: q(b.name),
            b: label(b, form.b.protocol),
            nodeA: q(a.name),
            a: label(a, form.a.protocol),
          });
    confirmRun(
      { title: t("nodes.connector.installTitle"), text, ok: t("nodes.connector.install") },
      t("nodes.connector.installing"),
      () => api.installConnector(form),
    );
  };

  const nothing = t("nodes.connector.nothing");
  const missing = awg
    ? sourcesA.length === 0
      ? t("nodes.connector.noAwg")
      : targetsB.length === 0
        ? t("nodes.connector.noTarget")
        : undefined
    : undefined;
  return (
    <div className="stack">
      <Select label={t("nodes.connector.type")} value={s.kind} options={CONNECTOR_KINDS} onChange={selectKind} />
      <TemplateEditor templates={templates} value={s} onChange={set} label={t("nodes.connector.settings")} rows={11} />
      <Card kind="filled">
        <SectionTitle>{t("nodes.connector.nodeA", { name: a.name })}</SectionTitle>
        <Select
          label={awg ? "AmneziaWG" : t("nodes.connector.backend")}
          hint={a.protocols.length === 0 ? nothing : undefined}
          value={protocolA}
          options={awg ? sourcesA.map((p) => ({ value: p.id, label: p.label })) : protocolChoices(a)}
          onChange={(v) => set({ protocolA: v })}
        />
      </Card>
      <Card kind="filled">
        {awg ? (
          <>
            <SectionTitle>{t("nodes.connector.nodeBSame", { name: a.name })}</SectionTitle>
            <Select
              label={t("nodes.connector.singboxOrXray")}
              value={protocolB?.id ?? ""}
              options={targetsB.map((p) => ({ value: p.id, label: p.label }))}
              onChange={(v) => set({ protocolB: v })}
            />
          </>
        ) : (
          <>
            <SectionTitle>{t("nodes.connector.nodeB")}</SectionTitle>
            <NodeProtocolSelect
              nodes={nodes}
              node={b}
              protocol={protocolB}
              selectNode={(v) => set({ nodeB: v, protocolB: "" })}
              selectProtocol={(v) => set({ protocolB: v })}
              protocolLabel={t("nodes.connector.backend")}
              empty={nothing}
            />
          </>
        )}
      </Card>
      {missing && <Hint>{missing}</Hint>}
      <Actions>
        <Button
          variant="filled"
          icon="link"
          disabled={disabled || a.protocols.length === 0 || !b || b.protocols.length === 0 || !!missing}
          onClick={installNow}
        >
          {t("nodes.connector.installTitle")}
        </Button>
      </Actions>
    </div>
  );
}
