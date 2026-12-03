// Chains a node (A) to another node or backend (B).
import { api, type ConnectorForm, type ConnectorKind, type NodeItem } from "../api";
import { q, useApp } from "../context";
import { NodeProtocolSelect, pick, protocolChoices, startFrom, TemplateEditor, type TemplateChoice } from "../forms";
import { useForm } from "../hooks";
import { Actions, Button, Card, SectionTitle, Select } from "../m3/components";

export const CONNECTOR_KINDS: ConnectorKind[] = ["socks5", "interface", "vless", "vless-kcp"];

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
  const { init, confirmRun, attempt } = useApp();
  const templates = init.templates.connectors.filter((t) => t.kind === s.kind);
  const b = pick(nodes, s.nodeB);
  const protocolA = pick(a.protocols, s.protocolA)?.id ?? "";
  const protocolB = pick(b?.protocols ?? [], s.protocolB);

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
    const text =
      a.id === b.id && form.a.protocol === form.b.protocol
        ? `Install a ${s.kind} connector within ${label(a, form.a.protocol)} on ${q(a.name)}? It is restarted.`
        : `Install a ${s.kind} connector: ${q(b.name)} (${label(b, form.b.protocol)}) gets the inbound, then ${q(a.name)} (${label(a, form.a.protocol)}) gets the outbound. Both backends are restarted.`;
    confirmRun({ title: "Install connector", text, ok: "Install" }, "Installing the connector…", () =>
      api.installConnector(form),
    );
  };

  const nothing = "Nothing is installed on this node yet: install a protocol on it first.";
  return (
    <div className="stack">
      <Select label="Connector type" value={s.kind} options={CONNECTOR_KINDS} onChange={selectKind} />
      <TemplateEditor templates={templates} value={s} onChange={set} label="Connector settings (JSON)" rows={11} />
      <Card kind="filled">
        <SectionTitle>{`Node A: ${a.name}`}</SectionTitle>
        <Select
          label="Backend"
          hint={a.protocols.length === 0 ? nothing : undefined}
          value={protocolA}
          options={protocolChoices(a)}
          onChange={(v) => set({ protocolA: v })}
        />
      </Card>
      <Card kind="filled">
        <SectionTitle>Node B</SectionTitle>
        <NodeProtocolSelect
          nodes={nodes}
          node={b}
          protocol={protocolB}
          selectNode={(v) => set({ nodeB: v, protocolB: "" })}
          selectProtocol={(v) => set({ protocolB: v })}
          protocolLabel="Backend"
          empty={nothing}
        />
      </Card>
      <Actions>
        <Button
          variant="filled"
          icon="link"
          disabled={disabled || a.protocols.length === 0 || !b || b.protocols.length === 0}
          onClick={installNow}
        >
          Install connector
        </Button>
      </Actions>
    </div>
  );
}
