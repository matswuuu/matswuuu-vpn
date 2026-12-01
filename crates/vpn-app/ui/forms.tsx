// Form parts that several pages and dialogs share.
import { useState } from "react";
import type { AuthKind, NodeItem, ProtocolItem, Template } from "./api";
import type { FieldSetter } from "./hooks";
import { SegmentedButton, Select, SwitchItem, TextArea, TextField, type Choice } from "./m3/components";

// ---- SSH ------------------------------------------------------------------------------------

const AUTH_CHOICES: Choice<AuthKind>[] = [
  { value: "key", label: "Private key" },
  { value: "password", label: "Password" },
];

interface SshForm {
  host: string;
  user: string;
  auth: AuthKind;
  privateKey: string;
  passphrase: string;
  password: string;
  sudo: boolean;
}

/**
 * SSH connection fields, shared by the node editor and the deploy form. The forms name the
 * SSH port differently: it is `port`, set by `setPort`.
 */
export function SshFields<F extends SshForm>({
  form,
  set,
  port,
  setPort,
}: {
  form: F;
  set: FieldSetter<F>;
  port: string;
  setPort: (port: string) => void;
}) {
  const authIndex = AUTH_CHOICES.findIndex((c) => c.value === form.auth);
  return (
    <>
      <TextField
        label="Host"
        required
        value={form.host}
        onChange={(v) => set("host", v)}
        hint="IP address or domain name"
      />
      <div className="row split">
        <TextField label="SSH port" inputMode="numeric" value={port} onChange={setPort} />
        <TextField label="User" value={form.user} onChange={(v) => set("user", v)} />
      </div>
      <div className="form-control">
        <span className="label-large">Authentication</span>
        <SegmentedButton
          label="Authentication"
          options={AUTH_CHOICES.map((c) => c.label)}
          selected={authIndex}
          onSelect={(i) => set("auth", AUTH_CHOICES[i]?.value ?? "key")}
        />
      </div>
      {form.auth === "key" ? (
        <>
          <TextArea
            label="Private key"
            value={form.privateKey}
            onChange={(v) => set("privateKey", v)}
            hint="The whole key, from -----BEGIN to -----END"
            mono
            rows={5}
          />
          <TextField
            label="Key passphrase"
            type="password"
            value={form.passphrase}
            onChange={(v) => set("passphrase", v)}
            hint="Leave empty if the key has none"
          />
        </>
      ) : (
        <TextField
          label="Password"
          type="password"
          value={form.password}
          onChange={(v) => set("password", v)}
        />
      )}
      <SwitchItem
        text="Use sudo"
        supporting="Run the setup as root through sudo, for a user other than root"
        checked={form.sudo}
        onChange={(v) => set("sudo", v)}
      />
    </>
  );
}

// ---- JSON from a template -------------------------------------------------------------------

/** The example a JSON config started from, and the config as edited. */
export interface TemplateChoice {
  template: string;
  settings: string;
}

/** Start over from `template` (none: empty). */
export const startFrom = (template: Template | undefined): TemplateChoice => ({
  template: template?.name ?? "",
  settings: template?.json ?? "",
});

/** A choice of example to start from, and the JSON it fills in to edit. */
export function TemplateEditor({
  templates,
  value,
  onChange,
  label,
  rows,
}: {
  templates: Template[];
  value: TemplateChoice;
  onChange: (change: Partial<TemplateChoice>) => void;
  label: string;
  rows: number;
}) {
  const select = (name: string) => {
    const t = templates.find((t) => t.name === name);
    if (t) onChange(startFrom(t));
  };
  return (
    <>
      <Select label="Start from example" value={value.template} options={templates.map((t) => t.name)} onChange={select} />
      <TextArea label={label} value={value.settings} onChange={(settings) => onChange({ settings })} code rows={rows} />
    </>
  );
}

// ---- a node and one of its protocols --------------------------------------------------------

/** The item with `id`, else the first. */
export const pick = <T extends { id: string }>(items: T[], id: string): T | undefined =>
  items.find((i) => i.id === id) ?? items[0];

const nodeChoices = (nodes: NodeItem[]): Choice[] => nodes.map((n) => ({ value: n.id, label: n.name }));

export const protocolChoices = (node: NodeItem | undefined): Choice[] =>
  (node?.protocols ?? []).map((p) => ({ value: p.id, label: p.label }));

export interface NodeProtocol {
  node: NodeItem | undefined;
  protocol: ProtocolItem | undefined;
  selectNode(id: string): void;
  selectProtocol(id: string): void;
}

/** A node of `nodes` and a protocol on it, each the first until chosen; choosing a node resets the protocol. */
export function useNodeProtocol(nodes: NodeItem[]): NodeProtocol {
  const [nodeId, setNodeId] = useState(() => nodes[0]?.id ?? "");
  const [protocolId, setProtocolId] = useState("");
  const node = pick(nodes, nodeId);
  return {
    node,
    protocol: pick(node?.protocols ?? [], protocolId),
    selectNode: (id) => {
      setNodeId(id);
      setProtocolId("");
    },
    selectProtocol: setProtocolId,
  };
}

/** Menus of a node and of a protocol on it; `empty` explains a node without protocols. */
export function NodeProtocolSelect({
  nodes,
  node,
  protocol,
  selectNode,
  selectProtocol,
  protocolLabel = "Protocol",
  empty,
}: NodeProtocol & { nodes: NodeItem[]; protocolLabel?: string; empty: string }) {
  return (
    <>
      <Select label="Node" value={node?.id ?? ""} options={nodeChoices(nodes)} onChange={selectNode} />
      <Select
        label={protocolLabel}
        hint={node && node.protocols.length === 0 ? empty : undefined}
        value={protocol?.id ?? ""}
        options={protocolChoices(node)}
        onChange={selectProtocol}
      />
    </>
  );
}
