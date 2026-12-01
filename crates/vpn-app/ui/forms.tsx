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

const IPV4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
// One or more labels, then a top-level domain of letters: `example.com`, `vpn.my-host.io`.
const DOMAIN = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;

/** Why `host` is not an IPv4 address or a domain name, if it is not. */
export function hostError(host: string): string | undefined {
  const h = host.trim();
  if (h === "") return "Enter a host";
  const ip = IPV4.exec(h);
  if (ip) return ip.slice(1).every((o) => Number(o) <= 255) ? undefined : "Each part of an IP address is 0–255";
  // All-numeric labels that are not a valid IPv4 address are a mistyped address, not a domain.
  if (/^[\d.]+$/.test(h)) return "Enter an IP address like 203.0.113.7";
  return DOMAIN.test(h) ? undefined : "Enter an IP address or a domain name";
}

/** Why `port` is not a port number 0–65535, if it is not; empty means the default. */
export function portError(port: string): string | undefined {
  const p = port.trim();
  if (p === "") return undefined;
  return /^\d{1,5}$/.test(p) && Number(p) <= 65535 ? undefined : "A port is a number 0–65535";
}

/** Why `key` is not a PEM/OpenSSH private key, if it is not; empty means unchanged. */
export function privateKeyError(key: string): string | undefined {
  const k = key.trim();
  if (k === "") return undefined;
  const lines = k.split(/\r?\n/).map((l) => l.trim());
  const begin = /^-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----$/.test(lines[0] ?? "");
  const end = /^-----END [A-Z0-9 ]*PRIVATE KEY-----$/.test(lines[lines.length - 1] ?? "");
  if (!begin) return "The key must start with a -----BEGIN … PRIVATE KEY----- line";
  if (!end) return "The key must end with an -----END … PRIVATE KEY----- line";
  return undefined;
}

type Checked = "host" | "port" | "privateKey";

/**
 * SSH connection fields, shared by the node editor and the deploy form. The forms name the
 * SSH port differently: it is `port`, set by `setPort`. Host, port and key are checked once
 * the field loses focus, and rechecked as they are edited from then on.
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
  const [touched, setTouched] = useState<ReadonlySet<Checked>>(new Set());
  const touch = (field: Checked) => () =>
    setTouched((t) => (t.has(field) ? t : new Set(t).add(field)));
  const errors = {
    host: touched.has("host") ? hostError(form.host) : undefined,
    port: touched.has("port") ? portError(port) : undefined,
    privateKey: touched.has("privateKey") ? privateKeyError(form.privateKey) : undefined,
  };
  return (
    <>
      <TextField
        label="Host"
        required
        value={form.host}
        onChange={(v) => set("host", v)}
        onBlur={touch("host")}
        error={errors.host}
        hint="IP address or domain name"
      />
      <div className="row split">
        <TextField
          label="SSH port"
          inputMode="numeric"
          value={port}
          onChange={setPort}
          onBlur={touch("port")}
          error={errors.port}
        />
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
            onBlur={touch("privateKey")}
            error={errors.privateKey}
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
