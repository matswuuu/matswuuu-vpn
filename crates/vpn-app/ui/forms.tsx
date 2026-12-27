// Form parts that several pages and dialogs share.
import { useState } from "react";
import type { AuthKind, NodeItem, ProtocolItem, ProviderForm, ProviderKind, SizeItem, Template } from "./api";
import type { FieldSetter } from "./hooks";
import { useT, type MessageKey, type Translate } from "./i18n";
import { Button, SegmentedButton, Select, SwitchItem, TextArea, TextField, type Choice } from "./m3/components";

// ---- SSH ------------------------------------------------------------------------------------

const AUTH_CHOICES: { value: AuthKind; label: MessageKey }[] = [
  { value: "key", label: "forms.ssh.authKey" },
  { value: "password", label: "forms.ssh.authPassword" },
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
export function hostError(t: Translate, host: string): string | undefined {
  const h = host.trim();
  if (h === "") return t("forms.ssh.hostRequired");
  const ip = IPV4.exec(h);
  if (ip) return ip.slice(1).every((o) => Number(o) <= 255) ? undefined : t("forms.ssh.ipOctet");
  // All-numeric labels that are not a valid IPv4 address are a mistyped address, not a domain.
  if (/^[\d.]+$/.test(h)) return t("forms.ssh.ipLike");
  return DOMAIN.test(h) ? undefined : t("forms.ssh.ipOrDomain");
}

/** Why `port` is not a port number 0–65535, if it is not; empty means the default. */
export function portError(t: Translate, port: string): string | undefined {
  const p = port.trim();
  if (p === "") return undefined;
  return /^\d{1,5}$/.test(p) && Number(p) <= 65535 ? undefined : t("forms.ssh.portRange");
}

/** Why `key` is not a PEM/OpenSSH private key, if it is not; empty means unchanged. */
export function privateKeyError(t: Translate, key: string): string | undefined {
  const k = key.trim();
  if (k === "") return undefined;
  const lines = k.split(/\r?\n/).map((l) => l.trim());
  const begin = /^-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----$/.test(lines[0] ?? "");
  const end = /^-----END [A-Z0-9 ]*PRIVATE KEY-----$/.test(lines[lines.length - 1] ?? "");
  if (!begin) return t("forms.ssh.keyBegin");
  if (!end) return t("forms.ssh.keyEnd");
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
  const t = useT();
  const authIndex = AUTH_CHOICES.findIndex((c) => c.value === form.auth);
  const [touched, setTouched] = useState<ReadonlySet<Checked>>(new Set());
  const touch = (field: Checked) => () =>
    setTouched((s) => (s.has(field) ? s : new Set(s).add(field)));
  const errors = {
    host: touched.has("host") ? hostError(t, form.host) : undefined,
    port: touched.has("port") ? portError(t, port) : undefined,
    privateKey: touched.has("privateKey") ? privateKeyError(t, form.privateKey) : undefined,
  };
  return (
    <>
      <TextField
        label={t("forms.ssh.host")}
        required
        value={form.host}
        onChange={(v) => set("host", v)}
        onBlur={touch("host")}
        error={errors.host}
        hint={t("forms.ssh.hostHint")}
      />
      <div className="row split">
        <TextField
          label={t("forms.ssh.port")}
          inputMode="numeric"
          value={port}
          onChange={setPort}
          onBlur={touch("port")}
          error={errors.port}
        />
        <TextField label={t("forms.ssh.user")} value={form.user} onChange={(v) => set("user", v)} />
      </div>
      <div className="form-control">
        <span className="label-large">{t("forms.ssh.auth")}</span>
        <SegmentedButton
          label={t("forms.ssh.auth")}
          options={AUTH_CHOICES.map((c) => t(c.label))}
          selected={authIndex}
          onSelect={(i) => set("auth", AUTH_CHOICES[i]?.value ?? "key")}
        />
      </div>
      {form.auth === "key" ? (
        <>
          <TextArea
            label={t("forms.ssh.privateKey")}
            value={form.privateKey}
            onChange={(v) => set("privateKey", v)}
            onBlur={touch("privateKey")}
            error={errors.privateKey}
            hint={t("forms.ssh.privateKeyHint")}
            mono
            rows={5}
          />
          <TextField
            label={t("forms.ssh.passphrase")}
            type="password"
            value={form.passphrase}
            onChange={(v) => set("passphrase", v)}
            hint={t("forms.ssh.passphraseHint")}
          />
        </>
      ) : (
        <TextField
          label={t("forms.ssh.password")}
          type="password"
          value={form.password}
          onChange={(v) => set("password", v)}
        />
      )}
      <SwitchItem
        text={t("forms.ssh.sudo")}
        supporting={t("forms.ssh.sudoSupporting")}
        checked={form.sudo}
        onChange={(v) => set("sudo", v)}
      />
    </>
  );
}

// ---- cloud servers --------------------------------------------------------------------------

export const EMPTY_PROVIDER: ProviderForm = {
  kind: "oracle",
  name: "",
  region: "",
  tenancy: "",
  user: "",
  fingerprint: "",
  privateKey: "",
  compartment: "",
  availabilityDomain: "",
  accessKeyId: "",
  secretAccessKey: "",
  availabilityZone: "",
  subnet: "",
  image: "",
  ubuntuVersion: "",
  bootVolumeGb: "",
};

/** The kinds of cloud provider accounts, and what each is called. */
export const PROVIDER_KINDS: { value: ProviderKind; label: string }[] = [
  { value: "oracle", label: "Oracle Cloud" },
  { value: "aws", label: "AWS" },
];

export const providerLabel = (kind: ProviderKind) => PROVIDER_KINDS.find((k) => k.value === kind)?.label ?? kind;

/** What an account of `kind` needs, and where the provider's console shows it. */
export const providerHelp = (t: Translate, kind: ProviderKind) =>
  kind === "aws" ? t("forms.aws.help") : t("forms.oracle.help");

/** Whether everything a new account of its kind needs is filled in. */
export const providerFilled = (p: ProviderForm) =>
  (p.kind === "aws"
    ? [p.region, p.accessKeyId, p.secretAccessKey]
    : [p.region, p.tenancy, p.user, p.fingerprint, p.privateKey]
  ).every((v) => v.trim() !== "");

/**
 * The fields of a cloud provider account, with its kind to pick unless `editing` (an account
 * keeps its kind; its stored secret is kept when its field is left empty). `named`: with the
 * account's own name (not when it only sets up a server).
 */
export function ProviderFields({
  form,
  set,
  editing,
  named,
}: {
  form: ProviderForm;
  set: FieldSetter<ProviderForm>;
  editing?: boolean;
  named?: boolean;
}) {
  const t = useT();
  const [more, setMore] = useState(false);
  const aws = form.kind === "aws";
  return (
    <>
      {!editing && (
        <SegmentedButton
          label={t("forms.provider.kind")}
          options={PROVIDER_KINDS.map((k) => k.label)}
          selected={PROVIDER_KINDS.findIndex((k) => k.value === form.kind)}
          onSelect={(i) => set("kind", PROVIDER_KINDS[i]?.value ?? "oracle")}
        />
      )}
      {named && (
        <TextField
          label={t("forms.provider.accountName")}
          value={form.name}
          onChange={(v) => set("name", v)}
          placeholder={aws ? "aws" : "oci"}
        />
      )}
      <TextField
        label={t("forms.provider.region")}
        required
        value={form.region}
        onChange={(v) => set("region", v)}
        placeholder={aws ? "eu-central-1" : "eu-frankfurt-1"}
      />
      {aws ? <AwsKey form={form} set={set} editing={editing} /> : <OracleKey form={form} set={set} editing={editing} />}
      <div>
        <Button icon={more ? "expandLess" : "expandMore"} onClick={() => setMore(!more)}>
          {more ? t("forms.fewerOptions") : t("forms.moreOptions")}
        </Button>
      </div>
      {more && (
        <>
          {aws ? (
            <>
              <TextField
                label={t("forms.aws.subnet")}
                value={form.subnet}
                onChange={(v) => set("subnet", v)}
                placeholder="subnet-…"
                hint={t("forms.aws.subnetHint")}
              />
              <TextField
                label={t("forms.aws.availabilityZone")}
                value={form.availabilityZone}
                onChange={(v) => set("availabilityZone", v)}
                hint={t("forms.aws.availabilityZoneHint")}
              />
              <TextField
                label={t("forms.aws.image")}
                value={form.image}
                onChange={(v) => set("image", v)}
                placeholder="ami-…"
                hint={t("forms.aws.imageHint")}
              />
            </>
          ) : (
            <>
              <TextField
                label={t("forms.oracle.compartment")}
                value={form.compartment}
                onChange={(v) => set("compartment", v)}
                hint={t("forms.oracle.compartmentHint")}
              />
              <TextField
                label={t("forms.oracle.subnet")}
                value={form.subnet}
                onChange={(v) => set("subnet", v)}
                hint={t("forms.oracle.subnetHint")}
              />
              <TextField
                label={t("forms.oracle.availabilityDomain")}
                value={form.availabilityDomain}
                onChange={(v) => set("availabilityDomain", v)}
                hint={t("forms.oracle.availabilityDomainHint")}
              />
              <TextField
                label={t("forms.oracle.image")}
                value={form.image}
                onChange={(v) => set("image", v)}
                hint={t("forms.oracle.imageHint")}
              />
            </>
          )}
          <div className="row split">
            <TextField
              label={t("forms.provider.ubuntuVersion")}
              value={form.ubuntuVersion}
              onChange={(v) => set("ubuntuVersion", v)}
              placeholder="24.04"
            />
            <TextField
              label={t("forms.provider.bootVolume")}
              inputMode="numeric"
              value={form.bootVolumeGb}
              onChange={(v) => set("bootVolumeGb", v)}
              placeholder={t("forms.provider.bootVolumePlaceholder")}
            />
          </div>
        </>
      )}
    </>
  );
}

interface KeyFieldsProps {
  form: ProviderForm;
  set: FieldSetter<ProviderForm>;
  editing?: boolean;
}

/** An Oracle Cloud API signing key. */
function OracleKey({ form, set, editing }: KeyFieldsProps) {
  const t = useT();
  return (
    <>
      <TextField
        label={t("forms.oracle.tenancy")}
        required
        value={form.tenancy}
        onChange={(v) => set("tenancy", v)}
        placeholder="ocid1.tenancy.oc1..aaaa…"
      />
      <TextField
        label={t("forms.oracle.user")}
        required
        value={form.user}
        onChange={(v) => set("user", v)}
        placeholder="ocid1.user.oc1..aaaa…"
      />
      <TextField
        label={t("forms.oracle.fingerprint")}
        required
        value={form.fingerprint}
        onChange={(v) => set("fingerprint", v)}
        placeholder="12:34:56:…:ef"
      />
      <TextArea
        label={t("forms.oracle.privateKey")}
        required={!editing}
        value={form.privateKey}
        onChange={(v) => set("privateKey", v)}
        hint={editing ? t("forms.oracle.privateKeyKeep") : t("forms.oracle.privateKeyHint")}
        mono
        rows={4}
      />
    </>
  );
}

/** An AWS access key. */
function AwsKey({ form, set, editing }: KeyFieldsProps) {
  const t = useT();
  return (
    <>
      <TextField
        label={t("forms.aws.accessKeyId")}
        required
        value={form.accessKeyId}
        onChange={(v) => set("accessKeyId", v)}
        placeholder="AKIA…"
      />
      <TextField
        label={t("forms.aws.secretAccessKey")}
        type="password"
        required={!editing}
        value={form.secretAccessKey}
        onChange={(v) => set("secretAccessKey", v)}
        hint={editing ? t("forms.aws.secretAccessKeyKeep") : undefined}
      />
    </>
  );
}

export const sizeChoices = (sizes: SizeItem[]) => sizes.map((s) => ({ value: s.size, label: s.label }));

/** The rules that let traffic in besides SSH. */
export function FirewallField({ value, onChange, label }: { value: string; onChange: (v: string) => void; label?: string }) {
  const t = useT();
  return (
    <TextArea
      label={label ?? t("forms.firewall.label")}
      value={value}
      onChange={onChange}
      hint={t("forms.firewall.hint")}
      mono
      rows={4}
    />
  );
}

/** Where SSH may come from. */
export function SshSourcesField({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  const t = useT();
  return (
    <TextField
      label={t("forms.sshSources.label")}
      value={value}
      onChange={onChange}
      placeholder={t("forms.sshSources.placeholder")}
      hint={t("forms.sshSources.hint")}
    />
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

/** An example's name, marked when it is the recommended setup or legacy raw TCP. */
function templateLabel(t: Translate, template: Template): string {
  switch (template.status) {
    case "recommended":
      return t("forms.template.recommended", { name: template.name });
    case "legacy":
      return t("forms.template.legacy", { name: template.name });
    default:
      return template.name;
  }
}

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
  const t = useT();
  const select = (name: string) => {
    const template = templates.find((x) => x.name === name);
    if (template) onChange(startFrom(template));
  };
  return (
    <>
      <Select label={t("forms.template.startFrom")} value={value.template} options={templates.map((x) => ({ value: x.name, label: templateLabel(t, x) }))} onChange={select} />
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
  protocolLabel,
  empty,
}: NodeProtocol & { nodes: NodeItem[]; protocolLabel?: string; empty: string }) {
  const t = useT();
  return (
    <>
      <Select label={t("forms.node")} value={node?.id ?? ""} options={nodeChoices(nodes)} onChange={selectNode} />
      <Select
        label={protocolLabel ?? t("forms.protocol")}
        hint={node && node.protocols.length === 0 ? empty : undefined}
        value={protocol?.id ?? ""}
        options={protocolChoices(node)}
        onChange={selectProtocol}
      />
    </>
  );
}
