import { useState } from "react";
import { api, type CloudServerForm, type NodeForm, type NodeItem } from "../api";
import { useApp } from "../context";
import { FirewallField, SshFields, SshSourcesField } from "../forms";
import { useForm, useSubmit, type FieldSetter } from "../hooks";
import { useT, type MessageKey } from "../i18n";
import {
  Actions,
  Button,
  Card,
  Dialog,
  Divider,
  FormError,
  Hint,
  SegmentedButton,
  Select,
  SwitchItem,
  TextField,
} from "../m3/components";
import { MachineField, NO_MACHINE } from "./MachinePicker";
import { PoolFields, POOL_DEFAULTS } from "./PoolFields";

function initial(node: NodeItem | null): NodeForm {
  const c = node?.connection;
  return {
    name: node?.name ?? "",
    local: node?.local ?? false,
    host: c?.host ?? "",
    port: String(c?.port ?? 22),
    user: c?.user ?? "root",
    // Secrets never come back from the server: empty fields keep the stored ones.
    auth: c?.password ? "password" : "key",
    privateKey: "",
    passphrase: "",
    password: "",
    sudo: c?.sudo ?? false,
    publicHost: c?.publicHost ?? "",
    dns: false,
    dnsName: "",
    dnsIp: "",
    country: node?.countryOverride ?? "",
    limit: node?.limit ? String(Number((node.limit / 1024 ** 3).toFixed(3))) : "",
  };
}

/**
 * The node's country, which split routing picks exits by. Empty means the one the node reports
 * when asked (from the node itself: nothing about it leaves this device or the vpn-server).
 */
function CountryField({ node, value, onChange }: { node: NodeItem | null; value: string; onChange: (v: string) => void }) {
  const { run, view } = useApp();
  const t = useT();
  // As of the latest snapshot: detecting updates it.
  const detected = view.session?.nodes.find((n) => n.id === node?.id)?.detectedCountry ?? null;
  const detect = () => {
    if (node) void run(t("forms.country.detecting", { name: node.name }), () => api.detectCountry(node.id));
  };
  return (
    <div className="row split">
      <TextField
        label={t("forms.country.label")}
        value={value}
        onChange={(v) => onChange(v.toUpperCase())}
        placeholder={detected ?? t("forms.country.placeholder")}
        hint={
          detected
            ? t("forms.country.hintDetected", { country: detected })
            : t("forms.country.hint")
        }
      />
      {node && (
        <Button variant="text" icon="sync" onClick={detect}>
          {t("forms.country.detect")}
        </Button>
      )}
    </div>
  );
}

const CLOUD_DEFAULTS: CloudServerForm = {
  provider: "",
  name: "",
  machine: NO_MACHINE,
  user: "",
  sshPort: "",
  sshSources: "",
  firewall: "tcp 443",
  dns: false,
  dnsName: "",
};

type Mode = "existing" | "cloud" | "pool";
const MODES: { value: Mode; label: MessageKey }[] = [
  { value: "existing", label: "forms.mode.existing" },
  { value: "cloud", label: "forms.mode.cloud" },
  { value: "pool", label: "forms.mode.pool" },
];

/**
 * The option to register a DNS name for a new node, at the vpn-server's DNS provider (or a
 * way to add one). `ip` is the record's address, for nodes whose own address won't do.
 */
function DnsFields({
  on,
  setOn,
  name,
  setName,
  ip,
}: {
  on: boolean;
  setOn: (on: boolean) => void;
  name: string;
  setName: (name: string) => void;
  ip?: { value: string; set: (ip: string) => void; required: boolean };
}) {
  const { view, editDnsProvider } = useApp();
  const t = useT();
  const dns = view.session?.dns;
  if (!dns) return null;
  if (!dns.provider) {
    return (
      <>
        <Divider />
        <Hint>{t("forms.dns.needProvider")}</Hint>
        <Actions start>
          <Button variant="text" icon="add" onClick={() => editDnsProvider(() => setOn(true))}>
            {t("forms.dns.addProvider")}
          </Button>
        </Actions>
      </>
    );
  }
  return (
    <>
      <Divider />
      <SwitchItem
        text={t("forms.dns.register")}
        supporting={t("forms.dns.registerSupporting", { provider: dns.provider.label })}
        checked={on}
        onChange={setOn}
      />
      {on && (
        <>
          <TextField
            label={t("forms.dns.name")}
            required
            value={name}
            onChange={setName}
            placeholder="vpn.example.com"
            hint={t("forms.dns.nameHint")}
          />
          {ip && (
            <TextField
              label={t("forms.dns.ip")}
              required={ip.required}
              inputMode="numeric"
              value={ip.value}
              onChange={ip.set}
              placeholder={ip.required ? "203.0.113.10" : t("forms.dns.ipPlaceholder")}
              hint={
                ip.required
                  ? t("forms.dns.ipHintRequired")
                  : t("forms.dns.ipHint")
              }
            />
          )}
        </>
      )}
    </>
  );
}

/** A new server rented through the vpn-server, which adds it as a node once it is set up. */
function CloudServerFields({ form, set }: { form: CloudServerForm; set: FieldSetter<CloudServerForm> }) {
  const { view, editProvider } = useApp();
  const t = useT();
  const providers = view.session?.cloud?.providers ?? [];
  const provider = providers.find((p) => p.id === form.provider) ?? providers[0];
  const [more, setMore] = useState(false);
  const addAccount = (
    <Button variant={providers.length === 0 ? "tonal" : "text"} icon="add" onClick={() => editProvider(null, (id) => set("provider", id))}>
      {t("forms.cloud.addAccount")}
    </Button>
  );
  if (!provider) {
    return (
      <>
        <Hint>{t("forms.cloud.needAccount")}</Hint>
        <Actions start>{addAccount}</Actions>
      </>
    );
  }
  return (
    <>
      <Hint>{t("forms.cloud.about")}</Hint>
      <Select
        label={t("forms.cloud.account")}
        value={provider.id}
        options={providers.map((p) => ({ value: p.id, label: `${p.name} · ${p.subtitle}` }))}
        onChange={(v) => set("provider", v)}
      />
      <Actions start>{addAccount}</Actions>
      <TextField label={t("forms.cloud.name")} required value={form.name} onChange={(v) => set("name", v)} placeholder="edge-1" autoFocus />
      <MachineField
        value={form.machine}
        onChange={(m) => set("machine", m)}
        load={() => api.cloudMachines(provider.id)}
        source={provider.id}
        eager
      />
      <FirewallField value={form.firewall} onChange={(v) => set("firewall", v)} />
      <DnsFields
        on={form.dns}
        setOn={(v) => set("dns", v)}
        name={form.dnsName}
        setName={(v) => set("dnsName", v)}
      />
      <div>
        <Button icon={more ? "expandLess" : "expandMore"} onClick={() => setMore(!more)}>
          {more ? t("forms.fewerOptions") : t("forms.moreOptions")}
        </Button>
      </div>
      {more && (
        <>
          <div className="row split">
            <TextField label={t("forms.cloud.adminUser")} value={form.user} onChange={(v) => set("user", v)} placeholder="vpnadmin" />
            <TextField
              label={t("forms.cloud.sshPort")}
              inputMode="numeric"
              value={form.sshPort}
              onChange={(v) => set("sshPort", v)}
              placeholder={t("forms.cloud.sshPortPlaceholder")}
            />
          </div>
          <SshSourcesField value={form.sshSources} onChange={(v) => set("sshSources", v)} />
        </>
      )}
    </>
  );
}

/** Editor of a vpn-server node; `node: null` adds one, or rents a new cloud server for it. */
export function NodeEditor({ node, onClose }: { node: NodeItem | null; onClose: () => void }) {
  const { run, view, show } = useApp();
  const t = useT();
  const [form, set] = useForm(() => initial(node));
  const [cloud, setCloud] = useForm(CLOUD_DEFAULTS);
  const [pool, setPool] = useForm(POOL_DEFAULTS);
  const { error, submit } = useSubmit();
  const isNew = node === null;
  const canRent = isNew && view.session?.cloud != null;
  const [mode, setMode] = useState<Mode>("existing");
  const renting = canRent && mode === "cloud";
  // A pool: its own form, for a node the vpn-server moves off blocked servers.
  const pooling = canRent && mode === "pool";
  // The trusted host key, as of the latest snapshot (it changes when forgotten).
  const hostKey = view.session?.nodes.find((n) => n.id === node?.id)?.connection?.hostKey ?? null;
  const providers = view.session?.cloud?.providers ?? [];

  const save = () => {
    if (pooling) {
      const provider = providers.find((p) => p.id === pool.provider) ?? providers[0];
      const submitted = { ...pool, provider: provider?.id ?? "" };
      void submit(t("forms.pool.creating", { name: pool.name.trim() }), () => api.createPool(submitted), onClose);
    } else if (renting) {
      const provider = providers.find((p) => p.id === cloud.provider) ?? providers[0];
      const submitted = { ...cloud, provider: provider?.id ?? "" };
      void submit(t("forms.node.creating", { name: cloud.name.trim() }), () => api.createCloudServer(submitted), (key) => {
        onClose();
        show(key);
      });
    } else {
      void submit(t("forms.node.saving", { name: form.name.trim() }), () => api.saveNode(node?.id ?? null, form), onClose);
    }
  };

  const forget = () => {
    if (node) void run(t("forms.node.forgetting"), () => api.forgetHostKey(node.id));
  };

  return (
    <Dialog
      title={pooling ? t("forms.pool.title") : isNew ? t("forms.node.addTitle") : t("forms.node.editTitle")}
      fullScreenWhenCompact
      confirmText={pooling ? t("forms.pool.create") : renting ? t("forms.node.createServer") : t("common.save")}
      confirmDisabled={(renting || pooling) && providers.length === 0}
      onConfirm={save}
      onDismiss={onClose}
    >
      {canRent && (
        <SegmentedButton
          label={t("forms.mode.label")}
          options={MODES.map((m) => t(m.label))}
          selected={MODES.findIndex((m) => m.value === mode)}
          onSelect={(i) => setMode(MODES[i]?.value ?? "existing")}
        />
      )}
      {pooling ? (
        <PoolFields form={pool} set={setPool} />
      ) : renting ? (
        <CloudServerFields form={cloud} set={setCloud} />
      ) : (
        <>
          <TextField label={t("forms.node.name")} value={form.name} onChange={(v) => set("name", v)} placeholder="my-vps" autoFocus={isNew} />
          <SwitchItem
            text={t("forms.node.local")}
            checked={form.local}
            onChange={(v) => set("local", v)}
          />
          <TextField
            label={t("forms.node.publicAddress")}
            value={form.publicHost}
            onChange={(v) => set("publicHost", v)}
            placeholder={form.local ? "vpn.example.com" : t("forms.node.publicAddressPlaceholder")}
          />
          <CountryField node={node} value={form.country} onChange={(v) => set("country", v)} />
          <TextField
            label={t("forms.node.limit")}
            inputMode="text"
            value={form.limit}
            onChange={(v) => set("limit", v)}
            hint={t("forms.node.limitHint")}
          />
          {!form.local && (
            <>
              <Divider />
              <SshFields form={form} set={set} port={form.port} setPort={(v) => set("port", v)} />
              {hostKey && (
                <Card kind="filled">
                  <span className="label-large field-label">{t("forms.node.hostKey")}</span>
                  <span className="mono selectable">{hostKey}</span>
                  <Actions start>
                    <Button variant="outlined" icon="delete" onClick={forget}>
                      {t("forms.node.forgetHostKey")}
                    </Button>
                  </Actions>
                </Card>
              )}
            </>
          )}
          {isNew && (
            <DnsFields
              on={form.dns}
              setOn={(v) => set("dns", v)}
              name={form.dnsName}
              setName={(v) => set("dnsName", v)}
              ip={{
                value: form.dnsIp,
                set: (v) => set("dnsIp", v),
                // The vpn-server machine has no address of its own here: its public address (or
                // what it resolves to) is all there is, and the name itself won't do.
                required:
                  form.local &&
                  ["", form.dnsName.trim().toLowerCase()].includes(form.publicHost.trim().toLowerCase()),
              }}
            />
          )}
        </>
      )}
      {error && <FormError>{error}</FormError>}
    </Dialog>
  );
}
