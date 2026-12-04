import { useState } from "react";
import { api, type CloudServerForm, type NodeForm, type NodeItem } from "../api";
import { useApp } from "../context";
import { FirewallField, SshFields, SshSourcesField, sizeChoices } from "../forms";
import { useForm, useSubmit, type FieldSetter } from "../hooks";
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
  };
}

/**
 * The node's country, which split routing picks exits by. Empty means the one the node reports
 * when asked (from the node itself: nothing about it leaves this device or the vpn-server).
 */
function CountryField({ node, value, onChange }: { node: NodeItem | null; value: string; onChange: (v: string) => void }) {
  const { run, view } = useApp();
  // As of the latest snapshot: detecting updates it.
  const detected = view.session?.nodes.find((n) => n.id === node?.id)?.detectedCountry ?? null;
  const detect = () => {
    if (node) void run(`Asking ${node.name} where it is…`, () => api.detectCountry(node.id));
  };
  return (
    <div className="row split">
      <TextField
        label="Country"
        value={value}
        onChange={(v) => onChange(v.toUpperCase())}
        placeholder={detected ?? "detected"}
        hint={
          detected
            ? `ISO code like DE; empty uses the detected ${detected}`
            : "ISO code like DE; empty uses the one the node reports"
        }
      />
      {node && (
        <Button variant="text" icon="sync" onClick={detect}>
          Detect
        </Button>
      )}
    </div>
  );
}

const CLOUD_DEFAULTS: CloudServerForm = {
  provider: "",
  name: "",
  size: "minimal",
  user: "",
  sshPort: "",
  sshSources: "",
  firewall: "tcp 443",
  dns: false,
  dnsName: "",
};

type Mode = "existing" | "cloud";
const MODES: { value: Mode; label: string }[] = [
  { value: "existing", label: "Existing machine" },
  { value: "cloud", label: "New cloud server" },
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
  const dns = view.session?.dns;
  if (!dns) return null;
  if (!dns.provider) {
    return (
      <>
        <Divider />
        <Hint>
          To register a DNS name for the node, add a DNS provider (Cloudflare or Namecheap) to the vpn-server first.
        </Hint>
        <Actions start>
          <Button variant="text" icon="add" onClick={() => editDnsProvider(() => setOn(true))}>
            Add DNS provider
          </Button>
        </Actions>
      </>
    );
  }
  return (
    <>
      <Divider />
      <SwitchItem
        text="Register a DNS name"
        supporting={`An A record at ${dns.provider.label} pointing at the node; client links then use the name`}
        checked={on}
        onChange={setOn}
      />
      {on && (
        <>
          <TextField
            label="DNS name"
            required
            value={name}
            onChange={setName}
            placeholder="vpn.example.com"
            hint="The full name, in a domain the provider has"
          />
          {ip && (
            <TextField
              label="Record address"
              required={ip.required}
              inputMode="numeric"
              value={ip.value}
              onChange={ip.set}
              placeholder={ip.required ? "203.0.113.10" : "the node's address"}
              hint={
                ip.required
                  ? "The vpn-server machine's public IPv4 address"
                  : "IPv4; leave empty for the node's address"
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
  const providers = view.session?.cloud?.providers ?? [];
  const provider = providers.find((p) => p.id === form.provider) ?? providers[0];
  const [more, setMore] = useState(false);
  const addAccount = (
    <Button variant={providers.length === 0 ? "tonal" : "text"} icon="add" onClick={() => editProvider(null, (id) => set("provider", id))}>
      Add account
    </Button>
  );
  if (!provider) {
    return (
      <>
        <Hint>
          The vpn-server rents the server from your Oracle Cloud account, protects it on its first boot (SSH with
          keys only on a random port, a firewall, fail2ban) and adds it as a node. Add the account first.
        </Hint>
        <Actions start>{addAccount}</Actions>
      </>
    );
  }
  return (
    <>
      <Hint>
        The vpn-server rents the server, protects it on its first boot (SSH with keys only on a random port, a
        firewall, fail2ban) and adds it as a node. That takes a few minutes; it shows on the Network page meanwhile.
      </Hint>
      <Select
        label="Cloud account"
        value={provider.id}
        options={providers.map((p) => ({ value: p.id, label: `${p.name} · ${p.subtitle}` }))}
        onChange={(v) => set("provider", v)}
      />
      <Actions start>{addAccount}</Actions>
      <TextField label="Name" required value={form.name} onChange={(v) => set("name", v)} placeholder="edge-1" autoFocus />
      <Select label="Size" value={form.size} options={sizeChoices(provider.sizes)} onChange={(v) => set("size", v)} />
      <FirewallField value={form.firewall} onChange={(v) => set("firewall", v)} />
      <DnsFields
        on={form.dns}
        setOn={(v) => set("dns", v)}
        name={form.dnsName}
        setName={(v) => set("dnsName", v)}
      />
      <div>
        <Button icon={more ? "expandLess" : "expandMore"} onClick={() => setMore(!more)}>
          {more ? "Fewer options" : "More options"}
        </Button>
      </div>
      {more && (
        <>
          <div className="row split">
            <TextField label="Admin user" value={form.user} onChange={(v) => set("user", v)} placeholder="vpnadmin" />
            <TextField
              label="SSH port"
              inputMode="numeric"
              value={form.sshPort}
              onChange={(v) => set("sshPort", v)}
              placeholder="random"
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
  const [form, set] = useForm(() => initial(node));
  const [cloud, setCloud] = useForm(CLOUD_DEFAULTS);
  const { error, submit } = useSubmit();
  const isNew = node === null;
  const canRent = isNew && view.session?.cloud != null;
  const [mode, setMode] = useState<Mode>("existing");
  const renting = canRent && mode === "cloud";
  // The trusted host key, as of the latest snapshot (it changes when forgotten).
  const hostKey = view.session?.nodes.find((n) => n.id === node?.id)?.connection?.hostKey ?? null;
  const providers = view.session?.cloud?.providers ?? [];

  const save = () => {
    if (renting) {
      const provider = providers.find((p) => p.id === cloud.provider) ?? providers[0];
      const submitted = { ...cloud, provider: provider?.id ?? "" };
      void submit(`Creating ${cloud.name.trim()}…`, () => api.createCloudServer(submitted), (key) => {
        onClose();
        show(key);
      });
    } else {
      void submit(`Saving node ${form.name.trim()}…`, () => api.saveNode(node?.id ?? null, form), onClose);
    }
  };

  const forget = () => {
    if (node) void run("Forgetting the host key…", () => api.forgetHostKey(node.id));
  };

  return (
    <Dialog
      title={isNew ? "Add node" : "Edit node"}
      fullScreenWhenCompact
      confirmText={renting ? "Create server" : "Save"}
      confirmDisabled={renting && providers.length === 0}
      onConfirm={save}
      onDismiss={onClose}
    >
      {canRent && (
        <SegmentedButton
          label="Where the node is"
          options={MODES.map((m) => m.label)}
          selected={MODES.findIndex((m) => m.value === mode)}
          onSelect={(i) => setMode(MODES[i]?.value ?? "existing")}
        />
      )}
      {renting ? (
        <CloudServerFields form={cloud} set={setCloud} />
      ) : (
        <>
          <TextField label="Name" value={form.name} onChange={(v) => set("name", v)} placeholder="my-vps" autoFocus={isNew} />
          <SwitchItem
            text="The vpn-server machine itself"
            checked={form.local}
            onChange={(v) => set("local", v)}
          />
          <TextField
            label="Public address"
            value={form.publicHost}
            onChange={(v) => set("publicHost", v)}
            placeholder={form.local ? "vpn.example.com" : "optional"}
          />
          <CountryField node={node} value={form.country} onChange={(v) => set("country", v)} />
          {!form.local && (
            <>
              <Divider />
              <SshFields form={form} set={set} port={form.port} setPort={(v) => set("port", v)} />
              {hostKey && (
                <Card kind="filled">
                  <span className="label-large field-label">Trusted host key</span>
                  <span className="mono selectable">{hostKey}</span>
                  <Actions start>
                    <Button variant="outlined" icon="delete" onClick={forget}>
                      Forget host key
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
