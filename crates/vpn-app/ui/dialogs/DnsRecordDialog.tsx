import { api, type DnsRecordForm, type NodeItem } from "../api";
import { q, useApp } from "../context";
import { useForm, useSubmit } from "../hooks";
import { Actions, Button, Dialog, FormError, Hint, TextField } from "../m3/components";

/** A node's DNS record: set it (again, after a failure), rename it or delete it. */
export function DnsRecordDialog({ node, onClose }: { node: NodeItem; onClose: () => void }) {
  const { view, run } = useApp();
  const provider = view.session?.dns?.provider ?? null;
  const record = node.dns;
  const [form, set] = useForm<DnsRecordForm>(() => ({
    name: record?.name ?? "",
    ip: "",
    ttl: record ? String(record.ttl) : "",
  }));
  const { error, submit } = useSubmit();
  const save = () => void submit(`Pointing ${form.name.trim()} at ${node.name}…`, () => api.setNodeDns(node.id, form), onClose);
  const remove = () => {
    onClose();
    void run(`Deleting the DNS record of ${node.name}…`, () => api.deleteNodeDns(node.id));
  };
  const publicHost = node.connection?.publicHost;

  return (
    <Dialog
      title={`DNS name of ${node.name}`}
      fullScreenWhenCompact
      confirmText="Save"
      confirmDisabled={!provider}
      onConfirm={save}
      onDismiss={onClose}
    >
      <Hint>
        {provider
          ? `An A record at ${provider.label} that points at the node. Another name replaces the record; the old one is deleted.`
          : "The vpn-server has no DNS provider anymore: add one with Cloud and DNS on the Network page."}
      </Hint>
      {record?.error && <FormError>{`Making ${record.name} failed: ${record.error}`}</FormError>}
      <TextField
        label="DNS name"
        required
        value={form.name}
        onChange={(v) => set("name", v)}
        placeholder="vpn.example.com"
        autoFocus
      />
      <div className="row split">
        <TextField
          label="Record address"
          inputMode="numeric"
          value={form.ip}
          onChange={(v) => set("ip", v)}
          placeholder={record?.ip ?? "automatic"}
          hint="IPv4; leave empty for the node's address"
        />
        <TextField label="TTL" inputMode="numeric" value={form.ttl} onChange={(v) => set("ttl", v)} placeholder="300" hint="Seconds" />
      </div>
      <Hint>
        {publicHost
          ? `Client links use the public address ${q(publicHost)}, which the node has set; clear it to use the name. Links already given out keep their address.`
          : "New client links use the name. Links already given out keep their address."}
      </Hint>
      {record && (
        <Actions start>
          <Button variant="outlined" icon="delete" destructive onClick={remove}>
            Delete record
          </Button>
        </Actions>
      )}
      {error && <FormError>{error}</FormError>}
    </Dialog>
  );
}
