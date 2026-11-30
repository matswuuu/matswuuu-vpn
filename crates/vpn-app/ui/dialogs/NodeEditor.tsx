import { api, type NodeForm, type NodeItem } from "../api";
import { useApp } from "../context";
import { SshFields } from "../forms";
import { useForm, useSubmit } from "../hooks";
import { Actions, Button, Card, Dialog, Divider, FormError, SwitchItem, TextField } from "../m3/components";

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
  };
}

/** Editor of a vpn-server node; `node: null` adds one. */
export function NodeEditor({ node, onClose }: { node: NodeItem | null; onClose: () => void }) {
  const { run, view } = useApp();
  const [form, set] = useForm(() => initial(node));
  const { error, submit } = useSubmit();
  const isNew = node === null;
  // The trusted host key, as of the latest snapshot (it changes when forgotten).
  const hostKey = view.session?.nodes.find((n) => n.id === node?.id)?.connection?.hostKey ?? null;

  const save = () => void submit(`Saving node ${form.name.trim()}…`, () => api.saveNode(node?.id ?? null, form), onClose);

  const forget = () => {
    if (node) void run("Forgetting the host key…", () => api.forgetHostKey(node.id));
  };

  return (
    <Dialog
      title={isNew ? "Add node" : "Edit node"}
      fullScreenWhenCompact
      confirmText="Save"
      onConfirm={save}
      onDismiss={onClose}
    >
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
      {error && <FormError>{error}</FormError>}
    </Dialog>
  );
}
