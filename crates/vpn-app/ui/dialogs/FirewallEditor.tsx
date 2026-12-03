import { api, type CloudServerItem } from "../api";
import { FirewallField, SshSourcesField } from "../forms";
import { useForm, useSubmit } from "../hooks";
import { Dialog, FormError, Hint } from "../m3/components";

/** The firewall of a cloud server: what may come in, on the server and at the provider. */
export function FirewallEditor({ server, onClose }: { server: CloudServerItem; onClose: () => void }) {
  const [form, set] = useForm(() => ({ rules: server.firewall, sshSources: server.sshSources }));
  const { error, submit } = useSubmit();
  const save = () => void submit(`Updating the firewall of ${server.name}…`, () => api.setFirewall(server.id, form), onClose);
  return (
    <Dialog title={`Firewall of ${server.name}`} fullScreenWhenCompact confirmText="Apply" onConfirm={save} onDismiss={onClose}>
      <Hint>
        {`SSH (port ${server.sshPort}) is always open. The rules replace the current ones on the server's own firewall${
          server.networkRules ? ` and at ${server.providerKind}` : ""
        }; nothing changes unless both take them.`}
      </Hint>
      <FirewallField value={form.rules} onChange={(v) => set("rules", v)} />
      <SshSourcesField value={form.sshSources} onChange={(v) => set("sshSources", v)} />
      {error && <FormError>{error}</FormError>}
    </Dialog>
  );
}
