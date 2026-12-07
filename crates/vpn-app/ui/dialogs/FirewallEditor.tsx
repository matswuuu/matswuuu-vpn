import { api, type CloudServerItem } from "../api";
import { FirewallField, SshSourcesField } from "../forms";
import { useForm, useSubmit } from "../hooks";
import { useT } from "../i18n";
import { Dialog, FormError, Hint } from "../m3/components";

/** The firewall of a cloud server: what may come in, on the server and at the provider. */
export function FirewallEditor({ server, onClose }: { server: CloudServerItem; onClose: () => void }) {
  const t = useT();
  const [form, set] = useForm(() => ({ rules: server.firewall, sshSources: server.sshSources }));
  const { error, submit } = useSubmit();
  const save = () =>
    void submit(t("forms.firewallEditor.updating", { name: server.name }), () => api.setFirewall(server.id, form), onClose);
  return (
    <Dialog
      title={t("forms.firewallEditor.title", { name: server.name })}
      fullScreenWhenCompact
      confirmText={t("forms.firewallEditor.apply")}
      onConfirm={save}
      onDismiss={onClose}
    >
      <Hint>
        {server.networkRules
          ? t("forms.firewallEditor.hintProvider", { port: server.sshPort, provider: server.providerKind })
          : t("forms.firewallEditor.hint", { port: server.sshPort })}
      </Hint>
      <FirewallField value={form.rules} onChange={(v) => set("rules", v)} />
      <SshSourcesField value={form.sshSources} onChange={(v) => set("sshSources", v)} />
      {error && <FormError>{error}</FormError>}
    </Dialog>
  );
}
