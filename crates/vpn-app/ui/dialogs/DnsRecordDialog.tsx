import { api, type DnsRecordForm, type NodeItem } from "../api";
import { q, useApp } from "../context";
import { useForm, useSubmit } from "../hooks";
import { useT } from "../i18n";
import { Actions, Button, Dialog, FormError, Hint, TextField } from "../m3/components";

/** A node's DNS record: set it (again, after a failure), rename it or delete it. */
export function DnsRecordDialog({ node, onClose }: { node: NodeItem; onClose: () => void }) {
  const t = useT();
  const { view, run } = useApp();
  const provider = view.session?.dns?.provider ?? null;
  const record = node.dns;
  const [form, set] = useForm<DnsRecordForm>(() => ({
    name: record?.name ?? "",
    ip: "",
    ttl: record ? String(record.ttl) : "",
  }));
  const { error, submit } = useSubmit();
  const save = () =>
    void submit(
      t("accounts.record.saving", { name: form.name.trim(), node: node.name }),
      () => api.setNodeDns(node.id, form),
      onClose,
    );
  const remove = () => {
    onClose();
    void run(t("accounts.record.deleting", { node: node.name }), () => api.deleteNodeDns(node.id));
  };
  const publicHost = node.connection?.publicHost;

  return (
    <Dialog
      title={t("accounts.record.title", { node: node.name })}
      fullScreenWhenCompact
      confirmText={t("common.save")}
      confirmDisabled={!provider}
      onConfirm={save}
      onDismiss={onClose}
    >
      <Hint>
        {provider
          ? t("accounts.record.hint", { provider: provider.label })
          : t("accounts.record.noProvider")}
      </Hint>
      {record?.error && <FormError>{t("accounts.record.failed", { name: record.name, error: record.error })}</FormError>}
      <TextField
        label={t("accounts.record.name")}
        required
        value={form.name}
        onChange={(v) => set("name", v)}
        placeholder="vpn.example.com"
        autoFocus
      />
      <div className="row split">
        <TextField
          label={t("accounts.record.address")}
          inputMode="numeric"
          value={form.ip}
          onChange={(v) => set("ip", v)}
          placeholder={record?.ip ?? t("accounts.record.automatic")}
          hint={t("accounts.record.addressHint")}
        />
        <TextField label="TTL" inputMode="numeric" value={form.ttl} onChange={(v) => set("ttl", v)} placeholder="300" hint={t("accounts.record.seconds")} />
      </div>
      <Hint>
        {publicHost
          ? t("accounts.record.publicHost", { host: q(publicHost) })
          : t("accounts.record.usesName")}
      </Hint>
      {record && (
        <Actions start>
          <Button variant="outlined" icon="delete" destructive onClick={remove}>
            {t("accounts.record.delete")}
          </Button>
        </Actions>
      )}
      {error && <FormError>{error}</FormError>}
    </Dialog>
  );
}
