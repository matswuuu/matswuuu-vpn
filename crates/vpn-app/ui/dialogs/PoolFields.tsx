// The form of a new pool: one node on servers the vpn-server rents, moved to a new server
// whenever the vpn-server finds the address of the current one blocked.
import { useState } from "react";
import { api, type PoolForm } from "../api";
import { useApp } from "../context";
import { FirewallField, SshSourcesField } from "../forms";
import type { FieldSetter } from "../hooks";
import { useT } from "../i18n";
import { Actions, Button, Hint, Select, TextField } from "../m3/components";
import { MachineField, NO_MACHINE } from "./MachinePicker";

export const POOL_DEFAULTS: PoolForm = {
  provider: "",
  name: "",
  machine: NO_MACHINE,
  user: "",
  sshSources: "",
  firewall: "tcp 443",
  checkMinutes: "",
};

export function PoolFields({ form, set }: { form: PoolForm; set: FieldSetter<PoolForm> }) {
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
        <Hint>{t("forms.pool.needAccount")}</Hint>
        <Actions start>{addAccount}</Actions>
      </>
    );
  }
  return (
    <>
      <Hint>{t("forms.pool.about")}</Hint>
      <Select
        label={t("forms.cloud.account")}
        value={provider.id}
        options={providers.map((p) => ({ value: p.id, label: `${p.name} · ${p.subtitle}` }))}
        onChange={(v) => set("provider", v)}
      />
      <Actions start>{addAccount}</Actions>
      <TextField
        label={t("forms.pool.name")}
        required
        value={form.name}
        onChange={(v) => set("name", v)}
        placeholder="edge"
        hint={t("forms.pool.nameHint")}
        autoFocus
      />
      <MachineField
        value={form.machine}
        onChange={(m) => set("machine", m)}
        load={() => api.cloudMachines(provider.id)}
        source={provider.id}
        eager
      />
      <FirewallField value={form.firewall} onChange={(v) => set("firewall", v)} />
      <TextField
        label={t("forms.pool.checkMinutes")}
        inputMode="numeric"
        value={form.checkMinutes}
        onChange={(v) => set("checkMinutes", v)}
        placeholder="30"
        hint={t("forms.pool.checkMinutesHint")}
      />
      <div>
        <Button icon={more ? "expandLess" : "expandMore"} onClick={() => setMore(!more)}>
          {more ? t("forms.fewerOptions") : t("forms.moreOptions")}
        </Button>
      </div>
      {more && (
        <>
          <TextField label={t("forms.cloud.adminUser")} value={form.user} onChange={(v) => set("user", v)} placeholder="vpnadmin" />
          <SshSourcesField value={form.sshSources} onChange={(v) => set("sshSources", v)} />
        </>
      )}
    </>
  );
}
