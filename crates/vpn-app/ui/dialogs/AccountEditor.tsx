import { useState } from "react";
import { api, type AccountItem } from "../api";
import { useNewSubscriptionUrl } from "../actions";
import { useApp } from "../context";
import { useSubmit } from "../hooks";
import { useT } from "../i18n";
import { Actions, Button, Checkbox, Dialog, FormError, SwitchItem, TextField } from "../m3/components";

/** Editor of a vpn-server account; `account: null` creates one. */
export function AccountEditor({ account, onClose }: { account: AccountItem | null; onClose: () => void }) {
  const t = useT();
  const { view, show } = useApp();
  const newSubscriptionUrl = useNewSubscriptionUrl();
  const nodes = view.session?.nodes ?? [];
  const isNew = account === null;
  // Its subscriptions on the protocols carry its name: it can't change under them.
  const nameLocked = account !== null && account.subscriptions > 0;
  const [name, setName] = useState(account?.name ?? "");
  const [admin, setAdmin] = useState(account?.admin ?? false);
  const [limit, setLimit] = useState(account?.limit ? String(Number((account.limit / 1024 ** 3).toFixed(3))) : "");
  const [access, setAccess] = useState(() => new Set(account?.nodes ?? []));
  const { error, submit } = useSubmit();

  const toggle = (id: string, on: boolean) =>
    setAccess((s) => {
      const next = new Set(s);
      if (on) next.add(id);
      else next.delete(id);
      return next;
    });

  const save = () => {
    const form = { name, admin, nodes: nodes.filter((n) => access.has(n.id)).map((n) => n.id), limit };
    void submit(
      t(isNew ? "accounts.editor.creating" : "accounts.editor.saving", { name: name.trim() }),
      () => api.saveAccount(account?.id ?? null, form),
      (shown) => {
        onClose();
        if (shown) show(shown);
      },
    );
  };

  return (
    <Dialog
      title={isNew ? t("accounts.editor.newTitle") : t("accounts.editor.editTitle")}
      fullScreenWhenCompact
      confirmText={isNew ? t("accounts.editor.create") : t("common.save")}
      onConfirm={save}
      onDismiss={onClose}
    >
      <TextField
        label={t("accounts.editor.name")}
        value={name}
        onChange={setName}
        placeholder="alice"
        disabled={nameLocked}
        hint={t(nameLocked ? "accounts.editor.nameLocked" : "accounts.editor.nameHint")}
        autoFocus={isNew}
      />
      <SwitchItem
        text={t("accounts.editor.admin")}
        checked={admin}
        onChange={setAdmin}
      />
      <TextField
        label={t("accounts.editor.limit")}
        inputMode="text"
        value={limit}
        onChange={setLimit}
        hint={t("accounts.editor.limitHint")}
      />
      {!admin && (
        <div className="field">
          <span className="label-large field-label">{t("accounts.editor.access")}</span>
          {nodes.length === 0 && <span className="body-medium">{t("accounts.editor.noNodes")}</span>}
          {nodes.map((n) => (
            <Checkbox key={n.id} label={n.name} checked={access.has(n.id)} onChange={(on) => toggle(n.id, on)} />
          ))}
        </div>
      )}
      {account && (
        <Actions start>
          <Button
            variant="outlined"
            icon="sync"
            onClick={() => {
              onClose();
              newSubscriptionUrl(account);
            }}
          >
            {t("accounts.editor.newSubscriptionUrl")}
          </Button>
        </Actions>
      )}
      {error && <FormError>{error}</FormError>}
    </Dialog>
  );
}
