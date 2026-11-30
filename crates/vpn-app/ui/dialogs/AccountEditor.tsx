import { useState } from "react";
import { api, type AccountItem } from "../api";
import { useNewSubscriptionUrl } from "../actions";
import { useApp } from "../context";
import { useSubmit } from "../hooks";
import { Actions, Button, Checkbox, Dialog, FormError, SwitchItem, TextField } from "../m3/components";

/** Editor of a vpn-server account; `account: null` creates one. */
export function AccountEditor({ account, onClose }: { account: AccountItem | null; onClose: () => void }) {
  const { view, show } = useApp();
  const newSubscriptionUrl = useNewSubscriptionUrl();
  const nodes = view.session?.nodes ?? [];
  const isNew = account === null;
  const [name, setName] = useState(account?.name ?? "");
  const [admin, setAdmin] = useState(account?.admin ?? false);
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
    const form = { name, admin, nodes: nodes.filter((n) => access.has(n.id)).map((n) => n.id) };
    void submit(
      `${isNew ? "Creating" : "Saving"} account ${name.trim()}…`,
      () => api.saveAccount(account?.id ?? null, form),
      (shown) => {
        onClose();
        if (shown) show(shown);
      },
    );
  };

  return (
    <Dialog
      title={isNew ? "New account" : "Edit account"}
      fullScreenWhenCompact
      confirmText={isNew ? "Create" : "Save"}
      onConfirm={save}
      onDismiss={onClose}
    >
      <TextField
        label="Name"
        value={name}
        onChange={setName}
        placeholder="alice"
        autoFocus={isNew}
      />
      <SwitchItem
        text="Admin"
        checked={admin}
        onChange={setAdmin}
      />
      {!admin && (
        <div className="field">
          <span className="label-large field-label">Access to nodes</span>
          {nodes.length === 0 && <span className="body-medium">No nodes yet.</span>}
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
            New subscription URL
          </Button>
        </Actions>
      )}
      {error && <FormError>{error}</FormError>}
    </Dialog>
  );
}
