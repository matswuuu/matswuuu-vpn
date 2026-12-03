import { api, type ProviderItem } from "../api";
import { EMPTY_PROVIDER, ORACLE_HELP, OracleFields } from "../forms";
import { useForm, useSubmit } from "../hooks";
import { Dialog, FormError, Hint } from "../m3/components";

/** Editor of a cloud provider account (Oracle Cloud); `provider: null` adds one. */
export function ProviderEditor({
  provider,
  onClose,
}: {
  provider: ProviderItem | null;
  /** With the new account's id, once one was added. */
  onClose: (added?: string) => void;
}) {
  const [form, set] = useForm(() => provider?.oracle ?? { ...EMPTY_PROVIDER, name: "oci" });
  const { error, submit } = useSubmit();
  const isNew = provider === null;
  const save = () =>
    void submit(
      "Saving the cloud account…",
      () => api.saveProvider(provider?.id ?? null, form),
      (id) => onClose(isNew ? id : undefined),
    );
  return (
    <Dialog
      title={isNew ? "Add Oracle Cloud account" : `Edit ${provider.name}`}
      fullScreenWhenCompact
      confirmText="Save"
      onConfirm={save}
      onDismiss={() => onClose()}
    >
      <Hint>
        {ORACLE_HELP} The vpn-server keeps the key to rent servers; the app never shows it again.
      </Hint>
      <OracleFields form={form} set={set} editing={!isNew} named />
      {error && <FormError>{error}</FormError>}
    </Dialog>
  );
}
