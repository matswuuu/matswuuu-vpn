import { api, type ProviderItem } from "../api";
import { EMPTY_PROVIDER, ProviderFields, providerHelp } from "../forms";
import { useForm, useSubmit } from "../hooks";
import { useT } from "../i18n";
import { Dialog, FormError, Hint } from "../m3/components";

/** Editor of a cloud provider account (Oracle Cloud, AWS); `provider: null` adds one. */
export function ProviderEditor({
  provider,
  onClose,
}: {
  provider: ProviderItem | null;
  /** With the new account's id, once one was added. */
  onClose: (added?: string) => void;
}) {
  const t = useT();
  const [form, set] = useForm(() => provider?.form ?? EMPTY_PROVIDER);
  const { error, submit } = useSubmit();
  const isNew = provider === null;
  const save = () =>
    void submit(
      t("accounts.provider.busy"),
      () => api.saveProvider(provider?.id ?? null, form),
      (id) => onClose(isNew ? id : undefined),
    );
  return (
    <Dialog
      title={isNew ? t("accounts.provider.addTitle") : t("accounts.provider.editTitle", { name: provider.name })}
      fullScreenWhenCompact
      confirmText={t("common.save")}
      onConfirm={save}
      onDismiss={() => onClose()}
    >
      <Hint>{t("accounts.provider.hint", { help: providerHelp(t, form.kind) })}</Hint>
      <ProviderFields form={form} set={set} editing={!isNew} named />
      {error && <FormError>{error}</FormError>}
    </Dialog>
  );
}
