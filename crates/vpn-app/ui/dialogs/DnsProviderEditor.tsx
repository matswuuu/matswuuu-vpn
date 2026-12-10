import { api, type DnsKind, type DnsProviderForm } from "../api";
import { useApp } from "../context";
import { useForm, useSubmit } from "../hooks";
import { useT } from "../i18n";
import { Dialog, FormError, Hint, SegmentedButton, SwitchItem, TextField } from "../m3/components";

const KINDS: { value: DnsKind; label: string }[] = [
  { value: "cloudflare", label: "Cloudflare" },
  { value: "namecheap", label: "Namecheap" },
];

const EMPTY: DnsProviderForm = {
  kind: "cloudflare",
  apiToken: "",
  zoneId: "",
  apiUser: "",
  apiKey: "",
  username: "",
  clientIp: "",
  sandbox: false,
};

const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/;

/**
 * Editor of the vpn-server's DNS provider, which makes the A records of nodes. A server has
 * one: saving another kind replaces it, which only works while it has no records.
 */
export function DnsProviderEditor({ onClose }: { onClose: (saved?: boolean) => void }) {
  const t = useT();
  const { view } = useApp();
  const stored = view.session?.dns?.provider ?? null;
  // Namecheap only takes calls from whitelisted addresses: most likely the vpn-server's own.
  const serverHost = (() => {
    const url = view.remote?.active ? view.remote.url : undefined;
    try {
      const host = url ? new URL(url).hostname : "";
      return IPV4.test(host) ? host : "";
    } catch {
      return "";
    }
  })();
  const [form, set] = useForm<DnsProviderForm>(() => stored?.form ?? { ...EMPTY, clientIp: serverHost });
  const { error, submit } = useSubmit();
  // Records were made at the stored account: only it can delete them.
  const locked = stored !== null && stored.records > 0;
  const keeps = stored !== null && stored.form.kind === form.kind;
  const save = () => void submit(t("accounts.dns.busy"), () => api.saveDnsProvider(form), () => onClose(true));
  const keepHint = keeps ? t("accounts.dns.keepHint") : undefined;

  return (
    <Dialog
      title={stored ? t("accounts.dns.editTitle", { name: stored.label }) : t("accounts.dns.addTitle")}
      fullScreenWhenCompact
      confirmText={t("common.save")}
      onConfirm={save}
      onDismiss={() => onClose()}
    >
      <Hint>{t("accounts.dns.hint")}</Hint>
      {locked ? (
        <Hint>{t("accounts.dns.locked", { count: stored.records, provider: stored.label })}</Hint>
      ) : (
        <SegmentedButton
          label={t("accounts.dns.provider")}
          options={KINDS.map((k) => k.label)}
          selected={KINDS.findIndex((k) => k.value === form.kind)}
          onSelect={(i) => set("kind", KINDS[i]?.value ?? "cloudflare")}
        />
      )}
      {form.kind === "cloudflare" ? (
        <>
          <Hint>{t("accounts.dns.cloudflareHint")}</Hint>
          <TextField
            label={t("accounts.dns.apiToken")}
            type="password"
            required={!keeps}
            value={form.apiToken}
            onChange={(v) => set("apiToken", v)}
            hint={keepHint}
          />
          <TextField
            label={t("accounts.dns.zoneId")}
            value={form.zoneId}
            onChange={(v) => set("zoneId", v)}
            placeholder={t("accounts.dns.optional")}
            hint={t("accounts.dns.zoneIdHint")}
          />
        </>
      ) : (
        <>
          <Hint>{t("accounts.dns.namecheapHint")}</Hint>
          <div className="row split">
            <TextField label={t("accounts.dns.apiUser")} required value={form.apiUser} onChange={(v) => set("apiUser", v)} />
            <TextField
              label={t("accounts.dns.account")}
              value={form.username}
              onChange={(v) => set("username", v)}
              placeholder={t("accounts.dns.accountPlaceholder")}
            />
          </div>
          <TextField
            label={t("accounts.dns.apiKey")}
            type="password"
            required={!keeps}
            value={form.apiKey}
            onChange={(v) => set("apiKey", v)}
            hint={keepHint}
          />
          <TextField
            label={t("accounts.dns.clientIp")}
            required
            inputMode="numeric"
            value={form.clientIp}
            onChange={(v) => set("clientIp", v)}
            placeholder="203.0.113.10"
            hint={t("accounts.dns.clientIpHint")}
          />
          <SwitchItem
            text={t("accounts.dns.sandbox")}
            supporting={t("accounts.dns.sandboxHint")}
            checked={form.sandbox}
            onChange={(v) => set("sandbox", v)}
          />
        </>
      )}
      {error && <FormError>{error}</FormError>}
    </Dialog>
  );
}
