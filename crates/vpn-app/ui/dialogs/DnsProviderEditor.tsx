import { api, type DnsKind, type DnsProviderForm } from "../api";
import { useApp } from "../context";
import { useForm, useSubmit } from "../hooks";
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
  const { view } = useApp();
  const stored = view.session?.dns?.provider ?? null;
  // Namecheap only takes calls from whitelisted addresses: most likely the vpn-server's own.
  const serverHost = (() => {
    const url = view.remotes.find((r) => r.active)?.url;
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
  const save = () => void submit("Saving the DNS provider…", () => api.saveDnsProvider(form), () => onClose(true));
  const keepHint = keeps ? "Leave empty to keep the stored one" : undefined;

  return (
    <Dialog
      title={stored ? `Edit ${stored.label}` : "Add DNS provider"}
      fullScreenWhenCompact
      confirmText="Save"
      onConfirm={save}
      onDismiss={() => onClose()}
    >
      <Hint>
        The vpn-server registers DNS names of nodes here: an A record per node, pointing at its address. It has one
        provider; the key stays on the vpn-server and the app never shows it again.
      </Hint>
      {locked ? (
        <Hint>{`${stored.records} node(s) or server(s) have records at ${stored.label}: remove those to switch providers.`}</Hint>
      ) : (
        <SegmentedButton
          label="DNS provider"
          options={KINDS.map((k) => k.label)}
          selected={KINDS.findIndex((k) => k.value === form.kind)}
          onSelect={(i) => set("kind", KINDS[i]?.value ?? "cloudflare")}
        />
      )}
      {form.kind === "cloudflare" ? (
        <>
          <Hint>
            Create an API token under My Profile → API Tokens with Zone → DNS → Edit (and Zone → Zone → Read, unless
            you give the zone id) for the zones the names are in.
          </Hint>
          <TextField
            label="API token"
            type="password"
            required={!keeps}
            value={form.apiToken}
            onChange={(v) => set("apiToken", v)}
            hint={keepHint}
          />
          <TextField
            label="Zone id"
            value={form.zoneId}
            onChange={(v) => set("zoneId", v)}
            placeholder="optional"
            hint="Puts every record in this zone (its Overview shows the id); by default the zone is found by the name"
          />
        </>
      ) : (
        <>
          <Hint>
            Turn on Profile → Tools → Namecheap API Access and whitelist the vpn-server's public IPv4 address there.
            The domains must use Namecheap's own DNS.
          </Hint>
          <div className="row split">
            <TextField label="API user" required value={form.apiUser} onChange={(v) => set("apiUser", v)} />
            <TextField
              label="Account"
              value={form.username}
              onChange={(v) => set("username", v)}
              placeholder="the API user"
            />
          </div>
          <TextField
            label="API key"
            type="password"
            required={!keeps}
            value={form.apiKey}
            onChange={(v) => set("apiKey", v)}
            hint={keepHint}
          />
          <TextField
            label="Whitelisted address"
            required
            inputMode="numeric"
            value={form.clientIp}
            onChange={(v) => set("clientIp", v)}
            placeholder="203.0.113.10"
            hint="The vpn-server's public IPv4 address, as whitelisted"
          />
          <SwitchItem
            text="Sandbox"
            supporting="Use api.sandbox.namecheap.com, for a sandbox account"
            checked={form.sandbox}
            onChange={(v) => set("sandbox", v)}
          />
        </>
      )}
      {error && <FormError>{error}</FormError>}
    </Dialog>
  );
}
