// Installs a connector between two protocols chosen on the network map.
import { api, type ConnectorEnd, type ConnectorKind, type Template } from "../api";
import { useApp, useSession } from "../context";
import { startFrom, TemplateEditor, type TemplateChoice } from "../forms";
import { useForm, useSubmit } from "../hooks";
import { Dialog, FormError, Hint, Select } from "../m3/components";
import { awgSources, awgTargets, CONNECTOR_KINDS } from "../pages/ConnectorPanel";

/** What the dialog installs: from `a` to `b`, and, to replace a connector, its kind, id and port. */
export interface ConnectorDraft {
  a: ConnectorEnd;
  b: ConnectorEnd;
  kind?: ConnectorKind;
  name?: string;
  port?: number | null;
}

/** `name` as a connector id: letters, digits, `.`, `_` and `-`, at most 48. */
function connectorId(name: string): string {
  const id = name
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, "-")
    .replace(/-{2,}/g, "-")
    .replace(/^[-._]+|[-._]+$/g, "");
  return id.slice(0, 48).replace(/[-._]+$/, "") || "connector";
}

/** `base`, or `base-2`, `base-3`…: an id no connector has yet. */
function unusedId(base: string, taken: string[]): string {
  if (!taken.includes(base)) return base;
  for (let i = 2; ; i++) {
    const suffix = `-${i}`;
    const id = base.slice(0, 48 - suffix.length) + suffix;
    if (!taken.includes(id)) return id;
  }
}

/** The template with `id` (and `port`, if given) filled in; as is, if it is not a JSON object. */
function withIdentity(template: Template | undefined, id: string, port: number | null | undefined): TemplateChoice {
  const choice = startFrom(template);
  try {
    const settings: unknown = JSON.parse(choice.settings);
    if (!settings || typeof settings !== "object" || Array.isArray(settings)) return choice;
    const filled: Record<string, unknown> = { ...settings, id };
    if (port != null && "port" in settings) filled.port = port;
    return { ...choice, settings: JSON.stringify(filled, null, 2) };
  } catch {
    return choice;
  }
}

export function ConnectorDialog({ draft, onClose }: { draft: ConnectorDraft; onClose: () => void }) {
  const { init } = useApp();
  const session = useSession();
  const { error, submit } = useSubmit();
  const nodes = session?.nodes ?? [];
  const nodeA = nodes.find((n) => n.id === draft.a.node);
  const nodeB = nodes.find((n) => n.id === draft.b.node);
  // An amneziawg connector goes from AmneziaWG (A) to sing-box or xray (B) on the same node.
  const fromAwg = awgSources(nodeA).some((p) => p.id === draft.a.protocol);
  const fitsAwg = fromAwg && draft.a.node === draft.b.node && awgTargets(nodeA).some((p) => p.id === draft.b.protocol);
  const place = (end: ConnectorEnd) => {
    const node = nodes.find((n) => n.id === end.node);
    const protocol = node?.protocols.find((p) => p.id === end.protocol);
    return `${node?.name ?? "?"} (${protocol?.label ?? "?"})`;
  };
  // A new connector gets an id of its own, so it doesn't replace another one on the same ends.
  const id =
    draft.name ??
    unusedId(
      connectorId(
        draft.a.node === draft.b.node
          ? `${nodeA?.name ?? "a"}-local`
          : `${nodeA?.name ?? "a"}-to-${nodeB?.name ?? "b"}`,
      ),
      (session?.connectors ?? []).map((c) => c.name),
    );
  const fill = (kind: ConnectorKind) => ({
    kind,
    ...withIdentity(
      init.templates.connectors.find((t) => t.kind === kind),
      id,
      kind === draft.kind ? draft.port : undefined,
    ),
  });
  const [form, , patch] = useForm(() => fill(draft.kind ?? (fromAwg ? "amneziawg" : "socks5")));
  const templates = init.templates.connectors.filter((t) => t.kind === form.kind);

  const same = draft.a.node === draft.b.node && draft.a.protocol === draft.b.protocol;
  const awg = form.kind === "amneziawg";
  const text = awg
    ? fitsAwg
      ? `The AmneziaWG clients of ${place(draft.a)} go into a tun of ${place(draft.b)}, whose routing (split routing included) then applies to them. ${place(draft.b)} gets the tun first and is restarted, then the AmneziaWG side gets the policy routing.`
      : "An amneziawg connector goes from an AmneziaWG protocol (A) to sing-box or xray (B) on the same node: draw it between those."
    : same
      ? `${place(draft.a)} gets both ends: what comes in through the connector leaves as before, everything else goes through it. It is restarted.`
      : `Traffic leaving ${place(draft.a)} goes on through ${place(draft.b)}. ${place(draft.b)} gets the inbound first, then ${place(draft.a)} the outbound; both are restarted.`;

  const install = () =>
    void submit(
      "Installing the connector…",
      () => api.installConnector({ kind: form.kind, settings: form.settings, a: draft.a, b: draft.b }),
      onClose,
    );

  return (
    <Dialog
      title={draft.name ? "Reinstall connector" : "Connect"}
      fullScreenWhenCompact
      confirmText="Install"
      confirmDisabled={awg && !fitsAwg}
      onConfirm={install}
      onDismiss={onClose}
    >
      <Hint>{text}</Hint>
      {draft.name && (
        <Hint>
          The vpn-server keeps no connector settings, so this starts from an example with the same id: installing it replaces what the connector added on both ends.
        </Hint>
      )}
      <Select label="Connector type" value={form.kind} options={CONNECTOR_KINDS} onChange={(k) => patch(fill(k))} />
      <TemplateEditor
        templates={templates}
        value={form}
        onChange={(change) =>
          // Picking another example keeps the id and port chosen here.
          patch(
            "template" in change
              ? withIdentity(
                  templates.find((t) => t.name === change.template),
                  id,
                  form.kind === draft.kind ? draft.port : undefined,
                )
              : change,
          )
        }
        label="Connector settings (JSON)"
        rows={10}
      />
      {error && <FormError>{error}</FormError>}
    </Dialog>
  );
}
