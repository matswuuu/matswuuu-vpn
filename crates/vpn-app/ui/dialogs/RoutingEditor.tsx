// Split routing of a sing-box entry: private addresses and Russian sites go out directly, the
// rest through exits (other nodes' xray or sing-box protocols, or connectors from this entry)
// picked by the destination's country. The vpn-server builds the exits' outbounds itself.
import { useState } from "react";
import { api, type NodeItem, type ProtocolItem, type RoutingExitForm, type RoutingForm } from "../api";
import { q, useApp } from "../context";
import { useForm, useSubmit } from "../hooks";
import {
  Actions,
  Button,
  Checkbox,
  Dialog,
  Divider,
  FormError,
  Hint,
  SectionTitle,
  Select,
  SwitchItem,
  TextArea,
  TextField,
  type Choice,
} from "../m3/components";

const EMPTY: RoutingForm = {
  exits: [],
  default: "auto",
  services: "",
  dnsDirect: "local",
  dnsRemote: "1.1.1.1",
  resolve: true,
};

/** What identifies an exit in the form. */
const keyOf = (e: RoutingExitForm) => (e.kind === "node" ? `node:${e.node}/${e.protocol}` : `connector:${e.connector}`);

interface Candidate {
  key: string;
  label: string;
  country: string | null;
  exit: RoutingExitForm;
}

export function RoutingEditor({
  node,
  protocol,
  onClose,
}: {
  node: NodeItem;
  protocol: ProtocolItem;
  onClose: () => void;
}) {
  const { view, confirmRun } = useApp();
  const session = view.session;
  const existing = session?.routings.find((r) => r.node === node.id && r.protocol === protocol.id) ?? null;
  const [form, set] = useForm<RoutingForm>(() => existing?.form ?? EMPTY);
  const { error, submit } = useSubmit();
  const [more, setMore] = useState(false);
  if (!session) return null;

  const nodeOf = (id: string) => session.nodes.find((n) => n.id === id);
  const place = (end: { node: string; protocol: string }) => {
    const n = nodeOf(end.node);
    return `${n?.name ?? "?"} · ${n?.protocols.find((p) => p.id === end.protocol)?.label ?? "?"}`;
  };
  // xray and sing-box protocols of other nodes (not this entry), and connectors leaving it.
  const candidates: Candidate[] = [
    ...session.nodes.flatMap((n) =>
      n.protocols
        .filter((p) => (p.xray || p.singbox) && !(n.id === node.id && p.id === protocol.id))
        .map((p) => ({
          key: `node:${n.id}/${p.id}`,
          label: `${n.name} · ${p.label}`,
          country: n.country,
          exit: { kind: "node" as const, node: n.id, protocol: p.id, connector: "", country: "" },
        })),
    ),
    ...session.connectors
      .filter((c) => c.a.node === node.id && c.a.protocol === protocol.id)
      .map((c) => ({
        key: `connector:${c.id}`,
        label: `connector ${c.name} → ${place(c.b)}`,
        country: nodeOf(c.b.node)?.country ?? null,
        exit: { kind: "connector" as const, node: "", protocol: "", connector: c.id, country: "" },
      })),
  ];
  const chosen = new Set(form.exits.map(keyOf));
  const toggle = (c: Candidate) =>
    set("exits", chosen.has(c.key) ? form.exits.filter((e) => keyOf(e) !== c.key) : [...form.exits, c.exit]);

  // The default: the fastest exit, the fastest in a country, or one exit.
  const picked = candidates.filter((c) => chosen.has(c.key));
  const countries = [...new Set(picked.flatMap((c) => (c.country ? [c.country] : [])))].sort();
  const defaults: Choice[] = [
    { value: "auto", label: "The fastest exit" },
    ...countries.map((cc) => ({ value: `country:${cc}`, label: `The fastest exit in ${cc}` })),
    ...picked.map((c) => ({
      value: c.exit.kind === "node" ? `node:${c.exit.node}` : `connector:${c.exit.connector}`,
      label: c.label,
    })),
  ].filter((choice, i, all) => all.findIndex((x) => x.value === choice.value) === i);
  if (!defaults.some((d) => d.value === form.default)) defaults.push({ value: form.default, label: form.default });

  const save = () =>
    void submit(`Setting up split routing on ${node.name}…`, () => api.setRouting(node.id, protocol.id, form), onClose);

  const remove = () =>
    confirmRun(
      {
        title: "Remove split routing",
        text: `Take the split routing off ${q(`${node.name} · ${protocol.label}`)}? Its sing-box goes back to its own config (everything leaves directly, or through a connector), and the exit users are removed from their nodes.`,
        ok: "Remove",
      },
      `Removing split routing from ${node.name}…`,
      () => api.removeRouting(node.id, protocol.id, false),
      { onDone: onClose },
    );

  return (
    <Dialog
      title={`Split routing · ${node.name}`}
      icon="hub"
      fullScreenWhenCompact
      confirmText="Apply"
      onConfirm={save}
      onDismiss={onClose}
    >
      <Hint>
        Private addresses and Russian sites (Russian TLDs, geosite-category-ru and geoip-ru) leave {node.name} directly.
        The rest goes to the exit in the destination's country (its TLD and geoip), else to the default. Each exit node
        gets a user that this sing-box connects as; several exits in one country share the load by speed.
      </Hint>
      {existing?.error && <FormError>Applying it again failed: {existing.error}</FormError>}
      {existing?.warnings.map((w) => <Hint key={w}>{w}</Hint>)}
      <SectionTitle>Exits</SectionTitle>
      {candidates.length === 0 && (
        <Hint>No xray or sing-box protocol on another node yet: install one there first.</Hint>
      )}
      {candidates.map((c) => (
        <Checkbox
          key={c.key}
          label={`${c.label} · ${c.country ?? "country unknown"}`}
          checked={chosen.has(c.key)}
          onChange={() => toggle(c)}
        />
      ))}
      {picked.some((c) => !c.country) && (
        <Hint>
          An exit without a country only serves as the default. Set or detect it in the node's editor (it is asked from
          the node itself when the routing is applied).
        </Hint>
      )}
      <Select
        label="Default exit"
        value={form.default}
        options={defaults}
        onChange={(v) => set("default", v)}
        hint="Where traffic goes that no country or service rule sends elsewhere"
      />
      <TextArea
        label="Service rules"
        value={form.services}
        onChange={(v) => set("services", v)}
        rows={3}
        mono
        placeholder="openai, anthropic = US, NL"
        hint="One per line: sing-geosite lists = countries in order of preference; the first with an exit gets them"
      />
      <div>
        <Button icon={more ? "expandLess" : "expandMore"} onClick={() => setMore(!more)}>
          {more ? "Fewer options" : "DNS options"}
        </Button>
      </div>
      {more && (
        <>
          <Divider />
          <div className="row split">
            <TextField
              label="Russian domains resolver"
              value={form.dnsDirect}
              onChange={(v) => set("dnsDirect", v)}
              placeholder="local"
              hint="local, or an IP address"
            />
            <TextField
              label="DoH server for the rest"
              value={form.dnsRemote}
              onChange={(v) => set("dnsRemote", v)}
              placeholder="1.1.1.1"
              hint="An IP address, reached through the default exit"
            />
          </div>
          <SwitchItem
            text="Resolve domains on the entry"
            supporting="So geoip rules match sites by where they are; off, domains go to the exits as they are"
            checked={form.resolve}
            onChange={(v) => set("resolve", v)}
          />
        </>
      )}
      {error && <FormError>{error}</FormError>}
      {existing && (
        <Actions start>
          <Button icon="delete" destructive onClick={remove}>
            Remove split routing
          </Button>
        </Actions>
      )}
    </Dialog>
  );
}
