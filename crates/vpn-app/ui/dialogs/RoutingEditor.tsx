// Split routing of a sing-box entry: private addresses and Region sites go out directly, the
// rest through exits (other nodes' xray, sing-box or AmneziaWG protocols, or connectors from
// this entry) picked by the destination's country. The vpn-server builds the exits' outbounds itself.
import { useState } from "react";
import { api, type NodeItem, type ProtocolItem, type RoutingExitForm, type RoutingForm } from "../api";
import { q, useApp } from "../context";
import { useForm, useSubmit } from "../hooks";
import { useT } from "../i18n";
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
  blockedInRegionDomainSuffix: "",
  blockedInRegionDomainKeyword: "",
  blockedInRegionDomainRuleSets: "",
  blockedInRegionIpCidr: "",
  blockedInRegionIpRuleSets: "",
  blockedInRegionTarget: "",
  availableOnlyInside: "",
  regionGateway: "",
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
  const t = useT();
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
  // xray, sing-box and AmneziaWG protocols of other nodes (not this entry), and connectors leaving it.
  const candidates: Candidate[] = [
    ...session.nodes.flatMap((n) =>
      n.protocols
        .filter((p) => (p.xray || p.singbox || p.amneziawg) && !(n.id === node.id && p.id === protocol.id))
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
        label: t("nodes.routing.connectorExit", { name: c.name, place: place(c.b) }),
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
    { value: "auto", label: t("nodes.routing.fastest") },
    ...countries.map((cc) => ({ value: `country:${cc}`, label: t("nodes.routing.fastestIn", { country: cc }) })),
    ...picked.map((c) => ({
      value: c.exit.kind === "node" ? `node:${c.exit.node}` : `connector:${c.exit.connector}`,
      label: c.label,
    })),
  ].filter((choice, i, all) => all.findIndex((x) => x.value === choice.value) === i);
  if (!defaults.some((d) => d.value === form.default)) defaults.push({ value: form.default, label: form.default });

  const save = () =>
    void submit(t("nodes.routing.saving", { name: node.name }), () => api.setRouting(node.id, protocol.id, form), onClose);

  const remove = () =>
    confirmRun(
      {
        title: t("nodes.routing.removeTitle"),
        text: t("nodes.routing.removeText", { name: q(`${node.name} · ${protocol.label}`) }),
        ok: t("common.remove"),
      },
      t("nodes.routing.removing", { name: node.name }),
      () => api.removeRouting(node.id, protocol.id, false),
      { onDone: onClose },
    );

  return (
    <Dialog
      title={t("nodes.routing.title", { name: node.name })}
      icon="hub"
      fullScreenWhenCompact
      confirmText={t("nodes.routing.apply")}
      onConfirm={save}
      onDismiss={onClose}
    >
      <Hint>{t("nodes.routing.hint", { name: node.name })}</Hint>
      {existing?.error && <FormError>{t("nodes.routing.failed", { error: existing.error })}</FormError>}
      {existing?.warnings.map((w) => <Hint key={w}>{w}</Hint>)}
      <SectionTitle>{t("nodes.routing.exits")}</SectionTitle>
      {candidates.length === 0 && (
        <Hint>{t("nodes.routing.noExits")}</Hint>
      )}
      {candidates.map((c) => (
        <Checkbox
          key={c.key}
          label={t("nodes.routing.exitLabel", { label: c.label, country: c.country ?? t("nodes.routing.countryUnknown") })}
          checked={chosen.has(c.key)}
          onChange={() => toggle(c)}
        />
      ))}
      {picked.some((c) => !c.country) && (
        <Hint>{t("nodes.routing.noCountry")}</Hint>
      )}
      <Select
        label={t("nodes.routing.default")}
        value={form.default}
        options={defaults}
        onChange={(v) => set("default", v)}
        hint={t("nodes.routing.defaultHint")}
      />
      <TextArea
        label={t("nodes.routing.services")}
        value={form.services}
        onChange={(v) => set("services", v)}
        rows={3}
        mono
        placeholder="openai, anthropic = US, NL"
        hint={t("nodes.routing.servicesHint")}
      />
      <div>
        <Button icon={more ? "expandLess" : "expandMore"} onClick={() => setMore(!more)}>
          {more ? t("nodes.routing.fewer") : t("nodes.routing.dnsOptions")}
        </Button>
      </div>
      {more && (
        <>
          <Divider />
          <div className="row split">
            <TextField
              label={t("nodes.routing.dnsDirect")}
              value={form.dnsDirect}
              onChange={(v) => set("dnsDirect", v)}
              placeholder="local"
              hint={t("nodes.routing.dnsDirectHint")}
            />
            <TextField
              label={t("nodes.routing.dnsRemote")}
              value={form.dnsRemote}
              onChange={(v) => set("dnsRemote", v)}
              placeholder="1.1.1.1"
              hint={t("nodes.routing.dnsRemoteHint")}
            />
          </div>
          <SwitchItem
            text={t("nodes.routing.resolve")}
            supporting={t("nodes.routing.resolveHint")}
            checked={form.resolve}
            onChange={(v) => set("resolve", v)}
          />
          <Divider />
          <SectionTitle>{t("nodes.routing.regionCascade")}</SectionTitle>
          <Hint>{t("nodes.routing.regionCascadeHint")}</Hint>
          <TextArea
            label={t("nodes.routing.blockedDomainSuffix")}
            value={form.blockedInRegionDomainSuffix}
            onChange={(v) => set("blockedInRegionDomainSuffix", v)}
            rows={2}
            mono
            placeholder="example.com, example.org, .example"
            hint={t("nodes.routing.blockedDomainSuffixHint")}
          />
          <TextArea
            label={t("nodes.routing.blockedDomainKeyword")}
            value={form.blockedInRegionDomainKeyword}
            onChange={(v) => set("blockedInRegionDomainKeyword", v)}
            rows={2}
            mono
          />
          <TextArea
            label={t("nodes.routing.blockedDomainRuleSets")}
            value={form.blockedInRegionDomainRuleSets}
            onChange={(v) => set("blockedInRegionDomainRuleSets", v)}
            rows={2}
            mono
          />
          <TextArea
            label={t("nodes.routing.blockedIpCidr")}
            value={form.blockedInRegionIpCidr}
            onChange={(v) => set("blockedInRegionIpCidr", v)}
            rows={2}
            mono
          />
          <TextArea
            label={t("nodes.routing.blockedIpRuleSets")}
            value={form.blockedInRegionIpRuleSets}
            onChange={(v) => set("blockedInRegionIpRuleSets", v)}
            rows={2}
            mono
          />
          <TextField
            label={t("nodes.routing.blockedTarget")}
            value={form.blockedInRegionTarget}
            onChange={(v) => set("blockedInRegionTarget", v)}
            placeholder="exit-… / connector-…-out"
            hint={t("nodes.routing.blockedTargetHint")}
          />
          <TextArea
            label={t("nodes.routing.availableOnlyInside")}
            value={form.availableOnlyInside}
            onChange={(v) => set("availableOnlyInside", v)}
            rows={2}
            mono
          />
          <TextField
            label={t("nodes.routing.regionGateway")}
            value={form.regionGateway}
            onChange={(v) => set("regionGateway", v)}
            placeholder="direct / connector-…-out / region-gateway"
            hint={t("nodes.routing.regionGatewayHint")}
          />
        </>
      )}
      {error && <FormError>{error}</FormError>}
      {existing && (
        <Actions start>
          <Button icon="delete" destructive onClick={remove}>
            {t("nodes.routing.remove")}
          </Button>
        </Actions>
      )}
    </Dialog>
  );
}
