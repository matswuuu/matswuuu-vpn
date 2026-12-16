// A local connector: how this account's devices connect. Simple ones go through one
// subscription with its protocol's own core; split ones run sing-box on the device, sending
// private addresses and Region sites out directly and the rest through exits (the account's
// subscriptions) chosen by the destination's country, as split routing does on a node.
import { useState } from "react";
import {
  api,
  canConnectLocal,
  type LocalConnectorForm,
  type LocalConnectorItem,
  type RoutingForm,
  type UserItem,
} from "../api";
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
  IconButton,
  ListItem,
  SectionTitle,
  SegmentedButton,
  Select,
  SwitchItem,
  TextArea,
  TextField,
  type Choice,
} from "../m3/components";

const EMPTY_ROUTING: RoutingForm = {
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

const MODES = ["simple", "split"] as const;

/** A subscription that can be a split exit: sing-box connects to xray, sing-box and AmneziaWG. */
const canExit = (u: UserItem) => u.backend !== "naiveproxy";

/** What to open the editor with: a connector to change, or a new one; `add` puts that subscription in. */
export interface LocalConnectorDraft {
  connector: LocalConnectorItem | null;
  add?: string;
}

/** The connect or disconnect button of local connector `c`, when this device can use it. */
function PowerButton({ connector: c }: { connector: LocalConnectorItem }) {
  const t = useT();
  const { init, tunnel, phase, connectLocal, disconnect } = useApp();
  const through = tunnel.state !== "off" && tunnel.user === c.id;
  if (through) {
    return (
      <IconButton
        icon="power"
        destructive
        label={phase === "connected" ? t("workspace.tunnel.disconnect") : t("home.stopConnecting")}
        disabled={phase === "disconnecting"}
        onClick={disconnect}
      />
    );
  }
  if (!canConnectLocal(init.tunnelSupport, c)) return null;
  return <IconButton icon="power" label={t("workspace.tunnel.connect")} onClick={() => connectLocal(c)} />;
}

/**
 * The menu of the map's "This device" card: the account's local connectors, to connect through
 * one, change it, or add another.
 */
export function DeviceDialog({
  connectors,
  onEdit,
  onClose,
}: {
  connectors: LocalConnectorItem[];
  /** Change a connector, or add one (`null`). */
  onEdit: (connector: LocalConnectorItem | null) => void;
  onClose: () => void;
}) {
  const t = useT();
  const { tunnel } = useApp();
  return (
    <Dialog title={t("network.device.title")} icon="devices" dismissText={t("common.close")} onDismiss={onClose}>
      <Hint>{t("network.device.menuHint")}</Hint>
      {connectors.length === 0 && <Hint>{t("network.device.none")}</Hint>}
      {connectors.map((c) => (
        <ListItem
          key={c.id}
          icon={c.mode === "split" ? "altRoute" : "vpnLock"}
          avatar="secondary"
          headline={c.name}
          supporting={c.subtitle}
          tags={tunnel.state === "on" && tunnel.user === c.id ? [t("workspace.tunnel.connected")] : []}
        >
          <PowerButton connector={c} />
          <IconButton icon="edit" label={t("network.device.edit", { name: c.name })} onClick={() => onEdit(c)} />
        </ListItem>
      ))}
      <Actions start>
        <Button variant="tonal" icon="add" onClick={() => onEdit(null)}>
          {t("network.device.newConnection")}
        </Button>
      </Actions>
    </Dialog>
  );
}

/** The panel over the map for a local connector whose arrow was clicked. */
export function LocalConnectorPanel({
  connector: c,
  onEdit,
  onClose,
}: {
  connector: LocalConnectorItem;
  onEdit: () => void;
  onClose: () => void;
}) {
  const t = useT();
  return (
    <div className="graph-panel" role="region" aria-label={t("network.device.connection")}>
      <div className="graph-panel-text">
        <span className="graph-swatch kind-local" />
        <div>
          <div className="title-medium">{c.name}</div>
          <div className="body-medium">{c.subtitle}</div>
        </div>
      </div>
      <Actions>
        <PowerButton connector={c} />
        <Button icon="edit" onClick={onEdit}>
          {t("common.edit")}
        </Button>
        <IconButton icon="close" label={t("common.close")} onClick={onClose} />
      </Actions>
    </div>
  );
}

/** `form` with subscription `user` in it: its exit when split, else the one it goes through. */
function withUser(form: LocalConnectorForm, user: string): LocalConnectorForm {
  if (form.mode === "split") return form.exits.includes(user) ? form : { ...form, exits: [...form.exits, user] };
  return { ...form, user };
}

export function LocalConnectorDialog({ draft, onClose }: { draft: LocalConnectorDraft; onClose: () => void }) {
  const t = useT();
  const { view, init, confirmRun } = useApp();
  const session = view.session;
  const { error, submit } = useSubmit();
  const [more, setMore] = useState(false);
  // Opened by drawing to a subscription: a new connector, or another split one to add it to.
  const [target, setTarget] = useState(draft.connector?.id ?? "");
  const connectors = session?.localConnectors ?? [];
  const startOf = (c: LocalConnectorItem | null): LocalConnectorForm => {
    const form = c
      ? c.form
      : { name: "", mode: "simple" as const, user: "", exits: [], default: "auto", routing: EMPTY_ROUTING };
    return draft.add ? withUser(form, draft.add) : form;
  };
  const [form, set, patch] = useForm<LocalConnectorForm>(() => startOf(draft.connector));
  if (!session) return null;

  const existing = connectors.find((c) => c.id === target) ?? null;
  const mine = session.users.filter((u) => u.account === session.accountId);
  const nodeOf = (u: UserItem) => session.nodes.find((n) => n.id === u.node);
  const place = (u: UserItem) => {
    const country = nodeOf(u)?.country;
    return country ? `${u.label} (${country})` : u.label;
  };
  const users: Choice[] = mine.map((u) => ({ value: u.id, label: place(u) }));
  const exits = mine.filter(canExit);
  const setRouting = <K extends keyof RoutingForm>(key: K, value: RoutingForm[K]) =>
    set("routing", { ...form.routing, [key]: value });

  const toggleExit = (id: string) =>
    set("exits", form.exits.includes(id) ? form.exits.filter((e) => e !== id) : [...form.exits, id]);
  const switchMode = (mode: LocalConnectorForm["mode"]) => {
    if (mode === form.mode) return;
    // Keep where it goes: the one subscription becomes the first exit, and back.
    if (mode === "split") {
      const first = form.user && exits.some((u) => u.id === form.user) ? [form.user] : [];
      patch({ mode, exits: form.exits.length ? form.exits : first });
    } else patch({ mode, user: form.user || form.exits[0] || "" });
  };

  // Drawn to a subscription: which connector it goes to (only split ones take more).
  const addTargets: Choice[] = draft.add
    ? [
        { value: "", label: t("network.device.newConnection") },
        ...connectors.filter((c) => c.mode === "split").map((c) => ({ value: c.id, label: c.name })),
      ]
    : [];
  const chooseTarget = (id: string) => {
    setTarget(id);
    patch(startOf(connectors.find((c) => c.id === id) ?? null));
  };

  // The default exit: the fastest, the fastest in a country, or one exit.
  const picked = mine.filter((u) => form.exits.includes(u.id));
  const countries = [...new Set(picked.flatMap((u) => nodeOf(u)?.country ?? []))].sort();
  const defaults: Choice[] = [
    { value: "auto", label: t("nodes.routing.fastest") },
    ...countries.map((cc) => ({ value: `country:${cc}`, label: t("nodes.routing.fastestIn", { country: cc }) })),
    ...picked.map((u) => ({ value: `user:${u.id}`, label: place(u) })),
  ];
  if (!defaults.some((d) => d.value === form.default)) defaults.push({ value: form.default, label: form.default });

  // A name from where it goes, until one is typed.
  const suggested = (() => {
    if (form.mode === "split") return t("network.device.splitName");
    const u = mine.find((x) => x.id === form.user);
    return u ? (nodeOf(u)?.name ?? u.label) : "";
  })();
  const named = { ...form, name: form.name.trim() || suggested };

  const save = () =>
    void submit(
      t("network.device.saving", { name: named.name }),
      () => api.saveLocalConnector(existing?.id ?? null, named),
      onClose,
    );
  const remove = (c: LocalConnectorItem) =>
    confirmRun(
      {
        title: t("network.device.removeTitle"),
        text: t("network.device.removeText", { name: q(c.name) }),
        ok: t("common.remove"),
      },
      t("network.device.removing", { name: c.name }),
      () => api.deleteLocalConnector(c.id),
      { onDone: onClose },
    );

  return (
    <Dialog
      title={existing ? t("network.device.editTitle", { name: existing.name }) : t("network.device.newTitle")}
      icon="devices"
      fullScreenWhenCompact
      confirmText={t("common.save")}
      onConfirm={save}
      onDismiss={onClose}
    >
      <Hint>{t("network.device.hint")}</Hint>
      {addTargets.length > 1 && (
        <Select label={t("network.device.addTo")} value={target} options={addTargets} onChange={chooseTarget} />
      )}
      <TextField
        label={t("network.device.name")}
        value={form.name}
        onChange={(v) => set("name", v)}
        placeholder={suggested}
      />
      <SegmentedButton
        label={t("network.device.mode")}
        options={[t("network.device.simple"), t("network.device.split")]}
        icons={["vpnLock", "altRoute"]}
        selected={MODES.indexOf(form.mode)}
        onSelect={(i) => switchMode(MODES[i]!)}
      />
      {mine.length === 0 && <Hint>{t("network.device.noSubscriptions")}</Hint>}
      {form.mode === "simple" ? (
        <>
          <Hint>{t("network.device.simpleHint")}</Hint>
          <Select
            label={t("network.device.through")}
            value={form.user}
            options={form.user ? users : [{ value: "", label: "" }, ...users]}
            onChange={(v) => set("user", v)}
          />
        </>
      ) : (
        <>
          <Hint>{t("network.device.splitHint")}</Hint>
          {!init.tunnelSupport.split && <Hint>{t("network.device.splitUnsupported")}</Hint>}
          <SectionTitle>{t("nodes.routing.exits")}</SectionTitle>
          {exits.map((u) => (
            <Checkbox
              key={u.id}
              label={t("nodes.routing.exitLabel", {
                label: u.label,
                country: nodeOf(u)?.country ?? t("nodes.routing.countryUnknown"),
              })}
              checked={form.exits.includes(u.id)}
              onChange={() => toggleExit(u.id)}
            />
          ))}
          {picked.some((u) => !nodeOf(u)?.country) && <Hint>{t("nodes.routing.noCountry")}</Hint>}
          <Select
            label={t("nodes.routing.default")}
            value={form.default}
            options={defaults}
            onChange={(v) => set("default", v)}
            hint={t("nodes.routing.defaultHint")}
          />
          <TextArea
            label={t("nodes.routing.services")}
            value={form.routing.services}
            onChange={(v) => setRouting("services", v)}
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
                  value={form.routing.dnsDirect}
                  onChange={(v) => setRouting("dnsDirect", v)}
                  placeholder="local"
                  hint={t("nodes.routing.dnsDirectHint")}
                />
                <TextField
                  label={t("nodes.routing.dnsRemote")}
                  value={form.routing.dnsRemote}
                  onChange={(v) => setRouting("dnsRemote", v)}
                  placeholder="1.1.1.1"
                  hint={t("nodes.routing.dnsRemoteHint")}
                />
              </div>
              <SwitchItem
                text={t("nodes.routing.resolve")}
                supporting={t("nodes.routing.resolveHint")}
                checked={form.routing.resolve}
                onChange={(v) => setRouting("resolve", v)}
              />
              <Divider />
              <SectionTitle>{t("nodes.routing.regionCascade")}</SectionTitle>
              <TextArea
                label={t("nodes.routing.blockedDomainSuffix")}
                value={form.routing.blockedInRegionDomainSuffix}
                onChange={(v) => setRouting("blockedInRegionDomainSuffix", v)}
                rows={2}
                mono
                placeholder="example.com, example.org, .example"
                hint={t("nodes.routing.blockedDomainSuffixHint")}
              />
              <TextArea
                label={t("nodes.routing.blockedDomainKeyword")}
                value={form.routing.blockedInRegionDomainKeyword}
                onChange={(v) => setRouting("blockedInRegionDomainKeyword", v)}
                rows={2}
                mono
              />
              <TextArea
                label={t("nodes.routing.blockedDomainRuleSets")}
                value={form.routing.blockedInRegionDomainRuleSets}
                onChange={(v) => setRouting("blockedInRegionDomainRuleSets", v)}
                rows={2}
                mono
              />
              <TextArea
                label={t("nodes.routing.blockedIpCidr")}
                value={form.routing.blockedInRegionIpCidr}
                onChange={(v) => setRouting("blockedInRegionIpCidr", v)}
                rows={2}
                mono
              />
              <TextArea
                label={t("nodes.routing.blockedIpRuleSets")}
                value={form.routing.blockedInRegionIpRuleSets}
                onChange={(v) => setRouting("blockedInRegionIpRuleSets", v)}
                rows={2}
                mono
              />
              <TextArea
                label={t("nodes.routing.availableOnlyInside")}
                value={form.routing.availableOnlyInside}
                onChange={(v) => setRouting("availableOnlyInside", v)}
                rows={2}
                mono
              />
            </>
          )}
        </>
      )}
      {error && <FormError>{error}</FormError>}
      {existing && (
        <Actions start>
          <Button icon="delete" destructive onClick={() => remove(existing)}>
            {t("network.device.remove")}
          </Button>
        </Actions>
      )}
    </Dialog>
  );
}
