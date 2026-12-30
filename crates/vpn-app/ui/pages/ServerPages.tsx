// The vpn-server, which keeps the nodes, their users and the accounts; the app is logged in
// to one at a time. Its card on the Home page (with what this device connects through, its
// version and updates, logging out), and the
// pages under Home that log in with a key, set up a new one over SSH or on a cloud server,
// move it to another machine, or update it over SSH.
import { useCallback, useEffect, useState, type ReactNode } from "react";
import {
  api,
  errorText,
  type AppView,
  type BinarySource,
  type CloudDeployForm,
  type DeployForm,
  type OldMachineForm,
  type OldMachineMode,
  type ProviderForm,
  type ServerRelease,
  type SessionView,
} from "../api";
import { q, useApp, type HomeSubPage } from "../context";
import {
  EMPTY_PROVIDER,
  FirewallField,
  ProviderFields,
  SshFields,
  providerFilled,
  providerHelp,
  providerLabel,
} from "../forms";
import { useForm, type FieldSetter } from "../hooks";
import { useT, type MessageKey, type Translate } from "../i18n";
import {
  Actions,
  Button,
  Card,
  DetailList,
  Divider,
  Form,
  FormError,
  FormSection,
  Hint,
  LinearProgress,
  ListItem,
  OverflowMenu,
  SegmentedButton,
  Select,
  SwitchItem,
  TextField,
  type Choice,
  type Detail,
  type MenuItem,
} from "../m3/components";
import { MachineField, NO_MACHINE } from "../dialogs/MachinePicker";
import { CoreVersions } from "./CoreVersions";

const DEPLOY_DEFAULTS: DeployForm = {
  host: "",
  sshPort: "22",
  user: "root",
  auth: "key",
  privateKey: "",
  passphrase: "",
  password: "",
  sudo: false,
  source: "release",
  version: "",
  binaryUrl: "",
  sha256: "",
  port: "8443",
  addNode: true,
};

/** Why `url` is not a vpn-server address, if it is not. */
function urlError(t: Translate, url: string): string | undefined {
  const u = url.trim();
  if (u === "") return undefined;
  try {
    const parsed = new URL(u);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return t("workspace.login.useHttps");
    return undefined;
  } catch {
    return t("workspace.login.fullAddress");
  }
}

export function LoginForm() {
  const t = useT();
  const { run, busy } = useApp();
  const [url, setUrl] = useState("");
  const [key, setKey] = useState("");
  // The URL is checked once it is left, not while it is typed.
  const [urlLeft, setUrlLeft] = useState(false);
  const badUrl = urlError(t, url);
  const canLogIn = !busy && url.trim() !== "" && !badUrl && key.trim() !== "";
  const logIn = () => {
    setUrlLeft(true);
    if (!canLogIn) return;
    const k = key;
    setKey("");
    void run(t("app.loggingIn", { url: url.trim() }), () => api.login(url, k), { enter: true });
  };
  return (
    <Form>
      <FormSection
        title={t("workspace.login.server")}
        supporting={t("workspace.login.supporting")}
      >
        <TextField
          label={t("workspace.login.urlLabel")}
          type="url"
          inputMode="url"
          required
          value={url}
          onChange={setUrl}
          onBlur={() => setUrlLeft(url.trim() !== "")}
          error={urlLeft ? badUrl : undefined}
        />
        <TextField
          label={t("workspace.login.keyLabel")}
          type="password"
          required
          value={key}
          onChange={setKey}
          onEnter={logIn}
        />
      </FormSection>
      <Actions>
        <Button variant="filled" disabled={!canLogIn} onClick={logIn}>
          {t("workspace.login.logIn")}
        </Button>
      </Actions>
    </Form>
  );
}

/** What to pick first: this app's own version, else the newest stable release, else the newest. */
const defaultRelease = (releases: ServerRelease[]) =>
  (releases.find((r) => r.current) ?? releases.find((r) => !r.prerelease) ?? releases[0])?.tag ?? "";

const releaseLabel = (t: Translate, r: ServerRelease) =>
  r.current
    ? t("workspace.source.thisVersion", { tag: r.tag })
    : r.prerelease
      ? t("workspace.source.prerelease", { tag: r.tag })
      : r.tag;

const SOURCE_CHOICES: (Omit<Choice<BinarySource>, "label"> & { label: MessageKey })[] = [
  { value: "release", label: "workspace.source.release" },
  { value: "url", label: "workspace.source.url" },
];

/** Why `url` is not where a vpn-server binary can be downloaded from, if it is not. */
function binaryUrlError(t: Translate, url: string): string | undefined {
  const u = url.trim();
  if (u === "") return t("workspace.source.urlEmpty");
  if (/\s/.test(u)) return t("workspace.source.urlSpaces");
  try {
    const parsed = new URL(u);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return t("workspace.source.urlScheme");
    return parsed.host === "" ? t("workspace.source.urlFull") : undefined;
  } catch {
    return t("workspace.source.urlExample");
  }
}

/** Why `sum` is not a SHA-256 in hex, if it is not; empty skips the check. */
function sha256Error(t: Translate, sum: string): string | undefined {
  const s = sum.trim();
  return s === "" || /^[0-9a-f]{64}$/i.test(s) ? undefined : t("workspace.source.sha256Bad");
}

type Releases = { state: "loading" } | { state: "ok"; list: ServerRelease[] } | { state: "error"; message: string };

/** The vpn-server releases on GitHub, fetched once `active`. */
function useReleases(active: boolean): [Releases, () => void] {
  const [releases, setReleases] = useState<Releases | null>(null);
  const load = useCallback(() => {
    setReleases({ state: "loading" });
    api.serverReleases().then(
      (list) => setReleases({ state: "ok", list }),
      (e) => setReleases({ state: "error", message: errorText(e) }),
    );
  }, []);
  useEffect(() => {
    if (active && releases === null) load();
  }, [active, releases, load]);
  return [releases ?? { state: "loading" }, load];
}

/** What both setup forms say about vpn-server itself. */
interface ServerSourceForm {
  source: BinarySource;
  version: string;
  binaryUrl: string;
  sha256: string;
  port: string;
  addNode: boolean;
}

/** Whether the form says where vpn-server comes from. */
const sourceReady = (t: Translate, f: ServerSourceForm) =>
  f.source === "release" ? f.version !== "" : !binaryUrlError(t, f.binaryUrl) && !sha256Error(t, f.sha256);

/**
 * The vpn-server section of a setup form: where it comes from, its port, and `children`. With
 * `upgrade` (updating a server that runs already) only where it comes from.
 */
function ServerSection<F extends ServerSourceForm>({
  form,
  set,
  active,
  upgrade = false,
  children,
}: {
  form: F;
  set: FieldSetter<F>;
  active: boolean;
  upgrade?: boolean;
  children?: ReactNode;
}) {
  const t = useT();
  const fromRelease = form.source === "release";
  const [releases, reloadReleases] = useReleases(active && fromRelease);
  const list = releases.state === "ok" ? releases.list : [];
  // Checked once left, like the SSH fields.
  const [urlLeft, setUrlLeft] = useState(false);
  const [sumLeft, setSumLeft] = useState(false);
  const badUrl = binaryUrlError(t, form.binaryUrl);
  const badSum = sha256Error(t, form.sha256);

  // Pick a version once the list is in, unless the chosen one is still there.
  useEffect(() => {
    if (releases.state === "ok" && !releases.list.some((r) => r.tag === form.version))
      set("version", defaultRelease(releases.list));
  }, [releases, form.version, set]);

  const versionError =
    releases.state === "error"
      ? releases.message
      : releases.state === "ok" && list.length === 0
        ? t("workspace.source.noRelease")
        : undefined;
  const versionHint = releases.state === "loading" ? t("workspace.source.loading") : "";

  return (
    <FormSection title="vpn-server">
      <div className="form-control">
        <span className="label-large">{t("workspace.source.binary")}</span>
        <SegmentedButton
          label={t("workspace.source.binary")}
          options={SOURCE_CHOICES.map((c) => t(c.label))}
          selected={SOURCE_CHOICES.findIndex((c) => c.value === form.source)}
          onSelect={(i) => set("source", SOURCE_CHOICES[i]?.value ?? "release")}
        />
      </div>
      {fromRelease ? (
        <>
          <Select
            label={t("workspace.source.version")}
            required
            hint={versionHint}
            error={versionError}
            value={form.version}
            onChange={(v) => set("version", v)}
            options={list.map((r) => ({ value: r.tag, label: releaseLabel(t, r) }))}
          />
          <Actions start>
            <Button variant="outlined" disabled={releases.state === "loading"} onClick={reloadReleases}>
              {releases.state === "error" ? t("common.retry") : t("workspace.source.refresh")}
            </Button>
          </Actions>
        </>
      ) : (
        <>
          <TextField
            label={t("workspace.source.binaryUrl")}
            type="url"
            inputMode="url"
            required
            value={form.binaryUrl}
            onChange={(v) => set("binaryUrl", v)}
            onBlur={() => setUrlLeft(true)}
            error={urlLeft ? badUrl : undefined}
            hint={t("workspace.source.binaryUrlHint")}
          />
          <TextField
            label="SHA-256"
            value={form.sha256}
            onChange={(v) => set("sha256", v)}
            onBlur={() => setSumLeft(true)}
            error={sumLeft ? badSum : undefined}
            hint={t("workspace.source.sha256Hint")}
          />
        </>
      )}
      {!upgrade && (
        <>
          <TextField label={t("workspace.source.apiPort")} inputMode="numeric" value={form.port} onChange={(v) => set("port", v)} />
          <SwitchItem
            text={t("workspace.source.addNode")}
            supporting={t("workspace.source.addNodeSupporting")}
            checked={form.addNode}
            onChange={(v) => set("addNode", v)}
          />
        </>
      )}
      {children}
    </FormSection>
  );
}

function DeployForm({ active }: { active: boolean }) {
  const t = useT();
  const { busy, run } = useApp();
  const [form, set] = useForm(DEPLOY_DEFAULTS);

  const deploy = () => {
    const name = form.host.trim().replace(/^\[|\]$/g, "");
    const submitted = { ...form };
    void run(t("workspace.create.busy", { host: name }), () => api.deploy(submitted), { enter: true });
  };

  return (
    <>
      <FormSection title={t("workspace.create.machine")}>
        <SshFields form={form} set={set} port={form.sshPort} setPort={(v) => set("sshPort", v)} />
      </FormSection>
      <ServerSection form={form} set={set} active={active} />
      <Actions>
        <Button variant="filled" disabled={busy || form.host.trim() === "" || !sourceReady(t, form)} onClick={deploy}>
          {t("workspace.create.button")}
        </Button>
      </Actions>
    </>
  );
}

const CLOUD_DEPLOY_DEFAULTS: CloudDeployForm = {
  provider: EMPTY_PROVIDER,
  name: "vpn-server",
  machine: NO_MACHINE,
  firewall: "tcp 443",
  sshSources: "",
  keepProvider: true,
  source: "release",
  version: "",
  binaryUrl: "",
  sha256: "",
  port: "8443",
  addNode: true,
};

/** Rent a server from a cloud provider, protected on its first boot, and set up vpn-server on it. */
function CloudDeployFormView({ active }: { active: boolean }) {
  const t = useT();
  const { busy, run, show } = useApp();
  const [form, set] = useForm(CLOUD_DEPLOY_DEFAULTS);
  const setProvider: FieldSetter<ProviderForm> = useCallback(
    (key, value) => set("provider", { ...form.provider, [key]: value }),
    [form.provider, set],
  );
  const kind = form.provider.kind;
  const filled = providerFilled(form.provider);
  // What the machine types depend on: another account (or region) lists them again.
  const p = form.provider;
  const machineSource = JSON.stringify([
    kind,
    p.region,
    p.tenancy,
    p.user,
    p.fingerprint,
    p.privateKey,
    p.compartment,
    p.availabilityDomain,
    p.accessKeyId,
    p.secretAccessKey,
  ]);

  const deploy = () => {
    const submitted = { ...form };
    const busyText = t("workspace.create.cloudBusy", { provider: providerLabel(kind) });
    void run(busyText, () => api.deployCloud(submitted), { enter: true }).then(
      (r) => r.ok && show(r.value),
    );
  };

  return (
    <>
      <FormSection title={t("workspace.create.account")} supporting={providerHelp(t, kind)}>
        <ProviderFields form={form.provider} set={setProvider} />
      </FormSection>
      <FormSection
        title={t("workspace.create.server")}
        supporting={t("workspace.create.serverSupporting")}
      >
        <TextField label={t("workspace.create.name")} value={form.name} onChange={(v) => set("name", v)} placeholder="vpn-server" />
        <MachineField
          value={form.machine}
          onChange={(m) => set("machine", m)}
          load={() => api.deployMachines(form.provider)}
          source={machineSource}
          blocked={filled ? undefined : t("forms.machine.needAccount")}
        />
        <FirewallField value={form.firewall} onChange={(v) => set("firewall", v)} label={t("workspace.create.openPorts")} />
      </FormSection>
      <ServerSection form={form} set={set} active={active}>
        <SwitchItem
          text={t("workspace.create.keepProvider")}
          supporting={t("workspace.create.keepProviderSupporting")}
          checked={form.keepProvider}
          onChange={(v) => set("keepProvider", v)}
        />
      </ServerSection>
      <Actions>
        <Button variant="filled" disabled={busy || !filled || !form.machine.name || !sourceReady(t, form)} onClick={deploy}>
          {t("workspace.create.button")}
        </Button>
      </Actions>
    </>
  );
}

type Target = "ssh" | "cloud";
const TARGETS: (Omit<Choice<Target>, "label"> & { label: MessageKey })[] = [
  { value: "ssh", label: "workspace.create.ssh" },
  { value: "cloud", label: "workspace.create.cloud" },
];

/** Set up a new vpn-server: on a machine one has, over SSH, or on a new cloud server. */
export function CreateServer({ active }: { active: boolean }) {
  const t = useT();
  const [target, setTarget] = useState<Target>("ssh");
  return (
    <Form>
      <SegmentedButton
        label={t("workspace.create.where")}
        options={TARGETS.map((c) => t(c.label))}
        selected={TARGETS.findIndex((c) => c.value === target)}
        onSelect={(i) => setTarget(TARGETS[i]?.value ?? "ssh")}
      />
      {/* Both stay mounted, so switching keeps what was typed. */}
      <div className="form-group" hidden={target !== "ssh"}>
        <DeployForm active={active && target === "ssh"} />
      </div>
      <div className="form-group" hidden={target !== "cloud"}>
        <CloudDeployFormView active={active && target === "cloud"} />
      </div>
    </Form>
  );
}

const OLD_MACHINE_DEFAULTS: OldMachineForm = {
  mode: "ssh",
  host: "",
  sshPort: "22",
  user: "root",
  auth: "key",
  privateKey: "",
  passphrase: "",
  password: "",
  sudo: false,
};

const OLD_MACHINE_CHOICES: (Omit<Choice<OldMachineMode>, "label"> & { label: MessageKey })[] = [
  { value: "ssh", label: "workspace.move.oldSsh" },
  { value: "forget", label: "workspace.move.oldForget" },
];

/**
 * Whether the Home sub-page `sub` can be open: logging in and setting up a server need no
 * login saved (one at a time), moving and updating over SSH the open server's admins.
 */
export function subPageAllowed(sub: HomeSubPage, view: AppView): boolean {
  const session = view.session;
  switch (sub) {
    case "login":
    case "create":
      return view.remote === null;
    case "move":
      return session !== null && session.admin && !session.moving;
    case "update":
      return session !== null && session.admin && session.movedTo === null;
  }
}

/** The host of a server URL, without IPv6 brackets; empty if it doesn't parse. */
function urlHost(url: string): string {
  try {
    return new URL(url).hostname.replace(/^\[|\]$/g, "");
  } catch {
    return "";
  }
}

/** Move the open vpn-server to another machine: set up vpn-server there and hand everything over. */
export function MoveServer({ active, onMoved }: { active: boolean; onMoved: () => void }) {
  const t = useT();
  const { busy, confirmRun, view } = useApp();
  const session = view.session;
  const current = view.remote?.active ? view.remote : null;
  const local = session?.nodes.find((n) => n.local) ?? null;
  const [form, set] = useForm<DeployForm>(DEPLOY_DEFAULTS);
  const [old, setOld, patchOld] = useForm(OLD_MACHINE_DEFAULTS);
  const [replace, setReplace] = useState(false);
  const [removeOld, setRemoveOld] = useState(true);

  // The old machine is most likely where its node's links, or this login, point.
  const suggested = local?.connection?.publicHost ?? urlHost(current?.url ?? "");
  useEffect(() => {
    if (active && old.host === "" && suggested !== "") patchOld({ host: suggested });
  }, [active, old.host, suggested, patchOld]);

  if (!session || !current) return null;
  const keepOld = local !== null && old.mode === "ssh";
  const oldReady =
    !keepOld || (old.host.trim() !== "" && (old.auth === "key" ? old.privateKey.trim() !== "" : old.password !== ""));
  const host = form.host.trim().replace(/^\[|\]$/g, "");

  const move = () => {
    const submitted = { target: { ...form }, old: { ...old }, replace, removeOld };
    const text: MessageKey = !removeOld
      ? "workspace.move.textKeep"
      : local && old.mode === "forget"
        ? "workspace.move.textRemoveNode"
        : "workspace.move.textRemove";
    confirmRun(
      {
        title: t("workspace.move.title"),
        text: t(text, { host, name: q(session.name), url: current.url, node: local ? q(local.name) : "" }),
        ok: t("workspace.move.ok"),
      },
      t("workspace.move.busy", { host }),
      () => api.migrate(submitted),
      { enter: true, onDone: onMoved },
    );
  };

  return (
    <Form>
      <FormSection
        title={t("workspace.move.newMachine")}
        supporting={t("workspace.move.newMachineSupporting")}
      >
        <SshFields form={form} set={set} port={form.sshPort} setPort={(v) => set("sshPort", v)} />
      </FormSection>
      <ServerSection form={form} set={set} active={active}>
        <SwitchItem
          text={t("workspace.move.replace")}
          supporting={t("workspace.move.replaceSupporting")}
          checked={replace}
          onChange={setReplace}
        />
      </ServerSection>
      {local && (
        <FormSection
          title={t("workspace.move.oldMachine")}
          supporting={t("workspace.move.oldMachineSupporting", { node: q(local.name) })}
        >
          <SegmentedButton
            label={t("workspace.move.oldMachine")}
            options={OLD_MACHINE_CHOICES.map((c) => t(c.label))}
            selected={OLD_MACHINE_CHOICES.findIndex((c) => c.value === old.mode)}
            onSelect={(i) => setOld("mode", OLD_MACHINE_CHOICES[i]?.value ?? "ssh")}
          />
          {keepOld && <SshFields form={old} set={setOld} port={old.sshPort} setPort={(v) => setOld("sshPort", v)} />}
        </FormSection>
      )}
      <FormSection title={t("workspace.move.afterwards")}>
        <SwitchItem
          text={t("workspace.move.removeOld")}
          supporting={
            !removeOld
              ? t("workspace.move.keepOldSupporting")
              : local && old.mode === "forget"
                ? t("workspace.move.removeOldSupportingForget", { node: q(local.name) })
                : local
                  ? t("workspace.move.removeOldSupportingKeep", { node: q(local.name) })
                  : t("workspace.move.removeOldSupporting")
          }
          checked={removeOld}
          onChange={setRemoveOld}
        />
      </FormSection>
      <Actions>
        <Button
          variant="filled"
          disabled={busy || form.host.trim() === "" || !sourceReady(t, form) || !oldReady}
          onClick={move}
        >
          {t("workspace.move.button")}
        </Button>
      </Actions>
    </Form>
  );
}

/** How a server's update check went, for people: with `latest` known, whether it is newer. */
function statusText(t: Translate, checked: number | null, latest: string | null, available: boolean): string {
  const date = checked === null ? "" : new Date(checked * 1000).toLocaleString(t.locale);
  if (available && latest)
    return checked === null
      ? t("workspace.version.outNotChecked", { version: latest })
      : t("workspace.version.outChecked", { version: latest, date });
  if (latest)
    return checked === null
      ? t("workspace.version.upToDateNotChecked")
      : t("workspace.version.upToDateChecked", { date });
  return checked === null ? t("workspace.version.notChecked") : t("workspace.version.checked", { date });
}

/**
 * The open server's version; for its admins, updating it: itself, or over SSH when it is too
 * old to.
 */
function ServerVersion({ session, onUpdateOverSsh }: { session: SessionView; onUpdateOverSsh: () => void }) {
  const t = useT();
  const { busy, run, confirmRun } = useApp();
  const headline = `vpn-server ${session.version}`;
  if (!session.admin || session.movedTo) return <ListItem icon="newReleases" avatar="secondary" headline={headline} />;
  const u = session.update;

  if (!u) {
    return (
      <>
        <ListItem icon="newReleases" avatar="secondary" headline={headline} supporting={t("workspace.version.tooOld")} />
        <Hint>{t("workspace.version.tooOldHint")}</Hint>
        <Actions>
          <Button variant="filled" icon="terminal" disabled={busy} onClick={onUpdateOverSsh}>
            {t("workspace.version.overSsh")}
          </Button>
        </Actions>
      </>
    );
  }

  const status = u.updating
    ? t("workspace.version.installing", { version: u.updating })
    : statusText(t, u.checked, u.latest, u.available);
  const update = () =>
    confirmRun(
      {
        title: t("workspace.version.title"),
        text: t("workspace.version.text", { name: q(session.name), from: session.version, to: u.latest ?? "" }),
        ok: t("workspace.version.ok"),
      },
      t("workspace.version.busy", { version: u.latest ?? "" }),
      () => api.updateServer(),
    );

  return (
    <>
      <ListItem
        icon="newReleases"
        avatar="secondary"
        headline={headline}
        supporting={status}
        tags={u.available ? [t("workspace.version.available")] : []}
      />
      {u.updating && <LinearProgress label={t("workspace.version.installingLabel", { version: u.updating })} />}
      <CoreVersions cores={u.cores ?? []} error={u.coresError} label={t("cores.serverLabel")} />
      {u.unsupported ? (
        <Hint>{u.unsupported}</Hint>
      ) : (
        <>
          {u.error && <FormError>{u.error}</FormError>}
          <SwitchItem
            text={t("workspace.version.auto")}
            checked={u.auto}
            onChange={(auto) =>
              void run(auto ? t("workspace.version.autoOn") : t("workspace.version.autoOff"), () =>
                api.setAutoUpdate(auto),
              )
            }
          />
          <Actions>
            <Button
              icon="sync"
              disabled={busy || u.updating !== null}
              onClick={() => void run(t("workspace.version.checking"), () => api.checkServerUpdate())}
            >
              {t("workspace.version.check")}
            </Button>
            {u.available && u.latest && (
              <Button variant="filled" icon="download" disabled={busy || u.updating !== null} onClick={update}>
                {t("workspace.version.updateTo", { version: u.latest })}
              </Button>
            )}
          </Actions>
        </>
      )}
    </>
  );
}

/**
 * The server on the Home page, under the connect button: the vpn-server logged in to (where it
 * is, reloading it, moving it and logging out), the details of what this device connects
 * through, then its version and, for its admins, its updates. While its login is saved but it isn't
 * open (it couldn't be reached), logging in to it again.
 */
export function ServerCard({ details, onSub }: { details: Detail[]; onSub: (sub: HomeSubPage) => void }) {
  const t = useT();
  const { view, busy, run, confirmRun } = useApp();
  const remote = view.remote;
  if (!remote) return null;
  const session = remote.active ? view.session : null;

  const reopen = () => void run(t("app.loggingIn", { url: remote.url }), () => api.openServer(), { enter: true });
  const logOut = () =>
    confirmRun(
      {
        title: t("workspace.logOutTitle"),
        text: t(session?.admin ? "workspace.logOutTextAdmin" : "workspace.logOutText", { name: q(remote.name) }),
        ok: t("workspace.logOut"),
      },
      t("workspace.logOutBusy"),
      () => api.logOut(),
    );
  const cancelMove = () =>
    confirmRun(
      {
        title: t("workspace.cancelMove"),
        text: t("workspace.cancelMoveText"),
        ok: t("workspace.cancelMove"),
      },
      t("workspace.cancelMoveBusy"),
      () => api.cancelMigration(),
    );

  // Less used actions, and logging out, go in the menu.
  const more: MenuItem[] = [
    ...(session ? [{ label: t("workspace.reload"), icon: "sync" as const, disabled: busy, onClick: reopen }] : []),
    ...(session?.admin && !session.moving
      ? [{ label: t("workspace.moveToAnother"), icon: "rocket" as const, disabled: busy, onClick: () => onSub("move") }]
      : []),
    ...(session?.admin && session.moving && !session.movedTo
      ? [{ label: t("workspace.cancelMove"), icon: "close" as const, disabled: busy, onClick: cancelMove }]
      : []),
    { label: t("workspace.logOut"), icon: "logout", destructive: true, disabled: busy, onClick: logOut },
  ];

  return (
    <Card>
      <h2 className="title-medium">{t("home.server")}</h2>
      <ListItem
        icon={session ? "cloudFill" : "cloud"}
        avatar={session ? "primary" : "secondary"}
        headline={remote.name}
        supporting={remote.url}
        tags={session ? [] : [t("workspace.notOpen")]}
      >
        <OverflowMenu items={more} />
      </ListItem>
      {!session && <Hint>{t("workspace.notOpenHint")}</Hint>}
      {session?.movedTo && <Hint>{t("workspace.movedHint", { url: session.movedTo })}</Hint>}
      {session?.moving && !session.movedTo && (
        <Hint>{session.admin ? t("workspace.movingHintAdmin") : t("workspace.movingHint")}</Hint>
      )}
      {session?.movedTo && (
        <Actions>
          <Button
            variant="filled"
            disabled={busy}
            onClick={() =>
              void run(t("workspace.opening", { url: session.movedTo ?? "" }), () => api.followMove(), { enter: true })
            }
          >
            {t("workspace.openAtNew")}
          </Button>
        </Actions>
      )}
      {!session && (
        <Actions>
          <Button variant="filled" icon="login" disabled={busy} onClick={reopen}>
            {t("workspace.logInAgain")}
          </Button>
        </Actions>
      )}
      {details.length > 0 && (
        <>
          <Divider />
          <DetailList rows={details} />
        </>
      )}
      {session && (
        <>
          <Divider />
          <ServerVersion session={session} onUpdateOverSsh={() => onSub("update")} />
        </>
      )}
    </Card>
  );
}

/** Update a vpn-server too old to update itself: replace its binary over SSH. */
export function UpdateOverSsh({ active, onDone }: { active: boolean; onDone: () => void }) {
  const t = useT();
  const { busy, confirmRun, view } = useApp();
  const session = view.session;
  const current = view.remote?.active ? view.remote : null;
  const local = session?.nodes.find((n) => n.local) ?? null;
  const [form, set, patch] = useForm<DeployForm>(DEPLOY_DEFAULTS);

  // Most likely where its own node's links, or this login, point.
  const suggested = local?.connection?.publicHost ?? urlHost(current?.url ?? "");
  useEffect(() => {
    if (active && form.host === "" && suggested !== "") patch({ host: suggested });
  }, [active, form.host, suggested, patch]);

  if (!session || !current) return null;
  const host = form.host.trim().replace(/^\[|\]$/g, "");

  const update = () => {
    const submitted = { ...form };
    confirmRun(
      {
        title: t("workspace.version.title"),
        text: t(form.source === "release" ? "workspace.ssh.textVersion" : "workspace.ssh.textUrl", {
          from: session.version,
          host,
          to: form.version,
        }),
        ok: t("workspace.version.ok"),
      },
      t("workspace.ssh.busy", { host }),
      () => api.updateOverSsh(submitted),
      { onDone },
    );
  };

  return (
    <Form>
      <FormSection
        title={t("workspace.ssh.machine")}
        supporting={t("workspace.ssh.machineSupporting", { name: q(session.name) })}
      >
        <SshFields form={form} set={set} port={form.sshPort} setPort={(v) => set("sshPort", v)} />
      </FormSection>
      <ServerSection form={form} set={set} active={active} upgrade />
      <Actions>
        <Button variant="filled" disabled={busy || host === "" || !sourceReady(t, form)} onClick={update}>
          {t("workspace.updateServer")}
        </Button>
      </Actions>
    </Form>
  );
}

