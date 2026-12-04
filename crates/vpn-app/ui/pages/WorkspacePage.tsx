// Open a vpn-server, which keeps the nodes, their users and the accounts: log in with a key,
// or set up a new one on a machine over SSH. Each has its own page, under the Workspace page.
import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import {
  api,
  errorText,
  type BinarySource,
  type CloudDeployForm,
  type DeployForm,
  type OldMachineForm,
  type OldMachineMode,
  type ProviderForm,
  type ServerRelease,
} from "../api";
import { q, useApp } from "../context";
import { EMPTY_PROVIDER, FirewallField, ORACLE_HELP, OracleFields, SshFields, sizeChoices } from "../forms";
import { useForm, type FieldSetter } from "../hooks";
import {
  Actions,
  Button,
  Card,
  Form,
  FormSection,
  Hint,
  LinearProgress,
  ListItem,
  Page,
  SectionTitle,
  SegmentedButton,
  Select,
  SwitchItem,
  TextField,
  type Choice,
} from "../m3/components";
import { ConnectPanel, TunnelCard } from "./TunnelCard";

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
function urlError(url: string): string | undefined {
  const u = url.trim();
  if (u === "") return undefined;
  try {
    const parsed = new URL(u);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return "Use an https:// address";
    return undefined;
  } catch {
    return "Enter a full address, such as https://203.0.113.10:8443";
  }
}

function LoginForm() {
  const { run, busy } = useApp();
  const [url, setUrl] = useState("");
  const [key, setKey] = useState("");
  // The URL is checked once it is left, not while it is typed.
  const [urlLeft, setUrlLeft] = useState(false);
  const badUrl = urlError(url);
  const canLogIn = !busy && url.trim() !== "" && !badUrl && key.trim() !== "";
  const logIn = () => {
    setUrlLeft(true);
    if (!canLogIn) return;
    const k = key;
    setKey("");
    void run(`Logging in to ${url.trim()}…`, () => api.login(url, k), { enter: true });
  };
  return (
    <Form>
      <FormSection
        title="Server"
        supporting="Open a vpn-server you already run with an API key issued for your account."
      >
        <TextField
          label="Server URL"
          type="url"
          inputMode="url"
          required
          value={url}
          onChange={setUrl}
          onBlur={() => setUrlLeft(url.trim() !== "")}
          error={urlLeft ? badUrl : undefined}
        />
        <TextField
          label="API key"
          type="password"
          required
          value={key}
          onChange={setKey}
          onEnter={logIn}
        />
      </FormSection>
      <Actions>
        <Button variant="filled" disabled={!canLogIn} onClick={logIn}>
          Log in
        </Button>
      </Actions>
    </Form>
  );
}

/** What to pick first: this app's own version, else the newest stable release, else the newest. */
const defaultRelease = (releases: ServerRelease[]) =>
  (releases.find((r) => r.current) ?? releases.find((r) => !r.prerelease) ?? releases[0])?.tag ?? "";

const releaseLabel = (r: ServerRelease) =>
  r.tag + (r.current ? " (this app's version)" : r.prerelease ? " (pre-release)" : "");

const SOURCE_CHOICES: Choice<BinarySource>[] = [
  { value: "release", label: "GitHub release" },
  { value: "url", label: "Custom URL" },
];

/** Why `url` is not where a vpn-server binary can be downloaded from, if it is not. */
function binaryUrlError(url: string): string | undefined {
  const u = url.trim();
  if (u === "") return "Enter the URL of the vpn-server binary";
  if (/\s/.test(u)) return "A URL has no spaces";
  try {
    const parsed = new URL(u);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return "Use an https:// or http:// address";
    return parsed.host === "" ? "Enter a full address" : undefined;
  } catch {
    return "Enter a full address, such as https://example.com/vpn-server-{arch}";
  }
}

/** Why `sum` is not a SHA-256 in hex, if it is not; empty skips the check. */
function sha256Error(sum: string): string | undefined {
  const s = sum.trim();
  return s === "" || /^[0-9a-f]{64}$/i.test(s) ? undefined : "A SHA-256 is 64 hexadecimal digits";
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
const sourceReady = (f: ServerSourceForm) =>
  f.source === "release" ? f.version !== "" : !binaryUrlError(f.binaryUrl) && !sha256Error(f.sha256);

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
  const fromRelease = form.source === "release";
  const [releases, reloadReleases] = useReleases(active && fromRelease);
  const list = releases.state === "ok" ? releases.list : [];
  // Checked once left, like the SSH fields.
  const [urlLeft, setUrlLeft] = useState(false);
  const [sumLeft, setSumLeft] = useState(false);
  const badUrl = binaryUrlError(form.binaryUrl);
  const badSum = sha256Error(form.sha256);

  // Pick a version once the list is in, unless the chosen one is still there.
  useEffect(() => {
    if (releases.state === "ok" && !releases.list.some((r) => r.tag === form.version))
      set("version", defaultRelease(releases.list));
  }, [releases, form.version, set]);

  const versionError =
    releases.state === "error"
      ? releases.message
      : releases.state === "ok" && list.length === 0
        ? "No vpn-server release is published on GitHub yet"
        : undefined;
  const versionHint = releases.state === "loading" ? "Loading the releases from GitHub…" : "";

  return (
    <FormSection title="vpn-server">
      <div className="form-control">
        <span className="label-large">Binary</span>
        <SegmentedButton
          label="Binary"
          options={SOURCE_CHOICES.map((c) => c.label)}
          selected={SOURCE_CHOICES.findIndex((c) => c.value === form.source)}
          onSelect={(i) => set("source", SOURCE_CHOICES[i]?.value ?? "release")}
        />
      </div>
      {fromRelease ? (
        <>
          <Select
            label="Version"
            required
            hint={versionHint}
            error={versionError}
            value={form.version}
            onChange={(v) => set("version", v)}
            options={list.map((r) => ({ value: r.tag, label: releaseLabel(r) }))}
          />
          <Actions start>
            <Button variant="outlined" disabled={releases.state === "loading"} onClick={reloadReleases}>
              {releases.state === "error" ? "Retry" : "Refresh releases"}
            </Button>
          </Actions>
        </>
      ) : (
        <>
          <TextField
            label="Binary URL"
            type="url"
            inputMode="url"
            required
            value={form.binaryUrl}
            onChange={(v) => set("binaryUrl", v)}
            onBlur={() => setUrlLeft(true)}
            error={urlLeft ? badUrl : undefined}
            hint="The vpn-server binary, or a .tar.gz with it. {arch} becomes x86_64 or aarch64."
          />
          <TextField
            label="SHA-256"
            value={form.sha256}
            onChange={(v) => set("sha256", v)}
            onBlur={() => setSumLeft(true)}
            error={sumLeft ? badSum : undefined}
            hint="Of the downloaded file. Leave empty to skip the check."
          />
        </>
      )}
      {!upgrade && (
        <>
          <TextField label="API port" inputMode="numeric" value={form.port} onChange={(v) => set("port", v)} />
          <SwitchItem
            text="Manage this machine as a node"
            supporting="Add it to the network, to install VPN protocols on it"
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
  const { busy, run } = useApp();
  const [form, set] = useForm(DEPLOY_DEFAULTS);

  const deploy = () => {
    const name = form.host.trim().replace(/^\[|\]$/g, "");
    const submitted = { ...form };
    void run(`Setting up vpn-server on ${name}…`, () => api.deploy(submitted), { enter: true });
  };

  return (
    <>
      <FormSection title="Machine">
        <SshFields form={form} set={set} port={form.sshPort} setPort={(v) => set("sshPort", v)} />
      </FormSection>
      <ServerSection form={form} set={set} active={active} />
      <Actions>
        <Button variant="filled" disabled={busy || form.host.trim() === "" || !sourceReady(form)} onClick={deploy}>
          Create server
        </Button>
      </Actions>
    </>
  );
}

const CLOUD_DEPLOY_DEFAULTS: CloudDeployForm = {
  provider: EMPTY_PROVIDER,
  name: "vpn-server",
  size: "minimal",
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

/** Rent a server from Oracle Cloud, protected on its first boot, and set up vpn-server on it. */
function CloudDeployFormView({ active }: { active: boolean }) {
  const { busy, run, show, init } = useApp();
  const [form, set] = useForm(CLOUD_DEPLOY_DEFAULTS);
  const setProvider: FieldSetter<ProviderForm> = useCallback(
    (key, value) => set("provider", { ...form.provider, [key]: value }),
    [form.provider, set],
  );
  const p = form.provider;
  const filled = [p.region, p.tenancy, p.user, p.fingerprint, p.privateKey].every((v) => v.trim() !== "");

  const deploy = () => {
    const submitted = { ...form };
    void run(`Setting up vpn-server on Oracle Cloud…`, () => api.deployCloud(submitted), { enter: true }).then(
      (r) => r.ok && show(r.value),
    );
  };

  return (
    <>
      <FormSection title="Oracle Cloud account" supporting={ORACLE_HELP}>
        <OracleFields form={form.provider} set={setProvider} />
      </FormSection>
      <FormSection
        title="Server"
        supporting="On its first boot the server protects itself before anything can log in: SSH with keys only, on a random port, as a new admin user; a firewall that drops everything but SSH, the API port and the ports below; fail2ban. It reports its SSH host key through Oracle Cloud, so the app trusts it without asking. Creating it and setting it up takes 5–15 minutes."
      >
        <TextField label="Name" value={form.name} onChange={(v) => set("name", v)} placeholder="vpn-server" />
        <Select label="Size" value={form.size} options={sizeChoices(init.cloudSizes)} onChange={(v) => set("size", v)} />
        <FirewallField value={form.firewall} onChange={(v) => set("firewall", v)} label="Open ports (besides the API)" />
      </FormSection>
      <ServerSection form={form} set={set} active={active}>
        <SwitchItem
          text="Keep the Oracle Cloud account on the server"
          supporting="To rent more servers as nodes from the Network page, and to change this machine's firewall"
          checked={form.keepProvider}
          onChange={(v) => set("keepProvider", v)}
        />
      </ServerSection>
      <Actions>
        <Button variant="filled" disabled={busy || !filled || !sourceReady(form)} onClick={deploy}>
          Create server
        </Button>
      </Actions>
    </>
  );
}

type Target = "ssh" | "cloud";
const TARGETS: Choice<Target>[] = [
  { value: "ssh", label: "Existing machine" },
  { value: "cloud", label: "New cloud server" },
];

/** Set up a new vpn-server: on a machine one has, over SSH, or on a new cloud server. */
function CreateServer({ active }: { active: boolean }) {
  const [target, setTarget] = useState<Target>("ssh");
  return (
    <Form>
      <SegmentedButton
        label="Where to set it up"
        options={TARGETS.map((t) => t.label)}
        selected={TARGETS.findIndex((t) => t.value === target)}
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

const OLD_MACHINE_CHOICES: Choice<OldMachineMode>[] = [
  { value: "ssh", label: "Manage it over SSH" },
  { value: "forget", label: "Forget it" },
];

/** The host of a server URL, without IPv6 brackets; empty if it doesn't parse. */
function urlHost(url: string): string {
  try {
    return new URL(url).hostname.replace(/^\[|\]$/g, "");
  } catch {
    return "";
  }
}

/** Move the open vpn-server to another machine: set up vpn-server there and hand everything over. */
function MoveServer({ active, onMoved }: { active: boolean; onMoved: () => void }) {
  const { busy, confirmRun, view } = useApp();
  const session = view.session;
  const current = view.remotes.find((r) => r.active);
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
    const afterwards = !removeOld
      ? "changes nothing from then on"
      : local && old.mode === "forget"
        ? `is then removed from its machine, with the VPN protocols of node ${q(local.name)}`
        : "is then removed from its machine";
    confirmRun(
      {
        title: "Move the server",
        text:
          `Set up vpn-server on ${host} and move ${q(session.name)} there? The server at ${current.url} is frozen ` +
          `first and ${afterwards}. Every account keeps its key, but subscription URLs get the new address.`,
        ok: "Move",
      },
      `Moving the server to ${host}…`,
      () => api.migrate(submitted),
      { enter: true, onDone: onMoved },
    );
  };

  return (
    <Form>
      <FormSection
        title="New machine"
        supporting="vpn-server is set up there over SSH, as for a new server; the login is used for this only and not saved. Nodes, VPN users, accounts with their keys and subscriptions, cloud and DNS providers all move there; the nodes themselves don't change."
      >
        <SshFields form={form} set={set} port={form.sshPort} setPort={(v) => set("sshPort", v)} />
      </FormSection>
      <ServerSection form={form} set={set} active={active}>
        <SwitchItem
          text="Replace what is there"
          supporting="If the new machine runs a vpn-server with nodes or accounts of its own, replace them"
          checked={replace}
          onChange={setReplace}
        />
      </ServerSection>
      {local && (
        <FormSection
          title="Old machine"
          supporting={`The server manages the machine it runs on now as node ${q(local.name)}. On the new server it is just another machine: reach it over SSH to keep its protocols and VPN users, or forget them.`}
        >
          <SegmentedButton
            label="Old machine"
            options={OLD_MACHINE_CHOICES.map((c) => c.label)}
            selected={OLD_MACHINE_CHOICES.findIndex((c) => c.value === old.mode)}
            onSelect={(i) => setOld("mode", OLD_MACHINE_CHOICES[i]?.value ?? "ssh")}
          />
          {keepOld && <SshFields form={old} set={setOld} port={old.sshPort} setPort={(v) => setOld("sshPort", v)} />}
        </FormSection>
      )}
      <FormSection title="Afterwards">
        <SwitchItem
          text="Remove vpn-server from the old machine"
          supporting={
            removeOld
              ? `Its service, binary and data (with the keys it kept) go once the move is done${
                  local && old.mode === "forget"
                    ? `, and so do the VPN protocols of node ${q(local.name)}, which nothing uses anymore`
                    : local
                      ? `; the VPN protocols of node ${q(local.name)} stay, for the new server`
                      : ""
                }. Tell the other accounts the new address yourself.`
              : "It stays up, read-only: it shows other accounts where it moved (Open at new address) and serves the subscriptions as they were. Stop it there once everyone has switched."
          }
          checked={removeOld}
          onChange={setRemoveOld}
        />
      </FormSection>
      <Actions>
        <Button
          variant="filled"
          disabled={busy || form.host.trim() === "" || !sourceReady(form) || !oldReady}
          onClick={move}
        >
          Move server
        </Button>
      </Actions>
    </Form>
  );
}

/** When a server last looked for a new release, for people. */
function checkedText(checked: number | null): string {
  return checked === null ? "not checked yet" : `checked ${new Date(checked * 1000).toLocaleString()}`;
}

/** The open server's version, and updating it: itself, or over SSH when it is too old to. */
function ServerVersionCard({ onUpdateOverSsh }: { onUpdateOverSsh: () => void }) {
  const { busy, run, confirmRun, view } = useApp();
  const session = view.session;
  if (!session?.admin || session.movedTo) return null;
  const u = session.update;

  if (!u) {
    return (
      <Card>
        <ListItem icon="newReleases" headline={`vpn-server ${session.version}`} supporting="Too old to update itself" />
        <Hint>
          Update it once over SSH: the app replaces its binary and restarts the service; its keys and everything it
          keeps stay. From then on it updates itself, from here or automatically.
        </Hint>
        <Actions>
          <Button variant="filled" icon="terminal" disabled={busy} onClick={onUpdateOverSsh}>
            Update over SSH
          </Button>
        </Actions>
      </Card>
    );
  }

  const status = u.updating
    ? `Installing ${u.updating}…`
    : u.available && u.latest
      ? `${u.latest} is out · ${checkedText(u.checked)}`
      : u.latest
        ? `Up to date · ${checkedText(u.checked)}`
        : checkedText(u.checked).replace(/^n/, "N");
  const update = () =>
    confirmRun(
      {
        title: "Update vpn-server",
        text: `Update ${q(session.name)} from ${session.version} to ${u.latest}? The server downloads it from GitHub, checks it and restarts into it: it doesn't answer for a few seconds. VPN connections are not affected.`,
        ok: "Update",
      },
      `Updating vpn-server to ${u.latest}…`,
      () => api.updateServer(),
    );

  return (
    <Card>
      <ListItem
        icon="newReleases"
        headline={`vpn-server ${session.version}`}
        supporting={status}
        tags={u.available ? ["Update available"] : []}
      />
      {u.updating && <LinearProgress label={`Installing ${u.updating}`} />}
      {u.unsupported ? (
        <Hint>{u.unsupported}</Hint>
      ) : (
        <>
          {u.error && <div className="form-error">{u.error}</div>}
          <SwitchItem
            text="Update automatically"
            supporting="Look for a new release every hour and install it right away; the server restarts for a few seconds"
            checked={u.auto}
            onChange={(auto) =>
              void run(auto ? "Turning automatic updates on…" : "Turning automatic updates off…", () =>
                api.setAutoUpdate(auto),
              )
            }
          />
          <Actions>
            <Button
              icon="sync"
              disabled={busy || u.updating !== null}
              onClick={() => void run("Looking for a new version…", () => api.checkServerUpdate())}
            >
              Check for updates
            </Button>
            {u.available && u.latest && (
              <Button variant="filled" icon="download" disabled={busy || u.updating !== null} onClick={update}>
                {`Update to ${u.latest}`}
              </Button>
            )}
          </Actions>
        </>
      )}
    </Card>
  );
}

/** Update a vpn-server too old to update itself: replace its binary over SSH. */
function UpdateOverSsh({ active, onDone }: { active: boolean; onDone: () => void }) {
  const { busy, confirmRun, view } = useApp();
  const session = view.session;
  const current = view.remotes.find((r) => r.active);
  const local = session?.nodes.find((n) => n.local) ?? null;
  const [form, set, patch] = useForm<DeployForm>(DEPLOY_DEFAULTS);

  // Most likely where its own node's links, or this login, point.
  const suggested = local?.connection?.publicHost ?? urlHost(current?.url ?? "");
  useEffect(() => {
    if (active && form.host === "" && suggested !== "") patch({ host: suggested });
  }, [active, form.host, suggested, patch]);

  if (!session || !current) return null;
  const host = form.host.trim().replace(/^\[|\]$/g, "");
  const target = form.source === "release" ? form.version : "the binary at that URL";

  const update = () => {
    const submitted = { ...form };
    confirmRun(
      {
        title: "Update vpn-server",
        text: `Replace vpn-server ${session.version} on ${host} with ${target} and restart its service? Its keys and everything it keeps stay; it doesn't answer for a few seconds.`,
        ok: "Update",
      },
      `Updating vpn-server on ${host}…`,
      () => api.updateOverSsh(submitted),
      { onDone },
    );
  };

  return (
    <Form>
      <FormSection
        title="Machine"
        supporting={`The machine ${q(session.name)} runs on, set up by this app (the vpn-server systemd service). The login is used for this only and not saved.`}
      >
        <SshFields form={form} set={set} port={form.sshPort} setPort={(v) => set("sshPort", v)} />
      </FormSection>
      <ServerSection form={form} set={set} active={active} upgrade />
      <Actions>
        <Button variant="filled" disabled={busy || host === "" || !sourceReady(form)} onClick={update}>
          Update vpn-server
        </Button>
      </Actions>
    </Form>
  );
}

type SubPage = "login" | "create" | "move" | "update";

const subPageOf = (state: unknown): SubPage | null => {
  const sub = (state as { workspace?: unknown } | null)?.workspace;
  return sub === "login" || sub === "create" || sub === "move" || sub === "update" ? sub : null;
};

/** Whether `sub` can be open: logging in and creating need no open server, moving and updating an admin's. */
const subPageAllowed = (sub: SubPage, session: { admin: boolean; moving: boolean; movedTo: string | null } | null) =>
  sub === "move"
    ? session !== null && session.admin && !session.moving
    : sub === "update"
      ? session !== null && session.admin && session.movedTo === null
      : session === null;

/**
 * The open sub-page, kept in the history so the system back button (Android) and back gestures
 * return to the Workspace page. While `locked` (a setup or login is running), going back is
 * undone: the page stays, and its history entry is put back.
 */
function useSubPage(locked: boolean): [SubPage | null, (sub: SubPage) => void, () => void] {
  const [sub, setSub] = useState<SubPage | null>(() => subPageOf(window.history.state));
  const current = useRef({ sub, locked });
  current.current = { sub, locked };
  useEffect(() => {
    const onPop = (e: PopStateEvent) => {
      const { sub: open, locked: stay } = current.current;
      if (stay && open !== null) {
        window.history.pushState({ workspace: open }, "");
        return;
      }
      setSub(subPageOf(e.state));
    };
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);
  const open = useCallback((next: SubPage) => {
    window.history.pushState({ workspace: next }, "");
    setSub(next);
  }, []);
  // Closed right away, so it is never left twice before the history catches up.
  const back = useCallback(() => {
    setSub(null);
    window.history.back();
  }, []);
  return [sub, open, back];
}

export function WorkspacePage({ hidden }: { hidden: boolean }) {
  const { view, run, busy, confirmRun, setView } = useApp();
  const session = view.session;
  const [sub, openSub, back] = useSubPage(busy);

  // Logging in or creating a server leaves its page; so do logging out or a move elsewhere.
  useEffect(() => {
    if (sub && !subPageAllowed(sub, session)) back();
  }, [session, sub, back]);

  const remove = (id: string, name: string, url: string) =>
    confirmRun(
      {
        title: "Remove login",
        text: `Remove the login ${q(name)} (${url}) from this app, with its key? Nothing changes on the server.`,
        ok: "Remove",
      },
      "Removing the login…",
      () => api.removeRemote(id),
    );

  const cancelMove = () =>
    confirmRun(
      {
        title: "Cancel the move",
        text: "Let this server manage everything again? Do this only if no other server took it over: two servers managing the same nodes get in each other's way.",
        ok: "Cancel the move",
      },
      "Cancelling the move…",
      () => api.cancelMigration(),
    );

  const inSub = sub !== null && subPageAllowed(sub, session);
  return (
    <>
      <Page title="Workspace" hidden={hidden || inSub}>
        {session ? <ConnectPanel /> : <TunnelCard />}
        {view.remotes.map((r) => (
          <Card key={r.id} selected={r.active}>
            <ListItem headline={r.name} supporting={r.url} tags={r.active ? ["Open"] : []} />
            {r.active && session?.movedTo && (
              <Hint>
                This server has moved to {session.movedTo}. It only shows what it had then and changes nothing. Your
                key works there: open it at the new address.
              </Hint>
            )}
            {r.active && session?.moving && !session.movedTo && (
              <Hint>
                This server is being moved to another machine and changes nothing meanwhile.
                {session.admin && " If the move didn't finish, cancel it to manage everything here again."}
              </Hint>
            )}
            <Actions>
              {r.active && (
                <Button disabled={busy} onClick={() => void api.logOut().then(setView)}>
                  Log out
                </Button>
              )}
              {r.active && session?.admin && !session.moving && (
                <Button disabled={busy} onClick={() => openSub("move")}>
                  Move to another machine
                </Button>
              )}
              {r.active && session?.admin && session.moving && !session.movedTo && (
                <Button disabled={busy} onClick={cancelMove}>
                  Cancel the move
                </Button>
              )}
              {r.active && session?.movedTo && (
                <Button
                  variant="filled"
                  disabled={busy}
                  onClick={() => void run(`Opening ${session.movedTo}…`, () => api.followMove(), { enter: true })}
                >
                  Open at new address
                </Button>
              )}
              <Button destructive onClick={() => remove(r.id, r.name, r.url)}>
                Remove
              </Button>
              <Button
                variant="filled"
                disabled={busy}
                onClick={() => void run(`Logging in to ${r.url}…`, () => api.openRemote(r.id), { enter: true })}
              >
                {r.active ? "Reload" : "Open"}
              </Button>
            </Actions>
          </Card>
        ))}
        <ServerVersionCard onUpdateOverSsh={() => openSub("update")} />
        {!session && (
          <Card roomy>
            <SectionTitle>Add a server</SectionTitle>
            <Hint>Log in to a vpn-server you already run, or set up a new one: on a machine you have, over SSH, or on a new Oracle Cloud server.</Hint>
            <Actions start>
              <Button variant="tonal" disabled={busy} onClick={() => openSub("login")}>
                Log in to a server
              </Button>
              <Button variant="filled" disabled={busy} onClick={() => openSub("create")}>
                Create a new server
              </Button>
            </Actions>
          </Card>
        )}
      </Page>
      {/* Both stay mounted, so going back keeps what was typed. */}
      <Page title="Log in to a server" hidden={hidden || !inSub || sub !== "login"} onBack={back} backDisabled={busy}>
        <LoginForm />
      </Page>
      <Page
        title="Create a new server"
        hidden={hidden || !inSub || sub !== "create"}
        onBack={back}
        backDisabled={busy}
      >
        <CreateServer active={!hidden && inSub && sub === "create"} />
      </Page>
      <Page
        title="Move to another machine"
        hidden={hidden || !inSub || sub !== "move"}
        onBack={back}
        backDisabled={busy}
      >
        <MoveServer active={!hidden && inSub && sub === "move"} onMoved={back} />
      </Page>
      <Page
        title="Update vpn-server"
        hidden={hidden || !inSub || sub !== "update"}
        onBack={back}
        backDisabled={busy}
      >
        <UpdateOverSsh active={!hidden && inSub && sub === "update"} onDone={back} />
      </Page>
    </>
  );
}
