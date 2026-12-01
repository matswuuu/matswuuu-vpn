// Open a vpn-server, which keeps the nodes, their users and the accounts: log in with a key,
// or set up a new one on a machine over SSH. Each has its own page, under the Workspace page.
import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import {
  api,
  errorText,
  type BinarySource,
  type CloudDeployForm,
  type DeployForm,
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

/** The vpn-server section of a setup form: where it comes from, its port, and `children`. */
function ServerSection<F extends ServerSourceForm>({
  form,
  set,
  active,
  children,
}: {
  form: F;
  set: FieldSetter<F>;
  active: boolean;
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
          {releases.state === "error" && (
            <Actions start>
              <Button variant="outlined" onClick={reloadReleases}>
                Retry
              </Button>
            </Actions>
          )}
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
      <TextField label="API port" inputMode="numeric" value={form.port} onChange={(v) => set("port", v)} />
      <SwitchItem
        text="Manage this machine as a node"
        supporting="Add it to Nodes, to install VPN protocols on it"
        checked={form.addNode}
        onChange={(v) => set("addNode", v)}
      />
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
          supporting="To rent more servers as nodes from the Nodes page, and to change this machine's firewall"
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

type SubPage = "login" | "create";

const subPageOf = (state: unknown): SubPage | null => {
  const sub = (state as { workspace?: unknown } | null)?.workspace;
  return sub === "login" || sub === "create" ? sub : null;
};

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

  // Logging in or creating a server leaves its page.
  useEffect(() => {
    if (session && sub) back();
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

  const inSub = !session && sub !== null;
  return (
    <>
      <Page title="Workspace" hidden={hidden || inSub}>
        {session ? <ConnectPanel /> : <TunnelCard />}
        {view.remotes.map((r) => (
          <Card key={r.id} selected={r.active}>
            <ListItem headline={r.name} supporting={r.url} tags={r.active ? ["Open"] : []} />
            <Actions>
              {r.active && (
                <Button disabled={busy} onClick={() => void api.logOut().then(setView)}>
                  Log out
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
    </>
  );
}
