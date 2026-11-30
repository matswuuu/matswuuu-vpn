// Open a vpn-server, which keeps the nodes, their users and the accounts: log in with a key,
// or set up a new one on a machine over SSH.
import { useState } from "react";
import { api, type DeployForm } from "../api";
import { q, useApp } from "../context";
import { SshFields } from "../forms";
import { useForm } from "../hooks";
import { Actions, Button, Card, ListItem, Page, SectionTitle, SwitchItem, TextField } from "../m3/components";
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
  binary: "",
  port: "8443",
  admin: "admin",
  addNode: true,
};

function LoginCard() {
  const { run, busy } = useApp();
  const [url, setUrl] = useState("");
  const [key, setKey] = useState("");
  const canLogIn = !busy && url.trim() !== "" && key.trim() !== "";
  const logIn = () => {
    if (!canLogIn) return;
    const k = key;
    setKey("");
    void run(`Logging in to ${url.trim()}…`, () => api.login(url, k), { enter: true });
  };
  return (
    <Card roomy>
      <SectionTitle>Log in to a server</SectionTitle>
      <TextField label="Server URL" type="url" inputMode="url" value={url} onChange={setUrl} placeholder="https://203.0.113.10:8443" />
      <TextField label="API key" type="password" value={key} onChange={setKey} placeholder="vpns_..." onEnter={logIn} />
      <Actions>
        <Button variant="filled" icon="login" disabled={!canLogIn} onClick={logIn}>
          Log in
        </Button>
      </Actions>
    </Card>
  );
}

function DeployCard() {
  const { busy, confirmRun, attempt } = useApp();
  const [form, set] = useForm(DEPLOY_DEFAULTS);

  const deploy = async () => {
    const checked = await attempt(() => api.checkDeploy(form));
    if (!checked.ok) return;
    const plan = checked.value;
    const name = form.host.trim().replace(/^\[|\]$/g, "");
    const submitted = { ...form };
    confirmRun(
      {
        title: "Create server",
        text: `Install vpn-server on ${plan.user}@${plan.endpoint} as a systemd service listening on port ${plan.port}, and issue a new key for its admin account ${q(plan.admin)}? If vpn-server runs there already, it is updated and keeps its data.`,
        ok: "Create",
      },
      `Setting up vpn-server on ${name}…`,
      () => api.deploy(submitted),
      { enter: true },
    );
  };

  return (
    <Card roomy>
      <SectionTitle>Create a new server</SectionTitle>
      <SshFields form={form} set={set} port={form.sshPort} setPort={(v) => set("sshPort", v)} />
      <TextField
        label="vpn-server binary"
        value={form.binary}
        onChange={(v) => set("binary", v)}
        placeholder="https://example.com/vpn-server-{arch}"
      />
      <div className="row split">
        <TextField label="Port" inputMode="numeric" value={form.port} onChange={(v) => set("port", v)} />
        <TextField label="Admin account" value={form.admin} onChange={(v) => set("admin", v)} />
      </div>
      <SwitchItem
        text="Manage this machine as a node"
        checked={form.addNode}
        onChange={(v) => set("addNode", v)}
      />
      <Actions>
        <Button
          variant="filled"
          icon="rocket"
          disabled={busy || form.host.trim() === "" || form.binary.trim() === ""}
          onClick={deploy}
        >
          Create server
        </Button>
      </Actions>
    </Card>
  );
}

export function WorkspacePage({ hidden }: { hidden: boolean }) {
  const { view, run, busy, confirmRun, setView } = useApp();
  const session = view.session;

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

  return (
    <Page title="Workspace" hidden={hidden}>
      {session ? <ConnectPanel /> : <TunnelCard />}
      {view.remotes.map((r) => (
        <Card key={r.id} selected={r.active}>
          <ListItem icon="cloud" headline={r.name} supporting={r.url} tags={r.active ? ["Open"] : []} />
          <Actions>
            {r.active && (
              <Button icon="logout" disabled={busy} onClick={() => void api.logOut().then(setView)}>
                Log out
              </Button>
            )}
            <Button icon="delete" destructive onClick={() => remove(r.id, r.name, r.url)}>
              Remove
            </Button>
            <Button
              variant="filled"
              icon={r.active ? "sync" : "login"}
              disabled={busy}
              onClick={() => void run(`Logging in to ${r.url}…`, () => api.openRemote(r.id), { enter: true })}
            >
              {r.active ? "Reload" : "Open"}
            </Button>
          </Actions>
        </Card>
      ))}
      {!session && <LoginCard />}
      {!session && <DeployCard />}
    </Page>
  );
}
