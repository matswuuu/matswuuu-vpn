// vpn-server accounts (admins only).
import { useState } from "react";
import { useNewKey } from "../actions";
import { api, type AccountItem, type AddUserForm, type NodeItem, type SessionView } from "../api";
import { q, useApp, useSession } from "../context";
import { NodeProtocolSelect, useNodeProtocol } from "../forms";
import { useForm } from "../hooks";
import {
  Action,
  Actions,
  Button,
  Card,
  Divider,
  EmptyState,
  ExtendedFab,
  Icon,
  ListItem,
  Page,
  SectionTitle,
  Select,
  SwitchItem,
  TextField,
  useLayout,
} from "../m3/components";
import { UserList } from "./UserList";
import { TunnelCard } from "./TunnelCard";

type Advanced = Required<Omit<AddUserForm, "node" | "protocol" | "account" | "user">>;

const NO_OPTIONS: Advanced = {
  inbound: "",
  flow: "auto",
  address: "",
  port: "",
  sni: "",
  fingerprint: "",
  shortId: "",
  level: "",
  remark: "",
  allowedIps: "",
  dns: "",
};

/** Adds a protocol user owned by `account` on a node it may use. */
function AddUserPanel({ account, nodes }: { account: AccountItem; nodes: NodeItem[] }) {
  const { run, busy, show } = useApp();
  const picked = useNodeProtocol(nodes);
  const { node, protocol } = picked;
  const [user, setUser] = useState("");
  const [advanced, setAdvanced] = useState(false);
  // Kept while "More options" is off, so they survive hiding it.
  const [opts, set] = useForm(NO_OPTIONS);

  const add = async () => {
    if (!node || !protocol) return;
    const form: AddUserForm = {
      node: node.id,
      protocol: protocol.id,
      account: account.id,
      user,
      // Each backend only reads its own options.
      ...(advanced ? { ...opts, level: protocol.xray ? opts.level : "" } : {}),
    };
    const r = await run(`Adding a user on ${node.name}…`, () => api.addUser(form));
    if (r.ok) show(r.value);
  };

  return (
    <div className="stack">
      <SectionTitle>Add user</SectionTitle>
      <NodeProtocolSelect
        nodes={nodes}
        {...picked}
        empty="Nothing is installed on this node yet: click the node on the Network page to install a protocol."
      />
      <TextField
        label="User name"
        value={user}
        onChange={setUser}
        placeholder={account.name}
      />
      <SwitchItem text="More options" checked={advanced} onChange={setAdvanced} />
      {advanced && protocol?.amneziawg && (
        <div className="stack">
          <TextField
            label="Endpoint address"
            value={opts.address}
            onChange={(v) => set("address", v)}
          />
          <TextField
            label="Endpoint port"
            inputMode="numeric"
            value={opts.port}
            onChange={(v) => set("port", v)}
          />
          <TextField
            label="Allowed IPs"
            value={opts.allowedIps}
            onChange={(v) => set("allowedIps", v)}
            placeholder="0.0.0.0/0, ::/0"
          />
          <TextField
            label="DNS"
            value={opts.dns}
            onChange={(v) => set("dns", v)}
          />
        </div>
      )}
      {advanced && !protocol?.amneziawg && (
        <div className="stack">
          <TextField
            label="Inbound tag"
            value={opts.inbound}
            onChange={(v) => set("inbound", v)}
          />
          <Select
            label="Flow"
            value={opts.flow}
            options={["auto", "none", "vision"]}
            onChange={(v) => set("flow", v)}
          />
          <TextField
            label="Address in link"
            value={opts.address}
            onChange={(v) => set("address", v)}
          />
          <TextField
            label="Port in link"
            inputMode="numeric"
            value={opts.port}
            onChange={(v) => set("port", v)}
          />
          <TextField label="SNI" value={opts.sni} onChange={(v) => set("sni", v)} />
          <TextField
            label="uTLS fingerprint"
            value={opts.fingerprint}
            onChange={(v) => set("fingerprint", v)}
            placeholder="chrome"
          />
          <TextField label="REALITY short id" value={opts.shortId} onChange={(v) => set("shortId", v)} />
          {protocol?.xray && (
            <TextField
              label="User level (xray)"
              inputMode="numeric"
              value={opts.level}
              onChange={(v) => set("level", v)}
              placeholder="0"
            />
          )}
          <TextField
            label="Remark"
            value={opts.remark}
            onChange={(v) => set("remark", v)}
          />
        </div>
      )}
      <Actions>
        <Button variant="filled" icon="add" disabled={busy || !protocol} onClick={add}>
          Add user
        </Button>
      </Actions>
    </div>
  );
}

/** What an account may use, and its protocol users. */
function AccountPanel({ account, session }: { account: AccountItem; session: SessionView }) {
  const access = session.nodes.filter((n) => account.admin || account.nodes.includes(n.id));
  const users = session.users.filter((u) => u.account === account.id);
  return (
    <div className="stack">
      <div className="stack tight">
        <SectionTitle>Access</SectionTitle>
        {access.length === 0 && <EmptyState icon="dns">No nodes.</EmptyState>}
        {access.map((n) => (
          <ListItem key={n.id} icon="dns" avatar="secondary" headline={n.name} supporting={n.summary} />
        ))}
      </div>
      <Divider />
      <div className="stack tight">
        <SectionTitle>Users</SectionTitle>
        <UserList users={users} empty="None yet. Users added here are this account's subscriptions." />
      </div>
      {access.length > 0 && (
        <>
          <Divider />
          <AddUserPanel key={account.id} account={account} nodes={access} />
        </>
      )}
    </div>
  );
}

export function AccountsPage({ hidden }: { hidden: boolean }) {
  const session = useSession();
  const { confirmRun, busy, editAccount, showFrom } = useApp();
  const newKey = useNewKey();
  const { narrow } = useLayout();
  const [expanded, setExpanded] = useState<string | null>(null);
  if (!session) return <Page title="Accounts" hidden={hidden} />;

  const remove = (a: AccountItem) =>
    confirmRun(
      {
        title: "Delete account",
        text: `Delete the account ${q(a.name)}? Its key and subscription URL stop working${
          a.users > 0 ? `, and its ${a.users} subscription(s) are removed from the nodes` : ""
        }.`,
        ok: "Delete",
      },
      `Deleting account ${a.name}…`,
      () => api.deleteAccount(a.id),
    );

  const ids = new Set(session.accounts.map((a) => a.id));
  const unowned = session.users.filter((u) => !u.account || !ids.has(u.account));

  return (
    <Page
      title="Accounts"
      hidden={hidden}
      fab={
        <ExtendedFab icon="add" disabled={busy} onClick={() => editAccount(null)}>
          New account
        </ExtendedFab>
      }
    >
      <TunnelCard />
      {session.accounts.map((a) => {
        const open = a.id === expanded;
        const tags = [...(a.admin ? ["Admin"] : []), ...(a.me ? ["You"] : [])];
        return (
          <Card key={a.id} roomy>
            <ListItem
              icon={a.admin ? "admin" : "person"}
              headline={a.name}
              supporting={a.subtitle}
              tags={tags}
              expanded={open}
              onClick={() => setExpanded(open ? null : a.id)}
            >
              <Icon name={open ? "expandLess" : "expandMore"} />
            </ListItem>
            <Actions>
              <Action narrow={narrow} icon="qrCode" onClick={() => showFrom(() => api.subscription(a.id))}>
                Subscription
              </Action>
              <Action narrow={narrow} icon="key" disabled={busy} onClick={() => newKey(a, a.me)}>
                New key
              </Action>
              <Action narrow={narrow} icon="edit" disabled={busy} onClick={() => editAccount(a)}>
                Edit
              </Action>
              <Action narrow={narrow} icon="delete" destructive disabled={busy || a.me} onClick={() => remove(a)}>
                Delete
              </Action>
            </Actions>
            {open && <Divider />}
            {open && <AccountPanel account={a} session={session} />}
          </Card>
        );
      })}
      {unowned.length > 0 && (
        <Card kind="filled">
          <SectionTitle>Users without an account</SectionTitle>
          <UserList users={unowned} />
        </Card>
      )}
    </Page>
  );
}
