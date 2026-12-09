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
import { useT } from "../i18n";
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
  const t = useT();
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
    const r = await run(t("accounts.addUser.busy", { node: node.name }), () => api.addUser(form));
    if (r.ok) show(r.value);
  };

  return (
    <div className="stack">
      <SectionTitle>{t("accounts.addUser.title")}</SectionTitle>
      <NodeProtocolSelect
        nodes={nodes}
        {...picked}
        empty={t("accounts.addUser.empty")}
      />
      <TextField
        label={t("accounts.addUser.userName")}
        value={user}
        onChange={setUser}
        placeholder={account.name}
      />
      <SwitchItem text={t("accounts.addUser.moreOptions")} checked={advanced} onChange={setAdvanced} />
      {advanced && protocol?.amneziawg && (
        <div className="stack">
          <TextField
            label={t("accounts.addUser.endpointAddress")}
            value={opts.address}
            onChange={(v) => set("address", v)}
          />
          <TextField
            label={t("accounts.addUser.endpointPort")}
            inputMode="numeric"
            value={opts.port}
            onChange={(v) => set("port", v)}
          />
          <TextField
            label={t("accounts.addUser.allowedIps")}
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
      {advanced && protocol?.naiveproxy && (
        <div className="stack">
          <TextField
            label={t("accounts.addUser.addressInLink")}
            value={opts.address}
            onChange={(v) => set("address", v)}
          />
          <TextField
            label={t("accounts.addUser.portInLink")}
            inputMode="numeric"
            value={opts.port}
            onChange={(v) => set("port", v)}
          />
          <TextField
            label={t("accounts.addUser.remark")}
            value={opts.remark}
            onChange={(v) => set("remark", v)}
          />
        </div>
      )}
      {advanced && !protocol?.amneziawg && !protocol?.naiveproxy && (
        <div className="stack">
          <TextField
            label={t("accounts.addUser.inbound")}
            value={opts.inbound}
            onChange={(v) => set("inbound", v)}
          />
          <Select
            label={t("accounts.addUser.flow")}
            value={opts.flow}
            options={["auto", "none", "vision"]}
            onChange={(v) => set("flow", v)}
          />
          <TextField
            label={t("accounts.addUser.addressInLink")}
            value={opts.address}
            onChange={(v) => set("address", v)}
          />
          <TextField
            label={t("accounts.addUser.portInLink")}
            inputMode="numeric"
            value={opts.port}
            onChange={(v) => set("port", v)}
          />
          <TextField label="SNI" value={opts.sni} onChange={(v) => set("sni", v)} />
          <TextField
            label={t("accounts.addUser.fingerprint")}
            value={opts.fingerprint}
            onChange={(v) => set("fingerprint", v)}
            placeholder="chrome"
          />
          <TextField label={t("accounts.addUser.shortId")} value={opts.shortId} onChange={(v) => set("shortId", v)} />
          {protocol?.xray && (
            <TextField
              label={t("accounts.addUser.level")}
              inputMode="numeric"
              value={opts.level}
              onChange={(v) => set("level", v)}
              placeholder="0"
            />
          )}
          <TextField
            label={t("accounts.addUser.remark")}
            value={opts.remark}
            onChange={(v) => set("remark", v)}
          />
        </div>
      )}
      <Actions>
        <Button variant="filled" icon="add" disabled={busy || !protocol} onClick={add}>
          {t("accounts.addUser.button")}
        </Button>
      </Actions>
    </div>
  );
}

/** What an account may use, and its protocol users. */
function AccountPanel({ account, session }: { account: AccountItem; session: SessionView }) {
  const t = useT();
  const access = session.nodes.filter((n) => account.admin || account.nodes.includes(n.id));
  const users = session.users.filter((u) => u.account === account.id);
  return (
    <div className="stack">
      <div className="stack tight">
        <SectionTitle>{t("accounts.access")}</SectionTitle>
        {access.length === 0 && <EmptyState icon="dns">{t("accounts.noNodes")}</EmptyState>}
        {access.map((n) => (
          <ListItem key={n.id} icon="dns" avatar="secondary" headline={n.name} supporting={n.summary} />
        ))}
      </div>
      <Divider />
      <div className="stack tight">
        <SectionTitle>{t("accounts.users")}</SectionTitle>
        <UserList users={users} empty={t("accounts.usersEmpty")} />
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
  const t = useT();
  const session = useSession();
  const { confirmRun, busy, editAccount, showFrom } = useApp();
  const newKey = useNewKey();
  const { narrow } = useLayout();
  const [expanded, setExpanded] = useState<string | null>(null);
  if (!session) return <Page title={t("accounts.title")} hidden={hidden} />;

  const remove = (a: AccountItem) =>
    confirmRun(
      {
        title: t("accounts.deleteTitle"),
        text:
          a.users > 0
            ? t("accounts.deleteTextUsers", { name: q(a.name), count: a.users })
            : t("accounts.deleteText", { name: q(a.name) }),
        ok: t("common.delete"),
      },
      t("accounts.deleteBusy", { name: a.name }),
      () => api.deleteAccount(a.id),
    );

  const resetUsage = (a: AccountItem) =>
    confirmRun(
      {
        title: t("accounts.resetUsageTitle"),
        text: t("accounts.resetUsageText", { name: q(a.name) }),
        ok: t("accounts.resetUsage"),
      },
      t("accounts.resettingUsage", { name: a.name }),
      () => api.resetAccountUsage(a.id),
    );

  const ids = new Set(session.accounts.map((a) => a.id));
  const unowned = session.users.filter((u) => !u.account || !ids.has(u.account));

  return (
    <Page
      title={t("accounts.title")}
      hidden={hidden}
      fab={
        <ExtendedFab icon="add" disabled={busy} onClick={() => editAccount(null)}>
          {t("accounts.newAccount")}
        </ExtendedFab>
      }
    >
      <TunnelCard />
      {session.accounts.map((a) => {
        const open = a.id === expanded;
        const tags = [...(a.admin ? [t("accounts.tagAdmin")] : []), ...(a.me ? [t("accounts.tagYou")] : [])];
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
                {t("accounts.subscription")}
              </Action>
              <Action narrow={narrow} icon="key" disabled={busy} onClick={() => newKey(a, a.me)}>
                {t("accounts.newKey")}
              </Action>
              <Action narrow={narrow} icon="sync" disabled={busy} onClick={() => resetUsage(a)}>
                {t("accounts.resetUsage")}
              </Action>
              <Action narrow={narrow} icon="edit" disabled={busy} onClick={() => editAccount(a)}>
                {t("common.edit")}
              </Action>
              <Action narrow={narrow} icon="delete" destructive disabled={busy || a.me} onClick={() => remove(a)}>
                {t("common.delete")}
              </Action>
            </Actions>
            {open && <Divider />}
            {open && <AccountPanel account={a} session={session} />}
          </Card>
        );
      })}
      {unowned.length > 0 && (
        <Card kind="filled">
          <SectionTitle>{t("accounts.unowned")}</SectionTitle>
          <UserList users={unowned} />
        </Card>
      )}
    </Page>
  );
}
