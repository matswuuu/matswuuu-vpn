// vpn-server accounts (admins only).
import { useState } from "react";
import { useNewKey } from "../actions";
import {
  api,
  type AccountItem,
  type AddUserForm,
  type NodeItem,
  type ProtocolItem,
  type SessionView,
} from "../api";
import { q, useApp, useSession } from "../context";
import { useForm } from "../hooks";
import {
  Action,
  Actions,
  Card,
  Dialog,
  Divider,
  ExtendedFab,
  Icon,
  ListItem,
  OverflowMenu,
  Page,
  SectionTitle,
  Select,
  SwitchItem,
  TextField,
  useLayout,
} from "../m3/components";
import { useT } from "../i18n";
import { protocolIcon } from "../m3/icons";
import { AccessList } from "./AccessList";

type Advanced = Required<Omit<AddUserForm, "node" | "protocol" | "account">>;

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

/** Adds a subscription of `account` on `protocol` of `node`, with optional advanced options. */
function AddSubscriptionDialog({
  account,
  node,
  protocol,
  onClose,
}: {
  account: AccountItem;
  node: NodeItem;
  protocol: ProtocolItem;
  onClose: () => void;
}) {
  const t = useT();
  const { run, busy, show } = useApp();
  const [advanced, setAdvanced] = useState(false);
  // Kept while "More options" is off, so they survive hiding it.
  const [opts, set] = useForm(NO_OPTIONS);

  const add = async () => {
    const form: AddUserForm = {
      node: node.id,
      protocol: protocol.id,
      account: account.id,
      // Each backend only reads its own options.
      ...(advanced ? { ...opts, level: protocol.xray ? opts.level : "" } : {}),
    };
    const r = await run(t("accounts.addUser.busy", { node: node.name }), () => api.addUser(form));
    if (r.ok) {
      onClose();
      show(r.value);
    }
  };

  return (
    <Dialog
      title={t("accounts.addUser.title")}
      fullScreenWhenCompact
      confirmText={t("accounts.addUser.button")}
      confirmDisabled={busy}
      onConfirm={add}
      onDismiss={onClose}
    >
      <ListItem icon={protocolIcon(protocol)} avatar="secondary" headline={protocol.label} supporting={node.name} />
      <SwitchItem text={t("accounts.addUser.moreOptions")} checked={advanced} onChange={setAdvanced} />
      {advanced && protocol.amneziawg && (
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
      {advanced && protocol.naiveproxy && (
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
      {advanced && !protocol.amneziawg && !protocol.naiveproxy && (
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
          {protocol.xray && (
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
    </Dialog>
  );
}

/** What an account may use: its nodes, their protocols and its subscriptions there. */
function AccountPanel({ account, session }: { account: AccountItem; session: SessionView }) {
  const t = useT();
  const [adding, setAdding] = useState<{ node: NodeItem; protocol: ProtocolItem } | null>(null);
  const access = session.nodes.filter((n) => account.admin || account.nodes.includes(n.id));
  const subscriptions = session.users.filter((u) => u.account === account.id);
  return (
    <div className="stack">
      <div className="stack tight">
        <SectionTitle>{t("accounts.access")}</SectionTitle>
        <AccessList
          nodes={access}
          users={subscriptions}
          accountId={account.id}
          accountName={account.name}
          empty={t("accounts.noNodes")}
          onAdd={(node, protocol) => setAdding({ node, protocol })}
        />
      </div>
      {adding && (
        <AddSubscriptionDialog
          key={`${adding.node.id}/${adding.protocol.id}`}
          account={account}
          node={adding.node}
          protocol={adding.protocol}
          onClose={() => setAdding(null)}
        />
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
          a.subscriptions > 0
            ? t("accounts.deleteTextUsers", { name: q(a.name), count: a.subscriptions })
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
              <Action narrow={narrow} icon="edit" disabled={busy} onClick={() => editAccount(a)}>
                {t("common.edit")}
              </Action>
              <OverflowMenu
                items={[
                  { label: t("accounts.newKey"), icon: "key", disabled: busy, onClick: () => newKey(a, a.me) },
                  { label: t("accounts.resetUsage"), icon: "sync", disabled: busy, onClick: () => resetUsage(a) },
                  { label: t("common.delete"), icon: "delete", destructive: true, disabled: busy || a.me, onClick: () => remove(a) },
                ]}
              />
            </Actions>
            {open && <Divider />}
            {open && <AccountPanel account={a} session={session} />}
          </Card>
        );
      })}
    </Page>
  );
}
