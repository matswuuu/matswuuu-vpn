// The logged-in account's own subscriptions (accounts that aren't admins).
import { useNewKey, useNewSubscriptionUrl } from "../actions";
import { api } from "../api";
import { useApp, useSession } from "../context";
import { CopyArea } from "../dialogs/ResultDialog";
import { NodeProtocolSelect, useNodeProtocol } from "../forms";
import { Actions, Button, Card, EmptyState, ListItem, Page, SectionTitle, useLayout } from "../m3/components";
import { useT } from "../i18n";
import { UserList } from "./UserList";
import { TunnelCard } from "./TunnelCard";

export function SubscriptionsPage({ hidden }: { hidden: boolean }) {
  const t = useT();
  const session = useSession();
  const { run, busy, show, showFrom } = useApp();
  const newKey = useNewKey();
  const newSubscriptionUrl = useNewSubscriptionUrl();
  const { narrow } = useLayout();
  // The server lists only the nodes this account may use.
  const nodes = session?.nodes ?? [];
  const picked = useNodeProtocol(nodes);
  const { node, protocol } = picked;
  if (!session) return <Page title={t("accounts.subs.title")} hidden={hidden} />;

  const me = { id: session.accountId, name: session.accountName };
  const mine = session.users.filter((u) => u.account === session.accountId);

  const subscribe = async () => {
    if (!node || !protocol) return;
    const r = await run(t("accounts.subs.busy", { node: node.name, protocol: protocol.label }), () =>
      api.subscribe(node.id, protocol.id),
    );
    if (r.ok) show(r.value);
  };

  return (
    <Page title={t("accounts.subs.title")} hidden={hidden}>
      <TunnelCard />
      <Card kind="filled">
        <SectionTitle>{t("accounts.subs.yourUrl")}</SectionTitle>
        <CopyArea label={t("accounts.subs.url")} text={session.subscriptionUrl} rows={2} />
        <ListItem
          icon="group"
          headline={t("accounts.subs.traffic")}
          supporting={session.traffic}
          tags={session.limited ? [t("accounts.subs.limitReached")] : []}
        />
        <Actions start>
          <Button variant="tonal" icon="qrCode" onClick={() => showFrom(() => api.subscription(me.id))}>
            {t("accounts.subs.qrCode")}
          </Button>
          <Button variant="outlined" icon="sync" disabled={busy} onClick={() => newSubscriptionUrl(me)}>
            {narrow ? t("accounts.subs.newUrlShort") : t("accounts.subs.newUrl")}
          </Button>
          <Button variant="outlined" icon="key" disabled={busy} onClick={() => newKey(me, true)}>
            {narrow ? t("accounts.subs.newKeyShort") : t("accounts.subs.newKey")}
          </Button>
        </Actions>
      </Card>

      <Card roomy>
        <SectionTitle>{t("accounts.subs.subscribe")}</SectionTitle>
        {nodes.length === 0 ? (
          <EmptyState icon="dns">{t("accounts.subs.noAccess")}</EmptyState>
        ) : (
          <>
            <NodeProtocolSelect nodes={nodes} {...picked} empty={t("accounts.subs.nothingInstalled")} />
            <Actions>
              <Button variant="filled" icon="add" disabled={busy || !protocol} onClick={subscribe}>
                {t("accounts.subs.subscribe")}
              </Button>
            </Actions>
          </>
        )}
      </Card>

      <Card>
        <SectionTitle>{t("accounts.subs.yours")}</SectionTitle>
        <UserList users={mine} empty={t("accounts.subs.none")} icon="rss" />
      </Card>
    </Page>
  );
}
