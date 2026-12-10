// The logged-in account's own access and subscriptions (accounts that aren't admins).
import { useNewKey, useNewSubscriptionUrl } from "../actions";
import { api, type NodeItem, type ProtocolItem } from "../api";
import { useApp, useSession } from "../context";
import { CopyArea } from "../dialogs/ResultDialog";
import { Actions, Button, Card, ListItem, Page, useLayout } from "../m3/components";
import { useT } from "../i18n";
import { AccessList } from "./AccessList";
import { ConnectionBanner } from "./Connection";

export function SubscriptionsPage({ hidden }: { hidden: boolean }) {
  const t = useT();
  const session = useSession();
  const { run, busy, show, showFrom } = useApp();
  const newKey = useNewKey();
  const newSubscriptionUrl = useNewSubscriptionUrl();
  const { narrow } = useLayout();
  if (!session) return <Page title={t("accounts.subs.title")} hidden={hidden} />;

  const me = { id: session.accountId, name: session.accountName };
  const mine = session.users.filter((u) => u.account === session.accountId);

  const subscribe = async (node: NodeItem, protocol: ProtocolItem) => {
    const r = await run(t("accounts.subs.busy", { node: node.name, protocol: protocol.label }), () =>
      api.subscribe(node.id, protocol.id),
    );
    if (r.ok) show(r.value);
  };

  return (
    <Page title={t("accounts.subs.title")} hidden={hidden}>
      <ConnectionBanner />
      <Card kind="filled">
        <h2 className="title-medium">{t("accounts.subs.yourUrl")}</h2>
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
        <h2 className="title-medium">{t("accounts.subs.access")}</h2>
        <AccessList
          nodes={session.nodes}
          users={mine}
          accountId={session.accountId}
          accountName={session.accountName}
          empty={t("accounts.subs.noAccess")}
          onAdd={subscribe}
        />
      </Card>
    </Page>
  );
}
