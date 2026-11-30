// The logged-in account's own subscriptions (accounts that aren't admins).
import { useNewKey, useNewSubscriptionUrl } from "../actions";
import { api } from "../api";
import { useApp, useSession } from "../context";
import { CopyArea } from "../dialogs/ResultDialog";
import { NodeProtocolSelect, useNodeProtocol } from "../forms";
import { Actions, Button, Card, EmptyState, Page, SectionTitle, useLayout } from "../m3/components";
import { UserList } from "./UserList";
import { TunnelCard } from "./TunnelCard";

export function SubscriptionsPage({ hidden }: { hidden: boolean }) {
  const session = useSession();
  const { run, busy, show, showFrom } = useApp();
  const newKey = useNewKey();
  const newSubscriptionUrl = useNewSubscriptionUrl();
  const { narrow } = useLayout();
  // The server lists only the nodes this account may use.
  const nodes = session?.nodes ?? [];
  const picked = useNodeProtocol(nodes);
  const { node, protocol } = picked;
  if (!session) return <Page title="Subscriptions" hidden={hidden} />;

  const me = { id: session.accountId, name: session.accountName };
  const mine = session.users.filter((u) => u.account === session.accountId);

  const subscribe = async () => {
    if (!node || !protocol) return;
    const r = await run(`Subscribing to ${node.name} · ${protocol.label}…`, () =>
      api.subscribe(node.id, protocol.id),
    );
    if (r.ok) show(r.value);
  };

  return (
    <Page title="Subscriptions" hidden={hidden}>
      <TunnelCard />
      <Card kind="filled">
        <SectionTitle>Your subscription URL</SectionTitle>
        <CopyArea label="URL" text={session.subscriptionUrl} rows={2} />
        <Actions start>
          <Button variant="tonal" icon="qrCode" onClick={() => showFrom(() => api.subscription(me.id))}>
            QR code
          </Button>
          <Button variant="outlined" icon="sync" disabled={busy} onClick={() => newSubscriptionUrl(me)}>
            {narrow ? "URL" : "New URL"}
          </Button>
          <Button variant="outlined" icon="key" disabled={busy} onClick={() => newKey(me, true)}>
            {narrow ? "Key" : "New API key"}
          </Button>
        </Actions>
      </Card>

      <Card roomy>
        <SectionTitle>Subscribe</SectionTitle>
        {nodes.length === 0 ? (
          <EmptyState icon="dns">You have no access to any node yet. Ask an admin of this server.</EmptyState>
        ) : (
          <>
            <NodeProtocolSelect nodes={nodes} {...picked} empty="Nothing is installed on this node yet." />
            <Actions>
              <Button variant="filled" icon="add" disabled={busy || !protocol} onClick={subscribe}>
                Subscribe
              </Button>
            </Actions>
          </>
        )}
      </Card>

      <Card>
        <SectionTitle>Your subscriptions</SectionTitle>
        <UserList users={mine} empty="None yet." icon="rss" />
      </Card>
    </Page>
  );
}
