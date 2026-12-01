import { useEffect, useState } from "react";
import { api, type CloudServerItem, type NodeItem, type ProviderItem } from "../api";
import { q, useApp, useSession } from "../context";
import { FirewallEditor } from "../dialogs/FirewallEditor";
import {
  Action,
  Actions,
  Button,
  Card,
  Dialog,
  Divider,
  EmptyState,
  ExtendedFab,
  Hint,
  ListItem,
  Page,
  SectionTitle,
  SegmentedButton,
  useLayout,
} from "../m3/components";
import { ConnectorPanel, useConnectorState } from "./ConnectorPanel";
import { InstallPanel, useInstallState } from "./InstallPanel";
import { TunnelCard } from "./TunnelCard";

type Tool = "none" | "install" | "connector";

/** How often cloud servers that are starting or being deleted are looked at again. */
const CLOUD_POLL_MS = 10_000;

/** Reload quietly while a cloud server changes by itself, as long as the page shows. */
function useCloudPolling(active: boolean) {
  const { setView, busy } = useApp();
  useEffect(() => {
    if (!active || busy) return;
    const timer = window.setInterval(() => {
      api.refresh().then(setView, () => {});
    }, CLOUD_POLL_MS);
    return () => window.clearInterval(timer);
  }, [active, busy, setView]);
}

/** Delete a cloud server at its provider, or only forget it here. */
function CloudDeleteDialog({ server, onClose }: { server: CloudServerItem; onClose: () => void }) {
  const { run } = useApp();
  const go = (forget: boolean) => {
    onClose();
    void run(forget ? `Forgetting ${server.name}…` : `Deleting ${server.name}…`, () =>
      api.deleteCloudServer(server.id, forget),
    );
  };
  if (server.local) {
    return (
      <Dialog title="Forget cloud server" confirmText="Forget" onConfirm={() => go(true)} onDismiss={onClose}>
        <Hint>
          {`${server.name} is the machine this vpn-server runs on, which can't delete itself. Forgetting it here keeps it running and keeps its node, but its firewall can't be changed from the app anymore. To get rid of it, terminate it in the ${server.providerKind} console.`}
        </Hint>
      </Dialog>
    );
  }
  return (
    <Dialog title="Delete cloud server" confirmText="Delete server" onConfirm={() => go(false)} onDismiss={onClose}>
      <Hint>
        {`Terminate ${q(server.name)} at ${server.providerKind}, with its disk and firewall? Its node and the VPN users on it are forgotten here at once. This can't be undone.`}
      </Hint>
      {!server.deleting && (
        <>
          <Hint>Or only forget it here, and leave it running at the provider.</Hint>
          <Actions start>
            <Button variant="outlined" onClick={() => go(true)}>
              Only forget it
            </Button>
          </Actions>
        </>
      )}
    </Dialog>
  );
}

function CloudAccounts({ providers }: { providers: ProviderItem[] }) {
  const { editProvider, confirmRun } = useApp();
  const remove = (p: ProviderItem) =>
    confirmRun(
      {
        title: "Delete cloud account",
        text: `Delete the cloud account ${q(p.name)} from the vpn-server, with its API key? Nothing changes at the provider.`,
        ok: "Delete",
      },
      `Deleting ${p.name}…`,
      () => api.deleteProvider(p.id),
    );
  return (
    <Card roomy>
      <SectionTitle>Cloud accounts</SectionTitle>
      <Hint>
        With an account the vpn-server rents new servers and adds them as nodes: Add node → New cloud server.
      </Hint>
      {providers.map((p) => (
        <ListItem key={p.id} icon="cloud" avatar="secondary" headline={p.name} supporting={p.subtitle}>
          <Button icon="edit" onClick={() => editProvider(p)}>
            Edit
          </Button>
          {p.servers === 0 && (
            <Button icon="delete" destructive onClick={() => remove(p)}>
              Delete
            </Button>
          )}
        </ListItem>
      ))}
      <Actions start>
        <Button variant="tonal" icon="add" onClick={() => editProvider(null)}>
          Add Oracle Cloud account
        </Button>
      </Actions>
    </Card>
  );
}

export function NodesPage({ hidden }: { hidden: boolean }) {
  const session = useSession();
  const { run, confirmRun, attempt, setView, busy, editNode } = useApp();
  const { narrow } = useLayout();
  // The node a tool is open on: installs and connectors act on it.
  const [current, setCurrent] = useState<string | null>(null);
  const [tool, setTool] = useState<Tool>("none");
  const [firewall, setFirewall] = useState<CloudServerItem | null>(null);
  const [deleting, setDeleting] = useState<CloudServerItem | null>(null);
  // Kept here so the forms survive switching nodes and pages.
  const install = useInstallState();
  const connector = useConnectorState();
  const cloud = session?.cloud ?? null;
  useCloudPolling(!hidden && (cloud?.servers.some((s) => s.busy) ?? false));
  if (!session) return <Page title="Nodes" hidden={hidden} />;

  const cloudOf = (node: NodeItem) => cloud?.servers.find((s) => s.id === node.cloud) ?? null;
  // Cloud servers that are no node (yet): starting, failed, being deleted.
  const pending = (cloud?.servers ?? []).filter((s) => !session.nodes.some((n) => n.id === s.node));

  const remove = (node: NodeItem) => {
    const server = cloudOf(node);
    if (server) {
      setDeleting(server);
      return;
    }
    confirmRun(
      {
        title: "Delete node",
        text: `Forget the node ${q(node.name)} on the vpn-server? Nothing changes on the node itself.${
          node.users > 0
            ? ` Its ${node.users} user(s) are forgotten too, but keep working until removed from the node.`
            : ""
        }`,
        ok: "Delete",
      },
      `Deleting node ${node.name}…`,
      () => api.deleteNode(node.id),
    );
  };

  const tools: Tool[] = ["install", "connector"];
  return (
    <Page
      title="Nodes"
      hidden={hidden}
      fab={
        <ExtendedFab icon="add" onClick={() => editNode(null)}>
          Add node
        </ExtendedFab>
      }
    >
      <TunnelCard />
      {session.nodes.length === 0 && pending.length === 0 && (
        <Card>
          <EmptyState icon="dns">
            {cloud
              ? "No nodes yet. Add a machine you have with its address and an SSH key or password, or rent a new cloud server."
              : "No nodes yet. Add one with its address and an SSH key or password; the vpn-server connects to it."}
          </EmptyState>
        </Card>
      )}
      {pending.map((s) => (
        <Card key={s.id} roomy>
          <ListItem
            icon="cloud"
            avatar={s.failed ? "tertiary" : "secondary"}
            headline={s.name}
            supporting={s.subtitle}
            tags={[s.status]}
          />
          {s.busy && !s.deleting && (
            <Hint>It becomes a node once it is set up; this page looks again every few seconds.</Hint>
          )}
          <Actions>
            <Action narrow={narrow} icon="sync" onClick={() => void attempt(api.refresh).then((r) => r.ok && setView(r.value))}>
              Reload
            </Action>
            <Action narrow={narrow} icon="delete" destructive onClick={() => setDeleting(s)}>
              {s.deleting ? "Forget" : "Delete"}
            </Action>
          </Actions>
        </Card>
      ))}
      {session.nodes.map((node) => {
        const isCurrent = node.id === current;
        const open = isCurrent && tool !== "none";
        const server = cloudOf(node);
        const tags = [...(node.local ? ["This server"] : []), ...(server ? [server.providerKind] : [])];
        return (
          <Card key={node.id} roomy>
            <ListItem icon="dns" headline={node.name} supporting={node.subtitle} tags={tags} />
            <Actions>
              <Action
                narrow={narrow}
                icon="networkCheck"
                label="Check connection"
                onClick={() => void run(`Connecting to ${node.name}…`, () => api.checkNode(node.id))}
              >
                Check
              </Action>
              {server && (
                <Action narrow={narrow} icon="settingsEthernet" onClick={() => setFirewall(server)}>
                  Firewall
                </Action>
              )}
              <Action narrow={narrow} icon="edit" onClick={() => editNode(node)}>
                Edit
              </Action>
              <Action narrow={narrow} icon="delete" destructive onClick={() => remove(node)}>
                Delete
              </Action>
            </Actions>
            <SegmentedButton
              label={`Tools for ${node.name}`}
              options={narrow ? ["Install", "Connect"] : ["Install protocol", "Add connector"]}
              selected={isCurrent ? tools.indexOf(tool) : -1}
              onSelect={(i) => {
                const t = tools[i]!;
                if (isCurrent && tool === t) setTool("none");
                else {
                  setCurrent(node.id);
                  setTool(t);
                }
              }}
            />
            {open && <Divider />}
            {open && tool === "install" && <InstallPanel node={node} state={install} disabled={busy} />}
            {open && tool === "connector" && (
              <ConnectorPanel node={node} nodes={session.nodes} state={connector} disabled={busy} />
            )}
          </Card>
        );
      })}
      {cloud && <CloudAccounts providers={cloud.providers} />}
      {firewall && <FirewallEditor server={firewall} onClose={() => setFirewall(null)} />}
      {deleting && <CloudDeleteDialog server={deleting} onClose={() => setDeleting(null)} />}
    </Page>
  );
}
