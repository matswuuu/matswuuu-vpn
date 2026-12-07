// Managing nodes, opened from the network map: a node's menu, cloud servers being set up, and
// the cloud and DNS providers.
import { useEffect, useState } from "react";
import {
  api,
  type CloudServerItem,
  type DnsView,
  type NodeItem,
  type ProtocolConfig,
  type ProtocolItem,
  type ProviderItem,
} from "../api";
import { q, useApp, useSession } from "../context";
import { DnsRecordDialog } from "../dialogs/DnsRecordDialog";
import { FirewallEditor } from "../dialogs/FirewallEditor";
import { CopyArea } from "../dialogs/ResultDialog";
import { RoutingEditor } from "../dialogs/RoutingEditor";
import {
  Action,
  Actions,
  Button,
  Card,
  Dialog,
  Divider,
  Hint,
  IconButton,
  LinearProgress,
  ListItem,
  SectionTitle,
  useLayout,
} from "../m3/components";
import { InstallPanel, type useInstallState } from "./InstallPanel";

/** How often cloud servers that are starting or being deleted are looked at again. */
const CLOUD_POLL_MS = 10_000;

/** Reload quietly while a cloud server changes by itself, as long as the page shows. */
export function useCloudPolling(active: boolean) {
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
export function CloudDeleteDialog({ server, onClose }: { server: CloudServerItem; onClose: () => void }) {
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

/** A protocol picked to remove, with its node. */
interface Removing {
  node: NodeItem;
  protocol: ProtocolItem;
}

/** What a protocol row says under its name: a custom config file and its users. */
function protocolText(p: ProtocolItem): string {
  const users = p.users === 1 ? "1 user" : `${p.users} users`;
  return p.configPath ? `${p.configPath} · ${users}` : users;
}

/** Uninstall a protocol from its node, or only forget it here. */
function ProtocolRemoveDialog({
  removing: { node, protocol },
  connectors,
  onClose,
  onReport,
}: {
  removing: Removing;
  connectors: number;
  onClose: () => void;
  onReport: (title: string, text: string) => void;
}) {
  const { run } = useApp();
  const software = protocol.amneziawg ? "AmneziaWG" : (protocol.label.split("@")[0] ?? protocol.label);
  const what = protocol.amneziawg ? "interface" : protocol.xray ? "instance" : "service";
  const go = async (uninstall: boolean) => {
    onClose();
    if (!uninstall) {
      void run(`Forgetting ${protocol.label}…`, () => api.forgetProtocol(node.id, protocol.id));
      return;
    }
    const r = await run(`Uninstalling ${protocol.label} from ${node.name}…`, () =>
      api.uninstallProtocol(node.id, protocol.id),
    );
    if (r.ok) onReport(`${protocol.label} uninstalled from ${node.name}`, r.value);
  };
  const users =
    protocol.users === 0 ? "" : protocol.users === 1 ? " Its user loses access." : ` Its ${protocol.users} users lose access.`;
  return (
    <Dialog
      title={`Uninstall ${protocol.label}`}
      confirmText="Uninstall"
      onConfirm={() => void go(true)}
      onDismiss={onClose}
    >
      <Hint>
        {`Stop the ${protocol.label} ${what} on ${q(node.name)} and delete its config, with its users and connectors?${users} If nothing else on the node uses ${software}, ${software} itself is removed from the node too. This can't be undone.`}
      </Hint>
      {connectors > 0 && (
        <Hint>
          {`${connectors === 1 ? "A connector ends" : `${connectors} connectors end`} here. Protocols at the other end keep what the connector added to them until they are reinstalled.`}
        </Hint>
      )}
      <Hint>Or only forget it here, and leave it running on the node.</Hint>
      <Actions start>
        <Button variant="outlined" onClick={() => void go(false)}>
          Only forget it
        </Button>
      </Actions>
    </Dialog>
  );
}

/** A protocol's config file as it is on its node, secrets hidden. */
function ProtocolConfigDialog({ config, onClose }: { config: ProtocolConfig; onClose: () => void }) {
  const lines = config.text.split("\n").length;
  return (
    <Dialog title={config.title} dismissText="Close" fullScreenWhenCompact onDismiss={onClose}>
      <Hint>
        Read from the node just now. User ids and passwords, private and preshared keys, REALITY short ids, TLS
        keys and tokens read as &lt;hidden&gt;.
      </Hint>
      <CopyArea label={config.path} text={config.text} rows={Math.min(Math.max(lines, 8), 24)} />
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
        With an account the vpn-server rents new servers and adds them as nodes: Add node → New cloud server, on the Network page.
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

/** The vpn-server's DNS provider, which registers the nodes' DNS names: one per server. */
function DnsProvider({ dns }: { dns: DnsView }) {
  const { editDnsProvider, confirmRun } = useApp();
  const p = dns.provider;
  const remove = () =>
    confirmRun(
      {
        title: "Remove DNS provider",
        text: `Remove ${p?.label ?? "the DNS provider"} from the vpn-server, with its key? Nothing changes at the provider.`,
        ok: "Remove",
      },
      "Removing the DNS provider…",
      () => api.deleteDnsProvider(),
    );
  return (
    <Card roomy>
      <SectionTitle>DNS provider</SectionTitle>
      <Hint>
        With a DNS provider the vpn-server registers a DNS name for a node when you add it (or later, with DNS in its
        menu), and deletes it with the node.
      </Hint>
      {p ? (
        <ListItem icon="link" avatar="secondary" headline={p.label} supporting={p.subtitle}>
          <Button icon="edit" onClick={() => editDnsProvider()}>
            Edit
          </Button>
          {p.records === 0 && (
            <Button icon="delete" destructive onClick={remove}>
              Remove
            </Button>
          )}
        </ListItem>
      ) : (
        <Actions start>
          <Button variant="tonal" icon="add" onClick={() => editDnsProvider()}>
            Add Cloudflare or Namecheap
          </Button>
        </Actions>
      )}
    </Card>
  );
}

/** The stages a rented server goes through before it is a node, as its status says. */
const SETUP_STAGES = ["Starting", "Setting up", "Ready"];

/** How far a cloud server being set up (or deleted) is. */
function SetupProgress({ server }: { server: CloudServerItem }) {
  if (server.deleting) return <LinearProgress label={`Deleting ${server.name}`} />;
  const stage = SETUP_STAGES.indexOf(server.status);
  if (stage < 0) return <LinearProgress label={`${server.name}: ${server.status}`} />;
  const label = `Step ${stage + 1} of ${SETUP_STAGES.length}: ${server.status}`;
  return (
    <div className="stack tight">
      <LinearProgress value={(stage + 0.5) / SETUP_STAGES.length} label={label} />
      <span className="label-medium progress-caption">{label}</span>
    </div>
  );
}

/** A cloud server that is no node (yet): starting, failed, or being deleted. */
export function PendingServer({ server: s, onDelete }: { server: CloudServerItem; onDelete: () => void }) {
  const { attempt, setView } = useApp();
  const { narrow } = useLayout();
  return (
    <Card roomy>
      <ListItem
        icon="cloud"
        avatar={s.failed ? "tertiary" : "secondary"}
        headline={s.name}
        supporting={s.subtitle}
        tags={[s.status]}
      />
      {s.busy && <SetupProgress server={s} />}
      {s.busy && !s.deleting && <Hint>It becomes a node once it is set up; this looks again every few seconds.</Hint>}
      <Actions>
        <Action narrow={narrow} icon="sync" onClick={() => void attempt(api.refresh).then((r) => r.ok && setView(r.value))}>
          Reload
        </Action>
        <Action narrow={narrow} icon="delete" destructive onClick={onDelete}>
          {s.deleting ? "Forget" : "Delete"}
        </Action>
      </Actions>
    </Card>
  );
}

/** The cloud accounts and the DNS provider: what the vpn-server rents and names nodes with. */
export function ProvidersDialog({ onClose }: { onClose: () => void }) {
  const session = useSession();
  return (
    <Dialog title="Cloud and DNS" dismissText="Close" fullScreenWhenCompact onDismiss={onClose}>
      {session?.dns && <DnsProvider dns={session.dns} />}
      {session?.cloud && <CloudAccounts providers={session.cloud.providers} />}
      {!session?.dns && !session?.cloud && <Hint>This vpn-server can't use cloud or DNS providers.</Hint>}
    </Dialog>
  );
}

/**
 * Everything about one node, opened by clicking it on the map: checking, the firewall, its DNS
 * name, editing and deleting it, its protocols, and installing another one.
 */
export function NodeMenu({
  nodeId,
  install,
  onDeleteCloud,
  onClose,
}: {
  nodeId: string;
  /** Kept by the map so the form survives closing the menu and switching nodes. */
  install: ReturnType<typeof useInstallState>;
  onDeleteCloud: (server: CloudServerItem) => void;
  onClose: () => void;
}) {
  const session = useSession();
  const { run, confirmRun, busy, editNode } = useApp();
  const { narrow } = useLayout();
  const [firewall, setFirewall] = useState<CloudServerItem | null>(null);
  const [naming, setNaming] = useState<NodeItem | null>(null);
  const [removing, setRemoving] = useState<Removing | null>(null);
  const [report, setReport] = useState<{ title: string; text: string } | null>(null);
  const [installing, setInstalling] = useState(false);
  const [routing, setRouting] = useState<ProtocolItem | null>(null);
  const [config, setConfig] = useState<ProtocolConfig | null>(null);
  const node = session?.nodes.find((n) => n.id === nodeId) ?? null;

  // Deleted (here or elsewhere): nothing left to show.
  useEffect(() => {
    if (!node && !report) onClose();
  }, [node, report, onClose]);
  if (!session || !node) {
    return report ? (
      <Dialog title={report.title} dismissText="Close" onDismiss={onClose}>
        <Hint className="pre-line">{report.text}</Hint>
      </Dialog>
    ) : null;
  }

  const server = session.cloud?.servers.find((s) => s.id === node.cloud) ?? null;
  const tags = [
    ...(node.country ? [node.country] : []),
    ...(node.local ? ["This server"] : []),
    ...(server ? [server.providerKind] : []),
  ];
  const viewConfig = async (p: ProtocolItem) => {
    const r = await run(`Reading the ${p.label} config from ${node.name}…`, () => api.protocolConfig(node.id, p.id));
    if (r.ok) setConfig(r.value);
  };
  const routingOf = (p: ProtocolItem) => session.routings.find((r) => r.node === node.id && r.protocol === p.id);

  const remove = () => {
    if (server) {
      onDeleteCloud(server);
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

  return (
    <>
      <Dialog title={node.name} dismissText="Close" fullScreenWhenCompact onDismiss={onClose}>
        <ListItem icon={node.cloud ? "cloud" : "dns"} headline={node.name} supporting={node.subtitle} tags={tags} />
        {node.dns && (
          <ListItem
            icon={node.dns.error ? "error" : "link"}
            avatar={node.dns.error ? "tertiary" : "secondary"}
            headline={node.dns.name}
            supporting={node.dns.subtitle}
          />
        )}
        <Actions start>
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
          {(node.dns || session.dns?.provider) && (
            <Action narrow={narrow} icon="link" label="DNS name" onClick={() => setNaming(node)}>
              DNS
            </Action>
          )}
          <Action narrow={narrow} icon="edit" onClick={() => editNode(node)}>
            Edit
          </Action>
          <Action narrow={narrow} icon="delete" destructive onClick={remove}>
            Delete
          </Action>
        </Actions>
        <Divider />
        <SectionTitle>Protocols</SectionTitle>
        {node.protocols.length === 0 && <Hint>Nothing is installed on this node yet.</Hint>}
        {node.protocols.length > 0 && (
          <div className="stack tight">
            {node.protocols.map((p) => (
              <ListItem
                key={p.id}
                icon="vpnLock"
                avatar="secondary"
                headline={p.label}
                supporting={routingOf(p)?.subtitle ?? protocolText(p)}
              >
                {session.admin && (
                  <IconButton
                    icon="visibility"
                    label={`View the config of ${p.label} on ${node.name}`}
                    disabled={busy}
                    onClick={() => void viewConfig(p)}
                  />
                )}
                {p.singbox && session.admin && (
                  <IconButton
                    icon="hub"
                    label={`Split routing on ${p.label} of ${node.name}`}
                    disabled={busy}
                    onClick={() => setRouting(p)}
                  />
                )}
                <IconButton
                  icon="delete"
                  label={`Uninstall ${p.label} from ${node.name}`}
                  disabled={busy}
                  onClick={() => setRemoving({ node, protocol: p })}
                />
              </ListItem>
            ))}
          </div>
        )}
        {installing || node.protocols.length === 0 ? (
          <>
            <Divider />
            <SectionTitle>Install protocol</SectionTitle>
            <InstallPanel node={node} state={install} disabled={busy} />
          </>
        ) : (
          <Actions start>
            <Button variant="tonal" icon="add" onClick={() => setInstalling(true)}>
              Install protocol
            </Button>
          </Actions>
        )}
      </Dialog>
      {firewall && <FirewallEditor server={firewall} onClose={() => setFirewall(null)} />}
      {naming && <DnsRecordDialog node={naming} onClose={() => setNaming(null)} />}
      {config && <ProtocolConfigDialog config={config} onClose={() => setConfig(null)} />}
      {routing && <RoutingEditor node={node} protocol={routing} onClose={() => setRouting(null)} />}
      {removing && (
        <ProtocolRemoveDialog
          removing={removing}
          connectors={
            session.connectors.filter((c) =>
              [c.a, c.b].some((e) => e.node === removing.node.id && e.protocol === removing.protocol.id),
            ).length
          }
          onClose={() => setRemoving(null)}
          onReport={(title, text) => setReport({ title, text })}
        />
      )}
      {report && (
        <Dialog title={report.title} dismissText="Close" onDismiss={() => setReport(null)}>
          <Hint className="pre-line">{report.text}</Hint>
        </Dialog>
      )}
    </>
  );
}
