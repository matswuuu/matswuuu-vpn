// Managing nodes, opened from the network map: a node's menu (with the route from this device to
// the node), cloud servers being set up, and the cloud and DNS providers.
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
import { useT, type Translate } from "../i18n";
import { DnsRecordDialog } from "../dialogs/DnsRecordDialog";
import { FirewallEditor } from "../dialogs/FirewallEditor";
import { CopyArea } from "../dialogs/ResultDialog";
import { RouteDialog } from "../dialogs/RouteDialog";
import { RoutingEditor } from "../dialogs/RoutingEditor";
import { protocolIcon } from "../m3/icons";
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
  type TagItem,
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
  const t = useT();
  const { run } = useApp();
  const go = (forget: boolean) => {
    onClose();
    void run(t(forget ? "nodes.forgetting" : "nodes.deleting", { name: server.name }), () =>
      api.deleteCloudServer(server.id, forget),
    );
  };
  if (server.local) {
    return (
      <Dialog
        title={t("nodes.cloudDelete.forgetTitle")}
        confirmText={t("nodes.forget")}
        onConfirm={() => go(true)}
        onDismiss={onClose}
      >
        <Hint>{t("nodes.cloudDelete.localText", { name: server.name, provider: server.providerKind })}</Hint>
      </Dialog>
    );
  }
  return (
    <Dialog
      title={t("nodes.cloudDelete.title")}
      confirmText={t("nodes.cloudDelete.ok")}
      onConfirm={() => go(false)}
      onDismiss={onClose}
    >
      <Hint>{t("nodes.cloudDelete.text", { name: q(server.name), provider: server.providerKind })}</Hint>
      {!server.deleting && (
        <>
          <Hint>{t("nodes.cloudDelete.orForget")}</Hint>
          <Actions start>
            <Button variant="outlined" onClick={() => go(true)}>
              {t("nodes.onlyForget")}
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
function protocolText(t: Translate, p: ProtocolItem): string {
  const users = t("nodes.protocol.users", { count: p.users });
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
  const t = useT();
  const { run } = useApp();
  const software = protocol.amneziawg ? "AmneziaWG" : (protocol.label.split("@")[0] ?? protocol.label);
  const stop = protocol.amneziawg
    ? "nodes.uninstall.stopInterface"
    : protocol.xray
      ? "nodes.uninstall.stopInstance"
      : "nodes.uninstall.stopService";
  const go = async (uninstall: boolean) => {
    onClose();
    if (!uninstall) {
      void run(t("nodes.forgetting", { name: protocol.label }), () => api.forgetProtocol(node.id, protocol.id));
      return;
    }
    const r = await run(t("nodes.uninstall.busy", { label: protocol.label, node: node.name }), () =>
      api.uninstallProtocol(node.id, protocol.id),
    );
    if (r.ok) onReport(t("nodes.uninstall.done", { label: protocol.label, node: node.name }), r.value);
  };
  const text = [
    t(stop, { label: protocol.label, node: q(node.name) }),
    ...(protocol.users > 0 ? [t("nodes.uninstall.usersLose", { count: protocol.users })] : []),
    t("nodes.uninstall.software", { software }),
    t("nodes.cantUndo"),
  ].join(" ");
  return (
    <Dialog
      title={t("nodes.uninstall.title", { label: protocol.label })}
      confirmText={t("nodes.uninstall.ok")}
      onConfirm={() => void go(true)}
      onDismiss={onClose}
    >
      <Hint>{text}</Hint>
      {connectors > 0 && <Hint>{t("nodes.uninstall.connectors", { count: connectors })}</Hint>}
      <Hint>{t("nodes.uninstall.orForget")}</Hint>
      <Actions start>
        <Button variant="outlined" onClick={() => void go(false)}>
          {t("nodes.onlyForget")}
        </Button>
      </Actions>
    </Dialog>
  );
}

/** A protocol's config file as it is on its node, secrets hidden. */
function ProtocolConfigDialog({ config, onClose }: { config: ProtocolConfig; onClose: () => void }) {
  const t = useT();
  const lines = config.text.split("\n").length;
  return (
    <Dialog title={config.title} dismissText={t("common.close")} fullScreenWhenCompact wide onDismiss={onClose}>
      <Hint>{t("nodes.protocol.configHint")}</Hint>
      <CopyArea label={config.path} text={config.text} rows={Math.min(Math.max(lines, 8), 24)} />
    </Dialog>
  );
}

function CloudAccounts({ providers }: { providers: ProviderItem[] }) {
  const t = useT();
  const { editProvider, confirmRun } = useApp();
  const remove = (p: ProviderItem) =>
    confirmRun(
      {
        title: t("nodes.cloud.deleteTitle"),
        text: t("nodes.cloud.deleteText", { name: q(p.name) }),
        ok: t("common.delete"),
      },
      t("nodes.deleting", { name: p.name }),
      () => api.deleteProvider(p.id),
    );
  return (
    <Card roomy>
      <SectionTitle>{t("nodes.cloud.title")}</SectionTitle>
      <Hint>{t("nodes.cloud.hint")}</Hint>
      {providers.map((p) => (
        <ListItem key={p.id} icon="cloud" avatar="secondary" headline={p.name} supporting={p.subtitle}>
          <Button icon="edit" onClick={() => editProvider(p)}>
            {t("common.edit")}
          </Button>
          {p.servers === 0 && (
            <Button icon="delete" destructive onClick={() => remove(p)}>
              {t("common.delete")}
            </Button>
          )}
        </ListItem>
      ))}
      <Actions start>
        <Button variant="tonal" icon="add" onClick={() => editProvider(null)}>
          {t("nodes.cloud.add")}
        </Button>
      </Actions>
    </Card>
  );
}

/** The vpn-server's DNS provider, which registers the nodes' DNS names: one per server. */
function DnsProvider({ dns }: { dns: DnsView }) {
  const t = useT();
  const { editDnsProvider, confirmRun } = useApp();
  const p = dns.provider;
  const remove = () =>
    confirmRun(
      {
        title: t("nodes.dns.removeTitle"),
        text: p ? t("nodes.dns.removeText", { label: p.label }) : t("nodes.dns.removeTextUnnamed"),
        ok: t("common.remove"),
      },
      t("nodes.dns.removing"),
      () => api.deleteDnsProvider(),
    );
  return (
    <Card roomy>
      <SectionTitle>{t("nodes.dns.title")}</SectionTitle>
      <Hint>{t("nodes.dns.hint")}</Hint>
      {p ? (
        <ListItem icon="link" avatar="secondary" headline={p.label} supporting={p.subtitle}>
          <Button icon="edit" onClick={() => editDnsProvider()}>
            {t("common.edit")}
          </Button>
          {p.records === 0 && (
            <Button icon="delete" destructive onClick={remove}>
              {t("common.remove")}
            </Button>
          )}
        </ListItem>
      ) : (
        <Actions start>
          <Button variant="tonal" icon="add" onClick={() => editDnsProvider()}>
            {t("nodes.dns.add")}
          </Button>
        </Actions>
      )}
    </Card>
  );
}

/** How many stages a rented server goes through before it is a node (`CloudServerItem.stage`). */
const SETUP_STAGES = 3;

/** How far a cloud server being set up (or deleted) is. */
export function SetupProgress({ server }: { server: CloudServerItem }) {
  const t = useT();
  if (server.deleting) return <LinearProgress label={t("nodes.setup.deleting", { name: server.name })} />;
  const stage = server.stage;
  if (stage === null) return <LinearProgress label={`${server.name}: ${server.status}`} />;
  const label = t("nodes.setup.step", { current: stage + 1, total: SETUP_STAGES, status: server.status });
  return (
    <div className="stack tight">
      <LinearProgress value={(stage + 0.5) / SETUP_STAGES} label={label} />
      <span className="label-medium progress-caption">{label}</span>
    </div>
  );
}

/** A cloud server that is no node (yet): starting, failed, or being deleted. */
export function PendingServer({ server: s, onDelete }: { server: CloudServerItem; onDelete: () => void }) {
  const t = useT();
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
      {s.busy && !s.deleting && <Hint>{t("nodes.setup.hint")}</Hint>}
      <Actions>
        <Action narrow={narrow} icon="sync" onClick={() => void attempt(api.refresh).then((r) => r.ok && setView(r.value))}>
          {t("nodes.setup.reload")}
        </Action>
        <Action narrow={narrow} icon="delete" destructive onClick={onDelete}>
          {s.deleting ? t("nodes.forget") : t("common.delete")}
        </Action>
      </Actions>
    </Card>
  );
}

/** The cloud accounts and the DNS provider: what the vpn-server rents and names nodes with. */
export function ProvidersDialog({ onClose }: { onClose: () => void }) {
  const t = useT();
  const session = useSession();
  return (
    <Dialog title={t("nodes.providers.title")} dismissText={t("common.close")} fullScreenWhenCompact onDismiss={onClose}>
      {session?.dns && <DnsProvider dns={session.dns} />}
      {session?.cloud && <CloudAccounts providers={session.cloud.providers} />}
      {!session?.dns && !session?.cloud && <Hint>{t("nodes.providers.none")}</Hint>}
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
  const t = useT();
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
  const [tracing, setTracing] = useState(false);
  const node = session?.nodes.find((n) => n.id === nodeId) ?? null;
  // Whether the vpn-server reaches it over SSH; null until known (or for non-admins, who can't ask).
  const [online, setOnline] = useState<boolean | null>(null);
  const admin = session?.admin ?? false;
  useEffect(() => {
    setOnline(null);
    if (!admin) return;
    let live = true;
    api.nodeOnline(nodeId).then(
      (up) => live && setOnline(up),
      () => live && setOnline(false),
    );
    return () => {
      live = false;
    };
  }, [nodeId, admin]);

  // Deleted (here or elsewhere): nothing left to show.
  useEffect(() => {
    if (!node && !report) onClose();
  }, [node, report, onClose]);
  if (!session || !node) {
    return report ? (
      <Dialog title={report.title} dismissText={t("common.close")} onDismiss={onClose}>
        <Hint className="pre-line">{report.text}</Hint>
      </Dialog>
    ) : null;
  }

  const server = session.cloud?.servers.find((s) => s.id === node.cloud) ?? null;
  // A pool's node goes with its pool, which also keeps its servers' firewall.
  const pool = session.cloud?.pools.find((p) => p.id === node.pool) ?? null;
  const tags: TagItem[] = [
    ...(session.admin
      ? [
          online === null
            ? { text: t("nodes.menu.checking"), tone: "warning" as const }
            : online
              ? { text: t("nodes.menu.online"), tone: "success" as const }
              : { text: t("nodes.menu.offline"), tone: "error" as const },
        ]
      : []),
    ...(node.country ? [node.country] : []),
    ...(node.local ? [t("nodes.menu.thisServer")] : []),
    ...(server ? [server.providerKind] : []),
    ...(pool ? [t("nodes.menu.inPool", { name: pool.name })] : []),
  ];
  const viewConfig = async (p: ProtocolItem) => {
    const r = await run(t("nodes.protocol.readingConfig", { label: p.label, node: node.name }), () => api.protocolConfig(node.id, p.id));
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
        title: t("nodes.menu.deleteTitle"),
        text:
          node.users > 0
            ? t("nodes.menu.deleteTextUsers", { name: q(node.name), count: node.users })
            : t("nodes.menu.deleteText", { name: q(node.name) }),
        ok: t("common.delete"),
      },
      t("nodes.menu.deletingNode", { name: node.name }),
      () => api.deleteNode(node.id),
    );
  };

  const resetUsage = () =>
    confirmRun(
      {
        title: t("nodes.resetUsageTitle"),
        text: t("nodes.resetUsageText", { name: q(node.name) }),
        ok: t("nodes.resetUsage"),
      },
      t("nodes.resettingUsage", { name: node.name }),
      () => api.resetNodeUsage(node.id),
    );

  return (
    <>
      <Dialog title={node.name} dismissText={t("common.close")} fullScreenWhenCompact onDismiss={onClose}>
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
          <Action narrow={narrow} icon="route" onClick={() => setTracing(true)}>
            {t("home.route.open")}
          </Action>
          <Action narrow={narrow} icon="sync" label={t("nodes.resetUsage")} onClick={resetUsage}>
            {t("nodes.resetUsage")}
          </Action>
          {server && (
            <Action narrow={narrow} icon="settingsEthernet" onClick={() => setFirewall(server)}>
              {t("nodes.menu.firewall")}
            </Action>
          )}
          {(node.dns || session.dns?.provider) && (
            <Action narrow={narrow} icon="link" label={t("nodes.menu.dnsLabel")} onClick={() => setNaming(node)}>
              {t("nodes.menu.dns")}
            </Action>
          )}
          <Action narrow={narrow} icon="edit" onClick={() => editNode(node)}>
            {t("common.edit")}
          </Action>
          {!pool && (
            <Action narrow={narrow} icon="delete" destructive onClick={remove}>
              {t("common.delete")}
            </Action>
          )}
        </Actions>
        {pool && <Hint>{t("nodes.menu.poolHint", { name: pool.name })}</Hint>}
        <Divider />
        <SectionTitle>{t("nodes.menu.protocols")}</SectionTitle>
        {node.protocols.length === 0 && <Hint>{t("nodes.menu.noProtocols")}</Hint>}
        {node.protocols.length > 0 && (
          <div className="stack tight">
            {node.protocols.map((p) => (
              <ListItem
                key={p.id}
                icon={protocolIcon(p)}
                avatar="secondary"
                headline={p.label}
                supporting={routingOf(p)?.subtitle ?? protocolText(t, p)}
              >
                {session.admin && (
                  <IconButton
                    icon="visibility"
                    label={t("nodes.protocol.viewConfig", { label: p.label, node: node.name })}
                    disabled={busy}
                    onClick={() => void viewConfig(p)}
                  />
                )}
                {p.singbox && session.admin && (
                  <IconButton
                    icon="hub"
                    label={t("nodes.protocol.splitRouting", { label: p.label, node: node.name })}
                    disabled={busy}
                    onClick={() => setRouting(p)}
                  />
                )}
                <IconButton
                  icon="delete"
                  label={t("nodes.uninstall.label", { label: p.label, node: node.name })}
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
            <SectionTitle>{t("nodes.menu.install")}</SectionTitle>
            <InstallPanel node={node} state={install} disabled={busy} />
          </>
        ) : (
          <Actions start>
            <Button variant="tonal" icon="add" onClick={() => setInstalling(true)}>
              {t("nodes.menu.install")}
            </Button>
          </Actions>
        )}
      </Dialog>
      {firewall && <FirewallEditor server={firewall} onClose={() => setFirewall(null)} />}
      {naming && <DnsRecordDialog node={naming} onClose={() => setNaming(null)} />}
      {config && <ProtocolConfigDialog config={config} onClose={() => setConfig(null)} />}
      {routing && <RoutingEditor node={node} protocol={routing} onClose={() => setRouting(null)} />}
      {tracing && <RouteDialog node={node} onClose={() => setTracing(false)} />}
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
        <Dialog title={report.title} dismissText={t("common.close")} onDismiss={() => setReport(null)}>
          <Hint className="pre-line">{report.text}</Hint>
        </Dialog>
      )}
    </>
  );
}
