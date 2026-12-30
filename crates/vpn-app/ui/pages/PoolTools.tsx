// Pools on the network map: a node on rented servers that the vpn-server moves to a new server
// whenever it finds the address of the current one blocked. Here: its menu, the card of a pool
// that has no node yet, and deleting one.
import { useEffect, useState } from "react";
import { api, type CloudServerItem, type PoolItem } from "../api";
import { q, useApp, useSession } from "../context";
import { useT, type Translate } from "../i18n";
import {
  Action,
  Actions,
  Button,
  Card,
  Dialog,
  Divider,
  Hint,
  ListItem,
  SectionTitle,
  SwitchItem,
  TextField,
  useLayout,
  type TagItem,
  type TagTone,
} from "../m3/components";
import { SetupProgress } from "./NodeTools";

/** How long ago unix time `at` was: "just now", "9 min ago", "3 h ago", "2 days ago". */
export function ago(t: Translate, at: number): string {
  const s = Math.max(0, Date.now() / 1000 - at);
  if (s < 60) return t("network.pool.justNow");
  if (s < 3600) return t("network.pool.minutesAgo", { count: Math.floor(s / 60) });
  if (s < 86400) return t("network.pool.hoursAgo", { count: Math.floor(s / 3600) });
  return t("network.pool.daysAgo", { count: Math.floor(s / 86400) });
}

/** The tone of pool `p`'s status. */
export function poolTone(p: PoolItem): TagTone {
  if (p.failed || p.lastCheck?.blocked) return "error";
  return p.busy ? "warning" : "success";
}

/** One line on what pool `p` is doing, for its head on the map. */
export function poolLine(t: Translate, p: PoolItem, pending: CloudServerItem | null): string {
  if (p.checking) return t("network.pool.checking");
  if (pending) {
    return t(p.starting ? "network.pool.starting" : "network.pool.moving", { server: pending.name, status: pending.status });
  }
  if (p.failed) return t("network.pool.failed");
  const c = p.lastCheck;
  if (!c) return p.ip ?? "";
  if (c.error) return t("network.pool.checkFailed", { when: ago(t, c.at) });
  return t(c.blocked ? "network.pool.blocked" : "network.pool.clear", { when: ago(t, c.at) });
}

/** The status tag of pool `p`, colored by how it is. */
const statusTag = (p: PoolItem): TagItem => ({ text: p.status, tone: poolTone(p) });

/** A pool with no node on the map (yet): renting its first server, or that failed. */
export function PoolCard({ pool, onOpen }: { pool: PoolItem; onOpen: () => void }) {
  const t = useT();
  const session = useSession();
  const { narrow } = useLayout();
  const pending = session?.cloud?.servers.find((s) => s.id === pool.pending) ?? null;
  return (
    <Card roomy>
      <ListItem
        icon="sync"
        avatar={pool.failed ? "tertiary" : "secondary"}
        headline={pool.name}
        supporting={pool.subtitle}
        tags={[statusTag(pool)]}
      />
      {pending && <SetupProgress server={pending} />}
      {pool.message && <Hint className="pre-line">{pool.message}</Hint>}
      <Actions>
        <Action narrow={narrow} icon="settings" onClick={onOpen}>
          {t("network.pool.manage")}
        </Action>
      </Actions>
    </Card>
  );
}

/** What pool `poolId` is doing, its last check, its settings, and what to do with it. */
export function PoolMenu({
  poolId,
  onOpenNode,
  onClose,
}: {
  poolId: string;
  onOpenNode: (id: string) => void;
  onClose: () => void;
}) {
  const t = useT();
  const session = useSession();
  const { run, busy } = useApp();
  const { narrow } = useLayout();
  const [deleting, setDeleting] = useState(false);
  const pool = session?.cloud?.pools.find((p) => p.id === poolId) ?? null;
  const [minutes, setMinutes] = useState(() => String(pool?.checkMinutes ?? ""));
  // Deleted (here or elsewhere): nothing left to show.
  useEffect(() => {
    if (!pool) onClose();
  }, [pool, onClose]);
  if (!session || !pool) return null;
  const servers = session.cloud?.servers ?? [];
  const current = servers.find((s) => s.id === pool.server) ?? null;
  const pending = servers.find((s) => s.id === pool.pending) ?? null;
  const node = session.nodes.find((n) => n.id === pool.node) ?? null;
  const check = pool.lastCheck;

  const checkNow = () => void run(t("network.pool.checkingBusy", { name: pool.name }), () => api.checkPool(pool.id));
  const moveNow = () => void run(t("network.pool.movingBusy", { name: pool.name }), () => api.replacePoolServer(pool.id));
  const setAuto = (auto: boolean) =>
    void run(t("network.pool.saving", { name: pool.name }), () => api.updatePool(pool.id, { auto }), { quiet: true });
  const saveMinutes = () =>
    void run(t("network.pool.saving", { name: pool.name }), () => api.updatePool(pool.id, { checkMinutes: minutes }));

  return (
    <>
      <Dialog title={pool.name} dismissText={t("common.close")} fullScreenWhenCompact onDismiss={onClose}>
        <ListItem
          icon="sync"
          avatar={pool.failed ? "tertiary" : "secondary"}
          headline={pool.name}
          supporting={pool.subtitle}
          tags={[statusTag(pool), pool.providerKind]}
        />
        <Hint>{t("network.pool.about")}</Hint>
        {pool.message && <Hint className="pre-line">{pool.message}</Hint>}
        {pending && (
          <Card kind="filled">
            <span className="label-large field-label">
              {t(pool.starting ? "network.pool.firstServer" : "network.pool.nextServer", { name: pending.name })}
            </span>
            <SetupProgress server={pending} />
          </Card>
        )}
        <Actions start>
          <Action narrow={narrow} icon="networkCheck" disabled={busy || !pool.server || pool.checking} onClick={checkNow}>
            {t("network.pool.checkNow")}
          </Action>
          <Action narrow={narrow} icon="swapVert" disabled={busy || !!pending} onClick={moveNow}>
            {t("network.pool.moveNow")}
          </Action>
          {node && (
            <Action narrow={narrow} icon="dns" onClick={() => onOpenNode(node.id)}>
              {t("network.pool.openNode")}
            </Action>
          )}
          <Action narrow={narrow} icon="delete" destructive disabled={busy} onClick={() => setDeleting(true)}>
            {t("common.delete")}
          </Action>
        </Actions>

        {current && (
          <>
            <Divider />
            <SectionTitle>{t("network.pool.server")}</SectionTitle>
            <ListItem
              icon="cloud"
              avatar={current.blocked ? "tertiary" : "secondary"}
              headline={current.name}
              supporting={current.subtitle}
              tags={current.blocked ? [{ text: t("network.pool.blockedTag"), tone: "error" }] : []}
            />
          </>
        )}

        <Divider />
        <SectionTitle>{t("network.pool.lastCheck")}</SectionTitle>
        {pool.checking ? (
          <Hint>{t("network.pool.checking")}</Hint>
        ) : check ? (
          <>
            <ListItem
              icon={check.blocked || check.error ? "error" : "checkCircle"}
              avatar={check.blocked || check.error ? "tertiary" : "secondary"}
              headline={
                check.error
                  ? t("network.pool.couldNotTell")
                  : check.blocked
                    ? t("network.pool.blockedTag")
                    : t("network.pool.notBlocked")
              }
              supporting={`${check.ip} · ${ago(t, check.at)}`}
            />
            {check.error && <Hint className="pre-line">{check.error}</Hint>}
            {check.findings.length > 0 && <Hint className="pre-line">{check.findings.join("\n")}</Hint>}
          </>
        ) : (
          <Hint>{t("network.pool.notChecked")}</Hint>
        )}

        <Divider />
        <SectionTitle>{t("network.pool.settings")}</SectionTitle>
        <SwitchItem
          text={t("network.pool.auto")}
          supporting={t("network.pool.autoSupporting")}
          checked={pool.auto}
          onChange={setAuto}
        />
        <div className="row split">
          <TextField
            label={t("forms.pool.checkMinutes")}
            inputMode="numeric"
            value={minutes}
            onChange={setMinutes}
            onEnter={saveMinutes}
            hint={t("forms.pool.checkMinutesHint")}
          />
          <Button variant="text" icon="check" disabled={busy || minutes === String(pool.checkMinutes)} onClick={saveMinutes}>
            {t("common.save")}
          </Button>
        </div>
      </Dialog>
      {deleting && <PoolDeleteDialog pool={pool} onClose={() => setDeleting(false)} />}
    </>
  );
}

/** Delete a pool with its node and servers, or only forget it (they stay as ordinary ones). */
function PoolDeleteDialog({ pool, onClose }: { pool: PoolItem; onClose: () => void }) {
  const t = useT();
  const { run } = useApp();
  const go = (forget: boolean) => {
    onClose();
    void run(t(forget ? "network.pool.forgetting" : "network.pool.deleting", { name: pool.name }), () =>
      api.deletePool(pool.id, forget),
    );
  };
  return (
    <Dialog title={t("network.pool.deleteTitle")} confirmText={t("common.delete")} onConfirm={() => go(false)} onDismiss={onClose}>
      <Hint>{t("network.pool.deleteText", { name: q(pool.name), provider: pool.providerKind })}</Hint>
      {/* Not while it sets up a server: that server would be left over. */}
      {!pool.starting && !pool.replacing && (
        <>
          <Hint>{t("network.pool.orForget")}</Hint>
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
