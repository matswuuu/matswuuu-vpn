// An account's access: the nodes it may use, each with its protocols and the account's
// subscription there (or an "add" action when it has none).
import { Fragment } from "react";
import { api, canConnect, type NodeItem, type ProtocolItem, type UserItem } from "../api";
import { q, useApp, useSession } from "../context";
import { useT } from "../i18n";
import { Divider, EmptyState, IconButton, ListItem, SectionTitle } from "../m3/components";
import { protocolIcon } from "../m3/icons";

/** Remove a protocol user from its node, after asking. */
function useRemoveUser() {
  const t = useT();
  const { confirmRun } = useApp();
  const session = useSession();
  return (u: UserItem) => {
    const protocol =
      session?.nodes.find((n) => n.id === u.node)?.protocols.find((p) => p.id === u.protocol)?.label ?? "?";
    confirmRun(
      {
        title: t("nodes.users.removeTitle"),
        text: t("nodes.users.removeText", { name: q(u.name), protocol }),
        ok: t("common.remove"),
      },
      t("nodes.users.removing", { name: u.name }),
      () => api.deleteUser(u.id),
    );
  };
}

/**
 * The nodes of `nodes`, each with its protocols: "connect", "show config" and "remove" for the
 * subscriptions of `accountId`, and `onAdd` for protocols it has none on.
 */
export function AccessList({
  nodes,
  users,
  accountId,
  accountName,
  empty,
  onAdd,
}: {
  nodes: NodeItem[];
  users: UserItem[];
  accountId: string;
  accountName: string;
  empty: string;
  /** Add a subscription on this protocol; without it, protocols without one are only shown. */
  onAdd?: (node: NodeItem, protocol: ProtocolItem) => void;
}) {
  const t = useT();
  const { busy, showFrom, init, tunnel, connect, disconnect } = useApp();
  const remove = useRemoveUser();
  if (nodes.length === 0)
    return (
      <EmptyState icon="dns" inline>
        {empty}
      </EmptyState>
    );
  const connecting = tunnel.state === "connecting";
  return (
    <div className="stack">
      {nodes.map((n) => {
        const mine = users.filter((u) => u.account === accountId && u.node === n.id);
        return (
          <div className="stack tight" key={n.id}>
            <SectionTitle>{n.name}</SectionTitle>
            {n.protocols.length === 0 && (
              <span className="body-medium">{t("accounts.protocol.noProtocols")}</span>
            )}
            {n.protocols.map((p, pi) => {
              // An account has one subscription per protocol; old ones may have more.
              const mineOn = mine.filter((u) => u.protocol === p.id);
              const rows: (UserItem | null)[] = mineOn.length > 0 ? mineOn : [null];
              return (
                <Fragment key={p.id}>
                  {pi > 0 && <Divider />}
                  {rows.map((u, i) => {
                    const through = u !== null && tunnel.state !== "off" && tunnel.user === u.id;
                    const connected = through && tunnel.state === "on";
                    return (
                      <Fragment key={u?.id ?? "add"}>
                        {i > 0 && <Divider />}
                        <ListItem
                          icon={protocolIcon(p)}
                          avatar="secondary"
                          headline={p.label}
                          supporting={
                            u
                              ? u.name === accountName
                                ? u.subtitle
                                : `${u.name} · ${u.subtitle}`
                              : t("accounts.protocol.notSubscribed")
                          }
                          tags={
                            connected
                              ? [t("nodes.users.connected")]
                              : through
                                ? [t("nodes.users.connecting")]
                                : []
                          }
                        >
                          {u ? (
                            <>
                              {connected ? (
                                <IconButton icon="power" label={t("nodes.users.disconnect")} onClick={disconnect} />
                              ) : (
                                canConnect(init.tunnelSupport, u.backend) && (
                                  <IconButton
                                    icon="power"
                                    label={t("nodes.users.connect", { name: u.name })}
                                    disabled={connecting}
                                    onClick={() => connect(u)}
                                  />
                                )
                              )}
                              <IconButton
                                icon="qrCode"
                                label={t("nodes.users.showConfig", { name: u.name })}
                                onClick={() => showFrom(() => api.userConfig(u.id))}
                              />
                              <IconButton
                                icon="delete"
                                label={t("nodes.users.remove", { name: u.name })}
                                disabled={busy}
                                onClick={() => remove(u)}
                              />
                            </>
                          ) : (
                            onAdd && (
                              <IconButton
                                icon="add"
                                label={t("accounts.protocol.add", { label: p.label })}
                                disabled={busy}
                                onClick={() => onAdd(n, p)}
                              />
                            )
                          )}
                        </ListItem>
                      </Fragment>
                    );
                  })}
                </Fragment>
              );
            })}
          </div>
        );
      })}
    </div>
  );
}
