import { Fragment } from "react";
import { api, canConnect, type UserItem } from "../api";
import { q, useApp, useSession } from "../context";
import { useT } from "../i18n";
import { Divider, EmptyState, IconButton, ListItem } from "../m3/components";
import type { IconName } from "../m3/icons";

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
 * Protocol users, each with "Connect" (this device, through the user), "Show config" and
 * "Remove".
 */
export function UserList({ users, empty, icon = "person" }: { users: UserItem[]; empty?: string; icon?: IconName }) {
  const t = useT();
  const { busy, showFrom, init, tunnel, connect, disconnect } = useApp();
  const remove = useRemoveUser();
  if (users.length === 0) return empty ? <EmptyState icon={icon}>{empty}</EmptyState> : null;
  const connecting = tunnel.state === "connecting";
  return (
    <div className="stack tight">
      {users.map((u, i) => {
        const through = tunnel.state !== "off" && tunnel.user === u.id;
        const connected = through && tunnel.state === "on";
        return (
          <Fragment key={u.id}>
            {i > 0 && <Divider />}
            <ListItem
              icon={icon}
              avatar="tertiary"
              headline={u.name}
              supporting={`${u.label}\n${u.subtitle}`}
              tags={connected ? [t("nodes.users.connected")] : through ? [t("nodes.users.connecting")] : []}
            >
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
              <IconButton icon="qrCode" label={t("nodes.users.showConfig", { name: u.name })} onClick={() => showFrom(() => api.userConfig(u.id))} />
              <IconButton icon="delete" label={t("nodes.users.remove", { name: u.name })} disabled={busy} onClick={() => remove(u)} />
            </ListItem>
          </Fragment>
        );
      })}
    </div>
  );
}
