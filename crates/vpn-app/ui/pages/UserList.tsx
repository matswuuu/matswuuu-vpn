import { Fragment } from "react";
import { api, canConnect, type UserItem } from "../api";
import { q, useApp, useSession } from "../context";
import { Divider, EmptyState, IconButton, ListItem } from "../m3/components";
import type { IconName } from "../m3/icons";

/** Remove a protocol user from its node, after asking. */
function useRemoveUser() {
  const { confirmRun } = useApp();
  const session = useSession();
  return (u: UserItem) => {
    const protocol =
      session?.nodes.find((n) => n.id === u.node)?.protocols.find((p) => p.id === u.protocol)?.label ?? "?";
    confirmRun(
      {
        title: "Remove user",
        text: `Remove ${q(u.name)} from every ${protocol} inbound on the node? Their links stop working.`,
        ok: "Remove",
      },
      `Removing ${u.name}…`,
      () => api.deleteUser(u.id),
    );
  };
}

/**
 * Protocol users, each with "Connect" (this device, through the user), "Show config" and
 * "Remove".
 */
export function UserList({ users, empty, icon = "person" }: { users: UserItem[]; empty?: string; icon?: IconName }) {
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
              tags={connected ? ["Connected"] : through ? ["Connecting"] : []}
            >
              {connected ? (
                <IconButton icon="power" label="Disconnect this device" onClick={disconnect} />
              ) : (
                canConnect(init.tunnelSupport, u.backend) && (
                  <IconButton
                    icon="power"
                    label={`Connect this device through ${u.name}`}
                    disabled={connecting}
                    onClick={() => connect(u)}
                  />
                )
              )}
              <IconButton icon="qrCode" label={`Show config of ${u.name}`} onClick={() => showFrom(() => api.userConfig(u.id))} />
              <IconButton icon="delete" label={`Remove ${u.name}`} disabled={busy} onClick={() => remove(u)} />
            </ListItem>
          </Fragment>
        );
      })}
    </div>
  );
}
