// Pings of the VPN connections this account can use: how far each server is, and which is
// the fastest to connect to.
import { useCallback, useEffect, useRef, useState } from "react";
import { api, type ConnectionPing, type UserItem } from "./api";

export type Pings = Record<string, ConnectionPing>;

/** The user with the lowest ping, among those that answered. */
export function fastestUser(users: UserItem[], pings: Pings): UserItem | null {
  let best: UserItem | null = null;
  for (const u of users) {
    const ms = pings[u.id]?.ms;
    if (ms == null) continue;
    if (best === null || ms < (pings[best.id]?.ms ?? Infinity)) best = u;
  }
  return best;
}

/**
 * Ping `users` once per set of connections (the view reloads often, which changes nothing),
 * and on `ping` again. A failed command rejects: the caller decides what to say.
 */
export function usePings(users: UserItem[]): {
  pings: Pings;
  pinging: boolean;
  ping: () => Promise<Pings>;
} {
  const [pings, setPings] = useState<Pings>({});
  const [pinging, setPinging] = useState(false);
  const ids = users.map((u) => u.id).join(",");
  const latest = useRef(users);
  latest.current = users;

  const ping = useCallback(async (): Promise<Pings> => {
    const ids = latest.current.map((u) => u.id);
    if (ids.length === 0) return {};
    setPinging(true);
    try {
      const list = await api.pingConnections(ids);
      const next: Pings = Object.fromEntries(list.map((p) => [p.id, p]));
      setPings(next);
      return next;
    } finally {
      setPinging(false);
    }
  }, []);

  const measured = useRef<string | null>(null);
  useEffect(() => {
    if (measured.current === ids) return;
    measured.current = ids;
    ping().catch(() => {
      // The list shows no ping; "Fastest" tries again and says what failed.
    });
  }, [ids, ping]);

  return { pings, pinging, ping };
}
