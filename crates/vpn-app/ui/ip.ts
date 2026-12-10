// Which IP address the internet sees from this device: popular IP checking services asked at
// once (see src/ipcheck.rs), checked again whenever the route settles (connected, or not), and
// their answers merged into one picture.
import { useCallback, useEffect, useRef, useState } from "react";
import { api, errorText, onIpCheck, type IpReport } from "./api";
import { useApp } from "./context";

export interface IpCheck {
  /** Every service's answer so far (the ones still asked too); empty before the first answer. */
  reports: IpReport[];
  running: boolean;
  /** Why the check couldn't run at all. */
  error: string | null;
  /** When the last check finished, ms since the epoch. */
  checkedAt: number | null;
  check(): void;
}

/** Each check's number, to tell the answers of an older one apart. */
let nextRun = 1;

/**
 * The IP check, run on mount, whenever the route settles on another way out (connected through
 * another server, disconnected), and when the device comes back online.
 */
export function useIpCheck(): IpCheck {
  const { phase, tunnel } = useApp();
  const [reports, setReports] = useState<IpReport[]>([]);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [checkedAt, setCheckedAt] = useState<number | null>(null);
  const current = useRef(0);

  useEffect(() => {
    const unlisten = onIpCheck((e) => {
      if (e.run === current.current) setReports(e.reports);
    });
    return () => void unlisten.then((stop) => stop());
  }, []);

  const check = useCallback(() => {
    const run = nextRun++;
    current.current = run;
    setRunning(true);
    setError(null);
    setReports([]);
    api.ipCheck(run).then(
      (r) => {
        if (current.current !== run) return;
        setReports(r);
        setCheckedAt(Date.now());
        setRunning(false);
      },
      (e) => {
        if (current.current !== run) return;
        setError(errorText(e));
        setRunning(false);
      },
    );
  }, []);

  // The way out once it settles: through which connection, or directly; none while it changes.
  const route =
    phase === "connected" && tunnel.state === "on"
      ? `vpn:${tunnel.user}`
      : phase === "disconnected" || phase === "error"
        ? "direct"
        : null;
  useEffect(() => {
    if (route !== null) check();
  }, [route, check]);

  useEffect(() => {
    window.addEventListener("online", check);
    return () => window.removeEventListener("online", check);
  }, [check]);

  return { reports, running, error, checkedAt, check };
}

/** What the services agree on about the address the internet sees. */
export interface IpSummary {
  /** The address most services see: IPv4 if any see one. */
  ip: string | null;
  /** The IPv6 address most services see, when `ip` is an IPv4 one. */
  ipv6: string | null;
  /** ISO 3166-1 alpha-2, as most services that see `ip` place it. */
  country: string | null;
  region: string | null;
  city: string | null;
  isp: string | null;
  asn: string | null;
  timezone: string | null;
  hostname: string | null;
  /** Services that see another address than the one the others of its kind (IPv4, IPv6) see. */
  others: IpReport[];
  /** How many services answered with an address. */
  answered: number;
}

const isV6 = (ip: string) => ip.includes(":");

/** The most frequent of `values`, the earliest of equally frequent ones; null for none. */
function mostCommon(values: string[]): string | null {
  const counts = new Map<string, number>();
  for (const v of values) counts.set(v, (counts.get(v) ?? 0) + 1);
  let best: string | null = null;
  for (const [v, n] of counts) if (best === null || n > counts.get(best)!) best = v;
  return best;
}

type Field = "region" | "city" | "isp" | "asn" | "timezone" | "hostname";

/**
 * The services' answers as one: the address most see, the country most place it in, and the
 * other details from the first services (the most detailed come first) that agree on both.
 */
export function summarize(reports: IpReport[]): IpSummary {
  const ok = reports.filter((r): r is IpReport & { ip: string } => r.ip !== null);
  const v4 = mostCommon(ok.filter((r) => !isV6(r.ip)).map((r) => r.ip));
  const v6 = mostCommon(ok.filter((r) => isV6(r.ip)).map((r) => r.ip));
  const ip = v4 ?? v6;
  const same = ok.filter((r) => r.ip === ip);
  const country = mostCommon(same.flatMap((r) => (r.country ? [r.country] : [])));
  // Where in the country only from services placing it there; whose network it is preferably
  // from them too, else from any that see the address.
  const agreeing = country ? same.filter((r) => r.country === country) : same;
  const from = (rows: IpReport[], k: Field) => rows.find((r) => r[k])?.[k] ?? null;
  return {
    ip,
    ipv6: v4 ? v6 : null,
    country,
    region: from(agreeing, "region"),
    city: from(agreeing, "city"),
    isp: from(agreeing, "isp") ?? from(same, "isp"),
    asn: from(agreeing, "asn") ?? from(same, "asn"),
    timezone: from(agreeing, "timezone"),
    hostname: from(same, "hostname"),
    others: ok.filter((r) => r.ip !== v4 && r.ip !== v6),
    answered: ok.length,
  };
}
