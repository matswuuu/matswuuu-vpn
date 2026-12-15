// The cores ("protocols": Xray, sing-box, AmneziaWG, NaiveProxy) at the versions this app, or a
// vpn-server, uses, and the newest version of each out. Shown on the Settings page for the app
// and on Home under the vpn-server's version for the server.
import type { CoreVersion } from "../api";
import { useT, type Translate } from "../i18n";
import { DetailList, Hint, type Detail } from "../m3/components";
import type { IconName } from "../m3/icons";

/** The core's icon, by its name. */
function coreIcon(name: string): IconName {
  const n = name.toLowerCase();
  if (n.startsWith("xray")) return "xray";
  if (n.startsWith("sing-box")) return "singbox";
  if (n.startsWith("amneziawg")) return "amneziawg";
  return "vpnLock";
}

/** `v26.11.9 · latest`, `v26.11.9 → v26.12.1 is out` or `v26.11.9 · not checked yet`. */
export function coreStatus(t: Translate, core: CoreVersion): string {
  if (core.available && core.latest) return t("cores.newer", { current: core.current, latest: core.latest });
  if (core.latest) return t("cores.latest", { current: core.current });
  return t("cores.notChecked", { current: core.current });
}

export function CoreVersions({
  cores,
  error,
  label,
}: {
  cores: CoreVersion[];
  /** Why the last look for new versions failed. */
  error?: string | null;
  label: string;
}) {
  const t = useT();
  if (cores.length === 0) return null;
  const rows: Detail[] = cores.map((c) => ({
    icon: coreIcon(c.name),
    label: c.name,
    value: coreStatus(t, c),
  }));
  return (
    <>
      <DetailList rows={rows} label={label} />
      {error && <Hint>{error}</Hint>}
    </>
  );
}
