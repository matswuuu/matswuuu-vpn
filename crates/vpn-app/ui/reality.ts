// Switching an xray server config between a fixed REALITY site and one the node picks on
// install (by probing well-known sites, see vpn-core's xray::discover).

export const AUTO_TARGET = "{{AUTO_REALITY_TARGET}}";
export const AUTO_SERVER_NAME = "{{AUTO_REALITY_SERVER_NAME}}";

/** The site an install falls back to when nothing else is known. */
const DEFAULT_SITE = "www.microsoft.com";

type Json = Record<string, unknown>;

const isObject = (v: unknown): v is Json => typeof v === "object" && v !== null && !Array.isArray(v);

/** The `realitySettings` of each REALITY inbound in `config`, by inbound index. */
function realitySettings(config: unknown): Map<number, Json> {
  const found = new Map<number, Json>();
  const inbounds = isObject(config) ? config.inbounds : undefined;
  if (!Array.isArray(inbounds)) return found;
  inbounds.forEach((inbound, i) => {
    const stream = isObject(inbound) ? inbound.streamSettings : undefined;
    if (isObject(stream) && stream.security === "reality" && isObject(stream.realitySettings)) {
      found.set(i, stream.realitySettings);
    }
  });
  return found;
}

function parse(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

const usesAuto = (r: Json) =>
  r.target === AUTO_TARGET ||
  r.dest === AUTO_TARGET ||
  (Array.isArray(r.serverNames) && r.serverNames.includes(AUTO_SERVER_NAME));

/**
 * Whether every REALITY inbound of the config leaves its site to the node; `undefined` when
 * that does not apply: the JSON does not parse or has no REALITY inbound.
 */
export function autoReality(settings: string): boolean | undefined {
  const reality = realitySettings(parse(settings));
  if (reality.size === 0) return undefined;
  return [...reality.values()].every(usesAuto);
}

/** A literal target and server name of `r`, if it has them. */
function literalSite(r: Json | undefined): { target: string; name: string } | undefined {
  const target = r?.target ?? r?.dest;
  const names = r?.serverNames;
  const name = Array.isArray(names) ? names[0] : undefined;
  const literal = (v: unknown): v is string => typeof v === "string" && v !== "" && !v.startsWith("{{");
  return literal(target) && literal(name) ? { target, name } : undefined;
}

/**
 * `settings` with each REALITY inbound's site left to the node (`on`), or set back to the
 * literal site the same inbound has in `fallback` (else a default). Unchanged if it does not
 * parse.
 */
export function setAutoReality(settings: string, on: boolean, fallback: string): string {
  const config = parse(settings);
  const reality = realitySettings(config);
  if (reality.size === 0) return settings;
  const previous = realitySettings(parse(fallback));
  for (const [i, r] of reality) {
    const key = "dest" in r && !("target" in r) ? "dest" : "target";
    if (on) {
      r[key] = AUTO_TARGET;
      r.serverNames = [AUTO_SERVER_NAME];
    } else if (usesAuto(r)) {
      const site = literalSite(previous.get(i)) ?? { target: `${DEFAULT_SITE}:443`, name: DEFAULT_SITE };
      r[key] = site.target;
      r.serverNames = [site.name];
    }
  }
  return JSON.stringify(config, null, 2);
}
