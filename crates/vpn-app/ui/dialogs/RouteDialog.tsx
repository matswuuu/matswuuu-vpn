// The route from this device to a node: on a globe like Home's, with only the route on it, the
// routers its packets pass where they are (roughly) and how long each takes to answer; a packet
// goes along it, taking as long on each step as it does. Under it, every step, its round trip
// and how much it adds. Tracing takes a few seconds; until then the globe shows where the node is.
//
// With a site's address typed in, the route goes on from the node to that site: the node traces
// it (through the vpn-server), so its steps' round trips are the node's, and on the globe the
// packet goes on from the node as long again.
import { useCallback, useEffect, useMemo, useRef, useState, type KeyboardEvent, type PointerEvent } from "react";
import { api, errorText, type NodeItem, type RouteHop, type RouteOnward, type RouteTrace } from "../api";
import { useT, type Translate } from "../i18n";
import { COUNTRY_COLOR_COUNT, countryAt, countryByCode } from "../globe/countries";
import { useDevicePosition, type DevicePosition } from "../globe/position";
import {
  drawGlobe,
  MAX_ZOOM,
  MIN_ZOOM,
  viewOf,
  type GlobeLink,
  type GlobePalette,
  type GlobePoint,
  type GlobeView,
} from "../globe/render";
import { countryPoint } from "../globe/world";
import { Button, Dialog, Hint, IconButton, LinearProgress, SectionTitle, TextField, useMediaQuery } from "../m3/components";
import { countryName } from "../pages/Connection";
import { flagUrl, PlaceAvatar } from "./ConnectionPicker";

const DEG = Math.PI / 180;
const MAX_TILT = 75;
/** This device's point on the globe. */
const DEVICE_ID = "this-device";
/** How long a packet takes along the whole route, and rests at its end, in milliseconds. */
const FLOW_CYCLE = 3600;
const FLOW_REST = 0.18;
/** The closest the globe turns to by itself, to show the whole route. */
const ROUTE_ZOOM = 2.6;
/** Places closer than this, in degrees, are one stop on the globe. */
const SAME_PLACE = 0.6;
/** The site last traced to, typed in again next time. */
const SITE_KEY = "route.site";

interface Scene {
  points: GlobePoint[];
  links: GlobeLink[];
}

/** The fastest of a hop's answers, if it had any. */
const best = (h: RouteHop): number | null => (h.ms.length > 0 ? Math.min(...h.ms) : null);

/** Milliseconds as shown: tenths under 10, whole ones above. */
function msText(t: Translate, ms: number): string {
  return t("home.route.ms", { ms: ms < 10 ? ms.toFixed(1) : String(Math.round(ms)) });
}

/** A place's name: its city, else its country's. */
function placeName(h: RouteHop, locale: string): string | null {
  const p = h.place;
  if (!p) return null;
  const country = p.country ? countryName(p.country, locale) : null;
  return p.city && country ? `${p.city}, ${country}` : (p.city ?? country);
}

/**
 * The route as points and links: this device, then a stop for each place the route goes
 * through (routers in one place are one stop: its last router's time), then the node. Before
 * the route is known: the node where its country is, and a dashed line to it.
 */
function sceneOf(
  t: Translate,
  node: NodeItem,
  route: RouteTrace | null,
  device: DevicePosition | null,
): Scene {
  const located = route?.hops.filter((h) => h.place && h.ip && h.ms.length > 0) ?? [];
  // Without the device's own location, the first router with a place stands in for it.
  const start = device ?? (located[0]?.place ? { lat: located[0].place.lat, lon: located[0].place.lon } : null);
  const points: GlobePoint[] = [];
  const links: GlobeLink[] = [];
  if (start) {
    points.push({
      id: DEVICE_ID,
      name: t("home.map.device"),
      lat: start.lat,
      lon: start.lon,
      state: route?.reached ? "connected" : "chosen",
      color: countryAt(start.lat, start.lon)?.color ?? null,
      device: true,
    });
  }
  const nodeAt = node.country ? countryPoint(node.country) : null;
  if (!route) {
    if (nodeAt) {
      points.push({
        id: node.id,
        name: node.name,
        lat: nodeAt[0],
        lon: nodeAt[1],
        state: "chosen",
        color: countryByCode(node.country!)?.color ?? null,
      });
      if (start) links.push({ from: DEVICE_ID, to: node.id, kind: "tunnel" });
    }
    return { points, links };
  }

  // The stops, each with the last round trip measured there: from this device, then on from
  // the node (its round trips the node's, after the node's own).
  interface Stop {
    id: string;
    lat: number;
    lon: number;
    ms: number;
    hop: RouteHop;
    /** The end of its part of the route: the node, or the site. */
    end: boolean;
    /** Shown, rather than the place, for the end. */
    endName: string;
    reached: boolean;
  }
  const stops: Stop[] = [];
  const near = (a: { lat: number; lon: number }, b: { lat: number; lon: number }) =>
    Math.abs(a.lat - b.lat) < SAME_PLACE && Math.abs(a.lon - b.lon) < SAME_PLACE;
  const addStops = (hops: RouteHop[], key: string, after: number, endName: string, reached: boolean) => {
    for (const [i, h] of hops.entries()) {
      const fastest = best(h);
      if (fastest === null) continue;
      const ms = after + fastest;
      let at: { lat: number; lon: number } | null = h.place ? { lat: h.place.lat, lon: h.place.lon } : null;
      // The node where its country is, when its address has no place.
      if (!at && h.node && key === "hop" && nodeAt) at = { lat: nodeAt[0], lon: nodeAt[1] };
      if (!at) continue;
      const last = stops[stops.length - 1];
      // A site where the node is gets its own stop, over the node's.
      const ownEnd = last?.end && h.node && !last.id.startsWith(`${key}-`);
      if (last && near(last, at) && !ownEnd) {
        // Still where the node is, on from it: the node stays the stop.
        if (last.end && !h.node) continue;
        Object.assign(last, {
          ms: Math.max(last.ms, ms),
          hop: h,
          end: last.end || h.node,
          endName: h.node ? endName : last.endName,
          reached: h.node ? reached : last.reached,
        });
        continue;
      }
      // Still where the device is: the home and the provider's network.
      if (!last && start && near(start, at) && !h.node) continue;
      stops.push({ id: `${key}-${i}`, ...at, ms, hop: h, end: h.node, endName, reached });
    }
  };
  addStops(route.hops, "hop", 0, node.name, route.reached);
  const onward = route.onward;
  if (onward) {
    const nodeHop = route.reached ? route.hops[route.hops.length - 1] : undefined;
    addStops(onward.hops, "onward", (nodeHop && best(nodeHop)) ?? 0, onward.host, onward.reached);
  }

  for (const s of stops) {
    const place = placeName(s.hop, t.locale);
    const label = s.end ? s.endName : (s.hop.place?.city ?? place ?? s.hop.ip ?? "");
    points.push({
      id: s.id,
      name: `${label} · ${msText(t, s.ms)}`,
      lat: s.lat,
      lon: s.lon,
      state: s.end ? (s.reached ? "connected" : "chosen") : "idle",
      color: s.hop.place?.country ? (countryByCode(s.hop.place.country)?.color ?? null) : null,
    });
  }

  // One packet along the whole route: on each step as long as the step adds to the round trip
  // (a little at least, so every step shows).
  const chain = [...(start ? [{ id: DEVICE_ID, ms: 0 }] : []), ...stops];
  const legs = chain.slice(1).map((s, i) => Math.max(0, s.ms - chain[i]!.ms));
  const total = legs.reduce((a, b) => a + b, 0);
  const floor = Math.max(total, 1) * 0.06;
  const spans = legs.map((l) => Math.max(l, floor));
  const sum = spans.reduce((a, b) => a + b, 0) || 1;
  let at = 0;
  for (const [i, span] of spans.entries()) {
    const start = at;
    at += (span / sum) * (1 - FLOW_REST);
    links.push({
      from: chain[i]!.id,
      to: chain[i + 1]!.id,
      kind: "connector",
      flow: { start, end: at, cycle: FLOW_CYCLE },
    });
  }
  return { points, links };
}

/** The theme's colors, as they are now (light or dark). */
function paletteOf(el: Element): GlobePalette {
  const s = getComputedStyle(el);
  const v = (name: string) => s.getPropertyValue(name).trim();
  return {
    ocean: v("--md-outline"),
    land: v("--md-on-surface-variant"),
    node: v("--country-none"),
    chosen: v("--md-primary"),
    connected: v("--app-success"),
    label: v("--md-on-surface"),
    labelBg: v("--md-surface-container-low"),
    countryColors: Array.from({ length: COUNTRY_COLOR_COUNT }, (_, i) => v(`--country-${i}`)),
  };
}

const wrapLon = (lon: number) => ((((lon + 180) % 360) + 360) % 360) - 180;
const clampTilt = (lat: number) => Math.max(-MAX_TILT, Math.min(MAX_TILT, lat));

/**
 * The globe with the route: turned by dragging (or the arrow keys), closer with a pinch, Ctrl and
 * the wheel, or + and -; it turns to show the whole route whenever that changes.
 */
function RouteGlobe({ scene, label }: { scene: Scene; label: string }) {
  const t = useT();
  const still = useMediaQuery("(prefers-reduced-motion: reduce)");
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const home = useMemo(
    // As close as shows the route: one within a continent fills the globe's box.
    () => viewOf(scene.points, undefined, ROUTE_ZOOM),
    // Only where they are matters.
    [scene.points.map((p) => `${p.lat},${p.lon}`).join(";")],
  );
  const viewRef = useRef<GlobeView>({ ...home });
  const targetRef = useRef<GlobeView | null>(null);
  const sizeRef = useRef({ width: 0, height: 0 });
  const pointersRef = useRef(new Map<number, { x: number; y: number }>());
  const sceneRef = useRef(scene);
  sceneRef.current = scene;
  const stillRef = useRef(still);
  stillRef.current = still;
  const frameRef = useRef(0);
  const lastRef = useRef(0);
  const kickRef = useRef<() => void>(() => {});

  useEffect(() => {
    const frame = (now: number) => {
      frameRef.current = 0;
      const canvas = canvasRef.current;
      const ctx = canvas?.getContext("2d");
      const { width, height } = sizeRef.current;
      if (!canvas || !ctx || width === 0 || height === 0) return;
      const still = stillRef.current;
      const dt = Math.min(64, lastRef.current ? now - lastRef.current : 16);
      lastRef.current = now;
      const v = viewRef.current;
      let moving = false;
      const target = targetRef.current;
      if (target && pointersRef.current.size === 0) {
        const dLon = wrapLon(target.lon - v.lon);
        const dLat = target.lat - v.lat;
        const dZoom = target.zoom - v.zoom;
        const k = still ? 1 : 1 - Math.pow(0.88, dt / 16);
        v.lon = wrapLon(v.lon + dLon * k);
        v.lat += dLat * k;
        v.zoom += dZoom * k;
        if (Math.abs(dLon) < 0.05 && Math.abs(dLat) < 0.05 && Math.abs(dZoom) < 0.002) {
          Object.assign(v, target);
          targetRef.current = null;
        } else moving = true;
      }
      const { points, links } = sceneRef.current;
      const animated = !still && links.some((l) => l.kind !== "tunnel");
      const dpr = window.devicePixelRatio || 1;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      drawGlobe(ctx, {
        width,
        height,
        cx: width / 2,
        cy: height / 2,
        radius: Math.min(width, height) * 0.44,
        spacing: width >= 480 ? 6 : 5,
        labelFont: `500 12px ${getComputedStyle(document.body).fontFamily}`,
        view: v,
        points,
        links,
        palette: paletteOf(canvas),
        time: still ? null : now,
        keepClear: [],
        highlight: null,
      });
      if (moving || animated) frameRef.current = requestAnimationFrame(frame);
      else lastRef.current = 0;
    };
    kickRef.current = () => {
      if (frameRef.current === 0) frameRef.current = requestAnimationFrame(frame);
    };
    return () => {
      cancelAnimationFrame(frameRef.current);
      frameRef.current = 0;
      kickRef.current = () => {};
    };
  }, []);

  // Drawn again whenever what it shows changes.
  useEffect(() => kickRef.current());

  // A new route: turn to show it all.
  useEffect(() => {
    targetRef.current = home;
    kickRef.current();
  }, [home]);

  // The canvas follows its box, in device pixels.
  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const observer = new ResizeObserver(() => {
      const box = canvas.getBoundingClientRect();
      const dpr = window.devicePixelRatio || 1;
      sizeRef.current = { width: box.width, height: box.height };
      canvas.width = Math.round(box.width * dpr);
      canvas.height = Math.round(box.height * dpr);
      kickRef.current();
    });
    observer.observe(canvas);
    return () => observer.disconnect();
  }, []);

  /** Closer or farther by a factor. */
  const zoomBy = useCallback((factor: number) => {
    const v = viewRef.current;
    const base = targetRef.current ?? v;
    targetRef.current = null;
    v.lat = base.lat;
    v.lon = base.lon;
    v.zoom = Math.max(MIN_ZOOM, Math.min(MAX_ZOOM, v.zoom * factor));
    kickRef.current();
  }, []);

  // Ctrl + wheel (and a touchpad's pinch) zooms; the wheel alone scrolls the dialog.
  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const onWheel = (e: WheelEvent) => {
      if (!e.ctrlKey) return;
      e.preventDefault();
      zoomBy(Math.exp(-e.deltaY * 0.01));
    };
    canvas.addEventListener("wheel", onWheel, { passive: false });
    return () => canvas.removeEventListener("wheel", onWheel);
  }, [zoomBy]);

  const onPointerDown = (e: PointerEvent<HTMLCanvasElement>) => {
    if (e.pointerType === "mouse" && e.button !== 0) return;
    e.currentTarget.setPointerCapture(e.pointerId);
    pointersRef.current.set(e.pointerId, { x: e.clientX, y: e.clientY });
    targetRef.current = null;
  };
  const onPointerMove = (e: PointerEvent<HTMLCanvasElement>) => {
    const pointers = pointersRef.current;
    const before = pointers.get(e.pointerId);
    if (!before) return;
    const v = viewRef.current;
    if (pointers.size === 2) {
      const other = [...pointers].find(([id]) => id !== e.pointerId)![1];
      const was = Math.hypot(before.x - other.x, before.y - other.y);
      const now = Math.hypot(e.clientX - other.x, e.clientY - other.y);
      if (was > 0) v.zoom = Math.max(MIN_ZOOM, Math.min(MAX_ZOOM, v.zoom * (now / was)));
    } else {
      const { width, height } = sizeRef.current;
      const radius = Math.min(width, height) * 0.44 * v.zoom;
      v.lon = wrapLon(v.lon - (e.clientX - before.x) / radius / DEG);
      v.lat = clampTilt(v.lat + (e.clientY - before.y) / radius / DEG);
    }
    pointers.set(e.pointerId, { x: e.clientX, y: e.clientY });
    kickRef.current();
  };
  const onPointerUp = (e: PointerEvent<HTMLCanvasElement>) => {
    pointersRef.current.delete(e.pointerId);
    kickRef.current();
  };
  const onKeyDown = (e: KeyboardEvent<HTMLCanvasElement>) => {
    if (e.key === "+" || e.key === "=" || e.key === "-") {
      e.preventDefault();
      zoomBy(e.key === "-" ? 1 / 1.25 : 1.25);
      return;
    }
    const step = { ArrowLeft: [0, -15], ArrowRight: [0, 15], ArrowUp: [10, 0], ArrowDown: [-10, 0] }[e.key];
    if (!step) return;
    e.preventDefault();
    const from = targetRef.current ?? viewRef.current;
    targetRef.current = { lat: clampTilt(from.lat + step[0]!), lon: wrapLon(from.lon + step[1]!), zoom: from.zoom };
    kickRef.current();
  };

  return (
    <div className="route-globe">
      <canvas
        ref={canvasRef}
        className="globe-canvas"
        role="img"
        tabIndex={0}
        aria-label={label}
        title={t("home.map.drag")}
        onPointerDown={onPointerDown}
        onPointerMove={onPointerMove}
        onPointerUp={onPointerUp}
        onPointerCancel={onPointerUp}
        onLostPointerCapture={onPointerUp}
        onKeyDown={onKeyDown}
      />
    </div>
  );
}

/**
 * The steps of the route, as a list down from where it starts (this device, or the node);
 * `endName` names its end (the node, or the site).
 */
function HopList({ hops, endName, label }: { hops: RouteHop[]; endName: string; label: string }) {
  const t = useT();
  // What each answering hop adds to the one before it; the step that adds the most stands out.
  const added = new Map<RouteHop, number>();
  let before = 0;
  for (const h of hops) {
    const ms = best(h);
    if (ms === null) continue;
    added.set(h, ms - before);
    before = Math.max(before, ms);
  }
  const slowest = [...added].reduce<[RouteHop, number] | null>((a, b) => (!a || b[1] > a[1] ? b : a), null);
  return (
    <ol className="route-hops" aria-label={label}>
      {hops.map((h, i) => {
        const ms = best(h);
        const plus = added.get(h) ?? 0;
        const slow = slowest?.[0] === h && plus >= 20;
        const title = h.node
          ? endName
          : !h.ip
            ? t("home.route.noAnswer")
            : h.private
              ? t("home.route.local")
              : (placeName(h, t.locale) ?? t("home.route.unknownPlace"));
        const details = !h.ip
          ? t("home.route.noAnswerText")
          : [h.ip, h.place?.isp, h.place?.asn, h.ttl === null ? t("home.route.overTcp") : null]
              .filter(Boolean)
              .join(" · ");
        const flag = h.place?.country && flagUrl(h.place.country) ? h.place.country : null;
        return (
          <li key={i} className={["route-hop", h.node && "node", !h.ip && "silent"].filter(Boolean).join(" ")}>
            <span className="route-hop-ttl label-medium" aria-hidden="true">
              {h.ttl ?? "·"}
            </span>
            {flag ? <PlaceAvatar country={flag} /> : null}
            <span className="list-text">
              <span className="title-small">{title}</span>
              <span className="body-small list-supporting">{details}</span>
            </span>
            {ms !== null && (
              <span className="route-hop-ms">
                <span className="label-large">{msText(t, ms)}</span>
                {plus >= 1 && i > 0 && (
                  <span className={slow ? "body-small slow" : "body-small"} title={slow ? t("home.route.slowest") : undefined}>
                    {t("home.route.added", { ms: msText(t, plus) })}
                  </span>
                )}
              </span>
            )}
          </li>
        );
      })}
    </ol>
  );
}

/** The site last traced to, if any. */
function savedSite(): string {
  try {
    return localStorage.getItem(SITE_KEY) ?? "";
  } catch {
    return "";
  }
}

function saveSite(site: string) {
  try {
    if (site) localStorage.setItem(SITE_KEY, site);
    else localStorage.removeItem(SITE_KEY);
  } catch {
    // Not kept: typed in again next time.
  }
}

/** How the route goes on from the node to a site: its summary, and its steps. */
function OnwardPart({ onward, node, nodeMs }: { onward: RouteOnward; node: NodeItem; nodeMs: number | null }) {
  const t = useT();
  const last = onward.hops[onward.hops.length - 1];
  const ms = onward.reached && last ? best(last) : null;
  return (
    <>
      <SectionTitle>{t("home.route.onward.title", { name: node.name, host: onward.host })}</SectionTitle>
      <Hint>
        {ms !== null
          ? t("home.route.onward.summary", { count: onward.hops.length, ms: msText(t, ms), name: node.name, host: onward.host })
          : t("home.route.onward.unreached", { host: onward.host })}
        {ms !== null && nodeMs !== null && "\n" + t("home.route.onward.total", { ms: msText(t, nodeMs + ms), host: onward.host })}
      </Hint>
      <HopList hops={onward.hops} endName={onward.host} label={t("home.route.onward.steps", { host: onward.host })} />
    </>
  );
}

/** Trace the route to `node` (as soon as it opens, and again on asking) and show it. */
export function RouteDialog({ node, onClose }: { node: NodeItem; onClose: () => void }) {
  const t = useT();
  const device = useDevicePosition(true);
  const [route, setRoute] = useState<RouteTrace | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [tracing, setTracing] = useState(false);
  // The site typed in, and the one the route shown (or being traced) goes on to.
  const [site, setSite] = useState(savedSite);
  const siteRef = useRef(site);
  siteRef.current = site;
  const run = useRef(0);

  const trace = useCallback(async () => {
    const mine = ++run.current;
    const url = siteRef.current.trim();
    saveSite(url);
    setTracing(true);
    setError(null);
    try {
      const r = await api.traceRoute(node.id, url || undefined);
      if (run.current === mine) setRoute(r);
    } catch (e) {
      if (run.current === mine) setError(errorText(e));
    } finally {
      if (run.current === mine) setTracing(false);
    }
  }, [node.id]);

  useEffect(() => {
    void trace();
    return () => {
      // Closed: what comes back later is dropped.
      run.current++;
    };
  }, [trace]);

  const scene = useMemo(() => sceneOf(t, node, route, device), [t, node, route, device]);
  const last = route?.hops[route.hops.length - 1];
  const total = route?.reached && last ? best(last) : null;
  const hops = route?.hops.length ?? 0;
  const onward = route?.onward ?? null;
  return (
    <Dialog
      title={t("home.route.title", { name: node.name })}
      dismissText={t("common.close")}
      fullScreenWhenCompact
      wide
      onDismiss={onClose}
      headerAction={<IconButton icon="sync" label={t("home.route.again")} disabled={tracing} onClick={() => void trace()} />}
    >
      {tracing && <LinearProgress label={t("home.route.tracing")} />}
      <div className="route-site">
        <TextField
          label={t("home.route.site")}
          hint={t("home.route.siteHint", { name: node.name })}
          placeholder="youtube.com"
          value={site}
          leadingIcon="language"
          type="url"
          inputMode="url"
          disabled={tracing}
          onChange={setSite}
          onEnter={() => void trace()}
        />
        <Button variant="tonal" icon="route" disabled={tracing} onClick={() => void trace()}>
          {t("home.route.trace")}
        </Button>
      </div>
      <RouteGlobe
        scene={scene}
        label={
          onward
            ? t("home.route.onward.label", { name: node.name, host: onward.host })
            : t("home.route.label", { name: node.name })
        }
      />
      {route && (
        <Hint>
          {total !== null
            ? t("home.route.summary", { count: hops, ms: msText(t, total), host: route.host })
            : t("home.route.unreached", { host: route.host })}
        </Hint>
      )}
      {error && <Hint className="route-error">{t("home.route.failed", { error })}</Hint>}
      {route && <HopList hops={route.hops} endName={node.name} label={t("home.route.steps")} />}
      {onward && <OnwardPart onward={onward} node={node} nodeMs={total} />}
      {route?.notes.map((n) => (
        <Hint key={n}>{n}</Hint>
      ))}
      {route && (
        <Hint>{onward ? t("home.route.onward.approximate", { name: node.name }) : t("home.route.approximate")}</Hint>
      )}
    </Dialog>
  );
}
