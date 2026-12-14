// The Home page's globe: the servers this account may use, on a dotted Earth that
// turns when dragged, with arcs where traffic goes from one to another (connectors and split
// routing's exits, which only admins see), and countries' borders: the one under the pointer (or
// tapped) stands out in its color, with its name. Only a picture: it changes nothing.
//
// It is the page's background: the canvas fills the whole page behind its content, and the
// globe's middle is in the room the page leaves free for it (`GlobeWindow`).
import {
  useEffect,
  useMemo,
  useRef,
  type KeyboardEvent,
  type PointerEvent,
  type RefObject,
} from "react";
import type { SessionView, UserItem } from "../api";
import { useApp } from "../context";
import { useT } from "../i18n";
import { flagUrl } from "../dialogs/ConnectionPicker";
import { useMediaQuery } from "../m3/components";
import { countryAt, type Country } from "../globe/countries";
import {
  drawGlobe,
  MAX_ZOOM,
  MIN_ZOOM,
  pick,
  viewOf,
  type GlobeLink,
  type GlobePalette,
  type GlobePoint,
  type GlobeView,
} from "../globe/render";
import { countryPoint } from "../globe/world";
import { countryName } from "./Connection";

const DEG = Math.PI / 180;
/** How far the view may tilt toward a pole, in degrees. */
const MAX_TILT = 75;
/** Degrees per second the globe turns by itself while it has no server to show. */
const IDLE_SPIN = 6;
/** How far a finger may move for a touch to still be a tap, in CSS pixels. */
const TAP_SLOP = 8;

/** Countries' colors, by their map color: deeper on a light theme, lighter on a dark one. */
const COUNTRY_COLORS = {
  light: ["#e8590c", "#2f9e44", "#1c7ed6", "#d6336c", "#f08c00", "#7048e8", "#0c8599"],
  dark: ["#ff922b", "#69db7c", "#74c0fc", "#f783ac", "#ffd43b", "#b197fc", "#66d9e8"],
};

/** Whether a CSS color (`#rrggbb`) is dark. */
function isDark(color: string): boolean {
  const m = /^#?([0-9a-f]{2})([0-9a-f]{2})([0-9a-f]{2})/i.exec(color);
  if (!m) return false;
  const [r, g, b] = m.slice(1).map((h) => parseInt(h, 16) / 255) as [number, number, number];
  return 0.2126 * r + 0.7152 * g + 0.0722 * b < 0.5;
}

interface Scene {
  points: GlobePoint[];
  links: GlobeLink[];
}

/** The servers on the globe, spread a little where several are in one country, and their links. */
function sceneOf(session: SessionView, user: UserItem | undefined, connected: boolean): Scene {
  const points: GlobePoint[] = [];
  const perCountry = new Map<string, number>();
  for (const node of session.nodes) {
    const at = node.country ? countryPoint(node.country) : null;
    // A server whose country isn't known has no place on the globe.
    if (!at) continue;
    const i = perCountry.get(node.country!) ?? 0;
    perCountry.set(node.country!, i + 1);
    // A spiral around the country's point, a few degrees apart: each its own cell.
    const angle = i * 2.4;
    const dist = 4 * Math.sqrt(i);
    const lat = at[0] + Math.sin(angle) * dist;
    const lon = at[1] + (Math.cos(angle) * dist) / Math.max(0.3, Math.cos(at[0] * DEG));
    const mine = user?.node === node.id;
    points.push({ id: node.id, name: node.name, lat, lon, state: mine ? (connected ? "connected" : "chosen") : "idle" });
  }
  const placed = new Set(points.map((p) => p.id));
  const seen = new Set<string>();
  const links: GlobeLink[] = [];
  const add = (from: string, to: string, kind: GlobeLink["kind"]) => {
    const key = `${kind}:${from}:${to}`;
    if (from === to || !placed.has(from) || !placed.has(to) || seen.has(key)) return;
    seen.add(key);
    links.push({ from, to, kind });
  };
  for (const c of session.connectors) add(c.a.node, c.b.node, "connector");
  // Exits through a connector are that connector's arc already.
  for (const r of session.routings) for (const e of r.exits) if (e.node) add(r.node, e.node, "routing");
  return { points, links };
}

/** The theme's colors, as they are now (light or dark). */
function paletteOf(el: Element): GlobePalette {
  const s = getComputedStyle(el);
  const v = (name: string) => s.getPropertyValue(name).trim();
  return {
    ocean: v("--md-outline"),
    land: v("--md-on-surface-variant"),
    link: v("--md-primary"),
    routing: v("--md-tertiary"),
    node: v("--md-primary"),
    chosen: v("--md-primary"),
    connected: v("--app-success"),
    label: v("--md-on-surface"),
    labelBg: v("--md-surface-container-low"),
    countryColors: COUNTRY_COLORS[isDark(v("--md-surface")) ? "dark" : "light"],
  };
}

const wrapLon = (lon: number) => ((((lon + 180) % 360) + 360) % 360) - 180;
const clampTilt = (lat: number) => Math.max(-MAX_TILT, Math.min(MAX_TILT, lat));

/** What is over the globe on the page, which the servers' names stay clear of. */
const OVERLAYS =
  ".top-app-bar > *, .home-fold > :not(.conn-hero):not(.globe-window), .conn-hero > *, .home > :not(.home-fold), .globe-window > *";

/** Where the globe is on the canvas, from the page's layout. */
interface Layout {
  cx: number;
  cy: number;
  /** At zoom 1. */
  radius: number;
}

/** The globe's state, shared by the canvas behind the page and the controls over it. */
export interface NodeGlobe {
  canvasRef: RefObject<HTMLCanvasElement | null>;
  windowRef: RefObject<HTMLDivElement | null>;
  tipRef: RefObject<HTMLDivElement | null>;
  scene: Scene;
  connected: boolean;
  description: string;
  handlers: {
    onPointerDown(e: PointerEvent<HTMLCanvasElement>): void;
    onPointerMove(e: PointerEvent<HTMLCanvasElement>): void;
    onPointerUp(e: PointerEvent<HTMLCanvasElement>): void;
    onPointerLeave(e: PointerEvent<HTMLCanvasElement>): void;
    onKeyDown(e: KeyboardEvent<HTMLCanvasElement>): void;
  };
}

/** The Home page's globe. `active` while it is on screen: it only moves then. */
export function useNodeGlobe({ active, user }: { active: boolean; user: UserItem | undefined }): NodeGlobe {
  const t = useT();
  const { view, tunnel, phase } = useApp();
  const session = view.session;
  /** Logged in: the canvas is there (the effects that need it run again when it comes). */
  const shown = session !== null;
  const connected = phase === "connected" && tunnel.state === "on" && tunnel.user === user?.id;
  const scene = useMemo<Scene>(
    () => (session ? sceneOf(session, user, connected) : { points: [], links: [] }),
    [session, user, connected],
  );
  const still = useMediaQuery("(prefers-reduced-motion: reduce)");
  const wide = useMediaQuery("(min-width: 600px)");

  // Where to look: at the server in use, else the middle of them all, as close as shows them all.
  const focus = scene.points.find((p) => p.state !== "idle");
  // Only where they are matters: a reload with the same servers keeps the view as it is.
  const homeKey = `${focus?.id ?? ""}|${scene.points.map((p) => `${p.lat},${p.lon}`).join(";")}`;
  const home = useMemo<GlobeView>(() => viewOf(scene.points, focus), [homeKey]);

  const canvasRef = useRef<HTMLCanvasElement>(null);
  const windowRef = useRef<HTMLDivElement>(null);
  const viewRef = useRef<GlobeView>({ ...home });
  /** A view being turned to, smoothly. */
  const targetRef = useRef<GlobeView | null>(null);
  /** Degrees per millisecond the globe still turns after a drag. */
  const spinRef = useRef({ lon: 0, lat: 0 });
  /** The pointers down on the globe: one turns it, two pinch it closer or farther. */
  const pointersRef = useRef(new Map<number, { x: number; y: number }>());
  const lastMoveRef = useRef(0);
  const sizeRef = useRef({ width: 0, height: 0 });
  const layoutRef = useRef<Layout>({ cx: 0, cy: 0, radius: 100 });
  const sceneRef = useRef(scene);
  sceneRef.current = scene;
  const settingsRef = useRef({ still, wide, active });
  settingsRef.current = { still, wide, active };
  const frameRef = useRef(0);
  const lastRef = useRef(0);
  const kickRef = useRef<() => void>(() => {});
  /** Where the mouse is over the globe, or where it was tapped, in canvas pixels. */
  const hoverRef = useRef<{ x: number; y: number } | null>(null);
  /** Where the first pointer went down, and how far it has moved since: a tap if not far. */
  const downRef = useRef<{ x: number; y: number; travel: number } | null>(null);
  const tipRef = useRef<HTMLDivElement>(null);
  const localeRef = useRef(t.locale);
  localeRef.current = t.locale;

  // One frame: what moves moves, the globe is drawn, and another frame follows while anything moves.
  useEffect(() => {
    const frame = (now: number) => {
      frameRef.current = 0;
      const canvas = canvasRef.current;
      const ctx = canvas?.getContext("2d");
      const { width, height } = sizeRef.current;
      if (!canvas || !ctx || width === 0 || height === 0) return;
      const { still, wide, active } = settingsRef.current;
      const { points, links } = sceneRef.current;
      const dragging = pointersRef.current.size > 0;
      const dt = Math.min(64, lastRef.current ? now - lastRef.current : 16);
      lastRef.current = now;
      const v = viewRef.current;
      let moving = false;

      const target = targetRef.current;
      if (target && !dragging) {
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
      const spin = spinRef.current;
      if (!dragging && !still && (Math.abs(spin.lon) > 1e-4 || Math.abs(spin.lat) > 1e-4)) {
        v.lon = wrapLon(v.lon + spin.lon * dt);
        v.lat = clampTilt(v.lat + spin.lat * dt);
        const decay = Math.pow(0.94, dt / 16);
        spin.lon *= decay;
        spin.lat *= decay;
        moving = true;
      }
      // With nothing to show, the Earth turns slowly by itself.
      const idle = points.length === 0 && !still && !dragging;
      if (idle) v.lon = wrapLon(v.lon + (IDLE_SPIN * dt) / 1000);

      const animated = !still && (links.length > 0 || points.some((p) => p.state === "connected"));

      // The globe's middle is in the middle of the room left for it, as laid out before any
      // scrolling: it stays put behind the content as that scrolls. As big as the page allows,
      // bleeding off the sides of a narrow one.
      const box = canvas.getBoundingClientRect();
      const page = canvas.closest(".page");
      const scrolled = page?.querySelector(".page-scroll")?.scrollTop ?? 0;
      const free = windowRef.current?.getBoundingClientRect();
      let layout: Layout = { cx: width / 2, cy: height / 2, radius: Math.min(width, height) * 0.44 };
      if (free && free.height > 0) {
        const radius = Math.min(width * 0.54, Math.max(free.height / 2 + 32, height * 0.44));
        const top = free.top - box.top + scrolled;
        // Low enough that the whole globe is on the page, but within its room.
        const cy = Math.min(top + free.height, Math.max(top + free.height / 2, radius + 8));
        layout = { cx: free.left + free.width / 2 - box.left, cy, radius };
      }
      layoutRef.current = layout;
      // The content over it, which the servers' names stay clear of.
      const keepClear = [...(page?.querySelectorAll(OVERLAYS) ?? [])].flatMap((el) => {
        const r = el.getBoundingClientRect();
        return r.width === 0 ? [] : [{ x: r.left - box.left - 4, y: r.top - box.top - 4, w: r.width + 8, h: r.height + 8 }];
      });
      // The country under the pointer, but not while it turns the globe.
      const hover = dragging ? null : hoverRef.current;
      const at = hover ? pick(v, layout.cx, layout.cy, layout.radius, hover.x, hover.y) : null;
      const highlight = at ? countryAt(at[0], at[1]) : null;
      showTip(tipRef.current, highlight, hover, width, height, localeRef.current);
      const dpr = window.devicePixelRatio || 1;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      drawGlobe(ctx, {
        width,
        height,
        ...layout,
        spacing: wide ? 6 : 5,
        labelFont: `500 12px ${getComputedStyle(document.body).fontFamily}`,
        view: v,
        points,
        links,
        palette: paletteOf(canvas),
        time: still ? null : now,
        keepClear,
        highlight,
      });
      if (active && (moving || idle || animated)) frameRef.current = requestAnimationFrame(frame);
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

  // Drawn again whenever what it shows, the theme or the room for it changes.
  useEffect(() => {
    if (active) kickRef.current();
  });

  // Another server in use (or the first data): turn to it.
  useEffect(() => {
    targetRef.current = home;
    kickRef.current();
  }, [home]);

  // The canvas follows its box, in device pixels; the room left for the globe moves it.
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
    if (windowRef.current) observer.observe(windowRef.current);
    // Names keep clear of the content, which moves as the page scrolls.
    const scroller = canvas.closest(".page")?.querySelector(".page-scroll");
    const onScroll = () => kickRef.current();
    scroller?.addEventListener("scroll", onScroll, { passive: true });
    return () => {
      observer.disconnect();
      scroller?.removeEventListener("scroll", onScroll);
    };
  }, [shown]);

  // A theme switch changes the colors without React knowing.
  useEffect(() => {
    const observer = new MutationObserver(() => kickRef.current());
    observer.observe(document.documentElement, { attributes: true });
    const dark = window.matchMedia("(prefers-color-scheme: dark)");
    const redraw = () => kickRef.current();
    dark.addEventListener("change", redraw);
    return () => {
      observer.disconnect();
      dark.removeEventListener("change", redraw);
    };
  }, []);

  /** Closer or farther by a factor, by hand. */
  const zoomBy = (factor: number) => {
    const v = viewRef.current;
    const base = targetRef.current ?? v;
    targetRef.current = null;
    v.lat = base.lat;
    v.lon = base.lon;
    v.zoom = Math.max(MIN_ZOOM, Math.min(MAX_ZOOM, v.zoom * factor));
    kickRef.current();
  };
  const zoomRef = useRef(zoomBy);
  zoomRef.current = zoomBy;

  // Ctrl + wheel (and a touchpad's pinch) zooms; the wheel alone scrolls the page, which is
  // in front of the canvas but lets the pointer through to it where it has nothing.
  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const onWheel = (e: WheelEvent) => {
      e.preventDefault();
      if (e.ctrlKey) {
        zoomRef.current(Math.exp(-e.deltaY * 0.01));
        return;
      }
      const lines = e.deltaMode === WheelEvent.DOM_DELTA_LINE ? 16 : e.deltaMode === WheelEvent.DOM_DELTA_PAGE ? 400 : 1;
      canvas.closest(".page")?.querySelector(".page-scroll")?.scrollBy({ top: e.deltaY * lines });
    };
    canvas.addEventListener("wheel", onWheel, { passive: false });
    return () => canvas.removeEventListener("wheel", onWheel);
  }, [shown]);

  /** Where a pointer is on the canvas. */
  const onCanvas = (e: PointerEvent<HTMLCanvasElement>) => {
    const box = e.currentTarget.getBoundingClientRect();
    return { x: e.clientX - box.left, y: e.clientY - box.top };
  };
  const onPointerDown = (e: PointerEvent<HTMLCanvasElement>) => {
    if (e.pointerType === "mouse" && e.button !== 0) return;
    e.currentTarget.setPointerCapture(e.pointerId);
    if (pointersRef.current.size === 0) downRef.current = { x: e.clientX, y: e.clientY, travel: 0 };
    else downRef.current = null;
    // A touch hides what a tap showed; the mouse shows it again once let go.
    hoverRef.current = null;
    pointersRef.current.set(e.pointerId, { x: e.clientX, y: e.clientY });
    lastMoveRef.current = e.timeStamp;
    targetRef.current = null;
    spinRef.current = { lon: 0, lat: 0 };
    kickRef.current();
  };
  const onPointerMove = (e: PointerEvent<HTMLCanvasElement>) => {
    const pointers = pointersRef.current;
    const before = pointers.get(e.pointerId);
    // The mouse just over the globe: which country it is on.
    if (!before && pointers.size === 0 && e.pointerType === "mouse") {
      hoverRef.current = onCanvas(e);
      kickRef.current();
      return;
    }
    if (!before || (before.x === e.clientX && before.y === e.clientY)) return;
    const down = downRef.current;
    if (down) down.travel = Math.max(down.travel, Math.hypot(e.clientX - down.x, e.clientY - down.y));
    // Not turning it yet: it may still be a tap.
    if (down && down.travel < TAP_SLOP && e.pointerType !== "mouse") return;
    const v = viewRef.current;
    if (pointers.size === 2) {
      // Pinching: as much closer as the fingers spread.
      const other = [...pointers].find(([id]) => id !== e.pointerId)![1];
      const was = Math.hypot(before.x - other.x, before.y - other.y);
      const now = Math.hypot(e.clientX - other.x, e.clientY - other.y);
      if (was > 0) v.zoom = Math.max(MIN_ZOOM, Math.min(MAX_ZOOM, v.zoom * (now / was)));
    } else {
      // The point under the pointer stays under it (near the middle of the globe).
      const radius = layoutRef.current.radius * v.zoom;
      const dLon = -(e.clientX - before.x) / radius / DEG;
      const dLat = (e.clientY - before.y) / radius / DEG;
      v.lon = wrapLon(v.lon + dLon);
      v.lat = clampTilt(v.lat + dLat);
      const dt = Math.max(1, e.timeStamp - lastMoveRef.current);
      const s = spinRef.current;
      s.lon = s.lon * 0.5 + (dLon / dt) * 0.5;
      s.lat = s.lat * 0.5 + (dLat / dt) * 0.5;
    }
    pointers.set(e.pointerId, { x: e.clientX, y: e.clientY });
    lastMoveRef.current = e.timeStamp;
    kickRef.current();
  };
  const onPointerUp = (e: PointerEvent<HTMLCanvasElement>) => {
    const pointers = pointersRef.current;
    if (!pointers.delete(e.pointerId)) return;
    // Let go after holding still, or of one of two fingers: no spin.
    if (pointers.size > 0 || e.timeStamp - lastMoveRef.current > 80) spinRef.current = { lon: 0, lat: 0 };
    // A tap, or the mouse let go: the country there.
    const down = downRef.current;
    if (pointers.size === 0 && e.type === "pointerup" && (e.pointerType === "mouse" || (down && down.travel < TAP_SLOP)))
      hoverRef.current = onCanvas(e);
    if (pointers.size === 0) downRef.current = null;
    kickRef.current();
  };
  const onPointerLeave = (e: PointerEvent<HTMLCanvasElement>) => {
    if (e.pointerType !== "mouse" || pointersRef.current.size > 0) return;
    hoverRef.current = null;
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

  const names = new Map((session?.nodes ?? []).map((n) => [n.id, n.name]));
  const description = [
    t("home.map.label"),
    scene.points.map((p) => p.name).join(", "),
    scene.links.map((l) => `${names.get(l.from)} → ${names.get(l.to)}`).join(", "),
  ]
    .filter(Boolean)
    .join(". ");

  return {
    canvasRef,
    windowRef,
    scene,
    connected,
    description,
    tipRef,
    handlers: { onPointerDown, onPointerMove, onPointerUp, onPointerLeave, onKeyDown },
  };
}

/** The globe itself, filling the page behind its content, and the name of the country hovered. */
export function GlobeCanvas({ globe }: { globe: NodeGlobe }) {
  const t = useT();
  const { onPointerDown, onPointerMove, onPointerUp, onPointerLeave, onKeyDown } = globe.handlers;
  return (
    <>
      <canvas
        ref={globe.canvasRef}
        className="globe-canvas"
        data-connected={globe.connected || undefined}
        role="img"
        tabIndex={0}
        aria-label={globe.description}
        title={t("home.map.drag")}
        onPointerDown={onPointerDown}
        onPointerMove={onPointerMove}
        onPointerUp={onPointerUp}
        onPointerCancel={onPointerUp}
        onLostPointerCapture={onPointerUp}
        onPointerLeave={onPointerLeave}
        onKeyDown={onKeyDown}
      />
      <div ref={globe.tipRef} className="globe-tip label-large" hidden aria-hidden="true">
        <img className="globe-tip-flag" alt="" draggable={false} />
        <span />
      </div>
    </>
  );
}

/**
 * The country's name beside the pointer, with its flag; set straight on the element, as it
 * follows the pointer every frame.
 */
function showTip(
  tip: HTMLDivElement | null,
  country: Country | null,
  at: { x: number; y: number } | null,
  width: number,
  height: number,
  locale: string,
) {
  if (!tip) return;
  if (!country || !at) {
    tip.hidden = true;
    return;
  }
  const name = country.code ? countryName(country.code, locale) : country.name;
  const flag = country.code ? flagUrl(country.code) : undefined;
  const label = tip.lastElementChild as HTMLSpanElement;
  const img = tip.firstElementChild as HTMLImageElement;
  if (label.textContent !== name) label.textContent = name;
  img.hidden = !flag;
  if (flag && img.getAttribute("src") !== flag) img.src = flag;
  tip.hidden = false;
  // Below and to the right of the pointer, kept on the canvas.
  const w = tip.offsetWidth;
  const h = tip.offsetHeight;
  const x = Math.min(at.x + 14, width - w - 8);
  const y = at.y + 18 + h > height - 8 ? at.y - h - 12 : at.y + 18;
  tip.style.transform = `translate(${Math.max(8, x)}px, ${Math.max(8, y)}px)`;
}

/** The room the page leaves free for the globe, between what is over it: the globe's middle is in its middle. */
export function GlobeWindow({ globe }: { globe: NodeGlobe }) {
  return <div className="globe-window" ref={globe.windowRef} />;
}
