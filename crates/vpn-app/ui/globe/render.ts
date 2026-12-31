// Drawing the Home page's globe: an orthographic view of the Earth as a field of dots fixed to
// the sphere (so they turn with it), with countries' borders, the servers on it and arcs between
// the ones linked; a country under the pointer stands out in its own color.
import { allCountries, inCountry, type Country } from "./countries";
import { isLand } from "./world";

const DEG = Math.PI / 180;

/** Where the light comes from, in view space (x right, y up, z toward the viewer). */
const LIGHT = normalize([-0.45, 0.55, 0.7]);

/** The point the view looks at, in degrees. */
export interface GlobeView {
  lat: number;
  lon: number;
  /** 1 shows the whole Earth; more is closer. */
  zoom: number;
}

/** A server on the globe. */
export interface GlobePoint {
  id: string;
  name: string;
  lat: number;
  lon: number;
  /** What this device connects through: `connected` while it does, `chosen` until then. */
  state: "idle" | "chosen" | "connected";
  /** Its country's map color (see `Country.color`); null where the country isn't on the map. */
  color: number | null;
  /**
   * This device rather than a server: marked as where it is, in its `state`'s color (`chosen`
   * while not connected), whatever the country.
   */
  device?: boolean;
}

/**
 * Traffic from one point to another: a connector, a split routing's exit, or this device's
 * tunnel to the server it connects through (`live` while connected: traffic moves on it).
 */
export interface GlobeLink {
  from: string;
  to: string;
  kind: "connector" | "routing" | "tunnel";
  live?: boolean;
  /**
   * One packet crosses it in a part of a repeating cycle, from `start` to `end` (0 to 1), rather
   * than packets crossing it all the time: links one after another show a packet going along
   * them, taking as long on each as it does.
   */
  flow?: { start: number; end: number; cycle: number };
  /**
   * Drawn in this color (line, glow and traffic) rather than its ends', over the links without
   * one: the route this device's traffic takes while connected.
   */
  color?: string;
}

/** The colors, from the theme. */
export interface GlobePalette {
  ocean: string;
  land: string;
  /** A server whose country isn't on the map. */
  node: string;
  chosen: string;
  connected: string;
  label: string;
  labelBg: string;
  /** One per country map color (see `Country.color`). */
  countryColors: string[];
}

/** A rectangle on the canvas, in CSS pixels. */
export interface Box {
  x: number;
  y: number;
  w: number;
  h: number;
}

export interface GlobeFrame {
  /** CSS pixels. */
  width: number;
  height: number;
  /** Where the globe's middle is, and its radius at zoom 1, in CSS pixels. */
  cx: number;
  cy: number;
  radius: number;
  /** How far apart the dots are, about, in CSS pixels. */
  spacing: number;
  /** The servers' names. */
  labelFont: string;
  view: GlobeView;
  points: GlobePoint[];
  links: GlobeLink[];
  palette: GlobePalette;
  /** Milliseconds, for what moves on its own; null draws it still. */
  time: number | null;
  /** Where names may not go: what lies over the canvas. */
  keepClear: Box[];
  /** The country under the pointer. */
  highlight: Country | null;
}

type Vec = [number, number, number];

function normalize([x, y, z]: Vec): Vec {
  const l = Math.hypot(x, y, z) || 1;
  return [x / l, y / l, z / l];
}

/** A latitude and longitude as a unit vector (x to 0°E, z to the north pole). */
function toVec(lat: number, lon: number): Vec {
  const p = lat * DEG;
  const l = lon * DEG;
  return [Math.cos(p) * Math.cos(l), Math.cos(p) * Math.sin(l), Math.sin(p)];
}

function toLatLon([x, y, z]: Vec): [number, number] {
  return [Math.asin(Math.max(-1, Math.min(1, z))) / DEG, Math.atan2(y, x) / DEG];
}

/** Turns vectors of the Earth (as `toVec` makes them) into view space for a view. */
function rotation(view: GlobeView) {
  const sl = Math.sin(view.lon * DEG);
  const cl = Math.cos(view.lon * DEG);
  const sp = Math.sin(view.lat * DEG);
  const cp = Math.cos(view.lat * DEG);
  /** x right, y up, z toward the viewer (> 0 seen). */
  return (x: number, y: number, z: number): Vec => {
    const a = x * cl + y * sl;
    return [y * cl - x * sl, cp * z - sp * a, sp * z + cp * a];
  };
}

/** Turns view space back into vectors of the Earth: `rotation`'s inverse. */
function unrotation(view: GlobeView) {
  const sl = Math.sin(view.lon * DEG);
  const cl = Math.cos(view.lon * DEG);
  const sp = Math.sin(view.lat * DEG);
  const cp = Math.cos(view.lat * DEG);
  return (X: number, Y: number, Z: number): Vec => {
    const a = cp * Z - sp * Y;
    return [a * cl - X * sl, a * sl + X * cl, cp * Y + sp * Z];
  };
}

/** Where on the Earth a point of the canvas is, `[lat, lon]`; null off the globe. */
export function pick(view: GlobeView, cx: number, cy: number, radius: number, px: number, py: number): [number, number] | null {
  const R = radius * view.zoom;
  const x = (px - cx) / R;
  const y = (cy - py) / R;
  const rho = x * x + y * y;
  if (rho >= 1) return null;
  return toLatLon(unrotation(view)(x, y, Math.sqrt(1 - rho)));
}

/** Where a point of the sphere is in view space: x right, y up, z toward the viewer (> 0 seen). */
export function project(lat: number, lon: number, view: GlobeView): Vec {
  return rotation(view)(...toVec(lat, lon));
}

/** Points spread evenly over the sphere (a Fibonacci lattice), on land and at sea. */
interface Dots {
  count: number;
  land: Float32Array;
  sea: Float32Array;
}

const DOTS = new Map<number, Dots>();
const DOT_COUNTS = [6_000, 12_000, 24_000, 48_000, 96_000, 192_000];

function dotsOf(count: number): Dots {
  let dots = DOTS.get(count);
  if (dots) return dots;
  const land: number[] = [];
  const sea: number[] = [];
  const golden = Math.PI * (3 - Math.sqrt(5));
  for (let i = 0; i < count; i++) {
    const z = 1 - (2 * (i + 0.5)) / count;
    const r = Math.sqrt(1 - z * z);
    const a = i * golden;
    const x = r * Math.cos(a);
    const y = r * Math.sin(a);
    const [lat, lon] = toLatLon([x, y, z]);
    (isLand(lat, lon) ? land : sea).push(x, y, z);
  }
  dots = { count, land: new Float32Array(land), sea: new Float32Array(sea) };
  DOTS.set(count, dots);
  return dots;
}

/** The land dots of a lattice in a country, found once each. */
const COUNTRY_DOTS = new WeakMap<Country, Map<number, Float32Array>>();

function countryDots(c: Country, count: number): Float32Array {
  let byCount = COUNTRY_DOTS.get(c);
  if (!byCount) COUNTRY_DOTS.set(c, (byCount = new Map()));
  let found = byCount.get(count);
  if (found) return found;
  const { land } = dotsOf(count);
  const inside: number[] = [];
  for (let i = 0; i < land.length; i += 3) {
    const [lat, lon] = toLatLon([land[i]!, land[i + 1]!, land[i + 2]!]);
    if (inCountry(c, lat, lon)) inside.push(land[i]!, land[i + 1]!, land[i + 2]!);
  }
  found = new Float32Array(inside);
  byCount.set(count, found);
  return found;
}

/** The outlines of countries, where seen: one path, broken where they go behind the Earth. */
function outlines(countries: Country[], turn: ReturnType<typeof rotation>, cx: number, cy: number, R: number): Path2D {
  const path = new Path2D();
  for (const c of countries) {
    for (const ring of c.rings) {
      const n = ring.length / 2;
      let open = false;
      for (let k = 0; k <= n; k++) {
        const i = (k % n) * 2;
        const [x, y, z] = turn(...toVec(ring[i]!, ring[i + 1]!));
        if (z <= 0) {
          open = false;
          continue;
        }
        if (open) path.lineTo(cx + x * R, cy - y * R);
        else path.moveTo(cx + x * R, cy - y * R);
        open = true;
      }
    }
  }
  return path;
}

/** How many lattice dots keep them about `spacing` apart on a globe of radius `R`. */
function dotCount(R: number, spacing: number): number {
  const wanted = (4 * Math.PI * R * R) / (spacing * spacing);
  return DOT_COUNTS.find((n) => n >= wanted) ?? DOT_COUNTS[DOT_COUNTS.length - 1]!;
}

/** A number from 0 to 1 for a text, to spread out what moves on links. */
function phase(s: string): number {
  let h = 0;
  for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) >>> 0;
  return (h % 1000) / 1000;
}

/** How strongly lit dots are drawn: a few steps, so each is one path. */
const SHADES = 8;

/** The Earth itself: its disc, and land and sea as dots. */
function drawEarth(ctx: CanvasRenderingContext2D, f: GlobeFrame, R: number, turn: ReturnType<typeof rotation>) {
  const { width: W, height: H, palette, cx, cy } = f;
  ctx.clearRect(0, 0, W, H);
  // The disc: a faint body, and its rim.
  ctx.save();
  ctx.beginPath();
  ctx.arc(cx, cy, R, 0, Math.PI * 2);
  ctx.globalAlpha = 0.05;
  ctx.fillStyle = palette.ocean;
  ctx.fill();
  ctx.globalAlpha = 0.22;
  ctx.lineWidth = 1;
  ctx.strokeStyle = palette.ocean;
  ctx.stroke();
  ctx.restore();

  // The dots: as many as keep them about `spacing` apart, up to a limit; land bigger and lit,
  // the sea half as dense, small and faint.
  const count = dotCount(R, f.spacing);
  const gap = Math.sqrt((4 * Math.PI * R * R) / count);
  const landR = Math.min(2.6, gap * 0.34);
  const seaR = Math.min(1.1, gap * 0.2);
  const landPaths = Array.from({ length: SHADES }, () => new Path2D());
  const seaPaths = Array.from({ length: SHADES }, () => new Path2D());
  const put = (xyz: Float32Array, paths: Path2D[], size: (light: number) => number) => {
    for (let i = 0; i < xyz.length; i += 3) {
      const [x, y, z] = turn(xyz[i]!, xyz[i + 1]!, xyz[i + 2]!);
      if (z <= 0) continue;
      const px = cx + x * R;
      const py = cy - y * R;
      if (px < -4 || py < -4 || px > W + 4 || py > H + 4) continue;
      const light = Math.max(0, x * LIGHT[0] + y * LIGHT[1] + z * LIGHT[2]);
      // Dots shrink toward the edge, as the sphere turns away.
      const r = size(light) * (0.55 + 0.45 * Math.sqrt(z));
      const path = paths[Math.min(SHADES - 1, Math.floor(light * SHADES))]!;
      path.moveTo(px + r, py);
      path.arc(px, py, r, 0, Math.PI * 2);
    }
  };
  put(dotsOf(count / 2).sea, seaPaths, () => seaR);
  put(dotsOf(count).land, landPaths, (light) => landR * (0.75 + 0.25 * light));
  ctx.fillStyle = palette.ocean;
  for (let s = 0; s < SHADES; s++) {
    ctx.globalAlpha = 0.1 + 0.22 * (s / (SHADES - 1));
    ctx.fill(seaPaths[s]!);
  }
  ctx.fillStyle = palette.land;
  for (let s = 0; s < SHADES; s++) {
    ctx.globalAlpha = 0.28 + 0.62 * (s / (SHADES - 1));
    ctx.fill(landPaths[s]!);
  }
  // Borders (and coasts) as fine lines.
  ctx.globalAlpha = 0.42;
  ctx.strokeStyle = palette.land;
  ctx.lineWidth = 0.8;
  ctx.lineJoin = "round";
  ctx.stroke(outlines(allCountries(), turn, cx, cy, R));
  ctx.globalAlpha = 1;
}

/** The Earth as last drawn for each canvas: it only changes as the view does, unlike the rest. */
const EARTH = new WeakMap<CanvasRenderingContext2D, { key: string; canvas: HTMLCanvasElement }>();

export function drawGlobe(ctx: CanvasRenderingContext2D, f: GlobeFrame): void {
  const { width: W, height: H, view, palette, cx, cy } = f;
  ctx.clearRect(0, 0, W, H);
  const R = f.radius * view.zoom;
  const turn = rotation(view);

  // The Earth from the last frame, unless it turned, moved, or changed colors.
  const scale = ctx.getTransform().a;
  const key = [W, H, scale, cx, cy, R, view.lat, view.lon, f.spacing, palette.land, palette.ocean].join("|");
  let earth = EARTH.get(ctx);
  if (!earth || earth.key !== key) {
    const canvas = earth?.canvas ?? document.createElement("canvas");
    canvas.width = ctx.canvas.width;
    canvas.height = ctx.canvas.height;
    const layer = canvas.getContext("2d")!;
    layer.setTransform(scale, 0, 0, scale, 0, 0);
    drawEarth(layer, f, R, turn);
    earth = { key, canvas };
    EARTH.set(ctx, earth);
  }
  ctx.save();
  ctx.setTransform(1, 0, 0, 1, 0, 0);
  ctx.drawImage(earth.canvas, 0, 0);
  ctx.restore();

  // The country under the pointer: its land dots in its color, and its outline glowing.
  if (f.highlight) {
    const color = palette.countryColors[f.highlight.color % palette.countryColors.length]!;
    const count = dotCount(R, f.spacing);
    const gap = Math.sqrt((4 * Math.PI * R * R) / count);
    const dotR = Math.min(2.8, gap * 0.38);
    const dots = countryDots(f.highlight, count);
    const path = new Path2D();
    for (let i = 0; i < dots.length; i += 3) {
      const [x, y, z] = turn(dots[i]!, dots[i + 1]!, dots[i + 2]!);
      if (z <= 0) continue;
      const r = dotR * (0.55 + 0.45 * Math.sqrt(z));
      const px = cx + x * R;
      const py = cy - y * R;
      path.moveTo(px + r, py);
      path.arc(px, py, r, 0, Math.PI * 2);
    }
    ctx.fillStyle = color;
    ctx.globalAlpha = 0.95;
    ctx.fill(path);
    const outline = outlines([f.highlight], turn, cx, cy, R);
    ctx.strokeStyle = color;
    ctx.lineJoin = "round";
    ctx.lineCap = "round";
    ctx.globalAlpha = 0.25;
    ctx.lineWidth = 6;
    ctx.stroke(outline);
    ctx.globalAlpha = 1;
    ctx.lineWidth = 1.6;
    ctx.stroke(outline);
  }

  // Where each server is on screen, if on the side seen.
  const shown = new Map<string, { px: number; py: number; seen: boolean; v: Vec; fill: string }>();
  for (const p of f.points) {
    const v = toVec(p.lat, p.lon);
    const [x, y, z] = turn(...v);
    shown.set(p.id, { px: cx + x * R, py: cy - y * R, seen: z > 0.02, v, fill: fillOf(p, palette) });
  }

  // Links: great-circle arcs rising above the surface, hidden where the Earth is in front; the
  // ones in a color of their own (the route in use) on top.
  ctx.lineCap = "round";
  ctx.lineJoin = "round";
  const links = [...f.links].sort((p, q) => (p.color ? 1 : 0) - (q.color ? 1 : 0));
  for (const link of links) {
    const a = shown.get(link.from);
    const b = shown.get(link.to);
    if (!a || !b) continue;
    const dot = Math.max(-1, Math.min(1, a.v[0] * b.v[0] + a.v[1] * b.v[1] + a.v[2] * b.v[2]));
    const omega = Math.acos(dot);
    if (omega < 1e-4) continue;
    const lift = 0.06 + 0.22 * (omega / Math.PI);
    const steps = Math.max(24, Math.ceil((omega * R) / 3));
    const routing = link.kind === "routing";
    // The tunnel waits, still and dashed, until it is connected.
    const waiting = link.kind === "tunnel" && !link.live;
    // From one end's country color to the other's, across the screen (a gradient between the
    // same two points paints nothing, so a link seen end-on is in the first one's color); the
    // tunnel in the device's color; a link with a color of its own in that.
    let color: string | CanvasGradient = link.color ?? a.fill;
    if (!link.color && link.kind !== "tunnel" && a.fill !== b.fill && Math.hypot(b.px - a.px, b.py - a.py) > 1) {
      color = ctx.createLinearGradient(a.px, a.py, b.px, b.py);
      color.addColorStop(0, a.fill);
      color.addColorStop(1, b.fill);
    }
    const pts: { px: number; py: number; seen: boolean }[] = [];
    const s = Math.sin(omega);
    for (let i = 0; i <= steps; i++) {
      const t = i / steps;
      const k1 = Math.sin((1 - t) * omega) / s;
      const k2 = Math.sin(t * omega) / s;
      const h = 1 + lift * Math.sin(Math.PI * t);
      const [x, y, z] = turn(k1 * a.v[0] + k2 * b.v[0], k1 * a.v[1] + k2 * b.v[1], k1 * a.v[2] + k2 * b.v[2]);
      const sx = x * h;
      const sy = y * h;
      pts.push({ px: cx + sx * R, py: cy - sy * R, seen: z > 0 || sx * sx + sy * sy > 1 });
    }
    const path = new Path2D();
    let open = false;
    for (const p of pts) {
      if (!p.seen) {
        open = false;
        continue;
      }
      if (open) path.lineTo(p.px, p.py);
      else path.moveTo(p.px, p.py);
      open = true;
    }
    ctx.strokeStyle = color;
    // A soft glow under the line; split routing dotted, a tunnel not yet up dashed, the rest solid.
    ctx.globalAlpha = waiting ? 0.08 : 0.14;
    ctx.lineWidth = 6;
    ctx.setLineDash([]);
    ctx.stroke(path);
    ctx.globalAlpha = waiting ? 0.7 : 0.9;
    ctx.lineWidth = routing || link.color ? 2.2 : 1.6;
    ctx.setLineDash(routing ? [0.1, 5] : waiting ? [5, 5] : []);
    ctx.stroke(path);
    ctx.setLineDash([]);

    // Traffic: a dot or two with a fading tail, going from one end to the other.
    if (f.time !== null && !waiting) {
      const tail = Math.max(3, Math.round(steps * 0.08));
      ctx.fillStyle = color;
      /** A packet `t` of the way along, its tail behind it. */
      const packet = (t: number) => {
        const head = Math.round(t * steps);
        for (let j = tail; j >= 0; j--) {
          const p = pts[head - j];
          if (!p?.seen) continue;
          ctx.globalAlpha = 1 - j / (tail + 1);
          ctx.beginPath();
          ctx.arc(p.px, p.py, j === 0 ? 3 : 2.2 * (1 - j / (tail + 1)) + 0.6, 0, Math.PI * 2);
          ctx.fill();
        }
      };
      if (link.flow) {
        const { start, end, cycle } = link.flow;
        const t = ((f.time % cycle) / cycle - start) / Math.max(1e-6, end - start);
        if (t >= 0 && t <= 1) packet(t);
      } else {
        const packets = omega > 0.6 ? 2 : 1;
        for (let k = 0; k < packets; k++)
          packet((f.time / (1600 + omega * 900) + phase(link.from + link.to + link.kind) + k / packets) % 1);
      }
      ctx.globalAlpha = 1;
    }
  }

  // Servers, the one in use last so it is on top.
  const order = [...f.points].sort((p, q) => (p.state === "idle" ? 0 : 1) - (q.state === "idle" ? 0 : 1));
  const marks: Mark[] = [];
  for (const p of order) {
    const s = shown.get(p.id)!;
    if (!s.seen) continue;
    // This device: a dot in its state's color with a hole, on a wide soft halo (it is only
    // roughly there).
    if (p.device) {
      const r = 5;
      ctx.globalAlpha = 0.16;
      ctx.fillStyle = s.fill;
      ctx.beginPath();
      ctx.arc(s.px, s.py, r * 3.2, 0, Math.PI * 2);
      ctx.fill();
      ctx.globalAlpha = 1;
      ctx.fillStyle = palette.labelBg;
      ctx.beginPath();
      ctx.arc(s.px, s.py, r + 2, 0, Math.PI * 2);
      ctx.fill();
      ctx.fillStyle = s.fill;
      ctx.beginPath();
      ctx.arc(s.px, s.py, r, 0, Math.PI * 2);
      ctx.fill();
      ctx.fillStyle = palette.labelBg;
      ctx.beginPath();
      ctx.arc(s.px, s.py, r * 0.4, 0, Math.PI * 2);
      ctx.fill();
      marks.push({ p, px: s.px, py: s.py, r: r + 2, color: s.fill });
      continue;
    }
    // The dot in its country's color (as hovered), gray where that isn't known; the one in use
    // keeps its state's color for its ring, pulses and name.
    const fill = s.fill;
    const color = p.state === "connected" ? palette.connected : p.state === "chosen" ? palette.chosen : fill;
    const mine = p.state !== "idle";
    const r = mine ? 5.5 : 4;
    // While connected, rings go out of it.
    if (p.state === "connected" && f.time !== null) {
      ctx.strokeStyle = color;
      ctx.lineWidth = 1.5;
      for (let k = 0; k < 2; k++) {
        const t = (f.time / 1800 + k / 2) % 1;
        ctx.globalAlpha = 0.6 * (1 - t);
        ctx.beginPath();
        ctx.arc(s.px, s.py, r + 4 + t * 22, 0, Math.PI * 2);
        ctx.stroke();
      }
    }
    // A glow, a ring for the one in use, and the dot on a halo of the background.
    ctx.globalAlpha = mine ? 0.22 : 0.16;
    ctx.fillStyle = fill;
    ctx.beginPath();
    ctx.arc(s.px, s.py, r * 2.4, 0, Math.PI * 2);
    ctx.fill();
    if (mine) {
      ctx.globalAlpha = 0.9;
      ctx.strokeStyle = color;
      ctx.lineWidth = 1.5;
      ctx.beginPath();
      ctx.arc(s.px, s.py, r + 4, 0, Math.PI * 2);
      ctx.stroke();
    }
    ctx.globalAlpha = 1;
    ctx.fillStyle = palette.labelBg;
    ctx.beginPath();
    ctx.arc(s.px, s.py, r + 1.5, 0, Math.PI * 2);
    ctx.fill();
    ctx.fillStyle = fill;
    ctx.beginPath();
    ctx.arc(s.px, s.py, r, 0, Math.PI * 2);
    ctx.fill();
    marks.push({ p, px: s.px, py: s.py, r: mine ? r + 5.5 : r + 1.5, color });
  }
  drawLabels(ctx, f, marks);
}

/**
 * A server's color: its country's map color (as hovered), gray where that isn't known. This
 * device's: its state's.
 */
function fillOf(p: GlobePoint, palette: GlobePalette): string {
  if (p.device) return p.state === "connected" ? palette.connected : palette.chosen;
  return p.color === null ? palette.node : palette.countryColors[p.color % palette.countryColors.length]!;
}

interface Mark {
  p: GlobePoint;
  px: number;
  py: number;
  /** How far the mark reaches from its middle. */
  r: number;
  color: string;
}

const overlaps = (a: Box, b: Box) => a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h;

/**
 * The servers' names, on a backdrop beside their mark: to the right, else the left, above or
 * below; one that fits nowhere is left out (the one in use goes first).
 */
function drawLabels(ctx: CanvasRenderingContext2D, f: GlobeFrame, marks: Mark[]) {
  ctx.font = f.labelFont;
  ctx.textAlign = "left";
  ctx.textBaseline = "middle";
  const padX = 6;
  const h = 20;
  // The marks themselves stay uncovered.
  const placed: Box[] = [...f.keepClear, ...marks.map(({ px, py, r }) => ({ x: px - r, y: py - r, w: r * 2, h: r * 2 }))];
  for (const { p, px, py, r, color } of [...marks].reverse()) {
    const name = p.name.length > 24 ? `${p.name.slice(0, 23)}…` : p.name;
    const w = ctx.measureText(name).width + padX * 2;
    const gap = r + 4;
    const tries: Box[] = [
      { x: px + gap, y: py - h / 2, w, h },
      { x: px - gap - w, y: py - h / 2, w, h },
      { x: px - w / 2, y: py - gap - h, w, h },
      { x: px - w / 2, y: py + gap, w, h },
    ];
    const box = tries.find(
      (b) => b.x >= 2 && b.y >= 2 && b.x + b.w <= f.width - 2 && b.y + b.h <= f.height - 2 && !placed.some((o) => overlaps(o, b)),
    );
    if (!box) continue;
    placed.push(box);
    ctx.globalAlpha = 0.9;
    ctx.fillStyle = f.palette.labelBg;
    ctx.beginPath();
    ctx.roundRect(box.x, box.y, box.w, box.h, 6);
    ctx.fill();
    ctx.globalAlpha = 1;
    if (p.state !== "idle") {
      ctx.strokeStyle = color;
      ctx.lineWidth = 1;
      ctx.stroke();
    }
    ctx.fillStyle = p.state === "idle" ? f.palette.label : color;
    ctx.fillText(name, box.x + padX, box.y + h / 2 + 0.5);
  }
}

export const MIN_ZOOM = 1;
export const MAX_ZOOM = 4;

/**
 * The view that shows these points: looking at `center` if given, else at their middle, and as
 * close as still shows them all, up to `closest`.
 */
export function viewOf(
  points: { lat: number; lon: number }[],
  center?: { lat: number; lon: number },
  closest = 1.15,
): GlobeView {
  if (points.length === 0) return { lat: 25, lon: 20, zoom: MIN_ZOOM };
  let at = center;
  if (!at) {
    const sum: Vec = [0, 0, 0];
    for (const p of points) {
      const v = toVec(p.lat, p.lon);
      sum[0] += v[0];
      sum[1] += v[1];
      sum[2] += v[2];
    }
    const [lat, lon] = Math.hypot(...sum) < 1e-6 ? [points[0]!.lat, points[0]!.lon] : toLatLon(normalize(sum));
    at = { lat, lon };
  }
  // Tilted no further than a little past the tropics to the south, and never over a pole.
  const view = { lat: Math.max(-50, Math.min(60, at.lat)), lon: at.lon, zoom: MIN_ZOOM };
  // How far from the middle the farthest point is, at zoom 1; one on the far side needs it all.
  let far = 0;
  for (const p of points) {
    const [x, y, z] = project(p.lat, p.lon, view);
    far = Math.max(far, z < 0.2 ? 1 : Math.hypot(x, y));
  }
  // By default never so close that the Earth stops looking round: closer is a pinch or a click away.
  const zoom = points.length === 1 ? 1.15 : 0.55 / Math.max(far, 0.05);
  return { ...view, zoom: Math.max(MIN_ZOOM, Math.min(closest, zoom)) };
}

/** Halfway between two points along the great circle; null for (nearly) opposite ones. */
export function midpoint(a: { lat: number; lon: number }, b: { lat: number; lon: number }): { lat: number; lon: number } | null {
  const u = toVec(a.lat, a.lon);
  const v = toVec(b.lat, b.lon);
  const sum: Vec = [u[0] + v[0], u[1] + v[1], u[2] + v[2]];
  if (Math.hypot(...sum) < 1e-3) return null;
  const [lat, lon] = toLatLon(normalize(sum));
  return { lat, lon };
}
