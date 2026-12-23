// Network globe: groups are hubs spread over a sphere (Fibonacci lattice), each group's items
// sit in a spherical cap around their hub, optional links join items (e.g. same practice site).
// Plain Canvas 2D + hand-rolled 3D projection: no dependency, CSP-friendly.

import { spin, spinControl } from './spin';
import { backgroundControl } from './viewBackground';
export interface SphereItem {
  id: string;
  label: string;
  group: string;
  /** Items sharing the same linkKey are connected */
  linkKey?: string;
  /** Per-item overrides (default: group colour, fixed size, no ring) */
  color?: string;
  size?: number;
  ring?: string;
  /** Activity bar, 0..1: a stick rising from the surface, green → yellow → red with its height */
  bar?: number;
  /** Bar colour override (default: green → red with the height) */
  barColor?: string;
  /** Opacity factor 0..1, to push some items into the background */
  alpha?: number;
  data?: unknown;
}

export type Selection =
  | { kind: 'item'; item: SphereItem }
  | { kind: 'group'; group: string; items: SphereItem[] }
  | null;

export interface SphereOptions {
  onSelect?: (sel: Selection) => void;
  onHover?: (sel: Selection, x: number, y: number) => void;
  /** Disable focus animations (auto-rotation: lib/spin.ts, paused by default under reduced motion) */
  reducedMotion?: boolean;
  /** Hub colour when items carry their own colours (default: one golden-angle hue per group) */
  hubColor?: string;
}

type Vec = [number, number, number];

interface Node {
  kind: 'hub' | 'item';
  pos: Vec;
  group: string;
  color: string;
  size: number;
  item?: SphereItem;
  count?: number;
  /** Displayed bar height, eased towards item.bar */
  barCur?: number;
  // projected
  sx: number;
  sy: number;
  sz: number;
  scale: number;
}

const GOLDEN = Math.PI * (3 - Math.sqrt(5));
/** Camera distance (perspective) */
const D = 3.2;
/** Bar length at full scale, in sphere radii */
const BAR_LEN = 0.45;
const barColor = (b: number) => `hsl(${Math.round(120 * (1 - b))}, 85%, 55%)`;

const norm = (v: Vec): Vec => {
  const l = Math.hypot(v[0], v[1], v[2]) || 1;
  return [v[0] / l, v[1] / l, v[2] / l];
};
const cross = (a: Vec, b: Vec): Vec => [a[1] * b[2] - a[2] * b[1], a[2] * b[0] - a[0] * b[2], a[0] * b[1] - a[1] * b[0]];
const dot = (a: Vec, b: Vec) => a[0] * b[0] + a[1] * b[1] + a[2] * b[2];

// 3x3 rotation matrices, row-major
type Mat = number[];
const IDENTITY: Mat = [1, 0, 0, 0, 1, 0, 0, 0, 1];
const mul = (a: Mat, b: Mat): Mat => {
  const r = new Array(9).fill(0);
  for (let i = 0; i < 3; i++) for (let j = 0; j < 3; j++) for (let k = 0; k < 3; k++) r[i * 3 + j] += a[i * 3 + k] * b[k * 3 + j];
  return r;
};
const apply = (m: Mat, v: Vec): Vec => [
  m[0] * v[0] + m[1] * v[1] + m[2] * v[2],
  m[3] * v[0] + m[4] * v[1] + m[5] * v[2],
  m[6] * v[0] + m[7] * v[1] + m[8] * v[2],
];
/** Rodrigues: rotation of `angle` around unit `axis` */
const axisAngle = (axis: Vec, angle: number): Mat => {
  const [x, y, z] = axis;
  const c = Math.cos(angle), s = Math.sin(angle), t = 1 - c;
  return [t * x * x + c, t * x * y - s * z, t * x * z + s * y, t * x * y + s * z, t * y * y + c, t * y * z - s * x, t * x * z - s * y, t * y * z + s * x, t * z * z + c];
};
/** Keep the matrix a rotation despite float drift (Gram-Schmidt on rows) */
const orthonormalize = (m: Mat): Mat => {
  const a = norm([m[0], m[1], m[2]]);
  let b: Vec = [m[3], m[4], m[5]];
  const d = dot(a, b);
  b = norm([b[0] - d * a[0], b[1] - d * a[1], b[2] - d * a[2]]);
  const c = cross(a, b);
  return [...a, ...b, ...c];
};

/** Distinct, readable colours on a dark background (golden-angle hues) */
export function groupColor(i: number): string {
  return `hsl(${Math.round((i * 137.508) % 360)}, 70%, 62%)`;
}

export class SphereGraph {
  private ctx: CanvasRenderingContext2D;
  private nodes: Node[] = [];
  private hubs = new Map<string, Node>();
  private links: [Node, Node][] = [];
  /** Large sites (hospitals…): links drawn only when one of their members is selected */
  private bigSites = new Map<string, Node[]>();
  static SMALL_SITE = 12;
  private rot: Mat = axisAngle([1, 0, 0], -0.35);
  private zoom = 1;
  /** screen offset of the globe (arrow keys), in CSS pixels */
  private pan = { x: 0, y: 0 };
  /** arrow keys held down, and whether the keyboard talks to this globe */
  private held = new Set<string>();
  private keyShift = false;
  private pointerOver = false;
  private clickedIn = false;
  private lastT = 0;
  private vel = { x: 0, y: 0 };
  private drag: { x: number; y: number; moved: boolean; id: number } | null = null;
  private pinch: { d: number; zoom: number } | null = null;
  private pointers = new Map<number, { x: number; y: number }>();
  private hover: Node | null = null;
  private selected: Node | null = null;
  private highlight: string | null = null;
  private anim: { from: Mat; to: Mat; t0: number } | null = null;
  private raf = 0;
  private idleSince = performance.now();
  private width = 0;
  private height = 0;
  private dpr = 1;
  private ro: ResizeObserver;
  private colors = { text: '#d1d5db', dim: '#6b7280', link: 'rgba(34,211,238,', edge: 'rgba(156,163,175,' };
  private dirty = true;
  /** colours and lettering read again (light and dark switched) */
  retheme() { this.readTheme(); this.dirty = true; }

  private static byCanvas = new WeakMap<HTMLCanvasElement, SphereGraph>();
  /** Instance drawing on this canvas (tools create theirs lazily) */
  static of(canvas: HTMLCanvasElement): SphereGraph | undefined {
    return SphereGraph.byCanvas.get(canvas);
  }

  constructor(private canvas: HTMLCanvasElement, private opts: SphereOptions = {}) {
    SphereGraph.byCanvas.set(canvas, this);
    // Other listeners (full-screen panel) follow selections and data through canvas events
    const user = opts.onSelect;
    this.opts = { ...opts, onSelect: (sel) => { user?.(sel); canvas.dispatchEvent(new CustomEvent('sphereselect', { detail: sel })); } };
    this.ctx = canvas.getContext('2d')!;
    this.readTheme();
    this.ro = new ResizeObserver(() => this.resize());
    this.ro.observe(canvas);
    this.mo.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme', 'class'] });
    this.resize();
    this.bind();
    this.loop = this.loop.bind(this);
    this.raf = requestAnimationFrame(this.loop);
    this.spinOff = spinControl(canvas);
    this.bgOff = backgroundControl(canvas, false);
  }
  private spinOff: () => void;
  private bgOff: () => void;

  private mo = new MutationObserver(() => { this.readTheme(); this.dirty = true; });
  private type = { family: 'ui-monospace, monospace', small: 10 };
  private readTheme() {
    const cs = getComputedStyle(this.canvas);
    const v = (name: string, fallback: string) => cs.getPropertyValue(name).trim() || fallback;
    // Redesigned pages: their own lettering, a little larger
    if (document.documentElement.matches('.topic-theme[data-redone]')) this.type = { family: cs.fontFamily, small: 12 };
    this.colors.text = v('--t-white', '#d1d5db');
    this.colors.dim = v('--t-gray', '#6b7280');
  }

  private resize() {
    const r = this.canvas.getBoundingClientRect();
    this.dpr = Math.min(window.devicePixelRatio || 1, 2);
    this.width = r.width;
    this.height = r.height;
    this.canvas.width = Math.round(r.width * this.dpr);
    this.canvas.height = Math.round(r.height * this.dpr);
    this.dirty = true;
  }

  // ── Data / layout ──

  /** keepSelection: live data, keep the selected item or hub (by id / group name) and its highlight */
  setData(items: SphereItem[], keepSelection = false) {
    const prev = keepSelection && this.selected ? { id: this.selected.item?.id, group: this.selected.group, kind: this.selected.kind } : null;
    const prevHighlight = keepSelection ? this.highlight : null;
    const prevBars = new Map(this.nodes.filter((n) => n.item).map((n) => [n.item!.id, n.barCur ?? 0]));
    const groups = new Map<string, SphereItem[]>();
    for (const it of items) {
      const g = groups.get(it.group) ?? [];
      g.push(it);
      groups.set(it.group, g);
    }
    // Biggest groups first: they get the most evenly spaced hub positions
    const ordered = [...groups.entries()].sort((a, b) => b[1].length - a[1].length);
    const G = ordered.length;
    const N = items.length || 1;
    this.nodes = [];
    this.hubs.clear();
    const byLink = new Map<string, Node[]>();

    ordered.forEach(([name, members], gi) => {
      // Fibonacci lattice point gi of G
      const y = G === 1 ? 0 : 1 - (2 * (gi + 0.5)) / G;
      const r = Math.sqrt(1 - y * y);
      const th = gi * GOLDEN;
      const h: Vec = [Math.cos(th) * r, y, Math.sin(th) * r];
      const color = this.opts.hubColor ?? groupColor(gi);
      const hub: Node = { kind: 'hub', pos: h, group: name, color, size: Math.min(16, 3 + 1.1 * Math.sqrt(members.length)), count: members.length, sx: 0, sy: 0, sz: 0, scale: 1 };
      this.hubs.set(name, hub);
      this.nodes.push(hub);

      // Cap whose area is ~ the group's share of the sphere
      const share = Math.min(0.9, (0.85 * members.length) / N);
      const capAngle = Math.max(0.06, Math.min(Math.PI / 2.2, Math.acos(1 - 2 * share)));
      const ref: Vec = Math.abs(h[1]) < 0.9 ? [0, 1, 0] : [1, 0, 0];
      const u = norm(cross(h, ref));
      const v = cross(h, u);
      const n = members.length;
      members.forEach((it, i) => {
        // Sunflower pattern inside the cap, leaving a small hole for the hub
        const rr = capAngle * Math.sqrt((i + 1) / (n + 0.5));
        const a = i * GOLDEN;
        const s = Math.sin(rr), c = Math.cos(rr);
        const p = norm([
          h[0] * c + (u[0] * Math.cos(a) + v[0] * Math.sin(a)) * s,
          h[1] * c + (u[1] * Math.cos(a) + v[1] * Math.sin(a)) * s,
          h[2] * c + (u[2] * Math.cos(a) + v[2] * Math.sin(a)) * s,
        ]);
        const node: Node = { kind: 'item', pos: p, group: name, color: it.color ?? color, size: it.size ?? 2.2, item: it, barCur: prevBars.get(it.id) ?? 0, sx: 0, sy: 0, sz: 0, scale: 1 };
        this.nodes.push(node);
        if (it.linkKey) {
          const l = byLink.get(it.linkKey) ?? [];
          l.push(node);
          byLink.set(it.linkKey, l);
        }
      });
    });

    // Same-site links: chain members (n-1 edges instead of n²)
    this.links = [];
    this.bigSites.clear();
    for (const [key, list] of byLink) {
      if (list.length < 2) continue;
      if (list.length <= SphereGraph.SMALL_SITE) for (let i = 1; i < list.length; i++) this.links.push([list[i - 1], list[i]]);
      else this.bigSites.set(key, list);
    }
    this.selected = prev
      ? this.nodes.find((x) => (prev.kind === 'item' ? x.item?.id === prev.id : x.kind === 'hub' && x.group === prev.group)) ?? null
      : null;
    this.highlight = prevHighlight && this.hubs.has(prevHighlight) ? prevHighlight : null;
    this.dirty = true;
    this.canvas.dispatchEvent(new CustomEvent('spheredata'));
  }

  get items(): SphereItem[] {
    return this.nodes.filter((n) => n.kind === 'item').map((n) => n.item!);
  }

  get selection(): Selection {
    return this.selected ? this.selectionOf(this.selected) : null;
  }

  /** Highlight an item from outside (list hover); null clears it */
  setHover(id: string | null) {
    const n = id == null ? null : this.nodes.find((x) => x.item?.id === id) ?? null;
    if (n !== this.hover) { this.hover = n; this.dirty = true; }
  }

  get groups(): { name: string; count: number; color: string }[] {
    return [...this.hubs.values()].map((h) => ({ name: h.group, count: h.count ?? 0, color: h.color }));
  }

  // ── Camera ──

  private focusDir(target: Vec) {
    // Rotation that brings R·target to the viewer (+z)
    const cur = apply(this.rot, target);
    const axis = cross(cur, [0, 0, 1]);
    const len = Math.hypot(...axis);
    const angle = Math.acos(Math.max(-1, Math.min(1, cur[2])));
    const delta = len < 1e-6 ? IDENTITY : axisAngle([axis[0] / len, axis[1] / len, axis[2] / len], angle);
    const to = orthonormalize(mul(delta, this.rot));
    this.vel = { x: 0, y: 0 };
    if (this.opts.reducedMotion) { this.rot = to; this.dirty = true; return; }
    this.anim = { from: this.rot, to, t0: performance.now() };
  }

  focusGroup(name: string) {
    const h = this.hubs.get(name);
    if (!h) return;
    this.highlight = name;
    this.selected = h;
    this.focusDir(h.pos);
    this.opts.onSelect?.(this.selectionOf(h));
  }

  focusItem(id: string) {
    const n = this.nodes.find((x) => x.item?.id === id);
    if (!n) return;
    this.highlight = n.group;
    this.selected = n;
    this.zoom = Math.max(this.zoom, 1.8);
    this.focusDir(n.pos);
    this.opts.onSelect?.(this.selectionOf(n));
  }

  clearSelection() {
    this.selected = null;
    this.highlight = null;
    this.dirty = true;
    this.opts.onSelect?.(null);
  }

  setZoom(z: number) {
    this.zoom = Math.max(0.6, Math.min(5, z));
    this.dirty = true;
  }

  rotateBy(dx: number, dy: number) {
    this.rot = orthonormalize(mul(mul(axisAngle([1, 0, 0], dy), axisAngle([0, 1, 0], dx)), this.rot));
    this.dirty = true;
  }

  private selectionOf(n: Node): Selection {
    if (n.kind === 'item') return { kind: 'item', item: n.item! };
    return { kind: 'group', group: n.group, items: this.nodes.filter((x) => x.kind === 'item' && x.group === n.group).map((x) => x.item!) };
  }

  // ── Input ──

  private bind() {
    const c = this.canvas;
    c.style.touchAction = 'none';
    c.addEventListener('pointerdown', (e) => {
      c.setPointerCapture(e.pointerId);
      this.pointers.set(e.pointerId, { x: e.clientX, y: e.clientY });
      this.anim = null;
      this.idleSince = performance.now();
      if (this.pointers.size === 2) {
        const [a, b] = [...this.pointers.values()];
        this.pinch = { d: Math.hypot(a.x - b.x, a.y - b.y), zoom: this.zoom };
        this.drag = null;
      } else {
        this.drag = { x: e.clientX, y: e.clientY, moved: false, id: e.pointerId };
        this.vel = { x: 0, y: 0 };
      }
    });
    c.addEventListener('pointermove', (e) => {
      if (this.pointers.has(e.pointerId)) this.pointers.set(e.pointerId, { x: e.clientX, y: e.clientY });
      if (this.pinch && this.pointers.size === 2) {
        const [a, b] = [...this.pointers.values()];
        this.setZoom((this.pinch.zoom * Math.hypot(a.x - b.x, a.y - b.y)) / this.pinch.d);
        return;
      }
      if (this.drag && this.drag.id === e.pointerId) {
        const dx = e.clientX - this.drag.x, dy = e.clientY - this.drag.y;
        if (Math.abs(dx) + Math.abs(dy) > 3) this.drag.moved = true;
        const k = 0.005 / this.zoom;
        this.rotateBy(dx * k, dy * k);
        this.vel = { x: dx * k, y: dy * k };
        this.drag.x = e.clientX;
        this.drag.y = e.clientY;
        this.idleSince = performance.now();
        return;
      }
      const r = c.getBoundingClientRect();
      const hit = this.pick(e.clientX - r.left, e.clientY - r.top);
      if (hit !== this.hover) {
        this.hover = hit;
        c.style.cursor = hit ? 'pointer' : 'grab';
        this.dirty = true;
      }
      this.opts.onHover?.(hit ? this.selectionOf(hit) : null, e.clientX - r.left, e.clientY - r.top);
    });
    const end = (e: PointerEvent) => {
      this.pointers.delete(e.pointerId);
      if (this.pointers.size < 2) this.pinch = null;
      if (this.drag && this.drag.id === e.pointerId) {
        if (!this.drag.moved) {
          const r = c.getBoundingClientRect();
          const hit = this.pick(e.clientX - r.left, e.clientY - r.top);
          if (hit) {
            this.selected = hit;
            this.highlight = hit.group;
            this.opts.onSelect?.(this.selectionOf(hit));
          } else this.clearSelection();
          this.dirty = true;
        }
        this.drag = null;
      }
    };
    c.addEventListener('pointerup', end);
    c.addEventListener('pointercancel', end);
    c.addEventListener('pointerleave', () => { if (this.hover) { this.hover = null; this.dirty = true; } this.opts.onHover?.(null, 0, 0); });
    c.addEventListener('wheel', (e) => { e.preventDefault(); this.setZoom(this.zoom * Math.exp(-e.deltaY * 0.0015)); }, { passive: false });
    c.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') { e.preventDefault(); this.clearSelection(); this.idleSince = performance.now(); }
    });
    // Keyboard, to go with the mouse: arrows move the globe across the view, shift+arrows turn it, +/- zoom.
    // Listens on the window so the canvas needs no focus: active while the pointer is over this globe or the
    // last click was in it, never while typing in a field.
    c.addEventListener('pointerenter', () => { this.pointerOver = true; });
    c.addEventListener('pointerleave', () => { this.pointerOver = false; });
    window.addEventListener('pointerdown', this.onWinDown, true);
    window.addEventListener('keydown', this.onKeyDown, true);
    window.addEventListener('keyup', this.onKeyUp, true);
    window.addEventListener('blur', this.onBlur);
  }

  private onWinDown = (e: PointerEvent) => { this.clickedIn = e.target === this.canvas; };
  private onBlur = () => this.held.clear();
  private onKeyUp = (e: KeyboardEvent) => { this.held.delete(e.code); this.keyShift = e.shiftKey; };
  private onKeyDown = (e: KeyboardEvent) => {
    if (e.ctrlKey || e.metaKey || e.altKey || !(this.pointerOver || this.clickedIn) || !this.canvas.getClientRects().length) return;
    const t = e.target as HTMLElement | null;
    if (t && (t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName))) return;
    const zoom = e.key === '+' || e.key === '=' ? 1.2 : e.key === '-' || e.key === '_' ? 1 / 1.2 : 0;
    const arrow = /^Arrow(Left|Right|Up|Down)$/.test(e.code);
    if (!zoom && !arrow && e.key !== '0') return;
    e.preventDefault();
    e.stopPropagation();
    if (e.key === '0' && !e.repeat) { this.recenter(); this.setZoom(1); return; }
    this.keyShift = e.shiftKey;
    this.idleSince = performance.now();
    if (zoom) { this.setZoom(this.zoom * zoom); return; }
    this.held.add(e.code);
    // a quick tap can end before the next frame: move a small step right away
    if (!e.repeat) this.keyMove(0.04, new Set([e.code]));
  };

  private keyMove(dt: number, keys: Set<string> = this.held) {
    const dx = (keys.has('ArrowRight') ? 1 : 0) - (keys.has('ArrowLeft') ? 1 : 0);
    const dy = (keys.has('ArrowDown') ? 1 : 0) - (keys.has('ArrowUp') ? 1 : 0);
    if (!dx && !dy) return;
    this.idleSince = performance.now();
    if (this.keyShift) { this.rotateBy(dx * dt * 1.6, dy * dt * 1.6); return; }
    // arrows move the view, so the globe goes the other way; speed follows the view size
    const sp = Math.min(this.width, this.height) * 0.45 * dt;
    const lim = Math.max(this.width, this.height) * this.zoom;
    this.pan.x = Math.max(-lim, Math.min(lim, this.pan.x - dx * sp));
    this.pan.y = Math.max(-lim, Math.min(lim, this.pan.y - dy * sp));
    this.dirty = true;
  }

  /** Back to the globe centred in the view */
  recenter() { this.pan = { x: 0, y: 0 }; this.dirty = true; }

  private pick(x: number, y: number): Node | null {
    let best: Node | null = null;
    let bestD = Infinity;
    for (const n of this.nodes) {
      if (n.sz < -0.15) continue; // back side
      const r = Math.max(6, n.size * n.scale * (n.kind === 'hub' ? 1 : 1.5) + 3);
      const d = Math.hypot(n.sx - x, n.sy - y);
      // Prefer hubs and front-most nodes on ties
      const score = d - (n.kind === 'hub' ? 4 : 0) - n.sz * 2;
      if (d <= r && score < bestD) { best = n; bestD = score; }
    }
    return best;
  }

  // ── Render ──

  private loop(t: number) {
    this.raf = requestAnimationFrame(this.loop);
    const dt = this.lastT ? Math.min(0.1, (t - this.lastT) / 1000) : 0;
    this.lastT = t;
    if (this.held.size) this.keyMove(dt);
    if (this.anim) {
      const k = Math.min(1, (t - this.anim.t0) / 700);
      const e = k < 0.5 ? 2 * k * k : 1 - Math.pow(-2 * k + 2, 2) / 2;
      // Blend + re-orthonormalize: fine for the short arcs used here
      this.rot = orthonormalize(this.anim.from.map((v, i) => v + (this.anim!.to[i] - v) * e));
      if (k >= 1) { this.rot = this.anim.to; this.anim = null; }
      this.dirty = true;
    } else if (!this.drag && (Math.abs(this.vel.x) > 1e-5 || Math.abs(this.vel.y) > 1e-5)) {
      this.rotateBy(this.vel.x, this.vel.y);
      this.vel.x *= 0.94;
      this.vel.y *= 0.94;
    } else if (spin.factor() > 0 && !this.drag && !this.selected && t - this.idleSince > 2500) {
      this.rotateBy(0.0016 * spin.factor(), 0);
    }
    // Bars grow / shrink smoothly towards their target
    for (const n of this.nodes) {
      if (!n.item) continue;
      const target = n.item.bar ?? 0, cur = n.barCur ?? 0;
      if (Math.abs(target - cur) > 0.003) { n.barCur = this.opts.reducedMotion ? target : cur + (target - cur) * 0.12; this.dirty = true; }
      else if (cur !== target) { n.barCur = target; this.dirty = true; }
    }
    if (this.dirty) { this.draw(); this.dirty = false; }
  }

  private project() {
    const R = (Math.min(this.width, this.height) / 2) * 0.78 * this.zoom;
    const cx = this.width / 2 + this.pan.x, cy = this.height / 2 + this.pan.y;
    for (const n of this.nodes) {
      const [x, y, z] = apply(this.rot, n.pos);
      const s = D / (D - z);
      n.sx = cx + x * R * s;
      n.sy = cy - y * R * s;
      n.sz = z;
      n.scale = s;
    }
    return { R, cx, cy };
  }

  private draw() {
    const { ctx } = this;
    ctx.setTransform(this.dpr, 0, 0, this.dpr, 0, 0);
    ctx.clearRect(0, 0, this.width, this.height);
    if (!this.nodes.length) return;
    const { R, cx, cy } = this.project();

    // Globe outline
    ctx.beginPath();
    ctx.arc(cx, cy, R * (3.2 / 3.2), 0, Math.PI * 2);
    ctx.strokeStyle = 'rgba(34,197,94,0.12)';
    ctx.lineWidth = 1;
    ctx.stroke();

    const depthAlpha = (z: number) => 0.12 + 0.88 * ((z + 1) / 2) ** 1.6;
    const hl = this.highlight;

    // Spokes: item → hub
    ctx.lineWidth = 0.6;
    for (const n of this.nodes) {
      if (n.kind !== 'item') continue;
      const h = this.hubs.get(n.group)!;
      const on = !hl || hl === n.group;
      const a = depthAlpha(Math.min(n.sz, h.sz)) * (on ? 0.35 : 0.06);
      ctx.strokeStyle = `${this.colors.edge}${a.toFixed(3)})`;
      ctx.beginPath();
      ctx.moveTo(n.sx, n.sy);
      ctx.lineTo(h.sx, h.sy);
      ctx.stroke();
    }
    // Same-site links
    ctx.lineWidth = 1;
    for (const [a, b] of this.links) {
      const on = !hl || hl === a.group || hl === b.group;
      const al = depthAlpha(Math.min(a.sz, b.sz)) * (on ? 0.4 : 0.06);
      ctx.strokeStyle = `${this.colors.link}${al.toFixed(3)})`;
      ctx.beginPath();
      ctx.moveTo(a.sx, a.sy);
      ctx.lineTo(b.sx, b.sy);
      ctx.stroke();
    }

    // Selected item's colleagues at a large site: star from the selection
    const sel = this.selected;
    const big = sel?.item?.linkKey ? this.bigSites.get(sel.item.linkKey) : undefined;
    if (sel && big) {
      ctx.lineWidth = 0.8;
      for (const m of big) {
        if (m === sel) continue;
        ctx.strokeStyle = `${this.colors.link}${(depthAlpha(Math.min(m.sz, sel.sz)) * 0.55).toFixed(3)})`;
        ctx.beginPath();
        ctx.moveTo(sel.sx, sel.sy);
        ctx.lineTo(m.sx, m.sy);
        ctx.stroke();
      }
    }

    // Nodes, back to front
    const sorted = [...this.nodes].sort((a, b) => a.sz - b.sz);
    ctx.lineCap = 'round';
    for (const n of sorted) {
      const on = !hl || hl === n.group;
      const b = n.barCur ?? 0;
      if (b > 0.01) {
        // Stick along the surface normal, drawn first so the node caps its base
        const k = 1 + BAR_LEN * b;
        const [x, y, z] = apply(this.rot, [n.pos[0] * k, n.pos[1] * k, n.pos[2] * k]);
        const s = D / (D - z);
        ctx.globalAlpha = depthAlpha(n.sz) * (on ? 0.95 : 0.12) * (n.item?.alpha ?? 1);
        ctx.strokeStyle = n.item?.barColor ?? barColor(b);
        ctx.lineWidth = Math.max(1.5, n.size * n.scale * 0.75);
        ctx.beginPath();
        ctx.moveTo(n.sx, n.sy);
        ctx.lineTo(cx + x * R * s, cy - y * R * s);
        ctx.stroke();
      }
      ctx.globalAlpha = depthAlpha(n.sz) * (on ? 1 : 0.18) * (n.item?.alpha ?? 1);
      ctx.fillStyle = n.color;
      ctx.beginPath();
      ctx.arc(n.sx, n.sy, Math.max(1, n.size * n.scale), 0, Math.PI * 2);
      ctx.fill();
      if (n.item?.ring && n.sz > -0.2) {
        ctx.strokeStyle = n.item.ring;
        ctx.lineWidth = 1.2;
        ctx.stroke();
      }
      if (n === this.selected || n === this.hover) {
        ctx.globalAlpha = 1;
        ctx.strokeStyle = this.colors.text;
        ctx.lineWidth = 1.5;
        ctx.stroke();
      }
    }
    ctx.globalAlpha = 1;

    // Labels: hubs on the front side (selected / biggest / nearest first, no overlaps), plus item names when zoomed in
    ctx.textAlign = 'center';
    ctx.textBaseline = 'bottom';
    const placed: [number, number, number, number][] = [];
    const free = (x0: number, y0: number, x1: number, y1: number) => !placed.some(([a, b, c, d]) => x0 < c && x1 > a && y0 < d && y1 > b);
    const rank = (n: Node) => (n === this.selected ? 1e6 : 0) + (hl && n.group === hl ? 1e5 : 0) + n.sz * Math.sqrt(n.count ?? 1);
    const hubOrder = sorted.filter((n) => n.kind === 'hub' && n.sz > 0.15).sort((a, b) => rank(b) - rank(a));
    for (const n of hubOrder) {
      const on = !hl || hl === n.group;
      const size = Math.round(this.type.small + 2 * n.scale * Math.min(1.5, this.zoom));
      ctx.font = `${size}px ${this.type.family}`;
      const text = `${n.group} (${n.count})`;
      const w = ctx.measureText(text).width;
      const y = n.sy - n.size * n.scale - 3;
      const box: [number, number, number, number] = [n.sx - w / 2 - 2, y - size - 1, n.sx + w / 2 + 2, y + 1];
      if (!free(...box)) continue;
      placed.push(box);
      ctx.globalAlpha = depthAlpha(n.sz) * (on ? 1 : 0.25);
      ctx.fillStyle = this.colors.text;
      ctx.fillText(text, n.sx, y);
    }
    ctx.font = `${this.type.small}px ${this.type.family}`;
    for (const n of sorted) {
      if (n.sz < 0.05 || n.kind === 'hub') continue;
      const on = !hl || hl === n.group;
      if ((this.zoom >= 2.2 && n.sz > 0.55 && on) || n === this.hover || n === this.selected) {
        const w = ctx.measureText(n.item!.label).width;
        const box: [number, number, number, number] = [n.sx - w / 2, n.sy - 15, n.sx + w / 2, n.sy - 3];
        const forced = n === this.hover || n === this.selected;
        if (!forced && !free(...box)) continue;
        placed.push(box);
        ctx.globalAlpha = n === this.hover || n === this.selected ? 1 : depthAlpha(n.sz) * 0.85;
        ctx.font = `${this.type.small}px ${this.type.family}`;
        ctx.fillStyle = this.colors.dim;
        ctx.fillText(n.item!.label, n.sx, n.sy - 4);
      }
    }
    ctx.globalAlpha = 1;
  }

  destroy() {
    cancelAnimationFrame(this.raf);
    this.spinOff();
    this.bgOff();
    this.ro.disconnect();
    this.mo.disconnect();
    window.removeEventListener('pointerdown', this.onWinDown, true);
    window.removeEventListener('keydown', this.onKeyDown, true);
    window.removeEventListener('keyup', this.onKeyUp, true);
    window.removeEventListener('blur', this.onBlur);
  }
}
