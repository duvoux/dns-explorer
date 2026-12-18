// Auto-rotation of the sphere and the 3D scenes: paused or not, and how fast. One setting for every explorer,
// kept in localStorage. It turns as before by default; paused by default only when the system asks for reduced
// motion. Dragging or the keys stop it for a moment as before, then it goes back to the chosen state.
// Each scene gets a small ⏸/▶ − 1× + control over its canvas; Space toggles while a scene is on screen.

const KEY = 'explorer.spin.v1';
export const SPEEDS = [0.25, 0.5, 1, 2, 4];
interface State { paused: boolean; speed: number }

const reduce = typeof matchMedia === 'function' && matchMedia('(prefers-reduced-motion: reduce)').matches;
function load(): State {
  try {
    const j = JSON.parse(localStorage.getItem(KEY) ?? 'null');
    if (j && typeof j.paused === 'boolean' && Number.isInteger(j.speed) && j.speed >= 0 && j.speed < SPEEDS.length) return j;
  } catch { /* none */ }
  return { paused: reduce, speed: SPEEDS.indexOf(1) };
}
let st = load();
const subs = new Set<() => void>();
function set(n: Partial<State>) {
  st = { ...st, ...n };
  try { localStorage.setItem(KEY, JSON.stringify(st)); } catch { /* private mode */ }
  for (const f of subs) f();
}
// another tab changed it
if (typeof window !== 'undefined') window.addEventListener('storage', (e) => { if (e.key === KEY) { st = load(); for (const f of subs) f(); } });

export const spin = {
  get paused() { return st.paused; },
  /** rotation speed multiplier: 0 when paused */
  factor: () => (st.paused ? 0 : SPEEDS[st.speed]),
  toggle: () => set({ paused: !st.paused }),
  /** one notch faster (+1) or slower (-1); a speed change also resumes */
  step: (d: number) => set({ speed: Math.max(0, Math.min(SPEEDS.length - 1, st.speed + d)), paused: false }),
  on(f: () => void) { subs.add(f); return () => subs.delete(f); },
};

const L = {
  fr: { pause: 'mettre la rotation en pause (espace)', play: 'reprendre la rotation (espace)', slower: 'rotation plus lente', faster: 'rotation plus rapide', speed: 'vitesse de rotation' },
  en: { pause: 'pause the rotation (space)', play: 'resume the rotation (space)', slower: 'slower rotation', faster: 'faster rotation', speed: 'rotation speed' },
  es: { pause: 'pausar la rotación (espacio)', play: 'reanudar la rotación (espacio)', slower: 'rotación más lenta', faster: 'rotación más rápida', speed: 'velocidad de rotación' },
};
const lang = () => { const l = document.documentElement.lang.slice(0, 2); return (l in L ? l : 'en') as keyof typeof L; };

const canvases = new Set<HTMLCanvasElement>();
const visible = (c: HTMLCanvasElement) => c.isConnected && c.getClientRects().length > 0 && c.offsetParent !== null;
let keyBound = false;
function onKey(e: KeyboardEvent) {
  if (e.code !== 'Space' || e.ctrlKey || e.metaKey || e.altKey || e.repeat) return;
  const t = e.target as HTMLElement | null;
  if (t && (t.isContentEditable || /^(INPUT|TEXTAREA|SELECT|BUTTON|A|SUMMARY)$/.test(t.tagName))) return;
  if (![...canvases].some(visible)) return;
  e.preventDefault();
  spin.toggle();
}

/** The ⏸/▶ − 1× + control, in the canvas's parent (bottom right); returns its removal */
export function spinControl(canvas: HTMLCanvasElement): () => void {
  const host = canvas.parentElement;
  if (!host) return () => {};
  if (getComputedStyle(host).position === 'static') host.style.position = 'relative';
  const el = document.createElement('div');
  el.className = 'spin-ctl';
  el.setAttribute('role', 'group');
  el.style.cssText = 'position:absolute;right:6px;bottom:6px;z-index:5;display:flex;align-items:center;gap:2px;padding:2px 4px;border-radius:6px;'
    + 'background:rgba(0,0,0,.55);color:#e5e5e5;font:11px/1.4 ui-monospace,monospace;user-select:none;';
  const b = (i: string) => `<button type="button" data-spin="${i}" style="all:unset;cursor:pointer;padding:0 5px;border-radius:4px;min-width:1em;text-align:center"></button>`;
  el.innerHTML = `${b('toggle')}${b('slower')}<span data-spin="speed" style="min-width:3.2em;text-align:center"></span>${b('faster')}`;
  const q = (k: string) => el.querySelector<HTMLElement>(`[data-spin="${k}"]`)!;
  const render = () => {
    const T = L[lang()];
    const tg = q('toggle');
    tg.textContent = st.paused ? '▶' : '⏸';
    tg.title = st.paused ? T.play : T.pause;
    tg.setAttribute('aria-pressed', String(st.paused));
    tg.setAttribute('aria-label', tg.title);
    q('slower').textContent = '−'; q('slower').title = T.slower; q('slower').setAttribute('aria-label', T.slower);
    q('faster').textContent = '+'; q('faster').title = T.faster; q('faster').setAttribute('aria-label', T.faster);
    const sp = q('speed');
    sp.textContent = `${SPEEDS[st.speed]}×`;
    sp.title = T.speed;
    sp.style.opacity = st.paused ? '.5' : '1';
    (q('slower') as HTMLElement).style.opacity = st.speed === 0 ? '.35' : '1';
    (q('faster') as HTMLElement).style.opacity = st.speed === SPEEDS.length - 1 ? '.35' : '1';
  };
  // keep clicks on the control away from the scene (selection, drag)
  for (const ev of ['pointerdown', 'pointerup', 'click', 'dblclick', 'wheel', 'contextmenu'] as const) el.addEventListener(ev, (e) => e.stopPropagation());
  el.addEventListener('click', (e) => {
    const k = (e.target as HTMLElement).closest<HTMLElement>('[data-spin]')?.dataset.spin;
    if (k === 'toggle') spin.toggle();
    else if (k === 'slower') spin.step(-1);
    else if (k === 'faster') spin.step(1);
  });
  host.appendChild(el);
  render();
  const off = spin.on(render);
  canvases.add(canvas);
  if (!keyBound) { keyBound = true; window.addEventListener('keydown', onKey); }
  return () => { off(); canvases.delete(canvas); el.remove(); };
}
