// Background picture of the sphere and 3D views: none (as before), a picture (chosen in the page or served by the
// bridge, lib/envBridge.ts) or the reflection image (the 3D scene turns it into a skybox; the sphere shows it when it
// is a plain .jpg/.png). A veil of the theme's background colour, from 0 to 95 %, keeps the view readable (light
// theme included). One setting for every explorer, in localStorage; the picture itself in IndexedDB.
// The ▣ control sits over each canvas; an image dropped on the canvas goes to the background when its panel is
// open, or always on the sphere (the 3D scene sends it to the reflections otherwise).

import { choose, forget, onImages, source, type Source } from './envBridge';

export type BgMode = 'off' | 'image' | 'reflection';
interface State { mode: BgMode; veil: number }
const KEY = 'explorer.bg.v1';
function load(): State {
  try {
    const j = JSON.parse(localStorage.getItem(KEY) ?? 'null');
    if (j && ['off', 'image', 'reflection'].includes(j.mode) && typeof j.veil === 'number') return { mode: j.mode, veil: Math.min(0.95, Math.max(0, j.veil)) };
  } catch { /* none */ }
  return { mode: 'image', veil: 0.6 };
}
let st = load();
const subs = new Set<() => void>();
const emit = () => { for (const f of subs) f(); };
function set(n: Partial<State>) { st = { ...st, ...n }; localStorage.setItem(KEY, JSON.stringify(st)); emit(); }
window.addEventListener('storage', (e) => { if (e.key === KEY) { st = load(); emit(); } });
onImages(() => emit());

export const background = {
  get mode() { return st.mode; },
  get veil() { return st.veil; },
  on(f: () => void) { subs.add(f); return () => subs.delete(f); },
  /** the picture to show behind the view, or null (mode off, nothing chosen, or a reflection that is not a plain picture) */
  async picture(): Promise<Source | null> {
    if (st.mode === 'off') return null;
    const s = await source(st.mode === 'image' ? 'background' : 'environment');
    return s.from !== 'default' && (s.file.kind === 'jpg' || s.file.kind === 'png') ? s : null;
  },
};

const L = {
  fr: { btn: 'fond de la vue', off: 'aucun', image: 'une image', refl: 'l’image des reflets', load: 'charger une image…', def: 'par défaut', veil: 'voile',
    src: 'image :', none: 'aucune (chargez-en une, ou le pont la sert avec --background)', page: 'choisie dans la page', bridge: 'servie par le pont',
    kinds: '.jpg ou .png, 32 Mo max, glissable sur la vue ; elle reste dans ce navigateur.', bad: 'image refusée : .jpg ou .png de 32 Mo max',
    sky3d: 'en 3D : le ciel autour de la scène', notFlat: 'les reflets ne sont pas une image .jpg/.png : rien derrière la sphère' },
  en: { btn: 'view background', off: 'none', image: 'a picture', refl: 'the reflection image', load: 'load an image…', def: 'default', veil: 'veil',
    src: 'picture:', none: 'none (load one, or the bridge serves it with --background)', page: 'chosen in the page', bridge: 'served by the bridge',
    kinds: '.jpg or .png, 32 MB max, can be dropped on the view; it stays in this browser.', bad: 'image refused: .jpg or .png up to 32 MB',
    sky3d: 'in 3D: the sky around the scene', notFlat: 'the reflections are not a .jpg/.png picture: nothing behind the sphere' },
  es: { btn: 'fondo de la vista', off: 'ninguno', image: 'una imagen', refl: 'la imagen de los reflejos', load: 'cargar una imagen…', def: 'por defecto', veil: 'velo',
    src: 'imagen:', none: 'ninguna (cargue una, o el puente la sirve con --background)', page: 'elegida en la página', bridge: 'servida por el puente',
    kinds: '.jpg o .png, 32 MB máx., se puede arrastrar sobre la vista; se queda en este navegador.', bad: 'imagen rechazada: .jpg o .png de 32 MB máx.',
    sky3d: 'en 3D: el cielo alrededor de la escena', notFlat: 'los reflejos no son una imagen .jpg/.png: nada detrás de la esfera' },
};
const T = () => { const l = document.documentElement.lang.slice(0, 2); return L[(l in L ? l : 'en') as keyof typeof L]; };

/** the ▣ control and the picture behind this canvas; three: a 3D scene (it draws the reflection mode as a sky itself) */
export function backgroundControl(canvas: HTMLCanvasElement, three: boolean): () => void {
  const host = canvas.parentElement;
  if (!host) return () => {};
  if (getComputedStyle(host).position === 'static') host.style.position = 'relative';
  const t = T();
  const wrap = document.createElement('div');
  wrap.className = 'bg-ctl';
  wrap.style.cssText = 'position:absolute;right:120px;bottom:6px;z-index:6;font:11px/1.4 ui-monospace,monospace;color:#e5e5e5;';
  const group = `bg-${Math.random().toString(36).slice(2)}`;
  const radio = (v: BgMode, label: string) => `<label style="display:flex;gap:4px;align-items:center;cursor:pointer"><input type="radio" name="${group}" data-bg="mode" value="${v}"> ${label}</label>`;
  wrap.innerHTML = `<button type="button" data-bg="open" title="${t.btn}" aria-label="${t.btn}" aria-expanded="false" style="all:unset;cursor:pointer;padding:1px 6px;border-radius:6px;background:rgba(0,0,0,.55)">▣</button>
    <div data-bg="panel" hidden style="position:absolute;right:0;bottom:24px;width:17rem;padding:6px 8px;border-radius:6px;background:rgba(10,10,10,.92);border:1px solid rgba(74,222,128,.35)">
      <div style="margin-bottom:4px"><b>${t.btn}</b></div>
      <div data-bg="modes">${radio('off', t.off)}${radio('image', t.image)}${radio('reflection', `${t.refl}${three ? ` <span style="opacity:.7">(${t.sky3d})</span>` : ''}`)}</div>
      <div data-bg="src" style="opacity:.8;margin:4px 0"></div>
      <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;margin-bottom:4px">
        <label style="cursor:pointer;border:1px solid rgba(74,222,128,.5);border-radius:4px;padding:0 6px">${t.load}<input data-bg="file" type="file" accept=".jpg,.jpeg,.png" style="display:none"></label>
        <button type="button" data-bg="reset" style="all:unset;cursor:pointer;border:1px solid rgba(229,229,229,.35);border-radius:4px;padding:0 6px">${t.def}</button>
      </div>
      <div style="opacity:.7;margin-bottom:4px">${t.kinds}</div>
      <label style="display:flex;align-items:center;gap:6px">${t.veil} <input data-bg="veil" type="range" min="0" max="0.95" step="0.05" style="flex:1"> <span data-bg="veilv"></span></label>
    </div>`;
  const q = <E extends HTMLElement>(k: string) => wrap.querySelector<E>(`[data-bg="${k}"]`)!;
  const panel = q('panel'), open = q('open');
  for (const ev of ['pointerdown', 'pointerup', 'click', 'dblclick', 'wheel', 'contextmenu', 'keydown'] as const) wrap.addEventListener(ev, (e) => e.stopPropagation());
  open.addEventListener('click', () => { panel.hidden = !panel.hidden; open.setAttribute('aria-expanded', String(!panel.hidden)); });
  for (const r of wrap.querySelectorAll<HTMLInputElement>('[data-bg="mode"]')) r.addEventListener('change', () => { if (r.checked) set({ mode: r.value as BgMode }); });
  let warn = '';
  const pick = async (f: File) => { warn = (await choose('background', f)) ? '' : `⚠ ${t.bad}`; if (!warn && st.mode !== 'image') set({ mode: 'image' }); else void paint(); };
  q<HTMLInputElement>('file').addEventListener('change', (e) => { const f = (e.target as HTMLInputElement).files?.[0]; if (f) void pick(f); (e.target as HTMLInputElement).value = ''; });
  q('reset').addEventListener('click', () => { warn = ''; void forget('background'); });
  q<HTMLInputElement>('veil').addEventListener('input', (e) => set({ veil: Number((e.target as HTMLInputElement).value) }));

  // the picture behind the canvas, under a veil of the theme's background colour
  let url = '';
  let gen = 0;
  async function paint() {
    const g = ++gen;
    for (const r of wrap.querySelectorAll<HTMLInputElement>('[data-bg="mode"]')) r.checked = r.value === st.mode;
    q<HTMLInputElement>('veil').value = String(st.veil);
    q('veilv').textContent = `${Math.round(st.veil * 100)} %`;
    const img = await source('background');
    const pic = three && st.mode === 'reflection' ? null : await background.picture();
    if (g !== gen) return;
    q('src').textContent = `${t.src} ${img.from === 'default' ? t.none : `${img.from === 'page' ? t.page : t.bridge} : ${img.file.name}`}${!three && st.mode === 'reflection' && !pic ? ` · ${t.notFlat}` : ''}${warn ? ` · ${warn}` : ''}`;
    q('reset').style.display = img.from === 'page' ? '' : 'none';
    if (url) URL.revokeObjectURL(url);
    url = '';
    if (!pic || pic.from === 'default') { canvas.style.backgroundImage = ''; return; }
    url = URL.createObjectURL(new Blob([pic.file.data], { type: pic.file.kind === 'png' ? 'image/png' : 'image/jpeg' }));
    const veil = `color-mix(in srgb, var(--t-bg, #0a0a0a) ${Math.round(st.veil * 100)}%, transparent)`;
    canvas.style.backgroundImage = `linear-gradient(${veil}, ${veil}), url("${url}")`;
    canvas.style.backgroundSize = 'cover';
    canvas.style.backgroundPosition = 'center';
  }
  const off = background.on(() => void paint());
  void paint();

  // a picture dropped on the view
  const busyEnv = () => three && host.querySelector('.bg-ctl [data-bg="panel"]:not([hidden])') === null;
  const over = (e: DragEvent) => { if (!busyEnv() && e.dataTransfer?.types.includes('Files')) { e.preventDefault(); e.dataTransfer.dropEffect = 'copy'; } };
  const drop = (e: DragEvent) => { if (busyEnv()) return; const f = e.dataTransfer?.files?.[0]; if (f) { e.preventDefault(); e.stopImmediatePropagation(); void pick(f); } };
  canvas.addEventListener('dragover', over);
  canvas.addEventListener('drop', drop);
  host.appendChild(wrap);
  // left of the other controls (rotation, reflections), once they are there
  requestAnimationFrame(() => {
    const w = [...host.querySelectorAll<HTMLElement>('.spin-ctl, .env-ctl')].reduce((a, x) => a + x.offsetWidth + 6, 0);
    wrap.style.right = `${w + 6}px`;
  });
  return () => {
    off(); gen++;
    canvas.removeEventListener('dragover', over); canvas.removeEventListener('drop', drop);
    if (url) URL.revokeObjectURL(url);
    canvas.style.backgroundImage = '';
    wrap.remove();
  };
}
