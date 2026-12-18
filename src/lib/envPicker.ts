// Image for the reflections of the 3D scenes (k8s3dScene: /aws, /k8s, /ceph, flows). By order of precedence:
// 1. an image chosen in the page (🖼 button over the scene, or dropped on it), kept in this browser (IndexedDB);
// 2. the one the visitor's bridge serves (--environment PATH, or environment.* in its config folder: GET /environment);
// 3. the page's own (environmentSpecular.env, Babylon.js Assets, CC BY 4.0).
// Accepted: Babylon .env (prefiltered), Radiance .hdr, or an equirectangular .jpg/.png (turned into an HDR in the
// browser, then prefiltered on the GPU like the .hdr). Nothing leaves the browser; the page never asks the bridge for
// a path, only for its one configured file. The reflection strength (0 to 2×) is kept in localStorage, and so are
// the spotlight (direction, height, strength, colour) and the reflection sharpness (matte to mirror) of every 3D view.

import type { Scene } from '@babylonjs/core/scene';
import type { BaseTexture } from '@babylonjs/core/Materials/Textures/baseTexture';
import { CubeTexture } from '@babylonjs/core/Materials/Textures/cubeTexture';
import { HDRCubeTexture } from '@babylonjs/core/Materials/Textures/hdrCubeTexture';
import '@babylonjs/core/Engines/Extensions/engine.rawTexture';
import type { DirectionalLight } from '@babylonjs/core/Lights/directionalLight';
import { PBRMaterial } from '@babylonjs/core/Materials/PBR/pbrMaterial';
import { Vector3 } from '@babylonjs/core/Maths/math.vector';
import { Color3 } from '@babylonjs/core/Maths/math.color';
import { choose as keep, forget, onImages, source as sourceOf, type Kind, type Source } from './envBridge';

const source = () => sourceOf('environment');
onImages((slot) => { if (slot !== 'background') changed(); });

const INTENSITY = 'explorer.env.intensity';
const L = {
  fr: { btn: 'image des reflets', load: 'charger une image…', drop: 'ou glissez-la sur la scène', def: 'par défaut', strength: 'intensité', src: 'source :',
    page: 'choisie dans la page', bridge: 'servie par le pont', builtin: 'image de la page', credit: 'environmentSpecular.env, Babylon.js Assets (CC BY 4.0)',
    kinds: '.env, .hdr, ou .jpg/.png équirectangulaire (2:1), 32 Mo max ; elle reste dans ce navigateur.', bad: 'image refusée : .env, .hdr, .jpg ou .png de 32 Mo max', loading: 'préparation…', failed: 'image illisible', mb: 'Mo',
    light: 'projecteur', az: 'direction', el: 'hauteur', power: 'intensité', color: 'couleur', gloss: 'netteté des reflets', matte: 'mat', mirror: 'miroir', lookDef: 'éclairage par défaut', lookNote: 'réglages communs à toutes les vues 3D, gardés dans ce navigateur' },
  en: { btn: 'reflection image', load: 'load an image…', drop: 'or drop it on the scene', def: 'default', strength: 'strength', src: 'source:',
    page: 'chosen in the page', bridge: 'served by the bridge', builtin: 'the page’s own', credit: 'environmentSpecular.env, Babylon.js Assets (CC BY 4.0)',
    kinds: '.env, .hdr, or an equirectangular (2:1) .jpg/.png, 32 MB max; it stays in this browser.', bad: 'image refused: .env, .hdr, .jpg or .png up to 32 MB', loading: 'preparing…', failed: 'unreadable image', mb: 'MB',
    light: 'spotlight', az: 'direction', el: 'height', power: 'strength', color: 'colour', gloss: 'reflection sharpness', matte: 'matte', mirror: 'mirror', lookDef: 'default lighting', lookNote: 'settings shared by every 3D view, kept in this browser' },
  es: { btn: 'imagen de los reflejos', load: 'cargar una imagen…', drop: 'o arrástrela sobre la escena', def: 'por defecto', strength: 'intensidad', src: 'origen:',
    page: 'elegida en la página', bridge: 'servida por el puente', builtin: 'la de la página', credit: 'environmentSpecular.env, Babylon.js Assets (CC BY 4.0)',
    kinds: '.env, .hdr, o un .jpg/.png equirrectangular (2:1), 32 MB máx.; se queda en este navegador.', bad: 'imagen rechazada: .env, .hdr, .jpg o .png de 32 MB máx.', loading: 'preparando…', failed: 'imagen ilegible', mb: 'MB',
    light: 'foco', az: 'dirección', el: 'altura', power: 'intensidad', color: 'color', gloss: 'nitidez de los reflejos', matte: 'mate', mirror: 'espejo', lookDef: 'iluminación por defecto', lookNote: 'ajustes comunes a todas las vistas 3D, guardados en este navegador' },
};
const T = () => { const l = document.documentElement.lang.slice(0, 2); return L[(l in L ? l : 'en') as keyof typeof L]; };

// ── Spotlight and reflection sharpness: one setting for every 3D view ──
const LOOK = 'explorer.look.v1';
interface Look { az: number; el: number; power: number; color: string; gloss: number }
const LOOK_DEF: Look = { az: 325, el: 63, power: 1, color: '#ffffff', gloss: 0.5 };
function look(): Look {
  try {
    const v = JSON.parse(localStorage.getItem(LOOK) ?? '{}');
    const n = (x: unknown, lo: number, hi: number, d: number) => (typeof x === 'number' && x >= lo && x <= hi ? x : d);
    return { az: n(v.az, 0, 360, LOOK_DEF.az), el: n(v.el, 5, 90, LOOK_DEF.el), power: n(v.power, 0, 3, LOOK_DEF.power),
      color: typeof v.color === 'string' && /^#[0-9a-f]{6}$/i.test(v.color) ? v.color : LOOK_DEF.color, gloss: n(v.gloss, 0, 1, LOOK_DEF.gloss) };
  } catch { return { ...LOOK_DEF }; }
}
const orig = new WeakMap<object, { r: number; cr: number; i?: number }>();
/** the spotlight ('sun') and the roughness of the lit PBR materials, from the setting */
function applyLook(scene: Scene) {
  if (scene.isDisposed) return;
  const k = look();
  const sun = scene.getLightByName('sun') as (DirectionalLight | null);
  if (sun) {
    const o = orig.get(sun) ?? { r: 0, cr: 0, i: sun.intensity };
    orig.set(sun, o);
    const a = (k.az * Math.PI) / 180, e = (k.el * Math.PI) / 180;
    sun.direction = new Vector3(-Math.cos(e) * Math.cos(a), -Math.sin(e), -Math.cos(e) * Math.sin(a));
    sun.intensity = (o.i ?? 1) * k.power;
    sun.diffuse = Color3.FromHexString(k.color);
    sun.specular = sun.diffuse;
  }
  // 0.5 = the scene as designed; towards 0 rougher (matte), towards 1 a mirror
  const f = k.gloss <= 0.5 ? 1 + (0.5 - k.gloss) * 4 : (1 - k.gloss) * 2;
  for (const m of scene.materials) {
    if (!(m instanceof PBRMaterial) || m.name === 'skyBox' || m.disableLighting) continue;
    const o = orig.get(m) ?? { r: m.roughness ?? 0.5, cr: m.clearCoat.roughness };
    orig.set(m, o);
    m.roughness = Math.min(1, o.r * f);
    m.clearCoat.roughness = Math.min(1, o.cr * f);
  }
}
const lookAll = () => { for (const l of live) applyLook(l.scene); };
window.addEventListener('storage', (e) => { if (e.key === LOOK) { lookAll(); syncLook(); } });
const syncLook = () => { for (const f of lookUi) f(); };
const lookUi = new Set<() => void>();
function setLook(p: Partial<Look> | null) {
  if (p) localStorage.setItem(LOOK, JSON.stringify({ ...look(), ...p })); else localStorage.removeItem(LOOK);
  lookAll();
  syncLook();
}

export const intensity = () => { const v = Number(localStorage.getItem(INTENSITY)); return Number.isFinite(v) && v > 0 && v <= 2 ? v : localStorage.getItem(INTENSITY) === '0' ? 0 : 1; };

// ── Turning a file into a texture ──
const dataUrl = (data: ArrayBuffer, type: string) => new Promise<string>((ok, ko) => {
  const r = new FileReader();
  r.onload = () => ok(String(r.result));
  r.onerror = () => ko(r.error);
  r.readAsDataURL(new Blob([data], { type }));
});
/** an equirectangular JPG/PNG as a flat (not run-length) Radiance HDR, in linear light */
async function ldrToHdr(data: ArrayBuffer, kind: Kind): Promise<ArrayBuffer> {
  const bmp = await createImageBitmap(new Blob([data], { type: kind === 'png' ? 'image/png' : 'image/jpeg' }));
  const w = Math.min(bmp.width, 2048), h = Math.max(1, Math.round((w * bmp.height) / bmp.width));
  const c = new OffscreenCanvas(w, h);
  const g = c.getContext('2d')!;
  g.drawImage(bmp, 0, 0, w, h);
  bmp.close();
  const px = g.getImageData(0, 0, w, h).data;
  const head = new TextEncoder().encode(`#?RADIANCE\nFORMAT=32-bit_rle_rgbe\n\n-Y ${h} +X ${w}\n`);
  const out = new Uint8Array(head.length + w * h * 4);
  out.set(head);
  const lin = new Float32Array(256);
  for (let i = 0; i < 256; i++) { const s = i / 255; lin[i] = s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4; }
  for (let i = 0, o = head.length; i < w * h; i++, o += 4) {
    const r = lin[px[i * 4]], gg = lin[px[i * 4 + 1]], b = lin[px[i * 4 + 2]];
    const m = Math.max(r, gg, b);
    if (m < 1e-32) continue;
    const e = Math.ceil(Math.log2(m) + 1e-9);
    const f = 256 / 2 ** e;
    out[o] = Math.min(255, Math.floor(r * f)); out[o + 1] = Math.min(255, Math.floor(gg * f)); out[o + 2] = Math.min(255, Math.floor(b * f)); out[o + 3] = e + 128;
  }
  // a first pixel reading 2,2 would look like a run-length scanline header
  if (out[head.length] === 2 && out[head.length + 1] === 2) out[head.length] = 3;
  return out.buffer;
}
async function texture(scene: Scene, s: Source, defUrl: string): Promise<BaseTexture> {
  if (s.from === 'default') { const t = CubeTexture.CreateFromPrefilteredData(defUrl, scene); t.gammaSpace = false; return t; }
  const { kind, data } = s.file;
  if (kind === 'env') { const t = CubeTexture.CreateFromPrefilteredData(await dataUrl(data, 'application/octet-stream'), scene, '.env'); t.gammaSpace = false; return t; }
  const hdr = kind === 'hdr' ? data : await ldrToHdr(data, kind);
  // GPU prefiltering (WebGL 2): without it the image is used as is, sharper on rough surfaces
  const prefilter = !!(scene.getEngine() as unknown as { _features?: { allowTexturePrefiltering?: boolean } })._features?.allowTexturePrefiltering;
  return new Promise((ok, ko) => {
    let t: HDRCubeTexture;
    dataUrl(hdr, 'application/octet-stream').then((u) => {
      t = new HDRCubeTexture(u, scene, 256, false, true, false, prefilter, () => ok(t), (m) => ko(new Error(m || 'hdr')));
    }, ko);
  });
}

// ── Scenes on the page ──
interface Live { scene: Scene; defUrl: string; base: number; tex: BaseTexture | null; onTex?: () => void; setLabel?: (s: Source | null, busy?: string) => void }
const live = new Set<Live>();
let current: Source | null = null;
let gen = 0;
async function applyAll() {
  const g = ++gen;
  for (const l of live) l.setLabel?.(current, T().loading);
  let s: Source;
  try { s = await source(); } catch { s = { from: 'default' }; }
  if (g !== gen) return;
  current = s;
  for (const l of live) await apply(l, s);
}
async function apply(l: Live, s: Source) {
  let t: BaseTexture;
  try { t = await texture(l.scene, s, l.defUrl); } catch {
    l.setLabel?.(s, T().failed);
    if (s.from === 'default') return;
    t = await texture(l.scene, { from: 'default' }, l.defUrl);
  }
  if (l.scene.isDisposed) { t.dispose(); return; }
  const old = l.tex;
  l.tex = t;
  l.scene.environmentTexture = t;
  if (old && old !== t) old.dispose();
  l.setLabel?.(s);
  l.onTex?.();
}
function changed() { if (live.size) void applyAll(); }
function strength() { for (const l of live) l.scene.environmentIntensity = l.base * intensity(); }
window.addEventListener('storage', (e) => { if (e.key === INTENSITY) strength(); });

async function choose(f: File) {
  if (!(await keep('environment', f))) for (const l of live) l.setLabel?.(current, `⚠ ${T().bad}`);
}
async function reset() { await forget('environment'); }

/** Puts the chosen environment on this scene, with the 🖼 control over its canvas; returns its removal */
export function attachEnvironment(scene: Scene, canvas: HTMLCanvasElement, defUrl: string, base: number, onTex?: () => void): () => void {
  const l: Live = { scene, defUrl, base, tex: null, onTex };
  scene.environmentIntensity = base * intensity();
  live.add(l);
  const ui = control(canvas, l);
  void (current ? apply(l, current) : applyAll());
  // the scene's materials and light come after this call: set them once ready, and any material added later
  scene.executeWhenReady(() => applyLook(scene));
  let pending = 0;
  const added = scene.onNewMaterialAddedObservable.add(() => { clearTimeout(pending); pending = window.setTimeout(() => applyLook(scene), 0); });
  return () => { live.delete(l); ui(); clearTimeout(pending); scene.onNewMaterialAddedObservable.remove(added); };
}

function control(canvas: HTMLCanvasElement, l: Live): () => void {
  const host = canvas.parentElement;
  if (!host) return () => {};
  if (getComputedStyle(host).position === 'static') host.style.position = 'relative';
  const t = T();
  const wrap = document.createElement('div');
  wrap.className = 'env-ctl';
  wrap.style.cssText = 'position:absolute;right:120px;bottom:6px;z-index:6;font:11px/1.4 ui-monospace,monospace;color:#e5e5e5;';
  wrap.innerHTML = `<button type="button" data-env="open" title="${t.btn}" aria-label="${t.btn}" aria-expanded="false" style="all:unset;cursor:pointer;padding:1px 6px;border-radius:6px;background:rgba(0,0,0,.55)">🖼</button>
    <div data-env="panel" hidden style="position:absolute;right:0;bottom:24px;width:17rem;padding:6px 8px;border-radius:6px;background:rgba(10,10,10,.92);border:1px solid rgba(74,222,128,.35)">
      <div style="margin-bottom:4px"><b>${t.btn}</b></div>
      <div data-env="src" style="opacity:.8;margin-bottom:4px"></div>
      <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;margin-bottom:4px">
        <label style="cursor:pointer;border:1px solid rgba(74,222,128,.5);border-radius:4px;padding:0 6px">${t.load}<input data-env="file" type="file" accept=".env,.hdr,.jpg,.jpeg,.png" style="display:none"></label>
        <button type="button" data-env="reset" style="all:unset;cursor:pointer;border:1px solid rgba(229,229,229,.35);border-radius:4px;padding:0 6px">${t.def}</button>
      </div>
      <div style="opacity:.7;margin-bottom:4px">${t.drop} · ${t.kinds}</div>
      <label style="display:flex;align-items:center;gap:6px">${t.strength} <input data-env="int" type="range" min="0" max="2" step="0.05" style="flex:1"> <span data-env="intv"></span></label>
      <div style="margin-top:2px">${t.gloss}</div>
      <label style="display:flex;align-items:center;gap:6px"><span style="opacity:.7">${t.matte}</span><input data-env="gloss" type="range" min="0" max="1" step="0.05" style="flex:1"><span style="opacity:.7">${t.mirror}</span></label>
      <div style="margin:6px 0 2px"><b>${t.light}</b></div>
      <label style="display:flex;align-items:center;gap:6px">${t.az} <input data-env="az" type="range" min="0" max="360" step="5" style="flex:1"> <span data-env="azv" style="width:2.6em;text-align:right"></span></label>
      <label style="display:flex;align-items:center;gap:6px">${t.el} <input data-env="el" type="range" min="5" max="90" step="1" style="flex:1"> <span data-env="elv" style="width:2.6em;text-align:right"></span></label>
      <label style="display:flex;align-items:center;gap:6px">${t.power} <input data-env="power" type="range" min="0" max="3" step="0.05" style="flex:1"> <span data-env="powerv" style="width:2.6em;text-align:right"></span></label>
      <div style="display:flex;gap:6px;align-items:center;margin-top:2px">
        <label style="display:flex;align-items:center;gap:6px">${t.color} <input data-env="color" type="color" style="width:2.2em;height:1.3em;padding:0;border:0;background:none"></label>
        <button type="button" data-env="lookdef" style="all:unset;cursor:pointer;border:1px solid rgba(229,229,229,.35);border-radius:4px;padding:0 6px;margin-left:auto">${t.lookDef}</button>
      </div>
      <div style="opacity:.6;margin-top:2px">${t.lookNote}</div>
    </div>`;
  const q = <E extends HTMLElement>(k: string) => wrap.querySelector<E>(`[data-env="${k}"]`)!;
  const panel = q('panel'), open = q('open');
  for (const ev of ['pointerdown', 'pointerup', 'click', 'dblclick', 'wheel', 'contextmenu', 'keydown'] as const) wrap.addEventListener(ev, (e) => e.stopPropagation());
  open.addEventListener('click', () => { panel.hidden = !panel.hidden; open.setAttribute('aria-expanded', String(!panel.hidden)); });
  q<HTMLInputElement>('file').addEventListener('change', (e) => { const f = (e.target as HTMLInputElement).files?.[0]; if (f) void choose(f); (e.target as HTMLInputElement).value = ''; });
  q('reset').addEventListener('click', () => void reset());
  const int = q<HTMLInputElement>('int'), intv = q('intv');
  const showInt = () => { int.value = String(intensity()); intv.textContent = `${intensity().toFixed(2)}×`; };
  int.addEventListener('input', () => { localStorage.setItem(INTENSITY, int.value); strength(); for (const x of document.querySelectorAll<HTMLInputElement>('.env-ctl [data-env="int"]')) x.value = int.value; for (const x of document.querySelectorAll('.env-ctl [data-env="intv"]')) x.textContent = `${Number(int.value).toFixed(2)}×`; });
  showInt();
  const az = q<HTMLInputElement>('az'), el = q<HTMLInputElement>('el'), power = q<HTMLInputElement>('power'), color = q<HTMLInputElement>('color'), gloss = q<HTMLInputElement>('gloss');
  const showLook = () => {
    const k = look();
    az.value = String(k.az); el.value = String(k.el); power.value = String(k.power); color.value = k.color; gloss.value = String(k.gloss);
    q('azv').textContent = `${k.az}°`; q('elv').textContent = `${k.el}°`; q('powerv').textContent = `${k.power.toFixed(2)}×`;
  };
  showLook();
  lookUi.add(showLook);
  az.addEventListener('input', () => setLook({ az: Number(az.value) }));
  el.addEventListener('input', () => setLook({ el: Number(el.value) }));
  power.addEventListener('input', () => setLook({ power: Number(power.value) }));
  color.addEventListener('input', () => setLook({ color: color.value }));
  gloss.addEventListener('input', () => setLook({ gloss: Number(gloss.value) }));
  q('lookdef').addEventListener('click', () => setLook(null));
  l.setLabel = (s, busy) => {
    const src = q('src');
    const what = !s ? '' : s.from === 'default' ? `${t.builtin} (${t.credit})` : `${s.from === 'page' ? t.page : t.bridge} : ${s.file.name} (.${s.file.kind}, ${(s.file.data.byteLength / 2 ** 20).toFixed(1)} ${t.mb})`;
    src.textContent = `${t.src} ${what}${busy ? ` · ${busy}` : ''}`;
    q('reset').style.display = s?.from === 'page' ? '' : 'none';
  };
  l.setLabel(current);
  // drop an image on the scene
  const over = (e: DragEvent) => { if (canvas.parentElement?.querySelector('.bg-ctl [data-bg="panel"]:not([hidden])')) return; if (e.dataTransfer?.types.includes('Files')) { e.preventDefault(); e.dataTransfer.dropEffect = 'copy'; } };
  const drop = (e: DragEvent) => { if (canvas.parentElement?.querySelector('.bg-ctl [data-bg="panel"]:not([hidden])')) return; const f = e.dataTransfer?.files?.[0]; if (f) { e.preventDefault(); void choose(f); } };
  canvas.addEventListener('dragover', over);
  canvas.addEventListener('drop', drop);
  host.appendChild(wrap);
  // just left of the rotation control (lib/spin.ts), once it is there
  requestAnimationFrame(() => { const sp = host.querySelector<HTMLElement>('.spin-ctl'); if (sp) wrap.style.right = `${sp.offsetWidth + 12}px`; });
  return () => { canvas.removeEventListener('dragover', over); canvas.removeEventListener('drop', drop); lookUi.delete(showLook); wrap.remove(); };
}
