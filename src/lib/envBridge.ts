// Images of the explorer views, chosen by the visitor: the 3D reflections ("environment", lib/envPicker.ts) and the
// background of the sphere and 3D views ("background", lib/viewBackground.ts). For each, by order of precedence:
// 1. an image chosen in the page, kept in this browser (IndexedDB), never sent anywhere;
// 2. the one the visitor's bridge serves read-only (GET /environment or /background, the bridge's single configured
//    file: --environment / --background PATH, else environment.* / background.* in its config folder);
// 3. the page's own (none for the background).
// No Babylon.js here, so that pages load none of it before a 3D view is opened.

export type Slot = 'environment' | 'background';
export type Kind = 'env' | 'hdr' | 'jpg' | 'png';
export interface ImgFile { name: string; kind: Kind; data: ArrayBuffer; at: number }
export type Source = { from: 'page' | 'bridge'; file: ImgFile } | { from: 'default' };

export const MAX = 32 * 2 ** 20;
const MAGIC: Record<Kind, number[][]> = {
  env: [[0x86, 0x16, 0x87, 0x96, 0xf6, 0xd6, 0x96, 0x36]], hdr: [[0x23, 0x3f, 0x52, 0x41, 0x44], [0x23, 0x3f, 0x52, 0x47, 0x42, 0x45]],
  jpg: [[0xff, 0xd8, 0xff]], png: [[0x89, 0x50, 0x4e, 0x47]],
};
/** the kind of a file, from its first bytes */
export function kindOf(data: ArrayBuffer): Kind | null {
  const b = new Uint8Array(data, 0, Math.min(16, data.byteLength));
  for (const k of Object.keys(MAGIC) as Kind[]) if (MAGIC[k].some((m) => m.every((x, i) => b[i] === x))) return k;
  return null;
}
/** the kinds a slot accepts (a background is a plain picture) */
export const accepts = (slot: Slot, k: Kind | null) => !!k && (slot === 'environment' || k === 'jpg' || k === 'png');

// ── The bridge ──
export interface EnvBridge { base: string; token: string }
let bridge: EnvBridge | null = null;
const fromBridgeCache = new Map<Slot, Promise<ImgFile | null>>();
const subs = new Set<(slot: Slot | null) => void>();
const emit = (slot: Slot | null) => { for (const f of subs) f(slot); };
/** called on any change: a slot's chosen image (slot), or the bridge (null: every slot) */
export function onImages(f: (slot: Slot | null) => void) { subs.add(f); return () => subs.delete(f); }

/** the explorers call it when they connect or disconnect (only a bridge on this machine is ever asked) */
export function setEnvBridge(b: EnvBridge | null) {
  const local = b && /^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/.test(b.base) ? { base: b.base, token: b.token } : null;
  if (local?.base === bridge?.base && local?.token === bridge?.token) return;
  bridge = local;
  fromBridgeCache.clear();
  emit(null);
}
function fromBridge(slot: Slot): Promise<ImgFile | null> {
  const b = bridge;
  if (!b) return Promise.resolve(null);
  let p = fromBridgeCache.get(slot);
  if (!p) {
    p = fetch(`${b.base}/${slot}`, { headers: { Authorization: `Bearer ${b.token}` } })
      .then(async (r) => {
        if (!r.ok) return null;
        const data = await r.arrayBuffer();
        const kind = data.byteLength <= MAX ? kindOf(data) : null;
        return accepts(slot, kind) ? { name: slot, kind: kind!, data, at: Date.now() } : null;
      }).catch(() => null);
    fromBridgeCache.set(slot, p);
  }
  return p;
}

// ── The page's choice: IndexedDB ──
const DB = 'explorer-env', STORE = 'files';
const KEY: Record<Slot, string> = { environment: 'current', background: 'background' };
function db(): Promise<IDBDatabase> {
  return new Promise((ok, ko) => {
    const r = indexedDB.open(DB, 1);
    r.onupgradeneeded = () => r.result.createObjectStore(STORE);
    r.onsuccess = () => ok(r.result);
    r.onerror = () => ko(r.error);
  });
}
async function idb<T>(mode: IDBTransactionMode, f: (s: IDBObjectStore) => IDBRequest): Promise<T> {
  const d = await db();
  return new Promise((ok, ko) => {
    const r = f(d.transaction(STORE, mode).objectStore(STORE));
    r.onsuccess = () => { ok(r.result as T); d.close(); };
    r.onerror = () => { ko(r.error); d.close(); };
  });
}
const saved = (slot: Slot) => idb<ImgFile | undefined>('readonly', (s) => s.get(KEY[slot])).catch(() => undefined);

/** keeps a file the visitor chose; false if it is not an accepted image */
export async function choose(slot: Slot, f: File): Promise<boolean> {
  const data = f.size <= MAX ? await f.arrayBuffer() : null;
  const kind = data && kindOf(data);
  if (!data || !accepts(slot, kind)) return false;
  await idb('readwrite', (s) => s.put({ name: f.name, kind: kind!, data, at: Date.now() } satisfies ImgFile, KEY[slot]));
  emit(slot);
  return true;
}
/** back to the bridge's image, else the page's */
export async function forget(slot: Slot) { await idb('readwrite', (s) => s.delete(KEY[slot])).catch(() => undefined); emit(slot); }

export async function source(slot: Slot): Promise<Source> {
  const f = await saved(slot);
  if (f?.data && accepts(slot, kindOf(f.data))) return { from: 'page', file: f };
  const b = await fromBridge(slot);
  return b ? { from: 'bridge', file: b } : { from: 'default' };
}
