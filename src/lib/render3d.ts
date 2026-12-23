// Shared by the /k8s, /ceph and /aws 3D views: which rendering quality to use, chosen before Babylon.js is loaded.

export type Quality = 'auto' | 'high' | 'low';
export const QUALITIES: Quality[] = ['auto', 'high', 'low'];
const KEY = '3d-quality';

export const savedQuality = (): Quality => {
  const q = localStorage.getItem(KEY) as Quality | null;
  return q && QUALITIES.includes(q) ? q : 'auto';
};
export const saveQuality = (q: Quality) => localStorage.setItem(KEY, q);

/** Light rendering (no glow, no clear coat): phones and tablets only. A laptop with a touch screen still has a
 *  mouse or touchpad (any-pointer: fine), even when the browser reports its primary pointer as coarse. The window
 *  width is not a criterion: a narrow desktop window, or one still opening when the page loads, has a full GPU.
 *  Called when the scene is built, never earlier. */
export function isLite(q: Quality): { lite: boolean; why: string } {
  if (q === 'high') return { lite: false, why: 'forced' };
  if (q === 'low') return { lite: true, why: 'forced' };
  const touchOnly = matchMedia('(pointer: coarse)').matches && !matchMedia('(any-pointer: fine)').matches;
  if (touchOnly) return { lite: true, why: 'touch' };
  return { lite: false, why: 'auto' };
}

/** True when no graphics card draws (remote desktop, virtual machine, blocked driver): the processor does it, slowly */
export function softwareGL(): boolean {
  try {
    const gl = document.createElement('canvas').getContext('webgl2'), info = gl?.getExtension('WEBGL_debug_renderer_info');
    const name = String(gl?.getParameter(info ? info.UNMASKED_RENDERER_WEBGL : gl.RENDERER) ?? '');
    gl?.getExtension('WEBGL_lose_context')?.loseContext();
    return /swiftshader|llvmpipe|softpipe|software|basic render/i.test(name);
  } catch { return false; }
}

/** Resolves once the element is laid out with a real size. A Babylon scene built on a hidden or not yet laid out
 *  canvas sizes its glow textures from a 0×0 drawing buffer and keeps them that way. */
export function whenSized(el: HTMLElement): Promise<void> {
  if (el.clientWidth > 0 && el.clientHeight > 0) return Promise.resolve();
  return new Promise((ok) => {
    const ro = new ResizeObserver(() => {
      if (el.clientWidth > 0 && el.clientHeight > 0) { ro.disconnect(); ok(); }
    });
    ro.observe(el);
  });
}

/** Control-room look of the tools (false in the terminal look and in the desktop apps) */
export const controlRoom = () => typeof document !== 'undefined' && document.documentElement.matches(".topic-theme[data-redone][data-topic='tools']");

/** Colours of the 3D scenes and of their legends, by look */
export const PAL3D = controlRoom() ? {
  ok: '#c8f560', warn: '#ffcf5c', bad: '#ff6a4d', pending: '#ffa24c', done: '#6f7a75', term: '#a9b3af',
  link: '#8fd8e8', linkBad: '#ff6a4d', cpu: '#8fd8e8', mem: '#b9a5ff', memText: '#d3c8ff', badText: '#ff9a80', denied: '#c79bff', bg: '#0f1211', ext: '#ffcf5c',
  ground: '#0f1211', grid: '#2a302e', gridFine: '#1a1f1d', plate: '#1f2422', text: '#d5dbd8',
} : {
  ok: '#2bff88', warn: '#ffd23f', bad: '#ff3b4e', pending: '#ff9f1c', done: '#6b7280', term: '#9ca3af',
  link: '#36e7ff', linkBad: '#ff3b4e', cpu: '#36e7ff', mem: '#c77dff', memText: '#dcb8ff', badText: '#ff6b78', denied: '#ff3bd5', bg: '#05080c', ext: '#ffb627',
  ground: '#070b11', grid: '#123040', gridFine: '#0c1b26', plate: '#141a26', text: '#cbd5e1',
};
/** The glow around a legend swatch, in the terminal look only */
export const glow = (color: string) => (controlRoom() ? '' : `;box-shadow:0 0 6px ${color}`);
