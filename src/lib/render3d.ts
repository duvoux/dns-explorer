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
