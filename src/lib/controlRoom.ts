// Helpers of the technical tools in their control-room look (no effect in the terminal look, nor in the public builds
// without it): the characters the texts use as icons become line icons, and the long help beside a 3D view folds away.

export const CONTROL_ROOM = typeof document !== 'undefined' && document.documentElement.matches('.topic-theme[data-redone]');

/** glyph → path on a 20×20 grid, and what it says when it stands alone */
const ICONS: Record<string, [string, string?]> = {
  '✔': ['m4 10.5 4 4 8-9', 'OK'], '✓': ['m4 10.5 4 4 8-9', 'OK'],
  '✗': ['m5 5 10 10M15 5 5 15', 'KO'], '✘': ['m5 5 10 10M15 5 5 15', 'KO'], '✕': ['m5 5 10 10M15 5 5 15', '×'],
  '⛔': ['M10 2.8a7.2 7.2 0 1 0 0 14.4 7.2 7.2 0 0 0 0-14.4ZM7.3 7.3l5.4 5.4M12.7 7.3l-5.4 5.4', 'KO'],
  '⚠': ['M10 3.2 17.5 16h-15L10 3.2ZM10 8v3.8M10 13.9v.1', '!'],
  'ℹ': ['M10 2.8a7.2 7.2 0 1 0 0 14.4 7.2 7.2 0 0 0 0-14.4ZM10 9v4.5M10 6.5v.1', 'i'],
  '🔒': ['M5 9h10v7.5H5V9ZM7 9V6.5a3 3 0 0 1 6 0V9', 'TLS'], '🔓': ['M5 9h10v7.5H5V9ZM7 9V6.5a3 3 0 0 1 5.8-1.1', 'TLS'],
  '🔑': ['M7 9.5a3.5 3.5 0 1 0 0 1M10.5 10H17v3M14 10v2'],
  '⚙': ['M4 6h7M15 6h1M4 14h1M9 14h7M13 4v4M7 12v4'],
  '▶': ['M7 4.5 15 10l-8 5.5v-11Z'], '⬇': ['M10 3v10M6 9.5l4 4 4-4M4 17h12'],
  '⧉': ['M7 7h9v9H7V7ZM13 7V4H4v9h3'], '↻': ['M16 10a6 6 0 1 1-1.8-4.3M16.5 3v3.5H13'],
  '✎': ['m4 16 .8-3.5L13 4.3l2.7 2.7-8.2 8.2L4 16Z'], '⏸': ['M7 4.5v11M13 4.5v11', 'II'],
  '📌': ['M10 17c-3-3.5-5-6-5-8.5a5 5 0 0 1 10 0C15 11 13 13.5 10 17ZM10 7a1.5 1.5 0 1 0 0 3 1.5 1.5 0 0 0 0-3Z'],
  '➜': ['M4 10h12M11 5l5 5-5 5'], '🗑': ['M4 6h12M8 6V4h4v2M6 6l.7 10.5h6.6L14 6'],
  '🖼': ['M3 5h14v10H3V5ZM3 13l4-4 4 4 2-2 4 3.5'], '🐢': ['M10 3.5a6.5 6.5 0 1 0 0 13 6.5 6.5 0 0 0 0-13ZM10 6.5V10l2.5 1.5'],
  '⌂': ['M3.5 9.5 10 4l6.5 5.5M5.5 8.5V16h9V8.5'], '⛶': ['M4 7.5V4h3.5M12.5 4H16v3.5M16 12.5V16h-3.5M7.5 16H4v-3.5'],
  '⏏': ['M12 4h4v12h-4M9 7l-3 3 3 3M6.5 10H13', '⏏'], '◈': ['m10 3 6 3.5v7L10 17l-6-3.5v-7L10 3ZM4 6.5l6 3.5 6-3.5M10 10v7'],
};
const RE = new RegExp(`(${Object.keys(ICONS).join('|')})\\uFE0F?`, 'u');
const SKIP = 'pre, code, textarea, select, script, style, svg, .lk-skip, [contenteditable]';
const NS = 'http://www.w3.org/2000/svg';

function icon(glyph: string, alone: boolean): SVGSVGElement {
  const [d, label] = ICONS[glyph];
  const s = document.createElementNS(NS, 'svg');
  for (const [k, v] of Object.entries({ viewBox: '0 0 20 20', width: '1em', height: '1em', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.7', 'stroke-linecap': 'round', 'stroke-linejoin': 'round', class: 'cr-ico' })) s.setAttribute(k, v);
  if (alone && label) { s.setAttribute('role', 'img'); s.setAttribute('aria-label', label); } else s.setAttribute('aria-hidden', 'true');
  s.style.cssText = 'display:inline-block;flex:none;vertical-align:-0.14em';
  s.append(document.createElementNS(NS, 'path'));
  s.firstElementChild!.setAttribute('d', d);
  return s;
}

function iconize(text: Text) {
  if (!RE.test(text.data) || text.parentElement?.closest(SKIP)) return;
  const alone = text.parentElement!.textContent!.replace(new RegExp(RE.source, 'gu'), '').trim() === '';
  const out: Node[] = [];
  for (const part of text.data.split(new RegExp(RE.source, 'u'))) {
    if (!part) continue;
    if (!ICONS[part]) { out.push(document.createTextNode(part)); continue; }
    // the character stays in the text (copy, tests), out of sight
    const kept = document.createElement('span');
    kept.className = 'lk-skip';
    kept.textContent = part;
    out.push(kept, icon(part, alone));
  }
  text.replaceWith(...out);
}

function walk(n: Node) {
  if (n.nodeType === Node.TEXT_NODE) { iconize(n as Text); return; }
  if (n.nodeType !== Node.ELEMENT_NODE || (n as Element).closest(SKIP)) return;
  const w = document.createTreeWalker(n, NodeFilter.SHOW_TEXT);
  const found: Text[] = [];
  while (w.nextNode()) if (RE.test((w.currentNode as Text).data)) found.push(w.currentNode as Text);
  found.forEach(iconize);
}

/** Line icons instead of the characters, now and in everything the tool writes later */
export function lineIcons(root: HTMLElement) {
  if (!CONTROL_ROOM) return;
  walk(root);
  new MutationObserver((list) => {
    for (const m of list) {
      if (m.type === 'characterData') { if (m.target.isConnected) walk(m.target); } else m.addedNodes.forEach((n) => { if (n.isConnected) walk(n); });
    }
  }).observe(root, { subtree: true, childList: true, characterData: true });
}

/** Moves the help and settings of a side panel into a closed <details> at its foot */
export function foldAside(aside: HTMLElement | null, parts: (Element | null)[], label: string) {
  if (!CONTROL_ROOM || !aside) return;
  const d = document.createElement('details');
  d.className = 'cr-more';
  const s = document.createElement('summary');
  s.textContent = label;
  d.append(s, ...parts.filter((x): x is Element => !!x));
  aside.append(d);
}
