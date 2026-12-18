// Tag / label picker: a pop-up listing the keys and values found on the current items, with counts.
// Clicking values writes tokens into the page's filter field (values of one key are ORed, keys are ANDed),
// so the selection is plain filter text: editable, shareable, and applied by the views that use the filter.

type Lang = 'fr' | 'en' | 'es';
const TXT = {
  fr: { search: 'chercher une clé ou une valeur…', clear: 'effacer', none: 'aucun tag sur ces éléments', more: (n: number) => `+${n} valeur(s)` },
  en: { search: 'search a key or a value…', clear: 'clear', none: 'no tags on these items', more: (n: number) => `+${n} value(s)` },
  es: { search: 'buscar una clave o un valor…', clear: 'borrar', none: 'ninguna etiqueta en estos elementos', more: (n: number) => `+${n} valor(es)` },
};
const MAX_VALUES = 40;

export interface TagSyntax {
  /** The filter tokens of a selection (one key, its values) */
  format: (key: string, values: string[]) => string;
  /** Reads the selection back from the filter text: tag tokens found, and the text without them */
  parse: (text: string) => { sel: Map<string, Set<string>>; rest: string };
}

export class TagPicker {
  private pop: HTMLElement;
  private open = false;
  private q = '';
  private expanded = new Set<string>();

  constructor(
    private button: HTMLElement,
    private input: HTMLInputElement,
    private items: () => (Record<string, string> | undefined)[],
    private syntax: TagSyntax,
    private lang: Lang,
  ) {
    const host = button.parentElement!;
    if (getComputedStyle(host).position === 'static') host.style.position = 'relative';
    this.pop = document.createElement('div');
    this.pop.className = 'absolute left-0 top-full mt-1 z-30 w-[min(34rem,92vw)] max-h-[60vh] overflow-auto bg-gray-950 border border-terminal-green/50 rounded p-2 text-xs shadow-lg';
    this.pop.hidden = true;
    host.append(this.pop);
    button.setAttribute('aria-expanded', 'false');
    button.addEventListener('click', (e) => { e.stopPropagation(); this.toggle(); });
    document.addEventListener('pointerdown', (e) => {
      if (this.open && !this.pop.contains(e.target as Node) && !button.contains(e.target as Node)) this.toggle(false);
    });
    document.addEventListener('keydown', (e) => { if (this.open && e.key === 'Escape') { this.toggle(false); e.stopPropagation(); } }, true);
    this.pop.addEventListener('input', (e) => {
      const t = e.target as HTMLInputElement;
      if (t.dataset.tq !== undefined) { this.q = t.value.toLowerCase(); this.render(true); }
    });
    this.pop.addEventListener('click', (e) => {
      const b = (e.target as HTMLElement).closest('[data-tk]') as HTMLElement | null;
      if (!b) return;
      const k = b.dataset.tk!, v = b.dataset.tv;
      if (b.dataset.clear !== undefined) return this.write(new Map());
      if (v === undefined) {
        if (this.expanded.has(k)) this.expanded.delete(k); else this.expanded.add(k);
        return this.render();
      }
      const { sel } = this.syntax.parse(this.input.value);
      const set = sel.get(k) ?? new Set<string>();
      if (set.has(v)) set.delete(v); else set.add(v);
      if (set.size) sel.set(k, set); else sel.delete(k);
      this.expanded.add(k);
      this.write(sel);
    });
    // the field may change by hand: keep the button's count right
    input.addEventListener('input', () => { this.badge(); if (this.open) this.render(); });
    this.badge();
  }

  /** Call when the items change (new inventory, other list) */
  refresh() { this.badge(); if (this.open) this.render(); }

  private toggle(on = !this.open) {
    this.open = on;
    this.pop.hidden = !on;
    this.button.setAttribute('aria-expanded', String(on));
    if (on) { this.render(); this.pop.querySelector<HTMLInputElement>('[data-tq]')?.focus(); }
  }

  private badge() {
    const n = [...this.syntax.parse(this.input.value).sel.values()].reduce((a, s) => a + s.size, 0);
    const c = this.button.querySelector('[data-tcount]');
    if (c) c.textContent = n ? ` ${n}` : '';
    this.button.style.borderColor = n ? 'rgba(0,255,65,.8)' : '';
  }

  private write(sel: Map<string, Set<string>>) {
    const { rest } = this.syntax.parse(this.input.value);
    const toks = [...sel].map(([k, vs]) => this.syntax.format(k, [...vs]));
    this.input.value = [rest.trim(), ...toks].filter(Boolean).join(' ');
    this.input.dispatchEvent(new Event('input', { bubbles: true }));
  }

  private render(keepSearch = false) {
    const esc = (s: string) => s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
    const { sel } = this.syntax.parse(this.input.value);
    const keys = new Map<string, Map<string, number>>();
    for (const t of this.items()) {
      if (!t) continue;
      for (const [k, v] of Object.entries(t)) {
        const m = keys.get(k) ?? keys.set(k, new Map()).get(k)!;
        m.set(v, (m.get(v) ?? 0) + 1);
      }
    }
    for (const [k, vs] of sel) { const m = keys.get(k) ?? keys.set(k, new Map()).get(k)!; for (const v of vs) if (!m.has(v)) m.set(v, 0); }
    const T = TXT[this.lang];
    const q = this.q;
    const rows = [...keys]
      .map(([k, m]) => ({ k, vals: [...m].filter(([v]) => !q || k.toLowerCase().includes(q) || v.toLowerCase().includes(q)).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])), n: [...m.values()].reduce((a, b) => a + b, 0) }))
      .filter((x) => x.vals.length)
      .sort((a, b) => Number(sel.has(b.k)) - Number(sel.has(a.k)) || b.n - a.n || a.k.localeCompare(b.k));
    const body = rows.map(({ k, vals, n }) => {
      const open = this.expanded.has(k) || sel.has(k) || !!q || rows.length <= 4;
      const chosen = sel.get(k);
      const chips = open ? `<div class="flex flex-wrap gap-1 mt-1 ml-3">${vals.slice(0, MAX_VALUES).map(([v, c]) => {
        const on = !!chosen?.has(v);
        return `<button type="button" data-tk="${esc(k)}" data-tv="${esc(v)}" aria-pressed="${on}" class="rounded px-1.5 border ${on ? 'border-terminal-green text-terminal-green' : 'border-terminal-green/30 text-terminal-white hover:border-terminal-green/70'}"${on ? ' style="background:rgba(0,255,65,.18)"' : ''}>${esc(v || '""')} <span class="text-terminal-dim">${c}</span></button>`;
      }).join('')}${vals.length > MAX_VALUES ? `<span class="text-terminal-dim">${T.more(vals.length - MAX_VALUES)}</span>` : ''}</div>` : '';
      return `<li class="py-0.5"><button type="button" data-tk="${esc(k)}" class="w-full flex gap-2 text-left hover:text-terminal-green ${chosen ? 'text-terminal-green' : 'text-terminal-yellow'}"><span>${open ? '▾' : '▸'}</span><span class="flex-1 truncate">${esc(k)}</span><span class="text-terminal-dim">${n}</span></button>${chips}</li>`;
    }).join('');
    const head = `<div class="flex gap-2 mb-2"><input data-tq class="flex-1 bg-black/40 border border-terminal-green/40 rounded px-1 py-0.5 text-terminal-white" placeholder="${T.search}" spellcheck="false" autocomplete="off" />${sel.size ? `<button type="button" data-tk="" data-clear class="border border-terminal-green/40 text-terminal-green rounded px-2">${T.clear}</button>` : ''}</div>`;
    const focused = keepSearch && document.activeElement?.hasAttribute('data-tq');
    this.pop.innerHTML = head + (body ? `<ul>${body}</ul>` : `<p class="text-terminal-dim">${T.none}</p>`);
    const qi = this.pop.querySelector<HTMLInputElement>('[data-tq]')!;
    qi.value = this.q;
    if (focused) { qi.focus(); qi.setSelectionRange(qi.value.length, qi.value.length); }
  }
}
