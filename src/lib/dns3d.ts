// /dns 3D view, two pictures of one lookup:
// - the delegation tree: one platform per zone (root, TLD, domain…), one capsule per name server, an arc for each
//   referral coloured by its DNSSEC link (signed and validated, unsigned, broken) and a gold hub for the answer.
//   With the bridge it is the real trace (the server asked at each step, its latency); without, the NS and DS
//   chain that DNS-over-HTTPS gives.
// - the resolvers globe: one hub per distinct answer, the resolvers that gave it around it, a bar for the latency.
// Same Babylon.js scene as /k8s, /ceph and /aws (k8s3dScene.ts, loaded the first time) and the same Canvas globe
// as the other tools (sphereGraph.ts).

import { isLite, whenSized, QUALITIES, savedQuality, saveQuality, type Quality } from './render3d';
import type { Cluster3DScene, Flow3D, FlowVerdict, Node3D, Pick3D, Pod3D, Svc3D, World } from './k8s3dScene';
import { SphereGraph, type SphereItem, type Selection } from './sphereGraph';
import { sphereFullscreen } from './sphereFullscreen';
import { CONTROL_ROOM, foldAside } from './controlRoom';

type Lang = 'fr' | 'en' | 'es';
export type Status = 'secure' | 'insecure' | 'bogus' | 'indeterminate';

/** one zone of the chain, from the root down to the zone that answers */
export interface TreeZone {
  zone: string;
  /** DNSSEC status of the zone (from the browser's validation), null when unknown */
  status: Status | null;
  ns: { name: string; ips: string[] }[];
  ds: number;
  ttl?: number;
  /** the server actually asked at this step (real trace, bridge) */
  queried?: { server: string; ip: string; rtt?: number; proto?: string; rcode?: string; aa?: boolean; error?: string };
}
export interface Tree {
  name: string; type: string; source: 'trace' | 'doh';
  zones: TreeZone[];
  answer: { text: string; ok: boolean; status: Status | null; rcode: string };
}
export interface Spread {
  name: string; type: string;
  rows: { id: string; name: string; ip: string; ok: boolean; values: string[]; rcode?: string; error?: string; rtt?: number; ad?: boolean; proto?: string; filter?: boolean }[];
}

const L = {
  fr: {
    tree: 'Arbre de délégation', globe: 'Résolveurs (globe)',
    settings: 'Commandes et réglages', render: 'Rendu', qualities: { auto: 'auto', high: 'complet', low: 'léger' }, why: { auto: 'auto', forced: 'choisi', touch: 'appareil tactile', narrow: 'fenêtre étroite' }, liteOn: 'rendu léger', liteOff: 'rendu complet',
    loading: 'chargement du moteur 3D…', noGl: 'WebGL indisponible dans ce navigateur : utilisez les onglets Délégation et DNSSEC.',
    home: 'recentrer', full: 'plein écran', waiting: '—',
    help: 'glisser : tourner · ctrl/clic droit : déplacer · molette ou +/- : zoom · clic : détails · double-clic : s’approcher',
    pick: 'Cliquez une zone, un serveur ou la réponse.',
    srcTrace: 'vraie trace depuis la racine (pont local)', srcDoh: 'chaîne NS et DS vue par DNS-over-HTTPS (la vraie trace demande le pont)',
    links: { ok: 'référence signée et validée', retrans: 'référence non signée', dropped: 'DNSSEC cassé', unreplied: 'pas de réponse' } as Record<string, string>,
    zones: { ok: 'zone signée (sécurisée)', warn: 'zone non signée', bad: 'zone invalide' },
    servers: { ok: 'serveur interrogé / joignable', done: 'serveur non interrogé', bad: 'erreur / sans adresse' },
    statuses: { secure: 'sécurisé', insecure: 'non signé', bogus: 'invalide', indeterminate: 'indéterminé' } as Record<Status, string>,
    latency: 'latence', answer: 'Réponse', noAnswer: 'aucune réponse', zone: 'Zone', server: 'Serveur', asked: 'interrogé', notAsked: 'non interrogé', noAddr: 'sans adresse',
    status: (z: number, s: number) => `${z} zone(s) · ${s} serveur(s)`,
    agree: 'Tous les résolveurs donnent la même réponse', disagree: (n: number) => `${n} réponses différentes`,
    globeHelp: 'un pôle par réponse distincte, les résolveurs qui la donnent autour ; la barre monte avec la latence (300 ms = pleine)',
    major: 'réponse majoritaire', minor: 'réponse minoritaire', failed: 'erreur ou refus', nodata: '(aucune donnée)',
    globeTitle: 'Résolveurs comparés', globeOrder: 'tri : plus rapides d’abord',
  },
  en: {
    tree: 'Delegation tree', globe: 'Resolvers (globe)',
    settings: 'Controls and settings', render: 'Rendering', qualities: { auto: 'auto', high: 'full', low: 'light' }, why: { auto: 'auto', forced: 'chosen', touch: 'touch device', narrow: 'narrow window' }, liteOn: 'light rendering', liteOff: 'full rendering',
    loading: 'loading the 3D engine…', noGl: 'WebGL is not available in this browser: use the Delegation and DNSSEC tabs.',
    home: 'recentre', full: 'full screen', waiting: '—',
    help: 'drag: rotate · ctrl/right click: pan · wheel or +/-: zoom · click: details · double click: fly closer',
    pick: 'Click a zone, a server or the answer.',
    srcTrace: 'real trace from the root (local bridge)', srcDoh: 'NS and DS chain as seen over DNS-over-HTTPS (the real trace needs the bridge)',
    links: { ok: 'signed and validated referral', retrans: 'unsigned referral', dropped: 'broken DNSSEC', unreplied: 'no answer' } as Record<string, string>,
    zones: { ok: 'signed zone (secure)', warn: 'unsigned zone', bad: 'invalid zone' },
    servers: { ok: 'server asked / reachable', done: 'server not asked', bad: 'error / no address' },
    statuses: { secure: 'secure', insecure: 'unsigned', bogus: 'invalid', indeterminate: 'indeterminate' } as Record<Status, string>,
    latency: 'latency', answer: 'Answer', noAnswer: 'no answer', zone: 'Zone', server: 'Server', asked: 'asked', notAsked: 'not asked', noAddr: 'no address',
    status: (z: number, s: number) => `${z} zone(s) · ${s} server(s)`,
    agree: 'Every resolver gives the same answer', disagree: (n: number) => `${n} different answers`,
    globeHelp: 'one pole per distinct answer, the resolvers that give it around it; the bar rises with the latency (300 ms = full)',
    major: 'majority answer', minor: 'minority answer', failed: 'error or refusal', nodata: '(no data)',
    globeTitle: 'Resolvers compared', globeOrder: 'fastest first',
  },
  es: {
    tree: 'Árbol de delegación', globe: 'Resolutores (globo)',
    settings: 'Controles y ajustes', render: 'Renderizado', qualities: { auto: 'auto', high: 'completo', low: 'ligero' }, why: { auto: 'auto', forced: 'elegido', touch: 'dispositivo táctil', narrow: 'ventana estrecha' }, liteOn: 'renderizado ligero', liteOff: 'renderizado completo',
    loading: 'cargando el motor 3D…', noGl: 'WebGL no está disponible en este navegador: use las pestañas Delegación y DNSSEC.',
    home: 'recentrar', full: 'pantalla completa', waiting: '—',
    help: 'arrastrar: girar · ctrl/clic derecho: desplazar · rueda o +/-: zoom · clic: detalles · doble clic: acercarse',
    pick: 'Haga clic en una zona, un servidor o la respuesta.',
    srcTrace: 'traza real desde la raíz (puente local)', srcDoh: 'cadena NS y DS vista por DNS-over-HTTPS (la traza real necesita el puente)',
    links: { ok: 'referencia firmada y validada', retrans: 'referencia sin firmar', dropped: 'DNSSEC roto', unreplied: 'sin respuesta' } as Record<string, string>,
    zones: { ok: 'zona firmada (segura)', warn: 'zona sin firmar', bad: 'zona inválida' },
    servers: { ok: 'servidor consultado / accesible', done: 'servidor no consultado', bad: 'error / sin dirección' },
    statuses: { secure: 'seguro', insecure: 'sin firmar', bogus: 'inválido', indeterminate: 'indeterminado' } as Record<Status, string>,
    latency: 'latencia', answer: 'Respuesta', noAnswer: 'sin respuesta', zone: 'Zona', server: 'Servidor', asked: 'consultado', notAsked: 'no consultado', noAddr: 'sin dirección',
    status: (z: number, s: number) => `${z} zona(s) · ${s} servidor(es)`,
    agree: 'Todos los resolutores dan la misma respuesta', disagree: (n: number) => `${n} respuestas distintas`,
    globeHelp: 'un polo por respuesta distinta, los resolutores que la dan alrededor; la barra sube con la latencia (300 ms = llena)',
    major: 'respuesta mayoritaria', minor: 'respuesta minoritaria', failed: 'error o rechazo', nodata: '(sin datos)',
    globeTitle: 'Resolutores comparados', globeOrder: 'más rápidos primero',
  },
};

// Same palette as the scene (k8s3dScene PAL / FLOW_COLORS)
const COL = { ok: '#2bff88', warn: '#ffd23f', bad: '#ff3b4e', done: '#6b7280' };
/** the globe is drawn on the page's own background: colours that hold on it, in light and in dark */
const globeCol = () => (CONTROL_ROOM ? ((v) => ({ ok: v('--lk-main'), warn: v('--t-yellow'), bad: v('--t-red') }))((k: string) => getComputedStyle(document.documentElement).getPropertyValue(k).trim()) : COL);
const LINK: Record<string, string> = { ok: '#36e7ff', retrans: '#ffd23f', dropped: '#ff3b4e', unreplied: '#ff9f1c' };
const btn = 'border border-terminal-green/50 text-terminal-green hover:bg-terminal-green/10 rounded px-2 py-0.5 font-mono text-xs transition-colors';
const field = 'bg-black border border-terminal-green/30 rounded px-1 py-0.5 text-terminal-green font-mono text-xs';
const esc = (s: unknown) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]!);
const dot = (c: string, round = true) => `<span class="inline-block w-3 h-3 ${round ? 'rounded-full' : ''}" style="background:${c};box-shadow:0 0 6px ${c}"></span>`;
const bar = (c: string) => `<span class="inline-block w-4 h-1" style="background:${c}"></span>`;
const linkOf = (s: Status | null): FlowVerdict => (s === 'secure' ? 'ok' : s === 'bogus' ? 'dropped' : 'retrans');

type Data = { kind: 'zone'; z: TreeZone } | { kind: 'server'; z: TreeZone; ns: TreeZone['ns'][number]; asked: boolean } | { kind: 'answer' };

export class Dns3DView {
  private T: (typeof L)['fr'];
  private mode: 'tree' | 'globe' = 'tree';
  private scene: Cluster3DScene | null = null;
  private loading: Promise<void> | null = null;
  private sphere: SphereGraph | null = null;
  private visible = false;
  private tree: Tree | null = null;
  private spread: Spread | null = null;
  private quality: Quality = savedQuality();
  private lite = isLite(this.quality);
  private q = <E extends HTMLElement>(s: string) => this.el.querySelector(s) as E;
  private onFull = () => {
    const st = this.q('[data-stage]');
    this.q<HTMLCanvasElement>('[data-canvas]').style.height = document.fullscreenElement === st ? '100vh' : '65vh';
  };

  constructor(private el: HTMLElement, private lang: Lang) {
    const T = (this.T = L[lang]);
    el.innerHTML = `
      <div class="flex flex-wrap gap-1 mb-2" role="group">
        <button type="button" data-mode="tree" aria-pressed="true" class="${btn}">${T.tree}</button>
        <button type="button" data-mode="globe" aria-pressed="false" class="${btn}">${T.globe}</button>
      </div>
      <div class="grid gap-3 items-start lg:grid-cols-[1fr_18rem]">
        <div>
          <div data-stage class="relative border border-terminal-green/30 rounded overflow-hidden bg-black">
            <canvas data-canvas tabindex="0" aria-label="${esc(T.tree)}" class="block w-full outline-none touch-none" style="height: 65vh"></canvas>
            <div data-tip class="pointer-events-none absolute z-10 max-w-xs bg-gray-900/95 border border-terminal-green/30 rounded px-2 py-1 text-xs text-terminal-white whitespace-pre-line" hidden></div>
            <p data-status class="absolute left-2 bottom-2 right-2 text-xs text-terminal-dim"></p>
            <div class="absolute right-2 top-2 flex gap-1">
              <button data-act="home" type="button" class="${btn} bg-black/60">⌂ ${T.home}</button>
              <button data-act="full" type="button" class="${btn} bg-black/60">⛶ ${T.full}</button>
            </div>
          </div>
          <div data-globe-wrap class="relative border border-terminal-green/30 rounded overflow-hidden" hidden>
            <canvas data-globe tabindex="0" aria-label="${esc(T.globeTitle)}" class="block w-full h-[65vh] min-h-[22rem] outline-none"></canvas>
            <div data-gtip class="pointer-events-none absolute z-10 max-w-xs bg-gray-900/95 border border-terminal-green/30 rounded px-2 py-1 text-xs text-terminal-white whitespace-pre-line" hidden></div>
          </div>
        </div>
        <aside class="space-y-3 text-xs">
          <p data-src class="text-terminal-yellow"></p>
          <ul data-legend class="space-y-1 text-terminal-white"></ul>
          <p data-help class="text-terminal-dim">${T.help}</p>
          <label data-qwrap class="flex items-center justify-between gap-2 text-terminal-dim">${T.render}<select data-quality class="${field}">${QUALITIES.map((x) => `<option value="${x}">${T.qualities[x]}</option>`).join('')}</select></label>
          <p data-diag class="text-terminal-dim break-words"></p>
          <div data-info class="border border-terminal-green/20 rounded p-2 text-terminal-white whitespace-pre-wrap break-words">${T.pick}</div>
        </aside>
      </div>`;
    foldAside(el.querySelector('aside'), [this.q('[data-help]'), this.q('[data-qwrap]'), this.q('[data-diag]')], T.settings);
    const qs = this.q<HTMLSelectElement>('[data-quality]');
    qs.value = this.quality;
    qs.addEventListener('change', () => {
      this.quality = qs.value as Quality;
      saveQuality(this.quality);
      this.lite = isLite(this.quality);
      this.scene?.dispose();
      this.scene = null;
      this.loading = null;
      if (this.visible && this.mode === 'tree') this.show();
    });
    el.addEventListener('click', (e) => {
      const m = (e.target as HTMLElement).closest('button[data-mode]') as HTMLElement | null;
      if (m) { this.setMode(m.dataset.mode as 'tree' | 'globe'); return; }
      const b = (e.target as HTMLElement).closest('button[data-act]') as HTMLElement | null;
      if (!b) return;
      if (b.dataset.act === 'home') this.scene?.home();
      else if (b.dataset.act === 'full') {
        const st = this.q('[data-stage]');
        if (document.fullscreenElement === st) document.exitFullscreen();
        else st.requestFullscreen?.().catch(() => {});
      }
    });
    document.addEventListener('fullscreenchange', this.onFull);
  }

  /** the delegation tree changed (new lookup, or the trace finished) */
  setTree(t: Tree) {
    this.tree = t;
    if (this.visible && this.mode === 'tree') this.rebuildTree();
  }
  /** the resolvers' answers changed */
  setSpread(s: Spread) {
    this.spread = s;
    if (this.visible && this.mode === 'globe') this.rebuildGlobe();
  }

  show() {
    this.visible = true;
    if (this.mode === 'globe') { this.rebuildGlobe(); return; }
    this.ensureScene().then(() => {
      if (!this.visible || this.mode !== 'tree' || !this.scene) return;
      this.scene.start();
      this.rebuildTree();
    });
  }
  hide() {
    this.visible = false;
    this.scene?.stop();
    this.q('[data-tip]').hidden = true;
  }
  dispose() {
    this.hide();
    this.scene?.dispose();
    this.scene = null;
    this.sphere?.destroy();
    this.sphere = null;
    document.removeEventListener('fullscreenchange', this.onFull);
  }
  /** for the tests and the diagnostic line */
  get ready() { return this.mode === 'tree' ? !!this.scene : !!this.sphere; }

  private setMode(m: 'tree' | 'globe') {
    this.mode = m;
    for (const b of this.el.querySelectorAll<HTMLElement>('button[data-mode]')) b.setAttribute('aria-pressed', String(b.dataset.mode === m));
    this.q('[data-stage]').hidden = m !== 'tree';
    this.q('[data-globe-wrap]').hidden = m !== 'globe';
    this.q('[data-qwrap]').hidden = m !== 'tree';
    this.q('[data-diag]').hidden = m !== 'tree';
    this.q('[data-info]').textContent = this.T.pick;
    if (m === 'globe') this.scene?.stop();
    if (this.visible) this.show();
  }

  private setStatus(text: string, bad = false) {
    const s = this.q('[data-status]');
    s.className = `absolute left-2 bottom-2 right-2 text-xs ${bad ? 'text-terminal-red' : 'text-terminal-dim'}`;
    s.textContent = text;
  }

  private ensureScene(): Promise<void> {
    if (this.scene) return Promise.resolve();
    if (this.loading) return this.loading;
    const T = this.T;
    const gl = document.createElement('canvas').getContext('webgl2') ?? document.createElement('canvas').getContext('webgl');
    if (!gl) { this.setStatus(T.noGl, true); return Promise.resolve(); }
    this.setStatus(T.loading);
    const canvas = this.q<HTMLCanvasElement>('[data-canvas]');
    this.loading = whenSized(canvas).then(() => import('./k8s3dScene')).then(({ createClusterScene }) => {
      this.lite = isLite(this.quality);
      this.scene = createClusterScene(canvas, {
        shape: 'capsule', hubLabels: true, flows: true,
        gauges: ['', ''],
        lite: this.lite.lite,
        reducedMotion: matchMedia('(prefers-reduced-motion: reduce)').matches,
        envUrl: '/k8s/3d/studio.env',
        onHover: (p, x, y) => this.hover(p, x, y),
        onSelect: (p) => { this.q('[data-info]').textContent = p ? this.describe(p) : T.pick; },
      });
      const d = this.q('[data-diag]');
      d.textContent = `${this.scene.info()} · ${this.lite.lite ? T.liteOn : T.liteOff} (${T.why[this.lite.why as keyof typeof T.why]})`;
      this.setStatus('');
    }).catch((e) => this.setStatus(`${T.noGl} (${(e as Error).message})`, true));
    return this.loading;
  }

  // ── delegation tree ──
  private rebuildTree() {
    const t = this.tree, T = this.T;
    this.legendTree();
    if (!t || !this.scene) return;
    this.q('[data-src]').textContent = t.source === 'trace' ? T.srcTrace : T.srcDoh;
    const nodes: Node3D[] = [], pods: Pod3D[] = [], flows: Flow3D[] = [];
    const podOf = new Map<string, string>();
    for (const z of t.zones) {
      const st: Node3D['state'] = z.status === 'secure' ? 'ok' : z.status === 'bogus' ? 'bad' : 'warn';
      const rtt = z.queried?.rtt;
      nodes.push({
        name: z.zone, state: st, cpu: null, mem: null,
        sub: [`${z.ns.length} NS`, `DS ${z.ds}`, z.status ? T.statuses[z.status] : '', rtt !== undefined ? `${rtt} ms` : ''].filter(Boolean).join(' · '),
        data: { kind: 'zone', z } satisfies Data,
      });
      for (const ns of z.ns.slice(0, 26)) {
        const asked = !!z.queried && ns.name.toLowerCase() === z.queried.server.toLowerCase();
        const id = `${z.zone}|${ns.name}`;
        if (asked) podOf.set(z.zone, id);
        pods.push({
          id, ns: z.zone, name: ns.name, node: z.zone, h: 1,
          state: asked ? (z.queried!.error ? 'bad' : 'ok') : t.source === 'trace' ? 'done' : ns.ips.length ? 'ok' : 'bad',
          sort: `${asked ? 0 : 1}|${ns.name}`,
          data: { kind: 'server', z, ns, asked } satisfies Data,
        });
      }
    }
    // a referral: from the server that gave it (or the parent zone) to the child zone, coloured by the child's DNSSEC link
    t.zones.forEach((z, i) => {
      const child = t.zones[i + 1];
      if (!child) return;
      const from = podOf.get(z.zone);
      flows.push({ id: `ref-${child.zone}`, from: from ? { kind: 'pod', id: from } : { kind: 'node', id: z.zone }, to: { kind: 'node', id: child.zone }, rate: 0.9, verdict: linkOf(child.status) });
    });
    // the answer floats above the servers of the last zone (the one asked, with the trace): cyan, or red without one
    const last = t.zones[t.zones.length - 1];
    const under = last ? (podOf.has(last.zone) ? [podOf.get(last.zone)!] : pods.filter((p) => p.node === last.zone).map((p) => p.id)) : [];
    const svcs: Svc3D[] = [{ id: 'answer', ns: '', name: t.answer.text.length > 44 ? `${t.answer.text.slice(0, 43)}…` : t.answer.text, pods: under.map((id) => ({ id, ready: t.answer.ok })), data: { kind: 'answer' } satisfies Data }];
    if (last) {
      const from = podOf.get(last.zone);
      flows.push({ id: 'answer', from: from ? { kind: 'pod', id: from } : { kind: 'node', id: last.zone }, to: { kind: 'svc', id: 'answer' }, rate: 1, verdict: t.answer.status === 'bogus' ? 'dropped' : t.answer.ok ? linkOf(t.answer.status) : 'unreplied' });
    }
    const w: World = { nodes, pods, svcs, flows, waiting: T.waiting };
    this.scene.update(w);
    this.setStatus(T.status(nodes.length, pods.length), t.zones.some((z) => z.status === 'bogus') || !t.answer.ok);
  }

  private legendTree() {
    const T = this.T;
    this.q('[data-legend]').innerHTML = [
      ...(['ok', 'warn', 'bad'] as const).map((s) => `<li class="flex items-center gap-2">${dot(COL[s], false)}${esc(T.zones[s])}</li>`),
      ...(['ok', 'done', 'bad'] as const).map((s) => `<li class="flex items-center gap-2">${dot(COL[s])}${esc(T.servers[s])}</li>`),
      ...Object.keys(LINK).map((k) => `<li class="flex items-center gap-2">${bar(LINK[k])}${esc(T.links[k])}</li>`),
      `<li class="flex items-center gap-2">${dot(LINK.ok)}${esc(T.answer)} ${dot(COL.bad)}${esc(T.noAnswer)}</li>`,
    ].join('');
  }

  private describe(p: NonNullable<Pick3D>): string {
    const T = this.T, t = this.tree;
    const d = (p.kind === 'pod' ? p.pod.data : p.kind === 'node' ? p.node.data : p.svc.data) as Data;
    if (d.kind === 'zone') {
      const z = d.z;
      return [`${T.zone} ${z.zone}`, z.status ? `DNSSEC : ${T.statuses[z.status]}` : '', `${z.ns.length} NS · DS ${z.ds}${z.ttl !== undefined ? ` · TTL ${z.ttl}` : ''}`,
        z.queried ? `${T.asked} : ${z.queried.server} (${z.queried.ip})${z.queried.rtt !== undefined ? ` ${z.queried.rtt} ms` : ''}${z.queried.proto ? ` ${z.queried.proto}` : ''}${z.queried.rcode ? ` · ${z.queried.rcode}` : ''}${z.queried.aa ? ' · AA' : ''}${z.queried.error ? ` · ${z.queried.error}` : ''}` : ''].filter(Boolean).join('\n');
    }
    if (d.kind === 'server') {
      const q = d.asked ? d.z.queried : undefined;
      return [`${T.server} ${d.ns.name}`, `${T.zone} ${d.z.zone}`, d.ns.ips.join('\n') || T.noAddr,
        t?.source === 'trace' ? (d.asked ? `${T.asked}${q?.rtt !== undefined ? ` · ${q.rtt} ms` : ''}${q?.error ? ` · ${q.error}` : ''}` : T.notAsked) : ''].filter(Boolean).join('\n');
    }
    return t ? [`${T.answer} : ${t.name} ${t.type}`, t.answer.rcode, t.answer.text, t.answer.status ? `DNSSEC : ${T.statuses[t.answer.status]}` : ''].filter(Boolean).join('\n') : '';
  }

  private hover(p: Pick3D, x: number, y: number) {
    const tip = this.q('[data-tip]');
    if (!p) { tip.hidden = true; return; }
    tip.textContent = this.describe(p);
    const w = this.q('[data-canvas]').clientWidth;
    tip.style.left = `${Math.max(0, Math.min(x + 14, w - 280))}px`;
    tip.style.top = `${y + 14}px`;
    tip.hidden = false;
  }

  // ── resolvers globe ──
  private rebuildGlobe() {
    const s = this.spread, T = this.T, COL = globeCol();
    const canvas = this.q<HTMLCanvasElement>('[data-globe]');
    const tip = this.q('[data-gtip]');
    this.q('[data-help]').textContent = T.globeHelp;
    if (!this.sphere) {
      this.sphere = new SphereGraph(canvas, {
        reducedMotion: matchMedia('(prefers-reduced-motion: reduce)').matches,
        hubColor: CONTROL_ROOM ? '#7d8a84' : '#9ca3af',
        onSelect: (sel) => { this.q('[data-info]').textContent = sel ? this.globeText(sel) : T.pick; },
        onHover: (sel, x, y) => {
          if (!sel) { tip.hidden = true; return; }
          tip.textContent = this.globeText(sel);
          tip.style.left = `${Math.max(0, Math.min(x + 14, canvas.clientWidth - 280))}px`;
          tip.style.top = `${y + 14}px`;
          tip.hidden = false;
        },
      });
      sphereFullscreen({
        canvas, detail: this.q('[data-info]'), lang: this.lang, param: 'dns3d',
        title: () => T.globeTitle, order: () => T.globeOrder,
        sort: (a, b) => ((a.data as Spread['rows'][number]).rtt ?? 1e9) - ((b.data as Spread['rows'][number]).rtt ?? 1e9),
        row: (it) => {
          const r = it.data as Spread['rows'][number];
          return { primary: r.name, secondary: `${r.ip} · ${it.group}`, value: r.rtt !== undefined ? `${r.rtt} ms` : r.error ?? '', valueClass: r.ok ? 'text-terminal-cyan' : 'text-terminal-red', color: it.color };
        },
      });
    }
    if (!s) return;
    const key = (r: Spread['rows'][number]) => (r.ok ? (r.rcode && r.rcode !== 'NOERROR' ? r.rcode : r.values.length ? (r.values.length > 1 ? `${r.values[0]} (+${r.values.length - 1})` : r.values[0]) : T.nodata) : `✗ ${r.error ?? '?'}`);
    const freq = new Map<string, number>();
    for (const r of s.rows) if (r.ok) freq.set(key(r), (freq.get(key(r)) ?? 0) + 1);
    const major = [...freq].sort((a, b) => b[1] - a[1])[0]?.[0];
    const items: SphereItem[] = s.rows.map((r) => {
      const k = key(r);
      const color = !r.ok || (r.rcode && r.rcode !== 'NOERROR') ? COL.bad : k === major ? COL.ok : COL.warn;
      return { id: r.id, label: r.name, group: k.length > 60 ? `${k.slice(0, 59)}…` : k, color, size: 5, bar: r.rtt !== undefined ? Math.min(1, r.rtt / 300) : undefined, data: r };
    });
    this.sphere.setData(items);
    this.q('[data-src]').textContent = `${s.name} ${s.type} — ${freq.size <= 1 ? T.agree : T.disagree(freq.size)}`;
    this.q('[data-legend]').innerHTML = [
      `<li class="flex items-center gap-2">${dot(COL.ok)}${esc(T.major)}</li>`,
      `<li class="flex items-center gap-2">${dot(COL.warn)}${esc(T.minor)}</li>`,
      `<li class="flex items-center gap-2">${dot(COL.bad)}${esc(T.failed)}</li>`,
    ].join('');
  }

  private globeText(sel: NonNullable<Selection>): string {
    if (sel.kind === 'group') return `${sel.group}\n${sel.items.map((i) => i.label).join(', ')}`;
    const r = sel.item.data as Spread['rows'][number];
    return [r.name, r.ip, r.ok ? `${r.rcode ?? ''}${r.ad ? ' · AD' : ''}${r.proto ? ` · ${r.proto}` : ''}` : r.error ?? '', r.rtt !== undefined ? `${r.rtt} ms` : '', ...r.values.slice(0, 8)].filter(Boolean).join('\n');
  }
}
