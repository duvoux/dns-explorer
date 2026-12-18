// /dns: how queries leave the page. Two transports:
// - DNS-over-HTTPS (RFC 8484) from the browser, to the public resolvers that answer cross-origin requests (CORS):
//   GET ?dns=<base64url wire query>, Accept: application/dns-message (a "simple" request: no preflight), or the JSON
//   API (application/dns-json) for those that only offer that;
// - the visitor's local bridge (public/dns/dns-bridge.py), which sends the same wire query in UDP or TCP to port 53 of
//   any address: the authoritative servers themselves (a real trace), the resolvers without CORS, the machine's own.
// Nothing goes through duvoux.net.

import { buildQuery, parseMsg, b64, b64url, unb64, typeNumber, normName, type Msg, type QueryOpts, type RR } from './dnsWire';

export type Transport = 'doh' | 'json' | 'udp';
export interface Resolver {
  id: string; name: string; ip: string;
  /** DoH endpoint usable from the page (CORS), if any */
  url?: string; json?: boolean;
  /** filtering resolver (malware / ads): differences there may be on purpose */
  filter?: boolean;
  /** a resolver of the visitor's machine (from the bridge) or typed in */
  local?: boolean;
}

// Checked from https://duvoux.net in December 2026: only these answer DoH with CORS headers. The others are reached
// through the bridge, by their IP address.
export const RESOLVERS: Resolver[] = [
  { id: 'cloudflare', name: 'Cloudflare', ip: '1.1.1.1', url: 'https://cloudflare-dns.com/dns-query' },
  { id: 'google', name: 'Google', ip: '8.8.8.8', url: 'https://dns.google/dns-query' },
  { id: 'quad9', name: 'Quad9', ip: '9.9.9.9', filter: true },
  { id: 'dnssb', name: 'DNS.SB', ip: '185.222.222.222', url: 'https://doh.dns.sb/dns-query' },
  { id: 'controld', name: 'Control D', ip: '76.76.2.0', url: 'https://freedns.controld.com/p0' },
  { id: 'alidns', name: 'AliDNS', ip: '223.5.5.5', url: 'https://dns.alidns.com/resolve', json: true },
  { id: 'cf-family', name: 'Cloudflare Family', ip: '1.1.1.3', url: 'https://family.cloudflare-dns.com/dns-query', filter: true },
  { id: 'opendns', name: 'OpenDNS', ip: '208.67.222.222' },
  { id: 'adguard', name: 'AdGuard', ip: '94.140.14.140' },
  { id: 'he', name: 'Hurricane Electric', ip: '74.82.42.42' },
  { id: 'cira', name: 'CIRA Canadian Shield', ip: '149.112.121.10' },
  { id: 'yandex', name: 'Yandex', ip: '77.88.8.8' },
];
export const ROOT_SERVERS: [string, string, string][] = [
  ['a.root-servers.net.', '198.41.0.4', '2001:503:ba3e::2:30'], ['b.root-servers.net.', '170.247.170.2', '2801:1b8:10::b'],
  ['c.root-servers.net.', '192.33.4.12', '2001:500:2::c'], ['d.root-servers.net.', '199.7.91.13', '2001:500:2d::d'],
  ['e.root-servers.net.', '192.203.230.10', '2001:500:a8::e'], ['f.root-servers.net.', '192.5.5.241', '2001:500:2f::f'],
  ['g.root-servers.net.', '192.112.36.4', '2001:500:12::d0d'], ['h.root-servers.net.', '198.97.190.53', '2001:500:1::53'],
  ['i.root-servers.net.', '192.36.148.17', '2001:7fe::53'], ['j.root-servers.net.', '192.58.128.30', '2001:503:c27::2:30'],
  ['k.root-servers.net.', '193.0.14.129', '2001:7fd::1'], ['l.root-servers.net.', '199.7.83.42', '2001:500:9f::42'],
  ['m.root-servers.net.', '202.12.27.33', '2001:dc3::35'],
];

// ── the bridge ──
export interface Bridge { base: string; token: string; info?: BridgeInfo }
export interface BridgeInfo { version: string; resolvers: string[]; ipv6: boolean; host: string }
let bridge: Bridge | null = null;
export const getBridge = () => bridge;
export function setBridge(b: Bridge | null) { bridge = b; cache.clear(); }

async function bridgeCall<T>(b: Bridge, path: string, body?: unknown, timeout = 12000): Promise<T> {
  const r = await fetch(`${b.base}${path}`, {
    method: body ? 'POST' : 'GET',
    headers: { Authorization: `Bearer ${b.token}`, ...(body ? { 'Content-Type': 'application/json' } : {}) },
    body: body ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(timeout),
  });
  const j = await r.json().catch(() => ({ message: `HTTP ${r.status}` }));
  if (!r.ok) throw new Error(j.message || `HTTP ${r.status}`);
  return j as T;
}
/** checks a bridge address and token; returns what it says about itself */
export async function connectBridge(addr: string, token: string): Promise<Bridge> {
  const host = addr.trim().replace(/^https?:\/\//, '').replace(/\/+$/, '');
  if (!/^(127\.0\.0\.1|localhost)(:\d{1,5})?$/.test(host)) throw new Error('127.0.0.1:PORT only');
  const b: Bridge = { base: `http://${host}`, token: token.trim() };
  b.info = await bridgeCall<BridgeInfo>(b, '/bridge', undefined, 5000);
  return b;
}
export async function bridgeMtaSts(domain: string): Promise<{ status: number; body: string; error?: string; url: string }> {
  if (!bridge) throw new Error('no bridge');
  return bridgeCall(bridge, '/mta-sts', { domain });
}

// ── answers ──
export interface Answer {
  msg: Msg; rtt: number; via: string;
  /** server that answered (DoH URL or IP) */
  server: string;
  proto: 'doh' | 'json' | 'udp' | 'tcp';
}
export interface QOpts extends QueryOpts { timeout?: number }

const cache = new Map<string, Promise<Answer>>();

/** one query to one resolver (DoH, JSON or, through the bridge, UDP/TCP to an IP) */
export function query(res: Resolver | { ip: string; name?: string }, name: string, type: number, o: QOpts = {}): Promise<Answer> {
  const r = res as Resolver;
  const key = `${r.url ?? r.ip}|${name.toLowerCase()}|${type}|${o.rd !== false}|${!!o.cd}|${!!o.do}|${!!o.nsid}`;
  let p = cache.get(key);
  if (!p) {
    p = r.url && o.rd !== false ? retry(() => (r.json ? queryJson(r, name, type, o) : queryDoh(r, name, type, o))) : queryBridge(r.ip, name, type, o);
    cache.set(key, p);
    p.catch(() => cache.delete(key));
    setTimeout(() => cache.delete(key), 60_000);
  }
  return p;
}
export const clearCache = () => cache.clear();

// at most 12 browser queries in flight: the health report and DNSSEC run hundreds of them at once
let inflight = 0;
const waiting: (() => void)[] = [];
async function limited<T>(f: () => Promise<T>): Promise<T> {
  if (inflight >= 12) await new Promise<void>((ok) => waiting.push(ok));
  inflight++;
  try { return await f(); } finally { inflight--; waiting.shift()?.(); }
}
/** one retry after a timeout or a network error (not after an HTTP error) */
async function retry<T>(f: () => Promise<T>): Promise<T> {
  try { return await limited(f); } catch (e) {
    if ((e as Error).message.includes('HTTP')) throw e;
    return limited(f);
  }
}

async function queryDoh(r: Resolver, name: string, type: number, o: QOpts): Promise<Answer> {
  const q = buildQuery(name, type, { ...o, udp: 4096 });
  const t = performance.now();
  const resp = await fetch(`${r.url}?dns=${b64url(q)}`, { headers: { Accept: 'application/dns-message' }, signal: AbortSignal.timeout(o.timeout ?? 8000) });
  if (!resp.ok) throw new Error(`${r.name}: HTTP ${resp.status}`);
  const buf = new Uint8Array(await resp.arrayBuffer());
  return { msg: parseMsg(buf), rtt: Math.round(performance.now() - t), via: r.name, server: r.url!, proto: 'doh' };
}

interface JsonAnswer { name: string; type: number; TTL: number; data: string }
async function queryJson(r: Resolver, name: string, type: number, o: QOpts): Promise<Answer> {
  const t = performance.now();
  const u = `${r.url}?name=${encodeURIComponent(name)}&type=${type}${o.do ? '&do=1' : ''}${o.cd ? '&cd=1' : ''}`;
  const resp = await fetch(u, { headers: { Accept: 'application/dns-json' }, signal: AbortSignal.timeout(o.timeout ?? 8000) });
  if (!resp.ok) throw new Error(`${r.name}: HTTP ${resp.status}`);
  const j = await resp.json();
  const conv = (a: JsonAnswer): RR => {
    let text = String(a.data ?? '');
    const data: Record<string, any> = {};
    if (a.type === 16) { const s = text.replace(/^"|"$/g, '').replace(/"\s*"/g, ''); data.value = s; data.strings = [s]; text = `"${s}"`; }
    if (a.type === 1 || a.type === 28) data.address = text;
    if ([2, 5, 12].includes(a.type)) { text = text.replace(/\.?$/, '.'); data.target = text; }
    if (a.type === 15) { const [p, x] = text.split(/\s+/); text = `${p} ${x.replace(/\.?$/, '.')}`; data.preference = +p; data.exchange = x.replace(/\.?$/, '.'); }
    return { name: String(a.name).replace(/\.?$/, '.'), type: a.type, cls: 1, ttl: a.TTL, rdata: new Uint8Array(0), data, text };
  };
  const msg: Msg = {
    id: 0, size: 0,
    flags: { qr: true, opcode: 0, aa: false, tc: !!j.TC, rd: !!j.RD, ra: !!j.RA, ad: !!j.AD, cd: !!j.CD, rcode: j.Status ?? 0 },
    question: [{ name, type, cls: 1 }],
    answer: (j.Answer ?? []).map(conv), authority: (j.Authority ?? []).map(conv), additional: [],
  };
  return { msg, rtt: Math.round(performance.now() - t), via: r.name, server: r.url!, proto: 'json' };
}

/** through the bridge: UDP first, TCP when the answer is truncated */
async function queryBridge(ip: string, name: string, type: number, o: QOpts): Promise<Answer> {
  const b = bridge;
  if (!b) throw new Error('bridge-needed');
  const q = buildQuery(name, type, { ...o, id: Math.floor(Math.random() * 65536) });
  let proto: 'udp' | 'tcp' = 'udp';
  for (;;) {
    const j = await bridgeCall<{ msg: string; rtt: number }>(b, '/query', { server: ip, proto, msg: b64(q), timeout: (o.timeout ?? 4000) / 1000 }, (o.timeout ?? 4000) + 4000);
    const msg = parseMsg(unb64(j.msg));
    if (msg.flags.tc && proto === 'udp') { proto = 'tcp'; continue; }
    return { msg, rtt: j.rtt, via: ip, server: ip, proto };
  }
}

/** the RRs of a type at the end of the answer's CNAME chain */
export function finalRRs(msg: Msg, name: string, type: number): RR[] {
  let cur = name.toLowerCase();
  for (let i = 0; i < 16; i++) {
    const hit = msg.answer.filter((r) => r.name.toLowerCase() === cur && r.type === type);
    if (hit.length || type === 5) return hit;
    const cn = msg.answer.find((r) => r.name.toLowerCase() === cur && r.type === 5);
    if (!cn) return [];
    cur = cn.data.target.toLowerCase();
  }
  return [];
}
export function cnameChain(msg: Msg, name: string): string[] {
  const out: string[] = [];
  let cur = name.toLowerCase();
  for (let i = 0; i < 16; i++) {
    const cn = msg.answer.find((r) => r.name.toLowerCase() === cur && r.type === 5);
    if (!cn) break;
    cur = cn.data.target.toLowerCase();
    out.push(cn.data.target);
  }
  return out;
}

/** the default resolver of the page: Cloudflare, Google when it fails */
let primary: Resolver = RESOLVERS[0];
export const getPrimary = () => primary;
export function setPrimary(r: Resolver) { primary = r; }
export async function ask(name: string, type: number, o: QOpts = {}): Promise<Answer> {
  try {
    return await query(primary, name, type, o);
  } catch (e) {
    if (primary.id !== 'cloudflare') throw e;
    return query(RESOLVERS[1], name, type, o);
  }
}
/** values of a type for a name (empty when none or on error) */
export async function values(name: string, type: number): Promise<RR[]> {
  try { const a = await ask(name, type); return finalRRs(a.msg, normName(name), type); } catch { return []; }
}
export const T = (s: string) => typeNumber(s)!;
