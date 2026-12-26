// DNS wire format (RFC 1035, 3596, 4034, 5155, 6891, 8659, 9460): builds queries and decodes answers, for DNS-over-HTTPS
// (RFC 8484, application/dns-message) and for the local bridge of /dns (raw UDP/TCP 53 messages, relayed as is).
// Every RR keeps its canonical RDATA (names uncompressed, lowercased where RFC 4034 §6.2 / RFC 6840 §5.1 say so), so
// lib/dnssec.ts can check signatures on exactly what the servers sent.

export const TYPES: Record<string, number> = {
  A: 1, NS: 2, CNAME: 5, SOA: 6, PTR: 12, HINFO: 13, MX: 15, TXT: 16, RP: 17, AFSDB: 18, AAAA: 28, LOC: 29, SRV: 33,
  NAPTR: 35, KX: 36, CERT: 37, DNAME: 39, OPT: 41, APL: 42, DS: 43, SSHFP: 44, IPSECKEY: 45, RRSIG: 46, NSEC: 47,
  DNSKEY: 48, DHCID: 49, NSEC3: 50, NSEC3PARAM: 51, TLSA: 52, SMIMEA: 53, HIP: 55, CDS: 59, CDNSKEY: 60,
  OPENPGPKEY: 61, CSYNC: 62, ZONEMD: 63, SVCB: 64, HTTPS: 65, SPF: 99, TKEY: 249, TSIG: 250, IXFR: 251, AXFR: 252,
  ANY: 255, URI: 256, CAA: 257,
};
const TYPE_NAMES: Record<number, string> = Object.fromEntries(Object.entries(TYPES).map(([k, v]) => [v, k]));
export const typeName = (t: number) => TYPE_NAMES[t] ?? `TYPE${t}`;
export function typeNumber(s: string): number | null {
  const u = s.trim().toUpperCase();
  if (u in TYPES) return TYPES[u];
  const m = /^TYPE(\d{1,5})$/.exec(u);
  return m && +m[1] < 65536 ? +m[1] : null;
}
export const RCODES = ['NOERROR', 'FORMERR', 'SERVFAIL', 'NXDOMAIN', 'NOTIMP', 'REFUSED', 'YXDOMAIN', 'YXRRSET', 'NXRRSET', 'NOTAUTH', 'NOTZONE'];
export const rcodeName = (r: number) => RCODES[r] ?? (r === 16 ? 'BADVERS' : `RCODE${r}`);
export const ALGORITHMS: Record<number, string> = {
  1: 'RSAMD5', 3: 'DSA', 5: 'RSASHA1', 6: 'DSA-NSEC3-SHA1', 7: 'RSASHA1-NSEC3-SHA1', 8: 'RSASHA256', 10: 'RSASHA512',
  12: 'ECC-GOST', 13: 'ECDSAP256SHA256', 14: 'ECDSAP384SHA384', 15: 'ED25519', 16: 'ED448',
};
/** the usual name of the algorithms still met, for people */
const ALG_NAMES: Record<number, string> = { 5: 'RSA/SHA-1', 7: 'RSA/SHA-1', 8: 'RSA/SHA-256', 10: 'RSA/SHA-512', 13: 'ECDSA P-256', 14: 'ECDSA P-384', 15: 'Ed25519', 16: 'Ed448' };
export const algName = (n: number) => ALG_NAMES[n] ?? ALGORITHMS[n] ?? '?';
export const DIGESTS: Record<number, string> = { 1: 'SHA-1', 2: 'SHA-256', 3: 'GOST', 4: 'SHA-384' };
// Extended DNS Errors (RFC 8914)
export const EDE: Record<number, string> = {
  0: 'Other', 1: 'Unsupported DNSKEY Algorithm', 2: 'Unsupported DS Digest Type', 3: 'Stale Answer', 4: 'Forged Answer',
  5: 'DNSSEC Indeterminate', 6: 'DNSSEC Bogus', 7: 'Signature Expired', 8: 'Signature Not Yet Valid', 9: 'DNSKEY Missing',
  10: 'RRSIGs Missing', 11: 'No Zone Key Bit Set', 12: 'NSEC Missing', 13: 'Cached Error', 14: 'Not Ready', 15: 'Blocked',
  16: 'Censored', 17: 'Filtered', 18: 'Prohibited', 19: 'Stale NXDOMAIN Answer', 20: 'Not Authoritative', 21: 'Not Supported',
  22: 'No Reachable Authority', 23: 'Network Error', 24: 'Invalid Data', 25: 'Signature Expired before Valid',
  26: 'Too Early', 27: 'Unsupported NSEC3 Iterations Value', 28: 'Unable to conform to policy', 29: 'Synthesized',
};

export interface Flags { qr: boolean; opcode: number; aa: boolean; tc: boolean; rd: boolean; ra: boolean; ad: boolean; cd: boolean; rcode: number }
export interface RR {
  name: string; type: number; cls: number; ttl: number;
  /** canonical RDATA (RFC 4034 §6.2) */
  rdata: Uint8Array;
  /** decoded fields, by type */
  data: Record<string, any>;
  /** presentation format (zone file) */
  text: string;
}
export interface Msg {
  id: number; flags: Flags; question: { name: string; type: number; cls: number }[];
  answer: RR[]; authority: RR[]; additional: RR[];
  edns?: { udp: number; version: number; do: boolean; ede: { code: number; text: string }[]; nsid?: string };
  size: number;
}

// ── names ──
/** "Example.COM" → "example.com." (lowercase, absolute); IDN labels are punycoded by the URL parser */
export function normName(s: string): string {
  let n = s.trim().replace(/\.+$/, '');
  if (!n) return '.';
  if (/[^\x00-\x7f]/.test(n)) {
    try { n = new URL(`http://${n}`).hostname; } catch { /* keep it */ }
  }
  return n.toLowerCase() + '.';
}
export const sameName = (a: string, b: string) => a.toLowerCase().replace(/\.?$/, '.') === b.toLowerCase().replace(/\.?$/, '.');
/** labels of a presentation name, escapes decoded */
export function nameLabels(name: string): Uint8Array[] {
  if (name === '.' || name === '') return [];
  const out: Uint8Array[] = [];
  let cur: number[] = [];
  for (let i = 0; i < name.length; i++) {
    const c = name[i];
    if (c === '\\') {
      const d = /^\d{3}/.exec(name.slice(i + 1));
      if (d) { cur.push(+d[0]); i += 3; } else { cur.push(name.charCodeAt(++i)); }
    } else if (c === '.') {
      out.push(Uint8Array.from(cur)); cur = [];
    } else cur.push(name.charCodeAt(i) & 0xff);
  }
  if (cur.length) out.push(Uint8Array.from(cur));
  return out;
}
export const labelCount = (name: string) => nameLabels(name).length;
export function nameWire(name: string, lower = true): Uint8Array {
  const parts: number[] = [];
  for (const l of nameLabels(name)) {
    if (l.length > 63) throw new Error('label too long');
    parts.push(l.length);
    for (const b of l) parts.push(lower && b >= 65 && b <= 90 ? b + 32 : b);
  }
  parts.push(0);
  if (parts.length > 255) throw new Error('name too long');
  return Uint8Array.from(parts);
}
function labelText(b: Uint8Array): string {
  let s = '';
  for (const c of b) {
    if (c === 0x2e || c === 0x5c) s += '\\' + String.fromCharCode(c);
    else if (c > 0x20 && c < 0x7f) s += String.fromCharCode(c);
    else s += '\\' + String(c).padStart(3, '0');
  }
  return s;
}
/** parent of a name ("www.example.com." → "example.com.", "com." → ".") */
export function parentName(name: string): string {
  const l = nameLabels(name);
  if (l.length <= 1) return '.';
  return l.slice(1).map(labelText).join('.') + '.';
}
/** is a equal to b or below it */
export const isSubdomain = (a: string, b: string) => {
  const x = a.toLowerCase().replace(/\.?$/, '.'), y = b.toLowerCase().replace(/\.?$/, '.');
  return y === '.' || x === y || x.endsWith('.' + y);
};
/** the reverse name of an IPv4 / IPv6 address, or null */
export function reverseName(ip: string): string | null {
  const s = ip.trim();
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
  if (v4) return v4.slice(1).every((x) => +x < 256) ? `${v4.slice(1).reverse().map(Number).join('.')}.in-addr.arpa.` : null;
  const b = ipv6Bytes(s);
  if (!b) return null;
  return [...b].map((x) => x.toString(16).padStart(2, '0')).join('').split('').reverse().join('.') + '.ip6.arpa.';
}
export function ipv6Bytes(s: string): Uint8Array | null {
  if (!/^[0-9a-f:.]+$/i.test(s) || !s.includes(':')) return null;
  let head = s, tail4: number[] = [];
  const m = /^(.*:)(\d+\.\d+\.\d+\.\d+)$/.exec(s);
  if (m) { head = m[1] + '0:0'; tail4 = m[2].split('.').map(Number); }
  const halves = head.split('::');
  if (halves.length > 2) return null;
  const parse = (h: string) => (h ? h.split(':') : []).map((x) => (/^[0-9a-f]{1,4}$/i.test(x) ? parseInt(x, 16) : NaN));
  const a = parse(halves[0]), z = halves.length === 2 ? parse(halves[1]) : [];
  if (halves.length === 1 && a.length !== 8) return null;
  const words = [...a, ...Array(8 - a.length - z.length).fill(0), ...z];
  if (words.length !== 8 || words.some((w) => !Number.isFinite(w))) return null;
  const out = new Uint8Array(16);
  words.forEach((w, i) => { out[2 * i] = w >> 8; out[2 * i + 1] = w & 0xff; });
  if (tail4.length) out.set(tail4, 12);
  return out;
}
export function ipv6Text(b: Uint8Array): string {
  const w = Array.from({ length: 8 }, (_, i) => (b[2 * i] << 8) | b[2 * i + 1]);
  let bs = -1, bl = 0;
  for (let i = 0; i < 8;) {
    if (w[i] !== 0) { i++; continue; }
    let j = i; while (j < 8 && w[j] === 0) j++;
    if (j - i > bl && j - i > 1) { bs = i; bl = j - i; }
    i = j;
  }
  const hex = w.map((x) => x.toString(16));
  if (bs < 0) return hex.join(':');
  return `${hex.slice(0, bs).join(':')}::${hex.slice(bs + bl).join(':')}`;
}
export const isIp = (s: string) => /^\d{1,3}(\.\d{1,3}){3}$/.test(s.trim()) || !!ipv6Bytes(s.trim());

// ── base encodings ──
export const hex = (b: Uint8Array) => [...b].map((x) => x.toString(16).padStart(2, '0')).join('').toUpperCase();
export function b64(b: Uint8Array): string {
  let s = '';
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000));
  return btoa(s);
}
export const b64url = (b: Uint8Array) => b64(b).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
export function unb64(s: string): Uint8Array {
  const t = atob(s.replace(/-/g, '+').replace(/_/g, '/').replace(/\s+/g, ''));
  return Uint8Array.from(t, (c) => c.charCodeAt(0));
}
const B32H = '0123456789ABCDEFGHIJKLMNOPQRSTUV';
export function base32hex(b: Uint8Array): string {
  let out = '', bits = 0, v = 0;
  for (const x of b) { v = (v << 8) | x; bits += 8; while (bits >= 5) { out += B32H[(v >>> (bits - 5)) & 31]; bits -= 5; } }
  if (bits) out += B32H[(v << (5 - bits)) & 31];
  return out;
}
export function unbase32hex(s: string): Uint8Array {
  const out: number[] = [];
  let bits = 0, v = 0;
  for (const c of s.toUpperCase()) {
    const i = B32H.indexOf(c);
    if (i < 0) continue;
    v = (v << 5) | i; bits += 5;
    if (bits >= 8) { out.push((v >>> (bits - 8)) & 0xff); bits -= 8; }
  }
  return Uint8Array.from(out);
}
export function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}
export function cmpBytes(a: Uint8Array, b: Uint8Array): number {
  for (let i = 0; i < Math.min(a.length, b.length); i++) if (a[i] !== b[i]) return a[i] - b[i];
  return a.length - b.length;
}

// ── queries ──
export interface QueryOpts { rd?: boolean; cd?: boolean; do?: boolean; id?: number; udp?: number; nsid?: boolean }
export function buildQuery(name: string, type: number, o: QueryOpts = {}): Uint8Array {
  const qn = nameWire(name, false);
  const head = new Uint8Array(12);
  const dv = new DataView(head.buffer);
  dv.setUint16(0, o.id ?? 0);
  dv.setUint16(2, (o.rd === false ? 0 : 0x0100) | (o.cd ? 0x0010 : 0) | 0x0020 /* AD: ask for the AD bit (RFC 6840 §5.7) */);
  dv.setUint16(4, 1);
  dv.setUint16(10, 1);
  const q = new Uint8Array(4);
  new DataView(q.buffer).setUint16(0, type);
  new DataView(q.buffer).setUint16(2, 1);
  const optData = o.nsid ? Uint8Array.of(0, 3, 0, 0) : new Uint8Array(0);
  const opt = new Uint8Array(11 + optData.length);
  const ov = new DataView(opt.buffer);
  ov.setUint16(1, 41);
  ov.setUint16(3, o.udp ?? 1232);
  ov.setUint32(5, o.do ? 0x8000 : 0);
  ov.setUint16(9, optData.length);
  opt.set(optData, 11);
  return concat(head, qn, q, opt);
}

// ── answers ──
class Reader {
  o = 0;
  dv: DataView;
  constructor(public b: Uint8Array) { this.dv = new DataView(b.buffer, b.byteOffset, b.byteLength); }
  need(n: number) { if (this.o + n > this.b.length) throw new Error('truncated message'); }
  u8() { this.need(1); return this.b[this.o++]; }
  u16() { this.need(2); const v = this.dv.getUint16(this.o); this.o += 2; return v; }
  u32() { this.need(4); const v = this.dv.getUint32(this.o); this.o += 4; return v; }
  bytes(n: number) { this.need(n); const v = this.b.slice(this.o, this.o + n); this.o += n; return v; }
  /** a name, compression pointers followed; returns presentation text */
  name(): string {
    const labels: string[] = [];
    let o = this.o, jumped = false, hops = 0;
    for (;;) {
      if (o >= this.b.length) throw new Error('truncated name');
      const len = this.b[o];
      if (len === 0) { o++; break; }
      if ((len & 0xc0) === 0xc0) {
        if (o + 1 >= this.b.length) throw new Error('truncated pointer');
        if (++hops > 64) throw new Error('compression loop');
        const ptr = ((len & 0x3f) << 8) | this.b[o + 1];
        if (!jumped) this.o = o + 2;
        jumped = true;
        o = ptr;
        continue;
      }
      if (len > 63) throw new Error('bad label');
      labels.push(labelText(this.b.subarray(o + 1, o + 1 + len)));
      o += 1 + len;
    }
    if (!jumped) this.o = o;
    return labels.length ? labels.join('.') + '.' : '.';
  }
  charStr() { const n = this.u8(); return this.bytes(n); }
}

const txtStr = (b: Uint8Array) => {
  let s = '';
  for (const c of b) {
    if (c === 0x22 || c === 0x5c) s += '\\' + String.fromCharCode(c);
    else if (c >= 0x20 && c < 0x7f) s += String.fromCharCode(c);
    else s += '\\' + String(c).padStart(3, '0');
  }
  return `"${s}"`;
};
const utf8 = (b: Uint8Array) => new TextDecoder('utf-8', { fatal: false }).decode(b);

/** RR types whose RDATA names are lowercased in canonical form (RFC 4034 §6.2 as amended by RFC 6840 §5.1) */
const LOWER = new Set([2, 3, 4, 5, 6, 7, 8, 9, 12, 14, 15, 17, 18, 21, 24, 26, 33, 35, 36, 39, 46]);

export function typeBitmap(b: Uint8Array): number[] {
  const out: number[] = [];
  let o = 0;
  while (o + 2 <= b.length) {
    const win = b[o], len = b[o + 1];
    for (let i = 0; i < len; i++) {
      const byte = b[o + 2 + i];
      for (let bit = 0; bit < 8; bit++) if (byte & (0x80 >> bit)) out.push(win * 256 + i * 8 + bit);
    }
    o += 2 + len;
  }
  return out;
}

const SVC_KEYS = ['mandatory', 'alpn', 'no-default-alpn', 'port', 'ipv4hint', 'ech', 'ipv6hint', 'dohpath', 'ohttp'];
function svcParams(r: Reader, end: number): { key: string; value: string }[] {
  const out: { key: string; value: string }[] = [];
  while (r.o < end) {
    const k = r.u16(), len = r.u16(), v = r.bytes(len);
    const key = SVC_KEYS[k] ?? `key${k}`;
    let value = '';
    const vr = new Reader(v);
    if (k === 0) { const ks = []; while (vr.o < v.length) { const x = vr.u16(); ks.push(SVC_KEYS[x] ?? `key${x}`); } value = ks.join(','); }
    else if (k === 1) { const a = []; while (vr.o < v.length) a.push(utf8(vr.charStr())); value = a.join(','); }
    else if (k === 3) value = String(vr.u16());
    else if (k === 4) { const a = []; for (let i = 0; i + 4 <= v.length; i += 4) a.push(v.slice(i, i + 4).join('.')); value = a.join(','); }
    else if (k === 6) { const a = []; for (let i = 0; i + 16 <= v.length; i += 16) a.push(ipv6Text(v.slice(i, i + 16))); value = a.join(','); }
    else if (k === 5) value = b64(v);
    else if (k === 7) value = utf8(v);
    else value = hex(v);
    out.push({ key, value });
  }
  return out;
}

/** decodes one RR's RDATA; returns fields, presentation text and canonical bytes */
function readRdata(r: Reader, type: number, len: number): { data: Record<string, any>; text: string; canon: Uint8Array } {
  const start = r.o, end = start + len;
  r.need(len);
  const raw = r.b.slice(start, end);
  const lower = LOWER.has(type);
  const nm = () => { const n = r.name(); return { n, w: nameWire(n, lower) }; };
  let data: Record<string, any> = {}, text = '', canon: Uint8Array = raw;
  try {
    switch (type) {
      case 1: data = { address: [...raw].join('.') }; text = data.address; break;
      case 28: data = { address: ipv6Text(raw) }; text = data.address; break;
      case 2: case 5: case 12: case 39: { const a = nm(); data = { target: a.n }; text = a.n; canon = a.w; break; }
      case 15: case 18: case 36: {
        const pref = r.u16(); const a = nm();
        data = { preference: pref, exchange: a.n }; text = `${pref} ${a.n}`;
        canon = concat(raw.slice(0, 2), a.w); break;
      }
      case 6: {
        const m = nm(), rn = nm();
        const [serial, refresh, retry, expire, minimum] = [r.u32(), r.u32(), r.u32(), r.u32(), r.u32()];
        data = { mname: m.n, rname: rn.n, serial, refresh, retry, expire, minimum };
        text = `${m.n} ${rn.n} ${serial} ${refresh} ${retry} ${expire} ${minimum}`;
        canon = concat(m.w, rn.w, r.b.slice(r.o - 20, r.o)); break;
      }
      case 17: { const a = nm(), b = nm(); data = { mbox: a.n, txt: b.n }; text = `${a.n} ${b.n}`; canon = concat(a.w, b.w); break; }
      case 33: {
        const priority = r.u16(), weight = r.u16(), port = r.u16(); const a = nm();
        data = { priority, weight, port, target: a.n }; text = `${priority} ${weight} ${port} ${a.n}`;
        canon = concat(raw.slice(0, 6), a.w); break;
      }
      case 35: {
        const order = r.u16(), pref = r.u16();
        const fl = r.charStr(), sv = r.charStr(), re = r.charStr(); const pre = r.o; const a = nm();
        data = { order, preference: pref, flags: utf8(fl), service: utf8(sv), regexp: utf8(re), replacement: a.n };
        text = `${order} ${pref} ${txtStr(fl)} ${txtStr(sv)} ${txtStr(re)} ${a.n}`;
        canon = concat(r.b.slice(start, pre), a.w);
        break;
      }
      case 13: { const c = r.charStr(), o = r.charStr(); data = { cpu: utf8(c), os: utf8(o) }; text = `${txtStr(c)} ${txtStr(o)}`; break; }
      case 16: case 99: {
        const strs: Uint8Array[] = [];
        while (r.o < end) strs.push(r.charStr());
        data = { strings: strs.map(utf8), value: strs.map(utf8).join('') };
        text = strs.map(txtStr).join(' '); break;
      }
      case 257: {
        const flags = r.u8(); const tag = utf8(r.charStr()); const value = utf8(r.bytes(end - r.o));
        data = { flags, tag, value }; text = `${flags} ${tag} ${txtStr(new TextEncoder().encode(value))}`; break;
      }
      case 43: case 59: case 32769: {
        const keyTag = r.u16(), alg = r.u8(), digestType = r.u8(); const digest = r.bytes(end - r.o);
        data = { keyTag, algorithm: alg, digestType, digest: hex(digest) }; text = `${keyTag} ${alg} ${digestType} ${data.digest}`; break;
      }
      case 48: case 60: {
        const flags = r.u16(), proto = r.u8(), alg = r.u8(); const key = r.bytes(end - r.o);
        data = { flags, protocol: proto, algorithm: alg, publicKey: b64(key), keyTag: keyTag(raw), keyBits: keyBits(alg, key), sep: !!(flags & 1), zone: !!(flags & 0x100), revoked: !!(flags & 0x80) };
        text = `${flags} ${proto} ${alg} ${data.publicKey}`; break;
      }
      case 46: {
        const typeCovered = r.u16(), alg = r.u8(), labels = r.u8(), origTtl = r.u32(), expiration = r.u32(), inception = r.u32(), keyTagV = r.u16();
        const s = nm(); const sig = r.bytes(end - r.o);
        data = { typeCovered, algorithm: alg, labels, originalTtl: origTtl, expiration, inception, keyTag: keyTagV, signer: s.n, signature: sig };
        text = `${typeName(typeCovered)} ${alg} ${labels} ${origTtl} ${sigTime(expiration)} ${sigTime(inception)} ${keyTagV} ${s.n} ${b64(sig)}`;
        canon = concat(raw.slice(0, 18), s.w, sig); break;
      }
      case 47: {
        const nx = r.name(); const bm = r.bytes(end - r.o); const types = typeBitmap(bm);
        data = { next: nx, types }; text = `${nx} ${types.map(typeName).join(' ')}`;
        canon = concat(nameWire(nx, false), bm); break;
      }
      case 50: {
        const ha = r.u8(), flags = r.u8(), iterations = r.u16(); const salt = r.charStr(); const nextHashed = r.charStr();
        const types = typeBitmap(r.bytes(end - r.o));
        data = { hashAlgorithm: ha, flags, iterations, salt: salt.length ? hex(salt) : '-', next: base32hex(nextHashed), types, optOut: !!(flags & 1) };
        text = `${ha} ${flags} ${iterations} ${data.salt} ${data.next} ${types.map(typeName).join(' ')}`; break;
      }
      case 51: {
        const ha = r.u8(), flags = r.u8(), iterations = r.u16(); const salt = r.charStr();
        data = { hashAlgorithm: ha, flags, iterations, salt: salt.length ? hex(salt) : '-' }; text = `${ha} ${flags} ${iterations} ${data.salt}`; break;
      }
      case 52: case 53: {
        const usage = r.u8(), selector = r.u8(), mtype = r.u8(); const d = r.bytes(end - r.o);
        data = { usage, selector, matchingType: mtype, data: hex(d) }; text = `${usage} ${selector} ${mtype} ${data.data}`; break;
      }
      case 44: { const alg = r.u8(), fp = r.u8(); const d = r.bytes(end - r.o); data = { algorithm: alg, fpType: fp, fingerprint: hex(d) }; text = `${alg} ${fp} ${data.fingerprint}`; break; }
      case 64: case 65: {
        const priority = r.u16(); const a = r.name(); const params = svcParams(r, end);
        data = { priority, target: a, params };
        text = `${priority} ${a}${params.map((p) => ` ${p.key}${p.value ? `=${p.value}` : ''}`).join('')}`;
        // SVCB names are never compressed nor lowercased: the RDATA is already canonical
        break;
      }
      case 256: { const priority = r.u16(), weight = r.u16(); const target = utf8(r.bytes(end - r.o)); data = { priority, weight, target }; text = `${priority} ${weight} "${target}"`; break; }
      case 61: data = { key: b64(raw) }; text = data.key; break;
      default: text = `\\# ${len}${len ? ' ' + hex(raw) : ''}`;
    }
  } catch (e) {
    text = `\\# ${len}${len ? ' ' + hex(raw) : ''}`;
    data = { error: (e as Error).message };
    canon = raw;
  }
  r.o = end;
  return { data, text, canon };
}
/** RRSIG time "YYYYMMDDHHmmSS" */
export function sigTime(t: number): string {
  return new Date(t * 1000).toISOString().replace(/\D/g, '').slice(0, 14);
}

export function parseMsg(buf: Uint8Array): Msg {
  const r = new Reader(buf);
  const id = r.u16(), f = r.u16();
  const qd = r.u16(), an = r.u16(), ns = r.u16(), ar = r.u16();
  const flags: Flags = {
    qr: !!(f & 0x8000), opcode: (f >> 11) & 15, aa: !!(f & 0x400), tc: !!(f & 0x200), rd: !!(f & 0x100),
    ra: !!(f & 0x80), ad: !!(f & 0x20), cd: !!(f & 0x10), rcode: f & 15,
  };
  const question = [];
  for (let i = 0; i < qd; i++) { const name = r.name(); question.push({ name, type: r.u16(), cls: r.u16() }); }
  const msg: Msg = { id, flags, question, answer: [], authority: [], additional: [], size: buf.length };
  const sections = [msg.answer, msg.authority, msg.additional];
  [an, ns, ar].forEach((count, si) => {
    for (let i = 0; i < count; i++) {
      const name = r.name(), type = r.u16(), cls = r.u16(), ttl = r.u32(), len = r.u16();
      if (type === 41) {
        const rd = r.bytes(len);
        const ede: { code: number; text: string }[] = [];
        let nsid: string | undefined;
        const or = new Reader(rd);
        while (or.o + 4 <= rd.length) {
          const code = or.u16(), olen = or.u16(), v = or.bytes(olen);
          if (code === 15 && v.length >= 2) ede.push({ code: (v[0] << 8) | v[1], text: utf8(v.slice(2)) });
          if (code === 3) nsid = /^[\x20-\x7e]*$/.test(utf8(v)) ? utf8(v) : hex(v);
        }
        msg.edns = { udp: cls, version: (ttl >> 16) & 0xff, do: !!(ttl & 0x8000), ede, nsid };
        flags.rcode |= ((ttl >>> 24) & 0xff) << 4;
        continue;
      }
      const { data, text, canon } = readRdata(r, type, len);
      sections[si].push({ name, type, cls, ttl, rdata: canon, data, text });
    }
  });
  return msg;
}

// ── DNSSEC helpers ──
/** RFC 4034 appendix B */
export function keyTag(rdata: Uint8Array): number {
  let ac = 0;
  for (let i = 0; i < rdata.length; i++) ac += i & 1 ? rdata[i] : rdata[i] << 8;
  ac += (ac >> 16) & 0xffff;
  return ac & 0xffff;
}
function keyBits(alg: number, key: Uint8Array): number {
  if ([5, 7, 8, 10, 1].includes(alg)) {
    let o = 1, elen = key[0];
    if (elen === 0) { elen = (key[1] << 8) | key[2]; o = 3; }
    const mod = key.subarray(o + elen);
    let i = 0; while (i < mod.length && mod[i] === 0) i++;
    return mod.length - i ? (mod.length - i - 1) * 8 + Math.floor(Math.log2(mod[i])) + 1 : 0;
  }
  return ({ 13: 256, 14: 384, 15: 256, 16: 456 } as Record<number, number>)[alg] ?? key.length * 8;
}

/** a "dig"-style line */
export function rrLine(rr: RR): string {
  return `${rr.name}\t${rr.ttl}\t${rr.cls === 1 ? 'IN' : `CLASS${rr.cls}`}\t${typeName(rr.type)}\t${rr.text}`;
}
