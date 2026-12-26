// DNSSEC validation in the browser (RFC 4033-4035, 5155, 6840): the page asks its resolver with DO=1 and CD=1 (so it
// also gets what fails to validate), then checks every signature itself with WebCrypto, from the root's trust anchors
// down to the answer: root DNSKEY ← DS in the parent ← DNSKEY of each zone ← RRSIG of the answer.
// Algorithms: RSA/SHA-1, SHA-256, SHA-512 (5, 7, 8, 10), ECDSA P-256 / P-384 (13, 14), Ed25519 (15, where the browser
// has it). DS digests SHA-1, SHA-256, SHA-384.

import { ask, finalRRs, type Answer } from './dns';
import {
  concat, cmpBytes, nameLabels, nameWire, parentName, typeName, unb64, sameName, isSubdomain, unbase32hex, base32hex,
  ALGORITHMS, type RR, type Msg,
} from './dnsWire';

export type Status = 'secure' | 'insecure' | 'bogus' | 'indeterminate';
// IANA root trust anchors (https://data.iana.org/root-anchors/root-anchors.xml): KSK-2017 and KSK-2024
const ANCHORS = [
  { keyTag: 20326, algorithm: 8, digestType: 2, digest: 'E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D' },
  { keyTag: 38696, algorithm: 8, digestType: 2, digest: '683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16' },
];

export interface SigCheck {
  covered: string; keyTag: number; algorithm: number; signer: string; inception: number; expiration: number;
  ok: boolean; reason?: string;
}
export interface KeyInfo { keyTag: number; algorithm: number; flags: number; bits: number; ksk: boolean; revoked: boolean; dsMatch: boolean; signsKeys: boolean }
export interface DsInfo { keyTag: number; algorithm: number; digestType: number; digest: string; matched: boolean; anchor?: boolean }
export interface ZoneStep {
  zone: string; parent: string | null; status: Status; problems: string[];
  ds: DsInfo[]; dsSigs: SigCheck[]; keys: KeyInfo[]; keySigs: SigCheck[];
  /** insecure delegation: how its absence of DS is proven */
  noDsProof?: 'nsec' | 'nsec3' | 'optout' | 'unsigned-parent' | 'unproven';
  nsec3?: { iterations: number; salt: string; optOut: boolean };
}
export interface RRsetCheck { name: string; type: number; rrs: RR[]; sigs: SigCheck[]; status: Status; signer?: string }
export interface Validation {
  name: string; type: number; status: Status; rcode: number;
  /** AD bit set by the resolver (its own validation) */
  resolverAd: boolean;
  chain: ZoneStep[]; rrsets: RRsetCheck[];
  denial?: { kind: 'nsec' | 'nsec3'; covers: boolean; sigsOk: boolean; detail: string };
  problems: string[];
}

/** WebCrypto wants buffers that are not shared */
const B = (x: Uint8Array) => x as Uint8Array<ArrayBuffer>;
const now = () => Math.floor(Date.now() / 1000);
const q = (name: string, type: number): Promise<Answer> => ask(name, type, { do: true, cd: true });

// ── canonical form and crypto ──
/** RFC 4034 §6.1: compares names label by label from the right, case-insensitive */
export function compareNames(a: string, b: string): number {
  const la = nameLabels(a).reverse(), lb = nameLabels(b).reverse();
  for (let i = 0; i < Math.min(la.length, lb.length); i++) {
    const x = la[i].map((c) => (c >= 65 && c <= 90 ? c + 32 : c)), y = lb[i].map((c) => (c >= 65 && c <= 90 ? c + 32 : c));
    const c = cmpBytes(x, y);
    if (c) return c;
  }
  return la.length - lb.length;
}
function signedData(sig: RR, rrs: RR[]): Uint8Array {
  const pre = sig.rdata.subarray(0, sig.rdata.length - sig.data.signature.length);
  const labels: number = sig.data.labels;
  const parts: Uint8Array[] = [];
  const seen = new Set<string>();
  const sorted = [...rrs].sort((a, b) => cmpBytes(a.rdata, b.rdata));
  for (const rr of sorted) {
    const k = Array.from(rr.rdata).join(',');
    if (seen.has(k)) continue;
    seen.add(k);
    let owner = rr.name;
    const ol = nameLabels(owner);
    if (ol.length > labels) owner = '*.' + ol.slice(ol.length - labels).map((l) => String.fromCharCode(...l)).join('.') + '.';
    const fixed = new Uint8Array(10);
    const dv = new DataView(fixed.buffer);
    dv.setUint16(0, rr.type); dv.setUint16(2, rr.cls); dv.setUint32(4, sig.data.originalTtl); dv.setUint16(8, rr.rdata.length);
    parts.push(nameWire(owner, true), fixed, rr.rdata);
  }
  return concat(pre, ...parts);
}
const DIGEST: Record<number, string> = { 1: 'SHA-1', 2: 'SHA-256', 4: 'SHA-384' };
const keyCache = new Map<string, Promise<CryptoKey | null>>();
function importKey(alg: number, key: Uint8Array): Promise<CryptoKey | null> {
  const id = `${alg}:${Array.from(key.subarray(0, 48)).join(',')}:${key.length}`;
  let p = keyCache.get(id);
  if (!p) {
    p = (async () => {
      try {
        if ([5, 7, 8, 10].includes(alg)) {
          let o = 1, elen = key[0];
          if (elen === 0) { elen = (key[1] << 8) | key[2]; o = 3; }
          const e = key.subarray(o, o + elen), n = key.subarray(o + elen);
          const u = (b: Uint8Array) => btoa(String.fromCharCode(...b)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
          const hash = alg === 8 ? 'SHA-256' : alg === 10 ? 'SHA-512' : 'SHA-1';
          return await crypto.subtle.importKey('jwk', { kty: 'RSA', n: u(n), e: u(e), ext: true }, { name: 'RSASSA-PKCS1-v1_5', hash }, false, ['verify']);
        }
        if (alg === 13 || alg === 14) {
          return await crypto.subtle.importKey('raw', B(concat(Uint8Array.of(4), key)), { name: 'ECDSA', namedCurve: alg === 13 ? 'P-256' : 'P-384' }, false, ['verify']);
        }
        if (alg === 15) return await crypto.subtle.importKey('raw', B(key), { name: 'Ed25519' }, false, ['verify']);
      } catch { /* unsupported here */ }
      return null;
    })();
    keyCache.set(id, p);
  }
  return p;
}
async function verifyWith(alg: number, key: CryptoKey, sig: Uint8Array, data: Uint8Array): Promise<boolean> {
  if ([5, 7, 8, 10].includes(alg)) return crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, B(sig), B(data));
  if (alg === 13) return crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, B(sig), B(data));
  if (alg === 14) return crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-384' }, key, B(sig), B(data));
  if (alg === 15) return crypto.subtle.verify({ name: 'Ed25519' }, key, B(sig), B(data));
  return false;
}
/** checks one RRSIG over an RRset with the zone's keys */
async function checkSig(sig: RR, rrs: RR[], keys: RR[]): Promise<SigCheck> {
  const d = sig.data;
  const out: SigCheck = { covered: typeName(d.typeCovered), keyTag: d.keyTag, algorithm: d.algorithm, signer: d.signer, inception: d.inception, expiration: d.expiration, ok: false };
  const t = now();
  // serial-number arithmetic (RFC 4034 §3.1.5), good until 2106
  if (((d.inception - t) | 0) > 0) { out.reason = 'not-yet-valid'; return out; }
  if (((t - d.expiration) | 0) > 0) { out.reason = 'expired'; return out; }
  const cands = keys.filter((k) => k.data.keyTag === d.keyTag && k.data.algorithm === d.algorithm && k.data.zone && !k.data.revoked);
  if (!cands.length) { out.reason = 'no-key'; return out; }
  if (!ALGORITHMS[d.algorithm] || ![5, 7, 8, 10, 13, 14, 15].includes(d.algorithm)) { out.reason = 'unsupported-alg'; return out; }
  const data = signedData(sig, rrs);
  let unsupported = false;
  for (const k of cands) {
    const ck = await importKey(d.algorithm, unb64(k.data.publicKey));
    if (!ck) { unsupported = true; continue; }
    try {
      if (await verifyWith(d.algorithm, ck, d.signature, data)) { out.ok = true; delete out.reason; return out; }
    } catch { unsupported = true; }
  }
  out.reason = unsupported ? 'unsupported-alg' : 'bad-signature';
  return out;
}
async function dsDigest(owner: string, dnskey: RR, digestType: number): Promise<string | null> {
  const h = DIGEST[digestType];
  if (!h) return null;
  const d = new Uint8Array(await crypto.subtle.digest(h, B(concat(nameWire(owner, true), dnskey.rdata))));
  return Array.from(d, (x) => x.toString(16).padStart(2, '0')).join('').toUpperCase();
}
const sigsFor = (msg: Msg, section: 'answer' | 'authority', name: string, type: number) =>
  msg[section].filter((r) => r.type === 46 && sameName(r.name, name) && r.data.typeCovered === type);
const rrsFor = (msg: Msg, section: 'answer' | 'authority', name: string, type: number) =>
  msg[section].filter((r) => r.type === type && sameName(r.name, name));

// ── NSEC / NSEC3 ──
async function nsec3Hash(name: string, saltHex: string, iterations: number): Promise<string> {
  const salt = saltHex === '-' ? new Uint8Array(0) : Uint8Array.from(saltHex.match(/../g)!.map((h) => parseInt(h, 16)));
  let x = new Uint8Array(await crypto.subtle.digest('SHA-1', B(concat(nameWire(name, true), salt))));
  for (let i = 0; i < Math.min(iterations, 500); i++) x = new Uint8Array(await crypto.subtle.digest('SHA-1', B(concat(x, salt))));
  return base32hex(x);
}
/** does this NSEC3 (owner hash, next hash) match or cover the hash */
const covers3 = (own: string, next: string, h: string) => (own < next ? own < h && h < next : h > own || h < next);
/** what the NSEC / NSEC3 records of a negative answer prove for (name, type) */
async function denialOf(msg: Msg, name: string, type: number): Promise<{ kind: 'nsec' | 'nsec3'; covers: boolean; detail: string } | undefined> {
  const nsec = msg.authority.filter((r) => r.type === 47);
  if (nsec.length) {
    const exact = nsec.find((r) => sameName(r.name, name));
    if (exact) {
      const has = exact.data.types.includes(type) || exact.data.types.includes(5);
      return { kind: 'nsec', covers: !has, detail: `${exact.name} NSEC → ${exact.data.next} (${exact.data.types.map(typeName).join(' ')})` };
    }
    const cov = nsec.find((r) => compareNames(r.name, name) < 0 && (compareNames(name, r.data.next) < 0 || compareNames(r.data.next, r.name) <= 0));
    return { kind: 'nsec', covers: !!cov, detail: cov ? `${cov.name} < ${name} < ${cov.data.next}` : '' };
  }
  const n3 = msg.authority.filter((r) => r.type === 50);
  if (!n3.length) return undefined;
  const p = n3[0].data;
  const h = await nsec3Hash(name, p.salt, p.iterations);
  const own = (r: RR) => nameLabels(r.name)[0] ? String.fromCharCode(...nameLabels(r.name)[0]).toUpperCase() : '';
  const exact = n3.find((r) => own(r) === h);
  if (exact) {
    const has = exact.data.types.includes(type) || exact.data.types.includes(5);
    return { kind: 'nsec3', covers: !has, detail: `H(${name}) = ${h} (${exact.data.types.map(typeName).join(' ')})` };
  }
  const cov = n3.find((r) => covers3(own(r), r.data.next, h));
  return { kind: 'nsec3', covers: !!cov, detail: `H(${name}) = ${h}${cov ? ` ∈ ]${own(cov)}, ${cov.data.next}[${cov.data.optOut ? ' opt-out' : ''}` : ''}` };
}
void unbase32hex;

// ── the chain ──
export interface Run { zones: Map<string, Promise<ZoneStep>> }
export const newRun = (): Run => ({ zones: new Map() });

/** validates the DNSKEY RRset of a zone apex, from its parent's DS (or the root's anchors) */
export function zoneStep(run: Run, zone: string): Promise<ZoneStep> {
  const key = zone.toLowerCase();
  let p = run.zones.get(key);
  if (!p) { p = doZone(run, zone); run.zones.set(key, p); }
  return p;
}
async function doZone(run: Run, zone: string): Promise<ZoneStep> {
  const step: ZoneStep = { zone, parent: null, status: 'indeterminate', problems: [], ds: [], dsSigs: [], keys: [], keySigs: [] };
  const [kA, dsA] = await Promise.all([q(zone, 48), zone === '.' ? null : q(zone, 43)]);
  const keys = rrsFor(kA.msg, 'answer', zone, 48);
  // DS: from the anchors for the root, else from the parent, whose own chain is validated first
  let dsRRs: RR[] = [];
  if (zone === '.') {
    step.ds = ANCHORS.map((a) => ({ ...a, matched: false, anchor: true }));
  } else {
    const msg = dsA!.msg;
    dsRRs = rrsFor(msg, 'answer', zone, 43);
    const dsSig = sigsFor(msg, 'answer', zone, 43);
    // the parent zone: the signer of the DS RRset, or of the denial; else the zone above
    const signer = (dsSig[0] ?? msg.authority.find((r) => r.type === 46))?.data.signer as string | undefined;
    step.parent = signer && !sameName(signer, zone) && isSubdomain(zone, signer) ? signer : parentName(zone);
    const parent = await zoneStep(run, step.parent);
    if (parent.status !== 'secure') {
      step.status = parent.status === 'bogus' ? 'bogus' : 'insecure';
      step.noDsProof = 'unsigned-parent';
      step.keys = keys.map((k) => keyInfo(k));
      return step;
    }
    const pKeys = await parentKeys(run, step.parent);
    if (!dsRRs.length) {
      // insecure delegation: the parent must prove there is no DS (signed NSEC / NSEC3)
      const denial = await denialOf(msg, zone, 43);
      const sigs: SigCheck[] = [];
      for (const t of [47, 50, 6]) {
        const owners = new Set(msg.authority.filter((r) => r.type === t).map((r) => r.name.toLowerCase()));
        for (const o of owners) for (const s of sigsFor(msg, 'authority', o, t)) sigs.push(await checkSig(s, rrsFor(msg, 'authority', o, t), pKeys));
      }
      step.dsSigs = sigs;
      const optOut = msg.authority.some((r) => r.type === 50 && r.data.optOut);
      if (denial && sigs.length && sigs.every((s) => s.ok)) {
        step.status = 'insecure';
        step.noDsProof = denial.kind === 'nsec3' && optOut ? 'optout' : denial.kind;
      } else if (msg.flags.rcode === 0 && !sigs.length && !denial) {
        step.status = 'bogus';
        step.noDsProof = 'unproven';
        step.problems.push('ds-denial-missing');
      } else {
        step.status = sigs.some((s) => !s.ok) ? 'bogus' : 'insecure';
        step.noDsProof = 'unproven';
        if (sigs.some((s) => !s.ok)) step.problems.push('ds-denial-bad-sig');
      }
      step.keys = keys.map((k) => keyInfo(k));
      return step;
    }
    for (const s of dsSig) step.dsSigs.push(await checkSig(s, dsRRs, pKeys));
    step.ds = dsRRs.map((d) => ({ keyTag: d.data.keyTag, algorithm: d.data.algorithm, digestType: d.data.digestType, digest: d.data.digest, matched: false }));
    if (!step.dsSigs.some((s) => s.ok)) { step.status = 'bogus'; step.problems.push(dsSig.length ? 'ds-bad-sig' : 'ds-unsigned'); }
  }
  if (!keys.length) {
    step.status = 'bogus';
    step.problems.push('dnskey-missing');
    return step;
  }
  // DS ↔ DNSKEY
  const trusted: RR[] = [];
  for (const ds of step.ds) {
    for (const k of keys) {
      if (k.data.keyTag !== ds.keyTag || k.data.algorithm !== ds.algorithm) continue;
      const d = await dsDigest(zone, k, ds.digestType);
      if (d && d === ds.digest) { ds.matched = true; trusted.push(k); }
    }
  }
  const kSigs = sigsFor(kA.msg, 'answer', zone, 48);
  for (const s of kSigs) {
    const c = await checkSig(s, keys, keys);
    step.keySigs.push(c);
  }
  step.keys = keys.map((k) => keyInfo(k, trusted.includes(k), step.keySigs.some((c) => c.ok && c.keyTag === k.data.keyTag)));
  const supportedDs = step.ds.filter((d) => DIGEST[d.digestType] && [5, 7, 8, 10, 13, 14, 15].includes(d.algorithm));
  if (step.status === 'bogus') return step;
  if (!supportedDs.length) { step.status = 'insecure'; step.problems.push('unsupported-ds'); return step; }
  if (!trusted.length) { step.status = 'bogus'; step.problems.push('no-ds-match'); return step; }
  // the DNSKEY RRset must be signed by a key that a DS points to
  const byTrusted = step.keySigs.filter((c) => c.ok && trusted.some((k) => k.data.keyTag === c.keyTag && k.data.algorithm === c.algorithm));
  if (!byTrusted.length) {
    step.status = 'bogus';
    step.problems.push(step.keySigs.some((c) => c.reason === 'expired') ? 'dnskey-sig-expired' : step.keySigs.some((c) => c.reason === 'unsupported-alg') ? 'unsupported-alg' : 'dnskey-bad-sig');
    if (step.keySigs.every((c) => c.reason === 'unsupported-alg')) step.status = 'indeterminate';
    return step;
  }
  step.status = 'secure';
  const n3 = kA.msg.authority.find((r) => r.type === 50);
  if (n3) step.nsec3 = { iterations: n3.data.iterations, salt: n3.data.salt, optOut: n3.data.optOut };
  return step;
}
function keyInfo(k: RR, dsMatch = false, signsKeys = false): KeyInfo {
  return { keyTag: k.data.keyTag, algorithm: k.data.algorithm, flags: k.data.flags, bits: k.data.keyBits, ksk: k.data.sep, revoked: k.data.revoked, dsMatch, signsKeys };
}
const keysCache = new WeakMap<Run, Map<string, Promise<RR[]>>>();
function parentKeys(run: Run, zone: string): Promise<RR[]> {
  let m = keysCache.get(run);
  if (!m) { m = new Map(); keysCache.set(run, m); }
  let p = m.get(zone);
  if (!p) { p = q(zone, 48).then((a) => rrsFor(a.msg, 'answer', zone, 48)); m.set(zone, p); }
  return p;
}

/** the zone that holds a name: its apex, from the SOA of a direct query */
async function apexOf(name: string): Promise<string> {
  const a = await q(name, 6);
  const soa = a.msg.answer.find((r) => r.type === 6) ?? a.msg.authority.find((r) => r.type === 6);
  return soa?.name ?? parentName(name);
}

/** validates (name, type): the answer's RRsets (CNAME chain included) or the denial, and the chain above */
export async function validate(name: string, type: number, run = newRun()): Promise<Validation> {
  const a = await q(name, type);
  const msg = a.msg;
  const v: Validation = { name, type, status: 'indeterminate', rcode: msg.flags.rcode, resolverAd: false, chain: [], rrsets: [], problems: [] };
  // the resolver's own opinion, asked without CD
  ask(name, type, { do: true }).then((x) => { v.resolverAd = x.msg.flags.ad; }).catch(() => {});
  const statuses: Status[] = [];
  const groups = new Map<string, RR[]>();
  for (const r of msg.answer) if (r.type !== 46) {
    const k = `${r.name.toLowerCase()}|${r.type}`;
    groups.set(k, [...(groups.get(k) ?? []), r]);
  }
  const zones = new Set<string>();
  for (const [, rrs] of groups) {
    const sigs = sigsFor(msg, 'answer', rrs[0].name, rrs[0].type);
    const set: RRsetCheck = { name: rrs[0].name, type: rrs[0].type, rrs, sigs: [], status: 'indeterminate' };
    v.rrsets.push(set);
    let zone: string;
    if (!sigs.length) {
      zone = await apexOf(rrs[0].name);
      const z = await zoneStep(run, zone);
      zones.add(zone);
      set.status = z.status === 'secure' ? 'bogus' : z.status;
      if (z.status === 'secure') v.problems.push('rrsig-missing');
      statuses.push(set.status);
      continue;
    }
    zone = sigs[0].data.signer;
    set.signer = zone;
    zones.add(zone);
    const z = await zoneStep(run, zone);
    if (z.status !== 'secure') { set.status = z.status; statuses.push(z.status); continue; }
    const keys = await parentKeys(run, zone);
    for (const s of sigs) set.sigs.push(await checkSig(s, rrs, keys));
    set.status = set.sigs.some((s) => s.ok) ? 'secure' : 'bogus';
    if (set.status === 'bogus') v.problems.push(set.sigs.some((s) => s.reason === 'expired') ? 'rrsig-expired' : 'rrsig-bad');
    statuses.push(set.status);
  }
  const answered = finalRRs(msg, name, type).length > 0;
  if (!answered) {
    // NXDOMAIN / NODATA: SOA + NSEC(3) in the authority section, signed by the zone
    const soa = msg.authority.find((r) => r.type === 6);
    const zone = soa?.name ?? (await apexOf(name));
    zones.add(zone);
    const z = await zoneStep(run, zone);
    if (z.status === 'secure') {
      const keys = await parentKeys(run, zone);
      const sigs: SigCheck[] = [];
      for (const t of [6, 47, 50]) {
        const owners = new Set(msg.authority.filter((r) => r.type === t).map((r) => r.name.toLowerCase()));
        for (const o of owners) for (const s of sigsFor(msg, 'authority', o, t)) sigs.push(await checkSig(s, rrsFor(msg, 'authority', o, t), keys));
      }
      const cnameEnd = [...groups.values()].find((g) => g[0].type === 5);
      const target = cnameEnd ? (msg.answer.filter((r) => r.type === 5).pop()!.data.target as string) : name;
      const d = await denialOf(msg, target, type);
      v.denial = d ? { ...d, sigsOk: sigs.length > 0 && sigs.every((s) => s.ok) } : undefined;
      const ok = !!d && sigs.length > 0 && sigs.every((s) => s.ok);
      statuses.push(ok ? 'secure' : 'bogus');
      if (!ok) v.problems.push(d ? 'denial-bad-sig' : 'denial-missing');
    } else statuses.push(z.status);
  }
  // the chain: every zone from the root down to each signer
  const chainZones = new Set<string>();
  for (const z of zones) {
    let cur: string | null = z;
    const path: string[] = [];
    while (cur) {
      path.unshift(cur);
      const st: ZoneStep = await zoneStep(run, cur);
      cur = cur === '.' ? null : st.parent ?? parentName(cur);
    }
    for (const p of path) chainZones.add(p.toLowerCase());
  }
  v.chain = (await Promise.all([...chainZones].map((z) => zoneStep(run, z)))).sort((x, y) => nameLabels(x.zone).length - nameLabels(y.zone).length);
  for (const s of v.chain) v.problems.push(...s.problems);
  const rank: Record<Status, number> = { bogus: 3, indeterminate: 2, insecure: 1, secure: 0 };
  v.status = statuses.reduce<Status>((w, s) => (rank[s] > rank[w] ? s : w), 'secure');
  if (!statuses.length) v.status = 'indeterminate';
  v.problems = [...new Set(v.problems)];
  return v;
}

/** A signature made to last less than this is made again all the time (Route 53 signs every answer, for two hours;
 *  Cloudflare for two days): that it ends soon says nothing. Made for longer, one in its last hours was forgotten. */
const MADE_TO_LAST = 3 * 86400, LAST_HOURS = 6 * 3600;

/** signatures nobody renewed in time and weak choices, for the health report */
export function chainWarnings(v: Validation): { code: string; params: Record<string, string | number> }[] {
  const out: { code: string; params: Record<string, string | number> }[] = [];
  const t = now();
  // one line per zone that signs: what it signed holds until the last of its valid signatures ends
  const forgotten = new Map<string, SigCheck>();
  const look = (sigs: SigCheck[]) => {
    const last = sigs.filter((c) => c.ok).sort((a, b) => b.expiration - a.expiration)[0];
    if (!last || last.expiration - last.inception < MADE_TO_LAST || last.expiration - t >= LAST_HOURS) return;
    if (last.expiration < (forgotten.get(last.signer)?.expiration ?? Infinity)) forgotten.set(last.signer, last);
  };
  for (const s of v.chain) {
    for (const k of s.keys) if ([1, 3, 5, 6, 7, 12].includes(k.algorithm)) { out.push({ code: 'dnssec-weak-alg', params: { zone: s.zone, alg: ALGORITHMS[k.algorithm] ?? k.algorithm } }); break; }
    if (s.ds.some((d) => d.digestType === 1) && !s.ds.some((d) => d.digestType === 2 || d.digestType === 4) && !s.ds[0]?.anchor) out.push({ code: 'dnssec-sha1-ds', params: { zone: s.zone } });
    look(s.keySigs);
    look(s.dsSigs);
    if (s.nsec3 && s.nsec3.iterations > 0) out.push({ code: 'dnssec-nsec3-iter', params: { zone: s.zone, n: s.nsec3.iterations } });
  }
  for (const r of v.rrsets) look(r.sigs);
  for (const [zone, c] of forgotten) out.push({ code: 'dnssec-expires-soon', params: { zone, hours: Math.max(0, Math.round((c.expiration - t) / 3600)), days: Math.round((c.expiration - c.inception) / 86400) } });
  return out;
}
