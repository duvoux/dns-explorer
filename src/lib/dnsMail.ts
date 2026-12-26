// /dns: the mail records of a domain. MX (and their reverse DNS), SPF (RFC 7208: every term, the 10-lookup and
// 2-void-lookup limits counted through includes and redirects), DKIM (selectors given or guessed, key size), DMARC
// (RFC 9989, external report authorization of RFC 9990), MTA-STS (RFC 8461) and its policy, TLS-RPT (RFC 8460),
// DANE (RFC 7672: the TLSA records of the mail servers, validated) and BIMI.
// Every check returns findings (code + params); lib/dnsText.ts holds their titles and explanations.

import { ask, values, finalRRs, getBridge, bridgeMtaSts, cnameChain } from './dns';
import { normName, reverseName, sameName, unb64, type RR } from './dnsWire';
import { validate, type Status } from './dnssec';

export type Sev = 'crit' | 'warn' | 'info' | 'ok';
/** `parts`: what adds up to the figure of the title, the largest first */
export interface Finding { sev: Sev; cat: string; code: string; params?: Record<string, string | number>; parts?: [string, number][] }
const F = (sev: Sev, cat: string, code: string, params?: Record<string, string | number>): Finding => ({ sev, cat, code, params });

const txt = async (name: string): Promise<string[]> => (await values(name, 16)).map((r) => r.data.value as string);

// ── MX ──
export interface MxHost { pref: number; host: string; ips: string[]; cname?: string; ptr: { ip: string; names: string[]; fcrdns: boolean }[] }
export interface MxReport { hosts: MxHost[]; nullMx: boolean; rcode: number }
export async function mx(domain: string): Promise<{ report: MxReport; findings: Finding[] }> {
  const f: Finding[] = [];
  const a = await ask(domain, 15);
  const rrs = finalRRs(a.msg, domain, 15).sort((x, y) => x.data.preference - y.data.preference);
  const report: MxReport = { hosts: [], nullMx: rrs.length === 1 && rrs[0].data.exchange === '.', rcode: a.msg.flags.rcode };
  if (report.nullMx) { f.push(F('info', 'mail', 'mx-null')); return { report, findings: f }; }
  if (!rrs.length) {
    const addr = await values(domain, 1);
    f.push(F(addr.length ? 'warn' : 'info', 'mail', addr.length ? 'mx-none-a' : 'mx-none'));
    return { report, findings: f };
  }
  report.hosts = await Promise.all(rrs.slice(0, 10).map(async (r) => {
    const host = r.data.exchange as string;
    const h: MxHost = { pref: r.data.preference, host, ips: [], ptr: [] };
    const [a4, a6] = await Promise.all([ask(host, 1), ask(host, 28)]);
    const cn = cnameChain(a4.msg, host);
    if (cn.length) h.cname = cn[cn.length - 1];
    h.ips = [...finalRRs(a4.msg, host, 1), ...finalRRs(a6.msg, host, 28)].map((x) => x.data.address);
    h.ptr = await Promise.all(h.ips.slice(0, 4).map((ip) => ptrCheck(ip)));
    return h;
  }));
  for (const h of report.hosts) {
    if (/^\d+\.\d+\.\d+\.\d+\.?$/.test(h.host)) f.push(F('crit', 'mail', 'mx-ip', { host: h.host }));
    else if (!h.ips.length) f.push(F('crit', 'mail', 'mx-no-address', { host: h.host }));
    if (h.cname) f.push(F('warn', 'mail', 'mx-cname', { host: h.host, target: h.cname }));
    for (const p of h.ptr) {
      if (!p.names.length) f.push(F('warn', 'mail', 'mx-no-ptr', { host: h.host, ip: p.ip }));
      else if (!p.fcrdns) f.push(F('info', 'mail', 'mx-ptr-mismatch', { host: h.host, ip: p.ip, ptr: p.names[0] }));
    }
  }
  if (report.hosts.length === 1) f.push(F('info', 'mail', 'mx-single'));
  if (!f.some((x) => x.sev === 'crit' || x.sev === 'warn')) f.push(F('ok', 'mail', 'mx-ok', { n: report.hosts.length }));
  return { report, findings: f };
}
/** PTR of an address, and whether a name it gives points back to it (forward-confirmed reverse DNS) */
export async function ptrCheck(ip: string): Promise<{ ip: string; names: string[]; fcrdns: boolean }> {
  const rev = reverseName(ip);
  if (!rev) return { ip, names: [], fcrdns: false };
  const names = (await values(rev, 12)).map((r) => r.data.target as string);
  let fcrdns = false;
  for (const n of names.slice(0, 3)) {
    const back = await values(n, ip.includes(':') ? 28 : 1);
    if (back.some((r) => r.data.address === ip)) { fcrdns = true; break; }
  }
  return { ip, names, fcrdns };
}

// ── SPF ──
/** `cost`: the lookups of the whole branch, this term included */
export interface SpfTerm { raw: string; qualifier: string; mech: string; value: string; lookups: number; cost: number; child?: SpfNode; voids?: number; note?: string }
export interface SpfNode { domain: string; record: string | null; count: number; terms: SpfTerm[]; error?: string }
/** `cut`: the limit is so far behind that the rest was not unfolded; there are more lookups than counted */
export interface SpfReport { root: SpfNode; lookups: number; cut: boolean; voids: number; mxNames: number }
const LOOKUP_MECH = new Set(['include', 'a', 'mx', 'ptr', 'exists', 'redirect']);
/** two includes of two includes of two includes…: past this count, no use going on */
const SPF_STOP = 50;
interface SpfState { lookups: number; cut: boolean; voids: number; mxNames: number }
/** the same remark once, however many branches lead to it */
const once = (f: Finding[], x: Finding) => { if (!f.some((y) => y.code === x.code && JSON.stringify(y.params) === JSON.stringify(x.params))) f.push(x); };
export async function spf(domain: string): Promise<{ report: SpfReport; findings: Finding[] }> {
  const f: Finding[] = [];
  const state: SpfState = { lookups: 0, cut: false, voids: 0, mxNames: 0 };
  const root = await spfNode(domain, state, f, []);
  const report: SpfReport = { root, ...state };
  if (!root.record) {
    f.push(F(root.count > 1 ? 'crit' : 'warn', 'spf', root.count > 1 ? 'spf-multiple' : 'spf-none'));
    return { report, findings: f };
  }
  const parts = root.terms.filter((t) => t.cost).map((t): [string, number] => [t.child ? t.value : t.raw, t.cost]).sort((a, b) => b[1] - a[1]);
  if (state.lookups > 10) f.push({ ...F('crit', 'spf', 'spf-too-many-lookups', { n: `${state.lookups}${state.cut ? '+' : ''}` }), parts });
  else if (state.lookups >= 8) f.push({ ...F('warn', 'spf', 'spf-near-limit', { n: state.lookups, left: 10 - state.lookups }), parts });
  if (state.voids > 2) f.push(F('crit', 'spf', 'spf-voids', { n: state.voids }));
  const allTerm = root.terms.find((t) => t.mech === 'all');
  const redirect = root.terms.find((t) => t.mech === 'redirect');
  if (allTerm?.qualifier === '+') f.push(F('crit', 'spf', 'spf-plus-all'));
  else if (allTerm?.qualifier === '?') f.push(F('warn', 'spf', 'spf-neutral-all'));
  else if (!allTerm && !redirect) f.push(F('warn', 'spf', 'spf-no-all'));
  else if (allTerm?.qualifier === '~') f.push(F('info', 'spf', 'spf-softfail'));
  if (root.record.length > 450) f.push(F('info', 'spf', 'spf-long', { n: root.record.length }));
  if (!f.some((x) => x.cat === 'spf' && (x.sev === 'crit' || x.sev === 'warn'))) f.push(F('ok', 'spf', 'spf-ok', { n: state.lookups }));
  return { report, findings: f };
}
async function spfNode(domain: string, st: SpfState, f: Finding[], path: string[]): Promise<SpfNode> {
  const node: SpfNode = { domain, record: null, count: 0, terms: [] };
  const key = domain.toLowerCase();
  // a loop is a domain that ends up including itself; one named by two branches is no loop, and counts twice
  if (path.includes(key)) { node.error = 'loop'; once(f, F('crit', 'spf', 'spf-loop', { domain })); return node; }
  if (st.lookups > SPF_STOP) { node.error = 'cut'; st.cut = true; return node; }
  const all = await txt(domain);
  if (path.length && !all.length) st.voids++;
  const recs = all.filter((t) => /^v=spf1(\s|$)/i.test(t));
  node.count = recs.length;
  if (recs.length !== 1) {
    if (path.length) { node.error = recs.length ? 'multiple' : 'none'; once(f, F('crit', 'spf', recs.length ? 'spf-include-multiple' : 'spf-include-none', { domain })); }
    return node;
  }
  node.record = recs[0];
  const terms = recs[0].trim().split(/\s+/).slice(1);
  for (const raw of terms) {
    const m = /^([+\-~?]?)([a-z0-9]+)(?:([:=])(.*))?$/i.exec(raw);
    if (!m) { node.terms.push({ raw, qualifier: '', mech: '?', value: '', lookups: 0, cost: 0, note: 'syntax' }); once(f, F('crit', 'spf', 'spf-syntax', { term: raw, domain })); continue; }
    const mech = m[2].toLowerCase();
    const n = LOOKUP_MECH.has(mech) ? 1 : 0;
    const t: SpfTerm = { raw, qualifier: m[1] || '+', mech, value: m[4] ?? '', lookups: n, cost: n };
    if (!['all', 'include', 'a', 'mx', 'ptr', 'ip4', 'ip6', 'exists', 'redirect', 'exp'].includes(mech) && m[3] !== '=') {
      t.note = 'unknown'; once(f, F('crit', 'spf', 'spf-syntax', { term: raw, domain }));
    }
    if (mech === 'ip4' && !/^\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?$/.test(t.value)) { t.note = 'syntax'; once(f, F('crit', 'spf', 'spf-syntax', { term: raw, domain })); }
    if (mech === 'ptr') once(f, F('warn', 'spf', 'spf-ptr', { domain }));
    st.lookups += t.lookups;
    node.terms.push(t);
    const target = (t.value.split('/')[0] || domain).replace(/\.$/, '');
    if (t.value.includes('%')) { t.note = 'macro'; continue; }
    if (mech === 'include' || mech === 'redirect') {
      if (!t.value) { t.note = 'syntax'; once(f, F('crit', 'spf', 'spf-syntax', { term: raw, domain })); continue; }
      t.child = await spfNode(normName(target), st, f, [...path, key]);
      for (const x of t.child.terms) t.cost += x.cost;
    } else if (mech === 'a' || mech === 'mx') {
      if (mech === 'mx') {
        const mxs = await values(normName(target), 15);
        st.mxNames += mxs.length;
        if (mxs.length > 10) once(f, F('crit', 'spf', 'spf-mx-too-many', { domain: target, n: mxs.length }));
        if (!mxs.length) { st.voids++; t.voids = 1; }
      } else {
        const [a4, a6] = await Promise.all([values(normName(target), 1), values(normName(target), 28)]);
        if (!a4.length && !a6.length) { st.voids++; t.voids = 1; }
      }
    }
  }
  return node;
}

// ── DMARC ──
const SUFFIX2 = new Set(['co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'me.uk', 'ltd.uk', 'plc.uk', 'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au',
  'co.jp', 'ne.jp', 'or.jp', 'ac.jp', 'com.br', 'net.br', 'org.br', 'co.nz', 'org.nz', 'com.cn', 'net.cn', 'org.cn', 'co.za', 'org.za',
  'com.mx', 'gouv.fr', 'asso.fr', 'com.tr', 'co.in', 'net.in', 'org.in', 'co.kr', 'or.kr', 'com.ar', 'com.es', 'org.es', 'gob.es',
  'com.sg', 'com.hk', 'com.tw', 'co.il', 'co.id', 'com.my', 'com.ph', 'com.ua', 'com.pl', 'co.at', 'or.at', 'com.co', 'com.pe']);
/** registrable ("organizational") domain, from a short public-suffix list */
export function orgDomain(name: string): string {
  const l = name.replace(/\.$/, '').toLowerCase().split('.');
  const n = l.length >= 3 && SUFFIX2.has(l.slice(-2).join('.')) ? 3 : 2;
  return l.slice(-n).join('.') + '.';
}
export interface DmarcReport { record: string | null; from: string; tags: Record<string, string>; external: { domain: string; ok: boolean }[] }
export async function dmarc(domain: string): Promise<{ report: DmarcReport; findings: Finding[] }> {
  const f: Finding[] = [];
  let from = `_dmarc.${domain}`;
  let recs = (await txt(from)).filter((t) => /^v=DMARC1\s*(;|$)/i.test(t));
  const org = orgDomain(domain);
  if (!recs.length && !sameName(org, domain)) {
    from = `_dmarc.${org}`;
    recs = (await txt(from)).filter((t) => /^v=DMARC1\s*(;|$)/i.test(t));
  }
  const report: DmarcReport = { record: recs[0] ?? null, from, tags: {}, external: [] };
  if (recs.length > 1) { f.push(F('crit', 'dmarc', 'dmarc-multiple')); return { report, findings: f }; }
  if (!recs.length) { f.push(F('warn', 'dmarc', 'dmarc-none')); return { report, findings: f }; }
  for (const part of recs[0].split(';')) {
    const m = /^\s*([a-z]+)\s*=\s*(.*?)\s*$/i.exec(part);
    if (m) report.tags[m[1].toLowerCase()] = m[2];
  }
  const t = report.tags;
  if (from !== `_dmarc.${domain}`) f.push(F('info', 'dmarc', 'dmarc-inherited', { from: from.replace(/^_dmarc\./, '') }));
  const p = (t.p ?? '').toLowerCase();
  if (!['none', 'quarantine', 'reject'].includes(p)) f.push(F('crit', 'dmarc', 'dmarc-bad-p', { p: t.p ?? '' }));
  else if (p === 'none') f.push(F('warn', 'dmarc', 'dmarc-p-none'));
  if (t.sp && t.sp.toLowerCase() === 'none' && p !== 'none') f.push(F('warn', 'dmarc', 'dmarc-sp-none'));
  if (t.pct && +t.pct < 100) f.push(F('warn', 'dmarc', 'dmarc-pct', { pct: t.pct }));
  // t=y asks for the policy one step below: quarantine becomes none, reject becomes quarantine (RFC 9989 §4.7)
  if (/^y$/i.test(t.t ?? '') && p !== 'none') f.push(F(p === 'reject' ? 'info' : 'warn', 'dmarc', 'dmarc-testing', { p, real: p === 'reject' ? 'quarantine' : 'none' }));
  if (!t.rua) f.push(F('info', 'dmarc', 'dmarc-no-rua'));
  // reports sent to another domain need its consent: <domain>._report._dmarc.<other> (RFC 9990 §4)
  const dests = [t.rua, t.ruf].filter(Boolean).flatMap((v) => v.split(',')).map((u) => /mailto:[^@]+@([^!,\s]+)/i.exec(u)?.[1]).filter(Boolean) as string[];
  for (const d of [...new Set(dests.map((x) => x.toLowerCase()))]) {
    if (sameName(orgDomain(d), orgDomain(domain))) continue;
    const ok = (await txt(`${domain.replace(/\.$/, '')}._report._dmarc.${d}`)).some((x) => /^v=DMARC1/i.test(x));
    report.external.push({ domain: d, ok });
    if (!ok) f.push(F('warn', 'dmarc', 'dmarc-external', { dest: d }));
  }
  if (!f.some((x) => x.cat === 'dmarc' && (x.sev === 'crit' || x.sev === 'warn'))) f.push(F('ok', 'dmarc', 'dmarc-ok', { p }));
  return { report, findings: f };
}

// ── DKIM ──
export const DKIM_SELECTORS = ['default', 'google', 'selector1', 'selector2', 'k1', 'k2', 'k3', 's1', 's2', 'dkim', 'mail', 'smtp',
  'key1', 'key2', 'sig1', 'fm1', 'fm2', 'fm3', 'protonmail', 'protonmail2', 'protonmail3', 'mandrill', 'mxvault', 'zoho', 'everlytickey1',
  'everlytickey2', 'mailjet', 'mta', 'm1', 'pm', 'hs1', 'hs2', 'zendesk1', 'zendesk2', 'titan1', 'dkim1', 'dkim2', 'ovh', 'krs', 'cm',
  'smtpapi', 'scph0223', 'mailo', 'gm1', 'ox', 's1024', 's2048', 'amazonses', 'resend', 'mxsmtp', 'sendinblue', 'brevo', 'mailchimp', 'mc1', 'mc2', '20230601', '20221208', '20210112', '20161025', 'mesmtp', 'yandex', 'litesrv', 'sib', 'turbo-smtp', 'spop1024', 'dk', 'mailgun', 'mg', 'pic', 'email', 'x'];
export interface DkimKey { selector: string; record: string; tags: Record<string, string>; bits: number; type: string; revoked: boolean; cname?: string }
export async function dkim(domain: string, selectors: string[], guess: boolean): Promise<{ keys: DkimKey[]; tried: string[]; findings: Finding[] }> {
  const f: Finding[] = [];
  const list = [...new Set([...selectors.map((s) => s.trim().toLowerCase()).filter((s) => /^[a-z0-9._-]+$/.test(s)), ...(guess ? DKIM_SELECTORS : [])])];
  const keys: DkimKey[] = [];
  await Promise.all(list.map(async (sel) => {
    const name = `${sel}._domainkey.${domain}`;
    let a;
    try { a = await ask(name, 16); } catch { return; }
    const recs = finalRRs(a.msg, name, 16).map((r) => r.data.value as string).filter((v) => /(^|;)\s*p=/i.test(v) || /^v=DKIM1/i.test(v));
    if (!recs.length) return;
    const tags: Record<string, string> = {};
    for (const part of recs[0].split(';')) { const m = /^\s*([a-z]+)\s*=\s*(.*?)\s*$/is.exec(part); if (m) tags[m[1].toLowerCase()] = m[2].replace(/\s+/g, ''); }
    const type = (tags.k ?? 'rsa').toLowerCase();
    const revoked = !tags.p;
    let bits = 0;
    if (!revoked) { try { bits = type === 'ed25519' ? 256 : rsaBits(unb64(tags.p)); } catch { bits = 0; } }
    const cn = cnameChain(a.msg, name);
    keys.push({ selector: sel, record: recs[0], tags, bits, type, revoked, cname: cn[cn.length - 1] });
  }));
  keys.sort((a, b) => a.selector.localeCompare(b.selector));
  for (const k of keys) {
    if (k.revoked) f.push(F('info', 'dkim', 'dkim-revoked', { sel: k.selector }));
    else if (k.type === 'rsa' && k.bits && k.bits < 1024) f.push(F('crit', 'dkim', 'dkim-weak', { sel: k.selector, bits: k.bits }));
    else if (k.type === 'rsa' && k.bits && k.bits < 2048) f.push(F('warn', 'dkim', 'dkim-1024', { sel: k.selector, bits: k.bits }));
    else if (!k.bits) f.push(F('warn', 'dkim', 'dkim-bad-key', { sel: k.selector }));
    if (k.tags.t?.split(':').includes('y')) f.push(F('info', 'dkim', 'dkim-testing', { sel: k.selector }));
  }
  if (!keys.length) f.push(F(selectors.length ? 'warn' : 'info', 'dkim', 'dkim-none', { n: list.length }));
  else if (keys.some((k) => !k.revoked) && !f.some((x) => x.sev === 'crit' || x.sev === 'warn')) f.push(F('ok', 'dkim', 'dkim-ok', { list: keys.filter((k) => !k.revoked).map((k) => `${k.selector} (${k.type} ${k.bits})`).join(', ') }));
  return { keys, tried: list, findings: f };
}
/** size of an RSA modulus in a DER SubjectPublicKeyInfo (or bare RSAPublicKey): the largest INTEGER */
function rsaBits(der: Uint8Array): number {
  let best = 0;
  const walk = (o: number, end: number, depth: number) => {
    while (o < end && depth < 6) {
      const tag = der[o];
      let len = der[o + 1], hl = 2;
      if (len & 0x80) { const n = len & 0x7f; len = 0; for (let i = 0; i < n; i++) len = (len << 8) | der[o + 2 + i]; hl = 2 + n; }
      const body = o + hl;
      if (tag === 0x02) {
        let i = body; while (i < body + len && der[i] === 0) i++;
        const bits = (body + len - i) * 8 - (i < body + len ? Math.clz32(der[i]) - 24 : 0);
        best = Math.max(best, bits);
      } else if (tag === 0x30) walk(body, body + len, depth + 1);
      else if (tag === 0x03) walk(body + 1, body + len, depth + 1);
      o = body + len;
    }
  };
  walk(0, der.length, 0);
  return best;
}

// ── MTA-STS, TLS-RPT, BIMI ──
export interface StsReport { record: string | null; policy?: { mode: string; mx: string[]; maxAge: number; raw: string }; fetched: 'bridge' | 'browser' | 'no'; fetchError?: string }
export async function mtaSts(domain: string, mxHosts: string[]): Promise<{ report: StsReport; findings: Finding[] }> {
  const f: Finding[] = [];
  const d = domain.replace(/\.$/, '');
  const recs = (await txt(`_mta-sts.${d}.`)).filter((t) => /^v=STSv1/i.test(t));
  const report: StsReport = { record: recs[0] ?? null, fetched: 'no' };
  if (!recs.length) { f.push(F('info', 'mta-sts', 'sts-none')); return { report, findings: f }; }
  if (recs.length > 1) f.push(F('crit', 'mta-sts', 'sts-multiple'));
  if (!/;\s*id=[A-Za-z0-9]{1,32}\s*;?\s*$/.test(recs[0])) f.push(F('warn', 'mta-sts', 'sts-bad-id'));
  let body: string | null = null;
  const url = `https://mta-sts.${d}/.well-known/mta-sts.txt`;
  if (getBridge()) {
    try {
      const r = await bridgeMtaSts(d);
      if (r.error) report.fetchError = r.error;
      else if (r.status !== 200) report.fetchError = `HTTP ${r.status}`;
      else body = r.body;
      report.fetched = 'bridge';
    } catch (e) { report.fetchError = (e as Error).message; }
  } else {
    try {
      const r = await fetch(url, { signal: AbortSignal.timeout(6000), redirect: 'error' });
      if (r.ok) { body = await r.text(); report.fetched = 'browser'; }
      else report.fetchError = `HTTP ${r.status}`;
    } catch { report.fetchError = 'cors'; }
  }
  if (body !== null) {
    const kv: Record<string, string[]> = {};
    for (const line of body.split(/\r?\n/)) { const m = /^\s*([a-z_]+)\s*:\s*(.*?)\s*$/i.exec(line); if (m) (kv[m[1].toLowerCase()] ??= []).push(m[2]); }
    report.policy = { mode: kv.mode?.[0] ?? '', mx: kv.mx ?? [], maxAge: +(kv.max_age?.[0] ?? 0), raw: body.slice(0, 2000) };
    const pol = report.policy;
    if (kv.version?.[0] !== 'STSv1') f.push(F('crit', 'mta-sts', 'sts-policy-bad'));
    if (pol.mode === 'testing') f.push(F('info', 'mta-sts', 'sts-testing'));
    else if (pol.mode === 'none') f.push(F('info', 'mta-sts', 'sts-mode-none'));
    else if (pol.mode !== 'enforce') f.push(F('crit', 'mta-sts', 'sts-policy-bad'));
    const match = (h: string) => pol.mx.some((p) => { const x = p.toLowerCase().replace(/\.$/, ''), y = h.toLowerCase().replace(/\.$/, ''); return x.startsWith('*.') ? y.endsWith(x.slice(1)) && y.split('.').length === x.split('.').length : x === y; });
    const miss = mxHosts.filter((h) => !match(h));
    if (miss.length) f.push(F('crit', 'mta-sts', 'sts-mx-mismatch', { hosts: miss.join(', ') }));
    if (pol.mode === 'enforce' && !miss.length) f.push(F('ok', 'mta-sts', 'sts-ok', { days: Math.round(pol.maxAge / 86400) }));
  } else if (report.fetchError === 'cors') f.push(F('info', 'mta-sts', 'sts-unverified'));
  else f.push(F('crit', 'mta-sts', 'sts-fetch', { url, error: report.fetchError ?? '' }));
  return { report, findings: f };
}
export async function tlsRpt(domain: string): Promise<{ record: string | null; findings: Finding[] }> {
  const recs = (await txt(`_smtp._tls.${domain}`)).filter((t) => /^v=TLSRPTv1/i.test(t));
  if (!recs.length) return { record: null, findings: [F('info', 'mta-sts', 'tlsrpt-none')] };
  if (!/rua=(mailto:|https:)/i.test(recs[0])) return { record: recs[0], findings: [F('warn', 'mta-sts', 'tlsrpt-bad')] };
  return { record: recs[0], findings: [F('ok', 'mta-sts', 'tlsrpt-ok')] };
}

// ── DANE: the keys of the mail servers, in the signed DNS (RFC 7672) ──
export interface DaneHost { host: string; tlsa: string[]; status: Status }
export interface DaneReport { hosts: DaneHost[] }
export async function dane(domain: string, mxHosts: string[]): Promise<{ report: DaneReport; findings: Finding[] }> {
  const hosts = await Promise.all([...new Set(mxHosts)].map(async (host): Promise<DaneHost> => {
    const name = `_25._tcp.${host}`;
    const tlsa = finalRRs((await ask(name, 52)).msg, name, 52).map((r) => r.text);
    return { host, tlsa, status: tlsa.length ? (await validate(name, 52)).status : 'insecure' };
  }));
  const report: DaneReport = { hosts };
  const held = hosts.filter((h) => h.tlsa.length);
  if (!held.length) return { report, findings: [F('info', 'dane', 'dane-none')] };
  const names = (l: DaneHost[]) => l.map((h) => h.host.replace(/\.$/, '')).join(', ');
  const f: Finding[] = [];
  const safe = held.filter((h) => h.status === 'secure');
  for (const [status, sev, code] of [['bogus', 'crit', 'dane-bogus'], ['insecure', 'warn', 'dane-unsigned'], ['indeterminate', 'info', 'dane-unverified']] as [Status, Sev, string][]) {
    const l = held.filter((h) => h.status === status);
    if (l.length) f.push(F(sev, 'dane', code, { hosts: names(l) }));
  }
  if (safe.length && safe.length < hosts.length) f.push(F('info', 'dane', 'dane-partial', { n: safe.length, total: hosts.length }));
  // the names of the servers must be signed too, or they can be replaced on the way
  if (safe.length && (await validate(domain, 15)).status !== 'secure') f.push(F('info', 'dane', 'dane-mx-unsigned', { domain: domain.replace(/\.$/, '') }));
  if (safe.length && !f.length) f.push(F('ok', 'dane', 'dane-ok', { n: safe.length }));
  return { report, findings: f };
}
export interface BimiReport { record: string | null; logo?: string; vmc?: string }
export async function bimi(domain: string, dmarcTags: Record<string, string> | null): Promise<{ report: BimiReport; findings: Finding[] }> {
  const recs = (await txt(`default._bimi.${domain}`)).filter((t) => /^v=BIMI1/i.test(t));
  const report: BimiReport = { record: recs[0] ?? null };
  if (!recs.length) return { report, findings: [F('info', 'bimi', 'bimi-none')] };
  const tags: Record<string, string> = {};
  for (const part of recs[0].split(';')) { const m = /^\s*([a-z]+)\s*=\s*(.*?)\s*$/i.exec(part); if (m) tags[m[1].toLowerCase()] = m[2]; }
  report.logo = tags.l; report.vmc = tags.a;
  const f: Finding[] = [];
  if (tags.l && !/^https:\/\/.+\.svg$/i.test(tags.l)) f.push(F('warn', 'bimi', 'bimi-logo'));
  const p = (dmarcTags?.p ?? '').toLowerCase();
  if (!dmarcTags || p === 'none' || (dmarcTags.pct && +dmarcTags.pct < 100)) f.push(F('warn', 'bimi', 'bimi-dmarc'));
  if (!tags.a) f.push(F('info', 'bimi', 'bimi-no-vmc'));
  if (!f.some((x) => x.sev === 'warn')) f.push(F('ok', 'bimi', 'bimi-ok'));
  return { report, findings: f };
}
export type { RR };
