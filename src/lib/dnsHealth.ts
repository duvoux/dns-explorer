// /dns: delegation (resolver view), real trace from the root and checks of each authoritative server (with the
// bridge), comparison between resolvers, and the "domain health" report that gathers every check.

import { ask, query, values, finalRRs, getBridge, RESOLVERS, ROOT_SERVERS, type Resolver, type Answer } from './dns';
import { validate, chainWarnings, type Validation } from './dnssec';
import { mx, spf, dmarc, dkim, mtaSts, tlsRpt, dane, bimi, ptrCheck, type Finding, type Sev } from './dnsMail';
import { algName, nameLabels, parentName, rcodeName, sameName, isSubdomain, typeName, type RR, type Msg } from './dnsWire';

const F = (sev: Sev, cat: string, code: string, params?: Record<string, string | number>): Finding => ({ sev, cat, code, params });

/** the apex of the zone that holds a name, and whether the name exists */
export async function zoneOf(name: string): Promise<{ apex: string; rcode: number; soa?: RR }> {
  let a = await ask(name, 6);
  const rcode = a.msg.flags.rcode;
  // SERVFAIL (often a DNSSEC failure): find the zone with checking disabled, keep the SERVFAIL
  if (rcode === 2) a = await ask(name, 6, { cd: true }).catch(() => a);
  const soa = a.msg.answer.find((r) => r.type === 6) ?? a.msg.authority.find((r) => r.type === 6);
  return { apex: soa?.name ?? parentName(name), rcode, soa };
}

// ── delegation, as the resolver sees it ──
export interface Zone { zone: string; ns: { name: string; ips: string[] }[]; nsTtl: number; ds: RR[]; dnskeys: number; soa?: RR }
export async function delegation(name: string): Promise<Zone[]> {
  const labels = nameLabels(name);
  const cands = ['.', ...labels.map((_, i) => labels.slice(labels.length - 1 - i).map((l) => String.fromCharCode(...l)).join('.') + '.')];
  const zones = await Promise.all(cands.map(async (z) => {
    let a = await ask(z, 2).catch(() => null);
    // a zone whose DNSSEC is broken gets SERVFAIL from validating resolvers: ask again with checking disabled
    if (a?.msg.flags.rcode === 2) a = await ask(z, 2, { cd: true }).catch(() => a);
    const ns = a ? a.msg.answer.filter((r) => r.type === 2 && sameName(r.name, z)) : [];
    if (!ns.length) return null;
    const [ds, dk, soa] = await Promise.all([z === '.' ? [] : values(z, 43), values(z, 48), values(z, 6)]);
    const hosts = await Promise.all(ns.slice(0, 13).map(async (r) => {
      const n = r.data.target as string;
      const [a4, a6] = await Promise.all([values(n, 1), values(n, 28)]);
      return { name: n, ips: [...a4, ...a6].map((x) => x.data.address) };
    }));
    return { zone: z, ns: hosts.sort((x, y) => x.name.localeCompare(y.name)), nsTtl: ns[0].ttl, ds, dnskeys: dk.length, soa: soa.find((r) => sameName(r.name, z)) } as Zone;
  }));
  return zones.filter(Boolean) as Zone[];
}

// ── real trace (bridge): iterative queries from a root server, RD=0 ──
export interface TraceStep {
  zone: string; server: string; ip: string; rtt?: number; proto?: string; rcode?: string; aa?: boolean; size?: number;
  referral?: { zone: string; ns: string[]; glue: Record<string, string[]>; ds: RR[]; ttl: number };
  answer?: RR[]; authority?: RR[]; error?: string; tried?: string[];
}
const pick = <T,>(a: T[]) => a[Math.floor(Math.random() * a.length)];
export async function trace(name: string, type: number, onStep?: (s: TraceStep) => void): Promise<TraceStep[]> {
  const v6 = !!getBridge()?.info?.ipv6;
  const root = pick(ROOT_SERVERS);
  let servers: { name: string; ips: string[] }[] = [{ name: root[0], ips: [root[1], ...(v6 ? [root[2]] : [])] }, ...ROOT_SERVERS.filter((r) => r !== root).map((r) => ({ name: r[0], ips: [r[1]] }))];
  let zone = '.';
  const steps: TraceStep[] = [];
  for (let hop = 0; hop < 24; hop++) {
    let a: Answer | null = null;
    let step: TraceStep | null = null;
    const tried: string[] = [];
    for (const s of servers.slice(0, 6)) {
      let ips = s.ips.filter((ip) => v6 || !ip.includes(':'));
      if (!ips.length) ips = (await values(s.name, 1)).map((r) => r.data.address);
      for (const ip of ips.slice(0, 2)) {
        tried.push(`${s.name} ${ip}`);
        try {
          a = await query({ ip }, name, type, { rd: false, do: true, timeout: 3000 });
          step = { zone, server: s.name, ip, rtt: a.rtt, proto: a.proto, rcode: rcodeName(a.msg.flags.rcode), aa: a.msg.flags.aa, size: a.msg.size };
          if (a.msg.flags.rcode === 5 || a.msg.flags.rcode === 2) { step.error = rcodeName(a.msg.flags.rcode); a = null; continue; }
          break;
        } catch (e) { step = { zone, server: s.name, ip, error: (e as Error).message }; }
      }
      if (a) break;
    }
    if (!a || !step) { steps.push({ ...(step ?? { zone, server: '-', ip: '-' }), tried, error: step?.error ?? 'no answer' }); onStep?.(steps[steps.length - 1]); break; }
    if (tried.length > 1) step.tried = tried.slice(0, -1);
    const msg = a.msg;
    const ns = msg.authority.filter((r) => r.type === 2);
    const refZone = ns[0]?.name;
    if (!msg.answer.length && ns.length && refZone && isSubdomain(refZone, zone) && !sameName(refZone, zone) && !msg.flags.aa) {
      const glue: Record<string, string[]> = {};
      for (const r of msg.additional) if (r.type === 1 || r.type === 28) (glue[r.name.toLowerCase()] ??= []).push(r.data.address);
      step.referral = { zone: refZone, ns: ns.map((r) => r.data.target), glue, ds: msg.authority.filter((r) => r.type === 43 && sameName(r.name, refZone)), ttl: ns[0].ttl };
      step.authority = msg.authority;
      steps.push(step); onStep?.(step);
      zone = refZone;
      servers = ns.map((r) => ({ name: r.data.target as string, ips: glue[(r.data.target as string).toLowerCase()] ?? [] }));
      servers.sort((x, y) => y.ips.length - x.ips.length);
      continue;
    }
    step.answer = msg.answer;
    step.authority = msg.authority;
    steps.push(step); onStep?.(step);
    break;
  }
  return steps;
}

// ── authoritative servers of a zone (bridge): each one asked directly ──
export interface AuthCheck { ns: string; ip: string; ok: boolean; aa?: boolean; serial?: number; rtt?: number; nsid?: string; error?: string; recursive?: boolean; tcp?: boolean; nsSet?: string[] }
export async function authServers(apex: string, nsNames: string[]): Promise<AuthCheck[]> {
  const v6 = !!getBridge()?.info?.ipv6;
  const targets: { ns: string; ip: string }[] = [];
  for (const n of nsNames.slice(0, 8)) {
    const [a4, a6] = await Promise.all([values(n, 1), v6 ? values(n, 28) : Promise.resolve([] as RR[])]);
    for (const r of [...a4, ...a6].slice(0, 3)) targets.push({ ns: n, ip: r.data.address });
  }
  const probe = `dns-check-${Math.random().toString(36).slice(2, 8)}.example.com.`;
  return Promise.all(targets.map(async (t) => {
    const c: AuthCheck = { ...t, ok: false };
    try {
      const a = await query({ ip: t.ip }, apex, 6, { rd: false, nsid: true, timeout: 3000 });
      c.rtt = a.rtt; c.aa = a.msg.flags.aa; c.nsid = a.msg.edns?.nsid;
      c.serial = a.msg.answer.find((r) => r.type === 6)?.data.serial;
      c.ok = a.msg.flags.rcode === 0 && a.msg.flags.aa && c.serial !== undefined;
      if (!c.ok) c.error = a.msg.flags.rcode ? rcodeName(a.msg.flags.rcode) : 'not authoritative';
      const n = await query({ ip: t.ip }, apex, 2, { rd: false, timeout: 3000 }).catch(() => null);
      c.nsSet = n?.msg.answer.filter((r) => r.type === 2).map((r) => (r.data.target as string).toLowerCase()).sort();
      const r = await query({ ip: t.ip }, probe, 1, { rd: true, timeout: 3000 }).catch(() => null);
      c.recursive = !!r && r.msg.flags.ra && r.msg.flags.rcode !== 5;
    } catch (e) { c.error = (e as Error).message; }
    return c;
  }));
}

// ── comparison between resolvers ──
export interface Compared { res: Resolver; ok: boolean; values: string[]; ttl?: number; rtt?: number; ad?: boolean; rcode?: string; error?: string; proto?: string; ede?: string }
export function comparable(msg: Msg, name: string, type: number): string[] {
  return finalRRs(msg, name, type).map((r) => (r.type === 16 ? `"${r.data.value}"` : r.text.toLowerCase())).sort();
}
export async function compare(name: string, type: number, extra: Resolver[] = []): Promise<Compared[]> {
  const b = getBridge();
  const list = [...RESOLVERS.filter((r) => r.url || b), ...extra];
  return Promise.all(list.map(async (res) => {
    try {
      // with the bridge, JSON resolvers (AliDNS: slow and partial over /resolve) are asked over UDP 53 instead
      const a = await query(b && res.json ? { ip: res.ip, name: res.name } : res, name, type, { do: true, timeout: 5000 });
      const fin = finalRRs(a.msg, name, type);
      return { res, ok: true, values: comparable(a.msg, name, type), ttl: fin[0]?.ttl, rtt: a.rtt, ad: a.msg.flags.ad, rcode: rcodeName(a.msg.flags.rcode), proto: a.proto, ede: a.msg.edns?.ede.map((e) => `${e.code}${e.text ? ` ${e.text}` : ''}`).join(', ') };
    } catch (e) {
      return { res, ok: false, values: [], error: (e as Error).message };
    }
  }));
}

// ── health report ──
export interface Health {
  name: string; apex: string; findings: Finding[]; score: number; dnssec?: Validation;
  mail?: { mx: Awaited<ReturnType<typeof mx>>['report']; spf: Awaited<ReturnType<typeof spf>>['report']; dmarc: Awaited<ReturnType<typeof dmarc>>['report']; dkim: Awaited<ReturnType<typeof dkim>>; sts: Awaited<ReturnType<typeof mtaSts>>['report']; tlsrpt: string | null; bimi: Awaited<ReturnType<typeof bimi>>['report'] };
  zones?: Zone[]; auth?: AuthCheck[]; ttl: { type: string; ttl: number }[]; ptr: Awaited<ReturnType<typeof ptrCheck>>[];
}
export async function health(input: string, selectors: string[], onProgress?: (what: string) => void): Promise<Health> {
  const f: Finding[] = [];
  const z = await zoneOf(input);
  const h: Health = { name: input, apex: z.apex, findings: f, score: 100, ttl: [], ptr: [] };
  if (z.rcode === 3) {
    f.push(F('crit', 'zone', 'nxdomain', { name: input }));
    h.score = 0;
    return h;
  }
  if (z.rcode !== 0) { f.push(F('crit', 'zone', 'servfail', { name: input, rcode: rcodeName(z.rcode) })); }
  const apex = z.apex;
  if (!sameName(apex, input)) f.push(F('info', 'zone', 'not-apex', { name: input, apex }));
  const step = async <T,>(what: string, p: Promise<T>): Promise<T | null> => { try { return await p; } catch (e) { f.push(F('warn', 'zone', 'check-failed', { what, error: (e as Error).message })); return null; } finally { onProgress?.(what); } };

  // records of the zone apex
  const [nsA, soaRR, a4, a6, cn, caa, https] = await Promise.all([
    ask(apex, 2), values(apex, 6), values(apex, 1), values(apex, 28), ask(apex, 5), values(apex, 257), values(apex, 65),
  ]);
  const ns = nsA.msg.answer.filter((r) => r.type === 2 && sameName(r.name, apex));
  for (const [t, rrs] of [['NS', ns], ['SOA', soaRR], ['A', a4], ['AAAA', a6]] as [string, RR[]][]) if (rrs[0]) h.ttl.push({ type: t, ttl: rrs[0].ttl });

  // NS
  if (ns.length < 2) f.push(F('crit', 'ns', 'ns-single', { n: ns.length }));
  const nsHosts = await Promise.all(ns.map(async (r) => {
    const n = r.data.target as string;
    const [x4, x6, xc] = await Promise.all([values(n, 1), values(n, 28), ask(n, 5)]);
    return { name: n, v4: x4.map((x) => x.data.address as string), v6: x6.map((x) => x.data.address as string), cname: xc.msg.answer.some((x) => x.type === 5 && sameName(x.name, n)) };
  }));
  for (const n of nsHosts) {
    if (!n.v4.length && !n.v6.length) f.push(F('crit', 'ns', 'ns-no-address', { ns: n.name }));
    if (n.cname) f.push(F('crit', 'ns', 'ns-cname', { ns: n.name }));
  }
  const nets = new Set(nsHosts.flatMap((n) => n.v4.map((ip) => ip.split('.').slice(0, 3).join('.'))));
  if (nsHosts.length >= 2 && nets.size === 1) f.push(F('warn', 'ns', 'ns-same-subnet', { net: [...nets][0] + '.0/24' }));
  if (nsHosts.length && !nsHosts.some((n) => n.v6.length)) f.push(F('info', 'ns', 'ns-no-ipv6'));
  if (ns.length && ns.every((r) => isSubdomain(r.data.target, apex))) f.push(F('info', 'ns', 'ns-in-zone'));
  if (ns.length >= 2 && !f.some((x) => x.cat === 'ns' && x.sev !== 'info')) f.push(F('ok', 'ns', 'ns-ok', { n: ns.length }));

  // SOA (RIPE-203 recommendations)
  const soa = soaRR[0]?.data;
  if (soa) {
    if (soa.refresh < 1200 || soa.refresh > 86400) f.push(F('info', 'soa', 'soa-refresh', { v: soa.refresh }));
    if (soa.retry >= soa.refresh) f.push(F('warn', 'soa', 'soa-retry', { retry: soa.retry, refresh: soa.refresh }));
    if (soa.expire < 604800) f.push(F('warn', 'soa', 'soa-expire', { v: soa.expire }));
    if (soa.minimum > 86400) f.push(F('info', 'soa', 'soa-minimum-high', { v: soa.minimum }));
    else if (soa.minimum < 60) f.push(F('info', 'soa', 'soa-minimum-low', { v: soa.minimum }));
    if (ns.length && !ns.some((r) => sameName(r.data.target, soa.mname))) f.push(F('info', 'soa', 'soa-mname', { mname: soa.mname }));
    if (!f.some((x) => x.cat === 'soa')) f.push(F('ok', 'soa', 'soa-ok', { serial: soa.serial }));
  } else f.push(F('crit', 'soa', 'soa-missing'));

  // apex records
  if (cn.msg.answer.some((r) => r.type === 5 && sameName(r.name, apex))) f.push(F('crit', 'zone', 'apex-cname'));
  if (!a4.length && !a6.length) f.push(F('info', 'zone', 'apex-no-address'));
  else if (!a6.length) f.push(F('info', 'zone', 'no-ipv6'));
  if (https.length) f.push(F('ok', 'zone', 'https-rr', { v: https[0].text }));
  if (!caa.length) f.push(F('info', 'zone', 'caa-none'));
  else {
    const issuers = caa.filter((r) => r.data.tag === 'issue' || r.data.tag === 'issuewild').map((r) => r.data.value.split(';')[0].trim() || ';');
    f.push(F('ok', 'zone', 'caa-ok', { list: [...new Set(issuers)].join(', ') }));
  }
  for (const r of [...a4, ...a6].slice(0, 1)) if (r.ttl < 60) f.push(F('info', 'ttl', 'ttl-low', { type: typeName(r.type), ttl: r.ttl }));
  if (ns[0] && ns[0].ttl < 3600) f.push(F('info', 'ttl', 'ttl-ns-low', { ttl: ns[0].ttl }));
  if (a4[0] && a4[0].ttl > 86400) f.push(F('info', 'ttl', 'ttl-high', { type: 'A', ttl: a4[0].ttl }));

  // wildcard
  const probe = `dns-check-${Math.random().toString(36).slice(2, 10)}.${apex}`;
  const wild = await values(probe, 1).catch(() => []);
  if (wild.length) f.push(F('info', 'zone', 'wildcard', { ip: wild[0].data.address }));

  // reverse DNS of the apex addresses
  h.ptr = await Promise.all([...a4, ...a6].slice(0, 4).map((r) => ptrCheck(r.data.address)));
  for (const p of h.ptr) if (!p.names.length) f.push(F('info', 'ptr', 'ptr-none', { ip: p.ip }));

  // DNSSEC
  const v = await step('DNSSEC', validate(apex, 6));
  if (v) {
    h.dnssec = v;
    const leaf = v.chain[v.chain.length - 1];
    if (v.status === 'secure') f.push(F('ok', 'dnssec', 'dnssec-secure', { algs: [...new Set(leaf?.keys.map((k) => k.algorithm))].map((n) => `${n}, ${algName(n)}`).join(' + ') }));
    else if (v.status === 'insecure') f.push(F('warn', 'dnssec', 'dnssec-insecure', { zone: v.chain.find((s) => s.status === 'insecure')?.zone ?? apex }));
    else if (v.status === 'bogus') f.push(F('crit', 'dnssec', 'dnssec-bogus', { problems: v.problems.join(', ') }));
    else f.push(F('warn', 'dnssec', 'dnssec-indeterminate', { problems: v.problems.join(', ') }));
    // SHA-1 in the zone itself: strict resolvers take it for unsigned (RFC 9905). In a zone above, nothing to do here
    const late = (w: { code: string; params: Record<string, string | number> }) => w.code === 'dnssec-expires-soon' || (/^dnssec-(weak-alg|sha1-ds)$/.test(w.code) && sameName(String(w.params.zone), apex));
    for (const w of chainWarnings(v)) f.push(F(late(w) ? 'warn' : 'info', 'dnssec', w.code, w.params));
    const cds = await values(apex, 59);
    if (cds.length) f.push(F('info', 'dnssec', 'dnssec-cds'));
  }

  // propagation: SOA serial and NS set, resolver by resolver
  const cmp = await step('propagation', compare(apex, 6));
  if (cmp) {
    const serials = new Map<number, string[]>();
    for (const c of cmp) {
      const s = c.values[0]?.split(' ')[2];
      if (s) serials.set(+s, [...(serials.get(+s) ?? []), c.res.name]);
    }
    if (serials.size > 1) f.push(F('info', 'propagation', 'serial-diff', { list: [...serials].map(([s, r]) => `${s} (${r.join(', ')})`).join(' · ') }));
    const down = cmp.filter((c) => c.ok && c.rcode !== 'NOERROR');
    if (down.length) f.push(F('warn', 'propagation', 'resolver-error', { list: down.map((c) => `${c.res.name}: ${c.rcode}`).join(', ') }));
  }

  // authoritative servers (bridge)
  if (getBridge()) {
    const auth = await step('auth', authServers(apex, nsHosts.map((n) => n.name)));
    if (auth) {
      h.auth = auth;
      for (const c of auth) {
        if (!c.ok) f.push(F('crit', 'ns', 'ns-lame', { ns: c.ns, ip: c.ip, error: c.error ?? '' }));
        if (c.recursive) f.push(F('warn', 'ns', 'ns-open-resolver', { ns: c.ns, ip: c.ip }));
      }
      const serials = new Set(auth.filter((c) => c.serial !== undefined).map((c) => c.serial));
      if (serials.size > 1) f.push(F('warn', 'ns', 'ns-serial-mismatch', { list: auth.filter((c) => c.serial !== undefined).map((c) => `${c.ns} ${c.serial}`).join(', ') }));
      const sets = new Set(auth.filter((c) => c.nsSet?.length).map((c) => c.nsSet!.join(' ')));
      if (sets.size > 1) f.push(F('warn', 'ns', 'ns-set-mismatch'));
      const parentNs = await parentDelegation(apex);
      const childNs = ns.map((r) => (r.data.target as string).toLowerCase()).sort();
      if (parentNs.length && parentNs.join(' ') !== childNs.join(' ')) f.push(F('warn', 'ns', 'ns-parent-child', { parent: parentNs.join(', '), child: childNs.join(', ') }));
    }
  } else f.push(F('info', 'ns', 'auth-needs-bridge'));

  // mail
  const m = await step('MX', mx(apex));
  if (m) f.push(...m.findings);
  const [s, d, k] = await Promise.all([step('SPF', spf(apex)), step('DMARC', dmarc(apex)), step('DKIM', dkim(apex, selectors, true))]);
  if (s) f.push(...s.findings);
  if (d) f.push(...d.findings);
  if (k) f.push(...k.findings);
  const sendsMail = !!m?.report.hosts.length;
  if (!sendsMail && !m?.report.nullMx && s?.report.root.record == null) f.push(F('info', 'mail', 'no-mail-hint'));
  const hosts = m?.report.hosts.map((x) => x.host) ?? [];
  const [sts, tr, da, bi] = await Promise.all([
    step('MTA-STS', mtaSts(apex, hosts)), step('TLS-RPT', tlsRpt(apex)), step('DANE', dane(apex, hosts)), step('BIMI', bimi(apex, d?.report.record ? d.report.tags : null)),
  ]);
  if (sendsMail) for (const x of [sts, tr, da]) if (x) f.push(...x.findings);
  if (bi) f.push(...bi.findings.filter((x) => x.code !== 'bimi-none' || sendsMail));
  if (m && s && d && k && sts && bi) h.mail = { mx: m.report, spf: s.report, dmarc: d.report, dkim: k, sts: sts.report, tlsrpt: tr?.record ?? null, bimi: bi.report };

  const pen: Record<Sev, number> = { crit: 15, warn: 5, info: 0, ok: 0 };
  h.score = Math.max(0, 100 - f.reduce((n, x) => n + pen[x.sev], 0));
  const order: Record<Sev, number> = { crit: 0, warn: 1, info: 2, ok: 3 };
  f.sort((a, b) => order[a.sev] - order[b.sev]);
  return h;
}

/** the NS set the parent zone delegates to (bridge: asked to a parent's server, RD=0) */
async function parentDelegation(apex: string): Promise<string[]> {
  if (apex === '.') return [];
  const pz = (await zoneOf(parentName(apex)).catch(() => null))?.apex;
  if (!pz) return [];
  const pns = (await values(pz, 2)).map((r) => r.data.target as string);
  for (const n of pns.slice(0, 3)) {
    const ip = (await values(n, 1))[0]?.data.address;
    if (!ip) continue;
    try {
      const a = await query({ ip }, apex, 2, { rd: false, timeout: 3000 });
      const rrs = [...a.msg.authority, ...a.msg.answer].filter((r) => r.type === 2 && sameName(r.name, apex));
      if (rrs.length) return rrs.map((r) => (r.data.target as string).toLowerCase()).sort();
    } catch { /* next one */ }
  }
  return [];
}
