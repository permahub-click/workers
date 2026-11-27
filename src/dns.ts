import { fromBase64, normalizeDomain } from '@permahub/shared';
import { catalog, rpc, requireValue, type Env } from './core';
import type { Domain } from './coordinators';
const enc = new TextEncoder();
export function domainLabel(name: string): string | null {
  if (!name.includes('.')) return null;
  try { return normalizeDomain(name); } catch { return null; }
}
export async function resolveDomain(env: Env, fqdn: string): Promise<Domain | null> {
  return rpc(catalog(env), '/domain', { fqdn });
}
export async function resolveDomainRecord(env: Env, fqdn: string): Promise<Domain | null> {
  return rpc(catalog(env), '/domain-record', { fqdn });
}
export async function resolveCloudDomain(env: Env, fqdn: string): Promise<Domain | null> {
  return await resolveDomainRecord(env, fqdn) ?? rpc(catalog(env), '/domain-alias', { alias: fqdn });
}
function dnsName(name: string): Uint8Array {
  const values: number[] = [];
  for (const label of name.replace(/\.$/, '').split('.')) { const data = enc.encode(label); requireValue(data.length > 0 && data.length <= 63, 'Invalid DNS name'); values.push(data.length, ...data); }
  return Uint8Array.from([...values, 0]);
}
export function parseQuestion(data: Uint8Array): { id: number; flags: number; name: string; type: number; qclass: number } {
  requireValue(data.length >= 12 && data.length <= 4096, 'Invalid DNS message');
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  requireValue(view.getUint16(4) === 1 && !(view.getUint16(2) & 0xf800), 'Expected a standard single-question DNS query');
  const labels: string[] = []; let offset = 12, end = -1; const visited = new Set<number>();
  while (true) {
    requireValue(offset < data.length && !visited.has(offset) && visited.size < 128, 'Invalid DNS name compression'); visited.add(offset);
    const length = data[offset++]!;
    if (!length) break;
    if ((length & 0xc0) === 0xc0) { requireValue(offset < data.length, 'Truncated DNS pointer'); if (end < 0) end = offset + 1; offset = ((length & 0x3f) << 8) | data[offset]!; continue; }
    requireValue(length <= 63 && offset + length <= data.length, 'Invalid DNS label');
    const label = new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(data.slice(offset, offset + length)); requireValue(/^[a-zA-Z0-9_-]+$/.test(label), 'Invalid DNS label'); labels.push(label); offset += length;
  }
  if (end < 0) end = offset;
  requireValue(end + 4 <= data.length && labels.join('.').length <= 253, 'Truncated DNS question');
  return { id: view.getUint16(0), flags: view.getUint16(2), name: labels.join('.'), type: view.getUint16(end), qclass: view.getUint16(end + 2) };
}
export async function dnsQuery(request: Request, env: Env): Promise<Response> {
  const url = new URL(request.url);
  const wire = request.method === 'POST' || url.searchParams.has('dns');
  let wireData: Uint8Array | undefined;
  let q: { id: number; flags: number; name: string; type: number; qclass: number };
  if (wire) {
    if (request.method === 'POST') requireValue(request.headers.get('Content-Type')?.split(';')[0] === 'application/dns-message', 'Expected application/dns-message', 415);
    const data = request.method === 'POST' ? new Uint8Array(await request.arrayBuffer()) : fromBase64(url.searchParams.get('dns')!);
    wireData = data; q = parseQuestion(data);
  } else {
    const type = url.searchParams.get('type') ?? 'A';
    q = { id: 0, flags: 0x100, name: url.searchParams.get('name') ?? '', type: ({ A: 1, NS: 2, CNAME: 5, SOA: 6, PTR: 12, MX: 15, TXT: 16, AAAA: 28, SRV: 33, DS: 43, RRSIG: 46, NSEC: 47, DNSKEY: 48, SVCB: 64, HTTPS: 65, ANY: 255, CAA: 257 } as Record<string, number>)[type.toUpperCase()] ?? Number(type), qclass: 1 };
    requireValue(q.name.length > 0 && q.name.length <= 253 && Number.isInteger(q.type) && q.type >= 1 && q.type <= 65535, 'Invalid DNS query'); dnsName(q.name);
  }
  const label = domainLabel(q.name), record = label ? await resolveCloudDomain(env, label) : null;
  const expired = record?.expires_at !== null && record !== null && record.expires_at <= Math.floor(Date.now() / 1000);
  if (expired) {
    if (!wire) return Response.json({ Status: 3, TC: false, RD: true, RA: false, AD: false, CD: false, Question: [{ name: q.name.replace(/\.$/, '') + '.', type: q.type }] }, { headers: { 'Content-Type': 'application/dns-json', 'Cache-Control': 'no-store' } });
    const name = dnsName(q.name), question = new Uint8Array(name.length + 4); question.set(name); const qv = new DataView(question.buffer); qv.setUint16(name.length, q.type); qv.setUint16(name.length + 2, q.qclass);
    const out = new Uint8Array(12 + question.length), view = new DataView(out.buffer);
    view.setUint16(0, q.id); view.setUint16(2, 0x8403 | (q.flags & 0x100)); view.setUint16(4, 1); out.set(question, 12);
    return new Response(out, { headers: { 'Content-Type': 'application/dns-message', 'Cache-Control': 'no-store' } });
  }
  if (!record) {
    const upstream = new URL('https://1.1.1.1/dns-query');
    if (request.method === 'GET') upstream.search = url.search;
    const response = await fetch(upstream, { method: request.method, headers: { Accept: wire ? 'application/dns-message' : 'application/dns-json', ...(request.method === 'POST' ? { 'Content-Type': 'application/dns-message' } : {}) }, ...(request.method === 'POST' ? { body: wireData } : {}), signal: AbortSignal.timeout(10_000) });
    return new Response(response.body, { status: response.status, headers: { 'Content-Type': response.headers.get('Content-Type') ?? (wire ? 'application/dns-message' : 'application/dns-json'), 'Cache-Control': response.headers.get('Cache-Control') ?? 'no-store' } });
  }
  const ttl = record ? Math.max(0, Math.min(record.ttl, record.expires_at === null ? record.ttl : record.expires_at - Math.floor(Date.now() / 1000))) : 0;
  const value = record ? q.type === 1 ? '192.0.2.1' : q.type === 28 ? '2606:4700:3032::6815:292b' : q.type === 5 ? 'api.permahub.click.' : `permahub-manifest=${record.manifest_tx_id ?? `bucket:${record.owner}/${record.repo}/${record.branch}`}` : null;
  const answer = Boolean(record && q.qclass === 1 && [1, 28, 5, 16].includes(q.type));
  const status = record ? 0 : 3;
  if (!wire) return Response.json({ Status: status, TC: false, RD: true, RA: false, AD: false, CD: false, Question: [{ name: q.name.replace(/\.$/, '') + '.', type: q.type }], ...(answer ? { Answer: [{ name: q.name.replace(/\.$/, '') + '.', type: q.type, TTL: ttl, data: q.type === 16 ? `"${value}"` : value }] } : {}) }, { headers: { 'Content-Type': 'application/dns-json', 'Cache-Control': `public, max-age=${record ? ttl : 30}` } });
  const name = dnsName(q.name), question = new Uint8Array(name.length + 4); question.set(name); const qv = new DataView(question.buffer); qv.setUint16(name.length, q.type); qv.setUint16(name.length + 2, q.qclass);
  let rdata: Uint8Array = new Uint8Array();
  if (answer) {
    if (q.type === 1) rdata = Uint8Array.of(192, 0, 2, 1);
    else if (q.type === 28) rdata = Uint8Array.of(0x26,0x06,0x47,0x00,0x30,0x32,0,0,0,0,0,0,0x68,0x15,0x29,0x2b);
    else if (q.type === 5) rdata = dnsName(value!);
    else { const text = enc.encode(value!); requireValue(text.length <= 255, 'DNS TXT record too long'); rdata = Uint8Array.from([text.length, ...text]); }
  }
  const out = new Uint8Array(12 + question.length + (answer ? 12 + rdata.length : 0)), view = new DataView(out.buffer);
  view.setUint16(0, q.id); view.setUint16(2, 0x8400 | (q.flags & 0x100) | status); view.setUint16(4, 1); view.setUint16(6, answer ? 1 : 0); out.set(question, 12);
  if (answer) { const p = 12 + question.length; view.setUint16(p, 0xc00c); view.setUint16(p + 2, q.type); view.setUint16(p + 4, 1); view.setUint32(p + 6, ttl); view.setUint16(p + 10, rdata.length); out.set(rdata, p + 12); }
  return new Response(out, { headers: { 'Content-Type': 'application/dns-message', 'Cache-Control': `public, max-age=${record ? ttl : 30}` } });
}
