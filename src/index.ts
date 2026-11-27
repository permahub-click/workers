import { Hono } from 'hono';
import { cors } from 'hono/cors';
import { bodyLimit } from 'hono/body-limit';
import { OWNER_RE, NAME_RE, SHA1_RE, base64url, parseTree, decoder, normalizeDomain, type Envelope } from '@permahub/shared';
import { catalog, repoStub, rpc, object, pathManifest, storedContent, repoAsset, verifyObject, HttpError, requireValue, type Env } from './core';
import { dnsQuery, domainLabel, resolveCloudDomain } from './dns';
export { RepoCoordinator, ObjectCoordinator } from './coordinators';
const app = new Hono<{ Bindings: Env }>();
export async function rewriteGatewayHtml(content: Uint8Array, fqdn: string): Promise<Uint8Array> {
  const prefix = `/api/v1/flashns/resolve/${fqdn}/`;
  const rewritten = new HTMLRewriter()
    .on('head', { element(head) { head.prepend(`<base href="${prefix}">`, { html: true }); } })
    .on('[href], [src]', { element(element) {
      for (const attribute of ['href', 'src']) {
        const value = element.getAttribute(attribute);
        if (value?.startsWith('/') && !value.startsWith('//')) element.setAttribute(attribute, prefix + value.slice(1));
      }
    } })
    .transform(new Response(content, { headers: { 'Content-Type': 'text/html; charset=utf-8' } }));
  return new Uint8Array(await rewritten.arrayBuffer());
}
app.use('*', cors({ origin: '*', allowMethods: ['GET', 'HEAD', 'POST', 'OPTIONS'], allowHeaders: ['Content-Type'], maxAge: 86400 }));
app.use('*', bodyLimit({ maxSize: 1_000_000, onError: c => c.json({ error: 'Request body exceeds 1 MB' }, 413) }));
app.onError((e, c) => { if (!(e instanceof HttpError)) console.error(e); return c.json({ error: e instanceof HttpError || e instanceof SyntaxError ? e.message : 'Internal server error' }, (e instanceof HttpError ? e.status : e instanceof SyntaxError ? 400 : 500) as 400); });
app.use('*', async (c, next) => {
  const url = new URL(c.req.url);
  const forwardedHost = url.hostname === 'api.permahub.click' ? c.req.header('X-Permahub-Host') : undefined;
  const gateway = forwardedHost === undefined ? /^\/api\/v1\/flashns\/resolve\/([^/]+)(\/.*)?$/.exec(url.pathname) : null;
  let label: string | null;
  if (forwardedHost !== undefined) {
    try { label = normalizeDomain(forwardedHost.trim()); } catch { throw new HttpError(400, 'Invalid X-Permahub-Host domain'); }
  } else {
    label = domainLabel(gateway ? decodeURIComponent(gateway[1]!) : c.req.header('Host')?.split(':')[0] ?? url.hostname);
  }
  const rootHost = label === 'permahub.click' || label === 'www.permahub.click';
  if (!label || (forwardedHost === undefined && !gateway && label === 'api.permahub.click')) return next();
  let domain = await resolveCloudDomain(c.env, label);
  if (!domain && label === 'www.permahub.click') {
    label = 'permahub.click';
    domain = await resolveCloudDomain(c.env, label);
  }
  if (!domain && forwardedHost === undefined && !gateway && (rootHost || !label.endsWith('.permahub.click'))) return next();
  if (domain && domain.expires_at !== null && domain.expires_at <= Math.floor(Date.now() / 1000)) {
    const headers = { 'Cache-Control': 'no-store' };
    if (c.req.header('Accept')?.includes('text/html')) return c.html('<!doctype html><html lang="en"><head><meta charset="utf-8"><title>410 Gone</title></head><body><main><h1>410 Gone</h1><p>FlashNS Domain Expired</p></main></body></html>', 410, headers);
    return c.json({ error: '410 Gone - FlashNS Domain Expired' }, 410, headers);
  }
  requireValue(domain, 'Domain not found', 404);
  requireValue(['GET', 'HEAD'].includes(c.req.method), 'Static hosting only accepts GET and HEAD', 405);
  if (gateway && !gateway[2]) return c.redirect(`${url.pathname}/${url.search}`, 302);
  let path: string;
  try { path = decodeURIComponent(gateway ? gateway[2]! : url.pathname).replace(/^\//, ''); } catch { throw new HttpError(400, 'Invalid URL encoding'); }
  requireValue(!/[\x00-\x1f\\]/.test(path) && !path.split('/').some(p => p === '..' || p === '.'), 'Invalid asset path');
  if (!path || path.endsWith('/')) path += 'index.html';
  let id: string, chunked: boolean, data: Uint8Array | undefined;
  if (domain.manifest_tx_id) {
    const m = await pathManifest(domain.manifest_tx_id);
    const item = Object.hasOwn(m.paths, path) ? m.paths[path]! : m.paths[m.index.path]!;
    if (!Object.hasOwn(m.paths, path)) path = m.index.path;
    id = item.id; chunked = item.chunked;
  } else {
    const mapping = await repoAsset(c.env, domain.owner, domain.repo!, domain.branch!, path) ?? await repoAsset(c.env, domain.owner, domain.repo!, domain.branch!, 'index.html');
    requireValue(mapping, 'Repository preview has no index.html or matching asset', 404);
    id = mapping.tx_id; chunked = mapping.chunked; data = await verifyObject(mapping, c.env);
  }
  const cacheURL = new URL(c.req.url); cacheURL.pathname = `/__immutable/${gateway ? `gateway-html-v1/${label}/` : ''}${id}/${encodeURIComponent(path)}`; cacheURL.search = '';
  const cacheKey = new Request(cacheURL, { method: 'GET' });
  const cache = caches.default, hit = await cache.match(cacheKey);
  if (hit) return c.req.method === 'HEAD' ? new Response(null, hit) : hit;
  const rawContent = data ?? await storedContent(id, chunked, c.env);
  const ext = path.split('.').pop()?.toLowerCase() ?? '';
  const content = gateway && ext === 'html' ? await rewriteGatewayHtml(rawContent, label) : rawContent;
  const types: Record<string, string> = { html: 'text/html; charset=utf-8', css: 'text/css; charset=utf-8', js: 'text/javascript; charset=utf-8', mjs: 'text/javascript; charset=utf-8', json: 'application/json', txt: 'text/plain; charset=utf-8', svg: 'image/svg+xml', png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', webp: 'image/webp', ico: 'image/x-icon', woff: 'font/woff', woff2: 'font/woff2', wasm: 'application/wasm', pdf: 'application/pdf', xml: 'application/xml', avif: 'image/avif', mp4: 'video/mp4' };
  const response = new Response(content, { headers: { 'Content-Type': types[ext] ?? 'application/octet-stream', 'Content-Length': String(content.length), 'Cache-Control': 'public, max-age=0, s-maxage=31536000', ETag: `"${id}"`, 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'strict-origin-when-cross-origin' } });
  if (gateway) response.headers.set('Content-Security-Policy', "sandbox allow-scripts; worker-src 'none'");
  c.executionCtx.waitUntil(cache.put(cacheKey, response.clone()));
  if (c.req.header('If-None-Match') === `"${id}"`) return new Response(null, { status: 304, headers: response.headers });
  return c.req.method === 'HEAD' ? new Response(null, response) : response;
});
function owner(value: string): string { requireValue(OWNER_RE.test(value), 'Invalid owner identity'); return value; }
function repo(value: string): string { requireValue(NAME_RE.test(value), 'Invalid repository name'); return value; }
app.get('/', c => c.json({ service: 'Permahub', version: 1 }));
app.get('/api/v1/bucket/:owner/repos', async c => c.json(await rpc(catalog(c.env), '/repos', { owner: owner(c.req.param('owner')) })));
app.get('/api/v1/bucket/:owner/:repo/refs', async c => {
  const o = owner(c.req.param('owner')), r = repo(c.req.param('repo')), key = `refs:${o}/${r}`;
  let refs = await c.env.PERMAHUB_KV.get(key, 'json');
  if (!refs) { refs = await rpc(repoStub(c.env, o, r), '/refs'); c.executionCtx.waitUntil(c.env.PERMAHUB_KV.put(key, JSON.stringify(refs))); }
  return c.json(refs);
});
app.post('/api/v1/bucket/:owner/:repo/refs', async c => {
  const o = owner(c.req.param('owner')), r = repo(c.req.param('repo')), e = await c.req.json<Envelope>();
  requireValue(e.owner === o && e.target === `/api/v1/bucket/${o}/${r}/refs`, 'Envelope owner or target mismatch', 403);
  await rpc(catalog(c.env), '/authorize', e);
  return c.json(await rpc(repoStub(c.env, o, r), '/update', { owner: o, repo: r, payload: e.payload }));
});
app.post('/api/v1/bucket/objects/lookup', async c => c.json(await rpc(catalog(c.env), '/lookup', await c.req.json())));
app.post('/api/v1/bucket/objects/register', async c => c.json(await rpc(catalog(c.env), '/register', await c.req.json())));
app.get('/api/v1/bucket/objects/:sha', async c => {
  const sha = c.req.param('sha'); requireValue(SHA1_RE.test(sha), 'Invalid Git object ID');
  const result = await object(c.env, sha);
  if (c.req.query('format') === 'json') {
    const type = result.mapping.object_type;
    return c.json({ git_sha1: sha, type, size: result.data.length, ...(type === 'tree' ? { entries: parseTree(result.data) } : type === 'commit' || type === 'tag' ? { text: decoder.decode(result.data) } : { base64: base64url(result.data) }) }, 200, { 'Cache-Control': 'public, max-age=31536000, immutable' });
  }
  return new Response(result.data, { headers: { 'Content-Type': 'application/octet-stream', 'X-Git-Object-Type': result.mapping.object_type, 'Cache-Control': 'public, max-age=31536000, immutable' } });
});
app.get('/api/v1/deploy/:owner', async c => c.json(await rpc(catalog(c.env), '/deployments', { owner: owner(c.req.param('owner')) })));
app.get('/api/v1/deploy/:owner/:project', async c => c.json(await rpc(catalog(c.env), '/deployments', { owner: owner(c.req.param('owner')), project: repo(c.req.param('project')) })));
app.post('/api/v1/deploy', async c => c.json(await rpc(catalog(c.env), '/deploy', await c.req.json())));
app.get('/api/v1/flashns/:owner', async c => c.json(await rpc(catalog(c.env), '/domains', { owner: owner(c.req.param('owner')) })));
app.post('/api/v1/flashns', async c => c.json(await rpc(catalog(c.env), '/flashns', await c.req.json())));
app.on(['GET', 'POST'], '/dns-query', c => dnsQuery(c.req.raw, c.env));
app.notFound(c => c.json({ error: 'Not found' }, 404));
export default app;
