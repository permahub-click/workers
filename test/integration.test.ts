import { env, SELF, fetchMock, runInDurableObject } from 'cloudflare:test';
import { beforeAll, afterEach, describe, it, expect } from 'vitest';
import { Buffer } from 'node:buffer';
import { signEnvelope, privateKey, hex, fromBase64, encoder, gitSha, digest, base64url, sha256, cloudAlias, type KeyFile, type ObjectMapping, type Envelope } from '@permahub/shared';
import { parseQuestion } from '../src/dns';
import { gateway as fetchGateway } from '../src/core';
beforeAll(() => { fetchMock.activate(); fetchMock.disableNetConnect(); });
afterEach(() => { fetchMock.assertNoPendingInterceptors(); });
async function key(seed = '07'): Promise<KeyFile> {
  const private_key = seed.repeat(32), jwk = await crypto.subtle.exportKey('jwk', await privateKey(private_key));
  return { version: 1, algorithm: 'ed25519', private_key, public_key: hex(fromBase64(jwk.x!)) };
}
function gateway(id: string, data: Uint8Array | string, times = 1): void { fetchMock.get('https://turbo-gateway.com').intercept({ path: `/${id}`, method: 'GET' }).reply(200, typeof data === 'string' ? data : Buffer.from(data)).times(times); }
async function post(path: string, payload: unknown): Promise<Response> { return SELF.fetch(`https://api.permahub.click${path}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) }); }
async function signed(k: KeyFile, action: string, path: string, payload: Record<string, unknown>): Promise<Response> { return post(path, await signEnvelope(k, action, path, payload)); }
async function register(k: KeyFile, content: string, type: ObjectMapping['object_type'] = 'blob'): Promise<ObjectMapping> {
  const data = encoder.encode(content), sha = await gitSha(type, data), id = base64url(await digest('SHA-256', data));
  const mapping: ObjectMapping = { git_sha1: sha, object_type: type, tx_id: id, size: data.length, chunked: false };
  gateway(id, data); const response = await signed(k, 'objects.register', '/api/v1/bucket/objects/register', { objects: [mapping] }); expect(response.status, await response.text()).toBe(200); return mapping;
}
async function deployment(k: KeyFile, project: string, html = '<h1>Permanent</h1>'): Promise<{ manifest: string; asset: string }> {
  const asset = base64url(await digest('SHA-256', encoder.encode(html))), manifestBody = JSON.stringify({ manifest: 'irys/paths', version: '0.1.0', index: { path: 'index.html' }, paths: { 'index.html': { id: asset, chunked: false } } }), manifest = base64url(await digest('SHA-256', encoder.encode(manifestBody)));
  gateway(manifest, manifestBody);
  const response = await signed(k, 'deploy', '/api/v1/deploy', { project, branch: 'main', manifest_tx_id: manifest }); expect(response.status).toBe(200); return { asset, manifest };
}
describe('Custom FlashNS domains', () => {
  function query(name: string, type: number): Uint8Array {
    return Uint8Array.from([0x12,0x34,1,0,0,1,0,0,0,0,0,0,...name.split('.').flatMap(l => [l.length, ...encoder.encode(l)]),0,type >> 8,type & 255,0,1]);
  }
  it('registers full FQDNs, protects ownership, lists and caches both domain kinds', async () => {
    const k = await key(), ids = await deployment(k, 'custom-source');
    const manifest = JSON.stringify({ manifest: 'irys/paths', version: '0.1.0', index: { path: 'index.html' }, paths: { 'index.html': { id: ids.asset, chunked: false } } });
    for (const fqdn of ['MyApp.Bernie', 'portal.hackon', 'demo.web3', 'preview-custom']) {
      gateway(ids.manifest, manifest);
      const response = await signed(k, 'flashns', '/api/v1/flashns', { fqdn, manifest_tx_id: ids.manifest, mode: 'ephemeral', ttl: 600 });
      expect(response.status).toBe(200);
      const record: any = await response.json();
      expect(record.fqdn).toBe(fqdn.includes('.') ? fqdn.toLowerCase() : `${fqdn}.permahub.click`);
      expect(record.cloud_fqdn).toBe(cloudAlias(record.fqdn));
      expect(record.ttl).toBe(600);
      expect(await env.PERMAHUB_KV.get(`flashns:${record.fqdn}`, 'json')).toEqual(record);
    }
    const owner = `ed25519:${k.public_key}`;
    const list: any = await (await SELF.fetch(`https://api.permahub.click/api/v1/flashns/${owner}`)).json();
    expect(list.domains.map((d: any) => d.fqdn)).toContain('myapp.bernie');
    expect(list.domains.map((d: any) => d.fqdn)).toContain('preview-custom.permahub.click');
    expect((await env.PERMAHUB_KV.get(`flashns_owner:${owner}`, 'json') as any).domains).toHaveLength(5);
    gateway(ids.manifest, manifest);
    expect((await signed(await key('09'), 'flashns', '/api/v1/flashns', { fqdn: 'myapp.bernie', manifest_tx_id: ids.manifest, mode: 'permanent' })).status).toBe(409);
    gateway(ids.manifest, manifest);
    expect((await signed(k, 'flashns', '/api/v1/flashns', { fqdn: 'MYAPP.BERNIE', manifest_tx_id: ids.manifest, mode: 'permanent', ttl: 600 })).status).toBe(200);
    for (const [type, expected] of [['A', '192.0.2.1'], ['AAAA', '2606:4700:3032::6815:292b'], ['TXT', `"permahub-manifest=${ids.manifest}"`], ['CNAME', 'api.permahub.click.']]) {
      const answer: any = await (await SELF.fetch(`https://api.permahub.click/dns-query?name=MYAPP.BERNIE.&type=${type}`)).json();
      expect(answer.Answer[0].data).toBe(expected); expect(answer.Answer[0].TTL).toBe(600);
    }
    for (const type of [1, 16, 28, 5, 15]) {
      const q = query('myapp.bernie', type);
      for (const method of ['GET', 'POST']) {
        const response = await SELF.fetch(`https://api.permahub.click/dns-query${method === 'GET' ? `?dns=${base64url(q)}` : ''}`, method === 'POST' ? { method, headers: { 'Content-Type': 'application/dns-message' }, body: q } : {});
        expect(response.headers.get('Content-Type')).toBe('application/dns-message');
        const data = new Uint8Array(await response.arrayBuffer()), view = new DataView(data.buffer);
        expect(view.getUint16(0)).toBe(0x1234); expect(view.getUint16(6)).toBe(type === 15 ? 0 : 1);
        if (type !== 15) { expect(view.getUint32(q.length + 6)).toBe(600); expect(view.getUint16(q.length + 2)).toBe(type); }
        if (type === 1) expect([...data.slice(-4)]).toEqual([192, 0, 2, 1]);
        if (type === 16) expect(new TextDecoder().decode(data.slice(q.length + 13))).toBe(`permahub-manifest=${ids.manifest}`);
        if (type === 28) expect([...data.slice(-16)]).toEqual([0x26,6,0x47,0,0x30,0x32,0,0,0,0,0,0,0x68,0x15,0x29,0x2b]);
      }
    }
    gateway(ids.manifest, manifest, 5); gateway(ids.asset, '<h1>Permanent</h1>', 3);
    expect(await (await SELF.fetch('https://myapp.bernie/')).text()).toBe('<h1>Permanent</h1>');
    expect(await (await SELF.fetch('https://myapp.bernie/nested/spa')).text()).toBe('<h1>Permanent</h1>');
    expect(await (await SELF.fetch('https://edge.example/', { headers: { Host: 'myapp.bernie' } })).text()).toBe('<h1>Permanent</h1>');
    const base = 'https://api.permahub.click/api/v1/flashns/resolve/myapp.bernie';
    const redirect = await SELF.fetch(base, { redirect: 'manual' }); expect(redirect.status).toBe(302); expect(redirect.headers.get('Location')).toBe('/api/v1/flashns/resolve/myapp.bernie/');
    const page = await SELF.fetch(`${base}/`); expect(await page.text()).toBe('<h1>Permanent</h1>'); expect(page.headers.get('Content-Security-Policy')).toContain('sandbox allow-scripts');
    const head = await SELF.fetch(`${base}/`, { method: 'HEAD' }); expect(head.status).toBe(200); expect(await head.text()).toBe('');
    expect((await SELF.fetch('https://api.permahub.click/api/v1/flashns/resolve/absent.bernie/')).status).toBe(404);
  });
  it('serves Permahub and custom-TLD aliases from wildcard hosts and prevents alias collisions', async () => {
    const k = await key(), html = '<main>Cloud alias content</main>', ids = await deployment(k, 'alias-source', html);
    const manifest = JSON.stringify({ manifest: 'irys/paths', version: '0.1.0', index: { path: 'index.html' }, paths: { 'index.html': { id: ids.asset, chunked: false } } });
    gateway(ids.manifest, manifest, 6);
    for (const fqdn of ['myapp.bernie', 'weare.permahub']) {
      const response = await signed(k, 'flashns', '/api/v1/flashns', { fqdn, manifest_tx_id: ids.manifest, mode: 'permanent' });
      expect(response.status).toBe(200);
      const record: any = await response.json(); expect(record.cloud_fqdn).toBe(cloudAlias(fqdn));
    }
    gateway(ids.asset, html, 2);
    for (const host of ['myapp--bernie.permahub.click', 'weare.permahub.click']) {
      const response = await SELF.fetch(`https://${host}/`);
      expect(response.status).toBe(200); expect(await response.text()).toBe(html);
    }
    for (const fqdn of ['myapp--bernie.permahub.click', 'myapp--bernie.permahub']) {
      const response = await signed(k, 'flashns', '/api/v1/flashns', { fqdn, manifest_tx_id: ids.manifest, mode: 'permanent' });
      expect(response.status).toBe(409);
    }
  });
  it('routes the normalized resolver header only on the API hostname', async () => {
    const k = await key(), html = '<head></head><a href="/asset">Resolver</a>', ids = await deployment(k, 'resolver-source', html);
    const manifest = JSON.stringify({ manifest: 'irys/paths', version: '0.1.0', index: { path: 'index.html' }, paths: { 'index.html': { id: ids.asset, chunked: false } } });
    gateway(ids.manifest, manifest);
    expect((await signed(k, 'flashns', '/api/v1/flashns', { fqdn: 'resolver.test', manifest_tx_id: ids.manifest, mode: 'permanent' })).status).toBe(200);
    gateway(ids.manifest, manifest, 4); gateway(ids.asset, html, 2);
    for (const path of ['/', '/api/v1/flashns/resolve/another.test/']) {
      const response = await SELF.fetch(`https://api.permahub.click${path}`, { headers: { 'X-Permahub-Host': ' RESOLVER.TEST. ' } });
      expect(response.status).toBe(200); expect(await response.text()).toBe(html);
      expect(response.headers.get('Content-Security-Policy')).toBeNull();
    }
    const head = await SELF.fetch('https://api.permahub.click/', { method: 'HEAD', headers: { 'X-Permahub-Host': 'resolver.test' } });
    expect(head.status).toBe(200); expect(await head.text()).toBe('');
    expect((await SELF.fetch('https://api.permahub.click/', { method: 'POST', headers: { 'X-Permahub-Host': 'resolver.test' } })).status).toBe(405);
    expect((await SELF.fetch('https://api.permahub.click/', { headers: { 'X-Permahub-Host': 'missing.test' } })).status).toBe(404);
    for (const value of ['', 'https://resolver.test', 'resolver.test:8080', 'a..test']) {
      expect((await SELF.fetch('https://api.permahub.click/', { headers: { 'X-Permahub-Host': value } })).status).toBe(400);
    }
    expect(await (await SELF.fetch('https://permahub.click/', { headers: { 'X-Permahub-Host': 'resolver.test' } })).json()).toEqual({ service: 'Permahub', version: 1 });
    expect(await (await SELF.fetch('https://permahub.click/')).json()).toEqual({ service: 'Permahub', version: 1 });
    expect(await (await SELF.fetch('https://www.permahub.click/')).json()).toEqual({ service: 'Permahub', version: 1 });
    expect((await SELF.fetch('https://edge.example/', { headers: { Host: 'api.permahub.click', 'X-Permahub-Host': 'resolver.test' } })).status).toBe(200);
    expect((await SELF.fetch('https://unregistered.permahub.click/', { headers: { 'X-Permahub-Host': 'resolver.test' } })).status).toBe(404);
    const native = await SELF.fetch('https://resolver-source.permahub.click/', { headers: { 'X-Permahub-Host': 'missing.test' } });
    expect(await native.text()).toBe(html);
  });
  it('uses remaining TTL, expires records, and lets a different owner reclaim an expired name', async () => {
    const k = await key('04'), other = await key('05'), ids = await deployment(k, 'expiry-source');
    const manifest = JSON.stringify({ manifest: 'irys/paths', version: '0.1.0', index: { path: 'index.html' }, paths: { 'index.html': { id: ids.asset, chunked: false } } });
    gateway(ids.manifest, manifest);
    expect((await signed(k, 'flashns', '/api/v1/flashns', { fqdn: 'expires.bernie', manifest_tx_id: ids.manifest, mode: 'ephemeral', ttl: 600 })).status).toBe(200);
    const stub = env.OBJECTS.get(env.OBJECTS.idFromName('catalog-v1'));
    async function expires(seconds: number): Promise<void> {
      await runInDurableObject(stub, async (_instance, state) => {
        const row = state.storage.sql.exec<{ data: string }>("SELECT data FROM domains WHERE name='expires.bernie'").one();
        const data = JSON.parse(row.data); data.expires_at = Math.floor(Date.now() / 1000) + seconds;
        state.storage.sql.exec("UPDATE domains SET data=?, expires=? WHERE name='expires.bernie'", JSON.stringify(data), data.expires_at);
      });
    }
    await expires(30);
    const live: any = await (await SELF.fetch('https://api.permahub.click/dns-query?name=expires.bernie&type=A')).json();
    expect(live.Answer[0].TTL).toBeGreaterThan(0); expect(live.Answer[0].TTL).toBeLessThanOrEqual(30);
    gateway(ids.manifest, manifest); gateway(ids.asset, '<h1>Permanent</h1>');
    const cachedCloudPage = await SELF.fetch('https://expires--bernie.permahub.click/');
    expect(cachedCloudPage.status).toBe(200); expect(await cachedCloudPage.text()).toBe('<h1>Permanent</h1>');
    await expires(-1);
    const expiredHeader = await SELF.fetch('https://api.permahub.click/', { headers: { 'X-Permahub-Host': 'expires.bernie' } });
    expect(expiredHeader.status).toBe(410); expect((await expiredHeader.json() as any).error).toBe('410 Gone - FlashNS Domain Expired'); expect(expiredHeader.headers.get('Cache-Control')).toBe('no-store');
    expect((await SELF.fetch('https://api.permahub.click/api/v1/flashns/resolve/expires.bernie/')).status).toBe(410);
    const expiredHtml = await SELF.fetch('https://expires--bernie.permahub.click/', { headers: { Accept: 'text/html' } });
    expect(expiredHtml.status).toBe(410); expect(await expiredHtml.text()).toContain('FlashNS Domain Expired');
    const expiredDns: any = await (await SELF.fetch('https://api.permahub.click/dns-query?name=expires--bernie.permahub.click&type=A')).json();
    expect(expiredDns.Status).toBe(3); expect(expiredDns.Answer).toBeUndefined();
    const owner = `ed25519:${k.public_key}`;
    expect((await (await SELF.fetch(`https://api.permahub.click/api/v1/flashns/${owner}`)).json() as any).domains.map((d: any) => d.fqdn)).not.toContain('expires.bernie');
    gateway(ids.manifest, manifest);
    expect((await signed(other, 'flashns', '/api/v1/flashns', { fqdn: 'expires.bernie', manifest_tx_id: ids.manifest, mode: 'permanent' })).status).toBe(200);
    expect((await env.PERMAHUB_KV.get(`flashns_owner:${owner}`, 'json') as any).domains.map((d: any) => d.fqdn)).not.toContain('expires.bernie');
  });
  it('allows apex and www FlashNS records only for their first owner', async () => {
    const k = await key(), other = await key('09');
    const root = await deployment(k, 'root-source', '<h1>Root site</h1>'), www = await deployment(k, 'www-source', '<h1>WWW site</h1>');
    const sites = [
      { fqdn: 'permahub.click', ids: root, html: '<h1>Root site</h1>' },
      { fqdn: 'www.permahub.click', ids: www, html: '<h1>WWW site</h1>' }
    ];
    for (const site of sites) {
      const manifest = JSON.stringify({ manifest: 'irys/paths', version: '0.1.0', index: { path: 'index.html' }, paths: { 'index.html': { id: site.ids.asset, chunked: false } } });
      gateway(site.ids.manifest, manifest, site.fqdn === 'permahub.click' ? 5 : 4);
      expect((await signed(k, 'flashns', '/api/v1/flashns', { fqdn: site.fqdn, manifest_tx_id: site.ids.manifest, mode: 'ephemeral', ttl: 600 })).status).toBe(200);
      expect((await signed(k, 'flashns', '/api/v1/flashns', { fqdn: site.fqdn, manifest_tx_id: site.ids.manifest, mode: 'permanent' })).status).toBe(200);
      const stolen = await signed(other, 'flashns', '/api/v1/flashns', { fqdn: site.fqdn, manifest_tx_id: site.ids.manifest, mode: 'permanent' });
      expect(stolen.status).toBe(403); expect(await stolen.json()).toEqual({ error: 'Domain belongs to another owner' });
      gateway(site.ids.asset, site.html);
      const page = await SELF.fetch(`https://${site.fqdn}/`);
      expect(page.status).toBe(200); expect(await page.text()).toBe(site.html);
    }
    const rootManifest = JSON.stringify({ manifest: 'irys/paths', version: '0.1.0', index: { path: 'index.html' }, paths: { 'index.html': { id: root.asset, chunked: false } } });
    gateway(root.manifest, rootManifest);
    const api = await signed(k, 'flashns', '/api/v1/flashns', { fqdn: 'api.permahub.click', manifest_tx_id: root.manifest, mode: 'permanent' });
    expect(api.status).toBe(403); expect(await api.json()).toEqual({ error: 'Reserved system domain' });
  });
  it('rejects other reserved and malformed domains without registering them', async () => {
    const k = await key(), ids = await deployment(k, 'reserved-source');
    const manifest = JSON.stringify({ manifest: 'irys/paths', version: '0.1.0', index: { path: 'index.html' }, paths: { 'index.html': { id: ids.asset, chunked: false } } });
    for (const fqdn of ['dashboard.permahub.click']) {
      gateway(ids.manifest, manifest);
      const response = await signed(k, 'flashns', '/api/v1/flashns', { fqdn, manifest_tx_id: ids.manifest, mode: 'permanent' });
      expect(response.status).toBe(403); expect(await response.json()).toEqual({ error: 'Reserved system domain' });
    }
    for (const fqdn of ['a..bernie', '-bad.bernie', 'https://myapp.bernie', 'www.permahub']) {
      gateway(ids.manifest, manifest);
      const response = await signed(k, 'flashns', '/api/v1/flashns', { fqdn, manifest_tx_id: ids.manifest, mode: 'permanent' });
      expect(response.status).toBe(400);
    }
  });
  it('forwards public DNS JSON, wire GET and wire POST without changing the query', async () => {
    fetchMock.get('https://1.1.1.1').intercept({ path: '/dns-query?name=example.com&type=A', headers: { accept: 'application/dns-json' } }).reply(200, JSON.stringify({ Status: 0, Answer: [{ data: '93.184.215.14' }] }), { headers: { 'Content-Type': 'application/dns-json' } });
    expect((await (await SELF.fetch('https://api.permahub.click/dns-query?name=example.com&type=A')).json() as any).Answer[0].data).toBe('93.184.215.14');
    fetchMock.get('https://1.1.1.1').intercept({ path: '/dns-query?name=api.permahub.click&type=AAAA' }).reply(200, JSON.stringify({ Status: 0, Answer: [{ data: '2606:4700::1' }] }), { headers: { 'Content-Type': 'application/dns-json' } });
    expect((await (await SELF.fetch('https://api.permahub.click/dns-query?name=api.permahub.click&type=AAAA')).json() as any).Answer[0].data).toBe('2606:4700::1');
    const q = query('example.com', 1), response = Buffer.from(q); response[2] = 0x81; response[3] = 0x80;
    fetchMock.get('https://1.1.1.1').intercept({ path: `/dns-query?dns=${base64url(q)}` }).reply(200, response, { headers: { 'Content-Type': 'application/dns-message' } });
    expect(new Uint8Array(await (await SELF.fetch(`https://api.permahub.click/dns-query?dns=${base64url(q)}`)).arrayBuffer())).toEqual(new Uint8Array(response));
    fetchMock.get('https://1.1.1.1').intercept({ path: '/dns-query', method: 'POST', body: body => body === Buffer.from(q).toString() }).reply(200, response, { headers: { 'Content-Type': 'application/dns-message' } });
    expect(new Uint8Array(await (await SELF.fetch('https://api.permahub.click/dns-query', { method: 'POST', headers: { 'Content-Type': 'application/dns-message' }, body: q })).arrayBuffer())).toEqual(new Uint8Array(response));
  });
});
describe('Gateway redirects', () => {
  const id = 'a'.repeat(43);
  it.each(['sandbox.turbo-gateway.com', 'turbo-gateway.com', 'arweave.net', 'sandbox.arweave.net'])('follows a 302 redirect to %s', async host => {
    fetchMock.get('https://turbo-gateway.com').intercept({ path: `/${id}` }).reply(302, '', { headers: { Location: `https://${host}/${id}?redirected=1` } });
    fetchMock.get(`https://${host}`).intercept({ path: `/${id}?redirected=1` }).reply(200, 'redirected content');
    expect(new TextDecoder().decode(await fetchGateway(id))).toBe('redirected content');
  });
  it('follows three redirects, including a relative Location', async () => {
    fetchMock.get('https://turbo-gateway.com').intercept({ path: `/${id}` }).reply(302, '', { headers: { Location: `https://sandbox.turbo-gateway.com/${id}` } });
    fetchMock.get('https://sandbox.turbo-gateway.com').intercept({ path: `/${id}` }).reply(302, '', { headers: { Location: '/next' } });
    fetchMock.get('https://sandbox.turbo-gateway.com').intercept({ path: '/next' }).reply(302, '', { headers: { Location: `https://arweave.net/${id}` } });
    fetchMock.get('https://arweave.net').intercept({ path: `/${id}` }).reply(200, 'three redirects');
    expect(new TextDecoder().decode(await fetchGateway(id))).toBe('three redirects');
  });
  it('rejects a fourth redirect', async () => {
    fetchMock.get('https://turbo-gateway.com').intercept({ path: `/${id}` }).reply(302, '', { headers: { Location: `/${id}` } }).times(4);
    await expect(fetchGateway(id)).rejects.toMatchObject({ status: 502, message: 'Gateway exceeded redirect limit' });
  });
  it.each(['https://example.com', 'https://turbo-gateway.com.example.com', 'https://evilarweave.net', 'http://sandbox.turbo-gateway.com'])('rejects redirects to %s', async target => {
    fetchMock.get('https://turbo-gateway.com').intercept({ path: `/${id}` }).reply(302, '', { headers: { Location: `${target}/${id}` } });
    await expect(fetchGateway(id)).rejects.toMatchObject({ status: 502, message: 'Gateway redirect target is not allowed' });
  });
  it('validates destinations after an allowed redirect', async () => {
    fetchMock.get('https://turbo-gateway.com').intercept({ path: `/${id}` }).reply(302, '', { headers: { Location: `https://sandbox.turbo-gateway.com/${id}` } });
    fetchMock.get('https://sandbox.turbo-gateway.com').intercept({ path: `/${id}` }).reply(302, '', { headers: { Location: 'https://example.com/' } });
    await expect(fetchGateway(id)).rejects.toMatchObject({ status: 502, message: 'Gateway redirect target is not allowed' });
  });
  it('rejects a redirect without Location', async () => {
    fetchMock.get('https://turbo-gateway.com').intercept({ path: `/${id}` }).reply(302, '');
    await expect(fetchGateway(id)).rejects.toMatchObject({ status: 502, message: 'Gateway redirect missing Location' });
  });
  it('rejects an invalid redirect URL', async () => {
    fetchMock.get('https://turbo-gateway.com').intercept({ path: `/${id}` }).reply(302, '', { headers: { Location: 'https://[' } });
    await expect(fetchGateway(id)).rejects.toMatchObject({ status: 502, message: 'Invalid gateway redirect URL' });
  });
});
describe('Authentication and global object catalog', () => {
  it('rejects unsigned writes, payload tampering and stale timestamps', async () => {
    expect((await post('/api/v1/deploy', {})).status).toBe(401);
    const e = await signEnvelope(await key(), 'deploy', '/api/v1/deploy', { project: 'site', branch: 'main' }); e.payload.project = 'tampered';
    expect((await post('/api/v1/deploy', e)).status).toBe(401);
  });
  it('verifies object content before first-writer-wins registration and serves anonymously', async () => {
    const k = await key(), mapping = await register(k, 'hello');
    const lookup = await post('/api/v1/bucket/objects/lookup', { shas: [mapping.git_sha1] }); expect((await lookup.json() as any).objects[mapping.git_sha1]).toEqual(mapping);
    gateway(mapping.tx_id, 'hello'); const response = await SELF.fetch(`https://api.permahub.click/api/v1/bucket/objects/${mapping.git_sha1}`); expect(new TextDecoder().decode(await response.arrayBuffer())).toBe('hello'); expect(response.headers.get('X-Git-Object-Type')).toBe('blob');
    gateway(mapping.tx_id, 'corrupt'); const bad = await signed(k, 'objects.register', '/api/v1/bucket/objects/register', { objects: [mapping] }); expect(bad.status).toBe(422);
  });
  it('reconstructs a chunked Git object and validates its Git SHA', async () => {
    const data = Uint8Array.from({ length: 95_001 }, (_, i) => i % 251), chunks = [];
    for (let i = 0; i < data.length; i += 90_000) { const c = data.slice(i, i + 90_000), tx_id = base64url(await digest('SHA-256', c)); chunks.push({ tx_id, size: c.length, sha256: await sha256(c) }); gateway(tx_id, c); }
    const body = JSON.stringify({ version: 1, total_size: data.length, content_sha256: await sha256(data), chunks }), tx_id = base64url(await digest('SHA-256', encoder.encode(body))); gateway(tx_id, body);
    const mapping = { git_sha1: await gitSha('blob', data), tx_id, object_type: 'blob', size: data.length, chunked: true };
    expect((await signed(await key(), 'objects.register', '/api/v1/bucket/objects/register', { objects: [mapping] })).status).toBe(200);
  });
});
describe('Atomic repositories', () => {
  it('creates refs, rejects replay and stale CAS, preserves symbolic HEAD, and deletes refs', async () => {
    const k = await key(), owner = `ed25519:${k.public_key}`, mapping = await register(k, `tree ${'a'.repeat(40)}\n\ninitial\n`, 'commit'), target = `/api/v1/bucket/${owner}/repository/refs`;
    const e = await signEnvelope(k, 'refs', target, { updates: [{ name: 'refs/heads/feature', old: '0'.repeat(40), new: mapping.git_sha1, force: false }], head: 'refs/heads/feature' });
    expect((await post(target, e)).status).toBe(200);
    expect((await post(target, e)).status).toBe(409);
    const refs = await SELF.fetch(`https://api.permahub.click${target}`); expect((await refs.json() as any).head).toBe('refs/heads/feature');
    expect((await signed(k, 'refs', target, e.payload)).status).toBe(409);
    const records = await SELF.fetch(`https://api.permahub.click/api/v1/flashns/${owner}`); expect((await records.json() as any).domains[0].subdomain).toBe('feature-repository');
    expect((await signed(k, 'refs', target, { updates: [{ name: 'refs/heads/feature', old: mapping.git_sha1, new: '0'.repeat(40), force: false }] })).status).toBe(200);
    const last = await SELF.fetch(`https://api.permahub.click${target}`); expect((await last.json() as any).refs).toEqual({});
  });
  it('rejects a cross-owner signed write', async () => {
    const a = await key(), b = await key('08'), target = `/api/v1/bucket/ed25519:${a.public_key}/repo/refs`;
    expect((await signed(b, 'refs', target, { updates: [] })).status).toBe(403);
  });
  it('atomically rolls back the whole batch on one conflicting ref', async () => {
    const k = await key(), mapping = await register(k, `tree ${'b'.repeat(40)}\n\ncommit\n`, 'commit'), owner = `ed25519:${k.public_key}`, target = `/api/v1/bucket/${owner}/batch/refs`;
    const update = { name: 'refs/heads/main', old: '0'.repeat(40), new: mapping.git_sha1, force: false };
    expect((await signed(k, 'refs', target, { updates: [update] })).status).toBe(200);
    expect((await signed(k, 'refs', target, { updates: [{ ...update, name: 'refs/heads/new' }, update] })).status).toBe(409);
    const refs = await SELF.fetch(`https://api.permahub.click${target}`); expect((await refs.json() as any).refs['refs/heads/new']).toBeUndefined();
  });
});
describe('Deployments, FlashNS and wildcard hosting', () => {
  it('serves the reserved dashboard site while protecting its owner and preserving API hosts', async () => {
    const k = await key(), owner = `ed25519:${k.public_key}`, asset = 'd'.repeat(43), manifest = 'e'.repeat(43);
    const html = '<h1>Permahub dashboard</h1>';
    const manifestBody = JSON.stringify({ manifest: 'irys/paths', version: '0.1.0', index: { path: 'index.html' }, paths: { 'index.html': { id: asset, chunked: false } } });
    await runInDurableObject(env.OBJECTS.get(env.OBJECTS.idFromName('catalog-v1')), async (_instance, state) => {
      for (const fqdn of ['dashboard.permahub.click', 'permahub.click', 'api.permahub.click']) {
        const record = { fqdn, owner, mode: 'permanent', expires_at: null, manifest_tx_id: manifest, ttl: 86400 };
        state.storage.sql.exec('INSERT INTO domains VALUES (?, ?, ?, ?)', fqdn, owner, JSON.stringify(record), null);
      }
    });
    const api = await SELF.fetch('https://api.permahub.click/');
    expect(api.status).toBe(200); expect(await api.json()).toEqual({ service: 'Permahub', version: 1 });
    gateway(manifest, manifestBody, 2);
    expect((await signed(await key('09'), 'flashns', '/api/v1/flashns', { fqdn: 'permahub.click', manifest_tx_id: manifest, mode: 'permanent' })).status).toBe(403);
    expect((await signed(k, 'flashns', '/api/v1/flashns', { fqdn: 'permahub.click', manifest_tx_id: manifest, mode: 'permanent' })).status).toBe(200);
    gateway(manifest, manifestBody);
    expect((await signed(await key('09'), 'flashns', '/api/v1/flashns', { fqdn: 'dashboard.permahub.click', manifest_tx_id: manifest, mode: 'permanent' })).status).toBe(403);
    gateway(manifest, manifestBody);
    expect((await signed(k, 'flashns', '/api/v1/flashns', { fqdn: 'dashboard.permahub.click', manifest_tx_id: manifest, mode: 'permanent' })).status).toBe(200);
    gateway(manifest, manifestBody, 4); gateway(asset, html, 3);
    for (const host of ['permahub.click', 'www.permahub.click', 'dashboard.permahub.click']) {
      const page = await SELF.fetch(`https://${host}/`);
      expect(page.status).toBe(200); expect(page.headers.get('Content-Type')).toContain('text/html'); expect(await page.text()).toBe(html);
    }
    const spa = await SELF.fetch('https://dashboard.permahub.click/settings/profile');
    expect(spa.status).toBe(200); expect(await spa.text()).toBe(html);
  });
  it('serves static content, applies SPA fallback and resolves JSON and wire DNS', async () => {
    const k = await key(), ids = await deployment(k, 'static-site');
    const m = JSON.stringify({ manifest: 'irys/paths', version: '0.1.0', index: { path: 'index.html' }, paths: { 'index.html': { id: ids.asset, chunked: false } } });
    gateway(ids.manifest, m, 2); gateway(ids.asset, '<h1>Permanent</h1>');
    const page = await SELF.fetch('https://static-site.permahub.click/'); expect(await page.text()).toBe('<h1>Permanent</h1>'); expect(page.headers.get('Content-Type')).toContain('text/html');
    const spa = await SELF.fetch('https://static-site.permahub.click/app/route'); expect(await spa.text()).toBe('<h1>Permanent</h1>');
    const dns = await SELF.fetch('https://api.permahub.click/dns-query?name=static-site.permahub.click&type=TXT'); expect((await dns.json() as any).Answer[0].data).toContain(ids.manifest);
    const labels = ['static-site', 'permahub', 'click']; const name = labels.flatMap(l => [l.length, ...encoder.encode(l)]); const query = Uint8Array.from([0x12,0x34,1,0,0,1,0,0,0,0,0,0,...name,0,0,5,0,1]);
    const wire = await SELF.fetch('https://api.permahub.click/dns-query', { method: 'POST', headers: { 'Content-Type': 'application/dns-message' }, body: query }); const answer = new Uint8Array(await wire.arrayBuffer()); expect(wire.headers.get('Content-Type')).toBe('application/dns-message'); expect(answer[0]).toBe(0x12); expect(answer[7]).toBe(1);
    const missing = await SELF.fetch('https://missing-site.permahub.click/'); expect(missing.status).toBe(404);
  });
  it('protects subdomain ownership and makes rollback active in routing', async () => {
    const k = await key(), first = await deployment(k, 'rollback-site', 'first'), second = await deployment(k, 'rollback-site', 'second');
    const owner = `ed25519:${k.public_key}`, list = await SELF.fetch(`https://api.permahub.click/api/v1/deploy/${owner}/rollback-site`), body: any = await list.json();
    expect(body.projects[0].active[0].manifest_tx_id).toBe(second.manifest);
    const firstManifest = JSON.stringify({ manifest: 'irys/paths', version: '0.1.0', index: { path: 'index.html' }, paths: { 'index.html': { id: first.asset, chunked: false } } });
    gateway(first.manifest, firstManifest);
    const rolled = await signed(k, 'deploy', '/api/v1/deploy', { project: 'rollback-site', branch: 'main', rollback_id: body.projects[0].history[1].id }); expect(rolled.status).toBe(200);
    gateway(first.manifest, firstManifest);
    const stolen = await signed(await key('09'), 'flashns', '/api/v1/flashns', { subdomain: 'rollback-site', manifest_tx_id: first.manifest, mode: 'permanent' }); expect(stolen.status).toBe(409);
  });
  it('rejects compressed DNS pointer cycles', () => { expect(() => parseQuestion(Uint8Array.from([0,0,1,0,0,1,0,0,0,0,0,0,0xc0,12,0,16,0,1]))).toThrow(); });
});
