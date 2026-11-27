import { GATEWAY, TX_RE, DIRECT_LIMIT, reconstruct, encoder, hex, type ObjectMapping, type PathManifest, SHA1_RE, parseTree } from '@permahub/shared';
export interface Env { PERMAHUB_KV: KVNamespace; REPOS: DurableObjectNamespace; OBJECTS: DurableObjectNamespace }
export class DurableKV {
  private queues = new Map<string, Promise<void>>();
  constructor(private ctx: DurableObjectState, private env: Env) { ctx.storage.sql.exec('CREATE TABLE IF NOT EXISTS kv_writes (key TEXT PRIMARY KEY, written INTEGER NOT NULL)'); }
  async put(key: string, value: string, options?: KVNamespacePutOptions): Promise<void> {
    const previous = this.queues.get(key) ?? Promise.resolve();
    const task = previous.catch(() => {}).then(async () => {
      const last = this.ctx.storage.sql.exec<{ written: number }>('SELECT written FROM kv_writes WHERE key=?', key).toArray()[0]?.written ?? 0;
      // KV limits each key to one write per second, including across object restarts.
      const delay = 1100 - (Date.now() - last);
      if (delay > 0) await new Promise(resolve => setTimeout(resolve, delay));
      await this.env.PERMAHUB_KV.put(key, value, options);
      this.ctx.storage.sql.exec('INSERT INTO kv_writes VALUES(?,?) ON CONFLICT(key) DO UPDATE SET written=excluded.written', key, Date.now());
    });
    this.queues.set(key, task);
    try { await task; } finally { if (this.queues.get(key) === task) this.queues.delete(key); }
  }
}
export class HttpError extends Error { constructor(public status: number, message: string) { super(message); } }
export function requireValue(condition: unknown, message: string, status = 400): asserts condition { if (!condition) throw new HttpError(status, message); }
export function catalog(env: Env): DurableObjectStub { return env.OBJECTS.get(env.OBJECTS.idFromName('catalog-v1')); }
export function repoStub(env: Env, owner: string, repo: string): DurableObjectStub { return env.REPOS.get(env.REPOS.idFromName(`${owner}/${repo}`)); }
export async function rpc(stub: DurableObjectStub, path: string, body?: unknown): Promise<any> {
  const response = await stub.fetch(`https://coordinator${path}`, body === undefined ? undefined : { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  const value: any = await response.json(); if (!response.ok) throw new HttpError(response.status, value.error ?? 'Coordinator request failed'); return value;
}
export async function boundedBody(response: Response, limit: number): Promise<Uint8Array> {
  requireValue(response.ok, `Gateway returned ${response.status}`, 502);
  const reader = response.body?.getReader(); requireValue(reader, 'Gateway returned an empty response', 502);
  const chunks: Uint8Array[] = []; let size = 0;
  try { while (true) { const { done, value } = await reader.read(); if (done) break; size += value.length; requireValue(size <= limit, 'Gateway content exceeds size limit', 502); chunks.push(value); } } finally { await reader.cancel(); }
  const result = new Uint8Array(size); let offset = 0; for (const c of chunks) { result.set(c, offset); offset += c.length; } return result;
}
export async function gateway(id: string): Promise<Uint8Array> {
  requireValue(TX_RE.test(id), 'Invalid transaction ID');
  let url = new URL(`${GATEWAY}/${id}`);
  const signal = AbortSignal.timeout(30_000);
  for (let redirects = 0; ; redirects++) {
    const response = await fetch(url.href, { redirect: 'manual', signal });
    if (![301, 302, 303, 307, 308].includes(response.status)) return boundedBody(response, DIRECT_LIMIT);
    await response.body?.cancel();
    requireValue(redirects < 3, 'Gateway exceeded redirect limit', 502);
    const location = response.headers.get('Location');
    requireValue(location, 'Gateway redirect missing Location', 502);
    let target: URL;
    try { target = new URL(location, url); } catch { throw new HttpError(502, 'Invalid gateway redirect URL'); }
    requireValue(target.protocol === 'https:' && ['turbo-gateway.com', 'arweave.net'].some(host => target.hostname === host || target.hostname.endsWith(`.${host}`)), 'Gateway redirect target is not allowed', 502);
    url = target;
  }
}
export async function storedContent(id: string, chunked: boolean, env: Env): Promise<Uint8Array> {
  const data = await gateway(id);
  if (!chunked) return data;
  let manifest: unknown; try { manifest = JSON.parse(new TextDecoder().decode(data)); } catch { throw new HttpError(502, 'Invalid chunk manifest JSON'); }
  try {
    return await reconstruct(manifest, async tx => {
      const relay = env.REPOS.get(env.REPOS.idFromName(`chunk-v1:${tx}`));
      return boundedBody(await relay.fetch(`https://chunk/chunk/${tx}`), 90_000);
    });
  } catch (e) { throw new HttpError(502, (e as Error).message); }
}
export async function verifyObject(mapping: ObjectMapping, env: Env): Promise<Uint8Array> {
  const data = await storedContent(mapping.tx_id, mapping.chunked, env);
  const stream = new crypto.DigestStream('SHA-1'), writer = stream.getWriter();
  await writer.write(encoder.encode(`${mapping.object_type} ${data.length}\0`));
  await writer.write(data); await writer.close();
  requireValue(data.length === mapping.size && hex(new Uint8Array(await stream.digest)) === mapping.git_sha1, 'Git object integrity check failed', 422);
  return data;
}
export async function object(env: Env, sha: string): Promise<{ mapping: ObjectMapping; data: Uint8Array }> {
  requireValue(SHA1_RE.test(sha), 'Invalid Git object ID');
  const mapping = await rpc(catalog(env), '/object', { sha });
  requireValue(mapping, 'Git object not found', 404);
  return { mapping, data: await verifyObject(mapping, env) };
}
export function validatePathManifest(value: unknown): PathManifest {
  const m = value as PathManifest;
  requireValue(m?.manifest === 'irys/paths' && m.version === '0.1.0' && m.index?.path === 'index.html' && m.paths && typeof m.paths === 'object' && !Array.isArray(m.paths), 'Invalid path manifest', 422);
  requireValue(Object.hasOwn(m.paths, 'index.html'), 'Path manifest requires index.html', 422);
  for (const [path, item] of Object.entries(m.paths)) {
    requireValue(path.length > 0 && !path.startsWith('/') && !/[\x00-\x1f\\]/.test(path) && !path.split('/').some(p => !p || p === '.' || p === '..') && item && TX_RE.test(item.id) && typeof item.chunked === 'boolean', 'Invalid manifest asset', 422);
  }
  return m;
}
export async function pathManifest(id: string): Promise<PathManifest> {
  const data = await gateway(id); let value: unknown;
  try { value = JSON.parse(new TextDecoder().decode(data)); } catch { throw new HttpError(422, 'Invalid path manifest JSON'); }
  return validatePathManifest(value);
}
export async function repoAsset(env: Env, owner: string, repo: string, branch: string, path: string): Promise<ObjectMapping | null> {
  const snapshot = await rpc(repoStub(env, owner, repo), '/refs');
  let sha = snapshot.refs[`refs/heads/${branch}`]; if (!sha) return null;
  const commit = await object(env, sha); if (commit.mapping.object_type !== 'commit') return null;
  sha = /^tree ([0-9a-f]{40})$/m.exec(new TextDecoder().decode(commit.data))?.[1]; if (!sha) return null;
  const parts = path.split('/');
  for (let i = 0; i < parts.length; i++) {
    const tree = await object(env, sha); if (tree.mapping.object_type !== 'tree') return null;
    const entry = parseTree(tree.data).find(e => e.name === parts[i]); if (!entry) return null;
    if (i === parts.length - 1) { if (!['100644', '100755'].includes(entry.mode)) return null; return rpc(catalog(env), '/object', { sha: entry.sha }); }
    if (entry.mode !== '40000') return null; sha = entry.sha;
  }
  return null;
}
