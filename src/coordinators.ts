import { DurableObject } from 'cloudflare:workers';
import { verifyEnvelope, OWNER_RE, NAME_RE, TX_RE, SHA1_RE, DIRECT_LIMIT, validRef, previewName, normalizeDomain, cloudAlias, RESERVED_DOMAINS, type Envelope, type ObjectMapping, type RefUpdate } from '@permahub/shared';
import { type Env, HttpError, requireValue, verifyObject, pathManifest, rpc, catalog, gateway, DurableKV } from './core';
const ZERO = '0'.repeat(40);
export interface Domain { fqdn: string; cloud_fqdn?: string; subdomain?: string; ttl: number; owner: string; mode: 'ephemeral' | 'permanent'; expires_at: number | null; manifest_tx_id: string | null; repo?: string; branch?: string }
function errorResponse(e: unknown): Response { return Response.json({ error: e instanceof Error ? e.message : 'Internal error' }, { status: e instanceof HttpError ? e.status : 500 }); }
export class ObjectCoordinator extends DurableObject<Env> {
  private staleDomainOwners = new Set<string>();
  private cache: DurableKV;
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.cache = new DurableKV(ctx, env);
    ctx.storage.sql.exec(`CREATE TABLE IF NOT EXISTS nonces (owner TEXT NOT NULL, nonce TEXT NOT NULL, expires INTEGER NOT NULL, PRIMARY KEY(owner, nonce));
      CREATE INDEX IF NOT EXISTS nonce_expiration ON nonces(expires);
      CREATE TABLE IF NOT EXISTS objects (sha TEXT PRIMARY KEY, data TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS commit_parents (sha TEXT PRIMARY KEY, parents TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS repos (owner TEXT NOT NULL, repo TEXT NOT NULL, PRIMARY KEY(owner, repo));
      CREATE TABLE IF NOT EXISTS deployments (id INTEGER PRIMARY KEY AUTOINCREMENT, owner TEXT NOT NULL, project TEXT NOT NULL, branch TEXT NOT NULL, manifest TEXT NOT NULL, created INTEGER NOT NULL);
      CREATE INDEX IF NOT EXISTS deployment_lookup ON deployments(owner, project, id);
      CREATE TABLE IF NOT EXISTS active (owner TEXT NOT NULL, project TEXT NOT NULL, branch TEXT NOT NULL, deployment INTEGER NOT NULL, PRIMARY KEY(owner, project, branch));
      CREATE TABLE IF NOT EXISTS domains (name TEXT PRIMARY KEY, owner TEXT NOT NULL, data TEXT NOT NULL, expires INTEGER);
      CREATE TABLE IF NOT EXISTS domain_aliases (name TEXT PRIMARY KEY, alias TEXT NOT NULL UNIQUE);`);
    ctx.storage.transactionSync(() => {
      for (const row of ctx.storage.sql.exec<{ name: string; data: string; owner: string; expires: number | null }>('SELECT * FROM domains').toArray()) {
        const record = JSON.parse(row.data);
        const fqdn = record.fqdn ? normalizeDomain(record.fqdn) : normalizeDomain(row.name);
        record.fqdn = fqdn;
        if (!record.ttl) record.ttl = 86400;
        if (row.name !== fqdn) {
          ctx.storage.sql.exec('DELETE FROM domains WHERE name=?', row.name);
          ctx.storage.sql.exec('INSERT OR IGNORE INTO domains VALUES(?,?,?,?)', fqdn, row.owner, JSON.stringify(record), row.expires);
        }
        try {
          record.cloud_fqdn = cloudAlias(fqdn);
          ctx.storage.sql.exec('INSERT OR IGNORE INTO domain_aliases(name, alias) VALUES(?,?)', fqdn, record.cloud_fqdn);
        } catch { delete record.cloud_fqdn; }
        ctx.storage.sql.exec('UPDATE domains SET data=? WHERE name=?', JSON.stringify(record), fqdn);
      }
    });
  }
  private consume(e: Envelope): void {
    const sql = this.ctx.storage.sql, now = Math.floor(Date.now() / 1000);
    sql.exec('DELETE FROM nonces WHERE expires < ?', now);
    requireValue(!sql.exec('SELECT 1 FROM nonces WHERE owner = ? AND nonce = ?', e.owner, e.nonce).toArray().length, 'Nonce has already been used', 409);
    sql.exec('INSERT INTO nonces VALUES (?, ?, ?)', e.owner, e.nonce, e.timestamp + 301);
  }
  private domainRecord(name: string): Domain | null {
    const row = this.ctx.storage.sql.exec<{ data: string; expires: number | null }>('SELECT data, expires FROM domains WHERE name = ?', normalizeDomain(name)).toArray()[0];
    return row ? { ...JSON.parse(row.data), expires_at: row.expires } : null;
  }
  private domain(name: string): Domain | null {
    const record = this.domainRecord(name);
    return record && (record.expires_at === null || record.expires_at > Math.floor(Date.now() / 1000)) ? record : null;
  }
  private domainByAlias(alias: string): Domain | null {
    const row = this.ctx.storage.sql.exec<{ name: string }>('SELECT name FROM domain_aliases WHERE alias=?', normalizeDomain(alias)).toArray()[0];
    return row ? this.domainRecord(row.name) : null;
  }
  private putDomain(record: Domain): void {
    const existing = this.domain(record.fqdn);
    const ownerLocked = ['permahub.click', 'www.permahub.click'].includes(record.fqdn);
    const ownershipRecord = ownerLocked ? this.domainRecord(record.fqdn) : existing;
    requireValue(record.fqdn !== 'api.permahub.click', 'Reserved system domain', 403);
    requireValue(!RESERVED_DOMAINS.has(record.fqdn) || ownerLocked || existing?.owner === record.owner, 'Reserved system domain', 403);
    requireValue(!ownershipRecord || ownershipRecord.owner === record.owner, 'Domain belongs to another owner', ownerLocked ? 403 : 409);
    const alias = cloudAlias(record.fqdn);
    requireValue(!RESERVED_DOMAINS.has(alias) || alias === record.fqdn, 'Reserved system domain', 403);
    const aliasOwner = this.ctx.storage.sql.exec<{ name: string }>('SELECT name FROM domain_aliases WHERE alias=?', alias).toArray()[0]?.name;
    if (aliasOwner && aliasOwner !== record.fqdn) {
      requireValue(!this.domainRecord(alias), 'Cloud alias conflicts with a registered direct domain', 409);
      requireValue(!this.domain(aliasOwner), 'Cloud alias already belongs to another domain', 409);
      this.ctx.storage.sql.exec('DELETE FROM domain_aliases WHERE name=?', aliasOwner);
    }
    requireValue(!this.domainRecord(alias) || alias === record.fqdn, 'Cloud alias conflicts with a registered direct domain', 409);
    record.cloud_fqdn = alias;
    this.ctx.storage.sql.exec('INSERT INTO domain_aliases(name, alias) VALUES (?,?) ON CONFLICT(name) DO UPDATE SET alias=excluded.alias', record.fqdn, alias);
    const previousOwner = this.ctx.storage.sql.exec<{ owner: string }>('SELECT owner FROM domains WHERE name=?', record.fqdn).toArray()[0]?.owner;
    if (previousOwner && previousOwner !== record.owner) this.staleDomainOwners.add(previousOwner);
    this.ctx.storage.sql.exec('INSERT INTO domains VALUES (?, ?, ?, ?) ON CONFLICT(name) DO UPDATE SET owner=excluded.owner, data=excluded.data, expires=excluded.expires', record.fqdn, record.owner, JSON.stringify(record), record.expires_at);
  }
  private async cacheDomain(record: Domain): Promise<void> {
    const ttl = record.expires_at === null ? undefined : Math.max(60, record.expires_at - Math.floor(Date.now() / 1000));
    await this.cache.put(`flashns:${record.fqdn}`, JSON.stringify(record), ttl ? { expirationTtl: ttl } : undefined);
    const owners = new Set([record.owner, ...this.staleDomainOwners]); this.staleDomainOwners.clear();
    for (const owner of owners) {
      const domains = this.ctx.storage.sql.exec<{ data: string; expires: number | null }>('SELECT data, expires FROM domains WHERE owner=? ORDER BY name', owner).toArray().filter(r => r.expires === null || r.expires > Math.floor(Date.now() / 1000)).map(r => JSON.parse(r.data));
      await this.cache.put(`flashns_owner:${owner}`, JSON.stringify({ domains }));
    }
  }
  async fetch(request: Request): Promise<Response> {
    try {
      const path = new URL(request.url).pathname;
      const body: any = request.method === 'POST' ? await request.json() : {};
      const sql = this.ctx.storage.sql;
      if (path === '/object') { const row = sql.exec<{ data: string }>('SELECT data FROM objects WHERE sha = ?', body.sha).toArray()[0]; return Response.json(row ? JSON.parse(row.data) : null); }
      if (path === '/ancestor') {
        requireValue(SHA1_RE.test(body.ancestor) && SHA1_RE.test(body.descendant), 'Invalid ancestry query');
        const queue = [body.descendant], seen = new Set<string>();
        while (queue.length) {
          const sha = queue.pop()!; if (sha === body.ancestor) return Response.json(true); if (seen.has(sha)) continue; seen.add(sha);
          requireValue(seen.size <= 100_000, 'Commit ancestry exceeds the verification budget', 422);
          const row = sql.exec<{ parents: string }>('SELECT parents FROM commit_parents WHERE sha=?', sha).toArray()[0];
          requireValue(row, 'Commit ancestry contains an unregistered commit', 422); queue.push(...JSON.parse(row.parents));
        }
        return Response.json(false);
      }
      if (path === '/lookup') {
        requireValue(Array.isArray(body.shas) && body.shas.length <= 256 && body.shas.every((sha: string) => SHA1_RE.test(sha)), 'Expected at most 256 Git hashes');
        const objects: Record<string, ObjectMapping> = {};
        for (const sha of body.shas) { const row = sql.exec<{ data: string }>('SELECT data FROM objects WHERE sha=?', sha).toArray()[0]; if (row) objects[sha] = JSON.parse(row.data); }
        return Response.json({ objects });
      }
      if (path === '/repos') {
        const result = { repos: sql.exec<{ repo: string }>('SELECT repo FROM repos WHERE owner=? ORDER BY repo', body.owner).toArray().map(r => r.repo) };
        await this.cache.put(`repos:${body.owner}`, JSON.stringify(result)); return Response.json(result);
      }
      if (path === '/domain') return Response.json(this.domain(body.fqdn));
      if (path === '/domain-record') return Response.json(this.domainRecord(body.fqdn));
      if (path === '/domain-alias') return Response.json(this.domainByAlias(body.alias));
      if (path === '/domains') return Response.json({ domains: sql.exec<{ data: string; expires: number | null }>('SELECT data, expires FROM domains WHERE owner=? ORDER BY name', body.owner).toArray().filter(r => r.expires === null || r.expires > Math.floor(Date.now() / 1000)).map(r => JSON.parse(r.data)) });
      if (path === '/deployments') {
        const rows = sql.exec<{ id: number; project: string; branch: string; manifest_tx_id: string; created_at: number }>('SELECT id, project, branch, manifest AS manifest_tx_id, created AS created_at FROM deployments WHERE owner=? ORDER BY id DESC LIMIT 1000', body.owner).toArray();
        const active = sql.exec<{ project: string; branch: string; deployment: number }>('SELECT project, branch, deployment FROM active WHERE owner=?', body.owner).toArray();
        const projects = [...new Set(rows.map(r => r.project))].filter(p => !body.project || p === body.project).map(project => ({ project, active: active.filter(a => a.project === project).map(a => rows.find(r => r.id === a.deployment)).filter(Boolean), history: rows.filter(r => r.project === project) }));
        return Response.json({ projects });
      }
      if (path === '/repo-record') {
        sql.exec('INSERT OR IGNORE INTO repos VALUES (?, ?)', body.owner, body.repo);
        for (const branch of body.branches as string[]) {
          if (branch === 'main') continue;
          let name: string; try { name = previewName(branch, body.repo); } catch { continue; }
          const existing = this.domain(name); if (existing && existing.owner !== body.owner) continue;
          const record: Domain = { fqdn: normalizeDomain(name), subdomain: name, ttl: 86400, owner: body.owner, mode: 'ephemeral', expires_at: Math.floor(Date.now() / 1000) + 86400, manifest_tx_id: null, repo: body.repo, branch };
          this.putDomain(record); await this.cacheDomain(record);
        }
        return Response.json({ ok: true });
      }
      requireValue(['/authorize', '/register', '/deploy', '/flashns'].includes(path), 'Unknown operation', 404);
      const e = body as Envelope;
      const action = path === '/register' ? 'objects.register' : path === '/authorize' ? 'refs' : path.slice(1);
      const target = path === '/register' ? '/api/v1/bucket/objects/register' : path === '/authorize' ? e.target : `/api/v1${path}`;
      try { await verifyEnvelope(e, action, target); } catch (error) { throw new HttpError(401, (error as Error).message); }
      requireValue(!sql.exec('SELECT 1 FROM nonces WHERE owner=? AND nonce=? AND expires>=?', e.owner, e.nonce, Math.floor(Date.now() / 1000)).toArray().length, 'Nonce has already been used', 409);
      if (path === '/authorize') { requireValue(e.target.startsWith(`/api/v1/bucket/${e.owner}/`) && e.target.endsWith('/refs'), 'Owner does not match repository', 403); this.ctx.storage.transactionSync(() => this.consume(e)); return Response.json({ owner: e.owner }); }
      const p: any = e.payload;
      if (path === '/register') {
        requireValue(Array.isArray(p.objects) && p.objects.length > 0 && p.objects.length <= 32, 'Expected 1–32 object mappings');
        const parents = new Map<string, string[]>();
        for (const m of p.objects as ObjectMapping[]) {
          requireValue(m && SHA1_RE.test(m.git_sha1) && TX_RE.test(m.tx_id) && ['commit', 'tree', 'blob', 'tag'].includes(m.object_type) && Number.isSafeInteger(m.size) && m.size >= 0 && typeof m.chunked === 'boolean' && m.chunked === (m.size > DIRECT_LIMIT), 'Invalid object mapping');
          const data = await verifyObject(m, this.env);
          if (m.object_type === 'commit') {
            const header = new TextDecoder().decode(data).split('\n\n')[0]!;
            requireValue(/^tree [0-9a-f]{40}$/m.test(header), 'Commit has no valid tree', 422);
            parents.set(m.git_sha1, header.split('\n').filter(line => /^parent [0-9a-f]{40}$/.test(line)).map(line => line.slice(7)));
          }
        }
        this.ctx.storage.transactionSync(() => {
          this.consume(e);
          for (const m of p.objects as ObjectMapping[]) sql.exec('INSERT OR IGNORE INTO objects VALUES (?, ?)', m.git_sha1, JSON.stringify(m));
          for (const [sha, ids] of parents) sql.exec('INSERT OR IGNORE INTO commit_parents VALUES (?, ?)', sha, JSON.stringify(ids));
        });
        for (const m of p.objects as ObjectMapping[]) {
          const row = sql.exec<{ data: string }>('SELECT data FROM objects WHERE sha=?', m.git_sha1).one();
          await this.cache.put(`obj:${m.git_sha1}`, row.data);
        }
        return Response.json({ ok: true });
      }
      if (path === '/deploy') {
        requireValue(NAME_RE.test(p.project) && !['api', 'www'].includes(p.project) && typeof p.branch === 'string' && p.branch.length > 0 && p.branch.length <= 128 && !/[\r\n\0]/.test(p.branch), 'Invalid project or branch');
        let manifest = p.manifest_tx_id;
        if (p.rollback_id !== undefined) {
          requireValue(Number.isSafeInteger(p.rollback_id), 'Invalid rollback ID');
          const previous = sql.exec<{ manifest: string }>('SELECT manifest FROM deployments WHERE id=? AND owner=? AND project=? AND branch=?', p.rollback_id, e.owner, p.project, p.branch).toArray()[0];
          requireValue(previous, 'Rollback deployment not found', 404); manifest = previous.manifest;
        }
        requireValue(typeof manifest === 'string' && TX_RE.test(manifest), 'Invalid manifest transaction ID');
        await pathManifest(manifest);
        let id = 0;
        this.ctx.storage.transactionSync(() => {
          this.consume(e);
          const row = sql.exec<{ id: number }>('INSERT INTO deployments(owner,project,branch,manifest,created) VALUES(?,?,?,?,?) RETURNING id', e.owner, p.project, p.branch, manifest, Math.floor(Date.now() / 1000)).one(); id = row.id;
          sql.exec('INSERT INTO active VALUES (?,?,?,?) ON CONFLICT(owner,project,branch) DO UPDATE SET deployment=excluded.deployment', e.owner, p.project, p.branch, id);
          const domain = p.branch === 'main' ? p.project : previewName(p.branch, p.project);
          this.putDomain({ fqdn: normalizeDomain(domain), subdomain: domain, ttl: 86400, owner: e.owner, mode: p.branch === 'main' ? 'permanent' : 'ephemeral', expires_at: p.branch === 'main' ? null : Math.floor(Date.now() / 1000) + 86400, manifest_tx_id: manifest });
        });
        const domain = this.domain(p.branch === 'main' ? p.project : previewName(p.branch, p.project))!; await this.cacheDomain(domain);
        return Response.json({ id, manifest_tx_id: manifest });
      }
      requireValue(typeof (p.fqdn ?? p.subdomain) === 'string' && TX_RE.test(p.manifest_tx_id) && ['ephemeral', 'permanent'].includes(p.mode), 'Invalid domain mapping');
      let fqdn: string;
      try { fqdn = normalizeDomain(p.fqdn ?? p.subdomain); } catch { throw new HttpError(400, 'Invalid domain name'); }
      try { cloudAlias(fqdn); } catch { throw new HttpError(400, 'Domain cannot be represented by a valid cloud HTTPS alias'); }
      const ttl = p.ttl ?? 86400;
      requireValue(Number.isSafeInteger(ttl) && ttl >= 60 && ttl <= 31_536_000, 'TTL must be 60–31536000 seconds');
      await pathManifest(p.manifest_tx_id);
      const record: Domain = { fqdn, ttl, owner: e.owner, mode: p.mode, expires_at: p.mode === 'permanent' ? null : Math.floor(Date.now() / 1000) + ttl, manifest_tx_id: p.manifest_tx_id };
      this.ctx.storage.transactionSync(() => { this.consume(e); this.putDomain(record); }); await this.cacheDomain(record);
      return Response.json(record);
    } catch (e) { return errorResponse(e); }
  }
}
export class RepoCoordinator extends DurableObject<Env> {
  private cache: DurableKV;
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.cache = new DurableKV(ctx, env);
    ctx.storage.sql.exec('CREATE TABLE IF NOT EXISTS refs (name TEXT PRIMARY KEY, sha TEXT NOT NULL); CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)');
  }
  private snapshot(): { refs: Record<string, string>; head: string } {
    const refs = Object.fromEntries(this.ctx.storage.sql.exec<{ name: string; sha: string }>('SELECT name, sha FROM refs ORDER BY name').toArray().map(r => [r.name, r.sha]));
    const head = this.ctx.storage.sql.exec<{ value: string }>("SELECT value FROM settings WHERE key='head'").toArray()[0]?.value ?? 'refs/heads/main';
    return { refs, head };
  }
  async fetch(request: Request): Promise<Response> {
    try {
      if (request.method === 'GET' && new URL(request.url).pathname.startsWith('/chunk/')) {
        const id = new URL(request.url).pathname.slice(7);
        return new Response(await gateway(id), { headers: { 'Content-Type': 'application/octet-stream' } });
      }
      if (request.method === 'GET') return Response.json(this.snapshot());
      const { owner, repo, payload: p }: { owner: string; repo: string; payload: { updates: RefUpdate[]; head?: string } } = await request.json();
      requireValue(OWNER_RE.test(owner) && NAME_RE.test(repo), 'Invalid repository');
      requireValue(Array.isArray(p.updates) && p.updates.length > 0 && p.updates.length <= 128 && new Set(p.updates.map(u => u.name)).size === p.updates.length, 'Expected distinct ref updates');
      for (const u of p.updates) {
        requireValue(validRef(u.name) && SHA1_RE.test(u.old) && SHA1_RE.test(u.new) && typeof u.force === 'boolean', 'Invalid ref update');
        if (u.new !== ZERO) {
          const mapping = await rpc(catalog(this.env), '/object', { sha: u.new }); requireValue(mapping, 'Referenced object is not registered', 422);
          if (u.name.startsWith('refs/heads/')) requireValue(mapping.object_type === 'commit', 'Branch must reference a commit', 422);
          if (!u.force && u.old !== ZERO && u.new !== u.old) {
            requireValue(u.name.startsWith('refs/heads/'), 'Updating a tag requires force', 409);
            requireValue(await rpc(catalog(this.env), '/ancestor', { ancestor: u.old, descendant: u.new }), 'Non-fast-forward update requires force', 409);
          }
        }
      }
      if (p.head !== undefined) requireValue(validRef(p.head) && p.head.startsWith('refs/heads/'), 'Invalid symbolic HEAD');
      return await this.ctx.blockConcurrencyWhile(async () => {
        try {
        this.ctx.storage.transactionSync(() => {
          const sql = this.ctx.storage.sql;
          for (const u of p.updates) { const current = sql.exec<{ sha: string }>('SELECT sha FROM refs WHERE name=?', u.name).toArray()[0]?.sha ?? ZERO; requireValue(current === u.old, `Ref conflict: ${u.name}`, 409); }
          for (const u of p.updates) { if (u.new === ZERO) sql.exec('DELETE FROM refs WHERE name=?', u.name); else sql.exec('INSERT INTO refs VALUES(?,?) ON CONFLICT(name) DO UPDATE SET sha=excluded.sha', u.name, u.new); }
          const snapshot = this.snapshot();
          if (p.head && snapshot.refs[p.head]) sql.exec("INSERT INTO settings VALUES('head',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", p.head);
          else if (!snapshot.refs[snapshot.head]) { const head = snapshot.refs['refs/heads/main'] ? 'refs/heads/main' : Object.keys(snapshot.refs).find(r => r.startsWith('refs/heads/')); if (head) sql.exec("INSERT INTO settings VALUES('head',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", head); }
        });
        const snapshot = this.snapshot();
        await this.cache.put(`refs:${owner}/${repo}`, JSON.stringify(snapshot));
        await rpc(catalog(this.env), '/repo-record', { owner, repo, branches: p.updates.filter(u => u.name.startsWith('refs/heads/') && u.new !== ZERO).map(u => u.name.slice(11)) });
        return Response.json(snapshot);
        } catch (e) { return errorResponse(e); }
      });
    } catch (e) { return errorResponse(e); }
  }
}
