import assert from 'node:assert/strict';
import { createClient, createJwt, fetchHttp3, parseToml, rpp, s } from '../dist/index.js';

const runtime =
  typeof globalThis.Deno !== 'undefined'
    ? `Deno ${globalThis.Deno.version.deno}`
    : typeof globalThis.Bun !== 'undefined'
      ? `Bun ${globalThis.Bun.version}`
      : `Node ${process.version}`;

const secret = 'runtime-smoke-jwt-secret-key-32-bytes!';
const auth = createJwt(secret);

const UserSchema = s.object({
  name: s.string().min(1),
  email: s.email(),
  age: s.int().min(0),
});

const app = rpp()
  .cors({ origin: '*' })
  .helmet()
  .requestId()
  .jwt({ secret, exclude: ['/ping', '/users*', '/toml', '/binary', '/cookies', '/orgs*', '/files*', '/archive*'] })
  .get('/ping', () => 'pong')
  .get('/users/:id', ({ params, query }) => ({ id: params.id, include: query.include }))
  .get('/orgs/:orgId/repos/:repoId/issues/:issueId', ({ params }) => params)
  .get('/files/*filepath', ({ params }) => ({ filepath: params.filepath }))
  .get('/archive/:year/:month?', ({ params }) => ({ year: params.year, month: params.month ?? 'all' }))
  .post('/users', { body: UserSchema, status: 201 }, ({ body }) => ({ id: 1, ...body }))
  .post('/toml', { body: s.object({ title: s.string(), port: s.int() }) }, (c) =>
    c.toml({ ok: true, title: c.body.title, port: c.body.port }),
  )
  .post('/binary', { body: s.binary().minBytes(4) }, (c) => c.binary(c.body))
  .get('/cookies', (c) =>
    c.setCookie('seen', '1', { httpOnly: true }).json({ theme: c.cookie('theme') ?? null }),
  )
  .get('/me', (c) => ({ sub: c.jwt?.sub, role: c.jwt?.role }));

const addr = await app.listen(0);
try {
  const client = createClient(addr.url);

  // 1. Plaintext + security headers + request id
  const ping = await fetch(`${addr.url}/ping`);
  assert.equal(ping.status, 200);
  assert.equal(await ping.text(), 'pong');
  assert.equal(ping.headers.get('x-content-type-options'), 'nosniff');
  assert.ok(ping.headers.get('x-request-id'));

  // 2. Dynamic params + query
  const u = await client.get('/users/:id', { params: { id: '42' }, query: { include: 'posts' } });
  assert.deepEqual(u.data, { id: '42', include: 'posts' });

  // 3. POST JSON + native Rust schema validation
  const created = await client.post('/users', {
    body: { name: 'Dominic', email: 'dom@example.com', age: 32 },
  });
  assert.equal(created.status, 201);
  assert.deepEqual(created.data, { id: 1, name: 'Dominic', email: 'dom@example.com', age: 32 });

  const invalid = await fetch(`${addr.url}/users`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ name: '', email: 'bad', age: -1 }),
  });
  assert.equal(invalid.status, 400);

  // 4. TOML
  const tomlRes = await fetch(`${addr.url}/toml`, {
    method: 'POST',
    headers: { 'content-type': 'application/toml' },
    body: 'title = "rpp"\nport = 3000\n',
  });
  assert.equal(tomlRes.status, 200);
  assert.deepEqual({ ...parseToml(await tomlRes.text()) }, { ok: true, title: 'rpp', port: 3000 });

  // 5. Binary round-trip (non-UTF8 bytes)
  const rawBytes = new Uint8Array([0x00, 0xff, 0xfe, 0x80, 0x42]);
  const binRes = await fetch(`${addr.url}/binary`, {
    method: 'POST',
    headers: { 'content-type': 'application/octet-stream' },
    body: rawBytes,
  });
  assert.equal(binRes.status, 200);
  assert.deepEqual(Array.from(new Uint8Array(await binRes.arrayBuffer())), [0x00, 0xff, 0xfe, 0x80, 0x42]);

  // 6. Cookies
  const ck = await fetch(`${addr.url}/cookies`, { headers: { Cookie: 'theme=dark' } });
  assert.deepEqual(await ck.json(), { theme: 'dark' });

  // 7. Native Rust JWT auth
  assert.equal((await fetch(`${addr.url}/me`)).status, 401);
  const tok = auth.sign({ sub: 'u_1', role: 'admin' }, { expiresIn: 300 });
  const me = await fetch(`${addr.url}/me`, { headers: { Authorization: `Bearer ${tok}` } });
  assert.equal(me.status, 200);
  assert.deepEqual(await me.json(), { sub: 'u_1', role: 'admin' });

  // 8. Multi-param, wildcard, and optional routes
  const multi = await client.get('/orgs/:orgId/repos/:repoId/issues/:issueId', {
    params: { orgId: 'acme', repoId: 'rpp', issueId: '7' },
  });
  assert.deepEqual(multi.data, { orgId: 'acme', repoId: 'rpp', issueId: '7' });
  const wild = await client.get('/files/*filepath', { params: { filepath: 'a/b/c.txt' } });
  assert.deepEqual(wild.data, { filepath: 'a/b/c.txt' });
  const opt = await client.get('/archive/:year/:month?', { params: { year: '2026' } });
  assert.deepEqual(opt.data, { year: '2026', month: 'all' });

  // 9. TLS + HTTP/2 + HTTP/3 (QUIC over UDP)
  const h3App = rpp({ tls: { selfSigned: true }, http2: true, http3: true })
    .get('/ping', () => 'pong')
    .get('/orgs/:orgId/repos/:repoId', ({ params }) => params);
  const h3Addr = await h3App.listen(0);
  try {
    assert.deepEqual(h3Addr.protocols, ['http/1.1', 'h2', 'h3']);
    const h3Res = await fetchHttp3(`${h3Addr.url}/orgs/acme/repos/rpp`, { ca: h3Addr.certPem });
    assert.equal(h3Res.status, 200);
    assert.deepEqual(h3Res.json(), { orgId: 'acme', repoId: 'rpp' });
  } finally {
    await h3App.close();
  }

  console.log(`PASS [${runtime}]: all 9 runtime checks succeeded`);
} finally {
  await app.close();
}
