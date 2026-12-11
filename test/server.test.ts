import net from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import { z } from 'zod';
import * as v from 'valibot';
import type { StandardSchemaV1 } from '@standard-schema/spec';
import { createClient, createServer, httpError, rpp, s, type Rpp } from '../src/index.js';

const activeServers: Rpp<any>[] = [];

afterEach(async () => {
  while (activeServers.length > 0) {
    const srv = activeServers.pop()!;
    await srv.close();
  }
});

async function startServer<T extends Rpp<any>>(app: T) {
  activeServers.push(app);
  return app.listen({ host: '127.0.0.1', port: 0 });
}

describe('rpp HTTP server', () => {
  it('handles static, dynamic, query, header, and wildcard routes', async () => {
    const app = createServer()
      .get('/ping', () => 'pong')
      .get('/users/:id/posts/:postId', (c) =>
        c.json({ userId: c.params.id, postId: c.params.postId }),
      )
      .get('/items/:name', (c) => c.json({ name: c.params.name }))
      .get('/files/*filepath', (c) => c.json({ filepath: c.params.filepath }))
      .get(
        '/search',
        {
          query: s.object({
            q: s.string().min(1),
            page: s.coerce.number().int().positive().default(1),
            active: s.coerce.boolean().optional(),
          }),
          headers: s.object({
            'x-api-key': s.string().min(4),
          }).passthrough(),
        },
        (c) =>
          c
            .header('x-served-by', 'rpp')
            .json({ q: c.query.q, page: c.query.page, active: c.query.active, key: c.headers['x-api-key'] }),
      );

    const addr = await startServer(app);

    const ping = await fetch(`${addr.url}/ping`);
    expect(ping.status).toBe(200);
    expect(await ping.text()).toBe('pong');

    const nested = await fetch(`${addr.url}/users/42/posts/99`);
    expect(nested.status).toBe(200);
    expect(await nested.json()).toEqual({ userId: '42', postId: '99' });

    const encoded = await fetch(`${addr.url}/items/hello%20world`);
    expect(await encoded.json()).toEqual({ name: 'hello world' });

    const wild = await fetch(`${addr.url}/files/a/b/c.txt`);
    expect(await wild.json()).toEqual({ filepath: 'a/b/c.txt' });

    const searchOk = await fetch(`${addr.url}/search?q=rust+http&page=2&active=true`, {
      headers: { 'x-api-key': 'secret123' },
    });
    expect(searchOk.status).toBe(200);
    expect(searchOk.headers.get('x-served-by')).toBe('rpp');
    expect(await searchOk.json()).toEqual({
      q: 'rust http',
      page: 2,
      active: true,
      key: 'secret123',
    });

    // Missing required header -> 400 with Standard Schema issues
    const searchBad = await fetch(`${addr.url}/search?q=ok`);
    expect(searchBad.status).toBe(400);
    const badJson = (await searchBad.json()) as { error: string; issues: unknown[] };
    expect(badJson.error).toBe('Validation failed');
    expect(badJson.issues.length).toBeGreaterThan(0);

    // 404 default handled in Rust
    const notFound = await fetch(`${addr.url}/does-not-exist`);
    expect(notFound.status).toBe(404);
  });

  it('validates JSON body natively in Rust and falls back seamlessly for JS-only schemas', async () => {
    const CreateUser = s.object({
      name: s.string().min(1).max(50),
      email: s.string().email(),
      age: s.number().int().min(0).max(150).optional(),
    });

    const UserRes = s.object({
      id: s.number().int(),
      name: s.string(),
      email: s.string(),
      age: s.number().int().optional(),
    });

    const app = createServer()
      .post(
        '/users',
        { body: CreateUser, response: UserRes },
        (c) =>
          c.json(
            {
              id: 1,
              name: c.body.name,
              email: c.body.email,
              age: c.body.age,
            },
            201,
          ),
      )
      .post(
        '/users-js',
        { body: CreateUser, response: UserRes, nativeValidation: false },
        (c) => c.json({ id: 2, ...c.body }, 201),
      );

    const addr = await startServer(app);

    for (const endpoint of ['/users', '/users-js']) {
      // Valid with extra key (should be stripped!)
      const ok = await fetch(`${addr.url}${endpoint}`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          name: 'Dominic',
          email: 'dom@example.com',
          age: 30,
          injected: 'should-be-stripped',
        }),
      });
      expect(ok.status).toBe(201);
      const data = await ok.json();
      expect(data).toEqual({
        id: endpoint === '/users' ? 1 : 2,
        name: 'Dominic',
        email: 'dom@example.com',
        age: 30,
      });
      expect('injected' in (data as Record<string, unknown>)).toBe(false);

      // Invalid fields -> 400 with issues
      const bad = await fetch(`${addr.url}${endpoint}`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ name: '', email: 'not-email', age: -5 }),
      });
      expect(bad.status).toBe(400);
      const errBody = (await bad.json()) as { error: string; issues: Array<{ path?: unknown[] }> };
      expect(errBody.error).toBe('Validation failed');
      expect(errBody.issues.length).toBe(3);

      // Malformed JSON -> 400
      const malformed = await fetch(`${addr.url}${endpoint}`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: '{"broken',
      });
      expect(malformed.status).toBe(400);
    }
  });

  it('supports Standard Schema v1 interoperability with Zod, Valibot, and async schemas', async () => {
    const ZodBody = z.object({
      title: z.string().min(2),
      count: z.number().int().positive(),
    });

    const ValibotBody = v.object({
      tag: v.pipe(v.string(), v.minLength(2)),
    });

    const AsyncSchema: StandardSchemaV1<{ token: string }, { token: string; verified: true }> = {
      '~standard': {
        version: 1,
        vendor: 'custom-async',
        async validate(value) {
          await new Promise((r) => setTimeout(r, 5));
          if (
            typeof value === 'object' &&
            value !== null &&
            'token' in value &&
            typeof (value as any).token === 'string' &&
            (value as any).token.startsWith('tok_')
          ) {
            return { value: { token: (value as any).token, verified: true } };
          }
          return { issues: [{ message: 'Invalid token', path: ['token'] }] };
        },
      },
    };

    const app = createServer()
      .post('/zod', { body: ZodBody }, (c) => c.json({ ok: true, ...c.body }))
      .post('/valibot', { body: ValibotBody }, (c) => c.json({ ok: true, ...c.body }))
      .post('/async-schema', { body: AsyncSchema }, (c) => c.json(c.body));

    const addr = await startServer(app);

    const zOk = await fetch(`${addr.url}/zod`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ title: 'Hello', count: 5 }),
    });
    expect(zOk.status).toBe(200);
    expect(await zOk.json()).toEqual({ ok: true, title: 'Hello', count: 5 });

    const zBad = await fetch(`${addr.url}/zod`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ title: 'x', count: -1 }),
    });
    expect(zBad.status).toBe(400);

    const vOk = await fetch(`${addr.url}/valibot`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ tag: 'fast' }),
    });
    expect(vOk.status).toBe(200);
    expect(await vOk.json()).toEqual({ ok: true, tag: 'fast' });

    const aOk = await fetch(`${addr.url}/async-schema`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ token: 'tok_abc' }),
    });
    expect(aOk.status).toBe(200);
    expect(await aOk.json()).toEqual({ token: 'tok_abc', verified: true });

    const aBad = await fetch(`${addr.url}/async-schema`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ token: 'bad' }),
    });
    expect(aBad.status).toBe(400);
  });

  it('isolates concurrent async handlers, supports middleware, custom errors, sub-routers, and typed client', async () => {
    const sub = createServer().get('/health', () => ({ ok: true }));

    const app = createServer()
      .use(async (c, next) => {
        c.header('x-mw', 'active');
        if (c.headers['x-block'] === '1') {
          return c.json({ error: 'Blocked' }, 403);
        }
        return next();
      })
      .onError((err, c) =>
        c.json({ handled: true, msg: err instanceof Error ? err.message : 'unknown' }, 500),
      )
      .notFound((c) => c.json({ custom404: true, path: c.path }, 404))
      .route('/api/v1', sub)
      .get('/delay/:id', async (c) => {
        const ms = c.params.id === 'slow' ? 30 : 5;
        await new Promise((r) => setTimeout(r, ms));
        return c.json({ id: c.params.id });
      })
      .get('/boom', () => {
        throw new Error('kaboom');
      })
      .post(
        '/echo/:id',
        {
          params: s.object({ id: s.coerce.number().int().positive() }),
          body: s.object({ msg: s.string() }),
          response: s.object({ id: s.number(), msg: s.string() }),
        },
        (c) => c.json({ id: c.params.id, msg: c.body.msg }),
      );

    const addr = await startServer(app);

    // Concurrent async isolation
    const [slowRes, fastRes] = await Promise.all([
      fetch(`${addr.url}/delay/slow`).then((r) => r.json()),
      fetch(`${addr.url}/delay/fast`).then((r) => r.json()),
    ]);
    expect(slowRes).toEqual({ id: 'slow' });
    expect(fastRes).toEqual({ id: 'fast' });

    // Middleware header + short-circuit
    const blocked = await fetch(`${addr.url}/api/v1/health`, {
      headers: { 'x-block': '1' },
    });
    expect(blocked.status).toBe(403);
    expect(blocked.headers.get('x-mw')).toBe('active');

    // Sub-router
    const health = await fetch(`${addr.url}/api/v1/health`);
    expect(health.status).toBe(200);
    expect(await health.json()).toEqual({ ok: true });

    // Error handler
    const boom = await fetch(`${addr.url}/boom`);
    expect(boom.status).toBe(500);
    expect(await boom.json()).toEqual({ handled: true, msg: 'kaboom' });

    // Custom 404
    const nf = await fetch(`${addr.url}/missing/path`);
    expect(nf.status).toBe(404);
    expect(await nf.json()).toEqual({ custom404: true, path: '/missing/path' });

    // Typed RPC client
    const client = createClient<typeof app>(addr.url);
    const echo = await client.request('POST /echo/:id', {
      params: { id: '7' },
      body: { msg: 'hello rpc' },
    });
    expect(echo.status).toBe(200);
    expect(echo.data).toEqual({ id: 7, msg: 'hello rpc' });
  });

  it('handles HTTP/1.1 chunked encoding, pipelining, and maxBodyBytes 413', async () => {
    const app = createServer({ maxBodyBytes: 1024 }).post(
      '/chunked',
      { body: s.object({ hello: s.string() }) },
      (c) => c.json(c.body),
    ).get('/p', () => 'ok');

    const addr = await startServer(app);

    // Raw TCP chunked + pipelined test
    const rawResponse = await new Promise<string>((resolve, reject) => {
      const sock = net.createConnection({ host: addr.host, port: addr.port }, () => {
        const chunk1 = '{"hel';
        const chunk2 = 'lo":"world"}';
        const req1 =
          `POST /chunked HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n` +
          `${chunk1.length.toString(16)}\r\n${chunk1}\r\n` +
          `${chunk2.length.toString(16)}\r\n${chunk2}\r\n` +
          `0\r\n\r\n`;
        const req2 = `GET /p HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n`;
        sock.write(req1 + req2);
      });
      let data = '';
      sock.on('data', (d) => {
        data += d.toString('utf8');
      });
      sock.on('end', () => resolve(data));
      sock.on('error', reject);
    });

    expect(rawResponse).toContain('{"hello":"world"}');
    expect(rawResponse).toContain('\r\n\r\nok');

    // Payload exceeding maxBodyBytes -> 413
    const tooBig = await fetch(`${addr.url}/chunked`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ hello: 'a'.repeat(2000) }),
    });
    expect(tooBig.status).toBe(413);
  });

  it('supports minimal ergonomic API: rpp(), plain returns, route status, httpError, listen(port), and client shortcuts', async () => {
    const CreateUser = s.object({
      name: s.string().min(1),
      email: s.email(),
      age: s.int().min(0).optional(),
    });

    const app = rpp()
      .get('/ping', () => 'pong')
      .get('/users/:id', ({ params }) => {
        if (params.id === '0') throw httpError(404, 'User not found', { id: params.id });
        return { id: params.id, name: `User ${params.id}` };
      })
      .post('/users', { body: CreateUser, status: 201 }, ({ body }) => ({
        id: 1,
        ...body,
      }));

    activeServers.push(app);
    const addr = await app.listen(0);

    const client = createClient<typeof app>(addr.url);

    const ping = await client.get('/ping');
    expect(ping.status).toBe(200);
    expect(ping.data).toBe('pong');

    const user = await client.get('/users/:id', { params: { id: '42' } });
    expect(user.status).toBe(200);
    expect(user.data).toEqual({ id: '42', name: 'User 42' });

    const missing = await client.get('/users/:id', { params: { id: '0' } });
    expect(missing.status).toBe(404);
    expect(missing.data).toEqual({ error: 'User not found', details: { id: '0' } });

    const created = await client.post('/users', {
      body: { name: 'Dominic', email: 'dom@example.com', age: 32 },
    });
    expect(created.status).toBe(201);
    expect(created.data).toEqual({
      id: 1,
      name: 'Dominic',
      email: 'dom@example.com',
      age: 32,
    });
  });
});
