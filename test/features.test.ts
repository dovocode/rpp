import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import * as http2 from 'node:http2';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as zlib from 'node:zlib';
import { afterAll, describe, expect, it } from 'vitest';
import { createClient, fetchHttp3, rpp, s } from '../src/index.js';

function h2Get(
  client: http2.ClientHttp2Session,
  path: string,
  headers: Record<string, string> = {},
): Promise<{ status: number; headers: http2.IncomingHttpHeaders; buf: Buffer }> {
  return new Promise((resolve, reject) => {
    const req = client.request({ ':method': 'GET', ':path': path, ...headers });
    let status = 0;
    let resHeaders: http2.IncomingHttpHeaders = {};
    const chunks: Buffer[] = [];
    req.on('response', (h) => {
      status = Number(h[':status'] ?? 0);
      resHeaders = h;
    });
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => resolve({ status, headers: resHeaders, buf: Buffer.concat(chunks) }));
    req.on('error', reject);
    req.end();
  });
}

describe('Typed sub-routers, scoped middleware, and context variables', () => {
  it('supports path-scoped middleware, per-route middleware, typed c.set/c.get/c.var, route(), basePath(), and group()', async () => {
    type Vars = { userId: string; role: string; trace: string[] };

    const adminSub = rpp<Vars>()
      .use(async (c, next) => {
        c.set('role', 'admin');
        const trace = c.get('trace') ?? [];
        trace.push('sub-admin');
        c.set('trace', trace);
        return next();
      })
      .get('/stats', (c) => ({
        userId: c.get('userId'),
        role: c.var.role,
        trace: c.var.trace,
      }));

    const app = rpp<Vars>()
      .use('/admin/*', async (c, next) => {
        c.set('userId', c.reqHeader('x-user') ?? 'anon');
        c.set('trace', ['scope-admin']);
        return next();
      })
      .get('/public', (c) => ({
        userId: c.get('userId') ?? null,
        trace: c.get('trace') ?? [],
      }))
      .route('/admin', adminSub)
      .group('/v1', (v1) =>
        v1
          .use(async (c, next) => {
            c.set('trace', ['group-v1']);
            return next();
          })
          .get(
            '/items/:id',
            {
              use: [
                async (c, next) => {
                  const t = c.get('trace') ?? [];
                  t.push('route-mw');
                  c.set('trace', t);
                  return next();
                },
              ],
            },
            (c) => ({
              id: c.params.id,
              trace: c.var.trace,
            }),
          ),
      );

    const server = await app.listen(0);
    try {
      const client = createClient<typeof app>(server.url);

      // Unrelated route skips /admin/* middleware completely
      const pubRes = await client.get('/public');
      expect(pubRes.status).toBe(200);
      expect(pubRes.data).toEqual({ userId: null, trace: [] });

      // Mounted sub-app runs both parent /admin/* and sub-app middleware
      const adminRes = await fetch(`${server.url}/admin/stats`, {
        headers: { 'x-user': 'u_7' },
      });
      expect(adminRes.status).toBe(200);
      expect(await adminRes.json()).toEqual({
        userId: 'u_7',
        role: 'admin',
        trace: ['scope-admin', 'sub-admin'],
      });

      // group() + per-route middleware with full typed client inference
      const itemRes = await client.get('/v1/items/:id', { params: { id: '42' } });
      expect(itemRes.status).toBe(200);
      expect(itemRes.data).toEqual({
        id: '42',
        trace: ['group-v1', 'route-mw'],
      });
    } finally {
      await app.close();
    }

    // basePath() typed prefixing
    const api = rpp()
      .basePath('/api/v2')
      .get('/users/:id', (c) => ({ id: c.params.id, ok: true }));
    const res = await api.request('/api/v2/users/99');
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ id: '99', ok: true });
  });
});

describe('Rust-native static file serving and Brotli / Zstd compression', () => {
  const tempRoot = mkdtempSync(join(tmpdir(), 'rpp-static-'));
  const pubDir = join(tempRoot, 'public');
  mkdirSync(pubDir, { recursive: true });
  writeFileSync(join(tempRoot, 'secret.txt'), 'TOP-SECRET');
  writeFileSync(join(pubDir, 'index.html'), '<h1>Hello RPP Static</h1>');
  writeFileSync(join(pubDir, 'app.js'), 'console.log("hello rpp");');
  writeFileSync(join(pubDir, '.env'), 'API_KEY=hidden');
  const helloTxt = '0123456789abcdefghijklmnopqrstuvwxyz';
  writeFileSync(join(pubDir, 'data.txt'), helloTxt);
  const precompRaw = 'Precompressed brotli asset payload '.repeat(40);
  writeFileSync(join(pubDir, 'bundle.js'), precompRaw);
  writeFileSync(join(pubDir, 'bundle.js.br'), zlib.brotliCompressSync(Buffer.from(precompRaw)));

  afterAll(() => {
    rmSync(tempRoot, { recursive: true, force: true });
  });

  it('serves static files natively across HTTP/1.1, HTTP/2, and HTTP/3 with ETag/304, Range/206, precompressed .br, and traversal protection', async () => {
    const app = rpp({ tls: { selfSigned: true }, http2: true, http3: true })
      .static('/assets', pubDir, { maxAge: 3600, immutable: true, dotfiles: 'deny' })
      .get('/api/ping', () => 'pong');

    const server = await app.listen(0);
    try {
      const ca = server.certPem!;
      const h2 = http2.connect(server.url, { ca, rejectUnauthorized: true });
      try {
        // Directory index.html
        const idx = await h2Get(h2, '/assets');
        expect(idx.status).toBe(200);
        expect(idx.headers['content-type']).toBe('text/html; charset=utf-8');
        expect(idx.headers['cache-control']).toBe('public, max-age=3600, immutable');
        expect(idx.headers['etag']).toMatch(/^W\/"/);
        expect(idx.buf.toString('utf8')).toBe('<h1>Hello RPP Static</h1>');

        // Conditional 304 Not Modified via If-None-Match
        const notMod = await h2Get(h2, '/assets', {
          'if-none-match': String(idx.headers['etag']),
        });
        expect(notMod.status).toBe(304);
        expect(notMod.buf.length).toBe(0);

        // Byte Range 206 Partial Content
        const partial = await h2Get(h2, '/assets/data.txt', { range: 'bytes=0-9' });
        expect(partial.status).toBe(206);
        expect(partial.headers['content-range']).toBe(`bytes 0-9/${helloTxt.length}`);
        expect(partial.buf.toString('utf8')).toBe('0123456789');

        // Invalid range -> 416
        const badRange = await h2Get(h2, '/assets/data.txt', { range: 'bytes=9999-10000' });
        expect(badRange.status).toBe(416);

        // Precompressed .br sibling
        const brRes = await h2Get(h2, '/assets/bundle.js', { 'accept-encoding': 'br, gzip' });
        expect(brRes.status).toBe(200);
        expect(brRes.headers['content-encoding']).toBe('br');
        expect(zlib.brotliDecompressSync(brRes.buf).toString('utf8')).toBe(precompRaw);

        // Dotfile deny & traversal blocked
        const dotRes = await h2Get(h2, '/assets/.env');
        expect(dotRes.status).toBe(403);
        const travRes = await h2Get(h2, '/assets/%2e%2e/secret.txt');
        expect(travRes.status).toBe(403);
      } finally {
        h2.close();
      }

      // HTTP/3 static file check
      const h3Res = await fetchHttp3(`${server.url}/assets/app.js`, { ca });
      expect(h3Res.status).toBe(200);
      expect(h3Res.headers['content-type']).toBe('text/javascript; charset=utf-8');
      expect(h3Res.text()).toBe('console.log("hello rpp");');
    } finally {
      await app.close();
    }
  });

  it('compresses responses with Brotli (br) and Zstd (zstd) natively in Rust', async () => {
    const payload = { items: Array.from({ length: 120 }, (_, i) => ({ id: i, label: 'compress-me-rpp' })) };
    const app = rpp()
      .compress({ threshold: 256, level: 4 })
      .get('/big', () => payload);

    const server = await app.listen(0);
    try {
      // Brotli
      const brRes = await new Promise<{ headers: Record<string, string | undefined>; buf: Buffer }>((resolve, reject) => {
        import('node:http').then((http) => {
          http.get(
            `${server.url}/big`,
            { headers: { 'accept-encoding': 'br, gzip' } },
            (res) => {
              const chunks: Buffer[] = [];
              res.on('data', (c: Buffer) => chunks.push(c));
              res.on('end', () =>
                resolve({
                  headers: res.headers as Record<string, string | undefined>,
                  buf: Buffer.concat(chunks),
                }),
              );
            },
          ).on('error', reject);
        });
      });
      expect(brRes.headers['content-encoding']).toBe('br');
      expect(JSON.parse(zlib.brotliDecompressSync(brRes.buf).toString('utf8'))).toEqual(payload);

      // Zstd
      const zstdRes = await new Promise<{ headers: Record<string, string | undefined>; buf: Buffer }>((resolve, reject) => {
        import('node:http').then((http) => {
          http.get(
            `${server.url}/big`,
            { headers: { 'accept-encoding': 'zstd' } },
            (res) => {
              const chunks: Buffer[] = [];
              res.on('data', (c: Buffer) => chunks.push(c));
              res.on('end', () =>
                resolve({
                  headers: res.headers as Record<string, string | undefined>,
                  buf: Buffer.concat(chunks),
                }),
              );
            },
          ).on('error', reject);
        });
      });
      expect(zstdRes.headers['content-encoding']).toBe('zstd');
      if (typeof (zlib as any).zstdDecompressSync === 'function') {
        expect(
          JSON.parse((zlib as any).zstdDecompressSync(zstdRes.buf).toString('utf8')),
        ).toEqual(payload);
      } else {
        // Zstd magic frame bytes 0x28 0xB5 0x2F 0xFD
        expect(zstdRes.buf[0]).toBe(0x28);
        expect(zstdRes.buf[1]).toBe(0xb5);
        expect(zstdRes.buf[2]).toBe(0x2f);
        expect(zstdRes.buf[3]).toBe(0xfd);
      }
    } finally {
      await app.close();
    }
  });
});

describe('Streaming, SSE, and native Rust WebSockets', () => {
  it('streams chunked responses and SSE events across HTTP/1.1, HTTP/2, and HTTP/3', async () => {
    const app = rpp({ tls: { selfSigned: true }, http2: true, http3: true })
      .get('/stream', (c) =>
        c.stream(async (w) => {
          w.write('chunk-1:');
          await new Promise((r) => setTimeout(r, 10));
          w.write('chunk-2:');
          w.writeln('done');
        }),
      )
      .get('/events', (c) =>
        c.sse(async (sse) => {
          sse.comment('connected');
          sse.send({ id: '1', event: 'token', data: { text: 'Hello' } });
          await new Promise((r) => setTimeout(r, 10));
          sse.send({ id: '2', event: 'token', data: { text: 'World' } });
        }),
      );

    const server = await app.listen(0);
    try {
      const ca = server.certPem!;

      // HTTP/2 streaming + SSE
      const h2 = http2.connect(server.url, { ca, rejectUnauthorized: true });
      try {
        const sRes = await h2Get(h2, '/stream');
        expect(sRes.status).toBe(200);
        expect(sRes.buf.toString('utf8')).toBe('chunk-1:chunk-2:done\n');

        const eRes = await h2Get(h2, '/events');
        expect(eRes.status).toBe(200);
        expect(eRes.headers['content-type']).toBe('text/event-stream; charset=utf-8');
        const body = eRes.buf.toString('utf8');
        expect(body).toContain(': connected\n\n');
        expect(body).toContain('id: 1\nevent: token\ndata: {"text":"Hello"}\n\n');
        expect(body).toContain('id: 2\nevent: token\ndata: {"text":"World"}\n\n');
      } finally {
        h2.close();
      }

      // HTTP/3 streaming + SSE
      const h3Stream = await fetchHttp3(`${server.url}/stream`, { ca });
      expect(h3Stream.status).toBe(200);
      expect(h3Stream.text()).toBe('chunk-1:chunk-2:done\n');

      const h3Sse = await fetchHttp3(`${server.url}/events`, { ca });
      expect(h3Sse.status).toBe(200);
      expect(h3Sse.headers['content-type']).toBe('text/event-stream; charset=utf-8');
      expect(h3Sse.text()).toContain('event: token');
    } finally {
      await app.close();
    }

    // Plain HTTP/1.1 chunked streaming + SSE
    const plain = rpp()
      .get('/stream', (c) =>
        c.stream(async (w) => {
          w.write('h1-a:');
          await new Promise((r) => setTimeout(r, 5));
          w.writeln('h1-b');
        }),
      )
      .get('/events', (c) =>
        c.sse((sse) => {
          sse.send({ event: 'msg', data: { ok: true } });
        }),
      );
    const plainSrv = await plain.listen(0);
    try {
      const r1 = await fetch(`${plainSrv.url}/stream`);
      expect(r1.status).toBe(200);
      expect(await r1.text()).toBe('h1-a:h1-b\n');

      const r2 = await fetch(`${plainSrv.url}/events`);
      expect(r2.status).toBe(200);
      expect(r2.headers.get('content-type')).toBe('text/event-stream; charset=utf-8');
      expect(await r2.text()).toBe('event: msg\ndata: {"ok":true}\n\n');
    } finally {
      await plain.close();
    }
  });

  it('serves native Rust RFC 6455 WebSockets with typed params, text/binary frames, and Rust pub/sub', async () => {
    const closeLog: Array<{ room: string; code: number }> = [];

    const app = rpp().ws('/chat/:room', {
      open(ws) {
        ws.subscribe(ws.params.room);
        ws.data.user = ws.query.user ?? 'guest';
        ws.send(JSON.stringify({ joined: ws.params.room, user: ws.data.user }));
      },
      message(ws, data, isBinary) {
        if (isBinary) {
          // Echo binary reversed
          const bytes = new Uint8Array(data as Uint8Array).reverse();
          ws.send(bytes);
          return;
        }
        const msg = String(data);
        if (msg.startsWith('pub:')) {
          ws.publish(ws.params.room, `${ws.data.user}:${msg.slice(4)}`);
        } else {
          ws.send(`echo:${msg}`);
        }
      },
      close(ws, code) {
        closeLog.push({ room: ws.params.room, code });
      },
    });

    const server = await app.listen(0);
    try {
      const wsUrl = (user: string) => `ws://127.0.0.1:${server.port}/chat/general?user=${user}`;

      const connectClient = (url: string) =>
        new Promise<{ ws: WebSocket; msgs: Array<string | Uint8Array> }>((resolve, reject) => {
          const ws = new WebSocket(url);
          ws.binaryType = 'arraybuffer';
          const msgs: Array<string | Uint8Array> = [];
          ws.addEventListener('message', (ev) => {
            if (typeof ev.data === 'string') msgs.push(ev.data);
            else msgs.push(new Uint8Array(ev.data as ArrayBuffer));
          });
          ws.addEventListener('open', () => resolve({ ws, msgs }));
          ws.addEventListener('error', reject);
        });

      const waitForCount = async (arr: unknown[], n: number) => {
        const deadline = Date.now() + 2000;
        while (arr.length < n && Date.now() < deadline) {
          await new Promise((r) => setTimeout(r, 10));
        }
        expect(arr.length).toBeGreaterThanOrEqual(n);
      };

      const a = await connectClient(wsUrl('alice'));
      const b = await connectClient(wsUrl('bob'));
      try {
        await waitForCount(a.msgs, 1);
        await waitForCount(b.msgs, 1);
        expect(JSON.parse(a.msgs[0] as string)).toEqual({ joined: 'general', user: 'alice' });
        expect(JSON.parse(b.msgs[0] as string)).toEqual({ joined: 'general', user: 'bob' });

        // Text echo
        a.ws.send('hello');
        await waitForCount(a.msgs, 2);
        expect(a.msgs[1]).toBe('echo:hello');

        // Binary echo (reversed)
        a.ws.send(new Uint8Array([1, 2, 3, 4]));
        await waitForCount(a.msgs, 3);
        expect(Array.from(a.msgs[2] as Uint8Array)).toEqual([4, 3, 2, 1]);

        // Rust pub/sub from alice -> bob receives, alice does not
        a.ws.send('pub:hi-room');
        await waitForCount(b.msgs, 2);
        expect(b.msgs[1]).toBe('alice:hi-room');
        expect(a.msgs.length).toBe(3);

        // Server-wide app.publish() -> both receive!
        const delivered = app.publish('general', 'server-announcement');
        expect(delivered).toBe(2);
        await waitForCount(a.msgs, 4);
        await waitForCount(b.msgs, 3);
        expect(a.msgs[3]).toBe('server-announcement');
        expect(b.msgs[2]).toBe('server-announcement');
      } finally {
        a.ws.close(1000, 'bye');
        b.ws.close(1000, 'bye');
      }

      const deadline = Date.now() + 2000;
      while (closeLog.length < 2 && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 10));
      }
      expect(closeLog.length).toBe(2);
      expect(closeLog[0]!.room).toBe('general');
    } finally {
      await app.close();
    }
  });
});

describe('OpenAPI 3.1, in-memory app.request(), and c.ip with trustProxy', () => {
  it('generates OpenAPI 3.1.0 spec + docs UI and serves them via app.request() without binding a port', async () => {
    const CreateUser = s.object({
      name: s.string().min(2).max(50),
      email: s.email(),
      age: s.int().min(18).optional(),
    });
    const UserOut = s.object({
      id: s.int(),
      name: s.string(),
      email: s.email(),
    });

    const app = rpp({ trustProxy: true })
      .get(
        '/users/:id',
        {
          summary: 'Fetch user by ID',
          tags: ['users'],
          query: s.object({ verbose: s.string().optional() }),
          response: UserOut,
        },
        (c) => ({ id: Number(c.params.id), name: 'Ada', email: 'ada@example.com' }),
      )
      .post(
        '/users',
        {
          summary: 'Create user',
          tags: ['users'],
          status: 201,
          body: CreateUser,
          response: UserOut,
        },
        (c) => ({ id: 1, name: c.body.name, email: c.body.email }),
      )
      .get('/whoami', (c) => ({ ip: c.ip }))
      .get('/inmem-sse', (c) =>
        c.sse((sse) => {
          sse.send({ event: 'ping', data: 'ok' });
        }),
      )
      .docs('/docs', { title: 'Test RPP API', version: '2.0.0' });

    // OpenAPI 3.1 spec generation
    const spec = app.openapi({ title: 'Test RPP API', version: '2.0.0' }) as any;
    expect(spec.openapi).toBe('3.1.0');
    expect(spec.info).toEqual({ title: 'Test RPP API', version: '2.0.0' });
    expect(spec.paths['/users/{id}'].get.summary).toBe('Fetch user by ID');
    expect(spec.paths['/users/{id}'].get.parameters).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ name: 'id', in: 'path', required: true }),
        expect.objectContaining({ name: 'verbose', in: 'query', required: false }),
      ]),
    );
    expect(spec.paths['/users'].post.requestBody.content['application/json'].schema).toMatchObject({
      type: 'object',
      required: ['name', 'email'],
    });

    // In-memory app.request() (zero TCP sockets!)
    const specRes = await app.request('/openapi.json');
    expect(specRes.status).toBe(200);
    expect((await specRes.json()).openapi).toBe('3.1.0');

    const docsRes = await app.request('/docs');
    expect(docsRes.status).toBe(200);
    expect(await docsRes.text()).toContain('Test RPP API');

    const postOk = await app.request('/users', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ name: 'Grace', email: 'grace@example.com' }),
    });
    expect(postOk.status).toBe(201);
    expect(await postOk.json()).toEqual({ id: 1, name: 'Grace', email: 'grace@example.com' });

    const postBad = await app.request('/users', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ name: 'A', email: 'invalid' }),
    });
    expect(postBad.status).toBe(400);

    // trustProxy in app.request()
    const ipRes = await app.request('/whoami', {
      headers: { 'x-forwarded-for': '203.0.113.42, 10.0.0.1' },
    });
    expect(await ipRes.json()).toEqual({ ip: '203.0.113.42' });

    // In-memory SSE stream
    const sseRes = await app.request('/inmem-sse');
    expect(sseRes.status).toBe(200);
    expect(await sseRes.text()).toBe('event: ping\ndata: ok\n\n');

    // Real TCP server c.ip + trustProxy verification
    const server = await app.listen(0);
    try {
      const direct = await fetch(`${server.url}/whoami`);
      expect(await direct.json()).toEqual({ ip: '127.0.0.1' });

      const proxied = await fetch(`${server.url}/whoami`, {
        headers: { 'x-forwarded-for': '198.51.100.77, 127.0.0.1' },
      });
      expect(await proxied.json()).toEqual({ ip: '198.51.100.77' });
    } finally {
      await app.close();
    }
  });
});
