import { createHash, generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import http2 from 'node:http2';
import net from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import {
  BaseSchema,
  createClient,
  createRedisRateLimitStore,
  detectLinuxLibc,
  fetchHttp3,
  getNativeBinaryName,
  jwt,
  rpp,
  s,
  type Branded,
  type RateLimitStore,
  type RedisLikeClient,
} from '../src/index.js';
import { RppAdapter } from '../src/nestjs/index.js';

describe('HTTP/1.1 Slowloris timeouts & Expect: 100-continue', () => {
  it('returns 408 Request Timeout when headers trickle past headerTimeoutMs', async () => {
    const app = rpp({ headerTimeoutMs: 120, bodyTimeoutMs: 500 }).get('/ping', () => 'pong');
    const addr = await app.listen(0);
    try {
      const rawResponse = await new Promise<string>((resolve, reject) => {
        const sock = net.connect(addr.port, addr.host);
        let data = '';
        sock.on('connect', () => {
          // Send incomplete headers and trickle bytes slowly without finishing \r\n\r\n
          sock.write('GET /ping HTTP/1.1\r\nHost: localhost\r\n');
          const iv = setInterval(() => {
            if (!sock.destroyed) sock.write('X-Slow: a\r\n');
          }, 40);
          sock.on('close', () => clearInterval(iv));
        });
        sock.on('data', (chunk) => {
          data += chunk.toString('utf8');
        });
        sock.on('close', () => resolve(data));
        sock.on('error', (err: NodeJS.ErrnoException) => {
          if (data.includes('408') || err.code === 'ECONNRESET' || err.code === 'EPIPE') {
            resolve(data);
          } else {
            reject(err);
          }
        });
      });
      expect(rawResponse).toContain('HTTP/1.1 408 Request Timeout');
    } finally {
      await app.close({ timeoutMs: 500 });
    }
  });

  it('returns 408 Request Timeout when body trickles past bodyTimeoutMs', async () => {
    const app = rpp({ headerTimeoutMs: 500, bodyTimeoutMs: 140 }).post('/upload', (c) => ({
      len: String(c.body ?? '').length,
    }));
    const addr = await app.listen(0);
    try {
      const rawResponse = await new Promise<string>((resolve, reject) => {
        const sock = net.connect(addr.port, addr.host);
        let data = '';
        sock.on('connect', () => {
          sock.write(
            'POST /upload HTTP/1.1\r\nHost: localhost\r\nContent-Type: text/plain\r\nContent-Length: 1000\r\n\r\nabc',
          );
          const iv = setInterval(() => {
            if (!sock.destroyed) sock.write('x');
          }, 45);
          sock.on('close', () => clearInterval(iv));
        });
        sock.on('data', (chunk) => {
          data += chunk.toString('utf8');
        });
        sock.on('close', () => resolve(data));
        sock.on('error', (err: NodeJS.ErrnoException) => {
          if (data.includes('408') || err.code === 'ECONNRESET' || err.code === 'EPIPE') {
            resolve(data);
          } else {
            reject(err);
          }
        });
      });
      expect(rawResponse).toContain('HTTP/1.1 408 Request Timeout');
    } finally {
      await app.close({ timeoutMs: 500 });
    }
  });

  it('replies 100 Continue for Expect: 100-continue and rejects oversize with 413 first', async () => {
    const app = rpp({ maxBodyBytes: 64 }).post('/echo', (c) => ({ body: c.body }));
    const addr = await app.listen(0);
    try {
      // Valid body: waits for 100 Continue before sending payload
      const okWire = await new Promise<string>((resolve, reject) => {
        const sock = net.connect(addr.port, addr.host);
        let data = '';
        let sentBody = false;
        sock.on('connect', () => {
          sock.write(
            'POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Type: text/plain\r\nContent-Length: 11\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n',
          );
        });
        sock.on('data', (chunk) => {
          data += chunk.toString('utf8');
          if (!sentBody && data.includes('HTTP/1.1 100 Continue\r\n\r\n')) {
            sentBody = true;
            sock.write('hello world');
          }
        });
        sock.on('end', () => resolve(data));
        sock.on('error', reject);
      });
      expect(okWire).toContain('HTTP/1.1 100 Continue\r\n\r\n');
      expect(okWire).toContain('HTTP/1.1 200 OK');
      expect(okWire).toContain('"hello world"');

      // Oversize body: must get 413 WITHOUT 100 Continue
      const errWire = await new Promise<string>((resolve, reject) => {
        const sock = net.connect(addr.port, addr.host);
        let data = '';
        sock.on('connect', () => {
          sock.write(
            'POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 500\r\nExpect: 100-continue\r\n\r\n',
          );
        });
        sock.on('data', (chunk) => {
          data += chunk.toString('utf8');
        });
        sock.on('end', () => resolve(data));
        sock.on('error', reject);
      });
      expect(errWire).not.toContain('100 Continue');
      expect(errWire).toContain('HTTP/1.1 413 Payload Too Large');
    } finally {
      await app.close({ timeoutMs: 500 });
    }
  });
});

describe('Duplicate request headers (HTTP/1.1 & HTTP/2)', () => {
  it('joins duplicate Cookie headers with "; " and other headers with ", "', async () => {
    const app = rpp({ http2: true }).get('/hdrs', (c) => ({
      cookie: c.reqHeader('cookie'),
      cookies: c.cookies,
      custom: c.reqHeader('x-multi'),
    }));
    const addr = await app.listen(0);
    try {
      // Raw HTTP/1.1 with split Cookie + X-Multi headers
      const h1Raw = await new Promise<string>((resolve, reject) => {
        const sock = net.connect(addr.port, addr.host);
        let data = '';
        sock.on('connect', () => {
          sock.write(
            'GET /hdrs HTTP/1.1\r\nHost: localhost\r\nCookie: a=1\r\nCookie: b=2\r\nX-Multi: one\r\nX-Multi: two\r\nConnection: close\r\n\r\n',
          );
        });
        sock.on('data', (chunk) => (data += chunk.toString('utf8')));
        sock.on('end', () => resolve(data));
        sock.on('error', reject);
      });
      const h1Json = JSON.parse(h1Raw.split('\r\n\r\n')[1]!);
      expect(h1Json.cookie).toBe('a=1; b=2');
      expect(h1Json.cookies).toEqual({ a: '1', b: '2' });
      expect(h1Json.custom).toBe('one, two');

      // HTTP/2 (h2c) with RFC 9113 split cookie headers
      const client = http2.connect(`http://${addr.host}:${addr.port}`);
      const h2Body = await new Promise<string>((resolve, reject) => {
        const req = client.request({
          ':path': '/hdrs',
          ':method': 'GET',
          cookie: ['x=10', 'y=20'],
          'x-multi': ['alpha', 'beta'],
        });
        let out = '';
        req.on('data', (c) => (out += c.toString('utf8')));
        req.on('end', () => resolve(out));
        req.on('error', reject);
        req.end();
      });
      client.close();
      const h2Json = JSON.parse(h2Body);
      expect(h2Json.cookie).toBe('x=10; y=20');
      expect(h2Json.cookies).toEqual({ x: '10', y: '20' });
      expect(h2Json.custom).toBe('alpha, beta');
    } finally {
      await app.close({ timeoutMs: 500 });
    }
  });
});

describe('Per-stream c.signal cancellation on HTTP/2 & HTTP/3', () => {
  it('aborts c.signal on HTTP/2 RST_STREAM without closing the connection', async () => {
    let aborted = false;
    let resolveAborted!: () => void;
    const abortedPromise = new Promise<void>((r) => (resolveAborted = r));

    const app = rpp({ http2: true })
      .get('/slow', async (c) => {
        c.signal.addEventListener('abort', () => {
          aborted = true;
          resolveAborted();
        });
        await new Promise((r) => setTimeout(r, 4000));
        return { done: true };
      })
      .get('/ok', () => ({ alive: true }));

    const addr = await app.listen(0);
    const client = http2.connect(`http://${addr.host}:${addr.port}`);
    try {
      const slowReq = client.request({ ':path': '/slow', ':method': 'GET' });
      slowReq.on('error', () => {});
      slowReq.end();

      // Cancel just this H2 stream via RST_STREAM
      setTimeout(() => slowReq.close(http2.constants.NGHTTP2_CANCEL), 40);

      await Promise.race([
        abortedPromise,
        new Promise((_, rej) => setTimeout(() => rej(new Error('H2 c.signal did not abort')), 1500)),
      ]);
      expect(aborted).toBe(true);

      // Connection itself must remain healthy for other streams!
      const okBody = await new Promise<string>((resolve, reject) => {
        const req = client.request({ ':path': '/ok', ':method': 'GET' });
        let data = '';
        req.on('data', (d) => (data += d.toString('utf8')));
        req.on('end', () => resolve(data));
        req.on('error', reject);
        req.end();
      });
      expect(JSON.parse(okBody)).toEqual({ alive: true });
    } finally {
      client.close();
      await app.close({ timeoutMs: 500 });
    }
  });

  it('aborts c.signal on HTTP/3 QUIC stream cancellation (STOP_SENDING)', async () => {
    let aborted = false;
    let resolveAborted!: () => void;
    const abortedPromise = new Promise<void>((r) => (resolveAborted = r));

    const app = rpp({ tls: { selfSigned: true }, http3: true }).get('/slow-h3', async (c) => {
      c.signal.addEventListener('abort', () => {
        aborted = true;
        resolveAborted();
      });
      await new Promise((r) => setTimeout(r, 4000));
      return { done: true };
    });

    const addr = await app.listen(0);
    try {
      await expect(
        fetchHttp3(`${addr.url}/slow-h3`, { ca: addr.certPem, timeoutMs: 80 }),
      ).rejects.toThrow(/timed out/i);

      await Promise.race([
        abortedPromise,
        new Promise((_, rej) => setTimeout(() => rej(new Error('H3 c.signal did not abort')), 1500)),
      ]);
      expect(aborted).toBe(true);
    } finally {
      await app.close({ timeoutMs: 500 });
    }
  });
});

describe('Streaming request bodies (c.bodyStream()) across H1, H2, H3 & app.request()', () => {
  it('streams payloads larger than maxBodyBytes across HTTP/1.1 (Content-Length & chunked), HTTP/2, HTTP/3, and app.request()', async () => {
    const app = rpp({
      maxBodyBytes: 4096, // Deliberately tiny buffered cap; streaming route bypasses it!
      tls: { selfSigned: true },
      http2: true,
      http3: true,
    }).post('/stream-upload', { streamBody: true }, async (c) => {
      const hash = createHash('sha256');
      let total = 0;
      let chunks = 0;
      const reader = c.bodyStream().getReader();
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.byteLength;
        chunks++;
        hash.update(value);
      }
      return { total, chunks, sha256: hash.digest('hex') };
    });

    const payload = Buffer.alloc(128 * 1024, 0x61); // 128 KB (> 32x maxBodyBytes!)
    for (let i = 0; i < payload.length; i += 97) payload[i] = i & 0xff;
    const expectedSha = createHash('sha256').update(payload).digest('hex');

    // 1. In-memory app.request()
    const memRes = await app.request('/stream-upload', {
      method: 'POST',
      body: payload,
      headers: { 'content-type': 'application/octet-stream' },
    });
    expect(memRes.status).toBe(200);
    expect(await memRes.json()).toMatchObject({ total: payload.length, sha256: expectedSha });

    // 2. Plain HTTP/1.1 (Content-Length + chunked)
    const plainApp = rpp({ maxBodyBytes: 4096, http2: true }).post(
      '/stream-upload',
      async (c) => {
        // Auto-detected via `c.bodyStream()` without even needing `{ streamBody: true }`!
        const hash = createHash('sha256');
        let total = 0;
        for await (const chunk of c.bodyStream() as any as AsyncIterable<Uint8Array>) {
          total += chunk.byteLength;
          hash.update(chunk);
        }
        return { total, sha256: hash.digest('hex') };
      },
    );
    const plainAddr = await plainApp.listen(0);
    try {
      // HTTP/1.1 Content-Length
      const h1Res = await fetch(`${plainAddr.url}/stream-upload`, {
        method: 'POST',
        body: payload,
        headers: { 'content-type': 'application/octet-stream' },
      });
      expect(h1Res.status).toBe(200);
      expect(await h1Res.json()).toEqual({ total: payload.length, sha256: expectedSha });

      // HTTP/1.1 Transfer-Encoding: chunked
      const chunkedWire = await new Promise<string>((resolve, reject) => {
        const sock = net.connect(plainAddr.port, plainAddr.host);
        let data = '';
        sock.on('connect', () => {
          sock.write(
            'POST /stream-upload HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n',
          );
          for (let off = 0; off < payload.length; off += 16384) {
            const slice = payload.subarray(off, Math.min(off + 16384, payload.length));
            sock.write(`${slice.length.toString(16)}\r\n`);
            sock.write(slice);
            sock.write('\r\n');
          }
          sock.write('0\r\n\r\n');
        });
        sock.on('data', (c) => (data += c.toString('utf8')));
        sock.on('end', () => resolve(data));
        sock.on('error', reject);
      });
      const chunkedJson = JSON.parse(chunkedWire.split('\r\n\r\n')[1]!);
      expect(chunkedJson).toEqual({ total: payload.length, sha256: expectedSha });

      // HTTP/2 h2c streaming upload
      const h2Client = http2.connect(`http://${plainAddr.host}:${plainAddr.port}`);
      const h2Resp = await new Promise<string>((resolve, reject) => {
        const req = h2Client.request({
          ':method': 'POST',
          ':path': '/stream-upload',
          'content-type': 'application/octet-stream',
        });
        let out = '';
        req.on('data', (d) => (out += d.toString('utf8')));
        req.on('end', () => resolve(out));
        req.on('error', reject);
        for (let off = 0; off < payload.length; off += 32768) {
          req.write(payload.subarray(off, Math.min(off + 32768, payload.length)));
        }
        req.end();
      });
      h2Client.close();
      expect(JSON.parse(h2Resp)).toEqual({ total: payload.length, sha256: expectedSha });
    } finally {
      await plainApp.close({ timeoutMs: 500 });
    }

    // 3. HTTP/3 QUIC streaming upload
    const h3Addr = await app.listen(0);
    try {
      const h3Res = await fetchHttp3(`${h3Addr.url}/stream-upload`, {
        method: 'POST',
        body: payload,
        headers: { 'content-type': 'application/octet-stream' },
        ca: h3Addr.certPem,
      });
      expect(h3Res.status).toBe(200);
      expect(h3Res.json()).toMatchObject({ total: payload.length, sha256: expectedSha });
    } finally {
      await app.close({ timeoutMs: 500 });
    }
  });
});

describe('app.request() & createClient(app) native middleware parity', () => {
  it('runs cors, helmet, requestId, rateLimit, and jwt (symmetric & asymmetric) in-memory', async () => {
    const ed = generateKeyPairSync('ed25519', {
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });

    const app = rpp()
      .requestId('x-trace-id')
      .cors({ origin: 'https://app.example', credentials: true, exposedHeaders: ['x-trace-id'] })
      .helmet()
      .rateLimit({ max: 3, windowMs: 60_000 })
      .jwt({ alg: 'EdDSA', publicKey: ed.publicKey, exclude: ['/public'], cookie: 'auth' })
      .get('/public', () => ({ ok: true }))
      .get('/me', (c) => ({ sub: c.jwt?.sub, trace: c.reqHeader('x-trace-id') }));

    // 1. CORS Preflight OPTIONS -> 204
    const pre = await app.request('/me', {
      method: 'OPTIONS',
      headers: {
        origin: 'https://app.example',
        'access-control-request-headers': 'authorization, content-type',
      },
    });
    expect(pre.status).toBe(204);
    expect(pre.headers.get('access-control-allow-origin')).toBe('https://app.example');
    expect(pre.headers.get('access-control-allow-credentials')).toBe('true');
    expect(pre.headers.get('x-content-type-options')).toBe('nosniff');
    expect(pre.headers.get('x-trace-id')).toBeTruthy();

    // 2. Excluded path works + carries helmet, CORS, requestId, rateLimit headers
    const pub = await app.request('/public', { headers: { origin: 'https://app.example' } });
    expect(pub.status).toBe(200);
    expect(pub.headers.get('x-frame-options')).toBe('DENY');
    expect(pub.headers.get('access-control-allow-origin')).toBe('https://app.example');
    expect(pub.headers.get('x-ratelimit-limit')).toBe('3');
    expect(pub.headers.get('x-ratelimit-remaining')).toBe('2');

    // 3. Protected path without token -> 401
    const unauth = await app.request('/me', { headers: { origin: 'https://app.example' } });
    expect(unauth.status).toBe(401);
    expect(unauth.headers.get('access-control-allow-origin')).toBe('https://app.example');

    // 4. Protected path with valid EdDSA JWT via createClient(app) -> 200
    const token = jwt.sign({ sub: 'user-99' }, ed.privateKey, { alg: 'EdDSA', expiresIn: 60 });
    const client = createClient(app, {
      headers: { authorization: `Bearer ${token}`, 'x-trace-id': 'trace-abc' },
    });
    const me = await client.get('/me');
    expect(me.status).toBe(200);
    expect(me.data).toEqual({ sub: 'user-99', trace: 'trace-abc' });

    // 5. 4th non-OPTIONS request triggers 429 rate limit
    const limited = await client.get('/me');
    expect(limited.status).toBe(429);
    expect(limited.headers.get('x-ratelimit-remaining')).toBe('0');
  });
});

describe('Linux musl detection', () => {
  it('detects gnu vs musl via env override, process.report, and Alpine/musl filesystem markers', () => {
    expect(detectLinuxLibc({ env: { RPP_LIBC: 'musl' } })).toBe('musl');
    expect(detectLinuxLibc({ env: { RPP_LIBC: 'gnu' } })).toBe('gnu');

    // glibc Node report
    expect(
      detectLinuxLibc({
        env: {},
        getReport: () => ({ header: { glibcVersionRuntime: '2.39' } }),
        fileExists: () => false,
      }),
    ).toBe('gnu');

    // Alpine container without glibcVersionRuntime
    expect(
      detectLinuxLibc({
        env: {},
        arch: 'x64',
        getReport: () => ({ header: {} }),
        fileExists: (p) => p === '/etc/alpine-release' || p === '/lib/ld-musl-x86_64.so.1',
      }),
    ).toBe('musl');

    // Bun/Deno on Alpine ARM64 (no process.report)
    expect(
      detectLinuxLibc({
        env: {},
        arch: 'arm64',
        getReport: undefined,
        fileExists: (p) => p === '/lib/ld-musl-aarch64.so.1',
      }),
    ).toBe('musl');

    expect(getNativeBinaryName('linux', 'x64', 'musl')).toBe('rpp_native.linux-x64-musl.node');
    expect(getNativeBinaryName('linux', 'arm64', 'musl')).toBe('rpp_native.linux-arm64-musl.node');
    expect(getNativeBinaryName('linux', 'x64', 'gnu')).toBe('rpp_native.linux-x64-gnu.node');
  });
});

describe('Schema combinators: s.lazy(), .pipe() / s.pipe(), and .brand<T>()', () => {
  it('validates, collects issues, stringifies, and builds JSON Schema for recursive s.lazy() trees', () => {
    interface TreeNode {
      name: string;
      children: TreeNode[];
    }
    const TreeSchema: BaseSchema<TreeNode> = s.object({
      name: s.string().min(1),
      children: s.array(s.lazy(() => TreeSchema)),
    });

    const valid: TreeNode = {
      name: 'root',
      children: [{ name: 'a', children: [{ name: 'b', children: [] }] }],
    };
    expect(TreeSchema.parse(valid)).toEqual(valid);
    expect(TreeSchema.is(valid)).toBe(true);
    expect(JSON.parse(TreeSchema.stringify(valid))).toEqual(valid);

    const invalid = TreeSchema.safeParse({
      name: 'root',
      children: [{ name: '', children: [] }],
    });
    expect(invalid.success).toBe(false);
    if (!invalid.success) {
      expect(invalid.error.issues[0]?.path).toEqual(['children', 0, 'name']);
    }

    // JSON Schema must terminate without stack overflow!
    const js = TreeSchema.toJsonSchema();
    expect(js.type).toBe('object');
    expect((js.properties as any).children.type).toBe('array');
  });

  it('chains transforms and downstream schemas with .pipe() and s.pipe()', () => {
    const PortSchema = s
      .string()
      .trim()
      .transform((v) => Number(v))
      .pipe(s.number().int().min(1).max(65535));

    expect(PortSchema.parse('  8080  ')).toBe(8080);
    expect(PortSchema.safeParse('99999').success).toBe(false);
    expect(PortSchema.safeParse('abc').success).toBe(false);
    expect(PortSchema.stringify(8080)).toBe('8080');

    const PipeFn = s.pipe(s.string().min(2), s.string().transform((v) => v.toUpperCase()));
    expect(PipeFn.parse('hi')).toBe('HI');
    expect(PipeFn.safeParse('a').success).toBe(false);
  });

  it('creates nominal branded types with .brand<T>() and zero runtime overhead', () => {
    const UserIdSchema = s.string().uuid().brand<'UserId'>();
    type UserId = s.infer<typeof UserIdSchema>;

    const id: UserId = UserIdSchema.parse('550e8400-e29b-41d4-a716-446655440000');
    const typedCheck: Branded<string, 'UserId'> = id;
    expect(typedCheck).toBe('550e8400-e29b-41d4-a716-446655440000');
    expect(UserIdSchema.toNativeIR()).toEqual({ t: 'string', uuid: true });
    expect(UserIdSchema.toJsonSchema()).toEqual({ type: 'string', format: 'uuid' });
  });
});

describe('OpenAPI multi-status responses & security requirements', () => {
  it('emits per-status response schemas, headers, and operation/global security in OpenAPI 3.1', () => {
    const UserSchema = s.object({ id: s.string(), name: s.string() });
    const ErrSchema = s.object({ error: s.string() });

    const app = rpp()
      .get(
        '/users/:id',
        {
          summary: 'Fetch user',
          security: [{ bearerAuth: ['users:read'] }],
          responses: {
            200: UserSchema,
            404: { description: 'User not found', schema: ErrSchema },
            204: { description: 'No Content' },
          },
        },
        (c) => ({ id: c.params.id, name: 'Alice' }),
      )
      .get('/health', { security: [] }, () => ({ ok: true }));

    const doc = app.openapi({
      title: 'Users API',
      securitySchemes: {
        bearerAuth: { type: 'http', scheme: 'bearer', bearerFormat: 'JWT' },
      },
      security: [{ bearerAuth: [] }],
    }) as any;

    expect(doc.security).toEqual([{ bearerAuth: [] }]);
    expect(doc.components.securitySchemes.bearerAuth.scheme).toBe('bearer');

    const getUser = doc.paths['/users/{id}'].get;
    expect(getUser.security).toEqual([{ bearerAuth: ['users:read'] }]);
    expect(getUser.responses['200'].content['application/json'].schema.properties.name).toEqual({
      type: 'string',
    });
    expect(getUser.responses['404'].description).toBe('User not found');
    expect(getUser.responses['404'].content['application/json'].schema.required).toEqual(['error']);
    expect(getUser.responses['204']).toEqual({ description: 'No Content' });

    // Public override `security: []`
    expect(doc.paths['/health'].get.security).toEqual([]);
  });
});

describe('NestJS RppAdapter alignment (trustProxy ip & Rust useStaticAssets)', () => {
  const staticDir = mkdtempSync(join(tmpdir(), 'rpp-nest-static-'));
  writeFileSync(join(staticDir, 'hello.txt'), 'hello from rust static!');

  afterAll(() => {
    rmSync(staticDir, { recursive: true, force: true });
  });

  it('respects trustProxy on req.ip and serves static assets natively via useStaticAssets()', async () => {
    const untrusted = new RppAdapter({ trustProxy: false });
    untrusted.get('/ip', (req: any, res: any) => untrusted.reply(res, { ip: req.ip }, 200));
    untrusted.useStaticAssets(staticDir, { prefix: '/assets' });

    const trusted = new RppAdapter({ trustProxy: true });
    trusted.get('/ip', (req: any, res: any) => trusted.reply(res, { ip: req.ip }, 200));

    const r1 = await (untrusted.getInstance() as any).listen(0);
    const r2 = await (trusted.getInstance() as any).listen(0);
    try {
      // Untrusted ignores spoofed X-Forwarded-For
      const resUntrusted = await fetch(`${r1.url}/ip`, {
        headers: { 'x-forwarded-for': '203.0.113.55' },
      });
      expect(await resUntrusted.json()).toEqual({ ip: '127.0.0.1' });

      // Trusted resolves left-most X-Forwarded-For
      const resTrusted = await fetch(`${r2.url}/ip`, {
        headers: { 'x-forwarded-for': '203.0.113.55, 10.0.0.1' },
      });
      expect(await resTrusted.json()).toEqual({ ip: '203.0.113.55' });

      // Static assets served directly by Rust
      const asset = await fetch(`${r1.url}/assets/hello.txt`);
      expect(asset.status).toBe(200);
      expect(await asset.text()).toBe('hello from rust static!');
    } finally {
      await untrusted.close();
      await trusted.close();
    }
  });
});

describe('Distributed rate limiting (RateLimitStore & createRedisRateLimitStore)', () => {
  it('supports atomic Redis eval store and incr/pexpire/pttl fallback across multiple app instances', async () => {
    // Shared mock Redis backing store (eval path)
    const kv = new Map<string, { count: number; expiresAt: number }>();
    const redisEvalClient: RedisLikeClient = {
      async eval(_script, _numKeys, keyArg, windowArg) {
        const key = String(keyArg);
        const win = Number(windowArg);
        const now = Date.now();
        let entry = kv.get(key);
        if (!entry || now >= entry.expiresAt) {
          entry = { count: 1, expiresAt: now + win };
          kv.set(key, entry);
        } else {
          entry.count += 1;
        }
        return [entry.count, Math.max(0, entry.expiresAt - now)];
      },
      async del(key) {
        kv.delete(key);
      },
    };

    const store = createRedisRateLimitStore(redisEvalClient, { prefix: 'test:rl:' });

    // Two separate Rpp instances sharing the same distributed store
    const nodeA = rpp()
      .rateLimit({ max: 2, windowMs: 60_000, store, keyHeader: 'x-tenant' })
      .get('/ping', () => ({ node: 'A' }));
    const nodeB = rpp()
      .rateLimit({ max: 2, windowMs: 60_000, store, keyHeader: 'x-tenant' })
      .get('/ping', () => ({ node: 'B' }));

    const r1 = await nodeA.request('/ping', { headers: { 'x-tenant': 'acme' } });
    expect(r1.status).toBe(200);
    expect(r1.headers.get('x-ratelimit-remaining')).toBe('1');

    const r2 = await nodeB.request('/ping', { headers: { 'x-tenant': 'acme' } });
    expect(r2.status).toBe(200);
    expect(r2.headers.get('x-ratelimit-remaining')).toBe('0');

    const r3 = await nodeA.request('/ping', { headers: { 'x-tenant': 'acme' } });
    expect(r3.status).toBe(429);
    expect(r3.headers.get('retry-after')).toBeTruthy();

    // Separate tenant still allowed
    const otherTenant = await nodeB.request('/ping', { headers: { 'x-tenant': 'globex' } });
    expect(otherTenant.status).toBe(200);

    // Fallback Redis client without eval (incr + pexpire + pttl)
    const fallbackKv = new Map<string, { count: number; expiresAt: number }>();
    const redisIncrClient: RedisLikeClient = {
      async incr(key) {
        const now = Date.now();
        let e = fallbackKv.get(key);
        if (!e || now >= e.expiresAt) {
          e = { count: 1, expiresAt: now + 60_000 };
          fallbackKv.set(key, e);
        } else {
          e.count++;
        }
        return e.count;
      },
      async pexpire(key, ms) {
        const e = fallbackKv.get(key);
        if (e) e.expiresAt = Date.now() + ms;
      },
      async pttl(key) {
        const e = fallbackKv.get(key);
        return e ? Math.max(0, e.expiresAt - Date.now()) : -2;
      },
    };
    const fallbackStore: RateLimitStore = createRedisRateLimitStore(redisIncrClient);
    const appFallback = rpp()
      .rateLimit({ max: 1, windowMs: 60_000, store: fallbackStore, keyGenerator: () => 'fixed' })
      .get('/ping', () => 'ok');
    expect((await appFallback.request('/ping')).status).toBe(200);
    expect((await appFallback.request('/ping')).status).toBe(429);
  });
});
