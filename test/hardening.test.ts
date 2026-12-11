import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import http2 from 'node:http2';
import net from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { SignJWT } from 'jose';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  createClient,
  createJwksVerifier,
  createJwt,
  jwt,
  rpp,
  s,
  type LogEntry,
} from '../src/index.js';

describe('Asymmetric JWT (RS256, ES256, EdDSA) & JWKS', () => {
  it('signs and verifies RS256, ES256, and EdDSA with PEM and JWK', () => {
    const rsa = generateKeyPairSync('rsa', {
      modulusLength: 2048,
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });
    const rsaJwk = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const rsaPubJwk = rsaJwk.publicKey.export({ format: 'jwk' });
    const rsaPrivPem = rsaJwk.privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;

    const ec = generateKeyPairSync('ec', {
      namedCurve: 'P-256',
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });

    const ed = generateKeyPairSync('ed25519', {
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });

    // RS256 PEM
    const rsClient = createJwt<{ sub: string; role: string }>({
      alg: 'RS256',
      privateKey: rsa.privateKey,
      publicKey: rsa.publicKey,
      iss: 'rpp-auth',
    });
    const rsTok = rsClient.sign({ sub: 'u1', role: 'admin' }, { iss: 'rpp-auth', expiresIn: 60 });
    expect(rsClient.verify(rsTok)).toMatchObject({ sub: 'u1', role: 'admin', iss: 'rpp-auth' });
    expect(rsClient.verifySafe(`${rsTok}tampered`)).toBeNull();

    // RS256 JWK public key
    const rsJwkTok = jwt.sign({ sub: 'u-jwk' }, rsaPrivPem, { alg: 'RS256', expiresIn: 60 });
    const rsJwkClaims = jwt.verify<{ sub: string }>(rsJwkTok, rsaPubJwk, { alg: 'RS256' });
    expect(rsJwkClaims.sub).toBe('u-jwk');

    // ES256 PEM
    const esClient = createJwt<{ sub: string }>({
      alg: 'ES256',
      privateKey: ec.privateKey,
      publicKey: ec.publicKey,
    });
    const esTok = esClient.sign({ sub: 'ec-user' }, { expiresIn: 60 });
    expect(esClient.verify(esTok).sub).toBe('ec-user');

    // EdDSA (Ed25519) PEM
    const edClient = createJwt<{ sub: string }>({
      alg: 'EdDSA',
      privateKey: ed.privateKey,
      publicKey: ed.publicKey,
    });
    const edTok = edClient.sign({ sub: 'ed-user' }, { expiresIn: 60 });
    expect(edClient.verify(edTok).sub).toBe('ed-user');
  });

  it('verifies asymmetric EdDSA JWT natively in Rust middleware (app.jwt)', async () => {
    const ed = generateKeyPairSync('ed25519', {
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });

    const app = rpp()
      .jwt({ alg: 'EdDSA', publicKey: ed.publicKey, exclude: ['/public'] })
      .get('/public', () => ({ ok: true }))
      .get('/me', (c) => ({ sub: c.jwt?.sub }));

    const addr = await app.listen(0);
    try {
      expect((await fetch(`${addr.url}/public`)).status).toBe(200);
      expect((await fetch(`${addr.url}/me`)).status).toBe(401);

      const tok = jwt.sign({ sub: 'ed-42' }, ed.privateKey, { alg: 'EdDSA', expiresIn: 60 });
      const res = await fetch(`${addr.url}/me`, {
        headers: { authorization: `Bearer ${tok}` },
      });
      expect(res.status).toBe(200);
      expect(await res.json()).toEqual({ sub: 'ed-42' });
    } finally {
      await app.close({ timeoutMs: 500 });
    }
  });

  it('verifies JWTs via createJwksVerifier and refreshes automatically on key rotation', async () => {
    const k1 = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const k2 = generateKeyPairSync('ed25519');
    const jwk1 = { ...k1.publicKey.export({ format: 'jwk' }), kid: 'key-1', alg: 'ES256', use: 'sig' };
    const jwk2 = { ...k2.publicKey.export({ format: 'jwk' }), kid: 'key-2', alg: 'EdDSA', use: 'sig' };

    let activeKeys: Record<string, unknown>[] = [jwk1];
    let fetchCount = 0;

    const jwksApp = rpp().get('/.well-known/jwks.json', () => {
      fetchCount++;
      return { keys: activeKeys };
    });
    const addr = await jwksApp.listen(0);

    try {
      const verifier = createJwksVerifier<{ sub: string }>({
        uri: `${addr.url}/.well-known/jwks.json`,
        iss: 'idp.local',
      });

      const tok1 = await new SignJWT({ sub: 'alice' })
        .setProtectedHeader({ alg: 'ES256', kid: 'key-1' })
        .setIssuer('idp.local')
        .setExpirationTime('2m')
        .sign(k1.privateKey);

      expect((await verifier.verify(tok1)).sub).toBe('alice');
      // Second call uses cached NativeJwt (no extra JWKS fetch)
      expect((await verifier.verify(tok1)).sub).toBe('alice');
      expect(fetchCount).toBe(1);

      // Rotate key on JWKS endpoint -> unknown kid triggers automatic refresh!
      activeKeys = [jwk1, jwk2];
      const tok2 = await new SignJWT({ sub: 'bob' })
        .setProtectedHeader({ alg: 'EdDSA', kid: 'key-2' })
        .setIssuer('idp.local')
        .setExpirationTime('2m')
        .sign(k2.privateKey);

      expect((await verifier.verify(tok2)).sub).toBe('bob');
      expect(fetchCount).toBe(2);
    } finally {
      await jwksApp.close({ timeoutMs: 500 });
    }
  });
});

describe('Graceful Shutdown, Lifecycle Hooks, c.signal & Timeout', () => {
  it('drains in-flight async requests cleanly on app.close() and runs onReady/onClose hooks', async () => {
    const events: string[] = [];
    let releaseHandler!: () => void;
    const handlerStarted = new Promise<void>((r) => {
      releaseHandler = r;
    });

    const app = rpp()
      .onReady(() => {
        events.push('ready');
      })
      .onClose(() => {
        events.push('close');
      })
      .get('/slow', async () => {
        releaseHandler();
        await new Promise((r) => setTimeout(r, 120));
        return { drained: true };
      });

    const addr = await app.listen(0);
    expect(events).toEqual(['ready']);

    const reqPromise = fetch(`${addr.url}/slow`).then(async (r) => ({
      status: r.status,
      body: await r.json(),
    }));
    await handlerStarted;

    // Begin graceful shutdown while /slow is still in flight
    const closePromise = app.close({ timeoutMs: 2000 });
    const [res] = await Promise.all([reqPromise, closePromise]);

    expect(res.status).toBe(200);
    expect(res.body).toEqual({ drained: true });
    expect(events).toEqual(['ready', 'close']);
  });

  it('aborts c.signal on client TCP disconnect and on app.timeout()', async () => {
    let disconnectAborted = false;
    let disconnectResolved!: () => void;
    const disconnectSeen = new Promise<void>((r) => {
      disconnectResolved = r;
    });

    let timeoutAborted = false;

    const app = rpp()
      .use('/timed', async (c, next) => {
        return next();
      })
      .get('/wait-disconnect', async (c) => {
        await new Promise<void>((resolve) => {
          c.signal.addEventListener(
            'abort',
            () => {
              disconnectAborted = true;
              disconnectResolved();
              resolve();
            },
            { once: true },
          );
          setTimeout(resolve, 2000);
        });
        return { done: true };
      });

    const timedApp = rpp()
      .timeout(60)
      .get('/slow', async (c) => {
        await new Promise<void>((resolve) => {
          c.signal.addEventListener(
            'abort',
            () => {
              timeoutAborted = true;
              resolve();
            },
            { once: true },
          );
          setTimeout(resolve, 2000);
        });
        return { ok: true };
      });

    const addr = await app.listen(0);
    const timedAddr = await timedApp.listen(0);
    try {
      // Open raw TCP socket, send GET /wait-disconnect, then abruptly close socket
      const sock = net.connect(addr.port, addr.host);
      await new Promise<void>((r) => sock.once('connect', r));
      sock.write('GET /wait-disconnect HTTP/1.1\r\nHost: localhost\r\n\r\n');
      await new Promise((r) => setTimeout(r, 40));
      sock.destroy();

      await Promise.race([
        disconnectSeen,
        new Promise((_, rej) => setTimeout(() => rej(new Error('c.signal did not abort')), 1000)),
      ]);
      expect(disconnectAborted).toBe(true);

      // Timeout middleware returns 504 and aborts c.signal
      const timedRes = await fetch(`${timedAddr.url}/slow`);
      expect(timedRes.status).toBe(504);
      expect(await timedRes.json()).toEqual({ error: 'Gateway Timeout' });
      expect(timeoutAborted).toBe(true);
    } finally {
      await app.close({ timeoutMs: 500 });
      await timedApp.close({ timeoutMs: 500 });
    }
  });
});

describe('Large Static File Async Streaming (HTTP/1.1 & HTTP/2)', () => {
  let tmpDir: string;
  let largePayload: Buffer;

  beforeAll(() => {
    tmpDir = mkdtempSync(join(tmpdir(), 'rpp-large-static-'));
    // 384 KB (> 256 KB streaming threshold)
    largePayload = randomBytes(384 * 1024);
    writeFileSync(join(tmpDir, 'large.bin'), largePayload);
  });

  afterAll(() => {
    rmSync(tmpDir, { recursive: true, force: true });
  });

  it('streams >256KB files and ranges asynchronously over HTTP/1.1 and HTTP/2', async () => {
    const app = rpp().static('/assets', tmpDir);
    const addr = await app.listen({ port: 0, tls: { selfSigned: true }, http2: true });
    const h1App = rpp().static('/assets', tmpDir);
    const h1Addr = await h1App.listen(0);

    try {
      // HTTP/1.1 full streamed file
      const r1 = await fetch(`${h1Addr.url}/assets/large.bin`);
      expect(r1.status).toBe(200);
      const b1 = Buffer.from(await r1.arrayBuffer());
      expect(b1.equals(largePayload)).toBe(true);

      // HTTP/1.1 streamed 206 Range (> 256 KB slice)
      const rRange = await fetch(`${h1Addr.url}/assets/large.bin`, {
        headers: { range: 'bytes=1000-310000' },
      });
      expect(rRange.status).toBe(206);
      expect(rRange.headers.get('content-range')).toBe(
        `bytes 1000-310000/${largePayload.length}`,
      );
      const bRange = Buffer.from(await rRange.arrayBuffer());
      expect(bRange.equals(largePayload.subarray(1000, 310001))).toBe(true);

      // HTTP/2 TLS streamed file
      const client = http2.connect(addr.url, { ca: addr.certPem });
      try {
        const chunks: Buffer[] = [];
        const status = await new Promise<number>((resolve, reject) => {
          const req = client.request({ ':path': '/assets/large.bin', ':method': 'GET' });
          let code = 0;
          req.on('response', (hdrs) => {
            code = Number(hdrs[':status']);
          });
          req.on('data', (c: Buffer) => chunks.push(c));
          req.on('end', () => resolve(code));
          req.on('error', reject);
          req.end();
        });
        expect(status).toBe(200);
        expect(Buffer.concat(chunks).equals(largePayload)).toBe(true);
      } finally {
        client.close();
      }
    } finally {
      await app.close({ timeoutMs: 500 });
      await h1App.close({ timeoutMs: 500 });
    }
  });
});

describe('WebSocket Hardening (JWT pre-upgrade, subprotocols, payload limits)', () => {
  it('enforces requireJwt before 101, negotiates subprotocols, and populates ws.jwt/ws.protocol', async () => {
    const secret = 'ws-super-secret-key';
    const token = jwt.sign({ sub: 'ws-user-9' }, secret, { expiresIn: 60 });
    let openedMeta: { sub?: unknown; protocol?: string } | null = null;

    const app = rpp()
      .jwt({ secret, optional: true })
      .ws('/secure/:room', {
        requireJwt: true,
        protocols: ['chat.v2', 'chat.v1'],
        maxPayloadBytes: 2048,
        maxBackpressure: 16,
        open(ws) {
          openedMeta = { sub: ws.jwt?.sub, protocol: ws.protocol };
          ws.send(JSON.stringify({ room: ws.params.room, sub: ws.jwt?.sub, protocol: ws.protocol }));
        },
        message(ws, data) {
          ws.send(`ack:${data}`);
        },
      });

    const addr = await app.listen(0);
    try {
      // Unauthenticated WS upgrade should be rejected with HTTP 401 before 101!
      const rawResponse = await new Promise<string>((resolve, reject) => {
        const sock = net.connect(addr.port, addr.host);
        let acc = '';
        sock.once('connect', () => {
          sock.write(
            [
              'GET /secure/lobby HTTP/1.1',
              `Host: ${addr.host}:${addr.port}`,
              'Connection: Upgrade',
              'Upgrade: websocket',
              'Sec-WebSocket-Version: 13',
              `Sec-WebSocket-Key: ${Buffer.from('1234567890123456').toString('base64')}`,
              '',
              '',
            ].join('\r\n'),
          );
        });
        sock.on('data', (chunk) => {
          acc += chunk.toString('utf8');
        });
        sock.once('end', () => resolve(acc));
        sock.once('error', reject);
      });
      expect(rawResponse.startsWith('HTTP/1.1 401 Unauthorized')).toBe(true);

      // Authenticated WS via ?token=... with subprotocol negotiation
      const wsUrl = `${addr.url.replace('http://', 'ws://')}/secure/lobby?token=${token}`;
      const ws = new WebSocket(wsUrl, ['unsupported.v9', 'chat.v2']);
      const firstMsg = await new Promise<string>((resolve, reject) => {
        ws.addEventListener('message', (ev) => resolve(String(ev.data)), { once: true });
        ws.addEventListener('error', reject, { once: true });
      });

      expect(ws.protocol).toBe('chat.v2');
      expect(JSON.parse(firstMsg)).toEqual({
        room: 'lobby',
        sub: 'ws-user-9',
        protocol: 'chat.v2',
      });
      expect(openedMeta).toEqual({ sub: 'ws-user-9', protocol: 'chat.v2' });

      // Sending payload larger than maxPayloadBytes (2048) closes the socket
      const closedPromise = new Promise<number>((resolve) => {
        ws.addEventListener('close', (ev) => resolve(ev.code), { once: true });
      });
      ws.send('x'.repeat(4096));
      const closeCode = await closedPromise;
      expect(closeCode).toBeGreaterThanOrEqual(1000);
    } finally {
      await app.close({ timeoutMs: 500 });
    }
  });
});

describe('Built-in Middlewares (logger, etag, csrf, basicAuth) & Upgraded createClient', () => {
  it('supports app.logger, app.etag (304), app.csrf, app.basicAuth, and createClient(app)', async () => {
    const logs: LogEntry[] = [];
    const app = rpp()
      .logger({ onLog: (entry) => logs.push(entry) })
      .etag()
      .csrf({ origin: 'https://app.example.com' })
      .use('/admin/*', async (c, next) => next())
      .get('/items/:id', { params: s.object({ id: s.string() }) }, (c) => ({
        id: c.params.id,
        trace: c.reqHeader('x-trace'),
      }))
      .post('/submit', { body: s.object({ title: s.string() }) }, (c) => ({
        saved: c.body.title,
      }));

    const adminApp = rpp()
      .basicAuth({ username: 'admin', password: 'secret', realm: 'Admin' })
      .get('/secret', () => ({ ok: true }));

    // 1. Direct zero-port in-memory createClient(app) with default dynamic headers!
    const client = createClient(app, {
      headers: async () => ({ 'x-trace': 'trace-123' }),
    });
    const res1 = await client.get('/items/:id', { params: { id: '42' } });
    expect(res1.status).toBe(200);
    expect(res1.data).toEqual({ id: '42', trace: 'trace-123' });
    const etag = res1.headers.get('etag');
    expect(etag).toMatch(/^W\/"/);

    // 2. ETag conditional GET -> 304 Not Modified
    const res304 = await app.request('/items/42', {
      headers: { 'x-trace': 'trace-123', 'if-none-match': etag! },
    });
    expect(res304.status).toBe(304);

    // 3. CSRF rejects cross-origin POST and allows configured origin
    const csrfBlocked = await app.request('/submit', {
      method: 'POST',
      headers: { 'content-type': 'application/json', origin: 'https://evil.example' },
      body: JSON.stringify({ title: 'nope' }),
    });
    expect(csrfBlocked.status).toBe(403);

    const csrfAllowed = await client.post('/submit', {
      headers: { origin: 'https://app.example.com' },
      body: { title: 'hello' },
    });
    expect(csrfAllowed.status).toBe(200);
    expect(csrfAllowed.data).toEqual({ saved: 'hello' });

    // 4. Logger recorded all requests
    expect(logs.length).toBeGreaterThanOrEqual(4);
    expect(logs[0]).toMatchObject({ method: 'GET', path: '/items/42', status: 200 });

    // 5. Basic Auth rejects missing/wrong creds with 401 + WWW-Authenticate and allows valid creds
    const noAuth = await adminApp.request('/secret');
    expect(noAuth.status).toBe(401);
    expect(noAuth.headers.get('www-authenticate')).toContain('Basic realm="Admin"');

    const badAuth = await adminApp.request('/secret', {
      headers: { authorization: `Basic ${Buffer.from('admin:wrong').toString('base64')}` },
    });
    expect(badAuth.status).toBe(401);

    const goodAuth = await adminApp.request('/secret', {
      headers: { authorization: `Basic ${Buffer.from('admin:secret').toString('base64')}` },
    });
    expect(goodAuth.status).toBe(200);
    expect(await goodAuth.json()).toEqual({ ok: true });
  });
});
