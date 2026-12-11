import 'reflect-metadata';
import { gunzipSync } from 'node:zlib';
import { Controller, Get, Module, Req, type INestApplication } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import jsonwebtoken from 'jsonwebtoken';
import { afterEach, describe, expect, it } from 'vitest';
import { createJwt, jwt, JwtError, rpp, type Rpp } from '../src/index.js';
import { RppAdapter, type RppNestRequest } from '../src/nestjs/index.js';

const activeServers: Rpp<any>[] = [];
const activeNestApps: INestApplication[] = [];

afterEach(async () => {
  while (activeServers.length > 0) {
    await activeServers.pop()!.close();
  }
  while (activeNestApps.length > 0) {
    await activeNestApps.pop()!.close();
  }
});

/**
 * Valid minimal WASM binary exporting `add(i32, i32) -> i32`.
 * (module
 *   (func (export "add") (param i32 i32) (result i32)
 *     local.get 0
 *     local.get 1
 *     i32.add))
 */
const ADD_WASM = new Uint8Array([
  0x00, 0x61, 0x73, 0x6d, // magic \0asm
  0x01, 0x00, 0x00, 0x00, // version 1
  // Type section: 1 type (i32, i32) -> i32
  0x01, 0x07, 0x01, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f,
  // Function section: 1 func of type 0
  0x03, 0x02, 0x01, 0x00,
  // Export section: export "add" func 0
  0x07, 0x07, 0x01, 0x03, 0x61, 0x64, 0x64, 0x00, 0x00,
  // Code section: local.get 0, local.get 1, i32.add, end
  0x0a, 0x09, 0x01, 0x07, 0x00, 0x20, 0x00, 0x20, 0x01, 0x6a, 0x0b,
]);

/**
 * Valid WASM binary exporting `memory` (1 page) and `handle(method, ptr, len) -> status`.
 * Blocks any request where byte at `ptr + 1` === 0x61 ('a') (e.g. `/admin`) by returning 403;
 * otherwise returns 0 (allow).
 */
const BLOCK_ADMIN_WASM = new Uint8Array([
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  // Type section: (i32, i32, i32) -> i32
  0x01, 0x08, 0x01, 0x60, 0x03, 0x7f, 0x7f, 0x7f, 0x01, 0x7f,
  // Function section: func 0 -> type 0
  0x03, 0x02, 0x01, 0x00,
  // Memory section: 1 memory, min 1 page
  0x05, 0x03, 0x01, 0x00, 0x01,
  // Export section: "memory" (mem 0), "handle" (func 0)
  0x07, 0x13, 0x02,
    0x06, 0x6d, 0x65, 0x6d, 0x6f, 0x72, 0x79, 0x02, 0x00,
    0x06, 0x68, 0x61, 0x6e, 0x64, 0x6c, 0x65, 0x00, 0x00,
  // Code section:
  // if (len >= 2 && load8_u(ptr + 1) == 0x61) return 403; return 0;
  0x0a, 0x1e, 0x01, 0x1c, 0x00,
    0x20, 0x02, // local.get 2 (len)
    0x41, 0x02, // i32.const 2
    0x4e,       // i32.ge_u
    0x04, 0x40, // if (void)
      0x20, 0x01,       // local.get 1 (ptr)
      0x2d, 0x00, 0x01, // i32.load8_u align=0 offset=1
      0x41, 0xe1, 0x00, // i32.const 97 ('a' in signed LEB128)
      0x46,             // i32.eq
      0x04, 0x40,       // if (void)
        0x41, 0x93, 0x03, // i32.const 403 (signed LEB128: 403 = 0x193 -> 0x93, 0x03)
        0x0f,             // return
      0x0b,             // end
    0x0b,       // end
    0x41, 0x00, // i32.const 0
    0x0b,       // end
]);

describe('Native Rust JWT', () => {
  it('signs and verifies HS256/HS384/HS512, interoperates with jsonwebtoken, and enforces claims', () => {
    const secret = 'super-secret-key-at-least-32-bytes-long!';

    for (const alg of ['HS256', 'HS384', 'HS512'] as const) {
      const client = createJwt<{ sub: string; role: string }>(secret, {
        alg,
        iss: 'rpp-auth',
        aud: 'rpp-api',
      });

      const token = client.sign(
        { sub: 'user_42', role: 'admin' },
        { expiresIn: 300, iss: 'rpp-auth', aud: 'rpp-api' },
      );

      // Verified by native Rust
      const claims = client.verify(token);
      expect(claims.sub).toBe('user_42');
      expect(claims.role).toBe('admin');
      expect(client.verifySafe(token)?.sub).toBe('user_42');

      // Verified by standard jsonwebtoken library (100% RFC 7519 compatible!)
      const fromJsLib = jsonwebtoken.verify(token, secret, {
        algorithms: [alg],
        issuer: 'rpp-auth',
        audience: 'rpp-api',
      }) as any;
      expect(fromJsLib.sub).toBe('user_42');

      // Token signed by jsonwebtoken verifies in native Rust
      const externalToken = jsonwebtoken.sign({ sub: 'ext_7', role: 'member' }, secret, {
        algorithm: alg,
        issuer: 'rpp-auth',
        audience: 'rpp-api',
        expiresIn: '5m',
      });
      expect(client.verify(externalToken).sub).toBe('ext_7');
    }

    // Tampered token rejected
    const tok = jwt.sign({ sub: '1' }, secret, { expiresIn: 60 });
    const tampered = tok.slice(0, -4) + 'AAAA';
    expect(() => jwt.verify(tampered, secret)).toThrow(JwtError);

    // Expired token rejected
    const expired = jwt.sign({ sub: '1', exp: Math.floor(Date.now() / 1000) - 10 }, secret);
    expect(() => jwt.verify(expired, secret)).toThrow(/expired/i);

    // alg:none attack rejected
    const algNone = `${Buffer.from('{"alg":"none","typ":"JWT"}').toString('base64url')}.${Buffer.from('{"sub":"hacker"}').toString('base64url')}.`;
    expect(() => jwt.verify(algNone, secret)).toThrow(JwtError);
  });
});

describe('Cookies, Rust Core Middlewares, and WASM Middleware', () => {
  it('supports cookies, signed cookies, CORS preflight, security headers, rate limiting, gzip compression, request-id, and native JWT auth', async () => {
    const jwtSecret = 'jwt-middleware-secret-key-32-bytes!!';
    const cookieSecret = 'cookie-hmac-secret-key-32-bytes!!';
    const signer = createJwt<{ sub: string; role: string }>(jwtSecret);

    const app = rpp()
      .cors({ origin: 'https://app.example.com', credentials: true, maxAge: 600 })
      .helmet({ hsts: 'max-age=31536000; includeSubDomains' })
      .requestId('x-request-id')
      .rateLimit({ max: 3, windowMs: 10_000, keyHeader: 'x-client-key' })
      .compress({ threshold: 256, level: 4 })
      .jwt({
        secret: jwtSecret,
        cookie: 'auth_token',
        exclude: ['/public', '/cookies*', '/large'],
      })
      .get('/public', () => ({ ok: true }))
      .get('/me', (c) => ({ user: c.jwt }))
      .get('/cookies/set', (c) =>
        c
          .setCookie('plain', 'hello world', { httpOnly: true, sameSite: 'Lax', maxAge: 3600 })
          .setCookie('sid', 'user_99', { secret: cookieSecret, httpOnly: true, path: '/' })
          .json({ set: true }),
      )
      .get('/cookies/read', (c) => ({
        plain: c.cookie('plain'),
        signedValid: c.cookie('sid', cookieSecret) ?? null,
        all: c.cookies,
      }))
      .get('/cookies/clear', (c) => c.clearCookie('plain').json({ cleared: true }))
      .get('/large', () => ({
        items: Array.from({ length: 40 }, (_, i) => ({
          id: i,
          title: `Compressible repeated item payload #${i}`,
        })),
      }));

    activeServers.push(app);
    const addr = await app.listen(0);

    // 1. CORS Preflight handled directly in Rust -> 204
    const preflight = await fetch(`${addr.url}/me`, {
      method: 'OPTIONS',
      headers: {
        Origin: 'https://app.example.com',
        'Access-Control-Request-Method': 'GET',
        'Access-Control-Request-Headers': 'Authorization',
      },
    });
    expect(preflight.status).toBe(204);
    expect(preflight.headers.get('access-control-allow-origin')).toBe('https://app.example.com');
    expect(preflight.headers.get('access-control-allow-credentials')).toBe('true');
    expect(preflight.headers.get('access-control-max-age')).toBe('600');
    expect(preflight.headers.get('x-content-type-options')).toBe('nosniff');
    expect(preflight.headers.get('strict-transport-security')).toContain('max-age=31536000');
    expect(preflight.headers.get('x-request-id')).toMatch(/^[0-9a-f]{16}$/);

    // 2. Request-ID echo + Security headers + Excluded path passes without JWT
    const pub = await fetch(`${addr.url}/public`, {
      headers: { 'x-request-id': 'req-custom-1', 'x-client-key': 'k-pub' },
    });
    expect(pub.status).toBe(200);
    expect(pub.headers.get('x-request-id')).toBe('req-custom-1');
    expect(pub.headers.get('x-frame-options')).toBe('DENY');
    expect(pub.headers.get('x-ratelimit-limit')).toBe('3');
    expect(pub.headers.get('x-ratelimit-remaining')).toBe('2');

    // 3. Rate limiter rejects 4th request for same key with 429 in Rust!
    expect((await fetch(`${addr.url}/public`, { headers: { 'x-client-key': 'k-pub' } })).status).toBe(200);
    expect((await fetch(`${addr.url}/public`, { headers: { 'x-client-key': 'k-pub' } })).status).toBe(200);
    const limited = await fetch(`${addr.url}/public`, { headers: { 'x-client-key': 'k-pub' } });
    expect(limited.status).toBe(429);
    expect(limited.headers.get('retry-after')).toBeTruthy();
    expect(limited.headers.get('x-ratelimit-remaining')).toBe('0');

    // 4. Native JWT middleware rejects missing/bad tokens with 401 in Rust
    expect((await fetch(`${addr.url}/me`, { headers: { 'x-client-key': 'k-jwt1' } })).status).toBe(401);
    expect(
      (
        await fetch(`${addr.url}/me`, {
          headers: { Authorization: 'Bearer invalid.tok.sig', 'x-client-key': 'k-jwt2' },
        })
      ).status,
    ).toBe(401);

    // Valid Bearer JWT -> claims exposed on c.jwt!
    const validToken = signer.sign({ sub: 'u_77', role: 'admin' }, { expiresIn: 300 });
    const meRes = await fetch(`${addr.url}/me`, {
      headers: { Authorization: `Bearer ${validToken}`, 'x-client-key': 'k-jwt3' },
    });
    expect(meRes.status).toBe(200);
    expect(await meRes.json()).toMatchObject({ user: { sub: 'u_77', role: 'admin' } });

    // Valid Cookie JWT -> also authenticates in Rust!
    const cookieJwtRes = await fetch(`${addr.url}/me`, {
      headers: { Cookie: `auth_token=${validToken}`, 'x-client-key': 'k-jwt4' },
    });
    expect(cookieJwtRes.status).toBe(200);
    expect(await cookieJwtRes.json()).toMatchObject({ user: { sub: 'u_77', role: 'admin' } });

    // 5. Cookies set, read, HMAC signed verify, tamper reject, clear
    const setRes = await fetch(`${addr.url}/cookies/set`, { headers: { 'x-client-key': 'k-c1' } });
    const setCookies = setRes.headers.getSetCookie();
    expect(setCookies.length).toBe(2);
    const cookiePairHeader = setCookies.map((c) => c.split(';', 1)[0]).join('; ');

    const readRes = await fetch(`${addr.url}/cookies/read`, {
      headers: { Cookie: cookiePairHeader, 'x-client-key': 'k-c2' },
    });
    expect(await readRes.json()).toMatchObject({
      plain: 'hello world',
      signedValid: 'user_99',
    });

    // Tampered signed cookie returns null
    const tamperedCookie = await fetch(`${addr.url}/cookies/read`, {
      headers: { Cookie: 'sid=user_99.tampered_sig', 'x-client-key': 'k-c3' },
    });
    expect(await tamperedCookie.json()).toMatchObject({ signedValid: null });

    const clearRes = await fetch(`${addr.url}/cookies/clear`, { headers: { 'x-client-key': 'k-c4' } });
    expect(clearRes.headers.getSetCookie()[0]).toContain('Max-Age=0');

    // 6. Native Rust Gzip Compression (inspect raw bytes via net or decompress)
    // Note: Node fetch auto-decompresses gzip when Accept-Encoding is sent, so verify header + payload!
    const rawCompressed = await new Promise<{ headers: string; body: Buffer }>((resolve, reject) => {
      import('node:net').then(({ default: net }) => {
        const sock = net.createConnection({ host: addr.host, port: addr.port }, () => {
          sock.write(
            `GET /large HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: gzip\r\nx-client-key: k-gz\r\nConnection: close\r\n\r\n`,
          );
        });
        const chunks: Buffer[] = [];
        sock.on('data', (d) => chunks.push(d));
        sock.on('end', () => {
          const full = Buffer.concat(chunks);
          const sep = full.indexOf('\r\n\r\n');
          resolve({
            headers: full.subarray(0, sep).toString('utf8'),
            body: full.subarray(sep + 4),
          });
        });
        sock.on('error', reject);
      });
    });
    expect(rawCompressed.headers.toLowerCase()).toContain('content-encoding: gzip');
    const gunzipped = JSON.parse(gunzipSync(rawCompressed.body).toString('utf8'));
    expect(gunzipped.items.length).toBe(40);
  });

  it('runs WASM middleware in both convention mode and custom callback mode', async () => {
    const app = rpp()
      .useWasm(BLOCK_ADMIN_WASM)
      .useWasm<{ add: (a: number, b: number) => number }>(ADD_WASM, (exports, c, next) => {
        c.header('x-wasm-add', String(exports.add(20, 22)));
        return next();
      })
      .get('/public', () => ({ ok: true }))
      .get('/admin', () => ({ secret: true }));

    activeServers.push(app);
    const addr = await app.listen(0);

    const okRes = await fetch(`${addr.url}/public`);
    expect(okRes.status).toBe(200);
    expect(okRes.headers.get('x-wasm-add')).toBe('42');
    expect(await okRes.json()).toEqual({ ok: true });

    const blockedRes = await fetch(`${addr.url}/admin`);
    expect(blockedRes.status).toBe(403);
  });

  it('exposes native Rust JWT, security headers, request-id, and cookies in NestJS RppAdapter', async () => {
    const secret = 'nest-jwt-secret-key-32-bytes-long!';
    const token = jwt.sign({ sub: 'nest_user' }, secret, { expiresIn: 300 });

    @Controller()
    class AuthController {
      @Get('/me')
      me(@Req() req: RppNestRequest) {
        return { jwt: req.jwt, theme: req.cookies.theme };
      }
    }

    @Module({ controllers: [AuthController] })
    class AuthModule {}

    const adapter = new RppAdapter()
      .useSecurityHeaders()
      .useRequestId()
      .useNativeJwt({ secret });

    const app = await NestFactory.create(AuthModule, adapter, { logger: false });
    activeNestApps.push(app);
    await app.listen(0, '127.0.0.1');
    const url = await app.getUrl();

    expect((await fetch(`${url}/me`)).status).toBe(401);

    const ok = await fetch(`${url}/me`, {
      headers: { Authorization: `Bearer ${token}`, Cookie: 'theme=dark' },
    });
    expect(ok.status).toBe(200);
    expect(ok.headers.get('x-content-type-options')).toBe('nosniff');
    expect(ok.headers.get('x-request-id')).toMatch(/^[0-9a-f]{16}$/);
    expect(await ok.json()).toMatchObject({ jwt: { sub: 'nest_user' }, theme: 'dark' });
  });
});
