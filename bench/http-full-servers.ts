import { gzipSync } from 'node:zlib';
import { serve as honoServe } from '@hono/node-server';
import { Hono } from 'hono';
import Fastify from 'fastify';
import express from 'express';
import jsonwebtoken from 'jsonwebtoken';
import { createJwt, parseCookies, parseToml, rpp, s, serializeCookie, stringifyToml } from '../src/index.js';

const framework = process.argv[2]!;
const port = Number(process.argv[3] ?? 4500);

export const BENCH_JWT_SECRET = 'benchmark-super-secret-jwt-key-32-bytes!';
const LARGE_PAYLOAD = {
  items: Array.from({ length: 60 }, (_, i) => ({
    id: i,
    name: `Item number ${i}`,
    description: 'Repeated structured API record payload suitable for HTTP gzip compression benchmarks',
    tags: ['fast', 'rust', 'http', 'typed'],
  })),
};

const ConfigSchema = s
  .object({
    title: s.string().min(1),
    server: s.object({
      port: s.int().min(1).max(65535),
      enabled: s.boolean(),
    }),
  })
  .compile();

// Lightweight in-memory rate-limit map for fair Express/Fastify/Hono middleware stack parity
function createJsRateLimiter(max: number, windowMs: number) {
  const hits = new Map<string, { count: number; start: number }>();
  return (key: string) => {
    const now = Date.now();
    let e = hits.get(key);
    if (!e || now - e.start >= windowMs) {
      e = { count: 1, start: now };
      hits.set(key, e);
      return { allowed: true, remaining: max - 1 };
    }
    if (e.count >= max) return { allowed: false, remaining: 0 };
    e.count++;
    return { allowed: true, remaining: max - e.count };
  };
}

let reqIdSeq = 0;

async function main() {
  if (framework === 'rpp') {
    const app = rpp()
      .cors({ origin: '*', maxAge: 600 })
      .helmet()
      .requestId('x-request-id')
      .rateLimit({ max: 10_000_000, windowMs: 60_000 })
      .compress({ threshold: 512, level: 4 })
      .jwt({
        secret: BENCH_JWT_SECRET,
        exclude: ['/users*', '/session', '/large', '/config'],
      })
      .get('/users/:id', ({ params }) => ({ id: params.id, name: `User ${params.id}` }))
      .get('/me', (c) => ({ sub: c.jwt?.sub, role: c.jwt?.role }))
      .get('/session', (c) =>
        c
          .setCookie('seen', '1', { httpOnly: true, sameSite: 'Lax', path: '/' })
          .json({ session: c.cookie('session'), theme: c.cookie('theme') }),
      )
      .get('/large', () => LARGE_PAYLOAD)
      .post('/config', { body: ConfigSchema }, (c) =>
        c.toml({ ok: true, title: c.body.title, port: c.body.server.port }),
      );

    await app.listen(port);
    process.stdout.write('READY\n');
    return;
  }

  if (framework === 'fastify') {
    const app = Fastify({ logger: false });
    const rl = createJsRateLimiter(10_000_000, 60_000);

    app.addContentTypeParser('application/toml', { parseAs: 'string' }, (_req, body, done) => {
      try {
        done(null, parseToml(body as string));
      } catch (err) {
        done(err as Error);
      }
    });

    app.addHook('onRequest', (req, reply, done) => {
      reply.header('access-control-allow-origin', '*');
      reply.header('x-content-type-options', 'nosniff');
      reply.header('x-frame-options', 'DENY');
      reply.header('x-xss-protection', '0');
      reply.header('referrer-policy', 'no-referrer');
      reply.header('cross-origin-opener-policy', 'same-origin');
      reply.header('x-request-id', (req.headers['x-request-id'] as string) ?? (++reqIdSeq).toString(16));
      const dec = rl(req.ip);
      reply.header('x-ratelimit-limit', '10000000');
      reply.header('x-ratelimit-remaining', String(dec.remaining));
      if (req.method === 'OPTIONS' && req.headers['origin']) {
        reply.header('access-control-allow-methods', 'GET,HEAD,PUT,PATCH,POST,DELETE');
        reply.header('access-control-max-age', '600');
        reply.code(204).send();
        return;
      }
      done();
    });

    app.get<{ Params: { id: string } }>('/users/:id', (req, reply) => {
      reply.send({ id: req.params.id, name: `User ${req.params.id}` });
    });

    app.get('/me', (req, reply) => {
      const auth = req.headers.authorization;
      if (!auth?.startsWith('Bearer ')) {
        reply.code(401).send({ error: 'Unauthorized' });
        return;
      }
      try {
        const claims = jsonwebtoken.verify(auth.slice(7), BENCH_JWT_SECRET, {
          algorithms: ['HS256'],
        }) as any;
        reply.send({ sub: claims.sub, role: claims.role });
      } catch {
        reply.code(401).send({ error: 'Invalid JWT signature' });
      }
    });

    app.get('/session', (req, reply) => {
      const cookies = parseCookies(req.headers.cookie);
      reply.header('set-cookie', serializeCookie('seen', '1', { httpOnly: true, sameSite: 'Lax', path: '/' }));
      reply.send({ session: cookies.session, theme: cookies.theme });
    });

    app.get('/large', (req, reply) => {
      const json = JSON.stringify(LARGE_PAYLOAD);
      if (req.headers['accept-encoding']?.includes('gzip')) {
        reply.header('content-encoding', 'gzip').header('vary', 'accept-encoding').type('application/json').send(gzipSync(json, { level: 4 }));
      } else {
        reply.type('application/json').send(json);
      }
    });

    app.post('/config', (req, reply) => {
      const parsed = ConfigSchema.safeParse(req.body);
      if (!parsed.success) {
        reply.code(400).send({ error: 'Validation failed' });
        return;
      }
      reply
        .type('application/toml; charset=utf-8')
        .send(stringifyToml({ ok: true, title: parsed.data.title, port: parsed.data.server.port }));
    });

    await app.listen({ host: '127.0.0.1', port });
    process.stdout.write('READY\n');
    return;
  }

  if (framework === 'hono') {
    const app = new Hono();
    const rl = createJsRateLimiter(10_000_000, 60_000);

    app.use('*', async (c, next) => {
      c.header('access-control-allow-origin', '*');
      c.header('x-content-type-options', 'nosniff');
      c.header('x-frame-options', 'DENY');
      c.header('x-xss-protection', '0');
      c.header('referrer-policy', 'no-referrer');
      c.header('cross-origin-opener-policy', 'same-origin');
      c.header('x-request-id', c.req.header('x-request-id') ?? (++reqIdSeq).toString(16));
      const dec = rl('127.0.0.1');
      c.header('x-ratelimit-limit', '10000000');
      c.header('x-ratelimit-remaining', String(dec.remaining));
      if (c.req.method === 'OPTIONS' && c.req.header('origin')) {
        c.header('access-control-allow-methods', 'GET,HEAD,PUT,PATCH,POST,DELETE');
        c.header('access-control-max-age', '600');
        return c.body(null, 204);
      }
      await next();
    });

    app.get('/users/:id', (c) => {
      const id = c.req.param('id');
      return c.json({ id, name: `User ${id}` });
    });

    app.get('/me', (c) => {
      const auth = c.req.header('authorization');
      if (!auth?.startsWith('Bearer ')) return c.json({ error: 'Unauthorized' }, 401);
      try {
        const claims = jsonwebtoken.verify(auth.slice(7), BENCH_JWT_SECRET, {
          algorithms: ['HS256'],
        }) as any;
        return c.json({ sub: claims.sub, role: claims.role });
      } catch {
        return c.json({ error: 'Invalid JWT signature' }, 401);
      }
    });

    app.get('/session', (c) => {
      const cookies = parseCookies(c.req.header('cookie'));
      c.header('set-cookie', serializeCookie('seen', '1', { httpOnly: true, sameSite: 'Lax', path: '/' }));
      return c.json({ session: cookies.session, theme: cookies.theme });
    });

    app.get('/large', (c) => {
      const json = JSON.stringify(LARGE_PAYLOAD);
      if (c.req.header('accept-encoding')?.includes('gzip')) {
        const gz = gzipSync(json, { level: 4 });
        return new Response(gz, {
          status: 200,
          headers: {
            'content-type': 'application/json; charset=utf-8',
            'content-encoding': 'gzip',
            vary: 'accept-encoding',
          },
        });
      }
      return c.json(LARGE_PAYLOAD);
    });

    app.post('/config', async (c) => {
      const raw = await c.req.text();
      const parsed = ConfigSchema.safeParse(parseToml(raw));
      if (!parsed.success) return c.json({ error: 'Validation failed' }, 400);
      return c.text(stringifyToml({ ok: true, title: parsed.data.title, port: parsed.data.server.port }), 200, {
        'content-type': 'application/toml; charset=utf-8',
      });
    });

    honoServe({ fetch: app.fetch, hostname: '127.0.0.1', port }, () => {
      process.stdout.write('READY\n');
    });
    return;
  }

  if (framework === 'express') {
    const app = express();
    app.disable('x-powered-by');
    const rl = createJsRateLimiter(10_000_000, 60_000);

    app.use((req, res, next) => {
      res.setHeader('access-control-allow-origin', '*');
      res.setHeader('x-content-type-options', 'nosniff');
      res.setHeader('x-frame-options', 'DENY');
      res.setHeader('x-xss-protection', '0');
      res.setHeader('referrer-policy', 'no-referrer');
      res.setHeader('cross-origin-opener-policy', 'same-origin');
      res.setHeader('x-request-id', (req.headers['x-request-id'] as string) ?? (++reqIdSeq).toString(16));
      const dec = rl(req.ip ?? '127.0.0.1');
      res.setHeader('x-ratelimit-limit', '10000000');
      res.setHeader('x-ratelimit-remaining', String(dec.remaining));
      if (req.method === 'OPTIONS' && req.headers['origin']) {
        res.setHeader('access-control-allow-methods', 'GET,HEAD,PUT,PATCH,POST,DELETE');
        res.setHeader('access-control-max-age', '600');
        res.status(204).end();
        return;
      }
      next();
    });

    app.use(express.text({ type: 'application/toml' }));

    app.get('/users/:id', (req, res) => {
      res.json({ id: req.params.id, name: `User ${req.params.id}` });
    });

    app.get('/me', (req, res) => {
      const auth = req.headers.authorization;
      if (!auth?.startsWith('Bearer ')) {
        res.status(401).json({ error: 'Unauthorized' });
        return;
      }
      try {
        const claims = jsonwebtoken.verify(auth.slice(7), BENCH_JWT_SECRET, {
          algorithms: ['HS256'],
        }) as any;
        res.json({ sub: claims.sub, role: claims.role });
      } catch {
        res.status(401).json({ error: 'Invalid JWT signature' });
      }
    });

    app.get('/session', (req, res) => {
      const cookies = parseCookies(req.headers.cookie);
      res.setHeader('set-cookie', serializeCookie('seen', '1', { httpOnly: true, sameSite: 'Lax', path: '/' }));
      res.json({ session: cookies.session, theme: cookies.theme });
    });

    app.get('/large', (req, res) => {
      const json = JSON.stringify(LARGE_PAYLOAD);
      if (req.headers['accept-encoding']?.includes('gzip')) {
        res.setHeader('content-encoding', 'gzip');
        res.setHeader('vary', 'accept-encoding');
        res.type('application/json').send(gzipSync(json, { level: 4 }));
      } else {
        res.type('application/json').send(json);
      }
    });

    app.post('/config', (req, res) => {
      const parsed = ConfigSchema.safeParse(parseToml(req.body as string));
      if (!parsed.success) {
        res.status(400).json({ error: 'Validation failed' });
        return;
      }
      res
        .type('application/toml; charset=utf-8')
        .send(stringifyToml({ ok: true, title: parsed.data.title, port: parsed.data.server.port }));
    });

    app.listen(port, '127.0.0.1', () => {
      process.stdout.write('READY\n');
    });
    return;
  }

  throw new Error(`Unknown framework: ${framework}`);
}

// Keep unused import check clean when spawned
void createJwt;

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
