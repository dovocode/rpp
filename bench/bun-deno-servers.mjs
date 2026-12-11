import { Hono } from 'hono';
import { z } from 'zod';
import { rpp, s } from '../dist/index.js';

const mode = process.argv[2];
const port = Number(process.argv[3] ?? 4700);

const RppCreateUser = s
  .object({
    name: s.string().min(1).max(100),
    email: s.email(),
    age: s.int().min(0).max(150),
    role: s.enum(['admin', 'user', 'guest']),
    tags: s.array(s.string().min(1)),
  })
  .compile();

const RppUserResponse = s
  .object({
    id: s.int(),
    name: s.string(),
    email: s.string(),
    age: s.int(),
    role: s.enum(['admin', 'user', 'guest']),
    tags: s.array(s.string()),
  })
  .compile();

const RppLookupResponse = s
  .object({
    id: s.string(),
    include: s.string().optional(),
    name: s.string(),
  })
  .compile();

const ZodCreateUser = z.object({
  name: z.string().min(1).max(100),
  email: z.string().email(),
  age: z.number().int().min(0).max(150),
  role: z.enum(['admin', 'user', 'guest']),
  tags: z.array(z.string().min(1)),
});

function createHonoApp(useZod) {
  const app = new Hono();
  app.get('/ping', (c) => c.text('pong'));
  app.get('/users/:id', (c) => {
    const id = c.req.param('id');
    return c.json({
      id,
      include: c.req.query('include'),
      name: `User ${id}`,
    });
  });
  app.post('/users', async (c) => {
    let raw;
    try {
      raw = await c.req.json();
    } catch {
      return c.json({ error: 'Invalid JSON' }, 400);
    }
    if (useZod) {
      const res = ZodCreateUser.safeParse(raw);
      if (!res.success) return c.json({ error: 'Validation failed', issues: res.error.issues }, 400);
      return c.json({ id: 1, ...res.data }, 201);
    }
    const res = RppCreateUser.safeParse(raw);
    if (!res.success) return c.json({ error: 'Validation failed', issues: res.error.issues }, 400);
    return c.json({ id: 1, ...res.data }, 201);
  });
  return app;
}

if (mode === 'rpp') {
  const app = rpp()
    .get('/ping', () => 'pong')
    .get('/users/:id', { response: RppLookupResponse }, ({ params, query }) => ({
      id: params.id,
      include: query.include,
      name: `User ${params.id}`,
    }))
    .post(
      '/users',
      { body: RppCreateUser, response: RppUserResponse, status: 201 },
      ({ body }) => ({ id: 1, ...body }),
    );
  await app.listen(port);
  console.log('READY');
} else if (mode === 'bun-native') {
  globalThis.Bun.serve({
    hostname: '127.0.0.1',
    port,
    routes: {
      '/ping': () => new Response('pong'),
      '/users/:id': (req) => {
        const id = req.params.id;
        const qIdx = req.url.indexOf('include=');
        const include = qIdx === -1 ? undefined : req.url.slice(qIdx + 8).split('&', 1)[0];
        return Response.json({ id, include, name: `User ${id}` });
      },
      '/users': {
        POST: async (req) => {
          let raw;
          try {
            raw = await req.json();
          } catch {
            return Response.json({ error: 'Invalid JSON' }, { status: 400 });
          }
          const res = RppCreateUser.safeParse(raw);
          if (!res.success) {
            return Response.json({ error: 'Validation failed', issues: res.error.issues }, { status: 400 });
          }
          return Response.json({ id: 1, ...res.data }, { status: 201 });
        },
      },
    },
    fetch() {
      return new Response('Not Found', { status: 404 });
    },
  });
  console.log('READY');
} else if (mode === 'bun-hono-rpp' || mode === 'bun-hono-zod') {
  const app = createHonoApp(mode === 'bun-hono-zod');
  globalThis.Bun.serve({
    hostname: '127.0.0.1',
    port,
    fetch: app.fetch,
  });
  console.log('READY');
} else if (mode === 'deno-native') {
  globalThis.Deno.serve({ hostname: '127.0.0.1', port, onListen: () => console.log('READY') }, async (req) => {
    const url = new URL(req.url);
    const p = url.pathname;
    if (req.method === 'GET' && p === '/ping') {
      return new Response('pong');
    }
    if (req.method === 'GET' && p.startsWith('/users/')) {
      const id = p.slice(7);
      const include = url.searchParams.get('include') ?? undefined;
      return Response.json({ id, include, name: `User ${id}` });
    }
    if (req.method === 'POST' && p === '/users') {
      let raw;
      try {
        raw = await req.json();
      } catch {
        return Response.json({ error: 'Invalid JSON' }, { status: 400 });
      }
      const res = RppCreateUser.safeParse(raw);
      if (!res.success) {
        return Response.json({ error: 'Validation failed', issues: res.error.issues }, { status: 400 });
      }
      return Response.json({ id: 1, ...res.data }, { status: 201 });
    }
    return new Response('Not Found', { status: 404 });
  });
} else if (mode === 'deno-hono-rpp' || mode === 'deno-hono-zod') {
  const app = createHonoApp(mode === 'deno-hono-zod');
  globalThis.Deno.serve({ hostname: '127.0.0.1', port, onListen: () => console.log('READY') }, app.fetch);
} else {
  throw new Error(`Unknown mode: ${mode}`);
}
