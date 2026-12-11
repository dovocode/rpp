import { serve as honoServe } from '@hono/node-server';
import { Hono } from 'hono';
import Fastify from 'fastify';
import express from 'express';
import { z } from 'zod';
import { rpp, s } from '../src/index.js';

const framework = process.argv[2]!;
const port = Number(process.argv[3] ?? 4100);

const RppCreateUser = s
  .object({
    name: s.string().min(1).max(100),
    email: s.string().email(),
    age: s.number().int().min(0).max(150),
    role: s.enum(['admin', 'user', 'guest']),
    tags: s.array(s.string().min(1)),
  })
  .compile();

const RppUserResponse = s
  .object({
    id: s.number().int(),
    name: s.string(),
    email: s.string(),
    age: s.number().int(),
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

async function main() {
  if (framework === 'rpp' || framework === 'rpp-jsval') {
    const app = rpp({ nativeValidation: framework === 'rpp' })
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
    process.stdout.write('READY\n');
    return;
  }

  if (framework === 'fastify') {
    const app = Fastify({ logger: false });
    app.get('/ping', (_req, reply) => {
      reply.type('text/plain; charset=utf-8').send('pong');
    });
    app.get<{ Params: { id: string }; Querystring: { include?: string } }>(
      '/users/:id',
      {
        schema: {
          response: {
            200: {
              type: 'object',
              properties: {
                id: { type: 'string' },
                include: { type: 'string' },
                name: { type: 'string' },
              },
              required: ['id', 'name'],
            },
          },
        },
      },
      (req, reply) => {
        reply.send({
          id: req.params.id,
          include: req.query.include,
          name: `User ${req.params.id}`,
        });
      },
    );
    app.post<{
      Body: { name: string; email: string; age: number; role: string; tags: string[] };
    }>(
      '/users',
      {
        schema: {
          body: {
            type: 'object',
            required: ['name', 'email', 'age', 'role', 'tags'],
            properties: {
              name: { type: 'string', minLength: 1, maxLength: 100 },
              email: { type: 'string', pattern: '^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$' },
              age: { type: 'integer', minimum: 0, maximum: 150 },
              role: { type: 'string', enum: ['admin', 'user', 'guest'] },
              tags: { type: 'array', items: { type: 'string', minLength: 1 } },
            },
          },
          response: {
            201: {
              type: 'object',
              properties: {
                id: { type: 'integer' },
                name: { type: 'string' },
                email: { type: 'string' },
                age: { type: 'integer' },
                role: { type: 'string' },
                tags: { type: 'array', items: { type: 'string' } },
              },
              required: ['id', 'name', 'email', 'age', 'role', 'tags'],
            },
          },
        },
      },
      (req, reply) => {
        reply.code(201).send({
          id: 1,
          name: req.body.name,
          email: req.body.email,
          age: req.body.age,
          role: req.body.role,
          tags: req.body.tags,
        });
      },
    );
    await app.listen({ host: '127.0.0.1', port });
    process.stdout.write('READY\n');
    return;
  }

  if (framework === 'hono-rpp' || framework === 'hono-zod') {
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
      let raw: unknown;
      try {
        raw = await c.req.json();
      } catch {
        return c.json({ error: 'Invalid JSON' }, 400);
      }
      if (framework === 'hono-rpp') {
        const res = RppCreateUser.safeParse(raw);
        if (!res.success) {
          return c.json({ error: 'Validation failed', issues: res.error.issues }, 400);
        }
        return c.json({ id: 1, ...res.data }, 201);
      } else {
        const res = ZodCreateUser.safeParse(raw);
        if (!res.success) {
          return c.json({ error: 'Validation failed', issues: res.error.issues }, 400);
        }
        return c.json({ id: 1, ...res.data }, 201);
      }
    });
    honoServe({ fetch: app.fetch, hostname: '127.0.0.1', port }, () => {
      process.stdout.write('READY\n');
    });
    return;
  }

  if (framework === 'express') {
    const app = express();
    app.disable('x-powered-by');
    app.use(express.json());
    app.get('/ping', (_req, res) => {
      res.type('text/plain').send('pong');
    });
    app.get('/users/:id', (req, res) => {
      res.json({
        id: req.params.id,
        include: typeof req.query.include === 'string' ? req.query.include : undefined,
        name: `User ${req.params.id}`,
      });
    });
    app.post('/users', (req, res) => {
      const parsed = ZodCreateUser.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: 'Validation failed', issues: parsed.error.issues });
        return;
      }
      res.status(201).json({ id: 1, ...parsed.data });
    });
    app.listen(port, '127.0.0.1', () => {
      process.stdout.write('READY\n');
    });
    return;
  }

  throw new Error(`Unknown framework: ${framework}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
