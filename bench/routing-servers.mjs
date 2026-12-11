import express from 'express';
import Fastify from 'fastify';
import { Hono } from 'hono';
import { serve as honoNodeServe } from '@hono/node-server';
import { rpp, s } from '../dist/index.js';

const mode = process.argv[2];
const port = Number(process.argv[3] ?? 4800);

const MultiParamRes = s
  .object({ orgId: s.string(), repoId: s.string(), issueId: s.string() })
  .compile();
const WildcardRes = s.object({ filepath: s.string() }).compile();
const NumericUserRes = s.object({ kind: s.string(), id: s.string() }).compile();
const ArchiveRes = s.object({ year: s.string(), month: s.string() }).compile();

if (mode === 'rpp') {
  const app = rpp()
    .get('/users/me', () => ({ kind: 'static' }))
    .get('/users/:id{[0-9]+}', { response: NumericUserRes }, ({ params }) => ({
      kind: 'numeric',
      id: params.id,
    }))
    .get('/users/:username', ({ params }) => ({ kind: 'username', username: params.username }))
    .get('/orgs/:orgId/repos/:repoId/issues/:issueId', { response: MultiParamRes }, ({ params }) => ({
      orgId: params.orgId,
      repoId: params.repoId,
      issueId: params.issueId,
    }))
    .get('/files/*filepath', { response: WildcardRes }, ({ params }) => ({
      filepath: params.filepath,
    }))
    .get('/archive/:year/:month?', { response: ArchiveRes }, ({ params }) => ({
      year: params.year,
      month: params.month ?? 'all',
    }));

  await app.listen(port);
  console.log('READY');
} else if (mode === 'fastify') {
  const app = Fastify({ logger: false });
  app.get('/users/me', () => ({ kind: 'static' }));
  app.get('/users/:id(^\\d+$)', (req) => ({
    kind: 'numeric',
    id: req.params.id,
  }));
  app.get('/users/:username', (req) => ({
    kind: 'username',
    username: req.params.username,
  }));
  app.get('/orgs/:orgId/repos/:repoId/issues/:issueId', (req) => ({
    orgId: req.params.orgId,
    repoId: req.params.repoId,
    issueId: req.params.issueId,
  }));
  app.get('/files/*', (req) => ({
    filepath: req.params['*'],
  }));
  app.get('/archive/:year/:month', (req) => ({
    year: req.params.year,
    month: req.params.month,
  }));
  app.get('/archive/:year', (req) => ({
    year: req.params.year,
    month: 'all',
  }));
  await app.listen({ host: '127.0.0.1', port });
  console.log('READY');
} else if (mode === 'hono-node' || mode === 'hono-bun' || mode === 'hono-deno') {
  const app = new Hono();
  app.get('/users/me', (c) => c.json({ kind: 'static' }));
  app.get('/users/:id{[0-9]+}', (c) => c.json({ kind: 'numeric', id: c.req.param('id') }));
  app.get('/users/:username', (c) => c.json({ kind: 'username', username: c.req.param('username') }));
  app.get('/orgs/:orgId/repos/:repoId/issues/:issueId', (c) =>
    c.json({
      orgId: c.req.param('orgId'),
      repoId: c.req.param('repoId'),
      issueId: c.req.param('issueId'),
    }),
  );
  app.get('/files/*', (c) => c.json({ filepath: c.req.path.slice(7) }));
  app.get('/archive/:year/:month?', (c) =>
    c.json({ year: c.req.param('year'), month: c.req.param('month') ?? 'all' }),
  );

  if (mode === 'hono-node') {
    honoNodeServe({ fetch: app.fetch, hostname: '127.0.0.1', port }, () => {
      console.log('READY');
    });
  } else if (mode === 'hono-bun') {
    globalThis.Bun.serve({ hostname: '127.0.0.1', port, fetch: app.fetch });
    console.log('READY');
  } else {
    globalThis.Deno.serve({ hostname: '127.0.0.1', port, onListen: () => console.log('READY') }, app.fetch);
  }
} else if (mode === 'express') {
  const app = express();
  app.disable('x-powered-by');
  app.disable('etag');
  app.get('/users/me', (_req, res) => res.json({ kind: 'static' }));
  app.get('/users/:id', (req, res) => {
    const id = req.params.id;
    if (/^[0-9]+$/.test(id)) return res.json({ kind: 'numeric', id });
    return res.json({ kind: 'username', username: id });
  });
  app.get('/orgs/:orgId/repos/:repoId/issues/:issueId', (req, res) =>
    res.json({
      orgId: req.params.orgId,
      repoId: req.params.repoId,
      issueId: req.params.issueId,
    }),
  );
  app.get('/files/*filepath', (req, res) => {
    const fp = req.params.filepath;
    res.json({ filepath: Array.isArray(fp) ? fp.join('/') : fp });
  });
  app.get('/archive/:year{/:month}', (req, res) =>
    res.json({ year: req.params.year, month: req.params.month ?? 'all' }),
  );
  app.listen(port, '127.0.0.1', () => {
    console.log('READY');
  });
} else if (mode === 'bun-native') {
  globalThis.Bun.serve({
    hostname: '127.0.0.1',
    port,
    routes: {
      '/users/me': () => Response.json({ kind: 'static' }),
      '/users/:id': (req) => {
        const id = req.params.id;
        if (/^[0-9]+$/.test(id)) return Response.json({ kind: 'numeric', id });
        return Response.json({ kind: 'username', username: id });
      },
      '/orgs/:orgId/repos/:repoId/issues/:issueId': (req) =>
        Response.json({
          orgId: req.params.orgId,
          repoId: req.params.repoId,
          issueId: req.params.issueId,
        }),
      '/files/*': (req) => {
        const idx = req.url.indexOf('/files/');
        return Response.json({ filepath: req.url.slice(idx + 7) });
      },
      '/archive/:year': (req) => Response.json({ year: req.params.year, month: 'all' }),
      '/archive/:year/:month': (req) =>
        Response.json({ year: req.params.year, month: req.params.month }),
    },
    fetch() {
      return new Response('Not Found', { status: 404 });
    },
  });
  console.log('READY');
} else {
  throw new Error(`Unknown mode: ${mode}`);
}
