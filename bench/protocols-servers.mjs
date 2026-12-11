import { writeFileSync } from 'node:fs';
import Fastify from 'fastify';
import { rpp, s } from '../dist/index.js';

const mode = process.argv[2];
const port = Number(process.argv[3] ?? 5000);
const caOutPath = process.argv[4];

const CreateUser = s
  .object({
    name: s.string().min(1).max(100),
    email: s.email(),
    age: s.int().min(0).max(150),
    role: s.enum(['admin', 'user', 'guest']),
    tags: s.array(s.string().min(1)),
  })
  .compile();

const UserResponse = s
  .object({
    id: s.int(),
    name: s.string(),
    email: s.string(),
    age: s.int(),
    role: s.enum(['admin', 'user', 'guest']),
    tags: s.array(s.string()),
  })
  .compile();

const MultiParamRes = s
  .object({ orgId: s.string(), repoId: s.string(), issueId: s.string() })
  .compile();

function addRppRoutes(app) {
  return app
    .get('/ping', () => 'pong')
    .get('/orgs/:orgId/repos/:repoId/issues/:issueId', { response: MultiParamRes }, ({ params }) => ({
      orgId: params.orgId,
      repoId: params.repoId,
      issueId: params.issueId,
    }))
    .post('/users', { body: CreateUser, response: UserResponse, status: 201 }, ({ body }) => ({
      id: 1,
      ...body,
    }));
}

if (mode === 'rpp-h1-h2c') {
  const app = addRppRoutes(rpp({ http2: true }));
  await app.listen(port);
  console.log('READY');
} else if (mode === 'rpp-tls-h2-h3') {
  const app = addRppRoutes(rpp({ tls: { selfSigned: true }, http2: true, http3: true }));
  const info = await app.listen(port);
  if (caOutPath && info.certPem) {
    writeFileSync(caOutPath, info.certPem, 'utf8');
  }
  console.log('READY');
} else if (mode === 'fastify-h1') {
  const app = Fastify({ logger: false });
  app.get('/ping', (_req, reply) => reply.type('text/plain').send('pong'));
  app.get('/orgs/:orgId/repos/:repoId/issues/:issueId', (req) => ({
    orgId: req.params.orgId,
    repoId: req.params.repoId,
    issueId: req.params.issueId,
  }));
  app.post('/users', (req, reply) => {
    const res = CreateUser.safeParse(req.body);
    if (!res.success) return reply.code(400).send({ error: 'Validation failed' });
    return reply.code(201).send({ id: 1, ...res.data });
  });
  await app.listen({ host: '127.0.0.1', port });
  console.log('READY');
} else if (mode === 'fastify-h2c') {
  const app = Fastify({ logger: false, http2: true });
  app.get('/ping', (_req, reply) => reply.type('text/plain').send('pong'));
  app.get('/orgs/:orgId/repos/:repoId/issues/:issueId', (req) => ({
    orgId: req.params.orgId,
    repoId: req.params.repoId,
    issueId: req.params.issueId,
  }));
  app.post('/users', (req, reply) => {
    const res = CreateUser.safeParse(req.body);
    if (!res.success) return reply.code(400).send({ error: 'Validation failed' });
    return reply.code(201).send({ id: 1, ...res.data });
  });
  await app.listen({ host: '127.0.0.1', port });
  console.log('READY');
} else {
  throw new Error(`Unknown mode: ${mode}`);
}
