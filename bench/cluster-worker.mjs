import { getClusterWorkerInfo, rpp, s } from '../dist/index.js';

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

const bigPayload = {
  items: Array.from({ length: 80 }, (_, idx) => ({
    id: idx + 1,
    name: `Record ${idx + 1}`,
    description: 'High-throughput multi-threaded HTTP compression payload benchmark entry',
    tags: ['rust', 'tokio', 'napi', 'rpp'],
  })),
};

const workerInfo = getClusterWorkerInfo();
const explicitIoThreads = process.env.RPP_IO_THREADS ? Number(process.env.RPP_IO_THREADS) : undefined;
const port = Number(process.argv[2] ?? 0);

const app = rpp({
  workerThreads: workerInfo ? workerInfo.ioThreads : explicitIoThreads,
})
  .compress({ threshold: 1024, level: 4 })
  .get('/ping', () => 'pong')
  .get('/orgs/:orgId/repos/:repoId/issues/:issueId', { response: MultiParamRes }, ({ params }) => ({
    orgId: params.orgId,
    repoId: params.repoId,
    issueId: params.issueId,
  }))
  .post('/users', { body: CreateUser, response: UserResponse, status: 201 }, ({ body }) => ({
    id: 1,
    ...body,
  }))
  .get('/gzip', () => bigPayload);

await app.listen(port);
if (!workerInfo) {
  console.log('READY');
}
