import { threadId } from 'node:worker_threads';
import { getClusterWorkerInfo, rpp, s } from '../../dist/index.js';

const info = getClusterWorkerInfo();

const app = rpp()
  .get('/whoami', () => ({
    threadId,
    workerIndex: info?.workerIndex ?? 0,
    totalWorkers: info?.totalWorkers ?? 1,
    tag: info?.data?.tag ?? null,
  }))
  .get('/orgs/:orgId/repos/:repoId', ({ params }) => ({
    ...params,
    threadId,
  }))
  .get('/files/*filepath', ({ params }) => ({
    filepath: params.filepath,
    threadId,
  }))
  .post(
    '/echo',
    { body: s.object({ msg: s.string().min(1) }) },
    ({ body }) => ({ msg: body.msg, threadId }),
  );

await app.listen(0);
