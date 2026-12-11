import { threadId } from 'node:worker_threads';
import { describe, expect, it } from 'vitest';
import { rpp } from '../src/index.js';

const workerEntry = new URL('./fixtures/cluster-worker.mjs', import.meta.url);

describe('multi-threaded Rust I/O default & opt-in JS worker clustering', () => {
  it('keeps JS single-threaded with shared closure state by default', async () => {
    let hits = 0;
    const app = rpp().get('/count', () => ({ hits: ++hits, threadId }));
    const addr = await app.listen(0);
    try {
      expect(addr.workers).toBe(1);
      expect(addr.reusePort).toBe(false);

      const r1 = (await (await fetch(`${addr.url}/count`, { headers: { connection: 'close' } })).json()) as {
        hits: number;
        threadId: number;
      };
      const r2 = (await (await fetch(`${addr.url}/count`, { headers: { connection: 'close' } })).json()) as {
        hits: number;
        threadId: number;
      };
      expect(r1.hits).toBe(1);
      expect(r2.hits).toBe(2);
      expect(r1.threadId).toBe(threadId);
      expect(r2.threadId).toBe(threadId);
    } finally {
      await app.close();
    }
  });

  it.skipIf(process.platform === 'win32')(
    'serves requests across multiple isolated JS worker threads via rpp.cluster() and SO_REUSEPORT',
    async () => {
    const cluster = await rpp.cluster(workerEntry, {
      port: 0,
      workers: 4,
      data: { tag: 'alpha' },
    });

    try {
      expect(cluster.workers).toBe(4);
      expect(cluster.threadIds.length).toBe(4);
      expect(new Set(cluster.threadIds).size).toBe(4);

      // Fire 32 independent connections so the OS kernel balances across SO_REUSEPORT workers
      const seenThreads = new Set<number>();
      const seenIndices = new Set<number>();
      const responses = await Promise.all(
        Array.from({ length: 32 }, async () => {
          const res = await fetch(`${cluster.url}/whoami`, { headers: { connection: 'close' } });
          expect(res.status).toBe(200);
          return (await res.json()) as {
            threadId: number;
            workerIndex: number;
            totalWorkers: number;
            tag: string | null;
          };
        }),
      );

      for (const body of responses) {
        seenThreads.add(body.threadId);
        seenIndices.add(body.workerIndex);
        expect(body.totalWorkers).toBe(4);
        expect(body.tag).toBe('alpha');
      }

      // Linux kernel SO_REUSEPORT load-balances incoming TCP connections across worker threads;
      // macOS (XNU) allows shared binding without kernel TCP load-balancing across sockets.
      if (process.platform === 'linux') {
        expect(seenThreads.size).toBeGreaterThan(1);
        expect(seenIndices.size).toBeGreaterThan(1);
      } else {
        expect(seenThreads.size).toBeGreaterThanOrEqual(1);
      }

      // Verify dynamic, wildcard, and validated POST routes through the cluster
      const dyn = await fetch(`${cluster.url}/orgs/acme/repos/rpp`, {
        headers: { connection: 'close' },
      });
      expect(dyn.status).toBe(200);
      expect(await dyn.json()).toMatchObject({ orgId: 'acme', repoId: 'rpp' });

      const wild = await fetch(`${cluster.url}/files/docs/guides/cluster.md`, {
        headers: { connection: 'close' },
      });
      expect(wild.status).toBe(200);
      expect(await wild.json()).toMatchObject({ filepath: 'docs/guides/cluster.md' });

      const postOk = await fetch(`${cluster.url}/echo`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', connection: 'close' },
        body: JSON.stringify({ msg: 'hello' }),
      });
      expect(postOk.status).toBe(200);
      expect(await postOk.json()).toMatchObject({ msg: 'hello' });

      const postBad = await fetch(`${cluster.url}/echo`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', connection: 'close' },
        body: JSON.stringify({ msg: '' }),
      });
      expect(postBad.status).toBe(400);
    } finally {
      await cluster.close();
    }
  });

  it.skipIf(process.platform === 'win32')(
    'supports app.listen({ port: 0, workers, workerEntry }) with main thread + sibling workers',
    async () => {
    const app = rpp().get('/whoami', () => ({
      threadId,
      workerIndex: 0,
      totalWorkers: 3,
      tag: null,
    }));

    const addr = await app.listen({
      port: 0,
      workers: 3,
      workerEntry,
    });

    try {
      expect(addr.workers).toBe(3);
      expect(addr.reusePort).toBe(true);

      const seenThreads = new Set<number>();
      await Promise.all(
        Array.from({ length: 32 }, async () => {
          const res = await fetch(`${addr.url}/whoami`, { headers: { connection: 'close' } });
          expect(res.status).toBe(200);
          const body = (await res.json()) as { threadId: number };
          seenThreads.add(body.threadId);
        }),
      );

      if (process.platform === 'linux') {
        expect(seenThreads.size).toBeGreaterThan(1);
      } else {
        expect(seenThreads.size).toBeGreaterThanOrEqual(1);
      }
    } finally {
      await app.close();
    }
  });

  it.runIf(process.platform === 'win32')(
    'rejects multi-worker JS clustering with a clear message on Windows',
    async () => {
      await expect(rpp.cluster(workerEntry, { port: 0, workers: 2 })).rejects.toThrow(
        /SO_REUSEPORT/i,
      );
    },
  );
});
