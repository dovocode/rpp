import * as os from 'node:os';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  isMainThread,
  parentPort,
  threadId,
  Worker,
  workerData,
} from 'node:worker_threads';
import type { ClusterHandle, ClusterOptions, ClusterWorkerInfo } from './types.js';

export interface InternalClusterWorkerData {
  readonly __rppClusterWorker: true;
  readonly workerIndex: number;
  readonly totalWorkers: number;
  readonly host: string;
  readonly port: number;
  readonly ioThreads: number;
  readonly data?: unknown;
}

interface ReadyMessage {
  readonly type: 'rpp:ready';
  readonly host: string;
  readonly port: number;
  readonly threadId: number;
  readonly workerIndex: number;
}

interface ClosedMessage {
  readonly type: 'rpp:closed';
}

export function getCpuCount(): number {
  if (typeof os.availableParallelism === 'function') {
    const n = os.availableParallelism();
    if (n > 0) return n;
  }
  const len = os.cpus()?.length ?? 0;
  return len > 0 ? len : 4;
}

export function resolveWorkerCount(workers: number | 'auto' | undefined): number {
  if (workers === undefined) return 1;
  if (workers === 'auto') return Math.max(1, Math.min(getCpuCount(), 8));
  if (!Number.isInteger(workers) || workers < 1) {
    throw new RangeError(`Invalid workers count: ${String(workers)}. Expected 'auto' or an integer >= 1.`);
  }
  return workers;
}

export function resolvePerWorkerIoThreads(
  totalWorkers: number,
  explicitWorkerThreads?: number,
): number {
  if (explicitWorkerThreads !== undefined) {
    return Math.max(1, Math.floor(explicitWorkerThreads));
  }
  return Math.max(1, Math.floor(getCpuCount() / Math.max(1, totalWorkers)));
}

function rawClusterWorkerData(): InternalClusterWorkerData | null {
  if (isMainThread) return null;
  if (
    typeof workerData === 'object' &&
    workerData !== null &&
    (workerData as { __rppClusterWorker?: unknown }).__rppClusterWorker === true
  ) {
    return workerData as InternalClusterWorkerData;
  }
  return null;
}

/** Returns true when executing inside an `@dovocode/rpp` multi-threaded JS worker. */
export function isClusterWorker(): boolean {
  return rawClusterWorkerData() !== null;
}

/** Returns worker metadata when executing inside an `@dovocode/rpp` cluster worker, or `null` on the main thread. */
export function getClusterWorkerInfo(): ClusterWorkerInfo | null {
  const wd = rawClusterWorkerData();
  if (!wd) return null;
  return {
    workerIndex: wd.workerIndex,
    totalWorkers: wd.totalWorkers,
    threadId,
    host: wd.host,
    port: wd.port,
    ioThreads: wd.ioThreads,
    data: wd.data,
  };
}

export function attachClusterWorkerLifecycle(
  host: string,
  port: number,
  closeServer: () => Promise<void>,
): void {
  const wd = rawClusterWorkerData();
  if (!wd || !parentPort) return;

  const portHandle = parentPort;
  const onMessage = (msg: unknown) => {
    if (typeof msg === 'object' && msg !== null && (msg as { type?: unknown }).type === 'rpp:close') {
      portHandle.off('message', onMessage);
      closeServer()
        .catch(() => {})
        .finally(() => {
          const reply: ClosedMessage = { type: 'rpp:closed' };
          try {
            portHandle.postMessage(reply);
          } catch {
            // parent already closed
          }
          if (typeof portHandle.close === 'function') {
            portHandle.close();
          } else if (typeof (globalThis as any).close === 'function') {
            (globalThis as any).close();
          }
        });
    }
  };
  portHandle.on('message', onMessage);

  const ready: ReadyMessage = {
    type: 'rpp:ready',
    host,
    port,
    threadId,
    workerIndex: wd.workerIndex,
  };
  portHandle.postMessage(ready);
}

function normalizeEntryUrl(entry: string | URL): URL {
  if (entry instanceof URL) return entry;
  if (entry.startsWith('file://')) return new URL(entry);
  return pathToFileURL(resolve(entry));
}

export interface SpawnedWorker {
  readonly worker: Worker;
  readonly host: string;
  readonly port: number;
  readonly threadId: number;
  readonly workerIndex: number;
}

export async function spawnClusterWorker(
  entry: string | URL,
  data: InternalClusterWorkerData,
  startupTimeoutMs = 30_000,
): Promise<SpawnedWorker> {
  const entryUrl = normalizeEntryUrl(entry);
  const opts: ConstructorParameters<typeof Worker>[1] = {
    workerData: data,
  };
  const isDeno = typeof (globalThis as any).Deno !== 'undefined';
  const isBun = typeof (globalThis as any).Bun !== 'undefined';
  if (!isDeno && !isBun && Array.isArray(process.execArgv) && process.execArgv.length > 0) {
    opts.execArgv = [...process.execArgv];
  }

  const worker = new Worker(entryUrl, opts);

  return await new Promise<SpawnedWorker>((resolveReady, rejectReady) => {
    let settled = false;

    const cleanupListeners = () => {
      clearTimeout(timer);
      worker.off('message', onMessage);
      worker.off('error', onError);
      worker.off('exit', onExit);
    };

    const fail = (err: Error) => {
      if (settled) return;
      settled = true;
      cleanupListeners();
      void worker.terminate().catch(() => {});
      rejectReady(err);
    };

    const timer = setTimeout(() => {
      fail(
        new Error(
          `rpp cluster worker #${data.workerIndex} timed out after ${startupTimeoutMs}ms waiting for listen()`,
        ),
      );
    }, startupTimeoutMs);

    const onMessage = (msg: unknown) => {
      if (
        typeof msg === 'object' &&
        msg !== null &&
        (msg as { type?: unknown }).type === 'rpp:ready'
      ) {
        if (settled) return;
        settled = true;
        cleanupListeners();
        const ready = msg as ReadyMessage;
        resolveReady({
          worker,
          host: ready.host,
          port: ready.port,
          threadId: ready.threadId,
          workerIndex: ready.workerIndex,
        });
      }
    };

    const onError = (err: Error) => {
      fail(err instanceof Error ? err : new Error(String(err)));
    };

    const onExit = (code: number) => {
      fail(
        new Error(
          `rpp cluster worker #${data.workerIndex} exited with code ${code} before signaling ready`,
        ),
      );
    };

    worker.on('message', onMessage);
    worker.on('error', onError);
    worker.on('exit', onExit);
  });
}

export async function closeClusterWorkers(workers: readonly Worker[]): Promise<void> {
  await Promise.all(
    workers.map(
      (w) =>
        new Promise<void>((resolveClose) => {
          let done = false;
          const finish = () => {
            if (done) return;
            done = true;
            clearTimeout(forceTimer);
            w.off('message', onMessage);
            w.off('exit', onExit);
            resolveClose();
          };
          const onMessage = (msg: unknown) => {
            if (
              typeof msg === 'object' &&
              msg !== null &&
              (msg as { type?: unknown }).type === 'rpp:closed'
            ) {
              // Give the worker a brief window to exit cleanly after closing native server
              setTimeout(() => {
                if (!done) {
                  void w.terminate().finally(finish);
                }
              }, 100);
            }
          };
          const onExit = () => finish();
          const forceTimer = setTimeout(() => {
            void w.terminate().finally(finish);
          }, 5_000);

          w.on('message', onMessage);
          w.on('exit', onExit);
          try {
            w.postMessage({ type: 'rpp:close' });
          } catch {
            void w.terminate().finally(finish);
          }
        }),
    ),
  );
}

/**
 * Spawns `workers` isolated JS worker threads sharing the same `host:port` via OS `SO_REUSEPORT`
 * kernel load balancing. Each worker executes `entry`, which calls `app.listen(...)`.
 */
export async function serveCluster(
  entry: string | URL,
  options: ClusterOptions = {},
): Promise<ClusterHandle> {
  const totalWorkers = resolveWorkerCount(options.workers ?? 'auto');
  if (totalWorkers > 1 && process.platform === 'win32') {
    throw new Error(
      'Multi-threaded JS workers require OS SO_REUSEPORT support (Linux/macOS). On Windows, pass workers: 1 (Rust I/O remains multi-threaded across all CPU cores).',
    );
  }

  const host = options.host ?? '127.0.0.1';
  const requestedPort = options.port ?? 3000;
  const ioThreads = resolvePerWorkerIoThreads(totalWorkers, options.workerThreads);
  const timeoutMs = options.startupTimeoutMs ?? 30_000;

  const spawned: SpawnedWorker[] = [];
  try {
    // If port === 0, bind worker 0 first to obtain the OS-assigned ephemeral port
    const first = await spawnClusterWorker(
      entry,
      {
        __rppClusterWorker: true,
        workerIndex: 0,
        totalWorkers,
        host,
        port: requestedPort,
        ioThreads,
        data: options.data,
      },
      timeoutMs,
    );
    spawned.push(first);

    if (totalWorkers > 1) {
      const restPromises: Array<Promise<SpawnedWorker>> = [];
      for (let idx = 1; idx < totalWorkers; idx++) {
        restPromises.push(
          spawnClusterWorker(
            entry,
            {
              __rppClusterWorker: true,
              workerIndex: idx,
              totalWorkers,
              host: first.host,
              port: first.port,
              ioThreads,
              data: options.data,
            },
            timeoutMs,
          ),
        );
      }
      const settled = await Promise.allSettled(restPromises);
      let firstErr: unknown = null;
      for (const res of settled) {
        if (res.status === 'fulfilled') {
          spawned.push(res.value);
        } else if (firstErr === null) {
          firstErr = res.reason;
        }
      }
      if (firstErr !== null) {
        throw firstErr;
      }
    }

    const workers = spawned.map((s) => s.worker);
    let closed = false;

    return {
      host: first.host,
      port: first.port,
      url: `http://${first.host}:${first.port}`,
      workers: spawned.length,
      threadIds: spawned.map((s) => s.threadId),
      async close(): Promise<void> {
        if (closed) return;
        closed = true;
        await closeClusterWorkers(workers);
      },
    };
  } catch (err) {
    await closeClusterWorkers(spawned.map((s) => s.worker));
    throw err;
  }
}
