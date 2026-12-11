import { execFileSync, spawn, type ChildProcess } from 'node:child_process';
import { resolve } from 'node:path';

const LOADGEN = resolve(process.cwd(), 'bench/loadgen/target/release/rpp-loadgen');
const MISE = '/home/dominic/.local/bin/mise';

interface LoadResult {
  rps: number;
  ok: number;
  errors: number;
  elapsed_s: number;
  p50_us: number;
  p95_us: number;
  p99_us: number;
}

interface Scenario {
  name: string;
  method: string;
  path: string;
  body?: string;
  contentType?: string;
  headers?: string[];
  expectStatus: number;
}

const validUserBody = JSON.stringify({
  name: 'Dominic',
  email: 'dominic@example.com',
  age: 32,
  role: 'admin',
  tags: ['typescript', 'rust', 'http'],
});

const scenarios: Scenario[] = [
  { name: 'GET /ping', method: 'GET', path: '/ping', expectStatus: 200 },
  {
    name: 'GET /orgs/:orgId/repos/:repoId/issues/:issueId',
    method: 'GET',
    path: '/orgs/acme/repos/rpp/issues/777',
    expectStatus: 200,
  },
  {
    name: 'POST /users (validated JSON)',
    method: 'POST',
    path: '/users',
    body: validUserBody,
    contentType: 'application/json',
    expectStatus: 201,
  },
  {
    name: 'GET /gzip (~8KB compressed)',
    method: 'GET',
    path: '/gzip',
    headers: ['Accept-Encoding: gzip'],
    expectStatus: 200,
  },
];

function runLoadgen(port: number, sc: Scenario, connections = 128, durationMs = 2500): LoadResult {
  const args = [
    '--host',
    '127.0.0.1',
    '--port',
    String(port),
    '--method',
    sc.method,
    '--path',
    sc.path,
    '--connections',
    String(connections),
    '--warmup-ms',
    '600',
    '--duration-ms',
    String(durationMs),
    '--expect-status',
    String(sc.expectStatus),
  ];
  if (sc.body) args.push('--body', sc.body);
  if (sc.contentType) args.push('--content-type', sc.contentType);
  if (sc.headers) {
    for (const h of sc.headers) args.push('--header', h);
  }
  return JSON.parse(execFileSync(LOADGEN, args, { encoding: 'utf8' }).trim()) as LoadResult;
}

async function spawnProcess(
  cmd: string,
  args: string[],
  env?: NodeJS.ProcessEnv,
): Promise<ChildProcess> {
  const child = spawn(cmd, args, {
    stdio: ['ignore', 'pipe', 'pipe'],
    env: { ...process.env, ...env },
  });
  await new Promise<void>((res, rej) => {
    let stderr = '';
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      rej(new Error(`Timed out starting ${cmd} ${args.join(' ')}. stderr: ${stderr}`));
    }, 20_000);
    child.stdout.on('data', (d: Buffer) => {
      if (d.toString('utf8').includes('READY')) {
        clearTimeout(timer);
        res();
      }
    });
    child.stderr.on('data', (d: Buffer) => {
      stderr += d.toString('utf8');
    });
    child.on('exit', (code) => {
      clearTimeout(timer);
      rej(new Error(`Exited early (${code}): ${stderr}`));
    });
  });
  return child;
}

async function runTarget(
  label: string,
  cmd: string,
  args: string[],
  port: number,
  connections: number,
  durationMs: number,
  env?: NodeJS.ProcessEnv,
): Promise<Map<string, LoadResult>> {
  process.stdout.write(`Running ${label}...`);
  const child = await spawnProcess(cmd, args, env);
  const map = new Map<string, LoadResult>();
  try {
    for (const sc of scenarios) {
      const st = runLoadgen(port, sc, connections, durationMs);
      map.set(sc.name, st);
      process.stdout.write(` ${Math.round(st.rps / 1000)}k`);
    }
    process.stdout.write(' done\n');
  } finally {
    child.kill('SIGTERM');
    await new Promise((r) => setTimeout(r, 200));
  }
  return map;
}

async function main() {
  const connections = Number(process.env.BENCH_CONNECTIONS ?? 128);
  const durationMs = Number(process.env.BENCH_DURATION_MS ?? 2500);
  console.log(
    `Multi-Threaded Rust I/O & JS Cluster Benchmark (${connections} keep-alive conns, ${durationMs}ms)\n`,
  );

  let port = 4910;
  const rows: Array<{ label: string; results: Map<string, LoadResult> }> = [];

  // Part 1: Single JS thread, varying Rust Tokio I/O workerThreads
  for (const ioThreads of [4, 8, 16]) {
    const p = port++;
    const results = await runTarget(
      `Node 1 JS + ${ioThreads} Rust I/O`,
      process.execPath,
      ['bench/cluster-worker.mjs', String(p)],
      p,
      connections,
      durationMs,
      { RPP_IO_THREADS: String(ioThreads) },
    );
    rows.push({ label: `Node 1 JS + ${ioThreads} Rust I/O`, results });
  }

  // Part 2: Multi-threaded JS workers via rpp.cluster() on Node v24
  for (const workers of [2, 4, 8]) {
    const p = port++;
    const code = `import { rpp } from './dist/index.js'; const c = await rpp.cluster('./bench/cluster-worker.mjs', { port: ${p}, workers: ${workers} }); console.log('READY'); process.on('SIGTERM', async () => { await c.close(); process.exit(0); });`;
    const results = await runTarget(
      `Node cluster (${workers} JS workers)`,
      process.execPath,
      ['-e', code],
      p,
      connections,
      durationMs,
    );
    rows.push({ label: `Node cluster (${workers} JS workers)`, results });
  }

  // Part 3: Multi-threaded JS workers on Bun 1.4.5 and Deno 2.9.9 (4 JS workers)
  {
    const p = port++;
    const code = `import { rpp } from './dist/index.js'; const c = await rpp.cluster('./bench/cluster-worker.mjs', { port: ${p}, workers: 4 }); console.log('READY'); process.on('SIGTERM', async () => { await c.close(); process.exit(0); });`;
    const results = await runTarget(
      'Bun 1.4.5 cluster (4 JS workers)',
      MISE,
      ['x', 'bun@1.4.5', '--', 'bun', '-e', code],
      p,
      connections,
      durationMs,
    );
    rows.push({ label: 'Bun 1.4.5 cluster (4 JS workers)', results });
  }

  {
    const p = port++;
    const code = `import { rpp } from './dist/index.js'; const c = await rpp.cluster('./bench/cluster-worker.mjs', { port: ${p}, workers: 4 }); console.log('READY'); Deno.addSignalListener('SIGTERM', async () => { await c.close(); Deno.exit(0); });`;
    const results = await runTarget(
      'Deno 2.9.9 cluster (4 JS workers)',
      MISE,
      ['x', 'deno@2.9.9', '--', 'deno', 'eval', code],
      p,
      connections,
      durationMs,
    );
    rows.push({ label: 'Deno 2.9.9 cluster (4 JS workers)', results });
  }

  console.log('');
  const baseRow = rows[0]!;
  for (const sc of scenarios) {
    console.log(`--- ${sc.name} ---`);
    const baseRps = baseRow.results.get(sc.name)!.rps;
    for (const row of rows) {
      const st = row.results.get(sc.name)!;
      const rpsStr = Math.round(st.rps).toLocaleString('en-US').padStart(10);
      const gain = `${(st.rps / baseRps).toFixed(2)}x`;
      console.log(
        `  ${row.label.padEnd(36)} ${rpsStr} req/s | p50 ${String(st.p50_us).padStart(5)}µs | p99 ${String(st.p99_us).padStart(6)}µs | err ${st.errors} | ${gain}`,
      );
    }
    console.log('');
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
