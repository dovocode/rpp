import { execFileSync, spawn, type ChildProcess } from 'node:child_process';
import { resolve } from 'node:path';

const LOADGEN = resolve(process.cwd(), 'bench/loadgen/target/release/rpp-loadgen');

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
  expectStatus: number;
  verify: (status: number, text: string) => void;
}

const validUserBody = JSON.stringify({
  name: 'Dominic',
  email: 'dominic@example.com',
  age: 32,
  role: 'admin',
  tags: ['typescript', 'rust', 'http'],
});

const invalidUserBody = JSON.stringify({
  name: '',
  email: 'bad-email',
  age: -10,
  role: 'superuser',
  tags: [''],
});

const scenarios: Scenario[] = [
  {
    name: 'NestJS GET /ping (plaintext)',
    method: 'GET',
    path: '/ping',
    expectStatus: 200,
    verify: (status, text) => {
      if (status !== 200 || text !== 'pong') {
        throw new Error(`GET /ping mismatch: status=${status} body=${text}`);
      }
    },
  },
  {
    name: 'NestJS GET /users/:id?include=posts (params + query + JSON)',
    method: 'GET',
    path: '/users/42?include=posts',
    expectStatus: 200,
    verify: (status, text) => {
      const obj = JSON.parse(text);
      if (status !== 200 || obj.id !== '42' || obj.include !== 'posts' || obj.name !== 'User 42') {
        throw new Error(`GET /users/42 mismatch: status=${status} body=${text}`);
      }
    },
  },
  {
    name: 'NestJS POST /users (JSON parse + schemaPipe + JSON response)',
    method: 'POST',
    path: '/users',
    body: validUserBody,
    contentType: 'application/json',
    expectStatus: 201,
    verify: (status, text) => {
      const obj = JSON.parse(text);
      if (status !== 201 || obj.id !== 1 || obj.name !== 'Dominic' || obj.email !== 'dominic@example.com') {
        throw new Error(`POST /users mismatch: status=${status} body=${text}`);
      }
    },
  },
  {
    name: 'NestJS POST /users INVALID (reject invalid JSON -> 400)',
    method: 'POST',
    path: '/users',
    body: invalidUserBody,
    contentType: 'application/json',
    expectStatus: 400,
    verify: (status) => {
      if (status !== 400) {
        throw new Error(`POST /users invalid mismatch: status=${status}`);
      }
    },
  },
];

const adapters = [
  { id: 'rpp', label: 'NestJS + RppAdapter' },
  { id: 'fastify', label: 'NestJS + FastifyAdapter' },
  { id: 'hono', label: 'NestJS + HonoAdapter' },
  { id: 'express', label: 'NestJS + ExpressAdapter' },
];

async function spawnServer(adapterId: string, port: number): Promise<ChildProcess> {
  const child = spawn(
    process.execPath,
    ['--import', 'tsx', 'bench/nestjs-servers.ts', adapterId, String(port)],
    { stdio: ['ignore', 'pipe', 'pipe'] },
  );

  await new Promise<void>((resolveReady, rejectReady) => {
    let stderr = '';
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      rejectReady(new Error(`NestJS ${adapterId} timed out starting. stderr: ${stderr}`));
    }, 15_000);

    child.stdout.on('data', (chunk: Buffer) => {
      if (chunk.toString('utf8').includes('READY')) {
        clearTimeout(timer);
        resolveReady();
      }
    });
    child.stderr.on('data', (chunk: Buffer) => {
      stderr += chunk.toString('utf8');
    });
    child.on('exit', (code) => {
      clearTimeout(timer);
      rejectReady(new Error(`NestJS ${adapterId} exited early (${code}). stderr: ${stderr}`));
    });
  });

  return child;
}

function runLoadgen(port: number, sc: Scenario, connections = 64, durationMs = 3000): LoadResult {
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
    '800',
    '--duration-ms',
    String(durationMs),
    '--expect-status',
    String(sc.expectStatus),
  ];
  if (sc.body) args.push('--body', sc.body);
  if (sc.contentType) args.push('--content-type', sc.contentType);

  const out = execFileSync(LOADGEN, args, { encoding: 'utf8' }).trim();
  return JSON.parse(out) as LoadResult;
}

async function main() {
  const connections = Number(process.env.BENCH_CONNECTIONS ?? 64);
  const durationMs = Number(process.env.BENCH_DURATION_MS ?? 3000);
  console.log(
    `NestJS v12 HTTP Adapter Benchmark: Node ${process.version}, ${connections} keep-alive connections, ${durationMs}ms measurement + 800ms warmup\n`,
  );

  const results = new Map<string, Map<string, LoadResult>>();
  for (const sc of scenarios) {
    results.set(sc.name, new Map());
  }

  let port = 4410;
  for (const ad of adapters) {
    const serverPort = port++;
    process.stdout.write(`Running ${ad.label}...`);
    const child = await spawnServer(ad.id, serverPort);
    try {
      for (const sc of scenarios) {
        const headers: Record<string, string> = { connection: 'close' };
        if (sc.contentType) headers['content-type'] = sc.contentType;
        const res = await fetch(`http://127.0.0.1:${serverPort}${sc.path}`, {
          method: sc.method,
          headers,
          body: sc.body,
        });
        const text = await res.text();
        sc.verify(res.status, text);

        const stats = runLoadgen(serverPort, sc, connections, durationMs);
        results.get(sc.name)!.set(ad.label, stats);
        process.stdout.write(` ${Math.round(stats.rps / 1000)}k`);
      }
      process.stdout.write(' done\n');
    } finally {
      child.kill('SIGTERM');
      await new Promise((r) => setTimeout(r, 150));
    }
  }
  console.log('');

  for (const sc of scenarios) {
    console.log(`=== ${sc.name} ===`);
    const map = results.get(sc.name)!;
    const fastifyStats = map.get('NestJS + FastifyAdapter');
    const expressStats = map.get('NestJS + ExpressAdapter');

    for (const [label, st] of map.entries()) {
      const rpsStr = Math.round(st.rps).toLocaleString('en-US').padStart(10);
      const vsFastify = fastifyStats ? `${(st.rps / fastifyStats.rps).toFixed(2)}x Fastify` : '';
      const vsExpress = expressStats ? `${(st.rps / expressStats.rps).toFixed(2)}x Express` : '';
      console.log(
        `  ${label.padEnd(28)} ${rpsStr} req/s | p50 ${String(st.p50_us).padStart(4)}µs | p99 ${String(st.p99_us).padStart(5)}µs | err ${st.errors} | ${vsFastify.padEnd(14)} | ${vsExpress}`,
      );
    }
    console.log('');
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
