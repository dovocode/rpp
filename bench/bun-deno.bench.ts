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
    name: 'GET /ping (plaintext)',
    method: 'GET',
    path: '/ping',
    expectStatus: 200,
    verify: (st, txt) => {
      if (st !== 200 || txt !== 'pong') throw new Error(`GET /ping bad: ${st} ${txt}`);
    },
  },
  {
    name: 'GET /users/:id?include=posts (params + query + JSON)',
    method: 'GET',
    path: '/users/42?include=posts',
    expectStatus: 200,
    verify: (st, txt) => {
      const o = JSON.parse(txt);
      if (st !== 200 || o.id !== '42' || o.include !== 'posts' || o.name !== 'User 42') {
        throw new Error(`GET /users/42 bad: ${st} ${txt}`);
      }
    },
  },
  {
    name: 'POST /users (JSON parse + schema validation + JSON response)',
    method: 'POST',
    path: '/users',
    body: validUserBody,
    contentType: 'application/json',
    expectStatus: 201,
    verify: (st, txt) => {
      const o = JSON.parse(txt);
      if (st !== 201 || o.id !== 1 || o.name !== 'Dominic') {
        throw new Error(`POST /users bad: ${st} ${txt}`);
      }
    },
  },
  {
    name: 'POST /users INVALID (reject invalid JSON -> 400)',
    method: 'POST',
    path: '/users',
    body: invalidUserBody,
    contentType: 'application/json',
    expectStatus: 400,
    verify: (st) => {
      if (st !== 400) throw new Error(`POST /users invalid bad: ${st}`);
    },
  },
];

interface Target {
  group: 'Bun 1.4.5' | 'Deno 2.9.9';
  label: string;
  cmd: string;
  args: (port: number) => string[];
}

const targets: Target[] = [
  {
    group: 'Bun 1.4.5',
    label: 'rpp (Bun 1.4.5)',
    cmd: MISE,
    args: (p) => ['x', 'bun@1.4.5', '--', 'bun', 'bench/bun-deno-servers.mjs', 'rpp', String(p)],
  },
  {
    group: 'Bun 1.4.5',
    label: 'Bun.serve routes (rpp/schema)',
    cmd: MISE,
    args: (p) => ['x', 'bun@1.4.5', '--', 'bun', 'bench/bun-deno-servers.mjs', 'bun-native', String(p)],
  },
  {
    group: 'Bun 1.4.5',
    label: 'Hono v4 on Bun (rpp/schema)',
    cmd: MISE,
    args: (p) => ['x', 'bun@1.4.5', '--', 'bun', 'bench/bun-deno-servers.mjs', 'bun-hono-rpp', String(p)],
  },
  {
    group: 'Bun 1.4.5',
    label: 'Hono v4 on Bun (zod)',
    cmd: MISE,
    args: (p) => ['x', 'bun@1.4.5', '--', 'bun', 'bench/bun-deno-servers.mjs', 'bun-hono-zod', String(p)],
  },
  {
    group: 'Deno 2.9.9',
    label: 'rpp (Deno 2.9.9)',
    cmd: MISE,
    args: (p) => ['x', 'deno@2.9.9', '--', 'deno', 'run', '-A', 'bench/bun-deno-servers.mjs', 'rpp', String(p)],
  },
  {
    group: 'Deno 2.9.9',
    label: 'Deno.serve manual (rpp/schema)',
    cmd: MISE,
    args: (p) => ['x', 'deno@2.9.9', '--', 'deno', 'run', '-A', 'bench/bun-deno-servers.mjs', 'deno-native', String(p)],
  },
  {
    group: 'Deno 2.9.9',
    label: 'Hono v4 on Deno (rpp/schema)',
    cmd: MISE,
    args: (p) => ['x', 'deno@2.9.9', '--', 'deno', 'run', '-A', 'bench/bun-deno-servers.mjs', 'deno-hono-rpp', String(p)],
  },
  {
    group: 'Deno 2.9.9',
    label: 'Hono v4 on Deno (zod)',
    cmd: MISE,
    args: (p) => ['x', 'deno@2.9.9', '--', 'deno', 'run', '-A', 'bench/bun-deno-servers.mjs', 'deno-hono-zod', String(p)],
  },
];

async function spawnServer(t: Target, port: number): Promise<ChildProcess> {
  const child = spawn(t.cmd, t.args(port), { stdio: ['ignore', 'pipe', 'pipe'] });
  await new Promise<void>((res, rej) => {
    let stderr = '';
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      rej(new Error(`${t.label} timed out starting. stderr: ${stderr}`));
    }, 15_000);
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
      rej(new Error(`${t.label} exited early (${code}). stderr: ${stderr}`));
    });
  });
  return child;
}

function runLoadgen(port: number, sc: Scenario, connections = 64, durationMs = 2500): LoadResult {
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
  return JSON.parse(execFileSync(LOADGEN, args, { encoding: 'utf8' }).trim()) as LoadResult;
}

async function main() {
  const connections = Number(process.env.BENCH_CONNECTIONS ?? 64);
  const durationMs = Number(process.env.BENCH_DURATION_MS ?? 2500);
  console.log(`Bun & Deno Head-to-Head Benchmark: ${connections} keep-alive conns, ${durationMs}ms + 600ms warmup\n`);

  const results = new Map<string, Map<string, LoadResult>>();
  for (const sc of scenarios) results.set(sc.name, new Map());

  let port = 4710;
  for (const t of targets) {
    const serverPort = port++;
    process.stdout.write(`Running ${t.label}...`);
    const child = await spawnServer(t, serverPort);
    try {
      for (const sc of scenarios) {
        const headers: Record<string, string> = { connection: 'close' };
        if (sc.contentType) headers['content-type'] = sc.contentType;
        const r = await fetch(`http://127.0.0.1:${serverPort}${sc.path}`, {
          method: sc.method,
          headers,
          body: sc.body,
        });
        sc.verify(r.status, await r.text());

        const st = runLoadgen(serverPort, sc, connections, durationMs);
        results.get(sc.name)!.set(t.label, st);
        process.stdout.write(` ${Math.round(st.rps / 1000)}k`);
      }
      process.stdout.write(' done\n');
    } finally {
      child.kill('SIGTERM');
      await new Promise((r) => setTimeout(r, 150));
    }
  }

  console.log('');
  for (const group of ['Bun 1.4.5', 'Deno 2.9.9'] as const) {
    console.log(`==================== ${group} ====================`);
    const groupTargets = targets.filter((t) => t.group === group);
    for (const sc of scenarios) {
      console.log(`  --- ${sc.name} ---`);
      const map = results.get(sc.name)!;
      const honoRpp = map.get(groupTargets[2]!.label);
      const nativeSrv = map.get(groupTargets[1]!.label);
      for (const t of groupTargets) {
        const st = map.get(t.label)!;
        const rpsStr = Math.round(st.rps).toLocaleString('en-US').padStart(10);
        const vsNative = nativeSrv ? `${(st.rps / nativeSrv.rps).toFixed(2)}x native` : '';
        const vsHono = honoRpp ? `${(st.rps / honoRpp.rps).toFixed(2)}x Hono` : '';
        console.log(
          `    ${t.label.padEnd(32)} ${rpsStr} req/s | p50 ${String(st.p50_us).padStart(4)}µs | p99 ${String(st.p99_us).padStart(5)}µs | err ${st.errors} | ${vsNative.padEnd(13)} | ${vsHono}`,
        );
      }
    }
    console.log('');
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
