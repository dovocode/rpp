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
  path: string;
  verify: (status: number, text: string) => void;
}

const scenarios: Scenario[] = [
  {
    name: 'GET /orgs/:orgId/repos/:repoId/issues/:issueId (3 params)',
    path: '/orgs/acme/repos/rpp/issues/777',
    verify: (st, txt) => {
      const o = JSON.parse(txt);
      if (st !== 200 || o.orgId !== 'acme' || o.repoId !== 'rpp' || o.issueId !== '777') {
        throw new Error(`multi-param bad: ${st} ${txt}`);
      }
    },
  },
  {
    name: 'GET /files/*filepath (wildcard catch-all)',
    path: '/files/assets/2026/docs/guide.pdf',
    verify: (st, txt) => {
      const o = JSON.parse(txt);
      if (st !== 200 || o.filepath !== 'assets/2026/docs/guide.pdf') {
        throw new Error(`wildcard bad: ${st} ${txt}`);
      }
    },
  },
  {
    name: 'GET /users/:id{[0-9]+} (regex-constrained param)',
    path: '/users/123456',
    verify: (st, txt) => {
      const o = JSON.parse(txt);
      if (st !== 200 || o.kind !== 'numeric' || o.id !== '123456') {
        throw new Error(`regex param bad: ${st} ${txt}`);
      }
    },
  },
  {
    name: 'GET /archive/:year/:month? (optional param omitted)',
    path: '/archive/2026',
    verify: (st, txt) => {
      const o = JSON.parse(txt);
      if (st !== 200 || o.year !== '2026' || o.month !== 'all') {
        throw new Error(`optional param bad: ${st} ${txt}`);
      }
    },
  },
];

interface Target {
  group: 'Node v24' | 'Bun 1.4.5' | 'Deno 2.9.9';
  label: string;
  cmd: string;
  args: (port: number) => string[];
}

const targets: Target[] = [
  {
    group: 'Node v24',
    label: 'rpp (Node v24)',
    cmd: process.execPath,
    args: (p) => ['bench/routing-servers.mjs', 'rpp', String(p)],
  },
  {
    group: 'Node v24',
    label: 'Fastify v5',
    cmd: process.execPath,
    args: (p) => ['bench/routing-servers.mjs', 'fastify', String(p)],
  },
  {
    group: 'Node v24',
    label: 'Hono v4 (Node)',
    cmd: process.execPath,
    args: (p) => ['bench/routing-servers.mjs', 'hono-node', String(p)],
  },
  {
    group: 'Node v24',
    label: 'Express v5',
    cmd: process.execPath,
    args: (p) => ['bench/routing-servers.mjs', 'express', String(p)],
  },
  {
    group: 'Bun 1.4.5',
    label: 'rpp (Bun 1.4.5)',
    cmd: MISE,
    args: (p) => ['x', 'bun@1.4.5', '--', 'bun', 'bench/routing-servers.mjs', 'rpp', String(p)],
  },
  {
    group: 'Bun 1.4.5',
    label: 'Bun.serve routes',
    cmd: MISE,
    args: (p) => ['x', 'bun@1.4.5', '--', 'bun', 'bench/routing-servers.mjs', 'bun-native', String(p)],
  },
  {
    group: 'Bun 1.4.5',
    label: 'Hono v4 (Bun)',
    cmd: MISE,
    args: (p) => ['x', 'bun@1.4.5', '--', 'bun', 'bench/routing-servers.mjs', 'hono-bun', String(p)],
  },
  {
    group: 'Deno 2.9.9',
    label: 'rpp (Deno 2.9.9)',
    cmd: MISE,
    args: (p) => ['x', 'deno@2.9.9', '--', 'deno', 'run', '-A', 'bench/routing-servers.mjs', 'rpp', String(p)],
  },
  {
    group: 'Deno 2.9.9',
    label: 'Hono v4 (Deno)',
    cmd: MISE,
    args: (p) => ['x', 'deno@2.9.9', '--', 'deno', 'run', '-A', 'bench/routing-servers.mjs', 'hono-deno', String(p)],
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
    'GET',
    '--path',
    sc.path,
    '--connections',
    String(connections),
    '--warmup-ms',
    '600',
    '--duration-ms',
    String(durationMs),
    '--expect-status',
    '200',
  ];
  return JSON.parse(execFileSync(LOADGEN, args, { encoding: 'utf8' }).trim()) as LoadResult;
}

async function main() {
  const connections = Number(process.env.BENCH_CONNECTIONS ?? 64);
  const durationMs = Number(process.env.BENCH_DURATION_MS ?? 2500);
  console.log(
    `Dynamic & Wildcard Routing Benchmark: ${connections} keep-alive conns, ${durationMs}ms + 600ms warmup\n`,
  );

  const results = new Map<string, Map<string, LoadResult>>();
  for (const sc of scenarios) results.set(sc.name, new Map());

  let port = 4810;
  for (const t of targets) {
    const serverPort = port++;
    process.stdout.write(`Running ${t.label}...`);
    const child = await spawnServer(t, serverPort);
    try {
      for (const sc of scenarios) {
        const r = await fetch(`http://127.0.0.1:${serverPort}${sc.path}`, {
          headers: { connection: 'close' },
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
  for (const group of ['Node v24', 'Bun 1.4.5', 'Deno 2.9.9'] as const) {
    console.log(`==================== ${group} ====================`);
    const groupTargets = targets.filter((t) => t.group === group);
    for (const sc of scenarios) {
      console.log(`  --- ${sc.name} ---`);
      const map = results.get(sc.name)!;
      const rppSt = map.get(groupTargets[0]!.label)!;
      for (const t of groupTargets) {
        const st = map.get(t.label)!;
        const rpsStr = Math.round(st.rps).toLocaleString('en-US').padStart(10);
        const ratio = t === groupTargets[0] ? 'baseline' : `${(rppSt.rps / st.rps).toFixed(2)}x slower than rpp`;
        console.log(
          `    ${t.label.padEnd(22)} ${rpsStr} req/s | p50 ${String(st.p50_us).padStart(4)}µs | p99 ${String(st.p99_us).padStart(5)}µs | err ${st.errors} | ${ratio}`,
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
