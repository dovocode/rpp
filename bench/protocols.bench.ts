import { execFileSync, spawn, type ChildProcess } from 'node:child_process';
import { unlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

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
    name: 'GET /orgs/.../issues/:issueId (3 params)',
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
];

async function spawnServer(mode: string, port: number, caOut?: string): Promise<ChildProcess> {
  const args = ['bench/protocols-servers.mjs', mode, String(port)];
  if (caOut) args.push(caOut);
  const child = spawn(process.execPath, args, { stdio: ['ignore', 'pipe', 'pipe'] });
  await new Promise<void>((res, rej) => {
    let stderr = '';
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      rej(new Error(`${mode} timed out. stderr: ${stderr}`));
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
      rej(new Error(`${mode} exited (${code}): ${stderr}`));
    });
  });
  return child;
}

function runLoadgen(
  port: number,
  sc: Scenario,
  opts: { protocol: string; connections: number; pipeline?: number; streams?: number; caFile?: string; durationMs?: number },
): LoadResult {
  const args = [
    '--host',
    '127.0.0.1',
    '--port',
    String(port),
    '--protocol',
    opts.protocol,
    '--method',
    sc.method,
    '--path',
    sc.path,
    '--connections',
    String(opts.connections),
    '--warmup-ms',
    '600',
    '--duration-ms',
    String(opts.durationMs ?? 2500),
    '--expect-status',
    String(sc.expectStatus),
  ];
  if (opts.pipeline) args.push('--pipeline', String(opts.pipeline));
  if (opts.streams) args.push('--streams', String(opts.streams));
  if (opts.caFile) args.push('--ca-file', opts.caFile);
  if (sc.body) args.push('--body', sc.body);
  if (sc.contentType) args.push('--content-type', sc.contentType);
  return JSON.parse(execFileSync(LOADGEN, args, { encoding: 'utf8' }).trim()) as LoadResult;
}

interface BenchRow {
  label: string;
  results: Map<string, LoadResult>;
}

async function main() {
  const durationMs = Number(process.env.BENCH_DURATION_MS ?? 2500);
  const caPath = join(tmpdir(), `rpp-bench-ca-${process.pid}.pem`);
  console.log(`HTTP/1.1 Pipelining, HTTP/2 (h2c + TLS h2), and HTTP/3 (QUIC) Benchmark (${durationMs}ms + 600ms warmup)\n`);

  const rows: BenchRow[] = [];
  let port = 5010;

  // 1. rpp HTTP/1.1 (keep-alive, pipelined depth=16, and h2c)
  {
    const p = port++;
    const child = await spawnServer('rpp-h1-h2c', p);
    try {
      for (const [label, opts] of [
        ['rpp HTTP/1.1 (64 conns)', { protocol: 'h1', connections: 64, pipeline: 1, durationMs }],
        ['rpp HTTP/1.1 pipelined (64x16)', { protocol: 'h1', connections: 64, pipeline: 16, durationMs }],
        ['rpp HTTP/2 h2c (8x32 streams)', { protocol: 'h2c', connections: 8, streams: 32, durationMs }],
        ['rpp HTTP/2 h2c (16x64 streams)', { protocol: 'h2c', connections: 16, streams: 64, durationMs }],
      ] as const) {
        process.stdout.write(`Running ${label}...`);
        const map = new Map<string, LoadResult>();
        for (const sc of scenarios) {
          const st = runLoadgen(p, sc, opts);
          map.set(sc.name, st);
          process.stdout.write(` ${Math.round(st.rps / 1000)}k`);
        }
        process.stdout.write(' done\n');
        rows.push({ label, results: map });
      }
    } finally {
      child.kill('SIGTERM');
      await new Promise((r) => setTimeout(r, 150));
    }
  }

  // 2. rpp HTTPS + HTTP/2 (TLS ALPN h2) + HTTP/3 (QUIC over UDP)
  {
    const p = port++;
    const child = await spawnServer('rpp-tls-h2-h3', p, caPath);
    try {
      for (const [label, opts] of [
        ['rpp HTTP/2 TLS h2 (8x32 streams)', { protocol: 'h2', connections: 8, streams: 32, caFile: caPath, durationMs }],
        ['rpp HTTP/2 TLS h2 (16x64 streams)', { protocol: 'h2', connections: 16, streams: 64, caFile: caPath, durationMs }],
        ['rpp HTTP/3 QUIC h3 (8x32 streams)', { protocol: 'h3', connections: 8, streams: 32, caFile: caPath, durationMs }],
        ['rpp HTTP/3 QUIC h3 (16x64 streams)', { protocol: 'h3', connections: 16, streams: 64, caFile: caPath, durationMs }],
      ] as const) {
        process.stdout.write(`Running ${label}...`);
        const map = new Map<string, LoadResult>();
        for (const sc of scenarios) {
          const st = runLoadgen(p, sc, opts);
          map.set(sc.name, st);
          process.stdout.write(` ${Math.round(st.rps / 1000)}k`);
        }
        process.stdout.write(' done\n');
        rows.push({ label, results: map });
      }
    } finally {
      child.kill('SIGTERM');
      try {
        unlinkSync(caPath);
      } catch {}
      await new Promise((r) => setTimeout(r, 150));
    }
  }

  // 3. Fastify v5 HTTP/1.1 pipelined (64x16)
  {
    const p = port++;
    const child = await spawnServer('fastify-h1', p);
    try {
      const label = 'Fastify v5 HTTP/1.1 pipelined (64x16)';
      process.stdout.write(`Running ${label}...`);
      const map = new Map<string, LoadResult>();
      for (const sc of scenarios) {
        const st = runLoadgen(p, sc, { protocol: 'h1', connections: 64, pipeline: 16, durationMs });
        map.set(sc.name, st);
        process.stdout.write(` ${Math.round(st.rps / 1000)}k`);
      }
      process.stdout.write(' done\n');
      rows.push({ label, results: map });
    } finally {
      child.kill('SIGTERM');
      await new Promise((r) => setTimeout(r, 150));
    }
  }

  // 4. Fastify v5 HTTP/2 cleartext (h2c)
  {
    const p = port++;
    const child = await spawnServer('fastify-h2c', p);
    try {
      for (const [label, opts] of [
        ['Fastify v5 HTTP/2 h2c (8x32 streams)', { protocol: 'h2c', connections: 8, streams: 32, durationMs }],
        ['Fastify v5 HTTP/2 h2c (16x64 streams)', { protocol: 'h2c', connections: 16, streams: 64, durationMs }],
      ] as const) {
        process.stdout.write(`Running ${label}...`);
        const map = new Map<string, LoadResult>();
        for (const sc of scenarios) {
          const st = runLoadgen(p, sc, opts);
          map.set(sc.name, st);
          process.stdout.write(` ${Math.round(st.rps / 1000)}k`);
        }
        process.stdout.write(' done\n');
        rows.push({ label, results: map });
      }
    } finally {
      child.kill('SIGTERM');
      await new Promise((r) => setTimeout(r, 150));
    }
  }

  console.log('');
  for (const sc of scenarios) {
    console.log(`=== ${sc.name} ===`);
    for (const row of rows) {
      const st = row.results.get(sc.name)!;
      const rpsStr = Math.round(st.rps).toLocaleString('en-US').padStart(10);
      console.log(
        `  ${row.label.padEnd(40)} ${rpsStr} req/s | p50 ${String(st.p50_us).padStart(5)}µs | p99 ${String(st.p99_us).padStart(6)}µs | err ${st.errors}`,
      );
    }
    console.log('');
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
