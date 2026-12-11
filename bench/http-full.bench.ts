import { execFileSync, spawn, type ChildProcess } from 'node:child_process';
import { resolve } from 'node:path';
import { createJwt } from '../src/jwt/index.js';

const LOADGEN = resolve(process.cwd(), 'bench/loadgen/target/release/rpp-loadgen');
const JWT_SECRET = 'benchmark-super-secret-jwt-key-32-bytes!';
const VALID_TOKEN = createJwt(JWT_SECRET).sign({ sub: 'user_42', role: 'admin' }, { expiresIn: 3600 });
const INVALID_TOKEN = `${VALID_TOKEN.slice(0, -4)}AAAA`;
const TOML_BODY = `title = "rpp"\n[server]\nport = 8080\nenabled = true\n`;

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

const scenarios: Scenario[] = [
  {
    name: 'Middleware Stack (CORS+Helmet+RateLimit+ReqID) GET /users/42',
    method: 'GET',
    path: '/users/42',
    headers: ['Origin: https://app.example.com'],
    expectStatus: 200,
  },
  {
    name: 'CORS Preflight OPTIONS /users/42 -> 204',
    method: 'OPTIONS',
    path: '/users/42',
    headers: ['Origin: https://app.example.com', 'Access-Control-Request-Method: GET'],
    expectStatus: 204,
  },
  {
    name: 'JWT Auth Protected Route (Valid Bearer -> 200) GET /me',
    method: 'GET',
    path: '/me',
    headers: [`Authorization: Bearer ${VALID_TOKEN}`],
    expectStatus: 200,
  },
  {
    name: 'JWT Auth Rejection (Invalid Bearer -> 401) GET /me',
    method: 'GET',
    path: '/me',
    headers: [`Authorization: Bearer ${INVALID_TOKEN}`],
    expectStatus: 401,
  },
  {
    name: 'Cookies (Parse Cookie + Set-Cookie) GET /session',
    method: 'GET',
    path: '/session',
    headers: ['Cookie: session=abc123; theme=dark'],
    expectStatus: 200,
  },
  {
    name: 'Gzip Compression (~8KB JSON + Accept-Encoding: gzip) GET /large',
    method: 'GET',
    path: '/large',
    headers: ['Accept-Encoding: gzip'],
    expectStatus: 200,
  },
  {
    name: 'TOML Parse + Validate + TOML Response POST /config',
    method: 'POST',
    path: '/config',
    contentType: 'application/toml',
    body: TOML_BODY,
    expectStatus: 200,
  },
];

const frameworks = [
  { id: 'rpp', label: 'rpp (Rust core MW + JWT)' },
  { id: 'fastify', label: 'Fastify v5' },
  { id: 'hono', label: 'Hono v4' },
  { id: 'express', label: 'Express v5' },
];

async function spawnServer(frameworkId: string, port: number): Promise<ChildProcess> {
  const child = spawn(
    process.execPath,
    ['--import', 'tsx', 'bench/http-full-servers.ts', frameworkId, String(port)],
    { stdio: ['ignore', 'pipe', 'pipe'] },
  );

  await new Promise<void>((resolveReady, rejectReady) => {
    let stderr = '';
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      rejectReady(new Error(`Server ${frameworkId} timed out. stderr: ${stderr}`));
    }, 10_000);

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
      rejectReady(new Error(`Server ${frameworkId} exited early (${code}). stderr: ${stderr}`));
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
  for (const h of sc.headers ?? []) {
    args.push('--header', h);
  }
  const out = execFileSync(LOADGEN, args, { encoding: 'utf8' }).trim();
  return JSON.parse(out) as LoadResult;
}

async function main() {
  const connections = Number(process.env.BENCH_CONNECTIONS ?? 64);
  const durationMs = Number(process.env.BENCH_DURATION_MS ?? 2500);
  console.log(
    `Production Stack Benchmark: Node ${process.version}, ${connections} keep-alive conns, ${durationMs}ms + 600ms warmup\n`,
  );

  const results = new Map<string, Map<string, LoadResult>>();
  for (const sc of scenarios) results.set(sc.name, new Map());

  let port = 4520;
  for (const fw of frameworks) {
    const serverPort = port++;
    process.stdout.write(`Running ${fw.label}...`);
    const child = await spawnServer(fw.id, serverPort);
    try {
      for (const sc of scenarios) {
        const stats = runLoadgen(serverPort, sc, connections, durationMs);
        results.get(sc.name)!.set(fw.label, stats);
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
    const fastifyStats = map.get('Fastify v5');
    const expressStats = map.get('Express v5');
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

  // Concurrency sweep on rpp (JWT-protected route at 1, 16, 64, 256 connections)
  console.log('=== Concurrency Sweep: rpp JWT-Protected GET /me ===');
  const sweepPort = port++;
  const child = await spawnServer('rpp', sweepPort);
  try {
    const jwtSc = scenarios[2]!;
    for (const c of [1, 16, 64, 256]) {
      const st = runLoadgen(sweepPort, jwtSc, c, 2000);
      const rpsStr = Math.round(st.rps).toLocaleString('en-US').padStart(10);
      console.log(
        `  concurrency=${String(c).padEnd(4)} ${rpsStr} req/s | p50 ${String(st.p50_us).padStart(4)}µs | p95 ${String(st.p95_us).padStart(4)}µs | p99 ${String(st.p99_us).padStart(5)}µs | err ${st.errors}`,
      );
    }
  } finally {
    child.kill('SIGTERM');
    await new Promise((r) => setTimeout(r, 150));
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
