# @dovocode/rpp

Type-safe HTTP server for Node.js, Bun, and Deno powered by a Rust native HTTP/1.1 engine, Standard Schema v1 validation, and a JIT-compiled schema library (`@dovocode/rpp/schema`).

## Features

- **Rust native HTTP/1.1 engine (`native/`)**: Multi-threaded Tokio I/O, zero-copy `httparse` parsing, `matchit` radix-tree + static route lookup, cached RFC 7231 `Date` headers, keep-alive, chunked transfer encoding, and HTTP/1.1 pipelining.
- **Batched shared-memory N-API bridge**: Requests arriving concurrently on Tokio I/O threads are packed into pinned shared memory buffers and dispatched into V8 in a single N-API call per batch, with synchronous fast-path responses and full async `Promise` support.
- **Standard Schema v1 (`@standard-schema/spec`)**: Pass `rpp/schema`, Zod, Valibot, ArkType, or any Standard Schema v1 validator (sync or async) for `params`, `query`, `headers`, `body`, and `response`.
- **Benchmaxxed schema library (`rpp/schema`)**: Zod-like immutable API (`s.object`, `s.string`, `s.number`, `s.enum`, `s.array`, `s.tuple`, `s.record`, `s.union`, `s.discriminatedUnion`, `s.coerce.*`, `.optional()`, `.nullable()`, `.default()`, `.transform()`, `.refine()`) that JIT-compiles validators, error collectors, and fast JSON serializers (`stringify`) AND exports a declarative IR for native Rust body pre-validation.
- **End-to-end TypeScript inference**: Automatic path parameter extraction (`/users/:id/posts/:postId`), schema-inferred handler contexts, compile-time response type checking, and a typed RPC client (`createClient<typeof app>`).

## Quick Start

```ts
import { createClient, httpError, rpp, s } from '@dovocode/rpp';

const CreateUser = s.object({
  name: s.string().min(1),
  email: s.email(),
  age: s.int().min(0).optional(),
});

const app = rpp()
  .get('/ping', () => 'pong')
  .get('/users/:id', ({ params }) => {
    if (params.id === '0') throw httpError(404, 'User not found');
    return { id: params.id, name: `User ${params.id}` };
  })
  .post('/users', { body: CreateUser, status: 201 }, ({ body }) => ({
    id: 1,
    ...body,
  }));

const { url } = await app.listen(3000);

// End-to-end typed client (inferred automatically, no duplicate response schema required)
const client = createClient<typeof app>(url);
const ping = await client.get('/ping');
const user = await client.get('/users/:id', { params: { id: '42' } });
const created = await client.post('/users', {
  body: { name: 'Dominic', email: 'dom@example.com', age: 32 },
});
```

Add an optional `response` schema to any route when you also want compile-time return checking and JIT-compiled JSON serialization:

```ts
const User = s.object({ id: s.int(), name: s.string(), email: s.email() });

app.post('/users', { body: CreateUser, response: User, status: 201 }, ({ body }) => ({
  id: 1,
  ...body,
}));
```

### TOML, JSON, FormData, Binary & Headers

Incoming bodies are automatically parsed based on `Content-Type` (`application/json`, `application/toml`, `application/x-www-form-urlencoded`, `multipart/form-data`, and binary MIME types) and validated against the route's schema:

```ts
app
  // Accepts JSON or TOML; responds with TOML + custom headers
  .post('/config', { body: ConfigSchema }, (c) =>
    c.toml({ ok: true, ...c.body }, { status: 201, headers: { 'x-format': 'toml' } }),
  )
  // Multipart FormData with typed binary file validation
  .post(
    '/upload',
    { body: s.object({ note: s.string(), avatar: s.file().maxSize(5_000_000).mime('image/*') }) },
    ({ body }) => ({ filename: body.avatar.filename, size: body.avatar.size }),
  )
  // Raw binary request & response (exact bytes preserved)
  .post('/binary', { body: s.binary().maxBytes(1024 * 1024) }, (c) =>
    c.binary(c.body, 'application/octet-stream'),
  )
  // Case-insensitive request headers + multi-value response headers
  .get('/session', (c) =>
    c
      .setHeaders({
        'set-cookie': ['sid=abc; HttpOnly', 'theme=dark; Path=/'],
        'x-trace-id': c.reqHeader('X-Trace-Id') ?? 'none',
      })
      .json({ auth: c.reqHeader('Authorization') ?? null }),
  );
```

### Cookies, Native Rust JWT, Rust Core Middlewares & WASM Middleware

Common production middlewares execute directly on Tokio worker threads in Rust before waking V8:

```ts
import { createJwt, rpp } from '@dovocode/rpp';

const auth = createJwt<{ sub: string; role: string }>(process.env.JWT_SECRET!);

const app = rpp()
  .cors({ origin: 'https://app.example.com', credentials: true, maxAge: 600 })
  .helmet()
  .requestId('x-request-id')
  .rateLimit({ max: 100, windowMs: 60_000 })
  .compress({ threshold: 1024, level: 4 })
  .jwt({ secret: process.env.JWT_SECRET!, cookie: 'session', exclude: ['/login', '/health'] })
  .useWasm('./firewall.wasm')
  .get('/me', (c) => ({ user: c.jwt, theme: c.cookie('theme') }))
  .post('/login', (c) => {
    const token = auth.sign({ sub: 'u_1', role: 'admin' }, { expiresIn: 3600 });
    return c
      .setCookie('session', token, { httpOnly: true, secure: true, sameSite: 'Lax', maxAge: 3600 })
      .json({ token });
  });
```

### NestJS Adapter (`@dovocode/rpp/nestjs`)

Drop `RppAdapter` into any NestJS application alongside `schemaPipe` (accepting `@dovocode/rpp/schema`, Zod, Valibot, or any Standard Schema v1 validator):

```ts
import { Body, Controller, Get, Module, Param, Post } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import { RppAdapter, schemaPipe } from '@dovocode/rpp/nestjs';
import { s } from '@dovocode/rpp/schema';

const CreateUser = s.object({
  name: s.string().min(1),
  email: s.email(),
  age: s.int().min(0).optional(),
});

@Controller()
class AppController {
  @Get('/ping')
  ping() {
    return 'pong';
  }

  @Get('/users/:id')
  getUser(@Param('id') id: string) {
    return { id, name: `User ${id}` };
  }

  @Post('/users')
  createUser(@Body(schemaPipe(CreateUser)) body: s.infer<typeof CreateUser>) {
    return { id: 1, ...body };
  }
}

@Module({ controllers: [AppController] })
class AppModule {}

const app = await NestFactory.create(AppModule, new RppAdapter());
await app.listen(3000);
```

## Benchmarks

Measured on Linux x86_64 (16 cores), Node `v24.24.0`, using a multi-threaded Rust HTTP/1.1 keep-alive load generator (`bench/loadgen`, 64 connections, 800ms warmup + 3000ms measurement, 0 errors, verified response parity).

### Multi-Runtime Head-to-Head: Bun & Deno (`pnpm run bench:bun-deno`)

64 keep-alive connections, 0 errors, response parity verified on every route:

#### Bun 1.4.5

| Scenario | `@dovocode/rpp` (Bun) | `Bun.serve({ routes })` | Hono v4 (`rpp/schema`) | Hono v4 (Zod) |
|---|---:|---:|---:|---:|
| `GET /ping` | **531,968 req/s** (p50 117µs) | 156,492 req/s (**3.4x**) | 135,930 req/s (**3.9x**) | 142,949 req/s (**3.7x**) |
| `GET /users/:id?include=posts` | **497,955 req/s** (p50 125µs) | 135,887 req/s (**3.7x**) | 125,861 req/s (**4.0x**) | 123,431 req/s (**4.0x**) |
| `POST /users` (valid JSON) | **446,767 req/s** (p50 138µs) | 112,186 req/s (**4.0x**) | 100,106 req/s (**4.5x**) | 78,998 req/s (**5.7x**) |
| `POST /users` (invalid → 400) | **466,896 req/s** (p50 135µs) | 91,318 req/s (**5.1x**) | 86,334 req/s (**5.4x**) | 67,056 req/s (**7.0x**) |

#### Deno 2.9.9

| Scenario | `@dovocode/rpp` (Deno) | Raw `Deno.serve` | Hono v4 (`rpp/schema`) | Hono v4 (Zod) |
|---|---:|---:|---:|---:|
| `GET /ping` | **506,992 req/s** (p50 118µs) | 132,763 req/s (**3.8x**) | 159,077 req/s (**3.2x**) | 153,229 req/s (**3.3x**) |
| `GET /users/:id?include=posts` | **466,438 req/s** (p50 134µs) | 135,569 req/s (**3.4x**) | 136,810 req/s (**3.4x**) | 133,012 req/s (**3.5x**) |
| `POST /users` (valid JSON) | **398,796 req/s** (p50 158µs) | 114,372 req/s (**3.5x**) | 94,808 req/s (**4.2x**) | 92,445 req/s (**4.3x**) |
| `POST /users` (invalid → 400) | **488,678 req/s** (p50 129µs) | 84,026 req/s (**5.8x**) | 73,386 req/s (**6.7x**) | 43,654 req/s (**11.2x**) |

### Standalone HTTP Server Throughput (`pnpm run bench:http`)

| Scenario | `rpp` (Rust + native val) | Fastify v5 (Ajv + FJS) | Hono v4 (`rpp/schema`) | Hono v4 (Zod) | Express v5 (Zod) |
|---|---:|---:|---:|---:|---:|
| `GET /ping` | **505,881 req/s** (p50 121µs) | 96,063 req/s (5.3x) | 90,012 req/s (5.6x) | 87,235 req/s (5.8x) | 56,349 req/s (9.0x) |
| `GET /users/:id?include=posts` | **485,125 req/s** (p50 127µs) | 91,663 req/s (5.3x) | 80,303 req/s (6.0x) | 80,925 req/s (6.0x) | 45,554 req/s (10.7x) |
| `POST /users` (valid JSON) | **437,396 req/s** (p50 140µs) | 64,731 req/s (6.8x) | 20,066 req/s (21.8x) | 19,201 req/s (22.8x) | 26,487 req/s (16.5x) |
| `POST /users` (invalid -> 400) | **492,007 req/s** (p50 128µs) | 50,352 req/s (9.8x) | 16,951 req/s (29.0x) | 14,523 req/s (33.9x) | 18,628 req/s (26.4x) |

### NestJS v12 HTTP Adapter Throughput (`pnpm run bench:nestjs`)

Identical NestJS v12 controller and `schemaPipe` across all four adapters:

| Scenario | `NestJS + RppAdapter` | `NestJS + FastifyAdapter` | `NestJS + HonoAdapter` | `NestJS + ExpressAdapter` |
|---|---:|---:|---:|---:|
| `GET /ping` | **330,992 req/s** (p50 193µs) | 72,989 req/s (4.5x) | 54,679 req/s (6.1x) | 51,673 req/s (6.4x) |
| `GET /users/:id?include=posts` | **250,259 req/s** (p50 254µs) | 71,034 req/s (3.5x) | 42,532 req/s (5.9x) | 36,656 req/s (6.8x) |
| `POST /users` (valid JSON) | **212,002 req/s** (p50 301µs) | 48,372 req/s (4.4x) | 27,168 req/s (7.8x) | 22,939 req/s (9.2x) |
| `POST /users` (invalid -> 400) | **122,448 req/s** (p50 516µs) | 19,453 req/s (6.3x) | 20,497 req/s (6.0x) | 17,283 req/s (7.1x) |

### Production Stack, JWT & Middleware Benchmarks (`pnpm run bench:http-full`, `pnpm run bench:jwt`)

| Scenario (64 keep-alive conns, 0 errors) | `rpp` (Rust core MW + JWT) | Fastify v5 | Hono v4 | Express v5 |
|---|---:|---:|---:|---:|
| Middleware stack (CORS + Helmet + RateLimit + ReqID) | **502,044 req/s** (p50 124µs) | 78,687 req/s (**6.4x**) | 59,369 req/s (**8.5x**) | 43,401 req/s (**11.6x**) |
| CORS Preflight `OPTIONS` → `204` | **573,405 req/s** (p50 110µs) | 77,423 req/s (**7.4x**) | 59,901 req/s (**9.6x**) | 70,459 req/s (**8.1x**) |
| JWT Auth protected `GET /me` (valid Bearer) | **455,403 req/s** (p50 137µs) | 16,992 req/s (**26.8x**) | 14,691 req/s (**31.0x**) | 12,575 req/s (**36.2x**) |
| JWT Auth rejection `GET /me` (invalid → `401`) | **545,818 req/s** (p50 115µs) | 14,090 req/s (**38.7x**) | 12,554 req/s (**43.5x**) | 11,121 req/s (**49.1x**) |
| Cookies (`Cookie` parse + `Set-Cookie`) | **373,812 req/s** (p50 162µs) | 74,816 req/s (**5.0x**) | 55,316 req/s (**6.8x**) | 38,714 req/s (**9.7x**) |
| Gzip compression (~8KB JSON, `Accept-Encoding: gzip`) | **57,548 req/s** (p50 1.08ms) | 15,142 req/s (**3.8x**) | 14,090 req/s (**4.1x**) | 12,158 req/s (**4.7x**) |
| TOML parse + validate + TOML response | **283,623 req/s** (p50 213µs) | 48,088 req/s (**5.9x**) | 35,711 req/s (**7.9x**) | 22,534 req/s (**12.6x**) |

| Standalone JWT Microbenchmark (`pnpm run bench:jwt`, HS256) | `rpp/jwt` (Rust) | `jsonwebtoken` | `jose` (WebCrypto) |
|---|---:|---:|---:|
| Verify (`exp` + `iss` + `aud`) | **823,102 ops/sec** | 62,254 ops/sec (**13.2x**) | 39,211 ops/sec (**21.0x**) |
| Sign | **1,538,404 ops/sec** | 75,776 ops/sec (**20.3x**) | 31,217 ops/sec (**49.3x**) |

### Schema Validation (`pnpm run bench:schema`)

| Benchmark | `rpp/schema` | Valibot v1 | Zod v3 |
|---|---:|---:|---:|
| Valid object (`~standard.validate`) | **26,398,968 ops/sec** (20.5x Zod) | 2,928,440 ops/sec | 1,287,804 ops/sec |
| Valid object (`.is()` guard) | **30,377,069 ops/sec** (23.6x Zod) | — | — |
| Invalid object (`~standard.validate`) | **11,872,683 ops/sec** (36.8x Zod) | 1,044,027 ops/sec | 322,337 ops/sec |
| JSON stringify (`.stringify()` vs `JSON.stringify`) | **6,589,491 ops/sec** (1.6x native) | — | 4,102,543 ops/sec (`JSON.stringify`) |

## Commands

```bash
pnpm install
pnpm run build         # Build Rust native addon + TypeScript dist/
pnpm run typecheck     # Strict TypeScript check
pnpm test              # Unit, type, and real HTTP integration tests
pnpm run bench:schema    # Run schema validation & stringify benchmarks
pnpm run bench:jwt       # Run JWT sign/verify microbenchmarks
cargo build --manifest-path bench/loadgen/Cargo.toml --release
pnpm run bench:http      # Run standalone Node HTTP server benchmarks
pnpm run bench:http-full # Run middleware stack, JWT, cookies, gzip, TOML & concurrency benchmarks
pnpm run bench:bun-deno  # Run head-to-head Bun & Deno router benchmarks
pnpm run bench:nestjs    # Run NestJS v12 HTTP adapter benchmarks
```
