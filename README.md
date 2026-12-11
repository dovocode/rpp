# @dovocode/rpp

Type-safe HTTP server for Node.js, Bun, and Deno powered by a Rust native HTTP/1.1 engine, Standard Schema v1 validation, and a JIT-compiled schema library (`@dovocode/rpp/schema`).

## Features

- **Rust native HTTP/1.1, HTTP/2, HTTP/3 & WebSocket engine (`native/`)**: Multi-threaded Tokio I/O (`rustls` + zero-spawn batched `h2` + native RFC 9114/9204 HTTP/3 directly over `quinn` with `SO_REUSEPORT` UDP scaling + RFC 6455 WebSockets with Rust pub/sub), zero-copy `httparse` parsing with Slowloris header/body timeouts and `Expect: 100-continue`, batched HTTP/1.1 pipelining (`enqueue_many`), Rust-native static file serving (`ETag`/`304`/`Range 206`/async large-file streaming/`.br`/`.zst`/`.gz`), Brotli/Zstd/Gzip/Deflate compression, native request/response streaming (`c.bodyStream()`, `c.stream()`, `c.sse()`) across H1/H2/H3, per-stream `c.signal` cancellation, and dual `matchit` radix-tree + zero-alloc constrained routing. Prebuilt binaries ship for Linux (`x64`/`arm64`, both glibc and Alpine `musl`), macOS (`arm64`), and Windows (`x64`).
- **Typed app composition, OpenAPI 3.1 & zero-port testing**: Sub-routers (`route`, `basePath`, `group`), path-scoped and per-route middleware (zero overhead on unrelated routes), typed `c.set`/`c.get`/`c.var` context variables, client IP resolution (`c.ip` + `trustProxy`), automatic OpenAPI 3.1 spec (multi-status `responses`, per-route/global `security`) + interactive docs (`app.openapi`, `app.docs`), and Fetch-compatible in-memory testing (`app.request` / `createClient(app)`) with full `cors`/`helmet`/`jwt`/`rateLimit`/`requestId` parity.
- **Batched shared-memory N-API bridge**: Requests arriving concurrently on Tokio I/O threads are swapped in O(1) into pinned shared memory buffers and dispatched into V8 in a single lock-free N-API call per batch, with 96-byte inline zero-alloc responses, pooled synchronous contexts, JIT fixed-shape param factories, and full async `Promise` support.
- **Standard Schema v1 (`@standard-schema/spec`)**: Pass `rpp/schema`, Zod, Valibot, ArkType, or any Standard Schema v1 validator (sync or async) for `params`, `query`, `headers`, `body`, and `response`.
- **Benchmaxxed schema library (`rpp/schema`)**: Zod-like immutable API (`s.object`, `s.string`, `s.number`, `s.enum`, `s.array`, `s.tuple`, `s.record`, `s.union`, `s.discriminatedUnion`, `s.lazy`, `s.pipe`, `s.coerce.*`, `.optional()`, `.nullable()`, `.default()`, `.transform()`, `.pipe()`, `.brand()`, `.refine()`) that JIT-compiles validators, error collectors, and fast JSON serializers (`stringify`) AND exports a declarative IR for native Rust body pre-validation.
- **End-to-end TypeScript inference**: Automatic path parameter extraction for multi-param, optional, regex-constrained, affix, and wildcard routes (`/orgs/:orgId/repos/:repoId`, `/archive/:year/:month?`, `/users/:id{[0-9]+}`, `/files/:name.json`, `/docs/*slug?`, `/assets/*`), schema-inferred handler contexts, compile-time response type checking, and a typed RPC client (`createClient<typeof app>`).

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

### Dynamic & Wildcard Routes

All dynamic, optional, regex-constrained, prefix/suffix, and wildcard route patterns are matched in Rust with zero heap allocations on the hot path and unpacked into JIT-compiled monomorphic objects in JS. Specificity is enforced independent of registration order (`static` > `regex/affix` > `:param` > `*wildcard`), and every pattern is inferred at compile time in both handlers and `createClient`:

```ts
const app = rpp()
  .get('/users/me', () => ({ kind: 'static' }))
  .get('/users/:id{[0-9]+}', ({ params }) => ({ id: params.id }))           // { id: string }
  .get('/users/:username', ({ params }) => ({ username: params.username })) // { username: string }
  .get('/orgs/:orgId/repos/:repoId/issues/:issueId', ({ params }) => params)
  .get('/archive/:year/:month?', ({ params }) => ({
    year: params.year,                                                      // string
    month: params.month ?? 'all',                                           // string | undefined
  }))
  .get('/files/:name.json', ({ params }) => ({ name: params.name }))        // { name: string }
  .get('/files/*filepath', ({ params }) => ({ path: params.filepath }))     // { filepath: string }
  .get('/docs/*slug?', ({ params }) => ({ slug: params.slug ?? 'index' }))  // { slug?: string }
  .get('/assets/*', ({ params }) => ({ asset: params['*'] }))               // { '*': string }
  .get('/api/*/files/*', ({ params }) => ({
    bucket: params['*'],                                                    // string
    file: params['*1'],                                                     // string
  }));

const client = createClient<typeof app>(url);
await client.get('/archive/:year/:month?', { params: { year: '2026' } });   // month is optional
await client.get('/docs/*slug?');                                           // options omitted when all params optional
await client.get('/assets/*', { params: { '*': 'img/logo.png' } });
```

### HTTP/2 (`h2` & `h2c`) and HTTP/3 (QUIC)

Run HTTP/1.1, HTTP/2 (TLS ALPN `h2` or cleartext `h2c`), and HTTP/3 (QUIC over UDP + automatic `Alt-Svc` advertisement) natively in Rust on the exact same port — with all Rust core middlewares (CORS, Helmet, rate limit, JWT, gzip) and native JSON validation shared across every protocol:

```ts
import { fetchHttp3, rpp } from '@dovocode/rpp';

// 1. HTTPS + HTTP/1.1 + HTTP/2 (ALPN h2) + HTTP/3 (QUIC UDP) on the same port
const app = rpp({
  tls: { cert: './cert.pem', key: './key.pem' }, // or { selfSigned: true } for local dev
  http2: true,
  http3: true,
})
  .helmet()
  .get('/ping', () => 'pong');

const server = await app.listen(3443);
// server.url       -> 'https://127.0.0.1:3443'
// server.protocols -> ['http/1.1', 'h2', 'h3']

// Built-in native Rust HTTP/3 client (works in Node, Bun, and Deno)
const res = await fetchHttp3(`${server.url}/ping`, { ca: server.certPem });
console.log(res.status, res.text()); // 200 'pong'

// 2. Cleartext HTTP/2 (h2c) + HTTP/1.1 on the same plain TCP port (no TLS certs needed)
const h2cApp = rpp({ http2: true }).get('/ping', () => 'pong');
await h2cApp.listen(3000);
```

### Multi-Threading & JS Worker Clustering (`SO_REUSEPORT`)

By default, every `rpp()` server runs **multi-threaded Rust I/O** (`min(cpuCount, 8)` Tokio worker threads handling socket I/O, HTTP/1.1 parsing, routing, native validation, JWT, rate limiting, and gzip) while keeping JS handlers on a single thread so closures and in-memory state stay safe.

When your JS handlers themselves become CPU-bound (heavy JSON serialization, SSR, crypto, complex validation), opt into **multi-threaded JS workers** sharing the exact same port via OS kernel `SO_REUSEPORT` load balancing (kernel TCP load-balancing on Linux across Node, Bun, and Deno; on macOS XNU, `SO_REUSEPORT` permits shared binding without distributing TCP connections across sockets, and on Windows multi-threaded Rust I/O runs with 1 JS thread):

```ts
// Option 1: Single-file opt-in via listen({ workers })
const app = rpp().get('/ping', () => 'pong');
const server = await app.listen({ port: 3000, workers: 'auto' }); // or workers: 4
console.log(`Serving on ${server.url} across ${server.workers} JS workers`);

// Option 2: Dedicated coordinator via rpp.cluster()
import { rpp } from '@dovocode/rpp';

const cluster = await rpp.cluster(new URL('./server.ts', import.meta.url), {
  port: 3000,
  workers: 4, // automatically partitions Rust I/O threads per worker (floor(cpus / workers))
});
await cluster.close(); // gracefully stops all workers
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
  .compress({ threshold: 1024, level: 4 }) // negotiates br, zstd, gzip, deflate in Rust
  .static('/public', './public', { maxAge: 3600, immutable: true, precompressed: true })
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

### Sub-Routers, Scoped Middleware & Typed Context Variables

```ts
type Vars = { userId: string; role: string };

const app = rpp<Vars>({ trustProxy: true })
  .use('/admin/*', async (c, next) => {
    c.set('userId', c.reqHeader('x-user') ?? 'anon');
    c.set('role', 'admin');
    return next();
  })
  .get('/public', () => 'zero middleware overhead')
  .group('/admin', (admin) =>
    admin.get('/whoami', (c) => ({ userId: c.var.userId, role: c.get('role'), ip: c.ip })),
  );

// Or prefix a standalone router with basePath() and mount with route():
const api = rpp().basePath('/api/v1').get('/health', () => ({ ok: true }));
```

### Streaming Uploads/Responses, SSE & Native Rust WebSockets

```ts
const app = rpp({ headerTimeoutMs: 15_000, bodyTimeoutMs: 30_000 })
  // Stream arbitrarily large request bodies across HTTP/1.1, HTTP/2, HTTP/3, and app.request()
  .post('/upload', { streamBody: true }, async (c) => {
    let bytes = 0;
    for await (const chunk of c.bodyStream()) {
      bytes += chunk.byteLength;
    }
    return { bytes };
  })
  // Native chunked / H2 / H3 response streaming
  .get('/stream', (c) =>
    c.stream(async (w) => {
      w.writeln('chunk-1');
      w.writeln('chunk-2');
    }),
  )
  // Native Server-Sent Events across HTTP/1.1, HTTP/2, and HTTP/3
  .get('/events', (c) =>
    c.sse(async (sse) => {
      sse.send({ id: '1', event: 'token', data: { text: 'Hello' } });
    }),
  )
  // Native RFC 6455 WebSockets with typed params, JWT pre-upgrade auth, subprotocols, and Rust pub/sub
  .ws('/chat/:room', {
    requireJwt: true,
    protocols: ['chat.v2', 'chat.v1'],
    maxPayloadBytes: 1024 * 1024,
    maxBackpressure: 256,
    open(ws) {
      ws.subscribe(ws.params.room);
      ws.send(`Joined ${ws.params.room} as ${ws.jwt?.sub}`);
    },
    message(ws, data) {
      ws.publish(ws.params.room, data);
    },
  });

// Broadcast from anywhere in your server directly in Rust:
app.publish('general', 'Server maintenance in 5 minutes');
```

### Asymmetric JWT / JWKS, Lifecycle Hooks & Production Middlewares

```ts
import { createClient, createJwksVerifier, createRedisRateLimitStore, rpp } from '@dovocode/rpp';

const jwks = createJwksVerifier({ uri: 'https://auth.example.com/.well-known/jwks.json', iss: 'https://auth.example.com' });

const app = rpp()
  .logger({ format: 'json' })
  .etag()
  .csrf({ origin: 'https://app.example.com' })
  .timeout(5000)
  // Native Rust 64-shard rate limiter by default, or pass a distributed store (e.g. Redis):
  .rateLimit({ max: 100, windowMs: 60_000, store: createRedisRateLimitStore(redisClient) })
  // Native Rust verification for RS256/384/512, ES256/384, EdDSA (PEM or JWK) and HS256/384/512
  .jwt({ alg: 'EdDSA', publicKey: process.env.JWT_PUBLIC_PEM!, exclude: ['/health'] })
  .onReady(() => console.log('Ready'))
  .onClose(() => console.log('Drained'))
  .get('/health', () => ({ ok: true }))
  .get('/search', async (c) => {
    // Lazily bound AbortSignal aborts on H1 disconnect, H2 RST_STREAM, H3 STOP_SENDING, or app.timeout()
    const res = await fetch('https://upstream.internal/search', { signal: c.signal });
    return res.json();
  });

// Zero-port typed in-memory client (runs cors, helmet, jwt, rateLimit, requestId, and routes in-process):
const client = createClient(app, { headers: { authorization: 'Bearer ...' } });

// Graceful shutdown: stops accepting new connections, sends H2/H3 GOAWAY, drains in-flight requests:
await app.close({ timeoutMs: 5000 });
```

### OpenAPI 3.1 Docs & In-Memory Testing (`app.request`)

```ts
const app = rpp()
  .post(
    '/users',
    {
      summary: 'Create a user',
      tags: ['users'],
      status: 201,
      security: [{ bearerAuth: [] }],
      body: s.object({ name: s.string().min(2), email: s.email() }),
      responses: {
        201: s.object({ id: s.int(), name: s.string(), email: s.email() }),
        409: { description: 'Email already exists', schema: s.object({ error: s.string() }) },
      },
    },
    (c) => ({ id: 1, ...c.body }),
  )
  .docs('/docs', { title: 'My API', version: '1.0.0' }); // serves /openapi.json + /docs UI

// Test routes in memory without binding a port:
const res = await app.request('/users', {
  method: 'POST',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify({ name: 'Ada', email: 'ada@example.com' }),
});
const created = await res.json(); // { id: 1, name: 'Ada', email: 'ada@example.com' }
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

Measured on Linux x86_64 (16 cores), Node `v24.24.0`, Bun `1.4.5`, Deno `2.9.9`, using a multi-threaded Rust HTTP/1.1 keep-alive load generator (`bench/loadgen`, 64 connections, 0 errors, verified response parity before every run).

> **Methodology note:** Every benchmark runs a single server process per framework with real TypeScript/JS route handlers and schema validation over loopback TCP. `@dovocode/rpp` achieves 3x–10x higher single-process throughput even against C++ `uWebSockets.js` and `Bun.serve` because its Tokio worker pool handles socket I/O, HTTP/1.1 parsing, radix-tree routing, native JSON pre-validation, JWT verification, and gzip compression across background OS threads and batches up to 512 requests per shared-memory N-API call into JS. On 1-vCPU containers without spare cores, single-threaded native bindings like `uWebSockets.js` close part of the gap.

### Node.js HTTP Routers Head-to-Head (`pnpm run bench:http`)

Compared against the fastest native (`uWebSockets.js`, `HyperExpress v7`) and pure-JS (`0http v5`, `Fastify v5`, `Hono v4`, `Express v5`) Node.js routers:

| Framework / Router (Node v24) | `GET /ping` | `GET /users/:id?include=posts` | `POST /users` (valid JSON) | `POST /users` (invalid → 400) |
|---|---:|---:|---:|---:|
| **`@dovocode/rpp` (Rust + native val)** | **528,941 req/s** (p50 118µs) | **466,764 req/s** (p50 132µs) | **437,396 req/s** (p50 140µs) | **492,007 req/s** (p50 128µs) |
| `uWebSockets.js` raw (C++ + `rpp/schema`) | 165,795 req/s (3.2x slower) | 157,870 req/s (3.0x slower) | 113,491 req/s (3.9x slower) | 93,682 req/s (5.3x slower) |
| `HyperExpress v7` (`uWS` + `rpp/schema`) | 107,517 req/s (4.9x slower) | 91,112 req/s (5.1x slower) | 75,586 req/s (5.8x slower) | 61,515 req/s (8.0x slower) |
| `0http v5` (`node:http` + `rpp/schema`) | 96,474 req/s (5.5x slower) | 88,512 req/s (5.3x slower) | 73,689 req/s (5.9x slower) | 59,804 req/s (8.2x slower) |
| `Fastify v5` (Ajv + fast-json-stringify) | 96,063 req/s (5.5x slower) | 91,663 req/s (5.1x slower) | 64,731 req/s (6.8x slower) | 50,352 req/s (9.8x slower) |
| `Hono v4` (`@hono/node-server` + `rpp/schema`) | 90,012 req/s (5.9x slower) | 80,303 req/s (5.8x slower) | 20,066 req/s (21.8x slower) | 16,951 req/s (29.0x slower) |
| `Hono v4` (`@hono/node-server` + Zod) | 87,235 req/s (6.1x slower) | 80,925 req/s (5.8x slower) | 19,201 req/s (22.8x slower) | 14,523 req/s (33.9x slower) |
| `Express v5` (Zod) | 56,349 req/s (9.4x slower) | 45,554 req/s (10.2x slower) | 26,487 req/s (16.5x slower) | 18,628 req/s (26.4x slower) |

### Bun 1.4.5 Head-to-Head (`pnpm run bench:bun-deno`)

| Framework / Router (Bun 1.4.5) | `GET /ping` | `GET /users/:id?include=posts` | `POST /users` (valid JSON) | `POST /users` (invalid) |
|---|---:|---:|---:|---:|
| **`@dovocode/rpp` (Bun)** | **531,968 req/s** (p50 117µs) | **497,955 req/s** (p50 125µs) | **446,767 req/s** (p50 138µs) | **491,394 req/s** (p50 128µs) |
| `Bun.serve({ routes })` (`rpp/schema`) | 156,492 req/s (3.4x slower) | 135,887 req/s (3.7x slower) | 112,186 req/s (4.0x slower) | 91,318 req/s (5.4x slower) |
| `Elysia v1.4` (TypeBox AOT) | 153,413 req/s (3.5x slower) | 130,858 req/s (3.8x slower) | 53,621 req/s (8.3x slower) | 15,023 req/s (422, 32.7x slower) |
| `Hono v4` (`rpp/schema`) | 135,930 req/s (3.9x slower) | 125,861 req/s (4.0x slower) | 100,106 req/s (4.5x slower) | 86,334 req/s (5.7x slower) |
| `Hono v4` (Zod) | 142,949 req/s (3.7x slower) | 123,431 req/s (4.0x slower) | 78,998 req/s (5.7x slower) | 67,056 req/s (7.3x slower) |

### Deno 2.9.9 Head-to-Head (`pnpm run bench:bun-deno`)

| Framework / Router (Deno 2.9.9) | `GET /ping` | `GET /users/:id?include=posts` | `POST /users` (valid JSON) | `POST /users` (invalid → 400) |
|---|---:|---:|---:|---:|
| **`@dovocode/rpp` (Deno)** | **506,992 req/s** (p50 118µs) | **466,438 req/s** (p50 134µs) | **398,796 req/s** (p50 158µs) | **488,678 req/s** (p50 129µs) |
| `Hono v4` (`rpp/schema`) | 159,077 req/s (3.2x slower) | 136,810 req/s (3.4x slower) | 94,808 req/s (4.2x slower) | 73,386 req/s (6.7x slower) |
| Raw `Deno.serve` (manual + `rpp/schema`) | 132,763 req/s (3.8x slower) | 135,569 req/s (3.4x slower) | 114,372 req/s (3.5x slower) | 84,026 req/s (5.8x slower) |
| `Hono v4` (Zod) | 153,229 req/s (3.3x slower) | 133,012 req/s (3.5x slower) | 92,445 req/s (4.3x slower) | 43,654 req/s (11.2x slower) |

### Dynamic & Wildcard Routing (`pnpm run bench:routing`)

Multi-param, wildcard catch-all, inline regex-constrained, and optional-param routes (64 keep-alive conns, 0 errors, verified JSON response parity):

| Framework / Runtime | `GET /orgs/:orgId/repos/:repoId/issues/:issueId` | `GET /files/*filepath` | `GET /users/:id{[0-9]+}` | `GET /archive/:year/:month?` |
|---|---:|---:|---:|---:|
| **`@dovocode/rpp` (Node v24)** | **491,230 req/s** (p50 126µs) | **379,404 req/s** (p50 142µs) | **472,028 req/s** (p50 131µs) | **445,515 req/s** (p50 134µs) |
| `Fastify v5` (Node v24) | 78,355 req/s (6.3x slower) | 89,790 req/s (4.2x slower) | 90,028 req/s (5.2x slower) | 94,218 req/s (4.7x slower) |
| `Hono v4` (Node v24) | 84,976 req/s (5.8x slower) | 85,975 req/s (4.4x slower) | 77,257 req/s (6.1x slower) | 85,750 req/s (5.2x slower) |
| `Express v5` (Node v24) | 68,481 req/s (7.2x slower) | 61,660 req/s (6.2x slower) | 67,421 req/s (7.0x slower) | 67,890 req/s (6.6x slower) |
| **`@dovocode/rpp` (Bun 1.4.5)** | **497,661 req/s** (p50 125µs) | **498,753 req/s** (p50 124µs) | **499,098 req/s** (p50 124µs) | **482,134 req/s** (p50 127µs) |
| `Bun.serve({ routes })` (Bun 1.4.5) | 144,330 req/s (3.4x slower) | 141,006 req/s (3.5x slower) | 146,559 req/s (3.4x slower) | 144,916 req/s (3.3x slower) |
| `Hono v4` (Bun 1.4.5) | 111,922 req/s (4.4x slower) | 116,905 req/s (4.3x slower) | 112,928 req/s (4.4x slower) | 119,696 req/s (4.0x slower) |
| **`@dovocode/rpp` (Deno 2.9.9)** | **482,045 req/s** (p50 129µs) | **509,087 req/s** (p50 122µs) | **474,687 req/s** (p50 130µs) | **509,186 req/s** (p50 121µs) |
| `Hono v4` (Deno 2.9.9) | 123,726 req/s (3.9x slower) | 126,103 req/s (4.0x slower) | 123,178 req/s (3.9x slower) | 133,168 req/s (3.8x slower) |

### HTTP/1.1 Pipelining, HTTP/2 (`h2c` + TLS `h2`) & HTTP/3 (QUIC) (`pnpm run bench:protocols`)

Measured with `rpp-loadgen` (0 errors, single server process on Node v24; `16×64` streams matches `64×16` HTTP/1.1 pipelining at 1,024 concurrent requests):

| Protocol / Server | `GET /ping` | `GET /orgs/.../issues/:id` (3 params) | `POST /users` (validated JSON) |
|---|---:|---:|---:|
| **`@dovocode/rpp` HTTP/1.1 pipelined (64×16)** | **4,388,253 req/s** (p50 199µs) | **1,734,956 req/s** (p50 587µs) | **648,129 req/s** (p50 1.63ms) |
| **`@dovocode/rpp` HTTP/2 TLS `h2` (16×64 streams)** | **1,174,483 req/s** (p50 817µs) | **846,536 req/s** (p50 1.15ms) | **471,983 req/s** (p50 2.13ms) |
| **`@dovocode/rpp` HTTP/2 `h2c` (16×64 streams)** | **1,157,713 req/s** (p50 815µs) | **1,031,266 req/s** (p50 961µs) | **542,252 req/s** (p50 1.88ms) |
| **`@dovocode/rpp` HTTP/2 `h2c` (8×32 streams)** | **922,636 req/s** (p50 267µs) | **764,029 req/s** (p50 324µs) | **448,489 req/s** (p50 553µs) |
| **`@dovocode/rpp` HTTP/2 TLS `h2` (8×32 streams)** | **839,890 req/s** (p50 291µs) | **651,603 req/s** (p50 368µs) | **427,458 req/s** (p50 588µs) |
| **`@dovocode/rpp` HTTP/3 QUIC `h3` (16×64 streams)** | **469,286 req/s** (p50 2.11ms) | **407,483 req/s** (p50 2.44ms) | **319,022 req/s** (p50 3.13ms) |
| **`@dovocode/rpp` HTTP/3 QUIC `h3` (8×32 streams)** | **323,234 req/s** (p50 759µs) | **313,116 req/s** (p50 794µs) | **279,620 req/s** (p50 891µs) |
| `Fastify v5` HTTP/1.1 pipelined (64×16) | 130,732 req/s (**33.6x** slower) | 118,910 req/s (**14.6x** slower) | 72,605 req/s (**8.9x** slower) |
| `Fastify v5` HTTP/2 `h2c` (8×32 streams) | 65,676 req/s (**14.0x** slower) | 67,196 req/s (**11.4x** slower) | 56,021 req/s (**8.0x** slower) |
| `Fastify v5` HTTP/2 `h2c` (16×64 streams) | 66,589 req/s (**17.4x** slower) | 66,221 req/s (**15.6x** slower) | 54,874 req/s (**9.9x** slower) |

> **Why HTTP/3 (QUIC) is ~470k req/s while HTTP/2 (TLS) is ~1.17M–1.33M req/s:** On Linux loopback, TCP HTTP/2 coalesces hundreds of frames into 64 KB segments and single TLS records, whereas QUIC runs in user space over UDP with 1,200–1,452 byte datagrams, per-packet TLS 1.3 AEAD encryption + header protection, and per-stream congestion/ACK tracking (`quinn` raw echo with zero HTTP/3 and zero JS tops out at ~789k req/s on this 16-core machine, and `rpp-loadgen`'s `h3` client uses ~6.1 cores alongside the server's ~5.9 cores). Even with full QUIC TLS 1.3 encryption and real JS execution, `@dovocode/rpp` HTTP/3 is **7.0x faster** than Fastify v5 over cleartext TCP HTTP/2 (`h2c`).

### Multi-Threaded Rust I/O & JS Cluster Scaling (`pnpm run bench:cluster`)

Measured at 128 keep-alive connections (0 errors) comparing Rust Tokio I/O thread counts on a single JS thread and opt-in `SO_REUSEPORT` JS worker clusters across Node v24, Bun 1.4.5, and Deno 2.9.9:

| Configuration (128 conns, 0 errors) | `GET /ping` | `GET /orgs/.../issues/:id` | `POST /users` (valid JSON) | `GET /gzip` (~8KB JSON + gzip) |
|---|---:|---:|---:|---:|
| Node 1 JS + 4 Rust I/O | **569,320 req/s** | 539,551 req/s | 409,411 req/s | 44,182 req/s |
| **Node 1 JS + 8 Rust I/O (default)** | 566,644 req/s | **567,290 req/s** (+5%) | 452,800 req/s (+11%) | 47,115 req/s (+7%) |
| Node cluster (`workers: 2`) | 524,227 req/s | 529,733 req/s | 470,373 req/s (+15%) | 81,431 req/s (**1.84x**) |
| Node cluster (`workers: 4`) | 472,518 req/s | 493,716 req/s | **481,288 req/s** (+18%) | 105,873 req/s (**2.40x**) |
| Node cluster (`workers: 8`) | 457,922 req/s | 435,975 req/s | 432,982 req/s | 117,636 req/s (**2.66x**) |
| Bun 1.4.5 cluster (`workers: 4`) | 495,175 req/s | 494,363 req/s | 451,716 req/s | 108,419 req/s (**2.45x**) |
| Deno 2.9.9 cluster (`workers: 4`) | 496,604 req/s | 490,132 req/s | 476,387 req/s | **119,914 req/s** (**2.71x**) |

> On lightweight endpoints (`GET /ping`), a single JS thread already saturates the loopback load generator (~570k req/s) and 8 Rust I/O threads outperform 16 (which add bridge-queue contention). On CPU-bound JS + compression routes (`GET /gzip`), `rpp.cluster()` scales throughput up to **2.7x** across cores.

### NestJS v12 HTTP Adapter Throughput (`pnpm run bench:nestjs`)

Identical NestJS v12 controller and `schemaPipe` across all four adapters:

| Scenario | `NestJS + RppAdapter` | `NestJS + FastifyAdapter` | `NestJS + HonoAdapter` | `NestJS + ExpressAdapter` |
|---|---:|---:|---:|---:|
| `GET /ping` | **330,992 req/s** (p50 193µs) | 72,989 req/s (4.5x) | 54,679 req/s (6.1x) | 51,673 req/s (6.4x) |
| `GET /users/:id?include=posts` | **250,259 req/s** (p50 254µs) | 71,034 req/s (3.5x) | 42,532 req/s (5.9x) | 36,656 req/s (6.8x) |
| `POST /users` (valid JSON) | **212,002 req/s** (p50 301µs) | 48,372 req/s (4.4x) | 27,168 req/s (7.8x) | 22,939 req/s (9.2x) |
| `POST /users` (invalid → 400) | **122,448 req/s** (p50 516µs) | 19,453 req/s (6.3x) | 20,497 req/s (6.0x) | 17,283 req/s (7.1x) |

### Production Stack, JWT, Cookies, Gzip & TOML (`pnpm run bench:http-full`)

| Scenario (64 keep-alive conns, 0 errors) | `rpp` (Rust core MW + JWT) | Fastify v5 | Hono v4 | Express v5 |
|---|---:|---:|---:|---:|
| Middleware stack (CORS + Helmet + RateLimit + ReqID) | **502,044 req/s** (p50 124µs) | 78,687 req/s (**6.4x**) | 59,369 req/s (**8.5x**) | 43,401 req/s (**11.6x**) |
| CORS Preflight `OPTIONS` → `204` | **573,405 req/s** (p50 110µs) | 77,423 req/s (**7.4x**) | 59,901 req/s (**9.6x**) | 70,459 req/s (**8.1x**) |
| JWT Auth protected `GET /me` (valid Bearer) | **455,403 req/s** (p50 137µs) | 16,992 req/s (**26.8x**) | 14,691 req/s (**31.0x**) | 12,575 req/s (**36.2x**) |
| JWT Auth rejection `GET /me` (invalid → `401`) | **545,818 req/s** (p50 115µs) | 14,090 req/s (**38.7x**) | 12,554 req/s (**43.5x**) | 11,121 req/s (**49.1x**) |
| Cookies (`Cookie` parse + `Set-Cookie`) | **373,812 req/s** (p50 162µs) | 74,816 req/s (**5.0x**) | 55,316 req/s (**6.8x**) | 38,714 req/s (**9.7x**) |
| Gzip compression (~8KB JSON, `Accept-Encoding: gzip`) | **57,548 req/s** (p50 1.08ms) | 15,142 req/s (**3.8x**) | 14,090 req/s (**4.1x**) | 12,158 req/s (**4.7x**) |
| TOML parse + validate + TOML response | **283,623 req/s** (p50 213µs) | 48,088 req/s (**5.9x**) | 35,711 req/s (**7.9x**) | 22,534 req/s (**12.6x**) |

#### Concurrency Scaling (`rpp` JWT-protected `GET /me`)

| Concurrency | Throughput | p50 | p95 | p99 | Errors |
|---:|---:|---:|---:|---:|---:|
| 1 | 32,986 req/s | 28µs | 38µs | 54µs | 0 |
| 16 | 316,667 req/s | 48µs | 75µs | 99µs | 0 |
| 64 | 411,844 req/s | 149µs | 232µs | 306µs | 0 |
| 256 | 483,154 req/s | 518µs | 747µs | 919µs | 0 |

### Microbenchmarks: JWT (`pnpm run bench:jwt`) & Schema (`pnpm run bench:schema`)

| Standalone JWT (HS256 + `exp`/`iss`/`aud`) | `@dovocode/rpp/jwt` (Rust) | `jsonwebtoken` | `jose` (WebCrypto) |
|---|---:|---:|---:|
| Verify | **823,102 ops/sec** | 62,254 ops/sec (**13.2x**) | 39,211 ops/sec (**21.0x**) |
| Sign | **1,538,404 ops/sec** | 75,776 ops/sec (**20.3x**) | 31,217 ops/sec (**49.3x**) |

| Standalone Schema Validation & Stringify | `@dovocode/rpp/schema` | ArkType v3 | Valibot v1 | Zod v4 | Zod v4-mini | Zod v3 |
|---|---:|---:|---:|---:|---:|---:|
| Valid object (`~standard.validate`, passthrough) | **25,296,946 ops/sec** | **31,065,619 ops/sec** | 2,626,595 ops/sec | 1,436,537 ops/sec | 971,107 ops/sec | 1,166,919 ops/sec |
| Valid object (`~standard.validate`, strip) | **24,361,919 ops/sec** | — | 2,626,595 ops/sec | 1,436,537 ops/sec | 971,107 ops/sec | 1,166,919 ops/sec |
| Valid object (guard `.is()` / `.allows()`) | **31,721,787 ops/sec** | **37,110,917 ops/sec** | — | — | — | — |
| Invalid object (guard fail-fast) | **305,672,891 ops/sec** | 254,377,778 ops/sec | — | — | — | — |
| Invalid object (`~standard.validate`, full issues) | **11,719,728 ops/sec** | 564,525 ops/sec (**20.8x**) | 1,030,430 ops/sec (**11.4x**) | 312,844 ops/sec (**37.5x**) | 248,044 ops/sec (**47.2x**) | 305,707 ops/sec (**38.3x**) |
| JSON stringify (`.stringify()` vs `JSON.stringify`) | **7,529,420 ops/sec** (**1.8x** native) | — | — | — | — | 4,097,798 ops/sec (native) |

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
pnpm run bench:routing   # Run dynamic & wildcard routing benchmarks (Node, Bun, Deno)
pnpm run bench:cluster   # Run Rust I/O thread & JS worker cluster scaling benchmarks
pnpm run bench:protocols # Run HTTP/1.1 pipelined, HTTP/2 (h2c + h2), and HTTP/3 (QUIC) benchmarks
pnpm run bench:bun-deno  # Run head-to-head Bun & Deno router benchmarks
pnpm run bench:nestjs    # Run NestJS v12 HTTP adapter benchmarks
```
