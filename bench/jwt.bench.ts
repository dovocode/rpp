import { performance } from 'node:perf_hooks';
import { SignJWT, jwtVerify } from 'jose';
import jsonwebtoken from 'jsonwebtoken';
import { createJwt } from '../src/jwt/index.js';

const secret = 'benchmark-super-secret-jwt-key-32-bytes!';
const secretBytes = new TextEncoder().encode(secret);

const rppJwt = createJwt<{ sub: string; role: string; org: string; exp: number }>(secret, {
  alg: 'HS256',
  iss: 'rpp-bench',
  aud: 'api',
});

const payload = {
  sub: 'user_42',
  role: 'admin',
  org: 'acme',
  iss: 'rpp-bench',
  aud: 'api',
  exp: Math.floor(Date.now() / 1000) + 3600,
};

const token = rppJwt.sign(payload);

// Verify cross-library parity before benchmarking
const rppVerified = rppJwt.verify(token);
const jwsVerified = jsonwebtoken.verify(token, secret, {
  algorithms: ['HS256'],
  issuer: 'rpp-bench',
  audience: 'api',
}) as any;
const joseVerified = await jwtVerify(token, secretBytes, {
  algorithms: ['HS256'],
  issuer: 'rpp-bench',
  audience: 'api',
});

if (
  rppVerified.sub !== 'user_42' ||
  jwsVerified.sub !== 'user_42' ||
  joseVerified.payload.sub !== 'user_42'
) {
  throw new Error('JWT parity check failed!');
}

function benchSync(fn: () => unknown, iterations = 200_000): number {
  let sink: unknown;
  for (let i = 0; i < 5000; i++) sink = fn();
  const start = performance.now();
  for (let i = 0; i < iterations; i++) sink = fn();
  const elapsedMs = performance.now() - start;
  if (sink === Symbol.for('never')) console.log(sink);
  return (iterations / elapsedMs) * 1000;
}

async function benchAsync(fn: () => Promise<unknown>, iterations = 40_000): Promise<number> {
  let sink: unknown;
  for (let i = 0; i < 1000; i++) sink = await fn();
  const start = performance.now();
  for (let i = 0; i < iterations; i++) sink = await fn();
  const elapsedMs = performance.now() - start;
  if (sink === Symbol.for('never')) console.log(sink);
  return (iterations / elapsedMs) * 1000;
}

function printGroup(title: string, rows: Array<[string, number]>) {
  console.log(`\n=== ${title} ===`);
  const baseline = rows[rows.length - 1]![1];
  for (const [label, ops] of rows) {
    const opsStr = Math.round(ops).toLocaleString('en-US').padStart(12);
    console.log(`  ${label.padEnd(36)} ${opsStr} ops/sec  (${(ops / baseline).toFixed(1)}x)`);
  }
}

printGroup('JWT Verify (HS256 + exp + iss + aud)', [
  ['rpp native Rust (precomputed)', benchSync(() => rppJwt.verify(token), 300_000)],
  [
    'jose (WebCrypto)',
    await benchAsync(
      () =>
        jwtVerify(token, secretBytes, {
          algorithms: ['HS256'],
          issuer: 'rpp-bench',
          audience: 'api',
        }),
      40_000,
    ),
  ],
  [
    'jsonwebtoken (Node crypto)',
    benchSync(
      () =>
        jsonwebtoken.verify(token, secret, {
          algorithms: ['HS256'],
          issuer: 'rpp-bench',
          audience: 'api',
        }),
      40_000,
    ),
  ],
]);

printGroup('JWT Sign (HS256)', [
  ['rpp native Rust (precomputed)', benchSync(() => rppJwt.sign(payload), 300_000)],
  [
    'jose (WebCrypto)',
    await benchAsync(
      () =>
        new SignJWT({ sub: 'user_42', role: 'admin', org: 'acme' })
          .setProtectedHeader({ alg: 'HS256', typ: 'JWT' })
          .setIssuer('rpp-bench')
          .setAudience('api')
          .setExpirationTime('1h')
          .sign(secretBytes),
      40_000,
    ),
  ],
  [
    'jsonwebtoken (Node crypto)',
    benchSync(
      () =>
        jsonwebtoken.sign(
          { sub: 'user_42', role: 'admin', org: 'acme' },
          secret,
          { algorithm: 'HS256', issuer: 'rpp-bench', audience: 'api', expiresIn: '1h' },
        ),
      40_000,
    ),
  ],
]);
