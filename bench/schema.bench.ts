import { performance } from 'node:perf_hooks';
import { z } from 'zod';
import * as v from 'valibot';
import { s } from '../src/schema/index.js';

const RppUser = s
  .object({
    id: s.number().int().positive(),
    name: s.string().min(1).max(100),
    email: s.string().email(),
    age: s.number().int().min(0).max(150),
    role: s.enum(['admin', 'user', 'guest']),
    tags: s.array(s.string().min(1)),
    active: s.boolean(),
  })
  .compile();

const RppUserPassthrough = s
  .object({
    id: s.number().int().positive(),
    name: s.string().min(1).max(100),
    email: s.string().email(),
    age: s.number().int().min(0).max(150),
    role: s.enum(['admin', 'user', 'guest']),
    tags: s.array(s.string().min(1)),
    active: s.boolean(),
  })
  .passthrough()
  .compile();

const ZodUser = z.object({
  id: z.number().int().positive(),
  name: z.string().min(1).max(100),
  email: z.string().email(),
  age: z.number().int().min(0).max(150),
  role: z.enum(['admin', 'user', 'guest']),
  tags: z.array(z.string().min(1)),
  active: z.boolean(),
});

const ValibotUser = v.object({
  id: v.pipe(v.number(), v.integer(), v.minValue(1)),
  name: v.pipe(v.string(), v.minLength(1), v.maxLength(100)),
  email: v.pipe(v.string(), v.email()),
  age: v.pipe(v.number(), v.integer(), v.minValue(0), v.maxValue(150)),
  role: v.picklist(['admin', 'user', 'guest']),
  tags: v.array(v.pipe(v.string(), v.minLength(1))),
  active: v.boolean(),
});

const validUser = {
  id: 42,
  name: 'Dominic',
  email: 'dominic@example.com',
  age: 32,
  role: 'admin' as const,
  tags: ['typescript', 'rust', 'http'],
  active: true,
};

const invalidUser = {
  id: -5,
  name: '',
  email: 'not-an-email',
  age: 999,
  role: 'superuser',
  tags: ['ok', ''],
  active: 'yes',
};

// Verify exact behavioral parity before benchmarking
const rppOut = RppUser.parse(validUser);
const zodOut = ZodUser.parse(validUser);
const valOut = v.parse(ValibotUser, validUser);
if (JSON.stringify(rppOut) !== JSON.stringify(zodOut) || JSON.stringify(rppOut) !== JSON.stringify(valOut)) {
  throw new Error('Schema output parity mismatch!');
}
if (JSON.stringify(JSON.parse(RppUser.stringify(validUser))) !== JSON.stringify(validUser)) {
  throw new Error('Stringify parity mismatch!');
}

function bench(name: string, fn: () => unknown, iterations = 300_000): number {
  // Warmup
  let sink: unknown;
  for (let i = 0; i < 10_000; i++) sink = fn();
  const start = performance.now();
  for (let i = 0; i < iterations; i++) sink = fn();
  const elapsedMs = performance.now() - start;
  if (sink === Symbol.for('never')) console.log(sink);
  const opsPerSec = (iterations / elapsedMs) * 1000;
  return opsPerSec;
}

function printGroup(title: string, results: Array<[string, number]>) {
  console.log(`\n=== ${title} ===`);
  const baseline = results[results.length - 1]![1];
  for (const [label, ops] of results) {
    const ratio = ops / baseline;
    const opsStr = Math.round(ops).toLocaleString('en-US').padStart(12);
    console.log(`  ${label.padEnd(36)} ${opsStr} ops/sec  (${ratio.toFixed(1)}x)`);
  }
}

printGroup('Valid User Object — parse / Standard Schema validate', [
  ['rpp/schema .is() (guard)', bench('rpp.is', () => RppUserPassthrough.is(validUser), 1_000_000)],
  ['rpp/schema .parse() (passthrough)', bench('rpp.parse.pt', () => RppUserPassthrough.parse(validUser), 1_000_000)],
  ['rpp/schema .parse() (strip)', bench('rpp.parse.strip', () => RppUser.parse(validUser), 1_000_000)],
  ['rpp/schema Standard Schema validate', bench('rpp.std', () => RppUser['~standard'].validate(validUser), 1_000_000)],
  ['valibot Standard Schema validate', bench('valibot.std', () => ValibotUser['~standard'].validate(validUser), 300_000)],
  ['zod Standard Schema validate', bench('zod.std', () => ZodUser['~standard'].validate(validUser), 150_000)],
]);

printGroup('Invalid User Object — safeParse / Standard Schema validate', [
  ['rpp/schema .is() (fail fast)', bench('rpp.is.fail', () => RppUserPassthrough.is(invalidUser), 1_000_000)],
  ['rpp/schema Standard Schema validate', bench('rpp.std.fail', () => RppUser['~standard'].validate(invalidUser), 200_000)],
  ['valibot Standard Schema validate', bench('valibot.std.fail', () => ValibotUser['~standard'].validate(invalidUser), 150_000)],
  ['zod Standard Schema validate', bench('zod.std.fail', () => ZodUser['~standard'].validate(invalidUser), 80_000)],
]);

printGroup('JSON Serialization — JIT stringify vs JSON.stringify', [
  ['rpp/schema .stringify()', bench('rpp.stringify', () => RppUser.stringify(validUser), 1_000_000)],
  ['JSON.stringify()', bench('json.stringify', () => JSON.stringify(validUser), 1_000_000)],
]);
