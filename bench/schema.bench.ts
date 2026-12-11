import { performance } from 'node:perf_hooks';
import { type } from 'arktype';
import { z as z3 } from 'zod';
import { z as z4 } from 'zod-v4';
import * as z4m from 'zod-v4/mini';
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

const ArkUser = type({
  id: 'number.integer >= 1',
  name: '1 <= string <= 100',
  email: 'string.email',
  age: '0 <= number.integer <= 150',
  role: "'admin' | 'user' | 'guest'",
  tags: '(string >= 1)[]',
  active: 'boolean',
});

const Zod4User = z4.object({
  id: z4.int().min(1),
  name: z4.string().min(1).max(100),
  email: z4.email(),
  age: z4.int().min(0).max(150),
  role: z4.enum(['admin', 'user', 'guest']),
  tags: z4.array(z4.string().min(1)),
  active: z4.boolean(),
});

const Zod4MiniUser = z4m.object({
  id: z4m.int().check(z4m.minimum(1)),
  name: z4m.string().check(z4m.minLength(1), z4m.maxLength(100)),
  email: z4m.email(),
  age: z4m.int().check(z4m.minimum(0), z4m.maximum(150)),
  role: z4m.enum(['admin', 'user', 'guest']),
  tags: z4m.array(z4m.string().check(z4m.minLength(1))),
  active: z4m.boolean(),
});

const Zod3User = z3.object({
  id: z3.number().int().positive(),
  name: z3.string().min(1).max(100),
  email: z3.string().email(),
  age: z3.number().int().min(0).max(150),
  role: z3.enum(['admin', 'user', 'guest']),
  tags: z3.array(z3.string().min(1)),
  active: z3.boolean(),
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

// Verify exact behavioral parity before benchmarking (valid accept + invalid reject)
const rppOut = RppUser.parse(validUser);
const arkOut = ArkUser(validUser);
const z4Out = Zod4User.parse(validUser);
const z4mOut = Zod4MiniUser.parse(validUser);
const z3Out = Zod3User.parse(validUser);
const valOut = v.parse(ValibotUser, validUser);
if (
  arkOut instanceof type.errors ||
  JSON.stringify(rppOut) !== JSON.stringify(arkOut) ||
  JSON.stringify(rppOut) !== JSON.stringify(z4Out) ||
  JSON.stringify(rppOut) !== JSON.stringify(z4mOut) ||
  JSON.stringify(rppOut) !== JSON.stringify(z3Out) ||
  JSON.stringify(rppOut) !== JSON.stringify(valOut)
) {
  throw new Error('Schema valid-output parity mismatch!');
}
const allReject =
  'issues' in RppUser['~standard'].validate(invalidUser) &&
  'issues' in ArkUser['~standard'].validate(invalidUser) &&
  'issues' in Zod4User['~standard'].validate(invalidUser) &&
  'issues' in Zod4MiniUser['~standard'].validate(invalidUser) &&
  'issues' in ValibotUser['~standard'].validate(invalidUser) &&
  'issues' in Zod3User['~standard'].validate(invalidUser);
if (!allReject) {
  throw new Error('Schema invalid-input rejection parity mismatch!');
}
if (JSON.stringify(JSON.parse(RppUser.stringify(validUser))) !== JSON.stringify(validUser)) {
  throw new Error('Stringify parity mismatch!');
}

function bench(_name: string, fn: () => unknown, iterations = 300_000): number {
  let sink: unknown;
  for (let i = 0; i < 20_000; i++) sink = fn();
  const start = performance.now();
  for (let i = 0; i < iterations; i++) sink = fn();
  const elapsedMs = performance.now() - start;
  if (sink === Symbol.for('never')) console.log(sink);
  return (iterations / elapsedMs) * 1000;
}

function printGroup(title: string, results: Array<[string, number]>) {
  console.log(`\n=== ${title} ===`);
  const sorted = [...results].sort((a, b) => b[1] - a[1]);
  const baseline = sorted[sorted.length - 1]![1];
  for (const [label, ops] of sorted) {
    const ratio = ops / baseline;
    const opsStr = Math.round(ops).toLocaleString('en-US').padStart(12);
    console.log(`  ${label.padEnd(40)} ${opsStr} ops/sec  (${ratio.toFixed(1)}x)`);
  }
}

printGroup('Valid User Object — guard / parse / Standard Schema validate', [
  ['rpp/schema .is() (guard)', bench('rpp.is', () => RppUserPassthrough.is(validUser), 1_000_000)],
  ['rpp/schema .parse() (passthrough)', bench('rpp.parse.pt', () => RppUserPassthrough.parse(validUser), 1_000_000)],
  ['rpp/schema ~standard.validate (passthrough)', bench('rpp.std.pt', () => RppUserPassthrough['~standard'].validate(validUser), 1_000_000)],
  ['rpp/schema .parse() (strip)', bench('rpp.parse.strip', () => RppUser.parse(validUser), 1_000_000)],
  ['rpp/schema ~standard.validate (strip)', bench('rpp.std', () => RppUser['~standard'].validate(validUser), 1_000_000)],
  ['arktype v3 .allows() (guard)', bench('ark.allows', () => ArkUser.allows(validUser), 1_000_000)],
  ['arktype v3 direct call', bench('ark.call', () => ArkUser(validUser), 1_000_000)],
  ['arktype v3 ~standard.validate', bench('ark.std', () => ArkUser['~standard'].validate(validUser), 1_000_000)],
  ['zod v4-mini ~standard.validate', bench('z4m.std', () => Zod4MiniUser['~standard'].validate(validUser), 500_000)],
  ['zod v4 ~standard.validate', bench('z4.std', () => Zod4User['~standard'].validate(validUser), 500_000)],
  ['valibot v1 ~standard.validate', bench('valibot.std', () => ValibotUser['~standard'].validate(validUser), 300_000)],
  ['zod v3 ~standard.validate', bench('z3.std', () => Zod3User['~standard'].validate(validUser), 150_000)],
]);

printGroup('Invalid User Object — fail-fast guard & Standard Schema validate', [
  ['rpp/schema .is() (fail fast)', bench('rpp.is.fail', () => RppUserPassthrough.is(invalidUser), 1_000_000)],
  ['rpp/schema ~standard.validate', bench('rpp.std.fail', () => RppUser['~standard'].validate(invalidUser), 200_000)],
  ['arktype v3 .allows() (fail fast)', bench('ark.allows.fail', () => ArkUser.allows(invalidUser), 1_000_000)],
  ['arktype v3 ~standard.validate', bench('ark.std.fail', () => ArkUser['~standard'].validate(invalidUser), 200_000)],
  ['zod v4-mini ~standard.validate', bench('z4m.std.fail', () => Zod4MiniUser['~standard'].validate(invalidUser), 200_000)],
  ['zod v4 ~standard.validate', bench('z4.std.fail', () => Zod4User['~standard'].validate(invalidUser), 200_000)],
  ['valibot v1 ~standard.validate', bench('valibot.std.fail', () => ValibotUser['~standard'].validate(invalidUser), 150_000)],
  ['zod v3 ~standard.validate', bench('z3.std.fail', () => Zod3User['~standard'].validate(invalidUser), 80_000)],
]);

printGroup('JSON Serialization — JIT stringify vs JSON.stringify', [
  ['rpp/schema .stringify()', bench('rpp.stringify', () => RppUser.stringify(validUser), 1_000_000)],
  ['JSON.stringify()', bench('json.stringify', () => JSON.stringify(validUser), 1_000_000)],
]);
