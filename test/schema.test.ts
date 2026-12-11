import { describe, expect, it } from 'vitest';
import type { StandardSchemaV1 } from '@standard-schema/spec';
import { s, SchemaError } from '../src/schema/index.js';

describe('rpp/schema', () => {
  it('implements Standard Schema v1 contract', () => {
    const User = s.object({
      id: s.number().int().positive(),
      email: s.string().email(),
    });

    const std: StandardSchemaV1 = User;
    expect(std['~standard'].version).toBe(1);
    expect(std['~standard'].vendor).toBe('rpp');

    const ok = std['~standard'].validate({ id: 42, email: 'a@b.com' });
    expect(ok).toEqual({ value: { id: 42, email: 'a@b.com' } });

    const fail = std['~standard'].validate({ id: -1, email: 'bad' });
    expect('issues' in fail && fail.issues).toBeTruthy();
    if ('issues' in fail && fail.issues) {
      expect(fail.issues.length).toBe(2);
      expect(fail.issues[0]?.path).toEqual(['id']);
      expect(fail.issues[1]?.path).toEqual(['email']);
    }
  });

  it('validates strings, transforms, and formats without mutating base schemas', () => {
    const base = s.string().min(2);
    const short = base.max(4);
    const long = base.max(20);

    expect(short.is('abcd')).toBe(true);
    expect(short.is('abcde')).toBe(false);
    expect(long.is('abcde')).toBe(true);

    const normalized = s.string().trim().toLowerCase().min(3);
    expect(normalized.parse('  HeLLo  ')).toBe('hello');
    expect(() => normalized.parse('  a  ')).toThrow(SchemaError);

    expect(s.string().email().is('dom@example.com')).toBe(true);
    expect(s.string().email().is('not-an-email')).toBe(false);

    expect(s.string().uuid().is('550e8400-e29b-41d4-a716-446655440000')).toBe(true);
    expect(s.string().uuid().is('not-a-uuid')).toBe(false);

    expect(s.string().url().is('https://example.com/path?a=1')).toBe(true);
    expect(s.string().url().is('not a url')).toBe(false);

    expect(s.string().startsWith('pre_').endsWith('_suf').is('pre_mid_suf')).toBe(true);
    expect(s.string().regex(/^[a-z]+$/g).is('abc')).toBe(true);
    expect(s.string().regex(/^[a-z]+$/g).is('abc')).toBe(true); // global regex lastIndex safe
  });

  it('validates numbers, booleans, dates, literals, and enums', () => {
    const score = s.number().int().min(0).max(100);
    expect(score.parse(50)).toBe(50);
    expect(score.is(50.5)).toBe(false);
    expect(score.is(NaN)).toBe(false);
    expect(score.is(101)).toBe(false);

    const role = s.enum(['admin', 'user', 'guest']);
    expect(role.parse('admin')).toBe('admin');
    expect(role.is('root')).toBe(false);

    const lit = s.literal('v1');
    expect(lit.parse('v1')).toBe('v1');
    expect(lit.is('v2')).toBe(false);

    expect(s.boolean().is(true)).toBe(true);
    expect(s.boolean().is('true')).toBe(false);
    expect(s.coerce.boolean().parse('true')).toBe(true);
    expect(s.coerce.boolean().parse('false')).toBe(false);
    expect(s.coerce.number().int().parse('42')).toBe(42);
    expect(s.coerce.number().is('abc')).toBe(false);
    expect(s.coerce.number().is('')).toBe(false);

    const d = s.coerce.date().parse('2026-01-15T00:00:00.000Z');
    expect(d).toBeInstanceOf(Date);
    expect(d.getUTCFullYear()).toBe(2026);
  });

  it('handles object strip, passthrough, strict, pick, omit, extend, partial', () => {
    const Base = s.object({
      id: s.number().int(),
      name: s.string(),
      opt: s.boolean().optional(),
    });

    // Default strip removes extra keys and omits undefined optional keys
    expect(Base.parse({ id: 1, name: 'Ada', extra: 'dropped' })).toEqual({
      id: 1,
      name: 'Ada',
    });
    expect('opt' in Base.parse({ id: 1, name: 'Ada' })).toBe(false);
    expect(Base.parse({ id: 1, name: 'Ada', opt: true })).toEqual({
      id: 1,
      name: 'Ada',
      opt: true,
    });

    // Passthrough preserves extra keys
    expect(Base.passthrough().parse({ id: 1, name: 'Ada', extra: 123 })).toEqual({
      id: 1,
      name: 'Ada',
      extra: 123,
    });

    // Strict rejects unknown keys with informative issue
    const strictRes = Base.strict().safeParse({ id: 1, name: 'Ada', unknown: 1 });
    expect(strictRes.success).toBe(false);
    if (!strictRes.success) {
      expect(strictRes.error.issues[0]?.message).toContain('Unrecognized key');
    }

    // Derived shapes
    expect(Base.pick(['id']).parse({ id: 7, name: 'ignored' })).toEqual({ id: 7 });
    expect(Base.omit(['opt']).parse({ id: 7, name: 'Ada' })).toEqual({ id: 7, name: 'Ada' });
    expect(Base.partial().parse({})).toEqual({});
    expect(
      Base.extend({ role: s.enum(['admin', 'member']) }).parse({
        id: 1,
        name: 'Ada',
        role: 'admin',
      }),
    ).toEqual({ id: 1, name: 'Ada', role: 'admin' });
  });

  it('validates arrays, tuples, records, unions, discriminated unions, defaults, transforms, refines', () => {
    const tags = s.array(s.string().min(1)).min(1).max(3);
    expect(tags.parse(['a', 'b'])).toEqual(['a', 'b']);
    expect(tags.is([])).toBe(false);
    expect(tags.is(['a', 'b', 'c', 'd'])).toBe(false);

    const pair = s.tuple([s.string(), s.number()]);
    expect(pair.parse(['x', 1])).toEqual(['x', 1]);
    expect(pair.is(['x', 1, 2])).toBe(false);

    const rec = s.record(s.number().positive());
    expect(rec.parse({ a: 1, b: 2 })).toEqual({ a: 1, b: 2 });
    expect(rec.is({ a: -1 })).toBe(false);

    const Event = s.discriminatedUnion('type', [
      s.object({ type: s.literal('click'), x: s.number(), y: s.number() }),
      s.object({ type: s.literal('key'), code: s.string() }),
    ]);
    expect(Event.parse({ type: 'click', x: 10, y: 20 })).toEqual({
      type: 'click',
      x: 10,
      y: 20,
    });
    expect(Event.is({ type: 'unknown' })).toBe(false);

    const WithDefault = s.object({
      page: s.coerce.number().int().positive().default(1),
      tags: s.array(s.string()).default(() => []),
    });
    expect(WithDefault.parse({})).toEqual({ page: 1, tags: [] });
    expect(WithDefault.parse({ page: '3' })).toEqual({ page: 3, tags: [] });

    const EvenDoubled = s
      .number()
      .int()
      .refine((n) => n % 2 === 0, 'Must be even')
      .transform((n) => n * 2);
    expect(EvenDoubled.parse(4)).toBe(8);
    const badEven = EvenDoubled.safeParse(3);
    expect(badEven.success).toBe(false);
    if (!badEven.success) {
      expect(badEven.error.issues[0]?.message).toBe('Must be even');
    }
  });

  it('produces valid JSON via JIT stringify matching JSON.stringify semantics', () => {
    const Item = s.object({
      id: s.number().int(),
      title: s.string(),
      note: s.string().optional(),
      tags: s.array(s.string()),
      active: s.boolean(),
      meta: s.object({
        score: s.number(),
        nullable: s.string().nullable(),
      }),
    });

    const sample = {
      id: 42,
      title: 'Hello "world" \\ line\nbreak 🚀',
      tags: ['fast', 'typed'],
      active: true,
      meta: { score: 99.5, nullable: null },
    };

    const str = Item.stringify(sample);
    expect(JSON.parse(str)).toEqual(sample);

    const withOpt = { ...sample, note: 'extra note' };
    expect(JSON.parse(Item.stringify(withOpt))).toEqual(withOpt);
  });
});
