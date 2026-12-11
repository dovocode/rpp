import { describe, expectTypeOf, it } from 'vitest';
import { z } from 'zod';
import * as v from 'valibot';
import { createClient, createServer, rpp, s } from '../src/index.js';

describe('compile-time type safety', () => {
  it('infers schema types, route context types, response constraints, and RPC client types', () => {
    const UserSchema = s.object({
      id: s.number().int(),
      name: s.string(),
      role: s.enum(['admin', 'user']),
      bio: s.string().optional(),
      score: s.coerce.number().default(0),
    });

    type UserOut = s.infer<typeof UserSchema>;
    type UserIn = s.input<typeof UserSchema>;

    expectTypeOf<UserOut>().toEqualTypeOf<{
      id: number;
      name: string;
      role: 'admin' | 'user';
      bio?: string | undefined;
      score: number;
    }>();

    expectTypeOf<UserIn>().toEqualTypeOf<{
      id: number;
      name: string;
      role: 'admin' | 'user';
      bio?: string | undefined;
      score?: number | string | undefined;
    }>();

    const app = createServer()
      .get('/users/:id/posts/:postId', (c) => {
        expectTypeOf(c.params).toEqualTypeOf<{ id: string; postId: string }>();
        return c.json({ ok: true });
      })
      .post(
        '/users/:orgId',
        {
          params: s.object({ orgId: s.coerce.number().int() }),
          query: z.object({ notify: z.boolean().optional() }),
          body: v.object({ name: v.string(), age: v.number() }),
          response: s.object({ id: s.number(), orgId: s.number(), name: s.string() }),
        },
        (c) => {
          expectTypeOf(c.params).toEqualTypeOf<{ orgId: number }>();
          expectTypeOf(c.query).toEqualTypeOf<{ notify?: boolean | undefined }>();
          expectTypeOf(c.body).toEqualTypeOf<{ name: string; age: number }>();

          // @ts-expect-error wrong response shape must fail typecheck
          const _bad = () => c.json({ id: 'not-a-number', orgId: c.params.orgId, name: c.body.name });
          void _bad;

          return c.json({ id: 1, orgId: c.params.orgId, name: c.body.name });
        },
      );

    const client = createClient<typeof app>('http://127.0.0.1:3000');
    const call = () =>
      client.request('POST /users/:orgId', {
        params: { orgId: '12' },
        body: { name: 'Ada', age: 30 },
      });

    expectTypeOf<Awaited<ReturnType<typeof call>>['data']>().toEqualTypeOf<{
      id: number;
      orgId: number;
      name: string;
    }>();
  });

  it('infers return types and client method shortcuts automatically without explicit response schemas', () => {
    const app = rpp()
      .get('/ping', () => 'pong')
      .get('/users/:id', ({ params }) => ({ id: params.id, ok: true }))
      .post(
        '/users',
        { body: s.object({ name: s.string(), email: s.email() }), status: 201 },
        async ({ body }) => ({ id: 1, ...body }),
      );

    const client = createClient<typeof app>('http://127.0.0.1:3000');

    const pingCall = () => client.get('/ping');
    const getCall = () => client.get('/users/:id', { params: { id: '42' } });
    const postCall = () =>
      client.post('/users', { body: { name: 'Ada', email: 'ada@example.com' } });

    expectTypeOf<Awaited<ReturnType<typeof pingCall>>['data']>().toEqualTypeOf<string>();
    expectTypeOf<Awaited<ReturnType<typeof getCall>>['data']>().toEqualTypeOf<{
      id: string;
      ok: boolean;
    }>();
    expectTypeOf<Awaited<ReturnType<typeof postCall>>['data']>().toEqualTypeOf<{
      id: number;
      name: string;
      email: string;
    }>();
  });

  it('infers exact types for multi-param, optional, regex, affix, and wildcard routes', () => {
    const app = rpp()
      .get('/orgs/:orgId/repos/:repoId/issues/:issueId', ({ params }) => {
        expectTypeOf(params).toEqualTypeOf<{ orgId: string; repoId: string; issueId: string }>();
        return params;
      })
      .get('/archive/:year/:month?', ({ params }) => {
        expectTypeOf(params).toEqualTypeOf<{ year: string; month?: string | undefined }>();
        return params;
      })
      .get('/users/:id{[0-9]+}', ({ params }) => {
        expectTypeOf(params).toEqualTypeOf<{ id: string }>();
        return params;
      })
      .get('/codes/:code{[A-Z]{2}-[0-9]{3}}?', ({ params }) => {
        expectTypeOf(params).toEqualTypeOf<{ code?: string | undefined }>();
        return params;
      })
      .get('/files/:name.json', ({ params }) => {
        expectTypeOf(params).toEqualTypeOf<{ name: string }>();
        return params;
      })
      .get('/profiles/u-:handle', ({ params }) => {
        expectTypeOf(params).toEqualTypeOf<{ handle: string }>();
        return params;
      })
      .get('/files/*filepath', ({ params }) => {
        expectTypeOf(params).toEqualTypeOf<{ filepath: string }>();
        return params;
      })
      .get('/docs/*slug?', ({ params }) => {
        expectTypeOf(params).toEqualTypeOf<{ slug?: string | undefined }>();
        return params;
      })
      .get('/assets/*', ({ params }) => {
        expectTypeOf(params).toEqualTypeOf<{ '*': string }>();
        return params;
      })
      .get('/api/*/files/*', ({ params }) => {
        expectTypeOf(params).toEqualTypeOf<{ '*': string; '*1': string }>();
        return params;
      });

    const client = createClient<typeof app>('http://127.0.0.1:3000');

    // Required multi-param
    const okMulti = () =>
      client.get('/orgs/:orgId/repos/:repoId/issues/:issueId', {
        params: { orgId: 'a', repoId: 'b', issueId: '1' },
      });
    // Required + optional
    const okOpt1 = () => client.get('/archive/:year/:month?', { params: { year: '2026' } });
    const okOpt2 = () =>
      client.get('/archive/:year/:month?', { params: { year: '2026', month: '12' } });
    // All-optional routes allow omitting options entirely
    const okAllOpt1 = () => client.get('/docs/*slug?');
    const okAllOpt2 = () => client.get('/docs/*slug?', { params: { slug: 'a/b' } });
    const okAllOpt3 = () => client.get('/codes/:code{[A-Z]{2}-[0-9]{3}}?');
    // Anonymous wildcards
    const okWild = () => client.get('/api/*/files/*', { params: { '*': 'v1', '*1': 'a/b.txt' } });

    // @ts-expect-error missing required repoId & issueId must fail typecheck
    const _badMissing = () => client.get('/orgs/:orgId/repos/:repoId/issues/:issueId', { params: { orgId: 'a' } });
    // @ts-expect-error missing required options argument for required wildcard
    const _badWild = () => client.get('/assets/*');

    void [okMulti, okOpt1, okOpt2, okAllOpt1, okAllOpt2, okAllOpt3, okWild, _badMissing, _badWild];
  });
});
