import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createClient, rpp, s } from '../src/index.js';

describe('dynamic and wildcard routes (HTTP + typed client)', () => {
  const app = rpp()
    // Register broadest routes first to verify order-independent specificity
    .get('/users/*rest', ({ params }) => ({ kind: 'wildcard', rest: params.rest }))
    .get('/users/:username', ({ params }) => ({ kind: 'username', username: params.username }))
    .get('/users/:id{[0-9]+}', ({ params }) => ({ kind: 'numeric', id: params.id }))
    .get('/users/me', () => ({ kind: 'static' }))
    // Conflicting sibling param name at same prefix depth
    .get('/users/:userId/posts', ({ params }) => ({ kind: 'posts', userId: params.userId }))
    // Deep multi-param route (zero-alloc Rust PackedParams + JIT JS object factory)
    .get('/orgs/:orgId/repos/:repoId/issues/:issueId', ({ params }) => ({
      orgId: params.orgId,
      repoId: params.repoId,
      issueId: params.issueId,
    }))
    // Coerced schema validation on multi-param route
    .get(
      '/v2/orgs/:orgId/issues/:issueId',
      {
        params: s.object({
          orgId: s.string(),
          issueId: s.coerce.number().int().min(1),
        }),
      },
      ({ params }) => ({ orgId: params.orgId, issueId: params.issueId, doubled: params.issueId * 2 }),
    )
    // Optional trailing params
    .get('/archive/:year/:month?', ({ params }) => ({
      year: params.year,
      month: params.month ?? 'all',
    }))
    .get('/profile/:handle?', ({ params }) => ({
      handle: params.handle ?? 'anonymous',
    }))
    // Optional regex-constrained param
    .get('/optional-num/:id{[0-9]+}?', ({ params }) => ({
      id: params.id ?? 'none',
    }))
    // Nested quantifier regex param
    .get('/codes/:code{[A-Z]{2}-[0-9]{3}}', ({ params }) => ({ code: params.code }))
    // Prefix / suffix dynamic params
    .get('/files/:name.json', ({ params }) => ({ format: 'json', name: params.name }))
    .get('/profiles/u-:handle', ({ params }) => ({ handle: params.handle }))
    // Anonymous catch-all wildcard
    .get('/assets/*', ({ params }) => ({ asset: params['*'] }))
    // Optional catch-all wildcard
    .get('/docs/*slug?', ({ params }) => ({ slug: params.slug ?? 'index' }))
    // Mid-path single-segment wildcard & chained anonymous wildcard
    .get('/api/*/status', ({ params }) => ({ version: params['*'], status: 'ok' }))
    .get('/api/*/files/*', ({ params }) => ({ bucket: params['*'], file: params['*1'] }));

  let baseUrl = '';

  beforeAll(async () => {
    const addr = await app.listen({ host: '127.0.0.1', port: 0 });
    baseUrl = addr.url;
  });

  afterAll(async () => {
    await app.close();
  });

  it('enforces static > regex > dynamic > wildcard specificity regardless of registration order', async () => {
    const resStatic = await fetch(`${baseUrl}/users/me`);
    expect(resStatic.status).toBe(200);
    expect(await resStatic.json()).toEqual({ kind: 'static' });

    const resNumeric = await fetch(`${baseUrl}/users/42`);
    expect(resNumeric.status).toBe(200);
    expect(await resNumeric.json()).toEqual({ kind: 'numeric', id: '42' });

    const resUsername = await fetch(`${baseUrl}/users/ada`);
    expect(resUsername.status).toBe(200);
    expect(await resUsername.json()).toEqual({ kind: 'username', username: 'ada' });

    const resPosts = await fetch(`${baseUrl}/users/ada/posts`);
    expect(resPosts.status).toBe(200);
    expect(await resPosts.json()).toEqual({ kind: 'posts', userId: 'ada' });

    const resWildcard = await fetch(`${baseUrl}/users/ada/settings/security`);
    expect(resWildcard.status).toBe(200);
    expect(await resWildcard.json()).toEqual({
      kind: 'wildcard',
      rest: 'ada/settings/security',
    });
  });

  it('matches deep multi-param routes with percent-decoding and schema coercion', async () => {
    const client = createClient<typeof app>(baseUrl);

    const res = await client.get('/orgs/:orgId/repos/:repoId/issues/:issueId', {
      params: { orgId: 'acme corp', repoId: 'rpp-core', issueId: '777' },
    });
    expect(res.status).toBe(200);
    expect(res.data).toEqual({
      orgId: 'acme corp',
      repoId: 'rpp-core',
      issueId: '777',
    });

    const okCoerced = await client.get('/v2/orgs/:orgId/issues/:issueId', {
      params: { orgId: 'acme', issueId: '21' },
    });
    expect(okCoerced.status).toBe(200);
    expect(okCoerced.data).toEqual({ orgId: 'acme', issueId: 21, doubled: 42 });

    const badCoerced = await fetch(`${baseUrl}/v2/orgs/acme/issues/not-a-number`);
    expect(badCoerced.status).toBe(400);
  });

  it('handles optional params, optional regex params, and optional catch-all wildcards', async () => {
    const client = createClient<typeof app>(baseUrl);

    const archiveYear = await client.get('/archive/:year/:month?', {
      params: { year: '2026' },
    });
    expect(archiveYear.status).toBe(200);
    expect(archiveYear.data).toEqual({ year: '2026', month: 'all' });

    const archiveMonth = await client.get('/archive/:year/:month?', {
      params: { year: '2026', month: '12' },
    });
    expect(archiveMonth.status).toBe(200);
    expect(archiveMonth.data).toEqual({ year: '2026', month: '12' });

    // All-optional route allows omitting options entirely in createClient
    const anonProfile = await client.get('/profile/:handle?');
    expect(anonProfile.status).toBe(200);
    expect(anonProfile.data).toEqual({ handle: 'anonymous' });

    const namedProfile = await client.get('/profile/:handle?', {
      params: { handle: 'dominic' },
    });
    expect(namedProfile.status).toBe(200);
    expect(namedProfile.data).toEqual({ handle: 'dominic' });

    const optNumNone = await client.get('/optional-num/:id{[0-9]+}?');
    expect(optNumNone.status).toBe(200);
    expect(optNumNone.data).toEqual({ id: 'none' });

    const optNumHit = await client.get('/optional-num/:id{[0-9]+}?', {
      params: { id: '9001' },
    });
    expect(optNumHit.status).toBe(200);
    expect(optNumHit.data).toEqual({ id: '9001' });

    const optNumMiss = await fetch(`${baseUrl}/optional-num/abc`);
    expect(optNumMiss.status).toBe(404);

    const docsRoot = await client.get('/docs/*slug?');
    expect(docsRoot.status).toBe(200);
    expect(docsRoot.data).toEqual({ slug: 'index' });

    const docsNested = await client.get('/docs/*slug?', {
      params: { slug: 'guides/dynamic routing/wildcards' },
    });
    expect(docsNested.status).toBe(200);
    expect(docsNested.data).toEqual({ slug: 'guides/dynamic routing/wildcards' });
  });

  it('handles nested regex quantifiers, prefix/suffix params, anonymous & mid-path wildcards', async () => {
    const client = createClient<typeof app>(baseUrl);

    const codeHit = await client.get('/codes/:code{[A-Z]{2}-[0-9]{3}}', {
      params: { code: 'US-404' },
    });
    expect(codeHit.status).toBe(200);
    expect(codeHit.data).toEqual({ code: 'US-404' });

    const codeMiss = await fetch(`${baseUrl}/codes/us-404`);
    expect(codeMiss.status).toBe(404);

    const jsonFile = await client.get('/files/:name.json', {
      params: { name: 'package-lock' },
    });
    expect(jsonFile.status).toBe(200);
    expect(jsonFile.data).toEqual({ format: 'json', name: 'package-lock' });

    const xmlMiss = await fetch(`${baseUrl}/files/package-lock.xml`);
    expect(xmlMiss.status).toBe(404);

    const prefixed = await client.get('/profiles/u-:handle', {
      params: { handle: 'ada_lovelace' },
    });
    expect(prefixed.status).toBe(200);
    expect(prefixed.data).toEqual({ handle: 'ada_lovelace' });

    const asset = await client.get('/assets/*', {
      params: { '*': 'images/hero/banner.webp' },
    });
    expect(asset.status).toBe(200);
    expect(asset.data).toEqual({ asset: 'images/hero/banner.webp' });

    const midWild = await client.get('/api/*/status', {
      params: { '*': 'v3' },
    });
    expect(midWild.status).toBe(200);
    expect(midWild.data).toEqual({ version: 'v3', status: 'ok' });

    const doubleWild = await client.get('/api/*/files/*', {
      params: { '*': 'media', '*1': '2026/video.mp4' },
    });
    expect(doubleWild.status).toBe(200);
    expect(doubleWild.data).toEqual({ bucket: 'media', file: '2026/video.mp4' });
  });

  it('supports root optional catch-all wildcard (`/*path?`) alongside static routes', async () => {
    const rootApp = rpp()
      .get('/*path?', ({ params }) => ({ catchAll: params.path ?? '' }))
      .get('/health', () => ({ ok: true }));

    const addr = await rootApp.listen({ host: '127.0.0.1', port: 0 });
    try {
      const client = createClient<typeof rootApp>(addr.url);

      const health = await client.get('/health');
      expect(health.data).toEqual({ ok: true });

      const root = await client.get('/*path?');
      expect(root.data).toEqual({ catchAll: '' });

      const nested = await client.get('/*path?', { params: { path: 'a/b/c' } });
      expect(nested.data).toEqual({ catchAll: 'a/b/c' });
    } finally {
      await rootApp.close();
    }
  });
});
