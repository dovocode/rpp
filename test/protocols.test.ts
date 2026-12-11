import * as http2 from 'node:http2';
import * as https from 'node:https';
import * as net from 'node:net';
import { describe, expect, it } from 'vitest';
import { createJwt, fetchHttp3, rpp, s } from '../src/index.js';

function h2Request(
  client: http2.ClientHttp2Session,
  method: string,
  path: string,
  headers: Record<string, string> = {},
  body?: string,
): Promise<{ status: number; headers: http2.IncomingHttpHeaders; text: string }> {
  return new Promise((resolve, reject) => {
    const reqHeaders: http2.OutgoingHttpHeaders = {
      ':method': method,
      ':path': path,
      ...headers,
    };
    const req = client.request(reqHeaders);
    let status = 0;
    let resHeaders: http2.IncomingHttpHeaders = {};
    const chunks: Buffer[] = [];

    req.on('response', (hdrs) => {
      status = Number(hdrs[':status'] ?? 0);
      resHeaders = hdrs;
    });
    req.on('data', (chunk: Buffer) => chunks.push(chunk));
    req.on('end', () => {
      resolve({
        status,
        headers: resHeaders,
        text: Buffer.concat(chunks).toString('utf8'),
      });
    });
    req.on('error', reject);
    if (body !== undefined) {
      req.end(body);
    } else {
      req.end();
    }
  });
}

function https1Request(
  url: string,
  ca: string,
): Promise<{ status: number; headers: Record<string, string | string[] | undefined>; text: string }> {
  return new Promise((resolve, reject) => {
    const req = https.request(url, { ca, rejectUnauthorized: true }, (res) => {
      const chunks: Buffer[] = [];
      res.on('data', (c: Buffer) => chunks.push(c));
      res.on('end', () =>
        resolve({
          status: res.statusCode ?? 0,
          headers: res.headers,
          text: Buffer.concat(chunks).toString('utf8'),
        }),
      );
    });
    req.on('error', reject);
    req.end();
  });
}

describe('HTTP/1.1 pipelining, HTTP/2 (h2c + TLS h2), and HTTP/3 (QUIC)', () => {
  it('speaks both HTTP/2 cleartext (h2c) and HTTP/1.1 seamlessly on the same plain TCP port', async () => {
    const app = rpp({ http2: true })
      .helmet()
      .get('/ping', () => 'pong')
      .get('/orgs/:orgId/repos/:repoId', ({ params }) => params)
      .get('/files/*filepath', ({ params }) => ({ filepath: params.filepath }))
      .post(
        '/users',
        { body: s.object({ name: s.string().min(1), age: s.int().min(0) }), status: 201 },
        ({ body }) => ({ id: 1, ...body }),
      );

    const server = await app.listen(0);
    try {
      expect(server.tls).toBe(false);
      expect(server.http2).toBe(true);
      expect(server.http3).toBe(false);
      expect(server.protocols).toEqual(['http/1.1', 'h2c']);

      // 1. Multiplexed HTTP/2 cleartext (h2c) via node:http2
      const h2Client = http2.connect(server.url);
      try {
        const [rPing, rDyn, rWild, rPostOk, rPostBad] = await Promise.all([
          h2Request(h2Client, 'GET', '/ping'),
          h2Request(h2Client, 'GET', '/orgs/acme/repos/rpp'),
          h2Request(h2Client, 'GET', '/files/docs/http2/guide.md'),
          h2Request(
            h2Client,
            'POST',
            '/users',
            { 'content-type': 'application/json' },
            JSON.stringify({ name: 'Dominic', age: 32 }),
          ),
          h2Request(
            h2Client,
            'POST',
            '/users',
            { 'content-type': 'application/json' },
            JSON.stringify({ name: '', age: -5 }),
          ),
        ]);

        expect(rPing.status).toBe(200);
        expect(rPing.text).toBe('pong');
        expect(rPing.headers['x-content-type-options']).toBe('nosniff');
        expect(JSON.parse(rDyn.text)).toEqual({ orgId: 'acme', repoId: 'rpp' });
        expect(JSON.parse(rWild.text)).toEqual({ filepath: 'docs/http2/guide.md' });
        expect(rPostOk.status).toBe(201);
        expect(JSON.parse(rPostOk.text)).toEqual({ id: 1, name: 'Dominic', age: 32 });
        expect(rPostBad.status).toBe(400);
      } finally {
        h2Client.close();
      }

      // 2. Plain HTTP/1.1 on the exact same port
      const h1 = await fetch(`${server.url}/ping`, { headers: { connection: 'close' } });
      expect(h1.status).toBe(200);
      expect(await h1.text()).toBe('pong');
    } finally {
      await app.close();
    }
  });

  it('serves HTTP/1.1, HTTP/2 (TLS ALPN h2), and HTTP/3 (QUIC UDP) simultaneously on the same port', async () => {
    const secret = 'http2-http3-jwt-test-secret-32-bytes!';
    const auth = createJwt<{ sub: string; role: string }>(secret);

    const app = rpp({
      tls: { selfSigned: true },
      http2: true,
      http3: true,
    })
      .cors({ origin: '*' })
      .helmet()
      .jwt({ secret, exclude: ['/ping', '/orgs*', '/files*', '/users*'] })
      .get('/ping', () => 'pong')
      .get('/orgs/:orgId/repos/:repoId', ({ params }) => params)
      .get('/files/*filepath', ({ params }) => ({ filepath: params.filepath }))
      .post(
        '/users',
        { body: s.object({ name: s.string().min(1), email: s.email() }), status: 201 },
        ({ body }) => ({ id: 42, ...body }),
      )
      .get('/me', (c) => ({ sub: c.jwt?.sub, role: c.jwt?.role }));

    const server = await app.listen(0);
    try {
      expect(server.tls).toBe(true);
      expect(server.http2).toBe(true);
      expect(server.http3).toBe(true);
      expect(server.url).toBe(`https://127.0.0.1:${server.port}`);
      expect(server.protocols).toEqual(['http/1.1', 'h2', 'h3']);
      expect(server.certPem).toContain('BEGIN CERTIFICATE');
      const ca = server.certPem!;
      const token = auth.sign({ sub: 'u_99', role: 'admin' }, { expiresIn: 300 });

      // 1. HTTPS + HTTP/1.1 (with Alt-Svc advertising HTTP/3)
      const h1 = await https1Request(`${server.url}/ping`, ca);
      expect(h1.status).toBe(200);
      expect(h1.text).toBe('pong');
      expect(h1.headers['alt-svc']).toBe(`h3=":${server.port}"; ma=86400`);

      // 2. HTTPS + HTTP/2 over TLS ALPN h2 (multiplexed concurrent streams)
      const h2Client = http2.connect(server.url, { ca, rejectUnauthorized: true });
      try {
        const [rPing, rDyn, rPost, rMe401, rMe200] = await Promise.all([
          h2Request(h2Client, 'GET', '/ping'),
          h2Request(h2Client, 'GET', '/orgs/dovocode/repos/rpp'),
          h2Request(
            h2Client,
            'POST',
            '/users',
            { 'content-type': 'application/json' },
            JSON.stringify({ name: 'Ada', email: 'ada@example.com' }),
          ),
          h2Request(h2Client, 'GET', '/me'),
          h2Request(h2Client, 'GET', '/me', { authorization: `Bearer ${token}` }),
        ]);

        expect(rPing.status).toBe(200);
        expect(rPing.text).toBe('pong');
        expect(rPing.headers['alt-svc']).toBe(`h3=":${server.port}"; ma=86400`);
        expect(JSON.parse(rDyn.text)).toEqual({ orgId: 'dovocode', repoId: 'rpp' });
        expect(rPost.status).toBe(201);
        expect(JSON.parse(rPost.text)).toEqual({ id: 42, name: 'Ada', email: 'ada@example.com' });
        expect(rMe401.status).toBe(401);
        expect(rMe200.status).toBe(200);
        expect(JSON.parse(rMe200.text)).toEqual({ sub: 'u_99', role: 'admin' });
      } finally {
        h2Client.close();
      }

      // 3. Real HTTP/3 (QUIC over UDP) with verified TLS certificate
      const h3Ping = await fetchHttp3(`${server.url}/ping`, { ca });
      expect(h3Ping.status).toBe(200);
      expect(h3Ping.text()).toBe('pong');
      expect(h3Ping.headers['x-content-type-options']).toBe('nosniff');

      const h3Dyn = await fetchHttp3(`${server.url}/orgs/dovocode/repos/rpp`, { ca });
      expect(h3Dyn.status).toBe(200);
      expect(h3Dyn.json()).toEqual({ orgId: 'dovocode', repoId: 'rpp' });

      const h3Wild = await fetchHttp3(`${server.url}/files/assets/logo.svg`, { ca });
      expect(h3Wild.status).toBe(200);
      expect(h3Wild.json()).toEqual({ filepath: 'assets/logo.svg' });

      const h3PostOk = await fetchHttp3(`${server.url}/users`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ name: 'Grace', email: 'grace@example.com' }),
        ca,
      });
      expect(h3PostOk.status).toBe(201);
      expect(h3PostOk.json()).toEqual({ id: 42, name: 'Grace', email: 'grace@example.com' });

      const h3PostBad = await fetchHttp3(`${server.url}/users`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ name: '', email: 'bad' }),
        ca,
      });
      expect(h3PostBad.status).toBe(400);

      const h3Me401 = await fetchHttp3(`${server.url}/me`, { ca });
      expect(h3Me401.status).toBe(401);

      const h3Me200 = await fetchHttp3(`${server.url}/me`, {
        headers: { authorization: `Bearer ${token}` },
        ca,
      });
      expect(h3Me200.status).toBe(200);
      expect(h3Me200.json()).toEqual({ sub: 'u_99', role: 'admin' });
    } finally {
      await app.close();
    }
  });

  it('handles multi-packet large bodies, query strings, and custom headers over HTTP/2 and HTTP/3', async () => {
    const app = rpp({
      tls: { selfSigned: true },
      http2: true,
      http3: true,
    }).post('/echo', (c) => ({
      tag: c.query.tag,
      custom: c.headers['x-trace-id'],
      len: typeof c.body === 'string' ? c.body.length : JSON.stringify(c.body).length,
    }));

    const server = await app.listen(0);
    try {
      const ca = server.certPem!;
      const bigPayload = JSON.stringify({ data: 'x'.repeat(20_000) });

      // HTTP/2 large multi-frame POST
      const h2Client = http2.connect(server.url, { ca, rejectUnauthorized: true });
      try {
        const res = await h2Request(
          h2Client,
          'POST',
          '/echo?tag=h2big',
          { 'content-type': 'application/json', 'x-trace-id': 'trace-h2-99' },
          bigPayload,
        );
        expect(res.status).toBe(200);
        expect(JSON.parse(res.text)).toEqual({
          tag: 'h2big',
          custom: 'trace-h2-99',
          len: bigPayload.length,
        });
      } finally {
        h2Client.close();
      }

      // HTTP/3 large multi-packet POST
      const h3Res = await fetchHttp3(`${server.url}/echo?tag=h3big`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'x-trace-id': 'trace-h3-99' },
        body: bigPayload,
        ca,
      });
      expect(h3Res.status).toBe(200);
      expect(h3Res.json()).toEqual({
        tag: 'h3big',
        custom: 'trace-h3-99',
        len: bigPayload.length,
      });
    } finally {
      await app.close();
    }
  });

  it('batches pipelined HTTP/1.1 requests while preserving strict FIFO response order', async () => {
    const app = rpp().get('/item/:n', ({ params }) => `item-${params.n}`);
    const server = await app.listen(0);
    try {
      const count = 16;
      const rawResponses = await new Promise<string>((resolve, reject) => {
        const sock = net.connect(server.port, server.host, () => {
          let payload = '';
          for (let i = 0; i < count; i++) {
            const connHdr = i === count - 1 ? 'close' : 'keep-alive';
            payload += `GET /item/${i} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: ${connHdr}\r\n\r\n`;
          }
          sock.write(payload);
        });
        const chunks: Buffer[] = [];
        sock.on('data', (c: Buffer) => chunks.push(c));
        sock.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
        sock.on('error', reject);
      });

      const bodies = rawResponses
        .split('HTTP/1.1 200 OK\r\n')
        .slice(1)
        .map((part) => part.split('\r\n\r\n')[1]);

      expect(bodies).toEqual(Array.from({ length: count }, (_, i) => `item-${i}`));
    } finally {
      await app.close();
    }
  });

  it('rejects HTTP/3 without TLS with a clear error message', async () => {
    const app = rpp({ http3: true }).get('/ping', () => 'pong');
    await expect(app.listen(0)).rejects.toThrow(/HTTP\/3.*requires TLS/i);
  });
});
