import 'reflect-metadata';
import { Body, Controller, Module, Post, type INestApplication } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import { afterEach, describe, expect, it } from 'vitest';
import { createClient, parseToml, rpp, s, type Rpp } from '../src/index.js';
import { RppAdapter, schemaPipe } from '../src/nestjs/index.js';

const activeServers: Rpp<any>[] = [];
const activeNestApps: INestApplication[] = [];

afterEach(async () => {
  while (activeServers.length > 0) {
    await activeServers.pop()!.close();
  }
  while (activeNestApps.length > 0) {
    await activeNestApps.pop()!.close();
  }
});

describe('TOML, JSON, FormData, Binary, and Headers support', () => {
  it('parses and validates TOML, JSON, URL-encoded form, multipart FormData, and binary in rpp', async () => {
    const ConfigSchema = s.object({
      title: s.string().min(1),
      server: s.object({
        port: s.int().min(1).max(65535),
        enabled: s.boolean(),
      }),
    });

    const FormSchema = s.object({
      username: s.string().min(2),
      age: s.coerce.int().min(0),
    });

    const UploadSchema = s.object({
      note: s.string().min(1),
      avatar: s.file().maxSize(1024).mime(['image/png', 'application/octet-stream']),
    });

    const BinarySchema = s.binary().minBytes(4).maxBytes(1024);

    const app = rpp()
      // Same schema works seamlessly with BOTH JSON and TOML!
      .post('/config', { body: ConfigSchema }, (c) =>
        c.toml({ ok: true, title: c.body.title, port: c.body.server.port }, {
          status: 201,
          headers: { 'x-format': 'toml' },
        }),
      )
      // URL-encoded form request & response
      .post('/login', { body: FormSchema }, (c) =>
        c.form({ user: c.body.username, age: c.body.age }),
      )
      // Multipart FormData upload with binary file validation
      .post('/upload', { body: UploadSchema }, ({ body }) => ({
        note: body.note,
        filename: body.avatar.filename,
        contentType: body.avatar.contentType,
        size: body.avatar.size,
        firstBytes: Array.from(body.avatar.data.slice(0, 4)),
      }))
      // Direct Web FormData response
      .get('/export-form', () => {
        const fd = new FormData();
        fd.append('label', 'report');
        fd.append('file', new File([new Uint8Array([0xde, 0xad, 0xbe, 0xef])], 'data.bin', { type: 'application/octet-stream' }));
        return fd;
      })
      // Raw binary upload & binary response (non-UTF8 bytes preserved!)
      .post('/binary', { body: BinarySchema }, (c) =>
        c.binary(c.body, 'application/octet-stream', {
          status: 200,
          headers: { 'x-bytes': String(c.body.byteLength) },
        }),
      )
      // Direct Uint8Array return
      .get('/raw-bin', () => new Uint8Array([0xff, 0x00, 0xfe, 0x80, 0x01]))
      // Rich headers: case-insensitive reqHeader, multi-value Set-Cookie, custom content-type
      .get('/headers-demo', (c) =>
        c
          .setHeaders({
            'x-trace-id': c.reqHeader('X-Trace-Id') ?? 'none',
            'set-cookie': ['a=1; Path=/', 'b=2; Path=/; HttpOnly'],
            'content-type': 'application/vnd.rpp+json',
          })
          .json({ auth: c.reqHeader('Authorization') ?? null }),
      );

    activeServers.push(app);
    const addr = await app.listen(0);
    const client = createClient<typeof app>(addr.url);

    // 1. TOML request -> TOML response (via raw fetch AND via typed client!)
    const tomlRes = await fetch(`${addr.url}/config`, {
      method: 'POST',
      headers: { 'content-type': 'application/toml' },
      body: `title = "rpp"\n[server]\nport = 8080\nenabled = true\n`,
    });
    expect(tomlRes.status).toBe(201);
    expect(tomlRes.headers.get('content-type')).toContain('application/toml');
    expect(tomlRes.headers.get('x-format')).toBe('toml');
    expect(parseToml(await tomlRes.text())).toEqual({ ok: true, title: 'rpp', port: 8080 });

    // Typed client sending TOML & auto-parsing TOML response
    const clientToml = await client.post('/config', {
      format: 'toml',
      body: { title: 'client-toml', server: { port: 3000, enabled: false } },
    });
    expect(clientToml.status).toBe(201);
    expect(clientToml.data).toEqual({ ok: true, title: 'client-toml', port: 3000 });

    // Invalid TOML -> 400
    const badToml = await fetch(`${addr.url}/config`, {
      method: 'POST',
      headers: { 'content-type': 'application/toml' },
      body: 'title = [unclosed',
    });
    expect(badToml.status).toBe(400);

    // Same /config route with JSON still works natively in Rust!
    const jsonCfg = await client.post('/config', {
      body: { title: 'json-mode', server: { port: 443, enabled: true } },
    });
    expect(jsonCfg.status).toBe(201);
    expect(jsonCfg.data).toEqual({ ok: true, title: 'json-mode', port: 443 });

    // 2. URL-encoded form
    const formRes = await client.post('/login', {
      format: 'form',
      body: { username: 'dominic', age: '32' },
    });
    expect(formRes.status).toBe(200);
    expect(formRes.headers.get('content-type')).toContain('application/x-www-form-urlencoded');
    expect(formRes.data).toEqual({ user: 'dominic', age: '32' });

    // 3. Multipart FormData upload with raw non-UTF8 PNG header bytes
    const pngBytes = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0xff, 0x00]);
    const fd = new FormData();
    fd.append('note', 'profile pic');
    fd.append('avatar', new File([pngBytes], 'pic.png', { type: 'image/png' }));

    const uploadRes = await fetch(`${addr.url}/upload`, { method: 'POST', body: fd });
    expect(uploadRes.status).toBe(200);
    expect(await uploadRes.json()).toEqual({
      note: 'profile pic',
      filename: 'pic.png',
      contentType: 'image/png',
      size: pngBytes.byteLength,
      firstBytes: [0x89, 0x50, 0x4e, 0x47],
    });

    // Multipart upload rejected by s.file().mime() -> 400
    const badFd = new FormData();
    badFd.append('note', 'bad mime');
    badFd.append('avatar', new File(['hello'], 'doc.txt', { type: 'text/plain' }));
    const badUpload = await fetch(`${addr.url}/upload`, { method: 'POST', body: badFd });
    expect(badUpload.status).toBe(400);

    // 4. Multipart FormData response from server
    const exported = await client.get('/export-form');
    expect(exported.status).toBe(200);
    expect(exported.headers.get('content-type')).toContain('multipart/form-data');
    const expData = exported.data as any;
    expect(expData.label).toBe('report');
    expect(expData.file.filename).toBe('data.bin');
    expect(Array.from(expData.file.data)).toEqual([0xde, 0xad, 0xbe, 0xef]);

    // 5. Raw binary upload & download (exact non-UTF8 byte round-trip!)
    const rawPayload = new Uint8Array([0x00, 0xff, 0xfe, 0x80, 0x7f, 0x01, 0x02, 0xc3, 0x28]);
    const binRes = await client.post('/binary', { body: rawPayload });
    expect(binRes.status).toBe(200);
    expect(binRes.headers.get('x-bytes')).toBe(String(rawPayload.byteLength));
    expect(Array.from(binRes.data as Uint8Array)).toEqual(Array.from(rawPayload));

    // Binary too short -> 400
    const tinyBin = await fetch(`${addr.url}/binary`, {
      method: 'POST',
      headers: { 'content-type': 'application/octet-stream' },
      body: new Uint8Array([1, 2]),
    });
    expect(tinyBin.status).toBe(400);

    // Direct Uint8Array return
    const rawBin = await client.get('/raw-bin');
    expect(rawBin.status).toBe(200);
    expect(rawBin.headers.get('content-type')).toContain('application/octet-stream');
    expect(Array.from(rawBin.data)).toEqual([0xff, 0x00, 0xfe, 0x80, 0x01]);

    // 6. Rich headers (case-insensitive reqHeader, multi-value Set-Cookie, custom Content-Type)
    const hdrRes = await fetch(`${addr.url}/headers-demo`, {
      headers: { 'X-Trace-Id': 'tr_123', Authorization: 'Bearer tok' },
    });
    expect(hdrRes.status).toBe(200);
    expect(hdrRes.headers.get('x-trace-id')).toBe('tr_123');
    expect(hdrRes.headers.get('content-type')).toBe('application/vnd.rpp+json');
    expect(hdrRes.headers.getSetCookie()).toEqual(['a=1; Path=/', 'b=2; Path=/; HttpOnly']);
    expect(await hdrRes.json()).toEqual({ auth: 'Bearer tok' });
  });

  it('supports TOML, multipart FormData, and binary in NestJS RppAdapter', async () => {
    const TomlBody = s.object({ name: s.string(), count: s.int() });
    const UploadBody = s.object({
      tag: s.string(),
      doc: s.file().mime('application/pdf'),
    });

    @Controller()
    class FormatsController {
      @Post('/toml')
      handleToml(@Body(schemaPipe(TomlBody)) body: s.infer<typeof TomlBody>) {
        return { parsed: 'toml', ...body };
      }

      @Post('/upload')
      handleUpload(@Body(schemaPipe(UploadBody)) body: s.infer<typeof UploadBody>) {
        return { tag: body.tag, filename: body.doc.filename, size: body.doc.size };
      }

      @Post('/bin')
      handleBin(@Body(schemaPipe(s.binary().minBytes(2))) body: Uint8Array) {
        return body;
      }
    }

    @Module({ controllers: [FormatsController] })
    class FormatsModule {}

    const app = await NestFactory.create(FormatsModule, new RppAdapter(), { logger: false });
    activeNestApps.push(app);
    await app.listen(0, '127.0.0.1');
    const url = await app.getUrl();

    const tRes = await fetch(`${url}/toml`, {
      method: 'POST',
      headers: { 'content-type': 'application/toml' },
      body: 'name = "nest"\ncount = 7\n',
    });
    expect(tRes.status).toBe(201);
    expect(await tRes.json()).toEqual({ parsed: 'toml', name: 'nest', count: 7 });

    const fd = new FormData();
    fd.append('tag', 'invoice');
    fd.append('doc', new File([new Uint8Array([0x25, 0x50, 0x44, 0x46])], 'inv.pdf', { type: 'application/pdf' }));
    const uRes = await fetch(`${url}/upload`, { method: 'POST', body: fd });
    expect(uRes.status).toBe(201);
    expect(await uRes.json()).toEqual({ tag: 'invoice', filename: 'inv.pdf', size: 4 });

    const bytes = new Uint8Array([0xde, 0xad, 0xbe, 0xef]);
    const bRes = await fetch(`${url}/bin`, {
      method: 'POST',
      headers: { 'content-type': 'application/octet-stream' },
      body: bytes,
    });
    expect(bRes.status).toBe(201);
    expect(Array.from(new Uint8Array(await bRes.arrayBuffer()))).toEqual([0xde, 0xad, 0xbe, 0xef]);
  });
});
