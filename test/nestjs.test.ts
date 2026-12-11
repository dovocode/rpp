import 'reflect-metadata';
import {
  Body,
  Controller,
  Get,
  Header,
  Headers,
  HttpCode,
  MiddlewareConsumer,
  Module,
  NestMiddleware,
  NestModule,
  NotFoundException,
  Param,
  Post,
  Query,
  UseGuards,
  type CanActivate,
  type ExecutionContext,
  type INestApplication,
} from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import { afterEach, describe, expect, it } from 'vitest';
import { z } from 'zod';
import { RppAdapter, schemaPipe } from '../src/nestjs/index.js';
import { s } from '../src/schema/index.js';

const CreateUser = s.object({
  name: s.string().min(1).max(100),
  email: s.email(),
  age: s.int().min(0).max(150).optional(),
});

const ZodItem = z.object({
  title: z.string().min(2),
});

class ApiKeyGuard implements CanActivate {
  canActivate(context: ExecutionContext): boolean {
    const req = context.switchToHttp().getRequest();
    return req.headers['x-secret'] === 'open-sesame';
  }
}

class TagMiddleware implements NestMiddleware {
  use(_req: any, res: any, next: () => void) {
    res.setHeader('x-nest-mw', 'ok');
    next();
  }
}

@Controller()
class TestController {
  @Get('/ping')
  ping() {
    return 'pong';
  }

  @Get('/users/:id')
  @Header('x-controller', 'users')
  getUser(@Param('id') id: string, @Query('include') include?: string) {
    if (id === '0') {
      throw new NotFoundException('User not found');
    }
    return { id, include, name: `User ${id}` };
  }

  @Post('/users')
  createUser(@Body(schemaPipe(CreateUser)) body: s.infer<typeof CreateUser>) {
    return { id: 1, ...body };
  }

  @Post('/zod-items')
  @HttpCode(200)
  createZodItem(@Body(schemaPipe(ZodItem)) body: z.infer<typeof ZodItem>) {
    return { ok: true, ...body };
  }

  @Get('/protected')
  @UseGuards(ApiKeyGuard)
  protectedRoute(@Headers('x-secret') secret: string) {
    return { allowed: true, secret };
  }

  @Get('/async/:id')
  async asyncRoute(@Param('id') id: string) {
    await new Promise((r) => setTimeout(r, id === 'slow' ? 25 : 5));
    return { id };
  }
}

@Module({ controllers: [TestController] })
class TestModule implements NestModule {
  configure(consumer: MiddlewareConsumer) {
    consumer.apply(TagMiddleware).forRoutes('users');
  }
}

const apps: INestApplication[] = [];

afterEach(async () => {
  while (apps.length > 0) {
    const app = apps.pop()!;
    await app.close();
  }
});

describe('NestJS RppAdapter', () => {
  it('runs NestJS controllers, pipes, guards, middleware, exceptions, and async handlers over real HTTP', async () => {
    const app = await NestFactory.create(TestModule, new RppAdapter(), { logger: false });
    app.enableCors();
    apps.push(app);

    await app.listen(0, '127.0.0.1');
    const url = await app.getUrl();

    // Plaintext GET
    const ping = await fetch(`${url}/ping`);
    expect(ping.status).toBe(200);
    expect(await ping.text()).toBe('pong');

    // Params + Query + @Header + NestMiddleware
    const user = await fetch(`${url}/users/42?include=posts`);
    expect(user.status).toBe(200);
    expect(user.headers.get('x-controller')).toBe('users');
    expect(user.headers.get('x-nest-mw')).toBe('ok');
    expect(await user.json()).toEqual({ id: '42', include: 'posts', name: 'User 42' });

    // NestJS NotFoundException -> 404
    const missing = await fetch(`${url}/users/0`);
    expect(missing.status).toBe(404);
    expect(await missing.json()).toMatchObject({ statusCode: 404, message: 'User not found' });

    // POST default 201 + StandardSchemaPipe (rpp/schema)
    const created = await fetch(`${url}/users`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ name: 'Dominic', email: 'dom@example.com', age: 32 }),
    });
    expect(created.status).toBe(201);
    expect(await created.json()).toEqual({
      id: 1,
      name: 'Dominic',
      email: 'dom@example.com',
      age: 32,
    });

    // Invalid body -> 400 with issues
    const bad = await fetch(`${url}/users`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ name: '', email: 'nope', age: -1 }),
    });
    expect(bad.status).toBe(400);
    const badJson = (await bad.json()) as { statusCode: number; issues: unknown[] };
    expect(badJson.statusCode).toBe(400);
    expect(badJson.issues.length).toBe(3);

    // Malformed JSON -> 400
    const broken = await fetch(`${url}/users`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: '{"bad',
    });
    expect(broken.status).toBe(400);

    // Zod interop via StandardSchemaPipe + @HttpCode(200)
    const zodOk = await fetch(`${url}/zod-items`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ title: 'Nest + Rpp' }),
    });
    expect(zodOk.status).toBe(200);
    expect(await zodOk.json()).toEqual({ ok: true, title: 'Nest + Rpp' });

    // Guard rejection (403) and pass (200)
    const denied = await fetch(`${url}/protected`);
    expect(denied.status).toBe(403);
    const allowed = await fetch(`${url}/protected`, {
      headers: { 'x-secret': 'open-sesame' },
    });
    expect(allowed.status).toBe(200);
    expect(await allowed.json()).toEqual({ allowed: true, secret: 'open-sesame' });

    // Concurrent async isolation
    const [slow, fast] = await Promise.all([
      fetch(`${url}/async/slow`).then((r) => r.json()),
      fetch(`${url}/async/fast`).then((r) => r.json()),
    ]);
    expect(slow).toEqual({ id: 'slow' });
    expect(fast).toEqual({ id: 'fast' });

    // Unmatched route -> NestJS 404
    const nf = await fetch(`${url}/does-not-exist`);
    expect(nf.status).toBe(404);
  });
});
