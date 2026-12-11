import 'reflect-metadata';
import { Body, Controller, Get, Module, Param, Post, Query } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import { FastifyAdapter } from '@nestjs/platform-fastify';
import { ServerAdapter as HonoAdapter } from '@ailura/nestjs-hono-adapter';
import { nodeServer } from '@ailura/nestjs-hono-adapter/node-server';
import { RppAdapter, schemaPipe } from '../src/nestjs/index.js';
import { s } from '../src/schema/index.js';

const adapterName = process.argv[2]!;
const port = Number(process.argv[3] ?? 4400);

const CreateUser = s
  .object({
    name: s.string().min(1).max(100),
    email: s.email(),
    age: s.int().min(0).max(150),
    role: s.enum(['admin', 'user', 'guest']),
    tags: s.array(s.string().min(1)),
  })
  .compile();

const createUserPipe = schemaPipe(CreateUser);

@Controller()
class BenchController {
  @Get('/ping')
  ping() {
    return 'pong';
  }

  @Get('/users/:id')
  getUser(@Param('id') id: string, @Query('include') include?: string) {
    return {
      id,
      include,
      name: `User ${id}`,
    };
  }

  @Post('/users')
  createUser(@Body(createUserPipe) body: s.infer<typeof CreateUser>) {
    return {
      id: 1,
      name: body.name,
      email: body.email,
      age: body.age,
      role: body.role,
      tags: body.tags,
    };
  }
}

@Module({ controllers: [BenchController] })
class BenchModule {}

async function main() {
  let app;
  if (adapterName === 'rpp') {
    app = await NestFactory.create(BenchModule, new RppAdapter(), { logger: false });
  } else if (adapterName === 'fastify') {
    app = await NestFactory.create(
      BenchModule,
      new FastifyAdapter({ logger: false }) as any,
      { logger: false },
    );
  } else if (adapterName === 'hono') {
    app = await NestFactory.create(BenchModule, new HonoAdapter({ transport: nodeServer() }), {
      logger: false,
    });
  } else if (adapterName === 'express') {
    app = await NestFactory.create(BenchModule, { logger: false });
  } else {
    throw new Error(`Unknown NestJS adapter: ${adapterName}`);
  }

  await app.listen(port, '127.0.0.1');
  process.stdout.write('READY\n');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
