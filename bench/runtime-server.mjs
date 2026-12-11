import { rpp, s } from '../dist/index.js';

const CreateUser = s.object({
  name: s.string().min(1),
  email: s.email(),
  age: s.int().min(0),
  role: s.enum(['admin', 'user', 'guest']),
  tags: s.array(s.string()),
});

const port = Number(process.argv[2] ?? 4601);
const app = rpp()
  .get('/ping', () => 'pong')
  .post('/users', { body: CreateUser, status: 201 }, ({ body }) => ({ id: 1, ...body }));

await app.listen(port);
console.log('READY');
