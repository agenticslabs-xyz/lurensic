// For scripts/workers-smoke.mjs only. Two separate Lurensic instances in one
// Worker share the LURENSIC_STORE KV binding, the way two copies of a Worker
// share it in production. The x-instance header picks the instance, and
// x-test-ip sets the visitor's address, because every request from the smoke
// test comes from the same machine.
import { Hono } from 'hono';
import { lurensic } from '@agenticslabs/lurensic-hono';

function instance() {
  const app = new Hono();
  app.use(lurensic({ clientIp: (request) => request.headers.get('x-test-ip') ?? undefined, destinations: [], logger: { warn() {} } }));
  app.get('/', (c) => c.html('<!doctype html><html><body>Home</body></html>'));
  app.notFound((c) => c.json({ error: 'not found' }, 404));
  return app;
}

const a = instance();
const b = instance();

export default {
  fetch(request, env, ctx) {
    return (request.headers.get('x-instance') === 'b' ? b : a).fetch(request, env, ctx);
  },
};
