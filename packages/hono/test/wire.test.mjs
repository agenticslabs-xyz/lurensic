// What a Hono app sends from a decoy, compared with what its own routes send.
// See the threat model in docs/DESIGN.md.
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { test } from 'node:test';
import { Hono } from 'hono';
import { lurensic } from '../dist/index.js';

const SECRET = 'hono-wire-secret-0123456789abcdef-0123456789';
const quiet = { warn() {}, info() {} };
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const VOLATILE = new Set(['date', 'content-length', 'etag']);

function buildApp(mw) {
  const app = new Hono();
  app.use(mw);
  // Headers the app adds to everything, after Lurensic.
  app.use(async (c, next) => {
    await next();
    c.header('Strict-Transport-Security', 'max-age=63072000');
    c.header('X-Request-Id', randomUUID());
    c.header('Vary', 'Origin');
  });
  app.get('/api/orders', async (c) => {
    await wait(40);
    return c.json({ orders: [{ id: 1 }] });
  });
  app.get('/api/account', async (c) => {
    await wait(25);
    return c.json({ error: 'unauthorized' }, 401);
  });
  app.get('/old-docs', (c) => c.redirect('/docs'));
  return app;
}

const from = (ip) => ({ remoteAddr: { hostname: ip, port: 40000 } });

async function call(app, path, ip, headers = {}) {
  const started = performance.now();
  const res = await app.request(path, { headers: { 'user-agent': 'curl/8.9', ...headers } }, from(ip));
  const body = await res.text();
  return { status: res.status, headers: Object.fromEntries(res.headers), body, ms: performance.now() - started };
}

const names = (h) => Object.keys(h).filter((k) => !VOLATILE.has(k)).sort();

async function setUp() {
  const mw = lurensic({ secret: SECRET, mode: 'protect', logger: quiet, destinations: [], decoys: { spec: true } });
  const app = buildApp(mw);
  for (let n = 0; n < 9; n++) {
    await call(app, '/api/orders', `198.51.100.${n + 1}`, { 'user-agent': 'Mozilla/5.0' });
    await call(app, '/api/account', `198.51.100.${n + 1}`, { 'user-agent': 'Mozilla/5.0' });
  }
  return { app, manifest: mw.lurensic.manifest() };
}

test('a decoy API answer carries the same headers as the app and takes as long as its refusals', async () => {
  const { app, manifest } = await setUp();
  const real = await call(app, '/api/account', '198.51.100.50', { 'user-agent': 'Mozilla/5.0' });
  const decoy = await call(app, manifest.decoys.routes[0], '203.0.113.9');
  assert.equal(decoy.status, 401);
  assert.deepEqual(names(decoy.headers), names(real.headers), 'header names differ');
  assert.equal(decoy.headers['content-type'], real.headers['content-type']);
  assert.notEqual(decoy.headers['x-request-id'], real.headers['x-request-id']);
  assert.ok(decoy.ms >= 20, `the decoy answered in ${decoy.ms.toFixed(1)} ms, the app takes 25`);
});

test('the decoy description redirects the way the app redirects', async () => {
  const { app, manifest } = await setUp();
  const own = await call(app, '/old-docs', '198.51.100.60');
  const decoy = await call(app, manifest.decoys.spec_aliases[0], '203.0.113.10');
  assert.equal(decoy.status, own.status);
  assert.equal(decoy.headers.location, manifest.decoys.spec_path);
  assert.equal(decoy.body, own.body);
  assert.equal(decoy.headers['content-type'], own.headers['content-type']);
  assert.deepEqual(names(decoy.headers), names(own.headers), 'header names differ');
});
