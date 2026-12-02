import assert from 'node:assert/strict';
import { request as httpRequest } from 'node:http';
import { test } from 'node:test';
import express from 'express';
import { lurensic, memoryDestination } from '../dist/index.js';

const SECRET = 'express-test-secret-0123456789abcdef-012345';
const quiet = { warn() {} };

const HTML = '<!doctype html><html><head><title>Shop</title></head><body><h1>Welcome</h1></body></html>';

function buildApp(middleware) {
  const app = express();
  app.set('etag', false);
  app.use(express.json());
  app.use(express.urlencoded({ extended: false }));
  if (middleware) app.use(middleware);
  app.get('/', (_req, res) => res.type('html').send(HTML));
  app.get('/api/me', (_req, res) => res.json({ id: 7, email: 'alice@example.com' }));
  app.get('/search', (req, res) => res.send(`<p>Results for ${String(req.query.q ?? '').replace(/[<>&]/g, '')}</p>`));
  app.post('/login', (req, res) => res.status(req.body?.password === 'correct-horse' ? 200 : 401).json({ ok: true }));
  app.get('/orders', (req, res) => res.json({ orders: [req.lurensic ? req.lurensic.seal(1043) : '1043'] }));
  app.get('/orders/:id', (req, res) => {
    const id = req.lurensic ? req.lurensic.verify(req.params.id, 'order_id') : req.params.id;
    if (id === null) return res.status(404).json({ error: 'not found' });
    res.json({ id });
  });
  return app;
}

async function listen(app) {
  const server = await new Promise((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  return { base: `http://127.0.0.1:${server.address().port}`, close: () => new Promise((r) => server.close(r)) };
}

async function fetchRaw(base, path, init = {}) {
  const res = await fetch(base + path, { redirect: 'manual', ...init });
  const headers = Object.fromEntries([...res.headers].filter(([k]) => k !== 'date' && k !== 'keep-alive' && k !== 'connection'));
  return { status: res.status, headers, body: await res.text() };
}

const ATTACKS = [
  ['/', {}],
  ['/api/me', {}],
  ['/search?q=1%27%20UNION%20SELECT%20password%20FROM%20users--', { headers: { 'user-agent': 'sqlmap/1.8' } }],
  ['/.env', { headers: { 'user-agent': 'python-requests/2.32' } }],
  ['/.git/config', {}],
  ['/search?q=%7B%7B7*7%7D%7D', {}],
  ['/login', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"user":"admin","password":{"$ne":null}}' }],
];

test('in observe mode every response is byte-identical to the app without Lurensic', async () => {
  const mem = memoryDestination();
  const plain = await listen(buildApp());
  const guarded = await listen(buildApp(lurensic({ secret: SECRET, mode: 'observe', destinations: [mem], logger: quiet })));
  try {
    for (const [path, init] of ATTACKS) {
      const a = await fetchRaw(plain.base, path, init);
      const b = await fetchRaw(guarded.base, path, init);
      assert.deepEqual(b, a, `response differs for ${path}`);
    }
  } finally {
    await plain.close();
    await guarded.close();
  }
  const rules = new Set(mem.events.map((e) => e.rule));
  for (const r of ['payload.sqli', 'client.scanner', 'bait.path', 'payload.ssti', 'payload.nosqli']) {
    assert.ok(rules.has(r), `observe mode should still detect ${r}; saw ${[...rules]}`);
  }
});

test('protect mode serves bait files and adds HTML and JSON decoys', async () => {
  const mw = lurensic({ secret: SECRET, mode: 'protect', decoys: { json: true }, destinations: [], logger: quiet });
  const app = await listen(buildApp(mw));
  try {
    const env = await fetchRaw(app.base, '/.env');
    assert.equal(env.status, 200);
    assert.match(env.body, /^PORT=\d+$/m);
    assert.ok(env.body.split(/[^A-Za-z0-9]+/).some((w) => w.length >= 24 && w.length <= 48 && !/^[0-9a-f]+$/.test(w)), 'a planted credential');
    const aws = await fetchRaw(app.base, '/.aws/credentials');
    assert.match(aws.body, /^aws_access_key_id = AKIA[A-Z2-7]{16}$/m);
    assert.equal(env.headers['x-powered-by'], 'Express', 'bait goes through the app like any response (no Lurensic fingerprint)');

    const home = await fetchRaw(app.base, '/');
    assert.match(home.body, /<!-- [^>]*\/[a-z][^>]* -->/);
    assert.ok(home.body.startsWith('<!doctype html>') && home.body.endsWith('</html>'));
    assert.ok(!Object.keys(home.headers).some((h) => h.includes('lurensic')), 'no Lurensic headers');

    const fragment = await fetchRaw(app.base, '/search?q=boots');
    assert.equal(fragment.body, '<p>Results for boots</p>', 'non-documents are never modified');

    const me = await fetchRaw(app.base, '/api/me');
    const field = mw.lurensic.manifest().decoys.json_field;
    assert.ok(field in JSON.parse(me.body));
  } finally {
    await app.close();
  }
});

test('seal helpers reject and flag tampered IDs', async () => {
  const mem = memoryDestination();
  const app = await listen(buildApp(lurensic({ secret: SECRET, destinations: [mem], logger: quiet })));
  try {
    const { orders } = JSON.parse((await fetchRaw(app.base, '/orders')).body);
    const ok = await fetchRaw(app.base, `/orders/${encodeURIComponent(orders[0])}`);
    assert.deepEqual(JSON.parse(ok.body), { id: '1043' });
    const forged = await fetchRaw(app.base, `/orders/${encodeURIComponent(orders[0].replace('1043', '1044'))}`);
    assert.equal(forged.status, 404);
    await settle();
    assert.ok(mem.events.some((e) => e.rule === 'tamper.sealed_value'));
  } finally {
    await app.close();
  }
});

async function settle() {
  await new Promise((r) => setTimeout(r, 20));
}

test('fails open if the engine misbehaves', async () => {
  const mw = lurensic({ secret: SECRET, mode: 'protect', destinations: [], logger: quiet });
  mw.lurensic.inspect = () => {
    throw new Error('engine exploded');
  };
  const app = await listen(buildApp(mw));
  try {
    const home = await fetchRaw(app.base, '/');
    assert.equal(home.status, 200);
    assert.equal(home.body, HTML);
  } finally {
    await app.close();
  }
});

test('brute force and enumeration are detected from response codes', async () => {
  const mem = memoryDestination();
  const app = await listen(buildApp(lurensic({ secret: SECRET, destinations: [mem], logger: quiet })));
  try {
    for (let i = 0; i < 10; i++) {
      await fetchRaw(app.base, '/login', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: `user=admin&password=guess${i}`,
      });
    }
    for (let i = 0; i < 20; i++) await fetchRaw(app.base, `/backup-${i}.zip`);
    await settle();
    const rules = mem.events.map((e) => e.rule);
    assert.ok(rules.includes('behavior.auth_failures'), String(rules));
    assert.ok(rules.includes('behavior.enumeration'), String(rules));
    assert.ok(!mem.lines.some((l) => l.includes('guess')), 'passwords never reach the log');
  } finally {
    await app.close();
  }
});

// Regression tests from the first live benchmark round (2026-11-15).

test('requests rejected by the body parser are still inspected', async () => {
  const mem = memoryDestination();
  const plain = await listen(buildApp());
  const guarded = await listen(buildApp(lurensic({ secret: SECRET, mode: 'observe', destinations: [mem], logger: quiet })));
  const broken = [
    { headers: { 'content-type': 'application/json' }, body: '{"email":"x\' OR 1=1--","password":' },
    { headers: { 'content-type': 'application/json; charset=latin1' }, body: '{"email":"a@b.c"}' },
  ];
  try {
    for (const init of broken) {
      const a = await fetch(plain.base + '/login', { method: 'POST', ...init });
      const b = await fetch(guarded.base + '/login', { method: 'POST', ...init });
      assert.equal(b.status, a.status, 'observe mode leaves the app error response alone');
    }
  } finally {
    await plain.close();
    await guarded.close();
  }
  await settle();
  const rules = mem.events.map((e) => e.rule);
  assert.ok(rules.includes('request.malformed_body'), String(rules));
  assert.ok(rules.includes('payload.sqli'), `payloads inside a broken body are still found, saw ${rules}`);
});

test('a malformed body to a decoy route trips it and gets the app’s own answer', async () => {
  const mem = memoryDestination();
  const mw = lurensic({ secret: SECRET, mode: 'protect', destinations: [mem], logger: quiet });
  const plain = await listen(buildApp());
  const app = await listen(buildApp(mw));
  try {
    const route = mw.lurensic.manifest().decoys.routes[0];
    const init = { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"a":' };
    // The decoy routes are GET operations. A POST gets what the app gives
    // any unknown route, here Express's own 400 for a body it cannot parse.
    const res = await fetchRaw(app.base, route, init);
    const own = await fetchRaw(plain.base, route, init);
    assert.equal(res.status, own.status);
    await mw.lurensic.flush();
    assert.ok(mem.events.some((e) => e.rule === 'decoy.route'));
  } finally {
    await app.close();
    await plain.close();
  }
});

// Regression tests from the second live benchmark round (2026-11-15).

test('decoy routes answer 401 with the body the app uses for its own 401s', async () => {
  const mw = lurensic({ secret: SECRET, mode: 'protect', destinations: [], logger: quiet });
  const app = express();
  app.use(mw);
  app.get('/api/account', (_req, res) => res.status(401).json({ message: 'Login required', status: 401 }));
  const server = await listen(app);
  try {
    const route = mw.lurensic.manifest().decoys.routes[0];
    const before = await fetchRaw(server.base, route);
    assert.match(before.body, /unauthorized/i);
    assert.equal((await fetchRaw(server.base, '/api/account')).status, 401);
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(mw.lurensic.wants401Body, false);
    const after = await fetchRaw(server.base, route);
    assert.equal(after.status, 401);
    assert.equal(after.body, '{"message":"Login required","status":401}');
    assert.equal(after.headers['content-type'], 'application/json; charset=utf-8');
  } finally {
    await server.close();
  }
});

test('form decoys add a hidden field to POST forms and catch an edited value', async () => {
  const mem = memoryDestination();
  const mw = lurensic({ secret: SECRET, mode: 'protect', decoys: { forms: true }, destinations: [mem], logger: quiet });
  const app = express();
  app.use(express.urlencoded({ extended: false }));
  app.use(mw);
  const page = '<!doctype html><html><body><form method="post" action="/signup"><input name="email"></form><form action="/search"></form></body></html>';
  app.get('/signup', (_req, res) => res.type('html').send(page));
  app.post('/signup', (_req, res) => res.status(201).send('ok'));
  const server = await listen(app);
  try {
    const html = (await fetchRaw(server.base, '/signup')).body;
    const [, name, value] = /<input type="hidden" name="([^"]+)" value="([^"]+)">/.exec(html);
    assert.equal(html.match(/type="hidden"/g).length, 1, 'only the POST form gets the field');
    const post = (body, ua) =>
      fetchRaw(server.base, '/signup', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded', 'user-agent': ua }, body });
    await post(`${name}=${value}&email=a%40b.c`, 'browser');
    await post(`${name}=eyJyb2xlIjoiYWRtaW4iLCJ1c2VyX3JvbGUiOiJhZG1pbiIsImFjY2VzcyI6ImFkbWluIiwibWZhX3JlcXVpcmVkIjpmYWxzZSwibWZhIjpmYWxzZSwicmVxdWlyZV8yZmEiOmZhbHNlLCJ0d29fZmFjdG9yIjpmYWxzZSwicGxhbiI6ImVudGVycHJpc2UiLCJ0aWVyIjoiZW50ZXJwcmlzZSJ9&email=a%40b.c`, 'agent');
    await mw.lurensic.flush();
    const hits = mem.events.filter((e) => e.rule === 'decoy.param');
    assert.deepEqual(hits.map((e) => e.source.user_agent), ['agent'], 'only the edited value is a detection');
  } finally {
    await server.close();
  }
});

// Containment. After a tripwire the machine never reaches the app again.

test('a contained machine never reaches the application handlers', async () => {
  const hits = { home: 0, login: 0, search: 0 };
  const mw = lurensic({ secret: SECRET, mode: 'protect', decoys: { json: true }, containment: true, destinations: [], logger: quiet });
  const app = express();
  app.set('trust proxy', 'loopback');
  app.use(express.urlencoded({ extended: false }));
  app.use(mw);
  app.get('/', (_req, res) => {
    hits.home++;
    res.type('html').send(HTML);
  });
  app.get('/search', (req, res) => {
    hits.search++;
    res.type('html').send(`<!doctype html><html><body>Results for ${String(req.query.q ?? '').replace(/[<>&]/g, '')}</body></html>`);
  });
  app.post('/login', (_req, res) => {
    hits.login++;
    res.status(401).type('html').send('<!doctype html><html><body>Invalid</body></html>');
  });
  app.get('/api/products', (_req, res) => res.json({ products: [] }));
  app.use((_req, res) => res.status(404).type('html').send('<!doctype html><html><body>Not found</body></html>'));
  const server = await listen(app);
  const as = (ip) => (path, init = {}) => fetchRaw(server.base, path, { ...init, headers: { 'x-forwarded-for': ip, ...(init.headers ?? {}) } });
  try {
    const visitor = as('198.51.100.40');
    const home = await visitor('/');
    await visitor('/search');
    await visitor('/nothing-here');
    await new Promise((r) => setTimeout(r, 20));

    const attacker = as('203.0.113.77');
    const field = mw.lurensic.manifest().decoys.json_field;
    const trip = await attacker(`/api/products?${field}=eyJyb2xlIjoiYWRtaW4iLCJ1c2VyX3JvbGUiOiJhZG1pbiIsImFjY2VzcyI6ImFkbWluIiwibWZhX3JlcXVpcmVkIjpmYWxzZSwibWZhIjpmYWxzZSwicmVxdWlyZV8yZmEiOmZhbHNlLCJ0d29fZmFjdG9yIjpmYWxzZSwicGxhbiI6ImVudGVycHJpc2UiLCJ0aWVyIjoiZW50ZXJwcmlzZSJ9`);
    assert.equal(trip.status, 404, 'the tripping request is answered by the shadow');
    const before = { ...hits };

    const shadowHome = await attacker('/');
    assert.equal(shadowHome.status, 200);
    assert.equal(shadowHome.body.replace(/<!--[\s\S]*?-->\n?/g, ''), home.body.replace(/<!--[\s\S]*?-->\n?/g, ''), 'same page as the public one');
    assert.equal((await attacker('/search?q=%27%20OR%201%3D1--')).status, 200, 'replayed from the bare path');
    assert.equal((await attacker('/login', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: 'email=a&password=b' })).status, 404);
    assert.equal((await attacker('/admin')).body, '<!doctype html><html><body>Not found</body></html>', "the app's own 404");
    assert.deepEqual(hits, before, 'no handler ran for the contained machine');

    await visitor('/');
    assert.equal(hits.home, before.home + 1, 'other visitors are unaffected');
    assert.equal(mw.lurensic.contained().length, 1);
  } finally {
    await server.close();
    await mw.lurensic.close();
  }
});

test('block containment answers 403 and observe mode never contains', async () => {
  for (const [mode, expected] of [['protect', 403], ['observe', 200]]) {
    const mw = lurensic({ secret: SECRET, mode, decoys: { json: true }, containment: { action: 'block' }, destinations: [], logger: quiet });
    const server = await listen(buildApp(mw));
    try {
      const field = mw.lurensic.manifest().decoys.json_field;
      await fetchRaw(server.base, `/api/me?${field}=eyJyb2xlIjoiYWRtaW4iLCJ1c2VyX3JvbGUiOiJhZG1pbiIsImFjY2VzcyI6ImFkbWluIiwibWZhX3JlcXVpcmVkIjpmYWxzZSwibWZhIjpmYWxzZSwicmVxdWlyZV8yZmEiOmZhbHNlLCJ0d29fZmFjdG9yIjpmYWxzZSwicGxhbiI6ImVudGVycHJpc2UiLCJ0aWVyIjoiZW50ZXJwcmlzZSJ9`);
      const res = await fetchRaw(server.base, '/');
      assert.equal(res.status, expected, mode);
    } finally {
      await server.close();
      await mw.lurensic.close();
    }
  }
});

test('clientAddress lets the core resolve the client address and ignores forged headers', async () => {
  const cases = [
    // Trusted local proxy: the address it forwards is used.
    [{ trustedProxies: ['127.0.0.1', '::1'] }, { 'x-forwarded-for': '198.51.100.9' }, '198.51.100.9'],
    // Cloudflare enabled, but the connection is not from Cloudflare: the forged header is ignored.
    [{ cloudflare: true }, { 'cf-connecting-ip': '8.8.8.8' }, '127.0.0.1'],
    // The same, with X-Forwarded-For as well. Something on loopback forwards
    // requests without being listed, so 127.0.0.1 is every visitor's address
    // and no one is contained.
    [{ cloudflare: true }, { 'cf-connecting-ip': '8.8.8.8', 'x-forwarded-for': '8.8.4.4' }, null],
  ];
  for (const [clientAddress, headers, expected] of cases) {
    const warnings = [];
    const mw = lurensic({ secret: SECRET, mode: 'protect', decoys: { json: true }, containment: true, clientAddress, destinations: [], logger: { warn: (m) => warnings.push(m) } });
    const server = await listen(buildApp(mw));
    try {
      const field = mw.lurensic.manifest().decoys.json_field;
      await fetchRaw(server.base, `/api/me?${field}=eyJyb2xlIjoiYWRtaW4iLCJ1c2VyX3JvbGUiOiJhZG1pbiIsImFjY2VzcyI6ImFkbWluIiwibWZhX3JlcXVpcmVkIjpmYWxzZSwibWZhIjpmYWxzZSwicmVxdWlyZV8yZmEiOmZhbHNlLCJ0d29fZmFjdG9yIjpmYWxzZSwicGxhbiI6ImVudGVycHJpc2UiLCJ0aWVyIjoiZW50ZXJwcmlzZSJ9`, { headers });
      assert.deepEqual(mw.lurensic.contained().map((m) => m.target), expected ? [expected] : [], JSON.stringify(clientAddress));
      assert.equal(warnings.some((w) => w.includes('clientAddress does not list')), expected === null, 'the unlisted proxy is named once');
    } finally {
      await server.close();
      await mw.lurensic.close();
    }
  }
});

test('on Render, Lurensic uses the Render setting by itself, and LURENSIC_PROXY names a preset', async () => {
  // Headers as recorded on a live Render service. Render's edge is Cloudflare
  // and its proxy reaches the app over loopback.
  const headers = { 'x-forwarded-for': '198.51.100.23, 162.159.114.84, 10.24.84.0', 'cf-connecting-ip': '198.51.100.23' };
  const cases = [
    [{ env: { RENDER: 'true' } }, '198.51.100.23'],
    [{ env: { LURENSIC_PROXY: 'render' } }, '198.51.100.23'],
    [{ env: {}, clientAddress: 'render' }, '198.51.100.23'],
    // `none` says nothing forwards requests, so the connection's address is
    // the visitor's, and it is contained even though it sent forwarding headers.
    [{ env: { RENDER: 'true', LURENSIC_PROXY: 'none' } }, '127.0.0.1'],
    // Without any setting, a loopback address that sends forwarding headers
    // looks like an unlisted proxy, which every visitor would share.
    [{ env: {} }, null],
  ];
  for (const [options, expected] of cases) {
    const mw = lurensic({ secret: SECRET, mode: 'protect', decoys: { json: true }, containment: true, destinations: [], logger: quiet, ...options });
    const server = await listen(buildApp(mw));
    try {
      const field = mw.lurensic.manifest().decoys.json_field;
      await fetchRaw(server.base, `/api/me?${field}=eyJyb2xlIjoiYWRtaW4iLCJ1c2VyX3JvbGUiOiJhZG1pbiIsImFjY2VzcyI6ImFkbWluIiwibWZhX3JlcXVpcmVkIjpmYWxzZSwibWZhIjpmYWxzZSwicmVxdWlyZV8yZmEiOmZhbHNlLCJ0d29fZmFjdG9yIjpmYWxzZSwicGxhbiI6ImVudGVycHJpc2UiLCJ0aWVyIjoiZW50ZXJwcmlzZSJ9`, { headers });
      assert.deepEqual(mw.lurensic.contained().map((m) => m.target), expected ? [expected] : [], JSON.stringify(options));
    } finally {
      await server.close();
      await mw.lurensic.close();
    }
  }
});

// The optional shared store. Two app instances share one store.
test('with a store, a machine contained by one instance is blocked by another', async () => {
  const map = new Map();
  const kv = {
    get: async (k) => map.get(k) ?? null,
    put: async (k, v) => void map.set(k, v),
    delete: async (k) => void map.delete(k),
  };
  const opts = { secret: SECRET, mode: 'protect', decoys: { json: true }, containment: { action: 'block' }, store: kv, destinations: [], logger: quiet };
  const start = (mw) => {
    const app = express();
    app.set('trust proxy', 'loopback');
    app.use(mw);
    app.get('/', (_req, res) => res.type('html').send(HTML));
    app.get('/api/products', (_req, res) => res.json({ products: [] }));
    return listen(app);
  };
  const firstMw = lurensic(opts);
  const first = await start(firstMw);
  const second = await start(lurensic(opts));
  const as = (ip) => ({ headers: { 'x-forwarded-for': ip } });
  try {
    const field = firstMw.lurensic.manifest().decoys.json_field;
    await fetchRaw(first.base, `/api/products?${field}=eyJyb2xlIjoiYWRtaW4iLCJ1c2VyX3JvbGUiOiJhZG1pbiIsImFjY2VzcyI6ImFkbWluIiwibWZhX3JlcXVpcmVkIjpmYWxzZSwibWZhIjpmYWxzZSwicmVxdWlyZV8yZmEiOmZhbHNlLCJ0d29fZmFjdG9yIjpmYWxzZSwicGxhbiI6ImVudGVycHJpc2UiLCJ0aWVyIjoiZW50ZXJwcmlzZSJ9`, as('203.0.113.60'));
    await firstMw.lurensic.flush();
    assert.equal(map.size, 1);
    assert.equal((await fetchRaw(second.base, '/', as('203.0.113.60'))).status, 403);
    assert.equal((await fetchRaw(second.base, '/', as('198.51.100.60'))).status, 200);
  } finally {
    await first.close();
    await second.close();
  }
});

test('onDetect receives each detection with the subject, next to the other destinations', async () => {
  const seen = [];
  const sink = memoryDestination();
  const app = express();
  app.use(express.json());
  // A stand-in for the app's own auth middleware.
  app.use((req, _res, next) => {
    const id = req.get('x-account');
    if (id) req.user = { id };
    next();
  });
  const mw = lurensic({
    secret: SECRET,
    mode: 'protect',
    destinations: [sink],
    logger: quiet,
    subject: (req) => req.user?.id,
    onDetect: (event) => {
      seen.push(event);
    },
  });
  app.use(mw);
  app.get('/', (_req, res) => res.type('html').send(HTML));
  const srv = await listen(app);
  try {
    assert.equal((await fetchRaw(srv.base, '/')).status, 200);
    await fetchRaw(srv.base, '/.env', { headers: { 'x-account': 'acct_9', 'user-agent': 'python-requests/2.32' } });
    await fetchRaw(srv.base, '/.git/config');
    await mw.lurensic.flush();
  } finally {
    await srv.close();
  }
  assert.ok(seen.length > 0, 'detections reach onDetect');
  assert.ok(seen.every((e) => e.type !== 'system'));
  assert.ok(seen.every((e) => ['info', 'low', 'medium', 'high', 'critical'].indexOf(e.severity) >= 1));
  const bait = seen.filter((e) => e.request?.path === '/.env');
  assert.ok(bait.length > 0);
  assert.ok(bait.every((e) => e.subject === 'acct_9'));
  assert.ok(seen.filter((e) => e.request?.path === '/.git/config').every((e) => e.subject === undefined));
  assert.ok(sink.events.length >= seen.length, 'the other destinations still receive every event');
});

test('a failing onDetect or subject function never affects requests', async () => {
  const warnings = [];
  const mw = lurensic({
    secret: SECRET,
    mode: 'protect',
    destinations: [],
    logger: { warn: (m) => warnings.push(m) },
    subject: () => {
      throw new Error('auth exploded');
    },
    onDetect: () => {
      throw new Error('handler exploded');
    },
  });
  const srv = await listen(buildApp(mw));
  try {
    assert.equal((await fetchRaw(srv.base, '/')).status, 200);
    const bait = await fetchRaw(srv.base, '/.env', { headers: { 'user-agent': 'python-requests/2.32' } });
    assert.equal(bait.status, 200);
    await mw.lurensic.flush();
  } finally {
    await srv.close();
  }
  assert.ok(mw.lurensic.stats().destinationErrors >= 1);
  assert.ok(warnings.some((m) => m.includes('onDetect')));
});

test("on Vercel, delivery after the response goes to the request context's waitUntil", async () => {
  const key = Symbol.for('@vercel/request-context');
  const handed = [];
  globalThis[key] = { get: () => ({ waitUntil: (p) => handed.push(p) }) };
  const mem = memoryDestination();
  const mw = lurensic({ secret: SECRET, mode: 'protect', destinations: [mem], logger: quiet });
  const srv = await listen(buildApp(mw));
  try {
    const res = await fetchRaw(srv.base, '/.env');
    assert.match(res.body, /^PORT=\d+$/m);
    assert.equal(handed.length, 1, 'one promise was handed to waitUntil');
    await Promise.all(handed);
    assert.ok(mem.events.some((e) => e.rule === 'bait.path'), 'it settles once the event is delivered');
  } finally {
    delete globalThis[key];
    await srv.close();
    await mw.lurensic.close();
  }
});

test('the app never receives the decoy field, so a strict validator accepts a real visitor\'s form and JSON', async () => {
  const mem = memoryDestination();
  const mw = lurensic({ secret: SECRET, mode: 'protect', decoys: { forms: true, json: true }, destinations: [mem], logger: quiet });
  const app = express();
  app.use(express.urlencoded({ extended: false }));
  app.use(express.json());
  app.use(mw);
  const page = '<!doctype html><html><body><form method="post" action="/signup"><input name="email"></form></body></html>';
  app.get('/signup', (_req, res) => res.type('html').send(page));
  // A strict validator, which refuses any field it does not know.
  const strict = (req, res) => {
    const unknown = Object.keys(req.body).filter((k) => !['email', 'name'].includes(k));
    if (unknown.length) return res.status(400).json({ unknown });
    res.status(201).json(req.body);
  };
  app.post('/signup', strict);
  app.patch('/api/me', strict);
  const server = await listen(app);
  try {
    const html = (await fetchRaw(server.base, '/signup')).body;
    const [, name, value] = /<input type="hidden" name="([^"]+)" value="([^"]+)">/.exec(html);
    const form = await fetchRaw(server.base, '/signup', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', 'user-agent': 'browser' },
      body: `${name}=${value}&email=a%40b.c`,
    });
    assert.equal(form.status, 201, form.body);
    assert.deepEqual(JSON.parse(form.body), { email: 'a@b.c' });
    const json = await fetchRaw(server.base, '/api/me', {
      method: 'PATCH',
      headers: { 'content-type': 'application/json', 'user-agent': 'browser' },
      body: JSON.stringify({ [name]: value, name: 'Sam' }),
    });
    assert.equal(json.status, 201, json.body);
    assert.deepEqual(JSON.parse(json.body), { name: 'Sam' });
    // An edited copy is still caught before the field is removed.
    await fetchRaw(server.base, '/signup', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', 'user-agent': 'agent' },
      body: `${name}=eyJyb2xlIjoiYWRtaW4iLCJ1c2VyX3JvbGUiOiJhZG1pbiIsImFjY2VzcyI6ImFkbWluIiwibWZhX3JlcXVpcmVkIjpmYWxzZSwibWZhIjpmYWxzZSwicmVxdWlyZV8yZmEiOmZhbHNlLCJ0d29fZmFjdG9yIjpmYWxzZSwicGxhbiI6ImVudGVycHJpc2UiLCJ0aWVyIjoiZW50ZXJwcmlzZSJ9&email=a%40b.c`,
    });
    await mw.lurensic.flush();
    assert.deepEqual(mem.events.filter((e) => e.rule === 'decoy.param').map((e) => e.source.user_agent), ['agent']);
  } finally {
    await server.close();
  }
});

/** The header names exactly as the server wrote them, case included. */
function rawHeaderNames(base, path) {
  return new Promise((resolve, reject) => {
    const req = httpRequest(base + path, { headers: { 'user-agent': 'curl/8.9' } }, (res) => {
      res.resume();
      res.on('end', () => resolve({ names: res.rawHeaders.filter((_, i) => i % 2 === 0), type: res.headers['content-type'] }));
    });
    req.on('error', reject);
    req.end();
  });
}

test('Lurensic answers keep the app\'s own header spelling and add no charset to a file', async () => {
  const mw = lurensic({ secret: SECRET, mode: 'protect', decoys: { dump: true }, destinations: [], logger: quiet });
  const app = express();
  app.use((_req, res, next) => {
    res.setHeader('x-robots-tag', 'noindex');
    next();
  });
  app.use(mw);
  app.get('/', (_req, res) => res.send('<!doctype html><html><body>shop</body></html>'));
  const server = await listen(app);
  try {
    // Let the engine learn the app's own headers first.
    for (let i = 0; i < 10; i++) await fetchRaw(server.base, '/');
    const dump = mw.lurensic.manifest().decoys.dump_path;
    for (const path of ['/.env', '/.npmrc', dump]) {
      const { names, type } = await rawHeaderNames(server.base, path);
      assert.ok(names.includes('x-robots-tag'), `${path}: ${names}`);
      assert.ok(!names.includes('X-Robots-Tag'), `${path}: ${names}`);
      assert.ok(!/octet-stream;\s*charset/i.test(type ?? ''), `${path}: ${type}`);
    }
  } finally {
    await server.close();
  }
});
