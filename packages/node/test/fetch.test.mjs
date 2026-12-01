// The web-standard adapter, lurensic(app). The same behaviour as the Express
// adapter, checked by calling the wrapped fetch handler directly. The second
// argument stands in for what each runtime passes next to the request.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { lurensic, lurensicContext, memoryDestination, peerAddress } from '../dist/index.js';

const SECRET = 'fetch-adapter-secret-0123456789abcdef-01234';
const quiet = { warn() {} };
const HTML = '<!doctype html><html><head><title>Shop</title></head><body><h1>Welcome</h1></body></html>';
const NOT_FOUND = '<!doctype html><html><body>Not found</body></html>';

const html = (body, status = 200) => new Response(body, { status, headers: { 'content-type': 'text/html; charset=utf-8' } });
const json = (value, status = 200) => Response.json(value, { status });

/** A small app with the routes the Express tests use. `hits` counts handler runs. */
function buildApp(hits = {}) {
  const count = (name) => (hits[name] = (hits[name] ?? 0) + 1);
  return async (request) => {
    const url = new URL(request.url);
    const ctx = lurensicContext(request);
    if (url.pathname === '/') return count('home'), html(HTML);
    if (url.pathname === '/api/me') return json({ id: 7, email: 'alice@example.com' });
    if (url.pathname === '/api/products') return json({ products: [] });
    if (url.pathname === '/search') {
      count('search');
      return new Response(`<p>Results for ${(url.searchParams.get('q') ?? '').replace(/[<>&]/g, '')}</p>`, { headers: { 'content-type': 'text/plain' } });
    }
    if (url.pathname === '/login' && request.method === 'POST') {
      count('login');
      const body = await request.text();
      return json({ ok: true, echo: body.length }, body.includes('password=correct-horse') ? 200 : 401);
    }
    if (url.pathname === '/orders') return json({ orders: [ctx ? ctx.seal(1043) : '1043'] });
    if (url.pathname.startsWith('/orders/')) {
      const raw = decodeURIComponent(url.pathname.slice('/orders/'.length));
      const id = ctx ? ctx.verify(raw, 'order_id') : raw;
      return id === null ? json({ error: 'not found' }, 404) : json({ id });
    }
    if (url.pathname === '/signup' && request.method === 'GET') {
      return html('<!doctype html><html><body><form method="post" action="/signup"><input name="email"></form><form action="/search"></form></body></html>');
    }
    if (url.pathname === '/signup' && request.method === 'POST') return new Response('ok', { status: 201 });
    return html(NOT_FOUND, 404);
  };
}

/** Deno passes `{ remoteAddr }` as the second argument. */
const from = (ip) => ({ remoteAddr: { hostname: ip, port: 40000 } });

async function call(app, path, init = {}, ip = '198.51.100.10') {
  const res = await app.fetch(new Request(`https://shop.example.com${path}`, { redirect: 'manual', ...init }), from(ip));
  return { status: res.status, headers: Object.fromEntries(res.headers), body: await res.text() };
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

test('in observe mode every response is identical to the app without Lurensic', async () => {
  const mem = memoryDestination();
  const plain = { fetch: buildApp() };
  const guarded = lurensic(buildApp(), { secret: SECRET, mode: 'observe', destinations: [mem], logger: quiet });
  for (const [path, init] of ATTACKS) {
    assert.deepEqual(await call(guarded, path, init), await call(plain, path, init), `response differs for ${path}`);
  }
  await guarded.lurensic.flush();
  const rules = new Set(mem.events.map((e) => e.rule));
  for (const r of ['payload.sqli', 'client.scanner', 'bait.path', 'payload.ssti', 'payload.nosqli']) {
    assert.ok(rules.has(r), `observe mode should still detect ${r}, saw ${[...rules]}`);
  }
});

test('protect mode serves bait files and adds HTML and JSON decoys', async () => {
  const app = lurensic(buildApp(), { secret: SECRET, mode: 'protect', decoys: { json: true }, destinations: [], logger: quiet });
  const env = await call(app, '/.env');
  assert.equal(env.status, 200);
  assert.match(env.body, /^PORT=\d+$/m);
  const home = await call(app, '/');
  assert.match(home.body, /<!-- [^>]*\/[a-z][^>]* -->/);
  assert.ok(home.body.startsWith('<!doctype html>') && home.body.endsWith('</html>'));
  // The length is the decorated body's, never the app's stale one.
  assert.equal(home.headers['content-length'], String(Buffer.byteLength(home.body)), 'no stale length after decoration');
  assert.ok(!Object.keys(home.headers).some((h) => h.includes('lurensic')), 'no Lurensic headers');
  assert.equal((await call(app, '/search?q=boots')).body, '<p>Results for boots</p>', 'non-documents are never modified');
  const field = app.lurensic.manifest().decoys.json_field;
  assert.ok(field in JSON.parse((await call(app, '/api/me')).body));
});

test('the app can still read a request body that Lurensic inspected', async () => {
  const app = lurensic(buildApp(), { secret: SECRET, mode: 'protect', destinations: [], logger: quiet });
  const body = 'user=admin&password=correct-horse';
  const res = await call(app, '/login', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body });
  assert.equal(res.status, 200);
  assert.equal(JSON.parse(res.body).echo, body.length);
});

test('seal helpers reject and flag tampered IDs', async () => {
  const mem = memoryDestination();
  const app = lurensic(buildApp(), { secret: SECRET, destinations: [mem], logger: quiet });
  const { orders } = JSON.parse((await call(app, '/orders')).body);
  assert.deepEqual(JSON.parse((await call(app, `/orders/${encodeURIComponent(orders[0])}`)).body), { id: '1043' });
  assert.equal((await call(app, `/orders/${encodeURIComponent(orders[0].replace('1043', '1044'))}`)).status, 404);
  await app.lurensic.flush();
  assert.ok(mem.events.some((e) => e.rule === 'tamper.sealed_value'));
});

test('fails open if the engine misbehaves', async () => {
  const app = lurensic(buildApp(), { secret: SECRET, mode: 'protect', destinations: [], logger: quiet });
  app.lurensic.inspect = () => {
    throw new Error('engine exploded');
  };
  const home = await call(app, '/');
  assert.equal(home.status, 200);
  assert.equal(home.body, HTML);
});

test('form decoys add a hidden field to POST forms and catch an edited value', async () => {
  const mem = memoryDestination();
  const app = lurensic(buildApp(), { secret: SECRET, mode: 'protect', decoys: { forms: true }, destinations: [mem], logger: quiet });
  const page = (await call(app, '/signup')).body;
  const [, name, value] = /<input type="hidden" name="([^"]+)" value="([^"]+)">/.exec(page);
  assert.equal(page.match(/type="hidden"/g).length, 1, 'only the POST form gets the field');
  const post = (body, ua) => call(app, '/signup', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded', 'user-agent': ua }, body });
  await post(`${name}=${value}&email=a%40b.c`, 'browser');
  await post(`${name}=eyJyb2xlIjoiYWRtaW4iLCJ1c2VyX3JvbGUiOiJhZG1pbiIsImFjY2VzcyI6ImFkbWluIiwibWZhX3JlcXVpcmVkIjpmYWxzZSwibWZhIjpmYWxzZSwicmVxdWlyZV8yZmEiOmZhbHNlLCJ0d29fZmFjdG9yIjpmYWxzZSwicGxhbiI6ImVudGVycHJpc2UiLCJ0aWVyIjoiZW50ZXJwcmlzZSJ9&email=a%40b.c`, 'agent');
  await app.lurensic.flush();
  assert.deepEqual(mem.events.filter((e) => e.rule === 'decoy.param').map((e) => e.source.user_agent), ['agent']);
});

test('a contained machine never reaches the application handlers', async () => {
  const hits = {};
  const app = lurensic(buildApp(hits), { secret: SECRET, mode: 'protect', decoys: { json: true }, containment: true, destinations: [], logger: quiet });
  const visitor = (path, init) => call(app, path, init, '198.51.100.40');
  const attacker = (path, init) => call(app, path, init, '203.0.113.77');
  const home = await visitor('/');
  await visitor('/nothing-here');

  const field = app.lurensic.manifest().decoys.json_field;
  assert.equal((await attacker(`/api/products?${field}=eyJyb2xlIjoiYWRtaW4iLCJ1c2VyX3JvbGUiOiJhZG1pbiIsImFjY2VzcyI6ImFkbWluIiwibWZhX3JlcXVpcmVkIjpmYWxzZSwibWZhIjpmYWxzZSwicmVxdWlyZV8yZmEiOmZhbHNlLCJ0d29fZmFjdG9yIjpmYWxzZSwicGxhbiI6ImVudGVycHJpc2UiLCJ0aWVyIjoiZW50ZXJwcmlzZSJ9`)).status, 404, 'the tripping request is answered by the shadow');
  const before = { ...hits };
  const shadowHome = await attacker('/');
  assert.equal(shadowHome.status, 200);
  const strip = (s) => s.replace(/<!--[\s\S]*?-->\n?/g, '');
  assert.equal(strip(shadowHome.body), strip(home.body), 'same page as the public one');
  assert.equal((await attacker('/login', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: 'a=b' })).status, 404);
  assert.equal((await attacker('/admin')).body, NOT_FOUND, "the app's own 404");
  assert.deepEqual(hits, before, 'no handler ran for the contained machine');

  await visitor('/');
  assert.equal(hits.home, before.home + 1, 'other visitors are unaffected');
  assert.deepEqual(app.lurensic.contained().map((m) => m.target), ['203.0.113.77']);
  await app.lurensic.close();
});

test('block containment answers 403 and observe mode never contains', async () => {
  for (const [mode, expected] of [['protect', 403], ['observe', 200]]) {
    const app = lurensic(buildApp(), { secret: SECRET, mode, decoys: { json: true }, containment: { action: 'block' }, destinations: [], logger: quiet });
    const field = app.lurensic.manifest().decoys.json_field;
    await call(app, `/api/me?${field}=eyJyb2xlIjoiYWRtaW4iLCJ1c2VyX3JvbGUiOiJhZG1pbiIsImFjY2VzcyI6ImFkbWluIiwibWZhX3JlcXVpcmVkIjpmYWxzZSwibWZhIjpmYWxzZSwicmVxdWlyZV8yZmEiOmZhbHNlLCJ0d29fZmFjdG9yIjpmYWxzZSwicGxhbiI6ImVudGVycHJpc2UiLCJ0aWVyIjoiZW50ZXJwcmlzZSJ9`);
    assert.equal((await call(app, '/')).status, expected, mode);
    await app.lurensic.close();
  }
});

test('large, streamed, compressed and event-stream responses pass through untouched', async () => {
  const big = '<!doctype html><html><body>' + 'x'.repeat(2 * 1024 * 1024) + '</body></html>';
  const routes = {
    '/big': () => html(big),
    '/events': () => new Response('data: hello\n\n', { headers: { 'content-type': 'text/event-stream' } }),
    '/gz': () => new Response(new Uint8Array([31, 139, 8, 0]), { headers: { 'content-type': 'text/html', 'content-encoding': 'gzip' } }),
  };
  const app = lurensic((request) => routes[new URL(request.url).pathname](), { secret: SECRET, mode: 'protect', destinations: [], logger: quiet });
  const res = await app.fetch(new Request('https://shop.example.com/big'), from('198.51.100.11'));
  assert.equal(await res.text(), big, 'a body over the decoration limit streams through unchanged');
  assert.equal((await call(app, '/events')).body, 'data: hello\n\n');
  const gz = await app.fetch(new Request('https://shop.example.com/gz'), from('198.51.100.11'));
  assert.deepEqual([...new Uint8Array(await gz.arrayBuffer())], [31, 139, 8, 0]);
});

test('the client address comes from what each runtime passes', () => {
  const req = (headers = {}) => new Request('https://shop.example.com/', { headers });
  assert.equal(peerAddress(req(), { remoteAddr: { hostname: '198.51.100.1' } }), '198.51.100.1', 'Deno');
  assert.equal(peerAddress(req(), { requestIP: () => ({ address: '198.51.100.2' }) }), '198.51.100.2', 'Bun');
  assert.equal(peerAddress(req(), { incoming: { socket: { remoteAddress: '198.51.100.3' } } }), '198.51.100.3', '@hono/node-server');
  const workers = req({ 'cf-connecting-ip': '198.51.100.4' });
  Object.defineProperty(workers, 'cf', { value: { colo: 'AMS' } });
  assert.equal(peerAddress(workers, {}), '198.51.100.4', 'Cloudflare Workers');
  assert.equal(peerAddress(req({ 'cf-connecting-ip': '198.51.100.5' }), {}), '', 'a client cannot claim an address on other runtimes');
});

test('settings can arrive with the request, as Cloudflare Workers bindings do', async () => {
  let waited = 0;
  const app = lurensic(buildApp(), { destinations: [], logger: quiet });
  const bindings = { LURENSIC_SECRET: SECRET, LURENSIC_MODE: 'protect', SOME_KV: {} };
  const ctx = { waitUntil: (p) => (waited++, p) };
  // On Workers, Cloudflare sets CF-Connecting-IP and the request carries `cf`.
  const req = new Request('https://shop.example.com/.env', { headers: { 'cf-connecting-ip': '198.51.100.12' } });
  Object.defineProperty(req, 'cf', { value: {} });
  const res = await app.fetch(req, bindings, ctx);
  assert.match(await res.text(), /^PORT=\d+$/m, 'protect mode and the secret came from the bindings');
  assert.equal(waited, 1, 'background work is handed to waitUntil');
});

test('AWS Lambda through Hono passes the address in the request context', () => {
  const req = new Request('https://shop.example.com/');
  assert.equal(peerAddress(req, { event: { requestContext: { http: { sourceIp: '198.51.100.6' } } } }), '198.51.100.6', 'API Gateway HTTP API and function URLs');
  assert.equal(peerAddress(req, { event: { requestContext: { identity: { sourceIp: '198.51.100.7' } } } }), '198.51.100.7', 'API Gateway REST API');
  // An Application Load Balancer appends the address it saw to whatever the client sent.
  const alb = new Request('https://shop.example.com/', { headers: { 'x-forwarded-for': '203.0.113.66, 198.51.100.9' } });
  assert.equal(peerAddress(alb, { event: { requestContext: { elb: { targetGroupArn: 'arn:aws:elasticloadbalancing:x' } } } }), '198.51.100.9', 'ALB uses the entry it added');
  assert.equal(peerAddress(alb, {}), '', 'without the ALB request context the header is not trusted');
});

test('behind a proxy that clientAddress does not list, attacks are reported and no one is contained', async () => {
  // @hono/node-server behind nginx on the same host, with no clientAddress.
  const nginx = { incoming: { socket: { remoteAddress: '127.0.0.1' } } };
  const warnings = [];
  const mem = memoryDestination();
  const app = lurensic(buildApp(), { secret: SECRET, mode: 'protect', decoys: { json: true }, containment: true, destinations: [mem], logger: { warn: (m) => warnings.push(m) } });
  const field = app.lurensic.manifest().decoys.json_field;
  const via = (path, client) => app.fetch(new Request(`https://shop.example.com${path}`, { headers: { 'x-forwarded-for': client, 'x-real-ip': client } }), nginx);
  await via(`/api/products?${field}=eyJyb2xlIjoiYWRtaW4iLCJ1c2VyX3JvbGUiOiJhZG1pbiIsImFjY2VzcyI6ImFkbWluIiwibWZhX3JlcXVpcmVkIjpmYWxzZSwibWZhIjpmYWxzZSwicmVxdWlyZV8yZmEiOmZhbHNlLCJ0d29fZmFjdG9yIjpmYWxzZSwicGxhbiI6ImVudGVycHJpc2UiLCJ0aWVyIjoiZW50ZXJwcmlzZSJ9`, '198.51.100.70');
  assert.equal((await via('/', '198.51.100.71')).status, 200, 'another visitor is served');
  assert.equal(app.lurensic.contained().length, 0);
  await app.lurensic.flush();
  assert.ok(mem.events.some((e) => e.rule === 'decoy.param'), 'the attack is reported');
  assert.equal(warnings.filter((w) => w.includes('127.0.0.1') && w.includes('trustedProxies')).length, 1, 'warned once');

  // Listing the proxy fixes it.
  const fixed = lurensic(buildApp(), { secret: SECRET, mode: 'protect', decoys: { json: true }, containment: true, clientAddress: { trustedProxies: ['127.0.0.1'] }, destinations: [], logger: quiet });
  const f2 = fixed.lurensic.manifest().decoys.json_field;
  await fixed.fetch(new Request(`https://shop.example.com/api/products?${f2}=eyJyb2xlIjoiYWRtaW4iLCJ1c2VyX3JvbGUiOiJhZG1pbiIsImFjY2VzcyI6ImFkbWluIiwibWZhX3JlcXVpcmVkIjpmYWxzZSwibWZhIjpmYWxzZSwicmVxdWlyZV8yZmEiOmZhbHNlLCJ0d29fZmFjdG9yIjpmYWxzZSwicGxhbiI6ImVudGVycHJpc2UiLCJ0aWVyIjoiZW50ZXJwcmlzZSJ9`, { headers: { 'x-forwarded-for': '198.51.100.72' } }), nginx);
  assert.deepEqual(fixed.lurensic.contained().map((m) => m.target), ['198.51.100.72']);
});

test('on an AWS Lambda Web Function the visitor address is found without any setting', async () => {
  // As recorded on a live Web Function. The server is reached from
  // 169.254.100.1, and Lambda adds the visitor's address last.
  const webfn = { incoming: { socket: { remoteAddress: '169.254.100.1' } } };
  const headers = { 'x-forwarded-for': '203.0.113.66, 198.51.100.80' };
  const env = { LURENSIC_SECRET: SECRET, LURENSIC_MODE: 'protect', AWS_LAMBDA_HTTP_ENDPOINT: '127.0.0.1:8080', AWS_LAMBDA_FUNCTION_NAME: 'shop' };
  const app = lurensic(buildApp(), { decoys: { json: true }, containment: true, env, destinations: [], logger: quiet });
  const field = app.lurensic.manifest().decoys.json_field;
  await app.fetch(new Request(`https://shop.example.com/api/products?${field}=eyJyb2xlIjoiYWRtaW4iLCJ1c2VyX3JvbGUiOiJhZG1pbiIsImFjY2VzcyI6ImFkbWluIiwibWZhX3JlcXVpcmVkIjpmYWxzZSwibWZhIjpmYWxzZSwicmVxdWlyZV8yZmEiOmZhbHNlLCJ0d29fZmFjdG9yIjpmYWxzZSwicGxhbiI6ImVudGVycHJpc2UiLCJ0aWVyIjoiZW50ZXJwcmlzZSJ9`, { headers }), webfn);
  assert.deepEqual(app.lurensic.contained().map((m) => m.target), ['198.51.100.80'], 'the address Lambda added, not the forged one');
});

/** The context Netlify Functions pass as the second argument, reduced to what Lurensic reads. */
const netlifyContext = (ip, waitUntil) => ({ ip, requestId: '01JTESTREQUEST', geo: {}, site: { id: 'site' }, deploy: {}, waitUntil });

test("Netlify's context gives the visitor's address, and a forged header changes nothing", async () => {
  const forged = { 'x-forwarded-for': '203.0.113.66', 'x-nf-client-connection-ip': '203.0.113.66' };
  const req = new Request('https://shop.example.com/', { headers: forged });
  assert.equal(peerAddress(req, netlifyContext('198.51.100.20')), '198.51.100.20', 'Netlify Functions');
  assert.equal(peerAddress(req, { context: netlifyContext('198.51.100.21') }), '198.51.100.21', "Hono's Netlify adapter wraps it as { context }");
  assert.equal(peerAddress(req, { ip: '198.51.100.22' }), '', 'an object that only has ip is not taken for Netlify');

  const mem = memoryDestination();
  const app = lurensic(buildApp(), { secret: SECRET, mode: 'protect', destinations: [mem], logger: quiet });
  const res = await app.fetch(new Request('https://shop.example.com/.env', { headers: forged }), netlifyContext('198.51.100.23', () => {}));
  assert.match(await res.text(), /^PORT=\d+$/m, 'Lurensic works on Netlify without clientIp');
  await app.lurensic.flush();
  const bait = mem.events.find((e) => e.rule === 'bait.path');
  assert.equal(bait?.source.ip, '198.51.100.23');
});

test('work after the response goes to the host waitUntil on Netlify and Vercel', async () => {
  const run = async (platform) => {
    const handed = [];
    const mem = memoryDestination();
    const app = lurensic(buildApp(), { secret: SECRET, mode: 'protect', destinations: [mem], logger: quiet });
    await app.fetch(new Request('https://shop.example.com/.env'), platform(handed));
    assert.equal(handed.length, 1, 'one promise was handed over');
    await Promise.all(handed);
    assert.ok(mem.events.some((e) => e.rule === 'bait.path'), 'the promise covers delivery of the event');
  };
  await run((handed) => netlifyContext('198.51.100.30', (p) => handed.push(p)));
  await run((handed) => ({ context: netlifyContext('198.51.100.31', (p) => handed.push(p)) }));

  const key = Symbol.for('@vercel/request-context');
  const handed = [];
  globalThis[key] = { get: () => ({ waitUntil: (p) => handed.push(p) }) };
  try {
    const mem = memoryDestination();
    const app = lurensic(buildApp(), { secret: SECRET, mode: 'protect', clientIp: () => '198.51.100.32', destinations: [mem], logger: quiet });
    await app.fetch(new Request('https://shop.example.com/.env'));
    assert.equal(handed.length, 1, "Vercel's request context received the promise");
    await Promise.all(handed);
    assert.ok(mem.events.some((e) => e.rule === 'bait.path'));
  } finally {
    delete globalThis[key];
  }
});

test('on AWS Lambda, delivery finishes before the response is returned, for at most 3 seconds', async () => {
  const before = process.env.AWS_LAMBDA_FUNCTION_NAME;
  process.env.AWS_LAMBDA_FUNCTION_NAME = 'lurensic-test';
  try {
    const lambda = { event: { requestContext: { http: { sourceIp: '198.51.100.40' } } } };
    const delivered = [];
    const slow = { name: 'slow', minSeverity: 'info', write: async (records) => { await new Promise((r) => setTimeout(r, 150)); delivered.push(...records); } };
    const app = lurensic(buildApp(), { secret: SECRET, mode: 'protect', destinations: [slow], logger: quiet });
    await app.fetch(new Request('https://shop.example.com/.env'), lambda);
    assert.ok(delivered.some((r) => r.event.rule === 'bait.path'), 'the event was delivered before fetch returned');

    const stuck = { name: 'stuck', minSeverity: 'info', write: () => new Promise(() => {}) };
    const hung = lurensic(buildApp(), { secret: SECRET, mode: 'protect', destinations: [stuck], logger: quiet });
    const started = Date.now();
    const res = await hung.fetch(new Request('https://shop.example.com/.env'), lambda);
    const took = Date.now() - started;
    assert.equal(res.status, 200);
    assert.ok(took >= 2900 && took < 4500, `a destination that never answers holds the response for about 3 s, took ${took} ms`);
    // Once a wait has hit the limit, later requests on that copy do not wait for the same stuck delivery.
    for (const path of ['/', '/.git/config']) {
      const t0 = Date.now();
      await hung.fetch(new Request(`https://shop.example.com${path}`), lambda);
      assert.ok(Date.now() - t0 < 500, `${path} after a stuck delivery took ${Date.now() - t0} ms`);
    }

    // The engine is created when the app loads, so it reads the settings as they were then.
    process.env.LURENSIC_SECRET = SECRET;
    process.env.LURENSIC_MODE = 'protect';
    const early = lurensic(buildApp(), { destinations: [], logger: quiet });
    process.env.LURENSIC_MODE = 'observe';
    assert.match(await (await early.fetch(new Request('https://shop.example.com/.env'), lambda)).text(), /^PORT=\d+$/m, 'created at load on Lambda');
  } finally {
    delete process.env.LURENSIC_SECRET;
    delete process.env.LURENSIC_MODE;
    if (before === undefined) delete process.env.AWS_LAMBDA_FUNCTION_NAME;
    else process.env.AWS_LAMBDA_FUNCTION_NAME = before;
  }
});

test('a long-running server returns the response without waiting for delivery', async () => {
  const delivered = [];
  const slow = { name: 'slow', minSeverity: 'info', write: async (records) => { await new Promise((r) => setTimeout(r, 300)); delivered.push(...records); } };
  const app = lurensic(buildApp(), { secret: SECRET, mode: 'protect', clientIp: () => '198.51.100.50', destinations: [slow], logger: quiet });
  await app.fetch(new Request('https://shop.example.com/.env'));
  assert.equal(delivered.length, 0, 'nothing was delivered yet when fetch returned');
  await app.lurensic.flush();
  assert.ok(delivered.some((r) => r.event.rule === 'bait.path'));

  // Off Lambda the engine waits for the first request, so settings loaded after the app module still count.
  try {
    const late = lurensic(buildApp(), { clientIp: () => '198.51.100.51', destinations: [], logger: quiet });
    process.env.LURENSIC_SECRET = SECRET;
    process.env.LURENSIC_MODE = 'protect';
    assert.match(await (await late.fetch(new Request('https://shop.example.com/.env'))).text(), /^PORT=\d+$/m, 'created on the first request');
  } finally {
    delete process.env.LURENSIC_SECRET;
    delete process.env.LURENSIC_MODE;
  }
});

test('without a client address Lurensic steps aside instead of treating everyone as one machine', async () => {
  const warnings = [];
  const app = lurensic(buildApp(), { secret: SECRET, mode: 'protect', decoys: { json: true }, containment: true, destinations: [], logger: { warn: (m) => warnings.push(m) } });
  const field = app.lurensic.manifest().decoys.json_field;
  const bare = (path) => app.fetch(new Request(`https://shop.example.com${path}`));
  await bare(`/api/products?${field}=eyJyb2xlIjoiYWRtaW4iLCJ1c2VyX3JvbGUiOiJhZG1pbiIsImFjY2VzcyI6ImFkbWluIiwibWZhX3JlcXVpcmVkIjpmYWxzZSwibWZhIjpmYWxzZSwicmVxdWlyZV8yZmEiOmZhbHNlLCJ0d29fZmFjdG9yIjpmYWxzZSwicGxhbiI6ImVudGVycHJpc2UiLCJ0aWVyIjoiZW50ZXJwcmlzZSJ9`);
  assert.equal((await bare('/')).status, 200, 'nobody is contained');
  assert.equal(app.lurensic.contained().length, 0);
  assert.equal(warnings.filter((w) => w.includes('client address is unknown')).length, 1, 'warned once');
  const withIp = lurensic(buildApp(), { secret: SECRET, mode: 'protect', clientIp: (r) => r.headers.get('x-nf-client-connection-ip'), destinations: [], logger: quiet });
  const res = await withIp.fetch(new Request('https://shop.example.com/.env', { headers: { 'x-nf-client-connection-ip': '198.51.100.8' } }));
  assert.match(await res.text(), /^PORT=\d+$/m, 'clientIp makes Lurensic work');
});

test('the subject option labels events and onDetect receives them', async () => {
  const seen = [];
  const app = lurensic(buildApp(), {
    secret: SECRET,
    mode: 'protect',
    destinations: [],
    logger: quiet,
    subject: (request) => request.headers.get('x-account') ?? undefined,
    onDetect: (event) => {
      seen.push(event);
    },
  });
  await call(app, '/.env', { headers: { 'x-account': 'acct_3', 'user-agent': 'python-requests/2.32' } });
  await app.lurensic.flush();
  assert.ok(seen.length > 0);
  assert.ok(seen.every((e) => e.subject === 'acct_3' && e.type !== 'system'));
});

test('an onDetect call that never settles cannot hold up the other destinations', async () => {
  const { detectDestination, memoryDestination: mem } = await import('../dist/index.js');
  const event = { type: 'detection', severity: 'high', rule: 'bait.path' };
  const sink = detectDestination(() => new Promise(() => {}), 'low', 50);
  const started = Date.now();
  await assert.rejects(sink.write([{ line: '{}', event }, { line: '{}', event }]), /within 50 ms/);
  assert.ok(Date.now() - started < 1000);
  // Through the engine, the other destinations still receive every event.
  const after = mem();
  const app = lurensic(buildApp(), { secret: SECRET, mode: 'protect', destinations: [after], logger: quiet, onDetect: () => new Promise(() => {}) });
  assert.equal(after.name, 'memory');
  await call(app, '/.env', { headers: { 'user-agent': 'python-requests/2.32' } });
  await call(app, '/.git/config');
  await app.lurensic.flush();
  assert.ok(after.events.length >= 2);
});

test('the previous secret, the bait comment and host bait also arrive as Workers bindings', async () => {
  const ctx = { waitUntil: (p) => p };
  const call = (app, path, bindings, init = {}) => {
    const req = new Request(`https://shop.example.com${path}`, { ...init, headers: { 'cf-connecting-ip': '198.51.100.13', ...init.headers } });
    Object.defineProperty(req, 'cf', { value: {} });
    return app.fetch(req, { LURENSIC_MODE: 'protect', ...bindings }, ctx);
  };
  // Every request carries the same bindings. Wrangler can bind a var as a JSON object.
  const bindings = {
    LURENSIC_SECRET: SECRET,
    LURENSIC_BAIT: { env: ['DATABASE_URL', 'SHOP_API_KEY'] },
    LURENSIC_COMMENT: '{route} still takes {name} from {file}',
  };
  const app = lurensic(buildApp(), { destinations: [], logger: quiet });
  const env = await (await call(app, '/.env', bindings)).text();
  assert.match(env, /^DATABASE_URL=postgres/m);
  const key = /^SHOP_API_KEY=(\w+)$/m.exec(env)?.[1];
  assert.ok(key, env);
  const page = await (await call(app, '/', bindings)).text();
  assert.match(page, /<!-- \/\S+ still takes SHOP_API_KEY from \.env -->/);

  // After the secret is replaced, a key planted under the old one is still caught.
  const mem = memoryDestination();
  const rotated = lurensic(buildApp(), { destinations: [mem], logger: quiet });
  const rotatedBindings = { ...bindings, LURENSIC_SECRET: `${SECRET}-rotated`, LURENSIC_SECRET_PREVIOUS: SECRET };
  await call(rotated, '/login', rotatedBindings, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: `password=${key}`,
  });
  const used = mem.events.find((e) => e.rule === 'honeytoken.used');
  assert.ok(used, 'the old key was caught');
  assert.equal(used.evidence.previous_secret, true);
});

test('the app never receives the decoy field, so a strict validator accepts a real visitor\'s form and JSON', async () => {
  const mem = memoryDestination();
  const received = [];
  const handler = async (request) => {
    const url = new URL(request.url);
    if (request.method === 'GET') {
      return new Response('<!doctype html><html><body><form method="post"><input name="email"></form></body></html>', { headers: { 'content-type': 'text/html' } });
    }
    const type = request.headers.get('content-type') ?? '';
    const body = type.includes('json') ? await request.json() : Object.fromEntries(new URLSearchParams(await request.text()));
    received.push(body);
    const unknown = Object.keys(body).filter((k) => !['email', 'name'].includes(k));
    return Response.json(unknown.length ? { unknown } : body, { status: unknown.length ? 400 : 201 });
  };
  const app = lurensic(handler, { secret: SECRET, mode: 'protect', decoys: { forms: true, json: true }, destinations: [mem], logger: quiet });
  const html = (await call(app, '/signup')).body;
  const [, name, value] = /<input type="hidden" name="([^"]+)" value="([^"]+)">/.exec(html);
  const form = await call(app, '/signup', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: `${name}=${value}&email=a%40b.c` });
  assert.equal(form.status, 201, form.body);
  const json = await call(app, '/api/me', { method: 'PATCH', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ [name]: value, name: 'Sam' }) });
  assert.equal(json.status, 201, json.body);
  assert.deepEqual(received, [{ email: 'a@b.c' }, { name: 'Sam' }]);
  await call(app, '/signup', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: `${name}=eyJyb2xlIjoiYWRtaW4iLCJ1c2VyX3JvbGUiOiJhZG1pbiIsImFjY2VzcyI6ImFkbWluIiwibWZhX3JlcXVpcmVkIjpmYWxzZSwibWZhIjpmYWxzZSwicmVxdWlyZV8yZmEiOmZhbHNlLCJ0d29fZmFjdG9yIjpmYWxzZSwicGxhbiI6ImVudGVycHJpc2UiLCJ0aWVyIjoiZW50ZXJwcmlzZSJ9&email=a%40b.c` }, '203.0.113.90');
  await app.lurensic.flush();
  assert.equal(mem.events.filter((e) => e.rule === 'decoy.param').length, 1);
});
