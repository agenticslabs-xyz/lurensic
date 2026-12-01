// The optional shared store. Two Lurensic instances sharing one store stand in
// for two copies of an app, or for one app before and after a restart.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { lurensic, memoryDestination, storeDriver, STORE_HELP } from '../dist/index.js';

const SECRET = 'store-test-secret-0123456789abcdef-01234567';
const quiet = { warn() {} };
const HTML = '<!doctype html><html><body>Home</body></html>';
const from = (ip) => ({ remoteAddr: { hostname: ip } });

/**
 * An in-memory store with the Workers KV interface, including expiry,
 * metadata and listing by prefix in key order. `list: false` leaves listing
 * out, like a store that only has get, put and delete.
 */
function fakeKv({ delayMs = 0, fail = false, list = true, listDelayMs = 0, listFail = false } = {}) {
  const map = new Map();
  const calls = [];
  const wait = (ms = delayMs) => new Promise((r) => setTimeout(r, ms));
  return {
    map,
    calls,
    ...(list && {
      async list({ prefix = '', limit = 1000 } = {}) {
        calls.push(['list', prefix]);
        if (listDelayMs) await wait(listDelayMs);
        if (listFail) throw new Error('listing unavailable');
        const keys = [...map.keys()]
          .filter((k) => k.startsWith(prefix) && map.get(k).expires > Date.now())
          .sort()
          .slice(0, limit)
          .map((name) => ({ name, ...(map.get(name).metadata && { metadata: map.get(name).metadata }) }));
        return { keys, list_complete: true, cacheStatus: null };
      },
    }),
    async get(key) {
      calls.push(['get', key]);
      if (delayMs) await wait();
      if (fail) throw new Error('store unavailable');
      const v = map.get(key);
      return v && v.expires > Date.now() ? v.value : null;
    },
    async put(key, value, opts) {
      calls.push(['put', key, opts]);
      map.set(key, { value, expires: Date.now() + opts.expirationTtl * 1000, metadata: opts.metadata });
    },
    async delete(key) {
      calls.push(['delete', key]);
      map.delete(key);
    },
  };
}

const app = (hits) => async (request) => {
  hits.count = (hits.count ?? 0) + 1;
  const path = new URL(request.url).pathname;
  if (path === '/api/products') return Response.json({ products: [] });
  return new Response(HTML, { headers: { 'content-type': 'text/html' } });
};

function instance(store, extra = {}) {
  const hits = {};
  const mem = memoryDestination();
  const guarded = lurensic(app(hits), { secret: SECRET, mode: 'protect', decoys: { json: true }, containment: { action: 'block' }, store, destinations: [mem], logger: quiet, ...extra });
  const get = (path, ip) => guarded.fetch(new Request(`https://shop.example.com${path}`), from(ip));
  return { guarded, hits, mem, get };
}

async function trip(inst, ip) {
  const field = inst.guarded.lurensic.manifest().decoys.json_field;
  await inst.get(`/api/products?${field}=eyJyb2xlIjoiYWRtaW4iLCJ1c2VyX3JvbGUiOiJhZG1pbiIsImFjY2VzcyI6ImFkbWluIiwibWZhX3JlcXVpcmVkIjpmYWxzZSwibWZhIjpmYWxzZSwicmVxdWlyZV8yZmEiOmZhbHNlLCJ0d29fZmFjdG9yIjpmYWxzZSwicGxhbiI6ImVudGVycHJpc2UiLCJ0aWVyIjoiZW50ZXJwcmlzZSJ9`, ip);
  await inst.guarded.lurensic.flush();
}

test('a machine contained by one instance is contained by another, or after a restart', async () => {
  const kv = fakeKv();
  const first = instance(kv);
  await trip(first, '203.0.113.30');
  assert.equal([...kv.map.keys()].filter((k) => k.startsWith('lurensic:contained:')).length, 1, 'the containment was written to the store');
  const [key, { value }] = [...kv.map].find(([k]) => k.startsWith('lurensic:contained:'));
  assert.match(key, /^lurensic:contained:[0-9a-f]{16}$/, 'keyed by the machine hash, not the address');
  assert.equal(JSON.parse(value).target, '203.0.113.30');
  assert.ok(kv.calls.find((c) => c[0] === 'put')[2].expirationTtl >= 60, 'Workers KV needs an expiry of at least 60 seconds');

  const second = instance(kv);
  assert.equal((await second.get('/', '203.0.113.30')).status, 403, 'blocked on its first request to the other instance');
  assert.equal(second.hits.count ?? 0, 0, 'the app never ran for it');
  assert.equal((await second.get('/', '198.51.100.30')).status, 200, 'other visitors are unaffected');
  await second.guarded.lurensic.flush();
  assert.ok(!second.mem.events.some((e) => e.rule === 'containment.started'), 'the second instance does not announce it again');
});

test('without a store, a fresh instance does not know the machine', async () => {
  const first = instance(undefined);
  await trip(first, '203.0.113.31');
  const second = instance(undefined);
  assert.equal((await second.get('/', '203.0.113.31')).status, 200);
});

test('each machine is looked up at most once a minute per instance', async () => {
  const kv = fakeKv();
  const inst = instance(kv);
  for (let i = 0; i < 5; i++) await inst.get('/', '198.51.100.32');
  assert.equal(kv.calls.filter((c) => c[0] === 'get').length, 1);
});

test('a slow or broken store never holds up or breaks a request', async () => {
  for (const kv of [fakeKv({ delayMs: 5_000 }), fakeKv({ fail: true })]) {
    const inst = instance(kv);
    // The first reads of an instance may wait longer, because they also open
    // the connection. Three of them at most, then the usual short wait.
    for (let i = 0; i < 4; i++) {
      const started = Date.now();
      const res = await inst.get('/', `198.51.100.${33 + i}`);
      const took = Date.now() - started;
      assert.equal(res.status, 200);
      assert.ok(took < (i < 3 ? 2_000 : 700), `request ${i + 1} gave up on the store after ${took} ms`);
    }
    assert.equal(inst.guarded.lurensic.stats().storeErrors, 4);
  }
});

test('a fresh instance whose store connection is slow to open still blocks a contained machine', async () => {
  // As measured from a new AWS Lambda copy to an ElastiCache cluster with TLS.
  const kv = fakeKv();
  await trip(instance(kv), '203.0.113.37');
  kv.calls.length = 0;
  const slow = { ...kv, get: async (key) => (await new Promise((r) => setTimeout(r, 700)), kv.get(key)) };
  const fresh = instance(slow);
  assert.equal((await fresh.get('/', '203.0.113.37')).status, 403, 'blocked on its first request');
});

test('a failed lookup is tried again after a few seconds, not after a minute', async () => {
  const kv = fakeKv();
  await trip(instance(kv), '203.0.113.38');
  let down = true;
  const flaky = { ...kv, get: async (key) => { if (down) throw new Error('store unavailable'); return kv.get(key); } };
  const inst = instance(flaky);
  assert.equal((await inst.get('/', '203.0.113.38')).status, 200, 'the store was down, so the request went through');
  down = false;
  assert.equal((await inst.get('/', '203.0.113.38')).status, 200, 'not checked again straight away');
  const realNow = Date.now;
  Date.now = () => realNow() + 6_000;
  try {
    assert.equal((await inst.get('/', '203.0.113.38')).status, 403, 'checked again a few seconds later');
  } finally {
    Date.now = realNow;
  }
});

test('release removes the machine from the store', async () => {
  const kv = fakeKv();
  const first = instance(kv);
  await trip(first, '203.0.113.34');
  assert.equal(kv.map.size, 1);
  first.guarded.lurensic.release('203.0.113.34');
  await first.guarded.lurensic.flush();
  assert.equal(kv.map.size, 0);
  assert.equal((await instance(kv).get('/', '203.0.113.34')).status, 200);
});

test('the store object each platform provides is recognised by its methods', async () => {
  const log = [];
  const rec = (name) => async (...args) => (log.push([name, ...args]), name === 'get' ? null : undefined);

  const deno = storeDriver({ atomic() {}, get: async (k) => (log.push(['get', k]), { value: 'v' }), set: rec('set'), delete: rec('delete') });
  assert.equal(await deno.get('k'), 'v');
  await deno.put('k', 'v', 90);
  assert.deepEqual(log.at(-1), ['set', ['lurensic', 'k'], 'v', { expireIn: 90_000 }], 'Deno KV');

  const workers = storeDriver({ get: rec('get'), put: rec('put'), delete: rec('delete') });
  await workers.put('k', 'v', 10);
  assert.deepEqual(log.at(-1), ['put', 'k', 'v', { expirationTtl: 60, metadata: { v: 'v' } }], 'Workers KV, with the value in metadata for listings');

  const netlify = storeDriver({ get: rec('get'), set: rec('set'), setJSON() {}, delete: rec('delete') });
  await netlify.put('k', 'v', 90);
  assert.deepEqual(log.at(-1), ['set', 'k', 'v'], 'Netlify Blobs');

  const ioredis = storeDriver({ get: rec('get'), set: rec('set'), del: rec('del'), defineCommand() {} });
  await ioredis.put('k', 'v', 90);
  assert.deepEqual(log.at(-1), ['set', 'k', 'v', 'PX', 90_000], 'ioredis');

  const redis = storeDriver({ get: rec('get'), set: rec('set'), del: rec('del') });
  await redis.put('k', 'v', 90);
  assert.deepEqual(log.at(-1), ['set', 'k', 'v', { PX: 90_000, px: 90_000 }], 'node-redis and Upstash');
  await redis.delete('k');
  assert.deepEqual(log.at(-1), ['del', 'k']);

  assert.throws(() => storeDriver({ get() {} }), (err) => err.message === STORE_HELP);
});

test('values that come back already parsed, as from Upstash, work too', async () => {
  const kv = fakeKv();
  const first = instance(kv);
  await trip(first, '203.0.113.35');
  const parsed = { ...kv, get: async (key) => JSON.parse((await kv.get(key)) ?? 'null') };
  assert.equal((await instance(parsed).get('/', '203.0.113.35')).status, 403);
});

test('an unusable store is ignored with a warning, and Lurensic keeps working', async () => {
  const warnings = [];
  const inst = instance({ nope: true }, { logger: { warn: (m) => warnings.push(m) } });
  assert.equal((await inst.get('/', '198.51.100.36')).status, 200);
  assert.match(warnings.join('\n'), /The store is not used/, 'warned when the engine started on the first request');
});

test('on Workers, a KV binding named LURENSIC_STORE is used without any code', async () => {
  const kv = fakeKv();
  const bindings = (ip) => ({ LURENSIC_SECRET: SECRET, LURENSIC_MODE: 'protect', LURENSIC_CONTAINMENT: 'block', LURENSIC_STORE: kv, ip });
  const worker = () => lurensic(app({}), { decoys: { json: true }, destinations: [], logger: quiet });
  // Workers pass the bindings as the second argument and Cloudflare sets CF-Connecting-IP.
  const call = (w, path, ip) => {
    const req = new Request(`https://shop.example.com${path}`, { headers: { 'cf-connecting-ip': ip } });
    Object.defineProperty(req, 'cf', { value: {} });
    return w.fetch(req, bindings(ip), { waitUntil() {} });
  };
  const first = worker();
  await call(first, '/', '203.0.113.40');
  const field = first.lurensic.manifest().decoys.json_field;
  await call(first, `/api/products?${field}=eyJyb2xlIjoiYWRtaW4iLCJ1c2VyX3JvbGUiOiJhZG1pbiIsImFjY2VzcyI6ImFkbWluIiwibWZhX3JlcXVpcmVkIjpmYWxzZSwibWZhIjpmYWxzZSwicmVxdWlyZV8yZmEiOmZhbHNlLCJ0d29fZmFjdG9yIjpmYWxzZSwicGxhbiI6ImVudGVycHJpc2UiLCJ0aWVyIjoiZW50ZXJwcmlzZSJ9`, '203.0.113.40');
  await first.lurensic.flush();
  assert.equal(kv.map.size, 1);
  assert.equal((await call(worker(), '/', '203.0.113.40')).status, 403, 'a fresh Worker copy knows the machine');
});

test('store can be a function that picks a binding', async () => {
  const kv = fakeKv();
  const guarded = lurensic(app({}), { secret: SECRET, mode: 'protect', decoys: { json: true }, containment: true, store: (env) => env.MY_KV, destinations: [], logger: quiet });
  await guarded.fetch(new Request('https://shop.example.com/'), { MY_KV: kv, remoteAddr: { hostname: '198.51.100.41' } });
  assert.equal(kv.calls.filter((c) => c[0] === 'get').length, 1);
});

// Who fetched which planted file, shared through the store, so a key used on
// one instance is linked to the machine that fetched it on another.

/** The planted credential in a fake .env, whichever names the deployment uses. */
const credential = (env) => env.split(/[^A-Za-z0-9]+/).find((w) => w.length >= 24 && w.length <= 48 && !/^[0-9a-f]+$/.test(w));

/** A login that sends `password` from `ip`. */
const login = (inst, ip, password) =>
  inst.guarded.fetch(
    new Request('https://shop.example.com/login', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ email: 'admin@example.com', password }).toString(),
    }),
    from(ip),
  );

const fetchKeys = (kv) => [...kv.map.keys()].filter((k) => k.startsWith('lurensic:fetched:'));

async function fetchEnv(inst, ip) {
  const res = await inst.get('/.env', ip);
  assert.equal(res.status, 200);
  const body = await res.text();
  await inst.guarded.lurensic.flush();
  return body;
}

test('a key used on one instance names and contains the machine that fetched its file on another', async () => {
  const kv = fakeKv();
  const a = instance(kv);
  const env = await fetchEnv(a, '203.0.113.50');
  const [key] = fetchKeys(kv);
  assert.match(key, /^lurensic:fetched:[0-9a-f]+:env:\d{15}:[0-9a-f]{16}$/, 'keyed by deployment, file, time and machine hash');
  assert.equal(JSON.parse(kv.map.get(key).value).ip, '203.0.113.50');

  const b = instance(kv);
  await login(b, '192.0.2.50', credential(env));
  await b.guarded.lurensic.flush();
  const used = b.mem.events.find((e) => e.rule === 'honeytoken.used');
  assert.equal(used.evidence.planted_in, '/.env');
  assert.deepEqual(
    used.evidence.fetched_by.map((f) => f.ip),
    ['203.0.113.50'],
  );
  const linked = b.mem.events.find((e) => e.rule === 'containment.started' && e.evidence.linked);
  assert.equal(linked.source.ip, '203.0.113.50');
  // The fetcher and the sender are cut off on B. Someone else is not.
  assert.equal((await b.get('/', '203.0.113.50')).status, 403);
  assert.equal((await b.get('/', '192.0.2.50')).status, 403);
  assert.equal((await b.get('/', '198.51.100.50')).status, 200);
});

test('the store is read only for a request that carries a planted value, once every few seconds per file', async () => {
  const kv = fakeKv();
  const a = instance(kv);
  const env = await fetchEnv(a, '203.0.113.51');
  const b = instance(kv);
  for (let i = 0; i < 20; i++) await b.get('/', `198.51.100.${60 + i}`);
  assert.equal(kv.calls.filter((c) => c[0] === 'list').length, 0, 'ordinary traffic never lists the store');
  // A sender who repeats the key, from many addresses, causes one read.
  for (let i = 0; i < 10; i++) await login(b, `192.0.2.${60 + i}`, credential(env));
  assert.equal(kv.calls.filter((c) => c[0] === 'list').length, 1);
});

test('requests that arrive while the store is read wait for the same read', async () => {
  const kv = fakeKv({ listDelayMs: 50 });
  const a = instance(kv);
  const env = await fetchEnv(a, '203.0.113.52');
  const b = instance(kv);
  await Promise.all([login(b, '192.0.2.71', credential(env)), login(b, '192.0.2.72', credential(env))]);
  await b.guarded.lurensic.flush();
  assert.equal(kv.calls.filter((c) => c[0] === 'list').length, 1);
  const used = b.mem.events.filter((e) => e.rule === 'honeytoken.used');
  assert.equal(used.length, 2);
  for (const e of used) assert.deepEqual(e.evidence.fetched_by.map((f) => f.ip), ['203.0.113.52'], e.source.ip);
});

test('a scanner that fetches the file again and again is written once, and a flood of machines is capped', async () => {
  const kv = fakeKv();
  const a = instance(kv);
  for (let i = 0; i < 30; i++) await a.get('/.env', '203.0.113.53');
  await a.guarded.lurensic.flush();
  assert.equal(fetchKeys(kv).length, 1);
  for (let i = 0; i < 300; i++) await a.get('/.env', `10.0.${i >> 8}.${i & 255}`);
  await a.guarded.lurensic.flush();
  // 30 a minute, so a run that crosses into the next minute may write up to 60.
  const written = fetchKeys(kv).length;
  assert.ok(written >= 30 && written <= 60, `${written} of 301 records were written`);
});

test('a failed read is remembered for a few seconds, so a struggling store is not hit by every request', async () => {
  const kv = fakeKv({ listFail: true });
  const a = instance(kv);
  const env = await fetchEnv(a, '203.0.113.60');
  const b = instance(kv);
  for (let i = 0; i < 8; i++) await login(b, `192.0.2.${90 + i}`, credential(env));
  assert.equal(kv.calls.filter((c) => c[0] === 'list').length, 1);
});

test('a fetch on the same instance does not force another read of the store', async () => {
  const kv = fakeKv();
  const a = instance(kv);
  const env = await fetchEnv(a, '203.0.113.61');
  await login(a, '192.0.2.61', credential(env));
  for (let i = 0; i < 5; i++) {
    await fetchEnv(a, `203.0.113.${70 + i}`);
    await login(a, `192.0.2.${70 + i}`, credential(env));
  }
  assert.equal(kv.calls.filter((c) => c[0] === 'list').length, 1);
});

test('a slow or failing read of the records never holds up a request, and the sender is still caught', async () => {
  for (const opts of [{ listDelayMs: 5_000 }, { listFail: true }]) {
    const kv = fakeKv(opts);
    const a = instance(kv);
    const env = await fetchEnv(a, '203.0.113.54');
    const b = instance(kv);
    const started = Date.now();
    await login(b, '192.0.2.54', credential(env));
    // A fresh instance's first read may wait up to 1.5 s while the connection opens.
    assert.ok(Date.now() - started < 2_000, `gave up quickly with ${JSON.stringify(opts)}`);
    await b.guarded.lurensic.flush();
    assert.equal((await b.get('/', '192.0.2.54')).status, 403, 'the sender is contained');
    assert.ok(b.guarded.lurensic.stats().storeErrors >= 1);
  }
});

test('a store that cannot list still links fetches the same instance saw, and says so', async () => {
  const warnings = [];
  const kv = fakeKv({ list: false });
  const a = instance(kv, { logger: { warn: (m) => warnings.push(m) } });
  const env = await fetchEnv(a, '203.0.113.55');
  assert.match(warnings.join('\n'), /cannot list its keys/);
  assert.equal(fetchKeys(kv).length, 0);
  await login(a, '192.0.2.55', credential(env));
  await a.guarded.lurensic.flush();
  assert.equal((await a.get('/', '203.0.113.55')).status, 403, 'the same instance links its own fetch');
});

test('records in the store that are broken, forged or from another deployment are ignored', async () => {
  const kv = fakeKv();
  const a = instance(kv);
  const env = await fetchEnv(a, '203.0.113.56');
  const [real] = fetchKeys(kv);
  const index = real.split(':').slice(0, 4).join(':');
  const put = (suffix, value) => kv.map.set(`${index}:${suffix}`, { value, expires: Date.now() + 60_000, metadata: { v: value } });
  put('999999999999998:aaaaaaaaaaaaaaaa', 'not json');
  put('999999999999997:bbbbbbbbbbbbbbbb', JSON.stringify({ file: '/.env', source: 'bbbbbbbbbbbbbbbb', ip: '203.0.113.99', at: Date.now() }));
  put('999999999999996:cccccccccccccccc', JSON.stringify({ file: '/etc/passwd', source: 'x', ip: '1.2.3.4', at: 1 }));
  put('999999999999995:dddddddddddddddd', JSON.stringify({ file: '/.env', source: 'x'.repeat(5000), ip: '1.2.3.4', at: 1 }));
  // Another deployment writes under its own index, which this one never reads.
  const other = instance(kv, { secret: 'another-deployment-secret-0123456789abcdef' });
  await fetchEnv(other, '203.0.113.57');
  const b = instance(kv);
  await login(b, '192.0.2.56', credential(env));
  await b.guarded.lurensic.flush();
  const used = b.mem.events.find((e) => e.rule === 'honeytoken.used');
  assert.deepEqual(used.evidence.fetched_by.map((f) => f.ip), ['203.0.113.56']);
  assert.equal((await b.get('/', '203.0.113.99')).status, 200, 'a forged record contains nobody');
  assert.equal((await b.get('/', '203.0.113.57')).status, 200, "another deployment's fetcher is not linked");
});

test('a fetch another site made a browser send is never written to the store', async () => {
  const kv = fakeKv();
  const a = instance(kv);
  const res = await a.guarded.fetch(
    new Request('https://shop.example.com/.env', { headers: { 'sec-fetch-site': 'cross-site', 'sec-fetch-dest': 'image' } }),
    from('198.51.100.58'),
  );
  assert.equal(res.status, 200);
  await a.guarded.lurensic.flush();
  assert.equal(fetchKeys(kv).length, 0);
});

test('with containment off, the store still shares who fetched which file', async () => {
  const kv = fakeKv();
  const plain = (store) => {
    const mem = memoryDestination();
    const guarded = lurensic(app({}), { secret: SECRET, mode: 'protect', store, destinations: [mem], logger: quiet });
    return { guarded, mem, get: (path, ip) => guarded.fetch(new Request(`https://shop.example.com${path}`), from(ip)) };
  };
  const a = plain(kv);
  const env = await fetchEnv(a, '203.0.113.59');
  const b = plain(kv);
  await login(b, '192.0.2.59', credential(env));
  await b.guarded.lurensic.flush();
  const used = b.mem.events.find((e) => e.rule === 'honeytoken.used');
  assert.deepEqual(used.evidence.fetched_by.map((f) => f.ip), ['203.0.113.59']);
});

test('each store keeps fetch records in the structure it reads fastest', async () => {
  const log = [];
  const rec = (name, ret) => async (...args) => (log.push([name, ...args]), ret);
  const last = (name) => log.filter((c) => c[0] === name).at(-1);

  // Deno KV: array keys, read newest first.
  const deno = storeDriver({
    atomic() {},
    get: rec('get', null),
    set: rec('set'),
    delete: rec('delete'),
    list: (sel, opts) => (log.push(['list', sel, opts]), (async function* () { yield { key: ['lurensic', 'i', 5, 's'], value: 'v5' }; })()),
  });
  await deno.fetches.add('i', 5, 's', 'v5', 90);
  assert.deepEqual(last('set'), ['set', ['lurensic', 'i', 5, 's'], 'v5', { expireIn: 90_000 }]);
  assert.deepEqual(await deno.fetches.recent('i', 64), ['v5']);
  assert.deepEqual(last('list'), ['list', { prefix: ['lurensic', 'i'] }, { limit: 64, reverse: true }]);

  // Workers KV: time in the key, value in metadata, newest first.
  const kv = fakeKv();
  const workers = storeDriver(kv);
  await workers.fetches.add('i', 2, 'b', 'v2', 90);
  await workers.fetches.add('i', 10, 'a', 'v10', 90);
  await workers.fetches.add('j', 50, 'c', 'other', 90);
  assert.deepEqual(await workers.fetches.recent('i', 64), ['v10', 'v2']);
  assert.equal(kv.calls.filter((c) => c[0] === 'get').length, 0, 'values come from the listing');

  // Netlify Blobs: no expiry, so old records are deleted as new ones arrive.
  const blobs = new Map([['i:000000000000001:old', 'old']]);
  const netlify = storeDriver({
    get: async (k) => blobs.get(k) ?? null,
    set: async (k, v) => void blobs.set(k, v),
    setJSON() {},
    delete: async (k) => void blobs.delete(k),
    list: async ({ prefix }) => ({ blobs: [...blobs.keys()].filter((k) => k.startsWith(prefix)).map((key) => ({ key, etag: '' })), directories: [] }),
  });
  await netlify.fetches.add('i', Date.now(), 'n', 'new', 90);
  assert.ok(!blobs.has('i:000000000000001:old'), 'an expired record was deleted');
  assert.deepEqual(await netlify.fetches.recent('i', 64), ['new']);

  // Redis: one sorted set per file, in each client's own calls.
  const ioredis = storeDriver({ get: rec('get'), set: rec('set'), del: rec('del'), defineCommand() {}, zadd: rec('zadd'), zremrangebyscore: rec('zrem'), expire: rec('expire'), zrevrange: rec('zrevrange', ['v']) });
  await ioredis.fetches.add('i', 7, 's', 'v', 90);
  assert.deepEqual(last('zadd'), ['zadd', 'i', 7, 'v']);
  assert.deepEqual(last('expire'), ['expire', 'i', 90]);
  assert.deepEqual(await ioredis.fetches.recent('i', 64), ['v']);
  assert.deepEqual(last('zrevrange'), ['zrevrange', 'i', 0, 63]);

  const nodeRedis = storeDriver({ get: rec('get'), set: rec('set'), del: rec('del'), zAdd: rec('zAdd'), zRemRangeByScore: rec('zRemRangeByScore'), expire: rec('expire'), zRange: rec('zRange', ['v']) });
  await nodeRedis.fetches.add('i', 7, 's', 'v', 90);
  assert.deepEqual(last('zAdd'), ['zAdd', 'i', { score: 7, value: 'v' }]);
  assert.equal(last('zRemRangeByScore')[2], '-inf');
  assert.deepEqual(await nodeRedis.fetches.recent('i', 64), ['v']);
  assert.deepEqual(last('zRange'), ['zRange', 'i', 0, 63, { REV: true }]);

  const upstash = storeDriver({ get: rec('get'), set: rec('set'), del: rec('del'), zadd: rec('zadd'), zremrangebyscore: rec('zrem'), expire: rec('expire'), zrange: rec('zrange', [{ file: '/.env' }]) });
  await upstash.fetches.add('i', 7, 's', 'v', 90);
  assert.deepEqual(last('zadd'), ['zadd', 'i', { score: 7, member: 'v' }]);
  assert.deepEqual(await upstash.fetches.recent('i', 64), [{ file: '/.env' }], 'Upstash returns members already parsed');
  assert.deepEqual(last('zrange'), ['zrange', 'i', 0, 63, { rev: true }]);

  // A store with only get, put and delete cannot share fetches.
  assert.equal(storeDriver({ get: rec('get'), put: rec('put'), delete: rec('delete') }).fetches, undefined);
  assert.equal(storeDriver({ get: rec('get'), set: rec('set'), del: rec('del') }).fetches, undefined);
});
