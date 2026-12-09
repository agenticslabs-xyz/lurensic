// Add-ons through the Node layer. A toy add-on plants one line in the fake
// .env, watches for its value and answers one route of its own. The tests
// assert on the events, so a stale engine build fails them.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { Lurensic, memoryDestination } from '../dist/index.js';

const SECRET = 'extensions-test-secret-0123456789abcdef-01';
const quiet = { warn() {} };

const request = (ip, path = '/', headers = [], query = '') => ({
  ip,
  method: 'GET',
  host: 'shop.example.com',
  path,
  query,
  headers: [['user-agent', 'curl/8.9'], ...headers],
});

function toy({ contain = true, log } = {}) {
  const state = { key: '', ctx: null };
  return {
    state,
    ext: {
      name: 'toy',
      setup(ctx) {
        state.ctx = ctx;
        state.key = `tk_${ctx.derive('toy/key').value.slice(0, 32)}`;
        log?.push('setup');
        return { env: [['TOY_SIGNING_KEY', state.key]] };
      },
      inspect(req) {
        if (req.query === `k=${state.key}`) return { rule: 'honeytoken.used', plantedIn: '/.env', location: 'query', contain };
        const used = req.headers.find(([k, v]) => k === 'x-toy-key' && v === state.key);
        if (!used) return null;
        return { rule: 'honeytoken.used', evidence: { key: `${state.key.slice(0, 6)}...` }, plantedIn: '/.env', location: 'header', contain };
      },
      respond(req) {
        return req.path === '/toy/login' ? { status: 401, headers: [['content-type', 'application/json']], body: '{"error":"bad signature"}' } : null;
      },
    },
  };
}

function guard(ext, extra = {}) {
  const mem = memoryDestination();
  const k = new Lurensic({ secret: SECRET, mode: 'protect', containment: true, destinations: [mem], logger: quiet, extensions: [ext], ...extra });
  return { k, mem };
}

const fakeEnv = (k, ip) => {
  const v = k.inspect(request(ip, '/.env'));
  assert.equal(v.action.type, 'respond');
  return v.action.body;
};

test('derive is stable for one secret and differs between secrets', () => {
  const a = toy();
  const b = toy();
  const c = toy();
  guard(a.ext);
  guard(b.ext);
  guard(c.ext, { secret: `${SECRET}-other` });
  assert.match(a.state.key, /^tk_[0-9a-f]{32}$/);
  assert.equal(a.state.key, b.state.key);
  assert.notEqual(a.state.key, c.state.key);
});

test('the add-on line appears in the fake .env', () => {
  const t = toy();
  const { k } = guard(t.ext);
  const env = fakeEnv(k, '8.8.8.8');
  assert.ok(env.includes(`TOY_SIGNING_KEY=${t.state.key}\n`), env);
});

test('a machine that fetched the bait and uses the key is reported and contained', async () => {
  const t = toy();
  const { k, mem } = guard(t.ext);
  fakeEnv(k, '8.8.8.8');
  const v = k.inspect(request('8.8.8.8', '/api/orders', [['x-toy-key', t.state.key]]));
  assert.equal(v.contained, true);
  assert.equal(v.action.type, 'respond', 'the tripping request never reaches the app');
  assert.ok(v.rules.includes('honeytoken.used'));
  assert.equal(v.containment[0]?.target, '8.8.8.8');
  await k.flush();
  const used = mem.events.find((e) => e.rule === 'honeytoken.used');
  assert.ok(used, JSON.stringify(mem.events.map((e) => e.rule)));
  assert.equal(used.evidence.extension, 'toy');
  assert.ok(!JSON.stringify(used).includes(t.state.key), 'the full key never reaches the event');
  assert.equal(k.inspect(request('8.8.8.8', '/')).contained, true);
  await k.close();
});

test('a real visitor sent the key by a crafted link is reported but not contained', async () => {
  const t = toy();
  const { k, mem } = guard(t.ext);
  const browser = [
    ['sec-fetch-site', 'cross-site'],
    ['sec-fetch-mode', 'navigate'],
    ['sec-fetch-dest', 'document'],
  ];
  const v = k.inspect(request('1.1.1.1', '/api/orders', browser, `k=${t.state.key}`));
  assert.equal(v.contained, false);
  assert.equal(k.inspect(request('1.1.1.1', '/')).contained, false);
  await k.flush();
  assert.ok(mem.events.some((e) => e.rule === 'honeytoken.used'), 'still reported');
  await k.close();
});

test('a detection without proof is reported but never contains', async () => {
  const t = toy({ contain: false });
  const { k, mem } = guard(t.ext);
  fakeEnv(k, '8.8.8.8');
  const v = k.inspect(request('8.8.8.8', '/api/orders', [['x-toy-key', t.state.key]]));
  assert.equal(v.contained, false);
  await k.flush();
  assert.ok(mem.events.some((e) => e.rule === 'honeytoken.used'));
  await k.close();
});

test('a report with no request names and contains the machine that fetched the bait', async () => {
  const t = toy();
  const { k, mem } = guard(t.ext);
  fakeEnv(k, '8.8.4.4');
  t.state.ctx.report({ rule: 'honeytoken.used', evidence: { seen: 'on chain' }, plantedIn: '/.env', contain: true });
  assert.equal(k.inspect(request('8.8.4.4', '/')).contained, true);
  await k.flush();
  const used = mem.events.find((e) => e.rule === 'honeytoken.used');
  assert.equal(used?.evidence.seen, 'on chain');
  await k.close();
});

test('an add-on answers its own route in protect mode only', () => {
  const t = toy();
  const { k } = guard(t.ext);
  const v = k.inspect(request('9.9.9.9', '/toy/login'));
  assert.equal(v.action.type, 'respond');
  assert.equal(v.action.status, 401);
  assert.equal(k.inspect(request('9.9.9.9', '/other')).action.type, 'pass');
  const o = toy();
  const { k: observe } = guard(o.ext, { mode: 'observe' });
  assert.equal(observe.inspect(request('9.9.9.9', '/toy/login')).action.type, 'pass');
});

test('an add-on that throws is skipped and requests pass on', () => {
  const warnings = [];
  const broken = {
    name: 'broken',
    inspect() {
      throw new Error('boom');
    },
    respond() {
      throw new Error('boom');
    },
  };
  const failsToStart = {
    name: 'no-start',
    setup() {
      throw new Error('no');
    },
    respond: () => ({ status: 200, body: 'should not answer' }),
  };
  const infos = [];
  const k = new Lurensic({ secret: SECRET, mode: 'protect', destinations: [], logger: { warn: (m) => warnings.push(m), info: (m) => infos.push(m) }, extensions: [broken, failsToStart] });
  assert.equal(k.isEnabled, true);
  // The startup line names the add-ons that started, and only those.
  assert.ok(infos[0]?.endsWith(' Add-ons: broken.'), infos[0]);
  const v = k.inspect(request('9.9.9.9', '/'));
  assert.equal(v.action.type, 'pass');
  assert.ok(warnings.some((w) => w.includes('no-start add-on failed to start')), warnings.join('\n'));
  assert.ok(warnings.some((w) => w.includes('broken add-on')), warnings.join('\n'));
});

test('bad .env lines from an add-on are left out without disabling Lurensic', () => {
  const warnings = [];
  const bad = { name: 'bad', setup: () => ({ env: [['1BAD NAME', 'x']] }) };
  const k = new Lurensic({ secret: SECRET, mode: 'protect', destinations: [], logger: { warn: (m) => warnings.push(m) }, extensions: [bad] });
  assert.equal(k.isEnabled, true);
  assert.ok(!fakeEnv(k, '8.8.8.8').includes('1BAD'));
  assert.ok(warnings.some((w) => w.includes('were refused')), warnings.join('\n'));
});

test('a rebuilt engine keeps the add-on lines and runs setup only once', () => {
  const log = [];
  const t = toy({ log });
  const { k } = guard(t.ext);
  // Simulate the engine being dropped after an internal error.
  k.core = null;
  k.lastRebuild = 0;
  const env = fakeEnv(k, '8.8.8.8');
  assert.ok(env.includes(`TOY_SIGNING_KEY=${t.state.key}`), env);
  assert.deepEqual(log, ['setup']);
});
