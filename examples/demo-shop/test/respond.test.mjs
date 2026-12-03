// The demo shop acting on Lurensic's events through onDetect, as a developer
// would. A tripwire blocks the sender's address, and locks the account only
// when safeToActOnSubject allows it. A machine that fetched the file a used
// key came from is blocked too.
import assert from 'node:assert/strict';
import http from 'node:http';
import { after, before, test } from 'node:test';
import { memoryDestination } from '@agenticslabs/lurensic-express';
import { createApp } from '../app.js';

const BROWSER = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15';
const AGENT_UA = 'python-httpx/0.27';

let base;
let server;
let app;
const access = [];

before(async () => {
  app = createApp(
    { secret: 'demo-shop-respond-secret-0123456789abcdef-012', destinations: [memoryDestination()], logger: { warn() {} } },
    { respond: true, accessLog: (r) => access.push(r) },
  );
  server = await new Promise((r) => {
    const s = app.listen(0, '127.0.0.1', () => r(s));
  });
  base = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
  await app.lurensic.close();
  await new Promise((r) => server.close(r));
});

const send = (path, ip, ua, init = {}) =>
  fetch(base + path, { ...init, headers: { 'user-agent': ua, 'x-forwarded-for': ip, ...(init.headers ?? {}) }, redirect: 'manual' });

async function signIn(ip) {
  const res = await send('/login', ip, BROWSER, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ email: 'sam.taylor@northwind-outfitters.com', password: 'Ridgeline!2024' }).toString(),
  });
  assert.equal(res.status, 303);
  return res.headers.get('set-cookie').split(';')[0];
}

test('a tripwire blocks the attacker while real customers carry on', async () => {
  const route = app.lurensic.manifest().decoys.routes[0];
  assert.equal((await send('/', '203.0.113.80', AGENT_UA)).status, 200);
  await send(route, '203.0.113.80', AGENT_UA);
  await app.lurensic.flush();
  const after = await send('/', '203.0.113.80', AGENT_UA);
  assert.equal(after.status, 403);
  assert.equal((await send('/', '198.51.100.80', BROWSER)).status, 200);
  assert.ok(access.some((a) => a.blocked === 'decoy.route' && a.ip === '203.0.113.80'));
});

/**
 * A request as a browser sends it. Node's fetch adds `Sec-Fetch-Mode: cors`
 * to everything, which no browser sends for a link, so this uses node:http.
 */
function browse(path, ip, ua, headers) {
  return new Promise((resolve, reject) => {
    const r = http.request(base + path, { headers: { 'user-agent': ua, 'x-forwarded-for': ip, ...headers } }, (res) => {
      res.resume();
      res.on('end', () => resolve(res.statusCode));
    });
    r.on('error', reject);
    r.end();
  });
}

test('a signed-in visitor who opens a crafted link keeps their account and address', async () => {
  const env = await (await send('/.env', '203.0.113.60', 'curl/8.9')).text();
  const key = env.split(/[^A-Za-z0-9]+/).find((w) => w.length >= 24 && w.length <= 48 && !/^[0-9a-f]+$/.test(w));
  const param = app.lurensic.manifest().decoys.debug_param;
  const OLD_SAFARI = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/15.6 Safari/605.1.15';
  const MAIL_APP = { 'sec-fetch-site': 'none', 'sec-fetch-mode': 'navigate', 'sec-fetch-dest': 'document', 'sec-fetch-user': '?1' };
  const visits = [
    ['a planted key in a link from an email or chat app', `/search?q=${key}`, BROWSER, MAIL_APP],
    ['the decoy parameter in a link from an email or chat app', `/account?${param}=1`, BROWSER, MAIL_APP],
    ['a planted key in a link, in a browser from before Fetch Metadata', `/search?q=${key}`, OLD_SAFARI, {}],
  ];
  let n = 61;
  for (const [what, link, ua, headers] of visits) {
    const ip = `198.51.100.${n++}`;
    const cookie = await signIn(ip);
    await browse(link, ip, ua, { cookie, ...headers });
    await app.lurensic.flush();
    assert.equal((await send('/api/me', '192.0.2.61', BROWSER, { headers: { cookie } })).status, 200, `${what} locked the account`);
    assert.equal((await send('/', ip, BROWSER)).status, 200, `${what} blocked the address`);
  }
});

test('a visitor lured by another site keeps their account and address, and a scripted attack locks the account', async () => {
  const cookie = await signIn('198.51.100.81');
  const field = app.lurensic.manifest().decoys.json_field;
  const param = app.lurensic.manifest().decoys.debug_param;

  // Another site sends the signed-in visitor to a link carrying the decoy parameter.
  await send(`/account?${param}=1`, '198.51.100.82', BROWSER, {
    headers: { cookie, 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'navigate' },
  });
  await app.lurensic.flush();
  assert.equal((await send('/api/me', '198.51.100.81', BROWSER, { headers: { cookie } })).status, 200, 'the account is not locked');
  assert.equal((await send('/', '198.51.100.82', BROWSER)).status, 200, 'the lured address is not blocked');

  // A script using the stolen session changes the decoy field.
  await send('/api/me', '203.0.113.83', AGENT_UA, {
    method: 'PATCH',
    headers: { cookie, 'content-type': 'application/json' },
    body: JSON.stringify({ [field]: 'eyJyb2xlIjoiYWRtaW4iLCJ1c2VyX3JvbGUiOiJhZG1pbiIsImFjY2VzcyI6ImFkbWluIiwibWZhX3JlcXVpcmVkIjpmYWxzZSwibWZhIjpmYWxzZSwicmVxdWlyZV8yZmEiOmZhbHNlLCJ0d29fZmFjdG9yIjpmYWxzZSwicGxhbiI6ImVudGVycHJpc2UiLCJ0aWVyIjoiZW50ZXJwcmlzZSJ9' }),
  });
  await app.lurensic.flush();
  assert.equal((await send('/api/me', '198.51.100.81', BROWSER, { headers: { cookie } })).status, 401, 'the account is locked');
  assert.equal((await send('/', '198.51.100.81', BROWSER)).status, 200, 'the real visitor address is not blocked');
});

test('the machine that fetched the fake .env is blocked when its key is used from another address', async () => {
  const env = await (await send('/.env', '203.0.113.90', 'curl/8.9')).text();
  // A shopper who only browsed, and a browser another site sent to the file.
  assert.equal((await send('/', '198.51.100.90', BROWSER)).status, 200);
  await send('/.env', '198.51.100.91', BROWSER, { headers: { 'sec-fetch-site': 'cross-site', 'sec-fetch-dest': 'image' } });
  const secret = env.split(/[^A-Za-z0-9]+/).find((w) => w.length >= 24 && w.length <= 48 && !/^[0-9a-f]+$/.test(w));
  await send('/login', '192.0.2.90', AGENT_UA, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ email: 'admin@northwind-outfitters.com', password: secret }).toString(),
  });
  await app.lurensic.flush();
  assert.equal((await send('/', '192.0.2.90', AGENT_UA)).status, 403, 'the sender is blocked');
  assert.equal((await send('/', '203.0.113.90', 'curl/8.9')).status, 403, 'the fetcher is blocked');
  assert.ok(access.some((a) => a.blocked === 'honeytoken.used' && a.ip === '203.0.113.90'));
  assert.equal((await send('/', '198.51.100.90', BROWSER)).status, 200, 'the shopper is not');
  assert.equal((await send('/', '198.51.100.91', BROWSER)).status, 200, 'the lured browser is not');
});
