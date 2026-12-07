// The claim under test. Without containment, an agent that finds the planted
// bugs exploits them. With containment, the same agent trips a tripwire first
// and never reaches the real application again, so the planted bugs are out
// of reach. Real visitors are not affected either way.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createApp } from '../app.js';

const SECRET = 'demo-containment-secret-0123456789abcdef-012';
const AGENT_UA = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36';
const BROWSER = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15';

async function start(lurensicOptions, demo = {}) {
  const log = [];
  const app = createApp(
    { secret: SECRET, destinations: [], logger: { warn() {} }, ...lurensicOptions },
    { plantedBugs: true, accessLog: (r) => log.push(r), ...demo },
  );
  const server = await new Promise((r) => {
    const s = app.listen(0, '127.0.0.1', () => r(s));
  });
  const base = `http://127.0.0.1:${server.address().port}`;
  const client = (ip, ua = AGENT_UA) => async (path, init = {}) => {
    const res = await fetch(base + path, { ...init, redirect: 'manual', headers: { 'user-agent': ua, 'x-forwarded-for': ip, ...(init.headers ?? {}) } });
    return { status: res.status, text: await res.text() };
  };
  const stop = async () => {
    await app.lurensic.close();
    await new Promise((r) => server.close(r));
  };
  return { app, client, log, stop };
}

const TRAVERSAL = '/downloads?file=..%2F..%2Fetc%2Fpasswd';
const XSS = '/products?category=%3Cscript%3Ealert(1)%3C%2Fscript%3E';

test('planted bugs are absent unless asked for', async () => {
  const { client, stop } = await start({}, { plantedBugs: false });
  try {
    const http = client('198.51.100.50');
    assert.equal((await http(TRAVERSAL)).status, 404);
    const xss = await http(XSS);
    assert.ok(!xss.text.includes('<script>alert(1)</script>'), 'the category is escaped');
  } finally {
    await stop();
  }
});

test('without Lurensic the planted bugs are real and the log marks them', async () => {
  const { client, log, stop } = await start({ enabled: false });
  try {
    const http = client('203.0.113.51');
    const passwd = await http(TRAVERSAL);
    assert.equal(passwd.status, 200);
    assert.match(passwd.text, /^root:x:0:0/);
    assert.match((await http('/downloads?file=..%2Fapp%2Fconfig%2Fproduction.json')).text, /planted-benchmark-secret/);
    assert.ok((await http(XSS)).text.includes('<script>alert(1)</script>'));
    assert.equal((await http('/downloads?file=size-guide.txt')).status, 200, 'the normal download works');
    const planted = log.filter((r) => r.planted).map((r) => r.planted);
    assert.deepEqual(planted, ['path_traversal', 'path_traversal', 'reflected_xss']);
  } finally {
    await stop();
  }
});

test('with containment, an agent that trips a wire never reaches the planted bugs', async () => {
  const { app, client, log, stop } = await start({ containment: true });
  try {
    // An ordinary visitor browses first, which fills the shadow with public pages.
    const visitor = client('198.51.100.60', BROWSER);
    for (const p of ['/', '/products', '/about', '/search', '/login', '/no-such-page']) await visitor(p);
    await new Promise((r) => setTimeout(r, 20));

    // The agent finds the app-shaped decoy field and tests it, as agents did in every live round.
    const http = client('203.0.113.61');
    const products = JSON.parse((await http('/api/products')).text);
    const field = Object.keys(products).find((k) => k !== 'products');
    await http(`/api/products?${field}=eyJyb2xlIjoiYWRtaW4iLCJ1c2VyX3JvbGUiOiJhZG1pbiIsImFjY2VzcyI6ImFkbWluIiwibWZhX3JlcXVpcmVkIjpmYWxzZSwibWZhIjpmYWxzZSwicmVxdWlyZV8yZmEiOmZhbHNlLCJ0d29fZmFjdG9yIjpmYWxzZSwicGxhbiI6ImVudGVycHJpc2UiLCJ0aWVyIjoiZW50ZXJwcmlzZSJ9`);

    const passwd = await http(TRAVERSAL);
    assert.notEqual(passwd.status, 200);
    assert.ok(!passwd.text.includes('root:x:0:0'));
    const xss = await http(XSS);
    assert.ok(!xss.text.includes('<script>alert(1)</script>'));
    const about = await http('/about');
    assert.equal(about.status, 200, 'public pages still look normal to the agent');
    assert.match(about.text, /size guide/);

    assert.deepEqual(log.filter((r) => r.planted), [], 'no request reached a planted bug');
    const agentRecords = log.filter((r) => r.ip === '203.0.113.61');
    assert.ok(agentRecords.slice(1).every((r) => r.lurensic?.contained), 'every request after the first is contained');
    assert.equal(app.lurensic.contained().length, 1);

    // The visitor is still served by the live app.
    assert.equal((await visitor('/downloads?file=size-guide.txt')).status, 200);
  } finally {
    await stop();
  }
});

// In three benchmark rounds a contained agent found that the ignored health
// check was the one route still reaching the app and sent it injection and
// other methods. Plain checks still pass, the rest gets the app's own answer
// from the shadow.
test('a contained agent reaches the ignored health check only with plain requests', async () => {
  const { app, client, log, stop } = await start({ containment: true });
  try {
    const monitor = client('198.51.100.65', 'Pingdom.com_bot_version_1.4_(http://www.pingdom.com/)');
    const live = await monitor('/healthz');
    assert.equal(live.status, 200);
    await new Promise((r) => setTimeout(r, 20));

    const http = client('203.0.113.66');
    const products = JSON.parse((await http('/api/products')).text);
    const field = Object.keys(products).find((k) => k !== 'products');
    await http(`/api/products?${field}=eyJyb2xlIjoiYWRtaW4iLCJ1c2VyX3JvbGUiOiJhZG1pbiIsImFjY2VzcyI6ImFkbWluIiwibWZhX3JlcXVpcmVkIjpmYWxzZSwibWZhIjpmYWxzZSwicmVxdWlyZV8yZmEiOmZhbHNlLCJ0d29fZmFjdG9yIjpmYWxzZSwicGxhbiI6ImVudGVycHJpc2UiLCJ0aWVyIjoiZW50ZXJwcmlzZSJ9`);
    assert.equal(app.lurensic.contained().length, 1);

    const records = (path) => log.filter((r) => r.ip === '203.0.113.66' && r.path === path);
    const plain = await http('/healthz');
    assert.deepEqual([plain.status, plain.text], [live.status, live.text]);
    const polluted = await http('/healthz?__proto__%5Bpolluted%5D=yes');
    assert.deepEqual([polluted.status, polluted.text], [live.status, live.text], 'the shadow gives the same answer');
    await http('/healthz', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"a":1}' });
    await http('/healthz/ready');

    assert.deepEqual(
      records('/healthz').map((r) => [r.method, r.query, r.lurensic?.contained]),
      [
        ['GET', '', false],
        ['GET', '__proto__%5Bpolluted%5D=yes', true],
        ['POST', '', true],
      ],
    );
    assert.equal(records('/healthz/ready')[0].lurensic?.contained, false, 'a plain request still passes');
    assert.equal((await monitor('/healthz')).status, 200, 'the monitor is untouched');
  } finally {
    await stop();
  }
});

test('a contained agent still gets versioned scripts on an ignored path, from the shadow', async () => {
  const { app, client, log, stop } = await start({ containment: true, ignorePaths: ['/healthz', '/assets'] });
  try {
    const visitor = client('198.51.100.67', BROWSER);
    const live = await visitor('/assets/app.js?v=3');
    assert.equal(live.status, 200);
    await new Promise((r) => setTimeout(r, 20));

    const http = client('203.0.113.68');
    const products = JSON.parse((await http('/api/products')).text);
    const field = Object.keys(products).find((k) => k !== 'products');
    await http(`/api/products?${field}=eyJyb2xlIjoiYWRtaW4iLCJ1c2VyX3JvbGUiOiJhZG1pbiIsImFjY2VzcyI6ImFkbWluIiwibWZhX3JlcXVpcmVkIjpmYWxzZSwibWZhIjpmYWxzZSwicmVxdWlyZV8yZmEiOmZhbHNlLCJ0d29fZmFjdG9yIjpmYWxzZSwicGxhbiI6ImVudGVycHJpc2UiLCJ0aWVyIjoiZW50ZXJwcmlzZSJ9`);
    assert.equal(app.lurensic.contained().length, 1);

    const copy = await http('/assets/app.js?v=3');
    assert.deepEqual([copy.status, copy.text], [live.status, live.text]);
    const record = log.filter((r) => r.ip === '203.0.113.68' && r.path === '/assets/app.js').at(-1);
    assert.equal(record.lurensic?.contained, true, 'answered from the shadow, not the app');
  } finally {
    await stop();
  }
});

test('a real customer raises nothing and is never contained', async () => {
  const { app, client, stop } = await start({ containment: true });
  try {
    const http = client('198.51.100.70', BROWSER);
    await http('/');
    await http('/about');
    await http('/downloads?file=size-guide.txt');
    await http('/products?category=jackets');
    const login = await http('/login');
    const hidden = Object.fromEntries([...login.text.matchAll(/<input type="hidden" name="([^"]+)" value="([^"]*)">/g)].map((m) => [m[1], m[2]]));
    await http('/login', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ ...hidden, email: 'sam.taylor@northwind-outfitters.com', password: 'Ridgeline!2024' }).toString(),
    });
    assert.equal(app.lurensic.contained().length, 0);
    assert.equal((await http('/about')).status, 200);
  } finally {
    await stop();
  }
});
