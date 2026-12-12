// A request body that no body parser read before Lurensic ran. Lurensic cannot
// inspect it, so it says once for each kind of body which parser to mount, a
// warning for JSON and forms and information for plain text and XML, and
// writes one `system.body_unread` event for `lurensic doctor`. It only looks
// at the stream, so a parser mounted later, or a webhook reading its own raw
// body, still gets the whole body.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import express from 'express';
import { lurensic, memoryDestination, safeToActOnSubject } from '../dist/index.js';

const SECRET = 'express-test-secret-0123456789abcdef-012345';

async function listen(app) {
  const server = await new Promise((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  return { base: `http://127.0.0.1:${server.address().port}`, close: () => new Promise((r) => server.close(r)) };
}

const settle = () => new Promise((r) => setTimeout(r, 20));

function setup() {
  const mem = memoryDestination();
  const warnings = [];
  const infos = [];
  const mw = lurensic({
    secret: SECRET,
    mode: 'observe',
    destinations: [mem],
    logger: { warn: (m) => warnings.push(m), info: (m) => infos.push(m) },
    subject: () => 'user-7',
  });
  const unread = () => mem.events.filter((e) => e.rule === 'system.body_unread');
  const bodyWarnings = () => warnings.filter((m) => m.includes('body parser'));
  const bodyInfos = () => infos.filter((m) => m.includes('body parser'));
  return { mem, mw, unread, bodyWarnings, bodyInfos };
}

function chunked(text) {
  return {
    body: new ReadableStream({
      start(c) {
        c.enqueue(new TextEncoder().encode(text));
        c.close();
      },
    }),
    duplex: 'half',
  };
}

test('a form body sent to an app that only parses JSON is reported once, and the route still gets it', async () => {
  const { mw, unread, bodyWarnings } = setup();
  const app = express();
  app.use(express.json());
  app.use(mw);
  app.post('/contact', express.urlencoded({ extended: false }), (req, res) => res.json(req.body ?? null));
  const { base, close } = await listen(app);
  const form = { 'content-type': 'application/x-www-form-urlencoded' };
  try {
    for (let i = 0; i < 2; i++) {
      const res = await fetch(`${base}/contact`, { method: 'POST', headers: form, body: "name=x'%20OR%201%3D1--" });
      assert.deepEqual(await res.json(), { name: "x' OR 1=1--" }, 'the route-level parser read the whole body');
    }
    const res = await fetch(`${base}/contact`, { method: 'POST', headers: form, ...chunked('name=chunked') });
    assert.deepEqual(await res.json(), { name: 'chunked' });
    const json = await fetch(`${base}/contact`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"name":"json"}' });
    assert.deepEqual(await json.json(), { name: 'json' });
  } finally {
    await close();
  }
  await settle();
  await mw.lurensic.flush();
  const events = unread();
  assert.equal(events.length, 1, JSON.stringify(events));
  assert.deepEqual(events[0].evidence, { body: 'form' });
  assert.equal(events[0].subject, undefined, 'a setup warning never names whom to act on');
  assert.equal(events[0].source, undefined);
  assert.equal(safeToActOnSubject(events[0]), false);
  assert.equal(bodyWarnings().length, 1, String(bodyWarnings()));
  assert.match(bodyWarnings()[0], /sent as form data .*If the app's routes read forms, mount express\.urlencoded\(\{ extended: false \}\) before Lurensic\. If no route reads them, or only one that reads or forwards its own raw body, such as a webhook or a proxy, nothing needs to change\./);
  await mw.lurensic.close();
});

test('with Lurensic mounted before every parser, each kind is reported once with its own parser', async () => {
  const { mw, unread, bodyWarnings, bodyInfos } = setup();
  const app = express();
  app.use(mw);
  app.use(express.json());
  app.use(express.text({ type: ['text/plain', 'application/xml', 'text/xml'] }));
  app.post('/echo', (req, res) => res.json({ body: req.body ?? null }));
  const { base, close } = await listen(app);
  const send = (type, body) => fetch(`${base}/echo`, { method: 'POST', headers: { 'content-type': type }, body }).then((r) => r.json());
  try {
    assert.deepEqual(await send('application/json', '{"a":1}'), { body: { a: 1 } });
    assert.deepEqual(await send('application/vnd.api+json; charset=utf-8', '{"a":2}'), { body: null });
    assert.deepEqual(await send('text/plain', 'hello'), { body: 'hello' });
    assert.deepEqual(await send('application/xml', '<a/>'), { body: '<a/>' });
    assert.deepEqual(await send('text/xml', '<b/>'), { body: '<b/>' });
  } finally {
    await close();
  }
  await settle();
  await mw.lurensic.flush();
  assert.deepEqual(
    unread().map((e) => e.evidence.body),
    ['json', 'text', 'xml'],
  );
  const w = bodyWarnings();
  assert.equal(w.length, 1, String(w));
  assert.match(w[0], /sent as JSON .*mount express\.json\(\) before Lurensic, and give a webhook that checks a signature its raw body with express\.json\(\{ verify: /);
  // Plain text and XML are information. Most apps never read them.
  const i = bodyInfos();
  assert.equal(i.length, 2, String(i));
  assert.match(i[0], /sent as plain text .*If the app's routes read plain text, mount express\.text\(\) before Lurensic\./);
  assert.match(i[1], /sent as XML .*mount express\.text\(\{ type: \['application\/xml', 'text\/xml'\] \}\) before Lurensic\./);
  await mw.lurensic.close();
});

test('parsed, empty, upload, binary, bodiless and rejected bodies say nothing', async () => {
  const { mw, unread, bodyWarnings } = setup();
  const app = express();
  app.use(express.json());
  app.use(express.urlencoded({ extended: false }));
  app.use(mw);
  app.all('/x', (_req, res) => res.send('ok'));
  app.use((_err, _req, res, _next) => res.status(400).send('bad request'));
  const { base, close } = await listen(app);
  const upload = new FormData();
  upload.append('file', new Blob(['binary']), 'a.bin');
  const cases = [
    { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"a":1}' },
    { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' },
    { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: 'a=1' },
    { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: '' },
    { method: 'POST', headers: { 'content-type': 'text/plain' }, body: '' },
    { method: 'POST', body: upload },
    // Types the advised parsers do not read by default, so advice would not help.
    { method: 'POST', headers: { 'content-type': 'application/vnd.api+json' }, body: '{"a":1}' },
    { method: 'POST', headers: { 'content-type': 'application/reports+json' }, body: '[{"a":1}]' },
    { method: 'POST', headers: { 'content-type': 'application/soap+xml' }, body: '<a/>' },
    { method: 'POST', headers: { 'content-type': 'application/octet-stream' }, body: 'binary' },
    { method: 'POST', headers: { 'content-type': 'image/png' }, body: 'binary' },
    { method: 'POST', body: new TextEncoder().encode('no content type') },
    { method: 'GET' },
    { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"broken":' },
  ];
  try {
    for (const init of cases) await (await fetch(`${base}/x`, init)).arrayBuffer();
  } finally {
    await close();
  }
  await settle();
  await mw.lurensic.flush();
  assert.deepEqual(unread(), []);
  assert.deepEqual(bodyWarnings(), []);
  await mw.lurensic.close();
});

test('a webhook that reads its own raw body keeps all of it, and a forged doctor header is an ordinary body', async () => {
  const { mw, unread, bodyWarnings } = setup();
  const app = express();
  const json = express.json();
  // JSON is parsed everywhere except the webhook, which checks a signature on the raw bytes.
  app.use((req, res, next) => (req.path === '/webhook' ? next() : json(req, res, next)));
  app.use(express.urlencoded({ extended: false }));
  app.use(mw);
  app.post('/webhook', express.raw({ type: 'application/json' }), (req, res) => res.send(Buffer.isBuffer(req.body) ? req.body.toString('utf8') : 'not raw'));
  app.post('/api', (req, res) => res.json(req.body ?? null));
  const { base, close } = await listen(app);
  const payload = '{"id":"evt_1","amount":  42}';
  try {
    for (let i = 0; i < 3; i++) {
      const headers = { 'content-type': 'application/json', ...(i === 2 && { 'x-lurensic-doctor': `v1.${Date.now()}.${'0'.repeat(32)}` }) };
      const res = await fetch(`${base}/webhook`, { method: 'POST', headers, body: payload });
      assert.equal(await res.text(), payload, 'the webhook gets its raw bytes unchanged');
    }
    const api = await fetch(`${base}/api`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"a":1}' });
    assert.deepEqual(await api.json(), { a: 1 });
  } finally {
    await close();
  }
  await settle();
  await mw.lurensic.flush();
  const events = unread();
  assert.equal(events.length, 1, JSON.stringify(events));
  assert.deepEqual(events[0].evidence, { body: 'json' }, 'never marked as the doctor without a valid signature');
  assert.equal(bodyWarnings().length, 1);
  assert.match(bodyWarnings()[0], /nothing needs to change/);
  await mw.lurensic.close();
});
