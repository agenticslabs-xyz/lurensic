// `lurensic doctor` against real Express apps. The most important property is
// that running the doctor never gets its own machine contained.
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, test } from 'node:test';
import express from 'express';
import { blocklistFile, fileDestination, lurensic, runDoctor } from '../dist/index.js';

const SECRET = 'doctor-test-secret-0123456789abcdef-0123456';
const dir = mkdtempSync(join(tmpdir(), 'lurensic-doctor-'));
after(() => rmSync(dir, { recursive: true, force: true }));

async function serve(app) {
  const server = await new Promise((r) => {
    const s = app.listen(0, '127.0.0.1', () => r(s));
  });
  return { url: `http://127.0.0.1:${server.address().port}`, close: () => new Promise((r) => server.close(r)) };
}

const byId = (checks) => Object.fromEntries(checks.map((c) => [c.id, c]));

test('a correct protect-mode setup passes and the doctor is never contained', async () => {
  const events = join(dir, 'events.jsonl');
  const blocklist = join(dir, 'contained.json');
  const mw = lurensic({
    secret: SECRET,
    mode: 'protect',
    containment: true,
    destinations: [fileDestination({ path: events })],
    enforcers: [blocklistFile({ path: blocklist, format: 'json', includePrivate: true })],
    logger: { warn() {} },
  });
  const app = express();
  app.use(express.json());
  app.use(express.urlencoded({ extended: false }));
  app.use(mw);
  app.get('/', (_req, res) => res.send('<!doctype html><html><body>shop</body></html>'));
  const { url, close } = await serve(app);
  try {
    const env = { LURENSIC_SECRET: SECRET, NODE_ENV: 'production' };
    await runDoctor({ url, env });
    await mw.lurensic.flush();
    await new Promise((r) => setTimeout(r, 50));
    const checks = byId(await runDoctor({ url, events, blocklist, env }));
    for (const id of ['secret', 'engine', 'reachable', 'protect', 'body', 'events', 'client_address', 'blocklist']) {
      assert.equal(checks[id]?.status, 'pass', `${id}: ${checks[id]?.message}`);
    }
    assert.match(checks.events.message, /protect mode \(containment shadow/);
    assert.deepEqual(mw.lurensic.contained(), [], 'the doctor never trips a wire');
    const logged = readFileSync(events, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l));
    const doctor = logged.filter((e) => e.source?.user_agent?.startsWith('lurensic-doctor/'));
    assert.ok(doctor.length > 0);
    for (const e of doctor) assert.ok(['bait.path', 'decoy.spec'].includes(e.rule), `the doctor's probes raise only their own events, saw ${e.rule}`);
    for (const e of doctor) assert.notEqual(e.session?.state, 'flagged', 'the doctor is never flagged');
  } finally {
    await close();
    await mw.lurensic.close();
  }
});

test('thirty doctor runs never flag or contain its machine, even on the flagged trigger at the lowest threshold', async () => {
  for (const answer of [200, 401, 404]) {
    const events = join(dir, `events-runs-${answer}.jsonl`);
    const mw = lurensic({
      secret: SECRET,
      mode: 'protect',
      containment: { trigger: 'flagged' },
      thresholds: { suspicious: 10, flagged: 30 },
      decoys: { spec: answer === 200 },
      destinations: [fileDestination({ path: events })],
      logger: { warn() {} },
    });
    const app = express();
    app.use(express.json());
    app.use(express.urlencoded({ extended: false }));
    app.use(mw);
    // Behind a login, missing, or answering everything.
    app.use((_req, res) => res.status(answer).send('app'));
    const { url, close } = await serve(app);
    try {
      const env = { LURENSIC_SECRET: SECRET };
      for (let i = 0; i < 30; i++) await runDoctor({ url, events, env });
      await mw.lurensic.flush();
      await new Promise((r) => setTimeout(r, 50));
      const checks = byId(await runDoctor({ url, events, env }));
      assert.deepEqual(mw.lurensic.contained(), [], `answer ${answer}`);
      assert.equal(checks.signature, undefined, checks.signature?.message);
      const logged = readFileSync(events, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l));
      const doctor = logged.filter((e) => e.source?.user_agent?.startsWith('lurensic-doctor/'));
      assert.ok(doctor.length > 0);
      for (const e of doctor) {
        assert.ok(['bait.path', 'decoy.spec'].includes(e.rule), `answer ${answer} raised ${e.rule}`);
        assert.equal(e.evidence.doctor, true);
        assert.equal(e.session.score, 0);
      }
    } finally {
      await close();
      await mw.lurensic.close();
    }
  }
});

test('the doctor warns when the app does not accept its signature, and skips the spec probes', async () => {
  const events = join(dir, 'events-signature.jsonl');
  const mw = lurensic({ secret: SECRET, mode: 'protect', destinations: [fileDestination({ path: events })], logger: { warn() {} } });
  const app = express();
  let specProbes = 0;
  app.use((req, _res, next) => {
    if (/swagger|openapi|api-docs/i.test(req.path)) specProbes++;
    next();
  });
  app.use(mw);
  app.get('/', (_req, res) => res.send('ok'));
  const { url, close } = await serve(app);
  try {
    const env = { LURENSIC_SECRET: 'another-deployment-secret-0123456789abcdef' };
    await runDoctor({ url, events, env });
    await mw.lurensic.flush();
    await new Promise((r) => setTimeout(r, 50));
    const checks = byId(await runDoctor({ url, events, env }));
    assert.equal(checks.signature?.status, 'warn', JSON.stringify(checks));
    assert.match(checks.signature.fix, /LURENSIC_SECRET/);
    assert.equal(checks.protect.status, 'fail');
    assert.equal(checks.spec, undefined);
    assert.equal(specProbes, 0, 'no spec probes once the .env shows another secret');
  } finally {
    await close();
    await mw.lurensic.close();
  }
});

test('the doctor warns when a form body reaches Lurensic before any parser read it', async () => {
  const events = join(dir, 'events-body.jsonl');
  const mw = lurensic({ secret: SECRET, mode: 'protect', destinations: [fileDestination({ path: events })], logger: { warn() {} } });
  const app = express();
  app.use(express.json());
  app.use(mw);
  app.get('/', (_req, res) => res.send('ok'));
  const { url, close } = await serve(app);
  try {
    const env = { LURENSIC_SECRET: SECRET };
    await runDoctor({ url, events, env });
    await mw.lurensic.flush();
    await new Promise((r) => setTimeout(r, 50));
    const checks = byId(await runDoctor({ url, events, env }));
    assert.equal(checks.body?.status, 'warn', checks.body?.message);
    assert.match(checks.body.message, /the form data body the doctor sent/);
    assert.doesNotMatch(checks.body.message, /JSON/);
    assert.equal(
      checks.body.fix,
      "In Express, if the app's routes read such bodies, mount express.urlencoded({ extended: false }) before Lurensic. If no route reads them, or only one that reads or forwards its own raw body, such as a webhook or a proxy, nothing needs to change.",
    );
    assert.deepEqual(mw.lurensic.contained(), []);
  } finally {
    await close();
    await mw.lurensic.close();
  }
});

test('stray plain text or XML on a correct setup is information, and the probes go out only with an event log', async () => {
  const events = join(dir, 'events-stray.jsonl');
  const mw = lurensic({ secret: SECRET, mode: 'protect', destinations: [fileDestination({ path: events })], logger: { warn() {} } });
  const app = express();
  let probes = 0;
  app.use((req, _res, next) => {
    if (req.path === '/lurensic-doctor') probes++;
    next();
  });
  app.use(express.json());
  app.use(express.urlencoded({ extended: false }));
  app.use(mw);
  app.get('/', (_req, res) => res.send('ok'));
  const { url, close } = await serve(app);
  try {
    const env = { LURENSIC_SECRET: SECRET };
    await runDoctor({ url, env });
    assert.equal(probes, 0, 'no body probes without an event log');
    for (const [type, body] of [['text/plain', 'hello'], ['application/xml', '<a/>']]) {
      await (await fetch(url + '/contact', { method: 'POST', headers: { 'content-type': type }, body })).arrayBuffer();
    }
    await runDoctor({ url, events, env });
    assert.equal(probes, 2);
    await mw.lurensic.flush();
    await new Promise((r) => setTimeout(r, 50));
    const checks = byId(await runDoctor({ url, events, env }));
    assert.equal(checks.body?.status, 'info', checks.body?.message);
    assert.match(checks.body.message, /sent as plain text or XML/);
    assert.match(checks.body.fix, /^If the app's routes read such bodies, mount express\.text\(\) and /);
  } finally {
    await close();
    await mw.lurensic.close();
  }
});

test('a webhook that reads its own raw body is information, while the doctor\'s own probes pass', async () => {
  const events = join(dir, 'events-webhook.jsonl');
  const mw = lurensic({ secret: SECRET, mode: 'protect', destinations: [fileDestination({ path: events })], logger: { warn() {} } });
  const app = express();
  const json = express.json();
  app.use((req, res, next) => (req.path === '/webhook' ? next() : json(req, res, next)));
  app.use(express.urlencoded({ extended: false }));
  app.use(mw);
  app.post('/webhook', express.raw({ type: 'application/json' }), (_req, res) => res.send('ok'));
  app.get('/', (_req, res) => res.send('ok'));
  const { url, close } = await serve(app);
  try {
    await (await fetch(url + '/webhook', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"id":"evt_1"}' })).arrayBuffer();
    const checks = byId(await runDoctor({ url, events, env: { LURENSIC_SECRET: SECRET } }));
    assert.equal(checks.body?.status, 'info', checks.body?.message);
    assert.match(checks.body.message, /expected for a route that reads its own body, such as a webhook/);
    assert.equal(checks.signature, undefined);
  } finally {
    await close();
    await mw.lurensic.close();
  }
});

test('a run with another secret, then one with the right secret, leaves no stale signature warning', async () => {
  const events = join(dir, 'events-switch.jsonl');
  const mw = lurensic({ secret: SECRET, mode: 'protect', destinations: [fileDestination({ path: events })], logger: { warn() {} } });
  const app = express();
  app.use(express.json());
  app.use(express.urlencoded({ extended: false }));
  app.use(mw);
  app.get('/', (_req, res) => res.send('ok'));
  const { url, close } = await serve(app);
  try {
    const wrong = byId(await runDoctor({ url, events, env: { LURENSIC_SECRET: 'another-deployment-secret-0123456789abcdef' } }));
    assert.equal(wrong.protect.status, 'fail');
    assert.match(wrong.protect.message, /does not accept the doctor's signature/);
    const right = byId(await runDoctor({ url, events, env: { LURENSIC_SECRET: SECRET } }));
    assert.equal(right.signature, undefined, right.signature?.message);
    assert.equal(right.protect.status, 'pass');
    assert.equal(right.body?.status, 'pass', right.body?.message);
  } finally {
    await close();
    await mw.lurensic.close();
  }
});

test('without a secret, thirty runs on the flagged trigger at the lowest threshold send nothing and contain no one', async () => {
  const mw = lurensic({ secret: SECRET, mode: 'protect', containment: { trigger: 'flagged' }, thresholds: { suspicious: 10, flagged: 30 }, destinations: [], logger: { warn() {} } });
  const app = express();
  app.use(mw);
  app.use((_req, res) => res.status(401).send('login'));
  const { url, close } = await serve(app);
  try {
    for (let i = 0; i < 30; i++) await runDoctor({ url, env: {} });
    assert.deepEqual(mw.lurensic.contained(), []);
  } finally {
    await close();
    await mw.lurensic.close();
  }
});

test('an app with no JSON parser at all, only a raw webhook, gets advice that leaves the webhook alone', async () => {
  const events = join(dir, 'events-rawonly.jsonl');
  const mw = lurensic({ secret: SECRET, mode: 'protect', destinations: [fileDestination({ path: events })], logger: { warn() {} } });
  const app = express();
  app.use(express.urlencoded({ extended: false }));
  app.use(mw);
  app.post('/webhook', express.raw({ type: 'application/json' }), (req, res) => res.send(req.body.toString('utf8')));
  app.get('/', (_req, res) => res.send('ok'));
  const { url, close } = await serve(app);
  try {
    const checks = byId(await runDoctor({ url, events, env: { LURENSIC_SECRET: SECRET } }));
    assert.equal(checks.body?.status, 'warn', checks.body?.message);
    assert.match(checks.body.message, /the JSON body the doctor sent/);
    assert.match(checks.body.fix, /^In Express, if the app's routes read such bodies, mount express\.json\(\) before Lurensic\./);
    assert.match(checks.body.fix, /req\.rawBody = buf/);
    assert.match(checks.body.fix, /such as a webhook or a proxy, nothing needs to change\.$/);
    const res = await fetch(url + '/webhook', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"id":"evt_1"}' });
    assert.equal(await res.text(), '{"id":"evt_1"}');
  } finally {
    await close();
    await mw.lurensic.close();
  }
});

test('in observe mode the doctor passes a correct setup and warns about a missing form parser', async () => {
  for (const withForm of [true, false]) {
    const events = join(dir, `events-observe-${withForm}.jsonl`);
    const mw = lurensic({ secret: SECRET, mode: 'observe', destinations: [fileDestination({ path: events })], logger: { warn() {} } });
    const app = express();
    app.use(express.json());
    if (withForm) app.use(express.urlencoded({ extended: false }));
    app.use(mw);
    app.get('/', (_req, res) => res.send('ok'));
    const { url, close } = await serve(app);
    try {
      const checks = byId(await runDoctor({ url, events, env: { LURENSIC_SECRET: SECRET } }));
      assert.equal(checks.protect.status, 'info');
      assert.equal(checks.signature, undefined, checks.signature?.message);
      assert.equal(checks.body?.status, withForm ? 'pass' : 'warn', checks.body?.message);
      if (!withForm) assert.match(checks.body.message, /form data/);
    } finally {
      await close();
      await mw.lurensic.close();
    }
  }
});

test('a log that keeps only medium and higher never gives a false body pass', async () => {
  const events = join(dir, 'events-medium.jsonl');
  const mw = lurensic({ secret: SECRET, mode: 'protect', destinations: [fileDestination({ path: events, minSeverity: 'medium' })], logger: { warn() {} } });
  const app = express();
  app.use(express.json());
  app.use(mw);
  app.get('/', (_req, res) => res.send('ok'));
  const { url, close } = await serve(app);
  try {
    const checks = byId(await runDoctor({ url, events, env: { LURENSIC_SECRET: SECRET } }));
    assert.notEqual(checks.body?.status, 'pass', 'the unread form body went to no log');
    assert.equal(checks.events.status, 'warn');
  } finally {
    await close();
    await mw.lurensic.close();
  }
});

test('observe mode is reported as information, not a failure', async () => {
  const mw = lurensic({ secret: SECRET, mode: 'observe', destinations: [], logger: { warn() {} } });
  const app = express();
  app.use(mw);
  app.get('/', (_req, res) => res.send('ok'));
  const { url, close } = await serve(app);
  try {
    const checks = byId(await runDoctor({ url, env: { LURENSIC_SECRET: SECRET } }));
    assert.equal(checks.protect.status, 'info');
  } finally {
    await close();
    await mw.lurensic.close();
  }
});

test('a real leaked .env and a bad secret are failures with a fix', async () => {
  const app = express();
  app.get('/.env', (_req, res) => res.type('text/plain').send('DATABASE_URL=postgres://real\n'));
  app.get('/', (_req, res) => res.send('ok'));
  const { url, close } = await serve(app);
  try {
    const checks = byId(await runDoctor({ url, env: { LURENSIC_SECRET: 'ab'.repeat(32), NODE_ENV: 'production' } }));
    assert.equal(checks.protect.status, 'fail');
    assert.match(checks.protect.fix, /rotate every secret/);
    // Without a usable secret the doctor cannot sign its probes, so it sends none.
    let requests = 0;
    const counting = (input, init) => {
      requests++;
      return fetch(input, init);
    };
    const short = byId(await runDoctor({ url, fetch: counting, env: { LURENSIC_SECRET: 'short', NODE_ENV: 'production' } }));
    assert.equal(short.secret.status, 'fail');
    assert.equal(short.reachable.status, 'warn');
    assert.match(short.reachable.fix, /LURENSIC_SECRET/);
    assert.equal(short.protect, undefined);
    assert.equal(requests, 0);
    const missing = byId(await runDoctor({ env: { NODE_ENV: 'production' } }));
    assert.equal(missing.secret.status, 'fail');
    assert.match(missing.secret.fix, /npx @agenticslabs\/lurensic secret/);
  } finally {
    await close();
  }
});

test('the doctor reports the decoy description, a real spec in its place, or that it is safe to turn on', async () => {
  const spec = { openapi: '3.0.3', info: { title: 'Real API', version: '1' }, paths: {} };
  for (const [decoys, real, status] of [
    [{ spec: true }, false, 'pass'],
    [{}, 'main', 'warn'],
    [{}, 'alias', 'warn'],
    [{}, false, 'info'],
  ]) {
    const mw = lurensic({ secret: SECRET, mode: 'protect', decoys, destinations: [], logger: { warn() {} } });
    const d = lurensic({ secret: SECRET, mode: 'protect', decoys: { spec: true }, destinations: [], logger: { warn() {} } }).lurensic.manifest().decoys;
    const app = express();
    app.use(mw);
    if (real) app.get(real === 'main' ? d.spec_path : d.spec_aliases.at(-1), (_req, res) => res.json(spec));
    app.get('/', (_req, res) => res.send('ok'));
    const { url, close } = await serve(app);
    try {
      const checks = byId(await runDoctor({ url, env: { LURENSIC_SECRET: SECRET } }));
      assert.equal(checks.spec?.status, status, checks.spec?.message);
    } finally {
      await close();
      await mw.lurensic.close();
    }
  }
});

test('the doctor reports host bait, and warns when the app does not use it', async () => {
  const bait = { env: ['DATABASE_URL', 'SHOP_API_KEY'] };
  const run = async (appBait, doctorEnv) => {
    const mw = lurensic({ secret: SECRET, mode: 'protect', decoys: appBait ? { bait: appBait } : {}, destinations: [], logger: { warn() {} } });
    const app = express();
    app.use(mw);
    app.get('/', (_req, res) => res.send('ok'));
    const { url, close } = await serve(app);
    try {
      return byId(await runDoctor({ url, cwd: dir, env: { LURENSIC_SECRET: SECRET, ...doctorEnv } }));
    } finally {
      await close();
      await mw.lurensic.close();
    }
  };
  const none = await run(null, {});
  assert.equal(none.bait.status, 'info');
  assert.match(none.bait.fix, /bait init/);
  assert.equal(none.bait_served, undefined);

  const used = await run(bait, { LURENSIC_BAIT: JSON.stringify(bait) });
  assert.equal(used.bait.status, 'pass', used.bait.message);
  assert.equal(used.protect.status, 'pass', used.protect.message);
  assert.equal(used.bait_served, undefined, 'the app serves the names it was given');

  const ignored = await run(null, { LURENSIC_BAIT: JSON.stringify(bait) });
  assert.equal(ignored.bait_served?.status, 'warn');
  assert.match(ignored.bait_served.fix, /decoys\.bait/);

  const broken = await run(null, { LURENSIC_BAIT: '{"env":["A=1"]}' });
  assert.equal(broken.bait.status, 'warn');
});
