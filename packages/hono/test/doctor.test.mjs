// `lurensic doctor` against a Hono app. The fetch adapter must pass the same
// path and query the doctor signs, so its probes never score here either.
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, test } from 'node:test';
import { Hono } from 'hono';
import { fileDestination, lurensic, runDoctor } from '../dist/index.js';

const SECRET = 'hono-adapter-secret-0123456789abcdef-012345';
const dir = mkdtempSync(join(tmpdir(), 'lurensic-hono-doctor-'));
after(() => rmSync(dir, { recursive: true, force: true }));

test('thirty doctor runs against Hono never flag or contain its machine on the flagged trigger', async () => {
  for (const answer of [200, 401, 404]) {
    const events = join(dir, `events-${answer}.jsonl`);
    const mw = lurensic({
      secret: SECRET,
      mode: 'protect',
      containment: { trigger: 'flagged' },
      thresholds: { suspicious: 10, flagged: 30 },
      decoys: { spec: answer === 200 },
      destinations: [fileDestination({ path: events })],
      logger: { warn() {} },
    });
    const app = new Hono();
    app.use(mw);
    app.all('*', (c) => c.text('app', answer));
    // The doctor's requests go straight to the app, from one machine.
    const f = (input, init) => app.request(String(input), init, { remoteAddr: { hostname: '198.51.100.20', port: 40000 } });
    try {
      const env = { LURENSIC_SECRET: SECRET };
      let checks;
      for (let i = 0; i < 30; i++) checks = await runDoctor({ url: 'http://shop.test', events, fetch: f, env });
      const byId = Object.fromEntries(checks.map((c) => [c.id, c]));
      assert.equal(byId.signature, undefined, byId.signature?.message);
      assert.equal(byId.body?.status, 'pass', byId.body?.message);
      assert.deepEqual(mw.lurensic.contained(), [], `answer ${answer}`);
      const doctor = readFileSync(events, 'utf8')
        .split('\n')
        .filter(Boolean)
        .map((l) => JSON.parse(l))
        .filter((e) => e.source?.user_agent?.startsWith('lurensic-doctor/'));
      assert.ok(doctor.length >= 30, `answer ${answer} logged ${doctor.length}`);
      for (const e of doctor) {
        assert.ok(['bait.path', 'decoy.spec'].includes(e.rule), `answer ${answer} raised ${e.rule}`);
        assert.equal(e.evidence.doctor, true);
        assert.equal(e.session.score, 0);
      }
    } finally {
      await mw.lurensic.close();
    }
  }
});
