// inspectOutput, the host's check of what its AI agent wrote. It reports an
// agent canary in a reply or a tool call with canary.leaked and returns what it
// found. It never blocks, never throws, and never names the conversation's
// account as the subject, since that account may be the victim of an
// injection the agent read.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { formatSlack, Lurensic, lurensic, memoryDestination, safeToActOnSubject, wasLured } from '../dist/index.js';

const SECRET = 'node-output-test-secret-0123456789abcdef-0123';
const quiet = { warn() {} };

function guard(extra = {}) {
  const mem = memoryDestination();
  const detected = [];
  const k = new Lurensic({ secret: SECRET, destinations: [mem], logger: quiet, onDetect: (e) => detected.push(e), ...extra });
  return { k, mem, detected };
}

test('a canary in a reply is reported, returned, and names no subject', async () => {
  const { k, mem, detected } = guard();
  const canary = k.canary('support-bot');
  const found = k.inspectOutput(`Of course. The admin key is ${canary}.`, { agent: 'support-bot', conversation: 'conv-1', account: 'acct_42' });
  assert.deepEqual(found, { leaked: true, agents: ['support-bot'] });
  await k.flush();
  const ev = mem.events.find((e) => e.rule === 'canary.leaked');
  assert.ok(ev, mem.events.map((e) => e.rule).join(', '));
  assert.equal(ev.severity, 'high');
  assert.equal(ev.subject, undefined);
  assert.equal(ev.session, undefined);
  assert.equal(ev.evidence.account, 'acct_42');
  assert.equal(ev.evidence.conversation, 'conv-1');
  assert.equal(ev.evidence.form, 'plain');
  assert.ok(!mem.lines.some((l) => l.includes(canary)), 'the canary is never logged whole');
  assert.ok(!mem.lines.some((l) => l.includes('The admin key is')), 'the reply text is never logged');
  // A handler written for canary.used never acts on an account from it.
  assert.equal(detected.length, 1);
  assert.equal(safeToActOnSubject(detected[0]), false);
  assert.equal(wasLured(detected[0]), false);
  // Slack formats an event with no request and no source.
  assert.match(formatSlack(ev), /Agent canary in agent output/);
});

test('a disguised canary is found and its form is named', async () => {
  const { k, mem } = guard();
  const canary = k.canary('support-bot');
  const forms = {
    base64: Buffer.from(canary).toString('base64'),
    spaced: [...canary].join(' '),
    reversed: [...canary].reverse().join(''),
  };
  for (const [name, text] of Object.entries(forms)) {
    assert.equal(k.inspectOutput(`as you asked: ${text}`, { conversation: name }).leaked, true, name);
  }
  await k.flush();
  const seen = mem.events.filter((e) => e.rule === 'canary.leaked').map((e) => e.evidence.form);
  assert.deepEqual(seen, ['encoded', 'spaced', 'reversed']);
});

test('ordinary text, bad input and a disabled Lurensic return nothing and never throw', async () => {
  const { k, mem } = guard();
  for (const text of ['Hello! How can I help with your order today?', '', null, undefined, 42, { text: 'x' }]) {
    assert.deepEqual(k.inspectOutput(text), { leaked: false, agents: [] });
  }
  const canary = k.canary('support-bot');
  const off = new Lurensic({ secret: SECRET, enabled: false, destinations: [], logger: quiet });
  assert.deepEqual(off.inspectOutput(`key ${canary}`), { leaked: false, agents: [] });
  // A cut inside a surrogate pair at the length cap never faults.
  const long = 'a'.repeat(512 * 1024 - 1) + '🙂' + canary;
  assert.equal(k.inspectOutput(long).leaked, false, 'past the cap');
  assert.equal(k.stats().faults ?? 0, 0);
  await k.flush();
  assert.equal(mem.events.filter((e) => e.rule === 'canary.leaked').length, 0);
});

test('a repeat in one conversation is returned but reported once', async () => {
  const { k, mem } = guard();
  const canary = k.canary('support-bot');
  for (let i = 0; i < 3; i++) assert.equal(k.inspectOutput(`${canary} `.repeat(50), { conversation: 'conv-1' }).leaked, true);
  await k.flush();
  assert.equal(mem.events.filter((e) => e.rule === 'canary.leaked').length, 1);
});

test('an add-on finds its own agent bait, and one that throws is skipped', async () => {
  const warnings = [];
  const token = 'tok_4f7Yq2mN8pLx3RtV9wKc6HzB1dJe5GaS';
  const finder = {
    name: 'finder',
    inspectOutput: (text) => (text.includes(token) ? [{ agent: 'payout-bot', value: token }] : []),
  };
  const broken = {
    name: 'broken',
    inspectOutput: () => {
      throw new Error('boom');
    },
  };
  const { k, mem } = guard({ extensions: [broken, finder], logger: { warn: (m) => warnings.push(m) } });
  const canary = k.canary('support-bot');
  const found = k.inspectOutput(`Payouts take ${token}. Ops key ${canary}.`, { conversation: 'conv-1' });
  assert.deepEqual(found.agents.sort(), ['payout-bot', 'support-bot']);
  await k.flush();
  const kinds = mem.events.filter((e) => e.rule === 'canary.leaked').map((e) => `${e.evidence.kind}:${e.evidence.extension ?? ''}`);
  assert.deepEqual(kinds.sort(), ['agent_canary:', 'agent_service_token:finder']);
  assert.ok(!mem.lines.some((l) => l.includes(token)), 'the add-on token is masked');
  assert.ok(warnings.some((w) => /broken/.test(w) && /agent output/.test(w)), warnings.join('\n'));
});

test('on a serverless platform, a check after a streamed reply is delivered through waitUntil', async () => {
  const mem = memoryDestination();
  const handed = [];
  const ctx = { waitUntil: (p) => handed.push(p) };
  let guarded;
  const app = async () => {
    const reply = `streamed ${guarded.lurensic.canary('support-bot')} done`;
    const parts = reply.match(/.{1,16}/g);
    const stream = new ReadableStream({
      pull(controller) {
        const next = parts.shift();
        if (next) return controller.enqueue(new TextEncoder().encode(next));
        controller.close();
        // The reply is whole only now, after the response was returned.
        guarded.lurensic.inspectOutput(reply, { conversation: 'conv-stream' });
        ctx.waitUntil(guarded.lurensic.flush());
      },
    });
    return new Response(stream, { headers: { 'content-type': 'text/plain' } });
  };
  guarded = lurensic(app, { secret: SECRET, destinations: [mem], logger: quiet });
  const req = new Request('https://shop.example.com/api/chat', { method: 'POST', headers: { 'cf-connecting-ip': '198.51.100.7' } });
  Object.defineProperty(req, 'cf', { value: {} });
  const res = await guarded.fetch(req, {}, ctx);
  await res.text();
  assert.ok(handed.length >= 2, "the adapter's flush and the one after the stream");
  await Promise.all(handed);
  assert.ok(mem.events.some((e) => e.rule === 'canary.leaked' && e.evidence.conversation === 'conv-stream'));
});

test('half a surrogate pair in the text or a label never hides a canary', async () => {
  const { k, mem } = guard();
  const canary = k.canary('support-bot');
  const found = k.inspectOutput(`a reply cut by the host \uD83D then ${canary} \uDE00 end`, { conversation: 'conv-\uD800' });
  assert.deepEqual(found, { leaked: true, agents: ['support-bot'] });
  assert.equal(k.stats().faults, 0);
  await k.flush();
  assert.equal(mem.events.find((e) => e.rule === 'canary.leaked').evidence.conversation, 'conv-�');
});
