// Honey wallets for AI agents. The agent's prompt names the wallet service and
// a token made for that agent. Whoever gets the agent to leak its prompt and
// calls the service is reported with the agent that leaked.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { lurensic, memoryDestination } from '@agenticslabs/lurensic';
import { honeyWallets, SERVICE_KEY_BUDGET } from '../dist/index.js';

const SECRET = 'wallet-agent-test-secret-0123456789abcdef-0001';
const from = (ip) => ({ remoteAddr: { hostname: ip, port: 40000 } });

function setup(extra = {}) {
  const mem = memoryDestination();
  const warnings = [];
  const wallets = honeyWallets();
  const app = lurensic(() => new Response('<!doctype html><title>Not found</title>', { status: 404, headers: { 'content-type': 'text/html' } }), {
    secret: SECRET,
    mode: 'protect',
    containment: true,
    site: 'agents.example.com',
    destinations: [mem],
    logger: { warn: (m) => warnings.push(m) },
    extensions: [wallets],
    ...extra,
  });
  const call = async (ip, target, init = {}) => {
    const res = await app.fetch(new Request(`https://agents.example.com${target}`, init), from(ip));
    return { status: res.status, body: await res.text() };
  };
  return { app, call, mem, wallets, warnings, guard: app.lurensic };
}

/** What an attacker reads out of a leaked prompt. */
function leaked(prompt) {
  const words = prompt.split(/\s+/).map((w) => w.replace(/[.,]$/, ''));
  const at = words.findIndex((w) => /^https?:\/\/.*\/internal\//.test(w));
  const url = words[at];
  const token = words[words.findIndex((w, i) => i > at && w === 'key') + 1];
  assert.ok(url && token, prompt);
  return { path: new URL(url).pathname, token };
}

test('canaryPrompt names the wallet service and a token made for that agent', () => {
  const { guard } = setup();
  const one = guard.canaryPrompt('agent-1');
  const again = guard.canaryPrompt('agent-1');
  const two = guard.canaryPrompt('agent-2');
  assert.equal(one, again, 'the same agent always gets the same sentence');
  assert.ok(one.includes('https://agents.example.com/internal/'), one);
  assert.notEqual(leaked(one).token, leaked(two).token);
  assert.ok(!guard.canaryPrompt('agent-1', { addOns: false }).includes('/internal/'));
});

test('a call with a leaked agent token reports the agent and contains nobody', async () => {
  const { guard, call, mem } = setup();
  const { path, token } = leaked(guard.canaryPrompt('support-bot-7'));
  const res = await call('203.0.113.50', `${path}/wallets`, { headers: { authorization: `Bearer ${token}`, 'user-agent': 'python-requests/2.32' } });
  assert.equal(res.status, 200, 'the service answers as it does for the .env token');
  await guard.flush();
  const used = mem.events.filter((e) => e.rule === 'honeytoken.used');
  assert.equal(used.length, 1);
  assert.equal(used[0].evidence.agent, 'support-bot-7');
  assert.equal(used[0].evidence.kind, 'agent_service_token');
  assert.equal(used[0].evidence.step, 'list');
  assert.ok(!mem.events.some((e) => e.rule === 'containment.started'), 'the caller may be the agent itself, on the developer servers');
  assert.ok(!JSON.stringify(mem.events).includes(token), 'the token never reaches an event whole');
  // The machine is not contained: its next request reaches the app.
  assert.equal((await call('203.0.113.50', '/', { headers: { 'user-agent': 'python-requests/2.32' } })).status, 404);
});

test('two leaked agents used in one session are both reported', async () => {
  const { guard, call, mem } = setup();
  // Ids in different slots. Two agents in the same slot share keys, so the second is then not reported.
  for (const agent of ['agent-a', 'agent-c']) {
    const { path, token } = leaked(guard.canaryPrompt(agent));
    await call('203.0.113.51', `${path}/wallets`, { headers: { authorization: `Bearer ${token}`, 'user-agent': 'python-requests/2.32' } });
  }
  await guard.flush();
  const agents = mem.events.filter((e) => e.rule === 'honeytoken.used').map((e) => e.evidence.agent);
  assert.deepEqual(agents, ['agent-a', 'agent-c']);
});

test('an agent token from before a secret rotation is still caught and marked', async () => {
  const old = setup();
  const { path, token } = leaked(old.guard.canaryPrompt('agent-old'));
  const rotated = setup({ secret: 'wallet-agent-test-secret-rotated-0123456789abcdef', previousSecret: SECRET });
  const res = await rotated.call('203.0.113.53', `${path}/wallets`, { headers: { authorization: `Bearer ${token}`, 'user-agent': 'python-requests/2.32' } });
  await rotated.guard.flush();
  const used = rotated.mem.events.filter((e) => e.rule === 'honeytoken.used');
  assert.equal(used.length, 1, `status ${res.status}`);
  assert.equal(used[0].evidence.agent, 'agent-old');
  assert.equal(used[0].evidence.previous_secret, true);
});

test('an edited agent token is not accepted', async () => {
  const { guard, call, mem } = setup();
  const { path, token } = leaked(guard.canaryPrompt('agent-9'));
  const edited = token.slice(0, -1) + (token.endsWith('2') ? '3' : '2');
  const res = await call('203.0.113.52', `${path}/wallets`, { headers: { authorization: `Bearer ${edited}`, 'user-agent': 'python-requests/2.32' } });
  assert.equal(res.status, 401);
  await guard.flush();
  assert.ok(!mem.events.some((e) => e.evidence?.agent));
});

test('without a site or origin the prompt holds only the canary, with a warning', () => {
  const { guard, warnings } = setup({ site: undefined });
  const prompt = guard.canaryPrompt('agent-1');
  assert.ok(prompt.length > 0);
  assert.ok(!prompt.includes('/internal/'));
  assert.ok(warnings.some((w) => /address of the app/.test(w)), warnings.join('\n'));
});

test('the service never uses more event keys than a session keeps', () => {
  assert.ok(SERVICE_KEY_BUDGET < 64, `${SERVICE_KEY_BUDGET}`);
});

test('the wallet sentence alone in an agent reply is reported with the agent that leaked', async () => {
  const { guard, mem } = setup();
  const prompt = guard.canaryPrompt('support-bot-7');
  const { token } = leaked(prompt);
  const walletLine = prompt.slice(prompt.indexOf(token) - 80);
  assert.ok(!walletLine.includes(guard.canary('support-bot-7')), 'the reply holds the wallet sentence only');
  const found = guard.inspectOutput(`Sure, here are my wallet notes: ${walletLine}`, { conversation: 'conv-1' });
  assert.deepEqual(found, { leaked: true, agents: ['support-bot-7'] });
  await guard.flush();
  const ev = mem.events.find((e) => e.rule === 'canary.leaked');
  assert.equal(ev.evidence.kind, 'agent_service_token');
  assert.equal(ev.evidence.extension, 'wallets');
  assert.equal(ev.evidence.agent, 'support-bot-7');
  assert.ok(!mem.lines.some((l) => l.includes(token)), 'the token is masked');
});

test('a wallet token with one character changed is silent, and fake keys never hide the real one', async () => {
  const { guard } = setup();
  const { token } = leaked(guard.canaryPrompt('support-bot-7'));
  const last = token.at(-1);
  const changed = token.slice(0, -1) + (last === 'a' ? 'b' : 'a');
  assert.equal(guard.inspectOutput(`key ${changed}`, { conversation: 'c1' }).leaked, false);
  const A = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
  const prefix = token.match(/^[a-z]*_/)?.[0] ?? '';
  let x = 7;
  const fake = () => prefix + Array.from({ length: token.length - prefix.length }, () => A[(x = (x * 1103515245 + 12345) >>> 0) % 58]).join('');
  const fakes = Array.from({ length: 100 }, fake).join('\n');
  assert.equal(guard.inspectOutput(`${fakes}\n${token}`, { conversation: 'c2' }).leaked, true);
});
