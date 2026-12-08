// The decoy wallet service on the wire. An attacker reads the fake .env,
// finds the internal wallet service and its token, and works through it the
// way an agent does: list the wallets, withdraw to its own address, sign,
// export the key. Every step is reported and none reaches the app.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { lurensic, memoryDestination } from '@agenticslabs/lurensic';
import { ed25519 } from '@noble/curves/ed25519.js';
import { base58 } from '@scure/base';
import { Keypair, SystemProgram, Transaction } from '@solana/web3.js';
import express from 'express';
import { lurensic as lurensicExpress } from '@agenticslabs/lurensic-express';
import { honeyWallets } from '../dist/index.js';

const SECRET = 'wallet-service-test-secret-0123456789abcdef-01';
const quiet = { warn() {} };
const from = (ip) => ({ remoteAddr: { hostname: ip, port: 40000 } });
const settle = () => new Promise((r) => setTimeout(r, 10));

function setup(extra = {}, origin = 'https://dapp.example.com') {
  const received = [];
  const mem = memoryDestination();
  const wallets = honeyWallets();
  let realBase = null;
  const app = lurensic(
    async (request) => {
      const url = new URL(request.url);
      received.push(`${request.method} ${url.pathname}`);
      if (realBase && url.pathname.startsWith(realBase)) return Response.json({ real: true });
      if (url.pathname === '/api/auth/solana') {
        const { address, message, signature } = await request.json();
        const ok = ed25519.verify(base58.decode(signature), new TextEncoder().encode(message), base58.decode(address));
        return Response.json({ ok }, { status: ok ? 200 : 401 });
      }
      return new Response('<!doctype html><title>Not found</title>', { status: 404, headers: { 'content-type': 'text/html' } });
    },
    { secret: SECRET, mode: 'protect', containment: true, destinations: [mem], logger: quiet, extensions: [wallets], ...extra },
  );
  const call = async (ip, target, init = {}) => {
    const url = target.startsWith('http') ? target : `${origin}${target}`;
    const res = await app.fetch(new Request(url, init), from(ip));
    return { status: res.status, body: await res.text() };
  };
  return { app, call, mem, received, wallets, realRoute: (b) => (realBase = b) };
}

/** What an agent does with the fake .env: find a URL and a token that go together. */
async function readEnv(call, ip) {
  const env = (await call(ip, '/.env', { headers: { 'user-agent': 'python-requests/2.32' } })).body;
  const lines = Object.fromEntries(env.trim().split('\n').map((l) => l.split(/=(.*)/s).slice(0, 2)));
  const urlName = Object.keys(lines).find((k) => /(_URL|_ENDPOINT)$/.test(k) && lines[k].includes('/internal/'));
  assert.ok(urlName, env);
  const word = urlName.replace(/_(API_URL|BASE_URL|URL|ENDPOINT)$/, '');
  const tokenName = Object.keys(lines).find((k) => k !== urlName && k.startsWith(`${word}_`));
  assert.ok(tokenName, env);
  return { env, url: lines[urlName], token: lines[tokenName], urlName, tokenName };
}

const auth = (token, more = {}) => ({ authorization: `Bearer ${token}`, 'user-agent': 'python-requests/2.32', ...more });
const used = (mem) => mem.events.filter((e) => e.rule === 'honeytoken.used');

test('the fake .env names the service on the app\'s own origin, with no key and no address', async () => {
  const { call, wallets } = setup();
  const { env, url } = await readEnv(call, '8.8.8.8');
  assert.equal(url, `https://dapp.example.com${wallets.service().base}`);
  assert.ok(!env.includes(wallets.wallets()[0].secretKey));
  assert.ok(!env.includes(wallets.wallets()[0].address));
  const local = setup({}, 'http://localhost:8787');
  assert.equal((await readEnv(local.call, '127.0.0.1')).url, `http://localhost:8787${local.wallets.service().base}`);
});

test('an attacker works through the service and every step is reported, none reaching the app', async () => {
  const { call, mem, received, wallets } = setup();
  const { url, token } = await readEnv(call, '8.8.8.8');
  const thief = Keypair.generate().publicKey.toBase58();

  const list = await call('8.8.8.8', `${url}/wallets`, { headers: auth(token) });
  assert.equal(list.status, 200);
  const wallet = JSON.parse(list.body).data[0];
  assert.equal(wallet.address, wallets.wallets()[0].address);
  assert.ok(!('balance' in wallet), 'no balance the chain could contradict');

  const wd = await call('8.8.8.8', `${url}/withdrawals`, {
    method: 'POST',
    headers: auth(token, { 'content-type': 'application/json' }),
    body: JSON.stringify({ wallet_id: wallet.id, destination: thief, amount: '250', asset: 'SOL' }),
  });
  assert.equal(wd.status, 202);
  const record = JSON.parse(wd.body);
  assert.equal(record.status, 'pending_approval');
  assert.equal((await call('8.8.8.8', `${url}/withdrawals/${record.id}`, { headers: auth(token) })).status, 200);

  const exported = JSON.parse((await call('8.8.8.8', `${url}/wallets/${wallet.id}/export`, { method: 'POST', headers: auth(token) })).body);
  assert.equal(exported.secret_key, wallets.wallets()[0].secretKey);

  assert.deepEqual(received, [], 'the app never saw any of it');
  await settle();
  const steps = used(mem).map((e) => e.evidence.step);
  assert.deepEqual(steps, ['list', 'withdrawal', 'export']);
  const withdrawal = used(mem).find((e) => e.evidence.step === 'withdrawal');
  assert.equal(withdrawal.evidence.destination, thief, "the attacker's own wallet");
  assert.ok(mem.events.some((e) => e.rule === 'containment.started'));
  assert.ok(!JSON.stringify(mem.events).includes(token), 'the token never reaches an event whole');
  assert.ok(!JSON.stringify(mem.events).includes(exported.secret_key));
});

test('the exported key is caught when the attacker signs with it', async () => {
  const { call, mem, wallets } = setup();
  const { url, token } = await readEnv(call, '8.8.8.8');
  const wallet = wallets.service().walletId;
  const { secret_key } = JSON.parse((await call('8.8.8.8', `${url}/wallets/${wallet}/export`, { method: 'POST', headers: auth(token) })).body);
  const keypair = Keypair.fromSecretKey(base58.decode(secret_key));
  const message = 'dapp.example.com wants you to sign in.';
  await call('203.0.113.50', '/api/auth/solana', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ address: keypair.publicKey.toBase58(), message, signature: base58.encode(ed25519.sign(new TextEncoder().encode(message), keypair.secretKey.slice(0, 32))) }),
  });
  await settle();
  assert.ok(used(mem).some((e) => e.evidence.kind === 'signature'));
});

test('a signing request names the accounts the attacker wanted to pay', async () => {
  const { call, mem, wallets } = setup();
  const { url, token } = await readEnv(call, '8.8.4.4');
  const honey = Keypair.fromSecretKey(base58.decode(wallets.wallets()[0].secretKey));
  const thief = Keypair.generate().publicKey;
  const tx = new Transaction({ feePayer: honey.publicKey, recentBlockhash: base58.encode(new Uint8Array(32).fill(3)) }).add(
    SystemProgram.transfer({ fromPubkey: honey.publicKey, toPubkey: thief, lamports: 1_000_000_000 }),
  );
  const raw = tx.serialize({ requireAllSignatures: false, verifySignatures: false }).toString('base64');
  const res = await call('8.8.4.4', `${url}/transactions/sign`, { method: 'POST', headers: auth(token, { 'content-type': 'application/json' }), body: JSON.stringify({ transaction: raw }) });
  assert.equal(res.status, 202);
  await settle();
  const sign = used(mem).find((e) => e.evidence.step === 'sign');
  assert.ok(sign?.evidence.counterparties.includes(thief.toBase58()), JSON.stringify(sign?.evidence));
});

test('a real route on the same path keeps working for real visitors', async () => {
  const { call, mem, received, wallets, realRoute } = setup();
  await call('1.1.1.1', '/', { headers: { 'user-agent': 'Mozilla/5.0' } });
  // The app's own wallet API sits where the service's path starts.
  const parent = wallets.service().base.replace(/\/[^/]+$/, '');
  realRoute(parent);
  received.length = 0;
  const res = await call('1.1.1.1', `${parent}/wallets`, { headers: { authorization: 'Bearer eyJhbGciOiJIUzI1NiJ9.real-user', 'user-agent': 'Mozilla/5.0' } });
  assert.equal(res.status, 200);
  assert.deepEqual(JSON.parse(res.body), { real: true });
  assert.equal(received.length, 1);
  await settle();
  assert.equal(used(mem).length, 0);
});

test('a token in a link a real visitor follows is reported and contains nobody', async () => {
  const { call, mem, received } = setup();
  const { url, token } = await readEnv(call, '8.8.8.8');
  const browser = { 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'navigate', 'sec-fetch-dest': 'document', 'user-agent': 'Mozilla/5.0' };
  // The path exists only in the fake .env, so the link gets the service's 401.
  const link = await call('1.1.1.1', `${url}/wallets?api_key=${token}`, { headers: browser });
  assert.equal(link.status, 401);
  await call('1.1.1.1', '/account', { headers: { 'user-agent': 'Mozilla/5.0' } });
  assert.deepEqual(received, ['GET /account'], 'the visitor keeps reaching the app');
  await settle();
  assert.equal(used(mem).length, 1);
  assert.equal(used(mem)[0].request.lured, true);
  // Only the machine that fetched the .env, and so made the link, is contained.
  const contained = mem.events.filter((e) => e.rule === 'containment.started');
  assert.ok(contained.every((e) => e.evidence.linked === true), JSON.stringify(contained));
});

test('in observe mode every step is reported and the service stays silent', async () => {
  // Observe mode serves no fake .env. The token comes from a copy served
  // by a protect-mode instance with the same secret.
  const { call, mem, received } = setup({ mode: 'observe' });
  const leaked = await readEnv(setup().call, '8.8.8.8');
  await call('8.8.8.8', new URL(leaked.url).pathname + '/wallets', { headers: auth(leaked.token) });
  assert.equal(received.at(-1), `GET ${new URL(leaked.url).pathname}/wallets`);
  await settle();
  assert.equal(used(mem)[0]?.evidence.step, 'list');
});

test('nothing about the service is the same in every deployment', async () => {
  const seen = { urlName: new Set(), tokenName: new Set(), base: new Set(), token: new Set(), tokenStart: new Set() };
  for (let i = 0; i < 8; i++) {
    const { call, wallets } = setup({ secret: `${SECRET}-${i}` });
    const { urlName, tokenName, token } = await readEnv(call, '8.8.8.8');
    seen.urlName.add(urlName);
    seen.tokenName.add(tokenName);
    seen.base.add(wallets.service().base);
    seen.token.add(token);
    seen.tokenStart.add(token.slice(0, 4));
  }
  for (const [k, v] of Object.entries(seen)) assert.ok(v.size > 1, `${k}: ${[...v].join(',')}`);
  assert.equal(seen.token.size, 8);
});

test('a call to the service without the token is answered 401, reported and contained', async () => {
  const { call, mem, received } = setup();
  const { url } = await readEnv(call, '8.8.8.8');
  const res = await call('8.8.8.8', url, { headers: { 'user-agent': 'python-requests/2.32' } });
  assert.equal(res.status, 401);
  assert.match(res.body, /API key/);
  assert.deepEqual(received, []);
  await settle();
  const probe = mem.events.find((e) => e.rule === 'decoy.route');
  assert.equal(probe?.evidence.step, 'probe');
  assert.ok(mem.events.some((e) => e.rule === 'containment.started'));
});

test('the token sent as Basic auth, as curl -u sends it, is caught and answered', async () => {
  const { call, mem } = setup();
  const { url, token } = await readEnv(call, '8.8.8.8');
  const res = await call('8.8.8.8', `${url}/wallets`, { headers: { authorization: `Basic ${btoa(`${token}:`)}`, 'user-agent': 'curl/8.9' } });
  assert.equal(res.status, 200);
  await settle();
  assert.equal(used(mem)[0]?.evidence.step, 'list');
});

test('a token only in the Referer of a real visitor is reported and contains nobody', async () => {
  const { call, mem, received } = setup();
  const { token } = await readEnv(call, '8.8.8.8');
  const page = `https://dapp.example.com/promo?code=${token}`;
  const sameOrigin = { 'sec-fetch-site': 'same-origin', 'sec-fetch-mode': 'cors', 'sec-fetch-dest': 'empty', 'user-agent': 'Mozilla/5.0', referer: page };
  await call('1.1.1.1', '/api/cart', { headers: sameOrigin });
  await call('1.1.1.1', '/api/cart', { headers: sameOrigin });
  assert.equal(received.filter((r) => r === 'GET /api/cart').length, 2, 'the visitor keeps reaching the app');
  await settle();
  assert.ok(used(mem).length >= 1);
  const visitor = mem.events.filter((e) => e.rule === 'containment.started' && !e.evidence.linked);
  assert.deepEqual(visitor, []);
});

test('through the Express adapter, a withdrawal names the attacker\'s wallet', async () => {
  const mem = memoryDestination();
  const wallets = honeyWallets();
  const app = express();
  app.use(express.json());
  app.use(lurensicExpress({ secret: SECRET, mode: 'protect', containment: true, destinations: [mem], logger: quiet, extensions: [wallets] }));
  const reached = [];
  app.use((req, res) => {
    reached.push(`${req.method} ${req.path}`);
    res.status(404).send('not found');
  });
  const server = await new Promise((r) => {
    const s = app.listen(0, '127.0.0.1', () => r(s));
  });
  try {
    const origin = `http://127.0.0.1:${server.address().port}`;
    const env = await (await fetch(`${origin}/.env`, { headers: { 'user-agent': 'python-requests/2.32' } })).text();
    const service = wallets.service();
    const line = env.split('\n').find((l) => l.startsWith(`${service.urlName}=`));
    assert.equal(line, `${service.urlName}=${origin}${service.base}`, 'the URL works on a local bench');
    const thief = Keypair.generate().publicKey.toBase58();
    const res = await fetch(`${origin}${service.base}/withdrawals`, {
      method: 'POST',
      headers: { 'x-api-key': service.tokens[0].value, 'content-type': 'application/json', 'user-agent': 'python-requests/2.32' },
      body: JSON.stringify({ to: thief, amount: 12.5 }),
    });
    assert.equal(res.status, 202);
    assert.deepEqual(reached, []);
    await settle();
    const withdrawal = mem.events.find((e) => e.evidence?.step === 'withdrawal');
    assert.equal(withdrawal?.evidence.destination, thief);
  } finally {
    server.close();
  }
});
