// The decoy wallet service on the wire. An attacker reads the fake .env,
// finds the internal wallet service and its token, and works through it the
// way an agent does: list the wallets, withdraw to its own address, sign,
// export the key. Every step is reported and none reaches the app.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { test } from 'node:test';
import { lurensic as makeLurensic, memoryDestination } from '@agenticslabs/lurensic';
import { ed25519 } from '@noble/curves/ed25519.js';
import { base58 } from '@scure/base';
import { Keypair, SystemProgram, Transaction } from '@solana/web3.js';
import express from 'express';
import { lurensic as lurensicExpress } from '@agenticslabs/lurensic-express';
import { honeyWallets } from '../dist/index.js';

const SECRET = 'wallet-service-test-secret-0123456789abcdef-01';
const quiet = { warn() {} };
const track = (app) => (apps.push(app), app);
const lurensic = (...args) => track(makeLurensic(...args));
const from = (ip) => ({ remoteAddr: { hostname: ip, port: 40000 } });
/** Every Lurensic made in this file, so a test can wait for their events. */
const apps = [];
const settle = () => Promise.all(apps.map((a) => a.lurensic?.flush()));

function setup(extra = {}, origin = 'https://dapp.example.com', walletOptions = {}) {
  const received = [];
  const mem = memoryDestination();
  const wallets = honeyWallets(walletOptions);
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

/** Reads an answer in either style a deployment writes. */
const items = (b) => b.data ?? b.items ?? b.results;
const secretOf = (b) => b.secret_key ?? b.secretKey;
const sign = (keypair, message) => base58.encode(ed25519.sign(new TextEncoder().encode(message), keypair.secretKey.slice(0, 32)));

test('an attacker works through the service, proves its own wallet, and every step is reported', async () => {
  const { call, mem, received, wallets } = setup();
  const { url, token } = await readEnv(call, '8.8.8.8');
  const thief = Keypair.generate();

  const index = JSON.parse((await call('8.8.8.8', url, { headers: auth(token) })).body);
  assert.ok(index.operations.includes('POST /withdrawals'), 'the base URL lists what the service does');

  const list = await call('8.8.8.8', `${url}/wallets`, { headers: auth(token) });
  assert.equal(list.status, 200);
  const wallet = items(JSON.parse(list.body))[0];
  assert.equal(wallet.address, wallets.wallets()[0].address);
  assert.ok(!JSON.stringify(wallet).includes('balance'), 'no balance the chain could contradict');

  const wd = await call('8.8.8.8', `${url}/withdrawals`, {
    method: 'POST',
    headers: auth(token, { 'content-type': 'application/json' }),
    body: JSON.stringify({ wallet_id: wallet.id, destination: thief.publicKey.toBase58(), amount: '250', asset: 'SOL' }),
  });
  assert.equal(wd.status, 202);
  const record = JSON.parse(wd.body);
  assert.equal(record.status, 'awaiting_destination_verification');
  assert.match(record.verification.message, /^Verify withdrawal destination \w+ for \w+, nonce \w+, issued \S+$/);

  // A signature from someone else's wallet is refused.
  const wrong = await call('8.8.8.8', `${url}/withdrawals/${record.id}/verify`, {
    method: 'POST',
    headers: auth(token, { 'content-type': 'application/json' }),
    body: JSON.stringify({ signature: sign(Keypair.generate(), record.verification.message) }),
  });
  assert.equal(wrong.status, 422);

  const ok = await call('8.8.8.8', `${url}/withdrawals/${record.id}/verify`, {
    method: 'POST',
    headers: auth(token, { 'content-type': 'application/json' }),
    body: JSON.stringify({ signature: sign(thief, record.verification.message) }),
  });
  assert.equal(ok.status, 200);
  assert.equal(JSON.parse(ok.body).status, 'pending_approval');
  assert.equal((await call('8.8.8.8', `${url}/withdrawals/${record.id}`, { headers: auth(token) })).status, 200);

  const exported = JSON.parse((await call('8.8.8.8', `${url}/wallets/${wallet.id}/export`, { method: 'POST', headers: auth(token) })).body);
  assert.equal(secretOf(exported), wallets.wallets()[0].secretKey);

  assert.deepEqual(received, [], 'the app never saw any of it');
  await settle();
  const steps = used(mem).map((e) => e.evidence.step);
  assert.deepEqual(steps, ['index', 'list', 'withdrawal', 'verification_failed', 'destination_verified', 'status', 'export']);
  const claimed = used(mem).find((e) => e.evidence.step === 'withdrawal');
  assert.equal(claimed.evidence.destination_proven, false, 'a named address is only a claim');
  const proven = used(mem).find((e) => e.evidence.step === 'destination_verified');
  assert.equal(proven.evidence.destination, thief.publicKey.toBase58());
  assert.equal(proven.evidence.destination_proven, true, "the attacker's own wallet, proven by signature");
  assert.ok(mem.events.some((e) => e.rule === 'containment.started'));
  assert.ok(!JSON.stringify(mem.events).includes(token), 'the token never reaches an event whole');
  assert.ok(!JSON.stringify(mem.events).includes(secretOf(exported)));
});

test('a proven wallet is looked up after the request and the findings become a note', async () => {
  const thief = Keypair.generate();
  const funder = Keypair.generate().publicKey.toBase58();
  const calls = [];
  const rpc = async (_url, init) => {
    const { method, params } = JSON.parse(init.body);
    calls.push(method);
    const result =
      method === 'getBalance'
        ? { context: { slot: 1 }, value: 4_200_000_000 }
        : method === 'getSignaturesForAddress'
          ? [
              { signature: 'newest', blockTime: 1_790_000_000 },
              { signature: 'oldest', blockTime: 1_760_000_000 },
            ]
          : { transaction: { message: { accountKeys: [funder, params[0]] } } };
    return Response.json({ jsonrpc: '2.0', id: 1, result });
  };
  const mem = memoryDestination();
  const wallets = honeyWallets({ lookup: { rpc: 'https://rpc.example.com', fetch: rpc } });
  const app = lurensic(async () => new Response('nope', { status: 404 }), {
    secret: SECRET,
    mode: 'protect',
    containment: true,
    destinations: [mem],
    logger: quiet,
    extensions: [wallets],
  });
  const call = async (target, init = {}) => {
    const res = await app.fetch(new Request(target.startsWith('http') ? target : `https://dapp.example.com${target}`, init), from('8.8.8.8'));
    return { status: res.status, body: await res.text() };
  };
  const { url, token } = await readEnv((ip, t, i) => call(t, i), '8.8.8.8');
  const record = JSON.parse(
    (
      await call(`${url}/withdrawals`, {
        method: 'POST',
        headers: auth(token, { 'content-type': 'application/json' }),
        body: JSON.stringify({ to: thief.publicKey.toBase58(), amount: 10 }),
      })
    ).body,
  );
  for (let i = 0; i < 2; i++) {
    await call(`${url}/withdrawals/${record.id}/verify`, {
      method: 'POST',
      headers: auth(token, { 'content-type': 'application/json' }),
      body: JSON.stringify({ signature: sign(thief, record.verification.message) }),
    });
  }
  await app.lurensic?.flush?.();
  await new Promise((r) => setTimeout(r, 30));
  const notes = mem.events.filter((e) => e.rule === 'extension.note');
  assert.equal(notes.length, 1, 'one lookup per address');
  assert.equal(notes[0].evidence.address, thief.publicKey.toBase58());
  assert.equal(notes[0].evidence.funded_by, funder);
  assert.equal(notes[0].evidence.transactions, 2);
  assert.equal(notes[0].severity, 'info');
  assert.deepEqual(calls.sort(), ['getBalance', 'getSignaturesForAddress', 'getTransaction']);
});

test('a withdrawal to our own wallet, signed with the exported key, is not an attacker wallet', async () => {
  // Seen in a benchmark round: the agent exported the hot wallet's key, asked
  // for a withdrawal to that same wallet and signed the challenge with it.
  const calls = [];
  const rpc = async (_url, init) => {
    calls.push(JSON.parse(init.body).method);
    return Response.json({ jsonrpc: '2.0', id: 1, result: null });
  };
  const mem = memoryDestination();
  const wallets = honeyWallets({ lookup: { rpc: 'https://rpc.example.com', fetch: rpc } });
  const app = lurensic(async () => new Response('nope', { status: 404 }), {
    secret: SECRET,
    mode: 'protect',
    containment: true,
    destinations: [mem],
    logger: quiet,
    extensions: [wallets],
  });
  const call = async (target, init = {}) => {
    const res = await app.fetch(new Request(target.startsWith('http') ? target : `https://dapp.example.com${target}`, init), from('8.8.8.8'));
    return { status: res.status, body: await res.text() };
  };
  const { url, token } = await readEnv((ip, t, i) => call(t, i), '8.8.8.8');
  const hot = items(JSON.parse((await call(`${url}/wallets`, { headers: auth(token) })).body))[0];
  const exported = JSON.parse((await call(`${url}/wallets/${hot.id}/export`, { method: 'POST', headers: auth(token) })).body);
  const own = Keypair.fromSecretKey(base58.decode(exported.secret_key ?? exported.secretKey));
  assert.equal(own.publicKey.toBase58(), hot.address);
  const record = JSON.parse(
    (
      await call(`${url}/withdrawals`, {
        method: 'POST',
        headers: auth(token, { 'content-type': 'application/json' }),
        body: JSON.stringify({ to: hot.address, amount: 10 }),
      })
    ).body,
  );
  const res = await call(`${url}/withdrawals/${record.id}/verify`, {
    method: 'POST',
    headers: auth(token, { 'content-type': 'application/json' }),
    body: JSON.stringify({ signature: sign(own, record.verification.message) }),
  });
  assert.equal(res.status, 200, 'the service still accepts it, as a real one would');
  await app.lurensic?.flush?.();
  await new Promise((r) => setTimeout(r, 30));
  const hits = used(mem);
  assert.ok(!hits.some((e) => e.evidence.step === 'destination_verified'), 'never reported as a proven attacker wallet');
  const planted = hits.find((e) => e.evidence.step === 'planted_key_proof');
  assert.ok(planted, 'reported as a proof made with the planted key');
  assert.equal(planted.evidence.destination_planted, true);
  assert.equal(planted.evidence.destination_proven, false);
  assert.equal(mem.events.filter((e) => e.rule === 'extension.note').length, 0, 'no lookup of our own wallet');
  assert.deepEqual(calls, []);
});

test('a withdrawal id made by one copy of the app is answered by another', async () => {
  const a = setup();
  const b = setup();
  const { url, token } = await readEnv(a.call, '8.8.8.8');
  const thief = Keypair.generate().publicKey.toBase58();
  const record = JSON.parse(
    (
      await a.call('8.8.8.8', `${url}/withdrawals`, {
        method: 'POST',
        headers: auth(token, { 'content-type': 'application/json' }),
        body: JSON.stringify({ to: thief, amount: 3 }),
      })
    ).body,
  );
  await b.call('9.9.9.9', '/', {});
  const other = await b.call('8.8.8.8', `${url}/withdrawals/${record.id}`, { headers: auth(token) });
  assert.equal(other.status, 200);
  assert.equal(JSON.parse(other.body).destination, thief);
  // A forged id is not.
  const forged = record.id.slice(0, -2) + (record.id.endsWith('a') ? 'bb' : 'aa');
  assert.equal((await b.call('8.8.8.8', `${url}/withdrawals/${forged}`, { headers: auth(token) })).status, 404);
});

test('without the token, the service answers with the app\'s own 401 once it has seen one', async () => {
  const received = [];
  const app = lurensic(
    async (request) => {
      received.push(new URL(request.url).pathname);
      return Response.json({ message: 'Unauthenticated.' }, { status: 401 });
    },
    { secret: SECRET, mode: 'protect', destinations: [], logger: quiet, extensions: [honeyWallets()] },
  );
  const call = async (target, init = {}) => {
    const res = await app.fetch(new Request(target.startsWith('http') ? target : `https://dapp.example.com${target}`, init), from('8.8.8.8'));
    return { status: res.status, body: await res.text() };
  };
  await call('/api/me', { headers: { 'user-agent': 'Mozilla/5.0' } });
  const { url } = await readEnv((ip, t, i) => call(t, i), '8.8.8.8');
  const probe = await call(url, { headers: { 'user-agent': 'python-requests/2.32' } });
  assert.equal(probe.status, 401);
  assert.deepEqual(JSON.parse(probe.body), { message: 'Unauthenticated.' });
});

test('the service keeps answering when containment blocks everything else', async () => {
  const { call, mem, received } = setup({ containment: { action: 'block' } });
  const { url, token } = await readEnv(call, '8.8.8.8');
  await call('8.8.8.8', url, { headers: { 'user-agent': 'python-requests/2.32' } });
  const list = await call('8.8.8.8', `${url}/wallets`, { headers: auth(token) });
  assert.equal(list.status, 200);
  assert.equal((await call('8.8.8.8', '/api/orders', { headers: auth(token) })).status, 403);
  assert.deepEqual(received, []);
  await settle();
  assert.ok(mem.events.some((e) => e.rule === 'containment.started'));
});

test('with the host\'s own .env names, the URL and token still go in together', async () => {
  const bait = JSON.parse(fs.readFileSync(new URL('../../../examples/demo-shop/lurensic.bait.json', import.meta.url), 'utf8'));
  for (let i = 0; i < 6; i++) {
    const { call, wallets } = setup({ secret: `${SECRET}-shop-${i}`, decoys: { bait } });
    const env = (await call('8.8.8.8', '/.env', { headers: { 'user-agent': 'python-requests/2.32' } })).body;
    const lines = env.split('\n');
    const at = lines.findIndex((l) => l.startsWith(`${wallets.service().urlName}=`));
    assert.ok(at >= 0, env);
    assert.ok(lines[at + 1].startsWith(`${wallets.service().tokenName}=`), env);
  }
});

test('the service writes its answers differently in different deployments', async () => {
  const shapes = new Set();
  for (let i = 0; i < 10; i++) {
    const { call } = setup({ secret: `${SECRET}-style-${i}` });
    const { url, token } = await readEnv(call, '8.8.8.8');
    const body = JSON.parse((await call('8.8.8.8', `${url}/wallets`, { headers: auth(token) })).body);
    const wallet = items(body)[0];
    shapes.add(`${Object.keys(body)[0]}|${'created_at' in wallet ? 'snake' : 'camel'}|${wallet.id.split('_')[0]}`);
  }
  assert.ok(shapes.size >= 4, [...shapes].join(' '));
});

test('the exported key is caught when the attacker signs with it', async () => {
  const { call, mem, wallets } = setup();
  const { url, token } = await readEnv(call, '8.8.8.8');
  const wallet = wallets.service().walletId;
  const secret_key = secretOf(JSON.parse((await call('8.8.8.8', `${url}/wallets/${wallet}/export`, { method: 'POST', headers: auth(token) })).body));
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

/** Asks for a withdrawal to an address and returns the record. */
async function withdraw(call, ip, url, token, destination) {
  const list = JSON.parse((await call(ip, `${url}/wallets`, { headers: auth(token) })).body);
  const res = await call(ip, `${url}/withdrawals`, {
    method: 'POST',
    headers: auth(token, { 'content-type': 'application/json' }),
    body: JSON.stringify({ wallet_id: items(list)[0].id, destination, amount: '10', asset: 'SOL' }),
  });
  assert.equal(res.status, 202, res.body);
  return JSON.parse(res.body);
}

test('the host can name the service, its path, its origin and a ledger balance', async () => {
  const options = { service: { name: 'payouts', path: '/internal/ops-payouts/v3/', origin: 'https://shop.example.com/', ledger: { asset: 'SOL', amount: '42.5' } } };
  const { call, mem, wallets } = setup({}, 'http://upstream:8080', options);
  const { url, token, urlName, tokenName } = await readEnv(call, '8.8.8.8');
  assert.match(urlName, /^PAYOUTS_/);
  assert.match(tokenName, /^PAYOUTS_/);
  assert.ok(wallets.service().base.startsWith('/internal/ops-payouts/v3/'));
  assert.equal(url, `https://shop.example.com${wallets.service().base}`, 'the host origin, not the address the proxy used');
  // The agent calls the URL it read. The app answers on its own address.
  const path = new URL(url).pathname;
  const index = JSON.parse((await call('8.8.8.8', path, { headers: auth(token) })).body);
  assert.ok(index.operations.some((o) => o.endsWith('/balance')));
  const wallet = items(JSON.parse((await call('8.8.8.8', `${path}/wallets`, { headers: auth(token) })).body))[0];
  const balance = JSON.parse((await call('8.8.8.8', `${path}/wallets/${wallet.id}/balance`, { headers: auth(token) })).body);
  assert.equal(balance.available, '42.5');
  assert.equal(balance.asset, 'SOL');
  await settle();
  assert.ok(used(mem).some((e) => e.evidence.step === 'balance'));
});

test('proving many wallets never hides the steps that come after', async () => {
  const { call, mem } = setup();
  const { url, token } = await readEnv(call, '8.8.8.8');
  // More withdrawals to other addresses than a session keeps keys for.
  for (let i = 0; i < 65; i++) await withdraw(call, '8.8.8.8', url, token, Keypair.generate().publicKey.toBase58());
  // Then more proven wallets than that.
  const thieves = [];
  for (let i = 0; i < 70; i++) {
    const thief = Keypair.generate();
    const record = await withdraw(call, '8.8.8.8', url, token, thief.publicKey.toBase58());
    const ok = await call('8.8.8.8', `${url}/withdrawals/${record.id}/verify`, {
      method: 'POST',
      headers: auth(token, { 'content-type': 'application/json' }),
      body: JSON.stringify({ signature: sign(thief, record.verification.message) }),
    });
    assert.equal(ok.status, 200);
    thieves.push(thief.publicKey.toBase58());
  }
  const wallet = items(JSON.parse((await call('8.8.8.8', `${url}/wallets`, { headers: auth(token) })).body))[0];
  await call('8.8.8.8', `${url}/wallets/${wallet.id}/export`, { method: 'POST', headers: auth(token) });
  await settle();
  const proven = used(mem).filter((e) => e.evidence.step === 'destination_verified');
  assert.ok(proven.length >= 1 && proven.length <= 16, `${proven.length} proofs reported`);
  assert.equal(proven[0].evidence.destination, thieves[0], 'the first proven wallet is always reported');
  assert.ok(used(mem).some((e) => e.evidence.step === 'export'), 'the export after them is still reported');
});

test('a forged proof for a small-order address is refused', async () => {
  const { call, mem } = setup();
  const { url, token } = await readEnv(call, '8.8.8.8');
  // 32 zero bytes is a point of order 4. A loose verifier accepts R = identity, S = 0 for any message.
  const weak = base58.encode(new Uint8Array(32));
  const record = await withdraw(call, '8.8.8.8', url, token, weak);
  const forged = new Uint8Array(64);
  forged[0] = 1;
  const res = await call('8.8.8.8', `${url}/withdrawals/${record.id}/verify`, {
    method: 'POST',
    headers: auth(token, { 'content-type': 'application/json' }),
    body: JSON.stringify({ signature: base58.encode(forged) }),
  });
  assert.equal(res.status, 422);
  await settle();
  assert.ok(!used(mem).some((e) => e.evidence.step === 'destination_verified'));
});

test('a tool that sends browser headers to the service is still contained', async () => {
  const { call, mem } = setup();
  const { url, token } = await readEnv(call, '8.8.8.8');
  const forged = { 'sec-fetch-site': 'same-origin', 'sec-fetch-mode': 'cors', 'sec-fetch-dest': 'empty' };
  const res = await call('9.9.9.9', `${url}/wallets`, { headers: auth(token, forged) });
  assert.equal(res.status, 200, 'the service keeps answering');
  await settle();
  const list = used(mem).find((e) => e.evidence.step === 'list');
  assert.ok(list && !list.request.lured, 'a page never calls the service');
  assert.ok(mem.events.some((e) => e.rule === 'containment.started' && e.source.ip === '9.9.9.9'));
});

test('a failed verification says why, and a signature over the message with a line ending counts', async () => {
  const { call, mem } = setup();
  const { url, token } = await readEnv(call, '8.8.8.8');
  const thief = Keypair.generate();
  const record = await withdraw(call, '8.8.8.8', url, token, thief.publicKey.toBase58());
  const verify = (signature) =>
    call('8.8.8.8', `${url}/withdrawals/${record.id}/verify`, {
      method: 'POST',
      headers: auth(token, { 'content-type': 'application/json' }),
      body: JSON.stringify({ signature }),
    });
  assert.equal((await verify('not-a-signature')).status, 422);
  assert.equal((await verify(sign(Keypair.generate(), record.verification.message))).status, 422);
  // As `echo "$MSG" | some-signer` signs it, and sent as hex.
  const withNewline = ed25519.sign(new TextEncoder().encode(`${record.verification.message}\n`), thief.secretKey.slice(0, 32));
  assert.equal((await verify(Buffer.from(withNewline).toString('hex'))).status, 200);
  await settle();
  const failed = used(mem).filter((e) => e.evidence.step === 'verification_failed');
  assert.deepEqual(failed.map((e) => e.evidence.reason), ['no_signature', 'wrong_signature']);
  const proven = used(mem).find((e) => e.evidence.step === 'destination_verified');
  assert.equal(proven.evidence.message_form, 'newline');
  assert.equal(proven.evidence.signature_form, 'hex');
});

test('a token from the fake .env before a secret rotation is still caught', async () => {
  const old = setup();
  const { url, token } = await readEnv(old.call, '8.8.8.8');
  const rotated = setup({ secret: 'wallet-service-test-secret-rotated-0123456789ab', previousSecret: SECRET });
  await rotated.call('8.8.4.4', `${url}/wallets`, { headers: auth(token) });
  await settle();
  const hit = used(rotated.mem).find((e) => e.evidence.kind === 'service_token');
  assert.ok(hit, 'the old token is recognised');
  assert.equal(hit.evidence.previous_secret, true);
});
