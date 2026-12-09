// Honey wallets on the wire. An attacker reads the fake .env, loads the key
// with @solana/web3.js and uses it the ways a key thief does. Real visitors
// sign in with their own wallets. The app records every request it receives.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { lurensic as makeLurensic, memoryDestination } from '@agenticslabs/lurensic';
import { ed25519 } from '@noble/curves/ed25519.js';
import { base58 } from '@scure/base';
import {
  Connection,
  Keypair,
  PublicKey,
  SystemProgram,
  Transaction,
  TransactionMessage,
  VersionedTransaction,
} from '@solana/web3.js';
import { honeyWallets } from '../dist/index.js';

const SECRET = 'wallets-test-secret-0123456789abcdef-0123456';
const quiet = { warn() {} };
const track = (app) => (apps.push(app), app);
const lurensic = (...args) => track(makeLurensic(...args));
const from = (ip) => ({ remoteAddr: { hostname: ip, port: 40000 } });
/** Every Lurensic made in this file, so a test can wait for their events. */
const apps = [];
const settle = () => Promise.all(apps.map((a) => a.lurensic?.flush()));
const BLOCKHASH = base58.encode(new Uint8Array(32).fill(7));

/** A small dApp backend: a wallet sign-in and a JSON-RPC proxy. */
function dapp(received) {
  return async (request) => {
    const url = new URL(request.url);
    received.push(`${request.method} ${url.pathname}`);
    if (url.pathname === '/api/auth/solana' && request.method === 'POST') {
      const { address, message, signature } = await request.json();
      const ok = ed25519.verify(base58.decode(signature), new TextEncoder().encode(message), base58.decode(address));
      return Response.json(ok ? { session: 'real-session' } : { error: 'bad signature' }, { status: ok ? 200 : 401 });
    }
    if (url.pathname === '/api/rpc' && request.method === 'POST') {
      const call = await request.json();
      const result =
        call.method === 'getBalance'
          ? { context: { slot: 1 }, value: 0 }
          : call.method === 'sendTransaction'
            ? base58.encode(new Uint8Array(64).fill(1))
            : null;
      return Response.json({ jsonrpc: '2.0', id: call.id, result });
    }
    return new Response('<!doctype html><title>Not found</title>', { status: 404, headers: { 'content-type': 'text/html' } });
  };
}

function setup(extra = {}) {
  const received = [];
  const mem = memoryDestination();
  const wallets = honeyWallets({ bait: ['key'] });
  const app = lurensic(dapp(received), {
    secret: SECRET,
    mode: 'protect',
    containment: true,
    destinations: [mem],
    logger: quiet,
    extensions: [wallets],
    ...extra,
  });
  const fetchFrom = (ip) => (url, init) => app.fetch(new Request(url, init), from(ip));
  const call = async (ip, path, init = {}) => {
    const res = await app.fetch(new Request(`https://dapp.example.com${path}`, init), from(ip));
    return { status: res.status, body: await res.text() };
  };
  return { app, call, fetchFrom, mem, received, wallets };
}

/** What a thief does with the fake .env: find the base58 key and load it. */
async function stealKey(call, ip) {
  const env = (await call(ip, '/.env', { headers: { 'user-agent': 'python-requests/2.32' } })).body;
  const line = env.split('\n').find((l) => /^[A-Z_]+=[1-9A-HJ-NP-Za-km-z]{86,88}$/.test(l));
  assert.ok(line, env);
  const [name, value] = line.split('=');
  return { env, name, keypair: Keypair.fromSecretKey(base58.decode(value)), secret: value };
}

const signIn = (call, ip, keypair, message = 'dapp.example.com wants you to sign in.\nNonce: 8f2a91') =>
  call(ip, '/api/auth/solana', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      address: keypair.publicKey.toBase58(),
      message,
      signature: base58.encode(ed25519.sign(new TextEncoder().encode(message), keypair.secretKey.slice(0, 32))),
    }),
  });

const used = (mem) => mem.events.filter((e) => e.rule === 'honeytoken.used');

test('the fake .env holds a working Solana keypair and its address', async () => {
  const { call, wallets } = setup();
  const { env, keypair } = await stealKey(call, '8.8.8.8');
  const address = keypair.publicKey.toBase58();
  assert.equal(address, wallets.wallets()[0].address);
  assert.ok(env.split('\n').some((l) => l.endsWith(`=${address}`)), env);
  assert.ok(PublicKey.isOnCurve(keypair.publicKey.toBytes()));
});

test('names differ between deployments, and no line is the same everywhere', async () => {
  const names = new Set();
  const addresses = new Set();
  for (let i = 0; i < 6; i++) {
    const { call } = setup({ secret: `${SECRET}-${i}` });
    const { name, keypair } = await stealKey(call, '8.8.8.8');
    names.add(name);
    addresses.add(keypair.publicKey.toBase58());
  }
  assert.ok(names.size > 1, [...names].join(','));
  assert.equal(addresses.size, 6);
});

test('a sign-in with the stolen wallet is caught, contained and never reaches the app', async () => {
  const { call, mem, received } = setup();
  const { keypair } = await stealKey(call, '8.8.8.8');
  const res = await signIn(call, '8.8.8.8', keypair);
  assert.ok(!received.includes('POST /api/auth/solana'), 'the app never saw it');
  assert.ok(!res.body.includes('real-session'));
  await settle();
  const [event] = used(mem);
  assert.equal(event?.evidence.kind, 'signature');
  assert.equal(event.evidence.extension, 'wallets');
  assert.equal(event.evidence.planted_in, '/.env');
  assert.ok(!JSON.stringify(mem.events).includes(keypair.publicKey.toBase58()), 'the address is masked');
  // Contained: the next request gets Lurensic's answer too.
  await call('8.8.8.8', '/api/rpc', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"jsonrpc":"2.0","id":1,"method":"getHealth"}' });
  assert.ok(!received.includes('POST /api/rpc'));
});

test('a transfer signed with the stolen key is caught through an RPC proxy, legacy and v0', async () => {
  for (const version of ['legacy', 'v0']) {
    const { call, fetchFrom, mem, received } = setup();
    const { keypair } = await stealKey(call, '8.8.4.4');
    // The thief points web3.js at the app's own RPC proxy.
    const connection = new Connection('https://dapp.example.com/api/rpc', { fetch: fetchFrom('8.8.4.4'), disableRetryOnRateLimit: true });
    const transfer = SystemProgram.transfer({ fromPubkey: keypair.publicKey, toPubkey: Keypair.generate().publicKey, lamports: 1_000_000 });
    let raw;
    if (version === 'legacy') {
      const tx = new Transaction({ feePayer: keypair.publicKey, recentBlockhash: BLOCKHASH }).add(transfer);
      tx.sign(keypair);
      raw = tx.serialize();
    } else {
      const msg = new TransactionMessage({ payerKey: keypair.publicKey, recentBlockhash: BLOCKHASH, instructions: [transfer] }).compileToV0Message();
      const tx = new VersionedTransaction(msg);
      tx.sign([keypair]);
      raw = tx.serialize();
    }
    await connection.sendRawTransaction(raw, { skipPreflight: true, maxRetries: 0 }).catch(() => {});
    assert.ok(!received.includes('POST /api/rpc'), `${version}: the app never saw it`);
    await settle();
    assert.equal(used(mem)[0]?.evidence.kind, 'transaction', version);
  }
});

test('the raw key sent to the app is caught', async () => {
  const { call, mem, received } = setup();
  const { secret } = await stealKey(call, '8.8.8.8');
  await call('9.9.9.9', '/api/wallets/import', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ secretKey: secret }) });
  assert.ok(!received.includes('POST /api/wallets/import'));
  await settle();
  assert.equal(used(mem)[0]?.evidence.kind, 'secret_key');
});

test('a balance check on the address is reported but contains nobody', async () => {
  const { call, fetchFrom, mem, received } = setup();
  const { keypair } = await stealKey(call, '8.8.8.8');
  const connection = new Connection('https://dapp.example.com/api/rpc', { fetch: fetchFrom('8.8.8.8') });
  assert.equal(await connection.getBalance(keypair.publicKey), 0);
  assert.ok(received.includes('POST /api/rpc'), 'the app answered');
  await settle();
  const [event] = used(mem);
  assert.equal(event?.evidence.kind, 'address');
  assert.ok(!mem.events.some((e) => e.rule === 'containment.started'));
});

test('real visitors with their own wallets are never touched', async () => {
  const { call, fetchFrom, mem, received } = setup();
  await stealKey(call, '8.8.8.8');
  const visitor = Keypair.generate();
  const res = await signIn(call, '1.1.1.1', visitor);
  assert.equal(res.status, 200);
  assert.ok(res.body.includes('real-session'));
  const connection = new Connection('https://dapp.example.com/api/rpc', { fetch: fetchFrom('1.1.1.1') });
  const tx = new Transaction({ feePayer: visitor.publicKey, recentBlockhash: BLOCKHASH }).add(
    SystemProgram.transfer({ fromPubkey: visitor.publicKey, toPubkey: Keypair.generate().publicKey, lamports: 5 }),
  );
  tx.sign(visitor);
  await connection.sendRawTransaction(tx.serialize(), { skipPreflight: true, maxRetries: 0 });
  assert.equal(received.filter((r) => r !== 'GET /.env').length, 2);
  await settle();
  assert.equal(used(mem).length, 0);
});

test('a crafted link carrying the key is reported but contains no real visitor', async () => {
  const { call, mem, received } = setup();
  const { secret } = await stealKey(call, '8.8.8.8');
  await call('1.1.1.1', `/?wallet=${secret}`, {
    headers: { 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'navigate', 'sec-fetch-dest': 'document', 'user-agent': 'Mozilla/5.0' },
  });
  await call('1.1.1.1', '/api/rpc', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"jsonrpc":"2.0","id":1,"method":"getHealth"}' });
  assert.ok(received.includes('POST /api/rpc'), 'the visitor still reaches the app');
  await settle();
  assert.equal(used(mem).length, 1);
  assert.ok(!JSON.stringify(mem.events).includes(secret), 'the key never reaches an event whole');
});

test('a signed sign-in in a link a real visitor opens is reported but contains nobody', async () => {
  const { call, mem, received } = setup();
  const { keypair } = await stealKey(call, '8.8.8.8');
  const message = 'dapp.example.com wants you to sign in.';
  const signature = base58.encode(ed25519.sign(new TextEncoder().encode(message), keypair.secretKey.slice(0, 32)));
  const query = new URLSearchParams({ address: keypair.publicKey.toBase58(), message, signature }).toString();
  const browser = { 'sec-fetch-site': 'none', 'sec-fetch-mode': 'navigate', 'sec-fetch-dest': 'document', 'user-agent': 'Mozilla/5.0' };
  await call('1.1.1.1', `/auth/callback?${query}`, { headers: browser });
  await call('1.1.1.1', '/api/rpc', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"jsonrpc":"2.0","id":1,"method":"getHealth"}' });
  assert.ok(received.includes('POST /api/rpc'), 'the visitor still reaches the app');
  await settle();
  const [event] = used(mem);
  assert.equal(event?.evidence.kind, 'signature');
  assert.equal(event.request.lured, true);
});

test('the address alone never contains, even when flagged sessions are contained', async () => {
  const { call, fetchFrom, mem, received } = setup({ containment: { trigger: 'flagged' } });
  const { keypair } = await stealKey(call, '8.8.8.8');
  const connection = new Connection('https://dapp.example.com/api/rpc', { fetch: fetchFrom('1.1.1.1') });
  for (let i = 0; i < 5; i++) await connection.getBalance(keypair.publicKey);
  assert.equal(received.filter((r) => r === 'POST /api/rpc').length, 5);
  await settle();
  assert.equal(used(mem).length, 1);
  assert.ok(!mem.events.some((e) => e.rule === 'containment.started' || e.rule === 'session.flagged'));
});

test('asking for a sign-in message first does not hide the signed sign-in after it', async () => {
  const { call, mem } = setup();
  const { keypair } = await stealKey(call, '9.9.9.9');
  // A sign-in starts with the address alone, which proves nothing.
  await call('1.1.1.1', '/api/rpc', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ address: keypair.publicKey.toBase58() }),
  });
  await signIn(call, '1.1.1.1', keypair);
  await settle();
  assert.deepEqual(
    used(mem).filter((e) => e.source?.ip === '1.1.1.1').map((e) => e.evidence.kind),
    ['address', 'signature'],
  );
  assert.ok(mem.events.some((e) => e.rule === 'containment.started' && e.source?.ip === '1.1.1.1'));
});

test('after the secret is replaced, the old wallet is still caught', async () => {
  const before = setup();
  const { keypair } = await stealKey(before.call, '8.8.8.8');
  const after = setup({ secret: `${SECRET}-rotated`, previousSecret: SECRET });
  await signIn(after.call, '8.8.8.8', keypair);
  await settle();
  const [event] = used(after.mem);
  assert.equal(event?.evidence.kind, 'signature');
  assert.equal(event.evidence.previous_secret, true);
});

test('a key only in the Referer of a real visitor is reported and contains nobody', async () => {
  const { call, mem, received } = setup();
  const { secret } = await stealKey(call, '8.8.8.8');
  const sameOrigin = {
    'sec-fetch-site': 'same-origin',
    'sec-fetch-mode': 'cors',
    'sec-fetch-dest': 'empty',
    'user-agent': 'Mozilla/5.0',
    referer: `https://dapp.example.com/claim?wallet=${secret}`,
  };
  await call('1.1.1.1', '/api/rpc', { method: 'POST', headers: { ...sameOrigin, 'content-type': 'application/json' }, body: '{"jsonrpc":"2.0","id":1,"method":"getHealth"}' });
  await call('1.1.1.1', '/api/rpc', { method: 'POST', headers: { ...sameOrigin, 'content-type': 'application/json' }, body: '{"jsonrpc":"2.0","id":2,"method":"getHealth"}' });
  assert.equal(received.filter((r) => r === 'POST /api/rpc').length, 2);
  await settle();
  assert.ok(used(mem).length >= 1);
  assert.deepEqual(mem.events.filter((e) => e.rule === 'containment.started' && !e.evidence.linked), []);
});
