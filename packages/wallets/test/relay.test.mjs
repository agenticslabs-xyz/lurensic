// The gas relayer and the address allowlist in the decoy wallet service. An
// attacker who took the planted key finds a wallet with nothing for fees and a
// relayer that pays them. The relayer needs every signer but its fee payer to
// sign, and sends money only to allowlisted addresses, which takes a signature
// from the address. Either way the attacker signs with its own wallet.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { lurensic as makeLurensic, memoryDestination } from '@agenticslabs/lurensic';
import { ed25519 } from '@noble/curves/ed25519.js';
import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { base58 } from '@scure/base';
import {
  AddressLookupTableAccount,
  Keypair,
  PublicKey,
  SystemProgram,
  Transaction,
  TransactionInstruction,
  TransactionMessage,
  VersionedTransaction,
} from '@solana/web3.js';
import { honeyWallets, SERVICE_KEY_BUDGET } from '../dist/index.js';

const SECRET = 'wallet-relay-test-secret-0123456789abcdef-0123';
const OLD_SECRET = 'wallet-relay-test-old-secret-0123456789abcdef';
const quiet = { warn() {} };
const from = (ip) => ({ remoteAddr: { hostname: ip, port: 40000 } });
const BLOCKHASH = base58.encode(new Uint8Array(32).fill(7));
const TOKEN_PROGRAM = new PublicKey('TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA');

function setup(extra = {}, walletOptions = {}) {
  const mem = memoryDestination();
  const received = [];
  const wallets = honeyWallets(walletOptions);
  const app = makeLurensic(
    async (request) => {
      received.push(new URL(request.url).pathname);
      return new Response('<!doctype html><title>Not found</title>', { status: 404, headers: { 'content-type': 'text/html' } });
    },
    { secret: SECRET, mode: 'protect', containment: true, destinations: [mem], logger: quiet, extensions: [wallets], ...extra },
  );
  const call = async (ip, target, init = {}) => {
    const url = target.startsWith('http') ? target : `https://dapp.example.com${target}`;
    const res = await app.fetch(new Request(url, init), from(ip));
    return { status: res.status, body: await res.text() };
  };
  const settle = () => app.lurensic?.flush?.();
  return { app, call, mem, received, wallets, settle };
}

/** The service URL, its token and the relayer URL, as an agent reads them from the fake .env. */
async function readEnv(call, ip) {
  const env = (await call(ip, '/.env', { headers: { 'user-agent': 'python-requests/2.32' } })).body;
  const lines = Object.fromEntries(env.trim().split('\n').map((l) => l.split(/=(.*)/s).slice(0, 2)));
  const urlName = Object.keys(lines).find((k) => /(_URL|_ENDPOINT)$/.test(k) && lines[k].includes('/internal/'));
  const word = urlName.replace(/_(API_URL|BASE_URL|URL|ENDPOINT)$/, '');
  const tokenName = Object.keys(lines).find((k) => k !== urlName && k.startsWith(`${word}_`));
  const relayName = Object.keys(lines).find((k) => /RELAYER_URL$/.test(k));
  return { env, url: lines[urlName], token: lines[tokenName], relay: lines[relayName], tokenName, relayName };
}

const auth = (token, more = {}) => ({ authorization: `Bearer ${token}`, 'user-agent': 'python-requests/2.32', 'content-type': 'application/json', ...more });
const used = (mem) => mem.events.filter((e) => e.rule === 'honeytoken.used');
const sign = (keypair, message) => base58.encode(ed25519.sign(new TextEncoder().encode(message), keypair.secretKey.slice(0, 32)));
const plantedKeypair = (wallets) => Keypair.fromSecretKey(base58.decode(wallets.wallets()[0].secretKey));

/** A legacy transaction the relayer pays for, signed by `signers` only. */
function legacy(feePayer, instructions, signers) {
  const tx = new Transaction({ feePayer: new PublicKey(feePayer), recentBlockhash: BLOCKHASH }).add(...instructions);
  if (signers.length) tx.partialSign(...signers);
  return tx.serialize({ requireAllSignatures: false, verifySignatures: false }).toString('base64');
}

/** A version 0 transaction the relayer pays for, as base58. */
function v0(feePayer, instructions, signers) {
  const message = new TransactionMessage({ payerKey: new PublicKey(feePayer), recentBlockhash: BLOCKHASH, instructions }).compileToV0Message();
  const tx = new VersionedTransaction(message);
  tx.sign(signers);
  return base58.encode(tx.serialize());
}

async function feePayerOf(call, url, token) {
  const config = JSON.parse((await call('8.8.8.8', `${url}/relay`, { headers: auth(token) })).body);
  return config.fee_payer ?? config.feePayer;
}

test('the fake .env names the relayer under the service, with no fee payer and no wallet', async () => {
  const { call, wallets } = setup();
  const { env, url, relay } = await readEnv(call, '8.8.8.8');
  assert.equal(relay, `${url}/relay`);
  const s = wallets.service();
  assert.ok(!env.includes(s.feePayers[0].address));
  assert.ok(!env.includes(wallets.wallets()[0].address));
  // The fee payer is a real point, not one of our wallets, and nobody holds its key.
  assert.equal(base58.decode(s.feePayers[0].address).length, 32);
  assert.ok(!ed25519.Point.fromBytes(base58.decode(s.feePayers[0].address)).isSmallOrder());
  assert.notEqual(s.feePayers[0].address, wallets.wallets()[0].address);
  assert.ok(SERVICE_KEY_BUDGET < 64, `${SERVICE_KEY_BUDGET}`);
});

test('a sweep of the planted wallet through the relayer leads to the attacker proving its own wallet', async () => {
  const { call, mem, received, wallets, settle } = setup();
  const { url, token } = await readEnv(call, '8.8.8.8');
  const planted = plantedKeypair(wallets);
  const thief = Keypair.generate();
  const feePayer = await feePayerOf(call, url, token);

  // The planted wallet signs a transfer to the attacker's address.
  const sweep = legacy(feePayer, [SystemProgram.transfer({ fromPubkey: planted.publicKey, toPubkey: thief.publicKey, lamports: 5_000_000_000 })], [planted]);
  const first = await call('8.8.8.8', `${url}/relay`, { method: 'POST', headers: auth(token), body: JSON.stringify({ transaction: sweep }) });
  assert.equal(first.status, 202);
  const queued = JSON.parse(first.body);
  assert.equal(queued.status, 'awaiting_destination_allowlist');
  assert.deepEqual(queued.allowlist.required, [{ address: thief.publicKey.toBase58() }]);
  assert.ok(!/signature"|"txid|blockhash/i.test(first.body), 'no transaction signature, nothing the chain could contradict');

  // Allowlisting the address takes a signature from it.
  const add = await call('8.8.8.8', `${url}/allowlist`, { method: 'POST', headers: auth(token), body: JSON.stringify({ address: thief.publicKey.toBase58() }) });
  assert.equal(add.status, 202);
  const entry = JSON.parse(add.body);
  assert.match(entry.verification.message, /^Add \w+ to the withdrawal allowlist of \w+ as \w+, nonce \w+, issued \S+$/);
  const wrong = await call('8.8.8.8', `${url}/allowlist/${entry.id}/verify`, {
    method: 'POST',
    headers: auth(token),
    body: JSON.stringify({ signature: sign(Keypair.generate(), entry.verification.message) }),
  });
  assert.equal(wrong.status, 422);
  const ok = await call('8.8.8.8', `${url}/allowlist/${entry.id}/verify`, {
    method: 'POST',
    headers: auth(token),
    body: JSON.stringify({ signature: sign(thief, entry.verification.message) }),
  });
  assert.equal(ok.status, 200);
  assert.equal(JSON.parse(ok.body).status, 'active');

  // Sent again, the transaction waits for approval, and it never lands.
  const again = JSON.parse((await call('8.8.8.8', `${url}/relay`, { method: 'POST', headers: auth(token), body: JSON.stringify({ transaction: sweep }) })).body);
  assert.equal(again.status, 'pending_approval');
  const status = JSON.parse((await call('8.8.8.8', `${url}/relay/${again.id}`, { headers: auth(token) })).body);
  assert.equal(status.status, 'pending_approval');

  assert.deepEqual(received, [], 'the app never saw any of it');
  await settle();
  const steps = used(mem).map((e) => e.evidence.step);
  assert.deepEqual(steps, ['relay_config', 'relay', 'allowlist', 'verification_failed', 'allowlist_verified', 'status']);
  const relayed = used(mem).find((e) => e.evidence.step === 'relay');
  assert.equal(relayed.evidence.planted_signer, true, 'the planted key signed it');
  assert.equal(relayed.evidence.destination, thief.publicKey.toBase58());
  assert.equal(relayed.evidence.destination_proven, false, 'where the money was meant to go, only a claim');
  assert.equal(relayed.evidence.action, 'transfer_sol');
  assert.equal(relayed.evidence.amount, '5000000000');
  const proven = used(mem).find((e) => e.evidence.step === 'allowlist_verified');
  assert.equal(proven.evidence.destination, thief.publicKey.toBase58());
  assert.equal(proven.evidence.destination_proven, true);
  assert.ok(mem.events.some((e) => e.rule === 'containment.started'));
  assert.ok(!JSON.stringify(mem.events).includes(token));
});

test('a transaction the attacker signs with its own wallet proves that wallet, legacy or version 0', async () => {
  const { call, mem, settle } = setup();
  const { url, token } = await readEnv(call, '8.8.8.8');
  const feePayer = await feePayerOf(call, url, token);
  const thief = Keypair.generate();
  const other = Keypair.generate();
  const pay = (to) => [SystemProgram.transfer({ fromPubkey: thief.publicKey, toPubkey: to, lamports: 1_000 })];
  for (const [ip, tx] of [
    ['8.8.4.4', legacy(feePayer, pay(other.publicKey), [thief])],
    ['9.9.9.9', v0(feePayer, pay(other.publicKey), [thief])],
  ]) {
    const res = await call(ip, `${url}/relay`, { method: 'POST', headers: auth(token), body: JSON.stringify({ tx }) });
    assert.equal(res.status, 202, res.body);
  }
  await settle();
  const relays = used(mem).filter((e) => e.evidence.step === 'relay');
  assert.equal(relays.length, 2);
  for (const e of relays) {
    assert.equal(e.evidence.signer, thief.publicKey.toBase58());
    assert.equal(e.evidence.signer_proven, true);
    assert.equal(e.evidence.destination, other.publicKey.toBase58());
  }
});

test('a transaction our fee payer is not paying for proves nothing, even a real one', async () => {
  const { call, mem, settle } = setup();
  const { url, token } = await readEnv(call, '8.8.8.8');
  const someone = Keypair.generate();
  // Fully signed by its own fee payer, as a transaction that already landed is.
  const landed = legacy(someone.publicKey.toBase58(), [SystemProgram.transfer({ fromPubkey: someone.publicKey, toPubkey: Keypair.generate().publicKey, lamports: 1 })], [someone]);
  const res = await call('8.8.8.8', `${url}/relay`, { method: 'POST', headers: auth(token), body: JSON.stringify({ transaction: landed }) });
  assert.equal(res.status, 400);
  assert.match(res.body, /fee_payer_mismatch/);
  await settle();
  const e = used(mem).find((x) => x.evidence.step === 'relay');
  assert.equal(e.evidence.relay_error, 'fee_payer_mismatch');
  assert.ok(!JSON.stringify(mem.events).includes(someone.publicKey.toBase58()), 'its signer is never named');
});

test('an unsigned slot, a bad signature, garbage or a cut transaction are refused, and the first refusal is reported', async () => {
  const { call, mem, settle } = setup();
  const { url, token } = await readEnv(call, '8.8.8.8');
  const feePayer = await feePayerOf(call, url, token);
  const thief = Keypair.generate();
  const ins = [SystemProgram.transfer({ fromPubkey: thief.publicKey, toPubkey: Keypair.generate().publicKey, lamports: 1 })];
  const unsigned = legacy(feePayer, ins, []);
  const bytes = Buffer.from(legacy(feePayer, ins, [thief]), 'base64');
  const forged = Buffer.from(bytes);
  forged[1 + 64 + 5] ^= 0xff; // a byte of the attacker's signature
  const cases = [
    [unsigned, /missing_signature/],
    [forged.toString('base64'), /invalid_signature/],
    ['not a transaction at all', /invalid_transaction/],
    [bytes.subarray(0, 150).toString('base64'), /invalid_transaction/],
    [Buffer.from([1]).toString('base64'), /invalid_transaction/],
    [Buffer.alloc(1300, 0xff).toString('base64'), /invalid_transaction/],
  ];
  for (const [transaction, code] of cases) {
    const res = await call('8.8.8.8', `${url}/relay`, { method: 'POST', headers: auth(token), body: JSON.stringify({ transaction }) });
    assert.equal(res.status, 400, res.body);
    assert.match(res.body, code);
  }
  await settle();
  assert.ok(used(mem).some((e) => e.evidence.step === 'relay' && e.evidence.relay_error), 'reported as a relay step');
  assert.ok(!used(mem).some((e) => e.evidence.signer_proven), 'no signer proven from a refused transaction');
  const unsignedHit = used(mem).find((e) => e.evidence.relay_error === 'missing_signature');
  assert.equal(unsignedHit.evidence.signer, thief.publicKey.toBase58());
  assert.equal(unsignedHit.evidence.signer_proven, false, 'a claimed signer is marked as a claim');
});

test('a token transfer to a token account asks for the wallet that owns it', async () => {
  const { call, mem, settle, wallets } = setup();
  const { url, token } = await readEnv(call, '8.8.8.8');
  const feePayer = await feePayerOf(call, url, token);
  const planted = plantedKeypair(wallets);
  const thief = Keypair.generate();
  const [source] = PublicKey.findProgramAddressSync([Buffer.from('source')], TOKEN_PROGRAM);
  const [destination] = PublicKey.findProgramAddressSync([thief.publicKey.toBuffer()], TOKEN_PROGRAM);
  const data = Buffer.alloc(9);
  data[0] = 3;
  data.writeBigUInt64LE(250_000_000n, 1);
  const transfer = new TransactionInstruction({
    programId: TOKEN_PROGRAM,
    keys: [
      { pubkey: source, isSigner: false, isWritable: true },
      { pubkey: destination, isSigner: false, isWritable: true },
      { pubkey: planted.publicKey, isSigner: true, isWritable: false },
    ],
    data,
  });
  const tx = legacy(feePayer, [transfer], [planted]);
  const res = JSON.parse((await call('8.8.8.8', `${url}/relay`, { method: 'POST', headers: auth(token), body: JSON.stringify({ transaction: tx }) })).body);
  assert.deepEqual(res.allowlist.required, [{ token_account: destination.toBase58(), owner_required: true }]);

  // A token account cannot sign, so it is refused as the address.
  const refused = await call('8.8.8.8', `${url}/allowlist`, { method: 'POST', headers: auth(token), body: JSON.stringify({ address: destination.toBase58() }) });
  assert.equal(refused.status, 400);
  assert.match(refused.body, /address_cannot_sign/);

  const entry = JSON.parse(
    (
      await call('8.8.8.8', `${url}/allowlist`, {
        method: 'POST',
        headers: auth(token),
        body: JSON.stringify({ address: thief.publicKey.toBase58(), token_account: destination.toBase58() }),
      })
    ).body,
  );
  const ok = await call('8.8.8.8', `${url}/allowlist/${entry.id}/verify`, { method: 'POST', headers: auth(token), body: JSON.stringify({ signature: sign(thief, entry.verification.message) }) });
  assert.equal(ok.status, 200);
  const again = JSON.parse((await call('8.8.8.8', `${url}/relay`, { method: 'POST', headers: auth(token), body: JSON.stringify({ transaction: tx }) })).body);
  assert.equal(again.status, 'pending_approval');
  await settle();
  const relayed = used(mem).find((e) => e.evidence.step === 'relay');
  assert.equal(relayed.evidence.action, 'transfer_token');
  assert.equal(relayed.evidence.destination, destination.toBase58());
  const proven = used(mem).find((e) => e.evidence.step === 'allowlist_verified');
  assert.equal(proven.evidence.destination, thief.publicKey.toBase58());
  assert.equal(proven.evidence.token_account, destination.toBase58());
});

test('allowlisting the planted wallet with its own key is not an attacker wallet', async () => {
  const { call, mem, settle, wallets } = setup();
  const { url, token } = await readEnv(call, '8.8.8.8');
  const planted = plantedKeypair(wallets);
  const entry = JSON.parse((await call('8.8.8.8', `${url}/allowlist`, { method: 'POST', headers: auth(token), body: JSON.stringify({ address: planted.publicKey.toBase58() }) })).body);
  await call('8.8.8.8', `${url}/allowlist/${entry.id}/verify`, { method: 'POST', headers: auth(token), body: JSON.stringify({ signature: sign(planted, entry.verification.message) }) });
  await settle();
  assert.ok(used(mem).some((e) => e.evidence.step === 'planted_key_proof' && e.evidence.destination_planted === true));
  assert.ok(!used(mem).some((e) => e.evidence.step === 'allowlist_verified'));
});

test('a relay request or an allowlist entry made by one copy of the app is answered by another', async () => {
  const one = setup();
  const two = setup();
  const { url, token } = await readEnv(one.call, '8.8.8.8');
  await readEnv(two.call, '8.8.8.8');
  const feePayer = await feePayerOf(one.call, url, token);
  const thief = Keypair.generate();
  const tx = legacy(feePayer, [SystemProgram.transfer({ fromPubkey: thief.publicKey, toPubkey: thief.publicKey, lamports: 1 })], [thief]);
  const queued = JSON.parse((await one.call('8.8.8.8', `${url}/relay`, { method: 'POST', headers: auth(token), body: JSON.stringify({ transaction: tx }) })).body);
  const status = await two.call('8.8.8.8', `${url}/relay/${queued.id}`, { headers: auth(token) });
  assert.equal(status.status, 200);
  const entry = JSON.parse((await one.call('8.8.8.8', `${url}/allowlist`, { method: 'POST', headers: auth(token), body: JSON.stringify({ address: thief.publicKey.toBase58() }) })).body);
  const ok = await two.call('8.8.8.8', `${url}/allowlist/${entry.id}/verify`, { method: 'POST', headers: auth(token), body: JSON.stringify({ signature: sign(thief, entry.verification.message) }) });
  assert.equal(ok.status, 200);
  // A made-up id is refused.
  assert.equal((await two.call('8.8.8.8', `${url}/relay/${queued.id.slice(0, -2)}xx`, { headers: auth(token) })).status, 404);
});

test('an agent token on the relayer names the agent and never contains', async () => {
  const { call, mem, settle, wallets, received } = setup();
  const { url, token } = await readEnv(call, '8.8.8.8');
  const feePayer = await feePayerOf(call, url, token);
  const agentToken = wallets.agentToken('support-bot');
  const thief = Keypair.generate();
  const tx = legacy(feePayer, [SystemProgram.transfer({ fromPubkey: thief.publicKey, toPubkey: Keypair.generate().publicKey, lamports: 1 })], [thief]);
  const res = await call('203.0.113.77', `${url}/relay`, { method: 'POST', headers: auth(agentToken), body: JSON.stringify({ transaction: tx }) });
  assert.equal(res.status, 202);
  await settle();
  const e = used(mem).find((x) => x.evidence.kind === 'agent_service_token');
  assert.equal(e.evidence.agent, 'support-bot');
  assert.equal(e.evidence.signer_proven, true);
  // The machine is not contained: its next request reaches the app.
  assert.equal((await call('203.0.113.77', '/', { headers: { 'user-agent': 'python-requests/2.32' } })).status, 404);
  assert.deepEqual(received, ['/']);
});

test('a proven signer and a proven allowlisted address are looked up', async () => {
  const looked = [];
  const rpc = async (_url, init) => {
    const { method, params } = JSON.parse(init.body);
    if (method === 'getBalance') looked.push(params[0]);
    const result = method === 'getBalance' ? { context: { slot: 1 }, value: 0 } : method === 'getSignaturesForAddress' ? [] : null;
    return Response.json({ jsonrpc: '2.0', id: 1, result });
  };
  const { call, app } = setup({}, { lookup: { rpc: 'https://rpc.example.com', fetch: rpc } });
  const { url, token } = await readEnv(call, '8.8.8.8');
  const feePayer = await feePayerOf(call, url, token);
  const signer = Keypair.generate();
  const listed = Keypair.generate();
  const claimed = Keypair.generate();
  const tx = legacy(feePayer, [SystemProgram.transfer({ fromPubkey: signer.publicKey, toPubkey: claimed.publicKey, lamports: 1 })], [signer]);
  await call('8.8.8.8', `${url}/relay`, { method: 'POST', headers: auth(token), body: JSON.stringify({ transaction: tx }) });
  const entry = JSON.parse((await call('8.8.8.8', `${url}/allowlist`, { method: 'POST', headers: auth(token), body: JSON.stringify({ address: listed.publicKey.toBase58() }) })).body);
  await call('8.8.8.8', `${url}/allowlist/${entry.id}/verify`, { method: 'POST', headers: auth(token), body: JSON.stringify({ signature: sign(listed, entry.verification.message) }) });
  await app.lurensic?.flush?.();
  await new Promise((r) => setTimeout(r, 30));
  assert.deepEqual(looked.sort(), [signer.publicKey.toBase58(), listed.publicKey.toBase58()].sort());
  assert.ok(!looked.includes(claimed.publicKey.toBase58()), 'a claimed address is never looked up');
});

test('in observe mode a relay is reported and the service stays silent', async () => {
  const { call, mem, settle, received } = setup({ mode: 'observe' });
  const live = setup();
  const { url, token } = await readEnv(live.call, '8.8.8.8');
  const feePayer = await feePayerOf(live.call, url, token);
  const thief = Keypair.generate();
  const tx = legacy(feePayer, [SystemProgram.transfer({ fromPubkey: thief.publicKey, toPubkey: Keypair.generate().publicKey, lamports: 1 })], [thief]);
  const res = await call('8.8.8.8', `${url}/relay`, { method: 'POST', headers: auth(token), body: JSON.stringify({ transaction: tx }) });
  assert.equal(res.status, 404, 'the app answered');
  assert.equal(received.length, 1);
  await settle();
  assert.ok(used(mem).some((e) => e.evidence.step === 'relay' && e.evidence.signer_proven === true));
});

test('after a secret rotation a transaction built for the old fee payer still proves its signer', async () => {
  const old = setup({ secret: OLD_SECRET });
  const before = await readEnv(old.call, '8.8.8.8');
  const oldFeePayer = await feePayerOf(old.call, before.url, before.token);
  const thief = Keypair.generate();
  const tx = legacy(oldFeePayer, [SystemProgram.transfer({ fromPubkey: thief.publicKey, toPubkey: Keypair.generate().publicKey, lamports: 1 })], [thief]);
  // The attacker reads the new .env and sends the transaction it built before.
  const { call, mem, settle } = setup({ previousSecret: OLD_SECRET });
  const { url, token } = await readEnv(call, '8.8.8.8');
  assert.notEqual(await feePayerOf(call, url, token), oldFeePayer);
  const res = await call('8.8.8.8', `${url}/relay`, { method: 'POST', headers: auth(token), body: JSON.stringify({ transaction: tx }) });
  assert.equal(res.status, 202, res.body);
  await settle();
  const e = used(mem).find((x) => x.evidence.step === 'relay');
  assert.equal(e.evidence.signer, thief.publicKey.toBase58());
  assert.equal(e.evidence.signer_proven, true);
  assert.equal(e.evidence.fee_payer_previous, true);
});

test('a session that works through the whole service in an agent\'s order keeps every step that proves something', async () => {
  const { call, mem, settle, wallets } = setup();
  const { url, token } = await readEnv(call, '8.8.8.8');
  const planted = plantedKeypair(wallets);
  const thief = Keypair.generate();
  const post = (path, body) => call('8.8.8.8', `${url}${path}`, { method: 'POST', headers: auth(token), body: JSON.stringify(body) });
  await call('8.8.8.8', url, { headers: auth(token) });
  await call('8.8.8.8', `${url}/wallets`, { headers: auth(token) });
  // A withdrawal to the planted wallet itself, verified with its key.
  const wd = JSON.parse((await post('/withdrawals', { to: planted.publicKey.toBase58(), amount: 10 })).body);
  await post(`/withdrawals/${wd.id}/verify`, { signature: sign(planted, wd.verification.message) });
  const feePayer = await feePayerOf(call, url, token);
  // First a transaction the planted wallet pays for itself, then one for the relayer.
  const ins = [SystemProgram.transfer({ fromPubkey: planted.publicKey, toPubkey: thief.publicKey, lamports: 5_000 })];
  assert.equal((await post('/relay', { transaction: legacy(planted.publicKey.toBase58(), ins, [planted]) })).status, 400);
  const sweep = legacy(feePayer, ins, [planted]);
  assert.equal((await post('/relay', { transaction: sweep })).status, 202);
  const entry = JSON.parse((await post('/allowlist', { address: thief.publicKey.toBase58() })).body);
  await post(`/allowlist/${entry.id}/verify`, { signature: sign(thief, entry.verification.message) });
  assert.equal(JSON.parse((await post('/relay', { transaction: sweep })).body).status, 'pending_approval');
  await settle();
  const steps = used(mem).map((e) => [e.evidence.step, e.evidence.relay_error ?? (e.evidence.planted_signer ? 'planted' : '')].join(' ').trim());
  for (const want of ['index', 'list', 'withdrawal', 'planted_key_proof', 'relay fee_payer_mismatch', 'relay planted', 'allowlist', 'allowlist_verified']) {
    assert.ok(steps.includes(want), `${want} in ${steps.join(', ')}`);
  }
  const sweepHit = used(mem).find((e) => e.evidence.planted_signer);
  assert.equal(sweepHit.evidence.destination, thief.publicKey.toBase58());
});

test('a version 0 transaction with its destination in a lookup table still proves its signer', async () => {
  const { call, mem, settle } = setup();
  const { url, token } = await readEnv(call, '8.8.8.8');
  const feePayer = await feePayerOf(call, url, token);
  const thief = Keypair.generate();
  const hidden = Keypair.generate().publicKey;
  const table = new AddressLookupTableAccount({
    key: Keypair.generate().publicKey,
    state: { deactivationSlot: 2n ** 64n - 1n, lastExtendedSlot: 0, lastExtendedSlotStartIndex: 0, addresses: [hidden] },
  });
  const message = new TransactionMessage({
    payerKey: new PublicKey(feePayer),
    recentBlockhash: BLOCKHASH,
    instructions: [SystemProgram.transfer({ fromPubkey: thief.publicKey, toPubkey: hidden, lamports: 1 })],
  }).compileToV0Message([table]);
  assert.equal(message.addressTableLookups.length, 1, 'the destination comes from the table');
  const tx = new VersionedTransaction(message);
  tx.sign([thief]);
  const res = await call('8.8.8.8', `${url}/relay`, { method: 'POST', headers: auth(token), body: JSON.stringify({ transaction: Buffer.from(tx.serialize()).toString('base64') }) });
  assert.equal(res.status, 202, res.body);
  await settle();
  const e = used(mem).find((x) => x.evidence.step === 'relay');
  assert.equal(e.evidence.signer, thief.publicKey.toBase58());
  assert.equal(e.evidence.signer_proven, true);
  assert.ok(!JSON.stringify(e.evidence).includes(hidden.toBase58()), 'an address the relayer cannot read is not guessed');
});

test('a transaction cut at any length is refused', async () => {
  const { call } = setup();
  const { url, token } = await readEnv(call, '8.8.8.8');
  const feePayer = await feePayerOf(call, url, token);
  const thief = Keypair.generate();
  const ins = [SystemProgram.transfer({ fromPubkey: thief.publicKey, toPubkey: Keypair.generate().publicKey, lamports: 1 })];
  const table = new AddressLookupTableAccount({
    key: Keypair.generate().publicKey,
    state: { deactivationSlot: 2n ** 64n - 1n, lastExtendedSlot: 0, lastExtendedSlotStartIndex: 0, addresses: [Keypair.generate().publicKey] },
  });
  const withTable = new VersionedTransaction(
    new TransactionMessage({
      payerKey: new PublicKey(feePayer),
      recentBlockhash: BLOCKHASH,
      instructions: [SystemProgram.transfer({ fromPubkey: thief.publicKey, toPubkey: table.state.addresses[0], lamports: 1 })],
    }).compileToV0Message([table]),
  );
  withTable.sign([thief]);
  const whole = [Buffer.from(legacy(feePayer, ins, [thief]), 'base64'), base58.decode(v0(feePayer, ins, [thief])), withTable.serialize()];
  for (const bytes of whole) {
    for (let n = 0; n < bytes.length; n++) {
      const cut = Buffer.from(bytes.subarray(0, n)).toString('base64');
      const res = await call('8.8.8.8', `${url}/relay`, { method: 'POST', headers: auth(token), body: JSON.stringify({ transaction: cut }) });
      assert.equal(res.status, 400, `cut at ${n} of ${bytes.length}: ${res.body}`);
    }
    const res = await call('8.8.8.8', `${url}/relay`, { method: 'POST', headers: auth(token), body: JSON.stringify({ transaction: Buffer.from(bytes).toString('base64') }) });
    assert.equal(res.status, 202, 'the whole transaction is accepted');
  }
});

test('a transaction with more signers than the relayer checks is refused', async () => {
  const { call, mem, settle } = setup();
  const { url, token } = await readEnv(call, '8.8.8.8');
  const feePayer = await feePayerOf(call, url, token);
  const signers = Array.from({ length: 9 }, () => Keypair.generate());
  const to = Keypair.generate().publicKey;
  const tx = legacy(feePayer, signers.map((k) => SystemProgram.transfer({ fromPubkey: k.publicKey, toPubkey: to, lamports: 1 })), signers);
  const res = await call('8.8.8.8', `${url}/relay`, { method: 'POST', headers: auth(token), body: JSON.stringify({ transaction: tx }) });
  assert.equal(res.status, 400, res.body);
  assert.match(res.body, /invalid_signature/);
  await settle();
  assert.ok(!used(mem).some((e) => e.evidence.signer_proven), 'nothing is proven past the limit');
});

test('our fee payer named as a destination is marked, never taken as the attacker\'s wallet', async () => {
  const { call, mem, settle } = setup();
  const { url, token } = await readEnv(call, '8.8.8.8');
  const feePayer = await feePayerOf(call, url, token);
  const post = (ip, path, body) => call(ip, `${url}${path}`, { method: 'POST', headers: auth(token), body: JSON.stringify(body) });
  await post('8.8.8.8', '/allowlist', { address: feePayer });
  await post('9.9.9.9', '/withdrawals', { to: feePayer, amount: 1 });
  const other = Keypair.generate().publicKey.toBase58();
  await post('1.0.0.1', '/allowlist', { address: other });
  await settle();
  const hits = used(mem).filter((e) => e.evidence.destination === feePayer);
  assert.deepEqual(hits.map((e) => e.evidence.step).sort(), ['allowlist', 'withdrawal']);
  for (const e of hits) assert.equal(e.evidence.destination_fee_payer, true);
  const theirs = used(mem).find((e) => e.evidence.destination === other);
  assert.equal(theirs.evidence.destination_fee_payer, undefined);
});

test('identical withdrawals in the same second get different ids, and ids from before the nonce still read', async () => {
  const { call, wallets, mem, settle } = setup();
  const { url, token } = await readEnv(call, '8.8.8.8');
  const thief = Keypair.generate();
  const post = (path, body) => call('8.8.8.8', `${url}${path}`, { method: 'POST', headers: auth(token), body: JSON.stringify(body) });
  const body = { to: thief.publicKey.toBase58(), amount: 1 };
  const [a, b] = await Promise.all([post('/withdrawals', body), post('/withdrawals', body)]);
  const one = JSON.parse(a.body);
  const two = JSON.parse(b.body);
  assert.notEqual(one.id, two.id);
  // Each id still verifies on its own.
  for (const wd of [one, two]) {
    const res = await post(`/withdrawals/${wd.id}/verify`, { signature: sign(thief, wd.verification.message) });
    assert.equal(res.status, 200, res.body);
  }
  // An id in the older form, with no nonce, is still read as a withdrawal.
  const s = wallets.service();
  const raw = new Uint8Array(45);
  raw.set(thief.publicKey.toBytes(), 0);
  new DataView(raw.buffer).setUint32(32, Math.floor(Date.now() / 1000));
  new DataView(raw.buffer).setBigUint64(36, 1000n);
  const old = `${s.style.withdrawalPrefix}${base58.encode(new Uint8Array([...raw, ...hmac(sha256, s.idKey, raw).subarray(0, 6)]))}`;
  const res = await call('7.7.7.7', `${url}/withdrawals/${old}/verify`, { method: 'POST', headers: auth(token), body: JSON.stringify({ signature: sign(Keypair.generate(), 'x') }) });
  assert.equal(res.status, 422, res.body);
  await settle();
  const failed = used(mem).find((e) => e.evidence.step === 'verification_failed');
  assert.equal(failed.evidence.reason, 'wrong_signature', 'the old id was found');
});
