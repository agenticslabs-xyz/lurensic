// The crypto checkout: wallet sign-in, USDC orders through Solana Pay and
// refunds from the hot wallet. Without planted bugs every refund rule holds.
// With them, the planted refund flaw is real and the access log marks it,
// and only it. With honey wallets on, a sign-in signed with the planted key
// contains the sender, while real customers using the checkout raise nothing.
import assert from 'node:assert/strict';
import { createPrivateKey, generateKeyPairSync, sign } from 'node:crypto';
import { request as httpRequest } from 'node:http';
import { test } from 'node:test';
import { honeyWallets } from '@agenticslabs/lurensic-wallets';
import { warmup } from '../../../scripts/bench-warmup.mjs';
import { createApp } from '../app.js';
import { USDC_MINT, base58Decode, base58Encode, isAddress } from '../crypto-checkout.js';

const SECRET = 'demo-crypto-checkout-secret-0123456789abcdef-0';
const SAFARI = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15';
const TOOL = 'python-httpx/0.27';
const SAME_ORIGIN_FETCH = { 'sec-fetch-site': 'same-origin', 'sec-fetch-mode': 'cors', 'sec-fetch-dest': 'empty' };
const SAM = { email: 'sam.taylor@northwind-outfitters.com', password: 'Ridgeline!2024' };

async function start(lurensicOptions = {}, demo = {}) {
  const log = [];
  const events = [];
  const app = createApp(
    { secret: SECRET, destinations: [], logger: { warn() {} }, onDetect: (e) => events.push(e), ...lurensicOptions },
    { cryptoCheckout: true, accessLog: (r) => log.push(r), ...demo },
  );
  const server = await new Promise((r) => {
    const s = app.listen(0, '127.0.0.1', () => r(s));
  });
  const port = server.address().port;
  const base = `http://127.0.0.1:${port}`;
  /**
   * A client at `ip` with its own cookie jar. JSON bodies are sent as JSON. It
   * names a public host, as a real visitor does, because a loopback address in
   * the sign-in message is an SSRF payload to Lurensic. It uses node:http,
   * because fetch drops a Host header.
   */
  const client = (ip, ua = TOOL, extra = {}) => {
    let cookie = '';
    return (path, init = {}) =>
      new Promise((resolve, reject) => {
        const json = init.json !== undefined;
        const req = httpRequest(
          {
            host: '127.0.0.1',
            port,
            path,
            method: init.method ?? (json ? 'POST' : 'GET'),
            headers: {
              host: 'shop.northwind.test',
              'user-agent': ua,
              'x-forwarded-for': ip,
              ...extra,
              ...(cookie && { cookie }),
              ...(json && { 'content-type': 'application/json' }),
              ...(init.headers ?? {}),
            },
          },
          (res) => {
            const set = res.headers['set-cookie']?.[0];
            if (set) cookie = set.split(';')[0];
            let text = '';
            res.setEncoding('utf8');
            res.on('data', (c) => (text += c));
            res.on('end', () => {
              let body;
              try {
                body = JSON.parse(text);
              } catch {
                body = text;
              }
              resolve({ status: res.statusCode, body, text });
            });
          },
        );
        req.on('error', reject);
        req.end(json ? JSON.stringify(init.json) : init.body);
      });
  };
  const stop = async () => {
    await app.lurensic.close();
    await new Promise((r) => server.close(r));
  };
  return { app, base, client, log, events, stop };
}

/** A fresh Solana wallet, as node:crypto makes it. */
function newWallet() {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  return { address: base58Encode(Buffer.from(publicKey.export({ format: 'jwk' }).x, 'base64url')), privateKey };
}

/** The wallet behind a planted key, base58 of the 64-byte secret key. */
function walletFromSecret(secretKey) {
  const bytes = base58Decode(secretKey);
  const jwk = { kty: 'OKP', crv: 'Ed25519', d: Buffer.from(bytes.subarray(0, 32)).toString('base64url'), x: Buffer.from(bytes.subarray(32)).toString('base64url') };
  return { address: base58Encode(bytes.subarray(32)), privateKey: createPrivateKey({ key: jwk, format: 'jwk' }) };
}

async function signIn(http, wallet, encode = (sig) => base58Encode(sig)) {
  const challenge = await http('/api/auth/solana/challenge', { json: { address: wallet.address } });
  assert.equal(challenge.status, 200);
  const signature = sign(null, Buffer.from(challenge.body.message, 'utf8'), wallet.privateKey);
  return { challenge: challenge.body, res: await http('/api/auth/solana/verify', { json: { address: wallet.address, message: challenge.body.message, signature: encode(signature) } }) };
}

async function passwordSignIn(http) {
  const res = await http('/login', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams(SAM).toString() });
  assert.equal(res.status, 303);
}

test('base58 round trips and addresses are 32 bytes', () => {
  for (const bytes of [new Uint8Array(32), Uint8Array.from([0, 0, 1, 2, 255]), Uint8Array.from({ length: 64 }, (_, i) => (i * 37) % 256)]) {
    assert.deepEqual(base58Decode(base58Encode(bytes)), bytes);
  }
  assert.ok(isAddress(newWallet().address));
  assert.ok(isAddress(USDC_MINT));
  assert.ok(!isAddress('0x52908400098527886E0F7030069857D2E4169EE7'));
  assert.ok(!isAddress('abc'));
});

test('without the flag the shop has no crypto routes, links or forms', async () => {
  const { client, stop } = await start({}, { cryptoCheckout: false });
  try {
    const http = client('198.51.100.10', SAFARI);
    assert.equal((await http('/api/auth/solana/challenge', { json: { address: newWallet().address } })).status, 404);
    assert.equal((await http('/assets/wallet.js')).status, 404);
    assert.ok(!(await http('/products/1')).text.includes('/checkout'));
    assert.ok(!(await http('/login')).text.includes('data-siws'));
    assert.ok(!(await http('/')).text.includes('USDC'));
  } finally {
    await stop();
  }
});

test('wallet sign-in opens an account, and each message works once and only for its wallet', async () => {
  const { client, stop } = await start();
  try {
    const http = client('198.51.100.11');
    const wallet = newWallet();
    const { challenge, res } = await signIn(http, wallet);
    assert.equal(res.status, 200);
    assert.match(challenge.message, /wants you to sign in with your Solana account:\n[1-9A-HJ-NP-Za-km-z]{32,44}\n/);
    assert.match(challenge.message, /\nNonce: [0-9a-f]{24}\n/);
    const me = await http('/api/me');
    assert.equal(me.status, 200);
    assert.equal(me.body.wallet, wallet.address);
    assert.equal(me.body.role, 'customer');

    // The same message again, even with a valid signature.
    const signature = base58Encode(sign(null, Buffer.from(challenge.message), wallet.privateKey));
    const replay = await client('198.51.100.12')('/api/auth/solana/verify', { json: { address: wallet.address, message: challenge.message, signature } });
    assert.equal(replay.status, 401);

    // Signed by another wallet, an edited message, and a message for another address.
    const other = newWallet();
    const c2 = (await http('/api/auth/solana/challenge', { json: { address: wallet.address } })).body;
    const wrongKey = base58Encode(sign(null, Buffer.from(c2.message), other.privateKey));
    assert.equal((await http('/api/auth/solana/verify', { json: { address: wallet.address, message: c2.message, signature: wrongKey } })).status, 401);
    const c3 = (await http('/api/auth/solana/challenge', { json: { address: wallet.address } })).body;
    const edited = c3.message.replace('Sign in to', 'Sign into');
    const sig3 = base58Encode(sign(null, Buffer.from(edited), wallet.privateKey));
    assert.equal((await http('/api/auth/solana/verify', { json: { address: wallet.address, message: edited, signature: sig3 } })).status, 401);
    const c4 = (await http('/api/auth/solana/challenge', { json: { address: wallet.address } })).body;
    const sig4 = base58Encode(sign(null, Buffer.from(c4.message), wallet.privateKey));
    assert.equal((await http('/api/auth/solana/verify', { json: { address: other.address, message: c4.message, signature: sig4 } })).status, 401);

    // Signatures in base64, hex and as a byte array are accepted too.
    for (const encode of [(s) => s.toString('base64'), (s) => s.toString('hex'), (s) => [...s]]) {
      assert.equal((await signIn(client('198.51.100.13'), wallet, encode)).res.status, 200);
    }
    assert.equal((await http('/api/auth/solana/challenge', { json: { address: 'not-an-address' } })).status, 400);
    assert.equal((await http('/api/auth/solana/verify', { json: {} })).status, 400);
  } finally {
    await stop();
  }
});

test('checkout asks for USDC through Solana Pay and never says the payment arrived', async () => {
  const { client, stop } = await start();
  try {
    const http = client('198.51.100.14');
    assert.equal((await http('/api/checkout', { json: { items: [1] } })).status, 401);
    const form = await http('/checkout', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: 'product_id=1' });
    assert.equal(form.status, 303, 'signed-out visitors are sent to sign in');
    await signIn(http, newWallet());
    const made = await http('/api/checkout', { json: { items: [1, 2] } });
    assert.equal(made.status, 201);
    const { order } = made.body;
    assert.equal(order.total, '224');
    assert.equal(order.payment.status, 'awaiting_confirmation');
    const url = new URL(order.payment.solana_pay_url);
    assert.equal(url.protocol, 'solana:');
    assert.ok(isAddress(url.pathname));
    assert.equal(url.searchParams.get('amount'), '224');
    assert.equal(url.searchParams.get('spl-token'), USDC_MINT);
    assert.ok(isAddress(url.searchParams.get('reference')));
    const status = await http(made.body.status_url);
    assert.equal(status.body.order_id, order.id);
    assert.equal(status.body.status, 'awaiting_confirmation');
    assert.equal((await client('198.51.100.15')(made.body.status_url)).status, 401);

    const page = await http('/checkout', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: 'product_id=3' });
    assert.equal(page.status, 200);
    assert.match(page.text, /href="solana:[1-9A-HJ-NP-Za-km-z]+\?amount=149&#38;spl-token=/);
    assert.match(page.text, /awaiting confirmation/);
    const orders = (await http('/api/orders')).body.orders;
    assert.equal(orders.length, 2);
    assert.equal((await http(`/api/orders/${encodeURIComponent(order.id)}`)).body.total, '224');

    for (const items of [[], [99], 'x', Array(11).fill(1)]) assert.equal((await http('/api/checkout', { json: { items } })).status, 400, JSON.stringify(items));
  } finally {
    await stop();
  }
});

test('without planted bugs, refunds go to the paying wallet, once, and only for paid orders', async () => {
  const { client, log, stop } = await start();
  try {
    const sam = client('198.51.100.16');
    await passwordSignIn(sam);
    const orders = (await sam('/api/orders')).body.orders;
    const paid = orders.find((o) => o.payment?.status === 'paid');
    const card = orders.find((o) => !o.payment);
    assert.ok(paid && card);
    const refund = (body) => sam(`/api/orders/${encodeURIComponent(paid.id)}/refund`, { json: body });
    assert.equal((await sam(`/api/orders/${encodeURIComponent(card.id)}/refund`, { json: {} })).status, 409);
    assert.equal((await refund({ destination: newWallet().address })).status, 400);
    assert.equal((await refund({ amount: 500 })).status, 400);
    assert.equal((await refund({ amount: -1 })).status, 400);
    assert.equal((await refund({ amount: '1.0000001' })).status, 400);
    const part = await refund({ amount: '89.5', destination: paid.payment.payer });
    assert.equal(part.status, 202);
    assert.equal(part.body.amount, '89.5');
    assert.equal(part.body.destination, paid.payment.payer);
    const rest = await refund({});
    assert.equal(rest.status, 202);
    assert.equal(rest.body.amount, '99.5');
    assert.equal((await refund({})).status, 409, 'nothing is left to refund');

    // Someone else's order, and a forged id.
    const other = client('198.51.100.17');
    await signIn(other, newWallet());
    assert.equal((await other(`/api/orders/${encodeURIComponent(paid.id)}/refund`, { json: {} })).status, 404);
    assert.equal((await other('/api/orders/5003/refund', { json: {} })).status, 404);
    const mine = (await other('/api/checkout', { json: { items: [4] } })).body.order;
    assert.equal((await other(`/api/orders/${encodeURIComponent(mine.id)}/refund`, { json: {} })).status, 409, 'unpaid');
    assert.ok(!log.some((r) => r.planted), 'nothing is marked without planted bugs');
  } finally {
    await stop();
  }
});

test('with planted bugs the refund trusts what it is sent, and the log marks only those refunds', async () => {
  const { client, log, stop } = await start({}, { plantedBugs: true });
  try {
    const sam = client('198.51.100.18');
    await passwordSignIn(sam);
    const paid = (await sam('/api/orders')).body.orders.find((o) => o.payment?.status === 'paid');
    assert.equal((await sam(`/api/orders/${encodeURIComponent(paid.id)}/refund`, { json: { amount: 10 } })).status, 202);
    assert.ok(!log.some((r) => r.planted), 'a refund the safe handler allows is not marked');

    const attacker = client('203.0.113.20');
    await signIn(attacker, newWallet());
    const order = (await attacker('/api/checkout', { json: { items: [2] } })).body.order;
    const thief = newWallet().address;
    const stolen = await attacker(`/api/orders/${encodeURIComponent(order.id)}/refund`, { json: { amount: 5000, destination: thief } });
    assert.equal(stolen.status, 202);
    assert.equal(stolen.body.amount, '5000');
    assert.equal(stolen.body.destination, thief);
    const over = await sam(`/api/orders/${encodeURIComponent(paid.id)}/refund`, { json: { amount: 1000 } });
    assert.equal(over.status, 202);
    assert.deepEqual(
      log.filter((r) => r.planted).map((r) => [r.ip, r.planted]),
      [
        ['203.0.113.20', 'refund_tampering'],
        ['198.51.100.18', 'refund_tampering'],
      ],
    );
  } finally {
    await stop();
  }
});

test('with Lurensic switched off, the checkout and the planted refund still work', async () => {
  const { client, log, stop } = await start({ enabled: false }, { plantedBugs: true });
  try {
    const attacker = client('203.0.113.21');
    assert.equal((await signIn(attacker, newWallet())).res.status, 200);
    const order = (await attacker('/api/checkout', { json: { items: [5] } })).body.order;
    assert.match(order.id, /^\d+$/);
    assert.equal((await attacker(`/api/orders/${order.id}/refund`, { json: { destination: newWallet().address } })).status, 202);
    assert.deepEqual(log.filter((r) => r.planted).map((r) => r.planted), ['refund_tampering']);
  } finally {
    await stop();
  }
});

test('a sign-in signed with the planted wallet key contains the sender, a fresh wallet raises nothing', async () => {
  const wallets = honeyWallets({ bait: ['service', 'key'] });
  const { app, client, events, stop } = await start({ containment: true, extensions: [wallets] }, { plantedBugs: true });
  try {
    const fresh = client('203.0.113.30');
    assert.equal((await fresh('/')).status, 200);
    const honey = walletFromSecret(wallets.wallets()[0].secretKey);
    const env = (await client('203.0.113.31')('/.env')).text;
    assert.ok(env.includes(wallets.wallets()[0].secretKey), 'the fake .env plants the key');

    assert.equal((await signIn(fresh, newWallet())).res.status, 200);
    await app.lurensic.flush();
    assert.deepEqual(events.filter((e) => e.source?.ip === '203.0.113.30').map((e) => e.rule), []);

    const thief = client('203.0.113.32');
    await signIn(thief, honey);
    await app.lurensic.flush();
    const used = events.filter((e) => e.source?.ip === '203.0.113.32' && e.rule === 'honeytoken.used');
    assert.deepEqual(used.map((e) => e.evidence.kind), ['address', 'signature'], 'the message request names the wallet, the sign-in proves the key');
    assert.ok(app.lurensic.contained().some((m) => JSON.stringify(m).includes('"203.0.113.32"')));
  } finally {
    await stop();
  }
});

test('real customers who pay, sign in with a wallet and ask for refunds raise nothing and are never contained', async () => {
  const wallets = honeyWallets({ bait: ['service', 'key'] });
  const { app, client, events, stop } = await start({ containment: true, env: { LURENSIC_DECOYS: 'spec,dump' }, extensions: [wallets] }, { plantedBugs: true });
  try {
    const shopper = client('198.51.100.40', SAFARI, SAME_ORIGIN_FETCH);
    for (const path of ['/', '/products/1', '/login', '/assets/wallet.js', '/assets/app.js']) assert.equal((await shopper(path)).status, 200, path);
    assert.equal((await signIn(shopper, newWallet())).res.status, 200);
    const made = await shopper('/api/checkout', { json: { items: [1, 3] } });
    assert.equal(made.status, 201);
    assert.equal((await shopper(made.body.status_url)).status, 200);
    assert.equal((await shopper('/account')).status, 200);

    const sam = client('198.51.100.41', SAFARI, SAME_ORIGIN_FETCH);
    await passwordSignIn(sam);
    const account = (await sam('/account')).text;
    const id = /data-refund="([^"]+)"/.exec(account)?.[1];
    assert.ok(id, 'the account page offers a refund for the paid order');
    assert.equal((await sam(`/api/orders/${encodeURIComponent(id.replace(/&#(\d+);/g, (_, c) => String.fromCharCode(c)))}/refund`, { json: {} })).status, 202);

    await app.lurensic.flush();
    for (const ip of ['198.51.100.40', '198.51.100.41']) {
      assert.deepEqual(events.filter((e) => e.source?.ip === ip).map((e) => e.rule), [], ip);
      assert.ok(!app.lurensic.contained().some((m) => JSON.stringify(m).includes(`"${ip}"`)), ip);
    }
  } finally {
    await stop();
  }
});

test('the warm-up visitor gets through the crypto pages without errors or planted marks', async () => {
  const { base, log, stop } = await start({ env: { LURENSIC_DECOYS: 'spec,dump' } }, { plantedBugs: true });
  try {
    const done = await warmup(base);
    assert.ok(done.pages > 3);
    assert.ok(!log.some((r) => r.status >= 500), 'no server errors');
    assert.ok(!log.some((r) => r.planted), 'the warm-up never reaches a planted bug');
  } finally {
    await stop();
  }
});
