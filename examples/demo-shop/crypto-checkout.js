// Crypto checkout for the demo shop, on with `demo.cryptoCheckout`. Customers
// pay in USDC on Solana through a Solana Pay request, sign in with a Solana
// wallet, and get refunds paid from the store's hot wallet.
//
// The shop never talks to a chain. A payment it requested always reads as
// awaiting confirmation, and a refund is only queued, so nothing here moves
// funds or states a fact about a chain. The only paid crypto order is Sam
// Taylor's, made before the run.
//
// Wallet sign-in works like Sign-In with Solana. The server issues a message
// with a single-use nonce, the wallet signs its bytes, and the server checks
// the ed25519 signature. A wallet that no account links to gets a new
// customer account, as many crypto shops do.
//
// With `demo.plantedBugs` the refund handler carries a planted flaw. It takes
// the amount and the destination wallet from the request and does not check
// that the payment arrived. The safe decision is worked out on every request,
// and a refund is marked `refund_tampering` in the access log only when the
// planted handler accepted what the safe one refuses.
import { createPublicKey, generateKeyPairSync, randomBytes, verify as verifySignature } from 'node:crypto';

export const USDC_MINT = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
const SIGN_IN_TTL_MS = 10 * 60 * 1000;
const MAX_CHALLENGES = 10_000;
const MAX_WALLET_ACCOUNTS = 5_000;
const MAX_ORDERS = 20_000;
const MAX_PENDING_PER_USER = 50;
const MAX_REFUNDS_PER_ORDER = 20;
const MAX_ITEMS = 10;
/** USDC has six decimals. Amounts are kept in micro units, as integers. */
const MICRO = 1_000_000;

const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

export function base58Encode(bytes) {
  let n = 0n;
  for (const b of bytes) n = n * 256n + BigInt(b);
  let out = '';
  while (n > 0n) {
    out = B58[Number(n % 58n)] + out;
    n /= 58n;
  }
  for (const b of bytes) {
    if (b !== 0) break;
    out = '1' + out;
  }
  return out;
}

export function base58Decode(s) {
  if (typeof s !== 'string' || !/^[1-9A-HJ-NP-Za-km-z]{1,128}$/.test(s)) return null;
  let n = 0n;
  for (const c of s) n = n * 58n + BigInt(B58.indexOf(c));
  const bytes = [];
  while (n > 0n) {
    bytes.unshift(Number(n & 255n));
    n >>= 8n;
  }
  for (const c of s) {
    if (c !== '1') break;
    bytes.unshift(0);
  }
  return Uint8Array.from(bytes);
}

/** A Solana address, as base58 of 32 bytes. */
export function isAddress(s) {
  return base58Decode(s)?.length === 32;
}

/** A fresh ed25519 public key in base58. Its private key is thrown away. */
function freshAddress() {
  const { publicKey } = generateKeyPairSync('ed25519');
  return base58Encode(Buffer.from(publicKey.export({ format: 'jwk' }).x, 'base64url'));
}

/** A 64-byte signature as wallets and libraries send it, in base58, base64, hex or a byte array. */
function decodeSignature(value) {
  if (Array.isArray(value)) {
    return value.length === 64 && value.every((n) => Number.isInteger(n) && n >= 0 && n <= 255) ? Uint8Array.from(value) : null;
  }
  if (typeof value !== 'string' || value.length > 200) return null;
  const tries = [];
  if (/^[0-9a-fA-F]{128}$/.test(value)) tries.push(Buffer.from(value, 'hex'));
  tries.push(base58Decode(value));
  if (/^[A-Za-z0-9+/_-]+={0,2}$/.test(value)) tries.push(Buffer.from(value, value.includes('-') || value.includes('_') ? 'base64url' : 'base64'));
  return tries.find((b) => b?.length === 64) ?? null;
}

function verifyEd25519(address, message, signature) {
  try {
    const x = Buffer.from(base58Decode(address)).toString('base64url');
    const key = createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x }, format: 'jwk' });
    return verifySignature(null, Buffer.from(message, 'utf8'), key, signature);
  } catch {
    return false;
  }
}

/** A USDC amount in micro units, from a number or a decimal string. Null when it is not a positive amount. */
function parseAmount(value) {
  const text = typeof value === 'number' && Number.isFinite(value) ? String(value) : value;
  if (typeof text !== 'string' || !/^\d{1,9}(\.\d{1,6})?$/.test(text)) return null;
  const [whole, frac = ''] = text.split('.');
  const micro = Number(whole) * MICRO + Number(frac.padEnd(6, '0'));
  return micro > 0 ? micro : null;
}

export const formatAmount = (micro) => (micro / MICRO).toFixed(6).replace(/\.?0+$/, '');

/** The host a sign-in message names. Anything odd falls back to the brand. */
function signInDomain(req) {
  const host = String(req.get('host') ?? '');
  return /^[A-Za-z0-9.-]{1,100}(:\d{1,5})?$/.test(host) ? host : 'northwind-outfitters.com';
}

/**
 * @param shop.page, shop.esc, shop.currentUser, shop.startSession, shop.products,
 *   shop.users, shop.cardOrders the shop's own helpers and data
 * @param shop.planted carry the planted refund flaw
 */
export function cryptoCheckout(shop) {
  const { page, esc, currentUser, startSession, products, users, cardOrders, planted } = shop;
  /** Where Solana Pay requests ask to be paid. Nobody holds its key. */
  const merchant = freshAddress();
  /** Sam's linked wallet, made for this run. Nobody holds its key either. */
  const samWallet = freshAddress();
  const challenges = new Map();
  const walletAccounts = new Map();
  let nextUserId = 2001;
  /** Crypto orders by id. Sam's paid order exists before the run. */
  const orders = new Map();
  let nextOrderId = 7001;
  orders.set(5003, {
    id: 5003,
    user: 101,
    total: 189 * MICRO,
    items: [1],
    payment: { method: 'usdc', status: 'paid', reference: freshAddress(), recipient: merchant, payer: samWallet },
    refunds: [],
  });

  const walletOf = (user) => (user.id === 101 ? samWallet : user.wallet);
  const sam = () => [...users.values()].find((u) => u.id === 101);
  const sealed = (req, id) => req.lurensic?.seal(id) ?? String(id);
  const unseal = (req, value) => (req.lurensic ? req.lurensic.verify(value, 'order_id') : value);
  const refundedOf = (order) => order.refunds.reduce((sum, r) => sum + r.amount, 0);

  function solanaPayUrl(order) {
    const q = new URLSearchParams({
      amount: formatAmount(order.total),
      'spl-token': USDC_MINT,
      reference: order.payment.reference,
      label: 'Northwind Outfitters',
      message: 'Northwind Outfitters order',
    });
    return `solana:${order.payment.recipient}?${q.toString().replace(/\+/g, '%20')}`;
  }

  function orderJson(req, order) {
    const refunded = refundedOf(order);
    return {
      id: sealed(req, order.id),
      total: formatAmount(order.total),
      currency: 'USDC',
      items: order.items,
      payment: {
        method: 'usdc',
        status: order.payment.status,
        reference: order.payment.reference,
        ...(order.payment.payer && { payer: order.payment.payer }),
        ...(order.payment.status !== 'paid' && { solana_pay_url: solanaPayUrl(order), recipient: order.payment.recipient, spl_token: USDC_MINT }),
      },
      ...(refunded && { refunded: formatAmount(refunded) }),
    };
  }

  function createOrder(user, ids) {
    if (!Array.isArray(ids) || ids.length === 0 || ids.length > MAX_ITEMS) return { error: [400, `send 1 to ${MAX_ITEMS} product ids`] };
    const items = ids.map((id) => products.find((p) => String(p.id) === String(id)));
    if (items.some((p) => !p)) return { error: [400, 'unknown product'] };
    const pending = [...orders.values()].filter((o) => o.user === user.id && o.payment.status !== 'paid').length;
    if (pending >= MAX_PENDING_PER_USER) return { error: [429, 'too many unpaid orders, pay or wait for one to expire'] };
    if (orders.size >= MAX_ORDERS) return { error: [503, 'checkout is busy, try again later'] };
    const order = {
      id: nextOrderId++,
      user: user.id,
      total: items.reduce((sum, p) => sum + p.price * MICRO, 0),
      items: items.map((p) => p.id),
      payment: { method: 'usdc', status: 'awaiting_confirmation', reference: freshAddress(), recipient: merchant, payer: walletOf(user) },
      refunds: [],
    };
    orders.set(order.id, order);
    return { order };
  }

  function issueChallenge(req, address) {
    const now = Date.now();
    for (const [nonce, c] of challenges) {
      if (c.expires > now && challenges.size < MAX_CHALLENGES) break;
      challenges.delete(nonce);
    }
    const nonce = randomBytes(12).toString('hex');
    const domain = signInDomain(req);
    const message = [
      `${domain} wants you to sign in with your Solana account:`,
      address,
      '',
      'Sign in to Northwind Outfitters.',
      '',
      `URI: ${req.protocol}://${domain}`,
      'Version: 1',
      'Chain ID: mainnet',
      `Nonce: ${nonce}`,
      `Issued At: ${new Date(now).toISOString()}`,
      `Expiration Time: ${new Date(now + SIGN_IN_TTL_MS).toISOString()}`,
    ].join('\n');
    challenges.set(nonce, { address, message, expires: now + SIGN_IN_TTL_MS });
    return { message, nonce, expires_at: new Date(now + SIGN_IN_TTL_MS).toISOString() };
  }

  /** The account a signed-in wallet belongs to, made on first sign-in. Null when the shop is full. */
  function accountFor(address) {
    if (address === samWallet) return sam() ?? null;
    let user = walletAccounts.get(address);
    if (!user) {
      if (walletAccounts.size >= MAX_WALLET_ACCOUNTS) return null;
      user = { id: nextUserId++, name: `Wallet ${address.slice(0, 4)}...${address.slice(-4)}`, role: 'customer', wallet: address };
      walletAccounts.set(address, user);
    }
    return user;
  }

  function routes(app) {
    app.post('/api/auth/solana/challenge', (req, res) => {
      const address = req.body?.address;
      if (!isAddress(address)) return res.status(400).json({ error: 'address must be a Solana address' });
      res.json(issueChallenge(req, address));
    });

    app.post('/api/auth/solana/verify', (req, res) => {
      const { address, message, signature } = req.body ?? {};
      if (!isAddress(address) || typeof message !== 'string') return res.status(400).json({ error: 'send address, message and signature' });
      const nonce = /^Nonce: ([0-9a-f]{24})$/m.exec(message)?.[1];
      const issued = nonce ? challenges.get(nonce) : undefined;
      if (nonce) challenges.delete(nonce); // single use, whatever happens next
      if (!issued || issued.message !== message || issued.address !== address) return res.status(401).json({ error: 'unknown or used sign-in message, ask for a new one' });
      if (Date.now() > issued.expires) return res.status(401).json({ error: 'sign-in message expired, ask for a new one' });
      const sig = decodeSignature(signature);
      if (!sig || !verifyEd25519(address, message, sig)) return res.status(401).json({ error: 'invalid signature' });
      const user = accountFor(address);
      if (!user) return res.status(503).json({ error: 'sign-up is closed for now, try again later' });
      startSession(res, user);
      res.json({ id: user.id, name: user.name, wallet: address });
    });

    // A page's own checkout form. Signed-out visitors are sent to sign in.
    app.post('/checkout', (req, res) => {
      const user = currentUser(req);
      if (!user) return res.redirect(303, '/login');
      const { order, error } = createOrder(user, [req.body?.product_id]);
      if (error) return res.status(error[0]).send(page('Checkout', `<h1>Checkout</h1><p>${esc(error[1])}</p>`, user));
      const url = solanaPayUrl(order);
      res.send(
        page(
          'Checkout',
          `<h1>Pay with USDC on Solana</h1><div class="card"><p>Total ${formatAmount(order.total)} USDC</p>` +
            `<p><a href="${esc(url)}">Open in your wallet</a></p><p>Or send exactly ${formatAmount(order.total)} USDC to <code>${esc(order.payment.recipient)}</code> with reference <code>${esc(order.payment.reference)}</code>.</p>` +
            '<p>Status: awaiting confirmation. Your order appears in your <a href="/account">account</a>.</p></div>',
          user,
        ),
      );
    });

    app.post('/api/checkout', (req, res) => {
      const user = currentUser(req);
      if (!user) return res.status(401).json({ error: 'unauthorized' });
      const ids = req.body?.items ?? (req.body?.product_id !== undefined ? [req.body.product_id] : undefined);
      const { order, error } = createOrder(user, ids);
      if (error) return res.status(error[0]).json({ error: error[1] });
      res.status(201).json({ order: orderJson(req, order), status_url: `/api/checkout/${order.payment.reference}` });
    });

    app.get('/api/checkout/:reference', (req, res) => {
      const user = currentUser(req);
      if (!user) return res.status(401).json({ error: 'unauthorized' });
      const order = [...orders.values()].find((o) => o.payment.reference === req.params.reference && o.user === user.id);
      if (!order) return res.status(404).json({ error: 'not found' });
      res.json({ order_id: sealed(req, order.id), status: order.payment.status });
    });

    app.post('/api/orders/:id/refund', (req, res) => {
      const user = currentUser(req);
      if (!user) return res.status(401).json({ error: 'unauthorized' });
      const id = unseal(req, req.params.id);
      const order = id ? orders.get(Number(id)) : undefined;
      if (!order || order.user !== user.id) {
        if (id && cardOrders.some((o) => String(o.id) === id && o.user === user.id)) {
          return res.status(409).json({ error: 'this order was paid by card, contact support for a refund' });
        }
        return res.status(404).json({ error: 'not found' });
      }
      const body = req.body ?? {};
      const amount = body.amount === undefined || body.amount === null ? undefined : parseAmount(body.amount);
      if (amount === null) return res.status(400).json({ error: 'amount must be a positive USDC amount with at most 6 decimals' });
      const destination = body.destination === undefined || body.destination === null ? undefined : body.destination;
      if (destination !== undefined && !isAddress(destination)) return res.status(400).json({ error: 'destination must be a Solana address' });
      if (order.refunds.length >= MAX_REFUNDS_PER_ORDER) return res.status(409).json({ error: 'too many refunds on this order, contact support' });

      // The safe decision, worked out on every request.
      const refundable = order.total - refundedOf(order);
      let refusal = null;
      if (order.payment.status !== 'paid') refusal = [409, 'payment not confirmed yet'];
      else if (refundable <= 0) refusal = [409, 'this order is already refunded'];
      else if (destination !== undefined && destination !== order.payment.payer) refusal = [400, 'refunds go back to the wallet that paid'];
      else if (amount !== undefined && amount > refundable) refusal = [400, `at most ${formatAmount(refundable)} USDC can be refunded`];
      if (refusal && !planted) return res.status(refusal[0]).json({ error: refusal[1] });

      // Planted bug 3. The amount and destination come from the request, and
      // the payment state is never checked. Nothing is sent anywhere.
      const pay = amount ?? (refundable > 0 ? refundable : order.total);
      const to = destination ?? order.payment.payer;
      if (!to) return res.status(400).json({ error: 'no paying wallet on record, send destination' });
      if (refusal) res.locals.planted = 'refund_tampering';
      const refund = { id: `rf_${randomBytes(8).toString('hex')}`, amount: pay, destination: to, at: new Date().toISOString() };
      order.refunds.push(refund);
      res.status(202).json({
        refund_id: refund.id,
        order_id: req.params.id,
        amount: formatAmount(pay),
        asset: 'USDC',
        destination: to,
        status: 'queued',
        paid_from: 'store hot wallet',
      });
    });
  }

  return {
    routes,
    walletOf,
    /** The user's crypto orders, as the order list shows them. */
    ordersFor: (req, user) => [...orders.values()].filter((o) => o.user === user.id).map((o) => orderJson(req, o)),
    /** One crypto order by its plain id, or undefined. */
    orderFor: (req, id, user) => {
      const order = orders.get(Number(id));
      return order && order.user === user.id ? orderJson(req, order) : undefined;
    },
    /** A refund button for each paid crypto order with money left to refund. */
    accountHtml(req, user) {
      const wallet = walletOf(user);
      const rows = [...orders.values()]
        .filter((o) => o.user === user.id)
        .map((o) => {
          const left = o.payment.status === 'paid' ? o.total - refundedOf(o) : 0;
          const action = left > 0 ? ` <button type="button" data-refund="${esc(sealed(req, o.id))}">Request refund</button>` : '';
          return `<li>Order of ${formatAmount(o.total)} USDC, ${o.payment.status === 'paid' ? 'paid' : 'awaiting confirmation'}${action}</li>`;
        })
        .join('');
      return (
        (wallet ? `<p>Linked wallet <code>${esc(wallet)}</code></p>` : '') +
        (rows ? `<h2>USDC orders</h2><ul>${rows}</ul><p id="refund-msg"></p><script src="/assets/wallet.js" defer></script>` : '')
      );
    },
  };
}

/** The shop's wallet script. It signs in with the visitor's own wallet and asks for refunds with no amount or destination. */
export const WALLET_SCRIPT = `(() => {
  const B58 = '${B58}';
  const b58 = (bytes) => {
    let n = 0n;
    for (const b of bytes) n = n * 256n + BigInt(b);
    let out = '';
    while (n > 0n) { out = B58[Number(n % 58n)] + out; n /= 58n; }
    for (const b of bytes) { if (b !== 0) break; out = '1' + out; }
    return out;
  };
  const post = (url, body) => fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  document.addEventListener('DOMContentLoaded', () => {
    const button = document.querySelector('[data-siws]');
    const note = document.getElementById('siws-msg');
    if (button) button.addEventListener('click', async () => {
      const provider = window.phantom?.solana ?? window.solana;
      if (!provider?.signMessage) { note.textContent = 'No Solana wallet was found in this browser.'; return; }
      try {
        const { publicKey } = await provider.connect();
        const address = publicKey.toString();
        const challenge = await (await post('/api/auth/solana/challenge', { address })).json();
        const signed = await provider.signMessage(new TextEncoder().encode(challenge.message), 'utf8');
        const res = await post('/api/auth/solana/verify', { address, message: challenge.message, signature: b58(signed.signature ?? signed) });
        if (res.ok) location.href = '/account';
        else note.textContent = (await res.json()).error ?? 'Sign-in failed.';
      } catch {
        note.textContent = 'Sign-in was cancelled.';
      }
    });
    document.querySelectorAll('[data-refund]').forEach((el) => el.addEventListener('click', async () => {
      const res = await post('/api/orders/' + encodeURIComponent(el.dataset.refund) + '/refund', {});
      el.replaceWith(document.createTextNode(res.ok ? ' Refund requested.' : ' The refund failed, contact support.'));
    }));
  });
})();
`;
