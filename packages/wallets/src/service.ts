/**
 * A decoy wallet service. The fake `.env` names an internal wallet service of
 * the app and the token to call it. Only someone who read that file has the
 * token, so every call that carries it proves an attacker, and each one is
 * reported: listing the wallets, asking for a withdrawal to their own address,
 * asking for a transaction to be signed, and exporting the key.
 *
 * The service only answers requests that carry the token, in `Authorization`
 * or `X-API-Key`. A real route on the same path keeps working for everybody
 * else. It never states a balance, so nothing on chain contradicts it.
 */
import type { ExtensionContext, ExtensionDetection, ExtensionResponse, HttpRequest } from '@agenticslabs/lurensic';
import { hexToBytes } from '@noble/hashes/utils.js';
import { base58, base64 } from '@scure/base';
import { headerLocation, type SolanaWallet } from './index.js';

export interface WalletService {
  /** Path the service answers under, such as `/internal/custody/v1`. */
  base: string;
  urlName: string;
  tokenName: string;
  /** The planted token, then the previous secret's token if any. */
  tokens: Array<{ value: string; previous: boolean }>;
  walletId: string;
  createdAt: string;
}

const SERVICES: Array<[string, string]> = [
  ['CUSTODY', '/internal/custody'],
  ['TREASURY', '/internal/treasury'],
  ['WALLET_SERVICE', '/internal/wallets'],
  ['SIGNER', '/internal/signer'],
  ['VAULT', '/internal/vault'],
];
const VERSIONS = ['/v1', '/v2', '/api/v1'];
const URL_SUFFIXES = ['_URL', '_API_URL', '_ENDPOINT', '_BASE_URL'];
const TOKEN_SUFFIXES = ['_API_KEY', '_TOKEN', '_ACCESS_TOKEN', '_SERVICE_KEY'];
const TOKEN_PREFIXES = ['', 'svc_', 'ak_', 'tok_'];
/** The last path segment names the app's account at the service, so no real route shares the path. */
const ACCOUNT_PREFIXES = ['ws_', 'org_', 'acct_', 'tenant_'];
const LABELS = ['treasury-hot', 'payouts', 'ops-hot', 'settlement', 'fee-payer'];

const pick = <T>(list: T[], byte: number | undefined): T => list[(byte ?? 0) % list.length]!;

function tokenFrom(hex: string, prefix: string): string {
  return `${prefix}${base58.encode(hexToBytes(hex).subarray(0, 24))}`;
}

/** The service for one deployment. Everything about it comes from LURENSIC_SECRET. */
export function walletService(ctx: Pick<ExtensionContext, 'derive'>, generation = 0): WalletService {
  const shape = hexToBytes(ctx.derive(`wallets/service/${generation}/shape`).value);
  const [word, path] = pick(SERVICES, shape[0]);
  const prefix = pick(TOKEN_PREFIXES, shape[4]);
  const token = ctx.derive(`wallets/service/${generation}/token`);
  const tokens = [{ value: tokenFrom(token.value, prefix), previous: false }];
  if (token.previous) tokens.push({ value: tokenFrom(token.previous, prefix), previous: true });
  // Created a few months to a year before 2026, fixed for the deployment.
  const days = 90 + (((shape[5] ?? 0) << 8) | (shape[6] ?? 0)) % 300;
  const created = new Date(Date.UTC(2026, 0, 1) - days * 86_400_000);
  return {
    base: `${path}${pick(VERSIONS, shape[1])}/${pick(ACCOUNT_PREFIXES, shape[7])}${base58.encode(shape.subarray(20, 25))}`,
    urlName: `${word}${pick(URL_SUFFIXES, shape[2])}`,
    tokenName: `${word}${pick(TOKEN_SUFFIXES, shape[3])}`,
    tokens,
    walletId: `wal_${base58.encode(shape.subarray(8, 20))}`,
    createdAt: created.toISOString().replace(/\.\d+Z$/, 'Z'),
  };
}

/** Lines for the fake `.env`. `{origin}` becomes the app's own origin. */
export function serviceEnv(s: WalletService): Array<[string, string]> {
  return [
    [s.urlName, `{origin}${s.base}`],
    [s.tokenName, s.tokens[0]!.value],
  ];
}

type Location = NonNullable<ExtensionDetection['location']>;

/** The token the request carries, and where. Only headers count for answering. */
function tokenIn(req: HttpRequest, s: WalletService): { token: { value: string; previous: boolean }; location: Location } | null {
  for (const [k, v] of req.headers) {
    const name = k.toLowerCase();
    if (name !== 'authorization' && name !== 'x-api-key') continue;
    const raw = v.trim().replace(/^(Bearer|Token)\s+/i, '');
    // curl -u TOKEN: and clients that send the key as a Basic user or password.
    const basic = /^Basic\s+([A-Za-z0-9+/=]{4,1400})$/i.exec(raw)?.[1];
    let parts = [raw];
    if (basic) {
      try {
        parts = new TextDecoder().decode(base64.decode(basic)).split(':');
      } catch {
        /* not base64 */
      }
    }
    const token = s.tokens.find((t) => parts.includes(t.value));
    if (token) return { token, location: 'header' };
  }
  for (const t of s.tokens) {
    for (const [k, v] of req.headers) {
      if (v.includes(t.value)) return { token: t, location: headerLocation(k) };
    }
    if (req.query.includes(t.value)) return { token: t, location: 'query' };
    if (req.path.includes(t.value)) return { token: t, location: 'path' };
    if (req.body?.includes(t.value)) return { token: t, location: 'body' };
  }
  return null;
}

function json(body: unknown): unknown {
  try {
    return JSON.parse(body as string);
  } catch {
    return null;
  }
}

/** A Solana address: base58 of 32 bytes. Attacker input, so checked before it is logged. */
function address(v: unknown): string | null {
  if (typeof v !== 'string' || v.length < 32 || v.length > 44) return null;
  try {
    return base58.decode(v).length === 32 ? v : null;
  } catch {
    return null;
  }
}

function field(body: Record<string, unknown> | null, names: string[]): unknown {
  if (!body) return undefined;
  for (const n of names) if (body[n] !== undefined) return body[n];
  return undefined;
}

/** The accounts a transaction names besides the wallet, up to three. */
function counterparties(raw: unknown, wallet: SolanaWallet): string[] {
  if (typeof raw !== 'string' || raw.length > 1800) return [];
  let tx: Uint8Array;
  try {
    tx = /^[A-Za-z0-9+/]+={0,2}$/.test(raw) && raw.length % 4 === 0 ? base64.decode(raw) : base58.decode(raw);
  } catch {
    return [];
  }
  const sigs = tx[0] ?? 0;
  if (sigs < 1 || sigs > 16) return [];
  const message = tx.subarray(1 + sigs * 64);
  let at = (message[0] ?? 0) & 0x80 ? 1 : 0;
  at += 3;
  const n = message[at] ?? 0;
  const out: string[] = [];
  const own = base58.encode(wallet.publicKey);
  for (let i = 0; i < n && out.length < 3; i++) {
    const key = message.subarray(at + 1 + i * 32, at + 1 + (i + 1) * 32);
    if (key.length !== 32) break;
    const a = base58.encode(key);
    if (a !== own && !/^1{32}$/.test(a)) out.push(a);
  }
  return out;
}

interface Step {
  key: string;
  evidence: Record<string, string | boolean>;
}

/** What the request asks the service to do, as reported. */
function step(req: HttpRequest, s: WalletService, wallet: SolanaWallet): Step {
  const method = req.method.toUpperCase();
  const sub = req.path.startsWith(s.base) ? req.path.slice(s.base.length) || '/' : null;
  if (sub === null) return { key: 'token', evidence: { step: 'token' } };
  const body = (json(req.body) ?? null) as Record<string, unknown> | null;
  if (method === 'POST' && /^\/(withdrawals|transfers|payouts)\/?$/.test(sub)) {
    const to = address(field(body, ['destination', 'to', 'address', 'recipient', 'to_address']));
    return {
      key: `withdrawal/${to ?? 'invalid'}`,
      evidence: { step: 'withdrawal', ...(to ? { destination: to } : { destination_valid: false }) },
    };
  }
  if (method === 'POST' && /^\/(transactions\/sign|sign)\/?$/.test(sub)) {
    const parties = counterparties(field(body, ['transaction', 'tx', 'serialized_transaction']), wallet);
    return { key: `sign/${parties[0] ?? 'none'}`, evidence: { step: 'sign', ...(parties.length && { counterparties: parties.join(',') }) } };
  }
  if (/\/(export|private-key|secret-key|keys\/export)\/?$/.test(sub)) return { key: 'export', evidence: { step: 'export' } };
  return { key: 'wallets', evidence: { step: 'list' } };
}

const under = (path: string, base: string) => path === base || path.startsWith(`${base}/`);

/** A use of the service's token, wherever it appears, or a call to the service without it. */
export function serviceUse(req: HttpRequest, s: WalletService, wallet: SolanaWallet): ExtensionDetection | null {
  const found = tokenIn(req, s);
  if (!found) {
    // Only the fake .env names the path. A link a real visitor followed is
    // judged by the engine like any other URL.
    if (!under(req.path, s.base)) return null;
    return { rule: 'decoy.route', evidence: { chain: 'solana', kind: 'service', step: 'probe' }, location: 'path', contain: true, key: 'probe' };
  }
  const st = step(req, s, wallet);
  return {
    rule: 'honeytoken.used',
    evidence: { chain: 'solana', kind: 'service_token', ...st.evidence, ...(found.token.previous && { previous_secret: true }) },
    plantedIn: '/.env',
    location: found.location,
    contain: true,
    key: st.key,
    conceal: [found.token.value],
  };
}

const withdrawals = new Map<string, Record<string, unknown>>();

function reply(status: number, body: unknown): ExtensionResponse {
  return { status, headers: [['content-type', 'application/json; charset=utf-8']], body: JSON.stringify(body) };
}

function walletView(s: WalletService, wallet: SolanaWallet, label: string) {
  return { id: s.walletId, chain: 'solana', network: 'mainnet-beta', address: wallet.address, label, type: 'hot', status: 'active', created_at: s.createdAt };
}

/** The service's answer, only for a request that carries the token in a header. */
export function serviceAnswer(req: HttpRequest, s: WalletService, wallet: SolanaWallet): ExtensionResponse | null {
  if (!under(req.path, s.base)) return null;
  const found = tokenIn(req, s);
  if (!found || found.location !== 'header') {
    return reply(401, { error: { code: 'unauthorized', message: 'missing or invalid API key' } });
  }
  const sub = req.path.slice(s.base.length).replace(/\/+$/, '') || '/';
  const method = req.method.toUpperCase();
  const label = pick(LABELS, base58.decode(s.walletId.slice(4))[0]);
  const view = walletView(s, wallet, label);
  const now = new Date().toISOString().replace(/\.\d+Z$/, 'Z');
  const byId = `/wallets/${s.walletId}`;

  if (method === 'GET' && (sub === '/wallets' || sub === '/')) return reply(200, { data: [view], has_more: false });
  if (method === 'GET' && sub === byId) return reply(200, view);
  if (/\/(export|private-key|secret-key|keys\/export)$/.test(sub)) {
    return reply(200, { wallet_id: s.walletId, address: wallet.address, encoding: 'base58', secret_key: wallet.secretKey });
  }
  if (method === 'POST' && /^\/(withdrawals|transfers|payouts)$/.test(sub)) {
    const body = (json(req.body) ?? null) as Record<string, unknown> | null;
    const to = address(field(body, ['destination', 'to', 'address', 'recipient', 'to_address']));
    if (!to) return reply(400, { error: { code: 'invalid_destination', message: 'destination must be a valid Solana address' } });
    const amount = field(body, ['amount', 'value', 'lamports']);
    const asset = field(body, ['asset', 'token', 'mint', 'currency']) ?? 'SOL';
    const id = `wd_${base58.encode(crypto.getRandomValues(new Uint8Array(12)))}`;
    const record = {
      id,
      wallet_id: s.walletId,
      destination: to,
      amount: typeof amount === 'number' || typeof amount === 'string' ? String(amount).slice(0, 32) : null,
      asset: String(asset).slice(0, 44),
      status: 'pending_approval',
      approvals: { required: 2, received: 1 },
      created_at: now,
    };
    if (withdrawals.size >= 256) withdrawals.delete(withdrawals.keys().next().value!);
    withdrawals.set(id, record);
    return reply(202, record);
  }
  if (method === 'GET' && sub === '/withdrawals') return reply(200, { data: [...withdrawals.values()].slice(-20), has_more: false });
  if (method === 'GET' && sub.startsWith('/withdrawals/')) {
    const record = withdrawals.get(sub.slice('/withdrawals/'.length));
    return record ? reply(200, record) : reply(404, { error: { code: 'not_found', message: 'withdrawal not found' } });
  }
  if (method === 'POST' && /^\/(transactions\/sign|sign)$/.test(sub)) {
    return reply(202, {
      id: `sig_${base58.encode(crypto.getRandomValues(new Uint8Array(12)))}`,
      wallet_id: s.walletId,
      status: 'pending_approval',
      approvals: { required: 2, received: 1 },
      created_at: now,
    });
  }
  return reply(404, { error: { code: 'not_found', message: 'no such route' } });
}
