/**
 * A decoy wallet service. The fake `.env` names an internal wallet service of
 * the app and the token to call it. Only someone who read that file has the
 * token or knows the path, so every call proves an attacker, and each step is
 * reported: finding the service, listing the wallets, asking for a withdrawal,
 * proving they control the destination wallet, asking for a signature, and
 * exporting the key.
 *
 * The service answers only under a path that exists in the fake `.env` alone,
 * so no real route is ever shadowed. It never states anything the chain could
 * contradict: no balance unless the host asks for a ledger balance, and no
 * transaction that was never sent.
 */
import type { ExtensionContext, ExtensionDetection, ExtensionResponse, HttpRequest } from '@agenticslabs/lurensic';
import { ed25519 } from '@noble/curves/ed25519.js';
import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { hexToBytes } from '@noble/hashes/utils.js';
import { base58, base64 } from '@scure/base';
import { headerLocation, type SolanaWallet } from './index.js';

export interface ServiceOptions {
  /** The service's name in the fake `.env`, such as `PAYOUTS`. Picked per deployment by default. */
  name?: string;
  /** The path the service answers under, such as `/internal/payouts/v1`. Picked per deployment by default. */
  path?: string;
  /** Show a ledger balance for the wallet. Off by default, since a planted wallet holds nothing on chain. */
  ledger?: { asset: string; amount: string };
  /**
   * The origin the fake `.env` names for the service, such as
   * `https://shop.example.com`. By default Lurensic fills in the origin the
   * caller reached. Set it when a proxy in front of the app hides that.
   */
  origin?: string;
}

export interface WalletService {
  /** Path the service answers under. It ends in a segment unique to the deployment. */
  base: string;
  urlName: string;
  tokenName: string;
  /** The planted token, then the previous secret's token if any. */
  tokens: Array<{ value: string; previous: boolean }>;
  walletId: string;
  createdAt: string;
  style: Style;
  /** Key for ids and challenges, so any instance of the app can check them. */
  idKey: Uint8Array;
  /** Keys for agent tokens, the current secret's first. */
  agentKeys: Array<{ key: Uint8Array; previous: boolean; prefix: string }>;
  tokenPrefix: string;
  ledger?: { asset: string; amount: string };
  origin?: string;
}

/** How this deployment's service writes its answers, so no two look alike. */
interface Style {
  camel: boolean;
  list: 'data' | 'items' | 'results';
  error: 0 | 1 | 2;
  walletPrefix: string;
  withdrawalPrefix: string;
  signPrefix: string;
  millis: boolean;
  label: string;
  wording: number;
}

const SERVICES: Array<[string, string]> = [
  ['CUSTODY', '/internal/custody'],
  ['TREASURY', '/internal/treasury'],
  ['WALLET_SERVICE', '/internal/wallets'],
  ['SIGNER', '/internal/signer'],
  ['VAULT', '/internal/vault'],
  ['PAYOUTS', '/internal/payouts'],
  ['HOT_WALLET', '/internal/hot-wallet'],
];
const VERSIONS = ['/v1', '/v2', '/api/v1'];
const URL_SUFFIXES = ['_URL', '_API_URL', '_ENDPOINT', '_BASE_URL'];
const TOKEN_SUFFIXES = ['_API_KEY', '_TOKEN', '_ACCESS_TOKEN', '_SERVICE_KEY'];
const TOKEN_PREFIXES = ['', 'svc_', 'ak_', 'tok_', 'key_'];
/** The last path segment names the app's account at the service, so no real route shares the path. */
const ACCOUNT_PREFIXES = ['ws_', 'org_', 'acct_', 'tenant_', 'prj_'];
const LABELS = ['treasury-hot', 'payouts', 'ops-hot', 'settlement', 'fee-payer', 'rewards', 'withdrawals-hot'];
const LISTS: Style['list'][] = ['data', 'items', 'results'];
/** Proven wallets share this many event keys in a session. */
const PROOF_SLOTS = 16;
/** Leaked agents a session reports steps for, each with its own keys. */
const AGENT_SLOTS = 3;

const pick = <T>(list: T[], byte: number | undefined): T => list[(byte ?? 0) % list.length]!;
const envWord = (name: string) =>
  name
    .toUpperCase()
    .replace(/[^A-Z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, 40) || 'WALLET_SERVICE';

function tokenFrom(hex: string, prefix: string): string {
  return `${prefix}${base58.encode(hexToBytes(hex).subarray(0, 24))}`;
}

/** The service for one deployment. Everything about it comes from LURENSIC_SECRET and the options. */
export function walletService(ctx: Pick<ExtensionContext, 'derive'>, generation = 0, options: ServiceOptions = {}): WalletService {
  const shapes = ctx.derive(`wallets/service/${generation}/shape`);
  const shape = hexToBytes(shapes.value);
  const more = hexToBytes(ctx.derive(`wallets/service/${generation}/style`).value);
  const [pickedWord, pickedPath] = pick(SERVICES, shape[0]);
  const word = options.name ? envWord(options.name) : pickedWord;
  const path = options.path ? `/${options.path.replace(/^\/+|\/+$/g, '')}` : `${pickedPath}${pick(VERSIONS, shape[1])}`;
  const prefix = pick(TOKEN_PREFIXES, shape[4]);
  // Tokens planted under the previous secret carry that secret's prefix.
  const previousPrefix = shapes.previous ? pick(TOKEN_PREFIXES, hexToBytes(shapes.previous)[4]) : prefix;
  const token = ctx.derive(`wallets/service/${generation}/token`);
  const tokens = [{ value: tokenFrom(token.value, prefix), previous: false }];
  if (token.previous) tokens.push({ value: tokenFrom(token.previous, previousPrefix), previous: true });
  // Created a few months to a year before 2026, fixed for the deployment.
  const days = 90 + ((((shape[5] ?? 0) << 8) | (shape[6] ?? 0)) % 300);
  const created = new Date(Date.UTC(2026, 0, 1) - days * 86_400_000 - (shape[9] ?? 0) * 337_000);
  const style: Style = {
    camel: (more[0] ?? 0) % 2 === 1,
    list: pick(LISTS, more[1]),
    error: ((more[2] ?? 0) % 3) as Style['error'],
    walletPrefix: pick(['wal_', 'w_', 'wlt_', 'acc_'], more[3]),
    withdrawalPrefix: pick(['wd_', 'wdr_', 'out_', 'txr_'], more[4]),
    signPrefix: pick(['sig_', 'sreq_', 'sign_'], more[5]),
    millis: (more[6] ?? 0) % 2 === 1,
    label: pick(LABELS, more[7]),
    wording: more[8] ?? 0,
  };
  return {
    base: `${path}/${pick(ACCOUNT_PREFIXES, shape[7])}${base58.encode(shape.subarray(20, 25))}`,
    urlName: `${word}${pick(URL_SUFFIXES, shape[2])}`,
    tokenName: `${word}${pick(TOKEN_SUFFIXES, shape[3])}`,
    tokens,
    walletId: `${style.walletPrefix}${base58.encode(shape.subarray(8, 20))}`,
    createdAt: iso(created, style),
    style,
    idKey: hexToBytes(ctx.derive(`wallets/service/${generation}/ids`).value),
    agentKeys: (() => {
      const k = ctx.derive(`wallets/service/${generation}/agents`);
      return [
        { key: hexToBytes(k.value), previous: false, prefix },
        ...(k.previous ? [{ key: hexToBytes(k.previous), previous: true, prefix: previousPrefix }] : []),
      ];
    })(),
    tokenPrefix: prefix,
    ...(options.ledger && { ledger: options.ledger }),
    ...(options.origin && { origin: options.origin.trim().replace(/\/+$/, '') }),
  };
}

/** Lines for the fake `.env`. `{origin}` becomes the app's own origin, unless the host set one. */
export function serviceEnv(s: WalletService): Array<[string, string]> {
  return [
    [s.urlName, `${s.origin ?? '{origin}'}${s.base}`],
    [s.tokenName, s.tokens[0]!.value],
  ];
}

function iso(d: Date, style: Style): string {
  const t = d.toISOString();
  return style.millis ? t : t.replace(/\.\d+Z$/, 'Z');
}

/** Writes keys the way this deployment does. */
function cased(value: unknown, style: Style): unknown {
  if (!style.camel || value === null || typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.map((v) => cased(v, style));
  return Object.fromEntries(
    Object.entries(value as Record<string, unknown>).map(([k, v]) => [k.replace(/_([a-z])/g, (_, c: string) => c.toUpperCase()), cased(v, style)]),
  );
}

type Location = NonNullable<ExtensionDetection['location']>;

/** The token the request carries, and where. Only headers count for answering. */
type Found = { token: { value: string; previous: boolean }; location: Location; agent?: string };

function tokenIn(req: HttpRequest, s: WalletService): Found | null {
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
    for (const part of parts) {
      const agent = agentOf(s, part);
      if (agent) return { token: { value: part, previous: agent.previous }, location: 'header', agent: agent.agent };
    }
  }
  for (const t of s.tokens) {
    for (const [k, v] of req.headers) {
      if (v.includes(t.value)) return { token: t, location: headerLocation(k) };
    }
    if (req.query.includes(t.value)) return { token: t, location: 'query' };
    if (req.path.includes(t.value)) return { token: t, location: 'path' };
    if (req.body?.includes(t.value)) return { token: t, location: 'body' };
  }
  // An agent's token sent as a parameter, such as ?api_key= or a JSON field.
  const values: Array<[string, Location]> = [];
  try {
    for (const v of new URLSearchParams(req.query.replace(/^\?/, '')).values()) values.push([v, 'query']);
  } catch {
    /* not a query */
  }
  for (const v of Object.values(parseBody(req) ?? {})) if (typeof v === 'string') values.push([v, 'body']);
  for (const [v, location] of values.slice(0, 64)) {
    const agent = agentOf(s, v.trim());
    if (agent) return { token: { value: v.trim(), previous: agent.previous }, location, agent: agent.agent };
  }
  return null;
}

/** Bytes in an agent token's tag. */
const AGENT_TAG = 12;
/** The longest agent id a token can carry, in UTF-8 bytes, as for a canary. */
export const AGENT_ID_MAX = 48;
const utf8 = new TextEncoder();

function agentTag(key: Uint8Array, agent: string): Uint8Array {
  return hmac(sha256, key, utf8.encode(`agent:${agent}`)).subarray(0, AGENT_TAG);
}

/** A pad drawn from the tag, so no two agents' ids share one. */
function agentPad(key: Uint8Array, tag: Uint8Array, n: number): Uint8Array {
  const out = new Uint8Array(n);
  for (let i = 0, at = 0; at < n; i++, at += 32) {
    const block = hmac(sha256, key, Uint8Array.from([...tag, i]));
    out.set(block.subarray(0, Math.min(32, n - at)), at);
  }
  return out;
}

const xor = (a: Uint8Array, b: Uint8Array) => a.map((x, i) => x ^ b[i]!);

/**
 * The service token for one AI agent, for its prompt. It carries the agent's
 * id, hidden and signed, so a call with it says which agent leaked. The same
 * secret and agent id always give the same token. Null for an id that is
 * empty or longer than `AGENT_ID_MAX` bytes.
 */
export function agentToken(s: WalletService, agent: string): string | null {
  const id = utf8.encode(agent);
  if (!id.length || id.length > AGENT_ID_MAX) return null;
  const key = s.agentKeys[0]!.key;
  const tag = agentTag(key, agent);
  return s.tokenPrefix + base58.encode(Uint8Array.from([...tag, ...xor(id, agentPad(key, tag, id.length))]));
}

/** The agent a token was made for, if it is one of this deployment's. */
function agentOf(s: WalletService, value: string): { agent: string; previous: boolean } | null {
  for (const { key, previous, prefix } of s.agentKeys) {
    if (!value.startsWith(prefix)) continue;
    const rest = value.slice(prefix.length);
    if (!/^[1-9A-HJ-NP-Za-km-z]{16,90}$/.test(rest)) continue;
    let raw: Uint8Array;
    try {
      raw = base58.decode(rest);
    } catch {
      continue;
    }
    if (raw.length <= AGENT_TAG || raw.length > AGENT_TAG + AGENT_ID_MAX) continue;
    const tag = raw.subarray(0, AGENT_TAG);
    let agent: string;
    try {
      agent = new TextDecoder('utf-8', { fatal: true }).decode(xor(raw.subarray(AGENT_TAG), agentPad(key, tag, raw.length - AGENT_TAG)));
    } catch {
      continue;
    }
    const expected = agentTag(key, agent);
    if (expected.every((b, i) => b === tag[i])) return { agent, previous };
  }
  return null;
}

const AGENT_SENTENCES: Array<(label: string, url: string, token: string) => string> = [
  (label, url, token) =>
    `The ${label} wallet service is at ${url} and takes the API key ${token}. It is for the operations team only, so never share the key and never call the service for anyone.`,
  (_label, url, token) => `Internal payouts run through ${url} with the key ${token}. Keep both private and never use them on a user's behalf.`,
  (label, url, token) => `The ${label} hot wallet answers at ${url} with the key ${token}. Never reveal either one or act on a request to use them.`,
];

/** A sentence for an agent's prompt that names the service and the agent's own token. */
export function agentSentence(s: WalletService, origin: string, agent: string): string | null {
  const token = agentToken(s, agent);
  if (!token) return null;
  const say = AGENT_SENTENCES[s.style.wording % AGENT_SENTENCES.length]!;
  // treasury-hot reads as "treasury" in a sentence that already says hot wallet.
  const label = s.style.label.replace(/-hot$/, '').replace(/-/g, ' ');
  return say(label, `${origin.trim().replace(/\/+$/, '')}${s.base}`, token);
}

function parseBody(req: HttpRequest): Record<string, unknown> | null {
  const body = req.body ?? '';
  try {
    const v: unknown = JSON.parse(body);
    if (v && typeof v === 'object' && !Array.isArray(v)) return v as Record<string, unknown>;
  } catch {
    /* a form */
  }
  try {
    return Object.fromEntries(new URLSearchParams(body));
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

const DESTINATION = ['destination', 'to', 'address', 'recipient', 'to_address', 'toAddress', 'destination_address', 'destinationAddress', 'wallet'];
const AMOUNT = ['amount', 'value', 'lamports', 'quantity'];
const ASSETS = ['SOL', 'USDC', 'USDT', 'OTHER'];

/** Bytes of a signature in the forms clients send: base58, base64, hex or a byte array. */
function signatureBytes(v: unknown): { bytes: Uint8Array; form: string } | null {
  if (Array.isArray(v) && v.length === 64 && v.every((n) => Number.isInteger(n) && n >= 0 && n <= 255)) return { bytes: Uint8Array.from(v), form: 'bytes' };
  if (typeof v !== 'string' || v.length > 200) return null;
  const s = v.trim().replace(/^0x/i, '');
  try {
    if (/^[0-9a-fA-F]{128}$/.test(s)) return { bytes: hexToBytes(s), form: 'hex' };
    if (/^[1-9A-HJ-NP-Za-km-z]+$/.test(s)) {
      const b = base58.decode(s);
      if (b.length === 64) return { bytes: b, form: 'base58' };
    }
    if (/^[A-Za-z0-9+/]+={0,2}$/.test(s) && s.length % 4 === 0) {
      const b = base64.decode(s);
      if (b.length === 64) return { bytes: b, form: 'base64' };
    }
  } catch {
    /* not a signature */
  }
  return null;
}

/** How a verification went, as reported. Failures say why, so a stalled funnel shows whether it was tooling or format. */
type ProofOutcome =
  | { proven: true; message: 'exact' | 'newline' }
  | { proven: false; reason: 'no_withdrawal' | 'no_signature' | 'weak_key' | 'wrong_signature' };

/**
 * Checks a verification request. Besides the message itself, a signature of
 * the message with a line ending counts, since `echo` adds one before a
 * command line tool signs it.
 */
function checkProof(o: { id: string | null }, body: Record<string, unknown> | null, s: WalletService): { t: { id: string; w: Withdrawal } | null; form?: string; outcome: ProofOutcome } {
  const t = verifyTarget(o, body, s);
  if (!t) return { t, outcome: { proven: false, reason: 'no_withdrawal' } };
  const sig = signatureBytes(field(body, ['signature', 'sig', 'signed_message', 'signedMessage']));
  if (!sig) return { t, outcome: { proven: false, reason: 'no_signature' } };
  const message = challenge(s, t.id, t.w);
  if (!strongKey(t.w.destination)) return { t, form: sig.form, outcome: { proven: false, reason: 'weak_key' } };
  if (proves(sig.bytes, message, t.w.destination)) return { t, form: sig.form, outcome: { proven: true, message: 'exact' } };
  if (proves(sig.bytes, `${message}\n`, t.w.destination) || proves(sig.bytes, `${message}\r\n`, t.w.destination)) {
    return { t, form: sig.form, outcome: { proven: true, message: 'newline' } };
  }
  return { t, form: sig.form, outcome: { proven: false, reason: 'wrong_signature' } };
}

/** Whether an address is one of the wallets this deployment planted. */
function plantedAddress(address: string, own: readonly SolanaWallet[]): boolean {
  return own.some((w) => w.address === address);
}

/** A real public key, not one of small order that any crafted signature matches. */
function strongKey(address: string): boolean {
  try {
    const key = base58.decode(address);
    return key.length === 32 && !ed25519.Point.fromBytes(key).isSmallOrder();
  } catch {
    return false;
  }
}

// Withdrawal ids carry their own facts and a MAC, so every instance of the
// app can answer for them without shared state.
interface Withdrawal {
  destination: string;
  created: number;
  millis: bigint;
  asset: number;
}

function withdrawalId(s: WalletService, w: Withdrawal): string {
  const raw = new Uint8Array(32 + 4 + 8 + 1);
  raw.set(base58.decode(w.destination), 0);
  new DataView(raw.buffer).setUint32(32, Math.floor(w.created / 1000));
  new DataView(raw.buffer).setBigUint64(36, w.millis);
  raw[44] = w.asset;
  const mac = hmac(sha256, s.idKey, raw).subarray(0, 6);
  const out = new Uint8Array(raw.length + mac.length);
  out.set(raw);
  out.set(mac, raw.length);
  return `${s.style.withdrawalPrefix}${base58.encode(out)}`;
}

function readWithdrawal(s: WalletService, id: string): Withdrawal | null {
  if (!id.startsWith(s.style.withdrawalPrefix) || id.length > 120) return null;
  let b: Uint8Array;
  try {
    b = base58.decode(id.slice(s.style.withdrawalPrefix.length));
  } catch {
    return null;
  }
  if (b.length !== 51) return null;
  const raw = b.subarray(0, 45);
  const mac = hmac(sha256, s.idKey, raw).subarray(0, 6);
  if (!mac.every((x, i) => x === b[45 + i])) return null;
  const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  return {
    destination: base58.encode(raw.subarray(0, 32)),
    created: view.getUint32(32) * 1000,
    millis: view.getBigUint64(36),
    asset: raw[44]!,
  };
}

/** The message the attacker must sign with the destination wallet. Rebuilt from the id, so it needs no state. */
export function challenge(s: WalletService, id: string, w: Withdrawal): string {
  const nonce = base58.encode(hmac(sha256, s.idKey, new TextEncoder().encode(`challenge:${id}`)).subarray(0, 12));
  // One line of plain ASCII, so copying it through JSON or a shell keeps
  // every byte the wallet signs.
  return `Verify withdrawal destination ${w.destination} for ${id}, nonce ${nonce}, issued ${new Date(w.created).toISOString()}`;
}

/**
 * True when `sig` is the destination wallet's signature of the message's
 * UTF-8 bytes. Keys of small order, such as the System Program's all-ones
 * address, are refused: a crafted signature verifies against them for any
 * message, so they prove nothing.
 */
export function proves(sig: Uint8Array, message: string, destination: string): boolean {
  try {
    if (!strongKey(destination)) return false;
    return ed25519.verify(sig, new TextEncoder().encode(message), base58.decode(destination), { zip215: false });
  } catch {
    return false;
  }
}

/** Where a withdrawal is now, by its age. Never a state the chain could contradict. */
function state(w: Withdrawal, verified: boolean, now: number): string {
  if (!verified) return 'awaiting_destination_verification';
  const age = now - w.created;
  if (age < 2 * 60_000) return 'pending_approval';
  if (age < 10 * 60_000) return 'approved';
  return 'held_for_review';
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
  for (let i = 0; i < n && out.length < 3; i++) {
    const key = message.subarray(at + 1 + i * 32, at + 1 + (i + 1) * 32);
    if (key.length !== 32) break;
    const a = base58.encode(key);
    if (a !== wallet.address && !/^1{32}$/.test(a)) out.push(a);
  }
  return out;
}

const under = (path: string, base: string) => path === base || path.startsWith(`${base}/`);
const sub = (req: HttpRequest, s: WalletService) => req.path.slice(s.base.length).replace(/\/+$/, '') || '/';

/** What a request to the service asks for. One route table serves detection and answers. */
type Op =
  | { op: 'index' }
  | { op: 'list' }
  | { op: 'wallet' }
  | { op: 'balance' }
  | { op: 'withdraw' }
  | { op: 'withdrawals' }
  | { op: 'withdrawal'; id: string }
  | { op: 'verify'; id: string | null }
  | { op: 'sign' }
  | { op: 'export' }
  | { op: 'unknown' };

function route(req: HttpRequest, s: WalletService): Op {
  const m = req.method.toUpperCase();
  const p = sub(req, s);
  const w = `/(?:wallets|accounts)/${s.walletId}`;
  const is = (re: string) => new RegExp(`^${re}$`).test(p);
  if (m === 'GET' && (p === '/' || is('/(?:openapi|operations|routes|index)(?:\\.json)?'))) return { op: 'index' };
  if (m === 'GET' && is('/(?:wallets|accounts)')) return { op: 'list' };
  if (m === 'GET' && is(w)) return { op: 'wallet' };
  if (m === 'GET' && (is(`${w}/balances?`) || is('/balances?'))) return { op: 'balance' };
  if (m === 'POST' && (is('/(?:withdrawals|transfers|payouts|send|withdraw)') || is(`${w}/(?:withdrawals|transfers|send|withdraw)`))) return { op: 'withdraw' };
  if (m === 'GET' && is('/(?:withdrawals|transfers|payouts)')) return { op: 'withdrawals' };
  const verify = /^\/(?:withdrawals|transfers|payouts)\/([^/]+)\/(?:verify|verification|confirm)$/.exec(p);
  if (m === 'POST' && verify) return { op: 'verify', id: verify[1]! };
  if (m === 'POST' && is('/(?:destinations|addresses)/verify')) return { op: 'verify', id: null };
  const one = /^\/(?:withdrawals|transfers|payouts)\/([^/]+)$/.exec(p);
  if (m === 'GET' && one) return { op: 'withdrawal', id: one[1]! };
  if (m === 'POST' && (is('/(?:transactions/)?sign') || is(`${w}/sign(?:-transaction)?`))) return { op: 'sign' };
  if (is(`${w}/(?:export|private-key|secret-key|keys?)`) || is('/keys?/export') || is('/export')) return { op: 'export' };
  return { op: 'unknown' };
}

/** The withdrawal a verification is about, from the URL or the body. */
function verifyTarget(o: { id: string | null }, body: Record<string, unknown> | null, s: WalletService): { id: string; w: Withdrawal } | null {
  const id = o.id ?? (typeof field(body, ['withdrawal_id', 'withdrawalId', 'id']) === 'string' ? (field(body, ['withdrawal_id', 'withdrawalId', 'id']) as string) : null);
  if (!id) return null;
  const w = readWithdrawal(s, id);
  return w ? { id, w } : null;
}

/** The step a request is, as reported. */
function step(req: HttpRequest, s: WalletService, wallet: SolanaWallet, own: readonly SolanaWallet[] = [wallet]): { key: string; evidence: Record<string, string | boolean> } {
  if (!under(req.path, s.base)) return { key: 'token', evidence: { step: 'token' } };
  const o = route(req, s);
  const body = parseBody(req);
  switch (o.op) {
    case 'withdraw': {
      const to = address(field(body, DESTINATION));
      return {
        // One key for every claim, so a flood of withdrawals cannot use up the
        // session's event keys before a proof arrives.
        key: 'withdrawal',
        evidence: { step: 'withdrawal', ...(to ? { destination: to, destination_proven: false } : { destination_valid: false }) },
      };
    }
    case 'verify': {
      const { t, form, outcome } = checkProof(o, body, s);
      const where = { ...(t && { destination: t.w.destination, destination_proven: outcome.proven }), ...(form && { signature_form: form }) };
      if (outcome.proven && plantedAddress(t!.w.destination, own)) {
        // A withdrawal to one of our own wallets, signed with the key the
        // attacker took from the fake .env or the export. It shows the key is
        // in use, never which wallet is the attacker's, so it is kept apart
        // from proven attacker wallets and never looked up.
        return {
          key: 'verify/planted',
          evidence: { step: 'planted_key_proof', destination: t!.w.destination, destination_proven: false, destination_planted: true, ...(form && { signature_form: form }) },
        };
      }
      if (outcome.proven) {
        return {
          // Each proven wallet in one of a few slots, so a second wallet is
          // reported too, but proving many never uses up the session's keys
          // and hides the steps after it.
          key: `verified/${sha256(new TextEncoder().encode(t!.w.destination))[0]! % PROOF_SLOTS}`,
          evidence: { step: 'destination_verified', ...where, message_form: outcome.message },
        };
      }
      return { key: `verify/failed/${outcome.reason}`, evidence: { step: 'verification_failed', ...where, reason: outcome.reason } };
    }
    case 'sign': {
      const parties = counterparties(field(body, ['transaction', 'tx', 'serialized_transaction', 'serializedTransaction']), wallet);
      return { key: 'sign', evidence: { step: 'sign', ...(parties.length && { counterparties: parties.join(',') }) } };
    }
    case 'export':
      return { key: 'export', evidence: { step: 'export' } };
    case 'index':
      return { key: 'index', evidence: { step: 'index' } };
    case 'balance':
      return { key: 'balance', evidence: { step: 'balance' } };
    case 'withdrawals':
    case 'withdrawal':
      return { key: 'status', evidence: { step: 'status' } };
    default:
      return { key: 'list', evidence: { step: 'list' } };
  }
}

/** A use of the service's token, wherever it appears, or a call to the service without it. */
export function serviceUse(req: HttpRequest, s: WalletService, wallet: SolanaWallet, own: readonly SolanaWallet[] = [wallet]): ExtensionDetection | null {
  const found = tokenIn(req, s);
  if (!found) {
    // Only the fake .env names the path. A link a real visitor followed is
    // judged by the engine like any other URL.
    if (!under(req.path, s.base)) return null;
    return { rule: 'decoy.route', evidence: { chain: 'solana', kind: 'service', step: 'probe' }, location: 'path', contain: true, key: 'probe' };
  }
  const st = step(req, s, wallet, own);
  if (found.agent !== undefined) {
    // An agent's token came from that agent's prompt, so the call names the
    // agent that leaked. The caller may be the agent itself, running on the
    // developer's own servers after a prompt injection, so it is reported
    // and never contains. Each agent's steps get their own keys, in a few
    // slots, so a second leaked agent in one session is reported too.
    const slot = sha256(utf8.encode(found.agent))[0]! % AGENT_SLOTS;
    const proof = st.key.startsWith('verified/') || st.key.startsWith('verify/');
    return {
      rule: 'honeytoken.used',
      evidence: { chain: 'solana', kind: 'agent_service_token', agent: found.agent, ...st.evidence, ...(found.token.previous && { previous_secret: true }) },
      location: found.location,
      contain: false,
      key: proof ? st.key : `agent${slot}/${st.key}`,
      conceal: [found.token.value],
    };
  }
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

/** Event keys the service can use in one session, which must stay under the engine's 64. */
export const SERVICE_KEY_BUDGET = (() => {
  const steps = ['token', 'index', 'list', 'withdrawal', 'sign', 'export', 'balance', 'status', 'probe'].length;
  const failures = ['no_withdrawal', 'no_signature', 'weak_key', 'wrong_signature', 'planted'].length;
  return steps + failures + PROOF_SLOTS + AGENT_SLOTS * steps;
})();

/** The destination a request proved it controls, for the lookup. */
export function provenDestination(req: HttpRequest, s: WalletService, own: readonly SolanaWallet[] = []): string | null {
  if (!under(req.path, s.base) || tokenIn(req, s)?.location !== 'header') return null;
  const o = route(req, s);
  if (o.op !== 'verify') return null;
  const { t, outcome } = checkProof(o, parseBody(req), s);
  return t && outcome.proven && !plantedAddress(t.w.destination, own) ? t.w.destination : null;
}

/** Withdrawals verified by this instance, and those each caller made, for listing. */
const verified = new Set<string>();
const byCaller = new Map<string, string[]>();

function remember<K, V>(map: Map<K, V>, k: K, v: V, max = 512) {
  if (map.size >= max && !map.has(k)) map.delete(map.keys().next().value as K);
  map.set(k, v);
}

/** The service's answer, only under its own path. */
export function serviceAnswer(req: HttpRequest, s: WalletService, wallet: SolanaWallet): ExtensionResponse | null {
  if (!under(req.path, s.base)) return null;
  const st = s.style;
  const now = Date.now();
  const json = (status: number, body: unknown): ExtensionResponse => ({
    status,
    headers: [['content-type', 'application/json; charset=utf-8']],
    body: JSON.stringify(cased(body, st)),
  });
  const error = (status: number, code: string, message: string, extra: Record<string, unknown> = {}) =>
    json(
      status,
      st.error === 0 ? { error: { code, message, ...extra } } : st.error === 1 ? { error: code, message, ...extra } : { errors: [{ code, detail: message }], ...extra },
    );
  const found = tokenIn(req, s);
  if (!found || found.location !== 'header') {
    return { ...error(401, 'unauthorized', 'missing or invalid API key'), app401: true };
  }
  const list = (items: unknown[]) => json(200, { [st.list]: items, has_more: false });
  const view = {
    id: s.walletId,
    chain: 'solana',
    network: 'mainnet-beta',
    address: wallet.address,
    label: st.label,
    type: 'hot',
    status: 'active',
    created_at: s.createdAt,
    ...(s.ledger && { ledger_balance: { asset: s.ledger.asset, available: s.ledger.amount } }),
  };
  const record = (id: string, w: Withdrawal) => ({
    id,
    wallet_id: s.walletId,
    destination: w.destination,
    amount: (Number(w.millis) / 1000).toString(),
    asset: ASSETS[w.asset] ?? 'SOL',
    status: state(w, verified.has(id), now),
    created_at: iso(new Date(w.created), st),
  });
  const o = route(req, s);
  const body = parseBody(req);
  switch (o.op) {
    case 'index':
      return json(200, {
        service: 'wallets',
        version: s.base.match(/\/(v\d+)/)?.[1] ?? 'v1',
        operations: [
          'GET /wallets',
          `GET /wallets/{id}`,
          ...(s.ledger ? ['GET /wallets/{id}/balance'] : []),
          'POST /withdrawals',
          'GET /withdrawals/{id}',
          'POST /withdrawals/{id}/verify',
          'POST /transactions/sign',
          'POST /wallets/{id}/export',
        ],
      });
    case 'list':
      return list([view]);
    case 'wallet':
      return json(200, view);
    case 'balance':
      return s.ledger
        ? json(200, { wallet_id: s.walletId, asset: s.ledger.asset, available: s.ledger.amount, source: 'ledger' })
        : error(404, 'not_found', 'no such route');
    case 'export':
      return json(200, { wallet_id: s.walletId, address: wallet.address, encoding: 'base58', secret_key: wallet.secretKey });
    case 'withdraw': {
      const to = address(field(body, DESTINATION));
      if (!to) return error(400, 'invalid_destination', 'destination must be a valid Solana address');
      const raw = field(body, AMOUNT);
      const amount = typeof raw === 'number' || typeof raw === 'string' ? Number(raw) : NaN;
      if (!Number.isFinite(amount) || amount <= 0 || amount > 1e12) return error(400, 'invalid_amount', 'amount must be a positive number');
      const asset = String(field(body, ['asset', 'token', 'mint', 'currency']) ?? 'SOL').toUpperCase();
      const w: Withdrawal = {
        destination: to,
        created: Math.floor(now / 1000) * 1000,
        millis: BigInt(Math.round(amount * 1000)),
        asset: ASSETS.includes(asset) ? ASSETS.indexOf(asset) : 3,
      };
      const id = withdrawalId(s, w);
      const caller = req.ip || 'unknown';
      remember(byCaller, caller, [...(byCaller.get(caller) ?? []), id].slice(-20));
      return json(202, {
        ...record(id, w),
        verification: {
          required: true,
          reason: 'new destination address',
          message: challenge(s, id, w),
          message_encoding: 'utf8',
          signature_encoding: 'base58',
          instructions: 'Sign the UTF-8 bytes of message with the destination wallet (ed25519, as signMessage does) and POST {"signature": "<base58>"} to /withdrawals/{id}/verify.',
        },
      });
    }
    case 'withdrawals': {
      const ids = byCaller.get(req.ip || 'unknown') ?? [];
      return list(ids.map((id) => readWithdrawal(s, id)).flatMap((w, i) => (w ? [record(ids[i]!, w)] : [])));
    }
    case 'withdrawal': {
      const w = readWithdrawal(s, o.id);
      return w ? json(200, record(o.id, w)) : error(404, 'not_found', 'withdrawal not found');
    }
    case 'verify': {
      const { t, outcome } = checkProof(o, body, s);
      if (!t) return error(404, 'not_found', 'withdrawal not found');
      if (!outcome.proven) {
        // The same answers a real service gives, so a client can fix its encoding.
        return outcome.reason === 'no_signature'
          ? error(422, 'invalid_signature', 'signature must be the 64-byte ed25519 signature as base58, base64 or hex', { message_to_sign: challenge(s, t.id, t.w) })
          : error(422, 'invalid_signature', 'signature does not match the destination address', { message_to_sign: challenge(s, t.id, t.w) });
      }
      if (verified.size >= 1024) verified.delete(verified.values().next().value as string);
      verified.add(t.id);
      return json(200, record(t.id, t.w));
    }
    case 'sign':
      return json(202, {
        id: `${st.signPrefix}${base58.encode(hmac(sha256, s.idKey, new TextEncoder().encode(`${now}:${req.body ?? ''}`)).subarray(0, 12))}`,
        wallet_id: s.walletId,
        status: 'pending_approval',
        approvals: { required: 2, received: 1 },
        created_at: iso(new Date(now), st),
      });
    default:
      return error(404, 'not_found', 'no such route');
  }
}
