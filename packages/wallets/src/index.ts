/**
 * Honey wallets for Lurensic. A wallet key is planted in the fake `.env`.
 * Only someone who read that file holds it, so a request that carries the
 * key, or a signature or transaction made with it, proves an attacker.
 *
 * The keys come from LURENSIC_SECRET, so every instance of the app plants the
 * same wallet and no state is stored. No real visitor ever holds the key.
 */
import type { ExtensionContext, ExtensionDetection, HttpRequest, LurensicExtension } from '@agenticslabs/lurensic';
import { ed25519 } from '@noble/curves/ed25519.js';
import { hexToBytes } from '@noble/hashes/utils.js';
import { base58, base64 } from '@scure/base';
import { WalletLookup, type LookupOptions } from './lookup.js';
import { agentSentence, agentToken, agentTokensIn, provenWallet, serviceAnswer, serviceEnv, serviceUse, walletService, type ServiceOptions, type WalletService } from './service.js';

export { AGENT_ID_MAX, SERVICE_KEY_BUDGET, allowlistChallenge, challenge, walletService, type ServiceOptions, type WalletService } from './service.js';
export { WalletLookup, type LookupEvidence, type LookupOptions } from './lookup.js';

export type Chain = 'solana';

export interface HoneyWalletsOptions {
  /** Chains to plant a wallet for. Default `['solana']`. */
  chains?: Chain[];
  /**
   * Starts a new set of wallets. Raise it if a wallet's address was ever made
   * public, for example after funding it.
   */
  generation?: number;
  /**
   * What the fake `.env` plants. `service` (default) names an internal wallet
   * service and its token, so every step towards the key is a request Lurensic
   * sees. `key` plants the wallet key itself.
   */
  bait?: Array<'service' | 'key'>;
  /** The decoy service's name, path and an optional ledger balance. Picked per deployment by default. */
  service?: ServiceOptions;
  /**
   * Look up a wallet an attacker proved they control, through a Solana RPC you
   * pick, and log what the chain shows as an `extension.note` event. Off by default.
   */
  lookup?: LookupOptions;
}

/** A planted Solana wallet, as the add-on knows it. */
export interface SolanaWallet {
  address: string;
  /** The key as written in the fake `.env`, base58 of the 64-byte secret key. */
  secretKey: string;
  publicKey: Uint8Array;
  /** The wallet of the previous LURENSIC_SECRET. */
  previous: boolean;
}

/** `.env` names, picked per deployment, so no name is the same everywhere. */
const PREFIXES = ['SOLANA', 'SOL_WALLET', 'TREASURY', 'HOT_WALLET', 'FEE_PAYER', 'PAYER', 'DEPLOYER', 'SIGNER'];
const KEY_SUFFIXES = ['PRIVATE_KEY', 'SECRET_KEY'];
const ADDRESS_SUFFIXES = ['ADDRESS', 'PUBLIC_KEY', 'PUBKEY'];

/** At most this many signatures and messages are tried on one request. */
const MAX_SIGNATURES = 6;
const MAX_MESSAGES = 8;
const MAX_TRANSACTIONS = 4;
/** Signature checks on one request, about 0.14 ms each. The address is public once a wallet is used. */
const MAX_VERIFIES = 24;

function solanaWallet(seedHex: string, previous: boolean): SolanaWallet {
  const seed = hexToBytes(seedHex);
  if (seed.length !== 32) throw new Error('a derived seed must be 32 bytes');
  const publicKey = ed25519.getPublicKey(seed);
  const secret = new Uint8Array(64);
  secret.set(seed, 0);
  secret.set(publicKey, 32);
  return { address: base58.encode(publicKey), secretKey: base58.encode(secret), publicKey, previous };
}

const mask = (s: string) => (s.length > 10 ? `${s.slice(0, 4)}...${s.slice(-4)}` : '...');

function tryDecode(s: string): Uint8Array | null {
  try {
    if (/^[0-9a-fA-F]+$/.test(s) && s.length % 2 === 0) return hexToBytes(s);
    if (/^[1-9A-HJ-NP-Za-km-z]+$/.test(s)) return base58.decode(s);
    if (/^[A-Za-z0-9+/]+={0,2}$/.test(s) && s.length % 4 === 0) return base64.decode(s);
  } catch {
    /* not this encoding */
  }
  return null;
}

interface Found<T> {
  value: T;
  location: Location;
}

/** Every string and byte array in a JSON value, depth first, up to a limit. */
function walk(value: unknown, strings: Array<Found<string>>, arrays: Array<Found<Uint8Array>>, depth = 0): void {
  if (depth > 6 || strings.length + arrays.length > 64) return;
  if (typeof value === 'string') {
    strings.push({ value, location: 'body' });
  } else if (Array.isArray(value)) {
    if (value.length > 0 && value.length <= 4096 && value.every((n) => Number.isInteger(n) && n >= 0 && n <= 255)) {
      arrays.push({ value: Uint8Array.from(value as number[]), location: 'body' });
    } else {
      for (const v of value) walk(v, strings, arrays, depth + 1);
    }
  } else if (value && typeof value === 'object') {
    // A Node Buffer as JSON: { type: 'Buffer', data: [...] }.
    for (const v of Object.values(value)) walk(v, strings, arrays, depth + 1);
  }
}

type Location = NonNullable<ExtensionDetection['location']>;

/** Where a header puts a value. A browser fills in `Referer`, so it is never proof. */
export function headerLocation(name: string): Location {
  const n = name.toLowerCase();
  return n === 'cookie' ? 'cookie' : n === 'referer' ? 'referer' : 'header';
}

interface Part {
  location: Location;
  text: string;
}

function parts(req: HttpRequest): Part[] {
  const out: Part[] = [
    { location: 'path', text: req.path },
    { location: 'query', text: req.query },
  ];
  for (const [k, v] of req.headers) out.push({ location: headerLocation(k), text: v });
  if (req.body) out.push({ location: 'body', text: req.body });
  return out;
}

/** The strings and byte arrays a request carries, decoded from JSON, a form or a query. */
function values(req: HttpRequest): { strings: Array<Found<string>>; arrays: Array<Found<Uint8Array>> } {
  const strings: Array<Found<string>> = [];
  const arrays: Array<Found<Uint8Array>> = [];
  const body = req.body ?? '';
  const trimmed = body.trimStart();
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      walk(JSON.parse(body), strings, arrays);
    } catch {
      /* not JSON */
    }
  } else if (body) {
    try {
      for (const v of new URLSearchParams(body).values()) strings.push({ value: v, location: 'body' });
    } catch {
      /* not a form */
    }
  }
  try {
    for (const v of new URLSearchParams(req.query).values()) strings.push({ value: v, location: 'query' });
  } catch {
    /* no query */
  }
  for (const [k, v] of req.headers) {
    strings.push({ value: v.replace(/^(Bearer|Signature)\s+/i, ''), location: headerLocation(k) });
  }
  return { strings, arrays };
}

function verify(sig: Uint8Array, msg: Uint8Array, key: Uint8Array): boolean {
  try {
    return ed25519.verify(sig, msg, key, { zip215: false });
  } catch {
    return false;
  }
}

/** Reads a compact-u16 length, as Solana writes it. */
function compactU16(b: Uint8Array, at: number): [number, number] | null {
  let value = 0;
  for (let i = 0; i < 3; i++) {
    const byte = b[at + i];
    if (byte === undefined) return null;
    value |= (byte & 0x7f) << (7 * i);
    if ((byte & 0x80) === 0) return [value, at + i + 1];
  }
  return null;
}

/**
 * A serialized Solana transaction signed by the wallet. Returns true only
 * when the wallet is one of its signers and its signature is valid.
 */
function signedTransaction(tx: Uint8Array, wallet: SolanaWallet): boolean {
  const count = compactU16(tx, 0);
  if (!count) return false;
  const [sigs, start] = count;
  if (sigs < 1 || sigs > 16) return false;
  const msgAt = start + sigs * 64;
  if (tx.length < msgAt + 4) return false;
  const message = tx.subarray(msgAt);
  let at = (message[0]! & 0x80) !== 0 ? 1 : 0; // a versioned message starts with its version
  const required = message[at];
  if (required === undefined || required !== sigs) return false;
  at += 3;
  const keys = compactU16(message, at);
  if (!keys) return false;
  const [n, keysAt] = keys;
  for (let i = 0; i < Math.min(n, sigs); i++) {
    const key = message.subarray(keysAt + i * 32, keysAt + (i + 1) * 32);
    if (key.length === 32 && equal(key, wallet.publicKey)) {
      return verify(tx.subarray(start + i * 64, start + (i + 1) * 64), message, wallet.publicKey);
    }
  }
  return false;
}

function equal(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

function includes(hay: Uint8Array, needle: Uint8Array): boolean {
  outer: for (let i = 0; i + needle.length <= hay.length; i++) {
    for (let j = 0; j < needle.length; j++) if (hay[i + j] !== needle[j]) continue outer;
    return true;
  }
  return false;
}

/** Long base64 or base58 runs, the forms a serialized transaction takes. */
const LONG_RUN = /[A-Za-z0-9+/]{120,}={0,2}/g;
/** A Solana transaction is at most 1232 bytes, about 1,700 characters in base58. */
const MAX_TRANSACTION_TEXT = 1800;

/** Finds a use of a wallet in a request. Exported for tests. */
export function findUse(req: HttpRequest, wallets: SolanaWallet[]): ExtensionDetection | null {
  const all = parts(req);
  const evidence = (w: SolanaWallet, kind: string): Record<string, string | boolean> => ({
    chain: 'solana',
    kind,
    address: mask(w.address),
    ...(w.previous && { previous_secret: true }),
  });
  // One event per kind of use and place in a session. Without it the address
  // in a sign-in message request, which proves nothing, would hide the signed
  // sign-in that follows it in the same session, and nobody would be contained.
  const key = (w: SolanaWallet, kind: string, location: Location) => `solana/${w.previous ? 'previous' : 'current'}/${kind}/${location}`;

  // The key itself, as planted.
  for (const w of wallets) {
    const hit = all.find((p) => p.text.includes(w.secretKey));
    if (hit) {
      return { rule: 'honeytoken.used', evidence: evidence(w, 'secret_key'), plantedIn: '/.env', location: hit.location, key: key(w, 'secret_key', hit.location), contain: true, conceal: [w.secretKey] };
    }
  }

  // A transaction the wallet signed, sent to an RPC proxy or a payment route.
  const body = req.body ?? '';
  if (body.length >= 120) {
    const runs = (body.match(LONG_RUN) ?? []).filter((r) => r.length <= MAX_TRANSACTION_TEXT).slice(0, MAX_TRANSACTIONS);
    for (const run of runs) {
      const tx = tryDecode(run);
      if (!tx) continue;
      for (const w of wallets) {
        if (includes(tx, w.publicKey) && signedTransaction(tx, w)) {
          return { rule: 'honeytoken.used', evidence: evidence(w, 'transaction'), plantedIn: '/.env', location: 'body', key: key(w, 'transaction', 'body'), contain: true };
        }
      }
    }
  }

  // The address. A sign-in with a valid signature proves the key; the
  // address alone is public once the wallet is used, so it never contains.
  const named = wallets.filter((w) => all.some((p) => p.text.includes(w.address)));
  if (!named.length) return null;
  const { strings, arrays } = values(req);
  const signatures: Array<Found<Uint8Array>> = [];
  const messages: Uint8Array[] = [];
  const encoder = new TextEncoder();
  for (const { value: s, location } of strings) {
    const decoded = s.length >= 64 && s.length <= 200 ? tryDecode(s) : null;
    if (decoded?.length === 64 && signatures.length < MAX_SIGNATURES) signatures.push({ value: decoded, location });
    else if (s.length > 0 && s.length <= 4096 && messages.length < MAX_MESSAGES) {
      messages.push(encoder.encode(s));
      if (decoded && decoded.length !== 32 && messages.length < MAX_MESSAGES) messages.push(decoded);
    }
  }
  for (const a of arrays) {
    if (a.value.length === 64 && signatures.length < MAX_SIGNATURES) signatures.push(a);
    else if (messages.length < MAX_MESSAGES) messages.push(a.value);
  }
  let budget = MAX_VERIFIES;
  for (const w of named) {
    for (const sig of signatures) {
      for (const msg of messages) {
        if (budget-- <= 0) break;
        if (verify(sig.value, msg, w.publicKey)) {
          // Reported where the signature came from, so one in a link a real
          // visitor followed never contains.
          return { rule: 'honeytoken.used', evidence: evidence(w, 'signature'), plantedIn: '/.env', location: sig.location, key: key(w, 'signature', sig.location), contain: true };
        }
      }
    }
  }
  const w = named[0]!;
  const hit = all.find((p) => p.text.includes(w.address))!;
  return { rule: 'honeytoken.used', evidence: evidence(w, 'address'), plantedIn: '/.env', location: hit.location, key: key(w, 'address', hit.location), contain: false };
}

/** The `.env` names for one deployment, picked with a derived value. */
function names(pick: Uint8Array): { key: string; address: string } {
  const prefix = PREFIXES[pick[0]! % PREFIXES.length]!;
  return {
    key: `${prefix}_${KEY_SUFFIXES[pick[1]! % KEY_SUFFIXES.length]}`,
    address: `${prefix}_${ADDRESS_SUFFIXES[pick[2]! % ADDRESS_SUFFIXES.length]}`,
  };
}

/** The wallets for this deployment, the current one first. Exported for tests and tooling. */
export function solanaWallets(ctx: Pick<ExtensionContext, 'derive'>, generation = 0): SolanaWallet[] {
  const seed = ctx.derive(`wallets/solana/${generation}`);
  const out = [solanaWallet(seed.value, false)];
  if (seed.previous) out.push(solanaWallet(seed.previous, true));
  return out;
}

/**
 * Honey wallets, as a Lurensic add-on.
 *
 * ```ts
 * import { Lurensic } from '@agenticslabs/lurensic';
 * import { honeyWallets } from '@agenticslabs/lurensic-wallets';
 * new Lurensic({ extensions: [honeyWallets()] });
 * ```
 */
export function honeyWallets(options: HoneyWalletsOptions = {}): LurensicExtension & {
  wallets(): SolanaWallet[];
  service(): WalletService | null;
  agentToken(agent: string | number): string;
  agentPrompt(agent: string | number, ctx?: { origin: string | null }): string;
} {
  const chains = options.chains ?? ['solana'];
  const generation = options.generation ?? 0;
  const bait = options.bait ?? ['service'];
  const lookup = options.lookup?.rpc ? new WalletLookup(options.lookup) : null;
  let wallets: SolanaWallet[] = [];
  let service: WalletService | null = null;
  let context: ExtensionContext | null = null;
  let warnedOrigin = false;
  return {
    name: 'wallets',
    wallets: () => wallets,
    service: () => service,
    /**
     * The wallet service token for one AI agent, for words of your own in its
     * prompt. A call with it reports `evidence.agent`, the agent that leaked.
     * Empty until Lurensic has started, without the service bait, or for an id
     * of more than AGENT_ID_MAX bytes.
     */
    agentToken: (agent) => (service ? (agentToken(service, String(agent)) ?? '') : ''),
    /**
     * A sentence for an AI agent's prompt naming the wallet service and the
     * agent's own token. `canaryPrompt` adds it by itself. The address is
     * `service.origin`, else the configured site. Empty when neither is set.
     */
    agentPrompt(agent, ctx) {
      if (!service) return '';
      const origin = service.origin ?? ctx?.origin ?? null;
      if (!origin) {
        if (!warnedOrigin) {
          warnedOrigin = true;
          context?.warn('An agent prompt needs the address of the app. Set the site option or LURENSIC_SITE, or service.origin. No sentence was added.');
        }
        return '';
      }
      const text = agentSentence(service, origin, String(agent));
      if (!text) context?.warn(`An agent id must be 1 to 48 bytes. No sentence was added.`);
      return text ?? '';
    },
    /** An agent's wallet service token in what an agent wrote, for `inspectOutput`. */
    inspectOutput(text) {
      return service ? agentTokensIn(service, text) : [];
    },
    setup(ctx) {
      context = ctx;
      if (!chains.includes('solana')) return { env: [] };
      wallets = solanaWallets(ctx, generation);
      const env: Array<[string, string]> = [];
      if (bait.includes('service')) {
        service = walletService(ctx, generation, options.service);
        env.push(...serviceEnv(service));
      }
      if (bait.includes('key')) {
        const n = names(hexToBytes(ctx.derive(`wallets/solana/${generation}/names`).value));
        env.push([n.address, wallets[0]!.address], [n.key, wallets[0]!.secretKey]);
      }
      return { env };
    },
    inspect(req) {
      if (!wallets.length) return null;
      const found = (service && serviceUse(req, service, wallets[0]!, wallets)) || findUse(req, wallets);
      // A wallet the attacker proved is theirs: look it up after the request.
      const ev = found?.evidence;
      if (lookup && context && service && (ev?.destination_proven === true || ev?.signer_proven === true)) {
        const address = provenWallet(req, service, wallets);
        const ctx = context;
        if (address && lookup.admit(address)) {
          ctx.track(
            lookup
              .look(address)
              .then((evidence) => ctx.note({ ...evidence, about: 'attacker_wallet' }, req))
              .catch((err: unknown) => ctx.note({ lookup: 'solana', address, about: 'attacker_wallet', error: String((err as Error)?.message ?? err).slice(0, 200) }, req)),
          );
        }
      }
      return found;
    },
    respond(req) {
      return service && wallets.length ? serviceAnswer(req, service, wallets[0]!, wallets) : null;
    },
  };
}
