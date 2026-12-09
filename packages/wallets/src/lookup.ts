/**
 * A read-only look at a wallet an attacker proved they control, through a
 * Solana JSON-RPC endpoint the host picks. It runs after the request, never
 * in its path, and its findings become an `extension.note` event.
 *
 * A wallet made for the attack has no history, so the note may say only that.
 * A reused wallet shows its activity and, from its first transaction, the
 * account that funded it, such as an exchange.
 */

export interface LookupOptions {
  /** A Solana JSON-RPC URL, such as your provider's mainnet endpoint. */
  rpc: string;
  /** At most this many lookups a minute. Default 10. */
  perMinute?: number;
  /** Give up after this long. Default 5000 ms. */
  timeoutMs?: number;
  /** For tests and custom transports. Defaults to the global `fetch`. */
  fetch?: typeof fetch;
}

export type LookupEvidence = Record<string, string | number | boolean>;

/** The most signatures read, so one lookup stays one or two calls. */
const PAGE = 1000;

export class WalletLookup {
  private readonly seen = new Set<string>();
  private minute = 0;
  private count = 0;

  constructor(private readonly options: LookupOptions) {}

  /** True when this address may be looked up now. Each address is looked up once. */
  admit(address: string): boolean {
    if (this.seen.has(address)) return false;
    const m = Math.floor(Date.now() / 60_000);
    if (m !== this.minute) {
      this.minute = m;
      this.count = 0;
    }
    if (this.count >= (this.options.perMinute ?? 10)) return false;
    this.count++;
    if (this.seen.size >= 10_000) this.seen.clear();
    this.seen.add(address);
    return true;
  }

  private async call<T>(method: string, params: unknown[]): Promise<T> {
    const f = this.options.fetch ?? fetch;
    const res = await f(this.options.rpc, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
      signal: AbortSignal.timeout(this.options.timeoutMs ?? 5000),
    });
    const body = (await res.json()) as { result?: T; error?: { message?: string } };
    if (body.error) throw new Error(`${method}: ${body.error.message ?? 'error'}`);
    return body.result as T;
  }

  /** What the chain says about the address. */
  async look(address: string): Promise<LookupEvidence> {
    const out: LookupEvidence = { lookup: 'solana', address };
    const [balance, sigs] = await Promise.all([
      this.call<{ value: number }>('getBalance', [address, { commitment: 'confirmed' }]),
      this.call<Array<{ signature: string; blockTime: number | null }>>('getSignaturesForAddress', [address, { limit: PAGE }]),
    ]);
    out.balance_lamports = balance.value;
    out.transactions = sigs.length >= PAGE ? `${PAGE}+` : sigs.length;
    if (!sigs.length) {
      out.history = 'none';
      return out;
    }
    const newest = sigs[0]!;
    const oldest = sigs[sigs.length - 1]!;
    if (newest.blockTime) out.last_seen = new Date(newest.blockTime * 1000).toISOString();
    if (oldest.blockTime) out[sigs.length >= PAGE ? 'oldest_seen' : 'first_seen'] = new Date(oldest.blockTime * 1000).toISOString();
    // Who paid for the wallet's first transaction we can see, when it was
    // someone else: often the account that funded it.
    const tx = await this.call<{
      transaction: { message: { accountKeys: Array<string | { pubkey: string }> } };
    } | null>('getTransaction', [oldest.signature, { maxSupportedTransactionVersion: 0, encoding: 'json' }]);
    const keys = tx?.transaction.message.accountKeys ?? [];
    const payer = keys[0] === undefined ? undefined : typeof keys[0] === 'string' ? keys[0] : keys[0].pubkey;
    if (payer && payer !== address) out[sigs.length >= PAGE ? 'early_payer' : 'funded_by'] = payer;
    return out;
  }
}
