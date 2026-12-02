/**
 * The optional shared store. Contained machines are written to a key-value
 * store, so containment survives restarts and holds across every instance of
 * an app, such as many copies of a Cloudflare Worker or a serverless function.
 *
 * Lurensic has no code for any particular platform. It takes the store object
 * the platform already provides and recognises it by its methods.
 *
 * - Cloudflare Workers KV, or any object with get, put and delete
 * - Deno KV, from `Deno.openKv()`
 * - Netlify Blobs, from `getStore()`
 * - Redis clients such as ioredis, node-redis and Upstash
 *
 * Each value records its own expiry, so a store without expiry works too.
 */

import type { Enforcer } from './types.js';

/** A store as Lurensic uses it. */
export interface StoreDriver {
  readonly kind: string;
  get(key: string): Promise<unknown>;
  put(key: string, value: string, ttlSeconds: number): Promise<void>;
  delete(key: string): Promise<void>;
  /**
   * Shares who fetched a planted file with every instance: `addFetch` keeps
   * one record under `index`, and `recentFetches` returns the newest `limit`
   * of them, newest first. Each store keeps them in the structure it reads
   * fastest. Absent for a store that cannot list its keys, which then links
   * a used key only to fetches the same instance saw.
   */
  fetches?: {
    add(index: string, at: number, source: string, value: string, ttlSeconds: number): Promise<void>;
    recent(index: string, limit: number): Promise<unknown[]>;
  };
}

/** A first-hand fetch of a planted file, as the engine hands it over for the store. */
export interface FetchRecord {
  file: string;
  source: string;
  ip: string;
  at: number;
}

/** The planted files whose fetches are shared, with the short names their store keys use. */
const FETCH_FILES: Record<string, string> = {
  '/.env': 'env',
  '/.git/config': 'git-config',
  '/.aws/credentials': 'aws-credentials',
  '/.npmrc': 'npmrc',
  // A deployment serves its database dump at one of these, as the core's DUMP_PATHS.
  '/backup.sql': 'db-dump',
  '/dump.sql': 'db-dump',
  '/db.sql': 'db-dump',
  '/database.sql': 'db-dump',
};

/**
 * Where the fetches of one planted file are kept. The deployment id is part
 * of it, so deployments sharing a store never read each other's records.
 */
export const fetchIndex = (deployment: string, file: string): string | undefined =>
  FETCH_FILES[file] ? `lurensic:fetched:${deployment}:${FETCH_FILES[file]}` : undefined;

/**
 * Reads a fetch record, which may come back as a string or, from Upstash,
 * already parsed. Only its shape is checked here. The engine checks that the
 * machine, file and time are ones it would have recorded.
 */
export function parseFetch(raw: unknown): FetchRecord | undefined {
  let v: unknown = raw;
  if (typeof raw === 'string') {
    if (raw.length > 1024) return undefined;
    try {
      v = JSON.parse(raw);
    } catch {
      return undefined;
    }
  }
  const r = v as Partial<FetchRecord> | null;
  if (!r || typeof r !== 'object') return undefined;
  if (typeof r.file !== 'string' || typeof r.source !== 'string' || typeof r.ip !== 'string') return undefined;
  if (typeof r.at !== 'number' || !Number.isSafeInteger(r.at) || r.at < 0) return undefined;
  if (r.file.length > 64 || r.source.length > 64 || r.ip.length > 64) return undefined;
  return { file: r.file, source: r.source, ip: r.ip, at: r.at };
}

/** Records older than this are never read, and stores without expiry delete them. */
const FETCH_WINDOW_MS = 6 * 60 * 60 * 1000;

/**
 * A key name that sorts by time: the index, the time in milliseconds padded
 * to a fixed width, and the machine. Listing then returns records in time
 * order, and the newest are at the end.
 */
const timedKey = (index: string, at: number, source: string): string => `${index}:${String(Math.max(0, Math.floor(at))).padStart(15, '0')}:${source}`;
const timeOf = (key: string, index: string): number => Number(key.slice(index.length + 1, index.length + 16));

/** The value a Workers KV key carries in its metadata, so a listing needs no further reads. Metadata holds at most 1024 bytes. */
const kvMetadata = (value: string): { metadata?: { v: string } } => (value.length <= 900 ? { metadata: { v: value } } : {});

type Fn = (...args: unknown[]) => unknown;
const has = (o: unknown, name: string): boolean => typeof (o as Record<string, unknown>)?.[name] === 'function';
const call = (o: unknown, name: string, ...args: unknown[]): Promise<unknown> =>
  Promise.resolve(((o as Record<string, Fn>)[name] as Fn).apply(o, args));

/**
 * Fetch records in a store that lists keys by prefix, such as Workers KV or
 * Netlify Blobs. Each record is its own key, so instances never overwrite
 * each other. `values` gives the value a listing returned alongside a key,
 * when the store returns one, and `prune` deletes records past the window in
 * a store without expiry.
 */
function listedFetches(
  store: unknown,
  list: (prefix: string) => Promise<Array<{ key: string; value?: unknown }>>,
  put: (key: string, value: string, ttl: number) => Promise<void>,
  prune: boolean,
): NonNullable<StoreDriver['fetches']> {
  return {
    async add(index, at, source, value, ttl) {
      await put(timedKey(index, at, source), value, ttl);
      if (!prune) return;
      const old = (await list(`${index}:`)).filter((k) => timeOf(k.key, index) < Date.now() - FETCH_WINDOW_MS).slice(0, 50);
      await Promise.all(old.map((k) => call(store, 'delete', k.key)));
    },
    async recent(index, limit) {
      const keys = (await list(`${index}:`)).filter((k) => k.key.startsWith(`${index}:`));
      keys.sort((a, b) => (a.key < b.key ? 1 : a.key > b.key ? -1 : 0));
      const newest = keys.slice(0, limit);
      return Promise.all(newest.map((k) => (k.value !== undefined ? k.value : call(store, 'get', k.key))));
    },
  };
}

/** Turns whatever store the platform provides into a StoreDriver, or explains why it cannot. */
export function storeDriver(store: unknown): StoreDriver {
  if (!store || typeof store !== 'object') throw new TypeError(STORE_HELP);
  // Deno KV keys are arrays and values come back wrapped in { value }.
  if (has(store, 'atomic') && has(store, 'get') && has(store, 'set')) {
    return {
      kind: 'Deno KV',
      get: async (key) => ((await call(store, 'get', ['lurensic', key])) as { value?: unknown } | null)?.value ?? null,
      put: async (key, value, ttl) => void (await call(store, 'set', ['lurensic', key], value, { expireIn: ttl * 1000 })),
      delete: async (key) => void (await call(store, 'delete', ['lurensic', key])),
      // Array keys sort by their parts, so ['lurensic', index, time, machine]
      // lists newest first with `reverse`.
      ...(has(store, 'list') && {
        fetches: {
          async add(index: string, at: number, source: string, value: string, ttl: number) {
            await call(store, 'set', ['lurensic', index, at, source], value, { expireIn: ttl * 1000 });
          },
          async recent(index: string, limit: number) {
            const out: unknown[] = [];
            const entries = (await call(store, 'list', { prefix: ['lurensic', index] }, { limit, reverse: true })) as AsyncIterable<{ value: unknown }>;
            for await (const e of entries) {
              out.push(e.value);
              if (out.length >= limit) break;
            }
            return out;
          },
        },
      }),
    };
  }
  // Cloudflare Workers KV, and the shape Lurensic documents for any other store.
  if (has(store, 'put') && has(store, 'get') && has(store, 'delete')) {
    // Workers KV accepts an expiry of 60 seconds or more. The value also goes
    // in the key's metadata, which a listing returns, so reading records
    // needs no further requests.
    const put = async (key: string, value: string, ttl: number) =>
      void (await call(store, 'put', key, value, { expirationTtl: Math.max(60, ttl), ...kvMetadata(value) }));
    return {
      kind: 'key-value store',
      get: (key) => call(store, 'get', key),
      put,
      delete: async (key) => void (await call(store, 'delete', key)),
      ...(has(store, 'list') && {
        fetches: listedFetches(
          store,
          async (prefix) => {
            // One page holds up to 1000 keys, far more than a window of fetches of one file.
            const res = (await call(store, 'list', { prefix, limit: 1000 })) as { keys?: Array<{ name?: unknown; metadata?: { v?: unknown } }> } | null;
            return (res?.keys ?? [])
              .filter((k) => typeof k?.name === 'string')
              .map((k) => ({ key: k.name as string, ...(typeof k.metadata?.v === 'string' && { value: k.metadata.v }) }));
          },
          put,
          false,
        ),
      }),
    };
  }
  // Netlify Blobs has no expiry. The expiry inside each value is used instead,
  // and old fetch records are deleted as new ones are written.
  if (has(store, 'setJSON') && has(store, 'get') && has(store, 'set')) {
    const put = async (key: string, value: string) => void (await call(store, 'set', key, value));
    return {
      kind: 'Netlify Blobs',
      get: (key) => call(store, 'get', key),
      put,
      delete: async (key) => void (await call(store, 'delete', key)),
      ...(has(store, 'list') && {
        fetches: listedFetches(
          store,
          async (prefix) => {
            const res = (await call(store, 'list', { prefix })) as { blobs?: Array<{ key?: unknown }> } | null;
            return (res?.blobs ?? []).filter((b) => typeof b?.key === 'string').map((b) => ({ key: b.key as string }));
          },
          put,
          true,
        ),
      }),
    };
  }
  // Redis clients. ioredis takes the expiry as arguments, node-redis and
  // Upstash take an options object (PX and px).
  if (has(store, 'get') && has(store, 'set') && has(store, 'del')) {
    const ioredis = has(store, 'defineCommand');
    // node-redis names its commands in camel case, Upstash and ioredis in
    // lower case, and each takes a sorted set's members its own way.
    const nodeRedis = !ioredis && has(store, 'zAdd');
    const upstash = !ioredis && !nodeRedis && has(store, 'zadd') && has(store, 'zrange');
    const sorted = ioredis || nodeRedis || upstash;
    return {
      kind: 'Redis',
      get: (key) => call(store, 'get', key),
      put: async (key, value, ttl) =>
        void (ioredis ? await call(store, 'set', key, value, 'PX', ttl * 1000) : await call(store, 'set', key, value, { PX: ttl * 1000, px: ttl * 1000 })),
      delete: async (key) => void (await call(store, 'del', key)),
      // One sorted set per file, scored by time. Adding is atomic, so
      // instances never overwrite each other, and the newest records come
      // back in one read however large the database is.
      ...(sorted && {
        fetches: {
          async add(index: string, at: number, _source: string, value: string, ttl: number) {
            const cutoff = Date.now() - FETCH_WINDOW_MS;
            if (ioredis) await call(store, 'zadd', index, at, value);
            else if (nodeRedis) await call(store, 'zAdd', index, { score: at, value });
            else await call(store, 'zadd', index, { score: at, member: value });
            await call(store, nodeRedis ? 'zRemRangeByScore' : 'zremrangebyscore', index, '-inf', cutoff);
            await call(store, 'expire', index, Math.max(1, Math.ceil(ttl)));
          },
          async recent(index: string, limit: number) {
            const reply = ioredis
              ? await call(store, 'zrevrange', index, 0, limit - 1)
              : nodeRedis
                ? await call(store, 'zRange', index, 0, limit - 1, { REV: true })
                : await call(store, 'zrange', index, 0, limit - 1, { rev: true });
            return Array.isArray(reply) ? reply.slice(0, limit) : [];
          },
        },
      }),
    };
  }
  throw new TypeError(STORE_HELP);
}

export const STORE_HELP =
  'The store option takes a key-value store such as Cloudflare Workers KV, Deno KV, Netlify Blobs or a Redis client, or an object with get(key), put(key, value, { expirationTtl }) and delete(key).';

/** What Lurensic keeps per contained machine. The key is the machine's keyed hash, not its address. */
export interface StoredMachine {
  source: string;
  target: string;
  reason: string;
  since_ms: number;
  until_ms: number;
}

export const storeKey = (source: string): string => `lurensic:contained:${source}`;

/** Reads a stored value, which may come back as a string or, from Upstash, already parsed. */
export function parseStored(raw: unknown): StoredMachine | undefined {
  let v: unknown = raw;
  if (typeof raw === 'string') {
    try {
      v = JSON.parse(raw);
    } catch {
      return undefined;
    }
  }
  const m = v as Partial<StoredMachine> | null;
  if (!m || typeof m.source !== 'string' || typeof m.until_ms !== 'number') return undefined;
  return {
    source: m.source,
    target: typeof m.target === 'string' ? m.target : '',
    reason: typeof m.reason === 'string' ? m.reason : '',
    since_ms: typeof m.since_ms === 'number' ? m.since_ms : m.until_ms,
    until_ms: m.until_ms,
  };
}

/**
 * Writes each new containment to the store and removes released ones. It is
 * an enforcer, so writes happen off the request path and a failing store
 * never affects requests. Private addresses are stored too, because the
 * store only serves this app's own instances.
 */
export function storeEnforcer(store: StoreDriver): Enforcer {
  return {
    name: `store (${store.kind})`,
    publicOnly: false,
    async contain(machines) {
      const now = Date.now();
      await Promise.all(
        machines.map((m) =>
          store.put(
            storeKey(m.source),
            JSON.stringify({ source: m.source, target: m.target, reason: m.reason, since_ms: m.since, until_ms: m.until } satisfies StoredMachine),
            Math.max(1, Math.ceil((m.until - now) / 1000)),
          ),
        ),
      );
    },
    async release(machines) {
      await Promise.all(machines.map((m) => store.delete(storeKey(m.source))));
    },
  };
}

/** Resolves with the promise's value, or rejects after `ms`. */
export function withTimeout<T>(p: Promise<T>, ms: number): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const t = setTimeout(() => reject(new Error(`the store did not answer within ${ms} ms`)), ms);
    p.then(
      (v) => (clearTimeout(t), resolve(v)),
      (e) => (clearTimeout(t), reject(e)),
    );
  });
}
