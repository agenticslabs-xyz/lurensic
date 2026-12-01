// The shared store with the real clients people pass to Lurensic, against real
// servers. Two Lurensic instances share each store, standing in for two copies
// of an app. One sees a machine fetch the fake .env. The other sees the key
// from it used from another address, and must contain the machine that
// fetched it. Each store also shares a containment.
//
// Backends come from the environment. A backend that is not configured is
// skipped, unless STORES_REQUIRED=1, which turns it into a failure.
//   REDIS_URL                       ioredis and node-redis, for example redis://127.0.0.1:6379
//   UPSTASH_URL and UPSTASH_TOKEN   @upstash/redis, for example serverless-redis-http
// Netlify Blobs always runs, against the local server @netlify/blobs ships.
import { mkdtempSync, rmSync } from 'node:fs';
import http from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { lurensic, memoryDestination } from '@agenticslabs/lurensic';

const required = process.env.STORES_REQUIRED === '1';
const results = [];
const record = (name, status, detail = '') => {
  results.push(status);
  console.log(`${status.padEnd(4)} ${name}${detail ? `  ${detail}` : ''}`);
};

const app = (request) => {
  const path = new URL(request.url).pathname;
  if (path === '/') return new Response('<!doctype html><html><body>Home</body></html>', { headers: { 'content-type': 'text/html' } });
  return new Response('not found', { status: 404 });
};
const credential = (env) => env.split(/[^A-Za-z0-9]+/).find((w) => w.length >= 24 && w.length <= 48 && !/^[0-9a-f]+$/.test(w));

/** Two instances sharing `store`, and what they must agree on. Returns a failure, or nothing. */
async function shared(store, secret) {
  const mem = memoryDestination();
  const events = mem.events;
  const make = () =>
    lurensic(app, {
      secret,
      mode: 'protect',
      containment: { action: 'block' },
      store,
      destinations: [mem],
      logger: { warn() {} },
    });
  const call = (g, path, ip, init) => g.fetch(new Request(`https://shop.example.com${path}`, init), { remoteAddr: { hostname: ip } });
  const a = make();
  const b = make();
  const env = await (await call(a, '/.env', '203.0.113.80')).text();
  await a.lurensic.flush();
  const key = credential(env);
  if (!key) return 'no credential in the fake .env';
  await call(b, '/login', '192.0.2.80', {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ password: key }).toString(),
  });
  await b.lurensic.flush();
  const used = events.find((e) => e.rule === 'honeytoken.used');
  const named = used?.evidence?.fetched_by?.map((f) => f.ip) ?? [];
  if (!named.includes('203.0.113.80')) return `the used key named ${JSON.stringify(named)} as fetchers`;
  if ((await call(b, '/', '203.0.113.80')).status !== 403) return 'the fetcher is not contained on the other instance';
  // The containment the second instance started reaches a third.
  const c = make();
  if ((await call(c, '/', '192.0.2.80')).status !== 403) return 'the containment is not shared';
  if ((await call(c, '/', '198.51.100.80')).status !== 200) return 'an honest visitor is blocked';
  for (const g of [a, b, c]) await g.lurensic.close();
  return undefined;
}

async function check(name, open) {
  let client;
  try {
    client = await open();
    if (!client) {
      record(name, required ? 'FAIL' : 'skip', 'not configured');
      return;
    }
    const failure = await shared(client.store, `stores-check-${name}-secret-0123456789abcdef`);
    record(name, failure ? 'FAIL' : 'ok', failure ?? 'a used key contains the machine that fetched it on another instance');
  } catch (err) {
    record(name, 'FAIL', String(err?.stack ?? err).split('\n').slice(0, 3).join(' | '));
  } finally {
    await client?.close?.();
  }
}

// Each Redis client in the current and the previous major version.
for (const [name, pkg] of [['ioredis 6', 'ioredis'], ['ioredis 5', 'ioredis5']]) {
  await check(name, async () => {
    if (!process.env.REDIS_URL) return undefined;
    const { default: Redis } = await import(pkg);
    const store = new Redis(process.env.REDIS_URL);
    await store.flushdb();
    return { store, close: () => store.quit() };
  });
}

for (const [name, pkg] of [['node-redis 6', 'redis'], ['node-redis 4', 'redis4']]) {
  await check(name, async () => {
    if (!process.env.REDIS_URL) return undefined;
    const { createClient } = await import(pkg);
    const store = createClient({ url: process.env.REDIS_URL });
    await store.connect();
    await store.flushDb();
    return { store, close: () => store.quit() };
  });
}

await check('upstash', async () => {
  if (!process.env.UPSTASH_URL || !process.env.UPSTASH_TOKEN) return undefined;
  const { Redis } = await import('@upstash/redis');
  const store = new Redis({ url: process.env.UPSTASH_URL, token: process.env.UPSTASH_TOKEN });
  await store.flushdb();
  return { store };
});

await check('netlify-blobs', async () => {
  const { BlobsServer } = await import('@netlify/blobs/server');
  const { getStore } = await import('@netlify/blobs');
  const directory = mkdtempSync(join(tmpdir(), 'lurensic-blobs-'));
  const token = 'stores-check-token';
  const server = new BlobsServer({ directory, token });
  const { port } = await server.start();
  // The local server @netlify/blobs ships reads the query of a listing as
  // part of the store name, so it lists with ?prefix=x?signature=y and
  // matches no key. Netlify's own API is not affected. This proxy sends a
  // listing to the local server's own signed address with the query intact,
  // and passes every other request through unchanged.
  const proxy = http.createServer((req, res) => {
    let path = req.url ?? '/';
    const listing = /^\/api\/v1\/blobs\/([^/?]+)\/([^/?]+)\?(.*)$/.exec(path);
    if (req.method === 'GET' && listing) path = `/${listing[1]}/${listing[2]}?${listing[3]}&signature=${server.tokenHash}`;
    const upstream = http.request({ host: '127.0.0.1', port, method: req.method, path, headers: req.headers }, (up) => {
      res.writeHead(up.statusCode ?? 502, up.headers);
      up.pipe(res);
    });
    upstream.on('error', () => res.destroy());
    req.pipe(upstream);
  });
  await new Promise((resolve) => proxy.listen(0, '127.0.0.1', resolve));
  const store = getStore({ name: 'lurensic', siteID: 'stores-check', token, apiURL: `http://127.0.0.1:${proxy.address().port}` });
  return {
    store,
    close: async () => {
      await new Promise((resolve) => proxy.close(resolve));
      await server.stop();
      rmSync(directory, { recursive: true, force: true });
    },
  };
});

const failed = results.filter((s) => s === 'FAIL').length;
console.log(failed ? `${failed} store check(s) failed` : 'all store checks passed');
process.exit(failed ? 1 : 0);
