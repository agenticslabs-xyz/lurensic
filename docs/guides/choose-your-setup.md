# Choose your setup

Lurensic runs inside your app. Find the row that matches how your app is built and where it runs, then follow that
section. Every path is one package, one line of code and a few environment variables. Nothing else has to be installed
or run.

## What Lurensic does on every path

1. **Detects.** It inspects every request and scores each visitor for scanning, attack payloads and enumeration.
2. **Deceives.** It plants things only an attacker would touch, such as a fake `.env` file, decoy API routes, fake
   credentials, a decoy field in JSON responses and a hidden field in forms. Touching one proves an attack, because a
   real visitor never sees them.
3. **Hands over.** Each detection goes to your `onDetect` function, with your account id when `subject` returns
   one. Your code decides the response.

Lurensic can also contain attackers itself, cutting the machine off from your real app. That is optional and off by
default. The store sections below only matter if you turn it on.

Start in observe mode, which never changes a response. Switch to protect mode when the events look right.

## Pick your path

| Your app | Install | Add | Containment memory | Tested |
|---|---|---|---|---|
| [Express on a server](#express-on-a-server) on Node, Bun or Deno (VPS, Docker, Railway, Fly.io, Heroku, EC2) | `@agenticslabs/lurensic-express` | `app.use(lurensic())` | The server's memory | Yes, including live on EC2 behind an AWS Application Load Balancer |
| [Render](#render) | `@agenticslabs/lurensic-express` or `@agenticslabs/lurensic-hono` | `app.use(lurensic())` | The server's memory, lost when the service sleeps | Yes, live with Hono and with Express, through the onrender.com address and a custom domain on Cloudflare, with Render Key Value and Upstash as the store |
| [Hono on Node, Bun or Deno](#hono-on-node-bun-or-deno) | `@agenticslabs/lurensic-hono` | `app.use(lurensic())` | The server's memory | Yes, with real servers on all three |
| [Any `fetch` app on Node, Bun or Deno](#any-fetch-app-on-node-bun-or-deno) | `@agenticslabs/lurensic` | `export default lurensic(app)` | The server's memory | Yes |
| [Cloudflare Workers](#cloudflare-workers) | `@agenticslabs/lurensic-hono` or `@agenticslabs/lurensic` | `app.use(lurensic())` or `export default lurensic(app)` | Each copy of the Worker. A KV store makes it shared | Yes, live with Workers KV as the store |
| [AWS Lambda](#aws-lambda) | `@agenticslabs/lurensic-hono` | `app.use(lurensic())` | Each copy of the function. A store makes it shared | Yes, live behind a function URL, an HTTP API, a REST API and an Application Load Balancer, with ElastiCache as the store |
| [AWS Lambda Web Functions](#aws-lambda-web-functions) | `@agenticslabs/lurensic-express`, `@agenticslabs/lurensic-hono` or `@agenticslabs/lurensic` | `app.use(lurensic())` or `lurensic(app)` | Each running copy. A store makes it shared | Yes, live with Express |
| [Vercel](#vercel) | `@agenticslabs/lurensic-hono`, `@agenticslabs/lurensic-express` or `@agenticslabs/lurensic` | `app.use(lurensic({ clientIp }))` or `export default lurensic(app, { clientIp })` | Each copy of the function. A store makes it shared | Yes, live with Hono and with Express |
| [Netlify](#netlify) | `@agenticslabs/lurensic-hono` or `@agenticslabs/lurensic` | `app.use(lurensic())` or `lurensic(app)` | Each copy of the function. Netlify Blobs makes it shared | Yes, live on Functions with Netlify Blobs and on Edge Functions |
| Next.js, static sites, Vercel Edge | [Not supported](#not-supported) | | | |

## Settings every path uses

| Variable | What it does |
|---|---|
| `LURENSIC_SECRET` | Required in production. A random value you generate once with `npx @agenticslabs/lurensic secret`. Every decoy is derived from it, so all copies of your app must share it. It is not an account or an API key. |
| `LURENSIC_SECRET_PREVIOUS` | The secret you used before your last rotation. Optional. Lurensic only uses it to recognise what that secret planted, such as honeytokens, canaries, sealed values, decoy routes and decoy fields. It never makes anything new with it. Remove it once you no longer expect the old bait back, for example after a month |
| `LURENSIC_MODE` | `observe` (the default) or `protect` |
| `LURENSIC_SITE` | Your site's public host name, such as `shop.example.com`, which decoys name. Optional. Lurensic otherwise keeps the host name three different machines used first. Set it when several copies of the app run, or when the app answers on more than one name, so fake files never show a name you would rather keep out of sight |
| `LURENSIC_PROXY` | What sits in front of the app, as a preset. `cloudflare` when Cloudflare connects to the app directly, `render` on Render, `lambda-web` on an AWS Lambda Web Function, or `none` when nothing does. Lurensic picks `render` and `lambda-web` by itself on those hosts. Other setups use the `clientAddress` option, see [Behind a proxy or CDN](behind-a-proxy.md) |
| `LURENSIC_DECOYS` | The optional decoys, as a list of `json`, `forms`, `spec` and `dump`, or `all`. Off by default. Run the doctor before turning them on |
| `LURENSIC_COMMENT` | Your own wording for the bait comment in protect mode, such as `TODO remove before launch, {route} still takes {name} from {file}`. The comment holds no key and points to the fake `.env`, which does. `{file}` becomes `.env` and `{name}` the key's name in it. One of them is required. `{route}` and `{param}` are optional. Leave out `<`, `>` and `--`, at most 300 characters. Words aimed at an AI agent, such as `assistant` or `ignore previous`, are refused. Optional. Without it Lurensic picks a built-in wording. The built-in wordings are public |
| `LURENSIC_BAIT` | Your app's own `.env` variable names for the fake `.env`, as the JSON that `npx @agenticslabs/lurensic bait init` writes to `lurensic.bait.json`. Names only, never values. Use it where the app reads no files, or pass the file as `decoys.bait`. `npx @agenticslabs/lurensic bait preview` prints the result. Optional. Without it Lurensic picks names from public lists |
| `LURENSIC_CONTAINMENT` | `on` (the shadow), `block` (a `403`), or unset for off |
| `LURENSIC_DISABLED` | `1` switches Lurensic off completely |

Without `LURENSIC_SECRET`, Lurensic uses a temporary secret during local development on Node, Bun and Deno. In production
(`NODE_ENV=production`) it switches itself off instead and lets every request through, because each copy of the app
would otherwise invent a different secret. It does the same on Cloudflare Workers, AWS Lambda and Vercel deployments,
which run many copies whatever `NODE_ENV` says.

## Express on a server

```bash
npm install @agenticslabs/lurensic-express
```

```js
import express from 'express';
import { lurensic } from '@agenticslabs/lurensic-express';

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: false }));
app.use(lurensic());            // after the body parsers, before your routes
```

Set `LURENSIC_SECRET`, then `LURENSIC_MODE=protect` and `LURENSIC_CONTAINMENT=on` when you are ready.

**The visitor's address.** Directly on the internet, nothing is needed. Behind nginx, a load balancer or Cloudflare, set
`clientAddress` as described in [Behind a proxy or CDN](behind-a-proxy.md). This matters, because containment acts on the
address. Behind an AWS Application Load Balancer, list the VPC's range, for example
`clientAddress: { trustedProxies: ['172.31.0.0/16'] }` in a default VPC. If a proxy is missing from the list, Lurensic
notices, keeps reporting attacks and contains no one until you add it.

**Containment memory.** Contained machines are kept in the server's memory. That covers a single long-running server. A
restart or a deploy clears it. To keep containment across restarts, or across several servers behind a load balancer,
add a [store](#the-store), such as the Redis client you already use.

The full walkthrough is in [Getting started](getting-started.md).

## Render

Use a Render **Web Service** running Node, with Express or Hono as above. A Render static site cannot run Lurensic,
because no server code runs there. Use `npm ci` as the build command. Render keeps a build cache. `npm install`
over it can keep an older Lurensic. The [startup line](troubleshooting.md#the-startup-line) in the logs shows which
build is running.

**The visitor's address.** Nothing is needed. Render sets `RENDER=true` on every service. Lurensic then uses its
Render setting by itself, with or without your own Cloudflare in front.

Render's own edge is Cloudflare. Every request then passes Render's load balancer on a private `10.x` address and
reaches your app over loopback, so without the Render setting every visitor would look like `::1` and one attacker could
get everyone contained. With it, Lurensic takes the address Cloudflare saw. A visitor who sends their own
`X-Forwarded-For` cannot change it. Render's Cloudflare edge refuses a request that sends its own `CF-Connecting-IP`
with error 1000. That holds for requests to the `onrender.com` address too,
because Render's Cloudflare edge handles those as well. Express and Hono both get it.

To turn the automatic setting off, set `LURENSIC_PROXY=none` or pass your own `clientAddress`. Check it after deploying
with `npx @agenticslabs/lurensic doctor --url https://your-service.example --events <your event log>`, which should report
your own public address.

**Containment memory.** Render's free tier sleeps after 15 minutes without traffic. Waking up starts with empty
memory. A deploy does the same. To keep containment through that, add a [store](#the-store). Render's free Key Value
instance keeps data in memory only and can restart at any time, so it is fine for trying things out. For data that
lasts, use a paid Key Value instance or Upstash's free tier.

```js
// Render Key Value, through its internal connection string
import { Redis } from 'ioredis';
app.use(lurensic({ containment: true, store: new Redis(process.env.REDIS_URL) }));
```

```js
// Upstash, which reads UPSTASH_REDIS_REST_URL and UPSTASH_REDIS_REST_TOKEN
import { Redis } from '@upstash/redis';
app.use(lurensic({ containment: true, store: Redis.fromEnv() }));
```

We checked both live. A restarted service blocked a contained machine on its first request, from the store alone.
With Upstash, a restarted service also linked a used key to a machine that fetched it before the restart.

## Hono on Node, Bun or Deno

```bash
npm install hono @agenticslabs/lurensic-hono
```

```js
import { Hono } from 'hono';
import { lurensic } from '@agenticslabs/lurensic-hono';

const app = new Hono();
app.use(lurensic());            // before your routes

app.get('/api/orders', (c) => {
  const k = c.get('lurensic');  // seal and verify helpers plus what Lurensic knows about this visitor
  return c.json({ orders: [k?.seal(1043) ?? '1043'] });
});
```

Then serve it the way your runtime expects.

```js
// Node
import { serve } from '@hono/node-server';
serve({ fetch: app.fetch, port: 3000 });

// Bun
export default app;

// Deno
Deno.serve(app.fetch);
```

**The visitor's address** comes from the runtime itself. On Node it is the connection's address from
`@hono/node-server`. On Bun it is `server.requestIP()`. On Deno it is the connection's `remoteAddr`. Behind a proxy,
set `clientAddress` as for Express.

**Containment memory** works as for Express.

## Any `fetch` app on Node, Bun or Deno

Apps without a framework, or with another framework that exposes a `fetch(request)` handler, use the runtime package
directly.

```bash
npm install @agenticslabs/lurensic
```

```js
import { lurensic, lurensicContext } from '@agenticslabs/lurensic';

async function handler(request) {
  const k = lurensicContext(request); // seal and verify helpers
  return new Response('Hello');
}

export default lurensic(handler);     // Bun and `deno serve` both accept this
```

On Node, serve it with `@hono/node-server`. Lurensic reads the visitor's address from the connection it passes.

```bash
npm install @agenticslabs/lurensic @hono/node-server
```

```js
import { serve } from '@hono/node-server';
import { lurensic } from '@agenticslabs/lurensic';

const app = lurensic(handler);
serve({ fetch: app.fetch, port: 3000 });
```

`lurensic()` also accepts an object with a `fetch` method, such as a Hono app or any web-standard router.

## Cloudflare Workers

```bash
npm install hono @agenticslabs/lurensic-hono
```

```js
// worker.js
import { Hono } from 'hono';
import { lurensic } from '@agenticslabs/lurensic-hono';

const app = new Hono();
app.use(lurensic());
app.get('/', (c) => c.html('<!doctype html><html><body>Shop</body></html>'));

export default app;
```

Without Hono, wrap the Worker itself with `export default lurensic({ fetch(request, env, ctx) { ... } })` from
`@agenticslabs/lurensic`.

```toml
# wrangler.toml
[vars]
LURENSIC_MODE = "protect"
LURENSIC_DECOYS = "spec"
```

```bash
npx wrangler secret put LURENSIC_SECRET
```

Lurensic reads its settings from the Worker's bindings, so nothing else is needed. The package has a separate entry for
Workers, which Wrangler picks by itself. It adds about 215 KB compressed to the Worker. A Hono Worker grew from 16 KB
to 232 KB, well within the 3 MB a free plan allows.

**The visitor's address** is `CF-Connecting-IP`. Cloudflare sets it itself. A request that arrives with its own
`CF-Connecting-IP` is refused at Cloudflare's edge with error 1000 and never reaches the Worker. No setting is
needed.

**Containment memory.** Cloudflare runs many copies of a Worker. Each copy has its own memory. Requests from one
attacker often reach the same copy. Lurensic contains it again on any copy where it touches a decoy, but a contained
attacker can still reach a fresh copy that does not know it. A KV store closes that gap.

```bash
npx wrangler kv namespace create LURENSIC_STORE
```

```toml
# wrangler.toml, with the id the command printed
[[kv_namespaces]]
binding = "LURENSIC_STORE"
id = "<namespace id>"
```

A binding named `LURENSIC_STORE` is used without any code. To use a binding with another name, pass
`lurensic({ store: (env) => env.MY_KV })`.

**Limits on Workers.** Workers have no file system, so `fileDestination` and `blocklistFile` are not available. Use
`webhookDestination`, `callbackDestination`, `webhookEnforcer` or `callbackEnforcer` instead. Events go to the console, which ends up
in the Worker's logs as JSON objects. Most requests in our checks used 1 to 4 ms of CPU. The first request in a new
isolate used 18 to 26 ms, because the engine starts then. That is above the free plan's 10 ms limit, and those requests
still completed in our checks. Cloudflare does not let a Worker create the engine earlier, while it loads.
Static assets that Cloudflare serves without running the Worker never reach Lurensic, which is fine, because they are
the same for everyone.

## AWS Lambda

Use Hono with its AWS Lambda adapter, as Hono's own guide does.

```bash
npm install hono @hono/aws-lambda @agenticslabs/lurensic-hono
```

```js
import { Hono } from 'hono';
import { handle } from '@hono/aws-lambda';
import { lurensic } from '@agenticslabs/lurensic-hono';

const app = new Hono();
app.use(lurensic());
app.get('/', (c) => c.text('Hello'));

export const handler = handle(app);
```

The adapter that still ships inside Hono, `handle` from `hono/aws-lambda`, works the same way.

**The visitor's address.** Nothing is needed. Lurensic reads the source address AWS puts in the request context. That
works behind a function URL, an API Gateway HTTP API or REST API and an Application Load Balancer. Behind a load
balancer Lurensic takes the address the load balancer added to `X-Forwarded-For` and ignores any a client sent. That
relies on the load balancer's default setting, which appends to the header.

**Events.** Lambda freezes a function as soon as it returns. Lurensic therefore delivers a request's events before it
returns the response. A request that raises no event waits for nothing. One that does waits for your destinations, for
at most 3 seconds. Console output takes almost no time. A webhook adds the time its receiver takes to answer. When a
delivery takes longer, that copy stops waiting until it finishes, so a stuck destination never slows later requests.

**Cold starts.** Lurensic creates its engine while Lambda loads the function, so it reads its settings then. Lambda
gives that phase more CPU than it gives requests. At 128 MB a cold copy's first request took about 0.3 seconds longer
with Lurensic than without it. Warm requests showed no measurable difference.

**Containment memory.** Each copy of the function has its own memory. Add a [store](#the-store) so every copy blocks a
contained machine. Upstash works from any function that can reach the internet. ElastiCache needs the function in
the same VPC. ElastiCache
Serverless runs in cluster mode with TLS, so pass an ioredis `Cluster`.

```js
import { Cluster } from 'ioredis';

const redis = new Cluster([{ host: process.env.REDIS_HOST, port: 6379 }], {
  dnsLookup: (address, callback) => callback(null, address),
  redisOptions: { tls: {} },
});
app.use(lurensic({ containment: true, store: redis }));
```

A function in a VPC reaches the internet only through a NAT gateway, so a webhook destination needs one there.

**In front of the function.** CloudFront and other CDNs are not covered yet. See
[A CDN Lurensic does not know](behind-a-proxy.md#a-cdn-lurensic-does-not-know).

## AWS Lambda Web Functions

A Web Function runs a Node.js server as it is. Any of the three adapters works. The server listens on the address
Lambda gives it. Express is shown here.

```bash
npm install express @agenticslabs/lurensic-express
```

```js
import express from 'express';
import { lurensic } from '@agenticslabs/lurensic-express';

const app = express();
app.use(lurensic());
app.get('/', (req, res) => res.send('Hello'));

const [host, port] = (process.env.AWS_LAMBDA_HTTP_ENDPOINT || 'localhost:3000').split(':');
app.listen(Number(port), host);
```

With Hono or a plain `fetch` app, serve it with `@hono/node-server` on the same address, as
`serve({ fetch: app.fetch, port: Number(port), hostname: host })`.

**The visitor's address.** Nothing is needed. Lambda connects to the server from a link-local address and adds the
visitor's address to `X-Forwarded-For`. Lurensic sees `AWS_LAMBDA_HTTP_ENDPOINT` and uses its `lambda-web` setting by
itself. That setting takes the address Lambda added and ignores any a client sent. The
[startup line](troubleshooting.md#the-startup-line) says when it is in use.

**Events** are delivered after the response, as on any server. In our checks they arrived within a second with no
further requests, so Lurensic does not hold responses on a Web Function.

**Containment memory** works as for [AWS Lambda](#aws-lambda). Each running copy has its own memory. A store shares
it.

We checked this with Express on the function's own endpoint.

## Vercel

Use Hono, Express or a plain `fetch` handler on Vercel's Node.js runtime, the default for functions. The Edge runtime
is not supported. Vercel finds a Hono app in a file such as `src/index.js` that imports `hono` and exports the app.

```bash
npm install hono @agenticslabs/lurensic-hono
```

```js
import { Hono } from 'hono';
import { lurensic } from '@agenticslabs/lurensic-hono';

const app = new Hono();
app.use(lurensic({ clientIp: (request) => request.headers.get('x-forwarded-for')?.split(',')[0].trim() }));
app.get('/', (c) => c.text('Hello'));

export default app;
```

With Express, pass `clientIp: (req) => String(req.headers['x-forwarded-for'] ?? '').split(',')[0].trim()` to
`lurensic()` from `@agenticslabs/lurensic-express`. Export the Express app the same way.

A plain `fetch` handler goes in `api/index.mjs`, which Vercel serves as it is. A rewrite in `vercel.json` sends every
path to it, so Lurensic sees every request.

```js
// api/index.mjs
import { lurensic } from '@agenticslabs/lurensic';

async function handler(request) {
  return new Response('Hello');
}

export default lurensic(handler, {
  clientIp: (request) => request.headers.get('x-forwarded-for')?.split(',')[0].trim(),
});
```

```json
{ "rewrites": [{ "source": "/(.*)", "destination": "/api" }] }
```

**The visitor's address.** Vercel's runtime does not report it, so `clientIp` reads it from `X-Forwarded-For`. Vercel
replaces that header on every request, so a client cannot fake it. Read the header this way only on Vercel. A host
that passes the header on unchanged would let a client choose its own address.

**Without an address.** If Lurensic cannot find the visitor's address, it lets every request through untouched and logs
one warning that names `clientIp`. It never guesses, because a wrong guess would treat every visitor as one machine.

**Events.** Lurensic hands the work after each response to Vercel's `waitUntil`, so events arrive even when the
function goes idle.

**Containment memory.** Add Upstash Redis from Vercel's marketplace as the [store](#the-store).

## Netlify

Use Hono or a plain `fetch` handler on Netlify Functions or on Netlify Edge Functions.

```bash
npm install hono @agenticslabs/lurensic-hono
```

```js
// netlify/functions/app.mjs
import { Hono } from 'hono';
import { lurensic } from '@agenticslabs/lurensic-hono';

const app = new Hono();
app.use(lurensic());
app.get('/', (c) => c.text('Hello'));

export default (request, context) => app.fetch(request, context);
export const config = { path: '/*' };
```

Edge Functions run on Deno. Use Hono's Netlify adapter from npm.

```bash
npm install hono @hono/netlify @agenticslabs/lurensic-hono
```

```js
// netlify/edge-functions/app.js
import { Hono } from 'hono';
import { handle } from '@hono/netlify';
import { lurensic } from '@agenticslabs/lurensic-hono';

const app = new Hono();
app.use(lurensic());
app.get('/', (c) => c.text('Hello'));

export default handle(app);
export const config = { path: '/*' };
```

Keep shared modules outside `netlify/edge-functions`, because Netlify treats every file there as a function.

A plain `fetch` handler needs only `@agenticslabs/lurensic`, in either folder.

```js
// netlify/functions/app.mjs or netlify/edge-functions/app.js
import { lurensic } from '@agenticslabs/lurensic';

async function handler(request) {
  return new Response('Hello');
}

const app = lurensic(handler);

export default (request, context) => app.fetch(request, context);
export const config = { path: '/*' };
```

**The visitor's address.** Nothing is needed. Netlify passes the visitor's address in the context next to each request.
Lurensic reads it there. A client cannot change it.

**Events.** Lurensic hands the work after each response to the context's `waitUntil`, so events arrive even when the
function goes idle.

**Containment memory.** When you turn containment on, add Netlify Blobs as the [store](#the-store). It needs no
setup. We checked it on Netlify Functions.

```bash
npm install @netlify/blobs
```

```js
import { getStore } from '@netlify/blobs';

app.use(lurensic({ containment: true, store: getStore('lurensic') }));
```

## The store

A store is optional. It keeps contained machines in a key-value store your platform already provides, so containment
survives restarts and holds across every copy of your app.

| You need a store when | You do not need one when |
|---|---|
| The app runs on Workers, Lambda, Vercel or Netlify | The app is one long-running server |
| Several servers sit behind a load balancer | Losing containment on a restart is acceptable |
| The host sleeps or restarts often, as Render's free tier does | |

**Passing a store.** Pass the store object you already have. Lurensic recognises it by its methods and contains no code
for any particular platform.

| Platform | Pass | Setup |
|---|---|---|
| Cloudflare Workers | Nothing, with a binding named `LURENSIC_STORE`. Otherwise `store: (env) => env.MY_KV` | One KV namespace |
| Deno | `store: await Deno.openKv()` | None where Deno KV is available |
| Netlify | `store: getStore('lurensic')` from `@netlify/blobs` | None |
| Vercel, Lambda, Render or any server | `store: redis`, your client from ioredis, node-redis or `@upstash/redis`. For ElastiCache Serverless, an ioredis `Cluster` as shown in [AWS Lambda](#aws-lambda) | A Redis, Valkey or Upstash database |
| Anything else | An object with `get(key)`, `put(key, value, { expirationTtl })` and `delete(key)` | Your own |

```js
import { Redis } from '@upstash/redis';
app.use(lurensic({ containment: true, store: Redis.fromEnv() }));
```

**What it stores.** One entry per contained machine. The key is a keyed hash of the machine's address, so the store's
keys reveal nothing. The value holds the address to block, the rule that caught it and when the containment started
and ends. The store also holds who fetched each planted file, so a key used on one copy names the machine that fetched
it on another. Each of those records holds the machine's address and when it fetched the file, for six hours. Keep the
store private to your app, because the values hold attackers' addresses.

**How it behaves.**

- **Memory first.** A machine a copy already knows costs nothing extra.
- **One read per new visitor.** Each copy reads the store the first time it sees a machine. After that it reads it at
  most once a minute for that machine. A read waits at most 300 ms. A new copy's first three reads may wait up to 1.5
  seconds, because they also open the connection. A lookup that failed is tried again after five seconds.
- **A minute to spread.** A machine contained by one copy can reach the app through another copy for up to a minute.
- **One write per containment.** The write happens after the response, off the request path.
- **Fetches of planted files.** A copy writes a fetch of `.env`, `.git/config`, `.aws/credentials`, `.npmrc` or the database dump after the
  response, at most 30 a minute and 500 a day. It reads them back only for a request that carries a planted value. Workers KV, Deno
  KV, Netlify Blobs and Redis support this. A store with only `get`, `put` and `delete` shares containment only.
- **Fail-open.** If the store is slow or down, Lurensic carries on with memory alone and never blocks the request.
  Failures are counted in `lurensic.stats().storeErrors`.
- **No repeated alerts.** A copy that loads a containment from the store does not report it again.
- **Release.** `lurensic.release(address)` removes the machine from the store too. Copies that already loaded it keep it
  until it expires.
- **Some stores lag.** On Workers KV a write can take up to 60 seconds or more to reach every region. Upstash global
  databases copy writes to their read regions later too. The copy that caught the attacker contains it at once. The
  other copies catch up.

**Cost.** For most apps a store costs nothing. Free allowances at the time of writing (November 2026), so check the
providers' pages for current figures.

| Store | Free allowance | Enough? |
|---|---|---|
| Cloudflare Workers KV | 100,000 reads and 1,000 writes a day | For most sites. Reads match the Workers free plan's 100,000 requests a day. Lurensic writes once per containment and once per new machine that fetches a fake secret file. A site that many scanners probe can use up the writes. Writes then fail until the next day. Lurensic counts them in `storeErrors`. Containment keeps working in each copy's memory |
| Upstash Redis | 500,000 commands a month, about 16,000 a day | For small and medium sites. A recorded fetch costs three commands. A busy site can outgrow it, at $0.20 per 100,000 commands after that |
| Netlify Blobs, Deno KV | Included with the platform, within its limits | Yes |
| Render Key Value | One free instance, in memory only | For testing. It loses its data when it restarts |

A site with many first-time visitors costs about one read per visitor per copy. Returning visitors cost almost nothing.

## Not supported

- **Next.js.** Next.js middleware cannot see or change responses. Lurensic's strongest tripwires, the decoy JSON field and
  the hidden form field, work by changing responses. The shadow needs copies of them. Lurensic on Next.js would lose
  exactly the parts that catch careful agents, so it is not offered.
- **Static sites.** A static site has no server, so there is no application for an attacker to probe beyond the files
  themselves. Protecting those is a CDN's job.
- **Vercel Edge and similar edge runtimes.** They only run WebAssembly prepared at build time, in a way Lurensic supports
  on Cloudflare Workers only. Use Vercel's Node.js runtime instead.
- **Express on Netlify, AWS Lambda and Cloudflare Workers.** These platforms freeze a function once it answers. Only the
  Hono and `fetch` adapters hand Lurensic's remaining work to the platform first. Express runs on Vercel and on Lambda
  Web Functions.
- **A plain `fetch` handler on AWS Lambda.** Lambda passes an event rather than a request. Use Hono and its Lambda
  adapter there.

## Checking your setup

```bash
npx @agenticslabs/lurensic doctor --url https://your-site.example
```

Run it with the app's own `LURENSIC_SECRET`, which signs its probes so they never count against your machine. The
doctor sends harmless probes and reports what works, with a fix for anything that does not. Also watch the app's log
for lines that start with `[lurensic]`. Lurensic explains every problem it finds there, such as a missing secret, an
unusable store or an unknown visitor address. Use `--json` for scripts and AI agents.

To try containment, switch on protect mode and containment, then touch a decoy from a network you can afford to have
cut off, such as your phone's hotspot. Your own connection stays unaffected.
