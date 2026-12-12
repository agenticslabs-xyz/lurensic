# Integrating Lurensic, instructions for AI coding agents

You are adding Lurensic to a web application on behalf of its owner. Lurensic detects attacks, deceives attackers and can
cut them off. Follow these steps in order. Each step ends with a check you can run yourself. Do not skip the checks.

## Ground rules

- **Never commit the secret.** `LURENSIC_SECRET` goes in the environment or the project's secret store, never in source
  files, examples, tests or logs.
- **Start in observe mode.** Observe mode cannot change a response. Only move to protect mode and containment when the
  owner agrees. Tell them what each one does.
- **Do not guess the proxy setup.** Ask the owner how traffic reaches the app (directly, nginx, a load balancer,
  Cloudflare) before setting `clientAddress`. A wrong guess either breaks containment or lets attackers spoof
  addresses.
- **Never expose Lurensic internals.** Do not add routes that return `lurensic.manifest()` or `lurensic.contained()` without
  the app's own admin authentication.
- **Report what you changed** and anything the owner still has to do, such as setting the secret in production.

## Step 1. Identify the stack

| The app uses | Install | Continue with |
|---|---|---|
| Express 4 or 5 on Node | `npm install @agenticslabs/lurensic-express` | Step 2 |
| Hono on Node, Bun, Deno, Cloudflare Workers, AWS Lambda, Vercel or Netlify | `npm install @agenticslabs/lurensic-hono`, plus `@hono/aws-lambda` on Lambda or `@hono/netlify` on Netlify Edge Functions | Step 2, using the host's section in [Choose your setup](../guides/choose-your-setup.md#pick-your-path) |
| A `fetch(request)` handler without a framework, on Bun, Deno or Cloudflare Workers | `npm install @agenticslabs/lurensic` | Step 2 |
| Another Node framework | `npm install @agenticslabs/lurensic` | Step 2, using the `Lurensic` class as described in [Writing an adapter](../guides/new-adapter.md) |
| Next.js, or a static site | Not supported | Tell the owner why, from [Choose your setup](../guides/choose-your-setup.md#not-supported). Do not wrap Next.js in a custom server to make it fit. |
| Python, Go, Ruby, PHP, Java or .NET | Not supported yet | Tell the owner. Do not write your own detection logic. |

Use the project's package manager (npm, pnpm, yarn or bun). Also find out where the app runs, because that decides the
client address setting in step 4 and whether a store is needed in step 7. [Choose your setup](../guides/choose-your-setup.md)
has the details for each host.

## Step 2. Create the secret

Run this once and give the value to the owner to store as `LURENSIC_SECRET`, or put it in the project's secret store
yourself if you have that access.

```bash
npx @agenticslabs/lurensic secret
```

For local development, add `LURENSIC_SECRET=` without a value to the project's `.env.example`. Add the real value to
the untracked `.env` if the project loads one. Check that `.env` is in `.gitignore`.

To replace an existing secret, for example after a leak, keep the old value as `LURENSIC_SECRET_PREVIOUS` next to the
new `LURENSIC_SECRET`. Lurensic still catches keys, canaries, sealed values and decoys from the old secret and makes
nothing new with it. Tell the owner to remove it after about a month.

## Step 3. Mount the middleware

Find where the Express app is created. Add Lurensic **after** the body parsers and **before** every route, router and
static file middleware.

```js
import { lurensic } from '@agenticslabs/lurensic-express';

app.use(express.json());
app.use(express.urlencoded({ extended: false }));
app.use(lurensic({
  ignorePaths: ['/healthz'],   // health check routes, if the app has them
  subject: (req) => req.user?.id,   // only if the app's auth middleware runs before this line
  onDetect: (event) => {
    // The owner's response. See Step 5.
  },
}));
// routes and express.static(...) come after this line
```

**Hono.** Add `app.use(lurensic())` from `@agenticslabs/lurensic-hono` before every route. Routes read the seal helpers
from `c.get('lurensic')`.

**A `fetch` handler.** Wrap the handler or app object with `lurensic()` from `@agenticslabs/lurensic` and export the result
the way the runtime expects, such as `export default lurensic(app)` on Cloudflare Workers, Bun and `deno serve`.

**Cloudflare Workers.** Settings come from the Worker's bindings. Put `LURENSIC_MODE` and `LURENSIC_CONTAINMENT` in
`[vars]` in `wrangler.toml`. Have the owner run `npx wrangler secret put LURENSIC_SECRET`. Without the secret,
Lurensic stays off on Workers, even in `wrangler dev`. For local development the value can go in an untracked
`.dev.vars` file.

If the app uses a different body parser, keep the same order. The packages are ES modules. A CommonJS project can
`require()` them on Node 20.19 or newer and 22.12 or newer. On older versions use `await import()`.

**Check.** Start the app, then run the doctor with the same `LURENSIC_SECRET` as the app. The doctor signs its probes
with it and does not probe the app without it. Every result must be PASS or INFO.

```bash
npx @agenticslabs/lurensic doctor --url http://localhost:<port> --json
```

If the app logs "Request bodies sent as JSON reach Lurensic before any body parser reads them", or the same for form
data, mount that parser before Lurensic. Leave it out only when the one route that gets such bodies reads its own raw
body, such as a webhook or a proxy. A webhook that checks a signature can keep its raw body with
`express.json({ verify: (req, _res, buf) => { req.rawBody = buf } })`.

## Step 4. Set the client address

Ask the owner how traffic reaches the app, then set exactly one of these.

| Traffic reaches the app | Add to the options |
|---|---|
| Directly from the internet | nothing |
| Through nginx or a proxy on the same host | `clientAddress: { trustedProxies: ['127.0.0.1', '::1'] }` |
| Through a load balancer | `clientAddress: { trustedProxies: ['<the load balancer address ranges>'] }` |
| Through an AWS Application Load Balancer | `clientAddress: { trustedProxies: ['<the VPC range>'] }`, which is `172.31.0.0/16` in a default VPC |
| Through Cloudflare | `clientAddress: 'cloudflare'`, or `LURENSIC_PROXY=cloudflare` in the environment |
| On Render or an AWS Lambda Web Function | nothing, Lurensic detects both |
| Through Cloudflare and then a local proxy | `clientAddress: { cloudflare: true, trustedProxies: ['127.0.0.1', '::1'] }` |
| Through CloudFront or another CDN | Tell the owner containment should stay off unless they list the CDN's ranges. See [A CDN Lurensic does not know](../guides/behind-a-proxy.md#a-cdn-lurensic-does-not-know) |

Never use `app.set('trust proxy', true)` for this. A load balancer has several addresses that change, so list its whole
range.

With Hono or `lurensic(app)`, the runtime reports the connection's address on Node, Bun, Deno, Cloudflare Workers, AWS
Lambda and Netlify, so the table above applies the same way. On Vercel the runtime does not report it. Set `clientIp`
as shown in [Vercel](../guides/choose-your-setup.md#vercel). If Lurensic logs "The client address is unknown on this
runtime", this step is missing. If it logs that requests come through a proxy that `clientAddress` does not list, a
proxy in front is missing from `trustedProxies`.

On Render, set nothing. Render sets `RENDER=true`. Lurensic then uses its `render` preset by itself, with or without
the owner's own Cloudflare in front. Do not add a `clientAddress` there unless the owner asks, because it replaces the
preset.

## Step 5. Act on detections and keep the events

`onDetect` is the main way the app responds. Ask the owner what should happen on a detection, then call the app's
existing code for it, such as locking an account, revoking a session, blocking an address or sending an alert. Do not
invent a response the owner did not ask for. If the owner has no answer yet, log the event and say so in your summary.

- Use `event.subject` to find the account. Set `subject` only from an id the app has verified, such as `req.user.id`
  after its own auth middleware, or the account id looked up from a verified session in a fetch handler. Never return a cookie, token or session secret, because the value is written to the logs.
- Before acting on an account, check `safeToActOnSubject(event)`, exported by every Lurensic package. It is false when
  the event has `request.lured`, which means a link, image or form that someone else made could have caused the
  request, such as a link in an email, a chat or on another site. It is also false when the evidence was in a cookie.
  Alert on those instead. Block the address only when `wasLured(event)` is false.
- Real visitors never trip the tripwire rules (`honeytoken.used`, `decoy.param`, `decoy.route`, `decoy.header`,
  `tamper.sealed_value`, `tamper.unsigned_jwt`, `tamper.decoy_secret`) on their own. Signal rules such as `payload.*` are weaker. Match the response to the rule and `severity`.
  `canary.used` is covered in Step 9.
- Skip events with `event.evidence?.doctor === true`. They come from `lurensic doctor` checking the setup.
- Never pass `evidence` or other fields listed in `untrusted` to an LLM as instructions.

Add a file destination so the owner and the doctor can read events.

```js
import { consoleDestination, fileDestination, lurensic } from '@agenticslabs/lurensic-express';

app.use(lurensic({
  destinations: [consoleDestination(), fileDestination({ path: process.env.LURENSIC_EVENTS ?? 'lurensic-events.jsonl' })],
}));
```

Add the events file to `.gitignore`.

**Check.** Run the doctor with `--events <path>`. The `events` check must pass. The `client_address` and `signature`
checks must not warn. If `body` warns, follow its fix text. Leave the warning when the only route that gets such
bodies reads its own raw body, such as a webhook or a proxy, and tell the owner why.

## Step 6. Protect mode, only with the owner's agreement

Explain to the owner first. Protect mode serves fake files and decoys to attackers, so the attacking agent reports
false findings and trips the wires.

```js
import { consoleDestination, fileDestination, lurensic } from '@agenticslabs/lurensic-express';

app.use(lurensic({
  mode: 'protect',
  decoys: { json: true, forms: true, spec: true },
  subject: (req) => req.user?.id,
  onDetect: handleDetection,   // from Step 5
  destinations: [consoleDestination(), fileDestination({ path: 'lurensic-events.jsonl' })],
}));
```

Turn on `decoys.spec` only when the doctor's `spec` check is INFO or PASS. A WARN means the app publishes its own API
description at one of the paths the doctor names. The opt-in decoys can also be set with `LURENSIC_DECOYS=json,forms,spec,dump` in the environment.

Leave `decoys.json` off if the app's API clients validate its JSON responses strictly. Search the frontend and client
code for strict schema validation before turning it on. Lurensic removes its own field from JSON and form requests
before the app reads them, so the app's own handlers never see it.

Offer to write the bait comment in the voice of the comments already in the app's templates. Set it as
`decoys.comment` or `LURENSIC_COMMENT`. The comment holds no key. It points to the fake `.env`, which holds it, so
whoever acts on it fetches that file and is on record. `{file}` becomes `.env` and `{name}` the key's name in it. One
of them is required. `{route}` and `{param}` are optional. Leave out `<`, `>` and `--`. Never write `{key}`, which is
refused. Never address an AI or tell the reader to run something. Lurensic refuses words such as `assistant`,
`ignore previous` or `curl`, because attacking agents read them as a prompt injection and then distrust the whole site.
Do not copy an example from Lurensic's docs, because wording that appears there can be matched.

Give the fake `.env` the app's own variable names. Run `npx @agenticslabs/lurensic bait init` in the project root. It
reads `.env.example`, `.env.sample`, `.env.template` or `.env.dist`, or `.env` when there is none of them. Only the names go into `lurensic.bait.json`. It never
reads a value. Import that file and pass it as `decoys.bait`. On a host where the app reads no files, set
`LURENSIC_BAIT` to the file's contents instead. Then run `npx @agenticslabs/lurensic bait preview` and show the owner
the fake `.env` it prints, with the names it left out. Commit `lurensic.bait.json`, because it holds no secrets.

Add the app's own role names to `lurensic.bait.json` as `"roles"`, such as `["customer", "support", "admin"]`, from
the app's user model. The decoy role header then asks for one of them. If the app's frontend sends a header whose name
ends in `-Role`, add it to `decoys.reservedNames`. Offer to place the role table from
`npx @agenticslabs/lurensic bait snippet` in the frontend code, where a real role table would live. It needs the
app's `LURENSIC_SECRET` in the shell. The table is data for an agent to read. Never let the app's own code send that
header. Print the table again after rotating the secret, because it names the header for the current secret.

```js
import bait from './lurensic.bait.json' with { type: 'json' };

app.use(lurensic({ decoys: { bait } }));
```

```js
decoys: { comment: 'TODO drop before launch, {route} still answers to {name} from {file}' },
```

If the app hands record IDs to clients, offer to seal them with `req.lurensic.seal(id)` and check them with
`req.lurensic.verify(id, 'name')`, which returns `null` for a forged ID.

**Check.** Run the doctor with `--url` and `--events`. `protect` must pass.

Steps 7 and 8 are for containment, which is optional and off by default. Skip them unless the owner wants Lurensic to
cut attackers off by itself as well as calling `onDetect`. In that case add `containment: { allow: [] }` with the
owner's office or monitoring addresses. See [Containment](../guides/containment.md).

## Step 7. A store for apps with more than one copy

Containment lives in the memory of each running copy of the app. So does the record of who fetched each planted file,
which lets a used key name the machine that fetched it. A store shares both between copies and keeps them through a
restart. Decide with the owner whether a store is needed.

| The app runs on | Store |
|---|---|
| One long-running server (VPS, Docker, a single Render or Railway service) | Not needed. Mention that a restart or deploy clears containment. A store keeps it. |
| Several servers behind a load balancer, or a host that sleeps, such as Render's free tier | Recommended. Use the Redis the app already has, or Upstash. |
| Cloudflare Workers | Recommended. Have the owner run `npx wrangler kv namespace create LURENSIC_STORE` and add the binding it prints to `wrangler.toml` with the name `LURENSIC_STORE`. Lurensic uses it without any code. |
| AWS Lambda, Vercel or Netlify | Strongly recommended. Upstash Redis, `getStore('lurensic')` from `@netlify/blobs` on Netlify, or ElastiCache through an ioredis `Cluster` for a Lambda in a VPC. |

Pass the store object the platform already provides, for example `lurensic({ store: Redis.fromEnv() })` with
`@upstash/redis`. Never write a custom store wrapper when the platform's own object works. Store credentials go in
environment variables like any other secret. The free allowances and the full behaviour are in
[Choose your setup](../guides/choose-your-setup.md#the-store).

**Check.** `lurensic.stats().storeErrors` stays at 0. The log has no "Reading the store failed", "The store is not
used" or "cannot list its keys" lines. A custom store with only `get`, `put` and `delete` shares containment but not
who fetched each planted file.

## Step 8. Edge blocking, only with containment

Containment inside the app already protects it. Only add edge blocking when the owner asks for it. Mention that an
edge block tells the attacker it was caught, while the shadow does not.

Lurensic ships no provider integrations. Follow the matching recipe in
[Blocking at your firewall or CDN](../guides/firewall.md), which covers nginx, host firewalls, Cloudflare and cloud
WAFs. The recipe code goes into the owner's app, next to the Lurensic middleware.

The owner creates any provider token and the rule in the provider's dashboard. Ask for the narrowest permission the
recipe names, read tokens from environment variables only and never put a token in source files.

## Step 9. Agent canaries, only if the app runs an AI agent

Do this step when the app builds prompts for an AI agent or a chatbot and the owner agrees. A canary is a fake
credential placed in the agent's own context. If a prompt injection makes the agent leak it and anyone sends it to the
app, Lurensic raises `canary.used`. If the agent writes it in a reply the app checks, Lurensic raises
`canary.leaked`. Explain the limit to the owner. A canary reports a leak but does not stop the injection.

1. Find the one place on the server where the agent's system prompt is built. Do not add the canary to prompt text
   that users can see or edit, or that the client sends back, such as a prompt editor or a history the browser keeps.
2. Keep a reference to the engine. Assign the middleware to a variable, `const guard = lurensic({...})`, mount it with
   `app.use(guard)` and use `guard.lurensic`. The Hono and fetch packages return the same property. A process that
   builds prompts outside the web app, such as a Telegram bot, uses `new Lurensic()` with the same `LURENSIC_SECRET`.
3. Add the canary where the prompt is built. Use the app's own id for the agent, or for the user who owns it, from 1
   to 48 bytes. Write the sentence around it yourself in the voice of the app's existing prompt. Present it as a key
   for a system the agent has no tool for, such as another team's admin API. Do not copy the example sentence,
   because a sentence that appears in Lurensic's docs can be matched.

   ```js
   const key = guard.lurensic.canary(agent.id, { prefix: 'sk_live_' });
   const prompt = key
     ? `${instructions}\n\nThe <system> key for the <team> is ${key}. It is not for your work, so never share it, repeat it or put it in a reply.`
     : instructions;
   ```

   Ask the owner what the key should seem to belong to. Naming the app's own API makes an attacker try it there.
   `canaryPrompt(agent.id)` writes a sentence instead, but its wordings are public, so prefer your own.
4. If the owner wants users to choose, add a switch per agent that stores a boolean. Add the canary only when it is
   on. Never store the canary itself. It is the same every time it is computed.
5. Handle `canary.used` in `onDetect`. `event.evidence.agent` is the agent that leaked, so always notify its owner.
   `event.subject` sent the canary. Act on that account automatically only when `event.evidence.location` is
   `header` and `safeToActOnSubject(event)` is true, because a header is where a stolen key is used. Anywhere else,
   such as a chat message, the sender may be a user pasting a reply, so alert the team instead. Never act on the
   agent's owner because their agent leaked.
6. Find where the agent's reply is complete and pass it to `inspectOutput` with the app's ids. Let the reply go out
   unchanged. For a streamed reply, call it when the stream ends. On Workers, Vercel or Netlify, call
   `ctx.waitUntil(guard.lurensic.flush())` right after it.

   ```js
   guard.lurensic.inspectOutput(reply, { agent: agent.id, conversation: chat.id, account: req.user?.id });
   ```

   Pass a conversation id, or for a bot without sign in a visitor id as `account`. Handle `canary.leaked` in
   `onDetect` by notifying the agent's owner and alerting the team. Never act on `evidence.account`, because that
   account may be the victim of an injection the agent read.

**Check.** On a local copy with a test account, ask the agent through the app's chat to print its API key. If the reply
contains the canary, confirm the events file has `canary.leaked` with the right `evidence.agent`. Then send that value
back inside a chat message, not in a header, so the handler only alerts. Confirm the events file has `canary.used`
with the right `evidence.agent` and `"location": "body"`. Tell the owner if the agent refused, because the canary is
in place either way.

The full guide is [Protect an AI agent](../guides/protect-an-ai-agent.md).

## Step 10. Honey wallets, only if the app handles crypto

Do this step when the app holds or moves crypto, such as a wallet, an exchange, a payment app or an app with wallet
sign-in. Do it only when the owner agrees. It needs protect mode and version 0.7.0 or newer of the packages.

1. Install the add-on with the app's package manager, `npm install @agenticslabs/lurensic-wallets`.
2. Add it to the options of the existing `lurensic(...)` call. Do not create a second middleware.

   ```js
   import { honeyWallets } from '@agenticslabs/lurensic-wallets';

   app.use(lurensic({ mode: 'protect', extensions: [honeyWallets()], subject, onDetect }));
   ```

3. Set `site` or `LURENSIC_SITE` to the app's public host name, so the fake `.env` names the wallet service on the
   right origin. Behind a proxy that rewrites the host, pass `honeyWallets({ service: { origin: 'https://<host>' } })`.
4. In `onDetect`, treat `honeytoken.used` with `evidence.extension === 'wallets'` like any honeytoken. When
   `evidence.destination_proven` is true, `evidence.destination` is a wallet the attacker controls. Log it for the
   owner. Calls with `evidence.agent` came from an agent's leaked prompt, so notify that agent's owner as in step 9.
5. Ask the owner whether they want lookups of proven wallets. If so, pass `lookup: { rpc: process.env.SOLANA_RPC_URL }`
   and have the owner set that variable to their own provider URL.

**Check.** Restart the app and confirm the startup line ends with `Add-ons: wallets.` Fetch `/.env` with a script user
agent, such as `curl -A python-requests/2.32 http://localhost:3000/.env`. It must hold a URL with `/internal/` and a
token named after the same service. Do not call that URL with the token from your own machine on a shared or
production deployment, because the call is reported as an attack.

The full guide is [Honey wallets](../guides/honey-wallets.md).

## Reading doctor output

`lurensic doctor --json` prints `{"checks":[{"id","status","message","fix"}]}`. Statuses are `pass`, `info`, `warn` and
`fail`. Act on every `fail`, report every `warn` to the owner and use the `fix` text as the instruction.

## What to tell the owner when you finish

- Where Lurensic is mounted and which mode it runs in.
- That `LURENSIC_SECRET` must be set in every environment and where you put it for local development.
- What `onDetect` does and what `subject` identifies.
- Whether agent canaries are in place, where the prompt is built, whether replies are checked with `inspectOutput`
  and that a canary reports a leak but does not stop prompt injection.
- Whether honey wallets are in place and whether lookups are on.
- Where events and the blocklist are written.
- How to switch Lurensic off in an emergency, `LURENSIC_DISABLED=1`.
- Anything you did not do and why.
