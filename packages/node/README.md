# @agenticslabs/lurensic

The runtime for [Lurensic](https://lurensic.com), a deception-based defence against AI-driven
attacks. It runs on Node, Bun, Deno and Cloudflare Workers. It includes the WebAssembly engine, the `onDetect`
callback, event destinations and the CLI.

With Express, install [`@agenticslabs/lurensic-express`](https://www.npmjs.com/package/@agenticslabs/lurensic-express).
With Hono, install [`@agenticslabs/lurensic-hono`](https://www.npmjs.com/package/@agenticslabs/lurensic-hono). Both bring
this package with them. [Choose your setup](https://lurensic.com/docs/#/setup) shows the path for every framework and host.

## Any app with a fetch handler

On Cloudflare Workers, Bun and Deno, wrap the app or the handler.

```js
import { lurensic, lurensicContext } from '@agenticslabs/lurensic';

async function handler(request) {
  const k = lurensicContext(request);   // seal and verify helpers
  return new Response('Hello');
}

export default lurensic(handler, {
  subject: (request) => accountIdFrom(request),   // your id for the sender, optional
  onDetect: (event) => {
    // Your response, such as locking event.subject or blocking event.source.ip.
  },
});                                   // reads LURENSIC_SECRET, starts in observe mode
```

`onDetect` receives detection and session events at `low` severity and above (`detectSeverity` changes the floor),
off the request path. An error it throws is counted and never reaches a request.

The visitor's address comes from the runtime. On Cloudflare Workers, settings come from the Worker's bindings. The
package's `workerd` entry loads the engine the way Workers require. Wrangler picks it by itself.

## Building another adapter

```js
import { Lurensic, consoleDestination } from '@agenticslabs/lurensic';

const lurensic = new Lurensic({ secret: process.env.LURENSIC_SECRET, destinations: [consoleDestination()], onDetect });
const verdict = lurensic.inspect({ ip, method, host, path, query, headers, body, subject });
```

For a framework built on the web-standard Request and Response API, use `FetchGuard`, as the Hono adapter does.

## CLI

```bash
npx @agenticslabs/lurensic secret                    # generate a deployment secret
npx @agenticslabs/lurensic doctor --url http://localhost:3000   # check the setup (add --json for agents)
npx @agenticslabs/lurensic verify-log events.jsonl   # check a log's hash chain
npx @agenticslabs/lurensic bait init                 # write lurensic.bait.json from the names in .env.example
npx @agenticslabs/lurensic bait preview              # print the fake .env and bait comment your app will serve
npx @agenticslabs/lurensic bait snippet              # print a role table for your frontend that names the decoy role header
```

## Destinations

The package includes `consoleDestination`, `fileDestination`, `webhookDestination` (HMAC-signed), `slackDestination` (escaped, with link
previews disabled), `callbackDestination`, `detectDestination` (behind `onDetect`) and `memoryDestination`.

## Containment

Lurensic can also act by itself and cut an attacking machine off from the app. Containment gave the strongest results
against AI attackers in our benchmarks, so we recommend turning it on in production.

With `containment: true`, a machine that trips a tripwire is answered by Lurensic (`verdict.action` is a
response and `verdict.contained` is true), so an adapter must not pass the request on to the application.
Adapters should also pass response headers and bodies to `lurensic.response()` when `verdict.capture` is true,
so contained machines can be served copies of public pages.

For every response the app made itself, pass `facts` as the fourth argument, with `elapsedMs` (from when the app got
the request) and `headers`. Always send the content type. Send every header when `verdict.profile` is true. Decoy
answers take their timing and headers from these, so an attacker cannot tell them apart from the app's own answers.
Never pass `facts` for a response Lurensic made. Wait `verdict.delayMs` before sending Lurensic's answer.

Enforcers receive each newly contained machine, off the request path. The package includes
`blocklistFile` (plain, nginx or JSON, written atomically, kept across restarts), `webhookEnforcer`
(HMAC-signed) and `callbackEnforcer`. Recipes for nginx, host firewalls, Cloudflare and cloud WAFs are in
[Blocking at your firewall or CDN](https://lurensic.com/docs/#/containment). Write your own by implementing the `Enforcer` interface.
`lurensic.contained()` lists contained machines and `lurensic.release(ip)` ends a containment early.

## The store

Contained machines live in each running copy's memory. Pass the key-value store your platform already provides to keep
containment through restarts and across every copy of the app.

```js
lurensic(app, { containment: true, store: redis });   // Workers KV, Deno KV, Netlify Blobs or a Redis client
```

On Cloudflare Workers a KV binding named `LURENSIC_STORE` is used without any code. See [the store](https://lurensic.com/docs/#/containment).

`fileDestination` and `blocklistFile` need a file system, so they are not available on Cloudflare Workers.

The full documentation is at https://lurensic.com/docs/

Apache-2.0. Copyright [Agentics Labs](https://agenticslabs.xyz).
