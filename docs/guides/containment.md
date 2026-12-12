# Containment and enforcement

Deception tells you who the attacker is. Containment acts on it. A used planted key, an edited decoy field, a call to
a decoy route or a forged sealed ID cuts the attacker's machine off from your application. Enforcers can block it in
front of your application too.

## Turning it on

```js
app.use(lurensic({
  mode: 'protect',
  containment: true,
}));
```

With `mode: 'observe'`, containment is a dry run. Lurensic emits a `containment.started` event with
`"enforced": false` for every machine it would have contained and changes nothing. Run it like that for a while
before you enforce it.

## Options

```js
containment: {
  trigger: 'tripwire',       // or 'flagged'
  action: 'shadow',          // or 'block'
  ttlSeconds: 3600,          // how long a machine stays contained after its last detection
  allow: ['203.0.113.0/24'], // addresses and ranges that are never contained
  maxEntries: 10000,         // contained machines held in memory
  shadowCacheBytes: 4194304, // memory for the shadow's copies of public pages
}
```

| Option | Default | What it does |
|---|---|---|
| `trigger` | `tripwire` | `tripwire` contains only on actions real visitors cannot take. `flagged` also contains sessions flagged by accumulated signals, which catches more and risks more false positives. |
| `action` | `shadow` | `shadow` serves copies of public pages and the app's own 404s. `block` answers `403 Forbidden`. |
| `ttlSeconds` | one hour | A machine stays contained this long after its last detection. Each new detection restarts the window. |
| `allow` | none | Never contained. Use it for your offices, monitoring, uptime checks and authorised penetration testers. |

### On an AI agent platform

A stolen [agent canary](protect-an-ai-agent.md) raises `canary.used`, which flags the sender's session. The default
trigger does not contain it, because a real user may paste a reply their own agent was tricked into writing. With
`trigger: 'flagged'`, the machine that sends a canary is contained at once, unless a browser loading a page or
following a link sent it.

Choose `flagged` when your users have no reason to send an agent's replies back to your app, for example when the
agent answers in Telegram, Discord or email. `canary.leaked` never contains, whatever the trigger.

## What counts as a machine

An IPv4 address, or an IPv6 /64. Every tool and user agent on that machine is contained together. A planted
credential used from a new address contains the new address and the machine it was originally handed to.

Several people can share one address, for example in an office or behind a VPN. They are contained together with an
attacker among them. Only tripwires contain by default. Containment ends an hour after the last detection from the address.
`allow` covers known shared addresses.

## Protection against misuse

Containment blocks addresses, so Lurensic makes it hard to get someone else blocked.

- **Forged address headers.** Lurensic only uses `X-Forwarded-For` and `CF-Connecting-IP` from hops you trust. See
  [Behind a proxy or CDN](behind-a-proxy.md).
- **Crafted links and forms.** An attacker can put a decoy route, a planted key or a forged sealed ID in a link, an
  image tag or a form, then send it by email, in a chat or on another site. Lurensic never contains a browser, link
  preview or search crawler that follows such a link. Requests another site made a browser send never contain
  either. The detection is still logged, with `request.lured` on the event.
- **The doctor.** `lurensic doctor` signs its probes with the app's secret, so checking your setup never contains
  you, whatever the trigger.

## The shadow

A contained machine in shadow mode gets copies of public responses, never the live application.

```mermaid
flowchart TB
    R["Request from a contained machine"] --> D{"Decoy route<br/>or bait file?"}
    D -->|yes| DEC["Decoy answer<br/>as before"]
    D -->|no| P{"Form post or<br/>other method?"}
    P -->|yes| F{"Learned the app's answer<br/>to a failed post?"}
    F -->|yes| FAIL["That answer,<br/>such as its wrong password page"]
    F -->|no| B
    P -->|no| G{"GET with a stored copy<br/>for this URL?"}
    G -->|yes| COPY["Stored copy,<br/>with the same bait as live pages"]
    G -->|no| B{"Stored copy<br/>for the bare path?"}
    B -->|yes| COPY
    B -->|no| NF["The app's own 404 page"]
```

Lurensic stores a response only if a shared HTTP cache could store it. The one exception is the app's answer to a
failed form post, such as its wrong password page, so a contained attacker's login looks like any other failed
login. That answer is kept only after two anonymous submissions with different bodies received byte-identical
responses, so it never repeats what a visitor typed. Lurensic keeps only a hash of each request body.

- The request was a GET without a cookie or an `Authorization` header.
- The response has no `Set-Cookie`, no `Cache-Control: private` or `no-store`, is at most 64 KiB and has a
  replayable status (200, a same-origin redirect, 401, 404 or 410).

So a contained attacker only ever sees what any anonymous visitor could see. Copies are refreshed from live traffic
every five minutes.

## Enforcers

Enforcers receive each newly contained machine off the request path and push it somewhere else.

| Enforcer | Writes to | Use it with |
|---|---|---|
| `blocklistFile({ path, format })` | A file, replaced atomically, kept across restarts | `format: 'nginx'` for an nginx `include` of `deny` lines. `format: 'plain'` for ipset, iptables scripts or AWS WAF imports. `format: 'json'` for your own tooling. |
| `webhookEnforcer({ url, secret })` | Your HTTPS endpoint, signed with HMAC | A SOAR, a serverless function that updates a cloud WAF, a firewall API |
| `callbackEnforcer(fn)` | Your own function | Anything in process |

```js
import { blocklistFile, webhookEnforcer } from '@agenticslabs/lurensic-express';

enforcers: [
  blocklistFile({ path: '/etc/nginx/lurensic-blocked.conf', format: 'nginx', onChange: reloadNginx }),
  webhookEnforcer({ url: 'https://soar.example.com/lurensic', secret: process.env.LURENSIC_ENFORCER_SECRET }),
],
```

Webhook payloads look like this.

```json
{
  "type": "containment.started",
  "machines": [
    { "source": "51d0e3a7b2c94f18", "target": "198.51.100.4", "public": true,
      "reason": "decoy.param", "since": 1794787200000, "until": 1794873600000 }
  ]
}
```

The `lurensic-signature` header is `t=<unix seconds>,v1=<hex HMAC-SHA256 of t + "." + body>`. Reject old timestamps.

Enforcers only receive public addresses unless you pass `includePrivate: true`. A failing enforcer never affects
requests. Its failures are counted in `lurensic.stats().enforcerErrors`.

Recipes for nginx, host firewalls, Cloudflare and cloud WAFs are in [Blocking at your firewall or CDN](firewall.md).

## Across restarts and instances

Contained machines are kept in the memory of each running copy of the app. A restart or a deploy clears it. On
Cloudflare Workers or serverless hosts each copy has its own memory. Add a store to share containment between copies
and keep it through restarts.

```js
app.use(lurensic({ containment: true, store: redis }));   // Workers KV, Deno KV, Netlify Blobs or a Redis client
```

On Cloudflare Workers a KV binding named `LURENSIC_STORE` is used without any code. Each new containment is written to
the store off the request path. Each copy reads a machine from the store before its first request there. A slow or
broken store never holds up a request. The details and what each store costs are in
[Choose your setup](choose-your-setup.md#the-store).

## Managing contained machines

```js
lurensic.contained();             // the current list, soonest expiry first
lurensic.release('198.51.100.4'); // end it early and tell every enforcer
```

With Express, keep the value `lurensic()` returns and use its `lurensic` property.

```js
const guard = lurensic({ mode: 'protect', containment: true });
app.use(guard);
guard.lurensic.contained();
```

The list holds client addresses, so keep any page that shows it behind your own authentication.
