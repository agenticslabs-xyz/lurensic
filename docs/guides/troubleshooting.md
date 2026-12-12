# Troubleshooting

Start with the doctor. It checks the setup and tells you how to fix what it finds.

```bash
npx @agenticslabs/lurensic doctor --url http://localhost:3000 --events lurensic-events.jsonl --blocklist contained.json
```

Add `--json` for machine-readable output. The doctor exits with status 1 if anything failed.

Run the doctor with the app's own `LURENSIC_SECRET`. It signs each probe with it, so its probes never flag or contain the
machine it runs on, whatever the containment settings. Without the secret it does not probe the
app at all.

The doctor asks the app for `/` and `/.env`, and for the API description paths when the decoy description can be
checked. With `--events` it also posts a small JSON body and a form body to `/lurensic-doctor`. Every request carries
the user agent `lurensic-doctor`. The app logs the probes as `bait.path`, `decoy.spec` and, when a body went unread,
`system.body_unread`, each marked `"doctor": true` in `evidence`. Filter on that mark to keep the doctor's runs out of
your alerts.

```js
onDetect: (event) => {
  if (event.evidence?.doctor === true) return;
  // your response
},
```

## Doctor results

| Check | Result | What it means and what to do |
|---|---|---|
| `secret` | FAIL or WARN | `LURENSIC_SECRET` is missing or shorter than 32 characters. Without it in production Lurensic switches itself off. Generate one with `npx @agenticslabs/lurensic secret`. |
| `kill_switch` | WARN | `LURENSIC_DISABLED` is set, so Lurensic does nothing. |
| `mode` | FAIL | `LURENSIC_MODE` is set to something other than `observe` or `protect`. |
| `engine` | FAIL | The engine did not load. Reinstall `@agenticslabs/lurensic` and use Node 20 or newer. |
| `url` | FAIL | The value given to `--url` is not a URL. Pass the app's address, such as `--url http://localhost:3000`. |
| `reachable` | FAIL | The app did not answer at `--url`. |
| `reachable` | WARN | The doctor has no usable `LURENSIC_SECRET`, so it did not probe the app. Run it with the app's own secret. |
| `bait` | INFO | No host bait was found in `LURENSIC_BAIT` or `lurensic.bait.json`, so the fake `.env` uses names from Lurensic's public lists. Run `npx @agenticslabs/lurensic bait init` and pass the file as `decoys.bait`. |
| `bait` | WARN | The bait cannot be used. The message names the rule it breaks. Write it again with `bait init --force`. |
| `bait_served` | WARN | The doctor found host bait, but the app at `--url` serves the built-in names. Pass the file to Lurensic as `decoys.bait`, or set `LURENSIC_BAIT` on the app. |
| `protect` | PASS | Lurensic answered the `/.env` probe with a fake file, so it is mounted and in protect mode. The doctor recognises the file by its planted key, which only your secret can check. |
| `protect` | INFO | Lurensic did not answer the probe. Expected in observe mode. In protect mode, Lurensic is mounted after your routes or static files, or bait files are off. |
| `protect` | FAIL | Your app serves a `/.env` that Lurensic did not make. The doctor stops here. First check that the doctor runs with the same `LURENSIC_SECRET` as the app. If it does, the file is real. That is a leak. Stop serving dotfiles, rotate every secret in the file, then mount Lurensic before your routes. |
| `spec` | PASS | The decoy API description is served at this deployment's spec path. The other common description paths redirect to it. |
| `spec` | WARN | Your app publishes its own API description at one of the paths the decoy would use or redirect. Leave `decoys.spec` off, or add the paths the doctor names to `decoys.reservedPaths` so Lurensic leaves them alone. |
| `spec` | INFO | The decoy description is off or Lurensic is in observe mode. The app has no description at any of those paths, so `LURENSIC_DECOYS=spec` is safe to turn on. |
| `events` | PASS | The event log holds a `system.started` event, with the mode and features the engine started with. |
| `events` | FAIL | The file given to `--events` does not exist. Add `fileDestination({ path })` to the destinations, or pass the path it writes to. |
| `events` | WARN | The event log has no `system.started` event, so the engine has not started with this log. Check that the app writes to this file, then restart it. |
| `signature` | WARN | The app logged the doctor's probes as ordinary requests, so it refused their signature. Run the doctor with the app's own secret on a clock within a few minutes of the app's. If a proxy in front of the app rewrites paths, pass the app's own address to `--url`. |
| `body` | PASS | Lurensic read the JSON and form bodies the doctor sent. |
| `body` | WARN | No body parser had read the doctor's JSON or form body when Lurensic ran, so attacks in such bodies go unseen. If your routes read these bodies, mount the parser the message names before Lurensic. An app whose only such route reads its own raw body, such as a webhook or a proxy, needs no change. |
| `body` | INFO | The app received plain text, XML or other bodies that no parser had read. Expected for a route that reads its own body, such as a webhook. Also shown when this run's events are not in the log yet. |
| `detection` | INFO | The doctor's probes are not in the event log yet. Events are written in the background, so run the doctor again a few seconds later. |
| `client_address` | WARN | Lurensic saw your requests as coming from a private address. You are behind a proxy that Lurensic does not know about. See [Behind a proxy or CDN](behind-a-proxy.md). |
| `blocklist` | WARN | The file is not a JSON blocklist. The doctor only checks `blocklistFile({ format: 'json' })` files. |

## The startup line

When Lurensic starts it logs one line, such as the following.

```
[lurensic] Lurensic 0.7.0 (build f4cf99f44aba) started in protect mode. Visitor addresses use the render preset, because RENDER=true. Containment is on and answers with block. Add-ons: wallets.
```

The line ends with the add-ons that started. An add-on that failed to start is left out of it and has its own
warning.

The build id changes whenever the engine or the runtime changes, even when the version number does not. After a
deploy, check that it is the build you expect. If it is not, the host reused an old install, for example from a build
cache. Install with `npm ci`, or clear the host's build cache. The line goes to `console.info`, or to `logger.info`
when you pass a `logger`. A `logger` without `info` turns it off. With Hono and `lurensic(app)`, Lurensic starts on the
first request, so the line appears then. A health check usually sends one straight after a deploy.

## Common problems

**Every visitor has the same address in events.** Look at the startup line. If it says no address setting is in use,
Lurensic is behind a proxy it does not know about. Set `LURENSIC_PROXY` or `clientAddress`, see
[Behind a proxy or CDN](behind-a-proxy.md).

**No events at all.** Lurensic is mounted after the route that answered, or the destination filters by severity.
`consoleDestination()` shows `low` and above by default. Mount Lurensic before your routes and static file middleware.

**"Request bodies sent as JSON reach Lurensic before any body parser reads them".** Lurensic is mounted before the
body parsers, or the app has no parser for that kind. Mount `express.json()` and `express.urlencoded()` before
Lurensic. A webhook that checks a signature on the raw body can keep it.

```js
app.use(express.json({ verify: (req, _res, buf) => { req.rawBody = buf } }));
```

If the only route that gets such bodies reads its own raw body, such as a webhook or a proxy, nothing needs to change.
The line appears once per kind of body.

**"The client address is unknown on this runtime".** The fetch or Hono adapter could not find the visitor's address,
so Lurensic lets requests through untouched. This happens on Vercel, whose runtime does not report it. Pass `clientIp`
as shown in [Vercel](choose-your-setup.md#vercel).

**"Requests from … carry forwarding headers, so it looks like a proxy that clientAddress does not list".** A proxy or
load balancer forwards requests to the app, but `clientAddress` does not list it, so every visitor arrives with its
address. Lurensic keeps reporting attacks but contains no one at that address, because that would cut everybody off.
Add the proxy's address or network to `clientAddress.trustedProxies`, as shown in
[Behind a proxy or CDN](behind-a-proxy.md#configuration). Behind an AWS Application Load Balancer that is the VPC's
range, such as `172.31.0.0/16` in a default VPC. If nothing sits in front of the app, set `clientAddress: 'none'` or
`LURENSIC_PROXY=none`. Attack tools often send `X-Forwarded-For` themselves, so the warning can also appear for an app
that is reached directly on a private network.

**A webhook receives the same event twice.** A webhook that fails or times out is sent once more, so a slow receiver
can see an event twice. Every event carries a unique `id`. Ignore an `id` you have already handled.

**Lurensic does nothing on Cloudflare Workers.** Look in the Worker's logs for a `[lurensic]` line. Without
`LURENSIC_SECRET` Lurensic switches itself off on Workers, even during `wrangler dev`. Set it with
`npx wrangler secret put LURENSIC_SECRET`, or in `.dev.vars` for local development.

**"The Lurensic engine was not loaded".** A bundler dropped the package entry that loads the engine. Import Lurensic from
`@agenticslabs/lurensic` or an adapter package, not from a file inside it. Keep the bundler from removing modules the
package marks as having side effects.

**A contained machine reaches another copy of the app.** Each copy keeps its own memory. Add a store, see
[Containment and enforcement](containment.md#across-restarts-and-instances).

**"Reading the store failed".** The store was slow or unreachable, so that request was checked against the instance's
memory only. Check the store's credentials and limits. Failures are counted in `lurensic.stats().storeErrors`.

**"The store is not used".** The `store` option got something Lurensic does not recognise. Pass Workers KV, Deno KV,
Netlify Blobs, a Redis client, or an object with `get`, `put` and `delete`.

**A colleague was contained.** Release them with `lurensic.release('<address>')` and add your office to
`containment.allow`. Check the `containment.started` event to see which tripwire fired.

**The page and JSON decoys are missing for some visitors.** Compression runs inside Lurensic, so Lurensic only sees
compressed bodies, which it never changes. Register compression middleware before Lurensic.

**A client breaks after turning on `decoys.json` or `decoys.forms`.** The client rejects unknown JSON fields, or a form
handler rejects unknown form fields. Turn that decoy off, or list the field's route in `ignorePaths`.

**A firewall or CDN list does not change.** Check that containment is on and the mode is protect. Look at
`lurensic.stats().enforcerErrors` and the `[lurensic]` warnings in the log. Private and loopback addresses are never sent to
enforcers, so a local test produces no entries. Test from a public network you can afford to have blocked.

**Machines are in the CDN's list but still reach the app.** The CDN has no rule that uses the list, or the rule is off.
For Cloudflare, check the WAF custom rule in each zone. See [Blocking at your firewall or CDN](firewall.md).

**Lurensic seems to do nothing in protect mode.** Run the doctor. If `protect` is INFO, check the order of your
middleware and that `LURENSIC_MODE` or `mode` is `protect`.
