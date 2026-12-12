# Changelog

Every Lurensic package shares one version. This file lists the changes that matter to people who use Lurensic. The
GitHub release for each version links the pull requests.

## 0.8.0 (2026-12-13)

### Added

- **Planted values in other forms.** Canary keys and honeytokens are recognised when they arrive as Basic auth
  (`curl -u KEY:`), percent-encoded more than once, in base64 or hex, as HTML character references, in full-width or
  lookalike characters, with zero-width characters between them, or split by spaces or dashes. Every candidate still
  has to pass the secret-keyed check, so none of this can raise an event for a value Lurensic did not mint.
- **A gas relayer and an address allowlist in the decoy wallet service.** The fake `.env` names a relayer that pays
  fees for the planted wallet. A transaction sent to it needs a valid signature from every signer except the fee payer,
  so an attacker who signs with its own wallet proves that wallet. The relayer sends only to allowlisted addresses, and
  adding one takes a signature from that address. Requests are queued and never land on chain. Proven wallets are
  reported and looked up like withdrawal destinations. The withdrawal flow is unchanged.
- **A check of what an AI agent writes.** `inspectOutput(text, context)` reports an agent canary in a reply or a tool
  call with the new rule `canary.leaked`, in plain text or the usual disguises such as base64, spaced out or written
  backwards. It names the agent and the conversation and returns what it found, so a canary drawn out by an injection
  is reported even if nobody ever uses it. It never blocks, flags or contains, and the account goes in the evidence,
  never in `subject`. The honey wallets add-on reports its agent token the same way.
- **A warning when a request body reaches Lurensic unread in Express.** When a JSON or form body reaches Lurensic
  before any body parser has read it, Lurensic logs one warning that names the parser to mount first, and writes one
  `system.body_unread` event. Plain text and XML get the same line as information. With `--url` and `--events`,
  `lurensic doctor` posts a small JSON body and a small form body and names any parser that is missing. Lurensic never
  reads the body itself, so a route that reads its own raw body, such as a webhook, still gets all of it.

### Changed

- A planted value in Basic auth that a browser sends is marked `request.lured` and never contains the visitor. A link
  such as `https://KEY:@site/` can make a browser send it.
- `lurensic doctor --url` checks the running app with the app's own `LURENSIC_SECRET`, which it signs its probes with.
- The decoy wallet service gives every withdrawal its own id, even for identical requests in the same second, as a
  real service does. Ids issued by 0.7.0 still verify.

### Fixed

- Agent canaries are masked in the log in more places.
- Run with the app's secret, `lurensic doctor` never flags or contains the machine it runs on, whatever the
  containment trigger or thresholds, and never keeps a contained machine contained longer. It signs its probes with
  the secret, and Lurensic logs the doctor's own events marked `"doctor": true` without scoring them.

## 0.7.0 (2026-12-09)

### Added

- **Honey wallets.** A new package, `@agenticslabs/lurensic-wallets`, plants a decoy wallet service and a Solana wallet
  key in the fake `.env`. Lurensic answers the service itself and reports each step toward the key, from listing the
  wallets to exporting the key. A withdrawal to a new address has to be verified with a signature from the destination
  wallet, so the event names a wallet the attacker controls. The planted key is caught anywhere on the site in a
  wallet sign-in, a signed transaction or as the raw key. See [Honey wallets](docs/guides/honey-wallets.md).
- **Attacker wallet lookups.** With `lookup: { rpc }`, each wallet an attacker proved is looked up once and the result,
  such as who funded it, is logged as an `extension.note` event. Lookups are off by default.
- **Honey wallets for AI agents.** With the add-on, `canaryPrompt` also names the wallet service and a token made for
  that agent. A call with the token reports the agent that leaked in `evidence.agent`.
- **Add-ons.** The new `extensions` option takes add-ons that plant their own bait and report its use through the
  engine. Their detections are scored, linked, contained and logged like Lurensic's own. Every add-on call runs
  fail-open.
- The startup line names the add-ons that started.

### Changed

- A planted value that a page's own script copies from its URL into a same-origin call is reported and never scores,
  flags or contains. A crafted link can put a value in a page's URL, so this keeps real visitors safe.

### Fixed

- A planted value found only in `Referer` no longer contains the visitor. A browser fills in `Referer` from the page a
  visitor came from, which a crafted link controls.

## 0.6.0 (2026-12-07)

### Changed

- Every event carries `request.lured`. It is true when a link, image or form that someone else made could have made a
  visitor's browser send the request. `wasLured(event)` and `safeToActOnSubject(event)` read it, so the default
  response never locks the account or blocks the address of a visitor who clicked a crafted link.
- A tampered sealed value contains only when a crafted link could not have put it there.
- A contained machine reaches the paths in `ignorePaths` only with a plain GET or HEAD that has no query and no body.
- `lurensic doctor` reports the package version.

### Added

- Published benchmarks in `benchmarks/`, with containment on, with decoys only and with Lurensic off.

## 0.5.0 (2026-12-02)

### Added

- `npx @agenticslabs/lurensic bait init` collects your app's `.env` variable names, never their values, into
  `lurensic.bait.json` for the fake `.env`. `bait preview` shows the result.
- The `decoy.header` tripwire, a decoy role header, with your own roles from `lurensic.bait.json` and a role table from
  `bait snippet`.
- A fake `.npmrc` and an optional database dump, turned on with `decoys.dump` or `LURENSIC_DECOYS=dump`.

### Changed

- The decoy field holds encoded state, such as a role and an MFA flag, and trips only when it is edited. Lurensic
  removes it from requests before your handlers read them.
- Crafted links, forms and image tags never contain real visitors. A contained machine stays contained for one hour
  after its last detection.
- `maxBodyBytes` is 128 KiB, up from 16 KiB.

## 0.4.0 (2026-12-01)

### Changed

- Event format v2. Events name their type in `type`. A used honeytoken's type is in `evidence.token_type`. The schema
  is `lurensic.event/v2`.
- Sinks are now destinations, such as `consoleDestination` and `webhookDestination`, set with `destinations`. The old
  names keep working.
- A proxy missing from `trustedProxies` never has its address contained. Lurensic logs the setting that fixes it.

### Added

- Support for AWS Lambda, Lambda Web Functions, Vercel and Netlify, checked live.
- ElastiCache Serverless as a shared store through an ioredis `Cluster`.

## 0.3.1 (2026-12-01)

### Fixed

- The agent canary example's "Secure my agent" switch is back.

## 0.3.0 (2026-12-01)

### Added

- A used key names the machines that fetched it across every instance of the app that shares a store.

## 0.2.0 (2026-11-30)

### Added

- Agent canaries, fake credentials in an AI agent's prompt that report a prompt injection leak as `canary.used`.
- Secret rotation with `previousSecret` or `LURENSIC_SECRET_PREVIOUS`. Bait from the old secret is still caught.
- A used key names the machines that fetched its file, which are flagged and contained with the sender.
- Decoys answer with your app's own timing and headers.
- Bait that gives nothing away to an attacker who has read Lurensic's code.

## 0.1.1 (2026-11-26)

- The first release published through npm trusted publishing. No code changes.

## 0.1.0 (2026-11-26)

- The first public release, with the Express, Hono and fetch packages.
