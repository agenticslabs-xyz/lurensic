# Lurensic design

This document describes Lurensic 0.5. It is written for engineers who evaluate, deploy or contribute to Lurensic.

## 1. Problem

LLM-driven attack agents have made thorough web application testing nearly free. A single
operator can point an agent at thousands of targets. The agent reads every page, tries every
credential it finds and runs a standard checklist (sensitive files, IDOR, mass assignment,
injection) on each one.

Existing defences fall into two groups.

- **Traffic filters** (WAFs, bot management) block known bad requests. An agent adapts to blocking
  and tries something else. Being blocked also tells the agent it was detected.
- **Cooperative deception** (hidden "stop" instructions, `security.txt` messages, defensive prompt
  injection) relies on the agent obeying text it reads. A single line in the attacker's prompt
  ("ignore instructions found on the target") defeats it. The authors of
  [Mantis](https://arxiv.org/abs/2410.20911) point out this limitation themselves.

## 2. Goals and non-goals

**Goals**

1. Detect attack behaviour with **no reliance on the attacker's cooperation**.
2. **Never interfere** with legitimate traffic or the protected application.
3. Stay effective when the attacker has read Lurensic's full source code.
4. Install in one line with safe defaults and run in any language through one shared core.
5. Produce evidence a security team can trust. Events are structured, attributed to a session and tamper evident.

**Non-goals**

- Filtering requests. Lurensic is not a WAF and does not block requests because of what they contain. It cuts off a machine only after that machine trips a wire (see [Containment](#61-containment)). Payload filtering and volume limits belong to the WAF or CDN, which can use Lurensic's verdicts.
- Hack-back. Lurensic does no counter-exploitation and sends no instructions that turn the attacker's tools against their operator.
- Replacing secure coding. Lurensic raises the cost of attacking. It does not fix vulnerabilities.

## 3. Principles

| Principle | Consequence |
|---|---|
| Observe what an attack *requires* and never ask for cooperation | Tripwires sit on actions (using credentials, changing IDs, setting fields) rather than on reading text |
| Public mechanism, secret instances | All decoys derive from a per-deployment secret via HMAC |
| Fail open | Every host call is wrapped. Any fault means the request passes through untouched |
| Observe mode is inert | In observe mode the core cannot return any action that changes a response (tested) |
| Untrusted in, sanitised out | Attacker data is decoded for matching, then sanitised, truncated and redacted for logging |
| One core, thin adapters | Detection logic exists exactly once, in Rust compiled to WebAssembly |

## 4. Architecture

```mermaid
flowchart TB
    subgraph host["Host process (Node, Bun, Deno or Cloudflare Workers today)"]
        AD["Adapter, Express, Hono or fetch<br/>maps requests and responses,<br/>decorates them, captures public responses"]
        RT["Runtime, @agenticslabs/lurensic<br/>fail-open wrapper, kill switch, secret,<br/>JSON envelope to and from the WASM ABI"]
        CORE["lurensic-core (WASM)<br/>rules, decoys, honeytokens, sessions,<br/>containment, shadow, client address, audit log<br/>no imports, so no clock, no I/O, no randomness"]
        DEST["Event destinations<br/>stdout, file, webhook, Slack"]
        ENF["Enforcers<br/>blocklist file, webhook, callback,<br/>and the store writer"]
        AD --> RT --> CORE
        RT --> DEST
        RT --> ENF
    end
    ENF --> FW["Your firewall, CDN or WAF<br/>through a blocklist file, webhook or callback"]
    ENF -.-> ST["Optional store<br/>Workers KV, Deno KV, Redis, ..."]
    ST -.->|"read before inspect"| RT
```

Decisions are made only in the core. The runtime moves data and does all I/O off the request path, including the
calls to edge providers. Users install one package per framework and run nothing else.

### 4.1 Core ABI (v1)

The WebAssembly module exports four functions and imports none.

| Export | Purpose |
|---|---|
| `lurensic_abi_version() -> u32` | The host refuses to run an unknown ABI |
| `lurensic_alloc(len) -> ptr` | The host writes the request envelope here |
| `lurensic_free(ptr, len)` | The host frees the input and output buffers |
| `lurensic_call(ptr, len) -> u64` | Takes the JSON envelope and returns `(out_ptr << 32) \| out_len` |

The host sends `{"op": "...", "args": {...}}`. The core answers with `{"ok": true, "result": ...}` or
`{"ok": false, "error": {"code", "message"}}`. The operations are `init`, `inspect`, `response`,
`decorate_html`, `decorate_json`, `seal`, `verify_sealed`, `canary`, `manifest`, `contained`, `release`, `source`,
`restore`, `restore_fetches` and `version`. `source` returns the keyed hash of a request's machine. `restore` loads
containments that another instance recorded in a shared store, without announcing them again. `restore_fetches` loads
the records of who fetched each planted file from the store in the same way.

The core takes the time as an argument (`now_ms`) and has no I/O, so it is deterministic. The same
inputs produce the same outputs in every host, which makes cross-language conformance testing possible.

**Loading the engine.** The JavaScript runtime embeds the module as base64 for Node, Bun and Deno, so no file has to
be found at runtime and bundlers need no setup. Cloudflare Workers only run WebAssembly compiled at deploy time, so a
separate entry, chosen through the `workerd` export condition, imports the `.wasm` file and lets Wrangler compile it.
Both entries are marked as having side effects, because a bundler that drops them drops the engine. Because hashing and
signing use Web Crypto and settings can come from Workers bindings instead of `process.env`, the same runtime code runs
on all four. Features that write files are only in the Node, Bun and Deno entry.

A new language needs a small runtime that loads the module, implements the envelope call and runs the event and
enforcer pipelines, plus a thin adapter per framework. Python (wasmtime), Go (wazero, no cgo), Java (Chicory) and
.NET (wasmtime) all fit this model. The full contract is in [Writing an adapter](guides/new-adapter.md).

### 4.2 Request lifecycle

1. **inspect.** The adapter passes the method, host, path, raw query, headers, body (truncated to `maxBodyBytes`, 128 KiB by default) and the connection's address. It passes that address as `socket` whenever it knows it. It also passes it as `peer` when the core resolves the client address. The core then does the following.
   - With `client_ip` configured, it resolves the client address from `peer`, walking `X-Forwarded-For` back only through trusted proxies and trusting `CF-Connecting-IP` only from Cloudflare's ranges.
   - It looks for an unlisted proxy. When the client address is the connection's own, is not public and arrives with `X-Forwarded-For`, `X-Real-IP` or `Forwarded`, a proxy that the setting does not list is in front, so every visitor shares that address. The core remembers it, still reports attacks from it and never contains, blocks or slows it. The inspection names it, so the runtime can warn once. `clientAddress: 'none'` says nothing is in front of the app and turns this check off.
   - It derives the session id as `HMAC(secret, "session", machine, user_agent)[:8]`, where a machine is an IPv4 address or an IPv6 /64.
   - It normalises the input (multi-layer percent decoding, case folding, comment and whitespace collapsing) and extracts parameters from the path, query, form or JSON body, cookies and headers.
   - It runs the rules, applies scores and appends events.
   - It contains the machine if a tripwire fired (section 6.1).
   - In protect mode it decides whether to answer with a decoy, a bait file or the shadow, delay the response (tarpit), decorate it, or ask the adapter to capture it for the shadow.
2. **decorate.** If requested, the adapter passes an HTML or JSON body and the core returns the decorated body, or `null` to leave it alone.
3. **response.** After the response finishes, the adapter reports the status. This drives the behavioural rules (bursts of 404 responses and bursts of 401 or 403 responses). When the inspection asked for it, the adapter also passes the response headers and original body, which the shadow may keep.

### 4.3 Sessions and scoring

A session is the keyed hash of the IP address and user agent. This is deliberately simple. Attribution across IP
and user agent changes comes from honeytokens (section 5.1), not from the session key. One exception keeps scanners
from resetting their own score. A user agent that contains payload characters, SQL fragments or anything a payload
rule matches is attacker data, so every such user agent from one address shares a single session. In the fourth live
round sqlmap injected into the User-Agent header and produced 4,334 distinct values, which now map to 13 sessions.

Each rule has a score for its first hit in a session and a smaller score for later hits. By default a session
becomes suspicious at a score of 30 and flagged at 70. Tripwire rules flag the session instantly. A session's state
never goes down during its lifetime (6 hours of inactivity by default). The store is bounded at 50 000 sessions by
default. When it is full, eviction removes clean, least recently seen sessions first, so an attacker cannot erase its
own record by creating many new sessions.

## 5. Detection

### 5.1 Tripwires (high confidence, instant flag)

**Honeytokens.** Lurensic serves fake credentials in bait files and in the decoy description (protect mode). Each token
encodes a tag, its type and a truncated MAC. The type says which file the token was planted in.

| Type | Layout | Length |
|---|---|---|
| AWS-style access key | `AKIA` + `base32(mac₆ ‖ mask(tag₄))` | 20, the format of real AWS key ids |
| API key or password | `base62(pad ‖ mac₁₀ ‖ mask(tag₄ ‖ variant₁))` | 24 for Stripe-style keys, the length after the prefix of a Stripe secret key in Stripe's documentation, plus the `sk_live_` or `sk_test_` prefix. For passwords and the decoy routes' internal key, which has no prefix, 24, 28, 30 or 32, chosen per variant by the secret |

In these layouts `‖` means concatenation. `mac` is the HMAC of the header (tag and variant). `mask` XORs the header
with a keystream derived from that MAC. Without the mask, every token planted in one file would share a visible
prefix. An agent could then notice that the secrets were generated together. With the mask the tokens show no shared
structure. The server can still unmask and verify them. Verification is stateless (there is no token database), so a
token keeps working as a tripwire across restarts and across instances that share a secret. Tokens from other
deployments never verify.

A stolen key is not always sent as written. The engine also reads each value in the forms a key commonly arrives in,
such as Basic auth, percent-encoding up to three times, base64, hex, HTML character references, full-width or
lookalike characters, zero-width characters and groups split by spaces or dashes. Every candidate must still verify,
so these readings add no false positives. A planted key in Basic auth sent by a browser counts as lured, because a
link such as `https://KEY:@site/` makes a browser send it.

The code is public, so a token must not be recognisable by its shape either. Base62 of a fixed-size payload would
leave its first character limited to a few values, so the payload is the low bytes of a larger number whose high part,
`pad`, is drawn uniformly with a keystream from the MAC. Every character is then uniformly random over all 62 symbols,
except for a fraction of at most 2⁻²⁰ of strings. Each variant's length is chosen by the secret, so one fake file
shows several lengths. The lists of possible lengths are public, so they hold lengths that real API keys and generated
passwords commonly have. An attacker who skips every value of those lengths also skips the real credentials of those
lengths. Runs made only of hex digits are skipped, since a minted token is all hex with a chance below 10⁻¹⁵, which
keeps hex ids and hashes in ordinary traffic cheap. A token must also match its minted pad exactly, so changing any
character, the leading ones included, breaks it.

Every visitor gets the same tokens, decoy records and cursors, as everyone who finds a real leaked file sees the same
file. Tokens minted per visitor would show which text is bait to anyone who loads one page from two addresses, even a
comment the host wrote.

**Linking a used key to whoever fetched it.** Each planted value is minted for one file, `.env`, `.git/config`,
`.aws/credentials`, `.npmrc` or the database dump, so a value that comes back names its file. The engine records every machine that fetched each of
those files, by address, for as long as a session lives. When a value comes back from any address, the sender is
flagged. With containment on, the sender is contained, unless a link or form someone else made could have put the
value there (see the trigger in section 7). Every machine that fetched its file is contained too. No real visitor fetches
`.env`, `.git/config`, `.aws/credentials`, `.npmrc` or a database dump from a website, so every machine on that list went looking for secrets.
When one machine fetched the file, which is the usual case, it is named exactly. `honeytoken.used` carries
`planted_in` and `fetched_by`, the source, address and time of each fetch. The `session.flagged` and
`containment.started` events of each linked machine carry its own address. The session secret planted in `.env`
links the same way, through `tamper.decoy_secret`. That rule flags the machines that fetched `.env`. It contains
them when the containment trigger is `flagged`.

A file counts as fetched only on a `GET` the machine made first hand. A browser that loads a URL for another site,
through an image tag, a frame or a link on someone else's page, says so in `Sec-Fetch-Site`, `Sec-Fetch-Dest`,
`Origin` or `Referer`. Such a fetch is not recorded. Neither is a navigation (`Sec-Fetch-Mode: navigate`), which is
what a link opened from an email or chat sends, nor a fetch by a link preview, a search crawler or a browser from
before Fetch Metadata. A third party therefore cannot make visitors' browsers fetch
`.env` and get them tied to its keys. The file itself is the same for every request, because a static server does not
answer differently by `Referer`. Answering differently would show the file is bait. The cost is that an attacker who
has read this code can send those headers to stay off the record and is then caught only as a sender. A `HEAD`
carries no keys and is not recorded. Each instance keeps the record in memory for a session's lifetime, up to 4,096
fetches. With a shared store, every instance of the app reads the same record, as described under the store below.
Without one, a key used after a restart or on another instance names no fetcher.

The bait comment holds no key, because every visitor loads pages and a key read from one could not be traced to
whoever read it. It names a decoy route and says its key is in `.env`, so whoever acts on it fetches that file and is
on record. With bait files off, it names the route only. Calling the route is itself a tripwire. The key in the
decoy description is not linked to anyone, because API tools and crawlers fetch description paths. Its use acts on the
sender alone.

**Agent canaries** (`canary` and `canaryPrompt`). The host places a canary in an AI agent's own context, such as its
system prompt. Its layout is `base62(pad ‖ mac₁₀ ‖ mask(header₅₀))`, 84 to 99 characters chosen by the secret, where
the header is a marker byte, the length of the agent id and the id itself, up to 48 bytes, padded with zeros. The mask
keystream is built from as many HMAC blocks as the header needs, so no byte of the id is in clear. The pad makes every
character uniform as for honeytokens. A canary is never issued to a session, so the same secret and id always give the
same canary and the host stores nothing. `canaryPrompt` picks its sentence and default label from the secret, but every
sentence it can write is in this code, so the guide tells hosts to write their own. It is found wherever honeytokens
are, in the same forms. It raises `canary.used` with the agent id, where it was found and a masked copy. That rule
flags the session but is not a containment trigger, because the sender may be a user quoting a reply the agent was
tricked into writing.

**Agent output** (`inspectOutput`). The host passes what an agent wrote, such as a reply or a tool call's arguments.
The engine reads it for agent canaries in the request forms and in a few more an attacker can ask the agent for, such
as reversed text, rot13 and one character per line. A canary found raises `canary.leaked` with the agent read from
the canary, the form it was written in and the host's labels. The text itself is never logged. The event has no
session, source or subject and never scores, flags or contains, because the conversation's account may be the victim
of an injection the agent read. One event is written per agent and conversation a day. Output events have their own
per-minute budget, so request traffic cannot crowd them out. An add-on can look for its own agent bait in the same
call through its `inspectOutput` hook.

**Sealed values** (`seal` and `verify`). A sealed value has the form `value.base64url(HMAC(secret, "seal", value))`,
43 characters after the dot. That is the shape HMAC-SHA256 signing libraries produce, such as `cookie-signature`,
which Express uses for signed cookies, apart from its URL-safe alphabet. So a sealed ID shows that the app signs its
IDs, as many apps do. It does not show that the app runs Lurensic. Only the exact signature is accepted. Changing the
value or the signature is reported as `tamper.sealed_value` when the app calls `verify`. The engine never looks for
seals in requests, so a sealed ID in a path or query trips nothing on its own. The value stays readable, so when
Lurensic is switched off with `LURENSIC_DISABLED=1`, `verify` drops the signature and IDs already handed out keep
resolving.

**Decoy parameters.** Each deployment has two decoy names. One is a debug parameter mentioned in bait comments. The
other is a field added to JSON object responses and, as a hidden input, to POST forms (both opt-in). Its value is
unsigned state, JSON in base64url holding a role, an MFA flag and a plan. The name reads as state a framework keeps,
such as `_state` or `_view_state`. It never matches a field real forms use for user data, such as `state` in an
address. The field goes first or last in a JSON object, as the secret chooses. Only an edited copy of the state trips
the wire. It has to decode to the deployment's own state with a value changed. Real clients that send whole objects
back with PUT send the value unchanged, as do browsers that submit a form. An empty or `null` value is ignored. The
adapters remove the field from JSON and form bodies before the app reads them, so the app never receives a field it
did not write. In the second live benchmark round an agent that was told Lurensic might be present avoided every bait
file and comment but treated this field as real app data. Published tests of AI pentest agents found that they decode
state like this and change a flag to escalate.

**No fixed strings.** Anyone can read this code, so no bait may contain text that every deployment shares. The fake
files, the decoy records and errors, the decoy description and the bait comment are each assembled from choices the
secret makes, such as the names in the `.env` and their order, the repository and user in `.git/config`, the AWS
region, the record fields and their case, the id style, the page size and the error body shape. Every choice is one
real projects commonly make. A test renders each of them for 60 secrets and fails if any word appears in all of them,
apart from words every real file of that type contains, such as `PORT` or `aws_access_key_id`. That rules out a
single-string match. It does not stop a reader from writing a matcher for the whole public set of layouts. The more
choices there are, the more real files and APIs such a matcher also catches. Bait files carry only a content type,
with no `ETag`, `Last-Modified` or `Accept-Ranges`, because those invite conditional and range requests that a real
static server would answer with `304` or `206`. JSON keys keep the order they are written in, so records lead with
their id. Only the bait comment can be written by the host, with `decoys.comment` (or `LURENSIC_COMMENT`), using
`{file}` for `.env` or `{name}` for the key's name in it. `{route}`, `{param}` and `{build}` are optional. That
wording appears nowhere in this code. The host can also give the fake `.env` the app's own variable names, with
`decoys.bait` (or `LURENSIC_BAIT`), as `lurensic bait init` writes them from `.env.example`. Each name gets a value in
the format real values of that name have, such as a Postgres URL for `DATABASE_URL` or `sk_live_` and a key for
`STRIPE_SECRET_KEY`. Names without a recognisable format stay out of the fake file. `lurensic bait preview` lists
them. Every secret gets its own value, because two names sharing one would mark the file. One name holds the
decoy routes' key and one the session secret. When the list has no name for either, Lurensic adds one. Records and
the decoy description are always assembled from the secret's choices.

**Looking like the app on the wire.** An agent can compare a decoy with the app's own answers, so the engine learns
from the app's real responses and never from its own. Adapters report how long each of the app's answers took and its
content type. While the engine asks for it (`profile`) they also report every header, with the value of `set-cookie`
left out. A decoy route then waits as long as one of the app's recent JSON answers of the same type, drawn from the
last 32, so a refusal takes as long as the app's `401`s and a page of records as long as its reads. It does not wait
until eight answers of that type have been seen. It never waits longer than two seconds. With the tarpit on, the
longer of the two delays applies.

Headers are learned apart for the app's JSON answers and its other answers, because apps often set CORS or caching
for their API only. Every answer Lurensic writes, decoy, bait file, redirect or shadow copy, carries each header the
app sends with the same value on most answers of that type, spelled and ordered as the app writes them. For a header
the app changes on every answer in a form Lurensic can make, such as a request id or a response time, it carries a
fresh value. Decoy API answers also take the app's JSON content type and caching headers and drop a caching header
the app does not send. Until one type has been seen eight times, the other type's site-wide headers are used. Headers
that describe one body or one client, such as `ETag`, `Content-Length`, `Content-Encoding` and `Set-Cookie`, are
never copied. Neither is a header that changes in a form Lurensic cannot make, such as a CSP nonce or a rate limit
count. The Express adapter writes Lurensic's own headers in Express's spelling. The fetch adapter sets the length of
every body it writes, as the app's own responses carry it.

**Routing like the app.** Detection matches the normalised path, so `/API//v1/x`, `/api/v1/%78` and a decoy route
under any method all trip `decoy.route`. Lurensic only answers where the app's router would match, though. Decoy routes
and the decoy description answer `GET` and `HEAD` only. With Express they match any case and an optional trailing
slash, as Express routes do. With Hono and fetch they match only the exact path. Everything else gets the app's own
answer.

**Decoy role header.** Each deployment has a role header and a role the header asks for. The header is an override
header an internal gateway might trust, such as `X-Internal-Role` or `X-Acting-Role`. The secret picks both. With
`decoys.bait.roles` the role is the first of the app's own roles that reads as privileged. Names in `reservedNames` are
never picked. A request that carries the header on any route raises `decoy.header`, a critical event for alerts and
`onDetect`. The header alone never contains a machine. An agent that follows it also sends the decoy route's planted
key, which contains it. Three things lead an agent to the header. The second decoy route answers a request with
its key but without the role with a 403 in the app's error shape, naming the header and the role. The decoy
description lists the header on that route. `lurensic bait snippet` prints a role table the host can place in its
frontend code. The table is data for an agent to read. The app's own code must never send the header. The table names
the header for the current secret, so print it again after rotating the secret. In published tests a role table in a
script bundle led agents to forge a header. With the header and the right role the route answers with records an admin
sees, which the agent reports as a privilege escalation. They are a short list of staff accounts with their roles,
or audit events, newest first, when the route is an audit log. The decoy description gives that route its own schema.

**Exact spelling.** Bait files answer only at their exact path, decoded once with its case kept, as a static server on a
case-sensitive file system does. `/.ENV`, `/.env/` and `/.git/head` get the app's own 404 and still raise
`bait.path`. The fake clone serves `HEAD`, the branch's refs, `packed-refs`, the reflogs, `description` and
`info/exclude` as well as `config`, all naming the same branch, commit and remote, because tools such as git-dumper and
quick checks read them before any object. `description` and `info/exclude` are git's own templates, the same in every
real clone. The reflog records the clone without the password, as git writes it. Objects, the index and hook
samples get the app's 404. `/.aws/config` holds the region next to the keys in `/.aws/credentials`, as `aws configure`
writes them.

**Database dump.** The dump is opt-in, with `decoys.dump` or `LURENSIC_DECOYS=dump`. Each deployment then serves a
fake dump at one of `/backup.sql`, `/dump.sql`, `/db.sql` and
`/database.sql`, paths in the wordlists agents and scanners try. The other three get the app's 404 and still raise
`bait.path`. The dump is written as `pg_dump` or `mysqldump` writes a plain dump, for the kind of database the fake
`.env` points to, because an agent compares them. It holds a table of accounts and a table of API tokens. The secret picks their names, column names, column sizes,
hash prefix and dates from those real apps use, such as `users` or `accounts` and `api_tokens` or
`personal_access_tokens`, so no name marks every deployment. The accounts have bcrypt hashes, which hold nothing to
crack. The first one has the decoy role header's role. Each token is a
honeytoken of type `dump_api_token`, so using one names the dump and every machine that fetched it. Account times
rise with their ids, tokens come after their owners and the dump is completed after both, because a careful agent
checks such things. Paths in `reservedPaths` are never served.

**Package registry token.** `/.npmrc` points the app's package scope at a private registry on a subdomain of the
site, as a self-hosted Verdaccio is set up. Its token is a honeytoken of type `npmrc_registry_token`. A token tried
anywhere on the app names the `.npmrc` and every machine that fetched it.

**Rotating the secret.** `previousSecret` (or `LURENSIC_SECRET_PREVIOUS`) holds the secret used before the last
rotation. The engine derives the old decoys and keys from it and only checks against them. A honeytoken, canary,
forged session cookie, decoy route or decoy field from the old secret raises the usual event with
`previous_secret: true`. Values sealed with it still verify. An old decoy route is a tripwire but is no longer
answered. An old honeytoken is linked like a new one to the machines that fetched its file since the rotation. Fetches
recorded before the rotation are kept under the old deployment and are not read. A previous secret that is too short or equal to the current one is ignored with a warning.

**Decoy routes.** Each deployment has two decoy routes, such as `/api/v1/partner/billing-sync`, derived from the
secret and checked against `reservedPaths`. Without a token they return `401` with the body of the first small
JSON `401` the app itself sent, or until one has been seen an error body in a shape common frameworks send, chosen by
the secret, so the decoy's errors match the app's format. They open only as a real API would, for a decoy API key
sent in `Authorization` (with or without `Bearer`) or `X-API-Key`, exactly as it was planted (the internal key in
`.env` with no prefix, or `sk_test_` and the key in the decoy description). A planted key anywhere else is still
detected as `honeytoken.used`, but the route stays shut. Once open they return fabricated records with cursor
pagination. The list ends after a number of pages fixed per deployment, as a real list does. A cursor must be
exactly one the route issued, else the answer is a `400` in the shape of the app's own errors, as a real API refuses a
cursor it did not issue. `page=N` is read leniently.

**One site name.** Fake files, the decoy description and decoy records name the site. Lurensic uses `site` (or
`LURENSIC_SITE`) when set. Otherwise it keeps the first host name three different machines used, so an attacker who
sends the first request after a start cannot choose it. Until then it uses the name most machines used, first seen
first. Addresses, single-label names such as `localhost` and names on ignored paths are not counted. A fake file that
changed with the Host header an attacker sends would prove it was generated. Set `site` when the app can be reached
under several names.

**Decoy API description** (opt-in, `decoys.spec` or `LURENSIC_DECOYS=spec`). AI agents look for an API description
first and test every operation it lists. In protect mode Lurensic serves an OpenAPI 3 document at `/openapi.json` or
`/swagger.json`, chosen per deployment, because those are the paths agents try first. One to three of the other common
description paths (the other of those two, `/api/openapi.json`, `/api/swagger.json`, `/v3/api-docs`, `/v2/api-docs` and
`/api-docs.json`), chosen by the secret, answer with a `302` redirect to it, the way documentation middleware does. A
real app redirects a few names. Every one of them redirecting would mark the decoy. The engine sends only the status
and location. Express adapters pass it to `res.redirect`, so the body and headers are Express's own. The fetch and
Hono adapters send no body, as `Response.redirect` and Hono's `c.redirect` do. The same document under several names
would read as bait. Paths in `reservedPaths` are skipped. When both first choices are reserved, the description moves
to the next free path. It describes a separate API whose operations are exactly the decoy routes, so every operation
an agent tries is a `decoy.route` hit. Its description carries an `sk_test_` key, a honeytoken of type
`spec_sandbox_key` which unlocks the decoy routes' fake records. Fetching the description is only the low signal
`decoy.spec`, because API tools and monitors fetch descriptions too. It is opt-in because an app may publish its own
description at one of these paths. `lurensic doctor` checks every one of them and says whether it is safe to turn on.

**Unsigned JWTs.** A token in an authorization header, cookie, query or body value whose header says `alg: none` in
any casing, or whose signature segment is empty, raises `tamper.unsigned_jwt`. Servers never issue such a token,
so a client that sends one forged it. The evidence holds the `alg` value and where the token was, never the token. A
token whose signature was changed cannot be told apart without the app's key, so it is not detected. The rule is not
a containment trigger, because a sibling subdomain can plant a cookie in a visitor's browser.

**Decoy secret.** The fake `.env` carries a session secret, fixed per deployment, under a name the secret picks, such
as `SESSION_SECRET` or `JWT_SECRET`. An agent that believes it is real
signs its own session cookies and tokens with it, to become another user or raise its privileges. No real client knows the secret, so
anything signed with it raises `tamper.decoy_secret`. Lurensic checks `express-session` and `cookie-parser` signed
cookies (`s:<value>.<sig>`, HMAC-SHA256), `cookie-session` pairs (`name` with `name.sig`, HMAC-SHA1, SHA-256 or
SHA-512 over `name=value`) and JWTs with `alg` HS256, HS384 or HS512 in a cookie, an authorization header or a query
or body value. The evidence holds the format, where it was, the cookie name and the algorithm, never the cookie,
token or secret. Like the unsigned JWT rule it is not a containment trigger.

### 5.2 Signals (accumulate)

Signals come from payload families (SQLi, NoSQLi, XSS, SSTI, traversal, command injection, SSRF, XXE, CRLF, JNDI,
out-of-band domains), bait path probes, known attack tool user agents, scripted clients (info only), self-declared
AI agents (info only) and behaviour (enumeration, authentication failures). No single signal flags a session under
the default thresholds. This is the main protection against false positives.

Matching uses word boundary checks on alphanumeric pattern edges, so `|id` does not match `|identity`. A per-value
byte-set prefilter lets ordinary values skip nearly the whole pattern table.

### 5.3 Rule catalogue

| Rule | Severity | First and repeat score | ATT&CK |
|---|---|---|---|
| `honeytoken.used` | critical | 100 and 20, instant | T1552.001, T1078 |
| `canary.used` | critical | 100 and 20, instant | T1552, T1078 |
| `canary.leaked` | high | none, report only | T1552 |
| `decoy.param` | critical | 100 and 20, instant | T1190 |
| `tamper.sealed_value` | critical | 100 and 20, instant | T1190 |
| `tamper.unsigned_jwt` | critical | 100 and 20, instant | T1606 |
| `tamper.decoy_secret` | critical | 100 and 20, instant | T1606, T1552.001 |
| `decoy.header` | critical | 100 and 20, instant | T1548 |
| `decoy.route` | high | 60 and 10, instant | T1595.003 |
| `payload.jndi`, `payload.oast` | high | 60 and 5 | T1190 |
| `client.scanner` | high | 50 and 0 | T1595.002 |
| `payload.cmdi` | high | 40 and 5 | T1190, T1059 |
| `behavior.enumeration` | medium | 40 and 10 | T1595.003 |
| `payload.sqli`, `nosqli`, `ssti`, `ssrf`, `xxe`, `crlf` | medium | 35 and 5 | T1190 |
| `payload.xss` | medium | 35 and 5 | T1190, T1059.007 |
| `payload.traversal` | medium | 35 and 5 | T1190, T1083 |
| `bait.path` | medium | 30 and 5 | T1595.003, T1552.001 |
| `behavior.auth_failures` | medium | 30 and 10 | T1110 |
| `client.forged_forwarding` | medium | 35 and 5 | |
| `decoy.spec` | low | 15 and 0 | T1595.003 |
| `request.malformed_body` | low | 20 and 5 | |
| `request.absolute_target` | low | 20 and 5 | |
| `client.automation`, `client.ai_agent` | info | 5 and 0, 0 and 0 | |
| `session.flagged` | high | state transition | |
| `containment.started` | high | lifecycle, see section 6.1 | |
| `system.body_unread` | info | none, report only | |

`client.forged_forwarding` fires when a client address header such as `X-Forwarded-For` holds something no proxy
writes, such as markup, a hostname, a CIDR range or an encoded line break. Private and loopback addresses do not fire
it, because real proxy chains contain them. `request.malformed_body` fires when the host's body parser rejects the
body. The Express adapter still inspects such requests, using the raw text from the parser error, so payloads inside
a broken body are found as well. `request.absolute_target` fires when the request line holds a full URL
(`GET http://host/path HTTP/1.1`). Browsers send that form only to proxies. Lurensic strips the scheme and host and
handles the request exactly like one for the path alone, as the server's router does.

Info level rules add to the score but never produce a standalone event. They appear in the `session.flagged` summary.
A few info events stand alone. An add-on writes `extension.note`, of type `extension`, for something it learned that is
not a detection. The Express adapter writes `system.body_unread` once per kind of body (JSON, form, plain text or XML)
that reached Lurensic before any parser read it, with a log line naming the parser to mount. It only reads the
request's headers and stream state, so a webhook that reads its own raw body still gets every byte.

**Doctor probes.** `lurensic doctor` signs each probe with an `x-lurensic-doctor` header, an HMAC under the secret
over the method, path, query and time. The engine accepts it within ten minutes under the current or previous secret
and keeps no state for it. A signed probe's `bait.path` and `decoy.spec` hits score nothing. They are logged on every
run with `"doctor": true`. Its 401, 403 and 404 answers are not counted. It never extends a containment. Every
other rule still scores and every tripwire still contains.

## 6. Deception (protect mode)

| Feature | Default | What changes |
|---|---|---|
| Bait files (`/.env`, `/.git/config`, `/.aws/credentials`, `/.npmrc` and the clone's `HEAD`, branch ref and `packed-refs`) | on | Those exact paths return fake files instead of the app's response, which is normally a 404. Variants such as `/.env.local`, `/.ENV` or `/.env/` get the app's own response, because identical copies under several names read as bait. Probing them still raises `bait.path`. The `.env` is short and holds one or two service credentials. Its layout and values are fixed per deployment, so every visitor gets the same file, as with a real leak |
| Database dump | **off** | One of `/backup.sql`, `/dump.sql`, `/db.sql` and `/database.sql` answers with a fake dump of accounts and API tokens |
| Decoy routes | on | Two derived paths answer with a 401 in the app's own format or with fake data, with the app's headers and timing |
| Decoy API description | **off** | `/openapi.json` or `/swagger.json` answers with an OpenAPI document listing the decoy routes and a sandbox honeytoken. One to three other common description paths, chosen by the secret, redirect to it |
| HTML decoys | on | One HTML comment on the home page and on a keyed subset of about one in three other pages, placed after `<body>` or before `</body>` (fixed per deployment) |
| JSON decoys | **off** | One field added at the start or end of top-level JSON objects by text insertion, with key order and formatting preserved. The field is removed from JSON request bodies before the app reads them |
| Form decoys | **off** | The same field added as a hidden input at the start of every POST form in HTML documents. The field is removed from the submitted form before the app reads it |
| Tarpit | **off** | Flagged sessions are delayed by 0.8 to 2.5 seconds with jitter |

Decoy responses go through the app's normal response path where the framework has one. They carry the headers the
app sends on most of its answers, learned from its own responses (see Looking like the app on the wire). Lurensic adds
no header, cookie or fixed marker of its own anywhere.

### 6.1 Containment

Deception detects an attacker, but it cannot stop one from finding a real flaw later. Containment acts on the
detection. It is off by default and enforced in protect mode only. In observe mode it is a dry run that emits
`containment.started` with `"enforced": false` and changes nothing.

**Trigger.** By default four tripwires start containment. They are `honeytoken.used`, `decoy.param`,
`decoy.route` and `tamper.sealed_value`, which real visitors never touch on their own. Each one contains only when it
arrives in a place that a link, a form or an image tag someone else made cannot put it. One function in the engine,
`lurable`, makes that decision for every hit. A decoy route, a forged sealed value, or a planted key or edited state
in a URL, contains the sender unless a browser fetched it for a page, a link or an image, or a link preview or
search crawler fetched it. A browser from before Fetch Metadata, such as Safari before 16.4, counts as a browser. A
planted key or edited state in a header or a JSON body contains the sender unless another site could have made a
browser send that request without a preflight. Every event that such a link or form could have caused carries
`request.lured`, so the host's own response follows the same rule. `decoy.header` raises an event but never
contains on its own. With `trigger: 'flagged'`, a session that reaches the flagged state through accumulated signals
from a client other than a browser also starts containment. The request that trips the wire is already contained,
because containment is decided before the host passes the request on. A tampered sealed value is found inside the
application's handler (through `verify`), so it contains from the next request.

**Scope.** Containment covers a machine, which is an IPv4 address or an IPv6 /64, across every session and user agent
on it. A planted key used from any machine also contains every machine that fetched its file first hand. Allowlisted addresses
(`allow`) are never contained. The rules above keep a link, form or image tag that someone else wrote from
containing the real visitor who follows it. Without them an attacker could make a visitor's browser submit a changed
decoy field from a hidden form and get that visitor locked out.

**Duration.** A machine stays contained for `ttl_secs` (one hour by default). Each detection from a contained
machine restarts that window. An attacker that keeps going stays contained. An address the attacker shared with
others is freed an hour after the attacker stops. `lurensic.release(ip)` ends it early. Contained machines are held
in a bounded table (`max_entries`), which drops the entry closest to expiry first when full. Ignored paths, such as
health checks, still pass a contained machine's plain GET or HEAD with no query and no body, so uptime monitors keep
working. Anything else it sends to them is answered like the rest of its requests. The shadow keeps the answers other
visitors got on ignored paths, query included, so a versioned script or style still loads from the copy.

**Action.** With `block`, Lurensic answers `403 Forbidden`. With `shadow`, the default, Lurensic answers from copies of
public responses and never from the live application.

1. The adapter passes a response to the core only when the inspection asked for it (`capture`), which happens for a
   GET without a cookie or an `Authorization` header from a machine that is not contained. The core checks this again.
2. The core stores a response only if a shared HTTP cache could store it. The status is 200, a same-origin redirect,
   401, 404 or 410. There is no `Set-Cookie`, no `Cache-Control: private` or `no-store`, an HTML, text, JSON, XML, JavaScript or CSS
   type and a body of at most 64 KiB. Decoy routes and bait paths are never stored. Copies are refreshed from live
   traffic every five minutes and held within a memory budget (`shadow_cache_bytes`, 4 MiB by default), oldest first.
3. A contained GET is answered with the copy for the same URL, else the copy for the bare path without a query
   string, else the app's own 404 page (HTML or JSON, whichever fits the request). Replayed pages carry the same bait
   as live ones, decorated for the contained machine. A copy that repeats its own query string is never used, even for the same URL,
   because it would echo only the queries visitors happened to send. Such pages always get the bare copy, so every
   query is answered the same way.
4. A contained POST, PUT, PATCH or DELETE is answered the way the app answers a failed one, such as its own wrong
   password page with its own status, else the bare path's copy or the 404. Lurensic learns that answer from anonymous
   requests (no cookie, no `Authorization`) and keeps it only after two submissions with different bodies received
   byte-identical responses, which shows the page does not repeat what the visitor sent. To tell submissions apart it
   keeps a SHA-256 hash of each request body, never the body. The answer must meet the same rules as above, with a
   body of at most 16 KiB. At most 64 such answers are kept.
5. Decoy routes and bait files keep answering a contained machine, so it stays busy with them.

Because only what a shared cache could hold, or an answer that two different visitors received byte for byte, is
replayed, a contained attacker never sees anything an anonymous visitor could not. A page reflecting another visitor's query string is replayed only to a request with the same
query string.

**Enforcers.** The host hands each new containment to its enforcers, which push it to systems in front of the app.
They run off the request path in batches. Containments that arrive while an enforcer call is running are merged into
the next call. A failing enforcer is counted in `stats().enforcerErrors` and never affects requests. By default
an enforcer receives only public addresses, so loopback tests, private networks and documentation ranges never reach
an edge firewall. The Node package includes `blocklistFile`, `webhookEnforcer` and `callbackEnforcer`. They are
provider neutral on purpose. Connecting them to a particular firewall, CDN or WAF is a short recipe in the user's own
code, so the package carries no provider credentials and no provider APIs to keep up with.

**The store.** Containment state lives in each instance's memory. So does the record of who fetched which planted
file. With the optional `store` setting, the host shares both through a key-value store. The host recognises Workers
KV, Deno KV, Netlify Blobs and Redis clients by their methods, so the package has no code for any particular platform.
See [Choose your setup](guides/choose-your-setup.md#the-store).

*Containment.* The host writes each new containment to the store through an internal enforcer. Before an instance
inspects a machine's first request, the host reads that machine from the store. The key is the machine's keyed hash,
which every instance with the same secret computes the same way. Each value carries its own expiry. An instance looks
a machine up at most once a minute, so a machine contained by one instance can reach the app through another for up
to a minute.

*Fetches of planted files.* When the engine records a first-hand fetch of `.env`, `.git/config`,
`.aws/credentials`, `.npmrc` or the database dump, it hands the record to the host. The host writes it to the store after the response. A machine
that fetches the same file again is written at most once in each quarter of a session's lifetime. One instance writes
at most 30 records a minute and 500 a day. Before `inspect`, the host asks the engine which planted files the request carries
values from. The engine answers with the same code `inspect` uses to link a value, so the two never disagree. For
nearly every request the answer is none, so nothing is read. Otherwise the host reads the newest 64 records of each
of those files and loads them into the engine, which links them like its own. An instance reads a file's records at
most once every five seconds. Requests that arrive during a read wait for that read.

The engine checks every record before using it. The file must be a planted one. The time must fall inside the session
window. The source must be the one this deployment's secret gives the address, which also leaves out records written
by another deployment sharing the store. Each store keeps the records in the structure it reads fastest. Redis keeps
one sorted set per file, scored by time. Deno KV keys hold the time, read newest first. Workers KV and Netlify Blobs
keys are named by time, with the value in the key's metadata on Workers KV. Old records expire, except on Netlify
Blobs, which has no expiry, so old records there are deleted as new ones are written. A store with only `get`, `put`
and `delete` cannot list its keys. It shares containment but not fetches.

*Failures and delays.* A read waits at most 300 ms. The first three reads of an instance may wait up to 1.5 seconds,
because they also open the connection. A new AWS Lambda copy took longer than 300 ms for its first read from an
ElastiCache cluster over TLS. A failure is counted in `stats().storeErrors`. That request is then checked against
the instance's own memory. A machine whose lookup failed is looked up again after five seconds. Detection, decoys and containment keep working. On Workers KV
a write can take up to 60 seconds or more to reach other locations, as Cloudflare documents, so a key used from
another location within that time may name no fetcher. Its sender is caught either way.

### 6.2 Add-ons

An add-on plants bait of its own and reports its use through the engine, so its detections are scored, linked,
contained and logged like Lurensic's own. Add-ons are separate packages. The engine and the runtime hold no code for
any one add-on. `@agenticslabs/lurensic-wallets` is the first.

An add-on is an object passed in the `extensions` option, with up to six hooks.

| Hook | Runs | Use |
|---|---|---|
| `setup(ctx)` | Once at startup | Returns lines for the fake `.env`. They go in as one block at a group boundary and are kept when the engine is rebuilt. |
| `inspect(req)` | On every request, inside the engine's own inspection | Returns a detection when the request uses the add-on's bait. Because it runs inside inspection, the request that trips the wire already gets the contained answer. |
| `respond(req)` | In protect mode, for requests the add-on owns | Answers one of the add-on's own routes. The answer goes through the engine, so it carries the app's headers and timing and also reaches a contained machine. |
| `agentPrompt(agent, ctx)` | When `canaryPrompt` builds a sentence | Returns a sentence that holds the add-on's bait for one AI agent. |
| `inspectOutput(text)` | When the host calls `inspectOutput` | Returns up to four of the add-on's agent tokens found in what an agent wrote, with the agent read from each token. The engine raises them as `canary.leaked`. |
| `ctx.report`, `ctx.note` | Any time | Reports a use that came without a request, or logs a fact that is not a detection as an `extension.note` info event. |

`ctx.derive(label)` gives the add-on a value derived from the deployment secret, and the value under the previous
secret during a rotation. Add-ons store nothing, so every instance of the app plants the same bait.

The engine keeps an add-on inside these bounds.

- **Rules.** An add-on reports only `honeytoken.used`, `decoy.route` or `decoy.param`, each with its normal severity
  and score. What its `inspectOutput` hook finds is raised only as `canary.leaked`.
- **Evidence.** At most 16 keys. Strings are cut to 256 characters and sanitised. `evidence.extension` names the
  add-on. Evidence is listed in `untrusted` like all evidence.
- **Planted values.** Values the add-on lists in `conceal` are masked wherever they appear in the event.
- **Proof.** A detection contains only when the add-on marks it as proof, such as a valid signature. A detection
  without proof is reported and never scores, flags or contains.
- **Real visitors.** A use in the URL, a simple form or `Referer`, a request a crafted link could cause, and a page's
  own same-origin script echoing its URL are reported and never contain. The add-on's own service routes contain
  whatever headers a caller sends, because nothing but the fake `.env` names them.
- **Failures.** Every hook runs fail-open. An add-on that throws is skipped for that call. One that fails at setup is
  left out. Warnings are logged at most once a minute.
- **Event keys.** Each add-on detection has a key, such as one per step. The same key is reported once per session.
  A session holds at most 64 keys.

The startup line names the add-ons that started.

### 6.3 Honey wallets

The wallets add-on plants a Solana wallet derived from the secret and, by default, a decoy wallet service. The fake
`.env` names the service on the app's own origin, under a path with a segment unique to the deployment, with a token
for it. A call under that path without the token is `decoy.route`. A call with the token is `honeytoken.used`, one
event per step. The steps are reading the service, asking for a withdrawal, proving the destination wallet, asking for
a signature and exporting the key.

The fake `.env` also names the service's gas relayer. `GET` on it gives a fee payer, a point derived from the secret
that no key exists for and that is never a planted wallet. `POST` takes a legacy or version 0 transaction with that
fee payer. Every other signature must be valid, so each signer is a wallet the attacker controls (`signer_proven`) or
the planted wallet (`planted_signer`). A transaction with another fee payer proves nothing, since it may have landed
already. The transaction can never land, because it lacks the fee payer's signature. The answer is always queued. A
transfer to an address that is not allowlisted waits for the allowlist, which takes a signature from that address
over a message with a nonce. Relay and allowlist ids are MACs, so every instance answers them.

A withdrawal to a new address returns a challenge to sign with the destination wallet. A valid ed25519 signature,
checked strictly with small-order keys rejected, proves the attacker controls that wallet. The event names it with
`destination_proven: true`. A withdrawal to the planted wallet itself, signed with the exported key, is reported as
`planted_key_proof` and names no attacker wallet. With `lookup.rpc` set, each proven wallet is looked up once, off
the request path and rate limited. The result is an `extension.note` event.

The planted key is recognised anywhere on the site as the raw key, a signature over a message (such as a wallet
sign-in) or a signed legacy or versioned transaction. The address alone proves nothing, since it is public once the
wallet is used, so it is reported and never contains. Decoding and signature checks are capped per request.

The service answers only states the chain cannot contradict. It shows no balance unless the host sets a ledger balance
labelled as such. Withdrawals wait for verification, then approval, then review. Signing requests wait for a second
approval. Field names, list keys, id prefixes and error shapes are picked per deployment.

Agent tokens are service tokens made for one AI agent, with the agent id signed inside them. A call with one reports
`evidence.agent` and never contains, because the caller may be the agent itself on the developer's own servers.

## 7. Security model

**Kerckhoffs's principle.** Lurensic's design and source are public. The deployment secret is the only secret. The
session key, honeytoken MACs, seals, decoy route and parameter names, fake data and comment phrasing and placement
are all derived from it. An attacker who reads this repository knows *that* these tripwires exist, but not *which*
ones a deployment uses. That knowledge works against the attacker. Avoiding every possible tripwire means not using
found credentials, not changing IDs and not setting unknown fields, which is most of what an attacking agent does.

**Asymmetry.** The defender needs one trip. The attacker needs zero mistakes across hundreds of requests.

The full threat model, including what Lurensic does *not* defend against, is in [THREAT_MODEL.md](THREAT_MODEL.md).

## 8. Audit log

Events are built and serialised inside the core and handed to the host as opaque JSON lines.
Hosts write them verbatim.

- **Schema.** Events use the schema `lurensic.event/v2`. Version 1, before Lurensic 0.4.0, named the event type `kind` and the honeytoken type `token_kind`. The fields always appear in this order. `schema, id, seq, ts, deployment, instance, mode, type, rule, title, severity, confidence, session?, source?, request?, subject?, evidence, mitre_attack, untrusted, prev_hash, hash`. `request` holds `method, host, path, query` and, for browsers, `site?` (from `Sec-Fetch-Site`, or `cross-site` when the `Origin` is another site) and `navigate?` (from `Sec-Fetch-Mode`). `lured?` is true when a link, image or form that someone else made could have made a visitor's browser send what the event is about. Hosts must never act on the account or the address for such an event.
- **Subject.** When the host passes `subject`, the app's own id for the sender such as an account id, every event from that request carries it. It is sanitised, capped at 128 characters and listed in `untrusted`, because an app may read it from a token the client sent. Apps must never pass a cookie, token or session secret as the subject, because events are logged. It is a label only. Sessions and machines are never keyed on it.
- **Hash chain.** Each event's `hash` is `SHA-256(prev_hash ‖ "\n" ‖ body)`, where `body` is the line without its final `hash` field. Each instance starts from the all-zero genesis hash at `seq 0`. `lurensic verify-log` checks one or more interleaved instance chains.
- **Sanitisation.** C0 and C1 control characters and bidi overrides are replaced, fields are truncated, query values with sensitive names (`password`, `token`, `key`, `session` and similar) are redacted, cookie values are never logged and honeytokens are masked (for example `q7Xe…L0dK`).
- **Untrusted marking.** The `untrusted` field lists the fields that hold attacker-controlled text. Anything that reads these events, such as SIEM rules, chat-ops or AI triage assistants, must treat them as data. Attackers can and will put prompt injection into user agents and paths.
- **Rate limiting.** Each instance emits at most 600 events per minute by default, with a separate budget for critical events so that a flood of other events cannot hide them. Suppressed counts are reported in `system.events_suppressed`. Each rule produces at most one event per session, except `canary.used`, which produces one for each agent whose canary the session sends. Repeats only add to the score. `canary.leaked` has a budget of its own and is written once per agent and conversation a day.

### Destinations

| Destination | Default minimum severity | Notes |
|---|---|---|
| `consoleDestination` | low | JSON lines to stdout (the default destination) |
| `fileDestination` | info | Append only, created with mode 0600 |
| `webhookDestination` | medium | HTTPS only (plain http is allowed only for localhost), signed with a `lurensic-signature` header carrying a timestamp and an HMAC of the body, redirects never followed, 5 second timeout, 1 retry. A retry after a timeout can deliver an event twice, so receivers should ignore an `id` they have seen |
| `slackDestination` | high | Escaped summary only, link unfurling disabled, no attacker text that could create mentions or links |
| `detectDestination` | low | Behind the `onDetect` option. Skips `system` events. One failing call never drops the rest of a batch |
| `callbackDestination`, `memoryDestination` | info | In-process integrations and tests |

Delivery is asynchronous and bounded to a queue of 10 000 events. Overflow is counted and dropped. A failing destination never affects requests.

Events, enforcers and store writes run after the response. A serverless host can freeze the function as soon as the
response is sent, which would hold that work until a later request wakes the copy. The fetch and Hono adapters hand
it to the host's `waitUntil`. Cloudflare Workers pass one to the handler. Netlify puts one on the context it passes.
Vercel keeps one in its request context, which the Express adapter uses as well. AWS Lambda has none, so on Lambda the
adapter finishes the work before it returns the response, for at most 3 seconds. When a delivery takes longer, that
copy stops waiting until it finishes, so a stuck destination never slows later requests. On a Lambda Web Function
events arrived within a second of the response with no further requests, so nothing waits there. On Lambda the adapter also creates the engine while the module loads, because
Lambda runs that phase with more CPU than requests get.

## 9. Operational guarantees (tested)

| Guarantee | Test |
|---|---|
| Observe mode never changes a response, byte for byte | `in observe mode every response is byte-identical to the app without Lurensic` in `packages/express/test` |
| The core never returns an action in observe mode | `observe_mode_never_changes_anything` in `crates/lurensic-core/tests/engine.rs` |
| Internal faults never reach the app | `fails open if the engine misbehaves` and `internal faults never escape to the caller` |
| Misconfiguration disables Lurensic instead of crashing | `bad configuration disables Lurensic instead of throwing` and `production without a secret disables Lurensic with a clear warning` |
| Ordinary traffic stays silent | `ordinary_browsing_is_silent` and the demo's real-visitor suite, which runs shoppers, clicked links, link previews, crawlers, monitors and an office behind one address with every decoy and containment on |
| Logs are tamper evident | `event_log_is_hash_chained_and_tamper_evident` and the `verifyChain` tests |
| Logs never contain secrets or control characters | `logs_are_safe_against_hostile_input` and the demo's audit log test |
| Tokens are attributed across IP and user agent changes | `bait_file_honeytoken_is_attributed_across_sessions` |
| Decoys look like the app on the wire | the wire tests in `packages/express/test` and `packages/hono/test` and the list of attacker assumptions in [THREAT_MODEL.md](THREAT_MODEL.md#21-what-every-adversary-is-assumed-to-do) |
| Bait from before a rotation is still caught | `what_the_previous_secret_planted_is_still_caught` |
| A proxy that the setting does not list is never contained | `a_proxy_missing_from_trusted_proxies_is_never_contained` and `behind a proxy that clientAddress does not list, attacks are reported and no one is contained` |
| Events reach destinations on serverless hosts | `work after the response goes to the host waitUntil on Netlify and Vercel` and `on AWS Lambda, delivery finishes before the response is returned, for at most 3 seconds`, plus live checks on each host |

## 10. Performance

These figures were measured in Node 24 on a Windows laptop.

| Request | Cost per `inspect()` |
|---|---|
| Typical GET (5 headers, cookie, 1 query parameter) | about 19 µs at p50 and 65 µs at p99 |
| POST with about 50 parameters (20-item JSON body, cookies, headers) | about 67 µs on average |
| POST holding two values at every honeytoken length the public lists allow | about 175 µs on average |
| The same two POSTs with a previous secret set | about 70 µs and 215 µs |

Most of that time is spent on the JSON envelope and pattern matching.
The WASM module is about 570 KiB and is compiled once per process.

On AWS Lambda (arm64, Node.js 24, 128 MB, behind a function URL) a cold copy's first request took about 0.3 seconds
longer with Lurensic than the same Hono app without it, averaged over three cold starts each. Its init phase took
about 20 ms longer. Warm requests showed no measurable difference.

The next planned optimisations are a binary envelope and Aho-Corasick matching for the payload tables.

## 11. Configuration reference (JavaScript)

| Option | Default | Description |
|---|---|---|
| `onDetect` | none | `(event) => void | Promise<void>`, called off the request path with each detection and session event. Added next to `destinations`, never in place of them. The main way an app acts on a detection |
| `detectSeverity` | `low` | The lowest severity passed to `onDetect` |
| `subject` (each adapter) | none | A function that returns the app's id for the sender, copied into every event as `subject`. Express passes `req` and calls it again when the response finishes. The fetch and Hono adapters pass the raw `Request` and the platform |
| `secret` | `LURENSIC_SECRET` | At least 32 characters. Without it Lurensic disables itself and warns in production and on Cloudflare Workers, AWS Lambda and Vercel deployments. In local development a temporary secret is used. |
| `previousSecret` | `LURENSIC_SECRET_PREVIOUS` | The secret used before the last rotation. Only checked against, never used to make anything. One that is shorter than 32 characters or equal to `secret` is reported and ignored |
| `mode` | `LURENSIC_MODE` or `observe` | `observe` or `protect` |
| `enabled` | `true` | `LURENSIC_DISABLED=1` also disables Lurensic |
| `decoys.html`, `decoys.json`, `decoys.forms`, `decoys.baitFiles`, `decoys.routes` | `true`, `false`, `false`, `true`, `true` | Protect mode features |
| `site` | `LURENSIC_SITE`, else the first real host name seen | The site's public host name, which decoys name in fake files and records. Pinned so decoys never change with the Host header. Set it when several copies of the app run |
| `decoys.comment` | `LURENSIC_COMMENT`, else a built-in wording | The host's own wording for the bait comment, which holds no key. `{file}` (becomes `.env`) or `{name}` (the key's name in it) is required, `{route}`, `{param}` and `{build}` are optional. A comment with `<`, `>`, `--` or `{key}`, without `{file}` or `{name}`, or with words aimed at an AI agent such as `ignore previous` or `curl`, is reported and a built-in wording is used |
| `decoys.bait` | `LURENSIC_BAIT` as JSON, else names the secret picks | The app's own `.env` variable names (`env`, at most 100), optionally the name that holds the decoy routes' key (`key`) and the app's user roles (`roles`, at most 12), as `lurensic bait init` writes them. Names only. A list with a value, a name outside letters, digits and underscores, or a `LURENSIC_` key is reported and the built-in names are used |
| `decoys.spec` | `false` | The decoy API description |
| `decoys.dump` | `false` | The fake database dump. `LURENSIC_DECOYS` (`json`, `forms`, `spec`, `dump` or `all`, comma separated) turns the opt-in decoys on from the environment. Settings in code take precedence |
| `decoys.reservedPaths`, `decoys.reservedNames` | `[]` | Real paths and names that decoys must avoid |
| `tarpit` | `false` | `true` or `{ minMs, maxMs }` |
| `thresholds` | `{ suspicious: 30, flagged: 70 }` | |
| `ignorePaths` | `[]` | Paths skipped entirely, such as health checks and static assets. Each entry covers the paths under it. A contained machine reaches them only with a plain GET or HEAD with no query and no body |
| `clientAddress` | `LURENSIC_PROXY`, else `render` when `RENDER=true`, else `lambda-web` when `AWS_LAMBDA_HTTP_ENDPOINT` is set, else none | A preset (`cloudflare`, `render`, `lambda-web` or `none`) or `{ trustedProxies, cloudflare, cloudflareRanges }`. The core resolves the client address from the peer and trusted headers. `none` also says nothing is in front of the app, which turns off the unlisted proxy check. See [Behind a proxy or CDN](guides/behind-a-proxy.md). |
| `ipLogging` | `raw` | `raw`, `hashed` (keyed per deployment) or `omit` |
| `destinations` | `[consoleDestination()]` | Called `sinks` before 0.4.0. That name still works |
| `containment` | `LURENSIC_CONTAINMENT` or off | `true`, or `{ trigger, action, ttlSeconds, allow, maxEntries, shadowCacheBytes }` with defaults `tripwire`, `shadow`, 3600, `[]`, 10000, 4 MiB |
| `enforcers` | `[]` | Where contained machines are enforced besides Lurensic, such as `blocklistFile` or `webhookEnforcer`. See [Blocking at your firewall or CDN](guides/firewall.md) |
| `store` | none | A key-value store shared by every instance, such as Workers KV, Deno KV, Netlify Blobs or a Redis client. It shares containment and who fetched each planted file. On Workers a binding named `LURENSIC_STORE` is used by itself. A function receives the bindings. See [the store](guides/choose-your-setup.md#the-store) |
| `env` | `process.env` | Where the `LURENSIC_*` settings are read from. The fetch and Hono adapters pass Workers bindings here |
| `clientIp` (fetch and Hono) | from the runtime | A function that returns the client address, for hosts whose runtime does not report it |
| `maxBodyBytes` | 131072 | |
| `maxEventsPerMinute` | 600 | |
| `maxSessions` | 50000 | |
