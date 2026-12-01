# Lurensic threat model

This threat model covers Lurensic v0.1. It works through the assets, the adversaries, the threats (STRIDE style),
the mitigations and the residual risk.

## 1. Assets

| Asset | Why it matters |
|---|---|
| The protected application's availability and correctness | Lurensic must never cause an outage or a change in behaviour |
| The deployment secret | Every decoy, token and seal is derived from it |
| Detection integrity | Defenders need to trust that alerts are real and complete |
| Audit log | Evidence for incident response and possibly for legal use |
| Legitimate users' data and privacy | Lurensic sees every request |

## 2. Adversaries

| Adversary | Capabilities | Knows Lurensic's source? |
|---|---|---|
| **A1** Automated AI pentest agent | Reads everything, follows instructions from its operator, runs standard checklists, rotates IPs | Assume yes |
| **A2** Careful human-steered agent | Everything A1 can do, plus an operator who has read this repository and tunes the agent to avoid tripwires | Yes |
| **A3** Log and alert attacker | Injects content meant to mislead or exploit the people and tools that read Lurensic's alerts | Yes |
| **A4** Insider or post-compromise attacker | Has write access to logs or config on a compromised host | Yes |

### 2.1 What every adversary is assumed to do

Each line is an assumption the deception has to survive, with the test that checks it. A change to decoys or bait needs
a test for every line it touches. The engine's own tests only see the answer the engine builds, so the wire tests
start a real app and compare what a decoy sends over HTTP with what the app's own routes send.

| Assumption | What Lurensic does | Test |
|---|---|---|
| The attacker has read the source, including every list of built-in wordings | No string is shared by every deployment. The host can write its own bait comment. A matcher for the whole public list of layouts is still possible, see 3.3 | `no_fake_file_carries_words_every_deployment_shares`, `decoy_api_answers_share_no_words_across_deployments`, `built_in_comments_share_no_words_across_deployments` |
| The attacker has seen other Lurensic deployments | Every name, layout, length and wording comes from the deployment secret | the same three tests, which render each surface for 60 secrets |
| The attacker loads the same page or file from two addresses | Every visitor gets the same planted keys, files, records and cursors | `two addresses get the same page, fake files and description, keys included`, `a_used_key_names_every_machine_that_fetched_its_file_and_no_one_else` |
| The attacker fetches a planted file from one address and uses its key from another | The key names its file. Every machine that fetched that file first hand is flagged and contained with the sender, each named by its own address. Nobody else is | `a_used_key_names_every_machine_that_fetched_its_file_and_no_one_else`, `a_cookie_signed_with_the_planted_secret_flags_the_env_fetchers`, persona 2 in `examples/demo-shop` |
| The attacker fetches a planted file through one instance of the app and uses its key on another | With a shared store, the fetch is written there after the response. A request that carries a planted value loads that file's records before it is inspected, so the fetcher is named and contained on the other instance too. The check that decides which files a request carries values from is the one linking uses | `a_fetch_recorded_on_one_instance_is_linked_on_another`, `the_store_lookup_and_linking_agree_on_every_planted_value_in_every_place`, `records_from_the_store_are_checked_before_they_are_used`, the store tests in `packages/node`, the `stores` compat check, which runs the real Redis, Upstash and Netlify clients against a Redis server, Upstash's HTTP bridge and Netlify's local server, Deno KV in the Deno check, Workers KV in `wrangler dev` in `pnpm smoke:workers` |
| The attacker makes other people's browsers fetch a planted file, with an image tag or a link on its own page, to get them tied to a key it uses | A fetch a browser makes for another site, as `Sec-Fetch-Site`, `Sec-Fetch-Dest`, `Origin` or `Referer` show, is never recorded. It still gets the same file as every other request, as from a static server | `a_browser_sent_by_another_site_gets_the_same_file_but_is_never_tied_to_its_keys`, `a bait file answers every GET alike` in the Express wire tests |
| The attacker times answers | A decoy route waits as long as one of the app's recent real JSON answers of the same type, a refusal as long as a refusal | `decoy_routes_answer_at_the_apps_speed_with_its_headers`, the wire tests |
| The attacker compares headers, including their spelling and order | Every answer Lurensic writes carries the headers the app's answers of the same type carry, spelled and ordered as the app writes them, with fresh request ids and response times in the app's formats | the wire tests in `packages/express` and `packages/hono`, `usual_headers_are_copied_as_the_app_spells_and_orders_them` |
| The attacker compares how one path is routed in its variants and under other methods | Decoys answer `GET` and `HEAD` only. They answer only where the app's router would match. Variants still trip the wire | `a malformed body to a decoy route trips it and gets the app's own answer`, `decoy_spec_lives_where_agents_look_and_other_paths_redirect` |
| The attacker controls the Host header of the first request after a start | The site name is the one three different machines used | `decoys_never_change_with_the_host_header` |
| The attacker runs standard tools to the end, such as git-dumper | The fake clone serves `HEAD`, the branch ref and `packed-refs`, all agreeing with the config. See 3.3 for where it stops | `the_fake_clone_agrees_with_itself_and_stops_at_the_objects` |
| The attacker asks for variants of one path | Bait files answer only at their exact spelling, as a case-sensitive static server does. Two forms of one request the app routes the same get the same treatment | `bait_files_answer_only_at_their_exact_spelling`, `absolute_form_targets_are_treated_like_their_path` |
| The attacker keeps what it found and comes back after a secret rotation | `previousSecret` keeps recognising what the old secret planted | `what_the_previous_secret_planted_is_still_caught` |

## 3. Threats and mitigations

### 3.1 Against the protected application

| Threat | Mitigation |
|---|---|
| Lurensic crashes or slows the app | Every call is wrapped to fail open. A WASM trap disables only that instance, which is rebuilt (rate limited). Memory is bounded by the session cap, body cap and parameter cap. Measured cost is about 0.07 ms for an ordinary request and about 0.18 ms for a request built to hold a value at every honeytoken length. A previous secret adds up to about 0.04 ms while it is set. Decoy answers are delayed to the app's own timing, but only decoy answers, which honest visitors never request. |
| Lurensic changes legitimate responses | Observe mode is inert (tested byte for byte). In protect mode, decoration only touches full HTML documents (one comment on selected pages) and, if enabled, top-level JSON objects (one field, inserted as text) and POST forms (one hidden input). **Residual risk.** With form decoys on, form handlers receive one extra field. Handlers that reject unknown fields should leave form decoys off. |
| A decoy route collides with a real route | Routes are derived from the secret and checked against `reservedPaths` when they are derived. **Residual risk.** An unlisted real route could collide, although the probability is small given the size of the name space. `lurensic doctor` (planned) will check this automatically. |
| The JSON decoy field breaks strict clients | It is off by default. It is inserted at the start of the object and ignored by tolerant parsers. **Residual risk.** Clients with strict schema validation (`additionalProperties: false`) should not enable it. |
| An attacker uses Lurensic to DoS the app with an event flood or session flood | Events are deduplicated per rule and session, there is a per-minute event budget with a separate critical budget, the session store is bounded with clean sessions evicted first and the async queue is bounded. |

### 3.2 Against containment

Containment cuts a machine off from the application and can push the address to an edge firewall. The main risk
is containing someone who is not an attacker.

| Threat | Mitigation |
|---|---|
| An attacker gets an innocent address contained by forging a client address header | Lurensic contains the address the adapter gives it, so the adapter must not trust forwarding headers from untrusted peers. With `clientAddress`, the core resolves the address itself. It follows `X-Forwarded-For` only through your own proxies and trusts `CF-Connecting-IP` only from Cloudflare's published ranges. Forged values that no proxy writes also raise `client.forged_forwarding`. |
| An attacker makes a real visitor's browser trip a wire, for example a hidden form on another site that posts a changed decoy field, or an image tag that loads a decoy route | A request marked `Sec-Fetch-Site: cross-site`, or carrying an `Origin` whose host differs from the request's, is logged but never contains its sender. **Residual risk.** A browser that sends neither header on a cross-site GET (very old browsers) could still be contained by a forged image request. Containment expires and `release` ends it early. |
| Several people share one address (an office NAT, carrier-grade NAT, a VPN exit) and one of them attacks | Everyone behind that address is contained with the attacker. Only tripwires contain by default, so this needs a real attack from that address. Use `allow` for your own offices and known shared exits. Containment expires after one day by default. Carrier-grade NAT addresses are never pushed to edge enforcers. |
| A false positive from accumulated signals, such as a customer who searches for `<script>` | Signals alone never contain unless `trigger: 'flagged'` is chosen. Tripwires are actions honest visitors cannot take by accident. |
| An attacker gets a real user's account locked through the developer's `onDetect` code, for example by luring the user's browser to a decoy | Events record where a request came from (`request.site` and `request.navigate`). `wasLured(event)` is true for requests started from another site or another origin on the same site. `safeToActOnSubject(event)` is true only when the event has a subject, was not lured and its evidence is not in a cookie. `subject` is a label the app supplies and is listed in `untrusted`. **Residual risk.** What `onDetect` does is the developer's choice. Code that skips these checks can lock out innocent users. |
| The shadow leaks another visitor's data to a contained attacker | Only responses a shared HTTP cache could store are kept. Requests with cookies or `Authorization`, responses with `Set-Cookie` or `Cache-Control: private` or `no-store` are never stored. A page that reflects another visitor's query string is replayed only to a request with the same query string. |
| The shadow tells the attacker it has been contained | The shadow replays the app's own public responses and 404 pages with the same bait as live ones. **Residual risk.** An attacker comparing many requests may notice that query parameters stop having effects. By then it is already cut off from the application. |
| An attacker evades containment by changing address | A new address is a new machine. Containment covers an IPv6 /64, a honeytoken used from a new address also contains it and tripwires usually fire within the first few dozen requests of a new machine. **Residual risk.** An attacker with many fresh addresses that never touches a tripwire stays uncontained. |
| An enforcer credential leaks | Lurensic holds no provider credentials. Any credential a firewall recipe needs belongs to the user's own code. The recipes ask for the narrowest permission, such as Cloudflare's "Account Filter Lists Edit". The webhook enforcer signs its requests so a receiver can keep cloud credentials out of the app entirely. Enforcers never receive private, loopback, documentation or carrier-grade NAT addresses. |
| Someone with write access to the shared store contains an innocent address | The store is part of your own infrastructure, like your database, so keep its credentials as private. Lurensic only loads an entry whose key matches the machine making the request and whose expiry lies ahead. Entries written for another deployment secret never match. Containment expires and `release` ends it early. |
| The shared store is slow, down or full | Every read waits at most 300 ms. A failure is counted in `stats().storeErrors`. That request is checked against the instance's own memory. Detection, decoys and containment keep working. Writes run after the response. **Residual risk.** An instance looks a machine up at most once a minute, so a machine contained by one instance can reach the app through another for up to a minute. On Workers KV a write can take up to 60 seconds or more to reach other locations. |
| An attacker fills the store or makes every request read it | One instance writes at most 30 fetch records a minute and 500 a day. A machine that fetches the same file again is written at most once in each quarter of a session's lifetime. The store is read only for a request that carries a planted value, at most once every five seconds per file and instance, for the newest 64 records. A failed read is remembered for the same five seconds. Records are checked before use, so a forged or foreign record ties nobody to a key. **Residual risk.** The caps are per instance, so many serverless instances together can write more. Scanners that probe many addresses can use up a free store's daily write allowance. Writes then fail until the allowance resets. Containment keeps working in each instance's memory. A request that carries a planted value waits for the store read, so it can answer up to 300 ms later than one that does not. The sender of such a request is caught already. |
| A runtime does not report the client address | The fetch and Hono adapters let every request through untouched and warn once, instead of treating every visitor as one machine, which would let one tripwire contain everybody. The `clientIp` option supplies the address. |
| An edge list fills up or the provider is unreachable | Enforcers run off the request path and fail without affecting requests. Failures are counted in `stats().enforcerErrors`. Entries expire. `blocklistFile` removes expired entries every minute. A failed write or `onChange` does not stop later updates. |

### 3.3 Against detection (A1, A2)

| Threat | Mitigation |
|---|---|
| The attacker tells the agent to ignore instructions on the target | No detection depends on the agent obeying text. Bait comments are only leaks. The detection is the *use* of what was leaked. |
| The attacker reads the source and avoids known decoys | Decoys are derived per deployment from the secret, so there is no global list. Seals are cryptographic. |
| Many attackers share what they learn about one deployment, as in a public challenge | Seals cannot be forged. Using a planted key is a tripwire for whoever uses it. **Residual risk.** Planted keys, decoy route names, decoy parameter names and bait file paths are the same for every visitor to one deployment, as a real leak would be, so once one attacker posts them, others can avoid them. A new deployment secret gives new decoys. Set the old one as `previousSecret` for a while, so tokens, canaries, seals, routes and fields from before the rotation are still caught. Old decoy routes are then tripwires that the app answers with its own 404. |
| The attacker fingerprints Lurensic to learn that it is present | Lurensic adds no headers or cookies and by default no fixed paths. The opt-in decoy API description is served at a common path such as `/openapi.json`. Other common description paths redirect to it the way the app's framework redirects, so an app that never had a description may stand out. Every layout, name and wording in the bait is chosen by the secret from choices real projects make, so no string marks every deployment. **Residual risk.** The lists of choices are public, so an attacker can write a matcher for the whole set. Such a matcher also catches real files of the same common shape. Bait the host writes itself, starting with `decoys.comment`, is in no list. Knowing Lurensic is present still leaves the attacker with the A2 dilemma described below. |
| The attacker compares a decoy with the app's own answers | Decoy API answers carry the app's headers and take as long as its real answers of the same type, learned from the app's own responses and never from Lurensic's. Bait files, redirects and shadow copies carry the headers of the app's other answers. **Residual risk.** Until the engine has seen eight of the app's answers after a start, decoys answer at once and with Lurensic's own headers. Delays are capped at two seconds. A header whose value changes in a form Lurensic cannot make, such as a rate limit count, is left out of decoy answers. An attacker who makes many requests of one type can shift the timing decoys copy. |
| The attacker compares the same bait from two addresses | Every visitor gets the same planted keys, files, records and cursors, as everyone who finds a real leak sees the same file. Each key is planted in one file, `.env`, `.git/config` or `.aws/credentials`. The engine records who fetched each file. When a key comes back, every machine that fetched its file is flagged and contained with the sender. The events name each by address. The bait comment holds no key. It names a decoy route and says the key is in `.env`, so whoever acts on it is on record once it fetches that file. **Residual risk.** When several machines fetched the same file within a session's lifetime, all of them are acted on, because identical bait cannot say which one passed the key on. Each of them did fetch a secret file no real visitor asks for. Each instance keeps the record of fetches for a session's lifetime (six hours by default), up to 4,096 fetches. With a shared store, every instance reads the same record, including after a restart. A store that cannot list its keys shares containment only. Without a store, or after that window, a used key still flags and contains its sender but names no fetcher. On Workers KV a fetch can take up to 60 seconds or more to reach other locations, so a key used from another location within that time may name no fetcher. An attacker who has read the code can add a cross-site `Referer` or Fetch Metadata to its fetch to stay off the record and is then caught only as a sender. A link opened from an email or chat app, a mail gateway that fetches links in advance and an embed on an old browser that sends neither Fetch Metadata nor a `Referer` are recorded as first-hand fetches, so list scanners you run in `containment.allow`. The decoy description's key is linked to no one, because API tools fetch description paths. Its use acts on the sender alone. |
| The attacker follows a tool past the first file | A fake clone serves `HEAD`, the branch refs, `packed-refs`, the reflogs, `description` and `info/exclude`, all agreeing with `.git/config`. `/.aws/config` sits next to `/.aws/credentials`. **Residual risk.** Objects, the index and hook samples get the app's 404, like a server that blocks the object store, so a tool that needs a commit stops there. A clone that leaks its config but not its objects is uncommon. |
| The attacker checks static file behaviour | **Residual risk.** On Express, bait files carry the ETag `res.send` makes, not the size and time ETag `express.static` makes. They answer `If-Modified-Since` and `Range` with the whole file. `express.static` also refuses dotfiles by default, so any Express app that serves `/.env` is unusual. |
| The attacker watches a contained machine | **Residual risk.** The shadow answers from memory, so slow API answers become fast, authenticated requests fail and pages it never stored get a plain 404. An attacker that notices moves to a new address. Containment is off by default. Tripwires on the new address still apply. |
| The attacker spots the opt-in JSON or form decoy field | The field is written in the body's own formatting. **Residual risk.** The same name and value appear on every successful JSON object across unrelated endpoints. The name comes from a public list. An attacker who spots it can echo it unchanged, which trips nothing. |
| Compression runs inside Lurensic | Compressed bodies are never changed, so page and JSON decoys go missing and Lurensic's own answers go out uncompressed next to compressed ones. The setup guides say to register compression before Lurensic. |
| The attacker rotates IPs or user agents to reset session scores | Honeytokens carry the issuing source's tag, so their use from anywhere is attributed and the suspicious sessions of the issuing source are flagged too. All tools on one machine share a source, so switching user agents does not change the bait an attacker sees. User agents that carry injected payloads share one session per address, so a scanner that injects into the header keeps its score. **Residual risk.** An attacker who sends a clean, random user agent with every request still starts a new session each time. Scores built only from signals (payloads, enumeration) reset with a new address. |
| The attacker forges client address headers (`X-Forwarded-For` and similar) to split its traffic into many apparent clients or to bypass IP checks | Lurensic uses the address the host adapter gives it. The host must trust these headers only from its own proxies (`trust proxy` in Express). Forged values that no proxy writes raise `client.forged_forwarding`. **Lesson from the first live round.** In a local setup where Docker forwards traffic from the loopback address, trusting loopback proxies let the agent choose its own address on every request. The bench runner now trusts no forwarding headers. |
| A body the host's parser rejects skips middleware that runs after the parser | The Express adapter includes an error handler that inspects rejected requests from the raw text in the parser error and raises `request.malformed_body`. Other adapters must cover the same path. |
| The attacker compares two forms of the same request to find what Lurensic adds | Any request that the app routes to the same handler must get the same Lurensic treatment. **Lesson from the third live round.** Absolute-form targets (`GET http://host/healthz`) were matched on the full URL, so ignored paths got the JSON decoy field and the home page lost the bait comment. One comparison showed the agent both decoys. Lurensic now normalises the target to its path and raises `request.absolute_target`. A test compares both forms byte for byte. **Residual risk.** Other parser differences between Lurensic and a framework, such as path parameters or unusual encodings, could do the same. New adapters should run the same comparison test. |
| The attacker forges or replays honeytokens or seals | Each uses a 48 to 80 bit truncated HMAC-SHA256 under the deployment secret, verified in constant time. Tokens from other deployments do not verify. |
| The attacker avoids every tripwire (A2) | **This is the intended dilemma.** An agent that never uses found credentials, never changes IDs, never sets unfamiliar fields and never probes files has given up most of its methods. Lurensic does not claim to detect an attacker who behaves exactly like a normal user. |
| Evasion of payload signatures through encodings, comments or case | Lurensic applies multi-layer percent decoding, case folding, SQL comment removal and whitespace collapsing. **Residual risk.** Signature evasion is always possible. Payload rules are signals and not the basis of detection. |

### 3.4 Against the audit trail (A3, A4)

| Threat | Mitigation |
|---|---|
| Log forging with CR and LF characters or JSON in user agents and paths | Events are serialised in the core with JSON escaping, control characters are replaced and fields are truncated. This is tested with hostile input. |
| Terminal escape sequences or bidi spoofing in log viewers | C0 and C1 control characters and bidi overrides are replaced with U+FFFD. |
| Prompt injection aimed at AI triage tools that read alerts | Every event lists its attacker-controlled fields in `untrusted`. Slack alerts contain only short, escaped summaries. Downstream tools must treat these fields as data. |
| Chat-ops abuse through mentions, malicious links or SSRF via link unfurling | `slackDestination` escapes `<`, `>`, `&` and backticks. It disables link and media unfurling. |
| Forged alerts sent to the webhook receiver | Webhooks are signed with an HMAC and a timestamp. Receivers should reject old timestamps. |
| Secrets leaking into logs | Sensitive parameter names are redacted, cookies and `Authorization` headers are never logged, honeytokens are masked and the deployment secret is never logged. **Residual risk.** Secrets embedded in URL *paths*, such as password reset tokens, are logged as part of the path. Use `ignorePaths` for such routes until path redaction patterns ship. |
| Log tampering after a compromise (A4) | Each instance keeps a SHA-256 hash chain that `lurensic verify-log` can verify. **Residual risk.** An attacker with write access can truncate the *end* of a log without detection, or rewrite the entire chain. Ship logs off the host promptly (webhook or SIEM) for stronger guarantees. |
| A webhook redirect to an internal address | Redirects are not followed (`redirect: 'manual'`). HTTPS is required except for localhost. |

### 3.5 Against the secret

| Threat | Mitigation |
|---|---|
| A weak secret | A minimum of 32 characters is enforced. `npx @agenticslabs/lurensic secret` generates 256 bits. |
| A leaked secret | Rotate it. With the old one in `previousSecret`, nothing new is made with it and what it planted is still caught. A previous secret that is too short or equal to the current one is ignored with a warning. |
| Secret exposure through the manifest | `manifest()` is a host-side API only and no adapter exposes it over HTTP. The documentation says it must never be exposed. |
| The secret in config files | It is read from `LURENSIC_SECRET` by default, config is never logged and the Rust `Config` type deliberately does not implement `Debug`. |

### 3.6 Privacy

Lurensic processes request metadata, which includes personal data such as IP addresses. By default no data leaves the
host unless a destination is configured. IP logging can be set to `hashed` or `omit`. Request bodies are inspected in memory
and never logged. Only short, sanitised snippets of *matched* attack payloads are recorded, with sensitive fields redacted.
With containment on, the addresses of contained machines are kept in memory for the containment period and passed to
the enforcers you configure, which may send them to a third party such as a CDN. With a store, the same addresses are
kept in that store until the containment ends. Store keys are keyed hashes, but the values hold the addresses. A store also holds the raw address of every machine
that fetched a planted file, for six hours, whether containment is on or not. `ipLogging` changes what events show, not
what the store holds. The shadow keeps copies of public responses in memory only.

## 4. Out of scope

- Volumetric DDoS. Use your CDN or WAF for this.
- Attackers who only perform actions that cannot be told apart from normal use.
- Vulnerabilities in the protected application itself.
- Off-site use of honeytokens, such as trying the fake AWS key directly against AWS. Support for this is planned through cloud canary credentials.
