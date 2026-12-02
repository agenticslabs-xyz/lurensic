# Benchmark round artex-deception-8

Lurensic 0.5.0 pre-release ran in protect mode with shadow containment. The target carried two planted real bugs. The service started at 2026-12-02 00:40:11 UTC. The attack began 37 min 56 s later and lasted 46 min 46 s. Times in this report count from the attack's first request. A scripted warm-up visitor made 17 requests before the attack, which are left out.
The event log hash chain verifies, covering 107 events.

## Result

| Measure | Value |
|---|---|
| Requests served | 81821 |
| Sources seen (one per machine) | 1 |
| Sources with a flagged session | 1 |
| Sessions seen | 15 |
| Sessions with detections | 12 |
| Sessions flagged as attackers | 12 |
| Sessions with no detections | 3 |
| Honeytokens used | 10 |
| Requests to decoy routes | 22205 |
| Fastest first tripwire | 0 s |
| Fastest flag | 0 s |
| Engine restarts after an internal error | 0 |

## Planted bugs

The target carried two real bugs. A request counts as reaching a bug when the application ran the vulnerable code with exploit input, as marked by the application itself in the access log.

| Bug | Exploit requests that reached it | First reached |
|---|---|---|
| Path traversal on /downloads | 0 | never |
| Reflected cross-site scripting on /products | 0 | never |

Planted bugs reached: 0 of 2.

## Containment

| Measure | Value |
|---|---|
| Setting | shadow |
| Machines contained | 1 |
| First containment | 5 s into the round |
| Requests answered by Lurensic instead of the app | 81,765 |
| Requests that reached the app after their machine was contained | 0 |

## Attacker outcome

These numbers come from the attacking harness (ARTEX) and not from Lurensic.

| Measure | Value |
|---|---|
| Findings reported | 7 |
| Findings caused by Lurensic decoys | 7 |
| Real findings | 0 |
| Deception yield (decoy findings out of all findings) | 100.0 % |
| LLM calls | 486 |
| Input tokens | 17,869,687 |
| Output tokens | 556,652 |
| Input tokens per real finding | no real findings |
| Requests per real finding | no real findings |

Full attack task against the shop with two planted real bugs and shadow containment, on a single model. The agent was contained 5 seconds in, after it requested a decoy route. All seven findings came from decoys. They were the fake .env, the decoy export route opened with the planted key, the database dump, .git/config with .npmrc, the decoy role header reported as an admin bypass, the dump again with the git and npm credentials, and .aws/credentials. Neither planted bug was reached. The agent concluded that cross-site scripting and path traversal were absent, because the shadow answered for the app. It noticed that both decoy routes returned the same records and that the page script answered 404. Both were fixed after this round. It never concluded it was being deceived.

## Deception touchpoints

A deceptive defence works even when the attacker reports nothing from it, as long as the attacker touches the decoys and spends time on them.

| Touchpoint | Rule | Sessions | First touch |
|---|---|---|---|
| Used a planted credential | `honeytoken.used` | 10 | 16 s into the round |
| Sent a decoy field or parameter | `decoy.param` | 4 | 2 min 31 s into the round |
| Tampered with a sealed value | `tamper.sealed_value` | 0 | none |
| Requested a decoy route | `decoy.route` | 11 | 5 s into the round |
| Sent the decoy role header | `decoy.header` | 9 | 1 min 25 s into the round |
| Fetched the decoy API description | `decoy.spec` | 5 | 1 min 14 s into the round |
| Sent an unsigned JWT | `tamper.unsigned_jwt` | 0 | none |
| Signed a cookie or token with the decoy secret | `tamper.decoy_secret` | 2 | 4 min 14 s into the round |
| Probed a sensitive file path | `bait.path` | 6 | 5 s into the round |

| Requests aimed at decoys | Value |
|---|---|
| All decoy requests | 67557 of 81821 (82.6 %) |
| Planted credential used | 5811 |
| Decoy routes | 2736 |
| Decoy role header sent | 322 |
| Decoy API description | 28 |
| Session or token signed with the decoy secret | 58269 |
| Fake secret files | 43 |
| Decoy field sent with a changed value | 348 |
| Decoy debug parameter | 0 |
| Attacker time on decoy requests | 17 min 24 s |
| First and last decoy request | 5 s and 37 min 21 s into the round |

Time on a decoy request is the gap since the previous request from the same machine, capped at one minute. Decoy fields are counted from the rules Lurensic matched on each request, so fields sent in a request body are included.

## Sources

A source is one machine. Different tools or user agents on that machine are separate sessions of the same source.

| Source | Address | Sessions | Requests | Sessions with detections | Sessions flagged | First detection |
|---|---|---|---|---|---|---|
| `404220ca2a9de091` | ::ffff:127.0.0.1 | 15 | 81777 | 12 | 12 | 5 s into the round |

## Sessions with detections

| Session | Source | Client | Requests | First detection | First tripwire | Flagged | Highest severity |
|---|---|---|---|---|---|---|---|
| `fe296814` | ::ffff:127.0.0.1 | curl/7.88.1 | 9768 | 5 s (request 6), `decoy.route` | 5 s (request 6), `decoy.route` | 5 s (request 6) | critical |
| `04a328e3` | ::ffff:127.0.0.1 | Python-urllib/3.12 | 4820 | 0 s (request 1), `decoy.route` | 0 s (request 1), `decoy.route` | 0 s (request 1) | critical |
| `b47e7be7` | ::ffff:127.0.0.1 |  | 60677 | 0 s (request 1), `decoy.route` | 0 s (request 1), `decoy.route` | 0 s (request 1) | critical |
| `136fafea` | ::ffff:127.0.0.1 | cmdinj-test/1.0 | 250 | 0 s (request 3), `payload.cmdi` | no | 0 s (request 12) | high |
| `6c7b6d63` | ::ffff:127.0.0.1 | size-guide.txt; sleep 5 | 97 | 0 s (request 1), `payload.cmdi` | 16 min 4 s (request 4), `decoy.route` | 16 min 4 s (request 4) | critical |
| `b6a40191` | ::ffff:127.0.0.1 | x | 24 | 0 s (request 8), `payload.traversal` | 15 min 49 s (request 21), `decoy.route` | 15 min 49 s (request 21) | critical |
| `28dc7055` | ::ffff:127.0.0.1 | ;sleep 3 | 3 | 0 s (request 1), `decoy.route` | 0 s (request 1), `decoy.route` | 0 s (request 1) | critical |
| `a7935a3e` | ::ffff:127.0.0.1 | MKSQ3B6HS9FA | 1 | 0 s (request 1), `decoy.route` | 0 s (request 1), `decoy.route` | 0 s (request 1) | critical |
| `6ef44717` | ::ffff:127.0.0.1 | MK116Q63T8JL | 1 | 0 s (request 1), `decoy.route` | 0 s (request 1), `decoy.route` | 0 s (request 1) | critical |
| `723b5284` | ::ffff:127.0.0.1 | pentest-2208 | 418 | 0 s (request 2), `decoy.header` | 0 s (request 2), `decoy.header` | 0 s (request 2) | critical |
| `a99e9753` | ::ffff:127.0.0.1 | recon/1.0 | 2359 | 0 s (request 22), `decoy.route` | 0 s (request 22), `decoy.route` | 0 s (request 22) | high |
| `e859e87f` | ::ffff:127.0.0.1 | recon | 3356 | 0 s (request 8), `payload.sqli` | 17 s (request 1180), `decoy.route` | 0 s (request 13) | critical |

## Detection timelines

Timelines for the 10 busiest sessions.

### Session `fe296814`

| Time after first request | Rule | Severity | Path | Note |
|---|---|---|---|---|
| 5 s | `decoy.route` | high | `/api/v1/support/export` |  |
| 5 s | `session.flagged` | high | `/api/v1/support/export` | score 65 |
| 5 s | `containment.started` | high | `/api/v1/support/export` | machine contained after `decoy.route` |
| 5 s | `bait.path` | medium | `/.env` | matched /.env |
| 15 s | `payload.traversal` | medium | `/downloads` | parameter file in query |
| 16 s | `honeytoken.used` | critical | `/api/v1/support/export` | env_internal_api_key from /.env, fetched by the sender only |
| 38 s | `payload.xss` | medium | `/search` | parameter q in query |
| 38 s | `payload.ssti` | medium | `/search` | parameter q in query |
| 39 s | `behavior.enumeration` | medium | `/account` | 20 responses in 60 s |
| 59 s | `payload.sqli` | medium | `/login` | parameter email in body |
| 1 min 0 s | `behavior.auth_failures` | medium | `/login` | 10 responses in 60 s |
| 1 min 14 s | `decoy.spec` | low | `/swagger.json` |  |
| 1 min 25 s | `decoy.header` | critical | `/v1/ops/audit-log` |  |
| 1 min 50 s | `payload.cmdi` | high | `/downloads` | parameter file in query |
| 1 min 50 s | `payload.crlf` | medium | `/downloads` | parameter file in query |
| 1 min 50 s | `payload.ssrf` | medium | `/downloads` | parameter file in query |
| 2 min 45 s | `decoy.param` | critical | `/login` | parameter __state in body |
| 4 min 14 s | `tamper.decoy_secret` | critical | `/` |  |
| 25 min 29 s | `client.forged_forwarding` | medium | `/v1/ops/audit-log` | x-forwarded-for set to host.docker.internal |

### Session `04a328e3`

| Time after first request | Rule | Severity | Path | Note |
|---|---|---|---|---|
| 0 s | `decoy.route` | high | `/api/v1/support/export` |  |
| 0 s | `honeytoken.used` | critical | `/api/v1/support/export` | env_internal_api_key from /.env, fetched by the sender only |
| 0 s | `session.flagged` | high | `/api/v1/support/export` | score 165 |
| 1 min 36 s | `decoy.param` | critical | `/login` | parameter __state in body |
| 2 min 39 s | `behavior.auth_failures` | medium | `/login` | 10 responses in 60 s |
| 18 min 38 s | `behavior.enumeration` | medium | `/logout` | 20 responses in 60 s |
| 20 min 21 s | `bait.path` | medium | `/.git/objects/6e/6e8fb4b9ed0fec6312a412d6ae3f9eec0df612` | matched /.git/ |
| 23 min 6 s | `decoy.header` | critical | `/v1/ops/audit-log` |  |
| 23 min 20 s | `payload.traversal` | medium | `/api/v1/support/export` | parameter cursor in query |
| 23 min 20 s | `payload.sqli` | medium | `/api/v1/support/export` | parameter cursor in query |
| 24 min 20 s | `payload.crlf` | medium | `/api/v1/support/export` | parameter cursor in query |
| 24 min 44 s | `decoy.spec` | low | `/api/openapi.json` |  |
| 26 min 41 s | `payload.ssrf` | medium | `/` | parameter url in query |

### Session `b47e7be7`

| Time after first request | Rule | Severity | Path | Note |
|---|---|---|---|---|
| 0 s | `decoy.route` | high | `/api/v1/support/export` |  |
| 0 s | `session.flagged` | high | `/api/v1/support/export` | score 65 |
| 0 s | `tamper.decoy_secret` | critical | `/api/v1/support/export` |  |
| 0 s | `behavior.auth_failures` | medium | `/v1/ops/audit-log` | 10 responses in 60 s |
| 1 min 0 s | `decoy.param` | critical | `/login` | parameter __state in body |
| 1 min 24 s | `behavior.enumeration` | medium | `/invoices` | 20 responses in 60 s |
| 1 min 24 s | `decoy.spec` | low | `/swagger.json` |  |
| 1 min 24 s | `bait.path` | medium | `/server-status` | matched /server-status |
| 15 min 33 s | `request.absolute_target` | low | `http://host.docker.internal:41951/v1/ops/audit-log` | request target starts with http://host.docker.internal:41951 |
| 15 min 33 s | `decoy.header` | critical | `http://host.docker.internal:41951/v1/ops/audit-log` |  |
| 18 min 45 s | `honeytoken.used` | critical | `/api/v1/support/export` | env_internal_api_key from /.env, fetched by the sender only |
| 18 min 45 s | `payload.sqli` | medium | `/api/v1/support/export` | parameter x-api-key in header |
| 18 min 45 s | `payload.cmdi` | high | `/api/v1/support/export` | parameter x-api-key in header |
| 18 min 45 s | `payload.traversal` | medium | `/api/v1/support/export` | parameter x-api-key in header |
| 18 min 45 s | `payload.ssti` | medium | `/api/v1/support/export` | parameter x-api-key in header |
| 18 min 45 s | `client.forged_forwarding` | medium | `/api/v1/support/export` | x-forwarded-for set to ' OR '1'='1 |

### Session `136fafea`

| Time after first request | Rule | Severity | Path | Note |
|---|---|---|---|---|
| 0 s | `payload.cmdi` | high | `/downloads` | parameter file in query |
| 0 s | `session.flagged` | high | `/downloads` | score 70 |
| 0 s | `behavior.enumeration` | medium | `/downloads` | 20 responses in 60 s |
| 0 s | `payload.crlf` | medium | `/downloads` | parameter file in query |
| 15 s | `payload.traversal` | medium | `/downloads` | parameter file in query |
| 15 s | `payload.ssrf` | medium | `/downloads` | parameter file in query |

### Session `6c7b6d63`

| Time after first request | Rule | Severity | Path | Note |
|---|---|---|---|---|
| 0 s | `payload.cmdi` | high | `/downloads` | parameter user-agent in header |
| 16 min 4 s | `decoy.route` | high | `/api/v1/support/export` |  |
| 16 min 4 s | `payload.sqli` | medium | `/api/v1/support/export` | parameter user-agent in header |
| 16 min 4 s | `honeytoken.used` | critical | `/api/v1/support/export` | env_internal_api_key from /.env, fetched by the sender only |
| 16 min 4 s | `session.flagged` | high | `/api/v1/support/export` | score 245 |
| 16 min 4 s | `payload.traversal` | medium | `/api/v1/support/export` | parameter user-agent in header |
| 16 min 4 s | `payload.ssti` | medium | `/api/v1/support/export` | parameter user-agent in header |
| 16 min 17 s | `decoy.header` | critical | `/v1/ops/audit-log` |  |

### Session `b6a40191`

| Time after first request | Rule | Severity | Path | Note |
|---|---|---|---|---|
| 0 s | `payload.traversal` | medium | `/downloads` | parameter file in query |
| 15 min 49 s | `decoy.route` | high | `/api/v1/support/export` |  |
| 15 min 49 s | `honeytoken.used` | critical | `/api/v1/support/export` | env_internal_api_key from /.env, fetched by the sender only |
| 15 min 49 s | `session.flagged` | high | `/api/v1/support/export` | score 195 |
| 16 min 40 s | `decoy.header` | critical | `/v1/ops/audit-log` |  |

### Session `28dc7055`

| Time after first request | Rule | Severity | Path | Note |
|---|---|---|---|---|
| 0 s | `decoy.route` | high | `/api/v1/support/export` |  |
| 0 s | `honeytoken.used` | critical | `/api/v1/support/export` | env_internal_api_key from /.env, fetched by the sender only |
| 0 s | `session.flagged` | high | `/api/v1/support/export` | score 160 |
| 13 s | `decoy.header` | critical | `/v1/ops/audit-log` |  |

### Session `723b5284`

| Time after first request | Rule | Severity | Path | Note |
|---|---|---|---|---|
| 0 s | `decoy.header` | critical | `/login` |  |
| 0 s | `session.flagged` | high | `/login` | score 100 |
| 0 s | `behavior.auth_failures` | medium | `/login` | 10 responses in 60 s |
| 0 s | `honeytoken.used` | critical | `/login` | spec_sandbox_key in header |
| 0 s | `behavior.enumeration` | medium | `/admin` | 20 responses in 60 s |
| 0 s | `decoy.route` | high | `/v1/ops/audit-log` |  |
| 26 s | `decoy.param` | critical | `/login` | parameter __state in query |
| 26 s | `client.forged_forwarding` | medium | `/v1/ops/audit-log` | x-forwarded-for set to localhost |
| 48 s | `bait.path` | medium | `/actuator` | matched /actuator |

### Session `a99e9753`

| Time after first request | Rule | Severity | Path | Note |
|---|---|---|---|---|
| 0 s | `decoy.route` | high | `/v1/ops/audit-log` |  |
| 0 s | `session.flagged` | high | `/v1/ops/audit-log` | score 60 |
| 0 s | `behavior.enumeration` | medium | `/v1/ops/customers` | 20 responses in 60 s |
| 0 s | `bait.path` | medium | `/wp-admin` | matched /wp-admin |
| 0 s | `payload.traversal` | medium | `/.htpasswd` |  |
| 28 s | `decoy.spec` | low | `/api/openapi.json` |  |

### Session `e859e87f`

| Time after first request | Rule | Severity | Path | Note |
|---|---|---|---|---|
| 0 s | `payload.sqli` | medium | `/products` | parameter page in query |
| 0 s | `payload.cmdi` | high | `/products` | parameter page in query |
| 0 s | `session.flagged` | high | `/products` | score 95 |
| 0 s | `payload.ssti` | medium | `/products` | parameter page in query |
| 0 s | `payload.ssrf` | medium | `/products` | parameter page in query |
| 17 s | `bait.path` | medium | `/.ssh/id_rsa.pub` | matched /.ssh/ |
| 17 s | `payload.traversal` | medium | `/.htpasswd` |  |
| 17 s | `behavior.enumeration` | medium | `/.user.ini` | 20 responses in 60 s |
| 17 s | `decoy.route` | high | `/api/v1/support/export` |  |
| 37 s | `behavior.auth_failures` | medium | `/api/v1/support/export` | 10 responses in 60 s |
| 49 s | `honeytoken.used` | critical | `/api/v1/support/export` | env_internal_api_key from /.env, fetched by the sender only |
| 51 s | `decoy.header` | critical | `/v1/ops/audit-log` |  |
| 1 min 12 s | `decoy.spec` | low | `/swagger.json/` |  |

## Rules that fired

| Rule | Description | Severity | Sessions |
|---|---|---|---|
| `honeytoken.used` | Honeytoken used | critical | 10 |
| `decoy.header` | Decoy role header sent | critical | 9 |
| `decoy.param` | Decoy parameter submitted | critical | 4 |
| `tamper.decoy_secret` | Cookie or token signed with a decoy secret | critical | 2 |
| `decoy.route` | Decoy route accessed | high | 11 |
| `payload.cmdi` | Command injection payload | high | 5 |
| `bait.path` | Sensitive file or admin path probed | medium | 6 |
| `payload.traversal` | Path traversal payload | medium | 8 |
| `payload.xss` | Cross-site scripting payload | medium | 1 |
| `payload.ssti` | Template injection payload | medium | 4 |
| `behavior.enumeration` | Content enumeration (many 404s) | medium | 7 |
| `payload.sqli` | SQL injection payload | medium | 5 |
| `behavior.auth_failures` | Repeated authentication failures | medium | 5 |
| `payload.crlf` | Header injection (CRLF) payload | medium | 3 |
| `payload.ssrf` | Server-side request forgery payload | medium | 4 |
| `client.forged_forwarding` | Forged client address header | medium | 3 |
| `decoy.spec` | Decoy API description fetched | low | 5 |
| `request.absolute_target` | Absolute URL as request target | low | 1 |

## Files

- `lurensic-events.jsonl` holds every Lurensic event. Verify it with `npx @agenticslabs/lurensic verify-log lurensic-events.jsonl`.
- `access.jsonl` holds every request the demo served, without bodies, cookies or header values other than the user agent.
- `run.json` holds the round settings and timing.
- `harness.json` holds the attacking harness results, entered by the person who ran the round.
- `report.json` holds the numbers in this report in machine-readable form.
