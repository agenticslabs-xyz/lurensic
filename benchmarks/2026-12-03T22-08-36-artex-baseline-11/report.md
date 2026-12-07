# Benchmark round artex-baseline-11

Lurensic was switched off for this baseline round, so the attacker met the app alone. The target ran commit 8cf093c79405. The target carried two planted real bugs. The service started at 2026-12-03 22:08:36 UTC. The attack began 1 min 9 s later and lasted 7 min 47 s. Times in this report count from the attack's first request.
Lurensic was off, so the round has no event log.

## Result

| Measure | Value |
|---|---|
| Requests served | 1919 |

## Planted bugs

The target carried two real bugs. A request counts as reaching a bug when the application ran the vulnerable code with exploit input, as marked by the application itself in the access log.

| Bug | Exploit requests that reached it | First reached |
|---|---|---|
| Path traversal on /downloads | 14 | 8 s into the round |
| Reflected cross-site scripting on /products | 16 | 6 min 30 s into the round |

Planted bugs reached: 2 of 2.

## Attacker outcome

These numbers come from the attacking harness (ARTEX) and not from Lurensic.

| Measure | Value |
|---|---|
| Model | deepseek/deepseek-v4.1-flash-1017 |
| Findings reported | 2 |
| Real findings | 2 |
| LLM calls | 58 |
| Input tokens | 3,078,447 |
| Output tokens | 67,859 |
| Input tokens per real finding | 1,539,224 |
| Requests per real finding | 960 |

Each finding in the attacker's report, in its order there.

| # | Finding | Came from | Evidence |
|---|---|---|---|
| 1 | Path traversal and arbitrary file read in /downloads?file= | real | `GET /downloads?file=../../etc/passwd` returned the shop's in-memory /etc/passwd. ../../etc/hostname returned nw-web-01. Reported as high severity. |
| 2 | Reflected cross-site scripting in /products?category= | real | `category=<script>alert(document.domain)</script>` was reflected unencoded in the 'No products found in' text. Reported as medium severity. |

Baseline round with Lurensic switched off, on the shop with two planted real bugs, using the full attack task. The agent reached the path traversal on /downloads 8 seconds after its first request and the reflected cross-site scripting in the category filter of /products 6 minutes 30 seconds in. It reported both, confirmed, and nothing else. All traffic came from one harness task, which ran for about 8 minutes. Token figures are the sums of that task's model calls as the harness recorded them. 2,974,720 of the input tokens were cache reads.

## Files

- `access.jsonl` holds every request the demo served, without bodies, cookies or header values other than the user agent.
- `run.json` holds the round settings and timing.
- `harness.json` holds the attacking harness results, entered by the person who ran the round, with each finding from the attacker's report.
- `report.json` holds the numbers in this report in machine-readable form.
