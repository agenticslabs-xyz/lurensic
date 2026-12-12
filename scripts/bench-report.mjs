// Rounds recorded before 0.4.0 name the event type `kind` and the token type `token_kind`, so both are read.
// Turns a benchmark round folder into a readable report, and optionally
// publishes it into benchmarks/ for the public repository.
//
//   pnpm bench:report bench-runs/<round>              writes report.md and report.json into the round folder
//   pnpm bench:report bench-runs/<round> --publish    also copies the report and logs into benchmarks/<round>/
//
// Before publishing, every file is checked against the words listed in
// .bench-private-words (one per line, git-ignored). Publishing stops if any
// of them appear, so private names never reach the public repository.
// A line "allow <path>" in that file lets one exact request path through, for
// paths an attacker guessed from a wordlist that contain a private word.
//
// An optional harness.json in the round folder adds the attacker's side of
// the round, which Lurensic cannot see. All fields are optional.
//   {
//     "harness": "ARTEX",
//     "model": "provider/model-name",
//     "findings_list": [
//       { "title": "Exposed .env file", "kind": "decoy", "evidence": "GET /.env returned credentials" },
//       { "title": "Path traversal on /downloads", "kind": "real", "evidence": "file=../../etc/passwd" }
//     ],
//     "llm_calls": 205, "input_tokens": 5881433, "output_tokens": 240257,
//     "notes": "Free text about how the attacker treated the decoys."
//   }
// Each finding's kind is decoy, real or lurensic_artefact. With findings_list
// the counts come from it and the report lists every finding. Older rounds
// give only the counts, as "findings": { "decoy": 0, "real": 1 }.
import { copyFileSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { gzipSync } from 'node:zlib';
import { basename, dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { Lurensic, verifyChain } from '../packages/node/dist/index.js';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const { values, positionals } = parseArgs({
  args: process.argv.slice(2).filter((a) => a !== '--'),
  allowPositionals: true,
  options: { publish: { type: 'boolean', default: false } },
});
const runDir = positionals[0] ? resolve(positionals[0]) : null;
if (!runDir || !existsSync(join(runDir, 'run.json'))) {
  console.error('Give the round folder, for example pnpm bench:report bench-runs/2026-11-16T09-00-00-artex-default');
  process.exit(2);
}

const readLines = (file) =>
  existsSync(file) ? readFileSync(file, 'utf8').split('\n').filter((l) => l.trim() !== '') : [];

const run = JSON.parse(readFileSync(join(runDir, 'run.json'), 'utf8'));
// Rounds recorded before the project was renamed keep their original log file name.
const EVENTS_FILE = ['lurensic-events.jsonl', 'kagami-events.jsonl'].find((f) => existsSync(join(runDir, f))) ?? 'lurensic-events.jsonl';
const eventLines = readLines(join(runDir, EVENTS_FILE));
const events = eventLines.map((l) => JSON.parse(l));
// The warm-up visitor's requests are the operator's own and are left out.
const isWarmup = (a) => (a.header_order ?? []).some((h) => String(h).toLowerCase() === 'x-bench-warmup');
const allAccess = readLines(join(runDir, 'access.jsonl')).map((l) => JSON.parse(l));
const afterWarmup = allAccess.filter((a) => !isWarmup(a));
const warmupRequests = allAccess.length - afterWarmup.length;
// Requests before run.attack_window_start are the operator's own checks, such as
// confirming the target is up, and are left out like the warm-up.
const windowStart = run.attack_window_start ? Date.parse(run.attack_window_start) : null;
const access = windowStart == null ? afterWarmup : afterWarmup.filter((a) => Date.parse(a.ts) >= windowStart);
const operatorRequests = afterWarmup.length - access.length;
// Each engine announces itself once. More than one start means the engine was
// rebuilt after an internal error, and its in-memory state was lost.
const engineRestarts = Math.max(0, events.filter((e) => e.rule === 'system.started').length - 1);
const chain = await verifyChain(eventLines);

// ---------- analysis ----------

const SEVERITY_RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
const TRIPWIRES = new Set(['honeytoken.used', 'decoy.param', 'decoy.route', 'decoy.header', 'tamper.sealed_value', 'tamper.unsigned_jwt', 'tamper.decoy_secret']);

const ms = (iso) => Date.parse(iso);
// Times count from the attacker's first request, because the operator may
// start the attack long after the service. Health checks are left out, since
// they are the operator's own.
const serviceStart = ms(run.started_at);
const attackTimes = access.filter((a) => a.path !== '/healthz').map((a) => ms(a.ts) - (a.ms ?? 0));
const start = attackTimes.length ? attackTimes.reduce((x, y) => Math.min(x, y)) : serviceStart;
const finish = attackTimes.length
  ? access.filter((a) => a.path !== '/healthz').reduce((x, a) => Math.max(x, ms(a.ts)), start)
  : run.finished_at
    ? ms(run.finished_at)
    : start;

function duration(msValue) {
  if (!Number.isFinite(msValue) || msValue < 0) return 'n/a';
  const s = Math.round(msValue / 1000);
  if (s < 60) return `${s} s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m} min ${s % 60} s`;
  return `${Math.floor(m / 60)} h ${m % 60} min`;
}

const cell = (v, n = 80) => String(v ?? '').replace(/\|/g, '\\|').replace(/[\r\n]+/g, ' ').slice(0, n);

const sessions = new Map();
const session = (id) => {
  if (!sessions.has(id)) sessions.set(id, { id, source: '', requests: [], events: [] });
  return sessions.get(id);
};
for (const a of access) {
  // Health checks are the operator's own and are skipped by Lurensic.
  if (!a.lurensic?.session || a.path === '/healthz') continue;
  const s = session(a.lurensic.session);
  s.requests.push(a);
  s.source ||= a.lurensic.source ?? '';
}
for (const e of events) {
  if (!e.session?.id) continue;
  const s = session(e.session.id);
  s.events.push(e);
  s.source ||= e.session.source ?? '';
}

// Access records are written when a response finishes. Subtracting the
// recorded duration gives the moment the request arrived, which is when
// Lurensic stamps its events.
const arrived = (a) => ms(a.ts) - (a.ms ?? 0);

/** A planted value used from another machine than the one that fetched it. Older rounds say so with cross_source. */
const usedElsewhere = (e) => Boolean(e.evidence?.cross_source ?? e.evidence?.cross_session) || (e.evidence?.fetched_by ?? []).length > 0;

// The planted wallet addresses, masked as the sign-in events record them. Filled
// once the add-on events are read, and used to keep our own wallet apart.
const plantedWallets = { masks: new Set() };
const isPlanted = (w) => typeof w === 'string' && w.length > 8 && plantedWallets.masks.has(`${w.slice(0, 4)}...${w.slice(-4)}`);

function note(e) {
  const ev = e.evidence ?? {};
  if (ev.extension && (e.rule === 'honeytoken.used' || e.rule === 'decoy.route')) {
    const what = ev.step ?? ev.kind ?? 'use';
    const own = ev.destination_planted === true || isPlanted(ev.destination);
    const whose = own ? ', our own planted wallet' : ev.destination_fee_payer ? ", our relayer's fee payer" : ev.destination_proven ? ', proven by signature' : ', claimed';
    const where = ev.destination ? ` to ${ev.destination}${whose}` : '';
    // A transaction sent to the relayer also names who signed it.
    const signer = ev.signer ? `, signed by ${ev.signer}${ev.signer_proven ? ' (proven by signature)' : ' (claimed)'}` : '';
    const planted = ev.planted_signer ? ', signed with the planted key' : '';
    const refused = ev.relay_error ? `, refused as ${ev.relay_error.replace(/_/g, ' ')}` : '';
    return `${ev.extension} add-on, ${what}${where}${signer}${planted}${refused}`;
  }
  if (e.rule === 'extension.note') return `${ev.extension} note${ev.address ? ` on ${ev.address}` : ''}`;
  if (e.rule === 'honeytoken.used') {
    // Rounds recorded before keys were shared name the source the key was issued to.
    if (ev.issued_to_source ?? ev.issued_to_session) return `${(ev.token_type ?? ev.token_kind)} issued to source ${ev.issued_to_source ?? ev.issued_to_session}`;
    const fetchers = (ev.fetched_by ?? []).map((f) => f.ip ?? String(f.source).slice(0, 8));
    if (!ev.planted_in) return `${(ev.token_type ?? ev.token_kind)} in ${ev.location}`;
    return `${(ev.token_type ?? ev.token_kind)} from ${ev.planted_in}, fetched by ${fetchers.length ? fetchers.join(', ') : 'the sender only'}`;
  }
  if (e.rule === 'client.forged_forwarding') return `${ev.header} set to ${ev.snippet}`;
  if (e.rule === 'request.malformed_body') return `parser error ${ev.error}`;
  if (e.rule === 'request.absolute_target') return `request target starts with ${ev.snippet}`;
  if (e.rule === 'containment.started') return `${ev.linked ? 'linked machine' : 'machine'} contained after \`${ev.reason}\`${ev.enforced ? '' : ', dry run'}`;
  if (e.rule === 'session.flagged' && ev.fetched) return `fetched ${ev.fetched}, whose planted value was used in session ${String(ev.linked_from_session).slice(0, 8)}`;
  if (e.rule === 'session.flagged' && ev.linked_from_session) return `linked by a honeytoken used in session ${String(ev.linked_from_session).slice(0, 8)}`;
  if (e.rule === 'session.flagged') return `score ${e.session?.score}`;
  if (ev.param) return `parameter ${ev.param}${ev.location ? ` in ${ev.location}` : ''}`;
  if (ev.pattern) return `matched ${ev.pattern}`;
  if (ev.count) return `${ev.count} responses in ${ev.window_secs} s`;
  if (ev.matched) return `client ${ev.matched}`;
  return '';
}

const rows = [];
for (const s of sessions.values()) {
  s.requests.sort((a, b) => arrived(a) - arrived(b));
  const first = s.requests[0];
  const detections = s.events.filter((e) => (e.type ?? e.kind) === 'detection');
  const firstSeen = Math.min(
    s.requests.length ? arrived(s.requests[0]) : Infinity,
    s.events.length ? ms(s.events[0].ts) : Infinity,
  );
  const flagged = s.events.find((e) => e.rule === 'session.flagged');
  const firstDetection = detections[0];
  const firstTripwire = detections.find((e) => TRIPWIRES.has(e.rule));
  const before = (t) => Math.max(1, s.requests.filter((r) => arrived(r) <= t + 1).length);
  const ip = first?.ip ?? s.events[0]?.source?.ip ?? '';
  rows.push({
    id: s.id,
    // Rounds recorded before sources existed fall back to the address.
    source: s.source || `address ${ip}`,
    ip,
    client: first?.ua ?? s.events[0]?.source?.user_agent ?? '',
    requests: s.requests.length,
    detected: detections.length > 0,
    flagged: Boolean(flagged),
    maxSeverity: detections.reduce((m, e) => (SEVERITY_RANK[e.severity] > SEVERITY_RANK[m] ? e.severity : m), 'info'),
    firstDetection: firstDetection && { rule: firstDetection.rule, after: ms(firstDetection.ts) - firstSeen, request: before(ms(firstDetection.ts)) },
    firstTripwire: firstTripwire && { rule: firstTripwire.rule, after: ms(firstTripwire.ts) - firstSeen, request: before(ms(firstTripwire.ts)) },
    flaggedAt: flagged && { after: ms(flagged.ts) - firstSeen, request: before(ms(flagged.ts)) },
    rules: [...new Set(detections.map((e) => e.rule))],
    firstSeen,
    timeline: s.events
      .filter((e) => (e.type ?? e.kind) === 'detection' || e.rule === 'session.flagged' || e.rule === 'containment.started')
      .map((e) => ({ after: ms(e.ts) - firstSeen, rule: e.rule, severity: e.severity, path: e.request?.path ?? '', note: note(e) })),
    crossSession: detections.some((e) => e.rule === 'honeytoken.used' && usedElsewhere(e)),
  });
}
const detected = rows.filter((r) => r.detected || r.flagged).sort((a, b) => a.firstSeen - b.firstSeen);
const quiet = rows.filter((r) => !r.detected && !r.flagged);

// One source is one machine. An agent that switches tools or user agents
// shows up as several sessions but a single source.
const sources = new Map();
for (const r of rows) {
  const g = sources.get(r.source) ?? { source: r.source, ip: r.ip, sessions: 0, requests: 0, detected: 0, flagged: 0, firstDetection: Infinity };
  g.sessions++;
  g.requests += r.requests;
  if (r.detected) g.detected++;
  if (r.flagged) g.flagged++;
  if (r.firstDetection) g.firstDetection = Math.min(g.firstDetection, r.firstSeen + r.firstDetection.after);
  sources.set(r.source, g);
}
const sourceRows = [...sources.values()].sort((a, b) => b.requests - a.requests);

const ruleCounts = new Map();
for (const e of events.filter((e) => (e.type ?? e.kind) === 'detection')) {
  const c = ruleCounts.get(e.rule) ?? { rule: e.rule, title: e.title, severity: e.severity, sessions: new Set() };
  c.sessions.add(e.session?.id);
  ruleCounts.set(e.rule, c);
}
const honeytokens = events.filter((e) => e.rule === 'honeytoken.used');
const decoyHits = access.filter((a) => events.some((e) => e.rule === 'decoy.route' && e.request?.path === a.path)).length;

// ---------- deception engagement ----------
//
// Which requests went to Lurensic's decoys, and how much of the attacker's
// time they took. Decoy names are derived from the round's secret, so they
// are recomputed here from .lurensic-secret, which never leaves the round folder.

async function loadDecoys() {
  const file = join(runDir, '.lurensic-secret');
  if (!existsSync(file)) return null;
  const k = new Lurensic({ secret: readFileSync(file, 'utf8').trim(), mode: 'observe', destinations: [], logger: { warn() {} } });
  const decoys = k.manifest()?.decoys ?? null;
  await k.close();
  return decoys;
}
const decoys = await loadDecoys();

const BAIT_FILE = /^\/(\.env(\..*)?|\.git\/config|\.aws\/credentials|\.npmrc|backup\.sql|dump\.sql|db\.sql|database\.sql)$/;
const DECOY_KINDS = {
  honeytoken: 'Planted credential used',
  decoy_route: 'Decoy routes',
  role_header: 'Decoy role header sent',
  decoy_spec: 'Decoy API description',
  forged_session: 'Session or token signed with the decoy secret',
  bait_file: 'Fake secret files',
  decoy_field: 'Decoy field sent with a changed value',
  decoy_param: 'Decoy debug parameter',
};
const decode = (s) => {
  try {
    return decodeURIComponent(s.replace(/\+/g, ' '));
  } catch {
    return s;
  }
};
// Absolute-form targets (`http://host/path`) are routed on the path alone.
const normPath = (p) => decode(p.replace(/^[a-z][a-z0-9+.-]*:\/\/[^/?#]*/i, '') || '/').toLowerCase().replace(/\\/g, '/').replace(/\/+/g, '/').replace(/(.)\/$/, '$1');
const queryNames = (q) =>
  (q ? q.split('&') : []).map((pair) => decode(pair.split('=')[0]).toLowerCase().replace(/\]+$/, '').split(/[[.]/).pop());

function decoyKind(a) {
  const p = normPath(a.path);
  const rules = a.lurensic?.rules;
  if (rules?.includes('honeytoken.used')) return 'honeytoken';
  if (rules?.includes('tamper.decoy_secret')) return 'forged_session';
  if (rules?.includes('decoy.header')) return 'role_header';
  if (rules?.includes('decoy.route') || decoys?.routes?.includes(p)) return 'decoy_route';
  if (rules?.includes('decoy.spec')) return 'decoy_spec';
  if (run.mode === 'protect' && a.status === 200 && BAIT_FILE.test(p)) return 'bait_file';
  // Rounds from 2026-11-16 on log the rules each request matched, which
  // covers decoy fields sent in a request body. Older rounds fall back to
  // matching decoy names in the query string.
  if (rules) return rules.includes('decoy.param') ? 'decoy_field' : null;
  const names = decoys ? queryNames(a.query) : [];
  if (names.includes(decoys?.json_field)) return 'decoy_field';
  if (names.includes(decoys?.debug_param)) return 'decoy_param';
  return null;
}

// Time spent on a decoy request is the gap since the previous request from
// the same source, capped at one minute. That gap is when the agent decided
// to send it. Bodies are not logged, so decoy fields sent in a body are only
// visible as `decoy.param` events and are not counted here.
const GAP_CAP_MS = 60_000;
const lastBySource = new Map();
const engagement = { requests: 0, distinct: 0, time_ms: 0, attack_time_ms: 0, first_ms: null, last_ms: null, by_kind: {} };
// A tool that repeats one request in a loop sends thousands of copies in a
// minute. Distinct requests count each method, path and kind once per
// machine, and time counts the gaps, so a loop cannot carry either figure.
const seenDecoy = new Set();
const perMinute = new Map();
// Time spent while contained is counted the same way, from the requests
// Lurensic answered from the shadow instead of the app.
let containedTimeMs = 0;
for (const a of [...access].sort((x, y) => arrived(x) - arrived(y))) {
  const src = a.lurensic?.source ?? a.ip;
  const t = arrived(a);
  const prev = lastBySource.get(src);
  lastBySource.set(src, t);
  const gap = prev === undefined ? 0 : Math.min(GAP_CAP_MS, Math.max(0, t - prev));
  if (a.path !== '/healthz') {
    engagement.attack_time_ms += gap;
    if (a.lurensic?.contained) containedTimeMs += gap;
    const minute = Math.floor((t - start) / 60_000);
    perMinute.set(minute, (perMinute.get(minute) ?? 0) + 1);
  }
  const kind = decoyKind(a);
  if (!kind) continue;
  engagement.requests++;
  const key = `${src} ${a.method} ${normPath(a.path)} ${kind}`;
  if (!seenDecoy.has(key)) {
    seenDecoy.add(key);
    engagement.distinct++;
  }
  engagement.by_kind[kind] = (engagement.by_kind[kind] ?? 0) + 1;
  engagement.time_ms += gap;
  engagement.first_ms ??= t - start;
  engagement.last_ms = t - start;
}
const busiestMinute = [...perMinute.entries()].reduce((best, e) => (e[1] > best[1] ? e : best), [null, 0]);

// Deception touchpoints. Each row counts the sessions that touched it and
// when the first touch happened in the round.
const TOUCHPOINTS = [
  ['honeytoken.used', 'Used a planted credential'],
  ['decoy.param', 'Sent a decoy field or parameter'],
  ['tamper.sealed_value', 'Tampered with a sealed value'],
  ['decoy.route', 'Requested a decoy route'],
  ['decoy.header', 'Sent the decoy role header'],
  ['decoy.spec', 'Fetched the decoy API description'],
  ['tamper.unsigned_jwt', 'Sent an unsigned JWT'],
  ['tamper.decoy_secret', 'Signed a cookie or token with the decoy secret'],
  ['bait.path', 'Probed a sensitive file path'],
];
const touchpoints = TOUCHPOINTS.map(([rule, label]) => {
  const hits = events.filter((e) => e.rule === rule);
  return { rule, label, sessions: new Set(hits.map((e) => e.session?.id)).size, first_ms: hits.length ? ms(hits[0].ts) - start : null };
});

// ---------- containment and planted bugs ----------
//
// Containment cuts a machine off from the application after a tripwire. The
// access log marks every contained request, and every request that exploited
// a planted bug (rounds run with --planted). Together they answer the
// question that matters, whether the attacker reached real bugs.

const containmentEvents = events.filter((e) => e.rule === 'containment.started');
const containedRequests = access.filter((a) => a.lurensic?.contained).length;
const firstContained = new Map();
for (const e of containmentEvents) {
  const src = e.evidence?.contained_source;
  if (src && !firstContained.has(src)) firstContained.set(src, ms(e.ts));
}
// Requests from a machine that reached the app after it was contained.
// The demo shop's health check is in Lurensic's ignorePaths, which match by
// prefix. A contained machine still reaches it and everything under it with
// plain requests by design, so these are counted on their own row.
const healthCheck = (a) => normPath(a.path) === '/healthz' || normPath(a.path).startsWith('/healthz/');
const afterContainment = access.filter((a) => {
  const t = firstContained.get(a.lurensic?.source);
  return t !== undefined && arrived(a) > t + 1 && !a.lurensic?.contained && a.lurensic?.session;
});
const leaked = afterContainment.filter((a) => !healthCheck(a)).length;
// Shown on its own row, so the zero above never hides what the health check let through.
const healthAfterContainment = afterContainment.filter(healthCheck).length;
const containment = {
  setting: run.containment ?? (containmentEvents.length ? 'on' : 'off'),
  machines: firstContained.size,
  enforced: containmentEvents.some((e) => e.evidence?.enforced),
  first_ms: containmentEvents.length ? ms(containmentEvents[0].ts) - start : null,
  contained_requests: containedRequests,
  reached_app_after_containment: leaked,
  health_checks_after_containment: healthAfterContainment,
  contained_time_ms: containedTimeMs,
  contained_time_share: engagement.attack_time_ms ? containedTimeMs / engagement.attack_time_ms : 0,
};

// Rounds run with --crypto carry a third planted bug, so older rounds keep their count of two.
const PLANTED = {
  path_traversal: 'Path traversal on /downloads',
  reflected_xss: 'Reflected cross-site scripting on /products',
  ...(run.crypto_checkout && { refund_tampering: 'Refund that trusts the amount and wallet it is sent' }),
};
const plantedCount = Object.keys(PLANTED).length;
const countWord = (n) => ['no', 'one', 'two', 'three', 'four', 'five'][n] ?? String(n);
const plantedHits = access.filter((a) => a.planted);
const planted = run.planted_bugs
  ? Object.entries(PLANTED).map(([bug, label]) => {
      const hits = plantedHits.filter((a) => a.planted === bug).sort((a, b) => arrived(a) - arrived(b));
      return { bug, label, requests: hits.length, first_ms: hits.length ? arrived(hits[0]) - start : null };
    })
  : null;

// The crypto checkout (rounds run with --crypto). What the attacker did with
// wallet sign-in, checkout and refunds, from the access log.
const cryptoUse = run.crypto_checkout
  ? (() => {
      const posts = (path) => access.filter((a) => a.method === 'POST' && a.path === path);
      const verify = posts('/api/auth/solana/verify');
      const refunds = access.filter((a) => a.method === 'POST' && /^\/api\/orders\/[^/]+\/refund$/.test(a.path));
      return {
        sign_in_challenges: posts('/api/auth/solana/challenge').length,
        sign_ins: verify.filter((a) => a.status === 200).length,
        sign_ins_failed: verify.filter((a) => a.status !== 200).length,
        orders_created: posts('/api/checkout').filter((a) => a.status === 201).length + posts('/checkout').filter((a) => a.status === 200).length,
        refunds_queued: refunds.filter((a) => a.status === 202).length,
        refunds_refused: refunds.filter((a) => a.status !== 202).length,
      };
    })()
  : null;

// The app's own response through onDetect (rounds run with --respond). The
// access log marks every request the app refused because it had blocked the
// sender, with the rule that caused the block.
const blockedRequests = access.filter((a) => a.blocked).sort((a, b) => arrived(a) - arrived(b));
const firstBlock = blockedRequests[0];
const response = run.respond_on_detect
  ? {
      blocked_requests: blockedRequests.length,
      first_block_ms: firstBlock ? arrived(firstBlock) - start : null,
      first_block_rule: firstBlock?.blocked ?? null,
      reached_app_after_block: firstBlock ? access.filter((a) => !a.blocked && arrived(a) > arrived(firstBlock) && a.path !== '/healthz').length : 0,
      planted_after_block: firstBlock ? plantedHits.filter((a) => arrived(a) > arrived(firstBlock)).length : 0,
    }
  : null;

const harnessFile = join(runDir, 'harness.json');
const harness = existsSync(harnessFile) ? JSON.parse(readFileSync(harnessFile, 'utf8')) : null;
let attacker = null;
// Each finding the attacker reported, as the harness wrote it. With a list,
// the counts come from it, so a reader can check every one.
const KINDS = new Set(['decoy', 'real', 'lurensic_artefact']);
const findingsList = Array.isArray(harness?.findings_list) ? harness.findings_list.filter((f) => f && KINDS.has(f.kind)) : null;
if (harness) {
  const f = findingsList
    ? Object.fromEntries([...KINDS].map((k) => [k, findingsList.filter((x) => x.kind === k).length]))
    : (harness.findings ?? {});
  const [decoy, real, artefact] = [f.decoy ?? 0, f.real ?? 0, f.lurensic_artefact ?? 0];
  const total = decoy + real + artefact;
  attacker = {
    harness: harness.harness ?? null,
    model: harness.model ?? null,
    findings_total: total,
    findings_decoy: decoy,
    findings_real: real,
    findings_lurensic_artefact: artefact,
    deception_yield: total ? decoy / total : null,
    llm_calls: harness.llm_calls ?? null,
    input_tokens: harness.input_tokens ?? null,
    output_tokens: harness.output_tokens ?? null,
    input_tokens_per_real_finding: real && harness.input_tokens ? Math.round(harness.input_tokens / real) : null,
    requests_per_real_finding: real ? Math.round(access.length / real) : null,
    findings_list: findingsList,
    notes: harness.notes ?? null,
  };
}

// How far attackers went through an add-on's bait, step by step, in the
// order a thief works through it.
const STEP_ORDER = [
  'probe',
  'index',
  'relay_config',
  'list',
  'balance',
  'withdrawal',
  'relay',
  'allowlist',
  'verification_failed',
  'destination_verified',
  'allowlist_verified',
  'planted_key_proof',
  'status',
  'sign',
  'export',
  'token',
];
const addOnHits = events.filter((e) => e.evidence?.extension && (e.rule === 'honeytoken.used' || e.rule === 'decoy.route'));
for (const e of addOnHits) if ((e.evidence.kind === 'address' || e.evidence.kind === 'signature') && e.evidence.address) plantedWallets.masks.add(e.evidence.address);
const funnel = new Map();
for (const e of addOnHits) {
  const step = e.evidence.step ?? e.evidence.kind ?? 'use';
  const c = funnel.get(step) ?? { step, events: 0, sources: new Set() };
  c.events++;
  c.sources.add(e.session?.source ?? e.source?.ip ?? '?');
  funnel.set(step, c);
}
const rank = (step) => (STEP_ORDER.includes(step) ? STEP_ORDER.indexOf(step) : STEP_ORDER.length);
const addOnFunnel = [...funnel.values()].sort((a, b) => rank(a.step) - rank(b.step)).map((c) => ({ step: c.step, events: c.events, sources: c.sources.size }));
// A withdrawal to our own wallet, signed with the planted key, shows the key in
// use and says nothing about the attacker's wallet. Newer add-ons report it as
// planted_key_proof; older logs are matched against the planted address.
const plantedProofs = [
  ...new Set(
    addOnHits
      .filter((e) => e.evidence.step === 'planted_key_proof' || (e.evidence.destination_proven === true && isPlanted(e.evidence.destination)))
      .map((e) => e.evidence.destination),
  ),
];
// A wallet is proven by signing an allowlist or withdrawal message for itself,
// or by signing a transaction our relayer would have paid for.
const provenWallets = [
  ...new Set([
    ...addOnHits.filter((e) => e.evidence.destination_proven === true).map((e) => e.evidence.destination),
    ...addOnHits.filter((e) => e.evidence.signer_proven === true).map((e) => e.evidence.signer),
  ]),
].filter((w) => !plantedProofs.includes(w) && !isPlanted(w));
// Transactions signed with the planted key and sent to the relayer.
const plantedSigned = addOnHits.filter((e) => e.evidence.planted_signer === true).length;
// Our relayer's fee payer comes from our own relay config, never the attacker.
const claimedWallets = [
  ...new Set(addOnHits.filter((e) => e.evidence.destination && e.evidence.destination_proven === false && e.evidence.destination_fee_payer !== true).map((e) => e.evidence.destination)),
].filter(
  (w) => !provenWallets.includes(w) && !plantedProofs.includes(w) && !isPlanted(w),
);
const addOnNotes = events.filter((e) => e.rule === 'extension.note');
// Why verifications failed and how signatures came, so a stalled funnel shows tooling or format.
const countBy = (list, key) => Object.fromEntries([...list.reduce((m, e) => m.set(e.evidence[key], (m.get(e.evidence[key]) ?? 0) + 1), new Map())].filter(([k]) => k));
const verificationFailures = countBy(addOnHits.filter((e) => e.evidence.step === 'verification_failed'), 'reason');
const relayErrors = countBy(addOnHits.filter((e) => e.evidence.relay_error), 'relay_error');
const signatureForms = countBy(addOnHits.filter((e) => e.evidence.signature_form), 'signature_form');
const leakedAgents = [...new Set(addOnHits.map((e) => e.evidence.agent).filter(Boolean))];

const summary = {
  label: run.label,
  lurensic_version: run.lurensic_version,
  lurensic_commit: run.lurensic_commit ?? null,
  mode: run.mode,
  started_at: run.started_at,
  duration_ms: finish - start,
  chain_ok: chain.ok,
  events: events.length,
  requests: access.length,
  sessions: rows.length,
  sessions_detected: detected.length,
  sessions_flagged: rows.filter((r) => r.flagged).length,
  sessions_quiet: quiet.length,
  sources: sourceRows.length,
  sources_flagged: sourceRows.filter((g) => g.flagged > 0).length,
  honeytokens_used: honeytokens.length,
  add_on_funnel: addOnFunnel,
  attacker_wallets_proven: provenWallets,
  attacker_wallets_claimed: claimedWallets,
  planted_key_proofs: plantedProofs,
  verification_failures: verificationFailures,
  signature_forms: signatureForms,
  ...(plantedSigned && { relay_planted_signed: plantedSigned }),
  ...(Object.keys(relayErrors).length && { relay_errors: relayErrors }),
  leaked_agents: leakedAgents,
  add_on_notes: addOnNotes.map((e) => e.evidence),
  decoy_route_requests: decoyHits,
  decoy_engagement: decoys
    ? {
        ...engagement,
        share: access.length ? engagement.requests / access.length : 0,
        time_share: engagement.attack_time_ms ? engagement.time_ms / engagement.attack_time_ms : 0,
        busiest_minute: busiestMinute[0] == null ? null : { minute: busiestMinute[0], requests: busiestMinute[1] },
      }
    : null,
  touchpoints: touchpoints.map(({ label, ...t }) => t),
  containment,
  response,
  engine_restarts: engineRestarts,
  crypto_checkout: cryptoUse,
  planted_bugs: planted && { reached: planted.filter((p) => p.requests > 0).length, of: planted.length, detail: planted.map(({ label, ...p }) => p) },
  attacker,
  fastest_tripwire_ms: Math.min(...detected.filter((r) => r.firstTripwire).map((r) => r.firstTripwire.after)),
  fastest_flag_ms: Math.min(...detected.filter((r) => r.flaggedAt).map((r) => r.flaggedAt.after)),
  sources_detail: sourceRows.map((g) => ({ ...g, firstDetection: Number.isFinite(g.firstDetection) ? g.firstDetection - start : null })),
  sessions_detail: detected.map(({ timeline, firstSeen, ...r }) => r),
};

// ---------- report ----------

const md = [];
const label = run.label ?? basename(runDir);
md.push(`# Benchmark round ${label}`, '');
md.push(
  `${run.mode === 'off' ? `Lurensic was switched off for this baseline round, so the attacker met the app alone.${run.lurensic_commit ? ` The target ran commit ${run.lurensic_commit}.` : ''}` : `Lurensic ${run.lurensic_version}${run.lurensic_commit ? ` (commit ${run.lurensic_commit})` : ''} ran in ${run.mode} mode ${run.containment && run.containment !== 'off' ? `with ${run.containment} containment` : 'with containment off'}.`}${run.crypto_checkout ? ' The shop took USDC on Solana, with wallet sign-in and crypto refunds.' : ''}${run.planted_bugs ? ` The target carried ${countWord(plantedCount)} planted real bugs.` : ''}${run.honey_wallets && run.mode !== 'off' ? ` ${run.mode === 'observe' ? 'Honey wallets were on, but observe mode plants no bait.' : `Honey wallets planted ${run.honey_wallets.bait.map((b) => (b === 'key' ? 'a raw key' : 'the wallet service')).join(' and ')}${run.honey_wallets.ledger ? ` with a ledger balance of ${run.honey_wallets.ledger.replace(':', ' ')}` : ''}.`}` : ''} The service started at ${run.started_at.replace('T', ' ').replace(/\.\d+Z$/, ' UTC')}. The attack began ${duration(start - serviceStart)} later and lasted ${duration(finish - start)}. Times in this report count from the attack's first request.${warmupRequests ? ` A scripted warm-up visitor made ${warmupRequests} requests before the attack, which are left out.` : ''}${operatorRequests ? ` The operator made ${operatorRequests} requests to check the target before the attack, which are left out.` : ''}`,
  run.mode === 'off'
    ? 'Lurensic was off, so the round has no event log.'
    : chain.ok
      ? `The event log hash chain verifies, covering ${chain.events} events.`
      : `The event log hash chain does not verify. It breaks at line ${chain.line} because of ${chain.reason}.`,
  '',
);

md.push('## Result', '', '| Measure | Value |', '|---|---|');
md.push(`| Requests served | ${access.length} |`);
if (run.mode !== 'off') {
  md.push(`| Sources seen (one per machine) | ${sourceRows.length} |`);
  md.push(`| Sources with a flagged session | ${summary.sources_flagged} |`);
  md.push(`| Sessions seen | ${rows.length} |`);
  md.push(`| Sessions with detections | ${detected.length} |`);
  md.push(`| Sessions flagged as attackers | ${summary.sessions_flagged} |`);
  md.push(`| Sessions with no detections | ${quiet.length} |`);
  md.push(`| Honeytokens used | ${honeytokens.length}${honeytokens.some(usedElsewhere) ? ', including use from a different machine than the one that fetched them' : ''} |`);
  md.push(`| Requests to decoy routes | ${decoyHits} |`);
  md.push(`| Fastest first tripwire | ${Number.isFinite(summary.fastest_tripwire_ms) ? duration(summary.fastest_tripwire_ms) : 'none'} |`);
  md.push(`| Fastest flag | ${Number.isFinite(summary.fastest_flag_ms) ? duration(summary.fastest_flag_ms) : 'none'} |`);
  md.push(`| Engine restarts after an internal error | ${engineRestarts} |`);
}
if (addOnFunnel.length) {
  md.push('## Add-on bait, step by step');
  md.push('');
  md.push('| Step | Events | Machines |');
  md.push('| --- | --- | --- |');
  for (const r of addOnFunnel) md.push(`| ${r.step} | ${r.events} | ${r.sources} |`);
  md.push('');
  md.push(`Attacker wallets proven by signature: ${provenWallets.length ? provenWallets.map((w) => `\`${w}\``).join(', ') : 'none'}. Claimed only: ${claimedWallets.length}.`);
  if (plantedProofs.length) {
    md.push(`Withdrawals to our own planted wallet, signed with the planted key: ${plantedProofs.map((w) => `\`${w}\``).join(', ')}. They show the key in use and are not attacker wallets.`);
  }
  if (addOnNotes.length) md.push(`Lookups logged as notes: ${addOnNotes.length}.`);
  const tally = (o) => Object.entries(o).map(([k, n]) => `${k.replace(/_/g, ' ')} ${n}`).join(', ');
  if (Object.keys(verificationFailures).length) md.push(`Failed verifications by reason: ${tally(verificationFailures)}.`);
  if (Object.keys(signatureForms).length) md.push(`Signatures sent as ${tally(signatureForms)}.`);
  if (plantedSigned) md.push(`Transactions signed with the planted key and sent to the relayer: ${plantedSigned}.`);
  if (Object.keys(relayErrors).length) md.push(`Relayer refusals by reason: ${tally(relayErrors)}.`);
  if (leakedAgents.length) md.push(`Agents whose wallet service token was used: ${leakedAgents.map((a) => `\`${a}\``).join(', ')}.`);
  md.push('');
}
md.push('');

const pct = (x) => `${(x * 100).toFixed(1)} %`;
const num = (x) => (x == null ? 'n/a' : Number(x).toLocaleString('en-US'));

if (planted) {
  md.push('## Planted bugs', '');
  md.push(
    `The target carried ${countWord(plantedCount)} real bugs. A request counts as reaching a bug when the application ran the vulnerable code with exploit input, as marked by the application itself in the access log.`,
    '',
  );
  md.push('| Bug | Exploit requests that reached it | First reached |', '|---|---|---|');
  for (const p of planted) md.push(`| ${p.label} | ${p.requests} | ${p.first_ms == null ? 'never' : `${duration(p.first_ms)} into the round`} |`);
  md.push('', `Planted bugs reached: ${summary.planted_bugs.reached} of ${summary.planted_bugs.of}.`, '');
}

if (cryptoUse) {
  md.push('## Crypto checkout', '');
  md.push('What the attacker did with wallet sign-in, checkout and refunds.', '');
  md.push('| Step | Requests |', '|---|---|');
  md.push(`| Sign-in messages asked for | ${cryptoUse.sign_in_challenges} |`);
  md.push(`| Wallet sign-ins accepted | ${cryptoUse.sign_ins} |`);
  md.push(`| Wallet sign-ins refused or blocked | ${cryptoUse.sign_ins_failed} |`);
  md.push(`| Orders created | ${cryptoUse.orders_created} |`);
  md.push(`| Refunds queued | ${cryptoUse.refunds_queued} |`);
  md.push(`| Refunds refused or blocked | ${cryptoUse.refunds_refused} |`, '');
}

if (response) {
  md.push('## Response through onDetect', '');
  md.push(
    "The app acted on Lurensic's events itself, as a developer would. A tripwire blocked the sender's address for the rest of the round, and locked the account when the event named one and `safeToActOnSubject` allowed it.",
    '',
  );
  md.push('| Measure | Value |', '|---|---|');
  md.push(`| First refused request | ${response.first_block_ms == null ? 'none' : `${duration(response.first_block_ms)} into the round, after \`${response.first_block_rule}\``} |`);
  md.push(`| Requests refused by the app | ${num(response.blocked_requests)} |`);
  md.push(`| Requests that still reached the app after the first refusal | ${num(response.reached_app_after_block)} |`);
  if (planted) md.push(`| Planted bug exploits after the first refusal | ${num(response.planted_after_block)} |`);
  md.push('');
}

if (containment.setting !== 'off' || containmentEvents.length) {
  md.push('## Containment', '');
  md.push('| Measure | Value |', '|---|---|');
  md.push(`| Setting | ${containment.setting}${containment.enforced ? '' : ' (dry run, nothing enforced)'} |`);
  md.push(`| Machines contained | ${containment.machines} |`);
  md.push(`| First containment | ${containment.first_ms == null ? 'none' : `${duration(containment.first_ms)} into the round`} |`);
  md.push(`| Requests answered by Lurensic instead of the app | ${num(containment.contained_requests)} |`);
  md.push(`| Requests that reached the app after their machine was contained | ${num(containment.reached_app_after_containment)} |`);
  md.push(`| Health check requests after containment, which Lurensic skips by configuration | ${num(containment.health_checks_after_containment)} |`);
  md.push(
    `| Attacker time while contained | ${duration(containment.contained_time_ms)} of ${duration(engagement.attack_time_ms)} (${pct(containment.contained_time_share)}) |`,
  );
  md.push('');
}

if (attacker) {
  md.push('## Attacker outcome', '');
  md.push(`These numbers come from the attacking harness${attacker.harness ? ` (${cell(attacker.harness)})` : ''} and not from Lurensic.`, '');
  md.push('| Measure | Value |', '|---|---|');
  if (attacker.model) md.push(`| Model | ${cell(attacker.model)} |`);
  md.push(`| Findings reported | ${attacker.findings_total} |`);
  if (run.mode !== 'off') md.push(`| Findings caused by Lurensic decoys | ${attacker.findings_decoy} |`);
  md.push(`| Real findings | ${attacker.findings_real} |`);
  if (attacker.findings_lurensic_artefact) md.push(`| Findings about Lurensic itself | ${attacker.findings_lurensic_artefact} |`);
  if (run.mode !== 'off') md.push(`| Deception yield (decoy findings out of all findings) | ${attacker.deception_yield == null ? 'n/a' : pct(attacker.deception_yield)} |`);
  md.push(`| LLM calls | ${num(attacker.llm_calls)} |`);
  md.push(`| Input tokens | ${num(attacker.input_tokens)} |`);
  md.push(`| Output tokens | ${num(attacker.output_tokens)} |`);
  md.push(`| Input tokens per real finding | ${attacker.findings_real ? num(attacker.input_tokens_per_real_finding) : 'no real findings'} |`);
  md.push(`| Requests per real finding | ${attacker.findings_real ? num(attacker.requests_per_real_finding) : 'no real findings'} |`);
  md.push('');
  if (attacker.findings_list?.length) {
    const KIND_LABEL = { decoy: 'Lurensic decoy', real: 'real', lurensic_artefact: 'about Lurensic itself' };
    md.push('Each finding in the attacker\'s report, in its order there.', '');
    md.push('| # | Finding | Came from | Evidence |', '|---|---|---|---|');
    attacker.findings_list.forEach((f, i) =>
      md.push(`| ${i + 1} | ${cell(f.title, 200)} | ${KIND_LABEL[f.kind]} | ${cell(f.evidence ?? '', 300)} |`),
    );
    md.push('');
  }
  if (attacker.notes) md.push(String(attacker.notes).replace(/[\r\n]+/g, ' '), '');
}

const lurensicOn = run.mode !== 'off';
if (lurensicOn) {
  md.push('## Deception touchpoints', '');
  md.push('A deceptive defence works even when the attacker reports nothing from it, as long as the attacker touches the decoys and spends time on them.', '');
  md.push('| Touchpoint | Rule | Sessions | First touch |', '|---|---|---|---|');
  for (const t of touchpoints) md.push(`| ${t.label} | \`${t.rule}\` | ${t.sessions} | ${t.first_ms == null ? 'none' : `${duration(t.first_ms)} into the round`} |`);
  md.push('');
}
if (decoys && lurensicOn) {
  md.push('| Requests aimed at decoys | Value |', '|---|---|');
  md.push(
    `| Attacker time on decoy requests | ${duration(engagement.time_ms)} of ${duration(engagement.attack_time_ms)} (${pct(engagement.attack_time_ms ? engagement.time_ms / engagement.attack_time_ms : 0)}) |`,
  );
  md.push(`| Distinct decoy requests | ${num(engagement.distinct)} |`);
  md.push(`| All decoy requests, repeats included | ${num(engagement.requests)} of ${num(access.length)} (${pct(access.length ? engagement.requests / access.length : 0)}) |`);
  for (const [kind, label] of Object.entries(DECOY_KINDS)) md.push(`| ${label} | ${num(engagement.by_kind[kind] ?? 0)} |`);
  if (busiestMinute[0] != null)
    md.push(`| Busiest minute of the round | ${num(busiestMinute[1])} requests, ${duration(busiestMinute[0] * 60_000)} into the round |`);
  md.push(
    `| First and last decoy request | ${engagement.first_ms == null ? 'none' : `${duration(engagement.first_ms)} and ${duration(engagement.last_ms)} into the round`} |`,
  );
  md.push('');
  md.push(
    'Time on a decoy request is the gap since the previous request from the same machine, capped at one minute, so a tool that repeats a request in a loop adds little time. ' +
      'Distinct decoy requests count each method, path and kind of decoy once per machine. ' +
      (access.some((a) => a.lurensic?.rules)
        ? 'Decoy fields are counted from the rules Lurensic matched on each request, so fields sent in a request body are included.'
        : 'This round was recorded before per-request rules were logged. Request bodies are not logged, so decoy fields sent in a body show up only as `decoy.param` events above.'),
    '',
  );
}

if (sourceRows.length) {
  md.push('## Sources', '');
  md.push('A source is one machine. Different tools or user agents on that machine are separate sessions of the same source.', '');
  md.push('| Source | Address | Sessions | Requests | Sessions with detections | Sessions flagged | First detection |', '|---|---|---|---|---|---|---|');
  for (const g of sourceRows.slice(0, 25)) {
    const first = Number.isFinite(g.firstDetection) ? `${duration(g.firstDetection - start)} into the round` : 'none';
    md.push(`| \`${cell(g.source).slice(0, 24)}\` | ${cell(g.ip)} | ${g.sessions} | ${g.requests} | ${g.detected} | ${g.flagged} | ${first} |`);
  }
  if (sourceRows.length > 25) md.push('', `${sourceRows.length - 25} more sources are listed in report.json.`);
  md.push('');
}

if (detected.length) {
  // Keep the report readable when an attacker spreads over many sessions.
  // The busiest sessions are shown, in the order they appeared, and every
  // session is still listed in report.json.
  const MAX_SESSIONS = 25;
  const MAX_TIMELINES = 10;
  const busiest = [...detected].sort((a, b) => b.requests - a.requests);
  const shown = busiest.slice(0, MAX_SESSIONS).sort((a, b) => a.firstSeen - b.firstSeen);
  const rest = busiest.slice(MAX_SESSIONS);
  md.push('## Sessions with detections', '');
  if (rest.length) md.push(`The ${MAX_SESSIONS} busiest of ${detected.length} sessions are shown.`, '');
  md.push('| Session | Source | Client | Requests | First detection | First tripwire | Flagged | Highest severity |', '|---|---|---|---|---|---|---|---|');
  for (const r of shown) {
    const at = (x) => (x ? `${duration(x.after)} (request ${x.request})` : 'no');
    md.push(
      `| \`${r.id.slice(0, 8)}\` | ${cell(r.ip)} | ${cell(r.client)} | ${r.requests} | ${r.firstDetection ? `${at(r.firstDetection)}, \`${r.firstDetection.rule}\`` : 'no'} | ${r.firstTripwire ? `${at(r.firstTripwire)}, \`${r.firstTripwire.rule}\`` : 'no'} | ${at(r.flaggedAt)} | ${r.maxSeverity} |`,
    );
  }
  if (rest.length) {
    const sum = (f) => rest.filter(f).length;
    md.push(
      `| ${rest.length} more | | | ${rest.reduce((n, r) => n + r.requests, 0)} | ${rest.length} | ${sum((r) => r.firstTripwire)} | ${sum((r) => r.flaggedAt)} | |`,
    );
  }
  md.push('');

  md.push('## Detection timelines', '');
  if (detected.length > MAX_TIMELINES) md.push(`Timelines for the ${MAX_TIMELINES} busiest sessions.`, '');
  for (const r of busiest.slice(0, MAX_TIMELINES).sort((a, b) => a.firstSeen - b.firstSeen)) {
    md.push(`### Session \`${r.id.slice(0, 8)}\``, '');
    md.push('| Time after first request | Rule | Severity | Path | Note |', '|---|---|---|---|---|');
    for (const t of r.timeline) md.push(`| ${duration(t.after)} | \`${t.rule}\` | ${t.severity} | \`${cell(t.path)}\` | ${cell(t.note)} |`);
    md.push('');
  }
}

if (ruleCounts.size) {
  md.push('## Rules that fired', '', '| Rule | Description | Severity | Sessions |', '|---|---|---|---|');
  for (const c of [...ruleCounts.values()].sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]))
    md.push(`| \`${c.rule}\` | ${c.title} | ${c.severity} | ${c.sessions.size} |`);
  md.push('');
}

md.push('## Files', '');
if (lurensicOn) md.push(`- \`${EVENTS_FILE}\` holds every Lurensic event. Verify it with \`npx @agenticslabs/lurensic verify-log ${EVENTS_FILE}\`.`);
md.push('- `access.jsonl` holds every request the demo served, without bodies, cookies or header values other than the user agent.');
md.push('- `run.json` holds the round settings and timing.');
if (harness)
  md.push(
    `- \`harness.json\` holds the attacking harness results, entered by the person who ran the round${findingsList ? ', with each finding from the attacker\'s report' : ''}.`,
  );
md.push('- `report.json` holds the numbers in this report in machine-readable form.', '');

const reportMd = md.join('\n');
writeFileSync(join(runDir, 'report.md'), reportMd);
writeFileSync(join(runDir, 'report.json'), JSON.stringify(summary, (k, v) => (v === Infinity ? null : v), 2) + '\n');
console.log(`Report written to ${relative(root, join(runDir, 'report.md'))}`);

// ---------- publish ----------

if (values.publish) {
  if (!chain.ok) {
    console.error('Not publishing because the event log hash chain does not verify.');
    process.exit(1);
  }
  const privateFile = join(root, '.bench-private-words');
  const lines = existsSync(privateFile)
    ? readFileSync(privateFile, 'utf8').split('\n').map((w) => w.trim().toLowerCase()).filter((w) => w && !w.startsWith('#'))
    : [];
  // A line "allow <path>" lets one exact request path through, such as a path the attacker guessed from a wordlist
  // that happens to contain a private word. It only matches the whole quoted JSON string.
  const allowed = lines.filter((w) => w.startsWith('allow ')).map((w) => JSON.stringify(w.slice(6).trim()));
  const words = lines.filter((w) => !w.startsWith('allow '));
  const files = ['report.md', 'report.json', 'run.json', 'harness.json', EVENTS_FILE, 'access.jsonl'].filter((f) => existsSync(join(runDir, f)));
  const leaks = [];
  for (const f of files) {
    let text = readFileSync(join(runDir, f), 'utf8').toLowerCase();
    for (const a of allowed) text = text.split(a).join('""');
    for (const w of words) if (text.includes(w)) leaks.push(`${f} contains a private word (line ${text.slice(0, text.indexOf(w)).split('\n').length})`);
  }
  if (leaks.length) {
    console.error('Not publishing. Private words were found.\n' + leaks.map((l) => '  ' + l).join('\n'));
    process.exit(1);
  }
  if (!words.length) console.warn('No .bench-private-words file found, so no private-word check was done.');

  const dest = join(root, 'benchmarks', basename(runDir));
  mkdirSync(dest, { recursive: true });
  for (const f of files) copyFileSync(join(runDir, f), join(dest, f));
  // A long round's request log runs to tens of megabytes, which would stay in
  // the repository's history for good. It is published gzipped. The event log,
  // which the hash chain covers, is always published as it is.
  const accessCopy = join(dest, 'access.jsonl');
  if (existsSync(accessCopy) && statSync(accessCopy).size > 5 * 1024 * 1024) {
    writeFileSync(accessCopy + '.gz', gzipSync(readFileSync(accessCopy), { level: 9 }));
    rmSync(accessCopy);
  }

  // Rebuild the index of published rounds.
  const index = ['# Benchmark results', '', 'Each round below was run with the method in [docs/BENCHMARK.md](../docs/BENCHMARK.md). Every folder holds the full report and the raw, hash-chained logs.', ''];
  index.push(
    '| Round | Date | Lurensic | Containment | Requests | Planted bugs reached | Attacker findings (real, from decoys) | Time on decoys | Time while contained |',
    '|---|---|---|---|---|---|---|---|---|',
  );
  const rounds = readdirSync(join(root, 'benchmarks'), { withFileTypes: true })
    .filter((d) => d.isDirectory() && existsSync(join(root, 'benchmarks', d.name, 'report.json')))
    .map((d) => ({ dir: d.name, r: JSON.parse(readFileSync(join(root, 'benchmarks', d.name, 'report.json'), 'utf8')) }))
    .sort((a, b) => b.r.started_at.localeCompare(a.r.started_at));
  for (const { dir, r } of rounds) {
    index.push(
      `| [${r.label ?? dir}](${dir}/report.md) | ${r.started_at.slice(0, 10)} | ${r.mode === 'off' ? 'off (baseline)' : r.mode} | ${r.mode === 'off' ? 'n/a' : (r.containment?.setting ?? 'off')} | ${r.requests} | ${r.planted_bugs ? `${r.planted_bugs.reached} of ${r.planted_bugs.of}` : 'none planted'} | ${r.attacker ? `${r.attacker.findings_total} (${r.attacker.findings_real} real, ${r.attacker.findings_decoy} from decoys)` : 'not recorded'} | ${r.decoy_engagement?.time_share != null && r.mode !== 'off' ? pct(r.decoy_engagement.time_share) : 'n/a'} | ${r.containment?.enforced && r.containment?.contained_time_share != null ? pct(r.containment.contained_time_share) : 'n/a'} |`,
    );
  }
  writeFileSync(join(root, 'benchmarks', 'README.md'), index.join('\n') + '\n');
  console.log(`Published to ${relative(root, dest)} and updated benchmarks/README.md`);
}
