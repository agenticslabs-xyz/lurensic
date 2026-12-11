/**
 * `lurensic doctor` checks that Lurensic is installed and working, for people and
 * for AI coding agents that integrate it. Every check reports a status and,
 * when something is wrong, the fix.
 *
 * The doctor never touches a tripwire, and with the app's secret it never
 * gets its own machine flagged or contained, whatever the containment trigger
 * or thresholds. Its live probes ask for the home page, for `/.env`, which
 * Lurensic answers with a fake file in protect mode, and for the deployment's
 * decoy API description and the common names for one. With an event log it
 * also posts a small JSON body and a small form body to `/lurensic-doctor`, a
 * path of its own that no decoy uses, so Lurensic can report a body no parser
 * read. Each probe carries an `x-lurensic-doctor` header keyed with the secret
 * and bound to its method, path and time. Lurensic logs the `bait.path` and
 * `decoy.spec` events of a signed probe marked as the doctor's, without
 * scoring them, and does not count its 401, 403 or 404 answers. Requests carry
 * the user agent `lurensic-doctor/<version>` so they are easy to recognise in
 * logs.
 */
import { existsSync, readFileSync } from 'node:fs';
import { isIP } from 'node:net';
import { join } from 'node:path';
import { baitProblem, envNames } from './bait-rules.js';
import { Lurensic } from './lurensic.js';
import type { Bait, BodyKind } from './types.js';
import { PACKAGE_VERSION } from './build-info.js';
import { randomHex } from './platform.js';

export type CheckStatus = 'pass' | 'warn' | 'fail' | 'info';

export interface Check {
  id: string;
  status: CheckStatus;
  message: string;
  /** What to do about a warning or failure. */
  fix?: string;
}

export interface DoctorOptions {
  /** Base URL of the running app, such as http://localhost:3000. Enables the live checks. */
  url?: string;
  /** Path of the Lurensic event log written by `fileDestination`, to confirm events arrive. */
  events?: string;
  /** Path of a JSON blocklist written by `blocklistFile({ format: 'json' })`, to check enforcement output. */
  blocklist?: string;
  /** Defaults to `process.env`. */
  env?: NodeJS.ProcessEnv;
  /** Defaults to the global `fetch`. */
  fetch?: typeof fetch;
  /** Where to look for `lurensic.bait.json`. Defaults to the working directory. */
  cwd?: string;
}

/** The host-written bait the app is likely to use, from LURENSIC_BAIT or `lurensic.bait.json`. */
function findBait(env: NodeJS.ProcessEnv, cwd: string): { source: string; bait: unknown } | null {
  if (env.LURENSIC_BAIT) {
    try {
      return { source: 'LURENSIC_BAIT', bait: JSON.parse(env.LURENSIC_BAIT) };
    } catch {
      return { source: 'LURENSIC_BAIT', bait: env.LURENSIC_BAIT };
    }
  }
  const file = join(cwd, 'lurensic.bait.json');
  if (!existsSync(file)) return null;
  try {
    return { source: 'lurensic.bait.json', bait: JSON.parse(readFileSync(file, 'utf8')) };
  } catch {
    return { source: 'lurensic.bait.json', bait: 'unreadable' };
  }
}

const UA = `lurensic-doctor/${PACKAGE_VERSION}`;

/** Where the body probes go. A path of the doctor's own that no decoy uses. */
const BODY_PROBE_PATH = '/lurensic-doctor';
/** How long the doctor waits for the app to log this run's last probe. */
const MARKER_WAIT_MS = 5_000;
const BODY_PROBES: Array<[string, string]> = [
  ['application/json', '{"doctor":"lurensic"}'],
  ['application/x-www-form-urlencoded', 'doctor=lurensic'],
];
/** Every kind of body, in the order the doctor names them. */
const BODY_ORDER: BodyKind[] = ['json', 'form', 'text', 'xml'];
/** The kinds the doctor's own probes send. */
const BODY_EXPECTED: BodyKind[] = ['json', 'form'];
const RAW_BODY = 'express.json({ verify: (req, _res, buf) => { req.rawBody = buf } })';
const BODY_NAME: Record<BodyKind, string> = { json: 'JSON', form: 'form data', text: 'plain text', xml: 'XML' };
const BODY_PARSER: Record<BodyKind, string> = {
  json: 'express.json()',
  form: 'express.urlencoded({ extended: false })',
  text: 'express.text()',
  xml: "express.text({ type: ['application/xml', 'text/xml'] })",
};

/**
 * Does `text` hold a planted credential this deployment minted? The fake
 * files have no fixed wording, so the doctor recognises them by their keys.
 */
async function holdsPlantedKey(secret: string, text: string): Promise<boolean> {
  if (secret.length < 32 || !text) return false;
  try {
    const k = new Lurensic({ secret, destinations: [], logger: { warn() {} } });
    const v = k.inspect({ ip: '192.0.2.1', method: 'GET', host: 'localhost', path: '/', query: `v=${encodeURIComponent(text)}`, headers: [] });
    await k.close();
    return v.rules.includes('honeytoken.used');
  } catch {
    return false;
  }
}

/** The headers for one live probe, signed when the doctor has the secret. */
type Sign = (method: string, url: URL) => Record<string, string>;

function isPrivate(ip: string): boolean {
  const a = ip.replace(/^::ffff:/i, '');
  if (isIP(a) === 4) {
    const [p, q] = a.split('.').map(Number) as [number, number];
    return p === 10 || p === 127 || (p === 172 && q >= 16 && q < 32) || (p === 192 && q === 168) || (p === 100 && q >= 64 && q < 128);
  }
  return a === '::1' || /^f[cd]/i.test(a) || /^fe80/i.test(a);
}

/**
 * Where this deployment's decoy API description goes, the paths that
 * redirect to it, and what the app answers there. A real description at any
 * of them must not be shadowed.
 */
async function checkSpec(base: URL, secret: string, f: typeof fetch, headers: Sign, add: (c: Check) => void): Promise<void> {
  let path: string | undefined;
  let aliases: string[] = [];
  let routes: string[] = [];
  try {
    const k = new Lurensic({ secret, mode: 'protect', decoys: { spec: true }, destinations: [], logger: { warn() {} } });
    const d = k.manifest()?.decoys as { spec_path?: string; spec_aliases?: string[]; routes?: string[] } | undefined;
    path = d?.spec_path ?? undefined;
    aliases = d?.spec_aliases ?? [];
    routes = d?.routes ?? [];
    await k.close();
  } catch {
    return;
  }
  if (!path) return;
  const fetchText = async (p: string): Promise<{ status: number; text: string }> => {
    const url = new URL(p, base);
    const res = await f(url, { headers: headers('GET', url), redirect: 'manual', signal: AbortSignal.timeout(10_000) });
    return { status: res.status, text: res.status === 200 ? await res.text() : '' };
  };
  const main = await fetchText(path);
  // The decoy description lists exactly this deployment's decoy routes.
  if (routes.length > 0 && routes.every((r) => main.text.includes(JSON.stringify(r)))) {
    add({ id: 'spec', status: 'pass', message: `The decoy API description is served at ${path}, and ${aliases.length} other common paths redirect to it.` });
    return;
  }
  const real: string[] = [];
  for (const p of [path, ...aliases]) {
    const r = p === path ? main : await fetchText(p);
    if (r.status === 200 && /"(openapi|swagger)"\s*:/.test(r.text)) real.push(p);
  }
  if (real.length > 0) {
    add({
      id: 'spec',
      status: 'warn',
      message: `The app publishes its own API description at ${real.join(', ')}. The decoy description would take that place.`,
      fix: `Leave decoys.spec off, or add ${real.map((p) => `'${p}'`).join(', ')} to decoys.reservedPaths so Lurensic leaves them alone.`,
    });
  } else {
    add({
      id: 'spec',
      status: 'info',
      message: `The decoy API description is off or Lurensic is in observe mode. The app serves no description at ${path} or the ${aliases.length} other common paths, so it is safe to turn on.`,
      fix: 'Set LURENSIC_DECOYS=spec, or decoys: { spec: true }, in protect mode.',
    });
  }
}

export async function runDoctor(o: DoctorOptions = {}): Promise<Check[]> {
  const env = o.env ?? process.env;
  const f = o.fetch ?? fetch;
  const checks: Check[] = [];
  const add = (c: Check): void => {
    checks.push(c);
  };

  // 1. Configuration in the environment.
  const secret = env.LURENSIC_SECRET ?? '';
  if (!secret) {
    add({
      id: 'secret',
      status: env.NODE_ENV === 'production' ? 'fail' : 'warn',
      message: 'LURENSIC_SECRET is not set in this environment. In production Lurensic then switches itself off and lets every request through.',
      fix: 'Generate one with `npx @agenticslabs/lurensic secret` and set it as LURENSIC_SECRET wherever the app runs. Keep it out of source control.',
    });
  } else if (secret.length < 32) {
    add({ id: 'secret', status: 'fail', message: 'LURENSIC_SECRET is shorter than 32 characters, so Lurensic will refuse it.', fix: 'Replace it with the output of `npx @agenticslabs/lurensic secret`.' });
  } else {
    add({ id: 'secret', status: 'pass', message: 'LURENSIC_SECRET is set and long enough.' });
  }
  if (['1', 'true', 'yes'].includes(env.LURENSIC_DISABLED ?? '')) {
    add({ id: 'kill_switch', status: 'warn', message: 'LURENSIC_DISABLED is set, so Lurensic is switched off.', fix: 'Unset LURENSIC_DISABLED to turn Lurensic back on.' });
  }
  const mode = env.LURENSIC_MODE;
  if (mode && mode !== 'observe' && mode !== 'protect') {
    add({ id: 'mode', status: 'fail', message: `LURENSIC_MODE is "${mode}", which is not a mode.`, fix: 'Use observe or protect.' });
  }

  // 2. The engine loads and detects.
  try {
    const k = new Lurensic({ secret: secret.length >= 32 ? secret : 'lurensic-doctor-temporary-secret-0123456789', mode: 'observe', destinations: [], logger: { warn() {} } });
    const v = k.inspect({ ip: '198.51.100.1', method: 'GET', host: 'doctor.local', path: '/search', query: "q=1'%20OR%20'1'%3D'1", headers: [['user-agent', UA]] });
    await k.close();
    if (k.isEnabled && v.rules.includes('payload.sqli')) add({ id: 'engine', status: 'pass', message: 'The Lurensic engine loads and detects a test attack.' });
    else add({ id: 'engine', status: 'fail', message: 'The Lurensic engine did not detect a test attack.', fix: 'Reinstall @agenticslabs/lurensic. If you bundle the app, check that the bundler keeps the package entry, which loads the engine.' });
  } catch (err) {
    add({ id: 'engine', status: 'fail', message: `The Lurensic engine failed to load. ${(err as Error)?.message ?? err}`, fix: 'Reinstall @agenticslabs/lurensic. Node 20 or newer is required.' });
  }

  // 3. Host-written bait.
  const found = findBait(env, o.cwd ?? process.cwd());
  const baitIssue = found ? baitProblem(found.bait) : null;
  const bait = found && !baitIssue ? (found.bait as Bait) : null;
  if (!found) {
    add({
      id: 'bait',
      status: 'info',
      message: "No host bait found, so the fake .env uses names from Lurensic's public lists. Your app's own names are in no list.",
      fix: 'Run npx @agenticslabs/lurensic bait init, pass lurensic.bait.json to Lurensic as decoys.bait, and check the result with lurensic bait preview.',
    });
  } else if (baitIssue) {
    add({ id: 'bait', status: 'warn', message: `${found.source} cannot be used. ${baitIssue}`, fix: 'Write it again with npx @agenticslabs/lurensic bait init --force.' });
  } else {
    add({ id: 'bait', status: 'pass', message: `${found.source} lists ${bait?.env?.length ?? 0} of your app's .env names for the fake .env.` });
  }

  // 4. The running app. `run` names this run's last probe, see below.
  let run: string | null = null;
  if (o.url) {
    let base: URL | undefined;
    try {
      base = new URL(o.url);
    } catch {
      add({ id: 'url', status: 'fail', message: `"${o.url}" is not a URL.`, fix: 'Pass the app address, for example --url http://localhost:3000' });
    }
    // Every live probe is signed with the secret, so the app logs it without
    // scoring it, and running the doctor again and again never flags or
    // contains this machine. Unsigned probes would score, so without a usable
    // secret the doctor sends none.
    let signer: Lurensic | null = null;
    if (base && secret.length >= 32) {
      try {
        signer = new Lurensic({ secret, destinations: [], logger: { warn() {} } });
      } catch {
        signer = null;
      }
    }
    const headers: Sign = (method, url) => {
      const h: Record<string, string> = { 'user-agent': UA };
      const value = signer?.doctorHeader(method, url.pathname, url.search.slice(1));
      if (value) h['x-lurensic-doctor'] = value;
      return h;
    };
    const get = (url: URL) => f(url, { headers: headers('GET', url), redirect: 'manual', signal: AbortSignal.timeout(10_000) });
    if (base && !signer) {
      add({
        id: 'reachable',
        status: 'warn',
        message: "The doctor did not check the running app. It signs its probes with the app's LURENSIC_SECRET so they never add to this machine's score, and it has no usable secret.",
        fix: "Run the doctor with the app's own LURENSIC_SECRET.",
      });
    } else if (base) {
      try {
        const home = await get(new URL('/', base));
        await home.body?.cancel();
        add({ id: 'reachable', status: 'pass', message: `The app answers at ${base.origin} (HTTP ${home.status}).` });
        const env = await get(new URL('/.env', base));
        const text = env.status === 200 ? await env.text() : '';
        // A .env Lurensic did not make means another secret or a real leak.
        // The app then refuses the signature, so the doctor stops here.
        let foreignEnv = false;
        if (await holdsPlantedKey(secret, text)) {
          add({ id: 'protect', status: 'pass', message: 'Lurensic is mounted and running in protect mode. It answered a probe for /.env with a fake file.' });
          const served = envNames(text);
          if (bait?.env?.length && !bait.env.some((n) => served.includes(n))) {
            add({
              id: 'bait_served',
              status: 'warn',
              message: `The app serves the built-in .env names, not the ones in ${found?.source}.`,
              fix: 'Pass the bait file to Lurensic as decoys.bait, or set LURENSIC_BAIT on the app to its contents.',
            });
          }
        } else if (env.status === 200) {
          foreignEnv = true;
          add({
            id: 'protect',
            status: 'fail',
            message:
              "The app serves a /.env file that Lurensic did not make. Either it is a real file and a serious leak, or the doctor runs with a different LURENSIC_SECRET than the app. With another secret the app does not accept the doctor's signature, so its probes add to this machine's score, and the doctor stopped here.",
            fix: 'First check that the doctor and the app use the same LURENSIC_SECRET. If they do, stop serving dotfiles (check static file middleware), rotate every secret in that file, then mount Lurensic before your routes.',
          });
        } else {
          add({
            id: 'protect',
            status: 'info',
            message: 'Lurensic did not answer a probe for /.env. That is expected in observe mode. In protect mode it means the middleware is not mounted before your routes, or bait files are turned off.',
            fix: 'In protect mode, mount Lurensic after the body parsers and before your routes and static files.',
          });
        }
        if (!foreignEnv) {
          // A harmless JSON body and form body to a path no route has, so
          // Lurensic reports a kind that no global parser read. Only with an
          // event log, the one place the doctor can see the result.
          for (const [type, body] of o.events ? BODY_PROBES : []) {
            const url = new URL(BODY_PROBE_PATH, base);
            await f(url, {
              method: 'POST',
              headers: { ...headers('POST', url), 'content-type': type },
              body,
              redirect: 'manual',
              signal: AbortSignal.timeout(10_000),
            })
              .then((r) => r.body?.cancel())
              .catch(() => {});
          }
          await checkSpec(base, secret, f, headers, add);
          // Last, a probe whose event shows that everything this run raised
          // is in the log. Its query names this run.
          if (o.events) {
            run = randomHex(8);
            await get(new URL(`/.env?run=${run}`, base))
              .then((r) => r.body?.cancel())
              .catch(() => {});
          }
        }
      } catch (err) {
        add({ id: 'reachable', status: 'fail', message: `The app did not answer at ${base.origin}. ${(err as Error)?.message ?? err}`, fix: 'Start the app, or pass the right --url.' });
      }
    }
    await signer?.close().catch(() => {});
  }

  // 5. Events.
  if (o.events) {
    // The app writes events in the background, and on a new log the first
    // one creates the file, so give this run's last probe a few seconds.
    const logged = (): boolean => {
      try {
        return readFileSync(o.events!, 'utf8').includes(`run=${run}`);
      } catch {
        return false;
      }
    };
    for (let waited = 0; run && !logged() && waited < MARKER_WAIT_MS; waited += 25) {
      await new Promise((r) => setTimeout(r, 25));
    }
    if (!existsSync(o.events)) {
      add({ id: 'events', status: 'fail', message: `The event log ${o.events} does not exist.`, fix: 'Add fileDestination({ path }) to the destinations, or pass the path your file destination writes to.' });
    } else {
      const parsed: Array<Record<string, any>> =
        readFileSync(o.events, 'utf8')
          .split('\n')
          .filter((l) => l.trim())
          .flatMap((l) => {
            try {
              return [JSON.parse(l) as Record<string, any>];
            } catch {
              return [];
            }
          });
      const started = parsed.filter((e) => e.rule === 'system.started').pop();
      if (!started) {
        add({ id: 'events', status: 'warn', message: 'The event log has no system.started event, so the engine has not started with this log.', fix: 'Check that the app writes to this file and restart it.' });
      } else {
        const ev = started.evidence ?? {};
        add({
          id: 'events',
          status: 'pass',
          message: `The engine started in ${started.mode} mode (containment ${ev.containment ?? 'off'}, bait files ${ev.bait_files ? 'on' : 'off'}, JSON decoys ${ev.json_decoys ? 'on' : 'off'}).`,
        });
      }
      // What the app logged since it last started.
      const since = parsed.slice(Math.max(0, parsed.lastIndexOf(started as Record<string, any>)));
      // This run's last probe. Once its event is in the log, so is
      // everything the run raised before it.
      const marker = run ? since.find((e) => e.source?.user_agent === UA && e.request?.query === `run=${run}`) : undefined;
      // The app marks a probe it accepted as signed, and logs one on every
      // run. A probe logged without the mark scored like any request.
      const latest = marker ?? since.filter((e) => e.source?.user_agent === UA && (e.rule === 'bait.path' || e.rule === 'decoy.spec')).pop();
      const signed = latest?.evidence?.doctor === true;
      if (o.url && secret.length >= 32 && latest && !signed) {
        add({
          id: 'signature',
          status: 'warn',
          message:
            "The app logged the doctor's probes as ordinary requests, so it did not accept their signature. Each run then adds to this machine's score, and with containment on the flagged trigger a few runs can contain it.",
          fix: "Run the doctor with the app's own LURENSIC_SECRET and a clock within a few minutes of the app's. Pass the app's own address with --url if a proxy in front of it rewrites paths.",
        });
      }
      // The doctor's own body probes go to a path no route has, so one left
      // unread means no parser for that kind runs before Lurensic. Other
      // unread bodies may be a route that reads its own, such as a webhook.
      const unread = (doctor: boolean) =>
        BODY_ORDER.filter((kind) => since.some((e) => e.rule === 'system.body_unread' && e.evidence?.body === kind && (e.evidence?.doctor === true) === doctor));
      const missing = unread(true).filter((k) => BODY_EXPECTED.includes(k));
      const others = unread(false).filter((k) => !missing.includes(k));
      if (missing.length > 0) {
        add({
          id: 'body',
          status: 'warn',
          message: `Lurensic could not inspect the ${missing.map((k) => BODY_NAME[k]).join(' or ')} body the doctor sent, because no body parser had read it when Lurensic ran. Attacks in such bodies go unseen.`,
          fix:
            `In Express, if the app's routes read such bodies, mount ${missing.map((k) => BODY_PARSER[k]).join(' and ')} before Lurensic.` +
            (missing.includes('json') ? ` A webhook that checks a signature on the raw body can keep it with ${RAW_BODY}.` : '') +
            ' If no route reads them, or only one that reads or forwards its own raw body, such as a webhook or a proxy, nothing needs to change.',
        });
      } else if (others.length > 0) {
        add({
          id: 'body',
          status: 'info',
          message: `Lurensic saw request bodies sent as ${others.map((k) => BODY_NAME[k]).join(' or ')} that no body parser had read when it ran. That is expected for a route that reads its own body, such as a webhook.`,
          fix: `If the app's routes read such bodies, mount ${others.map((k) => BODY_PARSER[k]).join(' and ')} before Lurensic.`,
        });
      } else if (started && marker && signed) {
        // Without `system.started` the log may drop info events, the unread
        // body ones included, so a pass needs it.
        add({ id: 'body', status: 'pass', message: 'Lurensic read the JSON and form bodies the doctor sent.' });
      } else if (o.url && run && !marker) {
        add({
          id: 'body',
          status: 'info',
          message: "This run's events are not in the log yet, so the doctor could not check how request bodies are read. Events are written in the background, so run the doctor again in a few seconds.",
        });
      }
      const mine = parsed.filter((e) => e.source?.user_agent === UA);
      const seen = mine.map((e) => e.source?.ip).filter(Boolean).pop();
      if (o.url && mine.length === 0) {
        add({ id: 'detection', status: 'info', message: 'No events from the doctor\'s probes are in the log yet. Events are written in the background, so run the doctor again in a few seconds.' });
      } else if (seen) {
        const remote = o.url ? !['localhost', '127.0.0.1', '[::1]'].includes(new URL(o.url).hostname) : false;
        if (remote && isPrivate(seen)) {
          add({
            id: 'client_address',
            status: 'warn',
            message: `Lurensic saw the doctor's requests as coming from ${seen}, a private address. Behind a proxy or load balancer that usually means every visitor looks like the proxy, so one attacker could get everyone contained.`,
            fix: "Set LURENSIC_PROXY=cloudflare when Cloudflare connects to the app directly, or LURENSIC_PROXY=render on Render. For other proxies set clientAddress: { trustedProxies: ['<your proxy addresses>'] }, and add cloudflare: true behind Cloudflare.",
          });
        } else {
          add({ id: 'client_address', status: 'pass', message: `Lurensic saw the doctor's requests as coming from ${seen}.` });
        }
      }
    }
  }

  // 6. Enforcement output.
  if (o.blocklist) {
    if (!existsSync(o.blocklist)) {
      add({ id: 'blocklist', status: 'info', message: `${o.blocklist} does not exist yet. blocklistFile creates it when Lurensic starts.`, fix: 'Check that containment is on and blocklistFile points at this path.' });
    } else {
      try {
        const parsed = JSON.parse(readFileSync(o.blocklist, 'utf8')) as { entries?: unknown[] };
        add({ id: 'blocklist', status: 'pass', message: `${o.blocklist} is a valid JSON blocklist with ${parsed.entries?.length ?? 0} entries.` });
      } catch {
        add({
          id: 'blocklist',
          status: 'warn',
          message: `${o.blocklist} is not a JSON blocklist, so the doctor cannot check it.`,
          fix: "Pass the path of a blocklistFile({ path, format: 'json' }) file, or leave --blocklist out.",
        });
      }
    }
  }
  return checks;
}

const LABEL: Record<CheckStatus, string> = { pass: 'PASS', warn: 'WARN', fail: 'FAIL', info: 'INFO' };

export function formatChecks(checks: Check[]): string {
  const lines = checks.map((c) => `${LABEL[c.status]}  ${c.message}${c.fix ? `\n      ${c.fix}` : ''}`);
  const fails = checks.filter((c) => c.status === 'fail').length;
  const warns = checks.filter((c) => c.status === 'warn').length;
  lines.push('', fails ? `${fails} problem(s) to fix.` : warns ? `No failures, ${warns} warning(s).` : 'Everything checked is in order.');
  return lines.join('\n') + '\n';
}
