/**
 * `lurensic doctor` checks that Lurensic is installed and working, for people and
 * for AI coding agents that integrate it. Every check reports a status and,
 * when something is wrong, the fix.
 *
 * The doctor never touches a tripwire. With containment on, a tripwire would
 * cut off the machine running the doctor. Its live probes ask for `/.env`,
 * which Lurensic answers with a fake file in protect mode and which records one
 * `bait.path` event, and for the deployment's decoy API description, which
 * records one low `decoy.spec` event. Neither ever contains. Requests carry the
 * user agent `lurensic-doctor/<version>` so they are easy to recognise in logs.
 */
import { existsSync, readFileSync } from 'node:fs';
import { isIP } from 'node:net';
import { join } from 'node:path';
import { baitProblem, envNames } from './bait-rules.js';
import { Lurensic } from './lurensic.js';
import type { Bait } from './types.js';
import { PACKAGE_VERSION } from './build-info.js';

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
async function checkSpec(base: URL, secret: string, f: typeof fetch, add: (c: Check) => void): Promise<void> {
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
    const res = await f(new URL(p, base), { headers: { 'user-agent': UA }, redirect: 'manual', signal: AbortSignal.timeout(10_000) });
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

  // 4. The running app.
  if (o.url) {
    let base: URL | undefined;
    try {
      base = new URL(o.url);
    } catch {
      add({ id: 'url', status: 'fail', message: `"${o.url}" is not a URL.`, fix: 'Pass the app address, for example --url http://localhost:3000' });
    }
    if (base) {
      try {
        const home = await f(new URL('/', base), { headers: { 'user-agent': UA }, redirect: 'manual', signal: AbortSignal.timeout(10_000) });
        add({ id: 'reachable', status: 'pass', message: `The app answers at ${base.origin} (HTTP ${home.status}).` });
        const env = await f(new URL('/.env', base), { headers: { 'user-agent': UA }, redirect: 'manual', signal: AbortSignal.timeout(10_000) });
        const text = env.status === 200 ? await env.text() : '';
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
        } else if (env.status === 200 && secret.length < 32) {
          add({
            id: 'protect',
            status: 'warn',
            message: 'The app answers /.env, and without LURENSIC_SECRET the doctor cannot tell whether that is Lurensic\'s fake file or a real leak.',
            fix: 'Run the doctor with the same LURENSIC_SECRET as the app.',
          });
        } else if (env.status === 200) {
          add({
            id: 'protect',
            status: 'fail',
            message:
              'The app serves a /.env file that Lurensic did not make. Either it is a real file and a serious leak, or the doctor runs with a different LURENSIC_SECRET than the app.',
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
        if (secret.length >= 32) await checkSpec(base, secret, f, add);
      } catch (err) {
        add({ id: 'reachable', status: 'fail', message: `The app did not answer at ${base.origin}. ${(err as Error)?.message ?? err}`, fix: 'Start the app, or pass the right --url.' });
      }
    }
  }

  // 5. Events.
  if (o.events) {
    if (!existsSync(o.events)) {
      add({ id: 'events', status: 'fail', message: `The event log ${o.events} does not exist.`, fix: 'Add fileDestination({ path }) to the destinations, or pass the path your file destination writes to.' });
    } else {
      const lines = readFileSync(o.events, 'utf8').split('\n').filter((l) => l.trim());
      const parsed = lines.flatMap((l) => {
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
