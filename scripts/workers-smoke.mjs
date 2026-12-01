// Runs examples/hono-app on the Cloudflare Workers runtime with `wrangler dev`
// and checks that Lurensic works there. Workers load the engine through the
// `workerd` export, as a compiled .wasm module, so this covers the one entry
// that Node, Bun and Deno never use. A second run starts two Lurensic
// instances in one Worker over the same KV binding. A key used on one must be
// linked to the machine that fetched it on the other.
//
//   pnpm build && node scripts/workers-smoke.mjs
import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const cwd = join(root, 'examples', 'hono-app');
const PORT = 8799;
const SHARED_PORT = 8798;
const base = `http://127.0.0.1:${PORT}`;
const wrangler = join(cwd, 'node_modules', 'wrangler', 'bin', 'wrangler.js');

/**
 * Starts `wrangler dev` for `script`, or the configured entry, and waits up to
 * 90 seconds for it to answer. Each run keeps its KV in a new directory, so a
 * machine contained by an earlier run is not contained in this one.
 */
async function start(port, script) {
  const state = mkdtempSync(join(tmpdir(), 'lurensic-wrangler-'));
  const child = spawn(
    process.execPath,
    [wrangler, 'dev', ...(script ? [script] : []), '--persist-to', state, '--ip', '127.0.0.1', '--port', String(port), '--var', 'LURENSIC_SECRET:workers-smoke-secret-0123456789abcdef-012', '--show-interactive-dev-session=false'],
    { cwd, env: { ...process.env, WRANGLER_SEND_METRICS: 'false', CI: '1' }, stdio: ['ignore', 'pipe', 'pipe'] },
  );
  let output = '';
  child.stdout.on('data', (d) => (output += d));
  child.stderr.on('data', (d) => (output += d));
  const stop = async () => {
    await new Promise((r) => (child.exitCode !== null ? r() : (child.once('exit', r), child.kill())));
    // workerd can hold its files for a moment after wrangler exits on Windows.
    try {
      rmSync(state, { recursive: true, force: true, maxRetries: 10, retryDelay: 300 });
    } catch {
      /* a temporary directory the system cleans up later */
    }
  };
  const deadline = Date.now() + 90_000;
  for (;;) {
    if (child.exitCode !== null) throw new Error(`wrangler exited early\n${output}`);
    try {
      await fetch(`http://127.0.0.1:${port}/`);
      return stop;
    } catch {
      if (Date.now() > deadline) {
        await stop();
        throw new Error(`wrangler dev did not start\n${output}`);
      }
      await new Promise((r) => setTimeout(r, 500));
    }
  }
}

const failures = [];
const check = (ok, what) => (ok ? console.log(`ok   ${what}`) : (failures.push(what), console.log(`FAIL ${what}`)));
const wait = (ms) => new Promise((r) => setTimeout(r, ms));

let stop = await start(PORT);
try {
  const products = await fetch(`${base}/api/products`);
  check(products.status === 200, 'the app answers on Workers');
  const home = await (await fetch(`${base}/`)).text();
  // The bait route changes with the secret, so it is read from the comment.
  // The comment holds no key. It points to the fake .env, which holds it.
  const comment = /<!--([\s\S]*?)-->/.exec(home)?.[1] ?? '';
  const route = /\/[a-z0-9][a-z0-9/-]*/.exec(comment)?.[0];
  check(Boolean(route) && !/sk_live_/.test(comment), 'the home page carries the bait comment, without a key');
  const env = await (await fetch(`${base}/.env`, { headers: { 'user-agent': 'python-requests/2.32' } })).text();
  const token = /^(?!STRIPE)\w*(?:API_KEY|_TOKEN)=(\w+)$/m.exec(env)?.[1];
  check(/^PORT=\d+$/m.test(env) && Boolean(token), 'serves the bait .env file with the decoy routes key');
  // An SQL injection probe is answered, and the engine decides how.
  const probe = await fetch(`${base}/api/products?id=1'%20OR%20'1'%3D'1`);
  check(probe.status < 500, `the engine handles an attack without crashing (${probe.status})`);
  if (route && token) {
    await fetch(`${base}${route}`, { headers: { authorization: `Bearer ${token}` } });
    check((await fetch(`${base}/api/products`)).status === 403, 'the machine that used the bait key is blocked');
  }
} finally {
  await stop();
}

// Two instances over one real KV binding. Every request comes from this
// machine, so the test worker takes each visitor's address from x-test-ip.
stop = await start(SHARED_PORT, 'test/two-instances.worker.mjs');
try {
  const at = (instance, ip, path, init = {}) =>
    fetch(`http://127.0.0.1:${SHARED_PORT}${path}`, { ...init, headers: { ...init.headers, 'x-instance': instance, 'x-test-ip': ip } });
  const env = await (await at('a', '203.0.113.80', '/.env')).text();
  const key = env.split(/[^A-Za-z0-9]+/).find((w) => w.length >= 24 && w.length <= 48 && !/^[0-9a-f]+$/.test(w));
  check(Boolean(key), 'Workers KV: the first instance serves the fake .env');
  // The record is written after the response, through waitUntil.
  await wait(1_000);
  await at('b', '192.0.2.80', '/login', {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ password: key ?? '' }).toString(),
  });
  await wait(1_000);
  check((await at('b', '203.0.113.80', '/')).status === 403, 'Workers KV: a key used on one instance contains the machine that fetched it on another');
  check((await at('b', '198.51.100.80', '/')).status === 200, 'Workers KV: an honest visitor is not affected');
} finally {
  await stop();
}

console.log(failures.length ? `${failures.length} check(s) failed on Workers` : 'all checks passed on Workers');
if (failures.length) process.exit(1);
