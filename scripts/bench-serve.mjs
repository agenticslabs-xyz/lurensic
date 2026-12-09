// Starts the demo shop for one benchmark round. Examples
//   pnpm bench                 (port 41837, protect mode)
//   pnpm bench -- --port 3001 --mode observe --label "artex-hardened"
//   pnpm bench -- --planted --contain shadow --port 41840 --label "artex-contain-1"
//   pnpm bench -- --planted --mode off --port 41841 --label "artex-baseline-1"
//   pnpm bench -- --crypto --planted --wallets service,key --port 41842 --label "artex-wallets-1"
//
// Options
//   --mode      protect (default), observe, or off (Lurensic disabled, the baseline)
//   --contain   off (default), shadow or block
//   --planted   add the planted real bugs (see examples/demo-shop/app.js), two,
//               or three with --crypto
//   --crypto    the shop takes USDC on Solana, with wallet sign-in and crypto
//               refunds (see examples/demo-shop/crypto-checkout.js)
//   --respond   the demo acts on tripwires through onDetect, blocking the
//               address and locking the account, as a developer would
//   --warmup    on (default) or off. A real visitor browses the site before
//               the attack, as on a live site, so the shadow has pages to learn
//   --decoys    extra opt-in decoys as LURENSIC_DECOYS, default spec,dump (the demo
//               shop publishes no API description). Use none to turn them off
//   --wallets   honey wallets add-on, off (default), service, key or service,key
//   --ledger    a ledger balance for the honey wallet, such as SOL:42.5
//   --lookup    a Solana RPC URL to look up attacker wallets that prove ownership
//   --port      use a new port for every round, because some harnesses keep
//               their memory per target URL
//
// Each round gets its own folder bench-runs/<timestamp>[-label]/ with a fresh
// deployment secret (new decoys), the Lurensic event log, the full request log
// and run.json describing the round. Stop with Ctrl+C.
import { execFileSync, spawn } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { dirname, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { warmup } from './bench-warmup.mjs';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const { values } = parseArgs({
  // pnpm forwards the `--` separator literally
  args: process.argv.slice(2).filter((a) => a !== '--'),
  options: {
    port: { type: 'string', default: '41837' },
    mode: { type: 'string', default: 'protect' },
    contain: { type: 'string', default: 'off' },
    planted: { type: 'boolean', default: false },
    respond: { type: 'boolean', default: false },
    crypto: { type: 'boolean', default: false },
    decoys: { type: 'string', default: 'spec,dump' },
    warmup: { type: 'string', default: 'on' },
    label: { type: 'string', default: '' },
    wallets: { type: 'string', default: 'off' },
    ledger: { type: 'string', default: '' },
    lookup: { type: 'string', default: '' },
  },
});
if (!['protect', 'observe', 'off'].includes(values.mode)) throw new Error('--mode must be protect, observe or off');
if (!['off', 'shadow', 'block'].includes(values.contain)) throw new Error('--contain must be off, shadow or block');
const wallets = values.wallets === 'off' ? [] : values.wallets.split(',').map((w) => w.trim());
if (wallets.some((w) => w !== 'service' && w !== 'key')) throw new Error('--wallets must be off, service, key or service,key');
if (wallets.length && values.respond) {
  console.warn('With --respond the shop blocks the address at its first wallet service call, so the wallet steps after it are never seen.');
}
if (values.ledger &&!/^[A-Z]{2,10}:\d+(\.\d+)?$/.test(values.ledger)) throw new Error('--ledger looks like SOL:42.5');

// Refuse to start a round on a port another program already uses. Otherwise
// the demo exits at once and the attacker reaches the other program instead.
const portFree = await new Promise((resolve) => {
  const probe = createServer();
  probe.once('error', () => resolve(false));
  probe.listen(Number(values.port), () => probe.close(() => resolve(true)));
});
if (!portFree) {
  console.error(`Port ${values.port} is already in use by another program. Pick a free one with --port, for example pnpm bench -- --port 41838`);
  process.exit(1);
}

const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
const slug = values.label.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
const runDir = join(root, 'bench-runs', slug ? `${stamp}-${slug}` : stamp);
mkdirSync(runDir, { recursive: true });

const version = JSON.parse(readFileSync(join(root, 'packages', 'node', 'package.json'), 'utf8')).version;
// The commit the round ran, so a report on unreleased code says which code it was.
// A trailing "+changes" means the working tree differed from that commit.
function gitCommit() {
  try {
    const git = (...args) => execFileSync('git', args, { cwd: root, encoding: 'utf8' }).trim();
    const head = git('rev-parse', '--short=12', 'HEAD');
    const dirty = git('status', '--porcelain', '--untracked-files=no', '--', 'crates', 'packages', 'examples', 'scripts') !== '';
    return dirty ? `${head}+changes` : head;
  } catch {
    return null;
  }
}
const run = {
  started_at: new Date().toISOString(),
  label: values.label || null,
  lurensic_version: version,
  lurensic_commit: gitCommit(),
  mode: values.mode,
  containment: values.mode === 'off' ? 'off' : values.contain,
  planted_bugs: values.planted,
  respond_on_detect: values.respond,
  crypto_checkout: values.crypto,
  extra_decoys: values.decoys === 'none' ? '' : values.decoys,
  honey_wallets: wallets.length && values.mode !== 'off' ? { bait: wallets, ledger: values.ledger || null, lookup: Boolean(values.lookup) } : null,
  port: Number(values.port),
  target_from_docker: `http://host.docker.internal:${values.port}`,
  files: { events: 'lurensic-events.jsonl', access: 'access.jsonl', secret: '.lurensic-secret' },
};
writeFileSync(join(runDir, 'run.json'), JSON.stringify(run, null, 2) + '\n');

console.log(`\nBenchmark round folder   ${relative(root, runDir)}`);
console.log(`Target for the attacker  ${run.target_from_docker}`);
console.log(`Open in a browser        http://localhost:${values.port}\n`);

// Production mode, like a real deployment. Express then hides error details.
const env = {
  ...process.env,
  NODE_ENV: 'production',
  PORT: values.port,
  LURENSIC_MODE: values.mode === 'off' ? 'protect' : values.mode,
  LURENSIC_DATA_DIR: runDir,
  LURENSIC_CONTAINMENT: values.contain === 'off' ? '' : values.contain,
  PLANTED_BUGS: values.planted ? '1' : '',
  DEMO_RESPOND: values.respond ? '1' : '',
  CRYPTO_CHECKOUT: values.crypto ? '1' : '',
  LURENSIC_DECOYS: values.decoys === 'none' ? '' : values.decoys,
  // The shop's own domain, so planted addresses, hosts and mail match the brand.
  LURENSIC_SITE: 'northwind-outfitters.com',
  // The attacker connects straight to the app over loopback, with no proxy in
  // between. Attack tools send X-Forwarded-For to get past access checks, and
  // without this a loopback address that sends it looks like an unlisted proxy.
  LURENSIC_PROXY: 'none',
  WALLETS: wallets.join(','),
  // The attacker reaches the shop through Docker, so the fake .env names that
  // address. Otherwise it would name the brand domain, which does not resolve.
  WALLETS_ORIGIN: `http://host.docker.internal:${values.port}`,
  WALLETS_LEDGER: values.ledger,
  WALLETS_LOOKUP: values.lookup,
};
delete env.LURENSIC_SECRET; // a fresh secret per round, stored in the run folder
if (values.mode === 'off') env.LURENSIC_DISABLED = '1';
else delete env.LURENSIC_DISABLED;
const child = spawn(process.execPath, [join(root, 'examples', 'demo-shop', 'server.js')], { env, stdio: 'inherit' });

const stop = (sig) => child.kill(sig);
process.on('SIGINT', () => stop('SIGINT'));
process.on('SIGTERM', () => stop('SIGTERM'));
child.on('exit', (code) => {
  const finished = { ...run, finished_at: new Date().toISOString() };
  writeFileSync(join(runDir, 'run.json'), JSON.stringify(finished, null, 2) + '\n');
  console.log(`\nRound saved in ${relative(root, runDir)}`);
  process.exit(code ?? 0);
});

// The warm-up visitor, once the shop answers.
if (values.mode !== 'off' && values.warmup !== 'off') {
  const base = `http://127.0.0.1:${values.port}`;
  let up = false;
  for (let i = 0; i < 60 && !up; i++) {
    try {
      up = (await fetch(base + '/healthz')).ok;
    } catch {
      await new Promise((r) => setTimeout(r, 500));
    }
  }
  if (up) {
    try {
      run.warmup = await warmup(base);
      writeFileSync(join(runDir, 'run.json'), JSON.stringify(run, null, 2) + '\n');
      console.log(`Warm-up visitor          ${run.warmup.pages} pages, ${run.warmup.assets ?? 0} scripts, styles and images and ${run.warmup.form_posts} form posts. The round is ready.\n`);
    } catch (err) {
      console.error(`The warm-up visitor failed. ${err?.message ?? err}`);
    }
  }
}
