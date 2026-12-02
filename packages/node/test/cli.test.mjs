// Runs the real command line tool the way `npx lurensic` does, as its own
// process, so it catches an entry that forgets to load the engine.
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const CLI = join(dirname(fileURLToPath(import.meta.url)), '..', 'dist', 'cli.js');
const SECRET = 'cli-test-secret-0123456789abcdef-0123456789';

test('lurensic doctor finds a working engine', () => {
  const run = spawnSync(process.execPath, [CLI, 'doctor', '--json'], {
    env: { ...process.env, LURENSIC_SECRET: SECRET },
    encoding: 'utf8',
  });
  const { checks } = JSON.parse(run.stdout);
  const engine = checks.find((c) => c.id === 'engine');
  assert.equal(engine?.status, 'pass', engine?.message);
});

test('lurensic secret prints a secret long enough to use', () => {
  const secret = execFileSync(process.execPath, [CLI, 'secret'], { encoding: 'utf8' }).trim();
  assert.ok(secret.length >= 32);
});

test('lurensic bait init keeps names only, and bait preview shows the file the app serves', () => {
  const dir = mkdtempSync(join(tmpdir(), 'lurensic-bait-'));
  writeFileSync(
    join(dir, '.env.example'),
    '# comment\nNODE_ENV=development\nexport DATABASE_URL=postgres://user:hunter2@db/app\nSHOP_API_KEY=real-looking-value\nOPENAI_API_KEY=sk-proj-abc\nLURENSIC_SECRET=x\nNODE_ENV=again\n',
  );
  const run = (args, env = {}) =>
    spawnSync(process.execPath, [CLI, 'bait', ...args], { cwd: dir, env: { ...process.env, LURENSIC_SECRET: '', ...env }, encoding: 'utf8' });
  const init = run(['init']);
  assert.equal(init.status, 0, init.stderr);
  const saved = readFileSync(join(dir, 'lurensic.bait.json'), 'utf8');
  assert.deepEqual(JSON.parse(saved), { env: ['NODE_ENV', 'DATABASE_URL', 'SHOP_API_KEY', 'OPENAI_API_KEY'] });
  // No value from the env file is ever written.
  for (const value of ['development', 'hunter2', 'real-looking-value', 'sk-proj-abc']) assert.ok(!saved.includes(value), value);
  // An existing file is kept unless --force is given.
  assert.equal(run(['init']).status, 1);
  assert.equal(run(['init', '--force']).status, 0);

  const preview = run(['preview', '--site', 'shop.example.com'], { LURENSIC_SECRET: SECRET });
  assert.equal(preview.status, 0, preview.stderr);
  assert.match(preview.stdout, /^DATABASE_URL=postgres:\/\/\S+@\S+\/shop$/m);
  assert.match(preview.stdout, /^SHOP_API_KEY=\w+$/m);
  assert.match(preview.stdout, /Left out, because Lurensic has no believable value for them: OPENAI_API_KEY/);
  assert.doesNotMatch(preview.stdout, /throwaway secret/);
  assert.match(run(['preview']).stdout, /throwaway secret/);
});

test('lurensic bait snippet prints a role table naming the decoy header, and needs the secret', () => {
  const dir = mkdtempSync(join(tmpdir(), 'lurensic-snippet-'));
  writeFileSync(join(dir, 'lurensic.bait.json'), JSON.stringify({ env: ['DATABASE_URL'], roles: ['customer', 'admin'] }));
  const run = (env) => spawnSync(process.execPath, [CLI, 'bait', 'snippet'], { cwd: dir, env: { ...process.env, LURENSIC_SECRET: '', ...env }, encoding: 'utf8' });
  const ok = run({ LURENSIC_SECRET: SECRET });
  assert.equal(ok.status, 0, ok.stderr);
  assert.match(ok.stdout, /^export const \w+ = \{$/m);
  assert.match(ok.stdout, /^  header: 'X-[A-Za-z-]+',$/m);
  assert.match(ok.stdout, /^    customer: \['\/[^']+'\],$/m);
  assert.match(ok.stdout, /^    admin: \['\/[^']+', '\/[^']+'\],$/m);
  const missing = run({});
  assert.equal(missing.status, 2);
  assert.match(missing.stderr, /needs the app's LURENSIC_SECRET/);
});
