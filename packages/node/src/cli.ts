#!/usr/bin/env node
import { randomBytes } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
// Import through the package entry, which loads the engine. Importing doctor.js
// directly gives a Lurensic with no engine, and the doctor then reports a broken
// install on every machine.
import { BAIT_FILE, formatChecks, formatPreview, formatRoleTable, initBait, previewBait, readBait, roleTable, runDoctor, verifyChain } from './index.js';

const HELP = `Lurensic command line tool. Deception-based defence against AI-driven attacks.

Commands
  lurensic secret              Print a new random deployment secret for LURENSIC_SECRET
  lurensic doctor [options]    Check that Lurensic is installed and working
      --url <url>            Also probe the running app, for example http://localhost:3000.
                             Needs the app's LURENSIC_SECRET, which signs the probes
      --events <file>        Also read the event log written by fileDestination
      --blocklist <file>     Also check a JSON blocklist written by blocklistFile
      --json                 Print the results as JSON, for scripts and AI agents
  lurensic bait init [options] Write lurensic.bait.json from the variable names in .env.example
      --from <file>          Read this env file instead. Only names are read, never values
      --out <file>           Write here instead of lurensic.bait.json
      --force                Replace an existing file
  lurensic bait preview        Print the fake .env and bait comment your app will serve
      --file <file>          Read this bait file instead of lurensic.bait.json
      --site <host>          Your public host name, as LURENSIC_SITE
  lurensic bait snippet        Print a role table for your frontend code that names the decoy role header
      --file <file>          Read this bait file instead of lurensic.bait.json
  lurensic verify-log <file>   Verify the hash chain of a Lurensic JSON-lines event log
  lurensic help                Show this help
`;

const { values, positionals } = parseArgs({
  args: process.argv.slice(2),
  allowPositionals: true,
  options: {
    url: { type: 'string' },
    events: { type: 'string' },
    blocklist: { type: 'string' },
    from: { type: 'string' },
    out: { type: 'string' },
    file: { type: 'string' },
    site: { type: 'string' },
    force: { type: 'boolean', default: false },
    json: { type: 'boolean', default: false },
    help: { type: 'boolean', short: 'h', default: false },
  },
});
const [cmd, ...args] = positionals;

async function main(): Promise<void> {
  if (values.help) {
    process.stdout.write(HELP);
    return;
  }
  switch (cmd) {
    case 'secret':
      process.stdout.write(randomBytes(32).toString('hex') + '\n');
      return;
    case 'doctor': {
      const checks = await runDoctor({ url: values.url, events: values.events, blocklist: values.blocklist });
      process.stdout.write(values.json ? JSON.stringify({ checks }, null, 2) + '\n' : formatChecks(checks));
      if (checks.some((c) => c.status === 'fail')) process.exitCode = 1;
      return;
    }
    case 'bait': {
      if (args[0] === 'init') {
        const r = initBait({ from: values.from, out: values.out, force: values.force });
        process.stdout.write(
          `Wrote ${r.names.length} names from ${r.from} to ${r.out}. No values were read.\n` +
            'Pass it to Lurensic as decoys.bait, or set LURENSIC_BAIT to its contents. Check the result with lurensic bait preview.\n',
        );
        return;
      }
      if (args[0] === 'preview') {
        const file = values.file ?? BAIT_FILE;
        const preview = await previewBait(readBait(file), {
          secret: process.env.LURENSIC_SECRET,
          site: values.site ?? process.env.LURENSIC_SITE,
          comment: process.env.LURENSIC_COMMENT,
        });
        process.stdout.write(formatPreview(preview, file));
        return;
      }
      if (args[0] === 'snippet') {
        const secret = process.env.LURENSIC_SECRET;
        if (!secret) {
          process.stderr.write('lurensic bait snippet needs the app\'s LURENSIC_SECRET, because the routes and the header come from it.\n');
          process.exitCode = 2;
          return;
        }
        const file = values.file ?? BAIT_FILE;
        const bait = values.file || existsSync(file) ? readBait(file) : undefined;
        process.stdout.write(formatRoleTable(await roleTable({ secret, bait })));
        return;
      }
      process.stderr.write('Use lurensic bait init, lurensic bait preview or lurensic bait snippet.\n');
      process.exitCode = 2;
      return;
    }
    case 'verify-log': {
      const file = args[0];
      if (!file) {
        process.stderr.write('Give the log file to check, for example lurensic verify-log lurensic-events.jsonl\n');
        process.exitCode = 2;
        return;
      }
      const res = await verifyChain(readFileSync(file, 'utf8').split('\n'));
      if (res.ok) {
        process.stdout.write(`Chain intact. Checked ${res.events} events across ${res.instances} instance(s).\n`);
      } else {
        process.stdout.write(`Tampering detected at line ${res.line}. Reason is ${res.reason}.\n`);
        process.exitCode = 1;
      }
      return;
    }
    case undefined:
    case 'help':
      process.stdout.write(HELP);
      return;
    default:
      process.stderr.write(`Unknown command "${cmd}".\n\n${HELP}`);
      process.exitCode = 2;
  }
}

main().catch((err) => {
  process.stderr.write(`${(err as Error)?.message ?? err}\n`);
  process.exitCode = 1;
});
