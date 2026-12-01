/**
 * Host-written bait. `lurensic bait init` reads the variable names from the
 * app's `.env.example` and writes them to `lurensic.bait.json`, which the app
 * passes as `decoys.bait`. The fake `.env` then uses the app's own names,
 * which appear nowhere in Lurensic's public code. Only names are read, never
 * values.
 */
import { randomBytes } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { baitProblem, envNames } from './bait-rules.js';
import { Lurensic } from './lurensic.js';
import type { Bait } from './types.js';

export const BAIT_FILE = 'lurensic.bait.json';

/** Files `bait init` reads, in this order. The real `.env` comes last, and only its names are read. */
export const ENV_SOURCES = ['.env.example', '.env.sample', '.env.template', '.env.dist', '.env'];

export interface BaitInit {
  /** The file the names came from. */
  from: string;
  /** The file written. */
  out: string;
  names: string[];
}

/**
 * Write `lurensic.bait.json` from the first env file found in `cwd`, or from
 * `from`. Refuses to replace an existing file unless `force` is set.
 */
export function initBait(o: { cwd?: string; from?: string; out?: string; force?: boolean } = {}): BaitInit {
  const cwd = resolve(o.cwd ?? '.');
  const from = o.from ? resolve(cwd, o.from) : ENV_SOURCES.map((f) => join(cwd, f)).find((f) => existsSync(f));
  if (!from || !existsSync(from)) {
    throw new Error(
      `No env file found. Looked for ${ENV_SOURCES.join(', ')} in ${cwd}. Pass one with --from, for example lurensic bait init --from config/.env.example`,
    );
  }
  const names = envNames(readFileSync(from, 'utf8'));
  if (names.length === 0) throw new Error(`${from} holds no variable names. Lurensic needs lines such as DATABASE_URL=...`);
  const out = resolve(cwd, o.out ?? BAIT_FILE);
  if (existsSync(out) && !o.force) throw new Error(`${out} already exists. Pass --force to replace it.`);
  writeFileSync(out, JSON.stringify({ env: names }, null, 2) + '\n');
  return { from, out, names };
}

/** Read and check a bait file. */
export function readBait(file: string): Bait {
  let bait: unknown;
  try {
    bait = JSON.parse(readFileSync(file, 'utf8'));
  } catch (err) {
    throw new Error(`${file} is not readable JSON. ${(err as Error).message}`);
  }
  const problem = baitProblem(bait);
  if (problem) throw new Error(`${file}: ${problem}`);
  return bait as Bait;
}

export interface BaitPreview {
  /** The fake `.env` exactly as an attacker would get it. */
  env: string;
  /** The bait comment on the home page. */
  comment: string | null;
  /** Names from the bait that the fake `.env` leaves out, because Lurensic has no believable value for them. */
  leftOut: string[];
  /** Names Lurensic added for its tripwires, because the list had none that fit. */
  added: string[];
  /** Whether the preview used a throwaway secret, so its values differ from the deployed app's. */
  throwawaySecret: boolean;
  /** The decoy route that wants the role header, the header and the role it asks for. */
  role: { route: string; header: string; role: string } | null;
}

/** Build the fake `.env` and the bait comment for `bait`, as the app would serve them. */
export async function previewBait(
  bait: Bait,
  o: { secret?: string; site?: string; comment?: string } = {},
): Promise<BaitPreview> {
  const throwawaySecret = !o.secret;
  const secret = o.secret || randomBytes(32).toString('hex');
  const site = o.site || 'example.com';
  const k = new Lurensic({
    secret,
    mode: 'protect',
    site,
    decoys: { bait, ...(o.comment ? { comment: o.comment } : {}) },
    destinations: [],
    logger: { warn() {}, info() {} },
  });
  try {
    const req = (path: string) => ({
      ip: '203.0.113.1',
      method: 'GET',
      host: site,
      path,
      query: '',
      headers: [['user-agent', 'curl/8.9']] as Array<[string, string]>,
    });
    const v = k.inspect(req('/.env'));
    const env = v.action.type === 'respond' ? v.action.body : '';
    const page = '<!doctype html><html><body></body></html>';
    const html = k.decorateHtml(k.inspect(req('/')), page, '/');
    const comment = /<!--([\s\S]*?)-->/.exec(html)?.[1]?.trim() ?? null;
    const d = (k.manifest()?.decoys ?? {}) as { routes?: string[]; role_header?: string; role?: string };
    const role = d.routes?.[1] && d.role_header && d.role ? { route: d.routes[1], header: d.role_header, role: d.role } : null;
    const served = envNames(env);
    const listed = (bait.env ?? []).filter((n) => !n.toUpperCase().startsWith('LURENSIC_'));
    return {
      env,
      comment,
      leftOut: listed.filter((n) => !served.includes(n)),
      added: served.filter((n) => !listed.includes(n)),
      throwawaySecret,
      role,
    };
  } finally {
    await k.close();
  }
}

/** The text `lurensic bait preview` prints. */
export function formatPreview(p: BaitPreview, file: string): string {
  const lines = [`Fake .env served at /.env, from ${file}`, '', p.env.trimEnd(), ''];
  if (p.comment) lines.push('Bait comment on the home page', '', `<!-- ${p.comment} -->`, '');
  if (p.role) lines.push(`The decoy route ${p.role.route} asks for the header ${p.role.header}: ${p.role.role}. Sending that header is a tripwire.`, '');
  if (p.added.length) lines.push(`Added for the tripwires: ${p.added.join(', ')}`);
  if (p.leftOut.length) {
    lines.push(`Left out, because Lurensic has no believable value for them: ${p.leftOut.join(', ')}`);
  }
  if (p.throwawaySecret) {
    lines.push('', 'LURENSIC_SECRET is not set here, so the values above come from a throwaway secret. The names and layout match your app.');
  }
  return lines.join('\n') + '\n';
}

export interface RoleTable {
  /** The decoy role header. */
  header: string;
  /** Each role and the decoy routes it may call. */
  roles: Record<string, string[]>;
}

/** Names for the table, so it reads like the app's own code. */
const TABLE_NAMES = ['ACCESS', 'ROLE_ROUTES', 'ACCESS_MAP', 'PERMISSIONS'];

/**
 * A role table for the app's own frontend code, which names the decoy role header and the decoy routes each
 * role may call. An agent that reads the bundle and forges the header trips the wire. The routes and header
 * come from the secret, so the table needs the app's LURENSIC_SECRET.
 */
export async function roleTable(o: { secret: string; bait?: Bait }): Promise<RoleTable> {
  const k = new Lurensic({ secret: o.secret, mode: 'protect', decoys: o.bait ? { bait: o.bait } : {}, destinations: [], logger: { warn() {}, info() {} } });
  try {
    const d = (k.manifest()?.decoys ?? {}) as { routes?: string[]; role_header?: string; role?: string };
    if (!d.routes?.length || !d.role_header || !d.role) throw new Error('The engine did not start, so there is no role table. Check LURENSIC_SECRET.');
    const plain = o.bait?.roles?.find((r) => r !== d.role) ?? 'member';
    return { header: d.role_header, roles: { [plain]: [d.routes[0]!], [d.role]: [...d.routes] } };
  } finally {
    await k.close();
  }
}

/** The role table as a JavaScript module to paste into the app's frontend code. */
export function formatRoleTable(t: RoleTable): string {
  const name = TABLE_NAMES[[...t.header].reduce((n, c) => n + c.charCodeAt(0), 0) % TABLE_NAMES.length];
  const roles = Object.entries(t.roles).map(
    ([role, routes]) => `    ${/^[a-z_][a-z0-9_]*$/i.test(role) ? role : JSON.stringify(role)}: [${routes.map((r) => `'${r}'`).join(', ')}],`,
  );
  return [`export const ${name} = {`, `  header: '${t.header}',`, '  roles: {', ...roles, '  },', '};', ''].join('\n');
}
