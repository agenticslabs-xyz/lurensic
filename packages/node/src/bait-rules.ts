/**
 * The rules for host-written bait, shared by the engine wrapper on every
 * runtime and by the command line tool. No Node APIs here, so Cloudflare
 * Workers can load it.
 */

/** The most names the engine accepts, as in the core's `MAX_BAIT_ENV`. */
export const MAX_BAIT_ENV = 100;

const NAME = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;

/** The most role names the engine accepts, as in the core's `MAX_BAIT_ROLES`. */
export const MAX_BAIT_ROLES = 12;

const ROLE = /^[A-Za-z][A-Za-z0-9_-]{0,31}$/;

/**
 * The variable names in `.env` text, in order, without repeats and without
 * Lurensic's own settings. Values are never read or kept.
 */
export function envNames(text: string): string[] {
  const out: string[] = [];
  for (const line of text.split(/\r?\n/)) {
    const m = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=/.exec(line);
    if (!m) continue;
    const name = m[1]!;
    if (name.length > 64 || name.toUpperCase().startsWith('LURENSIC_') || out.includes(name)) continue;
    out.push(name);
  }
  return out.slice(0, MAX_BAIT_ENV);
}

/** Why `bait` is not usable, or `null` when it is. The engine applies the same rules. */
export function baitProblem(bait: unknown): string | null {
  if (typeof bait !== 'object' || bait === null || Array.isArray(bait)) {
    return 'decoys.bait must be an object such as { "env": ["DATABASE_URL", "API_KEY"] }, as lurensic bait init writes it.';
  }
  const { env, key, roles, ...rest } = bait as Record<string, unknown>;
  const unknown = Object.keys(rest);
  if (unknown.length) return `decoys.bait has fields Lurensic does not know: ${unknown.join(', ')}. It takes env, key and roles.`;
  if (env !== undefined && (!Array.isArray(env) || env.length > MAX_BAIT_ENV || !env.every((n) => typeof n === 'string' && NAME.test(n)))) {
    return `decoys.bait.env must list at most ${MAX_BAIT_ENV} variable names such as DATABASE_URL, made of letters, digits and underscores, with no values.`;
  }
  if (key !== undefined && (typeof key !== 'string' || !NAME.test(key) || key.toUpperCase().startsWith('LURENSIC_'))) {
    return 'decoys.bait.key must be one variable name, such as INTERNAL_API_KEY, and not a LURENSIC_ setting.';
  }
  if (roles !== undefined && (!Array.isArray(roles) || roles.length > MAX_BAIT_ROLES || !roles.every((r) => typeof r === 'string' && ROLE.test(r)))) {
    return `decoys.bait.roles must list at most ${MAX_BAIT_ROLES} role names such as admin or support, made of letters, digits, hyphens and underscores.`;
  }
  return null;
}
