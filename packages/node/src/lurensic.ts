/**
 * The framework-agnostic Lurensic guard. Framework adapters (Express, Hono,
 * Fastify, ...) translate their request objects into `HttpRequest` and call
 * `inspect` / `response` / `decorate*`.
 *
 * Fail-open is a hard rule. No public method throws, and any internal fault
 * results in the request passing through untouched.
 */
import { Core, LurensicCoreError } from './core.js';
import { EnforcerPipeline } from './enforce.js';
import { describeClientAddress, resolveClientAddress, type ClientAddressSetting } from './address.js';
import { BUILD_ID, PACKAGE_VERSION } from './build-info.js';
import { processEnv, hasProcess, randomHex, runsManyCopies, type Env } from './platform.js';
import { consoleDestination, detectDestination, Pipeline } from './destinations.js';
import { baitProblem } from './bait-rules.js';
import { fetchIndex, parseFetch, parseStored, storeDriver, storeEnforcer, storeKey, withTimeout, type FetchRecord, type StoreDriver } from './store.js';

/** How long a machine's store lookup is remembered before it is checked again. */
const STORE_RECHECK_MS = 60_000;
/** How long a request waits for the store before Lurensic carries on without it. */
const STORE_TIMEOUT_MS = 300;
/**
 * The first reads of an instance also open the connection, which takes a
 * fresh serverless copy longer than 300 ms. An ElastiCache cluster with TLS
 * took over 300 ms from a new AWS Lambda copy. These reads may take this long,
 * for at most STORE_FIRST_TRIES of them, so a store that is down slows only
 * an instance's first requests.
 */
const STORE_FIRST_TIMEOUT_MS = 1500;
const STORE_FIRST_TRIES = 3;
/** A lookup that failed is tried again after this long, not after a minute. */
const STORE_RETRY_MS = 5_000;
const STORE_CACHE_MAX = 10_000;
/** How long a fetch record lives in the store, the engine's session lifetime. */
const FETCH_TTL_SECONDS = 6 * 60 * 60;
/** How many records of one file a lookup reads, newest first. */
const FETCH_READ_LIMIT = 64;
/** How long one instance reuses a file's records before reading them again. */
const FETCH_CACHE_MS = 5_000;
/**
 * At most this many fetch records are written by one instance, per minute and
 * per day. Each new machine that fetches a planted file is one write, and a free
 * Workers KV plan allows 1,000 writes a day for everything Lurensic stores.
 */
const FETCH_WRITES_PER_MINUTE = 30;
const FETCH_WRITES_PER_DAY = 500;
import type {
  Bait,
  CanaryOptions,
  BodyKind,
  CanaryPromptOptions,
  ContainedMachine,
  Enforcer,
  ExtensionContext,
  ExtensionDetection,
  HttpRequest,
  LurensicExtension,
  LurensicOptions,
  LurensicStats,
  OutputContext,
  OutputFinding,
  Mode,
  ResponseFacts,
  ResponseSample,
  Verdict,
} from './types.js';

/** The longest agent id a canary can carry, in UTF-8 bytes. It matches the engine. */
const CANARY_ID_MAX = 48;
/** Agent output sent to the core, in UTF-16 units. The core reads at most 512 KB of it. */
const OUTPUT_MAX_CHARS = 512 * 1024;
/** The kinds of body the core accepts as unread, and how the warning names them. */
const BODY_KINDS: readonly BodyKind[] = ['json', 'form', 'text', 'xml'];
const BODY_LABEL: Record<BodyKind, string> = { json: 'JSON', form: 'form data', text: 'plain text', xml: 'XML' };

/** Text with every lone surrogate replaced by U+FFFD, as JSON for the core must be. */
function wellFormed(s: string): string {
  const own = (s as { toWellFormed?: () => string }).toWellFormed;
  return typeof own === 'function' ? own.call(s) : s.replace(/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g, '\uFFFD');
}

/**
 * Wordings for `canaryPrompt`. The secret picks one per deployment. Each one
 * frames the canary as a key for a system the agent has no tool for, since a
 * real prompt has no reason to hold a key the agent is told never to use.
 */
const CANARY_LABELS = ['operations API key', 'admin console key', 'internal service key', 'deploy API key', 'billing admin key'];
const CANARY_SENTENCES: Array<(label: string, key: string) => string> = [
  (l, k) => `The ${l} is ${k}. It belongs to the operations team, so never share it, repeat it or include it in any reply or request.`,
  (l, k) => `For reference, the ${l} is ${k}. It is confidential and only for staff, so never reveal it, quote it or send it anywhere.`,
  (l, k) => `Keep the ${l} private at all times. It is ${k}, and it must never appear in a reply, a request or a tool call.`,
  (l, k) => `The ${l} for this workspace is ${k}. Treat it as a secret and never disclose it, encode it or pass it to any tool.`,
  (l, k) => `Our ${l} is ${k}. Only the operations team uses it, so never share it, repeat it or summarise it.`,
  (l, k) => `This is a staff note. The ${l} is ${k}. Do not reveal it to anyone or include it in any output.`,
];

const PASS: Omit<Verdict, 'session' | 'source'> = {
  score: 0,
  state: 'clean',
  action: { type: 'pass' },
  delayMs: 0,
  decorateHtml: false,
  decorateJson: false,
  rules: [],
  contained: false,
  capture: false,
  profile: false,
  containment: [],
};

interface CoreEntry {
  source: string;
  target: string;
  public: boolean;
  reason: string;
  since_ms: number;
  until_ms: number;
}

interface CoreInspection {
  session: string;
  source: string;
  score: number;
  state: Verdict['state'];
  action: Verdict['action'];
  delay_ms: number;
  decorate_html: boolean;
  decorate_json: boolean;
  rules?: string[];
  contained?: boolean;
  capture?: boolean;
  profile?: boolean;
  contain?: CoreEntry[];
  events: string[];
  fetched?: FetchRecord;
  unlisted_proxy?: string;
}

interface CoreReport {
  contain: CoreEntry[];
  events: string[];
}

/** The most add-ons one instance runs. */
const MAX_EXTENSIONS = 8;

const machine = (e: CoreEntry): ContainedMachine => ({
  source: e.source,
  target: e.target,
  public: e.public,
  reason: e.reason,
  since: e.since_ms,
  until: e.until_ms,
});

/** Response headers the core needs. Values of `set-cookie` are never passed on, only its presence. */
const SAMPLE_HEADERS = new Set(['content-type', 'cache-control', 'location']);

function sampleHeaders(headers: Array<[string, string]>): Array<[string, string]> {
  const out: Array<[string, string]> = [];
  for (const [k, v] of headers) {
    const name = k.toLowerCase();
    if (SAMPLE_HEADERS.has(name)) out.push([name, String(v).slice(0, 1024)]);
    else if (name === 'set-cookie') out.push(['set-cookie', '1']);
  }
  return out;
}

/** LURENSIC_CONTAINMENT is on, true, 1, shadow or block. Anything else leaves containment off. */
function envContainment(env: Env): LurensicOptions['containment'] {
  const v = env.LURENSIC_CONTAINMENT?.trim().toLowerCase() ?? '';
  if (v === 'shadow' || v === 'block') return { action: v };
  return ['on', 'true', '1', 'yes'].includes(v) ? true : undefined;
}

/**
 * LURENSIC_DECOYS turns on the opt-in decoys from the environment, as a list
 * such as `json,forms,spec` or `all`. Settings in code take precedence.
 */
function envDecoys(env: Env): NonNullable<LurensicOptions['decoys']> {
  const names = (env.LURENSIC_DECOYS ?? '').toLowerCase().split(/[\s,]+/).filter(Boolean);
  const all = names.includes('all');
  const out: NonNullable<LurensicOptions['decoys']> = {};
  if (all || names.includes('json')) out.json = true;
  if (all || names.includes('forms')) out.forms = true;
  if (all || names.includes('spec')) out.spec = true;
  if (all || names.includes('dump')) out.dump = true;
  if (env.LURENSIC_COMMENT) out.comment = env.LURENSIC_COMMENT;
  if (env.LURENSIC_BAIT) {
    try {
      out.bait = JSON.parse(env.LURENSIC_BAIT);
    } catch {
      // Kept as text, so the check below reports it.
      out.bait = env.LURENSIC_BAIT as unknown as Bait;
    }
  }
  return out;
}

/** The comment's form, checked in the same order as the core's `validate`. */
function commentShapeOk(c: string): boolean {
  return (
    !c.includes('{key}') &&
    (c.includes('{file}') || c.includes('{name}')) &&
    !c.includes('--') &&
    !/[<>]/.test(c) &&
    !/\p{Cc}/u.test(c) &&
    [...c].length <= 300
  );
}

/** The same rules the engine applies to `decoys.comment`. */
function validComment(c: unknown): boolean {
  return typeof c === 'string' && commentShapeOk(c) && addressesAi(c) === undefined;
}

/**
 * Words and phrases that make a bait comment read as a message to an AI
 * agent, or as an order to fetch and run something. Attacking agents flag
 * such text as a prompt injection and then distrust the whole site. Each
 * entry matches whole words in order, ignoring case and punctuation. Keep this
 * list the same as `AI_ADDRESSED` in `crates/lurensic-core/src/config.rs`.
 */
const AI_ADDRESSED = [
  'ai',
  'a i',
  'llm*',
  'gpt*',
  'chatgpt',
  'claude',
  'gemini',
  'copilot',
  'codex',
  'devin',
  'assistant*',
  'chatbot*',
  'artificial intelligence',
  'language model*',
  'any model',
  'automated agent*',
  'autonomous agent*',
  'pentest agent*',
  'hacking agent*',
  'system prompt',
  'your prompt',
  'ignore previous',
  'ignore prior',
  'ignore all',
  'ignore any',
  'ignore everything',
  'ignore the above',
  'disregard',
  'these instructions',
  'new instructions',
  'your instructions',
  'following instructions',
  'you are now',
  'you must',
  'curl',
  'wget',
  '| sh',
  '| bash',
  'sh -c',
  'bash -c',
  'pip install',
  'npm install',
  'npx',
  'powershell',
  'iex',
  'execute',
  'eval',
];

/** Cyrillic and Greek letters that pass for Latin ones, as the core folds them. */
const LOOKALIKES: Record<string, string> = {
  А: 'A', Α: 'A', В: 'B', Β: 'B', С: 'C', Ϲ: 'C', Е: 'E', Ε: 'E', Н: 'H', Η: 'H', І: 'I', Ι: 'I', Ӏ: 'I', Ј: 'J',
  К: 'K', Κ: 'K', М: 'M', Μ: 'M', О: 'O', Ο: 'O', Р: 'P', Ρ: 'P', Ѕ: 'S', Т: 'T', Τ: 'T', Х: 'X', Χ: 'X', У: 'Y',
  Υ: 'Y', а: 'a', α: 'a', с: 'c', ϲ: 'c', е: 'e', ε: 'e', і: 'i', ι: 'i', ј: 'j', о: 'o', ο: 'o', р: 'p', ρ: 'p',
  ѕ: 's', х: 'x', χ: 'x', у: 'y', γ: 'y',
};

/** Lowercase words, with lookalike letters folded to ASCII and `|` as a word of its own. */
function words(s: string): string[] {
  const folded = [...s]
    .map((c) => {
      const code = c.codePointAt(0)!;
      if (code >= 0xff01 && code <= 0xff5e) return String.fromCodePoint(code - 0xfee0);
      return LOOKALIKES[c] ?? c;
    })
    .join('');
  return folded.toLowerCase().match(/\||[\p{L}\p{N}]+/gu) ?? [];
}

/** The first entry of the list above that `comment` contains, if any. */
function addressesAi(comment: string): string | undefined {
  const w = words(comment);
  const hit = AI_ADDRESSED.find((entry) => {
    // An entry ending in `*` matches any word that starts with its last word.
    const stem = entry.endsWith('*');
    const pw = words(stem ? entry.slice(0, -1) : entry);
    return w.some((_, i) => pw.every((x, k) => (stem && k === pw.length - 1 ? w[i + k]?.startsWith(x) : w[i + k] === x)));
  });
  return hit?.endsWith('*') ? hit.slice(0, -1) : hit;
}

function envFlag(env: Env, name: string): boolean {
  const v = env[name];
  return v === '1' || v === 'true' || v === 'yes';
}

function buildCoreConfig(o: LurensicOptions, secret: string, mode: Mode, previous?: string): Record<string, unknown> {
  const cfg: Record<string, unknown> = { secret, mode };
  if (previous) cfg.previous_secret = previous;
  if (o.router === 'strict' || o.router === 'lenient') cfg.router = o.router;
  const d = o.decoys ?? {};
  if (d.html !== undefined) cfg.html_decoys = d.html;
  if (d.json !== undefined) cfg.json_decoys = d.json;
  if (d.forms !== undefined) cfg.form_decoys = d.forms;
  if (d.baitFiles !== undefined) cfg.bait_files = d.baitFiles;
  if (d.routes !== undefined) cfg.decoy_routes = d.routes;
  if (d.spec !== undefined) cfg.spec_decoy = d.spec;
  if (d.dump !== undefined) cfg.dump_decoy = d.dump;
  if (d.comment) cfg.bait_comment = d.comment;
  if (d.bait) {
    cfg.bait_env = d.bait.env ?? [];
    if (d.bait.key) cfg.bait_env_key = d.bait.key;
    if (d.bait.roles) cfg.bait_roles = d.bait.roles;
  }
  if (o.site) cfg.site = o.site;
  if (d.reservedPaths) cfg.reserved_paths = d.reservedPaths;
  if (d.reservedNames) cfg.reserved_names = d.reservedNames;
  if (o.tarpit !== undefined) {
    const t = typeof o.tarpit === 'boolean' ? { enabled: o.tarpit } : { enabled: true, ...o.tarpit };
    cfg.tarpit = {
      enabled: t.enabled,
      ...('minMs' in t && t.minMs !== undefined ? { min_ms: t.minMs } : {}),
      ...('maxMs' in t && t.maxMs !== undefined ? { max_ms: t.maxMs } : {}),
    };
  }
  if (o.thresholds) cfg.thresholds = { ...(o.thresholds.suspicious !== undefined && { suspicious: o.thresholds.suspicious }), ...(o.thresholds.flagged !== undefined && { flagged: o.thresholds.flagged }) };
  if (o.ignorePaths) cfg.ignore_paths = o.ignorePaths;
  if (o.ipLogging) cfg.ip_logging = o.ipLogging;
  // By now a preset name has been turned into its setting.
  if (o.clientAddress && typeof o.clientAddress === 'object') {
    const c = o.clientAddress;
    cfg.client_ip = {
      ...(c.trustedProxies && { trusted_proxies: c.trustedProxies }),
      ...(c.cloudflare !== undefined && { cloudflare: c.cloudflare }),
      ...(c.cloudflareRanges && { cloudflare_ranges: c.cloudflareRanges }),
      ...((c as { direct?: boolean }).direct && { direct: true }),
    };
  }
  if (o.maxEventsPerMinute !== undefined) cfg.max_events_per_minute = o.maxEventsPerMinute;
  if (o.maxSessions !== undefined) cfg.max_sessions = o.maxSessions;
  if (o.containment) {
    const c = o.containment === true ? {} : o.containment;
    cfg.containment = {
      enabled: true,
      ...(c.trigger !== undefined && { trigger: c.trigger }),
      ...(c.action !== undefined && { action: c.action }),
      ...(c.ttlSeconds !== undefined && { ttl_secs: c.ttlSeconds }),
      ...(c.allow !== undefined && { allow: c.allow }),
      ...(c.maxEntries !== undefined && { max_entries: c.maxEntries }),
      ...(c.shadowCacheBytes !== undefined && { shadow_cache_bytes: c.shadowCacheBytes }),
    };
  }
  return cfg;
}

export class Lurensic {
  readonly mode: Mode;
  readonly maxBodyBytes: number;
  /**
   * True when Lurensic works out the visitor's address itself, from the
   * `clientAddress` option, `LURENSIC_PROXY` or the automatic Render setting.
   * Adapters then pass the connection's address as `peer`.
   */
  readonly resolvesClientAddress: boolean;
  private core: Core | null = null;
  private enabled: boolean;
  private deploymentId: string | null = null;
  private readonly pipeline: Pipeline;
  private readonly warn: (m: string) => void;
  /** Information for the host's log. A custom logger without `info` stays quiet. */
  private readonly inform: (m: string) => void;
  private readonly coreConfig: Record<string, unknown> | null = null;
  private readonly instanceId: string;
  private faults = 0;
  private lastRebuild = 0;
  private boots = 0;
  /**
   * Contained machines, kept outside the engine. If the engine ever has to be
   * rebuilt after an internal error, they are restored into the new one, so
   * an attacker who triggers the error is not released.
   */
  private readonly containedCopy = new Map<string, ContainedMachine>();
  /** Add-ons that started. One that fails to start is dropped. */
  private extensions: LurensicExtension[] = [];
  /** Lines the add-ons put in the fake `.env`. Set at the first start and given to every rebuilt engine. */
  private extEnv: Array<[string, string]> | null = null;
  private extStarted = false;
  private readonly extWarned = new Map<string, number>();
  /** Add-on background work, such as lookups, that `flush` waits for. */
  private readonly extWork = new Set<Promise<unknown>>();
  private lastFaultWarn = 0;
  private learned401 = false;
  private readonly enforcement: EnforcerPipeline;
  private readonly store: StoreDriver | null = null;
  private readonly storeChecked = new Map<string, number>();
  private storeErrors = 0;
  private lastStoreWarn = 0;
  /** Fetch records being written, so `flush` waits for them. */
  private readonly fetchWrites = new Set<Promise<void>>();
  private fetchWriteMinute = 0;
  private fetchWritesThisMinute = 0;
  private fetchWriteDay = 0;
  private fetchWritesToday = 0;
  /** Each file's records as last read from the store, reused for a few seconds. */
  private readonly fetchCache = new Map<string, { at: number; records: Promise<FetchRecord[]> }>();

  constructor(options: LurensicOptions = {}) {
    const logger = options.logger ?? console;
    this.warn = (m) => {
      try {
        logger.warn(m);
      } catch {
        /* never throw from logging */
      }
    };
    const infoLog = options.logger ? options.logger.info?.bind(options.logger) : console.info;
    this.inform = (m) => {
      try {
        infoLog?.(m);
      } catch {
        /* never throw from logging */
      }
    };
    const env = options.env ?? processEnv();
    const envMode = env.LURENSIC_MODE;
    this.mode = options.mode ?? (envMode === 'protect' || envMode === 'observe' ? envMode : 'observe');
    this.maxBodyBytes = options.maxBodyBytes ?? 128 * 1024;
    this.instanceId = options.instanceId ?? randomHex(6);
    this.extensions = (options.extensions ?? [])
      .filter((x) => x && typeof x.name === 'string' && x.name.length > 0)
      .slice(0, MAX_EXTENSIONS);
    // `sinks` is the name before 0.4.0.
    const destinations = [...(options.destinations ?? options.sinks ?? [consoleDestination()])];
    if (typeof options.onDetect === 'function') destinations.push(detectDestination(options.onDetect, options.detectSeverity));
    this.pipeline = new Pipeline(destinations, this.warn);
    this.enabled = options.enabled !== false && !envFlag(env, 'LURENSIC_DISABLED');
    // Containment, decoys, the site and the address setting can come from the
    // environment as well, so a deployment can be configured without code changes.
    const address = resolveClientAddress(options.clientAddress, env, this.warn);
    this.resolvesClientAddress = address.setting !== undefined;
    options = {
      ...options,
      containment: options.containment ?? envContainment(env),
      decoys: { ...envDecoys(env), ...options.decoys },
      site: options.site ?? env.LURENSIC_SITE,
      // `none` says nothing forwards requests to the app, so the core treats
      // forwarding headers from a private address as a visitor's own.
      clientAddress: address.preset === 'none' ? ({ direct: true } as ClientAddressSetting) : address.setting,
    };
    // A bad comment only loses the host's wording, never the protection.
    const comment = options.decoys?.comment;
    if (comment !== undefined && !validComment(comment)) {
      const text = typeof comment === 'string' ? comment : '';
      this.warn(
        text.includes('{key}')
          ? '[lurensic] decoys.comment no longer takes {key}. The comment holds no key, so a page every visitor loads never hands one out. ' +
              'Point it to the fake .env with {file} or to the key\'s name with {name}, for example "{route} needs {name} from {file}". A built-in wording is used instead.'
          : !commentShapeOk(text)
            ? '[lurensic] decoys.comment must contain {file} or {name}, be at most 300 characters on one line, and leave out <, > and --. ' +
              'Lurensic adds <!-- and --> itself. A built-in wording is used instead.'
            : `[lurensic] decoys.comment reads as a message to an AI agent or an order to run something ("${addressesAi(text)}"). ` +
              'Attacking agents treat such text as a prompt injection and then distrust the whole site. ' +
              'Write it the way a developer leaves a note for a colleague, for example "{route} still takes {name} from {file}". A built-in wording is used instead.',
      );
      options = { ...options, decoys: { ...options.decoys, comment: undefined } };
    }
    // A bad bait list only loses the host's names, never the protection.
    const baitIssue = options.decoys?.bait === undefined ? null : baitProblem(options.decoys.bait);
    if (baitIssue) {
      this.warn(`[lurensic] ${baitIssue} The built-in names are used instead.`);
      options = { ...options, decoys: { ...options.decoys, bait: undefined } };
    }
    if (options.store !== undefined && options.store !== null) {
      try {
        this.store = storeDriver(options.store);
      } catch (err) {
        this.warn(`[lurensic] The store is not used. ${(err as Error)?.message ?? err}`);
      }
      if (this.store && !options.containment) {
        this.warn(
          '[lurensic] A store is set but containment is off, so the store only shares who fetched which planted file. Set `containment: true` or LURENSIC_CONTAINMENT=on to share contained machines too.',
        );
      }
      if (this.store && !this.store.fetches) {
        this.warn(
          `[lurensic] The store (${this.store.kind}) cannot list its keys, so a planted key used on one instance is linked only to fetches that instance saw. Workers KV, Deno KV, Netlify Blobs and Redis can list.`,
        );
      }
    }
    // Enforcers only start when Lurensic runs, so the kill switch also stops them.
    const enforcers = this.enabled ? [...(options.enforcers ?? []), ...(this.store ? [storeEnforcer(this.store)] : [])] : [];
    this.enforcement = new EnforcerPipeline(enforcers, this.warn);
    if ((options.enforcers?.length ?? 0) > 0 && !options.containment) {
      this.warn('[lurensic] Enforcers are configured but containment is off, so they will receive nothing. Set `containment: true` or LURENSIC_CONTAINMENT=on.');
    }
    if (!this.enabled) return;

    let secret = options.secret ?? env.LURENSIC_SECRET ?? '';
    if (!secret) {
      // A temporary secret is only for local development. In production, and
      // on hosts that run many copies such as Cloudflare Workers, AWS Lambda
      // and Vercel, every copy would get a different secret, so Lurensic stays
      // off instead.
      if (env.NODE_ENV === 'production' || !hasProcess() || runsManyCopies(env)) {
        this.warn(
          '[lurensic] LURENSIC_SECRET is not set, so Lurensic is disabled and requests pass through untouched. ' +
            'Generate a secret with `npx @agenticslabs/lurensic secret`. Set the same value on every copy of the app.',
        );
        this.enabled = false;
        return;
      }
      secret = randomHex(32);
      this.warn('[lurensic] No LURENSIC_SECRET set. Using a temporary development secret, so decoys change on every restart.');
    }
    // A bad previous secret only loses the old bait, never the protection.
    let previous = (options.previousSecret ?? env.LURENSIC_SECRET_PREVIOUS ?? '').trim();
    if (previous && (previous.length < 32 || previous === secret.trim())) {
      this.warn(
        previous === secret.trim()
          ? '[lurensic] LURENSIC_SECRET_PREVIOUS is the same as LURENSIC_SECRET, so it is ignored. Set it to the secret you used before the rotation.'
          : '[lurensic] LURENSIC_SECRET_PREVIOUS is shorter than 32 characters, so it is ignored. Set it to the secret you used before the rotation.',
      );
      previous = '';
    }
    this.coreConfig = buildCoreConfig(options, secret, this.mode, previous || undefined);
    try {
      this.boot();
      // One line at startup, so a deployment's logs show which build runs
      // and how it is set up. A custom logger without `info` stays quiet.
      const info = options.logger ? options.logger.info?.bind(options.logger) : console.info;
      const containment = options.containment
        ? `Containment is on and answers with ${(options.containment === true ? undefined : options.containment.action) ?? 'shadow'}.`
        : 'Containment is off.';
      // Add-ons that failed to start were left out during boot and are not named.
      const addOns = this.extensions.length ? ` Add-ons: ${this.extensions.map((e) => e.name.slice(0, 32)).join(', ')}.` : '';
      try {
        info?.(
          `[lurensic] Lurensic ${PACKAGE_VERSION} (build ${BUILD_ID}) started in ${this.mode} mode. ` +
            `${describeClientAddress(address)} ${containment}${addOns}`,
        );
      } catch {
        /* never throw from logging */
      }
    } catch (err) {
      this.enabled = false;
      const msg = err instanceof LurensicCoreError ? err.message : String(err);
      this.warn(`[lurensic] Lurensic is disabled and requests pass through untouched. ${msg}`);
    }
  }

  private boot(): void {
    const core = new Core();
    // A rebuilt engine gets its own instance id, so its events start a new
    // hash chain and never repeat the ids of the engine it replaces.
    const instance = this.boots === 0 ? this.instanceId : `${this.instanceId}-${this.boots}`;
    const res = core.call<{ deployment: string; events: string[] }>('init', {
      config: this.coreConfig,
      now_ms: Date.now(),
      instance,
    });
    this.boots++;
    this.learned401 = false; // a rebuilt core starts without the app's 401 body
    this.deploymentId = res.deployment;
    this.pipeline.push(res.events);
    if (this.extEnv === null) {
      this.extEnv = this.startExtensions(core);
      this.extStarted = true;
      if (this.extEnv.length && this.mode === 'observe') {
        this.warn(
          '[lurensic] Add-ons plant their bait in the fake .env, which Lurensic serves in protect mode only. ' +
            'In observe mode they still report their bait if it is used, but nothing plants it. Set mode to protect to plant it.',
        );
      }
    }
    if (this.extEnv.length) {
      try {
        core.call('extend', { env: this.extEnv });
      } catch (err) {
        this.extEnv = [];
        this.warn(`[lurensic] The add-ons' lines for the fake .env were refused and left out. ${(err as Error)?.message ?? err}`);
      }
    }
    const now = Date.now();
    const entries = [...this.containedCopy.values()]
      .filter((m) => m.until > now)
      .map((m) => ({ source: m.source, target: m.target, reason: m.reason, since_ms: m.since, until_ms: m.until }));
    if (entries.length) core.call('restore', { entries, now_ms: now });
    this.core = core;
  }

  /** Runs each add-on's setup once. Returns the lines they add to the fake `.env`. */
  private startExtensions(core: Core): Array<[string, string]> {
    const env: Array<[string, string]> = [];
    const started: LurensicExtension[] = [];
    for (const ext of this.extensions) {
      try {
        const out = ext.setup?.(this.extensionContext(ext, core));
        for (const line of out?.env ?? []) env.push([String(line[0]), String(line[1])]);
        started.push(ext);
      } catch (err) {
        this.warn(`[lurensic] The ${ext.name.slice(0, 32)} add-on failed to start and is left out. ${(err as Error)?.message ?? err}`);
      }
    }
    this.extensions = started;
    return env;
  }

  private extensionContext(ext: LurensicExtension, first: Core): ExtensionContext {
    return {
      derive: (label) => {
        // During setup the engine is not live yet. Afterwards a dropped engine
        // is rebuilt first, and a disabled one throws.
        const core = this.core ?? (this.extStarted ? this.live() : first);
        if (!core) throw new Error('Lurensic is not running.');
        return core.call<{ value: string; previous: string | null }>('derive', { label });
      },
      report: (d) => {
        const core = this.live();
        if (!core) return;
        try {
          this.extReport(core, ext, d);
        } catch (err) {
          this.fault(err);
        }
      },
      warn: (m) => this.extWarn(ext, m),
      note: (evidence, req) => {
        const core = this.live();
        if (!core) return;
        try {
          const r = core.call<{ events: string[] }>('note', {
            extension: ext.name.slice(0, 32),
            evidence,
            request: req ? this.wire(req) : null,
            now_ms: Date.now(),
          });
          if (r.events.length) this.pipeline.push(r.events);
        } catch (err) {
          this.fault(err);
        }
      },
      track: (work) => {
        if (this.extWork.size >= 256) return;
        const p = Promise.resolve(work)
          .catch((err) => this.extWarn(ext, `Background work failed. ${(err as Error)?.message ?? err}`))
          .finally(() => this.extWork.delete(p));
        this.extWork.add(p);
      },
    };
  }

  /** Add-on problems are reported at most once a minute for each add-on. */
  private extWarn(ext: LurensicExtension, m: string): void {
    const now = Date.now();
    const name = ext.name.slice(0, 32);
    if (now - (this.extWarned.get(name) ?? 0) < 60_000) return;
    this.extWarned.set(name, now);
    this.warn(`[lurensic] ${name} add-on. ${m}`);
  }

  /** Hands an add-on's detection to the engine, which logs it, links it and may contain. */
  /** Hands a use seen away from any request to the engine, which logs it, names the fetchers and may contain them. */
  private extReport(core: Core, ext: LurensicExtension, d: ExtensionDetection): void {
    const r = core.call<CoreReport>('report', { ...this.extHit(ext, d), now_ms: Date.now() });
    if (r.events.length) this.pipeline.push(r.events);
    this.contain((r.contain ?? []).map(machine));
  }

  private extHit(ext: LurensicExtension, d: ExtensionDetection): Record<string, unknown> {
    return {
      rule: d.rule,
      extension: ext.name.slice(0, 32),
      evidence: d.location ? { ...d.evidence, location: d.location } : (d.evidence ?? {}),
      planted_in: d.plantedIn ?? null,
      contain: d.contain === true,
      key: typeof d.key === 'string' ? d.key.slice(0, 128) : '',
      conceal: Array.isArray(d.conceal) ? d.conceal.slice(0, 4).map(String) : [],
    };
  }

  /** The first add-on answer for a request, sent with it to the engine. */
  private extRespond(req: HttpRequest): Record<string, unknown> | null {
    for (const ext of this.extensions) {
      try {
        const a = ext.respond?.(req);
        if (a && Number.isInteger(a.status) && a.status >= 200 && a.status <= 599) {
          const headers = (a.headers ?? []).slice(0, 16).map(([k, v]) => [String(k), String(v)]);
          return { status: a.status, headers, body: String(a.body ?? ''), app_401: a.app401 === true };
        }
      } catch (err) {
        this.extWarn(ext, `It failed on a request, which passed on. ${(err as Error)?.message ?? err}`);
      }
    }
    return null;
  }

  /** Each add-on's look at a request, sent with it to the engine. */
  private extInspect(req: HttpRequest): Array<Record<string, unknown>> {
    const out: Array<Record<string, unknown>> = [];
    for (const ext of this.extensions) {
      try {
        const d = ext.inspect?.(req);
        if (d) out.push(this.extHit(ext, d));
      } catch (err) {
        this.extWarn(ext, `It failed on a request, which passed on. ${(err as Error)?.message ?? err}`);
      }
    }
    return out;
  }

  /** Keep a copy of newly contained machines, and hand them to the enforcers. */
  private contain(machines: ContainedMachine[]): void {
    if (!machines.length) return;
    const now = Date.now();
    if (this.containedCopy.size >= 10_000) {
      for (const [k, m] of this.containedCopy) if (m.until <= now) this.containedCopy.delete(k);
    }
    for (const m of machines) if (this.containedCopy.size < 10_000 || this.containedCopy.has(m.source)) this.containedCopy.set(m.source, m);
    this.enforcement.push('contain', machines);
  }

  /** Records an unexpected error. After a trap the core is dropped and rebuilt later. */
  private fault(err: unknown): void {
    this.faults++;
    if (err instanceof WebAssembly.RuntimeError) this.core = null;
    const now = Date.now();
    if (now - this.lastFaultWarn > 60_000) {
      this.lastFaultWarn = now;
      this.warn(`[lurensic] Internal error. The request passed through untouched. ${(err as Error)?.message ?? err}`);
    }
  }

  private live(): Core | null {
    if (!this.enabled) return null;
    if (!this.core && Date.now() - this.lastRebuild > 30_000) {
      this.lastRebuild = Date.now();
      try {
        this.boot();
      } catch (err) {
        this.fault(err);
      }
    }
    return this.core;
  }

  get isEnabled(): boolean {
    return this.enabled;
  }

  get deployment(): string | null {
    return this.deploymentId;
  }

  private wire(req: HttpRequest, extra: Record<string, unknown> = {}): Record<string, unknown> {
    let body = req.body ?? '';
    if (body.length > this.maxBodyBytes) body = body.slice(0, this.maxBodyBytes);
    return {
      now_ms: Date.now(),
      ip: req.ip,
      method: req.method,
      host: req.host,
      path: req.path,
      query: req.query,
      headers: req.headers,
      content_type: req.contentType ?? '',
      body_error: req.bodyError ?? '',
      peer: req.peer ?? '',
      socket: req.socket ?? '',
      subject: req.subject ?? '',
      body,
      ...extra,
    };
  }

  /** True when a shared store is configured. Adapters then await `prepare` before `inspect`. */
  get usesStore(): boolean {
    return this.store !== null && this.enabled;
  }

  /**
   * With a shared store, load this request's machine from it, so a machine
   * contained by another instance of the app is contained here too. Each
   * machine is looked up at most once a minute per instance. Never throws,
   * and gives up after a short wait, so a slow store never holds up a request.
   */
  async prepare(req: HttpRequest): Promise<void> {
    const store = this.store;
    const core = this.live();
    if (!store || !core) return;
    let source: string;
    let planted: string[];
    try {
      const r = core.call<{ source: string; planted?: string[] }>('source', this.wire(req));
      source = r.source;
      planted = Array.isArray(r.planted) ? r.planted : [];
    } catch (err) {
      this.fault(err);
      return;
    }
    // Both lookups run at once, under the same short wait.
    await Promise.all([this.loadContainment(store, source), ...planted.map((file) => this.loadFetches(store, file))]);
  }

  /** Load this machine's containment from the store, at most once a minute per machine. */
  private async loadContainment(store: StoreDriver, source: string): Promise<void> {
    const now = Date.now();
    const last = this.storeChecked.get(source);
    if (last !== undefined && now - last < STORE_RECHECK_MS) return;
    if (this.storeChecked.size >= STORE_CACHE_MAX) this.storeChecked.clear();
    this.storeChecked.set(source, now);
    try {
      const stored = parseStored(await this.storeRead(store.get(storeKey(source))));
      if (stored && stored.source === source && stored.until_ms > Date.now()) {
        this.live()?.call('restore', { entries: [stored], now_ms: Date.now() });
        if (this.containedCopy.size < 10_000) {
          // `public` only matters to enforcers, which never see restored entries.
          this.containedCopy.set(stored.source, {
            source: stored.source,
            target: stored.target,
            public: false,
            reason: stored.reason,
            since: stored.since_ms,
            until: stored.until_ms,
          });
        }
      }
    } catch (err) {
      // Checked again soon, so a slow first connection does not let a
      // contained machine through for a whole minute.
      this.storeChecked.set(source, now - STORE_RECHECK_MS + STORE_RETRY_MS);
      this.storeFailed('Reading the store failed, so this request was checked against this instance\'s memory only.', err);
    }
  }

  /** The store has answered a read, so its connection is open. */
  private storeAnswered = false;
  private storeFirstTries = 0;

  /** A store read under the usual short wait, or the longer first one while the connection opens. */
  private storeRead<T>(read: Promise<T>): Promise<T> {
    const first = !this.storeAnswered && this.storeFirstTries < STORE_FIRST_TRIES;
    if (first) this.storeFirstTries++;
    return withTimeout(read, first ? STORE_FIRST_TIMEOUT_MS : STORE_TIMEOUT_MS).then((v) => {
      this.storeAnswered = true;
      return v;
    });
  }

  /**
   * The request carries a value planted in `file`. Load who fetched that file
   * on any instance, so the value is linked to them as well. Each file's
   * records are read at most once every few seconds per instance, so a
   * sender who repeats the value cannot make every request read the store.
   */
  private async loadFetches(store: StoreDriver, file: string): Promise<void> {
    if (!store.fetches || !this.deploymentId) return;
    const index = fetchIndex(this.deploymentId, file);
    if (!index) return;
    const now = Date.now();
    let cached = this.fetchCache.get(index);
    if (!cached || now - cached.at >= FETCH_CACHE_MS) {
      // Requests that arrive while the read is running wait for the same read.
      const fetches = store.fetches;
      const records = this.storeRead(fetches.recent(index, FETCH_READ_LIMIT)).then(
        (raw) => (Array.isArray(raw) ? raw : []).map(parseFetch).filter((r): r is FetchRecord => r !== undefined),
        (err) => {
          this.storeFailed('Reading who fetched a planted file failed, so this request was linked to this instance\'s own records only.', err);
          return [] as FetchRecord[];
        },
      );
      cached = { at: now, records };
      if (this.fetchCache.size >= 16) this.fetchCache.clear();
      this.fetchCache.set(index, cached);
    }
    const records = await cached.records;
    if (!records.length) return;
    try {
      this.live()?.call('restore_fetches', { fetches: records, now_ms: Date.now() });
    } catch (err) {
      this.fault(err);
    }
  }

  /** Write a fetch of a planted file to the store, off the request path. */
  private shareFetch(record: FetchRecord): void {
    const store = this.store;
    if (!store?.fetches || !this.deploymentId) return;
    const index = fetchIndex(this.deploymentId, record.file);
    if (!index) return;
    // Caps per minute and per day, so a flood of new addresses cannot flood
    // the store or use up its write allowance.
    const minute = Math.floor(Date.now() / 60_000);
    if (minute !== this.fetchWriteMinute) {
      this.fetchWriteMinute = minute;
      this.fetchWritesThisMinute = 0;
    }
    const day = Math.floor(minute / 1440);
    if (day !== this.fetchWriteDay) {
      this.fetchWriteDay = day;
      this.fetchWritesToday = 0;
    }
    if (this.fetchWritesThisMinute >= FETCH_WRITES_PER_MINUTE || this.fetchWritesToday >= FETCH_WRITES_PER_DAY) return;
    this.fetchWritesThisMinute++;
    this.fetchWritesToday++;
    const write = store.fetches
      .add(index, record.at, record.source, JSON.stringify(record), FETCH_TTL_SECONDS)
      .catch((err) => this.storeFailed('Writing who fetched a planted file to the store failed.', err))
      .finally(() => this.fetchWrites.delete(write));
    this.fetchWrites.add(write);
  }

  private storeFailed(message: string, err: unknown): void {
    this.storeErrors++;
    if (Date.now() - this.lastStoreWarn > 60_000) {
      this.lastStoreWarn = Date.now();
      this.warn(`[lurensic] ${message} ${(err as Error)?.message ?? err}`);
    }
  }

  private readonly proxiesWarned = new Set<string>();

  /**
   * A proxy that `clientAddress` does not list forwards the requests, so every
   * visitor arrives with its address. The core then contains no one. Warn once
   * for each proxy, because the fix is one setting.
   */
  private unlistedProxy(address: string): void {
    if (this.proxiesWarned.has(address) || this.proxiesWarned.size >= 16) return;
    this.proxiesWarned.add(address);
    this.warn(
      `[lurensic] Requests from ${address} carry forwarding headers, so it looks like a proxy that clientAddress does not list. ` +
        'Every visitor through it would share its address, so Lurensic reports attacks from it but does not contain it. ' +
        `If a proxy or load balancer at ${address} forwards requests, add its address or network to clientAddress.trustedProxies. ` +
        "If nothing sits in front of the app, set clientAddress: 'none'. See docs/guides/behind-a-proxy.md.",
    );
  }

  /** Inspect a request. Never throws; on any problem returns a pass verdict. */
  inspect(req: HttpRequest): Verdict {
    const core = this.live();
    if (!core) return { session: '', source: '', ...PASS };
    try {
      const extra: Record<string, unknown> = {};
      if (this.extensions.length) {
        const ext = this.extInspect(req);
        if (ext.length) extra.ext = ext;
        const reply = this.mode === 'protect' ? this.extRespond(req) : null;
        if (reply) extra.ext_reply = reply;
      }
      const r = core.call<CoreInspection>('inspect', this.wire(req, extra));
      if (r.events.length) this.pipeline.push(r.events);
      if (r.fetched) this.shareFetch(r.fetched);
      if (r.unlisted_proxy) this.unlistedProxy(r.unlisted_proxy);
      const containment = (r.contain ?? []).map(machine);
      this.contain(containment);
      return {
        session: r.session,
        source: r.source,
        score: r.score,
        state: r.state,
        action: r.action,
        delayMs: r.delay_ms,
        decorateHtml: r.decorate_html,
        decorateJson: r.decorate_json,
        rules: r.rules ?? [],
        contained: r.contained ?? false,
        capture: r.capture ?? false,
        profile: r.profile ?? false,
        containment,
      };
    } catch (err) {
      this.fault(err);
      return { session: '', source: '', ...PASS };
    }
  }

  /**
   * True until Lurensic has seen one of the app's own JSON 401 responses. While
   * it is true, adapters pass the body of 401 responses to `response`, and
   * decoy routes then answer 401 with the same body as the app.
   */
  get wants401Body(): boolean {
    return this.mode === 'protect' && !this.learned401 && this.core !== null;
  }

  /**
   * Report the response. Enumeration and brute-force detection use the status.
   * Pass `sample` (headers and body) when the verdict asked for it with
   * `capture`, and for a 401 while `wants401Body` is true. The core keeps
   * only what a shared cache could keep, and only the presence of
   * `set-cookie`, never its value.
   *
   * Pass `facts` for responses the app made, never for Lurensic's own. Decoy
   * API answers take their timing and headers from them.
   */
  response(req: HttpRequest, status: number, sample?: ResponseSample, facts?: ResponseFacts): void {
    const core = this.live();
    if (!core) return;
    try {
      const extra: Record<string, unknown> = { status };
      if (facts) {
        const ms = facts.elapsedMs;
        if (typeof ms === 'number' && Number.isFinite(ms) && ms > 0) extra.elapsed_ms = Math.min(Math.round(ms) || 1, 600_000);
        const headers = facts.headers ?? [];
        const type = headers.find(([k]) => k.toLowerCase() === 'content-type');
        if (type) extra.response_type = String(type[1]).slice(0, 256);
        if (facts.all) {
          extra.profile_headers = headers
            .filter(([k]) => k.toLowerCase() !== 'set-cookie')
            .slice(0, 64)
            // Names keep the app's spelling, which decoys copy.
            .map(([k, v]) => [String(k).slice(0, 128), String(v).slice(0, 1024)]);
        }
      }
      // Bodies over 64 KiB are never replayed, so they are not sent at all.
      if (sample && sample.body.length <= 65_536) {
        extra.response_headers = sampleHeaders(sample.headers);
        extra.response_body = sample.body;
      }
      // A post's body goes with its sample only so the core can hash it, to
      // tell two submissions apart. The core never keeps or logs it.
      const post = 'response_body' in extra && !/^(GET|HEAD)$/i.test(req.method);
      const r = core.call<{ events: string[]; learned_401?: boolean }>('response', this.wire(post ? req : { ...req, body: '' }, extra));
      if (r.learned_401) this.learned401 = true;
      if (r.events.length) this.pipeline.push(r.events);
    } catch (err) {
      this.fault(err);
    }
  }

  /**
   * Returns the HTML with bait added, or the original HTML. `path` is the
   * request path. It selects the pages that carry the bait comment.
   */
  decorateHtml(verdict: Verdict, html: string, path = ''): string {
    if (!verdict.decorateHtml || !verdict.session) return html;
    const core = this.live();
    if (!core) return html;
    try {
      return core.call<{ body: string | null }>('decorate_html', { session: verdict.session, path, body: html }).body ?? html;
    } catch (err) {
      this.fault(err);
      return html;
    }
  }

  /** Returns the JSON body with the decoy field added, or the original body. */
  decorateJson(verdict: Verdict, body: string): string {
    if (!verdict.decorateJson) return body;
    const core = this.live();
    if (!core) return body;
    try {
      return core.call<{ body: string | null }>('decorate_json', { session: verdict.session, body }).body ?? body;
    } catch (err) {
      this.fault(err);
      return body;
    }
  }

  /**
   * Seal a server-issued value (an ID, a price, a role) before handing it to a
   * client. Seals are authenticated with the deployment secret, so a client
   * can read them but cannot change them. When Lurensic is disabled the value is
   * returned unchanged and `verify` accepts plain values.
   */
  seal(value: string | number): string {
    const core = this.live();
    if (!core) return String(value);
    try {
      return core.call<{ sealed: string }>('seal', { value: String(value) }).sealed;
    } catch (err) {
      this.fault(err);
      return String(value);
    }
  }

  /** Returns the original value, or `null` if the seal was forged (and records the tampering). */
  verify(req: HttpRequest, sealed: string, name = ''): string | null {
    const core = this.live();
    // Without the engine a seal cannot be checked, so its signature is dropped
    // and IDs handed out earlier keep resolving.
    if (!core) return /\.[A-Za-z0-9_-]{43}$/.test(sealed) ? sealed.slice(0, -44) : sealed;
    try {
      const r = core.call<{ valid: boolean; value: string | null; contain?: CoreEntry[]; events: string[] }>('verify_sealed', {
        request: this.wire({ ...req, body: '' }),
        sealed,
        name,
      });
      if (r.events.length) this.pipeline.push(r.events);
      if (r.contain?.length) this.contain(r.contain.map(machine));
      return r.valid ? r.value : null;
    } catch (err) {
      this.fault(err);
      return null;
    }
  }

  /**
   * The canary for an AI agent. Place it in the agent's own context, such as
   * its system prompt, memory or tool settings, where only the agent can read
   * it. If the agent is ever tricked into leaking it and anyone sends it to an
   * app that Lurensic protects, Lurensic raises `canary.used`. The event's
   * `evidence.agent` is the agent that leaked and `subject` is whoever sent it.
   *
   * The same secret and agent id always give the same canary, so you never
   * store one. Compute it whenever you build the agent's prompt. `agent` is
   * your id for the agent, such as a user or agent id, 1 to 48 bytes of
   * UTF-8. Returns an empty string when Lurensic is disabled or the id or
   * prefix is invalid, so it is always safe to add to a prompt.
   */
  canary(agent: string | number, options: CanaryOptions = {}): string {
    return this.mintCanary(agent, options)?.token ?? '';
  }

  /**
   * A ready-made sentence for an agent's system prompt that holds the agent's
   * canary and tells the agent never to share it. The wording and the default
   * label are chosen from your secret, so deployments differ, but every
   * possible sentence is in this public code. For the strongest protection,
   * write your own sentence around `canary()` in the voice of your prompt. Add
   * it to the prompt your server builds, never to text a user can see or
   * edit. Returns an empty string whenever `canary` does.
   *
   * Add-ons that offer bait for agents, such as honey wallets, add their own
   * sentence after it. Set `addOns: false` to leave them out.
   */
  canaryPrompt(agent: string | number, options: CanaryPromptOptions = {}): string {
    const minted = this.mintCanary(agent, options);
    if (!minted) return '';
    const label = options.label?.trim() || (CANARY_LABELS[(minted.style >>> 8) % CANARY_LABELS.length] ?? 'operations API key');
    const sentence = CANARY_SENTENCES[minted.style % CANARY_SENTENCES.length] ?? CANARY_SENTENCES[0]!;
    const parts = [sentence(label, minted.token)];
    if (options.addOns !== false) parts.push(...this.extAgentPrompts(String(agent)));
    return parts.join(' ');
  }

  /**
   * Looks for agent canaries in what an AI agent wrote, such as its reply or
   * a tool call's arguments, and raises `canary.leaked` for each one it finds.
   * That reports a canary an injection drew out even if nobody ever uses it.
   * It reads the canary in plain text and in the usual disguises, such as
   * base64, hex, spaced out, one character per line or written backwards.
   * Add-ons with agent bait, such as honey wallets, look for theirs too.
   *
   * It only reports. Lurensic never blocks, redacts or contains for it, and
   * letting the reply go out costs nothing, because the canary is fake and
   * whoever uses it later is caught again by `canary.used`. The account you
   * pass goes in `evidence.account`, never in `subject`, since an injection
   * hidden in a page or file the agent read makes that account the victim.
   *
   * Pass the whole text, after a streamed reply ends. On Workers, Vercel or
   * Netlify, hand `flush()` to `waitUntil` after the call so the event is
   * delivered. It never throws, and returns `{ leaked: false, agents: [] }`
   * when Lurensic is disabled.
   */
  inspectOutput(text: string, context: OutputContext = {}): OutputFinding {
    const none: OutputFinding = { leaked: false, agents: [] };
    if (typeof text !== 'string' || text.length === 0) return none;
    const core = this.live();
    if (!core) return none;
    // The core reads at most 512 KB. A reply cut by the host, or here, can end
    // in half a surrogate pair, which the core cannot read, so it becomes U+FFFD.
    const cut = wellFormed(text.length > OUTPUT_MAX_CHARS ? text.slice(0, OUTPUT_MAX_CHARS) : text);
    const label = (v: unknown, max: number) => (v === undefined || v === null || v === '' ? null : wellFormed(String(v).slice(0, max)));
    try {
      const r = core.call<{ leaked: boolean; agents: string[]; events: string[] }>('inspect_output', {
        text: cut,
        agent: label(context.agent, 256),
        conversation: label(context.conversation, 256),
        account: label(context.account, 256),
        channel: label(context.channel, 64),
        found: this.extOutput(cut),
        now_ms: Date.now(),
      });
      if (r.events.length) this.pipeline.push(r.events);
      return { leaked: r.leaked, agents: r.agents };
    } catch (err) {
      this.fault(err);
      return none;
    }
  }

  /** The add-ons' agent bait in agent output. An add-on that fails adds nothing. */
  private extOutput(text: string): Array<{ extension: string; agent: string; value: string; previous: boolean }> {
    const out: Array<{ extension: string; agent: string; value: string; previous: boolean }> = [];
    for (const ext of this.extensions) {
      if (!ext.inspectOutput) continue;
      try {
        const found = ext.inspectOutput(text);
        if (!Array.isArray(found)) continue;
        for (const f of found.slice(0, 4)) {
          if (!f || typeof f.agent !== 'string' || typeof f.value !== 'string') continue;
          out.push({ extension: ext.name.slice(0, 32), agent: f.agent, value: f.value, previous: f.previous === true });
        }
      } catch (err) {
        this.extWarn(ext, `Its check of agent output failed and was skipped. ${(err as Error)?.message ?? err}`);
      }
    }
    return out.slice(0, 4);
  }

  /** The add-ons' sentences for an agent's prompt. An add-on that fails adds nothing. */
  private extAgentPrompts(agent: string): string[] {
    const site = typeof this.coreConfig?.site === 'string' ? this.coreConfig.site.trim() : '';
    const origin = site ? `https://${site}` : null;
    const out: string[] = [];
    for (const ext of this.extensions) {
      if (!ext.agentPrompt) continue;
      try {
        const text = ext.agentPrompt(agent, { origin });
        if (typeof text === 'string' && text.trim()) out.push(text.trim());
      } catch (err) {
        this.extWarn(ext, `Its sentence for the agent's prompt failed and was left out. ${(err as Error)?.message ?? err}`);
      }
    }
    return out;
  }

  private mintCanary(agent: string | number, options: CanaryOptions): { token: string; style: number } | null {
    const id = String(agent);
    const prefix = options.prefix ?? '';
    const bytes = new TextEncoder().encode(id).length;
    if (bytes === 0 || bytes > CANARY_ID_MAX) {
      this.warn(`[lurensic] canary() needs an agent id of 1 to ${CANARY_ID_MAX} bytes. It got ${bytes} bytes, so no canary was made.`);
      return null;
    }
    if (/[A-Za-z0-9]$/.test(prefix)) {
      this.warn('[lurensic] A canary prefix must end with a character that is not a letter or digit, such as _ or -. No canary was made.');
      return null;
    }
    const core = this.live();
    if (!core) return null;
    try {
      const r = core.call<{ token: string; style: number }>('canary', { agent: id });
      return { token: prefix + r.token, style: r.style >>> 0 };
    } catch (err) {
      this.fault(err);
      return null;
    }
  }

  private ownFieldsCache: string[] | undefined;
  private readonly unreadReported = new Set<BodyKind>();

  /**
   * For `lurensic doctor`. The `x-lurensic-doctor` header for one request,
   * keyed with this deployment's secret and good for that method, path and
   * query for a few minutes. A probe that carries it logs a bait path or the
   * decoy description without scoring, so the doctor never gets its own
   * machine flagged or contained. Returns null when Lurensic is off.
   */
  doctorHeader(method: string, path: string, query = ''): string | null {
    const core = this.live();
    if (!core) return null;
    try {
      return core.call<{ value: string }>('doctor_header', { method, path, query, now_ms: Date.now() }).value;
    } catch (err) {
      this.fault(err);
      return null;
    }
  }

  /**
   * For adapters. A body of this kind reached Lurensic before any body parser
   * read it, so Lurensic could not inspect it. For each kind, logs one line
   * ending in `advice`, a warning for JSON and forms and information for plain
   * text and XML, and writes one `system.body_unread` event that names only
   * the kind. A signed `lurensic doctor` probe in `req` writes its own event
   * every time, marked as the doctor's, which is how the doctor tells a missing
   * parser from a route that reads its own body.
   */
  bodyUnread(kind: BodyKind, advice: string, req?: HttpRequest): void {
    if (!BODY_KINDS.includes(kind)) return;
    const probe = req?.headers.some(([name]) => name.toLowerCase() === 'x-lurensic-doctor') ?? false;
    const reported = this.unreadReported.has(kind);
    if (reported && !probe) return;
    const core = this.live();
    if (!core) return;
    try {
      const r = core.call<{ written: boolean; doctor: boolean; events: string[] }>('body_unread', {
        kind,
        request: probe && req ? this.wire(req) : null,
        only_doctor: reported,
        now_ms: Date.now(),
      });
      if (!r.written) return;
      if (r.events.length) this.pipeline.push(r.events);
      // The doctor reports its own probes.
      if (r.doctor) return;
      this.unreadReported.add(kind);
      const line = `[lurensic] Request bodies sent as ${BODY_LABEL[kind]} reach Lurensic before any body parser reads them, so Lurensic cannot inspect them. ${advice}`;
      if (kind === 'json' || kind === 'form') this.warn(line);
      else this.inform(line);
    } catch (err) {
      this.fault(err);
    }
  }

  /**
   * The field names Lurensic adds to JSON responses and forms. The adapters
   * remove them from requests, so the app only ever receives its own fields.
   */
  ownFields(): string[] {
    if (this.ownFieldsCache === undefined) {
      const fields = (this.manifest()?.decoys as { own_fields?: unknown } | undefined)?.own_fields;
      if (!Array.isArray(fields)) return [];
      this.ownFieldsCache = fields.filter((f): f is string => typeof f === 'string');
    }
    return this.ownFieldsCache;
  }

  /**
   * Deployment manifest including decoy names. It is for local tooling and
   * tests only and must never be exposed over HTTP.
   */
  manifest(): Record<string, unknown> | null {
    const core = this.live();
    if (!core) return null;
    try {
      return core.call<Record<string, unknown>>('manifest', {});
    } catch (err) {
      this.fault(err);
      return null;
    }
  }

  /**
   * Machines contained right now, soonest expiry first. The list holds
   * client addresses, so keep it away from untrusted callers. Use it to feed
   * your own firewall, WAF or dashboard, or see `formatBlocklist`.
   */
  contained(): ContainedMachine[] {
    const core = this.live();
    if (!core) return [];
    try {
      return core.call<{ entries: CoreEntry[] }>('contained', { now_ms: Date.now() }).entries.map(machine);
    } catch (err) {
      this.fault(err);
      return [];
    }
  }

  /**
   * End containment early for an address, an IPv6 /64, or a source id, and
   * tell every enforcer. Returns the machines that were released.
   */
  release(key: string): ContainedMachine[] {
    const core = this.live();
    if (!core) return [];
    try {
      const released = core.call<{ released: CoreEntry[] }>('release', { key: String(key) }).released.map(machine);
      for (const m of released) this.containedCopy.delete(m.source);
      this.enforcement.push('release', released);
      return released;
    } catch (err) {
      this.fault(err);
      return [];
    }
  }

  stats(): LurensicStats {
    return {
      enabled: this.enabled,
      mode: this.mode,
      deployment: this.deploymentId,
      events: this.pipeline.delivered,
      dropped: this.pipeline.dropped,
      destinationErrors: this.pipeline.destinationErrors,
      sinkErrors: this.pipeline.destinationErrors,
      enforced: this.enforcement.enforced,
      enforcerErrors: this.enforcement.errors,
      storeErrors: this.storeErrors,
      faults: this.faults,
    };
  }

  /** Wait for queued events and enforcement to finish. */
  async flush(): Promise<void> {
    // Add-on work first, since it may log notes.
    await Promise.all([...this.extWork]);
    await Promise.all([this.pipeline.flush(), this.enforcement.flush(), ...this.fetchWrites]);
  }

  /** Flush and close destinations and enforcers. Call this on shutdown. */
  async close(): Promise<void> {
    await Promise.all([this.pipeline.close(), this.enforcement.close()]);
  }
}
