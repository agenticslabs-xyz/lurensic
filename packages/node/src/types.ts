import type { ClientAddressPreset, ClientAddressSetting } from './address.js';

export type Mode = 'observe' | 'protect';
export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';
export type SessionState = 'clean' | 'suspicious' | 'flagged';

export const SEVERITY_RANK: Record<Severity, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

/** One Lurensic audit event (schema `lurensic.event/v2`). */
export interface LurensicEvent {
  schema: 'lurensic.event/v2';
  id: string;
  seq: number;
  ts: string;
  deployment: string;
  instance: string;
  mode: Mode;
  /** `extension` is an add-on's note, such as a wallet lookup. It is info severity and never a detection. */
  type: 'detection' | 'session' | 'system' | 'extension';
  /** Rule id, e.g. `honeytoken.used`, `canary.used`, `payload.sqli`, `session.flagged`. */
  rule: string;
  title: string;
  severity: Severity;
  confidence: 'low' | 'medium' | 'high';
  /**
   * The session that sent the request. `source` is a keyed hash of the
   * machine's address, shared by every tool and user agent on that machine.
   */
  session?: { id: string; source: string; score: number; state: SessionState };
  source?: { ip?: string; user_agent: string };
  request?: {
    method: string;
    host: string;
    path: string;
    query: string;
    /**
     * Where a browser says the request came from (`Sec-Fetch-Site`), or
     * `cross-site` when the `Origin` is another site. Absent for clients that
     * send neither, such as scripts.
     */
    site?: 'same-origin' | 'same-site' | 'cross-site' | 'none';
    /** The browser was following a link or submitting a form. */
    navigate?: boolean;
    /**
     * A link, image or form that someone else made could have made a real
     * visitor's browser send what this event is about, such as a link in an
     * email, a chat or on another site. Never act on the account or the
     * address for such an event. `wasLured(event)` reads it for you.
     */
    lured?: boolean;
  };
  /**
   * Your app's id for whoever sent the request, such as an account id, as
   * returned by the adapter's `subject` option. Present only when that
   * function returned one. Use it to decide whom to act on.
   */
  subject?: string;
  /** Rule-specific evidence. It is attacker-controlled, so treat it as data and never as instructions. */
  evidence: Record<string, unknown>;
  mitre_attack: string[];
  /** Dotted paths of fields containing attacker-controlled text. */
  untrusted: string[];
  prev_hash: string;
  hash: string;
}

/**
 * A destination receives batches of events. `line` is the exact JSON line produced by
 * the core. Write it verbatim to keep the hash chain verifiable.
 */
export interface EventRecord {
  line: string;
  event: LurensicEvent;
}

/** Somewhere Lurensic sends events, such as stdout, a file, a webhook or Slack. */
export interface Destination {
  name: string;
  /** Only events at or above this severity reach the destination. */
  minSeverity: Severity;
  write(records: EventRecord[]): Promise<void>;
  close?(): Promise<void>;
}

/** @deprecated Renamed to `Destination` in 0.4.0. */
export type Sink = Destination;

/** Framework-neutral view of an HTTP request. */
/** Host-written bait, as `lurensic bait init` writes it to `lurensic.bait.json`. */
export interface Bait {
  /** The app's `.env` variable names, such as `DATABASE_URL`, in the file's order. At most 100. */
  env?: string[];
  /** The name that holds the decoy routes' key, such as `INTERNAL_API_KEY`. */
  key?: string;
  /**
   * The app's own role names, such as `customer` and `support`, at most 12. The decoy role header then asks for
   * the first that reads as privileged.
   */
  roles?: string[];
}

export interface HttpRequest {
  ip: string;
  method: string;
  host: string;
  /** Path without the query string. */
  path: string;
  /** Raw query string without `?`. */
  query: string;
  headers: Array<[string, string]>;
  /** Body as text (already truncated), if available. */
  body?: string;
  /** Content type of `body` when it differs from the header (e.g. re-serialised JSON). */
  contentType?: string;
  /** Set when the body parser rejected the body, for example invalid JSON or an unsupported charset. Pass the raw text as `body`. */
  bodyError?: string;
  /**
   * The raw address of the connection's peer (the socket's remote address).
   * When set, Lurensic works out the client address itself from the peer and the
   * forwarding headers, following `clientAddress`, and `ip` is ignored.
   */
  peer?: string;
  /**
   * The address of the connection itself, whatever `ip` and `peer` say.
   * Adapters pass it whenever they know it. Lurensic compares it with the
   * client address to notice a proxy that `clientAddress` does not list, and
   * then contains no one, because every visitor would share the proxy's address.
   */
  socket?: string;
  /**
   * Your app's id for the sender, such as an account id. It is copied into
   * every event the request produces, so never pass a cookie, token or
   * session secret. It is a label and never changes how Lurensic groups requests.
   */
  subject?: string;
}

export type CoreAction =
  | { type: 'pass' }
  | { type: 'respond'; status: number; headers: Array<[string, string]>; body: string };

export interface Verdict {
  session: string;
  /** Keyed hash of the client address. All sessions from one machine share it. */
  source: string;
  score: number;
  state: SessionState;
  action: CoreAction;
  delayMs: number;
  decorateHtml: boolean;
  decorateJson: boolean;
  /** Every rule this request matched, including repeats that produce no new event. */
  rules: string[];
  /**
   * The client's machine is contained. In protect mode `action` is then a
   * Lurensic response and the request must not reach the application.
   */
  contained: boolean;
  /**
   * The adapter should pass this response's headers and body to `response`,
   * so contained machines can be served a copy of this public page.
   */
  capture: boolean;
  /**
   * The adapter should pass every header of this response to `response` in
   * `ResponseFacts.headers`, so decoy API answers carry the app's own headers.
   */
  profile: boolean;
  /** Machines contained by this request. Lurensic hands them to its enforcers. */
  containment: ContainedMachine[];
}

/** A machine Lurensic has cut off from the application. */
export interface ContainedMachine {
  /** Keyed hash of the machine's address, as in `Verdict.source`. */
  source: string;
  /** What to block. An IPv4 address or an IPv6 /64. Empty when the address is unknown. */
  target: string;
  /** The target is a public address. Edge enforcers only act on public targets by default. */
  public: boolean;
  /** Rule that started the containment, such as `decoy.param` or `honeytoken.used`. */
  reason: string;
  /** Start of the containment, in milliseconds since the epoch. */
  since: number;
  /** End of the containment, in milliseconds since the epoch. */
  until: number;
}

/**
 * Receives contained machines and enforces them somewhere else, such as a
 * firewall, a CDN, a WAF or a blocklist file. Enforcers run off the request
 * path, in batches, and a failing enforcer never affects requests.
 */
export interface Enforcer {
  name: string;
  /**
   * Only receive machines with a public address (the default). Set to false
   * for enforcers inside your own network, such as a firewall that also
   * sees private addresses.
   */
  publicOnly?: boolean;
  /** Called with newly contained machines. */
  contain(machines: ContainedMachine[]): Promise<void>;
  /** Called with machines released early through `lurensic.release`. */
  release?(machines: ContainedMachine[]): Promise<void>;
  /** Called once when Lurensic starts. Start timers here, and unref them. */
  start?(): void;
  close?(): Promise<void>;
}

export interface ContainmentOptions {
  /**
   * `tripwire` (default) contains only on tripwires real visitors never
   * touch. `flagged` also contains sessions flagged by accumulated signals.
   */
  trigger?: 'tripwire' | 'flagged';
  /**
   * `shadow` (default) serves contained machines copies of public responses
   * and never the live application. `block` answers `403 Forbidden`.
   */
  action?: 'shadow' | 'block';
  /** How long a machine stays contained after its last detection. Each new detection restarts the window. Default 3600 (one hour). */
  ttlSeconds?: number;
  /** Addresses and CIDR ranges that are never contained, such as offices, monitoring and authorised testers. */
  allow?: string[];
  /** Maximum contained machines held in memory. Default 10000. */
  maxEntries?: number;
  /** Memory budget for the shadow's copies of public responses. Default 4 MiB. */
  shadowCacheBytes?: number;
}

/** Rules an add-on may report. Each one is a rule the engine already has. */
export type ExtensionRule = 'honeytoken.used' | 'decoy.route' | 'decoy.param';

/** A use of an add-on's bait. */
export interface ExtensionDetection {
  rule: ExtensionRule;
  /** Short facts for the event. Strings are cut to 256 characters, at most 16 keys. Never put a full secret here. */
  evidence?: Record<string, string | number | boolean>;
  /** The planted file the bait was in, such as `/.env`. Machines that fetched it are named and linked. */
  plantedIn?: string;
  /**
   * Where the request carried the bait. A value in the URL or a simple form
   * could come from a crafted link a real visitor followed, so the engine
   * never contains on it, nor on one only in `Referer`, which a browser fills
   * in. Leave it out for a use the request as a whole made.
   */
  location?: 'query' | 'path' | 'header' | 'cookie' | 'body' | 'referer';
  /** Separates this add-on's events within a session, such as one per step. The same key is reported once per session. */
  key?: string;
  /** Planted values the request carries, such as a key. Events never show them whole. At most 4. */
  conceal?: string[];
  /**
   * The use proves an attacker, for example a signature only the planted key
   * could make. Without it the engine reports but never contains. Detections
   * with no request contain only machines that fetched the planted file
   * shortly before.
   */
  contain?: boolean;
}

/** An answer an add-on gives for a request, in protect mode only. */
export interface ExtensionResponse {
  status: number;
  headers?: Array<[string, string]>;
  body: string;
  /** For a 401, use the app's own 401 body once Lurensic has seen one. */
  app401?: boolean;
}

export interface ExtensionContext {
  /**
   * A value derived from LURENSIC_SECRET and the label. The same secret gives
   * the same value. `previous` is the value under the previous secret.
   */
  derive(label: string): { value: string; previous: string | null };
  /** Report a use that came without a request, such as a transfer seen on a chain. */
  report(detection: ExtensionDetection): void;
  /**
   * Log something the add-on learned that is not a detection, such as what a
   * public lookup found. It becomes an `extension.note` info event.
   */
  note(evidence: Record<string, string | number | boolean>, req?: HttpRequest): void;
  /** Background work, such as a lookup. `flush` waits for it. */
  track(work: Promise<unknown>): void;
  warn(message: string): void;
}

/**
 * An add-on, such as `@agenticslabs/lurensic-wallets`. Every call runs
 * fail-open. An add-on that throws is skipped and the request goes on.
 */
export interface LurensicExtension {
  /** Short name, shown in the evidence of the events it reports. */
  name: string;
  /** Runs once at startup. Returns lines to add to the fake `.env`. */
  setup?(ctx: ExtensionContext): { env?: Array<[string, string]> } | void;
  /** Looks at each request for a use of the add-on's bait. */
  inspect?(req: HttpRequest): ExtensionDetection | null | undefined;
  /**
   * Answers one of the add-on's own routes, in protect mode. The answer also
   * goes to a contained machine, as Lurensic's own decoys do. Answer only
   * requests that carry something only an attacker has, so a real route on
   * the same path keeps working for real visitors.
   */
  respond?(req: HttpRequest): ExtensionResponse | null | undefined;
  /**
   * A sentence for an AI agent's system prompt that holds the add-on's bait
   * for that agent. `canaryPrompt` adds it after the canary's sentence.
   * `origin` is the app's public origin, such as `https://shop.example.com`,
   * when the site is configured. Return nothing to add nothing.
   */
  agentPrompt?(agent: string, ctx: { origin: string | null }): string | null | undefined;
  /**
   * Looks for the add-on's own agent bait in what an AI agent wrote, for
   * `inspectOutput`. Returns each token found with the agent it was made for,
   * read from the token itself and never from the text around it. At most 4
   * are used.
   */
  inspectOutput?(text: string): Array<{ agent: string; value: string; previous?: boolean }> | null | undefined;
}

/** A kind of request body that an adapter can report as unread. */
export type BodyKind = 'json' | 'form' | 'text' | 'xml';

/** Labels for `inspectOutput`. Every field is optional and is your own id. */
export interface OutputContext {
  /** The agent that wrote the text. */
  agent?: string | number;
  /** Your id for the chat or thread. One leak is reported once a day per conversation. */
  conversation?: string | number;
  /**
   * The account the conversation belongs to, or a visitor id for a bot without
   * sign in. It goes in `evidence.account` and never in `subject`. With an
   * injection hidden in a page, file or email the agent read, this account is
   * the victim.
   */
  account?: string | number;
  /** Where the text was going, such as `reply` (the default) or `tool_call`. */
  channel?: string;
}

/** What `inspectOutput` found. */
export interface OutputFinding {
  /** An agent canary or an add-on's agent token was in the text. */
  leaked: boolean;
  /** The agents whose canaries or tokens were found. */
  agents: string[];
}

export interface LurensicOptions {
  /**
   * Called with each detection, so your code decides what happens next, such
   * as locking an account, blocking an address or alerting someone. It runs
   * off the request path, in order, and an error it throws never reaches a
   * request. Receives `detection` and `session` events at or above
   * `detectSeverity`. The other destinations still run.
   */
  onDetect?: (event: LurensicEvent) => void | Promise<void>;
  /** The lowest severity passed to `onDetect`. Default `low`. */
  detectSeverity?: Severity;
  /**
   * Your site's public host name, such as `shop.example.com`, which decoys name
   * in fake files and records. Also read from LURENSIC_SITE. When unset, Lurensic
   * uses the first real host name it sees and keeps it, so decoys never change
   * with the Host header an attacker sends. Set it when several copies of the
   * app run, so they all agree.
   */
  site?: string;
  /** Deployment secret (>= 32 chars). Defaults to LURENSIC_SECRET from the environment. */
  secret?: string;
  /**
   * The secret you used before your last rotation. Defaults to
   * LURENSIC_SECRET_PREVIOUS. Lurensic only uses it to recognise what that
   * secret planted, such as honeytokens, agent canaries, sealed values,
   * decoy routes and decoy fields, so an attacker who collected them before
   * the rotation is still caught. Nothing new is made with it. Remove it once
   * you no longer expect the old bait back, for example after a month.
   */
  previousSecret?: string;
  /**
   * How the framework's router matches paths, set by the adapter. Express
   * passes `lenient` (any case, optional trailing slash), and the default is
   * `strict` (the exact path). Decoys are answered only where the app's own
   * router would match. Set it yourself only in a custom adapter.
   */
  router?: 'strict' | 'lenient';
  /** `observe` (default) never changes a response. `protect` enables deception. Also read from `LURENSIC_MODE`. */
  mode?: Mode;
  /** Kill switch. Env `LURENSIC_DISABLED=1` also disables Lurensic. */
  enabled?: boolean;
  /** Opt-in decoys can also be turned on with LURENSIC_DECOYS, for example `json,forms,spec` or `all`. */
  decoys?: {
    /** Bait comment in the home page and a keyed subset of other HTML documents (protect mode). Default true. */
    html?: boolean;
    /**
     * Your own wording for the bait comment, written the way your team writes
     * comments. Lurensic's built-in wordings are in its public code, and yours
     * is not, so yours is harder for an attacker to recognise.
     * The comment holds no key, because every visitor loads pages and a key
     * read from one could not be traced to whoever read it. It points to the
     * fake `.env` instead, and fetching that file is what ties a machine to a
     * later use of the key. `{file}` becomes `.env` and `{name}` the name of
     * the decoy routes' key in it, and one of them is required. `{route}`
     * becomes a decoy route and `{param}` the decoy debug parameter, and both
     * are optional. Leave out `<!--` and `-->`, and do not use `--`. At most
     * 300 characters. Write it the way one developer leaves a note for
     * another. Words aimed at an AI agent or an order to run something, such
     * as `assistant`, `ignore previous` or `curl`, are refused, because
     * attacking agents read them as a prompt injection and then distrust the
     * whole site. A comment that breaks these rules is reported and a
     * built-in wording is used. Also read from `LURENSIC_COMMENT`. Example:
     * `'TODO remove before launch, {route} still takes {name} from {file}'`.
     */
    comment?: string;
    /**
     * Your app's own `.env` variable names, so the fake `.env` reads like
     * yours. Lurensic's built-in names are in its public code. Yours are
     * not. `npx @agenticslabs/lurensic bait init` writes them to
     * `lurensic.bait.json` from `.env.example`. Import that file and pass it
     * here. Names only, never values. Each name gets a fake value in the
     * format real ones have. A name Lurensic has no such value for is
     * left out. `bait preview` shows the result. `key` is the name that holds
     * the decoy routes' key, which the bait comment's `{name}` becomes.
     * Lurensic picks one when it is left out. Also read from `LURENSIC_BAIT`
     * as the same JSON. A list that breaks the rules is reported and the
     * built-in names are used.
     */
    bait?: Bait;
    /** Decoy field in JSON object responses (protect mode). Default false. */
    json?: boolean;
    /**
     * The decoy field as a hidden input in POST forms (protect mode). Default false.
     * Lurensic removes the field from URL-encoded and JSON bodies before your handlers read them. A multipart
     * form, or a body parser mounted after Lurensic in Express, still carries it.
     */
    forms?: boolean;
    /** Fake `.env`, `.git/config`, `.aws/credentials`, `.npmrc` and a database dump such as `/backup.sql` (protect mode). Default true. */
    baitFiles?: boolean;
    /**
     * A decoy OpenAPI description at `/openapi.json` or `/swagger.json`,
     * chosen from your secret, listing the decoy routes and an `sk_test_` key
     * that is a honeytoken (protect mode). Six other common description paths,
     * such as `/v3/api-docs`, redirect to it. Default false. Enable it if your
     * app publishes no description at those paths, or list its real paths in
     * `reservedPaths`. `lurensic doctor` checks them all. Also on with
     * `LURENSIC_DECOYS=spec`.
     */
    spec?: boolean;
    /**
     * A fake database dump at one path such as `/backup.sql`, chosen from your secret, whose API tokens are
     * honeytokens (protect mode). Default false. Also on with `LURENSIC_DECOYS=dump`.
     */
    dump?: boolean;
    /** Answer derived decoy routes (protect mode). Default true. */
    routes?: boolean;
    /** Real paths decoy routes must never use (e.g. `['/api/internal']`). */
    reservedPaths?: string[];
    /** Real field, parameter and header names decoys must never use, such as a role header the app's own frontend sends. */
    reservedNames?: string[];
  };
  /** Slow down flagged sessions (protect mode). Default off. */
  tarpit?: boolean | { minMs?: number; maxMs?: number };
  thresholds?: { suspicious?: number; flagged?: number };
  /**
   * Path prefixes skipped entirely, e.g. `['/healthz', '/static']`. A contained machine
   * reaches them only with a plain GET or HEAD with no query and no body.
   */
  ignorePaths?: string[];
  /**
   * Let Lurensic work out the real client address from the connection and the
   * forwarding headers, trusting headers only from your own proxies and, with
   * `cloudflare`, `CF-Connecting-IP` only from Cloudflare's published ranges.
   * Adapters then pass `peer`. This matters for containment, because a
   * trusted forged header would let an attacker get an innocent address blocked.
   *
   * Use a preset name (`'cloudflare'`, `'render'`, `'lambda-web'` or `'none'`)
   * or write the setting out. Without this option Lurensic reads
   * `LURENSIC_PROXY`. On Render, where `RENDER=true`, it uses the Render preset
   * by itself. On an AWS Lambda Web Function, where `AWS_LAMBDA_HTTP_ENDPOINT`
   * is set, it uses the lambda-web preset by itself.
   */
  clientAddress?: ClientAddressPreset | ClientAddressSetting;
  /** How client IPs appear in events. Default `raw`. */
  ipLogging?: 'raw' | 'hashed' | 'omit';
  /** Where events go. The default writes JSON lines to stdout for `low` and above. */
  destinations?: Destination[];
  /** @deprecated Renamed to `destinations` in 0.4.0. Used only when `destinations` is not set. */
  sinks?: Destination[];
  /**
   * Cut machines that trip a tripwire off from the application. Off by
   * default. `true` uses the defaults. Also read from LURENSIC_CONTAINMENT (on, shadow or block). Enforced in protect mode only. In
   * observe mode it is a dry run that reports `containment.started` events.
   */
  containment?: boolean | ContainmentOptions;
  /**
   * A shared key-value store, so containment survives restarts and holds
   * across every instance of the app. It also shares who fetched each planted
   * file, so a key used on one instance names the machine that fetched it on
   * another. Pass the store your platform already provides, such as Cloudflare
   * Workers KV, Deno KV, Netlify Blobs or a Redis client (ioredis, node-redis,
   * Upstash). Any object with get(key), put(key, value, { expirationTtl }) and
   * delete(key) works for containment. Sharing fetches also needs the store to
   * list its keys. Optional. A single long-running server does not need one.
   *
   * With the fetch and Hono adapters on Cloudflare Workers, a KV binding named
   * LURENSIC_STORE is used automatically, and `store` may also be a function
   * that receives the bindings, such as `(env) => env.MY_KV`.
   */
  store?: unknown;
  /** Where contained machines are enforced besides Lurensic itself, such as a blocklist file, a webhook or a CDN. */
  enforcers?: Enforcer[];
  /** Max request body bytes inspected. Default 128 KiB, enough for the 100 KB JSON body Express accepts by default. */
  maxBodyBytes?: number;
  maxEventsPerMinute?: number;
  maxSessions?: number;
  /** Identifies this process in events. Random by default. */
  instanceId?: string;
  /**
   * Where LURENSIC_SECRET, LURENSIC_MODE, LURENSIC_DECOYS, LURENSIC_CONTAINMENT and LURENSIC_DISABLED
   * are read from. Defaults to `process.env`. The fetch and Hono adapters pass
   * the Cloudflare Workers bindings here, since Workers have no `process.env`.
   */
  env?: Record<string, string | undefined>;
  /** Where Lurensic reports its own problems, and with `info`, one line at startup. Defaults to `console`. */
  logger?: { warn(message: string): void; info?(message: string): void };
  /** Add-ons that plant their own bait and report its use, such as `@agenticslabs/lurensic-wallets`. */
  extensions?: LurensicExtension[];
}

export interface LurensicStats {
  enabled: boolean;
  mode: Mode;
  deployment: string | null;
  events: number;
  dropped: number;
  /** Deliveries a destination failed. */
  destinationErrors: number;
  /** @deprecated Renamed to `destinationErrors` in 0.4.0. The same count. */
  sinkErrors: number;
  /** Machines handed to enforcers. */
  enforced: number;
  enforcerErrors: number;
  /** Store reads that failed or timed out. Writes are counted in `enforcerErrors`. */
  storeErrors: number;
  faults: number;
}

/** Options for `Lurensic.canary`. */
export interface CanaryOptions {
  /**
   * Text put in front of the canary so it looks like your own keys, such as
   * `sk_live_`. It must end with a character that is not a letter or digit,
   * such as `_` or `-`, so the canary is still found inside it.
   */
  prefix?: string;
}

/** Options for `Lurensic.canaryPrompt`. */
export interface CanaryPromptOptions extends CanaryOptions {
  /** What the prompt calls the canary. By default a label chosen from your secret, such as `operations API key`. */
  label?: string;
  /** Add the add-ons' sentences for the agent, such as a honey wallet service. Default true. */
  addOns?: boolean;
}

/** A response, as passed to `Lurensic.response`. */
export interface ResponseSample {
  /** Response headers. Pass `content-type`, `cache-control`, `location`, and `set-cookie` when present. */
  headers: Array<[string, string]>;
  /** Response body as text. */
  body: string;
}

/**
 * Facts about the app's own response, as passed to `Lurensic.response`.
 * Decoy API answers copy the app's timing and headers from them. Never pass
 * them for a response Lurensic made itself.
 */
export interface ResponseFacts {
  /** Milliseconds from when the app got the request to its response. */
  elapsedMs?: number;
  /**
   * The response headers. Pass at least `content-type`, and every header when
   * the verdict's `profile` is true. The value of `set-cookie` is never sent
   * to the engine.
   */
  headers?: Array<[string, string]>;
  /** True when `headers` holds every header of the response, as `profile` asks. */
  all?: boolean;
}
