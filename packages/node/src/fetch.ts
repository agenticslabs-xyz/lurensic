/**
 * Lurensic for any app built on the web-standard Request and Response API.
 * That covers Cloudflare Workers, Deno, Bun, and frameworks such as Hono
 * that expose a `fetch(request)` handler.
 *
 *   import { lurensic } from '@agenticslabs/lurensic';
 *   export default lurensic(app);
 *
 * Every code path fails open. If anything inside Lurensic goes wrong, the
 * request goes to the app untouched.
 */
import { Lurensic } from './lurensic.js';
import { processEnv, type Env } from './platform.js';
import type { HttpRequest, LurensicOptions, ResponseFacts, Verdict } from './types.js';

export interface FetchAdapterOptions extends LurensicOptions {
  /** Reuse an existing engine instead of creating one. */
  instance?: Lurensic;
  /**
   * Find the client address yourself. Prefer `clientAddress`, which lets
   * Lurensic do it safely. Without either, the address comes from the runtime.
   * That is `CF-Connecting-IP` on Cloudflare Workers, the connection's
   * address on Deno, Bun and @hono/node-server, Netlify's `context.ip`, the
   * source address on AWS Lambda, and nothing elsewhere.
   */
  clientIp?: (request: Request, platform: unknown) => string | undefined;
  /**
   * Return your app's id for whoever sent the request, such as an account id,
   * so each event says whom to act on. It runs before your app, so it sees
   * only the raw request. Look the account up from your verified session.
   * Never return a cookie, token or session secret, because events are
   * logged. Return undefined for anonymous visitors. An error is ignored.
   */
  subject?: (request: Request, platform: unknown) => string | number | null | undefined;
}

/** Call a developer's `subject` function safely. Lurensic never fails because of it. */
export function subjectOf<A extends unknown[]>(fn: ((...args: A) => unknown) | undefined, ...args: A): string | undefined {
  if (typeof fn !== 'function') return undefined;
  try {
    const v = fn(...args);
    if (typeof v === 'string' || typeof v === 'number') {
      const s = String(v).slice(0, 256);
      return s.trim() ? s : undefined;
    }
  } catch {
    /* fail open */
  }
  return undefined;
}

/** What the app can read about the current request, and the seal helpers. */
export interface LurensicContext {
  readonly session: string;
  readonly source: string;
  readonly state: Verdict['state'];
  readonly score: number;
  readonly rules: readonly string[];
  readonly contained: boolean;
  /** Seal a value you hand to the client (ID, price, role). */
  seal(value: string | number): string;
  /** Unseal a value the client sent back. Returns `null` if it was tampered with. */
  verify(sealed: string, name?: string): string | null;
}

type Next = (request: Request) => Promise<Response>;

/** Bodies above this size are passed through without decoration. */
const MAX_DECORATE = 1024 * 1024;
/** The largest body kept for the shadow, as in the Express adapter. */
const MAX_CAPTURE = 64 * 1024;
const ENV_KEYS = ['LURENSIC_SECRET', 'LURENSIC_SECRET_PREVIOUS', 'LURENSIC_MODE', 'LURENSIC_COMMENT', 'LURENSIC_BAIT', 'LURENSIC_DECOYS', 'LURENSIC_SITE', 'LURENSIC_CONTAINMENT', 'LURENSIC_PROXY', 'LURENSIC_DISABLED', 'NODE_ENV', 'RENDER'] as const;
const decoder = new TextDecoder();
const encoder = new TextEncoder();
const contexts = new WeakMap<Request, LurensicContext>();

/** The Lurensic context for a request handled by the fetch or Hono adapter. */
export function lurensicContext(request: Request): LurensicContext | undefined {
  return contexts.get(request);
}

const isWorkers = (): boolean => (globalThis as { navigator?: { userAgent?: string } }).navigator?.userAgent === 'Cloudflare-Workers';

type WaitUntil = (p: Promise<unknown>) => void;

/** The context Netlify Functions pass next to the request. Hono's Netlify adapter wraps it as `{ context }`. */
interface NetlifyContext {
  ip?: unknown;
  requestId?: unknown;
  waitUntil?: unknown;
}

function netlifyContext(platform: unknown): NetlifyContext | undefined {
  if (!platform || typeof platform !== 'object') return undefined;
  const isNetlify = (c: unknown): c is NetlifyContext =>
    !!c && typeof c === 'object' && typeof (c as NetlifyContext).requestId === 'string' && 'geo' in c && 'site' in c;
  if (isNetlify(platform)) return platform;
  const inner = (platform as { context?: unknown }).context;
  return isNetlify(inner) ? inner : undefined;
}

/**
 * The connection's address, from whatever the runtime passes next to the
 * request. Deno passes `{ remoteAddr }`, Bun passes its server, which has
 * `requestIP()`, and @hono/node-server passes `{ incoming }`. Netlify passes a
 * context whose `ip` Netlify sets itself. On Cloudflare Workers, Cloudflare
 * sets `CF-Connecting-IP` itself and replaces any value a client sends, so it
 * is the connection's address.
 */
export function peerAddress(request: Request, platform: unknown): string {
  try {
    const p = platform as {
      remoteAddr?: { hostname?: string };
      requestIP?: (r: Request) => { address?: string } | null;
      incoming?: { socket?: { remoteAddress?: string } };
      event?: { requestContext?: { http?: { sourceIp?: string }; identity?: { sourceIp?: string }; elb?: unknown } };
    } | null;
    if (p?.remoteAddr?.hostname) return p.remoteAddr.hostname;
    if (typeof p?.requestIP === 'function') return p.requestIP(request)?.address ?? '';
    if (p?.incoming?.socket?.remoteAddress) return p.incoming.socket.remoteAddress;
    // AWS Lambda through Hono's adapter. API Gateway and function URLs set the source address.
    const rc = p?.event?.requestContext;
    if (rc?.http?.sourceIp || rc?.identity?.sourceIp) return rc.http?.sourceIp ?? rc.identity?.sourceIp ?? '';
    // An Application Load Balancer adds the address it received the request
    // from to the end of X-Forwarded-For, after anything the client sent.
    if (rc?.elb) return request.headers.get('x-forwarded-for')?.split(',').pop()?.trim() ?? '';
    const netlify = netlifyContext(platform);
    if (netlify) return typeof netlify.ip === 'string' ? netlify.ip : '';
    if (isWorkers() || 'cf' in request) return request.headers.get('cf-connecting-ip') ?? '';
  } catch {
    /* fall through */
  }
  return '';
}

/**
 * How the host lets work finish after the response is sent. Cloudflare
 * Workers pass it to the adapter directly. Netlify Functions put it on their
 * context. Vercel Functions keep it in a request context on `globalThis`,
 * which is where `waitUntil` from `@vercel/functions` reads it.
 */
export function hostWaitUntil(platform: unknown): WaitUntil | undefined {
  try {
    const netlify = netlifyContext(platform);
    if (netlify && typeof netlify.waitUntil === 'function') return (netlify.waitUntil as WaitUntil).bind(netlify);
    const vercel = (globalThis as Record<symbol, { get?: () => { waitUntil?: unknown } | undefined } | undefined>)[Symbol.for('@vercel/request-context')];
    const ctx = vercel?.get?.();
    if (ctx && typeof ctx.waitUntil === 'function') return (ctx.waitUntil as WaitUntil).bind(ctx);
  } catch {
    /* no host hook */
  }
  return undefined;
}

/**
 * AWS Lambda freezes the process as soon as the handler returns, so work left
 * for later only runs when the next request thaws it. Without a `waitUntil`,
 * Lurensic finishes delivery before it returns, for at most this long.
 */
const FREEZE_FLUSH_MS = 3000;

function freezesAfterResponse(): boolean {
  const env = processEnv();
  // A Lambda Web Function runs a server that keeps going between requests.
  return Boolean(env.AWS_LAMBDA_FUNCTION_NAME) && !env.AWS_LAMBDA_HTTP_ENDPOINT;
}

/** Lurensic settings from Cloudflare Workers bindings, which arrive with each request instead of in process.env. */
function bindingsEnv(platform: unknown): Env {
  const out: Env = {};
  if (!platform || typeof platform !== 'object') return out;
  for (const key of ENV_KEYS) {
    const v = (platform as Record<string, unknown>)[key];
    if (typeof v === 'string') out[key] = v;
    // Wrangler can bind a var as a JSON object, which suits LURENSIC_BAIT.
    else if (key === 'LURENSIC_BAIT' && v && typeof v === 'object') out[key] = JSON.stringify(v);
  }
  return out;
}

/**
 * The request without the fields Lurensic adds to forms and JSON responses,
 * so the app only ever receives its own fields. A request without them, or
 * with a body Lurensic did not read whole, is passed on as it came.
 */
export function withoutOwnFields(request: Request, info: HttpRequest, fields: string[], maxBody: number): Request {
  const body = info.body;
  if (!fields.length || !body || body.length >= maxBody || !fields.some((f) => body.includes(f))) return request;
  const type = (request.headers.get('content-type') ?? '').toLowerCase();
  let rebuilt: string | undefined;
  if (type.startsWith('application/x-www-form-urlencoded')) {
    const params = new URLSearchParams(body);
    if (!fields.some((f) => params.has(f))) return request;
    for (const f of fields) params.delete(f);
    rebuilt = params.toString();
  } else if (type.includes('json')) {
    const parsed: unknown = JSON.parse(body);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return request;
    const obj = parsed as Record<string, unknown>;
    if (!fields.some((f) => Object.prototype.hasOwnProperty.call(obj, f))) return request;
    for (const f of fields) delete obj[f];
    rebuilt = JSON.stringify(obj);
  }
  if (rebuilt === undefined) return request;
  const headers = new Headers(request.headers);
  headers.delete('content-length');
  return new Request(request, { body: rebuilt, headers });
}

async function readText(stream: ReadableStream<Uint8Array>, limit: number): Promise<string> {
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    while (size < limit) {
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(value);
      size += value.byteLength;
    }
  } finally {
    reader.cancel().catch(() => undefined);
  }
  return decoder.decode(concat(chunks, size)).slice(0, limit);
}

function concat(chunks: Uint8Array[], size: number): Uint8Array {
  const out = new Uint8Array(size);
  let at = 0;
  for (const c of chunks) {
    out.set(c, at);
    at += c.byteLength;
  }
  return out;
}

/**
 * Read a response body up to `limit` bytes. When it is longer, the bytes
 * already read are put back in front of the rest, so the body still streams
 * to the client unchanged.
 */
async function readUpTo(
  stream: ReadableStream<Uint8Array>,
  limit: number,
): Promise<{ complete: true; bytes: Uint8Array } | { complete: false; stream: ReadableStream<Uint8Array> }> {
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) return { complete: true, bytes: concat(chunks, size) };
    chunks.push(value);
    size += value.byteLength;
    if (size > limit) {
      return {
        complete: false,
        stream: new ReadableStream<Uint8Array>({
          start(controller) {
            for (const c of chunks) controller.enqueue(c);
          },
          async pull(controller) {
            const r = await reader.read();
            if (r.done) controller.close();
            else controller.enqueue(r.value);
          },
          cancel(reason) {
            return reader.cancel(reason);
          },
        }),
      };
    }
  }
}

/** Every response header, for the engine's profile of the app's own answers. */
function allHeaders(headers: Headers): Array<[string, string]> {
  const out: Array<[string, string]> = [];
  headers.forEach((value, name) => out.push([name, value]));
  return out;
}

function contentType(headers: Headers): Array<[string, string]> {
  const v = headers.get('content-type');
  return v === null ? [] : [['content-type', v]];
}

/** The response headers the shadow uses. Only the presence of `set-cookie` matters. */
function sampleHeaders(headers: Headers): Array<[string, string]> {
  const out: Array<[string, string]> = [];
  for (const name of ['content-type', 'cache-control', 'location', 'set-cookie']) {
    const v = headers.get(name);
    if (v !== null) out.push([name, v]);
  }
  return out;
}

/**
 * The shared request handling behind `lurensic(app)` and the Hono middleware.
 * Adapters for other web-standard frameworks can use it the same way.
 */
export class FetchGuard {
  private engine: Lurensic | undefined;

  constructor(private readonly options: FetchAdapterOptions = {}) {
    this.engine = options.instance;
    // AWS Lambda runs module loading with more CPU than requests get, and its
    // settings are all in process.env by then. Creating the engine now takes
    // that work off the first request, which at 128 MB saves about a second.
    if (!this.engine && freezesAfterResponse() && typeof options.store !== 'function') {
      try {
        this.lurensic();
      } catch {
        /* created on the first request instead */
      }
    }
  }

  /**
   * With `clientAddress`, `LURENSIC_PROXY` or the automatic Render setting,
   * the core resolves the client address from the peer and the headers. A
   * custom `clientIp` function takes precedence.
   */
  private get resolveInCore(): boolean {
    return !this.options.clientIp && (this.engine?.resolvesClientAddress ?? false);
  }

  /**
   * The engine. It is created on first use, so on Cloudflare Workers it can
   * read the settings that arrive with the first request.
   */
  lurensic(platform?: unknown): Lurensic {
    if (!this.engine) {
      // On Cloudflare Workers, bindings arrive with the request. `store` can
      // be a function that picks one, and a binding named LURENSIC_STORE is
      // used without any code.
      let store: unknown = this.options.store;
      try {
        if (typeof store === 'function') store = (store as (platform: unknown) => unknown)(platform);
        else if (store === undefined && platform && typeof platform === 'object') {
          const binding = (platform as Record<string, unknown>).LURENSIC_STORE;
          if (binding && typeof binding === 'object') store = binding;
        }
      } catch {
        store = undefined;
      }
      this.engine = new Lurensic({ ...this.options, store, env: this.options.env ?? { ...processEnv(), ...bindingsEnv(platform) } });
    }
    return this.engine;
  }

  /** The Lurensic context of a request this guard is handling. */
  context(request: Request): LurensicContext | undefined {
    return contexts.get(request);
  }

  async handle(request: Request, platform: unknown, next: Next, waitUntil?: WaitUntil): Promise<Response> {
    const keep = waitUntil ?? hostWaitUntil(platform);
    let k: Lurensic;
    let info: HttpRequest;
    let verdict: Verdict;
    try {
      k = this.lurensic(platform);
      if (!k.isEnabled) return next(request);
      info = await this.describe(request, platform, k.maxBodyBytes);
      // Without a client address every visitor would look like one machine,
      // and one tripwire would contain everybody. Lurensic steps aside instead.
      if (!info.ip && !info.peer) {
        this.noAddress();
        return next(request);
      }
      if (k.usesStore) await k.prepare(info);
      verdict = k.inspect(info);
    } catch {
      return next(request);
    }
    try {
      if (verdict.delayMs > 0) await new Promise((r) => setTimeout(r, verdict.delayMs));
      contexts.set(request, {
        session: verdict.session,
        source: verdict.source,
        state: verdict.state,
        score: verdict.score,
        rules: verdict.rules,
        contained: verdict.contained,
        seal: (value) => k.seal(value),
        verify: (sealed, name) => k.verify(info, sealed, name),
      });
    } catch {
      /* fail open */
    }

    const action = verdict.action;
    if (action.type === 'respond') {
      try {
        // An empty string body would make the runtime add a text/plain
        // content type that the app's own redirects do not have.
        // A length the runtime adds itself is spelled differently by some
        // servers (Content-Length on @hono/node-server), so it is set here
        // the way the app's own responses carry it.
        const headers = new Headers(action.headers);
        if (action.body !== '') headers.set('content-length', String(encoder.encode(action.body).byteLength));
        const res = new Response(action.body === '' ? null : action.body, { status: action.status, headers });
        k.response(info, action.status);
        await this.finish(k, keep);
        return res;
      } catch {
        /* fall through to the app */
      }
    }

    const started = performance.now();
    let forApp = request;
    try {
      forApp = withoutOwnFields(request, info, k.ownFields(), k.maxBodyBytes);
      if (forApp !== request) {
        const ctx = contexts.get(request);
        if (ctx) contexts.set(forApp, ctx);
      }
    } catch {
      forApp = request;
    }
    const res = await next(forApp);
    let out = res;
    try {
      const facts: ResponseFacts = {
        elapsedMs: performance.now() - started,
        headers: verdict.profile ? allHeaders(res.headers) : contentType(res.headers),
        all: verdict.profile,
      };
      out = await this.afterResponse(k, info, verdict, res, facts);
    } catch {
      out = res;
    }
    await this.finish(k, keep);
    return out;
  }

  /** Lurensic's view of the request. The app still receives the original, unread body. */
  private async describe(request: Request, platform: unknown, maxBody: number): Promise<HttpRequest> {
    const url = new URL(request.url);
    const headers: Array<[string, string]> = [];
    request.headers.forEach((value, name) => headers.push([name, value]));
    const peer = peerAddress(request, platform);
    let body: string | undefined;
    if (request.body && request.method !== 'GET' && request.method !== 'HEAD') {
      try {
        const clone = request.clone();
        if (clone.body) body = await readText(clone.body, maxBody);
      } catch {
        body = undefined;
      }
    }
    const contentType = request.headers.get('content-type') ?? undefined;
    const subject = subjectOf(this.options.subject, request, platform);
    return {
      ip: this.options.clientIp?.(request, platform) ?? peer,
      ...(this.resolveInCore && { peer }),
      ...(peer && { socket: peer }),
      ...(subject !== undefined && { subject }),
      method: request.method,
      host: request.headers.get('host') ?? url.host,
      path: url.pathname,
      query: url.search.slice(1),
      headers,
      ...(body !== undefined && { body }),
      ...(body !== undefined && contentType !== undefined && { contentType }),
    };
  }

  /** Decorate the app's response and give the shadow a copy when the core asks for one. */
  private async afterResponse(k: Lurensic, info: HttpRequest, verdict: Verdict, res: Response, facts: ResponseFacts): Promise<Response> {
    const status = res.status;
    const ct = (res.headers.get('content-type') ?? '').toLowerCase();
    const wanted = verdict.capture || (status === 401 && k.wants401Body);
    const redirect = status >= 300 && status < 400;
    const decorate = status === 200 && ((verdict.decorateJson && ct.includes('json')) || (verdict.decorateHtml && ct.includes('text/html')));
    const charsetOk = !/charset=/.test(ct) || /charset="?utf-8/.test(ct);
    const readable = Boolean(res.body) && !res.headers.get('content-encoding') && !ct.includes('event-stream') && charsetOk;

    if (!(wanted || decorate) || !readable) {
      k.response(info, status, wanted && redirect ? { headers: sampleHeaders(res.headers), body: '' } : undefined, facts);
      return res;
    }
    const read = await readUpTo(res.body!, MAX_DECORATE);
    if (!read.complete) {
      k.response(info, status, undefined, facts);
      return new Response(read.stream, { status, statusText: res.statusText, headers: res.headers });
    }
    const text = decoder.decode(read.bytes);
    let out = text;
    if (decorate) {
      try {
        out = verdict.decorateJson && ct.includes('json') ? k.decorateJson(verdict, text) : k.decorateHtml(verdict, text, info.path);
      } catch {
        out = text;
      }
    }
    // The shadow keeps the app's own body, never Lurensic's bait.
    const sample = wanted && (text.length <= MAX_CAPTURE || redirect) ? { headers: sampleHeaders(res.headers), body: text.length <= MAX_CAPTURE ? text : '' } : undefined;
    k.response(info, status, sample, facts);
    const headers = new Headers(res.headers);
    const body = out === text ? read.bytes : encoder.encode(out);
    headers.set('content-length', String(body.byteLength));
    return new Response(body, { status, statusText: res.statusText, headers });
  }

  private warnedNoAddress = false;

  private noAddress(): void {
    if (this.warnedNoAddress) return;
    this.warnedNoAddress = true;
    try {
      (this.options.logger ?? console).warn(
        '[lurensic] The client address is unknown on this runtime, so Lurensic lets requests through untouched. ' +
          'Pass clientIp, for example clientIp: (request) => request.headers.get("x-forwarded-for")?.split(",")[0].trim() on Vercel. ' +
          'See docs/guides/choose-your-setup.md.',
      );
    } catch {
      /* never throw from logging */
    }
  }

  /**
   * Events, enforcers and store writes run after the response. Where the host
   * offers `waitUntil` they finish in the background. On AWS Lambda, which
   * freezes the process once the handler returns, they finish first, for at
   * most FREEZE_FLUSH_MS. Elsewhere the process keeps running, so nothing waits.
   */
  /** A delivery on AWS Lambda hit FREEZE_FLUSH_MS and has not finished yet. */
  private stalled = false;

  private async finish(k: Lurensic, keep: WaitUntil | undefined): Promise<void> {
    try {
      if (keep) {
        keep(k.flush());
        return;
      }
      if (!freezesAfterResponse()) return;
      // A delivery that hit the limit is still running. Waiting for it again
      // would hold every later response on this copy, events or not.
      if (this.stalled) return;
      // The timer keeps the process alive on purpose. A delivery that hangs
      // without open sockets leaves nothing else running, and Node would exit
      // before the limit. It is cleared as soon as the race settles.
      let timer: ReturnType<typeof setTimeout> | undefined;
      const flushed = k.flush();
      const done = await Promise.race([flushed.then(() => true), new Promise<false>((r) => (timer = setTimeout(() => r(false), FREEZE_FLUSH_MS)))]);
      clearTimeout(timer);
      if (!done) {
        const clear = (): void => {
          this.stalled = false;
        };
        this.stalled = true;
        flushed.then(clear, clear);
      }
    } catch {
      /* fail open */
    }
  }
}

type FetchHandler = (request: Request, ...rest: never[]) => Response | Promise<Response>;

/** A `fetch` handler wrapped by Lurensic. `lurensic` gives access to the engine. */
export interface GuardedApp {
  fetch(request: Request, ...rest: unknown[]): Promise<Response>;
  readonly lurensic: Lurensic;
}

/**
 * Wrap any app with a `fetch(request)` handler, such as a Hono app, or the
 * handler function itself. On Cloudflare Workers, Deno and Bun the result can
 * be the module's default export.
 */
export function lurensic(app: FetchHandler | { fetch: FetchHandler }, options: FetchAdapterOptions = {}): GuardedApp {
  const guard = new FetchGuard(options);
  const handler = (typeof app === 'function' ? app : app.fetch.bind(app)) as (request: Request, ...rest: unknown[]) => Response | Promise<Response>;
  const wrapped = {
    fetch(request: Request, ...rest: unknown[]): Promise<Response> {
      const ctx = rest[1] as { waitUntil?: WaitUntil } | undefined;
      const waitUntil = typeof ctx?.waitUntil === 'function' ? ctx.waitUntil.bind(ctx) : undefined;
      return guard.handle(request, rest[0], async (req) => handler(req, ...rest), waitUntil);
    },
  };
  // Not enumerable, so platforms that look at the default export's handlers
  // only see `fetch`. Reading it creates the engine from process.env if no
  // request has created it yet.
  Object.defineProperty(wrapped, 'lurensic', { get: () => guard.lurensic(), enumerable: false });
  return wrapped as GuardedApp;
}
