/**
 * Lurensic for Express.
 *
 *   app.use(express.json());
 *   app.use(express.urlencoded({ extended: false }));
 *   app.use(lurensic());          // reads LURENSIC_SECRET, starts in observe mode
 *
 * Mount it after the body parsers, so bodies are inspected, and before your
 * routes. Every code path fails open. If anything inside Lurensic goes wrong,
 * the request continues to your app untouched.
 */
import type { ErrorRequestHandler, Request, RequestHandler, Response } from 'express';
import { hostWaitUntil, Lurensic, subjectOf, type BodyKind, type HttpRequest, type LurensicOptions, type Verdict } from '@agenticslabs/lurensic';

export * from '@agenticslabs/lurensic';

export interface LurensicRequestContext {
  /** Opaque session id (keyed hash of IP and user agent). */
  readonly session: string;
  /** Keyed hash of the client address. All sessions from one machine share it. */
  readonly source: string;
  readonly state: Verdict['state'];
  readonly score: number;
  /** Every rule this request matched, including repeats that produce no new event. */
  readonly rules: readonly string[];
  /** The client's machine is contained. In protect mode Lurensic answered and the app never sees the request. */
  readonly contained: boolean;
  /** Seal a value you hand to the client (ID, price, role). */
  seal(value: string | number): string;
  /**
   * Unseal a value the client sent back. Returns `null` if it was tampered
   * with; Lurensic records the tampering and flags the session.
   */
  verify(sealed: string, name?: string): string | null;
}

declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    interface Request {
      lurensic?: LurensicRequestContext;
    }
  }
}

export interface LurensicExpressOptions extends LurensicOptions {
  /** Reuse an existing engine instead of creating one. */
  instance?: Lurensic;
  /**
   * How to find the real client IP yourself. Prefer `clientAddress`, which
   * lets Lurensic do it safely and the same way in every language. Without
   * either, Express's `req.ip` is used (configure `app.set('trust proxy', ...)`).
   * Getting this right matters because sessions and containment are keyed on it.
   */
  clientIp?: (req: Request) => string | undefined;
  /**
   * Return your app's id for whoever sent the request, such as `req.user?.id`,
   * so each event says whom to act on. Never return a cookie, token or session
   * secret, because events are logged. Mount Lurensic after your auth
   * middleware for `req.user` to be set when the request is inspected. The
   * function runs again when the response finishes, so events raised then
   * also see ids your routes set. Return undefined for anonymous visitors.
   * An error is ignored.
   */
  subject?: (req: Request) => string | number | null | undefined;
}

function toHttpRequest(
  req: Request,
  maxBody: number,
  clientIp?: (req: Request) => string | undefined,
  resolveInCore = false,
  subjectFn?: (req: Request) => unknown,
): HttpRequest {
  const url = req.originalUrl ?? req.url ?? '/';
  const q = url.indexOf('?');
  const headers: Array<[string, string]> = [];
  for (const [k, v] of Object.entries(req.headers)) {
    if (v === undefined) continue;
    headers.push([k, Array.isArray(v) ? v.join(', ') : String(v)]);
  }
  let body: string | undefined;
  let contentType: string | undefined;
  const b: unknown = req.body;
  if (typeof b === 'string') {
    body = b.slice(0, maxBody);
  } else if (Buffer.isBuffer(b)) {
    body = b.subarray(0, maxBody).toString('utf8');
  } else if (b && typeof b === 'object' && Object.keys(b).length > 0) {
    body = JSON.stringify(b).slice(0, maxBody);
    contentType = 'application/json';
  }
  const subject = subjectOf(subjectFn, req);
  return {
    ip: clientIp?.(req) ?? req.ip ?? req.socket?.remoteAddress ?? '',
    ...(resolveInCore && { peer: req.socket?.remoteAddress ?? '' }),
    ...(req.socket?.remoteAddress && { socket: req.socket.remoteAddress }),
    ...(subject !== undefined && { subject }),
    method: req.method,
    host: req.get('host') ?? '',
    path: q === -1 ? url : url.slice(0, q),
    query: q === -1 ? '' : url.slice(q + 1),
    headers,
    ...(body !== undefined && { body }),
    ...(contentType !== undefined && { contentType }),
  };
}

/**
 * What to mount for each kind of body. JSON and forms are what the usual
 * setup parses. Plain text and XML matter only to an app that reads them. A
 * route that reads its own raw body, such as a webhook, is expected to show
 * up here and needs nothing moved.
 */
const RAW_ROUTE = 'If no route reads them, or only one that reads or forwards its own raw body, such as a webhook or a proxy, nothing needs to change.';
const ADVICE: Record<BodyKind, string> = {
  json: `If the app's routes read JSON, mount express.json() before Lurensic, and give a webhook that checks a signature its raw body with express.json({ verify: (req, _res, buf) => { req.rawBody = buf } }). ${RAW_ROUTE}`,
  form: `If the app's routes read forms, mount express.urlencoded({ extended: false }) before Lurensic. ${RAW_ROUTE}`,
  text: `If the app's routes read plain text, mount express.text() before Lurensic. ${RAW_ROUTE}`,
  xml: `If the app's routes read XML, mount express.text({ type: ['application/xml', 'text/xml'] }) before Lurensic. ${RAW_ROUTE}`,
};

/**
 * The kind of a body, from its content type. Only the exact types the advised
 * parser reads by default count, so following the advice always helps.
 * Uploads and binary bodies are none.
 */
function bodyKind(contentType: string | undefined): BodyKind | null {
  const media = String(contentType ?? '').split(';')[0]!.trim().toLowerCase();
  if (media === 'application/json') return 'json';
  if (media === 'application/x-www-form-urlencoded') return 'form';
  if (media === 'text/plain') return 'text';
  if (media === 'application/xml' || media === 'text/xml') return 'xml';
  return null;
}

/**
 * A body that no parser read before Lurensic ran. The stream is only looked
 * at, never read, so a parser mounted later still gets the whole body.
 */
function unreadBody(req: Request, info: HttpRequest): BodyKind | null {
  if (info.body !== undefined || req.readableEnded) return null;
  const length = Number(req.headers['content-length'] ?? 0);
  if (!(length > 0) && req.headers['transfer-encoding'] === undefined) return null;
  return bodyKind(req.headers['content-type']);
}

function looksLikeHtml(s: string): boolean {
  const head = s.slice(0, 512).trimStart().toLowerCase();
  return head.startsWith('<!doctype html') || head.startsWith('<html');
}

/** The app's own response body, before any decoration. */
interface Captured {
  body?: string;
}

const MAX_CAPTURE = 64 * 1024;

function wrapSend(res: Response, k: Lurensic, verdict: Verdict, path: string, captured: Captured): void {
  const original = res.send;
  res.send = function patchedSend(this: Response, body?: unknown) {
    let out = body;
    try {
      if (typeof body === 'string') {
        // Keep the app's original body for the shadow (`capture`) and for
        // learning the app's 401 format. Lurensic's own bait is never stored.
        const wanted = verdict.capture || (this.statusCode === 401 && k.wants401Body);
        if (wanted && body.length <= MAX_CAPTURE) captured.body = body;
      }
      if (typeof body === 'string' && this.statusCode === 200) {
        const ct = String(this.get('Content-Type') ?? '').toLowerCase();
        if (verdict.decorateJson && ct.includes('json')) {
          out = k.decorateJson(verdict, body);
        } else if (verdict.decorateHtml && (ct.includes('text/html') || (!ct && looksLikeHtml(body)))) {
          out = k.decorateHtml(verdict, body, path);
        }
      }
    } catch {
      out = body;
    }
    return original.call(this, out);
  } as Response['send'];
}

/** The response headers the core uses. Only the presence of `set-cookie` matters. */
function responseHeaders(res: Response): Array<[string, string]> {
  const out: Array<[string, string]> = [];
  for (const name of ['content-type', 'cache-control', 'location', 'set-cookie']) {
    const v = res.getHeader(name);
    if (v !== undefined) out.push([name, Array.isArray(v) ? v.join(', ') : String(v)]);
  }
  return out;
}

/**
 * Every response header, spelled and ordered as they go on the wire, for the
 * engine's profile of the app's own answers.
 */
function allHeaders(res: Response): Array<[string, string]> {
  const out: Array<[string, string]> = [];
  // `getRawHeaderNames` (Node 15 and later) keeps the spelling the app used.
  const withRaw = res as Response & { getRawHeaderNames?: () => string[] };
  const raw = typeof withRaw.getRawHeaderNames === 'function' ? withRaw.getRawHeaderNames() : Object.keys(res.getHeaders());
  for (const name of raw) {
    const v = res.getHeader(name);
    if (v !== undefined) out.push([name, Array.isArray(v) ? v.join(', ') : String(v)]);
  }
  return out;
}

/** Names Express and common middleware spell other than word by word. */
const SPELLING: Record<string, string> = { etag: 'ETag', 'x-xss-protection': 'X-XSS-Protection', 'www-authenticate': 'WWW-Authenticate' };

/** The headers Lurensic writes itself, which Express spells word by word. */
const OWN_HEADERS = new Set(['content-type', 'content-length', 'cache-control', 'location', 'etag']);

/**
 * How Express writes a header Lurensic made itself, such as `Content-Type`.
 * A name the engine copied from the app keeps the app's spelling, lowercase
 * included.
 */
function expressSpelling(name: string): string {
  if (name !== name.toLowerCase() || !OWN_HEADERS.has(name)) return name;
  return SPELLING[name] ?? name.replace(/(^|-)([a-z])/g, (_m, dash: string, c: string) => dash + c.toUpperCase());
}

function contentType(res: Response): Array<[string, string]> {
  const v = res.getHeader('content-type');
  return v === undefined ? [] : [['content-type', String(v)]];
}

export type LurensicMiddleware =[RequestHandler, ErrorRequestHandler] & { lurensic: Lurensic };

/** Body parser failures carry a `type` such as `entity.parse.failed` or `charset.unsupported`. */
function bodyError(err: unknown): { type: string; body: string } | null {
  if (!err || typeof err !== 'object') return null;
  const e = err as { type?: unknown; body?: unknown; status?: unknown };
  const type = typeof e.type === 'string' ? e.type : '';
  if (!/^(entity.|encoding.|charset.|request.)/.test(type)) return null;
  return { type, body: typeof e.body === 'string' ? e.body : '' };
}

/**
 * Returns the middleware and an error handler as a pair, which `app.use`
 * accepts as one argument. The error handler covers requests that a body
 * parser rejected before the middleware ran, so malformed bodies are still
 * inspected. Attackers send them on purpose.
 */
/** Removes the fields Lurensic adds to forms and JSON responses, so the app only ever receives its own fields. */
function withoutOwnFields(req: Request, fields: string[]): void {
  try {
    const body: unknown = req.body;
    if (!fields.length || !body || typeof body !== 'object' || Array.isArray(body)) return;
    for (const f of fields) {
      if (Object.prototype.hasOwnProperty.call(body, f)) delete (body as Record<string, unknown>)[f];
    }
  } catch {
    /* fail open */
  }
}

export function lurensic(options: LurensicExpressOptions = {}): LurensicMiddleware {
  // Express routes match any case and an optional trailing slash by default.
  const k = options.instance ?? new Lurensic({ router: 'lenient', ...options });
  // With `clientAddress`, `LURENSIC_PROXY` or the automatic Render setting,
  // the core resolves the client address from the raw peer and the headers.
  // A custom `clientIp` function takes precedence.
  const resolveInCore = !options.clientIp && k.resolvesClientAddress;

  /** Attach the verdict to the request and apply its action. Returns true if Lurensic answered. */
  const apply = (req: Request, res: Response, info: HttpRequest, verdict: Verdict, decorate: boolean): boolean => {
    req.lurensic = {
      session: verdict.session,
      source: verdict.source,
      state: verdict.state,
      rules: verdict.rules,
      contained: verdict.contained,
      score: verdict.score,
      seal: (value) => k.seal(value),
      verify: (sealed, name) => k.verify(info, sealed, name),
    };
    const captured: Captured = {};
    const started = performance.now();
    // Lurensic's own answers must never teach the engine how the app answers.
    let answered = false;
    res.once('finish', () => {
      try {
        const status = res.statusCode;
        const wanted = verdict.capture || (status === 401 && k.wants401Body);
        // Redirects are often sent with `res.end`, so they have no captured
        // body. Their headers are all the shadow needs.
        const usable = captured.body !== undefined || (status >= 300 && status < 400);
        // Routes and later middleware may have identified the sender by now.
        const subject = subjectOf(options.subject, req) ?? info.subject;
        const facts = answered ? undefined : { elapsedMs: performance.now() - started, headers: verdict.profile ? allHeaders(res) : contentType(res), all: verdict.profile };
        k.response({ ...info, ...(subject !== undefined && { subject }) }, status, wanted && usable ? { headers: responseHeaders(res), body: captured.body ?? '' } : undefined, facts);
      } catch {
        /* fail open */
      }
    });
    try {
      // Vercel can freeze the function once the response ends. Its waitUntil
      // keeps it running until the events of this request are delivered.
      const keep = hostWaitUntil(undefined);
      if (keep) keep(new Promise<void>((resolve) => res.once('close', () => resolve())).then(() => k.flush()));
    } catch {
      /* fail open */
    }
    const action = verdict.action;
    if (action.type === 'respond') {
      answered = true;
      try {
        const location = action.headers.find(([name]) => name.toLowerCase() === 'location')?.[1];
        if (location !== undefined && action.status >= 300 && action.status < 400 && action.body === '') {
          // Express writes its own redirect body and content type, so the
          // redirect looks like every other one this app sends.
          for (const [name, value] of action.headers) if (name.toLowerCase() !== 'location') res.setHeader(expressSpelling(name), value);
          res.redirect(action.status, location);
          return true;
        }
        res.status(action.status);
        for (const [name, value] of action.headers) res.setHeader(expressSpelling(name), value);
        // Bytes, because Express adds a charset to the type of a string body,
        // which no static server does for a file.
        res.send(Buffer.from(action.body));
        return true;
      } catch {
        if (res.headersSent) return true;
      }
    }
    if (decorate && (verdict.decorateHtml || verdict.decorateJson || verdict.capture || k.wants401Body)) {
      try {
        wrapSend(res, k, verdict, info.path, captured);
      } catch {
        /* fail open */
      }
    }
    return false;
  };

  const middleware: RequestHandler = (req, res, next) => {
    let info: HttpRequest;
    try {
      info = toHttpRequest(req, k.maxBodyBytes, options.clientIp, resolveInCore, options.subject);
    } catch {
      next();
      return;
    }
    try {
      const kind = unreadBody(req, info);
      if (kind) k.bodyUnread(kind, ADVICE[kind], info);
    } catch {
      /* fail open */
    }
    const run = (): void => {
      let verdict: Verdict;
      try {
        verdict = k.inspect(info);
      } catch {
        next();
        return;
      }
      const proceed = (): void => {
        if (apply(req, res, info, verdict, true)) return;
        withoutOwnFields(req, k.ownFields());
        next();
      };
      if (verdict.delayMs > 0) setTimeout(proceed, verdict.delayMs);
      else proceed();
    };
    // With a shared store, a machine contained by another instance is loaded
    // first. `prepare` never rejects and gives up quickly.
    if (k.usesStore) k.prepare(info).then(run, run);
    else run();
  };

  const errors: ErrorRequestHandler = (err, req, res, next) => {
    const parsed = bodyError(err);
    if (req.lurensic || !parsed || res.headersSent) {
      next(err);
      return;
    }
    let info: HttpRequest;
    let verdict: Verdict;
    try {
      info = {
        ...toHttpRequest(req, k.maxBodyBytes, options.clientIp, resolveInCore, options.subject),
        body: parsed.body.slice(0, k.maxBodyBytes),
        contentType: 'text/plain',
        bodyError: parsed.type,
      };
      verdict = k.inspect(info);
    } catch {
      next(err);
      return;
    }
    const proceed = (): void => {
      if (!apply(req, res, info, verdict, false)) next(err);
    };
    if (verdict.delayMs > 0) setTimeout(proceed, verdict.delayMs);
    else proceed();
  };

  return Object.assign([middleware, errors] as [RequestHandler, ErrorRequestHandler], { lurensic: k });
}

export default lurensic;
