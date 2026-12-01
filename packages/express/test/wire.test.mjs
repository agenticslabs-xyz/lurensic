// What leaves the server, compared with what the app itself sends. The
// engine's own tests only see the answer the engine builds. These tests check
// the bytes and headers an attacker receives over HTTP, for each assumption in
// the threat model in docs/DESIGN.md.
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import http from 'node:http';
import { test } from 'node:test';
import express from 'express';
import { lurensic } from '../dist/index.js';

const SECRET = 'express-wire-secret-0123456789abcdef-0123456';
const quiet = { warn() {}, info() {} };
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const VOLATILE = new Set(['date', 'keep-alive', 'connection', 'content-length', 'etag']);

/** An app with the headers a typical Express API sets on every response, and routes that take database time. */
function buildApp(mw) {
  const app = express();
  app.use(express.json());
  app.use(mw);
  // Set after Lurensic, like most apps that add helmet or CORS later.
  app.use((_req, res, next) => {
    res.set('Strict-Transport-Security', 'max-age=15552000; includeSubDomains');
    res.set('X-Content-Type-Options', 'nosniff');
    res.set('Access-Control-Allow-Origin', '*');
    res.set('X-Request-Id', randomUUID());
    next();
  });
  app.get('/api/orders', async (_req, res) => {
    await wait(40);
    res.json({ orders: [{ id: 1 }] });
  });
  app.get('/api/account', async (_req, res) => {
    await wait(25);
    res.status(401).json({ error: 'unauthorized' });
  });
  app.get('/old-docs', (_req, res) => res.redirect('/docs'));
  app.get('/robots.txt', (_req, res) => res.type('text/plain').send('User-agent: *\nDisallow:\n'));
  app.get('/', (_req, res) => res.type('html').send('<!doctype html><html><head><title>Shop</title></head><body><h1>Shop</h1></body></html>'));
  return app;
}

async function listen(app) {
  const server = await new Promise((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  return { base: `http://127.0.0.1:${server.address().port}`, close: () => new Promise((r) => server.close(r)) };
}

async function get(base, path, ip, headers = {}) {
  const started = performance.now();
  const res = await fetch(base + path, { redirect: 'manual', headers: { 'x-forwarded-for': ip, 'user-agent': 'curl/8.9', ...headers } });
  const body = await res.text();
  return { status: res.status, headers: Object.fromEntries(res.headers), body, ms: performance.now() - started };
}

const names = (h) => Object.keys(h).filter((k) => !VOLATILE.has(k)).sort();

async function setUp() {
  const mw = lurensic({ secret: SECRET, mode: 'protect', logger: quiet, destinations: [], decoys: { spec: true } });
  const app = buildApp(mw);
  app.set('trust proxy', true);
  const s = await listen(app);
  const manifest = mw.lurensic.manifest();
  // Teach the engine with ordinary visitors, from addresses the attacker never uses.
  for (let n = 0; n < 9; n++) {
    await get(s.base, '/api/orders', `198.51.100.${n + 1}`, { 'user-agent': 'Mozilla/5.0' });
    await get(s.base, '/api/account', `198.51.100.${n + 1}`, { 'user-agent': 'Mozilla/5.0' });
  }
  return { s, manifest };
}

test('a decoy API answer carries the same headers as the app and takes as long as its refusals', async () => {
  const { s, manifest } = await setUp();
  try {
    const real = await get(s.base, '/api/account', '198.51.100.50', { 'user-agent': 'Mozilla/5.0' });
    const decoy = await get(s.base, manifest.decoys.routes[0], '203.0.113.9');
    assert.equal(decoy.status, 401);
    assert.deepEqual(names(decoy.headers), names(real.headers), 'header names differ');
    assert.equal(decoy.headers['content-type'], real.headers['content-type']);
    assert.notEqual(decoy.headers['x-request-id'], real.headers['x-request-id']);
    assert.match(decoy.headers['x-request-id'], /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    assert.ok(decoy.ms >= 20, `the decoy answered in ${decoy.ms.toFixed(1)} ms, the app takes 25`);
  } finally {
    await s.close();
  }
});

/** Header names exactly as they come over the wire, which fetch lowercases. */
function rawNames(base, path, ip) {
  return new Promise((resolve, reject) => {
    http
      .get(base + path, { headers: { 'x-forwarded-for': ip, 'user-agent': 'curl/8.9' } }, (res) => {
        res.resume();
        resolve(res.rawHeaders.filter((_, i) => i % 2 === 0).filter((k) => !VOLATILE.has(k.toLowerCase())));
      })
      .on('error', reject);
  });
}

test('every answer Lurensic writes spells and orders its headers as the app does', async () => {
  const { s, manifest } = await setUp();
  try {
    const own401 = await rawNames(s.base, '/api/account', '198.51.100.70');
    const decoy401 = await rawNames(s.base, manifest.decoys.routes[0], '203.0.113.20');
    assert.deepEqual(decoy401, own401);
    const ownFile = await rawNames(s.base, '/robots.txt', '198.51.100.71');
    const bait = await rawNames(s.base, '/.git/HEAD', '203.0.113.21');
    assert.deepEqual(bait, ownFile);
  } finally {
    await s.close();
  }
});

test('two addresses get the same page, fake files and description, keys included', async () => {
  const { s, manifest } = await setUp();
  try {
    for (const path of ['/', '/.env', '/.git/config', '/.aws/credentials', manifest.decoys.spec_path]) {
      const a = await get(s.base, path, '203.0.113.30');
      const b = await get(s.base, path, '198.51.100.31');
      assert.equal(a.status, 200, path);
      assert.equal(a.body, b.body, path);
    }
  } finally {
    await s.close();
  }
});

test('the decoy description redirects the way the app redirects', async () => {
  const { s, manifest } = await setUp();
  try {
    const own = await get(s.base, '/old-docs', '198.51.100.60', { accept: '*/*' });
    const decoy = await get(s.base, manifest.decoys.spec_aliases[0], '203.0.113.10', { accept: '*/*' });
    assert.equal(decoy.status, own.status);
    assert.equal(decoy.headers.location, manifest.decoys.spec_path);
    assert.equal(decoy.body, own.body.replace('/docs', manifest.decoys.spec_path));
    assert.equal(decoy.headers['content-type'], own.headers['content-type']);
    assert.deepEqual(names(decoy.headers), names(own.headers), 'header names differ');
  } finally {
    await s.close();
  }
});

test('a bait file answers every GET alike, whatever the request says about where it came from', async () => {
  const { s } = await setUp();
  try {
    // A static server sends the same file whatever the Referer or Fetch
    // Metadata say, and so does the bait. Only the record of who fetched it
    // skips requests another site made a browser send.
    const plain = await get(s.base, '/.env', '198.51.100.82', { 'sec-fetch-site': 'none', 'sec-fetch-dest': 'document' });
    const robots = await get(s.base, '/robots.txt', '198.51.100.82');
    for (const headers of [
      { 'sec-fetch-site': 'cross-site', 'sec-fetch-dest': 'image', 'sec-fetch-mode': 'no-cors' },
      { 'sec-fetch-site': 'cross-site', 'sec-fetch-dest': 'document', 'sec-fetch-mode': 'navigate' },
      { referer: 'https://evil.example/page' },
    ]) {
      const r = await get(s.base, '/.env', '198.51.100.81', headers);
      assert.equal(r.status, plain.status, JSON.stringify(headers));
      assert.equal(r.body, plain.body);
      assert.deepEqual(names(r.headers), names(plain.headers));
      const own = await get(s.base, '/robots.txt', '198.51.100.81', headers);
      assert.equal(own.status, robots.status);
    }
  } finally {
    await s.close();
  }
});

test('bait files exist only at their exact spelling, and the fake clone agrees with itself', async () => {
  const { s } = await setUp();
  try {
    for (const path of ['/.ENV', '/.env/', '/.git/head', '/.Git/config']) {
      const r = await get(s.base, path, '203.0.113.11');
      assert.equal(r.status, 404, `${path} is answered`);
    }
    const config = await get(s.base, '/.git/config', '203.0.113.12');
    const branch = /\[branch "([^"]+)"\]/.exec(config.body)[1];
    const head = await get(s.base, '/.git/HEAD', '203.0.113.12');
    assert.equal(head.body, `ref: refs/heads/${branch}\n`);
    const ref = await get(s.base, `/.git/refs/heads/${branch}`, '203.0.113.12');
    assert.match(ref.body, /^[0-9a-f]{40}\n$/);
    const object = await get(s.base, `/.git/objects/${ref.body.slice(0, 2)}/${ref.body.slice(2, 40)}`, '203.0.113.12');
    assert.equal(object.status, 404);
    // Nothing that invites a 304 or 206 follow-up the engine could not
    // answer correctly, and the same site-wide headers as the app's own files.
    for (const k of ['last-modified', 'accept-ranges']) assert.equal(config.headers[k], undefined, k);
    const robots = await get(s.base, '/robots.txt', '198.51.100.61');
    assert.deepEqual(names(config.headers), names(robots.headers), 'header names differ');
  } finally {
    await s.close();
  }
});
