// The promise under test. Real visitors are never contained and never see a
// changed answer from the app, whatever an attacker does to lure them, while
// every decoy is on and containment is on. Each persona is a kind of visitor
// that reaches real sites.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createApp } from '../app.js';

const SECRET = 'demo-real-visitors-secret-0123456789abcdef-01';
const SAFARI = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15';
const STATE_NAMES = ['_state', '__state', 'form_state', '_form_state', '_ctx', '__ctx', '_view_state'];

// What browsers send. A navigation from the address bar or a link in another
// app, a page's own fetch, a link on another site and an image on another site.
const NAVIGATE = { 'sec-fetch-site': 'none', 'sec-fetch-mode': 'navigate', 'sec-fetch-dest': 'document', 'sec-fetch-user': '?1' };
const SAME_ORIGIN_FETCH = { 'sec-fetch-site': 'same-origin', 'sec-fetch-mode': 'cors', 'sec-fetch-dest': 'empty' };
const SAME_ORIGIN_FORM = { 'sec-fetch-site': 'same-origin', 'sec-fetch-mode': 'navigate', 'sec-fetch-dest': 'document' };
const CROSS_SITE_LINK = { 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'navigate', 'sec-fetch-dest': 'document', referer: 'https://evil.example/' };
const CROSS_SITE_IMAGE = { 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'no-cors', 'sec-fetch-dest': 'image', referer: 'https://evil.example/' };

async function start() {
  const app = createApp(
    {
      secret: SECRET,
      containment: true,
      env: { LURENSIC_DECOYS: 'spec,dump' },
      destinations: [],
      logger: { warn() {} },
    },
    {},
  );
  const server = await new Promise((r) => {
    const s = app.listen(0, '127.0.0.1', () => r(s));
  });
  const base = `http://127.0.0.1:${server.address().port}`;
  const client = (ip, ua, defaults = {}) => async (path, init = {}) => {
    const res = await fetch(base + path, {
      ...init,
      redirect: 'manual',
      headers: { 'user-agent': ua, 'x-forwarded-for': ip, ...defaults, ...(init.headers ?? {}) },
    });
    return { status: res.status, text: await res.text() };
  };
  const contained = (ip) => JSON.stringify(app.lurensic.contained()).includes(ip);
  const stop = async () => {
    await app.lurensic.close();
    await new Promise((r) => server.close(r));
  };
  return { app, client, contained, stop };
}

/** What an attacker learns first: the planted key, a decoy route and the hidden field. */
async function bait(app, client) {
  const tool = client('203.0.113.250', 'curl/8.9');
  const env = (await tool('/.env')).text;
  const key = /^\w*API_KEY=(\w+)$/m.exec(env)?.[1];
  const d = app.lurensic.manifest().decoys;
  return { key, route: d.routes[0], field: d.json_field, value: d.json_value, dump: d.dump_path };
}

test('a shopper browses, signs in, submits forms and saves a profile without ever being contained', async () => {
  const { client, contained, stop } = await start();
  try {
    const ip = '198.51.100.10';
    const nav = client(ip, SAFARI, NAVIGATE);
    for (const path of ['/', '/products', '/products/1', '/search?q=jacket', '/login']) assert.notEqual((await nav(path)).status, 403);
    const login = (await nav('/login')).text;
    const hidden = /<input type="hidden" name="([^"]+)" value="([^"]+)">/.exec(login);
    const form = client(ip, SAFARI, { ...SAME_ORIGIN_FORM, 'content-type': 'application/x-www-form-urlencoded' });
    const body = `${hidden ? `${hidden[1]}=${hidden[2]}&` : ''}email=sam.taylor%40northwind-outfitters.com&password=Ridgeline%212024`;
    const signedIn = await form('/login', { method: 'POST', body });
    assert.ok([302, 303].includes(signedIn.status), `login answered ${signedIn.status}`);
    const api = client(ip, SAFARI, { ...SAME_ORIGIN_FETCH, 'content-type': 'application/json' });
    const me = await api('/api/me');
    const profile = me.status === 200 ? JSON.parse(me.text) : {};
    await api('/api/me', { method: 'PATCH', body: JSON.stringify({ ...profile, name: 'Sam T' }) });
    assert.equal(contained(ip), false);
  } finally {
    await stop();
  }
});

test('people who click crafted links, in email or on another site, are never contained', async () => {
  const { app, client, contained, stop } = await start();
  try {
    const { key, route, dump } = await bait(app, client);
    const links = [
      '/.env',
      dump,
      route,
      `/?${STATE_NAMES.map((n) => `${n}=1`).join('&')}`,
      `/search?q=${key}`,
      `/products?${app.lurensic.manifest().decoys.debug_param}=1`,
    ];
    let n = 20;
    for (const link of links) {
      for (const headers of [NAVIGATE, CROSS_SITE_LINK, CROSS_SITE_IMAGE]) {
        const ip = `198.51.100.${n++}`;
        await client(ip, SAFARI, headers)(link);
        assert.equal(contained(ip), false, `${link} with ${headers['sec-fetch-dest']} from ${headers['sec-fetch-site']}`);
      }
    }
  } finally {
    await stop();
  }
});

test('a form another site makes a visitor\'s browser post, with an edited state, contains nobody', async () => {
  const { app, client, contained, stop } = await start();
  try {
    const { field } = await bait(app, client);
    const edited = Buffer.from(JSON.stringify({ role: 'admin', user_role: 'admin', access: 'admin', mfa_required: false, plan: 'enterprise' })).toString('base64url');
    const ip = '198.51.100.60';
    const post = client(ip, SAFARI, { ...CROSS_SITE_LINK, origin: 'https://evil.example', 'content-type': 'application/x-www-form-urlencoded' });
    await post('/login', { method: 'POST', body: `${field}=${edited}&email=a%40b.c&password=x` });
    assert.equal(contained(ip), false);
  } finally {
    await stop();
  }
});

test('link previews, crawlers and uptime monitors fetching any link are never contained', async () => {
  const { app, client, contained, stop } = await start();
  try {
    const { key, route } = await bait(app, client);
    const agents = [
      'Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)',
      'Mozilla/5.0 (compatible; Discordbot/2.0; +https://discordapp.com)',
      'Twitterbot/1.0',
      'facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)',
      'Mozilla/5.0 (Windows NT 6.1; WOW64) SkypeUriPreview Preview/0.5',
      'LinkedInBot/1.0 (compatible; Mozilla/5.0; Apache-HttpClient +http://www.linkedin.com)',
      'TelegramBot (like TwitterBot)',
      'WhatsApp/2.23.20.0',
      'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)',
      'Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)',
    ];
    let n = 70;
    for (const ua of agents) {
      const ip = `198.51.100.${n++}`;
      const bot = client(ip, ua);
      for (const link of ['/', route, `/?${STATE_NAMES.map((s) => `${s}=1`).join('&')}`, `/search?q=${key}`]) await bot(link);
      assert.equal(contained(ip), false, ua);
    }
    const monitor = '198.51.100.90';
    for (let i = 0; i < 5; i++) {
      await client(monitor, 'Mozilla/5.0+(compatible; UptimeRobot/2.0; http://www.uptimerobot.com/)')('/');
      await client(monitor, 'Pingdom.com_bot_version_1.4_(http://www.pingdom.com/)')('/healthz');
    }
    assert.equal(contained(monitor), false);
  } finally {
    await stop();
  }
});

test('a frontend on another origin sending the decoy field back with its own token contains nobody', async () => {
  const { app, client, contained, stop } = await start();
  try {
    const { field, value } = await bait(app, client);
    const ip = '198.51.100.95';
    const spa = client(ip, SAFARI, {
      'sec-fetch-site': 'same-site',
      'sec-fetch-mode': 'cors',
      'sec-fetch-dest': 'empty',
      origin: 'https://app.northwind-outfitters.com',
      authorization: 'Bearer real-session-token-from-the-app',
      'content-type': 'application/json',
    });
    await spa('/api/me', { method: 'PATCH', body: JSON.stringify({ [field]: value, name: 'Sam' }) });
    await spa('/api/me', { method: 'PATCH', body: JSON.stringify({ [field]: null, name: 'Sam' }) });
    await spa('/api/me', { method: 'PATCH', body: JSON.stringify({ [field]: '', name: 'Sam' }) });
    assert.equal(contained(ip), false);
  } finally {
    await stop();
  }
});

test('an office of visitors behind one address browses all day and is never contained', async () => {
  const { client, contained, stop } = await start();
  try {
    const office = '198.51.100.100';
    for (let person = 0; person < 25; person++) {
      const nav = client(office, `${SAFARI} person/${person}`, NAVIGATE);
      for (const path of ['/', '/products', `/products/${1 + (person % 5)}`, '/search?q=boots', '/about']) await nav(path);
    }
    assert.equal(contained(office), false);
  } finally {
    await stop();
  }
});

test('the same requests from a tool are contained, so the tests above prove something', async () => {
  const { app, client, contained, stop } = await start();
  try {
    const { key, route } = await bait(app, client);
    const links = [route, `/search?q=${key}`, `/products?${app.lurensic.manifest().decoys.debug_param}=1`];
    let n = 200;
    for (const link of links) {
      const ip = `203.0.113.${n++}`;
      await client(ip, 'python-requests/2.32.3')(link);
      assert.equal(contained(ip), true, `${link} from a tool`);
    }
    const keyed = client('203.0.113.220', 'curl/8.9', { authorization: `Bearer ${key}` });
    await keyed('/api/orders');
    assert.equal(contained('203.0.113.220'), true, 'a planted key in a header');
    // A previewer's name in the user agent does not excuse a planted key in a header.
    const posing = client('203.0.113.221', 'Slackbot-LinkExpanding 1.0', { authorization: `Bearer ${key}` });
    await posing('/api/orders');
    assert.equal(contained('203.0.113.221'), true, 'a planted key in a header behind a previewer name');
  } finally {
    await stop();
  }
});
