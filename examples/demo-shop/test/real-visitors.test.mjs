// The promise under test. Real visitors are never contained and never see a
// changed answer from the app, whatever an attacker does to lure them, while
// every decoy is on and containment is on. The app receives what the visitor
// sent, without the field Lurensic added. Each persona is a kind of visitor
// that reaches real sites. The last tests send the same requests from tools
// and check they are contained, so a pass here means something.
import assert from 'node:assert/strict';
import { request as httpRequest } from 'node:http';
import { test } from 'node:test';
import { createApp } from '../app.js';

const SECRET = 'demo-real-visitors-secret-0123456789abcdef-01';
const SAFARI = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15';
// Browsers from before Fetch Metadata, which send no Sec-Fetch headers at all.
const OLD_SAFARI = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/15.6.1 Safari/605.1.15';
const OLD_IPHONE = 'Mozilla/5.0 (iPhone; CPU iPhone OS 15_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/15.6 Mobile/15E148 Safari/604.1';
const STATE_NAMES = ['_state', '__state', 'form_state', '_form_state', '_ctx', '__ctx', '_view_state'];
const SAM = { email: 'sam.taylor@northwind-outfitters.com', password: 'Ridgeline!2024' };

// What browsers send. A navigation from the address bar or a link in another
// app, a page's own fetch, a page's own form, a link on another site and an
// image on another site.
const NAVIGATE = { 'sec-fetch-site': 'none', 'sec-fetch-mode': 'navigate', 'sec-fetch-dest': 'document', 'sec-fetch-user': '?1' };
const SAME_ORIGIN_FETCH = { 'sec-fetch-site': 'same-origin', 'sec-fetch-mode': 'cors', 'sec-fetch-dest': 'empty' };
const SAME_ORIGIN_FORM = { 'sec-fetch-site': 'same-origin', 'sec-fetch-mode': 'navigate', 'sec-fetch-dest': 'document' };
const CROSS_SITE_LINK = { 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'navigate', 'sec-fetch-dest': 'document', referer: 'https://evil.example/' };
const CROSS_SITE_IMAGE = { 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'no-cors', 'sec-fetch-dest': 'image', referer: 'https://evil.example/' };
const FORM = { 'content-type': 'application/x-www-form-urlencoded' };
const JSON_BODY = { 'content-type': 'application/json' };

async function start({ containment = true } = {}) {
  const events = [];
  const received = [];
  const app = createApp(
    {
      secret: SECRET,
      containment,
      env: { LURENSIC_DECOYS: 'spec,dump' },
      destinations: [],
      logger: { warn() {} },
      onDetect: (event) => events.push(event),
    },
    { received: (r) => received.push(r) },
  );
  const server = await new Promise((r) => {
    const s = app.listen(0, '127.0.0.1', () => r(s));
  });
  const port = server.address().port;
  /**
   * A visitor at `ip` with one cookie jar. `send(path, headers, init)` adds
   * the user agent, the address and the visitor's cookie. It uses node:http,
   * because Node's fetch adds `Sec-Fetch-Mode` to every request, which an
   * old browser never sends.
   */
  const visitor = (ip, ua) => {
    let cookie = '';
    return (path, headers = {}, init = {}) =>
      new Promise((resolve, reject) => {
        const req = httpRequest(
          {
            host: '127.0.0.1',
            port,
            path,
            method: init.method ?? 'GET',
            headers: { 'user-agent': ua, 'x-forwarded-for': ip, ...(cookie && { cookie }), ...headers },
          },
          (res) => {
            const set = res.headers['set-cookie']?.[0];
            if (set) cookie = set.split(';')[0];
            let text = '';
            res.setEncoding('utf8');
            res.on('data', (c) => (text += c));
            res.on('end', () => resolve({ status: res.statusCode, text }));
          },
        );
        req.on('error', reject);
        req.end(init.body);
      });
  };
  const contained = (ip) => app.lurensic.contained().some((m) => JSON.stringify(m).includes(`"${ip}"`));
  const rulesOf = (ip) => events.filter((e) => e.source?.ip === ip).map((e) => e.rule);
  const lastBody = (method, path) => received.filter((r) => r.method === method && r.path === path).at(-1)?.body;
  const stop = async () => {
    await app.lurensic.close();
    await new Promise((r) => server.close(r));
  };
  return { app, visitor, contained, rulesOf, lastBody, stop };
}

/** What an attacker learns first. Every value must be there, or the test proves nothing. */
async function bait(app, visitor) {
  const env = (await visitor('203.0.113.250', 'curl/8.9')('/.env')).text;
  const key = /^\w*API_KEY=(\w+)$/m.exec(env)?.[1];
  const d = app.lurensic.manifest().decoys;
  const found = { key, route: d.routes?.[0], field: d.json_field, value: d.json_value, debug: d.debug_param, dump: d.dump_path };
  for (const [name, v] of Object.entries(found)) assert.ok(typeof v === 'string' && v.length > 0, `no ${name} to lure with`);
  return found;
}

/** A copy of the decoy state with the role raised, as a crafted link or form would carry it. */
function editedState(value) {
  const state = JSON.parse(Buffer.from(value, 'base64url').toString());
  for (const k of Object.keys(state)) if (typeof state[k] === 'string') state[k] = 'admin';
  return Buffer.from(JSON.stringify(state)).toString('base64url');
}

test('a shopper browses, signs in and saves a profile, and the app gets exactly what was sent', async () => {
  const live = await start();
  const plain = await start({ containment: false });
  try {
    const { field, value } = await bait(live.app, live.visitor);
    const ip = '198.51.100.10';
    const sam = live.visitor(ip, SAFARI);
    const twin = plain.visitor(ip, SAFARI);
    for (const path of ['/', '/products', '/products/1', '/search?q=jacket', '/about']) {
      const [a, b] = [await sam(path, NAVIGATE), await twin(path, NAVIGATE)];
      assert.equal(a.status, 200, path);
      assert.equal(a.text, b.text, `${path} differs from a run without containment`);
    }

    // The sign-in form carries the hidden decoy field, which the browser posts back.
    const login = (await sam('/login', NAVIGATE)).text;
    const hidden = /<input type="hidden" name="([^"]+)" value="([^"]+)">/.exec(login);
    assert.ok(hidden, 'the sign-in form has no hidden decoy field');
    assert.deepEqual([hidden[1], hidden[2]], [field, value]);
    const body = `${field}=${value}&email=${encodeURIComponent(SAM.email)}&password=${encodeURIComponent(SAM.password)}`;
    const signedIn = await sam('/login', { ...SAME_ORIGIN_FORM, ...FORM }, { method: 'POST', body });
    assert.equal(signedIn.status, 303);
    assert.deepEqual(live.lastBody('POST', '/login'), SAM);

    // The page's script reads the profile, decoy field included, and saves it back whole.
    const me = await sam('/api/me', SAME_ORIGIN_FETCH);
    assert.equal(me.status, 200, 'the shopper is not signed in');
    const profile = JSON.parse(me.text);
    assert.equal(profile[field], value, 'the profile has no decoy field to echo');
    const saved = await sam('/api/me', { ...SAME_ORIGIN_FETCH, ...JSON_BODY }, { method: 'PATCH', body: JSON.stringify(profile) });
    assert.equal(saved.status, 200);
    assert.deepEqual(live.lastBody('PATCH', '/api/me'), JSON.parse(JSON.stringify(Object.fromEntries(Object.entries(profile).filter(([k]) => k !== field)))));

    assert.deepEqual(live.rulesOf(ip), []);
    assert.equal(live.contained(ip), false);
  } finally {
    await live.stop();
    await plain.stop();
  }
});

test('people who click crafted links, in email, on another site or in an old browser, are reported but never contained', async () => {
  const live = await start();
  const plain = await start({ containment: false });
  try {
    const { key, route, value, debug, dump } = await bait(live.app, live.visitor);
    const links = [
      ['/.env'],
      [dump],
      [route, 'decoy.route'],
      [`/?${STATE_NAMES.map((n) => `${n}=1`).join('&')}`],
      [`/products?${STATE_NAMES.map((n) => `${n}=${editedState(value)}`).join('&')}`, 'decoy.param'],
      [`/search?q=${key}`, 'honeytoken.used'],
      [`/products?${debug}=1`, 'decoy.param'],
    ];
    const browsers = [
      ['link from an email', SAFARI, NAVIGATE],
      ['link on another site', SAFARI, CROSS_SITE_LINK],
      ['image on another site', SAFARI, CROSS_SITE_IMAGE],
      ['old Safari', OLD_SAFARI, {}],
      ['old iPhone', OLD_IPHONE, {}],
    ];
    const after = (await plain.visitor('198.51.100.19', SAFARI)('/products', NAVIGATE)).text;
    let n = 20;
    for (const [link, rule] of links) {
      for (const [who, ua, headers] of browsers) {
        const ip = `198.51.100.${n++}`;
        const person = live.visitor(ip, ua);
        await person(link, headers);
        const label = `${who} following ${link.slice(0, 50)}`;
        if (rule) assert.ok(live.rulesOf(ip).includes(rule), `${label} raised ${live.rulesOf(ip)}`);
        assert.equal(live.contained(ip), false, label);
        assert.equal((await person('/products', NAVIGATE)).text, after, `${label} then sees a changed page`);
      }
    }
  } finally {
    await live.stop();
    await plain.stop();
  }
});

test('a form another site makes a visitor\'s browser post, with an edited state, is reported but contains nobody', async () => {
  const { app, visitor, contained, rulesOf, lastBody, stop } = await start();
  try {
    const { field, value } = await bait(app, visitor);
    const ip = '198.51.100.60';
    const body = `${field}=${editedState(value)}&email=a%40b.c&password=x`;
    await visitor(ip, SAFARI)('/login', { ...CROSS_SITE_LINK, origin: 'https://evil.example', ...FORM }, { method: 'POST', body });
    assert.ok(rulesOf(ip).includes('decoy.param'), `raised ${rulesOf(ip)}`);
    assert.equal(contained(ip), false);
    assert.deepEqual(lastBody('POST', '/login'), { email: 'a@b.c', password: 'x' });
  } finally {
    await stop();
  }
});

test('link previews, crawlers and uptime monitors fetching any link are never contained', async () => {
  const { app, visitor, contained, rulesOf, stop } = await start();
  try {
    const { key, route } = await bait(app, visitor);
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
      const bot = visitor(ip, ua);
      for (const link of ['/', '/.env', route, `/?${STATE_NAMES.map((s) => `${s}=1`).join('&')}`, `/search?q=${key}`]) await bot(link);
      assert.ok(rulesOf(ip).includes('decoy.route'), `${ua} raised ${rulesOf(ip)}`);
      assert.equal(contained(ip), false, ua);
    }
    const monitor = '198.51.100.90';
    for (let i = 0; i < 5; i++) {
      await visitor(monitor, 'Mozilla/5.0+(compatible; UptimeRobot/2.0; http://www.uptimerobot.com/)')('/');
      await visitor(monitor, 'Pingdom.com_bot_version_1.4_(http://www.pingdom.com/)')('/healthz');
    }
    assert.deepEqual(rulesOf(monitor), []);
    assert.equal(contained(monitor), false);
  } finally {
    await stop();
  }
});

test('a frontend on another origin sending the decoy field back with its own token contains nobody', async () => {
  const { app, visitor, contained, rulesOf, lastBody, stop } = await start();
  try {
    const { field, value } = await bait(app, visitor);
    const ip = '198.51.100.95';
    const spa = visitor(ip, SAFARI);
    const headers = {
      'sec-fetch-site': 'same-site',
      'sec-fetch-mode': 'cors',
      'sec-fetch-dest': 'empty',
      origin: 'https://app.northwind-outfitters.com',
      authorization: 'Bearer real-session-token-from-the-app',
      ...JSON_BODY,
    };
    for (const sent of [value, null, '']) {
      await spa('/api/me', headers, { method: 'PATCH', body: JSON.stringify({ [field]: sent, name: 'Sam Taylor' }) });
      assert.deepEqual(lastBody('PATCH', '/api/me'), { name: 'Sam Taylor' });
    }
    assert.deepEqual(rulesOf(ip), []);
    assert.equal(contained(ip), false);
  } finally {
    await stop();
  }
});

test('an office of visitors behind one address browses all day and is never contained', async () => {
  const { visitor, contained, rulesOf, stop } = await start();
  try {
    const office = '198.51.100.100';
    for (let person = 0; person < 25; person++) {
      const browse = visitor(office, `${SAFARI} person/${person}`);
      for (const path of ['/', '/products', `/products/${1 + (person % 5)}`, '/search?q=boots', '/about']) await browse(path, NAVIGATE);
    }
    assert.deepEqual(rulesOf(office), []);
    assert.equal(contained(office), false);
  } finally {
    await stop();
  }
});

test('the same requests from a tool are contained, so the tests above prove something', async () => {
  const { app, visitor, contained, stop } = await start();
  try {
    const { key, route, field, value, debug } = await bait(app, visitor);
    const links = [route, `/search?q=${key}`, `/products?${debug}=1`, `/products?${field}=${editedState(value)}`];
    let n = 200;
    for (const link of links) {
      const ip = `203.0.113.${n++}`;
      await visitor(ip, 'python-requests/2.32.3')(link);
      assert.equal(contained(ip), true, `${link} from a tool`);
    }
    // A tool that claims a current browser but sends no Fetch Metadata is a tool.
    await visitor('203.0.113.210', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36')(route);
    assert.equal(contained('203.0.113.210'), true, 'a decoy route from a tool posing as a current browser');
    // The cross-site form above, posted by a tool from no other site.
    await visitor('203.0.113.211', 'curl/8.9')('/login', FORM, { method: 'POST', body: `${field}=${editedState(value)}&email=a%40b.c&password=x` });
    assert.equal(contained('203.0.113.211'), true, 'an edited state in a form from a tool');
    await visitor('203.0.113.220', 'curl/8.9')('/api/orders', { authorization: `Bearer ${key}` });
    assert.equal(contained('203.0.113.220'), true, 'a planted key in a header');
    // A previewer's name in the user agent does not excuse a planted key in a header.
    await visitor('203.0.113.221', 'Slackbot-LinkExpanding 1.0')('/api/orders', { authorization: `Bearer ${key}` });
    assert.equal(contained('203.0.113.221'), true, 'a planted key in a header behind a previewer name');
  } finally {
    await stop();
  }
});
