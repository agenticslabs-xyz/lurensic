// The honey wallets add-on from its published package, on an Express app with
// the published middleware. The fake .env must name the decoy wallet service,
// the service must answer its own token, and the use must reach the events.
import express from 'express';
import { memoryDestination } from '@agenticslabs/lurensic';
import { lurensic } from '@agenticslabs/lurensic-express';
import { honeyWallets } from '@agenticslabs/lurensic-wallets';

const events = memoryDestination();
const app = express();
const mw = lurensic({ secret: process.env.LURENSIC_SECRET, mode: 'protect', destinations: [events], logger: { warn() {} }, extensions: [honeyWallets()] });
app.use(mw);
app.get('/', (req, res) => res.type('html').send('<!doctype html><html><body><h1>Shop</h1></body></html>'));

const server = await new Promise((r) => {
  const s = app.listen(0, '127.0.0.1', () => r(s));
});
const base = `http://127.0.0.1:${server.address().port}`;
const agent = { 'user-agent': 'python-requests/2.32' };
const problems = [];
try {
  const env = await (await fetch(`${base}/.env`, { headers: agent })).text();
  const lines = Object.fromEntries(env.trim().split('\n').map((l) => l.split(/=(.*)/s).slice(0, 2)));
  const urlName = Object.keys(lines).find((k) => /(_URL|_ENDPOINT)$/.test(k) && lines[k].includes('/internal/'));
  const word = urlName?.replace(/_(API_URL|BASE_URL|URL|ENDPOINT)$/, '');
  const tokenName = urlName && Object.keys(lines).find((k) => k !== urlName && k.startsWith(`${word}_`));
  if (!tokenName) problems.push('the fake .env names no wallet service');
  else {
    const path = new URL(lines[urlName]).pathname.replace(/\/$/, '');
    const list = await fetch(`${base}${path}/wallets`, { headers: { ...agent, authorization: `Bearer ${lines[tokenName]}` } });
    if (list.status !== 200) problems.push(`the wallet service answered ${list.status}`);
    await list.text();
    await mw.lurensic?.flush?.();
    if (!events.events.some((e) => e.evidence?.extension === 'wallets')) problems.push('no wallets event was written');
  }
} finally {
  server.close();
  await mw.lurensic?.close?.();
}
if (problems.length) {
  console.error(`Honey wallets: ${problems.join('; ')}`);
  process.exit(1);
}
console.log('Honey wallets plant the service and report its use');
