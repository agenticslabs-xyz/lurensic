# @agenticslabs/lurensic-hono

Hono middleware for [Lurensic](https://lurensic.com), a deception-based defence against AI-driven
attacks. It detects attacking agents with tripwires that instructions to the agent can't get around, misleads them
with decoys and hands each detection to your code. It runs wherever Hono runs, on Node, Bun, Deno, Cloudflare
Workers and serverless hosts.

```bash
npm install hono @agenticslabs/lurensic-hono
npx @agenticslabs/lurensic secret        # put the output in LURENSIC_SECRET
```

```js
import { Hono } from 'hono';
import { lurensic } from '@agenticslabs/lurensic-hono';

const app = new Hono();
// app.use(compress());   // compression goes before Lurensic, so Lurensic sees and decorates plain bodies
app.use(lurensic({     // before your routes. Observe mode by default, which never changes a response.
  subject: (request) => accountIdFrom(request),   // your id for the sender, read from the raw request
  onDetect: (event) => {
    // Your response, such as locking event.subject or blocking event.source.ip.
  },
}));

app.get('/api/orders/:id', (c) => {
  const id = c.get('lurensic')?.verify(c.req.param('id'), 'order_id');   // null if the client forged it
  return id === null ? c.json({ error: 'not found' }, 404) : c.json({ id });
});
```

For TypeScript, add `LurensicVariables` to the app's type, `new Hono<{ Variables: LurensicVariables }>()`.

- **Observe mode by default.** Responses stay identical until `LURENSIC_MODE=protect`.
- **Fails open.** Misconfiguration or internal errors let requests through untouched. `LURENSIC_DISABLED=1` switches
  Lurensic off.
- **Off the request path.** `onDetect` runs after the response for each detection at `low` severity and above. On
  Cloudflare Workers, Netlify and Vercel it finishes through the host's `waitUntil`. AWS Lambda freezes a function
  once it returns, so there it finishes before the response, for at most 3 seconds.
- **The visitor's address** comes from the runtime on Node (`@hono/node-server`), Bun, Deno, Cloudflare Workers,
  AWS Lambda and Netlify. On Vercel, pass `clientIp`.
- **Cloudflare Workers.** Settings come from the Worker's bindings.

[Choose your setup](https://lurensic.com/docs/#/setup) has the full
steps for each host and what each path supports. Lurensic can also cut attacking machines off by itself.
Containment gave the strongest results against AI attackers in our benchmarks, so we recommend turning it on in
production. See [Containment](https://lurensic.com/docs/#/containment).

Apache-2.0. Copyright [Agentics Labs](https://agenticslabs.xyz).
