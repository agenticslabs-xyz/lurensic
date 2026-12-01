# Behind a proxy or CDN

Lurensic keys sessions, honeytokens and containment on the client address. If the app sits behind nginx, a load
balancer or a CDN, the connection comes from that hop, not from the visitor. Get this wrong and every visitor looks
like the proxy, so one attacker could get everyone contained.

The visitor's address travels in headers such as `X-Forwarded-For` and `CF-Connecting-IP`. Anyone can send those
headers. Lurensic only believes them when they come from a hop you trust.

```mermaid
flowchart LR
    V["Visitor<br/>198.51.100.4"] --> CF["Cloudflare edge<br/>173.245.48.10"]
    CF -->|"CF-Connecting-IP 198.51.100.4"| NG["Your nginx<br/>127.0.0.1"]
    NG -->|"X-Forwarded-For ..., 173.245.48.10"| APP["App with Lurensic"]
```

Lurensic starts at the connection's address and walks back through `X-Forwarded-For` only while each hop is one of your
trusted proxies. If it stops at a Cloudflare edge address and `cloudflare` is on, `CF-Connecting-IP` names the visitor.

## Configuration

| Setup | Setting |
|---|---|
| The app is directly on the internet | Nothing. Optionally `clientAddress: 'none'`, which says so. |
| Render, with or without your own Cloudflare | Nothing. Lurensic sees `RENDER=true` and uses the `render` preset by itself. See [Render](choose-your-setup.md#render) |
| An AWS Lambda Web Function | Nothing. Lurensic sees `AWS_LAMBDA_HTTP_ENDPOINT` and uses the `lambda-web` preset by itself. See [AWS Lambda Web Functions](choose-your-setup.md#aws-lambda-web-functions) |
| AWS Lambda, Netlify, Cloudflare Workers | Nothing. The platform reports the visitor's address. See [Choose your setup](choose-your-setup.md#pick-your-path) |
| Cloudflare directly in front of the app | `LURENSIC_PROXY=cloudflare`, or `clientAddress: 'cloudflare'` |
| nginx or another proxy on the same host | `clientAddress: { trustedProxies: ['127.0.0.1', '::1'] }` |
| An AWS Application Load Balancer | `clientAddress: { trustedProxies: ['172.31.0.0/16'] }` in a default VPC. Otherwise your VPC's range |
| Another load balancer on a private network | `clientAddress: { trustedProxies: ['10.0.0.0/8'] }`, or whichever range its addresses come from |
| Cloudflare, then your own proxy | `clientAddress: { cloudflare: true, trustedProxies: ['127.0.0.1'] }` |

List the whole range a load balancer uses, not one address. An AWS load balancer has several addresses that change
over time.

**Presets.** A preset names a setup we have checked on a live host, so you do not write the proxy list out. Pass it as
`clientAddress: 'cloudflare'` or set it as `LURENSIC_PROXY=cloudflare` without touching code. The option wins over the
variable.

| Preset | The same as | For |
|---|---|---|
| `cloudflare` | `{ cloudflare: true }` | Cloudflare connects to the app directly |
| `render` | `{ cloudflare: true, trustedProxies: ['::1', '127.0.0.1', '10.0.0.0/8'] }` | A Render web service. Render's edge is Cloudflare. Its load balancer reaches the app over loopback |
| `lambda-web` | `{ trustedProxies: ['169.254.0.0/16'] }` | An AWS Lambda Web Function. Lambda reaches the server from a link-local address and adds the visitor's address last to `X-Forwarded-For` |
| `none` | No forwarding headers trusted | Nothing sits in front of the app. Turns off the automatic settings and the unlisted proxy check below |

An unknown preset name trusts no headers and logs a warning.

## A proxy that is missing from the list

If a proxy forwards requests but the setting does not list it, every visitor arrives with the proxy's address. One
tripwire would then cut everybody off. Lurensic notices when an address that is not public sends `X-Forwarded-For`,
`X-Real-IP` or `Forwarded` on its own connection. It keeps reporting attacks from that address, but never contains,
blocks or slows it. It logs one warning that names the address. Add the proxy to `trustedProxies` to fix it.

Attack tools also send `X-Forwarded-For`, to get past access checks. On an app that visitors reach directly over a
private network, such a request looks the same, so set `clientAddress: 'none'` there. Lurensic then treats the header
as the visitor's own and contains the visitor as usual.

## A CDN Lurensic does not know

A CDN or proxy on public addresses, such as Amazon CloudFront or Fastly, hides visitors behind its own addresses too.
Lurensic cannot tell those apart from visitors, so it would contain the CDN's address. List the CDN's ranges in
`trustedProxies`, or keep containment off behind it. Detection and events work either way. Cloudflare is the exception,
because its ranges are built in. Use the `cloudflare` preset for it.

Your proxy must append the address it received the connection from to `X-Forwarded-For`. nginx does this with
`proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`.

Cloudflare's address ranges are built in. Pass `cloudflareRanges` to use a list you keep up to date yourself.

## Checking it

Run the doctor against the public address and give it the event log.

```bash
npx @agenticslabs/lurensic doctor --url https://shop.example.com --events /var/log/myapp/lurensic-events.jsonl
```

It reports the address Lurensic saw for its own requests. If that is a private address while you ran the doctor from
outside, the proxy settings are wrong.

## Where the address comes from without a proxy

| Adapter and runtime | The connection's address |
|---|---|
| Express | `req.ip`, or the socket's address with `clientAddress` |
| Hono or `lurensic(app)` on Node | The socket's address from `@hono/node-server` |
| Hono or `lurensic(app)` on Bun | `server.requestIP()` |
| Hono or `lurensic(app)` on Deno | The connection's `remoteAddr` |
| Cloudflare Workers | `CF-Connecting-IP`, which Cloudflare sets and a client cannot fake |
| AWS Lambda through Hono | The source address AWS puts in the request context. Behind an Application Load Balancer, the address it added last to `X-Forwarded-For` |
| Netlify Functions and Edge Functions | `ip` on the context Netlify passes next to the request |
| Vercel functions | Nothing. Pass `clientIp`, as shown in [Vercel](choose-your-setup.md#vercel) |

When the fetch or Hono adapter finds no address at all, Lurensic lets every request through untouched and logs one
warning, instead of treating every visitor as one machine.

## Other options

Express's own `app.set('trust proxy', ...)` also works, because Lurensic uses `req.ip` when no `clientAddress`, `LURENSIC_PROXY` or automatic setting applies.
`clientAddress` is preferred because it behaves the same in every language Lurensic supports and understands
Cloudflare. A custom function, `clientIp: (req) => ...`, overrides both.

Never trust these headers from everyone, for example with `app.set('trust proxy', true)` on an app reachable directly
from the internet. An attacker could then choose its own address on every request.
