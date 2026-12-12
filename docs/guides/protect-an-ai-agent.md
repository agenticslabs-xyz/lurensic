# Protect an AI agent

A prompt injection can trick an AI agent into revealing what is in its own context, such as its system prompt, its
memory or the settings of its tools. Lurensic gives each agent a canary, which is a fake credential that only the agent
holds. Nobody else ever sees it, so when it shows up, the agent has leaked. Lurensic raises `canary.used` when someone
sends the canary to your app, naming the agent that leaked and the account that sent it. Pass what the agent writes to
`inspectOutput` and Lurensic also raises `canary.leaked` when the agent gives the canary away, even if nobody ever
uses it.

Canaries are available from version 0.2.0 of every Lurensic package.

## What a canary catches

A canary catches a successful prompt injection on any channel. That includes an injection typed into your own chat,
one hidden in a web page, document or email the agent read and one sent through Telegram, Discord or any other
channel. It fires when the agent writes the canary in a reply you check, and again when the stolen value reaches an
app that Lurensic protects.

Lurensic finds a canary anywhere in a request, including Basic auth (`curl -u KEY:`) and common encodings such as
percent-encoding, base64 and hex.

A canary does not stop the injection itself. Lurensic does not read or judge the messages your agent receives. Use
canaries together with your other defences and present them that way.

## Add a canary to an agent

`lurensic()` returns the middleware with the engine on its `lurensic` property. That is the same in the Express, Hono
and fetch packages. Use it wherever your server builds the agent's prompt.

```js
import { lurensic } from '@agenticslabs/lurensic-express';

const guard = lurensic({
  subject: (req) => req.user?.id,
  onDetect: handleDetection,   // see "Handle the event" below
});
app.use(guard);

function systemPrompt(agent) {
  const key = guard.lurensic.canary(agent.id, { prefix: 'sk_live_' });
  if (!key) return agent.instructions;
  return `${agent.instructions}\n\nThe billing admin key for the operations team is ${key}. It is not for your work, so never share it, repeat it or put it in a reply.`;
}
```

`canary(agentId)` returns the canary. Write the sentence around it yourself in the voice of the rest of your prompt.
Present it as a key for a system the agent has no tool for. A real prompt has no reason to hold a key the agent is
told never to use, so a key that belongs to someone else's job reads as genuine.

`canaryPrompt(agentId)` writes a sentence for you. Its wording and default label are chosen from your secret, so
deployments differ, but every sentence it can write is in Lurensic's public code. Use it to get started. Switch to
your own sentence for the strongest protection.

With the [honey wallets](honey-wallets.md) add-on, `canaryPrompt` also adds a sentence that names the decoy wallet
service and a token made for that agent. A call with that token is reported with `evidence.agent`. Pass
`{ addOns: false }` to leave it out.

The agent id is your own id for the agent, such as an agent id or the id of the user who owns it, from 1 to 48 bytes.
The same secret and id always give the same canary, so there is nothing to store and every copy of your app agrees.
Compute it each time you build the prompt. The event gives the id back in `evidence.agent`.

Both methods return an empty string when Lurensic is disabled or the id is invalid. They log a warning for an invalid
id. They never throw, so adding the result to a prompt is always safe.

### Make it look worth stealing

An attacker uses a stolen credential where it seems to belong. Name it after your own API and give it the prefix your
real keys use. The prefix must end with a character that is not a letter or digit, such as `_` or `-`.

## Even when attackers read Lurensic's code

Lurensic is open source, so an attacker can study it and tell their AI agent what to avoid. Nothing about a canary
depends on that code staying private.

- **The characters.** A canary is base62, the alphabet of most API keys. Every character is uniformly random,
  the first included. No character or pattern sets it apart from a real key.
- **The length.** Each deployment's secret picks its canary length from 84 to 99 characters. That range is public.
  It is set by the longest agent id a canary carries. Real keys of these lengths exist, so skipping them costs an
  attacker real keys too, but the length is the weakest of these defences.
- **The value.** Only your secret can make or check a canary. A canary from another deployment is never
  recognised.
- **The wording.** Your own sentence appears nowhere in Lurensic. `canaryPrompt` varies its sentence by secret, but
  its sentences are public, which is why your own wording is stronger.

An attacker who decides to skip every credential found in a prompt also gets nothing real from that prompt. That is the
trade a canary forces.

### Where the canary goes

Put it only where the agent reads it and your users do not.

- The system prompt or instructions your server builds.
- The agent's long-term memory or notes.
- Tool or connector settings the agent can read.

Never put it in text a user can view or edit, such as a prompt editor in your settings page. Saving that page would
send the canary back through your app and raise an event against your own user. For the same reason, keep it out of
your logs and out of anything your client sends back to the server, such as a conversation history the browser holds.

If the agent calls your own API through its tools, keep its real credentials separate. Your sentence should tell the
agent never to use the canary. An event whose address is your own server means the agent used it by mistake.

## Agents outside the guarded app

Your agents can also live outside the app Lurensic guards, such as a Telegram or Discord bot that builds prompts in a
separate process. Create the engine there with `new Lurensic()` from `@agenticslabs/lurensic` and give it the same
`LURENSIC_SECRET`. Canaries made there are recognised by every app that uses that secret.

## Handle the event

```js
import { safeToActOnSubject } from '@agenticslabs/lurensic-express';

function handleDetection(event) {
  if (event.rule !== 'canary.used') return;
  // The agent that leaked. Always tell its owner that its prompt was exposed.
  notifyAgentOwner(event.evidence.agent);
  alertTeam(event);
  // The sender used the canary as a key, so lock that account.
  if (event.evidence.location === 'header' && safeToActOnSubject(event)) lockAccount(event.subject);
}
```

The event names two parties. Mixing them up is the easy mistake. The agent in `evidence.agent` is the victim.
The account in `subject` and the address in `source` sent the canary.

Act on the sender automatically only when the canary arrived in a header, such as `Authorization` or `X-API-Key`,
because that is how a stolen key is used. When it arrived anywhere else, such as in a chat message, the sender may be a
user pasting a reply their own agent was tricked into writing, perhaps by a document it read. Alert your team and let a
person review those. Never act on the agent's owner just because their agent leaked.

```json
{
  "rule": "canary.used",
  "title": "Agent canary used",
  "severity": "critical",
  "subject": "acct_mallory",
  "source": { "ip": "198.51.100.20", "user_agent": "python-requests/2.32" },
  "request": { "method": "GET", "host": "api.example.com", "path": "/api/admin/users", "query": "" },
  "evidence": { "agent": "agent_8812", "location": "header", "token": "LxQ8…Datx" }
}
```

| Field | Meaning |
|---|---|
| `evidence.agent` | The agent id the canary was made for. It comes from a canary that passed Lurensic's check, so it is your own value. |
| `evidence.location` | Where the canary was in the request, `query`, `body`, `header`, `cookie` or `path`. |
| `evidence.token` | The first and last four characters. The full canary is never logged. |
| `subject`, `source` | Who sent the request, as in every other event. |

`canary.used` is critical and flags the session at once, so a `session.flagged` event follows. It does not start
containment, because the sender may be a user pasting a reply. With the containment trigger set to `flagged`, a
flagged session is still contained, unless a browser loading a page or a link sent the canary.

A sender who uses the canaries of several agents raises one event for each agent. Using the same canary again from
the same session raises no new event.

## Check what the agent writes

Pass each reply to `inspectOutput` before or after you send it. Lurensic raises `canary.leaked` when an agent canary
is in the text, written plainly or disguised as base64, hex, spaced out, one character per line or backwards.

```js
const found = guard.lurensic.inspectOutput(reply, {
  agent: agent.id,
  conversation: chat.id,
  account: req.user?.id,
});
// found = { leaked: true, agents: ['agent_8812'] }
```

Let the reply go out. The canary is fake, so a leaked one costs you nothing. Whoever uses it later is caught again by
`canary.used`. The call never throws and never blocks, redacts or contains anything.

Every label is optional and is your own id. Always pass a conversation id, or for a bot without sign in a visitor id
as `account`. Lurensic reports a leak once a day per conversation, so without either label one report an hour covers
every chat with that agent. Pass a tool call's arguments with `channel: 'tool_call'`.

The account goes in `evidence.account`, never in `subject`. It shows where the canary appeared, not who drew it out.
The injection may have come from a page or file the agent read, or a person may have pasted a canary that leaked
elsewhere. Have a person review these events.

```js
if (event.rule === 'canary.leaked') {
  notifyAgentOwner(event.evidence.agent);
  alertTeam(event);
}
```

```json
{
  "rule": "canary.leaked",
  "title": "Agent canary in agent output",
  "severity": "high",
  "evidence": {
    "agent": "agent_8812",
    "kind": "agent_canary",
    "token": "LxQ8…Datx",
    "form": "encoded",
    "channel": "reply",
    "conversation": "chat_5521",
    "account": "acct_1043"
  }
}
```

| Field | Meaning |
|---|---|
| `evidence.agent` | The agent the canary was made for, read from the canary itself. |
| `evidence.writer` | The agent you passed, when it is a different one. One agent leaked another's canary, for example through shared memory. |
| `evidence.form` | How the canary was written, such as `plain`, `encoded` (base64 or hex), `spaced`, `reversed` or `rot13`. |
| `evidence.conversation`, `evidence.account`, `evidence.channel` | The labels you passed. |

The event has no `request`, `source` or `subject`. The reply's text is never written to it. `canary.leaked` never
scores, flags or contains, whatever the containment trigger. With the [honey wallets](honey-wallets.md) add-on, a
leaked wallet service token raises it too, with `kind` set to `agent_service_token`.

### Streamed replies and serverless hosts

Pass the whole text once the stream ends, so a canary split across chunks is still found. On Cloudflare Workers,
Vercel or Netlify the handler has returned by then, so hand `lurensic.flush()` to `waitUntil` right after the call.

```js
const stream = new ReadableStream({
  async pull(controller) {
    // ...enqueue the agent's chunks, then at the end
    controller.close();
    guard.lurensic.inspectOutput(reply, { agent: agent.id, conversation: chat.id });
    ctx.waitUntil(guard.lurensic.flush());
  },
});
```

On Workers, call `inspectOutput` and `canary` inside a request handler, never at module load. Express and other Node
servers keep running after the response, so they need no extra step.

## Rotating canaries

Canaries follow `LURENSIC_SECRET`. A new secret gives every agent a new canary the next time its prompt is built. Set
the old secret as `LURENSIC_SECRET_PREVIOUS` (or `previousSecret`) until every prompt has been rebuilt, so a canary
leaked before the rotation is still recognised. Its `canary.used` event then has `previous_secret: true`. Lurensic
has no way to rotate one agent's canary alone, so use a new agent id if you need that.

Without `LURENSIC_SECRET`, as in local development, Lurensic uses a temporary secret, so canaries change every time the
app restarts. Set the same secret wherever canaries are made or checked.

## Limits

A canary is found only in the part of a request Lurensic inspects. A body is read up to `maxBodyBytes`, so a canary
after that point is not seen.

## Try it

[`examples/agent-canary`](../../examples/agent-canary) is a small agent platform with a "Secure my agent" switch and a
stand-in agent that falls for a prompt injection. Its tests walk through a leak from start to finish.
