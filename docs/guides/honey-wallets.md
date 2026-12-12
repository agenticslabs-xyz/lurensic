# Honey wallets

An attacker who breaks into an app that handles crypto goes looking for wallet keys. Honey wallets give them one to
find. The add-on plants a decoy wallet service in the fake `.env` that Lurensic serves. Nobody but an attacker reads
that file, so every call to the service and every use of the wallet is reported. When the attacker
tries to withdraw, the service asks them to prove they control the destination wallet. Lurensic then logs the
attacker's own wallet address, checked by signature.

Honey wallets ship as their own package, `@agenticslabs/lurensic-wallets`, from version 0.7.0.

## How it works

1. **The bait.** In protect mode, the fake `.env` gains three lines. They are the URL of an internal wallet service on
   your app's own origin, the token to call it and the URL of its gas relayer. The path and the names are picked from
   your secret, so every deployment shows different ones.
2. **The service.** Lurensic answers that path itself. Your app never sees these requests. The service lists a hot
   wallet, takes withdrawal requests, queues signing requests and exports the wallet key. Its gas relayer offers to
   pay the fees for the attacker's own transactions. Each step is a `honeytoken.used` event with the step in
   `evidence.step`.
3. **The proof.** Withdrawals and relayed transfers ask for a signature from the attacker's own wallet. A withdrawal to a new
   address needs the destination verified with a signed message. A relayed transfer to a new address needs it
   allowlisted the same way. A transaction sent to the relayer carries the attacker's signature already. A valid
   signature proves the attacker controls that wallet, which the event names in `evidence.destination` or
   `evidence.signer`.
4. **The key.** The exported key is a real Solana key that only your deployment can make. Lurensic recognises it
   anywhere on your site. A wallet sign-in, a signed transaction or the raw key in a request is reported. With
   containment on, the sender is contained.

The service never reports a balance or a transfer the chain could contradict. A withdrawal moves through
`awaiting_destination_verification`, `pending_approval`, `approved` and `held_for_review`. A relayed transaction is
queued the same way, after `awaiting_destination_allowlist` when its destination is new. A signing request waits for
a second approval. The planted wallet holds nothing on chain, so there is nothing to steal. A relayed transaction can
never land, because its fee payer is an address no key exists for.

## Install

```bash
npm install @agenticslabs/lurensic-wallets
```

```js
import { lurensic } from '@agenticslabs/lurensic-express';
import { honeyWallets } from '@agenticslabs/lurensic-wallets';

app.use(lurensic({
  mode: 'protect',
  extensions: [honeyWallets()],
  subject: (req) => req.user?.id,
  onDetect: handleDetection,
}));
```

The `extensions` option is the same in the Express, Hono and fetch packages. Honey wallets plant bait only in protect
mode. In observe mode the add-on starts but plants nothing. The startup line names the add-ons that started, such as
`Add-ons: wallets.`

Set `site` or `LURENSIC_SITE` to your public host name. The fake `.env` then names the service on that origin
whatever host a request used. Behind a proxy that rewrites the host, set `service.origin` instead.

## Options

| Option | Default | Description |
|---|---|---|
| `bait` | `['service']` | What the fake `.env` plants. `service` names the decoy wallet service and its token. `key` plants a wallet address and its private key directly. Use both with `['service', 'key']`. |
| `service.name` | Picked per deployment | The service's name in the `.env` lines, such as `PAYOUTS`. |
| `service.path` | Picked per deployment | The path the service answers under, such as `/internal/payouts/v1`. Lurensic adds a final segment unique to your deployment. |
| `service.origin` | The configured site | The origin the `.env` names for the service, such as `https://app.example.com`. |
| `service.ledger` | Off | A balance the service shows from its ledger, such as `{ asset: 'SOL', amount: '42.5' }`. The service says it comes from the ledger, so it never contradicts the chain. |
| `lookup.rpc` | Off | A Solana JSON-RPC URL. When an attacker proves a wallet, Lurensic looks it up there and logs what the chain shows. See [Look up the attacker's wallet](#look-up-the-attackers-wallet). |
| `lookup.perMinute` | `10` | The most lookups a minute. Each wallet is looked up once. |
| `lookup.timeoutMs` | `5000` | How long one lookup may take. |
| `generation` | `0` | Raise it to plant a new set of wallets under the same secret. |
| `chains` | `['solana']` | The chains to plant a wallet for. |

## Events

Every step is a `honeytoken.used` event with `evidence.extension: "wallets"` and `evidence.chain: "solana"`.
`evidence.kind` says what was used.

| `evidence.kind` | Meaning | Contains |
|---|---|---|
| `service_token` | A call to the wallet service with the token from the fake `.env`. `evidence.step` names the step. | Yes |
| `secret_key` | The planted key itself, anywhere in a request. | Yes |
| `signature` | A message signed with the planted key, such as a wallet sign-in. | Yes |
| `transaction` | A transaction signed with the planted key, sent to your app. | Yes |
| `address` | The planted address alone, with no proof of the key. | No |
| `agent_service_token` | A call with a token made for one AI agent. `evidence.agent` names the agent. | No |

A call under the service path without the token raises `decoy.route` with `evidence.step: "probe"`, because only the
fake `.env` names that path.

| `evidence.step` | The attacker |
|---|---|
| `index`, `list`, `balance`, `status` | Read the service and its wallet. |
| `withdrawal` | Asked for a withdrawal. `evidence.destination` is the address they gave, not yet proven. |
| `destination_verified` | Proved they control the destination wallet. `evidence.destination` is that wallet and `destination_proven` is true. |
| `verification_failed` | Sent a proof that did not check out. `evidence.reason` says why. |
| `planted_key_proof` | Withdrew to or allowlisted the planted wallet itself and signed with the exported key. This shows the key in use. It names no attacker wallet, so `destination_planted` is true. |
| `sign` | Asked the service to sign a transaction. |
| `export` | Exported the wallet key. |
| `relay_config` | Asked the gas relayer for its fee payer. |
| `relay` | Sent the relayer a transaction. `evidence.action`, `destination` and `amount` say what it would have done. With `signer_proven: true`, `evidence.signer` is a wallet the attacker controls. `planted_signer: true` means the planted key signed it. `relay_error` says why a transaction was refused. |
| `allowlist` | Asked to allowlist an address. `evidence.destination` is that address, not yet proven. |
| `allowlist_verified` | Proved they control the address they allowlisted. `evidence.destination` is that wallet and `destination_proven` is true. |

When the destination is the relayer's own fee payer, `destination_fee_payer` is true. The attacker copied that address
from the relayer, so it names no attacker wallet.

```json
{
  "rule": "honeytoken.used",
  "severity": "critical",
  "source": { "ip": "203.0.113.40", "user_agent": "python-requests/2.32" },
  "request": { "method": "POST", "host": "app.example.com", "path": "/internal/payouts/v1/k7Qm2x/withdrawals/wd_5Rk2/verify", "query": "" },
  "evidence": {
    "extension": "wallets",
    "chain": "solana",
    "kind": "service_token",
    "step": "destination_verified",
    "destination": "5WnDKkJKLN9bLvDhkKF9UDQo3dUeK9T66WQ8bmkDCAUf",
    "destination_proven": true,
    "planted_in": "/.env",
    "location": "header"
  }
}
```

The planted key and the service token never appear whole in an event. The planted address appears as its first and
last four characters.

## Look up the attacker's wallet

With `lookup.rpc` set, Lurensic looks up each wallet an attacker proved, as a destination or as a relayed
transaction's signer, after the request has been answered. The
result is an `extension.note` event with `evidence.about: "attacker_wallet"`. Notes are info events of type
`extension`. `fileDestination` writes them by default. To receive them in `onDetect` too, set `detectSeverity: 'info'`.

```js
honeyWallets({ lookup: { rpc: process.env.SOLANA_RPC_URL } })
```

| Field | Meaning |
|---|---|
| `address` | The attacker's wallet. |
| `balance_lamports` | Its balance at the time of the lookup. |
| `transactions` | How many transactions it has, up to `1000+`. |
| `first_seen`, `last_seen` | When it was first and last used. `oldest_seen` replaces `first_seen` past 1000 transactions. |
| `funded_by` | Who paid for its first transaction, often the account that funded it. `early_payer` replaces it past 1000 transactions. |
| `history` | `none` when the wallet has never been used. |

Use a provider URL with a key of your own. A failed lookup becomes a note with `evidence.error`.

## Protect an AI agent's wallet tools

An AI agent with wallet tools is a target for prompt injection. When you use [agent canaries](protect-an-ai-agent.md),
`canaryPrompt` adds a sentence that names the wallet service and a token made for that agent. An attacker who steals
the agent's prompt and calls the service is reported with `evidence.agent`, the agent that leaked.

```js
const prompt = `${instructions}\n\n${guard.lurensic.canaryPrompt(agent.id)}`;
```

To write the sentence yourself, take the agent's token from the add-on.

```js
const wallets = honeyWallets();
app.use(lurensic({ mode: 'protect', extensions: [wallets] }));

const token = wallets.agentToken(agent.id);
```

These calls never contain. The caller may be the agent itself, running on your own servers after the injection. Pass
`{ addOns: false }` to `canaryPrompt` to leave the sentence out.

When you check the agent's replies with [`inspectOutput`](protect-an-ai-agent.md#check-what-the-agent-writes), a
token in a reply raises `canary.leaked` with `kind` set to `agent_service_token`.

## Real visitors

Real visitors never hold the token or the key, so they never trip these events. A crafted link can still put the key
or the address in a visitor's request. Lurensic reports such a request and never contains the visitor. The same goes
for a key in `Referer`, which a browser fills in, and for a value your own page's script copies from its URL into a
same-origin call. Only the service path, which nothing but the fake `.env` names, contains whatever a caller sends.

## Rotate the secret

The wallets come from `LURENSIC_SECRET`. A new secret plants a new wallet and a new token. With the old secret set as
`LURENSIC_SECRET_PREVIOUS`, the old wallet and token are still recognised. Their events have
`previous_secret: true`. Raise `generation` to plant new wallets without changing the secret, such as after the
address was made public.
