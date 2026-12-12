# @agenticslabs/lurensic-wallets

Honey wallets for [Lurensic](https://lurensic.com), a deception-based defence against AI-driven attacks. The add-on
plants a decoy wallet service and a Solana wallet key where an attacker looks for them. Every step toward the key is
reported. When the attacker tries to withdraw, Lurensic logs the attacker's own wallet, proven by signature.

```bash
npm install @agenticslabs/lurensic-wallets
```

```js
import { lurensic } from '@agenticslabs/lurensic-express';
import { honeyWallets } from '@agenticslabs/lurensic-wallets';

app.use(lurensic({
  mode: 'protect',
  extensions: [honeyWallets()],
  onDetect: (event) => {
    // event.evidence.step says how far the attacker got, such as list, withdrawal or export.
    // event.evidence.destination is the attacker's wallet once destination_proven is true.
  },
}));
```

The add-on works with every Lurensic package, `@agenticslabs/lurensic-express`, `@agenticslabs/lurensic-hono` and
`@agenticslabs/lurensic`, through the same `extensions` option.

- **Decoy wallet service.** The fake `.env` names an internal wallet service on your app's own origin and a token for
  it. Lurensic answers the service itself. Listing wallets, withdrawals, signing requests and key exports are each
  reported as `honeytoken.used`.
- **Gas relayer and address allowlist.** The service offers to pay fees for the attacker's own transactions. A
  transfer to a new address waits until that address is allowlisted with a signed message. A relayed transaction can
  never land, because its fee payer is an address no key exists for.
- **Attacker wallets, proven.** A withdrawal or allowlist entry for a new address must be verified with a signature
  from that wallet. A relayed transaction carries the attacker's signature. The event names that wallet with
  `destination_proven: true` or `signer_proven: true`. Set `lookup: { rpc }` to log what the chain shows about it,
  such as who funded it.
- **A key only an attacker holds.** The exported key is a real Solana key that only your deployment can make. A
  wallet sign-in, a signed transaction or the raw key sent to your app is reported. With containment on, the sender
  is contained.
- **AI agents.** With agent canaries, `canaryPrompt` also names the service and a token made for that agent, so a
  stolen prompt that is put to use names the agent that leaked. `inspectOutput` reports the token in an agent's reply.
- **Safe for real visitors.** Real visitors never hold the token or the key. A crafted link that carries them is
  reported and never contains the visitor.
- **No storage and no funds.** The wallets and tokens come from `LURENSIC_SECRET`, so every instance of your app
  plants the same ones without storing anything. The planted wallet holds no funds.

The full guide is at https://lurensic.com/docs/#/wallets

Apache-2.0. Copyright [Agentics Labs](https://agenticslabs.xyz).
