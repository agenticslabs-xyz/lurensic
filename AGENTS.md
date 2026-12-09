# Working on the Lurensic repository

Instructions for AI coding agents and people changing Lurensic itself. To add Lurensic to an application, read
[docs/ai/integrate.md](docs/ai/integrate.md) instead.

## Layout

| Path | What it is |
|---|---|
| `crates/lurensic-core` | The engine in Rust, compiled to WebAssembly. All detection, deception and containment logic lives here and nowhere else. |
| `packages/node` | `@agenticslabs/lurensic`, the runtime for Node, Bun, Deno and Workers, the fetch adapter, `onDetect`, destinations and CLI. Also the optional containment extras (enforcers and the store). |
| `packages/hono` | `@agenticslabs/lurensic-hono`, the Hono middleware |
| `examples/hono-app` | One app that runs on Node and on Cloudflare Workers, for testing hosts |
| `packages/express` | `@agenticslabs/lurensic-express`, the Express adapter |
| `packages/wallets` | `@agenticslabs/lurensic-wallets`, the honey wallets add-on. It uses only the add-on hooks, so the core holds no chain code. |
| `examples/demo-shop` | The benchmark target and the attacker persona tests, with an optional crypto checkout |
| `examples/agent-canary` | An agent platform with a "Secure my agent" switch, for agent canaries |
| `benchmarks` | Published benchmark rounds with their raw logs |
| `scripts` | The WebAssembly build, compatibility and Workers checks, releases, the benchmark round runner and report generator |
| `docs` | Guides, design, threat model, benchmark method and the AI integration guide |

## Commands

```bash
pnpm install
pnpm test                                   # engine tests, WebAssembly build, every JS suite
cargo fmt --all && cargo clippy --all-targets -- -D warnings
```

JS tests run against built packages, so `pnpm test` rebuilds the WebAssembly engine and the TypeScript first.

## Focus

Lurensic is an engine. It detects attacks, misleads the attacker with decoys and hands each detection to the
developer's code through `onDetect(event)`. Judge new work by whether it makes detection, deception or the event
better. Containment is off by default. The docs recommend turning it on in production. The store and the
enforcers extend it. Add-ons are separate packages that plug in through the `extensions` option.

## Rules

1. **Fail open.** Nothing may throw into, block or crash the host application.
2. **Observe mode changes nothing.** The byte-identity test must keep passing.
3. **No detection that needs the attacker's cooperation.** Text that asks an agent to stop is never a foundation.
4. **No hack-back.** Nothing may attack or instruct the attacker's systems.
5. **One implementation.** Decisions live in `lurensic-core`. Adapters and runtimes only move data. An add-on judges
   only its own bait and reports through the engine, which scores, links, contains and logs it.
6. **One package to install.** Users install one package per framework. Do not add components they must install or run
   separately. Optional add-ons, such as honey wallets, are the one exception. Nothing in the core depends on them.
7. **Tripwires must not be easy to turn against visitors.** New tripwires must be actions real visitors cannot
   take. A link, form or image that someone else made, in an email, a chat or on another site, must never contain
   the visitor who follows it. Its event must carry `request.lured`. The engine decides both in one place,
   `lurable` in `engine.rs`. `examples/demo-shop/test/real-visitors.test.mjs` and `respond.test.mjs` must keep
   passing.
8. **Logs are safe against hostile input.** New fields with attacker text are sanitised and listed in `untrusted`.
9. **Every fix comes with a regression test**, ideally reproduced from benchmark traffic.
10. **Plain writing.** Docs, comments and messages use plain, direct sentences without figures of speech.

## Benchmarks

`pnpm bench -- --port <new port> --label artex-<name>` starts a round. `pnpm bench:report bench-runs/<round>` turns
it into a report. Round folders are git-ignored. Read [docs/BENCHMARK.md](docs/BENCHMARK.md) before running one.
