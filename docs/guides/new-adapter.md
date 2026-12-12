# Writing an adapter

An adapter brings Lurensic to a new language or framework. All detection, deception and containment logic lives in the
shared engine, so an adapter only moves data in and out. The Express adapter is a few hundred lines.

```mermaid
flowchart LR
    F["Framework request"] --> AD["Adapter<br/>maps request and response"]
    AD --> RT["Language runtime<br/>loads the WebAssembly engine,<br/>fails open, runs destinations and enforcers"]
    RT --> CORE["lurensic_core.wasm<br/>same file in every language"]
```

Two layers are needed per language.

1. **A runtime**, once per language, such as `@agenticslabs/lurensic` for Node. It loads `lurensic_core.wasm`, calls it
   through the JSON envelope ABI ([DESIGN section 4.1](../DESIGN.md#41-core-abi-v1)), fails open on every error and
   runs event destinations and enforcers off the request path. Python can use wasmtime, Go wazero, Java Chicory and .NET
   wasmtime.
2. **An adapter**, once per framework. It maps the framework's request and response to the runtime's calls.

Users install the adapter, which brings the runtime and the engine with it.

## The contract

For every request the adapter does the following.

1. **Inspect** before the application runs. Pass the method, host, path, raw query string, headers, body (as text,
   truncated) and the app's id for the sender as `subject` when the developer supplies a function for it. Pass
   the connection's raw peer address as `peer`. Let the engine resolve the client address from `peer` and the headers.
   Do not resolve it yourself unless the framework already does so safely. When the framework gives the socket's own
   address as well, pass it as `socket`, so the engine notices a proxy the configuration does not list.
2. **Act on the verdict.**
   - `action.type == "respond"` means Lurensic answers. Send its status, headers and body. Do not run the
     application. This covers decoys, bait files and containment.
   - `delay_ms` above zero means wait that long first (the tarpit).
   - Before the application reads the body, remove the fields named by the runtime's `ownFields()`. These are the
     decoy fields Lurensic added to forms and JSON, so the application never receives anything Lurensic added.
3. **Decorate** HTML and JSON response bodies when `decorate_html` or `decorate_json` is set, by calling
   `decorate_html` with the request path or `decorate_json`. Only full HTML documents and JSON objects with status 200.
4. **Capture** the application's own response when `capture` is set. After the response, pass to `response` its status,
   the headers `content-type`, `cache-control` and `location`, the presence of `set-cookie` and the original body
   before decoration. Always pass the status, even without a body. Pass `elapsed_ms`, how long the application took
   to answer, and zero when Lurensic answered. When the verdict sets `profile`, pass every response header as
   `profile_headers`, except the value of `set-cookie`. Decoy answers then match the application's timing and headers.
5. **Hand off** `events` to the destinations and `contain` entries to the enforcers, outside the request path.

Also provide `seal` and `verify` to the application, a kill switch (`LURENSIC_DISABLED`) and a way to read the
contained list and release a machine.

Frameworks built on the web-standard Request and Response API need no new runtime. Use `FetchGuard` from
`@agenticslabs/lurensic`, as the Hono adapter does in about 60 lines. It handles the request, the client address, the
store and the response decoration.

The runtime should offer the same provider-neutral enforcers as the Node runtime, a blocklist file, a signed webhook
and a callback, so a user installs one package and runs nothing else.

## Requests rejected by the framework

Attackers send broken bodies on purpose. If the framework's body parser rejects a request before the adapter runs,
still inspect it, with the raw body and `body_error` set to the parser's error type. The Express adapter does this with
an error handler that ships with the middleware.

## Bodies no parser has read

In a framework where body parsers are separate middleware, as in Express, a request can reach the adapter with its
body unread. Then call
`lurensic.bodyUnread(kind, advice, req)`. `kind` is `json`, `form`, `text` or `xml`. `advice` tells the user how to
mount that framework's parser. Lurensic logs it once per kind and writes a `system.body_unread` event, which the doctor
reads. Decide from the headers and the stream's state only. Never read the stream, so a route that reads its own raw
body still gets every byte.

## Tests every adapter must pass

Port the Express adapter's suites (`packages/express/test`). They cover the following.

- **Byte identity.** In observe mode every response is byte for byte the same as without Lurensic.
- **Fail open.** A broken configuration or an engine fault lets requests through.
- **Decoration.** Only full HTML documents and JSON objects are changed.
- **Seals.** A forged ID is rejected and reported.
- **Malformed bodies.** They are inspected and still answered.
- **Absolute-form targets.** `GET http://host/path` gets exactly the same response as `GET /path`.
- **Containment.** After a tripwire the application's handlers never run for that machine. A forged
  `CF-Connecting-IP` or `X-Forwarded-For` decides nothing.
- **Doctor.** `lurensic doctor` passes against a correct setup and never gets its own machine contained.
