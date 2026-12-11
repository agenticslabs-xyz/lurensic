//! JSON envelope API shared by the WebAssembly ABI and native tests.
//!
//! A request has the form `{"op": "<name>", "args": {...}}`. A response is
//! either `{"ok": true, "result": ...}` or
//! `{"ok": false, "error": {"code": "...", "message": "..."}}`.
//!
//! Using one envelope keeps the host ABI to four exported functions, so a new
//! language adapter needs very little code.

use crate::config::Config;
use crate::engine::{Engine, FetchRecord, Request, StoredEntry};
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Default)]
pub struct Runtime {
    engine: Option<Engine>,
}

#[derive(Deserialize)]
struct Envelope {
    op: String,
    #[serde(default)]
    args: Value,
}

#[derive(Deserialize)]
struct InitArgs {
    config: Config,
    #[serde(default)]
    now_ms: u64,
    #[serde(default)]
    instance: String,
}

#[derive(Deserialize)]
struct DecorateArgs {
    #[serde(default)]
    session: String,
    /// Request path of the page being decorated. It selects the pages that
    /// carry the bait comment.
    #[serde(default)]
    path: String,
    body: String,
}

#[derive(Deserialize)]
struct SealArgs {
    value: String,
}

#[derive(Deserialize)]
struct CanaryArgs {
    agent: String,
}

#[derive(Deserialize)]
struct VerifyArgs {
    request: Request,
    sealed: String,
    #[serde(default)]
    name: String,
}

#[derive(Deserialize)]
struct ContainedArgs {
    #[serde(default)]
    now_ms: u64,
}

#[derive(Deserialize)]
struct RestoreFetchesArgs {
    #[serde(default)]
    fetches: Vec<FetchRecord>,
    #[serde(default)]
    now_ms: u64,
}

#[derive(Deserialize)]
struct RestoreArgs {
    #[serde(default)]
    entries: Vec<StoredEntry>,
    #[serde(default)]
    now_ms: u64,
}

#[derive(Deserialize)]
struct DeriveArgs {
    label: String,
}

#[derive(Deserialize)]
struct DoctorHeaderArgs {
    method: String,
    path: String,
    #[serde(default)]
    query: String,
    #[serde(default)]
    now_ms: u64,
}

#[derive(Deserialize)]
struct BodyUnreadArgs {
    kind: String,
    /// The request, only to tell a signed doctor probe.
    #[serde(default)]
    request: Option<crate::engine::Request>,
    #[serde(default)]
    only_doctor: bool,
    #[serde(default)]
    now_ms: u64,
}

#[derive(Deserialize)]
struct ExtendArgs {
    #[serde(default)]
    env: Vec<(String, String)>,
}

#[derive(Deserialize)]
struct ReleaseArgs {
    /// An address, an IPv6 /64, or a source id.
    key: String,
}

fn ok(result: Value) -> String {
    json!({"ok": true, "result": result}).to_string()
}

fn err(code: &str, message: impl Into<String>) -> String {
    json!({"ok": false, "error": {"code": code, "message": message.into()}}).to_string()
}

fn parse<T: for<'de> Deserialize<'de>>(v: Value) -> Result<T, String> {
    serde_json::from_value(v).map_err(|e| err("invalid_args", e.to_string()))
}

impl Runtime {
    pub fn handle(&mut self, input: &[u8]) -> String {
        match self.dispatch(input) {
            Ok(s) | Err(s) => s,
        }
    }

    fn dispatch(&mut self, input: &[u8]) -> Result<String, String> {
        let env: Envelope =
            serde_json::from_slice(input).map_err(|e| err("invalid_request", e.to_string()))?;
        if env.op == "version" {
            return Ok(ok(
                json!({"version": crate::VERSION, "abi": crate::ABI_VERSION}),
            ));
        }
        if env.op == "init" {
            let args: InitArgs = parse(env.args)?;
            return match Engine::new(args.config, args.now_ms, &args.instance) {
                Ok((engine, events)) => {
                    let result = json!({"deployment": engine.deployment(), "mode": engine.mode(), "events": events});
                    self.engine = Some(engine);
                    Ok(ok(result))
                }
                Err(e) => Err(err(e.code, e.message)),
            };
        }
        let engine = self
            .engine
            .as_mut()
            .ok_or_else(|| err("not_initialised", "call init first"))?;
        let result = match env.op.as_str() {
            "inspect" => {
                let mut r: Request = parse(env.args)?;
                engine.resolve_client_ip(&mut r);
                json!(engine.inspect(&r))
            }
            "response" => {
                let mut r: Request = parse(env.args)?;
                engine.resolve_client_ip(&mut r);
                json!(engine.response(&r))
            }
            "decorate_html" => {
                let a: DecorateArgs = parse(env.args)?;
                json!({"body": engine.decorate_html(&a.session, &a.path, &a.body)})
            }
            "decorate_json" => {
                let a: DecorateArgs = parse(env.args)?;
                json!({"body": engine.decorate_json(&a.body)})
            }
            "seal" => {
                let a: SealArgs = parse(env.args)?;
                json!({"sealed": engine.seal(&a.value)})
            }
            "canary" => {
                let a: CanaryArgs = parse(env.args)?;
                let token = engine.canary(&a.agent).ok_or_else(|| {
                    err(
                        "invalid_args",
                        format!(
                            "an agent id must be 1 to {} bytes of UTF-8",
                            crate::tokens::CANARY_ID_MAX
                        ),
                    )
                })?;
                json!({"token": token, "style": engine.canary_style()})
            }
            "verify_sealed" => {
                let mut a: VerifyArgs = parse(env.args)?;
                engine.resolve_client_ip(&mut a.request);
                json!(engine.verify_sealed(&a.request, &a.sealed, &a.name))
            }
            "manifest" => engine.manifest(),
            "contained" => {
                let a: ContainedArgs = parse(env.args)?;
                json!({"entries": engine.contained_list(a.now_ms)})
            }
            "source" => {
                let mut r: Request = parse(env.args)?;
                engine.resolve_client_ip(&mut r);
                let (source, target) = engine.machine_of(&r);
                json!({"source": source, "target": target, "planted": engine.planted_files(&r)})
            }
            "restore_fetches" => {
                let a: RestoreFetchesArgs = parse(env.args)?;
                json!({"restored": engine.restore_fetches(&a.fetches, a.now_ms)})
            }
            "restore" => {
                let a: RestoreArgs = parse(env.args)?;
                json!({"restored": engine.restore(&a.entries, a.now_ms)})
            }
            "derive" => {
                let a: DeriveArgs = parse(env.args)?;
                if a.label.is_empty() || a.label.len() > 128 {
                    return Err(err("invalid_args", "a label must be 1 to 128 bytes"));
                }
                let (value, previous) = engine.derive(&a.label);
                json!({"value": value, "previous": previous})
            }
            "extend" => {
                let a: ExtendArgs = parse(env.args)?;
                engine.extend(a.env).map_err(|m| err("invalid_args", m))?;
                json!({"extended": true})
            }
            "note" => {
                let mut a: crate::engine::Note = parse(env.args)?;
                if let Some(r) = a.request.as_mut() {
                    engine.resolve_client_ip(r);
                }
                json!({"events": engine.note(a)})
            }
            "report" => {
                let a: crate::engine::Report = parse(env.args)?;
                json!(engine.report(a).map_err(|m| err("invalid_args", m))?)
            }
            "doctor_header" => {
                let a: DoctorHeaderArgs = parse(env.args)?;
                json!({"value": engine.doctor_header(&a.method, &a.path, &a.query, a.now_ms)})
            }
            "body_unread" => {
                let a: BodyUnreadArgs = parse(env.args)?;
                match engine.body_unread(&a.kind, a.request.as_ref(), a.only_doctor, a.now_ms) {
                    Some((events, doctor)) => {
                        json!({"written": true, "doctor": doctor, "events": events})
                    }
                    None => json!({"written": false, "doctor": false, "events": []}),
                }
            }
            "inspect_output" => {
                let a: crate::engine::Output = parse(env.args)?;
                json!(engine.inspect_output(a))
            }
            "release" => {
                let a: ReleaseArgs = parse(env.args)?;
                json!({"released": engine.release(&a.key)})
            }
            other => return Err(err("unknown_op", format!("unknown op `{other}`"))),
        };
        Ok(ok(result))
    }
}
