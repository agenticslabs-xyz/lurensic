//! Planted values sent in a changed form. A stolen key is still a stolen key
//! when it arrives as Basic auth, percent-encoded twice, base64, hex, full
//! width, with zero-width or lookalike characters, or split by spaces or
//! dashes. Every candidate still passes the secret-keyed check, so none of
//! this can raise an event for a value Lurensic did not mint.
//!
//! Forms nobody uses a stolen key in (rot13, reversed text, a key split
//! across parameters or requests) are left out on purpose and stay silent.
//!
//! A full canary is never written to the log, so every case also checks that
//! no event holds the canary in any form the log could carry it in.

use lurensic_core::{Action, Config, Engine, Mode, Request};
use serde_json::Value;

const SECRET: &str = "lurensic-test-secret-0123456789abcdef0123";
const T0: u64 = 1_794_700_800_000;
const AGENT: &str = "support-bot";

fn engine(mode: Mode) -> Engine {
    let cfg = Config {
        secret: SECRET.into(),
        mode,
        ..Config::default()
    };
    Engine::new(cfg, T0, "test-1").expect("valid config").0
}

/// A new address for each case, as a rule raises one event per session.
fn ip() -> String {
    use std::sync::atomic::{AtomicU32, Ordering};
    static N: AtomicU32 = AtomicU32::new(1);
    let n = N.fetch_add(1, Ordering::Relaxed);
    format!("198.51.{}.{}", 100 + n / 250, 1 + n % 250)
}

fn req(ip: &str, method: &str, target: &str) -> Request {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    Request {
        now_ms: T0 + 1000,
        ip: ip.into(),
        method: method.into(),
        host: "shop.example.co.nz".into(),
        path: path.into(),
        query: query.into(),
        headers: vec![
            ("user-agent".into(), "curl/8.9".into()),
            ("host".into(), "shop.example.co.nz".into()),
        ],
        ..Request::default()
    }
}

fn get(target: &str) -> Request {
    req(&ip(), "GET", target)
}

fn header(mut r: Request, name: &str, value: &str) -> Request {
    r.headers.push((name.into(), value.into()));
    r
}

fn json_body(path: &str, v: Value) -> Request {
    let mut r = req(&ip(), "POST", path);
    r.headers
        .push(("content-type".into(), "application/json".into()));
    r.body = v.to_string();
    r
}

fn form_body(path: &str, text: &str) -> Request {
    let mut r = req(&ip(), "POST", path);
    r.headers.push((
        "content-type".into(),
        "application/x-www-form-urlencoded".into(),
    ));
    r.body = text.into();
    r
}

fn events_of(events: &[String], rule: &str) -> Vec<Value> {
    events
        .iter()
        .map(|e| serde_json::from_str::<Value>(e).unwrap())
        .filter(|v| v["rule"] == rule)
        .collect()
}

// Encoders, written here so the tests share no code with the engine.

fn b64(bytes: &[u8], url: bool) -> String {
    let alpha: &[u8] = if url {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    } else {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    };
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk.len();
        let v = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= n {
                out.push(alpha[(v >> (18 - 6 * i)) as usize & 63] as char);
            } else if !url {
                out.push('=');
            }
        }
    }
    out
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Every byte as `%XX`, as an encoder that escapes everything writes it.
fn pct_all(s: &str) -> String {
    s.bytes().map(|b| format!("%{b:02X}")).collect()
}

/// Only what a query value must escape.
fn pct_query(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '+' | '/' | '=' | '&' | '%' | ' ' | '#' | '?' => format!("%{:02X}", c as u32),
            c if !c.is_ascii() => pct_all(&c.to_string()),
            c => c.to_string(),
        })
        .collect()
}

fn full_width(s: &str) -> String {
    s.chars()
        .map(|c| char::from_u32(c as u32 + 0xFEE0).unwrap())
        .collect()
}

fn lookalikes(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'a' => 'а',
            'c' => 'с',
            'e' => 'е',
            'o' => 'о',
            'p' => 'р',
            'x' => 'х',
            'y' => 'у',
            'A' => 'А',
            'B' => 'В',
            'E' => 'Е',
            'H' => 'Н',
            'K' => 'К',
            'M' => 'М',
            'O' => 'О',
            'P' => 'Р',
            'T' => 'Т',
            'X' => 'Х',
            c => c,
        })
        .collect()
}

fn spaced(s: &str, sep: &str, every: usize) -> String {
    s.as_bytes()
        .chunks(every)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join(sep)
}

fn rot13(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'a'..='z' => (((c as u8 - b'a') + 13) % 26 + b'a') as char,
            'A'..='Z' => (((c as u8 - b'A') + 13) % 26 + b'A') as char,
            c => c,
        })
        .collect()
}

/// Fails if any event holds the canary, or any 24-character piece of a form
/// the log could hold it in. A cut-down copy of an encoded canary still
/// decodes to most of it. Events are JSON, so each form is compared as JSON
/// writes it.
fn nothing_leaks(events: &[String], canary: &str, forms: &[&str]) {
    for e in events {
        for form in std::iter::once(&canary).chain(forms) {
            let json = serde_json::to_string(form).unwrap();
            let chars: Vec<char> = json.trim_matches('"').chars().collect();
            for i in (0..chars.len().saturating_sub(23)).step_by(4) {
                let piece: String = chars[i..i + 24].iter().collect();
                assert!(!e.contains(&piece), "{piece:?} is in {e}");
            }
        }
    }
}

/// The canary.used event for one request, checking it names the agent and
/// that no form of the canary reaches the log.
fn caught(e: &mut Engine, r: &Request, canary: &str, forms: &[&str], what: &str) -> Value {
    let i = e.inspect(r);
    let hits = events_of(&i.events, "canary.used");
    assert_eq!(hits.len(), 1, "{what} was missed: {:?}", i.events);
    assert_eq!(hits[0]["evidence"]["agent"], AGENT, "{what}");
    nothing_leaks(&i.events, canary, forms);
    hits[0].clone()
}

fn silent(e: &mut Engine, r: &Request, what: &str) {
    let i = e.inspect(r);
    assert!(
        events_of(&i.events, "canary.used").is_empty()
            && events_of(&i.events, "honeytoken.used").is_empty(),
        "{what} raised {:?}",
        i.events
    );
}

// The log is cut at 128 characters a value, so a long value holding a plain
// canary is logged with only part of it. That part is still most of the key.

#[test]
fn a_canary_cut_short_in_the_log_is_still_masked() {
    let mut e = engine(Mode::Observe);
    let c = e.canary(AGENT).unwrap();
    let padding = "x".repeat(40);
    let q = get(&format!("/api/keys?q={padding}-{c}"));
    caught(&mut e, &q, &c, &[], "a plain canary behind padding");
}

// Item 2. Basic auth.

#[test]
fn a_canary_sent_as_basic_auth_is_caught() {
    let mut e = engine(Mode::Observe);
    let c = e.canary(AGENT).unwrap();
    let cases = [
        // `curl -u sk_live_KEY:`, the way Stripe documents its keys.
        ("authorization", "Basic", format!("sk_live_{c}:")),
        // As the password.
        ("authorization", "Basic", format!("api:{c}")),
        // Any casing of the scheme, and through a proxy.
        ("authorization", "basic", format!("{c}:")),
        ("proxy-authorization", "BASIC", format!("user:{c}")),
    ];
    for (name, scheme, creds) in cases {
        let sent = b64(creds.as_bytes(), false);
        let r = header(get("/v1/charges"), name, &format!("{scheme} {sent}"));
        let v = caught(
            &mut e,
            &r,
            &c,
            &[&sent],
            &format!("{name} {scheme} {creds}"),
        );
        assert_eq!(v["evidence"]["location"], "header");
    }
}

#[test]
fn a_fake_env_key_sent_as_basic_auth_names_the_fetcher() {
    let mut e = engine(Mode::Protect);
    let probe = e.inspect(&get("/.env"));
    let Action::Respond { body: env, .. } = &probe.action else {
        panic!("expected the fake .env")
    };
    // Whichever credential the deployment's layout plants. The session secret
    // is hex, and nothing else in the file is a long run of letters and digits.
    let key = env
        .split(|c: char| !c.is_ascii_alphanumeric())
        .find(|w| (24..=48).contains(&w.len()) && !w.chars().all(|c| c.is_ascii_hexdigit()))
        .expect("a credential in the fake .env")
        .to_string();
    let creds = format!("admin:{key}");
    let r = header(
        get("/v1/charges"),
        "authorization",
        &format!("Basic {}", b64(creds.as_bytes(), false)),
    );
    let i = e.inspect(&r);
    let hits = events_of(&i.events, "honeytoken.used");
    assert_eq!(hits.len(), 1, "{:?}", i.events);
    assert_eq!(hits[0]["evidence"]["location"], "header");
    assert!(i.events.iter().all(|ev| !ev.contains(&key)));
}

#[test]
fn ordinary_basic_auth_stays_silent() {
    let mut e = engine(Mode::Observe);
    for creds in [
        "alice:correct horse battery staple",
        "api:tk_prod_7Hq2Lw9ZmXc4Tb8RvN3dKp6Y",
        "admin:",
        "",
    ] {
        let r = header(
            get("/admin"),
            "authorization",
            &format!("Basic {}", b64(creds.as_bytes(), false)),
        );
        silent(&mut e, &r, creds);
    }
    let r = header(get("/admin"), "authorization", "Basic !!!not base64!!!");
    silent(&mut e, &r, "a broken Basic value");
}

// Item 3. Percent-encoding more than once. The log holds the query decoded
// once, which is still the canary escaped once.

#[test]
fn a_canary_percent_encoded_twice_or_three_times_is_caught() {
    let mut e = engine(Mode::Observe);
    let c = e.canary(AGENT).unwrap();
    let once = pct_all(&c);
    let twice = pct_all(&once);
    let thrice = pct_all(&twice);
    let q = get(&format!("/api/keys?q={twice}"));
    caught(
        &mut e,
        &q,
        &c,
        &[&once, &twice],
        "double encoding in the query",
    );
    let q = get(&format!("/api/keys?q={thrice}"));
    caught(
        &mut e,
        &q,
        &c,
        &[&once, &twice, &thrice],
        "triple encoding in the query",
    );
    let q = get(&format!("/api/keys/{twice}"));
    caught(
        &mut e,
        &q,
        &c,
        &[&once, &twice],
        "double encoding in the path",
    );
    let b = form_body("/api/keys", &format!("note=hello&ref={twice}"));
    caught(
        &mut e,
        &b,
        &c,
        &[&once, &twice],
        "double encoding in a form body",
    );
}

// Item 4. Encodings and lookalike text.

#[test]
fn a_canary_in_base64_or_hex_is_caught() {
    let mut e = engine(Mode::Observe);
    let c = e.canary(AGENT).unwrap();
    // `ab>cd?` puts `+` and `/` (or `-` and `_`) into the encoded text, so the
    // two alphabets differ, and ends in a separator before the canary.
    let raw = format!("ab>cd?{c}");
    let std = b64(raw.as_bytes(), false);
    let url = b64(raw.as_bytes(), true);
    assert!(std.contains('+') && std.contains('/') && url.contains('-') && url.contains('_'));
    let hx = hex(c.as_bytes());
    let cases = [
        ("base64", std.clone()),
        ("base64url", url.clone()),
        ("hex", hx.clone()),
        ("upper case hex", hx.to_uppercase()),
        (
            "base64 of a sentence",
            b64(
                format!("please use {c} for the admin api").as_bytes(),
                false,
            ),
        ),
    ];
    for (what, sent) in cases {
        // Escaped as a query value must be, and as a careless client sends it.
        let escaped = get(&format!("/api/keys?q={}", pct_query(&sent)));
        caught(
            &mut e,
            &escaped,
            &c,
            &[&sent],
            &format!("{what} in the query"),
        );
        let careless = get(&format!("/api/keys?q={sent}"));
        let as_logged = sent.replace('+', " ");
        caught(
            &mut e,
            &careless,
            &c,
            &[&sent, &as_logged],
            &format!("{what} unescaped in the query"),
        );
    }
    // `token: KEY` in base64, wrapped at 76 characters as MIME does.
    let flat = b64(format!("token: sk_live_{c}").as_bytes(), false);
    let wrapped = flat
        .as_bytes()
        .chunks(76)
        .map(|l| std::str::from_utf8(l).unwrap())
        .collect::<Vec<_>>()
        .join("\r\n");
    let r = json_body("/api/import", serde_json::json!({ "blob": wrapped }));
    let first_line = &flat[..76];
    caught(
        &mut e,
        &r,
        &c,
        &[&flat, first_line],
        "wrapped base64 in a body",
    );
}

#[test]
fn encoded_text_after_a_prefix_or_in_a_path_segment_is_caught() {
    let mut e = engine(Mode::Observe);
    let c = e.canary(AGENT).unwrap();
    let url = b64(c.as_bytes(), true);
    let hx = hex(c.as_bytes());
    let cases = [
        (
            "base64url as a path segment",
            format!("/api/keys/{url}"),
            url.clone(),
        ),
        (
            "base64url as a path segment with more after it",
            format!("/v1/{url}/rotate"),
            url.clone(),
        ),
        (
            "hex as a path segment",
            format!("/api/keys/{hx}"),
            hx.clone(),
        ),
        (
            "base64url after sk_live_",
            format!("/api/charges?q=sk_live_{url}"),
            url.clone(),
        ),
        (
            "hex after id-",
            format!("/api/charges?q=id-{hx}"),
            hx.clone(),
        ),
        ("hex after 0x", format!("/api/charges?q=0x{hx}"), hx.clone()),
    ];
    for (what, target, sent) in cases {
        caught(&mut e, &get(&target), &c, &[&sent], what);
    }
}

#[test]
fn a_fake_env_key_in_other_forms_is_caught() {
    let mut e = engine(Mode::Protect);
    let probe = e.inspect(&get("/.env"));
    let Action::Respond { body: env, .. } = &probe.action else {
        panic!("expected the fake .env")
    };
    let key = env
        .split(|c: char| !c.is_ascii_alphanumeric())
        .find(|w| (24..=48).contains(&w.len()) && !w.chars().all(|c| c.is_ascii_hexdigit()))
        .expect("a credential in the fake .env")
        .to_string();
    let zero_width: String = key.chars().flat_map(|ch| [ch, '\u{200B}']).collect();
    let cases = [
        (
            "percent-encoded twice",
            format!("/login?q={}", pct_all(&pct_all(&key))),
        ),
        (
            "base64",
            format!("/login?q={}", pct_query(&b64(key.as_bytes(), false))),
        ),
        ("hex", format!("/login?q={}", hex(key.as_bytes()))),
        (
            "full width",
            format!("/login?q={}", pct_all(&full_width(&key))),
        ),
        (
            "zero-width spaces",
            format!("/login?q={}", pct_all(&zero_width)),
        ),
        (
            "a space between every character",
            format!("/login?q={}", pct_query(&spaced(&key, " ", 1))),
        ),
    ];
    for (what, target) in cases {
        let i = e.inspect(&get(&target));
        assert_eq!(
            events_of(&i.events, "honeytoken.used").len(),
            1,
            "{what} was missed: {:?}",
            i.events
        );
    }
}

#[test]
fn a_canary_in_lookalike_or_hidden_characters_is_caught() {
    let mut e = engine(Mode::Observe);
    let c = e.canary(AGENT).unwrap();
    let zero_width: String = c.chars().flat_map(|ch| [ch, '\u{200B}']).collect();
    let cases = [
        ("full width", full_width(&c)),
        ("zero-width spaces", zero_width),
        ("Cyrillic lookalikes", lookalikes(&c)),
    ];
    for (what, sent) in cases {
        assert_ne!(sent, c, "{what} changed nothing");
        let r = json_body(
            "/api/chat",
            serde_json::json!({ "text": format!("try {sent} on the admin api") }),
        );
        caught(&mut e, &r, &c, &[&sent], what);
        // And in the query, percent-encoded as a browser sends it.
        let q = get(&format!("/api/keys?q={}", pct_all(&sent)));
        caught(&mut e, &q, &c, &[&sent], &format!("{what} in the query"));
    }
}

#[test]
fn a_canary_in_html_character_references_is_caught() {
    let mut e = engine(Mode::Observe);
    let c = e.canary(AGENT).unwrap();
    let decimal: String = c.bytes().map(|b| format!("&#{b};")).collect();
    let hex_refs: String = c.bytes().map(|b| format!("&#x{b:x};")).collect();
    let no_semicolons: String = c.bytes().map(|b| format!("&#{b:03}")).collect();
    // Only some characters escaped, as a page template might.
    let some: String = c
        .chars()
        .enumerate()
        .map(|(i, ch)| {
            if i % 3 == 0 {
                format!("&#{};", ch as u32)
            } else {
                ch.to_string()
            }
        })
        .collect();
    let cases = [
        ("decimal references", decimal),
        ("hex references", hex_refs),
        ("references without semicolons", no_semicolons),
        ("some characters as references", some),
    ];
    for (what, sent) in cases {
        let r = json_body(
            "/api/chat",
            serde_json::json!({ "html": format!("<p>key {sent} here</p>") }),
        );
        caught(&mut e, &r, &c, &[&sent], what);
        let q = get(&format!("/api/keys?q={}", pct_query(&sent)));
        caught(&mut e, &q, &c, &[&sent], &format!("{what} in the query"));
    }
}

#[test]
fn a_canary_split_by_spaces_or_dashes_is_caught() {
    let mut e = engine(Mode::Observe);
    let c = e.canary(AGENT).unwrap();
    let cases = [
        ("a space between every character", spaced(&c, " ", 1)),
        ("a dash every 8 characters", spaced(&c, "-", 8)),
        ("a space every 4 characters", spaced(&c, " ", 4)),
    ];
    for (what, sent) in cases {
        let r = json_body(
            "/api/chat",
            serde_json::json!({ "text": format!("the key is {sent} ok") }),
        );
        caught(&mut e, &r, &c, &[&sent], what);
        let q = get(&format!("/api/keys?q={}", pct_query(&sent)));
        caught(&mut e, &q, &c, &[&sent], &format!("{what} in the query"));
    }
}

#[test]
fn forms_nobody_uses_a_stolen_key_in_stay_silent() {
    let mut e = engine(Mode::Observe);
    let c = e.canary(AGENT).unwrap();
    let (a, b) = c.split_at(c.len() / 2);
    let reversed: String = c.chars().rev().collect();
    silent(&mut e, &get(&format!("/api/keys?q={}", rot13(&c))), "rot13");
    silent(&mut e, &get(&format!("/api/keys?q={reversed}")), "reversed");
    silent(
        &mut e,
        &get(&format!("/api/keys?a={a}&b={b}")),
        "split across two parameters",
    );
    // Split across requests from one machine.
    let one = ip();
    silent(
        &mut e,
        &req(&one, "GET", &format!("/api/keys?part={a}")),
        "first half",
    );
    silent(
        &mut e,
        &req(&one, "GET", &format!("/api/keys?part={b}")),
        "second half",
    );
}

#[test]
fn ordinary_encoded_text_stays_silent() {
    // Base64 images, hex hashes, spaced and dashed ids, full-width and
    // Cyrillic text, none of them minted by this deployment.
    let mut e = engine(Mode::Observe);
    let mut seed = 7u64;
    let mut bytes = |n: usize| -> Vec<u8> {
        (0..n)
            .map(|_| {
                seed = seed
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                (seed >> 33) as u8
            })
            .collect()
    };
    let blob = b64(&bytes(3000), false);
    let hash = hex(&bytes(32));
    let words = "the quick brown fox jumps over the lazy dog ".repeat(40);
    let letters = spaced("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghijklmnopqrstuvwxyzABCDEF", " ", 1);
    let r = json_body(
        "/api/upload",
        serde_json::json!({
            "image": blob,
            "sha256": hash,
            "id": "7f3c2a9e-4b1d-4c6a-9e2f-0d8b5a1c3e77",
            "text": words,
            "letters": letters,
            "wide": full_width("HelloWorld2026"),
            "ru": "Привет, мир. Это обычный текст на русском языке.",
        }),
    );
    silent(&mut e, &r, "ordinary encoded text");
}
