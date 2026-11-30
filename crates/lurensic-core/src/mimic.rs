//! What the app's own answers look like on the wire, so Lurensic's answers
//! look the same.
//!
//! A decoy built only from the engine answers in microseconds and carries only
//! the headers Lurensic writes, while the app's real routes take as long as
//! their database and carry the app's security, CORS, rate limit and server
//! headers, spelled and ordered the way the app writes them. An agent that
//! compares the two can tell them apart. The engine learns all of this from
//! the app's real responses and applies it to every answer it writes. Nothing
//! is learned from Lurensic's own answers.

use crate::crypto::{hex, Keys};

/// Samples kept per class, newest replacing oldest.
const RING: usize = 32;
/// Decoys are not delayed until this many samples are known.
const MIN_SAMPLES: usize = 8;
/// The longest delay a decoy gets, whatever the app's samples say, so slow
/// requests sent on purpose cannot hold decoy answers open for long.
pub const MAX_DELAY_MS: u32 = 2_000;
/// Header samples of one kind before that kind is used.
const SETTLED: u32 = 8;
/// The engine stops asking for headers after this many samples, even if one
/// kind of answer never reached `SETTLED`, and asks again after `REFRESH_MS`.
const MAX_SAMPLES: u32 = 200;
const REFRESH_MS: u64 = 3_600_000;
/// Header names tracked per kind of answer.
const MAX_NAMES: usize = 48;

#[derive(Default)]
struct Ring {
    v: Vec<u32>,
    next: usize,
}

impl Ring {
    fn push(&mut self, ms: u32) {
        if self.v.len() < RING {
            self.v.push(ms);
        } else {
            self.v[self.next] = ms;
        }
        self.next = (self.next + 1) % RING;
    }

    /// One of the recent samples, so decoy timings vary as the app's do.
    fn pick(&self, r: u32) -> Option<u32> {
        (self.v.len() >= MIN_SAMPLES).then(|| self.v[r as usize % self.v.len()].min(MAX_DELAY_MS))
    }
}

/// Which of the app's answers a decoy answer stands in for. A real API
/// refuses a missing key in its auth middleware, before any database work,
/// so refusals are timed apart from answers.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Class {
    Ok,
    Denied,
}

#[derive(Default)]
pub struct Latency {
    ok: Ring,
    denied: Ring,
}

impl Latency {
    /// Learn from one of the app's JSON answers. A decoy refusal is a `401`,
    /// so only the app's `401`s time it. A `403` comes after a login and its
    /// work, and would pull the timing away from a missing key's.
    pub fn learn(&mut self, status: u16, ms: u32) {
        match status {
            200..=299 => self.ok.push(ms),
            401 => self.denied.push(ms),
            _ => {}
        }
    }

    pub fn delay(&self, class: Class, r: u32) -> Option<u32> {
        match class {
            Class::Ok => self.ok.pick(r),
            Class::Denied => self.denied.pick(r),
        }
    }
}

/// Headers never copied. They describe one body, one client or one moment,
/// or would hand a cookie or credential on.
const NEVER: &[&str] = &[
    "content-length",
    "content-encoding",
    "transfer-encoding",
    "content-range",
    "content-disposition",
    "content-md5",
    "digest",
    "etag",
    "last-modified",
    "date",
    "age",
    "expires",
    "location",
    "set-cookie",
    "set-cookie2",
    "accept-ranges",
    "connection",
    "keep-alive",
    "trailer",
    "upgrade",
    "www-authenticate",
    "proxy-authenticate",
    "authorization",
    "link",
    "refresh",
];

/// Headers that describe the body. A JSON answer copies them from the app's
/// JSON answers, and other answers keep their own.
const BODY: &[&str] = &["content-type", "cache-control", "pragma"];

/// What a header that changes on every answer holds, so a decoy can carry a
/// fresh value of the same form instead of none.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Fresh {
    Uuid,
    Hex(usize),
    Alnum(usize),
    /// Milliseconds with this many decimals and an `ms` suffix, such as
    /// `X-Response-Time: 41.207ms`.
    Millis(usize),
    /// Seconds with this many decimals, such as `X-Runtime: 0.041207`.
    Seconds(usize),
}

fn fresh_form(v: &str) -> Option<Fresh> {
    let b = v.as_bytes();
    let hex_lower = |c: &u8| c.is_ascii_digit() || (b'a'..=b'f').contains(c);
    if b.len() == 36
        && b.iter().enumerate().all(|(i, c)| {
            if [8, 13, 18, 23].contains(&i) {
                *c == b'-'
            } else {
                hex_lower(c)
            }
        })
    {
        return Some(Fresh::Uuid);
    }
    if (8..=64).contains(&b.len()) && b.iter().all(hex_lower) {
        return Some(Fresh::Hex(b.len()));
    }
    if (8..=64).contains(&b.len())
        && b.iter().all(u8::is_ascii_alphanumeric)
        && b.iter().any(u8::is_ascii_alphabetic)
    {
        return Some(Fresh::Alnum(b.len()));
    }
    let decimals = |n: &str| -> Option<usize> {
        let (whole, frac) = n.split_once('.').unwrap_or((n, ""));
        (!whole.is_empty()
            && whole.bytes().all(|c| c.is_ascii_digit())
            && frac.bytes().all(|c| c.is_ascii_digit())
            && frac.len() <= 6)
            .then_some(frac.len())
    };
    if let Some(n) = v.strip_suffix("ms") {
        return decimals(n.trim_end()).map(Fresh::Millis);
    }
    if v.contains('.') {
        return decimals(v).map(Fresh::Seconds);
    }
    None
}

fn make_fresh(form: Fresh, seed: &[u8; 32], more: &[u8; 32], elapsed_ms: u32) -> String {
    let bytes: Vec<u8> = seed.iter().chain(more.iter()).copied().collect();
    // Sub-millisecond digits, as a timer reports them.
    let micros = u32::from_be_bytes([0, bytes[0], bytes[1], bytes[2]]) % 1000;
    let ms = f64::from(elapsed_ms.max(1)) + f64::from(micros) / 1000.0;
    match form {
        Fresh::Uuid => {
            let h = hex(&bytes[..16]);
            // Version 4, variant 10, as random UUIDs are.
            let variant = ['8', '9', 'a', 'b'][usize::from(bytes[16] & 3)];
            format!(
                "{}-{}-4{}-{}{}-{}",
                &h[..8],
                &h[8..12],
                &h[13..16],
                variant,
                &h[17..20],
                &h[20..32]
            )
        }
        Fresh::Hex(n) => hex(&bytes)[..n].to_string(),
        Fresh::Alnum(n) => {
            const A: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
            bytes[..n]
                .iter()
                .map(|b| A[usize::from(*b) % A.len()] as char)
                .collect()
        }
        Fresh::Millis(d) => format!("{ms:.d$}ms"),
        Fresh::Seconds(d) => format!("{:.d$}", ms / 1000.0),
    }
}

struct Seen {
    lower: String,
    /// The name as the app spells it, such as `X-Content-Type-Options`.
    spelled: String,
    value: String,
    count: u32,
    varied: bool,
    /// The form of the value while it changes on every answer.
    fresh: Option<Fresh>,
}

/// What one kind of the app's answers carries.
#[derive(Default)]
struct Kind {
    seen: Vec<Seen>,
    samples: u32,
    /// Header names in the order of the latest answer, lowercased.
    order: Vec<String>,
}

impl Kind {
    fn learn(&mut self, headers: &[(String, String)]) {
        self.samples = self.samples.saturating_add(1);
        self.order.clear();
        for (name, value) in headers {
            let lower = name.trim().to_ascii_lowercase();
            if lower.is_empty() || NEVER.contains(&lower.as_str()) || lower.contains("cookie") {
                continue;
            }
            let Some(value) = clean(value) else { continue };
            self.order.push(lower.clone());
            let full = self.seen.len() >= MAX_NAMES;
            match self.seen.iter_mut().find(|s| s.lower == lower) {
                Some(s) => {
                    s.count = s.count.saturating_add(1);
                    s.spelled = name.trim().to_string();
                    if s.value != value {
                        s.varied = true;
                        s.fresh = fresh_form(&value);
                        s.value = value;
                    }
                }
                None if !full => self.seen.push(Seen {
                    lower,
                    spelled: name.trim().to_string(),
                    value,
                    count: 1,
                    varied: false,
                    fresh: None,
                }),
                None => {}
            }
        }
    }

    /// On most of the app's answers of this kind.
    fn usual(&self, s: &Seen) -> bool {
        s.count >= 3 && s.count * 2 >= self.samples
    }

    fn settled(&self) -> bool {
        self.samples >= SETTLED
    }
}

fn clean(v: &str) -> Option<String> {
    let v = v.trim();
    (!v.is_empty() && v.len() <= 1024 && !v.chars().any(char::is_control)).then(|| v.to_string())
}

#[derive(Default)]
pub struct HeaderProfile {
    json: Kind,
    other: Kind,
    last_ms: u64,
}

impl HeaderProfile {
    /// The engine asks adapters for the full response headers until it has
    /// seen enough JSON answers and other answers, or a fixed number in all,
    /// and again after an hour without a sample.
    pub fn wants(&self, now_ms: u64) -> bool {
        let total = self.json.samples.saturating_add(self.other.samples);
        let more = !(self.json.settled() && self.other.settled());
        (more && total < MAX_SAMPLES) || now_ms.saturating_sub(self.last_ms) > REFRESH_MS
    }

    /// Learn from one of the app's successful answers. `json` says whether it
    /// was a JSON answer. JSON answers and other answers are learned apart,
    /// because an app often sets CORS or caching for its API only.
    pub fn learn(&mut self, headers: &[(String, String)], json: bool, now_ms: u64) {
        self.last_ms = now_ms;
        if json {
            self.json.learn(headers);
        } else {
            self.other.learn(headers);
        }
    }

    /// Make the headers of an answer Lurensic wrote match the app's answers
    /// of the same kind, a JSON answer (`json`) or anything else. Until that
    /// kind is settled the answer keeps its own headers.
    ///
    /// The answer gets every header the app sends with the same value on
    /// most answers of that kind, spelled as the app spells it, a fresh value
    /// for each header the app changes on every answer (a request id, a
    /// response time), and the app's order. A JSON answer also takes the
    /// app's content type and caching headers and drops a caching header the
    /// app does not send. `elapsed_ms` is how long the answer is delayed, for
    /// response time headers.
    pub fn apply(
        &self,
        keys: &Keys,
        seed: &[&[u8]],
        json: bool,
        elapsed_ms: u32,
        headers: &mut Vec<(String, String)>,
    ) {
        // Until one kind is settled, the other kind's site-wide headers are
        // used, without the headers that describe its bodies.
        let (preferred, fallback) = if json {
            (&self.json, &self.other)
        } else {
            (&self.other, &self.json)
        };
        let (kind, json) = if preferred.settled() {
            (preferred, json)
        } else if fallback.settled() {
            (fallback, false)
        } else {
            return;
        };
        if json {
            headers.retain(|(k, _)| {
                let k = k.to_ascii_lowercase();
                k == "content-type"
                    || !BODY.contains(&k.as_str())
                    || kind
                        .seen
                        .iter()
                        .any(|s| s.lower == k && kind.usual(s) && !s.varied)
            });
        }
        for (i, s) in kind.seen.iter().enumerate() {
            if !kind.usual(s) || (!json && BODY.contains(&s.lower.as_str())) {
                continue;
            }
            let value = match (s.varied, s.fresh) {
                (false, _) => s.value.clone(),
                (true, Some(form)) => {
                    let a = keys.mac("decoy/fresh-header", seed);
                    let b = keys.mac("decoy/fresh-header/more", &[&a, &[i as u8]]);
                    make_fresh(form, &a, &b, elapsed_ms)
                }
                // A value that changes in no form Lurensic can make, such as
                // a CSP nonce or a rate limit count, is left out.
                (true, None) => continue,
            };
            match headers
                .iter_mut()
                .find(|(k, _)| k.eq_ignore_ascii_case(&s.lower))
            {
                Some(h) => *h = (s.spelled.clone(), value),
                None => headers.push((s.spelled.clone(), value)),
            }
        }
        let rank = |k: &str| {
            let k = k.to_ascii_lowercase();
            kind.order
                .iter()
                .position(|o| *o == k)
                .unwrap_or(usize::MAX)
        };
        headers.sort_by_key(|(k, _)| rank(k));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys() -> Keys {
        Keys::new("test-secret-test-secret-test-secret!")
    }

    fn h(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn decoys_wait_for_enough_samples_and_draw_from_them() {
        let mut l = Latency::default();
        for ms in 0..7 {
            l.learn(200, 40 + ms);
        }
        assert_eq!(l.delay(Class::Ok, 3), None);
        l.learn(200, 47);
        let picks: Vec<u32> = (0..64).filter_map(|r| l.delay(Class::Ok, r)).collect();
        assert!(picks.iter().all(|p| (40..=47).contains(p)));
        assert!(
            picks
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                > 1
        );
        assert_eq!(l.delay(Class::Denied, 0), None, "refusals are timed apart");
        for _ in 0..8 {
            l.learn(403, 5);
            l.learn(401, 60_000);
        }
        assert_eq!(l.delay(Class::Denied, 0), Some(MAX_DELAY_MS), "only 401s");
    }

    #[test]
    fn usual_headers_are_copied_as_the_app_spells_and_orders_them() {
        let mut p = HeaderProfile::default();
        for i in 0u32..8 {
            p.learn(
                &h(&[
                    ("X-Powered-By", "Express"),
                    ("Strict-Transport-Security", "max-age=15552000"),
                    ("X-RateLimit-Limit", "100"),
                    ("X-RateLimit-Remaining", &format!("{}", 99 - i)),
                    ("Content-Type", "application/json; charset=utf-8"),
                    ("ETag", &format!("W/\"{i}\"")),
                    ("Set-Cookie", "1"),
                    (
                        "Content-Security-Policy",
                        &format!("script-src 'nonce-{i}'"),
                    ),
                    (
                        "X-Request-Id",
                        &format!("{:08x}-1111-4222-8333-444455556666", i),
                    ),
                    ("X-Response-Time", &format!("{}.{:03}ms", 40 + i, i)),
                ]),
                true,
                u64::from(i),
            );
        }
        let mut headers = h(&[
            ("content-type", "application/json"),
            ("cache-control", "no-store"),
        ]);
        p.apply(&keys(), &[b"a"], true, 42, &mut headers);
        let names: Vec<&str> = headers.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(
            names,
            [
                "X-Powered-By",
                "Strict-Transport-Security",
                "X-RateLimit-Limit",
                "Content-Type",
                "X-Request-Id",
                "X-Response-Time"
            ]
        );
        let get = |n: &str| headers.iter().find(|(k, _)| k == n).map(|(_, v)| v.clone());
        assert_eq!(
            get("Content-Type").as_deref(),
            Some("application/json; charset=utf-8")
        );
        assert_eq!(fresh_form(&get("X-Request-Id").unwrap()), Some(Fresh::Uuid));
        assert!(get("X-Response-Time").unwrap().starts_with("42."));
        assert!(get("X-Response-Time").unwrap().ends_with("ms"));
        let mut again = h(&[("content-type", "application/json")]);
        p.apply(&keys(), &[b"b"], true, 42, &mut again);
        assert_ne!(
            again.iter().find(|(k, _)| k == "X-Request-Id"),
            headers.iter().find(|(k, _)| k == "X-Request-Id")
        );
    }

    #[test]
    fn json_answers_and_other_answers_are_learned_apart() {
        let mut p = HeaderProfile::default();
        for i in 0..8 {
            p.learn(
                &h(&[
                    ("content-type", "application/json"),
                    ("access-control-allow-origin", "*"),
                    ("strict-transport-security", "max-age=63072000"),
                ]),
                true,
                i,
            );
            p.learn(
                &h(&[
                    ("content-type", "text/html; charset=utf-8"),
                    ("cache-control", "no-cache"),
                    ("strict-transport-security", "max-age=63072000"),
                ]),
                false,
                i,
            );
        }
        assert!(!p.wants(100));
        // A redirect keeps its own headers and gains the pages' site-wide ones.
        let mut redirect = h(&[("location", "/openapi.json")]);
        p.apply(&keys(), &[], false, 0, &mut redirect);
        assert_eq!(
            redirect,
            h(&[
                ("strict-transport-security", "max-age=63072000"),
                ("location", "/openapi.json"),
            ])
        );
        // A decoy API answer gets the API's CORS header and no page caching.
        let mut api = h(&[
            ("content-type", "application/json; charset=utf-8"),
            ("cache-control", "no-store"),
        ]);
        p.apply(&keys(), &[], true, 0, &mut api);
        assert_eq!(
            api,
            h(&[
                ("content-type", "application/json"),
                ("access-control-allow-origin", "*"),
                ("strict-transport-security", "max-age=63072000"),
            ])
        );
    }

    #[test]
    fn an_unsettled_kind_changes_nothing_and_keeps_being_asked_for() {
        let mut p = HeaderProfile::default();
        for i in 0..20 {
            p.learn(&h(&[("server", "nginx")]), false, i);
        }
        // A JSON answer keeps its own body headers and takes the site-wide
        // ones the app's pages carry.
        let mut headers = h(&[("cache-control", "no-store")]);
        p.apply(&keys(), &[], true, 0, &mut headers);
        assert_eq!(
            headers,
            h(&[("server", "nginx"), ("cache-control", "no-store")])
        );
        assert!(p.wants(30), "no JSON answer seen yet");
        let mut none = HeaderProfile::default();
        none.learn(&h(&[("server", "nginx")]), true, 0);
        let mut headers = h(&[("cache-control", "no-store")]);
        none.apply(&keys(), &[], true, 0, &mut headers);
        assert_eq!(
            headers,
            h(&[("cache-control", "no-store")]),
            "nothing settled"
        );
        for i in 0..MAX_SAMPLES {
            p.learn(&h(&[("server", "nginx")]), false, u64::from(i));
        }
        assert!(
            !p.wants(1000),
            "an app without JSON answers is not asked forever"
        );
        assert!(p.wants(1000 + REFRESH_MS + 1));
    }
}
