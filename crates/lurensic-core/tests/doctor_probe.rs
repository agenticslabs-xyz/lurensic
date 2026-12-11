//! `lurensic doctor` signs its probes with the deployment secret. A signed
//! probe still logs the doctor's own two rules, a bait path and the decoy
//! description, marked as the doctor's, but they never score, and its 401,
//! 403 and 404 answers are not counted. So running the doctor any number of
//! times never flags or contains its machine, whatever the trigger or the
//! thresholds. Everything else on a signed request scores as usual, and a
//! tripwire still contains.

use lurensic_core::{Action, Config, Engine, Mode, Request, State, Trigger};
use serde_json::Value;

const SECRET: &str = "lurensic-test-secret-0123456789abcdef0123";
const OLD_SECRET: &str = "lurensic-test-old-secret-0123456789abcdef";
const T0: u64 = 1_794_700_800_000;
const MINUTE: u64 = 60_000;
const UA: &str = "lurensic-doctor/0.8.0";
const IP: &str = "198.51.100.20";

fn engine(tweak: impl FnOnce(&mut Config)) -> Engine {
    let mut cfg = Config {
        secret: SECRET.into(),
        mode: Mode::Protect,
        ..Config::default()
    };
    cfg.containment.enabled = true;
    tweak(&mut cfg);
    Engine::new(cfg, T0, "test-1").expect("valid config").0
}

/// The doctor's setup at its strictest: contain flagged sessions, and flag at
/// the score of one bait path.
fn strict() -> Engine {
    engine(|c| {
        c.containment.trigger = Trigger::Flagged;
        c.thresholds.flagged = 30;
        c.thresholds.suspicious = 10;
        c.spec_decoy = true;
    })
}

fn req(method: &str, target: &str, now: u64) -> Request {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    Request {
        now_ms: now,
        ip: IP.into(),
        method: method.into(),
        host: "shop.example.co.nz".into(),
        path: path.into(),
        query: query.into(),
        headers: vec![("user-agent".into(), UA.into())],
        ..Request::default()
    }
}

fn signed(e: &Engine, method: &str, target: &str, now: u64) -> Request {
    let mut r = req(method, target, now);
    r.headers
        .push(("x-lurensic-doctor".into(), header(e, method, target, now)));
    r
}

fn header(e: &Engine, method: &str, target: &str, now: u64) -> String {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    e.doctor_header(method, path, query, now)
}

fn with_header(mut r: Request, value: &str) -> Request {
    r.headers.push(("x-lurensic-doctor".into(), value.into()));
    r
}

fn events(list: &[String]) -> Vec<Value> {
    list.iter()
        .map(|e| serde_json::from_str(e).unwrap())
        .collect()
}

/// One doctor run: the home page, the two body probes, the fake .env and the
/// decoy description with three other common names. `answer` is what the app
/// says to everything Lurensic does not answer itself.
fn run(e: &mut Engine, now: u64, answer: u16, sign: bool) -> Vec<Value> {
    let spec = e.manifest()["decoys"]["spec_path"]
        .as_str()
        .unwrap()
        .to_string();
    let probes = [
        ("GET", "/".to_string()),
        ("POST", "/lurensic-doctor".to_string()),
        ("POST", "/lurensic-doctor".to_string()),
        ("GET", "/.env".to_string()),
        ("GET", spec),
        ("GET", "/openapi.json".to_string()),
        ("GET", "/swagger.json".to_string()),
        ("GET", "/api-docs".to_string()),
    ];
    let mut out = Vec::new();
    for (method, target) in probes {
        let r = if sign {
            signed(e, method, &target, now)
        } else {
            req(method, &target, now)
        };
        let i = e.inspect(&r);
        out.extend(events(&i.events));
        let mut answered = r;
        answered.status = match i.action {
            Action::Respond { status, .. } => status,
            _ => answer,
        };
        out.extend(events(&e.response(&answered).events));
    }
    out
}

#[test]
fn thirty_signed_runs_never_score_flag_or_contain() {
    for answer in [200, 401, 404] {
        let mut e = strict();
        let mut seen = Vec::new();
        for n in 0..30 {
            seen.extend(run(&mut e, T0 + 1000 + n * 2000, answer, true));
        }
        let last = e.inspect(&signed(&e, "GET", "/.env", T0 + MINUTE));
        assert_eq!(last.score, 0, "answer {answer}");
        assert_eq!(last.state, State::Clean, "answer {answer}");
        assert!(!last.contained, "answer {answer}");
        let rules: Vec<&str> = seen.iter().map(|e| e["rule"].as_str().unwrap()).collect();
        assert!(rules.contains(&"bait.path"), "{rules:?}");
        assert!(rules.contains(&"decoy.spec"), "{rules:?}");
        for ev in &seen {
            let rule = ev["rule"].as_str().unwrap();
            assert!(
                matches!(rule, "bait.path" | "decoy.spec"),
                "answer {answer} raised {rule}"
            );
            assert_eq!(ev["evidence"]["doctor"], true, "{ev}");
            assert_eq!(ev["session"]["score"], 0, "{ev}");
        }
    }
}

#[test]
fn the_same_runs_unsigned_are_contained() {
    for answer in [200, 401, 404] {
        let mut e = strict();
        for n in 0..30 {
            run(&mut e, T0 + 1000 + n * 2000, answer, false);
        }
        let last = e.inspect(&req("GET", "/", T0 + MINUTE));
        assert!(last.contained, "answer {answer}");
    }
}

#[test]
fn a_signed_request_still_scores_everything_else_and_a_tripwire_still_contains() {
    let mut e = engine(|_| {});
    let target = "/.env?q=1%27%20OR%20%271%27%3D%271";
    let i = e.inspect(&signed(&e, "GET", target, T0 + 1000));
    assert!(i.rules.contains(&"payload.sqli"), "{:?}", i.rules);
    assert!(i.score > 0, "the payload scores");

    // A planted key from the fake .env, used on a signed request.
    let env = match e.inspect(&req("GET", "/.env", T0 + 2000)).action {
        Action::Respond { body, .. } => body,
        other => panic!("expected the fake .env, got {other:?}"),
    };
    let key = env
        .lines()
        .find_map(|l| {
            let (name, value) = l.split_once('=')?;
            (!name.starts_with("STRIPE") && (name.contains("API_KEY") || name.ends_with("_TOKEN")))
                .then(|| value.to_string())
        })
        .expect("a planted key");
    let mut used = signed(&e, "GET", "/api/me", T0 + 3000);
    used.headers
        .push(("authorization".into(), format!("Bearer {key}")));
    let i = e.inspect(&used);
    assert!(i.rules.contains(&"honeytoken.used"), "{:?}", i.rules);
    assert!(i.contained, "a tripwire contains, signed or not");
}

#[test]
fn only_an_exact_fresh_signature_from_this_deployment_counts() {
    let now = T0 + 1000;
    let other = engine(|c| c.secret = "another-deployment-secret-0123456789abcdef".into());
    let e0 = engine(|_| {});
    let good = header(&e0, "GET", "/.env", now);
    let (ts, mac) = good.trim_start_matches("v1.").split_once('.').unwrap();
    let flipped = {
        let mut m = mac.to_string();
        let c = if m.ends_with('0') { '1' } else { '0' };
        m.pop();
        m.push(c);
        m
    };
    let bad = [
        header(&e0, "GET", "/.env.bak", now),
        header(&e0, "POST", "/.env", now),
        header(&e0, "GET", "/.env", now - 11 * MINUTE),
        header(&e0, "GET", "/.env", now + 11 * MINUTE),
        header(&other, "GET", "/.env", now),
        format!("v1.{ts}.{flipped}"),
        format!("v1.{ts}.{}", mac.to_uppercase()),
        format!("v2.{ts}.{mac}"),
        format!("v1.{ts}.{mac}.x"),
        format!("v1.{ts}.{}", &mac[..mac.len() - 1]),
        format!("v1.-{ts}.{mac}"),
        String::new(),
        "v1..".into(),
    ];
    for value in bad {
        let mut e = engine(|_| {});
        let i = e.inspect(&with_header(req("GET", "/.env", now), &value));
        assert!(i.score > 0, "{value:?} was taken as the doctor's");
    }
    let mut e = engine(|_| {});
    let i = e.inspect(&with_header(req("GET", "/.env", now), &good));
    assert_eq!(i.score, 0);
    // Clocks a few minutes apart still agree.
    let mut e = engine(|_| {});
    let i = e.inspect(&with_header(
        req("GET", "/.env", now),
        &header(&e0, "GET", "/.env", now - 9 * MINUTE),
    ));
    assert_eq!(i.score, 0);
}

#[test]
fn a_probe_signed_with_the_previous_secret_counts_during_rotation() {
    let now = T0 + 1000;
    let old = engine(|c| c.secret = OLD_SECRET.into());
    let value = header(&old, "GET", "/.env", now);
    let mut rotated = engine(|c| c.previous_secret = OLD_SECRET.into());
    assert_eq!(
        rotated
            .inspect(&with_header(req("GET", "/.env", now), &value))
            .score,
        0
    );
    let mut fresh = engine(|_| {});
    assert!(
        fresh
            .inspect(&with_header(req("GET", "/.env", now), &value))
            .score
            > 0
    );
}

#[test]
fn a_signed_probe_logs_its_events_on_every_run_even_after_unsigned_ones() {
    let mut e = engine(|c| c.spec_decoy = true);
    // A first run without the secret.
    let first = events(&e.inspect(&req("GET", "/.env", T0 + 1000)).events);
    assert_eq!(first.len(), 1);
    assert!(first[0]["evidence"].get("doctor").is_none());
    for n in 0..3 {
        let now = T0 + 2000 + n * 1000;
        let got = events(&e.inspect(&signed(&e, "GET", "/.env", now)).events);
        assert_eq!(got.len(), 1, "run {n}");
        assert_eq!(got[0]["rule"], "bait.path");
        assert_eq!(got[0]["evidence"]["doctor"], true);
        assert_eq!(
            got[0]["session"]["score"], 30,
            "the signed runs add nothing"
        );
    }
}

#[test]
fn signed_probes_never_extend_a_containment_but_an_attack_still_does() {
    let mut e = engine(|c| c.spec_decoy = true);
    // The developer tripped a decoy route while testing.
    let route = e.manifest()["decoys"]["routes"][0]
        .as_str()
        .unwrap()
        .to_string();
    assert!(e.inspect(&req("GET", &route, T0 + 1000)).contained);
    let until = |e: &mut Engine, now: u64| e.contained_list(now)[0].until_ms;
    let first = until(&mut e, T0 + 1000);
    for n in 1..=5 {
        let now = T0 + 1000 + n * MINUTE;
        e.inspect(&signed(&e, "GET", "/.env", now));
        assert_eq!(until(&mut e, now), first, "run {n} moved the expiry");
    }
    // Anything else it raises still starts the window again.
    let later = T0 + 10 * MINUTE;
    e.inspect(&req("GET", "/.git/config", later));
    assert!(until(&mut e, later) > first);
}
