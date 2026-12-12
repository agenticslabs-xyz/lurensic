//! A request body that no body parser read, reported by the host's adapter so
//! the doctor can say which parser is missing. The event is a setup warning.
//! It carries only a fixed kind, never anything the client sent, and has no
//! request, session or subject.

use lurensic_core::{verify_chain, Config, Engine, Mode};
use serde_json::Value;

const SECRET: &str = "lurensic-test-secret-0123456789abcdef0123";
const T0: u64 = 1_794_700_800_000;

fn engine(max_events_per_minute: u32) -> Engine {
    let cfg = Config {
        secret: SECRET.into(),
        mode: Mode::Protect,
        max_events_per_minute,
        ..Config::default()
    };
    Engine::new(cfg, T0, "test-1").expect("valid config").0
}

#[test]
fn each_known_kind_is_one_system_event_with_nothing_from_the_client() {
    let mut k = engine(100);
    for kind in ["json", "form", "text", "xml"] {
        let events = k
            .body_unread(kind, None, false, T0 + 1000)
            .expect("written")
            .0;
        assert_eq!(events.len(), 1);
        let ev: Value = serde_json::from_str(&events[0]).unwrap();
        assert_eq!(ev["rule"], "system.body_unread");
        assert_eq!(ev["type"], "system");
        assert_eq!(ev["severity"], "info");
        assert_eq!(ev["evidence"], serde_json::json!({ "body": kind }));
        for field in ["subject", "session", "source", "request"] {
            assert!(ev.get(field).is_none(), "{field} in {ev}");
        }
    }
}

#[test]
fn an_unknown_kind_writes_nothing() {
    let mut k = engine(100);
    for kind in [
        "",
        "JSON",
        "multipart",
        "application/json",
        "form\nfake",
        "json ",
    ] {
        assert!(
            k.body_unread(kind, None, false, T0 + 1000).is_none(),
            "{kind:?}"
        );
    }
}

#[test]
fn a_flood_of_events_never_drops_it_and_the_chain_holds() {
    let mut k = engine(1);
    let mut all = Vec::new();
    for kind in ["json", "form", "text", "xml"] {
        all.extend(
            k.body_unread(kind, None, false, T0 + 1000)
                .expect("system events are never dropped")
                .0,
        );
    }
    assert_eq!(all.len(), 4);
    let lines: Vec<&str> = all.iter().map(String::as_str).collect();
    assert!(verify_chain(&lines).is_ok());
}

fn probe(header: Option<String>) -> lurensic_core::Request {
    let mut headers = vec![(
        "user-agent".to_string(),
        "lurensic-doctor/0.8.0".to_string(),
    )];
    if let Some(h) = header {
        headers.push(("x-lurensic-doctor".into(), h));
    }
    lurensic_core::Request {
        now_ms: T0 + 1000,
        ip: "198.51.100.20".into(),
        method: "POST".into(),
        host: "shop.example.co.nz".into(),
        path: "/lurensic-doctor".into(),
        headers,
        ..lurensic_core::Request::default()
    }
}

#[test]
fn a_signed_doctor_probe_is_marked_and_logged_every_time() {
    let mut k = engine(100);
    let header = k.doctor_header("POST", "/lurensic-doctor", "", T0 + 1000);
    let signed = probe(Some(header));
    for _ in 0..3 {
        let (events, doctor) = k
            .body_unread("form", Some(&signed), true, T0 + 1000)
            .expect("every doctor probe is logged");
        assert!(doctor);
        let ev: Value = serde_json::from_str(&events[0]).unwrap();
        assert_eq!(
            ev["evidence"],
            serde_json::json!({ "body": "form", "doctor": true })
        );
        for field in ["subject", "session", "source", "request"] {
            assert!(ev.get(field).is_none(), "{field} in {ev}");
        }
    }
}

#[test]
fn an_unsigned_or_forged_probe_is_an_ordinary_body() {
    let mut k = engine(100);
    let forged = probe(Some(format!("v1.{}.{}", T0 + 1000, "0".repeat(32))));
    let plain = probe(None);
    for r in [&forged, &plain] {
        // Once the kind was reported, nothing more is written for it.
        assert!(k.body_unread("form", Some(r), true, T0 + 1000).is_none());
        let (events, doctor) = k.body_unread("form", Some(r), false, T0 + 1000).unwrap();
        assert!(!doctor);
        let ev: Value = serde_json::from_str(&events[0]).unwrap();
        assert_eq!(ev["evidence"], serde_json::json!({ "body": "form" }));
    }
}
