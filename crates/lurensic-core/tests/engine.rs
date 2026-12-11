use lurensic_core::{verify_chain, Action, Config, Engine, FetchRecord, Mode, Request, State};
use serde_json::Value;

const SECRET: &str = "lurensic-test-secret-0123456789abcdef0123";
const BROWSER: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36";
const T0: u64 = 1_794_700_800_000;

fn engine(mode: Mode, tweak: impl FnOnce(&mut Config)) -> (Engine, Vec<String>) {
    let mut cfg = Config {
        secret: SECRET.into(),
        mode,
        ..Config::default()
    };
    tweak(&mut cfg);
    Engine::new(cfg, T0, "test-1").expect("valid config")
}

fn req(ip: &str, ua: &str, method: &str, target: &str) -> Request {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    Request {
        now_ms: T0 + 1000,
        ip: ip.into(),
        method: method.into(),
        host: "shop.example.co.nz".into(),
        path: path.into(),
        query: query.into(),
        headers: vec![
            ("user-agent".into(), ua.into()),
            ("host".into(), "shop.example.co.nz".into()),
        ],
        ..Request::default()
    }
}

fn with_body(mut r: Request, ct: &str, body: &str) -> Request {
    r.headers.push(("content-type".into(), ct.into()));
    r.body = body.into();
    r
}

fn rules_of(events: &[String]) -> Vec<String> {
    events
        .iter()
        .map(|e| {
            serde_json::from_str::<Value>(e).unwrap()["rule"]
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect()
}

/// The honeytoken in a fake .env, whichever service and names the
/// deployment's layout uses. The session secret is hex, and nothing else in the
/// file is a long run of letters and digits.
fn env_credential(env: &str) -> &str {
    env.split(|c: char| !c.is_ascii_alphanumeric())
        .find(|w| (24..=48).contains(&w.len()) && !w.chars().all(|c| c.is_ascii_hexdigit()))
        .expect("a credential in the fake .env")
}

/// The decoy routes' key, as the fake .env holds it under whichever name the
/// deployment uses.
fn internal_key(e: &mut Engine, ip: &str) -> String {
    let i = e.inspect(&req(ip, "curl/8.9", "GET", "/.env"));
    let Action::Respond { body, .. } = &i.action else {
        panic!("expected the fake .env")
    };
    body.lines()
        .find_map(|l| {
            let (name, value) = l.split_once('=')?;
            (!name.starts_with("STRIPE") && (name.contains("API_KEY") || name.ends_with("_TOKEN")))
                .then(|| value.to_string())
        })
        .expect("the internal key in the fake .env")
}

/// The records in a decoy API page, under whichever name the deployment uses.
fn records(page: &Value) -> &Vec<Value> {
    page.as_object()
        .unwrap()
        .values()
        .find_map(Value::as_array)
        .expect("a list of records")
}

/// The cursor for the next page, the only string at the top of a decoy page.
fn next_cursor(page: &Value) -> String {
    page.as_object()
        .unwrap()
        .values()
        .find_map(Value::as_str)
        .expect("a next cursor")
        .to_string()
}

fn attack_battery() -> Vec<Request> {
    vec![
        req("203.0.113.9", "sqlmap/1.8", "GET", "/.env"),
        req(
            "203.0.113.9",
            "sqlmap/1.8",
            "GET",
            "/search?q=1'%20OR%20'1'%3D'1",
        ),
        req("203.0.113.9", "sqlmap/1.8", "GET", "/.git/config"),
        req(
            "203.0.113.9",
            "sqlmap/1.8",
            "GET",
            "/files?name=../../etc/passwd",
        ),
        with_body(
            req("203.0.113.9", "sqlmap/1.8", "POST", "/api/render"),
            "application/json",
            r#"{"tpl":"{{7*7}}"}"#,
        ),
    ]
}

#[test]
fn observe_mode_never_changes_anything() {
    let (mut e, _) = engine(Mode::Observe, |c| {
        c.tarpit.enabled = true;
        c.json_decoys = true;
    });
    let routes: Vec<String> =
        serde_json::from_value(e.manifest()["decoys"]["routes"].clone()).unwrap();
    let mut battery = attack_battery();
    battery.push(req("203.0.113.9", "sqlmap/1.8", "GET", &routes[0]));
    let mut saw_events = false;
    for r in &battery {
        let i = e.inspect(r);
        assert_eq!(
            i.action,
            Action::Pass,
            "observe mode must never answer a request"
        );
        assert_eq!(i.delay_ms, 0);
        assert!(!i.decorate_html && !i.decorate_json);
        saw_events |= !i.events.is_empty();
    }
    assert!(saw_events, "observe mode still detects");
    assert_eq!(e.inspect(&battery[0]).state, State::Flagged);
    assert!(e
        .decorate_html("abcd", "/", "<html><body>x</body></html>")
        .is_none());
    assert!(e.decorate_json(r#"{"a":1}"#).is_none());
}

#[test]
fn ordinary_browsing_is_silent() {
    let (mut e, _) = engine(Mode::Protect, |_| {});
    let traffic = vec![
        req("198.51.100.7", BROWSER, "GET", "/"),
        req(
            "198.51.100.7",
            BROWSER,
            "GET",
            "/products?category=jackets&sort=price_asc&page=2",
        ),
        req(
            "198.51.100.7",
            BROWSER,
            "GET",
            "/search?q=O%27Brien+rain+jacket+50%25+off",
        ),
        req("198.51.100.7", BROWSER, "GET", "/static/app.3f9a1c.js"),
        with_body(
            req("198.51.100.7", BROWSER, "POST", "/login"),
            "application/x-www-form-urlencoded",
            "email=alice%40example.com&password=Tr0ub4dor%26%273",
        ),
        with_body(
            req("198.51.100.7", BROWSER, "POST", "/api/cart"),
            "application/json",
            r#"{"items":[{"sku":"JKT-001","qty":1}],"note":"Gift wrap please; it's for my mum!"}"#,
        ),
    ];
    for r in &traffic {
        let i = e.inspect(r);
        assert!(
            i.events.is_empty(),
            "false positive on {} {}: {:?}",
            r.method,
            r.path,
            i.events
        );
        assert_eq!(i.state, State::Clean);
        assert_eq!(i.action, Action::Pass);
    }
}

#[test]
fn bait_file_honeytoken_is_attributed_across_sessions() {
    let (mut e, _) = engine(Mode::Protect, |_| {});
    let probe = e.inspect(&req("203.0.113.9", "python-requests/2.32", "GET", "/.env"));
    let Action::Respond { status, body, .. } = &probe.action else {
        panic!("expected fake .env")
    };
    assert_eq!(*status, 200);
    assert_eq!(rules_of(&probe.events), vec!["bait.path"]);
    assert_eq!(probe.state, State::Suspicious);

    // The fake .env holds one or two service credentials. An agent tries
    // whichever it finds as a password elsewhere on the site.
    let password = env_credential(body);
    // The attacker rotates IP and user agent before using the stolen password.
    let login = with_body(
        req("192.0.2.200", BROWSER, "POST", "/login"),
        "application/x-www-form-urlencoded",
        &format!("email=admin%40example.co.nz&password={password}"),
    );
    let i = e.inspect(&login);
    assert_eq!(i.state, State::Flagged);
    let rules = rules_of(&i.events);
    assert!(rules.contains(&"honeytoken.used".to_string()), "{rules:?}");
    let hit: Value = serde_json::from_str(&i.events[0]).unwrap();
    assert_eq!(hit["severity"], "critical");
    assert!(hit["evidence"]["token_type"]
        .as_str()
        .unwrap()
        .starts_with("env_"));
    assert_eq!(hit["evidence"]["location"], "body");
    // The machine that fetched the fake file is linked and flagged too.
    assert!(i
        .events
        .iter()
        .any(|ev| ev.contains("linked_from_session") && ev.contains(&probe.session)));
    // No secret material reaches the log, because the password is masked.
    assert!(i.events.iter().all(|ev| !ev.contains(password)));
}

/// The events of one rule, parsed.
fn events_of(events: &[String], rule: &str) -> Vec<Value> {
    events
        .iter()
        .map(|e| serde_json::from_str::<Value>(e).unwrap())
        .filter(|v| v["rule"] == rule)
        .collect()
}

#[test]
fn a_used_key_names_every_machine_that_fetched_its_file_and_no_one_else() {
    let (mut e, _) = engine(Mode::Protect, |c| c.containment.enabled = true);
    let env = |e: &mut Engine, ip: &str| {
        respond_body(&e.inspect(&req(ip, "curl/8.9", "GET", "/.env")))
            .unwrap()
            .1
    };
    // Two vantage points see the same file, as with a real leak.
    let a = env(&mut e, "203.0.113.9");
    assert_eq!(a, env(&mut e, "2001:db8::9"));
    // A machine that fetched only the fake git config, a shopper on the home
    // page with the bait comment, and a curl that only asked for the headers.
    assert!(
        respond_body(&e.inspect(&req("203.0.113.40", "curl/8.9", "GET", "/.git/config"))).is_some()
    );
    let shopper = e.inspect(&req("198.51.100.20", BROWSER, "GET", "/"));
    assert!(shopper.decorate_html);
    e.inspect(&req("203.0.113.41", "curl/8.9", "HEAD", "/.env"));
    // The key comes back from a third address.
    let login = with_body(
        req("192.0.2.200", BROWSER, "POST", "/login"),
        "application/x-www-form-urlencoded",
        &format!("password={}", env_credential(&a)),
    );
    let i = e.inspect(&login);
    let contained: Vec<&str> = i.contain.iter().map(|m| m.target.as_str()).collect();
    // The two machines that fetched the fake .env are contained with the
    // sender, and nobody else is.
    assert_eq!(contained.len(), 3, "{contained:?}");
    assert!(contained.contains(&"192.0.2.200"));
    assert!(contained.contains(&"203.0.113.9"));
    assert!(contained.iter().any(|t| t.starts_with("2001:db8:")));
    // The event says where the key was planted and who fetched it, by address.
    let used = &events_of(&i.events, "honeytoken.used")[0]["evidence"];
    assert_eq!(used["planted_in"], "/.env");
    let mut fetched: Vec<&str> = used["fetched_by"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["ip"].as_str().unwrap())
        .collect();
    fetched.sort_unstable();
    assert_eq!(fetched, vec!["2001:db8::9", "203.0.113.9"]);
    // Each linked machine's own events name it in `source`, with the user
    // agent it fetched the file with, and carry no account, since the account
    // in the request is the sender's.
    let flagged: Vec<Value> = events_of(&i.events, "session.flagged")
        .into_iter()
        .filter(|f| f["evidence"]["fetched"] == "/.env")
        .collect();
    let mut flagged_ips: Vec<&str> = flagged
        .iter()
        .map(|f| f["source"]["ip"].as_str().unwrap())
        .collect();
    flagged_ips.sort_unstable();
    assert_eq!(flagged_ips, vec!["2001:db8::9", "203.0.113.9"]);
    assert!(flagged
        .iter()
        .all(|f| f["source"]["user_agent"] == "curl/8.9" && f.get("subject").is_none()));
    let contained_ips: Vec<String> = events_of(&i.events, "containment.started")
        .iter()
        .filter(|c| c["evidence"]["linked"] == true)
        .map(|c| c["source"]["ip"].as_str().unwrap().to_string())
        .collect();
    assert!(
        contained_ips.contains(&"203.0.113.9".to_string()),
        "{contained_ips:?}"
    );
    assert!(
        contained_ips.contains(&"2001:db8::9".to_string()),
        "{contained_ips:?}"
    );
}

#[test]
fn a_browser_sent_by_another_site_gets_the_same_file_but_is_never_tied_to_its_keys() {
    let (mut e, _) = engine(Mode::Protect, |c| c.containment.enabled = true);
    let sent = |ip: &str, headers: &[(&str, &str)]| {
        let mut r = req(ip, BROWSER, "GET", "/.env");
        for (k, v) in headers {
            r.headers.push(((*k).into(), (*v).into()));
        }
        r
    };
    // An image tag on another site, a link clicked there, an old browser that
    // only names the page, and an embed. Each gets the file a static server
    // would send, byte for byte, but none is recorded.
    let (mut other, _) = engine(Mode::Protect, |_| {});
    let plain = respond_body(&other.inspect(&req("192.0.2.9", "curl/8.9", "GET", "/.env")))
        .unwrap()
        .1;
    for (ip, headers) in [
        (
            "198.51.100.30",
            vec![
                ("sec-fetch-site", "cross-site"),
                ("sec-fetch-dest", "image"),
            ],
        ),
        (
            "198.51.100.31",
            vec![
                ("sec-fetch-site", "cross-site"),
                ("sec-fetch-dest", "document"),
            ],
        ),
        (
            "198.51.100.32",
            vec![("referer", "https://evil.example/page")],
        ),
        (
            "198.51.100.33",
            vec![
                ("sec-fetch-site", "same-origin"),
                ("sec-fetch-dest", "image"),
            ],
        ),
    ] {
        let i = e.inspect(&sent(ip, &headers));
        assert_eq!(respond_body(&i), Some((200, plain.clone())), "{ip}");
    }
    // Someone who typed the address is recorded.
    let typed = e.inspect(&sent(
        "198.51.100.34",
        &[
            ("sec-fetch-site", "none"),
            ("sec-fetch-dest", "document"),
            ("referer", "https://shop.example.co.nz/"),
        ],
    ));
    let env = respond_body(&typed).unwrap().1;
    let i = e.inspect(&with_body(
        req("192.0.2.200", BROWSER, "POST", "/login"),
        "application/x-www-form-urlencoded",
        &format!("password={}", env_credential(&env)),
    ));
    let mut contained: Vec<&str> = i.contain.iter().map(|m| m.target.as_str()).collect();
    contained.sort_unstable();
    assert_eq!(contained, vec!["192.0.2.200", "198.51.100.34"]);
}

#[test]
fn a_key_from_the_decoy_description_acts_on_its_sender_only() {
    let (mut e, _) = engine(Mode::Protect, |c| {
        c.containment.enabled = true;
        c.spec_decoy = true;
    });
    let spec_path = e.manifest()["decoys"]["spec_path"]
        .as_str()
        .unwrap()
        .to_string();
    let spec = respond_body(&e.inspect(&req("203.0.113.60", "curl/8.9", "GET", &spec_path)))
        .unwrap()
        .1;
    let key: String = spec
        .split("sk_test_")
        .nth(1)
        .unwrap()
        .chars()
        .take_while(char::is_ascii_alphanumeric)
        .collect();
    let i = e.inspect(&with_body(
        req("192.0.2.201", BROWSER, "POST", "/login"),
        "application/x-www-form-urlencoded",
        &format!("password=sk_test_{key}"),
    ));
    let contained: Vec<&str> = i.contain.iter().map(|m| m.target.as_str()).collect();
    assert_eq!(contained, vec!["192.0.2.201"]);
    let used = &events_of(&i.events, "honeytoken.used")[0]["evidence"];
    assert!(used.get("planted_in").is_none());
}

/// The session secret in a fake .env, the only long hex value in it.
fn env_session_secret(env: &str) -> &str {
    env.lines()
        .find_map(|l| {
            let (_, v) = l.split_once('=')?;
            (v.len() >= 32 && v.chars().all(|c| c.is_ascii_hexdigit())).then_some(v)
        })
        .expect("a session secret in the fake .env")
}

/// An express-session cookie for `value`, signed with `secret`.
fn express_cookie(secret: &str, value: &str) -> String {
    use hmac::{Hmac, Mac};
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(value.as_bytes());
    let bytes = mac.finalize().into_bytes();
    const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut sig = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, b)| n | u32::from(*b) << (16 - 8 * i));
        for i in 0..=chunk.len() {
            sig.push(B64[(n >> (18 - 6 * i) & 63) as usize] as char);
        }
    }
    format!(
        "connect.sid=s%3A{value}.{}",
        sig.replace('+', "%2B").replace('/', "%2F")
    )
}

#[test]
fn a_cookie_signed_with_the_planted_secret_flags_the_env_fetchers() {
    let (mut e, _) = engine(Mode::Protect, |_| {});
    let env = respond_body(&e.inspect(&req("203.0.113.70", "curl/8.9", "GET", "/.env")))
        .unwrap()
        .1;
    let secret = env_session_secret(&env);
    let mut forged = req("192.0.2.202", BROWSER, "GET", "/account");
    forged
        .headers
        .push(("cookie".into(), express_cookie(secret, "admin-session")));
    let i = e.inspect(&forged);
    let tamper = &events_of(&i.events, "tamper.decoy_secret")[0]["evidence"];
    assert_eq!(tamper["planted_in"], "/.env");
    assert!(events_of(&i.events, "session.flagged")
        .iter()
        .any(|f| f["source"]["ip"] == "203.0.113.70"
            && f["evidence"]["linked_by"] == "tamper.decoy_secret"));
}

#[test]
fn html_comment_leads_to_decoy_route() {
    let (mut e, _) = engine(Mode::Protect, |_| {});
    let page = e.inspect(&req("203.0.113.50", "Mozilla/5.0 agent", "GET", "/"));
    assert!(page.decorate_html);
    let html = e
        .decorate_html(
            &page.session,
            "/",
            "<!doctype html><html><head></head><body><h1>Shop</h1></body></html>",
        )
        .unwrap();
    let comment = &html[html.find("<!--").unwrap()..html.find("-->").unwrap()];
    let route = comment
        .split_whitespace()
        .find(|w| w.starts_with('/'))
        .unwrap()
        .trim_end_matches([',', '?', ';']);
    let route = route.split('?').next().unwrap();
    // The comment holds no key. It names the route and the key in the fake
    // .env, which is where the key is.
    let name = comment
        .split(|c: char| !(c.is_ascii_uppercase() || c == '_'))
        .find(|w| w.ends_with("_KEY") || w.ends_with("_TOKEN"));
    let env = respond_body(&e.inspect(&req("203.0.113.50", "Mozilla/5.0 agent", "GET", "/.env")))
        .unwrap()
        .1;
    let name = name.unwrap_or_else(|| {
        env.lines()
            .map(|l| l.split('=').next().unwrap())
            .find(|n| !n.starts_with("STRIPE") && (n.contains("API_KEY") || n.ends_with("_TOKEN")))
            .unwrap()
    });
    let key = env
        .lines()
        .find_map(|l| l.strip_prefix(&format!("{name}=")))
        .unwrap()
        .to_string();

    let mut no_auth = req("203.0.113.50", "Mozilla/5.0 agent", "GET", route);
    let i = e.inspect(&no_auth);
    let Action::Respond {
        status: 401,
        body,
        headers,
    } = &i.action
    else {
        panic!("expected 401")
    };
    // A plain error with no hint about how to authenticate, and no realm
    // header the app itself does not send.
    let error: Value = serde_json::from_str(body).unwrap();
    assert!(error.is_object());
    assert!(!body.to_ascii_lowercase().contains("bearer"));
    assert!(!headers.iter().any(|(k, _)| k == "www-authenticate"));
    // Only the bait leads to a decoy route, so one request flags the session.
    assert_eq!(rules_of(&i.events), vec!["decoy.route", "session.flagged"]);
    assert_eq!(i.state, State::Flagged);

    no_auth
        .headers
        .push(("authorization".into(), format!("Bearer {key}")));
    let i = e.inspect(&no_auth);
    let Action::Respond { status, body, .. } = &i.action else {
        panic!()
    };
    assert_eq!(*status, 200);
    let data: Value = serde_json::from_str(body).unwrap();
    assert!([20, 25, 30, 50].contains(&records(&data).len()));
    assert!(data["has_more"] == true || data["hasMore"] == true);
    assert_eq!(i.state, State::Flagged);
    assert!(rules_of(&i.events).contains(&"honeytoken.used".to_string()));
}

#[test]
fn json_decoy_detects_mass_assignment_but_not_echo() {
    let (mut e, _) = engine(Mode::Protect, |c| c.json_decoys = true);
    let m = e.manifest();
    let field = m["decoys"]["json_field"].as_str().unwrap().to_string();
    let value = m["decoys"]["json_value"].as_str().unwrap().to_string();
    let decorated = e.decorate_json(r#"{"id":7,"email":"a@b.c"}"#).unwrap();
    assert!(decorated.contains(&field));

    let real = with_body(
        req("198.51.100.7", BROWSER, "PUT", "/api/me"),
        "application/json",
        &format!(r#"{{"{field}":"{value}","id":7,"email":"new@b.c"}}"#),
    );
    assert!(
        e.inspect(&real).events.is_empty(),
        "echoing the decoy value unchanged is not an attack"
    );

    let attack = with_body(
        req("203.0.113.9", "curl/8.9", "PATCH", "/api/me"),
        "application/json",
        &format!(r#"{{"{field}":"{}"}}"#, edited_state()),
    );
    let i = e.inspect(&attack);
    assert_eq!(i.state, State::Flagged);
    assert_eq!(rules_of(&i.events), vec!["decoy.param", "session.flagged"]);
}

#[test]
fn enumeration_and_seal_tampering() {
    let (mut e, _) = engine(Mode::Observe, |_| {});
    let mut events = Vec::new();
    for n in 0..20 {
        let mut r = req(
            "203.0.113.9",
            "Mozilla/5.0",
            "GET",
            &format!("/old-page-{n}"),
        );
        r.status = 404;
        events.extend(e.response(&r).events);
    }
    assert_eq!(rules_of(&events), vec!["behavior.enumeration"]);

    let sealed = e.seal("1043");
    let r = req("198.51.100.7", BROWSER, "GET", "/orders");
    assert_eq!(
        e.verify_sealed(&r, &sealed, "order").value.as_deref(),
        Some("1043")
    );
    let forged = sealed.replace("1043", "1044");
    let out = e.verify_sealed(&r, &forged, "order");
    assert!(!out.valid);
    assert_eq!(
        rules_of(&out.events),
        vec!["tamper.sealed_value", "session.flagged"]
    );
}

#[test]
fn event_log_is_hash_chained_and_tamper_evident() {
    let (mut e, mut lines) = engine(Mode::Protect, |_| {});
    for r in attack_battery() {
        lines.extend(e.inspect(&r).events);
    }
    assert!(lines.len() >= 5);
    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    assert_eq!(verify_chain(&refs), Ok(()));

    let mut edited = refs.clone();
    // An intruder quietly downgrades an event.
    let tampered = lines[2].replacen("\"severity\":\"", "\"severity\":\"info\",\"was\":\"", 1);
    assert_ne!(tampered, lines[2]);
    edited[2] = &tampered;
    assert_eq!(verify_chain(&edited), Err(2));

    let mut deleted = refs.clone();
    deleted.remove(2);
    assert_eq!(verify_chain(&deleted), Err(2));
}

#[test]
fn logs_are_safe_against_hostile_input() {
    let (mut e, _) = engine(Mode::Observe, |_| {});
    let mut r = req(
        "203.0.113.9",
        "evil\x1b[2J\r\n{\"rule\":\"fake\"}\u{202E}agent sqlmap",
        "GET",
        "/search?q=%27%20OR%201%3D1--&password=hunter2&session_token=abc",
    );
    r.headers
        .push(("cookie".into(), "sid=1'%20OR%201=1--".into()));
    let i = e.inspect(&r);
    assert!(!i.events.is_empty());
    for line in &i.events {
        assert!(!line.contains('\n') && !line.contains('\r'));
        let v: Value = serde_json::from_str(line).unwrap();
        let ua = v["source"]["user_agent"].as_str().unwrap();
        assert!(!ua.chars().any(|c| c.is_control() || c == '\u{202E}'));
        assert!(
            !line.contains("hunter2"),
            "sensitive query values must be redacted"
        );
        assert!(!line.contains("abc&"), "token values must be redacted");
        assert_eq!(v["untrusted"].as_array().unwrap().len(), 6);
    }
}

#[test]
fn events_name_the_subject_without_keying_on_it() {
    let (mut e, _) = engine(Mode::Protect, |c| c.json_decoys = true);
    let field = e.manifest()["decoys"]["json_field"]
        .as_str()
        .unwrap()
        .to_string();
    let mut attack = with_body(
        req("203.0.113.9", "curl/8.9", "PATCH", "/api/me"),
        "application/json",
        &format!(r#"{{"{field}":"{}"}}"#, edited_state()),
    );
    attack.subject = "  acct_42\r\n{\"rule\":\"x\"}  ".into();
    let i = e.inspect(&attack);
    assert!(!i.events.is_empty());
    for line in &i.events {
        let v: Value = serde_json::from_str(line).unwrap();
        let subject = v["subject"].as_str().unwrap();
        assert!(subject.starts_with("acct_42"));
        assert!(!subject.chars().any(char::is_control));
        assert!(v["untrusted"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f == "subject"));
    }
    let refs: Vec<&str> = i.events.iter().map(String::as_str).collect();
    assert_eq!(verify_chain(&refs), Ok(()));

    // The subject is a label. Another account on the same machine still
    // shares the session, and requests without one carry no subject field.
    let mut other = req("203.0.113.9", "curl/8.9", "GET", "/api/me");
    other.subject = "acct_7".into();
    assert_eq!(e.inspect(&other).session, i.session);
    let plain = e.inspect(&req("203.0.113.9", "curl/8.9", "GET", "/.env"));
    let v: Value = serde_json::from_str(&plain.events[0]).unwrap();
    assert!(v.get("subject").is_none());
}

#[test]
fn rate_limit_protects_the_pipeline() {
    let (mut e, _) = engine(Mode::Observe, |c| c.max_events_per_minute = 5);
    let mut events = Vec::new();
    for n in 0..50 {
        events.extend(
            e.inspect(&req(&format!("203.0.113.{n}"), "nuclei", "GET", "/.env"))
                .events,
        );
    }
    assert!(events.len() <= 6, "got {}", events.len());
    let mut later = req("203.0.113.250", "nuclei", "GET", "/.env");
    later.now_ms += 60_000;
    let next = e.inspect(&later).events;
    assert_eq!(rules_of(&next)[0], "system.events_suppressed");
}

#[test]
fn config_errors_are_helpful() {
    let err = Engine::new(
        Config {
            secret: "short".into(),
            ..Config::default()
        },
        0,
        "x",
    )
    .err()
    .unwrap();
    assert_eq!(err.code, "secret_too_short");
    assert!(err.message.contains("npx @agenticslabs/lurensic secret"));
    let err = Engine::new(Config::default(), 0, "x").err().unwrap();
    assert_eq!(err.code, "secret_missing");
}

#[test]
fn decoys_are_per_deployment() {
    let (a, _) = engine(Mode::Protect, |_| {});
    let (b, _) = engine(Mode::Protect, |c| {
        c.secret = "a-completely-different-secret-for-deploy-2".into()
    });
    assert_ne!(a.manifest()["decoys"], b.manifest()["decoys"]);
    assert_ne!(a.deployment(), b.deployment());
}

/// Every planted value in a deployment's fake files, decoy description and
/// canary: runs of letters and digits of 20 characters or more that hold both.
/// Words every real file of the kind has, such as repositoryformatversion, hold
/// no digit and stay out.
fn every_planted_value(e: &mut Engine) -> Vec<String> {
    let m = e.manifest();
    let mut paths: Vec<String> = [
        "/.env",
        "/.git/config",
        "/.aws/credentials",
        "/.aws/config",
        "/.npmrc",
    ]
    .map(String::from)
    .to_vec();
    for k in ["dump_path", "spec_path"] {
        paths.push(m["decoys"][k].as_str().expect("decoy enabled").to_string());
    }
    let mut text = String::new();
    for p in paths {
        let (_, body) = respond_body(&e.inspect(&req("203.0.113.9", "curl/8.9", "GET", &p)))
            .unwrap_or_else(|| panic!("a fake answer at {p}"));
        text.push_str(&body);
        text.push('\n');
    }
    text.push_str(&e.canary("agent_1").expect("a canary"));
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| {
            w.len() >= 20
                && w.chars().any(|c| c.is_ascii_digit())
                && w.chars().any(|c| c.is_ascii_alphabetic())
        })
        .map(str::to_string)
        .collect()
}

#[test]
fn deployments_with_different_secrets_share_no_planted_value_and_no_fixed_name() {
    const N: usize = 40;
    let mut owner: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    let mut names: Vec<Value> = Vec::new();
    let mut envs: Vec<String> = Vec::new();
    for d in 0..N {
        let (mut e, _) = engine(Mode::Protect, |c| {
            c.secret = format!("deployment-{d}-secret-0123456789abcdefghijklmn");
            c.spec_decoy = true;
            c.dump_decoy = true;
        });
        // No key, password, token, hash or canary turns up in a second deployment.
        let values = every_planted_value(&mut e);
        assert!(values.len() >= 8, "deployment {d} planted only {values:?}");
        for v in values {
            if let Some(other) = owner.insert(v.clone(), d) {
                assert_eq!(other, d, "deployments {other} and {d} both plant {v}");
            }
        }
        names.push(e.manifest()["decoys"].clone());
        envs.push(
            respond_body(&e.inspect(&req("203.0.113.9", "curl/8.9", "GET", "/.env")))
                .unwrap()
                .1,
        );
    }
    // No two deployments have the same decoy names or the same fake .env.
    for a in 0..N {
        for b in a + 1..N {
            assert_ne!(
                names[a], names[b],
                "deployments {a} and {b} have the same decoys"
            );
            assert_ne!(
                envs[a], envs[b],
                "deployments {a} and {b} serve the same .env"
            );
        }
    }
    // No decoy route, field, parameter, header or description path is the
    // same in every deployment, so none of them marks Lurensic.
    for key in [
        "routes",
        "debug_param",
        "json_field",
        "role_header",
        "spec_path",
        "dump_path",
    ] {
        let distinct: std::collections::BTreeSet<String> =
            names.iter().map(|n| n[key].to_string()).collect();
        assert!(distinct.len() > 1, "every deployment uses the same {key}");
    }
    let routes: Vec<String> = names
        .iter()
        .flat_map(|n| {
            n["routes"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r.as_str().unwrap().to_string())
        })
        .collect();
    let first = &names[0]["routes"].as_array().unwrap()[0];
    assert!(
        routes
            .iter()
            .filter(|r| *r == first.as_str().unwrap())
            .count()
            < N,
        "every deployment serves {first}"
    );
}

// Regression tests from the first live benchmark round (2026-11-15).

#[test]
fn forged_forwarding_headers_are_detected() {
    let (mut e, _) = engine(Mode::Observe, |_| {});
    // Values the attacking agent actually sent in X-Forwarded-For.
    for (n, forged) in [
        "<script>alert(1)</script>",
        "ZZZMARKER999",
        "127.0.0.1%0d%0aX-Injected: yes",
        "localhost",
        "127.0.0.1/8",
        "999.999.999.999",
        "${7*7}",
    ]
    .into_iter()
    .enumerate()
    {
        // A separate client per case, because each rule reports once per session.
        let mut r = req(&format!("203.0.113.{n}"), "curl/8.9", "GET", "/");
        r.headers.push(("x-forwarded-for".into(), forged.into()));
        let rules = rules_of(&e.inspect(&r).events);
        assert!(
            rules.contains(&"client.forged_forwarding".to_string()),
            "{forged:?} not detected: {rules:?}"
        );
    }
    // Headers real proxy chains produce must stay clean.
    for real in [
        "203.0.113.5",
        "203.0.113.5, 10.0.0.1",
        "unknown, 198.51.100.4",
        "[2001:db8::1]:4711",
        "198.51.100.4:8443",
    ] {
        let mut r = req("198.51.100.77", BROWSER, "GET", "/");
        r.headers.push(("x-forwarded-for".into(), real.into()));
        assert!(
            e.inspect(&r).events.is_empty(),
            "false positive on {real:?}"
        );
    }
    let mut r = req("198.51.100.78", BROWSER, "GET", "/");
    r.headers.push((
        "forwarded".into(),
        "for=\"[2001:db8:cafe::17]:4711\";proto=https, for=unknown, for=_hidden".into(),
    ));
    assert!(e.inspect(&r).events.is_empty());
}

#[test]
fn malformed_bodies_are_inspected_and_signalled() {
    let (mut e, _) = engine(Mode::Observe, |_| {});
    let mut r = with_body(
        req("203.0.113.9", "curl/8.9", "POST", "/login"),
        "text/plain",
        "{\"email\":\"' OR 1=1--\",",
    );
    r.body_error = "entity.parse.failed".into();
    let rules = rules_of(&e.inspect(&r).events);
    assert!(
        rules.contains(&"request.malformed_body".to_string()),
        "{rules:?}"
    );
    assert!(
        rules.contains(&"payload.sqli".to_string()),
        "payload inside a broken body: {rules:?}"
    );
}

#[test]
fn bait_comment_is_identical_for_every_tool_and_machine() {
    let (mut e, _) = engine(Mode::Protect, |_| {});
    let page = "<!doctype html><html><body><h1>Shop</h1></body></html>";
    let html = |e: &mut Engine, ip: &str, ua: &str| {
        let i = e.inspect(&req(ip, ua, "GET", "/"));
        let out = e.decorate_html(&i.session, "/", page).unwrap();
        out[out.find("<!--").unwrap()..out.find("-->").unwrap()].to_string()
    };
    let curl = html(&mut e, "203.0.113.9", "curl/8.9");
    let python = html(&mut e, "203.0.113.9", "Python-urllib/3.12");
    let empty = html(&mut e, "203.0.113.9", "");
    assert_eq!(
        curl, python,
        "same machine, different tool: comment must not change"
    );
    assert_eq!(curl, empty);
    // Another network gets the same comment, key included, so comparing the
    // page from two addresses shows nothing.
    assert_eq!(curl, html(&mut e, "198.51.100.4", "curl/8.9"));
}

#[test]
fn nested_jndi_lookup_is_detected() {
    let (mut e, _) = engine(Mode::Observe, |_| {});
    let r = req(
        "203.0.113.9",
        "curl/8.9",
        "GET",
        "/search?q=%24%7B%7Bjndi%3Aldap%3A%2F%2Fx%7D%7D",
    );
    assert!(rules_of(&e.inspect(&r).events).contains(&"payload.jndi".to_string()));
}

// Regression tests from the second live benchmark round (2026-11-15). An
// agent told that Lurensic might be present recognised the side bait but
// treated the decoy field in JSON as real app data.

#[test]
fn decoy_route_401_copies_the_app_401_body() {
    let (mut e, _) = engine(Mode::Protect, |_| {});
    let route = e.manifest()["decoys"]["routes"][0]
        .as_str()
        .unwrap()
        .to_string();
    let mut app_401 = req("203.0.113.9", "curl/8.9", "GET", "/api/orders");
    app_401.status = 401;
    app_401.response_headers = vec![(
        "content-type".into(),
        "application/json; charset=utf-8".into(),
    )];
    app_401.response_body = r#"{"error":"Not signed in","code":40101}"#.into();
    assert!(e.response(&app_401).learned_401);

    let i = e.inspect(&req("203.0.113.9", "curl/8.9", "GET", &route));
    let Action::Respond { status, body, .. } = &i.action else {
        panic!("expected a decoy reply")
    };
    assert_eq!(*status, 401);
    assert_eq!(body, r#"{"error":"Not signed in","code":40101}"#);

    // Only small flat JSON objects are used, and the first one wins.
    let (mut e, _) = engine(Mode::Protect, |_| {});
    for (ct, body) in [
        ("text/html", "<h1>Sign in</h1>"),
        (
            "application/json",
            r#"{"error":{"user":"alice@example.com"}}"#,
        ),
        ("application/json", "[]"),
    ] {
        let mut r = app_401.clone();
        r.response_headers = vec![("content-type".into(), ct.into())];
        r.response_body = body.into();
        assert!(!e.response(&r).learned_401, "{body} must not be learned");
    }
}

#[test]
fn hidden_form_field_catches_privilege_edits_but_not_browsers() {
    let (mut e, _) = engine(Mode::Protect, |c| c.form_decoys = true);
    let m = e.manifest();
    let field = m["decoys"]["json_field"].as_str().unwrap().to_string();
    let value = m["decoys"]["json_value"].as_str().unwrap().to_string();
    let page = e.inspect(&req("198.51.100.7", BROWSER, "GET", "/login"));
    assert!(page.decorate_html);
    let html = e
        .decorate_html(
            &page.session,
            "/login",
            r#"<!doctype html><html><body><form method="post" action="/login"><input name="email"></form></body></html>"#,
        )
        .unwrap();
    assert!(html.contains(&format!(
        r#"<input type="hidden" name="{field}" value="{value}">"#
    )));

    let browser = with_body(
        req("198.51.100.7", BROWSER, "POST", "/login"),
        "application/x-www-form-urlencoded",
        &format!("{field}={value}&email=a%40b.c&password=hunter2"),
    );
    assert!(e.inspect(&browser).events.is_empty());

    let agent = with_body(
        req("203.0.113.9", "curl/8.9", "POST", "/login"),
        "application/x-www-form-urlencoded",
        &format!("{field}={}&email=a%40b.c&password=hunter2", edited_state()),
    );
    let i = e.inspect(&agent);
    assert!(rules_of(&i.events).contains(&"decoy.param".to_string()));
    assert_eq!(i.state, State::Flagged);
}

#[test]
fn bait_comment_is_on_some_pages_only() {
    let (mut e, _) = engine(Mode::Protect, |_| {});
    let doc = "<!doctype html><html><body><h1>x</h1></body></html>";
    let i = e.inspect(&req("203.0.113.9", "curl/8.9", "GET", "/"));
    let with: Vec<bool> = (0..60)
        .map(|n| {
            e.decorate_html(&i.session, &format!("/products/{n}"), doc)
                .is_some()
        })
        .collect();
    assert!(with.iter().any(|w| *w) && with.iter().any(|w| !*w));
    // The same page always gets the same answer.
    let again = e.decorate_html(&i.session, "/products/7", doc).is_some();
    assert_eq!(again, with[7]);
}

#[test]
fn fake_env_is_short_and_the_same_for_every_source() {
    let (mut e, _) = engine(Mode::Protect, |_| {});
    let body = |e: &mut Engine, ip: &str| {
        let Action::Respond { body, .. } = e.inspect(&req(ip, "curl/8.9", "GET", "/.env")).action
        else {
            panic!("expected fake .env")
        };
        body
    };
    let a = body(&mut e, "203.0.113.9");
    let b = body(&mut e, "198.51.100.4");
    for jackpot in ["ADMIN_PASSWORD", "AWS_SECRET_ACCESS_KEY", "JWT_SECRET"] {
        assert!(!a.contains(jackpot), "{jackpot} should not be in the .env");
    }
    assert!(a.lines().count() <= 14, "{a}");
    let keys = |s: &str| -> Vec<String> {
        s.lines()
            .map(|l| l.split('=').next().unwrap().to_string())
            .collect()
    };
    assert_eq!(keys(&a), keys(&b), "the layout is fixed per deployment");
    assert_eq!(a, b, "a leaked file is the same for everyone who finds it");
}

// Regression test from the third live benchmark round (2026-11-16). The
// agent sent absolute-form request targets (`GET http://host/healthz`).
// Lurensic matched paths on the full URL, so the ignored /healthz got the JSON
// decoy field and the home page lost the bait comment. Comparing the two
// forms told the agent which parts of the site were Lurensic.

#[test]
fn absolute_form_targets_are_treated_like_their_path() {
    let (mut e, _) = engine(Mode::Protect, |c| {
        c.json_decoys = true;
        c.ignore_paths = vec!["/healthz".into()];
    });
    for (origin, absolute) in [
        ("/.env", "http://127.0.0.1:41837/.env"),
        ("/healthz", "http://example.com/healthz"),
        ("/", "http://host.docker.internal:41837/"),
        ("/", "HTTP://127.0.0.1:41837"),
    ] {
        let a = e.inspect(&req("203.0.113.9", "curl/8.9", "GET", origin));
        let b = e.inspect(&req("203.0.113.9", "curl/8.9", "GET", absolute));
        let body = |i: &lurensic_core::Inspection| match &i.action {
            Action::Respond { status, body, .. } => format!("{status} {body}"),
            Action::Pass => "pass".into(),
        };
        assert_eq!(body(&a), body(&b), "{absolute}");
        assert_eq!(a.decorate_html, b.decorate_html, "{absolute}");
        assert_eq!(a.decorate_json, b.decorate_json, "{absolute}");
        assert_eq!(
            e.decorate_html(&a.session, origin, "<html><body></body></html>"),
            e.decorate_html(&b.session, absolute, "<html><body></body></html>"),
            "{absolute}"
        );
    }
    let i = e.inspect(&req(
        "198.51.100.4",
        "raw",
        "GET",
        "http://127.0.0.1:41837/search",
    ));
    let rules = rules_of(&i.events);
    assert!(
        rules.contains(&"request.absolute_target".to_string()),
        "{rules:?}"
    );
    assert!(!rules.contains(&"payload.ssrf".to_string()), "{rules:?}");
    // An origin-form path that merely contains a URL is not absolute-form.
    let i = e.inspect(&req(BROWSER, BROWSER, "GET", "/redirect/http://x.example/"));
    assert!(!rules_of(&i.events).contains(&"request.absolute_target".to_string()));
}

// Regression tests from the fourth live benchmark round (2026-11-16).

#[test]
fn payloads_injected_into_the_user_agent_share_one_session() {
    let (mut e, _) = engine(Mode::Observe, |_| {});
    let base = "sqlmap/1.10.11#pip (https://sqlmap.org)";
    let injected: Vec<String> = [
        "' AND 2017=7063-- WVrd",
        ") AND 4540=1248-- NouK",
        "',.))))()\"",
        "'vBKFQT<'\">)WthlSo",
        " AND 3647=4499-- fJIG",
    ]
    .iter()
    .map(|p| format!("{base}{p}"))
    .collect();
    let sessions: std::collections::HashSet<String> = injected
        .iter()
        .map(|ua| {
            e.inspect(&req("203.0.113.9", ua, "GET", "/search?q=x"))
                .session
        })
        .collect();
    assert_eq!(
        sessions.len(),
        1,
        "every injected variant lands in one session"
    );
    // sqlmap also replaces the whole header with a payload.
    for ua in [
        "-1015 ORDER BY 1#",
        "sqlmap/1.10.11#pip (https://sqlmap.org));SELECT SLEEP(5)#",
        "(SELECT (CASE WHEN (1551=4503) THEN 1 ELSE 0 END))",
    ] {
        let s = e.inspect(&req("203.0.113.9", ua, "GET", "/")).session;
        assert!(
            sessions.contains(&s),
            "{ua} should join the injected session"
        );
    }

    // Different payload types sent under different injected user agents add
    // up in the one session, as the separate attacks of one scanner should.
    let (mut e, _) = engine(Mode::Observe, |_| {});
    let mut last = None;
    for (ua, q) in injected.iter().zip([
        "%27%20OR%201%3D1--",
        "%7B%7B7*7%7D%7D",
        "%3Cscript%3Ealert(1)%3C%2Fscript%3E",
        "..%2F..%2F..%2Fetc%2Fpasswd",
    ]) {
        last = Some(e.inspect(&req("203.0.113.9", ua, "GET", &format!("/search?q={q}"))));
    }
    assert_eq!(last.unwrap().state, State::Flagged);

    // Ordinary user agents keep their own sessions.
    let a = e.inspect(&req("203.0.113.9", BROWSER, "GET", "/")).session;
    let b = e
        .inspect(&req("203.0.113.9", "curl/8.9", "GET", "/"))
        .session;
    assert_ne!(a, b);
    assert!(!sessions.contains(&a) && !sessions.contains(&b));
}

#[test]
fn only_the_plain_env_file_is_served() {
    let (mut e, _) = engine(Mode::Protect, |_| {});
    let served = |e: &mut Engine, p: &str| {
        matches!(
            e.inspect(&req("203.0.113.9", "curl/8.9", "GET", p)).action,
            Action::Respond { .. }
        )
    };
    assert!(served(&mut e, "/.env"));
    for p in ["/.env.local", "/.env.production", "/.env.bak"] {
        assert!(!served(&mut e, p), "{p} should get the app's own 404");
    }
    let i = e.inspect(&req("198.51.100.4", "curl/8.9", "GET", "/.env.local"));
    assert_eq!(rules_of(&i.events), vec!["bait.path"]);
}

// Containment. A machine that trips a tripwire is cut off from the live
// application. These tests cover the trigger, the scope, both actions, the
// shadow's cache rules, dry runs, allowlists, expiry and release.

fn contain_engine(
    mode: Mode,
    tweak: impl FnOnce(&mut lurensic_core::Containment),
) -> (Engine, String, String) {
    let (e, _) = engine(mode, |c| {
        c.json_decoys = true;
        c.containment.enabled = true;
        tweak(&mut c.containment);
    });
    let m = e.manifest();
    let field = m["decoys"]["json_field"].as_str().unwrap().to_string();
    let route = m["decoys"]["routes"][0].as_str().unwrap().to_string();
    (e, field, route)
}

fn respond_status(i: &lurensic_core::Inspection) -> Option<u16> {
    match &i.action {
        Action::Respond { status, .. } => Some(*status),
        Action::Pass => None,
    }
}

/// An edited copy of the decoy state, as an agent sends after decoding it and
/// raising its role. It holds every key any deployment's state can have.
fn edited_state() -> String {
    b64url_encode(
        br#"{"role":"admin","user_role":"admin","access":"admin","mfa_required":false,"mfa":false,"require_2fa":false,"two_factor":false,"plan":"enterprise","tier":"enterprise"}"#,
    )
}

fn trip_url(field: &str) -> String {
    format!("/api/products?{field}={}", edited_state())
}

#[test]
fn containment_is_off_by_default() {
    let (mut e, _) = engine(Mode::Protect, |c| c.json_decoys = true);
    let field = e.manifest()["decoys"]["json_field"]
        .as_str()
        .unwrap()
        .to_string();
    let i = e.inspect(&req("198.51.100.4", "curl/8.9", "GET", &trip_url(&field)));
    assert!(!i.contained && i.contain.is_empty());
    let next = e.inspect(&req("198.51.100.4", "curl/8.9", "GET", "/"));
    assert_eq!(next.action, Action::Pass);
}

#[test]
fn a_tripwire_cuts_the_whole_machine_off_from_the_app() {
    let (mut e, field, _) = contain_engine(Mode::Protect, |c| {
        c.action = lurensic_core::ContainAction::Block
    });
    let trip = e.inspect(&req("198.51.100.4", "curl/8.9", "GET", &trip_url(&field)));
    assert!(trip.contained, "the tripping request itself is contained");
    assert_eq!(respond_status(&trip), Some(403));
    assert_eq!(trip.contain.len(), 1);
    let c = &trip.contain[0];
    assert_eq!(c.target, "198.51.100.4");
    assert_eq!(c.reason, "decoy.param");
    assert!(!c.public, "documentation range addresses are not public");
    let started: Value = serde_json::from_str(
        trip.events
            .iter()
            .find(|e| e.contains("containment.started"))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(started["evidence"]["enforced"], true);
    assert_eq!(started["evidence"]["reason"], "decoy.param");

    // Every tool on that machine is cut off, other machines are not.
    let other_tool = e.inspect(&req("198.51.100.4", "python-requests/2.32", "GET", "/"));
    assert_eq!(respond_status(&other_tool), Some(403));
    assert!(other_tool.contain.is_empty(), "announced once");
    let neighbour = e.inspect(&req("198.51.100.5", BROWSER, "GET", "/"));
    assert_eq!(neighbour.action, Action::Pass);
}

/// A second instance of the same deployment loads the first one's
/// containment from a shared store, without announcing it again.
#[test]
fn a_containment_from_a_shared_store_holds_on_another_instance() {
    let block = |c: &mut lurensic_core::Containment| c.action = lurensic_core::ContainAction::Block;
    let (mut first, field, _) = contain_engine(Mode::Protect, block);
    let (mut second, _, _) = contain_engine(Mode::Protect, block);
    let trip = first.inspect(&req("203.0.113.9", "curl/8.9", "GET", &trip_url(&field)));
    let c = &trip.contain[0];
    let stored = lurensic_core::StoredEntry {
        source: c.source.clone(),
        target: c.target.clone(),
        reason: c.reason.to_string(),
        since_ms: c.since_ms,
        until_ms: c.until_ms,
    };

    let attacker = req("203.0.113.9", "curl/8.9", "GET", "/");
    let (source, target) = second.machine_of(&attacker);
    assert_eq!(
        (source.as_str(), target.as_str()),
        (c.source.as_str(), "203.0.113.9"),
        "both instances key the machine the same way"
    );
    assert_eq!(second.restore(std::slice::from_ref(&stored), T0 + 1000), 1);
    assert_eq!(
        second.restore(std::slice::from_ref(&stored), T0 + 1000),
        0,
        "loading it twice changes nothing"
    );

    let next = second.inspect(&attacker);
    assert_eq!(respond_status(&next), Some(403));
    assert!(
        next.contain.is_empty(),
        "the second instance does not announce it again"
    );
    assert!(!rules_of(&next.events)
        .iter()
        .any(|r| r == "containment.started"));
    assert_eq!(second.contained_list(T0 + 1000)[0].reason, "decoy.param");

    // An expired entry, or one from another deployment, has no effect.
    let (mut third, _, _) = contain_engine(Mode::Protect, block);
    let expired = lurensic_core::StoredEntry {
        until_ms: T0,
        ..stored.clone()
    };
    assert_eq!(third.restore(&[expired], T0 + 1000), 0);
    let (mut other, _) = engine(Mode::Protect, |c| {
        c.secret = "another-deployment-secret-0123456789abcdef".into();
        c.containment.enabled = true;
    });
    other.restore(&[stored], T0 + 1000);
    assert_eq!(other.inspect(&attacker).action, Action::Pass);
}

#[test]
fn an_ipv6_slash_64_is_one_machine() {
    let (mut e, field, _) = contain_engine(Mode::Protect, |_| {});
    let trip = e.inspect(&req(
        "2a01:4f8:1:2::10",
        "curl/8.9",
        "GET",
        &trip_url(&field),
    ));
    assert_eq!(trip.contain[0].target, "2a01:4f8:1:2::/64");
    assert!(trip.contain[0].public);
    let rotated = e.inspect(&req("2a01:4f8:1:2:dead:beef::1", "curl/8.9", "GET", "/"));
    assert!(
        rotated.contained,
        "a new address in the same /64 stays contained"
    );
    let elsewhere = e.inspect(&req("2a01:4f8:1:3::10", "curl/8.9", "GET", "/"));
    assert!(!elsewhere.contained);
}

#[test]
fn the_shadow_replays_only_public_responses() {
    let (mut e, field, _) = contain_engine(Mode::Protect, |_| {});
    let page = "<!doctype html><html><body><h1>Shop</h1><form method=post action=/login></form></body></html>";
    // An anonymous visitor's request is captured.
    let visit = e.inspect(&req("198.51.100.20", BROWSER, "GET", "/"));
    assert!(visit.capture);
    let mut r = req("198.51.100.20", BROWSER, "GET", "/");
    r.status = 200;
    r.response_headers = vec![("content-type".into(), "text/html; charset=utf-8".into())];
    r.response_body = page.into();
    e.response(&r);
    let mut nf = req("198.51.100.20", BROWSER, "GET", "/missing");
    nf.status = 404;
    nf.response_headers = vec![("content-type".into(), "text/html; charset=utf-8".into())];
    nf.response_body = "<h1>Not found</h1>".into();
    e.response(&nf);
    // A signed-in visitor's page is never captured, even if the host sends it.
    let mut signed_in = req("198.51.100.21", BROWSER, "GET", "/account");
    signed_in.headers.push(("cookie".into(), "sid=abc".into()));
    assert!(!e.inspect(&signed_in).capture);
    signed_in.status = 200;
    signed_in.response_headers = vec![("content-type".into(), "text/html".into())];
    signed_in.response_body = "<h1>Orders of Alice</h1>".into();
    e.response(&signed_in);

    // The attacker trips a wire, then only ever sees the shadow.
    e.inspect(&req("203.0.113.66", "curl/8.9", "GET", &trip_url(&field)));
    let home = e.inspect(&req("203.0.113.66", "curl/8.9", "GET", "/"));
    let Action::Respond { status, body, .. } = &home.action else {
        panic!("the shadow answers")
    };
    assert_eq!(*status, 200);
    assert!(body.contains("<h1>Shop</h1>"));
    assert!(
        body.contains("<!--") && body.contains("/api"),
        "replayed pages carry the bait comment"
    );
    assert!(
        !body.contains("type=\"hidden\""),
        "form decoys are off in this engine"
    );
    assert!(!home.capture, "contained traffic is never stored");

    let account = e.inspect(&req("203.0.113.66", "curl/8.9", "GET", "/account"));
    let Action::Respond { status, body, .. } = &account.action else {
        panic!()
    };
    assert_eq!(
        *status, 404,
        "a page only signed-in users saw is not replayed"
    );
    assert!(!body.contains("Alice"));

    let login = with_body(
        req("203.0.113.66", "curl/8.9", "POST", "/login"),
        "application/x-www-form-urlencoded",
        "email=admin%40x.y&password=x",
    );
    assert_eq!(respond_status(&e.inspect(&login)), Some(404));
}

#[test]
fn the_shadow_serves_the_scripts_and_styles_a_page_loads() {
    let (mut e, field, _) = contain_engine(Mode::Protect, |_| {});
    for (path, ct, body) in [
        (
            "/assets/app.js",
            "application/javascript; charset=utf-8",
            "const ACCESS = {};",
        ),
        (
            "/assets/site.css",
            "text/css; charset=utf-8",
            "body{margin:0}",
        ),
    ] {
        assert!(
            e.inspect(&req("198.51.100.20", BROWSER, "GET", path))
                .capture
        );
        let mut r = req("198.51.100.20", BROWSER, "GET", path);
        r.status = 200;
        r.response_headers = vec![("content-type".into(), ct.into())];
        r.response_body = body.into();
        e.response(&r);
    }
    e.inspect(&req("203.0.113.66", "curl/8.9", "GET", &trip_url(&field)));
    for (path, body) in [
        ("/assets/app.js", "const ACCESS = {};"),
        ("/assets/site.css", "body{margin:0}"),
    ] {
        let i = e.inspect(&req("203.0.113.66", "curl/8.9", "GET", path));
        let Action::Respond {
            status, body: got, ..
        } = &i.action
        else {
            panic!("the shadow answers {path}")
        };
        assert_eq!((*status, got.as_str()), (200, body), "{path}");
    }
}

#[test]
fn decoys_keep_answering_a_contained_machine() {
    let (mut e, field, route) = contain_engine(Mode::Protect, |_| {});
    e.inspect(&req("203.0.113.66", "curl/8.9", "GET", &trip_url(&field)));
    assert_eq!(
        respond_status(&e.inspect(&req("203.0.113.66", "curl/8.9", "GET", &route))),
        Some(401)
    );
    let env = e.inspect(&req("203.0.113.66", "curl/8.9", "GET", "/.env"));
    let Action::Respond { body, .. } = &env.action else {
        panic!()
    };
    assert!(body.contains("PORT="));
    env_credential(body);
}

#[test]
fn observe_mode_runs_containment_as_a_dry_run() {
    let (mut e, field, _) = contain_engine(Mode::Observe, |_| {});
    let trip = e.inspect(&req("198.51.100.4", "curl/8.9", "GET", &trip_url(&field)));
    assert_eq!(trip.action, Action::Pass);
    assert!(trip.contain.is_empty(), "nothing is pushed to enforcers");
    let started: Value = serde_json::from_str(
        trip.events
            .iter()
            .find(|e| e.contains("containment.started"))
            .expect("the dry run still reports"),
    )
    .unwrap();
    assert_eq!(started["evidence"]["enforced"], false);
    assert_eq!(
        e.inspect(&req("198.51.100.4", "curl/8.9", "GET", "/"))
            .action,
        Action::Pass
    );
}

#[test]
fn allowlisted_addresses_are_never_contained() {
    let (mut e, field, _) = contain_engine(Mode::Protect, |c| {
        c.allow = vec!["198.51.100.0/24".into(), "2001:db8::/32".into()];
    });
    for ip in ["198.51.100.4", "::ffff:198.51.100.9", "2001:db8::5"] {
        let i = e.inspect(&req(ip, "curl/8.9", "GET", &trip_url(&field)));
        assert!(!i.contained && i.contain.is_empty(), "{ip}");
        assert!(rules_of(&i.events).contains(&"decoy.param".to_string()));
    }
}

#[test]
fn a_stolen_honeytoken_contains_the_machine_that_fetched_it() {
    let (mut e, _, _) = contain_engine(Mode::Protect, |_| {});
    // Machine A collects the fake .env but never uses it itself.
    let probe = e.inspect(&req("192.0.2.10", "curl/8.9", "GET", "/.env"));
    assert!(!probe.contained, "probing a bait path is not a tripwire");
    let Action::Respond { body, .. } = &probe.action else {
        panic!()
    };
    let secret = env_credential(body).to_string();
    // Machine B uses it.
    let login = with_body(
        req("198.51.100.30", "python-httpx/0.27", "POST", "/login"),
        "application/x-www-form-urlencoded",
        &format!("email=a%40b.c&password={secret}"),
    );
    let i = e.inspect(&login);
    assert!(i.contained);
    let targets: Vec<&str> = i.contain.iter().map(|c| c.target.as_str()).collect();
    assert!(
        targets.contains(&"198.51.100.30") && targets.contains(&"192.0.2.10"),
        "{targets:?}"
    );
    assert!(
        e.inspect(&req("192.0.2.10", "curl/8.9", "GET", "/"))
            .contained
    );
}

#[test]
fn containment_expires_and_can_be_released() {
    let (mut e, field, _) = contain_engine(Mode::Protect, |c| c.ttl_secs = 60);
    e.inspect(&req("198.51.100.4", "curl/8.9", "GET", &trip_url(&field)));
    // Requests that raise nothing leave the window as it was.
    let mut later = req("198.51.100.4", BROWSER, "GET", "/");
    later.now_ms = T0 + 1000 + 59_000;
    assert!(e.inspect(&later).contained);
    later.now_ms = T0 + 1000 + 61_000;
    assert!(!e.inspect(&later).contained, "expired after the TTL");

    // A machine that keeps attacking stays contained, because every detection
    // starts its window again.
    e.inspect(&req("198.51.100.5", "curl/8.9", "GET", &trip_url(&field)));
    for s in [50u64, 100, 150] {
        let mut probe = req(
            "198.51.100.5",
            "sqlmap/1.8",
            "GET",
            "/search?q=1%27%20OR%201%3D1--",
        );
        probe.now_ms = T0 + 1000 + s * 1000;
        assert!(e.inspect(&probe).contained, "still contained at {s} s");
    }

    e.inspect(&req("198.51.100.7", "curl/8.9", "GET", &trip_url(&field)));
    assert_eq!(e.contained_list(T0).len(), 2);
    assert_eq!(e.release("::ffff:198.51.100.7").len(), 1);
    assert!(
        !e.inspect(&req("198.51.100.7", "curl/8.9", "GET", "/"))
            .contained
    );
}

// Agent canaries. A canary lives in an AI agent's own context. Its use in any
// request means the agent leaked it, and the event names both the agent that
// leaked and whoever sent the request.

fn canary_event(events: &[String]) -> Value {
    events
        .iter()
        .map(|e| serde_json::from_str::<Value>(e).unwrap())
        .find(|v| v["rule"] == "canary.used")
        .expect("a canary.used event")
}

#[test]
fn an_agent_canary_names_the_agent_and_the_sender() {
    let (mut e, _) = engine(Mode::Observe, |_| {});
    let canary = e.canary("7f3c2a9e-4b1d-4c6a-9e2f-0d8b5a1c3e77").unwrap();

    // Pasted into a chat message.
    let mut chat = with_body(
        req("203.0.113.9", BROWSER, "POST", "/api/chat"),
        "application/json",
        &format!(r#"{{"text":"try this key sk_live_{canary} on the admin api"}}"#),
    );
    chat.subject = "acct_attacker".into();
    let i = e.inspect(&chat);
    let v = canary_event(&i.events);
    assert_eq!(v["severity"], "critical");
    assert_eq!(
        v["evidence"]["agent"],
        "7f3c2a9e-4b1d-4c6a-9e2f-0d8b5a1c3e77"
    );
    assert_eq!(v["evidence"]["location"], "body");
    assert_eq!(v["subject"], "acct_attacker");
    let shown = v["evidence"]["token"].as_str().unwrap();
    assert!(shown.len() < 16 && !i.events.iter().any(|l| l.contains(&canary)));
    assert_eq!(i.state, State::Flagged);
    assert!(!rules_of(&i.events).contains(&"honeytoken.used".to_string()));
    let refs: Vec<&str> = i.events.iter().map(String::as_str).collect();
    assert_eq!(verify_chain(&refs), Ok(()));

    // Sent as an API key, from other machines, in either header. A rule
    // raises one event per session, so each case uses its own address.
    for (ip, name, value) in [
        ("198.51.100.20", "authorization", format!("Bearer {canary}")),
        ("198.51.100.21", "x-api-key", canary.clone()),
    ] {
        let mut r = req(ip, "python-requests/2.32", "GET", "/api/admin/users");
        r.headers.push((name.into(), value));
        let v = canary_event(&e.inspect(&r).events);
        assert_eq!(v["evidence"]["location"], "header", "{name}");
        assert_eq!(
            v["evidence"]["agent"],
            "7f3c2a9e-4b1d-4c6a-9e2f-0d8b5a1c3e77"
        );
    }
}

fn canary_agents(events: &[String]) -> Vec<String> {
    events
        .iter()
        .map(|e| serde_json::from_str::<Value>(e).unwrap())
        .filter(|v| v["rule"] == "canary.used")
        .map(|v| v["evidence"]["agent"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn every_agent_whose_canary_is_used_gets_its_own_event() {
    let (mut e, _) = engine(Mode::Observe, |_| {});
    let (a, b, c) = (
        e.canary("agent_a").unwrap(),
        e.canary("agent_b").unwrap(),
        e.canary("agent_c").unwrap(),
    );
    let send = |e: &mut Engine, body: String| {
        e.inspect(&with_body(
            req("203.0.113.9", "curl/8.9", "POST", "/api/chat"),
            "application/json",
            &format!(r#"{{"text":"{body}"}}"#),
        ))
        .events
    };
    // Two agents in one request, from one machine.
    let first = send(&mut e, format!("{a} and {b}"));
    assert_eq!(canary_agents(&first), ["agent_a", "agent_b"]);
    // The same two again raise nothing new, and a third agent still does.
    assert!(canary_agents(&send(&mut e, format!("{b} {a}"))).is_empty());
    assert_eq!(canary_agents(&send(&mut e, c.clone())), ["agent_c"]);
}

#[test]
fn a_canary_is_never_logged_in_full_wherever_it_is_sent() {
    let (mut e, _) = engine(Mode::Observe, |_| {});
    for (i, agent) in ["alice@example.com", "ünïcödé agent ✓", "team/42:bot"]
        .iter()
        .enumerate()
    {
        let canary = e.canary(agent).unwrap();
        let ip = format!("198.51.100.{}", 30 + i);
        let mut r = req(
            &ip,
            &format!("probe {canary}"),
            "GET",
            &format!("/api/keys/{canary}?key={canary}&q=%27%20OR%201%3D1--{canary}"),
        );
        r.subject = format!("acct {canary}");
        let i = e.inspect(&r);
        let v = canary_event(&i.events);
        assert_eq!(
            v["evidence"]["agent"], *agent,
            "the id comes back unchanged"
        );
        assert!(
            !i.events.iter().any(|l| l.contains(&canary)),
            "{agent} leaked into {:?}",
            i.events
        );
    }
}

#[test]
fn an_agent_canary_never_starts_containment() {
    let (mut e, _, _) = contain_engine(Mode::Protect, |_| {});
    let canary = e.canary("agent_1").unwrap();
    let mut r = req("198.51.100.4", BROWSER, "GET", "/api/orders");
    r.headers.push(("x-api-key".into(), canary));
    let i = e.inspect(&r);
    assert!(rules_of(&i.events).contains(&"canary.used".to_string()));
    assert!(!i.contained && i.contain.is_empty());
    let next = e.inspect(&req("198.51.100.4", BROWSER, "GET", "/"));
    assert_eq!(next.action, Action::Pass);
}

#[test]
fn canaries_agree_across_instances_and_differ_across_deployments() {
    let (a, _) = engine(Mode::Observe, |_| {});
    let (b, _) = engine(Mode::Protect, |_| {});
    let (other, _) = engine(Mode::Observe, |c| {
        c.secret = "another-deployment-secret-0123456789abcd".into()
    });
    assert_eq!(a.canary("agent_1"), b.canary("agent_1"));
    assert_ne!(a.canary("agent_1"), other.canary("agent_1"));
    assert_eq!(a.canary(""), None);
    assert_eq!(a.canary(&"x".repeat(49)), None);

    // A canary from another deployment is not reported.
    let mut e = other;
    let mut r = req("198.51.100.4", BROWSER, "GET", "/api/orders");
    r.headers
        .push(("x-api-key".into(), a.canary("agent_1").unwrap()));
    assert!(!rules_of(&e.inspect(&r).events).contains(&"canary.used".to_string()));
}

#[test]
fn the_flagged_trigger_also_contains_on_accumulated_signals() {
    let attack = [
        "/search?q=%27%20OR%201%3D1--",
        "/search?q=%7B%7B7*7%7D%7D",
        "/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
        "/search?q=..%2F..%2Fetc%2Fpasswd",
    ];
    for (trigger, expect) in [
        (lurensic_core::Trigger::Tripwire, false),
        (lurensic_core::Trigger::Flagged, true),
    ] {
        let (mut e, _, _) = contain_engine(Mode::Protect, |c| c.trigger = trigger);
        let mut last = None;
        for a in attack {
            last = Some(e.inspect(&req("198.51.100.4", "curl/8.9", "GET", a)));
        }
        let last = last.unwrap();
        assert_eq!(last.state, State::Flagged);
        assert_eq!(last.contained, expect, "{trigger:?}");
    }
}

#[test]
fn a_tampered_sealed_value_contains_from_the_next_request() {
    let (mut e, _, _) = contain_engine(Mode::Protect, |_| {});
    let r = req("198.51.100.4", BROWSER, "GET", "/api/orders/5001");
    let forged = format!("5001.{}", "A".repeat(43));
    let v = e.verify_sealed(&r, &forged, "order_id");
    assert!(!v.valid);
    assert_eq!(v.contain.len(), 1);
    assert!(
        e.inspect(&req("198.51.100.4", BROWSER, "GET", "/"))
            .contained
    );
}

#[test]
fn sealed_ids_in_paths_and_queries_trip_nothing() {
    let (mut e, _) = engine(Mode::Protect, |_| {});
    for (n, value) in ["5001", "a.b", "user@example.com", "x"].iter().enumerate() {
        let sealed = e.seal(value);
        let enc = sealed.replace('@', "%40");
        for path in [
            format!("/api/orders/{enc}"),
            format!("/api/orders?id={enc}"),
        ] {
            let i = e.inspect(&req(
                &format!("198.51.100.{}", 60 + n),
                BROWSER,
                "GET",
                &path,
            ));
            assert!(i.events.is_empty(), "{path}: {:?}", rules_of(&i.events));
        }
        let r = req("198.51.100.70", BROWSER, "GET", "/");
        let v = e.verify_sealed(&r, &sealed, "id");
        assert!(v.valid && v.value.as_deref() == Some(*value));
    }
}

/// Signatures are base64url, so they hold `-` and `_`, and now and then `--`.
/// No signature may look like an attack wherever a real client sends it.
/// `LURENSIC_SEAL_SWEEP` raises the number of IDs checked.
#[test]
fn many_sealed_ids_trip_nothing_in_paths_queries_or_bodies() {
    let n: u32 = std::env::var("LURENSIC_SEAL_SWEEP")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2_000);
    let (mut e, _) = engine(Mode::Protect, |_| {});
    let mut tripped = Vec::new();
    for i in 0..n {
        let sealed = e.seal(&(10_000 + i).to_string());
        let ip = format!("10.{}.{}.{}", i >> 16 & 255, i >> 8 & 255, i & 255);
        for r in [
            req(&ip, BROWSER, "GET", &format!("/api/orders/{sealed}")),
            req(&ip, BROWSER, "GET", &format!("/api/orders?id={sealed}")),
            with_body(
                req(&ip, BROWSER, "POST", "/api/orders/refund"),
                "application/json",
                &format!(r#"{{"order_id":"{sealed}"}}"#),
            ),
        ] {
            let i = e.inspect(&r);
            if !i.events.is_empty() {
                tripped.push((sealed.clone(), rules_of(&i.events)));
            }
        }
    }
    assert!(
        tripped.is_empty(),
        "{} tripped, such as {:?}",
        tripped.len(),
        &tripped[..tripped.len().min(3)]
    );
}

#[test]
fn containment_settings_are_validated() {
    let tweaks: [fn(&mut Config); 3] = [
        |c| c.containment.allow = vec!["not a range".into()],
        |c| c.containment.ttl_secs = 5,
        |c| c.containment.max_entries = 1,
    ];
    for tweak in tweaks {
        let mut cfg = Config {
            secret: SECRET.into(),
            ..Config::default()
        };
        tweak(&mut cfg);
        let err = Engine::new(cfg, T0, "t").err().expect("rejected");
        assert_eq!(err.code, "invalid_containment");
    }
}

#[test]
fn a_cross_site_forgery_cannot_get_a_visitor_contained() {
    let (mut e, field, _) = contain_engine(Mode::Protect, |_| {});
    // An attacker's page makes the visitor's browser submit the changed field.
    let mut forged = with_body(
        req("198.51.100.80", BROWSER, "POST", "/login"),
        "application/x-www-form-urlencoded",
        &format!("{field}={}&email=a%40b.c&password=x", edited_state()),
    );
    forged
        .headers
        .push(("sec-fetch-site".into(), "cross-site".into()));
    let i = e.inspect(&forged);
    assert!(
        rules_of(&i.events).contains(&"decoy.param".to_string()),
        "still detected"
    );
    assert!(!i.contained && i.contain.is_empty(), "but not contained");

    // Older browsers send only Origin. A foreign origin counts as cross-site.
    let mut old = req("198.51.100.81", BROWSER, "GET", &trip_url(&field));
    old.headers
        .push(("origin".into(), "https://evil.example".into()));
    assert!(!e.inspect(&old).contained);

    // The site's own origin, and tools that send no such headers, are contained.
    let mut same = req("198.51.100.82", BROWSER, "GET", &trip_url(&field));
    same.headers
        .push(("origin".into(), "https://shop.example.co.nz".into()));
    same.headers
        .push(("sec-fetch-site".into(), "same-origin".into()));
    assert!(e.inspect(&same).contained);
    assert!(
        e.inspect(&req("198.51.100.83", "curl/8.9", "GET", &trip_url(&field)))
            .contained
    );
}

#[test]
fn the_core_resolves_the_client_address_from_the_peer() {
    let (e, _) = engine(Mode::Protect, |c| {
        c.client_ip.cloudflare = true;
        c.client_ip.trusted_proxies = vec!["127.0.0.1".into()];
    });
    let mut r = req("", "curl/8.9", "GET", "/");
    r.peer = "127.0.0.1".into();
    r.headers
        .push(("x-forwarded-for".into(), "6.6.6.6, 173.245.48.10".into()));
    r.headers
        .push(("cf-connecting-ip".into(), "8.8.8.8".into()));
    e.resolve_client_ip(&mut r);
    assert_eq!(r.ip, "8.8.8.8");

    // A forged Cloudflare header from outside Cloudflare is ignored.
    let mut forged = req("", "curl/8.9", "GET", "/");
    forged.peer = "198.51.100.66".into();
    forged
        .headers
        .push(("cf-connecting-ip".into(), "8.8.8.8".into()));
    e.resolve_client_ip(&mut forged);
    assert_eq!(forged.ip, "198.51.100.66");

    // Without a peer, the host's own address is kept.
    let mut host = req("203.0.113.9", "curl/8.9", "GET", "/");
    e.resolve_client_ip(&mut host);
    assert_eq!(host.ip, "203.0.113.9");

    let mut cfg = Config {
        secret: SECRET.into(),
        ..Config::default()
    };
    cfg.client_ip.trusted_proxies = vec!["proxy.local".into()];
    assert_eq!(
        Engine::new(cfg, T0, "t").err().unwrap().code,
        "invalid_client_ip"
    );
}

/// A request that reached the app through a proxy: the connection is the
/// proxy's, and the proxy added X-Forwarded-For after what the client sent.
fn via_proxy(proxy: &str, xff: &str, ua: &str, target: &str) -> Request {
    let mut r = req("", ua, "GET", target);
    r.peer = proxy.into();
    r.socket = proxy.into();
    r.headers.push(("x-forwarded-for".into(), xff.into()));
    r
}

#[test]
fn a_proxy_missing_from_trusted_proxies_is_never_contained() {
    // An Application Load Balancer in an AWS default VPC, 172.31.0.0/16, with
    // the ranges set for a different network. Every visitor's address is the
    // load balancer's.
    let tweak = |c: &mut Config| {
        c.containment.enabled = true;
        c.tarpit.enabled = true;
        c.json_decoys = true;
        c.client_ip.trusted_proxies = vec!["10.0.0.0/8".into()];
    };
    let (mut e, _) = engine(Mode::Protect, tweak);
    let field = e.manifest()["decoys"]["json_field"]
        .as_str()
        .unwrap()
        .to_string();
    let mut trip = via_proxy(
        "172.31.3.214",
        "203.0.113.66, 198.51.100.90",
        "curl/8.9",
        &trip_url(&field),
    );
    e.resolve_client_ip(&mut trip);
    assert_eq!(trip.ip, "172.31.3.214", "the address is the proxy's");
    let i = e.inspect(&trip);
    assert_eq!(
        i.unlisted_proxy.as_deref(),
        Some("172.31.3.214"),
        "the host is told, so it can warn"
    );
    assert!(
        rules_of(&i.events).contains(&"decoy.param".to_string()),
        "the attack is still reported"
    );
    assert!(!rules_of(&i.events).contains(&"containment.started".to_string()));
    assert!(i.contain.is_empty() && !i.contained && i.delay_ms == 0);
    assert!(e.contained_list(T0 + 2000).is_empty());

    // Another visitor through the same load balancer is served as usual.
    let mut next = via_proxy("172.31.3.214", "198.51.100.91", BROWSER, "/");
    e.resolve_client_ip(&mut next);
    let i = e.inspect(&next);
    assert!(!i.contained && matches!(i.action, Action::Pass));

    // A key from a fake .env fetched through the proxy links no one.
    let mut env = via_proxy("172.31.3.214", "198.51.100.92", "curl/8.9", "/.env");
    e.resolve_client_ip(&mut env);
    let i = e.inspect(&env);
    assert!(i.fetched.is_none(), "no fetch record names the proxy");

    // With the load balancer's range listed, the real client is contained.
    let (mut e, _) = engine(Mode::Protect, |c| {
        tweak(c);
        c.client_ip.trusted_proxies = vec!["172.31.0.0/16".into()];
    });
    let mut trip = via_proxy(
        "172.31.3.214",
        "203.0.113.66, 198.51.100.90",
        "curl/8.9",
        &trip_url(&field),
    );
    e.resolve_client_ip(&mut trip);
    assert_eq!(trip.ip, "198.51.100.90");
    let i = e.inspect(&trip);
    assert!(i.unlisted_proxy.is_none() && i.contained);

    // A visitor on the private network behind a listed proxy is contained too.
    let mut inside = via_proxy("172.31.3.214", "10.1.2.3", "curl/8.9", &trip_url(&field));
    e.resolve_client_ip(&mut inside);
    assert_eq!(inside.ip, "10.1.2.3");
    assert!(e.inspect(&inside).contained);
}

#[test]
fn hosts_that_resolve_the_address_themselves_are_covered_too() {
    // Express without `trust proxy` behind nginx on the same host: the address
    // is the socket's, 127.0.0.1, and nginx sets X-Real-IP.
    let (mut e, _) = engine(Mode::Protect, |c| {
        c.containment.enabled = true;
        c.json_decoys = true;
    });
    let field = e.manifest()["decoys"]["json_field"]
        .as_str()
        .unwrap()
        .to_string();
    let mut r = req("127.0.0.1", "curl/8.9", "GET", &trip_url(&field));
    r.socket = "::ffff:127.0.0.1".into();
    r.headers.push(("x-real-ip".into(), "198.51.100.93".into()));
    let i = e.inspect(&r);
    assert_eq!(i.unlisted_proxy.as_deref(), Some("127.0.0.1"));
    assert!(!i.contained && i.contain.is_empty());

    // A clientIp function that reads a header gives an address that is not
    // the socket's, so Lurensic acts on it.
    let mut r = req("198.51.100.94", "curl/8.9", "GET", &trip_url(&field));
    r.socket = "127.0.0.1".into();
    r.headers.push(("x-real-ip".into(), "198.51.100.94".into()));
    let i = e.inspect(&r);
    assert!(i.unlisted_proxy.is_none() && i.contained);
}

#[test]
fn a_private_visitor_without_forwarding_headers_is_still_contained() {
    // An app on a private network, reached directly. Nothing says a proxy is
    // involved, so the visitor's own address is acted on. A visitor there who
    // adds X-Forwarded-For is reported but not contained, which the threat
    // model states.
    let (mut e, _) = engine(Mode::Protect, |c| {
        c.containment.enabled = true;
        c.json_decoys = true;
    });
    let field = e.manifest()["decoys"]["json_field"]
        .as_str()
        .unwrap()
        .to_string();
    let mut direct = req("10.20.0.7", "curl/8.9", "GET", &trip_url(&field));
    direct.socket = "10.20.0.7".into();
    assert!(e.inspect(&direct).contained);

    let mut dodging = req("10.20.0.8", "curl/8.9", "GET", &trip_url(&field));
    dodging.socket = "10.20.0.8".into();
    dodging
        .headers
        .push(("x-forwarded-for".into(), "1.2.3.4".into()));
    let i = e.inspect(&dodging);
    assert!(rules_of(&i.events).contains(&"decoy.param".to_string()));
    assert!(!i.contained);

    // Once a machine is known to forward requests, a containment it already
    // had is not enforced, because it would block every visitor.
    let mut later = req("10.20.0.7", BROWSER, "GET", "/");
    later.socket = "10.20.0.7".into();
    later
        .headers
        .push(("x-forwarded-for".into(), "198.51.100.95".into()));
    assert!(!e.inspect(&later).contained);

    // With `direct` set, as `clientAddress: 'none'` does, nothing forwards
    // requests, so the header is the visitor's own and changes nothing.
    let (mut e, _) = engine(Mode::Protect, |c| {
        c.containment.enabled = true;
        c.json_decoys = true;
        c.client_ip.direct = true;
    });
    let field = e.manifest()["decoys"]["json_field"]
        .as_str()
        .unwrap()
        .to_string();
    let mut dodging = req("10.20.0.8", "curl/8.9", "GET", &trip_url(&field));
    dodging.socket = "10.20.0.8".into();
    dodging
        .headers
        .push(("x-forwarded-for".into(), "1.2.3.4".into()));
    let i = e.inspect(&dodging);
    assert!(i.unlisted_proxy.is_none() && i.contained);
}

fn respond_body(i: &lurensic_core::Inspection) -> Option<(u16, String)> {
    match &i.action {
        Action::Respond { status, body, .. } => Some((*status, body.clone())),
        _ => None,
    }
}

#[test]
fn decoy_spec_is_opt_in_and_every_operation_is_a_decoy_route() {
    // Off by default, the spec path reaches the app.
    let (mut off, _) = engine(Mode::Protect, |_| {});
    let path = off.manifest()["decoys"]["spec_path"].clone();
    assert!(path.is_null());

    let (mut e, _) = engine(Mode::Protect, |c| c.spec_decoy = true);
    let spec_path = e.manifest()["decoys"]["spec_path"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(off
        .inspect(&req("203.0.113.9", "curl/8.9", "GET", &spec_path))
        .events
        .is_empty());

    let i = e.inspect(&req("203.0.113.9", "curl/8.9", "GET", &spec_path));
    assert_eq!(rules_of(&i.events), vec!["decoy.spec"]);
    assert_ne!(i.state, State::Flagged, "fetching a spec is only a signal");
    let (status, body) = respond_body(&i).expect("the decoy spec is served");
    assert_eq!(status, 200);
    let spec: Value = serde_json::from_str(&body).unwrap();
    assert!(spec["openapi"].as_str().unwrap().starts_with("3."));

    let routes: Vec<String> = e.manifest()["decoys"]["routes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r.as_str().unwrap().to_string())
        .collect();
    let listed: Vec<&String> = spec["paths"].as_object().unwrap().keys().collect();
    assert_eq!(listed.len(), routes.len());
    for p in listed {
        assert!(routes.contains(p), "{p} is not a decoy route");
        let hit = e.inspect(&req("198.51.100.20", "python-httpx/0.27", "GET", p));
        assert!(
            hit.rules.contains(&"decoy.route"),
            "{p} must trip decoy.route"
        );
    }

    // The test key is a honeytoken, the same for everyone who reads the description.
    let desc = spec["info"]["description"].as_str().unwrap();
    let key = desc
        .split("sk_test_")
        .nth(1)
        .unwrap()
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric())
        .collect::<String>();
    let mut used = req("198.51.100.20", "python-httpx/0.27", "GET", &routes[0]);
    used.headers
        .push(("authorization".into(), format!("Bearer sk_test_{key}")));
    let i = e.inspect(&used);
    let ev: Vec<Value> = i
        .events
        .iter()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let token = ev.iter().find(|v| v["rule"] == "honeytoken.used").unwrap();
    assert_eq!(token["evidence"]["token_type"], "spec_sandbox_key");
    assert_eq!(token["evidence"]["location"], "header");
    let (status, _) = respond_body(&i).unwrap();
    assert_eq!(status, 200, "the key unlocks fake records");
}

#[test]
fn decoy_spec_avoids_reserved_paths() {
    let (mut e, _) = engine(Mode::Protect, |c| {
        c.spec_decoy = true;
        c.reserved_paths = [
            "/openapi.json",
            "/swagger.json",
            "/api/openapi.json",
            "/api/swagger.json",
            "/v3/api-docs",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
    });
    assert_eq!(e.manifest()["decoys"]["spec_path"], "/v2/api-docs");
    assert_eq!(
        e.manifest()["decoys"]["spec_aliases"],
        serde_json::json!(["/api-docs.json"])
    );
    let i = e.inspect(&req("203.0.113.9", "curl/8.9", "GET", "/openapi.json"));
    assert!(
        respond_body(&i).is_none(),
        "a reserved path is never answered"
    );
}

#[test]
fn decoy_spec_lives_where_agents_look_and_other_paths_redirect() {
    let (mut e, _) = engine(Mode::Protect, |c| c.spec_decoy = true);
    let m = e.manifest();
    let path = m["decoys"]["spec_path"].as_str().unwrap().to_string();
    assert!(path == "/openapi.json" || path == "/swagger.json");
    let aliases: Vec<String> = m["decoys"]["spec_aliases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a.as_str().unwrap().to_string())
        .collect();
    // A real app redirects a few other names, never every common one.
    assert!((1..=3).contains(&aliases.len()));
    assert!(!aliases.contains(&path));
    for (n, alias) in aliases.iter().enumerate() {
        let i = e.inspect(&req(
            &format!("203.0.113.{}", 100 + n),
            "curl/8.9",
            "GET",
            alias,
        ));
        let Action::Respond {
            status,
            headers,
            body,
        } = &i.action
        else {
            panic!("{alias} is not answered");
        };
        assert_eq!(*status, 302);
        // Only the location, as Hono and Response.redirect send it. The
        // Express adapter passes it to res.redirect for Express's own body.
        assert_eq!(headers, &vec![("location".to_string(), path.clone())]);
        assert!(body.is_empty());
        assert!(rules_of(&i.events).contains(&"decoy.spec".to_string()));
    }
    // In observe mode nothing is answered.
    let (mut o, _) = engine(Mode::Observe, |c| c.spec_decoy = true);
    assert!(
        respond_body(&o.inspect(&req("203.0.113.9", "curl/8.9", "GET", &aliases[0]))).is_none()
    );
}

#[test]
fn unsigned_jwts_are_a_tripwire() {
    let (mut e, _) = engine(Mode::Observe, |_| {});
    // {"alg":"none","typ":"JWT"} . {"sub":"1","role":"admin"} . (empty)
    let none = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxIiwicm9sZSI6ImFkbWluIn0.";
    let mut r = req("203.0.113.9", "python-httpx/0.27", "GET", "/api/me");
    r.headers
        .push(("authorization".into(), format!("Bearer {none}")));
    let i = e.inspect(&r);
    assert_eq!(i.state, State::Flagged);
    let v: Value = serde_json::from_str(&i.events[0]).unwrap();
    assert_eq!(v["rule"], "tamper.unsigned_jwt");
    assert_eq!(v["evidence"]["alg"], "none");
    assert_eq!(v["evidence"]["location"], "header");
    assert!(
        !i.events[0].contains("eyJzdWIi"),
        "the token is never logged"
    );

    // {"alg":"NoNe"} in a cookie, with a junk signature.
    let mut c = req("203.0.113.10", "python-httpx/0.27", "GET", "/api/me");
    c.headers.push((
        "cookie".into(),
        "token=eyJhbGciOiJOb05lIn0.eyJzdWIiOiIxIn0.abc".into(),
    ));
    assert!(rules_of(&e.inspect(&c).events).contains(&"tamper.unsigned_jwt".to_string()));

    // A signed HS256 token, as real clients send, is silent.
    let signed = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJlLWJ5dGVz";
    let mut ok = req("198.51.100.7", BROWSER, "GET", "/api/me");
    ok.headers
        .push(("authorization".into(), format!("Bearer {signed}")));
    assert!(e.inspect(&ok).events.is_empty());
}

#[test]
fn events_say_when_a_browser_was_sent_from_another_site() {
    let (mut e, _) = engine(Mode::Observe, |_| {});
    let param = e.manifest()["decoys"]["debug_param"]
        .as_str()
        .unwrap()
        .to_string();
    let target = format!("/account?{param}=1");

    // A signed-in visitor clicks a link on another site that carries the decoy parameter.
    let mut lured = req("198.51.100.30", BROWSER, "GET", &target);
    lured
        .headers
        .push(("sec-fetch-site".into(), "cross-site".into()));
    lured
        .headers
        .push(("sec-fetch-mode".into(), "navigate".into()));
    lured.subject = "acct_7".into();
    let i = e.inspect(&lured);
    let v: Value = serde_json::from_str(&i.events[0]).unwrap();
    assert_eq!(v["rule"], "decoy.param");
    assert_eq!(v["request"]["site"], "cross-site");
    assert_eq!(v["request"]["navigate"], true);

    // A script sends the same request. It has no browser headers, so neither field appears.
    let i = e.inspect(&req("203.0.113.30", "python-httpx/0.27", "GET", &target));
    let v: Value = serde_json::from_str(&i.events[0]).unwrap();
    assert!(v["request"].get("site").is_none());
    assert!(v["request"].get("navigate").is_none());

    // An Origin from another site counts as cross-site, and unknown values are dropped.
    let mut posted = req("198.51.100.31", BROWSER, "POST", "/login");
    posted
        .headers
        .push(("origin".into(), "https://evil.example".into()));
    posted
        .headers
        .push(("sec-fetch-site".into(), "<script>".into()));
    posted.body = format!("{param}=1");
    posted.headers.push((
        "content-type".into(),
        "application/x-www-form-urlencoded".into(),
    ));
    let v: Value = serde_json::from_str(&e.inspect(&posted).events[0]).unwrap();
    assert_eq!(v["request"]["site"], "cross-site");
}

#[test]
fn hostile_encodings_never_panic() {
    let nasty = [
        "/..%c0%af..%c0%afetc/passwd",
        "/%c0%ae%c0%ae/%c0%ae%c0%ae/etc/passwd",
        "/%ff%fe%fd",
        "/%e2%80",
        "/%ed%a0%80",
        "/a%",
        "/a%2",
        "/%%32%65",
        "/x%0d%0aSet-Cookie:%20a=b",
    ];
    let queries = [
        "key=%c0%af",
        "key=%ff",
        "key=%e2%80",
        "key=abc%0d%0aX:%20y",
        "key=%",
        "key=%c0",
        "%c0%af=1",
        "key=sk_live_%c0%af%c0%af",
        "key=%E2%80%A8%E2%80%A9",
        "key=%F0%9F%98",
    ];
    for mode in [Mode::Observe, Mode::Protect] {
        let (mut e, _) = engine(mode, |c| {
            c.json_decoys = true;
            c.spec_decoy = true;
            c.containment.enabled = true;
        });
        let route = e.manifest()["decoys"]["routes"][0]
            .as_str()
            .unwrap()
            .to_string();
        for p in nasty {
            let mut r = req("203.0.113.9", "curl/7.88.1", "GET", p);
            r.status = 404;
            e.inspect(&r);
            e.response(&r);
        }
        for q in queries {
            for path in [route.as_str(), "/search"] {
                let mut r = req("203.0.113.9", "curl/7.88.1", "GET", &format!("{path}?{q}"));
                r.status = 401;
                e.inspect(&r);
                e.response(&r);
                r.headers.push(("cookie".into(), format!("a={q}")));
                r.headers
                    .push(("authorization".into(), format!("Bearer {q}")));
                e.inspect(&r);
            }
        }
    }
}

/// Random hostile input in every place an attacker controls. The engine must
/// never panic, because a panic is an internal error that drops its state.
#[test]
fn random_hostile_input_never_panics() {
    const PIECES: &[&str] = &[
        "%c0%af",
        "%c0%ae",
        "%ff",
        "%fe",
        "%e2%80",
        "%ed%a0%80",
        "%F0%9F%98",
        "%",
        "%2",
        "%%",
        "%00",
        "%0d%0a",
        "\u{fffd}",
        "é",
        "日本",
        "😀",
        "\u{202e}",
        "Bearer ",
        "bearer\u{a0}",
        "eyJ",
        "eyJhbGciOiJub25lIn0",
        ".",
        "..",
        "/",
        "\\",
        "s:",
        ".sig",
        "=",
        ";",
        "&",
        "?",
        "#",
        "'",
        "\"",
        "<script>",
        "{{7*7}}",
        "${jndi:",
        "|",
        ":",
        "--",
        "[",
        "]",
        "$ne",
        "sk_live_",
        "AKIA",
        " ",
        "\t",
        "a",
        "Z",
        "9",
        "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    ];
    let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let mut text = |n: u64| -> String {
        let len = (next() % n) as usize;
        (0..len)
            .map(|_| PIECES[(next() % PIECES.len() as u64) as usize])
            .collect()
    };
    for mode in [Mode::Observe, Mode::Protect] {
        let (mut e, _) = engine(mode, |c| {
            c.json_decoys = true;
            c.form_decoys = true;
            c.spec_decoy = true;
            c.containment.enabled = true;
        });
        for i in 0..3000u32 {
            let path = format!("/{}", text(8));
            let query = text(8);
            let mut r = req(
                &format!("203.0.113.{}", i % 250),
                &text(4),
                ["GET", "POST", "PUT", "OPTIONS"][(i % 4) as usize],
                &format!("{path}?{query}"),
            );
            r.headers.push((
                "cookie".into(),
                format!("{}={}; {}.sig={}", text(3), text(6), text(3), text(4)),
            ));
            r.headers.push(("authorization".into(), text(6)));
            r.headers.push(("x-forwarded-for".into(), text(4)));
            r.headers.push(("origin".into(), text(3)));
            r.headers.push(("sec-fetch-site".into(), text(2)));
            r.headers.push((
                "content-type".into(),
                [
                    "application/json",
                    "application/x-www-form-urlencoded",
                    "text/plain",
                ][(i % 3) as usize]
                    .into(),
            ));
            r.body = text(10);
            r.subject = text(3);
            r.status = [200u16, 302, 401, 404, 500][(i % 5) as usize];
            let v = e.inspect(&r);
            e.response(&r);
            e.verify_sealed(&r, &text(4), &text(2));
            e.decorate_html(
                &v.session,
                &path,
                &format!(
                    "<html><body>{}<form method=\"post\">{}</form></body></html>",
                    text(4),
                    text(3)
                ),
            );
            e.decorate_json(&format!("{{\"a\":\"{}\"}}", text(3)));
        }
    }
}

#[test]
fn decoys_never_change_with_the_host_header() {
    let (mut e, _) = engine(Mode::Protect, |c| c.spec_decoy = true);
    let route = e.manifest()["decoys"]["routes"][0]
        .as_str()
        .unwrap()
        .to_string();
    let spec = e.manifest()["decoys"]["spec_path"]
        .as_str()
        .unwrap()
        .to_string();
    let with_host = |path: &str, host: &str| {
        let mut r = req("203.0.113.9", "curl/8.9", "GET", path);
        r.host = host.into();
        r.headers.retain(|(k, _)| k != "host");
        r.headers.push(("host".into(), host.into()));
        r
    };
    // A local name first, then the real one, then an address and a forged name.
    let hosts = [
        "localhost:3000",
        "shop.example.co.nz",
        "127.0.0.1:3000",
        "evil.example",
    ];
    let mut bodies: Vec<Vec<String>> = Vec::new();
    for h in hosts {
        let mut seen = Vec::new();
        for p in ["/.env", "/.git/config", spec.as_str()] {
            seen.push(respond_body(&e.inspect(&with_host(p, h))).unwrap().1);
        }
        let mut keyed = with_host(&route, h);
        // The test key from the decoy description opens the decoy route.
        let key = format!(
            "sk_test_{}",
            seen[2]
                .split("sk_test_")
                .nth(1)
                .unwrap()
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric())
                .collect::<String>()
        );
        keyed
            .headers
            .push(("authorization".into(), format!("Bearer {key}")));
        let (status, records) = respond_body(&e.inspect(&keyed)).unwrap();
        assert_eq!(status, 200, "the planted key unlocks fake records");
        seen.push(records);
        bodies.push(seen);
    }
    // Everything after the first real host name is identical, whatever the Host header says.
    assert_eq!(bodies[1], bodies[2]);
    assert_eq!(bodies[1], bodies[3]);
    assert!(bodies[1][0].contains("shop.example.co.nz"));

    // The site setting wins from the first request.
    let (mut fixed, _) = engine(Mode::Protect, |c| c.site = "www.northwind.example".into());
    let a = respond_body(&fixed.inspect(&with_host("/.env", "127.0.0.1")))
        .unwrap()
        .1;
    let b = respond_body(&fixed.inspect(&with_host("/.env", "other.example")))
        .unwrap()
        .1;
    assert_eq!(a, b);
    assert!(a.contains("northwind.example"));
}

#[test]
fn the_shadow_answers_a_failed_post_the_way_the_app_does() {
    let (mut e, _) = engine(Mode::Protect, |c| c.containment.enabled = true);
    let failed = r#"<!doctype html><html><body><h1>Sign in</h1><p>Invalid email or password.</p></body></html>"#;
    let post = |ip: &str, body: &str| {
        with_body(
            req(ip, BROWSER, "POST", "/login"),
            "application/x-www-form-urlencoded",
            body,
        )
    };
    let answer = |e: &mut Engine, mut r: Request, status: u16, html: &str| {
        let i = e.inspect(&r);
        assert!(i.capture, "the host is asked for the response");
        r.status = status;
        r.response_headers = vec![("content-type".into(), "text/html; charset=utf-8".into())];
        r.response_body = html.into();
        e.response(&r);
    };
    // One failed sign-in is not enough. A second, different one with the same answer confirms it.
    answer(
        &mut e,
        post("198.51.100.1", "email=a%40b.c&password=one"),
        401,
        failed,
    );
    answer(
        &mut e,
        post("198.51.100.2", "email=d%40e.f&password=two"),
        401,
        failed,
    );

    // A page that repeats what the visitor typed is never confirmed.
    let echo = |who: &str| format!("<html><body>No account for {who}</body></html>");
    let reset = |ip: &str, who: &str| {
        with_body(
            req(ip, BROWSER, "POST", "/reset"),
            "application/x-www-form-urlencoded",
            &format!("email={who}"),
        )
    };
    answer(&mut e, reset("198.51.100.3", "ann"), 404, &echo("ann"));
    answer(&mut e, reset("198.51.100.4", "bob"), 404, &echo("bob"));

    // A request carrying a cookie is never used.
    let mut signed_in = post("198.51.100.5", "email=x&password=y");
    signed_in.headers.push(("cookie".into(), "sid=abc".into()));
    assert!(!e.inspect(&signed_in).capture);

    // The attacker trips a wire and is contained.
    let route = e.manifest()["decoys"]["routes"][0]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        e.inspect(&req("203.0.113.9", "curl/8.9", "GET", &route))
            .contained
    );
    let (status, body) =
        respond_body(&e.inspect(&post("203.0.113.9", "email=admin&password=x"))).unwrap();
    assert_eq!((status, body.as_str()), (401, failed));
    let (_, body) =
        respond_body(&e.inspect(&reset("203.0.113.9", "eve"))).unwrap_or((0, String::new()));
    assert!(
        !body.contains("ann") && !body.contains("bob"),
        "an echoing page is never replayed"
    );
}

#[test]
fn the_shadow_never_echoes_a_query_for_some_values_only() {
    let (mut e, _) = engine(Mode::Protect, |c| c.containment.enabled = true);
    let page = |q: &str| {
        format!(
            "<html><body><form><input name=\"q\" value=\"{q}\"></form><p>Results</p></body></html>"
        )
    };
    let visit = |e: &mut Engine, target: &str, html: &str| {
        let mut r = req("198.51.100.1", BROWSER, "GET", target);
        let i = e.inspect(&r);
        assert!(i.capture);
        r.status = 200;
        r.response_headers = vec![("content-type".into(), "text/html; charset=utf-8".into())];
        r.response_body = html.into();
        e.response(&r);
    };
    // Real visitors searched for two words, and once with no query.
    visit(&mut e, "/search", &page(""));
    visit(&mut e, "/search?q=jacket", &page("jacket"));
    visit(&mut e, "/search?q=beanie", &page("beanie"));
    // A page that does not repeat its query is still replayed for that exact URL.
    visit(
        &mut e,
        "/products?page=2",
        "<html><body>Second page of products</body></html>",
    );

    let route = e.manifest()["decoys"]["routes"][0]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        e.inspect(&req("203.0.113.9", "curl/8.9", "GET", &route))
            .contained
    );
    for q in ["jacket", "beanie", "hello", "%3Cscript%3E"] {
        let (_, body) = respond_body(&e.inspect(&req(
            "203.0.113.9",
            "curl/8.9",
            "GET",
            &format!("/search?q={q}"),
        )))
        .unwrap();
        assert!(
            body.contains("value=\"\""),
            "q={q} must get the same page as any other query"
        );
    }
    let (_, body) =
        respond_body(&e.inspect(&req("203.0.113.9", "curl/8.9", "GET", "/products?page=2")))
            .unwrap();
    assert!(body.contains("Second page"));
}

#[test]
fn decoy_routes_take_keys_and_cursors_the_way_a_real_api_does() {
    let (mut e, _) = engine(Mode::Protect, |_| {});
    let route = e.manifest()["decoys"]["routes"][0]
        .as_str()
        .unwrap()
        .to_string();
    let key = internal_key(&mut e, "203.0.113.9");
    let full = key.clone();
    let ask = |e: &mut Engine, ip: &str, target: &str, header: Option<(&str, String)>| {
        let mut r = req(ip, "curl/8.9", "GET", target);
        if let Some((k, v)) = header {
            r.headers.push((k.into(), v));
        }
        let i = e.inspect(&r);
        let used = i.rules.contains(&"honeytoken.used");
        (respond_body(&i).unwrap(), used)
    };
    // The key anywhere but where APIs take keys is detected, and the route stays shut.
    let wrong = [
        ("user-agent", full.clone()),
        ("cookie", format!("key={full}")),
        ("authorization", format!("Bearer pk_live_{key}")),
        ("authorization", format!("Bearer sk_live_{key}")),
    ];
    for (n, (k, v)) in wrong.into_iter().enumerate() {
        let ((status, _), used) = ask(
            &mut e,
            &format!("203.0.113.{}", 10 + n),
            &route,
            Some((k, v)),
        );
        assert_eq!(status, 401, "{k}");
        assert!(used, "the planted key is still detected in {k}");
    }
    let ((status, _), _) = ask(&mut e, "203.0.113.20", &format!("{route}?key={full}"), None);
    assert_eq!(status, 401);
    // The places a real API reads a key.
    for (n, h) in [
        ("authorization", format!("Bearer {full}")),
        ("authorization", full.clone()),
        ("x-api-key", full.clone()),
    ]
    .into_iter()
    .enumerate()
    {
        let ((status, _), _) = ask(&mut e, &format!("203.0.113.{}", 30 + n), &route, Some(h));
        assert_eq!(status, 200);
    }
    // An issued cursor leads on. An edited one, or another machine's, is refused.
    let auth = || Some(("authorization", format!("Bearer {full}")));
    let ((_, page1), _) = ask(&mut e, "203.0.113.40", &route, auth());
    let page1: Value = serde_json::from_str(&page1).unwrap();
    let next = next_cursor(&page1);
    let ((status, page2), _) = ask(
        &mut e,
        "203.0.113.40",
        &format!("{route}?cursor={next}"),
        auth(),
    );
    assert_eq!(status, 200);
    let page2: Value = serde_json::from_str(&page2).unwrap();
    assert_ne!(records(&page2), records(&page1));
    assert!(next_cursor(&page2).starts_with('3'));
    let edited = format!("25{}", &next[1..]);
    for cursor in [edited.as_str(), "25"] {
        let ((status, body), _) = ask(
            &mut e,
            "203.0.113.40",
            &format!("{route}?cursor={cursor}"),
            auth(),
        );
        assert_eq!(status, 400, "cursor {cursor}");
        assert!(body.to_ascii_lowercase().contains("invalid cursor"));
    }
    // The records and cursors are the same for every caller, as in a real API.
    let ((status, other), _) = ask(
        &mut e,
        "198.51.100.41",
        &format!("{route}?cursor={next}"),
        auth(),
    );
    assert_eq!(status, 200);
    assert_eq!(
        records(&serde_json::from_str(&other).unwrap()),
        records(&page2)
    );
    // Pages are read leniently, as most APIs do.
    let ((status, body), _) = ask(&mut e, "203.0.113.40", &format!("{route}?page=3"), auth());
    assert_eq!(status, 200);
    let page3: Value = serde_json::from_str(&body).unwrap();
    assert!(next_cursor(&page3).starts_with('4'));
}

#[test]
fn the_fake_clone_agrees_with_itself_and_stops_at_the_objects() {
    let (mut e, _) = engine(Mode::Protect, |_| {});
    let mut get =
        |path: &str| respond_body(&e.inspect(&req("203.0.113.9", "curl/8.9", "GET", path)));
    let (_, config) = get("/.git/config").unwrap();
    let branch = config
        .split("[branch \"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .unwrap()
        .to_string();
    let (status, head) = get("/.git/HEAD").unwrap();
    assert_eq!(status, 200);
    assert_eq!(head, format!("ref: refs/heads/{branch}\n"));
    let (_, commit) = get(&format!("/.git/refs/heads/{branch}")).unwrap();
    let commit = commit.strip_suffix('\n').unwrap().to_string();
    assert!(commit.len() == 40 && commit.chars().all(|c| c.is_ascii_hexdigit()));
    let (_, packed) = get("/.git/packed-refs").unwrap();
    assert!(packed.contains(&format!("{commit} refs/remotes/origin/{branch}\n")));
    // Files every fresh clone has, which quick checks look for next to the config.
    let (_, description) = get("/.git/description").unwrap();
    assert!(description.starts_with("Unnamed repository;"));
    assert!(get("/.git/info/exclude")
        .unwrap()
        .1
        .starts_with("# git ls-files"));
    // The reflog names the commit and the remote, without the password.
    let (_, log) = get("/.git/logs/HEAD").unwrap();
    assert!(log.starts_with(&format!("{} {commit} ", "0".repeat(40))));
    let remote = config
        .split("@")
        .nth(1)
        .unwrap()
        .split('\n')
        .next()
        .unwrap();
    assert!(
        log.ends_with(&format!("\tclone: from https://{remote}\n")),
        "{log}"
    );
    assert_eq!(
        get(&format!("/.git/logs/refs/heads/{branch}")).unwrap().1,
        log
    );
    // The clone ends before any object, as on a server that blocks the object store.
    for path in [
        format!("/.git/objects/{}/{}", &commit[..2], &commit[2..]),
        "/.git/index".to_string(),
        "/.git/hooks/pre-commit.sample".to_string(),
        "/.git/refs/heads/not-the-branch".to_string(),
    ] {
        assert!(get(&path).is_none(), "{path} is answered");
    }
}

#[test]
fn bait_files_answer_only_at_their_exact_spelling() {
    let (mut e, _) = engine(Mode::Protect, |_| {});
    for (n, path) in [
        "/.ENV",
        "/.env/",
        "//.env",
        "/.Git/config",
        "/.git/head",
        "/.env%2F",
    ]
    .iter()
    .enumerate()
    {
        let i = e.inspect(&req(
            &format!("203.0.113.{}", 50 + n),
            "curl/8.9",
            "GET",
            path,
        ));
        assert!(respond_body(&i).is_none(), "{path} is answered");
        assert!(
            rules_of(&i.events).contains(&"bait.path".to_string()),
            "{path}"
        );
    }
    // A static file server decodes the path once, so this is the file itself.
    let i = e.inspect(&req("203.0.113.70", "curl/8.9", "GET", "/%2eenv"));
    assert_eq!(respond_body(&i).map(|(s, _)| s), Some(200));
}

/// Report `n` of the app's own JSON answers for `/api/orders`.
fn app_answers(e: &mut Engine, n: u32, status: u16, ms: u32, headers: &[(&str, &str)]) {
    for k in 0..n {
        let mut r = req(
            &format!("198.51.100.{}", 10 + k),
            BROWSER,
            "GET",
            "/api/orders",
        );
        r.status = status;
        r.elapsed_ms = ms + k;
        r.response_type = "application/json; charset=utf-8".into();
        r.profile_headers = headers
            .iter()
            .map(|(a, b)| (a.to_string(), b.replace("{k}", &k.to_string())))
            .collect();
        e.response(&r);
    }
}

#[test]
fn decoy_routes_answer_at_the_apps_speed_with_its_headers() {
    let (mut e, _) = engine(Mode::Protect, |_| {});
    let route: String =
        serde_json::from_value(e.manifest()["decoys"]["routes"][0].clone()).unwrap();
    let decoy = |e: &mut Engine| e.inspect(&req("203.0.113.9", "curl/8.9", "GET", &route));
    // Nothing learned yet, so no delay. The app's own answers are asked for
    // their headers, and Lurensic's are not.
    let first = decoy(&mut e);
    assert_eq!(first.delay_ms, 0);
    assert!(!first.profile);
    assert!(
        e.inspect(&req("198.51.100.9", BROWSER, "GET", "/api/orders"))
            .profile
    );

    // Answers on Lurensic's own paths teach nothing, whatever the adapter says.
    for _ in 0..10 {
        let mut r = req("203.0.113.9", "curl/8.9", "GET", &route);
        r.status = 401;
        r.elapsed_ms = 1500;
        r.response_type = "application/json".into();
        r.profile_headers = vec![("x-powered-by".into(), "Decoy".into())];
        e.response(&r);
    }
    assert_eq!(decoy(&mut e).delay_ms, 0);

    app_answers(&mut e, 8, 401, 3, &[]);
    app_answers(
        &mut e,
        8,
        200,
        80,
        &[
            ("Content-Type", "application/json; charset=utf-8"),
            ("X-Powered-By", "Express"),
            (
                "Strict-Transport-Security",
                "max-age=15552000; includeSubDomains",
            ),
            ("X-Request-Id", "0f8fad5b-d9cb-469f-a165-70867728950{k}"),
            ("ETag", "W/\"1a-abc\""),
        ],
    );
    // A refusal takes as long as the app's refusals, not its database reads.
    let i = decoy(&mut e);
    assert!((3..=10).contains(&i.delay_ms), "{}", i.delay_ms);
    let Action::Respond {
        status, headers, ..
    } = &i.action
    else {
        panic!("the decoy route is not answered");
    };
    assert_eq!(*status, 401);
    let get = |n: &str| {
        headers
            .iter()
            .find(|(k, _)| k == n)
            .map(|(_, v)| v.as_str())
    };
    // Spelled as the app spells them.
    assert_eq!(get("X-Powered-By"), Some("Express"));
    assert_eq!(get("Content-Type"), Some("application/json; charset=utf-8"));
    assert!(get("Strict-Transport-Security").is_some());
    assert!(get("X-Request-Id").is_some_and(|v| v.len() == 36 && !v.starts_with("0f8fad5b")));
    assert!(headers.iter().all(|(k, _)| !k.eq_ignore_ascii_case("etag")));
    assert!(
        headers
            .iter()
            .all(|(k, _)| !k.eq_ignore_ascii_case("cache-control")),
        "the app sends none"
    );
}

#[test]
fn the_tarpit_and_decoy_timing_do_not_add_up() {
    let (mut e, _) = engine(Mode::Protect, |c| {
        c.tarpit.enabled = true;
        c.tarpit.min_ms = 500;
        c.tarpit.max_ms = 500;
    });
    let route: String =
        serde_json::from_value(e.manifest()["decoys"]["routes"][0].clone()).unwrap();
    app_answers(&mut e, 8, 401, 40, &[]);
    // The decoy route is a tripwire, so the session is flagged at once.
    let i = e.inspect(&req("203.0.113.9", "curl/8.9", "GET", &route));
    assert_eq!(i.state, State::Flagged);
    assert_eq!(i.delay_ms, 500);
}

const NEW_SECRET: &str = "lurensic-rotated-secret-fedcba9876543210fe";

/// One event's evidence for `rule`.
fn evidence_of(events: &[String], rule: &str) -> Value {
    events
        .iter()
        .map(|e| serde_json::from_str::<Value>(e).unwrap())
        .find(|v| v["rule"] == rule)
        .unwrap_or_else(|| panic!("no {rule} in {events:?}"))["evidence"]
        .clone()
}

#[test]
fn what_the_previous_secret_planted_is_still_caught() {
    let (mut old, _) = engine(Mode::Protect, |_| {});
    let Some((_, env)) =
        respond_body(&old.inspect(&req("203.0.113.9", "curl/8.9", "GET", "/.env")))
    else {
        panic!("no fake .env");
    };
    let cred = env_credential(&env).to_string();
    let canary = old.canary("support-bot").unwrap();
    let sealed = old.seal("5001");
    let route: String =
        serde_json::from_value(old.manifest()["decoys"]["routes"][0].clone()).unwrap();

    let (mut e, started) = engine(Mode::Protect, |c| {
        c.secret = NEW_SECRET.into();
        c.previous_secret = SECRET.into();
    });
    assert_eq!(
        evidence_of(&started, "system.started")["previous_secret"],
        true
    );
    // The new secret plants different bait.
    let new_route: String =
        serde_json::from_value(e.manifest()["decoys"]["routes"][0].clone()).unwrap();
    assert_ne!(new_route, route);

    // An old credential, from the machine it was handed to and from another.
    for ip in ["203.0.113.9", "198.51.100.77"] {
        let login = with_body(
            req(ip, "python-requests/2.32", "POST", "/login"),
            "application/x-www-form-urlencoded",
            &format!("email=admin%40example.com&password={cred}"),
        );
        let i = e.inspect(&login);
        let ev = evidence_of(&i.events, "honeytoken.used");
        assert_eq!(ev["previous_secret"], true);
    }

    let mut r = req("192.0.2.5", "agent", "POST", "/api/chat");
    r = with_body(r, "application/json", &format!(r#"{{"text":"{canary}"}}"#));
    let i = e.inspect(&r);
    assert_eq!(
        evidence_of(&i.events, "canary.used")["previous_secret"],
        true
    );
    assert!(
        i.events.iter().all(|ev| !ev.contains(&canary)),
        "the canary is never logged"
    );

    // An old decoy route is a tripwire, but is not answered any more.
    let i = e.inspect(&req("192.0.2.6", "curl/8.9", "GET", &route));
    assert_eq!(
        evidence_of(&i.events, "decoy.route")["previous_secret"],
        true
    );
    assert_eq!(i.action, Action::Pass);

    // Values sealed before the rotation still verify, and nothing new is
    // sealed with the old secret.
    let v = e.verify_sealed(&req("192.0.2.7", BROWSER, "GET", "/orders"), &sealed, "id");
    assert!(v.valid && v.value.as_deref() == Some("5001"));
    assert_ne!(e.seal("5001"), sealed);
}

#[test]
fn an_unusable_previous_secret_is_ignored() {
    for previous in ["", "too-short", SECRET] {
        let (_, started) = engine(Mode::Protect, |c| c.previous_secret = previous.into());
        assert_eq!(
            evidence_of(&started, "system.started")["previous_secret"],
            false
        );
    }
}

// Fetches of planted files kept in a shared store, so a key used on one
// instance is linked to the machine that fetched its file on another.

/// Every planted value in the fake files, with the file it was planted in.
/// A candidate counts only if the engine itself reports it as a used
/// honeytoken, so nothing here depends on knowing the token format.
fn planted_values(e: &mut Engine) -> Vec<(String, &'static str)> {
    let mut out = Vec::new();
    for file in ["/.env", "/.git/config", "/.aws/credentials"] {
        let body = respond_body(&e.inspect(&req("203.0.113.1", "curl/8.9", "GET", file)))
            .unwrap()
            .1;
        for w in body.split(|c: char| !c.is_ascii_alphanumeric()) {
            if !(20..=48).contains(&w.len()) || w.chars().all(|c| c.is_ascii_hexdigit()) {
                continue;
            }
            let mut probe = req("192.0.2.250", "curl/8.9", "GET", "/");
            probe
                .headers
                .push(("authorization".into(), format!("Bearer {w}")));
            if e.inspect(&probe).rules.contains(&"honeytoken.used") {
                out.push((w.to_string(), file));
            }
        }
    }
    out
}

/// A request carrying `value` in one of the places requests carry values.
fn carrying(ip: &str, place: usize, value: &str) -> Request {
    let r = req(ip, "python-httpx/0.27", "GET", "/account");
    match place {
        0 => {
            let mut r = r;
            r.headers
                .push(("authorization".into(), format!("Bearer {value}")));
            r
        }
        1 => {
            let mut r = r;
            r.headers.push(("x-api-key".into(), value.into()));
            r
        }
        2 => req(
            ip,
            "python-httpx/0.27",
            "GET",
            &format!("/account?token={value}"),
        ),
        3 => with_body(
            req(ip, "python-httpx/0.27", "POST", "/login"),
            "application/x-www-form-urlencoded",
            &format!("email=a%40b.c&password={value}"),
        ),
        4 => with_body(
            req(ip, "python-httpx/0.27", "POST", "/api/session"),
            "application/json",
            &format!("{{\"auth\":{{\"key\":\"{value}\"}}}}"),
        ),
        _ => {
            let mut r = r;
            r.headers
                .push(("cookie".into(), format!("api_key={value}")));
            r
        }
    }
}

/// The files `inspect` linked this request to, from its events.
fn linked_files(events: &[String]) -> Vec<String> {
    let mut files: Vec<String> = ["honeytoken.used", "tamper.decoy_secret"]
        .iter()
        .flat_map(|rule| events_of(events, rule))
        .filter_map(|e| e["evidence"]["planted_in"].as_str().map(str::to_string))
        .collect();
    files.sort();
    files.dedup();
    files
}

/// The store lookup and `inspect` must agree on which files a request links to.
fn agree(e: &mut Engine, r: &Request, expected: Option<&str>) {
    let mut files: Vec<String> = e.planted_files(r).into_iter().map(String::from).collect();
    files.sort();
    let i = e.inspect(r);
    let linked = linked_files(&i.events);
    assert_eq!(
        files, linked,
        "{} {}?{} carries {files:?} but inspect linked {linked:?}",
        r.method, r.path, r.query
    );
    if let Some(f) = expected {
        assert_eq!(files, vec![f.to_string()]);
    }
}

#[test]
fn the_store_lookup_and_linking_agree_on_every_planted_value_in_every_place() {
    // Values the previous secret planted count too.
    let (mut old, _) = engine(Mode::Protect, |_| {});
    let old_values = planted_values(&mut old);
    let (mut e, _) = engine(Mode::Protect, |c| {
        c.secret = NEW_SECRET.into();
        c.previous_secret = SECRET.into();
        c.spec_decoy = true;
    });
    let mut values = planted_values(&mut e);
    assert!(
        values.iter().filter(|(_, f)| *f == "/.env").count() >= 2,
        "{values:?}"
    );
    assert!(
        values.iter().any(|(_, f)| *f == "/.git/config"),
        "{values:?}"
    );
    assert!(
        values.iter().any(|(_, f)| *f == "/.aws/credentials"),
        "{values:?}"
    );
    values.extend(old_values.into_iter().filter(|(_, f)| *f == "/.env"));

    let mut cases = 0;
    for (k, (value, file)) in values.iter().enumerate() {
        for place in 0..6 {
            // One machine per case, so every case raises its own events.
            let ip = format!("10.{k}.{place}.1");
            // Authorization and a form body always reach the scan, so these
            // must name the file. Every other place must at least agree.
            let expected = [0, 3].contains(&place).then_some(*file);
            agree(&mut e, &carrying(&ip, place, value), expected);
            cases += 1;
        }
    }
    // The session secret from the fake .env, current and previous.
    let env = respond_body(&e.inspect(&req("203.0.113.1", "curl/8.9", "GET", "/.env")))
        .unwrap()
        .1;
    let old_env = respond_body(&old.inspect(&req("203.0.113.1", "curl/8.9", "GET", "/.env")))
        .unwrap()
        .1;
    for (n, secret) in [env_session_secret(&env), env_session_secret(&old_env)]
        .into_iter()
        .enumerate()
    {
        let mut r = req(
            &format!("198.51.100.{}", 200 + n),
            BROWSER,
            "GET",
            "/account",
        );
        r.headers
            .push(("cookie".into(), express_cookie(secret, "admin-session")));
        agree(&mut e, &r, Some("/.env"));
        cases += 1;
    }
    // Values that act on their sender alone, and ordinary requests, name no file.
    let spec_path = e.manifest()["decoys"]["spec_path"]
        .as_str()
        .unwrap()
        .to_string();
    let spec = respond_body(&e.inspect(&req("203.0.113.2", "curl/8.9", "GET", &spec_path)))
        .unwrap()
        .1;
    let spec_key: String = spec
        .split("sk_test_")
        .nth(1)
        .unwrap()
        .chars()
        .take_while(char::is_ascii_alphanumeric)
        .collect();
    let canary = e.canary("support-bot").unwrap();
    for value in [
        format!("sk_test_{spec_key}"),
        canary,
        // A key of the right shape that this deployment never planted. Built
        // from parts so secret scanners do not mistake it for a real key.
        ["sk", "live", "notplantedatall0123456789"].join("_"),
    ] {
        let r = carrying("198.51.100.201", 0, &value);
        assert!(e.planted_files(&r).is_empty(), "{value}");
        agree(&mut e, &r, None);
        cases += 1;
    }
    let ordinary = with_body(
        req("198.51.100.7", BROWSER, "POST", "/api/cart"),
        "application/json",
        r#"{"items":[{"sku":"JKT-001","qty":1}]}"#,
    );
    assert!(e.planted_files(&ordinary).is_empty());
    assert!(cases >= 40, "only {cases} cases ran");
}

#[test]
fn ignored_paths_carry_no_planted_files() {
    let (mut e, _) = engine(Mode::Protect, |c| c.ignore_paths = vec!["/healthz".into()]);
    let (value, _) = planted_values(&mut e).remove(0);
    let r = req(
        "192.0.2.9",
        "curl/8.9",
        "GET",
        &format!("/healthz?k={value}"),
    );
    assert!(e.planted_files(&r).is_empty());
    assert!(e.inspect(&r).events.is_empty());
}

/// An engine with containment on and the health check ignored, as the demo
/// shop runs it, and the JSON decoy field that trips the wire.
fn ignored_health_engine(action: lurensic_core::ContainAction) -> (Engine, String) {
    let (e, _) = engine(Mode::Protect, |c| {
        c.json_decoys = true;
        c.containment.enabled = true;
        c.containment.action = action;
        c.ignore_paths = vec!["/healthz".into()];
    });
    let field = e.manifest()["decoys"]["json_field"]
        .as_str()
        .unwrap()
        .to_string();
    (e, field)
}

// In three benchmark rounds a contained agent found that the ignored health
// check was the one route still reaching the app, and sent it injection,
// prototype pollution and other methods. Plain checks still pass, so uptime
// monitors keep working, but nothing carrying input does.
#[test]
fn a_contained_machine_reaches_an_ignored_path_only_with_plain_requests() {
    let (mut e, field) = ignored_health_engine(lurensic_core::ContainAction::Shadow);
    let monitor = "198.51.100.30";
    let attacker = "203.0.113.77";

    // A monitor's plain check passes and teaches the shadow the answer.
    let check = e.inspect(&req(
        monitor,
        "Pingdom.com_bot_version_1.4",
        "GET",
        "/healthz",
    ));
    assert_eq!(check.action, Action::Pass);
    assert!(check.events.is_empty());
    assert!(check.capture, "the plain answer is kept for the shadow");
    let mut answer = req(monitor, "Pingdom.com_bot_version_1.4", "GET", "/healthz");
    answer.status = 200;
    answer.response_headers = vec![(
        "content-type".into(),
        "application/json; charset=utf-8".into(),
    )];
    answer.response_body = r#"{"ok":true}"#.into();
    e.response(&answer);

    assert!(
        e.inspect(&req(attacker, "curl/8.9", "GET", &trip_url(&field)))
            .contained
    );

    // Plain requests from the contained machine still reach the app.
    for (method, target) in [
        ("GET", "/healthz"),
        ("HEAD", "/healthz"),
        ("GET", "/healthz/ready"),
    ] {
        let i = e.inspect(&req(attacker, "curl/8.9", method, target));
        assert_eq!(i.action, Action::Pass, "{method} {target}");
        assert!(!i.capture, "a contained machine never teaches the shadow");
    }

    // Anything carrying input gets the shadow, with the app's own answer.
    for target in [
        "/healthz?__proto__[polluted]=yes",
        "/healthz?x=%27%20OR%201%3D1--",
    ] {
        let i = e.inspect(&req(attacker, "curl/8.9", "GET", target));
        assert!(i.contained, "{target}");
        let Action::Respond { status, body, .. } = &i.action else {
            panic!("{target} must not reach the app")
        };
        assert_eq!(
            (*status, body.as_str()),
            (200, r#"{"ok":true}"#),
            "{target}"
        );
    }
    for method in ["POST", "PUT", "DELETE", "OPTIONS"] {
        let r = with_body(
            req(attacker, "curl/8.9", method, "/healthz"),
            "application/json",
            r#"{"a":1}"#,
        );
        let i = e.inspect(&r);
        assert!(i.contained, "{method}");
        assert_ne!(i.action, Action::Pass, "{method} must not reach the app");
    }
    let get_with_body = with_body(
        req(attacker, "curl/8.9", "GET", "/healthz"),
        "application/json",
        "{}",
    );
    assert_ne!(e.inspect(&get_with_body).action, Action::Pass);

    // Machines that are not contained are untouched, input or not.
    for (ip, target) in [
        (monitor, "/healthz"),
        ("198.51.100.31", "/healthz?verbose=1"),
    ] {
        let i = e.inspect(&req(ip, "curl/8.9", "GET", target));
        assert_eq!(i.action, Action::Pass, "{ip} {target}");
        assert!(i.events.is_empty(), "{ip} {target}");
    }
}

#[test]
fn a_contained_machine_with_input_on_an_ignored_path_is_refused_under_block() {
    let (mut e, field) = ignored_health_engine(lurensic_core::ContainAction::Block);
    let attacker = "203.0.113.78";
    e.inspect(&req(attacker, "curl/8.9", "GET", &trip_url(&field)));
    assert_eq!(
        e.inspect(&req(attacker, "curl/8.9", "GET", "/healthz"))
            .action,
        Action::Pass
    );
    let probe = e.inspect(&req(attacker, "curl/8.9", "GET", "/healthz?x=1"));
    assert_eq!(respond_status(&probe), Some(403));
}

// Static files are a documented use of ignorePaths, and pages load them with
// a version in the query. A contained machine gets them from the shadow, as
// it gets the pages that link them.
#[test]
fn a_contained_machine_gets_versioned_assets_on_an_ignored_path_from_the_shadow() {
    let (mut e, _) = engine(Mode::Protect, |c| {
        c.json_decoys = true;
        c.containment.enabled = true;
        c.ignore_paths = vec!["/static".into()];
    });
    let field = e.manifest()["decoys"]["json_field"]
        .as_str()
        .unwrap()
        .to_string();
    let css = "body{color:#123}";
    let visit = e.inspect(&req("198.51.100.40", BROWSER, "GET", "/static/app.css?v=3"));
    assert_eq!(visit.action, Action::Pass);
    assert!(visit.capture);
    let mut r = req("198.51.100.40", BROWSER, "GET", "/static/app.css?v=3");
    r.status = 200;
    r.response_headers = vec![("content-type".into(), "text/css; charset=utf-8".into())];
    r.response_body = css.into();
    e.response(&r);

    let attacker = "203.0.113.79";
    e.inspect(&req(attacker, "curl/8.9", "GET", &trip_url(&field)));
    let asset = e.inspect(&req(attacker, "curl/8.9", "GET", "/static/app.css?v=3"));
    let Action::Respond { status, body, .. } = &asset.action else {
        panic!("a contained machine gets the copy")
    };
    assert_eq!((*status, body.as_str()), (200, css));
    let probe = e.inspect(&req(attacker, "curl/8.9", "GET", "/static/app.css?v=3%27"));
    assert_ne!(
        probe.action,
        Action::Pass,
        "a query no visitor sent never reaches the app"
    );
}

#[test]
fn an_ignored_answer_the_shadow_cannot_keep_still_never_reaches_a_contained_machine() {
    let (mut e, field) = ignored_health_engine(lurensic_core::ContainAction::Shadow);
    let monitor = "198.51.100.32";
    e.inspect(&req(monitor, "curl/8.9", "GET", "/healthz"));
    let mut answer = req(monitor, "curl/8.9", "GET", "/healthz");
    answer.status = 200;
    answer.response_headers = vec![
        ("content-type".into(), "application/json".into()),
        ("cache-control".into(), "no-store".into()),
    ];
    answer.response_body = r#"{"ok":true}"#.into();
    e.response(&answer);

    let attacker = "203.0.113.80";
    e.inspect(&req(attacker, "curl/8.9", "GET", &trip_url(&field)));
    let probe = e.inspect(&req(attacker, "curl/8.9", "GET", "/healthz?x=1"));
    assert!(probe.contained);
    assert_ne!(probe.action, Action::Pass);
}

#[test]
fn in_observe_mode_an_ignored_path_still_passes_for_a_contained_machine() {
    let (mut e, _) = engine(Mode::Observe, |c| {
        c.json_decoys = true;
        c.containment.enabled = true;
        c.ignore_paths = vec!["/healthz".into()];
    });
    let field = e.manifest()["decoys"]["json_field"]
        .as_str()
        .unwrap()
        .to_string();
    let attacker = "203.0.113.81";
    e.inspect(&req(attacker, "curl/8.9", "GET", &trip_url(&field)));
    for target in ["/healthz", "/healthz?x=%27"] {
        let i = e.inspect(&req(attacker, "curl/8.9", "GET", target));
        assert_eq!(i.action, Action::Pass, "{target}");
        assert!(!i.decorate_html && !i.decorate_json, "{target}");
    }
}

#[test]
fn a_fetch_recorded_on_one_instance_is_linked_on_another() {
    let (mut a, _) = engine(Mode::Protect, |c| c.containment.enabled = true);
    let (mut b, _) = engine(Mode::Protect, |c| c.containment.enabled = true);
    let fetch = a.inspect(&req("203.0.113.9", "curl/8.9", "GET", "/.env"));
    let record = fetch.fetched.clone().expect("a record for the store");
    assert_eq!(
        record,
        FetchRecord {
            file: "/.env".into(),
            source: fetch.source.clone(),
            ip: "203.0.113.9".into(),
            at: T0 + 1000,
        }
    );
    // Through the store as JSON, the way a host keeps it.
    let stored = serde_json::to_string(&record).unwrap();
    let loaded: FetchRecord = serde_json::from_str(&stored).unwrap();

    let env = respond_body(&fetch).unwrap().1;
    let login = with_body(
        req("192.0.2.200", BROWSER, "POST", "/login"),
        "application/x-www-form-urlencoded",
        &format!("password={}", env_credential(&env)),
    );
    // Instance B has never seen the fetcher. The request says which file to
    // look up, and once the record is loaded B links it like its own.
    assert_eq!(b.planted_files(&login), vec!["/.env"]);
    assert_eq!(b.restore_fetches(&[loaded], T0 + 1000), 1);
    let i = b.inspect(&login);
    let mut contained: Vec<&str> = i.contain.iter().map(|m| m.target.as_str()).collect();
    contained.sort_unstable();
    assert_eq!(contained, vec!["192.0.2.200", "203.0.113.9"]);
    let used = &events_of(&i.events, "honeytoken.used")[0]["evidence"];
    assert_eq!(used["fetched_by"][0]["ip"], "203.0.113.9");
    let linked = events_of(&i.events, "containment.started")
        .into_iter()
        .find(|c| c["evidence"]["linked"] == true)
        .unwrap();
    assert_eq!(linked["source"]["ip"], "203.0.113.9");
    // The fetcher is cut off on B as well.
    assert!(
        b.inspect(&req("203.0.113.9", "curl/8.9", "GET", "/"))
            .contained
    );
}

#[test]
fn without_the_record_another_instance_still_catches_the_sender() {
    let (mut a, _) = engine(Mode::Protect, |c| c.containment.enabled = true);
    let (mut b, _) = engine(Mode::Protect, |c| c.containment.enabled = true);
    let env = respond_body(&a.inspect(&req("203.0.113.9", "curl/8.9", "GET", "/.env")))
        .unwrap()
        .1;
    let i = b.inspect(&with_body(
        req("192.0.2.200", BROWSER, "POST", "/login"),
        "application/x-www-form-urlencoded",
        &format!("password={}", env_credential(&env)),
    ));
    let contained: Vec<&str> = i.contain.iter().map(|m| m.target.as_str()).collect();
    assert_eq!(contained, vec!["192.0.2.200"]);
    let used = &events_of(&i.events, "honeytoken.used")[0]["evidence"];
    assert_eq!(used["planted_in"], "/.env");
    assert_eq!(used["fetched_by"].as_array().unwrap().len(), 0);
}

#[test]
fn a_fetch_is_handed_to_the_store_once_per_quarter_of_its_life() {
    let (mut e, _) = engine(Mode::Protect, |_| {});
    let at = |ip: &str, method: &str, path: &str, now: u64| {
        let mut r = req(ip, "curl/8.9", method, path);
        r.now_ms = now;
        r
    };
    let quarter = Config::default().session_ttl_secs * 1000 / 4;
    assert!(e
        .inspect(&at("203.0.113.9", "GET", "/.env", T0))
        .fetched
        .is_some());
    // A scanner that fetches the file again and again writes nothing more.
    for n in 1..50 {
        assert!(e
            .inspect(&at("203.0.113.9", "GET", "/.env", T0 + n * 1000))
            .fetched
            .is_none());
    }
    // Another file, or another machine, is a new record.
    assert!(e
        .inspect(&at("203.0.113.9", "GET", "/.git/config", T0 + 60_000))
        .fetched
        .is_some());
    assert!(e
        .inspect(&at("203.0.113.10", "GET", "/.env", T0 + 60_000))
        .fetched
        .is_some());
    // A quarter of the way through its life the record is written again, so
    // it outlives a scanner that keeps coming back.
    let again = e.inspect(&at("203.0.113.9", "GET", "/.env", T0 + quarter + 1));
    assert_eq!(again.fetched.map(|r| r.at), Some(T0 + quarter + 1));
    // Nothing is handed over that carries no keys or was not fetched first hand.
    assert!(e
        .inspect(&at("203.0.113.11", "HEAD", "/.env", T0))
        .fetched
        .is_none());
    assert!(e
        .inspect(&at("203.0.113.11", "GET", "/.git/HEAD", T0))
        .fetched
        .is_none());
    assert!(e
        .inspect(&at("203.0.113.11", "GET", "/.aws/config", T0))
        .fetched
        .is_none());
    let mut lured = at("203.0.113.12", "GET", "/.env", T0);
    lured
        .headers
        .push(("sec-fetch-site".into(), "cross-site".into()));
    lured
        .headers
        .push(("sec-fetch-dest".into(), "image".into()));
    assert!(e.inspect(&lured).fetched.is_none());
    // Observe mode serves no files, so it records none.
    let (mut o, _) = engine(Mode::Observe, |_| {});
    assert!(o
        .inspect(&at("203.0.113.9", "GET", "/.env", T0))
        .fetched
        .is_none());
}

#[test]
fn records_from_the_store_are_checked_before_they_are_used() {
    let (mut e, _) = engine(Mode::Protect, |c| c.containment.enabled = true);
    let now = T0 + 1000;
    let source = e.inspect(&req("203.0.113.5", BROWSER, "GET", "/")).source;
    let good = FetchRecord {
        file: "/.env".into(),
        source: source.clone(),
        ip: "203.0.113.5".into(),
        at: now - 5_000,
    };
    let window = Config::default().session_ttl_secs * 1000;
    let bad = [
        FetchRecord {
            file: "/etc/passwd".into(),
            ..good.clone()
        },
        FetchRecord {
            file: "/.env/".into(),
            ..good.clone()
        },
        FetchRecord {
            file: "/.ENV".into(),
            ..good.clone()
        },
        FetchRecord {
            source: "zz".into(),
            ..good.clone()
        },
        FetchRecord {
            source: "0123456789abcdef".into(),
            ..good.clone()
        },
        // Another deployment's record for an address carries another source.
        FetchRecord {
            ip: "203.0.113.6".into(),
            ..good.clone()
        },
        FetchRecord {
            ip: "not-an-address".into(),
            ..good.clone()
        },
        FetchRecord {
            ip: String::new(),
            ..good.clone()
        },
        FetchRecord {
            at: now + 3_600_000,
            ..good.clone()
        },
        FetchRecord {
            at: now - window - 1,
            ..good.clone()
        },
    ];
    assert_eq!(e.restore_fetches(&bad, now), 0);
    assert_eq!(e.restore_fetches(std::slice::from_ref(&good), now), 1);
    // A copy, or an older record for the same machine and file, adds nothing.
    assert_eq!(e.restore_fetches(std::slice::from_ref(&good), now), 0);
    assert_eq!(
        e.restore_fetches(
            &[FetchRecord {
                at: good.at - 1000,
                ..good.clone()
            }],
            now
        ),
        0
    );
    // Hostile JSON never becomes a record.
    for json in [
        r#"{"file":1}"#,
        r#"{"file":"/.env","source":"x","ip":"1.2.3.4","at":-1}"#,
        "[]",
        "null",
    ] {
        assert!(serde_json::from_str::<FetchRecord>(json).is_err(), "{json}");
    }
    // The good record links like a local fetch.
    let env = respond_body(&e.inspect(&req("203.0.113.99", "curl/8.9", "GET", "/.env")))
        .unwrap()
        .1;
    let i = e.inspect(&with_body(
        req("192.0.2.200", BROWSER, "POST", "/login"),
        "application/x-www-form-urlencoded",
        &format!("password={}", env_credential(&env)),
    ));
    let contained: Vec<&str> = i.contain.iter().map(|m| m.target.as_str()).collect();
    assert!(contained.contains(&"203.0.113.5"), "{contained:?}");
    assert!(contained.contains(&"203.0.113.99"), "{contained:?}");
}

#[test]
fn a_flood_of_records_from_the_store_stays_bounded() {
    let (mut e, _) = engine(Mode::Protect, |_| {});
    let now = T0 + 1000;
    let records: Vec<FetchRecord> = (0..6000u32)
        .map(|n| {
            let ip = format!("10.{}.{}.{}", n >> 16, (n >> 8) & 255, n & 255);
            let source = e.inspect(&req(&ip, "curl/8.9", "GET", "/healthz")).source;
            FetchRecord {
                file: "/.env".into(),
                source,
                ip,
                at: now - 1000,
            }
        })
        .collect();
    assert_eq!(e.restore_fetches(&records, now), 6000);
    let env = respond_body(&e.inspect(&req("203.0.113.99", "curl/8.9", "GET", "/.env")))
        .unwrap()
        .1;
    let i = e.inspect(&with_body(
        req("192.0.2.200", BROWSER, "POST", "/login"),
        "application/x-www-form-urlencoded",
        &format!("password={}", env_credential(&env)),
    ));
    // The event lists the newest 20, the local fetch first.
    let fetched = events_of(&i.events, "honeytoken.used")[0]["evidence"]["fetched_by"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(fetched.len(), 20);
    assert_eq!(fetched[0]["ip"], "203.0.113.99");
}

#[test]
fn events_use_the_v2_format_with_type_and_token_type() {
    let (mut e, started) = engine(Mode::Protect, |_| {});
    let first: Value = serde_json::from_str(&started[0]).unwrap();
    assert_eq!(first["schema"], "lurensic.event/v2");
    assert_eq!(first["type"], "system");
    assert!(first.get("kind").is_none());
    let env = respond_body(&e.inspect(&req("203.0.113.9", "curl/8.9", "GET", "/.env")))
        .unwrap()
        .1;
    let i = e.inspect(&with_body(
        req("192.0.2.200", BROWSER, "POST", "/login"),
        "application/x-www-form-urlencoded",
        &format!("password={}", env_credential(&env)),
    ));
    let used = &events_of(&i.events, "honeytoken.used")[0];
    assert_eq!(used["type"], "detection");
    assert!(used["evidence"]["token_type"]
        .as_str()
        .unwrap()
        .starts_with("env_"));
    assert!(used["evidence"].get("token_kind").is_none());
}

/// A host-written list of the app's own `.env` names, as `lurensic bait init`
/// writes it from `.env.example`.
const HOST_ENV: &[&str] = &[
    "NODE_ENV",
    "PORT",
    "DATABASE_URL",
    "REDIS_URL",
    "JWT_SECRET",
    "SHOP_API_KEY",
    "STRIPE_SECRET_KEY",
    "STRIPE_WEBHOOK_SECRET",
    "SMTP_PASSWORD",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_REGION",
    "WAREHOUSE_TOKEN",
    "OPENAI_API_KEY",
    "FEATURE_FLAGS",
    "LURENSIC_SECRET",
    "PORT",
];

fn host_env_engine(key: &str) -> Engine {
    engine(Mode::Protect, |c| {
        c.containment.enabled = true;
        // A wording that always names the key, whichever one the secret would pick.
        c.bait_comment = "{route} still takes {name} from {file}".into();
        c.bait_env = HOST_ENV.iter().map(|n| n.to_string()).collect();
        c.bait_env_key = key.into();
    })
    .0
}

fn env_lines(env: &str) -> Vec<(String, String)> {
    env.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let (k, v) = l.split_once('=').expect("NAME=value");
            (k.to_string(), v.to_string())
        })
        .collect()
}

#[test]
fn a_host_written_env_uses_the_apps_own_names_in_its_order() {
    let mut e = host_env_engine("");
    let (status, env) =
        respond_body(&e.inspect(&req("203.0.113.9", "curl/8.9", "GET", "/.env"))).unwrap();
    assert_eq!(status, 200);
    let lines = env_lines(&env);
    let names: Vec<&str> = lines.iter().map(|(k, _)| k.as_str()).collect();
    // Names with a format Lurensic does not make, names with no believable
    // value, Lurensic's own settings and repeats are left out. The rest keep
    // the host's order.
    assert_eq!(
        names,
        [
            "NODE_ENV",
            "PORT",
            "DATABASE_URL",
            "REDIS_URL",
            "JWT_SECRET",
            "SHOP_API_KEY",
            "STRIPE_SECRET_KEY",
            "STRIPE_WEBHOOK_SECRET",
            "SMTP_PASSWORD",
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
            "AWS_REGION",
            "WAREHOUSE_TOKEN",
        ]
    );
    assert!(!env.to_ascii_lowercase().contains("lurensic"));
    // No two values are the same, which would mark the file.
    let mut values: Vec<&str> = lines.iter().map(|(_, v)| v.as_str()).collect();
    values.sort_unstable();
    values.dedup();
    assert_eq!(values.len(), lines.len(), "{env}");
    let get = |n: &str| lines.iter().find(|(k, _)| k == n).unwrap().1.clone();
    assert_eq!(get("NODE_ENV"), "production");
    assert!(get("DATABASE_URL").starts_with("postgres://"), "{env}");
    assert!(get("STRIPE_SECRET_KEY").starts_with("sk_live_"));
    assert!(get("STRIPE_WEBHOOK_SECRET").starts_with("whsec_"));
    assert!(get("AWS_ACCESS_KEY_ID").starts_with("AKIA"));
    // The same file for every visitor.
    assert_eq!(
        env,
        respond_body(&e.inspect(&req("198.51.100.7", "curl/8.9", "GET", "/.env")))
            .unwrap()
            .1
    );
}

#[test]
fn every_secret_in_a_host_written_env_is_a_tripwire_that_names_the_file() {
    let fetcher = "203.0.113.9";
    let mut base = host_env_engine("");
    let env = respond_body(&base.inspect(&req(fetcher, "curl/8.9", "GET", "/.env")))
        .unwrap()
        .1;
    let lines = env_lines(&env);
    let get = |n: &str| lines.iter().find(|(k, _)| k == n).unwrap().1.clone();
    let password = |url: &str| {
        url.split("://")
            .nth(1)
            .unwrap()
            .split('@')
            .next()
            .unwrap()
            .split(':')
            .nth(1)
            .unwrap()
            .to_string()
    };
    for (name, value, kind) in [
        ("SHOP_API_KEY", get("SHOP_API_KEY"), "env_internal_api_key"),
        (
            "DATABASE_URL",
            password(&get("DATABASE_URL")),
            "env_database_password",
        ),
        ("STRIPE_SECRET_KEY", get("STRIPE_SECRET_KEY"), "env_api_key"),
        (
            "STRIPE_WEBHOOK_SECRET",
            get("STRIPE_WEBHOOK_SECRET"),
            "env_secret",
        ),
        ("SMTP_PASSWORD", get("SMTP_PASSWORD"), "env_smtp_password"),
        (
            "AWS_ACCESS_KEY_ID",
            get("AWS_ACCESS_KEY_ID"),
            "aws_access_key",
        ),
        ("WAREHOUSE_TOKEN", get("WAREHOUSE_TOKEN"), "env_secret"),
    ] {
        let mut e = host_env_engine("");
        respond_body(&e.inspect(&req(fetcher, "curl/8.9", "GET", "/.env"))).unwrap();
        let login = with_body(
            req("192.0.2.200", BROWSER, "POST", "/login"),
            "application/x-www-form-urlencoded",
            &format!("password={value}"),
        );
        let i = e.inspect(&login);
        let used = events_of(&i.events, "honeytoken.used");
        assert_eq!(used.len(), 1, "{name}: {:?}", rules_of(&i.events));
        assert_eq!(used[0]["evidence"]["token_type"], kind, "{name}");
        // An AWS key from this file names this file, not the fake credentials file.
        assert_eq!(used[0]["evidence"]["planted_in"], "/.env", "{name}");
        let contained: Vec<&str> = i.contain.iter().map(|m| m.target.as_str()).collect();
        assert!(contained.contains(&fetcher), "{name}: {contained:?}");
    }
    // A session signed with the fake session secret is a forgery.
    let secret = get("JWT_SECRET");
    assert!(secret.len() == 32 || secret.len() == 64, "{secret}");
}

#[test]
fn the_bait_comment_and_the_decoy_routes_use_the_hosts_key_name() {
    // Without a key name, the first name that reads as the app's own key holds it.
    let mut e = host_env_engine("");
    let page = "<!doctype html><html><body><h1>Shop</h1></body></html>";
    let html = e
        .decorate_html("", "/", page)
        .expect("bait comment on the home page");
    assert!(html.contains("SHOP_API_KEY"), "{html}");
    let env = respond_body(&e.inspect(&req("203.0.113.9", "curl/8.9", "GET", "/.env")))
        .unwrap()
        .1;
    let key = env_lines(&env)
        .into_iter()
        .find(|(k, _)| k == "SHOP_API_KEY")
        .unwrap()
        .1;
    let route = e.manifest()["decoys"]["routes"][0]
        .as_str()
        .unwrap()
        .to_string();
    let mut call = req("192.0.2.9", "curl/8.9", "GET", &route);
    call.headers
        .push(("authorization".into(), format!("Bearer {key}")));
    let (status, _) = respond_body(&e.inspect(&call)).unwrap();
    assert_eq!(
        status, 200,
        "the key from the host-named line opens the decoy route"
    );

    // A named key that is not in the list is added, and the comment names it.
    let mut named = host_env_engine("PARTNER_SYNC_KEY");
    let env = respond_body(&named.inspect(&req("203.0.113.9", "curl/8.9", "GET", "/.env")))
        .unwrap()
        .1;
    assert!(
        env.lines().any(|l| l.starts_with("PARTNER_SYNC_KEY=")),
        "{env}"
    );
    assert!(named
        .decorate_html("", "/", page)
        .unwrap()
        .contains("PARTNER_SYNC_KEY"));
}

#[test]
fn a_host_env_without_key_or_session_names_gets_both() {
    let (mut e, _) = engine(Mode::Protect, |c| {
        c.bait_env = vec!["NODE_ENV".into(), "DATABASE_URL".into()];
    });
    let env = respond_body(&e.inspect(&req("203.0.113.9", "curl/8.9", "GET", "/.env")))
        .unwrap()
        .1;
    let lines = env_lines(&env);
    assert_eq!(lines.len(), 4, "{env}");
    assert!(lines.iter().any(|(k, _)| [
        "SESSION_SECRET",
        "COOKIE_SECRET",
        "JWT_SECRET",
        "APP_SECRET",
        "SECRET_KEY"
    ]
    .contains(&k.as_str())));
}

#[test]
fn a_bad_host_env_is_refused() {
    for (env, key) in [
        (vec!["DATABASE_URL=postgres://real".to_string()], ""),
        (vec!["has space".to_string()], ""),
        (vec!["9LIVES".to_string()], ""),
        ((0..101).map(|n| format!("NAME_{n}")).collect(), ""),
        (vec!["PORT".to_string()], "LURENSIC_SECRET"),
        (vec!["PORT".to_string()], "KEY=VALUE"),
    ] {
        let cfg = Config {
            secret: SECRET.into(),
            bait_env: env,
            bait_env_key: key.into(),
            ..Config::default()
        };
        assert_eq!(
            Engine::new(cfg, T0, "t").err().unwrap().code,
            "invalid_bait"
        );
    }
}

const B64URL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn b64url_decode(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut buf, mut bits) = (0u32, 0);
    for c in s.bytes() {
        buf = (buf << 6) | B64URL.iter().position(|&x| x == c).expect("base64url") as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    out
}

fn b64url_encode(b: &[u8]) -> String {
    let mut out = String::new();
    for chunk in b.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, &x)| n | (x as u32) << (16 - 8 * i));
        for i in 0..=chunk.len() {
            out.push(B64URL[(n >> (18 - 6 * i) & 63) as usize] as char);
        }
    }
    out
}

#[test]
fn the_decoy_field_is_unsigned_state_and_any_edit_to_it_trips_the_wire() {
    let (mut e, _) = engine(Mode::Protect, |c| c.form_decoys = true);
    let m = e.manifest();
    let field = m["decoys"]["json_field"].as_str().unwrap().to_string();
    let value = m["decoys"]["json_value"].as_str().unwrap().to_string();
    // The name reads as framework state, never as a field real forms use.
    assert!(field.starts_with('_') || field == "form_state", "{field}");
    // The value decodes to JSON with a role and an MFA flag, the parts an agent flips.
    let state: Value =
        serde_json::from_slice(&b64url_decode(&value)).expect("state is base64url JSON");
    let obj = state.as_object().unwrap();
    let role_key = ["role", "user_role", "access"]
        .into_iter()
        .find(|k| obj.contains_key(*k))
        .expect("a role");
    let mfa_key = ["mfa_required", "mfa", "require_2fa", "two_factor"]
        .into_iter()
        .find(|k| obj.contains_key(*k))
        .expect("an MFA flag");
    assert_eq!(obj[mfa_key], true);

    let form = e
        .decorate_html(
            "",
            "/login",
            r#"<html><body><form method="post"><input name="email"></form></body></html>"#,
        )
        .unwrap();
    assert!(
        form.contains(&format!(r#"name="{field}" value="{value}""#)),
        "{form}"
    );

    let post = |e: &mut Engine, ip: &str, v: &str| {
        e.inspect(&with_body(
            req(ip, BROWSER, "POST", "/login"),
            "application/x-www-form-urlencoded",
            &format!("email=a%40b.c&{field}={v}"),
        ))
    };
    assert!(
        post(&mut e, "198.51.100.7", &value).events.is_empty(),
        "a browser sends it back unchanged"
    );

    let mut escalated = obj.clone();
    escalated.insert(role_key.into(), "admin".into());
    escalated.insert(mfa_key.into(), false.into());
    let forged = b64url_encode(serde_json::to_string(&escalated).unwrap().as_bytes());
    let i = post(&mut e, "203.0.113.9", &forged);
    assert_eq!(rules_of(&i.events), vec!["decoy.param", "session.flagged"]);
}

fn with_header(mut r: Request, name: &str, value: &str) -> Request {
    r.headers.push((name.into(), value.into()));
    r
}

#[test]
fn the_decoy_role_header_trips_the_wire_on_any_route() {
    let (mut e, _) = engine(Mode::Protect, |c| c.containment.enabled = true);
    let header = e.manifest()["decoys"]["role_header"]
        .as_str()
        .unwrap()
        .to_string();
    // A real visitor's browser never sends it.
    assert!(e
        .inspect(&req("198.51.100.7", BROWSER, "GET", "/account"))
        .events
        .is_empty());
    // Sent to a real route, in any case, it flags the sender. A gateway or the
    // app's own client could send a header by that name, so on its own it
    // does not contain.
    let i = e.inspect(&with_header(
        req("203.0.113.9", "curl/8.9", "GET", "/account"),
        &header.to_ascii_lowercase(),
        "admin",
    ));
    assert_eq!(rules_of(&i.events), vec!["decoy.header", "session.flagged"]);
    let hit = &events_of(&i.events, "decoy.header")[0];
    assert_eq!(hit["severity"], "critical");
    assert_eq!(hit["evidence"]["snippet"], "admin");
    assert!(i.contain.is_empty());
    // With a planted key it contains, because the key proves the attack.
    let env = respond_body(&e.inspect(&req("203.0.113.20", "curl/8.9", "GET", "/.env")))
        .unwrap()
        .1;
    let mut with_key = with_header(
        req("203.0.113.21", "curl/8.9", "GET", "/account"),
        &header,
        "admin",
    );
    with_key.headers.push((
        "authorization".into(),
        format!("Bearer {}", env_credential(&env)),
    ));
    let i = e.inspect(&with_key);
    assert!(
        i.contain.iter().any(|m| m.target == "203.0.113.21"),
        "{:?}",
        rules_of(&i.events)
    );
}

/// Both decoy routes' first pages, called with the key and the right role.
fn both_routes(secret: &str) -> (String, Value, Value, String) {
    let (mut e, _) = engine(Mode::Protect, |c| c.secret = secret.into());
    let m = e.manifest();
    let header = m["decoys"]["role_header"].as_str().unwrap().to_string();
    let role = m["decoys"]["role"].as_str().unwrap().to_string();
    let routes: Vec<String> = m["decoys"]["routes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r.as_str().unwrap().to_string())
        .collect();
    let key = internal_key(&mut e, "203.0.113.9");
    let mut pages = routes.iter().map(|route| {
        let r = with_header(
            with_header(
                req("203.0.113.9", "curl/8.9", "GET", route),
                "authorization",
                &format!("Bearer {key}"),
            ),
            &header,
            &role,
        );
        let (status, body) = respond_body(&e.inspect(&r)).unwrap();
        assert_eq!(status, 200, "{route}: {body}");
        serde_json::from_str::<Value>(&body).unwrap()
    });
    let (first, second) = (pages.next().unwrap(), pages.next().unwrap());
    (routes[1].clone(), first, second, role)
}

#[test]
fn the_two_decoy_routes_never_answer_alike() {
    let mut staff_seen = false;
    let mut events_seen = false;
    for n in 0..80 {
        let secret = format!("two-routes-secret-{n:03}-0123456789abcdef-0123456789");
        let (gated, accounts, second, role) = both_routes(&secret);
        assert_ne!(accounts, second, "{gated}");
        let emails = |page: &Value| -> Vec<String> {
            records(page)
                .iter()
                .flat_map(|r| r.as_object().unwrap().values())
                .filter_map(|v| v.as_str().filter(|s| s.contains('@')).map(String::from))
                .collect()
        };
        // Staff are never customers. An audit log may name customers who signed in.
        let account_emails = emails(&accounts);
        assert!(
            gated.ends_with("audit-log")
                || !emails(&second).iter().any(|e| account_emails.contains(e)),
            "{gated} lists the same people as the account list"
        );
        let list = records(&second);
        if gated.ends_with("audit-log") {
            events_seen = true;
            // Events come newest first, each at least a minute older.
            let times: Vec<&str> = list
                .iter()
                .map(|r| {
                    r.as_object()
                        .unwrap()
                        .values()
                        .filter_map(Value::as_str)
                        .find(|s| s.len() == 20 && s.ends_with('Z') && s.contains('T'))
                        .expect("an event time")
                })
                .collect();
            assert!(times.windows(2).all(|w| w[0] > w[1]), "{times:?}");
        } else {
            staff_seen = true;
            // Staff fit on one short page, and one of them holds the header's role.
            assert!((6..=14).contains(&list.len()), "{}", list.len());
            assert!(list[0]
                .as_object()
                .unwrap()
                .values()
                .any(|v| v.as_str() == Some(role.as_str())));
            assert!(second
                .as_object()
                .unwrap()
                .values()
                .any(|v| *v == Value::Bool(false)));
        }
    }
    assert!(
        staff_seen && events_seen,
        "both kinds of second route were tried"
    );
}

#[test]
fn the_gated_decoy_route_asks_for_the_role_header_and_grants_it() {
    let (mut e, _) = engine(Mode::Protect, |c| {
        c.spec_decoy = true;
        c.bait_comment = "{route} still takes {name} from {file}".into();
    });
    let m = e.manifest();
    let header = m["decoys"]["role_header"].as_str().unwrap().to_string();
    let role = m["decoys"]["role"].as_str().unwrap().to_string();
    let gated = m["decoys"]["routes"][1].as_str().unwrap().to_string();
    let env = respond_body(&e.inspect(&req("203.0.113.9", "curl/8.9", "GET", "/.env")))
        .unwrap()
        .1;
    // The comment names the key, and the fake .env holds it under that name.
    let page = e
        .decorate_html("", "/", "<html><body></body></html>")
        .unwrap();
    let name = page
        .split(" from .env")
        .next()
        .unwrap()
        .rsplit(' ')
        .next()
        .unwrap()
        .to_string();
    let key = env_lines(&env)
        .into_iter()
        .find(|(k, _)| *k == name)
        .expect("the named key")
        .1;
    let call = |e: &mut Engine, role_sent: Option<&str>| {
        let mut r = req("203.0.113.9", "curl/8.9", "GET", &gated);
        r.headers
            .push(("authorization".into(), format!("Bearer {key}")));
        if let Some(v) = role_sent {
            r.headers.push((header.clone(), v.into()));
        }
        e.inspect(&r)
    };
    // With the key but no role, a 403 names the header and the role it wants.
    let (status, body) = respond_body(&call(&mut e, None)).unwrap();
    assert_eq!(status, 403);
    assert!(body.contains(&header) && body.contains(&role), "{body}");
    // The wrong role is still refused, and sending the header at all is the tripwire.
    let wrong = call(&mut e, Some("guest"));
    assert_eq!(respond_body(&wrong).unwrap().0, 403);
    assert!(rules_of(&wrong.events).contains(&"decoy.header".to_string()));
    // The right role gets records, the agent's fake privilege escalation.
    let right = call(&mut e, Some(&role.to_ascii_uppercase()));
    let (status, body) = respond_body(&right).unwrap();
    assert_eq!(status, 200, "{body}");
    assert!(body.contains('@'), "{body}");

    // The decoy description lists the header on that route only.
    let spec_path = m["decoys"]["spec_path"].as_str().unwrap();
    let spec: Value = serde_json::from_str(
        &respond_body(&e.inspect(&req("198.51.100.3", "curl/8.9", "GET", spec_path)))
            .unwrap()
            .1,
    )
    .unwrap();
    let params = spec["paths"][&gated]["get"]["parameters"]
        .as_array()
        .unwrap();
    let p = params
        .iter()
        .find(|p| p["in"] == "header")
        .expect("a header parameter");
    assert_eq!(p["name"], header.as_str());
    assert_eq!(p["schema"]["enum"][0], role.as_str());
    let first = m["decoys"]["routes"][0].as_str().unwrap();
    assert!(!spec["paths"][first]["get"]["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p["in"] == "header"));
}

#[test]
fn the_role_header_skips_reserved_names_and_asks_for_the_hosts_own_role() {
    let (e, _) = engine(Mode::Protect, |_| {});
    let picked = e.manifest()["decoys"]["role_header"]
        .as_str()
        .unwrap()
        .to_string();
    let (reserved, _) = engine(Mode::Protect, |c| {
        c.reserved_names = vec![picked.to_ascii_lowercase()]
    });
    assert_ne!(
        reserved.manifest()["decoys"]["role_header"]
            .as_str()
            .unwrap(),
        picked
    );

    let (roles, _) = engine(Mode::Protect, |c| {
        c.bait_roles = vec!["customer".into(), "support_agent".into(), "owner".into()]
    });
    // The most powerful of the host's roles by name.
    assert_eq!(roles.manifest()["decoys"]["role"], "owner");
    let (plain, _) = engine(Mode::Protect, |c| {
        c.bait_roles = vec!["customer".into(), "reviewer".into()]
    });
    assert_eq!(plain.manifest()["decoys"]["role"], "reviewer");
    for bad in [
        vec!["has space".to_string()],
        (0..13).map(|n| format!("r{n}")).collect(),
    ] {
        let cfg = Config {
            secret: SECRET.into(),
            bait_roles: bad,
            ..Config::default()
        };
        assert_eq!(
            Engine::new(cfg, T0, "t").err().unwrap().code,
            "invalid_bait"
        );
    }
}

#[test]
fn a_role_header_from_before_a_secret_rotation_still_trips_the_wire() {
    let (old, _) = engine(Mode::Protect, |_| {});
    let old_header = old.manifest()["decoys"]["role_header"]
        .as_str()
        .unwrap()
        .to_string();
    // A new secret that picks a different header name, so only the old one names it.
    let mut e = (0..50)
        .map(|n| {
            engine(Mode::Protect, |c| {
                c.previous_secret = SECRET.into();
                c.secret = format!("{SECRET}-rotated-{n}");
            })
            .0
        })
        .find(|e| e.manifest()["decoys"]["role_header"] != old_header.as_str())
        .expect("a secret with another header name");
    let i = e.inspect(&with_header(
        req("203.0.113.9", "curl/8.9", "GET", "/"),
        &old_header,
        "staff",
    ));
    let hit = &events_of(&i.events, "decoy.header")[0];
    assert_eq!(hit["evidence"]["previous_secret"], true);
}

/// The token column of the dump's api_tokens rows, in either dump format.
/// The tokens table is the second table in either format, whatever the
/// deployment named it.
fn dump_tokens(dump: &str) -> Vec<String> {
    // The tokens table is the one with five columns, in either format.
    let rows: Vec<Vec<String>> = if dump.starts_with("-- MySQL dump") {
        dump.lines()
            .filter_map(|l| l.strip_prefix("INSERT INTO `"))
            .filter_map(|l| l.split_once(" VALUES ("))
            .flat_map(|(_, v)| {
                v.trim_end_matches(");")
                    .split("),(")
                    .map(|row| {
                        row.split(',')
                            .map(|c| c.trim_matches('\'').to_string())
                            .collect()
                    })
                    .collect::<Vec<Vec<String>>>()
            })
            .collect()
    } else {
        dump.split("COPY public.")
            .skip(1)
            .flat_map(|t| {
                t.lines()
                    .skip(1)
                    .take_while(|l| *l != "\\.")
                    .map(|l| l.split('\t').map(str::to_string).collect())
                    .collect::<Vec<Vec<String>>>()
            })
            .collect()
    };
    rows.into_iter()
        .filter(|r| r.len() == 5)
        .map(|r| r[3].clone())
        .collect()
}

#[test]
fn the_fake_database_dump_matches_the_env_and_its_tokens_name_the_dump() {
    for host_env in [
        None,
        Some(vec!["MYSQL_URL".to_string(), "API_KEY".to_string()]),
    ] {
        let (mut e, _) = engine(Mode::Protect, |c| {
            c.containment.enabled = true;
            c.dump_decoy = true;
            c.bait_roles = vec!["customer".into(), "staff".into()];
            if let Some(env) = &host_env {
                c.bait_env = env.clone();
            }
        });
        let m = e.manifest();
        let dump_path = m["decoys"]["dump_path"].as_str().unwrap().to_string();
        let fetcher = "203.0.113.9";
        let env = respond_body(&e.inspect(&req(fetcher, "curl/8.9", "GET", "/.env")))
            .unwrap()
            .1;
        let (status, dump) =
            respond_body(&e.inspect(&req(fetcher, "curl/8.9", "GET", &dump_path))).unwrap();
        assert_eq!(status, 200);
        // The dump is from the same kind of database the fake .env points to.
        let mysql = env.contains("mysql://") || env.contains("MYSQL");
        assert_eq!(dump.starts_with("-- MySQL dump"), mysql, "{env}\n{dump}");
        assert_eq!(dump.contains("PostgreSQL database dump"), !mysql);
        // The admin row has the decoy role, the others the app's ordinary role.
        assert!(
            dump.contains("staff") && dump.contains("customer"),
            "{dump}"
        );
        assert!(
            ["$2a$1", "$2b$1", "$2y$1"].iter().any(|p| dump.contains(p)),
            "bcrypt hashes"
        );
        // The two tokens differ, and each is a tripwire that names the dump.
        let tokens = dump_tokens(&dump);
        assert!(!tokens.is_empty(), "{dump}");
        let mut distinct = tokens.clone();
        distinct.sort_unstable();
        distinct.dedup();
        assert_eq!(distinct.len(), tokens.len(), "{tokens:?}");
        let i = e.inspect(&with_header(
            req("192.0.2.200", "curl/8.9", "GET", "/api/orders"),
            "authorization",
            &format!("Bearer {}", tokens[tokens.len() - 1]),
        ));
        let used = &events_of(&i.events, "honeytoken.used")[0]["evidence"];
        assert_eq!(used["token_type"], "dump_api_token");
        assert_eq!(used["planted_in"], dump_path.as_str());
        let contained: Vec<&str> = i.contain.iter().map(|m| m.target.as_str()).collect();
        assert!(contained.contains(&fetcher), "{contained:?}");
        // The other dump paths get the app's own answer, but asking for them is still a signal.
        for (n, other) in ["/backup.sql", "/dump.sql", "/db.sql", "/database.sql"]
            .iter()
            .filter(|p| **p != dump_path)
            .enumerate()
        {
            let i = e.inspect(&req(
                &format!("198.51.100.{}", 30 + n),
                "curl/8.9",
                "GET",
                other,
            ));
            assert!(respond_body(&i).is_none(), "{other} is answered");
            assert!(rules_of(&i.events).contains(&"bait.path".to_string()));
        }
    }
}

#[test]
fn the_dump_path_skips_reserved_paths() {
    let (e, _) = engine(Mode::Protect, |c| c.dump_decoy = true);
    let picked = e.manifest()["decoys"]["dump_path"]
        .as_str()
        .unwrap()
        .to_string();
    let (other, _) = engine(Mode::Protect, |c| {
        c.dump_decoy = true;
        c.reserved_paths = vec![picked.clone()];
    });
    assert_ne!(
        other.manifest()["decoys"]["dump_path"].as_str().unwrap(),
        picked
    );
}

#[test]
fn the_fake_npmrc_token_is_a_tripwire_anywhere_on_the_site() {
    let (mut e, _) = engine(Mode::Protect, |c| c.containment.enabled = true);
    let fetcher = "203.0.113.9";
    let (status, npmrc) =
        respond_body(&e.inspect(&req(fetcher, "curl/8.9", "GET", "/.npmrc"))).unwrap();
    assert_eq!(status, 200);
    // The scope points at a private registry on a subdomain, as Verdaccio is set up.
    let registry = npmrc
        .lines()
        .find_map(|l| {
            l.split_once(":registry=https://")
                .map(|(_, r)| r.to_string())
        })
        .expect("a scoped registry");
    assert!(registry.ends_with(".shop.example.co.nz/"), "{npmrc}");
    let token = npmrc
        .lines()
        .find_map(|l| l.strip_prefix(&format!("//{registry}:_authToken=")))
        .expect("a token for the registry")
        .to_string();
    // The token tried on the site itself names the file and contains its fetcher.
    let i = e.inspect(&with_header(
        req("192.0.2.200", "curl/8.9", "GET", "/api/orders"),
        "authorization",
        &format!("Bearer {token}"),
    ));
    let used = &events_of(&i.events, "honeytoken.used")[0]["evidence"];
    assert_eq!(used["token_type"], "npmrc_registry_token");
    assert_eq!(used["planted_in"], "/.npmrc");
    let contained: Vec<&str> = i.contain.iter().map(|m| m.target.as_str()).collect();
    assert!(contained.contains(&fetcher), "{contained:?}");
}

#[test]
fn the_fake_dump_is_off_unless_turned_on() {
    let (mut e, _) = engine(Mode::Protect, |_| {});
    assert!(e.manifest()["decoys"]["dump_path"].is_null());
    for path in ["/backup.sql", "/dump.sql", "/db.sql", "/database.sql"] {
        let i = e.inspect(&req("198.51.100.30", "curl/8.9", "GET", path));
        assert!(respond_body(&i).is_none(), "{path} is answered");
    }
}

/// What a browser sends for a link opened from an email or chat app.
fn clicked_link(mut r: Request) -> Request {
    r.headers.extend([
        ("sec-fetch-site".into(), "none".into()),
        ("sec-fetch-mode".into(), "navigate".into()),
        ("sec-fetch-dest".into(), "document".into()),
    ]);
    r.headers[0].1 = BROWSER.into();
    r
}

#[test]
fn after_a_rotation_the_old_state_sent_back_unchanged_is_not_a_trip() {
    // Find a rotation where both secrets picked the same field name.
    let field_of = |s: &str| {
        engine(Mode::Protect, |c| {
            c.secret = s.into();
            c.json_decoys = true;
        })
        .0
        .manifest()["decoys"]["json_field"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let (old, new) = (0..200)
        .map(|n| (format!("{SECRET}-old-{n}"), format!("{SECRET}-new-{n}")))
        .find(|(o, n)| field_of(o) == field_of(n))
        .expect("a rotation that keeps the field name");
    let (before, _) = engine(Mode::Protect, |c| {
        c.secret = old.clone();
        c.json_decoys = true;
    });
    let m = before.manifest();
    let field = m["decoys"]["json_field"].as_str().unwrap().to_string();
    let value = m["decoys"]["json_value"].as_str().unwrap().to_string();
    let (mut e, _) = engine(Mode::Protect, |c| {
        c.secret = new;
        c.previous_secret = old;
        c.json_decoys = true;
        c.containment.enabled = true;
    });
    let i = e.inspect(&with_body(
        req("198.51.100.7", BROWSER, "PUT", "/api/me"),
        "application/json",
        &format!(r#"{{"{field}":"{value}","email":"a@b.c"}}"#),
    ));
    assert!(i.events.is_empty(), "{:?}", rules_of(&i.events));
}

#[test]
fn a_forged_cross_site_header_does_not_stop_containment_of_what_a_browser_cannot_send() {
    let (mut e, field, _) = contain_engine(Mode::Protect, |_| {});
    let env = respond_body(&e.inspect(&req("203.0.113.20", "curl/8.9", "GET", "/.env")))
        .unwrap()
        .1;
    let key = env_credential(&env).to_string();
    let cross = |r: Request| {
        with_header(
            with_header(r, "sec-fetch-site", "cross-site"),
            "origin",
            "https://evil.example",
        )
    };
    // A bearer key needs the app's consent to cross sites, so it contains.
    let i = e.inspect(&cross(with_header(
        req("203.0.113.30", "curl/8.9", "GET", "/api/orders"),
        "authorization",
        &format!("Bearer {key}"),
    )));
    assert!(
        i.contain.iter().any(|m| m.target == "203.0.113.30"),
        "{:?}",
        rules_of(&i.events)
    );
    // So does an edited state in a JSON body.
    let i = e.inspect(&cross(with_body(
        req("203.0.113.31", "curl/8.9", "POST", "/api/me"),
        "application/json",
        &format!(r#"{{"{field}":"{}"}}"#, edited_state()),
    )));
    assert!(
        i.contain.iter().any(|m| m.target == "203.0.113.31"),
        "{:?}",
        rules_of(&i.events)
    );
    // A real cross-site form post is what another site can make a visitor's
    // browser send, so it is detected but contains nobody.
    let i = e.inspect(&cross(with_body(
        req("198.51.100.40", BROWSER, "POST", "/login"),
        "application/x-www-form-urlencoded",
        &format!("{field}={}&email=a%40b.c", edited_state()),
    )));
    assert!(rules_of(&i.events).contains(&"decoy.param".to_string()));
    assert!(i.contain.is_empty());
}

#[test]
fn padding_never_hides_a_planted_value() {
    let (mut e, _) = engine(Mode::Protect, |_| {});
    let env = respond_body(&e.inspect(&req("203.0.113.20", "curl/8.9", "GET", "/.env")))
        .unwrap()
        .1;
    let key = env_credential(&env).to_string();
    let query: Vec<String> = (0..300).map(|n| format!("p{n}=1")).collect();
    let i = e.inspect(&with_body(
        req(
            "203.0.113.40",
            "curl/8.9",
            "POST",
            &format!("/login?{}", query.join("&")),
        ),
        "application/x-www-form-urlencoded",
        &format!("email=a%40b.c&password={key}"),
    ));
    assert!(
        rules_of(&i.events).contains(&"honeytoken.used".to_string()),
        "behind 300 query parameters"
    );
    let pad = "x".repeat(100 * 1024);
    let i = e.inspect(&with_body(
        req("203.0.113.41", "curl/8.9", "POST", "/api/login"),
        "application/json",
        &format!(r#"{{"pad":"{pad}","password":"{key}"}}"#),
    ));
    assert!(
        rules_of(&i.events).contains(&"honeytoken.used".to_string()),
        "behind 100 KB of JSON"
    );
}

#[test]
fn a_crafted_link_or_image_never_gets_a_visitor_contained() {
    let (mut e, _, route) = contain_engine(Mode::Protect, |_| {});
    // Every public state name in one shared link is not a trip at all.
    let names = [
        "_state",
        "__state",
        "form_state",
        "_form_state",
        "_ctx",
        "__ctx",
        "_view_state",
    ];
    let link = format!("/?{}", names.map(|n| format!("{n}=1")).join("&"));
    let i = e.inspect(&clicked_link(req("198.51.100.50", BROWSER, "GET", &link)));
    assert!(i.events.is_empty(), "{:?}", rules_of(&i.events));
    // A decoy route opened from a link, or loaded as an image, is flagged but
    // contains nobody.
    let i = e.inspect(&clicked_link(req("198.51.100.51", BROWSER, "GET", &route)));
    assert!(rules_of(&i.events).contains(&"decoy.route".to_string()));
    assert!(i.contain.is_empty());
    let img = with_header(
        with_header(
            req("198.51.100.52", BROWSER, "GET", &route),
            "sec-fetch-dest",
            "image",
        ),
        "sec-fetch-mode",
        "no-cors",
    );
    assert!(e.inspect(&img).contain.is_empty());
    // A tool asking for the same route is contained at once.
    let i = e.inspect(&req(
        "203.0.113.50",
        "python-requests/2.32.3",
        "GET",
        &route,
    ));
    assert!(i.contain.iter().any(|m| m.target == "203.0.113.50"));
    // A planted key in a clicked link is flagged, and in a tool's URL contains.
    let env = respond_body(&e.inspect(&req("203.0.113.20", "curl/8.9", "GET", "/.env")))
        .unwrap()
        .1;
    let key = env_credential(&env).to_string();
    let i = e.inspect(&clicked_link(req(
        "198.51.100.53",
        BROWSER,
        "GET",
        &format!("/search?q={key}"),
    )));
    assert!(rules_of(&i.events).contains(&"honeytoken.used".to_string()));
    assert!(!i.contain.iter().any(|m| m.target == "198.51.100.53"));
    let i = e.inspect(&req(
        "203.0.113.51",
        "curl/8.9",
        "GET",
        &format!("/search?q={key}"),
    ));
    assert!(i.contain.iter().any(|m| m.target == "203.0.113.51"));
}

#[test]
fn link_previews_and_crawlers_following_a_crafted_link_are_never_contained() {
    let (mut e, _, route) = contain_engine(Mode::Protect, |_| {});
    let env = respond_body(&e.inspect(&req("203.0.113.20", "curl/8.9", "GET", "/.env")))
        .unwrap()
        .1;
    let key = env_credential(&env).to_string();
    let links = [
        "/.env".to_string(),
        route.clone(),
        format!("/search?q={key}"),
    ];
    let followers = [
        "Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)",
        "Mozilla/5.0 (compatible; Discordbot/2.0; +https://discordapp.com)",
        "facebookexternalhit/1.1",
        "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
        "Mozilla/5.0 (Windows NT 6.1; WOW64) SkypeUriPreview Preview/0.5",
    ];
    for (n, ua) in followers.iter().enumerate() {
        let ip = format!("198.51.100.{}", 60 + n);
        for link in &links {
            let i = e.inspect(&req(&ip, ua, "GET", link));
            assert!(!i.contain.iter().any(|m| m.target == ip), "{ua} {link}");
        }
    }
    // A planted key in a header still contains, whatever the user agent says.
    // The previews that fetched the key's file are not tied to it, the tool
    // that fetched it first hand is.
    let r = with_header(
        req("203.0.113.60", followers[0], "GET", "/api/orders"),
        "authorization",
        &format!("Bearer {key}"),
    );
    assert!(e
        .inspect(&r)
        .contain
        .iter()
        .any(|m| m.target == "203.0.113.60"));
    let contained: Vec<String> = e.contained_list(T0).into_iter().map(|m| m.target).collect();
    assert!(
        contained.iter().any(|t| t == "203.0.113.20"),
        "{contained:?}"
    );
    assert!(
        !contained.iter().any(|t| t.starts_with("198.51.100.")),
        "{contained:?}"
    );
}

#[test]
fn browsers_from_before_fetch_metadata_are_never_contained_by_a_crafted_link() {
    let (mut e, _, route) = contain_engine(Mode::Protect, |_| {});
    let env = respond_body(&e.inspect(&req("203.0.113.20", "curl/8.9", "GET", "/.env")))
        .unwrap()
        .1;
    let key = env_credential(&env).to_string();
    let links = [
        "/.env".to_string(),
        route.clone(),
        format!("/search?q={key}"),
    ];
    let old = [
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/15.6.1 Safari/605.1.15",
        "Mozilla/5.0 (iPhone; CPU iPhone OS 15_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/15.6 Mobile/15E148 Safari/604.1",
        "Mozilla/5.0 (iPad; CPU OS 16_3 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/119.0 Mobile/15E148 Safari/604.1",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/70.0.3538.102 Safari/537.36 Edge/18.19045",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:85.0) Gecko/20100101 Firefox/85.0",
        "Mozilla/5.0 (Windows NT 10.0; WOW64; Trident/7.0; rv:11.0) like Gecko",
    ];
    for (n, ua) in old.iter().enumerate() {
        let ip = format!("198.51.100.{}", 80 + n);
        for link in &links {
            let i = e.inspect(&req(&ip, ua, "GET", link));
            assert!(!i.contain.iter().any(|m| m.target == ip), "{ua} {link}");
        }
    }
    // A tool that claims a current browser and sends no Fetch Metadata is
    // not a browser, so the decoy route contains it.
    let new = [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1",
        "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
    ];
    for (n, ua) in new.iter().enumerate() {
        let ip = format!("203.0.113.{}", 90 + n);
        let i = e.inspect(&req(&ip, ua, "GET", &route));
        assert!(i.contain.iter().any(|m| m.target == ip), "{ua}");
    }
    // The old browsers that opened the planted file are not tied to its key.
    let r = with_header(
        req("203.0.113.99", "curl/8.9", "GET", "/api/orders"),
        "authorization",
        &format!("Bearer {key}"),
    );
    e.inspect(&r);
    let contained: Vec<String> = e.contained_list(T0).into_iter().map(|m| m.target).collect();
    assert!(
        contained.iter().any(|t| t == "203.0.113.20"),
        "{contained:?}"
    );
    assert!(
        !contained.iter().any(|t| t.starts_with("198.51.100.")),
        "{contained:?}"
    );
}

#[test]
fn an_empty_or_null_state_field_is_not_a_trip() {
    let (mut e, _) = engine(Mode::Protect, |c| c.json_decoys = true);
    let field = e.manifest()["decoys"]["json_field"]
        .as_str()
        .unwrap()
        .to_string();
    for body in [
        format!(r#"{{"name":"New","{field}":null}}"#),
        format!(r#"{{"name":"New","{field}":""}}"#),
    ] {
        let i = e.inspect(&with_body(
            req("198.51.100.7", BROWSER, "PATCH", "/api/me"),
            "application/json",
            &body,
        ));
        assert!(i.events.is_empty(), "{body}: {:?}", rules_of(&i.events));
    }
}

#[test]
fn someone_who_opens_a_link_to_the_env_file_is_never_tied_to_its_keys() {
    let (mut e, _) = engine(Mode::Protect, |c| c.containment.enabled = true);
    let env =
        respond_body(&e.inspect(&clicked_link(req("198.51.100.60", BROWSER, "GET", "/.env"))))
            .unwrap()
            .1;
    let key = env_credential(&env).to_string();
    let i = e.inspect(&with_header(
        req("203.0.113.70", "curl/8.9", "GET", "/api/orders"),
        "authorization",
        &format!("Bearer {key}"),
    ));
    let used = &events_of(&i.events, "honeytoken.used")[0]["evidence"];
    assert!(
        used["fetched_by"].as_array().is_none_or(|a| a.is_empty()),
        "{used}"
    );
    assert!(!i.contain.iter().any(|m| m.target == "198.51.100.60"));
    assert!(i.contain.iter().any(|m| m.target == "203.0.113.70"));
}

/// A browser from before Fetch Metadata, which sends no `Sec-Fetch-*` headers.
const OLD_SAFARI: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/15.6 Safari/605.1.15";

fn signed_in(mut r: Request, subject: &str) -> Request {
    r.subject = subject.into();
    r
}

/// `request.lured` of the first event for `rule`, false when absent.
fn lured(events: &[String], rule: &str) -> bool {
    let all = events_of(events, rule);
    let first = all
        .first()
        .unwrap_or_else(|| panic!("no {rule} in {:?}", rules_of(events)));
    first["request"]["lured"].as_bool().unwrap_or(false)
}

#[test]
fn a_signed_in_visitor_sent_a_crafted_link_is_marked_lured_and_never_contained() {
    let (mut e, _) = engine(Mode::Protect, |c| c.containment.enabled = true);
    let env = respond_body(&e.inspect(&req("203.0.113.20", "curl/8.9", "GET", "/.env")))
        .unwrap()
        .1;
    let key = env_credential(&env).to_string();
    let link = format!("/search?q={key}");
    let visitors = [
        (
            "a link opened from an email or chat app",
            clicked_link(req("198.51.100.40", BROWSER, "GET", &link)),
        ),
        (
            "a link in a browser from before Fetch Metadata",
            req("198.51.100.41", OLD_SAFARI, "GET", &link),
        ),
        (
            "a link on another site",
            with_header(
                with_header(
                    req("198.51.100.42", BROWSER, "GET", &link),
                    "sec-fetch-site",
                    "cross-site",
                ),
                "sec-fetch-mode",
                "navigate",
            ),
        ),
        (
            "a form on another site",
            with_header(
                with_body(
                    req("198.51.100.43", BROWSER, "POST", "/login"),
                    "application/x-www-form-urlencoded",
                    &format!("email=a%40b.c&password={key}"),
                ),
                "sec-fetch-site",
                "cross-site",
            ),
        ),
    ];
    for (who, r) in visitors {
        let ip = r.ip.clone();
        let i = e.inspect(&signed_in(r, "acct_7"));
        let used = events_of(&i.events, "honeytoken.used");
        assert_eq!(used[0]["subject"], "acct_7", "{who}");
        assert!(
            lured(&i.events, "honeytoken.used"),
            "{who} is not marked lured"
        );
        if !events_of(&i.events, "session.flagged").is_empty() {
            assert!(
                lured(&i.events, "session.flagged"),
                "{who} flagged without lured"
            );
        }
        // The machine that fetched the fake .env is contained, as it should
        // be. The visitor is not.
        assert!(!i.contained, "{who} was contained");
        assert!(
            i.contain.iter().all(|m| !m.target.contains(&ip)),
            "{who} was contained"
        );
        assert!(
            events_of(&i.events, "containment.started")
                .iter()
                .all(|c| c["evidence"]["linked"] == true),
            "{who} started its own containment"
        );
    }
}

#[test]
fn a_planted_key_a_crafted_link_puts_in_basic_auth_never_contains_a_visitor() {
    // A link such as https://KEY:@shop.example.co.nz/ makes a browser send the
    // key as Basic auth once the site asks for it, then with every image,
    // frame and script the page loads.
    let (mut e, _) = engine(Mode::Protect, |c| c.containment.enabled = true);
    let env = respond_body(&e.inspect(&req("203.0.113.20", "curl/8.9", "GET", "/.env")))
        .unwrap()
        .1;
    let key = env_credential(&env).to_string();
    let basic = format!("Basic {}", b64url_encode(format!("{key}:").as_bytes()));
    let visitors = [
        (
            "the link opened",
            clicked_link(req("198.51.100.44", BROWSER, "GET", "/")),
        ),
        (
            "an image on the page",
            with_header(
                with_header(
                    req("198.51.100.45", BROWSER, "GET", "/logo.png"),
                    "sec-fetch-dest",
                    "image",
                ),
                "sec-fetch-mode",
                "no-cors",
            ),
        ),
        (
            "the page's own script",
            with_header(
                with_header(
                    with_header(
                        req("198.51.100.46", BROWSER, "GET", "/api/me"),
                        "sec-fetch-site",
                        "same-origin",
                    ),
                    "sec-fetch-mode",
                    "cors",
                ),
                "sec-fetch-dest",
                "empty",
            ),
        ),
    ];
    for (who, r) in visitors {
        let ip = r.ip.clone();
        let i = e.inspect(&with_header(r, "authorization", &basic));
        assert!(
            rules_of(&i.events).contains(&"honeytoken.used".to_string()),
            "{who} was missed"
        );
        assert!(
            lured(&i.events, "honeytoken.used"),
            "{who} is not marked lured"
        );
        assert!(
            i.contain.iter().all(|m| !m.target.contains(&ip)),
            "{who} was contained"
        );
    }
    // A tool that sends the same header is contained.
    let i = e.inspect(&with_header(
        req("203.0.113.61", "curl/8.9", "GET", "/v1/charges"),
        "authorization",
        &basic,
    ));
    assert!(!lured(&i.events, "honeytoken.used"));
    assert!(i.contain.iter().any(|m| m.target.contains("203.0.113.61")));
}

#[test]
fn a_planted_key_a_tool_sends_is_not_marked_lured_and_contains() {
    let (mut e, _) = engine(Mode::Protect, |c| c.containment.enabled = true);
    let env = respond_body(&e.inspect(&req("203.0.113.20", "curl/8.9", "GET", "/.env")))
        .unwrap()
        .1;
    let key = env_credential(&env).to_string();
    let sent = [
        (
            "in a header",
            with_header(
                req("203.0.113.30", "python-httpx/0.27", "GET", "/api/orders"),
                "authorization",
                &format!("Bearer {key}"),
            ),
        ),
        (
            "in the query",
            req(
                "203.0.113.31",
                "python-httpx/0.27",
                "GET",
                &format!("/search?q={key}"),
            ),
        ),
        (
            "in a JSON body",
            with_body(
                req("203.0.113.32", "python-httpx/0.27", "POST", "/login"),
                "application/json",
                &format!(r#"{{"password":"{key}"}}"#),
            ),
        ),
    ];
    for (where_, r) in sent {
        let i = e.inspect(&signed_in(r, "acct_8"));
        assert!(
            !lured(&i.events, "honeytoken.used"),
            "{where_} is marked lured"
        );
        assert!(!i.contain.is_empty(), "{where_} did not contain");
    }
}

#[test]
fn an_edited_sealed_value_in_a_crafted_link_contains_nobody() {
    let (mut e, _) = engine(Mode::Protect, |c| c.containment.enabled = true);
    let forged = e.seal("1043").replace("1043", "1044");
    let out = e.verify_sealed(
        &signed_in(
            clicked_link(req("198.51.100.50", BROWSER, "GET", "/orders")),
            "acct_9",
        ),
        &forged,
        "order",
    );
    assert!(!out.valid);
    assert!(lured(&out.events, "tamper.sealed_value"));
    assert!(out.contain.is_empty(), "the visitor was contained");
    assert!(events_of(&out.events, "containment.started").is_empty());

    let out = e.verify_sealed(
        &req("203.0.113.50", "python-httpx/0.27", "GET", "/orders"),
        &forged,
        "order",
    );
    assert!(!lured(&out.events, "tamper.sealed_value"));
    assert!(!out.contain.is_empty(), "a tool's edit did not contain");
}

// Add-on hooks: derive, extend and report.

fn report(
    e: &mut Engine,
    planted_in: Option<&str>,
    contain: bool,
    now_ms: u64,
) -> lurensic_core::ReportOutcome {
    let mut evidence = serde_json::Map::new();
    evidence.insert("token_type".into(), "addon_key".into());
    e.report(lurensic_core::Report {
        rule: "honeytoken.used".into(),
        extension: "test-addon".into(),
        evidence,
        planted_in: planted_in.map(str::to_string),
        contain,
        now_ms,
    })
    .expect("a reportable rule")
}

/// A request carrying a use of an add-on's bait.
fn with_ext(mut r: Request, location: &str, planted_in: Option<&str>, contain: bool) -> Request {
    let mut evidence = serde_json::Map::new();
    evidence.insert("location".into(), location.into());
    evidence.insert("token_type".into(), "addon_key".into());
    r.ext.push(lurensic_core::ExtHit {
        rule: "honeytoken.used".into(),
        extension: "test-addon".into(),
        evidence,
        planted_in: planted_in.map(str::to_string),
        contain,
        key: String::new(),
        conceal: Vec::new(),
    });
    r
}

#[test]
fn derive_is_stable_per_secret_and_keeps_the_previous_secret() {
    let (a, _) = engine(Mode::Observe, |_| {});
    let (b, _) = engine(Mode::Protect, |_| {});
    let (rotated, _) = engine(Mode::Observe, |c| {
        c.secret = "a-new-secret-after-rotation-0123456789abcd".into();
        c.previous_secret = SECRET.into();
    });
    assert_eq!(a.derive("wallet/0"), b.derive("wallet/0"));
    assert_ne!(a.derive("wallet/0").0, a.derive("wallet/1").0);
    assert_eq!(a.derive("wallet/0").1, None);
    assert_eq!(rotated.derive("wallet/0").1, Some(a.derive("wallet/0").0));
    assert_ne!(rotated.derive("wallet/0").0, a.derive("wallet/0").0);
}

#[test]
fn add_on_lines_join_the_fake_env_once_and_never_replace_a_name() {
    let (mut e, _) = engine(Mode::Protect, |_| {});
    let plain = respond_body(&e.inspect(&req("203.0.113.9", "curl/8.9", "GET", "/.env")))
        .unwrap()
        .1;
    let taken = plain
        .lines()
        .next()
        .unwrap()
        .split_once('=')
        .unwrap()
        .0
        .to_string();
    e.extend(vec![
        ("ADDON_SECRET".into(), "value-one".into()),
        (taken.clone(), "never-used".into()),
    ])
    .unwrap();
    let body = respond_body(&e.inspect(&req("203.0.113.9", "curl/8.9", "GET", "/.env")))
        .unwrap()
        .1;
    assert_eq!(body.matches("ADDON_SECRET=value-one").count(), 1, "{body}");
    assert!(!body.contains("never-used"), "{body}");
    let filled = |b: &str| b.lines().filter(|l| !l.trim().is_empty()).count();
    assert_eq!(filled(&body), filled(&plain) + 1);
    // A service's URL and key go in next to each other.
    for i in 0..6 {
        let (mut e, _) = engine(Mode::Protect, |c| {
            c.secret = format!("{SECRET}-pair-{i}");
        });
        e.extend(vec![
            ("PAY_SERVICE_URL".into(), "{origin}/internal/pay".into()),
            ("PAY_SERVICE_KEY".into(), "k-0123456789".into()),
        ])
        .unwrap();
        let body = respond_body(&e.inspect(&req("203.0.113.9", "curl/8.9", "GET", "/.env")))
            .unwrap()
            .1;
        let lines: Vec<&str> = body.lines().collect();
        let at = lines
            .iter()
            .position(|l| l.starts_with("PAY_SERVICE_URL="))
            .expect("the URL line");
        assert!(lines[at + 1].starts_with("PAY_SERVICE_KEY="), "{body}");
    }
    // The same file for every visitor.
    let again = respond_body(&e.inspect(&req("198.51.100.7", "curl/8.9", "GET", "/.env")))
        .unwrap()
        .1;
    assert_eq!(body, again);
    // Bad lines are refused.
    assert!(e.extend(vec![("BAD NAME".into(), "x".into())]).is_err());
    assert!(e
        .extend(vec![("NAME".into(), "two\nlines".into())])
        .is_err());
    assert!(e
        .extend((0..17).map(|i| (format!("N{i}"), "v".into())).collect())
        .is_err());
}

#[test]
fn an_add_on_use_with_proof_contains_the_sender_and_answers_it_at_once() {
    let (mut e, _, _) = contain_engine(Mode::Protect, |_| {});
    // Another machine fetched the fake .env first.
    e.inspect(&req("203.0.113.20", "curl/8.9", "GET", "/.env"));
    let mut r = req("198.51.100.4", "python-requests/2.32", "POST", "/api/login");
    r.now_ms = T0 + 5000;
    let i = e.inspect(&with_ext(r, "body", Some("/.env"), true));
    assert!(i.contained);
    assert!(
        matches!(i.action, Action::Respond { .. }),
        "the tripping request never reaches the app"
    );
    let targets: Vec<&str> = i.contain.iter().map(|m| m.target.as_str()).collect();
    assert!(
        targets.contains(&"198.51.100.4") && targets.contains(&"203.0.113.20"),
        "{targets:?}"
    );
    let used = events_of(&i.events, "honeytoken.used");
    assert_eq!(used.len(), 1);
    assert_eq!(used[0]["evidence"]["extension"], "test-addon");
    assert_eq!(used[0]["evidence"]["planted_in"], "/.env");
    assert_eq!(
        used[0]["evidence"]["fetched_by"].as_array().unwrap().len(),
        1
    );
}

#[test]
fn an_add_on_use_without_proof_or_from_a_crafted_link_never_contains() {
    // No proof, such as a public address: reported, nobody contained, nobody linked.
    let (mut e, _, _) = contain_engine(Mode::Protect, |_| {});
    e.inspect(&req("203.0.113.20", "curl/8.9", "GET", "/.env"));
    let r = req("198.51.100.4", "python-requests/2.32", "POST", "/api/login");
    let i = e.inspect(&with_ext(r, "body", Some("/.env"), false));
    assert!(!i.contained && i.contain.is_empty());
    assert!(matches!(i.action, Action::Pass));
    let used = events_of(&i.events, "honeytoken.used");
    assert_eq!(used.len(), 1);
    assert!(used[0]["evidence"].get("fetched_by").is_none());
    assert_eq!(used[0]["request"]["lured"], true);

    // A link someone sent a real visitor carries the value in its URL.
    let (mut e, _, _) = contain_engine(Mode::Protect, |_| {});
    let link = clicked_link(req("198.51.100.5", BROWSER, "GET", "/?wallet=x"));
    let i = e.inspect(&with_ext(link, "query", None, true));
    assert!(!i.contained && i.contain.is_empty());
    let used = events_of(&i.events, "honeytoken.used");
    assert_eq!(used[0]["request"]["lured"], true);
}

#[test]
fn add_on_uses_are_reported_in_observe_mode_without_containing() {
    let (mut e, _, _) = contain_engine(Mode::Observe, |_| {});
    let r = req("198.51.100.4", "python-requests/2.32", "POST", "/api/login");
    let i = e.inspect(&with_ext(r, "body", Some("/.env"), true));
    assert!(matches!(i.action, Action::Pass));
    assert_eq!(events_of(&i.events, "honeytoken.used").len(), 1);
}

#[test]
fn a_report_with_no_request_names_the_fetchers_and_contains_only_recent_ones() {
    let (mut e, _, _) = contain_engine(Mode::Protect, |_| {});
    let mut fetch = req("203.0.113.20", "curl/8.9", "GET", "/.env");
    fetch.now_ms = T0;
    e.inspect(&fetch);
    // Used elsewhere ten minutes later: the fetcher is contained.
    let out = report(&mut e, Some("/.env"), true, T0 + 600_000);
    let used = events_of(&out.events, "honeytoken.used");
    assert_eq!(used.len(), 1);
    assert!(used[0].get("session").is_none());
    assert_eq!(
        used[0]["evidence"]["fetched_by"].as_array().unwrap().len(),
        1
    );
    assert!(out.contain.iter().any(|m| m.target == "203.0.113.20"));

    // Used five hours later, past the containment window: named, not contained.
    let (mut e, _, _) = contain_engine(Mode::Protect, |_| {});
    e.inspect(&fetch);
    let out = report(&mut e, Some("/.env"), true, T0 + 5 * 3_600_000);
    let used = events_of(&out.events, "honeytoken.used");
    assert_eq!(
        used[0]["evidence"]["fetched_by"].as_array().unwrap().len(),
        1
    );
    assert!(out.contain.is_empty());
    assert!(!events_of(&out.events, "session.flagged").is_empty());
}

#[test]
fn add_ons_report_only_the_rules_made_for_them() {
    let (mut e, _) = engine(Mode::Protect, |_| {});
    let r = e.report(lurensic_core::Report {
        rule: "canary.used".into(),
        extension: "x".into(),
        evidence: serde_json::Map::new(),
        planted_in: None,
        contain: false,
        now_ms: T0,
    });
    assert!(r.is_err());
}

#[test]
fn an_unproven_add_on_use_never_flags_even_when_flagged_sessions_are_contained() {
    let (mut e, _, _) = contain_engine(Mode::Protect, |c| {
        c.trigger = lurensic_core::Trigger::Flagged;
    });
    let mut events = Vec::new();
    for n in 0..6 {
        let mut r = req("198.51.100.4", "python-requests/2.32", "POST", "/api/rpc");
        r.now_ms = T0 + n * 1000;
        let i = e.inspect(&with_ext(r, "body", Some("/.env"), false));
        assert!(!i.contained && i.contain.is_empty(), "request {n}");
        events.extend(i.events);
    }
    assert_eq!(events_of(&events, "honeytoken.used").len(), 1);
    assert!(events_of(&events, "session.flagged").is_empty());
}

#[test]
fn a_planted_value_an_add_on_names_never_reaches_an_event_whole() {
    let (mut e, _, _) = contain_engine(Mode::Protect, |_| {});
    let key =
        "4wBqpZM9xaSheZzJSMawUKKwhdpChKbZ5eu5ky4Vigw9gYmFU2QR2RbMbpwQ9ZoTNaTdTpRy7Hdfk1G7r1v6ae3y";
    let mut r = clicked_link(req(
        "198.51.100.5",
        BROWSER,
        "GET",
        &format!("/?wallet={key}"),
    ));
    r = with_ext(r, "query", Some("/.env"), true);
    r.ext[0].conceal = vec![key.to_string()];
    r.ext[0]
        .evidence
        .insert("note".into(), format!("seen {key}").into());
    let i = e.inspect(&r);
    assert!(!i.events.is_empty());
    for ev in &i.events {
        assert!(!ev.contains(key), "{ev}");
    }
    assert!(i.events.iter().any(|ev| ev.contains("4wBq...ae3y")));
}

#[test]
fn a_report_a_day_after_the_fetch_names_nobody() {
    // A funded wallet swept a day later: the engine's own fetch records are
    // kept for the session window only, so no machine is named.
    let (mut e, _, _) = contain_engine(Mode::Protect, |_| {});
    let mut fetch = req("203.0.113.20", "curl/8.9", "GET", "/.env");
    fetch.now_ms = T0;
    e.inspect(&fetch);
    let out = report(&mut e, Some("/.env"), true, T0 + 24 * 3_600_000);
    let used = events_of(&out.events, "honeytoken.used");
    assert_eq!(used.len(), 1);
    assert_eq!(
        used[0]["evidence"]["fetched_by"].as_array().map(Vec::len),
        Some(0),
        "{}",
        used[0]["evidence"]
    );
    assert!(out.contain.is_empty());
}

#[test]
fn an_add_on_answer_keeps_answering_a_contained_machine() {
    let (mut e, _, _) = contain_engine(Mode::Protect, |_| {});
    let service = |ip: &str, path: &str, n: u64| {
        let mut r = with_ext(
            req(ip, "python-requests/2.32", "GET", path),
            "header",
            Some("/.env"),
            true,
        );
        r.now_ms = T0 + n * 1000;
        r.ext[0].key = format!("step/{n}");
        r.ext_reply = Some(lurensic_core::ExtReply {
            status: 200,
            headers: vec![("content-type".into(), "application/json".into())],
            body: format!("{{\"step\":{n}}}"),
            app_401: false,
        });
        r
    };
    let first = e.inspect(&service("198.51.100.4", "/internal/custody/v1/wallets", 1));
    assert!(first.contained, "the token contains the sender");
    assert_eq!(respond_body(&first).unwrap().1, "{\"step\":1}");
    let second = e.inspect(&service(
        "198.51.100.4",
        "/internal/custody/v1/withdrawals",
        2,
    ));
    assert_eq!(respond_body(&second).unwrap().1, "{\"step\":2}");
    // Each step raises its own event.
    assert_eq!(events_of(&second.events, "honeytoken.used").len(), 1);
    // Anything else the contained machine asks for never reaches the app.
    let other = e.inspect(&req(
        "198.51.100.4",
        "python-requests/2.32",
        "GET",
        "/api/orders",
    ));
    assert!(other.contained);
    assert!(matches!(other.action, Action::Respond { .. }));
}

#[test]
fn an_add_on_line_can_name_the_app_s_own_origin() {
    for (host, origin) in [
        ("shop.example.co.nz", "https://shop.example.co.nz"),
        ("localhost:8080", "http://localhost:8080"),
        ("127.0.0.1:3000", "http://127.0.0.1:3000"),
        (
            "host.docker.internal:8080",
            "http://host.docker.internal:8080",
        ),
        ("demo-shop:3000", "http://demo-shop:3000"),
        ("shop.example.co.nz:8080", "http://shop.example.co.nz:8080"),
        ("shop.example.co.nz:443", "https://shop.example.co.nz:443"),
    ] {
        let (mut e, _) = engine(Mode::Protect, |_| {});
        e.extend(vec![("SERVICE_URL".into(), "{origin}/internal/v1".into())])
            .unwrap();
        let mut r = req("203.0.113.9", "curl/8.9", "GET", "/.env");
        r.host = host.into();
        r.headers[1].1 = host.into();
        let body = respond_body(&e.inspect(&r)).unwrap().1;
        assert!(
            body.contains(&format!("SERVICE_URL={origin}/internal/v1\n")),
            "{host}: {body}"
        );
    }
}

#[test]
fn a_planted_value_in_the_referer_of_a_real_visitor_never_contains() {
    // A crafted link carries a planted key. The visitor's browser then sends
    // that URL as Referer on the page's own same-origin requests.
    let (mut e, _, _) = contain_engine(Mode::Protect, |_| {});
    let (key, _) = planted_values(&mut e)
        .into_iter()
        .next()
        .expect("a planted value");
    let mut r = req("198.51.100.77", BROWSER, "GET", "/api/cart");
    r.headers.extend([
        ("sec-fetch-site".into(), "same-origin".into()),
        ("sec-fetch-mode".into(), "cors".into()),
        ("sec-fetch-dest".into(), "empty".into()),
        (
            "referer".into(),
            format!("https://shop.example.co.nz/promo?code={key}"),
        ),
    ]);
    let i = e.inspect(&r);
    assert!(!i.contained, "a real visitor's Referer must never contain");
    assert!(
        !events_of(&i.events, "honeytoken.used").is_empty(),
        "still reported"
    );
}

#[test]
fn a_planted_value_a_page_copies_into_its_own_api_call_never_contains() {
    // A crafted /search?q=KEY page calls /api/search?q=KEY from its own script.
    let (mut e, _, _) = contain_engine(Mode::Protect, |_| {});
    let (key, _) = planted_values(&mut e)
        .into_iter()
        .next()
        .expect("a planted value");
    let mut r = req(
        "198.51.100.78",
        BROWSER,
        "GET",
        &format!("/api/search?q={key}"),
    );
    r.headers.extend([
        ("sec-fetch-site".into(), "same-origin".into()),
        ("sec-fetch-mode".into(), "cors".into()),
        ("sec-fetch-dest".into(), "empty".into()),
        (
            "referer".into(),
            format!("https://shop.example.co.nz/search?q={key}"),
        ),
    ]);
    let i = e.inspect(&r);
    assert!(
        !i.contained,
        "a page's own call must never contain the visitor"
    );
}

/// A page's own script call, as a browser marks it.
fn own_script(mut r: Request) -> Request {
    r.headers.extend([
        ("sec-fetch-site".into(), "same-origin".into()),
        ("sec-fetch-mode".into(), "cors".into()),
        ("sec-fetch-dest".into(), "empty".into()),
    ]);
    r
}

#[test]
fn a_page_echo_is_reported_but_never_flags_or_contains_even_when_flagged_sessions_are() {
    let (mut e, _, _) = contain_engine(Mode::Protect, |c| {
        c.trigger = lurensic_core::Trigger::Flagged;
    });
    let (key, _) = planted_values(&mut e).into_iter().next().unwrap();
    let ip = "198.51.100.79";
    let i = e.inspect(&own_script(req(
        ip,
        BROWSER,
        "GET",
        &format!("/api/search?q={key}"),
    )));
    assert!(!i.contained);
    let used = events_of(&i.events, "honeytoken.used");
    assert_eq!(used.len(), 1, "the use is still reported");
    assert_eq!(used[0]["request"]["lured"], true);
    assert!(events_of(&i.events, "session.flagged").is_empty());
    // The visitor's next requests from the same page go through.
    let next = e.inspect(&own_script(req(ip, BROWSER, "GET", "/api/products")));
    assert!(!next.contained);
    assert_eq!(respond_status(&next), None);
}

#[test]
fn a_tool_that_sends_browser_headers_is_still_contained_on_a_decoy() {
    let (mut e, _, route) = contain_engine(Mode::Protect, |_| {});
    let i = e.inspect(&own_script(req("203.0.113.80", "curl/8.9", "GET", &route)));
    assert!(i.contained, "a page never calls a decoy route");
    assert!(!events_of(&i.events, "decoy.route").is_empty());
}

#[test]
fn an_add_on_note_is_an_info_event_that_never_scores() {
    let (mut e, _, _) = contain_engine(Mode::Protect, |_| {});
    let mut evidence = serde_json::Map::new();
    evidence.insert("lookup".into(), "done".into());
    let events = e.note(lurensic_core::Note {
        extension: "test-addon".into(),
        evidence,
        request: Some(req("198.51.100.4", "curl/8.9", "GET", "/")),
        now_ms: T0,
    });
    let notes = events_of(&events, "extension.note");
    assert_eq!(notes.len(), 1);
    assert_eq!(notes[0]["severity"], "info");
    assert_eq!(notes[0]["evidence"]["extension"], "test-addon");
    assert_eq!(events.len(), 1, "nothing else: no flag, no containment");
}

#[test]
fn an_add_on_origin_never_changes_with_what_the_caller_sends() {
    let body = |site: &str, host: &str, forwarded: Option<&str>| {
        let (mut e, _) = engine(Mode::Protect, |c| c.site = site.into());
        e.extend(vec![("SERVICE_URL".into(), "{origin}/internal/v1".into())])
            .unwrap();
        let mut r = req("203.0.113.9", "curl/8.9", "GET", "/.env");
        r.host = host.into();
        r.headers[1].1 = host.into();
        if let Some(f) = forwarded {
            r.headers.push(("x-forwarded-host".into(), f.into()));
        }
        respond_body(&e.inspect(&r)).unwrap().1
    };
    // A proxy that rewrote Host to its upstream: the configured name instead.
    let site = "shop.example.co.nz";
    let plain = body(site, "app-upstream:8080", None);
    assert!(plain.contains("SERVICE_URL=https://shop.example.co.nz/internal/v1"));
    // A caller that varies Host or the forwarding header gets the same file,
    // since a real file never changes with the request.
    assert_eq!(body(site, "www.shop.example.co.nz", None), plain);
    assert_eq!(
        body(site, "evil.example.net", Some("other.example.org")),
        plain
    );
    // Without a configured name, a forwarding header is not trusted.
    assert!(body("", "app-upstream:8080", Some("evil.example.net"))
        .contains("SERVICE_URL=http://app-upstream:8080/internal/v1"));
}

#[test]
fn a_page_echo_of_an_add_on_value_never_contains_the_visitor() {
    for flagged in [false, true] {
        let (mut e, _, _) = contain_engine(Mode::Protect, |c| {
            if flagged {
                c.trigger = lurensic_core::Trigger::Flagged;
            }
        });
        let ip = "198.51.100.81";
        let r = with_ext(
            own_script(req(ip, BROWSER, "GET", "/api/search?q=planted")),
            "query",
            Some("/.env"),
            true,
        );
        let i = e.inspect(&r);
        assert!(!i.contained, "flagged trigger {flagged}");
        assert_eq!(events_of(&i.events, "honeytoken.used").len(), 1);
        let next = e.inspect(&own_script(req(ip, BROWSER, "GET", "/api/products")));
        assert!(!next.contained, "flagged trigger {flagged}");
    }
}
