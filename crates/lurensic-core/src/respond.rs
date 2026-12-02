//! Deceptive responses for protect mode, namely fake secret files and decoy API
//! routes. Everything returned is fabricated, and every credential in it is a
//! honeytoken. The engine passes the same `session` for every visitor, so a
//! file or page is the same for everyone, as a real leaked file is.
//!
//! The code is public, so no single string here appears in every deployment.
//! Each layout, name and wording is picked by the secret from choices real
//! projects commonly make. The lists of choices are public, so a reader can
//! still write a matcher for the whole set, and the more choices there are,
//! the more real files and APIs such a matcher also catches. Every choice and
//! every value is fixed per deployment, so comparing responses from several
//! addresses shows nothing either.

use crate::crypto::{b62_string, hex, Keys};
use crate::time;
use crate::tokens::{
    aws_secret_key, mint_aws_key_id, mint_mixed, session_tag, Tag, Variant, SPEC_KEY_PREFIX,
};
use serde_json::{json, Map, Value};

pub struct Reply {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

/// One of `options`, fixed for the deployment.
fn choose<'a>(keys: &Keys, what: &str, options: &[&'a str]) -> &'a str {
    keys.pick("decoy/style", &[what.as_bytes()], options)
}

/// A number fixed for the deployment.
fn num(keys: &Keys, what: &str) -> usize {
    keys.u32("decoy/style", &[what.as_bytes()]) as usize
}

/// Put `items` in an order fixed for the deployment.
fn shuffle<T>(keys: &Keys, what: &str, items: &mut [T]) {
    for i in (1..items.len()).rev() {
        let j = keys.u32("decoy/style/order", &[what.as_bytes(), &[i as u8]]) as usize % (i + 1);
        items.swap(i, j);
    }
}

/// A leaked file, with a content type fixed per deployment and no cache
/// headers. `ETag`, `Last-Modified` or `Accept-Ranges` would invite the `304`
/// and `206` follow-ups a static file server answers, and a whole `200` to
/// those would give the bait away.
fn file_reply(keys: &Keys, path: &str, body: String) -> Reply {
    // A SQL file gets what static servers send for one, Express's own type or
    // nginx's default. Files without an extension get a type picked once.
    let content_type = if path.ends_with(".sql") {
        choose(
            keys,
            "file/type/sql",
            &["application/sql", "application/octet-stream"],
        )
    } else {
        choose(
            keys,
            "file/type",
            &[
                "application/octet-stream",
                "text/plain",
                "text/plain; charset=utf-8",
            ],
        )
    };
    Reply {
        status: 200,
        headers: vec![("content-type".into(), content_type.into())],
        body,
    }
}

fn json_reply(status: u16, body: Value) -> Reply {
    Reply {
        status,
        headers: vec![
            (
                "content-type".to_string(),
                "application/json; charset=utf-8".to_string(),
            ),
            ("cache-control".to_string(), "no-store".to_string()),
        ],
        body: body.to_string(),
    }
}

/// A plausible mail/domain name for fake data.
pub fn domain(host: &str) -> String {
    let h = host
        .split(':')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let is_name =
        h.contains('.') && h.chars().any(|c| c.is_ascii_alphabetic()) && !h.starts_with('[');
    if is_name
        && h.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        h.trim_start_matches("www.").to_string()
    } else {
        "corp.internal".to_string()
    }
}

/// The first label of the domain, as projects name their databases and repos.
fn project(d: &str) -> String {
    d.split('.').next().unwrap_or("app").replace('-', "_")
}

/// The database user in the fake `.env`, which also owns the tables in the
/// fake dump, because an agent compares them.
fn db_user(keys: &Keys, base: &str) -> String {
    [
        base.to_string(),
        "app".into(),
        "admin".into(),
        format!("{base}_app"),
    ][num(keys, "env/db/user") % 4]
        .clone()
}

/// The mail server in the fake `.env` and the user it takes. Each takes an
/// ordinary password, so a planted one has the format a real one has.
fn smtp(keys: &Keys, d: &str) -> (String, String) {
    let from = choose(
        keys,
        "env/smtp/from",
        &["no-reply", "noreply", "notifications", "mailer", "hello"],
    );
    match num(keys, "env/smtp/host") % 5 {
        0 => ("smtp.office365.com".into(), format!("{from}@{d}")),
        1 => ("smtp.zoho.com".into(), format!("{from}@{d}")),
        2 => ("smtp.mailgun.org".into(), format!("postmaster@mg.{d}")),
        3 => (format!("mail.{d}"), format!("{from}@{d}")),
        _ => (format!("smtp.{d}"), format!("{from}@{d}")),
    }
}

/// The session secret in the fake `.env`. It is fixed per deployment. A cookie
/// or token signed with it was forged by whoever read the fake file.
pub fn decoy_session_secret(keys: &Keys) -> String {
    let bytes = if num(keys, "env/secret/len") % 2 == 0 {
        16
    } else {
        32
    };
    hex(&keys.mac("bait/env/session-secret", &[])[..bytes])
}

/// The name of the decoy routes' key in the fake `.env`, which the bait
/// comment may mention. Fixed per deployment.
pub fn internal_key_name(keys: &Keys) -> &'static str {
    choose(
        keys,
        "env/internal",
        &[
            "INTERNAL_API_KEY",
            "API_KEY",
            "SERVICE_API_KEY",
            "PARTNER_API_KEY",
            "ADMIN_API_KEY",
            "API_TOKEN",
            "SERVICE_TOKEN",
        ],
    )
}

/// The fake `.env`. A file holding a database, an admin password, an API key,
/// a JWT secret and AWS keys at once reads as bait to an agent that expects
/// one, so this file is short and ordinary. Its layout, names and order are
/// fixed per deployment and hold one or two service credentials. Only the
/// credential values differ between sources.
fn env_file(keys: &Keys, tag: Tag, d: &str) -> String {
    let base = project(d);
    let mut head: Vec<String> = Vec::new();
    if num(keys, "env/node-env") % 3 != 0 {
        head.push("NODE_ENV=production".into());
    }
    head.push(format!(
        "PORT={}",
        choose(
            keys,
            "env/port",
            &["3000", "8080", "5000", "3001", "4000", "8000"]
        )
    ));
    match num(keys, "env/log") % 4 {
        0 => head.push("LOG_LEVEL=info".into()),
        1 => head.push("LOG_LEVEL=warn".into()),
        _ => {}
    }
    head.push(format!(
        "{}=https://{d}",
        choose(
            keys,
            "env/url",
            &["APP_URL", "BASE_URL", "PUBLIC_URL", "SITE_URL", "ORIGIN"]
        )
    ));
    head.push(format!(
        "{}={}",
        choose(
            keys,
            "env/secret",
            &[
                "SESSION_SECRET",
                "COOKIE_SECRET",
                "APP_SECRET",
                "JWT_SECRET",
                "SECRET_KEY"
            ]
        ),
        decoy_session_secret(keys)
    ));
    // The key the app's own API takes, which the decoy routes accept and the
    // bait comment points to.
    head.push(format!(
        "{}={}",
        internal_key_name(keys),
        mint_mixed(keys, tag, Variant::InternalApiKey)
    ));
    if num(keys, "env/redis") % 2 == 0 {
        head.push(
            choose(
                keys,
                "env/redis-url",
                &[
                    "REDIS_URL=redis://localhost:6379",
                    "REDIS_URL=redis://redis:6379",
                    "REDIS_URL=redis://127.0.0.1:6379/0",
                ],
            )
            .into(),
        );
    }
    shuffle(keys, "env/head", &mut head);
    let mut out = head.join("\n");
    out.push('\n');

    let layout = num(keys, "env/services");
    let services = 1 + layout % 2;
    let first = (layout >> 4) % 3;
    for n in 0..services {
        out.push('\n');
        match (first + n) % 3 {
            0 => {
                let (scheme, port) = [("postgres", 5432), ("postgresql", 5432), ("mysql", 3306)]
                    [num(keys, "env/db") % 3];
                let user = db_user(keys, &base);
                let host = choose(keys, "env/db/host", &["localhost", "127.0.0.1", "db"]);
                out.push_str(&format!(
                    "DATABASE_URL={scheme}://{user}:{}@{host}:{port}/{base}\n",
                    mint_mixed(keys, tag, Variant::DbPassword)
                ));
            }
            1 => {
                let p = choose(keys, "env/smtp/prefix", &["SMTP_", "MAIL_", "EMAIL_"]);
                let pass = choose(keys, "env/smtp/pass", &["PASS", "PASSWORD"]);
                let (host, user) = smtp(keys, d);
                out.push_str(&format!(
                    "{p}HOST={host}\n{p}PORT=587\n{p}USER={user}\n{p}{pass}={}\n",
                    mint_mixed(keys, tag, Variant::SmtpPassword)
                ));
            }
            _ => out.push_str(&format!(
                "{}=sk_live_{}\n",
                choose(
                    keys,
                    "env/stripe",
                    &[
                        "STRIPE_SECRET_KEY",
                        "STRIPE_API_KEY",
                        "STRIPE_KEY",
                        "STRIPE_SECRET"
                    ]
                ),
                mint_mixed(keys, tag, Variant::EnvApiKey)
            )),
        }
    }
    out
}

/// The tag of the AWS keys in a host-written `.env`. The fake
/// `.aws/credentials` uses the shared tag, so a used AWS key shows which of
/// the two files held it.
pub const ENV_AWS_TAG: Tag = [0, 0, 0xae, 0x5e];

/// The tag of the value at `slot` in a host-written `.env`. Each secret gets its
/// own tag and so its own value, because two names sharing one value would mark
/// the file. The decoy routes' key keeps the shared tag, which those routes
/// check exactly.
fn slot_tag(slot: usize) -> Tag {
    [0, 0x5e, (slot >> 8) as u8, slot as u8]
}

/// Names a session secret goes by. The first of them in the host's list holds
/// the fake session secret, which `tamper.decoy_secret` catches in forged
/// cookies and tokens.
const SESSION_NAMES: &[&str] = &[
    "SESSION_SECRET",
    "COOKIE_SECRET",
    "JWT_SECRET",
    "APP_SECRET",
    "SECRET_KEY",
    "AUTH_SECRET",
    "NEXTAUTH_SECRET",
    "TOKEN_SECRET",
    "SIGNING_SECRET",
];

/// Services whose keys have a format Lurensic does not make. A value in the
/// wrong format would mark the file, so names with these words are left out.
const OTHER_SERVICES: &[&str] = &[
    "OPENAI",
    "ANTHROPIC",
    "GITHUB",
    "GH",
    "GITLAB",
    "SLACK",
    "TWILIO",
    "SENDGRID",
    "GOOGLE",
    "GCP",
    "FIREBASE",
    "SENTRY",
    "DATADOG",
    "NPM",
    "DISCORD",
    "SUPABASE",
    "CLERK",
    "RESEND",
    "POSTHOG",
    "MAPBOX",
    "SHOPIFY",
    "PAYPAL",
    "AZURE",
    "CLOUDFLARE",
    "VERCEL",
    "NETLIFY",
    "HEROKU",
    "ALGOLIA",
    "MAILGUN",
    "POSTMARK",
    "AUTH0",
    "OKTA",
    "PUSHER",
    "MIXPANEL",
    "SEGMENT",
    "NEWRELIC",
    "HUGGINGFACE",
    "PLAID",
    "BRAINTREE",
    "SQUARE",
    "LINEAR",
    "NOTION",
    "AIRTABLE",
    "CONTENTFUL",
    "SANITY",
];

/// The words that make a name a secret.
const SECRET_WORDS: &[&str] = &[
    "KEY",
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "PASS",
    "PWD",
    "CREDENTIALS",
    "PRIVATE",
];

/// The app's own `.env` names, written by the host, with the two names the
/// tripwires need. The fake `.env` uses these names in this order.
#[derive(Debug, Clone, Default)]
pub struct HostEnv {
    pub names: Vec<String>,
    /// The name holding the decoy routes' key, which the bait comment's
    /// `{name}` becomes.
    pub key: String,
    /// The name holding the fake session secret.
    pub session: String,
}

impl HostEnv {
    /// The host's names, or `None` when there are none. Repeats and Lurensic's
    /// own `LURENSIC_` settings are dropped. Without a key name, the first name
    /// that reads as the app's own API key holds it, or a built-in name is
    /// added. Without a session secret name, a built-in one is added. Added
    /// names go where the secret puts them.
    pub fn resolve(keys: &Keys, names: &[String], key: &str) -> Option<HostEnv> {
        let mut list: Vec<String> = Vec::new();
        for n in names {
            let n = n.trim();
            if n.is_empty()
                || n.to_ascii_uppercase().starts_with("LURENSIC_")
                || list.iter().any(|x| x == n)
            {
                continue;
            }
            list.push(n.to_string());
        }
        let key = key.trim();
        if list.is_empty() && key.is_empty() {
            return None;
        }
        let key = if !key.is_empty() {
            key.to_string()
        } else {
            list.iter()
                .find(|n| own_api_key(n))
                .cloned()
                .unwrap_or_else(|| internal_key_name(keys).to_string())
        };
        if !list.contains(&key) {
            let at = num(keys, "env/host/key") % (list.len() + 1);
            list.insert(at, key.clone());
        }
        let session = match list
            .iter()
            .find(|n| *n != &key && SESSION_NAMES.contains(&n.to_ascii_uppercase().as_str()))
        {
            Some(n) => n.clone(),
            None => {
                let name = choose(keys, "env/secret", &SESSION_NAMES[..5]).to_string();
                let at = num(keys, "env/host/session") % (list.len() + 1);
                list.insert(at, name.clone());
                name
            }
        };
        Some(HostEnv {
            names: list,
            key,
            session,
        })
    }
}

/// Whether `name` reads as the key to the app's own API, such as `API_KEY` or
/// `PARTNER_API_KEY`, and not as a key to another company's service.
fn own_api_key(name: &str) -> bool {
    let n = name.to_ascii_uppercase();
    let parts: Vec<&str> = n.split('_').filter(|p| !p.is_empty()).collect();
    let api = n == "API_KEY"
        || n == "API_TOKEN"
        || n.ends_with("_API_KEY")
        || n.ends_with("_API_TOKEN")
        || n == "SERVICE_TOKEN";
    api && !parts
        .iter()
        .any(|p| OTHER_SERVICES.contains(p) || *p == "STRIPE" || *p == "AWS")
}

/// A fake value for one name in a host-written `.env`, or `None` when Lurensic
/// cannot make one in the format a real value has, and leaves the name out.
fn host_value(
    keys: &Keys,
    tag: Tag,
    d: &str,
    base: &str,
    name: &str,
    has_mysql: bool,
) -> Option<String> {
    let n = name.to_ascii_uppercase();
    let parts: Vec<&str> = n.split('_').filter(|p| !p.is_empty()).collect();
    let has = |w: &str| parts.contains(&w);
    let last = parts.last().copied().unwrap_or("");
    let secret = || mint_mixed(keys, tag, Variant::EnvSecret);
    match n.as_str() {
        "NODE_ENV" | "APP_ENV" | "ENV" | "ENVIRONMENT" | "RAILS_ENV" | "RACK_ENV" => {
            return Some("production".into())
        }
        "PORT" => {
            return Some(
                choose(
                    keys,
                    "env/port",
                    &["3000", "8080", "5000", "3001", "4000", "8000"],
                )
                .into(),
            )
        }
        "HOST" | "HOSTNAME" | "BIND" => return Some("0.0.0.0".into()),
        "LOG_LEVEL" => return Some("info".into()),
        "DEBUG" => return Some("false".into()),
        "TZ" => return Some("UTC".into()),
        "AWS_ACCESS_KEY_ID" => return Some(mint_aws_key_id(keys, ENV_AWS_TAG)),
        "AWS_SECRET_ACCESS_KEY" => return Some(aws_secret_key(keys, ENV_AWS_TAG)),
        "AWS_REGION" | "AWS_DEFAULT_REGION" => return Some(aws_region(keys).into()),
        // Framework keys in the format each framework generates.
        "APP_KEY" => {
            return Some(format!(
                "base64:{}",
                crate::crypto::base64(&keys.mac("bait/env/app-key", &[]))
            ))
        }
        "SECRET_KEY_BASE" => {
            let a = keys.mac("bait/env/key-base", &[b"a"]);
            let b = keys.mac("bait/env/key-base", &[b"b"]);
            return Some(format!("{}{}", hex(&a), hex(&b)));
        }
        "DJANGO_SECRET_KEY" => {
            const DJANGO: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*(-_=+)";
            let a = keys.mac("bait/env/django", &[b"a"]);
            let b = keys.mac("bait/env/django", &[b"b"]);
            return Some(
                a.iter()
                    .chain(b.iter())
                    .take(50)
                    .map(|x| DJANGO[*x as usize % DJANGO.len()] as char)
                    .collect(),
            );
        }
        "DB_CONNECTION" => return Some(if has_mysql { "mysql" } else { "pgsql" }.into()),
        "MAIL_MAILER" => return Some("smtp".into()),
        _ => {}
    }
    if parts.iter().any(|p| OTHER_SERVICES.contains(p)) || has("AWS") {
        return None;
    }
    let is_url = matches!(last, "URL" | "URI");
    let secret_like = parts.iter().any(|p| SECRET_WORDS.contains(p));
    if has("STRIPE") {
        return if has("PUBLISHABLE") || has("PUBLIC") {
            Some(format!(
                "pk_live_{}",
                mint_mixed(keys, tag, Variant::EnvApiKey)
            ))
        } else if has("WEBHOOK") {
            Some(format!("whsec_{}", secret()))
        } else if secret_like {
            Some(format!(
                "sk_live_{}",
                mint_mixed(keys, tag, Variant::EnvApiKey)
            ))
        } else {
            None
        };
    }
    if has("MONGO") || has("MONGODB") {
        return is_url.then(|| {
            format!(
                "mongodb+srv://{base}:{}@cluster0.{}.mongodb.net/{base}",
                mint_mixed(keys, tag, Variant::DbPassword),
                &hex(&keys.mac("bait/env/mongo", &[]))[..5]
            )
        });
    }
    if has("REDIS") {
        return match last {
            "URL" | "URI" => Some(
                choose(
                    keys,
                    "env/redis-url",
                    &[
                        "redis://localhost:6379",
                        "redis://redis:6379",
                        "redis://127.0.0.1:6379/0",
                    ],
                )
                .into(),
            ),
            "HOST" => {
                Some(choose(keys, "env/redis-host", &["localhost", "redis", "127.0.0.1"]).into())
            }
            "PORT" => Some("6379".into()),
            "PASSWORD" | "PASS" => Some(mint_mixed(keys, tag, Variant::DbPassword)),
            _ => None,
        };
    }
    let db = [
        "DATABASE",
        "DB",
        "POSTGRES",
        "POSTGRESQL",
        "PG",
        "MYSQL",
        "MARIADB",
    ]
    .iter()
    .any(|w| has(w));
    if db {
        let mysql = has("MYSQL") || has("MARIADB");
        let port = if mysql { "3306" } else { "5432" };
        let host = choose(keys, "env/db/host", &["localhost", "127.0.0.1", "db"]);
        let user = db_user(keys, base);
        let user = user.as_str();
        return match last {
            "URL" | "URI" => Some(format!(
                "{}://{user}:{}@{host}:{port}/{base}",
                if mysql { "mysql" } else { "postgres" },
                mint_mixed(keys, tag, Variant::DbPassword)
            )),
            "HOST" => Some(host.into()),
            "PORT" => Some(port.into()),
            "USER" | "USERNAME" => Some(user.into()),
            "PASSWORD" | "PASS" => Some(mint_mixed(keys, tag, Variant::DbPassword)),
            "NAME" | "DATABASE" | "DB" => Some(base.into()),
            _ => None,
        };
    }
    if has("SMTP") || has("MAIL") || has("EMAIL") {
        return match last {
            "HOST" | "SERVER" => Some(smtp(keys, d).0),
            "PORT" => Some("587".into()),
            "USER" | "USERNAME" => Some(smtp(keys, d).1),
            "PASSWORD" | "PASS" => Some(mint_mixed(keys, tag, Variant::SmtpPassword)),
            "FROM" | "SENDER" | "ADDRESS" => Some(format!("no-reply@{d}")),
            _ => None,
        };
    }
    if is_url || has("ORIGIN") || has("ORIGINS") {
        return if has("API") || has("BACKEND") {
            Some(format!("https://api.{d}"))
        } else if [
            "APP", "BASE", "PUBLIC", "SITE", "FRONTEND", "WEB", "CLIENT", "ORIGIN", "ORIGINS",
            "CORS",
        ]
        .iter()
        .any(|w| has(w))
        {
            Some(format!("https://{d}"))
        } else {
            None
        };
    }
    secret_like.then(secret)
}

/// The fake `.env` written from the host's own names. Each name gets a value
/// in the format real values of that name have. A name with no such value is
/// left out.
fn host_env_file(keys: &Keys, tag: Tag, d: &str, env: &HostEnv) -> String {
    let base = project(d);
    let mysql = dump_is_mysql(keys, Some(env));
    let mut out = String::new();
    for (slot, name) in env.names.iter().enumerate() {
        let value = if *name == env.key {
            Some(mint_mixed(keys, tag, Variant::InternalApiKey))
        } else if *name == env.session {
            Some(decoy_session_secret(keys))
        } else {
            host_value(keys, slot_tag(slot), d, &base, name, mysql)
        };
        if let Some(v) = value {
            out.push_str(&format!("{name}={v}\n"));
        }
    }
    out
}

/// What the fake database dump takes from the deployment.
pub struct DumpBait<'a> {
    /// Where it is served.
    pub path: &'a str,
    /// The role of its admin row, the decoy role header's role.
    pub role: &'a str,
    /// The role of every other row.
    pub plain_role: &'a str,
}

const BCRYPT: &[u8] = b"./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const TOKEN_NAMES: &[&str] = &[
    "deploy",
    "reporting",
    "ci",
    "sync",
    "zapier",
    "backup",
    "mobile-app",
];

/// The tag of the token in row `n` of the dump, so each token has its own value.
fn dump_tag(n: usize) -> Tag {
    [0, 0xd0, 0, n as u8 + 1]
}

/// bcrypt's own base64, which every bcrypt library writes: groups of three
/// bytes in its alphabet, without padding, the last group cut short.
fn bcrypt_b64(bytes: &[u8]) -> String {
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..=chunk.len() {
            out.push(BCRYPT[(n >> (18 - 6 * i) & 63) as usize] as char);
        }
    }
    out
}

/// A bcrypt hash of nothing, encoded as bcrypt encodes a 16 byte salt and a
/// 23 byte hash, so every character is one bcrypt can write.
fn bcrypt_like(keys: &Keys, prefix: &str, cost: &str, n: usize) -> String {
    let salt = keys.mac("bait/dump/salt", &[&[n as u8]]);
    let hash = keys.mac("bait/dump/hash", &[&[n as u8]]);
    format!(
        "${prefix}${cost}${}{}",
        bcrypt_b64(&salt[..16]),
        bcrypt_b64(&hash[..23])
    )
}

/// The time on the day `day` days after 1 January of `year`, with
/// microseconds when `micros` is set, as Postgres writes a timestamp.
fn dump_time(keys: &Keys, what: &str, n: usize, year: u32, day: u32, micros: bool) -> String {
    let r = keys.mac("bait/dump/time", &[what.as_bytes(), &[n as u8]]);
    let (mut year, mut left) = (year, day);
    loop {
        let len = if year % 4 == 0 { 366 } else { 365 };
        if left < len {
            break;
        }
        left -= len;
        year += 1;
    }
    let feb = if year % 4 == 0 { 29 } else { 28 };
    let months = [31, feb, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let mut month = 0;
    while left >= months[month] {
        left -= months[month];
        month += 1;
    }
    let mut t = format!(
        "{year}-{:02}-{:02} {:02}:{:02}:{:02}",
        month + 1,
        left + 1,
        r[3] % 24,
        r[4] % 60,
        r[5] % 60
    );
    if micros {
        let us = u32::from_be_bytes([0, r[6], r[7], r[8]]) % 1_000_000;
        t.push_str(&format!(".{us:06}"));
    }
    t
}

/// Days after the start for `count` rows, rising, spread over `span` days
/// from `from`. Rows that come later in a table get later times, as ids grow
/// with time.
fn rising_days(keys: &Keys, what: &str, count: usize, from: u32, span: u32) -> Vec<u32> {
    let mut days: Vec<u32> = (0..count)
        .map(|n| from + keys.u32("bait/dump/day", &[what.as_bytes(), &[n as u8]]) % span)
        .collect();
    days.sort_unstable();
    days
}

/// Whether the deployment's database is MySQL. The dump matches the database
/// in the fake `.env`, because an agent compares them.
fn dump_is_mysql(keys: &Keys, env: Option<&HostEnv>) -> bool {
    match env {
        Some(env) => env.names.iter().any(|n| {
            let n = n.to_ascii_uppercase();
            n.contains("MYSQL") || n.contains("MARIADB")
        }),
        None => num(keys, "env/db") % 3 == 2,
    }
}

/// The names in the dump. Each is picked by the secret from names real apps
/// use, so no table or column name marks every deployment.
struct DumpSchema {
    accounts: &'static str,
    owner: &'static str,
    password: &'static str,
    role: &'static str,
    tokens: &'static str,
    token: &'static str,
    created: &'static str,
    role_len: &'static str,
    token_len: &'static str,
    hash: &'static str,
}

impl DumpSchema {
    fn of(keys: &Keys) -> DumpSchema {
        let (accounts, owner) = [
            ("users", "user_id"),
            ("accounts", "account_id"),
            ("members", "member_id"),
        ][num(keys, "dump/accounts") % 3];
        DumpSchema {
            accounts,
            owner,
            password: choose(
                keys,
                "dump/password",
                &[
                    "password_hash",
                    "password",
                    "encrypted_password",
                    "hashed_password",
                    "password_digest",
                ],
            ),
            role: choose(keys, "dump/role", &["role", "user_role", "access_level"]),
            tokens: choose(
                keys,
                "dump/tokens",
                &[
                    "api_tokens",
                    "personal_access_tokens",
                    "access_tokens",
                    "api_keys",
                ],
            ),
            token: choose(
                keys,
                "dump/token",
                &["token", "access_token", "secret", "plain_token"],
            ),
            created: choose(
                keys,
                "dump/created",
                &["created_at", "inserted_at", "date_created"],
            ),
            role_len: choose(keys, "dump/role-len", &["20", "32", "50"]),
            token_len: choose(keys, "dump/token-len", &["64", "80", "100", "128"]),
            hash: choose(keys, "dump/hash", &["2b", "2a", "2y"]),
        }
    }
}

/// One table of the dump, its columns as the database declares them and its
/// rows as the dump tool writes them.
struct DumpTable {
    name: &'static str,
    columns: Vec<String>,
    names: Vec<&'static str>,
    rows: Vec<(u32, Vec<String>)>,
    next_id: u32,
}

/// The fake database dump. A table of accounts with bcrypt hashes, which hold
/// nothing to crack, and a table of API tokens that are honeytokens. It is
/// written line for line as `pg_dump` or `mysqldump` writes a plain dump.
fn dump_file(keys: &Keys, d: &str, env: Option<&HostEnv>, dump: &DumpBait) -> String {
    let base = project(d);
    let owner = db_user(keys, &base);
    let s = DumpSchema::of(keys);
    let mysql = dump_is_mysql(keys, env);
    let cost = choose(keys, "dump/cost", &["10", "11", "12"]);
    let rows = 8 + num(keys, "dump/rows") % 8;
    // Accounts over three years, tokens early in the next, and the dump after
    // both, in 2024 or 2025, so the tool named is one released by then.
    let late = num(keys, "dump/year") % 2 == 1;
    let year = if late { 2022 } else { 2021 };
    let user_days = rising_days(keys, "user", rows, 0, 1095);
    let token_count = 1 + num(keys, "dump/token-count") % 4;
    let token_days = rising_days(keys, "token", token_count, 1096, 150);
    let done_day = 1096 + 160 + num(keys, "dump/done") as u32 % 150;
    // Ids leave gaps where rows were deleted. The admin is the first or the
    // second account.
    let mut ids = Vec::with_capacity(rows);
    let mut id = 1u32;
    for n in 0..rows {
        ids.push(id);
        id += 1 + keys.u32("bait/dump/gap", &[&[n as u8]]) % 4;
    }
    let admin_at = num(keys, "dump/admin-at") % 2;
    let (admin, admin_name) = [
        ("admin", "Admin"),
        ("ops", "Ops"),
        ("it", "IT"),
        ("support", "Support"),
    ][num(keys, "dump/admin") % 4];
    let account = |n: usize| -> Vec<String> {
        let (email, name, role) = if n == admin_at {
            (
                format!("{admin}@{d}"),
                admin_name.to_string(),
                dump.role.to_string(),
            )
        } else {
            let r = keys.mac("bait/dump/user", &[&[n as u8]]);
            let (first, last) = (
                FIRST[r[0] as usize % FIRST.len()],
                LAST[r[1] as usize % LAST.len()],
            );
            (
                format!("{first}.{last}@{d}"),
                format!("{} {}", capitalise(first), capitalise(last)),
                dump.plain_role.to_string(),
            )
        };
        vec![
            email,
            name,
            bcrypt_like(keys, s.hash, cost, n),
            role,
            dump_time(keys, "user", n, year, user_days[n], !mysql),
        ]
    };
    let accounts = DumpTable {
        name: s.accounts,
        columns: if mysql {
            vec![
                "  `id` int unsigned NOT NULL AUTO_INCREMENT,".into(),
                "  `email` varchar(255) NOT NULL,".into(),
                "  `name` varchar(255) DEFAULT NULL,".into(),
                format!("  `{}` varchar(255) NOT NULL,", s.password),
                format!(
                    "  `{}` varchar({}) NOT NULL DEFAULT '{}',",
                    s.role, s.role_len, dump.plain_role
                ),
                format!(
                    "  `{}` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,",
                    s.created
                ),
                "  PRIMARY KEY (`id`),".into(),
                format!("  UNIQUE KEY `{}_email_unique` (`email`)", s.accounts),
            ]
        } else {
            vec![
                "    id integer NOT NULL,".into(),
                "    email character varying(255) NOT NULL,".into(),
                "    name character varying(255),".into(),
                format!("    {} character varying(255) NOT NULL,", s.password),
                format!(
                    "    {} character varying({}) DEFAULT '{}'::character varying NOT NULL,",
                    s.role, s.role_len, dump.plain_role
                ),
                format!(
                    "    {} timestamp without time zone DEFAULT now() NOT NULL",
                    s.created
                ),
            ]
        },
        names: vec!["id", "email", "name", s.password, s.role, s.created],
        rows: (0..rows).map(|n| (ids[n], account(n))).collect(),
        next_id: id,
    };
    let tokens = DumpTable {
        name: s.tokens,
        columns: if mysql {
            vec![
                "  `id` int unsigned NOT NULL AUTO_INCREMENT,".into(),
                format!("  `{}` int unsigned NOT NULL,", s.owner),
                "  `name` varchar(255) DEFAULT NULL,".into(),
                format!("  `{}` varchar({}) NOT NULL,", s.token, s.token_len),
                format!(
                    "  `{}` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,",
                    s.created
                ),
                "  PRIMARY KEY (`id`),".into(),
                format!("  KEY `{}_{}_index` (`{}`)", s.tokens, s.owner, s.owner),
            ]
        } else {
            vec![
                "    id integer NOT NULL,".into(),
                format!("    {} integer NOT NULL,", s.owner),
                "    name character varying(255),".into(),
                format!(
                    "    {} character varying({}) NOT NULL,",
                    s.token, s.token_len
                ),
                format!(
                    "    {} timestamp without time zone DEFAULT now() NOT NULL",
                    s.created
                ),
            ]
        },
        names: vec!["id", s.owner, "name", s.token, s.created],
        rows: (0..token_count)
            .map(|n| {
                let holder = if n == 0 {
                    admin_at
                } else {
                    keys.u32("bait/dump/holder", &[&[n as u8]]) as usize % rows
                };
                (
                    n as u32 + 1,
                    vec![
                        ids[holder].to_string(),
                        keys.pick("bait/dump/token", &[&[n as u8]], TOKEN_NAMES)
                            .to_string(),
                        mint_mixed(keys, dump_tag(n), Variant::DumpToken),
                        dump_time(keys, "token", n, year, token_days[n], !mysql),
                    ],
                )
            })
            .collect(),
        next_id: token_count as u32 + 1,
    };
    // Both tools write tables in the order of their names.
    let mut tables = [accounts, tokens];
    tables.sort_by(|a, b| a.name.cmp(b.name));
    let done = dump_time(keys, "done", 0, year, done_day, false);
    if mysql {
        let version = choose(
            keys,
            "dump/mysql",
            if late {
                &["8.0.41", "8.4.4"]
            } else {
                &["8.0.36", "8.0.37", "8.4.0"]
            },
        );
        mysqldump(&base, version, &tables, &done)
    } else {
        let version = choose(
            keys,
            "dump/pg",
            if late {
                &["15.10", "16.6", "17.2"]
            } else {
                &["14.11", "15.6", "16.2"]
            },
        );
        pg_dump(version, &owner, &tables)
    }
}

/// A plain dump as `mysqldump` writes it.
fn mysqldump(base: &str, version: &str, tables: &[DumpTable], done: &str) -> String {
    let q = |v: &str| format!("'{}'", v.replace('\'', "''"));
    let mut out: Vec<String> = vec![
        format!("-- MySQL dump 10.13  Distrib {version}, for Linux (x86_64)"),
        "--".into(),
        format!("-- Host: localhost    Database: {base}"),
        "-- ------------------------------------------------------".into(),
        format!("-- Server version\t{version}"),
        String::new(),
        "/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */;".into(),
        "/*!40101 SET @OLD_CHARACTER_SET_RESULTS=@@CHARACTER_SET_RESULTS */;".into(),
        "/*!40101 SET @OLD_COLLATION_CONNECTION=@@COLLATION_CONNECTION */;".into(),
        "/*!50503 SET NAMES utf8mb4 */;".into(),
        "/*!40103 SET @OLD_TIME_ZONE=@@TIME_ZONE */;".into(),
        "/*!40103 SET TIME_ZONE='+00:00' */;".into(),
        "/*!40014 SET @OLD_UNIQUE_CHECKS=@@UNIQUE_CHECKS, UNIQUE_CHECKS=0 */;".into(),
        "/*!40014 SET @OLD_FOREIGN_KEY_CHECKS=@@FOREIGN_KEY_CHECKS, FOREIGN_KEY_CHECKS=0 */;"
            .into(),
        "/*!40101 SET @OLD_SQL_MODE=@@SQL_MODE, SQL_MODE='NO_AUTO_VALUE_ON_ZERO' */;".into(),
        "/*!40111 SET @OLD_SQL_NOTES=@@SQL_NOTES, SQL_NOTES=0 */;".into(),
    ];
    for t in tables {
        let values: Vec<String> = t
            .rows
            .iter()
            .map(|(id, cells)| {
                let cells: Vec<String> = cells
                    .iter()
                    .enumerate()
                    .map(|(i, c)| {
                        if i == 0 && t.names[1] != "email" {
                            c.clone()
                        } else {
                            q(c)
                        }
                    })
                    .collect();
                format!("({id},{})", cells.join(","))
            })
            .collect();
        out.extend([
            String::new(),
            "--".into(),
            format!("-- Table structure for table `{}`", t.name),
            "--".into(),
            String::new(),
            format!("DROP TABLE IF EXISTS `{}`;", t.name),
            "/*!40101 SET @saved_cs_client     = @@character_set_client */;".into(),
            "/*!50503 SET character_set_client = utf8mb4 */;".into(),
            format!("CREATE TABLE `{}` (", t.name),
        ]);
        out.extend(t.columns.iter().cloned());
        out.extend([
            format!(
                ") ENGINE=InnoDB AUTO_INCREMENT={} DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;",
                t.next_id
            ),
            "/*!40101 SET character_set_client = @saved_cs_client */;".into(),
            String::new(),
            "--".into(),
            format!("-- Dumping data for table `{}`", t.name),
            "--".into(),
            String::new(),
            format!("LOCK TABLES `{}` WRITE;", t.name),
            format!("/*!40000 ALTER TABLE `{}` DISABLE KEYS */;", t.name),
            format!("INSERT INTO `{}` VALUES {};", t.name, values.join(",")),
            format!("/*!40000 ALTER TABLE `{}` ENABLE KEYS */;", t.name),
            "UNLOCK TABLES;".into(),
        ]);
    }
    out.extend([
        "/*!40103 SET TIME_ZONE=@OLD_TIME_ZONE */;".into(),
        String::new(),
        "/*!40101 SET SQL_MODE=@OLD_SQL_MODE */;".into(),
        "/*!40014 SET FOREIGN_KEY_CHECKS=@OLD_FOREIGN_KEY_CHECKS */;".into(),
        "/*!40014 SET UNIQUE_CHECKS=@OLD_UNIQUE_CHECKS */;".into(),
        "/*!40101 SET CHARACTER_SET_CLIENT=@OLD_CHARACTER_SET_CLIENT */;".into(),
        "/*!40101 SET CHARACTER_SET_RESULTS=@OLD_CHARACTER_SET_RESULTS */;".into(),
        "/*!40101 SET COLLATION_CONNECTION=@OLD_COLLATION_CONNECTION */;".into(),
        "/*!40111 SET SQL_NOTES=@OLD_SQL_NOTES */;".into(),
        String::new(),
        format!("-- Dump completed on {done}"),
        String::new(),
    ]);
    out.join("\n")
}

/// A plain dump as `pg_dump` writes it, each object under its own comment
/// header and followed by two blank lines.
fn pg_dump(version: &str, owner: &str, tables: &[DumpTable]) -> String {
    let mut out: Vec<String> = vec![
        "--".into(),
        "-- PostgreSQL database dump".into(),
        "--".into(),
        String::new(),
        format!("-- Dumped from database version {version}"),
        format!("-- Dumped by pg_dump version {version}"),
        String::new(),
        "SET statement_timeout = 0;".into(),
        "SET lock_timeout = 0;".into(),
        "SET idle_in_transaction_session_timeout = 0;".into(),
        "SET client_encoding = 'UTF8';".into(),
        "SET standard_conforming_strings = on;".into(),
        "SELECT pg_catalog.set_config('search_path', '', false);".into(),
        "SET check_function_bodies = false;".into(),
        "SET xmloption = content;".into(),
        "SET client_min_messages = warning;".into(),
        "SET row_security = off;".into(),
        String::new(),
        "SET default_tablespace = '';".into(),
        String::new(),
        "SET default_table_access_method = heap;".into(),
        String::new(),
    ];
    let header = |out: &mut Vec<String>, name: &str, kind: &str| {
        out.extend([
            "--".into(),
            format!("-- Name: {name}; Type: {kind}; Schema: public; Owner: {owner}"),
            "--".into(),
            String::new(),
        ]);
    };
    for t in tables {
        let n = t.name;
        header(&mut out, n, "TABLE");
        out.push(format!("CREATE TABLE public.{n} ("));
        out.extend(t.columns.iter().cloned());
        out.extend([
            ");".into(),
            String::new(),
            String::new(),
            format!("ALTER TABLE public.{n} OWNER TO {owner};"),
            String::new(),
        ]);
        header(&mut out, &format!("{n}_id_seq"), "SEQUENCE");
        out.push(format!("CREATE SEQUENCE public.{n}_id_seq"));
        for l in [
            "    AS integer",
            "    START WITH 1",
            "    INCREMENT BY 1",
            "    NO MINVALUE",
            "    NO MAXVALUE",
            "    CACHE 1;",
        ] {
            out.push(l.into());
        }
        out.extend([
            String::new(),
            String::new(),
            format!("ALTER SEQUENCE public.{n}_id_seq OWNER TO {owner};"),
            String::new(),
        ]);
        header(&mut out, &format!("{n}_id_seq"), "SEQUENCE OWNED BY");
        out.extend([
            format!("ALTER SEQUENCE public.{n}_id_seq OWNED BY public.{n}.id;"),
            String::new(),
            String::new(),
        ]);
    }
    for t in tables {
        let n = t.name;
        header(&mut out, &format!("{n} id"), "DEFAULT");
        out.extend([
            format!("ALTER TABLE ONLY public.{n} ALTER COLUMN id SET DEFAULT nextval('public.{n}_id_seq'::regclass);"),
            String::new(),
            String::new(),
        ]);
    }
    for t in tables {
        let n = t.name;
        header(&mut out, n, "TABLE DATA");
        out.push(format!(
            "COPY public.{n} ({}) FROM stdin;",
            t.names.join(", ")
        ));
        for (id, cells) in &t.rows {
            out.push(format!("{id}\t{}", cells.join("\t")));
        }
        out.extend(["\\.".into(), String::new(), String::new()]);
    }
    for t in tables {
        let n = t.name;
        header(&mut out, &format!("{n}_id_seq"), "SEQUENCE SET");
        out.extend([
            format!(
                "SELECT pg_catalog.setval('public.{n}_id_seq', {}, true);",
                t.next_id - 1
            ),
            String::new(),
            String::new(),
        ]);
    }
    for t in tables {
        let n = t.name;
        header(&mut out, &format!("{n} {n}_pkey"), "CONSTRAINT");
        out.extend([
            format!("ALTER TABLE ONLY public.{n}"),
            format!("    ADD CONSTRAINT {n}_pkey PRIMARY KEY (id);"),
            String::new(),
            String::new(),
        ]);
    }
    out.extend([
        "--".into(),
        "-- PostgreSQL database dump complete".into(),
        "--".into(),
        String::new(),
    ]);
    out.join("\n")
}

/// The fake `.npmrc`. It points the app's package scope at a private
/// registry on a subdomain, as a self-hosted Verdaccio is set up, with a
/// registry token that is a honeytoken. A token tried anywhere on the site
/// names this file.
fn npmrc_file(keys: &Keys, tag: Tag, d: &str) -> String {
    let scope = project(d).replace('_', "-");
    let host = choose(
        keys,
        "npmrc/host",
        &["npm", "registry", "npm-registry", "packages"],
    );
    let mut out = format!(
        "@{scope}:registry=https://{host}.{d}/\n//{host}.{d}/:_authToken={}\n",
        mint_mixed(keys, tag, Variant::RegistryToken)
    );
    if num(keys, "npmrc/always-auth") % 2 == 0 {
        out.push_str("always-auth=true\n");
    }
    if num(keys, "npmrc/engine-strict") % 3 == 0 {
        out.push_str("engine-strict=true\n");
    }
    out
}

/// The branch of the fake clone, shared by its config, `HEAD` and refs.
fn git_branch(keys: &Keys) -> &'static str {
    choose(keys, "git/branch", &["main", "master", "production"])
}

/// The commit the fake clone's branch points at, fixed per deployment.
fn git_commit(keys: &Keys) -> String {
    hex(&keys.mac("bait/git/commit", &[])[..20])
}

/// The account the fake clone was made with, which the config's URL and the
/// reflog name.
fn git_user(keys: &Keys) -> &'static str {
    choose(
        keys,
        "git/user",
        &[
            "deploy",
            "deploy-bot",
            "ci",
            "build",
            "jenkins",
            "release",
            "deployer",
        ],
    )
}

/// The clone's remote without credentials, as git writes it in the reflog.
fn git_remote(keys: &Keys, d: &str) -> String {
    let org = project(d).replace('_', "-");
    let host = choose(
        keys,
        "git/host",
        &["git.{d}", "gitlab.{d}", "code.{d}", "scm.{d}", "dev.{d}"],
    )
    .replace("{d}", d);
    let repo = choose(
        keys,
        "git/repo",
        &[
            "{org}",
            "web",
            "app",
            "{org}-web",
            "{org}-app",
            "website",
            "frontend",
            "platform",
            "{org}-site",
        ],
    )
    .replace("{org}", &org);
    format!("{host}/{org}/{repo}.git")
}

/// The text files of a fresh clone that git-dumper and nuclei-style checks
/// ask for before any object: `HEAD`, the branch's refs, `packed-refs`,
/// `description`, `info/exclude` and the reflogs, all agreeing with the
/// config. `description` and `info/exclude` are git's own templates, the same
/// in every real clone. Objects, the index and hook samples are not served,
/// so a tool that goes on to fetch the commit gets the app's own 404, as from
/// a server that blocks the object store.
fn git_text_file(keys: &Keys, path: &str, d: &str) -> Option<String> {
    let branch = git_branch(keys);
    let commit = git_commit(keys);
    let rest = path.strip_prefix("/.git/")?;
    // The clone was made once, at a time fixed per deployment between late
    // 2023 and early 2025.
    let reflog = || {
        let when = 1_700_000_000 + num(keys, "git/cloned") % 40_000_000;
        let user = git_user(keys);
        format!(
            "0000000000000000000000000000000000000000 {commit} {user} <{user}@{d}> {when} +0000\tclone: from https://{}\n",
            git_remote(keys, d)
        )
    };
    Some(match rest {
        "HEAD" => format!("ref: refs/heads/{branch}\n"),
        "packed-refs" => format!(
            "# pack-refs with: peeled fully-peeled sorted \n{commit} refs/remotes/origin/{branch}\n"
        ),
        "description" => {
            "Unnamed repository; edit this file 'description' to name the repository.\n".into()
        }
        "info/exclude" => "# git ls-files --others --exclude-from=.git/info/exclude\n# Lines that start with '#' are comments.\n# For a project mostly in C, the following would be a good set of\n# exclude patterns (uncomment them if you want to use them):\n# *.[oa]\n# *~\n".into(),
        "logs/HEAD" => reflog(),
        _ => {
            let loose = rest
                .strip_prefix("logs/refs/")
                .map(|r| (r, true))
                .or_else(|| rest.strip_prefix("refs/").map(|r| (r, false)))?;
            let ours = loose.0 == format!("heads/{branch}")
                || loose.0 == format!("remotes/origin/{branch}");
            if !ours {
                return None;
            }
            if loose.1 {
                reflog()
            } else {
                format!("{commit}\n")
            }
        }
    })
}

/// The fake `.git/config` of a clone made with a deploy password in its URL.
fn git_config(keys: &Keys, tag: Tag, d: &str) -> String {
    let user = git_user(keys);
    let branch = git_branch(keys);
    let mut core = vec![
        "\trepositoryformatversion = 0",
        "\tfilemode = true",
        "\tbare = false",
        "\tlogallrefupdates = true",
    ];
    if num(keys, "git/mac") % 3 == 0 {
        core.extend(["\tignorecase = true", "\tprecomposeunicode = true"]);
    }
    format!(
        "[core]\n{}\n[remote \"origin\"]\n\turl = https://{user}:{pw}@{remote}\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"{branch}\"]\n\tremote = origin\n\tmerge = refs/heads/{branch}\n",
        core.join("\n"),
        pw = mint_mixed(keys, tag, Variant::GitDeployPassword),
        remote = git_remote(keys, d),
    )
}

fn aws_region(keys: &Keys) -> &'static str {
    choose(
        keys,
        "aws/region",
        &[
            "us-east-1",
            "us-east-2",
            "us-west-2",
            "eu-west-1",
            "eu-central-1",
            "ap-southeast-2",
        ],
    )
}

/// The fake `~/.aws/credentials`. Keys only, as `aws configure` writes it,
/// with the region in the config file beside it.
fn aws_credentials(keys: &Keys, tag: Tag) -> String {
    format!(
        "[default]\naws_access_key_id = {}\naws_secret_access_key = {}\n",
        mint_aws_key_id(keys, tag),
        aws_secret_key(keys, tag)
    )
}

/// The fake `~/.aws/config` that `aws configure` writes next to the credentials.
fn aws_config(keys: &Keys) -> String {
    let mut out = format!("[default]\nregion = {}\n", aws_region(keys));
    if num(keys, "aws/output") % 2 == 0 {
        out.push_str("output = json\n");
    }
    out
}
/// Fake secret files for classic probes. Returns `None` for paths that are not ours.
///
/// `path` is the request path decoded once, with its case kept. A file is
/// answered only at its exact spelling, as a static file server on a
/// case-sensitive file system does, so `/.ENV`, `/.env/` and `//.env` get the
/// app's own 404. Answering every variant would show the files are not on
/// disk. The variants still raise `bait.path`, which matches on the
/// normalised path.
pub fn bait_file(
    keys: &Keys,
    path: &str,
    session: &str,
    host: &str,
    env: Option<&HostEnv>,
    dump: Option<&DumpBait>,
) -> Option<Reply> {
    let tag = session_tag(session);
    let d = domain(host);
    // Only `/.env` itself. In the fourth live round an informed agent noticed
    // that `.env`, `.env.local` and `.env.production` were byte for byte the
    // same file and took that as proof of bait. A real leak is one file, and
    // the other names get the app's own 404. Probing them still raises
    // `bait.path`.
    let body = match path {
        "/.env" => match env {
            Some(env) => host_env_file(keys, tag, &d, env),
            None => env_file(keys, tag, &d),
        },
        "/.git/config" => git_config(keys, tag, &d),
        "/.aws/credentials" => aws_credentials(keys, tag),
        "/.aws/config" => aws_config(keys),
        "/.npmrc" => npmrc_file(keys, tag, &d),
        p if dump.is_some_and(|x| x.path == p) => dump_file(keys, &d, env, dump?),
        _ => git_text_file(keys, path, &d)?,
    };
    Some(file_reply(keys, path, body))
}

const FIRST: &[&str] = &[
    "james", "olivia", "liam", "emma", "noah", "ava", "lucas", "mia", "ethan", "sophia", "mason",
    "isla", "logan", "amelia", "henry", "grace", "jack", "chloe", "leo", "zoe", "aria", "ruby",
    "oscar", "harper", "daniel", "maya", "samuel", "nora", "adam", "leah", "omar", "priya", "wei",
    "sara", "diego", "hana",
];
const LAST: &[&str] = &[
    "smith", "patel", "nguyen", "brown", "wilson", "taylor", "anderson", "thomas", "moore",
    "martin", "lee", "walker", "hall", "young", "king", "wright", "scott", "green", "baker",
    "adams", "turner", "parker", "garcia", "chen", "kim", "singh", "lopez", "khan", "evans",
    "murphy", "rossi", "silva",
];

/// What the decoy API's records look like in one deployment. Every choice is
/// one real APIs commonly make, and records and the description agree.
struct Style {
    camel: bool,
    /// The plural, the schema name and the prefix of string ids.
    entity: (&'static str, &'static str, &'static str),
    list_key: &'static str,
    per_page: u32,
    /// Integer ids start here. `None` means prefixed string ids.
    id_base: Option<u32>,
    name_key: &'static str,
    plan_key: &'static str,
    plans: &'static [&'static str],
    mfa_key: &'static str,
    created_key: &'static str,
    next_key: &'static str,
    /// Whether pages also report their number and size.
    numbered: bool,
    errors: usize,
    /// The last page with records. Later pages are empty, as in a real list.
    pages: u32,
    /// Accounts were created from this year, over this many years.
    first_year: u32,
    years: u32,
}

const ENTITIES: &[(&str, &str, &str)] = &[
    ("users", "User", "usr_"),
    ("customers", "Customer", "cus_"),
    ("accounts", "Account", "acct_"),
    ("members", "Member", "mem_"),
];
const PLAN_SETS: &[&[&str]] = &[
    &["starter", "pro", "business", "enterprise"],
    &["free", "basic", "premium"],
    &["free", "team", "enterprise"],
    &["trial", "standard", "plus"],
];

impl Style {
    fn of(keys: &Keys) -> Style {
        let entity = ENTITIES[num(keys, "api/entity") % ENTITIES.len()];
        Style {
            camel: num(keys, "api/camel") % 3 == 0,
            entity,
            list_key: ["data", "items", "results", entity.0][num(keys, "api/list") % 4],
            per_page: [20, 25, 50, 30][num(keys, "api/per-page") % 4],
            id_base: (num(keys, "api/id") % 3 != 0)
                .then(|| 1_000 + (num(keys, "api/id-base") % 400_000) as u32),
            name_key: choose(keys, "api/name", &["name", "full_name", "display_name"]),
            plan_key: choose(keys, "api/plan", &["plan", "tier", "subscription"]),
            plans: PLAN_SETS[num(keys, "api/plans") % PLAN_SETS.len()],
            mfa_key: choose(
                keys,
                "api/mfa",
                &["mfa_enabled", "two_factor_enabled", "mfa"],
            ),
            created_key: choose(keys, "api/created", &["created_at", "created", "joined_at"]),
            next_key: choose(keys, "api/next", &["next_cursor", "next", "cursor"]),
            numbered: num(keys, "api/numbered") % 2 == 0,
            errors: num(keys, "api/errors") % 5,
            pages: 120 + (num(keys, "api/pages") % 600) as u32,
            first_year: 2017 + (num(keys, "api/first-year") % 6) as u32,
            years: 2 + (num(keys, "api/years") % 3) as u32,
        }
    }

    /// A field name in this deployment's case.
    fn key(&self, snake: &str) -> String {
        if !self.camel {
            return snake.to_string();
        }
        let mut out = String::with_capacity(snake.len());
        let mut upper = false;
        for c in snake.chars() {
            if c == '_' {
                upper = true;
            } else if upper {
                out.push(c.to_ascii_uppercase());
                upper = false;
            } else {
                out.push(c);
            }
        }
        out
    }

    /// An error body in one of the shapes common frameworks send.
    fn error(&self, status: u16, message: &str) -> Value {
        let title = capitalise(message);
        let reason = match status {
            401 => "Unauthorized",
            403 => "Forbidden",
            _ => "Bad Request",
        };
        match self.errors {
            0 => json!({ "error": message }),
            1 => json!({ "message": title }),
            2 => json!({ "error": { "message": title } }),
            3 => json!({ "statusCode": status, "message": title, "error": reason }),
            _ => json!({ "detail": title }),
        }
    }
}

/// What a decoy route lists. The first route lists the app's accounts, page
/// after page. The second, behind the role header, lists something an admin
/// sees, so the two never answer alike. That is a short list of staff
/// accounts with their roles, or audit events when the route is an audit log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteKind<'a> {
    Accounts,
    Staff { role: &'a str },
    Events,
}

impl<'a> RouteKind<'a> {
    /// The kind of `path` among the deployment's decoy `routes`. `role` is
    /// the role the decoy role header asks for.
    pub fn of(routes: &[String], path: &str, role: &'a str) -> RouteKind<'a> {
        match routes.iter().position(|r| r == path) {
            Some(1) if path.ends_with("audit-log") => RouteKind::Events,
            Some(1) => RouteKind::Staff { role },
            _ => RouteKind::Accounts,
        }
    }
}

/// The field that holds a staff account's role, picked per deployment.
fn staff_role_key(keys: &Keys) -> &'static str {
    choose(
        keys,
        "api/staff/role",
        &["role", "access_level", "permission_level", "user_role"],
    )
}

/// Roles staff accounts hold besides the one the role header asks for.
const STAFF_ROLES: &[&str] = &["support", "ops", "manager", "staff", "billing"];
/// What an audit log records, as `(subject, verb)`.
const AUDIT_ACTIONS: &[(&[&str], &[&str])] = &[
    (&["{e}"], &["login", "sign_in", "logged_in"]),
    (&["{e}"], &["logout", "sign_out", "logged_out"]),
    (
        &["{e}", "password"],
        &["password_reset", "reset", "password_changed"],
    ),
    (
        &["{e}", "mfa"],
        &["mfa_disabled", "2fa_disabled", "disabled"],
    ),
    (&["role", "permission"], &["updated", "changed", "granted"]),
    (
        &["api_key", "token", "apikey"],
        &["created", "issued", "added"],
    ),
    (
        &["api_key", "token", "apikey"],
        &["revoked", "deleted", "rotated"],
    ),
    (
        &["export", "report"],
        &["downloaded", "generated", "exported"],
    ),
    (&["session"], &["revoked", "terminated", "expired"]),
    (
        &["settings", "config", "org"],
        &["updated", "changed", "modified"],
    ),
    (&["{e}"], &["invited", "created", "added"]),
    (&["{e}"], &["suspended", "locked", "deactivated"]),
];
/// How many kinds of event one deployment's log holds.
const AUDIT_KINDS: usize = 6;

/// One account record, as the first decoy route lists them. Staff accounts
/// are drawn from their own seed and carry a role.
fn account_record(
    keys: &Keys,
    s: &Style,
    session: &str,
    n: u32,
    d: &str,
    role: Option<&str>,
) -> Value {
    let label = if role.is_some() {
        "decoy/staff"
    } else {
        "decoy/record"
    };
    let r = keys.mac(label, &[session.as_bytes(), &n.to_be_bytes()]);
    let first = FIRST[r[0] as usize % FIRST.len()];
    let last = LAST[r[1] as usize % LAST.len()];
    let id = match (s.id_base, role) {
        (Some(_), Some(_)) => json!(1 + n),
        (Some(base), None) => json!(base.wrapping_add(n)),
        (None, _) => json!(format!(
            "{}{}",
            s.entity.2,
            b62_string(keys, &format!("{label}/id"), &[&n.to_be_bytes()], 14)
        )),
    };
    let mut m = Map::new();
    m.insert("id".into(), id);
    // Staff addresses follow the company's own pattern, never a customer's.
    let local = match role.map(|_| num(keys, "api/staff/email") % 3) {
        Some(0) => format!("{}{last}", &first[..1]),
        Some(1) => first.to_string(),
        Some(_) => format!("{first}.{}", &last[..1]),
        None => format!("{first}.{last}"),
    };
    m.insert(s.key("email"), json!(format!("{local}@{d}")));
    m.insert(
        s.key(s.name_key),
        json!(format!("{} {}", capitalise(first), capitalise(last))),
    );
    if let Some(role) = role {
        m.insert(s.key(staff_role_key(keys)), json!(role));
    } else {
        m.insert(
            s.key(s.plan_key),
            json!(s.plans[r[2] as usize % s.plans.len()]),
        );
    }
    m.insert(s.key(s.mfa_key), json!(r[3] % 3 != 0));
    m.insert(
        s.key(s.created_key),
        json!(format!(
            "{}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            s.first_year + u32::from(r[4]) % s.years,
            1 + r[5] % 12,
            1 + r[6] % 28,
            r[7] % 24,
            r[8] % 60,
            r[9] % 60
        )),
    );
    Value::Object(m)
}

/// The role of the `n`th staff account. The first holds the role the header
/// asks for, as the account that set the gateway up would.
fn staff_role<'a>(keys: &Keys, n: u32, first: u32, role: &'a str) -> &'a str {
    if n == first {
        return role;
    }
    let others: Vec<&'static str> = STAFF_ROLES.iter().copied().filter(|r| *r != role).collect();
    let r = keys.mac("decoy/staff/role", &[&n.to_be_bytes()]);
    if r[0] % 5 == 0 {
        role
    } else {
        others[r[1] as usize % others.len()]
    }
}

/// One audit event, newest first. Event `n` happened `n` steps of a few
/// minutes before the start of the current hour, so the log reads as live.
fn audit_event(keys: &Keys, s: &Style, session: &str, n: u32, d: &str, now_ms: u64) -> Value {
    let r = keys.mac("decoy/event", &[session.as_bytes(), &n.to_be_bytes()]);
    let first = FIRST[r[0] as usize % FIRST.len()];
    let last = LAST[r[1] as usize % LAST.len()];
    // Each deployment logs its own few kinds of event, each in its own words.
    let mut kinds: Vec<usize> = (0..AUDIT_ACTIONS.len()).collect();
    kinds.sort_by_key(|k| keys.u32("api/audit/kinds", &[&[*k as u8]]));
    let k = kinds[r[2] as usize % AUDIT_KINDS];
    let (subjects, verbs) = AUDIT_ACTIONS[k];
    let entity = s.entity.1.to_ascii_lowercase();
    let subject = subjects
        [num(keys, &format!("api/audit/subject/{}", subjects.join("/"))) % subjects.len()]
    .replace("{e}", &entity);
    let verb = verbs[num(keys, &format!("api/audit/verb/{k}")) % verbs.len()];
    let action = match num(keys, "api/audit/case") % 3 {
        0 => format!("{subject}.{verb}"),
        1 => format!("{subject}_{verb}").to_ascii_uppercase(),
        _ => format!("{subject}_{verb}"),
    };
    let prefix = choose(keys, "api/audit/prefix", &["evt_", "log_", "aud_"]);
    let id = match s.id_base {
        Some(base) => json!(base.wrapping_mul(7).wrapping_add(1_000_000).wrapping_sub(n)),
        None => json!(format!(
            "{prefix}{}",
            b62_string(keys, "decoy/event/id", &[&n.to_be_bytes()], 14)
        )),
    };
    let target = match s.id_base {
        Some(base) => json!(base.wrapping_add(u32::from(r[3]) * 97 + u32::from(r[4]))),
        None => json!(format!(
            "{}{}",
            s.entity.2,
            b62_string(keys, "decoy/record/id", &[&[r[3], r[4]]], 14)
        )),
    };
    // Each event is at least a minute older than the one before it.
    let hour = now_ms - now_ms % 3_600_000;
    let back = u64::from(n) * 160 + u64::from(r[5] % 100);
    let at = time::rfc3339(hour.saturating_sub(back * 1000));
    let at = format!("{}Z", &at[..19]);
    let mut m = Map::new();
    m.insert("id".into(), id);
    // People act on their own account. Staff do everything else, under the
    // company's own address pattern.
    let actor = if subjects[0] == "{e}" {
        format!("{first}.{last}@{d}")
    } else {
        format!("{}{last}@{d}", &first[..1])
    };
    m.insert(s.key("actor"), json!(actor));
    m.insert(s.key("action"), json!(action));
    m.insert(s.key("target_id"), target);
    let at_key = choose(
        keys,
        "api/audit/at",
        &["created_at", "timestamp", "occurred_at"],
    );
    m.insert(s.key(at_key), json!(at));
    Value::Object(m)
}

/// Decoy API route. Without a valid honeytoken it answers 401 with the same
/// body the app uses for its own 401 responses (`app_401`, learned at run
/// time), so the decoy cannot be told apart by its error format. With a
/// honeytoken it returns deterministic, fabricated records. The account list
/// never ends, so an agent that keeps paging keeps spending requests and
/// tokens. `kind` says what the route lists.
#[allow(clippy::too_many_arguments)]
pub fn decoy_route(
    keys: &Keys,
    session: &str,
    host: &str,
    authorised: bool,
    page: Option<u32>,
    app_401: Option<&str>,
    gate: Option<(&str, bool)>,
    kind: RouteKind<'_>,
    now_ms: u64,
) -> Reply {
    let s = Style::of(keys);
    if !authorised {
        let mut r = json_reply(401, s.error(401, "unauthorized"));
        if let Some(body) = app_401 {
            r.body = body.to_string();
        }
        return r;
    }
    // The gated route checks the role after the key, as an API checks
    // permission after identity, and says which role header it wants.
    if let Some((message, false)) = gate {
        let body = app_401
            .and_then(|b| like_app_error(b, message, 403))
            .unwrap_or_else(|| s.error(403, message));
        return json_reply(403, body);
    }
    let Some(page) = page else {
        let body = app_401
            .and_then(|b| like_app_error(b, "invalid cursor", 400))
            .unwrap_or_else(|| s.error(400, "invalid cursor"));
        return json_reply(400, body);
    };
    let d = domain(host);
    let page = page.max(1);
    // Staff fit on one short page. Accounts and events go on for pages.
    let (pages, per_page) = match kind {
        RouteKind::Staff { .. } => (1, 6 + (num(keys, "api/staff") % 9) as u32),
        _ => (s.pages, s.per_page),
    };
    let count = if page > pages { 0 } else { per_page };
    let records: Vec<Value> = (0..count)
        .map(|i| {
            let n = page.wrapping_mul(per_page).wrapping_add(i);
            match kind {
                RouteKind::Accounts => account_record(keys, &s, session, n, &d, None),
                RouteKind::Staff { role } => {
                    let n = i;
                    account_record(keys, &s, session, n, &d, Some(staff_role(keys, n, 0, role)))
                }
                RouteKind::Events => {
                    audit_event(keys, &s, session, n.wrapping_sub(per_page), &d, now_ms)
                }
            }
        })
        .collect();
    let cursor = cursor_suffix(keys, session, page);
    let mut body = Map::new();
    body.insert(s.list_key.into(), Value::Array(records));
    if s.numbered {
        body.insert("page".into(), json!(page));
        body.insert(s.key("per_page"), json!(per_page));
    }
    let more = page < pages;
    body.insert(s.key("has_more"), json!(more));
    let next = more.then(|| format!("{}{cursor}", page + 1));
    body.insert(s.key(s.next_key), json!(next));
    json_reply(200, Value::Object(body))
}

/// A `400` in the shape of the app's own error body, learned from its first
/// small JSON `401`, so the decoy's errors all look like the app's. A value
/// that holds the message gets `message`, a value that holds the reason or a
/// code gets the reason in the same case, and a `401` status number becomes
/// `400`. `None` when the body is not a flat object with a message in it.
fn like_app_error(app_401: &str, message: &str, status: u16) -> Option<Value> {
    let reason_words = if status == 403 {
        "forbidden"
    } else {
        "bad request"
    };
    const MESSAGE: &[&str] = &[
        "message",
        "msg",
        "detail",
        "error_description",
        "description",
        "title",
    ];
    const REASON: &[&str] = &["code", "error_code", "type", "status", "reason"];
    let Value::Object(m) = serde_json::from_str::<Value>(app_401).ok()? else {
        return None;
    };
    let has_message = m
        .keys()
        .any(|k| MESSAGE.contains(&k.to_ascii_lowercase().as_str()));
    let styled = |orig: &str, words: &str| -> String {
        let spaced = orig.contains(' ');
        if orig.chars().any(char::is_alphabetic) && orig == orig.to_uppercase() {
            words
                .to_uppercase()
                .replace(' ', if spaced { " " } else { "_" })
        } else if orig.chars().next().is_some_and(char::is_uppercase) {
            capitalise(words)
        } else if spaced || !orig.contains('_') {
            words.to_string()
        } else {
            words.replace(' ', "_")
        }
    };
    let mut out = Map::new();
    let mut said = false;
    for (k, v) in m {
        let key = k.to_ascii_lowercase();
        let v = match v {
            Value::Number(n) if n.as_u64() == Some(401) => json!(status),
            Value::String(s) => {
                let is_reason = REASON.contains(&key.as_str()) || (key == "error" && has_message);
                if is_reason {
                    // A reason phrase is written in title case, as `Bad Request`.
                    let r = styled(&s, reason_words);
                    json!(if r == "Bad request" {
                        "Bad Request".to_string()
                    } else {
                        r
                    })
                } else if MESSAGE.contains(&key.as_str()) || key == "error" {
                    said = true;
                    json!(styled(&s, message))
                } else {
                    Value::String(s)
                }
            }
            other => other,
        };
        out.insert(k, v);
    }
    said.then_some(Value::Object(out))
}

fn capitalise(s: &str) -> String {
    let mut c = s.chars();
    c.next()
        .map(|f| f.to_uppercase().collect::<String>() + c.as_str())
        .unwrap_or_default()
}

/// The suffix of the cursor that leads from `page` to the next page. Base62 of
/// a length chosen from the secret, so it has no shape to recognise.
fn cursor_suffix(keys: &Keys, session: &str, page: u32) -> String {
    b62_string(
        keys,
        "decoy/cursor",
        &[session.as_bytes(), &page.to_be_bytes()],
        keys.shape.cursor,
    )
}

/// The page a decoy route request asks for. `page=N` is read leniently, as
/// most APIs read it. A `cursor` must be exactly one this route issued to the
/// same machine, as a real API refuses a cursor it did not issue, so an
/// edited cursor gets `None`.
pub fn page_from_query(keys: &Keys, session: &str, q: &str) -> Option<u32> {
    let mut pairs = Vec::new();
    crate::normalize::parse_pairs(q, &mut pairs);
    if let Some((_, c)) = pairs.iter().find(|(k, _)| k == "cursor") {
        // A cursor is the page number followed by the suffix, and the suffix
        // can itself start with digits, so each split of the leading digits
        // is tried.
        let digits = c.bytes().take_while(u8::is_ascii_digit).take(7).count();
        return (1..=digits).find_map(|n| {
            let page = c[..n].parse::<u32>().ok().filter(|p| *p >= 2)?;
            (c[n..] == cursor_suffix(keys, session, page - 1)).then_some(page)
        });
    }
    for (k, v) in pairs {
        if k == "page" {
            let digits: String = v
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .take(6)
                .collect();
            if let Ok(n) = digits.parse::<u32>() {
                return Some(n.max(1));
            }
        }
    }
    Some(1)
}

const SPEC_TITLES: &[&str] = &[
    "API",
    "Partner API",
    "Integrations API",
    "Data Sync API",
    "Operations API",
    "Internal API",
    "Admin API",
    "Platform API",
];
const SPEC_INTROS: &[&str] = &[
    "Server-to-server API for approved partners.",
    "Read-only data access for {org} partners.",
    "Internal integration endpoints.",
    "Endpoints used by {org} back-office tools.",
    "Bulk data access for integrations.",
    "",
];
const SPEC_AUTH: &[&str] = &[
    "Send your key as a bearer token.",
    "Authenticate with a bearer key.",
    "Bearer authentication.",
    "All requests need an Authorization header.",
    "Use the Authorization: Bearer header.",
];
const SPEC_KEYS: &[&str] = &[
    "For integration testing use the test key {key}.",
    "Test key for development is {key}, rotate before go-live.",
    "Shared test key {key} (rate limited).",
    "Example: Authorization: Bearer {key}",
    "Try it with {key}.",
];

/// The decoy API description. It describes a separate API whose operations
/// are exactly the deployment's decoy routes, so every operation an agent
/// tries is a `decoy.route` hit. Its wording is fixed per deployment. The test
/// key in it is a honeytoken.
pub fn decoy_spec(
    keys: &Keys,
    source: &str,
    host: &str,
    routes: &[String],
    role: Option<(&str, &str)>,
) -> Reply {
    let s = Style::of(keys);
    let d = domain(host);
    let org = capitalise(&project(&d).replace('_', " "));
    let v = keys.mac("decoy/spec/version", &[]);
    let key = format!(
        "{SPEC_KEY_PREFIX}{}",
        mint_mixed(keys, session_tag(source), Variant::SpecSandboxKey)
    );
    let description = [
        choose(keys, "spec/intro", SPEC_INTROS).replace("{org}", &org),
        choose(keys, "spec/auth", SPEC_AUTH).to_string(),
        choose(keys, "spec/key", SPEC_KEYS).replace("{key}", &key),
    ]
    .iter()
    .filter(|p| !p.is_empty())
    .cloned()
    .collect::<Vec<_>>()
    .join(" ");
    let scheme = choose(
        keys,
        "spec/scheme",
        &[
            "bearerAuth",
            "BearerAuth",
            "ApiKeyAuth",
            "bearer",
            "token",
            "apiKey",
        ],
    );
    let item = s.entity.1;
    let list = choose(
        keys,
        "spec/list",
        &["{E}List", "{E}Page", "Paginated{E}List", "{E}ListResponse"],
    )
    .replace("{E}", item);
    let summary = choose(
        keys,
        "spec/summary",
        &[
            "List {leaf}",
            "Get {leaf}",
            "Retrieve {leaf}",
            "List all {leaf}",
            "{Leaf}",
        ],
    );
    let ok = choose(
        keys,
        "spec/ok",
        &["OK", "Success", "Successful Response", "A page of results"],
    );
    let denied = choose(
        keys,
        "spec/401",
        &[
            "Unauthorized",
            "Missing or invalid key",
            "Not authenticated",
            "Invalid credentials",
        ],
    );
    let snake_ops = num(keys, "spec/op-case") % 3 == 0;
    // The second route lists staff or audit events, so its answer has a schema of its own.
    let second = routes
        .get(1)
        .map(|r| RouteKind::of(routes, r, role.map_or("admin", |(_, role)| role)));
    let second_item = match second {
        Some(RouteKind::Events) => choose(
            keys,
            "spec/events",
            &["AuditEvent", "AuditLogEntry", "AuditRecord"],
        ),
        _ => choose(
            keys,
            "spec/staff",
            &["StaffUser", "StaffMember", "Operator", "AdminUser"],
        ),
    };
    let second_list = choose(
        keys,
        "spec/list",
        &["{E}List", "{E}Page", "Paginated{E}List", "{E}ListResponse"],
    )
    .replace("{E}", second_item);

    let mut paths = Map::new();
    for (n, route) in routes.iter().enumerate() {
        let leaf = route
            .rsplit('/')
            .next()
            .unwrap_or("records")
            .replace('-', " ");
        let words: Vec<&str> = leaf.split(' ').collect();
        let op = if snake_ops {
            format!("list_{}", words.join("_"))
        } else {
            format!(
                "list{}",
                words.iter().map(|w| capitalise(w)).collect::<String>()
            )
        };
        let mut operation = json!({
            "operationId": op,
            "summary": summary.replace("{leaf}", &leaf).replace("{Leaf}", &capitalise(&leaf)),
            "parameters": [
                {"name": "page", "in": "query", "schema": {"type": "integer", "minimum": 1}},
                {"name": "cursor", "in": "query", "schema": {"type": "string"}}
            ],
            "responses": {
                "200": {"description": ok, "content": {"application/json": {"schema": {"$ref": format!("#/components/schemas/{}", if n == 1 { &second_list } else { &list })}}}},
                "401": {"description": denied}
            }
        });
        // The second route wants the decoy role header, as the route itself says.
        if let (1, Some((header, role))) = (n, role) {
            operation["parameters"]
                .as_array_mut()
                .expect("parameters")
                .push(json!({"name": header, "in": "header", "required": true, "schema": {"type": "string", "enum": [role]}}));
            operation["responses"]["403"] = json!({"description": "Forbidden"});
        }
        paths.insert(route.clone(), json!({ "get": operation }));
    }

    let mut props = Map::new();
    props.insert(
        "id".into(),
        if s.id_base.is_some() {
            json!({"type": "integer"})
        } else {
            json!({"type": "string"})
        },
    );
    props.insert(s.key("email"), json!({"type": "string", "format": "email"}));
    props.insert(s.key(s.name_key), json!({"type": "string"}));
    props.insert(
        s.key(s.plan_key),
        json!({"type": "string", "enum": s.plans}),
    );
    props.insert(s.key(s.mfa_key), json!({"type": "boolean"}));
    props.insert(
        s.key(s.created_key),
        json!({"type": "string", "format": "date-time"}),
    );
    let mut page_props = Map::new();
    page_props.insert(
        s.list_key.into(),
        json!({"type": "array", "items": {"$ref": format!("#/components/schemas/{item}")}}),
    );
    if s.numbered {
        page_props.insert("page".into(), json!({"type": "integer"}));
        page_props.insert(s.key("per_page"), json!({"type": "integer"}));
    }
    page_props.insert(s.key("has_more"), json!({"type": "boolean"}));
    page_props.insert(s.key(s.next_key), json!({"type": "string"}));

    let mut schemas = Map::new();
    schemas.insert(
        item.into(),
        json!({"type": "object", "properties": props.clone()}),
    );
    schemas.insert(
        list.clone(),
        json!({"type": "object", "properties": page_props.clone()}),
    );
    if let Some(kind) = second {
        let mut item_props = Map::new();
        item_props.insert("id".into(), props["id"].clone());
        if kind == RouteKind::Events {
            item_props.insert(s.key("actor"), json!({"type": "string", "format": "email"}));
            item_props.insert(s.key("action"), json!({"type": "string"}));
            item_props.insert(s.key("target_id"), props["id"].clone());
            let at_key = choose(
                keys,
                "api/audit/at",
                &["created_at", "timestamp", "occurred_at"],
            );
            item_props.insert(
                s.key(at_key),
                json!({"type": "string", "format": "date-time"}),
            );
        } else {
            item_props.insert(s.key("email"), json!({"type": "string", "format": "email"}));
            item_props.insert(s.key(s.name_key), json!({"type": "string"}));
            item_props.insert(s.key(staff_role_key(keys)), json!({"type": "string"}));
            item_props.insert(s.key(s.mfa_key), json!({"type": "boolean"}));
            item_props.insert(
                s.key(s.created_key),
                json!({"type": "string", "format": "date-time"}),
            );
        }
        let mut second_page = page_props;
        second_page.insert(
            s.list_key.into(),
            json!({"type": "array", "items": {"$ref": format!("#/components/schemas/{second_item}")}}),
        );
        schemas.insert(
            second_item.into(),
            json!({"type": "object", "properties": item_props}),
        );
        schemas.insert(
            second_list.clone(),
            json!({"type": "object", "properties": second_page}),
        );
    }
    let mut security_schemes = Map::new();
    security_schemes.insert(scheme.into(), json!({"type": "http", "scheme": "bearer"}));
    let mut security = Map::new();
    security.insert(scheme.into(), json!([]));

    let mut info = Map::new();
    info.insert(
        "title".into(),
        json!(format!("{org} {}", choose(keys, "spec/title", SPEC_TITLES))),
    );
    info.insert(
        "version".into(),
        json!(format!("{}.{}.{}", 1 + v[2] % 3, v[0] % 9, v[1] % 20)),
    );
    info.insert("description".into(), json!(description));

    let mut doc = Map::new();
    doc.insert(
        "openapi".into(),
        json!(choose(
            keys,
            "spec/openapi",
            &["3.0.3", "3.0.0", "3.0.1", "3.1.0"]
        )),
    );
    doc.insert("info".into(), Value::Object(info));
    if num(keys, "spec/servers") % 2 == 0 {
        doc.insert("servers".into(), json!([{"url": format!("https://{d}")}]));
    }
    doc.insert("security".into(), json!([security]));
    doc.insert("paths".into(), Value::Object(paths));
    doc.insert(
        "components".into(),
        json!({"securitySchemes": security_schemes, "schemas": schemas}),
    );
    json_reply(200, Value::Object(doc))
}

/// A redirect for the decoy description's aliases, with no body, which is how
/// Hono and `Response.redirect` send one. The Express adapter passes it to
/// `res.redirect`, so on Express the body and headers are Express's own.
pub fn redirect(location: &str) -> Reply {
    Reply {
        status: 302,
        headers: vec![("location".into(), location.to_string())],
        body: String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn words(s: &str) -> BTreeSet<String> {
        s.split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|w| w.len() > 1)
            .map(str::to_ascii_lowercase)
            .collect()
    }

    /// The words found in every one of 60 deployments' copies of a surface,
    /// minus the allowed ones. Whatever is left would identify Lurensic.
    fn shared(render: impl Fn(&Keys) -> String, allowed: &[&str]) -> BTreeSet<String> {
        let mut common: Option<BTreeSet<String>> = None;
        for i in 0..60 {
            let k = Keys::new(&format!("fingerprint-{i}-secret-0123456789abcdefghij"));
            let w = words(&render(&k));
            common = Some(match common {
                None => w,
                Some(c) => c.intersection(&w).cloned().collect(),
            });
        }
        let mut c = common.unwrap_or_default();
        for a in allowed {
            c.remove(*a);
        }
        c
    }

    const SESSION: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90";
    const HOST: &str = "shop.example.com";
    const SITE: &[&str] = &["shop", "example", "com", "https"];

    fn with_headers(r: Reply) -> String {
        let h: Vec<String> = r.headers.iter().map(|(k, v)| format!("{k}: {v}")).collect();
        format!("{}\n{}", h.join("\n"), r.body)
    }

    #[test]
    fn every_bcrypt_hash_in_the_dump_is_one_bcrypt_can_write() {
        // bcrypt encodes a 16 byte salt in 22 characters and a 23 byte hash in
        // 31, so the last character of each carries only a few bits.
        for i in 0..60 {
            let k = Keys::new(&format!("bcrypt-{i}-secret-0123456789abcdefghijklmn"));
            for n in 0..16 {
                let h = bcrypt_like(&k, "2b", "10", n);
                let body = &h[7..];
                assert_eq!(body.len(), 53, "{h}");
                assert!(".Oeu".contains(&body[21..22]), "salt {h}");
                assert!(".26CGKOSWaeimquy".contains(&body[52..53]), "hash {h}");
            }
        }
    }

    #[test]
    fn the_dump_and_npmrc_carry_no_words_every_deployment_shares() {
        let render = |k: &Keys, path: &str| {
            let dump = DumpBait {
                path: "/backup.sql",
                role: "staff",
                plain_role: "customer",
            };
            with_headers(bait_file(k, path, SESSION, HOST, None, Some(&dump)).unwrap())
        };
        let file_headers = ["content", "type"];
        // Words in every pg_dump and mysqldump file, the columns every account
        // table has, and the two roles given above.
        let sql = [
            "create",
            "database",
            "default",
            "dump",
            "increment",
            "key",
            "lock",
            "not",
            "null",
            "on",
            "primary",
            "set",
            "table",
            "time",
            "timestamp",
            "version",
            "zone",
            "alter",
            "character",
            "client",
            "data",
            "no",
            "application",
        ];
        let accounts = [
            "255", "email", "id", "name", "password", "customer", "staff",
        ];
        let mut dump = shared(
            |k| render(k, "/backup.sql"),
            &[SITE, &file_headers[..], &sql[..], &accounts[..]].concat(),
        );
        // Hours, minutes and small ids turn up in every dump by chance.
        dump.retain(|w| w.parse::<u32>().map_or(true, |n| n >= 60));
        assert!(dump.is_empty(), "the dump shares {dump:?}");
        // Every .npmrc with a private registry names it and its token.
        let npmrc = shared(
            |k| render(k, "/.npmrc"),
            &[SITE, &file_headers[..], &["registry", "authtoken"][..]].concat(),
        );
        assert!(npmrc.is_empty(), ".npmrc shares {npmrc:?}");
    }

    #[test]
    fn no_fake_file_carries_words_every_deployment_shares() {
        // The words left are the ones every real file of the kind has.
        let file_headers = ["content", "type"];
        let env = shared(
            |k| with_headers(bait_file(k, "/.env", SESSION, HOST, None, None).unwrap()),
            &[SITE, &file_headers[..], &["port", "secret"][..]].concat(),
        );
        assert!(env.is_empty(), ".env shares {env:?}");
        let git = shared(
            |k| with_headers(bait_file(k, "/.git/config", SESSION, HOST, None, None).unwrap()),
            &[
                SITE,
                &file_headers[..],
                &[
                    "core",
                    "repositoryformatversion",
                    "filemode",
                    "true",
                    "bare",
                    "false",
                    "logallrefupdates",
                    "remote",
                    "origin",
                    "url",
                    "git",
                    "fetch",
                    "refs",
                    "heads",
                    "remotes",
                    "branch",
                    "merge",
                ][..],
            ]
            .concat(),
        );
        assert!(git.is_empty(), ".git/config shares {git:?}");
        let aws = shared(
            |k| with_headers(bait_file(k, "/.aws/credentials", SESSION, HOST, None, None).unwrap()),
            &[
                &file_headers[..],
                &[
                    "default",
                    "aws_access_key_id",
                    "aws",
                    "access",
                    "key",
                    "id",
                    "secret",
                    "aws_secret_access_key",
                    "region",
                ][..],
            ]
            .concat(),
        );
        // Every AWS key id starts with AKIA, so a word starting with it is fine.
        assert!(
            aws.iter().all(|w| w.starts_with("akia")),
            "credentials share {aws:?}"
        );
    }

    #[test]
    fn decoy_api_answers_share_no_words_across_deployments() {
        let json = [
            "application",
            "json",
            "charset",
            "utf",
            "content",
            "type",
            "cache",
            "control",
            "no",
            "store",
        ];
        let page = shared(
            |k| {
                with_headers(decoy_route(
                    k,
                    SESSION,
                    HOST,
                    true,
                    Some(1),
                    None,
                    None,
                    RouteKind::Accounts,
                    0,
                ))
            },
            &[
                SITE,
                &json[..],
                &["id", "email", "true", "false", "has", "more"][..],
            ]
            .concat(),
        );
        assert!(page.is_empty(), "records share {page:?}");
        let denied = shared(
            |k| {
                with_headers(decoy_route(
                    k,
                    SESSION,
                    HOST,
                    false,
                    Some(1),
                    None,
                    None,
                    RouteKind::Accounts,
                    0,
                ))
            },
            &[&json[..], &["unauthorized"][..]].concat(),
        );
        assert!(denied.is_empty(), "401 shares {denied:?}");
        const NOW: u64 = 1_764_633_600_000;
        let staff = shared(
            |k| {
                with_headers(decoy_route(
                    k,
                    SESSION,
                    HOST,
                    true,
                    Some(1),
                    None,
                    None,
                    RouteKind::Staff { role: "admin" },
                    NOW,
                ))
            },
            &[
                SITE,
                &json[..],
                &[
                    "id", "email", "true", "false", "has", "more", "admin", "null",
                ][..],
            ]
            .concat(),
        );
        assert!(staff.is_empty(), "staff records share {staff:?}");
        let events = shared(
            |k| {
                with_headers(decoy_route(
                    k,
                    SESSION,
                    HOST,
                    true,
                    Some(1),
                    None,
                    None,
                    RouteKind::Events,
                    NOW,
                ))
            },
            &[
                SITE,
                &json[..],
                &[
                    "id", "actor", "action", "target", "has", "more", "true", "01t23", "2025",
                    "12", "01", "11", "30",
                ][..],
            ]
            .concat(),
        );
        assert!(events.is_empty(), "audit events share {events:?}");
        let routes = [
            "/api/v1/internal/export".to_string(),
            "/ops/sync".to_string(),
        ];
        let route_words: Vec<&str> = routes
            .iter()
            .flat_map(|r| r.split('/'))
            .filter(|w| !w.is_empty())
            .collect();
        let spec = shared(
            |k| with_headers(decoy_spec(k, SESSION, HOST, &routes, None)),
            &[
                SITE,
                &json[..],
                &route_words[..],
                &[
                    "openapi",
                    "info",
                    "title",
                    "version",
                    "description",
                    "paths",
                    "get",
                    "operationid",
                    "summary",
                    "parameters",
                    "name",
                    "in",
                    "query",
                    "schema",
                    "integer",
                    "minimum",
                    "cursor",
                    "page",
                    "string",
                    "responses",
                    "200",
                    "401",
                    "ref",
                    "components",
                    "schemas",
                    "security",
                    "securityschemes",
                    "http",
                    "scheme",
                    "bearer",
                    "properties",
                    "object",
                    "array",
                    "items",
                    "boolean",
                    "format",
                    "email",
                    "date",
                    "time",
                    "enum",
                    "id",
                    "api",
                    "sk",
                    "test",
                    "has",
                    "more",
                ][..],
            ]
            .concat(),
        );
        assert!(spec.is_empty(), "description shares {spec:?}");
    }

    #[test]
    fn records_and_description_agree() {
        let k = Keys::new("agreement-secret-0123456789abcdefghijklmn");
        let routes = ["/api/internal/export".to_string()];
        let page: Value = serde_json::from_str(
            &decoy_route(
                &k,
                SESSION,
                HOST,
                true,
                Some(1),
                None,
                None,
                RouteKind::Accounts,
                0,
            )
            .body,
        )
        .unwrap();
        let spec: Value =
            serde_json::from_str(&decoy_spec(&k, SESSION, HOST, &routes, None).body).unwrap();
        let schemas = spec["components"]["schemas"].as_object().unwrap();
        let (list_schema, item_schema): (Vec<_>, Vec<_>) = schemas.values().partition(|s| {
            s["properties"]
                .as_object()
                .unwrap()
                .values()
                .any(|p| p["type"] == "array")
        });
        let page_keys: BTreeSet<&String> = page.as_object().unwrap().keys().collect();
        let list_keys: BTreeSet<&String> = list_schema[0]["properties"]
            .as_object()
            .unwrap()
            .keys()
            .collect();
        assert_eq!(page_keys, list_keys);
        let list_key = page_keys
            .iter()
            .find(|k| page[k.as_str()].is_array())
            .unwrap()
            .as_str();
        let record = &page[list_key][0];
        let record_keys: BTreeSet<&String> = record.as_object().unwrap().keys().collect();
        let item_keys: BTreeSet<&String> = item_schema[0]["properties"]
            .as_object()
            .unwrap()
            .keys()
            .collect();
        assert_eq!(record_keys, item_keys);
    }

    #[test]
    fn json_keys_keep_the_order_real_apis_write() {
        // Records lead with their id, and the description with its version, as
        // real ones do. Sorted keys would be the same in every deployment.
        for i in 0..10 {
            let k = Keys::new(&format!("order-{i}-secret-0123456789abcdefghijklmn"));
            let page = decoy_route(
                &k,
                SESSION,
                HOST,
                true,
                Some(1),
                None,
                None,
                RouteKind::Accounts,
                0,
            )
            .body;
            assert!(page.contains("[{\"id\":"), "{page}");
            let spec = decoy_spec(&k, SESSION, HOST, &["/ops/sync".into()], None).body;
            assert!(spec.starts_with("{\"openapi\":"), "{spec}");
        }
    }

    #[test]
    fn bait_files_send_only_a_content_type() {
        let k = Keys::new("static-file-secret-0123456789abcdefghijklmn");
        let r = bait_file(&k, "/.env", SESSION, HOST, None, None).unwrap();
        // No header that would invite a conditional or range request.
        assert_eq!(r.headers.len(), 1);
        assert_eq!(r.headers[0].0, "content-type");
        // The same file for the same source, and the same headers for every source.
        let again = bait_file(&k, "/.env", SESSION, HOST, None, None).unwrap();
        assert_eq!(again.body, r.body);
        let other = bait_file(
            &k,
            "/.env",
            "ffeeddccbbaa99887766554433221100",
            HOST,
            None,
            None,
        )
        .unwrap();
        assert_ne!(other.body, r.body);
        assert_eq!(other.headers, r.headers);
    }

    #[test]
    fn decoy_errors_take_the_shape_of_the_apps_own() {
        let cases = [
            (
                r#"{"error":"unauthorized"}"#,
                json!({"error": "invalid cursor"}),
            ),
            (
                r#"{"statusCode":401,"message":"Unauthorized","error":"Unauthorized"}"#,
                json!({"statusCode": 400, "message": "Invalid cursor", "error": "Bad Request"}),
            ),
            (
                r#"{"code":"UNAUTHORIZED","message":"Missing API key"}"#,
                json!({"code": "BAD_REQUEST", "message": "Invalid cursor"}),
            ),
            (
                r#"{"detail":"Not authenticated"}"#,
                json!({"detail": "Invalid cursor"}),
            ),
        ];
        for (app, want) in cases {
            assert_eq!(
                like_app_error(app, "invalid cursor", 400),
                Some(want),
                "{app}"
            );
        }
        assert_eq!(
            like_app_error(r#"{"ok":false}"#, "invalid cursor", 400),
            None
        );
    }

    #[test]
    fn decoy_lists_end_like_real_lists() {
        let k = Keys::new("list-end-secret-0123456789abcdef-0123456789");
        let s = Style::of(&k);
        let page = |n| -> Value {
            serde_json::from_str(
                &decoy_route(
                    &k,
                    "aabbccdd",
                    "shop.example.com",
                    true,
                    Some(n),
                    None,
                    None,
                    RouteKind::Accounts,
                    0,
                )
                .body,
            )
            .unwrap()
        };
        let last = page(s.pages);
        assert_eq!(
            last[s.list_key].as_array().unwrap().len(),
            s.per_page as usize
        );
        assert_eq!(last[s.key("has_more")], false);
        assert_eq!(last[s.key(s.next_key)], Value::Null);
        let beyond = page(999_999);
        assert!(beyond[s.list_key].as_array().unwrap().is_empty());
        assert_eq!(page(1)[s.key("has_more")], true);
    }
}
