//! The engine takes a request and returns a verdict and events.

use crate::config::{Config, ConfigError, ContainAction, IpLogging, Mode, Trigger};
use crate::contain::{Contained, Entry, ResponseMeta, Shadow};
use crate::crypto::{ct_eq, hex, Keys};
use crate::decoys::{self, Decoys};
use crate::event::{Draft, EventCtx, EventLog, ReqSummary, SessionInfo, Source};
use crate::forms;
use crate::mimic;
use crate::net::{self, Cidr};
use crate::normalize::{self, is_sensitive, sanitize, Loc, Param};
use crate::respond;
use crate::rules::{self, RuleDef, Severity};
use crate::session::{State, Store};
use crate::tokens;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

/// A containment as kept in a shared store by the host, so other instances
/// of the same deployment can load it.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct StoredEntry {
    pub source: String,
    pub target: String,
    pub reason: String,
    pub since_ms: u64,
    pub until_ms: u64,
}

/// A request as seen by the host adapter. Every field is optional on the wire.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Request {
    pub now_ms: u64,
    /// The client address, as resolved by the host. Ignored when `peer` is set.
    pub ip: String,
    /// The raw address of the connection's peer. When set, the core works out
    /// the client address itself from the peer and the forwarding headers,
    /// following `client_ip` in the configuration. This is the safe default
    /// for new adapters, because it keeps every language consistent.
    pub peer: String,
    /// The address of the connection itself, when the host knows it, whatever
    /// `ip` and `peer` say. It is only compared with the client address, to
    /// notice a proxy that the configuration does not list.
    pub socket: String,
    /// The app's own id for whoever sent the request, such as an account id,
    /// as returned by the developer's `subject` function. It is
    /// copied into every event this request produces, so the developer knows
    /// whom to act on. It is a label only and never keys a session.
    pub subject: String,
    pub method: String,
    pub host: String,
    /// Raw path, without query string.
    pub path: String,
    /// Raw query string, without the leading `?`.
    pub query: String,
    pub headers: Vec<(String, String)>,
    /// Overrides the content-type header (adapters that pass a re-serialised
    /// parsed body set this to `application/json`).
    pub content_type: String,
    /// Body as text, truncated by the host.
    pub body: String,
    /// Set by the host when its body parser rejected the body (for example
    /// invalid JSON or an unsupported charset). `body` then holds the raw text.
    pub body_error: String,
    /// Response status (for `response` calls).
    pub status: u16,
    /// Response headers (for `response` calls). Hosts send `content-type`,
    /// `cache-control`, `location` and, as a presence marker only,
    /// `set-cookie`. They are needed when the host sends `response_body`.
    pub response_headers: Vec<(String, String)>,
    /// Response body (for `response` calls). Sent only when the inspection
    /// asked for it (`capture`), or for a 401 while `learned_401` is false.
    pub response_body: String,
    /// How long the app took to answer, in milliseconds, measured by the
    /// adapter from when the app got the request (for `response` calls). Zero
    /// when unknown and when Lurensic answered, so the engine never learns
    /// from its own answers.
    pub elapsed_ms: u32,
    /// The response's content type (for `response` calls).
    pub response_type: String,
    /// Every response header (for `response` calls), sent only when the
    /// inspection asked for it with `profile`. The value of `set-cookie` is
    /// never sent.
    pub profile_headers: Vec<(String, String)>,
    /// Uses of an add-on's bait that the add-on found in this request (for
    /// `inspect` calls). They are judged with the request's own hits, so a
    /// use that contains the sender also changes the answer to this request.
    pub ext: Vec<ExtHit>,
    /// An add-on's own answer to this request, in protect mode. Like the
    /// built-in decoys, it keeps answering a contained machine.
    pub ext_reply: Option<ExtReply>,
}

/// An answer an add-on gives for one of its own routes.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ExtReply {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
    /// For a 401, answer with the app's own 401 body once Lurensic has seen
    /// one, so the add-on's refusal reads like the rest of the app.
    pub app_401: bool,
}

/// The header `lurensic doctor` signs its probes with, see
/// `Engine::doctor_header`.
pub const DOCTOR_HEADER: &str = "x-lurensic-doctor";
/// How far the doctor's clock may be from the app's.
const DOCTOR_SKEW_MS: u64 = 10 * 60 * 1000;
const DOCTOR_MAC_HEX: usize = 32;

fn doctor_mac(keys: &Keys, method: &str, path: &str, query: &str, ts: &str) -> String {
    let method = method.to_ascii_uppercase();
    let mac = keys.mac(
        "doctor/probe",
        &[
            method.as_bytes(),
            path.as_bytes(),
            query.as_bytes(),
            ts.as_bytes(),
        ],
    );
    hex(&mac[..DOCTOR_MAC_HEX / 2])
}

/// The kinds of request body an adapter can report as unread, see
/// `Engine::body_unread`.
pub const BODY_KINDS: &[&str] = &["json", "form", "text", "xml"];

/// Something an add-on learned that is not a detection, such as what a
/// public lookup found about an address an attacker named, see `Engine::note`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct Note {
    pub extension: String,
    pub evidence: Map<String, Value>,
    /// The request it concerns, for the event's source.
    pub request: Option<Request>,
    pub now_ms: u64,
}

/// What an AI agent wrote, which the host passes in to look for agent
/// canaries, see `Engine::inspect_output`. Every label is the host's own.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct Output {
    pub text: String,
    /// The agent that wrote the text.
    pub agent: Option<String>,
    /// The host's id for the chat or thread.
    pub conversation: Option<String>,
    /// The account the conversation belongs to. It may be the victim of an
    /// injection the agent read, so it is evidence and never the subject.
    pub account: Option<String>,
    /// Where the text was going, `reply` unless the host says otherwise.
    pub channel: Option<String>,
    /// Agent tokens that add-ons found in the text themselves.
    pub found: Vec<OutputFind>,
    pub now_ms: u64,
}

/// An add-on's agent token found in agent output.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct OutputFind {
    pub extension: String,
    /// The agent the token was made for, read from the signed token.
    pub agent: String,
    pub value: String,
    pub previous: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct OutputOutcome {
    /// Something was found, whether or not an event was written for it.
    pub leaked: bool,
    /// The agents whose canaries or tokens were found.
    pub agents: Vec<String>,
    pub events: Vec<String>,
}

/// The most findings one call reports, canaries and add-on tokens each.
const OUTPUT_FINDINGS: usize = 8;
const OUTPUT_ADDON_FINDS: usize = 4;
const HOUR_MS: u64 = 60 * 60 * 1000;

/// Leaks in agent output already reported, so a canary repeated in one
/// conversation raises one event. It holds keyed hashes, at most
/// `LEAKS_MAX`, and drops the oldest first.
#[derive(Default)]
struct Leaks {
    until: std::collections::HashMap<String, u64>,
    order: std::collections::VecDeque<String>,
}

const LEAKS_MAX: usize = 4096;

impl Leaks {
    fn seen(&self, key: &str, now: u64) -> bool {
        self.until.get(key).is_some_and(|&t| now < t)
    }

    fn mark(&mut self, key: String, until: u64) {
        if self.until.insert(key.clone(), until).is_none() {
            self.order.push_back(key);
        }
        while self.order.len() > LEAKS_MAX {
            if let Some(old) = self.order.pop_front() {
                self.until.remove(&old);
            }
        }
    }
}

/// A host label for an event, or none when it is empty.
fn label(v: Option<&str>, max: usize) -> Option<String> {
    v.map(|s| sanitize(s.trim(), max)).filter(|s| !s.is_empty())
}

/// A use of an add-on's bait, found by the add-on.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ExtHit {
    pub rule: String,
    /// The add-on's name, as events show it.
    pub extension: String,
    pub evidence: Map<String, Value>,
    /// The fake file the value was planted in, such as `/.env`.
    pub planted_in: Option<String>,
    /// The add-on has proof only an attacker holds, such as a planted key or
    /// a signature made with one. Only then may the use contain, and only
    /// then are the machines that fetched the file linked to it.
    pub contain: bool,
    /// Separates the events of one add-on within a session, such as one per
    /// step or per destination. The same key raises one event per session.
    pub key: String,
    /// Planted values this request carries, such as a wallet key. Events
    /// never show them whole, wherever in the request they were.
    pub conceal: Vec<String>,
}

/// An add-on's evidence, cut to what an event may carry.
fn ext_evidence(raw: &Map<String, Value>, extension: &str) -> Map<String, Value> {
    let mut evidence = Map::new();
    for (k, v) in raw.iter().take(16) {
        let v = match v {
            Value::String(s) => sanitize(s, 256).into(),
            Value::Number(_) | Value::Bool(_) => v.clone(),
            _ => continue,
        };
        evidence.insert(sanitize(k, 32), v);
    }
    evidence.insert("extension".into(), sanitize(extension, 64).into());
    evidence
}

impl Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn response_header(&self, name: &str) -> Option<&str> {
        self.response_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// A request a shared cache could answer: GET without credentials.
    fn anonymous_get(&self) -> bool {
        self.method.eq_ignore_ascii_case("GET")
            && self.header("cookie").is_none()
            && self.header("authorization").is_none()
    }

    /// A GET or HEAD with no query and no body, such as an uptime monitor
    /// sends. It carries no input for the app to read.
    fn plain(&self) -> bool {
        (self.method.eq_ignore_ascii_case("GET") || self.method.eq_ignore_ascii_case("HEAD"))
            && self.query.is_empty()
            && self.body.is_empty()
            && self.body_error.is_empty()
    }

    /// A form post or API call without credentials, whose failure answer the
    /// shadow may learn.
    fn anonymous_post(&self) -> bool {
        !["GET", "HEAD", "OPTIONS"]
            .iter()
            .any(|m| self.method.eq_ignore_ascii_case(m))
            && self.header("cookie").is_none()
            && self.header("authorization").is_none()
    }

    /// A browser sent this request on behalf of another site, for example an
    /// auto-submitting form or an image tag on a page the visitor opened.
    /// Browsers say so with `Sec-Fetch-Site: cross-site` or with an `Origin`
    /// whose host differs from the request's. Attack tools send neither.
    fn cross_site(&self) -> bool {
        if self
            .header("sec-fetch-site")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("cross-site"))
        {
            return true;
        }
        let Some(origin) = self.header("origin").map(str::trim) else {
            return false;
        };
        if origin.is_empty() || origin.eq_ignore_ascii_case("null") {
            return false;
        }
        let origin_host = origin.split_once("://").map_or(origin, |(_, h)| h);
        let host = self.header("host").unwrap_or(&self.host);
        !origin_host.eq_ignore_ascii_case(host.trim())
    }

    /// The request reached the app through a proxy that the configuration does
    /// not list. The client address is then the proxy's own, which every
    /// visitor shares. That shows as a client address that is the connection's
    /// own, is not public, and arrives with a header only proxies add. Returns
    /// the proxy's machine.
    fn unlisted_proxy(&self) -> Option<String> {
        let conn = if self.peer.trim().is_empty() {
            self.socket.trim()
        } else {
            self.peer.trim()
        };
        if conn.is_empty() || net::machine(conn) != net::machine(&self.ip) {
            return None;
        }
        let private = net::parse_ip(conn).is_some_and(|a| !net::is_public(&a));
        let forwarded = ["x-forwarded-for", "x-real-ip", "forwarded"]
            .iter()
            .any(|h| self.header(h).is_some_and(|v| !v.trim().is_empty()));
        (private && forwarded).then(|| net::machine(conn))
    }

    /// Whether a browser sent this as a navigation or for a page element, as
    /// its Fetch Metadata says. A crafted link, image or frame makes a
    /// visitor's browser send such a request. Tools send no Fetch Metadata.
    fn browser_driven(&self) -> bool {
        if self.cross_site() || self.link_follower() || self.legacy_browser() {
            return true;
        }
        let lower = |h: &str| self.header(h).map(|v| v.trim().to_ascii_lowercase());
        if lower("sec-fetch-mode")
            .is_some_and(|m| matches!(m.as_str(), "navigate" | "nested-navigate" | "no-cors"))
        {
            return true;
        }
        lower("sec-fetch-dest").is_some_and(|d| !matches!(d.as_str(), "" | "empty"))
    }

    /// Whether a page's own script sent this, as its Fetch Metadata says: a
    /// same-origin `fetch` or XHR. Any tool can send these headers, so this
    /// only ever stops a real visitor being acted on, never decides an attack.
    fn own_script(&self) -> bool {
        let lower = |h: &str| self.header(h).map(|v| v.trim().to_ascii_lowercase());
        lower("sec-fetch-site").as_deref() == Some("same-origin")
            && lower("sec-fetch-mode").is_some_and(|m| m == "cors" || m == "same-origin")
            && lower("sec-fetch-dest").map_or(true, |d| d.is_empty() || d == "empty")
    }

    /// Whether the client says it is a link preview or a search crawler. They
    /// fetch every link that is posted or found, so a crafted link reaches
    /// them as it reaches a browser. Their URL hits are detected but contain
    /// nobody, so a crafted link in a chat never breaks the site's previews.
    fn link_follower(&self) -> bool {
        const FOLLOWERS: &[&str] = &[
            "slackbot",
            "twitterbot",
            "facebookexternalhit",
            "discordbot",
            "linkedinbot",
            "telegrambot",
            "whatsapp",
            "skypeuripreview",
            "microsoftpreview",
            "googlebot",
            "bingbot",
            "applebot",
            "duckduckbot",
            "yandexbot",
            "baiduspider",
            "embedly",
            "iframely",
            "pinterestbot",
            "redditbot",
            "mastodon",
        ];
        self.header("user-agent").is_some_and(|ua| {
            let ua = ua.to_ascii_lowercase();
            FOLLOWERS.iter().any(|f| ua.contains(f))
        })
    }

    /// Whether the client says it is a browser from before Fetch Metadata and
    /// sent none. Safari before 16.4, every browser on iOS before 16.4, Chrome
    /// before 76, Firefox before 90 and Internet Explorer send no `Sec-Fetch-*`
    /// headers, so a crafted link they follow looks like a tool's request.
    /// A client that claims a newer browser and sends none is not a browser.
    fn legacy_browser(&self) -> bool {
        const FETCH_METADATA: [&str; 4] = [
            "sec-fetch-site",
            "sec-fetch-mode",
            "sec-fetch-dest",
            "sec-fetch-user",
        ];
        if FETCH_METADATA.iter().any(|h| self.header(h).is_some()) {
            return false;
        }
        let Some(ua) = self.header("user-agent").map(str::trim) else {
            return false;
        };
        if !ua.starts_with("Mozilla/") {
            return false;
        }
        if ua.contains("MSIE ") || ua.contains("Trident/") {
            return true;
        }
        // Every browser on iOS runs WebKit, so the system version decides.
        if let Some(v) = after(ua, "iPhone OS ").or_else(|| after(ua, "CPU OS ")) {
            return version_below(v, (16, 4));
        }
        if let Some(v) = after(ua, "Firefox/") {
            return version_below(v, (90, 0));
        }
        if let Some(v) = after(ua, "Chrome/") {
            return version_below(v, (76, 0));
        }
        ua.contains("Safari/") && after(ua, "Version/").is_some_and(|v| version_below(v, (16, 4)))
    }

    /// Whether a page on another site could have made a visitor's browser
    /// send this request without the app's consent. That is a cross-site
    /// `GET`, `HEAD` or form `POST` with no `Authorization` header and no JSON
    /// body. Anything else needs the app's own CORS approval first.
    fn forgeable(&self) -> bool {
        if !self.cross_site() || self.header("authorization").is_some() {
            return false;
        }
        if !matches!(
            self.method.to_ascii_uppercase().as_str(),
            "GET" | "HEAD" | "POST"
        ) {
            return false;
        }
        let ct = self
            .header("content-type")
            .map(|v| v.trim().to_ascii_lowercase())
            .unwrap_or_default();
        ct.is_empty()
            || ct.starts_with("application/x-www-form-urlencoded")
            || ct.starts_with("multipart/form-data")
            || ct.starts_with("text/plain")
    }

    /// The machine asked for this itself. A browser that loads a URL for
    /// another site, through an image tag, a frame or a link on someone else's
    /// page, says so in `Sec-Fetch-Site`, `Sec-Fetch-Dest`, `Origin` or
    /// `Referer`. Only a first-hand fetch of a planted file is recorded, so a
    /// third party cannot make visitors' browsers fetch it and get them tied to
    /// its keys. The file itself is the same for every request, as a static
    /// server's is.
    fn first_hand(&self) -> bool {
        if self.cross_site() || self.link_follower() || self.legacy_browser() {
            return false;
        }
        // A link to a planted file, sent by email or chat, makes whoever opens
        // it fetch the file. Only a tool's own fetch ties a machine to its keys.
        if self
            .header("sec-fetch-mode")
            .is_some_and(|m| m.trim().eq_ignore_ascii_case("navigate"))
        {
            return false;
        }
        if self.header("sec-fetch-dest").is_some_and(|d| {
            !matches!(d.trim().to_ascii_lowercase().as_str(), "document" | "empty")
        }) {
            return false;
        }
        let Some(referer) = self.header("referer").map(str::trim) else {
            return true;
        };
        let Some((_, rest)) = referer.split_once("://") else {
            return true;
        };
        let referer_host = rest.split(['/', '?', '#']).next().unwrap_or("");
        let host = self.header("host").unwrap_or(&self.host);
        referer_host.eq_ignore_ascii_case(host.trim())
    }

    /// Where the browser says the request came from. Only the four values
    /// browsers send are kept, and an `Origin` from another site counts as
    /// `cross-site`.
    fn fetch_site(&self) -> Option<&'static str> {
        let declared = self
            .header("sec-fetch-site")
            .map(|v| v.trim().to_ascii_lowercase());
        match declared.as_deref() {
            Some("same-origin") => Some("same-origin"),
            Some("same-site") => Some("same-site"),
            Some("cross-site") => Some("cross-site"),
            Some("none") => Some("none"),
            _ => self.cross_site().then_some("cross-site"),
        }
    }

    pub fn user_agent(&self) -> &str {
        self.header("user-agent").unwrap_or("")
    }
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Action {
    Pass,
    Respond {
        status: u16,
        headers: Vec<(String, String)>,
        body: String,
    },
}

#[derive(Debug, Clone, Serialize)]
pub struct Inspection {
    pub session: String,
    /// Keyed hash of the client address, shared by all sessions from one machine.
    pub source: String,
    pub score: u32,
    pub state: State,
    pub action: Action,
    pub delay_ms: u32,
    pub decorate_html: bool,
    pub decorate_json: bool,
    /// Every rule this request matched, including repeats that produce no
    /// new event. Hosts can record it per request for analysis.
    pub rules: Vec<&'static str>,
    /// The machine is contained. In protect mode its request was answered by
    /// Lurensic and never reaches the application.
    pub contained: bool,
    /// The host should pass the response headers and body to `response`, so
    /// the shadow can replay this public response to contained machines.
    pub capture: bool,
    /// The host should pass every response header to `response` as
    /// `profile_headers`, so decoy answers can carry the app's own headers.
    pub profile: bool,
    /// Machines contained by this request, for enforcers such as an edge
    /// firewall. Empty in observe mode, where containment is a dry run.
    pub contain: Vec<Entry>,
    pub events: Vec<String>,
    /// This request fetched a planted file first hand, and the record is new
    /// or due a refresh. A host with a shared store writes it there, so other
    /// instances can link the file's values to this machine. Absent otherwise,
    /// so scanners that fetch the same file again cause no writes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fetched: Option<FetchRecord>,
    /// The request came through a proxy that the configuration does not list,
    /// at this address. Lurensic then contains, blocks and slows down no one,
    /// because the proxy's address is every visitor's. The host should warn
    /// once that the proxy belongs in `trusted_proxies`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unlisted_proxy: Option<String>,
}

/// A first-hand fetch of a planted file, as hosts keep it in a shared store.
/// `ip` is the machine's address, which containment needs to cut it off.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchRecord {
    pub file: String,
    pub source: String,
    pub ip: String,
    pub at: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ResponseOutcome {
    pub score: u32,
    pub state: State,
    /// True once the app's 401 body is known, so hosts can stop sending it.
    pub learned_401: bool,
    pub events: Vec<String>,
}

/// A use of an add-on's bait seen away from any request, such as a transfer
/// on a chain, see `Engine::report`. Uses in a request go in `Request::ext`.
#[derive(Debug, Deserialize)]
pub struct Report {
    pub rule: String,
    /// The add-on's name, as events show it.
    pub extension: String,
    #[serde(default)]
    pub evidence: Map<String, Value>,
    /// The fake file the value was planted in, such as `/.env`.
    #[serde(default)]
    pub planted_in: Option<String>,
    /// The add-on has proof only an attacker holds, such as a planted key or
    /// a signature made with one. Only then may the detection contain.
    #[serde(default)]
    pub contain: bool,
    /// The time of a detection with no request.
    #[serde(default)]
    pub now_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReportOutcome {
    /// Machines contained because of it, for enforcers.
    pub contain: Vec<Entry>,
    pub events: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VerifyOutcome {
    pub valid: bool,
    pub value: Option<String>,
    /// Machines contained because of a tampered value, for enforcers.
    pub contain: Vec<Entry>,
    pub events: Vec<String>,
}

struct Hit {
    rule: &'static RuleDef,
    /// Splits one rule into separate events, such as one per agent for
    /// `canary.used`. Unkeyed rules raise one event per session.
    key: Option<String>,
    evidence: Map<String, Value>,
    /// A crafted link, image or form could have caused it, see `lurable`.
    lured: bool,
    /// An add-on found it without proof, such as a wallet's public address.
    /// It is reported, but it never scores, flags or contains.
    unproven: bool,
    /// A signed `lurensic doctor` probe raised it. It never scores, and it
    /// is logged on every run, so the log always shows the latest one.
    doctor: bool,
}

/// The text after the first `prefix` in `s`.
fn after<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    s.find(prefix).map(|i| &s[i + prefix.len()..])
}

/// Whether a version such as `15.6.1` or `15_6` is below `(major, minor)`.
/// A version that does not start with a number is not below anything.
fn version_below(v: &str, (major, minor): (u32, u32)) -> bool {
    let mut parts = v.split(['.', '_']).map(|p| {
        let digits: String = p.chars().take_while(char::is_ascii_digit).collect();
        digits.parse::<u32>().ok()
    });
    let Some(Some(maj)) = parts.next() else {
        return false;
    };
    let min = parts.next().flatten().unwrap_or(0);
    (maj, min) < (major, minor)
}

/// Whether a link, image or form that someone else made could have made a
/// real visitor's browser send this hit. A link in an email, a chat or on
/// another site puts a value in a URL. A form on another site puts it in a
/// form body. A header, a JSON body or a script's request needs the app's own
/// consent, so a value there was sent on purpose. Events carry the answer as
/// `request.lured`, so the host never acts on a visitor's account or address
/// for it, and containment uses the same answer.
fn lurable(req: &Request, hit: &Hit) -> bool {
    let location = hit
        .evidence
        .get("location")
        .and_then(Value::as_str)
        .unwrap_or("");
    match location {
        // A browser writes the page a visitor came from into `Referer` on
        // every request that page makes, so a crafted link lands there too.
        "referer" => true,
        // Rules without a location are about the URL or the whole request,
        // such as a decoy route, a bait path or a sealed value the app checked.
        "query" | "path" | "" => req.browser_driven(),
        // A link such as `https://KEY:@site/` makes a browser send the key as
        // Basic auth once the site asks for it, and keep sending it with the
        // page's images and frames. So a header hit beside a Basic credential
        // is as lurable as the URL.
        "header"
            if req
                .header("authorization")
                .is_some_and(|v| forms::basic(v).is_some()) =>
        {
            req.browser_driven()
        }
        _ => req.forgeable(),
    }
}

/// Whether a tripwire hit proves an attack that a real visitor's browser
/// cannot be made to send. Such a hit contains the machine. Every other hit is
/// still detected, flagged and handed to `onDetect`.
fn contains_on(req: &Request, hit: &Hit) -> bool {
    rules::CONTAINMENT_TRIPWIRES.contains(&hit.rule.id) && !lurable(req, hit)
}

/// Mark each hit that a crafted link, image or form could have caused.
fn mark_lured(req: &Request, hits: &mut [Hit]) {
    for h in hits.iter_mut() {
        h.lured = lurable(req, h);
    }
}

#[derive(Default)]
struct Hits(Vec<Hit>);

impl Hits {
    /// One hit per rule per request; the first evidence wins.
    fn add(&mut self, rule: &'static RuleDef, evidence: Map<String, Value>) {
        if !self.0.iter().any(|h| h.rule.id == rule.id) {
            self.0.push(Hit {
                rule,
                key: None,
                evidence,
                lured: false,
                unproven: false,
                doctor: false,
            });
        }
    }

    /// One hit per rule and key per request.
    fn add_keyed(&mut self, rule: &'static RuleDef, key: &str, evidence: Map<String, Value>) {
        if !self
            .0
            .iter()
            .any(|h| h.rule.id == rule.id && h.key.as_deref() == Some(key))
        {
            self.0.push(Hit {
                rule,
                key: Some(key.to_string()),
                evidence,
                lured: false,
                unproven: false,
                doctor: false,
            });
        }
    }
}

fn ev(pairs: &[(&str, Value)]) -> Map<String, Value> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.clone()))
        .collect()
}

/// A token found in a request, where it was found, and whether the previous
/// secret minted it.
type TokenHit = (tokens::Found, &'static str, bool);

/// A copy of a secret shorter than this is not masked when the log cut it
/// short. It is too little of the secret to use.
const SCRUB_MIN: usize = 16;

/// The most texts a canary sent in other forms is masked by, per request.
/// The log holds at most 32 query values, a path of 512 characters and a few
/// other fields, so this covers every copy it can hold while a body of
/// thousands of copies costs no more.
const MAX_SOURCES: usize = 64;

/// Replaces every copy of each secret with its masked form. The log cuts long
/// values from the end, so a copy is also found by the secret's first
/// `SCRUB_MIN` characters, and as much of the secret as follows is masked.
fn scrub(text: &mut String, secrets: &[(String, String)]) {
    for (secret, masked) in secrets {
        let lead = secret
            .char_indices()
            .nth(SCRUB_MIN)
            .map_or(secret.as_str(), |(i, _)| &secret[..i]);
        if lead.is_empty() || !text.contains(lead) {
            continue;
        }
        let mut out = String::with_capacity(text.len());
        let mut rest = text.as_str();
        while let Some(at) = rest.find(lead) {
            out.push_str(&rest[..at]);
            let tail = &rest[at..];
            let shared = tail
                .char_indices()
                .zip(secret.chars())
                .take_while(|((_, a), b)| a == b)
                .last()
                .map_or(0, |((i, c), _)| i + c.len_utf8());
            out.push_str(masked);
            rest = &tail[shared..];
        }
        out.push_str(rest);
        *text = out;
    }
}

fn scrub_value(v: &mut Value, secrets: &[(String, String)]) {
    match v {
        Value::String(s) => scrub(s, secrets),
        Value::Array(a) => a.iter_mut().for_each(|x| scrub_value(x, secrets)),
        Value::Object(m) => m.values_mut().for_each(|x| scrub_value(x, secrets)),
        _ => {}
    }
}

fn param_evidence(p: &Param) -> Map<String, Value> {
    let redact = p.loc == Loc::Cookie || is_sensitive(&p.name);
    let snippet = if redact {
        "[REDACTED]".to_string()
    } else {
        sanitize(&p.value, 160)
    };
    ev(&[
        ("location", p.loc.as_str().into()),
        ("param", sanitize(&p.name, 64).into()),
        ("snippet", snippet.into()),
    ])
}

/// What the secret before the last rotation planted. It is only checked,
/// never served or minted.
struct Previous {
    keys: Keys,
    decoys: Decoys,
}

/// What bait is minted for. Every visitor gets the same planted keys, decoy
/// records and cursors, as everyone who finds a real leaked file sees the same
/// file. Keys minted per visitor would show which text is bait to anyone who
/// loads the same page from two addresses.
const SHARED: &str = "";

/// Fetches of planted files remembered, at most this many.
const MAX_FETCHES: usize = 4096;

/// A fake file that holds planted values. Each value is minted for one file,
/// so a value that comes back names the file it was taken from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Planted {
    Env,
    GitConfig,
    AwsCredentials,
    /// The fake database dump, at the path this deployment serves it.
    Dump(&'static str),
    Npmrc,
}

impl Planted {
    /// The file served at exactly `path`, if it holds planted values.
    fn at(path: &str, dump: &'static str) -> Option<Planted> {
        match path {
            "/.env" => Some(Planted::Env),
            "/.git/config" => Some(Planted::GitConfig),
            "/.aws/credentials" => Some(Planted::AwsCredentials),
            "/.npmrc" => Some(Planted::Npmrc),
            _ if path == dump => Some(Planted::Dump(dump)),
            _ => None,
        }
    }

    /// The file a honeytoken of this kind was planted in. The decoy
    /// description's key is not here. API tools and crawlers fetch
    /// description paths, so its use acts on the sender alone.
    /// AWS keys go in `.aws/credentials`, or in a host-written `.env`, whose
    /// keys carry their own tag.
    fn holding(kind: &str, tag: crate::tokens::Tag, dump: &'static str) -> Option<Planted> {
        match kind {
            "env_internal_api_key"
            | "env_api_key"
            | "env_database_password"
            | "env_smtp_password"
            | "env_secret" => Some(Planted::Env),
            "git_deploy_password" => Some(Planted::GitConfig),
            "aws_access_key" if tag == respond::ENV_AWS_TAG => Some(Planted::Env),
            "aws_access_key" => Some(Planted::AwsCredentials),
            "dump_api_token" => Some(Planted::Dump(dump)),
            "npmrc_registry_token" => Some(Planted::Npmrc),
            _ => None,
        }
    }

    fn path(self) -> &'static str {
        match self {
            Planted::Env => "/.env",
            Planted::GitConfig => "/.git/config",
            Planted::AwsCredentials => "/.aws/credentials",
            Planted::Dump(path) => path,
            Planted::Npmrc => "/.npmrc",
        }
    }
}

/// A machine that fetched a planted file first hand.
#[derive(Debug, Clone)]
struct Fetch {
    source: String,
    ip: String,
    user_agent: String,
    file: Planted,
    at: u64,
    /// When this instance last handed the record to the host for a shared
    /// store. Restored records count as written.
    written: u64,
}

pub struct Engine {
    cfg: Config,
    keys: Keys,
    decoys: Decoys,
    previous: Option<Previous>,
    /// Who fetched which planted file and when, newest last. A planted value
    /// that comes back is tied to every machine that fetched its file.
    fetches: Vec<Fetch>,
    sessions: Store,
    log: EventLog,
    deployment: String,
    /// The body of the first JSON 401 the app sent itself. Decoy routes
    /// answer with the same body so their errors match the app's format.
    app_401: Option<String>,
    contained: Contained,
    shadow: Shadow,
    allow: Vec<Cidr>,
    resolver: net::Resolver,
    /// The host name decoys use, fixed by `site` or by the first real host
    /// name seen. A file that changed with the Host header would prove it was
    /// generated.
    site: Option<String>,
    /// Host names seen before one is settled, each with the machines that
    /// used it.
    site_candidates: Vec<(String, Vec<String>)>,
    /// Machines seen forwarding requests without being listed as proxies.
    /// Their address is every visitor's, so they are never contained, blocked
    /// or slowed down. Events still name them.
    proxies: Vec<String>,
    /// How long the app's real API answers take, for timing decoy answers.
    latency: mimic::Latency,
    /// The headers on the app's real JSON answers, for decoy answers.
    profile: mimic::HeaderProfile,
    /// Lines add-ons put in the fake `.env`, see `extend`.
    ext_env: Vec<(String, String)>,
    /// Leaks in agent output already reported, see `inspect_output`.
    leaks: Leaks,
}

/// The part of a user agent that identifies a session. Scanners such as
/// sqlmap inject payloads into the User-Agent header, and with the full
/// header in the session key every payload started a new, clean session (the
/// fourth live round produced 4,335 sessions from one machine). sqlmap both
/// appends payloads to its own name and replaces the whole header, so no
/// prefix of the header is stable. A user agent that holds characters no
/// real one uses, or that matches a payload rule, is attacker data, and all
/// such user agents from one address share a single session and its score.
fn session_user_agent(ua: &str) -> &str {
    const PAYLOAD: &[char] = &['\'', '"', '<', '>', '=', '$', '`', '{', '}', '|', '\\'];
    // SQL fragments that are too common in search text to be payload rules,
    // but never appear in a real user agent.
    const SQL: &[&str] = &[
        "))", "--", ";select", "; select", "order by", "union ", "select ", "sleep(",
    ];
    const INJECTED: &str = "\u{0}injected-user-agent";
    if ua.contains(PAYLOAD) || ua.trim_end().ends_with('#') {
        return INJECTED;
    }
    let lower = ua.to_ascii_lowercase();
    if SQL.iter().any(|m| lower.contains(m)) {
        return INJECTED;
    }
    let p = Param {
        loc: Loc::Header,
        name: "user-agent".into(),
        value: ua.to_string(),
    };
    if rules::payload_rules(&p).is_empty() {
        ua
    } else {
        INJECTED
    }
}

/// Accept an app's 401 body as a template only if it is a small, flat JSON
/// object. Anything larger may hold request-specific data.
fn usable_401(content_type: &str, body: &str) -> bool {
    if body.len() > 256 || !content_type.to_ascii_lowercase().contains("json") {
        return false;
    }
    match serde_json::from_str::<Value>(body) {
        Ok(Value::Object(m)) => {
            !m.is_empty() && m.values().all(|v| !v.is_object() && !v.is_array())
        }
        _ => false,
    }
}

impl Engine {
    /// Build an engine. Also returns the `system.started` event.
    pub fn new(
        cfg: Config,
        now_ms: u64,
        instance: &str,
    ) -> Result<(Engine, Vec<String>), ConfigError> {
        cfg.validate()?;
        let keys = Keys::new(&cfg.secret);
        let deployment = hex(&keys.mac("deployment", &[])[..6]);
        let mut decoys = decoys::derive(&keys, &cfg.reserved_paths, &cfg.reserved_names);
        decoys.custom_comment = cfg.bait_comment.clone();
        decoys.env = respond::HostEnv::resolve(&keys, &cfg.bait_env, &cfg.bait_env_key);
        if !cfg.bait_roles.is_empty() {
            decoys.role = decoys::pick_role(&keys, &cfg.bait_roles);
            decoys.plain_role = decoys::pick_plain_role(&keys, &cfg.bait_roles, &decoys.role);
            decoys.mass_value = decoys::state_value(&keys, &decoys.plain_role);
        }
        let previous = cfg.usable_previous_secret().map(|p| {
            let keys = Keys::new(p);
            let mut decoys = decoys::derive(&keys, &cfg.reserved_paths, &cfg.reserved_names);
            // The same roles as the current decoys, so state served before the
            // rotation is recognised when it comes back.
            if !cfg.bait_roles.is_empty() {
                decoys.role = decoys::pick_role(&keys, &cfg.bait_roles);
                decoys.plain_role = decoys::pick_plain_role(&keys, &cfg.bait_roles, &decoys.role);
                decoys.mass_value = decoys::state_value(&keys, &decoys.plain_role);
            }
            Previous { keys, decoys }
        });
        let mut log = EventLog::new(
            deployment.clone(),
            sanitize(instance, 64),
            cfg.mode,
            cfg.max_events_per_minute,
        );
        let mut out = Vec::new();
        log.push(
            &mut out,
            now_ms,
            Draft {
                rule: &rules::SYSTEM_STARTED,
                session: None,
                ctx: None,
                evidence: ev(&[
                    ("version", crate::VERSION.into()),
                    ("previous_secret", previous.is_some().into()),
                    ("decoy_routes", decoys.routes.len().into()),
                    (
                        "html_decoys",
                        (cfg.mode == Mode::Protect && cfg.html_decoys).into(),
                    ),
                    (
                        "json_decoys",
                        (cfg.mode == Mode::Protect && cfg.json_decoys).into(),
                    ),
                    (
                        "form_decoys",
                        (cfg.mode == Mode::Protect && cfg.form_decoys).into(),
                    ),
                    (
                        "bait_files",
                        (cfg.mode == Mode::Protect && cfg.bait_files).into(),
                    ),
                    (
                        "spec_decoy",
                        (cfg.mode == Mode::Protect && cfg.spec_decoy).into(),
                    ),
                    (
                        "containment",
                        if !cfg.containment.enabled {
                            "off".into()
                        } else if cfg.mode == Mode::Protect {
                            json!(cfg.containment.action)
                        } else {
                            "dry_run".into()
                        },
                    ),
                ]),
            },
        );
        let sessions = Store::new(cfg.max_sessions, cfg.session_ttl_secs);
        let contained = Contained::new(cfg.containment.max_entries);
        let shadow_budget = if cfg.containment.enabled
            && cfg.mode == Mode::Protect
            && cfg.containment.action == ContainAction::Shadow
        {
            cfg.containment.shadow_cache_bytes
        } else {
            0
        };
        let allow = cfg
            .containment
            .allow
            .iter()
            .filter_map(|r| Cidr::parse(r))
            .collect();
        let cidrs =
            |v: &[String]| -> Vec<Cidr> { v.iter().filter_map(|r| Cidr::parse(r)).collect() };
        let cloudflare: Vec<Cidr> = if !cfg.client_ip.cloudflare {
            Vec::new()
        } else if cfg.client_ip.cloudflare_ranges.is_empty() {
            net::CLOUDFLARE_RANGES
                .iter()
                .filter_map(|r| Cidr::parse(r))
                .collect()
        } else {
            cidrs(&cfg.client_ip.cloudflare_ranges)
        };
        let resolver = net::Resolver::new(&cidrs(&cfg.client_ip.trusted_proxies), &cloudflare);
        Ok((
            Engine {
                cfg,
                keys,
                decoys,
                previous,
                fetches: Vec::new(),
                sessions,
                log,
                deployment,
                app_401: None,
                contained,
                shadow: Shadow::new(shadow_budget),
                allow,
                resolver,
                site: None,
                site_candidates: Vec::new(),
                proxies: Vec::new(),
                latency: mimic::Latency::default(),
                profile: mimic::HeaderProfile::default(),
                ext_env: Vec::new(),
                leaks: Leaks::default(),
            },
            out,
        ))
    }

    pub fn mode(&self) -> Mode {
        self.cfg.mode
    }

    pub fn deployment(&self) -> &str {
        &self.deployment
    }

    /// Fill `req.ip` from `req.peer` and the forwarding headers when the host
    /// passed a peer address. The API layer calls this for every request
    /// before `inspect`, `response` and `verify_sealed`.
    pub fn resolve_client_ip(&self, req: &mut Request) {
        if req.peer.trim().is_empty() {
            return;
        }
        req.ip = if self.resolver.is_active() {
            self.resolver.resolve(
                &req.peer,
                req.header("x-forwarded-for"),
                req.header("cf-connecting-ip"),
            )
        } else {
            req.peer.trim().to_string()
        };
    }

    pub fn session_id(&self, ip: &str, ua: &str) -> String {
        let ua = session_user_agent(ua);
        let machine = net::machine(ip);
        hex(&self
            .keys
            .mac("session", &[machine.as_bytes(), ua.as_bytes()])[..8])
    }

    /// Keyed hash of the client's machine, shared by every session from it.
    /// A machine is an IPv4 address or an IPv6 /64. Honeytokens, bait files,
    /// fake records and containment are keyed on it.
    pub fn source_id(&self, ip: &str) -> String {
        let machine = net::machine(ip);
        hex(&self.keys.mac("source", &[machine.as_bytes()])[..8])
    }

    /// Remember the proxy this request came through when the configuration
    /// does not list it, and return its machine.
    fn note_proxy(&mut self, req: &Request) -> Option<String> {
        if self.cfg.client_ip.direct {
            return None;
        }
        let machine = req.unlisted_proxy()?;
        if !self.proxies.contains(&machine) {
            if self.proxies.len() >= 64 {
                self.proxies.remove(0);
            }
            self.proxies.push(machine.clone());
        }
        Some(machine)
    }

    /// The address belongs to a proxy seen forwarding requests unlisted.
    fn is_proxy(&self, ip: &str) -> bool {
        !ip.trim().is_empty() && self.proxies.contains(&net::machine(ip))
    }

    /// Contain the machine behind `source`, unless its address is allowlisted
    /// or belongs to an unlisted proxy.
    /// Emits `containment.started` the first time. Returns the entry for
    /// enforcers when the containment is new and enforced.
    /// `sid` is the session whose request triggered it. With `linked` the
    /// contained machine is a different one, which fetched the file a planted
    /// value in the request came from.
    #[allow(clippy::too_many_arguments)]
    fn start_containment(
        &mut self,
        source: &str,
        ip: &str,
        reason: &'static str,
        sid: &str,
        linked: bool,
        now: u64,
        ctx: &EventCtx,
        out: &mut Vec<String>,
    ) -> Option<Entry> {
        let c = &self.cfg.containment;
        if !c.enabled || (!ip.is_empty() && net::allowed(&self.allow, ip)) || self.is_proxy(ip) {
            return None;
        }
        let target = if ip.is_empty() {
            String::new()
        } else {
            net::machine(ip)
        };
        let public = net::parse_ip(ip).is_some_and(|a| net::is_public(&a));
        let enforced = self.cfg.mode == Mode::Protect;
        let (action, ttl) = (c.action, c.ttl_secs);
        let entry = self
            .contained
            .contain(source, &target, public, reason, now, ttl * 1000)?;
        let evidence = ev(&[
            ("reason", reason.into()),
            ("action", json!(action)),
            ("ttl_secs", ttl.into()),
            ("enforced", enforced.into()),
            ("contained_source", source.into()),
            ("linked", linked.into()),
        ]);
        let (score, state) = self.sessions.peek(sid);
        let session = SessionInfo {
            id: sid.to_string(),
            source: self.sessions.source_of(sid).unwrap_or(source).to_string(),
            score,
            state,
        };
        self.log.push(
            out,
            now,
            Draft {
                rule: &rules::CONTAINMENT_STARTED,
                session: Some(session),
                ctx: Some(ctx.clone()),
                evidence,
            },
        );
        enforced.then_some(entry)
    }

    /// The decoy API description is on and `norm_path` is where it is served.
    fn is_spec_path(&self, norm_path: &str) -> bool {
        self.cfg.spec_decoy
            && !self.decoys.spec_path.is_empty()
            && !self.decoys.routes.is_empty()
            && norm_path == self.decoys.spec_path
    }

    /// The decoy API description is on and `norm_path` is one of the other
    /// common description paths, which redirect to it.
    fn is_spec_alias(&self, norm_path: &str) -> bool {
        self.cfg.spec_decoy
            && !self.decoys.spec_path.is_empty()
            && !self.decoys.routes.is_empty()
            && self.decoys.spec_aliases.iter().any(|a| a == norm_path)
    }

    /// The app's own router would send this request to `route`, a path
    /// Lurensic answers. Detection matches the normalised path, so encoded or
    /// doubled variants still trip the wire, but only a path the framework
    /// would route is answered. Everything else gets the app's own 404.
    fn routed(&self, req: &Request, route: &str) -> bool {
        let raw = normalize::absolute_prefix(&req.path)
            .map_or(req.path.as_str(), |p| &req.path[p.len()..]);
        match self.cfg.router {
            crate::config::Router::Strict => raw == route,
            crate::config::Router::Lenient => {
                let raw = raw
                    .strip_suffix('/')
                    .filter(|r| !r.is_empty())
                    .unwrap_or(raw);
                raw.eq_ignore_ascii_case(route)
            }
        }
    }

    fn ignored(&self, norm_path: &str) -> bool {
        self.cfg.ignore_paths.iter().any(|p| {
            let p = normalize::norm_path(p);
            norm_path == p || (p != "/" && norm_path.starts_with(&format!("{p}/")))
        })
    }

    /// Whether this machine's requests are contained right now. A proxy's
    /// containment, from an older version or another instance, would block
    /// every visitor, so it is not enforced.
    fn contained_now(&mut self, req: &Request, source: &str, now: u64) -> bool {
        self.cfg.containment.enabled
            && self.contained.is_contained(source, now)
            && !net::allowed(&self.allow, &req.ip)
            && !self.is_proxy(&req.ip)
    }

    /// An address as events show it, under `ip_logging`.
    fn log_ip(&self, ip: &str) -> Option<String> {
        match self.cfg.ip_logging {
            IpLogging::Raw => Some(sanitize(ip, 64)),
            IpLogging::Hashed => Some(format!(
                "h:{}",
                hex(&self.keys.mac("ip", &[ip.as_bytes()])[..8])
            )),
            IpLogging::Omit => None,
        }
    }

    /// The machines other than `sender` that fetched `file` within the
    /// session window, newest last.
    fn fetchers(&self, file: Planted, sender: &str, now: u64) -> Vec<Fetch> {
        let window = self.cfg.session_ttl_secs * 1000;
        self.fetches
            .iter()
            .filter(|f| f.file == file && f.source != sender && now.saturating_sub(f.at) <= window)
            .cloned()
            .collect()
    }

    /// The fetchers as events list them.
    fn fetched_by(&self, fetches: &[Fetch]) -> Value {
        Value::Array(
            fetches
                .iter()
                .rev()
                .take(20)
                .map(|f| {
                    let mut m = Map::new();
                    m.insert("source".into(), f.source.clone().into());
                    if let Some(ip) = self.log_ip(&f.ip) {
                        m.insert("ip".into(), ip.into());
                    }
                    m.insert("at".into(), f.at.into());
                    Value::Object(m)
                })
                .collect(),
        )
    }

    /// Every honeytoken and agent canary in the request, with where it was
    /// found. A token is reported once per request, at the first place it
    /// appears. The flag marks tokens the previous secret minted.
    fn tokens_in(
        &self,
        req: &Request,
        params: &[Param],
    ) -> Vec<(tokens::Found, &'static str, bool)> {
        self.tokens_with_sources(req, params).0
    }

    /// The tokens in the request, and for each canary sent in another form
    /// (see `forms`), the text it was read from with the canary's masked
    /// form, so the log can mask that text too. A source is kept for every
    /// place a canary is read from, as the log holds the path raw and the
    /// query decoded once.
    fn tokens_with_sources(
        &self,
        req: &Request,
        params: &[Param],
    ) -> (Vec<TokenHit>, Vec<(String, String)>) {
        let mut found: Vec<(tokens::Found, &'static str, bool)> = Vec::new();
        let mut sources: Vec<(String, String)> = Vec::new();
        let old = self.previous.as_ref().map(|p| &p.keys);
        let mut check = |text: &str, source: Option<&str>, location: &'static str| {
            for (keys, previous) in
                std::iter::once((&self.keys, false)).chain(old.map(|k| (k, true)))
            {
                let mut here = Vec::new();
                tokens::scan(keys, text, &mut here);
                for f in here {
                    if let (Some(s), Some(_)) = (source, &f.agent) {
                        let s = forms::head(s, forms::MAX_SPAN).to_string();
                        if sources.len() < MAX_SOURCES && !sources.iter().any(|(t, _)| *t == s) {
                            sources.push((s, f.masked.clone()));
                        }
                    }
                    if !found.iter().any(|(g, _, _)| *g == f) {
                        found.push((f, location, previous));
                    }
                }
            }
        };
        let mut scan = |text: &str, source: Option<&str>, location: &'static str| {
            check(text, source, location);
            let mut read = |source: &str, reading: &str| check(reading, Some(source), location);
            if location == "path" {
                forms::each_in_path(text, &mut read);
            } else {
                forms::each(text, &mut read);
            }
        };
        // The raw query and path first. Padding past the parameter caps hides
        // nothing there, and the log holds the path raw, so its sources are
        // kept before a body full of copies could use up `MAX_SOURCES`. A
        // token in either is reported at the same location as its parameter.
        scan(&req.query, None, "query");
        scan(&req.path, None, "path");
        for p in params {
            scan(&p.value, None, p.loc.as_str());
        }
        for h in ["authorization", "proxy-authorization"] {
            if let Some(v) = req.header(h) {
                scan(v, None, "header");
                // `curl -u KEY:` sends a key as Basic auth, in base64.
                if let Some((creds, source)) = forms::basic(v) {
                    scan(&creds, Some(source), "header");
                }
            }
        }
        // The body's values are already read in every form as parameters, so
        // the raw body is only scanned as it is.
        check(&req.body, None, "body");
        (found, sources)
    }

    /// A cookie or token signed with the session secret planted in the fake
    /// `.env`, by the current secret or the previous one (the flag).
    fn forged_in(&self, req: &Request, params: &[Param]) -> Option<(crate::forged::Forged, bool)> {
        let may_carry = req.header("cookie").is_some()
            || req.headers.iter().any(|(_, v)| v.contains("eyJ"))
            || params.iter().any(|p| p.value.starts_with("eyJ"));
        if !may_carry {
            return None;
        }
        let signed_values: Vec<_> = params
            .iter()
            .filter(|p| matches!(p.loc, Loc::Query | Loc::Body) && p.value.starts_with("eyJ"))
            .map(|p| (p.loc.as_str(), p.value.as_str()))
            .collect();
        let old = self.previous.as_ref().map(|p| (&p.keys, true));
        std::iter::once((&self.keys, false))
            .chain(old)
            .find_map(|(keys, previous)| {
                let secret = respond::decoy_session_secret(keys);
                crate::forged::scan(
                    secret.as_bytes(),
                    &req.headers,
                    signed_values.iter().copied(),
                )
                .map(|f| (f, previous))
            })
    }

    /// The planted files whose values this request carries, found the same
    /// way `inspect` finds them. A host with a shared store loads who fetched
    /// these files from it before `inspect`, so a fetch another instance saw
    /// is linked too. Empty for nearly every request.
    pub fn planted_files(&self, req: &Request) -> Vec<&'static str> {
        if self.ignored(&normalize::norm_path(&req.path)) {
            return Vec::new();
        }
        let params = normalize::extract(req);
        let mut files: Vec<&'static str> = Vec::new();
        let tokens = self.tokens_in(req, &params);
        let planted = tokens
            .iter()
            .filter(|(f, _, _)| f.agent.is_none())
            .filter_map(|(f, _, _)| Planted::holding(f.kind, f.tag, self.decoys.dump_path))
            .chain(self.forged_in(req, &params).map(|_| Planted::Env));
        for file in planted {
            if !files.contains(&file.path()) {
                files.push(file.path());
            }
        }
        files
    }

    /// Load fetches of planted files that other instances recorded, so a
    /// value used here is linked to them. Each record is checked, because a
    /// store is outside the engine. Returns how many were kept.
    pub fn restore_fetches(&mut self, records: &[FetchRecord], now: u64) -> usize {
        let window = self.cfg.session_ttl_secs * 1000;
        let mut kept = 0;
        for r in records {
            let Some(file) = Planted::at(&r.file, self.dump_path()) else {
                continue;
            };
            let fresh = r.at <= now + 60_000 && now.saturating_sub(r.at) <= window;
            // The source must be the one this deployment's secret gives the
            // address, which also leaves out records another deployment
            // sharing the store wrote.
            if !fresh || net::parse_ip(&r.ip).is_none() || self.source_id(&r.ip) != r.source {
                continue;
            }
            if self
                .fetches
                .iter()
                .any(|f| f.source == r.source && f.file == file && f.at >= r.at)
            {
                continue;
            }
            self.fetches
                .retain(|f| !(f.source == r.source && f.file == file));
            if self.fetches.len() >= MAX_FETCHES {
                self.fetches.remove(0);
            }
            // Newest last, as `fetchers` expects.
            let at = r.at.min(now);
            let pos = self.fetches.partition_point(|f| f.at <= at);
            self.fetches.insert(
                pos,
                Fetch {
                    source: r.source.clone(),
                    ip: r.ip.clone(),
                    user_agent: String::new(),
                    file,
                    at,
                    written: at,
                },
            );
            kept += 1;
        }
        kept
    }

    fn ctx(&self, req: &Request) -> EventCtx {
        let ip = self.log_ip(&req.ip);
        let subject = req.subject.trim();
        EventCtx {
            subject: (!subject.is_empty()).then(|| sanitize(subject, 128)),
            source: Source {
                ip,
                user_agent: sanitize(req.user_agent(), 256),
            },
            request: ReqSummary {
                method: sanitize(&req.method.to_ascii_uppercase(), 16),
                host: sanitize(&req.host, 255),
                path: sanitize(&req.path, 512),
                query: normalize::redacted_query(&req.query),
                site: req.fetch_site(),
                navigate: req
                    .header("sec-fetch-mode")
                    .is_some_and(|v| v.trim().eq_ignore_ascii_case("navigate")),
                lured: false,
            },
        }
    }

    /// The host name decoys use for this request.
    fn site_host<'a>(&'a self, req: &'a Request) -> &'a str {
        if !self.cfg.site.trim().is_empty() {
            return self.cfg.site.trim();
        }
        if let Some(site) = self.site.as_deref() {
            return site;
        }
        // Until a name is settled, the name most machines used so far, and
        // of those the first one seen, so one machine sending other names
        // later changes nothing.
        let mut best: Option<&(String, Vec<String>)> = None;
        for c in &self.site_candidates {
            if best.map_or(true, |b| c.1.len() > b.1.len()) {
                best = Some(c);
            }
        }
        best.map_or(&req.host, |(name, _)| name.as_str())
    }

    /// Settle on the host name that three different machines used, so decoys
    /// stay the same whatever Host header later requests send, and one
    /// attacker cannot choose the name by sending the first request after a
    /// start. Addresses and single-label names such as `localhost` are not
    /// kept, and neither are names from ignored paths, which health checks
    /// call with internal names.
    fn learn_site(&mut self, req: &Request, source: &str) {
        const SOURCES: usize = 3;
        const CANDIDATES: usize = 8;
        if self.site.is_some() || !self.cfg.site.trim().is_empty() {
            return;
        }
        let d = respond::domain(&req.host);
        if d == "corp.internal" || net::parse_ip(&d).is_some() {
            return;
        }
        let i = match self.site_candidates.iter().position(|(n, _)| *n == d) {
            Some(i) => i,
            None if self.site_candidates.len() < CANDIDATES => {
                self.site_candidates.push((d, Vec::new()));
                self.site_candidates.len() - 1
            }
            None => return,
        };
        let sources = &mut self.site_candidates[i].1;
        if !sources.iter().any(|s| s == source) {
            sources.push(source.to_string());
        }
        if sources.len() >= SOURCES {
            self.site = Some(self.site_candidates[i].0.clone());
            self.site_candidates.clear();
        }
    }

    /// Inspect an incoming request.
    pub fn inspect(&mut self, req: &Request) -> Inspection {
        let now = req.now_ms;
        let sid = self.session_id(&req.ip, req.user_agent());
        let path = normalize::norm_path(&req.path);
        let ignored = self.ignored(&path);
        if !ignored {
            let source = self.source_id(&req.ip);
            self.learn_site(req, &source);
        }

        // Ignored paths, such as a health check, reach the app untouched. A
        // contained machine keeps that only for a plain GET or HEAD with no
        // query and no body, as uptime monitors send. Anything carrying input
        // is answered like the rest of its requests, so an ignored route never
        // becomes the one way left to reach the app.
        let source = self.source_id(&req.ip);
        if ignored && (req.plain() || !self.contained_now(req, &source, now)) {
            let (score, state) = self.sessions.peek(&sid);
            // The shadow keeps what other visitors get here, query included,
            // so a contained machine asking for a versioned asset or adding a
            // query gets the app's answer from the copy.
            let capture = req.anonymous_get()
                && req.body.is_empty()
                && req.body_error.is_empty()
                && self.cfg.containment.enabled
                && self.cfg.containment.action == ContainAction::Shadow
                && !self.contained_now(req, &source, now)
                && self.shadow.wants(&Shadow::key(&path, &req.query), now);
            return Inspection {
                session: sid,
                source,
                score,
                state,
                action: Action::Pass,
                delay_ms: 0,
                decorate_html: false,
                decorate_json: false,
                rules: Vec::new(),
                contained: false,
                capture,
                profile: false,
                contain: Vec::new(),
                events: Vec::new(),
                fetched: None,
                unlisted_proxy: None,
            };
        }

        let source = self.source_id(&req.ip);
        let proxy = self.note_proxy(req);
        let mut hits = Hits::default();

        if let Some((header, value)) = rules::forged_forwarding(&req.headers) {
            hits.add(
                &rules::FORGED_FORWARDING,
                ev(&[
                    ("header", header.into()),
                    ("snippet", sanitize(&value, 160).into()),
                ]),
            );
        }
        if !req.body_error.is_empty() {
            hits.add(
                &rules::MALFORMED_BODY,
                ev(&[("error", sanitize(&req.body_error, 64).into())]),
            );
        }
        // Browsers send absolute URLs only to proxies, never to a website.
        if let Some(prefix) = normalize::absolute_prefix(&req.path) {
            hits.add(
                &rules::ABSOLUTE_TARGET,
                ev(&[("snippet", sanitize(prefix, 160).into())]),
            );
        }
        if let Some(pattern) = rules::bait_path(&path) {
            hits.add(&rules::BAIT_PATH, ev(&[("pattern", pattern.into())]));
        }
        let decoy_route = self.decoys.is_route(&path);
        if decoy_route {
            hits.add(&rules::DECOY_ROUTE, Map::new());
        } else if self
            .previous
            .as_ref()
            .is_some_and(|p| p.decoys.is_route(&path))
        {
            // A route the previous secret advertised. It is not answered any
            // more, so the app gives its own 404, but only someone who read
            // the old bait knows it.
            hits.add(&rules::DECOY_ROUTE, ev(&[("previous_secret", true.into())]));
        }
        if self.is_spec_path(&path) || self.is_spec_alias(&path) {
            hits.add(&rules::DECOY_SPEC, Map::new());
        }
        // The decoy role header, on any route. An app's own pages never send
        // it, so it comes from someone who read the decoy route's 403, the
        // decoy description or a role table the host placed, or who guessed.
        let current = std::iter::once((&self.decoys, false));
        let old = self.previous.as_ref().map(|o| (&o.decoys, true));
        if let Some((name, value, previous)) = current.chain(old).find_map(|(d, previous)| {
            req.headers
                .iter()
                .find(|(k, _)| d.is_role_header(k))
                .map(|(k, v)| (k, v, previous))
        }) {
            let mut evidence = ev(&[
                ("header", sanitize(name, 64).into()),
                ("snippet", sanitize(value, 64).into()),
            ]);
            if previous {
                evidence.insert("previous_secret".into(), true.into());
            }
            hits.add(&rules::DECOY_HEADER, evidence);
        }

        let params = normalize::extract(req);
        for p in &params {
            for rule in rules::payload_rules(p) {
                hits.add(rule, param_evidence(p));
            }
            if matches!(p.loc, Loc::Query | Loc::Body) {
                let current = std::iter::once((&self.decoys, false));
                let old = self.previous.as_ref().map(|o| (&o.decoys, true));
                let matched: Vec<(&Decoys, bool, &str)> = current
                    .chain(old)
                    .filter_map(|(d, previous)| d.match_name(&p.name).map(|n| (d, previous, n)))
                    .collect();
                // Clients that PUT whole objects send the decoy field back
                // unchanged, and a client that kept an object from before a
                // rotation sends the old one. Either is an echo.
                let echoed = matched
                    .iter()
                    .any(|(d, _, n)| *n == d.mass_field && p.value == d.mass_value);
                if let Some((decoys, previous, name)) = matched.first().copied() {
                    // The state field trips only on an edited copy of the state.
                    let tampered = name != decoys.mass_field
                        || decoys::is_edited_state(&p.value, &decoys.mass_value);
                    if !echoed && tampered {
                        let mut evidence = ev(&[
                            ("location", p.loc.as_str().into()),
                            ("param", sanitize(&p.name, 64).into()),
                            ("snippet", sanitize(&p.value, 64).into()),
                        ]);
                        if previous {
                            evidence.insert("previous_secret".into(), true.into());
                        }
                        hits.add(&rules::DECOY_PARAM, evidence);
                    }
                }
            }
        }

        let (found, sources) = self.tokens_with_sources(req, &params);
        // The machines tied to this request by a planted value it carries,
        // each with the rule that ties it.
        let mut linked: Vec<(Fetch, &'static RuleDef)> = Vec::new();
        let mut link = |fetches: Vec<Fetch>, rule: &'static RuleDef| {
            for f in fetches {
                if !linked.iter().any(|(g, _)| g.source == f.source) {
                    linked.push((f, rule));
                }
            }
        };
        for (f, location, previous) in &found {
            // An agent canary was never issued to a session, so it is reported
            // with the agent it was minted for and never linked to a machine.
            if let Some(agent) = &f.agent {
                // Keyed on the agent, so a sender who uses the canaries of
                // several agents raises one event for each of them.
                let mut evidence = ev(&[
                    ("agent", sanitize(agent, 128).into()),
                    ("token", f.masked.clone().into()),
                    ("location", (*location).into()),
                ]);
                if *previous {
                    evidence.insert("previous_secret".into(), true.into());
                }
                hits.add_keyed(&rules::CANARY_USED, agent, evidence);
                continue;
            }
            let mut evidence = ev(&[
                ("token_type", f.kind.into()),
                ("token", f.masked.clone().into()),
                ("location", (*location).into()),
            ]);
            if *previous {
                evidence.insert("previous_secret".into(), true.into());
            }
            // Every visitor who fetches a planted file gets the same file, so
            // a used key names its file, and every machine that fetched that
            // file first hand is tied to it. No real visitor fetches `.env`,
            // `.git/config` or `.aws/credentials` from a website.
            if let Some(file) = Planted::holding(f.kind, f.tag, self.decoys.dump_path) {
                let fetches = self.fetchers(file, &source, now);
                evidence.insert("planted_in".into(), file.path().into());
                evidence.insert("fetched_by".into(), self.fetched_by(&fetches));
                link(fetches, &rules::HONEYTOKEN_USED);
            }
            hits.add(&rules::HONEYTOKEN_USED, evidence);
        }
        // Uses of an add-on's bait. One without proof, such as a public
        // address, is reported like a crafted link: it never contains and
        // names no machine.
        let mut unproven: Vec<String> = Vec::new();
        let mut concealed: Vec<(String, String)> = Vec::new();
        for x in req.ext.iter().take(8) {
            for v in x.conceal.iter().take(4) {
                if (16..=1024).contains(&v.len()) && v.is_ascii() {
                    concealed.push((v.clone(), format!("{}...{}", &v[..4], &v[v.len() - 4..])));
                }
            }
            let Some(rule) = rules::reportable(&x.rule) else {
                continue;
            };
            let mut evidence = ext_evidence(&x.evidence, &x.extension);
            let key = format!(
                "ext/{}/{}",
                sanitize(&x.extension, 64),
                sanitize(&x.key, 128)
            );
            if let Some(file) = x
                .planted_in
                .as_deref()
                .and_then(|p| Planted::at(p, self.dump_path()))
            {
                evidence.insert("planted_in".into(), file.path().into());
                if x.contain {
                    let fetches = self.fetchers(file, &source, now);
                    evidence.insert("fetched_by".into(), self.fetched_by(&fetches));
                    link(fetches, rule);
                }
            }
            if !x.contain {
                unproven.push(key.clone());
            }
            hits.add_keyed(rule, &key, evidence);
        }
        // A decoy route opens only for its own key, sent the way APIs take keys,
        // in Authorization (with or without Bearer) or X-API-Key. Honeytokens
        // anywhere else are still detected above.
        let authorised = ["authorization", "x-api-key"].iter().any(|h| {
            req.header(h)
                .is_some_and(|v| tokens::api_key(&self.keys, rules::strip_bearer(v)))
        });

        // A forged token with no signature. Checked in the authorization
        // headers and in every cookie, query and body value.
        let unsigned = ["authorization", "proxy-authorization"]
            .iter()
            .filter_map(|h| req.header(h).map(|v| ("header", v)))
            .chain(params.iter().map(|p| (p.loc.as_str(), p.value.as_str())))
            .find_map(|(loc, v)| rules::unsigned_jwt(v).map(|alg| (loc, alg)));
        if let Some((loc, alg)) = unsigned {
            hits.add(
                &rules::TAMPER_UNSIGNED_JWT,
                ev(&[("location", loc.into()), ("alg", alg.into())]),
            );
        }

        // A cookie or token signed with the fake .env's SESSION_SECRET.
        {
            if let Some((f, previous)) = self.forged_in(req, &params) {
                let mut evidence = ev(&[
                    ("format", f.format.into()),
                    ("location", f.location.into()),
                    ("name", f.name.into()),
                    ("alg", f.alg.into()),
                ]);
                if previous {
                    evidence.insert("previous_secret".into(), true.into());
                }
                // The secret is planted in the fake `.env` only.
                let fetches = self.fetchers(Planted::Env, &source, now);
                evidence.insert("planted_in".into(), Planted::Env.path().into());
                evidence.insert("fetched_by".into(), self.fetched_by(&fetches));
                link(fetches, &rules::TAMPER_DECOY_SECRET);
                hits.add(&rules::TAMPER_DECOY_SECRET, evidence);
            }
        }

        for (rule, matched) in rules::classify_ua(req.user_agent()) {
            hits.add(rule, ev(&[("matched", matched.into())]));
        }

        let mut ctx = self.ctx(req);
        // A full agent canary is never written to the log. Every copy in this
        // request's events, such as in the path, query or another rule's
        // evidence, is replaced by its masked form. So is the text a canary
        // sent in another form was read from, as the log writes it and as
        // the query is logged, decoded once.
        let mut canaries: Vec<(String, String)> = found
            .iter()
            .filter_map(|(f, _, previous)| {
                let agent = f.agent.as_ref()?;
                let keys = match (&self.previous, previous) {
                    (Some(p), true) => &p.keys,
                    _ => &self.keys,
                };
                Some((tokens::mint_canary(keys, agent)?, f.masked.clone()))
            })
            .collect();
        for (source, masked) in &sources {
            for text in [source.clone(), normalize::pct_decode(source, true)] {
                let logged = sanitize(&text, forms::MAX_SPAN);
                if !canaries.iter().any(|(s, _)| *s == logged) {
                    canaries.push((logged, masked.clone()));
                }
            }
        }
        canaries.extend(concealed);
        if !canaries.is_empty() {
            scrub(&mut ctx.request.path, &canaries);
            scrub(&mut ctx.request.query, &canaries);
            scrub(&mut ctx.source.user_agent, &canaries);
            if let Some(subject) = ctx.subject.as_mut() {
                scrub(subject, &canaries);
            }
            for h in hits.0.iter_mut() {
                for v in h.evidence.values_mut() {
                    scrub_value(v, &canaries);
                }
            }
        }
        mark_lured(req, &mut hits.0);
        // A page's own script that copies a value from its URL into its own
        // API call, such as a search page that calls /api/search with the
        // query it was opened with. A crafted link makes a real visitor's page
        // send a planted value that way, so the use is reported but never
        // scores, flags or contains. Only on routes the app answers itself: a
        // page never calls a decoy, a bait path or an add-on's service, so
        // those keep containing whatever headers come with them.
        let lurensic_answers = req.ext_reply.is_some()
            || hits
                .0
                .iter()
                .any(|h| matches!(h.rule.id, "decoy.route" | "bait.path"));
        if req.own_script() && !lurensic_answers {
            for h in hits.0.iter_mut() {
                if matches!(h.rule.id, "honeytoken.used" | "canary.used") {
                    h.lured = true;
                    h.unproven = true;
                }
            }
        }
        // `lurensic doctor` signs its probes. Its own two rules, a bait path
        // and the decoy description, are still logged, marked as the doctor's,
        // but never score, so running it any number of times never flags or
        // contains its machine. Every other rule on the request scores as
        // usual, and a tripwire still contains.
        if self.doctor_probe(req) {
            for h in hits.0.iter_mut() {
                if matches!(h.rule.id, "bait.path" | "decoy.spec") {
                    h.unproven = true;
                    h.doctor = true;
                    h.evidence.insert("doctor".into(), Value::Bool(true));
                }
            }
        }
        for h in hits.0.iter_mut() {
            if h.key.as_ref().is_some_and(|k| unproven.contains(k)) {
                h.lured = true;
                h.unproven = true;
            }
        }
        let mut events = Vec::new();
        let rules: Vec<&'static str> = hits.0.iter().map(|h| h.rule.id).collect();
        // The doctor's own hits never keep a contained machine contained.
        let renewing = hits.0.iter().find(|h| !h.doctor).map(|h| h.rule.id);
        let containing = hits
            .0
            .iter()
            .find(|h| !h.lured && contains_on(req, h))
            .map(|h| h.rule.id);
        let (score, state) = self.apply(&sid, &source, now, hits.0, &ctx, &mut events);
        self.sessions.note_ip(&sid, &req.ip);
        // Events about a linked machine name that machine in `source`, so a
        // handler that acts on `source.ip` acts on it. They carry no subject,
        // because the account in this request is the sender's.
        let linked: Vec<(Fetch, &'static RuleDef, EventCtx)> = linked
            .into_iter()
            .map(|(fetch, rule)| {
                let c = EventCtx {
                    subject: None,
                    source: Source {
                        ip: self.log_ip(&fetch.ip),
                        user_agent: fetch.user_agent.clone(),
                    },
                    request: ctx.request.clone(),
                };
                (fetch, rule, c)
            })
            .collect();
        for (fetch, rule, c) in &linked {
            self.flag_linked(fetch, rule, &sid, now, c, &mut events);
        }

        // Containment. A tripwire contains the machine that tripped it, and a
        // planted key used from elsewhere also contains every machine that
        // fetched its file. Checked after the hits, so the tripping request
        // itself is already contained.
        let mut contain = Vec::new();
        if self.cfg.containment.enabled {
            let reason = containing.or_else(|| {
                (self.cfg.containment.trigger == Trigger::Flagged
                    && state == State::Flagged
                    && !req.browser_driven())
                .then_some(rules::SESSION_FLAGGED.id)
            });
            if let Some(reason) = reason {
                contain.extend(self.start_containment(
                    &source,
                    &req.ip,
                    reason,
                    &sid,
                    false,
                    now,
                    &ctx,
                    &mut events,
                ));
            }
            // A used honeytoken is a tripwire for every machine that fetched
            // its file. A cookie signed with the planted session secret
            // flags them, and contains them when flagged sessions are.
            let flagged = self.cfg.containment.trigger == Trigger::Flagged;
            for (fetch, rule, c) in &linked {
                if rules::CONTAINMENT_TRIPWIRES.contains(&rule.id) || flagged {
                    contain.extend(self.start_containment(
                        &fetch.source,
                        &fetch.ip,
                        rule.id,
                        &sid,
                        true,
                        now,
                        c,
                        &mut events,
                    ));
                }
            }
        }
        let contained = self.contained_now(req, &source, now);
        // A contained machine that keeps attacking stays contained. Its window
        // starts again with every detection it raises, except the doctor's.
        if contained {
            if let Some(rule) = renewing {
                let ttl = self.cfg.containment.ttl_secs * 1000;
                self.contained.contain(&source, "", false, rule, now, ttl);
            }
        }

        let mut inspection = Inspection {
            session: sid,
            source: source.clone(),
            score,
            state,
            action: Action::Pass,
            delay_ms: 0,
            decorate_html: false,
            decorate_json: false,
            rules,
            contained,
            capture: false,
            profile: false,
            contain,
            events,
            fetched: None,
            unlisted_proxy: proxy,
        };
        if self.cfg.mode == Mode::Protect {
            if let Some(file) = self.protect(
                req,
                &path,
                &source,
                decoy_route,
                authorised,
                &mut inspection,
            ) {
                // A fetch through an unlisted proxy names every visitor, so
                // nothing is recorded to link a planted value to.
                if inspection.unlisted_proxy.is_none() {
                    inspection.fetched = self.note_fetch(&source, req, file, now);
                }
            }
        }
        inspection
    }

    /// Remember that a machine fetched a planted file, for linking when a
    /// value planted in it comes back. Returns the record for a shared store
    /// when it is new, or when the stored one is past a quarter of its life,
    /// so a scanner that fetches the file all day writes about four times in
    /// a session's lifetime.
    fn note_fetch(
        &mut self,
        source: &str,
        req: &Request,
        file: Planted,
        now: u64,
    ) -> Option<FetchRecord> {
        let ip = req.ip.as_str();
        let refresh = self.cfg.session_ttl_secs * 1000 / 4;
        let write = !self.fetches.iter().any(|f| {
            f.source == source && f.file == file && now.saturating_sub(f.written) < refresh
        });
        let written = if write {
            now
        } else {
            self.fetches
                .iter()
                .find(|f| f.source == source && f.file == file)
                .map_or(now, |f| f.written)
        };
        let record = write.then(|| FetchRecord {
            file: file.path().into(),
            source: source.into(),
            ip: ip.into(),
            at: now,
        });
        self.fetches
            .retain(|f| !(f.source == source && f.file == file));
        if self.fetches.len() >= MAX_FETCHES {
            self.fetches.remove(0);
        }
        self.fetches.push(Fetch {
            source: source.to_string(),
            ip: ip.to_string(),
            user_agent: sanitize(req.user_agent(), 256),
            file,
            at: now,
            written,
        });
        record
    }

    /// The answer for a contained machine. With `block`, a plain 403. With
    /// `shadow`, a stored public response for the same URL or its bare path,
    /// or the app's own 404, carrying the same bait as live pages.
    fn contained_reply(&self, req: &Request, path: &str) -> respond::Reply {
        if self.cfg.containment.action == ContainAction::Block {
            return respond::Reply {
                status: 403,
                headers: vec![("content-type".into(), "text/plain; charset=utf-8".into())],
                body: "Forbidden".into(),
            };
        }
        let get = matches!(req.method.to_ascii_uppercase().as_str(), "GET" | "HEAD");
        let bare = Shadow::key(path, "");
        let hit = if get {
            // A copy that repeats its own query would answer only that exact
            // query with an echo and every other one without, which shows the
            // page is not live. Such pages always get the bare copy instead.
            self.shadow
                .get(&Shadow::key(path, &req.query))
                .filter(|s| !echoes_query(&s.body, &req.query))
                .or_else(|| self.shadow.get(&bare))
        } else {
            self.shadow
                .failure(&Shadow::failure_key(&req.method, path))
                .or_else(|| self.shadow.get(&bare))
        };
        let wants_json = path.starts_with("/api/")
            || req
                .header("accept")
                .is_some_and(|a| a.to_ascii_lowercase().contains("json"));
        let Some(s) = hit.or_else(|| self.shadow.not_found(wants_json)) else {
            return respond::Reply {
                status: 404,
                headers: vec![("content-type".into(), "text/plain; charset=utf-8".into())],
                body: "Not Found".into(),
            };
        };
        let mut body = s.body.clone();
        // An ignored path is never decorated live, so its copy is not either.
        if s.status == 200 && !self.ignored(path) {
            let ct = s.content_type.to_ascii_lowercase();
            if ct.contains("text/html") {
                if let Some(b) = self.decorate_page(path, &body) {
                    body = b;
                }
            } else if ct.contains("json") {
                if let Some(b) = self.decorate_json(&body) {
                    body = b;
                }
            }
        }
        let mut headers = Vec::new();
        if !s.content_type.is_empty() {
            headers.push(("content-type".to_string(), s.content_type.clone()));
        }
        if !s.location.is_empty() {
            headers.push(("location".to_string(), s.location.clone()));
        }
        respond::Reply {
            status: s.status,
            headers,
            body,
        }
    }

    /// Protect-mode actions. Never called in observe mode. Returns the
    /// planted file handed to the machine, if any.
    fn protect(
        &self,
        req: &Request,
        path: &str,
        source: &str,
        decoy_route: bool,
        authorised: bool,
        i: &mut Inspection,
    ) -> Option<Planted> {
        let mut handed: Option<Planted> = None;
        let method = req.method.to_ascii_uppercase();
        let get = method == "GET" || method == "HEAD";
        // Decoy routes take as long as the app's real API answers of the
        // same kind.
        let mut timed: Option<mimic::Class> = None;
        let mut json = false;
        // The decoy routes are GET operations, so other methods get what the
        // app gives any unknown route.
        let role_message = self.decoys.role_message(&self.keys);
        let reply = if decoy_route && self.cfg.decoy_routes && get && self.routed(req, path) {
            let page = respond::page_from_query(&self.keys, SHARED, &req.query);
            let gate = self.decoys.is_gated(path).then(|| {
                let granted = req.headers.iter().any(|(k, v)| {
                    self.decoys.is_role_header(k)
                        && v.trim().eq_ignore_ascii_case(&self.decoys.role)
                });
                (role_message.as_str(), granted)
            });
            let r = respond::decoy_route(
                &self.keys,
                SHARED,
                self.site_host(req),
                authorised,
                page,
                self.app_401.as_deref(),
                gate,
                respond::RouteKind::of(&self.decoys.routes, path, &self.decoys.role),
                req.now_ms,
            );
            timed = Some(if r.status < 300 {
                mimic::Class::Ok
            } else {
                mimic::Class::Denied
            });
            json = true;
            Some(r)
        } else if get && self.is_spec_path(path) && self.routed(req, path) {
            json = true;
            Some(respond::decoy_spec(
                &self.keys,
                SHARED,
                self.site_host(req),
                &self.decoys.routes,
                Some((&self.decoys.role_header, &self.decoys.role)),
            ))
        } else if get && self.is_spec_alias(path) && self.routed(req, path) {
            Some(respond::redirect(&self.decoys.spec_path))
        } else if get && self.cfg.bait_files {
            // Every request gets the same file. A first-hand GET of a file
            // with keys is recorded. A HEAD carries no keys, and a fetch
            // another site made a browser send is never held against it.
            let file = normalize::file_path(&req.path);
            handed = Planted::at(&file, self.dump_path())
                .filter(|_| method == "GET" && req.first_hand());
            respond::bait_file(
                &self.keys,
                &file,
                SHARED,
                self.site_host(req),
                self.decoys.env.as_ref(),
                self.cfg.dump_decoy.then_some(&respond::DumpBait {
                    path: self.decoys.dump_path,
                    role: &self.decoys.role,
                    plain_role: &self.decoys.plain_role,
                }),
            )
            .map(|mut reply| {
                if file == "/.env" {
                    reply.body = self.with_ext_env(&reply.body, &self.origin(req));
                }
                reply
            })
        } else {
            None
        };
        // Decoys and bait keep answering a contained machine, so it stays
        // busy with them. Everything else it asks for comes from the shadow
        // or is refused, and never reaches the application.
        let reply = match (reply, &req.ext_reply) {
            (None, Some(x)) if (200..=599).contains(&x.status) && x.body.len() <= 64 * 1024 => {
                let own_401 = self
                    .app_401
                    .as_deref()
                    .filter(|_| x.app_401 && x.status == 401);
                json = own_401.is_some()
                    || x.headers
                        .iter()
                        .any(|(k, v)| k.eq_ignore_ascii_case("content-type") && v.contains("json"));
                timed = Some(if x.status < 300 {
                    mimic::Class::Ok
                } else {
                    mimic::Class::Denied
                });
                Some(match own_401 {
                    Some(body) => respond::Reply {
                        status: 401,
                        headers: vec![(
                            "content-type".into(),
                            "application/json; charset=utf-8".into(),
                        )],
                        body: body.to_string(),
                    },
                    None => respond::Reply {
                        status: x.status,
                        headers: x
                            .headers
                            .iter()
                            .take(16)
                            .map(|(k, v)| (sanitize(k, 64), sanitize(v, 512)))
                            .collect(),
                        body: x.body.clone(),
                    },
                })
            }
            (reply, _) => reply,
        };
        let reply = reply.or_else(|| i.contained.then(|| self.contained_reply(req, path)));
        let shadowing = reply.is_none()
            && !i.contained
            && self.cfg.containment.enabled
            && self.cfg.containment.action == ContainAction::Shadow;
        i.capture = shadowing
            && ((req.anonymous_get()
                && self
                    .shadow
                    .wants(&Shadow::key(path, &req.query), req.now_ms))
                || (req.anonymous_post()
                    && self
                        .shadow
                        .wants_failure(&Shadow::failure_key(&req.method, path), req.now_ms)));
        // The app's real responses are asked for their headers until the
        // profile is settled. Lurensic's own answers never teach it anything.
        i.profile = !i.contained && reply.is_none() && self.profile.wants(req.now_ms);
        let mut delay = 0;
        if let Some(class) = timed {
            let r = self.keys.u32(
                "decoy/latency",
                &[source.as_bytes(), &req.now_ms.to_be_bytes()],
            );
            delay = self.latency.delay(class, r).unwrap_or(0);
        }
        let t = &self.cfg.tarpit;
        // Slowing an unlisted proxy down would slow every visitor down.
        if t.enabled && i.state == State::Flagged && i.unlisted_proxy.is_none() {
            let span = t.max_ms - t.min_ms + 1;
            let jitter = self
                .keys
                .u32("tarpit", &[i.session.as_bytes(), &req.now_ms.to_be_bytes()])
                % span;
            delay = delay.max(t.min_ms + jitter);
        }
        // Every answer Lurensic writes carries the headers the app's own
        // answers of the same kind carry.
        if let Some(mut r) = reply {
            let now = req.now_ms.to_be_bytes();
            self.profile.apply(
                &self.keys,
                &[source.as_bytes(), &now, path.as_bytes()],
                json,
                delay,
                &mut r.headers,
            );
            i.action = Action::Respond {
                status: r.status,
                headers: r.headers,
                body: r.body,
            };
        }
        i.delay_ms = delay;
        let comment = self.cfg.html_decoys
            && !self.decoys.routes.is_empty()
            && self.decoys.comment_on(&self.keys, path);
        i.decorate_html = get && (comment || self.cfg.form_decoys);
        i.decorate_json = self.cfg.json_decoys;
        handed
    }

    #[allow(clippy::too_many_arguments)]
    fn apply(
        &mut self,
        sid: &str,
        source: &str,
        now: u64,
        hits: Vec<Hit>,
        ctx: &EventCtx,
        out: &mut Vec<String>,
    ) -> (u32, State) {
        let thresholds = self.cfg.thresholds.clone();
        let mut drafts = Vec::new();
        let mut any_lured = false;
        let (score, state, prev, rule_ids) = {
            let s = self.sessions.get_mut(sid, source, now);
            let prev = s.state;
            let mut instant = false;
            for h in hits {
                any_lured |= h.lured;
                let first = s.record(h.rule.id);
                // A keyed rule raises an event the first time each key is
                // seen in the session, and scores like any other rule.
                let new = match &h.key {
                    Some(key) => s.record_key(h.rule.id, key),
                    None => first,
                };
                if !h.unproven {
                    s.add(if first { h.rule.first } else { h.rule.repeat });
                    instant |= h.rule.instant_flag;
                }
                if (new || h.doctor) && h.rule.severity > Severity::Info {
                    drafts.push((h.rule, h.evidence, h.lured));
                }
            }
            s.update_state(&thresholds, instant);
            (s.score, s.state, prev, s.rule_ids())
        };
        let info = SessionInfo {
            id: sid.to_string(),
            source: source.to_string(),
            score,
            state,
        };
        let with_lured = |lured: bool| {
            let mut c = ctx.clone();
            c.request.lured = lured;
            c
        };
        for (rule, evidence, lured) in drafts {
            self.log.push(
                out,
                now,
                Draft {
                    rule,
                    session: Some(info.clone()),
                    ctx: Some(with_lured(lured)),
                    evidence,
                },
            );
        }
        if state == State::Flagged && prev != State::Flagged {
            let rules: Vec<Value> = rule_ids.into_iter().map(Value::from).collect();
            self.log.push(
                out,
                now,
                Draft {
                    rule: &rules::SESSION_FLAGGED,
                    session: Some(info),
                    // A crafted link may have pushed the session over the line.
                    ctx: Some(with_lured(any_lured)),
                    evidence: ev(&[
                        ("previous_state", json!(prev)),
                        ("rules", Value::Array(rules)),
                    ]),
                },
            );
        }
        (score, state)
    }

    /// A value planted in a file came back from another machine. The sessions
    /// of `fetch`'s machine that already did something suspicious, the fetch
    /// itself included, are flagged. Clean sessions from the same address,
    /// such as other people behind it, are left alone.
    fn flag_linked(
        &mut self,
        fetch: &Fetch,
        rule: &'static RuleDef,
        from: &str,
        now: u64,
        ctx: &EventCtx,
        out: &mut Vec<String>,
    ) {
        let thresholds = self.cfg.thresholds.clone();
        for id in self.sessions.active_from_source(&fetch.source, from) {
            let source = self.sessions.source_of(&id).unwrap_or_default().to_string();
            let (score, state, prev) = {
                let s = self.sessions.get_mut(&id, &source, now);
                let prev = s.state;
                s.record("session.linked");
                s.add(rule.first);
                s.update_state(&thresholds, true);
                (s.score, s.state, prev)
            };
            if prev != State::Flagged {
                let evidence = ev(&[
                    ("previous_state", json!(prev)),
                    ("linked_from_session", from.into()),
                    ("linked_by", rule.id.into()),
                    ("fetched", fetch.file.path().into()),
                    ("fetched_at", fetch.at.into()),
                ]);
                self.log.push(
                    out,
                    now,
                    Draft {
                        rule: &rules::SESSION_FLAGGED,
                        session: Some(SessionInfo {
                            id,
                            source,
                            score,
                            state,
                        }),
                        ctx: Some(ctx.clone()),
                        evidence,
                    },
                );
            }
        }
    }

    /// Record the response status, which drives the enumeration and brute force signals.
    /// For a 401, the host may pass the app's response body in `body` and its
    /// content type in `content_type`. The first usable one becomes the body
    /// of decoy route 401s.
    pub fn response(&mut self, req: &Request) -> ResponseOutcome {
        let now = req.now_ms;
        let content_type = req.response_header("content-type").unwrap_or("");
        if req.status == 401
            && self.app_401.is_none()
            && usable_401(content_type, &req.response_body)
        {
            self.app_401 = Some(req.response_body.clone());
        }
        let learned_401 = self.app_401.is_some();
        let sid = self.session_id(&req.ip, req.user_agent());
        let path = normalize::norm_path(&req.path);
        // Learn how the app's own JSON answers look on the wire. Adapters send
        // no timing or headers for Lurensic's answers, and the paths Lurensic
        // answers itself are skipped as well, so decoys never learn from
        // decoys.
        let own = self.decoys.is_route(&path)
            || rules::bait_path(&path).is_some()
            || self.is_spec_path(&path)
            || self.is_spec_alias(&path);
        if !own && !self.ignored(&path) {
            let json = req.response_type.to_ascii_lowercase().contains("json");
            if json && req.elapsed_ms > 0 {
                self.latency.learn(req.status, req.elapsed_ms);
            }
            if !req.profile_headers.is_empty() && (200..300).contains(&req.status) {
                self.profile.learn(&req.profile_headers, json, now);
            }
        }
        // Keep public responses for the shadow. The request is checked again
        // here rather than trusting the host, and Lurensic's own replies (decoy
        // routes and bait files) are never stored.
        if !req.response_headers.is_empty()
            && (req.anonymous_get() || req.anonymous_post())
            && (!self.ignored(&path)
                || (req.anonymous_get() && req.body.is_empty() && req.body_error.is_empty()))
            && !self.decoys.is_route(&path)
            && rules::bait_path(&path).is_none()
        {
            let meta = ResponseMeta {
                status: req.status,
                content_type,
                location: req.response_header("location").unwrap_or(""),
                cache_control: req.response_header("cache-control").unwrap_or(""),
                set_cookie: req.response_header("set-cookie").is_some(),
                body: &req.response_body,
            };
            if req.anonymous_get() {
                self.shadow
                    .remember(&Shadow::key(&path, &req.query), &meta, now);
            } else {
                // Only a hash of the request body is kept, to tell submissions apart.
                let hash = crate::crypto::sha256_hex(&[req.body.as_bytes()]);
                self.shadow.remember_failure(
                    &Shadow::failure_key(&req.method, &path),
                    &hash,
                    &meta,
                    now,
                );
            }
        }
        if self.ignored(&path) {
            let (score, state) = self.sessions.peek(&sid);
            return ResponseOutcome {
                score,
                state,
                learned_401,
                events: Vec::new(),
            };
        }
        let source = self.source_id(&req.ip);
        let window = self.cfg.behavior_window_secs * 1000;
        let (enum_t, auth_t) = (
            self.cfg.enumeration_threshold as usize,
            self.cfg.auth_failure_threshold as usize,
        );
        let mut hits = Hits::default();
        // The doctor's probes go to paths the app may not have, or behind its
        // login, so their 401, 403 and 404 answers are not counted.
        let doctor = self.doctor_probe(req);
        {
            let s = self.sessions.get_mut(&sid, &source, now);
            let queue = match req.status {
                _ if doctor => None,
                404 => Some((&mut s.not_found, enum_t, &rules::BEHAVIOR_ENUM)),
                401 | 403 => Some((&mut s.auth_fail, auth_t, &rules::BEHAVIOR_AUTH)),
                _ => None,
            };
            if let Some((q, threshold, rule)) = queue {
                q.push_back(now);
                while q.front().is_some_and(|t| now.saturating_sub(*t) > window) {
                    q.pop_front();
                }
                if q.len() >= threshold {
                    let n = q.len();
                    q.clear();
                    hits.add(
                        rule,
                        ev(&[("count", n.into()), ("window_secs", (window / 1000).into())]),
                    );
                }
            }
        }
        let mut events = Vec::new();
        let (score, state) = if hits.0.is_empty() {
            self.sessions.peek(&sid)
        } else {
            let ctx = self.ctx(req);
            mark_lured(req, &mut hits.0);
            self.apply(&sid, &source, now, hits.0, &ctx, &mut events)
        };
        ResponseOutcome {
            score,
            state,
            learned_401,
            events,
        }
    }

    /// Add bait to an HTML document served at `path`. Protect mode only. The
    /// bait comment goes on the pages `Decoys::comment_on` selects, and the
    /// hidden decoy field goes into POST forms when form decoys are enabled.
    /// Every visitor gets the same bait, so `session` is only kept for the API.
    pub fn decorate_html(&self, _session: &str, path: &str, html: &str) -> Option<String> {
        self.decorate_page(path, html)
    }

    /// `decorate_html` without a session. The shadow uses it so replayed
    /// pages carry the same bait as live ones.
    fn decorate_page(&self, path: &str, html: &str) -> Option<String> {
        if self.cfg.mode != Mode::Protect {
            return None;
        }
        let path = normalize::norm_path(path);
        let mut out: Option<String> = None;
        if self.cfg.html_decoys && self.decoys.comment_on(&self.keys, &path) {
            if let Some(comment) = self.decoys.html_comment(&self.keys, self.cfg.bait_files) {
                let variant = self.keys.u32("decoy/placement", &[]);
                out = decoys::decorate_html(html, &comment, variant);
            }
        }
        if self.cfg.form_decoys {
            let current = out.as_deref().unwrap_or(html);
            if let Some(with_forms) =
                decoys::decorate_forms(current, &self.decoys.mass_field, &self.decoys.mass_value)
            {
                out = Some(with_forms);
            }
        }
        out
    }

    /// Add the decoy field to a JSON object response. Protect mode only.
    pub fn decorate_json(&self, body: &str) -> Option<String> {
        if self.cfg.mode != Mode::Protect || !self.cfg.json_decoys {
            return None;
        }
        decoys::decorate_json(
            body,
            &self.decoys.mass_field,
            &self.decoys.mass_value,
            self.decoys.json_last,
        )
    }

    pub fn seal(&self, value: &str) -> String {
        tokens::seal(&self.keys, value)
    }

    /// The canary for an AI agent, which the host places in the agent's own
    /// context. It works in every mode, because detecting its use only needs
    /// the deployment secret. `None` if the id is empty or too long.
    pub fn canary(&self, agent: &str) -> Option<String> {
        tokens::mint_canary(&self.keys, agent)
    }

    /// A number from the secret that picks the wording of the canary sentence
    /// a host writes, so deployments do not share one sentence.
    pub fn canary_style(&self) -> u32 {
        self.keys.u32("canary/prompt", &[])
    }

    /// A value an add-on derives from the secret under its own label, with the
    /// previous secret's value for the same label, so what an add-on plants
    /// survives a rotation as Lurensic's own values do. Labels live apart from
    /// every label Lurensic uses itself.
    pub fn derive(&self, label: &str) -> (String, Option<String>) {
        let mac = |k: &Keys| hex(&k.mac("ext/derive", &[label.as_bytes()]));
        (
            mac(&self.keys),
            self.previous.as_ref().map(|p| mac(&p.keys)),
        )
    }

    /// Set the lines add-ons put in the fake `.env`, replacing any set
    /// before. Each line goes at a place the secret picks, so the lines do not
    /// always end the file.
    pub fn extend(&mut self, env: Vec<(String, String)>) -> Result<(), String> {
        if env.len() > 16 {
            return Err("at most 16 .env lines".into());
        }
        for (name, value) in &env {
            let name_ok = !name.is_empty()
                && name.len() <= 64
                && name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
            if !name_ok {
                return Err(format!(
                    "`{}` is not a .env variable name",
                    sanitize(name, 64)
                ));
            }
            if value.is_empty()
                || value.len() > 512
                || !value.chars().all(|c| c.is_ascii_graphic() || c == ' ')
            {
                return Err(format!(
                    "the value of {name} must be 1 to 512 printable characters"
                ));
            }
        }
        self.ext_env = env;
        Ok(())
    }

    /// Where the app answers, for an add-on line that names one of its own
    /// routes. Local and private hosts keep their port and plain http, so a
    /// bench run can reach the URL. Everything else is https.
    fn origin(&self, req: &Request) -> String {
        // A public name on the usual TLS ports. A container name, an internal
        // suffix, an address or another port is a bench or a private network.
        let public = |host: &str| {
            let (name, port) = match host.rsplit_once(':') {
                Some((h, p)) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => {
                    (h, Some(p))
                }
                _ => (host, None),
            };
            let name = name.to_ascii_lowercase();
            let private_suffix = [
                ".localhost",
                ".local",
                ".internal",
                ".lan",
                ".home.arpa",
                ".docker",
            ]
            .iter()
            .any(|s| name.ends_with(s));
            name.contains('.')
                && !private_suffix
                && !name.starts_with('[')
                && name.parse::<std::net::Ipv4Addr>().is_err()
                && port.map_or(true, |p| p == "443" || p == "8443")
        };
        // The configured name when there is one, so the file reads the same
        // whatever Host or forwarding header a caller sends. A real file never
        // changes with the request. Without one, the Host the caller reached.
        // A host behind a proxy that rewrites Host names its origin to the
        // add-on instead.
        let site = self.cfg.site.trim();
        let host = if site.is_empty() {
            req.header("host").unwrap_or(&req.host).trim()
        } else {
            site
        };
        let scheme = if public(host) { "https" } else { "http" };
        let host: String = host
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']'))
            .take(253)
            .collect();
        format!("{scheme}://{host}")
    }

    /// The fake `.env` with the add-ons' lines in it. A name the file
    /// already has keeps Lurensic's value.
    fn with_ext_env(&self, body: &str, origin: &str) -> String {
        if self.ext_env.is_empty() {
            return body.to_string();
        }
        let mut lines: Vec<String> = body.lines().map(str::to_string).collect();
        let taken = |lines: &[String], name: &str| {
            lines
                .iter()
                .any(|l| l.split_once('=').is_some_and(|(n, _)| n.trim() == name))
        };
        // The lines go in together, as people write a service's URL and its
        // key next to each other, at the start of one of the file's groups.
        let block: Vec<String> = self
            .ext_env
            .iter()
            .filter(|(name, _)| !taken(&lines, name))
            .map(|(name, value)| format!("{name}={}", value.replace("{origin}", origin)))
            .collect();
        if block.is_empty() {
            return body.to_string();
        }
        let starts: Vec<usize> = (0..=lines.len())
            .filter(|&i| i == 0 || i == lines.len() || lines[i - 1].trim().is_empty())
            .collect();
        let first = self.ext_env[0].0.as_bytes();
        let at = starts[self.keys.u32("ext/env/position", &[first]) as usize % starts.len()];
        let mut insert = block;
        if at < lines.len() && !lines[at].trim().is_empty() {
            insert.push(String::new());
        }
        if at == lines.len() && at > 0 && !lines[at - 1].trim().is_empty() {
            insert.insert(0, String::new());
        }
        lines.splice(at..at, insert);
        let mut out = lines.join("\n");
        out.push('\n');
        out
    }

    /// A use of an add-on's bait seen away from any request. It names every
    /// machine that fetched the planted file and flags it. With proof, it
    /// contains those that fetched it within the containment window, since an
    /// old fetch may name a machine that changed hands since.
    pub fn report(&mut self, r: Report) -> Result<ReportOutcome, String> {
        let rule = rules::reportable(&r.rule)
            .ok_or_else(|| format!("add-ons can report {}", rules::REPORTABLE.join(", ")))?;
        let mut evidence = ext_evidence(&r.evidence, &r.extension);
        let planted = r
            .planted_in
            .as_deref()
            .and_then(|p| Planted::at(p, self.dump_path()));
        let now = r.now_ms;
        let mut events = Vec::new();
        let mut contain = Vec::new();
        let fetches = planted
            .map(|f| self.fetchers(f, "", now))
            .unwrap_or_default();
        if let Some(file) = planted {
            evidence.insert("planted_in".into(), file.path().into());
            evidence.insert("fetched_by".into(), self.fetched_by(&fetches));
        }
        self.log.push(
            &mut events,
            now,
            Draft {
                rule,
                session: None,
                ctx: None,
                evidence,
            },
        );
        let window = self.cfg.containment.ttl_secs * 1000;
        for fetch in &fetches {
            let c = self.fetch_ctx(fetch);
            self.flag_linked(fetch, rule, "", now, &c, &mut events);
            let recent = now.saturating_sub(fetch.at) <= window;
            if r.contain && recent && rules::CONTAINMENT_TRIPWIRES.contains(&rule.id) {
                contain.extend(self.start_containment(
                    &fetch.source,
                    &fetch.ip,
                    rule.id,
                    "",
                    true,
                    now,
                    &c,
                    &mut events,
                ));
            }
        }
        Ok(ReportOutcome { contain, events })
    }

    /// Logs what an add-on learned, as an info event that never scores,
    /// flags or contains.
    pub fn note(&mut self, n: Note) -> Vec<String> {
        let evidence = ext_evidence(&n.evidence, &n.extension);
        let ctx = n.request.as_ref().map(|r| self.ctx(r));
        let mut events = Vec::new();
        self.log.push(
            &mut events,
            n.now_ms,
            Draft {
                rule: &rules::EXTENSION_NOTE,
                session: None,
                ctx,
                evidence,
            },
        );
        events
    }

    /// The value `lurensic doctor` puts in its `x-lurensic-doctor` header for
    /// one request. It is keyed with the deployment secret and covers the
    /// method, path, query and time, so a copy is good for that one probe for
    /// a few minutes and for nothing else.
    pub fn doctor_header(&self, method: &str, path: &str, query: &str, now_ms: u64) -> String {
        let ts = now_ms.to_string();
        format!(
            "v1.{ts}.{}",
            doctor_mac(&self.keys, method, path, query, &ts)
        )
    }

    /// A request `lurensic doctor` signed with this deployment's secret, or
    /// the previous one, within a few minutes of now either way. Anything
    /// else, a malformed header included, is an ordinary request.
    fn doctor_probe(&self, req: &Request) -> bool {
        let Some(value) = req.header(DOCTOR_HEADER) else {
            return false;
        };
        let Some((ts, mac)) = value
            .strip_prefix("v1.")
            .and_then(|rest| rest.split_once('.'))
        else {
            return false;
        };
        let shaped = (1..=16).contains(&ts.len())
            && ts.bytes().all(|b| b.is_ascii_digit())
            && mac.len() == DOCTOR_MAC_HEX
            && mac.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        let Some(at) = shaped.then(|| ts.parse::<u64>().ok()).flatten() else {
            return false;
        };
        if at.abs_diff(req.now_ms) > DOCTOR_SKEW_MS {
            return false;
        }
        std::iter::once(&self.keys)
            .chain(self.previous.as_ref().map(|p| &p.keys))
            .any(|keys| {
                let want = doctor_mac(keys, &req.method, &req.path, &req.query, ts);
                ct_eq(want.as_bytes(), mac.as_bytes())
            })
    }

    /// Logs that the host's adapter saw a body of this kind that no body
    /// parser had read. Only the fixed kinds are accepted, and the event has
    /// no request, session or subject, so nothing the client sent reaches it.
    /// When `request` is a signed `lurensic doctor` probe the event is marked
    /// `doctor`, and the doctor judges the setup by those alone. With
    /// `only_doctor`, any other request writes nothing, which is how the host
    /// reports each kind once while still logging every doctor probe.
    /// Returns the events and whether it was the doctor's, or `None` when
    /// nothing was written.
    pub fn body_unread(
        &mut self,
        kind: &str,
        request: Option<&Request>,
        only_doctor: bool,
        now_ms: u64,
    ) -> Option<(Vec<String>, bool)> {
        let kind = BODY_KINDS.iter().find(|k| **k == kind)?;
        let doctor = request.is_some_and(|r| self.doctor_probe(r));
        if only_doctor && !doctor {
            return None;
        }
        let mut evidence = Map::new();
        evidence.insert("body".into(), Value::from(*kind));
        if doctor {
            evidence.insert("doctor".into(), Value::Bool(true));
        }
        let mut events = Vec::new();
        let written = self.log.push(
            &mut events,
            now_ms,
            Draft {
                rule: &rules::SYSTEM_BODY_UNREAD,
                session: None,
                ctx: None,
                evidence,
            },
        );
        written.then_some((events, doctor))
    }

    /// Looks for agent canaries in what an AI agent wrote, in plain text and
    /// in the forms of `forms::each_output`, and reports each with
    /// `canary.leaked`. It only reports. The event has no session, scores
    /// nothing, flags nothing and contains no one, and the account it names
    /// is evidence, never the subject. One event per agent and conversation
    /// a day, or per agent and account, or per agent an hour with neither.
    pub fn inspect_output(&mut self, o: Output) -> OutputOutcome {
        let now = o.now_ms;
        let text = forms::head(&o.text, forms::MAX_OUTPUT);
        // (kind, agent, masked token, form, previous secret, add-on)
        type Leak = (
            &'static str,
            String,
            String,
            &'static str,
            bool,
            Option<String>,
        );
        let mut leaks: Vec<Leak> = Vec::new();
        {
            let old = self.previous.as_ref().map(|p| &p.keys);
            let keys = &self.keys;
            let mut found: Vec<(tokens::Found, &'static str, bool)> = Vec::new();
            let mut check = |text: &str, form: &'static str| {
                if found.len() >= OUTPUT_FINDINGS {
                    return;
                }
                for (keys, previous) in std::iter::once((keys, false)).chain(old.map(|k| (k, true)))
                {
                    let mut here = Vec::new();
                    tokens::scan_canaries(keys, text, &mut here);
                    for f in here {
                        if f.agent.is_some() && !found.iter().any(|(g, _, _)| *g == f) {
                            found.push((f, form, previous));
                        }
                    }
                }
            };
            check(text, "plain");
            forms::each_output(text, &mut |form, reading| check(reading, form));
            for (f, form, previous) in found.into_iter().take(OUTPUT_FINDINGS) {
                let agent = f.agent.unwrap_or_default();
                leaks.push(("agent_canary", agent, f.masked, form, previous, None));
            }
        }
        for f in o.found.iter().take(OUTPUT_ADDON_FINDS) {
            // Add-on tokens are ASCII. Anything else is not one.
            if f.agent.is_empty() || f.value.len() < 9 || f.value.len() > 256 || !f.value.is_ascii()
            {
                continue;
            }
            leaks.push((
                "agent_service_token",
                f.agent.clone(),
                tokens::mask(&f.value),
                "plain",
                f.previous,
                label(Some(&f.extension), 64),
            ));
        }
        let mut agents: Vec<String> = Vec::new();
        for (_, agent, ..) in &leaks {
            let a = sanitize(agent, 128);
            if !agents.contains(&a) {
                agents.push(a);
            }
        }
        let writer = label(o.agent.as_deref(), 128);
        let conversation = label(o.conversation.as_deref(), 128);
        let account = label(o.account.as_deref(), 128);
        let channel = label(o.channel.as_deref(), 32).unwrap_or_else(|| "reply".into());
        let (scope, ttl) = match (&conversation, &account) {
            (Some(c), _) => (format!("conversation\0{c}"), 24 * HOUR_MS),
            (None, Some(a)) => (format!("account\0{a}"), 24 * HOUR_MS),
            (None, None) => (String::new(), HOUR_MS),
        };
        let mut events = Vec::new();
        for (kind, agent, token, form, previous, extension) in leaks {
            let agent = sanitize(&agent, 128);
            let key = crate::crypto::sha256_hex(&[
                kind.as_bytes(),
                b"\0",
                agent.as_bytes(),
                b"\0",
                scope.as_bytes(),
            ]);
            if self.leaks.seen(&key, now) {
                continue;
            }
            let mut evidence = Map::new();
            evidence.insert("agent".into(), agent.clone().into());
            evidence.insert("kind".into(), kind.into());
            evidence.insert("token".into(), token.into());
            evidence.insert("form".into(), form.into());
            evidence.insert("channel".into(), channel.clone().into());
            if let Some(c) = &conversation {
                evidence.insert("conversation".into(), c.clone().into());
            }
            if let Some(a) = &account {
                evidence.insert("account".into(), a.clone().into());
            }
            if let Some(w) = writer.as_ref().filter(|w| **w != agent) {
                evidence.insert("writer".into(), w.clone().into());
            }
            if let Some(e) = extension {
                evidence.insert("extension".into(), e.into());
            }
            if previous {
                evidence.insert("previous_secret".into(), true.into());
            }
            let written = self.log.push(
                &mut events,
                now,
                Draft {
                    rule: &rules::CANARY_LEAKED,
                    session: None,
                    ctx: None,
                    evidence,
                },
            );
            // A leak dropped by the event budget is tried again next time.
            if written {
                self.leaks.mark(key, now + ttl);
            }
        }
        OutputOutcome {
            leaked: !agents.is_empty(),
            agents,
            events,
        }
    }

    /// How events name a machine that fetched a planted file, for a
    /// detection that has no request of its own.
    fn fetch_ctx(&self, fetch: &Fetch) -> EventCtx {
        EventCtx {
            subject: None,
            source: Source {
                ip: self.log_ip(&fetch.ip),
                user_agent: fetch.user_agent.clone(),
            },
            request: ReqSummary {
                method: "GET".into(),
                host: self.site.clone().unwrap_or_default(),
                path: fetch.file.path().into(),
                query: String::new(),
                site: None,
                navigate: false,
                lured: false,
            },
        }
    }

    /// Verify a sealed value from a request. Invalid seals are tampering.
    pub fn verify_sealed(&mut self, req: &Request, sealed: &str, name: &str) -> VerifyOutcome {
        // A value sealed before the rotation is still the app's own.
        let unsealed = tokens::unseal(&self.keys, sealed).or_else(|| {
            self.previous
                .as_ref()
                .and_then(|p| tokens::unseal(&p.keys, sealed))
        });
        if let Some(value) = unsealed {
            return VerifyOutcome {
                valid: true,
                value: Some(value),
                contain: Vec::new(),
                events: Vec::new(),
            };
        }
        let sid = self.session_id(&req.ip, req.user_agent());
        let source = self.source_id(&req.ip);
        let ctx = self.ctx(req);
        let hit = Hit {
            rule: &rules::TAMPER_SEALED,
            key: None,
            evidence: ev(&[
                ("param", sanitize(name, 64).into()),
                ("snippet", sanitize(sealed, 96).into()),
            ]),
            lured: false,
            unproven: false,
            doctor: false,
        };
        let mut hits = vec![hit];
        mark_lured(req, &mut hits);
        // A crafted link can carry an edited sealed value as easily as a
        // planted key, so it contains only when a tool sent it.
        let contains = contains_on(req, &hits[0]);
        let mut events = Vec::new();
        self.note_proxy(req);
        self.apply(&sid, &source, req.now_ms, hits, &ctx, &mut events);
        self.sessions.note_ip(&sid, &req.ip);
        // The request is already inside the application, which is calling
        // verify, so containment applies from the next request on.
        let contain = if contains {
            self.start_containment(
                &source,
                &req.ip,
                rules::TAMPER_SEALED.id,
                &sid,
                false,
                req.now_ms,
                &ctx,
                &mut events,
            )
            .into_iter()
            .collect()
        } else {
            Vec::new()
        };
        VerifyOutcome {
            valid: false,
            value: None,
            contain,
            events,
        }
    }

    /// Machines contained right now, soonest expiry first. Holds addresses,
    /// so hosts must keep it away from untrusted callers.
    pub fn contained_list(&mut self, now: u64) -> Vec<Entry> {
        self.contained.list(now)
    }

    /// The source id and machine of a request whose client address is
    /// resolved. Hosts with a shared store look the source up there before
    /// inspecting the request.
    pub fn machine_of(&self, req: &Request) -> (String, String) {
        let target = if req.ip.is_empty() {
            String::new()
        } else {
            net::machine(&req.ip)
        };
        (self.source_id(&req.ip), target)
    }

    /// Load containments that other instances recorded in a shared store.
    /// Entries for another deployment secret never match a source here, so
    /// they have no effect. Returns how many machines were newly contained.
    pub fn restore(&mut self, entries: &[StoredEntry], now: u64) -> usize {
        entries
            .iter()
            .filter(|s| {
                let reason = rules::CONTAINMENT_TRIPWIRES
                    .iter()
                    .copied()
                    .find(|t| *t == s.reason)
                    .unwrap_or("containment.restored");
                // An IPv6 target is a /64, so only the address part is parsed.
                let addr = s.target.split('/').next().unwrap_or("");
                let public = net::parse_ip(addr).is_some_and(|a| net::is_public(&a));
                let e = Entry {
                    source: s.source.clone(),
                    target: s.target.clone(),
                    public,
                    reason,
                    since_ms: s.since_ms,
                    until_ms: s.until_ms,
                };
                self.contained.restore(&e, now)
            })
            .count()
    }

    /// End containment for a machine, given its address, IPv6 /64, or source.
    pub fn release(&mut self, key: &str) -> Vec<Entry> {
        let machine = net::machine(key);
        let mut out = self.contained.release(key);
        if machine != key {
            out.extend(self.contained.release(&machine));
        }
        out
    }

    /// Where the fake database dump is served, or nowhere when it is off.
    fn dump_path(&self) -> &'static str {
        if self.cfg.dump_decoy {
            self.decoys.dump_path
        } else {
            "\0"
        }
    }

    /// Deployment manifest for the host (dashboard, self-test). Contains decoy
    /// names, so hosts must never expose it publicly.
    pub fn manifest(&self) -> Value {
        // The fields Lurensic adds to responses, which the adapters remove from
        // requests before the app sees them, the previous secret's as well.
        let mut own_fields: Vec<&str> = Vec::new();
        if self.cfg.json_decoys || self.cfg.form_decoys {
            own_fields.push(&self.decoys.mass_field);
            if let Some(p) = self
                .previous
                .as_ref()
                .filter(|p| p.decoys.mass_field != self.decoys.mass_field)
            {
                own_fields.push(&p.decoys.mass_field);
            }
        }
        json!({
            "version": crate::VERSION,
            "abi": crate::ABI_VERSION,
            "deployment": self.deployment,
            "mode": self.cfg.mode,
            "decoys": {
                "routes": self.decoys.routes,
                "debug_param": self.decoys.debug_param,
                "json_field": self.decoys.mass_field,
                "json_value": self.decoys.mass_value,
                "own_fields": own_fields,
                "role_header": self.decoys.role_header,
                "role": self.decoys.role,
                "plain_role": self.decoys.plain_role,
                "dump_path": self.cfg.dump_decoy.then_some(self.decoys.dump_path),
                "spec_path": self.cfg.spec_decoy.then_some(&self.decoys.spec_path),
                "spec_aliases": self.cfg.spec_decoy.then_some(&self.decoys.spec_aliases),
            },
            "sessions": self.sessions.len(),
            "containment": {
                "enabled": self.cfg.containment.enabled,
                "enforced": self.cfg.containment.enabled && self.cfg.mode == Mode::Protect,
                "trigger": self.cfg.containment.trigger,
                "action": self.cfg.containment.action,
                "ttl_secs": self.cfg.containment.ttl_secs,
            },
        })
    }
}

/// Does `body` repeat a value from `query`? Values shorter than three
/// characters are ignored, since they appear in most pages by chance.
fn echoes_query(body: &str, query: &str) -> bool {
    let mut pairs = Vec::new();
    normalize::parse_pairs(query, &mut pairs);
    pairs.iter().any(|(_, v)| {
        let v = v.trim();
        if v.chars().count() < 3 {
            return false;
        }
        let escaped = v
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;");
        body.contains(v) || body.contains(&escaped)
    })
}
