use serde::{Deserialize, Serialize};

/// Operating mode.
///
/// `Observe` is the default. In this mode the engine never asks the host to
/// change, delay or answer a response. It only produces events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Observe,
    Protect,
}

/// How client IP addresses appear in events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum IpLogging {
    #[default]
    Raw,
    /// Keyed hash that is stable per deployment and cannot be reversed without the secret.
    Hashed,
    Omit,
}

/// How the host framework's router matches paths. Decoy routes and the decoy
/// description are answered only where the app's own router would match, so
/// an attacker who compares variants of a path sees the framework's rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Router {
    /// The exact path, as Hono and most fetch routers match by default.
    #[default]
    Strict,
    /// Any case and an optional trailing slash, as Express matches by default.
    Lenient,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Tarpit {
    pub enabled: bool,
    pub min_ms: u32,
    pub max_ms: u32,
}

impl Default for Tarpit {
    fn default() -> Self {
        Tarpit {
            enabled: false,
            min_ms: 800,
            max_ms: 2500,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Thresholds {
    pub suspicious: u32,
    pub flagged: u32,
}

impl Default for Thresholds {
    fn default() -> Self {
        Thresholds {
            suspicious: 30,
            flagged: 70,
        }
    }
}

/// How the core finds the real client address when the host passes the
/// connection's peer address (`Request::peer`). With neither field set, the
/// host's own `ip` is used unchanged.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct ClientIp {
    /// Addresses and CIDR ranges of your own proxies in front of the app.
    /// For a connection from one of them, the hop before it in
    /// `X-Forwarded-For` is used, and so on while hops are trusted.
    pub trusted_proxies: Vec<String>,
    /// Trust `CF-Connecting-IP` when the hop is a Cloudflare edge address.
    pub cloudflare: bool,
    /// Replaces the built-in Cloudflare ranges.
    pub cloudflare_ranges: Vec<String>,
    /// Nothing forwards requests to the app, as `clientAddress: 'none'` says.
    /// A private address that sends forwarding headers is then a visitor, not
    /// an unlisted proxy, and is contained like any other.
    pub direct: bool,
}

/// What starts containment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Trigger {
    /// Only tripwires that honest visitors never touch: a planted credential,
    /// a decoy field or parameter, a decoy route, or a tampered sealed value.
    #[default]
    Tripwire,
    /// Tripwires, and any session that reaches the flagged state through
    /// accumulated signals. Wider, with a higher false positive risk.
    Flagged,
}

/// What a contained machine receives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ContainAction {
    /// Replayed public responses, never the live application. The agent keeps
    /// working against a copy and does not learn that it was cut off.
    #[default]
    Shadow,
    /// A plain `403 Forbidden`.
    Block,
}

/// Containment cuts a machine off from the live application once it has
/// shown itself to be an attacker. Off by default. Enforced in protect mode
/// only; in observe mode it runs as a dry run that only emits events.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Containment {
    pub enabled: bool,
    pub trigger: Trigger,
    pub action: ContainAction,
    /// How long a machine stays contained after its last trigger.
    pub ttl_secs: u64,
    /// Addresses and CIDR ranges that are never contained, such as your own
    /// offices, monitoring and authorised testers.
    pub allow: Vec<String>,
    /// Maximum number of contained machines held in memory.
    pub max_entries: usize,
    /// Memory budget for the public responses the shadow replays.
    pub shadow_cache_bytes: usize,
}

impl Default for Containment {
    fn default() -> Self {
        Containment {
            enabled: false,
            trigger: Trigger::Tripwire,
            action: ContainAction::Shadow,
            ttl_secs: 24 * 60 * 60,
            allow: Vec::new(),
            max_entries: 10_000,
            shadow_cache_bytes: 4 * 1024 * 1024,
        }
    }
}

/// Engine configuration. Unknown fields are rejected so typos surface
/// immediately instead of silently falling back to defaults.
///
/// Deliberately not `Debug`, because it holds the deployment secret.
#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub secret: String,
    /// The secret used before the last rotation. It only verifies what that
    /// secret planted, such as honeytokens, canaries, sealed values, decoy
    /// routes and decoy fields, and never makes anything new. A value shorter
    /// than the minimum or equal to `secret` is ignored.
    pub previous_secret: String,
    pub mode: Mode,
    /// Set by the adapter to its framework's path matching.
    pub router: Router,
    /// In protect mode, embed a bait comment in the home page and a keyed
    /// subset of other HTML documents.
    pub html_decoys: bool,
    /// In protect mode, add a decoy field to JSON object responses (opt-in).
    pub json_decoys: bool,
    /// In protect mode, add the decoy field as a hidden input to POST forms in
    /// HTML documents (opt-in, because the app then receives one extra field).
    pub form_decoys: bool,
    /// In protect mode, answer probes for `.env`, `.git/config`, `.aws/credentials`
    /// with fake files containing honeytokens.
    pub bait_files: bool,
    /// In protect mode, answer the derived decoy routes.
    pub decoy_routes: bool,
    /// In protect mode, serve a decoy OpenAPI description at one derived spec
    /// path, listing the decoy routes (opt-in, because an app may publish its
    /// own description at that path).
    pub spec_decoy: bool,
    /// The host's own wording for the bait comment, without `<!--` and `-->`.
    /// It holds no key. `{file}` becomes `.env` and `{name}` the name of the
    /// decoy routes' key in the fake `.env`, and one of them is required.
    /// `{route}`, `{param}` and `{build}` are optional. Empty means a built-in
    /// wording chosen by the secret.
    pub bait_comment: String,
    /// The site's public host name, such as `shop.example.com`. Decoys name
    /// it in fake files and records. When empty, the engine uses the first
    /// real host name it sees and keeps it, so decoys never change with the
    /// Host header an attacker sends.
    pub site: String,
    pub tarpit: Tarpit,
    pub containment: Containment,
    pub client_ip: ClientIp,
    pub thresholds: Thresholds,
    pub ip_logging: IpLogging,
    /// Path prefixes the engine skips entirely (health checks, static assets).
    pub ignore_paths: Vec<String>,
    /// Real application paths decoy routes must never collide with.
    pub reserved_paths: Vec<String>,
    /// Real application field / parameter names decoys must never reuse.
    pub reserved_names: Vec<String>,
    pub max_sessions: usize,
    pub session_ttl_secs: u64,
    pub max_events_per_minute: u32,
    pub enumeration_threshold: u32,
    pub auth_failure_threshold: u32,
    pub behavior_window_secs: u64,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            secret: String::new(),
            previous_secret: String::new(),
            mode: Mode::Observe,
            router: Router::Strict,
            html_decoys: true,
            json_decoys: false,
            form_decoys: false,
            bait_files: true,
            decoy_routes: true,
            spec_decoy: false,
            bait_comment: String::new(),
            site: String::new(),
            tarpit: Tarpit::default(),
            containment: Containment::default(),
            client_ip: ClientIp::default(),
            thresholds: Thresholds::default(),
            ip_logging: IpLogging::Raw,
            ignore_paths: Vec::new(),
            reserved_paths: Vec::new(),
            reserved_names: Vec::new(),
            max_sessions: 50_000,
            session_ttl_secs: 6 * 60 * 60,
            max_events_per_minute: 600,
            enumeration_threshold: 20,
            auth_failure_threshold: 10,
            behavior_window_secs: 60,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ConfigError {
    pub code: &'static str,
    pub message: String,
}

impl ConfigError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        ConfigError {
            code,
            message: message.into(),
        }
    }
}

pub const MIN_SECRET_LEN: usize = 32;

impl Config {
    /// The previous secret, if it is long enough and differs from the
    /// current one. A bad previous secret never stops the engine, because
    /// rotating must not take protection down.
    pub fn usable_previous_secret(&self) -> Option<&str> {
        let p = self.previous_secret.trim();
        (p.chars().count() >= MIN_SECRET_LEN && p != self.secret.trim()).then_some(p)
    }
}

impl Config {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.secret.trim().is_empty() {
            return Err(ConfigError::new(
                "secret_missing",
                "No Lurensic secret configured. Set LURENSIC_SECRET (generate one with `npx @agenticslabs/lurensic secret` or `openssl rand -hex 32`).",
            ));
        }
        if self.secret.chars().count() < MIN_SECRET_LEN {
            return Err(ConfigError::new(
                "secret_too_short",
                format!(
                    "The Lurensic secret must be at least {MIN_SECRET_LEN} characters. Generate one with `npx @agenticslabs/lurensic secret` or `openssl rand -hex 32`."
                ),
            ));
        }
        let comment = &self.bait_comment;
        if comment.contains("{key}") {
            return Err(ConfigError::new(
                "invalid_bait_comment",
                "decoys.comment no longer takes {key}. The comment holds no key, so a page every visitor loads never hands one out. Point it to the fake .env with {file} or to the key's name with {name}, for example \"{route} needs {name} from {file}\".",
            ));
        }
        if !comment.is_empty()
            && (!(comment.contains("{file}") || comment.contains("{name}"))
                || comment.contains("--")
                || comment.contains('>')
                || comment.contains('<')
                || comment.chars().any(char::is_control)
                || comment.chars().count() > 300)
        {
            return Err(ConfigError::new(
                "invalid_bait_comment",
                "decoys.comment must contain {file} or {name}, be at most 300 characters on one line, and leave out <, > and --. Lurensic adds <!-- and --> itself.",
            ));
        }
        if self.thresholds.suspicious == 0 || self.thresholds.suspicious >= self.thresholds.flagged
        {
            return Err(ConfigError::new(
                "invalid_thresholds",
                "thresholds.suspicious must be greater than 0 and lower than thresholds.flagged.",
            ));
        }
        if self.tarpit.min_ms > self.tarpit.max_ms || self.tarpit.max_ms > 30_000 {
            return Err(ConfigError::new(
                "invalid_tarpit",
                "tarpit.min_ms must be <= tarpit.max_ms, and tarpit.max_ms must be <= 30000.",
            ));
        }
        let c = &self.containment;
        if !(60..=30 * 24 * 60 * 60).contains(&c.ttl_secs) {
            return Err(ConfigError::new(
                "invalid_containment",
                "containment.ttl_secs must be between 60 (one minute) and 2592000 (30 days).",
            ));
        }
        if c.max_entries < 10 || c.shadow_cache_bytes > 64 * 1024 * 1024 {
            return Err(ConfigError::new(
                "invalid_containment",
                "containment.max_entries must be at least 10 and containment.shadow_cache_bytes at most 67108864 (64 MiB).",
            ));
        }
        if let Some(bad) = c
            .allow
            .iter()
            .find(|r| crate::net::Cidr::parse(r).is_none())
        {
            return Err(ConfigError::new(
                "invalid_containment",
                format!(
                    "containment.allow holds `{}`, which is not an IP address or CIDR range.",
                    crate::normalize::sanitize(bad, 64)
                ),
            ));
        }
        let ci = &self.client_ip;
        if let Some(bad) = ci
            .trusted_proxies
            .iter()
            .chain(&ci.cloudflare_ranges)
            .find(|r| crate::net::Cidr::parse(r).is_none())
        {
            return Err(ConfigError::new(
                "invalid_client_ip",
                format!(
                    "client_ip holds `{}`, which is not an IP address or CIDR range.",
                    crate::normalize::sanitize(bad, 64)
                ),
            ));
        }
        if self.max_sessions < 100 {
            return Err(ConfigError::new(
                "invalid_max_sessions",
                "max_sessions must be at least 100.",
            ));
        }
        if self.behavior_window_secs == 0
            || self.enumeration_threshold == 0
            || self.auth_failure_threshold == 0
        {
            return Err(ConfigError::new(
                "invalid_behavior",
                "behavior_window_secs, enumeration_threshold and auth_failure_threshold must be greater than 0.",
            ));
        }
        Ok(())
    }
}
