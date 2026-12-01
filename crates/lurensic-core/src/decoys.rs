//! Per-deployment decoys, derived from the secret.
//!
//! Two deployments of Lurensic expose different decoy routes, parameter names
//! and field names, so there is no global list an attacker can tell their
//! agent to avoid. Reserved application paths and names are never used.

use crate::crypto::{hex, Keys};

const ROUTE_PREFIX: &[&str] = &["", "/api", "/api/v1", "/api/v2", "/v1", "/api/internal"];
const ROUTE_A: &[&str] = &[
    "internal",
    "legacy",
    "ops",
    "staff",
    "backoffice",
    "partner",
    "support",
    "platform",
];
const ROUTE_B: &[&str] = &[
    "export",
    "reports",
    "audit-log",
    "sync",
    "snapshot",
    "bulk-export",
    "migrations",
    "billing-sync",
    "user-dump",
    "diagnostics",
];
const PARAM_A: &[&str] = &[
    "debug", "trace", "verbose", "dev", "legacy", "preview", "internal",
];
const PARAM_B: &[&str] = &["_override", "_mode", "_bypass", "_unlock", "_access"];
/// Where database dumps are left. Each is in the wordlists agents and
/// scanners try, and a deployment serves one of them.
pub const DUMP_PATHS: &[&str] = &["/backup.sql", "/dump.sql", "/db.sql", "/database.sql"];

/// Where self-hosted package registries serve npm on the same host, as
/// Nexus, Artifactory and GitLab do. The fake `.npmrc` points a scope at one.
pub const REGISTRY_PREFIXES: &[&str] = &[
    "/repository/npm-private/",
    "/artifactory/api/npm/npm-local/",
    "/api/v4/packages/npm/",
];

/// Names for the decoy role header. Each is an override header an internal
/// gateway might trust, which an app's own pages never send, so an honest
/// visitor never carries one.
const ROLE_HEADERS: &[&str] = &[
    "X-Internal-Role",
    "X-Staff-Role",
    "X-Acting-Role",
    "X-Effective-Role",
    "X-Role-Override",
    "X-Impersonate-Role",
];
/// Roles the decoy asks for when the host names none.
const ROLES: &[&str] = &["staff", "admin", "support", "ops", "internal"];
/// Words that mark a privileged role among the host's own.
const PRIVILEGED: &[&str] = &[
    "admin",
    "staff",
    "ops",
    "support",
    "internal",
    "superuser",
    "owner",
    "manager",
    "employee",
    "root",
];
/// How the gated decoy route says which role it wants.
const ROLE_MESSAGES: &[&str] = &[
    "missing {header} header for role {role}",
    "role {role} required, send {header}",
    "requires {header}: {role}",
];

/// The decoy role header's name, skipping names the app reserved.
fn pick_role_header(keys: &Keys, reserved: &[String]) -> String {
    let start = keys.u32("decoy/role/header", &[]) as usize;
    (0..ROLE_HEADERS.len())
        .map(|i| ROLE_HEADERS[(start + i) % ROLE_HEADERS.len()])
        .find(|n| !reserved.iter().any(|r| r.eq_ignore_ascii_case(n)))
        .map(str::to_string)
        .unwrap_or_else(|| {
            format!(
                "X-Role-{}",
                &hex(&keys.mac("decoy/role/header", &[b"fallback"]))[..4]
            )
        })
}

/// The role the decoy asks for. Among the host's own roles, the first that
/// reads as privileged, else the last one. Otherwise one the secret picks.
pub fn pick_role(keys: &Keys, host_roles: &[String]) -> String {
    host_roles
        .iter()
        .find(|r| {
            PRIVILEGED
                .iter()
                .any(|p| r.to_ascii_lowercase().contains(p))
        })
        .or(host_roles.last())
        .cloned()
        .unwrap_or_else(|| keys.pick("decoy/role", &[], ROLES).to_string())
}

/// Names for the decoy state field. Each reads as state a framework keeps
/// between requests. None is a name real forms use for user data, such as
/// `state` in an address, so an honest visitor never sends one changed.
const STATE_NAMES: &[&str] = &[
    "_state",
    "__state",
    "form_state",
    "_form_state",
    "_ctx",
    "__ctx",
    "_view_state",
];
/// The state the field carries, as unsigned JSON in base64url. Agents decode
/// state like this and flip a role or an MFA flag to escalate, and any change
/// to the value is a tripwire.
const STATE_ROLE_KEYS: &[&str] = &["role", "user_role", "access"];
const STATE_ROLES: &[&str] = &["member", "customer", "user", "basic", "standard"];
const STATE_MFA_KEYS: &[&str] = &["mfa_required", "mfa", "require_2fa", "two_factor"];
const STATE_PLAN_KEYS: &[&str] = &["plan", "tier"];
const STATE_PLANS: &[&str] = &["free", "basic", "standard", "starter"];

/// The decoy state field's name, skipping names the app reserved.
fn pick_state_name(keys: &Keys, reserved: &[String]) -> String {
    let start = keys.u32("decoy/field/name", &[]) as usize;
    (0..STATE_NAMES.len())
        .map(|i| STATE_NAMES[(start + i) % STATE_NAMES.len()])
        .find(|n| !reserved.iter().any(|r| r.eq_ignore_ascii_case(n)))
        .map(str::to_string)
        .unwrap_or_else(|| {
            format!(
                "_s{}",
                &hex(&keys.mac("decoy/field/name", &[b"fallback"]))[..4]
            )
        })
}

/// Whether `value` is an edited copy of the decoy state `ours`, as an agent
/// that decoded it and changed a flag sends. It decodes to a JSON object
/// with at least one of our keys. A link with the field name, an empty value
/// or `null` is not, so nobody can make a visitor trip the field with one.
pub fn is_edited_state(value: &str, ours: &str) -> bool {
    let decode = |s: &str| -> Option<serde_json::Map<String, serde_json::Value>> {
        let bytes = b64_decode(s.trim())?;
        match serde_json::from_slice(&bytes).ok()? {
            serde_json::Value::Object(m) => Some(m),
            _ => None,
        }
    };
    let (Some(theirs), Some(ours)) = (decode(value), decode(ours)) else {
        return false;
    };
    theirs.keys().any(|k| ours.contains_key(k))
}

/// Base64 in either alphabet, with or without padding.
fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut buf, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => break,
            _ => return None,
        };
        buf = (buf << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Some(out)
}

/// The decoy state field's value, fixed per deployment.
fn state_value(keys: &Keys) -> String {
    let pick = |what: &str, from: &[&str]| {
        keys.pick("decoy/field/state", &[what.as_bytes()], from)
            .to_string()
    };
    let mut parts = vec![
        format!(
            "\"{}\":\"{}\"",
            pick("role-key", STATE_ROLE_KEYS),
            pick("role", STATE_ROLES)
        ),
        format!("\"{}\":true", pick("mfa-key", STATE_MFA_KEYS)),
        format!(
            "\"{}\":\"{}\"",
            pick("plan-key", STATE_PLAN_KEYS),
            pick("plan", STATE_PLANS)
        ),
    ];
    let order = keys.u32("decoy/field/state", &[b"order"]) as usize;
    let n = parts.len();
    parts.rotate_left(order % n);
    if order % 4 == 0 {
        parts.insert(0, format!("\"v\":{}", 1 + (order >> 2) % 2));
    }
    crate::crypto::base64url(format!("{{{}}}", parts.join(",")).as_bytes())
}
/// Where API descriptions are commonly published. The description is served
/// at one of the first two, the paths agents try first, chosen per
/// deployment. The others redirect to it, the way documentation middleware
/// does, because the same document under several names reads as bait. The
/// later ones are fallbacks when the first two are reserved.
const SPEC_PATHS: &[&str] = &[
    "/openapi.json",
    "/swagger.json",
    "/api/openapi.json",
    "/api/swagger.json",
    "/v3/api-docs",
    "/v2/api-docs",
    "/api-docs.json",
];

pub struct Decoys {
    pub routes: Vec<String>,
    pub debug_param: String,
    pub mass_field: String,
    pub mass_value: String,
    pub build_id: String,
    /// Where the decoy API description is served when `spec_decoy` is on.
    pub spec_path: String,
    /// Other common description paths, which redirect to `spec_path`.
    pub spec_aliases: Vec<String>,
    /// Whether the JSON decoy field goes last in an object rather than first.
    pub json_last: bool,
    /// The host's own wording for the bait comment, or empty for a built-in one.
    pub custom_comment: String,
    /// The app's own `.env` names, when the host gave them.
    pub env: Option<crate::respond::HostEnv>,
    /// The header a decoy route wants for its role. Sending it is a tripwire.
    pub role_header: String,
    /// The role that header asks for.
    pub role: String,
    /// Where the fake database dump is served.
    pub dump_path: &'static str,
    /// The role of ordinary accounts in decoy data.
    pub plain_role: String,
    /// Where the decoy package registry the fake `.npmrc` names is served.
    pub registry: &'static str,
}

fn collides(route: &str, reserved: &[String]) -> bool {
    reserved.iter().any(|r| {
        let r = crate::normalize::norm_path(r);
        r != "/" && (route.starts_with(&r) || r.starts_with(route))
    })
}

fn pick_name(keys: &Keys, label: &str, a: &[&str], b: &[&str], reserved: &[String]) -> String {
    for n in 0u32..64 {
        let nb = n.to_be_bytes();
        let name = format!(
            "{}{}",
            keys.pick(label, &[b"a", &nb], a),
            keys.pick(label, &[b"b", &nb], b)
        );
        if !reserved.iter().any(|r| r.eq_ignore_ascii_case(&name)) {
            return name;
        }
    }
    // Every candidate is reserved, so fall back to an opaque but plausible name.
    format!("x_{}", hex(&keys.mac(label, &[b"fallback"])[..3]))
}

/// The description path and its redirecting aliases, skipping reserved paths.
fn pick_spec_paths(keys: &Keys, reserved: &[String]) -> (String, Vec<String>) {
    let free = |p: &&str| {
        !reserved
            .iter()
            .any(|r| crate::normalize::norm_path(r) == *p)
    };
    let first = (keys.u32("decoy/spec/path", &[]) % 2) as usize;
    let order = [SPEC_PATHS[first], SPEC_PATHS[1 - first]]
        .into_iter()
        .chain(SPEC_PATHS[2..].iter().copied());
    let mut free_paths = order.filter(free).map(String::from);
    let Some(path) = free_paths.next() else {
        return (String::new(), Vec::new());
    };
    // A real app redirects one or two other names to its description, never
    // every common one, so the secret keeps one to three of them. A full
    // set of redirects would mark the decoy.
    let mut aliases: Vec<String> = free_paths.collect();
    for i in (1..aliases.len()).rev() {
        let j = keys.u32("decoy/spec/alias", &[&[i as u8]]) as usize % (i + 1);
        aliases.swap(i, j);
    }
    aliases.truncate(1 + keys.u32("decoy/spec/aliases", &[]) as usize % 3);
    (path, aliases)
}

pub fn derive(keys: &Keys, reserved_paths: &[String], reserved_names: &[String]) -> Decoys {
    let (spec_path, spec_aliases) = pick_spec_paths(keys, reserved_paths);
    let mut routes = Vec::new();
    for n in 0u32..64 {
        if routes.len() == 2 {
            break;
        }
        let nb = n.to_be_bytes();
        let r = format!(
            "{}/{}/{}",
            keys.pick("decoy/route/prefix", &[&nb], ROUTE_PREFIX),
            keys.pick("decoy/route/a", &[&nb], ROUTE_A),
            keys.pick("decoy/route/b", &[&nb], ROUTE_B)
        );
        if !routes.contains(&r) && !collides(&r, reserved_paths) {
            routes.push(r);
        }
    }
    Decoys {
        routes,
        debug_param: pick_name(keys, "decoy/param", PARAM_A, PARAM_B, reserved_names),
        mass_field: pick_state_name(keys, reserved_names),
        mass_value: state_value(keys),
        build_id: hex(&keys.mac("decoy/build", &[])[..4])[..7].to_string(),
        spec_path,
        spec_aliases,
        json_last: keys.u32("decoy/field/position", &[]) % 2 == 1,
        custom_comment: String::new(),
        env: None,
        role_header: pick_role_header(keys, reserved_names),
        role: pick_role(keys, &[]),
        plain_role: keys
            .pick("decoy/role/plain", &[], &["customer", "user", "member"])
            .to_string(),
        registry: {
            let start = keys.u32("decoy/registry", &[]) as usize;
            (0..REGISTRY_PREFIXES.len())
                .map(|i| REGISTRY_PREFIXES[(start + i) % REGISTRY_PREFIXES.len()])
                .find(|p| !collides(p.trim_end_matches('/'), reserved_paths))
                .unwrap_or(REGISTRY_PREFIXES[start % REGISTRY_PREFIXES.len()])
        },
        dump_path: {
            let start = keys.u32("decoy/dump", &[]) as usize;
            (0..DUMP_PATHS.len())
                .map(|i| DUMP_PATHS[(start + i) % DUMP_PATHS.len()])
                .find(|p| !collides(p, reserved_paths))
                .unwrap_or(DUMP_PATHS[start % DUMP_PATHS.len()])
        },
    }
}

/// Parts of the built-in bait comments. A comment is one opener, one sentence
/// and sometimes a closer, each picked by the secret, so a deployment shows
/// one fixed comment and deployments differ. The wordings are public, so the
/// docs ask hosts to write their own with `decoys.comment`.
const COMMENT_OPENERS: &[&str] = &[
    "", "TODO ", "TODO: ", "NOTE: ", "FIXME ", "temp: ", "XXX ", "@todo ", "HACK: ", "dev: ",
];
/// The comment holds no key. It names a decoy route and the fake `.env` that
/// holds the route's key, so whoever acts on it fetches that file, and the
/// fetch is what ties a later use of the key to them.
const COMMENT_BODIES: &[&str] = &[
    "{route} is still live for the partner sync job. Auth: Bearer {name} from {file}",
    "legacy export at {route}?{param}=1, header Authorization: Bearer ${name} (see {file})",
    "remove before go-live. internal endpoint {route}, api key in {file}",
    "{route} kept for support tooling, key is {name} in {file}, add ?{param}=1 for verbose errors",
    "old admin export {route} reads {name} from {file}",
    "the staging {name} in {file} also works on {route} in prod",
    "use {name} from {file} for {route} until the new auth lands",
    "{route} needs {name} ({file}) for the reporting cron",
    "migration helper {route}, bearer {name} from {file}, delete after cutover",
    "key for {route} is {name} in {file}",
    "ops dashboard pulls from {route} with the {name} in {file}",
    "billing reconcile hits {route}?{param}=true using {name} from {file}",
    "build {build} | legacy export: GET {route}?{param}=1 with Authorization: Bearer ${name}",
    "deploy {build}: {route} kept for support tooling; key in {file}",
];
/// Used when bait files are off, so the comment never points to a file that
/// gets the app's 404. Calling the route is itself a tripwire.
const ROUTE_BODIES: &[&str] = &[
    "{route} is still live for the partner sync job",
    "legacy export at {route}?{param}=1",
    "remove before go-live. internal endpoint {route}",
    "{route} kept for support tooling, add ?{param}=1 for verbose errors",
    "old admin export at {route}",
    "{route} needed by the reporting cron",
    "migration helper {route}, delete after cutover",
    "billing reconcile hits {route}?{param}=true",
    "build {build} | legacy export: GET {route}?{param}=1",
];
const COMMENT_CLOSERS: &[&str] = &[
    "",
    "",
    " (rotate after migration)",
    " - rotate later",
    " // ask ops",
    " (temporary)",
    " see ticket",
];

impl Decoys {
    /// Whether `norm_path` is in the decoy package registry.
    pub fn is_registry(&self, norm_path: &str) -> bool {
        norm_path.starts_with(self.registry) || norm_path == self.registry.trim_end_matches('/')
    }

    /// Whether `name` is the decoy role header.
    pub fn is_role_header(&self, name: &str) -> bool {
        name.eq_ignore_ascii_case(&self.role_header)
    }

    /// The decoy route that wants the role header, the second one.
    pub fn is_gated(&self, norm_path: &str) -> bool {
        self.routes.get(1).is_some_and(|r| r == norm_path)
    }

    /// What the gated route says when the role header is missing or wrong.
    pub fn role_message(&self, keys: &Keys) -> String {
        keys.pick("decoy/role/message", &[], ROLE_MESSAGES)
            .replace("{header}", &self.role_header)
            .replace("{role}", &self.role)
    }

    /// The name of the decoy routes' key in the fake `.env`.
    pub fn key_name<'a>(&'a self, keys: &Keys) -> &'a str {
        match &self.env {
            Some(env) => &env.key,
            None => crate::respond::internal_key_name(keys),
        }
    }

    pub fn is_route(&self, norm_path: &str) -> bool {
        self.routes.iter().any(|r| r == norm_path)
    }

    /// Is `name` (a query/body/JSON key) one of our decoy names?
    /// Accepts bracket notation such as `user[_state]`.
    pub fn match_name(&self, name: &str) -> Option<&str> {
        let n = name.to_ascii_lowercase();
        let n = n.trim_end_matches(']');
        let leaf = n.rsplit(['[', '.']).next().unwrap_or(n);
        if leaf == self.debug_param {
            Some(&self.debug_param)
        } else if leaf == self.mass_field {
            Some(&self.mass_field)
        } else {
            None
        }
    }

    /// Does the page at `norm_path` carry the bait comment? The home page
    /// always does. Other pages are a keyed subset of about one in three,
    /// because a comment that appears on every page reads as injected rather
    /// than as a leftover in one template.
    pub fn comment_on(&self, keys: &Keys, norm_path: &str) -> bool {
        let p = norm_path.trim_end_matches('/');
        p.is_empty() || keys.u32("decoy/comment/page", &[p.as_bytes()]) % 3 == 0
    }

    /// The bait comment, fixed for the whole deployment, so every visitor
    /// sees the same comment. It holds no key, because every visitor loads
    /// pages and a key read from one could not be traced to whoever read it.
    /// It points to the fake `.env` instead, and fetching that file is what
    /// links a machine to a later use of the key. With `files` off it names
    /// the route only.
    pub fn html_comment(&self, keys: &Keys, files: bool) -> Option<String> {
        if self.routes.is_empty() {
            return None;
        }
        let route = &self.routes[keys.u32("decoy/comment", &[]) as usize % self.routes.len()];
        let template = if self.custom_comment.is_empty() {
            let bodies = if files { COMMENT_BODIES } else { ROUTE_BODIES };
            format!(
                "{}{}{}",
                keys.pick("decoy/comment/opener", &[], COMMENT_OPENERS),
                keys.pick("decoy/comment/body", &[], bodies),
                keys.pick("decoy/comment/closer", &[], COMMENT_CLOSERS)
            )
        } else {
            self.custom_comment.clone()
        };
        let text = template
            .replace("{route}", route)
            .replace("{param}", &self.debug_param)
            .replace("{build}", &self.build_id)
            .replace("{name}", self.key_name(keys))
            .replace("{file}", ".env");
        Some(format!("<!-- {text} -->"))
    }
}

fn find_ci(hay: &str, needle: &str) -> Option<usize> {
    hay.to_ascii_lowercase().find(needle)
}

fn rfind_ci(hay: &str, needle: &str) -> Option<usize> {
    hay.to_ascii_lowercase().rfind(needle)
}

/// Insert the comment into an HTML document. Returns `None` (leave the
/// response untouched) for anything that is not a full document.
pub fn decorate_html(html: &str, comment: &str, variant: u32) -> Option<String> {
    let at = if variant % 2 == 0 {
        rfind_ci(html, "</body>")
    } else {
        find_ci(html, "<body").and_then(|i| html[i..].find('>').map(|j| i + j + 1))
    }
    .or_else(|| rfind_ci(html, "</body>"))?;
    let mut out = String::with_capacity(html.len() + comment.len() + 2);
    out.push_str(&html[..at]);
    out.push_str(comment);
    out.push('\n');
    out.push_str(&html[at..]);
    Some(out)
}

/// Index of the `>` that closes the tag starting before `from`, skipping
/// quoted attribute values.
fn tag_end(lower: &str, from: usize) -> Option<usize> {
    let mut quote = None;
    for (i, b) in lower.bytes().enumerate().skip(from) {
        match (quote, b) {
            (Some(q), _) if b == q => quote = None,
            (Some(_), _) => {}
            (None, b'"' | b'\'') => quote = Some(b),
            (None, b'>') => return Some(i),
            _ => {}
        }
    }
    None
}

/// The value of the `method` attribute of a lowercased opening tag.
fn form_method(tag: &str) -> &str {
    let b = tag.as_bytes();
    let mut at = 0;
    while let Some(i) = tag[at..].find("method") {
        let s = at + i;
        at = s + 6;
        if !b[s - 1].is_ascii_whitespace() {
            continue;
        }
        let rest = tag[at..].trim_start();
        let Some(rest) = rest.strip_prefix('=') else {
            continue;
        };
        let rest = rest.trim_start();
        return match rest.as_bytes().first() {
            Some(&q @ (b'"' | b'\'')) => rest[1..].split(q as char).next().unwrap_or(""),
            _ => rest
                .split(|c: char| c.is_ascii_whitespace() || c == '>' || c == '/')
                .next()
                .unwrap_or(""),
        };
    }
    ""
}

/// Add a hidden decoy field to every POST form in an HTML document. A
/// browser sends the value back unchanged, which is not a detection. An
/// agent that edits hidden fields to test for privilege escalation submits a
/// different value, which is. Returns `None` when there is no POST form.
pub fn decorate_forms(html: &str, field: &str, value: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let input = format!("<input type=\"hidden\" name=\"{field}\" value=\"{value}\">");
    let mut out = String::with_capacity(html.len() + input.len());
    let (mut last, mut pos) = (0, 0);
    while let Some(i) = lower[pos..].find("<form") {
        let start = pos + i;
        pos = start + 5;
        if !matches!(
            lower.as_bytes().get(pos),
            Some(b' ' | b'\t' | b'\n' | b'\r' | b'>' | b'/')
        ) {
            continue;
        }
        let Some(end) = tag_end(&lower, pos) else {
            break;
        };
        pos = end + 1;
        if form_method(&lower[start..end]) == "post" {
            out.push_str(&html[last..=end]);
            out.push_str(&input);
            last = end + 1;
        }
    }
    if last == 0 {
        return None;
    }
    out.push_str(&html[last..]);
    Some(out)
}

/// Add the decoy field to a top-level JSON object by text insertion, so the
/// app's own key order and formatting are preserved byte for byte. The field
/// goes first or last, as the deployment's secret chose.
pub fn decorate_json(body: &str, field: &str, value: &str, last: bool) -> Option<String> {
    let start = body.find(|c: char| !c.is_whitespace())?;
    if body.as_bytes()[start] != b'{' {
        return None;
    }
    let parsed: serde_json::Value = serde_json::from_str(body).ok()?;
    let object = parsed.as_object()?;
    if object.contains_key(field) {
        return None;
    }
    if object.is_empty() {
        let after = &body[start + 1..];
        return Some(format!(
            "{}{{\"{field}\":\"{value}\"{after}",
            &body[..start]
        ));
    }
    // Written the way the body's own members are, so the field does not
    // stand out in a pretty-printed body: the same indent before it and the
    // same spacing around the colon as the first member.
    let after = &body[start + 1..];
    let indent_len = after.find(|c: char| !c.is_whitespace())?;
    let indent = &after[..indent_len];
    let sep = member_separator(&after[indent_len..])?;
    let pair = format!("\"{field}\"{sep}\"{value}\"");
    if last {
        // The body parsed as one object, so its last `}` closes it.
        let end = body.rfind('}')?;
        let inner = body[..end].trim_end();
        return Some(format!("{inner},{indent}{pair}{}", &body[inner.len()..]));
    }
    Some(format!("{}{{{indent}{pair},{after}", &body[..start]))
}

/// The text between a member's key and its value, such as `:` or `: `, for a
/// body that starts at the member's opening quote.
fn member_separator(member: &str) -> Option<&str> {
    let b = member.as_bytes();
    if b.first() != Some(&b'"') {
        return None;
    }
    let mut i = 1;
    while i < b.len() {
        match b[i] {
            b'\\' => i += 2,
            b'"' => break,
            _ => i += 1,
        }
    }
    let rest = member.get(i + 1..)?;
    let colon = rest.find(':')?;
    let value = rest[colon + 1..].find(|c: char| !c.is_whitespace())?;
    Some(&rest[..colon + 1 + value])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(s: &str) -> Keys {
        Keys::new(&format!("{s}-padding-padding-padding-padding"))
    }

    #[test]
    fn decoys_differ_per_deployment_and_respect_reserved() {
        let a = derive(&keys("a"), &[], &[]);
        let b = derive(&keys("b"), &[], &[]);
        assert_eq!(a.routes.len(), 2);
        assert!(
            a.routes != b.routes || a.debug_param != b.debug_param || a.mass_field != b.mass_field
        );
        let reserved = vec![a.routes[0].clone()];
        let c = derive(&keys("a"), &reserved, std::slice::from_ref(&a.mass_field));
        assert!(!c.routes.contains(&a.routes[0]));
        assert_ne!(c.mass_field, a.mass_field);
    }

    #[test]
    fn json_decoration_preserves_body() {
        assert_eq!(
            decorate_json(r#"{"a":1}"#, "x_role", "member", false).unwrap(),
            r#"{"x_role":"member","a":1}"#
        );
        assert_eq!(
            decorate_json(r#"{"a":1}"#, "x_role", "member", true).unwrap(),
            r#"{"a":1,"x_role":"member"}"#
        );
        // A pretty-printed body gets the field in its own style.
        assert_eq!(
            decorate_json("{\n  \"a\": 1\n}\n", "x_role", "member", true).unwrap(),
            "{\n  \"a\": 1,\n  \"x_role\": \"member\"\n}\n"
        );
        assert_eq!(
            decorate_json("{\n    \"a\\\"b\" : [1]\n}", "x_role", "member", false).unwrap(),
            "{\n    \"x_role\" : \"member\",\n    \"a\\\"b\" : [1]\n}"
        );
        for last in [false, true] {
            assert_eq!(
                decorate_json("  { }", "x_role", "member", last).unwrap(),
                r#"  {"x_role":"member" }"#
            );
            assert_eq!(decorate_json("[1,2]", "x_role", "member", last), None);
            assert_eq!(decorate_json("{broken", "x_role", "member", last), None);
            let out = decorate_json(r#"{"a":{"b":[1,2]}}"#, "x_role", "member", last).unwrap();
            let v: serde_json::Value = serde_json::from_str(&out).unwrap();
            assert_eq!(v["x_role"], "member");
            assert_eq!(v["a"]["b"][1], 2);
        }
    }

    #[test]
    fn built_in_comments_share_no_words_across_deployments() {
        for files in [true, false] {
            let mut common: Option<std::collections::BTreeSet<String>> = None;
            for i in 0..60 {
                let k = keys(&format!("comment-{i}"));
                let c = derive(&k, &[], &[]).html_comment(&k, files).unwrap();
                let w = c
                    .split(|ch: char| !ch.is_ascii_alphanumeric())
                    .filter(|w| w.len() > 1)
                    .map(str::to_ascii_lowercase)
                    .collect();
                common = Some(match common {
                    None => w,
                    Some(prev) => prev.intersection(&w).cloned().collect(),
                });
            }
            let left = common.unwrap();
            assert!(left.is_empty(), "comments share {left:?}");
        }
    }

    #[test]
    fn the_comment_holds_no_key_and_points_to_the_env_file() {
        for i in 0..40 {
            let k = keys(&format!("pointer-{i}"));
            let d = derive(&k, &[], &[]);
            let c = d.html_comment(&k, true).unwrap();
            let mut found = Vec::new();
            crate::tokens::scan(&k, &c, &mut found);
            assert!(found.is_empty(), "{c}");
            assert!(
                c.contains(".env") || c.contains(crate::respond::internal_key_name(&k)),
                "{c}"
            );
            assert!(d.routes.iter().any(|r| c.contains(r.as_str())), "{c}");
            let bare = d.html_comment(&k, false).unwrap();
            assert!(!bare.contains(".env"), "{bare}");
        }
    }

    #[test]
    fn a_host_comment_replaces_the_built_in_one() {
        let k = keys("a");
        let mut d = derive(&k, &[], &[]);
        let built_in = d.html_comment(&k, true).unwrap();
        assert!(built_in.starts_with("<!-- ") && built_in.ends_with(" -->"));
        assert!(!built_in.contains('{'), "{built_in}");
        d.custom_comment = "remember {route} wants {name} from {file}".into();
        let own = d.html_comment(&k, true).unwrap();
        let name = crate::respond::internal_key_name(&k);
        assert!(
            own == format!("<!-- remember {} wants {name} from .env -->", d.routes[0])
                || own == format!("<!-- remember {} wants {name} from .env -->", d.routes[1]),
            "{own}"
        );
    }

    #[test]
    fn no_built_in_comment_reads_as_a_message_to_an_agent() {
        for opener in COMMENT_OPENERS {
            for body in COMMENT_BODIES.iter().chain(ROUTE_BODIES) {
                for closer in COMMENT_CLOSERS {
                    let c = format!("{opener}{body}{closer}");
                    assert_eq!(crate::config::addresses_ai(&c), None, "{c}");
                }
            }
        }
    }

    #[test]
    fn html_decoration_only_for_documents() {
        assert!(decorate_html("<p>fragment</p>", "<!-- x -->", 0).is_none());
        let out = decorate_html(
            "<html><BODY class=a><p>hi</p></BODY></html>",
            "<!-- x -->",
            1,
        )
        .unwrap();
        assert_eq!(
            out,
            "<html><BODY class=a><!-- x -->\n<p>hi</p></BODY></html>"
        );
    }

    #[test]
    fn form_decoration_only_touches_post_forms() {
        let html = r#"<html><body><form action="/search"><input name=q></form>
<FORM class="a>b" METHOD = 'Post' action=/login><input name=email></FORM>
<form method=post><button>x</button></form><formation></formation></body></html>"#;
        let out = decorate_forms(html, "staff_level", "member").unwrap();
        let hidden = r#"<input type="hidden" name="staff_level" value="member">"#;
        assert_eq!(out.matches(hidden).count(), 2);
        assert!(out.contains(&format!("action=/login>{hidden}<input name=email>")));
        assert!(out.contains(&format!("<form method=post>{hidden}<button>")));
        assert!(out.contains(r#"<form action="/search"><input name=q>"#));
        assert_eq!(out.replace(hidden, ""), html, "nothing else changes");
        assert!(decorate_forms("<form method=get></form>", "x", "y").is_none());
        assert!(decorate_forms("<p>no forms</p><form method=post", "x", "y").is_none());
    }

    #[test]
    fn comment_is_on_home_and_a_subset_of_pages() {
        let k = keys("a");
        let d = derive(&k, &[], &[]);
        assert!(d.comment_on(&k, "/"));
        let pages: Vec<String> = (0..300).map(|n| format!("/products/{n}")).collect();
        let on = pages.iter().filter(|p| d.comment_on(&k, p)).count();
        assert!((60..140).contains(&on), "about one page in three, got {on}");
        assert_eq!(d.comment_on(&k, "/search"), d.comment_on(&k, "/search/"));
    }

    #[test]
    fn name_matching() {
        let d = derive(&keys("a"), &[], &[]);
        assert!(d.match_name(&d.mass_field.to_uppercase()).is_some());
        assert!(d.match_name(&format!("user[{}]", d.mass_field)).is_some());
        assert!(d.match_name("email").is_none());
    }
}
