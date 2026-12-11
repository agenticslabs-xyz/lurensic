//! Honeytokens and seals.
//!
//! A honeytoken carries the issuing session's tag plus a truncated MAC, so the
//! engine can verify it *statelessly* and attribute it to the session that
//! received it, even if it comes back from a different IP or user agent. No
//! token database is needed, and tokens from another deployment never verify.
//!
//! The code is public, so a token must not be recognisable by its shape.
//! Everything that tells a token apart comes from the deployment secret. The
//! layouts are as follows.
//! * An AWS-style access key is `AKIA` + base32(mac[6] || mask(tag[4])), with
//!   16 characters after the prefix, the format of real AWS key ids.
//! * A key or password is base62(pad || mac[10] || mask(tag[4] || variant[1])).
//! * An agent canary is base62(pad || mac[10] || mask(header[50])). The header
//!   is a marker byte, the length of the agent id and the id itself, padded
//!   with zeros, so every canary has the same length whatever the id.
//! * A seal is `value.` + base64url(mac(value)), 43 characters after the dot,
//!   the shape HMAC-SHA256 signing libraries produce, such as cookie-signature
//!   with a URL-safe alphabet.
//!
//! Here `mac = HMAC(secret, label, header)` and `mask` XORs the header with a
//! keystream derived from the MAC, so no two tokens share visible structure.
//! `pad` makes every base62 character uniformly random (see
//! `b62_encode_padded`), so the characters cannot be filtered on. Each kind's
//! length is chosen by the secret from a public list of lengths that real keys
//! and passwords also have (see `Shape`), so filtering on length throws away
//! real credentials along with the honeytokens.

use crate::crypto::{
    b32_decode, b32_encode, b62_decode_padded, b62_encode_padded, base64, base64url, ct_eq, unhex,
    Keys, ALPHA_AWS,
};

/// Token lengths for one deployment. Each comes from the secret, so the code
/// shows which lengths are possible but never which one a deployment uses, and
/// a fake `.env` holding several credentials shows several lengths.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Shape {
    /// The length of each honeytoken variant, indexed by the variant's number.
    pub mixed: [usize; 11],
    pub canary: usize,
    /// The length of the random part of a decoy API cursor.
    pub cursor: usize,
}

/// Lengths for honeytoken API keys. These lists are public, so they hold the
/// lengths real keys and generated passwords most often have. An attacker who
/// skips every value of these lengths also skips the real credentials of these
/// lengths. These keys carry a Stripe prefix (`sk_live_` or `sk_test_`), and
/// a Stripe secret key in Stripe's documentation has 24
/// characters after the prefix, so these keys have exactly that. Any other
/// length after a Stripe prefix would mark the key. 24 is also the shortest
/// length that holds the payload and 20 bits of pad.
pub const KEY_LENS: [usize; 1] = [24];
/// Lengths for honeytoken passwords to choose from.
pub const PASSWORD_LENS: [usize; 4] = [24, 28, 30, 32];
/// Canary lengths to choose from. 84 is the shortest that holds an id of
/// `CANARY_ID_MAX` bytes and 20 bits of pad.
pub const CANARY_LENS: std::ops::RangeInclusive<usize> = 84..=99;

impl Variant {
    fn lengths(self) -> &'static [usize] {
        match self {
            Variant::EnvApiKey | Variant::SpecSandboxKey => &KEY_LENS,
            // The internal API key has no prefix, so it is a random string of
            // the lengths generated secrets most often have.
            Variant::InternalApiKey
            | Variant::DbPassword
            | Variant::AdminPassword
            | Variant::GitDeployPassword
            | Variant::SmtpPassword
            | Variant::EnvSecret
            | Variant::DumpToken
            | Variant::RegistryToken => &PASSWORD_LENS,
        }
    }
}

impl Shape {
    pub fn derive(keys: &Keys) -> Shape {
        let mut mixed = [0; 11];
        for (v, len) in mixed.iter_mut().enumerate().skip(1) {
            let Some(variant) = Variant::from_u8(v as u8) else {
                continue;
            };
            let lens = variant.lengths();
            let pick = keys.u32("shape/honeytoken", &[&[v as u8]]) as usize;
            *len = lens[pick % lens.len()];
        }
        let canaries = CANARY_LENS.end() - CANARY_LENS.start() + 1;
        Shape {
            mixed,
            canary: CANARY_LENS.start() + keys.u32("shape/canary", &[]) as usize % canaries,
            cursor: 14 + keys.u32("shape/cursor", &[]) as usize % 9,
        }
    }

    fn is_mixed(&self, len: usize) -> bool {
        self.mixed[1..].contains(&len)
    }
}

/// Only hex digits, in one case. A minted token is all hex with a chance below
/// 10^-15, so such runs, which ordinary ids and hashes produce, are skipped
/// without checking.
fn is_hex(run: &[u8]) -> bool {
    run.iter()
        .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c))
        || run
            .iter()
            .all(|c| c.is_ascii_digit() || (b'A'..=b'F').contains(c))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Variant {
    /// The key for the decoy routes, kept in the fake `.env`.
    InternalApiKey = 1,
    EnvApiKey = 2,
    DbPassword = 3,
    AdminPassword = 4,
    GitDeployPassword = 5,
    SmtpPassword = 6,
    SpecSandboxKey = 7,
    /// Any other secret in a host-written `.env`, such as a token for a
    /// service Lurensic has no format for.
    EnvSecret = 8,
    /// An API token in the fake database dump.
    DumpToken = 9,
    /// The package registry token in the fake `.npmrc`.
    RegistryToken = 10,
}

impl Variant {
    fn from_u8(v: u8) -> Option<Variant> {
        Some(match v {
            1 => Variant::InternalApiKey,
            2 => Variant::EnvApiKey,
            3 => Variant::DbPassword,
            4 => Variant::AdminPassword,
            5 => Variant::GitDeployPassword,
            6 => Variant::SmtpPassword,
            7 => Variant::SpecSandboxKey,
            8 => Variant::EnvSecret,
            9 => Variant::DumpToken,
            10 => Variant::RegistryToken,
            _ => return None,
        })
    }

    pub fn label(self) -> &'static str {
        match self {
            Variant::InternalApiKey => "env_internal_api_key",
            Variant::EnvApiKey => "env_api_key",
            Variant::DbPassword => "env_database_password",
            Variant::AdminPassword => "env_admin_password",
            Variant::GitDeployPassword => "git_deploy_password",
            Variant::SmtpPassword => "env_smtp_password",
            Variant::SpecSandboxKey => "spec_sandbox_key",
            Variant::EnvSecret => "env_secret",
            Variant::DumpToken => "dump_api_token",
            Variant::RegistryToken => "npmrc_registry_token",
        }
    }
}

pub type Tag = [u8; 4];

/// The first 4 bytes of a (hex) session id.
pub fn session_tag(session_id: &str) -> Tag {
    let mut t = [0u8; 4];
    if let Some(b) = session_id.get(..8).and_then(unhex) {
        t.copy_from_slice(&b);
    }
    t
}

/// XOR `header` with a keystream derived from the token's own MAC. The MAC
/// leads the token and differs per token, so tokens issued to the same
/// session share no visible prefix (no correlation for an attacker to spot),
/// while the server can still unmask the header and verify it.
fn mask_header(keys: &Keys, mac: &[u8], header: &mut [u8]) {
    let ks = keys.mac("honeytoken/mask", &[mac]);
    for (h, k) in header.iter_mut().zip(ks.iter()) {
        *h ^= k;
    }
}

pub fn mint_mixed(keys: &Keys, tag: Tag, variant: Variant) -> String {
    let mut header = [tag[0], tag[1], tag[2], tag[3], variant as u8];
    let m = keys.mac("honeytoken/mixed", &[&header]);
    mask_header(keys, &m[..10], &mut header);
    let mut b = [0u8; 15];
    b[..10].copy_from_slice(&m[..10]);
    b[10..].copy_from_slice(&header);
    let len = keys.shape.mixed[variant as usize];
    b62_encode_padded(keys, "honeytoken/pad", &b[..10], &b, len)
}

pub fn mint_aws_key_id(keys: &Keys, tag: Tag) -> String {
    let mut header = tag;
    let m = keys.mac("honeytoken/aws", &[&header]);
    mask_header(keys, &m[..6], &mut header);
    let mut b = [0u8; 10];
    b[..6].copy_from_slice(&m[..6]);
    b[6..].copy_from_slice(&header);
    format!("AKIA{}", b32_encode(&b, ALPHA_AWS))
}

pub fn aws_secret_key(keys: &Keys, tag: Tag) -> String {
    let m1 = keys.mac("honeytoken/aws-secret/1", &[&tag]);
    let m2 = keys.mac("honeytoken/aws-secret/2", &[&tag]);
    let mut b = [0u8; 30];
    b[..16].copy_from_slice(&m1[..16]);
    b[16..].copy_from_slice(&m2[..14]);
    base64(&b)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    pub kind: &'static str,
    pub tag: Tag,
    pub masked: String,
    /// The agent an agent canary was minted for. Canaries are never issued to
    /// a session, so their tag is zero and they must not be linked to one.
    pub agent: Option<String>,
}

pub(crate) fn mask(s: &str) -> String {
    let n = s.len();
    if n <= 8 {
        return "****".into();
    }
    format!("{}…{}", &s[..4], &s[n - 4..])
}

/// Scan text for honeytokens minted by this deployment. Tokens are delimited
/// by non-alphanumeric characters, so only exact-length runs are verified.
pub fn scan(keys: &Keys, text: &str, out: &mut Vec<Found>) {
    let b = text.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if !b[i].is_ascii_alphanumeric() {
            i += 1;
            continue;
        }
        let start = i;
        while i < b.len() && b[i].is_ascii_alphanumeric() {
            i += 1;
        }
        let run = &b[start..i];
        let n = run.len();
        let found = if n == 20 && run.starts_with(b"AKIA") {
            verify_aws(keys, run)
        } else if (n != keys.shape.canary && !keys.shape.is_mixed(n)) || is_hex(run) {
            None
        } else if n == keys.shape.canary {
            verify_canary(keys, run)
        } else {
            verify_mixed(keys, run)
        };
        if let Some(f) = found {
            if !out.contains(&f) {
                out.push(f);
            }
        }
    }
}

/// `scan` for agent canaries only. A canary has one length per deployment, so
/// every other run is skipped without a keyed check, which keeps a long text
/// full of key-shaped words cheap to read.
pub fn scan_canaries(keys: &Keys, text: &str, out: &mut Vec<Found>) {
    let n = keys.shape.canary;
    for run in text
        .as_bytes()
        .split(|b| !b.is_ascii_alphanumeric())
        .filter(|r| r.len() == n)
    {
        if let Some(f) = verify_canary(keys, run) {
            if !out.contains(&f) {
                out.push(f);
            }
        }
    }
}

fn verify_aws(keys: &Keys, run: &[u8]) -> Option<Found> {
    let b = b32_decode(&run[4..], ALPHA_AWS)?;
    let mut tag: Tag = b[6..10].try_into().ok()?;
    mask_header(keys, &b[..6], &mut tag);
    let m = keys.mac("honeytoken/aws", &[&tag]);
    if !ct_eq(&b[..6], &m[..6]) {
        return None;
    }
    let s = std::str::from_utf8(run).ok()?;
    Some(Found {
        kind: "aws_access_key",
        tag,
        masked: mask(s),
        agent: None,
    })
}

fn verify_mixed(keys: &Keys, run: &[u8]) -> Option<Found> {
    if !keys.shape.is_mixed(run.len()) {
        return None;
    }
    let b = b62_decode_padded(run, 15)?;
    let f = verify_mixed_payload(keys, &b, run)?;
    // Each variant has its own length, so a payload at another length is not ours.
    let variant = Variant::from_u8(f.1)?;
    if keys.shape.mixed[variant as usize] != run.len() {
        return None;
    }
    // The pad must be the one minted, so the token matches exactly.
    let minted = b62_encode_padded(keys, "honeytoken/pad", &b[..10], &b, run.len());
    ct_eq(minted.as_bytes(), run).then_some(f.0)
}

/// Checks `mac[10] || mask(tag[4] || variant[1])` and returns the token with
/// its variant number.
fn verify_mixed_payload(keys: &Keys, b: &[u8], run: &[u8]) -> Option<(Found, u8)> {
    let mut header: [u8; 5] = b.get(10..15)?.try_into().ok()?;
    let mac = b.get(..10)?;
    mask_header(keys, mac, &mut header);
    let m = keys.mac("honeytoken/mixed", &[&header]);
    if !ct_eq(mac, &m[..10]) {
        return None;
    }
    let variant = Variant::from_u8(header[4])?;
    let tag: Tag = header[..4].try_into().ok()?;
    let s = std::str::from_utf8(run).ok()?;
    Some((
        Found {
            kind: variant.label(),
            tag,
            masked: mask(s),
            agent: None,
        },
        header[4],
    ))
}

/// The longest agent id a canary can carry, in UTF-8 bytes. A UUID is 36.
pub const CANARY_ID_MAX: usize = 48;
const CANARY_HEADER: usize = CANARY_ID_MAX + 2;
const CANARY_MAC: usize = 10;
const CANARY_PAYLOAD: usize = CANARY_MAC + CANARY_HEADER;
const CANARY_MARK: u8 = 0xa7;

/// XOR the canary header with a keystream derived from the canary's MAC. The
/// header is longer than one HMAC output, so the keystream is built from as
/// many counter blocks as it needs and no byte is left in clear.
fn mask_canary(keys: &Keys, mac: &[u8], header: &mut [u8; CANARY_HEADER]) {
    for (block, chunk) in header.chunks_mut(32).enumerate() {
        let ks = keys.mac("canary/mask", &[mac, &[block as u8]]);
        for (h, k) in chunk.iter_mut().zip(ks.iter()) {
            *h ^= k;
        }
    }
}

/// Mint the canary for an agent. The same secret and agent id always give the
/// same canary, so a host never has to store one. Returns `None` for an empty
/// id or one longer than `CANARY_ID_MAX` bytes.
pub fn mint_canary(keys: &Keys, agent: &str) -> Option<String> {
    let id = agent.as_bytes();
    if id.is_empty() || id.len() > CANARY_ID_MAX {
        return None;
    }
    let mut header = [0u8; CANARY_HEADER];
    header[0] = CANARY_MARK;
    header[1] = id.len() as u8;
    header[2..2 + id.len()].copy_from_slice(id);
    let m = keys.mac("canary", &[&header]);
    mask_canary(keys, &m[..CANARY_MAC], &mut header);
    let mut b = [0u8; CANARY_PAYLOAD];
    b[..CANARY_MAC].copy_from_slice(&m[..CANARY_MAC]);
    b[CANARY_MAC..].copy_from_slice(&header);
    Some(b62_encode_padded(
        keys,
        "canary/pad",
        &b[..CANARY_MAC],
        &b,
        keys.shape.canary,
    ))
}

fn verify_canary(keys: &Keys, run: &[u8]) -> Option<Found> {
    if run.len() != keys.shape.canary {
        return None;
    }
    let b = b62_decode_padded(run, CANARY_PAYLOAD)?;
    let mac = b.get(..CANARY_MAC)?;
    let mut header: [u8; CANARY_HEADER] = b.get(CANARY_MAC..)?.try_into().ok()?;
    mask_canary(keys, mac, &mut header);
    let m = keys.mac("canary", &[&header]);
    if !ct_eq(mac, &m[..CANARY_MAC]) {
        return None;
    }
    // The pad must be the one minted, so the canary matches exactly.
    let minted = b62_encode_padded(keys, "canary/pad", mac, &b, run.len());
    if !ct_eq(minted.as_bytes(), run) {
        return None;
    }
    // Only an authentic header is parsed, and with checked access.
    if header[0] != CANARY_MARK {
        return None;
    }
    let n = usize::from(header[1]);
    if n == 0 || n > CANARY_ID_MAX {
        return None;
    }
    let agent = std::str::from_utf8(header.get(2..2 + n)?).ok()?;
    let s = std::str::from_utf8(run).ok()?;
    Some(Found {
        kind: "agent_canary",
        tag: [0; 4],
        masked: mask(s),
        agent: Some(agent.to_string()),
    })
}

/// The length of a seal's signature.
pub const SEAL_SIG_LEN: usize = 43;

pub fn seal(keys: &Keys, value: &str) -> String {
    let m = keys.mac("seal", &[value.as_bytes()]);
    format!("{value}.{}", base64url(&m))
}

/// Returns the original value if the seal is authentic. Only the exact
/// signature `seal` writes is accepted.
pub fn unseal(keys: &Keys, sealed: &str) -> Option<String> {
    let (value, sig) = sealed.rsplit_once('.')?;
    if sig.len() != SEAL_SIG_LEN {
        return None;
    }
    let m = keys.mac("seal", &[value.as_bytes()]);
    ct_eq(sig.as_bytes(), base64url(&m).as_bytes()).then(|| value.to_string())
}

/// The prefix of the decoy description's test key. Stripe's own test key
/// prefix, the most common one in real projects.
pub const SPEC_KEY_PREFIX: &str = "sk_test_";

/// The exact API key a decoy route accepts, as a real API would, which is the
/// internal key exactly as the fake `.env` holds it, or `sk_test_` and the key
/// in the decoy description. Any other prefix, length or kind is refused.
/// Honeytokens are still detected wherever they appear, by `scan`.
pub fn api_key(keys: &Keys, value: &str) -> bool {
    [
        ("", Variant::InternalApiKey),
        (SPEC_KEY_PREFIX, Variant::SpecSandboxKey),
    ]
    .iter()
    .any(|(prefix, variant)| {
        value.strip_prefix(prefix).is_some_and(|run| {
            let run = run.as_bytes();
            run.iter().all(u8::is_ascii_alphanumeric)
                && verify_mixed(keys, run).is_some_and(|f| f.kind == variant.label())
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::ALPHA_62;

    fn keys() -> Keys {
        Keys::new("test-secret-test-secret-test-secret!")
    }

    /// A small deterministic generator, so the statistical tests never flake.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn base62(&mut self, len: usize) -> String {
            (0..len)
                .map(|_| ALPHA_62[(self.next() % 62) as usize] as char)
                .collect()
        }
    }

    #[test]
    fn tokens_roundtrip_with_attribution() {
        let k = keys();
        let tag = [0xde, 0xad, 0xbe, 0xef];
        let api = mint_mixed(&k, tag, Variant::EnvApiKey);
        let aws = mint_aws_key_id(&k, tag);
        assert_eq!(api.len(), k.shape.mixed[Variant::EnvApiKey as usize]);
        assert!(api.bytes().all(|b| b.is_ascii_alphanumeric()));
        assert_eq!(aws.len(), 20);
        let text =
            format!("Authorization: Bearer sk_live_{api}\nCredential={aws}/20261115/us-east-1");
        let mut found = vec![];
        scan(&k, &text, &mut found);
        assert_eq!(found.len(), 2);
        assert!(found.iter().all(|f| f.tag == tag));
        assert_eq!(found[0].kind, "env_api_key");
        assert_eq!(found[1].kind, "aws_access_key");
    }

    #[test]
    fn tokens_from_one_session_share_no_visible_structure() {
        let k = keys();
        let tag = [9, 9, 9, 9];
        let tokens: Vec<String> = [
            Variant::InternalApiKey,
            Variant::EnvApiKey,
            Variant::DbPassword,
            Variant::AdminPassword,
            Variant::GitDeployPassword,
            Variant::SmtpPassword,
        ]
        .into_iter()
        .map(|v| mint_mixed(&k, tag, v))
        .collect();
        for (i, a) in tokens.iter().enumerate() {
            for b in &tokens[i + 1..] {
                let common_prefix = a.chars().zip(b.chars()).take_while(|(x, y)| x == y).count();
                let common_suffix = a
                    .chars()
                    .rev()
                    .zip(b.chars().rev())
                    .take_while(|(x, y)| x == y)
                    .count();
                assert!(common_prefix < 3 && common_suffix < 3, "{a} vs {b}");
            }
        }
        // The same session tag still verifies from every one of them.
        let mut found = vec![];
        scan(&k, &tokens.join(" "), &mut found);
        assert_eq!(found.len(), tokens.len());
        assert!(found.iter().all(|f| f.tag == tag));
    }

    #[test]
    fn foreign_and_tampered_tokens_do_not_verify() {
        let k = keys();
        let other = Keys::new("another-deployment-secret-0123456789");
        let tag = [1, 2, 3, 4];
        let mut found = vec![];
        scan(
            &k,
            &mint_mixed(&other, tag, Variant::DbPassword),
            &mut found,
        );
        scan(&k, &mint_aws_key_id(&other, tag), &mut found);
        let token = mint_mixed(&k, tag, Variant::DbPassword);
        // A change anywhere, the leading pad included, is refused.
        for i in 0..token.len() {
            let mut t = token.clone().into_bytes();
            t[i] = if t[i] == b'a' { b'z' } else { b'a' };
            scan(&k, std::str::from_utf8(&t).unwrap(), &mut found);
        }
        assert!(found.is_empty(), "{found:?}");
    }

    #[test]
    fn every_character_of_a_token_is_uniform() {
        // Over many tokens, each position, the first included, shows all 62
        // symbols at similar rates. A code reader has no character to filter on.
        let k = keys();
        let len = k.shape.mixed[Variant::DbPassword as usize];
        let tokens: Vec<Vec<u8>> = (0..4000u32)
            .map(|i| mint_mixed(&k, i.to_be_bytes(), Variant::DbPassword).into_bytes())
            .collect();
        for pos in [0, 1, len / 2, len - 1] {
            let mut counts = [0u32; 256];
            for t in &tokens {
                counts[usize::from(t[pos])] += 1;
            }
            // About 64.5 each. Bounds are more than 5 standard deviations wide.
            for c in ALPHA_62 {
                let n = counts[usize::from(*c)];
                assert!(
                    (25..=110).contains(&n),
                    "position {pos}, {} seen {n} times",
                    *c as char
                );
            }
        }
        // Canaries too.
        let firsts: Vec<u8> = (0..1500)
            .map(|i| mint_canary(&k, &format!("agent_{i}")).unwrap().as_bytes()[0])
            .collect();
        for c in ALPHA_62 {
            assert!(
                firsts.contains(c),
                "canaries never start with {}",
                *c as char
            );
        }
    }

    #[test]
    fn lengths_come_from_the_secret_and_match_real_credentials() {
        let mut canary = std::collections::BTreeSet::new();
        let mut keys_seen = std::collections::BTreeSet::new();
        let mut passwords_seen = std::collections::BTreeSet::new();
        for i in 0..60 {
            let k = Keys::new(&format!("deployment-{i}-secret-0123456789abcdefghij"));
            assert!(CANARY_LENS.contains(&k.shape.canary));
            assert!(crate::crypto::b62_fits(CANARY_PAYLOAD, k.shape.canary));
            canary.insert(k.shape.canary);
            for v in 1..=7u8 {
                let variant = Variant::from_u8(v).unwrap();
                let n = k.shape.mixed[usize::from(v)];
                assert!(variant.lengths().contains(&n));
                assert!(crate::crypto::b62_fits(15, n));
                if variant.lengths() == KEY_LENS {
                    keys_seen.insert(n);
                } else {
                    passwords_seen.insert(n);
                }
            }
            assert!((14..=22).contains(&k.shape.cursor));
        }
        assert!(canary.len() >= 8, "{canary:?}");
        assert_eq!(keys_seen.len(), KEY_LENS.len());
        assert_eq!(passwords_seen.len(), PASSWORD_LENS.len());
    }

    #[test]
    fn api_keys_need_their_own_prefix_and_kind() {
        let k = keys();
        let tag = [3, 1, 4, 1];
        let internal = mint_mixed(&k, tag, Variant::InternalApiKey);
        let spec = mint_mixed(&k, tag, Variant::SpecSandboxKey);
        let stripe = mint_mixed(&k, tag, Variant::EnvApiKey);
        assert!(api_key(&k, &internal));
        assert!(api_key(&k, &format!("sk_test_{spec}")));
        assert!(!api_key(&k, &format!("sk_live_{internal}")));
        assert!(!api_key(&k, &format!("sk_test_{internal}")));
        assert!(!api_key(&k, &spec));
        assert!(!api_key(&k, &format!("sk_live_{stripe}")));
    }

    #[test]
    fn random_base62_runs_never_verify_or_panic() {
        let k = keys();
        let mut rng = Rng(0x2545_f491_4f6c_dd1d);
        let mut lens: Vec<usize> = k.shape.mixed[1..].to_vec();
        lens.extend([k.shape.canary, 20, 24]);
        let mut found = vec![];
        for len in lens {
            for _ in 0..1_000 {
                scan(&k, &rng.base62(len), &mut found);
            }
        }
        assert!(found.is_empty(), "{found:?}");
    }

    #[test]
    fn canaries_roundtrip_with_the_agent_id() {
        let k = keys();
        for agent in [
            "a",
            "agent_42",
            "7f3c2a9e-4b1d-4c6a-9e2f-0d8b5a1c3e77",
            "ünïcödé agent ✓",
            &"x".repeat(CANARY_ID_MAX),
        ] {
            let c = mint_canary(&k, agent).unwrap();
            assert_eq!(c.len(), k.shape.canary);
            assert!(c.bytes().all(|b| b.is_ascii_alphanumeric()));
            let mut found = vec![];
            scan(&k, &format!("my key is sk_live_{c}, use it"), &mut found);
            assert_eq!(found.len(), 1, "{agent}");
            assert_eq!(found[0].kind, "agent_canary");
            assert_eq!(found[0].agent.as_deref(), Some(agent));
            assert_eq!(found[0].tag, [0; 4]);
        }
    }

    #[test]
    fn canaries_are_deterministic_and_differ_per_agent() {
        let k = keys();
        assert_eq!(mint_canary(&k, "agent_1"), mint_canary(&k, "agent_1"));
        let a = mint_canary(&k, "agent_1").unwrap();
        let b = mint_canary(&k, "agent_2").unwrap();
        let common = a.chars().zip(b.chars()).take_while(|(x, y)| x == y).count();
        assert!(common < 3, "{a} vs {b}");
        // The id is masked, so its bytes appear nowhere in the decoded canary,
        // including past the first 32 bytes of the header.
        let id = "customer-account-0000001-with-a-longer-tail-xyz";
        let canary = mint_canary(&k, id).unwrap();
        let decoded = b62_decode_padded(canary.as_bytes(), CANARY_PAYLOAD).unwrap();
        for part in [&id.as_bytes()[..8], &id.as_bytes()[id.len() - 8..]] {
            assert!(!decoded.windows(part.len()).any(|w| w == part));
        }
    }

    #[test]
    fn canary_ids_must_fit() {
        let k = keys();
        assert_eq!(mint_canary(&k, ""), None);
        assert_eq!(mint_canary(&k, &"x".repeat(CANARY_ID_MAX + 1)), None);
        // 17 three-byte characters are 51 bytes, which is too long.
        assert_eq!(mint_canary(&k, &"✓".repeat(17)), None);
    }

    #[test]
    fn foreign_and_tampered_canaries_do_not_verify() {
        let k = keys();
        let other = Keys::new("another-deployment-secret-0123456789");
        let mut found = vec![];
        scan(&k, &mint_canary(&other, "agent_1").unwrap(), &mut found);
        let c = mint_canary(&k, "agent_1").unwrap();
        for i in 0..c.len() {
            let mut t = c.clone().into_bytes();
            t[i] = if t[i] == b'a' { b'z' } else { b'a' };
            scan(&k, std::str::from_utf8(&t).unwrap(), &mut found);
        }
        // One character more or less is a different run length.
        scan(&k, &c[1..], &mut found);
        scan(&k, &format!("{c}a"), &mut found);
        assert!(found.is_empty(), "{found:?}");
    }

    #[test]
    fn seals_detect_tampering() {
        let k = keys();
        let s = seal(&k, "1043");
        let sig = s.strip_prefix("1043.").unwrap();
        assert_eq!(sig.len(), SEAL_SIG_LEN);
        assert!(sig
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
        assert_eq!(unseal(&k, &s).as_deref(), Some("1043"));
        assert_eq!(unseal(&k, &s.replacen("1043", "1044", 1)), None);
        assert_eq!(unseal(&k, "1044"), None);
        assert_eq!(unseal(&k, &s[..s.len() - 1]), None);
        assert_eq!(unseal(&k, &format!("{s}=")), None);
        // Values with dots of their own, and empty values, round-trip.
        for v in ["a.b.c", "", "user@example.com"] {
            assert_eq!(unseal(&k, &seal(&k, v)).as_deref(), Some(v));
        }
        let other = Keys::new("another-deployment-secret-0123456789");
        assert_eq!(unseal(&other, &s), None);
    }
}
