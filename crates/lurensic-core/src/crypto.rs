//! Keyed derivation helpers. Everything secret-dependent in Lurensic goes
//! through `Keys::mac`, with a distinct label per purpose (domain separation).

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

/// RFC 4648 base32 alphabet (used for AWS-style access key ids).
pub const ALPHA_AWS: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
/// Base62 in its usual order, the alphabet of most random API keys.
pub const ALPHA_62: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

#[derive(Clone)]
pub struct Keys {
    root: [u8; 32],
    /// Token lengths for this deployment, derived once from the secret.
    pub shape: crate::tokens::Shape,
}

impl Keys {
    pub fn new(secret: &str) -> Self {
        let mut keys = Keys {
            root: hmac_raw(b"lurensic/v1/root", &[secret.as_bytes()]),
            shape: crate::tokens::Shape::default(),
        };
        keys.shape = crate::tokens::Shape::derive(&keys);
        keys
    }

    /// `n` bytes of keystream for `label` and `parts`, built from counter blocks.
    pub fn stream(&self, label: &str, parts: &[&[u8]], n: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(n + 32);
        let mut block = 0u32;
        while out.len() < n {
            let mut all: Vec<&[u8]> = parts.to_vec();
            let counter = block.to_be_bytes();
            all.push(&counter);
            out.extend_from_slice(&self.mac(label, &all));
            block += 1;
        }
        out.truncate(n);
        out
    }

    /// HMAC-SHA256(root, label || 0x00 || len(p1) || p1 || len(p2) || p2 ...)
    pub fn mac(&self, label: &str, parts: &[&[u8]]) -> [u8; 32] {
        let mut m =
            HmacSha256::new_from_slice(&self.root).expect("HMAC accepts keys of any length");
        m.update(label.as_bytes());
        m.update(&[0]);
        for p in parts {
            m.update(&(p.len() as u32).to_be_bytes());
            m.update(p);
        }
        to_array(&m.finalize().into_bytes())
    }

    pub fn u32(&self, label: &str, parts: &[&[u8]]) -> u32 {
        let d = self.mac(label, parts);
        u32::from_be_bytes([d[0], d[1], d[2], d[3]])
    }

    pub fn pick<'a>(&self, label: &str, parts: &[&[u8]], options: &[&'a str]) -> &'a str {
        options[self.u32(label, parts) as usize % options.len()]
    }
}

fn hmac_raw(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = HmacSha256::new_from_slice(key).expect("HMAC accepts keys of any length");
    for p in parts {
        m.update(p);
    }
    to_array(&m.finalize().into_bytes())
}

fn to_array(bytes: &[u8]) -> [u8; 32] {
    let mut a = [0u8; 32];
    a.copy_from_slice(&bytes[..32]);
    a
}

pub fn sha256_hex(parts: &[&[u8]]) -> String {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    hex(&h.finalize())
}

pub fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 15) as usize] as char);
    }
    s
}

pub fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let b = s.as_bytes();
    (0..b.len())
        .step_by(2)
        .map(|i| Some((hexval(b[i])? << 4) | hexval(b[i + 1])?))
        .collect()
}

pub fn hexval(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Constant-time comparison.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b) {
        d |= x ^ y;
    }
    d == 0
}

/// Base32-encode with a custom alphabet. Input length must be a multiple of 5
/// so the output never carries padding bits (padding would be a fingerprint).
pub fn b32_encode(bytes: &[u8], alpha: &[u8; 32]) -> String {
    debug_assert!(bytes.len() % 5 == 0);
    let mut out = String::with_capacity(bytes.len() / 5 * 8);
    for chunk in bytes.chunks(5) {
        let mut buf = 0u64;
        for &b in chunk {
            buf = (buf << 8) | b as u64;
        }
        for i in (0..8).rev() {
            out.push(alpha[((buf >> (i * 5)) & 31) as usize] as char);
        }
    }
    out
}

pub fn b32_decode(s: &[u8], alpha: &[u8; 32]) -> Option<Vec<u8>> {
    if s.len() % 8 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 8 * 5);
    for chunk in s.chunks(8) {
        let mut buf = 0u64;
        for &c in chunk {
            let v = alpha.iter().position(|&a| a == c)? as u64;
            buf = (buf << 5) | v;
        }
        for i in (0..5).rev() {
            out.push(((buf >> (i * 8)) & 0xff) as u8);
        }
    }
    Some(out)
}

fn b62_value(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'A'..=b'Z' => Some(c - b'A' + 10),
        b'a'..=b'z' => Some(c - b'a' + 36),
        _ => None,
    }
}

/// `v * m + add` in place, on a big-endian number. Returns the carry out.
fn mul_add(v: &mut [u8], m: u32, add: u32) -> u32 {
    let mut carry = add;
    for b in v.iter_mut().rev() {
        let x = u32::from(*b) * m + carry;
        *b = x as u8;
        carry = x >> 8;
    }
    carry
}

/// 62^len as big-endian bytes, without leading zero bytes.
fn pow62(len: usize) -> Vec<u8> {
    let mut v = vec![0u8; len * 6 / 8 + 2];
    *v.last_mut().expect("never empty") = 1;
    for _ in 0..len {
        mul_add(&mut v, 62, 0);
    }
    let first = v.iter().position(|&b| b != 0).unwrap_or(v.len() - 1);
    v.split_off(first)
}

/// Encode `payload` as exactly `len` base62 characters, every one of which is
/// uniformly distributed, the first included.
///
/// A payload converted to base62 directly would leave its first character
/// limited to a few values, a shape anyone could recognise. So the payload
/// becomes the low bytes of a larger number whose high part is a pad drawn
/// uniformly from `[0, 62^len / 256^payload_len)` with a keystream from
/// `label` and `seed`. The result is uniform over all but a fraction of at
/// most 2^-20 of the `len`-character strings, as long as `len` leaves 20 bits
/// of pad, which callers check with `b62_fits`. At that bound the first
/// character's bias is about one in a million, far below what any sample of
/// tokens an attacker could collect would show.
pub fn b62_encode_padded(
    keys: &Keys,
    label: &str,
    seed: &[u8],
    payload: &[u8],
    len: usize,
) -> String {
    let pow = pow62(len);
    let pad_max = &pow[..pow.len().saturating_sub(payload.len())];
    debug_assert!(b62_fits(payload.len(), len));
    // A pad below pad_max, by rejection sampling, so it is exactly uniform.
    let mask = u8::MAX >> pad_max.first().map_or(8, |b| b.leading_zeros());
    let mut attempt = 0u32;
    let pad = loop {
        let mut pad = keys.stream(label, &[seed, &attempt.to_be_bytes()], pad_max.len());
        if let Some(first) = pad.first_mut() {
            *first &= mask;
        }
        // Equal-length big-endian bytes compare as the numbers they hold.
        if pad.as_slice() < pad_max {
            break pad;
        }
        attempt += 1;
    };
    let mut n = pad;
    n.extend_from_slice(payload);
    let mut digits = vec![0u8; len];
    for d in digits.iter_mut().rev() {
        let mut rem = 0u32;
        for b in n.iter_mut() {
            let x = (rem << 8) | u32::from(*b);
            *b = (x / 62) as u8;
            rem = x % 62;
        }
        *d = ALPHA_62[rem as usize];
    }
    String::from_utf8(digits).expect("base62 is ASCII")
}

/// True when `len` base62 characters hold `payload_len` bytes and 20 bits of pad.
pub fn b62_fits(payload_len: usize, len: usize) -> bool {
    (len as f64) * 62f64.log2() >= (payload_len * 8 + 20) as f64
}

/// The payload of a string made by `b62_encode_padded`, or `None` if a
/// character is not base62.
pub fn b62_decode_padded(s: &[u8], payload_len: usize) -> Option<Vec<u8>> {
    let mut n = vec![0u8; s.len() * 6 / 8 + 2];
    for &c in s {
        if mul_add(&mut n, 62, u32::from(b62_value(c)?)) != 0 {
            return None;
        }
    }
    n.get(n.len().checked_sub(payload_len)?..)
        .map(<[u8]>::to_vec)
}

/// `len` uniformly distributed base62 characters from a keystream. For values
/// that are only ever compared, never decoded.
pub fn b62_string(keys: &Keys, label: &str, parts: &[&[u8]], len: usize) -> String {
    let mut out = String::with_capacity(len);
    let mut round = 0u32;
    while out.len() < len {
        let mut all: Vec<&[u8]> = parts.to_vec();
        let r = round.to_be_bytes();
        all.push(&r);
        // 248 is 4 times 62, so bytes below it map to every symbol equally.
        for b in keys.mac(label, &all) {
            if b < 248 && out.len() < len {
                out.push(ALPHA_62[usize::from(b % 62)] as char);
            }
        }
        round += 1;
    }
    out
}

/// URL-safe base64 without padding (RFC 4648 section 5), as JWT signatures use.
pub fn base64url(bytes: &[u8]) -> String {
    base64(bytes)
        .trim_end_matches('=')
        .replace('+', "-")
        .replace('/', "_")
}

pub fn base64(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alphabets_are_unique() {
        let mut v = ALPHA_AWS.to_vec();
        v.sort();
        v.dedup();
        assert_eq!(v.len(), 32);
    }

    #[test]
    fn b32_roundtrip() {
        let data: Vec<u8> = (0..15u8).map(|i| i.wrapping_mul(37)).collect();
        let enc = b32_encode(&data, ALPHA_AWS);
        assert_eq!(enc.len(), 24);
        assert_eq!(b32_decode(enc.as_bytes(), ALPHA_AWS).unwrap(), data);
    }

    #[test]
    fn base64url_has_no_padding_or_unsafe_characters() {
        assert_eq!(base64url(&[0xfb, 0xff]), "-_8");
        assert_eq!(base64url(&[0u8; 32]).len(), 43);
    }

    #[test]
    fn base62_padding_roundtrips_and_checks_its_input() {
        let k = Keys::new("x".repeat(32).as_str());
        for (plen, len) in [(15usize, 24usize), (15, 48), (60, 84), (60, 99)] {
            assert!(b62_fits(plen, len));
            let payload: Vec<u8> = (0..plen as u8).map(|i| i.wrapping_mul(97)).collect();
            let s = b62_encode_padded(&k, "t", b"seed", &payload, len);
            assert_eq!(s.len(), len);
            assert!(s.bytes().all(|b| b.is_ascii_alphanumeric()));
            assert_eq!(b62_decode_padded(s.as_bytes(), plen).unwrap(), payload);
        }
        assert!(!b62_fits(15, 23));
        assert!(!b62_fits(60, 83));
        assert_eq!(b62_decode_padded(b"abc-def", 3), None);
        assert_eq!(
            b62_decode_padded(&[b'z'; 40], 15).map(|v| v.len()),
            Some(15)
        );
    }

    #[test]
    fn b62_strings_use_every_symbol() {
        let k = Keys::new("x".repeat(32).as_str());
        let s = b62_string(&k, "t", &[b"seed"], 4000);
        assert_eq!(s.len(), 4000);
        for c in ALPHA_62 {
            assert!(s.bytes().filter(|b| b == c).count() > 20, "{}", *c as char);
        }
    }

    #[test]
    fn base64_known_vector() {
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64(b"fooba"), "Zm9vYmE=");
    }

    #[test]
    fn domain_separation() {
        let k = Keys::new("x".repeat(32).as_str());
        assert_ne!(k.mac("a", &[b"bc"]), k.mac("ab", &[b"c"]));
        assert_ne!(k.mac("a", &[b"b", b"c"]), k.mac("a", &[b"bc"]));
    }
}
