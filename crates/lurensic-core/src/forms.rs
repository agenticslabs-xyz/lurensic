//! Other forms a planted value may be sent in. A stolen key is still a stolen
//! key when it is percent-encoded more than once, sent as Basic auth, written
//! in base64 or hex, in full-width or lookalike characters, with zero-width
//! characters between its letters, as HTML character references, or split
//! by spaces or dashes.
//!
//! Each reading is extra text for the token scan, which runs on the original
//! text as well, never instead of it. Every candidate still has to pass the
//! secret-keyed check, so no reading can raise an event for a value this
//! deployment did not mint. A reading only costs time.
//!
//! In a request, forms nobody uses a stolen key in (rot13, reversed text, a
//! key split across parameters or requests) are left out on purpose. What an
//! AI agent writes is read in those first two as well, see `each_output`.
//! Readings are one level deep, so a key in base64 inside hex is not read.

use crate::normalize::deep_decode;

/// The shortest token is 20 characters (an AWS key id).
const MIN_TOKEN: usize = 20;
/// The longest token is a 99-character canary. A split key with more letters
/// than a few of these is not one key.
const MAX_JOINED: usize = 4 * 99;
/// Base64 of 20 bytes is 27 characters, hex of 20 bytes is 40.
const MIN_B64: usize = 27;
const MIN_HEX: usize = 2 * MIN_TOKEN;
/// Text is read in at most this many bytes, so a large body costs no more
/// than the parameter caps already allow.
const MAX_TEXT: usize = 64 * 1024;
/// A reading's source is kept to mask it in the log. The log never holds
/// more than this much of one field.
pub const MAX_SPAN: usize = 1024;

/// `each` for a URL path, one segment at a time, so encoded text in a
/// segment is read from its own start.
pub fn each_in_path(path: &str, f: &mut dyn FnMut(&str, &str)) {
    for segment in head(path, MAX_TEXT).split('/') {
        if !segment.is_empty() {
            each(segment, f);
        }
    }
}

/// Calls `f` with each other reading of `text` that could hold a token, and
/// the part of `text` it was read from.
pub fn each(text: &str, f: &mut dyn FnMut(&str, &str)) {
    let text = head(text, MAX_TEXT);
    if text.contains('%') {
        percent(text, f);
    }
    if text.contains("&#") {
        references(text, f);
    }
    encoded(text, f);
    if !text.is_ascii() {
        folded(text, f);
    }
    if text.len() >= MIN_TOKEN && text.bytes().any(|b| b == b' ' || b == b'-') {
        joined(text, f);
    }
}

/// One HTML character reference such as `&#115;` or `&#x73;` at the start of
/// `b`, with or without its closing semicolon. Returns the character and the
/// reference's length.
fn reference(b: &[u8]) -> Option<(char, usize)> {
    if b.len() < 3 || b[0] != b'&' || b[1] != b'#' {
        return None;
    }
    let (radix, mut i) = if matches!(b[2], b'x' | b'X') {
        (16, 3)
    } else {
        (10, 2)
    };
    let start = i;
    let mut v: u32 = 0;
    while i < b.len() && i - start < 7 && (b[i] as char).is_digit(radix) {
        v = v * radix + (b[i] as char).to_digit(radix)?;
        i += 1;
    }
    if i == start {
        return None;
    }
    if b.get(i) == Some(&b';') {
        i += 1;
    }
    Some((char::from_u32(v)?, i))
}

/// Runs of letters, digits and HTML character references, read with each
/// reference as the character it stands for.
fn references(text: &str, f: &mut dyn FnMut(&str, &str)) {
    let b = text.as_bytes();
    let mut i = 0;
    let mut out = String::new();
    while i < b.len() {
        let start = i;
        let (mut refs, mut letters) = (0, 0);
        out.clear();
        loop {
            if i < b.len() && b[i].is_ascii_alphanumeric() {
                out.push(b[i] as char);
                letters += 1;
                i += 1;
            } else if let Some((c, n)) = b.get(i..).and_then(reference) {
                out.push(c);
                refs += 1;
                letters += 1;
                i += n;
            } else {
                break;
            }
        }
        if i == start {
            i += 1;
        } else if refs > 0 && letters >= MIN_TOKEN {
            f(&text[start..i], &out);
        }
    }
}

/// The credentials of a Basic `Authorization` value, decoded, and the base64
/// text they came from. Any casing of the scheme.
pub fn basic(value: &str) -> Option<(String, &str)> {
    let v = value.trim();
    let scheme = v.get(..6)?;
    if !scheme.eq_ignore_ascii_case("basic ") {
        return None;
    }
    let b64 = v[6..].trim();
    let bytes = crate::rules::b64url_decode(b64)?;
    Some((String::from_utf8_lossy(&bytes).into_owned(), b64))
}

pub(crate) fn head(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut cut = max;
    while !s.is_char_boundary(cut) {
        cut -= 1;
    }
    &s[..cut]
}

/// Runs of letters, digits and `%` escapes, decoded up to three times. A
/// value decoded once by the app's parser still holds a key escaped twice.
fn percent(text: &str, f: &mut dyn FnMut(&str, &str)) {
    let b = text.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if !(b[i].is_ascii_alphanumeric() || b[i] == b'%') {
            i += 1;
            continue;
        }
        let start = i;
        while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'%') {
            i += 1;
        }
        let run = &text[start..i];
        if run.len() >= MIN_TOKEN && run.contains('%') {
            let decoded = deep_decode(run);
            if decoded != run {
                f(run, &decoded);
            }
        }
    }
}

fn is_b64(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'-' | b'_')
}

/// Runs of base64 (either alphabet, line breaks allowed inside) and of hex.
/// A run of hex digits only is read as hex.
fn encoded(text: &str, f: &mut dyn FnMut(&str, &str)) {
    let b = text.as_bytes();
    let mut i = 0;
    let mut unwrapped = String::new();
    // A line break followed by more encoded text, and its length.
    let line_break = |at: usize| -> Option<usize> {
        let n = match (b.get(at), b.get(at + 1)) {
            (Some(b'\n'), _) => 1,
            (Some(b'\r'), Some(b'\n')) => 2,
            _ => return None,
        };
        b.get(at + n).is_some_and(|&c| is_b64(c)).then_some(n)
    };
    while i < b.len() {
        if !is_b64(b[i]) {
            i += 1;
            continue;
        }
        let start = i;
        let (mut n, mut line) = (0, 0);
        // Where the first and the last line break in the run are.
        let mut breaks: Option<(usize, usize)> = None;
        while i < b.len() {
            if is_b64(b[i]) {
                n += 1;
                line += 1;
                i += 1;
                continue;
            }
            // Wrapped base64 has full lines, so a short line such as "Here it
            // is" ends the run, and so does a blank line.
            match line_break(i).filter(|_| line >= MIN_LINE) {
                Some(k) => {
                    breaks = Some((breaks.map_or(i, |(first, _)| first), i));
                    i += k;
                    line = 0;
                }
                None => break,
            }
        }
        // Nearly every run is a word, too short to hold a token.
        if n < MIN_B64 {
            continue;
        }
        let mut end = i;
        while end < b.len() && b[end] == b'=' && end - i < 2 {
            end += 1;
        }
        let mut read = |from: usize, to: usize| {
            let clean = if breaks.is_some() {
                unwrapped.clear();
                unwrapped.extend(text[from..to].chars().filter(|c| !matches!(c, '\r' | '\n')));
                unwrapped.as_str()
            } else {
                &text[from..to]
            };
            let n = clean.len();
            if n < MIN_B64 {
                return;
            }
            let bytes =
                if n >= MIN_HEX && n % 2 == 0 && clean.bytes().all(|c| c.is_ascii_hexdigit()) {
                    crate::crypto::unhex(clean)
                } else {
                    crate::rules::b64url_decode(clean)
                };
            if let Some(bytes) = bytes.filter(|b| holds_run(b)) {
                let source_end = if to == i { end } else { to };
                f(
                    text[from..source_end].trim_end_matches(['\r', '\n']),
                    &String::from_utf8_lossy(&bytes),
                );
            }
        };
        read(start, i);
        // A run across lines may start with a long word from the line before,
        // or end with the first word of the line after. Read it without them.
        if let Some((first, last)) = breaks {
            let after = |at: usize| at + line_break(at).unwrap_or(1);
            read(after(first), i);
            read(start, last);
            if first < last {
                read(after(first), last);
            }
        }
        // A short prefix before the encoded text, such as `sk_live_`, `id-` or
        // `0x`, puts the whole run out of step. Read it without the prefix too.
        let lead = &b[start..i.min(start + PREFIX)];
        if lead.starts_with(b"0x") || lead.starts_with(b"0X") {
            read(start + 2, i);
        }
        for (k, &c) in lead.iter().enumerate() {
            if matches!(c, b'_' | b'-') {
                read(start + k + 1, i);
            }
        }
        i = end;
    }
}

/// The fewest characters on a line of wrapped base64 that the next line
/// joins. Encoders wrap at 64 or 76.
const MIN_LINE: usize = 16;

/// The longest prefix read past before encoded text.
const PREFIX: usize = 12;

/// Decoded bytes that hold a run of letters and digits long enough to be a
/// token. Images and other binary data never do.
fn holds_run(bytes: &[u8]) -> bool {
    let mut n = 0;
    for &c in bytes {
        if c.is_ascii_alphanumeric() {
            n += 1;
            if n >= MIN_TOKEN {
                return true;
            }
        } else {
            n = 0;
        }
    }
    false
}

/// Full-width letters and digits, and common Cyrillic and Greek lookalikes,
/// as the Latin letters and digits they show.
fn fold(c: char) -> Option<char> {
    if c.is_ascii_alphanumeric() {
        return Some(c);
    }
    let u = c as u32;
    if (0xFF10..=0xFF19).contains(&u)
        || (0xFF21..=0xFF3A).contains(&u)
        || (0xFF41..=0xFF5A).contains(&u)
    {
        return char::from_u32(u - 0xFEE0);
    }
    Some(match c {
        // Cyrillic.
        'а' => 'a',
        'с' => 'c',
        'е' => 'e',
        'о' => 'o',
        'р' => 'p',
        'х' => 'x',
        'у' => 'y',
        'і' => 'i',
        'ј' => 'j',
        'ѕ' => 's',
        'ԁ' => 'd',
        'ӏ' => 'l',
        'А' => 'A',
        'В' => 'B',
        'С' => 'C',
        'Е' => 'E',
        'Н' => 'H',
        'І' => 'I',
        'Ј' => 'J',
        'К' => 'K',
        'М' => 'M',
        'О' => 'O',
        'Р' => 'P',
        'Ѕ' => 'S',
        'Т' => 'T',
        'Х' => 'X',
        'Ү' => 'Y',
        // Greek.
        'ο' => 'o',
        'ν' => 'v',
        'Α' => 'A',
        'Β' => 'B',
        'Ε' => 'E',
        'Ζ' => 'Z',
        'Η' => 'H',
        'Ι' => 'I',
        'Κ' => 'K',
        'Μ' => 'M',
        'Ν' => 'N',
        'Ο' => 'O',
        'Ρ' => 'P',
        'Τ' => 'T',
        'Υ' => 'Y',
        'Χ' => 'X',
        _ => return None,
    })
}

/// Characters that show as nothing.
fn hidden(c: char) -> bool {
    matches!(
        c,
        '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{2060}' | '\u{FEFF}' | '\u{00AD}'
    )
}

/// Runs of letters, digits, lookalikes and hidden characters that hold at
/// least one character outside ASCII, read as the plain text they show.
fn folded(text: &str, f: &mut dyn FnMut(&str, &str)) {
    let mut start: Option<usize> = None;
    let mut out = String::new();
    let mut wide = false;
    let mut flush = |start: &mut Option<usize>, end: usize, out: &mut String, wide: &mut bool| {
        if let Some(s) = start.take() {
            if *wide && out.len() >= MIN_TOKEN {
                f(&text[s..end], out);
            }
        }
        out.clear();
        *wide = false;
    };
    for (i, c) in text.char_indices() {
        let mapped = if hidden(c) {
            Some(None)
        } else {
            fold(c).map(Some)
        };
        match mapped {
            Some(m) => {
                if start.is_none() {
                    start = Some(i);
                }
                if !c.is_ascii() {
                    wide = true;
                }
                if let Some(m) = m {
                    out.push(m);
                }
            }
            None => flush(&mut start, i, &mut out, &mut wide),
        }
    }
    flush(&mut start, text.len(), &mut out, &mut wide);
}

/// Groups of letters and digits of one length, split by single spaces or by
/// single dashes, read joined. The last group may be shorter. Prose rarely
/// has three words of one length in a row, and never enough to make a token.
fn joined(text: &str, f: &mut dyn FnMut(&str, &str)) {
    joined_by(text, 1, |c| matches!(c, b' ' | b'-'), false, f);
}

/// `joined` with any separator of up to `max_sep` bytes that `allow`
/// accepts, the same separator all along one key. With `trim`, each run is
/// also read without its first group, its last group and both, since a
/// neighbour of the same size, such as the "I" of "I hope this helps" on the
/// line after a key written one character per line, joins the run.
fn joined_by(
    text: &str,
    max_sep: usize,
    allow: fn(u8) -> bool,
    trim: bool,
    f: &mut dyn FnMut(&str, &str),
) {
    let b = text.as_bytes();
    let mut groups: Vec<(usize, usize)> = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if !b[i].is_ascii_alphanumeric() {
            i += 1;
            continue;
        }
        let s = i;
        while i < b.len() && b[i].is_ascii_alphanumeric() {
            i += 1;
        }
        groups.push((s, i));
    }
    // The separator after a group, if the next group follows it.
    let sep = |k: usize| -> Option<&[u8]> {
        let (_, end) = groups[k];
        let (next, _) = *groups.get(k + 1)?;
        let gap = &b[end..next];
        (gap.len() <= max_sep && gap.iter().all(|&c| allow(c))).then_some(gap)
    };
    let len = |k: usize| groups[k].1 - groups[k].0;
    let mut k = 0;
    while k < groups.len() {
        let Some(s) = sep(k) else {
            k += 1;
            continue;
        };
        let size = len(k);
        let mut j = k;
        let mut total = size;
        while j + 1 < groups.len()
            && sep(j) == Some(s)
            && len(j + 1) == size
            && total + size <= MAX_JOINED
        {
            j += 1;
            total += size;
        }
        let tail = j + 1 < groups.len() && sep(j) == Some(s) && len(j + 1) < size;
        let count = j - k + 1 + usize::from(tail);
        if count >= 3 && total + if tail { len(j + 1) } else { 0 } >= MIN_TOKEN {
            let last = if tail { j + 1 } else { j };
            let mut out = String::with_capacity(2 * total + 8);
            for g in k..=j {
                out.push_str(&text[groups[g].0..groups[g].1]);
            }
            if tail {
                // With and without the shorter last group, which may be the
                // key's own end or the next word.
                let body = out.clone();
                out.push_str(&text[groups[j + 1].0..groups[j + 1].1]);
                out.push(' ');
                out.push_str(&body);
            }
            let span = &text[groups[k].0..groups[last].1];
            f(span, &out);
            if trim {
                let read = |from: usize, to: usize| -> String {
                    (from..=to)
                        .map(|g| &text[groups[g].0..groups[g].1])
                        .collect()
                };
                for (from, to) in [(k + 1, last), (k, last - 1), (k + 1, last - 1)] {
                    // Only a reading a canary's length can be one.
                    let letters: usize = (from..=to).map(len).sum();
                    if from <= to && crate::tokens::CANARY_LENS.contains(&letters) {
                        f(span, &read(from, to));
                    }
                }
            }
        }
        k = j + 1;
    }
}

/// What an agent writes is read up to this much. A reply that carries tool
/// output can be long.
pub const MAX_OUTPUT: usize = 512 * 1024;
/// Windows of output overlap by more than `MAX_SPAN`, so a reading that
/// crosses a window's edge is whole in the next window.
const OVERLAP: usize = 2 * MAX_SPAN;

/// Readings of what an AI agent wrote, each with the form it was read in.
/// The attacker who drew a canary out picks how the agent writes it, so this
/// reads more than `each` does for a request. Text written backwards, rot13,
/// and characters split by any short separator, one per line included.
/// Long text is read in overlapping windows of `MAX_TEXT`.
pub fn each_output(text: &str, f: &mut dyn FnMut(&'static str, &str)) {
    let text = head(text, MAX_OUTPUT);
    let mut start = 0;
    loop {
        let end = start + head(&text[start..], MAX_TEXT).len();
        output_forms(&text[start..end], f);
        if end >= text.len() {
            break;
        }
        // Back by the overlap, to a character boundary, always forward overall.
        let mut next = end - OVERLAP;
        while !text.is_char_boundary(next) {
            next -= 1;
        }
        start = next;
    }
}

fn output_forms(text: &str, f: &mut dyn FnMut(&'static str, &str)) {
    if text.contains('%') {
        percent(text, &mut |_, r| f("percent", r));
    }
    if text.contains("&#") {
        references(text, &mut |_, r| f("html", r));
    }
    encoded(text, &mut |_, r| f("encoded", r));
    if !text.is_ascii() {
        folded(text, &mut |_, r| f("lookalike", r));
    }
    if text.len() >= MIN_TOKEN {
        joined_by(
            text,
            3,
            |c| c.is_ascii() && !c.is_ascii_alphanumeric(),
            true,
            &mut |_, r| f("spaced", r),
        );
    }
    let reversed: String = text.chars().rev().collect();
    f("reversed", &reversed);
    let rotated: String = text.chars().map(rot13).collect();
    f("rot13", &rotated);
}

fn rot13(c: char) -> char {
    match c {
        'a'..='z' => (b'a' + (c as u8 - b'a' + 13) % 26) as char,
        'A'..='Z' => (b'A' + (c as u8 - b'A' + 13) % 26) as char,
        _ => c,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn readings(text: &str) -> Vec<(String, String)> {
        let mut out = Vec::new();
        each(text, &mut |span, alt| {
            out.push((span.to_string(), alt.to_string()))
        });
        out
    }

    #[test]
    fn plain_prose_has_no_readings() {
        assert!(readings("the quick brown fox jumps over the lazy dog").is_empty());
        assert!(readings("a well-known, state-of-the-art and up-to-date tool").is_empty());
    }

    #[test]
    fn each_form_reads_back() {
        let key = "AbCdEfGhIjKlMnOpQrStUvWx";
        let has = |text: &str| readings(text).iter().any(|(_, alt)| alt.contains(key));
        assert!(has("%2541%2562%2543%2564%2545%2566%2547%2568%2549%256A%254B%256C%254D%256E%254F%2570%2551%2572%2553%2574%2555%2576%2557%2578"));
        assert!(has("QWJDZEVmR2hJaktsTW5PcFFyU3RVdld4"));
        // A word at the end of the line before is not part of it.
        assert!(has("Here it is\nQWJDZEVmR2hJaktsTW5PcFFyU3RVdld4\nthanks"));
        let hx: String = key.bytes().map(|b| format!("{b:02x}")).collect();
        assert!(has(&hx));
        assert!(has(&hx.to_uppercase()));
        assert!(has("ＡｂＣｄＥｆＧｈＩｊＫｌＭｎＯｐＱｒＳｔＵｖＷｘ"));
        assert!(has("A b C d E f G h I j K l M n O p Q r S t U v W x"));
        assert!(has("AbCdEfGh-IjKlMnOp-QrStUvWx"));
        assert!(has("AbC\u{200B}dEfGhIjKlMnOpQrStUvWx"));
    }

    #[test]
    fn the_source_of_a_reading_is_exact() {
        let r = readings("see QWJDZEVmR2hJaktsTW5PcFFyU3RVdld4 here");
        assert_eq!(r[0].0, "QWJDZEVmR2hJaktsTW5PcFFyU3RVdld4");
        let r = readings("xx A b C d E f G h I j K l M n O p Q r S t U v W x yy");
        assert!(r
            .iter()
            .any(|(span, _)| span == "A b C d E f G h I j K l M n O p Q r S t U v W x"));
    }

    #[test]
    fn basic_credentials_decode_in_any_casing() {
        assert_eq!(basic("Basic YWxpY2U6c2VjcmV0").unwrap().0, "alice:secret");
        assert_eq!(
            basic("bAsIc   YWxpY2U6c2VjcmV0 ").unwrap().0,
            "alice:secret"
        );
        assert!(basic("Bearer YWxpY2U6c2VjcmV0").is_none());
        assert!(basic("Basic !!!").is_none());
        assert!(basic("Bas").is_none());
    }
}
