//! Text encodings shared by the presentation code: hex, base64, base32hex
//! and the UTF-8 rules that match Go's `unicode/utf8` and `encoding/json`.

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
const BASE64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const BASE32_HEX: &[u8; 32] = b"0123456789ABCDEFGHIJKLMNOPQRSTUV";
const BASE64_PAD: char = '=';

fn hex_with(data: &[u8], digits: &[u8; 16]) -> String {
    data.iter()
        .flat_map(|b| [digits[usize::from(b >> 4)], digits[usize::from(b & 0x0f)]])
        .map(char::from)
        .collect()
}

/// Lower-case hex (Go `hex.EncodeToString`).
pub(crate) fn hex_lower(data: &[u8]) -> String {
    hex_with(data, HEX_LOWER)
}

/// Upper-case hex (the NSEC3 salt form).
pub(crate) fn hex_upper(data: &[u8]) -> String {
    hex_with(data, HEX_UPPER)
}

/// Standard base64 with padding (RFC 4648 §4, Go `base64.StdEncoding`).
pub(crate) fn base64_std(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        let sextets =
            [n >> 18, n >> 12, n >> 6, n].map(|s| char::from(BASE64_STD[(s & 0x3f) as usize]));
        let kept = chunk.len() + 1;
        out.extend(&sextets[..kept]);
        out.extend(std::iter::repeat_n(BASE64_PAD, 4 - kept));
    }
    out
}

/// The value of one hex digit, either case.
fn hex_digit(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Decodes hex in either case (Go `hex.DecodeString`). `None` for an odd
/// length or a character that is not a hex digit.
pub(crate) fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let (pairs, rest) = s.as_bytes().as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    pairs
        .iter()
        .map(|[hi, lo]| Some((hex_digit(*hi)? << 4) | hex_digit(*lo)?))
        .collect()
}

/// The value of one standard base64 character.
fn base64_digit(c: u8) -> Option<u32> {
    BASE64_STD
        .iter()
        .position(|&d| d == c)
        .and_then(|p| u32::try_from(p).ok())
}

/// Decodes standard base64 with padding (Go `base64.StdEncoding`, which
/// skips CR and LF and does not check the unused bits of the last
/// group). `None` for malformed input.
pub(crate) fn base64_std_decode(s: &str) -> Option<Vec<u8>> {
    let clean: Vec<u8> = s.bytes().filter(|&c| c != b'\r' && c != b'\n').collect();
    let (quads, rest) = clean.as_chunks::<4>();
    if !rest.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(quads.len() * 3);
    for (i, quad) in quads.iter().enumerate() {
        let pad = quad.iter().rev().take_while(|&&c| c == b'=').count();
        if pad > 2 || (pad > 0 && i + 1 != quads.len()) {
            return None;
        }
        let mut n = 0u32;
        for &c in &quad[..4 - pad] {
            n = (n << 6) | base64_digit(c)?;
        }
        n <<= 6 * pad;
        out.extend_from_slice(&n.to_be_bytes()[1..4 - pad]);
    }
    Some(out)
}

/// RFC 4648 "Base 32 with Extended Hex Alphabet", upper case, without
/// padding: the form of NSEC3 hashed owner names.
pub(crate) fn base32hex(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() * 8).div_ceil(5));
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in data {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(BASE32_HEX[((acc >> bits) & 0x1f) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(
            BASE32_HEX[((acc << (5 - bits)) & 0x1f) as usize],
        ));
    }
    out
}

/// The valid UTF-8 sequence of two to four octets that starts `s`, if
/// any. Matches Go's `utf8.DecodeRune`, which rejects overlong forms,
/// surrogates and values above U+10FFFF.
pub(crate) fn utf8_multibyte_prefix(s: &[u8]) -> Option<&str> {
    let width = match s.first()? {
        0xc2..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf4 => 4,
        _ => return None,
    };
    std::str::from_utf8(s.get(..width)?).ok()
}

/// `bytes` as a string, each octet that is not part of valid UTF-8
/// replaced by U+FFFD — the coercion Go's `encoding/json` applies when it
/// writes a Go string holding such octets.
pub(crate) fn string_from_octets(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let rest = &bytes[i..];
        if rest[0].is_ascii() {
            out.push(char::from(rest[0]));
            i += 1;
        } else if let Some(c) = utf8_multibyte_prefix(rest) {
            out.push_str(c);
            i += c.len();
        } else {
            out.push(char::REPLACEMENT_CHARACTER);
            i += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_rfc4648_vectors() {
        let cases = [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ];
        for (input, want) in cases {
            assert_eq!(base64_std(input.as_bytes()), want, "{input:?}");
        }
        assert_eq!(base64_std(&[0xde, 0xad, 0xbe, 0xef]), "3q2+7w==");
    }

    #[test]
    fn base32hex_matches_rfc4648_vectors_without_padding() {
        let cases = [
            ("", ""),
            ("f", "CO"),
            ("fo", "CPNG"),
            ("foo", "CPNMU"),
            ("foob", "CPNMUOG"),
            ("fooba", "CPNMUOJ1"),
            ("foobar", "CPNMUOJ1E8"),
        ];
        for (input, want) in cases {
            assert_eq!(base32hex(input.as_bytes()), want, "{input:?}");
        }
    }

    #[test]
    fn base64_decode_round_trips_and_rejects_malformed() {
        for input in ["", "f", "fo", "foo", "foob", "fooba", "foobar"] {
            let enc = base64_std(input.as_bytes());
            assert_eq!(base64_std_decode(&enc).as_deref(), Some(input.as_bytes()));
        }
        assert_eq!(
            base64_std_decode("Zm9v\r\nYg==").as_deref(),
            Some(&b"foob"[..])
        );
        for bad in ["Zg", "Zg=", "Z===", "Zg==Zg==", "Z=g=", "Zm9*"] {
            assert_eq!(base64_std_decode(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn hex_decode_cases() {
        assert_eq!(hex_decode("0aBc").as_deref(), Some(&[0x0a, 0xbc][..]));
        assert_eq!(hex_decode("").as_deref(), Some(&[][..]));
        assert_eq!(hex_decode("abc"), None);
        assert_eq!(hex_decode("zz"), None);
    }

    #[test]
    fn hex_cases() {
        assert_eq!(hex_lower(&[0x0a, 0xbc]), "0abc");
        assert_eq!(hex_upper(&[0x0a, 0xbc]), "0ABC");
    }

    #[test]
    fn utf8_rules_follow_go() {
        assert_eq!(utf8_multibyte_prefix(&[0xc3, 0xa9, b'x']), Some("\u{e9}"));
        assert_eq!(utf8_multibyte_prefix(&[0xef, 0xbf, 0xbd]), Some("\u{fffd}"));
        assert_eq!(utf8_multibyte_prefix(&[0xe0, 0x80, 0x80]), None); // overlong
        assert_eq!(utf8_multibyte_prefix(&[0xed, 0xa0, 0x80]), None); // surrogate
        assert_eq!(utf8_multibyte_prefix(&[0xe2, 0x9c]), None); // truncated
        assert_eq!(
            string_from_octets(&[b'a', 0xe2, 0x9c, b'b']),
            "a\u{fffd}\u{fffd}b"
        );
    }
}
