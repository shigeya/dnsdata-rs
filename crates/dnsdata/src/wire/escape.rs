//! RFC 1035 §5.1 escapes in domain names in presentation form (UF-014).
//!
//! Mirrors dnsdata-go `wire/escape.go`: a label octet `.` or `\` is
//! written `\.` or `\\`, any octet outside 0x21–0x7e as `\DDD`, so a name
//! in presentation form is printable ASCII and reads back to the same
//! octets.

use super::Error;

/// Octets outside `PRINTABLE_MIN..=PRINTABLE_MAX` are written as `\DDD`.
const PRINTABLE_MIN: u8 = 0x21;
const PRINTABLE_MAX: u8 = 0x7e;
const ESCAPE_DIGITS: usize = 3;

/// Appends `label` in presentation form: `.` and `\` as `\.` and `\\`,
/// any octet outside 0x21–0x7e as `\DDD`, the rest as they are.
pub(crate) fn push_escaped_label(out: &mut Vec<u8>, label: &[u8]) {
    for &c in label {
        match c {
            b'.' | b'\\' => out.extend_from_slice(&[b'\\', c]),
            c if !(PRINTABLE_MIN..=PRINTABLE_MAX).contains(&c) => {
                out.extend_from_slice(format!("\\{c:03}").as_bytes());
            }
            c => out.push(c),
        }
    }
}

/// `name`, quoted, for the text of an error.
pub(super) fn shown(name: &[u8]) -> String {
    format!("{:?}", String::from_utf8_lossy(name))
}

/// Reads the escape that starts with the backslash at `name[i]` and
/// returns its octet and the index after it.
pub(crate) fn unescape_at(name: &[u8], i: usize) -> Result<(u8, usize), Error> {
    let Some(&first) = name.get(i + 1) else {
        return Err(Error::BadEscape(format!(
            "backslash at the end of {}",
            shown(name)
        )));
    };
    if !first.is_ascii() {
        return Err(Error::NotAscii(shown(name)));
    }
    if !first.is_ascii_digit() {
        return Ok((first, i + 2));
    }
    let digits = name
        .get(i + 1..i + 1 + ESCAPE_DIGITS)
        .filter(|d| d.iter().all(u8::is_ascii_digit))
        .ok_or_else(|| Error::BadEscape(format!("short \\DDD in {}", shown(name))))?;
    let v = digits
        .iter()
        .fold(0u32, |acc, d| acc * 10 + u32::from(d - b'0'));
    // a \DDD above 255 is not an octet
    let octet =
        u8::try_from(v).map_err(|_| Error::BadEscape(format!("\\{v:03} in {}", shown(name))))?;
    Ok((octet, i + 1 + ESCAPE_DIGITS))
}

/// The octets of one label in presentation form (as [`split_labels`]
/// returns it), with its escapes read.
///
/// # Errors
///
/// [`Error::BadEscape`] for a backslash at the end, or a `\DDD` that is
/// not three decimal digits or is above 255.
pub fn unescape_label(label: &str) -> Result<Vec<u8>, Error> {
    let bytes = label.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            let (c, next) = unescape_at(bytes, i)?;
            out.push(c);
            i = next;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Ok(out)
}

/// Whether a name in presentation form ends with a dot that is not
/// escaped (`a.` and `a\\.` do, `a\.` does not).
#[must_use]
pub fn is_fully_qualified(name: &str) -> bool {
    let Some(rest) = name.strip_suffix('.') else {
        return false;
    };
    let backslashes = rest.bytes().rev().take_while(|&b| b == b'\\').count();
    backslashes % 2 == 0
}

/// `name` without its final dot when that dot is not escaped
/// ([`is_fully_qualified`]), and `name` as it is otherwise: `a.` gives
/// `a`, `a\.` stays `a\.`.
#[must_use]
pub fn trim_final_dot(name: &str) -> &str {
    if is_fully_qualified(name) {
        &name[..name.len() - 1]
    } else {
        name
    }
}

/// Splits a name in presentation form into its labels, left-most first,
/// still in presentation form. Only a dot that is not escaped separates
/// labels, and a final such dot (the root) is dropped; the root, `.` or
/// the empty name, has no labels. A malformed escape is left in the label
/// it is in.
#[must_use]
pub fn split_labels(name: &str) -> Vec<&str> {
    let bytes = name.as_bytes();
    let mut labels = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            // the escaped octet, or the first digit of \DDD, is not a separator
            b'\\' => i += 1,
            b'.' => {
                labels.push(&name[start..i]);
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    if start < bytes.len() {
        labels.push(&name[start..]);
    }
    if labels == [""] {
        return Vec::new();
    }
    labels
}
