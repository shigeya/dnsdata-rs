//! The uncompressed domain-name codec.

use super::Error;
use super::escape::{push_escaped_label, shown, unescape_at};
use crate::codec::string_from_octets;

/// RFC 1035 §2.3.4.
pub(crate) const MAX_LABEL_LENGTH: usize = 63;
/// RFC 1035 §2.3.4.
pub(crate) const MAX_NAME_LENGTH: usize = 255;
/// The top two bits of a length octet that mark anything but a label.
const LABEL_TYPE_MASK: u8 = 0xc0;

/// Encodes a textual domain name into uncompressed DNS wire format. A
/// trailing 0x00 octet is appended only when the input ends with a dot
/// (an absolute name).
///
/// ASCII upper-case letters are lowercased per RFC 4034 §6.2; all other
/// octets are copied verbatim. `\X` and `\DDD` are read (RFC 1035 §5.1,
/// UF-014).
///
/// # Errors
///
/// [`Error::LabelTooLong`], [`Error::NameTooLong`], [`Error::BadEscape`],
/// [`Error::EmptyLabel`] or [`Error::NotAscii`].
pub fn domain_name_to_wire(name: &str) -> Result<Vec<u8>, Error> {
    name_octets_to_wire(name.as_bytes(), true)
}

/// [`domain_name_to_wire`] without the lowercasing: every octet of every
/// label is copied verbatim. For names in the RDATA of types that are not
/// on the RFC 4034 §6.2 list of types whose canonical form lowercases
/// embedded names — NSEC (removed by RFC 6840 §5.1) and every type
/// defined later, such as SVCB / HTTPS.
pub fn domain_name_to_wire_preserve_case(name: &str) -> Result<Vec<u8>, Error> {
    name_octets_to_wire(name.as_bytes(), false)
}

/// The shared encoder, over octets so that names holding octets that are
/// not UTF-8 encode as they do in the Go sibling. A backslash starts an
/// RFC 1035 §5.1 escape (`\X` or `\DDD`, UF-014); only a dot that is not
/// escaped ends a label, and the label length counts octets.
pub(crate) fn name_octets_to_wire(name: &[u8], lowercase: bool) -> Result<Vec<u8>, Error> {
    let mut out = Vec::with_capacity(name.len() + 1);
    let mut label = Vec::with_capacity(MAX_LABEL_LENGTH);
    let l = name.len();
    let mut i = 0;
    while i < l {
        label.clear();
        while i < l && name[i] != b'.' {
            let (c, next) = if name[i] == b'\\' {
                unescape_at(name, i)?
            } else if !name[i].is_ascii() {
                return Err(Error::NotAscii(shown(name)));
            } else {
                (name[i], i + 1)
            };
            label.push(if lowercase { c.to_ascii_lowercase() } else { c });
            i = next;
        }
        if label.is_empty() && l > 1 {
            return Err(Error::EmptyLabel(shown(name)));
        }
        if !label.is_empty() {
            if label.len() > MAX_LABEL_LENGTH {
                return Err(Error::LabelTooLong(format!("{} octets", label.len())));
            }
            out.push(label.len() as u8);
            out.extend_from_slice(&label);
        }
        if i < l {
            // consumed a dot; a trailing dot makes the name absolute
            i += 1;
            if i == l {
                out.push(0x00);
            }
        }
    }
    if out.len() > MAX_NAME_LENGTH {
        return Err(Error::NameTooLong(format!("{} octets", out.len())));
    }
    Ok(out)
}

/// Decodes an uncompressed DNS name from wire format. The result ends
/// with a dot iff the input was terminated by a 0x00 octet.
///
/// Fails with [`Error::Compressed`] on a compression pointer and
/// [`Error::Truncated`] if the buffer ends mid-label. Label octets are
/// presented with the RFC 1035 §5.1 escapes (UF-014).
pub fn wire_to_domain_name(wire: &[u8]) -> Result<String, Error> {
    let mut out = Vec::with_capacity(wire.len());
    let l = wire.len();
    let mut i = 0;
    while i < l {
        let s = wire[i];
        if s == 0x00 {
            out.push(b'.');
            i += 1;
            continue;
        }
        if s & LABEL_TYPE_MASK != 0 {
            return Err(Error::Compressed(format!("at offset {i}")));
        }
        let n = usize::from(s);
        if i + 1 + n > l {
            return Err(Error::Truncated(format!(
                "label of {n} octets at offset {i}"
            )));
        }
        if i != 0 {
            out.push(b'.');
        }
        push_escaped_label(&mut out, &wire[i + 1..i + 1 + n]); // UF-014
        i += 1 + n;
    }
    Ok(string_from_octets(&out))
}
