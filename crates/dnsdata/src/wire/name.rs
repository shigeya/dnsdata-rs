//! The uncompressed domain-name codec.

use super::Error;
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
/// octets are copied verbatim. No escapes are interpreted.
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
/// not UTF-8 encode as they do in the Go sibling.
pub(crate) fn name_octets_to_wire(name: &[u8], lowercase: bool) -> Result<Vec<u8>, Error> {
    let mut out = Vec::with_capacity(name.len() + 1);
    let l = name.len();
    let mut i = 0;
    while i < l {
        let j = name[i..]
            .iter()
            .position(|&b| b == b'.')
            .map_or(l, |p| i + p);
        let label = &name[i..j];
        if !label.is_empty() {
            if label.len() > MAX_LABEL_LENGTH {
                return Err(Error::LabelTooLong(format!("{} octets", label.len())));
            }
            out.push(label.len() as u8);
            out.extend(
                label
                    .iter()
                    .map(|&b| if lowercase { b.to_ascii_lowercase() } else { b }),
            );
        }
        if j < l {
            i = j + 1;
            if i == l {
                out.push(0x00);
            }
        } else {
            i = j;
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
/// [`Error::Truncated`] if the buffer ends mid-label. Label octets that
/// are not UTF-8 become U+FFFD.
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
        out.extend_from_slice(&wire[i + 1..i + 1 + n]);
        i += 1 + n;
    }
    Ok(string_from_octets(&out))
}
