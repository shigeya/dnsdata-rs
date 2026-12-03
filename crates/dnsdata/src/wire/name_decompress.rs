//! Decoding of possibly-compressed names (RFC 1035 §4.1.4).

use super::Error;
use super::escape::push_escaped_label;
use super::name::MAX_LABEL_LENGTH;
use crate::codec::string_from_octets;

/// The cap on pointer indirections in one name. Any well-formed message
/// hits the 255-octet name limit long before this; it exists to abort
/// obviously malicious input.
const MAX_POINTER_HOPS: usize = 32;
const POINTER_MARK: u8 = 0xc0;
const POINTER_OFFSET_MASK: u8 = 0x3f;

/// Decodes a possibly-compressed DNS name from `msg` starting at
/// `offset`. Returns the name (absolute, with the trailing dot) and the
/// offset of the first octet after the name *as it appears at `offset`*:
/// compression pointers advance the cursor past the pointer octets only.
///
/// Errors: [`Error::Truncated`] (also for the reserved 0x40 / 0x80 length
/// prefixes), [`Error::LabelTooLong`], [`Error::PointerForward`] and
/// [`Error::PointerLoop`]. Label octets are presented with the RFC 1035
/// §5.1 escapes (UF-014).
pub fn parse_domain_name(msg: &[u8], offset: usize) -> Result<(String, usize), Error> {
    let (octets, next) = parse_domain_name_octets(msg, offset)?;
    Ok((string_from_octets(&octets), next))
}

/// [`parse_domain_name`] returning the dotted name as raw octets.
pub(crate) fn parse_domain_name_octets(
    msg: &[u8],
    offset: usize,
) -> Result<(Vec<u8>, usize), Error> {
    if offset >= msg.len() {
        return Err(Error::Truncated(format!(
            "offset {offset} out of bounds (len={})",
            msg.len()
        )));
    }
    let mut labels: Vec<&[u8]> = Vec::new();
    let mut pos = offset;
    let mut next: Option<usize> = None;
    let mut visited: Vec<usize> = Vec::new();
    loop {
        let b = *msg
            .get(pos)
            .ok_or_else(|| Error::Truncated(format!("at offset {pos}")))?;
        if b == 0 {
            return Ok((assemble_name(&labels), next.unwrap_or(pos + 1)));
        }
        if b & POINTER_MARK == POINTER_MARK {
            let low = *msg
                .get(pos + 1)
                .ok_or_else(|| Error::Truncated(format!("pointer at offset {pos}")))?;
            let ptr = (usize::from(b & POINTER_OFFSET_MASK) << 8) | usize::from(low);
            if ptr >= pos {
                return Err(Error::PointerForward(format!(
                    "pointer 0x{ptr:04x} at offset {pos}"
                )));
            }
            next.get_or_insert(pos + 2);
            if visited.contains(&ptr) {
                return Err(Error::PointerLoop(format!("revisit 0x{ptr:04x}")));
            }
            visited.push(ptr);
            if visited.len() > MAX_POINTER_HOPS {
                return Err(Error::PointerLoop("too many pointer hops".into()));
            }
            pos = ptr;
            continue;
        }
        if b & POINTER_MARK != 0 {
            return Err(Error::Truncated(format!(
                "invalid label length byte 0x{b:02x} at {pos}"
            )));
        }
        let length = usize::from(b);
        if length > MAX_LABEL_LENGTH {
            return Err(Error::LabelTooLong(format!(
                "label length {length} at {pos}"
            )));
        }
        pos += 1;
        let label = msg
            .get(pos..pos + length)
            .ok_or_else(|| Error::Truncated(format!("label of {length} octets at offset {pos}")))?;
        labels.push(label);
        pos += length;
    }
}

/// Joins labels into a dotted, absolute name in presentation form; no
/// labels is the root.
fn assemble_name(labels: &[&[u8]]) -> Vec<u8> {
    if labels.is_empty() {
        return vec![b'.'];
    }
    let mut out = Vec::with_capacity(labels.iter().map(|l| l.len() + 1).sum());
    for label in labels {
        push_escaped_label(&mut out, label); // RFC 1035 §5.1 escapes (UF-014)
        out.push(b'.');
    }
    out
}
