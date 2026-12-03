//! RR class constants per the IANA "DNS CLASSes" registry.

use super::rfc3597::{GENERIC_CLASS_PREFIX, parse_generic_mnemonic};
use super::{Error, name_of, value_of};

pub const CLASS_INVALID: u16 = 0;
/// Internet.
pub const CLASS_IN: u16 = 1;
/// Unassigned; kept as `UNALLOC_2` for round-trip fidelity with the
/// siblings.
pub const CLASS_UNALLOC2: u16 = 2;
pub const CLASS_CHAOS: u16 = 3;
/// Hesiod.
pub const CLASS_HS: u16 = 4;
/// Query-only.
pub const CLASS_NONE: u16 = 254;
/// Query-only.
pub const CLASS_ANY: u16 = 255;

const RR_CLASSES: &[(u16, &str)] = &[
    (CLASS_INVALID, "INVALID"),
    (CLASS_IN, "IN"),
    (CLASS_UNALLOC2, "UNALLOC_2"),
    (CLASS_CHAOS, "CHAOS"),
    (CLASS_HS, "HS"),
    (CLASS_NONE, "NONE"),
    (CLASS_ANY, "ANY"),
];

/// The canonical mnemonic for a class code, or [`Error::UnknownRRClass`].
pub fn rr_class_to_string(c: u16) -> Result<&'static str, Error> {
    name_of(RR_CLASSES, c).ok_or_else(|| Error::UnknownRRClass(c.to_string()))
}

/// The inverse of [`rr_class_to_string`]. Also accepts the RFC 3597 §5
/// generic form `CLASS<n>` (prefix case-insensitive).
pub fn string_to_rr_class(s: &str) -> Result<u16, Error> {
    if let Some(c) = parse_generic_mnemonic(s, GENERIC_CLASS_PREFIX) {
        return Ok(c);
    }
    value_of(RR_CLASSES, s).ok_or_else(|| Error::UnknownRRClass(format!("{s:?}")))
}

/// Whether `c` is acceptable in the qclass field of a request. INVALID
/// and NONE are not.
pub fn qclass_valid_for_request(c: u16) -> bool {
    matches!(c, CLASS_IN | CLASS_CHAOS | CLASS_HS | CLASS_ANY)
}
