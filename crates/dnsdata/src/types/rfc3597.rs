//! RFC 3597 §5 generic mnemonics: any RR type may be written as
//! `TYPE<n>` and any class as `CLASS<n>` (decimal, 0-65535, prefix
//! matched case-insensitively).

use super::rrclass::rr_class_to_string;
use super::rrtype::rr_type_to_string;

pub(super) const GENERIC_TYPE_PREFIX: &str = "TYPE";
pub(super) const GENERIC_CLASS_PREFIX: &str = "CLASS";

/// Parses `<prefix><decimal>` with the prefix matched case-insensitively.
/// `None` for anything else, including out-of-range values and a sign.
pub(super) fn parse_generic_mnemonic(s: &str, prefix: &str) -> Option<u16> {
    let (head, digits) = (s.as_bytes().get(..prefix.len())?, s.get(prefix.len()..)?);
    if digits.is_empty() || !head.eq_ignore_ascii_case(prefix.as_bytes()) {
        return None;
    }
    if !digits.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// The mnemonic for `t`, falling back to the RFC 3597 `TYPE<n>` form for
/// types without one. It never fails, so it is the right choice wherever
/// presentation output needs a type name.
pub fn rr_type_name(t: u16) -> String {
    rr_type_to_string(t).map_or_else(|_| format!("{GENERIC_TYPE_PREFIX}{t}"), str::to_owned)
}

/// The mnemonic for `c`, falling back to the RFC 3597 `CLASS<n>` form for
/// classes without one.
pub fn rr_class_name(c: u16) -> String {
    rr_class_to_string(c).map_or_else(|_| format!("{GENERIC_CLASS_PREFIX}{c}"), str::to_owned)
}
