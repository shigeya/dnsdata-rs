//! NSEC (RFC 4034 §4), and the type-bitmap checks NSEC3 shares.

use std::any::Any;
use std::cmp::Ordering;

use super::Error;
use super::canon::equal_canonical_names;
use super::error::presentation;
use crate::types::{
    TYPE_CNAME, TYPE_DS, TYPE_NS, TYPE_NSEC, TYPE_RRSIG, TYPE_SOA, string_to_rr_type,
};
use crate::wire::{
    Builder, decode_type_bitmap, domain_name_to_wire_preserve_case, encode_type_bitmap,
};
use crate::zone::{self, RecordHandler, compare_canonical_names};

/// The RDATA of an NSEC record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nsec {
    /// The next owner name, as written.
    pub next_domain: String,
    /// The encoded type bitmap (RFC 4034 §4.1.2).
    pub type_bitmap: Vec<u8>,
    /// The types of the bitmap, ascending.
    pub covered_types: Vec<u16>,
}

impl Nsec {
    /// Parses the presentation form `next-domain type…`. A type mnemonic
    /// that is not known is skipped (as in dnsdata-go and dnsdata-js), so
    /// a zone from a newer signer still reads. Empty text is a
    /// presentation-form error.
    pub fn parse(value: &str) -> Result<Self, Error> {
        let mut fields = value.split_whitespace();
        let next_domain = fields
            .next()
            .ok_or_else(|| presentation(format!("NSEC: {value:?}")))?;
        let covered_types = parse_types(fields);
        Ok(Self {
            next_domain: next_domain.to_owned(),
            type_bitmap: encode_type_bitmap(&covered_types),
            covered_types,
        })
    }

    /// Whether the bitmap holds `t`.
    pub fn covers_type(&self, t: u16) -> bool {
        covers_type(&self.covered_types, t)
    }

    /// Whether `qname` is `owner` (this record's owner name) in canonical
    /// order: a matching denial.
    pub fn matches_name(&self, owner: &str, qname: &str) -> bool {
        equal_canonical_names(owner, qname)
    }

    /// Whether `qname` falls strictly between `owner` and the next domain
    /// in canonical order (RFC 4035 §5.4). A next domain at or before the
    /// owner is the last NSEC of the zone, which wraps around.
    pub fn covers_name(&self, owner: &str, qname: &str) -> bool {
        covers(
            compare_canonical_names(qname, owner),
            compare_canonical_names(qname, &self.next_domain),
            compare_canonical_names(&self.next_domain, owner),
        )
    }

    /// Whether the bitmap fits a NODATA proof for `qtype`: neither
    /// `qtype` nor CNAME present (RFC 4035 §5.4). `false` for NSEC and
    /// RRSIG: a name with an NSEC has both, whatever the bitmap says, which
    /// is not to be looked at for them (RFC 4035 §5.4; UF-074). The caller
    /// checks that the owner is the query name.
    pub fn proves_no_data(&self, qtype: u16) -> bool {
        !matches!(qtype, TYPE_NSEC | TYPE_RRSIG) && proves_no_data(&self.covered_types, qtype)
    }

    /// Whether the bitmap has the shape of a signed delegation without
    /// DS: NS present; DS, SOA and CNAME absent. The caller checks that
    /// the record matches or covers the child name.
    pub fn proves_no_ds(&self) -> bool {
        proves_no_ds(&self.covered_types)
    }
}

impl RecordHandler for Nsec {
    /// The next domain keeps its case: RFC 6840 §5.1 takes NSEC off the
    /// RFC 4034 §6.2 list, so its canonical form is not lower-cased.
    fn wire_body(&self, b: &mut Builder) -> Result<(), zone::Error> {
        let next =
            domain_name_to_wire_preserve_case(&self.next_domain).map_err(zone::Error::Name)?;
        // Truncated to 16 bits as dnsdata-go's uint16 conversion does.
        b.append_u16((next.len() + self.type_bitmap.len()) as u16);
        b.append_bytes(&next);
        b.append_bytes(&self.type_bitmap);
        Ok(())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// The types of an RFC 4034 §4.1.2 bitmap, as a presentation-form error
/// when it does not decode.
pub fn decode_bitmap(bitmap: &[u8]) -> Result<Vec<u16>, Error> {
    decode_type_bitmap(bitmap).map_err(|e| presentation(format!("NSEC bitmap: {e}")))
}

/// The known type mnemonics among `fields`, ascending.
pub(super) fn parse_types<'a>(fields: impl Iterator<Item = &'a str>) -> Vec<u16> {
    let mut types: Vec<u16> = fields.filter_map(|f| string_to_rr_type(f).ok()).collect();
    types.sort_unstable();
    types
}

pub(super) fn covers_type(sorted: &[u16], t: u16) -> bool {
    sorted.binary_search(&t).is_ok()
}

/// The "covers" test of NSEC and NSEC3 from three comparisons: target
/// against owner, target against next, next against owner.
pub(super) fn covers(to_owner: Ordering, to_next: Ordering, next_to_owner: Ordering) -> bool {
    if to_owner.is_eq() || to_next.is_eq() {
        return false;
    }
    if next_to_owner.is_le() {
        return to_owner.is_gt() || to_next.is_lt();
    }
    to_owner.is_gt() && to_next.is_lt()
}

pub(super) fn proves_no_data(sorted: &[u16], qtype: u16) -> bool {
    // A CNAME at the name does not stand in for these: the absence of
    // `qtype` in the bitmap is the proof itself.
    let is_at_cname = matches!(qtype, TYPE_CNAME | TYPE_NSEC | TYPE_RRSIG);
    !covers_type(sorted, qtype) && (is_at_cname || !covers_type(sorted, TYPE_CNAME))
}

/// A CNAME is never at a delegation, and with one the bitmap denies no type
/// (RFC 6840 §4.3, RFC 5155 §8.6; UF-072).
pub(super) fn proves_no_ds(sorted: &[u16]) -> bool {
    covers_type(sorted, TYPE_NS)
        && ![TYPE_DS, TYPE_SOA, TYPE_CNAME]
            .iter()
            .any(|&t| covers_type(sorted, t))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn covers_wraps_at_the_zone_end() {
        use Ordering::{Equal, Greater, Less};
        assert!(covers(Greater, Less, Greater));
        assert!(!covers(Less, Less, Greater));
        assert!(!covers(Equal, Less, Greater));
        assert!(covers(Greater, Greater, Less));
        assert!(covers(Less, Less, Less));
        assert!(!covers(Less, Greater, Equal));
    }
}
