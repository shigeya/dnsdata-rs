//! DNSSEC canonical order (RFC 4034 §6).

use std::cmp::Ordering;

use super::error::rdata;
use super::records::join_lines;
use super::{Error, Registry, ResourceRecord, Zone};
use crate::types::rr_type_name;
use crate::wire::{Builder, canonical_labels, unescape_label};

/// Compares `a` and `b` in DNSSEC canonical name order (RFC 4034 §6.1):
/// labels compared right to left, case-folded to lower case, a name
/// sorting before its own descendants. The trailing dot is optional;
/// `""` and `"."` both mean the root.
pub fn compare_canonical_names(a: &str, b: &str) -> Ordering {
    let (la, lb) = (label_octets(a), label_octets(b));
    la.iter()
        .rev()
        .zip(lb.iter().rev())
        .map(|(x, y)| x.cmp(y))
        .find(|o| o.is_ne())
        .unwrap_or_else(|| la.len().cmp(&lb.len()))
}

/// The labels of `name`, left-most first, each as its octets (escapes
/// read, UF-014) with ASCII letters lower-cased, which RFC 4034 §6.1
/// compares; none for the root. A label whose escape is malformed is
/// compared as written.
fn label_octets(name: &str) -> Vec<Vec<u8>> {
    canonical_labels(name)
        .into_iter()
        .map(|l| unescape_label(&l).unwrap_or_else(|_| l.into_bytes()))
        .collect()
}

/// A record with its encoded RDATA, for sorting.
struct Keyed<'a> {
    rr: &'a ResourceRecord,
    rdata: Vec<u8>,
}

fn compare_keyed(a: &Keyed<'_>, b: &Keyed<'_>) -> Ordering {
    compare_canonical_names(&a.rr.label, &b.rr.label)
        .then(a.rr.rr_type.cmp(&b.rr.rr_type))
        .then(a.rr.class.cmp(&b.rr.class))
        .then_with(|| a.rdata.cmp(&b.rdata))
}

/// The octets of the RDLENGTH field in front of the RDATA.
const RDLENGTH_OCTETS: usize = 2;

/// The RDATA of `rr`, without its length. A record that
/// [`ResourceRecord::wire_body`] writes nothing for, having no encoder, is
/// an RDATA format error (UF-059).
pub(super) fn encode_rdata(rr: &ResourceRecord, reg: &Registry) -> Result<Vec<u8>, Error> {
    let mut b = Builder::new();
    rr.wire_body(reg, &mut b)?;
    b.as_bytes()
        .get(RDLENGTH_OCTETS..)
        .map(<[u8]>::to_vec)
        .ok_or_else(|| {
            rdata(format!(
                "no encoder for type {} (register handlers or use the \\# form)",
                rr_type_name(rr.rr_type)
            ))
        })
}

impl Zone {
    /// Every record in RFC 4034 §6 canonical order: owner name (§6.1),
    /// then type, then class, then the canonical (wire) RDATA (§6.3),
    /// with the RDATA written through `reg`. Exact duplicates (same
    /// owner, type, class and RDATA octets) appear once. The order does
    /// not depend on insertion order.
    ///
    /// Fails when a record does not encode, a record of a type without an
    /// encoder whose RDATA is known only as text included, since its place
    /// would be undefined. Register the handler of the type
    /// ([`Registry::with_zone_handlers`]) or write the RDATA in the `\#`
    /// form.
    pub fn records_canonical(&self, reg: &Registry) -> Result<Vec<&ResourceRecord>, Error> {
        let mut keyed = self
            .all_records()
            .map(|rr| {
                let rdata = encode_rdata(rr, reg)?;
                Ok(Keyed { rr, rdata })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        keyed.sort_by(compare_keyed);
        keyed.dedup_by(|a, b| compare_keyed(a, b).is_eq());
        Ok(keyed.into_iter().map(|k| k.rr).collect())
    }

    /// [`Zone::print`] in the order of [`Zone::records_canonical`]. The
    /// text is a valid master file for a general authoritative server
    /// when every owner is fully qualified.
    pub fn print_canonical(&self, only_type: u16, reg: &Registry) -> Result<String, Error> {
        let records = self.records_canonical(reg)?;
        Ok(join_lines(records.into_iter(), only_type))
    }
}
