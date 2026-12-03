//! The view of a zone that signing works from, and the NSEC chain.

use std::collections::HashMap;

use super::{Error, registry, signer_err};
use crate::types::{
    CLASS_IN, TYPE_DS, TYPE_NS, TYPE_NSEC, TYPE_NSEC3, TYPE_NSEC3PARAM, TYPE_RRSIG, TYPE_SOA,
    rr_type_name,
};
use crate::wire::split_labels;
use crate::zone::text::go_to_lower;
use crate::zone::{Registry, ResourceRecord, Zone};

/// The TTL of DNSKEY and NSEC records when the zone has no SOA to derive
/// one from.
pub(super) const DEFAULT_TTL: u32 = 3600;
/// The index of MINIMUM among the SOA RDATA fields.
const SOA_MINIMUM_FIELD: usize = 6;

/// Whether `t` is produced by signing and is therefore dropped from the
/// input before (re-)signing.
pub(super) fn is_generated_type(t: u16) -> bool {
    matches!(t, TYPE_RRSIG | TYPE_NSEC | TYPE_NSEC3 | TYPE_NSEC3PARAM)
}

/// The labels of `name`, lower-cased, right-most last; the root has none.
/// An escaped dot stays in its label (UF-014).
pub(super) fn labels_of(name: &str) -> Vec<String> {
    split_labels(&go_to_lower(name))
        .into_iter()
        .map(str::to_owned)
        .collect()
}

/// Whether `name` equals `ancestor` or is a descendant of it.
pub(super) fn is_at_or_below(name: &str, ancestor: &str) -> bool {
    let (n, a) = (labels_of(name), labels_of(ancestor));
    n.len() >= a.len() && n[n.len() - a.len()..] == a[..]
}

/// Whether `a` and `b` are the same name, case-folded.
pub(super) fn same_name(a: &str, b: &str) -> bool {
    labels_of(a) == labels_of(b)
}

/// The part of a zone that signing looks at: the owners in canonical
/// order, the types present at each, and the delegation points.
pub(super) struct ZoneView {
    pub(super) apex: String,
    /// Canonical order, each once, as written.
    pub(super) owners: Vec<String>,
    /// Lower-cased owner → the types present, in canonical order.
    pub(super) types: HashMap<String, Vec<u16>>,
    /// The delegation points (NS below the apex).
    cuts: Vec<String>,
}

impl ZoneView {
    /// Reads `z` through `reg`, ignoring generated types, and rejects
    /// records outside `apex`.
    pub(super) fn new(z: &Zone, apex: &str, reg: &Registry) -> Result<Self, Error> {
        let records = z
            .records_canonical(reg)
            .map_err(|e| signer_err(e.to_string()))?;
        let mut v = Self {
            apex: apex.to_owned(),
            owners: Vec::new(),
            types: HashMap::new(),
            cuts: Vec::new(),
        };
        for rr in records {
            if is_generated_type(rr.rr_type) {
                continue;
            }
            if !is_at_or_below(&rr.label, apex) {
                return Err(signer_err(format!(
                    "{} is outside the zone {apex}",
                    rr.label
                )));
            }
            let present = v.types.entry(go_to_lower(&rr.label)).or_insert_with(|| {
                v.owners.push(rr.label.clone());
                Vec::new()
            });
            if !present.contains(&rr.rr_type) {
                present.push(rr.rr_type);
            }
            if rr.rr_type == TYPE_NS && !same_name(&rr.label, apex) && !v.cuts.contains(&rr.label) {
                v.cuts.push(rr.label.clone());
            }
        }
        Ok(v)
    }

    /// Whether `name` is a delegation point.
    pub(super) fn is_cut(&self, name: &str) -> bool {
        self.cuts.iter().any(|c| same_name(c, name))
    }

    /// Whether `name` lies strictly below a delegation point (glue or
    /// occluded data): not authoritative, not signed, no NSEC.
    pub(super) fn is_occluded(&self, name: &str) -> bool {
        self.cuts
            .iter()
            .any(|c| !same_name(c, name) && is_at_or_below(name, c))
    }

    /// The types at `owner`.
    pub(super) fn types_at(&self, owner: &str) -> &[u16] {
        self.types
            .get(&go_to_lower(owner))
            .map_or(&[], Vec::as_slice)
    }

    /// The types at `owner` that a denial bitmap lists: at a delegation
    /// point only NS and DS.
    pub(super) fn chain_types(&self, owner: &str) -> Vec<u16> {
        let cut = self.is_cut(owner);
        self.types_at(owner)
            .iter()
            .copied()
            .filter(|&t| !cut || t == TYPE_NS || t == TYPE_DS)
            .collect()
    }

    /// The types for `owner`'s NSEC in presentation form.
    fn bitmap_text(&self, owner: &str) -> String {
        let mut present = self.chain_types(owner);
        present.extend([TYPE_RRSIG, TYPE_NSEC]);
        type_names(present)
    }
}

/// The NSEC chain for the zone at `apex` (RFC 4034 §4, RFC 4035 §2.3):
/// one NSEC per authoritative owner name in canonical order, the last
/// pointing back to the apex. Each bitmap lists the types at the owner
/// plus RRSIG and NSEC; at a delegation point only NS and DS count; names
/// below a delegation (glue) and empty non-terminals get none. Existing
/// RRSIG / NSEC / NSEC3 records in `z` are ignored.
///
/// `ttl` 0 uses min(SOA TTL, SOA MINIMUM) (RFC 9077), or 3600 without an
/// SOA at the apex.
pub fn build_nsec(z: &Zone, apex: &str, ttl: u32) -> Result<Vec<ResourceRecord>, Error> {
    let v = ZoneView::new(z, apex, &registry())?;
    let ttl = if ttl == 0 { nsec_ttl(z, apex) } else { ttl };
    let owners: Vec<&String> = v.owners.iter().filter(|o| !v.is_occluded(o)).collect();
    Ok(owners
        .iter()
        .enumerate()
        .map(|(i, owner)| {
            let next = owners.get(i + 1).map_or(apex, |n| n.as_str());
            let value = format!("{next} {}", v.bitmap_text(owner));
            ResourceRecord::new(owner.as_str(), ttl, CLASS_IN, TYPE_NSEC, value)
        })
        .collect())
}

/// `ts` sorted, once each, as space-separated mnemonics.
pub(super) fn type_names(mut ts: Vec<u16>) -> String {
    ts.sort_unstable();
    ts.dedup();
    ts.into_iter()
        .map(rr_type_name)
        .collect::<Vec<_>>()
        .join(" ")
}

/// The apex SOA record, if any.
pub(super) fn soa_at<'a>(z: &'a Zone, apex: &str) -> Option<&'a ResourceRecord> {
    z.all_records()
        .find(|rr| rr.rr_type == TYPE_SOA && same_name(&rr.label, apex))
}

/// min(SOA TTL, SOA MINIMUM) per RFC 9077, or [`DEFAULT_TTL`].
pub(super) fn nsec_ttl(z: &Zone, apex: &str) -> u32 {
    let Some(soa) = soa_at(z, apex) else {
        return DEFAULT_TTL;
    };
    soa.value
        .split_whitespace()
        .nth(SOA_MINIMUM_FIELD)
        .and_then(|m| crate::zone::text::parse_decimal(m, u64::from(u32::MAX)))
        .map_or(soa.ttl, |minimum| soa.ttl.min(minimum as u32))
}
