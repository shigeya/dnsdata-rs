//! A zone: resource records grouped into RRsets.

use std::collections::HashMap;

use super::{Error, ResourceRecord};
use crate::wire::canonical_name;

/// The key of an RRset: owner name (in canonical spelling, so that every
/// record an RRSIG over the owner covers is in the one RRset, however each
/// spells it) and type.
type RRsetKey = (String, u16);

/// A collection of resource records keyed by (owner name, type).
/// Records with the same key form an RRset, kept in insertion order; the
/// RRsets are kept in the order their first record was added. Owner names
/// that differ only in the case of ASCII letters (RFC 4343), in how an
/// octet is escaped or in the final dot are the same name; each record
/// keeps the label it was added with.
///
/// dnsdata-go leaves the order of RRsets to map iteration; here it is
/// fixed. Use [`Zone::records_canonical`] for the order DNSSEC defines.
#[derive(Debug, Clone, Default)]
pub struct Zone {
    rrsets: Vec<Vec<ResourceRecord>>,
    index: HashMap<RRsetKey, usize>,
}

impl Zone {
    /// An empty zone.
    pub fn new() -> Self {
        Self::default()
    }

    /// Builds a record from its fields (class and type as mnemonics) and
    /// adds it.
    pub fn add_rr_from_mnemonics(
        &mut self,
        label: &str,
        ttl: u32,
        class: &str,
        rr_type: &str,
        value: &str,
    ) -> Result<&ResourceRecord, Error> {
        let rr = ResourceRecord::from_mnemonics(label, ttl, class, rr_type, value)?;
        Ok(self.add_rr(rr))
    }

    /// Appends `rr` to its RRset and returns it.
    pub fn add_rr(&mut self, rr: ResourceRecord) -> &ResourceRecord {
        let key = (canonical_name(&rr.label), rr.rr_type);
        let at = *self.index.entry(key).or_insert_with(|| {
            self.rrsets.push(Vec::new());
            self.rrsets.len() - 1
        });
        let set = &mut self.rrsets[at];
        set.push(rr);
        &set[set.len() - 1]
    }

    /// The first record of the RRset (`name`, `rr_type`).
    pub fn find_rr(&self, name: &str, rr_type: u16) -> Option<&ResourceRecord> {
        self.find_rr_set(name, rr_type).first()
    }

    /// The records of the RRset (`name`, `rr_type`); empty when there is
    /// none.
    pub fn find_rr_set(&self, name: &str, rr_type: u16) -> &[ResourceRecord] {
        self.index
            .get(&(canonical_name(name), rr_type))
            .map_or(&[], |&at| self.rrsets[at].as_slice())
    }

    /// Every record of the zone, RRset by RRset.
    pub fn all_records(&self) -> impl Iterator<Item = &ResourceRecord> {
        self.rrsets.iter().flatten()
    }

    /// The number of records.
    pub fn len(&self) -> usize {
        self.rrsets.iter().map(Vec::len).sum()
    }

    /// Whether the zone holds no record.
    pub fn is_empty(&self) -> bool {
        self.rrsets.is_empty()
    }

    /// The presentation form of every record, one per line; only records
    /// of `only_type` when it is not 0.
    pub fn print(&self, only_type: u16) -> String {
        join_lines(self.all_records(), only_type)
    }
}

/// The presentation form of `records`, one per line, filtered to
/// `only_type` when it is not 0.
pub(super) fn join_lines<'a>(
    records: impl Iterator<Item = &'a ResourceRecord>,
    only_type: u16,
) -> String {
    records
        .filter(|rr| only_type == 0 || rr.rr_type == only_type)
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n")
}
