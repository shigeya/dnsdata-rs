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
        // The records of an RRset follow each other in most answers, and the
        // same text is the same name.
        let in_newest = (self.rrsets.last().and_then(|set| set.last()))
            .is_some_and(|last| last.rr_type == rr.rr_type && last.label == rr.label);
        let at = if in_newest {
            self.rrsets.len() - 1
        } else {
            let key = (canonical_name(&rr.label), rr.rr_type);
            *self.index.entry(key).or_insert_with(|| {
                self.rrsets.push(Vec::new());
                self.rrsets.len() - 1
            })
        };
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

/// Which records form an RRset: those of one owner name, however each
/// spells it, and one type, in the order they were added.
#[cfg(test)]
mod tests {
    use super::*;

    const IN: u16 = 1;
    const CH: u16 = 3;
    const A: u16 = 1;
    const TXT: u16 = 16;

    fn a(label: &str, i: usize, class: u16) -> ResourceRecord {
        ResourceRecord::new(label, 300, class, A, format!("192.0.2.{i}"))
    }

    fn zone_of(records: &[ResourceRecord]) -> Zone {
        let mut z = Zone::new();
        for rr in records {
            assert_eq!(z.add_rr(rr.clone()).value, rr.value);
        }
        z
    }

    fn fields<'a>(
        records: impl IntoIterator<Item = &'a ResourceRecord>,
    ) -> Vec<(&'a str, u16, &'a str)> {
        records
            .into_iter()
            .map(|rr| (rr.label.as_str(), rr.class, rr.value.as_str()))
            .collect()
    }

    #[test]
    fn all_spellings_of_a_name_are_one_rrset() {
        let spellings = [
            "www.example.",
            "WWW.example.",
            "\\119ww.example.",
            "www.example",
            "www.example.",
            "www.example.",
            "wWw.EXAMPLE",
            "\\w\\w\\w.example.",
            "www.example.",
        ];
        let records: Vec<_> = (spellings.iter().enumerate())
            .map(|(i, label)| a(label, i, IN))
            .collect();
        let z = zone_of(&records);
        for name in spellings {
            assert_eq!(fields(z.find_rr_set(name, A)), fields(&records), "{name}");
        }
        assert_eq!(fields(z.all_records()), fields(&records));
    }

    #[test]
    fn another_name_or_type_is_another_rrset() {
        let same = ["a.example.", "A.example.", "a.example", "\\097.example."];
        let names = [&same[..], &["b.example.", "a\\.example.", "example.", "."]].concat();
        let mut records = vec![];
        for round in 0..3 {
            for (i, label) in names.iter().enumerate() {
                records.push(a(label, 10 * round + i, IN));
                for text in ["one", "two"] {
                    let value = format!("\"{round} {i} {text}\"");
                    records.push(ResourceRecord::new(*label, 300, IN, TXT, &value));
                }
            }
        }
        let z = zone_of(&records);
        let groups = [
            &same[..],
            &names[4..5],
            &names[5..6],
            &names[6..7],
            &names[7..],
        ];
        for group in groups {
            for rr_type in [A, TXT] {
                let want = (records.iter())
                    .filter(|rr| rr.rr_type == rr_type && group.contains(&rr.label.as_str()));
                assert_eq!(
                    fields(z.find_rr_set(group[0], rr_type)),
                    fields(want),
                    "{group:?} {rr_type}"
                );
            }
        }
        assert_eq!(z.len(), records.len());
    }

    /// As in dnsdata-go: whether an RRset may have two is for the caller.
    #[test]
    fn the_class_makes_no_difference() {
        let records = [
            a("www.example.", 1, IN),
            a("www.example.", 1, CH),
            a("WWW.example.", 2, CH),
            a("www.example.", 2, IN),
        ];
        let z = zone_of(&records);
        assert_eq!(fields(z.find_rr_set("www.example.", A)), fields(&records));
    }

    /// The RRset added to last is not always the one made last.
    #[test]
    fn back_to_an_rrset_made_before() {
        let records = [
            "a.example.",
            "b.example.",
            "a.example.",
            "a.example.",
            "b.example.",
        ];
        let records: Vec<_> = (records.iter().enumerate())
            .map(|(i, label)| a(label, i, IN))
            .collect();
        let z = zone_of(&records);
        let values = |name| -> Vec<&str> {
            (z.find_rr_set(name, A).iter())
                .map(|rr| rr.value.as_str())
                .collect()
        };
        assert_eq!(
            values("a.example."),
            ["192.0.2.0", "192.0.2.2", "192.0.2.3"]
        );
        assert_eq!(values("b.example."), ["192.0.2.1", "192.0.2.4"]);
    }
}
