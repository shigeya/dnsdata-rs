//! The read-only index of one zone, and the name helpers it uses.

use std::collections::{HashMap, HashSet};

use super::ConfigError;
use super::nsec3::Nsec3Chain;
use crate::dnssec::{Nsec, Rrsig};
use crate::types::{TYPE_DNAME, TYPE_NS, TYPE_NSEC, TYPE_NSEC3, TYPE_RRSIG};
use crate::zone::ResourceRecord;

/// `name` in lower case and fully qualified.
pub(super) fn normalize(name: &str) -> String {
    let mut n = name.trim().to_lowercase();
    if !n.ends_with('.') {
        n.push('.');
    }
    n
}

/// The labels of `name`, left-most first; the root has none.
pub(super) fn labels(name: &str) -> Vec<&str> {
    let trimmed = name.strip_suffix('.').unwrap_or(name);
    if trimmed.is_empty() {
        Vec::new()
    } else {
        trimmed.split('.').collect()
    }
}

/// Whether `name` equals `ancestor` or descends from it. Both must be
/// normalised.
pub(super) fn is_at_or_below(name: &str, ancestor: &str) -> bool {
    let (n, a) = (labels(name), labels(ancestor));
    n.len() >= a.len() && n[n.len() - a.len()..] == a[..]
}

/// The name one label shorter; the root is its own parent.
pub(super) fn parent(name: &str) -> String {
    let l = labels(name);
    if l.len() <= 1 {
        ".".to_string()
    } else {
        format!("{}.", l[1..].join("."))
    }
}

/// `*.<name>`.
pub(super) fn wildcard_of(name: &str) -> String {
    if name == "." {
        "*.".to_string()
    } else {
        format!("*.{name}")
    }
}

/// The ancestor of `name` one label below `ce`.
pub(super) fn next_closer(name: &str, ce: &str) -> String {
    let l = labels(name);
    let keep = (labels(ce).len() + 1).min(l.len());
    format!("{}.", l[l.len() - keep..].join("."))
}

/// A record of the zone; `covered` is the type an RRSIG covers (0 for
/// other types).
struct Entry {
    rr: ResourceRecord,
    covered: u16,
}

/// A read-only view of one zone, built once by the authority's builder.
pub(super) struct ZoneIndex {
    pub(super) apex: String,
    by_name: HashMap<String, Vec<Entry>>,
    /// Owners and their ancestors down to the apex.
    exists: HashSet<String>,
    /// Delegation points.
    cuts: Vec<String>,
    nsecs: Vec<(String, Nsec)>,
    /// `None` when the zone has no NSEC3.
    pub(super) nsec3: Option<Nsec3Chain>,
}

impl ZoneIndex {
    pub(super) fn new(apex: String, records: Vec<ResourceRecord>) -> Result<Self, ConfigError> {
        let mut idx = Self {
            apex,
            by_name: HashMap::new(),
            exists: HashSet::new(),
            cuts: Vec::new(),
            nsecs: Vec::new(),
            nsec3: None,
        };
        for rr in records {
            idx.add(rr)?;
        }
        Ok(idx)
    }

    fn add(&mut self, rr: ResourceRecord) -> Result<(), ConfigError> {
        let owner = normalize(&rr.label);
        if !is_at_or_below(&owner, &self.apex) {
            return Err(ConfigError(format!(
                "{} is outside the zone {}",
                rr.label, self.apex
            )));
        }
        let mut n = owner.clone();
        while self.exists.insert(n.clone()) && n != self.apex {
            n = parent(&n);
        }
        let mut covered = 0;
        match rr.rr_type {
            TYPE_RRSIG => {
                let sig = Rrsig::parse(&rr.value)
                    .map_err(|e| ConfigError(format!("RRSIG at {}: {e}", rr.label)))?;
                covered = sig.type_covered;
            }
            TYPE_NSEC => {
                let nsec = Nsec::parse(&rr.value)
                    .map_err(|e| ConfigError(format!("NSEC at {}: {e}", rr.label)))?;
                self.nsecs.push((owner.clone(), nsec));
            }
            TYPE_NSEC3 => {
                self.nsec3
                    .get_or_insert_with(Nsec3Chain::default)
                    .add(&owner, &rr.value)?;
            }
            TYPE_NS if owner != self.apex && !self.cuts.contains(&owner) => {
                self.cuts.push(owner.clone());
            }
            _ => {}
        }
        self.by_name
            .entry(owner)
            .or_default()
            .push(Entry { rr, covered });
        Ok(())
    }

    /// Whether `name` owns records.
    pub(super) fn owns_records(&self, name: &str) -> bool {
        self.by_name.get(name).is_some_and(|e| !e.is_empty())
    }

    /// Whether `name` exists: it owns records or is an empty
    /// non-terminal.
    pub(super) fn exists(&self, name: &str) -> bool {
        self.exists.contains(name)
    }

    fn entries(&self, name: &str) -> impl Iterator<Item = &Entry> {
        self.by_name.get(name).into_iter().flatten()
    }

    /// The records of type `t` at `name`.
    pub(super) fn rrset(&self, name: &str, t: u16) -> Vec<&ResourceRecord> {
        self.entries(name)
            .filter(|e| e.rr.rr_type == t)
            .map(|e| &e.rr)
            .collect()
    }

    /// The (`name`, `t`) RRset followed by the RRSIGs covering it; empty
    /// when there is no such RRset.
    pub(super) fn with_sigs(&self, name: &str, t: u16) -> Vec<&ResourceRecord> {
        let mut out = self.rrset(name, t);
        if out.is_empty() {
            return out;
        }
        out.extend(
            self.entries(name)
                .filter(|e| e.rr.rr_type == TYPE_RRSIG && e.covered == t)
                .map(|e| &e.rr),
        );
        out
    }

    /// The delegation point closest to the apex at or above `name`.
    pub(super) fn cut_above(&self, name: &str) -> Option<&str> {
        let mut best: Option<&str> = None;
        for c in &self.cuts {
            if is_at_or_below(name, c) && best.is_none_or(|b| labels(c).len() < labels(b).len()) {
                best = Some(c);
            }
        }
        best
    }

    /// The deepest existing ancestor of `name`.
    pub(super) fn closest_encloser(&self, name: &str) -> String {
        let mut n = name.to_string();
        while !self.exists(&n) && n != self.apex && n != "." {
            n = parent(&n);
        }
        n
    }

    /// The NSEC (with signatures) whose range covers `target`.
    pub(super) fn covering_nsec(&self, target: &str) -> Vec<&ResourceRecord> {
        self.nsecs
            .iter()
            .find(|(owner, nsec)| nsec.covers_name(owner, target))
            .map(|(owner, _)| self.with_sigs(owner, TYPE_NSEC))
            .unwrap_or_default()
    }

    /// The owner of a DNAME strictly above `name` within the zone.
    pub(super) fn dname_above(&self, name: &str) -> Option<String> {
        let mut n = parent(name);
        while is_at_or_below(&n, &self.apex) {
            if !self.rrset(&n, TYPE_DNAME).is_empty() {
                return Some(n);
            }
            if n == self.apex {
                break;
            }
            n = parent(&n);
        }
        None
    }
}
