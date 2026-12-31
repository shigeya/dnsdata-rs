//! The NSEC3 hashes of one validation, and the NSEC3s of a zone that names
//! are tested against with them.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use super::negative::{Nsec3Candidate, nsec3_candidates};
use crate::dnssec::{NSEC3_HASH_SHA1, Zone, compute_nsec3_hash};

/// The largest number of NSEC3 hashes computed during one validation. Names
/// are hashed before a signature is checked, with the parameters of every
/// NSEC3 received, so the responses must not choose the number freely.
///
/// The answers of signed zones stay below it. The NSEC3s of a zone share
/// one set of parameters, and a name is hashed for the zone it is in, so
/// the names are the query name, its ancestors up to the root and a
/// wildcard, at most 129 for the 127 labels a name can have, at each of the
/// 1 + [`MAX_ALIAS_HOPS`](super::MAX_ALIAS_HOPS) names of an alias chain:
/// 1,419 hashes in all, and twice as many while a zone replaces its
/// parameters and has both sets.
const MAX_NSEC3_HASHES: usize = 3000;

/// The parameters of an NSEC3 hash (RFC 5155 §5), of which SHA-1 is the
/// only algorithm.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Params {
    iterations: u16,
    salt: Vec<u8>,
}

/// Computes the NSEC3 hashes of one validation, each once, up to
/// [`MAX_NSEC3_HASHES`]. Past that it is exhausted and gives no hash, not
/// even one computed before: no NSEC3 is then used in a proof, as if the
/// responses had none.
#[derive(Debug, Default)]
pub(super) struct Nsec3Hashes {
    /// By parameters, then by name; `None` for a name that has no hash.
    computed: HashMap<Params, HashMap<String, Option<Vec<u8>>>>,
    count: usize,
    exhausted: bool,
    /// The NSEC3s of the answer at hand, by the zone's serial.
    records: Option<(u64, Rc<Nsec3Records>)>,
}

impl Nsec3Hashes {
    /// Drops what is kept of the answer at hand.
    pub(super) fn forget(&mut self) {
        self.records = None;
    }

    /// H(`name`) under `params`; `None` when there is none.
    fn of(&mut self, name: &str, params: &Params) -> Option<Vec<u8>> {
        if self.exhausted {
            return None;
        }
        if let Some(hash) = self.computed.get(params).and_then(|m| m.get(name)) {
            return hash.clone();
        }
        if self.count >= MAX_NSEC3_HASHES {
            self.exhausted = true;
            return None;
        }
        let hash = compute_nsec3_hash(name, NSEC3_HASH_SHA1, params.iterations, &params.salt).ok();
        let names = self.computed.entry(params.clone()).or_default();
        names.insert(name.to_string(), hash.clone());
        self.count += 1;
        hash
    }

    /// The NSEC3s of `z`, an answer of the zone named `zone_name`, that can
    /// take part in a proof ([`nsec3_candidates`]), or none once the hashes
    /// are exhausted.
    pub(super) fn nsec3s_of(&mut self, z: &Zone, zone_name: &str) -> Nsec3Set<'_> {
        let kept = self.records.take().filter(|(of, _)| *of == z.serial());
        let records = match kept {
            Some((_, records)) => records,
            None if self.exhausted => Rc::default(),
            None => Rc::new(Nsec3Records::of(z, zone_name)),
        };
        self.records = Some((z.serial(), Rc::clone(&records)));
        Nsec3Set {
            hashes: RefCell::new(self),
            set: records,
        }
    }
}

/// The NSEC3s of a zone, by their parameters and owner hashes.
#[derive(Debug, Default)]
struct Nsec3Records {
    /// The distinct ones.
    params: Vec<Params>,
    /// Each record with the index of its parameters.
    records: Vec<(usize, Nsec3Candidate)>,
    /// The records with an owner hash under the parameters of an index.
    by_owner: HashMap<(usize, Vec<u8>), Vec<usize>>,
}

impl Nsec3Records {
    fn of(z: &Zone, zone_name: &str) -> Self {
        let mut set = Self::default();
        let mut index: HashMap<Params, usize> = HashMap::new();
        for candidate in nsec3_candidates(z, zone_name) {
            let params = Params {
                iterations: candidate.nsec3.iterations,
                salt: candidate.nsec3.salt.clone(),
            };
            let i = *index.entry(params).or_insert_with_key(|p| {
                set.params.push(p.clone());
                set.params.len() - 1
            });
            let owner = (i, candidate.owner_hash.clone());
            set.by_owner
                .entry(owner)
                .or_default()
                .push(set.records.len());
            set.records.push((i, candidate));
        }
        set
    }
}

/// The NSEC3s of a zone for the names to be tested against them. A name is
/// hashed with the parameters of all of them, never of a part, so neither
/// the number of hashes nor the verdict depends on the order of the
/// records.
pub(super) struct Nsec3Set<'h> {
    /// In a cell, so that a name can be hashed while the records found for
    /// another are in use.
    hashes: RefCell<&'h mut Nsec3Hashes>,
    set: Rc<Nsec3Records>,
}

impl Nsec3Set<'_> {
    /// The NSEC3s whose owner hash is H(`name`). Their signatures are not
    /// looked at.
    pub(super) fn matching(&self, name: &str) -> Vec<&Nsec3Candidate> {
        let owners = self.hashes_of(name).into_iter().enumerate();
        owners
            .filter_map(|owner| self.set.by_owner.get(&owner))
            .flatten()
            .map(|&r| &self.set.records[r].1)
            .collect()
    }

    /// The NSEC3s whose range has H(`name`). Their signatures are not
    /// looked at.
    pub(super) fn covering(&self, name: &str) -> Vec<&Nsec3Candidate> {
        let hashes = self.hashes_of(name);
        let records = self.set.records.iter();
        records
            .filter(|(i, c)| {
                let hash = hashes.get(*i);
                hash.is_some_and(|h| c.nsec3.covers_hash(&c.owner_hash, h))
            })
            .map(|(_, c)| c)
            .collect()
    }

    /// H(`name`) under each of the parameters, or nothing when the hashes
    /// are exhausted or `name` has none.
    fn hashes_of(&self, name: &str) -> Vec<Vec<u8>> {
        let mut hashes = self.hashes.borrow_mut();
        let params = self.set.params.iter();
        let all: Option<Vec<_>> = params.map(|p| hashes.of(name, p)).collect();
        all.unwrap_or_default()
    }
}
