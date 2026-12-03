//! A zone's NSEC3 chain and the closest provable encloser proof.

use super::ConfigError;
use super::index::{ZoneIndex, is_at_or_below, next_closer, parent};
use crate::dnssec::{Nsec3, compute_nsec3_hash, owner_hash_from_name};
use crate::types::TYPE_NSEC3;
use crate::zone::ResourceRecord;

/// An NSEC3 record at `owner`, with the hash its owner label carries.
struct Nsec3Entry {
    owner: String,
    hash: Vec<u8>,
    nsec3: Nsec3,
}

/// A zone's NSEC3 records. Names are hashed with the parameters of the
/// first record; a signer uses one set per chain.
#[derive(Default)]
pub(super) struct Nsec3Chain {
    entries: Vec<Nsec3Entry>,
}

impl Nsec3Chain {
    pub(super) fn add(&mut self, owner: &str, value: &str) -> Result<(), ConfigError> {
        let nsec3 =
            Nsec3::parse(value).map_err(|e| ConfigError(format!("NSEC3 at {owner}: {e}")))?;
        let hash = owner_hash_from_name(owner)
            .map_err(|e| ConfigError(format!("NSEC3 owner {owner}: {e}")))?;
        self.entries.push(Nsec3Entry {
            owner: owner.to_string(),
            hash,
            nsec3,
        });
        Ok(())
    }

    /// `name`'s NSEC3 hash, or `None` when it cannot be computed.
    fn hash(&self, name: &str) -> Option<Vec<u8>> {
        let first = &self.entries.first()?.nsec3;
        compute_nsec3_hash(name, first.hash_algorithm, first.iterations, &first.salt).ok()
    }

    /// The owner of the NSEC3 whose hash is `name`'s.
    pub(super) fn matching(&self, name: &str) -> Option<&str> {
        let h = self.hash(name)?;
        self.entries
            .iter()
            .find(|e| e.hash == h)
            .map(|e| e.owner.as_str())
    }

    /// The owner of the NSEC3 whose range covers `name`'s hash.
    pub(super) fn covering(&self, name: &str) -> Option<&str> {
        let h = self.hash(name)?;
        self.entries
            .iter()
            .find(|e| e.nsec3.covers_hash(&e.hash, &h))
            .map(|e| e.owner.as_str())
    }
}

impl ZoneIndex {
    /// The NSEC3 at `owner` with its signatures; empty for `None`.
    pub(super) fn nsec3_at(&self, owner: Option<&str>) -> Vec<&ResourceRecord> {
        owner.map_or_else(Vec::new, |o| self.with_sigs(o, TYPE_NSEC3))
    }

    /// The closest provable encloser proof of RFC 5155 §7.2.1: the NSEC3
    /// matching the nearest ancestor of `name` that has one, and the
    /// NSEC3 covering the next closer name. Also returns that ancestor.
    /// The zone must have an NSEC3 chain.
    pub(super) fn closest_encloser_proof(&self, name: &str) -> (Vec<&ResourceRecord>, String) {
        let Some(chain) = &self.nsec3 else {
            return (Vec::new(), self.apex.clone());
        };
        let mut ce = parent(name);
        while is_at_or_below(&ce, &self.apex) {
            if let Some(owner) = chain.matching(&ce) {
                let mut proof = self.nsec3_at(Some(owner));
                proof.extend(self.nsec3_at(chain.covering(&next_closer(name, &ce))));
                return (proof, ce);
            }
            if ce == self.apex {
                break;
            }
            ce = parent(&ce);
        }
        (Vec::new(), self.apex.clone())
    }
}
