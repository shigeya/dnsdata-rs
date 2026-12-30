//! The signature checks of one validation, and the limit on them.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use sha2::{Digest, Sha256};

use super::ReasonCode;
use super::chain::HopOutcome;
use super::negative::handler_as;
use super::reason::bogus_outcome;
use super::signed::encoded_rdata;
use crate::dnssec::{
    Dnskey, Error, KeyVerifyMode, Rrsig, SigResult, SigStatus, Zone, equal_canonical_names,
    rrsig_label_count,
};
use crate::types::{TYPE_DNSKEY, TYPE_RRSIG};
use crate::wire::{canonical_name, domain_name_to_wire};
use crate::zone::ResourceRecord;

/// The largest number of signature checks made during one validation. A
/// check is one RRSIG under one DNSKEY with its key tag, or an RRSIG
/// without such a key, or one DNSKEY against a DS with its key tag. Key
/// tags are not unique (RFC 4034 §8), so a zone can have any number of keys
/// that each of its signatures has to be tried under, and the responses
/// must not choose the number of checks freely.
///
/// The answers of signed zones stay below it. A walk makes some 10 checks
/// for a name, and the most when it follows
/// [`MAX_ALIAS_HOPS`](super::MAX_ALIAS_HOPS) aliases: some 130 with every
/// RRset signed four times (two algorithms, and a key of each being
/// replaced). With names of the most labels, each with an NSEC3 of its own,
/// it is 1,240, or 2,442 with every RRset signed twice, and 2,936 when the
/// server also signs each answer anew.
const MAX_SIG_CHECKS: usize = 3000;

/// How much of an RRset, in the form that is signed, counts as one check:
/// each hashes all of it. So does finding the checks made of it before, which
/// counts what is beyond the first of these units in each answer that carries
/// the RRset. Few RRsets are larger, but one whose names were compressed can
/// be some 30 times the message it came in.
const SIG_CHECK_OCTETS: usize = 1 << 16;

/// A key tag and algorithm.
type KeyTag = (u16, u8);

/// The keys that may sign the data of a zone.
#[derive(Debug)]
struct ZoneKeys {
    /// Names their content.
    id: ContentId,
    /// Those that may sign the DNSKEY RRset.
    trusted: Vec<Dnskey>,
    /// The DNSKEY RRset, once it has verified.
    by_tag: HashMap<KeyTag, Vec<ResourceRecord>>,
}

/// Names the content of a set of records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ContentId {
    Sha256([u8; 32]),
    /// A set with a record that cannot be encoded: no other has its number.
    Unnamed(usize),
}

/// Names the check of one RRSIG by content.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CheckName {
    covered: Covered,
    sig: String,
}

/// What a check is made of besides the RRSIG: the RRset and the keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Covered {
    mode: u8,
    rr_type: u16,
    keys: Option<ContentId>,
    rrset: ContentId,
}

/// An RRset of the answer `z` of the zone named `zone_name`, to be checked
/// in `mode`.
#[derive(Clone, Copy)]
struct Target<'a> {
    z: &'a Zone,
    zone_name: &'a str,
    owner: &'a str,
    rr_type: u16,
    mode: KeyVerifyMode,
}

/// The outcome of the checks of an RRset.
#[derive(Debug)]
struct CheckedRrset {
    results: Vec<SigResult>,
    verified: Vec<VerifiedSig>,
}

/// An RRSIG that verifies, with the TTL its record was received with.
#[derive(Debug)]
pub(super) struct VerifiedSig {
    pub(super) ttl: u32,
    pub(super) sig: Rrsig,
}

/// Makes the signature checks of one validation, up to [`MAX_SIG_CHECKS`].
/// The checks of an RRset are counted before any is made, and a signature
/// over the same RRset under the same keys is checked once, however many
/// answers carry it. Past the limit it is exhausted: nothing verifies, and
/// the verdict is Bogus whatever has verified before
/// ([`SigChecker::outcome`]).
#[derive(Debug, Default)]
pub(super) struct SigChecker {
    used: usize,
    exhausted: bool,
    zones: u64,
    /// By canonical zone name.
    keys: HashMap<String, Rc<ZoneKeys>>,
    /// The RRsets of the answer at hand, by the zone's serial, canonical
    /// owner, type and [`KeyVerifyMode`].
    checked: HashMap<(u64, String, u16, u8), CheckedRrset>,
    made: HashMap<CheckName, (SigStatus, Option<Error>)>,
    /// How many contents have no name ([`ContentId::Unnamed`]).
    unnamed: usize,
}

impl SigChecker {
    pub(super) fn is_exhausted(&self) -> bool {
        self.exhausted
    }

    /// The serial of the next zone of the validation.
    pub(super) fn next_serial(&mut self) -> u64 {
        self.zones += 1;
        self.zones
    }

    /// Sets the keys that may sign the DNSKEY RRset of the zone named
    /// `name`, for a check in [`KeyVerifyMode::Ksk`].
    pub(super) fn trust(&mut self, name: &str, ksks: &[Dnskey]) {
        let keys = ZoneKeys {
            id: self.content_id(name, ksks.iter().map(Dnskey::rdata).collect(), true),
            trusted: ksks.to_vec(),
            by_tag: HashMap::new(),
        };
        self.keys.insert(canonical_name(name), Rc::new(keys));
    }

    /// Sets the keys of the zone named `name`: the DNSKEY RRset there in
    /// `z`, which has verified.
    pub(super) fn set_keys(&mut self, z: &Zone, name: &str) {
        let rrset = z.find_rr_set(name, TYPE_DNSKEY);
        let mut by_tag: HashMap<KeyTag, Vec<ResourceRecord>> = HashMap::new();
        for rr in rrset {
            if let Some(k) = handler_as::<Dnskey>(z, rr) {
                let tag = (k.key_tag, k.algorithm);
                by_tag.entry(tag).or_default().push(rr.clone());
            }
        }
        let (content, all) = content_of(z, rrset);
        let keys = ZoneKeys {
            id: self.content_id(name, content, all),
            trusted: Vec::new(),
            by_tag,
        };
        self.keys.insert(canonical_name(name), Rc::new(keys));
    }

    /// Names the set of `parts` at `owner`. The order of the parts and
    /// repeated ones make no difference. When they are not `all`, the name is
    /// one that no other set has.
    fn content_id(&mut self, owner: &str, mut parts: Vec<Vec<u8>>, all: bool) -> ContentId {
        if !all {
            self.unnamed += 1;
            return ContentId::Unnamed(self.unnamed);
        }
        parts.sort_unstable();
        parts.dedup();
        let mut h = Sha256::new();
        let owner = canonical_name(owner);
        for part in std::iter::once(owner.as_bytes()).chain(parts.iter().map(Vec::as_slice)) {
            h.update((part.len() as u64).to_be_bytes());
            h.update(part);
        }
        ContentId::Sha256(h.finalize().into())
    }

    /// Checks every RRSIG by the zone over the RRset `t`, whose zone's keys
    /// have been set; `None` past the limit.
    fn check(&mut self, t: Target<'_>) -> Option<&CheckedRrset> {
        if self.exhausted {
            return None;
        }
        let owner = canonical_name(t.owner);
        let key = (t.z.serial(), owner, t.rr_type, t.mode as u8);
        if !self.checked.contains_key(&key) {
            let checked = self.check_sigs(&Target { owner: &key.1, ..t })?;
            self.checked.insert(key.clone(), checked);
        }
        self.checked.get(&key)
    }

    fn check_sigs(&mut self, t: &Target<'_>) -> Option<CheckedRrset> {
        let sigs = rrsigs_over(t.z, t.owner, t.rr_type, t.zone_name);
        let (names, cost) = self.names_of(t, &sigs);
        if !self.make_checks(t, &sigs, &names, cost) {
            return None;
        }
        let mut verified = Vec::new();
        let mut results = Vec::with_capacity(sigs.len());
        for ((rr, rrsig), name) in sigs.into_iter().zip(&names) {
            let (status, error) = self.outcome_of(name);
            if status.is_verified() && error.is_none() {
                verified.push(VerifiedSig {
                    ttl: rr.ttl,
                    sig: rrsig.clone(),
                });
            }
            results.push(SigResult {
                rrsig,
                status,
                error,
            });
        }
        Some(CheckedRrset { results, verified })
    }

    /// The outcome of the check `name`. One that was not made did not verify.
    fn outcome_of(&self, name: &CheckName) -> (SigStatus, Option<Error>) {
        (self.made.get(name).cloned()).unwrap_or((SigStatus::Invalid, None))
    }

    /// The name of the check of each of `sigs` over the RRset `t`, and what
    /// each of them counts.
    fn names_of(
        &mut self,
        t: &Target<'_>,
        sigs: &[(&ResourceRecord, Rrsig)],
    ) -> (Vec<CheckName>, usize) {
        if sigs.is_empty() {
            return (Vec::new(), 0);
        }
        let (content, all) = content_of(t.z, t.rrset());
        let cost = t.cost(&content);
        let covered = Covered {
            mode: t.mode as u8,
            rr_type: t.rr_type,
            keys: self.keys.get(&canonical_name(t.zone_name)).map(|k| k.id),
            rrset: self.content_id(t.owner, content, all),
        };
        let name = |(_, sig): &(_, Rrsig)| CheckName {
            covered,
            sig: sig.value_string(),
        };
        (sigs.iter().map(name).collect(), cost)
    }

    /// Makes the checks `names`, of `sigs` over the RRset `t`, but for those
    /// made before. Each counts `cost` for every key it may need, and the
    /// RRset itself, which was hashed to name them, `cost - 1` if they count
    /// less. `false`, having made none, when that is more than is left.
    fn make_checks(
        &mut self,
        t: &Target<'_>,
        sigs: &[(&ResourceRecord, Rrsig)],
        names: &[CheckName],
        cost: usize,
    ) -> bool {
        let mut seen = HashSet::new();
        let todo: Vec<_> = sigs
            .iter()
            .zip(names)
            .filter(|(_, name)| !self.made.contains_key(name) && seen.insert(*name))
            .collect();
        if todo.is_empty() {
            return cost < 2 || self.take(cost - 1);
        }
        let before = self.used;
        let keys = self.keys.get(&canonical_name(t.zone_name)).cloned();
        let tags = todo.iter().map(|((_, s), _)| (s.key_tag, s.algorithm));
        let candidates = t.candidates(keys.as_deref(), tags);
        // What the checks are made of, and nothing else of the answer.
        let mut z = t.z.empty_like();
        for ((rr, sig), _) in &todo {
            let tag = (sig.key_tag, sig.algorithm);
            let keys = candidates.get(&tag).copied().unwrap_or_default();
            if !self.take((keys * cost).max(1)) {
                return false;
            }
            z.add_rr((*rr).clone());
        }
        let rest = cost.saturating_sub(1 + self.used - before);
        if rest > 0 && !self.take(rest) {
            return false;
        }
        for rr in t.rrset() {
            z.add_rr(rr.clone());
        }
        if let Some(keys) = keys {
            keys.add_to(&mut z, t, todo.iter().map(|((_, sig), _)| sig));
        }
        // By content, not by order: an outcome is of the RRSIG it is made of.
        let covered = todo[0].1.covered;
        for r in z.check_rrset(t.owner, t.rr_type, t.mode, Some(t.zone_name)) {
            let sig = r.rrsig.value_string();
            (self.made).insert(CheckName { covered, sig }, (r.status, r.error));
        }
        true
    }

    /// Drops what is kept of the answer at hand. The checks made of it are
    /// not made again.
    pub(super) fn forget(&mut self) {
        self.checked.clear();
    }

    /// Counts `n` checks. `false`, and the checker is exhausted, when they
    /// are more than are left.
    pub(super) fn take(&mut self, n: usize) -> bool {
        self.used += n;
        self.exhausted = self.exhausted || self.used > MAX_SIG_CHECKS;
        !self.exhausted
    }

    /// The outcome of each RRSIG by `zone_name` over the (`owner`,
    /// `rr_type`) RRset of `z`, an answer of the zone of that name, whose
    /// keys have been set; none past the limit.
    pub(super) fn results(
        &mut self,
        z: &Zone,
        zone_name: &str,
        owner: &str,
        rr_type: u16,
        mode: KeyVerifyMode,
    ) -> &[SigResult] {
        let target = Target {
            z,
            zone_name,
            owner,
            rr_type,
            mode,
        };
        self.check(target).map_or(&[], |c| &c.results)
    }

    /// The RRSIGs over the (`owner`, `rr_type`) RRset of `z`, an answer of
    /// the zone named `zone_name`, that `zone_name` made and that verify.
    pub(super) fn verified(
        &mut self,
        z: &Zone,
        zone_name: &str,
        owner: &str,
        rr_type: u16,
    ) -> &[VerifiedSig] {
        let target = Target {
            z,
            zone_name,
            owner,
            rr_type,
            mode: KeyVerifyMode::None,
        };
        self.check(target).map_or(&[], |c| &c.verified)
    }

    /// Whether the RRset (`owner`, `rr_type`) of `z`, an answer of the zone
    /// named `zone_name`, verifies as a record of `owner` itself: under an
    /// RRSIG whose signer is `zone_name` (RFC 4035 §5.3.1) and whose Labels
    /// field is that of `owner`. An RRset expanded from a wildcard verifies
    /// with a smaller one, but an NSEC or NSEC3 then says nothing about
    /// `owner`. A check that cannot be carried out counts as not verified.
    pub(super) fn verifies(
        &mut self,
        z: &Zone,
        zone_name: &str,
        owner: &str,
        rr_type: u16,
    ) -> bool {
        let sigs = self.verified(z, zone_name, owner, rr_type);
        if sigs.is_empty() {
            return false; // most records of an answer made to be slow, so before the labels
        }
        let labels = rrsig_label_count(owner);
        sigs.iter().any(|s| s.sig.labels == labels)
    }

    /// The Bogus outcome of the hop for `qname` past the limit, otherwise
    /// `None`. The verdict is neither Secure nor Insecure then: a record left
    /// unchecked may be the one that decides.
    pub(super) fn outcome(&self, qname: &str) -> Option<HopOutcome> {
        self.exhausted.then(|| {
            bogus_outcome(
                qname,
                format!("more than {MAX_SIG_CHECKS} signature checks"),
                Some(ReasonCode::SigCheckLimit),
            )
        })
    }
}

impl<'a> Target<'a> {
    fn rrset(&self) -> &'a [ResourceRecord] {
        self.z.find_rr_set(self.owner, self.rr_type)
    }

    /// What each check over the RRset, with that content, counts, by the size
    /// of its records in the form that is signed (RFC 4034 §3.1.8.1). One that
    /// cannot be encoded gets no check as far as a signature, but what was
    /// encoded of it counts as well.
    fn cost(&self, content: &[Vec<u8>]) -> usize {
        // Type, class, original TTL and RDLENGTH, of which the content has
        // the class.
        const FIXED_OCTETS: usize = 10 - 2;
        const MAX_NAME_OCTETS: usize = 255; // RFC 1035 §2.3.4
        let owner = domain_name_to_wire(self.owner).map_or(MAX_NAME_OCTETS, |o| o.len());
        let sizes = content.iter().map(|c| owner + FIXED_OCTETS + c.len());
        sizes.sum::<usize>().div_ceil(SIG_CHECK_OCTETS).max(1)
    }

    /// How many keys an RRSIG over the RRset may have to be tried under, for
    /// each of `tags`, its key tag and algorithm. Only those of `tags` are
    /// looked up: a zone can have any number of others.
    fn candidates(
        &self,
        keys: Option<&ZoneKeys>,
        tags: impl Iterator<Item = KeyTag>,
    ) -> HashMap<KeyTag, usize> {
        if self.mode == KeyVerifyMode::Ksk {
            let mut out = HashMap::new();
            for k in self.z.dnskeys_at(self.zone_name) {
                *out.entry((k.key_tag, k.algorithm)).or_default() += 1;
            }
            return out;
        }
        tags.filter_map(|tag| Some((tag, keys?.by_tag.get(&tag)?.len())))
            .collect()
    }
}

impl ZoneKeys {
    /// Adds to `z` the keys that `sigs`, over the RRset `t`, name.
    fn add_to<'a>(&self, z: &mut Zone, t: &Target<'_>, sigs: impl Iterator<Item = &'a Rrsig>) {
        for key in &self.trusted {
            z.add_trusted_key(key);
        }
        if t.rr_type == TYPE_DNSKEY && equal_canonical_names(t.owner, t.zone_name) {
            return; // the RRset is that of the keys
        }
        let mut added = HashSet::new();
        for tag in sigs.map(|sig| (sig.key_tag, sig.algorithm)) {
            if added.insert(tag) {
                for rr in self.by_tag.get(&tag).into_iter().flatten() {
                    z.add_rr(rr.clone());
                }
            }
        }
    }
}

/// The class and the RDATA octets of each record of `rrset`, records of `z`.
/// They stop at one that cannot be encoded, and then the flag is `false`.
fn content_of(z: &Zone, rrset: &[ResourceRecord]) -> (Vec<Vec<u8>>, bool) {
    let content = |rr: &ResourceRecord| {
        let rdata = encoded_rdata(z, rr).ok().flatten()?;
        Some([&rr.class.to_be_bytes(), rdata.as_slice()].concat())
    };
    let parts: Vec<_> = rrset.iter().map_while(content).collect();
    let all = parts.len() == rrset.len();
    (parts, all)
}

/// The RRSIGs by `signer` over the (`owner`, `rr_type`) RRset of `z`, with
/// their records.
pub(super) fn rrsigs_over<'a>(
    z: &'a Zone,
    owner: &str,
    rr_type: u16,
    signer: &str,
) -> Vec<(&'a ResourceRecord, Rrsig)> {
    z.find_rr_set(owner, TYPE_RRSIG)
        .iter()
        .filter_map(|rr| Some((rr, handler_as::<Rrsig>(z, rr)?)))
        .filter(|(_, s)| s.type_covered == rr_type && equal_canonical_names(&s.signer, signer))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_check_that_was_not_made_did_not_verify() {
        let covered = Covered {
            mode: 0,
            rr_type: 1,
            keys: None,
            rrset: ContentId::Unnamed(1),
        };
        let name = |sig: &str| CheckName {
            covered,
            sig: sig.to_owned(),
        };
        let mut sigs = SigChecker::default();
        sigs.made.insert(name("made"), (SigStatus::Verified, None));
        assert_eq!(sigs.outcome_of(&name("made")).0, SigStatus::Verified);
        assert_eq!(sigs.outcome_of(&name("not made")).0, SigStatus::Invalid);
    }
}
