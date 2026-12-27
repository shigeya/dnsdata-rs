//! The signature checks of one validation, and the limit on them.

use std::collections::{HashMap, HashSet};

use super::ReasonCode;
use super::chain::HopOutcome;
use super::negative::handler_as;
use super::reason::bogus_outcome;
use crate::dnssec::{KeyVerifyMode, Rrsig, SigResult, Zone, rrsig_label_count};
use crate::types::TYPE_RRSIG;
use crate::wire::canonical_name;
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
/// [`MAX_ALIAS_HOPS`](super::MAX_ALIAS_HOPS) aliases: some 600 with every
/// RRset signed four times (two algorithms, and a key of each being
/// replaced), and 1,292 with names of the most labels, each with an NSEC3
/// of its own.
const MAX_SIG_CHECKS: usize = 2000;

/// An RRset of one of the zones of a validation: the zone's serial, the
/// canonical owner and the type.
type RrsetRef = (u64, String, u16);

fn ref_of(z: &Zone, owner: &str, rr_type: u16) -> RrsetRef {
    (z.serial(), canonical_name(owner), rr_type)
}

/// The outcome of the checks of an RRset at that version.
#[derive(Debug)]
struct CheckedRrset {
    version: usize,
    results: Vec<SigResult>,
    verified: Vec<Rrsig>,
}

/// Makes the signature checks of one validation, up to [`MAX_SIG_CHECKS`].
/// The checks of an RRset are counted before any is made, and an RRset that
/// did not change is not checked again. Past the limit it is exhausted:
/// nothing verifies, and the verdict is Bogus whatever has verified before
/// ([`SigChecker::outcome`]).
#[derive(Debug, Default)]
pub(super) struct SigChecker {
    used: usize,
    exhausted: bool,
    zones: u64,
    /// The records added to a zone, by RRset, class and value: two that
    /// differ in the TTL are the same one (RFC 2181 §5).
    placed: HashSet<(RrsetRef, u16, String)>,
    /// How many of them are of an RRset, its RRSIGs included.
    versions: HashMap<RrsetRef, usize>,
    /// By RRset and [`KeyVerifyMode`].
    checked: HashMap<(RrsetRef, u8), CheckedRrset>,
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

    /// Adds `rr` to `z`. An RRSIG changes the RRset it covers, and is added
    /// once: the walk sees the same one in many answers, and each in `z` is
    /// checked.
    pub(super) fn add_rr(&mut self, z: &mut Zone, rr: &ResourceRecord) {
        let rrset = ref_of(z, &rr.label, rr.rr_type);
        let is_new = self
            .placed
            .insert((rrset.clone(), rr.class, rr.value.clone()));
        if is_new || rr.rr_type != TYPE_RRSIG {
            z.add_rr(rr.clone());
        }
        if !is_new {
            return;
        }
        let covered = match rr.rr_type {
            TYPE_RRSIG => handler_as::<Rrsig>(z, rr).map(|s| s.type_covered),
            _ => None,
        };
        let changed = (rrset.0, rrset.1, covered.unwrap_or(rrset.2));
        *self.versions.entry(changed).or_default() += 1;
    }

    /// Checks every RRSIG by `zone_name` over the (`owner`, `rr_type`) RRset
    /// of `z`, the zone of that name; `None` past the limit.
    fn check(
        &mut self,
        z: &Zone,
        zone_name: &str,
        owner: &str,
        rr_type: u16,
        mode: KeyVerifyMode,
    ) -> Option<&CheckedRrset> {
        if self.exhausted {
            return None;
        }
        let rrset = ref_of(z, owner, rr_type);
        let version = self.versions.get(&rrset).copied().unwrap_or_default();
        let key = (rrset, mode as u8);
        if self.checked.get(&key).is_none_or(|c| c.version != version) {
            if !self.take(checks_of(z, zone_name, owner, rr_type)) {
                return None;
            }
            let results = z.check_rrset(owner, rr_type, mode, Some(zone_name));
            let verified = results
                .iter()
                .filter(|r| r.status.is_verified() && r.error.is_none())
                .map(|r| r.rrsig.clone())
                .collect();
            let checked = CheckedRrset {
                version,
                results,
                verified,
            };
            self.checked.insert(key.clone(), checked);
        }
        self.checked.get(&key)
    }

    /// Counts `n` checks. `false`, and the checker is exhausted, when they
    /// are more than are left.
    pub(super) fn take(&mut self, n: usize) -> bool {
        self.used += n;
        self.exhausted = self.exhausted || self.used > MAX_SIG_CHECKS;
        !self.exhausted
    }

    /// The outcome of each RRSIG by `zone_name` over the (`owner`,
    /// `rr_type`) RRset of `z`, the zone of that name; none past the limit.
    pub(super) fn results(
        &mut self,
        z: &Zone,
        zone_name: &str,
        owner: &str,
        rr_type: u16,
        mode: KeyVerifyMode,
    ) -> &[SigResult] {
        self.check(z, zone_name, owner, rr_type, mode)
            .map_or(&[], |c| &c.results)
    }

    /// The RRSIGs over the (`owner`, `rr_type`) RRset of `z`, the zone named
    /// `zone_name`, that `zone_name` made and that verify.
    pub(super) fn verified(
        &mut self,
        z: &Zone,
        zone_name: &str,
        owner: &str,
        rr_type: u16,
    ) -> &[Rrsig] {
        self.check(z, zone_name, owner, rr_type, KeyVerifyMode::None)
            .map_or(&[], |c| &c.verified)
    }

    /// Whether the RRset (`owner`, `rr_type`) of `z`, the zone named
    /// `zone_name`, verifies as a record of `owner` itself: under an RRSIG
    /// whose signer is `zone_name` (RFC 4035 §5.3.1) and whose Labels field
    /// is that of `owner`. An RRset expanded from a wildcard verifies with a
    /// smaller one, but an NSEC or NSEC3 then says nothing about `owner`. A
    /// check that cannot be carried out counts as not verified.
    pub(super) fn verifies(
        &mut self,
        z: &Zone,
        zone_name: &str,
        owner: &str,
        rr_type: u16,
    ) -> bool {
        let labels = rrsig_label_count(owner);
        self.verified(z, zone_name, owner, rr_type)
            .iter()
            .any(|sig| sig.labels == labels)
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

/// The number of checks of the (`owner`, `rr_type`) RRset of `z`: for each
/// RRSIG by `zone_name`, the DNSKEYs there with its key tag and algorithm,
/// and one when there is none.
fn checks_of(z: &Zone, zone_name: &str, owner: &str, rr_type: u16) -> usize {
    let sigs = z.find_rrsigs(owner, rr_type, Some(zone_name));
    if sigs.is_empty() {
        return 0;
    }
    let mut keys: HashMap<(u16, u8), usize> = HashMap::new();
    for k in z.dnskeys_at(zone_name) {
        *keys.entry((k.key_tag, k.algorithm)).or_default() += 1;
    }
    sigs.iter()
        .map(|s| keys.get(&(s.key_tag, s.algorithm)).copied().unwrap_or(1))
        .sum()
}
