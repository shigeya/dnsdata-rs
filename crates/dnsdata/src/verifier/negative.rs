//! The no-DS proof of an insecure delegation, and the NSEC / NSEC3
//! candidates every denial proof draws on.

use super::chain::HopOutcome;
use super::cut::Memo;
use super::leaf_negative::{canon_labels_trim, closest_encloser_proof_nsec3, is_strict_subdomain};
use super::nsec3_hashes::Nsec3Set;
use super::sig_checks::SigChecker;
use super::signed::signed_rdata;
use super::{ReasonCode, Verdict};
use crate::dnssec::{
    NSEC3_HASH_SHA1, Nsec, Nsec3, Zone, equal_canonical_names, owner_hash_from_name,
};
use crate::types::{TYPE_DNAME, TYPE_DS, TYPE_NS, TYPE_NSEC, TYPE_NSEC3, TYPE_SOA};
use crate::wire::canonical_name;
use crate::zone::ResourceRecord;

/// Proves from `parent` that `child` has no DS (RFC 4035 §5.4 for NSEC,
/// RFC 5155 §8.9 for NSEC3), with the NSEC / NSEC3 records the resolver
/// put into `parent`. Accepted shapes:
///
/// - an NSEC matching `child` with NS and without DS, SOA and CNAME;
/// - an NSEC3 matching H(`child`) with the same bitmap shape;
/// - a closest encloser proof for `child` in which the NSEC3 covering the
///   next closer name has the opt-out flag (RFC 5155 §8.6, §8.9). An NSEC3
///   that covers H(`child`) is no proof by itself: `child` may be below a
///   signed delegation.
///
/// Every candidate must verify under `parent`'s keys, by an RRSIG whose
/// signer is `parent_name` ([`SigChecker::verifies`]); one that does not is
/// skipped.
/// `Some((code, reason))` names the proof: [`ReasonCode::NoDs`] when the
/// DS is proven absent, [`ReasonCode::OptOut`] for an Opt-Out span, which
/// proves only that no signed delegation exists (UF-019).
pub(super) fn prove_no_ds(
    parent: &Zone,
    parent_name: &str,
    child: &str,
    memo: &mut Memo,
) -> Option<(ReasonCode, String)> {
    let sigs = &mut memo.sigs;
    if let Some(reason) = prove_no_ds_with_nsec(parent, parent_name, child, sigs) {
        return Some((ReasonCode::NoDs, reason));
    }
    let nsec3s = memo.nsec3_hashes.nsec3s_of(parent, parent_name);
    if let Some(reason) = prove_no_ds_with_nsec3(parent, parent_name, &nsec3s, child, sigs) {
        return Some((ReasonCode::NoDs, reason));
    }
    prove_opt_out(parent, parent_name, &nsec3s, child, sigs)
        .map(|reason| (ReasonCode::OptOut, reason))
}

fn prove_no_ds_with_nsec(
    parent: &Zone,
    parent_name: &str,
    child: &str,
    sigs: &mut SigChecker,
) -> Option<String> {
    parent
        .find_rr_set(child, TYPE_NSEC)
        .iter()
        .filter(|rr| handler_as::<Nsec>(parent, rr).is_some_and(|n| n.proves_no_ds()))
        .find(|rr| sigs.verifies(parent, parent_name, &rr.label, TYPE_NSEC))
        .map(|rr| format!("NSEC at {} asserts NS without DS", rr.label))
}

fn prove_no_ds_with_nsec3(
    parent: &Zone,
    parent_name: &str,
    nsec3s: &Nsec3Set<'_>,
    child: &str,
    sigs: &mut SigChecker,
) -> Option<String> {
    nsec3s
        .matching(child)
        .into_iter()
        .filter(|c| c.nsec3.proves_no_ds())
        .find(|c| sigs.verifies(parent, parent_name, &c.owner, TYPE_NSEC3))
        .map(|c| format!("NSEC3 at {} (matching hash) asserts NS without DS", c.owner))
}

/// A closest encloser proof for `child` whose next closer name is in an
/// Opt-Out span (RFC 5155 §8.6, §8.9).
fn prove_opt_out(
    parent: &Zone,
    parent_name: &str,
    nsec3s: &Nsec3Set<'_>,
    child: &str,
    sigs: &mut SigChecker,
) -> Option<String> {
    let proof = closest_encloser_proof_nsec3(parent, parent_name, nsec3s, child, sigs)?;
    proof.span.map(|span| span.reason())
}

/// An Opt-Out NSEC3 covering the next closer name of a proof. An unsigned
/// delegation may be there, so what the proof is for is not Secure (RFC
/// 5155 §6, §9.2).
#[derive(Debug, Clone)]
pub(super) struct OptOutSpan {
    /// The NSEC3.
    owner: String,
    /// The name it covers.
    next_closer: String,
}

impl OptOutSpan {
    fn reason(&self) -> String {
        format!(
            "NSEC3 at {} opt-out covers hash of {}",
            self.owner, self.next_closer
        )
    }

    /// The Insecure hop outcome for a name in the span.
    pub(super) fn outcome(self) -> HopOutcome {
        HopOutcome {
            verdict: Verdict::Insecure,
            insecure_reason: self.reason(),
            insecure_at: self.next_closer,
            reason_code: Some(ReasonCode::OptOut),
            ..HopOutcome::default()
        }
    }
}

/// A proven denial: the reason naming the records of the proof and, when
/// it rests on an Opt-Out NSEC3, the span. The denial is then Insecure,
/// not Secure.
#[derive(Debug, Clone)]
pub(super) struct Denial {
    pub(super) reason: String,
    pub(super) span: Option<OptOutSpan>,
}

/// The type list of an NSEC or NSEC3 record.
pub(super) trait TypeBitmap {
    fn has_type(&self, t: u16) -> bool;
}

impl TypeBitmap for Nsec {
    fn has_type(&self, t: u16) -> bool {
        self.covers_type(t)
    }
}

impl TypeBitmap for Nsec3 {
    fn has_type(&self, t: u16) -> bool {
        self.covers_type(t)
    }
}

/// Whether `n`, a record of the zone named `zone_name` with the
/// (original) owner name `owner`, is at a delegation point: NS without
/// SOA, and not at the zone's own apex (an "ancestor delegation" record,
/// RFC 6840 §4.1).
fn is_delegation(n: &impl TypeBitmap, zone_name: &str, owner: &str) -> bool {
    n.has_type(TYPE_NS) && !n.has_type(TYPE_SOA) && !equal_canonical_names(owner, zone_name)
}

/// Whether `n` can take part in denying names below `owner`: not at a
/// delegation point, whose child zone holds them, nor at a DNAME, which
/// redirects them (RFC 6840 §4.1, RFC 5155 §8.3).
pub(super) fn denies_below(n: &impl TypeBitmap, zone_name: &str, owner: &str) -> bool {
    !n.has_type(TYPE_DNAME) && !is_delegation(n, zone_name, owner)
}

/// Whether `n`, an NSEC3 matching a name, can be the one of a closest
/// encloser: neither with DNAME, nor with NS and without SOA (RFC 5155
/// §8.3). Unlike [`denies_below`] that holds at the apex as well, where the
/// SOA has to be.
pub(super) fn encloses_names(n: &impl TypeBitmap) -> bool {
    !n.has_type(TYPE_DNAME) && (!n.has_type(TYPE_NS) || n.has_type(TYPE_SOA))
}

/// Whether `n` can deny `qtype` at `owner`. At a zone cut the DS belongs
/// to the parent and every other type to the child, so the parent's record
/// denies the DS only (RFC 6840 §4.1) and the one at a zone's own apex all
/// but the DS (RFC 4035 §5.2). The root has no parent.
fn denies_type_at(n: &impl TypeBitmap, zone_name: &str, owner: &str, qtype: u16) -> bool {
    if qtype != TYPE_DS {
        return !is_delegation(n, zone_name, owner);
    }
    let is_apex = n.has_type(TYPE_SOA) || equal_canonical_names(owner, zone_name);
    !is_apex || equal_canonical_names(owner, ".")
}

/// Whether `t` is in the range set aside for QTYPEs and Meta-TYPEs, such
/// as * (RFC 6895 §3.1). A type bitmap never lists one (RFC 4034 §4.1.2),
/// so its absence there says nothing about the data at the name (RFC 6840
/// §4.2).
pub(super) fn is_qtype_or_meta(t: u16) -> bool {
    const FIRST: u16 = 128;
    const LAST: u16 = 255;
    (FIRST..=LAST).contains(&t)
}

/// An NSEC record of a zone with its owner name.
#[derive(Debug, Clone)]
pub(super) struct NsecCandidate {
    pub(super) owner: String,
    pub(super) nsec: Nsec,
}

impl NsecCandidate {
    /// Whether the record, of the zone named `zone_name`, proves that no
    /// RRset is at `name`: `name` is in its range, and not below an owner
    /// whose subdomains it says nothing about ([`denies_below`]).
    pub(super) fn covers(&self, zone_name: &str, name: &str) -> bool {
        self.nsec.covers_name(&self.owner, name)
            && (denies_below(&self.nsec, zone_name, &self.owner)
                || !is_strict_subdomain(name, &self.owner))
    }

    /// Whether the record, of the zone named `zone_name`, is at `name` and
    /// proves that `qtype` is not. It proves so for no QTYPE or Meta-TYPE:
    /// a name with an NSEC has records.
    pub(super) fn denies_type(&self, zone_name: &str, name: &str, qtype: u16) -> bool {
        !is_qtype_or_meta(qtype)
            && self.nsec.matches_name(&self.owner, name)
            && self.nsec.proves_no_data(qtype)
            && denies_type_at(&self.nsec, zone_name, name, qtype)
    }

    /// Whether the record, which covers `name`, proves it to be an empty
    /// non-terminal, a name that exists without records: its next name is
    /// below it (RFC 4592 §2.2.2).
    pub(super) fn shows_empty_non_terminal(&self, name: &str) -> bool {
        is_strict_subdomain(&self.nsec.next_domain, name)
    }
}

/// The records of `rr_type` in `z`, by owner name and RDATA. Which of
/// several records a proof takes, where a zone has signed ones that
/// contradict each other, must not depend on the order they came in
/// (UF-073).
fn denial_records(z: &Zone, rr_type: u16) -> Vec<&ResourceRecord> {
    let mut found: Vec<_> = z
        .all_records()
        .filter(|rr| rr.rr_type == rr_type)
        // No signature over one that cannot be encoded verifies.
        .filter_map(|rr| Some((canonical_name(&rr.label), signed_rdata(z, rr).ok()?, rr)))
        .collect();
    found.sort_by(|(owner_a, rdata_a, a), (owner_b, rdata_b, b)| {
        (owner_a, rdata_a, &a.label).cmp(&(owner_b, rdata_b, &b.label))
    });
    found.into_iter().map(|(_, _, rr)| rr).collect()
}

/// Every NSEC in `z`, in the order of [`denial_records`].
pub(super) fn nsec_candidates(z: &Zone) -> Vec<NsecCandidate> {
    denial_records(z, TYPE_NSEC)
        .into_iter()
        .filter_map(|rr| {
            Some(NsecCandidate {
                owner: rr.label.clone(),
                nsec: handler_as::<Nsec>(z, rr)?,
            })
        })
        .collect()
}

/// An NSEC3 record of a zone with its owner name and the owner hash
/// decoded from it.
#[derive(Debug, Clone)]
pub(super) struct Nsec3Candidate {
    pub(super) owner: String,
    pub(super) owner_hash: Vec<u8>,
    pub(super) nsec3: Nsec3,
}

impl Nsec3Candidate {
    /// The span the record, known to cover H(`next_closer`), stands for
    /// when it has the Opt-Out flag.
    pub(super) fn opt_out_span(&self, next_closer: &str) -> Option<OptOutSpan> {
        self.nsec3.has_opt_out().then(|| OptOutSpan {
            owner: self.owner.clone(),
            next_closer: next_closer.to_string(),
        })
    }

    /// Whether the record, of the zone named `zone_name` and already known
    /// to match H(`name`), proves that `qtype` is not at `name`. A QTYPE or
    /// Meta-TYPE is denied only by an empty bitmap, that of an empty
    /// non-terminal.
    pub(super) fn denies_type(&self, zone_name: &str, name: &str, qtype: u16) -> bool {
        if is_qtype_or_meta(qtype) && !self.nsec3.covered_types.is_empty() {
            return false;
        }
        self.nsec3.proves_no_data(qtype) && denies_type_at(&self.nsec3, zone_name, name, qtype)
    }
}

/// The largest NSEC3 Flags value defined: Opt-Out alone.
const MAX_NSEC3_FLAGS: u8 = 1;

/// The largest iterations value of an NSEC3 that is used in a proof. Each
/// hash of a name costs that many rounds, and names are hashed before a
/// signature is checked, so a response must not choose it freely
/// (RFC 9276 §3.2; zones should use 0, §3.1). How many hashes are computed
/// is limited by [`Nsec3Hashes`](super::nsec3_hashes::Nsec3Hashes).
const MAX_NSEC3_ITERATIONS: u16 = 50;

/// The size of a SHA-1 hash, and that of the label it is written as in
/// base32hex (RFC 5155 §1.3).
const NSEC3_HASH_OCTETS: usize = 20;
const NSEC3_HASH_LETTERS: usize = 32;

/// The hash that the first label of `owner` is, the owner of an NSEC3 of
/// the zone named `zone_name`: one label, of a whole hash, below the apex
/// (RFC 5155 §3, §8.3). `None` for any other name.
fn nsec3_owner_hash(owner: &str, zone_name: &str) -> Option<Vec<u8>> {
    let labels = canon_labels_trim(owner);
    if labels.len() != canon_labels_trim(zone_name).len() + 1
        || labels[0].len() != NSEC3_HASH_LETTERS
        || !is_strict_subdomain(owner, zone_name)
    {
        return None;
    }
    let hash = owner_hash_from_name(owner).ok()?;
    (hash.len() == NSEC3_HASH_OCTETS).then_some(hash)
}

/// Every NSEC3 in `z`, an answer of the zone named `zone_name`, in the
/// order of [`denial_records`], without those that cannot take part in a proof: whose owner is
/// not that of an NSEC3 of the zone or whose next hash is not a whole one
/// (UF-072), and those that have an unknown hash algorithm or flag (RFC 5155
/// §8.1, §8.2) or more iterations than [`MAX_NSEC3_ITERATIONS`].
pub(super) fn nsec3_candidates(z: &Zone, zone_name: &str) -> Vec<Nsec3Candidate> {
    denial_records(z, TYPE_NSEC3)
        .into_iter()
        .filter_map(|rr| {
            Some(Nsec3Candidate {
                owner: rr.label.clone(),
                owner_hash: nsec3_owner_hash(&rr.label, zone_name)?,
                nsec3: handler_as::<Nsec3>(z, rr).filter(|h| {
                    h.next_hashed_owner.len() == NSEC3_HASH_OCTETS
                        && h.hash_algorithm == NSEC3_HASH_SHA1
                        && h.flags <= MAX_NSEC3_FLAGS
                        && h.iterations <= MAX_NSEC3_ITERATIONS
                })?,
            })
        })
        .collect()
}

/// The handler of `rr` from `z`'s registry, if it is a `T`.
pub(super) fn handler_as<T: Clone + 'static>(z: &Zone, rr: &ResourceRecord) -> Option<T> {
    z.handler(rr)?.as_any().downcast_ref::<T>().cloned()
}
