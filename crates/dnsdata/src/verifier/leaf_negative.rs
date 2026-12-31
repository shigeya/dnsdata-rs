//! NODATA and NXDOMAIN proofs at the leaf, and the name helpers they use.

use std::fmt;

use super::cut::Memo;
use super::negative::{
    Denial, Nsec3Candidate, NsecCandidate, OptOutSpan, encloses_names, nsec_candidates,
};
use super::nsec3_hashes::Nsec3Set;
use super::sig_checks::SigChecker;
use crate::dnssec::{Zone, equal_canonical_names, wildcard_at};
use crate::types::{TYPE_NSEC, TYPE_NSEC3, rr_type_name};
use crate::wire::canonical_labels;

/// Proves from `z` that `qname` has no `qtype` RRset although it is not
/// NXDOMAIN. Three shapes, with NSEC and with NSEC3:
///
/// - `qname` exists without `qtype` (RFC 4035 §5.4, RFC 5155 §8.5);
/// - `qname` is an empty non-terminal (with NSEC: a covering NSEC whose
///   next name is below `qname`; with NSEC3 the ENT has its own matching
///   record, so the first shape covers it);
/// - wildcard NODATA: `qname` does not exist and the wildcard at its
///   closest encloser exists without `qtype` (RFC 4035 §3.1.3.4,
///   RFC 5155 §8.7), or is an empty non-terminal itself.
///
/// For a QTYPE or Meta-TYPE, which no bitmap lists, only the proofs that
/// there are no records at all count.
///
/// Every record used must verify under the keys of `z`, the zone named
/// `zone_name`, by an RRSIG whose signer is `zone_name`
/// ([`SigChecker::verifies`]). The [`Denial`] names the records of the
/// proof.
pub(super) fn prove_no_data(
    z: &Zone,
    zone_name: &str,
    qname: &str,
    qtype: u16,
    memo: &mut Memo,
) -> Option<Denial> {
    prove_no_data_with_nsec(z, zone_name, qname, qtype, &mut memo.sigs)
        .map(|reason| Denial { reason, span: None })
        .or_else(|| prove_no_data_with_nsec3(z, zone_name, qname, qtype, memo))
}

/// Proves from `z` that `qname` does not exist: a record covering it,
/// and one covering (or matching without the type) the wildcard at the
/// closest encloser, so that no wildcard could have answered.
pub(super) fn prove_nx_domain(
    z: &Zone,
    zone_name: &str,
    qname: &str,
    memo: &mut Memo,
) -> Option<Denial> {
    prove_nx_domain_with_nsec(z, zone_name, qname, &mut memo.sigs)
        .map(|reason| Denial { reason, span: None })
        .or_else(|| prove_nx_domain_with_nsec3(z, zone_name, qname, memo))
}

// --- NSEC ------------------------------------------------------------------

fn prove_no_data_with_nsec(
    z: &Zone,
    zone_name: &str,
    qname: &str,
    qtype: u16,
    sigs: &mut SigChecker,
) -> Option<String> {
    let candidates = nsec_candidates(z);
    let type_name = rr_type_name(qtype);
    if let Some(c) = find_nsec(z, zone_name, &candidates, sigs, |c| {
        c.denies_type(zone_name, qname, qtype)
    }) {
        return Some(format!(
            "NSEC at {} asserts qname exists without {type_name}",
            c.owner
        ));
    }

    let covering = find_nsec(z, zone_name, &candidates, sigs, |c| {
        c.covers(zone_name, qname)
    })?;
    let next = &covering.nsec.next_domain;
    if covering.shows_empty_non_terminal(qname) {
        return Some(format!(
            "NSEC at {} covers empty non-terminal {qname} (next name {next} is below it)",
            covering.owner
        ));
    }

    let ce = closest_encloser_nsec(qname, &covering.owner, next);
    let wildcard = wildcard_at(&ce);
    let matching = find_nsec(z, zone_name, &candidates, sigs, |c| {
        c.denies_type(zone_name, &wildcard, qtype)
            || (c.covers(zone_name, &wildcard) && c.shows_empty_non_terminal(&wildcard))
    })?;
    Some(format!(
        "NSEC at {} covers {qname}, NSEC at {} asserts wildcard {wildcard} exists without {type_name}",
        covering.owner, matching.owner
    ))
}

/// A covering NSEC for `qname` and a covering NSEC for the wildcard at
/// the closest encloser, which comes from the covering NSEC: the longest
/// ancestor of `qname` that is also a suffix of its owner or next name
/// (both of which exist).
///
/// A covering NSEC whose next name is below `qname`, or below the
/// wildcard, proves that name to be an empty non-terminal, and an NSEC
/// matching the wildcard proves the wildcard exists; none of them is
/// NXDOMAIN.
fn prove_nx_domain_with_nsec(
    z: &Zone,
    zone_name: &str,
    qname: &str,
    sigs: &mut SigChecker,
) -> Option<String> {
    let candidates = nsec_candidates(z);
    let covering = find_nsec(z, zone_name, &candidates, sigs, |c| {
        c.covers(zone_name, qname)
    })?;
    if covering.shows_empty_non_terminal(qname) {
        return None;
    }
    let ce = closest_encloser_nsec(qname, &covering.owner, &covering.nsec.next_domain);
    if equal_canonical_names(&ce, qname) {
        return None;
    }
    let wildcard = wildcard_at(&ce);
    let denial = find_nsec(z, zone_name, &candidates, sigs, |c| {
        c.covers(zone_name, &wildcard) && !c.shows_empty_non_terminal(&wildcard)
    })?;
    Some(format!(
        "NSEC at {} covers {qname}, NSEC at {} denies wildcard {wildcard}",
        covering.owner, denial.owner
    ))
}

/// The first candidate that satisfies `pred` and verifies under the keys
/// of `z`, the zone named `zone_name`.
fn find_nsec<'a>(
    z: &Zone,
    zone_name: &str,
    candidates: &'a [NsecCandidate],
    sigs: &mut SigChecker,
    pred: impl Fn(&NsecCandidate) -> bool,
) -> Option<&'a NsecCandidate> {
    candidates
        .iter()
        .find(|c| pred(c) && sigs.verifies(z, zone_name, &c.owner, TYPE_NSEC))
}

/// The longest name that is a suffix of `qname` and of `owner` or `next`.
/// Names share at least the root, which is the closest encloser of a name
/// whose top label does not exist.
fn closest_encloser_nsec(qname: &str, owner: &str, next: &str) -> String {
    let by_owner = longest_common_ancestor(qname, owner);
    let by_next = longest_common_ancestor(qname, next);
    if label_count(&by_next) > label_count(&by_owner) {
        by_next
    } else {
        by_owner
    }
}

// --- NSEC3 -----------------------------------------------------------------

fn prove_no_data_with_nsec3(
    z: &Zone,
    zone_name: &str,
    qname: &str,
    qtype: u16,
    memo: &mut Memo,
) -> Option<Denial> {
    let nsec3s = memo.nsec3_hashes.nsec3s_of(z, zone_name);
    let sigs = &mut memo.sigs;
    let type_name = rr_type_name(qtype);
    let find_denial = |name: &str, sigs: &mut SigChecker| {
        nsec3s.matching(name).into_iter().find(|c| {
            c.denies_type(zone_name, name, qtype)
                && sigs.verifies(z, zone_name, &c.owner, TYPE_NSEC3)
        })
    };
    if let Some(c) = find_denial(qname, sigs) {
        return Some(Denial {
            reason: format!(
                "NSEC3 at {} asserts qname exists without {type_name}",
                c.owner
            ),
            span: None,
        });
    }

    // Wildcard NODATA (RFC 5155 §8.7): the closest-encloser proof and an
    // NSEC3 matching *.<ce> whose bitmap lacks qtype.
    let proof = closest_encloser_proof_nsec3(z, zone_name, &nsec3s, qname, sigs)?;
    let wildcard = wildcard_at(&proof.ce);
    let c = find_denial(&wildcard, sigs)?;
    Some(Denial {
        reason: format!(
            "{proof}; NSEC3 at {} asserts wildcard {wildcard} exists without {type_name}",
            c.owner
        ),
        span: proof.span,
    })
}

/// The three-record closest-encloser proof of RFC 5155 §8.4: a match for
/// the closest encloser, a cover for the next closer and a cover for the
/// wildcard.
fn prove_nx_domain_with_nsec3(
    z: &Zone,
    zone_name: &str,
    qname: &str,
    memo: &mut Memo,
) -> Option<Denial> {
    let nsec3s = memo.nsec3_hashes.nsec3s_of(z, zone_name);
    let sigs = &mut memo.sigs;
    let proof = closest_encloser_proof_nsec3(z, zone_name, &nsec3s, qname, sigs)?;
    let wildcard = wildcard_at(&proof.ce);
    let owner = &find_covering_nsec3(z, zone_name, &nsec3s, &wildcard, sigs)?.owner;
    Some(Denial {
        reason: format!("{proof}; {owner} covers wildcard {wildcard}"),
        span: proof.span,
    })
}

/// A verified RFC 5155 §8.3 closest-encloser proof.
pub(super) struct Nsec3CeProof {
    /// The closest encloser and the NSEC3 matching it.
    ce: String,
    ce_owner: String,
    /// The next closer name and the NSEC3 covering it.
    nc: String,
    nc_owner: String,
    /// Set when the latter has the Opt-Out flag.
    pub(super) span: Option<OptOutSpan>,
}

impl fmt::Display for Nsec3CeProof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "NSEC3 at {} matches closest encloser {}; {} covers next-closer {}",
            self.ce_owner, self.ce, self.nc_owner, self.nc
        )
    }
}

/// The closest encloser of `qname` (its longest proper ancestor with a
/// matching NSEC3) and an NSEC3 covering the next closer name. `None`
/// when `qname` itself matches (it exists), when any NSEC3 of the closest
/// encloser says that it is a delegation point or a DNAME owner
/// ([`encloses_names`]), or when a half is missing.
pub(super) fn closest_encloser_proof_nsec3(
    z: &Zone,
    zone_name: &str,
    nsec3s: &Nsec3Set<'_>,
    qname: &str,
    sigs: &mut SigChecker,
) -> Option<Nsec3CeProof> {
    let mut found = None;
    for a in ancestors_of(qname) {
        for c in nsec3s.matching(&a) {
            if !sigs.verifies(z, zone_name, &c.owner, TYPE_NSEC3) {
                continue;
            }
            if !encloses_names(&c.nsec3) {
                return None;
            }
            found = found.or_else(|| Some((a.clone(), c.owner.clone())));
        }
        if found.is_some() {
            break;
        }
    }
    let (ce, ce_owner) = found?;
    if equal_canonical_names(&ce, qname) {
        return None;
    }
    let nc = next_closer_name(qname, &ce)?;
    let cover = find_covering_nsec3(z, zone_name, nsec3s, &nc, sigs)?;
    Some(Nsec3CeProof {
        ce,
        ce_owner,
        nc_owner: cover.owner.clone(),
        span: cover.opt_out_span(&nc),
        nc,
    })
}

/// The NSEC3 that covers H(`target`) and verifies under the keys of `z`,
/// the zone named `zone_name`. One without the Opt-Out flag, which proves
/// `target` absent, goes before one with it.
pub(super) fn find_covering_nsec3<'a>(
    z: &Zone,
    zone_name: &str,
    nsec3s: &'a Nsec3Set<'_>,
    target: &str,
    sigs: &mut SigChecker,
) -> Option<&'a Nsec3Candidate> {
    let mut opt_out = None;
    for c in nsec3s.covering(target) {
        if !sigs.verifies(z, zone_name, &c.owner, TYPE_NSEC3) {
            continue;
        }
        if !c.nsec3.has_opt_out() {
            return Some(c);
        }
        opt_out = opt_out.or(Some(c));
    }
    opt_out
}

// --- name helpers ----------------------------------------------------------

/// `qname`'s ancestors, longest (`qname` itself) first and the root
/// last, each with the trailing dot, in lower case.
pub(super) fn ancestors_of(qname: &str) -> Vec<String> {
    let labels = canon_labels_trim(qname);
    let mut out: Vec<String> = (0..labels.len())
        .map(|i| format!("{}.", labels[i..].join(".")))
        .collect();
    out.push(".".to_string());
    out
}

/// The ancestor of `qname` one label longer than `ce`; `None` when `ce`
/// is not a proper ancestor of `qname`.
fn next_closer_name(qname: &str, ce: &str) -> Option<String> {
    let ancestors = ancestors_of(qname);
    let i = ancestors
        .iter()
        .position(|a| equal_canonical_names(a, ce))?;
    i.checked_sub(1).map(|j| ancestors[j].clone())
}

/// Whether `name` is below (not equal to) `parent`.
pub(super) fn is_strict_subdomain(name: &str, parent: &str) -> bool {
    canon_labels_trim(name).len() > canon_labels_trim(parent).len()
        && equal_canonical_names(&longest_common_ancestor(name, parent), parent)
}

/// The longest name that is a suffix of both `a` and `b`; the root when
/// no label matches.
fn longest_common_ancestor(a: &str, b: &str) -> String {
    let la = canon_labels_trim(a);
    let lb = canon_labels_trim(b);
    let matched = la
        .iter()
        .rev()
        .zip(lb.iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    if matched == 0 {
        return ".".to_string();
    }
    format!("{}.", la[la.len() - matched..].join("."))
}

/// The labels of `name`'s canonical spelling left to right, without the
/// root's; an escaped dot stays in its label (UF-014).
pub(super) fn canon_labels_trim(name: &str) -> Vec<String> {
    canonical_labels(name)
}

/// The number of labels in `name` (the root has none).
fn label_count(name: &str) -> usize {
    canon_labels_trim(name).len()
}
