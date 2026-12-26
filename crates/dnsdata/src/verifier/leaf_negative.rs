//! NODATA and NXDOMAIN proofs at the leaf, and the name helpers they use.

use std::fmt;

use super::negative::{
    Denial, Nsec3Candidate, NsecCandidate, OptOutSpan, denies_below, nsec_candidates,
    nsec3_candidates, verifies,
};
use crate::dnssec::{Zone, equal_canonical_names};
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
/// `zone_name`, by an RRSIG whose signer is `zone_name` ([`verifies`]).
/// The [`Denial`] names the records of the proof.
pub(super) fn prove_no_data(z: &Zone, zone_name: &str, qname: &str, qtype: u16) -> Option<Denial> {
    prove_no_data_with_nsec(z, zone_name, qname, qtype)
        .map(|reason| Denial { reason, span: None })
        .or_else(|| prove_no_data_with_nsec3(z, zone_name, qname, qtype))
}

/// Proves from `z` that `qname` does not exist: a record covering it,
/// and one covering (or matching without the type) the wildcard at the
/// closest encloser, so that no wildcard could have answered.
pub(super) fn prove_nx_domain(z: &Zone, zone_name: &str, qname: &str) -> Option<Denial> {
    prove_nx_domain_with_nsec(z, zone_name, qname)
        .map(|reason| Denial { reason, span: None })
        .or_else(|| prove_nx_domain_with_nsec3(z, zone_name, qname))
}

// --- NSEC ------------------------------------------------------------------

fn prove_no_data_with_nsec(z: &Zone, zone_name: &str, qname: &str, qtype: u16) -> Option<String> {
    let candidates = nsec_candidates(z);
    let type_name = rr_type_name(qtype);
    if let Some(c) = find_nsec(z, zone_name, &candidates, |c| {
        c.denies_type(zone_name, qname, qtype)
    }) {
        return Some(format!(
            "NSEC at {} asserts qname exists without {type_name}",
            c.owner
        ));
    }

    let covering = find_nsec(z, zone_name, &candidates, |c| c.covers(zone_name, qname))?;
    let next = &covering.nsec.next_domain;
    if covering.shows_empty_non_terminal(qname) {
        return Some(format!(
            "NSEC at {} covers empty non-terminal {qname} (next name {next} is below it)",
            covering.owner
        ));
    }

    let ce = closest_encloser_nsec(qname, &covering.owner, next)?;
    let wildcard = wildcard_at(&ce);
    let matching = find_nsec(z, zone_name, &candidates, |c| {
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
fn prove_nx_domain_with_nsec(z: &Zone, zone_name: &str, qname: &str) -> Option<String> {
    let candidates = nsec_candidates(z);
    let covering = find_nsec(z, zone_name, &candidates, |c| c.covers(zone_name, qname))?;
    if covering.shows_empty_non_terminal(qname) {
        return None;
    }
    let ce = closest_encloser_nsec(qname, &covering.owner, &covering.nsec.next_domain)?;
    if equal_canonical_names(&ce, qname) {
        return None;
    }
    let wildcard = wildcard_at(&ce);
    let denial = find_nsec(z, zone_name, &candidates, |c| {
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
    pred: impl Fn(&NsecCandidate) -> bool,
) -> Option<&'a NsecCandidate> {
    candidates
        .iter()
        .find(|c| pred(c) && verifies(z, zone_name, &c.owner, TYPE_NSEC))
}

/// The longest name that is a suffix of `qname` and of `owner` or
/// `next`, with at least one label. `None` otherwise: as in dnsdata-go,
/// the root is never taken as the closest encloser here.
fn closest_encloser_nsec(qname: &str, owner: &str, next: &str) -> Option<String> {
    let mut best = String::new();
    for c in [owner, next] {
        let anc = longest_common_ancestor(qname, c);
        if label_count(&anc) > label_count(&best) {
            best = anc;
        }
    }
    (!best.is_empty()).then_some(best)
}

// --- NSEC3 -----------------------------------------------------------------

fn prove_no_data_with_nsec3(z: &Zone, zone_name: &str, qname: &str, qtype: u16) -> Option<Denial> {
    let candidates = nsec3_candidates(z);
    let type_name = rr_type_name(qtype);
    if let Some(c) = candidates
        .iter()
        .find(|c| nsec3_matches(z, zone_name, c, qname) && c.denies_type(zone_name, qname, qtype))
    {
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
    let proof = closest_encloser_proof_nsec3(z, zone_name, &candidates, qname)?;
    let wildcard = wildcard_at(&proof.ce);
    let c = candidates.iter().find(|c| {
        nsec3_matches(z, zone_name, c, &wildcard) && c.denies_type(zone_name, &wildcard, qtype)
    })?;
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
fn prove_nx_domain_with_nsec3(z: &Zone, zone_name: &str, qname: &str) -> Option<Denial> {
    let candidates = nsec3_candidates(z);
    let proof = closest_encloser_proof_nsec3(z, zone_name, &candidates, qname)?;
    let wildcard = wildcard_at(&proof.ce);
    let owner = &find_covering_nsec3(z, zone_name, &candidates, &wildcard)?.owner;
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
/// when `qname` itself matches (it exists), when the closest encloser is a
/// delegation point or a DNAME owner ([`denies_below`]), or when a half is
/// missing.
pub(super) fn closest_encloser_proof_nsec3(
    z: &Zone,
    zone_name: &str,
    candidates: &[Nsec3Candidate],
    qname: &str,
) -> Option<Nsec3CeProof> {
    let (ce, matching) = ancestors_of(qname).into_iter().find_map(|a| {
        candidates
            .iter()
            .find(|c| nsec3_matches(z, zone_name, c, &a))
            .map(|c| (a, c))
    })?;
    if equal_canonical_names(&ce, qname) || !denies_below(&matching.nsec3, zone_name, &ce) {
        return None;
    }
    let nc = next_closer_name(qname, &ce)?;
    let cover = find_covering_nsec3(z, zone_name, candidates, &nc)?;
    Some(Nsec3CeProof {
        ce,
        ce_owner: matching.owner.clone(),
        nc_owner: cover.owner.clone(),
        span: cover.opt_out_span(&nc),
        nc,
    })
}

/// Whether `c`'s owner hash is H(`name`) under its parameters and `c`
/// verifies under the keys of `z`, the zone named `zone_name`.
fn nsec3_matches(z: &Zone, zone_name: &str, c: &Nsec3Candidate, name: &str) -> bool {
    c.hash_of(name).is_some_and(|h| h == c.owner_hash)
        && verifies(z, zone_name, &c.owner, TYPE_NSEC3)
}

/// The NSEC3 that covers H(`target`) and verifies under the keys of `z`,
/// the zone named `zone_name`. One without the Opt-Out flag, which proves
/// `target` absent, goes before one with it.
pub(super) fn find_covering_nsec3<'a>(
    z: &Zone,
    zone_name: &str,
    candidates: &'a [Nsec3Candidate],
    target: &str,
) -> Option<&'a Nsec3Candidate> {
    let mut opt_out = None;
    for c in candidates {
        if !c.covers(target) || !verifies(z, zone_name, &c.owner, TYPE_NSEC3) {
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

/// The wildcard name directly below `ce`.
pub(super) fn wildcard_at(ce: &str) -> String {
    if ce == "." {
        "*.".to_string()
    } else {
        format!("*.{ce}")
    }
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
