//! Wildcard-synthesised positive answers.

use super::chain::HopOutcome;
use super::leaf_negative::{find_covering_nsec3, is_strict_subdomain, wildcard_at};
use super::negative::{nsec_candidates, nsec3_candidates, verifies};
use super::reason::bogus_outcome;
use super::{ReasonCode, WildcardInfo};
use crate::dnssec::{KeyVerifyMode, SigStatus, Zone, last_n_labels, rrsig_label_count};
use crate::types::TYPE_NSEC;

/// Checks the verified (`owner`, `rrtype`) RRset of `z`, the zone named
/// `zone_name`, for wildcard synthesis: `Ok(None)` when it was not
/// synthesised, the proven [`WildcardInfo`] when it was, and a Bogus
/// outcome ([`ReasonCode::WildcardProofMissing`]) when the next closer
/// name is not proven absent (RFC 4035 §5.3.4). The terminal answer and
/// each alias hop go through it.
pub(super) fn proven_wildcard(
    z: &Zone,
    zone_name: &str,
    owner: &str,
    rrtype: u16,
) -> Result<Option<WildcardInfo>, Box<HopOutcome>> {
    let Some(wc) = detect_wildcard(z, zone_name, owner, rrtype) else {
        return Ok(None);
    };
    let Some(proof_reason) = prove_qname_non_existence(z, zone_name, &wc.next_closer) else {
        return Err(Box::new(bogus_outcome(
            zone_name,
            format!(
                "wildcard synthesis at {} lacks non-existence proof for {}",
                wc.source, wc.next_closer
            ),
            Some(ReasonCode::WildcardProofMissing),
        )));
    };
    Ok(Some(WildcardInfo { proof_reason, ..wc }))
}

/// Whether the verified (`qname`, `qtype`) RRset of `z`, the zone named
/// `zone_name`, was expanded from a wildcard: the Labels field of its
/// RRSIGs is below the one of an RRSIG made at `qname` itself
/// ([`rrsig_label_count`], RFC 4035 §5.3.2). Only the RRSIGs by
/// `zone_name` that verify are used: the Labels field of any other is not
/// authenticated.
///
/// Of several, the largest Labels field decides. One equal to that of
/// `qname` signs the RRset at `qname` itself; otherwise a wildcard with
/// more labels exists only below a name that rules out one with fewer.
///
/// The info returned has no proof yet; the caller proves the next closer
/// name absent first.
pub(super) fn detect_wildcard(
    z: &Zone,
    zone_name: &str,
    qname: &str,
    qtype: u16,
) -> Option<WildcardInfo> {
    let labels = z
        .check_rrset(qname, qtype, KeyVerifyMode::None, Some(zone_name))
        .into_iter()
        .filter(|r| r.status == SigStatus::Verified)
        .map(|r| usize::from(r.rrsig.labels))
        .max()?;
    if labels >= usize::from(rrsig_label_count(qname)) {
        return None;
    }
    let closest = last_n_labels(qname, labels);
    Some(WildcardInfo {
        source: wildcard_at(&closest),
        next_closer: last_n_labels(qname, labels + 1),
        closest_encloser: closest,
        proof_reason: String::new(),
    })
}

/// Proves that `next_closer` does not exist in `z` (RFC 4035 §5.3.4), as
/// a wildcard answer requires; otherwise the wildcard RRset could be
/// replayed for a name that has an RRset of its own. Accepted, signed
/// under the keys of `z`, the zone named `zone_name`, by an RRSIG whose
/// signer is `zone_name`:
///
/// - an NSEC covering `next_closer` whose next name is not below it: one
///   that is shows `next_closer` to be an empty non-terminal, a name that
///   exists (RFC 4592 §2.2.2);
/// - an NSEC3 covering H(`next_closer`); an empty non-terminal has an
///   NSEC3 of its own (RFC 5155 §7.1).
pub(super) fn prove_qname_non_existence(
    z: &Zone,
    zone_name: &str,
    next_closer: &str,
) -> Option<String> {
    if let Some(c) = nsec_candidates(z).into_iter().find(|c| {
        c.nsec.covers_name(&c.owner, next_closer)
            && !is_strict_subdomain(&c.nsec.next_domain, next_closer)
            && verifies(z, zone_name, &c.owner, TYPE_NSEC)
    }) {
        return Some(format!(
            "NSEC at {} covers next-closer {next_closer}",
            c.owner
        ));
    }
    let owner = find_covering_nsec3(z, zone_name, &nsec3_candidates(z), next_closer)?;
    Some(format!(
        "NSEC3 at {owner} covers hash of next-closer {next_closer}"
    ))
}
