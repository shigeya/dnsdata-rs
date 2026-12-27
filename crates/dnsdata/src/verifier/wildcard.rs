//! Wildcard-synthesised positive answers.

use super::chain::HopOutcome;
use super::leaf_negative::{find_covering_nsec3, wildcard_at};
use super::negative::{Denial, nsec_candidates, verifies};
use super::nsec3_hashes::Nsec3Hashes;
use super::reason::bogus_outcome;
use super::{ReasonCode, SigCheck, ValidationResult, Verifier, WildcardInfo};
use crate::dnssec::{KeyVerifyMode, SigStatus, Zone, last_n_labels, rrsig_label_count};
use crate::types::TYPE_NSEC;

impl Verifier {
    /// Checks the verified (`owner`, `rrtype`) RRset of `z`, the zone
    /// named `zone_name`, for wildcard synthesis: `Ok(None)` when it was
    /// not synthesised, the proven [`WildcardInfo`] when it was, a Bogus
    /// outcome ([`ReasonCode::WildcardProofMissing`]) when the next closer
    /// name is not proven absent (RFC 4035 §5.3.4), and an Insecure one
    /// ([`ReasonCode::OptOut`]) when it is in an Opt-Out span (RFC 5155
    /// §9.2). The terminal answer and each alias hop go through it.
    ///
    /// `sigs`, the checks made of the RRset, go to the zone's step of
    /// `result.chain`, except when the outcome is Insecure: as at a
    /// delegation, the chain ends above the data that was not
    /// authenticated.
    pub(super) fn proven_wildcard(
        &self,
        z: &Zone,
        zone_name: &str,
        (owner, rrtype): (&str, u16),
        sigs: Vec<SigCheck>,
        result: &mut ValidationResult,
        hashes: &mut Nsec3Hashes,
    ) -> Result<Option<WildcardInfo>, Box<HopOutcome>> {
        let wildcard = detect_wildcard(z, zone_name, owner, rrtype);
        let proof = wildcard
            .as_ref()
            .and_then(|wc| prove_qname_non_existence(z, zone_name, &wc.next_closer, hashes));
        let proof_reason = match proof {
            Some(Denial {
                span: Some(span), ..
            }) => return Err(Box::new(span.outcome())),
            Some(Denial { reason, .. }) => Some(reason),
            None => None,
        };
        self.add_zone_sigs(result, zone_name, sigs);
        let Some(wc) = wildcard else {
            return Ok(None);
        };
        let Some(proof_reason) = proof_reason else {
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
///   NSEC3 of its own (RFC 5155 §7.1). With the Opt-Out flag it does not
///   rule out an unsigned delegation there, and the span is set.
pub(super) fn prove_qname_non_existence(
    z: &Zone,
    zone_name: &str,
    next_closer: &str,
    hashes: &mut Nsec3Hashes,
) -> Option<Denial> {
    if let Some(c) = nsec_candidates(z).into_iter().find(|c| {
        c.covers(zone_name, next_closer)
            && !c.shows_empty_non_terminal(next_closer)
            && verifies(z, zone_name, &c.owner, TYPE_NSEC)
    }) {
        return Some(Denial {
            reason: format!("NSEC at {} covers next-closer {next_closer}", c.owner),
            span: None,
        });
    }
    let nsec3s = hashes.nsec3s_of(z);
    let cover = find_covering_nsec3(z, zone_name, &nsec3s, next_closer)?;
    Some(Denial {
        reason: format!(
            "NSEC3 at {} covers hash of next-closer {next_closer}",
            cover.owner
        ),
        span: cover.opt_out_span(next_closer),
    })
}
