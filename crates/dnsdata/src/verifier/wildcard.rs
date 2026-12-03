//! Wildcard-synthesised positive answers.

use super::WildcardInfo;
use super::leaf_negative::find_covering_nsec3;
use super::negative::{nsec_candidates, nsec3_candidates, verifies};
use crate::dnssec::{Zone, label_count, last_n_labels};
use crate::types::TYPE_NSEC;

/// Whether the (`qname`, `qtype`) RRset of `z` was expanded from a
/// wildcard: an RRSIG over it has fewer labels than `qname`
/// (RFC 4034 §3.1.3, RFC 4035 §5.3.2). The info returned has no proof
/// yet; the caller proves the next closer name absent first.
pub(super) fn detect_wildcard(z: &Zone, qname: &str, qtype: u16) -> Option<WildcardInfo> {
    let q_labels = label_count(qname);
    let sig = z
        .find_rrsigs(qname, qtype, None)
        .into_iter()
        .find(|s| usize::from(s.labels) < q_labels)?;
    let labels = usize::from(sig.labels);
    let closest = last_n_labels(qname, labels);
    Some(WildcardInfo {
        source: format!("*.{closest}"),
        next_closer: last_n_labels(qname, labels + 1),
        closest_encloser: closest,
        proof_reason: String::new(),
    })
}

/// Proves that `next_closer` does not exist in `z` (RFC 4035 §5.3.4), as
/// a wildcard answer requires; otherwise the wildcard RRset could be
/// replayed for a name that has an RRset of its own. Accepted: an NSEC
/// covering `next_closer`, or an NSEC3 covering H(`next_closer`), signed
/// under `z`'s keys.
pub(super) fn prove_qname_non_existence(z: &Zone, next_closer: &str) -> Option<String> {
    if let Some(c) = nsec_candidates(z)
        .into_iter()
        .find(|c| c.nsec.covers_name(&c.owner, next_closer) && verifies(z, &c.owner, TYPE_NSEC))
    {
        return Some(format!(
            "NSEC at {} covers next-closer {next_closer}",
            c.owner
        ));
    }
    let owner = find_covering_nsec3(z, &nsec3_candidates(z), next_closer)?;
    Some(format!(
        "NSEC3 at {owner} covers hash of next-closer {next_closer}"
    ))
}
