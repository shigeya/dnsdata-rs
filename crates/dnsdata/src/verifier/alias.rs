//! CNAME and DNAME hops.

use super::chain::{HopOutcome, normalize_qname};
use super::leaf_negative::{ancestors_of, canon_labels_trim};
use super::negative_soa::min_ttl;
use super::nsec3_hashes::Nsec3Hashes;
use super::reason::bogus_outcome;
use super::signed::{signed_rdata, verified_sigs};
use super::{
    AliasStep, AliasType, Error, ReasonCode, ValidationResult, Verdict, Verifier, WildcardInfo,
};
use crate::dnssec::{KeyVerifyMode, Zone, equal_canonical_names};
use crate::types::{TYPE_CNAME, TYPE_DNAME};
use crate::wire::wire_to_domain_name;
use crate::zone::ResourceRecord;

/// Whether a normalised CNAME / DNAME target cannot be chased: the root,
/// which is also what [`normalize_qname`] makes of an empty or blank
/// value. A CNAME to the root is legal on the wire but never useful, and
/// treating it as the root would hide an empty target, so both are Bogus
/// with [`ReasonCode::AliasTargetInvalid`], as in dnsdata-go and
/// dnsdata-js.
fn is_invalid_alias_target(normalised: &str) -> bool {
    normalised == "."
}

/// The normalised target of `rr`, a CNAME or DNAME of `zone`: the name in
/// the RDATA octets that its RRSIG is checked over, so that no other text
/// in the value can lead elsewhere. A value that does not encode is
/// returned as it is; its RRset does not verify.
fn alias_target(zone: &Zone, rr: &ResourceRecord) -> String {
    let rdata = signed_rdata(zone, rr).unwrap_or_default();
    let target = match rdata.is_empty() {
        true => None,
        false => wire_to_domain_name(&rdata).ok(),
    };
    normalize_qname(target.as_deref().unwrap_or(&rr.value))
}

impl Verifier {
    /// A CNAME RRset at `qname` in `zone`, verified under its keys, as a
    /// hop to chase; `None` when there is none. A CNAME that does not
    /// verify is a Bogus hop.
    pub(super) fn try_cname(
        &self,
        zone: &Zone,
        zone_name: &str,
        qname: &str,
        result: &mut ValidationResult,
        hashes: &mut Nsec3Hashes,
    ) -> Result<Option<HopOutcome>, Error> {
        let rrset = zone.find_rr_set(qname, TYPE_CNAME);
        let (Some(first), Some(ttl)) = (rrset.first(), min_ttl(rrset)) else {
            return Ok(None);
        };
        let target = alias_target(zone, first);
        if is_invalid_alias_target(&target) {
            return Ok(Some(bogus_outcome(
                qname,
                "CNAME target is empty",
                Some(ReasonCode::AliasTargetInvalid),
            )));
        }
        let check = self.check_rrset(
            zone,
            zone_name,
            qname,
            TYPE_CNAME,
            KeyVerifyMode::None,
            result,
        )?;
        if !check.ok {
            self.add_zone_sigs(result, zone_name, check.sigs);
            return Ok(Some(bogus_outcome(
                zone_name,
                format!("RRSIG over {qname}/CNAME did not verify"),
                check.code,
            )));
        }
        let rrset = (qname, TYPE_CNAME);
        let proven = self.proven_wildcard(zone, zone_name, rrset, check.sigs, result, hashes);
        let wildcard = match proven {
            Ok(wildcard) => wildcard,
            Err(failed) => return Ok(Some(*failed)),
        };
        let ttl = self.signed_ttl(ttl, &verified_sigs(zone, zone_name, qname, TYPE_CNAME));
        Ok(Some(alias_hop(
            AliasType::Cname,
            qname,
            target,
            zone_name,
            ttl,
            wildcard,
        )))
    }

    /// A DNAME at a proper ancestor of `qname` in `zone`, verified under
    /// its keys, as a hop to the name it synthesises (RFC 6672 §3: a
    /// DNAME rewrites the names below its owner, not the owner). The
    /// longest ancestor with a DNAME wins. `None` when there is none.
    pub(super) fn try_dname(
        &self,
        zone: &Zone,
        zone_name: &str,
        qname: &str,
        result: &mut ValidationResult,
        hashes: &mut Nsec3Hashes,
    ) -> Result<Option<HopOutcome>, Error> {
        for anc in ancestors_of(qname) {
            if equal_canonical_names(&anc, qname) {
                continue; // a DNAME at qname itself does not apply (RFC 6672 §3.1)
            }
            let rrset = zone.find_rr_set(&anc, TYPE_DNAME);
            let (Some(first), Some(ttl)) = (rrset.first(), min_ttl(rrset)) else {
                continue;
            };
            let target = alias_target(zone, first);
            if is_invalid_alias_target(&target) {
                return Ok(Some(bogus_outcome(
                    anc,
                    "DNAME target is empty",
                    Some(ReasonCode::AliasTargetInvalid),
                )));
            }
            let check = self.check_rrset(
                zone,
                zone_name,
                &anc,
                TYPE_DNAME,
                KeyVerifyMode::None,
                result,
            )?;
            if !check.ok {
                self.add_zone_sigs(result, zone_name, check.sigs);
                return Ok(Some(bogus_outcome(
                    zone_name,
                    format!("RRSIG over {anc}/DNAME did not verify"),
                    check.code,
                )));
            }
            let rrset = (anc.as_str(), TYPE_DNAME);
            let proven = self.proven_wildcard(zone, zone_name, rrset, check.sigs, result, hashes);
            let wildcard = match proven {
                Ok(wildcard) => wildcard,
                Err(failed) => return Ok(Some(*failed)),
            };
            let Some(synth) = synthesise_dname_target(qname, &anc, &target) else {
                return Ok(Some(bogus_outcome(
                    &anc,
                    format!("DNAME at {anc} could not synthesise target for {qname}"),
                    Some(ReasonCode::AliasTargetInvalid),
                )));
            };
            let ttl = self.signed_ttl(ttl, &verified_sigs(zone, zone_name, &anc, TYPE_DNAME));
            return Ok(Some(alias_hop(
                AliasType::Dname,
                &anc,
                synth,
                zone_name,
                ttl,
                wildcard,
            )));
        }
        Ok(None)
    }
}

/// A secure hop from `from` to `target`, with the TTL of the alias record
/// and the wildcard it was synthesised from, if any.
fn alias_hop(
    alias_type: AliasType,
    from: &str,
    target: String,
    zone: &str,
    ttl: u32,
    wildcard: Option<WildcardInfo>,
) -> HopOutcome {
    HopOutcome {
        verdict: Verdict::Secure,
        alias: Some(AliasStep {
            alias_type,
            from: from.to_string(),
            target,
            zone: zone.to_string(),
            ttl,
            verdict: Verdict::Secure,
            wildcard,
        }),
        ..HopOutcome::default()
    }
}

/// `qname` rewritten by a DNAME at `owner` to `target` (RFC 6672
/// §5.3.1): the labels under `owner` followed by `target`'s. `None` when
/// `qname` is not below `owner`.
///
/// `foo.bar.example.com.` under `example.com.` → `elsewhere.net.` gives
/// `foo.bar.elsewhere.net.`
pub(super) fn synthesise_dname_target(qname: &str, owner: &str, target: &str) -> Option<String> {
    let q = canon_labels_trim(qname);
    let o = canon_labels_trim(owner);
    if q.len() <= o.len() || q[q.len() - o.len()..] != o[..] {
        return None;
    }
    let mut labels = q[..q.len() - o.len()].to_vec();
    labels.extend(canon_labels_trim(target));
    Some(format!("{}.", labels.join(".")))
}
