//! The validated answer.

use super::sig_checks::{SigChecker, VerifiedSig};
use super::signed::{signed_name, signed_rdata, signed_value};
use super::{Answer, AnswerRecord, AnswerSignature, Error, Verifier};
use crate::dnssec::Zone;

impl Verifier {
    /// The (`qname`, `qtype`) RRset of `z`, the zone named `zone_name`,
    /// which has just verified, with every RRSIG over it by `zone_name`
    /// that verifies on its own. It holds what those cover: a record
    /// received twice, in whatever words, is in it once (RFC 4034 §6.3).
    pub(super) fn build_answer(
        &self,
        z: &Zone,
        zone_name: &str,
        qname: &str,
        qtype: u16,
        checks: &mut SigChecker,
    ) -> Result<Answer, Error> {
        let sigs = checks.verified(z, zone_name, qname, qtype);
        let mut records: Vec<AnswerRecord> = Vec::new();
        for rr in z.find_rr_set(qname, qtype) {
            let rdata = signed_rdata(z, rr)
                .map_err(|e| Error::Verifier(format!("answer {}: {e}", rr.label)))?;
            if records.iter().any(|r| r.rdata == rdata) {
                continue;
            }
            records.push(AnswerRecord {
                name: signed_name(&rr.label),
                ttl: self.signed_ttl(rr.ttl, sigs),
                class: rr.class,
                rr_type: rr.rr_type,
                value: signed_value(rr, &rdata),
                rdata,
            });
        }
        let signatures = sigs
            .iter()
            .map(|VerifiedSig { sig, .. }| AnswerSignature {
                key_tag: sig.key_tag,
                algorithm: sig.algorithm,
                signer: signed_name(&sig.signer),
                labels: sig.labels,
                inception: sig.inception,
                expiration: sig.expire,
            })
            .collect();
        Ok(Answer {
            name: qname.to_string(),
            rr_type: qtype,
            records,
            signatures,
        })
    }
}
