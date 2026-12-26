//! The validated answer.

use super::{Answer, AnswerRecord, AnswerSignature, Error};
use crate::dnssec::{KeyVerifyMode, Zone};
use crate::wire::Builder;

/// The RDLENGTH prefix of a wire body.
const RDLENGTH_LEN: usize = 2;

/// The (`qname`, `qtype`) RRset of `z`, the zone named `zone_name`, which
/// has just verified, with every RRSIG over it by `zone_name` that
/// verifies on its own.
pub(super) fn build_answer(
    z: &Zone,
    zone_name: &str,
    qname: &str,
    qtype: u16,
) -> Result<Answer, Error> {
    let records = z
        .find_rr_set(qname, qtype)
        .iter()
        .map(|rr| {
            let mut b = Builder::new();
            rr.wire_body(z.registry(), &mut b)
                .map_err(|e| Error::Verifier(format!("answer {}: {e}", rr.label)))?;
            Ok(AnswerRecord {
                name: rr.label.clone(),
                ttl: rr.ttl,
                class: rr.class,
                rr_type: rr.rr_type,
                value: rr.value.clone(),
                rdata: b
                    .into_bytes()
                    .get(RDLENGTH_LEN..)
                    .unwrap_or_default()
                    .to_vec(),
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let signatures = z
        .find_rrsigs(qname, qtype, Some(zone_name))
        .into_iter()
        .filter(|sig| {
            matches!(
                z.verify_rrsig(qname, qtype, sig, KeyVerifyMode::None),
                Ok(true)
            )
        })
        .map(|sig| AnswerSignature {
            key_tag: sig.key_tag,
            algorithm: sig.algorithm,
            signer: sig.signer,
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
