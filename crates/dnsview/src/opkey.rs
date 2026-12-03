//! The "opkey" member of a line under `-opkey`: the records of a
//! validated TLSA answer read as OPKEY RDATA (draft-shigeya-dns-opkey).

use dnsdata::types::TYPE_TLSA;
use dnsdata::verifier::ValidationResult;
use dnsdata::zone::{Error, Opkey};
use serde::Serialize;

/// The records of the answer read as OPKEY RDATA. `error` is set, and
/// `records` empty, when a record is not valid TLSA RDATA at all; that
/// fails the whole RRset, as [`dnsdata::zone::opkey_from_tlsa`] does.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OpkeyView {
    /// Each record of the answer, in order.
    pub records: Vec<OpkeyRecord>,
    /// Why the RRset could not be read.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
}

/// One record: its OPKEY presentation form, whether a verifier may use
/// it (draft §2.1), and if not, why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OpkeyRecord {
    /// The presentation form.
    pub value: String,
    /// Whether a verifier may use it.
    pub usable: bool,
    /// Why it may not.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub reason: String,
}

/// Whether an answer of type `t` holds OPKEY RDATA. Only TLSA does:
/// draft -01 withdrew the OPKEY RR type.
pub fn carries_opkey(t: u16) -> bool {
    t == TYPE_TLSA
}

/// The OPKEY view of `res`, or `None` when it has no validated answer of
/// a type that carries OPKEY RDATA. Only a secure result has an answer,
/// so a record that is shown has been validated.
pub fn read_opkey(res: Option<&ValidationResult>) -> Option<OpkeyView> {
    let answer = res?.answer.as_ref()?;
    if !carries_opkey(answer.rr_type) {
        return None;
    }
    let records: Result<Vec<OpkeyRecord>, String> = answer
        .records
        .iter()
        .enumerate()
        .map(|(i, r)| {
            Opkey::decode(&r.rdata)
                .map(|k| record_of(&k))
                .map_err(|e| format!("record {i}: {e}"))
        })
        .collect();
    Some(match records {
        Ok(records) => OpkeyView {
            records,
            error: String::new(),
        },
        Err(error) => OpkeyView {
            records: Vec::new(),
            error,
        },
    })
}

fn record_of(k: &Opkey) -> OpkeyRecord {
    let checked = k.check();
    let reason = match &checked {
        Ok(()) => String::new(),
        Err(Error::RData(detail)) => detail.clone(),
        Err(e) => e.to_string(),
    };
    OpkeyRecord {
        value: k.to_string(),
        usable: checked.is_ok(),
        reason,
    }
}

#[cfg(test)]
mod tests {
    use dnsdata::types::TYPE_A;
    use dnsdata::verifier::{Answer, AnswerRecord};
    use dnsdata::zone::OPKEY_MATCHING_SHA256;

    use super::*;

    fn answer(rr_type: u16, rdatas: &[Vec<u8>]) -> ValidationResult {
        let records = rdatas
            .iter()
            .map(|rdata| AnswerRecord {
                rr_type,
                rdata: rdata.clone(),
                ..AnswerRecord::default()
            })
            .collect();
        ValidationResult {
            answer: Some(Answer {
                rr_type,
                records,
                ..Answer::default()
            }),
            ..ValidationResult::default()
        }
    }

    #[test]
    fn no_view_without_a_tlsa_answer() {
        assert_eq!(read_opkey(None), None);
        assert_eq!(read_opkey(Some(&ValidationResult::default())), None);
        assert_eq!(
            read_opkey(Some(&answer(TYPE_A, &[vec![192, 0, 2, 1]]))),
            None
        );
    }

    #[test]
    fn records_are_marked_usable_or_not_with_the_reason() {
        let usable = Opkey::for_spki(OPKEY_MATCHING_SHA256, b"spki").expect("opkey");
        let res = answer(TYPE_TLSA, &[usable.rdata(), vec![0, 0, 0, 0xaa, 0xbb]]);
        let view = read_opkey(Some(&res)).expect("view");
        assert_eq!(view.error, "");
        assert_eq!(
            view.records,
            [
                OpkeyRecord {
                    value: usable.to_string(),
                    usable: true,
                    reason: String::new(),
                },
                OpkeyRecord {
                    value: "0 0 0 aabb".to_string(),
                    usable: false,
                    reason: "OPKEY usage 0 (want 3)".to_string(),
                },
            ]
        );
    }

    #[test]
    fn a_malformed_record_fails_the_rrset() {
        let res = answer(TYPE_TLSA, &[vec![3, 1]]);
        let view = read_opkey(Some(&res)).expect("view");
        assert!(view.records.is_empty());
        assert!(view.error.starts_with("record 0: "), "{}", view.error);
        assert!(view.error.contains("length 2"), "{}", view.error);
    }

    #[test]
    fn the_json_omits_empty_reasons_and_errors() {
        let view = OpkeyView {
            records: vec![OpkeyRecord {
                value: "3 1 1 aa".to_string(),
                usable: true,
                reason: String::new(),
            }],
            error: String::new(),
        };
        assert_eq!(
            serde_json::to_string(&view).expect("json"),
            r#"{"records":[{"value":"3 1 1 aa","usable":true}]}"#
        );
    }
}
