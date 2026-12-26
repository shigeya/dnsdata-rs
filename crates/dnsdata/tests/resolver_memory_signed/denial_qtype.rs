//! dnsdata-go `resolver/memory/denial_proof_test.go`
//! (`TestDenialProof_QTypeNotInBitmaps`): what a type bitmap says about a
//! query for a QTYPE or Meta-TYPE.

use super::denial_helpers::*;
use super::*;

/// Types of the range RFC 6895 §3.1 sets aside for QTYPEs and Meta-TYPEs,
/// which a type bitmap never lists (RFC 4034 §4.1.2), and the types on
/// either side of it.
const TYPE_BELOW_META: u16 = 127;
const TYPE_FIRST_META: u16 = 128;
const TYPE_AXFR: u16 = 252;
const TYPE_ANY: u16 = 255;
const TYPE_ABOVE_META: u16 = 256;

/// What the outcome of a question must be.
enum Want {
    Is(&'static str),
    Rejected,
    RejectedOr(&'static str),
}

impl Want {
    fn allows(&self, got: &str) -> bool {
        match self {
            Want::Is(want) => got == *want,
            Want::Rejected => is_rejected(got),
            Want::RejectedOr(want) => is_rejected(got) || got == *want,
        }
    }
}

const NO_DATA: Want = Want::Is("secure-nodata");

/// A record that shows which types are at a name does not show that a
/// query for * has no data there (RFC 6840 §4.2), be it alone or next to
/// every RRset of the name, which is what a server that answers * gives.
/// That a name has no records at all, or does not exist, is still proven.
#[test]
fn qtype_is_not_in_bitmaps() {
    let mut failures = Vec::new();
    for denial in DENIALS {
        let w = build_denial_zones(denial);
        let mut cases = Vec::new();
        for qname in ["www.test.", "*.w.test.", "test.", "www.child.test."] {
            let at_name = w.tld.all_records().filter(|rr| rr.label == qname);
            let all: Vec<ResourceRecord> = at_name.cloned().collect();
            for qtype in [TYPE_FIRST_META, TYPE_AXFR, TYPE_ANY] {
                cases.push((qname, qtype, Vec::new(), Want::Rejected));
                cases.push((qname, qtype, all.clone(), Want::Rejected));
            }
        }
        let mut alone = |qname, qtype, want| cases.push((qname, qtype, Vec::new(), want));
        alone("www.test.", TYPE_BELOW_META, NO_DATA);
        alone("www.test.", TYPE_ABOVE_META, NO_DATA);
        alone("ent.test.", TYPE_ANY, NO_DATA);
        alone("*.we.test.", TYPE_ANY, NO_DATA);
        if denial == Denial::OptOut {
            let in_span = Want::RejectedOr("insecure opt-out q.w.test.");
            alone("q.w.test.", TYPE_ANY, in_span);
            let in_span = Want::Is("insecure opt-out nope.test.");
            alone("nope.test.", TYPE_ANY, in_span);
        } else {
            alone("q.w.test.", TYPE_ANY, Want::Rejected);
            alone("q.we.test.", TYPE_ANY, NO_DATA);
            alone("nope.test.", TYPE_ANY, Want::Is("secure-nxdomain"));
        }
        for mode in MODES {
            for (qname, qtype, answer, want) in &cases {
                let script = Scripted {
                    qtype: *qtype,
                    ..w.scripted(qname, answer)
                };
                let got = w.run(script, mode);
                if !want.allows(&got) {
                    let with = answer.len();
                    failures.push(format!(
                        "{denial:?} {mode:?} {qname} type {qtype}, {with} records: {got}"
                    ));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
