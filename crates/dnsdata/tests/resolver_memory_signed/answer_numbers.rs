//! dnsdata-go `resolver/memory/answer_signed_test.go`
//! (`TestSignedAnswer_NumbersOutOfRange`): a number a field cannot hold,
//! equal to the signed one in the bits that it can, is not read as either
//! of the two. Each number in the DNSSEC records of the answers is raised
//! in turn.

use std::sync::Arc;

use super::answer_signed::answer_text;
use super::common::signed::block_on;
use super::denial_helpers::*;
use super::*;
use dnsdata::types::{TYPE_DNSKEY, TYPE_DS, TYPE_NSEC3, rr_type_name};
use dnsdata::verifier::{QueryFuture, Resolver};

const QUESTIONS: [(&str, u16); 7] = [
    ("www.test.", TYPE_A),
    ("www.test.", TYPE_TXT),
    ("nope.test.", TYPE_A),
    ("q.w.test.", TYPE_A),
    ("www.child.test.", TYPE_A),
    ("u.test.", TYPE_A),
    ("child.test.", TYPE_DNSKEY),
];

/// The positions of the numbers in the presentation form of each type.
/// dnsdata-go tries the other positions too, where nothing is raised and
/// the answer is the authority's own.
const NUMBERS: [(u16, std::ops::RangeInclusive<usize>); 4] = [
    (TYPE_RRSIG, 1..=6),
    (TYPE_DS, 0..=2),
    (TYPE_DNSKEY, 0..=2),
    (TYPE_NSEC3, 0..=2),
];

/// One past what 8, 16 and 32 bits hold.
const MORE: [u64; 3] = [1 << 8, 1 << 16, 1 << 32];

/// Answers as the authority does, with `more` added to one field of every
/// record of a type, in its place or next to it.
struct RaisedNumbers {
    auth: Arc<Authority>,
    rr_type: u16,
    field: usize,
    more: u64,
    is_added: bool,
}

impl RaisedNumbers {
    fn raised(&self, rr: &ResourceRecord) -> ResourceRecord {
        let mut words: Vec<&str> = rr.value.split_whitespace().collect();
        let n: u64 = words[self.field].parse().expect("a number");
        let sum = (n + self.more).to_string();
        words[self.field] = &sum;
        ResourceRecord::new(&rr.label, rr.ttl, rr.class, rr.rr_type, words.join(" "))
    }
}

impl Resolver for RaisedNumbers {
    fn query<'a>(&'a self, name: &'a str, qtype: u16) -> QueryFuture<'a> {
        let mut resp = self.auth.respond(name, qtype);
        let edit = |rr: ResourceRecord| {
            if rr.rr_type != self.rr_type {
                return vec![rr];
            }
            let raised = self.raised(&rr);
            match self.is_added {
                true => vec![rr, raised],
                false => vec![raised],
            }
        };
        resp.records = resp.records.into_iter().flat_map(edit).collect();
        Box::pin(std::future::ready(Ok(resp)))
    }
}

fn check(denial: Denial) {
    let w = build_denial_zones(denial);
    let mut failures = Vec::new();
    for mode in MODES {
        for (qname, qtype) in QUESTIONS {
            let want = answer_text(&w.validate(w.honest(), mode, qname, qtype));
            for (rr_type, fields) in NUMBERS {
                if rr_type == TYPE_NSEC3 && denial == Denial::Nsec {
                    continue; // there is none
                }
                for (field, more) in fields.flat_map(|f| MORE.map(|more| (f, more))) {
                    for is_added in [false, true] {
                        let resolver = RaisedNumbers {
                            auth: Arc::clone(&w.auth),
                            rr_type,
                            field,
                            more,
                            is_added,
                        };
                        let v = w.verifier(resolver, mode, NOW);
                        let Ok(res) = block_on(v.validate(qname, qtype)) else {
                            continue; // the record does not parse
                        };
                        let got = answer_text(&res);
                        if got != want && !is_rejected(&got) {
                            failures.push(format!(
                                "{mode:?} {qname} {qtype}, {} field {field} + {more}, \
                                 added {is_added}: {got:?}, want {want:?}",
                                rr_type_name(rr_type)
                            ));
                        }
                    }
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

// One test for each kind of denial, so that they run side by side.

#[test]
fn numbers_out_of_range_are_not_used() {
    check(Denial::Nsec);
}

#[test]
fn numbers_out_of_range_are_not_used_with_nsec3() {
    check(Denial::Nsec3);
}

#[test]
fn numbers_out_of_range_are_not_used_with_opt_out() {
    check(Denial::OptOut);
}
