//! dnsdata-go `resolver/memory/denial_forged_test.go`
//! (`TestDenialProof_WithoutDSAnswers`), at the names where a missing DS
//! answer matters: at and below the zone cuts and the DNAME.
//!
//! A DS query answered with nothing, or with denial records that do not
//! prove the DS absent, is taken as "no zone cut here" and the walk goes
//! on in the parent. Whatever the answer then carries, the outcome is that
//! of the authority's own answers or a rejection.

use super::denial_helpers::*;
use super::*;
use dnsdata::types::TYPE_NS;

const QUESTIONS: [(&str, u16); 14] = [
    ("www.w.test.", TYPE_A),
    ("www.d.test.", TYPE_A),
    ("nope.d.test.", TYPE_A),
    ("child.test.", TYPE_A),
    ("child.test.", TYPE_NS),
    ("child.test.", TYPE_MX),
    ("www.child.test.", TYPE_A),
    ("www.child.test.", TYPE_MX),
    ("nope.child.test.", TYPE_A),
    ("a.sub.child.test.", TYPE_A),
    ("s.deep.test.", TYPE_A),
    ("www.s.deep.test.", TYPE_A),
    ("u.test.", TYPE_A),
    ("a.u.w.test.", TYPE_A),
];

/// [`outcome`] with the data of a Secure answer.
fn with_values(res: &ValidationResult) -> String {
    let records = res.answer.iter().flat_map(|a| &a.records);
    records.fold(outcome(res), |out, rr| format!("{out} {}", rr.value))
}

/// Denial records of child.test. as its answers carry them.
fn child_denials(w: &SignedTest) -> Vec<ResourceRecord> {
    [
        "child.test.",
        "www.child.test.",
        "nope.child.test.",
        "a.sub.child.test.",
    ]
    .iter()
    .flat_map(|name| w.auth.respond(name, TYPE_MX).records)
    .collect()
}

fn check(denial: Denial) {
    let w = build_denial_zones(denial);
    let both = [w.denials(), child_denials(&w)].concat();
    let mut failures = Vec::new();
    for (qname, qtype) in QUESTIONS {
        let own = w.auth.respond(qname, qtype).records;
        let data = match qtype {
            TYPE_A => "203.0.113.66",
            TYPE_MX => "10 forged.test.",
            _ => "forged.test.",
        };
        let forged = vec![ResourceRecord::new(qname, 60, 1, qtype, data)];
        let relabelled = |owner: &str, rr_type: u16| {
            let (rrset, sigs) = w.relabelled(owner, rr_type, qname);
            [rrset, sigs].concat()
        };
        let answers = [
            ("own", own),
            ("no", Vec::new()),
            ("forged", forged),
            ("wildcard", relabelled("*.w.test.", TYPE_A)),
            ("wildcard CNAME", relabelled("*.wc.test.", TYPE_CNAME)),
        ];
        for mode in MODES {
            let want = with_values(&w.validate(w.honest(), mode, qname, qtype));
            for (what, answer) in &answers {
                for ds_records in [Vec::new(), both.clone()] {
                    let ds_count = ds_records.len();
                    let script = Scripted {
                        qname: qname.to_string(),
                        qtype,
                        records: Some([&answer[..], &both].concat()),
                        ds_records: Some(ds_records),
                        ..w.honest()
                    };
                    let got = with_values(&w.validate(script, mode, qname, qtype));
                    let is_both_insecure =
                        got.starts_with("insecure ") && want.starts_with("insecure ");
                    if got != want && !is_rejected(&got) && !is_both_insecure {
                        failures.push(format!(
                            "{mode:?} {qname} {qtype}, {what} answer, {ds_count} DS records: \
                             {got}, want {want}"
                        ));
                    }
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn without_ds_answers_nsec() {
    check(Denial::Nsec);
}

#[test]
fn without_ds_answers_nsec3() {
    check(Denial::Nsec3);
}

#[test]
fn without_ds_answers_opt_out() {
    check(Denial::OptOut);
}
