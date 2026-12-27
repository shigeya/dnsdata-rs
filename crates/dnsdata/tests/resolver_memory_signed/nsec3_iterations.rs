//! dnsdata-go `resolver/memory/nsec3_iterations_test.go`: NSEC3s with more
//! iterations than the verifier uses.

use super::key_identity::{Edit, of_type};
use super::nsec3_hash_limit::limit_verifier;
use super::*;
use dnsdata::types::{TYPE_DS, TYPE_NSEC3};
use dnsdata::verifier::CutDiscovery;

/// The largest NSEC3 iteration count the verifier uses.
const MAX_ITERATIONS: u16 = 50;

const MODES: [CutDiscovery; 2] = [CutDiscovery::Label, CutDiscovery::Signer];

fn with_iterations(iterations: u16) -> Hierarchy {
    build_hierarchy(Some(Nsec3Options {
        iterations,
        ..Nsec3Options::default()
    }))
}

/// Go `TestHierarchy_NSEC3IterationsAtTheLimit`.
#[test]
fn at_the_limit() {
    check_verdicts(&with_iterations(MAX_ITERATIONS), &[]);
}

/// Go `TestHierarchy_NSEC3IterationsAboveTheLimit`: such an NSEC3 proves
/// nothing, so what needs a denial is not Secure and not Insecure, and an
/// answer that needs none stays Secure.
#[test]
fn above_the_limit() {
    let cases = [
        ("www.example.test.", TYPE_A, Verdict::Secure),
        ("alias.example.test.", TYPE_A, Verdict::Secure),
        ("nope.example.test.", TYPE_A, Verdict::Indeterminate),
        ("www.example.test.", TYPE_MX, Verdict::Indeterminate),
        ("x.wild.example.test.", TYPE_A, Verdict::Bogus),
        ("www.insecure.test.", TYPE_A, Verdict::Indeterminate),
    ];
    for iterations in [MAX_ITERATIONS + 1, 1000] {
        let h = with_iterations(iterations);
        for mode in MODES {
            let v = limit_verifier(&h, Vec::new(), mode);
            for (qname, qtype, want) in cases {
                let got = validate(&v, qname, qtype).verdict;
                assert_eq!(
                    got, want,
                    "{iterations} iterations, {mode:?} {qname} {qtype}"
                );
            }
        }
    }
}

/// Go `TestHierarchy_NSEC3IterationsMixed`: an answer can have NSEC3s above
/// the limit next to others. Those above take no part: they neither spoil a
/// proof of the others nor complete one.
#[test]
fn mixed() {
    const NOPE: &str = "nope.example.test.";
    let denial = |h: &Hierarchy| authority(h, &h.leaf).respond(NOPE, TYPE_A).records;
    let h = with_iterations(MAX_ITERATIONS);
    let usable = denial(&h);
    let above = denial(&with_iterations(MAX_ITERATIONS + 1));
    let verdict = |records: Vec<ResourceRecord>, mode| {
        let answer: Edit = Box::new(move |_, _| records.clone());
        // The label walk asks for the DS too, and gets a denial.
        let nothing: Edit = Box::new(|_, _| Vec::new());
        let edits = vec![(NOPE, TYPE_A, answer), (NOPE, TYPE_DS, nothing)];
        validate(&limit_verifier(&h, edits, mode), NOPE, TYPE_A).verdict
    };
    for mode in MODES {
        for records in [
            [&above[..], &usable].concat(),
            [&usable[..], &above].concat(),
        ] {
            let got = verdict(records, mode);
            assert_eq!(got, Verdict::SecureNxDomain, "{mode:?}, both");
        }
        for left_out in of_type(&usable, TYPE_NSEC3) {
            let mut records = above.clone();
            records.extend(
                usable
                    .iter()
                    .filter(|rr| rr.label != left_out.label)
                    .cloned(),
            );
            let got = verdict(records, mode);
            let label = &left_out.label;
            assert_eq!(got, Verdict::Indeterminate, "{mode:?}, without {label}");
        }
    }
}
