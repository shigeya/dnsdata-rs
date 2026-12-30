//! dnsdata-go `resolver/memory/nsec3_hash_limit_test.go`: the number of
//! NSEC3 hashes one validation computes.

use std::sync::Arc;

use super::key_identity::{Edit, Edited, record};
use super::*;
use dnsdata::types::{TYPE_DS, TYPE_NSEC3};
use dnsdata::verifier::{CutDiscovery, MAX_ALIAS_HOPS, VerifierBuilder};

/// The largest number of NSEC3 hashes one validation computes.
const MAX_HASHES: usize = 3000;

/// `n` NSEC3 records of `zone` without RRSIGs, each with a salt of its own,
/// so that every name tested against them costs `n` hashes.
pub fn unsigned_nsec3s(zone: &str, n: usize) -> Vec<ResourceRecord> {
    (0..n)
        .map(|i| {
            record(
                &format!("{i:032}.{zone}"),
                TYPE_NSEC3,
                &format!("1 0 0 {i:08x} {:032} A", 0),
            )
        })
        .collect()
}

pub fn prepending(extra: Vec<ResourceRecord>) -> Edit {
    Box::new(move |records, _| [extra.clone(), records].concat())
}

pub fn appending(extra: Vec<ResourceRecord>) -> Edit {
    Box::new(move |records, _| [records, extra.clone()].concat())
}

/// A verifier of the hierarchy's answers changed by `edits`.
pub fn limit_verifier(
    h: &Hierarchy,
    edits: Vec<(&str, u16, Edit)>,
    mode: CutDiscovery,
) -> Verifier {
    limit_builder(h, edits, mode).build().expect("verifier")
}

/// The builder of [`limit_verifier`].
pub fn limit_builder(
    h: &Hierarchy,
    edits: Vec<(&str, u16, Edit)>,
    mode: CutDiscovery,
) -> VerifierBuilder {
    let anchors = signer::root_anchors(std::slice::from_ref(&h.root_ksk)).expect("anchors");
    Verifier::builder()
        .resolver(Edited::new(&Arc::new(authority(h, &h.leaf)), edits))
        .trust_anchors(anchors)
        .clock(|| NOW)
        .cut_discovery(mode)
}

/// What is asked, the answer the records are added to, the zone they are
/// of, the most of them that stay within the limit, and the verdicts within
/// it and beyond it.
struct Case {
    mode: CutDiscovery,
    ask: (&'static str, u16),
    at: (&'static str, u16),
    zone: &'static str,
    most: usize,
    within: Verdict,
    beyond: Verdict,
}

const LEAF: &str = "example.test.";
const NOPE: (&str, u16) = ("nope.example.test.", TYPE_A);
const NO_MX: (&str, u16) = ("www.example.test.", TYPE_MX);
const EXPANDED: (&str, u16) = ("x.wild.example.test.", TYPE_A);

/// Go `TestNSEC3HashLimit`, with its counts.
const CASES: [Case; 9] = [
    // nope, example.test. and *.example.test.
    Case {
        mode: CutDiscovery::Label,
        ask: NOPE,
        at: NOPE,
        zone: LEAF,
        most: MAX_HASHES / 3 - 1,
        within: Verdict::SecureNxDomain,
        beyond: Verdict::Indeterminate,
    },
    Case {
        mode: CutDiscovery::Signer,
        ask: NOPE,
        at: NOPE,
        zone: LEAF,
        most: MAX_HASHES / 3 - 1,
        within: Verdict::SecureNxDomain,
        beyond: Verdict::Indeterminate,
    },
    // www
    Case {
        mode: CutDiscovery::Label,
        ask: NO_MX,
        at: NO_MX,
        zone: LEAF,
        most: MAX_HASHES - 1,
        within: Verdict::SecureNoData,
        beyond: Verdict::Indeterminate,
    },
    Case {
        mode: CutDiscovery::Signer,
        ask: NO_MX,
        at: NO_MX,
        zone: LEAF,
        most: MAX_HASHES - 1,
        within: Verdict::SecureNoData,
        beyond: Verdict::Indeterminate,
    },
    // x.wild, and wild with the zone's own parameters only
    Case {
        mode: CutDiscovery::Label,
        ask: EXPANDED,
        at: EXPANDED,
        zone: LEAF,
        most: MAX_HASHES - 2,
        within: Verdict::Secure,
        beyond: Verdict::Bogus,
    },
    // x.wild, wild, example.test., test. and the root: the answer has no
    // NSEC3 that matches the closest encloser
    Case {
        mode: CutDiscovery::Signer,
        ask: EXPANDED,
        at: EXPANDED,
        zone: LEAF,
        most: MAX_HASHES / 5 - 1,
        within: Verdict::Secure,
        beyond: Verdict::Bogus,
    },
    // insecure
    Case {
        mode: CutDiscovery::Label,
        ask: ("www.insecure.test.", TYPE_A),
        at: ("insecure.test.", TYPE_DS),
        zone: "test.",
        most: MAX_HASHES - 1,
        within: Verdict::Insecure,
        beyond: Verdict::Indeterminate,
    },
    // alias, example.test., test. and the root with those added only, then
    // www of the next hop with the zone's own parameters
    Case {
        mode: CutDiscovery::Label,
        ask: ("alias.example.test.", TYPE_MX),
        at: ("alias.example.test.", TYPE_DS),
        zone: LEAF,
        most: (MAX_HASHES - 1) / 4,
        within: Verdict::SecureNoData,
        beyond: Verdict::Indeterminate,
    },
    // A positive answer needs no denial.
    Case {
        mode: CutDiscovery::Label,
        ask: ("www.example.test.", TYPE_A),
        at: ("www.example.test.", TYPE_DS),
        zone: LEAF,
        most: MAX_HASHES - 1,
        within: Verdict::Secure,
        beyond: Verdict::Secure,
    },
];

/// Up to the limit the records added change nothing. One more, and the
/// NSEC3s prove nothing: what needs a denial is not Secure and not
/// Insecure.
#[test]
fn hashes_of_one_validation() {
    let h = build_hierarchy(Some(Nsec3Options::default()));
    for c in CASES {
        for (added, want) in [(c.most, c.within), (c.most + 1, c.beyond)] {
            let edit = prepending(unsigned_nsec3s(c.zone, added));
            let v = limit_verifier(&h, vec![(c.at.0, c.at.1, edit)], c.mode);
            let got = validate(&v, c.ask.0, c.ask.1).verdict;
            assert_eq!(got, want, "{:?} {:?}: {added} added", c.mode, c.ask);
            // The next validation starts from zero.
            let next = validate(&v, "ns1.example.test.", TYPE_MX).verdict;
            assert_eq!(next, Verdict::SecureNoData, "after {:?}", c.ask);
        }
    }
}

/// Go `TestNSEC3HashLimit_OptOutFoundFirst`: an Opt-Out NSEC3 that verified
/// does not make the answer Insecure beyond the limit; one without the flag
/// may be among those not tested.
#[test]
fn opt_out_found_first() {
    let h = build_hierarchy(Some(opt_out()));
    let (qname, qtype) = EXPANDED;
    for (added, want) in [
        (MAX_HASHES - 1, Verdict::Insecure),
        (MAX_HASHES, Verdict::Bogus),
    ] {
        let nothing = || -> Edit { Box::new(|_, _| Vec::new()) };
        let edits = vec![
            ("wild.example.test.", TYPE_DS, nothing()),
            (qname, TYPE_DS, nothing()),
            (qname, qtype, appending(unsigned_nsec3s(LEAF, added))),
        ];
        let v = limit_verifier(&h, edits, CutDiscovery::Label);
        assert_eq!(validate(&v, qname, qtype).verdict, want, "{added} added");
    }
}

/// A name of the most labels below `branch`.example.test.
pub fn longest_name(branch: &str) -> String {
    let labels =
        (255 - b"\x07example\x04test\x00".len() - branch.len() - b".".len()) / b"\x01a".len();
    format!("{}{branch}.example.test.", "a.".repeat(labels))
}

/// Go `TestNSEC3HashLimit_LongestNamesAndAliases`: aliases up to the limit
/// of hops, each at a name of the most labels and none sharing an ancestor
/// below the apex, are the most a signed zone can ask for: the hashes and
/// the signature checks stay within their limits.
#[test]
fn longest_names_and_aliases() {
    check_longest_names_and_aliases(None);
    check_longest_names_and_aliases(Some(Nsec3Options::default()));
}

fn check_longest_names_and_aliases(nsec3: Option<Nsec3Options>) {
    let names: Vec<String> = "bcdefghijkl"
        .chars()
        .map(|branch| longest_name(&branch.to_string()))
        .collect();
    let aliases: String = names
        .windows(2)
        .map(|w| format!("{} CNAME {}\n", w[0], w[1]))
        .collect();
    let h = build_hierarchy(nsec3.clone());
    let leaf = sign(
        &read_zone(&format!("{LEAF_TEXT}{aliases}")),
        LEAF,
        &h.leaf_keys,
        &options(nsec3),
    );
    let res = validate(&verifier(&h, &leaf, NOW), &names[0], TYPE_A);
    assert_eq!(res.verdict, Verdict::SecureNxDomain);
    assert_eq!(res.aliases.len(), MAX_ALIAS_HOPS);
}
