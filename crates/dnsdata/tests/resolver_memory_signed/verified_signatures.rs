//! dnsdata-go `resolver/memory/verified_signatures_test.go`: the signatures
//! remembered change the time only. Every validation has the same result,
//! whatever was validated before it.

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use super::denial_helpers::*;
use super::key_identity::{Edit, record, replacing, signed_by};
use super::nsec3_hash_limit::{appending, limit_builder};
use super::sig_check_limit::{MAX_SIG_CHECKS, assert_beyond_limit, same_tag_keys};
use super::*;
use dnsdata::dnssec::{Rrsig, VerifiedSignatures, Zone as SignedRecords};
use dnsdata::types::{TYPE_DNSKEY, TYPE_DS};
use dnsdata::verifier::{CutDiscovery, VerifierBuilder};

type Question = (&'static str, u16);
type Edits = Vec<(&'static str, u16, Edit)>;

const WWW: Question = ("www.example.test.", TYPE_A);
const LEAF: &str = "example.test.";

/// Those of [`VERDICT_CASES`], and others whose verdict is decided in a way
/// of its own.
fn questions() -> Vec<Question> {
    let others = [
        (LEAF, TYPE_DS),
        (LEAF, TYPE_DNSKEY),
        (".", TYPE_DNSKEY),
        (WWW.0, TYPE_RRSIG),
        (WWW.0, TYPE_NSEC),
        ("toroot.example.test.", TYPE_A),
        ("x.dn.example.test.", TYPE_A),
    ];
    let cases = VERDICT_CASES.iter().map(|c| (c.1, c.2));
    others.into_iter().chain(cases).collect()
}

/// All that a validation gives, as text.
fn result_text(builder: VerifierBuilder, (qname, qtype): Question) -> String {
    let v = builder.build().expect("verifier");
    match block_on(v.validate(qname, qtype)) {
        Ok(res) => res.to_json(),
        Err(e) => format!("error {e}"),
    }
}

/// How a record of an answer is tampered with.
#[derive(Clone, Copy, Debug)]
enum Tampering {
    LeftOut,
    Changed,
}

/// An edit of the record at `i`: left out, or changed, a signature in one
/// bit and any other as [`changed_value`] does.
fn tampering(i: usize, how: Tampering) -> Edit {
    Box::new(move |mut records, _| {
        match how {
            Tampering::LeftOut => drop(records.remove(i)),
            Tampering::Changed => records[i] = changed(&records[i]),
        }
        records
    })
}

fn changed(rr: &ResourceRecord) -> ResourceRecord {
    let value = if rr.rr_type == TYPE_RRSIG {
        let sig = Rrsig::parse(&rr.value).expect("RRSIG");
        let mut signature = sig.signature.clone();
        signature[5] ^= 1;
        Rrsig { signature, ..sig }.value_string()
    } else {
        changed_value(&rr.value)
    };
    assert_ne!(value, rr.value);
    ResourceRecord::new(&rr.label, rr.ttl, rr.class, rr.rr_type, value)
}

/// `value` with other figures, or another first letter when it has no 1, or
/// a name when it has neither (the root).
fn changed_value(value: &str) -> String {
    if value.contains('1') {
        return value.replace('1', "2");
    }
    let Some(first) = value.find(|c: char| c.is_ascii_alphabetic()) else {
        return "changed.".to_owned();
    };
    let other = if value[first..].starts_with(['a', 'A']) {
        "b"
    } else {
        "a"
    };
    [&value[..first], other, &value[first + 1..]].concat()
}

/// One `VerifiedSignatures` is used for every question, in both orders and
/// with both ways to find the zone cuts, and then for answers that were
/// changed.
fn check_same_results(denial: Denial) {
    let nsec3 = match denial {
        Denial::Nsec => None,
        Denial::Nsec3 => Some(Nsec3Options::default()),
        Denial::OptOut => Some(opt_out()),
    };
    let h = build_hierarchy(nsec3);
    let remembered = Arc::new(VerifiedSignatures::new());
    let compare = |what: &str, edits: &dyn Fn() -> Edits, mode, q| {
        let want = result_text(limit_builder(&h, edits(), mode), q);
        let with = limit_builder(&h, edits(), mode).verified_signatures(Arc::clone(&remembered));
        assert_eq!(
            result_text(with, q),
            want,
            "{denial:?} {mode:?} {q:?} {what}"
        );
    };
    let questions = questions();
    for mode in MODES {
        for q in questions.iter().chain(questions.iter().rev()) {
            compare("", &Vec::new, mode, *q);
        }
    }
    assert!(!remembered.is_empty());
    let auth = authority(&h, &h.leaf);
    for q in questions {
        for at in [q, (LEAF, TYPE_DS), (LEAF, TYPE_DNSKEY), (".", TYPE_DNSKEY)] {
            for i in 0..auth.respond(at.0, at.1).records.len() {
                for how in [Tampering::LeftOut, Tampering::Changed] {
                    let edits = || vec![(at.0, at.1, tampering(i, how))];
                    // One way to find the cuts for each: they take long
                    // without optimisation.
                    compare(&format!("{at:?} {i} {how:?}"), &edits, MODES[i % 2], q);
                }
            }
        }
    }
}

#[test]
fn same_results_nsec() {
    check_same_results(Denial::Nsec);
}

#[test]
fn same_results_nsec3() {
    check_same_results(Denial::Nsec3);
}

#[test]
fn same_results_opt_out() {
    check_same_results(Denial::OptOut);
}

/// Each signature that a validation needs is remembered, those of every
/// zone, and none is added by the same validation again.
#[test]
fn each_signature_is_remembered() {
    let nsec = build_hierarchy(None);
    let nsec3 = build_hierarchy(Some(Nsec3Options::default()));
    for mode in MODES {
        for (h, q, want) in [
            // The DNSKEYs of three zones, two DS, and the answer.
            (&nsec, WWW, 6),
            // The CNAME, and the A record of the target.
            (&nsec, ("alias.example.test.", TYPE_A), 7),
            // The SOA and two NSEC for the answer.
            (&nsec, ("nope.example.test.", TYPE_A), 8),
            // The SOA and three NSEC3.
            (&nsec3, ("nope.example.test.", TYPE_A), 9),
            // An NSEC beside the answer.
            (&nsec, ("x.wild.example.test.", TYPE_A), 7),
        ] {
            let remembered = Arc::new(VerifiedSignatures::new());
            let len_after = |q| {
                // A new verifier each time: what is remembered is not in it.
                let v = limit_builder(h, vec![], mode).verified_signatures(Arc::clone(&remembered));
                result_text(v, q);
                remembered.len()
            };
            assert_eq!([len_after(q), len_after(q)], [want; 2], "{mode:?} {q:?}");
            // Another name of the zone has one signature of its own, and that
            // of its NSEC3 when its DS is asked for.
            let asks_ds = std::ptr::eq(h, &nsec3) && mode == CutDiscovery::Label;
            let own = if asks_ds { 2 } else { 1 };
            assert_eq!(len_after(("ns1.example.test.", TYPE_A)), want + own);
        }
    }
}

/// The validity window is that of the clock at each validation.
#[test]
fn the_clock_moves() {
    let h = build_hierarchy(None);
    let now = Arc::new(AtomicI64::new(NOW));
    let clock = Arc::clone(&now);
    let v = limit_builder(&h, vec![], CutDiscovery::Label)
        .clock(move || clock.load(Ordering::Relaxed))
        .verified_signatures(Arc::default())
        .build()
        .expect("verifier");
    for (at, want) in [
        (NOW, (Verdict::Secure, None)),
        (
            EXPIRATION + 1,
            (Verdict::Bogus, Some(ReasonCode::SigExpired)),
        ),
        (
            INCEPTION - 1,
            (Verdict::Bogus, Some(ReasonCode::SigNotYetValid)),
        ),
        (EXPIRATION, (Verdict::Secure, None)),
    ] {
        now.store(at, Ordering::Relaxed);
        let res = validate(&v, WWW.0, WWW.1);
        assert_eq!((res.verdict, res.reason_code), want, "at {at}");
    }
}

/// The DS and the trust anchor decide which keys count, with every signature
/// by the other keys remembered.
#[test]
fn the_keys_are_matched_each_time() {
    let mut h = build_hierarchy(None);
    let outsider = |apex: &str| fixed_key(apex, "identity-outsider", FLAGS_KSK);
    let other_ds = record(LEAF, TYPE_DS, &ds(&outsider(LEAF)));
    let sig = signed_by(
        &fixed_key("test.", "test-ksk", FLAGS_KSK),
        "test.",
        std::slice::from_ref(&other_ds),
    );
    let remembered = Arc::new(VerifiedSignatures::new());
    let outcome = |h: &Hierarchy, edits: Edits, mode| {
        let v = limit_builder(h, edits, mode).verified_signatures(Arc::clone(&remembered));
        let res = validate(&v.build().expect("verifier"), WWW.0, WWW.1);
        (res.verdict, res.reason_code)
    };
    for mode in MODES {
        assert_eq!(outcome(&h, vec![], mode), (Verdict::Secure, None));
        let changed = || {
            vec![(
                LEAF,
                TYPE_DS,
                replacing(vec![other_ds.clone(), sig.clone()]),
            )]
        };
        for _ in 0..2 {
            let mismatch = (Verdict::Bogus, Some(ReasonCode::DsMismatch));
            assert_eq!(outcome(&h, changed(), mode), mismatch, "{mode:?}");
        }
    }
    h.root_ksk = outsider(".");
    for mode in MODES {
        let mismatch = (Verdict::Bogus, Some(ReasonCode::TrustAnchorMismatch));
        assert_eq!(outcome(&h, vec![], mode), mismatch, "{mode:?}");
    }
}

/// A signature by a child zone's key over a name in the parent is sound, but
/// not one the child can make (UF-020). It stays rejected with the
/// signatures of the child remembered.
#[test]
fn a_child_signature_above_its_zone_stays_rejected() {
    let h = build_hierarchy(None);
    let zsk = &h.leaf_keys[1];
    let keys = authority(&h, &h.leaf).respond(LEAF, TYPE_DNSKEY).records;
    for qname in ["n.test.", "ns.test."] {
        let forged = record(qname, TYPE_A, "203.0.113.66");
        let sig = signed_by(zsk, LEAF, std::slice::from_ref(&forged));
        let extra = [vec![forged, sig], keys.clone()].concat();
        let edits = || vec![(qname, TYPE_A, appending(extra.clone()))];
        for mode in MODES {
            let remembered = Arc::new(VerifiedSignatures::new());
            let with =
                |edits| limit_builder(&h, edits, mode).verified_signatures(Arc::clone(&remembered));
            let want = result_text(limit_builder(&h, edits(), mode), (qname, TYPE_A));
            assert!(want.contains(r#""verdict":"bogus""#), "{mode:?} {want}");
            for _ in 0..2 {
                let honest = result_text(with(vec![]), WWW);
                assert!(honest.contains(r#""verdict":"secure""#), "{honest}");
                assert_eq!(
                    result_text(with(edits()), (qname, TYPE_A)),
                    want,
                    "{mode:?}"
                );
            }
        }
    }
}

/// `n` RRSIGs by `key` over the A record of www, each with an inception time
/// of its own, that verify.
fn good_sigs(key: &Key, n: usize) -> Vec<ResourceRecord> {
    let mut records = SignedRecords::with_registry(registry());
    records.add_rr(record(WWW.0, TYPE_A, "192.0.2.10"));
    let times = (1..).map(|i| INCEPTION + i);
    times
        .take(n)
        .map(|inception| {
            let unsigned = Rrsig::new(WWW.0, 3600, TYPE_A, inception, EXPIRATION, &key.dnskey());
            let digest = records.create_digest_target(&unsigned, WWW.0, TYPE_A);
            let digest = digest.expect("digest").expect("RRset");
            let signature = key.sign(&digest).expect("signature");
            let sig = Rrsig {
                signature,
                ..unsigned
            };
            record(WWW.0, TYPE_RRSIG, &sig.value_string())
        })
        .collect()
}

/// A signature remembered counts as one that is computed. Otherwise the
/// verdict near the limit would depend on what was validated before. The
/// zone has many keys with the tag of the ZSK, each of which counts, so that
/// few signatures reach the limit.
#[test]
fn remembered_signatures_count_toward_the_limit() {
    const SAME_TAG: usize = 99;
    const MOST: usize = (MAX_SIG_CHECKS - 8) / (SAME_TAG + 1) - 1;
    let mut h = build_hierarchy(None);
    let keys = same_tag_keys(&h.leaf_keys[1], SAME_TAG);
    let leaf = read_zone(&format!("{LEAF_TEXT}{keys}"));
    h.leaf = sign(&leaf, LEAF, &h.leaf_keys, &options(None));
    let good = good_sigs(&h.leaf_keys[1], MOST + 1);
    let run = |added: usize, remembered: Option<&Arc<VerifiedSignatures>>| {
        let edits = vec![(WWW.0, WWW.1, appending(good[..added].to_vec()))];
        let mut builder = limit_builder(&h, edits, CutDiscovery::Label);
        if let Some(s) = remembered {
            builder = builder.verified_signatures(Arc::clone(s));
        }
        validate(&builder.build().expect("verifier"), WWW.0, WWW.1)
    };
    let remembered = Arc::new(VerifiedSignatures::new());
    for with in [None, Some(&remembered), Some(&remembered)] {
        let within = run(MOST, with);
        assert_eq!(within.verdict, Verdict::Secure, "{:?}", within.reason_code);
        assert_beyond_limit(&run(MOST + 1, with), "a signature more");
    }
    assert_eq!(remembered.len(), 6 + MOST);
}

/// Verifiers in several threads share one.
#[test]
fn threads_share_what_is_remembered() {
    let h = build_hierarchy(None);
    let ask = [
        WWW,
        ("nope.example.test.", TYPE_A),
        ("alias.example.test.", TYPE_A),
    ];
    let want = ask.map(|q| result_text(limit_builder(&h, vec![], CutDiscovery::Label), q));
    let remembered = Arc::new(VerifiedSignatures::new());
    std::thread::scope(|scope| {
        for t in 0..ask.len() {
            let (h, want, remembered) = (&h, &want, &remembered);
            scope.spawn(move || {
                for i in 0..ask.len() {
                    let i = (i + t) % ask.len();
                    let v = limit_builder(h, vec![], CutDiscovery::Label);
                    let got = result_text(v.verified_signatures(Arc::clone(remembered)), ask[i]);
                    assert_eq!(got, want[i]);
                }
            });
        }
    });
    assert!(!remembered.is_empty());
}
