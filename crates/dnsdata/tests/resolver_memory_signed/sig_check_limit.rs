//! dnsdata-go `resolver/memory/sig_check_limit_test.go`: the number of
//! signature checks one validation makes.

use super::key_identity::{Edit, of_type};
use std::sync::Arc;

use super::nsec3_hash_limit::{limit_builder, limit_verifier};
use super::*;
use dnsdata::dnssec::VerifiedSignatures;
use dnsdata::types::{TYPE_DNSKEY, TYPE_DS, rr_type_name};
use dnsdata::verifier::CutDiscovery;

/// The largest number of signature checks of one validation.
pub const MAX_SIG_CHECKS: usize = 3000;

/// The index of the signature in an RRSIG's value.
const FIELD_SIGNATURE: usize = 8;

/// Puts `n` RRSIGs before the answer's records: copies of its first one over
/// type `covered`, each with a signature of its own that does not verify.
pub fn with_bad_sigs(covered: u16, n: usize) -> Edit {
    let prefix = format!("{} ", rr_type_name(covered));
    Box::new(move |records, _| {
        let sigs = of_type(&records, TYPE_RRSIG);
        let sig = sigs
            .iter()
            .find(|rr| rr.value.starts_with(&prefix))
            .unwrap_or_else(|| panic!("no RRSIG over {prefix}to copy"));
        let fields: Vec<&str> = sig.value.split(' ').collect();
        let bad = (0..n).map(|i| {
            // r = 0, which is refused at once: a check of a signature that
            // could be right takes long without optimisation.
            let mut signature = [0u8; 64];
            let serial = u32::try_from(i).expect("serial").to_be_bytes();
            signature[60..].copy_from_slice(&serial);
            let mut value: Vec<String> = fields.iter().map(ToString::to_string).collect();
            value[FIELD_SIGNATURE] = base64(&signature);
            ResourceRecord::new(&sig.label, sig.ttl, sig.class, sig.rr_type, value.join(" "))
        });
        bad.chain(records.iter().cloned()).collect()
    })
}

pub fn assert_beyond_limit(res: &ValidationResult, what: &str) {
    assert_eq!(
        (res.verdict, res.reason_code),
        (Verdict::Bogus, Some(ReasonCode::SigCheckLimit)),
        "{what}"
    );
    assert!(res.err().is_some_and(|e| e.is_bogus()), "{what}");
    assert!(!res.bogus_at.is_empty(), "{what}");
    // Nothing but the failure is reported.
    assert!(res.answer.is_none(), "{what}");
    assert!(res.negative_soa.is_none(), "{what}");
    assert!(res.wildcard.is_none(), "{what}");
    for text in [&res.negative_reason, &res.insecure_at, &res.insecure_reason] {
        assert_eq!(text, "", "{what}");
    }
}

/// What is asked, the answer the signatures are added to and the type they
/// cover, the checks made without them, and the verdict within the limit.
type Case = (
    CutDiscovery,
    (&'static str, u16),
    (&'static str, u16),
    u16,
    usize,
    Verdict,
);

const WWW: (&str, u16) = ("www.example.test.", TYPE_A);
const NOPE: (&str, u16) = ("nope.example.test.", TYPE_A);
const EXPANDED: (&str, u16) = ("x.wild.example.test.", TYPE_A);

/// Go `TestSigCheckLimit`, with its counts. Of each zone: its DNSKEY
/// against the DS or the trust anchor, the RRSIG over the DNSKEYs, and over
/// the DS below the root.
#[rustfmt::skip]
const CASES: [Case; 11] = [
    (CutDiscovery::Label, WWW, WWW, TYPE_A, 9, Verdict::Secure),
    (CutDiscovery::Signer, WWW, WWW, TYPE_A, 9, Verdict::Secure),
    (CutDiscovery::Label, WWW, ("example.test.", TYPE_DS), TYPE_DS, 9, Verdict::Secure),
    (CutDiscovery::Label, WWW, ("example.test.", TYPE_DNSKEY), TYPE_DNSKEY, 9, Verdict::Secure),
    (CutDiscovery::Label, WWW, (".", TYPE_DNSKEY), TYPE_DNSKEY, 9, Verdict::Secure),
    (CutDiscovery::Label, NOPE, NOPE, TYPE_NSEC, 11, Verdict::SecureNxDomain),
    (CutDiscovery::Signer, NOPE, NOPE, TYPE_NSEC, 11, Verdict::SecureNxDomain),
    (CutDiscovery::Label, NOPE, NOPE, TYPE_SOA, 11, Verdict::SecureNxDomain),
    (CutDiscovery::Label, EXPANDED, EXPANDED, TYPE_A, 10, Verdict::Secure),
    (CutDiscovery::Label, ("www.insecure.test.", TYPE_A), ("insecure.test.", TYPE_DS), TYPE_NSEC, 6, Verdict::Insecure),
    // The second walk from the root does not repeat the checks of the first.
    (CutDiscovery::Label, ("alias.example.test.", TYPE_A), WWW, TYPE_A, 13, Verdict::Secure),
];

/// Up to the limit the signatures added change nothing. One more, and the
/// verdict is Bogus, wherever they are, and also where the answers without
/// them are Insecure.
#[test]
fn checks_of_one_validation() {
    let h = build_hierarchy(None);
    // The signatures remembered are those of all the cases before.
    let remembered = Arc::new(VerifiedSignatures::new());
    for (mode, ask, at, covered, own, within) in CASES {
        let most = MAX_SIG_CHECKS - own;
        for (added, is_shared) in [
            (most, false),
            (most, true),
            (most + 1, false),
            (most + 1, true),
        ] {
            let what = format!("{mode:?} {ask:?}, {added} added at {at:?}, shared: {is_shared}");
            let edits = vec![(at.0, at.1, with_bad_sigs(covered, added))];
            let v = if is_shared {
                limit_builder(&h, edits, mode)
                    .verified_signatures(Arc::clone(&remembered))
                    .build()
                    .expect("verifier")
            } else {
                limit_verifier(&h, edits, mode)
            };
            let res = validate(&v, ask.0, ask.1);
            if own + added > MAX_SIG_CHECKS {
                assert_beyond_limit(&res, &what);
            } else {
                assert_eq!(res.verdict, within, "{what}: {:?}", res.reason_code);
            }
            // The next validation starts from zero.
            if at == WWW {
                let next = validate(&v, "ns1.example.test.", TYPE_A).verdict;
                assert_eq!(next, Verdict::Secure, "after {what}");
            }
        }
    }
}

/// The DNSKEY records of `n` keys with the key tag of `key`, whose octets
/// they have in another order: the tag is a sum of 16-bit words.
pub fn same_tag_keys(key: &Key, n: usize) -> String {
    let data = key.public_key();
    let pairs = (0..data.len())
        .step_by(2)
        .flat_map(|i| (i + 2..data.len()).step_by(2).map(move |j| (i, j)));
    pairs
        .take(n)
        .map(|(i, j)| {
            let mut other = data.to_vec();
            other[i..i + 2].copy_from_slice(&data[j..j + 2]);
            other[j..j + 2].copy_from_slice(&data[i..i + 2]);
            format!(
                "example.test. 3600 DNSKEY 256 3 {} {}\n",
                key.algorithm(),
                base64(&other)
            )
        })
        .collect()
}

/// Go `TestSigCheckLimit_KeysOfOneTag`: each key with the tag of a signature
/// counts, so a zone that has many of them reaches the limit with few
/// signatures.
#[test]
fn keys_of_one_tag() {
    const SAME_TAG: usize = 99;
    // The rest of the walk is 8 checks, and each signature by the ZSK
    // SAME_TAG + 1.
    const MOST: usize = (MAX_SIG_CHECKS - 8) / (SAME_TAG + 1) - 1;
    let mut h = build_hierarchy(None);
    let keys = same_tag_keys(&h.leaf_keys[1], SAME_TAG);
    let leaf = read_zone(&format!("{LEAF_TEXT}{keys}"));
    h.leaf = sign(&leaf, "example.test.", &h.leaf_keys, &options(None));
    for added in [0, MOST, MOST + 1] {
        let edits = vec![(WWW.0, WWW.1, with_bad_sigs(TYPE_A, added))];
        let res = validate(
            &limit_verifier(&h, edits, CutDiscovery::Label),
            WWW.0,
            WWW.1,
        );
        if added > MOST {
            assert_beyond_limit(&res, "keys of one tag");
        } else {
            assert_eq!(res.verdict, Verdict::Secure, "{added} signatures added");
        }
    }
}
