//! An RRSIG whose rebuilt owner is not at or below its signer does not
//! authenticate the RRset, however sound the signature (dnsdata-go
//! `dnssec/containment_test.go`): the rows of
//! draft-zhang-dnssec-wildcard-validation-03 Appendix A, the shape of
//! "Mind the Gap" (arXiv 2512.11431), and the signer filter's case.

mod common;

use common::signed::{EXPIRE, INCEPTION, SignedZone};
use dnsdata::dnssec::{KeyVerifyMode, Rrsig, SigStatus};
use dnsdata::types::{CLASS_CHAOS, CLASS_IN, TYPE_A, TYPE_RRSIG};
use dnsdata::zone::ResourceRecord;

/// (owner, signer, labels, may authenticate).
const CASES: [(&str, &str, u8, bool); 19] = [
    // The exact owner; wildcards below the signer, and below a higher one.
    ("a.c.example.", "c.example.", 3, true),
    ("a.c.example.", "c.example.", 2, true),
    ("a.b.c.example.", "c.example.", 2, true),
    ("a.c.example.", "example.", 1, true),
    // Wildcards above the signer; Labels above the owner's count.
    ("a.c.example.", "c.example.", 1, false),
    ("a.c.example.", "c.example.", 0, false),
    ("a.c.example.", "c.example.", 4, false),
    // A wildcard owner queried as itself; a wildcard below the apex.
    ("*.c.example.", "c.example.", 2, true),
    ("x.example.", "example.", 1, true),
    // An asterisk-named apex: itself, synthesis from it, below it.
    ("*.example.", "*.example.", 1, true),
    ("x.*.example.", "*.example.", 1, false),
    ("x.*.example.", "*.example.", 2, true),
    // The root apex and a root wildcard; a parent-side name (DS).
    (".", ".", 0, true),
    ("host.", ".", 0, true),
    ("child.example.", "example.", 2, true),
    // Owners outside the signer; a wildcard above the signer's zone.
    ("n.p.test.", "a.p.test.", 2, false),
    ("n.p.test.", "a.p.test.", 3, false),
    ("n.a.p.test.", "a.p.test.", 1, false),
    // The signer in another case.
    ("www.Example.", "EXAMPLE.", 2, true),
];

/// A zone with one key at `signer` and one A at `owner`, and the RRSIG
/// that key makes over it with `labels` (sound for the owner it rebuilds).
fn signed(owner: &str, signer: &str, labels: u8) -> (SignedZone, Rrsig) {
    let mut z = SignedZone::new(signer, 7);
    z.zone.add_rr(ResourceRecord::new(
        owner,
        300,
        CLASS_IN,
        TYPE_A,
        "192.0.2.1",
    ));
    let sig = z.rrsig_with_labels(owner, 300, TYPE_A, labels, (INCEPTION, EXPIRE));
    (z, sig)
}

#[test]
fn check_rrsig_requires_signer_containment() {
    for (owner, signer, labels, ok) in CASES {
        let (z, sig) = signed(owner, signer, labels);
        let want = if ok {
            SigStatus::Verified
        } else {
            SigStatus::Invalid
        };
        let got = z.zone.check_rrsig(owner, TYPE_A, &sig, KeyVerifyMode::None);
        assert_eq!(got, (want, None), "{owner} by {signer}, labels {labels}");
        assert_eq!(
            z.zone
                .verify_rrsig(owner, TYPE_A, &sig, KeyVerifyMode::None),
            Ok(ok),
            "verify_rrsig: {owner} by {signer}, labels {labels}"
        );
    }
}

/// Go `TestZone_MixedClasses`: records of two classes at one name are not
/// one RRset (RFC 2181 §5), so no signature covers them and there is nothing
/// to sign.
#[test]
fn records_of_two_classes_are_no_rrset() {
    const OWNER: &str = "www.example.";
    let (mut z, sig) = signed(OWNER, "example.", 2);
    let one = z.zone.check_rrsig(OWNER, TYPE_A, &sig, KeyVerifyMode::None);
    assert_eq!(one, (SigStatus::Verified, None));
    let other = ResourceRecord::new(OWNER, 300, CLASS_CHAOS, TYPE_A, "192.0.2.2");
    z.zone.add_rr(other);
    let two = z.zone.check_rrsig(OWNER, TYPE_A, &sig, KeyVerifyMode::None);
    assert_eq!(two, (SigStatus::Invalid, None));
    assert_eq!(z.zone.create_digest_target(&sig, OWNER, TYPE_A), Ok(None));
}

/// Go `TestZone_FindRRSIGs_OtherClass`: an RRSIG is over an RRset of its own
/// class (RFC 4035 §5.3.1).
#[test]
fn find_rrsigs_leaves_out_those_of_another_class() {
    const OWNER: &str = "www.example.";
    for (class, want) in [(CLASS_IN, 1), (CLASS_CHAOS, 0)] {
        let (mut z, sig) = signed(OWNER, "example.", 2);
        let value = sig.value_string();
        z.zone
            .add_rr(ResourceRecord::new(OWNER, 300, class, TYPE_RRSIG, value));
        let found = z.zone.find_rrsigs(OWNER, TYPE_A, None);
        assert_eq!(found.len(), want, "class {class}");
    }
}

#[test]
fn find_rrsigs_compares_the_signer_as_a_name() {
    let (mut z, sig) = signed("www.example.", "Example.", 2);
    z.zone.add_rr(ResourceRecord::new(
        "www.example.",
        300,
        CLASS_IN,
        TYPE_RRSIG,
        sig.value_string(),
    ));
    for filter in ["example.", "EXAMPLE.", "Example.", "example"] {
        let found = z.zone.find_rrsigs("www.example.", TYPE_A, Some(filter));
        assert_eq!(found.len(), 1, "{filter}");
    }
    let other = z
        .zone
        .find_rrsigs("www.example.", TYPE_A, Some("other.example."));
    assert!(other.is_empty());
    let verified = z.zone.verify_rrset(
        "www.example.",
        TYPE_A,
        KeyVerifyMode::None,
        Some("example."),
    );
    assert_eq!(verified, Ok(true));
}
