//! dnsdata-go `verifier/anchor_text_test.go`: the digest of a trust anchor
//! is hexadecimal in which white space is allowed (RFC 4034 §5.3). They are
//! written by hand, so the reason names one that is not read.

mod common;

use common::signed::{Chain, block_on, builder};
use dnsdata::dnssec::{AnchorDs, RootAnchors};
use dnsdata::types::TYPE_A;
use dnsdata::verifier::{ReasonCode, ValidationResult, Verdict};

const MISMATCH: &str = "verifier: root KSK does not match any trust anchor";

/// Validates with one anchor for each text, in which DIGEST, HEAD and TAIL
/// stand for the right digest and its two parts. Returns its key tag too.
fn validate_with_digests(chain: &Chain, texts: &[&str]) -> (ValidationResult, u16) {
    let good = &chain.anchors.ds.as_deref().expect("anchors")[0];
    let (head, tail) = good.digest.split_at(9);
    let ds = texts
        .iter()
        .map(|text| AnchorDs {
            digest: text
                .replace("DIGEST", &good.digest)
                .replace("HEAD", head)
                .replace("TAIL", tail),
            ..good.clone()
        })
        .collect();
    let anchors = RootAnchors {
        ds: Some(ds),
        ..chain.anchors.clone()
    };
    let v = builder(&chain.resolver, anchors).build().expect("verifier");
    let res = block_on(v.validate("www.example.com.", TYPE_A)).expect("validate");
    (res, good.key_tag)
}

#[test]
fn white_space_may_split_a_digest() {
    let chain = Chain::new();
    for text in [
        "DIGEST",
        "HEAD TAIL",
        "HEAD    TAIL",
        "HEAD\tTAIL",
        "HEAD\nTAIL",
        "HEAD\r\nTAIL",
        "HEAD\n\t\t  TAIL",
        " DIGEST",
        "DIGEST ",
        "DIGEST\n",
        "\r\n\tDIGEST\r\n",
    ] {
        let (res, _) = validate_with_digests(&chain, &[text]);
        assert_eq!(res.verdict, Verdict::Secure, "{text:?}");
    }
}

#[test]
fn a_digest_that_is_not_read_is_named() {
    let chain = Chain::new();
    for text in [
        "DIGEST0",
        "DIGEST 0",
        "DIGESTzz",
        "HEAD zz TAIL",
        "0xDIGEST",
        "HEAD:TAIL",
        "HEAD\u{b}TAIL",
        "HEAD\u{a0}TAIL",
        "( DIGEST )",
    ] {
        let (res, key_tag) = validate_with_digests(&chain, &[text]);
        assert_eq!(res.verdict, Verdict::Bogus, "{text:?}");
        assert_eq!(res.reason_code, Some(ReasonCode::TrustAnchorMismatch));
        let want = format!(
            "{MISMATCH}; the digest of the anchor with key tag {key_tag} is not hexadecimal: \""
        );
        assert!(res.bogus_reason.starts_with(&want), "{}", res.bogus_reason);
        // Another anchor still counts.
        for both in [[text, "DIGEST"], ["DIGEST", text]] {
            let (res, _) = validate_with_digests(&chain, &both);
            assert_eq!(res.verdict, Verdict::Secure, "{both:?}");
        }
    }
}

#[test]
fn an_empty_digest_is_named() {
    let chain = Chain::new();
    for text in ["", " ", "\r\n\t"] {
        let (res, key_tag) = validate_with_digests(&chain, &[text]);
        assert_eq!(res.verdict, Verdict::Bogus, "{text:?}");
        assert_eq!(res.reason_code, Some(ReasonCode::TrustAnchorMismatch));
        let want = format!("{MISMATCH}; the digest of the anchor with key tag {key_tag} is empty");
        assert_eq!(res.bogus_reason, want, "{text:?}");
        for both in [[text, "DIGEST"], ["DIGEST", text]] {
            let (res, _) = validate_with_digests(&chain, &both);
            assert_eq!(res.verdict, Verdict::Secure, "{both:?}");
        }
    }
}

#[test]
fn a_digest_that_is_read_but_does_not_match_is_not_named() {
    let chain = Chain::new();
    for text in ["HEAD0", "00", "HEAD\n0"] {
        let (res, _) = validate_with_digests(&chain, &[text]);
        assert_eq!(res.verdict, Verdict::Bogus, "{text:?}");
        assert_eq!(res.bogus_reason, MISMATCH, "{text:?}");
    }
}
