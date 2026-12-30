//! dnsdata-go `verifier/chain_test.go`: the chain walk over a signed
//! three-level hierarchy.

mod common;

use common::signed::{
    Chain, MockResolver, NOW, SignedZone, block_on, builder, tamper_rrsig, trust_anchor,
};
use dnsdata::dnssec::{AnchorDs, RootAnchors};
use dnsdata::resolver;
use dnsdata::types::{TYPE_A, TYPE_DNSKEY, TYPE_DS, TYPE_RRSIG};
use dnsdata::verifier::{Error, ReasonCode, ValidationResult, Verdict, Verifier};

fn anchors_with(ds: Option<Vec<AnchorDs>>) -> RootAnchors {
    RootAnchors {
        last_updated: String::new(),
        source: "wrong".to_string(),
        ds,
        dnskeys: None,
    }
}

fn assert_secure(res: &ValidationResult) {
    let why = format!("bogus at {:?}: {:?}", res.bogus_at, res.bogus_reason);
    assert_eq!(res.verdict, Verdict::Secure, "{why}");
}

fn zones(res: &ValidationResult) -> Vec<&str> {
    res.chain.iter().map(|s| s.zone.as_str()).collect()
}

#[test]
fn secure_leaf_record() {
    let chain = Chain::new();
    let res = block_on(chain.verifier().validate("www.example.com.", TYPE_A)).expect("validate");
    assert_secure(&res);
    assert_eq!(zones(&res), [".", "com.", "example.com."]);
    assert!(!res.evidence.dnskeys.is_empty());
    assert!(!res.evidence.dses.is_empty());
    assert!(!res.evidence.rrsigs.is_empty());
    assert_eq!(res.reason_code, None);
    assert!(res.err().is_none());
}

#[test]
fn secure_apex_record() {
    let chain = Chain::new();
    let res = block_on(chain.verifier().validate("example.com.", TYPE_A)).expect("validate");
    assert_secure(&res);
}

#[test]
fn query_name_is_normalised() {
    let chain = Chain::new();
    let res = block_on(chain.verifier().validate(" WWW.Example.COM ", TYPE_A)).expect("validate");
    assert_secure(&res);
    assert_eq!(res.answer.expect("answer").name, "www.example.com.");
}

#[test]
fn trust_anchor_mismatch() {
    let chain = Chain::new();
    let wrong = anchors_with(Some(vec![AnchorDs {
        key_tag: 1,
        algorithm: 13,
        digest_type: 2,
        digest: "00".repeat(32),
    }]));
    let v = builder(&chain.resolver, wrong).build().expect("verifier");
    let res = block_on(v.validate("www.example.com.", TYPE_A)).expect("validate");
    assert_eq!(res.verdict, Verdict::Bogus);
    assert_eq!(res.bogus_at, ".");
    assert_eq!(res.reason_code, Some(ReasonCode::TrustAnchorMismatch));
    let want = "verifier: root KSK does not match any trust anchor";
    assert_eq!(res.bogus_reason, want);
}

#[test]
fn no_trust_anchors_configured() {
    let chain = Chain::new();
    let anchors = anchors_with(None);
    let v = builder(&chain.resolver, anchors).build().expect("verifier");
    let res = block_on(v.validate("www.example.com.", TYPE_A)).expect("validate");
    assert_eq!(res.verdict, Verdict::Bogus);
    assert_eq!(res.bogus_reason, "no trust anchors configured");
}

#[test]
fn bogus_leaf_signature() {
    let chain = Chain::new();
    let tampered = chain
        .resolver
        .get("www.example.com.", TYPE_A)
        .iter()
        .map(|rr| {
            if rr.rr_type == TYPE_RRSIG {
                tamper_rrsig(rr)
            } else {
                rr.clone()
            }
        })
        .collect();
    chain.resolver.set("www.example.com.", TYPE_A, tampered);
    let res = block_on(chain.verifier().validate("www.example.com.", TYPE_A)).expect("validate");
    assert_eq!(res.verdict, Verdict::Bogus);
    assert_eq!(res.bogus_at, "example.com.");
    assert_eq!(res.reason_code, Some(ReasonCode::SigInvalid));
    let want = "RRSIG over www.example.com./A did not verify";
    assert_eq!(res.bogus_reason, want);
    assert!(res.answer.is_none());
}

#[test]
fn resolver_error_is_an_error_with_an_indeterminate_result() {
    let chain = Chain::new();
    let failure = resolver::Error::Transport("simulated upstream failure".to_string());
    chain.resolver.fail_once(".", failure);
    let err = block_on(chain.verifier().validate("www.example.com.", TYPE_A)).expect_err("error");
    assert!(err.error.is_resolver(), "{err}");
    let partial = err.result.expect("partial result");
    assert_eq!(partial.verdict, Verdict::Indeterminate);
}

#[test]
fn resolver_timeout_is_a_chain_timeout() {
    let chain = Chain::new();
    let failure = resolver::Error::Timeout("deadline".to_string());
    chain.resolver.fail_once(".", failure);
    let err = block_on(chain.verifier().validate("www.example.com.", TYPE_A)).expect_err("error");
    assert!(err.error.is_chain_timeout(), "{err}");
}

#[test]
fn servfail_is_a_resolver_error_and_nxdomain_is_not() {
    let chain = Chain::new();
    chain.resolver.set_rcode("www.example.com.", TYPE_A, 2);
    let err = block_on(chain.verifier().validate("www.example.com.", TYPE_A)).expect_err("error");
    assert_eq!(err.error, Error::Resolver("RCODE=2".to_string()));

    let chain = Chain::new();
    chain.resolver.set_rcode("www.example.com.", TYPE_A, 3);
    let res = block_on(chain.verifier().validate("www.example.com.", TYPE_A)).expect("validate");
    // No records and no proof: nothing to classify.
    assert_eq!(res.verdict, Verdict::Indeterminate);
}

#[test]
fn a_qname_without_a_wire_form_is_invalid() {
    let chain = Chain::new();
    for qname in [
        "",
        "a..example.com.",
        ".example.com.",
        "example.com..",
        "b\u{fc}cher.example.",
        "a\\999.example.",
        &format!("{}.example.", "a".repeat(64)),
        &"a.".repeat(128),
    ] {
        let err = block_on(chain.verifier().validate(qname, TYPE_A)).expect_err(qname);
        assert!(err.error.is_invalid_qname(), "{qname}");
        assert!(err.result.is_none(), "{qname}");
    }
}

/// Signed root → jp. → wide.ad.jp., where ad.jp. is an empty
/// non-terminal with neither a DS nor a no-DS proof in jp.
fn ent_chain(leaf_owner: &str) -> (MockResolver, RootAnchors) {
    let mut root = SignedZone::new(".", 1);
    let mut jp = SignedZone::new("jp.", 2);
    let mut wide = SignedZone::new("wide.ad.jp.", 3);
    root.add_ds("jp.", &jp.key.clone());
    jp.add_ds("wide.ad.jp.", &wide.key.clone());
    wide.add_signed(leaf_owner, 300, TYPE_A, "192.0.2.42");

    let r = MockResolver::default();
    let wide_name = "wide.ad.jp.";
    r.set(".", TYPE_DNSKEY, root.rrset_with_sigs(".", TYPE_DNSKEY));
    r.set("jp.", TYPE_DS, root.rrset_with_sigs("jp.", TYPE_DS));
    r.set("jp.", TYPE_DNSKEY, jp.rrset_with_sigs("jp.", TYPE_DNSKEY));
    r.set(wide_name, TYPE_DS, jp.rrset_with_sigs(wide_name, TYPE_DS));
    let keys = wide.rrset_with_sigs(wide_name, TYPE_DNSKEY);
    r.set(wide_name, TYPE_DNSKEY, keys);
    r.set(leaf_owner, TYPE_A, wide.rrset_with_sigs(leaf_owner, TYPE_A));
    (r, trust_anchor(&root.key))
}

#[test]
fn descends_across_an_empty_non_terminal() {
    let (r, anchors) = ent_chain("wide.ad.jp.");
    let v = builder(&r, anchors).build().expect("verifier");
    let res = block_on(v.validate("wide.ad.jp.", TYPE_A)).expect("validate");
    assert_secure(&res);
    assert_eq!(zones(&res), [".", "jp.", "wide.ad.jp."]);
}

#[test]
fn descends_across_an_empty_non_terminal_to_a_deep_leaf() {
    let (r, anchors) = ent_chain("sfc.wide.ad.jp.");
    let v = builder(&r, anchors).build().expect("verifier");
    let res = block_on(v.validate("sfc.wide.ad.jp.", TYPE_A)).expect("validate");
    assert_secure(&res);
}

#[test]
fn builder_requires_a_resolver_and_a_clock() {
    let no_resolver = Verifier::builder().clock(|| NOW).build();
    assert!(no_resolver.expect_err("no resolver").is_config());
    let no_clock = Verifier::builder()
        .resolver(MockResolver::default())
        .build();
    assert!(no_clock.expect_err("no clock").is_config());
    let both = Verifier::builder()
        .resolver(MockResolver::default())
        .clock(|| NOW)
        .registry(dnsdata::zone::Registry::with_dnssec_handlers())
        .zone_handlers()
        .build();
    assert!(both.expect_err("exclusive options").is_config());
}

#[test]
fn verdict_json_round_trip() {
    for v in [
        Verdict::Secure,
        Verdict::SecureNoData,
        Verdict::SecureNxDomain,
        Verdict::Insecure,
        Verdict::Bogus,
        Verdict::Indeterminate,
    ] {
        let json = serde_json::to_string(&v).expect("marshal");
        assert_eq!(json, format!("\"{}\"", v.as_str()));
        let back: Verdict = serde_json::from_str(&json).expect("unmarshal");
        assert_eq!(back, v);
    }
    let unknown: Verdict = serde_json::from_str("\"maybe\"").expect("unmarshal");
    assert_eq!(unknown, Verdict::Indeterminate);
}
