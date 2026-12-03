//! dnsdata-go `verifier/reason_test.go`: the reason code, failure point
//! and `err()` of each failing verdict.

mod common;

use common::signed::{
    Chain, EXPIRE, INCEPTION, NOW, SignedZone, base64, block_on, builder, chain_name, rrsigs_only,
    tamper_first_rrsig, trust_anchor, without_rrsigs,
};
use dnsdata::dnssec::{Dnskey, RootAnchors, Rrsig};
use dnsdata::types::{
    CLASS_IN, TYPE_A, TYPE_CNAME, TYPE_DNAME, TYPE_DNSKEY, TYPE_DS, TYPE_NSEC, TYPE_RRSIG,
};
use dnsdata::verifier::{
    Error, MAX_ALIAS_HOPS, ReasonCode, ValidateError, ValidationResult, Verdict,
};
use dnsdata::zone::ResourceRecord;

const HOUR: i64 = 3600;
const WWW: &str = "www.example.com.";

/// What a case changes in the verifier besides the chain.
enum Opt {
    None,
    Clock(i64),
    Anchors(RootAnchors),
}

fn validate(chain: &Chain, qname: &str, opt: Opt) -> Result<ValidationResult, ValidateError> {
    let b = builder(&chain.resolver, chain.anchors.clone());
    let b = match opt {
        Opt::None => b,
        Opt::Clock(t) => b.clock(move || t),
        Opt::Anchors(a) => b.trust_anchors(a),
    };
    block_on(b.build().expect("verifier").validate(qname, TYPE_A))
}

struct Case {
    name: &'static str,
    setup: fn(&mut Chain) -> (String, Opt),
    verdict: Verdict,
    code: ReasonCode,
    sentinel: fn(&Error) -> bool,
    at: String,
}

fn expired(_: &mut Chain) -> (String, Opt) {
    (WWW.to_string(), Opt::Clock(NOW + 48 * HOUR))
}

fn not_yet_valid(_: &mut Chain) -> (String, Opt) {
    (WWW.to_string(), Opt::Clock(NOW - 48 * HOUR))
}

fn anchor_mismatch(_: &mut Chain) -> (String, Opt) {
    let other = SignedZone::new(".", 9);
    (WWW.to_string(), Opt::Anchors(trust_anchor(&other.key)))
}

fn ds_mismatch(c: &mut Chain) -> (String, Opt) {
    let other = SignedZone::new("example.com.", 9);
    let keys = other.rrset_with_sigs("example.com.", TYPE_DNSKEY);
    c.resolver.set("example.com.", TYPE_DNSKEY, keys);
    (WWW.to_string(), Opt::None)
}

fn no_dnskey(c: &mut Chain) -> (String, Opt) {
    c.resolver.set("example.com.", TYPE_DNSKEY, Vec::new());
    (WWW.to_string(), Opt::None)
}

fn invalid_ds_signature(c: &mut Chain) -> (String, Opt) {
    let ds = tamper_first_rrsig(&c.resolver.get("com.", TYPE_DS));
    c.resolver.set("com.", TYPE_DS, ds);
    (WWW.to_string(), Opt::None)
}

fn invalid_answer_signature(c: &mut Chain) -> (String, Opt) {
    let a = tamper_first_rrsig(&c.resolver.get(WWW, TYPE_A));
    c.resolver.set(WWW, TYPE_A, a);
    (WWW.to_string(), Opt::None)
}

fn no_rrsig(c: &mut Chain) -> (String, Opt) {
    let a = without_rrsigs(&c.resolver.get(WWW, TYPE_A));
    c.resolver.set(WWW, TYPE_A, a);
    (WWW.to_string(), Opt::None)
}

fn no_matching_key(c: &mut Chain) -> (String, Opt) {
    let mut other = SignedZone::new("example.com.", 9);
    other.add_signed(WWW, 300, TYPE_A, "192.0.2.10");
    let mut a = without_rrsigs(&c.resolver.get(WWW, TYPE_A));
    a.extend(rrsigs_only(&other.rrset_with_sigs(WWW, TYPE_A)));
    c.resolver.set(WWW, TYPE_A, a);
    (WWW.to_string(), Opt::None)
}

fn no_ds_insecure(c: &mut Chain) -> (String, Opt) {
    let nsec = "j.com. NS RRSIG NSEC";
    c.com.add_signed("insecure.com.", 3600, TYPE_NSEC, nsec);
    let proof = c.com.rrset_with_sigs("insecure.com.", TYPE_NSEC);
    c.resolver.set("insecure.com.", TYPE_DS, proof);
    ("www.insecure.com.".to_string(), Opt::None)
}

fn alias_loop(c: &mut Chain) -> (String, Opt) {
    c.leaf
        .add_signed("a.example.com.", 300, TYPE_CNAME, "b.example.com.");
    c.leaf
        .add_signed("b.example.com.", 300, TYPE_CNAME, "a.example.com.");
    for n in ["a.example.com.", "b.example.com."] {
        c.resolver
            .set(n, TYPE_A, c.leaf.rrset_with_sigs(n, TYPE_CNAME));
    }
    ("a.example.com.".to_string(), Opt::None)
}

fn alias_limit(c: &mut Chain) -> (String, Opt) {
    for i in 0..=MAX_ALIAS_HOPS + 1 {
        let owner = chain_name(i);
        c.leaf
            .add_signed(&owner, 300, TYPE_CNAME, &chain_name(i + 1));
        let cname = c.leaf.rrset_with_sigs(&owner, TYPE_CNAME);
        c.resolver.set(&owner, TYPE_A, cname);
    }
    (chain_name(0), Opt::None)
}

/// An alias of `rr_type` at `owner` pointing at `target`, answering
/// `qname`/A (dnsdata-go `aliasTargetSetup`). An empty or blank target
/// cannot be signed, so it is served without an RRSIG; the target check
/// comes before the signature check, so the verdict does not depend on it.
fn alias_target(
    c: &mut Chain,
    qname: &str,
    owner: &str,
    rr_type: u16,
    target: &str,
) -> (String, Opt) {
    let rrset = if target.trim().is_empty() {
        vec![ResourceRecord::new(owner, 300, CLASS_IN, rr_type, target)]
    } else {
        c.leaf.add_signed(owner, 300, rr_type, target);
        c.leaf.rrset_with_sigs(owner, rr_type)
    };
    c.resolver.set(qname, TYPE_A, rrset);
    (qname.to_string(), Opt::None)
}

fn empty_cname(c: &mut Chain) -> (String, Opt) {
    alias_target(c, "e.example.com.", "e.example.com.", TYPE_CNAME, "")
}

fn blank_cname(c: &mut Chain) -> (String, Opt) {
    alias_target(c, "b.example.com.", "b.example.com.", TYPE_CNAME, "  ")
}

fn root_cname(c: &mut Chain) -> (String, Opt) {
    alias_target(c, "r.example.com.", "r.example.com.", TYPE_CNAME, ".")
}

fn empty_dname(c: &mut Chain) -> (String, Opt) {
    alias_target(c, "x.e.example.com.", "e.example.com.", TYPE_DNAME, "")
}

fn root_dname(c: &mut Chain) -> (String, Opt) {
    alias_target(c, "x.d.example.com.", "d.example.com.", TYPE_DNAME, ".")
}

fn wildcard_without_proof(c: &mut Chain) -> (String, Opt) {
    let synth = "foo.example.com.";
    c.leaf
        .add_wildcard_synthesised(synth, 300, TYPE_A, "192.0.2.99", 2);
    c.resolver
        .set(synth, TYPE_A, c.leaf.rrset_with_sigs(synth, TYPE_A));
    (synth.to_string(), Opt::None)
}

fn cases() -> Vec<Case> {
    let bogus = |name, setup, code, sentinel, at: &str| Case {
        name,
        setup,
        verdict: Verdict::Bogus,
        code,
        sentinel,
        at: at.to_string(),
    };
    let alias_invalid = |name, setup, at: &str| {
        bogus(
            name,
            setup,
            ReasonCode::AliasTargetInvalid,
            Error::is_bogus,
            at,
        )
    };
    vec![
        bogus(
            "expired",
            expired,
            ReasonCode::SigExpired,
            Error::is_sig_expired,
            ".",
        ),
        bogus(
            "not yet valid",
            not_yet_valid,
            ReasonCode::SigNotYetValid,
            Error::is_sig_expired,
            ".",
        ),
        bogus(
            "trust anchor mismatch",
            anchor_mismatch,
            ReasonCode::TrustAnchorMismatch,
            Error::is_trust_anchor_mismatch,
            ".",
        ),
        bogus(
            "DS mismatch",
            ds_mismatch,
            ReasonCode::DsMismatch,
            Error::is_ds_mismatch,
            "example.com.",
        ),
        bogus(
            "no DNSKEY",
            no_dnskey,
            ReasonCode::NoDnskey,
            Error::is_no_dnskey,
            "example.com.",
        ),
        bogus(
            "invalid DS signature",
            invalid_ds_signature,
            ReasonCode::SigInvalid,
            Error::is_sig_invalid,
            "com.",
        ),
        bogus(
            "invalid answer signature",
            invalid_answer_signature,
            ReasonCode::SigInvalid,
            Error::is_sig_invalid,
            "example.com.",
        ),
        bogus(
            "no RRSIG",
            no_rrsig,
            ReasonCode::NoRrsig,
            Error::is_sig_invalid,
            "example.com.",
        ),
        bogus(
            "no matching key",
            no_matching_key,
            ReasonCode::NoMatchingKey,
            Error::is_sig_invalid,
            "example.com.",
        ),
        Case {
            name: "no DS (insecure)",
            setup: no_ds_insecure,
            verdict: Verdict::Insecure,
            code: ReasonCode::NoDs,
            sentinel: Error::is_no_ds,
            at: "insecure.com.".to_string(),
        },
        bogus(
            "alias loop",
            alias_loop,
            ReasonCode::AliasLoop,
            Error::is_bogus,
            "a.example.com.",
        ),
        bogus(
            "alias limit",
            alias_limit,
            ReasonCode::AliasLimit,
            Error::is_bogus,
            &chain_name(MAX_ALIAS_HOPS + 1),
        ),
        // UF-010: an empty, blank or root CNAME / DNAME target is
        // invalid, not chased as the root.
        alias_invalid("empty CNAME target", empty_cname, "e.example.com."),
        alias_invalid("blank CNAME target", blank_cname, "b.example.com."),
        alias_invalid("CNAME to the root", root_cname, "r.example.com."),
        alias_invalid("empty DNAME target", empty_dname, "e.example.com."),
        alias_invalid("DNAME to the root", root_dname, "d.example.com."),
        bogus(
            "wildcard without proof",
            wildcard_without_proof,
            ReasonCode::WildcardProofMissing,
            Error::is_bogus,
            "example.com.",
        ),
    ]
}

#[test]
fn reason_codes() {
    for c in cases() {
        let mut chain = Chain::new();
        let (qname, opt) = (c.setup)(&mut chain);
        let res = validate(&chain, &qname, opt).unwrap_or_else(|e| panic!("{}: {e}", c.name));
        assert_eq!(
            (res.verdict, res.reason_code),
            (c.verdict, Some(c.code)),
            "{}: bogus {:?} at {:?}",
            c.name,
            res.bogus_reason,
            res.bogus_at
        );
        let (fail_at, reason) = if c.verdict == Verdict::Insecure {
            (&res.insecure_at, &res.insecure_reason)
        } else {
            (&res.bogus_at, &res.bogus_reason)
        };
        assert_eq!(fail_at, &c.at, "{}: failure point", c.name);
        let err = res
            .err()
            .unwrap_or_else(|| panic!("{}: err() is None", c.name));
        assert!((c.sentinel)(&err), "{}: err() = {err}", c.name);
        if c.verdict == Verdict::Bogus {
            assert!(err.is_bogus(), "{}: err() = {err}", c.name);
        }
        let text = err.to_string();
        assert!(
            text.contains(reason.as_str()),
            "{}: {text:?} lacks {reason:?}",
            c.name
        );
    }
}

/// An answer signed only with Ed448 (algorithm 16, not implemented):
/// `validate` fails with `Error::Verifier` and an Indeterminate result
/// whose reason code and `err()` name the cause.
#[test]
fn unsupported_algorithm() {
    let mut chain = Chain::new();
    let key_data: Vec<u8> = (0..57u8).collect();
    let key_value = format!("256 3 16 {}", base64(&key_data));
    let fake = Dnskey::parse("example.com.", &key_value).expect("DNSKEY");
    chain
        .leaf
        .add_signed("example.com.", 3600, TYPE_DNSKEY, &key_value);
    let keys = chain.leaf.rrset_with_sigs("example.com.", TYPE_DNSKEY);
    chain.resolver.set("example.com.", TYPE_DNSKEY, keys);

    let rrsig = Rrsig {
        type_covered: TYPE_A,
        algorithm: 16,
        labels: 3,
        original_ttl: 300,
        expire: EXPIRE,
        inception: INCEPTION,
        key_tag: fake.key_tag,
        signer: "example.com.".to_string(),
        signature: (0..114u8).collect(),
    };
    let rr = ResourceRecord::new(WWW, 300, CLASS_IN, TYPE_RRSIG, rrsig.value_string());
    let mut a = without_rrsigs(&chain.resolver.get(WWW, TYPE_A));
    a.push(rr);
    chain.resolver.set(WWW, TYPE_A, a);

    let err = validate(&chain, WWW, Opt::None).expect_err("error");
    assert!(err.error.is_verifier(), "{err}");
    let res = err.result.expect("result");
    assert_eq!(res.verdict, Verdict::Indeterminate);
    assert_eq!(res.reason_code, Some(ReasonCode::UnsupportedAlgorithm));
    let rerr = res.err().expect("err()");
    assert!(rerr.is_unsupported_algorithm(), "{rerr}");
}

#[test]
fn err_is_none_without_failure() {
    let chain = Chain::new();
    let res = validate(&chain, WWW, Opt::None).expect("validate");
    assert_eq!(res.verdict, Verdict::Secure);
    assert_eq!(res.reason_code, None);
    assert!(res.err().is_none());
}
