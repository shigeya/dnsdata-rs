//! dnsdata-go `verifier/negative_test.go`, `leaf_negative_test.go` and
//! `negative_shapes_test.go`: insecure delegations proven by NSEC /
//! NSEC3, NODATA and NXDOMAIN proofs at the leaf, wildcard NODATA and
//! empty non-terminals.

mod common;

use common::signed::{Chain, MockResolver, TwoBranch, base32hex, block_on, builder, nsec3_hash};
use dnsdata::dnssec::RootAnchors;
use dnsdata::types::{TYPE_A, TYPE_AAAA, TYPE_DNSKEY, TYPE_DS, TYPE_NSEC, TYPE_NSEC3};
use dnsdata::verifier::{ReasonCode, ValidationResult, Verdict};

const WWW: &str = "www.example.com.";
const MISSING: &str = "missing.example.com.";

fn run(r: &MockResolver, anchors: &RootAnchors, qname: &str, qtype: u16) -> ValidationResult {
    let v = builder(r, anchors.clone()).build().expect("verifier");
    block_on(v.validate(qname, qtype)).unwrap_or_else(|e| panic!("validate {qname}: {e}"))
}

/// `b` with its last octet moved by `delta` (wrapping).
fn bump_last(b: &[u8], delta: i8) -> Vec<u8> {
    let mut out = b.to_vec();
    let last = out.len() - 1;
    out[last] = out[last].wrapping_add_signed(delta);
    out
}

/// `b` with its first octet moved by `delta` (wrapping).
fn bump_first(b: &[u8], delta: i8) -> Vec<u8> {
    let mut out = b.to_vec();
    out[0] = out[0].wrapping_add_signed(delta);
    out
}

/// The NSEC3 RDATA (SHA-1, no salt, no iterations) with `flags`.
fn nsec3_rdata(flags: u8, next: &[u8], types: &str) -> String {
    format!("1 {flags} 0 - {} {types}", base32hex(next))
}

/// The chain with `example.com.` cut off from `com.`: its DS query is
/// answered with `com.`'s NSEC / NSEC3 RRset at `proof_owner`, and it
/// has no DNSKEY.
fn no_ds_chain(rr_type: u16, proof_owner: &str, rdata: &str) -> Chain {
    let mut c = Chain::new();
    c.com.add_signed(proof_owner, 3600, rr_type, rdata);
    let proof = c.com.rrset_with_sigs(proof_owner, rr_type);
    c.resolver.set("example.com.", TYPE_DS, proof);
    c.resolver.set("example.com.", TYPE_DNSKEY, Vec::new());
    c
}

fn assert_insecure(res: &ValidationResult, mention: &str) {
    assert_eq!(
        res.verdict,
        Verdict::Insecure,
        "bogus {:?} at {:?}",
        res.bogus_reason,
        res.bogus_at
    );
    assert_eq!(res.insecure_at, "example.com.");
    let why = &res.insecure_reason;
    assert!(
        why.contains(mention),
        "insecure reason {why:?} lacks {mention:?}"
    );
}

#[test]
fn insecure_no_ds_nsec_proof() {
    let c = no_ds_chain(TYPE_NSEC, "example.com.", "f.com. NS RRSIG NSEC");
    let res = run(&c.resolver, &c.anchors, WWW, TYPE_A);
    assert_insecure(&res, "NSEC");
}

#[test]
fn insecure_no_ds_nsec3_proof() {
    let hash = nsec3_hash("example.com.");
    let owner = format!("{}.com.", base32hex(&hash));
    let rdata = nsec3_rdata(0, &bump_last(&hash, 1), "NS RRSIG NSEC3");
    let c = no_ds_chain(TYPE_NSEC3, &owner, &rdata);
    let res = run(&c.resolver, &c.anchors, WWW, TYPE_A);
    assert_insecure(&res, "NSEC3");
    // A matching NSEC3 proves the DS absent: no-ds, not opt-out (UF-019).
    assert_eq!(res.reason_code, Some(ReasonCode::NoDs));
}

/// The result for www.example.com. A, where com. answers the DS query for
/// example.com. with an NSEC3 with `flags` covering it and, with
/// `with_encloser`, the one matching com. (Go `validateOptOutDelegation`).
fn validate_opt_out_delegation(flags: u8, with_encloser: bool) -> ValidationResult {
    let target = nsec3_hash("example.com.");
    let low = if target[0] == 0 { 1 } else { 0 };
    let high = if target[0] == 0xff { -1 } else { 0 };
    let owner_hash = bump_first(&bump_first(&target, low), -1);
    let next = bump_first(&bump_first(&target, high), 1);
    let owner = format!("{}.com.", base32hex(&owner_hash));
    let rdata = nsec3_rdata(flags, &next, "NS RRSIG NSEC3");
    let mut c = no_ds_chain(TYPE_NSEC3, &owner, &rdata);
    if with_encloser {
        let apex_hash = nsec3_hash("com.");
        let apex = format!("{}.com.", base32hex(&apex_hash));
        let types = "NS SOA RRSIG DNSKEY NSEC3PARAM";
        let rdata = nsec3_rdata(flags, &bump_last(&apex_hash, 1), types);
        c.com.add_signed(&apex, 3600, TYPE_NSEC3, &rdata);
        let proof = [&owner, &apex].map(|o| c.com.rrset_with_sigs(o, TYPE_NSEC3));
        c.resolver.set("example.com.", TYPE_DS, proof.concat());
    }
    c.resolver.set(WWW, TYPE_A, Vec::new());
    run(&c.resolver, &c.anchors, WWW, TYPE_A)
}

/// example.com. falls in the range of an opt-out NSEC3. With the NSEC3
/// matching the closest encloser com., RFC 5155 §8.9 considers this a
/// valid no-DS proof; without it, or with an unknown flag (§8.2), it is
/// none.
#[test]
fn insecure_no_ds_nsec3_opt_out() {
    for (what, flags, with_encloser) in [
        ("covering record alone", 1, false),
        ("unknown flag", 3, true),
    ] {
        let res = validate_opt_out_delegation(flags, with_encloser);
        assert_eq!(res.verdict, Verdict::Indeterminate, "{what}: {res:?}");
    }
    let res = validate_opt_out_delegation(1, true);
    assert_eq!(
        res.verdict,
        Verdict::Insecure,
        "bogus {:?} at {:?}",
        res.bogus_reason,
        res.bogus_at
    );
    assert!(res.insecure_reason.contains("opt-out"), "{res:?}");
    // UF-019: an Opt-Out span has its own code, under the same sentinel.
    assert_eq!(res.reason_code, Some(ReasonCode::OptOut));
    assert!(res.err().is_some_and(|e| e.is_no_ds()), "{:?}", res.err());
}

/// An NSEC at the child whose bitmap claims DS is not a no-DS proof.
#[test]
fn no_ds_without_valid_proof_is_not_insecure() {
    let c = no_ds_chain(TYPE_NSEC, "example.com.", "f.com. NS DS RRSIG NSEC");
    let res = run(&c.resolver, &c.anchors, WWW, TYPE_A);
    assert_ne!(res.verdict, Verdict::Insecure);
}

/// The leaf zone answers `qname`/`qtype` with the given RRsets of its
/// own (each with its RRSIGs).
fn leaf_answer(c: &Chain, qname: &str, qtype: u16, sets: &[(&str, u16)]) {
    let records = sets
        .iter()
        .flat_map(|(owner, t)| c.leaf.rrset_with_sigs(owner, *t))
        .collect();
    c.resolver.set(qname, qtype, records);
}

fn assert_negative(res: &ValidationResult, want: Verdict, mention: &str) {
    assert_eq!(
        res.verdict, want,
        "negative reason {:?}",
        res.negative_reason
    );
    let why = &res.negative_reason;
    assert!(
        why.contains(mention),
        "negative reason {why:?} lacks {mention:?}"
    );
}

#[test]
fn secure_nodata_nsec() {
    let mut c = Chain::new();
    c.leaf
        .add_signed(WWW, 300, TYPE_NSEC, "z.example.com. A RRSIG NSEC");
    leaf_answer(&c, WWW, TYPE_AAAA, &[(WWW, TYPE_NSEC)]);
    let res = run(&c.resolver, &c.anchors, WWW, TYPE_AAAA);
    assert_negative(&res, Verdict::SecureNoData, "NSEC");
}

/// Two NSECs: the apex one covers `*.example.com.`, the other covers
/// `missing.example.com.`.
#[test]
fn secure_nxdomain_nsec() {
    let mut c = Chain::new();
    let apex = "example.com.";
    let m = "m.example.com.";
    c.leaf
        .add_signed(apex, 300, TYPE_NSEC, "m.example.com. NS SOA RRSIG NSEC");
    c.leaf
        .add_signed(m, 300, TYPE_NSEC, "z.example.com. A RRSIG NSEC");
    leaf_answer(&c, MISSING, TYPE_A, &[(apex, TYPE_NSEC), (m, TYPE_NSEC)]);
    let res = run(&c.resolver, &c.anchors, MISSING, TYPE_A);
    assert_negative(&res, Verdict::SecureNxDomain, "wildcard");
}

#[test]
fn secure_nodata_nsec3() {
    let mut c = Chain::new();
    let target = nsec3_hash(WWW);
    let owner = format!("{}.example.com.", base32hex(&target));
    let rdata = nsec3_rdata(0, &bump_last(&target, 1), "A RRSIG NSEC3");
    c.leaf.add_signed(&owner, 3600, TYPE_NSEC3, &rdata);
    leaf_answer(&c, WWW, TYPE_AAAA, &[(&owner, TYPE_NSEC3)]);
    let res = run(&c.resolver, &c.anchors, WWW, TYPE_AAAA);
    assert_negative(&res, Verdict::SecureNoData, "");
}

/// RFC 5155 §8.4: an NSEC3 matching the closest encloser, one covering
/// the next closer and one covering the wildcard.
#[test]
fn secure_nxdomain_nsec3() {
    let mut c = Chain::new();
    let h_ce = nsec3_hash("example.com.");
    let h_nc = nsec3_hash(MISSING);
    let h_wc = nsec3_hash("*.example.com.");
    let records = [
        (
            h_ce.clone(),
            bump_last(&h_ce, 1),
            "NS SOA RRSIG DNSKEY NSEC3PARAM",
        ),
        (bump_last(&h_nc, -1), bump_last(&h_nc, 1), "RRSIG NSEC3"),
        (bump_last(&h_wc, -1), bump_last(&h_wc, 1), "RRSIG NSEC3"),
    ];
    let mut owners = Vec::new();
    for (owner_hash, next, types) in &records {
        let owner = format!("{}.example.com.", base32hex(owner_hash));
        c.leaf
            .add_signed(&owner, 3600, TYPE_NSEC3, &nsec3_rdata(0, next, types));
        owners.push(owner);
    }
    let sets: Vec<(&str, u16)> = owners.iter().map(|o| (o.as_str(), TYPE_NSEC3)).collect();
    leaf_answer(&c, MISSING, TYPE_A, &sets);
    let res = run(&c.resolver, &c.anchors, MISSING, TYPE_A);
    assert_negative(&res, Verdict::SecureNxDomain, "wildcard");
}

/// No records and no proof: the verdict stays Indeterminate.
#[test]
fn indeterminate_without_proof() {
    let c = Chain::new();
    let res = run(&c.resolver, &c.anchors, WWW, TYPE_AAAA);
    assert_eq!(res.verdict, Verdict::Indeterminate);
}

#[test]
fn negative_verdict_json_round_trip() {
    for v in [Verdict::SecureNoData, Verdict::SecureNxDomain] {
        let json = serde_json::to_string(&v).expect("marshal");
        let back: Verdict = serde_json::from_str(&json).expect("unmarshal");
        assert_eq!(back, v);
    }
}

// --- negative_shapes_test.go ---------------------------------------------

fn is_negative(v: Verdict) -> bool {
    matches!(v, Verdict::SecureNoData | Verdict::SecureNxDomain)
}

/// `src` answers `qname`/A with its NSEC RRset at `owner`.
fn src_nsec_answer(c: &TwoBranch, qname: &str, owner: &str) {
    let records = c.src.rrset_with_sigs(owner, TYPE_NSEC);
    c.resolver.set(qname, TYPE_A, records);
}

/// An NSEC at the wildcard covers the query name and matches the
/// wildcard with a bitmap lacking A.
#[test]
fn wildcard_nodata_nsec() {
    let mut c = TwoBranch::new();
    let wc = "*.example.com.";
    c.src
        .add_signed(wc, 300, TYPE_NSEC, "example.com. TXT RRSIG NSEC");
    src_nsec_answer(&c, "foo.bar.example.com.", wc);
    let res = c.validate("foo.bar.example.com.", TYPE_A);
    assert_negative(&res, Verdict::SecureNoData, "wildcard");
}

/// The wildcard owns the asked type, so neither NODATA nor NXDOMAIN is
/// proven.
#[test]
fn wildcard_with_qtype_nsec_is_not_negative() {
    let mut c = TwoBranch::new();
    let wc = "*.example.com.";
    c.src
        .add_signed(wc, 300, TYPE_NSEC, "example.com. A TXT RRSIG NSEC");
    src_nsec_answer(&c, "foo.example.com.", wc);
    let res = c.validate("foo.example.com.", TYPE_A);
    assert!(
        !is_negative(res.verdict),
        "{:?}: {:?}",
        res.verdict,
        res.negative_reason
    );
}

/// b.example.com. is an empty non-terminal above a.b.example.com.
#[test]
fn empty_non_terminal_nsec() {
    let mut c = TwoBranch::new();
    let apex = "example.com.";
    let next = "a.b.example.com. NS SOA RRSIG NSEC DNSKEY";
    c.src.add_signed(apex, 300, TYPE_NSEC, next);
    src_nsec_answer(&c, "b.example.com.", apex);
    let res = c.validate("b.example.com.", TYPE_A);
    assert_negative(&res, Verdict::SecureNoData, "empty non-terminal");
}

/// RFC 5155 §7.2.5 for foo.bar.example.com.: NSEC3s matching the
/// closest encloser, covering the next closer and matching the wildcard
/// with `wildcard_types`.
fn wildcard_nsec3_answer(c: &mut TwoBranch, wildcard_types: &str) {
    let h_ce = nsec3_hash("example.com.");
    let h_nc = nsec3_hash("bar.example.com.");
    let h_wc = nsec3_hash("*.example.com.");
    let records = [
        (
            h_ce.clone(),
            bump_last(&h_ce, 1),
            "NS SOA RRSIG DNSKEY NSEC3PARAM",
        ),
        (bump_last(&h_nc, -1), bump_last(&h_nc, 1), "TXT RRSIG"),
        (h_wc.clone(), bump_last(&h_wc, 1), wildcard_types),
    ];
    let mut answer = Vec::new();
    for (owner_hash, next, types) in &records {
        let owner = format!("{}.example.com.", base32hex(owner_hash));
        c.src
            .add_signed(&owner, 300, TYPE_NSEC3, &nsec3_rdata(0, next, types));
        answer.extend(c.src.rrset_with_sigs(&owner, TYPE_NSEC3));
    }
    c.resolver.set("foo.bar.example.com.", TYPE_A, answer);
}

#[test]
fn wildcard_nodata_nsec3() {
    let mut c = TwoBranch::new();
    wildcard_nsec3_answer(&mut c, "TXT RRSIG");
    let res = c.validate("foo.bar.example.com.", TYPE_A);
    assert_negative(&res, Verdict::SecureNoData, "wildcard");
}

#[test]
fn wildcard_with_qtype_nsec3_is_not_negative() {
    let mut c = TwoBranch::new();
    wildcard_nsec3_answer(&mut c, "A TXT RRSIG");
    let res = c.validate("foo.bar.example.com.", TYPE_A);
    assert!(
        !is_negative(res.verdict),
        "{:?}: {:?}",
        res.verdict,
        res.negative_reason
    );
}
