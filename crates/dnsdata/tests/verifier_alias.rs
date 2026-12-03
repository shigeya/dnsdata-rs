//! dnsdata-go `verifier/alias_test.go` and `alias_shapes_test.go`:
//! CNAME and DNAME chasing, loops, the hop cap, and the answer shapes of
//! authoritative and recursive servers.

mod common;

use common::signed::{Chain, TwoBranch, block_on, chain_name, tamper_first_rrsig};
use dnsdata::types::{CLASS_IN, TYPE_A, TYPE_CNAME, TYPE_DNAME, TYPE_TXT};
use dnsdata::verifier::{AliasType, ValidationResult, Verdict};
use dnsdata::zone::ResourceRecord;

const WWW: &str = "www.example.com.";

fn validate(c: &Chain, qname: &str) -> ValidationResult {
    block_on(c.verifier().validate(qname, TYPE_A))
        .unwrap_or_else(|e| panic!("validate {qname}: {e}"))
}

/// Adds the signed CNAME `owner` → `target` to the leaf and answers
/// `owner`/A with it.
fn cname(c: &mut Chain, owner: &str, target: &str) {
    c.leaf.add_signed(owner, 300, TYPE_CNAME, target);
    let records = c.leaf.rrset_with_sigs(owner, TYPE_CNAME);
    c.resolver.set(owner, TYPE_A, records);
}

/// Adds a signed A at `owner` to the leaf and serves it.
fn a_record(c: &mut Chain, owner: &str, addr: &str) {
    c.leaf.add_signed(owner, 300, TYPE_A, addr);
    c.serve(&c.leaf, owner, TYPE_A);
}

fn assert_step(res: &ValidationResult, i: usize, kind: AliasType, from: &str, target: &str) {
    let step = &res.aliases[i];
    let got = (step.alias_type, step.from.as_str(), step.target.as_str());
    assert_eq!(got, (kind, from, target), "alias step {i}: {step:?}");
}

fn assert_secure(res: &ValidationResult) {
    let why = format!("bogus at {:?}: {:?}", res.bogus_at, res.bogus_reason);
    assert_eq!(res.verdict, Verdict::Secure, "{why}");
}

#[test]
fn cname_secure() {
    let mut c = Chain::new();
    cname(&mut c, WWW, "host.example.com.");
    a_record(&mut c, "host.example.com.", "192.0.2.10");
    let res = validate(&c, WWW);
    assert_secure(&res);
    assert_eq!(res.aliases.len(), 1, "{:?}", res.aliases);
    assert_step(&res, 0, AliasType::Cname, WWW, "host.example.com.");
}

#[test]
fn cname_chain_two_hops() {
    let mut c = Chain::new();
    cname(&mut c, WWW, "web.example.com.");
    cname(&mut c, "web.example.com.", "host.example.com.");
    a_record(&mut c, "host.example.com.", "192.0.2.20");
    let res = validate(&c, WWW);
    assert_secure(&res);
    assert_eq!(res.aliases.len(), 2, "{:?}", res.aliases);
}

#[test]
fn cname_loop_is_bogus() {
    let mut c = Chain::new();
    cname(&mut c, WWW, "web.example.com.");
    cname(&mut c, "web.example.com.", WWW);
    let res = validate(&c, WWW);
    assert_eq!(res.verdict, Verdict::Bogus);
    assert!(!res.bogus_reason.is_empty());
}

#[test]
fn cname_with_a_tampered_signature_is_bogus() {
    let mut c = Chain::new();
    cname(&mut c, WWW, "host.example.com.");
    a_record(&mut c, "host.example.com.", "192.0.2.30");
    let tampered = tamper_first_rrsig(&c.resolver.get(WWW, TYPE_A));
    c.resolver.set(WWW, TYPE_A, tampered);
    let res = validate(&c, WWW);
    assert_eq!(res.verdict, Verdict::Bogus);
}

/// Twelve CNAMEs with no terminal A: the walk gives up at the hop cap.
#[test]
fn cname_max_hops() {
    let mut c = Chain::new();
    for i in 0..12 {
        cname(&mut c, &chain_name(i), &chain_name(i + 1));
    }
    let res = validate(&c, &chain_name(0));
    assert_eq!(res.verdict, Verdict::Bogus);
    assert!(!res.bogus_reason.is_empty());
}

/// A DNAME at sub.example.com. → also.example.com. rewrites
/// foo.sub.example.com. within the same zone.
#[test]
fn dname_synthesised() {
    let mut c = Chain::new();
    let sub = "sub.example.com.";
    c.leaf.add_signed(sub, 300, TYPE_DNAME, "also.example.com.");
    a_record(&mut c, "foo.also.example.com.", "192.0.2.40");
    let dname = c.leaf.rrset_with_sigs(sub, TYPE_DNAME);
    c.resolver.set("foo.sub.example.com.", TYPE_A, dname);
    let res = validate(&c, "foo.sub.example.com.");
    assert_secure(&res);
    assert_eq!(res.aliases.len(), 1, "{:?}", res.aliases);
    assert_step(&res, 0, AliasType::Dname, sub, "foo.also.example.com.");
}

// --- alias_shapes_test.go ------------------------------------------------

/// A record with no RRSIG, as a server synthesises a CNAME from a DNAME
/// (RFC 6672 §5.3.1).
fn unsigned(owner: &str, rr_type: u16, value: &str) -> ResourceRecord {
    ResourceRecord::new(owner, 300, CLASS_IN, rr_type, value)
}

fn assert_secure_alias(res: &ValidationResult, kind: AliasType, from: &str, target: &str) {
    assert_secure(res);
    assert_eq!(res.aliases.len(), 1, "{:?}", res.aliases);
    assert_step(res, 0, kind, from, target);
    let answer = res.answer.as_ref().expect("answer");
    assert_eq!((answer.name.as_str(), answer.rr_type), (target, TYPE_TXT));
}

/// "example.com. DNAME example.net." and a TXT at www.example.net.;
/// returns the signed DNAME plus the unsigned CNAME synthesised from it.
fn dname_at_apex(c: &mut TwoBranch) -> Vec<ResourceRecord> {
    c.src
        .add_signed("example.com.", 300, TYPE_DNAME, "example.net.");
    c.dst
        .add_signed("www.example.net.", 300, TYPE_TXT, "\"hello\"");
    let mut out = c.src.rrset_with_sigs("example.com.", TYPE_DNAME);
    out.push(unsigned(WWW, TYPE_CNAME, "www.example.net."));
    out
}

/// A recursive answer carries the DNAME, the synthesised CNAME and the
/// target's TXT. `from` is the DNAME owner, not the queried name.
#[test]
fn dname_recursive_response() {
    let mut c = TwoBranch::new();
    let mut answer = dname_at_apex(&mut c);
    let target = c.dst.rrset_with_sigs("www.example.net.", TYPE_TXT);
    answer.extend(target.iter().cloned());
    c.resolver.set(WWW, TYPE_TXT, answer);
    c.resolver.set("www.example.net.", TYPE_TXT, target);
    let res = c.validate(WWW, TYPE_TXT);
    assert_secure_alias(&res, AliasType::Dname, "example.com.", "www.example.net.");
}

/// A recursive answer carries the signed CNAME and the target's RRset;
/// the target's records are not the query name's own RRset.
#[test]
fn cname_recursive_response() {
    let mut c = TwoBranch::new();
    let host = "host.example.net.";
    c.src.add_signed(WWW, 300, TYPE_CNAME, host);
    c.dst.add_signed(host, 300, TYPE_TXT, "\"hello\"");
    let target = c.dst.rrset_with_sigs(host, TYPE_TXT);
    let mut answer = c.src.rrset_with_sigs(WWW, TYPE_CNAME);
    answer.extend(target.iter().cloned());
    c.resolver.set(WWW, TYPE_TXT, answer);
    c.resolver.set(host, TYPE_TXT, target);
    let res = c.validate(WWW, TYPE_TXT);
    assert_secure_alias(&res, AliasType::Cname, WWW, host);
}

/// An unsigned CNAME with no DNAME above it stays Bogus.
#[test]
fn unsigned_cname_without_dname_is_bogus() {
    let mut c = TwoBranch::new();
    let target = "www.example.net.";
    c.dst.add_signed(target, 300, TYPE_TXT, "\"hello\"");
    let cname = unsigned(WWW, TYPE_CNAME, target);
    c.resolver.set(WWW, TYPE_TXT, vec![cname]);
    let txt = c.dst.rrset_with_sigs(target, TYPE_TXT);
    c.resolver.set(target, TYPE_TXT, txt);
    let res = c.validate(WWW, TYPE_TXT);
    assert_eq!(res.verdict, Verdict::Bogus);
}
