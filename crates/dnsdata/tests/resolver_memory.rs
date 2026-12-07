//! dnsdata-go `resolver/memory`: `vectors_test.go` and the cases of
//! `memory_test.go` that the shared vectors can serve.
//!
//! dnsdata-go builds its hierarchy with `dnssec/signer` from fixed BIND
//! keys; the shared vectors in `testdata/signed/` are that same hierarchy,
//! signed for 2026-01-01..2036-01-01, so the tests here read those files.
//! The tests that sign zones at run time (the NSEC3 and opt-out
//! hierarchies, `alias_test.go`, the short-lived signature, print and read
//! back) are in `resolver_memory_signed.rs`, which needs the `signer`
//! feature. Rust has no context, so `TestAuthority_CanceledContext` has no
//! counterpart.

mod common;

use std::collections::HashMap;

use common::read_testdata;
use common::signed::block_on;
use dnsdata::dnssec::{RootAnchors, Rrsig, Zone, read_anchors};
use dnsdata::resolver::memory::{Authority, AuthorityBuilder};
use dnsdata::types::{
    TYPE_A, TYPE_DNSKEY, TYPE_DS, TYPE_MX, TYPE_NS, TYPE_NSEC, TYPE_RRSIG, TYPE_SOA, TYPE_TXT,
};
use dnsdata::verifier::{ValidationResult, Verdict, Verifier, WildcardInfo};
use dnsdata::zone::Registry;
use serde::Deserialize;

const ROOT: &str = "signed/root.zone";
const TLD: &str = "signed/test.zone";
const LEAF: &str = "signed/example.test.zone";
/// 2026-06-01T00:00:00Z, inside the vectors' validity window.
const NOW: i64 = 1_780_272_000;
/// The vectors' signature window: 2026-01-01Z to 2036-01-01Z.
const INCEPTION: i64 = 1_767_225_600;
const EXPIRATION: i64 = 2_082_758_400;
const TYPE_PRIVATE: u16 = 65400;
const SERVFAIL: u8 = 2;
const NXDOMAIN: u8 = 3;
const REFUSED: u8 = 5;

fn empty_zone() -> Zone {
    let mut reg = Registry::with_zone_handlers();
    reg.register_dnssec_handlers();
    Zone::with_registry(reg)
}

fn zone_from(file: &str) -> Zone {
    let mut z = empty_zone();
    z.read_string(&read_testdata(file));
    z
}

/// A builder serving the three vector zones, with `leaf` in place of
/// `example.test.`.
fn builder_with_leaf(leaf: &Zone) -> AuthorityBuilder {
    Authority::builder()
        .zone(".", &zone_from(ROOT))
        .zone("test.", &zone_from(TLD))
        .zone("example.test.", leaf)
}

fn authority() -> Authority {
    builder_with_leaf(&zone_from(LEAF))
        .build()
        .expect("authority")
}

fn anchors() -> RootAnchors {
    read_anchors(&read_testdata("signed/root-anchors.json")).expect("anchors")
}

fn verifier(a: Authority, now: i64) -> Verifier {
    Verifier::builder()
        .resolver(a)
        .trust_anchors(anchors())
        .clock(move || now)
        .build()
        .expect("verifier")
}

fn validate(v: &Verifier, qname: &str, qtype: u16) -> ValidationResult {
    block_on(v.validate(qname, qtype)).unwrap_or_else(|e| panic!("validate {qname}: {e}"))
}

/// Unix seconds of `YYYY-MM-DDThh:mm:ssZ` (days from the civil date,
/// H. Hinnant's algorithm).
fn unix_seconds(rfc3339: &str) -> i64 {
    let n = |r: std::ops::Range<usize>| rfc3339[r].parse::<i64>().expect("digits");
    let (y, m, d) = (n(0..4), n(5..7), n(8..10));
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    days * 86_400 + n(11..13) * 3600 + n(14..16) * 60 + n(17..19)
}

#[derive(Deserialize)]
struct VectorCase {
    qname: String,
    qtype: u16,
    clock: String,
    verdict: String,
    /// The Result's reasonCode the case expects, when given.
    #[serde(rename = "reasonCode")]
    reason_code: Option<String>,
    /// The source of the Result's wildcard, when given (`""` for none).
    wildcard: Option<String>,
    /// The source of each alias hop's wildcard in order, when given
    /// (`""` for a hop with none).
    #[serde(rename = "aliasWildcards")]
    alias_wildcards: Option<Vec<String>>,
    /// The TTL of each alias hop in order, when given.
    #[serde(rename = "aliasTtls")]
    alias_ttls: Option<Vec<u32>>,
    /// The Result's negativeSoa, when given.
    #[serde(rename = "negativeSoa")]
    negative_soa: Option<VectorNegativeSoa>,
}

#[derive(Deserialize, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
struct VectorNegativeSoa {
    zone: String,
    ttl: u32,
    minimum: u32,
    negative_ttl: u32,
}

#[derive(Deserialize)]
struct Cases {
    cases: Vec<VectorCase>,
}

fn wildcard_source(w: Option<&WildcardInfo>) -> String {
    w.map(|w| w.source.clone()).unwrap_or_default()
}

/// dnsdata-go `TestSignedVectors`: every case of `cases.json` at its
/// clock, with its reasonCode where the case gives one.
#[test]
fn signed_vectors() {
    let doc: Cases = serde_json::from_str(&read_testdata("signed/cases.json")).expect("cases");
    assert_eq!(doc.cases.len(), 14);
    for c in doc.cases {
        let v = verifier(authority(), unix_seconds(&c.clock));
        let res = validate(&v, &c.qname, c.qtype);
        let (q, why) = ((&c.qname, c.qtype, &c.clock), &res.bogus_reason);
        assert_eq!(res.verdict.as_str(), c.verdict, "{q:?}: {why}");
        if let Some(want) = &c.reason_code {
            let got = res.reason_code.map(|r| r.as_str());
            assert_eq!(got, Some(want.as_str()), "{q:?}: {why}");
        }
        if let Some(want) = &c.wildcard {
            assert_eq!(
                &wildcard_source(res.wildcard.as_ref()),
                want,
                "{q:?} wildcard"
            );
        }
        if let Some(want) = &c.alias_wildcards {
            let got: Vec<String> = res
                .aliases
                .iter()
                .map(|a| wildcard_source(a.wildcard.as_ref()))
                .collect();
            assert_eq!(&got, want, "{q:?} alias wildcards");
        }
        check_vector_ttls(&c, &res);
    }
}

/// The alias TTLs and the negativeSoa a case expects, when it gives
/// them; the SOA rides along only on a secure negative verdict.
fn check_vector_ttls(c: &VectorCase, res: &ValidationResult) {
    let q = (&c.qname, c.qtype, &c.clock);
    if let Some(want) = &c.alias_ttls {
        let got: Vec<u32> = res.aliases.iter().map(|a| a.ttl).collect();
        assert_eq!(&got, want, "{q:?} alias TTLs");
    }
    let got = res.negative_soa.as_ref().map(|s| VectorNegativeSoa {
        zone: s.zone.clone(),
        ttl: s.ttl,
        minimum: s.minimum,
        negative_ttl: s.negative_ttl,
    });
    if c.negative_soa.is_some() {
        assert_eq!(got, c.negative_soa, "{q:?} negativeSoa");
    }
    if !matches!(res.verdict, Verdict::SecureNoData | Verdict::SecureNxDomain) {
        assert_eq!(got, None, "{q:?} negativeSoa on {}", res.verdict.as_str());
    }
}

#[test]
fn clock_parsing() {
    assert_eq!(unix_seconds("2026-06-01T00:00:00Z"), NOW);
    assert_eq!(unix_seconds("2026-01-01T00:00:00Z"), INCEPTION);
    assert_eq!(unix_seconds("2036-01-01T00:00:00Z"), EXPIRATION);
}

/// dnsdata-go `TestHierarchy_Verdicts` over the NSEC hierarchy.
#[test]
fn hierarchy_verdicts() {
    let cases = [
        ("www.example.test.", TYPE_A, Verdict::Secure),
        ("example.test.", TYPE_SOA, Verdict::Secure),
        ("key.example.test.", TYPE_PRIVATE, Verdict::Secure),
        ("nope.example.test.", TYPE_A, Verdict::SecureNxDomain),
        ("nope.test.", TYPE_A, Verdict::SecureNxDomain),
        ("www.example.test.", TYPE_MX, Verdict::SecureNoData),
        ("test.", TYPE_MX, Verdict::SecureNoData),
        ("x.wild.example.test.", TYPE_A, Verdict::Secure),
        ("x.wild.example.test.", TYPE_TXT, Verdict::SecureNoData),
        ("wild.example.test.", TYPE_A, Verdict::SecureNoData),
        ("alias.example.test.", TYPE_A, Verdict::Secure),
        ("x.wc.example.test.", TYPE_A, Verdict::Secure),
        ("x.wcw.example.test.", TYPE_A, Verdict::Secure),
        ("www.insecure.test.", TYPE_A, Verdict::Insecure),
    ];
    let v = verifier(authority(), NOW);
    for (qname, qtype, want) in cases {
        let res = validate(&v, qname, qtype);
        let why = format!("bogus {:?} at {:?}", res.bogus_reason, res.bogus_at);
        assert_eq!(res.verdict, want, "{qname} {qtype}: {why}");
    }
}

/// The validated answer to (`qname`, `qtype`) is one record at `name`
/// with `value`, signed with 3 labels over the vectors' window.
fn check_answer(v: &Verifier, qname: &str, qtype: u16, name: &str, value: &str) {
    let res = validate(v, qname, qtype);
    assert_eq!(res.verdict, Verdict::Secure, "{qname}");
    let a = res.answer.expect("answer");
    assert_eq!(a.records.len(), 1, "{qname}");
    assert_eq!(a.name, name);
    assert_eq!(a.records[0].value, value);
    let sig = a.signatures.first().expect("signature");
    assert_eq!(sig.labels, 3, "{qname}");
    assert_eq!((sig.inception, sig.expiration), (INCEPTION, EXPIRATION));
}

/// dnsdata-go `TestHierarchy_Answer`.
#[test]
fn hierarchy_answer() {
    let key = "\\# 35 030101000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    let (www, wild) = ("www.example.test.", "x.wild.example.test.");
    let v = verifier(authority(), NOW);
    check_answer(&v, "alias.example.test.", TYPE_A, www, "192.0.2.10");
    check_answer(&v, wild, TYPE_A, wild, "192.0.2.20");
    let k = "key.example.test.";
    check_answer(&v, k, TYPE_PRIVATE, k, key);
    let res = validate(&v, "key.example.test.", TYPE_PRIVATE);
    let rdata = &res.answer.expect("answer").records[0].rdata;
    assert_eq!((rdata.len(), rdata[0]), (35, 3));
}

/// dnsdata-go `TestHierarchy_TamperedRRsetIsBogus`: the vector leaf with
/// the value of `www.example.test./A` changed.
#[test]
fn tampered_rrset_is_bogus() {
    let mut leaf = empty_zone();
    for rr in zone_from(LEAF).all_records() {
        let mut rr = rr.clone();
        if rr.label == "www.example.test." && rr.rr_type == TYPE_A {
            rr.value = "192.0.2.99".to_string();
        }
        leaf.add_rr(rr);
    }
    let a = builder_with_leaf(&leaf).build().expect("authority");
    let res = validate(&verifier(a, NOW), "www.example.test.", TYPE_A);
    assert_eq!(res.verdict, Verdict::Bogus);
}

/// dnsdata-go `TestAuthority_FaultInjection`.
#[test]
fn fault_injection() {
    let a = builder_with_leaf(&zone_from(LEAF))
        .fault("www.example.test.", TYPE_A, SERVFAIL)
        .build()
        .expect("authority");
    let resp = a.respond("www.example.test.", TYPE_A);
    assert_eq!((resp.rcode, resp.records.len()), (SERVFAIL, 0));
    let err = block_on(verifier(a, NOW).validate("www.example.test.", TYPE_A)).expect_err("error");
    assert!(err.error.is_resolver(), "{err}");
}

/// The response to (`qname`, `qtype`) has `rcode` and, of each type in
/// `want`, that many records.
fn check_counts(a: &Authority, qname: &str, qtype: u16, rcode: u8, want: &[(u16, usize)]) {
    let resp = a.respond(qname, qtype);
    assert_eq!(resp.rcode, rcode, "{qname} {qtype}");
    let mut got = HashMap::new();
    for rr in &resp.records {
        *got.entry(rr.rr_type).or_insert(0) += 1;
    }
    for &(t, n) in want {
        let count = got.get(&t).copied().unwrap_or(0);
        assert_eq!(count, n, "{qname} {qtype}: type {t} in {got:?}");
    }
}

/// dnsdata-go `TestAuthority_Answers`.
#[test]
fn answers() {
    const SIG: u16 = TYPE_RRSIG;
    let www = "www.example.test.";
    let apex = "example.test.";
    let a = authority();
    let c = |q: &str, t: u16, r: u8, w: &[(u16, usize)]| check_counts(&a, q, t, r, w);
    c(www, TYPE_A, 0, &[(TYPE_A, 1), (SIG, 1)]);
    c("WWW.Example.Test", TYPE_A, 0, &[(TYPE_A, 1), (SIG, 1)]);
    // DS from the parent, DNSKEY from the child.
    c(apex, TYPE_DS, 0, &[(TYPE_DS, 1), (SIG, 1)]);
    c(apex, TYPE_DNSKEY, 0, &[(TYPE_DNSKEY, 2), (SIG, 1)]);
    // No DS at an unsigned delegation; a referral below it. Negative
    // answers carry the apex SOA and its RRSIG (RFC 4035 §3.1.3).
    let nodata = [(TYPE_SOA, 1), (TYPE_NSEC, 1), (SIG, 2)];
    c("insecure.test.", TYPE_DS, 0, &nodata);
    let referral = [(TYPE_NS, 1), (TYPE_NSEC, 1), (SIG, 1)];
    c("www.insecure.test.", TYPE_A, 0, &referral);
    c(www, TYPE_MX, 0, &nodata);
    let nx = [(TYPE_SOA, 1), (TYPE_NSEC, 2), (SIG, 3)];
    c("nope.example.test.", TYPE_A, NXDOMAIN, &nx);
    let wild = [(TYPE_A, 1), (TYPE_NSEC, 1), (SIG, 2)];
    c("x.wild.example.test.", TYPE_A, 0, &wild);
    // A name in no delegated zone, answered by the root: one NSEC covers
    // both example. and *.
    c("example.", TYPE_A, NXDOMAIN, &[(TYPE_NSEC, 1)]);
}

/// dnsdata-go `TestAuthority_RefusesNamesOutsideEveryZone`.
#[test]
fn refuses_names_outside_every_zone() {
    let a = Authority::builder()
        .zone("example.test.", &zone_from(LEAF))
        .build()
        .expect("authority");
    let resp = a.respond("other.test.", TYPE_A);
    assert_eq!((resp.rcode, resp.records.len()), (REFUSED, 0));
}

/// dnsdata-go `TestAuthority_WildcardOwnerIsRewritten`: the synthesised
/// A RRset and its RRSIG take the query name; the NSEC proving the next
/// closer name keeps its own owner.
#[test]
fn wildcard_owner_is_rewritten() {
    let resp = authority().respond("x.wild.example.test.", TYPE_A);
    for rr in &resp.records {
        let covered = if rr.rr_type == TYPE_RRSIG {
            Rrsig::parse(&rr.value).expect("RRSIG").type_covered
        } else {
            rr.rr_type
        };
        if covered == TYPE_A {
            assert_eq!(rr.label, "x.wild.example.test.", "{rr:?}");
        }
        if covered == TYPE_NSEC {
            assert_eq!(rr.label, "*.wild.example.test.", "{rr:?}");
        }
    }
}

/// dnsdata-go `TestAuthority_ReturnsCopies`.
#[test]
fn returns_copies() {
    let a = authority();
    let mut first = a.respond("www.example.test.", TYPE_A);
    first.records[0].value = "192.0.2.200".to_string();
    let second = a.respond("www.example.test.", TYPE_A);
    let values: Vec<&str> = second
        .records
        .iter()
        .filter(|rr| rr.rr_type == TYPE_A)
        .map(|rr| rr.value.as_str())
        .collect();
    assert_eq!(values, ["192.0.2.10"]);
}

/// dnsdata-go `TestNew_Errors` (a nil zone cannot be given in Rust).
#[test]
fn build_errors() {
    let tld = zone_from(TLD);
    let cases = [
        ("no zones", Authority::builder()),
        ("relative apex", Authority::builder().zone("test", &tld)),
        (
            "duplicate apex",
            Authority::builder().zone("test.", &tld).zone("TEST.", &tld),
        ),
        (
            "record outside",
            Authority::builder().zone("example.test.", &tld),
        ),
        (
            "fault without zone",
            Authority::builder().fault("x.", TYPE_A, SERVFAIL),
        ),
    ];
    for (name, b) in cases {
        let msg = b.build().expect_err(name).to_string();
        let prefix = "memory authority: configuration: ";
        assert!(msg.starts_with(prefix), "{msg}");
    }
}
