//! dnsdata-go `verifier/negative_soa_test.go` and the TTL checks of
//! `verifier/alias_test.go` (UP-025): `ValidationResult::negative_soa`
//! and `AliasStep::ttl`.

mod common;

use common::signed::{Chain, block_on, builder, tamper_first_rrsig};
use dnsdata::types::{TYPE_A, TYPE_AAAA, TYPE_CNAME, TYPE_DNAME, TYPE_NSEC, TYPE_SOA};
use dnsdata::verifier::{NegativeSoa, ValidationResult, Verdict};

const APEX: &str = "example.com.";
const WWW: &str = "www.example.com.";
const ALIAS: &str = "alias.example.com.";
const SOA_RDATA_PREFIX: &str = "ns1.example.com. hostmaster.example.com. 1 7200 3600 1209600 ";

#[derive(Clone, Copy)]
enum SoaShape {
    Absent,
    Signed,
    Tampered,
}

/// The chain in which www.example.com. owns only an A record (so AAAA
/// is NODATA) and alias.example.com. is a CNAME to it; the NODATA answer
/// carries the SOA as `shape` says.
fn chain(soa_ttl: u32, minimum: &str, shape: SoaShape) -> Chain {
    let mut c = Chain::new();
    c.leaf.add_signed(WWW, 300, TYPE_A, "192.0.2.1");
    c.leaf
        .add_signed(WWW, 300, TYPE_NSEC, "z.example.com. A RRSIG NSEC");
    c.leaf.add_signed(ALIAS, 300, TYPE_CNAME, WWW);

    let mut negative = Vec::new();
    if !matches!(shape, SoaShape::Absent) {
        let value = format!("{SOA_RDATA_PREFIX}{minimum}");
        c.leaf.add_signed(APEX, soa_ttl, TYPE_SOA, &value);
        let soa = c.leaf.rrset_with_sigs(APEX, TYPE_SOA);
        negative = match shape {
            SoaShape::Tampered => tamper_first_rrsig(&soa),
            _ => soa,
        };
    }
    negative.extend(c.leaf.rrset_with_sigs(WWW, TYPE_NSEC));
    c.resolver.set(WWW, TYPE_AAAA, negative);
    c.resolver
        .set(ALIAS, TYPE_AAAA, c.leaf.rrset_with_sigs(ALIAS, TYPE_CNAME));
    c
}

fn validate(c: &Chain, qname: &str, qtype: u16) -> ValidationResult {
    let v = builder(&c.resolver, c.anchors.clone())
        .build()
        .expect("verifier");
    block_on(v.validate(qname, qtype)).unwrap_or_else(|e| panic!("validate {qname}: {e}"))
}

fn soa(ttl: u32, minimum: u32, negative_ttl: u32) -> Option<NegativeSoa> {
    Some(NegativeSoa {
        zone: APEX.to_string(),
        ttl,
        minimum,
        negative_ttl,
    })
}

#[test]
fn negative_soa() {
    let cases = [
        // MINIMUM below the SOA TTL bounds the negative TTL.
        (
            WWW,
            3600,
            "300",
            SoaShape::Signed,
            soa(3600, 300, 300),
            vec![],
        ),
        // The SOA TTL below MINIMUM bounds it.
        (
            WWW,
            60,
            "86400",
            SoaShape::Signed,
            soa(60, 86400, 60),
            vec![],
        ),
        // After a CNAME, the terminal zone's SOA.
        (
            ALIAS,
            3600,
            "300",
            SoaShape::Signed,
            soa(3600, 300, 300),
            vec![300],
        ),
        // No SOA in the answer: none.
        (WWW, 0, "", SoaShape::Absent, None, vec![]),
        // An SOA whose RRSIG does not verify is not reported.
        (WWW, 3600, "300", SoaShape::Tampered, None, vec![]),
    ];
    for (qname, ttl, minimum, shape, want, hop_ttls) in cases {
        let c = chain(ttl, minimum, shape);
        let res = validate(&c, qname, TYPE_AAAA);
        // The SOA never changes the verdict.
        assert_eq!(res.verdict, Verdict::SecureNoData, "{qname} {minimum}");
        assert_eq!(res.negative_soa, want, "{qname} {minimum}");
        let got: Vec<u32> = res.aliases.iter().map(|a| a.ttl).collect();
        assert_eq!(got, hop_ttls, "{qname} alias TTLs");
    }
}

/// A positive answer leaves it `None` even when the response carries a
/// signed SOA.
#[test]
fn negative_soa_none_on_positive_answer() {
    let c = chain(3600, "300", SoaShape::Signed);
    let mut records = c.leaf.rrset_with_sigs(WWW, TYPE_A);
    records.extend(c.leaf.rrset_with_sigs(APEX, TYPE_SOA));
    c.resolver.set(WWW, TYPE_A, records);
    let res = validate(&c, WWW, TYPE_A);
    assert_eq!(res.verdict, Verdict::Secure);
    assert_eq!(res.negative_soa, None);
}

#[test]
fn alias_ttl_per_hop_and_dname() {
    let mut c = Chain::new();
    c.leaf.add_signed(WWW, 300, TYPE_CNAME, "web.example.com.");
    c.leaf
        .add_signed("web.example.com.", 120, TYPE_CNAME, "host.example.com.");
    c.leaf
        .add_signed("host.example.com.", 300, TYPE_A, "192.0.2.20");
    c.leaf
        .add_signed("sub.example.com.", 900, TYPE_DNAME, "also.example.com.");
    c.leaf
        .add_signed("foo.also.example.com.", 300, TYPE_A, "192.0.2.40");
    let serve = |qname: &str, owner: &str, t: u16| {
        c.resolver
            .set(qname, TYPE_A, c.leaf.rrset_with_sigs(owner, t));
    };
    serve(WWW, WWW, TYPE_CNAME);
    serve("web.example.com.", "web.example.com.", TYPE_CNAME);
    serve("host.example.com.", "host.example.com.", TYPE_A);
    serve("foo.sub.example.com.", "sub.example.com.", TYPE_DNAME);
    serve("foo.also.example.com.", "foo.also.example.com.", TYPE_A);

    let res = validate(&c, WWW, TYPE_A);
    assert_eq!(res.verdict, Verdict::Secure, "{:?}", res.bogus_reason);
    let got: Vec<u32> = res.aliases.iter().map(|a| a.ttl).collect();
    assert_eq!(got, vec![300, 120]);

    let res = validate(&c, "foo.sub.example.com.", TYPE_A);
    assert_eq!(res.verdict, Verdict::Secure, "{:?}", res.bogus_reason);
    let got: Vec<u32> = res.aliases.iter().map(|a| a.ttl).collect();
    assert_eq!(got, vec![900], "the DNAME's TTL");
}
