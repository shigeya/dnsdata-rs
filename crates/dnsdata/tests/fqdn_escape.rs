//! UF-014: a name whose last label ends in an escaped dot (`a\.`) is
//! relative; only a final dot that is not escaped makes a name absolute.
//! The cases of dnsdata-go's `fqdn_test.go` files (`wire`, `dnssec`,
//! `dnssec/signer`, `zone`, `resolver/memory`).

mod common;

use common::signed::base64;
use dnsdata::dnssec::equal_canonical_names;
use dnsdata::dnssec::signer::{self, FLAGS_KSK, FLAGS_ZSK, Options};
use dnsdata::resolver::memory::Authority;
use dnsdata::types::TYPE_A;
use dnsdata::wire::{build_query_with_id, trim_final_dot};
use dnsdata::zone::{Registry, Zone};
use sha2::{Digest, Sha256};

/// 2026-01-01 and 2027-01-01 (UTC), Unix seconds.
const INCEPTION: i64 = 1_767_225_600;
const EXPIRATION: i64 = 1_798_761_600;

fn bind_private_ecdsa(seed: &str) -> String {
    format!(
        "Private-key-format: v1.3\nAlgorithm: 13 (ECDSAP256SHA256)\nPrivateKey: {}\nCreated: 20260101000000\n",
        base64(&Sha256::digest(seed.as_bytes()))
    )
}

#[test]
fn query_name_ending_in_an_escaped_dot_is_relative() {
    // Compare whole messages: a name without its root label would still
    // parse, ended by the 0x00 high octet of QTYPE.
    for (qname, want) in [
        (r"a\.", r"a\.."),
        (r"a\\.", r"a\\."),
        (r"a\\\.", r"a\\\.."),
        ("a", "a."),
    ] {
        assert_eq!(
            build_query_with_id(1, qname, TYPE_A).unwrap(),
            build_query_with_id(1, want, TYPE_A).unwrap(),
            "{qname}"
        );
    }
}

#[test]
fn trim_final_dot_keeps_an_escaped_dot() {
    for (name, want) in [
        ("a.", "a"),
        (r"a\.", r"a\."),
        (r"a\\.", r"a\\"),
        (r"a\..", r"a\."),
        (".", ""),
        ("", ""),
        ("a.b", "a.b"),
        ("a.b.", "a.b"),
        (r"\\\..", r"\\\."),
    ] {
        assert_eq!(trim_final_dot(name), want, "{name}");
    }
}

#[test]
fn equal_canonical_names_with_an_escaped_final_dot() {
    for (a, b, want) in [
        (r"x\.", r"x\..", true),
        (r"X\.", r"x\..", true),
        (r"x\\.", r"x\\", true),
        (r"x\.", r"x\", false),
        (r"x\..", "x.", false),
    ] {
        assert_eq!(equal_canonical_names(a, b), want, "{a} {b}");
    }
}

#[test]
fn key_owner_ending_in_an_escaped_dot_is_relative() {
    let text = bind_private_ecdsa("owner");
    let err = signer::parse_bind_private(r"example\.", FLAGS_ZSK, text.as_bytes())
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
    assert!(err.contains("not fully qualified"), "{err}");
    assert!(signer::parse_bind_private(r"example\\.", FLAGS_ZSK, text.as_bytes()).is_ok());
}

#[test]
fn apex_ending_in_an_escaped_dot_is_relative() {
    let text = bind_private_ecdsa("child");
    let ksk = signer::parse_bind_private("example.test.", FLAGS_KSK, text.as_bytes()).unwrap();
    let opts = Options::new(INCEPTION, EXPIRATION);
    let err = signer::sign_zone(&Zone::new(), r"example.test\.", &[ksk], &opts)
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
    assert!(err.contains("not fully qualified"), "{err}");
}

#[test]
fn strict_origin_ending_in_an_escaped_dot_is_not_absolute() {
    let reg = Registry::with_zone_handlers();
    let mut z = Zone::new();
    assert!(
        z.read_string_strict("$ORIGIN example\\.\n$TTL 60\nx A 192.0.2.1\n", &reg)
            .is_err()
    );
    let mut ok = Zone::new();
    ok.read_string_strict("$ORIGIN example\\\\.\n$TTL 60\nx A 192.0.2.1\n", &reg)
        .unwrap();
    assert!(ok.find_rr(r"x.example\\.", TYPE_A).is_some());
}

#[test]
fn legacy_owner_ending_in_an_escaped_dot_is_qualified() {
    let mut z = Zone::new();
    z.read_string("$ORIGIN example.com.\nwww.a\\. 3600 IN A 192.0.2.1\n");
    assert!(z.find_rr(r"www.a\..example.com.", TYPE_A).is_some());
}

#[test]
fn memory_apex_ending_in_an_escaped_dot_is_rejected() {
    assert!(
        Authority::builder()
            .zone(r"test\.", &Zone::new())
            .build()
            .is_err()
    );
}
