//! OPKEY RDATA (draft-shigeya-dns-opkey-00) through the TLSA codec
//! (ported from dnsdata-go `zone/opkey_test.go`). The type value is not
//! allocated, so the transitional form (a TLSA RRset) and RFC 3597
//! generic RDATA under a test-local type number are the only ways it
//! appears here. No test uses a private-use type value.

mod common;

use common::{hex, to_hex};
use dnsdata::types::{CLASS_IN, TYPE_TLSA, TYPE_TXT};
use dnsdata::wire::{format_generic_rdata, rdata_to_string};
use dnsdata::zone::{
    Error, OPKEY_MATCHING_SHA256, OPKEY_MATCHING_SHA512, Opkey, ResourceRecord, Zone,
    match_opkey_spki, opkey_from_tlsa,
};
use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256, Sha512};

/// The example of draft §2.3.
const DRAFT_HEX: &str = "c9d1a2f0e3b45c67d8e9f0a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5";
/// A test-local type number for the RFC 3597 case: unassigned, and
/// outside the private-use range.
const TEST_OPKEY_TYPE: u16 = 4242;
/// The DER prefix of an Ed25519 SubjectPublicKeyInfo (RFC 8410 §4).
const ED25519_SPKI_PREFIX: &str = "302a300506032b6570032100";

fn draft_value() -> String {
    format!("3 1 1 {DRAFT_HEX}")
}

/// The generic form of the draft example (draft §4.2).
fn draft_generic() -> String {
    format!("\\# 35 030101{DRAFT_HEX}")
}

/// The DER SubjectPublicKeyInfo of a deterministic Ed25519 key.
fn test_spki(seed: u8) -> Vec<u8> {
    let public = SigningKey::from_bytes(&[seed; 32]).verifying_key();
    let mut der = hex(ED25519_SPKI_PREFIX);
    der.extend_from_slice(public.as_bytes());
    der
}

fn for_spki(matching_type: u8, spki: &[u8]) -> Opkey {
    Opkey::for_spki(matching_type, spki).expect("for_spki")
}

fn parse(value: &str) -> Opkey {
    Opkey::parse(value).unwrap_or_else(|e| panic!("parse({value:?}): {e}"))
}

#[test]
fn draft_example_round_trips() {
    let k = parse(&draft_value());
    assert!(k.usable(), "{:?}", k.check());
    assert_eq!(k.to_string(), draft_value());
    assert_eq!(to_hex(&k.rdata()), format!("030101{DRAFT_HEX}"));
    assert_eq!(Opkey::decode(&k.rdata()).expect("decode"), k);
    assert_eq!(parse(&draft_generic()), k);
    assert_eq!(format_generic_rdata(&k.rdata()), draft_generic());
}

#[test]
fn both_matching_types_round_trip() {
    let spki = test_spki(1);
    for mt in [OPKEY_MATCHING_SHA256, OPKEY_MATCHING_SHA512] {
        let k = for_spki(mt, &spki);
        assert_eq!(parse(&k.to_string()), k, "mt {mt}");
        assert_eq!(Opkey::decode(&k.rdata()).expect("decode"), k, "mt {mt}");
    }
}

#[test]
fn presentation_variants_parse_alike() {
    let want = parse(&draft_value());
    for v in [
        format!("3 1 1 {}", DRAFT_HEX.to_uppercase()),
        "3  1\t1 c9d1a2f0e3b45c67d8e9f0a1b2c3d4e5 F60718293A4B5C6D7E8F90A1B2C3D4E5".to_owned(),
    ] {
        let got = parse(&v);
        assert_eq!(got, want, "{v:?}");
        assert_eq!(got.to_string(), draft_value(), "lower case after {v:?}");
    }
}

#[test]
fn tlsa_rrset_in_parentheses_reads_as_opkey() {
    let mut z = Zone::new();
    z.read_string(
        "
$ORIGIN example.
$TTL 3600
_key IN TLSA 3 1 1 (
    C9D1A2F0E3B45C67D8E9F0A1B2C3D4E5 ; upper case
    f60718293a4b5c6d7e8f90a1b2c3d4e5 )
",
    );
    let rrset = z.find_rr_set("_key.example.", TYPE_TLSA);
    let got = opkey_from_tlsa(rrset).expect("opkey_from_tlsa");
    assert_eq!(got, [parse(&draft_value())]);
}

/// Records listing `spki` with values the draft does not permit.
fn outside_restrictions(spki: &[u8]) -> Vec<(&'static str, String)> {
    let d256 = to_hex(&Sha256::digest(spki));
    let d512 = to_hex(&Sha512::digest(spki));
    vec![
        ("usage 0", format!("0 1 1 {d256}")),
        ("usage 1", format!("1 1 1 {d256}")),
        ("usage 2", format!("2 1 1 {d256}")),
        ("selector 0", format!("3 0 1 {d256}")),
        ("matching type 0", format!("3 1 0 {}", to_hex(spki))),
        ("matching type 3", format!("3 1 3 {d256}")),
        ("SHA-256 with 31 octets", format!("3 1 1 {}", &d256[..62])),
        ("SHA-256 with 64 octets", format!("3 1 1 {d512}")),
        ("SHA-512 with 32 octets", format!("3 1 2 {d256}")),
    ]
}

#[test]
fn values_outside_the_restrictions_parse_but_are_unusable() {
    let spki = test_spki(1);
    let mut all = Vec::new();
    for (name, value) in outside_restrictions(&spki) {
        let k = parse(&value);
        assert!(!k.usable(), "{name}");
        assert!(k.check().unwrap_err().is_rdata_format(), "{name}");
        all.push(k);
    }
    let supported_sets: [&[u8]; 3] = [&[], &[1], &[2]];
    for supported in supported_sets {
        let matched = match_opkey_spki(&spki, &all, supported).expect("match");
        assert!(!matched, "supported {supported:?}");
    }
}

#[test]
fn new_rejects_what_the_draft_forbids() {
    let d = Sha256::digest(b"x");
    let cases: [(&str, u8, &[u8]); 5] = [
        ("matching type 0", 0, &d),
        ("matching type 3", 3, &d),
        ("SHA-256 with 31 octets", 1, &d[..31]),
        ("SHA-512 with 32 octets", 2, &d),
        ("empty digest", 1, &[]),
    ];
    for (name, mt, digest) in cases {
        let err = Opkey::new(mt, digest).unwrap_err();
        assert!(err.is_rdata_format(), "{name}");
    }
    assert!(Opkey::for_spki(0, &[1]).unwrap_err().is_rdata_format());
    assert!(Opkey::for_spki(1, &[]).unwrap_err().is_rdata_format());
}

#[test]
fn new_fixes_usage_and_selector() {
    let digest = Sha256::digest(b"x");
    let k = Opkey::new(OPKEY_MATCHING_SHA256, &digest).expect("new");
    assert_eq!((k.usage, k.selector), (3, 1));
    assert!(k.usable());
    assert_eq!(k.certificate_association_data, digest.as_slice());
}

#[test]
fn decode_needs_three_octets() {
    assert!(Opkey::decode(&[3, 1]).unwrap_err().is_rdata_format());
    let k = Opkey::decode(&[3, 1, 1]).expect("3 octets");
    assert!(!k.usable());
    assert_eq!(k.to_string(), "\\# 3 030101");
}

#[test]
fn match_follows_draft_section_6_2() {
    let (key_a, key_b) = (test_spki(1), test_spki(2));
    let a256 = for_spki(1, &key_a);
    let a512 = for_spki(2, &key_a);
    let b256 = for_spki(1, &key_b);
    let b512 = for_spki(2, &key_b);
    let broken512 = Opkey {
        usage: 3,
        selector: 1,
        matching_type: 2,
        certificate_association_data: vec![1],
    };
    let cases: [(&str, Vec<Opkey>, &[u8], bool); 9] = [
        ("SHA-256 only", vec![a256.clone()], &[], true),
        ("SHA-512 only", vec![a512.clone()], &[], true),
        ("both, listed in both", vec![a256.clone(), a512], &[], true),
        (
            "SHA-512 selected, key listed only by SHA-256",
            vec![a256.clone(), b512.clone()],
            &[],
            false,
        ),
        (
            "caller supports only SHA-256",
            vec![a256.clone(), b512.clone()],
            &[1],
            true,
        ),
        (
            "caller supports only SHA-512, RRset has SHA-256 only",
            vec![a256.clone()],
            &[2],
            false,
        ),
        ("other key only", vec![b256, b512], &[], false),
        (
            "unusable SHA-512 does not take part in selection",
            vec![a256, broken512],
            &[],
            true,
        ),
        ("empty RRset", Vec::new(), &[], false),
    ];
    for (name, keys, supported, want) in cases {
        let got = match_opkey_spki(&key_a, &keys, supported).expect("match");
        assert_eq!(got, want, "{name}");
    }
}

#[test]
fn match_rejects_invalid_arguments() {
    let keys = [for_spki(1, &test_spki(1))];
    assert!(matches!(
        match_opkey_spki(&[], &keys, &[]),
        Err(Error::OpkeyMatch(_))
    ));
    for mt in [0, 3] {
        assert!(matches!(
            match_opkey_spki(&test_spki(1), &keys, &[mt]),
            Err(Error::OpkeyMatch(_))
        ));
    }
}

#[test]
fn opkey_from_tlsa_reads_every_form() {
    let owner = "_key.example.";
    let a256 = for_spki(1, &test_spki(1));
    let b512 = for_spki(2, &test_spki(2));
    let mut rrs = Vec::new();
    for k in [&a256, &b512] {
        let data = k.rdata();
        let pres = rdata_to_string(&data, TYPE_TLSA, &data, 0).expect("presentation");
        let received = ResourceRecord::with_rdata(owner, 3600, CLASS_IN, TYPE_TLSA, pres, &data)
            .expect("received");
        let generic =
            ResourceRecord::from_rdata(owner, 3600, CLASS_IN, TYPE_TLSA, &data).expect("generic");
        rrs.extend([received, generic]);
    }
    let got = opkey_from_tlsa(&rrs).expect("opkey_from_tlsa");
    assert_eq!(got, [a256.clone(), a256, b512.clone(), b512]);
}

#[test]
fn opkey_from_tlsa_does_not_filter() {
    let rrs = [
        ResourceRecord::new("x.example.", 3600, CLASS_IN, TYPE_TLSA, "0 0 0 aabb"),
        ResourceRecord::new("x.example.", 3600, CLASS_IN, TYPE_TLSA, draft_value()),
    ];
    let got = opkey_from_tlsa(&rrs).expect("opkey_from_tlsa");
    assert_eq!(got.len(), 2);
    assert!(!got[0].usable());
    assert!(got[1].usable());
}

#[test]
fn opkey_from_tlsa_errors() {
    let cases = [
        ("not TLSA", TYPE_TXT, "\"3 1 1 aabb\""),
        ("malformed", TYPE_TLSA, "3 1 1 zz"),
        ("short", TYPE_TLSA, "\\# 2 0301"),
    ];
    for (name, rr_type, value) in cases {
        let rr = ResourceRecord::new("x.example.", 3600, CLASS_IN, rr_type, value);
        assert!(opkey_from_tlsa([&rr]).is_err(), "{name}");
    }
}

#[test]
fn generic_rdata_under_a_test_local_type() {
    let mut z = Zone::new();
    z.read_string(&format!(
        "$TTL 3600\nk.example. IN TYPE{TEST_OPKEY_TYPE} {}\n",
        draft_generic()
    ));
    let rr = z
        .find_rr("k.example.", TEST_OPKEY_TYPE)
        .expect("TYPE record");
    let raw = rr.generic_rdata().expect("generic").expect("is generic");
    assert_eq!(Opkey::decode(&raw).expect("decode"), parse(&draft_value()));
}

#[test]
fn the_opkey_mnemonic_is_dropped_by_the_lenient_reader() {
    let mut z = Zone::new();
    z.read_string(&format!(
        "$TTL 3600\nk.example. IN OPKEY {}\n",
        draft_value()
    ));
    assert!(z.is_empty());
}
