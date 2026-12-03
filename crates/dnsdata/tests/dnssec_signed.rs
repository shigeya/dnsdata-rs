//! The shared signed vectors: every RRSIG of `testdata/signed/*.zone`
//! and of BIND's mixed-case zone verifies, the chain root → `test.` →
//! `example.test.` authenticates from the trust-anchor document, and
//! that document reads and writes back unchanged (dnsdata-go
//! `bind_case_test.go`, `anchors_test.go`).

mod common;

use std::collections::HashSet;
use std::sync::Arc;

use common::read_testdata;
use dnsdata::dnssec::{
    Dnskey, Ds, KeyVerifyMode, Rrsig, Zone, builtin_root_anchors, read_anchors, write_anchors,
};
use dnsdata::types::{TYPE_CNAME, TYPE_DNSKEY, TYPE_HTTPS, TYPE_NSEC, TYPE_RRSIG, TYPE_SVCB};
use dnsdata::zone::Registry;

/// A zone read from a shared vector, with the zone and DNSSEC handlers.
fn zone_from(file: &str) -> Zone {
    let mut reg = Registry::with_zone_handlers();
    reg.register_dnssec_handlers();
    let mut z = Zone::with_registry(reg);
    z.read_string(&read_testdata(file));
    z
}

/// Checks every RRSIG of `z` with the signature alone; returns the
/// types covered.
fn verify_every_rrsig(z: &Zone, file: &str) -> Vec<u16> {
    let mut covered = Vec::new();
    for rr in z.all_records().filter(|rr| rr.rr_type == TYPE_RRSIG) {
        let h = z.handler(rr).expect("RRSIG handler");
        let sig: &Rrsig = h.as_any().downcast_ref().unwrap();
        let got = z.verify_rrsig(&rr.label, sig.type_covered, sig, KeyVerifyMode::None);
        assert_eq!(got, Ok(true), "{file}: {rr}");
        covered.push(sig.type_covered);
    }
    covered
}

#[test]
fn every_rrsig_of_the_signed_zones_verifies() {
    for (file, want) in [
        ("signed/root.zone", 6),
        ("signed/test.zone", 9),
        ("signed/example.test.zone", 15),
    ] {
        let z = zone_from(file);
        assert_eq!(verify_every_rrsig(&z, file).len(), want, "{file}");
    }
}

/// NSEC next names and SVCB / HTTPS targets are signed in their original
/// case; lower-casing them would break these signatures.
#[test]
fn bind_mixed_case_zone_verifies() {
    let file = "bind/case.example.zone";
    let covered: HashSet<u16> = verify_every_rrsig(&zone_from(file), file)
        .into_iter()
        .collect();
    for t in [TYPE_NSEC, TYPE_SVCB, TYPE_HTTPS, TYPE_CNAME] {
        assert!(covered.contains(&t), "no RRSIG over type {t}");
    }
}

/// Trusts the root DNSKEYs named by the anchors' DS records.
fn trust_root(root: &mut Zone) {
    let anchors = read_anchors(&read_testdata("signed/root-anchors.json")).unwrap();
    let keys: Vec<Dnskey> = root
        .find_rr_set(".", TYPE_DNSKEY)
        .iter()
        .map(|rr| {
            let h = root.handler(rr).unwrap();
            h.as_any().downcast_ref::<Dnskey>().unwrap().clone()
        })
        .collect();
    let mut trusted = 0;
    for a in anchors.ds.unwrap_or_default() {
        let value = format!(
            "{} {} {} {}",
            a.key_tag, a.algorithm, a.digest_type, a.digest
        );
        let ds = Ds::parse(&value).unwrap();
        for key in &keys {
            if ds.verify_digest(&key.ds_digest_data().unwrap()) == Ok(true) {
                root.add_trusted_key(key);
                trusted += 1;
            }
        }
    }
    assert_eq!(trusted, 1, "one root KSK matches the anchors");
}

fn ksk_verified(z: &Zone, apex: &str) -> Result<bool, dnsdata::dnssec::Error> {
    z.verify_rrset(apex, TYPE_DNSKEY, KeyVerifyMode::Ksk, None)
}

#[test]
fn chain_from_the_anchors_down_to_example_test() {
    let mut root = zone_from("signed/root.zone");
    trust_root(&mut root);
    assert_eq!(ksk_verified(&root, "."), Ok(true));
    let root = Arc::new(root);

    let mut test = zone_from("signed/test.zone");
    test.set_parent(Some(Arc::clone(&root)));
    assert_eq!(test.verify_ds_rrset("test."), Ok(true));
    assert_eq!(ksk_verified(&test, "test."), Ok(true));
    let test = Arc::new(test);

    let mut example = zone_from("signed/example.test.zone");
    example.set_parent(Some(Arc::clone(&test)));
    assert_eq!(example.verify_ds_rrset("example.test."), Ok(true));
    assert_eq!(ksk_verified(&example, "example.test."), Ok(true));
    // Every RRSIG by the zone's own keys over its data verifies as a ZSK
    // signature.
    let mut checked = 0;
    for rr in example.all_records().filter(|rr| rr.rr_type == TYPE_RRSIG) {
        let h = example.handler(rr).unwrap();
        let sig: &Rrsig = h.as_any().downcast_ref().unwrap();
        if sig.signer != "example.test." || sig.type_covered == TYPE_DNSKEY {
            continue;
        }
        let got = example.verify_rrsig(&rr.label, sig.type_covered, sig, KeyVerifyMode::Zsk);
        assert_eq!(got, Ok(true), "{rr}");
        checked += 1;
    }
    assert!(checked > 0);
    // Without the parent the KSK is not authenticated.
    example.set_parent(None);
    assert_eq!(ksk_verified(&example, "example.test."), Ok(false));
}

#[test]
fn anchors_document_round_trips() {
    let text = read_testdata("signed/root-anchors.json");
    let anchors = read_anchors(&text).unwrap();
    assert_eq!(anchors.source, "dnsdata-go/dnssec/signer");
    assert_eq!(anchors.dnskeys, None);
    assert_eq!(write_anchors(&anchors).unwrap(), text);
}

#[test]
fn builtin_anchors_and_malformed_documents() {
    let builtin = builtin_root_anchors();
    let tags: Vec<u16> = builtin
        .ds
        .as_ref()
        .unwrap()
        .iter()
        .map(|d| d.key_tag)
        .collect();
    assert_eq!(tags, [20326, 38696]);
    let text = write_anchors(&builtin).unwrap();
    assert!(text.contains("\"dnskeys\": null"), "{text}");
    assert_eq!(read_anchors(&text).unwrap(), builtin);

    for bad in [
        "{\"unknown\": 1}",
        "{\"ds\": [{\"keyTag\": 70000}]}",
        "not json",
    ] {
        assert!(read_anchors(bad).unwrap_err().is_anchors(), "{bad:?}");
    }
    let mut odd = builtin;
    odd.source = "<a&b>".to_owned();
    let escaped = write_anchors(&odd).unwrap();
    // Go's escapes, built from octets: backslash, 'u', four hex digits.
    let esc = |digits: &[u8; 4]| {
        let mut octets = vec![b'\\', b'u'];
        octets.extend_from_slice(digits);
        String::from_utf8(octets).unwrap()
    };
    let want = format!("{}a{}b{}", esc(b"003c"), esc(b"0026"), esc(b"003e"));
    assert!(escaped.contains(&want), "{escaped}");
}
