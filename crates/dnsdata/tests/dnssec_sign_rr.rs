//! The single-RRset signing helpers: `dnssec::Zone::sign_rr`,
//! `signer::Key::sign`, `signer::parse_pkcs8_der`, `Rrsig::new` and
//! `Ds::new` (dnsdata-go `zone_test.go`'s `signZone` round trips and
//! `ds_test.go`'s `NewDS` case). Go signs with a fresh ECDSA P-256 key; the
//! keys here are fixed.

mod common;

use common::signed::base64;
use dnsdata::dnssec::signer::{self, FLAGS_KSK, FLAGS_ZSK, Key};
use dnsdata::dnssec::{DIGEST_SHA256, Ds, KeyVerifyMode, Rrsig, Zone};
use dnsdata::types::{
    ALGO_ECDSAP256SHA256, ALGO_ED25519, ALGO_RSASHA256, CLASS_IN, TYPE_A, TYPE_DNSKEY, TYPE_RRSIG,
};
use sha2::{Digest, Sha256};

/// 2026-01-01 and 2027-01-01 (UTC), Unix seconds.
const INCEPTION: i64 = 1_767_225_600;
const EXPIRATION: i64 = 1_798_761_600;
/// An unassigned DS digest type.
const DIGEST_UNASSIGNED: u8 = 99;

fn bind_private(algorithm: &str, seed: &str) -> String {
    format!(
        "Private-key-format: v1.3\nAlgorithm: {algorithm}\nPrivateKey: {}\n",
        base64(&Sha256::digest(seed.as_bytes()))
    )
}

fn ecdsa_key(owner: &str, flags: u16) -> Key {
    let text = bind_private("13 (ECDSAP256SHA256)", "sign-rr ecdsa");
    signer::parse_bind_private(owner, flags, text.as_bytes()).expect("ECDSA key")
}

fn ed25519_key(owner: &str, flags: u16) -> Key {
    let text = bind_private("15 (ED25519)", "sign-rr ed25519");
    signer::parse_bind_private(owner, flags, text.as_bytes()).expect("Ed25519 key")
}

/// Go `signZone`: a zone at `apex` with the key's DNSKEY and
/// `www.<apex>` A, the A RRset signed with `sign_rr` and the RRSIG added.
fn sign_zone(apex: &str, key: &Key) -> Zone {
    let mut z = Zone::new();
    z.add_rr(key.dnskey_record(3600));
    let www = format!("www.{apex}");
    z.add_rr_from_mnemonics(&www, 300, "IN", "A", "192.0.2.1")
        .unwrap();
    let sig = z
        .sign_rr(&www, 300, TYPE_A, key, INCEPTION, EXPIRATION)
        .expect("sign_rr")
        .expect("an RRSIG");
    z.add_rr(sig);
    z
}

fn verifies(z: &Zone, name: &str, rr_type: u16) -> bool {
    z.verify_rrset(name, rr_type, KeyVerifyMode::None, None)
        .expect("no error")
}

#[test]
fn sign_rr_round_trips_with_each_algorithm() {
    for key in [
        ecdsa_key("example.com.", FLAGS_KSK),
        ed25519_key("example.com.", FLAGS_KSK),
    ] {
        let z = sign_zone("example.com.", &key);
        assert!(
            verifies(&z, "www.example.com.", TYPE_A),
            "algorithm {}",
            key.algorithm()
        );
    }
}

#[test]
fn sign_rr_writes_the_rrsig_go_writes() {
    let key = ed25519_key("example.com.", FLAGS_KSK);
    let z = sign_zone("example.com.", &key);
    let sigs = z.find_rrsigs("www.example.com.", TYPE_A, None);
    assert_eq!(sigs.len(), 1);
    let sig = &sigs[0];
    assert_eq!(sig.algorithm, ALGO_ED25519);
    assert_eq!(sig.labels, 3);
    assert_eq!(sig.original_ttl, 300);
    assert_eq!((sig.inception, sig.expire), (INCEPTION, EXPIRATION));
    assert_eq!(sig.key_tag, key.key_tag());
    assert_eq!(sig.signer, "example.com.");
    let rr = &z.find_rr_set("www.example.com.", TYPE_RRSIG)[0];
    assert_eq!((rr.ttl, rr.class), (300, CLASS_IN));
    assert!(rr.value.starts_with(&format!(
        "A 15 3 300 {EXPIRATION} {INCEPTION} {} example.com. ",
        key.key_tag()
    )));
}

#[test]
fn sign_rr_without_the_rrset_is_none() {
    let key = ecdsa_key("example.com.", FLAGS_KSK);
    let z = Zone::new();
    let got = z
        .sign_rr("www.example.com.", 300, TYPE_A, &key, INCEPTION, EXPIRATION)
        .expect("no error");
    assert!(got.is_none());
}

#[test]
fn sign_rr_then_tampering_fails() {
    // Go TestZone_VerifyRRSet_TamperedAFails: a record added after
    // signing breaks the signature.
    let key = ecdsa_key("tamper.example.", FLAGS_KSK);
    let mut z = sign_zone("tamper.example.", &key);
    z.add_rr_from_mnemonics("www.tamper.example.", 300, "IN", "A", "203.0.113.99")
        .unwrap();
    assert!(!verifies(&z, "www.tamper.example.", TYPE_A));
}

#[test]
fn sign_rr_signs_the_dnskey_rrset_for_ksk_mode() {
    let ksk = ed25519_key("example.com.", FLAGS_KSK);
    let zsk = ecdsa_key("example.com.", FLAGS_ZSK);
    let mut z = Zone::new();
    z.add_rr(ksk.dnskey_record(3600));
    z.add_rr(zsk.dnskey_record(3600));
    z.add_trusted_key(&ksk.dnskey());
    let sig = z
        .sign_rr(
            "example.com.",
            3600,
            TYPE_DNSKEY,
            &ksk,
            INCEPTION,
            EXPIRATION,
        )
        .unwrap()
        .unwrap();
    z.add_rr(sig);
    assert!(
        z.verify_rrset("example.com.", TYPE_DNSKEY, KeyVerifyMode::Ksk, None)
            .unwrap()
    );
}

#[test]
fn sign_rr_at_a_wildcard_counts_the_labels_without_the_asterisk() {
    let key = ed25519_key("example.com.", FLAGS_KSK);
    let mut z = Zone::new();
    z.add_rr(key.dnskey_record(3600));
    z.add_rr_from_mnemonics("*.example.com.", 300, "IN", "A", "192.0.2.7")
        .unwrap();
    let sig = z
        .sign_rr("*.example.com.", 300, TYPE_A, &key, INCEPTION, EXPIRATION)
        .unwrap()
        .unwrap();
    assert!(sig.value.starts_with("A 15 2 300 "), "{}", sig.value);
    z.add_rr(sig);
    // Verified as an expansion of the wildcard.
    z.add_rr_from_mnemonics("host.example.com.", 300, "IN", "A", "192.0.2.7")
        .unwrap();
    let rrsig = z.find_rrsigs("*.example.com.", TYPE_A, None).remove(0);
    let target = z
        .create_digest_target(&rrsig, "host.example.com.", TYPE_A)
        .unwrap()
        .unwrap();
    assert!(key.dnskey().verify(&target, &rrsig.signature).unwrap());
}

#[test]
fn key_sign_verifies_with_its_dnskey() {
    let data = b"data to sign";
    let from_der = signer::parse_pkcs8_der(
        "example.com.",
        FLAGS_ZSK,
        0,
        &ecdsa_key("example.com.", FLAGS_ZSK).pkcs8_der().unwrap(),
    )
    .unwrap();
    for key in [
        ecdsa_key("example.com.", FLAGS_ZSK),
        ed25519_key("example.com.", FLAGS_ZSK),
        from_der,
    ] {
        let sig = key.sign(data).expect("sign");
        let dnskey = key.dnskey();
        assert!(
            dnskey.verify(data, &sig).unwrap(),
            "algorithm {}",
            key.algorithm()
        );
        assert!(!dnskey.verify(b"other data", &sig).unwrap());
    }
}

#[test]
fn parse_pkcs8_der_reads_what_pkcs8_der_writes() {
    for key in [
        ecdsa_key("example.com.", FLAGS_KSK),
        ed25519_key("example.com.", FLAGS_KSK),
    ] {
        let der = key.pkcs8_der().unwrap();
        let again = signer::parse_pkcs8_der("example.com.", FLAGS_KSK, 0, &der).unwrap();
        assert_eq!(again.dnskey(), key.dnskey());
        assert_eq!(again.algorithm(), key.algorithm());
    }
}

#[test]
fn parse_pkcs8_der_refuses_a_bad_key_or_owner() {
    let der = ecdsa_key("example.com.", FLAGS_KSK).pkcs8_der().unwrap();
    let e = signer::parse_pkcs8_der("example.com.", FLAGS_KSK, ALGO_RSASHA256, &der).unwrap_err();
    assert!(e.is_key_format(), "{e}");
    let e = signer::parse_pkcs8_der("example.com", FLAGS_KSK, 0, &der).unwrap_err();
    assert!(e.is_signer() && !e.is_key_format(), "{e}");
    let e = signer::parse_pkcs8_der("example.com.", FLAGS_KSK, 0, &[0x30, 0x00]).unwrap_err();
    assert!(e.is_key_format(), "{e}");
    let ok = signer::parse_pkcs8_der("example.com.", FLAGS_KSK, ALGO_ECDSAP256SHA256, &der);
    assert!(ok.is_ok());
}

#[test]
fn rrsig_new_takes_the_key_fields() {
    let key = ecdsa_key("example.com.", FLAGS_ZSK).dnskey();
    let sig = Rrsig::new("www.example.com.", 300, TYPE_A, INCEPTION, EXPIRATION, &key);
    assert_eq!(
        sig,
        Rrsig {
            type_covered: TYPE_A,
            algorithm: ALGO_ECDSAP256SHA256,
            labels: 3,
            original_ttl: 300,
            expire: EXPIRATION,
            inception: INCEPTION,
            key_tag: key.key_tag,
            signer: "example.com.".to_owned(),
            signature: Vec::new(),
        }
    );
    assert_eq!(Rrsig::new(".", 0, TYPE_A, 0, 0, &key).labels, 0);
    assert_eq!(Rrsig::new("*.a.example.", 0, TYPE_A, 0, 0, &key).labels, 2);
}

#[test]
fn ds_new_matches_parse_and_refuses_an_unassigned_digest() {
    let key = ed25519_key("example.com.", FLAGS_KSK);
    let parsed = Ds::parse(&key.ds(DIGEST_SHA256).unwrap()).unwrap();
    let built = Ds::new(
        parsed.key_tag,
        parsed.algorithm,
        parsed.digest_type,
        parsed.digest.clone(),
    );
    assert_eq!(built, parsed);
    assert!(
        built
            .verify_digest(&key.dnskey().ds_digest_data().unwrap())
            .unwrap()
    );

    // Go TestDS_VerifyDigest_UnsupportedDigestType.
    let d = Ds::new(12345, 5, DIGEST_UNASSIGNED, vec![0; 16]);
    let e = d.verify_digest(&[1, 2, 3]).unwrap_err();
    assert!(e.is_unsupported_algorithm(), "{e}");
}
