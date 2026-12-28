//! `dnssec::Zone`: digest targets, signature checks, key modes and the
//! parent DS (dnsdata-go `chain_test.go`, `keyauth_test.go`,
//! `sigstatus_test.go`, `canonical_digest_test.go`).
//!
//! The crate only verifies, so the fixtures are signed here with Ed25519
//! keys from fixed seeds (Ed25519 signing needs no random source). The Go
//! tests sign with ECDSA P-256; the key-mode logic under test is the
//! same.

use std::collections::HashMap;
use std::sync::Arc;

use dnsdata::dnssec::{
    Clock, Dnskey, KeyVerifyMode, Rrsig, SigStatus, Zone, label_count, rrset_verified,
};
use dnsdata::types::{ALGO_ED25519, TYPE_A, TYPE_DNSKEY, TYPE_RRSIG};
use dnsdata::wire::rdata_to_string;
use dnsdata::zone::ResourceRecord;
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

const CLASS_IN: u16 = 1;
const NOW: i64 = 1_800_000_000;
const HOUR: i64 = 3600;
const DAY: i64 = 86_400;
const FLAGS_KSK: u16 = 257;
const FLAGS_ZSK: u16 = 256;
/// Ed448: named, not implemented.
const ALGO_ED448: u8 = 16;
const TEST_TYPE: u16 = 65400;

/// A signing key and the DNSKEY it publishes.
struct Key {
    signing: SigningKey,
    dnskey: Dnskey,
}

fn key(owner: &str, flags: u16, seed: u8) -> Key {
    let signing = SigningKey::from_bytes(&[seed; 32]);
    let public = signing.verifying_key().to_bytes().to_vec();
    Key {
        signing,
        dnskey: Dnskey::new(owner, flags, 3, ALGO_ED25519, public),
    }
}

/// Adds `key`'s DNSKEY record to `z` (its value as `rdata_to_string`
/// writes it).
fn publish(z: &mut Zone, key: &Dnskey) {
    let rdata = key.rdata();
    let value = rdata_to_string(&rdata, TYPE_DNSKEY, &rdata, 0).unwrap();
    z.add_rr(ResourceRecord::new(
        key.label(),
        3600,
        CLASS_IN,
        TYPE_DNSKEY,
        value,
    ));
}

/// Signs (`name`, `rr_type`) in `z` with `key` over `(inception,
/// expire)` and adds the RRSIG; `tamper` flips a bit of the signature.
fn sign_window(
    z: &mut Zone,
    name: &str,
    rr_type: u16,
    key: &Key,
    window: (i64, i64),
    tamper: bool,
) {
    let mut rrsig = Rrsig {
        type_covered: rr_type,
        algorithm: key.dnskey.algorithm,
        labels: label_count(name) as u8,
        original_ttl: 300,
        inception: window.0,
        expire: window.1,
        key_tag: key.dnskey.key_tag,
        signer: key.dnskey.label().to_owned(),
        signature: Vec::new(),
    };
    let target = z
        .create_digest_target(&rrsig, name, rr_type)
        .unwrap()
        .expect("an RRset to sign");
    rrsig.signature = key.signing.sign(&target).to_bytes().to_vec();
    if tamper {
        rrsig.signature[0] ^= 0x01;
    }
    z.add_rr(ResourceRecord::new(
        name,
        300,
        CLASS_IN,
        TYPE_RRSIG,
        rrsig.value_string(),
    ));
}

fn sign(z: &mut Zone, name: &str, rr_type: u16, key: &Key) {
    sign_window(z, name, rr_type, key, (NOW - HOUR, NOW + DAY), false);
}

fn add_a(z: &mut Zone, name: &str, ip: &str) {
    z.add_rr_from_mnemonics(name, 300, "IN", "A", ip).unwrap();
}

/// A zone at `apex` whose single key signs its DNSKEY RRset and
/// `www.<apex>` A.
fn signed_zone(apex: &str, seed: u8) -> (Zone, Key) {
    let mut z = Zone::new();
    let k = key(apex, FLAGS_KSK, seed);
    publish(&mut z, &k.dnskey);
    sign(&mut z, apex, TYPE_DNSKEY, &k);
    let www = format!("www.{apex}");
    add_a(&mut z, &www, "192.0.2.10");
    sign(&mut z, &www, TYPE_A, &k);
    (z, k)
}

/// The DS value naming `key` (SHA-256).
fn ds_value(key: &Dnskey) -> String {
    let digest = Sha256::digest(key.ds_digest_data().unwrap());
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    format!("{} {} 2 {hex}", key.key_tag, key.algorithm)
}

fn parent_with_ds(child: &Dnskey) -> Arc<Zone> {
    let mut parent = Zone::new();
    parent
        .add_rr_from_mnemonics(child.label(), 3600, "IN", "DS", &ds_value(child))
        .unwrap();
    Arc::new(parent)
}

fn clock_at(t: i64) -> Option<Clock> {
    Some(Arc::new(move || t))
}

fn verify(z: &Zone, name: &str, rr_type: u16, mode: KeyVerifyMode) -> bool {
    z.verify_rrset(name, rr_type, mode, None).expect("no error")
}

#[test]
fn trusted_key_is_accepted() {
    let (mut z, k) = signed_zone("example.", 1);
    z.add_trusted_key(&k.dnskey);
    assert!(verify(&z, "www.example.", TYPE_A, KeyVerifyMode::None));
    assert!(verify(&z, "example.", TYPE_DNSKEY, KeyVerifyMode::Ksk));
    assert!(verify(&z, "www.example.", TYPE_A, KeyVerifyMode::Ksk));
}

#[test]
fn trusted_key_is_the_key_itself() {
    let (mut z, k) = signed_zone("example.", 1);
    let (_, other) = signed_zone("example.", 2);
    z.add_trusted_key(&other.dnskey);
    assert!(!z.is_trusted_key(&k.dnskey));
    assert!(z.is_trusted_key(&other.dnskey));
    assert!(!verify(&z, "example.", TYPE_DNSKEY, KeyVerifyMode::Ksk));
}

#[test]
fn parent_ds_authenticates_the_ksk() {
    let (mut child, k) = signed_zone("child.example.", 3);
    let ksk_ok = |z: &Zone| verify(z, "child.example.", TYPE_DNSKEY, KeyVerifyMode::Ksk);
    assert!(!ksk_ok(&child));
    let parent = parent_with_ds(&k.dnskey);
    child.set_parent(Some(Arc::clone(&parent)));
    assert!(ksk_ok(&child));
    assert!(std::ptr::eq(child.parent().unwrap(), parent.as_ref()));
    // The parent holds no RRSIG over its DS RRset.
    assert_eq!(child.verify_ds_rrset("child.example."), Ok(false));
    assert_eq!(Zone::new().verify_ds_rrset("child.example."), Ok(false));
}

const APEX: &str = "auth.example.";
const WWW: &str = "www.auth.example.";
const EVIL: &str = "evil.auth.example.";

/// A child zone whose KSK (named by a DS in the parent) signs the DNSKEY
/// RRset and whose ZSK signs `www` A.
struct KskFixture {
    z: Zone,
    ksk: Key,
    zsk: Key,
}

/// `collide` puts a key with the KSK's tag and algorithm but other key
/// data ahead of the KSK; `tamper` spoils the KSK's signature.
fn ksk_fixture(ksk_flags: u16, collide: bool, tamper: bool) -> KskFixture {
    let mut z = Zone::new();
    let ksk = key(APEX, ksk_flags, 10);
    let zsk = key(APEX, FLAGS_ZSK, 11);
    if collide {
        publish(&mut z, &colliding(&ksk.dnskey));
    }
    publish(&mut z, &ksk.dnskey);
    publish(&mut z, &zsk.dnskey);
    if collide {
        let first = z.find_dnskey(APEX, Some(ksk.dnskey.key_tag)).unwrap();
        assert_ne!(first, ksk.dnskey, "the colliding key comes first");
    }
    let window = (NOW - HOUR, NOW + DAY);
    sign_window(&mut z, APEX, TYPE_DNSKEY, &ksk, window, tamper);
    add_a(&mut z, WWW, "192.0.2.50");
    sign(&mut z, WWW, TYPE_A, &zsk);
    z.set_parent(Some(parent_with_ds(&ksk.dnskey)));
    KskFixture { z, ksk, zsk }
}

/// A key with the same flags, algorithm and key tag as `k` but other key
/// data: two distinct 16-bit words swapped leave the checksum alone.
fn colliding(k: &Dnskey) -> Dnskey {
    let mut data = k.key_data.clone();
    let i = (2..data.len() - 1)
        .step_by(2)
        .find(|&i| data[0..2] != data[i..i + 2])
        .expect("two distinct words");
    data.swap(0, i);
    data.swap(1, i + 1);
    let c = Dnskey::new(k.label(), k.flags, k.protocol, k.algorithm, data);
    assert_eq!(c.key_tag, k.key_tag);
    c
}

fn statuses(z: &Zone, name: &str, rr_type: u16, mode: KeyVerifyMode) -> HashMap<u16, SigStatus> {
    z.check_rrset(name, rr_type, mode, None)
        .into_iter()
        .map(|r| (r.rrsig.key_tag, r.status))
        .collect()
}

#[test]
fn ksk_named_by_ds_signs_the_keys() {
    for flags in [FLAGS_KSK, FLAGS_ZSK] {
        let f = ksk_fixture(flags, false, false);
        assert!(verify(&f.z, APEX, TYPE_DNSKEY, KeyVerifyMode::Ksk));
        assert!(verify(&f.z, WWW, TYPE_A, KeyVerifyMode::Zsk));
        assert!(verify(&f.z, WWW, TYPE_A, KeyVerifyMode::Csk));
        let got = statuses(&f.z, WWW, TYPE_A, KeyVerifyMode::Ksk);
        assert_eq!(
            got[&f.zsk.dnskey.key_tag],
            SigStatus::NoMatchingKey,
            "flags {flags}"
        );
    }
}

#[test]
fn tampered_ksk_signature_is_invalid() {
    let f = ksk_fixture(FLAGS_KSK, false, true);
    let got = statuses(&f.z, APEX, TYPE_DNSKEY, KeyVerifyMode::Ksk);
    assert_eq!(got[&f.ksk.dnskey.key_tag], SigStatus::Invalid);
    assert!(!verify(&f.z, APEX, TYPE_DNSKEY, KeyVerifyMode::Ksk));
    assert!(!verify(&f.z, WWW, TYPE_A, KeyVerifyMode::Zsk));
}

#[test]
fn injected_key_is_not_authenticated() {
    for flags in [FLAGS_KSK, FLAGS_ZSK] {
        let mut f = ksk_fixture(FLAGS_KSK, false, false);
        let evil = key(APEX, flags, 66);
        publish(&mut f.z, &evil.dnskey);
        sign(&mut f.z, APEX, TYPE_DNSKEY, &evil);
        add_a(&mut f.z, EVIL, "203.0.113.66");
        sign(&mut f.z, EVIL, TYPE_A, &evil);

        let got = statuses(&f.z, APEX, TYPE_DNSKEY, KeyVerifyMode::Ksk);
        assert_eq!(got[&evil.dnskey.key_tag], SigStatus::NoMatchingKey);
        assert_eq!(got[&f.ksk.dnskey.key_tag], SigStatus::Invalid);
        assert!(!verify(&f.z, APEX, TYPE_DNSKEY, KeyVerifyMode::Ksk));
        for mode in [KeyVerifyMode::Zsk, KeyVerifyMode::Ksk, KeyVerifyMode::Csk] {
            assert!(!verify(&f.z, EVIL, TYPE_A, mode), "{mode:?} flags {flags}");
        }
    }
}

#[test]
fn key_tag_collision_does_not_shadow_the_ksk() {
    let f = ksk_fixture(FLAGS_KSK, true, false);
    assert!(verify(&f.z, APEX, TYPE_DNSKEY, KeyVerifyMode::Ksk));
    assert!(verify(&f.z, WWW, TYPE_A, KeyVerifyMode::Zsk));
}

/// dnsdata-go `dnssec/zonekey_test.go`: a key that is not a zone key
/// verifies nothing in any mode, even when it is trusted.
#[test]
fn key_that_is_not_a_zone_key_verifies_nothing() {
    let (yes, no) = (SigStatus::Verified, SigStatus::NoMatchingKey);
    let cases = [
        ((FLAGS_KSK, 3), yes),
        ((FLAGS_ZSK, 3), yes),
        ((0x7f01, 3), yes),
        ((0, 3), no),
        ((1, 3), no),
        ((FLAGS_KSK, 2), no),
        ((FLAGS_ZSK, 0), no),
        ((0x0181, 3), no), // revoked (RFC 5011 §2.1)
        ((0x0180, 3), no),
    ];
    for ((flags, protocol), want) in cases {
        let mut k = key(APEX, flags, 20);
        k.dnskey = Dnskey::new(APEX, flags, protocol, ALGO_ED25519, k.dnskey.key_data);
        let mut z = Zone::new();
        publish(&mut z, &k.dnskey);
        z.add_trusted_key(&k.dnskey);
        add_a(&mut z, WWW, "192.0.2.60");
        sign(&mut z, APEX, TYPE_DNSKEY, &k);
        sign(&mut z, WWW, TYPE_A, &k);
        for mode in [
            KeyVerifyMode::None,
            KeyVerifyMode::Ksk,
            KeyVerifyMode::Zsk,
            KeyVerifyMode::Csk,
        ] {
            let got = statuses(&z, WWW, TYPE_A, mode)[&k.dnskey.key_tag];
            assert_eq!(got, want, "flags {flags} protocol {protocol} {mode:?}");
        }
    }
}

#[test]
fn sig_status_strings() {
    let want = [
        (SigStatus::Verified, "verified"),
        (SigStatus::Expired, "expired"),
        (SigStatus::NotYetValid, "not-yet-valid"),
        (SigStatus::UnsupportedAlgorithm, "unsupported-algorithm"),
        (SigStatus::NoMatchingKey, "no-matching-key"),
        (SigStatus::Invalid, "invalid"),
    ];
    for (s, w) in want {
        assert_eq!(s.to_string(), w);
    }
}

const CHECK_APEX: &str = "check.example.";
const CHECK_WWW: &str = "www.check.example.";

/// The status of the RRSIG over `www.check.example.` A, prepared by
/// `prepare`, with the clock at `now`; `verify_rrsig` must agree.
fn check(now: i64, prepare: impl Fn(&mut Zone, Rrsig) -> Rrsig) -> SigStatus {
    let (mut z, _) = signed_zone(CHECK_APEX, 20);
    z.set_clock(clock_at(now));
    let sigs = z.find_rrsigs(CHECK_WWW, TYPE_A, Some(CHECK_APEX));
    assert_eq!(sigs.len(), 1);
    let sig = prepare(&mut z, sigs[0].clone());
    let (status, err) = z.check_rrsig(CHECK_WWW, TYPE_A, &sig, KeyVerifyMode::None);
    let verified = z.verify_rrsig(CHECK_WWW, TYPE_A, &sig, KeyVerifyMode::None);
    assert_eq!(verified.is_err(), err.is_some(), "verify_rrsig agrees");
    assert_eq!(verified.unwrap_or(false), status.is_verified());
    if status == SigStatus::UnsupportedAlgorithm {
        assert!(err.unwrap().is_unsupported_algorithm());
    }
    status
}

#[test]
fn check_rrsig_says_why() {
    let keep = |_: &mut Zone, s: Rrsig| s;
    assert_eq!(check(NOW, keep), SigStatus::Verified);
    assert_eq!(check(NOW + 2 * DAY, keep), SigStatus::Expired);
    assert_eq!(check(NOW - 2 * DAY, keep), SigStatus::NotYetValid);
    let other_tag = |_: &mut Zone, mut s: Rrsig| {
        s.key_tag = s.key_tag.wrapping_add(1);
        s
    };
    assert_eq!(check(NOW, other_tag), SigStatus::NoMatchingKey);
    let spoiled = |_: &mut Zone, mut s: Rrsig| {
        s.signature[0] ^= 0x01;
        s
    };
    assert_eq!(check(NOW, spoiled), SigStatus::Invalid);
    let unsupported = |z: &mut Zone, mut s: Rrsig| {
        let k = Dnskey::new(s.signer.clone(), FLAGS_ZSK, 3, ALGO_ED448, vec![7; 57]);
        publish(z, &k);
        s.algorithm = ALGO_ED448;
        s.key_tag = k.key_tag;
        s
    };
    assert_eq!(check(NOW, unsupported), SigStatus::UnsupportedAlgorithm);
}

#[test]
fn check_rrset_lists_every_signature() {
    let (mut z, k) = signed_zone("set.example.", 30);
    z.set_clock(clock_at(NOW));
    let www = "www.set.example.";
    let expired = (NOW - 3 * DAY, NOW - 2 * DAY);
    sign_window(&mut z, www, TYPE_A, &k, expired, false);
    let results = z.check_rrset(www, TYPE_A, KeyVerifyMode::None, None);
    let got: Vec<SigStatus> = results.iter().map(|r| r.status).collect();
    assert_eq!(got, [SigStatus::Verified, SigStatus::Expired]);
    assert_eq!(rrset_verified(&results), Ok(true));
    assert!(verify(&z, www, TYPE_A, KeyVerifyMode::None));
    assert_eq!(rrset_verified(&results[1..]), Ok(false));
    assert!(
        z.check_rrset(www, TYPE_A, KeyVerifyMode::None, Some("other."))
            .is_empty()
    );
}

#[test]
fn validity_window_ends_are_inclusive() {
    let (mut z, k) = signed_zone("window.example.", 40);
    let name = "x.window.example.";
    let (inception, expire) = (NOW, NOW + 31 * DAY);
    add_a(&mut z, name, "192.0.2.1");
    sign_window(&mut z, name, TYPE_A, &k, (inception, expire), false);
    for (now, want) in [
        (inception + DAY, true),
        (inception, true),
        (expire, true),
        (inception - 1, false),
        (expire + 1, false),
    ] {
        z.set_clock(clock_at(now));
        let got = verify(&z, name, TYPE_A, KeyVerifyMode::None);
        assert_eq!(got, want, "at {now}");
    }
    z.set_clock(None);
    assert!(verify(&z, name, TYPE_A, KeyVerifyMode::None), "no clock");
}

fn digest_for(z: &Zone) -> Vec<u8> {
    let sig = Rrsig {
        type_covered: TEST_TYPE,
        algorithm: 13,
        labels: 2,
        original_ttl: 60,
        expire: 0,
        inception: 0,
        key_tag: 0,
        signer: "example.".to_owned(),
        signature: Vec::new(),
    };
    z.create_digest_target(&sig, "x.example.", TEST_TYPE)
        .unwrap()
        .expect("an RRset")
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn add_opaque(z: &mut Zone, value: &str) {
    z.add_rr_from_mnemonics("x.example.", 60, "IN", "TYPE65400", value)
        .unwrap();
}

#[test]
fn digest_target_orders_by_rdata_alone() {
    let mut z = Zone::new();
    add_opaque(&mut z, "\\# 1 62");
    add_opaque(&mut z, "\\# 2 6162");
    let dt = digest_for(&z);
    let ab = find(&dt, &[0x00, 0x02, 0x61, 0x62]).unwrap();
    let b = find(&dt, &[0x00, 0x01, 0x62]).unwrap();
    assert!(ab < b, "\"ab\" sorts before \"b\"");
}

#[test]
fn digest_target_drops_duplicates_and_wants_an_rrset() {
    let (mut single, mut double) = (Zone::new(), Zone::new());
    add_opaque(&mut single, "\\# 1 62");
    add_opaque(&mut double, "\\# 1 62");
    add_opaque(&mut double, "\\# 1 62");
    assert_eq!(digest_for(&single), digest_for(&double));
    let sig = Rrsig::parse("A 15 2 60 0 0 1 example. AA==").unwrap();
    assert_eq!(
        single.create_digest_target(&sig, "y.example.", TYPE_A),
        Ok(None)
    );
}

#[test]
fn digest_target_rebuilds_the_wildcard_owner() {
    let mut z = Zone::new();
    add_a(&mut z, "a.b.example.", "192.0.2.1");
    let sig = Rrsig::parse("A 15 2 60 0 0 1 example. AA==").unwrap();
    let dt = z
        .create_digest_target(&sig, "a.b.example.", TYPE_A)
        .unwrap()
        .unwrap();
    assert!(find(&dt, b"\x01*\x01b\x07example\x00\x00\x01\x00\x01").is_some());
}

#[test]
fn a_record_without_an_encoder_is_an_error() {
    let mut z = Zone::new();
    add_opaque(&mut z, "opaque text");
    let sig = Rrsig::parse("TYPE65400 15 2 60 0 0 1 example. AA==").unwrap();
    let err = z
        .create_digest_target(&sig, "x.example.", TEST_TYPE)
        .unwrap_err();
    let text = err.to_string();
    let want = "no encoder for x.example. TYPE65400";
    assert!(text.contains(want), "{text}");
}
