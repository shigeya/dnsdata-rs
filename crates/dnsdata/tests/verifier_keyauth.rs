//! dnsdata-go `verifier/keyauth_test.go` and `dnskeyscope_test.go`: a
//! zone's DNSKEY RRset counts only when signed by a key the parent's DS
//! (or the trust anchor) authenticates. Injected keys and tampered KSK
//! signatures make the zone Bogus; the SEP flag does not matter.

mod common;

use common::signed::{Chain, SignedZone, block_on, only_sigs_by, tamper_first_rrsig};
use dnsdata::types::{TYPE_A, TYPE_DNSKEY, TYPE_DS};
use dnsdata::verifier::{ReasonCode, ValidationResult, Verdict};

const WWW: &str = "www.example.com.";
const EVIL: &str = "evil.example.com.";

fn validate(c: &Chain, qname: &str) -> ValidationResult {
    block_on(c.verifier().validate(qname, TYPE_A))
        .unwrap_or_else(|e| panic!("validate {qname}: {e}"))
}

fn assert_bogus_at(res: &ValidationResult, at: &str, case: &str) {
    let why = format!(
        "{case}: bogus at {:?}: {:?}",
        res.bogus_at, res.bogus_reason
    );
    assert_eq!(res.verdict, Verdict::Bogus, "{why}");
    assert_eq!(res.bogus_at, at, "{why}");
}

/// A KSK RRSIG over the DNSKEY RRset with altered octets does not
/// authenticate it, though the KSK matches the DS or the trust anchor.
#[test]
fn tampered_ksk_signature() {
    for at in [".", "example.com."] {
        let c = Chain::new();
        let keys = tamper_first_rrsig(&c.resolver.get(at, TYPE_DNSKEY));
        c.resolver.set(at, TYPE_DNSKEY, keys);
        let res = validate(&c, WWW);
        assert_bogus_at(&res, at, at);
        assert_eq!(res.reason_code, Some(ReasonCode::SigInvalid), "{at}");
    }
}

/// (name, flags of the injected key, whether the real KSK's now stale
/// RRSIG is still served).
const INJECT_CASES: [(&str, u16, bool); 4] = [
    ("sep/legit sig absent", 257, false),
    ("sep/legit sig stale", 257, true),
    ("non-sep/legit sig absent", 256, false),
    ("non-sep/legit sig stale", 256, true),
];

/// A key injected into the zone's DNSKEY RRset; `zone` is `"."` or
/// `"example.com."`.
fn injected(zone: &str, flags: u16, keep_legit: bool) -> Chain {
    let mut c = Chain::new();
    let target = if zone == "." {
        &mut c.root
    } else {
        &mut c.leaf
    };
    let evil_key = target.inject_key(7, flags);
    let target = if zone == "." { &c.root } else { &c.leaf };
    c.serve(target, zone, TYPE_DNSKEY);
    c.serve(&c.leaf, EVIL, TYPE_A);
    if !keep_legit {
        let keys = only_sigs_by(&c.resolver.get(zone, TYPE_DNSKEY), evil_key.key_tag);
        c.resolver.set(zone, TYPE_DNSKEY, keys);
    }
    c
}

#[test]
fn injected_key_in_child_dnskey() {
    for (name, flags, keep_legit) in INJECT_CASES {
        let c = injected("example.com.", flags, keep_legit);
        for qname in [EVIL, WWW] {
            let res = validate(&c, qname);
            assert_bogus_at(&res, "example.com.", &format!("{name} {qname}"));
        }
    }
}

#[test]
fn injected_key_in_root_dnskey() {
    for (name, flags, keep_legit) in INJECT_CASES {
        let c = injected(".", flags, keep_legit);
        let res = validate(&c, WWW);
        assert_bogus_at(&res, ".", name);
    }
}

/// The SEP flag is a hint (RFC 4034 §2.1.1): a key that matches the DS
/// or the trust anchor is the KSK whatever its flags say.
#[test]
fn ksk_without_sep_flag() {
    let cases = [("child", 257, 256), ("root", 256, 257), ("both", 256, 256)];
    for (name, root_flags, leaf_flags) in cases {
        let c = Chain::with_flags(root_flags, leaf_flags);
        let res = validate(&c, WWW);
        let why = format!("{name}: {:?} at {:?}", res.bogus_reason, res.bogus_at);
        assert_eq!(res.verdict, Verdict::Secure, "{why}");
        let last = res.chain.last().expect("a step");
        let signed_by = last.signed_by.expect("signed_by");
        assert_eq!(signed_by.key_tag, c.leaf.key.key_tag, "{name}");
    }
}

// --- zonekey_test.go -----------------------------------------------------

/// The (flags, protocol) of DNSKEYs that must not verify any RRSIG
/// (RFC 4034 §2.1.1, §2.1.2; RFC 4035 §5.3.1; for the last two, which are
/// revoked, RFC 5011 §2.1).
const NOT_ZONE_KEYS: [(u16, u8); 6] = [
    (0, 3),
    (1, 3),
    (257, 2),
    (256, 0),
    (0x0181, 3),
    (0x0180, 3),
];

/// A key that the DS or the trust anchor matches, and whose signature is
/// good, authenticates nothing when it is not a zone key.
#[test]
fn key_is_not_a_zone_key() {
    let good = (257, 3);
    for form in NOT_ZONE_KEYS {
        for (at, root, leaf) in [(".", form, good), ("example.com.", good, form)] {
            let c = Chain::with_key_forms(root, leaf);
            let res = validate(&c, WWW);
            assert_bogus_at(&res, at, &format!("{form:?}"));
            assert_eq!(res.reason_code, Some(ReasonCode::NoMatchingKey), "{form:?}");
        }
    }
}

/// [`Chain`] with a second key of `form` in `example.com.`, whose DNSKEY
/// RRset the first key signs; the second alone signs [`EVIL`]'s A.
fn second_key_chain(form: (u16, u8)) -> Chain {
    let mut c = Chain::new();
    let mut second = SignedZone::with_key_form("example.com.", 7, form);
    second.add_signed(EVIL, 300, TYPE_A, "192.0.2.20");
    let value = second.zone.find_rr_set("example.com.", TYPE_DNSKEY)[0]
        .value
        .clone();
    c.leaf.add_signed("example.com.", 3600, TYPE_DNSKEY, &value);
    c.serve(&c.leaf, "example.com.", TYPE_DNSKEY);
    c.serve(&second, EVIL, TYPE_A);
    c
}

#[test]
fn second_key_is_not_a_zone_key() {
    for form in NOT_ZONE_KEYS {
        let c = second_key_chain(form);
        assert_eq!(validate(&c, WWW).verdict, Verdict::Secure, "{form:?}");
        let res = validate(&c, EVIL);
        assert_bogus_at(&res, "example.com.", &format!("{form:?}"));
        assert_eq!(res.reason_code, Some(ReasonCode::NoMatchingKey), "{form:?}");
    }
    let c = second_key_chain((256, 3));
    assert_eq!(validate(&c, EVIL).verdict, Verdict::Secure);
}

// --- dnskeyscope_test.go -------------------------------------------------

/// A DNSKEY for the zone carried in the answer to another query arrives
/// after the zone's DNSKEY RRset was authenticated; it must not become a
/// signing key of the zone.
#[test]
fn dnskey_outside_the_dnskey_answer() {
    for (name, qname, qtype) in [("leaf answer", EVIL, TYPE_A), ("DS answer", EVIL, TYPE_DS)] {
        let c = Chain::new();
        let mut attacker = SignedZone::new("example.com.", 7);
        attacker.add_signed(EVIL, 300, TYPE_A, "203.0.113.66");
        c.resolver
            .set(EVIL, TYPE_A, attacker.rrset_with_sigs(EVIL, TYPE_A));
        let mut records = c.resolver.get(qname, qtype);
        records.extend(
            attacker
                .zone
                .find_rr_set("example.com.", TYPE_DNSKEY)
                .iter()
                .cloned(),
        );
        c.resolver.set(qname, qtype, records);
        let res = validate(&c, EVIL);
        assert_bogus_at(&res, "example.com.", name);
    }
}
