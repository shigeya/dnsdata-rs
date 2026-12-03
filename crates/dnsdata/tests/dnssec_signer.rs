//! `dnssec::signer`: dnsdata-go's `key_test.go`, `nsec3_test.go` and
//! `sign_test.go` with the same inputs and expectations.
//!
//! Go's tests that make fresh keys use fixed keys here (or run only with
//! the `keygen` feature); the checks against BIND's tools
//! (`dnssec-keygen`, `named-checkzone`, `dnssec-verify`) are not ported.

mod common;

use std::collections::HashMap;
use std::sync::Arc;

use common::signed::{base32hex, base64};
use dnsdata::dnssec::signer::{
    self, DIGEST_SHA256, FLAGS_KSK, FLAGS_ZSK, Key, Nsec3Options, Options,
};
use dnsdata::dnssec::{
    self, Dnskey, Ds, KeyVerifyMode, Nsec, Nsec3, Rrsig, compute_nsec3_hash, owner_hash_from_name,
};
use dnsdata::types::{
    ALGO_ECDSAP256SHA256, ALGO_ED25519, ALGO_RSASHA256, ALGO_RSASHA512, TYPE_A, TYPE_DNSKEY,
    TYPE_DS, TYPE_NS, TYPE_NSEC, TYPE_NSEC3, TYPE_NSEC3PARAM, TYPE_RRSIG, TYPE_SOA, TYPE_TXT,
    rr_type_name,
};
use dnsdata::zone::{Registry, Zone};
use sha2::{Digest, Sha256};

/// 2026-01-01, 2027-01-01 and 2026-06-01 (UTC), Unix seconds.
const INCEPTION: i64 = 1_767_225_600;
const EXPIRATION: i64 = 1_798_761_600;
const NOW: i64 = 1_780_272_000;

/// A fixed 2048-bit RSA key (test only).
const RSA_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDQ3RI/xV86Entr
1q5SW0cuNIp0cRZmrPBQfaykyT3XiiFG5//UJVidJnvsQ0zZs4mAGFvTLz1RmEF6
uCUbD+fiAHemrbKAjBspuFsfWAITKc+KTpBatoNQFq7JpAUiLfckXtgvwkB/6x98
b6mU7O1MqJtZq6NeJYnPnkq/GM/rE2JdlLfk3jPRrxLJIHZbkqoQunMO8BlAO9TT
MXwji+lZMk/gO7y4UxJwy5slwRqZKllK5Nzmx8AHLJTc6o51E+XilA1HXyQPio0x
G2lmjW5ngTpZnrc9gbgPy94at8sDtv/4zvZYEqz2xr2iRM2TiaiNU7KfXlMu/sUQ
YLZQAdKrAgMBAAECggEABPi4r2c6fwYjcQ1mN29ETtL2BoYAzWwTna7eBuz2ofVl
C9ttE1HMXCg0vv0xiSHL0ylY2cfZXqyM4dOIBl4Dh93hqmNNzIEMnxqUewD2/0Hv
cXPMLtjM2VJDATN1nxXkv4zoMBbWYHbMG7nEY9dLK+IktIGi1+VM5vilNZ9s9/nM
h/GO1BNAT62dg22LkpvcZ8uz+CVKKR2+gTu/MD+NK8dFZs/GyUis1W3+LqTbUikb
Z1DUVqOG+8+CcNuyoBHIWZmuF+qq+uj+OeLaUOXhuc78xqJvSW0xwcaiH6jqzL2u
gWKukJy1AkMhiE3GugJelwDlPVxqjLtd8ZE3eBIPvQKBgQDpMjxBF5kPfgKkdl6J
uOIA6NVseAzc4hBo3gVOKwYXCpa8zmw+KTK6I1b4o5C4Gr3yVhGlmnXObEKqAjQy
pkWN9EmAx5UxV6N8swzbNgir7DofQAENsAJWm0YwfqvszDZGvSdHH1dxgx/rVYCv
tNRe/e6YKT8IJbf21SAj+hOGnwKBgQDlSbL3ejlahOQsebOKBHkjlTs/9MLJpu5w
5/j91SUDOs/yRYoMfdzdifT1s1CcfUGcqn+50r6Q062TeQIPt+t48Z/gsfvaY0Ng
kdlM4KzAN7ai2NQr0I4SkqhoQLt4wI4v8Y5/hJ2eBg3IpUfNSUdfUPj4SREn5LUt
LnbumiM0dQKBgQCYAgcE5zz+vEU8r2wwmjO4JA37BsZbtYC82vzaV3FA08YujOBC
JNjMPP0UVoqfd88ZiME4Edd5F1jdOVKNMZVlUzgWmgLGhzoqrwxSWIaOiw3YEQCe
y3y6t7ypH+kyEmvO8L4JvoRhmffUj4ezAUzuHtjIlxpfVTb1zzeEPB8+QQKBgGy6
xDmDJkt8lU9Z7v/WGzP6gnxTr0M8+/lip7qHJuQfMZkrzMkbrm8ICrew7tsmssR+
Pc961o+LMdarHYUirHFP84b0IABx7fOPdkJ0kLceNGeI9yRH4/d+wImfmMcsWMD3
haGG28+iA0tQxXnd9BCJL2deDtqiJCBm1lNTmLo5AoGBAMwxWDXVHGtmcrQWQ3Ya
xdARSOT1i1cFdszrj2kRDefHD0mf30Bgx2zBNAfR+XSJR7LnBxdA78oF7KRNzkFS
Vmru7ovNeV9W4Q71Psw4OFt/JOw+GZC8gehGQEU5+Ozk8lO8RtMkXQHVSb7ydgnR
Zdl3JzMi5FaAbtHBB9DLYHUq
-----END PRIVATE KEY-----
";

fn registry() -> Registry {
    let mut reg = Registry::with_zone_handlers();
    reg.register_dnssec_handlers();
    reg
}

/// A deterministic P-256 private scalar (Go `fixedScalar`).
fn fixed_scalar(seed: &str) -> Vec<u8> {
    Sha256::digest(seed.as_bytes()).to_vec()
}

fn bind_private_ecdsa(seed: &str) -> String {
    format!(
        "Private-key-format: v1.3\nAlgorithm: 13 (ECDSAP256SHA256)\nPrivateKey: {}\nCreated: 20260101000000\n",
        base64(&fixed_scalar(seed))
    )
}

fn bind_private_ed25519(seed: &str) -> String {
    format!(
        "Private-key-format: v1.3\nAlgorithm: 15 (ED25519)\nPrivateKey: {}\n",
        base64(&fixed_scalar(seed))
    )
}

fn must_key(owner: &str, seed: &str, flags: u16) -> Key {
    signer::parse_bind_private(owner, flags, bind_private_ecdsa(seed).as_bytes())
        .unwrap_or_else(|e| panic!("key {seed}: {e}"))
}

fn rsa_key(owner: &str, flags: u16, algorithm: u8) -> Key {
    signer::parse_pkcs8_pem(owner, flags, algorithm, RSA_PEM.as_bytes()).expect("RSA key")
}

/// example.test. with a signed delegation (sub), an unsigned delegation
/// (nods), glue under both, a wildcard, and a type without a mnemonic.
fn example_zone(child_ksk: &Key) -> Zone {
    let ds = child_ksk.ds(DIGEST_SHA256).expect("DS");
    let text = format!(
        r#"$ORIGIN example.test.
$TTL 3600
@       SOA ns1.example.test. hostmaster.example.test. 1 7200 3600 1209600 300
@       NS  ns1.example.test.
ns1     A   192.0.2.1
www     A   192.0.2.10
www     TXT "hello" "world, longer"
key     TYPE65400 \# 4 01020304
key     TYPE65400 \# 1 62
key     TYPE65400 \# 2 6162
*.wild  A   192.0.2.20
sub     NS  ns.sub.example.test.
sub     DS  {ds}
ns.sub  A   192.0.2.53
nods    NS  ns.nods.example.test.
ns.nods A   192.0.2.54
"#
    );
    let mut z = Zone::new();
    z.read_string_strict(&text, &registry()).expect("zone");
    z
}

fn sign_opts() -> Options {
    Options::new(INCEPTION, EXPIRATION)
}

fn rrsigs_at(z: &Zone, owner: &str) -> HashMap<u16, Vec<Rrsig>> {
    let mut out: HashMap<u16, Vec<Rrsig>> = HashMap::new();
    for rr in z.find_rr_set(owner, TYPE_RRSIG) {
        if let Ok(s) = Rrsig::parse(&rr.value) {
            out.entry(s.type_covered).or_default().push(s);
        }
    }
    out
}

/// Every RRSIG in `signed` verifies under the zone's own DNSKEYs.
fn verify_all_rrsigs(signed: &Zone) {
    let mut dz = dnssec::Zone::with_registry(registry());
    for rr in signed.all_records() {
        dz.add_rr(rr.clone());
    }
    dz.set_clock(Some(Arc::new(|| NOW)));
    let mut count = 0;
    for rr in signed.all_records().filter(|rr| rr.rr_type == TYPE_RRSIG) {
        let sig = Rrsig::parse(&rr.value).expect("RRSIG");
        let ok = dz.verify_rrsig(&rr.label, sig.type_covered, &sig, KeyVerifyMode::None);
        assert_eq!(
            ok,
            Ok(true),
            "RRSIG {}/{} did not verify",
            rr.label,
            rr_type_name(sig.type_covered)
        );
        count += 1;
    }
    assert!(count > 0, "no RRSIGs");
}

fn sign_example(keys: &[Key], opts: &Options) -> Zone {
    let child = must_key("sub.example.test.", "child", FLAGS_KSK);
    signer::sign_zone(&example_zone(&child), "example.test.", keys, opts).expect("sign_zone")
}

fn sorted(mut ts: Vec<u16>) -> Vec<u16> {
    ts.sort_unstable();
    ts
}

fn count_type(z: &Zone, t: u16) -> usize {
    z.all_records().filter(|rr| rr.rr_type == t).count()
}

// ---- key_test.go

#[cfg(feature = "keygen")]
#[test]
fn generate_key_algorithms() {
    use dnsdata::types::{ALGO_ECDSAP384SHA384, ALGO_RSASHA1};
    for alg in [
        ALGO_ECDSAP256SHA256,
        ALGO_ECDSAP384SHA384,
        ALGO_ED25519,
        ALGO_RSASHA256,
    ] {
        let k = signer::generate_key("example.test.", alg, FLAGS_KSK).expect("generate");
        let parsed = Dnskey::parse("example.test.", &k.dnskey_value()).expect("DNSKEY parses");
        assert_eq!(
            (parsed.key_tag, parsed.algorithm, parsed.flags),
            (k.key_tag(), alg, FLAGS_KSK)
        );
        assert!(k.is_ksk());
        let back = signer::parse_pkcs8_pem(
            "example.test.",
            FLAGS_KSK,
            alg,
            k.pkcs8_pem().unwrap().as_bytes(),
        )
        .expect("PKCS#8 round trip");
        assert_eq!(back.dnskey_value(), k.dnskey_value());
        let signed = sign_example(&[k], &sign_opts());
        verify_all_rrsigs(&signed);
    }
    let err = signer::generate_key("example.test.", ALGO_RSASHA1, FLAGS_ZSK).unwrap_err();
    assert!(err.is_unsupported_algorithm(), "{err}");
    assert!(signer::generate_key("example.test", ALGO_ED25519, FLAGS_ZSK).is_err());
}

fn fixed_keys() -> Vec<(u8, Key)> {
    vec![
        (
            ALGO_ECDSAP256SHA256,
            must_key("example.test.", "pem", FLAGS_ZSK),
        ),
        (
            ALGO_ED25519,
            signer::parse_bind_private(
                "example.test.",
                FLAGS_ZSK,
                bind_private_ed25519("pem").as_bytes(),
            )
            .unwrap(),
        ),
        (
            ALGO_RSASHA256,
            rsa_key("example.test.", FLAGS_ZSK, ALGO_RSASHA256),
        ),
    ]
}

#[test]
fn pkcs8_pem_round_trip() {
    for (alg, k) in fixed_keys() {
        let pem = k.pkcs8_pem().expect("pkcs8_pem");
        let back = signer::parse_pkcs8_pem("example.test.", FLAGS_ZSK, alg, pem.as_bytes())
            .expect("parse_pkcs8_pem");
        assert_eq!(back.dnskey_value(), k.dnskey_value(), "alg {alg}");
    }
}

#[test]
fn parse_pkcs8_pem_infers_algorithm() {
    let k = signer::parse_bind_private(
        "example.test.",
        FLAGS_KSK,
        bind_private_ed25519("infer").as_bytes(),
    )
    .unwrap();
    let pem = k.pkcs8_pem().unwrap();
    let back = signer::parse_pkcs8_pem("example.test.", FLAGS_KSK, 0, pem.as_bytes()).unwrap();
    assert_eq!(back.algorithm(), ALGO_ED25519);
    let err = signer::parse_pkcs8_pem(
        "example.test.",
        FLAGS_KSK,
        ALGO_ECDSAP256SHA256,
        pem.as_bytes(),
    )
    .unwrap_err();
    assert!(err.is_key_format() && err.is_signer(), "{err}");
    assert!(signer::parse_pkcs8_pem("example.test.", FLAGS_KSK, 0, b"not pem").is_err());
    // An RSA key infers RSASHA256; RSASHA512 is accepted when declared.
    assert_eq!(
        rsa_key("example.test.", FLAGS_KSK, 0).algorithm(),
        ALGO_RSASHA256
    );
    assert_eq!(
        rsa_key("example.test.", FLAGS_KSK, ALGO_RSASHA512).algorithm(),
        ALGO_RSASHA512
    );
}

#[test]
fn parse_bind_private_ecdsa_is_deterministic() {
    let a = must_key("example.test.", "k1", FLAGS_KSK);
    let b = must_key("example.test.", "k1", FLAGS_KSK);
    assert_eq!(a.dnskey_value(), b.dnskey_value());
    assert_eq!(a.key_tag(), b.key_tag());
    let c = must_key("example.test.", "k2", FLAGS_KSK);
    assert_ne!(a.dnskey_value(), c.dnskey_value());
}

#[test]
fn parse_bind_private_errors() {
    let cases = [
        (
            "no algorithm",
            "Private-key-format: v1.3\nPrivateKey: AAAA\n",
        ),
        ("unsupported", "Algorithm: 3 (DSA)\nPrivateKey: AAAA\n"),
        ("missing field", "Algorithm: 13 (ECDSAP256SHA256)\n"),
        ("bad base64", "Algorithm: 15 (ED25519)\nPrivateKey: !!!\n"),
        (
            "short ed25519",
            "Algorithm: 15 (ED25519)\nPrivateKey: AAAA\n",
        ),
        ("rsa missing", "Algorithm: 8 (RSASHA256)\nModulus: AQAB\n"),
    ];
    for (name, text) in cases {
        let r = signer::parse_bind_private("example.test.", FLAGS_KSK, text.as_bytes());
        assert!(r.is_err(), "{name}: want error");
    }
    let err =
        signer::parse_bind_private("example.test.", FLAGS_KSK, cases[1].1.as_bytes()).unwrap_err();
    assert!(err.is_unsupported_algorithm(), "{err}");
}

#[test]
fn ds_verifies_against_dnskey() {
    let k = must_key("example.test.", "ds", FLAGS_KSK);
    let dnskey = Dnskey::parse("example.test.", &k.dnskey_value()).expect("DNSKEY");
    let digest_data = dnskey.ds_digest_data().expect("digest data");
    for dt in [2u8, 4] {
        let value = k.ds(dt).expect("DS");
        let ds = Ds::parse(&value).unwrap_or_else(|e| panic!("DS({dt}) {value:?}: {e}"));
        assert_eq!(ds.verify_digest(&digest_data), Ok(true), "DS({dt})");
        let anchor = k.anchor_ds(dt).expect("anchor");
        assert_eq!(anchor.key_tag, k.key_tag());
        assert_eq!(anchor.digest_type, dt);
        assert_eq!(anchor.digest, anchor.digest.to_uppercase());
        assert_eq!(
            anchor.digest.to_lowercase(),
            ds.digest
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        );
    }
    let err = k.ds(1).expect_err("SHA-1 digests are not produced");
    assert!(err.is_unsupported_algorithm(), "{err}");
}

#[test]
fn root_anchors() {
    let ksk = must_key(".", "root-ksk", FLAGS_KSK);
    let zsk = must_key(".", "root-zsk", FLAGS_ZSK);
    let anchors = signer::root_anchors(&[ksk.clone(), zsk]).expect("anchors");
    let ds = anchors.ds.expect("DS");
    assert_eq!(ds.len(), 1);
    assert_eq!((ds[0].key_tag, ds[0].digest_type), (ksk.key_tag(), 2));
    let not_root = must_key("test.", "tld", FLAGS_KSK);
    assert!(signer::root_anchors(&[not_root]).is_err());
    let only_zsk = must_key(".", "root-zsk", FLAGS_ZSK);
    assert!(signer::root_anchors(&[only_zsk]).is_err());
}

#[test]
fn key_accessors_and_record() {
    let k = must_key("example.test.", "acc", FLAGS_ZSK);
    assert_eq!(k.owner(), "example.test.");
    assert_eq!(
        (k.flags(), k.algorithm()),
        (FLAGS_ZSK, ALGO_ECDSAP256SHA256)
    );
    assert_eq!(k.public_key().len(), 64);
    assert!(!k.is_ksk());
    let rr = k.dnskey_record(600);
    assert_eq!(
        (rr.ttl, rr.rr_type, rr.value.as_str()),
        (600, TYPE_DNSKEY, k.dnskey_value().as_str())
    );
    assert!(!format!("{k:?}").contains("private"));
    let err = signer::parse_bind_private(
        "example.test",
        FLAGS_ZSK,
        bind_private_ecdsa("x").as_bytes(),
    )
    .unwrap_err();
    assert!(err.is_signer() && !err.is_key_format(), "{err}");
}

// ---- nsec3_test.go

fn sign_nsec3(params: &Nsec3Options) -> Zone {
    let ksk = must_key("example.test.", "ksk", FLAGS_KSK);
    let zsk = must_key("example.test.", "zsk", FLAGS_ZSK);
    let opts = Options {
        nsec3: Some(params.clone()),
        ..sign_opts()
    };
    sign_example(&[ksk, zsk], &opts)
}

/// The NSEC3 for the original `name`, if any.
fn nsec3_at(signed: &Zone, name: &str, params: &Nsec3Options) -> Option<Nsec3> {
    let h = compute_nsec3_hash(name, 1, params.iterations, &params.salt).expect("hash");
    let rrs = signed.find_rr_set(&format!("{}.example.test.", base32hex(&h)), TYPE_NSEC3);
    assert!(rrs.len() <= 1, "{name}: {} NSEC3 records", rrs.len());
    rrs.first()
        .map(|rr| Nsec3::parse(&rr.value).expect("NSEC3"))
}

/// The `n` NSEC3 records form one closed ring in hash order, each signed.
fn check_nsec3_chain(signed: &Zone, n: usize) {
    let mut links: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    for rr in signed.all_records().filter(|rr| rr.rr_type == TYPE_NSEC3) {
        let owner = owner_hash_from_name(&rr.label).expect("owner hash");
        let n3 = Nsec3::parse(&rr.value).expect("NSEC3");
        links.push((owner, n3.next_hashed_owner));
        assert!(
            rrsigs_at(signed, &rr.label).contains_key(&TYPE_NSEC3),
            "NSEC3 at {} is not signed",
            rr.label
        );
    }
    assert_eq!(links.len(), n, "NSEC3 records");
    links.sort();
    for (i, (owner, next)) in links.iter().enumerate() {
        let want = &links[(i + 1) % links.len()].0;
        assert_eq!(next, want, "NSEC3 {}: next", base32hex(owner));
    }
    assert!(
        rrsigs_at(signed, "example.test.").contains_key(&TYPE_NSEC3PARAM),
        "NSEC3PARAM is not signed"
    );
}

#[test]
fn sign_zone_nsec3_chain() {
    let params = Nsec3Options::default();
    let signed = sign_nsec3(&params);
    let want: Vec<(&str, Vec<u16>)> = vec![
        (
            "example.test.",
            vec![TYPE_NS, TYPE_SOA, TYPE_RRSIG, TYPE_DNSKEY, TYPE_NSEC3PARAM],
        ),
        ("key.example.test.", vec![TYPE_RRSIG, 65400]),
        ("nods.example.test.", vec![TYPE_NS]),
        ("ns1.example.test.", vec![TYPE_A, TYPE_RRSIG]),
        ("sub.example.test.", vec![TYPE_NS, TYPE_DS, TYPE_RRSIG]),
        ("*.wild.example.test.", vec![TYPE_A, TYPE_RRSIG]),
        ("wild.example.test.", vec![]),
        ("www.example.test.", vec![TYPE_A, TYPE_TXT, TYPE_RRSIG]),
    ];
    for (name, types) in &want {
        let n = nsec3_at(&signed, name, &params).unwrap_or_else(|| panic!("{name}: no NSEC3"));
        assert_eq!(n.covered_types, sorted(types.clone()), "{name}: bitmap");
        assert_eq!(
            (n.hash_algorithm, n.flags, n.iterations, n.salt.len()),
            (1, 0, 0, 0),
            "{name}: RFC 9276 parameters"
        );
    }
    for glue in ["ns.sub.example.test.", "ns.nods.example.test."] {
        assert!(
            nsec3_at(&signed, glue, &params).is_none(),
            "glue {glue} has an NSEC3"
        );
    }
    check_nsec3_chain(&signed, want.len());
    assert_eq!(
        count_type(&signed, TYPE_NSEC),
        0,
        "NSEC records in an NSEC3 zone"
    );
    let param = signed.find_rr_set("example.test.", TYPE_NSEC3PARAM);
    assert_eq!(param.len(), 1);
    assert_eq!(param[0].value, "1 0 0 -");
    verify_all_rrsigs(&signed);
}

#[test]
fn sign_zone_nsec3_opt_out() {
    let params = Nsec3Options {
        iterations: 5,
        salt: vec![0xaa, 0xbb],
        opt_out: true,
    };
    let signed = sign_nsec3(&params);
    assert!(
        nsec3_at(&signed, "nods.example.test.", &params).is_none(),
        "opt-out: the unsigned delegation has an NSEC3"
    );
    for name in [
        "example.test.",
        "sub.example.test.",
        "wild.example.test.",
        "www.example.test.",
    ] {
        let n = nsec3_at(&signed, name, &params).unwrap_or_else(|| panic!("{name}: no NSEC3"));
        assert!(n.has_opt_out(), "{name}: flags {}", n.flags);
        assert_eq!(
            (n.iterations, n.salt.as_slice()),
            (5, &params.salt[..]),
            "{name}"
        );
    }
    check_nsec3_chain(&signed, 7);
    let param = signed.find_rr_set("example.test.", TYPE_NSEC3PARAM);
    assert_eq!(param.len(), 1);
    assert_eq!(param[0].value, "1 0 5 AABB");
    verify_all_rrsigs(&signed);
}

#[test]
fn build_nsec3_ttl_from_soa() {
    let child = must_key("sub.example.test.", "child", FLAGS_KSK);
    let recs = signer::build_nsec3(
        &example_zone(&child),
        "example.test.",
        0,
        &Nsec3Options::default(),
    )
    .expect("build_nsec3");
    assert_eq!(recs.len(), 9, "8 NSEC3 and an NSEC3PARAM");
    for rr in &recs {
        assert_eq!(
            rr.ttl,
            300,
            "{} {}: min(SOA TTL, MINIMUM)",
            rr.label,
            rr_type_name(rr.rr_type)
        );
    }
}

#[test]
fn build_nsec3_rejects_a_long_salt() {
    let child = must_key("sub.example.test.", "child", FLAGS_KSK);
    let params = Nsec3Options {
        salt: vec![0; 256],
        ..Nsec3Options::default()
    };
    let err = signer::build_nsec3(&example_zone(&child), "example.test.", 0, &params).unwrap_err();
    assert!(err.is_signer(), "{err}");
}

// ---- sign_test.go

#[test]
fn sign_zone_nsec_chain() {
    let ksk = must_key("example.test.", "ksk", FLAGS_KSK);
    let zsk = must_key("example.test.", "zsk", FLAGS_ZSK);
    let signed = sign_example(&[ksk, zsk], &sign_opts());
    let want: Vec<(&str, Vec<u16>)> = vec![
        (
            "example.test.",
            vec![TYPE_NS, TYPE_SOA, TYPE_RRSIG, TYPE_NSEC, TYPE_DNSKEY],
        ),
        ("key.example.test.", vec![TYPE_RRSIG, TYPE_NSEC, 65400]),
        ("nods.example.test.", vec![TYPE_NS, TYPE_RRSIG, TYPE_NSEC]),
        ("ns1.example.test.", vec![TYPE_A, TYPE_RRSIG, TYPE_NSEC]),
        (
            "sub.example.test.",
            vec![TYPE_NS, TYPE_DS, TYPE_RRSIG, TYPE_NSEC],
        ),
        ("*.wild.example.test.", vec![TYPE_A, TYPE_RRSIG, TYPE_NSEC]),
        (
            "www.example.test.",
            vec![TYPE_A, TYPE_TXT, TYPE_RRSIG, TYPE_NSEC],
        ),
    ];
    for (i, (owner, types)) in want.iter().enumerate() {
        let rrs = signed.find_rr_set(owner, TYPE_NSEC);
        assert_eq!(rrs.len(), 1, "{owner}: NSEC records");
        let n = Nsec::parse(&rrs[0].value).expect("NSEC");
        assert_eq!(n.next_domain, want[(i + 1) % want.len()].0, "{owner}: next");
        assert_eq!(n.covered_types, sorted(types.clone()), "{owner}: bitmap");
    }
    for glue in [
        "ns.sub.example.test.",
        "ns.nods.example.test.",
        "wild.example.test.",
    ] {
        assert!(
            signed.find_rr_set(glue, TYPE_NSEC).is_empty(),
            "{glue} must not have an NSEC (glue or empty non-terminal)"
        );
    }
}

#[test]
fn sign_zone_what_is_signed() {
    let ksk = must_key("example.test.", "ksk", FLAGS_KSK);
    let zsk = must_key("example.test.", "zsk", FLAGS_ZSK);
    let signed = sign_example(&[ksk.clone(), zsk.clone()], &sign_opts());
    let apex = rrsigs_at(&signed, "example.test.");
    let dnskey_sigs = &apex[&TYPE_DNSKEY];
    assert_eq!(dnskey_sigs.len(), 1, "DNSKEY RRset signed by the KSK only");
    assert_eq!(dnskey_sigs[0].key_tag, ksk.key_tag());
    let soa_sigs = &apex[&TYPE_SOA];
    assert_eq!(soa_sigs.len(), 1, "SOA signed by the ZSK only");
    assert_eq!(soa_sigs[0].key_tag, zsk.key_tag());
    assert_eq!(signed.find_rr_set("example.test.", TYPE_DNSKEY).len(), 2);
    let sub = rrsigs_at(&signed, "sub.example.test.");
    assert!(
        !sub.contains_key(&TYPE_NS),
        "delegation NS must not be signed"
    );
    assert_eq!(sub[&TYPE_DS].len(), 1);
    assert_eq!(sub[&TYPE_NSEC].len(), 1);
    for unsigned in ["ns.sub.example.test.", "ns.nods.example.test."] {
        assert!(
            signed.find_rr_set(unsigned, TYPE_RRSIG).is_empty(),
            "glue {unsigned} must not be signed"
        );
    }
    assert!(!rrsigs_at(&signed, "nods.example.test.").contains_key(&TYPE_NS));
    let wild = &rrsigs_at(&signed, "*.wild.example.test.")[&TYPE_A];
    assert_eq!(
        (wild.len(), wild[0].labels),
        (1, 3),
        "wildcard RRSIG labels"
    );
    let key = &rrsigs_at(&signed, "key.example.test.")[&65400];
    assert_eq!(key.len(), 1);
    assert_eq!(
        (key[0].labels, key[0].signer.as_str()),
        (3, "example.test.")
    );
    assert_eq!((key[0].inception, key[0].expire), (INCEPTION, EXPIRATION));
}

#[test]
fn sign_zone_signatures_verify() {
    let ksk = || must_key("example.test.", "ksk", FLAGS_KSK);
    let zsk = must_key("example.test.", "zsk", FLAGS_ZSK);
    for keys in [vec![ksk(), zsk], vec![ksk()]] {
        verify_all_rrsigs(&sign_example(&keys, &sign_opts()));
    }
}

#[test]
fn sign_zone_signatures_verify_ed25519_and_rsa() {
    let ed = |seed: &str, flags| {
        signer::parse_bind_private(
            "example.test.",
            flags,
            bind_private_ed25519(seed).as_bytes(),
        )
        .unwrap()
    };
    let cases = [
        vec![ed("ksk", FLAGS_KSK), ed("zsk", FLAGS_ZSK)],
        vec![rsa_key("example.test.", FLAGS_KSK, ALGO_RSASHA256)],
        vec![rsa_key("example.test.", FLAGS_KSK, ALGO_RSASHA512)],
        vec![
            ed("ksk", FLAGS_KSK),
            rsa_key("example.test.", FLAGS_ZSK, ALGO_RSASHA256),
        ],
    ];
    for keys in cases {
        verify_all_rrsigs(&sign_example(&keys, &sign_opts()));
    }
}

#[test]
fn sign_zone_root() {
    let ksk = must_key(".", "root", FLAGS_KSK);
    let tld = must_key("test.", "tld", FLAGS_KSK);
    let ds = tld.ds(DIGEST_SHA256).unwrap();
    let mut z = Zone::new();
    let text = format!(
        ". 86400 SOA a.root.test. h.root.test. 1 2 3 4 5\n\
         . 86400 NS a.root.test.\ntest. 86400 NS a.root.test.\ntest. 86400 DS {ds}\n"
    );
    z.read_string_strict(&text, &registry()).expect("zone");
    let signed = signer::sign_zone(&z, ".", &[ksk], &sign_opts()).expect("sign_zone");
    let sigs = &rrsigs_at(&signed, ".")[&TYPE_DNSKEY];
    assert_eq!(
        (sigs.len(), sigs[0].labels),
        (1, 0),
        "root DNSKEY RRSIG labels"
    );
    let ds_sigs = &rrsigs_at(&signed, "test.")[&TYPE_DS];
    assert_eq!(
        (ds_sigs.len(), ds_sigs[0].labels),
        (1, 1),
        "test. DS RRSIG labels"
    );
    verify_all_rrsigs(&signed);
}

#[test]
fn sign_zone_re_sign_drops_old_signatures() {
    let ksk = must_key("example.test.", "ksk", FLAGS_KSK);
    let child = must_key("sub.example.test.", "child", FLAGS_KSK);
    let input = example_zone(&child);
    let before = input.len();
    let once = signer::sign_zone(
        &input,
        "example.test.",
        std::slice::from_ref(&ksk),
        &sign_opts(),
    )
    .expect("once");
    assert_eq!(input.len(), before, "sign_zone modified its input");
    let twice = signer::sign_zone(&once, "example.test.", &[ksk], &sign_opts()).expect("twice");
    assert_eq!(twice.len(), once.len(), "re-signing grew the zone");
}

#[test]
fn sign_zone_errors() {
    let ksk = must_key("example.test.", "ksk", FLAGS_KSK);
    let other = must_key("other.test.", "other", FLAGS_KSK);
    let child = must_key("sub.example.test.", "child", FLAGS_KSK);
    let z = example_zone(&child);
    let mut outside = example_zone(&child);
    outside
        .add_rr_from_mnemonics("www.other.test.", 60, "IN", "A", "192.0.2.1")
        .unwrap();
    let no_inception = Options {
        inception: None,
        ..sign_opts()
    };
    let no_expiration = Options {
        expiration: None,
        ..sign_opts()
    };
    let cases: [(&str, &Zone, Vec<Key>, Options); 5] = [
        ("no keys", &z, vec![], sign_opts()),
        ("key for another zone", &z, vec![other], sign_opts()),
        ("no inception", &z, vec![ksk.clone()], no_inception),
        ("no expiration", &z, vec![ksk.clone()], no_expiration),
        (
            "record outside the apex",
            &outside,
            vec![ksk.clone()],
            sign_opts(),
        ),
    ];
    for (name, zone, keys, opts) in cases {
        let err = signer::sign_zone(zone, "example.test.", &keys, &opts).expect_err(name);
        assert!(err.is_signer(), "{name}: {err}");
    }
    assert!(signer::sign_zone(&z, "example.test", &[ksk], &sign_opts()).is_err());
}

#[test]
fn build_nsec_ttl_from_soa() {
    let child = must_key("sub.example.test.", "child", FLAGS_KSK);
    let nsecs = signer::build_nsec(&example_zone(&child), "example.test.", 0).expect("build_nsec");
    assert!(!nsecs.is_empty());
    for rr in &nsecs {
        // RFC 9077: min(SOA TTL 3600, SOA MINIMUM 300).
        assert_eq!(rr.ttl, 300, "{} NSEC TTL", rr.label);
    }
}

#[test]
fn sign_zone_output_has_no_stray_types() {
    let ksk = must_key("example.test.", "ksk", FLAGS_KSK);
    let signed = sign_example(&[ksk], &sign_opts());
    let text = signed.print_canonical(0, &registry()).expect("print");
    assert!(
        !text.contains("INVALID") && !text.contains("UNALLOC"),
        "{text}"
    );
}

#[test]
fn sign_zone_options_ttls() {
    let ksk = must_key("example.test.", "ksk", FLAGS_KSK);
    let opts = Options {
        dnskey_ttl: 7200,
        nsec_ttl: 600,
        ..sign_opts()
    };
    let signed = sign_example(&[ksk], &opts);
    assert!(
        signed
            .find_rr_set("example.test.", TYPE_DNSKEY)
            .iter()
            .all(|rr| rr.ttl == 7200)
    );
    assert!(
        signed
            .all_records()
            .filter(|rr| rr.rr_type == TYPE_NSEC)
            .all(|rr| rr.ttl == 600)
    );
    verify_all_rrsigs(&signed);
}
