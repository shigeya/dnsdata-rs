//! dnsdata-go `verifier/ds_support_test.go` (UF-017): a delegation whose
//! authenticated DS RRset holds no DS the library can use (unknown or
//! unimplemented algorithm, or unknown digest type) has no supported
//! authentication path and is Insecure, as if the parent had proven that
//! no DS exists (RFC 4035 §5.2, RFC 6840 §5.2). One usable DS keeps the
//! delegation signed, and a usable DS that matches no key is still Bogus.

mod common;

use common::signed::{Chain, EXPIRE, INCEPTION, SignedZone, base64, block_on, builder, hex_upper};
use dnsdata::dnssec::{Dnskey, Rrsig, supports_algorithm, supports_digest_type};
use dnsdata::types::{CLASS_IN, TYPE_A, TYPE_DNSKEY, TYPE_DS, TYPE_RRSIG};
use dnsdata::verifier::{ReasonCode, Verdict};
use dnsdata::zone::ResourceRecord;
use sha1::Sha1;
use sha2::{Digest, Sha256};

const CHILD_ZONE: &str = "other.com.";
const CHILD_NAME: &str = "www.other.com.";
/// PRIVATEDNS: no key of it can be verified.
const UNKNOWN_DS_ALGORITHM: u8 = 253;
/// Ed448: registered, not implemented here.
const ED448: u8 = 16;
/// GOST R 34.11-94: registered, not implemented here.
const UNKNOWN_DIGEST_TYPE: u8 = 3;
const DIGEST_SHA256: u8 = 2;
const ED448_KEY_LEN: u8 = 57;
const ED448_SIG_LEN: u8 = 114;
const TTL: u32 = 3600;

/// A DS for `key` with its algorithm field and digest type chosen by the
/// caller; the digest is SHA-256 over the key either way.
fn ds_for(key: &Dnskey, algorithm: u8, digest_type: u8) -> String {
    let digest = Sha256::digest(key.ds_digest_data().expect("DS digest data"));
    format!(
        "{} {algorithm} {digest_type} {}",
        key.key_tag,
        hex_upper(&digest)
    )
}

/// The SHA-1 DS for `key`.
fn ds_sha1(key: &Dnskey) -> String {
    let digest = Sha1::digest(key.ds_digest_data().expect("DS digest data"));
    format!("{} {} 1 {}", key.key_tag, key.algorithm, hex_upper(&digest))
}

/// Adds an Ed448 KSK to `child`'s DNSKEY RRset with an RRSIG over that
/// RRset under it (fixed bytes: it cannot be checked); returns the key.
fn add_ed448_key(child: &mut SignedZone) -> Dnskey {
    let key_data: Vec<u8> = (0..ED448_KEY_LEN).collect();
    let value = format!("257 3 {ED448} {}", base64(&key_data));
    let key = Dnskey::parse(CHILD_ZONE, &value).expect("DNSKEY");
    child.zone.add_rr(ResourceRecord::new(
        CHILD_ZONE,
        TTL,
        CLASS_IN,
        TYPE_DNSKEY,
        &value,
    ));
    let rrsig = Rrsig {
        type_covered: TYPE_DNSKEY,
        algorithm: ED448,
        labels: 2,
        original_ttl: TTL,
        expire: EXPIRE,
        inception: INCEPTION,
        key_tag: key.key_tag,
        signer: CHILD_ZONE.to_string(),
        signature: (0..ED448_SIG_LEN).collect(),
    };
    child.zone.add_rr(ResourceRecord::new(
        CHILD_ZONE,
        TTL,
        CLASS_IN,
        TYPE_RRSIG,
        rrsig.value_string(),
    ));
    key
}

struct Case {
    name: &'static str,
    /// The DS values com. publishes for other.com., whose DNSKEY RRset
    /// is the child's.
    ds: fn(&mut SignedZone) -> Vec<String>,
    verdict: Verdict,
    code: Option<ReasonCode>,
}

fn cases() -> Vec<Case> {
    vec![
        Case {
            name: "unknown algorithm only",
            ds: |c| vec![ds_for(&c.key, UNKNOWN_DS_ALGORITHM, DIGEST_SHA256)],
            verdict: Verdict::Insecure,
            code: Some(ReasonCode::DsUnsupported),
        },
        Case {
            name: "unknown digest type only",
            ds: |c| vec![ds_for(&c.key, c.key.algorithm, UNKNOWN_DIGEST_TYPE)],
            verdict: Verdict::Insecure,
            code: Some(ReasonCode::DsUnsupported),
        },
        Case {
            name: "unknown algorithm and unknown digest type",
            ds: |c| {
                vec![
                    ds_for(&c.key, UNKNOWN_DS_ALGORITHM, DIGEST_SHA256),
                    ds_for(&c.key, c.key.algorithm, UNKNOWN_DIGEST_TYPE),
                ]
            },
            verdict: Verdict::Insecure,
            code: Some(ReasonCode::DsUnsupported),
        },
        // The DS matches a key, but the key's algorithm cannot be verified.
        Case {
            name: "unimplemented key algorithm only",
            ds: |c| {
                let ed448 = add_ed448_key(c);
                vec![ds_for(&ed448, ED448, DIGEST_SHA256)]
            },
            verdict: Verdict::Insecure,
            code: Some(ReasonCode::DsUnsupported),
        },
        Case {
            name: "usable DS beside an unknown one",
            ds: |c| {
                vec![
                    ds_for(&c.key, UNKNOWN_DS_ALGORITHM, DIGEST_SHA256),
                    ds_for(&c.key, c.key.algorithm, DIGEST_SHA256),
                ]
            },
            verdict: Verdict::Secure,
            code: None,
        },
        // The unknown digest type comes first and names the same key.
        Case {
            name: "usable DS after one of an unknown digest type",
            ds: |c| {
                vec![
                    ds_for(&c.key, c.key.algorithm, UNKNOWN_DIGEST_TYPE),
                    ds_for(&c.key, c.key.algorithm, DIGEST_SHA256),
                ]
            },
            verdict: Verdict::Secure,
            code: None,
        },
        Case {
            name: "SHA-1 only",
            ds: |c| vec![ds_sha1(&c.key)],
            verdict: Verdict::Secure,
            code: None,
        },
        Case {
            name: "SHA-1 and SHA-256",
            ds: |c| {
                vec![
                    ds_sha1(&c.key),
                    ds_for(&c.key, c.key.algorithm, DIGEST_SHA256),
                ]
            },
            verdict: Verdict::Secure,
            code: None,
        },
        // RFC 4509 §3: the SHA-1 one is ignored where a SHA-256 one is
        // there.
        Case {
            name: "SHA-1 beside a SHA-256 matching no key",
            ds: |c| {
                let other = SignedZone::new(CHILD_ZONE, 9);
                vec![
                    ds_sha1(&c.key),
                    ds_for(&other.key, other.key.algorithm, DIGEST_SHA256),
                ]
            },
            verdict: Verdict::Bogus,
            code: Some(ReasonCode::DsMismatch),
        },
        // A SHA-256 one that cannot be used does not take the SHA-1 one
        // away.
        Case {
            name: "SHA-1 beside a SHA-256 of an unknown algorithm",
            ds: |c| {
                vec![
                    ds_for(&c.key, UNKNOWN_DS_ALGORITHM, DIGEST_SHA256),
                    ds_sha1(&c.key),
                ]
            },
            verdict: Verdict::Secure,
            code: None,
        },
        Case {
            name: "usable DS matching no key beside an unknown one",
            ds: |c| {
                let other = SignedZone::new(CHILD_ZONE, 9);
                vec![
                    ds_for(&c.key, UNKNOWN_DS_ALGORITHM, DIGEST_SHA256),
                    ds_for(&other.key, other.key.algorithm, DIGEST_SHA256),
                ]
            },
            verdict: Verdict::Bogus,
            code: Some(ReasonCode::DsMismatch),
        },
    ]
}

/// dnsdata-go `TestSupportsAlgorithm` / `TestSupportsDigestType`.
#[test]
fn supported_algorithms_and_digest_types() {
    let algorithms = [
        (3, false),
        (5, true),
        (7, true),
        (8, true),
        (10, true),
        (12, false),
        (13, true),
        (14, true),
        (15, true),
        (16, false),
        (253, false),
    ];
    for (a, want) in algorithms {
        assert_eq!(supports_algorithm(a), want, "algorithm {a}");
    }
    let digests = [
        (0, false),
        (1, true),
        (2, true),
        (3, false),
        (4, true),
        (5, false),
    ];
    for (t, want) in digests {
        assert_eq!(supports_digest_type(t), want, "digest type {t}");
    }
}

#[test]
fn ds_without_supported_algorithm() {
    for c in cases() {
        let mut chain = Chain::new();
        let mut child = SignedZone::new(CHILD_ZONE, 7);
        for ds in (c.ds)(&mut child) {
            chain.com.add_signed(CHILD_ZONE, TTL, TYPE_DS, &ds);
        }
        child.add_signed(CHILD_NAME, 300, TYPE_A, "192.0.2.20");
        chain.serve(&chain.com, CHILD_ZONE, TYPE_DS);
        chain.serve(&child, CHILD_ZONE, TYPE_DNSKEY);
        chain.serve(&child, CHILD_NAME, TYPE_A);

        let verifier = builder(&chain.resolver, chain.anchors.clone())
            .build()
            .expect("verifier");
        let res = block_on(verifier.validate(CHILD_NAME, TYPE_A))
            .unwrap_or_else(|e| panic!("{}: {e}", c.name));
        assert_eq!(
            (res.verdict, res.reason_code),
            (c.verdict, c.code),
            "{}: bogus {:?}, insecure {:?}",
            c.name,
            res.bogus_reason,
            res.insecure_reason
        );
        if c.verdict != Verdict::Insecure {
            continue;
        }
        assert_eq!(res.insecure_at, CHILD_ZONE, "{}", c.name);
        assert!(!res.insecure_reason.is_empty(), "{}", c.name);
        let err = res.err().expect("err()");
        assert!(err.is_no_ds(), "{}: err() = {err}", c.name);
    }
}
