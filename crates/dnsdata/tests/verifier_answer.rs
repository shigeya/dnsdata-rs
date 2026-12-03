//! dnsdata-go `verifier/answer_test.go`, `wildcard_test.go`,
//! `validity_test.go`, `sigcheck_test.go` and `zonestep_test.go`: the
//! validated answer, wildcard answers, the clock against the RRSIG
//! windows, and the DS digests and signature checks listed per zone.

mod common;

use common::signed::{Chain, EXPIRE, INCEPTION, NOW, block_on, builder, tamper_first_rrsig};
use dnsdata::dnssec::SigStatus;
use dnsdata::types::{TYPE_A, TYPE_DS, TYPE_NSEC, rr_type_name};
use dnsdata::verifier::{DsSummary, SigCheck, ValidationResult, Verdict, ZoneStep};

const HOUR: i64 = 3600;
const WWW: &str = "www.example.com.";

fn validate_at(c: &Chain, qname: &str, now: i64) -> ValidationResult {
    let v = builder(&c.resolver, c.anchors.clone())
        .clock(move || now)
        .build()
        .expect("verifier");
    block_on(v.validate(qname, TYPE_A)).unwrap_or_else(|e| panic!("validate {qname}: {e}"))
}

fn validate(c: &Chain, qname: &str) -> ValidationResult {
    validate_at(c, qname, NOW)
}

fn json(res: &ValidationResult) -> serde_json::Value {
    serde_json::from_str(&res.to_json()).expect("JSON")
}

// --- answer_test.go ------------------------------------------------------

#[test]
fn answer_carries_the_validated_rrset() {
    let c = Chain::new();
    let res = validate(&c, WWW);
    assert_eq!(res.verdict, Verdict::Secure);
    let a = res.answer.as_ref().expect("answer");
    assert_eq!(
        (a.name.as_str(), a.rr_type, a.records.len()),
        (WWW, TYPE_A, 1)
    );
    let rec = &a.records[0];
    assert_eq!((rec.value.as_str(), rec.ttl), ("192.0.2.10", 300));
    assert_eq!(rec.rdata, [192, 0, 2, 10]);
    assert_eq!(a.signatures.len(), 1, "{:?}", a.signatures);
    let sig = &a.signatures[0];
    assert_eq!((sig.signer.as_str(), sig.algorithm), ("example.com.", 13));
    assert_eq!(sig.key_tag, c.leaf.key.key_tag);
    assert_eq!((sig.inception, sig.expiration), (INCEPTION, EXPIRE));

    let j = json(&res);
    assert_eq!(j["answer"]["records"][0]["rdata"], "wAACCg==");
    let sig_json = &j["answer"]["signatures"][0];
    assert_eq!(sig_json["inception"], "2026-05-31T23:00:00Z");
    assert_eq!(sig_json["expiration"], "2026-06-02T00:00:00Z");
}

#[test]
fn no_answer_unless_secure() {
    let c = Chain::new();
    let cases = [
        ("bogus (expired)", NOW + 48 * HOUR, WWW),
        ("no records", NOW, "missing.example.com."),
    ];
    for (name, now, qname) in cases {
        let res = validate_at(&c, qname, now);
        assert_ne!(res.verdict, Verdict::Secure, "{name}");
        assert!(res.answer.is_none(), "{name}: {:?}", res.answer);
        assert!(!res.to_json().contains("\"answer\""), "{name}");
    }
}

// --- wildcard_test.go ----------------------------------------------------

/// Adds foo.example.com./A synthesised from `*.example.com.` (RRSIG
/// labels 2) and answers foo/A with it plus the NSECs at `nsec_owners`.
fn wildcard_answer(c: &mut Chain, nsec_owners: &[&str]) {
    let synth = "foo.example.com.";
    c.leaf
        .add_wildcard_synthesised(synth, 300, TYPE_A, "192.0.2.99", 2);
    let mut answer = c.leaf.rrset_with_sigs(synth, TYPE_A);
    for owner in nsec_owners {
        answer.extend(c.leaf.rrset_with_sigs(owner, TYPE_NSEC));
    }
    c.resolver.set(synth, TYPE_A, answer);
}

#[test]
fn wildcard_secure() {
    let mut c = Chain::new();
    let apex = "example.com.";
    c.leaf
        .add_signed(apex, 300, TYPE_NSEC, "z.example.com. NS SOA RRSIG NSEC");
    wildcard_answer(&mut c, &[apex]);
    let res = validate(&c, "foo.example.com.");
    let why = format!("bogus at {:?}: {:?}", res.bogus_at, res.bogus_reason);
    assert_eq!(res.verdict, Verdict::Secure, "{why}");
    let w = res.wildcard.as_ref().expect("wildcard");
    assert_eq!(w.source, "*.example.com.");
    assert_eq!(w.closest_encloser, "example.com.");
    assert_eq!(w.next_closer, "foo.example.com.");
    assert!(!w.proof_reason.is_empty());
}

/// Without the NSEC covering the next closer the answer is Bogus
/// (RFC 4035 §5.3.4).
#[test]
fn wildcard_without_the_non_existence_proof_is_bogus() {
    let mut c = Chain::new();
    wildcard_answer(&mut c, &[]);
    let res = validate(&c, "foo.example.com.");
    assert_eq!(res.verdict, Verdict::Bogus);
    assert!(res.wildcard.is_none(), "{:?}", res.wildcard);
}

#[test]
fn plain_answer_has_no_wildcard() {
    let c = Chain::new();
    let res = validate(&c, WWW);
    assert_eq!(res.verdict, Verdict::Secure);
    assert!(res.wildcard.is_none());
}

// --- validity_test.go ----------------------------------------------------

/// The chain is signed from NOW-1h to NOW+24h; a clock outside that
/// window turns Secure into Bogus (RFC 4035 §5.3.1).
#[test]
fn clock_outside_validity_is_bogus() {
    let cases = [
        ("inside window", NOW, Verdict::Secure),
        ("after expiration", NOW + 48 * HOUR, Verdict::Bogus),
        ("before inception", NOW - 48 * HOUR, Verdict::Bogus),
    ];
    for (name, now, want) in cases {
        let res = validate_at(&Chain::new(), WWW, now);
        let why = format!("{:?} at {:?}", res.bogus_reason, res.bogus_at);
        assert_eq!(res.verdict, want, "{name}: {why}");
    }
}

// --- zonestep_test.go / sigcheck_test.go ---------------------------------

/// Each step below the root lists the DS that authorised the descent.
#[test]
fn zone_step_ds_digests() {
    let c = Chain::new();
    let res = validate(&c, WWW);
    for step in &res.chain {
        let tag = match step.zone.as_str() {
            "com." => c.com.key.key_tag,
            "example.com." => c.leaf.key.key_tag,
            _ => {
                assert!(
                    step.ds_digests.is_empty(),
                    "{}: {:?}",
                    step.zone,
                    step.ds_digests
                );
                continue;
            }
        };
        let want = DsSummary {
            key_tag: tag,
            algorithm: 13,
            digest_type: 2,
        };
        assert_eq!(step.ds_digests, [want], "{}", step.zone);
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
    for (status, s) in want {
        assert_eq!(status.as_str(), s);
    }
}

fn step_of<'a>(res: &'a ValidationResult, zone: &str) -> &'a ZoneStep {
    res.chain
        .iter()
        .find(|s| s.zone == zone)
        .unwrap_or_else(|| panic!("no step for {zone} in {:?}", res.chain))
}

/// A step's checks as "name/TYPE=result", in order.
fn sig_summary(step: &ZoneStep) -> String {
    step.signatures
        .iter()
        .map(|s| {
            format!(
                "{}/{}={}",
                s.name,
                rr_type_name(s.rr_type),
                s.result.as_str()
            )
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[test]
fn zone_step_signatures_on_a_secure_chain() {
    let c = Chain::new();
    let res = validate(&c, WWW);
    assert_eq!(res.verdict, Verdict::Secure);
    let want = [
        (".", "./DNSKEY=verified"),
        ("com.", "com./DS=verified com./DNSKEY=verified"),
        (
            "example.com.",
            "example.com./DS=verified example.com./DNSKEY=verified www.example.com./A=verified",
        ),
    ];
    for (zone, w) in want {
        assert_eq!(sig_summary(step_of(&res, zone)), w, "{zone}");
    }
    let a = &step_of(&res, "example.com.").signatures[2];
    let want_a = SigCheck {
        name: WWW.to_string(),
        rr_type: TYPE_A,
        key_tag: c.leaf.key.key_tag,
        algorithm: 13,
        signer: "example.com.".to_string(),
        inception: INCEPTION,
        expiration: EXPIRE,
        result: SigStatus::Verified,
    };
    assert_eq!(a, &want_a);
    let ds = &step_of(&res, "com.").signatures[0];
    assert_eq!((ds.signer.as_str(), ds.key_tag), (".", c.root.key.key_tag));
}

/// An expired second signature over the answer is listed too, and the
/// answer still verifies.
#[test]
fn zone_step_lists_every_rrsig() {
    let mut c = Chain::new();
    let old = NOW - 72 * HOUR;
    c.leaf
        .add_signed_window(WWW, 300, TYPE_A, "192.0.2.10", old, old + 24 * HOUR);
    c.serve(&c.leaf, WWW, TYPE_A);
    let res = validate(&c, WWW);
    assert_eq!(res.verdict, Verdict::Secure);
    let got = sig_summary(step_of(&res, "example.com."));
    assert!(got.contains("www.example.com./A=verified"), "{got}");
    assert!(got.contains("www.example.com./A=expired"), "{got}");
}

/// The zone where validation failed has a step with the failing checks
/// and no `signed_by`.
#[test]
fn zone_step_failing_zone_is_listed() {
    let tamper = |c: &Chain, name: &str, t: u16| {
        let records = tamper_first_rrsig(&c.resolver.get(name, t));
        c.resolver.set(name, t, records);
    };
    let cases: [(&str, i64, &str, &str); 3] = [
        ("invalid DS signature", NOW, "com.", "com./DS=invalid"),
        ("expired root", NOW + 48 * HOUR, ".", "./DNSKEY=expired"),
        (
            "invalid answer signature",
            NOW,
            "example.com.",
            "example.com./DS=verified example.com./DNSKEY=verified www.example.com./A=invalid",
        ),
    ];
    for (name, now, zone, summary) in cases {
        let c = Chain::new();
        match zone {
            "com." => tamper(&c, "com.", TYPE_DS),
            "example.com." => tamper(&c, WWW, TYPE_A),
            _ => {}
        }
        let res = validate_at(&c, WWW, now);
        assert_eq!(res.verdict, Verdict::Bogus, "{name}");
        let last = res.chain.last().expect("a step");
        assert_eq!(
            (last.zone.as_str(), sig_summary(last).as_str()),
            (zone, summary),
            "{name}"
        );
        if zone != "example.com." {
            assert!(last.signed_by.is_none(), "{name}: {:?}", last.signed_by);
        }
    }
}

#[test]
fn zone_step_signatures_json() {
    let c = Chain::new();
    let res = validate(&c, WWW);
    let j = serde_json::to_string(&res.chain[0]).expect("JSON");
    let keys = [
        "\"signatures\":[",
        "\"name\":\".\"",
        "\"rrType\":48",
        "\"keyTag\":",
        "\"algorithm\":13",
        "\"signer\":\".\"",
        "\"inception\":\"",
        "\"expiration\":\"",
        "\"result\":\"verified\"",
    ];
    for key in keys {
        assert!(j.contains(key), "{j} lacks {key}");
    }
}
