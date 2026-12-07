//! The verifier compared with dnsdata-go's `verifier`.
//!
//! `tests/data/go_verifier_results.json` holds the resolver/memory test
//! hierarchy (fake root, `test.`, `example.test.`) as dnsdata-go's signer
//! signed it, whole and broken on purpose (a DS for the wrong key or with
//! an unknown algorithm, a tampered or missing RRSIG, the DNSKEY RRset
//! removed, the NSEC / NSEC3 chain removed, signatures expired or not yet
//! valid, anchors for another key, a CNAME loop and a chain longer than
//! the hop limit), and for each query the Result dnsdata-go's verifier
//! gave at a fixed clock.
//!
//! Every case must give the same verdict, the same error-or-not, and the
//! same Result JSON byte for byte: reason codes, the chain, the evidence
//! and the answer included.

mod common;

use std::path::PathBuf;

use common::signed::block_on;
use dnsdata::dnssec::RootAnchors;
use dnsdata::resolver::memory::Authority;
use dnsdata::verifier::{CutDiscovery, Verifier};
use dnsdata::zone::{Registry, Zone};
use serde::Deserialize;

#[derive(Deserialize)]
struct Golden {
    scenarios: Vec<Scenario>,
}

#[derive(Deserialize)]
struct Scenario {
    name: String,
    anchors: RootAnchors,
    zones: Vec<ZoneText>,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
struct ZoneText {
    apex: String,
    text: String,
}

#[derive(Deserialize)]
struct Case {
    qname: String,
    qtype: u16,
    clock: i64,
    /// `"signer"` for a case validated with `CutDiscovery::Signer`.
    #[serde(default, rename = "cutDiscovery")]
    cut_discovery: String,
    verdict: String,
    error: bool,
    result: String,
}

/// What this crate gives for one case.
struct Outcome {
    verdict: String,
    error: bool,
    result: String,
}

fn golden() -> Golden {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data/go_verifier_results.json");
    let text = std::fs::read_to_string(&path).expect("read go_verifier_results.json");
    serde_json::from_str(&text).expect("parse go_verifier_results.json")
}

fn registry() -> Registry {
    let mut reg = Registry::with_zone_handlers();
    reg.register_dnssec_handlers();
    reg
}

fn authority(zones: &[(String, Zone)]) -> Authority {
    zones
        .iter()
        .fold(Authority::builder(), |b, (apex, z)| b.zone(apex, z))
        .build()
        .expect("build authority")
}

fn read_zones(sc: &Scenario) -> Vec<(String, Zone)> {
    sc.zones
        .iter()
        .map(|zt| {
            let mut z = Zone::new();
            z.read_string_strict(&zt.text, &registry())
                .unwrap_or_else(|e| panic!("{}: zone {}: {e}", sc.name, zt.apex));
            (zt.apex.clone(), z)
        })
        .collect()
}

fn run_case(zones: &[(String, Zone)], anchors: &RootAnchors, c: &Case) -> Outcome {
    let clock = c.clock;
    let cuts = match c.cut_discovery.as_str() {
        "" => CutDiscovery::Label,
        "signer" => CutDiscovery::Signer,
        other => panic!("{}: unknown cutDiscovery {other:?}", c.qname),
    };
    let v = Verifier::builder()
        .resolver(authority(zones))
        .trust_anchors(anchors.clone())
        .clock(move || clock)
        .cut_discovery(cuts)
        .build()
        .expect("build verifier");
    match block_on(v.validate(&c.qname, c.qtype)) {
        Ok(res) => Outcome {
            verdict: res.verdict.as_str().to_string(),
            error: false,
            result: res.to_json(),
        },
        Err(e) => {
            let res = e.result.unwrap_or_else(|| {
                panic!(
                    "{} {}: error without a result: {}",
                    c.qname, c.qtype, e.error
                )
            });
            Outcome {
                verdict: res.verdict.as_str().to_string(),
                error: true,
                result: res.to_json(),
            }
        }
    }
}

#[test]
fn results_match_go() {
    let golden = golden();
    let mut diffs = Vec::new();
    let mut cases = 0;
    for sc in &golden.scenarios {
        let zones = read_zones(sc);
        for c in &sc.cases {
            cases += 1;
            let got = run_case(&zones, &sc.anchors, c);
            if got.verdict != c.verdict || got.error != c.error || got.result != c.result {
                diffs.push(format!(
                    "{} {} {} @{}:\n  go   {} error={} {}\n  rs   {} error={} {}",
                    sc.name,
                    c.qname,
                    c.qtype,
                    c.clock,
                    c.verdict,
                    c.error,
                    c.result,
                    got.verdict,
                    got.error,
                    got.result
                ));
            }
        }
    }
    assert!(cases > 0, "no cases in the golden file");
    assert!(
        diffs.is_empty(),
        "{} of {cases} cases differ from Go:\n{}",
        diffs.len(),
        diffs.join("\n")
    );
}

/// The golden file covers each failure it is meant to: a guard against
/// regenerating it from a hierarchy that no longer breaks as intended.
#[test]
fn golden_covers_the_reason_codes() {
    let golden = golden();
    let mut seen = std::collections::BTreeSet::new();
    for sc in &golden.scenarios {
        for c in &sc.cases {
            let v: serde_json::Value = serde_json::from_str(&c.result).expect("result JSON");
            if let Some(code) = v.get("reasonCode").and_then(|c| c.as_str()) {
                seen.insert(code.to_string());
            }
        }
    }
    for code in [
        "no-ds",
        "opt-out",
        "ds-unsupported",
        "no-dnskey",
        "trust-anchor-mismatch",
        "ds-mismatch",
        "no-rrsig",
        "no-matching-key",
        "sig-invalid",
        "sig-expired",
        "sig-not-yet-valid",
        "alias-loop",
        "alias-limit",
        "alias-target-invalid",
        "wildcard-proof-missing",
    ] {
        assert!(
            seen.contains(code),
            "no case with reason code {code}; seen {seen:?}"
        );
    }
}
