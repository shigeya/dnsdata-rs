//! `testdata/verifier_answers.json` holds the answers of whole resolutions
//! with the outcome each has to have, shared byte for byte with dnsdata-go,
//! which makes it, and dnsdata-js.

mod common;

use common::read_testdata;
use common::signed::{MockResolver, block_on};
use dnsdata::dnssec::{AnchorDs, RootAnchors};
use dnsdata::types::string_to_rr_type;
use dnsdata::verifier::{CutDiscovery, ValidationResult, Verifier};
use dnsdata::zone::ResourceRecord;
use serde::Deserialize;

/// The kinds of cases that the next changes are for.
const TO_COME: [&str; 6] = ["time", "ttl", "nsec", "nsec3", "order", "bitmap"];

#[derive(Deserialize)]
struct File {
    cases: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    name: String,
    /// The clock, in Unix seconds.
    now: i64,
    anchors: Vec<AnchorDs>,
    qname: String,
    qtype: String,
    /// The records of each lookup; any other has none.
    responses: Vec<Answers>,
    want: Want,
}

#[derive(Deserialize)]
struct Answers {
    name: String,
    #[serde(rename = "type")]
    rr_type: String,
    records: Option<Vec<Record>>,
}

#[derive(Deserialize)]
struct Record {
    name: String,
    ttl: u32,
    class: u16,
    #[serde(rename = "type")]
    rr_type: String,
    value: String,
}

/// The outcome. What is absent is not compared, but for the reason code.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Want {
    verdict: String,
    reason_code: Option<String>,
    ttls: Option<Vec<u32>>,
    negative_ttl: Option<u32>,
    negative_reason: Option<String>,
}

fn rr_type(name: &str) -> u16 {
    string_to_rr_type(name).expect("a type")
}

fn validate(case: &Case, mode: CutDiscovery) -> ValidationResult {
    let resolver = MockResolver::default();
    for r in &case.responses {
        let records = r.records.iter().flatten().map(|rec| {
            let rr_type = rr_type(&rec.rr_type);
            ResourceRecord::new(&rec.name, rec.ttl, rec.class, rr_type, &rec.value)
        });
        resolver.set(&r.name, rr_type(&r.rr_type), records.collect());
    }
    let now = case.now;
    let verifier = Verifier::builder()
        .resolver(resolver)
        .trust_anchors(RootAnchors {
            last_updated: String::new(),
            source: "test".to_string(),
            ds: Some(case.anchors.clone()),
            dnskeys: None,
        })
        .clock(move || now)
        .cut_discovery(mode)
        .build()
        .expect("verifier");
    block_on(verifier.validate(&case.qname, rr_type(&case.qtype))).expect("validate")
}

/// What differs between `got` and `want`.
fn differences(got: &ValidationResult, want: &Want) -> Vec<String> {
    let verdict = (
        got.verdict.to_string(),
        got.reason_code.map(|c| c.to_string()),
    );
    let mut out = Vec::new();
    if verdict != (want.verdict.clone(), want.reason_code.clone()) {
        out.push(format!("{verdict:?}"));
    }
    let answer = got.answer.as_ref();
    let ttls = answer.map(|a| a.records.iter().map(|r| r.ttl).collect::<Vec<_>>());
    if want.ttls.is_some() && ttls != want.ttls {
        out.push(format!("TTLs {ttls:?}"));
    }
    let negative_ttl = got.negative_soa.as_ref().map(|s| s.negative_ttl);
    if want.negative_ttl.is_some() && negative_ttl != want.negative_ttl {
        out.push(format!("negative TTL {negative_ttl:?}"));
    }
    if (want.negative_reason.as_ref()).is_some_and(|r| *r != got.negative_reason) {
        out.push(format!("negative reason {:?}", got.negative_reason));
    }
    out
}

#[test]
fn shared_answers_have_their_outcomes() {
    let file: File =
        serde_json::from_str(&read_testdata("verifier_answers.json")).expect("the cases parse");
    assert!(!file.cases.is_empty());
    let mut failed = Vec::new();
    for case in &file.cases {
        if TO_COME.contains(&case.name.split(':').next().unwrap_or_default()) {
            continue;
        }
        for mode in [CutDiscovery::Label, CutDiscovery::Signer] {
            let found = differences(&validate(case, mode), &case.want);
            if !found.is_empty() {
                failed.push(format!("{} ({mode:?}): {}", case.name, found.join(", ")));
            }
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}
