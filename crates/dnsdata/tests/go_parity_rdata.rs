//! Presentation strings compared with dnsdata-go, octet for octet.
//!
//! `tests/data/go_rdata_presentation.json` is the output of dnsdata-go
//! `wire.RDataToString` for every vector in `testdata/rdata_roundtrip.json`
//! and some extra cases (IPv6 text, UTF-8 edge cases, malformed RDATA).
//! Each RDATA is presented on its own, as the whole message.

mod common;

use std::path::PathBuf;

use common::hex;
use dnsdata::wire::rdata_to_string;
use serde::Deserialize;

#[derive(Deserialize)]
struct GoResult {
    name: String,
    #[serde(rename = "type")]
    rr_type: u16,
    rdata: String,
    presentation: String,
    error: bool,
}

fn go_results() -> Vec<GoResult> {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data/go_rdata_presentation.json");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    serde_json::from_str(&text).expect("golden file parses")
}

#[test]
fn rdata_presentation_matches_go() {
    let results = go_results();
    assert!(
        results.len() > 40,
        "golden file has {} entries",
        results.len()
    );
    let mut mismatches = Vec::new();
    for r in &results {
        let rdata = hex(&r.rdata);
        let got = rdata_to_string(&rdata, r.rr_type, &rdata, 0);
        let same = match (&got, r.error) {
            (Ok(s), false) => *s == r.presentation,
            (Err(_), true) => true,
            _ => false,
        };
        if !same {
            mismatches.push(format!(
                "{}: rust {got:?}, go {:?} (error={})",
                r.name, r.presentation, r.error
            ));
        }
    }
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}
