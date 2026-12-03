//! The shared RDATA bounds vectors (`testdata/rdata_bounds.json`, a
//! byte-identical copy of dnsdata-go's): a name in RDATA that runs past
//! the end of the RDATA, and RDATA that does not lie within the message,
//! are RDATA errors; valid names that leave the RDATA through a
//! compression pointer are not.

mod common;

use std::path::PathBuf;

use common::hex;
use dnsdata::wire::{Error, rdata_to_string};
use serde::Deserialize;

#[derive(Deserialize)]
struct BoundsFile {
    vectors: Vec<BoundsVector>,
}

#[derive(Deserialize)]
struct BoundsVector {
    name: String,
    #[serde(rename = "type")]
    rr_type: u16,
    message: String,
    rdata: String,
    rdata_start: usize,
    presentation: Option<String>,
    error: bool,
}

fn vectors() -> Vec<BoundsVector> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/rdata_bounds.json");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    let file: BoundsFile = serde_json::from_str(&text).expect("rdata_bounds.json parses");
    file.vectors
}

#[test]
fn rdata_bounds_vectors() {
    let vectors = vectors();
    assert!(!vectors.is_empty());
    for v in &vectors {
        let msg = hex(&v.message);
        let rdata = hex(&v.rdata);
        let got = rdata_to_string(&msg, v.rr_type, &rdata, v.rdata_start);
        if v.error {
            assert!(matches!(got, Err(Error::RData(_))), "{}: {got:?}", v.name);
        } else {
            assert_eq!(got.as_deref().ok(), v.presentation.as_deref(), "{}", v.name);
        }
    }
}
