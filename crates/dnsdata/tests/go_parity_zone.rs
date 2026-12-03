//! The zone handlers and the strict reader compared with dnsdata-go.
//!
//! `tests/data/go_zone_handlers.json` holds what dnsdata-go makes of a
//! set of presentation-form values (whether a handler parses it, and the
//! `WireBody` octets or an error) and of a set of master-file texts
//! (`ReadStringStrict`: the records, or the line and kind of the error).

mod common;

use std::path::PathBuf;

use common::to_hex;
use dnsdata::types::CLASS_IN;
use dnsdata::wire::Builder;
use dnsdata::zone::{Registry, ResourceRecord, Zone};
use serde::Deserialize;

#[derive(Deserialize)]
struct Golden {
    handlers: Vec<HandlerResult>,
    strict: Vec<StrictResult>,
}

#[derive(Deserialize)]
struct HandlerResult {
    name: String,
    #[serde(rename = "type")]
    rr_type: u16,
    value: String,
    handler: bool,
    wire: String,
    error: bool,
}

#[derive(Deserialize)]
struct StrictResult {
    name: String,
    text: String,
    ok: bool,
    line: usize,
    presentation: bool,
    rdata: bool,
    records: Vec<Record>,
}

#[derive(Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Record {
    label: String,
    #[serde(rename = "type")]
    rr_type: u16,
    value: String,
    ttl: u32,
    class: u16,
}

fn golden() -> Golden {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data/go_zone_handlers.json");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    serde_json::from_str(&text).expect("golden file parses")
}

fn registry() -> Registry {
    let mut reg = Registry::with_zone_handlers();
    reg.register_dnssec_handlers();
    reg
}

/// What Rust makes of one handler case, in the golden file's terms.
fn run_handler(reg: &Registry, c: &HandlerResult) -> (bool, String, bool) {
    let rr = ResourceRecord::new("x.example.", 300, CLASS_IN, c.rr_type, c.value.clone());
    let handler = rr.handler(reg).is_some();
    let mut b = Builder::new();
    match rr.wire_body(reg, &mut b) {
        Ok(()) => (handler, to_hex(b.as_bytes()), false),
        Err(_) => (handler, String::new(), true),
    }
}

#[test]
fn handlers_match_go() {
    let reg = registry();
    let cases = golden().handlers;
    assert!(cases.len() > 90, "golden file has {} cases", cases.len());
    let mismatches: Vec<String> = cases
        .iter()
        .filter_map(|c| {
            let got = run_handler(&reg, c);
            let want = (c.handler, c.wire.clone(), c.error);
            (got != want).then(|| format!("{}: rust {got:?}, go {want:?}", c.name))
        })
        .collect();
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

/// What Rust makes of one strict case, in the golden file's terms.
fn run_strict(reg: &Registry, text: &str) -> (bool, usize, bool, bool, Vec<Record>) {
    let mut z = Zone::new();
    match z.read_string_strict(text, reg) {
        Err(e) => (
            false,
            e.line,
            e.is_presentation_format(),
            e.is_rdata_format(),
            vec![],
        ),
        Ok(()) => {
            let mut records: Vec<Record> = z
                .all_records()
                .map(|rr| Record {
                    label: rr.label.clone(),
                    rr_type: rr.rr_type,
                    value: rr.value.clone(),
                    ttl: rr.ttl,
                    class: rr.class,
                })
                .collect();
            records.sort();
            (true, 0, false, false, records)
        }
    }
}

#[test]
fn strict_reader_matches_go() {
    let reg = registry();
    let cases = golden().strict;
    assert!(cases.len() > 30, "golden file has {} cases", cases.len());
    let mismatches: Vec<String> = cases
        .into_iter()
        .filter_map(|c| {
            let got = run_strict(&reg, &c.text);
            let mut records = c.records;
            records.sort();
            let want = (c.ok, c.line, c.presentation, c.rdata, records);
            (got != want).then(|| format!("{}:\n rust {got:?}\n go   {want:?}", c.name))
        })
        .collect();
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}
