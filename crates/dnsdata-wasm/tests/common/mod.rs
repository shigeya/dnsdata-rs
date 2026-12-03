//! What the wasm32 tests share: the shared signed vectors served by the
//! in-memory authority, as DNS messages.
#![allow(dead_code)]

use dnsdata::dnssec::Zone;
use dnsdata::resolver::Response;
use dnsdata::resolver::memory::Authority;
use dnsdata::types::CLASS_IN;
use dnsdata::wire::Builder;
use dnsdata::zone::{Registry, ResourceRecord};
use serde::Deserialize;

pub const ROOT: &str = include_str!("../../../../testdata/signed/root.zone");
pub const TLD: &str = include_str!("../../../../testdata/signed/test.zone");
pub const LEAF: &str = include_str!("../../../../testdata/signed/example.test.zone");
pub const ANCHORS: &str = include_str!("../../../../testdata/signed/root-anchors.json");
pub const CASES: &str = include_str!("../../../../testdata/signed/cases.json");
/// QR and AA.
const HEADER_FLAGS: u16 = 0x8400;
const RESPONSE_ID: u16 = 0x4242;

#[derive(Deserialize)]
pub struct Case {
    pub qname: String,
    pub qtype: u16,
    pub clock: String,
    pub verdict: String,
}

#[derive(Deserialize)]
pub struct Cases {
    pub cases: Vec<Case>,
}

pub fn cases() -> Vec<Case> {
    serde_json::from_str::<Cases>(CASES).expect("cases").cases
}

fn registry() -> Registry {
    let mut reg = Registry::with_zone_handlers();
    reg.register_dnssec_handlers();
    reg
}

fn zone(text: &str) -> Zone {
    let mut z = Zone::with_registry(registry());
    z.read_string(text);
    z
}

pub fn authority() -> Authority {
    Authority::builder()
        .zone(".", &zone(ROOT))
        .zone("test.", &zone(TLD))
        .zone("example.test.", &zone(LEAF))
        .build()
        .expect("authority")
}

/// `resp` as the DNS message an authoritative server would send.
pub fn encode(resp: &Response, qname: &str, qtype: u16) -> Vec<u8> {
    let reg = registry();
    let count = u16::try_from(resp.records.len()).expect("count");
    let mut b = Builder::new();
    for v in [
        RESPONSE_ID,
        HEADER_FLAGS | u16::from(resp.rcode),
        1,
        count,
        0,
        0,
    ] {
        b.append_u16(v);
    }
    let question = ResourceRecord::new(qname, 0, CLASS_IN, qtype, "");
    question.wire_header(&mut b).expect("question");
    for rr in &resp.records {
        rr.wire_header(&mut b).expect("header");
        b.append_u32(rr.ttl);
        rr.wire_body(&reg, &mut b).expect("body");
    }
    b.into_bytes()
}
