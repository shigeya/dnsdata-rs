//! Helpers shared by the integration tests.

#![allow(dead_code)]

pub mod signed;

use std::any::Any;
use std::path::PathBuf;

use dnsdata::types::CLASS_IN;
use dnsdata::wire::{Builder, domain_name_to_wire, parse_message};
use dnsdata::zone::{RecordHandler, Registry, ResourceRecord};

/// The path of a file under the shared `testdata/`.
pub fn testdata(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata")
        .join(rel)
}

/// The text of a file under the shared `testdata/`.
pub fn read_testdata(rel: &str) -> String {
    let path = testdata(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()))
}

/// Lower-case hex.
pub fn to_hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

/// `rr.wire_body(reg)`: RDLENGTH and RDATA; panics on an error.
pub fn wire_body(rr: &ResourceRecord, reg: &Registry) -> Vec<u8> {
    let mut b = Builder::new();
    rr.wire_body(reg, &mut b)
        .unwrap_or_else(|e| panic!("wire_body({:?}): {e}", rr.value));
    b.into_bytes()
}

/// The RDATA (without RDLENGTH) `rr` writes, checking that RDLENGTH
/// matches.
pub fn rdata_of(rr: &ResourceRecord, reg: &Registry) -> Vec<u8> {
    let out = wire_body(rr, reg);
    assert!(out.len() >= 2, "wire_body({:?}) wrote {out:?}", rr.value);
    let n = usize::from(u16::from_be_bytes([out[0], out[1]]));
    assert_eq!(n, out.len() - 2, "RDLENGTH of {:?}", rr.value);
    out[2..].to_vec()
}

/// The handler `reg` builds for `r`, downcast to `T`; panics when there
/// is none or it has another type.
pub fn handler<T: Any + Clone>(r: &ResourceRecord, reg: &Registry) -> T {
    let h = r
        .handler(reg)
        .unwrap_or_else(|| panic!("no handler for {:?}", r.value));
    h.as_any()
        .downcast_ref::<T>()
        .unwrap_or_else(|| panic!("handler of {:?} has another type: {h:?}", r.value))
        .clone()
}

/// What `h` writes: RDLENGTH and RDATA; panics on an error.
pub fn handler_body(h: &dyn RecordHandler) -> Vec<u8> {
    let mut b = Builder::new();
    h.wire_body(&mut b).expect("wire_body");
    b.into_bytes()
}

/// Decodes a hex string; panics on malformed input (test data only).
pub fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length: {s}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digit"))
        .collect()
}

/// A minimal response: one question and one answer of the given type and
/// RDATA (dnsdata-go `buildResponseAH`).
pub fn build_response(
    qname: &str,
    qtype: u16,
    ans_name: &str,
    ans_type: u16,
    ttl: u32,
    rdata: &[u8],
) -> Vec<u8> {
    let mut b = Builder::new();
    b.append_u16(0x4242); // ID
    b.append_u16(0x8180); // flags: QR=1, RD=1, RA=1
    b.append_u16(1); // QDCOUNT
    b.append_u16(1); // ANCOUNT
    b.append_u16(0); // NSCOUNT
    b.append_u16(0); // ARCOUNT
    b.append_bytes(&domain_name_to_wire(qname).expect("qname"));
    b.append_u16(qtype);
    b.append_u16(CLASS_IN);
    b.append_bytes(&domain_name_to_wire(ans_name).expect("answer name"));
    b.append_u16(ans_type);
    b.append_u16(CLASS_IN);
    b.append_u32(ttl);
    b.append_u16(u16::try_from(rdata.len()).expect("rdata length"));
    b.append_bytes(rdata);
    b.into_bytes()
}

/// `rdata` as the answer of a synthetic response for `x.`, with the
/// offset of the RDATA in it (dnsdata-go `rrInMessage`).
pub fn rr_in_message(rr_type: u16, rdata: &[u8]) -> (Vec<u8>, usize) {
    let msg = build_response("x.", rr_type, "x.", rr_type, 60, rdata);
    let start = parse_message(&msg).expect("parse").answer[0].rdata_start;
    (msg, start)
}
