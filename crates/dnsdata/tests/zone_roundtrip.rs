//! The shared `testdata/rdata_roundtrip.json`: wire → `rdata_to_string`
//! → `ResourceRecord` → `wire_body` gives back the RDATA, and so does the
//! RFC 3597 generic form of the same octets (dnsdata-go
//! `TestRDataRoundTrip`).

mod common;

use common::{hex, rdata_of, read_testdata, to_hex};
use dnsdata::types::{CLASS_IN, TYPE_AAAA};
use dnsdata::wire::{Builder, format_generic_rdata, rdata_to_string};
use dnsdata::zone::{Registry, ResourceRecord};
use serde::Deserialize;

/// The vectors in the file; each is checked in both forms.
const VECTORS: usize = 46;

#[derive(Deserialize)]
struct Vectors {
    vectors: Vec<Vector>,
}

#[derive(Deserialize)]
struct Vector {
    name: String,
    #[serde(rename = "type")]
    rr_type: u16,
    rdata: String,
}

fn vectors() -> Vec<Vector> {
    let text = read_testdata("rdata_roundtrip.json");
    serde_json::from_str::<Vectors>(&text)
        .expect("rdata_roundtrip.json parses")
        .vectors
}

#[derive(Deserialize)]
struct TextVectors {
    vectors: Vec<TextVector>,
    malformed: Vec<TextVector>,
}

#[derive(Deserialize)]
struct TextVector {
    #[serde(rename = "type")]
    rr_type: u16,
    text: String,
    #[serde(default)]
    rdata: String,
}

/// The shared `testdata/rdata_from_text.json`: values in a spelling that
/// `rdata_to_string` does not write (dnsdata-go `TestWireBody_FromText`).
#[test]
fn values_encode_from_other_spellings() {
    let mut reg = Registry::with_zone_handlers();
    reg.register_dnssec_handlers();
    let text = read_testdata("rdata_from_text.json");
    let parsed: TextVectors = serde_json::from_str(&text).expect("rdata_from_text.json parses");
    assert!(!parsed.vectors.is_empty() && !parsed.malformed.is_empty());
    let record = |v: &TextVector| {
        ResourceRecord::new("example.com.", 300, CLASS_IN, v.rr_type, v.text.as_str())
    };
    for v in &parsed.vectors {
        assert_eq!(to_hex(&rdata_of(&record(v), &reg)), v.rdata, "{}", v.text);
    }
    for v in &parsed.malformed {
        let mut b = Builder::new();
        let written = record(v).wire_body(&reg, &mut b);
        assert!(written.is_err(), "{:?} encodes to {:?}", v.text, b);
    }
}

/// An IPv4-mapped address stays an IPv6 one, spelled as in dnsdata-js.
#[test]
fn an_ipv4_mapped_aaaa_is_presented_as_ipv6() {
    let data = hex("00000000000000000000ffffc0000201");
    let text = rdata_to_string(&data, TYPE_AAAA, &data, 0).expect("AAAA");
    assert_eq!(text, "::ffff:c000:201");
}

fn round_trip(v: &Vector, value: String, reg: &Registry) -> String {
    let rr = ResourceRecord::new("example.com.", 300, CLASS_IN, v.rr_type, value);
    to_hex(&rdata_of(&rr, reg))
}

#[test]
fn rdata_round_trips_through_presentation_and_generic_forms() {
    let mut reg = Registry::with_zone_handlers();
    reg.register_dnssec_handlers();
    let vectors = vectors();
    assert_eq!(vectors.len(), VECTORS);
    for v in vectors {
        let data = hex(&v.rdata);
        let generic = format_generic_rdata(&data);
        assert_eq!(
            round_trip(&v, generic, &reg),
            v.rdata,
            "{} (generic)",
            v.name
        );

        let pres = rdata_to_string(&data, v.rr_type, &data, 0)
            .unwrap_or_else(|e| panic!("{}: rdata_to_string: {e}", v.name));
        assert_eq!(
            round_trip(&v, pres.clone(), &reg),
            v.rdata,
            "{}: {pres:?}",
            v.name
        );
    }
}
