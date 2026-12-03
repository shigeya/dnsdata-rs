//! The shared `testdata/rdata_roundtrip.json`: wire → `rdata_to_string`
//! → `ResourceRecord` → `wire_body` gives back the RDATA, and so does the
//! RFC 3597 generic form of the same octets (dnsdata-go
//! `TestRDataRoundTrip`).

mod common;

use common::{hex, rdata_of, read_testdata, to_hex};
use dnsdata::types::{self, CLASS_IN};
use dnsdata::wire::{format_generic_rdata, rdata_to_string};
use dnsdata::zone::{Registry, ResourceRecord};
use serde::Deserialize;

/// Types whose presentation form needs a handler this crate does not
/// have yet: the DNSSEC types (the `dnssec` module) and the extended
/// zone types. Their generic form is still checked.
const TYPES_WITHOUT_HANDLER: [u16; 13] = [
    types::TYPE_DNSKEY,
    types::TYPE_CDNSKEY,
    types::TYPE_DS,
    types::TYPE_CDS,
    types::TYPE_RRSIG,
    types::TYPE_NSEC,
    types::TYPE_NSEC3,
    types::TYPE_NSEC3PARAM,
    types::TYPE_SSHFP,
    types::TYPE_OPENPGPKEY,
    types::TYPE_URI,
    types::TYPE_HINFO,
    types::TYPE_EUI48,
];
/// The vectors whose presentation form is checked now (all but the
/// types above).
const PRESENTATION_CHECKED: usize = 26;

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

fn round_trip(v: &Vector, value: String, reg: &Registry) -> String {
    let rr = ResourceRecord::new("example.com.", 300, CLASS_IN, v.rr_type, value);
    to_hex(&rdata_of(&rr, reg))
}

#[test]
fn rdata_round_trips_through_presentation_and_generic_forms() {
    let reg = Registry::with_zone_handlers();
    let mut presentation_checked = 0;
    for v in vectors() {
        let data = hex(&v.rdata);
        let generic = format_generic_rdata(&data);
        assert_eq!(
            round_trip(&v, generic, &reg),
            v.rdata,
            "{} (generic)",
            v.name
        );

        if TYPES_WITHOUT_HANDLER.contains(&v.rr_type) {
            continue;
        }
        let pres = rdata_to_string(&data, v.rr_type, &data, 0)
            .unwrap_or_else(|e| panic!("{}: rdata_to_string: {e}", v.name));
        assert_eq!(
            round_trip(&v, pres.clone(), &reg),
            v.rdata,
            "{}: {pres:?}",
            v.name
        );
        presentation_checked += 1;
    }
    assert_eq!(presentation_checked, PRESENTATION_CHECKED);
}
