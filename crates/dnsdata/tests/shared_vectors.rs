//! The shared test vectors (byte-identical copies of dnsdata-go's
//! `testdata/`) are present and well formed. Later tests consume them.

use std::path::PathBuf;

use serde::Deserialize;

const EXPECTED_SIGNED_CASES: usize = 11;
const VERDICTS: [&str; 6] = [
    "secure",
    "secure-nodata",
    "secure-nxdomain",
    "insecure",
    "bogus",
    "indeterminate",
];

#[derive(Deserialize)]
struct SignedCases {
    cases: Vec<SignedCase>,
}

#[derive(Deserialize)]
struct SignedCase {
    qname: String,
    qtype: u16,
    clock: String,
    verdict: String,
    /// The Result's reasonCode the case expects, when given.
    #[serde(rename = "reasonCode")]
    reason_code: Option<String>,
}

#[derive(Deserialize)]
struct RoundTrip {
    vectors: Vec<RoundTripVector>,
}

#[derive(Deserialize)]
struct RoundTripVector {
    name: String,
    #[serde(rename = "type")]
    rr_type: u16,
    rdata: String,
}

fn testdata(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata")
        .join(rel)
}

fn read(rel: &str) -> String {
    let path = testdata(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()))
}

#[test]
fn signed_cases_are_well_formed() {
    // Arrange
    let text = read("signed/cases.json");

    // Act
    let parsed: SignedCases = serde_json::from_str(&text).expect("cases.json parses");

    // Assert
    assert_eq!(parsed.cases.len(), EXPECTED_SIGNED_CASES);
    for case in &parsed.cases {
        assert!(
            case.qname.ends_with('.'),
            "qname not absolute: {}",
            case.qname
        );
        assert_ne!(case.qtype, 0, "qtype 0 in {}", case.qname);
        assert!(case.clock.ends_with('Z'), "clock not UTC: {}", case.clock);
        assert!(
            VERDICTS.contains(&case.verdict.as_str()),
            "unknown verdict {}",
            case.verdict
        );
        if let Some(code) = &case.reason_code {
            assert!(
                !code.is_empty() && code.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'),
                "reasonCode {code:?} in {}",
                case.qname
            );
        }
    }
}

#[test]
fn rdata_roundtrip_vectors_are_hex() {
    // Arrange
    let text = read("rdata_roundtrip.json");

    // Act
    let parsed: RoundTrip = serde_json::from_str(&text).expect("rdata_roundtrip.json parses");

    // Assert
    assert!(!parsed.vectors.is_empty());
    for v in &parsed.vectors {
        assert_ne!(v.rr_type, 0, "type 0 in {}", v.name);
        assert_eq!(v.rdata.len() % 2, 0, "odd hex length in {}", v.name);
        assert!(
            v.rdata.bytes().all(|b| b.is_ascii_hexdigit()),
            "non-hex rdata in {}",
            v.name
        );
    }
}

#[test]
fn signed_zone_files_are_present() {
    for rel in [
        "signed/root.zone",
        "signed/test.zone",
        "signed/example.test.zone",
        "signed/root-anchors.json",
        "bind/case.example.zone",
    ] {
        assert!(!read(rel).is_empty(), "{rel} is empty");
    }
}
