//! Fixed vectors for DNS key records (the shared `testdata/records_01.json`):
//! the key identifiers of public keys (KI) and key matching against a
//! TLSA RRset (MATCH), checked through `zone::Opkey`. The NAME, RECNAME
//! and PIN groups are checked for shape here; the code that reads them
//! comes later.

mod common;

use std::collections::{BTreeMap, HashMap};

use common::{hex, read_testdata, to_hex};
use dnsdata::zone::{Opkey, match_opkey_spki};
use serde::Deserialize;
use serde_json::Value;

/// Vectors per group.
const GROUP_COUNTS: [(&str, usize); 5] = [
    ("KI", 5),
    ("MATCH", 20),
    ("NAME", 7),
    ("RECNAME", 12),
    ("PIN", 41),
];
/// Vectors whose expected value rests on a point the draft leaves open,
/// with the question each carries.
const OPEN_QUESTIONS: [(&str, &str); 1] = [("PIN-25", "name-length")];
/// The PIN forms, as the data names them.
const PIN_FORMS: [&str; 4] = ["issuer", "no-issuer", "unusable", "disregarded"];

#[derive(Deserialize)]
struct Doc {
    keys: HashMap<String, Key>,
    vectors: Vec<Vector>,
}

#[derive(Deserialize)]
struct Key {
    spki_der: String,
    key_identifier: BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct Vector {
    id: String,
    group: String,
    input: Value,
    expected: Value,
    open: Option<Open>,
}

#[derive(Deserialize)]
struct Open {
    question: String,
}

#[derive(Deserialize)]
struct MatchInput {
    key: String,
    rrset: Vec<TlsaRR>,
    verifier_matching_types: Vec<u8>,
}

#[derive(Deserialize)]
struct TlsaRR {
    usage: u8,
    selector: u8,
    mt: u8,
    data: String,
}

fn doc() -> Doc {
    serde_json::from_str(&read_testdata("records_01.json")).expect("records_01.json parses")
}

fn group<'a>(d: &'a Doc, name: &'a str) -> impl Iterator<Item = &'a Vector> {
    d.vectors.iter().filter(move |v| v.group == name)
}

#[test]
fn groups_and_open_markers_are_kept() {
    let d = doc();
    for (name, count) in GROUP_COUNTS {
        assert_eq!(group(&d, name).count(), count, "{name}");
    }
    // No group besides those.
    let total: usize = GROUP_COUNTS.iter().map(|(_, count)| count).sum();
    assert_eq!(d.vectors.len(), total);
    let open: Vec<(&str, &str)> = d
        .vectors
        .iter()
        .filter_map(|v| {
            v.open
                .as_ref()
                .map(|o| (v.id.as_str(), o.question.as_str()))
        })
        .collect();
    assert_eq!(open, OPEN_QUESTIONS);
}

#[test]
fn pin_forms_are_the_known_ones() {
    let d = doc();
    for v in group(&d, "PIN") {
        let forms = v.expected["forms"].as_array().expect("forms");
        assert!(!forms.is_empty(), "{}: no forms", v.id);
        for f in forms {
            let form = f["form"].as_str().expect("form");
            assert!(PIN_FORMS.contains(&form), "{}: {form}", v.id);
        }
    }
}

/// KI: the key identifiers are the SHA-256 (1) and SHA-512 (2) digests
/// of the DER SubjectPublicKeyInfo, as OPKEY matching types 1 and 2
/// carry them.
#[test]
fn key_identifiers_are_spki_digests() {
    let d = doc();
    for v in group(&d, "KI") {
        let key = &d.keys[v.input["key"].as_str().expect("key")];
        assert_eq!(v.expected["spki_der"], key.spki_der.as_str(), "{}", v.id);
        let identifiers: BTreeMap<String, String> =
            serde_json::from_value(v.expected["key_identifier"].clone()).expect("key_identifier");
        assert_eq!(identifiers, key.key_identifier, "{}", v.id);
        assert!(identifiers.keys().eq(["1", "2"]), "{}", v.id);
        let spki = hex(&key.spki_der);
        for (mt, want) in &key.key_identifier {
            let mt: u8 = mt.parse().expect("matching type");
            let k = Opkey::for_spki(mt, &spki).expect("for_spki");
            assert_eq!(
                &to_hex(&k.certificate_association_data),
                want,
                "{} mt {mt}",
                v.id
            );
        }
    }
}

/// MATCH: whether a key is valid against a TLSA RRset read as OPKEY
/// RDATA.
#[test]
fn key_matching_against_tlsa_rrsets() {
    let d = doc();
    for v in group(&d, "MATCH") {
        let input: MatchInput = serde_json::from_value(v.input.clone()).expect("MATCH input");
        let spki = hex(&d.keys[&input.key].spki_der);
        let rrset: Vec<Opkey> = input
            .rrset
            .iter()
            .map(|rr| Opkey {
                usage: rr.usage,
                selector: rr.selector,
                matching_type: rr.mt,
                certificate_association_data: hex(&rr.data),
            })
            .collect();
        let got = match_opkey_spki(&spki, &rrset, &input.verifier_matching_types)
            .unwrap_or_else(|e| panic!("{}: {e}", v.id));
        assert_eq!(got, v.expected["current"], "{}", v.id);
    }
}
