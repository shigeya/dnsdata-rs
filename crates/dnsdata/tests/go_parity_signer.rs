//! `dnssec::signer` compared with dnsdata-go's `dnssec/signer`.
//!
//! `tests/data/go_signer.json` holds what dnsdata-go makes of fixed keys
//! (BIND private-key text, as Ed25519 seeds, ECDSA scalars and one RSA
//! key): the DNSKEY value and key tag, the DS digests, the trust anchors,
//! the NSEC and NSEC3 chains of fixed zones, and those zones signed with
//! a fixed validity window.
//!
//! Every field must match byte for byte, signatures included for Ed25519
//! and RSA. dnsdata-go signs ECDSA with random nonces and this crate with
//! RFC 6979 ones, so an ECDSA RRSIG is compared without its signature,
//! and the signature is checked by verifying it.

use std::path::PathBuf;
use std::sync::Arc;

use dnsdata::dnssec::signer::{self, Key, Nsec3Options, Options};
use dnsdata::dnssec::{self, AnchorDs, KeyVerifyMode, Rrsig};
use dnsdata::types::{ALGO_ECDSAP256SHA256, ALGO_ECDSAP384SHA384, TYPE_RRSIG, rr_type_name};
use dnsdata::zone::{Registry, ResourceRecord, Zone};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Golden {
    inception: i64,
    expiration: i64,
    keys: Vec<GoKey>,
    zones: std::collections::HashMap<String, String>,
    chains: Vec<ChainCase>,
    signed: Vec<SignCase>,
    anchors: Anchors,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GoKey {
    name: String,
    owner: String,
    flags: u16,
    algorithm: u8,
    bind: String,
    pkcs8: String,
    dnskey: String,
    key_tag: u16,
    ds1_error: bool,
    ds2: String,
    ds4: String,
    anchor2: String,
    anchor4: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Nsec3Spec {
    iterations: u16,
    salt: String,
    opt_out: bool,
}

#[derive(Deserialize, Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Record {
    label: String,
    #[serde(rename = "type")]
    rr_type: u16,
    value: String,
    ttl: u32,
    class: u16,
}

#[derive(Deserialize)]
struct ChainCase {
    name: String,
    zone: String,
    apex: String,
    ttl: u32,
    nsec3: Option<Nsec3Spec>,
    records: Vec<Record>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SignCase {
    name: String,
    zone: String,
    apex: String,
    keys: Vec<String>,
    #[serde(rename = "dnskeyTTL")]
    dnskey_ttl: u32,
    #[serde(rename = "nsecTTL")]
    nsec_ttl: u32,
    nsec3: Option<Nsec3Spec>,
    records: Vec<Record>,
}

#[derive(Deserialize)]
struct Anchors {
    keys: Vec<String>,
    ds: Vec<AnchorDs>,
}

fn golden() -> Golden {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data/go_signer.json");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    serde_json::from_str(&text).expect("golden file parses")
}

fn registry() -> Registry {
    let mut reg = Registry::with_zone_handlers();
    reg.register_dnssec_handlers();
    reg
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digit"))
        .collect()
}

fn nsec3_options(spec: &Nsec3Spec) -> Nsec3Options {
    Nsec3Options {
        iterations: spec.iterations,
        salt: hex(&spec.salt),
        opt_out: spec.opt_out,
    }
}

fn load_key(k: &GoKey) -> Key {
    signer::parse_bind_private(&k.owner, k.flags, k.bind.as_bytes())
        .unwrap_or_else(|e| panic!("{}: {e}", k.name))
}

fn key_by_name<'a>(g: &'a Golden, name: &str) -> &'a GoKey {
    g.keys
        .iter()
        .find(|k| k.name == name)
        .unwrap_or_else(|| panic!("no key {name}"))
}

fn read_zone(text: &str) -> Zone {
    let mut z = Zone::new();
    z.read_string_strict(text, &registry()).expect("zone");
    z
}

fn record(rr: &ResourceRecord) -> Record {
    Record {
        label: rr.label.clone(),
        rr_type: rr.rr_type,
        value: rr.value.clone(),
        ttl: rr.ttl,
        class: rr.class,
    }
}

#[test]
fn keys_match_go() {
    let g = golden();
    assert!(g.keys.len() >= 10, "golden file has {} keys", g.keys.len());
    for k in &g.keys {
        let key = load_key(k);
        assert_eq!(key.algorithm(), k.algorithm, "{}", k.name);
        assert_eq!(key.dnskey_value(), k.dnskey, "{}: DNSKEY", k.name);
        assert_eq!(key.key_tag(), k.key_tag, "{}: key tag", k.name);
        assert_eq!(key.ds(1).is_err(), k.ds1_error, "{}: DS SHA-1", k.name);
        assert_eq!(key.ds(2).unwrap(), k.ds2, "{}: DS SHA-256", k.name);
        assert_eq!(key.ds(4).unwrap(), k.ds4, "{}: DS SHA-384", k.name);
        assert_eq!(key.anchor_ds(2).unwrap().digest, k.anchor2, "{}", k.name);
        assert_eq!(key.anchor_ds(4).unwrap().digest, k.anchor4, "{}", k.name);
        // dnsdata-go's PKCS #8 output loads to the same key.
        let from_go = signer::parse_pkcs8_pem(&k.owner, k.flags, k.algorithm, k.pkcs8.as_bytes())
            .unwrap_or_else(|e| panic!("{}: Go PKCS#8: {e}", k.name));
        assert_eq!(from_go.dnskey_value(), k.dnskey, "{}: Go PKCS#8", k.name);
        let ours = key.pkcs8_pem().unwrap();
        let back =
            signer::parse_pkcs8_pem(&k.owner, k.flags, k.algorithm, ours.as_bytes()).unwrap();
        assert_eq!(
            back.dnskey_value(),
            k.dnskey,
            "{}: PKCS#8 round trip",
            k.name
        );
    }
}

#[test]
fn chains_match_go() {
    let g = golden();
    assert!(
        g.chains.len() >= 8,
        "golden file has {} chains",
        g.chains.len()
    );
    for c in &g.chains {
        let z = read_zone(&g.zones[&c.zone]);
        let built = match &c.nsec3 {
            None => signer::build_nsec(&z, &c.apex, c.ttl),
            Some(spec) => signer::build_nsec3(&z, &c.apex, c.ttl, &nsec3_options(spec)),
        }
        .unwrap_or_else(|e| panic!("{}: {e}", c.name));
        let got: Vec<Record> = built.iter().map(record).collect();
        assert_eq!(got, c.records, "{}", c.name);
    }
}

/// An RRSIG's value without its signature when the signature is ECDSA
/// (random in dnsdata-go), else the value as it is.
fn comparable(r: &Record) -> Record {
    if r.rr_type != TYPE_RRSIG {
        return r.clone();
    }
    let sig = Rrsig::parse(&r.value).expect("RRSIG");
    if !matches!(sig.algorithm, ALGO_ECDSAP256SHA256 | ALGO_ECDSAP384SHA384) {
        return r.clone();
    }
    let without = r.value.rsplit_once(' ').map_or("", |(head, _)| head);
    Record {
        value: format!("{without} <ECDSA signature>"),
        ..r.clone()
    }
}

/// Every RRSIG in `signed` verifies under the zone's own DNSKEYs at a
/// time inside the window; returns how many there are.
fn verify_all_rrsigs(signed: &Zone, now: i64, name: &str) -> usize {
    let mut dz = dnssec::Zone::with_registry(registry());
    for rr in signed.all_records() {
        dz.add_rr(rr.clone());
    }
    dz.set_clock(Some(Arc::new(move || now)));
    let mut count = 0;
    for rr in signed.all_records().filter(|rr| rr.rr_type == TYPE_RRSIG) {
        let sig = Rrsig::parse(&rr.value).expect("RRSIG");
        let ok = dz.verify_rrsig(&rr.label, sig.type_covered, &sig, KeyVerifyMode::None);
        assert_eq!(
            ok,
            Ok(true),
            "{name}: RRSIG {}/{} did not verify",
            rr.label,
            rr_type_name(sig.type_covered)
        );
        count += 1;
    }
    count
}

#[test]
fn signed_zones_match_go() {
    let g = golden();
    assert!(
        g.signed.len() >= 10,
        "golden file has {} cases",
        g.signed.len()
    );
    let reg = registry();
    let now = (g.inception + g.expiration) / 2;
    for c in &g.signed {
        let keys: Vec<Key> = c
            .keys
            .iter()
            .map(|n| load_key(key_by_name(&g, n)))
            .collect();
        let opts = Options {
            dnskey_ttl: c.dnskey_ttl,
            nsec_ttl: c.nsec_ttl,
            nsec3: c.nsec3.as_ref().map(nsec3_options),
            ..Options::new(g.inception, g.expiration)
        };
        let signed = signer::sign_zone(&read_zone(&g.zones[&c.zone]), &c.apex, &keys, &opts)
            .unwrap_or_else(|e| panic!("{}: {e}", c.name));
        let ours: Vec<Record> = signed
            .records_canonical(&reg)
            .expect("canonical")
            .into_iter()
            .map(record)
            .collect();
        let has_ecdsa = keys
            .iter()
            .any(|k| matches!(k.algorithm(), ALGO_ECDSAP256SHA256 | ALGO_ECDSAP384SHA384));
        if !has_ecdsa {
            // Deterministic signatures: the whole zone, in order.
            assert_eq!(ours, c.records, "{}", c.name);
        }
        let mut a: Vec<Record> = ours.iter().map(comparable).collect();
        let mut b: Vec<Record> = c.records.iter().map(comparable).collect();
        a.sort();
        b.sort();
        assert_eq!(a, b, "{}", c.name);
        let sigs = verify_all_rrsigs(&signed, now, &c.name);
        let go_sigs = c.records.iter().filter(|r| r.rr_type == TYPE_RRSIG).count();
        assert_eq!(sigs, go_sigs, "{}: RRSIG count", c.name);
    }
}

#[test]
fn root_anchors_match_go() {
    let g = golden();
    let keys: Vec<Key> = g
        .anchors
        .keys
        .iter()
        .map(|n| load_key(key_by_name(&g, n)))
        .collect();
    let anchors = signer::root_anchors(&keys).expect("anchors");
    assert_eq!(anchors.ds.as_deref(), Some(g.anchors.ds.as_slice()));
    assert_eq!(anchors.source, "dnsdata-rs/dnssec/signer");
}
