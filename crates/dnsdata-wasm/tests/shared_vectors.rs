//! The shared signed vectors (`testdata/signed/cases.json`), validated
//! from the in-memory authority: natively as a plain test, and on
//! wasm32 with wasm-bindgen-test, so the validator gives the same
//! verdicts in both. The files are embedded, since a wasm test has no
//! file system.

use std::pin::pin;
use std::task::{Context, Poll, Waker};

use dnsdata::dnssec::{Zone, read_anchors};
use dnsdata::resolver::memory::Authority;
use dnsdata::verifier::Verifier;
use dnsdata::zone::Registry;
use serde::Deserialize;
#[cfg(target_arch = "wasm32")]
use wasm_bindgen_test::wasm_bindgen_test;

const ROOT: &str = include_str!("../../../testdata/signed/root.zone");
const TLD: &str = include_str!("../../../testdata/signed/test.zone");
const LEAF: &str = include_str!("../../../testdata/signed/example.test.zone");
const ANCHORS: &str = include_str!("../../../testdata/signed/root-anchors.json");
const CASES: &str = include_str!("../../../testdata/signed/cases.json");

#[derive(Deserialize)]
struct Case {
    qname: String,
    qtype: u16,
    clock: String,
    verdict: String,
    #[serde(rename = "reasonCode")]
    reason_code: Option<String>,
}

#[derive(Deserialize)]
struct Cases {
    cases: Vec<Case>,
}

/// Runs a future that never waits (the memory authority answers at once).
fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

/// Unix seconds of `YYYY-MM-DDThh:mm:ssZ` (days from the civil date,
/// H. Hinnant's algorithm).
fn unix_seconds(s: &str) -> i64 {
    let n = |r: std::ops::Range<usize>| s[r].parse::<i64>().expect("digits");
    let (y, m, d) = (n(0..4), n(5..7), n(8..10));
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    (era * 146_097 + doe - 719_468) * 86_400 + n(11..13) * 3600 + n(14..16) * 60 + n(17..19)
}

fn zone(text: &str) -> Zone {
    let mut reg = Registry::with_zone_handlers();
    reg.register_dnssec_handlers();
    let mut z = Zone::with_registry(reg);
    z.read_string(text);
    z
}

fn authority() -> Authority {
    Authority::builder()
        .zone(".", &zone(ROOT))
        .zone("test.", &zone(TLD))
        .zone("example.test.", &zone(LEAF))
        .build()
        .expect("authority")
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn signed_vectors() {
    let doc: Cases = serde_json::from_str(CASES).expect("cases");
    assert!(!doc.cases.is_empty());
    for c in doc.cases {
        let now = unix_seconds(&c.clock);
        let v = Verifier::builder()
            .resolver(authority())
            .trust_anchors(read_anchors(ANCHORS).expect("anchors"))
            .clock(move || now)
            .build()
            .expect("verifier");
        let res = block_on(v.validate(&c.qname, c.qtype)).expect("validate");
        let q = (&c.qname, c.qtype, &c.clock);
        assert_eq!(
            res.verdict.as_str(),
            c.verdict,
            "{q:?}: {}",
            res.bogus_reason
        );
        if let Some(want) = &c.reason_code {
            let got = res.reason_code.map(|r| r.as_str());
            assert_eq!(got, Some(want.as_str()), "{q:?}");
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn version_is_the_core_crate_version() {
    assert_eq!(dnsdata_wasm::version(), dnsdata::VERSION);
}
