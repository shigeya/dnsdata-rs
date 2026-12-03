//! The JavaScript API on wasm32: `new Verifier(options)`, `validate`
//! and `validateJson`, with a resolver written as a JavaScript object
//! that answers from the in-memory authority with DNS messages.
#![cfg(target_arch = "wasm32")]

use std::rc::Rc;

use dnsdata::dnssec::{Zone, read_anchors};
use dnsdata::resolver::Response;
use dnsdata::resolver::memory::Authority;
use dnsdata::types::CLASS_IN;
use dnsdata::wire::Builder;
use dnsdata::zone::{Registry, ResourceRecord};
use dnsdata_wasm::Verifier;
use js_sys::{Date, Function, Object, Promise, Reflect, Uint8Array};
use serde::Deserialize;
use wasm_bindgen::JsCast;
use wasm_bindgen::JsValue;
use wasm_bindgen::closure::Closure;
use wasm_bindgen_futures::JsFuture;
use wasm_bindgen_test::wasm_bindgen_test;
use web_sys::AbortController;

const ROOT: &str = include_str!("../../../testdata/signed/root.zone");
const TLD: &str = include_str!("../../../testdata/signed/test.zone");
const LEAF: &str = include_str!("../../../testdata/signed/example.test.zone");
const ANCHORS: &str = include_str!("../../../testdata/signed/root-anchors.json");
const CASES: &str = include_str!("../../../testdata/signed/cases.json");
/// QR and AA.
const HEADER_FLAGS: u16 = 0x8400;
const TYPE_A: u16 = 1;

#[derive(Deserialize)]
struct Case {
    qname: String,
    qtype: u16,
    clock: String,
    verdict: String,
}

#[derive(Deserialize)]
struct Cases {
    cases: Vec<Case>,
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

fn authority() -> Authority {
    Authority::builder()
        .zone(".", &zone(ROOT))
        .zone("test.", &zone(TLD))
        .zone("example.test.", &zone(LEAF))
        .build()
        .expect("authority")
}

/// `resp` as the DNS message an authoritative server would send.
fn encode(resp: &Response, qname: &str, qtype: u16) -> Vec<u8> {
    let reg = registry();
    let count = u16::try_from(resp.records.len()).expect("count");
    let mut b = Builder::new();
    for v in [0x4242, HEADER_FLAGS | u16::from(resp.rcode), 1, count, 0, 0] {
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

/// A JavaScript object `{ query(name, qtype, signal) }` built from `f`.
fn js_resolver(f: impl Fn(String, u16, JsValue) -> Promise + 'static) -> JsValue {
    let query = Closure::<dyn Fn(String, u16, JsValue) -> Promise>::new(f);
    let obj = Object::new();
    Reflect::set(&obj, &"query".into(), query.as_ref()).expect("set query");
    query.forget();
    obj.into()
}

/// The resolver serving the shared vectors' zones.
fn vector_resolver() -> JsValue {
    let authority = Rc::new(authority());
    js_resolver(move |name, qtype, _| {
        let msg = encode(&authority.respond(&name, qtype), &name, qtype);
        Promise::resolve(&JsValue::from(Uint8Array::from(msg.as_slice())))
    })
}

/// `() => new Date(clock)`.
fn clock_fn(rfc3339: &str) -> Function {
    let date = Date::new(&rfc3339.into());
    Closure::<dyn Fn() -> Date>::new(move || date.clone())
        .into_js_value()
        .unchecked_into()
}

fn options(resolver: JsValue, clock: Option<&str>) -> JsValue {
    let obj = Object::new();
    let set = |k: &str, v: &JsValue| Reflect::set(&obj, &k.into(), v).expect("set");
    set("resolver", &resolver);
    set("trustAnchors", &ANCHORS.into());
    if let Some(c) = clock {
        set("now", &clock_fn(c));
    }
    obj.into()
}

fn get(obj: &JsValue, key: &str) -> JsValue {
    Reflect::get(obj, &key.into()).expect("get")
}

fn name_of(err: &JsValue) -> String {
    get(err, "name").as_string().unwrap_or_default()
}

/// The core verifier's JSON for the same case (no JavaScript involved).
async fn core_json(c: &Case, now: i64) -> String {
    let v = dnsdata::verifier::Verifier::builder()
        .resolver(authority())
        .trust_anchors(read_anchors(ANCHORS).expect("anchors"))
        .clock(move || now)
        .build()
        .expect("core verifier");
    v.validate(&c.qname, c.qtype).await.expect("core").to_json()
}

#[wasm_bindgen_test]
async fn shared_vectors_through_the_js_api() {
    let doc: Cases = serde_json::from_str(CASES).expect("cases");
    for c in &doc.cases {
        let v = Verifier::new(options(vector_resolver(), Some(&c.clock))).expect("verifier");
        let obj = JsFuture::from(v.validate(c.qname.clone(), c.qtype, None))
            .await
            .expect("validate");
        let verdict = get(&obj, "verdict").as_string();
        assert_eq!(verdict.as_deref(), Some(c.verdict.as_str()), "{}", c.qname);

        let text = JsFuture::from(v.validate_json(c.qname.clone(), c.qtype, None))
            .await
            .expect("validateJson")
            .as_string()
            .expect("string");
        #[allow(clippy::cast_possible_truncation)]
        let now = (Date::new(&c.clock.as_str().into()).get_time() / 1000.0) as i64;
        assert_eq!(text, core_json(c, now).await, "{}", c.qname);
    }
}

#[wasm_bindgen_test]
fn a_missing_resolver_is_a_config_error() {
    for bad in [JsValue::UNDEFINED, Object::new().into()] {
        let err = Verifier::new(bad).err().expect("error");
        assert_eq!(name_of(&err), "VerifierConfigError");
    }
}

#[wasm_bindgen_test]
fn bad_trust_anchors_are_a_config_error() {
    let opts = options(vector_resolver(), None);
    Reflect::set(&opts, &"trustAnchors".into(), &"{".into()).expect("set");
    let err = Verifier::new(opts).err().expect("error");
    assert_eq!(name_of(&err), "VerifierConfigError");
}

fn rejecting_resolver() -> JsValue {
    js_resolver(|_, _, _| Promise::reject(&js_sys::Error::new("network down").into()))
}

#[wasm_bindgen_test]
async fn a_rejecting_resolver_is_a_resolver_error() {
    let v = Verifier::new(options(rejecting_resolver(), None)).expect("verifier");
    let err = JsFuture::from(v.validate("www.example.test.".into(), TYPE_A, None))
        .await
        .expect_err("rejects");
    assert_eq!(name_of(&err), "VerifierResolverError");
    let message = get(&err, "message").as_string().unwrap_or_default();
    assert!(message.contains("network down"), "{message}");
}

#[wasm_bindgen_test]
async fn an_aborted_signal_is_a_chain_timeout() {
    let controller = AbortController::new().expect("controller");
    controller.abort();
    let v = Verifier::new(options(rejecting_resolver(), None)).expect("verifier");
    let err = JsFuture::from(v.validate(
        "www.example.test.".into(),
        TYPE_A,
        Some(controller.signal()),
    ))
    .await
    .expect_err("rejects");
    assert_eq!(name_of(&err), "VerifierChainTimeoutError");
}

#[wasm_bindgen_test]
async fn a_resolver_must_resolve_to_bytes() {
    let v = Verifier::new(options(
        js_resolver(|_, _, _| Promise::resolve(&JsValue::from_str("not bytes"))),
        None,
    ))
    .expect("verifier");
    let err = JsFuture::from(v.validate("www.example.test.".into(), TYPE_A, None))
        .await
        .expect_err("rejects");
    assert_eq!(name_of(&err), "VerifierResolverError");
}
