//! `dohResolver` on wasm32, with a `fetch` stub in place of the network:
//! the request it sends, the failover, the errors, and validation of the
//! shared vectors through it.
#![cfg(target_arch = "wasm32")]

mod common;

use std::cell::RefCell;
use std::rc::Rc;

use common::{ANCHORS, authority, cases, encode};
use dnsdata::wire::parse_message;
use dnsdata_wasm::{Verifier, default_doh_providers, doh_resolver};
use js_sys::{Array, Date, Function, Object, Promise, Reflect, Uint8Array};
use wasm_bindgen::JsCast;
use wasm_bindgen::JsValue;
use wasm_bindgen::closure::Closure;
use wasm_bindgen_futures::JsFuture;
use wasm_bindgen_test::wasm_bindgen_test;

const MEDIA_TYPE: &str = "application/dns-message";
const TYPE_A: u16 = 1;
const HTTP_OK: u16 = 200;
const HTTP_SERVER_ERROR: u16 = 500;
const BASE64URL: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// What the stub answers to one request.
#[derive(Clone)]
enum Reply {
    Ok(u16, &'static str, Vec<u8>),
    Reject(&'static str),
}

/// The URLs the stub was called with, and the last `init`.
#[derive(Default)]
struct Seen {
    urls: Vec<String>,
    init: Option<JsValue>,
}

fn set(obj: &Object, key: &str, value: &JsValue) {
    Reflect::set(obj, &key.into(), value).expect("set");
}

fn get(obj: &JsValue, key: &str) -> JsValue {
    Reflect::get(obj, &key.into()).expect("get")
}

fn name_of(err: &JsValue) -> String {
    get(err, "name").as_string().unwrap_or_default()
}

/// `{ status, headers: { get }, arrayBuffer() }`, the part of a fetch
/// `Response` the resolver reads.
fn response(status: u16, content_type: &'static str, body: Vec<u8>) -> JsValue {
    let headers = Object::new();
    let get_header = Closure::<dyn Fn(String) -> JsValue>::new(move |name: String| {
        if name == "content-type" {
            content_type.into()
        } else {
            JsValue::NULL
        }
    });
    set(&headers, "get", &get_header.into_js_value());
    let array_buffer = Closure::<dyn Fn() -> Promise>::new(move || {
        Promise::resolve(&JsValue::from(Uint8Array::from(body.as_slice()).buffer()))
    });
    let resp = Object::new();
    set(&resp, "status", &status.into());
    set(&resp, "headers", &headers);
    set(&resp, "arrayBuffer", &array_buffer.into_js_value());
    resp.into()
}

/// A `fetch` that answers with `reply(url)` and records what it was given.
fn fetch_stub(seen: Rc<RefCell<Seen>>, reply: impl Fn(&str) -> Reply + 'static) -> Function {
    Closure::<dyn Fn(String, JsValue) -> Promise>::new(move |url: String, init: JsValue| {
        let answer = reply(&url);
        let mut s = seen.borrow_mut();
        s.urls.push(url);
        s.init = Some(init);
        match answer {
            Reply::Ok(status, ct, body) => Promise::resolve(&response(status, ct, body)),
            Reply::Reject(msg) => Promise::reject(&js_sys::Error::new(msg).into()),
        }
    })
    .into_js_value()
    .unchecked_into()
}

fn doh_options(providers: &[&str], fetch: &Function) -> JsValue {
    let obj = Object::new();
    let list: Array = providers.iter().map(|p| JsValue::from_str(p)).collect();
    set(&obj, "providers", &list);
    set(&obj, "fetch", fetch);
    obj.into()
}

fn base64url_decode(s: &str) -> Vec<u8> {
    let mut bits = 0u32;
    let mut count = 0;
    let mut out = Vec::new();
    for c in s.chars() {
        let v = u32::try_from(BASE64URL.find(c).expect("base64url digit")).expect("digit");
        bits = (bits << 6) | v;
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push(u8::try_from((bits >> count) & 0xff).expect("byte"));
        }
    }
    out
}

/// The DNS query inside `url`'s `dns=` parameter.
fn query_of(url: &str) -> Vec<u8> {
    let (_, param) = url.split_once("dns=").expect("dns parameter");
    base64url_decode(param)
}

#[wasm_bindgen_test]
async fn query_sends_a_get_with_the_message_in_the_dns_parameter() {
    let seen = Rc::new(RefCell::new(Seen::default()));
    let body = vec![1, 2, 3];
    let reply_body = body.clone();
    let fetch = fetch_stub(Rc::clone(&seen), move |_| {
        Reply::Ok(HTTP_OK, MEDIA_TYPE, reply_body.clone())
    });
    let doh = doh_resolver(doh_options(&["https://doh.test/dns-query"], &fetch)).expect("doh");

    let got = JsFuture::from(doh.query("www.example.test".into(), TYPE_A, None))
        .await
        .expect("query");

    assert_eq!(got.unchecked_into::<Uint8Array>().to_vec(), body);
    let s = seen.borrow();
    assert_eq!(s.urls.len(), 1);
    assert!(
        s.urls[0].starts_with("https://doh.test/dns-query?dns="),
        "{}",
        s.urls[0]
    );
    let query = query_of(&s.urls[0]);
    let msg = parse_message(&query).expect("query parses");
    assert_eq!(msg.header.id, 0, "RFC 8484 §4.1: ID 0");
    assert_eq!(msg.question.name, "www.example.test.");
    assert_eq!(msg.question.rr_type, TYPE_A);
    let init = s.init.clone().expect("init");
    assert_eq!(get(&init, "method").as_string().as_deref(), Some("GET"));
    assert_eq!(
        get(&init, "credentials").as_string().as_deref(),
        Some("omit")
    );
    assert_eq!(
        get(&get(&init, "headers"), "Accept").as_string().as_deref(),
        Some(MEDIA_TYPE)
    );
    assert!(get(&init, "body").is_undefined(), "GET has no body");
}

#[wasm_bindgen_test]
async fn failover_skips_bad_status_wrong_type_and_network_errors() {
    let seen = Rc::new(RefCell::new(Seen::default()));
    let fetch = fetch_stub(Rc::clone(&seen), |url| {
        if url.starts_with("https://a.") {
            Reply::Ok(HTTP_SERVER_ERROR, "text/html", vec![])
        } else if url.starts_with("https://b.") {
            Reply::Ok(HTTP_OK, "text/html", vec![])
        } else if url.starts_with("https://c.") {
            Reply::Reject("network down")
        } else {
            Reply::Ok(HTTP_OK, "Application/DNS-Message; charset=utf-8", vec![9])
        }
    });
    let providers = [
        "https://a.test/q",
        "https://b.test/q",
        "https://c.test/q",
        "https://d.test/q",
    ];
    let doh = doh_resolver(doh_options(&providers, &fetch)).expect("doh");

    let got = JsFuture::from(doh.query("example.test.".into(), TYPE_A, None))
        .await
        .expect("query");

    assert_eq!(got.unchecked_into::<Uint8Array>().to_vec(), vec![9]);
    let hosts: Vec<_> = seen
        .borrow()
        .urls
        .iter()
        .map(|u| u[..9].to_owned())
        .collect();
    assert_eq!(hosts, ["https://a", "https://b", "https://c", "https://d"]);
}

#[wasm_bindgen_test]
async fn all_providers_failing_keeps_the_first_error_as_cause() {
    let seen = Rc::new(RefCell::new(Seen::default()));
    let fetch = fetch_stub(Rc::clone(&seen), |url| {
        if url.starts_with("https://a.") {
            Reply::Ok(HTTP_SERVER_ERROR, "text/plain", vec![])
        } else {
            Reply::Reject("network down")
        }
    });
    let doh = doh_resolver(doh_options(
        &["https://a.test/q", "https://b.test/q"],
        &fetch,
    ))
    .expect("doh");

    let err = JsFuture::from(doh.query("example.test.".into(), TYPE_A, None))
        .await
        .expect_err("rejects");

    assert_eq!(name_of(&err), "DoHAllProvidersFailedError");
    assert_eq!(name_of(&get(&err, "cause")), "DoHUnexpectedStatusError");
    let message = get(&err, "message").as_string().unwrap_or_default();
    assert!(message.contains("HTTP 500"), "{message}");
}

/// A message with the TC flag set is that provider's failure: the next
/// one is asked, and without one the query rejects.
#[wasm_bindgen_test]
async fn a_truncated_message_moves_on_to_the_next_provider() {
    let complete = encode(
        &authority().respond("www.example.test.", TYPE_A),
        "www.example.test.",
        TYPE_A,
    );
    let mut truncated = complete.clone();
    truncated[2] |= 0x02;
    let seen = Rc::new(RefCell::new(Seen::default()));
    let good = complete.clone();
    let fetch = fetch_stub(Rc::clone(&seen), move |url| {
        let body = if url.starts_with("https://a.") {
            truncated.clone()
        } else {
            good.clone()
        };
        Reply::Ok(HTTP_OK, MEDIA_TYPE, body)
    });

    let both = ["https://a.test/q", "https://b.test/q"];
    let doh = doh_resolver(doh_options(&both, &fetch)).expect("doh");
    let got = JsFuture::from(doh.query("www.example.test.".into(), TYPE_A, None))
        .await
        .expect("the second provider answers");
    assert_eq!(got.unchecked_into::<Uint8Array>().to_vec(), complete);
    assert_eq!(seen.borrow().urls.len(), 2);

    let doh = doh_resolver(doh_options(&both[..1], &fetch)).expect("doh");
    let err = JsFuture::from(doh.query("www.example.test.".into(), TYPE_A, None))
        .await
        .expect_err("rejects");
    assert_eq!(name_of(&err), "DoHAllProvidersFailedError");
    assert_eq!(name_of(&get(&err, "cause")), "DoHTruncatedError");
}

#[wasm_bindgen_test]
async fn a_rejected_fetch_is_a_transport_error() {
    let fetch = fetch_stub(Rc::default(), |_| Reply::Reject("network down"));
    let doh = doh_resolver(doh_options(&["https://a.test/q"], &fetch)).expect("doh");

    let err = JsFuture::from(doh.query("example.test.".into(), TYPE_A, None))
        .await
        .expect_err("rejects");

    let cause = get(&err, "cause");
    assert_eq!(name_of(&cause), "DoHTransportError");
    let message = get(&cause, "message").as_string().unwrap_or_default();
    assert!(message.contains("network down"), "{message}");
}

#[wasm_bindgen_test]
fn the_defaults_are_cloudflare_then_google() {
    let want = [
        "https://cloudflare-dns.com/dns-query",
        "https://dns.google/dns-query",
    ];
    assert_eq!(default_doh_providers(), want);
    let fetch = fetch_stub(Rc::default(), |_| Reply::Reject("unused"));
    let doh = doh_resolver(doh_options(&[], &fetch)).expect("doh");
    assert_eq!(doh.providers(), want, "an empty list means the defaults");
    let doh = doh_resolver(JsValue::UNDEFINED).expect("no options, global fetch");
    assert_eq!(doh.providers(), want);
}

#[wasm_bindgen_test]
fn unusable_options_are_a_doh_error() {
    let fetch: JsValue = fetch_stub(Rc::default(), |_| Reply::Reject("unused")).into();
    let bad: [(&str, JsValue); 4] = [
        ("providers", "https://one.test/q".into()),
        ("providers", Array::of1(&1.into()).into()),
        ("timeoutMs", (-1).into()),
        ("fetch", "not a function".into()),
    ];
    for (key, value) in bad {
        let obj = Object::new();
        set(&obj, "fetch", &fetch);
        set(&obj, key, &value);
        let err = doh_resolver(obj.into()).err().expect(key);
        assert_eq!(name_of(&err), "DoHError", "{key}");
    }
    let err = doh_resolver("x".into()).err().expect("non-object");
    assert_eq!(name_of(&err), "DoHError");
}

#[wasm_bindgen_test]
async fn the_shared_vectors_validate_through_doh() {
    let authority = Rc::new(authority());
    let fetch = fetch_stub(Rc::default(), move |url| {
        let query = query_of(url);
        let msg = parse_message(&query).expect("query parses");
        let (name, qtype) = (msg.question.name, msg.question.rr_type);
        let body = encode(&authority.respond(&name, qtype), &name, qtype);
        Reply::Ok(HTTP_OK, MEDIA_TYPE, body)
    });
    let doh: JsValue = doh_resolver(doh_options(&["https://doh.test/q"], &fetch))
        .expect("doh")
        .into();
    for c in &cases() {
        let opts = Object::new();
        set(&opts, "resolver", &doh);
        set(&opts, "trustAnchors", &ANCHORS.into());
        let date = Date::new(&c.clock.as_str().into());
        let now = Closure::<dyn Fn() -> Date>::new(move || date.clone());
        set(&opts, "now", &now.into_js_value());
        let v = Verifier::new(opts.into()).expect("verifier");
        let obj = JsFuture::from(v.validate(c.qname.clone(), c.qtype, None))
            .await
            .expect("validate");
        let verdict = get(&obj, "verdict").as_string();
        assert_eq!(verdict.as_deref(), Some(c.verdict.as_str()), "{}", c.qname);
    }
}
