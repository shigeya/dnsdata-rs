//! `dohResolver(options?)`: a resolver over DNS-over-HTTPS (RFC 8484)
//! with the runtime's `fetch`, to pass as `new Verifier({ resolver })`.
//!
//! A browser sends a cross-origin POST of `application/dns-message` only
//! after a CORS preflight, and of dnsdata-go's default providers only
//! Cloudflare answers that preflight. A GET with `?dns=` and the
//! CORS-safelisted `Accept` header needs no preflight. So this resolver
//! sends GET (RFC 8484 §4.1) with message ID 0, as §4.1 recommends for
//! caching; dnsdata-go and dnsdata-js, which do not run in a browser
//! page, POST.
//!
//! Cloudflare and Google answer that GET with
//! `Access-Control-Allow-Origin: *`. Quad9 does at first, then a browser
//! sees answers without it (seen in Chrome once it had switched to the
//! HTTP/3 that Quad9 advertises), so it is not among the defaults here;
//! pass it in `providers` to use it.
//!
//! The order and the failover otherwise follow dnsdata-go's `doh.Client`:
//! providers are tried in order, and a network error, a non-2xx status,
//! another content type or a DNS message with the TC flag set (records
//! may be missing from it) moves on to the next one. Any other 2xx answer
//! with `application/dns-message` is returned whatever its RCODE.

use std::rc::Rc;

use dnsdata::resolver::message::is_truncated;
use dnsdata::wire::{QueryOptions, build_query_with_options};
use js_sys::{Array, Function, Object, Promise, Reflect, Uint8Array};
use wasm_bindgen::prelude::wasm_bindgen;
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::{JsFuture, future_to_promise};
use web_sys::AbortSignal;

use crate::errors::{describe, named};

const DEFAULT_CLOUDFLARE: &str = "https://cloudflare-dns.com/dns-query";
const DEFAULT_GOOGLE: &str = "https://dns.google/dns-query";
/// RFC 8484 §6.
const MEDIA_TYPE: &str = "application/dns-message";
/// dnsdata-go's `http.Client{Timeout: 10 * time.Second}`.
const DEFAULT_TIMEOUT_MS: f64 = 10_000.0;
/// The same defensive cap as dnsdata-go and dnsdata-js.
const MAX_RESPONSE_BYTES: u32 = 64 * 1024;
/// RFC 8484 §4.1: ID 0 lets HTTP caches share answers.
const GET_QUERY_ID: u16 = 0;
const BASE64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

const DOH_ERROR: &str = "DoHError";
const ALL_FAILED: &str = "DoHAllProvidersFailedError";
const TRANSPORT: &str = "DoHTransportError";
const STATUS: &str = "DoHUnexpectedStatusError";
const CONTENT_TYPE: &str = "DoHUnexpectedContentTypeError";
const TRUNCATED: &str = "DoHTruncatedError";

/// The default providers in the order they are tried: Cloudflare, then
/// Google (dnsdata-go's `DefaultProviders` without Quad9; see the module
/// documentation).
#[wasm_bindgen(js_name = defaultDohProviders)]
#[must_use]
pub fn default_doh_providers() -> Vec<String> {
    [DEFAULT_CLOUDFLARE, DEFAULT_GOOGLE]
        .map(str::to_owned)
        .to_vec()
}

/// A DoH resolver: `query(name, qtype, signal?)` resolves to the DNS
/// response message as a `Uint8Array`.
#[wasm_bindgen]
pub struct DohResolver {
    config: Rc<Config>,
}

struct Config {
    providers: Vec<String>,
    timeout_ms: f64,
    query: QueryOptions,
    fetch: Function,
}

/// A DoH resolver. `options` (all optional): `providers` (URLs, tried in
/// order; empty means the defaults), `checkingDisabled` (sets the CD
/// bit), `timeoutMs` (per request, default 10000) and `fetch` (in place
/// of the global `fetch`). Throws `DoHError` when they are not usable.
#[wasm_bindgen(js_name = dohResolver)]
pub fn doh_resolver(options: JsValue) -> Result<DohResolver, JsValue> {
    Ok(DohResolver {
        config: Rc::new(Config::read(&options)?),
    })
}

#[wasm_bindgen]
impl DohResolver {
    /// A copy of the providers, in the order they are tried.
    #[must_use]
    pub fn providers(&self) -> Vec<String> {
        self.config.providers.clone()
    }

    /// The response to (`name`, `qtype`) in class IN, with the DO bit,
    /// from the first provider that answers. Rejects with
    /// `DoHAllProvidersFailedError` (its `cause` is the first provider's
    /// error), or a `DoHError` when the name cannot be encoded.
    pub fn query(&self, name: String, qtype: u16, signal: Option<AbortSignal>) -> Promise {
        let config = Rc::clone(&self.config);
        future_to_promise(async move {
            config
                .query(&name, qtype, signal.as_ref())
                .await
                .map(JsValue::from)
        })
    }
}

impl Config {
    fn read(options: &JsValue) -> Result<Self, JsValue> {
        let absent = options.is_undefined() || options.is_null();
        if !absent && !options.is_object() {
            return Err(named(DOH_ERROR, "doh: options must be an object"));
        }
        let opt = |key: &str| {
            if absent {
                JsValue::UNDEFINED
            } else {
                get(options, key)
            }
        };
        Ok(Self {
            providers: providers(&opt("providers"))?,
            timeout_ms: timeout_ms(&opt("timeoutMs"))?,
            query: QueryOptions {
                checking_disabled: opt("checkingDisabled").as_bool() == Some(true),
            },
            fetch: fetch_function(&opt("fetch"))?,
        })
    }

    async fn query(
        &self,
        name: &str,
        qtype: u16,
        signal: Option<&AbortSignal>,
    ) -> Result<Uint8Array, JsValue> {
        let msg = build_query_with_options(GET_QUERY_ID, name, qtype, self.query)
            .map_err(|e| named(DOH_ERROR, &format!("doh: {e}")))?;
        let param = base64url(&msg);
        let mut first_err = None;
        for url in &self.providers {
            match self.send_one(url, &param, signal).await {
                Ok(body) => return Ok(body),
                Err(e) => {
                    first_err.get_or_insert(e);
                }
            }
            if signal.is_some_and(AbortSignal::aborted) {
                break;
            }
        }
        Err(all_failed(first_err.unwrap_or(JsValue::UNDEFINED)))
    }

    async fn send_one(
        &self,
        url: &str,
        param: &str,
        signal: Option<&AbortSignal>,
    ) -> Result<Uint8Array, JsValue> {
        let transport =
            |e: &JsValue| with_cause(TRANSPORT, &format!("doh: get {url}: {}", describe(e)), e);
        let target = with_dns_param(url, param);
        let pending = self
            .fetch
            .call2(
                &js_sys::global(),
                &target.into(),
                &self.request_init(signal),
            )
            .map_err(|e| transport(&e))?;
        let resp = JsFuture::from(Promise::resolve(&pending))
            .await
            .map_err(|e| transport(&e))?;

        let status = get(&resp, "status").as_f64().unwrap_or(0.0);
        if !(200.0..300.0).contains(&status) {
            return Err(named(STATUS, &format!("doh: {url} returned HTTP {status}")));
        }
        let content_type = header(&resp, "content-type");
        if !content_type.starts_with(MEDIA_TYPE) {
            return Err(named(
                CONTENT_TYPE,
                &format!("doh: {url} returned content-type {content_type:?}"),
            ));
        }
        let pending = call0(&resp, "arrayBuffer").map_err(|e| transport(&e))?;
        let buffer = JsFuture::from(Promise::resolve(&pending))
            .await
            .map_err(|e| transport(&e))?;
        let body = Uint8Array::new(&buffer);
        let body = body.subarray(0, body.length().min(MAX_RESPONSE_BYTES));
        if is_truncated(&body.to_vec()) {
            return Err(named(TRUNCATED, &format!("doh: response truncated: {url}")));
        }
        Ok(body)
    }

    /// `{ method: 'GET', headers: { Accept }, credentials: 'omit', signal }`
    /// where the signal ends at the caller's abort or the timeout.
    fn request_init(&self, caller: Option<&AbortSignal>) -> JsValue {
        let init = Object::new();
        let headers = Object::new();
        // Setting properties on fresh plain objects cannot fail.
        let _ = Reflect::set(&headers, &"Accept".into(), &MEDIA_TYPE.into());
        let _ = Reflect::set(&init, &"method".into(), &"GET".into());
        let _ = Reflect::set(&init, &"headers".into(), &headers);
        let _ = Reflect::set(&init, &"credentials".into(), &"omit".into());
        if let Some(signal) = self.request_signal(caller) {
            let _ = Reflect::set(&init, &"signal".into(), &signal);
        }
        init.into()
    }

    /// `AbortSignal.any([caller, AbortSignal.timeout(ms)])`, or whichever
    /// of the two the runtime can give.
    fn request_signal(&self, caller: Option<&AbortSignal>) -> Option<JsValue> {
        let ctor = get(&js_sys::global(), "AbortSignal");
        let timeout = call1(&ctor, "timeout", &self.timeout_ms.into()).ok();
        let Some(caller) = caller else {
            return timeout;
        };
        let caller = JsValue::from(caller);
        let Some(timeout) = timeout else {
            return Some(caller);
        };
        let both = Array::of2(&caller, &timeout);
        Some(call1(&ctor, "any", &both).unwrap_or(caller))
    }
}

fn get(obj: &JsValue, key: &str) -> JsValue {
    Reflect::get(obj, &key.into()).unwrap_or(JsValue::UNDEFINED)
}

/// `obj[method]()`, failing when it is not a function or throws.
fn call0(obj: &JsValue, method: &str) -> Result<JsValue, JsValue> {
    method_of(obj, method)?.call0(obj)
}

fn call1(obj: &JsValue, method: &str, arg: &JsValue) -> Result<JsValue, JsValue> {
    method_of(obj, method)?.call1(obj, arg)
}

fn method_of(obj: &JsValue, method: &str) -> Result<Function, JsValue> {
    get(obj, method)
        .dyn_into::<Function>()
        .map_err(|_| js_sys::TypeError::new(&format!("{method} is not a function")).into())
}

/// `resp.headers.get(name)`, or "" when absent.
fn header(resp: &JsValue, name: &str) -> String {
    call1(&get(resp, "headers"), "get", &name.into())
        .ok()
        .and_then(|v| v.as_string())
        .unwrap_or_default()
}

fn providers(value: &JsValue) -> Result<Vec<String>, JsValue> {
    if value.is_undefined() || value.is_null() {
        return Ok(default_doh_providers());
    }
    let bad = || named(DOH_ERROR, "doh: providers must be an array of URLs");
    if !Array::is_array(value) {
        return Err(bad());
    }
    let urls = Array::from(value)
        .iter()
        .map(|v| v.as_string())
        .collect::<Option<Vec<_>>>()
        .ok_or_else(bad)?;
    Ok(if urls.is_empty() {
        default_doh_providers()
    } else {
        urls
    })
}

fn timeout_ms(value: &JsValue) -> Result<f64, JsValue> {
    if value.is_undefined() || value.is_null() {
        return Ok(DEFAULT_TIMEOUT_MS);
    }
    value
        .as_f64()
        .filter(|ms| ms.is_finite() && *ms > 0.0)
        .ok_or_else(|| named(DOH_ERROR, "doh: timeoutMs must be a positive number"))
}

/// `value`, or the global `fetch` when it is absent.
fn fetch_function(value: &JsValue) -> Result<Function, JsValue> {
    let value = if value.is_undefined() || value.is_null() {
        get(&js_sys::global(), "fetch")
    } else {
        value.clone()
    };
    value.dyn_into::<Function>().map_err(|_| {
        named(
            DOH_ERROR,
            "doh: no fetch implementation available; pass fetch explicitly",
        )
    })
}

/// `url` with `dns=<param>` added to its query string (RFC 8484 §4.1).
fn with_dns_param(url: &str, param: &str) -> String {
    let sep = if url.contains('?') { '&' } else { '?' };
    format!("{url}{sep}dns={param}")
}

fn all_failed(first: JsValue) -> JsValue {
    let message = format!("doh: all providers failed: {}", describe(&first));
    with_cause(ALL_FAILED, &message, &first)
}

/// A named error whose `cause` is `cause`.
fn with_cause(name: &str, message: &str, cause: &JsValue) -> JsValue {
    let err = named(name, message);
    // Setting a property on a fresh Error cannot fail.
    let _ = Reflect::set(&err, &"cause".into(), cause);
    err
}

/// Base64url without padding (RFC 4648 §5), as RFC 8484 §4.1 requires.
fn base64url(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let bits = chunk
            .iter()
            .enumerate()
            .fold(0u32, |acc, (i, &b)| acc | (u32::from(b) << (16 - 8 * i)));
        for i in 0..=chunk.len() {
            out.push(char::from(
                BASE64URL[((bits >> (18 - 6 * i)) & 0x3f) as usize],
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{base64url, with_dns_param};

    #[test]
    fn base64url_matches_rfc4648_without_padding() {
        let cases: [(&[u8], &str); 7] = [
            (b"", ""),
            (b"f", "Zg"),
            (b"fo", "Zm8"),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg"),
            (b"fooba", "Zm9vYmE"),
            (&[0xfb, 0xff, 0xbf], "-_-_"),
        ];
        for (input, want) in cases {
            assert_eq!(base64url(input), want);
        }
    }

    #[test]
    fn base64url_encodes_the_rfc8484_example() {
        // RFC 8484 §4.1.1: www.example.com A, ID 0, RD.
        let query = [
            0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, b'w',
            b'w', b'w', 0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm',
            0x00, 0x00, 0x01, 0x00, 0x01,
        ];
        assert_eq!(
            base64url(&query),
            "AAABAAABAAAAAAAAA3d3dwdleGFtcGxlA2NvbQAAAQAB"
        );
    }

    #[test]
    fn the_dns_parameter_joins_an_existing_query_string() {
        assert_eq!(with_dns_param("https://a/q", "AB"), "https://a/q?dns=AB");
        assert_eq!(
            with_dns_param("https://a/q?x=1", "AB"),
            "https://a/q?x=1&dns=AB"
        );
    }
}
