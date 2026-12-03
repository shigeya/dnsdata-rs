//! The options object of `new Verifier(options)`, read with the names
//! of dnsdata-js's `VerifierOptions`: `resolver`, `trustAnchors`, `now`
//! and `zoneHandlers`.

use dnsdata::dnssec::{RootAnchors, read_anchors};
use js_sys::{Date, Function, Reflect};
use wasm_bindgen::{JsCast, JsValue};

use crate::errors::{self, CONFIG};
use crate::resolver::query_function;

const MILLIS_PER_SECOND: f64 = 1000.0;

/// What the constructor read; each validation builds its verifier from
/// it.
pub(crate) struct Options {
    pub(crate) resolver: JsValue,
    pub(crate) anchors: Option<RootAnchors>,
    now: Option<Function>,
    pub(crate) zone_handlers: bool,
}

impl Options {
    pub(crate) fn read(options: &JsValue) -> Result<Self, JsValue> {
        if !options.is_object() {
            return Err(errors::named(CONFIG, "verifier: resolver is required"));
        }
        let resolver = get(options, "resolver");
        query_function(&resolver)?;
        let now = get(options, "now");
        let now = if now.is_undefined() || now.is_null() {
            None
        } else {
            Some(now.dyn_into::<Function>().map_err(|_| {
                errors::named(CONFIG, "verifier: now must be a function returning a Date")
            })?)
        };
        Ok(Self {
            resolver,
            anchors: anchors(&get(options, "trustAnchors"))?,
            now,
            zone_handlers: get(options, "zoneHandlers").as_bool() == Some(true),
        })
    }

    /// The validation's "now" in Unix seconds: `now()` if given (a
    /// `Date`), else `Date.now()`. Read once per validation.
    pub(crate) fn now_seconds(&self) -> Result<i64, JsValue> {
        let millis = match &self.now {
            None => Date::now(),
            Some(f) => f
                .call0(&JsValue::UNDEFINED)?
                .dyn_into::<Date>()
                .map_err(|_| js_sys::TypeError::new("verifier: now() must return a Date"))?
                .get_time(),
        };
        if !millis.is_finite() {
            return Err(js_sys::TypeError::new("verifier: now() returned an invalid Date").into());
        }
        // Whole seconds, as the RRSIG window is; the cast saturates.
        #[allow(clippy::cast_possible_truncation)]
        Ok((millis / MILLIS_PER_SECOND).floor() as i64)
    }
}

fn get(obj: &JsValue, key: &str) -> JsValue {
    Reflect::get(obj, &key.into()).unwrap_or(JsValue::UNDEFINED)
}

/// `trustAnchors`: the root-anchors.json text, or an object of the same
/// shape; absent means the built-in IANA anchors.
fn anchors(value: &JsValue) -> Result<Option<RootAnchors>, JsValue> {
    if value.is_undefined() || value.is_null() {
        return Ok(None);
    }
    let text = match value.as_string() {
        Some(s) => s,
        None => js_sys::JSON::stringify(value)
            .ok()
            .and_then(|s| s.as_string())
            .ok_or_else(|| errors::named(CONFIG, "verifier: trustAnchors is not JSON"))?,
    };
    read_anchors(&text)
        .map(Some)
        .map_err(|e| errors::named(CONFIG, &format!("verifier: trustAnchors: {e}")))
}
