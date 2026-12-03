//! JavaScript errors named after dnsdata-js's error classes, so code
//! written against dnsdata-js catches the same names.

use dnsdata::verifier::{Error, ValidateError};
use js_sys::Reflect;
use wasm_bindgen::{JsCast, JsValue};

/// dnsdata-js `VerifierConfigError`.
pub(crate) const CONFIG: &str = "VerifierConfigError";

/// A JavaScript `Error` with `name` set to `name`.
pub(crate) fn named(name: &str, message: &str) -> JsValue {
    let e = js_sys::Error::new(message);
    e.set_name(name);
    e.into()
}

/// The rejection of `validate`: the error named after its kind, with
/// the result gathered until then as `result` (a plain object) when
/// there is one.
pub(crate) fn from_validate(e: &ValidateError) -> JsValue {
    let err = named(name_of(&e.error), &e.to_string());
    if let Some(result) = &e.result
        && let Ok(obj) = js_sys::JSON::parse(&result.to_json())
    {
        // Setting a property on a fresh Error cannot fail.
        let _ = Reflect::set(&err, &"result".into(), &obj);
    }
    err
}

/// A builder error (dnsdata-js throws these from the constructor).
pub(crate) fn from_build(e: &Error) -> JsValue {
    named(name_of(e), &e.to_string())
}

fn name_of(e: &Error) -> &'static str {
    match e {
        Error::Config(_) => CONFIG,
        Error::InvalidQName(_) => "VerifierInvalidQNameError",
        Error::Resolver(_) => "VerifierResolverError",
        Error::ChainTimeout(_) => "VerifierChainTimeoutError",
        _ => "VerifierError",
    }
}

/// The message of a value JavaScript threw or rejected with.
pub(crate) fn describe(v: &JsValue) -> String {
    if let Some(e) = v.dyn_ref::<js_sys::Error>() {
        return String::from(e.message());
    }
    v.as_string().unwrap_or_else(|| format!("{v:?}"))
}
