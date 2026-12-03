//! Browser bindings for `dnsdata`, built with wasm-bindgen.
//!
//! The validator itself lives in the `dnsdata` crate; this crate only adapts
//! it to JavaScript (a DoH resolver over `fetch`, the clock from `Date.now()`,
//! results as plain JSON-shaped objects). The bindings are added together
//! with the validator.

use wasm_bindgen::prelude::wasm_bindgen;

/// The version of the `dnsdata` crate inside this module.
#[wasm_bindgen]
pub fn version() -> String {
    dnsdata::VERSION.to_string()
}
