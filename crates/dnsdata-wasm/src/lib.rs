//! Browser bindings for `dnsdata`, built with wasm-bindgen.
//!
//! The validator itself lives in the `dnsdata` crate; this crate only
//! adapts it to JavaScript, in the shape of dnsdata-js:
//! `new Verifier({ resolver, trustAnchors?, now?, zoneHandlers? })` and
//! `verifier.validate(qname, qtype, signal?)`, which resolves to the
//! result as a plain object (`validateJson` resolves to the JSON text).
//! The resolver is JavaScript: `query(name, qtype, signal?)` returns the
//! DNS response message as a `Uint8Array`; `dohResolver(options?)` makes
//! one over DNS-over-HTTPS with `fetch`.

mod doh;
mod errors;
mod options;
mod resolver;
mod verifier;

pub use doh::{DohResolver, default_doh_providers, doh_resolver};
pub use verifier::Verifier;
use wasm_bindgen::prelude::wasm_bindgen;

/// The version of the `dnsdata` crate inside this module.
#[wasm_bindgen]
pub fn version() -> String {
    dnsdata::VERSION.to_string()
}
