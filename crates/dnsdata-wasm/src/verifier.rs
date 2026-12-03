//! `Verifier`, the JavaScript face of `dnsdata::verifier::Verifier`,
//! shaped like dnsdata-js's: `new Verifier(options)` and
//! `validate(qname, qtype, signal?)`.

use std::rc::Rc;

use dnsdata::verifier::{ValidationResult, Verifier as Core};
use js_sys::Promise;
use wasm_bindgen::JsValue;
use wasm_bindgen::prelude::wasm_bindgen;
use wasm_bindgen_futures::future_to_promise;
use web_sys::AbortSignal;

use crate::errors;
use crate::options::Options;
use crate::resolver::JsResolver;

/// Validates DNS answers along the DNSSEC chain of trust.
///
/// `options.resolver` is required: an object whose
/// `query(name, qtype, signal?)` returns (a promise of) the DNS response
/// message as a `Uint8Array`. `trustAnchors` (root-anchors.json text or
/// an object of that shape), `now` (`() => Date`, read once per
/// validation) and `zoneHandlers` are optional, as in dnsdata-js.
#[wasm_bindgen]
pub struct Verifier {
    options: Rc<Options>,
}

#[wasm_bindgen]
impl Verifier {
    /// Reads `options`; throws `VerifierConfigError` when they are not
    /// usable.
    #[wasm_bindgen(constructor)]
    pub fn new(options: JsValue) -> Result<Verifier, JsValue> {
        Ok(Self {
            options: Rc::new(Options::read(&options)?),
        })
    }

    /// The result of validating (`qname`, `qtype`) as a plain object,
    /// the same fields and values as dnsdata-go's `Result` JSON. Rejects
    /// with a `VerifierError` subclass name when no verdict could be
    /// formed; Bogus and Insecure are verdicts, not rejections.
    pub fn validate(&self, qname: String, qtype: u16, signal: Option<AbortSignal>) -> Promise {
        let options = Rc::clone(&self.options);
        future_to_promise(async move {
            let res = run(&options, &qname, qtype, signal).await?;
            js_sys::JSON::parse(&res.to_json())
        })
    }

    /// As [`Verifier::validate`], resolving to the JSON text itself
    /// (byte for byte dnsdata-go's `json.Marshal` of the result).
    #[wasm_bindgen(js_name = validateJson)]
    pub fn validate_json(&self, qname: String, qtype: u16, signal: Option<AbortSignal>) -> Promise {
        let options = Rc::clone(&self.options);
        future_to_promise(async move {
            let res = run(&options, &qname, qtype, signal).await?;
            Ok(JsValue::from(res.to_json()))
        })
    }
}

/// One validation: a core verifier built for it (with this call's abort
/// signal and clock reading), then `validate`.
async fn run(
    options: &Options,
    qname: &str,
    qtype: u16,
    signal: Option<AbortSignal>,
) -> Result<ValidationResult, JsValue> {
    let now = options.now_seconds()?;
    let mut builder = Core::builder()
        .resolver(JsResolver::new(&options.resolver, signal)?)
        .clock(move || now);
    if let Some(anchors) = &options.anchors {
        builder = builder.trust_anchors(anchors.clone());
    }
    if options.zone_handlers {
        builder = builder.zone_handlers();
    }
    let verifier = builder.build().map_err(|e| errors::from_build(&e))?;
    verifier
        .validate(qname, qtype)
        .await
        .map_err(|e| errors::from_validate(&e))
}
