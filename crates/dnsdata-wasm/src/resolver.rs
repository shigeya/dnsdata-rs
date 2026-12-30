//! A resolver written in JavaScript: an object whose
//! `query(name, qtype, signal?)` returns (a promise of) the DNS response
//! message as a `Uint8Array`.

use dnsdata::resolver::message::to_response;
use dnsdata::resolver::{Error, Response};
use dnsdata::verifier::{QueryFuture, Resolver};
use js_sys::{Function, Promise, Reflect, Uint8Array};
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;
use web_sys::AbortSignal;

use crate::errors::{self, describe};

/// The JavaScript resolver for one validation, with that validation's
/// abort signal.
pub(crate) struct JsResolver {
    target: JsValue,
    query: Function,
    signal: Option<AbortSignal>,
}

impl JsResolver {
    /// The `query` method of `target`, or a `VerifierConfigError` when it
    /// has none.
    pub(crate) fn new(target: &JsValue, signal: Option<AbortSignal>) -> Result<Self, JsValue> {
        let query = query_function(target)?;
        Ok(Self {
            target: target.clone(),
            query,
            signal,
        })
    }

    fn is_aborted(&self) -> bool {
        self.signal.as_ref().is_some_and(AbortSignal::aborted)
    }

    async fn ask(&self, name: &str, qtype: u16) -> Result<Response, Error> {
        // As in dnsdata-js: the resolver need not look at the signal.
        if self.is_aborted() {
            return Err(Error::Timeout("the signal is aborted".to_owned()));
        }
        let signal = self
            .signal
            .clone()
            .map_or(JsValue::UNDEFINED, JsValue::from);
        let returned = self
            .query
            .call3(&self.target, &name.into(), &qtype.into(), &signal)
            .map_err(|e| self.failure(&e))?;
        let value = JsFuture::from(Promise::resolve(&returned))
            .await
            .map_err(|e| self.failure(&e))?;
        let message = value.dyn_into::<Uint8Array>().map_err(|_| {
            Error::Transport("resolver.query must resolve to a Uint8Array".to_owned())
        })?;
        to_response(&message.to_vec()).map_err(|e| Error::Transport(format!("bad response: {e}")))
    }

    /// A rejection is a timeout when the validation's signal was aborted
    /// (dnsdata-js re-wraps it as `VerifierChainTimeoutError`), and a
    /// transport failure otherwise.
    fn failure(&self, e: &JsValue) -> Error {
        let message = describe(e);
        if self.is_aborted() {
            Error::Timeout(message)
        } else {
            Error::Transport(message)
        }
    }
}

impl Resolver for JsResolver {
    fn query<'a>(&'a self, name: &'a str, qtype: u16) -> QueryFuture<'a> {
        Box::pin(self.ask(name, qtype))
    }
}

/// `target.query` as a function.
pub(crate) fn query_function(target: &JsValue) -> Result<Function, JsValue> {
    if !target.is_object() {
        return Err(errors::named(
            errors::CONFIG,
            "verifier: resolver is required",
        ));
    }
    Reflect::get(target, &"query".into())
        .ok()
        .and_then(|q| q.dyn_into::<Function>().ok())
        .ok_or_else(|| {
            errors::named(
                errors::CONFIG,
                "verifier: resolver.query must be a function",
            )
        })
}
