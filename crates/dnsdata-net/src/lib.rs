//! Network resolvers for dnsdata.
//!
//! Mirrors dnsdata-go's `resolver/auth` (plain DNS over UDP and TCP to
//! servers the caller names) and `resolver/dot` (DNS over TLS). Every
//! client answers the raw response
//! message (`query`), the parsed [`dnsdata::resolver::Response`]
//! (`resolve`), and a [`dnsdata::verifier::Resolver`] for the verifier
//! (`resolver`).
//!
//! # Deadlines and cancellation
//!
//! dnsdata-go takes a `context.Context`. Here a query takes an optional
//! deadline that bounds the whole query, retries and failover included;
//! a query that runs past it fails with a timeout error, which the
//! verifier reports as `ChainTimeout`. To cancel a query, drop its
//! future. The clients run on tokio.
//!
//! On `wasm32` the crate is empty: there are no sockets, and the browser
//! resolver is dnsdata-wasm's fetch-based DoH.

#![cfg(not(target_arch = "wasm32"))]

mod addr;
pub mod auth;
mod deadline;
pub mod dot;
mod reply;
mod stream;
mod tls;
