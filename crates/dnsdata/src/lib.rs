//! DNS wire format, zone data and DNSSEC chain validation.
//!
//! `dnsdata` is the Rust sibling of
//! [`dnsdata-go`](https://github.com/shigeya/dnsdata-go) and
//! [`dnsdata-js`](https://github.com/shigeya/dnsdata-js). The three
//! implementations share their test vectors and aim to produce the same
//! results: the same validation verdicts, the same JSON shape for a
//! validation result, and the same presentation strings and wire output.
//!
//! The crate builds both natively and for `wasm32-unknown-unknown`, so the
//! same validator runs in a browser. It has no global state, never reads the
//! system clock or a random source by itself, and never writes to stdout,
//! stderr or the file system.
//!
//! The modules mirror the packages of dnsdata-go and are added one by
//! one: `types`, `wire`, `zone` and `dnssec` so far; `verifier` and
//! `resolver` follow.

mod codec;
pub mod dnssec;
pub mod types;
pub mod wire;
pub mod zone;

/// The version of this crate.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
