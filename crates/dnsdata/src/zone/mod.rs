//! Zone data in presentation form: resource records, their wire
//! encoding, the lenient master-file reader, DNSSEC canonical order, and
//! the type-specific RDATA handlers (TLSA / SMIMEA, SVCB / HTTPS, and
//! OPKEY read from TLSA).
//!
//! Mirrors dnsdata-go's `zone` package, with two differences of shape:
//! there is no process-wide handler registry (the caller owns a
//! [`Registry`] and passes it in), and a record's handler is built on
//! each call rather than cached on the record. Wire output is octet for
//! octet the same as the Go sibling's.

mod builtin;
mod canonical;
mod error;
mod opkey;
mod reader;
mod records;
mod registry;
mod rr;
mod svcb;
pub(crate) mod text;
mod tlsa;

pub use canonical::compare_canonical_names;
pub use error::Error;
pub use opkey::{
    OPKEY_MATCHING_SHA256, OPKEY_MATCHING_SHA512, OPKEY_SELECTOR_SPKI, OPKEY_USAGE_DANE_EE, Opkey,
    match_opkey_spki, opkey_from_tlsa,
};
pub use records::Zone;
pub use registry::{HandlerFactory, RecordHandler, Registry};
pub use rr::{ResourceRecord, parse_generic_rdata};
pub use svcb::{
    SVC_KEY_ALPN, SVC_KEY_ECH, SVC_KEY_IPV4HINT, SVC_KEY_IPV6HINT, SVC_KEY_MANDATORY,
    SVC_KEY_NO_DEFAULT_ALPN, SVC_KEY_PORT, SvcParam, Svcb,
};
pub use tlsa::Tlsa;
