//! Zone data in presentation form: resource records, their wire
//! encoding, the lenient and the strict master-file readers, DNSSEC
//! canonical order, and the type-specific RDATA handlers (TLSA / SMIMEA,
//! SSHFP, OPENPGPKEY, CERT, URI, HINFO, RP, EUI48 / EUI64, CSYNC, LOC,
//! NAPTR, SVCB / HTTPS, and OPKEY read from TLSA).
//!
//! Mirrors dnsdata-go's `zone` package, with two differences of shape:
//! there is no process-wide handler registry (the caller owns a
//! [`Registry`] and passes it in), and a record's handler is built on
//! each call rather than cached on the record. Wire output is octet for
//! octet the same as the Go sibling's.

mod builtin;
mod canonical;
mod cert;
mod csync;
mod error;
mod eui;
mod hinfo;
mod loc;
mod naptr;
mod openpgpkey;
mod opkey;
mod reader;
mod records;
mod registry;
mod rp;
mod rr;
mod sshfp;
mod strict;
mod svcb;
pub(crate) mod text;
mod tlsa;
mod uri;

pub use canonical::compare_canonical_names;
pub use cert::Cert;
pub use csync::Csync;
pub use error::Error;
pub use eui::{EUI48_LENGTH, EUI64_LENGTH, Eui};
pub use hinfo::Hinfo;
pub use loc::Loc;
pub use naptr::Naptr;
pub use openpgpkey::Openpgpkey;
pub use opkey::{
    OPKEY_MATCHING_SHA256, OPKEY_MATCHING_SHA512, OPKEY_SELECTOR_SPKI, OPKEY_USAGE_DANE_EE, Opkey,
    match_opkey_spki, opkey_from_tlsa,
};
pub use records::Zone;
pub use registry::{HandlerFactory, RecordHandler, Registry};
pub use rp::Rp;
pub use rr::{ResourceRecord, parse_generic_rdata};
pub use sshfp::Sshfp;
pub use strict::ParseError;
pub use svcb::{
    SVC_KEY_ALPN, SVC_KEY_ECH, SVC_KEY_IPV4HINT, SVC_KEY_IPV6HINT, SVC_KEY_MANDATORY,
    SVC_KEY_NO_DEFAULT_ALPN, SVC_KEY_PORT, SvcParam, Svcb,
};
pub use tlsa::Tlsa;
pub use uri::Uri;
