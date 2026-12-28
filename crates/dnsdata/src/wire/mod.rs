//! DNS wire format: the domain-name codec (with decompression), a
//! big-endian builder, query construction, message parsing, the EDNS(0)
//! OPT pseudo-RR, the RFC 4034 type bitmap, and RDATA in presentation
//! form.
//!
//! Mirrors dnsdata-go's `wire` package. Presentation strings and wire
//! output are octet for octet the same as the Go sibling's. Names are
//! returned as `String` in presentation form with the RFC 1035 §5.1
//! escapes (UF-014), so they are printable ASCII.

mod builder;
mod canonical;
mod canonical_rdata;
mod edns;
mod error;
mod escape;
mod ip;
mod message;
mod name;
mod name_decompress;
mod query;
mod rdata;
mod rdata_svcb;
mod typebitmap;

pub use builder::{Builder, compare_bytes};
pub(crate) use canonical::{canonical_labels, canonical_name};
pub(crate) use canonical_rdata::canonical_rdata;
pub use edns::{
    DEFAULT_UDP_PAYLOAD_SIZE, EDNS_OPTION_CHAIN, EDNS_OPTION_CLIENT_SUBNET, EDNS_OPTION_COOKIE,
    EDNS_OPTION_NSID, EDNS_OPTION_PADDING, Edns, EdnsOption, OPT_TYPE_CODE, decode_opt,
};
pub use error::Error;
pub use escape::{is_fully_qualified, split_labels, trim_final_dot, unescape_label};
pub use message::{Header, Question, RawMessage, RawRR, parse_message};
pub use name::{domain_name_to_wire, domain_name_to_wire_preserve_case, wire_to_domain_name};
pub use name_decompress::parse_domain_name;
pub use query::{FLAG_CD, FLAG_RD, QueryOptions, build_query_with_id, build_query_with_options};
pub use rdata::{format_generic_rdata, rdata_to_string};
pub use typebitmap::{decode_type_bitmap, encode_type_bitmap};

/// The big-endian u16 at `pos`; the caller has checked the bounds.
pub(crate) fn be16(data: &[u8], pos: usize) -> u16 {
    u16::from_be_bytes([data[pos], data[pos + 1]])
}

/// The big-endian u32 at `pos`; the caller has checked the bounds.
pub(crate) fn be32(data: &[u8], pos: usize) -> u32 {
    u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]])
}
