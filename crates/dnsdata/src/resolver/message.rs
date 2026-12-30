//! A DNS response message as a [`Response`] (dnsdata-go
//! `resolver/internal/message`). Every client that receives a message
//! (DoH, a resolver written in JavaScript, the network clients) turns it
//! into a [`Response`] here.

use std::fmt;

use super::Response;
use crate::wire::{self, RawRR, parse_message, rdata_to_string};
use crate::zone::{self, ResourceRecord};

/// Why a message could not be read as a [`Response`]. Callers wrap it
/// in their own error (dnsdata-go wraps it with `ErrResolverResponse`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The response has the TC flag set, so records may be missing.
    Truncated,
    /// The message does not parse, or a record's RDATA has no
    /// presentation form.
    Message(wire::Error),
    /// A record could not be built from its fields.
    Record(zone::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => write!(f, "response truncated (TC flag set)"),
            Self::Message(e) => write!(f, "{e}"),
            Self::Record(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for Error {}

/// The media type of a DNS message over HTTPS (RFC 8484 §6).
pub const DOH_MEDIA_TYPE: &str = "application/dns-message";

/// Whether the Content-Type `content_type` is [`DOH_MEDIA_TYPE`], in any
/// letter case (RFC 9110 §8.3.1) and with or without parameters, as in
/// `application/dns-message; charset=utf-8` (UF-046).
pub fn is_dns_message(content_type: &str) -> bool {
    let media_type = content_type.split(';').next().unwrap_or("");
    media_type.trim().eq_ignore_ascii_case(DOH_MEDIA_TYPE)
}

/// Whether the TC flag of the DNS header of `raw` is set.
pub fn is_truncated(raw: &[u8]) -> bool {
    raw.len() >= 4 && raw[2] & 0x02 != 0
}

/// The answer and authority records of the message `raw` in
/// presentation form, each keeping the RDATA octets it was received as
/// (so it encodes for signature checks without a handler for its type),
/// with the AD bit and RCODE of the header.
///
/// The authority section carries the NSEC / NSEC3 proofs a verifier
/// needs (RFC 4035 §3.1.3); the additional section (glue, EDNS OPT) is
/// ignored.
///
/// A response with the TC flag set is [`Error::Truncated`] whatever it
/// carries: records may be missing from it, and a verifier cannot tell a
/// missing signature or proof from one that does not exist (RFC 2181 §9).
pub fn to_response(raw: &[u8]) -> Result<Response, Error> {
    if is_truncated(raw) {
        return Err(Error::Truncated);
    }
    let msg = parse_message(raw).map_err(Error::Message)?;
    let records = msg
        .answer
        .iter()
        .chain(&msg.authority)
        .map(|rr| to_resource_record(msg.raw, rr))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Response {
        records,
        ad: msg.header.ad(),
        rcode: msg.header.rcode(),
    })
}

fn to_resource_record(raw: &[u8], rr: &RawRR<'_>) -> Result<ResourceRecord, Error> {
    let value =
        rdata_to_string(raw, rr.rr_type, rr.rdata, rr.rdata_start).map_err(Error::Message)?;
    ResourceRecord::with_rdata(&rr.name, rr.ttl, rr.class, rr.rr_type, value, rr.rdata)
        .map_err(Error::Record)
}
