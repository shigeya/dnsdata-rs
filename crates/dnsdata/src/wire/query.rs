//! Building query messages.
//!
//! dnsdata-go also has `BuildQuery` and `RandomQueryID`, which draw a
//! random transaction ID. This crate never reads a random source, so the
//! caller passes the ID; a resolver that needs a random one draws it.

use super::{Builder, Edns, Error, domain_name_to_wire, is_fully_qualified};
use crate::types::CLASS_IN;

/// The "recursion desired" header bit (RFC 1035 §4.1.1).
pub const FLAG_RD: u16 = 0x0100;
/// The "checking disabled" header bit (RFC 4035 §3.2.2).
pub const FLAG_CD: u16 = 0x0010;

/// ID(2) + flags(2) + four counts(2 each).
const HEADER_LENGTH: usize = 12;

/// Adjusts the query [`build_query_with_options`] builds. The default
/// builds what [`build_query_with_id`] does.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct QueryOptions {
    /// Sets the CD bit, asking a validating upstream to return data it
    /// would reject as bogus instead of SERVFAIL, so the caller can
    /// validate it itself.
    pub checking_disabled: bool,
}

/// A query for (`qname`, `qtype`) in class IN with transaction ID `id`,
/// the RD bit set, and an EDNS(0) OPT pseudo-RR with the DO bit in the
/// additional section. The same octets serve DoH (RFC 8484) and plain
/// UDP / TCP DNS. A `qname` without the trailing dot is made absolute.
///
/// Fails with [`Error::InvalidQName`] if `qname` cannot be encoded.
pub fn build_query_with_id(id: u16, qname: &str, qtype: u16) -> Result<Vec<u8>, Error> {
    build_query_with_options(id, qname, qtype, QueryOptions::default())
}

/// [`build_query_with_id`] with header options.
pub fn build_query_with_options(
    id: u16,
    qname: &str,
    qtype: u16,
    opts: QueryOptions,
) -> Result<Vec<u8>, Error> {
    let name_wire =
        domain_name_to_wire(&ensure_fqdn(qname)).map_err(|e| Error::InvalidQName(e.to_string()))?;
    let flags = if opts.checking_disabled {
        FLAG_RD | FLAG_CD
    } else {
        FLAG_RD
    };
    let mut b = Builder::new();
    b.append_u16(id);
    b.append_u16(flags);
    b.append_u16(1); // QDCOUNT
    b.append_u16(0); // ANCOUNT
    b.append_u16(0); // NSCOUNT
    b.append_u16(1); // ARCOUNT: the OPT
    debug_assert_eq!(b.len(), HEADER_LENGTH);
    b.append_bytes(&name_wire);
    b.append_u16(qtype);
    b.append_u16(CLASS_IN);
    Edns {
        do_bit: true,
        ..Edns::default()
    }
    .encode(&mut b);
    Ok(b.into_bytes())
}

/// Appends the trailing dot when missing; the empty string is the root.
fn ensure_fqdn(name: &str) -> String {
    match name {
        "" => ".".to_owned(),
        // `a\.` is relative (UF-014)
        n if is_fully_qualified(n) => n.to_owned(),
        n => format!("{n}."),
    }
}
