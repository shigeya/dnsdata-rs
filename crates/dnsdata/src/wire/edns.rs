//! The EDNS(0) OPT pseudo-RR (RFC 6891).
//!
//! Wire layout (RFC 6891 §6.1.2) reuses the RR fields: NAME is the root,
//! TYPE is 41, CLASS is the requestor's UDP payload size, TTL is
//! extended-rcode(8) + version(8) + DO(1) + Z(15), and RDATA is a
//! sequence of {option-code(2), option-length(2), option-data}.

use super::{Builder, Error, be16, be32};
use crate::types::TYPE_OPT;

/// NSID (RFC 5001).
pub const EDNS_OPTION_NSID: u16 = 3;
/// Client subnet (RFC 7871).
pub const EDNS_OPTION_CLIENT_SUBNET: u16 = 8;
/// Cookie (RFC 7873).
pub const EDNS_OPTION_COOKIE: u16 = 10;
/// Padding (RFC 7830).
pub const EDNS_OPTION_PADDING: u16 = 12;
/// Chain (RFC 7901).
pub const EDNS_OPTION_CHAIN: u16 = 13;

/// The RR type number of OPT.
pub const OPT_TYPE_CODE: u16 = TYPE_OPT;

/// The UDP payload size [`Edns::encode`] writes when
/// [`Edns::udp_payload_size`] is zero.
pub const DEFAULT_UDP_PAYLOAD_SIZE: u16 = 4096;

/// The DO bit in the OPT TTL field (RFC 3225 §3).
const DO_BIT: u32 = 0x8000;
/// The Z bits in the OPT TTL field.
const Z_MASK: u16 = 0x7fff;
/// TYPE(2) + CLASS(2) + TTL(4) + RDLENGTH(2).
const OPT_FIXED_LENGTH: usize = 10;
/// option-code(2) + option-length(2).
const OPTION_HEADER_LENGTH: usize = 4;

/// One EDNS(0) option-code / option-data pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdnsOption {
    pub code: u16,
    pub data: Vec<u8>,
}

/// An OPT pseudo-RR. `Edns::default()` encodes the default OPT: payload
/// size 4096, no DO bit, no options.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Edns {
    /// The requestor's UDP buffer size (CLASS); 0 encodes as
    /// [`DEFAULT_UDP_PAYLOAD_SIZE`].
    pub udp_payload_size: u16,
    /// Extends the 4-bit header RCODE.
    pub extended_rcode: u8,
    /// The EDNS version (0 in EDNS0).
    pub version: u8,
    /// "DNSSEC OK".
    pub do_bit: bool,
    /// The other 15 bits of the TTL field; reserved, carried verbatim.
    pub z: u16,
    /// The options, in order.
    pub options: Vec<EdnsOption>,
}

impl Edns {
    /// Appends the whole OPT RR (NAME .. RDATA) to `b`.
    pub fn encode(&self, b: &mut Builder) {
        let udp = if self.udp_payload_size == 0 {
            DEFAULT_UDP_PAYLOAD_SIZE
        } else {
            self.udp_payload_size
        };
        let mut ttl = (u32::from(self.extended_rcode) << 24)
            | (u32::from(self.version) << 16)
            | u32::from(self.z & Z_MASK);
        if self.do_bit {
            ttl |= DO_BIT;
        }
        b.append_u8(0);
        b.append_u16(OPT_TYPE_CODE);
        b.append_u16(udp);
        b.append_u32(ttl);
        let rdlen: usize = self
            .options
            .iter()
            .map(|o| OPTION_HEADER_LENGTH + o.data.len())
            .sum();
        // Lengths past 65535 wrap, as in the siblings.
        b.append_u16(rdlen as u16);
        for o in &self.options {
            b.append_u16(o.code);
            b.append_u16(o.data.len() as u16);
            b.append_bytes(&o.data);
        }
    }

    /// The first option with `code`.
    pub fn find_option(&self, code: u16) -> Option<&EdnsOption> {
        self.options.iter().find(|o| o.code == code)
    }
}

/// Parses an OPT pseudo-RR starting at its TYPE field: the NAME octet
/// (always 0x00) must already have been consumed, so `data` begins with
/// TYPE(2) + CLASS(2) + TTL(4) + RDLENGTH(2) + RDATA.
///
/// Fails with [`Error::Opt`] on short input, a type other than OPT, or
/// options that overrun or underfill RDLENGTH.
pub fn decode_opt(data: &[u8]) -> Result<Edns, Error> {
    if data.len() < OPT_FIXED_LENGTH {
        return Err(Error::Opt(format!("short header ({} bytes)", data.len())));
    }
    let typ = be16(data, 0);
    if typ != OPT_TYPE_CODE {
        return Err(Error::Opt(format!("type {typ}, expected {OPT_TYPE_CODE}")));
    }
    let udp = be16(data, 2);
    let ttl = be32(data, 4);
    let rdlen = usize::from(be16(data, 8));
    let end = OPT_FIXED_LENGTH + rdlen;
    if end > data.len() {
        return Err(Error::Opt(format!("RDLENGTH {rdlen} exceeds buffer")));
    }
    let mut options = Vec::new();
    let mut pos = OPT_FIXED_LENGTH;
    while pos + OPTION_HEADER_LENGTH <= end {
        let code = be16(data, pos);
        let len = usize::from(be16(data, pos + 2));
        pos += OPTION_HEADER_LENGTH;
        if pos + len > end {
            return Err(Error::Opt(format!("option {code} data overruns RDLENGTH")));
        }
        options.push(EdnsOption {
            code,
            data: data[pos..pos + len].to_vec(),
        });
        pos += len;
    }
    if pos != end {
        return Err(Error::Opt(format!(
            "trailing {} byte(s) after last option",
            end - pos
        )));
    }
    Ok(Edns {
        udp_payload_size: udp,
        extended_rcode: (ttl >> 24) as u8,
        version: (ttl >> 16) as u8,
        do_bit: ttl & DO_BIT != 0,
        z: (ttl as u16) & Z_MASK,
        options,
    })
}
