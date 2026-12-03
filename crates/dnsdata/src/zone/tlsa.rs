//! TLSA (RFC 6698 §2.1) and SMIMEA (RFC 8162 §2): one wire and
//! presentation format.

use std::any::Any;

use super::builtin::len16;
use super::error::presentation;
use super::registry::RecordHandler;
use super::text::{is_digits, parse_decimal, strip_ascii_whitespace, take_token};
use super::{Error, ResourceRecord};
use crate::codec::{hex_decode, hex_lower};
use crate::wire::Builder;

const U8_MAX: u64 = 0xff;

/// The RDATA of a TLSA or SMIMEA record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tlsa {
    /// The certificate usage.
    pub usage: u8,
    /// The selector.
    pub selector: u8,
    /// The matching type.
    pub matching_type: u8,
    /// The certificate association data.
    pub certificate_association_data: Vec<u8>,
}

impl Tlsa {
    /// Parses the presentation form `usage selector matching-type hex`;
    /// the hex may be split by whitespace. Malformed text is a
    /// presentation-form error.
    pub fn parse(value: &str) -> Result<Self, Error> {
        let malformed = || presentation(format!("TLSA: {value:?}"));
        let (u, rest) = take_token(value.trim()).ok_or_else(malformed)?;
        let (s, rest) = take_token(rest).ok_or_else(malformed)?;
        let (m, data) = take_token(rest).ok_or_else(malformed)?;
        if ![u, s, m].iter().all(|t| is_digits(t)) || data.is_empty() || data.contains('\n') {
            return Err(malformed());
        }
        let field = |t: &str, what: &str| {
            parse_decimal(t, U8_MAX)
                .map(|v| v as u8)
                .ok_or_else(|| presentation(format!("TLSA {what} {t:?}: out of range")))
        };
        let usage = field(u, "usage")?;
        let selector = field(s, "selector")?;
        let matching_type = field(m, "matching-type")?;
        let certificate_association_data = hex_decode(&strip_ascii_whitespace(data))
            .ok_or_else(|| presentation("TLSA cert-association-data hex: invalid hex"))?;
        Ok(Self {
            usage,
            selector,
            matching_type,
            certificate_association_data,
        })
    }

    /// The RDATA octets.
    pub fn rdata(&self) -> Vec<u8> {
        let mut out = vec![self.usage, self.selector, self.matching_type];
        out.extend_from_slice(&self.certificate_association_data);
        out
    }
}

impl RecordHandler for Tlsa {
    fn wire_body(&self, b: &mut Builder) -> Result<(), Error> {
        let data = self.rdata();
        b.append_u16(len16(data.len()));
        b.append_bytes(&data);
        Ok(())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// The factory for TLSA and SMIMEA.
pub(super) fn factory(_rr: &ResourceRecord, value: &str) -> Option<Box<dyn RecordHandler>> {
    Tlsa::parse(value)
        .ok()
        .map(|h| Box::new(h) as Box<dyn RecordHandler>)
}

/// TLSA / SMIMEA octets as `usage selector matching-type hex`; shorter
/// input gives a value [`Tlsa::parse`] rejects.
pub(super) fn format_rdata(rdata: &[u8]) -> String {
    match rdata {
        [u, s, m, data @ ..] => format!("{u} {s} {m} {}", hex_lower(data)),
        _ => String::new(),
    }
}
