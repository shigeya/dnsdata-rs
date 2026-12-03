//! EUI48 and EUI64 (RFC 7043 §§3, 4): one shape, two lengths.

use std::any::Any;

use super::error::presentation;
use super::registry::{RecordHandler, boxed};
use super::{Error, ResourceRecord};
use crate::codec::hex_decode;
use crate::wire::Builder;

/// The octets of an EUI48 address.
pub const EUI48_LENGTH: u8 = 6;
/// The octets of an EUI64 address.
pub const EUI64_LENGTH: u8 = 8;
/// Two hex digits per octet.
const OCTET_DIGITS: usize = 2;

/// The RDATA of an EUI48 or EUI64 record: the address in network byte
/// order. Its presentation form is hex octets joined by hyphens
/// (`00-00-5e-00-53-2a`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Eui {
    /// [`EUI48_LENGTH`] or [`EUI64_LENGTH`].
    pub byte_len: u8,
    /// The address, `byte_len` octets.
    pub address: Vec<u8>,
}

impl Eui {
    /// Parses `byte_len` hyphen-separated octets of two hex digits each.
    /// Another count, or an octet that is not two hex digits, is a
    /// presentation-form error.
    pub fn parse(value: &str, byte_len: u8) -> Result<Self, Error> {
        let type_name = if byte_len == EUI64_LENGTH {
            "EUI64"
        } else {
            "EUI48"
        };
        let parts: Vec<&str> = value.trim().split('-').collect();
        if parts.len() != usize::from(byte_len) {
            return Err(presentation(format!(
                "{type_name}: expected {byte_len} hex octets separated by hyphens: {value:?}"
            )));
        }
        let address = parts
            .iter()
            .enumerate()
            .map(|(i, p)| parse_octet(p, i, type_name))
            .collect::<Result<Vec<u8>, Error>>()?;
        Ok(Self { byte_len, address })
    }
}

/// One octet of two hex digits.
fn parse_octet(p: &str, i: usize, type_name: &str) -> Result<u8, Error> {
    if p.len() != OCTET_DIGITS {
        return Err(presentation(format!(
            "{type_name}: octet {i} {p:?} is not two hex digits"
        )));
    }
    hex_decode(p)
        .and_then(|o| o.first().copied())
        .ok_or_else(|| presentation(format!("{type_name}: octet {i} hex: {p:?}")))
}

impl RecordHandler for Eui {
    fn wire_body(&self, b: &mut Builder) -> Result<(), Error> {
        b.append_u16(u16::from(self.byte_len));
        b.append_bytes(&self.address);
        Ok(())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// The factory for EUI48.
pub(super) fn factory48(_rr: &ResourceRecord, value: &str) -> Option<Box<dyn RecordHandler>> {
    boxed(Eui::parse(value, EUI48_LENGTH))
}

/// The factory for EUI64.
pub(super) fn factory64(_rr: &ResourceRecord, value: &str) -> Option<Box<dyn RecordHandler>> {
    boxed(Eui::parse(value, EUI64_LENGTH))
}
