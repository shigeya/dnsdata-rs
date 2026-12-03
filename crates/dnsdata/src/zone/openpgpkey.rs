//! OPENPGPKEY (RFC 7929).

use std::any::Any;

use super::builtin::len16;
use super::error::presentation;
use super::registry::{RecordHandler, boxed};
use super::text::strip_ascii_whitespace;
use super::{Error, ResourceRecord};
use crate::codec::base64_std_decode;
use crate::wire::Builder;

/// The RDATA of an OPENPGPKEY record: the OpenPGP Transferable Public
/// Key (RFC 4880 §11.1) as is, with no structure of its own (RFC 7929
/// §2.1). Its presentation form is base64, which may be split by
/// whitespace (§2.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Openpgpkey {
    /// The key material.
    pub key_data: Vec<u8>,
}

impl Openpgpkey {
    /// Parses the base64 presentation form. An empty value or invalid
    /// base64 is a presentation-form error.
    pub fn parse(value: &str) -> Result<Self, Error> {
        let b64 = strip_ascii_whitespace(value);
        if b64.is_empty() {
            return Err(presentation("OPENPGPKEY: empty key data"));
        }
        let key_data = base64_std_decode(&b64)
            .ok_or_else(|| presentation("OPENPGPKEY base64: invalid base64"))?;
        Ok(Self { key_data })
    }
}

impl RecordHandler for Openpgpkey {
    fn wire_body(&self, b: &mut Builder) -> Result<(), Error> {
        b.append_u16(len16(self.key_data.len()));
        b.append_bytes(&self.key_data);
        Ok(())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// The factory for OPENPGPKEY.
pub(super) fn factory(_rr: &ResourceRecord, value: &str) -> Option<Box<dyn RecordHandler>> {
    boxed(Openpgpkey::parse(value))
}
