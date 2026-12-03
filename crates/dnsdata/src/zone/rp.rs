//! RP, the Responsible Person (RFC 1183 §2.2).

use std::any::Any;

use super::builtin::len16;
use super::error::{presentation, rdata};
use super::registry::{RecordHandler, boxed};
use super::{Error, ResourceRecord};
use crate::wire::{Builder, domain_name_to_wire};

/// The RDATA of an RP record: two uncompressed domain names. Either may
/// be `.` for "none" (RFC 1183 §2.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rp {
    /// The mailbox of the responsible person, as a domain name.
    pub mbox: String,
    /// The name of a TXT record with more information.
    pub txt_dname: String,
}

impl Rp {
    /// Parses two whitespace-separated domain names; text after them is
    /// ignored. Fewer than two is a presentation-form error. The names
    /// are checked when the record is encoded.
    pub fn parse(value: &str) -> Result<Self, Error> {
        let mut parts = value.split_whitespace();
        let (Some(mbox), Some(txt)) = (parts.next(), parts.next()) else {
            return Err(presentation(format!(
                "RP: expected mbox-dname and txt-dname: {value:?}"
            )));
        };
        Ok(Self {
            mbox: mbox.to_owned(),
            txt_dname: txt.to_owned(),
        })
    }
}

impl RecordHandler for Rp {
    /// A name that cannot be encoded is an RDATA format error.
    fn wire_body(&self, b: &mut Builder) -> Result<(), Error> {
        let mbox = domain_name_to_wire(&self.mbox)
            .map_err(|e| rdata(format!("RP mbox {:?}: {e}", self.mbox)))?;
        let txt = domain_name_to_wire(&self.txt_dname)
            .map_err(|e| rdata(format!("RP txt-dname {:?}: {e}", self.txt_dname)))?;
        b.append_u16(len16(mbox.len() + txt.len()));
        b.append_bytes(&mbox);
        b.append_bytes(&txt);
        Ok(())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// The factory for RP.
pub(super) fn factory(_rr: &ResourceRecord, value: &str) -> Option<Box<dyn RecordHandler>> {
    boxed(Rp::parse(value))
}
