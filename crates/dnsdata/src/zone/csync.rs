//! CSYNC, Child-to-Parent Synchronization (RFC 7477).

use std::any::Any;

use super::builtin::len16;
use super::error::presentation;
use super::registry::{RecordHandler, boxed};
use super::text::parse_decimal;
use super::{Error, ResourceRecord};
use crate::types;
use crate::wire::{Builder, encode_type_bitmap};

const U16_MAX: u64 = 0xffff;
const U32_MAX: u64 = 0xffff_ffff;
/// SOA serial(4) + flags(2).
const CSYNC_FIXED_LENGTH: usize = 6;

/// The RDATA of a CSYNC record: `SOA serial(4) + flags(2) + type
/// bitmap` (RFC 7477 §2.1; the bitmap is that of NSEC, RFC 4034
/// §4.1.2). Flags (§3): 0x0001 `immediate`, 0x0002 `soaminimum`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Csync {
    /// The SOA serial.
    pub soa_serial: u32,
    /// The flags.
    pub flags: u16,
    /// The covered types, sorted.
    pub covered_types: Vec<u16>,
    /// The type bitmap of `covered_types`.
    pub type_bitmap: Vec<u8>,
}

impl Csync {
    /// Parses `soa-serial flags type…` (`66 3 A NS AAAA`). Fewer than two
    /// fields, or a serial or flags value that does not decode, is a
    /// presentation-form error. So is a type that is not known: left out,
    /// the record would say something else (UF-076). A type that
    /// `types` has no mnemonic for is written `TYPEnnn` (RFC 3597 §5).
    pub fn parse(value: &str) -> Result<Self, Error> {
        let parts: Vec<&str> = value.split_whitespace().collect();
        let [serial, flags, mnemonics @ ..] = parts.as_slice() else {
            return Err(presentation(format!("CSYNC: {value:?}")));
        };
        let soa_serial = parse_decimal(serial, U32_MAX)
            .ok_or_else(|| presentation(format!("CSYNC soa_serial {serial:?}: invalid")))?
            as u32;
        let flags = parse_decimal(flags, U16_MAX)
            .ok_or_else(|| presentation(format!("CSYNC flags {flags:?}: invalid")))?
            as u16;
        let mut covered_types = mnemonics
            .iter()
            .map(|m| types::string_to_rr_type(m))
            .collect::<Result<Vec<u16>, _>>()
            .map_err(|e| presentation(format!("CSYNC type list: {e}")))?;
        covered_types.sort_unstable();
        let type_bitmap = encode_type_bitmap(&covered_types);
        Ok(Self {
            soa_serial,
            flags,
            covered_types,
            type_bitmap,
        })
    }
}

impl RecordHandler for Csync {
    fn wire_body(&self, b: &mut Builder) -> Result<(), Error> {
        b.append_u16(len16(CSYNC_FIXED_LENGTH + self.type_bitmap.len()));
        b.append_u32(self.soa_serial);
        b.append_u16(self.flags);
        b.append_bytes(&self.type_bitmap);
        Ok(())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// The factory for CSYNC.
pub(super) fn factory(_rr: &ResourceRecord, value: &str) -> Option<Box<dyn RecordHandler>> {
    boxed(Csync::parse(value))
}
