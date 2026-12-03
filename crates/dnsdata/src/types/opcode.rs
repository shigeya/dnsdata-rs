//! Opcodes per RFC 1035 / 1996 / 2136.

use super::{Error, name_of, value_of};

pub const OPCODE_QUERY: u8 = 0;
/// Deprecated (RFC 3425).
pub const OPCODE_IQUERY: u8 = 1;
pub const OPCODE_STATUS: u8 = 2;
/// RFC 1996. Opcode 3 is reserved.
pub const OPCODE_NOTIFY: u8 = 4;
/// RFC 2136.
pub const OPCODE_UPDATE: u8 = 5;

const OPCODES: &[(u8, &str)] = &[
    (OPCODE_QUERY, "Query"),
    (OPCODE_IQUERY, "IQuery"),
    (OPCODE_STATUS, "Status"),
    (OPCODE_NOTIFY, "Notify"),
    (OPCODE_UPDATE, "Update"),
];

/// The canonical mnemonic for `opcode`, or [`Error::UnknownOpCode`].
pub fn opcode_to_string(opcode: u8) -> Result<&'static str, Error> {
    name_of(OPCODES, opcode).ok_or_else(|| Error::UnknownOpCode(opcode.to_string()))
}

/// The inverse of [`opcode_to_string`].
pub fn string_to_opcode(s: &str) -> Result<u8, Error> {
    value_of(OPCODES, s).ok_or_else(|| Error::UnknownOpCode(format!("{s:?}")))
}
