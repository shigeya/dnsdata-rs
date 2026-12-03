//! DNS code tables: opcodes, rcodes, RR types and classes, DNSSEC
//! algorithms, and the RFC 3597 generic mnemonics.
//!
//! Mirrors dnsdata-go's `types` package. Values are plain integers
//! (`u16` for types, classes and rcodes, `u8` for opcodes and
//! algorithms), so codes this library has no name for still pass
//! through.

mod algorithm;
mod error;
mod opcode;
mod opkey;
mod rcode;
mod rfc3597;
mod rrclass;
mod rrtype;

pub use algorithm::*;
pub use error::Error;
pub use opcode::*;
pub use opkey::{OPKEY_MNEMONIC, opkey_type};
pub use rcode::*;
pub use rfc3597::{rr_class_name, rr_type_name};
pub use rrclass::*;
pub use rrtype::*;

/// The mnemonic paired with `value` in `table`.
fn name_of<T: Copy + PartialEq>(table: &[(T, &'static str)], value: T) -> Option<&'static str> {
    table
        .iter()
        .find(|(v, _)| *v == value)
        .map(|(_, name)| *name)
}

/// The value paired with the mnemonic `name` in `table` (exact match).
fn value_of<T: Copy>(table: &[(T, &'static str)], name: &str) -> Option<T> {
    table.iter().find(|(_, n)| *n == name).map(|(v, _)| *v)
}
