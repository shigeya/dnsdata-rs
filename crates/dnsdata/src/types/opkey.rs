//! The OPKEY RR type (draft-shigeya-dns-opkey). IANA has not allocated
//! its type value yet; until then OPKEY RDATA is published as a TLSA
//! RRset, and nothing here hands out a number for it.

use super::Error;
use super::rrtype::TYPE_INVALID;

/// The mnemonic of the OPKEY RR type.
pub const OPKEY_MNEMONIC: &str = "OPKEY";

/// The OPKEY type value; [`TYPE_INVALID`] stands for "not allocated".
///
/// Private on purpose: 0 is already [`TYPE_INVALID`], so a public
/// `TYPE_OPKEY = 0` would silently alias it. Callers get the value from
/// [`opkey_type`], which fails until the value is allocated. When it is,
/// this constant is the only line to change. Never set it to a
/// private-use value (65280-65534).
const OPKEY_TYPE_VALUE: u16 = TYPE_INVALID;

/// The OPKEY type value, or [`Error::OpkeyTypeUnallocated`] while IANA
/// has not allocated one. Code that would put OPKEY on the wire takes the
/// value from here, so it cannot send type 0 by accident.
pub fn opkey_type() -> Result<u16, Error> {
    if !opkey_allocated() {
        return Err(Error::OpkeyTypeUnallocated);
    }
    Ok(OPKEY_TYPE_VALUE)
}

const fn opkey_allocated() -> bool {
    OPKEY_TYPE_VALUE != TYPE_INVALID
}

/// Whether `t` is the allocated OPKEY type value. Always false while the
/// value is not allocated.
pub(super) fn is_opkey_type(t: u16) -> bool {
    opkey_allocated() && t == OPKEY_TYPE_VALUE
}

/// The `"OPKEY"` branch of [`super::string_to_rr_type`].
pub(super) fn opkey_from_mnemonic() -> Result<u16, Error> {
    opkey_type().map_err(|_| Error::OpkeyMnemonicUnallocated)
}
