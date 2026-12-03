//! Response codes per RFC 1035 / 6891 / 2845.
//!
//! Values 0-15 fit in the 4-bit header field; values from 16 are EDNS
//! extended rcodes.

use super::{Error, name_of, value_of};

pub const RCODE_NOERROR: u16 = 0;
pub const RCODE_FORMERR: u16 = 1;
pub const RCODE_SERVFAIL: u16 = 2;
pub const RCODE_NXDOMAIN: u16 = 3;
pub const RCODE_NOTIMPL: u16 = 4;
pub const RCODE_REFUSED: u16 = 5;
pub const RCODE_YXDOMAIN: u16 = 6;
pub const RCODE_YXRRSET: u16 = 7;
pub const RCODE_NXRRSET: u16 = 8;
pub const RCODE_NOTAUTH: u16 = 9;
pub const RCODE_NOTZONE: u16 = 10;
/// EDNS BADVERS, which TSIG shares as BADSIG.
pub const RCODE_BADVERS: u16 = 16;
pub const RCODE_BADKEY: u16 = 17;
pub const RCODE_BADTIME: u16 = 18;

const RCODES: &[(u16, &str)] = &[
    (RCODE_NOERROR, "NOERROR"),
    (RCODE_FORMERR, "FORMERR"),
    (RCODE_SERVFAIL, "SERVFAIL"),
    (RCODE_NXDOMAIN, "NXDOMAIN"),
    (RCODE_NOTIMPL, "NOTIMPL"),
    (RCODE_REFUSED, "REFUSED"),
    (RCODE_YXDOMAIN, "YXDOMAIN"),
    (RCODE_YXRRSET, "YXRRSET"),
    (RCODE_NXRRSET, "NXRRSET"),
    (RCODE_NOTAUTH, "NOTAUTH"),
    (RCODE_NOTZONE, "NOTZONE"),
    (RCODE_BADVERS, "BADVERS/SIG"),
    (RCODE_BADKEY, "BADKEY"),
    (RCODE_BADTIME, "BADTIME"),
];

/// The canonical mnemonic for `rcode`, or [`Error::UnknownRCode`].
pub fn rcode_to_string(rcode: u16) -> Result<&'static str, Error> {
    name_of(RCODES, rcode).ok_or_else(|| Error::UnknownRCode(rcode.to_string()))
}

/// The inverse of [`rcode_to_string`].
pub fn string_to_rcode(s: &str) -> Result<u16, Error> {
    value_of(RCODES, s).ok_or_else(|| Error::UnknownRCode(format!("{s:?}")))
}
