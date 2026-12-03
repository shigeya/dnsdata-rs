//! RR type constants per the IANA "Resource Record (RR) TYPEs" registry.

use super::opkey::{OPKEY_MNEMONIC, is_opkey_type, opkey_from_mnemonic};
use super::rfc3597::{GENERIC_TYPE_PREFIX, parse_generic_mnemonic};
use super::{Error, name_of, value_of};

pub const TYPE_INVALID: u16 = 0;
pub const TYPE_A: u16 = 1;
pub const TYPE_NS: u16 = 2;
pub const TYPE_CNAME: u16 = 5;
pub const TYPE_SOA: u16 = 6;
pub const TYPE_PTR: u16 = 12;
pub const TYPE_HINFO: u16 = 13;
pub const TYPE_MX: u16 = 15;
pub const TYPE_TXT: u16 = 16;
pub const TYPE_RP: u16 = 17;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_LOC: u16 = 29;
pub const TYPE_SRV: u16 = 33;
pub const TYPE_NAPTR: u16 = 35;
pub const TYPE_CERT: u16 = 37;
pub const TYPE_DNAME: u16 = 39;
pub const TYPE_OPT: u16 = 41;
pub const TYPE_DS: u16 = 43;
pub const TYPE_SSHFP: u16 = 44;
pub const TYPE_RRSIG: u16 = 46;
pub const TYPE_NSEC: u16 = 47;
pub const TYPE_DNSKEY: u16 = 48;
pub const TYPE_NSEC3: u16 = 50;
pub const TYPE_NSEC3PARAM: u16 = 51;
pub const TYPE_TLSA: u16 = 52;
pub const TYPE_SMIMEA: u16 = 53;
pub const TYPE_CDS: u16 = 59;
pub const TYPE_CDNSKEY: u16 = 60;
pub const TYPE_OPENPGPKEY: u16 = 61;
pub const TYPE_CSYNC: u16 = 62;
pub const TYPE_SVCB: u16 = 64;
pub const TYPE_HTTPS: u16 = 65;
pub const TYPE_EUI48: u16 = 108;
pub const TYPE_EUI64: u16 = 109;
pub const TYPE_URI: u16 = 256;
pub const TYPE_CAA: u16 = 257;

const RR_TYPES: &[(u16, &str)] = &[
    (TYPE_INVALID, "INVALID"),
    (TYPE_A, "A"),
    (TYPE_NS, "NS"),
    (TYPE_CNAME, "CNAME"),
    (TYPE_SOA, "SOA"),
    (TYPE_PTR, "PTR"),
    (TYPE_HINFO, "HINFO"),
    (TYPE_MX, "MX"),
    (TYPE_TXT, "TXT"),
    (TYPE_RP, "RP"),
    (TYPE_AAAA, "AAAA"),
    (TYPE_LOC, "LOC"),
    (TYPE_SRV, "SRV"),
    (TYPE_NAPTR, "NAPTR"),
    (TYPE_CERT, "CERT"),
    (TYPE_DNAME, "DNAME"),
    (TYPE_OPT, "OPT"),
    (TYPE_DS, "DS"),
    (TYPE_SSHFP, "SSHFP"),
    (TYPE_RRSIG, "RRSIG"),
    (TYPE_NSEC, "NSEC"),
    (TYPE_DNSKEY, "DNSKEY"),
    (TYPE_NSEC3, "NSEC3"),
    (TYPE_NSEC3PARAM, "NSEC3PARAM"),
    (TYPE_TLSA, "TLSA"),
    (TYPE_SMIMEA, "SMIMEA"),
    (TYPE_CDS, "CDS"),
    (TYPE_CDNSKEY, "CDNSKEY"),
    (TYPE_OPENPGPKEY, "OPENPGPKEY"),
    (TYPE_CSYNC, "CSYNC"),
    (TYPE_SVCB, "SVCB"),
    (TYPE_HTTPS, "HTTPS"),
    (TYPE_EUI48, "EUI48"),
    (TYPE_EUI64, "EUI64"),
    (TYPE_URI, "URI"),
    (TYPE_CAA, "CAA"),
];

/// Types acceptable in the qtype field of a request. The same set as
/// dnsdata-go: neither INVALID nor OPT, and CAA is not in it either.
const QTYPES_FOR_REQUEST: &[u16] = &[
    TYPE_A,
    TYPE_NS,
    TYPE_CNAME,
    TYPE_SOA,
    TYPE_PTR,
    TYPE_HINFO,
    TYPE_MX,
    TYPE_TXT,
    TYPE_RP,
    TYPE_AAAA,
    TYPE_LOC,
    TYPE_SRV,
    TYPE_NAPTR,
    TYPE_CERT,
    TYPE_DNAME,
    TYPE_DS,
    TYPE_SSHFP,
    TYPE_RRSIG,
    TYPE_NSEC,
    TYPE_DNSKEY,
    TYPE_NSEC3,
    TYPE_NSEC3PARAM,
    TYPE_TLSA,
    TYPE_SMIMEA,
    TYPE_CDS,
    TYPE_CDNSKEY,
    TYPE_OPENPGPKEY,
    TYPE_CSYNC,
    TYPE_SVCB,
    TYPE_HTTPS,
    TYPE_EUI48,
    TYPE_EUI64,
    TYPE_URI,
];

/// The canonical mnemonic for an RR type code, or
/// [`Error::UnknownRRType`] for a value without one.
pub fn rr_type_to_string(t: u16) -> Result<&'static str, Error> {
    if is_opkey_type(t) {
        return Ok(OPKEY_MNEMONIC);
    }
    name_of(RR_TYPES, t).ok_or_else(|| Error::UnknownRRType(t.to_string()))
}

/// The inverse of [`rr_type_to_string`]. Also accepts the RFC 3597 §5
/// generic form `TYPE<n>` (prefix case-insensitive) for any type.
pub fn string_to_rr_type(s: &str) -> Result<u16, Error> {
    if let Some(t) = parse_generic_mnemonic(s, GENERIC_TYPE_PREFIX) {
        return Ok(t);
    }
    if s == OPKEY_MNEMONIC {
        return opkey_from_mnemonic();
    }
    value_of(RR_TYPES, s).ok_or_else(|| Error::UnknownRRType(format!("{s:?}")))
}

/// Whether `t` is acceptable in the qtype field of a DNS request.
/// Meta-types (OPT) and obsolete types return false, and so does OPKEY
/// until its type value is allocated.
pub fn qtype_valid_for_request(t: u16) -> bool {
    is_opkey_type(t) || QTYPES_FOR_REQUEST.contains(&t)
}
