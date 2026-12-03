//! DNSSEC algorithm numbers per the IANA "DNS Security Algorithm
//! Numbers" registry (RFC 4034 §A.1, RFC 5702, RFC 5933, RFC 6605,
//! RFC 8080).

use super::{Error, name_of, value_of};

/// Reserved (RFC 4034).
pub const ALGO_DELETED: u8 = 0;
/// Deprecated by RFC 6944.
pub const ALGO_RSAMD5: u8 = 1;
pub const ALGO_DH: u8 = 2;
pub const ALGO_DSA: u8 = 3;
pub const ALGO_RSASHA1: u8 = 5;
pub const ALGO_DSANSEC3SHA1: u8 = 6;
pub const ALGO_RSASHA1NSEC3SHA1: u8 = 7;
pub const ALGO_RSASHA256: u8 = 8;
pub const ALGO_RSASHA512: u8 = 10;
/// Deprecated.
pub const ALGO_ECCGOST: u8 = 12;
pub const ALGO_ECDSAP256SHA256: u8 = 13;
pub const ALGO_ECDSAP384SHA384: u8 = 14;
pub const ALGO_ED25519: u8 = 15;
pub const ALGO_ED448: u8 = 16;
pub const ALGO_INDIRECT: u8 = 252;
pub const ALGO_PRIVATEDNS: u8 = 253;
pub const ALGO_PRIVATEOID: u8 = 254;

const ALGORITHMS: &[(u8, &str)] = &[
    (ALGO_DELETED, "DELETE"),
    (ALGO_RSAMD5, "RSAMD5"),
    (ALGO_DH, "DH"),
    (ALGO_DSA, "DSA"),
    (ALGO_RSASHA1, "RSASHA1"),
    (ALGO_DSANSEC3SHA1, "DSA-NSEC3-SHA1"),
    (ALGO_RSASHA1NSEC3SHA1, "RSASHA1-NSEC3-SHA1"),
    (ALGO_RSASHA256, "RSASHA256"),
    (ALGO_RSASHA512, "RSASHA512"),
    (ALGO_ECCGOST, "ECC-GOST"),
    (ALGO_ECDSAP256SHA256, "ECDSAP256SHA256"),
    (ALGO_ECDSAP384SHA384, "ECDSAP384SHA384"),
    (ALGO_ED25519, "ED25519"),
    (ALGO_ED448, "ED448"),
    (ALGO_INDIRECT, "INDIRECT"),
    (ALGO_PRIVATEDNS, "PRIVATEDNS"),
    (ALGO_PRIVATEOID, "PRIVATEOID"),
];

/// The canonical mnemonic for a DNSSEC algorithm number, or
/// [`Error::UnknownAlgo`].
pub fn algorithm_to_string(a: u8) -> Result<&'static str, Error> {
    name_of(ALGORITHMS, a).ok_or_else(|| Error::UnknownAlgo(a.to_string()))
}

/// The inverse of [`algorithm_to_string`].
pub fn string_to_algorithm(s: &str) -> Result<u8, Error> {
    value_of(ALGORITHMS, s).ok_or_else(|| Error::UnknownAlgo(format!("{s:?}")))
}

/// Whether the chain validator can verify signatures made with `a`: RSA
/// (SHA-1 / SHA-256 / SHA-512), ECDSA (P-256 / P-384) and Ed25519. Ed448
/// and the deprecated algorithms are named but not validated.
pub fn algorithm_supported(a: u8) -> bool {
    matches!(
        a,
        ALGO_RSASHA1
            | ALGO_RSASHA1NSEC3SHA1
            | ALGO_RSASHA256
            | ALGO_RSASHA512
            | ALGO_ECDSAP256SHA256
            | ALGO_ECDSAP384SHA384
            | ALGO_ED25519
    )
}
