//! DS (RFC 4034 §5) and CDS (RFC 7344 §3.1): one wire and presentation
//! format.

use std::any::Any;

use sha1::{Digest, Sha1};
use sha2::{Sha256, Sha384};

use super::Error;
use super::canon::{number, three_numbers_and_rest};
use super::error::presentation;
use crate::codec::hex_decode;
use crate::wire::Builder;
use crate::zone::text::strip_ascii_whitespace;
use crate::zone::{self, RecordHandler};

/// DS digest type SHA-1 (RFC 3658).
pub const DIGEST_SHA1: u8 = 1;
/// DS digest type SHA-256 (RFC 4509).
pub const DIGEST_SHA256: u8 = 2;
/// DS digest type SHA-384 (RFC 6605).
pub const DIGEST_SHA384: u8 = 4;
/// The octets of key tag, algorithm and digest type.
const FIXED_RDATA_LEN: usize = 4;

/// The RDATA of a DS or CDS record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ds {
    /// The key tag of the DNSKEY it names.
    pub key_tag: u16,
    /// The algorithm of the DNSKEY it names.
    pub algorithm: u8,
    /// The digest type.
    pub digest_type: u8,
    /// The digest.
    pub digest: Vec<u8>,
}

impl Ds {
    /// A record from its fields (dnsdata-go `NewDS`). To derive one from a
    /// key, use `signer::Key::ds` (the `signer` feature).
    pub fn new(key_tag: u16, algorithm: u8, digest_type: u8, digest: Vec<u8>) -> Self {
        Self {
            key_tag,
            algorithm,
            digest_type,
            digest,
        }
    }

    /// Parses the presentation form `key-tag algorithm digest-type hex`
    /// (the hex may be split by whitespace). Malformed text is a
    /// presentation-form error.
    pub fn parse(value: &str) -> Result<Self, Error> {
        let ([k, a, d], digest) = three_numbers_and_rest(value.trim(), "DS")?;
        Ok(Self {
            key_tag: number(k, u64::from(u16::MAX), "DS key-tag")? as u16,
            algorithm: number(a, u64::from(u8::MAX), "DS algorithm")? as u8,
            digest_type: number(d, u64::from(u8::MAX), "DS digest-type")? as u8,
            digest: hex_decode(&strip_ascii_whitespace(digest))
                .ok_or_else(|| presentation("DS digest hex: invalid hex"))?,
        })
    }

    /// The RDATA octets.
    pub fn rdata(&self) -> Vec<u8> {
        let mut b = Builder::new();
        b.append_u16(self.key_tag);
        b.append_u8(self.algorithm);
        b.append_u8(self.digest_type);
        b.append_bytes(&self.digest);
        b.into_bytes()
    }

    /// Whether the digest of `key_digest_data` (normally
    /// [`super::Dnskey::ds_digest_data`]) under this record's digest type
    /// equals its digest, compared in constant time. A digest type other
    /// than SHA-1, SHA-256 or SHA-384 is an unsupported-algorithm error.
    pub fn verify_digest(&self, key_digest_data: &[u8]) -> Result<bool, Error> {
        let computed = ds_digest(self.digest_type, key_digest_data)?;
        Ok(constant_time_eq(&computed, &self.digest))
    }
}

impl RecordHandler for Ds {
    fn wire_body(&self, b: &mut Builder) -> Result<(), zone::Error> {
        // Truncated to 16 bits as dnsdata-go's uint16 conversion does.
        b.append_u16((FIXED_RDATA_LEN + self.digest.len()) as u16);
        b.append_bytes(&self.rdata());
        Ok(())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Whether `t` is a DS digest type implemented here (dnsdata-go
/// `SupportsDigestType`).
pub fn supports_digest_type(t: u8) -> bool {
    matches!(t, DIGEST_SHA1 | DIGEST_SHA256 | DIGEST_SHA384)
}

fn ds_digest(digest_type: u8, data: &[u8]) -> Result<Vec<u8>, Error> {
    match digest_type {
        DIGEST_SHA1 => Ok(Sha1::digest(data).to_vec()),
        DIGEST_SHA256 => Ok(Sha256::digest(data).to_vec()),
        DIGEST_SHA384 => Ok(Sha384::digest(data).to_vec()),
        t => Err(Error::UnsupportedAlgorithm(format!("DS digest type {t}"))),
    }
}

/// Go's `subtle.ConstantTimeCompare(a, b) == 1`.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constant_time_eq_cases() {
        assert!(constant_time_eq(b"ab", b"ab"));
        assert!(!constant_time_eq(b"ab", b"ac"));
        assert!(!constant_time_eq(b"ab", b"a"));
        assert!(constant_time_eq(b"", b""));
    }
}
