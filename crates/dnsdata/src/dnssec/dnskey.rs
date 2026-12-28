//! DNSKEY (RFC 4034 §2) and CDNSKEY (RFC 7344 §3.2): one wire and
//! presentation format.

use std::any::Any;

use super::canon::{algorithm, number, three_fields_and_rest};
use super::error::presentation;
use super::{Error, crypto};
use crate::codec::base64_std_decode;
use crate::types::ALGO_RSAMD5;
use crate::wire::{Builder, domain_name_to_wire};
use crate::zone::text::strip_ascii_whitespace;
use crate::zone::{self, RecordHandler};

/// The Zone Key flag (RFC 4034 §2.1.1).
const FLAG_ZONE_KEY: u16 = 0x0100;
/// The REVOKE flag (RFC 5011 §7).
const FLAG_REVOKE: u16 = 0x0080;
/// The Secure Entry Point flag (RFC 4034 §2.1.1, RFC 3757).
const FLAG_SEP: u16 = 0x0001;
/// The only valid protocol (RFC 4034 §2.1.2).
const PROTOCOL_DNSSEC: u8 = 3;
/// The octets of flags, protocol and algorithm.
const FIXED_RDATA_LEN: usize = 4;

/// The RDATA of a DNSKEY or CDNSKEY record, with the owner name of the
/// record it came from (used for the DS digest input).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dnskey {
    label: String,
    /// The flags.
    pub flags: u16,
    /// The protocol (3).
    pub protocol: u8,
    /// The algorithm.
    pub algorithm: u8,
    /// The public key field.
    pub key_data: Vec<u8>,
    /// The key tag (RFC 4034 Appendix B), computed on construction.
    pub key_tag: u16,
}

impl Dnskey {
    /// A key from its fields, owned by `label`.
    pub fn new(
        label: impl Into<String>,
        flags: u16,
        protocol: u8,
        algorithm: u8,
        key_data: Vec<u8>,
    ) -> Self {
        let key_tag = key_tag(flags, protocol, algorithm, &key_data);
        Self {
            label: label.into(),
            flags,
            protocol,
            algorithm,
            key_data,
            key_tag,
        }
    }

    /// Parses the presentation form `flags protocol algorithm base64`
    /// (the base64 may be split by whitespace) of a key owned by
    /// `label`. Malformed text is a presentation-form error.
    pub fn parse(label: impl Into<String>, value: &str) -> Result<Self, Error> {
        let ([f, p, a], key) = three_fields_and_rest(value.trim(), 2, "DNSKEY")?;
        let flags = number(f, u64::from(u16::MAX), "DNSKEY flags")? as u16;
        let protocol = number(p, u64::from(u8::MAX), "DNSKEY protocol")? as u8;
        let algorithm = algorithm(a, "DNSKEY algorithm")?;
        let key_data = base64_std_decode(&strip_ascii_whitespace(key))
            .ok_or_else(|| presentation("DNSKEY key base64: invalid base64"))?;
        Ok(Self::new(label, flags, protocol, algorithm, key_data))
    }

    /// The owner name of the record the key came from.
    pub fn label(&self) -> &str {
        &self.label
    }

    /// Whether the Zone Key flag is set.
    pub fn is_zone_key(&self) -> bool {
        self.flags & FLAG_ZONE_KEY != 0
    }

    /// Whether the key may verify RRSIGs: one without the Zone Key flag
    /// (RFC 4034 §2.1.1), or with a protocol other than 3 (§2.1.2), must
    /// not, nor one that its zone has revoked (RFC 5011 §2.1).
    pub(super) fn signs_zone_data(&self) -> bool {
        self.is_zone_key() && self.protocol == PROTOCOL_DNSSEC && self.flags & FLAG_REVOKE == 0
    }

    /// Whether the Secure Entry Point flag is set. It is a hint only and
    /// plays no part in validation.
    pub fn is_secure_entry_point(&self) -> bool {
        self.flags & FLAG_SEP != 0
    }

    /// `flags + protocol + algorithm + key`, the RDATA octets.
    pub fn rdata(&self) -> Vec<u8> {
        let mut b = Builder::new();
        b.append_u16(self.flags);
        b.append_u8(self.protocol);
        b.append_u8(self.algorithm);
        b.append_bytes(&self.key_data);
        b.into_bytes()
    }

    /// The input of a DS digest (RFC 4034 §5.1.4): the owner name in
    /// wire form, then the RDATA.
    pub fn ds_digest_data(&self) -> Result<Vec<u8>, Error> {
        let mut out = domain_name_to_wire(&self.label)?;
        out.extend_from_slice(&self.rdata());
        Ok(out)
    }

    /// Whether `signature` is a valid signature over `data` under this
    /// key. `Ok(false)` for a signature that does not verify; `Err` when
    /// verification cannot be attempted (an unsupported algorithm, key
    /// data or a signature that does not fit the algorithm).
    pub fn verify(&self, data: &[u8], signature: &[u8]) -> Result<bool, Error> {
        crypto::verify(self.algorithm, &self.key_data, data, signature)
    }

    /// The BIND key-file base name, `K<label>+<algorithm>+<key tag>`
    /// (`Kexample.net.+008+12345`).
    pub fn isc_key_base_filename(&self) -> String {
        format!("K{}+{:03}+{:05}", self.label, self.algorithm, self.key_tag)
    }
}

impl RecordHandler for Dnskey {
    fn wire_body(&self, b: &mut Builder) -> Result<(), zone::Error> {
        // Truncated to 16 bits as dnsdata-go's uint16 conversion does.
        b.append_u16((FIXED_RDATA_LEN + self.key_data.len()) as u16);
        b.append_bytes(&self.rdata());
        Ok(())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// The key tag of RFC 4034 Appendix B; for RSAMD5 (B.1) the low 16 bits
/// of the modulus.
fn key_tag(flags: u16, protocol: u8, algorithm: u8, key_data: &[u8]) -> u16 {
    if algorithm == ALGO_RSAMD5 {
        return match key_data {
            [.., hi, lo] => u16::from_be_bytes([*hi, *lo]),
            _ => 0,
        };
    }
    let mut sum = u32::from(flags) + ((u32::from(protocol) << 8) | u32::from(algorithm));
    let (pairs, odd) = key_data.as_chunks::<2>();
    for [hi, lo] in pairs {
        sum = sum.wrapping_add(u32::from(u16::from_be_bytes([*hi, *lo])));
    }
    if let [last] = odd {
        sum = sum.wrapping_add(u32::from(*last) << 8);
    }
    sum = sum.wrapping_add((sum >> 16) & 0xffff);
    (sum & 0xffff) as u16
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rsamd5_key_tag_is_the_low_16_bits() {
        let k = Dnskey::new(
            "example.com.",
            257,
            3,
            ALGO_RSAMD5,
            vec![1, 2, 3, 0xab, 0xcd],
        );
        assert_eq!(k.key_tag, 0xabcd);
        assert_eq!(Dnskey::new("x.", 257, 3, ALGO_RSAMD5, vec![1]).key_tag, 0);
    }

    #[test]
    fn odd_key_data_counts_the_last_octet_high() {
        // 0x0101 + 0x0308 + 0x0102 + 0x0300 = 0x080b
        assert_eq!(key_tag(257, 3, 8, &[1, 2, 3]), 0x080b);
    }
}
