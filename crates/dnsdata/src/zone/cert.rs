//! CERT (RFC 4398 §2).

use std::any::Any;

use super::builtin::len16;
use super::error::presentation;
use super::registry::{RecordHandler, boxed};
use super::text::parse_decimal;
use super::{Error, ResourceRecord};
use crate::codec::base64_std_decode;
use crate::wire::Builder;

const U8_MAX: u64 = 0xff;
const U16_MAX: u64 = 0xffff;
/// type(2) + key tag(2) + algorithm(1).
const CERT_FIXED_LENGTH: usize = 5;

/// The certificate type mnemonics of RFC 4398 §2.1.
const CERT_TYPE_MNEMONICS: [(&str, u16); 10] = [
    ("PKIX", 1),
    ("SPKI", 2),
    ("PGP", 3),
    ("IPKIX", 4),
    ("ISPKI", 5),
    ("IPGP", 6),
    ("ACPKIX", 7),
    ("IACPKIX", 8),
    ("URI", 253),
    ("OID", 254),
];

/// The RDATA of a CERT record: `type(2) + key-tag(2) + algorithm(1) +
/// certificate`. The algorithm shares the DNSKEY / RRSIG registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cert {
    /// The certificate type.
    pub cert_type: u16,
    /// The key tag.
    pub key_tag: u16,
    /// The algorithm.
    pub algorithm: u8,
    /// The certificate or CRL.
    pub certificate: Vec<u8>,
}

impl Cert {
    /// Parses the presentation form `type key-tag algorithm base64`
    /// (RFC 4398 §2.2). The type is a mnemonic (`PKIX`, …) or a decimal
    /// code; the base64 may be split by whitespace. Fewer than four
    /// fields, or a field that does not decode, is a presentation-form
    /// error.
    pub fn parse(value: &str) -> Result<Self, Error> {
        let parts: Vec<&str> = value.split_whitespace().collect();
        let [t, tag, alg, b64 @ ..] = parts.as_slice() else {
            return Err(presentation(format!("CERT: {value:?}")));
        };
        if b64.is_empty() {
            return Err(presentation(format!("CERT: {value:?}")));
        }
        let cert_type = parse_cert_type(t)?;
        let key_tag = parse_decimal(tag, U16_MAX)
            .ok_or_else(|| presentation(format!("CERT key-tag {tag:?}: invalid")))?
            as u16;
        let algorithm = parse_decimal(alg, U8_MAX)
            .ok_or_else(|| presentation(format!("CERT algorithm {alg:?}: invalid")))?
            as u8;
        let certificate = base64_std_decode(&b64.concat())
            .ok_or_else(|| presentation("CERT certificate base64: invalid base64"))?;
        Ok(Self {
            cert_type,
            key_tag,
            algorithm,
            certificate,
        })
    }
}

/// A certificate type as a mnemonic or a decimal code.
fn parse_cert_type(s: &str) -> Result<u16, Error> {
    if let Some(&(_, v)) = CERT_TYPE_MNEMONICS.iter().find(|(m, _)| *m == s) {
        return Ok(v);
    }
    parse_decimal(s, U16_MAX)
        .map(|v| v as u16)
        .ok_or_else(|| presentation(format!("CERT type {s:?}")))
}

impl RecordHandler for Cert {
    fn wire_body(&self, b: &mut Builder) -> Result<(), Error> {
        b.append_u16(len16(CERT_FIXED_LENGTH + self.certificate.len()));
        b.append_u16(self.cert_type);
        b.append_u16(self.key_tag);
        b.append_u8(self.algorithm);
        b.append_bytes(&self.certificate);
        Ok(())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// The factory for CERT.
pub(super) fn factory(_rr: &ResourceRecord, value: &str) -> Option<Box<dyn RecordHandler>> {
    boxed(Cert::parse(value))
}
