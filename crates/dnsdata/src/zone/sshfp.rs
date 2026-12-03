//! SSHFP (RFC 4255 §3.1).

use std::any::Any;

use super::builtin::len16;
use super::error::presentation;
use super::registry::{RecordHandler, boxed};
use super::text::{is_digits, parse_decimal, strip_ascii_whitespace, take_token};
use super::{Error, ResourceRecord};
use crate::codec::hex_decode;
use crate::wire::Builder;

const U8_MAX: u64 = 0xff;

/// The RDATA of an SSHFP record: `algorithm(1) + fp-type(1) +
/// fingerprint`.
///
/// Algorithms: 1 RSA, 2 DSA (RFC 4255), 3 ECDSA (RFC 6594), 4 Ed25519
/// (RFC 7479), 6 Ed448 (RFC 8709). Fingerprint types: 1 SHA-1, 2 SHA-256.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sshfp {
    /// The public key algorithm.
    pub algorithm: u8,
    /// The fingerprint type.
    pub fp_type: u8,
    /// The fingerprint.
    pub fingerprint: Vec<u8>,
}

impl Sshfp {
    /// Parses the presentation form `algorithm fp-type hex`; the hex may
    /// be split by whitespace. Malformed text is a presentation-form
    /// error.
    pub fn parse(value: &str) -> Result<Self, Error> {
        let malformed = || presentation(format!("SSHFP: {value:?}"));
        let (a, rest) = take_token(value.trim()).ok_or_else(malformed)?;
        let (t, data) = take_token(rest).ok_or_else(malformed)?;
        if !is_digits(a) || !is_digits(t) || data.is_empty() || data.contains('\n') {
            return Err(malformed());
        }
        let field = |tok: &str, what: &str| {
            parse_decimal(tok, U8_MAX)
                .map(|v| v as u8)
                .ok_or_else(|| presentation(format!("SSHFP {what} {tok:?}: out of range")))
        };
        let algorithm = field(a, "algorithm")?;
        let fp_type = field(t, "fp-type")?;
        let fingerprint = hex_decode(&strip_ascii_whitespace(data))
            .ok_or_else(|| presentation("SSHFP fingerprint hex: invalid hex"))?;
        Ok(Self {
            algorithm,
            fp_type,
            fingerprint,
        })
    }
}

impl RecordHandler for Sshfp {
    fn wire_body(&self, b: &mut Builder) -> Result<(), Error> {
        b.append_u16(len16(2 + self.fingerprint.len()));
        b.append_u8(self.algorithm);
        b.append_u8(self.fp_type);
        b.append_bytes(&self.fingerprint);
        Ok(())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// The factory for SSHFP.
pub(super) fn factory(_rr: &ResourceRecord, value: &str) -> Option<Box<dyn RecordHandler>> {
    boxed(Sshfp::parse(value))
}
