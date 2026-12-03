//! URI (RFC 7553).

use std::any::Any;

use super::builtin::len16;
use super::error::presentation;
use super::registry::{RecordHandler, boxed};
use super::text::{is_digits, parse_decimal, take_token};
use super::{Error, ResourceRecord};
use crate::wire::Builder;

const U16_MAX: u64 = 0xffff;
/// priority(2) + weight(2).
const URI_FIXED_LENGTH: usize = 4;

/// The RDATA of a URI record: `priority(2) + weight(2) + target`, the
/// target running to the end of the RDATA with no length octet (RFC 7553
/// §4.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Uri {
    /// The priority.
    pub priority: u16,
    /// The weight.
    pub weight: u16,
    /// The target URI.
    pub target: String,
}

impl Uri {
    /// Parses the presentation form `priority weight "target"` (RFC 7553
    /// §4.4). The target is quoted and holds no `"`. Malformed text or a
    /// number out of range is a presentation-form error.
    pub fn parse(value: &str) -> Result<Self, Error> {
        let malformed = || presentation(format!("URI: {value:?}"));
        let (p, rest) = take_token(value.trim()).ok_or_else(malformed)?;
        let (w, quoted) = take_token(rest).ok_or_else(malformed)?;
        let target = quoted
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .filter(|t| !t.contains('"'))
            .ok_or_else(malformed)?;
        if !is_digits(p) || !is_digits(w) {
            return Err(malformed());
        }
        let field = |tok: &str, what: &str| {
            parse_decimal(tok, U16_MAX)
                .map(|v| v as u16)
                .ok_or_else(|| presentation(format!("URI {what} {tok:?}: out of range")))
        };
        Ok(Self {
            priority: field(p, "priority")?,
            weight: field(w, "weight")?,
            target: target.to_owned(),
        })
    }
}

impl RecordHandler for Uri {
    fn wire_body(&self, b: &mut Builder) -> Result<(), Error> {
        b.append_u16(len16(URI_FIXED_LENGTH + self.target.len()));
        b.append_u16(self.priority);
        b.append_u16(self.weight);
        b.append_bytes(self.target.as_bytes());
        Ok(())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// The factory for URI.
pub(super) fn factory(_rr: &ResourceRecord, value: &str) -> Option<Box<dyn RecordHandler>> {
    boxed(Uri::parse(value))
}
