//! NAPTR (RFC 3403, DDDS).

use std::any::Any;

use super::builtin::len16;
use super::error::{presentation, rdata};
use super::hinfo::{append_character_string, check_character_string};
use super::registry::{RecordHandler, boxed};
use super::text::{is_digits, take_token};
use super::{Error, ResourceRecord};
use crate::wire::{Builder, domain_name_to_wire};

const U16_MAX: u64 = 0xffff;
/// order(2) + preference(2) + three length octets.
const NAPTR_FIXED_LENGTH: usize = 7;

/// The RDATA of a NAPTR record (RFC 3403 §4.1): `order(2) +
/// preference(2) + flags + services + regexp + replacement`, the three
/// middle fields character-strings and the replacement an uncompressed
/// domain name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Naptr {
    /// The order.
    pub order: u16,
    /// The preference.
    pub preference: u16,
    /// The flags.
    pub flags: String,
    /// The service parameters.
    pub services: String,
    /// The substitution expression.
    pub regexp: String,
    /// The replacement domain name.
    pub replacement: String,
}

impl Naptr {
    /// Parses `order preference "flags" "services" "regexp" replacement`.
    /// A missing field, an order or preference that is not a number up to
    /// 65535, a field that is not quoted, or an unterminated quote is a
    /// presentation-form error.
    pub fn parse(value: &str) -> Result<Self, Error> {
        let trimmed = value.trim();
        let (order, rest) =
            consume_number(trimmed).map_err(|e| presentation(format!("NAPTR order: {e}")))?;
        let (preference, rest) =
            consume_number(rest).map_err(|e| presentation(format!("NAPTR preference: {e}")))?;
        let (flags, rest) =
            consume_quoted(rest).map_err(|e| presentation(format!("NAPTR flags: {e}")))?;
        let (services, rest) =
            consume_quoted(rest).map_err(|e| presentation(format!("NAPTR services: {e}")))?;
        let (regexp, rest) =
            consume_quoted(rest).map_err(|e| presentation(format!("NAPTR regexp: {e}")))?;
        let replacement = rest
            .split_whitespace()
            .next()
            .ok_or_else(|| presentation(format!("NAPTR: missing replacement in {value:?}")))?;
        Ok(Self {
            order,
            preference,
            flags,
            services,
            regexp,
            replacement: replacement.to_owned(),
        })
    }
}

impl RecordHandler for Naptr {
    /// A character-string over 255 octets, or a replacement that cannot
    /// be encoded, is an RDATA format error.
    fn wire_body(&self, b: &mut Builder) -> Result<(), Error> {
        check_character_string(&self.flags, "NAPTR flags")?;
        check_character_string(&self.services, "NAPTR services")?;
        check_character_string(&self.regexp, "NAPTR regexp")?;
        let replacement = domain_name_to_wire(&self.replacement)
            .map_err(|e| rdata(format!("NAPTR replacement {:?}: {e}", self.replacement)))?;
        let length = NAPTR_FIXED_LENGTH
            + self.flags.len()
            + self.services.len()
            + self.regexp.len()
            + replacement.len();
        b.append_u16(len16(length));
        b.append_u16(self.order);
        b.append_u16(self.preference);
        append_character_string(b, &self.flags);
        append_character_string(b, &self.services);
        append_character_string(b, &self.regexp);
        b.append_bytes(&replacement);
        Ok(())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// The factory for NAPTR.
pub(super) fn factory(_rr: &ResourceRecord, value: &str) -> Option<Box<dyn RecordHandler>> {
    boxed(Naptr::parse(value))
}

/// A leading decimal number up to 65535 and the whitespace after it
/// (`^(\d+)\s+`); returns it and the text after the whitespace.
fn consume_number(s: &str) -> Result<(u16, &str), String> {
    let (tok, rest) = take_token(s)
        .filter(|(t, _)| is_digits(t))
        .ok_or_else(|| format!("expected leading decimal number in {s:?}"))?;
    let n: u64 = tok.parse().map_err(|e| format!("{e}"))?;
    if n > U16_MAX {
        return Err(format!("{n} > 0xFFFF"));
    }
    Ok((n as u16, rest))
}

/// White space between the strings. The CR is what is left of a CR LF within
/// parentheses (UF-077). An LF is not blank: it ends the record (RFC 1035
/// §5.1).
fn is_blank(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\r')
}

/// One `"…"` token after blanks, a backslash taking the next octet
/// literally, then the blanks after it. Returns the unquoted value and
/// the text after the blanks.
fn consume_quoted(s: &str) -> Result<(String, &str), String> {
    let v = s.as_bytes();
    let n = v.len();
    let mut pos = 0;
    while pos < n && is_blank(v[pos]) {
        pos += 1;
    }
    if pos >= n || v[pos] != b'"' {
        return Err(format!("expected quoted string at offset {pos} in {s:?}"));
    }
    pos += 1;
    let mut out = Vec::new();
    while pos < n && v[pos] != b'"' {
        if v[pos] == b'\\' && pos + 1 < n {
            pos += 1;
        }
        out.push(v[pos]);
        pos += 1;
    }
    if pos >= n {
        return Err("unterminated quoted string".to_owned());
    }
    pos += 1; // closing quote
    while pos < n && is_blank(v[pos]) {
        pos += 1;
    }
    // Only ASCII backslashes are dropped, and `pos` stops after ASCII, so
    // both the value and the rest stay UTF-8.
    Ok((String::from_utf8_lossy(&out).into_owned(), &s[pos..]))
}
