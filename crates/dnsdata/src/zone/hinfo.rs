//! HINFO (RFC 1035 §3.3.2), and the character-string helpers it shares
//! with NAPTR.

use std::any::Any;

use super::builtin::len16;
use super::error::{presentation, rdata};
use super::registry::{RecordHandler, boxed};
use super::{Error, ResourceRecord};
use crate::wire::Builder;

/// The longest character-string (RFC 1035 §3.3).
const MAX_CHARACTER_STRING: usize = 255;

/// The RDATA of an HINFO record: two character-strings, CPU and OS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hinfo {
    /// The CPU type.
    pub cpu: String,
    /// The operating system.
    pub os: String,
}

impl Hinfo {
    /// Parses two character-strings, bare or quoted with backslash
    /// escapes. Fewer than two is a presentation-form error; text after
    /// the second is ignored.
    pub fn parse(value: &str) -> Result<Self, Error> {
        let mut tokens = parse_character_strings(value, 2)
            .map_err(|e| presentation(format!("HINFO: {e}")))?
            .into_iter();
        let (Some(cpu), Some(os)) = (tokens.next(), tokens.next()) else {
            return Err(presentation(format!("HINFO: {value:?}")));
        };
        Ok(Self { cpu, os })
    }
}

impl RecordHandler for Hinfo {
    /// Writes `cpu-length(1) + cpu + os-length(1) + os`; a string over 255
    /// octets is an RDATA format error.
    fn wire_body(&self, b: &mut Builder) -> Result<(), Error> {
        check_character_string(&self.cpu, "HINFO CPU")?;
        check_character_string(&self.os, "HINFO OS")?;
        b.append_u16(len16(2 + self.cpu.len() + self.os.len()));
        append_character_string(b, &self.cpu);
        append_character_string(b, &self.os);
        Ok(())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// The factory for HINFO.
pub(super) fn factory(_rr: &ResourceRecord, value: &str) -> Option<Box<dyn RecordHandler>> {
    boxed(Hinfo::parse(value))
}

/// An RDATA format error when `s` is longer than a character-string may
/// be.
pub(super) fn check_character_string(s: &str, what: &str) -> Result<(), Error> {
    if s.len() > MAX_CHARACTER_STRING {
        return Err(rdata(format!("{what} > 255 octets")));
    }
    Ok(())
}

/// Appends `length(1) + s`; `s` has been checked to fit.
pub(super) fn append_character_string(b: &mut Builder, s: &str) {
    b.append_u8((s.len() & 0xff) as u8);
    b.append_bytes(s.as_bytes());
}

fn is_cs_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r')
}

/// Reads up to `want` character-strings from `value` (RFC 1035 §5.1): a
/// `"…"` token in which a backslash takes the next octet literally, or a
/// bare run of non-blanks taken as is. An unterminated quote runs to the
/// end. Fewer than `want` strings is an error (its text only).
fn parse_character_strings(value: &str, want: usize) -> Result<Vec<String>, String> {
    let v = value.as_bytes();
    let n = v.len();
    let mut out = Vec::with_capacity(want);
    let mut i = 0;
    while out.len() < want && i < n {
        while i < n && is_cs_space(v[i]) {
            i += 1;
        }
        if i >= n {
            break;
        }
        let mut s = Vec::new();
        if v[i] == b'"' {
            i += 1;
            while i < n && v[i] != b'"' {
                if v[i] == b'\\' && i + 1 < n {
                    i += 1;
                }
                s.push(v[i]);
                i += 1;
            }
            if i < n {
                i += 1; // closing quote
            }
        } else {
            while i < n && !is_cs_space(v[i]) {
                s.push(v[i]);
                i += 1;
            }
        }
        // Only ASCII backslashes are dropped, so the octets stay UTF-8.
        out.push(String::from_utf8_lossy(&s).into_owned());
    }
    if out.len() < want {
        return Err(format!(
            "expected {want} character-strings, got {} in {value:?}",
            out.len()
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn character_strings_follow_go() {
        assert_eq!(
            parse_character_strings(r#""a \"b\"" c d"#, 2).unwrap(),
            ["a \"b\"", "c"]
        );
        assert_eq!(parse_character_strings(r#""open"#, 1).unwrap(), ["open"]);
        assert!(parse_character_strings("one", 2).is_err());
        assert!(parse_character_strings("   ", 1).is_err());
    }
}
