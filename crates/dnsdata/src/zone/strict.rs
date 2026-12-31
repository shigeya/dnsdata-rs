//! The strict RFC 1035 master-file reader (dnsdata-go
//! `Zone.ReadStringStrict`).

use std::fmt;

use super::canonical::encode_rdata;
use super::error::{presentation, rdata};
use super::rr::GENERIC_RDATA_MARKER;
use super::text::parse_decimal;
use super::{Error, Registry, ResourceRecord, Zone};
use crate::types;
use crate::wire::{domain_name_to_wire, is_fully_qualified, split_labels};

const U32_MAX: u64 = 0xffff_ffff;
/// The TTL and the class may come before the type, in either order.
const MAX_FIELDS_BEFORE_TYPE: usize = 2;

/// A master-file line that [`Zone::read_string_strict`] rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    /// The 1-based number of the first physical line of the record (a
    /// parenthesised record may span several).
    pub line: usize,
    /// The text of the record.
    pub text: String,
    /// What was wrong: a presentation-form or an RDATA format error.
    pub error: Error,
}

impl ParseError {
    /// Whether the cause is a presentation-form error.
    pub fn is_presentation_format(&self) -> bool {
        self.error.is_presentation_format()
    }

    /// Whether the cause is an RDATA format error.
    pub fn is_rdata_format(&self) -> bool {
        self.error.is_rdata_format()
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "zone line {}: {}", self.line, self.error)
    }
}

impl std::error::Error for ParseError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

impl Zone {
    /// Reads RFC 1035 master-file text like [`Zone::read_string`], but
    /// rejects, instead of skipping, anything it cannot turn into a
    /// record: unknown types or classes, relative owners without
    /// `$ORIGIN`, records without a TTL, malformed RDATA (RFC 3597
    /// generic RDATA whose length does not match included), types with
    /// no encoder, and directives other than `$ORIGIN` and `$TTL`.
    ///
    /// Every record is encoded once with `reg` as a check, so a value
    /// that would encode to nothing is caught here. The zone changes only
    /// when the whole text reads; on an error it is left as it was.
    ///
    /// Unlike `read_string`, a `;` inside a quoted string is data, the
    /// class may be any mnemonic or `CLASS<n>`, and the TTL and the class
    /// may come in either order. Names inside RDATA are not qualified
    /// with `$ORIGIN`; write them fully qualified.
    pub fn read_string_strict(&mut self, text: &str, reg: &Registry) -> Result<(), ParseError> {
        let lines = logical_lines(text)?;
        let mut st = StrictState::default();
        let mut parsed = Vec::new();
        for ll in &lines {
            match st.parse(ll, reg) {
                Ok(Some(rr)) => parsed.push(rr),
                Ok(None) => {}
                Err(error) => {
                    return Err(ParseError {
                        line: ll.num,
                        text: ll.text.clone(),
                        error,
                    });
                }
            }
        }
        for rr in parsed {
            self.add_rr(rr);
        }
        Ok(())
    }
}

/// One record or directive after comments are removed and parentheses
/// joined.
struct LogicalLine {
    /// The first physical line, 1-based.
    num: usize,
    /// The joined text, parentheses removed.
    text: String,
    /// Whether the first physical line starts with a blank: the owner is
    /// inherited.
    inherits: bool,
}

/// Strips comments and joins parenthesised continuations. Quotes protect
/// `;`, `(` and `)`.
fn logical_lines(text: &str) -> Result<Vec<LogicalLine>, ParseError> {
    let mut out = Vec::new();
    let mut cur: Option<LogicalLine> = None;
    let mut depth = 0;
    for (i, raw) in text.split('\n').enumerate() {
        let (body, d) = strip_line(raw, depth).map_err(|error| ParseError {
            line: i + 1,
            text: raw.to_owned(),
            error,
        })?;
        depth = d;
        if cur.is_none() && body.trim().is_empty() {
            continue;
        }
        let ll = cur.get_or_insert_with(|| LogicalLine {
            num: i + 1,
            text: String::new(),
            inherits: raw.starts_with([' ', '\t']),
        });
        ll.text.push(' ');
        ll.text.push_str(&body);
        if depth == 0 {
            ll.text = ll.text.trim().to_owned();
            out.extend(cur.take());
        }
    }
    if let Some(ll) = cur {
        return Err(ParseError {
            line: ll.num,
            text: ll.text,
            error: presentation("unclosed parenthesis"),
        });
    }
    Ok(out)
}

/// One physical line without its comment and with its parentheses
/// turned into blanks, and the parenthesis depth after it. A backslash
/// keeps the next octet as it is.
fn strip_line(line: &str, mut depth: u32) -> Result<(String, u32), Error> {
    let v = line.as_bytes();
    let mut out = Vec::with_capacity(v.len());
    let mut in_quote = false;
    let mut i = 0;
    while i < v.len() {
        let mut c = v[i];
        match c {
            b'\\' if i + 1 < v.len() => {
                out.push(c);
                i += 1;
                c = v[i];
            }
            b'"' => in_quote = !in_quote,
            _ if in_quote => {}
            b';' => break,
            b'(' => {
                depth += 1;
                c = b' ';
            }
            b')' => {
                depth = depth
                    .checked_sub(1)
                    .ok_or_else(|| presentation("unbalanced ')'"))?;
                c = b' ';
            }
            _ => {}
        }
        out.push(c);
        i += 1;
    }
    // Only ASCII is replaced or cut at, so the octets stay UTF-8.
    Ok((String::from_utf8_lossy(&out).into_owned(), depth))
}

/// The directives and the inherited owner, carried across lines.
#[derive(Default)]
struct StrictState {
    origin: String,
    default_ttl: Option<u32>,
    prev_owner: String,
}

impl StrictState {
    /// Reads one logical line: a record, or `None` for a directive.
    fn parse(&mut self, ll: &LogicalLine, reg: &Registry) -> Result<Option<ResourceRecord>, Error> {
        if !ll.inherits && ll.text.starts_with('$') {
            self.directive(&ll.text)?;
            return Ok(None);
        }
        let spans = field_spans(&ll.text);
        let (owner, spans) = if ll.inherits {
            (self.prev_owner.clone(), spans.as_slice())
        } else {
            let ((start, end), rest) = spans
                .split_first()
                .ok_or_else(|| presentation("missing owner"))?;
            (self.qualify(&ll.text[*start..*end])?, rest)
        };
        if owner.is_empty() {
            return Err(presentation("no owner to inherit"));
        }
        let rr = self.record(&owner, &ll.text, spans, reg)?;
        self.prev_owner = owner;
        Ok(Some(rr))
    }

    /// `$ORIGIN <absolute name>` or `$TTL <seconds>`.
    fn directive(&mut self, text: &str) -> Result<(), Error> {
        let fields: Vec<&str> = text.split_whitespace().collect();
        let name = fields.first().copied().unwrap_or_default();
        match name.to_ascii_uppercase().as_str() {
            "$ORIGIN" => match fields.as_slice() {
                [_, origin] if is_fully_qualified(origin) => {
                    self.origin = (*origin).to_owned();
                    Ok(())
                }
                _ => Err(presentation("$ORIGIN needs one absolute name")),
            },
            "$TTL" => {
                let [_, ttl] = fields.as_slice() else {
                    return Err(presentation("$TTL needs one value"));
                };
                let ttl = parse_decimal(ttl, U32_MAX)
                    .ok_or_else(|| presentation(format!("$TTL {ttl:?}")))?;
                self.default_ttl = Some(ttl as u32);
                Ok(())
            }
            _ => Err(presentation(format!("unsupported directive {name}"))),
        }
    }

    /// An owner token made absolute, checked to encode.
    fn qualify(&self, token: &str) -> Result<String, Error> {
        let name = if token == "@" {
            if self.origin.is_empty() {
                return Err(presentation("@ without $ORIGIN"));
            }
            self.origin.clone()
        } else if is_fully_qualified(token) {
            // `a\.` is relative (UF-014)
            token.to_owned()
        } else if self.origin.is_empty() {
            return Err(presentation(format!(
                "relative owner {token:?} without $ORIGIN"
            )));
        } else if self.origin == "." {
            format!("{token}.")
        } else {
            format!("{token}.{}", self.origin)
        };
        if name != "." && split_labels(&name).contains(&"") {
            return Err(presentation(format!("owner {name:?} has an empty label")));
        }
        domain_name_to_wire(&name).map_err(|e| presentation(format!("owner {name:?}: {e}")))?;
        Ok(name)
    }

    /// Reads `[ttl] [class] type rdata` (the TTL and the class in either
    /// order) from the fields at `spans`, and checks that the record
    /// encodes.
    fn record(
        &self,
        owner: &str,
        text: &str,
        spans: &[(usize, usize)],
        reg: &Registry,
    ) -> Result<ResourceRecord, Error> {
        let mut ttl = self.default_ttl;
        let mut class = types::CLASS_IN;
        let mut i = 0;
        while i < spans.len().min(MAX_FIELDS_BEFORE_TYPE) {
            let tok = &text[spans[i].0..spans[i].1];
            if let Some(n) = parse_decimal(tok, U32_MAX) {
                ttl = Some(n as u32);
            } else if let Ok(c) = types::string_to_rr_class(tok) {
                class = c;
            } else {
                break;
            }
            i += 1;
        }
        let &(start, end) = spans.get(i).ok_or_else(|| presentation("missing type"))?;
        let rr_type = types::string_to_rr_type(&text[start..end]).map_err(Error::Mnemonic)?;
        let ttl = ttl.ok_or_else(|| presentation("no TTL and no $TTL"))?;
        let value = collapse_blanks(&text[end..]);
        if value.is_empty() {
            return Err(presentation("missing RDATA"));
        }
        let rr = ResourceRecord::new(owner, ttl, class, rr_type, value);
        check_encodes(&rr, reg)?;
        Ok(rr)
    }
}

fn is_blank(c: u8) -> bool {
    c == b' ' || c == b'\t'
}

/// The `[start, end)` offsets of the blank-separated fields of `s`. Only
/// the owner, TTL, class and type are read through them; the RDATA is the
/// rest of the text.
fn field_spans(s: &str) -> Vec<(usize, usize)> {
    let v = s.as_bytes();
    let mut out = Vec::new();
    let mut start = None;
    for i in 0..=v.len() {
        let blank = i == v.len() || is_blank(v[i]);
        match start {
            Some(st) if blank => {
                out.push((st, i));
                start = None;
            }
            None if !blank => start = Some(i),
            _ => {}
        }
    }
    out
}

/// `s` trimmed, with each run of blanks outside double quotes turned into
/// one space.
fn collapse_blanks(s: &str) -> String {
    let v = s.as_bytes();
    let mut out = Vec::with_capacity(v.len());
    let mut in_quote = false;
    let mut pending_space = false;
    let mut i = 0;
    while i < v.len() {
        let mut c = v[i];
        if !in_quote && is_blank(c) {
            pending_space = !out.is_empty();
            i += 1;
            continue;
        }
        if pending_space {
            out.push(b' ');
            pending_space = false;
        }
        if c == b'\\' && i + 1 < v.len() {
            out.push(c);
            i += 1;
            c = v[i];
        } else if c == b'"' {
            in_quote = !in_quote;
        }
        out.push(c);
        i += 1;
    }
    // Only ASCII blanks are dropped, so the octets stay UTF-8.
    String::from_utf8_lossy(&out).into_owned()
}

/// The number of fields in front of the list of type mnemonics that the
/// RDATA of the type ends in; `None` when it ends in no such list.
fn type_list_start(rr_type: u16) -> Option<usize> {
    match rr_type {
        types::TYPE_NSEC => Some(1),
        types::TYPE_NSEC3 => Some(5),
        types::TYPE_CSYNC => Some(2),
        _ => None,
    }
}

/// Encodes `rr` once: an error, or no octets at all (no encoder for the
/// type), rejects it. So does a mnemonic in a list of types that is not
/// known: the handlers of NSEC and NSEC3 leave it out, and the record would
/// say that the type does not exist (UF-061).
fn check_encodes(rr: &ResourceRecord, reg: &Registry) -> Result<(), Error> {
    // The list first: its error names the type, that of a handler does not.
    check_type_list(rr)?;
    encode_rdata(rr, reg).map_err(|e| {
        if e.is_rdata_format() || e.is_presentation_format() {
            e
        } else {
            rdata(e.to_string())
        }
    })?;
    Ok(())
}

fn check_type_list(rr: &ResourceRecord) -> Result<(), Error> {
    let mut fields = rr.value.split_whitespace().peekable();
    let Some(start) = type_list_start(rr.rr_type) else {
        return Ok(());
    };
    if fields.peek() == Some(&GENERIC_RDATA_MARKER) {
        return Ok(());
    }
    for name in fields.skip(start) {
        types::string_to_rr_type(name).map_err(|e| rdata(format!("type list: {e}")))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_line_keeps_quoted_and_escaped_text() {
        assert_eq!(
            strip_line(r#"a "b;(c)" ; d"#, 0).unwrap(),
            (r#"a "b;(c)" "#.to_owned(), 0)
        );
        assert_eq!(
            strip_line(r"a \; b ( c", 0).unwrap(),
            (r"a \; b   c".to_owned(), 1)
        );
        assert!(strip_line(")", 0).is_err());
    }

    #[test]
    fn collapse_blanks_keeps_quoted_blanks() {
        assert_eq!(collapse_blanks("  a \t b  \"c  d\"  "), "a b \"c  d\"");
        assert_eq!(collapse_blanks(r#" \"  x"#), r#"\" x"#);
    }

    #[test]
    fn field_spans_split_on_blanks_only() {
        assert_eq!(field_spans(" ab\tc  d"), [(1, 3), (4, 5), (7, 8)]);
        assert!(field_spans("").is_empty());
    }
}
