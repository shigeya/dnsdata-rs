//! The lenient RFC 1035 master-file reader (dnsdata-go `Zone.ReadString`).

use super::Zone;
use super::text::{first_token, is_digits, is_re_space, leading_digits, parse_decimal, take_token};
use crate::types;
use crate::wire::is_fully_qualified;

const ORIGIN_DIRECTIVE: &str = "$ORIGIN";
const TTL_DIRECTIVE: &str = "$TTL";
/// The only class the reader recognises, and the one it implies.
const CLASS_IN: &str = "IN";

/// The fields of one RR line; the class is always `IN`.
struct Line<'a> {
    label: &'a str,
    /// `None` when the line takes the `$TTL` value.
    ttl: Option<u32>,
    rr_type: &'a str,
    value: &'a str,
}

impl<'a> Line<'a> {
    fn new(label: &'a str, ttl: Option<u32>, rr_type: &'a str, value: &'a str) -> Self {
        Self {
            label,
            ttl,
            rr_type,
            value,
        }
    }
}

/// The reader's state across lines.
#[derive(Default)]
struct ReadState {
    continuation: String,
    prev_label: String,
    origin: String,
    default_ttl: u32,
}

impl ReadState {
    /// `name` made absolute against `$ORIGIN`.
    fn qualify(&self, name: &str) -> String {
        // `a\.` is relative (UF-014)
        if self.origin.is_empty() || is_fully_qualified(name) {
            return name.to_owned();
        }
        if name == "@" {
            return self.origin.clone();
        }
        if self.origin == "." {
            return format!("{name}.");
        }
        format!("{name}.{}", self.origin)
    }

    /// Joins parenthesised continuation lines: `None` while a record is
    /// still open, else the logical line. As in dnsdata-go, the last `(`
    /// opens and the last `)` closes, and an empty text before an opening
    /// `(` does not count as open.
    fn join(&mut self, line: &str) -> Option<String> {
        if !self.continuation.is_empty() {
            let Some(at) = line.rfind(')') else {
                push_part(&mut self.continuation, line);
                return None;
            };
            push_part(&mut self.continuation, &line[..at]);
            push_tail(&mut self.continuation, &line[at + 1..]);
            return Some(std::mem::take(&mut self.continuation));
        }
        if let Some(at) = line.rfind('(') {
            self.continuation = line[..at].trim().to_owned();
            push_tail(&mut self.continuation, &line[at + 1..]);
            return None;
        }
        Some(line.to_owned())
    }
}

/// Appends `" " + part.trim()`.
fn push_part(acc: &mut String, part: &str) {
    acc.push(' ');
    acc.push_str(part.trim());
}

/// Appends `" " + tail.trim()` when the trimmed tail is not empty.
fn push_tail(acc: &mut String, tail: &str) {
    if !tail.trim().is_empty() {
        push_part(acc, tail);
    }
}

impl Zone {
    /// Reads RFC 1035 master-file text and adds each RR found. Supports
    /// `$ORIGIN`, `$TTL`, parenthesised continuations, `;` comments, a
    /// line that starts with whitespace inheriting the previous owner,
    /// and an implicit class (`IN`).
    ///
    /// Lines end in LF or CR LF.
    ///
    /// Like dnsdata-go's `ReadString` (and dnsdata-js's `read_string`),
    /// a line that does not parse, such as one with an unknown type or a
    /// TTL out of range, is skipped without an error. After a `$TTL` out
    /// of range, that is every line without a TTL of its own.
    pub fn read_string(&mut self, text: &str) {
        let mut st = ReadState::default();
        for raw in text.split('\n') {
            let line = strip_comment(raw.strip_suffix('\r').unwrap_or(raw)); // UF-047
            if line.chars().all(is_re_space) {
                continue;
            }
            let Some(line) = st.join(line) else {
                continue;
            };
            if let Some(origin) = directive(&line, ORIGIN_DIRECTIVE).and_then(first_token) {
                st.origin = origin.to_owned();
                continue;
            }
            if let Some(ttl) = directive(&line, TTL_DIRECTIVE).and_then(leading_digits) {
                st.default_ttl = parse_ttl(ttl).unwrap_or(0); // out of range: none
                continue;
            }
            let line = if line.starts_with(is_re_space) {
                format!("{}{line}", st.prev_label)
            } else {
                line
            };
            self.read_rr_line(&mut st, &line);
        }
    }

    /// Adds the RR on one logical line. A line form that matches ends
    /// the search even when the record cannot be built, as in dnsdata-go.
    fn read_rr_line(&mut self, st: &mut ReadState, line: &str) {
        let Some(f) = split_rr_line(line, st.default_ttl) else {
            return;
        };
        let owner = st.qualify(f.label);
        let ttl = f.ttl.unwrap_or(st.default_ttl);
        if self
            .add_rr_from_mnemonics(&owner, ttl, CLASS_IN, f.rr_type, f.value)
            .is_ok()
        {
            st.prev_label = f.label.to_owned();
        }
    }
}

/// The digits of a TTL. One that does not fit in its 32 bits is not taken
/// for the largest that does (UF-049).
fn parse_ttl(digits: &str) -> Option<u32> {
    parse_decimal(digits, u64::from(u32::MAX)).map(|n| n as u32)
}

/// The fields of an RR line, by the first form that matches:
/// `label ttl IN type value`, `label ttl type value`, and, once `$TTL`
/// is set, `label IN type value` and `label type value` (the last only
/// with a known type).
fn split_rr_line(line: &str, default_ttl: u32) -> Option<Line<'_>> {
    let (label, rest) = take_token(line)?;
    let (second, rest) = take_token(rest).unzip();
    let rest = rest.unwrap_or("");
    if let Some(ttl) = second.filter(|t| is_digits(t)) {
        let ttl = Some(parse_ttl(ttl)?);
        if let Some((CLASS_IN, after)) = take_token(rest)
            && let Some((rr_type, value)) = take_token(after)
        {
            return Some(Line::new(label, ttl, rr_type, value));
        }
        if let Some((rr_type, value)) = take_token(rest) {
            return Some(Line::new(label, ttl, rr_type, value));
        }
    }
    if default_ttl == 0 {
        return None;
    }
    let second = second?;
    if second == CLASS_IN
        && let Some((rr_type, value)) = take_token(rest)
    {
        return Some(Line::new(label, None, rr_type, value));
    }
    types::string_to_rr_type(second).ok()?;
    Some(Line::new(label, None, second, rest))
}

/// `line` without its comment: everything from the first `;`, and the
/// whitespace right before it (the pattern `\s*;.*$`).
fn strip_comment(line: &str) -> &str {
    match line.find(';') {
        Some(at) => line[..at].trim_end_matches(is_re_space),
        None => line,
    }
}

/// The text after a directive name (`(?i)^\$NAME\s+`), with the
/// whitespace skipped; `None` when `line` is not that directive.
fn directive<'a>(line: &'a str, name: &str) -> Option<&'a str> {
    let head = line.get(..name.len())?;
    let rest = &line[name.len()..];
    if !head.eq_ignore_ascii_case(name) || !rest.starts_with(is_re_space) {
        return None;
    }
    Some(rest.trim_start_matches(is_re_space))
}
