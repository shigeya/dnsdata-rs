//! Presentation-text helpers that reproduce what dnsdata-go gets from
//! `strconv.ParseUint` and its RE2 patterns, so the same text is accepted
//! and rejected on both sides.

/// RE2's `\s`: space, tab, LF, FF, CR (the same set as
/// `u8::is_ascii_whitespace`).
pub(crate) fn is_re_space(c: char) -> bool {
    c.is_ascii_whitespace()
}

/// `strconv.ParseUint(s, 10, bits)` with `max` = 2^bits - 1: `None` for
/// an empty string, a character that is not an ASCII digit (a sign
/// included), or a value above `max`.
pub(crate) fn parse_decimal(s: &str, max: u64) -> Option<u64> {
    if !is_digits(s) {
        return None;
    }
    s.parse::<u64>().ok().filter(|&v| v <= max)
}

/// Splits `s` as the RE2 pattern `^(\S+)\s+` does: a token that starts
/// `s`, then at least one `\s`. Returns the token and the text after the
/// run of `\s` (which starts with a non-space or is empty).
pub(crate) fn take_token(s: &str) -> Option<(&str, &str)> {
    let end = s.find(is_re_space)?;
    if end == 0 {
        return None;
    }
    Some((&s[..end], s[end..].trim_start_matches(is_re_space)))
}

/// `^(\S+)` alone: the token that starts `s`, if `s` does not start with
/// a space.
pub(super) fn first_token(s: &str) -> Option<&str> {
    let end = s.find(is_re_space).unwrap_or(s.len());
    (end > 0).then(|| &s[..end])
}

/// `^(\d+)`: the run of ASCII digits that starts `s`, if any.
pub(super) fn leading_digits(s: &str) -> Option<&str> {
    let end = s
        .bytes()
        .position(|c| !c.is_ascii_digit())
        .unwrap_or(s.len());
    (end > 0).then(|| &s[..end])
}

/// Whether `s` is a non-empty run of ASCII digits (`^\d+$` on a token).
pub(crate) fn is_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit())
}

/// The first whitespace-delimited field of `s` (Go `strings.Fields`),
/// or `""`.
pub(super) fn first_field(s: &str) -> &str {
    s.split_whitespace().next().unwrap_or("")
}

/// `s` without ASCII spaces, tabs, CR and LF: undoes the soft wrapping
/// of long hex or base64 values.
pub(crate) fn strip_ascii_whitespace(s: &str) -> String {
    s.chars()
        .filter(|c| !matches!(c, ' ' | '\t' | '\n' | '\r'))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_decimal_follows_strconv() {
        assert_eq!(parse_decimal("65535", 0xffff), Some(65535));
        assert_eq!(parse_decimal("65536", 0xffff), None);
        assert_eq!(parse_decimal("+1", 0xffff), None);
        assert_eq!(parse_decimal("", 0xffff), None);
        assert_eq!(parse_decimal("99999999999999999999999", 0xffff), None);
    }

    #[test]
    fn token_helpers_follow_the_patterns() {
        assert_eq!(take_token("ab \t cd"), Some(("ab", "cd")));
        assert_eq!(take_token("ab"), None);
        assert_eq!(take_token(" ab cd"), None);
        assert_eq!(take_token("ab  "), Some(("ab", "")));
        assert_eq!(first_token("ab cd"), Some("ab"));
        assert_eq!(first_token(" ab"), None);
        assert_eq!(leading_digits("12ab"), Some("12"));
        assert_eq!(leading_digits("ab"), None);
        assert!(is_digits("0123"));
        assert!(!is_digits("01a"));
        assert_eq!(first_field("  a b"), "a");
        assert_eq!(strip_ascii_whitespace("a b\tc\r\nd"), "abcd");
    }
}
