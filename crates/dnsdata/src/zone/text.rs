//! Presentation-text helpers that reproduce what dnsdata-go gets from
//! `strconv.ParseUint`, `net.ParseIP` and its RE2 patterns, so the same
//! text is accepted and rejected on both sides.

use std::net::IpAddr;

/// RE2's `\s`: space, tab, LF, FF, CR (the same set as
/// `u8::is_ascii_whitespace`).
pub(super) fn is_re_space(c: char) -> bool {
    c.is_ascii_whitespace()
}

/// Go's `strings.ToLower`: each character mapped on its own to its
/// simple lower case. `str::to_lowercase` differs: it maps U+0130 to two
/// characters and a word-final Σ to ς.
pub(super) fn go_to_lower(s: &str) -> String {
    s.chars()
        .map(|c| c.to_lowercase().next().unwrap_or(c))
        .collect()
}

/// `strconv.ParseUint(s, 10, bits)` with `max` = 2^bits - 1: `None` for
/// an empty string, a character that is not an ASCII digit (a sign
/// included), or a value above `max`.
pub(super) fn parse_decimal(s: &str, max: u64) -> Option<u64> {
    if !is_digits(s) {
        return None;
    }
    s.parse::<u64>().ok().filter(|&v| v <= max)
}

/// `strconv.ParseUint(s, 10, bits)` with the error ignored, on a string
/// a pattern has already checked to be digits: a value above `max`
/// gives `max`, as Go returns on a range error.
pub(super) fn saturating_decimal(digits: &str, max: u64) -> u64 {
    parse_decimal(digits, max).unwrap_or(max)
}

/// `net.ParseIP`: an IPv4 address, or an IPv6 address (which may end in
/// dotted IPv4).
pub(super) fn parse_ip(s: &str) -> Option<IpAddr> {
    s.parse().ok()
}

/// The octets of an IPv4 address in Go's `ip.To4()` sense: a plain IPv4
/// address, or an IPv4-mapped IPv6 one.
pub(super) fn ipv4_octets(ip: IpAddr) -> Option<[u8; 4]> {
    match ip {
        IpAddr::V4(v4) => Some(v4.octets()),
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(|v4| v4.octets()),
    }
}

/// The octets of an IPv6 address that is not IPv4 in Go's sense
/// (`ip.To4() == nil`).
pub(super) fn ipv6_octets(ip: IpAddr) -> Option<[u8; 16]> {
    match ip {
        IpAddr::V6(v6) if v6.to_ipv4_mapped().is_none() => Some(v6.octets()),
        _ => None,
    }
}

/// Splits `s` as the RE2 pattern `^(\S+)\s+` does: a token that starts
/// `s`, then at least one `\s`. Returns the token and the text after the
/// run of `\s` (which starts with a non-space or is empty).
pub(super) fn take_token(s: &str) -> Option<(&str, &str)> {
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
pub(super) fn is_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit())
}

/// The first whitespace-delimited field of `s` (Go `strings.Fields`),
/// or `""`.
pub(super) fn first_field(s: &str) -> &str {
    s.split_whitespace().next().unwrap_or("")
}

/// `s` without ASCII spaces, tabs, CR and LF: undoes the soft wrapping
/// of long hex or base64 values.
pub(super) fn strip_ascii_whitespace(s: &str) -> String {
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
        assert_eq!(saturating_decimal("4294967296", 0xffff_ffff), 0xffff_ffff);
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

    #[test]
    fn go_to_lower_maps_each_character_alone() {
        assert_eq!(go_to_lower("İpv4HINT"), "ipv4hint");
        assert_eq!(go_to_lower("ΑΣ"), "ασ");
        assert_eq!(go_to_lower("Example."), "example.");
    }

    #[test]
    fn ip_helpers_follow_go() {
        let mapped = parse_ip("::ffff:192.0.2.1").unwrap();
        assert_eq!(ipv4_octets(mapped), Some([192, 0, 2, 1]));
        assert_eq!(ipv6_octets(mapped), None);
        assert_eq!(ipv6_octets(parse_ip("192.0.2.1").unwrap()), None);
        assert!(ipv6_octets(parse_ip("2001:db8::1").unwrap()).is_some());
        assert_eq!(parse_ip("192.0.2"), None);
    }
}
