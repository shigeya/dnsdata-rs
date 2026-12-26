//! DNSSEC canonical names (RFC 4034 §6.1) and the presentation-text
//! helpers the record parsers share.

use super::Error;
use super::error::presentation;
use crate::wire::{split_labels, trim_final_dot};
use crate::zone::text::{go_to_lower, is_digits, parse_decimal, take_token};

/// Whether `a` and `b` are the same name in DNSSEC canonical order:
/// equal ignoring case and an optional trailing dot. Case is folded as
/// Go's `strings.EqualFold` does (simple folding: `ſ` equals `s`, the
/// Kelvin sign equals `k`).
pub fn equal_canonical_names(a: &str, b: &str) -> bool {
    let (a, b) = (trim_root(a), trim_root(b));
    a.chars().map(fold).eq(b.chars().map(fold))
}

/// One character case-folded: its simple upper case, then that
/// character's simple lower case. A mapping to several characters keeps
/// the character, as Go's `unicode.ToUpper` / `ToLower` do.
fn fold(c: char) -> char {
    let upper = simple(c.to_uppercase(), c);
    simple(upper.to_lowercase(), upper)
}

/// The single character of a case mapping, or `fallback` when it maps
/// to several.
fn simple(mut mapped: impl Iterator<Item = char>, fallback: char) -> char {
    match (mapped.next(), mapped.next()) {
        (Some(m), None) => m,
        _ => fallback,
    }
}

/// The number of labels in `name`, the root not counted: 2 for
/// `"example.com."` and for `"example.com"`, 0 for `"."`.
pub fn label_count(name: &str) -> usize {
    canonical_labels(name).len()
}

/// The RRSIG Labels field for `owner` (RFC 4034 §3.1.3): the label count
/// without the root, and without a leading wildcard.
pub(super) fn rrsig_label_count(owner: &str) -> u8 {
    let labels = canonical_labels(owner);
    let n = labels.len() - usize::from(labels.first().is_some_and(|l| l == "*"));
    // A name has at most 127 labels.
    n as u8
}

/// The right-most `n` labels of `name`, lower-cased, as a
/// fully-qualified name; `"."` when `n` is 0 or more than the labels of
/// `name`.
pub fn last_n_labels(name: &str, n: usize) -> String {
    let labels = canonical_labels(name);
    if n == 0 || n > labels.len() {
        return ".".to_owned();
    }
    format!("{}.", labels[labels.len() - n..].join("."))
}

/// Whether an RRSIG by `signer` with `labels` may authenticate the RRset
/// at `name`, judged from the names alone: `name` is at or below the
/// signer and `labels` is at most `name`'s label count (RFC 4035
/// §5.3.1), and the owner rebuilt from `labels` (§5.3.2) is a strict
/// subdomain of the signer, or equal to both the signer and `name`
/// (draft-zhang-dnssec-wildcard-validation-03 §4.1). With `name` at or
/// below the signer, that last condition is `labels` >= the signer's
/// label count, or, for a signer whose left-most label is an asterisk,
/// `name` equal to the signer with `labels` one less (that draft's
/// Appendix B). It does not decide that the signer is the zone
/// authoritative for `name`; the caller's choice of keys does.
pub(super) fn signer_contains(name: &str, signer: &str, labels: u8) -> bool {
    let (owner, signer) = (canonical_labels(name), canonical_labels(signer));
    let (n, m, l) = (owner.len(), signer.len(), usize::from(labels));
    if l > n || m > n || owner[n - m..] != signer[..] {
        return false;
    }
    l >= m || (n == m && l + 1 == m && signer[0] == "*")
}

/// `name` without a final dot that is not escaped (UF-014).
fn trim_root(name: &str) -> &str {
    trim_final_dot(name)
}

/// The labels of `name`, lower-cased, left-most first, split at the dots
/// that are not escaped ([`split_labels`], UF-014); none for the root.
fn canonical_labels(name: &str) -> Vec<String> {
    split_labels(&go_to_lower(name))
        .into_iter()
        .map(str::to_owned)
        .collect()
}

/// Splits a value of the form `^(\d+)\s+(\d+)\s+(\d+)\s+(.+)$` (DNSKEY
/// and DS), already trimmed: three digit fields and the rest, which is
/// not empty and holds no line feed (RE2's `.`).
pub(super) fn three_numbers_and_rest<'a>(
    value: &'a str,
    what: &str,
) -> Result<([&'a str; 3], &'a str), Error> {
    let malformed = || presentation(format!("{what}: {value:?}"));
    let (a, rest) = take_token(value).ok_or_else(malformed)?;
    let (b, rest) = take_token(rest).ok_or_else(malformed)?;
    let (c, rest) = take_token(rest).ok_or_else(malformed)?;
    if ![a, b, c].iter().all(|t| is_digits(t)) || rest.is_empty() || rest.contains('\n') {
        return Err(malformed());
    }
    Ok(([a, b, c], rest))
}

/// `strconv.ParseUint(digits, 10, bits)` as a presentation-form error
/// naming the field.
pub(super) fn number(digits: &str, max: u64, field: &str) -> Result<u64, Error> {
    parse_decimal(digits, max)
        .ok_or_else(|| presentation(format!("{field} {digits:?}: out of range")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn label_helpers() {
        assert_eq!(label_count("example.com."), 2);
        assert_eq!(label_count("example.com"), 2);
        assert_eq!(label_count("."), 0);
        assert_eq!(label_count(""), 0);
        assert_eq!(last_n_labels("a.B.example.", 2), "b.example.");
        assert_eq!(last_n_labels("a.example.", 0), ".");
        assert_eq!(last_n_labels("a.example.", 3), ".");
        assert!(equal_canonical_names("Example.COM.", "example.com"));
        assert!(!equal_canonical_names("example.com.", "example.net."));
        // Go's EqualFold: long s and the Kelvin sign fold to s and k.
        assert!(equal_canonical_names("\u{17f}.example.", "S.example"));
        assert!(equal_canonical_names("\u{212a}.example.", "k.example."));
        assert!(!equal_canonical_names("\u{130}.example.", "i.example."));
        assert!(!equal_canonical_names("a.example.", "a.example.x"));
    }

    #[test]
    fn three_numbers_follow_the_pattern() {
        let (nums, rest) = three_numbers_and_rest("257 3  8 AwEA AQ==", "DNSKEY").unwrap();
        assert_eq!((nums, rest), (["257", "3", "8"], "AwEA AQ=="));
        for bad in ["257 3 8", "257 3 x AQ==", "a 3 8 AQ==", "257 3 8 Aw\nEA"] {
            assert!(three_numbers_and_rest(bad, "DNSKEY").is_err(), "{bad:?}");
        }
        assert!(
            number("65536", 0xffff, "flags")
                .unwrap_err()
                .is_presentation_format()
        );
    }
}
