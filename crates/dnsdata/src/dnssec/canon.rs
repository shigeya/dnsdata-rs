//! DNSSEC canonical names (RFC 4034 §6.1) and the presentation-text
//! helpers the record parsers share.

use super::Error;
use super::error::presentation;
use crate::types::string_to_algorithm;
use crate::wire::{canonical_labels, canonical_name};
use crate::zone::text::{is_digits, parse_decimal, take_token};

/// Whether `a` and `b` are the same name: equal in their canonical wire
/// form (RFC 4034 §6.2), whatever the case of their ASCII letters, the
/// escapes and the final dot. [`crate::zone::Zone`] keeps its RRsets apart
/// by the same rule.
pub fn equal_canonical_names(a: &str, b: &str) -> bool {
    a == b || canonical_name(a) == canonical_name(b)
}

/// The number of labels in `name`, the root not counted: 2 for
/// `"example.com."` and for `"example.com"`, 0 for `"."`.
pub fn label_count(name: &str) -> usize {
    canonical_labels(name).len()
}

/// The RRSIG Labels field for `owner` (RFC 4034 §3.1.3): the label count
/// without the root, and without a leading wildcard.
pub(crate) fn rrsig_label_count(owner: &str) -> u8 {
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

/// The wildcard name directly below `ce`: `*.` for the root.
pub(crate) fn wildcard_at(ce: &str) -> String {
    if ce == "." {
        "*.".to_owned()
    } else {
        format!("*.{ce}")
    }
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

/// Splits a value of three fields and the rest (DNSKEY and DS), already
/// trimmed: the field `algorithm_at` is an [`algorithm`], the others are
/// digits, and the rest is not empty and may hold white space, line ends
/// too.
pub(super) fn three_fields_and_rest<'a>(
    value: &'a str,
    algorithm_at: usize,
    what: &str,
) -> Result<([&'a str; 3], &'a str), Error> {
    let malformed = || presentation(format!("{what}: {value:?}"));
    let (a, rest) = take_token(value).ok_or_else(malformed)?;
    let (b, rest) = take_token(rest).ok_or_else(malformed)?;
    let (c, rest) = take_token(rest).ok_or_else(malformed)?;
    let fields = [a, b, c];
    let has_shape = |(i, t): (usize, &&str)| i == algorithm_at || is_digits(t);
    if !fields.iter().enumerate().all(has_shape) || rest.is_empty() {
        return Err(malformed());
    }
    Ok((fields, rest))
}

/// The algorithm field of a DNSKEY, RRSIG or DS value: a decimal number, or
/// the mnemonic (RFC 4034 §2.2, §3.2 and §5.3) as
/// [`crate::types::algorithm_to_string`] writes it.
pub(super) fn algorithm(text: &str, field: &str) -> Result<u8, Error> {
    if text.starts_with(|c: char| c.is_ascii_digit()) {
        return number(text, u64::from(u8::MAX), field).map(|n| n as u8);
    }
    string_to_algorithm(text).map_err(|e| presentation(format!("{field} {text:?}: {e}")))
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
        // Only ASCII letters fold (RFC 4343): not long s, nor the Kelvin sign.
        assert!(!equal_canonical_names("\u{17f}.example.", "S.example"));
        assert!(!equal_canonical_names("\u{212a}.example.", "k.example."));
        assert!(!equal_canonical_names("\u{130}.example.", "i.example."));
        assert!(!equal_canonical_names("a.example.", "a.example.x"));
    }

    #[test]
    fn three_fields_follow_the_pattern() {
        let (fields, rest) = three_fields_and_rest("257 3  8 AwEA AQ==", 2, "DNSKEY").unwrap();
        assert_eq!((fields, rest), (["257", "3", "8"], "AwEA AQ=="));
        // White space, line ends too, may split the rest (RFC 4034 §2.2).
        let (_, rest) = three_fields_and_rest("257 3 8 Aw\nEA", 2, "DNSKEY").unwrap();
        assert_eq!(rest, "Aw\nEA");
        for bad in ["257 3 8", "257 x 8 AQ==", "a 3 8 AQ=="] {
            assert!(three_fields_and_rest(bad, 2, "DNSKEY").is_err(), "{bad:?}");
        }
        assert_eq!(algorithm("8", "algorithm").unwrap(), 8);
        assert_eq!(algorithm("RSASHA256", "algorithm").unwrap(), 8);
        for bad in ["256", "8x", "+8", "rsasha256", "RSA"] {
            let e = algorithm(bad, "algorithm").unwrap_err();
            assert!(e.is_presentation_format(), "{bad:?}: {e}");
        }
        assert!(
            number("65536", 0xffff, "flags")
                .unwrap_err()
                .is_presentation_format()
        );
    }
}
