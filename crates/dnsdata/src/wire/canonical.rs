//! The one spelling of a domain name that every module compares names and
//! looks them up by (dnsdata-go `internal/dnsname`).
//!
//! Two names are the same when their canonical wire forms are (RFC 4034
//! §6.2), the octets an RRSIG covers. Only ASCII letters are case-folded
//! (RFC 4343); `str::to_lowercase` also maps letters outside ASCII, such
//! as U+212A to `k`, and so takes different names for one.

use super::{domain_name_to_wire, is_fully_qualified, split_labels, wire_to_domain_name};

/// The canonical spelling of `name`: fully qualified, ASCII letters in
/// lower case, and each octet written as it is or as the escape a name
/// read off the wire gets (RFC 1035 §5.1). Empty labels, which the wire
/// form cannot hold, are dropped as [`domain_name_to_wire`] drops them;
/// `""` is the root.
///
/// A name with no wire form (a malformed escape, a label or a name that is
/// too long) is returned with its ASCII letters in lower case and a final
/// dot. It equals no well-formed name.
pub(crate) fn canonical_name(name: &str) -> String {
    let encoded = domain_name_to_wire(name).and_then(|mut wire| {
        if !is_fully_qualified(name) {
            wire.push(0);
        }
        wire_to_domain_name(&wire)
    });
    encoded.unwrap_or_else(|_| {
        let lower = name.to_ascii_lowercase();
        if is_fully_qualified(&lower) {
            lower
        } else {
            lower + "."
        }
    })
}

/// The labels of `name`'s canonical spelling, left-most first, still in
/// presentation form; none for the root.
pub(crate) fn canonical_labels(name: &str) -> Vec<String> {
    split_labels(&canonical_name(name))
        .into_iter()
        .map(str::to_owned)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_spellings() {
        for (name, want) in [
            ("", "."),
            (".", "."),
            ("..", "."),
            ("example.com.", "example.com."),
            ("example.com", "example.com."),
            ("Example.COM.", "example.com."),
            ("\\101xample.com.", "example.com."), // \101 is 'e'
            ("\\069xample.com.", "example.com."), // \069 is 'E'
            ("\\e\\xample.com.", "example.com."),
            ("example..com.", "example.com."),
            ("a\\.b.com.", "a\\.b.com."),
            ("a\\046b.com.", "a\\.b.com."),
            ("a\\\\.com.", "a\\\\.com."),
            ("a\\.", "a\\.."), // the dot belongs to the label
            ("\u{212a}.test.", "\\226\\132\\170.test."),
            ("\u{17f}.test.", "\\197\\191.test."),
            ("\\226\\132\\170.test.", "\\226\\132\\170.test."),
            ("a b.test.", "a\\032b.test."),
            ("BAD\\25.test", "bad\\25.test."),
        ] {
            assert_eq!(canonical_name(name), want, "{name:?}");
            assert_eq!(canonical_name(want), want, "{want:?} is not stable");
        }
    }

    #[test]
    fn a_name_without_a_wire_form_equals_only_itself() {
        for name in [
            "a".repeat(64) + ".test.",
            "\\999.test.".to_string(),
            "a.".repeat(200),
        ] {
            assert_eq!(canonical_name(&name.to_uppercase()), canonical_name(&name));
            assert_ne!(canonical_name(&name), canonical_name("a.test."));
        }
    }

    /// dnsdata-go `TestAsciiLower`: letters outside ASCII that a Unicode
    /// mapping takes to an ASCII one, or to a lower-case one, are left as
    /// they are (RFC 4343), also in a name without a wire form.
    #[test]
    fn only_ascii_letters_are_folded() {
        assert_eq!(canonical_name("aZ-9."), "az-9.");
        assert_eq!(canonical_name("\u{c9}T\u{c9}."), "\\195\\137t\\195\\137.");
        let too_long = "A".repeat(64);
        for (letters, want) in [
            ("\u{212a}\u{17f}S", "\u{212a}\u{17f}s"),
            ("\u{c9}T\u{c9}", "\u{c9}t\u{c9}"),
        ] {
            let want = format!("{want}{}.", too_long.to_ascii_lowercase());
            assert_eq!(canonical_name(&format!("{letters}{too_long}.")), want);
        }
    }

    #[test]
    fn labels_of_the_canonical_spelling() {
        assert!(canonical_labels(".").is_empty());
        assert!(canonical_labels("").is_empty());
        assert_eq!(canonical_labels("A\\.b.Test"), ["a\\.b", "test"]);
    }
}
