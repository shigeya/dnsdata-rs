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
/// read off the wire gets (RFC 1035 §5.1); `""` is the root.
///
/// A name with no wire form (a malformed escape, an empty label, a
/// character outside ASCII, a label or a name that is too long) is returned
/// with its ASCII letters in lower case and a final dot. It equals no
/// well-formed name.
pub(crate) fn canonical_name(name: &str) -> String {
    if is_plain(name) {
        return name.to_owned();
    }
    respelled(name)
}

/// The length in presentation form of the longest name without escapes.
const MAX_PLAIN_LEN: usize = 254;

/// The most octets of a label (RFC 1035 §2.3.4).
const MAX_LABEL_LEN: usize = 63;

/// Whether `name` is fully qualified, of printable ASCII and without
/// capitals, escapes or empty labels: its own canonical spelling.
fn is_plain(name: &str) -> bool {
    let is_plain_octet =
        |c: u8| c.is_ascii_graphic() && !c.is_ascii_uppercase() && c != b'.' && c != b'\\';
    name.len() <= MAX_PLAIN_LEN
        && name.strip_suffix('.').is_some_and(|labels| {
            labels.as_bytes().split(|&c| c == b'.').all(|label| {
                (1..=MAX_LABEL_LEN).contains(&label.len())
                    && label.iter().copied().all(is_plain_octet)
            })
        })
}

/// [`canonical_name`] by way of the wire form.
fn respelled(name: &str) -> String {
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
            ("..", ".."),
            ("example.com.", "example.com."),
            ("example.com", "example.com."),
            ("Example.COM.", "example.com."),
            ("\\101xample.com.", "example.com."), // \101 is 'e'
            ("\\069xample.com.", "example.com."), // \069 is 'E'
            ("\\e\\xample.com.", "example.com."),
            ("Example..com", "example..com."),
            ("a\\.b.com.", "a\\.b.com."),
            ("a\\046b.com.", "a\\.b.com."),
            ("a\\\\.com.", "a\\\\.com."),
            ("a\\.", "a\\.."), // the dot belongs to the label
            ("\u{212a}.Test", "\u{212a}.test."),
            ("\u{ff}.Test.", "\u{ff}.test."),
            ("\\226\\132\\170.test.", "\\226\\132\\170.test."),
            ("a b.test.", "a\\032b.test."),
            ("BAD\\25.test", "bad\\25.test."),
        ] {
            assert_eq!(canonical_name(name), want, "{name:?}");
            assert_eq!(canonical_name(want), want, "{want:?} is not stable");
        }
    }

    /// A name that is returned as it is has that spelling by way of the wire
    /// form as well.
    #[test]
    fn plain_names_are_their_own_spelling() {
        let label = |n: usize| "a".repeat(n);
        let of_labels = |lens: &[usize]| lens.iter().map(|&n| label(n) + ".").collect::<String>();
        let mut names: Vec<String> = [
            "",
            ".",
            "..",
            "a",
            "a.",
            ".a.",
            "a..",
            "a..b.",
            "a.b",
            "a.b.",
            "A.b.",
            "a.B.",
            "a\\.b.",
            "a\\",
            "a\\.",
            "\\a.",
            "\\065.",
            "\\999.",
            " .",
            "a b.",
            "*.a.",
            "_a-1.b.",
            "\u{e9}.",
            "\u{212a}.",
            "a.\u{17f}.",
            "a.b.\n",
            "\0.",
            "\u{7f}.",
        ]
        .map(String::from)
        .to_vec();
        for n in [62, 63, 64] {
            names.extend([of_labels(&[n]), label(n), of_labels(&[1, n, 1])]);
        }
        // 253 to 256 characters: 255 octets of wire form are the most.
        for last in 60..=63 {
            let long = of_labels(&[63, 63, 63, last]);
            names.extend([long.trim_end_matches('.').to_owned(), long]);
        }
        names.push(of_labels(&[1; 127]));
        names.push(of_labels(&[1; 128]));
        // Each octet alone, next to others, and at either end.
        for c in (0..=0x7f_u8).map(char::from) {
            names.extend([format!("{c}."), format!("a{c}b.c."), format!("a.{c}b.")]);
        }
        let plain = names.iter().filter(|name| is_plain(name)).count();
        assert!(plain > 100 && plain < names.len() - 100, "{plain}");
        for name in names {
            assert_eq!(canonical_name(&name), respelled(&name), "{name:?}");
        }
    }

    #[test]
    fn a_name_without_a_wire_form_equals_only_itself() {
        for name in [
            "a".repeat(64) + ".test.",
            "\\999.test.".to_string(),
            "a.".repeat(200),
            "a..test.".to_string(),
            ".a.test.".to_string(),
            "a.test..".to_string(),
            "\u{212a}.test.".to_string(),
            "\u{ff}.test.".to_string(),
        ] {
            let canonical = canonical_name(&name);
            assert_eq!(canonical_name(&name.to_ascii_uppercase()), canonical);
            for other in ["a.test.", "\\226\\132\\170.test.", "\\195\\191.test."] {
                assert_ne!(canonical, canonical_name(other));
            }
        }
    }

    /// dnsdata-go `TestAsciiLower`: letters outside ASCII that a Unicode
    /// mapping takes to an ASCII one, or to a lower-case one, are left as
    /// they are (RFC 4343), also in a name without a wire form.
    #[test]
    fn only_ascii_letters_are_folded() {
        assert_eq!(canonical_name("aZ-9."), "az-9.");
        for (name, want) in [
            ("\u{212a}\u{17f}S.", "\u{212a}\u{17f}s."),
            ("\u{c9}T\u{c9}.", "\u{c9}t\u{c9}."),
        ] {
            assert_eq!(canonical_name(name), want);
        }
    }

    #[test]
    fn labels_of_the_canonical_spelling() {
        assert!(canonical_labels(".").is_empty());
        assert!(canonical_labels("").is_empty());
        assert_eq!(canonical_labels("A\\.b.Test"), ["a\\.b", "test"]);
    }
}
