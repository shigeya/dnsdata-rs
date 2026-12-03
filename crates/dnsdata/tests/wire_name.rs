//! Ported from dnsdata-go `wire/name_test.go` and
//! `wire/name_decompress_test.go`.

use dnsdata::wire::{
    Error, domain_name_to_wire, domain_name_to_wire_preserve_case, is_fully_qualified,
    parse_domain_name, split_labels, unescape_label, wire_to_domain_name,
};

/// The encoding of each name; decoding gives the name lowercased.
const NAMES: &[(&str, &[u8])] = &[
    ("xp.net.", &[0x02, 0x78, 0x70, 0x03, 0x6e, 0x65, 0x74, 0x00]),
    (
        "Z.ISI.ARPA.",
        &[
            0x01, 0x7a, 0x03, 0x69, 0x73, 0x69, 0x04, 0x61, 0x72, 0x70, 0x61, 0x00,
        ],
    ),
    (
        "FOO.ISI.ARPA.",
        &[
            0x03, 0x66, 0x6f, 0x6f, 0x03, 0x69, 0x73, 0x69, 0x04, 0x61, 0x72, 0x70, 0x61, 0x00,
        ],
    ),
    ("ARPA.", &[0x04, 0x61, 0x72, 0x70, 0x61, 0x00]),
    ("ARPA", &[0x04, 0x61, 0x72, 0x70, 0x61]),
    (
        "sh.wide.xx.jp.",
        &[
            0x02, 0x73, 0x68, 0x04, 0x77, 0x69, 0x64, 0x65, 0x02, 0x78, 0x78, 0x02, 0x6a, 0x70,
            0x00,
        ],
    ),
    (
        "ns.wide.xx.jp",
        &[
            0x02, 0x6e, 0x73, 0x04, 0x77, 0x69, 0x64, 0x65, 0x02, 0x78, 0x78, 0x02, 0x6a, 0x70,
        ],
    ),
];

#[test]
fn names_encode() {
    for &(name, wire) in NAMES {
        assert_eq!(domain_name_to_wire(name).unwrap(), wire, "{name}");
    }
}

#[test]
fn names_decode_lowercased() {
    for &(name, wire) in NAMES {
        assert_eq!(
            wire_to_domain_name(wire).unwrap(),
            name.to_ascii_lowercase(),
            "{name}"
        );
    }
}

#[test]
fn underscore_round_trips() {
    let name = "_dmarc.example.com.";
    let encoded = domain_name_to_wire(name).unwrap();
    assert_eq!(encoded, b"\x06_dmarc\x07example\x03com\x00");
    assert_eq!(wire_to_domain_name(&encoded).unwrap(), name);
}

#[test]
fn canonical_form_lowercases_letters_only() {
    assert_eq!(
        domain_name_to_wire("Example123.NET.").unwrap(),
        b"\x0aexample123\x03net\x00"
    );
}

#[test]
fn preserve_case_keeps_every_octet() {
    let got = domain_name_to_wire_preserve_case("Example123.NET.").unwrap();
    assert_eq!(got, b"\x0aExample123\x03NET\x00");
    assert_eq!(wire_to_domain_name(&got).unwrap(), "Example123.NET.");
    for &(name, wire) in NAMES {
        let lower = name.to_ascii_lowercase();
        assert_eq!(
            domain_name_to_wire_preserve_case(&lower).unwrap(),
            wire,
            "{lower}"
        );
    }
    let long = format!("{}.", "A".repeat(64));
    assert!(matches!(
        domain_name_to_wire_preserve_case(&long),
        Err(Error::LabelTooLong(_))
    ));
}

#[test]
fn label_too_long_fails() {
    let long = format!("{}.example.", "a".repeat(64));
    assert!(matches!(
        domain_name_to_wire(&long),
        Err(Error::LabelTooLong(_))
    ));
}

#[test]
fn name_too_long_fails() {
    // 4 * 63 + 4 length octets + terminator = 256 octets
    let name = format!("{}.", "a".repeat(63)).repeat(4);
    assert!(matches!(
        domain_name_to_wire(&name),
        Err(Error::NameTooLong(_))
    ));
}

#[test]
fn uncompressed_decoder_rejects_pointer_and_truncation() {
    assert!(matches!(
        wire_to_domain_name(&[0xc0, 0x0c]),
        Err(Error::Compressed(_))
    ));
    assert!(matches!(
        wire_to_domain_name(&[0x04, b'a', b'b']),
        Err(Error::Truncated(_))
    ));
}

#[test]
fn empty_and_root() {
    assert!(domain_name_to_wire("").unwrap().is_empty());
    assert_eq!(domain_name_to_wire(".").unwrap(), [0x00]);
}

#[test]
fn octets_that_are_not_utf8_decode_as_escapes() {
    assert_eq!(
        wire_to_domain_name(&[0x02, b'a', 0xff, 0x00]).unwrap(),
        r"a\255."
    );
}

// UF-014: names are presented with the RFC 1035 §5.1 escapes and read
// with them, so every label octet survives decode → encode. Ported from
// dnsdata-go `wire/escape_test.go`.

#[test]
fn parse_domain_name_escapes_special_octets() {
    let cases: &[(u8, &str)] = &[
        (b'.', r"a\.b."),
        (b'\\', r"a\\b."),
        (b' ', r"a\032b."),
        (b'\t', r"a\009b."),
        (0x00, r"a\000b."),
        (0x7f, r"a\127b."),
        (0x80, r"a\128b."),
        (0xa0, r"a\160b."),
        (0xff, r"a\255b."),
        (b'-', "a-b."),
        (b'*', "a*b."),
        (b';', "a;b."),
    ];
    for &(octet, want) in cases {
        let msg = [3, b'a', octet, b'b', 0];
        assert_eq!(parse_domain_name(&msg, 0).unwrap().0, want, "{octet:#04x}");
        assert_eq!(wire_to_domain_name(&msg).unwrap(), want, "{octet:#04x}");
    }
}

#[test]
fn every_label_octet_round_trips() {
    for octet in 0..=u8::MAX {
        let msg = [3, b'a', octet, b'b', 0];
        let (name, _) = parse_domain_name(&msg, 0).unwrap();
        assert!(
            name.bytes().all(|c| (0x21..=0x7e).contains(&c)),
            "{octet:#04x}: {name:?}"
        );
        assert_eq!(
            domain_name_to_wire_preserve_case(&name).unwrap(),
            msg,
            "{octet:#04x}: {name:?}"
        );
    }
}

#[test]
fn domain_name_to_wire_reads_escapes() {
    let cases: &[(&str, &[u8])] = &[
        (r"a\.b.", &[3, b'a', b'.', b'b', 0]),
        (r"a\\b.", &[3, b'a', b'\\', b'b', 0]),
        (r"a\032b.c.", &[3, b'a', b' ', b'b', 1, b'c', 0]),
        (r"\065.", &[1, b'a', 0]), // lowercased after decoding
        (r"a\;b.", &[3, b'a', b';', b'b', 0]),
        (r"a\.", &[2, b'a', b'.']), // an escaped dot does not make the name absolute
    ];
    for &(name, want) in cases {
        assert_eq!(domain_name_to_wire(name).unwrap(), want, "{name}");
    }
}

#[test]
fn domain_name_to_wire_rejects_bad_escapes() {
    for name in [r"a\256.", r"a\", r"a\12", r"a\1b."] {
        assert!(
            matches!(domain_name_to_wire(name), Err(Error::BadEscape(_))),
            "{name}"
        );
    }
}

#[test]
fn label_length_counts_octets() {
    assert!(domain_name_to_wire(&format!("{}.", r"\000".repeat(63))).is_ok());
    assert!(matches!(
        domain_name_to_wire(&format!("{}.", r"\000".repeat(64))),
        Err(Error::LabelTooLong(_))
    ));
}

#[test]
fn split_labels_keeps_escaped_dots() {
    let cases: &[(&str, &[&str])] = &[
        (".", &[]),
        ("", &[]),
        ("example.com.", &["example", "com"]),
        ("example.com", &["example", "com"]),
        (r"a\.b.c.", &[r"a\.b", "c"]),
        (r"a\\.b.", &[r"a\\", "b"]),
        (r"a\.", &[r"a\."]),
        (r"a\046b.", &[r"a\046b"]),
    ];
    for &(name, want) in cases {
        assert_eq!(split_labels(name), want, "{name}");
    }
}

#[test]
fn is_fully_qualified_reads_escapes() {
    let cases = [
        (".", true),
        ("a.", true),
        (r"a\\.", true),
        (r"a\\\.", false),
        (r"a\.", false),
        ("a", false),
        ("", false),
    ];
    for (name, want) in cases {
        assert_eq!(is_fully_qualified(name), want, "{name}");
    }
}

#[test]
fn unescape_label_reads_escapes() {
    assert_eq!(unescape_label(r"a\.b\032\\").unwrap(), b"a.b \\");
    assert!(matches!(unescape_label(r"a\9"), Err(Error::BadEscape(_))));
}

#[test]
fn parse_uncompressed() {
    let msg = b"\x07example\x03com\x00";
    assert_eq!(
        parse_domain_name(msg, 0).unwrap(),
        ("example.com.".to_owned(), msg.len())
    );
}

#[test]
fn parse_root() {
    assert_eq!(
        parse_domain_name(&[0x00, 0x42, 0x42], 0).unwrap(),
        (".".to_owned(), 1)
    );
}

#[test]
fn parse_pointer_to_earlier() {
    let msg = b"\x07example\x03com\x00\x03www\xc0\x00";
    assert_eq!(
        parse_domain_name(msg, 13).unwrap(),
        ("www.example.com.".to_owned(), 19)
    );
}

#[test]
fn parse_rejects_forward_pointer() {
    assert!(matches!(
        parse_domain_name(&[0xc0, 0x00], 0),
        Err(Error::PointerForward(_))
    ));
}

#[test]
fn parse_rejects_too_many_hops() {
    // A root at offset 0, then 60 pointers, each to the one before it.
    const N: usize = 60;
    let mut msg = vec![0u8; 1 + 2 * N];
    for i in 0..N {
        let target = if i == 0 { 0 } else { 1 + 2 * (i - 1) };
        msg[1 + 2 * i] = 0xc0 | (target >> 8) as u8;
        msg[2 + 2 * i] = target as u8;
    }
    assert!(matches!(
        parse_domain_name(&msg, 1 + 2 * (N - 1)),
        Err(Error::PointerLoop(_))
    ));
}

#[test]
fn parse_rejects_bad_length_octets() {
    assert!(parse_domain_name(&[64, b'a'], 0).is_err());
    assert!(matches!(
        parse_domain_name(&[5, b'a', b'b'], 0),
        Err(Error::Truncated(_))
    ));
    assert!(matches!(
        parse_domain_name(&[0x00], 5),
        Err(Error::Truncated(_))
    ));
}
