//! dnsdata-go `dnssec/white_space_test.go`: white space is allowed within
//! the digest of a DS, the key of a DNSKEY and the signature of an RRSIG
//! (RFC 4034 §5.3, §2.2, §3.2), and not within the salt and the hash of an
//! NSEC3 (RFC 5155 §3.3).

use dnsdata::dnssec::{Dnskey, Ds, Error, Nsec3, Rrsig};

const HEX: &str = "abababababababababababababababababababababababababababababababab";
const B64: &str = "AQIDBAUG/+8=";
const HASH: &str = "0123456789ABCDEFGHIJKLMNOPQRSTUV";

type Parse = fn(&str) -> Result<Vec<u8>, Error>;

/// Read a value with the text in the place of the octets.
const PARSERS: [(&str, &str, Parse); 3] = [
    ("DS", HEX, |text| {
        Ds::parse(&format!("1 13 2 {text}")).map(|r| r.digest)
    }),
    ("DNSKEY", B64, |text| {
        Dnskey::parse("x.", &format!("257 3 13 {text}")).map(|r| r.key_data)
    }),
    ("RRSIG", B64, |text| {
        Rrsig::parse(&format!("A 13 2 60 2000000000 1 1 example. {text}")).map(|r| r.signature)
    }),
];

#[test]
fn white_space_may_split_a_digest_a_key_and_a_signature() {
    for (name, good, parse) in PARSERS {
        let want = parse(good).unwrap();
        for s in [" ", "    ", "\t", "\n", "\r", "\r\n", "\n\t\t  "] {
            let everywhere: Vec<String> = good.chars().map(String::from).collect();
            for text in [
                format!("{}{s}{}", &good[..7], &good[7..]),
                format!("{}{s}{}", &good[..8], &good[8..]),
                everywhere.join(s),
                format!("{s}{good}{s}"),
            ] {
                assert_eq!(parse(&text).as_ref(), Ok(&want), "{name} {text:?}");
            }
        }
    }
}

#[test]
fn white_space_makes_nothing_else_readable() {
    for (name, good, parse) in PARSERS {
        let (head, tail) = good.split_at(8);
        for text in [
            String::new(),
            " ".to_string(),
            format!("{head}\u{b}{tail}"),
            format!("{head}\u{a0}{tail}"),
            format!("{head}\u{feff}{tail}"),
            format!("{head}\n!\n{tail}"),
            format!("{head}\n{tail}\n0"),
            format!("{head}\n{tail} ="),
            format!("{head} = {tail}"),
            format!("{head}\n{}", &tail[..tail.len() - 1]),
            format!("{head} ; x\n{tail}"),
            format!("( {head}\n{tail} )"),
        ] {
            let err = parse(&text).expect_err(&format!("{name} {text:?}"));
            assert!(err.is_presentation_format(), "{name} {text:?}: {err}");
        }
    }
}

/// There it ends the field, so the parts are not put together.
#[test]
fn white_space_ends_the_salt_and_the_hash_of_an_nsec3() {
    let read = |value: &str| {
        Nsec3::parse(value)
            .ok()
            .map(|r| (r.salt, r.next_hashed_owner))
    };
    let good = read(&format!("1 0 1 abcd {HASH} A"));
    assert!(good.is_some());
    for s in [" ", "\t", "\n", "\r\n"] {
        for value in [
            format!("1 0 1 ab{s}cd {HASH} A"),
            format!("1 0 1 abcd {}{s}{} A", &HASH[..8], &HASH[8..]),
        ] {
            assert_ne!(read(&value), good, "{value:?}");
        }
    }
}
