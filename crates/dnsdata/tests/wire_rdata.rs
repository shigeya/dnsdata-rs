//! Ported from the RDATA parts of dnsdata-go `wire/message_test.go`,
//! `wire/rdata_coverage_test.go` and `wire/rdata_svcb_test.go`.

mod common;

use common::{hex, rr_in_message};
use dnsdata::types::{self, TYPE_A, TYPE_AAAA, TYPE_CNAME, TYPE_NSEC, TYPE_RRSIG};
use dnsdata::wire::{
    Builder, Error, decode_type_bitmap, domain_name_to_wire, encode_type_bitmap, rdata_to_string,
};

/// `rdata` presented on its own (the RDATA is the whole message).
fn alone(rr_type: u16, rdata: &[u8]) -> String {
    rdata_to_string(rdata, rr_type, rdata, 0).unwrap()
}

/// `rdata` presented as the answer of a synthetic response.
fn in_message(rr_type: u16, rdata: &[u8]) -> String {
    let (msg, start) = rr_in_message(rr_type, rdata);
    rdata_to_string(&msg, rr_type, rdata, start).unwrap()
}

#[test]
fn a_and_aaaa() {
    assert_eq!(alone(TYPE_A, &[192, 0, 2, 1]), "192.0.2.1");
    let mut v6 = [0u8; 16];
    v6[0] = 0x20;
    v6[1] = 0x01;
    v6[15] = 0x01;
    assert_eq!(alone(TYPE_AAAA, &v6), "2001::1");
    assert!(matches!(
        rdata_to_string(&[], TYPE_A, &[1, 2], 0),
        Err(Error::RData(_))
    ));
}

#[test]
fn single_name_types() {
    let target = domain_name_to_wire("alias.example.com.").unwrap();
    assert_eq!(in_message(TYPE_CNAME, &target), "alias.example.com.");
}

#[test]
fn dnskey_and_ds() {
    assert_eq!(
        alone(
            types::TYPE_DNSKEY,
            &[0x01, 0x01, 3, 13, 0xde, 0xad, 0xbe, 0xef]
        ),
        "257 3 13 3q2+7w=="
    );
    assert_eq!(
        alone(types::TYPE_DS, &[0x30, 0x39, 13, 2, 0xaa, 0xbb, 0xcc, 0xdd]),
        "12345 13 2 aabbccdd"
    );
}

#[test]
fn rrsig() {
    let mut b = Builder::new();
    b.append_u16(TYPE_A);
    b.append_u8(13);
    b.append_u8(2);
    b.append_u32(300);
    b.append_u32(4_070_908_800);
    b.append_u32(1_577_836_800);
    b.append_u16(12345);
    b.append_bytes(&domain_name_to_wire("example.com.").unwrap());
    b.append_bytes(&[0xfe, 0xed, 0xfa, 0xce]);
    assert_eq!(
        in_message(TYPE_RRSIG, b.as_bytes()),
        "A 13 2 300 4070908800 1577836800 12345 example.com. /u36zg=="
    );
}

#[test]
fn nsec() {
    let mut rdata = domain_name_to_wire("b.example.com.").unwrap();
    rdata.extend_from_slice(&[0x00, 0x06, 0x40, 0x00, 0x00, 0x00, 0x00, 0x02]);
    assert_eq!(in_message(TYPE_NSEC, &rdata), "b.example.com. A RRSIG");
}

/// A next name that runs past the RDATA is an error, not a panic.
#[test]
fn nsec_next_name_past_rdata_fails() {
    let msg = b"\x01b\x00";
    assert!(matches!(
        rdata_to_string(msg, TYPE_NSEC, &msg[..1], 0),
        Err(Error::RData(_))
    ));
}

/// An RDATA offset that cannot be in any message is an error, not an
/// overflow.
#[test]
fn impossible_rdata_start_fails() {
    for rr_type in [types::TYPE_NS, TYPE_RRSIG, TYPE_NSEC] {
        assert!(matches!(
            rdata_to_string(&[0; 20], rr_type, &[0; 18], usize::MAX),
            Err(Error::RData(_))
        ));
    }
}

#[test]
fn unknown_type_is_generic() {
    assert_eq!(alone(65535, &[0xab, 0xcd]), "\\# 2 abcd");
    assert_eq!(alone(65535, &[]), "\\# 0");
}

#[test]
fn mx_soa_srv() {
    let mut mx = vec![0, 10];
    mx.extend(domain_name_to_wire("mail.example.com.").unwrap());
    assert_eq!(in_message(types::TYPE_MX, &mx), "10 mail.example.com.");

    let mut soa = domain_name_to_wire("ns1.example.com.").unwrap();
    soa.extend(domain_name_to_wire("hostmaster.example.com.").unwrap());
    for v in [2_024_010_101u32, 3600, 600, 86400, 300] {
        soa.extend(v.to_be_bytes());
    }
    assert_eq!(
        in_message(types::TYPE_SOA, &soa),
        "ns1.example.com. hostmaster.example.com. 2024010101 3600 600 86400 300"
    );

    let mut srv = vec![0, 10, 0, 60, 0, 80];
    srv.extend(domain_name_to_wire("server.example.com.").unwrap());
    assert_eq!(
        in_message(types::TYPE_SRV, &srv),
        "10 60 80 server.example.com."
    );
}

#[test]
fn txt_and_caa() {
    let txt = b"\x05hello\x06wo\"rld";
    assert_eq!(alone(types::TYPE_TXT, txt), r#""hello" "wo\"rld""#);
    let utf8 = [
        9, b'c', b'a', b'f', 0xc3, 0xa9, b' ', 0xe2, 0x9c, 0x93, 4, 0xef, 0xbb, 0xbf, b'A',
    ];
    assert_eq!(
        alone(types::TYPE_TXT, &utf8),
        "\"caf\u{e9} \u{2713}\" \"\u{feff}A\""
    );
    let caa = b"\x00\x05issueletsencrypt.org";
    assert_eq!(alone(types::TYPE_CAA, caa), r#"0 issue "letsencrypt.org""#);
}

/// RFC 1035 §5.1: octets outside printable ASCII that are not part of
/// valid UTF-8 are \DDD; `"` and `\` are backslash-escaped.
#[test]
fn character_string_escapes() {
    let txt = [7, b'A', 0x01, 0xff, 0x0a, 0x7f, 0xc3, 0xa9];
    assert_eq!(
        alone(types::TYPE_TXT, &txt),
        "\"A\\001\\255\\010\\127\u{e9}\""
    );
    let caa = [
        0, 5, b'i', b's', b's', b'u', b'e', b'c', b'a', 0xc3, 0xa9, b'"', b'\\', 0xff,
    ];
    assert_eq!(
        alone(types::TYPE_CAA, &caa),
        "0 issue \"ca\u{e9}\\\"\\\\\\255\""
    );
}

#[test]
fn nsec3_and_nsec3param() {
    let mut nsec3 = vec![1, 0, 0, 10, 2, 0xaa, 0xbb, 20];
    nsec3.extend(0..20u8);
    nsec3.extend([0, 6, 0, 0, 0, 0, 0, 0x02]);
    let got = alone(types::TYPE_NSEC3, &nsec3);
    assert!(got.starts_with("1 0 10 AABB "), "{got}");
    assert!(got.ends_with(" RRSIG"), "{got}");

    let mut empty_salt = vec![1, 0, 0, 0, 0, 20];
    empty_salt.extend([0u8; 20]);
    assert!(alone(types::TYPE_NSEC3, &empty_salt).contains(" - "));

    assert_eq!(
        alone(types::TYPE_NSEC3PARAM, &[1, 0, 0, 5, 1, 0xcc]),
        "1 0 5 CC"
    );
}

/// (name, type, hex RDATA, expected presentation).
const PRESENTATION_CASES: &[(&str, u16, &str, &str)] = &[
    ("TLSA", 52, "030101abcd", "3 1 1 abcd"),
    ("SMIMEA", 53, "0300010A0B", "3 0 1 0a0b"),
    ("TLSA empty data", 52, "030101", "\\# 3 030101"),
    ("TLSA short", 52, "0301", "\\# 2 0301"),
    (
        "SVCB",
        64,
        "000103737663076578616d706c6503636f6d00000100030268320003000201bb",
        "1 svc.example.com. alpn=h2 port=443",
    ),
    ("HTTPS", 65, "00010000010003026832", "1 . alpn=h2"),
    ("AliasMode", 65, "000003666f6f00", "0 foo."),
    (
        "all keys",
        64,
        "0001000000000400010003000100060268320268330002000000030002\
         20fb00040008c0000201c0000202000500030102030006001020010db8\
         000000000000000000000001fde80002abcdfde90000",
        "1 . mandatory=alpn,port alpn=h2,h3 no-default-alpn port=8443 \
         ipv4hint=192.0.2.1,192.0.2.2 ech=AQID ipv6hint=2001:db8::1 key65000=\"\\171\\205\" key65001",
    ),
    (
        "key667 of text",
        64,
        "000100029b000968656c6c6fd2716f6f",
        r#"1 . key667="hello\210qoo""#,
    ),
    (
        "key667 of octets that need an escape",
        64,
        "000100029b000720225c3b2c007f",
        r#"1 . key667="\032\"\\;,\000\127""#,
    ),
    (
        "unsorted keys",
        64,
        "0001000003000201bb00010003026832",
        "\\# 16 0001000003000201bb00010003026832",
    ),
    (
        "alpn with comma",
        64,
        "0001000001000403612c62",
        "\\# 11 0001000001000403612c62",
    ),
    ("alpn empty", 64, "00010000010000", "\\# 7 00010000010000"),
    (
        "no-default-alpn with value",
        64,
        "0001000002000100",
        "\\# 8 0001000002000100",
    ),
    (
        "port short",
        64,
        "0001000003000101",
        "\\# 8 0001000003000101",
    ),
    (
        "ipv4hint ragged",
        64,
        "00010000040005c000020101",
        "\\# 12 00010000040005c000020101",
    ),
    (
        "ipv6hint IPv4-mapped",
        64,
        "0001000006001000000000000000000000ffffc0000201",
        "\\# 23 0001000006001000000000000000000000ffffc0000201",
    ),
    ("uppercase target", 64, "000103464f4f00", "1 FOO."),
    (
        "mandatory unsorted",
        64,
        "000100000000040003000100010003026832000300020035",
        "\\# 24 000100000000040003000100010003026832000300020035",
    ),
    ("SVCB short", 64, "0001", "\\# 2 0001"),
    ("SVCB bad target", 64, "000105", "\\# 3 000105"),
    (
        "SVCB header truncated",
        64,
        "000100000100",
        "\\# 6 000100000100",
    ),
    (
        "SVCB value truncated",
        64,
        "0001000001000502",
        "\\# 8 0001000001000502",
    ),
    (
        "alpn id truncated",
        64,
        "000100000100020561",
        "\\# 9 000100000100020561",
    ),
];

#[test]
fn tlsa_and_svcb_presentation() {
    for &(name, rr_type, rdata_hex, want) in PRESENTATION_CASES {
        let rdata = hex(&rdata_hex.to_ascii_lowercase());
        assert_eq!(alone(rr_type, &rdata), want, "{name}");
    }
}

#[test]
fn type_bitmap_round_trip() {
    let encoded = encode_type_bitmap(&[TYPE_RRSIG, TYPE_A, 65400, TYPE_NSEC]);
    assert_eq!(
        decode_type_bitmap(&encoded).unwrap(),
        [TYPE_A, TYPE_RRSIG, TYPE_NSEC, 65400]
    );
    assert!(encode_type_bitmap(&[]).is_empty());
}

#[test]
fn type_bitmap_rejects_malformed() {
    for bad in [&[0u8][..], &[0, 0], &[0, 33], &[0, 2, 0x40]] {
        assert!(
            matches!(decode_type_bitmap(bad), Err(Error::TypeBitmap(_))),
            "{bad:?}"
        );
    }
}
