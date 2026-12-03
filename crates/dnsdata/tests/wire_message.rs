//! Ported from dnsdata-go `wire/builder_test.go`, `wire/query_test.go`,
//! `wire/edns_test.go` and the message parts of `wire/message_test.go`.

mod common;

use std::cmp::Ordering;

use common::build_response;
use dnsdata::types::{CLASS_IN, TYPE_A, TYPE_DNSKEY, TYPE_NS};
use dnsdata::wire::{
    Builder, DEFAULT_UDP_PAYLOAD_SIZE, EDNS_OPTION_COOKIE, EDNS_OPTION_NSID, Edns, EdnsOption,
    Error, FLAG_CD, FLAG_RD, Header, OPT_TYPE_CODE, QueryOptions, build_query_with_id,
    build_query_with_options, compare_bytes, decode_opt, domain_name_to_wire, parse_message,
    rdata_to_string,
};

fn u16_at(b: &[u8], pos: usize) -> u16 {
    u16::from_be_bytes([b[pos], b[pos + 1]])
}

fn u32_at(b: &[u8], pos: usize) -> u32 {
    u32::from_be_bytes([b[pos], b[pos + 1], b[pos + 2], b[pos + 3]])
}

fn encoded(e: &Edns) -> Vec<u8> {
    let mut b = Builder::new();
    e.encode(&mut b);
    b.into_bytes()
}

// --- builder

#[test]
fn builder_appends_big_endian() {
    let mut b = Builder::new();
    assert_eq!(b.len(), 0);
    b.append_u8(0x42);
    b.append_u16(0x0102);
    b.append_u32(0x0304_0506);
    b.append_bytes(&[0xaa, 0xbb]);
    assert_eq!(
        b.as_bytes(),
        [0x42, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0xaa, 0xbb]
    );
    assert_eq!(b.len(), 9);
}

#[test]
fn builder_rrsig_header_layout() {
    let mut b = Builder::new();
    b.append_u16(1); // type covered = A
    b.append_u8(8); // algorithm = RSASHA256
    b.append_u8(2); // labels
    b.append_u32(86400); // original TTL
    assert_eq!(
        b.as_bytes(),
        [0x00, 0x01, 0x08, 0x02, 0x00, 0x01, 0x51, 0x80]
    );
}

#[test]
fn compare_bytes_is_lexicographic() {
    assert_eq!(compare_bytes(&[1, 2, 3], &[1, 2, 3]), Ordering::Equal);
    assert_eq!(compare_bytes(&[1, 2, 3], &[1, 2, 4]), Ordering::Less);
    assert_eq!(compare_bytes(&[1, 2], &[1, 2, 3]), Ordering::Less);
}

// --- query

#[test]
fn query_checking_disabled_sets_only_cd() {
    let plain = build_query_with_id(0x1234, "example.com.", TYPE_A).unwrap();
    for cd in [false, true] {
        let opts = QueryOptions {
            checking_disabled: cd,
        };
        let q = build_query_with_options(0x1234, "example.com.", TYPE_A, opts).unwrap();
        let want = if cd { FLAG_RD | FLAG_CD } else { FLAG_RD };
        assert_eq!(u16_at(&q, 2), want, "cd={cd}");
        assert_eq!(q[4..], plain[4..], "cd={cd}");
    }
    assert_eq!(FLAG_CD, 0x0010);
}

#[test]
fn query_header_layout() {
    let msg = build_query_with_id(0x4242, "example.com.", TYPE_A).unwrap();
    assert_eq!(u16_at(&msg, 0), 0x4242);
    assert_ne!(u16_at(&msg, 2) & 0x0100, 0, "RD");
    assert_eq!(
        [
            u16_at(&msg, 4),
            u16_at(&msg, 6),
            u16_at(&msg, 8),
            u16_at(&msg, 10)
        ],
        [1, 0, 0, 1]
    );
}

#[test]
fn query_question_and_opt() {
    let msg = build_query_with_id(0x1234, "example.com.", TYPE_DNSKEY).unwrap();
    let name = b"\x07example\x03com\x00";
    assert_eq!(&msg[12..12 + name.len()], name);
    let off = 12 + name.len();
    assert_eq!(u16_at(&msg, off), TYPE_DNSKEY);
    assert_eq!(u16_at(&msg, off + 2), CLASS_IN);
    let opt = off + 4;
    assert_eq!(msg[opt], 0x00, "OPT owner is the root");
    assert_eq!(u16_at(&msg, opt + 1), 41);
    assert_eq!(u16_at(&msg, opt + 3), 4096);
    assert_ne!(u32_at(&msg, opt + 5) & 0x8000, 0, "DO");
    assert_eq!(u16_at(&msg, opt + 9), 0);
    assert_eq!(msg.len(), opt + 11);
}

#[test]
fn query_accepts_relative_name() {
    let a = build_query_with_id(1, "example.com", TYPE_A).unwrap();
    let b = build_query_with_id(1, "example.com.", TYPE_A).unwrap();
    assert_eq!(a, b);
}

#[test]
fn query_rejects_invalid_label() {
    let name = format!("{}.example.com.", "a".repeat(70));
    assert!(matches!(
        build_query_with_id(1, &name, TYPE_A),
        Err(Error::InvalidQName(_))
    ));
}

#[test]
fn query_trailing_opt_matches_edns_encoder() {
    let q = build_query_with_id(0x1234, "example.com.", 1).unwrap();
    let header_end = 12 + 13 + 4;
    let opt = encoded(&Edns {
        do_bit: true,
        ..Edns::default()
    });
    assert_eq!(q[header_end..], opt[..]);
}

// --- EDNS

#[test]
fn edns_default_encode() {
    let out = encoded(&Edns::default());
    assert_eq!(out.len(), 11);
    assert_eq!(out[0], 0);
    assert_eq!(u16_at(&out, 1), OPT_TYPE_CODE);
    assert_eq!(u16_at(&out, 3), DEFAULT_UDP_PAYLOAD_SIZE);
    assert_eq!(u32_at(&out, 5), 0);
    assert_eq!(u16_at(&out, 9), 0);
}

#[test]
fn edns_flags_and_versions() {
    let out = encoded(&Edns {
        do_bit: true,
        ..Edns::default()
    });
    assert_ne!(out[7] & 0x80, 0, "DO");
    let out = encoded(&Edns {
        extended_rcode: 1,
        version: 2,
        do_bit: true,
        ..Edns::default()
    });
    assert_eq!((out[5], out[6]), (1, 2));
    assert_ne!(out[7] & 0x80, 0, "DO kept");
}

#[test]
fn edns_encode_options() {
    let nsid = EdnsOption {
        code: EDNS_OPTION_NSID,
        data: b"ns1".to_vec(),
    };
    let out = encoded(&Edns {
        options: vec![nsid.clone()],
        ..Edns::default()
    });
    assert_eq!(out.len(), 11 + 4 + 3);
    assert_eq!(u16_at(&out, 9), 7);
    assert_eq!(u16_at(&out, 11), EDNS_OPTION_NSID);
    assert_eq!(u16_at(&out, 13), 3);
    assert_eq!(&out[15..18], b"ns1");
    let cookie = EdnsOption {
        code: EDNS_OPTION_COOKIE,
        data: vec![1, 2, 3, 4, 5, 6, 7, 8],
    };
    let out = encoded(&Edns {
        options: vec![nsid, cookie],
        ..Edns::default()
    });
    assert_eq!(u16_at(&out, 9), 19);
}

#[test]
fn edns_decode_round_trip() {
    let original = Edns {
        udp_payload_size: 1232,
        do_bit: true,
        options: vec![
            EdnsOption {
                code: EDNS_OPTION_NSID,
                data: b"ns1".to_vec(),
            },
            EdnsOption {
                code: EDNS_OPTION_COOKIE,
                data: (0..24).collect(),
            },
        ],
        ..Edns::default()
    };
    let parsed = decode_opt(&encoded(&original)[1..]).unwrap();
    assert_eq!(parsed, original);
    assert_eq!(
        parsed.find_option(EDNS_OPTION_NSID).map(|o| o.code),
        Some(EDNS_OPTION_NSID)
    );
    assert!(Edns::default().find_option(EDNS_OPTION_NSID).is_none());
}

#[test]
fn edns_decode_extended_rcode() {
    let parsed = decode_opt(
        &encoded(&Edns {
            extended_rcode: 5,
            version: 1,
            ..Edns::default()
        })[1..],
    )
    .unwrap();
    assert_eq!(
        (parsed.extended_rcode, parsed.version, parsed.do_bit),
        (5, 1, false)
    );
}

#[test]
fn edns_decode_rejects_malformed() {
    assert!(matches!(decode_opt(&[0; 5]), Err(Error::Opt(_))));
    let mut wrong_type = [0u8; 10];
    wrong_type[1] = 1;
    assert!(matches!(decode_opt(&wrong_type), Err(Error::Opt(_))));
    let oversized = [0, 41, 0x10, 0, 0, 0, 0, 0, 0, 5, 0, 3, 0, 4, 0xff];
    assert!(matches!(decode_opt(&oversized), Err(Error::Opt(_))));
}

// --- message

#[test]
fn message_header_truncated() {
    assert!(matches!(
        parse_message(&[0x00, 0x01]),
        Err(Error::MessageMalformed(_))
    ));
}

#[test]
fn message_one_answer_a() {
    let rdata = [192, 0, 2, 1];
    let msg = build_response("example.com.", TYPE_A, "example.com.", TYPE_A, 300, &rdata);
    let m = parse_message(&msg).unwrap();
    assert!(m.header.qr());
    assert_eq!(m.header.rcode(), 0);
    assert_eq!(m.question.name, "example.com.");
    assert_eq!(m.question.rr_type, TYPE_A);
    assert_eq!(m.answer.len(), 1);
    let rr = &m.answer[0];
    assert_eq!(rr.name, "example.com.");
    assert_eq!((rr.rr_type, rr.class, rr.ttl), (TYPE_A, CLASS_IN, 300));
    assert_eq!(rr.rdata, rdata);
}

#[test]
fn message_with_compression() {
    let mut b = Builder::new();
    for v in [1, 0x8180, 1, 1, 0, 0] {
        b.append_u16(v);
    }
    b.append_bytes(&domain_name_to_wire("example.com.").unwrap()); // at offset 12
    b.append_u16(TYPE_NS);
    b.append_u16(CLASS_IN);
    b.append_bytes(&[0xc0, 0x0c]); // owner: pointer to offset 12
    b.append_u16(TYPE_NS);
    b.append_u16(CLASS_IN);
    b.append_u32(60);
    b.append_u16(5);
    b.append_bytes(&[2, b'n', b's', 0xc0, 0x0c]);
    let msg = b.into_bytes();
    let m = parse_message(&msg).unwrap();
    let rr = &m.answer[0];
    assert_eq!(rr.name, "example.com.");
    assert_eq!(
        rdata_to_string(&msg, TYPE_NS, rr.rdata, rr.rdata_start).unwrap(),
        "ns.example.com."
    );
}

#[test]
fn message_rejects_qdcount_other_than_one() {
    let mut msg = build_response("x.", TYPE_A, "x.", TYPE_A, 60, &[1, 2, 3, 4]);
    msg[5] = 2;
    assert!(matches!(
        parse_message(&msg),
        Err(Error::MessageMalformed(_))
    ));
}

#[test]
fn message_rejects_truncated_rdata() {
    let msg = build_response("x.", TYPE_A, "x.", TYPE_A, 60, &[1, 2, 3, 4]);
    assert!(matches!(
        parse_message(&msg[..msg.len() - 1]),
        Err(Error::MessageMalformed(_))
    ));
}

#[test]
fn header_flag_accessors() {
    // QR | AA | RD | RA | AD | CD, with TC clear.
    let mut h = Header {
        flags: 0x85b0,
        ..Header::default()
    };
    assert!(h.qr() && h.aa() && h.rd() && h.ra() && h.ad() && h.cd());
    assert!(!h.tc());
    h.flags |= 0x0200;
    assert!(h.tc());
}
