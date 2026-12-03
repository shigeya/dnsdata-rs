//! `zone::ResourceRecord`: construction, wire header and body, the RFC
//! 3597 generic form, the received-RDATA fallback and TXT strings
//! (ported from dnsdata-go `zone/rr_test.go`, `rdata_fallback_test.go`,
//! `name_case_test.go` and `roundtrip_test.go`).

mod common;

use common::{hex, rdata_of, to_hex, wire_body};
use dnsdata::types::{CLASS_IN, TYPE_A, TYPE_TXT};
use dnsdata::wire::Builder;
use dnsdata::zone::{Registry, ResourceRecord, parse_generic_rdata};

/// A type with neither a built-in encoder nor a registered handler.
const NO_ENCODER_TYPE: u16 = 65400;

fn rr(rr_type: &str, value: &str) -> ResourceRecord {
    ResourceRecord::from_mnemonics("example.com.", 3600, "IN", rr_type, value)
        .unwrap_or_else(|e| panic!("from_mnemonics({rr_type} {value:?}): {e}"))
}

fn body(rr_type: &str, value: &str) -> Vec<u8> {
    wire_body(&rr(rr_type, value), &Registry::new())
}

fn body_error(rr_type: &str, value: &str) -> dnsdata::zone::Error {
    let mut b = Builder::new();
    rr(rr_type, value)
        .wire_body(&Registry::new(), &mut b)
        .expect_err("wire_body should fail")
}

#[test]
fn from_mnemonics_and_codes_give_the_same_record() {
    // Arrange
    let by_code = ResourceRecord::new("example.com.", 3600, 1, 1, "192.168.1.1");

    // Act
    let by_name = rr("A", "192.168.1.1");

    // Assert
    assert_eq!(by_name, by_code);
    assert_eq!((by_name.class, by_name.rr_type), (CLASS_IN, TYPE_A));
}

#[test]
fn unknown_mnemonic_is_a_presentation_error() {
    let err = ResourceRecord::from_mnemonics("x.", 0, "IN", "NOPE", "").unwrap_err();
    assert!(err.is_presentation_format());
    assert!(err.types_error().is_some_and(|e| e.is_unknown_rr_type()));
}

#[test]
fn opkey_mnemonic_is_an_unknown_rr_type() {
    let err =
        ResourceRecord::from_mnemonics("k.example.", 3600, "IN", "OPKEY", "3 1 1 aa").unwrap_err();
    assert!(err.is_presentation_format());
    assert!(err.types_error().is_some_and(|e| e.is_unknown_rr_type()));
}

#[test]
fn wire_header_is_name_type_class() {
    let r = ResourceRecord::new("xp.net.", 3600, CLASS_IN, TYPE_A, "1.2.3.4");
    let mut b = Builder::new();
    r.wire_header(&mut b).expect("wire_header");
    assert_eq!(to_hex(b.as_bytes()), "027870036e65740000010001");
}

#[test]
fn builtin_encoders_write_rdlength_and_rdata() {
    let cases = [
        ("A", "192.168.0.1", "0004c0a80001"),
        ("A", " 192.168.0.1 ", "0004c0a80001"),
        ("A", "::ffff:192.0.2.1", "0004c0000201"),
        (
            "AAAA",
            "2001:db8::1",
            "001020010db8000000000000000000000001",
        ),
        (
            "NS",
            "ns1.example.com.",
            "0011036e7331076578616d706c6503636f6d00",
        ),
        ("CNAME", "example.com.", "000d076578616d706c6503636f6d00"),
        ("DNAME", "example.net.", "000d076578616d706c65036e657400"),
        (
            "MX",
            "10 mail.example.com.",
            "0014000a046d61696c076578616d706c6503636f6d00",
        ),
        (
            "SRV",
            "10 60 5060 sip.example.com.",
            "0017000a003c13c403736970076578616d706c6503636f6d00",
        ),
        (
            "CAA",
            "0 issue \"letsencrypt.org\"",
            "0016000569737375656c657473656e63727970742e6f7267",
        ),
        ("TXT", "\"a\" b", "000401610162"),
        ("TXT", "", "000100"),
    ];
    for (rr_type, value, want) in cases {
        assert_eq!(to_hex(&body(rr_type, value)), want, "{rr_type} {value:?}");
    }
}

#[test]
fn soa_and_txt_lengths() {
    let soa = body(
        "SOA",
        "ns1.example.com. admin.example.com. 2021010101 3600 900 604800 86400",
    );
    assert_eq!(soa.len(), 58); // rdlength(2) + mname(17) + rname(19) + 5*4

    let txt = "v=spf1 include:example.com ~all";
    let out = body("TXT", &format!("\"{txt}\""));
    assert_eq!(usize::from(out[1]), 1 + txt.len());
    assert_eq!(usize::from(out[2]), txt.len());
}

#[test]
fn txt_breaks_long_strings_at_255_octets() {
    let out = body("TXT", &"x".repeat(300));
    assert_eq!(out.len(), 2 + 1 + 255 + 1 + 45);
    assert_eq!((out[2], out[2 + 256]), (255, 45));
}

#[test]
fn malformed_values_are_rdata_errors() {
    let cases = [
        ("A", "not-an-address"),
        ("A", "2001:db8::1"),
        ("AAAA", "192.0.2.1"),
        ("AAAA", "::ffff:192.0.2.1"),
        ("NS", ""),
        ("SOA", "ns. host. 1 2 3 4"),
        ("SOA", "ns. host. 1 2 x 4 5"),
        ("MX", "ten mail.example."),
        ("MX", "10"),
        ("SRV", "1 2 mail.example."),
        ("CAA", "0 issue a b"),
        ("CAA", "x issue a"),
        ("TXT", "\"\\256\""),
    ];
    for (rr_type, value) in cases {
        assert!(
            body_error(rr_type, value).is_rdata_format(),
            "{rr_type} {value:?}"
        );
    }
}

#[test]
fn soa_counters_follow_the_go_pattern() {
    // `(\d+)` on the last counter takes its leading digits; a counter
    // above 2^32-1 saturates as strconv.ParseUint does on a range error.
    let out = body("SOA", ". . 1 2 3 4 5abc");
    assert_eq!(to_hex(&out[out.len() - 4..]), "00000005");
    let out = body("SOA", ". . 4294967296 0 0 0 0");
    assert_eq!(to_hex(&out[4..8]), "ffffffff");
}

/// A name in RDATA is lowercased only for the types whose canonical
/// form folds it (RFC 4034 §6.2); SVCB / HTTPS keep the case written
/// (RFC 6840 §5.1).
#[test]
fn rdata_name_case() {
    let reg = Registry::with_zone_handlers();
    let cases = [
        ("SVCB", "1 Svc.Example.", "000103537663074578616d706c6500"),
        ("SVCB", "1 svc.example.", "000103737663076578616d706c6500"),
        (
            "HTTPS",
            "1 Svc.Example. alpn=h2",
            "000103537663074578616d706c650000010003026832",
        ),
        ("CNAME", "Svc.Example.", "03737663076578616d706c6500"),
        ("NS", "Svc.Example.", "03737663076578616d706c6500"),
        ("MX", "10 Svc.Example.", "000a03737663076578616d706c6500"),
        (
            "SRV",
            "0 0 25 Svc.Example.",
            "00000000001903737663076578616d706c6500",
        ),
        ("TXT", "\"Svc\"", "03537663"),
    ];
    for (rr_type, value, want) in cases {
        let r = ResourceRecord::from_mnemonics("case.example.", 300, "IN", rr_type, value)
            .expect("record");
        assert_eq!(to_hex(&rdata_of(&r, &reg)), want, "{rr_type} {value:?}");
    }
}

#[test]
fn received_rdata_is_the_fallback() {
    let mut data = vec![0xde, 0xad, 0xbe, 0xef];
    let r = ResourceRecord::with_rdata("x.test.", 60, CLASS_IN, NO_ENCODER_TYPE, "text", &data)
        .expect("with_rdata");
    data[0] = 0; // the record keeps its own copy
    assert_eq!(to_hex(&wire_body(&r, &Registry::new())), "0004deadbeef");
    assert_eq!(r.value, "text");
    assert_eq!(r.received_rdata(), Some(&[0xde, 0xad, 0xbe, 0xef][..]));
}

#[test]
fn empty_received_rdata_writes_an_empty_rdata() {
    let r = ResourceRecord::with_rdata("x.test.", 60, CLASS_IN, NO_ENCODER_TYPE, "", &[])
        .expect("with_rdata");
    assert_eq!(wire_body(&r, &Registry::new()), vec![0, 0]);
}

#[test]
fn an_encoder_wins_over_received_rdata() {
    let r = ResourceRecord::with_rdata("x.test.", 60, CLASS_IN, TYPE_A, "192.0.2.1", &[1, 2, 3, 4])
        .expect("with_rdata");
    assert_eq!(to_hex(&wire_body(&r, &Registry::new())), "0004c0000201");
}

#[test]
fn rdata_over_65535_octets_is_refused() {
    let big = vec![0u8; 0x10000];
    let err =
        ResourceRecord::with_rdata("x.", 60, CLASS_IN, NO_ENCODER_TYPE, "", &big).unwrap_err();
    assert!(err.is_rdata_format());
    assert!(ResourceRecord::from_rdata("x.", 0, CLASS_IN, NO_ENCODER_TYPE, &big).is_err());
}

#[test]
fn no_encoder_writes_nothing() {
    let r = ResourceRecord::new("x.test.", 60, CLASS_IN, NO_ENCODER_TYPE, "text");
    assert!(wire_body(&r, &Registry::new()).is_empty());
}

#[test]
fn parse_generic_rdata_cases() {
    let cases: [(&str, Result<Option<&str>, ()>); 10] = [
        ("\\# 4 0a000001", Ok(Some("0a000001"))),
        ("\\# 4 0a00 0001", Ok(Some("0a000001"))),
        ("\\# 0", Ok(Some(""))),
        ("\\# 3 0a000001", Err(())),
        ("\\# 4 0a0000zz", Err(())),
        ("\\#", Err(())),
        ("\\# x 00", Err(())),
        ("\\# 70000 00", Err(())),
        ("10.0.0.1", Ok(None)),
        ("\"\\# 4 0a000001\"", Ok(None)),
    ];
    for (input, want) in cases {
        let got = parse_generic_rdata(input);
        match want {
            Ok(w) => assert_eq!(
                got.expect("parses").map(|d| to_hex(&d)).as_deref(),
                w,
                "{input:?}"
            ),
            Err(()) => assert!(got.unwrap_err().is_presentation_format(), "{input:?}"),
        }
    }
}

#[test]
fn generic_length_mismatch_fails_wire_body() {
    let r = ResourceRecord::from_mnemonics("x.example.", 60, "IN", "TYPE65400", "\\# 5 00")
        .expect("record");
    let mut b = Builder::new();
    assert!(r.wire_body(&Registry::new(), &mut b).is_err());
}

#[test]
fn txt_strings_from_both_forms() {
    let generic =
        ResourceRecord::from_rdata("example.", 60, CLASS_IN, TYPE_TXT, &hex("0568656c6c6f00"))
            .expect("generic");
    let pres = rr("TXT", "\"hello\" \"\"");
    for r in [generic, pres] {
        let got = r.txt_strings().expect("txt_strings");
        assert_eq!(got, vec![b"hello".to_vec(), Vec::new()], "{:?}", r.value);
    }
    assert!(rr("A", "192.0.2.1").txt_strings().is_err());
    let bad = ResourceRecord::from_rdata("example.", 60, CLASS_IN, TYPE_TXT, &hex("05ab"))
        .expect("record");
    assert!(bad.txt_strings().is_err());
}

/// RFC 1035 §5.1 escapes: `\DDD` is one octet, `\X` is X, in quoted
/// strings and bare tokens alike.
#[test]
fn txt_strings_escapes() {
    let r = rr("TXT", "\"\\065\\\"x\\255\" b\\032c");
    let got = r.txt_strings().expect("txt_strings");
    assert_eq!(got, vec![b"A\"x\xff".to_vec(), b"b c".to_vec()]);
    assert!(rr("TXT", "\"\\256\"").txt_strings().is_err());
    assert_eq!(
        rr("TXT", "a\\").txt_strings().unwrap(),
        vec![b"a\\".to_vec()]
    );
}

#[test]
fn display_with_unknown_type_and_class() {
    let r = ResourceRecord::from_mnemonics("x.example.", 60, "CLASS65280", "TYPE65400", "\\# 0")
        .expect("record");
    assert_eq!(r.to_string(), "x.example. 60 CLASS65280 TYPE65400 \\# 0");
    assert_eq!(
        rr("A", "1.2.3.4").to_string(),
        "example.com. 3600 IN A 1.2.3.4"
    );
}
