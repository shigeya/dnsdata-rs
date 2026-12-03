//! Ported from dnsdata-go `types/*_test.go`: the same tables, inputs and
//! expected values.

use dnsdata::types::{self, Error};

const RR_TYPES: &[(u16, &str)] = &[
    (0, "INVALID"),
    (1, "A"),
    (2, "NS"),
    (5, "CNAME"),
    (6, "SOA"),
    (12, "PTR"),
    (13, "HINFO"),
    (15, "MX"),
    (16, "TXT"),
    (17, "RP"),
    (28, "AAAA"),
    (29, "LOC"),
    (33, "SRV"),
    (35, "NAPTR"),
    (37, "CERT"),
    (39, "DNAME"),
    (41, "OPT"),
    (43, "DS"),
    (44, "SSHFP"),
    (46, "RRSIG"),
    (47, "NSEC"),
    (48, "DNSKEY"),
    (50, "NSEC3"),
    (51, "NSEC3PARAM"),
    (52, "TLSA"),
    (53, "SMIMEA"),
    (59, "CDS"),
    (60, "CDNSKEY"),
    (61, "OPENPGPKEY"),
    (62, "CSYNC"),
    (64, "SVCB"),
    (65, "HTTPS"),
    (108, "EUI48"),
    (109, "EUI64"),
    (256, "URI"),
    (257, "CAA"),
];

const RR_CLASSES: &[(u16, &str)] = &[
    (0, "INVALID"),
    (1, "IN"),
    (2, "UNALLOC_2"),
    (3, "CHAOS"),
    (4, "HS"),
    (254, "NONE"),
    (255, "ANY"),
];

const RCODES: &[(u16, &str)] = &[
    (0, "NOERROR"),
    (1, "FORMERR"),
    (2, "SERVFAIL"),
    (3, "NXDOMAIN"),
    (4, "NOTIMPL"),
    (5, "REFUSED"),
    (6, "YXDOMAIN"),
    (7, "YXRRSET"),
    (8, "NXRRSET"),
    (9, "NOTAUTH"),
    (10, "NOTZONE"),
    (16, "BADVERS/SIG"),
    (17, "BADKEY"),
    (18, "BADTIME"),
];

const OPCODES: &[(u8, &str)] = &[
    (0, "Query"),
    (1, "IQuery"),
    (2, "Status"),
    (4, "Notify"),
    (5, "Update"),
];

const ALGORITHMS: &[(u8, &str)] = &[
    (0, "DELETE"),
    (1, "RSAMD5"),
    (2, "DH"),
    (3, "DSA"),
    (5, "RSASHA1"),
    (6, "DSA-NSEC3-SHA1"),
    (7, "RSASHA1-NSEC3-SHA1"),
    (8, "RSASHA256"),
    (10, "RSASHA512"),
    (12, "ECC-GOST"),
    (13, "ECDSAP256SHA256"),
    (14, "ECDSAP384SHA384"),
    (15, "ED25519"),
    (16, "ED448"),
    (252, "INDIRECT"),
    (253, "PRIVATEDNS"),
    (254, "PRIVATEOID"),
];

#[test]
fn rr_type_mnemonics_round_trip() {
    for &(code, name) in RR_TYPES {
        assert_eq!(types::rr_type_to_string(code), Ok(name), "code {code}");
        assert_eq!(types::string_to_rr_type(name), Ok(code), "name {name}");
    }
}

#[test]
fn rr_type_unknown_values_fail() {
    assert!(
        types::rr_type_to_string(999)
            .unwrap_err()
            .is_unknown_rr_type()
    );
    assert!(
        types::string_to_rr_type("XXX")
            .unwrap_err()
            .is_unknown_rr_type()
    );
}

#[test]
fn qtype_valid_for_request() {
    for t in [1, 2, 5, 6, 12, 16, 28, 33, 35, 43, 46, 47, 48, 50, 256] {
        assert!(types::qtype_valid_for_request(t), "{t} should be valid");
    }
    // 0 = INVALID, 3/4 = MD/MF (obsolete), 999 = unassigned
    for t in [0, 999, 3, 4] {
        assert!(!types::qtype_valid_for_request(t), "{t} should be invalid");
    }
}

#[test]
fn generic_type_mnemonics_parse() {
    let cases = [
        ("TYPE65400", 65400),
        ("type65400", 65400),
        ("Type1", types::TYPE_A),
        ("TYPE0", 0),
        ("TYPE65535", 65535),
        ("TYPE52", types::TYPE_TLSA),
    ];
    for (input, want) in cases {
        assert_eq!(types::string_to_rr_type(input), Ok(want), "{input}");
    }
}

#[test]
fn generic_type_mnemonics_reject_malformed() {
    for input in ["TYPE", "TYPE65536", "TYPE-1", "TYPE1x", "TYPE 1", "TYPE+1"] {
        let err = types::string_to_rr_type(input).unwrap_err();
        assert!(err.is_unknown_rr_type(), "{input}: {err}");
    }
}

#[test]
fn generic_class_mnemonics_parse() {
    let cases = [
        ("CLASS1", types::CLASS_IN),
        ("class3", types::CLASS_CHAOS),
        ("CLASS65280", 65280),
    ];
    for (input, want) in cases {
        assert_eq!(types::string_to_rr_class(input), Ok(want), "{input}");
    }
    assert!(matches!(
        types::string_to_rr_class("CLASS70000"),
        Err(Error::UnknownRRClass(_))
    ));
}

#[test]
fn rr_type_and_class_names_fall_back_to_generic() {
    assert_eq!(types::rr_type_name(types::TYPE_TLSA), "TLSA");
    assert_eq!(types::rr_type_name(65400), "TYPE65400");
    assert_eq!(types::rr_class_name(types::CLASS_IN), "IN");
    assert_eq!(types::rr_class_name(65280), "CLASS65280");
}

#[test]
fn rr_class_mnemonics_round_trip() {
    for &(code, name) in RR_CLASSES {
        assert_eq!(types::rr_class_to_string(code), Ok(name), "code {code}");
        assert_eq!(types::string_to_rr_class(name), Ok(code), "name {name}");
    }
    assert!(matches!(
        types::rr_class_to_string(999),
        Err(Error::UnknownRRClass(_))
    ));
    assert!(matches!(
        types::string_to_rr_class("XXX"),
        Err(Error::UnknownRRClass(_))
    ));
}

#[test]
fn qclass_valid_for_request() {
    for c in [1, 3, 4, 255] {
        assert!(types::qclass_valid_for_request(c), "{c} should be valid");
    }
    for c in [0, 254, 999] {
        assert!(!types::qclass_valid_for_request(c), "{c} should be invalid");
    }
}

#[test]
fn rcode_mnemonics_round_trip() {
    for &(code, name) in RCODES {
        assert_eq!(types::rcode_to_string(code), Ok(name), "code {code}");
        assert_eq!(types::string_to_rcode(name), Ok(code), "name {name}");
    }
    assert!(matches!(
        types::rcode_to_string(11),
        Err(Error::UnknownRCode(_))
    ));
    assert!(matches!(
        types::string_to_rcode("XXX"),
        Err(Error::UnknownRCode(_))
    ));
}

#[test]
fn opcode_mnemonics_round_trip() {
    for &(code, name) in OPCODES {
        assert_eq!(types::opcode_to_string(code), Ok(name), "code {code}");
        assert_eq!(types::string_to_opcode(name), Ok(code), "name {name}");
    }
    assert!(matches!(
        types::opcode_to_string(3),
        Err(Error::UnknownOpCode(_))
    ));
    assert!(matches!(
        types::string_to_opcode("XXX"),
        Err(Error::UnknownOpCode(_))
    ));
}

#[test]
fn algorithm_mnemonics_round_trip() {
    for &(code, name) in ALGORITHMS {
        assert_eq!(types::algorithm_to_string(code), Ok(name), "code {code}");
        assert_eq!(types::string_to_algorithm(name), Ok(code), "name {name}");
    }
    for code in [4, 9, 11, 100] {
        assert!(matches!(
            types::algorithm_to_string(code),
            Err(Error::UnknownAlgo(_))
        ));
    }
    assert!(matches!(
        types::string_to_algorithm("XXX"),
        Err(Error::UnknownAlgo(_))
    ));
}

#[test]
fn algorithm_supported() {
    for a in [5, 7, 8, 10, 13, 14, 15] {
        assert!(types::algorithm_supported(a), "{a} should be supported");
    }
    for a in [0, 1, 3, 12, 16, 100] {
        assert!(
            !types::algorithm_supported(a),
            "{a} should not be supported"
        );
    }
}

// While the OPKEY type value is not allocated, nothing hands out a
// number for it: opkey_type fails, the mnemonic does not parse, and type
// 0 stays INVALID and is not a valid qtype.

#[test]
fn opkey_type_is_unallocated() {
    let err = types::opkey_type().unwrap_err();
    assert!(err.is_opkey_type_unallocated());
    assert!(!err.is_unknown_rr_type());
}

#[test]
fn opkey_mnemonic_is_unallocated_and_unknown() {
    let err = types::string_to_rr_type(types::OPKEY_MNEMONIC).unwrap_err();
    assert!(err.is_opkey_type_unallocated());
    assert!(err.is_unknown_rr_type());
}

#[test]
fn type_zero_is_unchanged_while_opkey_is_unallocated() {
    assert_eq!(types::rr_type_to_string(0), Ok("INVALID"));
    assert!(!types::qtype_valid_for_request(0));
}
