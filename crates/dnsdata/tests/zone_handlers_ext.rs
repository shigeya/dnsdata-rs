//! The zone RR handlers for SSHFP, OPENPGPKEY, CERT, URI, HINFO, RP,
//! EUI48 / EUI64, CSYNC, LOC and NAPTR, and handler dispatch through a
//! registry (ported from dnsdata-go `zone/sshfp_test.go`,
//! `openpgpkey_test.go`, `cert_test.go`, `uri_test.go`, `hinfo_test.go`,
//! `rp_test.go`, `eui_test.go`, `csync_test.go`, `loc_test.go`,
//! `naptr_test.go`, `handler_test.go` and part of `rdata_fallback_test.go`).
//!
//! The Go `Clone` tests are not ported: the Rust handlers derive `Clone`.

mod common;

use std::any::Any;

use common::{handler, handler_body, to_hex, wire_body};
use dnsdata::types::{
    CLASS_IN, TYPE_A, TYPE_AAAA, TYPE_CERT, TYPE_CSYNC, TYPE_EUI48, TYPE_EUI64, TYPE_HINFO,
    TYPE_LOC, TYPE_NAPTR, TYPE_NS, TYPE_OPENPGPKEY, TYPE_RP, TYPE_SSHFP, TYPE_URI,
};
use dnsdata::wire::Builder;
use dnsdata::zone::{
    Cert, Csync, EUI48_LENGTH, EUI64_LENGTH, Error, Eui, Hinfo, Loc, Naptr, Openpgpkey,
    RecordHandler, Registry, ResourceRecord, Rp, Sshfp, Uri, Zone,
};

fn rr(owner: &str, rr_type: &str, value: &str) -> ResourceRecord {
    ResourceRecord::from_mnemonics(owner, 3600, "IN", rr_type, value)
        .unwrap_or_else(|e| panic!("from_mnemonics({rr_type} {value:?}): {e}"))
}

fn u16_at(out: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([out[i], out[i + 1]])
}

fn u32_at(out: &[u8], i: usize) -> u32 {
    u32::from_be_bytes([out[i], out[i + 1], out[i + 2], out[i + 3]])
}

/// Reads `text` with the lenient reader and returns the handler of the
/// record of `rr_type` at `name`.
fn handler_in_zone<T: Any + Clone>(text: &str, name: &str, rr_type: u16) -> T {
    let mut z = Zone::new();
    z.read_string(text);
    let r = z
        .find_rr(name, rr_type)
        .unwrap_or_else(|| panic!("{name}/{rr_type} missing from the zone"));
    handler(r, &Registry::with_zone_handlers())
}

fn assert_presentation_errors<T: std::fmt::Debug>(
    parse: impl Fn(&str) -> Result<T, Error>,
    values: &[&str],
) {
    for v in values {
        match parse(v) {
            Err(e) => assert!(e.is_presentation_format(), "{v:?}: {e}"),
            Ok(h) => panic!("{v:?} parsed as {h:?}"),
        }
    }
}

// --- SSHFP -------------------------------------------------------------------

const SSHFP_SHA1_HEX: &str = "123456789abcdef67890123456789abcdef67890";

fn sshfp_value() -> String {
    format!("1 1 {SSHFP_SHA1_HEX}") // RSA / SHA-1
}

#[test]
fn sshfp_parses_presentation_form() {
    let h = Sshfp::parse(&sshfp_value()).expect("parse");
    assert_eq!((h.algorithm, h.fp_type), (1, 1));
    assert_eq!(to_hex(&h.fingerprint), SSHFP_SHA1_HEX);
}

#[test]
fn sshfp_rejects_malformed_text() {
    assert_presentation_errors(Sshfp::parse, &["invalid"]);
}

#[test]
fn sshfp_accepts_whitespace_in_fingerprint() {
    let h = Sshfp::parse("1 1 aabb ccdd eeff").expect("parse");
    assert_eq!(to_hex(&h.fingerprint), "aabbccddeeff");
}

#[test]
fn sshfp_wire_body() {
    let out = handler_body(&Sshfp::parse(&sshfp_value()).expect("parse"));
    let fp_len = SSHFP_SHA1_HEX.len() / 2;
    // rdlen(2) + algorithm(1) + fp_type(1) + fingerprint (20 octets for SHA-1)
    assert_eq!(out.len(), 2 + 2 + fp_len);
    assert_eq!(usize::from(u16_at(&out, 0)), 2 + fp_len);
    assert_eq!((out[2], out[3]), (1, 1));
}

/// RFC 6594 §2.2: a SHA-256 fingerprint is 32 octets whatever the algorithm.
#[test]
fn sshfp_sha256_fingerprint() {
    let h = Sshfp::parse(&format!("3 2 {}", "aa".repeat(32))).expect("parse"); // ECDSA / SHA-256
    assert_eq!((h.algorithm, h.fp_type), (3, 2));
    assert_eq!(h.fingerprint.len(), 32);
}

/// Ed25519 (RFC 7479), algorithm 4.
#[test]
fn sshfp_ed25519() {
    let h = Sshfp::parse(&format!("4 2 {}", "bb".repeat(32))).expect("parse");
    assert_eq!((h.algorithm, h.fp_type), (4, 2));
}

#[test]
fn sshfp_dispatches_through_the_registry() {
    let h: Sshfp = handler(
        &rr("host.example.com.", "SSHFP", &sshfp_value()),
        &Registry::with_zone_handlers(),
    );
    assert_eq!((h.algorithm, h.fp_type), (1, 1));
}

#[test]
fn sshfp_in_a_zone_file() {
    let h: Sshfp = handler_in_zone(
        "
$ORIGIN example.com.
$TTL 3600
host  IN  SSHFP  1 1 123456789abcdef67890123456789abcdef67890
",
        "host.example.com.",
        TYPE_SSHFP,
    );
    assert_eq!((h.algorithm, h.fp_type), (1, 1));
}

// --- OPENPGPKEY --------------------------------------------------------------

const OPENPGPKEY_BYTES: [u8; 5] = [0x01, 0x02, 0x03, 0x04, 0x05];
/// The standard base64 of `OPENPGPKEY_BYTES`.
const OPENPGPKEY_B64: &str = "AQIDBAU=";

#[test]
fn openpgpkey_parses_base64() {
    let h = Openpgpkey::parse(OPENPGPKEY_B64).expect("parse");
    assert_eq!(h.key_data, OPENPGPKEY_BYTES);
}

/// Zone files may split base64 across lines.
#[test]
fn openpgpkey_accepts_whitespace_in_base64() {
    let mid = OPENPGPKEY_B64.len() / 2;
    let split = format!("{}\n\t {}", &OPENPGPKEY_B64[..mid], &OPENPGPKEY_B64[mid..]);
    let h = Openpgpkey::parse(&split).expect("parse");
    assert_eq!(h.key_data, OPENPGPKEY_BYTES);
}

#[test]
fn openpgpkey_rejects_empty_text() {
    assert_presentation_errors(Openpgpkey::parse, &["", "   ", "\t\n  "]);
}

#[test]
fn openpgpkey_rejects_invalid_base64() {
    assert_presentation_errors(Openpgpkey::parse, &["!!!not-base64!!!"]);
}

#[test]
fn openpgpkey_wire_body() {
    let out = handler_body(&Openpgpkey::parse(OPENPGPKEY_B64).expect("parse"));
    // rdlen(2) + key_data(5)
    assert_eq!(out.len(), 2 + OPENPGPKEY_BYTES.len());
    assert_eq!(usize::from(u16_at(&out, 0)), OPENPGPKEY_BYTES.len());
    assert_eq!(&out[2..], OPENPGPKEY_BYTES);
}

#[test]
fn openpgpkey_in_a_zone_file() {
    // "3q2+7w==" is the base64 of de ad be ef.
    let h: Openpgpkey = handler_in_zone(
        "
$ORIGIN example.com.
$TTL 3600
abc._openpgpkey  IN  OPENPGPKEY  3q2+7w==
",
        "abc._openpgpkey.example.com.",
        TYPE_OPENPGPKEY,
    );
    assert_eq!(h.key_data.len(), 4);
}

// --- CERT --------------------------------------------------------------------

const CERT_BYTES: [u8; 6] = [0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe];
/// The standard base64 of `CERT_BYTES`.
const CERT_B64: &str = "3q2+78r+";

#[test]
fn cert_parses_a_numeric_type() {
    let h = Cert::parse(&format!("1 12345 8 {CERT_B64}")).expect("parse");
    assert_eq!((h.cert_type, h.key_tag, h.algorithm), (1, 12345, 8));
    assert_eq!(h.certificate, CERT_BYTES);
}

#[test]
fn cert_parses_type_mnemonics() {
    for (name, code) in [
        ("PKIX", 1),
        ("SPKI", 2),
        ("PGP", 3),
        ("IPKIX", 4),
        ("ISPKI", 5),
        ("IPGP", 6),
        ("ACPKIX", 7),
        ("IACPKIX", 8),
        ("URI", 253),
        ("OID", 254),
    ] {
        let h = Cert::parse(&format!("{name} 0 0 {CERT_B64}"))
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(h.cert_type, code, "{name}");
    }
}

#[test]
fn cert_rejects_malformed_text() {
    assert_presentation_errors(Cert::parse, &["", "1 2", "1 2 3", "BOGUS 1 1 abcd"]);
}

/// Long certificates wrap across whitespace; the trailing tokens are
/// joined before base64 decoding.
#[test]
fn cert_joins_split_base64() {
    let mid = CERT_B64.len() / 2;
    let v = format!("PKIX 12345 8 {} {}", &CERT_B64[..mid], &CERT_B64[mid..]);
    assert_eq!(Cert::parse(&v).expect("parse").certificate, CERT_BYTES);
}

#[test]
fn cert_wire_body() {
    let out = handler_body(&Cert::parse(&format!("1 12345 8 {CERT_B64}")).expect("parse"));
    // rdlen(2) + type(2) + key_tag(2) + algorithm(1) + cert(6) = 13
    assert_eq!(out.len(), 2 + 2 + 2 + 1 + CERT_BYTES.len());
    assert_eq!(usize::from(u16_at(&out, 0)), 2 + 2 + 1 + CERT_BYTES.len());
    assert_eq!(u16_at(&out, 2), 1);
    assert_eq!(u16_at(&out, 4), 12345);
    assert_eq!(out[6], 8);
    assert_eq!(&out[7..], CERT_BYTES);
}

#[test]
fn cert_in_a_zone_file() {
    // "AQID" is the base64 of 01 02 03.
    let h: Cert = handler_in_zone(
        "
$ORIGIN example.com.
$TTL 3600
@  IN  CERT  PKIX 12345 8 AQID
",
        "example.com.",
        TYPE_CERT,
    );
    assert_eq!((h.cert_type, h.key_tag, h.algorithm), (1, 12345, 8));
}

// --- URI ---------------------------------------------------------------------

#[test]
fn uri_parses_http() {
    let h = Uri::parse(r#"10 1 "http://www.example.com/path""#).expect("parse");
    assert_eq!(
        (h.priority, h.weight, h.target.as_str()),
        (10, 1, "http://www.example.com/path")
    );
}

#[test]
fn uri_parses_ftp() {
    let h = Uri::parse(r#"20 10 "ftp://ftp.example.com/public""#).expect("parse");
    assert_eq!(
        (h.priority, h.weight, h.target.as_str()),
        (20, 10, "ftp://ftp.example.com/public")
    );
}

#[test]
fn uri_rejects_malformed_text() {
    assert_presentation_errors(
        Uri::parse,
        &[
            "",
            r#"10 1 http://example.com"#,      // missing quotes
            r#"10 "http://example.com""#,      // missing weight
            r#"abc 1 "http://example.com""#,   // priority not numeric
            r#"10 abc "http://example.com""#,  // weight not numeric
            r#"70000 1 "http://example.com""#, // priority over 65535
        ],
    );
}

#[test]
fn uri_wire_body() {
    let out = handler_body(&Uri::parse(r#"10 1 "http://www.example.com/""#).expect("parse"));
    let target = b"http://www.example.com/";
    let rdlen = 2 + 2 + target.len();
    assert_eq!(usize::from(u16_at(&out, 0)), rdlen);
    assert_eq!(u16_at(&out, 2), 10);
    assert_eq!(u16_at(&out, 4), 1);
    assert_eq!(&out[6..], target);
    assert_eq!(out.len(), 2 + rdlen);
}

#[test]
fn uri_in_a_zone_file() {
    let h: Uri = handler_in_zone(
        r#"
$ORIGIN example.com.
$TTL 3600
_http._tcp  IN  URI  10 1 "http://www.example.com/"
"#,
        "_http._tcp.example.com.",
        TYPE_URI,
    );
    assert_eq!(
        (h.priority, h.weight, h.target.as_str()),
        (10, 1, "http://www.example.com/")
    );
}

// --- HINFO -------------------------------------------------------------------

#[test]
fn hinfo_parses_quoted_strings() {
    let h = Hinfo::parse(r#""INTEL-386" "UNIX""#).expect("parse");
    assert_eq!((h.cpu.as_str(), h.os.as_str()), ("INTEL-386", "UNIX"));
}

#[test]
fn hinfo_parses_bare_strings() {
    let h = Hinfo::parse("INTEL-386 UNIX").expect("parse");
    assert_eq!((h.cpu.as_str(), h.os.as_str()), ("INTEL-386", "UNIX"));
}

/// `\"` inside quotes is a literal `"`.
#[test]
fn hinfo_quoted_with_escape() {
    let h = Hinfo::parse(r#""x86\"" "Linux""#).expect("parse");
    assert_eq!(h.cpu, "x86\"");
}

#[test]
fn hinfo_rejects_one_string() {
    assert_presentation_errors(Hinfo::parse, &["CPU"]);
}

#[test]
fn hinfo_wire_body() {
    let out = handler_body(&Hinfo::parse(r#""CPU" "OS""#).expect("parse"));
    // rdlen(2) + cpu_len(1) + "CPU"(3) + os_len(1) + "OS"(2) = 9
    assert_eq!(out.len(), 9);
    assert_eq!(u16_at(&out, 0), 7);
    assert_eq!((out[2], &out[3..6]), (3, &b"CPU"[..]));
    assert_eq!((out[6], &out[7..9]), (2, &b"OS"[..]));
}

#[test]
fn hinfo_wire_body_rejects_an_overlong_cpu() {
    let h = Hinfo {
        cpu: "\0".repeat(256),
        os: "ok".to_owned(),
    };
    let mut b = Builder::new();
    assert!(h.wire_body(&mut b).unwrap_err().is_rdata_format());
}

#[test]
fn hinfo_in_a_zone_file() {
    let h: Hinfo = handler_in_zone(
        "
$ORIGIN example.com.
$TTL 3600
host  IN  HINFO  INTEL-386 UNIX
",
        "host.example.com.",
        TYPE_HINFO,
    );
    assert_eq!((h.cpu.as_str(), h.os.as_str()), ("INTEL-386", "UNIX"));
}

// --- RP ----------------------------------------------------------------------

#[test]
fn rp_parses_two_names() {
    let h = Rp::parse("admin.example.com. info.example.com.").expect("parse");
    assert_eq!(
        (h.mbox.as_str(), h.txt_dname.as_str()),
        ("admin.example.com.", "info.example.com.")
    );
}

/// RFC 1183 §2.2: "." means no mailbox / no TXT records.
#[test]
fn rp_parses_root_names() {
    let h = Rp::parse(". .").expect("parse");
    assert_eq!((h.mbox.as_str(), h.txt_dname.as_str()), (".", "."));
}

#[test]
fn rp_rejects_one_name() {
    assert_presentation_errors(Rp::parse, &["admin.example.com."]);
}

#[test]
fn rp_wire_body() {
    let out = handler_body(&Rp::parse("admin.example.com. info.example.com.").expect("parse"));
    // admin.example.com. is 19 octets, info.example.com. 18.
    let rdlen = 19 + 18;
    assert_eq!(usize::from(u16_at(&out, 0)), rdlen);
    assert_eq!(out.len(), 2 + rdlen);
    assert_eq!((out[2], &out[3..8]), (5, &b"admin"[..]));
}

#[test]
fn rp_wire_body_root_names() {
    let out = handler_body(&Rp::parse(". .").expect("parse"));
    // rdlen(2) + root(1) + root(1)
    assert_eq!(out, [0, 2, 0, 0]);
}

#[test]
fn rp_in_a_zone_file() {
    let h: Rp = handler_in_zone(
        "
$ORIGIN example.com.
$TTL 3600
@  IN  RP  admin.example.com. info.example.com.
",
        "example.com.",
        TYPE_RP,
    );
    assert_eq!(
        (h.mbox.as_str(), h.txt_dname.as_str()),
        ("admin.example.com.", "info.example.com.")
    );
}

// --- EUI48 / EUI64 -----------------------------------------------------------

#[test]
fn eui48_parses() {
    let h = Eui::parse("00-00-5e-00-53-2a", EUI48_LENGTH).expect("parse");
    assert_eq!(h.address, [0x00, 0x00, 0x5e, 0x00, 0x53, 0x2a]);
    assert_eq!(h.byte_len, 6);
}

#[test]
fn eui48_accepts_uppercase_hex() {
    let h = Eui::parse("AA-BB-CC-DD-EE-FF", EUI48_LENGTH).expect("parse");
    assert_eq!((h.address[0], h.address[5]), (0xaa, 0xff));
}

#[test]
fn eui48_rejects_malformed_text() {
    assert_presentation_errors(
        |v| Eui::parse(v, EUI48_LENGTH),
        &[
            "",
            "00-00-5e-00-53",       // too few
            "00-00-5e-00-53-2a-ff", // too many
            "00-00-5e-00-53-zz",    // bad hex
            "00-005e-00-53-2a",     // an octet has 4 hex digits
        ],
    );
}

#[test]
fn eui48_wire_body() {
    let out = handler_body(&Eui::parse("00-00-5e-00-53-2a", EUI48_LENGTH).expect("parse"));
    assert_eq!(out.len(), 2 + 6);
    assert_eq!(u16_at(&out, 0), 6);
    assert_eq!(&out[2..], [0x00, 0x00, 0x5e, 0x00, 0x53, 0x2a]);
}

#[test]
fn eui64_parses() {
    let h = Eui::parse("00-00-5e-ef-10-00-00-2a", EUI64_LENGTH).expect("parse");
    assert_eq!((h.byte_len, h.address.len()), (8, 8));
    assert_eq!(
        (h.address[0], h.address[3], h.address[7]),
        (0x00, 0xef, 0x2a)
    );
}

#[test]
fn eui64_rejects_too_short() {
    assert_presentation_errors(|v| Eui::parse(v, EUI64_LENGTH), &["00-00-5e-ef-10-00-00"]);
}

#[test]
fn eui64_wire_body() {
    let out = handler_body(&Eui::parse("00-00-5e-ef-10-00-00-2a", EUI64_LENGTH).expect("parse"));
    assert_eq!(out.len(), 2 + 8);
    assert_eq!(u16_at(&out, 0), 8);
}

#[test]
fn eui48_in_a_zone_file() {
    let h: Eui = handler_in_zone(
        "
$ORIGIN example.com.
$TTL 86400
host  IN  EUI48  00-00-5e-00-53-2a
",
        "host.example.com.",
        TYPE_EUI48,
    );
    assert_eq!((h.byte_len, h.address.len()), (6, 6));
}

#[test]
fn eui64_in_a_zone_file() {
    let h: Eui = handler_in_zone(
        "
$ORIGIN example.com.
$TTL 86400
host  IN  EUI64  00-00-5e-ef-10-00-00-2a
",
        "host.example.com.",
        TYPE_EUI64,
    );
    assert_eq!((h.byte_len, h.address.len()), (8, 8));
}

// --- CSYNC -------------------------------------------------------------------

fn contains_all(got: &[u16], want: &[u16]) -> bool {
    want.iter().all(|w| got.contains(w))
}

#[test]
fn csync_parses_a_type_list() {
    // serial 66, flags 3 (immediate + soaminimum), types A NS AAAA.
    let h = Csync::parse("66 3 A NS AAAA").expect("parse");
    assert_eq!((h.soa_serial, h.flags), (66, 3));
    assert!(
        contains_all(&h.covered_types, &[TYPE_A, TYPE_NS, TYPE_AAAA]),
        "{:?}",
        h.covered_types
    );
}

#[test]
fn csync_parses_no_types() {
    let h = Csync::parse("100 1").expect("parse");
    assert_eq!((h.soa_serial, h.flags), (100, 1));
    assert!(h.covered_types.is_empty());
    assert!(h.type_bitmap.is_empty());
}

/// A type without a mnemonic is written TYPEnnn (RFC 7477 §2.1.2, RFC 3597
/// §5). Any other name is an error: without it, the record would say
/// something else (UF-076).
#[test]
fn csync_rejects_unknown_types() {
    assert_presentation_errors(
        Csync::parse,
        &[
            "1 0 A FAKETYPE NS",
            "1 0 FAKETYPE",
            "1 0 a ns",
            "1 0 A TYPE65536",
        ],
    );
    let h = Csync::parse("1 0 A TYPE65400 TYPE2").expect("parse");
    assert_eq!(h.covered_types, [TYPE_A, TYPE_NS, 65400]);
}

/// The lenient reader keeps the text of the record, and writing it is an
/// error.
#[test]
fn csync_with_an_unknown_type_in_a_zone_file() {
    let mut z = Zone::new();
    z.read_string("$TTL 60\nx.example. IN CSYNC 1 0 A FAKETYPE\n");
    let r = z.find_rr("x.example.", TYPE_CSYNC).expect("CSYNC record");
    let err = r
        .wire_body(&Registry::with_zone_handlers(), &mut Builder::new())
        .expect_err("want an error");
    assert!(err.is_rdata_format(), "{err}");
}

#[test]
fn csync_rejects_malformed_text() {
    // "1 70000 A" overflows the 16-bit flags.
    assert_presentation_errors(Csync::parse, &["", "66", "abc 1", "1 abc", "1 70000 A"]);
}

#[test]
fn csync_wire_body() {
    let h = Csync::parse("66 3 A NS AAAA").expect("parse");
    let out = handler_body(&h);
    let rdlen = u16_at(&out, 0);
    assert_eq!(usize::from(rdlen), 6 + h.type_bitmap.len());
    assert_eq!(u32_at(&out, 2), 66);
    assert_eq!(u16_at(&out, 6), 3);
    assert_eq!(out.len(), 2 + usize::from(rdlen));
    // Window 0 follows the header.
    assert_eq!(out[8], 0);
}

#[test]
fn csync_wire_body_no_types() {
    let out = handler_body(&Csync::parse("100 1").expect("parse"));
    assert_eq!(out.len(), 2 + 4 + 2);
    assert_eq!(u16_at(&out, 0), 6);
}

#[test]
fn csync_in_a_zone_file() {
    let h: Csync = handler_in_zone(
        "
$ORIGIN example.com.
$TTL 3600
@  IN  CSYNC  66 3 A NS AAAA
",
        "example.com.",
        TYPE_CSYNC,
    );
    assert_eq!((h.soa_serial, h.flags), (66, 3));
}

// --- LOC ---------------------------------------------------------------------

/// 2^31: the equator and the prime meridian.
const LOC_EQUATOR: u32 = 1 << 31;
/// 100,000 m in centimetres: altitude 0.
const LOC_ALT_OFFSET: u32 = 10_000_000;

/// RFC 1876 §3 example.
#[test]
fn loc_parses_full_dms() {
    let h = Loc::parse("42 21 54 N 71 06 18 W -24m 30m").expect("parse");
    assert_eq!(h.version, 0);
    assert_eq!(h.latitude, LOC_EQUATOR + 152_514_000);
    assert_eq!(h.longitude, LOC_EQUATOR - 255_978_000);
    assert_eq!(h.altitude, LOC_ALT_OFFSET - 2400);
}

#[test]
fn loc_parses_degrees_only() {
    let h = Loc::parse("42 N 71 W 0m").expect("parse");
    assert_eq!(h.latitude, LOC_EQUATOR + 151_200_000);
}

#[test]
fn loc_parses_degrees_and_minutes() {
    let h = Loc::parse("42 21 N 71 06 W 100m").expect("parse");
    assert_eq!(h.latitude, LOC_EQUATOR + 152_460_000);
}

/// RFC 1876 §3 defaults: size 1m (0x12), hp 10000m (0x16), vp 10m (0x13).
#[test]
fn loc_defaults() {
    let h = Loc::parse("0 N 0 E 0m").expect("parse");
    assert_eq!((h.size, h.horiz_pre, h.vert_pre), (0x12, 0x16, 0x13));
}

#[test]
fn loc_south_east() {
    let h = Loc::parse("33 51 36 S 151 12 40 E 50m").expect("parse");
    assert_eq!(h.latitude, LOC_EQUATOR - 121_896_000);
    assert_eq!(h.longitude, LOC_EQUATOR + 544_360_000);
}

#[test]
fn loc_rejects_malformed_text() {
    assert_presentation_errors(
        Loc::parse,
        &[
            "",
            "42 N 71 W",    // missing altitude
            "42 X 71 W 0m", // bad direction
        ],
    );
}

#[test]
fn loc_wire_body() {
    let out = handler_body(&Loc::parse("0 N 0 E 0m 1m 10000m 10m").expect("parse"));
    assert_eq!(out.len(), 2 + 16);
    assert_eq!(u16_at(&out, 0), 16);
    assert_eq!(out[2], 0); // version
    assert_eq!((out[3], out[4], out[5]), (0x12, 0x16, 0x13));
    assert_eq!(u32_at(&out, 6), LOC_EQUATOR);
    assert_eq!(u32_at(&out, 10), LOC_EQUATOR);
    assert_eq!(u32_at(&out, 14), LOC_ALT_OFFSET);
}

#[test]
fn loc_in_a_zone_file() {
    let h: Loc = handler_in_zone(
        "
$ORIGIN example.com.
$TTL 3600
@  IN  LOC  42 21 54 N 71 06 18 W -24m 30m
",
        "example.com.",
        TYPE_LOC,
    );
    assert_eq!(h.version, 0);
}

// --- NAPTR -------------------------------------------------------------------

const NAPTR_SIP: &str = r#"10 100 "s" "SIP+D2U" "" _sip._udp.example.com."#;

/// RFC 6116 ENUM example. The value is what the zone reader passes on:
/// a backslash inside quotes takes the next octet literally.
#[test]
fn naptr_enum_example() {
    let h =
        Naptr::parse(r#"100 10 "u" "E2U+sip" "!^\+(.*)$!sip:\1@example.com!" ."#).expect("parse");
    assert_eq!((h.order, h.preference), (100, 10));
    assert_eq!((h.flags.as_str(), h.services.as_str()), ("u", "E2U+sip"));
    assert_eq!(h.regexp, "!^+(.*)$!sip:1@example.com!");
    assert_eq!(h.replacement, ".");
}

#[test]
fn naptr_sip_example() {
    let h = Naptr::parse(NAPTR_SIP).expect("parse");
    assert_eq!(
        (h.order, h.preference, h.flags.as_str(), h.services.as_str()),
        (10, 100, "s", "SIP+D2U")
    );
    assert_eq!(h.regexp, "");
    assert_eq!(h.replacement, "_sip._udp.example.com.");
}

#[test]
fn naptr_empty_flags() {
    let h = Naptr::parse(r#"100 50 "" "http+N2L+N2C+N2R" "" www.example.com."#).expect("parse");
    assert_eq!(h.flags, "");
    assert_eq!(h.services, "http+N2L+N2C+N2R");
    assert_eq!(h.replacement, "www.example.com.");
}

#[test]
fn naptr_rejects_malformed_text() {
    assert_presentation_errors(
        Naptr::parse,
        &[
            "",
            "10",                               // missing every other field
            r#"10 100 s SIP+D2U "" ."#,         // unquoted flags
            r#"10 100 "s" "SIP+D2U" "" "#,      // missing replacement
            r#"10 100 "s" "SIP+D2U" "unterm "#, // unterminated quote
        ],
    );
}

/// In parentheses a line end is white space (RFC 1035 §5.1), also in a file
/// with CR LF (UF-077).
#[test]
fn naptr_in_parentheses() {
    let reg = Registry::with_zone_handlers();
    let encode = |value: &str| wire_body(&rr("x.example.", "NAPTR", value), &reg);
    let want = encode(r#"1 2 "f" "s" "r" x.example."#);
    for value in [
        "1 2 \"f\" (\n \"s\"\n \"r\" x.example. )",
        "( 1\n 2\n \"f\"\n\t\"s\" \"r\"\n x.example.\n )",
        "1 2 (\n\"f\"\n\"s\"\n\"r\"\nx.example.\n)",
    ] {
        for text in [value.to_owned(), value.replace('\n', "\r\n")] {
            let file = format!("$TTL 60\nx.example. IN NAPTR {text}\n");
            let mut lenient = Zone::new();
            lenient.read_string(&file);
            let mut strict = Zone::new();
            strict
                .read_string_strict(&file, &reg)
                .unwrap_or_else(|e| panic!("{text:?}: {e}"));
            for z in [lenient, strict] {
                let r = z.find_rr("x.example.", TYPE_NAPTR).expect("NAPTR record");
                assert_eq!(encode(&r.value), want, "{text:?}");
            }
        }
    }
}

/// Without parentheses a line end ends the record.
#[test]
fn naptr_rejects_a_line_end() {
    assert_presentation_errors(
        Naptr::parse,
        &["1 2 \"f\"\n\"s\" \"r\" .", "1 2 \"f\" \"s\"\r\n\"r\" ."],
    );
}

#[test]
fn naptr_wire_body() {
    let out = handler_body(&Naptr::parse(NAPTR_SIP).expect("parse"));
    assert_eq!(usize::from(u16_at(&out, 0)) + 2, out.len());
    assert_eq!(u16_at(&out, 2), 10);
    assert_eq!(u16_at(&out, 4), 100);
    assert_eq!((out[6], out[7]), (1, b's')); // flags
    assert_eq!((out[8], &out[9..16]), (7, &b"SIP+D2U"[..])); // services
    assert_eq!(out[16], 0); // empty regexp
}

#[test]
fn naptr_rdlength() {
    let out = handler_body(&Naptr::parse(NAPTR_SIP).expect("parse"));
    // _sip(4+1) _udp(4+1) example(7+1) com(3+1) root(1) = 23
    let replacement_len = 1 + 4 + 1 + 4 + 1 + 7 + 1 + 3 + 1;
    let expected = 2 + 2 + (1 + 1) + (1 + 7) + 1 + replacement_len;
    assert_eq!(usize::from(u16_at(&out, 0)), expected);
    assert_eq!(out.len(), 2 + expected);
}

#[test]
fn naptr_in_a_zone_file() {
    let h: Naptr = handler_in_zone(
        r#"
$ORIGIN example.com.
$TTL 3600
@  IN  NAPTR  10 100 "s" "SIP+D2U" "" _sip._udp.example.com.
"#,
        "example.com.",
        TYPE_NAPTR,
    );
    assert_eq!(
        (h.order, h.preference, h.flags.as_str(), h.services.as_str()),
        (10, 100, "s", "SIP+D2U")
    );
}

// --- Dispatch through a registry ---------------------------------------------

/// A type far outside the assigned range.
const FAKE_RR_TYPE: u16 = 65530;

/// A handler that writes its value.
#[derive(Debug, Clone)]
struct Fake(String);

impl RecordHandler for Fake {
    fn wire_body(&self, b: &mut Builder) -> Result<(), Error> {
        b.append_u16(u16::try_from(self.0.len()).expect("short"));
        b.append_bytes(self.0.as_bytes());
        Ok(())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Go also checks that the handler is cached on the record; the Rust
/// record builds it on each call, so only the dispatch is checked here.
#[test]
fn a_registered_factory_dispatches() {
    let mut reg = Registry::new();
    reg.register(FAKE_RR_TYPE, |_: &ResourceRecord, value: &str| {
        Some(Box::new(Fake(value.to_owned())) as Box<dyn RecordHandler>)
    });
    let r = ResourceRecord::new("example.com.", 60, CLASS_IN, FAKE_RR_TYPE, "hello");
    let h: Fake = handler(&r, &reg);
    assert_eq!(h.0, "hello");
    let out = wire_body(&r, &reg);
    assert_eq!(usize::from(out[1]), "hello".len());
}

#[test]
fn unknown_class_is_a_presentation_error() {
    let err = ResourceRecord::from_mnemonics("example.com.", 60, "XX", "A", "1.2.3.4").unwrap_err();
    assert!(err.is_presentation_format(), "{err}");
}

#[test]
fn unknown_type_is_a_presentation_error() {
    let err = ResourceRecord::from_mnemonics("example.com.", 60, "IN", "BOGUS", "x").unwrap_err();
    assert!(err.is_presentation_format(), "{err}");
}

#[test]
fn malformed_a_and_mx_are_rdata_errors() {
    let reg = Registry::with_zone_handlers();
    for (rr_type, value) in [("A", "not-an-ip"), ("MX", "no-pref-or-exchange")] {
        let mut b = Builder::new();
        let err = rr("example.com.", rr_type, value)
            .wire_body(&reg, &mut b)
            .unwrap_err();
        assert!(err.is_rdata_format(), "{rr_type} {value:?}: {err}");
    }
}

/// A type with neither a built-in encoder nor a handler writes nothing,
/// with the zone handlers registered as well.
#[test]
fn unsupported_type_writes_nothing() {
    let reg = Registry::with_zone_handlers();
    for rr_type in [65531, 65400] {
        let r = ResourceRecord::new("x.test.", 60, CLASS_IN, rr_type, "opaque payload");
        assert!(wire_body(&r, &reg).is_empty(), "TYPE{rr_type}");
    }
}

#[test]
fn display_falls_back_to_generic_mnemonics() {
    let s = ResourceRecord::new("example.com.", 60, 999, 999, "x").to_string();
    assert!(s.contains("CLASS999") && s.contains("TYPE999"), "got {s:?}");
}
