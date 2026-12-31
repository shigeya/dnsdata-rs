//! The strict master-file reader, and the lenient reader beside it
//! (ported from dnsdata-go `zone/strict_test.go`).

mod common;

use common::wire_body;
use dnsdata::types::{TYPE_A, TYPE_AAAA, TYPE_NS, TYPE_SOA, TYPE_TLSA, TYPE_TXT, rr_type_name};
use dnsdata::zone::{Registry, Zone};

/// The zone and the DNSSEC handlers (dnsdata-go `registerAllHandlers`).
fn all_handlers() -> Registry {
    let mut reg = Registry::with_zone_handlers();
    reg.register_dnssec_handlers();
    reg
}

#[test]
fn strict_accepts() {
    let text = r#"$ORIGIN example.test.
$TTL 3600
@        IN  SOA ns1.example.test. hostmaster.example.test. 1 7200 3600 1209600 300
@           NS  ns1.example.test.
ns1      60 IN A 192.0.2.1
         IN 60 AAAA 2001:db8::1   ; class before TTL, inherited owner
key      TYPE65400 \# 4 ( 0102
                         0304 )
txt      CLASS1 TXT "a;b" "c"      ; semicolon inside quotes is data
_443._tcp TLSA 3 1 1 00112233
"#;
    let mut z = Zone::new();
    z.read_string_strict(text, &all_handlers())
        .unwrap_or_else(|e| panic!("read_string_strict: {e}"));
    let checks = [
        (
            "example.test.",
            TYPE_SOA,
            3600,
            "ns1.example.test. hostmaster.example.test. 1 7200 3600 1209600 300",
        ),
        ("example.test.", TYPE_NS, 3600, "ns1.example.test."),
        ("ns1.example.test.", TYPE_A, 60, "192.0.2.1"),
        ("ns1.example.test.", TYPE_AAAA, 60, "2001:db8::1"),
        ("key.example.test.", 65400, 3600, r"\# 4 0102 0304"),
        ("txt.example.test.", TYPE_TXT, 3600, r#""a;b" "c""#),
        ("_443._tcp.example.test.", TYPE_TLSA, 3600, "3 1 1 00112233"),
    ];
    for (name, rr_type, ttl, value) in checks {
        let what = format!("{name}/{}", rr_type_name(rr_type));
        let r = z
            .find_rr(name, rr_type)
            .unwrap_or_else(|| panic!("missing {what}"));
        assert_eq!((r.ttl, r.value.as_str()), (ttl, value), "{what}");
    }
    let strs = z
        .find_rr("txt.example.test.", TYPE_TXT)
        .expect("TXT")
        .txt_strings()
        .expect("txt_strings");
    assert_eq!(strs.len(), 2, "{strs:?}");
    assert_eq!(strs[0], b"a;b");
}

#[test]
fn strict_errors() {
    let cases = [
        (
            "unknown type",
            "$ORIGIN example.test.\n$TTL 60\nok A 192.0.2.1\nbad NOSUCHTYPE 1 2 3\n",
            4,
        ),
        (
            "generic length mismatch",
            "$TTL 60\nx.example. TYPE65400 \\# 3 0102\n",
            2,
        ),
        (
            "relative owner without origin",
            "$TTL 60\nx A 192.0.2.1\n",
            2,
        ),
        ("missing TTL", "x.example. A 192.0.2.1\n", 1),
        (
            "malformed rdata",
            "$TTL 60\nx.example. A not-an-address\n",
            2,
        ),
        ("missing rdata", "$TTL 60\nx.example. A\n", 2),
        ("type without encoder", "$TTL 60\nx.example. OPT 00\n", 2),
        ("unsupported directive", "$INCLUDE other.zone\n", 1),
        (
            "inherited owner with none before",
            "$TTL 60\n  A 192.0.2.1\n",
            2,
        ),
        (
            "unclosed parenthesis",
            "$TTL 60\nx.example. TXT ( \"a\"\n\"b\"\n",
            2,
        ),
        ("bad TTL directive", "$TTL forever\n", 1),
        ("bad owner", "$TTL 60\nx..example. A 192.0.2.1\n", 2),
        (
            "unknown type in an NSEC",
            "$TTL 60\nx.example. NSEC y.example. A NOSUCHTYPE\n",
            2,
        ),
        (
            "unknown type in an NSEC3",
            "$TTL 60\nx.example. NSEC3 1 0 0 - 2t7b4g4vsa5smi47k61mv5bv1a22bojr A NOSUCHTYPE\n",
            2,
        ),
        (
            "unknown type in a CSYNC",
            "$TTL 60\nx.example. CSYNC 1 3 A NOSUCHTYPE\n",
            2,
        ),
        (
            "directive in other letters",
            "$OR\u{131}G\u{131}N example.\n",
            1,
        ),
    ];
    let reg = all_handlers();
    for (name, text, want_line) in cases {
        let mut z = Zone::new();
        let err = z
            .read_string_strict(text, &reg)
            .expect_err(&format!("{name}: want an error"));
        assert_eq!(err.line, want_line, "{name}: {err}");
        assert!(
            err.is_presentation_format() || err.is_rdata_format(),
            "{name}: {err}"
        );
    }
}

/// The error names the type that is not known: the list can be long.
#[test]
fn strict_names_the_unknown_type() {
    for record in [
        "NSEC y.example. A NOSUCHTYPE",
        "NSEC3 1 0 0 - 2t7b4g4vsa5smi47k61mv5bv1a22bojr A NOSUCHTYPE",
        "CSYNC 1 3 A NOSUCHTYPE",
    ] {
        let err = Zone::new()
            .read_string_strict(&format!("$TTL 60\nx.example. {record}\n"), &all_handlers())
            .expect_err(record);
        assert!(err.is_rdata_format(), "{record}: {err}");
        assert!(err.to_string().contains("type list: "), "{record}: {err}");
    }
}

/// Go runs this with its default registry, which holds the zone handlers.
#[test]
fn strict_leaves_the_zone_untouched_on_error() {
    let mut z = Zone::new();
    z.add_rr_from_mnemonics("keep.example.", 60, "IN", "A", "192.0.2.9")
        .expect("add");
    let res = z.read_string_strict(
        "$TTL 60\nnew.example. A 192.0.2.1\nbad.example. NOPE x\n",
        &Registry::with_zone_handlers(),
    );
    assert!(res.is_err(), "want an error");
    assert_eq!(z.all_records().count(), 1);
}

/// The lenient reader still drops the same line silently; the strict
/// reader is the one that reports it.
#[test]
fn lenient_reader_still_skips_bad_lines() {
    let mut z = Zone::new();
    z.read_string("$TTL 60\nbad.example. NOPE x\nok.example. A 192.0.2.1\n");
    assert_eq!(z.all_records().count(), 1);
}

#[test]
fn lenient_reader_accepts_a_generic_type() {
    let mut z = Zone::new();
    z.read_string("$TTL 60\nkey.example. TYPE65400 \\# 2 abcd\n");
    let r = z
        .find_rr("key.example.", 65400)
        .expect("TYPE65400 line dropped");
    assert_eq!(wire_body(r, &Registry::with_zone_handlers()).len(), 4);
}
