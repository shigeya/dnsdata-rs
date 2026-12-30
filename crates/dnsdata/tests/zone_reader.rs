//! `zone::Zone`: RRsets, the lenient master-file reader and canonical
//! order (ported from dnsdata-go `zone/zone_test.go` and
//! `canonical_test.go`).

mod common;

use std::cmp::Ordering;

use common::read_testdata;
use dnsdata::types::{CLASS_IN, TYPE_A, TYPE_CNAME, TYPE_NS, TYPE_SOA, TYPE_TXT};
use dnsdata::zone::{Registry, Zone, compare_canonical_names};

fn read(text: &str) -> Zone {
    let mut z = Zone::new();
    z.read_string(text);
    z
}

fn value_of(z: &Zone, name: &str, rr_type: u16) -> Option<String> {
    z.find_rr(name, rr_type).map(|rr| rr.value.clone())
}

/// The records `text` has, sorted by their text.
fn records_of(text: &str) -> Vec<String> {
    let mut out: Vec<String> = read(text).all_records().map(|r| r.to_string()).collect();
    out.sort();
    out
}

/// UF-047: a text with CR LF line ends has the same records, and no CR in
/// them.
#[test]
fn cr_lf_line_ends() {
    let text = "$ORIGIN example.com.
$TTL 3600 ; an hour
@ IN SOA ns1.example.com. admin.example.com. ( 1 3600
  900 604800 86400 )
@ 60 IN A 192.0.2.1 ; a comment

  MX 10 mail.example.com.
www TXT \"a b\" c
";
    let want = records_of(text);
    assert_eq!(want.len(), 4);
    assert_eq!(records_of(&text.replace('\n', "\r\n")), want);
}

/// UF-048 and UF-049: a line that is no record is skipped.
#[test]
fn a_line_that_is_no_record_is_skipped() {
    const OK: &str = "ok.example. 60 IN A 192.0.2.1";
    for line in [
        "bad.example. 60 IN NOPE x",
        "bad.example. 60 CH A 192.0.2.9",
        "bad.example. 60 IN a 192.0.2.9",
        "bad.example. 4294967296 IN A 192.0.2.9",
        "bad.example. 4294967296 A 192.0.2.9",
        "bad.example. 60 IN A",
        "$TTL 60\n$TTL 4294967296\nbad.example. A 192.0.2.9",
    ] {
        assert_eq!(records_of(&format!("{line}\n{OK}\n")), [OK], "{line}");
    }
}

/// UF-053: under `$ORIGIN .` a relative name gets the final dot, and no
/// empty label.
#[test]
fn relative_names_under_the_root_origin() {
    assert_eq!(
        records_of("$ORIGIN .\nwww 60 A 192.0.2.1\n@ 60 NS a.\n"),
        [". 60 IN NS a.", "www. 60 IN A 192.0.2.1"]
    );
}

#[test]
fn add_and_find() {
    // Arrange
    let mut z = Zone::new();

    // Act
    for (t, v) in [
        ("A", "1.2.3.4"),
        ("A", "5.6.7.8"),
        ("NS", "ns1.example.com."),
    ] {
        z.add_rr_from_mnemonics("example.com.", 3600, "IN", t, v)
            .expect("add");
    }

    // Assert
    assert_eq!(
        value_of(&z, "example.com.", TYPE_A).as_deref(),
        Some("1.2.3.4")
    );
    assert_eq!(z.find_rr_set("example.com.", TYPE_A).len(), 2);
    assert_eq!(z.find_rr_set("example.com.", TYPE_NS).len(), 1);
    assert!(z.find_rr("notexist.com.", TYPE_A).is_none());
    assert!(z.find_rr_set("notexist.com.", TYPE_A).is_empty());
    assert_eq!((z.len(), z.all_records().count()), (3, 3));
}

#[test]
fn basic_master_file() {
    let z = read(
        "
example.com. 3600 IN SOA ns1.example.com. admin.example.com. 2021010101 3600 900 604800 86400
example.com. 3600 IN NS ns1.example.com.
example.com. 3600 IN NS ns2.example.com.
example.com. 3600 IN A 93.184.216.34
example.com. 3600 IN AAAA 2606:2800:220:1:248:1893:25c8:1946
www.example.com. 300 IN CNAME example.com.
",
    );
    assert!(z.find_rr("example.com.", TYPE_SOA).is_some());
    assert_eq!(z.find_rr_set("example.com.", TYPE_NS).len(), 2);
    assert_eq!(
        value_of(&z, "example.com.", TYPE_A).as_deref(),
        Some("93.184.216.34")
    );
    assert_eq!(
        value_of(&z, "www.example.com.", TYPE_CNAME).as_deref(),
        Some("example.com.")
    );
}

#[test]
fn comments() {
    let z = read(
        "
example.com. 3600 IN A 1.2.3.4 ; trailing comment
; whole-line comment
example.com. 3600 IN NS ns1.example.com.
",
    );
    assert_eq!(
        value_of(&z, "example.com.", TYPE_A).as_deref(),
        Some("1.2.3.4")
    );
    assert!(z.find_rr("example.com.", TYPE_NS).is_some());
}

#[test]
fn parenthesised_continuation() {
    let z = read(
        "example.com. 3600 IN SOA ns1.example.com. admin.example.com. (
    2021010101
    3600
    900
    604800
    86400
)
example.com. 3600 IN A 1.2.3.4
",
    );
    // The closing line adds " " and its (empty) text, as in dnsdata-go,
    // so the joined value ends in a space.
    assert_eq!(
        value_of(&z, "example.com.", TYPE_SOA).as_deref(),
        Some("ns1.example.com. admin.example.com. 2021010101 3600 900 604800 86400 ")
    );
    assert!(z.find_rr("example.com.", TYPE_A).is_some());
}

#[test]
fn leading_whitespace_inherits_the_owner() {
    let z = read(
        "example.com. 3600 IN A 1.2.3.4
                 3600 IN A 5.6.7.8
",
    );
    assert_eq!(z.find_rr_set("example.com.", TYPE_A).len(), 2);
}

#[test]
fn implicit_class() {
    let z = read("example.com. 3600 A 1.2.3.4\n");
    let rr = z.find_rr("example.com.", TYPE_A).expect("A");
    assert_eq!((rr.value.as_str(), rr.class), ("1.2.3.4", CLASS_IN));
}

#[test]
fn origin_directive() {
    let z = read(
        "$ORIGIN example.com.
@ 3600 IN SOA ns1.example.com. admin.example.com. 2021010101 3600 900 604800 86400
@ 3600 IN A 1.2.3.4
www 3600 IN A 5.6.7.8
ns1 3600 IN A 10.0.0.1
other.net. 3600 IN A 1.2.3.4
",
    );
    let a = |name| value_of(&z, name, TYPE_A);
    assert!(z.find_rr("example.com.", TYPE_SOA).is_some());
    assert_eq!(a("example.com.").as_deref(), Some("1.2.3.4"));
    assert_eq!(a("www.example.com.").as_deref(), Some("5.6.7.8"));
    assert_eq!(a("ns1.example.com.").as_deref(), Some("10.0.0.1"));
    assert_eq!(a("other.net.").as_deref(), Some("1.2.3.4"));
}

#[test]
fn ttl_directive() {
    let z = read(
        "$TTL 86400
example.com. IN SOA ns1.example.com. admin.example.com. 2021010101 3600 900 604800 86400
example.com. IN A 1.2.3.4
example.com. 300 IN A 5.6.7.8
",
    );
    assert_eq!(
        z.find_rr("example.com.", TYPE_SOA).map(|r| r.ttl),
        Some(86400)
    );
    let ttls: Vec<u32> = z
        .find_rr_set("example.com.", TYPE_A)
        .iter()
        .map(|r| r.ttl)
        .collect();
    assert_eq!(ttls, [86400, 300]);
}

#[test]
fn directives_ignore_case_and_relative_names_take_the_origin() {
    let z = read(
        "$origin example.com.
$ttl 3600
@ IN SOA ns1 admin 2021010101 3600 900 604800 86400
@ IN NS ns1
@ IN A 93.184.216.34
www IN A 93.184.216.35
",
    );
    assert!(z.find_rr("example.com.", TYPE_SOA).is_some());
    assert_eq!(z.find_rr("example.com.", TYPE_A).map(|r| r.ttl), Some(3600));
    assert_eq!(
        value_of(&z, "www.example.com.", TYPE_A).as_deref(),
        Some("93.184.216.35")
    );
}

#[test]
fn lines_that_do_not_parse_are_skipped() {
    // No owner to inherit; no TTL and no $TTL; an unknown mnemonic; the
    // OPKEY mnemonic, which is not an RR type. Only the fourth line is a
    // record.
    let z = read(
        "  3600 IN A 1.2.3.4
x.example. IN A 1.2.3.4
x.example. 60 IN NOPE 1
x.example. 60 IN A 1.2.3.4
x.example. 60 IN OPKEY 3 1 1 aa
",
    );
    assert_eq!(z.len(), 1);
}

#[test]
fn print_filters_by_type() {
    let mut z = Zone::new();
    z.add_rr_from_mnemonics("example.com.", 3600, "IN", "A", "1.2.3.4")
        .expect("A");
    z.add_rr_from_mnemonics("example.com.", 3600, "IN", "NS", "ns1.example.com.")
        .expect("NS");
    assert_eq!(z.print(TYPE_A), "example.com. 3600 IN A 1.2.3.4");
    assert_eq!(z.print(0).lines().count(), 2);
}

#[test]
fn compare_canonical_names_follows_rfc4034() {
    // RFC 4034 §6.1 example, in order (escapes omitted).
    let ordered = [
        "example.",
        "a.example.",
        "yljkjljk.a.example.",
        "Z.a.example.",
        "zABC.a.EXAMPLE.",
        "z.example.",
        "*.z.example.",
    ];
    for pair in ordered.windows(2) {
        assert_eq!(
            compare_canonical_names(pair[0], pair[1]),
            Ordering::Less,
            "{pair:?}"
        );
    }
    assert_eq!(
        compare_canonical_names("Example.", "example"),
        Ordering::Equal
    );
    assert_eq!(compare_canonical_names(".", "com."), Ordering::Less);
    assert_eq!(compare_canonical_names("", "."), Ordering::Equal);
    // The labels are compared as octets with only the ASCII letters
    // lower-cased (RFC 4034 §6.2; dnsdata-go since UF-014), so Greek
    // capitals do not fold.
    assert_ne!(
        compare_canonical_names("ΑΣ.example.", "ασ.example."),
        Ordering::Equal
    );
}

#[test]
fn records_canonical_order() {
    let z = read(
        "$TTL 60
b.example. A 192.0.2.2
example. NS ns2.example.
a.example. TXT \"x\"
example. SOA ns1.example. h.example. 1 2 3 4 5
b.example. A 192.0.2.1
example. NS NS1.example.
a.example. A 192.0.2.3
a.example. TYPE65400 \\# 1 00
b.example. A 192.0.2.1
",
    );
    let reg = Registry::new();
    let want = [
        "example. 60 IN NS NS1.example.",
        "example. 60 IN NS ns2.example.",
        "example. 60 IN SOA ns1.example. h.example. 1 2 3 4 5",
        "a.example. 60 IN A 192.0.2.3",
        "a.example. 60 IN TXT \"x\"",
        "a.example. 60 IN TYPE65400 \\# 1 00",
        "b.example. 60 IN A 192.0.2.1",
        "b.example. 60 IN A 192.0.2.2",
    ]
    .join("\n");
    assert_eq!(z.print_canonical(0, &reg).expect("canonical"), want);

    let only_a = z.print_canonical(TYPE_A, &reg).expect("canonical A");
    assert_eq!(only_a.lines().count(), 3);
    assert!(!only_a.contains("NS"));
    let only_txt = z.print_canonical(TYPE_TXT, &reg).expect("canonical TXT");
    assert_eq!(only_txt, "a.example. 60 IN TXT \"x\"");
}

#[test]
fn records_canonical_does_not_depend_on_insertion_order() {
    let build = |values: &[&str]| {
        let mut z = Zone::new();
        for v in values {
            z.add_rr_from_mnemonics("x.example.", 60, "IN", "A", v)
                .expect("A");
        }
        z.add_rr_from_mnemonics("y.example.", 60, "IN", "A", "192.0.2.1")
            .expect("A");
        z.print_canonical(0, &Registry::new()).expect("canonical")
    };
    assert_eq!(
        build(&["192.0.2.9", "192.0.2.1", "192.0.2.5"]),
        build(&["192.0.2.5", "192.0.2.9", "192.0.2.1"])
    );
}

#[test]
fn records_canonical_reports_an_encode_error() {
    let mut z = Zone::new();
    z.add_rr_from_mnemonics("x.example.", 60, "IN", "A", "not-an-address")
        .expect("A");
    assert!(z.records_canonical(&Registry::new()).is_err());
    let empty = Zone::new();
    assert!(
        empty
            .records_canonical(&Registry::new())
            .unwrap()
            .is_empty()
    );
}

/// UF-059: RDATA known only as text, of a type without an encoder, encodes
/// to nothing. Two such records were taken for one.
#[test]
fn records_canonical_reports_a_type_without_an_encoder() {
    let reg = Registry::with_zone_handlers();
    let mut z = Zone::new();
    z.read_string("x.example. 60 IN OPT one\nx.example. 60 IN OPT two\n");
    assert_eq!(z.all_records().count(), 2);
    assert!(z.records_canonical(&reg).unwrap_err().is_rdata_format());
    assert!(z.print_canonical(0, &reg).is_err());

    let mut octets = Zone::new();
    for value in ["\\# 1 01", "\\# 0"] {
        octets
            .add_rr_from_mnemonics("x.example.", 60, "IN", "TYPE65400", value)
            .expect("TYPE65400");
    }
    assert_eq!(octets.records_canonical(&reg).unwrap().len(), 2);
}

/// The signed zones of the shared vectors (one record per line, no
/// comments) read in full, and their records encode.
#[test]
fn shared_signed_zones_read_and_encode() {
    let mut reg = Registry::with_zone_handlers();
    reg.register_dnssec_handlers();
    for file in [
        "signed/root.zone",
        "signed/test.zone",
        "signed/example.test.zone",
    ] {
        let text = read_testdata(file);
        let lines = text.lines().filter(|l| !l.trim().is_empty()).count();
        let z = read(&text);
        assert_eq!(z.len(), lines, "{file}");
        // No two records encode alike, so canonical order keeps them all.
        let canonical = z.records_canonical(&reg).expect(file);
        assert_eq!(canonical.len(), lines, "{file}");
    }
}
