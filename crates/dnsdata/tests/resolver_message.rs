//! `resolver::message::to_response` (dnsdata-go
//! `resolver/internal/message`): a DNS response message as a `Response`.

use dnsdata::resolver::message::{Error, is_truncated, to_response};
use dnsdata::types::{CLASS_IN, TYPE_A, TYPE_NS, TYPE_SOA, TYPE_TXT};
use dnsdata::wire::Builder;
use dnsdata::zone::{Registry, ResourceRecord};

const QR: u16 = 0x8000;
const TC: u16 = 0x0200;
const AD: u16 = 0x0020;
const NXDOMAIN: u16 = 3;

fn rr(name: &str, rr_type: u16, value: &str) -> ResourceRecord {
    ResourceRecord::new(name, 300, CLASS_IN, rr_type, value)
}

/// A response to `www.example./A` with the given flags and sections.
fn message(
    flags: u16,
    answer: &[ResourceRecord],
    authority: &[ResourceRecord],
    additional: &[ResourceRecord],
) -> Vec<u8> {
    let count = |s: &[ResourceRecord]| u16::try_from(s.len()).expect("count");
    let reg = Registry::new();
    let mut b = Builder::new();
    for v in [
        0x4242,
        flags,
        1,
        count(answer),
        count(authority),
        count(additional),
    ] {
        b.append_u16(v);
    }
    rr("www.example.", TYPE_A, "")
        .wire_header(&mut b)
        .expect("question");
    for r in answer.iter().chain(authority).chain(additional) {
        r.wire_header(&mut b).expect("header");
        b.append_u32(r.ttl);
        r.wire_body(&reg, &mut b).expect("body");
    }
    b.into_bytes()
}

#[test]
fn answer_and_authority_records_keep_their_octets() {
    let answer = [rr("www.example.", TYPE_A, "192.0.2.1")];
    let authority = [rr("example.", TYPE_NS, "ns.example.")];
    let raw = message(QR, &answer, &authority, &[]);

    let resp = to_response(&raw).expect("response");

    let got: Vec<(&str, u16, &str)> = resp
        .records
        .iter()
        .map(|r| (r.label.as_str(), r.rr_type, r.value.as_str()))
        .collect();
    assert_eq!(
        got,
        [
            ("www.example.", TYPE_A, "192.0.2.1"),
            ("example.", TYPE_NS, "ns.example.")
        ]
    );
    assert_eq!(resp.records[0].ttl, 300);
    assert_eq!(resp.records[0].class, CLASS_IN);
    let mut body = Builder::new();
    resp.records[0]
        .wire_body(&Registry::new(), &mut body)
        .expect("received octets");
    assert_eq!(body.into_bytes(), [0, 4, 192, 0, 2, 1]);
    assert!(!resp.ad);
    assert_eq!(resp.rcode, 0);
}

#[test]
fn additional_section_is_ignored() {
    let glue = [rr("ns.example.", TYPE_A, "192.0.2.53")];
    let raw = message(QR, &[], &[], &glue);
    let resp = to_response(&raw).expect("response");
    assert!(resp.records.is_empty());
}

#[test]
fn rcode_and_ad_come_from_the_header() {
    let soa = [rr(
        "example.",
        TYPE_SOA,
        "ns.example. host.example. 1 7200 3600 1209600 300",
    )];
    let raw = message(QR | AD | NXDOMAIN, &[], &soa, &[]);
    let resp = to_response(&raw).expect("response");
    assert!(resp.ad);
    assert_eq!(resp.rcode, 3);
    assert_eq!(resp.records.len(), 1);
}

/// dnsdata-go `TestToResponse_TruncatedIsAnError`: an error even when
/// every record is there, since the receiver cannot know that none is
/// missing.
#[test]
fn a_response_with_the_tc_flag_is_an_error() {
    let answer = [rr("www.example.", TYPE_A, "192.0.2.1")];
    let complete = to_response(&message(QR, &answer, &[], &[])).expect("response");
    assert_eq!(complete.records.len(), 1);
    let err = to_response(&message(QR | TC, &answer, &[], &[])).expect_err("truncated");
    assert_eq!(err, Error::Truncated);
}

#[test]
fn is_truncated_reads_the_tc_flag() {
    assert!(is_truncated(&[0, 0, 0x02, 0]));
    assert!(!is_truncated(&[0, 0, 0x81, 0x80]));
    assert!(!is_truncated(&[0, 0, 0x02]), "no whole flags field");
    assert!(!is_truncated(&[]));
}

#[test]
fn a_malformed_message_is_a_message_error() {
    let raw = message(QR, &[rr("www.example.", TYPE_TXT, "\"x\"")], &[], &[]);
    let cut = &raw[..raw.len() - 1];
    assert!(matches!(to_response(cut), Err(Error::Message(_))));
    assert!(matches!(to_response(&[0; 5]), Err(Error::Message(_))));
}
