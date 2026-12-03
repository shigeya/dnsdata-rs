//! dnsdata-go `verifier/handlers_test.go`: TLSA, SMIMEA, SVCB and HTTPS
//! answers, whose presentation form only the zone handlers encode.
//!
//! `tests/data/handlers/` is a copy of dnsdata-go
//! `verifier/testdata/handlers/`: a signed root zone whose records of
//! those types are in RFC 3597 generic form, so a server without the zone
//! handlers sends their octets.
//!
//! Go serves the zone over UDP and validates through its auth client.
//! This crate has no sockets, so the wire test here encodes the
//! in-memory authority's answer as a DNS message, decodes it with
//! `wire::parse_message`, and hands the verifier records that keep the
//! octets they were received as, which is what a network client does.
//! The socket path itself is the network resolver's to test (R2).
//! Rust has no global registry, so `TestNewVerifier_LeavesZoneHandlersUnregistered`
//! and the default-registry check at the end of
//! `TestNewVerifier_ValidatesPresentedZoneHandlerTypes` have no
//! counterpart: each verifier owns its registry.

mod common;

use common::signed::block_on;
use dnsdata::dnssec::{RootAnchors, Zone, read_anchors};
use dnsdata::resolver::Response;
use dnsdata::resolver::memory::Authority;
use dnsdata::types::{CLASS_IN, TYPE_HTTPS, TYPE_SMIMEA, TYPE_SVCB, TYPE_TLSA, rr_type_name};
use dnsdata::verifier::{
    QueryFuture, Resolver, ValidationResult, Verdict, Verifier, VerifierBuilder,
};
use dnsdata::wire::{Builder, parse_message, rdata_to_string};
use dnsdata::zone::{Registry, ResourceRecord};

/// 2026-06-01T00:00:00Z, inside the validity window of the zone.
const HANDLERS_CLOCK: i64 = 1_780_272_000;
/// QR and AA.
const HEADER_FLAGS: u16 = 0x8400;

/// The zone-handler-type records of the zone, in presentation form.
const ANSWERS: [(&str, &str, u16); 4] = [
    ("svc.example.test.", "1 target.example.", TYPE_SVCB),
    ("www.example.test.", "1 . alpn=h2", TYPE_HTTPS),
    (
        "_443._tcp.www.example.test.",
        "3 1 1 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
        TYPE_TLSA,
    ),
    (
        "x._smimecert.example.test.",
        "3 0 1 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
        TYPE_SMIMEA,
    ),
];

fn read_data(file: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data/handlers")
        .join(file);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn anchors() -> RootAnchors {
    read_anchors(&read_data("root-anchors.json")).expect("anchors")
}

/// A zone with the DNSSEC handlers only, as the Go test binary reads it.
fn dnssec_zone(text: &str) -> Zone {
    let mut z = Zone::with_registry(Registry::with_dnssec_handlers());
    z.read_string(text);
    z
}

fn authority_of(z: &Zone) -> Authority {
    Authority::builder()
        .zone(".", z)
        .build()
        .expect("authority")
}

/// The zone as the in-memory authority holds it: generic form, as read.
fn generic_authority() -> Authority {
    authority_of(&dnssec_zone(&read_data("root.zone")))
}

/// The zone with its zone-handler-type records in presentation form, as
/// an in-memory authority returns records it holds as text (no RDATA
/// octets): dnsdata-go `presentedAuthority`.
fn presented_authority() -> Authority {
    let text: Vec<String> = read_data("root.zone")
        .lines()
        .map(|line| {
            ANSWERS
                .iter()
                .find_map(|(qname, value, qtype)| {
                    let prefix = format!("{qname} 3600 IN {} ", rr_type_name(*qtype));
                    line.starts_with(&prefix)
                        .then(|| format!("{prefix}{value}"))
                })
                .unwrap_or_else(|| line.to_owned())
        })
        .collect();
    authority_of(&dnssec_zone(&text.join("\n")))
}

/// The memory authority's answer sent through the wire: encoded as a DNS
/// message with the DNSSEC handlers only (generic records go out as their
/// octets), decoded, and returned as records that keep their octets.
struct WireResolver {
    authority: Authority,
    registry: Registry,
}

impl WireResolver {
    fn new() -> Self {
        Self {
            authority: generic_authority(),
            registry: Registry::with_dnssec_handlers(),
        }
    }

    fn encode(&self, resp: &Response, qname: &str, qtype: u16) -> Vec<u8> {
        let count = u16::try_from(resp.records.len()).expect("record count");
        let mut b = Builder::new();
        for v in [0x4242, HEADER_FLAGS | u16::from(resp.rcode), 1, count, 0, 0] {
            b.append_u16(v);
        }
        let question = ResourceRecord::new(qname, 0, CLASS_IN, qtype, "");
        question.wire_header(&mut b).expect("question");
        for rr in &resp.records {
            rr.wire_header(&mut b).expect("header");
            b.append_u32(rr.ttl);
            rr.wire_body(&self.registry, &mut b).expect("body");
        }
        b.into_bytes()
    }

    fn round_trip(&self, qname: &str, qtype: u16) -> Response {
        let sent = self.authority.respond(qname, qtype);
        let msg = self.encode(&sent, qname, qtype);
        let parsed = parse_message(&msg).expect("parse");
        let records = parsed
            .answer
            .iter()
            .map(|rr| {
                let value = rdata_to_string(&msg, rr.rr_type, rr.rdata, rr.rdata_start)
                    .expect("presentation");
                ResourceRecord::with_rdata(&rr.name, rr.ttl, rr.class, rr.rr_type, value, rr.rdata)
                    .expect("with_rdata")
            })
            .collect();
        Response {
            records,
            ad: false,
            rcode: parsed.header.rcode(),
        }
    }
}

impl Resolver for WireResolver {
    fn query<'a>(&'a self, name: &'a str, qtype: u16) -> QueryFuture<'a> {
        let resp = self.round_trip(name, qtype);
        Box::pin(async move { Ok(resp) })
    }
}

fn builder(r: impl Resolver + 'static) -> VerifierBuilder {
    Verifier::builder()
        .resolver(r)
        .trust_anchors(anchors())
        .clock(|| HANDLERS_CLOCK)
}

fn check_secure(res: &ValidationResult, qtype: u16, value: &str) {
    let name = rr_type_name(qtype);
    assert_eq!(res.verdict, Verdict::Secure, "{name}: {}", res.bogus_reason);
    let records = &res.answer.as_ref().expect("answer").records;
    assert_eq!(records.len(), 1, "{name}");
    assert_eq!(records[0].value, value, "{name}");
}

/// `TestNewVerifier_ValidatesZoneHandlerTypesOverTheWire`: with the
/// default registry (DNSSEC handlers only), the received octets are
/// signed as they are.
#[test]
fn validates_zone_handler_types_over_the_wire() {
    for (qname, value, qtype) in ANSWERS {
        let v = builder(WireResolver::new()).build().expect("verifier");
        let res = block_on(v.validate(qname, qtype)).expect("validate");
        check_secure(&res, qtype, value);
    }
}

/// `TestNewVerifier_NoEncoderNamesTheRegistration`: an answer held in
/// presentation form without its octets fails with an error that names
/// the registration it needs.
#[test]
fn no_encoder_names_the_registration() {
    let v = builder(presented_authority()).build().expect("verifier");
    let err = block_on(v.validate("svc.example.test.", TYPE_SVCB)).unwrap_err();
    let text = err.to_string();
    assert!(text.contains("zone handlers"), "{text}");
}

/// A builder option that puts the zone handlers in the verifier's
/// registry (the registry argument holds both handler sets).
type WithHandlers = fn(VerifierBuilder, &Registry) -> VerifierBuilder;

/// `TestNewVerifier_ValidatesPresentedZoneHandlerTypes`: presentation
/// form without octets validates with the zone handlers in the
/// verifier's own registry, through `zone_handlers` and through
/// `registry` with both handler sets.
#[test]
fn validates_presented_zone_handler_types() {
    let mut both = Registry::with_dnssec_handlers();
    both.register_zone_handlers();
    let options: [(&str, WithHandlers); 2] = [
        ("zone_handlers", |b, _| b.zone_handlers()),
        ("registry", |b, reg| b.registry(reg.clone())),
    ];
    for (name, option) in options {
        for (qname, value, qtype) in ANSWERS {
            let v = option(builder(presented_authority()), &both)
                .build()
                .expect("verifier");
            let res = block_on(v.validate(qname, qtype))
                .unwrap_or_else(|e| panic!("{name} {}: {e}", rr_type_name(qtype)));
            check_secure(&res, qtype, value);
        }
    }
}

/// `TestNewVerifier_ZoneHandlersExcludeRegistry`.
#[test]
fn zone_handlers_exclude_registry() {
    let err = builder(generic_authority())
        .zone_handlers()
        .registry(Registry::new())
        .build()
        .unwrap_err();
    assert!(err.is_config(), "{err}");
}
