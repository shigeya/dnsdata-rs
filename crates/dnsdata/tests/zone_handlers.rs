//! The zone RR handlers and their registry: TLSA / SMIMEA, SVCB / HTTPS
//! (ported from dnsdata-go `zone/tlsa_test.go`, `svcb_test.go`,
//! `registry_test.go` and the generic-form cases of `roundtrip_test.go`).

mod common;

use std::any::Any;

use common::{hex, rdata_of, to_hex, wire_body};
use dnsdata::types::{CLASS_IN, TYPE_A, TYPE_DNSKEY, TYPE_HTTPS, TYPE_SVCB, TYPE_TLSA};
use dnsdata::wire::{Builder, rdata_to_string};
use dnsdata::zone::{
    RecordHandler, Registry, ResourceRecord, SVC_KEY_ALPN, SVC_KEY_IPV4HINT, SVC_KEY_IPV6HINT,
    SVC_KEY_PORT, Svcb, Tlsa, Zone,
};

const TLSA_SHA256_HEX: &str =
    "aabbccdd00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00112233445566";
/// A type far outside the assigned range.
const TEST_TYPE: u16 = 65520;

type Factory = dyn Fn(&ResourceRecord, &str) -> Option<Box<dyn RecordHandler>> + Send + Sync;

fn rr(rr_type: &str, value: &str) -> ResourceRecord {
    ResourceRecord::from_mnemonics("example.com.", 3600, "IN", rr_type, value)
        .unwrap_or_else(|e| panic!("from_mnemonics({rr_type} {value:?}): {e}"))
}

/// The handler `reg` builds for `r`, downcast to `T`.
fn handler<T: Any + Clone>(r: &ResourceRecord, reg: &Registry) -> T {
    let h = r
        .handler(reg)
        .unwrap_or_else(|| panic!("no handler for {:?}", r.value));
    h.as_any()
        .downcast_ref::<T>()
        .unwrap_or_else(|| panic!("handler of {:?} has another type: {h:?}", r.value))
        .clone()
}

fn handler_body(h: &dyn RecordHandler) -> Vec<u8> {
    let mut b = Builder::new();
    h.wire_body(&mut b).expect("wire_body");
    b.into_bytes()
}

// --- TLSA / SMIMEA ---------------------------------------------------------

#[test]
fn tlsa_parses_presentation_form() {
    let t = Tlsa::parse(&format!("3 1 1 {TLSA_SHA256_HEX}")).expect("parse");
    assert_eq!((t.usage, t.selector, t.matching_type), (3, 1, 1));
    assert_eq!(to_hex(&t.certificate_association_data), TLSA_SHA256_HEX);
}

#[test]
fn tlsa_accepts_split_hex_and_any_usage() {
    let t = Tlsa::parse("3 0 1 aabb ccdd eeff 0011").expect("parse");
    assert_eq!(to_hex(&t.certificate_association_data), "aabbccddeeff0011");
    for usage in 0..=3u8 {
        let t = Tlsa::parse(&format!("{usage} 0 1 aabbccdd")).expect("usage");
        assert_eq!(t.usage, usage);
    }
    let full = Tlsa::parse(&format!("3 0 0 {}", "aa".repeat(128))).expect("full certificate");
    assert_eq!(full.certificate_association_data.len(), 128);
}

#[test]
fn tlsa_rejects_malformed_text() {
    for v in [
        "invalid",
        "3 1 1",
        "3 1 256 aa",
        "3 1 x aa",
        "3 1 1 zz",
        "3 1 1 abc",
    ] {
        assert!(
            Tlsa::parse(v).unwrap_err().is_presentation_format(),
            "{v:?}"
        );
    }
}

#[test]
fn tlsa_wire_body() {
    let t = Tlsa::parse(&format!("3 1 1 {TLSA_SHA256_HEX}")).expect("parse");
    let out = handler_body(&t);
    let data_len = TLSA_SHA256_HEX.len() / 2;
    assert_eq!(out.len(), 2 + 3 + data_len);
    assert_eq!(
        usize::from(u16::from_be_bytes([out[0], out[1]])),
        3 + data_len
    );
    assert_eq!(&out[2..5], &[3, 1, 1]);
}

#[test]
fn smimea_uses_the_tlsa_handler_and_wire_form() {
    let reg = Registry::with_zone_handlers();
    let smimea = rr("SMIMEA", "3 1 1 aabbccdd");
    assert_eq!(handler::<Tlsa>(&smimea, &reg).matching_type, 1);
    assert_eq!(
        wire_body(&smimea, &reg),
        wire_body(&rr("TLSA", "3 1 1 aabbccdd"), &reg)
    );
}

#[test]
fn tlsa_outside_opkey_restrictions_still_round_trips() {
    let reg = Registry::with_zone_handlers();
    let out = wire_body(&rr("TLSA", "0 0 0 aabbcc"), &reg);
    assert_eq!(to_hex(&out), "0006000000aabbcc");
    let pres = rdata_to_string(&out[2..], TYPE_TLSA, &out[2..], 0).expect("presentation");
    assert_eq!(pres, "0 0 0 aabbcc");
}

#[test]
fn tlsa_in_a_zone_file() {
    let mut z = Zone::new();
    z.read_string(
        "
$ORIGIN example.com.
$TTL 3600
_443._tcp  IN  TLSA  3 1 1 aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899
",
    );
    let r = z
        .find_rr("_443._tcp.example.com.", TYPE_TLSA)
        .expect("TLSA");
    let t: Tlsa = handler(r, &Registry::with_zone_handlers());
    assert_eq!((t.usage, t.selector, t.matching_type), (3, 1, 1));
}

#[test]
fn tlsa_handler_from_generic_form() {
    let r = rr("TLSA", "\\# 5 030101abcd");
    let t: Tlsa = handler(&r, &Registry::with_zone_handlers());
    assert_eq!((t.usage, t.selector, t.matching_type), (3, 1, 1));
    assert_eq!(to_hex(&t.certificate_association_data), "abcd");
}

// --- SVCB / HTTPS -----------------------------------------------------------

#[test]
fn svcb_alias_mode() {
    let s = Svcb::parse("0 svc.example.com.").expect("parse");
    assert_eq!((s.priority, s.target.as_str()), (0, "svc.example.com."));
    assert!(s.params.is_empty());
    let out = handler_body(&s);
    assert_eq!(u16::from_be_bytes([out[0], out[1]]), 2 + 17);
    assert_eq!((out[4], &out[5..8]), (3, &b"svc"[..]));
}

#[test]
fn svcb_params_are_encoded_and_sorted() {
    let s = Svcb::parse("1 svc.example.com. port=443 alpn=h2,h3").expect("parse");
    let keys: Vec<u16> = s.params.iter().map(|p| p.key).collect();
    assert_eq!(keys, [SVC_KEY_ALPN, SVC_KEY_PORT]);
    assert_eq!(to_hex(&s.params[0].value), "026832026833");
    assert_eq!(to_hex(&s.params[1].value), "01bb");

    let port = Svcb::parse("1 svc.example.com. port=8443").expect("port");
    assert_eq!(to_hex(&port.params[0].value), "20fb");
}

#[test]
fn svcb_root_target() {
    let out = handler_body(&Svcb::parse("1 . alpn=h2").expect("parse"));
    assert_eq!(u16::from_be_bytes([out[2], out[3]]), 1);
    assert_eq!(out[4], 0);
    assert_eq!(u16::from_be_bytes([out[5], out[6]]), SVC_KEY_ALPN);
}

#[test]
fn svcb_address_hints() {
    let v4 = Svcb::parse("1 . ipv4hint=192.0.2.1,192.0.2.2").expect("ipv4hint");
    assert_eq!(v4.params[0].key, SVC_KEY_IPV4HINT);
    assert_eq!(to_hex(&v4.params[0].value), "c0000201c0000202");

    let v6 = Svcb::parse("1 . ipv6hint=2001:db8::1").expect("ipv6hint");
    assert_eq!(v6.params[0].key, SVC_KEY_IPV6HINT);
    assert_eq!(
        to_hex(&v6.params[0].value),
        "20010db8000000000000000000000001"
    );

    // Keys fold case as Go's strings.ToLower does (U+0130 to "i").
    let dotted = Svcb::parse("1 . \u{130}pv4hint=192.0.2.1").expect("İpv4hint");
    assert_eq!(dotted.params[0].key, SVC_KEY_IPV4HINT);

    for bad in [
        "1 . ipv4hint=2001:db8::1",
        "1 . ipv6hint=192.0.2.1",
        "1 . ipv6hint=::ffff:192.0.2.1",
    ] {
        assert!(Svcb::parse(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn svcb_other_keys() {
    let s = Svcb::parse("1 . mandatory=port,alpn no-default-alpn ech=\"AAEC\" key65333=abcd key7")
        .expect("parse");
    let got: Vec<(u16, String)> = s.params.iter().map(|p| (p.key, to_hex(&p.value))).collect();
    // mandatory is sorted, ech is base64, keyNNNNN is hex.
    let want: Vec<(u16, String)> = [
        (0, "00010003"),
        (2, ""),
        (5, "000102"),
        (7, ""),
        (65333, "abcd"),
    ]
    .into_iter()
    .map(|(k, v)| (k, v.to_owned()))
    .collect();
    assert_eq!(got, want);
}

#[test]
fn svcb_rejects_malformed_text() {
    for v in [
        "",
        "invalid",
        "0",
        "abc target.",
        "1 . bogus=1",
        "1 . port=x",
        "1 . key65536=00",
        "1 . ech=***",
        "1 . key9=abc",
        "1 . mandatory=",
    ] {
        assert!(
            Svcb::parse(v).unwrap_err().is_presentation_format(),
            "{v:?}"
        );
    }
}

#[test]
fn https_shares_the_svcb_handler_and_wire_form() {
    let reg = Registry::with_zone_handlers();
    let s: Svcb = handler(&rr("HTTPS", "1 . alpn=h2,h3"), &reg);
    assert_eq!((s.priority, s.target.as_str(), s.params.len()), (1, ".", 1));
    assert_eq!(
        wire_body(&rr("SVCB", "1 . alpn=h2"), &reg),
        wire_body(&rr("HTTPS", "1 . alpn=h2"), &reg)
    );
}

#[test]
fn svcb_in_a_zone_file() {
    let mut z = Zone::new();
    z.read_string(
        "
$ORIGIN example.com.
$TTL 3600
_https._tcp  IN  SVCB  1 svc.example.com. alpn=h2
@  IN  HTTPS  1 . alpn=h2,h3 port=443
",
    );
    let reg = Registry::with_zone_handlers();
    let svcb_rr = z
        .find_rr("_https._tcp.example.com.", TYPE_SVCB)
        .expect("SVCB");
    let svcb: Svcb = handler(svcb_rr, &reg);
    assert_eq!(
        (svcb.priority, svcb.target.as_str()),
        (1, "svc.example.com.")
    );
    let https_rr = z.find_rr("example.com.", TYPE_HTTPS).expect("HTTPS");
    let https: Svcb = handler(https_rr, &reg);
    assert_eq!((https.priority, https.params.len()), (1, 2));
}

#[test]
fn svcb_handler_from_generic_form() {
    let data = hex("00010000010003026832");
    let r =
        ResourceRecord::from_rdata("example.", 60, CLASS_IN, TYPE_HTTPS, &data).expect("record");
    let s: Svcb = handler(&r, &Registry::with_zone_handlers());
    assert_eq!((s.priority, s.target.as_str()), (1, "."));
    assert_eq!(s.params.len(), 1);
    assert_eq!(s.params[0].key, SVC_KEY_ALPN);
    for bad in ["0001", "00010000", "0001000001000302"] {
        assert!(Svcb::from_rdata(&hex(bad)).is_err(), "{bad}");
    }
}

// --- Registry -----------------------------------------------------------------

/// A handler that writes its value.
#[derive(Debug, Clone)]
struct Marked(String);

impl RecordHandler for Marked {
    fn wire_body(&self, b: &mut Builder) -> Result<(), dnsdata::zone::Error> {
        b.append_u16(u16::try_from(self.0.len()).expect("short"));
        b.append_bytes(self.0.as_bytes());
        Ok(())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// A factory whose handler writes the value followed by `suffix`.
fn marked(suffix: &'static str) -> Box<Factory> {
    Box::new(move |_, value| {
        Some(Box::new(Marked(format!("{value}{suffix}"))) as Box<dyn RecordHandler>)
    })
}

#[test]
fn registries_are_independent() {
    let mut a = Registry::new();
    a.register(TEST_TYPE, marked("!"));
    let mut b = Registry::new();
    b.register(TEST_TYPE, marked("?"));
    let r = ResourceRecord::new("example.com.", 60, CLASS_IN, TEST_TYPE, "hi");

    assert_eq!(rdata_of(&r, &a), b"hi!");
    assert_eq!(rdata_of(&r, &b), b"hi?");
    assert!(wire_body(&r, &Registry::new()).is_empty());
    assert!(r.handler(&Registry::new()).is_none());
}

#[test]
fn unregister_removes_the_factory() {
    let mut reg = Registry::new();
    reg.register(TEST_TYPE, marked("!"));
    reg.unregister(TEST_TYPE);
    assert!(reg.lookup(TEST_TYPE).is_none());
}

#[test]
fn zone_handlers_are_not_dnssec_handlers() {
    let reg = Registry::with_zone_handlers();
    assert!(reg.lookup(TYPE_TLSA).is_some());
    assert!(reg.lookup(TYPE_SVCB).is_some());
    assert!(reg.lookup(TYPE_DNSKEY).is_none());
    assert!(format!("{reg:?}").contains("52"));
}

#[test]
fn a_value_that_does_not_parse_has_no_handler() {
    let reg = Registry::with_zone_handlers();
    for value in ["3 1 1 zz", "\\# 2 0301", "\\# 3 03"] {
        assert!(rr("TLSA", value).handler(&reg).is_none(), "{value:?}");
    }
}

#[test]
fn a_generic_value_decodes_through_its_presentation_form() {
    let mut with_a = Registry::new();
    with_a.register(TYPE_A, marked(""));
    let h: Marked = handler(&rr("A", "\\# 4 c0000201"), &with_a);
    assert_eq!(h.0, "192.0.2.1");

    // An unknown type has no presentation form other than the generic one.
    let mut with_test = Registry::new();
    with_test.register(TEST_TYPE, marked(""));
    let unknown = ResourceRecord::new("x.", 60, CLASS_IN, TEST_TYPE, "\\# 1 00");
    assert!(unknown.handler(&with_test).is_none());
}
