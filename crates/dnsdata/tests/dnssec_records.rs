//! The DNSSEC record handlers: parsing, wire form, digests and the NSEC /
//! NSEC3 checks (dnsdata-go `dnskey_test.go`, `ds_test.go`,
//! `rrsig_test.go`, `nsec_test.go`, `negative_proof_test.go`,
//! `canon_test.go`).

mod common;

use common::{hex, to_hex};
use dnsdata::dnssec::{
    DIGEST_SHA256, Dnskey, Ds, Nsec, Nsec3, Nsec3Param, Rrsig, compare_canonical_names,
    compute_nsec3_hash, decode_bitmap, label_count, last_n_labels, owner_hash_from_name,
};
use dnsdata::types::{self, ALGO_RSASHA1};
use dnsdata::wire::{Builder, rdata_to_string};
use dnsdata::zone::{RecordHandler, Registry, ResourceRecord};
use sha2::{Digest, Sha256};

/// RSA/SHA-1 KSK from dnsdata-js's `dnssec_rr.spec.ts`.
const SAMPLE_DNSKEY: &str = "257 3 5 AQPSKmynfzW4kyBv015MUG2DeIQ3Cbl+BBZH4b/0PY1kxkmvHjcZc8nokfzj31GajIQKY+5CptLr3buXA10hWqTkF7H6RfoRqXQeogmMHfpftf6zMv1LyBUgia7za6ZEzOJBOztyvhjL742iU/TpPSEDhm2SNKLijfUppn1UaNvv4w==";
const SAMPLE_DS: &str =
    "12345 5 2 abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
const SAMPLE_RRSIG: &str =
    "A 5 3 86400 20121201000000 20121101000000 12345 example.com. dGVzdHNpZ25hdHVyZQ==";
const NEXT_HASH: &str = "2T7B4G4VSA5SMI47K61MV5BV1A22BOJR";
const CLASS_IN: u16 = 1;

fn body(h: &dyn RecordHandler) -> Vec<u8> {
    let mut b = Builder::new();
    h.wire_body(&mut b).expect("wire_body");
    b.into_bytes()
}

fn rdlen(out: &[u8]) -> usize {
    usize::from(u16::from_be_bytes([out[0], out[1]]))
}

#[test]
fn dnskey_parses_and_encodes() {
    let k = Dnskey::parse("example.net.", SAMPLE_DNSKEY).unwrap();
    assert_eq!((k.flags, k.protocol, k.algorithm), (257, 3, ALGO_RSASHA1));
    assert!(!k.key_data.is_empty());
    assert_ne!(k.key_tag, 0);
    let out = body(&k);
    assert_eq!(out.len(), 2 + 4 + k.key_data.len());
    assert_eq!(&out[2..6], &[0x01, 0x01, 3, 5]);
    let ds_input = k.ds_digest_data().unwrap();
    assert!(ds_input.starts_with(b"\x07example\x03net\x00\x01\x01\x03\x05"));
    let name = k.isc_key_base_filename();
    assert_eq!(name, format!("Kexample.net.+005+{:05}", k.key_tag));
}

#[test]
fn dnskey_flags_and_malformed_values() {
    let ksk = Dnskey::parse("x.", "257 3 5 AQID").unwrap();
    assert!(ksk.is_zone_key() && ksk.is_secure_entry_point());
    let zsk = Dnskey::parse("x.", "256 3 5 AQID").unwrap();
    assert!(zsk.is_zone_key() && !zsk.is_secure_entry_point());
    for bad in [
        "this is not a DNSKEY",
        "65536 3 5 AQID",
        "257 256 5 AQID",
        "257 3 5 !!!!",
        "257 3 5",
    ] {
        let err = Dnskey::parse("x.", bad).unwrap_err();
        assert!(err.is_presentation_format(), "{bad:?}: {err}");
    }
    // Soft-wrapped base64.
    let wrapped = Dnskey::parse("x.", "257 3 5 AQ ID").unwrap();
    assert_eq!(wrapped.key_data, [1, 2, 3]);
}

#[test]
fn ds_parses_encodes_and_checks_digests() {
    let d = Ds::parse(SAMPLE_DS).unwrap();
    assert_eq!((d.key_tag, d.algorithm, d.digest_type), (12345, 5, 2));
    assert_eq!(d.digest.len(), 32);
    let out = body(&d);
    assert_eq!((out.len(), rdlen(&out)), (2 + 4 + 32, 4 + 32));
    let wrapped = Ds::parse(
        "12345 5 2 abcdef01 23456789 abcdef01 23456789 abcdef01 23456789 abcdef01 23456789",
    )
    .unwrap();
    assert_eq!(wrapped.digest.len(), 32);
    assert!(
        Ds::parse("not a ds value")
            .unwrap_err()
            .is_presentation_format()
    );

    let k = Dnskey::parse("example.com.", SAMPLE_DNSKEY).unwrap();
    let input = k.ds_digest_data().unwrap();
    let good = Ds {
        key_tag: k.key_tag,
        algorithm: k.algorithm,
        digest_type: DIGEST_SHA256,
        digest: Sha256::digest(&input).to_vec(),
    };
    assert_eq!(good.verify_digest(&input), Ok(true));
    let bad = Ds {
        digest: vec![0; 32],
        ..good.clone()
    };
    assert_eq!(bad.verify_digest(&input), Ok(false));
    let unknown = Ds {
        digest_type: 99,
        ..good
    };
    assert!(
        unknown
            .verify_digest(&input)
            .unwrap_err()
            .is_unsupported_algorithm()
    );
}

#[test]
fn rrsig_parses_both_time_forms() {
    let s = Rrsig::parse(SAMPLE_RRSIG).unwrap();
    assert_eq!(s.type_covered, types::TYPE_A);
    assert_eq!(
        (s.algorithm, s.labels, s.original_ttl, s.key_tag),
        (5, 3, 86400, 12345)
    );
    assert_eq!(s.signer, "example.com.");
    assert_eq!(s.signature, b"testsignature");
    assert_eq!((s.expire, s.inception), (1_354_320_000, 1_351_728_000));
    let epoch = SAMPLE_RRSIG
        .replace("20121201000000", "1354320000")
        .replace("20121101000000", "1351728000");
    assert_eq!(Rrsig::parse(&epoch).unwrap(), s);
    assert!(
        Rrsig::parse("not an rrsig value")
            .unwrap_err()
            .is_presentation_format()
    );
    assert!(Rrsig::parse(&SAMPLE_RRSIG.replace("A 5", "NOPE 5")).is_err());
}

/// Go `TestParseRRSig_DateRange`: a date is read only when the field,
/// seconds since 1970 in 32 bits, can hold it (RFC 4034 §3.1.5).
#[test]
fn rrsig_dates_are_those_the_field_holds() {
    for (date, want) in [
        ("19700101000000", Some(0)),
        ("21060207062815", Some(4_294_967_295)),
        ("4294967295", Some(4_294_967_295)),
        ("19691231235959", None),
        ("21060207062816", None),
        ("21490107062816", None),
        ("4294967296", None),
    ] {
        let sig = Rrsig::parse(&SAMPLE_RRSIG.replace("20121201000000", date));
        assert_eq!(sig.ok().map(|s| s.expire), want, "{date}");
    }
}

#[test]
fn rrsig_digest_target_wire_and_value() {
    let s = Rrsig::parse(SAMPLE_RRSIG).unwrap();
    let dt = s.rdata_digest_target().unwrap();
    let want = "0001 05 03 00015180 50b94880 5091bb80 3039 076578616d706c6503636f6d00";
    assert_eq!(to_hex(&dt), want.replace(' ', ""));
    let out = body(&s);
    assert_eq!(rdlen(&out), out.len() - 2);
    assert_eq!(&out[2..2 + dt.len()], dt.as_slice());
    assert_eq!(
        s.value_string(),
        "A 5 3 86400 1354320000 1351728000 12345 example.com. dGVzdHNpZ25hdHVyZQ=="
    );
}

#[test]
fn nsec_parses_and_checks_names() {
    let n = Nsec::parse("host.example.com. A MX RRSIG NSEC UNKNOWNTYPE").unwrap();
    assert_eq!(n.next_domain, "host.example.com.");
    for t in [
        types::TYPE_A,
        types::TYPE_MX,
        types::TYPE_RRSIG,
        types::TYPE_NSEC,
    ] {
        assert!(n.covers_type(t), "{t}");
    }
    assert!(!n.covers_type(types::TYPE_AAAA));
    assert_eq!(decode_bitmap(&n.type_bitmap).unwrap(), n.covered_types);
    assert!(
        decode_bitmap(&[0x00, 0x05, 0x40, 0x01])
            .unwrap_err()
            .is_presentation_format()
    );
    let out = body(&Nsec::parse("b.example.com. A NS SOA").unwrap());
    assert_eq!(rdlen(&out), out.len() - 2);
    assert!(Nsec::parse("   ").is_err());

    let m = Nsec::parse("host.example.com. NS").unwrap();
    assert!(m.matches_name("foo.example.com.", "FOO.example.com."));
    assert!(m.matches_name("foo.example.com.", "foo.example.COM"));
    assert!(!m.matches_name("foo.example.com.", "bar.example.com."));

    let c = Nsec::parse("d.example. NS").unwrap();
    for (qname, want) in [
        ("c.example.", true),
        ("b.example.", false),
        ("d.example.", false),
        ("a.example.", false),
        ("z.example.", false),
    ] {
        assert_eq!(c.covers_name("b.example.", qname), want, "{qname}");
    }
    let wrap = Nsec::parse("example. NS SOA").unwrap();
    assert!(wrap.covers_name("z.example.", "zz.example."));
    assert!(!wrap.covers_name("z.example.", "a.example."));
}

#[test]
fn nsec_wire_keeps_the_next_name_case() {
    let out = body(&Nsec::parse("Host.Example. A").unwrap());
    assert_eq!(&out[2..16], b"\x04Host\x07Example\x00");
}

#[test]
fn nsec_bitmap_proofs() {
    for (value, want) in [
        ("next.example. NS RRSIG NSEC", true),
        ("next.example. NS SOA RRSIG NSEC", false),
        ("next.example. NS DS RRSIG NSEC", false),
        ("next.example. A RRSIG NSEC", false),
        ("next.example. NS CNAME RRSIG NSEC", false),
    ] {
        assert_eq!(Nsec::parse(value).unwrap().proves_no_ds(), want, "{value}");
    }
    let n = Nsec::parse("next.example. A RRSIG NSEC").unwrap();
    assert!(n.proves_no_data(types::TYPE_AAAA));
    assert!(!n.proves_no_data(types::TYPE_A));
    assert!(n.proves_no_data(types::TYPE_CNAME));
    let with_cname = Nsec::parse("next.example. CNAME RRSIG NSEC").unwrap();
    assert!(!with_cname.proves_no_data(types::TYPE_AAAA));
    assert!(!with_cname.proves_no_data(types::TYPE_CNAME));
    // The bits of NSEC and RRSIG in an NSEC are not looked at (RFC 4035 §5.4).
    let without = Nsec::parse("next.example. A").unwrap();
    assert!(!without.proves_no_data(types::TYPE_NSEC));
    assert!(!without.proves_no_data(types::TYPE_RRSIG));
    // NSEC and RRSIG are next to a CNAME (RFC 4035 §2.5), so in an NSEC3
    // only their own bit counts. An NSEC3 bitmap does not list NSEC.
    let nsec3 = "1 0 0 - 2T7B4G4VSA5SMI47K61MV5BV1A22BOJR CNAME RRSIG";
    let nsec3 = Nsec3::parse(nsec3).unwrap();
    assert!(nsec3.proves_no_data(types::TYPE_NSEC));
    assert!(!nsec3.proves_no_data(types::TYPE_RRSIG));
    assert!(!nsec3.proves_no_data(types::TYPE_AAAA));
}

#[test]
fn nsec3_and_nsec3param_parse_and_encode() {
    let n = Nsec3::parse(&format!("1 0 10 AABB {NEXT_HASH} A RRSIG")).unwrap();
    assert_eq!((n.hash_algorithm, n.flags, n.iterations), (1, 0, 10));
    assert_eq!(n.salt, [0xaa, 0xbb]);
    assert!(n.covers_type(types::TYPE_A) && n.covers_type(types::TYPE_RRSIG));
    assert_eq!(n.next_hashed_owner.len(), 20);
    let out = body(&n);
    assert_eq!(rdlen(&out), out.len() - 2);
    let empty = Nsec3::parse(&format!("1 0 0 - {NEXT_HASH} A")).unwrap();
    assert!(empty.salt.is_empty() && empty.iterations == 0);
    for bad in ["1 0 0 -", "1 0 0 ZZ AAAA", "1 0 70000 - AAAA", "1 0 0 - W"] {
        assert!(
            Nsec3::parse(bad).unwrap_err().is_presentation_format(),
            "{bad:?}"
        );
    }

    let p = Nsec3Param::parse("1 0 10 AABBCC").unwrap();
    assert_eq!(
        (p.hash_algorithm, p.flags, p.iterations, p.salt.len()),
        (1, 0, 10, 3)
    );
    assert_eq!(
        body(&Nsec3Param::parse("1 0 0 -").unwrap()),
        [0, 5, 1, 0, 0, 0, 0]
    );
    assert!(Nsec3Param::parse("1 0 0").is_err());
}

#[test]
fn nsec3_opt_out_and_hash_cover() {
    let parse = |v: String| Nsec3::parse(&v).unwrap();
    assert!(!parse(format!("1 0 1 AB {NEXT_HASH} NS")).has_opt_out());
    assert!(parse(format!("1 1 1 AB {NEXT_HASH} NS")).has_opt_out());

    let n = parse(format!("1 0 1 - {NEXT_HASH} NS"));
    let owner = hex("01000000000000000000000000000000000000ff");
    let next = n.next_hashed_owner.clone();
    let mut inside = next.clone();
    *inside.last_mut().unwrap() -= 1;
    assert!(n.covers_hash(&owner, &inside));
    assert!(!n.covers_hash(&owner, &owner));
    assert!(!n.covers_hash(&owner, &next));
    assert!(!n.covers_hash(&owner, &hex("00ff000000000000000000000000000000000000")));

    let wrap = parse("1 0 0 - 04000000000000000000000000000000 NS SOA".to_owned());
    let owner = hex("f0000000000000000000000000000000");
    assert!(wrap.covers_hash(&owner, &hex("ff000000000000000000000000000000")));
    assert!(wrap.covers_hash(&owner, &hex("01000000000000000000000000000000")));

    assert!(n.proves_no_ds());
    assert!(!parse(format!("1 0 1 - {NEXT_HASH} NS DS")).proves_no_ds());
}

#[test]
fn nsec3_owner_hash_and_hashing() {
    let n = Nsec3::parse(&format!("1 0 0 - {NEXT_HASH} NS")).unwrap();
    let got = owner_hash_from_name(&format!("{NEXT_HASH}.example.")).unwrap();
    assert_eq!(got, n.next_hashed_owner);
    assert!(owner_hash_from_name("").is_err());
    assert!(owner_hash_from_name(".invalid.").is_err());

    // RFC 5155 Appendix A: H(example) with salt aabbccdd, 12 iterations.
    let h = compute_nsec3_hash("EXAMPLE.", 1, 12, &hex("aabbccdd")).unwrap();
    let want = owner_hash_from_name("0p9mhaveqvm6t7vbl5lop2u3t2rp3tom.example.").unwrap();
    assert_eq!(h, want);
    assert_eq!(compute_nsec3_hash("example.", 1, 0, &[]).unwrap().len(), 20);
    assert!(
        compute_nsec3_hash("example.", 2, 0, &[])
            .unwrap_err()
            .is_unsupported_algorithm()
    );
}

/// Go `TestComputeNSEC3Hash_SpellingOfTheName`: the hash is over the
/// canonical form of the name (RFC 5155 §5), so the case of its letters, an
/// escape and the final dot do not change it.
#[test]
fn nsec3_hash_of_other_spellings() {
    let hash = |name: &str| compute_nsec3_hash(name, 1, 12, &hex("aabbccdd")).unwrap();
    let want = hash("ns1.example.");
    for name in [
        "NS1.EXAMPLE.",
        "Ns1.eXample.",
        "ns1.example",
        r"\110s1.example.",
        r"\078s1.example.",
    ] {
        assert_eq!(hash(name), want, "{name}");
    }
    assert_ne!(hash("ns1x.example."), want);
}

#[test]
fn canonical_name_order_of_rfc4034() {
    // RFC 4034 §6.1 with the escaped octets as raw characters, as
    // dnsdata-go's table has them (a name holds its label octets, not
    // their presentation escapes). Go's 0xc8 octet stands alone in a Go
    // string; here U+00C8, which sorts after `*` too.
    let ordered = [
        "example.",
        "a.example.",
        "yljkjljk.a.example.",
        "Z.a.example.",
        "zABC.a.EXAMPLE.",
        "z.example.",
        "\u{1}.z.example.",
        "*.z.example.",
        "\u{c8}.z.example.",
    ];
    for pair in ordered.windows(2) {
        assert!(
            compare_canonical_names(pair[0], pair[1]).is_lt(),
            "{pair:?}"
        );
    }
    assert!(compare_canonical_names("com.", "com").is_eq());
    assert!(compare_canonical_names("", ".").is_eq());
}

/// UF-014: the same order with the octets written as the RFC writes
/// them, `\001` and `\200`, and with an escaped dot inside a label
/// (`a\.b.example.` is the label "a.b" under `example.`, so it sorts
/// before `b.example.`). dnsdata-go `TestCompareCanonicalNames_Escapes`.
#[test]
fn canonical_name_order_reads_escapes() {
    let ordered = [
        r"a\.b.example.",
        "b.example.",
        "z.example.",
        r"\001.z.example.",
        "*.z.example.",
        r"\200.z.example.",
    ];
    for pair in ordered.windows(2) {
        assert!(
            compare_canonical_names(pair[0], pair[1]).is_lt(),
            "{pair:?}"
        );
    }
    assert_eq!(label_count(r"a\.b.example."), 2);
    assert_eq!(last_n_labels(r"x.a\.b.example.", 2), r"a\.b.example.");
}

#[test]
fn handlers_come_from_the_registry_and_from_generic_rdata() {
    let reg = Registry::with_dnssec_handlers();
    let rr = ResourceRecord::new(
        "example.net.",
        3600,
        CLASS_IN,
        types::TYPE_DNSKEY,
        SAMPLE_DNSKEY,
    );
    let h = rr.handler(&reg).expect("DNSKEY handler");
    let k = h.as_any().downcast_ref::<Dnskey>().expect("a Dnskey");
    assert_eq!(k.label(), "example.net.");
    for t in [types::TYPE_CDNSKEY, types::TYPE_CDS, types::TYPE_NSEC3PARAM] {
        assert!(reg.lookup(t).is_some(), "{t}");
    }
    // A value that does not parse yields no handler.
    let junk = ResourceRecord::new("x.", 60, CLASS_IN, types::TYPE_DS, "junk");
    assert!(junk.handler(&reg).is_none());
    // The same RDATA in generic form gives the same handler.
    let generic = ResourceRecord::from_rdata(
        "example.net.",
        3600,
        CLASS_IN,
        types::TYPE_DNSKEY,
        &k.rdata(),
    )
    .unwrap();
    let g = generic.handler(&reg).expect("handler from generic RDATA");
    assert_eq!(g.as_any().downcast_ref::<Dnskey>(), Some(k));
}

/// RDATA with an empty key, digest or next hashed owner reads as before,
/// but its value no longer encodes to an empty RDATA: `wire_body` fails
/// with an RDATA format error and writes nothing (dnsdata-go
/// `TestWireBody_EmptyKeyDigestOrHashIsAnError`).
#[test]
fn wire_body_of_an_empty_key_digest_or_hash_is_an_error() {
    let cases = [
        (
            "DNSKEY without key",
            types::TYPE_DNSKEY,
            "0101030d",
            "257 3 13 ",
        ),
        (
            "CDNSKEY without key",
            types::TYPE_CDNSKEY,
            "0101030d",
            "257 3 13 ",
        ),
        (
            "DS without digest",
            types::TYPE_DS,
            "30390d02",
            "12345 13 2 ",
        ),
        (
            "CDS without digest",
            types::TYPE_CDS,
            "30390d02",
            "12345 13 2 ",
        ),
        (
            "NSEC3 without next hashed owner",
            types::TYPE_NSEC3,
            "010000000000",
            "1 0 0 - ",
        ),
    ];
    let mut reg = Registry::new();
    reg.register_dnssec_handlers();
    for (name, rr_type, rdata_hex, want_value) in cases {
        let rdata = hex(rdata_hex);
        let value = rdata_to_string(&rdata, rr_type, &rdata, 0).expect(name);
        assert_eq!(value, want_value, "{name}");
        let rr = ResourceRecord::new("example.com.", 3600, CLASS_IN, rr_type, &value);
        let mut b = Builder::new();
        let err = rr.wire_body(&reg, &mut b).expect_err(name);
        assert!(err.is_rdata_format(), "{name}: {err}");
        assert!(b.is_empty(), "{name}: wrote {}", to_hex(&b.into_bytes()));
    }
}
