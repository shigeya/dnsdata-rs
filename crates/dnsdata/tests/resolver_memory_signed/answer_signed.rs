//! dnsdata-go `resolver/memory/answer_signed_test.go`.
//!
//! Every field of an answer that says something about the data must be
//! what the signatures covered, whatever text a resolver hands the record
//! over in: the value, the TTL, the class, the owner name and how many
//! records there are.

use std::sync::Arc;

use super::common::signed::block_on;
use super::denial_helpers::*;
use super::key_identity::{Edit, Edited, of_type, record, relabel};
use super::wildcard_proof::broken_sig;
use super::*;
use dnsdata::types::{CLASS_CHAOS, CLASS_IN, TYPE_HTTPS, TYPE_RP, TYPE_SSHFP, rr_type_name};
use dnsdata::verifier::{AnswerRecord, CutDiscovery, QueryFuture, Resolver};
use dnsdata::wire::format_generic_rdata;

const ZONE_TEXT: &str = r#"$ORIGIN test.
$TTL 3600
@ SOA ns.test. hostmaster.test. 1 7200 3600 1209600 4294967295
@ NS ns.test.
ns A 192.0.2.1
a A 192.0.2.10
a A 192.0.2.11
aaaa AAAA 2001:db8::1
mapped AAAA ::ffff:192.0.2.1
mx MX 65535 mail.test.
srv SRV 1 65535 443 www.test.
txt TXT "one word" "two"
spf TXT v=spf1
caa CAA 255 issue "ca.test"
ptr PTR www.test.
tlsa TLSA 3 1 1 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff
sshfp SSHFP 4 2 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff
hinfo HINFO "cpu" "os"
naptr NAPTR 100 65535 "u" "E2U+sip" "!^.*$!sip:a@test!" .
uri URI 10 65535 "https://www.test/"
rp RP admin.test. txt.test.
loc LOC 35 0 0.000 N 139 0 0.000 E 10m 1m 10m 10m
svcb SVCB 1 www.test. alpn=h2 port=65535
https HTTPS 1 . alpn=h2
cert CERT 1 65535 8 AAEC
openpgpkey OPENPGPKEY AAEC
al CNAME a.test.
dn DNAME test.
"#;

/// The TTL of every record of the zone, which is also the original TTL of
/// its RRSIGs.
const SIGNED_TTL: u32 = 3600;

fn build() -> SignedTest {
    let opts = options(None);
    let root_ksk = fixed_key(".", "root-ksk", FLAGS_KSK);
    let tld_ksk = fixed_key("test.", "test-ksk", FLAGS_KSK);
    let root = read_zone(&format!(
        ". 86400 SOA a.root.test. hostmaster.root.test. 1 1800 900 604800 86400
. 86400 NS a.root.test.
test. 86400 NS ns.test.
test. 86400 DS {}
",
        ds(&tld_ksk)
    ));
    let root = sign(&root, ".", std::slice::from_ref(&root_ksk), &opts);
    let tld = sign(&read_zone(ZONE_TEXT), "test.", &[tld_ksk], &opts);
    let auth = Authority::builder()
        .zone(".", &root)
        .zone("test.", &tld)
        .build()
        .expect("authority");
    SignedTest {
        auth: Arc::new(auth),
        tld,
        root_ksk,
        sigs_per_rrset: 1,
    }
}

/// Other texts for `value`: with extra text after it, and with numbers that
/// a field cannot hold. A record sent with one of them can still encode to
/// the RDATA that was signed.
fn rewordings(value: &str) -> Vec<String> {
    let tails = [
        " 203.0.113.66",
        " 10 evil.test.",
        "\tx",
        "\nx",
        " ; x",
        "\u{a0}x",
        r#" "x""#,
        " evil=1",
        " 00",
        r"\032x",
        "\0x",
        "x",
    ];
    let mut out: Vec<String> = tails.iter().map(|tail| format!("{value}{tail}")).collect();
    for most in ["255", "65535", "4294967295"] {
        if value.contains(most) {
            out.push(value.replacen(most, "99999999999", 1));
            out.push(value.replacen(most, "18446744073709551616", 1));
        }
    }
    out.extend([" ", "0", "+", "x "].map(|head| format!("{head}{value}")));
    out
}

/// The most rewordings a value of the zone has: every number occurs in it.
fn most_rewordings() -> usize {
    rewordings("255 65535 4294967295").len()
}

fn reworded(rr: &ResourceRecord, i: usize) -> ResourceRecord {
    let words = rewordings(&rr.value);
    record(&rr.label, rr.rr_type, &words[i % words.len()])
}

/// The [`outcome`] with every record of the answer.
pub fn answer_text(res: &ValidationResult) -> String {
    let records = res.answer.iter().flat_map(|a| &a.records);
    let mut lines: Vec<String> = records
        .map(|rr| {
            format!(
                "{} {} {} {} {} {:02x?}",
                rr.name, rr.ttl, rr.class, rr.rr_type, rr.value, rr.rdata
            )
        })
        .collect();
    lines.sort();
    lines.insert(0, outcome(res));
    lines.join("\n")
}

/// The RRsets of the zone.
fn signed_questions(w: &SignedTest) -> Vec<(String, u16)> {
    let mut out = Vec::new();
    for rr in w.tld.all_records().filter(|rr| rr.rr_type != TYPE_RRSIG) {
        let question = (rr.label.clone(), rr.rr_type);
        if !out.contains(&question) {
            out.push(question);
        }
    }
    out
}

/// Asks `question` with every record of the answer sent in other words, or
/// with such a copy next to it, and returns what is neither the honest
/// answer nor a rejected one.
fn check_rewordings(w: &SignedTest, (qname, qtype): &(String, u16)) -> Vec<String> {
    let qtype = *qtype;
    let mut failures = Vec::new();
    for mode in MODES {
        let want = answer_text(&w.validate(w.honest(), mode, qname, qtype));
        for i in 0..most_rewordings() {
            let instead: Edit = Box::new(move |records, _| {
                let other = |rr: ResourceRecord| match rr.rr_type {
                    TYPE_RRSIG => rr,
                    _ => reworded(&rr, i),
                };
                records.into_iter().map(other).collect()
            });
            let next_to_it: Edit = Box::new(move |records, _| {
                let own = of_type(&records, qtype);
                let extra = own.iter().map(|rr| reworded(rr, i)).collect();
                [records, extra].concat()
            });
            for (what, edit) in [("instead", instead), ("next to it", next_to_it)] {
                let edited = Edited::new(&w.auth, vec![(qname.as_str(), qtype, edit)]);
                let v = w.verifier(edited, mode, NOW);
                let Ok(res) = block_on(v.validate(qname, qtype)) else {
                    continue; // a value that does not parse
                };
                let got = answer_text(&res);
                if got != want && !is_rejected(&got) {
                    failures.push(format!(
                        "{mode:?} {qname} {}, rewording {i} {what}: {got:?}, \
                         want {want:?} or a rejected outcome",
                        rr_type_name(qtype)
                    ));
                }
            }
        }
    }
    failures
}

/// Go `TestSignedAnswer_Rewordings`: a record whose text says more than the
/// RDATA its signature covers is answered as that RDATA, or not at all;
/// sent next to the record itself it is not a further record.
#[test]
fn reworded_records_are_answered_as_signed() {
    const THREADS: usize = 4;
    let w = build();
    let questions = signed_questions(&w);
    let check = |part: &[(String, u16)]| -> Vec<String> {
        part.iter().flat_map(|q| check_rewordings(&w, q)).collect()
    };
    let failures: Vec<String> = std::thread::scope(|scope| {
        let parts = questions.chunks(questions.len().div_ceil(THREADS));
        let running: Vec<_> = parts.map(|part| scope.spawn(|| check(part))).collect();
        let done = running.into_iter().map(|t| t.join().expect("thread"));
        done.flatten().collect()
    });
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Go `TestSignedAnswer_Text`: the value of an answer is the text a record
/// read off the wire has, in the letter case received.
#[test]
fn the_value_is_the_text_of_the_signed_rdata() {
    let w = build();
    for (name, rr_type, received, want) in [
        ("mx.test.", TYPE_MX, "65535 Mail.Test.", "65535 Mail.Test."),
        (
            "mx.test.",
            TYPE_MX,
            "65535   mail.test.  x",
            "65535 mail.test.",
        ),
        (
            "txt.test.",
            TYPE_TXT,
            r#""one word" two"#,
            r#""one word" "two""#,
        ),
        ("spf.test.", TYPE_TXT, "v=spf1", r#""v=spf1""#),
        (
            "sshfp.test.",
            TYPE_SSHFP,
            "4 2 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            r"\# 34 040200112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
        ),
    ] {
        let edit: Edit = Box::new(move |records, _| {
            let mut out = of_type(&records, TYPE_RRSIG);
            out.push(record(name, rr_type, received));
            out
        });
        let edited = Edited::new(&w.auth, vec![(name, rr_type, edit)]);
        let res = w.validate(edited, CutDiscovery::Label, name, rr_type);
        let values: Vec<&str> = answered(&res).map(|rr| rr.value.as_str()).collect();
        assert_eq!(values, [want], "{name}: {}", outcome(&res));
    }
}

/// Go `TestSignedAnswer_NamesInOctets`: a signature covers the names in the
/// RDATA of an RP in lowercase (RFC 4034 §6.2), also when the record is held
/// as the octets received, and those are what the answer has, once.
#[test]
fn names_in_octets_are_covered_in_lowercase() {
    let w = build();
    let name = "rp.test.";
    let honest = w.validate(w.honest(), CutDiscovery::Label, name, TYPE_RP);
    let signed = answered(&honest).next().expect("RP").rdata.clone();
    let upper = signed.to_ascii_uppercase();
    let generic = format_generic_rdata(&upper);
    let from_octets =
        ResourceRecord::from_rdata(name, SIGNED_TTL, CLASS_IN, TYPE_RP, &upper).expect("RP");
    let received = ResourceRecord::with_rdata(name, SIGNED_TTL, CLASS_IN, TYPE_RP, generic, &upper)
        .expect("RP");
    for rr in [from_octets, received] {
        for keeps_own in [false, true] {
            let rr = rr.clone();
            let edit: Edit = Box::new(move |records, _| {
                let mut out = if keeps_own {
                    records
                } else {
                    of_type(&records, TYPE_RRSIG)
                };
                out.push(rr.clone());
                out
            });
            let edited = Edited::new(&w.auth, vec![(name, TYPE_RP, edit)]);
            let res = w.validate(edited, CutDiscovery::Label, name, TYPE_RP);
            let rdata: Vec<&[u8]> = answered(&res).map(|rr| rr.rdata.as_slice()).collect();
            assert_eq!(
                rdata,
                [signed.as_slice()],
                "next to its own: {keeps_own}: {}",
                outcome(&res)
            );
        }
    }
}

fn answered(res: &ValidationResult) -> impl Iterator<Item = &AnswerRecord> {
    res.answer.iter().flat_map(|a| &a.records)
}

/// Go `TestSignedAnswer_Names`: the owner of an answered record and the
/// signer are the names as received if only the case of letters differs,
/// and otherwise as a name read off the wire is written.
#[test]
fn names_are_the_signed_ones() {
    let w = build();
    for (owner, signer, want_owner, want_signer) in [
        ("A.Test.", "Test.", "A.Test.", "Test."),
        (r"\097.test.", r"te\115t.", "a.test.", "test."),
        ("a..test.", "test..", "a.test.", "test."),
    ] {
        let edit: Edit = Box::new(move |records, _| {
            let renamed = |rr: &ResourceRecord| {
                let mut out = relabel(rr, owner);
                if rr.rr_type == TYPE_RRSIG {
                    out.value = rr.value.replacen(" test. ", &format!(" {signer} "), 1);
                }
                out
            };
            records.iter().map(renamed).collect()
        });
        let edited = Edited::new(&w.auth, vec![("a.test.", TYPE_A, edit)]);
        let res = w.validate(edited, CutDiscovery::Label, "a.test.", TYPE_A);
        let Some(answer) = &res.answer else {
            panic!("{owner}: {}, no answer", outcome(&res));
        };
        assert_eq!(answer.records[0].name, want_owner, "{owner}");
        assert_eq!(answer.signatures[0].signer, want_signer, "{owner}");
    }
}

/// Go `TestSignedAnswer_TTLUntilExpiry`: the TTL is not above the time the
/// signature has left.
#[test]
fn the_ttl_ends_with_the_signature() {
    const LEFT: u32 = 90;
    let w = build();
    let now = EXPIRATION - i64::from(LEFT);
    let v = w.verifier(w.honest(), CutDiscovery::Label, now);
    let res = validate(&v, "a.test.", TYPE_A);
    let ttls: Vec<u32> = answered(&res).map(|rr| rr.ttl).collect();
    assert_eq!(ttls, [LEFT, LEFT], "{}", outcome(&res));
}

/// Go `TestSignedAnswer_OneClass`: an RRset has one class, which its
/// signatures cover, so one of its records sent in another class is not
/// answered.
#[test]
fn an_rrset_of_two_classes_is_rejected() {
    let w = build();
    for changed in 0..2 {
        for mode in MODES {
            let edit: Edit = Box::new(move |records, _| {
                let mut a = of_type(&records, TYPE_A);
                a[changed].class = CLASS_CHAOS;
                [a, of_type(&records, TYPE_RRSIG)].concat()
            });
            let edited = Edited::new(&w.auth, vec![("a.test.", TYPE_A, edit)]);
            let got = answer_text(&w.validate(edited, mode, "a.test.", TYPE_A));
            assert!(is_rejected(&got), "{mode:?}, record {changed}: {got}");
        }
    }
}

/// Go `TestSignedAnswer_OnlyVerifiedSignatures`: a signature that does not
/// verify is not listed with the ones that do.
#[test]
fn only_signatures_that_verify_are_listed() {
    const ORIGINAL_TTL: usize = 3;
    let w = build();
    for mode in MODES {
        let edit: Edit = Box::new(|records, _| {
            let sig = &of_type(&records, TYPE_RRSIG)[0];
            let broken = broken_sig(sig, &[(ORIGINAL_TTL, "7200")]);
            [vec![broken], records].concat()
        });
        let edited = Edited::new(&w.auth, vec![("a.test.", TYPE_A, edit)]);
        let res = w.validate(edited, mode, "a.test.", TYPE_A);
        let signatures = res.answer.as_ref().map(|a| a.signatures.len());
        assert_eq!(signatures, Some(1), "{mode:?}: {}", outcome(&res));
        let ttls: Vec<u32> = answered(&res).map(|rr| rr.ttl).collect();
        assert_eq!(ttls, [SIGNED_TTL, SIGNED_TTL], "{mode:?}");
    }
}

/// Answers as the authority does, with the text given in place of the
/// expiration and inception fields of every RRSIG.
struct ShiftedSigs(Arc<Authority>, &'static str);

impl Resolver for ShiftedSigs {
    fn query<'a>(&'a self, name: &'a str, qtype: u16) -> QueryFuture<'a> {
        let mut resp = self.0.respond(name, qtype);
        let signed = format!(" {EXPIRATION} {INCEPTION} ");
        for rr in &mut resp.records {
            if rr.rr_type == TYPE_RRSIG {
                rr.value = rr.value.replacen(&signed, self.1, 1);
            }
        }
        Box::pin(std::future::ready(Ok(resp)))
    }
}

/// Go `TestSignedAnswer_ShiftedValidity`: the validity window that is
/// checked is the one that was signed. A date 2^32 seconds away encodes to
/// the same octets, but it is no value of the field.
#[test]
fn a_shifted_validity_window_is_rejected() {
    const ONE_YEAR: i64 = 365 * ONE_DAY;
    let w = build();
    for (what, now, window) in [
        // 2036-01-01 and 2^32 s, 2026-01-01.
        (
            "expired",
            EXPIRATION + ONE_YEAR,
            " 21720207062816 20260101000000 ",
        ),
        // 2036-01-01, 2026-01-01 less 2^32 s.
        (
            "not yet valid",
            INCEPTION - ONE_YEAR,
            " 20360101000000 18891124173144 ",
        ),
    ] {
        for mode in MODES {
            let resolver = ShiftedSigs(Arc::clone(&w.auth), window);
            let v = w.verifier(resolver, mode, now);
            for (qname, qtype) in [
                ("a.test.", TYPE_A),
                ("gone.test.", TYPE_A),
                ("a.test.", TYPE_MX),
            ] {
                let got = outcome(&validate(&v, qname, qtype));
                assert!(is_rejected(&got), "{what} {mode:?}: {qname} {qtype}: {got}");
            }
        }
    }
}

/// Go `TestSignedAnswer_CaseOutsideNames`: only the letter case of a name
/// is kept as received. A record that carries its RDATA and another text
/// for it is answered as the RDATA.
#[test]
fn the_case_of_other_fields_is_the_signed_one() {
    const NAME: &str = "https.test.";
    const RDATA: &[u8] = b"\x00\x01\x00\x00\x01\x00\x03\x02h2";
    let w = build();
    let edit: Edit = Box::new(|records, _| {
        let rr = ResourceRecord::with_rdata(NAME, 3600, 1, TYPE_HTTPS, "1 . alpn=H2", RDATA);
        let mut out = of_type(&records, TYPE_RRSIG);
        out.push(rr.expect("record"));
        out
    });
    let anchors = signer::root_anchors(std::slice::from_ref(&w.root_ksk)).expect("anchors");
    // Without the zone handlers, so that the RDATA received is the one used.
    let v = Verifier::builder()
        .resolver(Edited::new(&w.auth, vec![(NAME, TYPE_HTTPS, edit)]))
        .trust_anchors(anchors)
        .clock(|| NOW)
        .build()
        .expect("verifier");
    let res = validate(&v, NAME, TYPE_HTTPS);
    let values: Vec<&str> = answered(&res).map(|rr| rr.value.as_str()).collect();
    assert_eq!(values.len(), 1, "{}", outcome(&res));
    assert!(values[0].contains("h2"), "{values:?}, want that of RDATA");
}

/// Answers as the authority does, with the TTL given on every record.
struct WithTtl(Arc<Authority>, u32);

impl Resolver for WithTtl {
    fn query<'a>(&'a self, name: &'a str, qtype: u16) -> QueryFuture<'a> {
        let mut resp = self.0.respond(name, qtype);
        for rr in &mut resp.records {
            rr.ttl = self.1;
        }
        Box::pin(std::future::ready(Ok(resp)))
    }
}

/// Go `TestSignedAnswer_TTL`: the TTL of an answer, of an alias and of the
/// SOA of a denial is at most the one that was signed (RFC 4035 §5.3.3). A
/// shorter one is kept as received.
#[test]
fn the_ttl_is_at_most_the_signed_one() {
    const LONG: u32 = 1 << 30;
    const SHORT: u32 = 60;
    let w = build();
    for (received, want) in [(LONG, SIGNED_TTL), (SHORT, SHORT)] {
        let ask = |qname: &str, qtype: u16| {
            let resolver = WithTtl(Arc::clone(&w.auth), received);
            w.validate(resolver, CutDiscovery::Label, qname, qtype)
        };
        // Through the CNAME and through the DNAME.
        for qname in ["al.test.", "a.dn.test."] {
            let res = ask(qname, TYPE_A);
            let hops: Vec<u32> = res.aliases.iter().map(|a| a.ttl).collect();
            assert_eq!(hops, [want], "{qname} alias, TTL {received}");
            let ttls: Vec<u32> = answered(&res).map(|rr| rr.ttl).collect();
            assert_eq!(ttls, [want, want], "{qname} answer, TTL {received}");
        }
        let soa = ask("a.test.", TYPE_MX).negative_soa.expect("negative SOA");
        assert_eq!((soa.ttl, soa.negative_ttl), (want, want), "TTL {received}");
    }
}
