//! dnsdata-go `resolver/memory/separate_answers_test.go`.
//!
//! Each answer is judged by itself, with the verified keys of its zone: the
//! records of the DS answers on the way down are not joined with those of
//! the answer to the query.

use std::any::Any;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::denial_helpers::{DENIALS, MODES};
use super::key_identity::{Edit, of_type, record, relabel, replacing, signed_by, with_values};
use super::nsec3_hash_limit::{limit_verifier, longest_name, prepending, unsigned_nsec3s};
use super::sig_check_limit::{MAX_SIG_CHECKS, assert_beyond_limit, with_bad_sigs};
use super::wildcard_proof::broken_sig;
use super::*;
use dnsdata::resolver::Response;
use dnsdata::types::{TYPE_DNSKEY, TYPE_DS};
use dnsdata::verifier::{CutDiscovery, QueryFuture, Resolver};
use dnsdata::wire::Builder;
use dnsdata::zone::RecordHandler;

const LEAF: &str = "example.test.";
const WWW: &str = "www.example.test.";

/// An A record whose encodings are counted.
#[derive(Debug)]
struct CountedA {
    octets: [u8; 4],
    encoded: Arc<AtomicUsize>,
}

impl RecordHandler for CountedA {
    fn wire_body(&self, b: &mut Builder) -> Result<(), dnsdata::zone::Error> {
        self.encoded.fetch_add(1, Ordering::Relaxed);
        b.append_u16(4);
        b.append_bytes(&self.octets);
        Ok(())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Answers every query below example.test. with `records` A records at
/// `qname`, others each time, and the one for the A also with signatures.
struct Growing {
    auth: Authority,
    qname: String,
    records: usize,
    own: Vec<ResourceRecord>,
    bad: Edit,
    serial: AtomicUsize,
}

impl Growing {
    fn respond(&self, name: &str, qtype: u16) -> Response {
        if !name.ends_with(".example.test.") {
            return self.auth.respond(name, qtype);
        }
        let mut records: Vec<ResourceRecord> = (0..self.records)
            .map(|_| {
                let serial = self.serial.fetch_add(1, Ordering::Relaxed) + 1;
                let value = format!("10.0.{}.{}", serial / 256, serial % 256);
                record(&self.qname, TYPE_A, &value)
            })
            .collect();
        if qtype == TYPE_A {
            records.extend(self.own.iter().map(|sig| relabel(sig, &self.qname)));
            records = (self.bad)(records, 0);
        }
        Response {
            records,
            ..Response::default()
        }
    }
}

impl Resolver for Growing {
    fn query<'a>(&'a self, name: &'a str, qtype: u16) -> QueryFuture<'a> {
        Box::pin(std::future::ready(Ok(self.respond(name, qtype))))
    }
}

/// Go `TestSeparateAnswers_LargeRRset`: the cost of a signature check does
/// not grow with the answers before it, and an RRset is put in canonical
/// form once for all of its signatures.
#[test]
fn a_large_rrset() {
    const LABELS: usize = 20;
    const RECORDS: usize = 100; // in each answer
    const SIGS: usize = 200;
    const MOST: usize = 5 * RECORDS; // encodings, a few of each record of the last answer
    let h = build_hierarchy(None);
    let qname = format!("{}example.test.", "a.".repeat(LABELS));
    let resolver = Growing {
        auth: authority(&h, &h.leaf),
        qname: qname.clone(),
        records: RECORDS,
        own: h.leaf.find_rr_set(WWW, TYPE_RRSIG).to_vec(),
        bad: with_bad_sigs(TYPE_A, SIGS),
        serial: AtomicUsize::new(0),
    };
    let encoded = Arc::new(AtomicUsize::new(0));
    let mut reg = Registry::with_dnssec_handlers();
    let counter = Arc::clone(&encoded);
    reg.register(TYPE_A, move |_, value| {
        let address: std::net::Ipv4Addr = value.parse().ok()?;
        Some(Box::new(CountedA {
            octets: address.octets(),
            encoded: Arc::clone(&counter),
        }))
    });
    let anchors = signer::root_anchors(std::slice::from_ref(&h.root_ksk)).expect("anchors");
    let v = Verifier::builder()
        .resolver(resolver)
        .trust_anchors(anchors)
        .clock(|| NOW)
        .registry(reg)
        .build()
        .expect("verifier");
    assert_eq!(validate(&v, &qname, TYPE_A).verdict, Verdict::Bogus);
    let encoded = encoded.load(Ordering::Relaxed);
    assert!(
        (1..=MOST).contains(&encoded),
        "{encoded} encodings of A records, want some and at most {MOST}"
    );
}

/// The octets of 64 KiB, those of an RRset that one check stands for.
const UNIT: usize = 1 << 16;

/// The index of the key tag in an RRSIG's value.
const FIELD_KEY_TAG: usize = 6;

/// Go `TestSeparateAnswers_LargeRRsetCountsMore`: a check over an RRset of
/// more than 64 KiB in the form that is signed counts once for each 64 KiB
/// begun. The RRset itself still validates.
#[test]
fn a_large_rrset_counts_more() {
    const RECORDS: usize = 300;
    // name, type, class, TTL, RDLENGTH, preference, exchange
    const OCTETS: usize = 16 + 2 + 2 + 4 + 2 + 2 + 255;
    const UNITS: usize = (RECORDS * OCTETS).div_ceil(UNIT);
    const OWN: usize = 8 + UNITS; // the rest of the walk, and the RRset's own signature
    const MOST: usize = (MAX_SIG_CHECKS - OWN) / UNITS;
    let qname = "m.example.test.";
    let h = build_hierarchy(None);
    let label = "x".repeat(63);
    let target = format!("{label}.{label}.{label}.{}.", &label[..61]);
    let rrset: Vec<ResourceRecord> = (0..RECORDS)
        .map(|i| record(qname, TYPE_MX, &format!("{i} {target}")))
        .collect();
    let sig = signed_by(&h.leaf_keys[0], LEAF, &rrset);
    let answer = [rrset, vec![sig]].concat();
    for added in [0, MOST, MOST + 1] {
        let records = with_bad_sigs(TYPE_MX, added)(answer.clone(), 0);
        let edits = vec![(qname, TYPE_MX, replacing(records))];
        let v = limit_verifier(&h, edits, CutDiscovery::Label);
        let res = validate(&v, qname, TYPE_MX);
        let what = format!("{added} signatures added");
        if added > MOST {
            assert_beyond_limit(&res, &what);
        } else {
            assert_eq!(res.verdict, Verdict::Secure, "{what}");
        }
    }
}

/// Go `TestSeparateAnswers_LargeRRsetBoundary`: an RRset of 64 KiB in the
/// form that is signed counts once, and one of an octet more twice. The
/// signatures that fill the limit are over another RRset.
#[test]
fn a_large_rrset_at_the_boundary() {
    const OVERHEAD: usize = 16 + 2 + 2 + 4 + 2; // name, type, class, TTL, RDLENGTH
    const REST: usize = 8; // the checks of the rest of the walk
    let qname = "m.example.test.";
    let h = build_hierarchy(None);
    for (octets, counts) in [(UNIT, 1), (UNIT + 1, 2)] {
        let rr = record(qname, TYPE_TXT, &txt_of_size(octets - OVERHEAD));
        let sig = signed_by(&h.leaf_keys[0], LEAF, std::slice::from_ref(&rr));
        let most = MAX_SIG_CHECKS - REST - counts;
        for added in [most, most + 1] {
            let edits = vec![
                (qname, TYPE_TXT, replacing(vec![rr.clone(), sig.clone()])),
                (LEAF, TYPE_DS, with_bad_sigs(TYPE_DS, added)),
            ];
            let v = limit_verifier(&h, edits, CutDiscovery::Label);
            let res = validate(&v, qname, TYPE_TXT);
            let what = format!("{octets} octets, {added} signatures added");
            if added > most {
                assert_beyond_limit(&res, &what);
            } else {
                assert_eq!(res.verdict, Verdict::Secure, "{what}");
            }
        }
    }
}

/// The DS RRset of example.test. in the zone test., with two DS records of an
/// unassigned digest type more: `octets` octets in the form that is signed.
fn ds_rrset_of_size(h: &Hierarchy, octets: usize) -> Vec<ResourceRecord> {
    const OVERHEAD: usize = 14 + 2 + 2 + 4 + 2; // name, type, class, TTL, RDLENGTH
    const OWN: usize = OVERHEAD + 4 + 32; // the DS of the zone, with a SHA-256 digest
    const FIXED: usize = 4; // key tag, algorithm, digest type
    let digests = octets - OWN - 2 * (OVERHEAD + FIXED);
    let mut rrset = h.tld.find_rr_set(LEAF, TYPE_DS).to_vec();
    for (tag, size) in [(1, digests / 2), (2, digests - digests / 2)] {
        let value = format!("{tag} 13 250 {}", "ab".repeat(size));
        rrset.push(record(LEAF, TYPE_DS, &value));
    }
    rrset
}

/// Go `TestSeparateAnswers_LargeRRsetWithoutChecks`, with its counts: what an
/// RRset has beyond the first 64 KiB counts for each answer that carries it,
/// also when no check is made of it: when its signatures were checked before,
/// and when they name no key. An RRset of 64 KiB counts nothing more.
#[test]
fn a_large_rrset_without_checks() {
    // The rest of the walk through the alias, which asks for the DS twice, is
    // 12 checks, and that of the walk up to the DS 5.
    const CASES: [(usize, usize, usize); 3] = [
        (UNIT, 12 + 1, 5 + 1),
        (UNIT + 1, 12 + 2 + 1, 5 + 1),
        (2 * UNIT + 1, 12 + 3 + 2, 5 + 2),
    ];
    let h = build_hierarchy(None);
    let key = fixed_key("test.", "test-ksk", FLAGS_KSK);
    for (octets, again, no_key) in CASES {
        let rrset = ds_rrset_of_size(&h, octets);
        let sig = signed_by(&key, "test.", &rrset);
        let without_key = broken_sig(&sig, &[(FIELD_KEY_TAG, "1")]);
        let answers = [
            (sig, again, Verdict::Secure),
            (without_key, no_key, Verdict::Bogus),
        ];
        for (sig, own, want) in answers {
            let answer = [rrset.clone(), vec![sig]].concat();
            let most = MAX_SIG_CHECKS - own;
            for added in [most, most + 1] {
                let edits = vec![
                    (LEAF, TYPE_DS, replacing(answer.clone())),
                    ("test.", TYPE_DS, with_bad_sigs(TYPE_DS, added)),
                ];
                let v = limit_verifier(&h, edits, CutDiscovery::Label);
                let res = validate(&v, "alias.example.test.", TYPE_A);
                let what = format!("{want:?}, {octets} octets, {added} signatures added");
                if added > most {
                    assert_beyond_limit(&res, &what);
                } else {
                    assert_eq!(res.verdict, want, "{what}");
                    assert_ne!(res.reason_code, Some(ReasonCode::SigCheckLimit), "{what}");
                }
            }
        }
    }
}

/// Go `TestSeparateAnswers_LargeRRsetThatDoesNotEncode`, with its counts: of
/// NSECs with one that does not encode, here with a name of more than 255
/// octets, the ones before it count: they were encoded to find out.
#[test]
fn a_large_rrset_that_does_not_encode() {
    // name, type, class, TTL, RDLENGTH, next name, types
    const OCTETS: usize = 18 + 2 + 2 + 4 + 2 + 255 + 3;
    const REST: usize = 8; // the checks of the rest of the walk
    let h = build_hierarchy(None);
    let label = "x".repeat(63);
    let next = format!("{}.{label}.{label}.{}.", &label[..59], &label[..61]);
    for (units, with_key, no_key) in [(1, 1, 1), (2, 2, 1), (3, 3, 2)] {
        let mut rrset: Vec<ResourceRecord> = (0..units * UNIT / OCTETS)
            .map(|i| record(WWW, TYPE_NSEC, &format!("{i:04}{next} A")))
            .collect();
        let sig = signed_by(&h.leaf_keys[0], LEAF, &rrset);
        let without_key = broken_sig(&sig, &[(FIELD_KEY_TAG, "1")]);
        rrset.push(record(WWW, TYPE_NSEC, &format!("{} A", "a.".repeat(128))));
        for (sig, own) in [(sig, REST + with_key), (without_key, REST + no_key)] {
            let answer = [rrset.clone(), vec![sig]].concat();
            let most = MAX_SIG_CHECKS - own;
            for added in [most, most + 1] {
                let edits = vec![
                    (WWW, TYPE_MX, replacing(answer.clone())),
                    (LEAF, TYPE_DS, with_bad_sigs(TYPE_DS, added)),
                ];
                let v = limit_verifier(&h, edits, CutDiscovery::Label);
                let res = validate(&v, WWW, TYPE_MX);
                let what = format!("{units} times 64 KiB, {added} signatures added");
                if added > most {
                    assert_beyond_limit(&res, &what);
                } else {
                    assert_eq!(res.verdict, Verdict::Indeterminate, "{what}");
                }
            }
        }
    }
}

/// The value of a TXT record with `octets` octets of RDATA.
fn txt_of_size(octets: usize) -> String {
    const MOST: usize = 256; // of one string, with its length
    let strings: Vec<String> = (0..octets)
        .step_by(MOST)
        .map(|at| format!("\"{}\"", "x".repeat(MOST.min(octets - at) - 1)))
        .collect();
    strings.join(" ")
}

/// Go `TestSeparateAnswers_StepsDoNotAddUp`: the NSEC3s of one answer are
/// not tested again at each step after it: one with a salt of its own in
/// each answer costs a hash of the name asked for and of its ancestors, not
/// of every name below as well.
#[test]
fn steps_do_not_add_up() {
    const LABELS: usize = 60;
    let h = build_hierarchy(Some(Nsec3Options::default()));
    let below = |labels: usize| format!("{}nope.example.test.", "a.".repeat(labels));
    let names: Vec<String> = (0..LABELS).map(below).collect();
    let edits = names
        .iter()
        .zip(unsigned_nsec3s(LEAF, LABELS))
        .map(|(name, extra)| (name.as_str(), TYPE_DS, prepending(vec![extra])))
        .collect();
    let v = limit_verifier(&h, edits, CutDiscovery::Label);
    let res = validate(&v, &below(LABELS), TYPE_A);
    assert_eq!(res.verdict, Verdict::SecureNxDomain);
}

/// Answers each query from the next of its authorities.
struct Rotating {
    authorities: Arc<Vec<Authority>>,
    asked: AtomicUsize,
}

impl Resolver for Rotating {
    fn query<'a>(&'a self, name: &'a str, qtype: u16) -> QueryFuture<'a> {
        let asked = self.asked.fetch_add(1, Ordering::Relaxed);
        self.authorities[asked % self.authorities.len()].query(name, qtype)
    }
}

/// Go `TestSeparateAnswers_SignedForEachAnswer`: a server that signs every
/// answer when it is asked gives the same RRsets with other signatures each
/// time. The longest name has the most answers.
#[test]
fn signed_for_each_answer() {
    const AUTHORITIES: i64 = 140; // more than one walk asks
    for denial in &DENIALS[..2] {
        let nsec3 = denial.options().nsec3;
        let h = build_hierarchy(nsec3.clone());
        let signed_at = |i: i64| {
            let opts = Options {
                nsec3: nsec3.clone(),
                ..Options::new(INCEPTION + i, EXPIRATION)
            };
            authority(&h, &sign(&h.leaf_unsigned, LEAF, &h.leaf_keys, &opts))
        };
        let authorities = Arc::new((0..AUTHORITIES).map(signed_at).collect::<Vec<_>>());
        for mode in MODES {
            let anchors = signer::root_anchors(std::slice::from_ref(&h.root_ksk)).expect("anchors");
            let v = Verifier::builder()
                .resolver(Rotating {
                    authorities: Arc::clone(&authorities),
                    asked: AtomicUsize::new(0),
                })
                .trust_anchors(anchors)
                .clock(|| NOW)
                .cut_discovery(mode)
                .build()
                .expect("verifier");
            let res = validate(&v, &longest_name("nope"), TYPE_A);
            assert_eq!(res.verdict, Verdict::SecureNxDomain, "{denial:?} {mode:?}");
        }
    }
}

/// A record of example.test. with an RRSIG over it by the zone.
fn signed_leaf(h: &Hierarchy, owner: &str, rr_type: u16, value: &str) -> Vec<ResourceRecord> {
    let rr = record(owner, rr_type, value);
    let sig = signed_by(&h.leaf_keys[0], LEAF, std::slice::from_ref(&rr));
    vec![rr, sig]
}

/// Go `TestSeparateAnswers_NSECMadeForTheQuery`: a server that makes the
/// denial for each query lists other types in the NSEC of one name,
/// depending on the type asked for.
#[test]
fn an_nsec_made_for_the_query() {
    let h = build_hierarchy(None);
    let nsec = |types: &str| {
        let value = format!("\\000.www.example.test. {types}");
        replacing(signed_leaf(&h, WWW, TYPE_NSEC, &value))
    };
    for mode in MODES {
        let edits = vec![
            (WWW, TYPE_DS, nsec("A MX TXT RRSIG NSEC")),
            (WWW, TYPE_MX, nsec("A TXT RRSIG NSEC CAA")),
        ];
        let res = validate(&limit_verifier(&h, edits, mode), WWW, TYPE_MX);
        assert_eq!(res.verdict, Verdict::SecureNoData, "{mode:?}");
    }
}

/// Go `TestSeparateAnswers_NSECWithoutTypes`: an NSEC may list no types. The
/// signature covers the types that were read, so one that was not is not
/// taken to be absent.
#[test]
fn an_nsec_without_types() {
    const NEXT: &str = "\\000.www.example.test.";
    let h = build_hierarchy(None);
    let with_mx = signed_leaf(&h, WWW, TYPE_NSEC, &format!("{NEXT} MX")).remove(1);
    let unsigned = |value: &str| vec![record(WWW, TYPE_NSEC, value), with_mx.clone()];
    let cases = [
        (
            signed_leaf(&h, WWW, TYPE_NSEC, NEXT),
            Verdict::SecureNoData,
            "none",
        ),
        (unsigned(NEXT), Verdict::Indeterminate, "one left out"),
        (
            unsigned(&format!("{NEXT} NOSUCHTYPE")),
            Verdict::Indeterminate,
            "one not read",
        ),
    ];
    for (answer, want, what) in cases {
        for mode in MODES {
            let edits = vec![(WWW, TYPE_MX, replacing(answer.clone()))];
            let res = validate(&limit_verifier(&h, edits, mode), WWW, TYPE_MX);
            assert_eq!(res.verdict, want, "{what}, {mode:?}");
        }
    }
}

/// Go `TestSeparateAnswers_ChangingCNAME`: a CNAME whose target is chosen
/// for each answer. The one followed is that of the answer to the query.
#[test]
fn a_changing_cname() {
    let h = build_hierarchy(None);
    let qname = "alias.example.test.";
    let to = |target: &str| replacing(signed_leaf(&h, qname, TYPE_CNAME, target));
    for mode in MODES {
        let edits = vec![
            (qname, TYPE_DS, to(WWW)),
            (qname, TYPE_A, to("ns1.example.test.")),
        ];
        let res = validate(&limit_verifier(&h, edits, mode), qname, TYPE_A);
        assert_eq!(with_values(&res), "secure 192.0.2.1", "{mode:?}");
    }
}

/// Go `TestSeparateAnswers_ChangingSOA`: the SOA of a zone that was updated
/// between two answers.
#[test]
fn a_changing_soa() {
    let h = build_hierarchy(None);
    let value = "ns1.example.test. hostmaster.example.test. 2 7200 3600 1209600 300";
    let soa = signed_leaf(&h, LEAF, TYPE_SOA, value);
    for mode in MODES {
        let soa = soa.clone();
        let updated: Edit = Box::new(move |records, _| {
            let others = records.into_iter().filter(|rr| rr.label != LEAF);
            soa.iter().cloned().chain(others).collect()
        });
        let v = limit_verifier(&h, vec![(WWW, TYPE_MX, updated)], mode);
        let res = validate(&v, WWW, TYPE_MX);
        assert_eq!(res.verdict, Verdict::SecureNoData, "{mode:?}");
        assert!(res.negative_soa.is_some(), "{mode:?}: no SOA");
    }
}

/// Changes the records of an answer.
type Change = fn(Vec<ResourceRecord>) -> Vec<ResourceRecord>;

const ADD_KEY: Change = |mut records| {
    records.push(fixed_key(LEAF, "added-key", FLAGS_KSK).dnskey_record(3600));
    records
};

const ADD_DS: Change = |mut records| {
    let value = format!("1 13 2 {}", "ab".repeat(32));
    records.push(record(LEAF, TYPE_DS, &value));
    records
};

const WITHOUT_LAST_KEY: Change = |mut records| {
    let last = records.iter().rposition(|rr| rr.rr_type == TYPE_DNSKEY);
    records.remove(last.expect("a DNSKEY"));
    records
};

const IN_CLASS_CH: Change = |mut records| {
    for rr in &mut records {
        rr.class = 3;
    }
    records
};

const REVERSED: Change = |records| records.into_iter().rev().collect();

const TWICE: Change = |records| [records.clone(), records].concat();

/// Go `TestSeparateAnswers_RRSIGWithAnotherRRset`: the outcome of a check is
/// kept for the RRset it was made of. The alias is in the zone of its target,
/// so its answers are asked for twice; the second time the RRSIGs that
/// verified come with another RRset.
#[test]
fn an_rrsig_that_verified_with_another_rrset() {
    let h = build_hierarchy(None);
    let bogus = [
        ("a DNSKEY added", TYPE_DNSKEY, ADD_KEY),
        ("a DNSKEY left out", TYPE_DNSKEY, WITHOUT_LAST_KEY),
        ("the DNSKEYs in another class", TYPE_DNSKEY, IN_CLASS_CH),
        ("a DS added", TYPE_DS, ADD_DS),
        ("the DS in another class", TYPE_DS, IN_CLASS_CH),
    ];
    let same_rrset = [
        ("the DNSKEYs in another order", TYPE_DNSKEY, REVERSED),
        ("the DNSKEYs twice", TYPE_DNSKEY, TWICE),
        ("the DS twice", TYPE_DS, TWICE),
    ];
    let cases = (bogus.map(|c| (c, Verdict::Bogus)).into_iter())
        .chain(same_rrset.map(|c| (c, Verdict::Secure)));
    for ((what, rr_type, change), want) in cases {
        let changed = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&changed);
        let second: Edit = Box::new(move |records, asked| {
            if asked == 0 {
                return records;
            }
            count.fetch_add(1, Ordering::Relaxed);
            change(records)
        });
        let v = limit_verifier(&h, vec![(LEAF, rr_type, second)], CutDiscovery::Label);
        let res = validate(&v, "alias.example.test.", TYPE_A);
        assert_eq!(res.verdict, want, "{what}");
        assert!(changed.load(Ordering::Relaxed) > 0, "{what}: not asked");
    }
}

/// Go `TestSeparateAnswers_ChangingDNSKEYs`: the DNSKEYs at an apex are
/// those the walk verified, with the signatures that came with them, also
/// when the answer to the query has others.
#[test]
fn changing_dnskeys() {
    let h = build_hierarchy(None);
    let added = fixed_key(LEAF, "added-key", FLAGS_KSK).dnskey_record(3600);
    let ksk = fixed_key(LEAF, "example-ksk", FLAGS_KSK);
    let later: Edit = Box::new(move |records, asked| {
        if asked == 0 {
            return records;
        }
        let mut rrset = of_type(&records, TYPE_DNSKEY);
        rrset.push(added.clone());
        rrset.push(signed_by(&ksk, LEAF, &rrset));
        rrset
    });
    let v = limit_verifier(&h, vec![(LEAF, TYPE_DNSKEY, later)], CutDiscovery::Label);
    let res = validate(&v, LEAF, TYPE_DNSKEY);
    assert_eq!(res.verdict, Verdict::Secure);
    let answered = res.answer.map(|a| a.records.len());
    assert_eq!(answered, Some(h.leaf_keys.len()));
}
