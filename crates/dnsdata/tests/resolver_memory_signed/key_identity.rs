//! dnsdata-go `resolver/memory/key_identity_test.go`.
//!
//! What the verifier uses must be what it verified: the keys of the
//! DNSKEY RRset that chained to the DS, the records of the RRset whose
//! signature was checked. These tests add records under other spellings
//! of a name, and answers that change between two queries, and allow only
//! the outcome of the authority's own answers or a rejected one.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use super::denial_helpers::*;
use super::*;
use dnsdata::dnssec::{Rrsig, Zone as SignedRecords};
use dnsdata::types::{CLASS_IN, TYPE_DNSKEY, TYPE_DS};
use dnsdata::verifier::{CutDiscovery, QueryFuture, Resolver};
use dnsdata::wire::domain_name_to_wire;

const ZONE: &str = "ks.test.";
const CHILD: &str = "a.ks.test.";
const TTL: u32 = 3600;
const CLASS_CHAOS: u16 = 3;
const FORGED_A: &str = "203.0.113.66";

/// The hierarchy . → test. → ks.test. → a.ks.test., each zone signed by
/// one key.
fn build_identity_zones(denial: Denial) -> SignedTest {
    let opts = denial.options();
    let root_ksk = fixed_key(".", "root-ksk", FLAGS_KSK);
    let tld_ksk = fixed_key("test.", "identity-test-ksk", FLAGS_KSK);
    let zone_ksk = fixed_key(ZONE, "identity-zone-ksk", FLAGS_KSK);
    let child_ksk = fixed_key(CHILD, "identity-child-ksk", FLAGS_KSK);
    let signed = |text: String, apex: &str, k: &Key| {
        sign(&read_zone(&text), apex, std::slice::from_ref(k), &opts)
    };
    let root = format!(
        ". 86400 SOA a.root.test. hostmaster.root.test. 1 1800 900 604800 86400
. 86400 NS a.root.test.
test. 86400 NS ns.test.
test. 86400 DS {}
",
        ds(&tld_ksk)
    );
    let tld = format!(
        "$ORIGIN test.
$TTL 3600
@ SOA ns.test. hostmaster.test. 1 7200 3600 1209600 300
@ NS ns.test.
ns A 192.0.2.53
ks NS ns.ks.test.
ks DS {}
ns.ks A 192.0.2.54
",
        ds(&zone_ksk)
    );
    let zone = format!(
        "$ORIGIN ks.test.
$TTL 3600
@ SOA ns.ks.test. hostmaster.ks.test. 1 7200 3600 1209600 300
@ NS ns.ks.test.
ns A 192.0.2.54
real A 192.0.2.30
alias CNAME real.ks.test.
d DNAME a.ks.test.
a NS ns.a.ks.test.
a DS {}
ns.a A 192.0.2.55
",
        ds(&child_ksk)
    );
    let child = "$ORIGIN a.ks.test.
$TTL 3600
@ SOA ns.a.ks.test. hostmaster.a.ks.test. 1 7200 3600 1209600 300
@ NS ns.a.ks.test.
ns A 192.0.2.55
www A 192.0.2.40
"
    .to_string();
    let tld = signed(tld, "test.", &tld_ksk);
    let auth = Authority::builder()
        .zone(".", &signed(root, ".", &root_ksk))
        .zone("test.", &tld)
        .zone(ZONE, &signed(zone, ZONE, &zone_ksk))
        .zone(CHILD, &signed(child, CHILD, &child_ksk))
        .build()
        .expect("authority");
    SignedTest {
        auth: Arc::new(auth),
        tld,
        root_ksk,
        sigs_per_rrset: 1,
    }
}

/// Other ways to write `name`, and names that only a Unicode case mapping
/// takes for it.
fn spellings(name: &str) -> Vec<(&'static str, String)> {
    let capital = name[..1].to_uppercase() + &name[1..];
    vec![
        ("same", name.to_string()),
        ("upper case", name.to_uppercase()),
        ("one capital", capital),
        ("no final dot", name[..name.len() - 1].to_string()),
        ("decimal escape", name.replacen('s', "\\115", 1)),
        ("capital escape", name.replacen('s', "\\083", 1)),
        ("letter escape", name.replacen('s', "\\s", 1)),
        ("empty label", format!("{name}.")),
        ("Kelvin sign", name.replacen('k', "\u{212a}", 1)),
        ("long s", name.replacen('s', "\u{17f}", 1)),
        ("surrounding space", format!(" {name}")),
    ]
}

pub fn record(owner: &str, rr_type: u16, value: &str) -> ResourceRecord {
    ResourceRecord::new(owner, TTL, CLASS_IN, rr_type, value)
}

pub fn relabel(rr: &ResourceRecord, owner: &str) -> ResourceRecord {
    ResourceRecord::new(owner, rr.ttl, rr.class, rr.rr_type, rr.value.clone())
}

/// Whether an RRSIG value can name `signer`: it has a wire form, and no
/// white space in front.
fn can_sign_as(signer: &str) -> bool {
    !signer.starts_with(' ') && domain_name_to_wire(signer).is_ok()
}

/// A key of no zone.
fn outsider() -> Key {
    fixed_key(ZONE, "identity-outsider", FLAGS_KSK)
}

/// The outsider's DNSKEY record, owned by `owner`.
fn outsider_at(owner: &str) -> ResourceRecord {
    relabel(&outsider().dnskey_record(TTL), owner)
}

/// An RRSIG over `rrset` by the outsider's key, naming `signer`.
fn signed_as(signer: &str, rrset: &[ResourceRecord]) -> ResourceRecord {
    signed_by(&outsider(), signer, rrset)
}

/// An RRSIG over `rrset` by `key`, naming `signer`.
pub fn signed_by(key: &Key, signer: &str, rrset: &[ResourceRecord]) -> ResourceRecord {
    let (owner, rr_type) = (rrset[0].label.as_str(), rrset[0].rr_type);
    let mut records = SignedRecords::with_registry(registry());
    for rr in rrset {
        records.add_rr(relabel(rr, owner));
    }
    let unsigned = Rrsig {
        signer: signer.to_string(),
        ..Rrsig::new(owner, TTL, rr_type, INCEPTION, EXPIRATION, &key.dnskey())
    };
    let digest = records
        .create_digest_target(&unsigned, owner, rr_type)
        .expect("digest")
        .expect("RRset");
    let sig = Rrsig {
        signature: key.sign(&digest).expect("signature"),
        ..unsigned
    };
    record(owner, TYPE_RRSIG, &sig.value_string())
}

pub type Edit = Box<dyn Fn(Vec<ResourceRecord>, usize) -> Vec<ResourceRecord> + Send + Sync>;

/// Passes the authority's answers to some questions through an edit, which
/// gets the records and how many times the question was asked before.
pub struct Edited {
    auth: Arc<Authority>,
    edits: Vec<(String, u16, Edit)>,
    asked: Mutex<HashMap<(String, u16), usize>>,
}

impl Edited {
    pub fn new(auth: &Arc<Authority>, edits: Vec<(&str, u16, Edit)>) -> Self {
        let edits = edits.into_iter().map(|(n, t, e)| (n.to_string(), t, e));
        Self {
            auth: Arc::clone(auth),
            edits: edits.collect(),
            asked: Mutex::default(),
        }
    }
}

impl Resolver for Edited {
    fn query<'a>(&'a self, name: &'a str, qtype: u16) -> QueryFuture<'a> {
        let mut resp = self.auth.respond(name, qtype);
        let mut counts = self.asked.lock().expect("lock");
        let asked = counts.entry((name.to_string(), qtype)).or_default();
        if let Some((_, _, edit)) = self.edits.iter().find(|(n, t, _)| n == name && *t == qtype) {
            resp.rcode = 0;
            resp.records = edit(resp.records, *asked);
        }
        *asked += 1;
        Box::pin(std::future::ready(Ok(resp)))
    }
}

fn adding(extra: Vec<ResourceRecord>) -> Edit {
    Box::new(move |records, _| [records, extra.clone()].concat())
}

pub fn replacing(records: Vec<ResourceRecord>) -> Edit {
    Box::new(move |_, _| records.clone())
}

pub fn of_type(records: &[ResourceRecord], rr_type: u16) -> Vec<ResourceRecord> {
    let kept = records.iter().filter(|rr| rr.rr_type == rr_type);
    kept.cloned().collect()
}

/// [`outcome`] with the data of a Secure answer.
pub fn with_values(res: &ValidationResult) -> String {
    let records = res.answer.iter().flat_map(|a| &a.records);
    records.fold(outcome(res), |out, rr| format!("{out} {}", rr.value))
}

fn run_edited(
    w: &SignedTest,
    mode: CutDiscovery,
    edits: Vec<(&str, u16, Edit)>,
    (qname, qtype): (&str, u16),
) -> ValidationResult {
    w.validate(Edited::new(&w.auth, edits), mode, qname, qtype)
}

/// Fails unless the outcome of `question` against the rewritten answers is
/// the authority's own or a rejected one.
fn assert_honest_or_rejected(
    w: &SignedTest,
    what: &str,
    edits: &dyn Fn() -> Vec<(&'static str, u16, Edit)>,
    question: (&str, u16),
) {
    for mode in MODES {
        let want = with_values(&w.validate(w.honest(), mode, question.0, question.1));
        let got = with_values(&run_edited(w, mode, edits(), question));
        assert!(
            got == want || is_rejected(&got),
            "{what}, {mode:?}: {question:?} = {got}, want {want} or a rejected outcome"
        );
    }
}

/// A DNSKEY added to a zone's DNSKEY answer, under any spelling of the
/// zone's name, is not a key of the zone.
#[test]
fn an_added_key_is_not_used() {
    let w = build_identity_zones(Denial::Nsec);
    type Forged = (&'static str, &'static str, u16, ResourceRecord);
    let forged: [Forged; 5] = [
        (
            "real.ks.test.",
            "real.ks.test.",
            TYPE_A,
            record("real.ks.test.", TYPE_A, FORGED_A),
        ),
        (
            "alias.ks.test.",
            "alias.ks.test.",
            TYPE_A,
            record("alias.ks.test.", TYPE_CNAME, "www.a.ks.test."),
        ),
        (
            "real.d.ks.test.",
            "real.d.ks.test.",
            TYPE_A,
            record("d.ks.test.", TYPE_DNAME, "ks.test."),
        ),
        (
            "real.ks.test.",
            "real.ks.test.",
            TYPE_A,
            record(ZONE, TYPE_NSEC, "zz.ks.test. NS SOA RRSIG NSEC DNSKEY"),
        ),
        (
            "www.a.ks.test.",
            CHILD,
            TYPE_DS,
            record(CHILD, TYPE_NSEC, "zz.ks.test. NS RRSIG NSEC"),
        ),
    ];
    for (spelling, owner) in spellings(ZONE) {
        for signer in [owner.as_str(), ZONE] {
            if !can_sign_as(signer) {
                continue;
            }
            for (qname, at, rr_type, rr) in &forged {
                let answer = vec![rr.clone(), signed_as(signer, std::slice::from_ref(rr))];
                let edits = || {
                    vec![
                        (ZONE, TYPE_DNSKEY, adding(vec![outsider_at(&owner)])),
                        (*at, *rr_type, replacing(answer.clone())),
                    ]
                };
                let what = format!("{spelling}, type {}, signer {signer}", rr.rr_type);
                assert_honest_or_rejected(&w, &what, &edits, (qname, TYPE_A));
            }
        }
    }
}

/// A DS for the added key, itself added to the parent's DS answer, does
/// not authenticate it, neither for data nor as the signer of the zone's
/// DNSKEY RRset.
#[test]
fn an_added_ds_is_not_used() {
    let w = build_identity_zones(Denial::Nsec);
    let a = record("real.ks.test.", TYPE_A, FORGED_A);
    for (spelling, owner) in spellings(ZONE) {
        if !can_sign_as(&owner) {
            continue;
        }
        let edits = || {
            let owner = owner.clone();
            let add_keys: Edit = Box::new(move |records, _| {
                let plain = outsider_at(ZONE);
                let mut rrset = of_type(&records, TYPE_DNSKEY);
                rrset.push(plain.clone());
                let sig = signed_as(&owner, &rrset);
                [records, vec![plain, outsider_at(&owner), sig]].concat()
            });
            vec![
                (
                    ZONE,
                    TYPE_DS,
                    adding(vec![record(
                        &spelled_ds_owner(spelling),
                        TYPE_DS,
                        &ds(&outsider()),
                    )]),
                ),
                (ZONE, TYPE_DNSKEY, add_keys),
                (
                    "real.ks.test.",
                    TYPE_A,
                    replacing(vec![a.clone(), signed_as(ZONE, std::slice::from_ref(&a))]),
                ),
            ]
        };
        assert_honest_or_rejected(&w, spelling, &edits, ("real.ks.test.", TYPE_A));
    }
}

/// The zone's name in the spelling called `spelling`.
fn spelled_ds_owner(spelling: &str) -> String {
    let found = spellings(ZONE).into_iter().find(|(s, _)| *s == spelling);
    found.expect("spelling").1
}

/// The DNSKEY RRset of a zone's apex is asked for once as the zone's keys
/// and once more as the answer. A key that only the later answer holds
/// signs nothing.
#[test]
fn a_key_only_the_later_answer_holds_is_not_used() {
    let w = build_identity_zones(Denial::Nsec);
    for name in [".", "test.", ZONE] {
        let edits = || {
            let later: Edit = Box::new(move |records, asked| {
                if asked == 0 {
                    return records;
                }
                let mut rrset = of_type(&records, TYPE_DNSKEY);
                rrset.push(outsider_at(name));
                rrset.push(signed_as(name, &rrset));
                rrset
            });
            vec![(name, TYPE_DNSKEY, later)]
        };
        assert_honest_or_rejected(&w, "later answer", &edits, (name, TYPE_DNSKEY));
    }
}

/// The name an alias leads to is the one in the RDATA its RRSIG covers,
/// not other text in the value.
#[test]
fn the_alias_target_is_the_signed_one() {
    let w = build_identity_zones(Denial::Nsec);
    for (qname, rr_type) in [
        ("alias.ks.test.", TYPE_CNAME),
        ("www.d.ks.test.", TYPE_DNAME),
    ] {
        for tail in [" x.a.ks.test.", "\tx.a.ks.test.", "\u{a0}x.a.ks.test."] {
            let edits = || {
                let edit: Edit = Box::new(move |records, _| {
                    let with_tail = |rr: ResourceRecord| match rr.rr_type == rr_type {
                        true => record(&rr.label, rr_type, &format!("{}{tail}", rr.value)),
                        false => rr,
                    };
                    records.into_iter().map(with_tail).collect()
                });
                vec![(qname, TYPE_A, edit)]
            };
            assert_honest_or_rejected(&w, &format!("value + {tail:?}"), &edits, (qname, TYPE_A));
        }
    }
}

/// The class is part of what an RRSIG covers: a record of a signed RRset
/// sent in another class is not answered as verified.
#[test]
fn a_record_of_another_class_is_not_answered() {
    let w = build_identity_zones(Denial::Nsec);
    let question = ("real.ks.test.", TYPE_A);
    for mode in MODES {
        let other = ResourceRecord::new(question.0, TTL, CLASS_CHAOS, TYPE_A, "192.0.2.30");
        let edits = vec![(question.0, TYPE_A, adding(vec![other]))];
        let res = run_edited(&w, mode, edits, question);
        let classes = res
            .answer
            .iter()
            .flat_map(|a| &a.records)
            .map(|rr| rr.class);
        assert!(
            classes.into_iter().all(|c| c == CLASS_IN),
            "{mode:?}: a record of another class is part of a {} answer",
            res.verdict.as_str()
        );
    }
}

/// A record added to a signed RRset under another spelling of its owner,
/// with the RRset's own RRSIG copied there, is neither answered nor taken
/// as a denial.
fn check_added_records(denial: Denial) {
    let w = build_identity_zones(denial);
    for (qname, qtype, rr_type, value) in [
        ("real.ks.test.", TYPE_A, TYPE_A, FORGED_A),
        ("alias.ks.test.", TYPE_A, TYPE_CNAME, "ns.ks.test."),
        ("www.d.ks.test.", TYPE_A, TYPE_DNAME, "ks.test."),
        (
            "real.ks.test.",
            TYPE_MX,
            TYPE_NSEC,
            "zz.ks.test. A RRSIG NSEC",
        ),
        (
            "nope.ks.test.",
            TYPE_A,
            TYPE_NSEC,
            "zz.ks.test. A RRSIG NSEC",
        ),
    ] {
        let own = w.auth.respond(qname, qtype).records;
        for rr in of_type(&own, rr_type) {
            for (spelling, owner) in spellings(&rr.label) {
                let mut extra = vec![record(&owner, rr_type, value)];
                if owner != rr.label {
                    let sigs = of_type(&own, TYPE_RRSIG);
                    let at_owner = sigs.iter().filter(|sig| sig.label == rr.label);
                    extra.extend(at_owner.map(|sig| relabel(sig, &owner)));
                }
                let edits = || {
                    let extra = extra.clone();
                    let edit: Edit = Box::new(move |records, _| [extra.clone(), records].concat());
                    vec![(qname, qtype, edit)]
                };
                let what = format!("{denial:?} {spelling}");
                assert_honest_or_rejected(&w, &what, &edits, (qname, qtype));
            }
        }
    }
}

#[test]
fn records_added_to_an_rrset_are_not_used() {
    check_added_records(Denial::Nsec);
}

#[test]
fn records_added_to_an_rrset_are_not_used_with_nsec3() {
    check_added_records(Denial::Nsec3);
}

/// Answers as the authority does, with every other record's owner name in
/// upper case.
struct MixedCase(Arc<Authority>);

impl Resolver for MixedCase {
    fn query<'a>(&'a self, name: &'a str, qtype: u16) -> QueryFuture<'a> {
        let mut resp = self.0.respond(name, qtype);
        for rr in resp.records.iter_mut().step_by(2) {
            *rr = relabel(rr, &rr.label.to_uppercase());
        }
        Box::pin(std::future::ready(Ok(resp)))
    }
}

/// An answer whose owner names are spelled in mixed case, within one RRset
/// too, as a server may send it, validates as the lower-case one does.
fn check_mixed_case(denial: Denial) {
    let w = build_identity_zones(denial);
    for (qname, qtype) in [
        ("real.ks.test.", TYPE_A),
        ("alias.ks.test.", TYPE_A),
        ("www.d.ks.test.", TYPE_A),
        ("www.a.ks.test.", TYPE_A),
        ("real.ks.test.", TYPE_MX),
        ("nope.ks.test.", TYPE_A),
        (ZONE, TYPE_DNSKEY),
        (ZONE, TYPE_SOA),
    ] {
        for mode in MODES {
            let want = with_values(&w.validate(w.honest(), mode, qname, qtype));
            let mixed = MixedCase(Arc::clone(&w.auth));
            let got = with_values(&w.validate(mixed, mode, qname, qtype));
            assert_eq!(got, want, "{denial:?} {mode:?} {qname} {qtype}");
        }
    }
}

#[test]
fn mixed_case_answers_validate() {
    check_mixed_case(Denial::Nsec);
}

#[test]
fn mixed_case_answers_validate_with_nsec3() {
    check_mixed_case(Denial::Nsec3);
}

#[test]
fn mixed_case_answers_validate_with_opt_out() {
    check_mixed_case(Denial::OptOut);
}
