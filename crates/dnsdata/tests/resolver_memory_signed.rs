//! dnsdata-go `resolver/memory` tests that sign their zones at run time
//! (`hierarchy_test.go`, `memory_test.go`, `alias_test.go`): the NSEC3
//! and opt-out hierarchies, the alias leaf, a short-lived signature, and
//! a signed zone printed and read back. The NSEC cases over the shared
//! vectors are in `resolver_memory.rs`.
//!
//! The hierarchy is built as Go builds it: the same fixed P-256 keys (a
//! BIND private key whose scalar is SHA-256 of a seed), the same zone
//! texts, signed with `dnssec::signer`.

mod common;

use common::read_testdata;
use common::signed::{base64, block_on};
use dnsdata::dnssec::signer::{
    self, DIGEST_SHA256, FLAGS_KSK, FLAGS_ZSK, Key, Nsec3Options, Options,
};
use dnsdata::resolver::memory::Authority;
use dnsdata::types::{
    TYPE_A, TYPE_CNAME, TYPE_DNAME, TYPE_MX, TYPE_NSEC, TYPE_RRSIG, TYPE_SOA, TYPE_TXT,
};
use dnsdata::verifier::{AliasType, Evidence, ReasonCode, ValidationResult, Verdict, Verifier};
use dnsdata::zone::{Registry, ResourceRecord, Zone};
use sha2::{Digest, Sha256};

/// Numbers a field cannot hold (`answer_signed_test.go`).
#[path = "resolver_memory_signed/answer_numbers.rs"]
mod answer_numbers;
/// dnsdata-go `answer_signed_test.go`, over a hierarchy of its own.
#[path = "resolver_memory_signed/answer_signed.rs"]
mod answer_signed;
/// dnsdata-go `cut_discovery_test.go` (UP-026), over the hierarchy below.
#[path = "resolver_memory_signed/cut_discovery.rs"]
mod cut_discovery;
/// What an NSEC expanded from a wildcard proves (`denial_proof_test.go`).
#[path = "resolver_memory_signed/denial_expanded.rs"]
mod denial_expanded;
/// dnsdata-go `denial_forged_test.go`.
#[path = "resolver_memory_signed/denial_forged.rs"]
mod denial_forged;
/// Fixtures of the `denial_*` and `wildcard_proof` modules.
#[path = "resolver_memory_signed/denial_helpers.rs"]
mod denial_helpers;
/// What an Opt-Out NSEC3 proves (`denial_proof_test.go`).
#[path = "resolver_memory_signed/denial_opt_out.rs"]
mod denial_opt_out;
/// dnsdata-go `denial_proof_test.go`, over a hierarchy of its own.
#[path = "resolver_memory_signed/denial_proof.rs"]
mod denial_proof;
/// What a type bitmap says about QTYPE * (`denial_proof_test.go`).
#[path = "resolver_memory_signed/denial_qtype.rs"]
mod denial_qtype;
/// dnsdata-go `key_identity_test.go`, over a hierarchy of its own.
#[path = "resolver_memory_signed/key_identity.rs"]
mod key_identity;
/// dnsdata-go `nsec3_hash_limit_test.go`, over the hierarchy below.
#[path = "resolver_memory_signed/nsec3_hash_limit.rs"]
mod nsec3_hash_limit;
/// dnsdata-go `nsec3_iterations_test.go`, over the hierarchy below.
#[path = "resolver_memory_signed/nsec3_iterations.rs"]
mod nsec3_iterations;
/// Queries about the name itself (`query_type_test.go`).
#[path = "resolver_memory_signed/query_type.rs"]
mod query_type;
/// dnsdata-go `separate_answers_test.go`, over the hierarchy below.
#[path = "resolver_memory_signed/separate_answers.rs"]
mod separate_answers;
/// dnsdata-go `sig_check_limit_test.go`, over the hierarchy below.
#[path = "resolver_memory_signed/sig_check_limit.rs"]
mod sig_check_limit;
/// dnsdata-go `signer_containment_test.go`, over a hierarchy of its own.
#[path = "resolver_memory_signed/signer_containment.rs"]
mod signer_containment;
/// dnsdata-go `verified_signatures_test.go`, over the hierarchy below.
#[path = "resolver_memory_signed/verified_signatures.rs"]
mod verified_signatures;
/// dnsdata-go `wildcard_ds_test.go`, over a hierarchy of its own.
#[path = "resolver_memory_signed/wildcard_ds.rs"]
mod wildcard_ds;
/// dnsdata-go `wildcard_proof_test.go`, over a hierarchy of its own.
#[path = "resolver_memory_signed/wildcard_proof.rs"]
mod wildcard_proof;

/// 2026-01-01Z, 2036-01-01Z and 2026-06-01Z, Unix seconds.
const INCEPTION: i64 = 1_767_225_600;
const EXPIRATION: i64 = 2_082_758_400;
const NOW: i64 = 1_780_272_000;
const ONE_DAY: i64 = 86_400;
const TYPE_PRIVATE: u16 = 65400;

const LEAF_TEXT: &str = r#"$ORIGIN example.test.
$TTL 3600
@      SOA ns1.example.test. hostmaster.example.test. 1 7200 3600 1209600 300
@      NS  ns1.example.test.
ns1    A   192.0.2.1
www    A   192.0.2.10
www    TXT "hello"
key    TYPE65400 \# 35 030101000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
*.wild A   192.0.2.20
*.wc   CNAME www.example.test.
*.wcw  CNAME y.wild.example.test.
alias  CNAME www.example.test.
toroot CNAME .
dn     DNAME .
"#;

/// example.test. with a wildcard CNAME and a DNAME (Go `aliasLeafText`).
const ALIAS_LEAF_TEXT: &str = r#"$ORIGIN example.test.
$TTL 3600
@        SOA   ns1.example.test. hostmaster.example.test. 1 7200 3600 1209600 300
@        NS    ns1.example.test.
ns1      A     192.0.2.1
www      A     192.0.2.10
www      TXT   "hello"
*.wc     CNAME www.example.test.
old      DNAME new.example.test.
www.new  TXT   "moved"
"#;

fn registry() -> Registry {
    let mut reg = Registry::with_zone_handlers();
    reg.register_dnssec_handlers();
    reg
}

fn read_zone(text: &str) -> Zone {
    let mut z = Zone::new();
    z.read_string_strict(text, &registry())
        .unwrap_or_else(|e| panic!("read_string_strict: {e}"));
    z
}

/// A BIND private-key file for the P-256 key whose scalar is SHA-256 of
/// `seed` (Go `bindPrivateText`).
fn bind_private_text(seed: &str) -> String {
    let d = Sha256::digest(seed.as_bytes());
    format!(
        "Private-key-format: v1.3\nAlgorithm: 13 (ECDSAP256SHA256)\nPrivateKey: {}\n",
        base64(&d)
    )
}

fn fixed_key(owner: &str, seed: &str, flags: u16) -> Key {
    signer::parse_bind_private(owner, flags, bind_private_text(seed).as_bytes())
        .unwrap_or_else(|e| panic!("key {seed}: {e}"))
}

/// The seeds name the key files of the shared vectors, so the hierarchy
/// here has the vectors' keys.
#[test]
fn fixed_keys_are_the_vector_keys() {
    for seed in ["root-ksk", "test-ksk", "example-ksk", "example-zsk"] {
        let file = read_testdata(&format!("signed/keys/{seed}.private"));
        let from_file = signer::parse_bind_private("x.", FLAGS_ZSK, file.as_bytes()).expect("file");
        let derived = fixed_key("x.", seed, FLAGS_ZSK);
        assert_eq!(from_file.public_key(), derived.public_key(), "{seed}");
    }
}

fn ds(k: &Key) -> String {
    k.ds(DIGEST_SHA256).expect("DS")
}

fn sign(z: &Zone, apex: &str, keys: &[Key], opts: &Options) -> Zone {
    signer::sign_zone(z, apex, keys, opts).unwrap_or_else(|e| panic!("sign_zone({apex}): {e}"))
}

fn options(nsec3: Option<Nsec3Options>) -> Options {
    Options {
        nsec3,
        ..Options::new(INCEPTION, EXPIRATION)
    }
}

/// A signed fake root, `test.` and `example.test.` (Go `hierarchy`).
struct Hierarchy {
    root: Zone,
    tld: Zone,
    leaf: Zone,
    root_ksk: Key,
    leaf_keys: Vec<Key>,
    leaf_unsigned: Zone,
}

/// Go `buildHierarchyWith`: every zone signed with an NSEC3 chain of
/// `nsec3`, or with NSEC when it is `None`.
fn build_hierarchy(nsec3: Option<Nsec3Options>) -> Hierarchy {
    let opts = options(nsec3);
    let root_ksk = fixed_key(".", "root-ksk", FLAGS_KSK);
    let tld_ksk = fixed_key("test.", "test-ksk", FLAGS_KSK);
    let leaf_ksk = fixed_key("example.test.", "example-ksk", FLAGS_KSK);
    let leaf_zsk = fixed_key("example.test.", "example-zsk", FLAGS_ZSK);
    let root = read_zone(&format!(
        ". 86400 SOA a.root.test. hostmaster.root.test. 1 1800 900 604800 86400
. 86400 NS a.root.test.
test. 86400 NS ns.test.
test. 86400 DS {}
",
        ds(&tld_ksk)
    ));
    let tld = read_zone(&format!(
        "$ORIGIN test.
$TTL 3600
@ SOA ns.test. hostmaster.test. 1 7200 3600 1209600 300
@ NS ns.test.
ns A 192.0.2.53
example NS ns1.example.test.
example DS {}
insecure NS ns.insecure.test.
ns.insecure A 192.0.2.54
",
        ds(&leaf_ksk)
    ));
    let leaf_unsigned = read_zone(LEAF_TEXT);
    let leaf_keys = vec![leaf_ksk, leaf_zsk];
    Hierarchy {
        root: sign(&root, ".", std::slice::from_ref(&root_ksk), &opts),
        tld: sign(&tld, "test.", &[tld_ksk], &opts),
        leaf: sign(&leaf_unsigned, "example.test.", &leaf_keys, &opts),
        root_ksk,
        leaf_keys,
        leaf_unsigned,
    }
}

fn authority(h: &Hierarchy, leaf: &Zone) -> Authority {
    Authority::builder()
        .zone(".", &h.root)
        .zone("test.", &h.tld)
        .zone("example.test.", leaf)
        .build()
        .expect("authority")
}

fn verifier(h: &Hierarchy, leaf: &Zone, now: i64) -> Verifier {
    let anchors = signer::root_anchors(std::slice::from_ref(&h.root_ksk)).expect("anchors");
    Verifier::builder()
        .resolver(authority(h, leaf))
        .trust_anchors(anchors)
        .clock(move || now)
        .build()
        .expect("verifier")
}

fn validate(v: &Verifier, qname: &str, qtype: u16) -> ValidationResult {
    block_on(v.validate(qname, qtype)).unwrap_or_else(|e| panic!("validate {qname}: {e}"))
}

/// Go `verdictCases`: (name, qname, qtype, verdict).
const VERDICT_CASES: [(&str, &str, u16, Verdict); 14] = [
    (
        "positive answer",
        "www.example.test.",
        TYPE_A,
        Verdict::Secure,
    ),
    ("apex answer", "example.test.", TYPE_SOA, Verdict::Secure),
    (
        "type without a mnemonic",
        "key.example.test.",
        TYPE_PRIVATE,
        Verdict::Secure,
    ),
    (
        "name does not exist",
        "nope.example.test.",
        TYPE_A,
        Verdict::SecureNxDomain,
    ),
    (
        "name does not exist in the parent",
        "nope.test.",
        TYPE_A,
        Verdict::SecureNxDomain,
    ),
    (
        "type does not exist",
        "www.example.test.",
        TYPE_MX,
        Verdict::SecureNoData,
    ),
    (
        "apex type does not exist",
        "test.",
        TYPE_MX,
        Verdict::SecureNoData,
    ),
    (
        "wildcard expansion",
        "x.wild.example.test.",
        TYPE_A,
        Verdict::Secure,
    ),
    (
        "wildcard without the type",
        "x.wild.example.test.",
        TYPE_TXT,
        Verdict::SecureNoData,
    ),
    (
        "empty non-terminal",
        "wild.example.test.",
        TYPE_A,
        Verdict::SecureNoData,
    ),
    (
        "CNAME followed",
        "alias.example.test.",
        TYPE_A,
        Verdict::Secure,
    ),
    (
        "wildcard CNAME followed",
        "x.wc.example.test.",
        TYPE_A,
        Verdict::Secure,
    ),
    (
        "wildcard CNAME to a wildcard",
        "x.wcw.example.test.",
        TYPE_A,
        Verdict::Secure,
    ),
    (
        "unsigned delegation",
        "www.insecure.test.",
        TYPE_A,
        Verdict::Insecure,
    ),
];

/// Go `checkVerdicts`: `insecure` names the cases whose verdict is
/// Insecure for an opt-out reason instead.
fn check_verdicts(h: &Hierarchy, insecure: &[&str]) {
    let v = verifier(h, &h.leaf, NOW);
    for (name, qname, qtype, want) in VERDICT_CASES {
        let res = validate(&v, qname, qtype);
        let want = if insecure.contains(&name) {
            let reason = &res.insecure_reason;
            assert!(
                reason.contains("opt-out"),
                "{name}: insecure reason {reason:?}"
            );
            Verdict::Insecure
        } else {
            want
        };
        check_insecure_code(name, &res);
        let why = format!("bogus {:?} at {:?}", res.bogus_reason, res.bogus_at);
        assert_eq!(res.verdict, want, "{name}: {why}");
    }
}

/// Go `checkInsecureCode`: an Opt-Out span is `opt-out`, a proven
/// absence of DS (NSEC, or a matching NSEC3) is `no-ds`, and both are
/// `is_no_ds` (UF-019).
fn check_insecure_code(name: &str, res: &ValidationResult) {
    if res.verdict != Verdict::Insecure {
        return;
    }
    let want = if res.insecure_reason.contains("opt-out") {
        ReasonCode::OptOut
    } else {
        ReasonCode::NoDs
    };
    assert_eq!(res.reason_code, Some(want), "{name}: {res:?}");
    assert!(
        res.err().is_some_and(|e| e.is_no_ds()),
        "{name}: err() = {:?}",
        res.err()
    );
}

/// Go `TestHierarchy_Verdicts`, over a hierarchy signed here.
#[test]
fn hierarchy_verdicts_nsec() {
    check_verdicts(&build_hierarchy(None), &[]);
}

/// Go `TestHierarchy_VerdictsNSEC3` (RFC 5155 §7.2 proofs).
#[test]
fn hierarchy_verdicts_nsec3() {
    let salted = Nsec3Options {
        iterations: 3,
        salt: vec![0xab, 0xcd],
        ..Nsec3Options::default()
    };
    for params in [Nsec3Options::default(), salted] {
        check_verdicts(&build_hierarchy(Some(params)), &[]);
    }
}

fn opt_out() -> Nsec3Options {
    Nsec3Options {
        opt_out: true,
        ..Nsec3Options::default()
    }
}

/// Go `TestHierarchy_VerdictsNSEC3OptOut`: a name whose next closer name
/// is only covered by an opt-out NSEC3 may be an insecure delegation, so
/// its denial and a wildcard answer for it are Insecure (RFC 5155 §6,
/// §9.2). Names with a matching NSEC3 stay Secure.
#[test]
fn hierarchy_verdicts_nsec3_opt_out() {
    let insecure = [
        "name does not exist",
        "name does not exist in the parent",
        "wildcard expansion",
        "wildcard without the type",
        "wildcard CNAME followed",
        "wildcard CNAME to a wildcard",
    ];
    check_verdicts(&build_hierarchy(Some(opt_out())), &insecure);
}

/// Go `TestHierarchy_ExpiredSignatureIsBogus`: the leaf signed for one
/// day, validated five months later.
#[test]
fn expired_signature_is_bogus() {
    let h = build_hierarchy(None);
    let opts = Options::new(INCEPTION, INCEPTION + ONE_DAY);
    let expired = sign(&h.leaf_unsigned, "example.test.", &h.leaf_keys, &opts);
    let res = validate(&verifier(&h, &expired, NOW), "www.example.test.", TYPE_A);
    assert_eq!(res.verdict, Verdict::Bogus);
    let inside = validate(
        &verifier(&h, &expired, INCEPTION + 1),
        "www.example.test.",
        TYPE_A,
    );
    assert_eq!(inside.verdict, Verdict::Secure, "{}", inside.bogus_reason);
}

/// Go `TestHierarchy_PrintAndReadBack`: the signed leaf, printed in
/// canonical form and read back, still validates its TYPE65400 RRset.
#[test]
fn print_and_read_back() {
    let h = build_hierarchy(None);
    let text = h.leaf.print_canonical(0, &registry()).expect("print");
    let reread = read_zone(&text);
    let res = validate(
        &verifier(&h, &reread, NOW),
        "key.example.test.",
        TYPE_PRIVATE,
    );
    assert_eq!(res.verdict, Verdict::Secure, "{}", res.bogus_reason);
}

fn alias_leaf(h: &Hierarchy) -> Zone {
    sign(
        &read_zone(ALIAS_LEAF_TEXT),
        "example.test.",
        &h.leaf_keys,
        &options(None),
    )
}

/// The NOERROR response of the alias leaf's authority to (`qname`, `qtype`).
fn query_alias_leaf(h: &Hierarchy, qname: &str, qtype: u16) -> Vec<ResourceRecord> {
    let resp = authority(h, &alias_leaf(h)).respond(qname, qtype);
    assert_eq!(resp.rcode, 0, "{qname}");
    resp.records
}

fn find_rr<'a>(
    records: &'a [ResourceRecord],
    owner: &str,
    rr_type: u16,
) -> Option<&'a ResourceRecord> {
    records
        .iter()
        .find(|rr| rr.label == owner && rr.rr_type == rr_type)
}

/// Go `TestAuthority_WildcardCNAMEForOtherTypes`: a wildcard CNAME is
/// synthesised for a query of any type (RFC 4592 §3.3.3).
#[test]
fn wildcard_cname_for_other_types() {
    let h = build_hierarchy(None);
    let records = query_alias_leaf(&h, "x.sub.wc.example.test.", TYPE_TXT);
    let cname = find_rr(&records, "x.sub.wc.example.test.", TYPE_CNAME).expect("synthesised CNAME");
    assert_eq!(cname.value, "www.example.test.");
    let nsec = find_rr(&records, "*.wc.example.test.", TYPE_NSEC);
    assert!(
        nsec.is_some(),
        "no NSEC proving the next closer name: {records:?}"
    );
}

/// Go `TestAuthority_DNAMECarriesSynthesisedCNAME`: the CNAME synthesised
/// from a DNAME is owned by the query name, unsigned, with the DNAME's TTL
/// (RFC 6672 §5.3.1).
#[test]
fn dname_carries_synthesised_cname() {
    let h = build_hierarchy(None);
    let qname = "www.old.example.test.";
    let records = query_alias_leaf(&h, qname, TYPE_TXT);
    assert!(
        find_rr(&records, "old.example.test.", TYPE_DNAME).is_some(),
        "{records:?}"
    );
    let cname = find_rr(&records, qname, TYPE_CNAME).expect("synthesised CNAME");
    assert_eq!(
        (cname.value.as_str(), cname.ttl),
        ("www.new.example.test.", 3600)
    );
    let signed = find_rr(&records, qname, TYPE_RRSIG);
    assert!(signed.is_none(), "synthesised CNAME is signed: {signed:?}");
}

/// Go `TestHierarchy_AliasVerdicts`.
#[test]
fn alias_verdicts() {
    let h = build_hierarchy(None);
    let v = verifier(&h, &alias_leaf(&h), NOW);
    // The last field is the alias hop's wildcard source ("" for none).
    let cases = [
        (
            "x.sub.wc.example.test.",
            AliasType::Cname,
            "x.sub.wc.example.test.",
            "www.example.test.",
            "*.wc.example.test.",
        ),
        (
            "www.old.example.test.",
            AliasType::Dname,
            "old.example.test.",
            "www.new.example.test.",
            "",
        ),
    ];
    for (qname, alias_type, from, target, wildcard) in cases {
        let res = validate(&v, qname, TYPE_TXT);
        let why = format!("bogus {:?} at {:?}", res.bogus_reason, res.bogus_at);
        assert_eq!(res.verdict, Verdict::Secure, "{qname}: {why}");
        assert_eq!(res.aliases.len(), 1, "{qname}: {:?}", res.aliases);
        let a = &res.aliases[0];
        let got = (a.alias_type, a.from.as_str(), a.target.as_str());
        assert_eq!(got, (alias_type, from, target), "{qname}");
        let mark = a.wildcard.as_ref();
        assert_eq!(mark.map_or("", |w| w.source.as_str()), wildcard, "{qname}");
        assert!(
            mark.is_none_or(|w| !w.proof_reason.is_empty()),
            "{qname}: {mark:?}"
        );
        assert!(res.wildcard.is_none(), "{qname}: {:?}", res.wildcard);
    }
}

/// `z` without its NSEC records and their signatures.
fn without_nsec(z: &Zone) -> Zone {
    let text = z.print_canonical(0, &registry()).expect("print");
    let kept: Vec<&str> = text
        .lines()
        .filter(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            !(f.len() >= 5 && (f[3] == "NSEC" || (f[3] == "RRSIG" && f[4] == "NSEC")))
        })
        .collect();
    read_zone(&(kept.join("\n") + "\n"))
}

/// Go `TestHierarchy_WildcardAliasWithoutProof`: RFC 4035 §5.3.4 applies
/// to an alias record as to a terminal answer, so a CNAME synthesised
/// from a wildcard without the proof that the next closer name does not
/// exist is Bogus and not followed.
#[test]
fn wildcard_alias_without_proof() {
    let h = build_hierarchy(None);
    let v = verifier(&h, &without_nsec(&alias_leaf(&h)), NOW);
    let res = validate(&v, "x.sub.wc.example.test.", TYPE_TXT);
    let got = (res.verdict, res.reason_code.map(|r| r.as_str()));
    assert_eq!(
        got,
        (Verdict::Bogus, Some("wildcard-proof-missing")),
        "{}",
        res.bogus_reason
    );
    assert!(res.aliases.is_empty(), "{:?}", res.aliases);
}

/// Go `TestHierarchy_EvidenceHoldsEachRecordOnce` (UF-011): each evidence
/// list holds a record once, though the walk sees some records twice:
/// again after an alias hop (each hop walks from the root), and in two
/// answers that carry the same NSEC3 (the denials of DS at
/// wild.example.test. and x.wild.example.test.).
#[test]
fn evidence_holds_each_record_once() {
    let h = build_hierarchy(None);
    let aliases = verifier(&h, &alias_leaf(&h), NOW);
    let n3 = build_hierarchy(Some(Nsec3Options::default()));
    let nsec3 = verifier(&n3, &n3.leaf, NOW);
    let cases = [
        (&aliases, "x.sub.wc.example.test.", TYPE_TXT),
        (&aliases, "www.old.example.test.", TYPE_TXT),
        (&nsec3, "x.wild.example.test.", TYPE_A),
    ];
    for (v, qname, qtype) in cases {
        let ev = validate(v, qname, qtype).evidence;
        let keys = ev.dnskeys.get("example.test.").map(Vec::len);
        assert_eq!(keys, Some(2), "{qname}: DNSKEYs of example.test.");
        for (part, lists) in [
            ("dnskeys", &ev.dnskeys),
            ("dses", &ev.dses),
            ("rrsigs", &ev.rrsigs),
        ] {
            for (key, values) in lists {
                let distinct: std::collections::HashSet<_> = values.iter().collect();
                assert_eq!(
                    distinct.len(),
                    values.len(),
                    "{qname}: {part}[{key}] = {values:?}"
                );
            }
        }
    }
}

/// Go `TestHierarchy_EvidenceJSONHasEveryMember` (UF-040): the JSON of the
/// evidence has all three members, `{}` for one that holds nothing.
#[test]
fn evidence_json_has_every_member() {
    let h = build_hierarchy(None);
    let of_root = validate(&verifier(&h, &h.leaf, NOW), ".", TYPE_SOA).evidence;
    assert!(of_root.dses.is_empty() && !of_root.dnskeys.is_empty());
    for (evidence, empty) in [
        (of_root, vec!["dses"]),
        (Evidence::default(), vec!["dnskeys", "dses", "rrsigs"]),
    ] {
        let json = serde_json::to_value(evidence).expect("JSON");
        let members = json.as_object().expect("object");
        assert_eq!(members.len(), 3, "{json}");
        for member in empty {
            assert_eq!(members[member], serde_json::json!({}), "{member}");
        }
    }
}

/// Go `TestHierarchy_EvidenceRRSIGKeyNamesTheCoveredType` (UF-012): an
/// RRSIG in the evidence is keyed by its owner and the type it covers,
/// not by the type of the query whose answer carried it.
#[test]
fn evidence_rrsig_key_names_the_covered_type() {
    let h = build_hierarchy(None);
    let base = verifier(&h, &h.leaf, NOW);
    let n3 = build_hierarchy(Some(Nsec3Options::default()));
    let nsec3 = verifier(&n3, &n3.leaf, NOW);
    let cases = [
        (
            &base,
            "alias.example.test.",
            TYPE_A,
            "alias.example.test./CNAME",
        ),
        (
            &base,
            "www.example.test.",
            TYPE_MX,
            "www.example.test./NSEC",
        ),
        (&base, "www.example.test.", TYPE_A, "www.example.test./NSEC"),
        (&nsec3, "nope.example.test.", TYPE_A, ""),
    ];
    for (v, qname, qtype, want_key) in cases {
        let rrsigs = validate(v, qname, qtype).evidence.rrsigs;
        if !want_key.is_empty() {
            let keys: Vec<_> = rrsigs.keys().collect();
            assert!(
                rrsigs.get(want_key).is_some_and(|v| !v.is_empty()),
                "{qname}/{qtype}: no RRSIGs under {want_key}; keys {keys:?}"
            );
        }
        for (key, values) in &rrsigs {
            let covered = key.split_once('/').map(|(_, t)| t);
            for value in values {
                let first = value.split(' ').next();
                assert_eq!(covered, first, "{qname}/{qtype}: {value:?} under {key:?}");
            }
        }
    }
}

/// Go `TestHierarchy_DNAMEUnderOptOut`: a name below a DNAME is not a
/// zone cut (RFC 6672 §2.4), so an opt-out NSEC3 covering its hash must
/// not prove "no DS" for it. The DNAME hop is followed and the missing
/// target is denied under opt-out: Insecure at the target. Many names are
/// tried because whether the NSEC3 covers a name depends on its hash.
#[test]
fn dname_under_opt_out() {
    const SPARSE_LEAF_TEXT: &str = r#"$ORIGIN example.test.
$TTL 3600
@        SOA   ns1.example.test. hostmaster.example.test. 1 7200 3600 1209600 300
@        NS    ns1.example.test.
ns1      A     192.0.2.1
old      DNAME new.example.test.
www.new  TXT   "moved"
"#;
    let h = build_hierarchy(Some(opt_out()));
    let opts = options(Some(opt_out()));
    let leaf = sign(
        &read_zone(SPARSE_LEAF_TEXT),
        "example.test.",
        &h.leaf_keys,
        &opts,
    );
    let v = verifier(&h, &leaf, NOW);
    for i in 0..32 {
        let qname = format!("n{i}.old.example.test.");
        let target = format!("n{i}.new.example.test.");
        let res = validate(&v, &qname, TYPE_TXT);
        let why = format!(
            "{:?} {:?} at {:?}",
            res.verdict, res.insecure_reason, res.insecure_at
        );
        assert_eq!(res.aliases.len(), 1, "{qname}: {why}");
        let a = &res.aliases[0];
        assert_eq!(
            (a.alias_type, a.target.as_str()),
            (AliasType::Dname, target.as_str()),
            "{qname}"
        );
        assert_eq!(
            (res.verdict, res.insecure_at.as_str()),
            (Verdict::Insecure, target.as_str()),
            "{qname}"
        );
    }
}
