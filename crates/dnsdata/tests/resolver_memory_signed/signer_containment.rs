//! dnsdata-go `resolver/memory/signer_containment_test.go`.
//!
//! A child zone's operator signs data at names outside the child with the
//! child's own key, and sets the RRSIG Labels field so that the owner
//! RFC 4035 §5.3.2 rebuilds is a wildcard above the child: the shape of
//! "Mind the Gap" (arXiv 2512.11431). The verifier must not accept it
//! (draft-zhang-dnssec-wildcard-validation-03 §4.1), and the honest
//! answers around it must still validate.

use std::sync::Arc;

use super::*;
use dnsdata::dnssec::{Rrsig, Zone as SignedRecords, equal_canonical_names};
use dnsdata::types::{CLASS_IN, TYPE_DNSKEY, TYPE_TLSA};
use dnsdata::verifier::{Cache, CutDiscovery, MemoryCache, QueryFuture, Resolver, SigCheck};

const PARENT: &str = "p.test.";
const CHILD: &str = "a.p.test.";
const TTL: u32 = 3600;
const TLSA: &str = "3 1 1 0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
const MODES: [CutDiscovery; 2] = [CutDiscovery::Label, CutDiscovery::Signer];

/// The hierarchy . → test. → p.test. → a.p.test., each zone signed with
/// NSEC by one key.
struct Containment {
    auth: Arc<Authority>,
    root_ksk: Key,
    child: Key,
}

fn build_containment() -> Containment {
    let root_ksk = fixed_key(".", "root-ksk", FLAGS_KSK);
    let tld_ksk = fixed_key("test.", "contain-test-ksk", FLAGS_KSK);
    let parent_ksk = fixed_key(PARENT, "contain-parent-ksk", FLAGS_KSK);
    let child = fixed_key(CHILD, "contain-child-ksk", FLAGS_KSK);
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
* TXT \"wildcard below the test. apex\"
p NS ns.p.test.
p DS {}
ns.p A 192.0.2.54
",
        ds(&parent_ksk)
    ));
    let parent = read_zone(&format!(
        "$ORIGIN p.test.
$TTL 3600
@ SOA ns.p.test. hostmaster.p.test. 1 7200 3600 1209600 300
@ NS ns.p.test.
ns A 192.0.2.54
real A 192.0.2.30
*.w A 192.0.2.20
*.w TXT \"parent wildcard\"
*.w TLSA {TLSA}
a NS ns.a.p.test.
a DS {}
ns.a A 192.0.2.55
",
        ds(&child)
    ));
    let child_zone = read_zone(
        "$ORIGIN a.p.test.
$TTL 3600
@ SOA ns.a.p.test. hostmaster.a.p.test. 1 7200 3600 1209600 300
@ NS ns.a.p.test.
ns A 192.0.2.55
www A 192.0.2.40
x CNAME n.p.test.
",
    );
    let opts = options(None);
    let signed = |z: &Zone, apex: &str, k: &Key| sign(z, apex, std::slice::from_ref(k), &opts);
    let auth = Authority::builder()
        .zone(".", &signed(&root, ".", &root_ksk))
        .zone("test.", &signed(&tld, "test.", &tld_ksk))
        .zone(PARENT, &signed(&parent, PARENT, &parent_ksk))
        .zone(CHILD, &signed(&child_zone, CHILD, &child))
        .build()
        .expect("authority");
    Containment {
        auth: Arc::new(auth),
        root_ksk,
        child,
    }
}

/// One record at `owner` and its RRSIG by the child's key, with the given
/// Labels field; the signature is sound for the owner that field rebuilds.
fn forged_rrset(c: &Containment, owner: &str, qtype: u16, labels: u8) -> Vec<ResourceRecord> {
    let value = match qtype {
        TYPE_A => "203.0.113.66".to_string(),
        TYPE_TXT => "\"forged\"".to_string(),
        TYPE_TLSA => format!("3 1 1 {}", "66".repeat(32)),
        _ => panic!("no forged value for type {qtype}"),
    };
    let rr = ResourceRecord::new(owner, TTL, CLASS_IN, qtype, value);
    let mut records = SignedRecords::with_registry(registry());
    records.add_rr(rr.clone());
    let key = c.child.dnskey();
    let unsigned = Rrsig {
        labels,
        ..Rrsig::new(owner, TTL, qtype, INCEPTION, EXPIRATION, &key)
    };
    let digest = records
        .create_digest_target(&unsigned, owner, qtype)
        .expect("digest")
        .expect("RRset");
    let sig = Rrsig {
        signature: c.child.sign(&digest).expect("signature"),
        ..unsigned
    };
    let sig_rr = ResourceRecord::new(owner, TTL, CLASS_IN, TYPE_RRSIG, sig.value_string());
    vec![rr, sig_rr]
}

/// Answers (`qname`, `qtype`) with the authority's own answer (the
/// NXDOMAIN and its signed NSEC records) plus `extra`, with RCODE 0;
/// everything else as the authority does.
struct Injecting {
    auth: Arc<Authority>,
    qname: String,
    qtype: u16,
    extra: Vec<ResourceRecord>,
    with_child_key: bool,
}

impl Resolver for Injecting {
    fn query<'a>(&'a self, name: &'a str, qtype: u16) -> QueryFuture<'a> {
        let mut resp = self.auth.respond(name, qtype);
        if equal_canonical_names(name, &self.qname) && qtype == self.qtype {
            resp.rcode = 0;
            resp.records.extend(self.extra.iter().cloned());
            if self.with_child_key {
                let keys = self.auth.respond(CHILD, TYPE_DNSKEY);
                resp.records.extend(keys.records);
            }
        }
        Box::pin(std::future::ready(Ok(resp)))
    }
}

/// The authority with `extra` in its answer to (`qname`, `qtype`).
fn injecting(c: &Containment, qname: &str, qtype: u16, extra: &[ResourceRecord]) -> Injecting {
    Injecting {
        auth: Arc::clone(&c.auth),
        qname: qname.to_string(),
        qtype,
        extra: extra.to_vec(),
        with_child_key: false,
    }
}

/// The authority as it is.
fn honest(c: &Containment) -> Injecting {
    injecting(c, ".", 0, &[])
}

fn contain_verifier(
    c: &Containment,
    resolver: Injecting,
    mode: CutDiscovery,
    cache: Option<Arc<dyn Cache>>,
) -> Verifier {
    let anchors = signer::root_anchors(std::slice::from_ref(&c.root_ksk)).expect("anchors");
    let builder = Verifier::builder()
        .resolver(resolver)
        .trust_anchors(anchors)
        .clock(|| NOW)
        .zone_handlers()
        .cut_discovery(mode);
    match cache {
        Some(cache) => builder.cache(cache),
        None => builder,
    }
    .build()
    .expect("verifier")
}

/// Go `TestSignerContainment_HonestAnswersValidate`: wildcards (below an
/// apex and deeper), apexes, the root, and names in both zones. An RRSIG
/// over a wildcard owner itself and over a DS is covered in
/// `dnssec_containment.rs`.
#[test]
fn honest_answers_validate() {
    let c = build_containment();
    let secure = Verdict::Secure;
    let deep = Some("*.w.p.test.");
    let cases = [
        ("www.a.p.test.", TYPE_A, secure, None),
        ("real.p.test.", TYPE_A, secure, None),
        ("q.w.p.test.", TYPE_A, secure, deep),
        ("q.w.p.test.", TYPE_TXT, secure, deep),
        ("_25._tcp.q.w.p.test.", TYPE_TLSA, secure, deep),
        ("q.test.", TYPE_TXT, secure, Some("*.test.")),
        (PARENT, TYPE_SOA, secure, None),
        (CHILD, TYPE_SOA, secure, None),
        (".", TYPE_SOA, secure, None),
        (".", TYPE_DNSKEY, secure, None),
        ("n.p.test.", TYPE_A, Verdict::SecureNxDomain, None),
        ("x.a.p.test.", TYPE_A, Verdict::SecureNxDomain, None),
    ];
    for mode in MODES {
        let v = contain_verifier(&c, honest(&c), mode, None);
        for (qname, qtype, verdict, wildcard) in cases {
            let res = validate(&v, qname, qtype);
            assert_eq!(res.verdict, verdict, "{mode:?} {qname} {qtype}: {res:?}");
            let source = res.wildcard.as_ref().map(|w| w.source.as_str());
            assert_eq!(source, wildcard, "{mode:?} {qname} {qtype}");
        }
    }
}

/// Asserts Bogus with `code`, and that no step of the chain checked the
/// child's RRSIG at `qname`.
fn assert_rejected(what: &str, res: &ValidationResult, qname: &str, code: ReasonCode) {
    assert_eq!(res.verdict, Verdict::Bogus, "{what}: {res:?}");
    assert_eq!(res.reason_code, Some(code), "{what}");
    let by_child = |s: &SigCheck| {
        equal_canonical_names(&s.signer, CHILD) && equal_canonical_names(&s.name, qname)
    };
    let mut checked = res.chain.iter().flat_map(|step| &step.signatures);
    assert!(
        !checked.any(by_child),
        "{what}: the child's RRSIG was checked"
    );
}

/// Go `TestSignerContainment_ChildSignedParentNameIsBogus`: the child's
/// key over a name in the parent, rebuilt as `*.p.test.`, next to the
/// parent's real NSEC; with the child's DNSKEY RRset added to the answer,
/// and with a cache that already holds the child's keys.
#[test]
fn child_signed_parent_name_is_bogus() {
    let c = build_containment();
    // Only the zone's own RRSIGs are checked, so a name the parent does
    // not hold has no RRSIG at all; real.p.test. keeps the parent's, which
    // no longer covers the RRset the forged record joined.
    let attacks = [
        ("n.p.test.", TYPE_A, ReasonCode::NoRrsig),
        ("n.p.test.", TYPE_TXT, ReasonCode::NoRrsig),
        ("_25._tcp.n.p.test.", TYPE_TLSA, ReasonCode::NoRrsig),
        ("real.p.test.", TYPE_A, ReasonCode::SigInvalid),
    ];
    for mode in MODES {
        for (qname, qtype, code) in attacks {
            let forged = forged_rrset(&c, qname, qtype, 2);
            let plain = || injecting(&c, qname, qtype, &forged);
            let with_key = Injecting {
                with_child_key: true,
                ..plain()
            };
            let cache: Arc<dyn Cache> = Arc::new(MemoryCache::new());
            let warm = contain_verifier(&c, honest(&c), mode, Some(Arc::clone(&cache)));
            let warmed = validate(&warm, "www.a.p.test.", TYPE_A);
            assert_eq!(warmed.verdict, Verdict::Secure, "warming the cache");

            for (label, v) in [
                ("answer", contain_verifier(&c, plain(), mode, None)),
                ("child keys", contain_verifier(&c, with_key, mode, None)),
                ("cache", contain_verifier(&c, plain(), mode, Some(cache))),
            ] {
                let what = format!("{mode:?} {qname} {qtype} ({label})");
                assert_rejected(&what, &validate(&v, qname, qtype), qname, code);
            }
        }
    }
}

/// The same forged answer reached through a CNAME in the child.
#[test]
fn child_signed_parent_name_through_cname_is_bogus() {
    let c = build_containment();
    let qname = "n.p.test.";
    let forged = forged_rrset(&c, qname, TYPE_A, 2);
    for mode in MODES {
        let v = contain_verifier(&c, injecting(&c, qname, TYPE_A, &forged), mode, None);
        let res = validate(&v, "x.a.p.test.", TYPE_A);
        assert_rejected(&format!("{mode:?}"), &res, qname, ReasonCode::NoRrsig);
    }
}

/// Go `TestSignerContainment_WildcardAboveOwnZoneIsBogus`: the child's
/// key over a name in the child itself, with Labels 1, so the rebuilt
/// owner is `*.test.`, which lies above the child (and exists in test.).
#[test]
fn wildcard_above_own_zone_is_bogus() {
    let c = build_containment();
    let qname = "n.a.p.test.";
    for mode in MODES {
        for qtype in [TYPE_A, TYPE_TXT] {
            let forged = forged_rrset(&c, qname, qtype, 1);
            let v = contain_verifier(&c, injecting(&c, qname, qtype, &forged), mode, None);
            let res = validate(&v, qname, qtype);
            assert_eq!(res.verdict, Verdict::Bogus, "{mode:?} {qtype}: {res:?}");
        }
    }
}
