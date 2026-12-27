//! dnsdata-go `resolver/memory/cut_discovery_test.go` (UP-026):
//! `CutDiscovery::Signer` against the in-memory hierarchy.

use std::cell::RefCell;
use std::rc::Rc;

use super::*;
use dnsdata::types::TYPE_DS;
use dnsdata::verifier::{
    CutDiscovery, CutFallback, Evidence, QueryFuture, Resolver, StepEvent, StepKind,
};

type Lookups = Rc<RefCell<Vec<(String, u16)>>>;

/// Counts the queries the verifier makes of the authority.
struct Recording<R> {
    inner: R,
    lookups: Lookups,
}

impl<R: Resolver> Resolver for Recording<R> {
    fn query<'a>(&'a self, name: &'a str, qtype: u16) -> QueryFuture<'a> {
        self.lookups.borrow_mut().push((name.to_string(), qtype));
        self.inner.query(name, qtype)
    }
}

/// One validation with a recording resolver, and its events.
struct CutRun {
    res: ValidationResult,
    lookups: Vec<(String, u16)>,
    events: Vec<StepEvent>,
}

impl CutRun {
    fn ds_names(&self) -> Vec<&str> {
        self.lookups
            .iter()
            .filter(|(_, t)| *t == TYPE_DS)
            .map(|(n, _)| n.as_str())
            .collect()
    }

    fn fallbacks(&self) -> Vec<String> {
        self.events
            .iter()
            .filter(|e| e.kind == StepKind::CutFallback)
            .map(|e| format!("{} {}", e.zone, e.detail))
            .collect()
    }

    fn assert_asked_once(&self) {
        let mut seen = std::collections::HashSet::new();
        for l in &self.lookups {
            assert!(seen.insert(l), "{l:?} asked twice");
        }
    }
}

fn run_cuts(
    h: &Hierarchy,
    inner: impl Resolver + 'static,
    mode: CutDiscovery,
    qname: &str,
    qtype: u16,
) -> CutRun {
    let lookups: Lookups = Rc::default();
    let events: Rc<RefCell<Vec<StepEvent>>> = Rc::default();
    let sink = Rc::clone(&events);
    let anchors = signer::root_anchors(std::slice::from_ref(&h.root_ksk)).expect("anchors");
    let v = Verifier::builder()
        .resolver(Recording {
            inner,
            lookups: Rc::clone(&lookups),
        })
        .trust_anchors(anchors)
        .clock(|| NOW)
        .cut_discovery(mode)
        .step_handler(move |e| sink.borrow_mut().push(e.clone()))
        .build()
        .expect("verifier");
    let res = validate(&v, qname, qtype);
    CutRun {
        res,
        lookups: lookups.take(),
        events: events.take(),
    }
}

/// Whether every value of `sub` is in `sup`, apart from the records at
/// `qname`: `Signer` reads the answer before it finds an Opt-Out span
/// below the signer's zone, where `Label` stops before asking for it.
fn evidence_subset(sub: &Evidence, sup: &Evidence, qname: &str) -> bool {
    let within = |a: &std::collections::BTreeMap<String, Vec<String>>,
                  b: &std::collections::BTreeMap<String, Vec<String>>| {
        a.iter().all(|(k, vs)| {
            k.starts_with(&format!("{qname}/"))
                || vs.iter().all(|v| b.get(k).is_some_and(|l| l.contains(v)))
        })
    };
    within(&sub.dnskeys, &sup.dnskeys)
        && within(&sub.dses, &sup.dses)
        && within(&sub.rrsigs, &sup.rrsigs)
}

pub fn without_evidence(res: &ValidationResult) -> ValidationResult {
    ValidationResult {
        evidence: Evidence::default(),
        ..res.clone()
    }
}

/// Every verdict case, under every chain shape, gives the same result
/// apart from the evidence with both ways of finding the cuts, and the
/// signer's evidence is part of the label walk's.
#[test]
fn same_result_as_by_label() {
    let salted = Nsec3Options {
        iterations: 3,
        salt: vec![0xab, 0xcd],
        ..Nsec3Options::default()
    };
    for nsec3 in [
        None,
        Some(Nsec3Options::default()),
        Some(salted),
        Some(opt_out()),
    ] {
        let h = build_hierarchy(nsec3);
        for (name, qname, qtype, _) in VERDICT_CASES {
            let by_label = run_cuts(
                &h,
                authority(&h, &h.leaf),
                CutDiscovery::Label,
                qname,
                qtype,
            );
            let by_signer = run_cuts(
                &h,
                authority(&h, &h.leaf),
                CutDiscovery::Signer,
                qname,
                qtype,
            );
            assert_eq!(
                without_evidence(&by_signer.res),
                without_evidence(&by_label.res),
                "{name}"
            );
            assert!(
                evidence_subset(&by_signer.res.evidence, &by_label.res.evidence, qname),
                "{name}: evidence {:?} not part of {:?}",
                by_signer.res.evidence,
                by_label.res.evidence
            );
            // At most the extra answer query of a fallback.
            assert!(
                by_signer.lookups.len() <= by_label.lookups.len() + 1,
                "{name}: {} queries, label {}",
                by_signer.lookups.len(),
                by_label.lookups.len()
            );
            by_signer.assert_asked_once();
        }
    }
}

/// A secure answer: the DS of the two cuts only, from the bottom up, and
/// each lookup once.
#[test]
fn asks_ds_of_cuts_only() {
    let h = build_hierarchy(None);
    let by_label = run_cuts(
        &h,
        authority(&h, &h.leaf),
        CutDiscovery::Label,
        "www.example.test.",
        TYPE_A,
    );
    assert_eq!(
        by_label.ds_names(),
        ["test.", "example.test.", "www.example.test."]
    );

    let run = run_cuts(
        &h,
        authority(&h, &h.leaf),
        CutDiscovery::Signer,
        "www.example.test.",
        TYPE_A,
    );
    assert_eq!(run.ds_names(), ["example.test.", "test."]);
    // The root DNSKEY, then the answer.
    assert_eq!(run.lookups[1], ("www.example.test.".to_string(), TYPE_A));
    run.assert_asked_once();
    assert!(run.fallbacks().is_empty());
    assert_eq!(run.res.verdict, Verdict::Secure);
}

/// Negative answers and aliases use the signers too; each alias hop finds
/// its own cuts.
#[test]
fn no_fallback_for_signed_answers() {
    let h = build_hierarchy(None);
    for (qname, qtype) in [
        ("nope.example.test.", TYPE_A),
        ("www.example.test.", TYPE_MX),
        ("wild.example.test.", TYPE_A),
        ("nope.test.", TYPE_A),
        ("test.", TYPE_MX),
        ("alias.example.test.", TYPE_A),
        ("x.wild.example.test.", TYPE_A),
    ] {
        let run = run_cuts(
            &h,
            authority(&h, &h.leaf),
            CutDiscovery::Signer,
            qname,
            qtype,
        );
        assert!(run.fallbacks().is_empty(), "{qname}: {:?}", run.fallbacks());
        for name in run.ds_names() {
            assert!(
                name == "test." || name == "example.test.",
                "{qname}: DS at {name}"
            );
        }
    }
}

type Edit = fn(&[String]) -> Vec<Vec<String>>;

/// Changes the RRSIGs of the answers to (`name`, `qtype`): `edit` gets the
/// fields of each RRSIG's value and returns the RRSIGs to put in its place.
struct Rewriting {
    inner: Authority,
    name: &'static str,
    qtype: u16,
    edit: Edit,
}

impl Resolver for Rewriting {
    fn query<'a>(&'a self, name: &'a str, qtype: u16) -> QueryFuture<'a> {
        Box::pin(async move {
            let mut resp = self.inner.query(name, qtype).await?;
            if name != self.name || qtype != self.qtype {
                return Ok(resp);
            }
            let mut out = Vec::new();
            for rr in resp.records {
                if rr.rr_type != TYPE_RRSIG {
                    out.push(rr);
                    continue;
                }
                let fields: Vec<String> = rr.value.split_whitespace().map(str::to_string).collect();
                for f in (self.edit)(&fields) {
                    out.push(ResourceRecord::new(
                        rr.label.clone(),
                        rr.ttl,
                        rr.class,
                        rr.rr_type,
                        f.join(" "),
                    ));
                }
            }
            resp.records = out;
            Ok(resp)
        })
    }
}

/// The index of the signer name in an RRSIG's fields.
const RRSIG_SIGNER: usize = 7;

fn with_signer(fields: &[String], signer_name: &str) -> Vec<String> {
    let mut c = fields.to_vec();
    c[RRSIG_SIGNER] = signer_name.to_string();
    c
}

/// Each reason to fall back, from an answer or DS RRset whose RRSIG
/// signer was changed in transit. Whatever the verdict, the walk falls
/// back once with the reason.
#[test]
fn fallback_reasons() {
    let h = build_hierarchy(None);
    let cases: [(&str, &'static str, u16, Edit, CutFallback); 4] = [
        (
            "signer not an ancestor",
            "www.example.test.",
            TYPE_A,
            |f| vec![with_signer(f, "other.test.")],
            CutFallback::SignerNotAncestor,
        ),
        (
            "two signers",
            "www.example.test.",
            TYPE_A,
            |f| vec![f.to_vec(), with_signer(f, "test.")],
            CutFallback::SignerMismatch,
        ),
        (
            "DS signed by its own zone",
            "example.test.",
            TYPE_DS,
            |f| vec![with_signer(f, "example.test.")],
            CutFallback::DsChain,
        ),
        (
            "DS without RRSIG",
            "example.test.",
            TYPE_DS,
            |_| Vec::new(),
            CutFallback::DsChain,
        ),
    ];
    for (name, owner, qtype, edit, want) in cases {
        let inner = Rewriting {
            inner: authority(&h, &h.leaf),
            name: owner,
            qtype,
            edit,
        };
        let run = run_cuts(&h, inner, CutDiscovery::Signer, "www.example.test.", TYPE_A);
        assert_eq!(
            run.fallbacks(),
            [format!("www.example.test. {}", want.as_str())],
            "{name}"
        );
    }
}

/// The answer below an unsigned delegation is a referral with the
/// parent's NSEC and no SOA: no signer, so the label walk finds and proves
/// the insecure delegation.
#[test]
fn falls_back_for_unsigned_answer() {
    let h = build_hierarchy(None);
    let run = run_cuts(
        &h,
        authority(&h, &h.leaf),
        CutDiscovery::Signer,
        "www.insecure.test.",
        TYPE_A,
    );
    assert_eq!(run.fallbacks(), ["www.insecure.test. unsigned"]);
    assert_eq!(run.res.verdict, Verdict::Insecure);
    assert_eq!(run.res.insecure_at, "insecure.test.");
    run.assert_asked_once();
}
